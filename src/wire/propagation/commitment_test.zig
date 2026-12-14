//! Known-answer, boundary, negative, property, and real-block tests for `bp_commitment.zig`.
//!
//! Provenance:
//! - Test scenarios mirror `../zakura/crates/zakura-network/src/zakura/bpv1/tests.rs`
//!   (MIT OR Apache-2.0) plus real Zcash Mainnet NU7 blocks via `src/audit/reference.zig` and
//!   `fixtures/nu7.zref` (loaded at runtime in tests only).

const std = @import("std");
const testing = std.testing;
const assert = std.debug.assert;
const Blake3 = std.crypto.hash.Blake3;

const bp = @import("commitment.zig");
const profile = @import("profile.zig");
const c = @import("../../common/root.zig").codec;
const block = @import("../../consensus/root.zig").block;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const rules = @import("../../chain/root.zig").rules;
const v7 = @import("../../chain/root.zig").v7;
const reference = @import("../../testing/root.zig").reference;

const OutputSpec = struct {
    value: u64,
    script: []const u8,
};

fn build_v6_coinbase(
    height: u32,
    branch: u32,
    extra_script: []const u8,
    outputs: []const OutputSpec,
    out: []u8,
) ![]const u8 {
    assert(outputs.len > 0);
    assert(out.len >= 128);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0006);
    try w.int(u32, tx.groups[6]);
    try w.int(u32, branch);
    try w.int(u32, 0);
    try w.int(u32, height);

    var hbuf: [6]u8 = undefined;
    const hbytes = rules.height_script(height, &hbuf);
    const pad: usize = if (hbytes.len + extra_script.len < 2)
        2 - (hbytes.len + extra_script.len)
    else
        0;
    try w.compact(1);
    try w.put(&c.zero);
    try w.int(u32, 0xffff_ffff);
    try w.compact(hbytes.len + extra_script.len + pad);
    try w.put(hbytes);
    try w.put(extra_script);
    for (0..pad) |_| try w.int(u8, 0);
    try w.int(u32, 0xffff_ffff);

    try w.compact(outputs.len);
    for (outputs) |item| {
        try w.int(u64, item.value);
        try w.compact(item.script.len);
        try w.put(item.script);
    }
    try w.put(&.{ 0, 0, 0, 0 });
    return w.written();
}

fn build_v6_non_coinbase(height: u32, branch: u32, tag: u8, out: []u8) ![]const u8 {
    assert(tag != 0);
    assert(out.len >= 128);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0006);
    try w.int(u32, tx.groups[6]);
    try w.int(u32, branch);
    try w.int(u32, 0);
    try w.int(u32, height);
    try w.compact(1);
    var prev: c.Hash = @splat(tag);
    prev[0] = tag;
    try w.put(&prev);
    try w.int(u32, 0);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(u64, 1_000);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.put(&.{ 0, 0, 0, 0 });
    return w.written();
}

fn put_v7_delta(w: *c.Writer, kind: u32, value: i64) !void {
    assert(value != 0);
    assert(kind <= v7.bundle_nsm);
    try w.compact(kind);
    try w.compact(0);
    try w.int(i64, value);
}

fn put_v7_bundle(w: *c.Writer, kind: u32, payload: []const u8) !void {
    assert(payload.len > 0);
    assert(kind <= v7.bundle_coinbase);
    try w.compact(kind);
    try w.compact(0);
    try w.compact(payload.len);
    try w.put(payload);
}

fn build_v7_tx(
    height: u32,
    branch: u32,
    with_coinbase_bundle: bool,
    outputs: []const OutputSpec,
    out: []u8,
) ![]const u8 {
    assert(outputs.len > 0);
    assert(out.len >= 256);

    var total_out: u64 = 0;
    for (outputs) |item| total_out += item.value;

    var t_buf: [256]u8 = undefined;
    var tw = c.Writer{ .bytes = &t_buf };
    try tw.compact(0);
    try tw.compact(outputs.len);
    for (outputs) |item| {
        try tw.int(u64, item.value);
        try tw.compact(item.script.len);
        try tw.put(item.script);
    }
    try tw.put(&.{ 0, 0 });

    var cb_buf: [64]u8 = undefined;
    var cw = c.Writer{ .bytes = &cb_buf };
    try cw.int(u32, height);
    try cw.int(u64, total_out);
    try cw.put(&.{ 0, 0, 0 });

    var w = c.Writer{ .bytes = out };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, branch);
    try w.int(u32, height);
    const dcount: u32 = if (total_out > 0) 2 else 0;
    try w.compact(dcount);
    if (total_out > 0) {
        try put_v7_delta(&w, v7.bundle_transparent, -@as(i64, @intCast(total_out)));
        try put_v7_delta(&w, v7.bundle_coinbase, @intCast(total_out));
    }
    try w.compact(if (with_coinbase_bundle) 2 else 1);
    try put_v7_bundle(&w, v7.bundle_transparent, tw.written());
    if (with_coinbase_bundle) try put_v7_bundle(&w, v7.bundle_coinbase, cw.written());
    try w.compact(0);
    return w.written();
}

fn build_block_bytes(
    tx_slices: []const []const u8,
    light_client_root: c.Hash,
    out: []u8,
) ![]const u8 {
    assert(tx_slices.len >= 1);
    assert(out.len >= 180 + 10);

    // Compute exact merkle_root and auth_root via naive level-by-level reduction.
    var txids: [128]c.Hash = undefined;
    var auths: [128]c.Hash = undefined;
    assert(tx_slices.len <= txids.len);
    for (tx_slices, 0..) |raw, i| {
        var r = try c.Reader.init(raw);
        if (v7.is_v7_prefix(&r)) {
            const v = try v7.read(&r);
            const id = try v7.ids(&v);
            txids[i] = id.txid;
            auths[i] = id.auth;
        } else {
            const t = try tx.Tx.read(&r);
            const id = digest.ids(&t);
            txids[i] = id.txid;
            auths[i] = id.auth;
        }
    }
    const merkle_root = naive_root(txids[0..tx_slices.len], false);
    const auth_root = naive_root(auths[0..tx_slices.len], true);
    const commit = c.digest("ZcashBlockCommit", .{ &light_client_root, &auth_root, &c.zero });

    var w = c.Writer{ .bytes = out };
    try w.int(i32, 4);
    try w.put(&c.zero);
    try w.put(&merkle_root);
    try w.put(&commit);
    try w.int(u32, 1_700_000_000);
    try w.int(u32, 0x200f_0f0f);
    try w.put(&c.zero);
    try w.compact(36);
    const sol: [36]u8 = @splat(0);
    try w.put(&sol);
    try w.compact(tx_slices.len);
    for (tx_slices) |raw| try w.put(raw);
    return w.written();
}

fn naive_pair(left: c.Hash, right: c.Hash, is_auth: bool) c.Hash {
    assert(left.len == 32);
    assert(right.len == 32);
    return if (is_auth)
        c.digest("ZcashAuthDatHash", .{ &left, &right })
    else
        c.sha256d(&(left ++ right));
}

fn naive_root(leaves: []const c.Hash, is_auth: bool) c.Hash {
    assert(leaves.len >= 1 and leaves.len <= 256);
    var layer: [256]c.Hash = @splat(c.zero);
    @memcpy(layer[0..leaves.len], leaves);
    var len: usize = if (is_auth)
        std.math.ceilPowerOfTwoAssert(usize, leaves.len)
    else
        leaves.len;
    while (len > 1) {
        if (len & 1 == 1) {
            layer[len] = layer[len - 1];
            len += 1;
        }
        const half = len / 2;
        for (0..half) |i| {
            layer[i] = naive_pair(layer[2 * i], layer[2 * i + 1], is_auth);
        }
        len = half;
    }
    assert(len == 1);
    return layer[0];
}

fn naive_index0_path(leaves: []const c.Hash, is_auth: bool, out: *[bp.max_path_depth]c.Hash) usize {
    assert(leaves.len >= 1 and leaves.len <= 256);
    var layer: [256]c.Hash = @splat(c.zero);
    @memcpy(layer[0..leaves.len], leaves);
    var len: usize = if (is_auth)
        std.math.ceilPowerOfTwoAssert(usize, leaves.len)
    else
        leaves.len;
    var depth: usize = 0;
    while (len > 1) {
        out[depth] = layer[1];
        depth += 1;
        if (len & 1 == 1) {
            layer[len] = layer[len - 1];
            len += 1;
        }
        const half = len / 2;
        for (0..half) |i| {
            layer[i] = naive_pair(layer[2 * i], layer[2 * i + 1], is_auth);
        }
        len = half;
    }
    assert(depth <= bp.max_path_depth);
    return depth;
}

test "commit_hash KAT transcript, script/payload layout, chain_id, and field sensitivity" {
    const coding = try profile.derive(12_345, 7);
    const fields: bp.CommitmentFields = .{
        .chain_id = bp.chain_id(.mainnet),
        .profile_id = bp.w2_profile_id,
        .coding = coding,
        .part_root = @splat(0xaa),
        .proposer_node = @splat(0x55),
    };

    // Independent manual 128-byte BLAKE3 KDF transcript check.
    var transcript: [128]u8 = undefined;
    @memcpy(transcript[0..32], &fields.chain_id);
    std.mem.writeInt(u16, transcript[32..34], fields.profile_id, .little);
    const coding_raw = coding.to_bytes();
    @memcpy(transcript[34..64], &coding_raw);
    @memcpy(transcript[64..96], &fields.part_root);
    @memcpy(transcript[96..128], &fields.proposer_node);
    var kdf = Blake3.initKdf("Zakura BPv1 commit", .{});
    kdf.update(&transcript);
    var expected_c: c.Hash = undefined;
    kdf.final(&expected_c);

    const got_c = bp.commit_hash(fields);
    try testing.expectEqual(expected_c, got_c);

    // Script & payload exact wire layout.
    const script = bp.commitment_script(got_c);
    const payload = bp.commitment_payload(got_c);
    try testing.expectEqual(@as(usize, 37), script.len);
    try testing.expectEqual(@as(usize, 35), payload.len);
    try testing.expectEqualSlices(u8, &.{ 0x6a, 0x23, 'B', 'P', 0x01 }, script[0..5]);
    try testing.expectEqualSlices(u8, &got_c, script[5..37]);
    try testing.expectEqualSlices(u8, script[2..37], &payload);

    // Every committed field changes C.
    var f2 = fields;
    f2.chain_id[0] ^= 1;
    try testing.expect(!std.mem.eql(u8, &got_c, &bp.commit_hash(f2)));
    f2 = fields;
    f2.profile_id = 3;
    try testing.expect(!std.mem.eql(u8, &got_c, &bp.commit_hash(f2)));
    f2 = fields;
    f2.coding = try profile.derive(12_346, 7);
    try testing.expect(!std.mem.eql(u8, &got_c, &bp.commit_hash(f2)));
    f2 = fields;
    f2.part_root[31] ^= 1;
    try testing.expect(!std.mem.eql(u8, &got_c, &bp.commit_hash(f2)));
    f2 = fields;
    f2.proposer_node[15] ^= 1;
    try testing.expect(!std.mem.eql(u8, &got_c, &bp.commit_hash(f2)));

    // Mainnet, Testnet, and Regtest chain IDs are distinct non-zero genesis hashes.
    try testing.expect(!std.mem.eql(u8, &bp.chain_id(.mainnet), &bp.chain_id(.testnet)));
    try testing.expect(!std.mem.eql(u8, &bp.chain_id(.testnet), &bp.chain_id(.regtest)));
}

test "expected_tx_path_depth covers full u32 domain without overflow" {
    try testing.expectEqual(@as(usize, 0), bp.expected_tx_path_depth(0));
    try testing.expectEqual(@as(usize, 0), bp.expected_tx_path_depth(1));
    try testing.expectEqual(@as(usize, 1), bp.expected_tx_path_depth(2));
    try testing.expectEqual(@as(usize, 2), bp.expected_tx_path_depth(3));
    try testing.expectEqual(@as(usize, 2), bp.expected_tx_path_depth(4));
    try testing.expectEqual(@as(usize, 3), bp.expected_tx_path_depth(5));
    try testing.expectEqual(@as(usize, 6), bp.expected_tx_path_depth(64));
    try testing.expectEqual(@as(usize, 7), bp.expected_tx_path_depth(65));
    try testing.expectEqual(@as(usize, 31), bp.expected_tx_path_depth(@as(u32, 1) << 31));
    try testing.expectEqual(@as(usize, 32), bp.expected_tx_path_depth(std.math.maxInt(u32)));
}

test "streaming PathAccumulator matches naive reference across all tx counts 1..=130" {
    var all_ids: [130]digest.Ids = undefined;
    var tx_leaves: [130]c.Hash = undefined;
    var auth_leaves: [130]c.Hash = undefined;
    for (0..130) |i| {
        const b: u8 = @intCast(i);
        tx_leaves[i] = c.sha256d(&.{ 'T', b });
        auth_leaves[i] = c.sha256d(&.{ 'A', b });
        all_ids[i] = .{ .txid = tx_leaves[i], .auth = auth_leaves[i] };
    }

    var work: bp.PathWorkspace = undefined;
    var ref_tx: [bp.max_path_depth]c.Hash = undefined;
    var ref_auth: [bp.max_path_depth]c.Hash = undefined;

    for (1..131) |n| {
        const got = try bp.template_paths(all_ids[1..n], &work);
        const exp_tx_d = naive_index0_path(tx_leaves[0..n], false, &ref_tx);
        const exp_auth_d = naive_index0_path(auth_leaves[0..n], true, &ref_auth);
        try testing.expectEqual(exp_tx_d, got.txid_siblings.len);
        try testing.expectEqual(exp_auth_d, got.auth_siblings.len);
        try testing.expectEqualSlices(c.Hash, ref_tx[0..exp_tx_d], got.txid_siblings);
        try testing.expectEqualSlices(c.Hash, ref_auth[0..exp_auth_d], got.auth_siblings);
    }
}

test "post-NU7 v6 coinbase verification and template_paths parity across tx counts" {
    const height: u32 = 3_543_500;
    const branch = rules.Epoch.nu7.branch();
    const lcr: c.Hash = @splat(0x42);

    var non_cb_bufs: [4][128]u8 = undefined;
    var non_cb_slices: [4][]const u8 = undefined;
    var non_cb_ids: [4]digest.Ids = undefined;
    for (0..4) |i| {
        const tag: u8 = @intCast(i + 1);
        non_cb_slices[i] = try build_v6_non_coinbase(height, branch, tag, &non_cb_bufs[i]);
        const t = try tx.Tx.decode(non_cb_slices[i]);
        non_cb_ids[i] = digest.ids(&t);
    }

    var work_blk: bp.PathWorkspace = undefined;
    var work_tpl: bp.PathWorkspace = undefined;
    for ([_]usize{ 0, 1, 2, 4 }) |extra| {
        var body_bytes: u64 = 0;
        for (non_cb_slices[0..extra]) |s| body_bytes += s.len;
        const coding = try profile.derive(body_bytes, @intCast(1 + extra));
        const fields: bp.CommitmentFields = .{
            .chain_id = bp.chain_id(.mainnet),
            .coding = coding,
            .part_root = @splat(0x77),
            .proposer_node = @splat(0x11),
        };
        const commit_scr = bp.commitment_script(bp.commit_hash(fields));
        var cb_buf: [256]u8 = undefined;
        const cb_bytes = try build_v6_coinbase(
            height,
            branch,
            &.{},
            &.{.{ .value = 0, .script = &commit_scr }},
            &cb_buf,
        );
        var txs: [5][]const u8 = undefined;
        txs[0] = cb_bytes;
        for (0..extra) |i| txs[1 + i] = non_cb_slices[i];

        var blk_buf: [2048]u8 = undefined;
        const raw_blk = try build_block_bytes(txs[0 .. 1 + extra], lcr, &blk_buf);
        const parsed = try block.Parsed.parse(raw_blk, .regtest);
        const paths = try bp.coinbase_paths(&parsed, &work_blk);
        const tpl = try bp.template_paths(non_cb_ids[0..extra], &work_tpl);
        try testing.expectEqualSlices(c.Hash, tpl.txid_siblings, paths.txid_siblings);
        try testing.expectEqualSlices(c.Hash, tpl.auth_siblings, paths.auth_siblings);

        const binding: bp.CoinbaseBinding = .{
            .coinbase = paths.coinbase,
            .txid_siblings = paths.txid_siblings,
            .auth_siblings = paths.auth_siblings,
            .light_client_root = lcr,
        };
        const dec = try bp.verify_commitment(.mainnet, height, &parsed.header, &binding, fields);
        try testing.expectEqual(@as(u32, 6), dec.version());
        try testing.expectEqual(height, try dec.coinbase_height());
        try testing.expectError(
            error.UnsupportedNetworkUpgrade,
            bp.verify_commitment(.mainnet, 3_543_404, &parsed.header, &binding, fields),
        );
    }
}

fn expect_verify_err(
    expected: bp.Error,
    height: u32,
    header: *const block.Header,
    binding: *const bp.CoinbaseBinding,
    fields: bp.CommitmentFields,
) !void {
    assert(header.raw.len >= 140);
    assert(binding.light_client_root.len == 32);
    try testing.expectError(
        expected,
        bp.verify_commitment(.mainnet, height, header, binding, fields),
    );
}

test "v6 auth-data tamper (05 s3) passes check-2 and fails check-3, plus negative errors" {
    const h: u32 = 3_543_500;
    const br = rules.Epoch.nu7.branch();
    const lcr: c.Hash = @splat(0x42);

    var n1_buf: [128]u8 = undefined;
    var n2_buf: [128]u8 = undefined;
    const n1 = try build_v6_non_coinbase(h, br, 1, &n1_buf);
    const n2 = try build_v6_non_coinbase(h, br, 2, &n2_buf);
    const fields: bp.CommitmentFields = .{
        .chain_id = bp.chain_id(.mainnet),
        .coding = try profile.derive(@intCast(n1.len + n2.len), 3),
        .part_root = @splat(0x77),
        .proposer_node = @splat(0x11),
    };
    const scr = bp.commitment_script(bp.commit_hash(fields));
    const outs = [_]OutputSpec{.{ .value = 0, .script = &scr }};
    var cb_buf: [256]u8 = undefined;
    const cb = try build_v6_coinbase(h, br, &.{}, &outs, &cb_buf);
    var blk_buf: [2048]u8 = undefined;
    const raw_blk = try build_block_bytes(&.{ cb, n1, n2 }, lcr, &blk_buf);
    const parsed = try block.Parsed.parse(raw_blk, .regtest);
    var work: bp.PathWorkspace = undefined;
    const paths = try bp.coinbase_paths(&parsed, &work);
    const binding: bp.CoinbaseBinding = .{
        .coinbase = paths.coinbase,
        .txid_siblings = paths.txid_siblings,
        .auth_siblings = paths.auth_siblings,
        .light_client_root = lcr,
    };

    // Mutating coinbase input script keeps txid equal (check-2 passes) but breaks check-3.
    var alt_buf: [256]u8 = undefined;
    var alt = binding;
    alt.coinbase = try build_v6_coinbase(h, br, &.{0xff}, &outs, &alt_buf);
    _ = try bp.verify_txid_path(&parsed.header, &alt, 3);
    try expect_verify_err(error.BlockCommitmentMismatch, h, &parsed.header, &alt, fields);

    // Wrong path depth, txid sibling tamper, trailing byte, wrong C.
    var bad_depth = binding;
    bad_depth.txid_siblings = paths.txid_siblings[0..1];
    try expect_verify_err(error.WrongPathDepth, h, &parsed.header, &bad_depth, fields);

    var bad_sibs = [2]c.Hash{ paths.txid_siblings[0], paths.txid_siblings[1] };
    bad_sibs[0][0] ^= 1;
    var bad_txid = binding;
    bad_txid.txid_siblings = &bad_sibs;
    try expect_verify_err(error.TxidPathMismatch, h, &parsed.header, &bad_txid, fields);

    var trail_buf: [257]u8 = undefined;
    @memcpy(trail_buf[0..cb.len], cb);
    trail_buf[cb.len] = 0;
    var trail = binding;
    trail.coinbase = trail_buf[0 .. cb.len + 1];
    try expect_verify_err(error.TrailingCoinbaseBytes, h, &parsed.header, &trail, fields);

    var bad_fields = fields;
    bad_fields.part_root[0] ^= 0x01;
    try expect_verify_err(error.CommitmentHashMismatch, h, &parsed.header, &binding, bad_fields);
}

test "bpv1-70 ignores unusual/MR outputs and requires exactly one exact BP 01 output" {
    const height: u32 = 3_543_600;
    const branch = rules.Epoch.nu7.branch();
    const commit: c.Hash = @splat(0x33);
    const valid = bp.commitment_script(commit);

    var ver02 = valid;
    ver02[4] = 0x02;
    var long_scr: [38]u8 = undefined;
    @memcpy(long_scr[0..37], &valid);
    long_scr[37] = 0;
    var pushdata1: [38]u8 = undefined;
    pushdata1[0] = 0x6a;
    pushdata1[1] = 0x4c;
    pushdata1[2] = 0x23;
    @memcpy(pushdata1[3..38], valid[2..37]);
    const mr_tag = [_]u8{ 0x6a, 0x16, 'M', 'R' } ++ [_]u8{0x77} ** 20;

    // 1. Valid commitment alongside every unusual output and MR tag succeeds.
    var buf: [1024]u8 = undefined;
    const mixed = try build_v6_coinbase(height, branch, &.{}, &.{
        .{ .value = 0, .script = &ver02 },
        .{ .value = 0, .script = &long_scr },
        .{ .value = 0, .script = valid[0..36] },
        .{ .value = 0, .script = &pushdata1 },
        .{ .value = 1, .script = &valid },
        .{ .value = 0, .script = &mr_tag },
        .{ .value = 0, .script = &valid },
    }, &buf);
    const dec_mixed = try bp.decode_coinbase(mixed);
    try testing.expectEqual(commit, try bp.extract_single_commitment(&dec_mixed));

    // 2. Two valid BP 01 outputs fail with MultipleCommitmentOutputs.
    const dup = try build_v6_coinbase(height, branch, &.{}, &.{
        .{ .value = 0, .script = &valid },
        .{ .value = 0, .script = &valid },
    }, &buf);
    const dec_dup = try bp.decode_coinbase(dup);
    try testing.expectError(
        error.MultipleCommitmentOutputs,
        bp.extract_single_commitment(&dec_dup),
    );

    // 3. Only unusual / MR outputs fail with MissingCommitmentOutput.
    const only_bad = try build_v6_coinbase(height, branch, &.{}, &.{
        .{ .value = 0, .script = &ver02 },
        .{ .value = 1, .script = &valid },
        .{ .value = 0, .script = &mr_tag },
    }, &buf);
    const dec_bad = try bp.decode_coinbase(only_bad);
    try testing.expectError(
        error.MissingCommitmentOutput,
        bp.extract_single_commitment(&dec_bad),
    );
}

test "decode_coinbase rejects empty, v5, and non-coinbase transactions" {
    try testing.expectError(error.CoinbaseOutOfBounds, bp.decode_coinbase(&.{}));

    // Real Mainnet NU5 block 1,687,106 has a v5 coinbase -> UnsupportedCoinbaseVersion.
    const nu5 = try block.Parsed.parse(@embedFile(
        "../../testdata/mainnet/main-1687106.bin",
    ), .mainnet);
    var work: bp.PathWorkspace = undefined;
    const nu5_paths = try bp.coinbase_paths(&nu5, &work);
    try testing.expectError(
        error.UnsupportedCoinbaseVersion,
        bp.decode_coinbase(nu5_paths.coinbase),
    );

    // Non-coinbase v6 transaction -> NotCoinbase.
    var buf: [128]u8 = undefined;
    const non_cb = try build_v6_non_coinbase(3_543_500, rules.Epoch.nu7.branch(), 9, &buf);
    try testing.expectError(error.NotCoinbase, bp.decode_coinbase(non_cb));
}

test "NU8 ZIP 248 v7 coinbase binds and verifies commitment, rejects non-coinbase v7" {
    const height: u32 = 4_726_000; // Public Testnet NU8 activation.
    const coding = try profile.derive(0, 1);
    const fields: bp.CommitmentFields = .{
        .chain_id = bp.chain_id(.testnet),
        .profile_id = bp.w2_profile_id,
        .coding = coding,
        .part_root = @splat(0x99),
        .proposer_node = @splat(0x22),
    };
    const commit_scr = bp.commitment_script(bp.commit_hash(fields));
    const lcr: c.Hash = @splat(0x42);

    var cb_buf: [512]u8 = undefined;
    const v7_cb = try build_v7_tx(height, v7.nu8_branch_id, true, &.{
        .{ .value = 26_041_666, .script = &.{0x51} },
        .{ .value = 0, .script = &commit_scr },
    }, &cb_buf);

    var blk_buf: [1024]u8 = undefined;
    const raw_blk = try build_block_bytes(&.{v7_cb}, lcr, &blk_buf);
    const parsed = try block.Parsed.parse(raw_blk, .regtest);
    var work: bp.PathWorkspace = undefined;
    const paths = try bp.coinbase_paths(&parsed, &work);
    const binding: bp.CoinbaseBinding = .{
        .coinbase = paths.coinbase,
        .txid_siblings = paths.txid_siblings,
        .auth_siblings = paths.auth_siblings,
        .light_client_root = lcr,
    };

    const decoded = try bp.verify_commitment(.testnet, height, &parsed.header, &binding, fields);
    try testing.expectEqual(@as(u32, 7), decoded.version());
    try testing.expectEqual(height, try decoded.coinbase_height());

    // V7 without coinbase bundle is rejected with NotCoinbase.
    var non_cb_buf: [512]u8 = undefined;
    const v7_non_cb = try build_v7_tx(height, v7.nu8_branch_id, false, &.{
        .{ .value = 1_000, .script = &.{0x51} },
    }, &non_cb_buf);
    try testing.expectError(error.NotCoinbase, bp.decode_coinbase(v7_non_cb));

    // V7 with wrong branch ID fails closed with InvalidCoinbaseEncoding.
    var bad_br_buf: [512]u8 = undefined;
    const v7_bad_br = try build_v7_tx(height, rules.Epoch.nu7.branch(), true, &.{
        .{ .value = 1_000, .script = &.{0x51} },
    }, &bad_br_buf);
    try testing.expectError(error.InvalidCoinbaseEncoding, bp.decode_coinbase(v7_bad_br));
}

test "large >40KB v6 coinbase (bpv1-68) validates layout and verifies cleanly" {
    const height: u32 = 3_543_700;
    const branch = rules.Epoch.nu7.branch();
    const lcr: c.Hash = @splat(0x5a);
    const coding = try profile.derive(0, 1);
    const fields: bp.CommitmentFields = .{
        .chain_id = bp.chain_id(.mainnet),
        .profile_id = bp.w2_profile_id,
        .coding = coding,
        .part_root = @splat(0xab),
        .proposer_node = @splat(0xcd),
    };
    const commit_scr = bp.commitment_script(bp.commit_hash(fields));

    var pad_script: [1_000]u8 = @splat(0x6a);
    var outs: [42]OutputSpec = undefined;
    outs[0] = .{ .value = 0, .script = &commit_scr };
    for (1..42) |i| outs[i] = .{ .value = 0, .script = &pad_script };

    const cb_buf = try testing.allocator.alloc(u8, 48_000);
    defer testing.allocator.free(cb_buf);
    const cb_bytes = try build_v6_coinbase(height, branch, &.{}, &outs, cb_buf);
    try testing.expect(cb_bytes.len > 40_000);
    try profile.Profile.w2.validate_coding(coding, 1487, cb_bytes.len);

    const blk_buf = try testing.allocator.alloc(u8, 50_000);
    defer testing.allocator.free(blk_buf);
    const raw_blk = try build_block_bytes(&.{cb_bytes}, lcr, blk_buf);
    const parsed = try block.Parsed.parse(raw_blk, .regtest);
    var work: bp.PathWorkspace = undefined;
    const paths = try bp.coinbase_paths(&parsed, &work);
    const binding: bp.CoinbaseBinding = .{
        .coinbase = paths.coinbase,
        .txid_siblings = paths.txid_siblings,
        .auth_siblings = paths.auth_siblings,
        .light_client_root = lcr,
    };
    _ = try bp.verify_commitment(.mainnet, height, &parsed.header, &binding, fields);
}

test "runtime fixtures/nu7.zref verifies check-2, check-3, and height across all 287 NU7 blocks" {
    const file = std.fs.cwd().openFile("fixtures/nu7.zref", .{}) catch return error.SkipZigTest;
    defer file.close();
    const bytes = try file.readToEndAlloc(testing.allocator, reference.file_size + 1);
    defer testing.allocator.free(bytes);

    var reader = try reference.Reader.init(bytes);
    var work: bp.PathWorkspace = undefined;
    var v6_checked: u32 = 0;
    var v5_rejected: u32 = 0;

    for (0..reference.count) |_| {
        const rec = try reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        const paths = try bp.coinbase_paths(&parsed, &work);
        const binding: bp.CoinbaseBinding = .{
            .coinbase = paths.coinbase,
            .txid_siblings = paths.txid_siblings,
            .auth_siblings = paths.auth_siblings,
            .light_client_root = rec.history,
        };

        if (rec.height < reference.activation) {
            const coding = try profile.derive(
                @intCast(parsed.transactions.len - paths.coinbase.len),
                parsed.count,
            );
            const fields: bp.CommitmentFields = .{
                .chain_id = bp.chain_id(.mainnet),
                .coding = coding,
                .part_root = c.zero,
                .proposer_node = c.zero,
            };
            try testing.expectError(
                error.UnsupportedNetworkUpgrade,
                bp.verify_commitment(.mainnet, rec.height, &parsed.header, &binding, fields),
            );
            continue;
        }

        const cb_tx = try tx.Tx.decode(paths.coinbase);
        if (cb_tx.version == 5) {
            // Decision-9: BPv1 accepts v6/v7 coinbases only; v5 NU7 coinbases fail closed.
            try testing.expectError(
                error.UnsupportedCoinbaseVersion,
                bp.verify_txid_path(&parsed.header, &binding, parsed.count),
            );
            v5_rejected += 1;
            continue;
        }

        // Real Mainnet v6 NU7 blocks pass check-2 (txid path), check-3 (auth + block commitment),
        // exact BIP 34 coinbase height, and fail cleanly at check-4 (no BPv1 output on mainnet).
        const cb = try bp.verify_txid_path(&parsed.header, &binding, parsed.count);
        try bp.check_block_commitments(&parsed.header, &cb, paths.auth_siblings, rec.history);
        try testing.expectEqual(rec.height, try cb.coinbase_height());
        try testing.expectError(error.MissingCommitmentOutput, bp.extract_single_commitment(&cb));
        v6_checked += 1;
    }
    try testing.expect(v6_checked > 0);
    try testing.expectEqual(@as(u32, 287), v6_checked + v5_rejected);
}

test "seeded malformed/truncated coinbase fuzzing fails closed without panic" {
    var prng = std.Random.DefaultPrng.init(0x4250_7631);
    const rng = prng.random();
    const real = try block.Parsed.parse(@embedFile(
        "../../testdata/mainnet/main-3543406.bin",
    ), .mainnet);
    var work: bp.PathWorkspace = undefined;
    const valid_cb = (try bp.coinbase_paths(&real, &work)).coinbase;
    var scratch: [512]u8 = undefined;
    assert(valid_cb.len <= scratch.len);

    for (0..64) |_| {
        const cut = rng.intRangeLessThan(usize, 0, valid_cb.len);
        _ = bp.decode_coinbase(valid_cb[0..cut]) catch {};
    }
    for (0..64) |_| {
        @memcpy(scratch[0..valid_cb.len], valid_cb);
        const pos = rng.intRangeLessThan(usize, 0, valid_cb.len);
        scratch[pos] ^= rng.intRangeAtMost(u8, 1, 255);
        _ = bp.decode_coinbase(scratch[0..valid_cb.len]) catch {};
    }
}
