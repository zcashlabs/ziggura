//! Structural block framing, header parsing, transaction decoding (v1..v6 and NU8 v7),
//! Merkle / authorization commitment roots, and structural sigop / shielded budget checks.
//!
//! Structural inspection never authorizes publication. A caller must separately validate
//! chain context, proof of work, UTXO resolution, scripts, proofs, balances, and commitments.
//!
//! Protocol specifications and provenance:
//! - Zcash Protocol Specification §7.1, §7.5, §7.6 (MIT license): block header layout,
//!   Equihash solution sizes (36B regtest, 1344B mainnet/testnet), Merkle root, and
//!   ZIP 244 `ZcashBlockCommit` / `ZcashAuthDatHash` trees.
//! - Draft ZIP 248 (v7 transactions & auth digest), ZIP 273 (PQ transparent input script
//!   structure and PQ sigops), and ZIP 280 (NU8 branch `0x42e13092`).
//! - Uses cycle-free `block_transaction.zig` (zero-copy bridge to `v7_bridge.LedgerTx`) so
//!   `pools.zig -> block.zig` stays strictly acyclic with zero heap allocation.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const merkle = @import("../chain/root.zig").merkle;
const rules = @import("../chain/root.zig").rules;
const sigops = @import("transparent/sigops.zig");
const block_tx = @import("block_transaction.zig");

pub const Error = block_tx.Error || error{
    BadHeaderVersion,
    WrongSolution,
    EmptyBlock,
    WrongGenesis,
    WrongParent,
    WrongMerkleRoot,
    WrongCommitment,
    WrongId,
};

pub const Context = struct {
    network: rules.Network,
    height: u32,
};

pub fn genesis(network: rules.Network) []const u8 {
    const bytes: []const u8 = switch (network) {
        .mainnet => @embedFile("../testdata/mainnet/main-0.bin"),
        .testnet => @embedFile("../testdata/testnet/test-0.bin"),
        .regtest => @embedFile("../testdata/regtest/regtest-0.bin"),
    };
    assert(bytes.len > 140);
    assert(bytes.len <= c.max_block);
    return bytes;
}

pub const Header = struct {
    raw: []const u8,
    hash: c.Hash,
    parent: c.Hash,
    merkle_root: c.Hash,
    commitment: c.Hash,
    time: u32,
    bits: u32,
    solution: []const u8,

    pub fn read(r: *c.Reader, network: rules.Network) Error!Header {
        const start = r.pos;
        errdefer r.pos = start;
        if (try r.int(i32) < 4) return error.BadHeaderVersion;
        const parent = try r.fixed(32);
        const root = try r.fixed(32);
        const commitment = try r.fixed(32);
        const time = try r.int(u32);
        const bits = try r.int(u32);
        _ = try r.take(32);
        assert(r.pos - start == 140);
        const solution = try r.vector(1);
        const expected: u32 = if (network == .regtest) 36 else 1344;
        if (solution.len != expected) return error.WrongSolution;
        const raw = r.span(start);
        assert(raw.len == 140 + c.compact_len(solution.len) + solution.len);
        return .{
            .raw = raw,
            .hash = c.sha256d(raw),
            .parent = parent.*,
            .merkle_root = root.*,
            .commitment = commitment.*,
            .time = time,
            .bits = bits,
            .solution = solution,
        };
    }
};

pub const Parsed = struct {
    header: Header,
    count: u32,
    transactions: []const u8,

    pub fn parse(bytes: []const u8, network: rules.Network) Error!Parsed {
        if (bytes.len > c.max_block) return error.Limit;
        var r = try c.Reader.init(bytes);
        const header = try Header.read(&r, network);
        const count = try r.count(10);
        if (count == 0) return error.EmptyBlock;
        assert(count <= c.max_block / 10);
        assert(r.pos > header.raw.len);
        return .{ .header = header, .count = count, .transactions = bytes[r.pos..] };
    }

    /// Inspects the block using the network's public activation schedule (`rules.epoch`).
    pub fn inspect(self: *const Parsed, context: Context) Error!Report {
        assert(self.count >= 1);
        assert(self.count <= c.max_block / 10);
        return self.inspect_active(context, rules.epoch(context.network, context.height));
    }

    /// Inspects the block under an explicit `active` epoch (supporting modern regtest
    /// profiles as well as public mainnet/testnet NU8 blocks with typed v7 transactions).
    pub fn inspect_active(
        self: *const Parsed,
        context: Context,
        active: rules.Epoch,
    ) Error!Report {
        assert(self.count >= 1);
        assert(self.count <= c.max_block / 10);
        var r = try c.Reader.init(self.transactions);
        var effects: merkle.Tree = .{ .kind = .transactions };
        var auth: merkle.Tree = .{ .kind = .authorizations };
        var report = Report{};
        for (0..self.count) |i| {
            const t = try block_tx.BlockTx.read_for_epoch(&r, active);
            try t.check_context(active, context.height, self.header.time, i == 0);
            try t.charge_shielded_budget(&report.budget, active);
            _ = try t.charge_structural_sigops(&report.sigops);
            const ids = t.ids();
            try effects.push(ids.txid);
            try auth.push(ids.auth);
            accumulate_report(&report, &t);
        }
        if (r.left() != 0) return error.TrailingData;
        if (!std.mem.eql(u8, &effects.root(), &self.header.merkle_root)) {
            return error.WrongMerkleRoot;
        }
        assert(effects.count == auth.count);
        assert(effects.count == self.count);
        report.auth_root = auth.root();
        return report;
    }
};

fn accumulate_report(report: *Report, t: *const block_tx.BlockTx) void {
    const ins = t.total_input_count();
    const outs = t.total_output_count();
    const pq_ins = t.pq_input_count();
    const pq_outs = t.pq_output_count();
    assert(pq_ins <= ins);
    assert(pq_outs <= outs);
    report.inputs += ins;
    report.outputs += outs;
    report.pq_inputs += pq_ins;
    report.pq_outputs += pq_outs;
    report.v7_tx += @intFromBool(t.is_v7());
    report.sapling_tx += @intFromBool(t.has_sapling());
    report.sapling_outputs += t.standard_tx().sapling.output_count;
    report.orchard_tx += @intFromBool(t.has_orchard());
    report.ironwood_tx += @intFromBool(t.has_ironwood());
}

pub const Report = struct {
    inputs: u32 = 0,
    outputs: u32 = 0,
    pq_inputs: u32 = 0,
    pq_outputs: u32 = 0,
    v7_tx: u32 = 0,
    sapling_tx: u32 = 0,
    sapling_outputs: u32 = 0,
    orchard_tx: u32 = 0,
    ironwood_tx: u32 = 0,
    sigops: sigops.Budget = .{},
    budget: rules.Budget = .{},
    auth_root: c.Hash = c.zero,

    pub fn check_commitment(
        self: *const Report,
        header: *const Header,
        history: c.Hash,
    ) Error!void {
        assert(self.inputs != 0 or self.v7_tx != 0);
        assert(header.raw.len >= 140);
        const expected = c.digest("ZcashBlockCommit", .{ &history, &self.auth_root, &c.zero });
        if (!std.mem.eql(u8, &expected, &header.commitment)) return error.WrongCommitment;
    }
};

pub fn inspect(bytes: []const u8, context: Context) Error!Report {
    const active = rules.epoch(context.network, context.height);
    const report = try inspect_active(bytes, context, active);
    assert(report.inputs > 0 or report.v7_tx > 0);
    assert(report.sapling_tx <= c.max_block / 10);
    return report;
}

pub fn inspect_active(bytes: []const u8, context: Context, active: rules.Epoch) Error!Report {
    if (context.height == 0 and !std.mem.eql(u8, bytes, genesis(context.network))) {
        return error.WrongGenesis;
    }
    const block = try Parsed.parse(bytes, context.network);
    const report = try block.inspect_active(context, active);
    assert(report.inputs > 0 or report.v7_tx > 0);
    assert(report.sapling_tx <= block.count);
    return report;
}

// -----------------------------------------------------------------------------
// Tests (historical mainnet, modern regtest v6/v7, testnet NU8 mixed/PQ, nu7.zref)
// -----------------------------------------------------------------------------

const v7 = @import("../chain/root.zig").v7;
const bonsai = @import("../crypto/root.zig").bonsai;
const script = @import("transparent/script.zig");

fn test_build_block(
    out: []u8,
    network: rules.Network,
    parent: c.Hash,
    history_root: c.Hash,
    time: u32,
    tx_slices: []const []const u8,
) ![]const u8 {
    assert(tx_slices.len >= 1);
    var effects: merkle.Tree = .{ .kind = .transactions };
    var auth: merkle.Tree = .{ .kind = .authorizations };
    for (tx_slices) |raw| {
        var r = try c.Reader.init(raw);
        const t = try block_tx.BlockTx.read(&r);
        assert(r.left() == 0);
        const ids = t.ids();
        try effects.push(ids.txid);
        try auth.push(ids.auth);
    }
    const mroot = effects.root();
    const aroot = auth.root();
    const commit = c.digest("ZcashBlockCommit", .{ &history_root, &aroot, &c.zero });
    const sol_len: usize = if (network == .regtest) 36 else 1344;

    var w = c.Writer{ .bytes = out };
    try w.int(i32, 4);
    try w.put(&parent);
    try w.put(&mroot);
    try w.put(&commit);
    try w.int(u32, time);
    try w.int(u32, 0x1d00ffff);
    try w.put(&c.zero);
    try w.compact(sol_len);
    for (0..sol_len) |_| try w.int(u8, 0);
    try w.compact(tx_slices.len);
    for (tx_slices) |raw| try w.put(raw);
    assert(w.pos <= out.len);
    return w.written();
}

fn test_v7_coinbase(out: []u8, height: u32, value: u64) ![]const u8 {
    assert(height > 0);
    const p2pkh = [_]u8{
        0x76, 0xa9, 0x14, 1,  2,  3,  4,  5,  6,  7,  8,    9,    10,
        11,   12,   13,   14, 15, 16, 17, 18, 19, 20, 0x88, 0xac,
    };
    var tr_buf: [64]u8 = undefined;
    var tw = c.Writer{ .bytes = &tr_buf };
    try tw.compact(0);
    try tw.compact(1);
    try tw.int(u64, value);
    try tw.compact(p2pkh.len);
    try tw.put(&p2pkh);
    try tw.compact(0);
    try tw.compact(0);
    const tr = tw.written();

    var cb_buf: [64]u8 = undefined;
    var cw = c.Writer{ .bytes = &cb_buf };
    try cw.int(u32, height);
    try cw.int(u64, value);
    try cw.compact(0);
    try cw.compact(0);
    try cw.compact(0);
    const cb = cw.written();

    var w = c.Writer{ .bytes = out };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, v7.nu8_branch_id);
    try w.int(u32, height);
    try w.compact(2);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.int(i64, -@as(i64, @intCast(value)));
    try w.compact(v7.bundle_coinbase);
    try w.compact(0);
    try w.int(i64, @intCast(value));
    try w.compact(2);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.compact(tr.len);
    try w.put(tr);
    try w.compact(v7.bundle_coinbase);
    try w.compact(0);
    try w.compact(cb.len);
    try w.put(cb);
    try w.compact(0);
    assert(w.pos <= out.len);
    return w.written();
}

fn test_v7_pq_spend_tx(out: []u8, pq_script: []const u8, extra_out_checksigs: u32) ![]const u8 {
    assert(pq_script.len <= bonsai.max_input_script_bytes);
    assert(extra_out_checksigs <= 5_000);
    var leg_script_buf: [5_000]u8 = undefined;
    @memset(leg_script_buf[0..extra_out_checksigs], script.Op.checksig);
    const leg_script = leg_script_buf[0..extra_out_checksigs];

    var tr_buf: [6_000]u8 = undefined;
    var tw = c.Writer{ .bytes = &tr_buf };
    try tw.compact(0); // 0 legacy inputs
    try tw.compact(if (extra_out_checksigs > 0) @as(usize, 1) else 0);
    if (extra_out_checksigs > 0) {
        try tw.int(u64, 1_000);
        try tw.compact(leg_script.len);
        try tw.put(leg_script);
    }
    try tw.compact(1); // 1 PQ input
    try tw.put(&c.sha256d("pq-prev"));
    try tw.int(u32, 0);
    try tw.int(u32, 0xffff_ffff);
    try tw.compact(1); // 1 PQ output
    try tw.int(u64, 9_000);
    try tw.int(u8, v7.pq_format_0);
    try tw.int(u8, v7.pq_scheme_bonsai);
    try tw.put(&c.sha256d("pq-commit"));
    try tw.int(u32, 0); // lock_time
    const tr = tw.written();

    var auth_buf: [20_000]u8 = undefined;
    var aw = c.Writer{ .bytes = &auth_buf };
    try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
    try aw.compact(pq_script.len);
    try aw.put(pq_script);
    const tr_auth = aw.written();

    var w = c.Writer{ .bytes = out };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, v7.nu8_branch_id);
    try w.int(u32, 0);
    try w.compact(2);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.int(i64, 1_000);
    try w.compact(v7.bundle_fee);
    try w.compact(0);
    try w.int(i64, -1_000);
    try w.compact(1);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.compact(tr.len);
    try w.put(tr);
    try w.compact(1);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.compact(tr_auth.len);
    try w.put(tr_auth);
    assert(w.pos <= out.len);
    return w.written();
}

fn test_v6_nu8_tx(out: []u8) ![]const u8 {
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0006);
    try w.int(u32, 0xd884_b698);
    try w.int(u32, v7.nu8_branch_id);
    try w.int(u32, 0); // lock_time
    try w.int(u32, 0); // expiry
    try w.compact(1); // 1 legacy input
    try w.put(&c.sha256d("v6-in-nu8"));
    try w.int(u32, 0);
    try w.compact(0); // empty scriptSig
    try w.int(u32, 0xffff_ffff);
    try w.compact(1); // 1 legacy output
    try w.int(i64, 5_000);
    try w.compact(1);
    try w.int(u8, script.Op.checksig);
    try w.compact(0); // sapling spends
    try w.compact(0); // sapling outputs
    try w.compact(0); // orchard actions
    try w.compact(0); // ironwood actions
    assert(w.pos <= out.len);
    assert(w.pos >= 50);
    return w.written();
}

test "three genesis blocks and real historical activation vectors" {
    for ([_]rules.Network{ .mainnet, .testnet, .regtest }) |network| {
        _ = try inspect(genesis(network), .{ .network = network, .height = 0 });
    }
    inline for (.{
        1,       2,       3,       4,       5,       6,       7,       8,
        9,       10,      347500,  419200,  902999,  1046400, 1687106, 1687108,
        1687121, 3543338, 3543405, 3543406, 3543691,
    }) |height| {
        const file = std.fmt.comptimePrint("../testdata/mainnet/main-{d}.bin", .{height});
        _ = inspect(@embedFile(file), .{ .network = .mainnet, .height = height }) catch |err| {
            std.debug.print("height {d}: {s}\n", .{ height, @errorName(err) });
            return err;
        };
    }
}

test "mixed v4 v5 and v6 authorization trees agree with recorded RPC results" {
    const cases = .{
        .{ 3543338, "ea7c8200771b2d1e71970f65478de0a871fa3e880341bae7c560f78c3d731091" },
        .{ 3543405, "e861d567fdf728b5a25f4514e5674295af2ae4a6a0db27d17e4129bc2d154f75" },
        .{ 3543691, "a81c51174f2dba4de1b9f9067b6d383036f9b2f785b95c7f9506439458ef6b11" },
    };
    inline for (cases) |item| {
        const bytes = @embedFile(
            std.fmt.comptimePrint("../testdata/mainnet/main-{d}.bin", .{item[0]}),
        );
        const report = try inspect(bytes, .{ .network = .mainnet, .height = item[0] });
        try std.testing.expectEqual(try c.parse_hash(item[1]), report.auth_root);
    }
}

test "all truncations, suffix bytes, wrong heights, mutations and genesis pin" {
    const bytes = @embedFile("../testdata/mainnet/main-1.bin");
    const context: Context = .{ .network = .mainnet, .height = 1 };
    for (0..bytes.len) |len| {
        if (inspect(bytes[0..len], context)) |_| return error.AcceptedTruncation else |_| {}
    }
    try std.testing.expectError(error.TrailingData, inspect(bytes ++ "!", context));
    try std.testing.expectError(error.CoinbaseHeight, inspect(bytes, .{
        .network = .mainnet,
        .height = 2,
    }));
    var corrupt = bytes.*;
    corrupt[36] ^= 0x80;
    try std.testing.expectError(error.WrongMerkleRoot, inspect(&corrupt, context));
    try std.testing.expectError(error.WrongGenesis, inspect(bytes, .{
        .network = .mainnet,
        .height = 0,
    }));
}

test "modern regtest real v6 and v7 blocks via inspect_active" {
    var empty_v7_auth: c.Hash = undefined;
    _ = try std.fmt.hexToBytes(
        &empty_v7_auth,
        "a5891b683e8e0a1d1ace1b32fda78f7e99d343d5fe9f26cb8489fbe18a0e2291",
    );
    const cases = .{
        .{ "../testdata/regtest/modern-1.bin", @as(u32, 1), rules.Epoch.nu7, false, @as(u32, 0) },
        .{ "../testdata/regtest/modern-2.bin", @as(u32, 2), rules.Epoch.nu7, false, @as(u32, 0) },
        .{ "../testdata/regtest/modern-24.bin", @as(u32, 24), rules.Epoch.nu7, false, @as(u32, 0) },
        .{ "../testdata/regtest/modern-25.bin", @as(u32, 25), rules.Epoch.nu8, true, @as(u32, 0) },
        .{ "../testdata/regtest/modern-26.bin", @as(u32, 26), rules.Epoch.nu8, true, @as(u32, 0) },
        .{
            "../testdata/regtest/modern-shielded-1.bin",
            @as(u32, 1),
            rules.Epoch.nu7,
            false,
            @as(u32, 1),
        },
        .{
            "../testdata/regtest/modern-shielded-2.bin",
            @as(u32, 2),
            rules.Epoch.nu7,
            false,
            @as(u32, 1),
        },
    };
    inline for (cases) |tc| {
        const raw = @embedFile(tc[0]);
        const parsed = try Parsed.parse(raw, .regtest);
        const rep = try parsed.inspect_active(.{ .network = .regtest, .height = tc[1] }, tc[2]);
        try std.testing.expectEqual(@as(u32, if (tc[3]) 1 else 0), rep.v7_tx);
        try std.testing.expectEqual(@as(u32, if (tc[3]) 0 else 1), rep.inputs);
        try std.testing.expectEqual(tc[4], rep.ironwood_tx);
        try std.testing.expectEqual(tc[4], rep.budget.ironwood);
        if (tc[3]) {
            try std.testing.expectEqual(empty_v7_auth, rep.auth_root);
            try std.testing.expectEqual(@as(u32, 1), rep.outputs);
            try std.testing.expectEqual(@as(u32, 1), rep.sigops.used);
        }
    }

    // Wrong-epoch and wrong-height fail closed.
    const p25 = try Parsed.parse(@embedFile("../testdata/regtest/modern-25.bin"), .regtest);
    try std.testing.expectError(
        error.Version,
        p25.inspect_active(.{ .network = .regtest, .height = 25 }, .nu7),
    );
    try std.testing.expectError(
        error.Version,
        p25.inspect(.{ .network = .regtest, .height = 25 }),
    );
    try std.testing.expectError(
        error.CoinbaseRule,
        p25.inspect_active(.{ .network = .regtest, .height = 26 }, .nu8),
    );
    const p24 = try Parsed.parse(@embedFile("../testdata/regtest/modern-24.bin"), .regtest);
    try std.testing.expectError(
        error.Branch,
        p24.inspect_active(.{ .network = .regtest, .height = 24 }, .nu8),
    );
}

test "testnet NU8 type-aware inspect: v7 coinbase, PQ sigops, malformed PQ, and sigop cap" {
    const h: u32 = v7.nu8_testnet_activation;
    try std.testing.expectEqual(rules.Epoch.nu8, rules.epoch(.testnet, h));

    var cb_buf: [256]u8 = undefined;
    const cb = try test_v7_coinbase(&cb_buf, h, 208_333_333);

    // Build a valid ZIP 273 PQ input script carrying 2 Bonsai-sized sig pushes + 2 CHECKPQSIG ops.
    const body = [_]u8{
        bonsai.op_checkpqsig,
        bonsai.op_checkpqsigadd,
        bonsai.op_checkpqsigverify,
    };
    const pq_in_buf = try std.testing.allocator.alloc(u8, 16_000);
    defer std.testing.allocator.free(pq_in_buf);
    var pw = c.Writer{ .bytes = pq_in_buf };
    try pw.int(u8, script.Op.pushdata2);
    try pw.int(u16, bonsai.signature_bytes);
    for (0..bonsai.signature_bytes) |_| try pw.int(u8, 0xaa);
    try pw.int(u8, script.Op.pushdata2);
    try pw.int(u16, bonsai.signature_bytes);
    for (0..bonsai.signature_bytes) |_| try pw.int(u8, 0xbb);
    try pw.int(u8, @intCast(body.len));
    try pw.put(&body);
    const pq_script = pw.written();

    const pq_tx_buf = try std.testing.allocator.alloc(u8, 32_000);
    defer std.testing.allocator.free(pq_tx_buf);
    const pq_tx = try test_v7_pq_spend_tx(pq_tx_buf, pq_script, 0);

    const blk_buf = try std.testing.allocator.alloc(u8, 128_000);
    defer std.testing.allocator.free(blk_buf);
    const hist = c.sha256d("testnet-nu8-hist");
    const blk_raw = try test_build_block(
        blk_buf,
        .testnet,
        c.zero,
        hist,
        1_750_000_000,
        &.{ cb, pq_tx },
    );

    // Public `.testnet` NU8 inspect automatically activates v7 rules and PQ sigops!
    const parsed = try Parsed.parse(blk_raw, .testnet);
    const rep = try inspect(blk_raw, .{ .network = .testnet, .height = h });
    try rep.check_commitment(&parsed.header, hist);
    try std.testing.expectEqual(@as(u32, 2), rep.v7_tx);
    try std.testing.expectEqual(@as(u32, 1), rep.inputs);
    try std.testing.expectEqual(@as(u32, 1), rep.pq_inputs);
    try std.testing.expectEqual(@as(u32, 2), rep.outputs);
    try std.testing.expectEqual(@as(u32, 1), rep.pq_outputs);
    // 1 legacy P2PKH output sigop (coinbase) + min(3 body checks, budget 2) = 3 total!
    try std.testing.expectEqual(@as(u32, 3), rep.sigops.used);

    // Pre-NU8 testnet height (h - 1) rejects the v7 block with error.Version!
    try std.testing.expectError(
        error.Version,
        inspect(blk_raw, .{ .network = .testnet, .height = h - 1 }),
    );

    // Malformed PQ input script (OP_RESERVED) fails closed with PqInputScriptInvalid.
    const bad_pq_tx = try test_v7_pq_spend_tx(pq_tx_buf, &.{script.Op.reserved}, 0);
    const bad_blk = try test_build_block(
        blk_buf,
        .testnet,
        c.zero,
        hist,
        1_750_000_000,
        &.{ cb, bad_pq_tx },
    );
    try std.testing.expectError(
        error.PqInputScriptInvalid,
        inspect(bad_blk, .{ .network = .testnet, .height = h }),
    );

    // Block exceeding MAX_BLOCK_SIGOPS (20,000) via v7 legacy + PQ sigops fails closed.
    const heavy_tx = try test_v7_pq_spend_tx(pq_tx_buf, pq_script, 5_000);
    const heavy_blk = try test_build_block(
        blk_buf,
        .testnet,
        c.zero,
        hist,
        1_750_000_000,
        &.{ cb, heavy_tx, heavy_tx, heavy_tx, heavy_tx },
    );
    try std.testing.expectError(
        error.BlockSigopsExceeded,
        inspect(heavy_blk, .{ .network = .testnet, .height = h }),
    );

    // Mixed v6 + v7 block under .testnet NU8 (coinbase + v6 + v7 Sapling + v7 PQ).
    var v6_buf: [128]u8 = undefined;
    const v6_tx = try test_v6_nu8_tx(&v6_buf);
    const pq_tx_mixed = try test_v7_pq_spend_tx(pq_tx_buf, pq_script, 0);
    const v7_vec2 = @embedFile("../testdata/v7/v7-vec-2.bin"); // 2 Sapling spends (exp=0)
    const mixed_blk = try test_build_block(
        blk_buf,
        .testnet,
        c.zero,
        hist,
        1_750_000_000,
        &.{ cb, v6_tx, v7_vec2, pq_tx_mixed },
    );
    const mixed_rep = try inspect(mixed_blk, .{ .network = .testnet, .height = h });
    try std.testing.expectEqual(@as(u32, 3), mixed_rep.v7_tx);
    try std.testing.expectEqual(@as(u32, 1), mixed_rep.sapling_tx);
    try std.testing.expectEqual(@as(u32, 2), mixed_rep.budget.sapling);
    try std.testing.expectEqual(@as(u32, 1), mixed_rep.pq_inputs);

    // Real v7 shielded Ironwood coinbase vector (`v7-vec-3.bin`, height 3_000_000).
    const v7_vec3 = @embedFile("../testdata/v7/v7-vec-3.bin");
    const iw_cb_blk = try test_build_block(
        blk_buf,
        .regtest,
        c.zero,
        hist,
        1_750_000_000,
        &.{v7_vec3},
    );
    const iw_cb_rep = try inspect_active(
        iw_cb_blk,
        .{ .network = .regtest, .height = 3_000_000 },
        .nu8,
    );
    try std.testing.expectEqual(@as(u32, 1), iw_cb_rep.v7_tx);
    try std.testing.expectEqual(@as(u32, 1), iw_cb_rep.ironwood_tx);
    try std.testing.expectEqual(@as(u32, 2), iw_cb_rep.budget.ironwood);

    // Exceeding NU8 Sapling budget (> 300 Sapling units via 151 x 2-unit v7-vec-2) fails closed.
    var many_txs: [152][]const u8 = undefined;
    many_txs[0] = cb;
    for (1..152) |k| many_txs[k] = v7_vec2;
    const huge_blk = try std.testing.allocator.alloc(u8, c.max_block);
    defer std.testing.allocator.free(huge_blk);
    const over_budget_blk = try test_build_block(
        huge_blk,
        .testnet,
        c.zero,
        hist,
        1_750_000_000,
        &many_txs,
    );
    try std.testing.expectError(
        error.ShieldedBudget,
        inspect(over_budget_blk, .{ .network = .testnet, .height = h }),
    );
}

test "real mainnet fixtures/nu7.zref runtime block inspection parity" {
    const reference = @import("../testing/root.zig").reference;
    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    var ref = try reference.Reader.init(data);
    var checked: u32 = 0;
    for (0..reference.count) |_| {
        const rec = try ref.next();
        const parsed = try Parsed.parse(rec.bytes, .mainnet);
        const rep = try parsed.inspect(.{ .network = .mainnet, .height = rec.height });
        try std.testing.expectEqual(rec.auth, rep.auth_root);
        try rep.check_commitment(&parsed.header, rec.history);
        try std.testing.expectEqual(@as(u32, 0), rep.v7_tx);
        try std.testing.expectEqual(@as(u32, 0), rep.pq_inputs);
        try std.testing.expect(rep.sigops.used <= sigops.max_block);
        checked += 1;
    }
    try std.testing.expectEqual(reference.count, checked);
}
