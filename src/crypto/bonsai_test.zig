//! Comprehensive verification tests for `src/crypto/bonsai.zig`.
//!
//! Test vector provenance:
//! - `src/testdata/pq/bonsai-kat.bin` (SHA-256
//!   `49a3d5b25ba1ca974d4edbec8cdd78513d28cd56abb6217045ffd15ad0e7f78e`) packs the 15 unique
//!   cryptographic test cases verbatim from upstream `zpq-blake2-160` v0.4.0-rc.2
//!   (Apache-2.0 License, https://github.com/valargroup/bonsai, commit
//!   `58258f1a40850bf6ea13460efb8d23a585e2f358`, `vectors/kat.json` SHA-256
//!   `bb02e4dad232f9777e3392e10943673b91093786bf6fb3a495fcaf233eff5b1c`).
//!   The remaining 18 negative cases of `vectors/kat.json` are reproduced verbatim by exact
//!   deterministic transforms below, covering all 33 / 33 upstream KAT cases.
//! - ZIP 273 worked example commitment & single-key body from draft `../zips/zips/zip-0273.md`
//!   (MIT License) and `zcash_transparent/src/pq/output/tests.rs` (MIT / Apache-2.0).
//! - Real Mainnet block/transaction corpus loaded at runtime in tests only via
//!   `src/audit/reference.zig` from `fixtures/nu7.zref`.

const std = @import("std");
const assert = std.debug.assert;
const builtin = @import("builtin");
const Sha256 = std.crypto.hash.sha2.Sha256;
const bonsai = @import("bonsai.zig");
const c = @import("../common/root.zig").codec;
const block = @import("../consensus/root.zig").block;
const tx = @import("../chain/root.zig").transaction;
const digest = @import("../chain/root.zig").digest;
const reference = @import("../testing/root.zig").reference;
const v7 = @import("../chain/root.zig").v7;

const kat_blob = @embedFile("../testdata/pq/bonsai-kat.bin");
const kat_blob_sha256_hex =
    "49a3d5b25ba1ca974d4edbec8cdd78513d28cd56abb6217045ffd15ad0e7f78e";
const sig_130_sha256_hex =
    "bd44ef50c0e06159e4bcbc6f76ffb6d3d98a17fe4806b2c0455e5bdf47d1b616";
const pk_fixture_hex =
    "c7dafd90b356690c2fc2e5f89bbe5174172acde07a43fca7707acc43382bdc05806b20424cc28f12";
const zip273_worked_commitment_hex =
    "17dd8d3d7131697cd5ed50ee385fa59086385a1ae1297a4c4f90edd7b0608ac2";
const op_1_commitment_hex =
    "eeaeb30a2619a4cd19ad1a56f558fbde141e37dce05ca6bac3606ea68545f552";

const kat_case_count: u32 = 15;

const KatCase = struct {
    valid: bool,
    err_code: u8,
    name: []const u8,
    pk: []const u8,
    msg: []const u8,
    ctx: []const u8,
    sig: []const u8,
};

fn parse_kat_cases() [kat_case_count]KatCase {
    assert(kat_blob.len >= 8);
    assert(std.mem.eql(u8, kat_blob[0..4], "ZKBN"));
    assert(std.mem.readInt(u16, kat_blob[4..6], .little) == 1);
    assert(std.mem.readInt(u16, kat_blob[6..8], .little) == kat_case_count);

    var cases: [kat_case_count]KatCase = undefined;
    var pos: u32 = 8;
    var idx: u32 = 0;
    while (idx < kat_case_count) : (idx += 1) {
        const hdr = kat_blob[pos..][0..12];
        pos += 12;
        const valid = hdr[0] == 1;
        const err_code = hdr[1];
        const name_len: u32 = hdr[2];
        assert(hdr[3] == 0);
        const pk_len: u32 = std.mem.readInt(u16, hdr[4..6], .little);
        const msg_len: u32 = std.mem.readInt(u16, hdr[6..8], .little);
        const ctx_len: u32 = std.mem.readInt(u16, hdr[8..10], .little);
        const sig_len: u32 = std.mem.readInt(u16, hdr[10..12], .little);

        const name = kat_blob[pos..][0..name_len];
        pos += name_len;
        const pk = kat_blob[pos..][0..pk_len];
        pos += pk_len;
        const msg = kat_blob[pos..][0..msg_len];
        pos += msg_len;
        const ctx = kat_blob[pos..][0..ctx_len];
        pos += ctx_len;
        const sig = kat_blob[pos..][0..sig_len];
        pos += sig_len;

        cases[idx] = .{
            .valid = valid,
            .err_code = err_code,
            .name = name,
            .pk = pk,
            .msg = msg,
            .ctx = ctx,
            .sig = sig,
        };
    }
    assert(pos == kat_blob.len);
    return cases;
}

fn find_case(cases: *const [kat_case_count]KatCase, name: []const u8) KatCase {
    assert(name.len > 0);
    for (cases) |tc| {
        if (std.mem.eql(u8, tc.name, name)) return tc;
    }
    unreachable;
}

fn hex_to_array(comptime n: u32, hex: *const [2 * n]u8) [n]u8 {
    comptime assert(n > 0);
    var out: [n]u8 = undefined;
    const res = std.fmt.hexToBytes(&out, hex) catch unreachable;
    assert(res.len == n);
    return out;
}

fn expect_crypto_fail(res: bonsai.Error!void) !void {
    try std.testing.expectError(
        if (res) |_| error.UnexpectedSuccess else |err| switch (err) {
            error.InvalidWotsDigits, error.RootMismatch => err,
            else => error.UnexpectedErrorKind,
        },
        res,
    );
}

test "kat fixture integrity matches upstream SHA-256 and pk.bin / 130.sig provenance" {
    var blob_hash: [32]u8 = undefined;
    Sha256.hash(kat_blob, &blob_hash, .{});
    try std.testing.expectEqual(hex_to_array(32, kat_blob_sha256_hex), blob_hash);

    const cases = parse_kat_cases();
    const c130 = find_case(&cases, "fixture-key-message-130");
    try std.testing.expectEqual(@as(usize, bonsai.public_key_bytes), c130.pk.len);
    try std.testing.expectEqual(@as(usize, bonsai.signature_bytes), c130.sig.len);
    try std.testing.expectEqualSlices(u8, &hex_to_array(40, pk_fixture_hex), c130.pk);

    var sig_hash: [32]u8 = undefined;
    Sha256.hash(c130.sig, &sig_hash, .{});
    try std.testing.expectEqual(hex_to_array(32, sig_130_sha256_hex), sig_hash);
}

test "all 15 embedded official zpq-blake2-160 0.4.0-rc.2 KAT cases (8 valid, 7 crafted invalid)" {
    const cases = parse_kat_cases();
    var valid_count: u32 = 0;
    var wots_reject_count: u32 = 0;
    var other_reject_count: u32 = 0;

    for (cases) |tc| {
        const res = bonsai.verify_slices(tc.pk, tc.msg, tc.ctx, tc.sig);
        if (tc.valid) {
            try res;
            try bonsai.verify(
                tc.pk[0..bonsai.public_key_bytes].*,
                tc.msg,
                tc.ctx,
                tc.sig[0..bonsai.signature_bytes],
            );
            valid_count += 1;
        } else if (tc.err_code == 1) {
            // All 6 digit-sum-wrong-in-layer-{0,1,2} and high-bit-{bottom,middle,top}
            // vectors recover the valid root and MUST fail specifically on WOTS+C digits.
            try std.testing.expectError(error.InvalidWotsDigits, res);
            wots_reject_count += 1;
        } else {
            try expect_crypto_fail(res);
            other_reject_count += 1;
        }
    }
    try std.testing.expectEqual(@as(u32, 8), valid_count);
    try std.testing.expectEqual(@as(u32, 6), wots_reject_count);
    try std.testing.expectEqual(@as(u32, 1), other_reject_count);

    // Explicitly verify non-minimal counter acceptance: same pk/msg/ctx, distinct layer-0 counter.
    const c_min = find_case(&cases, "32-byte-message");
    const c_alt = find_case(&cases, "second-counter-in-layer-0");
    try std.testing.expectEqualSlices(u8, c_min.pk, c_alt.pk);
    try std.testing.expectEqualSlices(u8, c_min.msg, c_alt.msg);
    try std.testing.expectEqualSlices(u8, c_min.ctx, c_alt.ctx);
    try std.testing.expect(!std.mem.eql(u8, c_min.sig[3_980..3_984], c_alt.sig[3_980..3_984]));
}

test "official kat.json negative signature and message cases (cases 13..22)" {
    const cases = parse_kat_cases();
    const b32 = find_case(&cases, "32-byte-message");

    // 7 single-bit signature mutations from kat.json cases 13..19.
    const sig_flips = [_]u32{ 0, 20, 40, 3_983, 3_984, 5_044, 7_811 };
    var sig_mut: [bonsai.signature_bytes]u8 = undefined;
    for (sig_flips) |offset| {
        @memcpy(&sig_mut, b32.sig);
        sig_mut[offset] ^= 1;
        const res = bonsai.verify_slices(b32.pk, b32.msg, b32.ctx, &sig_mut);
        if (offset == 7_811) {
            // Last byte is top-layer pruned sibling: WOTS checks pass, root MUST mismatch.
            try std.testing.expectError(error.RootMismatch, res);
        } else {
            try expect_crypto_fail(res);
        }
    }
    // Top-layer WOTS chain & top-layer path mutations always pass all digit checks -> RootMismatch.
    for ([_]u32{ 6_432, 7_492, 7_811 }) |offset| {
        @memcpy(&sig_mut, b32.sig);
        sig_mut[offset] ^= 1;
        try std.testing.expectError(
            error.RootMismatch,
            bonsai.verify_slices(b32.pk, b32.msg, b32.ctx, &sig_mut),
        );
    }

    // message-changed (case 20).
    var msg_mut: [32]u8 = b32.msg[0..32].*;
    msg_mut[31] ^= 1;
    try expect_crypto_fail(bonsai.verify_slices(b32.pk, &msg_mut, b32.ctx, b32.sig));

    // signature-one-byte-short / long (cases 21..22).
    try std.testing.expectError(
        error.InvalidSignatureLength,
        bonsai.verify_slices(b32.pk, b32.msg, b32.ctx, b32.sig[0 .. bonsai.signature_bytes - 1]),
    );
    var sig_long: [bonsai.signature_bytes + 1]u8 = undefined;
    @memcpy(sig_long[0..bonsai.signature_bytes], b32.sig);
    sig_long[bonsai.signature_bytes] = 0;
    try std.testing.expectError(
        error.InvalidSignatureLength,
        bonsai.verify_slices(b32.pk, b32.msg, b32.ctx, &sig_long),
    );
}

test "official kat.json negative key and context cases (cases 23..30)" {
    const cases = parse_kat_cases();
    const b32 = find_case(&cases, "32-byte-message");
    const bctx = find_case(&cases, "32-byte-message-with-context");
    const blong = find_case(&cases, "longest-context");
    const bzero = find_case(&cases, "long-message");

    // public-seed-changed, public-root-changed, public-key-one-byte-short, another-key (23..26).
    // Note: PK (both seed and root) enters stage-1 H_msg, so mutating pk_root changes the digest.
    var pk_mut: [bonsai.public_key_bytes]u8 = b32.pk[0..bonsai.public_key_bytes].*;
    pk_mut[0] ^= 1;
    try expect_crypto_fail(bonsai.verify_slices(&pk_mut, b32.msg, b32.ctx, b32.sig));
    pk_mut = b32.pk[0..bonsai.public_key_bytes].*;
    pk_mut[39] ^= 1;
    try expect_crypto_fail(bonsai.verify_slices(&pk_mut, b32.msg, b32.ctx, b32.sig));
    try std.testing.expectError(
        error.InvalidPublicKeyLength,
        bonsai.verify_slices(b32.pk[0..39], b32.msg, b32.ctx, b32.sig),
    );
    try expect_crypto_fail(bonsai.verify_slices(bzero.pk, b32.msg, b32.ctx, b32.sig));

    // context-added, context-dropped, context-moved-into-message, context-too-long (27..30).
    try expect_crypto_fail(bonsai.verify_slices(b32.pk, b32.msg, "\x00", b32.sig));
    try expect_crypto_fail(bonsai.verify_slices(bctx.pk, bctx.msg, "", bctx.sig));
    var moved: [47]u8 = undefined;
    @memcpy(moved[0..15], bctx.ctx);
    @memcpy(moved[15..47], bctx.msg);
    try expect_crypto_fail(bonsai.verify_slices(bctx.pk, &moved, "", bctx.sig));
    var ctx_256: [256]u8 = undefined;
    @memcpy(ctx_256[0..255], blong.ctx);
    ctx_256[255] = 0;
    try std.testing.expectError(
        error.ContextTooLong,
        bonsai.verify_slices(blong.pk, blong.msg, &ctx_256, blong.sig),
    );
}

test "length, context, message, and body size boundaries fail closed" {
    const cases = parse_kat_cases();
    const c130 = find_case(&cases, "fixture-key-message-130");

    var pk_long: [64]u8 = @splat(0);
    @memcpy(pk_long[0..bonsai.public_key_bytes], c130.pk);
    for ([_]u32{ 0, 1, 19, 20, 39, 41, 64 }) |len| {
        try std.testing.expectError(
            error.InvalidPublicKeyLength,
            bonsai.verify_slices(pk_long[0..len], c130.msg, c130.ctx, c130.sig),
        );
    }

    var sig_long: [8_000]u8 = @splat(0);
    @memcpy(sig_long[0..bonsai.signature_bytes], c130.sig);
    for ([_]u32{ 0, 1, 20, 3_980, 7_811, 7_813, 8_000 }) |len| {
        try std.testing.expectError(
            error.InvalidSignatureLength,
            bonsai.verify_slices(c130.pk, c130.msg, c130.ctx, sig_long[0..len]),
        );
    }

    const ctx_over = [_]u8{0x55} ** (bonsai.max_context_bytes + 1);
    try std.testing.expectError(
        error.ContextTooLong,
        bonsai.verify(
            c130.pk[0..bonsai.public_key_bytes].*,
            c130.msg,
            &ctx_over,
            c130.sig[0..bonsai.signature_bytes],
        ),
    );

    const big_msg = try std.testing.allocator.alloc(u8, bonsai.max_message_bytes + 1);
    defer std.testing.allocator.free(big_msg);
    @memset(big_msg, 0xa5);
    try std.testing.expectError(
        error.MessageTooLong,
        bonsai.verify_slices(c130.pk, big_msg, "", c130.sig),
    );
    // Exact max_message_bytes is accepted by bounds check and fails cryptographically.
    try expect_crypto_fail(
        bonsai.verify_slices(c130.pk, big_msg[0..bonsai.max_message_bytes], "", c130.sig),
    );

    const max_body = try std.testing.allocator.alloc(u8, bonsai.max_body_bytes + 1);
    defer std.testing.allocator.free(max_body);
    @memset(max_body, 0x51);
    _ = try bonsai.body_commitment(max_body[0..bonsai.max_body_bytes]);
    try std.testing.expectError(error.BodyTooLong, bonsai.body_commitment(max_body));
}

test "single-bit mutation sweep across key, message, and signature bytes rejects all" {
    const cases = parse_kat_cases();
    const c130 = find_case(&cases, "fixture-key-message-130");
    const pk: [bonsai.public_key_bytes]u8 = c130.pk[0..bonsai.public_key_bytes].*;
    const sig: [bonsai.signature_bytes]u8 = c130.sig[0..bonsai.signature_bytes].*;

    // Flip one bit in every public key byte (all 40).
    var pk_pos: u32 = 0;
    while (pk_pos < bonsai.public_key_bytes) : (pk_pos += 1) {
        var pk_mut = pk;
        pk_mut[pk_pos] ^= @as(u8, 1) << @intCast(pk_pos & 7);
        try expect_crypto_fail(bonsai.verify(pk_mut, c130.msg, "", &sig));
    }

    // Flip one bit in every message byte (all 36).
    var msg_pos: u32 = 0;
    while (msg_pos < c130.msg.len) : (msg_pos += 1) {
        var msg_mut: [36]u8 = c130.msg[0..36].*;
        msg_mut[msg_pos] ^= @as(u8, 1) << @intCast(msg_pos & 7);
        try expect_crypto_fail(bonsai.verify(pk, &msg_mut, "", &sig));
    }

    // Full 7,812-byte signature sweep in optimized builds; dense stride in Debug to stay crisp.
    const stride: u32 = if (builtin.mode == .Debug) 19 else 1;
    var sig_mut = sig;
    var sig_pos: u32 = 0;
    while (sig_pos < bonsai.signature_bytes) : (sig_pos += stride) {
        const mask: u8 = @as(u8, 1) << @intCast(sig_pos & 7);
        sig_mut[sig_pos] ^= mask;
        try expect_crypto_fail(bonsai.verify(pk, c130.msg, "", &sig_mut));
        sig_mut[sig_pos] ^= mask;
    }
    // Always hit exact boundary bytes even under Debug stride.
    for ([_]u32{ 0, 19, 20, 3_979, 3_980, 5_043, 5_044, 6_427, 6_428, 7_491, 7_811 }) |pos| {
        sig_mut[pos] ^= 0x80;
        try expect_crypto_fail(bonsai.verify(pk, c130.msg, "", &sig_mut));
        sig_mut[pos] ^= 0x80;
    }
    try bonsai.verify(pk, c130.msg, "", &sig_mut);
}

test "ZIP 273 worked example, OP_1 commitment, check_budget, and v7 PQ sighash integration" {
    const pk = hex_to_array(40, pk_fixture_hex);
    const body = bonsai.single_key_body(pk);
    try std.testing.expectEqual(@as(u8, 0x28), body[0]);
    try std.testing.expectEqualSlices(u8, &pk, body[1..41]);
    try std.testing.expectEqual(bonsai.op_checkpqsig, body[41]);

    const commit = bonsai.single_key_commitment(pk);
    try std.testing.expectEqual(hex_to_array(32, zip273_worked_commitment_hex), commit);
    try std.testing.expectEqual(commit, try bonsai.body_commitment(&body));

    const op1_commit = try bonsai.body_commitment(&[_]u8{0x51});
    try std.testing.expectEqual(hex_to_array(32, op_1_commitment_hex), op1_commit);

    try std.testing.expect(bonsai.is_supported_output(v7.pq_format_0, v7.pq_scheme_bonsai));
    try std.testing.expect(!bonsai.is_supported_output(0, 0));
    try std.testing.expect(!bonsai.is_supported_output(0, 2));
    try std.testing.expect(!bonsai.is_supported_output(1, 1));

    try std.testing.expectEqual(@as(u32, 0), bonsai.check_budget(0));
    try std.testing.expectEqual(@as(u32, 0), bonsai.check_budget(7_811));
    try std.testing.expectEqual(@as(u32, 1), bonsai.check_budget(7_812));
    try std.testing.expectEqual(@as(u32, 1), bonsai.check_budget(7_858));
    try std.testing.expectEqual(@as(u32, 1), bonsai.check_budget(15_623));
    try std.testing.expectEqual(@as(u32, 2), bonsai.check_budget(15_624));
    try std.testing.expectEqual(@as(u32, 19), bonsai.check_budget(156_239));
    try std.testing.expectEqual(@as(u32, 20), bonsai.check_budget(156_240));
    try std.testing.expectEqual(@as(u32, 20), bonsai.check_budget(v7.max_pq_input_script));
    try std.testing.expectEqual(@as(u32, 20), bonsai.check_budget(0xffff_ffff));

    // Official v7 PQ-only transaction vector from ZIP 248 / ZIP 273 test suite (v7_test.zig).
    const pq_only_hex =
        "0700008020a387879230e14264000000020000f40100000000000005000cfeffffffffffff010000" ++
        "ac000002020202020202020202020202020202020202020202020202020202020202020205000000" ++
        "feffffff030303030303030303030303030303030303030303030303030303030303030301000000" ++
        "00000000029001000000000000000111111111111111111111111111111111111111111111111111" ++
        "11111111111111580200000000000000012222222222222222222222222222222222222222222222" ++
        "222222222222222222b6c62d000100000d01000502aabb01510100020151";
    var tx_buf: [pq_only_hex.len / 2]u8 = undefined;
    const tx_bytes = try std.fmt.hexToBytes(&tx_buf, pq_only_hex);
    const view = try v7.decode(tx_bytes);
    try v7.check_nu8(&view);
    var out_i: u32 = 0;
    while (out_i < view.transparent.pq_output_count) : (out_i += 1) {
        const out = view.transparent.pq_output(out_i);
        try std.testing.expect(bonsai.is_supported_output(out.format, out.scheme));
    }

    const pq_spent = [_]v7.PqSpent{
        .{ .value = 700, .format = 0, .scheme = 1, .commitment = commit },
        .{ .value = 800, .format = 0, .scheme = 1, .commitment = op1_commit },
    };
    const prefix = try v7.sighash_prefix(&view, &.{}, &pq_spent);
    const sighash0 = try v7.sighash_pq(&prefix, &view, 0, pq_spent[0]);

    const cases = parse_kat_cases();
    const c130 = find_case(&cases, "fixture-key-message-130");
    // Fixture signature (empty context, 130.msg) must fail under ZIP 273 "ZcashT" + v7 sighash.
    try expect_crypto_fail(bonsai.verify_transparent(&pk, sighash0, c130.sig));
    // Also verify 32-byte-message signature (empty context) fails under verify_transparent.
    const b32 = find_case(&cases, "32-byte-message");
    try expect_crypto_fail(bonsai.verify_transparent(b32.pk, b32.msg[0..32].*, b32.sig));
}

test "runtime nu7.zref corpus confirms zero pre-NU8 v7/PQ txs and rejects fixture sigs on txids" {
    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size + 1,
    );
    defer std.testing.allocator.free(data);

    const cases = parse_kat_cases();
    const c130 = find_case(&cases, "fixture-key-message-130");

    var reader = try reference.Reader.init(data);
    var blocks_seen: u32 = 0;
    var txs_seen: u32 = 0;
    var v7_seen: u32 = 0;
    var neg_checks: u32 = 0;

    while (blocks_seen < reference.count) : (blocks_seen += 1) {
        const rec = try reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tx_reader = try c.Reader.init(parsed.transactions);
        var tx_i: u32 = 0;
        while (tx_i < parsed.count) : (tx_i += 1) {
            if (v7.is_v7_prefix(&tx_reader)) v7_seen += 1;
            const parsed_tx = try tx.Tx.read(&tx_reader);
            if (neg_checks < 24 and (txs_seen % 32) == 0) {
                const ids = digest.ids(&parsed_tx);
                try expect_crypto_fail(bonsai.verify_transparent(c130.pk, ids.txid, c130.sig));
                neg_checks += 1;
            }
            txs_seen += 1;
        }
        try std.testing.expectEqual(@as(u32, 0), tx_reader.left());
    }
    try std.testing.expectEqual(@as(u32, reference.count), blocks_seen);
    try std.testing.expect(txs_seen >= reference.count);
    try std.testing.expectEqual(@as(u32, 0), v7_seen);
    try std.testing.expectEqual(@as(u32, 24), neg_checks);
}

test "deterministic seeded property tests: random malformed inputs and all-KAT random mutations" {
    var prng = std.Random.DefaultPrng.init(0x5a50_5142_3253_4231);
    const rng = prng.random();

    // 1. Random arbitrary keys, signatures, messages, and contexts always fail deterministically.
    var pk: [bonsai.public_key_bytes]u8 = undefined;
    var sig: [bonsai.signature_bytes]u8 = undefined;
    var msg_buf: [512]u8 = undefined;
    var ctx_buf: [256]u8 = undefined;
    var trial: u32 = 0;
    while (trial < 64) : (trial += 1) {
        rng.bytes(&pk);
        rng.bytes(&sig);
        const msg_len = rng.uintLessThan(u32, 513);
        const ctx_len = rng.uintLessThan(u32, 256);
        rng.bytes(msg_buf[0..msg_len]);
        rng.bytes(ctx_buf[0..ctx_len]);

        const sig_snapshot = sig;
        const r1 = bonsai.verify(pk, msg_buf[0..msg_len], ctx_buf[0..ctx_len], &sig);
        const r2 = bonsai.verify(pk, msg_buf[0..msg_len], ctx_buf[0..ctx_len], &sig);
        try expect_crypto_fail(r1);
        try std.testing.expectEqual(r1, r2);
        try std.testing.expectEqualSlices(u8, &sig_snapshot, &sig);
    }

    // 2. Random malformed slice lengths always fail with exact encoding/limit errors.
    var len_trial: u32 = 0;
    while (len_trial < 64) : (len_trial += 1) {
        const bad_pk_len = rng.uintLessThan(u32, bonsai.public_key_bytes);
        try std.testing.expectError(
            error.InvalidPublicKeyLength,
            bonsai.verify_slices(pk[0..bad_pk_len], msg_buf[0..16], "", &sig),
        );
        const bad_sig_len = rng.uintLessThan(u32, bonsai.signature_bytes);
        try std.testing.expectError(
            error.InvalidSignatureLength,
            bonsai.verify_slices(&pk, msg_buf[0..16], "", sig[0..bad_sig_len]),
        );
    }

    // 3. Random mutations across all 8 valid KAT cases always fail closed.
    const cases = parse_kat_cases();
    for (cases) |tc| {
        if (!tc.valid) continue;
        var mut_trial: u32 = 0;
        while (mut_trial < 8) : (mut_trial += 1) {
            var mut_sig: [bonsai.signature_bytes]u8 = tc.sig[0..bonsai.signature_bytes].*;
            const pos = rng.uintLessThan(u32, bonsai.signature_bytes);
            const bit = @as(u8, 1) << rng.int(u3);
            mut_sig[pos] ^= bit;
            try expect_crypto_fail(bonsai.verify_slices(tc.pk, tc.msg, tc.ctx, &mut_sig));
        }
    }
}
