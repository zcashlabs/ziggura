//! Independent conformance tests for Groth16 (BLS12-381), BCTV14 (BN254), and real mainnet txs.
//!
//! Provenance and license attribution:
//! - `src/testdata/crypto/crypto-extra-txs.bin` (9,607 bytes): 5 public zero-vin Zcash mainnet
//!   shielded
//!   transactions extracted from `../zakura/crates/zakura-test/src/vectors/` (MIT OR Apache-2.0,
//!   public Zcash blockchain data):
//!     1. Block #347,499 tx[5]: V2 Sprout BCTV14 (1 JoinSplit, pre-Overwinter).
//!     2. Block #419,201 tx[8]: V4 Sprout Groth16 (1 JoinSplit, Sapling activation era).
//!     3. Block #419,202 tx[3]: V4 fully-shielded Sapling (1 spend, 2 outputs).
//!     4. Block #653,601 tx[3]: V4 spend-only Sapling (1 spend, 0 outputs, Blossom).
//!     5. Block #903,000 tx[13]: V4 Sprout-to-Sapling migration (1 JoinSplit + 1 Sapling output).
//! - Real modern mainnet blocks (V4-V6 Sapling, Orchard, Ironwood): `fixtures/nu7.zref` loaded at
//!   runtime in tests only via `src/audit/reference.zig`.
//! - Curve/encoding/protocol rules: Zcash Protocol Specification §4.3-§4.5, §5.4.9.1, §5.4.10,
//!   ZIP 216, and `zkcrypto/bls12_381` / `bellman` (MIT OR Apache-2.0).
const std = @import("std");
const assert = std.debug.assert;
const bls12 = @import("../../crypto/root.zig").bls12;
const bn254 = @import("../../crypto/root.zig").bn254;
const jubjub = @import("../../crypto/root.zig").jubjub;
const groth16 = @import("../../consensus/root.zig").groth16;
const bctv14 = @import("../../consensus/root.zig").bctv14;
const sapling_auth = @import("../../consensus/root.zig").sapling_auth;
const orchard_auth = @import("../../consensus/root.zig").orchard_auth;
const authorization = @import("../../consensus/root.zig").authorization;
const transaction = @import("../../chain/root.zig").transaction;
const sighash = @import("../../consensus/root.zig").sighash;
const codec = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const block = @import("../../consensus/root.zig").block;
const reference = @import("../../audit/root.zig").reference;

const extra_txs_bin = @embedFile("../../testdata/crypto/crypto-extra-txs.bin");

const TxRecord = struct {
    height: u32,
    epoch: rules.Epoch,
    bytes: []const u8,
};

fn read_extra_tx(index: u32) TxRecord {
    assert(std.mem.eql(u8, extra_txs_bin[0..4], "ZCTX"));
    const count = std.mem.readInt(u32, extra_txs_bin[4..8], .little);
    assert(index < count);
    const meta = 8 + index * 16;
    const height = std.mem.readInt(u32, extra_txs_bin[meta..][0..4], .little);
    const epoch_id = std.mem.readInt(u32, extra_txs_bin[meta + 4 ..][0..4], .little);
    const off = std.mem.readInt(u32, extra_txs_bin[meta + 8 ..][0..4], .little);
    const len = std.mem.readInt(u32, extra_txs_bin[meta + 12 ..][0..4], .little);
    const epoch: rules.Epoch = switch (epoch_id) {
        1 => .sprout,
        2 => .overwinter,
        3 => .sapling,
        4 => .blossom,
        5 => .heartwood,
        else => unreachable,
    };
    return .{ .height = height, .epoch = epoch, .bytes = extra_txs_bin[off..][0..len] };
}

fn parse_hex(comptime n: u32, comptime hex: *const [n * 2]u8) [n]u8 {
    @setEvalBranchQuota(50_000);
    comptime assert(hex.len == n * 2);
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    assert(out.len == n);
    return out;
}

// --- Tests ---

test "5 real mainnet zero-vin shielded txs pass full authorization (BCTV14, Groth16, RedJubjub)" {
    const work = try std.testing.allocator.create(authorization.Workspace);
    defer std.testing.allocator.destroy(work);
    work.init();

    const expected_heights = [5]u32{ 347499, 419201, 419202, 653601, 903000 };
    var idx: u32 = 0;
    while (idx < 5) : (idx += 1) {
        const rec = read_extra_tx(idx);
        try std.testing.expectEqual(expected_heights[idx], rec.height);
        const parsed = try transaction.Tx.decode(rec.bytes);
        try std.testing.expectEqual(@as(u32, 0), parsed.input_count);
        // Full end-to-end Ed25519 + BCTV14 + Groth16 + RedJubjub SpendAuth + BindingSig!
        try authorization.verify(work, &parsed, rec.epoch);
    }

    // Cross-version fail-closed: V4 Groth16 rejected by BCTV14, V2 BCTV14 rejected by Groth16.
    const tx_v2 = try transaction.Tx.decode(read_extra_tx(0).bytes);
    const tx_v4_js = try transaction.Tx.decode(read_extra_tx(1).bytes);
    try std.testing.expectError(
        error.UnsupportedJoinSplitVersion,
        groth16.verify_sprout(&work.groth_keys, &tx_v2),
    );
    try std.testing.expectError(
        error.UnsupportedJoinSplitVersion,
        bctv14.verify_sprout(&work.bctv_keys, &tx_v4_js),
    );
}

test "Groth16 cross-circuit proof replay fails closed" {
    var keys: groth16.Keys = undefined;
    try keys.init();

    // Real mainnet V4 Sapling tx (block #419,202 tx[3]: 1 spend, 2 outputs).
    const tx_sap = try transaction.Tx.decode(read_extra_tx(2).bytes);
    try groth16.verify_sapling(&keys, &tx_sap);
    const sp = tx_sap.sapling.spends[0..384];
    const out = tx_sap.sapling.outputs[0..948];

    // Cross-circuit proof replay: Sapling Output proof supplied to Spend verifier and vice versa.
    try std.testing.expectError(
        error.InvalidProof,
        groth16.verify_sapling_spend(
            &keys.sapling_spend,
            sp[0..32],
            sp[32..64],
            sp[64..96],
            sp[96..128],
            out[756..948],
        ),
    );
    try std.testing.expectError(
        error.InvalidProof,
        groth16.verify_sapling_output(
            &keys.sapling_output,
            out[0..32],
            out[32..64],
            out[64..96],
            sp[128..320],
        ),
    );
}

test "Groth16 off-subgroup proof points and sign-flipped proof points fail closed" {
    var keys: groth16.Keys = undefined;
    try keys.init();
    const tx_sap = try transaction.Tx.decode(read_extra_tx(2).bytes);
    const sp = tx_sap.sapling.spends[0..384];

    // Off-subgroup proof A (G1 + 3-torsion (0,2)) and C -> rejected as InvalidProofEncoding.
    const t3: bls12.G1Affine = .{
        .x = bls12.Fp.zero,
        .y = bls12.Fp.from_u64(2),
        .infinity = false,
    };
    const bad_g1 = bls12.G1Projective.generator.add_mixed(&t3).to_affine().to_compressed();
    const g1_offsets = [2]u32{ 0, 144 };
    for (g1_offsets) |off| {
        var p_bad = sp[128..320].*;
        @memcpy(p_bad[off..][0..48], &bad_g1);
        try std.testing.expectError(
            error.InvalidProofEncoding,
            groth16.verify_sapling_spend(
                &keys.sapling_spend,
                sp[0..32],
                sp[32..64],
                sp[64..96],
                sp[96..128],
                &p_bad,
            ),
        );
    }

    // Flip sign bit on valid proof A, B, C individually -> valid encoding, fails pairing!
    const sign_offsets = [3]u32{ 0, 48, 144 };
    for (sign_offsets) |off| {
        var p_flip = sp[128..320].*;
        p_flip[off] ^= 0x20;
        try std.testing.expectError(
            error.InvalidProof,
            groth16.verify_sapling_spend(
                &keys.sapling_spend,
                sp[0..32],
                sp[32..64],
                sp[64..96],
                sp[96..128],
                &p_flip,
            ),
        );
    }
}

test "Groth16 Sapling rejects ZIP 216 non-canonical points in cv, rk, and epk" {
    var keys: groth16.Keys = undefined;
    try keys.init();

    const tx_sap = try transaction.Tx.decode(read_extra_tx(2).bytes);
    const sp = tx_sap.sapling.spends[0..384];
    const out = tx_sap.sapling.outputs[0..948];

    // Two ZIP 216 non-canonical encodings: (0, 1) with sign=1, and (0, -1) with sign=1.
    const non_canon = [2][32]u8{
        parse_hex(32, "0100000000000000000000000000000000000000000000000000000000000080"),
        parse_hex(32, "00000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7edf3"),
    };
    for (non_canon) |nc| {
        try std.testing.expectError(
            error.InvalidValueCommitment,
            groth16.verify_sapling_spend(
                &keys.sapling_spend,
                &nc,
                sp[32..64],
                sp[64..96],
                sp[96..128],
                sp[128..320],
            ),
        );
        try std.testing.expectError(
            error.InvalidSpendAuthKey,
            groth16.verify_sapling_spend(
                &keys.sapling_spend,
                sp[0..32],
                sp[32..64],
                sp[64..96],
                &nc,
                sp[128..320],
            ),
        );
        try std.testing.expectError(
            error.InvalidEphemeralKey,
            groth16.verify_sapling_output(
                &keys.sapling_output,
                out[0..32],
                out[32..64],
                &nc,
                out[756..948],
            ),
        );
    }
}

test "Groth16 Sapling rejects all 8 Jubjub small-order torsion points in cv, rk, and epk" {
    var keys: groth16.Keys = undefined;
    try keys.init();

    const tx_sap = try transaction.Tx.decode(read_extra_tx(2).bytes);
    const sp = tx_sap.sapling.spends[0..384];
    const out = tx_sap.sapling.outputs[0..948];

    const t8_bytes = parse_hex(
        32,
        "dd96f4ef68200dffa1a484f390ee069166724dad3530a1162e986619b2bd58c9",
    );
    const t8 = try jubjub.Point.from_bytes(t8_bytes);
    var cur = jubjub.Point.identity;
    var k: u32 = 0;
    while (k < 8) : (k += 1) {
        const tb = cur.to_bytes();
        try std.testing.expectError(
            error.SmallOrderValueCommitment,
            groth16.verify_sapling_spend(
                &keys.sapling_spend,
                &tb,
                sp[32..64],
                sp[64..96],
                sp[96..128],
                sp[128..320],
            ),
        );
        try std.testing.expectError(
            error.SmallOrderSpendAuthKey,
            groth16.verify_sapling_spend(
                &keys.sapling_spend,
                sp[0..32],
                sp[32..64],
                sp[64..96],
                &tb,
                sp[128..320],
            ),
        );
        try std.testing.expectError(
            error.SmallOrderEphemeralKey,
            groth16.verify_sapling_output(
                &keys.sapling_output,
                out[0..32],
                out[32..64],
                &tb,
                out[756..948],
            ),
        );
        cur = cur.add(t8);
    }
}

test "BCTV14 BN254 boundary encodings (X == q^2, x == q) and mixed-torsion G2 rejection" {
    var keys: bctv14.Keys = undefined;
    try keys.init();
    const tx_v2 = try transaction.Tx.decode(read_extra_tx(0).bytes);
    try bctv14.verify_sprout(&keys, &tx_v2);

    // Construct exact X = q^2 in 65-byte FE2IP G2 encoding -> MUST return InvalidProofEncoding.
    const q512: u512 = @as(u512, bn254.fp.modulus_u256);
    var js_q2: [bctv14.sprout_bctv14_joinsplit_size]u8 = tx_v2.joinsplits[0..1802].*;
    js_q2[304 + 66] = 0x0a;
    std.mem.writeInt(u512, js_q2[304 + 67 ..][0..64], q512 * q512, .big);
    try std.testing.expectError(
        error.InvalidProofEncoding,
        bctv14.verify_sprout_joinsplit(&keys.sprout, &js_q2, tx_v2.join_key[0..32]),
    );

    // Construct exact x = q in 33-byte G1 encoding -> MUST return InvalidProofEncoding.
    var js_q1: [bctv14.sprout_bctv14_joinsplit_size]u8 = tx_v2.joinsplits[0..1802].*;
    js_q1[304] = 0x02;
    std.mem.writeInt(u256, js_q1[305..337], bn254.fp.modulus_u256, .big);
    try std.testing.expectError(
        error.InvalidProofEncoding,
        bctv14.verify_sprout_joinsplit(&keys.sprout, &js_q1, tx_v2.join_key[0..32]),
    );

    // Construct mixed-order G2 point (valid G2 generator + off-subgroup E2 point (1 + 2t, y)).
    const x_off: bn254.Fp2 = .{ .c0 = bn254.Fp.from_u64(1), .c1 = bn254.Fp.from_u64(2) };
    const y_off = x_off.square().mul(&x_off).add(&bn254.Fp2.b_twist).sqrt().?;
    const off_pt: bn254.G2Affine = .{ .x = x_off, .y = y_off, .infinity = false };
    try std.testing.expect(off_pt.is_on_curve() and !off_pt.is_torsion_free());
    const mixed_g2 = bn254.G2Projective.generator.add_mixed(&off_pt).to_affine();
    try std.testing.expect(mixed_g2.is_on_curve() and !mixed_g2.is_torsion_free());
    var js_mix: [bctv14.sprout_bctv14_joinsplit_size]u8 = tx_v2.joinsplits[0..1802].*;
    @memcpy(js_mix[304 + 66 .. 304 + 131], &mixed_g2.to_zcash_compressed());
    try std.testing.expectError(
        error.InvalidProofSubgroup,
        bctv14.verify_sprout_joinsplit(&keys.sprout, &js_mix, tx_v2.join_key[0..32]),
    );
}

test "runtime fixtures/nu7.zref sweep verifies Sapling, Orchard, Ironwood, Groth16, BCTV14" {
    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    var g_keys: groth16.Keys = undefined;
    try g_keys.init();
    var b_keys: bctv14.Keys = undefined;
    try b_keys.init();

    var reader = try reference.Reader.init(data);
    var sapling_txs: u32 = 0;
    var orchard_txs: u32 = 0;
    var ironwood_txs: u32 = 0;
    var blk_idx: u32 = 0;
    while (blk_idx < reference.count) : (blk_idx += 1) {
        const rec = try reader.next();
        const epoch: rules.Epoch = if (rec.height >= reference.activation) .nu7 else .nu6_3;
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var r = try codec.Reader.init(parsed.transactions);
        var ti: u32 = 0;
        while (ti < parsed.count) : (ti += 1) {
            const t = try transaction.Tx.read(&r);
            try bctv14.verify_sprout(&b_keys, &t);
            try groth16.verify_sprout(&g_keys, &t);
            if (t.input_count > 0) continue;
            const has_s = t.sapling.spend_count + t.sapling.output_count > 0;
            const has_o = t.orchard.count > 0;
            const has_i = t.ironwood.count > 0;
            if (!has_s and !has_o and !has_i) continue;
            const prep = try sighash.Prepared.init(&t, epoch.branch(), &.{});
            const sh = try prep.compute(&t, &.{}, null);
            if (has_s) {
                try sapling_auth.verify(&t, sh);
                if (@import("builtin").mode != .Debug or sapling_txs < 2) {
                    try groth16.verify_sapling(&g_keys, &t);
                }
                sapling_txs += 1;
            }
            if (has_o) {
                try orchard_auth.verify(&t.orchard, sh);
                orchard_txs += 1;
            }
            if (has_i) {
                try orchard_auth.verify(&t.ironwood, sh);
                ironwood_txs += 1;
            }
        }
    }
    try std.testing.expect(sapling_txs > 0);
    try std.testing.expect(orchard_txs > 0);
    try std.testing.expect(ironwood_txs > 0);
}
