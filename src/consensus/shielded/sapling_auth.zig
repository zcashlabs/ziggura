//! Zcash Sapling spend authorization and binding signature verification (v4–v6).
//!
//! Implements standalone native Zig verification of Sapling bundle authorization per the
//! Zcash Protocol Specification (§4.4, §4.5, §4.13, §4.14, §5.4.6, §5.4.8.2, §7.1, §7.3,
//! §7.4), ZIP 216 (canonical Jubjub point encodings), and ZIP 225 (v5/v6 layout).
//! Groth16 zero-knowledge proof verification is intentionally kept separate.
//!
//! Enforced consensus checks:
//! - Transaction version in v4–v6 for non-empty Sapling bundles; empty bundles on v1–v6
//!   must carry zero balance and empty bundle slices (fail closed on unknown versions).
//! - Value balance within [-MAX_MONEY, MAX_MONEY] and sign consistent with spend/output
//!   presence (§7.1: empty bundle => 0; zero spends => <= 0; zero outputs => >= 0).
//! - Per-spend canonical `anchor < q_J` (v4) or shared canonical `anchor < q_J` (v5/v6),
//!   canonical ZIP 216 non-small-order value commitment `cv`, and RedJubjub SpendAuthSig
//!   verification (canonical ZIP 216 non-small-order `rk`, canonical `R`, `S < r_J`).
//! - Per-output canonical ZIP 216 non-small-order `cv`, canonical `cmu < q_J`, and
//!   canonical ZIP 216 non-small-order ephemeral key `epk`.
//! - Homomorphic binding verification key
//!   `bvk = sum(cv_spend) - sum(cv_output) - [valueBalance] V_Sapling` and RedJubjub
//!   BindingSig verification (allowing canonical identity / small-order `bvk` per §4.13).
//!
//! Provenance and license attribution:
//! - `value_commit_value_base_bytes` encodes `ValueCommitValueBase_Sapling =
//!   FindGroupHash_J("Zcash_cv", "v")` defined in the Zcash Protocol Specification §5.4.8.2
//!   (MIT license) and cross-checked against `VALUE_COMMITMENT_VALUE_GENERATOR` in
//!   `zakura-sapling-crypto` (`../common/crates/sapling-crypto/src/constants.rs`,
//!   licensed under MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const codec = @import("../../common/root.zig").codec;
const transaction = @import("../../chain/root.zig").transaction;
const jubjub = @import("../../crypto/root.zig").jubjub;

/// Explicit fail-closed error set for Sapling authorization verification.
pub const Error = error{
    UnsupportedVersion,
    MalformedBundle,
    BalanceOutOfRange,
    NonZeroEmptyBalance,
    InvalidAnchor,
    InvalidNoteCommitment,
    InvalidValueCommitment,
    SmallOrderValueCommitment,
    InvalidEphemeralKey,
    SmallOrderEphemeralKey,
    InvalidSpendKey,
    SmallOrderSpendKey,
    InvalidSpendSignatureEncoding,
    InvalidSpendSignatureScalar,
    InvalidSpendSignature,
    InvalidBindingSignatureEncoding,
    InvalidBindingSignatureScalar,
    InvalidBindingSignature,
};

const spend_v4_len: u32 = 384;
const output_v4_len: u32 = 948;
const spend_v5_len: u32 = 96;
const output_v5_len: u32 = 756;
const groth16_proof_len: u32 = 192;
const sig_len: u32 = 64;
const max_bundle_items: u32 = codec.max_block / spend_v5_len;

/// Canonical 32-byte ZIP 216 encoding of `ValueCommitValueBase_Sapling`, i.e.
/// `FindGroupHash_J("Zcash_cv", "v")` (Zcash Protocol Spec §5.4.8.2, MIT;
/// coordinates cross-checked against `zakura-sapling-crypto` constants.rs, MIT OR Apache-2.0).
pub const value_commit_value_base_bytes: [32]u8 = .{
    0xd7, 0xc8, 0x67, 0x06, 0xf5, 0x81, 0x7a, 0xa7,
    0x18, 0xcd, 0x1c, 0xfa, 0xd0, 0x32, 0x33, 0xbc,
    0xd6, 0x4a, 0x77, 0x89, 0xfd, 0x94, 0x22, 0xd3,
    0xb1, 0x7a, 0xf6, 0x82, 0x3a, 0x7e, 0x6a, 0xc6,
};

const value_commit_value_base_affine: jubjub.AffinePoint =
    decode_generator_comptime(value_commit_value_base_bytes);

comptime {
    @setEvalBranchQuota(50_000);
    assert(spend_v4_len == 32 + 32 + 32 + 32 + groth16_proof_len + sig_len);
    assert(output_v4_len == output_v5_len + groth16_proof_len);
    assert(spend_v5_len == 32 + 32 + 32);
    assert(output_v5_len == 32 + 32 + 32 + 580 + 80);
    assert(value_commit_value_base_affine.is_on_curve());
    assert(std.mem.eql(
        u8,
        &value_commit_value_base_affine.to_bytes(),
        &value_commit_value_base_bytes,
    ));
    assert(!std.mem.eql(u8, &value_commit_value_base_bytes, &jubjub.binding_base_bytes));
    assert(!std.mem.eql(u8, &value_commit_value_base_bytes, &jubjub.spend_auth_base_bytes));
}

fn decode_generator_comptime(comptime bytes: [32]u8) jubjub.AffinePoint {
    @setEvalBranchQuota(2_000_000);
    const point = jubjub.AffinePoint.from_bytes(bytes) catch unreachable;
    assert(point.is_on_curve());
    assert(std.mem.eql(u8, &point.to_bytes(), &bytes));
    return point;
}

/// Returns the fixed Sapling value-commitment value generator `V_Sapling`.
pub fn value_commit_value_base() jubjub.Point {
    const point = value_commit_value_base_affine.to_extended();
    assert(point.is_on_curve());
    assert(!point.is_identity());
    return point;
}

/// Verifies all Sapling spend authorization signatures, binding signature, group/small-order
/// restrictions, and canonical field/point encodings for transaction `t` against `sighash`.
pub fn verify(t: *const transaction.Tx, sighash: [32]u8) Error!void {
    if (t.version == 0 or t.version > 6) return error.UnsupportedVersion;
    const s = &t.sapling;
    if (t.version < 4) {
        if (has_any_sapling_data(s)) return error.UnsupportedVersion;
        return;
    }

    if (s.spend_count == 0 and s.output_count == 0) {
        if (s.spends.len != 0 or s.outputs.len != 0 or s.anchor.len != 0 or s.auth.len != 0) {
            return error.MalformedBundle;
        }
        if (s.balance != 0) return error.NonZeroEmptyBalance;
        return;
    }

    try verify_bundle_shape(t.version, s);
    assert(s.spend_count <= max_bundle_items);
    assert(s.output_count <= max_bundle_items);

    const cv_spends = if (t.version == 4)
        try verify_spends_v4(s, sighash)
    else
        try verify_spends_modern(s, sighash);

    const output_stride: u32 = if (t.version == 4) output_v4_len else output_v5_len;
    const cv_outputs = try verify_outputs(s, output_stride);

    try verify_binding(s, cv_spends, cv_outputs, sighash);
}

fn has_any_sapling_data(s: *const transaction.Sapling) bool {
    const has_counts = s.spend_count != 0 or s.output_count != 0;
    const has_slices =
        s.spends.len != 0 or s.outputs.len != 0 or s.anchor.len != 0 or s.auth.len != 0;
    const out = has_counts or has_slices or s.balance != 0;
    assert(!out or (has_counts or has_slices or s.balance != 0));
    assert(out or (s.balance == 0 and s.auth.len == 0));
    return out;
}

fn verify_bundle_shape(version: u32, s: *const transaction.Sapling) Error!void {
    assert(version >= 4 and version <= 6);
    assert(s.spend_count > 0 or s.output_count > 0);

    if (s.spend_count > max_bundle_items or s.output_count > max_bundle_items) {
        return error.MalformedBundle;
    }
    if (s.balance < -codec.max_money or s.balance > codec.max_money) {
        return error.BalanceOutOfRange;
    }
    if (s.spend_count == 0 and s.balance > 0) return error.BalanceOutOfRange;
    if (s.output_count == 0 and s.balance < 0) return error.BalanceOutOfRange;

    const spend_stride: u64 = if (version == 4) spend_v4_len else spend_v5_len;
    const output_stride: u64 = if (version == 4) output_v4_len else output_v5_len;
    if (s.spends.len != @as(u64, s.spend_count) * spend_stride) return error.MalformedBundle;
    if (s.outputs.len != @as(u64, s.output_count) * output_stride) return error.MalformedBundle;

    if (version == 4) {
        if (s.anchor.len != 0 or s.auth.len != sig_len) return error.MalformedBundle;
        return;
    }

    const expected_anchor: u64 = if (s.spend_count > 0) 32 else 0;
    const expected_auth: u64 =
        @as(u64, s.spend_count) * (groth16_proof_len + sig_len) +
        @as(u64, s.output_count) * groth16_proof_len +
        sig_len;
    if (s.anchor.len != expected_anchor or s.auth.len != expected_auth) {
        return error.MalformedBundle;
    }
}

fn verify_spends_v4(s: *const transaction.Sapling, sighash: [32]u8) Error!jubjub.Point {
    assert(s.spend_count <= max_bundle_items);
    assert(s.spends.len == @as(usize, s.spend_count) * spend_v4_len);

    var cv_sum = jubjub.Point.identity;
    var index: u32 = 0;
    while (index < s.spend_count) : (index += 1) {
        const offset: usize = @as(usize, index) * spend_v4_len;
        const spend = s.spends[offset..][0..spend_v4_len];
        const cv_bytes: [32]u8 = spend[0..32].*;
        const anchor_bytes: [32]u8 = spend[32..64].*;
        const rk_bytes: [32]u8 = spend[96..128].*;
        const sig_bytes: [64]u8 = spend[320..384].*;

        _ = jubjub.Fq.from_bytes(anchor_bytes) catch return error.InvalidAnchor;
        const cv = try decode_non_small_order_point(
            cv_bytes,
            error.InvalidValueCommitment,
            error.SmallOrderValueCommitment,
        );
        try verify_spend_auth_sig(rk_bytes, sig_bytes, sighash);
        cv_sum = cv_sum.add(cv);
    }
    assert(cv_sum.is_on_curve());
    return cv_sum;
}

fn verify_spends_modern(s: *const transaction.Sapling, sighash: [32]u8) Error!jubjub.Point {
    assert(s.spend_count <= max_bundle_items);
    assert(s.spends.len == @as(usize, s.spend_count) * spend_v5_len);

    var cv_sum = jubjub.Point.identity;
    if (s.spend_count == 0) {
        assert(s.anchor.len == 0);
        return cv_sum;
    }

    assert(s.anchor.len == 32);
    const shared_anchor: [32]u8 = s.anchor[0..32].*;
    _ = jubjub.Fq.from_bytes(shared_anchor) catch return error.InvalidAnchor;

    const sigs_base: usize = @as(usize, s.spend_count) * groth16_proof_len;
    var index: u32 = 0;
    while (index < s.spend_count) : (index += 1) {
        const spend_offset: usize = @as(usize, index) * spend_v5_len;
        const spend = s.spends[spend_offset..][0..spend_v5_len];
        const cv_bytes: [32]u8 = spend[0..32].*;
        const rk_bytes: [32]u8 = spend[64..96].*;

        const sig_offset: usize = sigs_base + @as(usize, index) * sig_len;
        const sig_bytes: [64]u8 = s.auth[sig_offset..][0..sig_len].*;

        const cv = try decode_non_small_order_point(
            cv_bytes,
            error.InvalidValueCommitment,
            error.SmallOrderValueCommitment,
        );
        try verify_spend_auth_sig(rk_bytes, sig_bytes, sighash);
        cv_sum = cv_sum.add(cv);
    }
    assert(cv_sum.is_on_curve());
    return cv_sum;
}

fn verify_outputs(s: *const transaction.Sapling, stride: u32) Error!jubjub.Point {
    assert(stride == output_v4_len or stride == output_v5_len);
    assert(s.output_count <= max_bundle_items);
    assert(s.outputs.len == @as(usize, s.output_count) * stride);

    var cv_sum = jubjub.Point.identity;
    var index: u32 = 0;
    while (index < s.output_count) : (index += 1) {
        const offset: usize = @as(usize, index) * stride;
        const output = s.outputs[offset..][0..output_v5_len];
        const cv_bytes: [32]u8 = output[0..32].*;
        const cmu_bytes: [32]u8 = output[32..64].*;
        const epk_bytes: [32]u8 = output[64..96].*;

        const cv = try decode_non_small_order_point(
            cv_bytes,
            error.InvalidValueCommitment,
            error.SmallOrderValueCommitment,
        );
        _ = jubjub.Fq.from_bytes(cmu_bytes) catch return error.InvalidNoteCommitment;
        _ = try decode_non_small_order_point(
            epk_bytes,
            error.InvalidEphemeralKey,
            error.SmallOrderEphemeralKey,
        );
        cv_sum = cv_sum.add(cv);
    }
    assert(cv_sum.is_on_curve());
    return cv_sum;
}

fn verify_binding(
    s: *const transaction.Sapling,
    cv_spends: jubjub.Point,
    cv_outputs: jubjub.Point,
    sighash: [32]u8,
) Error!void {
    assert(cv_spends.is_on_curve());
    assert(cv_outputs.is_on_curve());
    assert(s.auth.len >= sig_len);

    const balance_commit = value_balance_commitment(s.balance);
    const bvk = cv_spends.sub(cv_outputs).sub(balance_commit);
    assert(bvk.is_on_curve());

    const bvk_bytes = bvk.to_bytes();
    const binding_sig: [64]u8 = s.auth[s.auth.len - sig_len ..][0..sig_len].*;

    jubjub.verify(.binding, bvk_bytes, binding_sig, &sighash) catch |err| switch (err) {
        error.InvalidSignatureEncoding => return error.InvalidBindingSignatureEncoding,
        error.InvalidSignatureScalar => return error.InvalidBindingSignatureScalar,
        error.InvalidSignature => return error.InvalidBindingSignature,
        // `bvk_bytes` comes from `to_bytes()` on a valid curve point and `.binding` allows
        // canonical identity and small-order keys per Zcash Protocol Spec §4.13 and §5.4.6.
        error.InvalidKeyEncoding, error.SmallOrderKey => unreachable,
    };
}

fn value_balance_commitment(balance: i64) jubjub.Point {
    assert(balance >= -codec.max_money);
    assert(balance <= codec.max_money);

    const base = value_commit_value_base();
    const magnitude: u64 = @intCast(if (balance >= 0) balance else -balance);
    const scaled = base.mul_u64(magnitude);
    const out = if (balance < 0) scaled.neg() else scaled;
    assert(out.is_on_curve());
    // |balance| <= MAX_MONEY < 2^51 < r_J and V_Sapling has prime order r_J.
    assert((balance == 0) == out.is_identity());
    return out;
}

fn decode_non_small_order_point(
    bytes: [32]u8,
    invalid_err: Error,
    small_order_err: Error,
) Error!jubjub.Point {
    assert(invalid_err != small_order_err);
    const point = jubjub.Point.from_bytes_not_small_order(bytes) catch |err| switch (err) {
        error.SmallOrderPoint => return small_order_err,
        error.NonCanonicalEncoding, error.InvalidPoint, error.NotInSubgroup => return invalid_err,
    };
    assert(point.is_on_curve());
    assert(!point.is_small_order());
    return point;
}

fn verify_spend_auth_sig(rk_bytes: [32]u8, sig_bytes: [64]u8, sighash: [32]u8) Error!void {
    comptime assert(@sizeOf(@TypeOf(rk_bytes)) == 32);
    comptime assert(@sizeOf(@TypeOf(sig_bytes)) == 64);
    jubjub.verify(.spend, rk_bytes, sig_bytes, &sighash) catch |err| switch (err) {
        error.InvalidKeyEncoding => return error.InvalidSpendKey,
        error.SmallOrderKey => return error.SmallOrderSpendKey,
        error.InvalidSignatureEncoding => return error.InvalidSpendSignatureEncoding,
        error.InvalidSignatureScalar => return error.InvalidSpendSignatureScalar,
        error.InvalidSignature => return error.InvalidSpendSignature,
    };
}

// -----------------------------------------------------------------------------
// Unit, Known-Answer, Real-Transaction (NU7 + Historical), and Property Tests
// -----------------------------------------------------------------------------

const block_mod = @import("../block.zig");
const digest_mod = @import("../../chain/root.zig").digest;
const reference = @import("../../testing/root.zig").reference;
const rules = @import("../../chain/root.zig").rules;

const TestOutpointKey = struct {
    hash: codec.Hash,
    index: u32,
};

const TestCoin = struct {
    amount: i64,
    script: []const u8,
};

const TestSignedKey = struct {
    vk: [32]u8,
    sig: [64]u8,
};

const TestSyntheticBufs = struct {
    spends: [4 * spend_v4_len]u8 = undefined,
    outputs: [4 * output_v4_len]u8 = undefined,
    auth: [4 * (groth16_proof_len + sig_len) + 4 * groth16_proof_len + sig_len]u8 = undefined,
    anchor: [32]u8 = undefined,
};

const TestBundleSpec = struct {
    version: u32,
    spend_values: []const u64,
    output_values: []const u64,
    balance: i64,
    zero_bvk: bool = false,
    spend_torsion: jubjub.Point = jubjub.Point.identity,
    output_torsion: jubjub.Point = jubjub.Point.identity,
    rk_torsion: jubjub.Point = jubjub.Point.identity,
};

fn test_rand_fr(rng: std.Random) jubjub.Fr {
    var wide: [64]u8 = undefined;
    rng.bytes(&wide);
    const s = jubjub.Fr.from_bytes_wide(wide);
    return if (s.is_zero()) jubjub.Fr.one else s;
}

fn test_sign_redjubjub(
    kind: jubjub.Kind,
    sk: jubjub.Fr,
    nonce: jubjub.Fr,
    vk_torsion: jubjub.Point,
    sighash: [32]u8,
) TestSignedKey {
    const base = jubjub.base_point(kind);
    const vk_bytes = base.mul(sk).add(vk_torsion).to_bytes();
    const r_bytes = base.mul(nonce).to_bytes();
    const challenge = jubjub.hash_to_scalar(r_bytes, vk_bytes, &sighash);
    const s_bytes = nonce.add(challenge.mul(sk)).to_bytes();
    var sig: [64]u8 = undefined;
    @memcpy(sig[0..32], &r_bytes);
    @memcpy(sig[32..64], &s_bytes);
    return .{ .vk = vk_bytes, .sig = sig };
}

fn test_value_commit(value: u64, rcv: jubjub.Fr, torsion: jubjub.Point) [32]u8 {
    const v_part = value_commit_value_base().mul_u64(value);
    const r_part = jubjub.binding_base().mul(rcv);
    return v_part.add(r_part).add(torsion).to_bytes();
}

fn test_small_order_points() [8]jubjub.Point {
    const order_two = jubjub.Point.from_bytes(jubjub.Fq.one.neg().to_bytes()) catch unreachable;
    var gen8: ?jubjub.Point = null;
    var seed_byte: u32 = 1;
    while (seed_byte < 256) : (seed_byte += 1) {
        var bytes: [32]u8 = @splat(0);
        bytes[0] = @intCast(seed_byte);
        if (jubjub.Point.from_bytes(bytes)) |pt| {
            const c = pt.mul_bits(jubjub.Fr.zero.sub(jubjub.Fr.one).to_bytes()).add(pt);
            if (!c.is_identity() and !c.double().is_identity() and
                !c.double().double().is_identity() and c.double().double().double().is_identity())
            {
                gen8 = c;
                break;
            }
        } else |_| {}
    }
    const g = gen8.?;
    assert(g.double().double().eql(order_two));
    var pts: [8]jubjub.Point = undefined;
    var acc = jubjub.Point.identity;
    for (&pts) |*slot| {
        slot.* = acc;
        acc = acc.add(g);
    }
    return pts;
}

fn test_encode_compact(len: usize, buf: *[9]u8) []const u8 {
    if (len < 253) {
        buf[0] = @intCast(len);
        return buf[0..1];
    }
    if (len <= std.math.maxInt(u16)) {
        buf[0] = 253;
        std.mem.writeInt(u16, buf[1..3], @intCast(len), .little);
        return buf[0..3];
    }
    buf[0] = 254;
    std.mem.writeInt(u32, buf[1..5], @intCast(len), .little);
    return buf[0..5];
}

/// Computes ZIP 244 / ZIP 229 shielded SIGHASH_ALL digest for a v5/v6 transaction in tests.
fn test_modern_shielded_sighash(
    t: *const transaction.Tx,
    utxos: *const std.AutoHashMap(TestOutpointKey, TestCoin),
) ![32]u8 {
    const comp = digest_mod.components(t);
    if (t.input_count == 0 or t.is_coinbase()) return comp.txid(t);

    var amounts = codec.hash_init("ZTxTrAmountsHash".*);
    var scripts = codec.hash_init("ZTxTrScriptsHash".*);
    var reader = try codec.Reader.init(t.inputs);
    for (0..t.input_count) |_| {
        const input = try transaction.Input.read(&reader);
        const coin = utxos.get(.{
            .hash = input.prev.hash,
            .index = input.prev.index,
        }) orelse return error.MissingTestCoin;
        var amount_le: [8]u8 = undefined;
        std.mem.writeInt(i64, &amount_le, coin.amount, .little);
        amounts.update(&amount_le);
        var len_buf: [9]u8 = undefined;
        scripts.update(test_encode_compact(coin.script.len, &len_buf));
        scripts.update(coin.script);
    }
    const amounts_hash = digest_mod.finish(&amounts);
    const scripts_hash = digest_mod.finish(&scripts);
    const txin_empty = codec.digest("Zcash___TxInHash", .{});
    const transparent_sig = codec.digest("ZTxIdTranspaHash", .{
        &[_]u8{0x01},    &comp.prevouts, &amounts_hash, &scripts_hash,
        &comp.sequences, &comp.outputs,  &txin_empty,
    });
    return comp.with_transparent(t, transparent_sig);
}

/// Computes ZIP 243 shielded SIGHASH_ALL digest for a v4 transaction in tests.
fn test_v4_shielded_sighash(t: *const transaction.Tx, branch_id: u32) ![32]u8 {
    assert(t.version == 4);
    var prevouts = codec.hash_init("ZcashPrevoutHash".*);
    var sequences = codec.hash_init("ZcashSequencHash".*);
    var reader = try codec.Reader.init(t.inputs);
    for (0..t.input_count) |_| {
        const input = try transaction.Input.read(&reader);
        prevouts.update(input.raw[0..36]);
        sequences.update(input.raw[input.raw.len - 4 ..]);
    }
    const hash_prevouts = digest_mod.finish(&prevouts);
    const hash_sequence = digest_mod.finish(&sequences);
    const hash_outputs = codec.digest("ZcashOutputsHash", .{t.outputs});
    const hash_joinsplits = if (t.joinsplits.len > 0)
        codec.digest("ZcashJSplitsHash", .{ t.joinsplits, t.join_key })
    else
        codec.zero;

    var hash_spends = codec.zero;
    if (t.sapling.spend_count > 0) {
        var h = codec.hash_init("ZcashSSpendsHash".*);
        for (0..t.sapling.spend_count) |i| {
            h.update(t.sapling.spends[i * spend_v4_len ..][0..320]);
        }
        hash_spends = digest_mod.finish(&h);
    }
    const hash_soutputs = if (t.sapling.output_count > 0)
        codec.digest("ZcashSOutputHash", .{t.sapling.outputs})
    else
        codec.zero;

    var h = codec.hash_init(digest_mod.personal("ZcashSigHash", branch_id));
    h.update(t.header[0..8]);
    h.update(&hash_prevouts);
    h.update(&hash_sequence);
    h.update(&hash_outputs);
    h.update(&hash_joinsplits);
    h.update(&hash_spends);
    h.update(&hash_soutputs);
    var tail: [20]u8 = undefined;
    std.mem.writeInt(u32, tail[0..4], t.lock_time, .little);
    std.mem.writeInt(u32, tail[4..8], t.expiry, .little);
    std.mem.writeInt(i64, tail[8..16], t.sapling.balance, .little);
    std.mem.writeInt(u32, tail[16..20], 0x00000001, .little);
    h.update(&tail);
    return digest_mod.finish(&h);
}

fn test_fill_synthetic_spends(
    spends: []u8,
    auth: []u8,
    spec: TestBundleSpec,
    sighash: [32]u8,
    rng: std.Random,
    rcv_sum: *jubjub.Fr,
    bvk_torsion: *jubjub.Point,
) void {
    const sc: u32 = @intCast(spec.spend_values.len);
    const oc: u32 = @intCast(spec.output_values.len);
    const is_v4 = spec.version == 4;
    const s_stride: usize = if (is_v4) spend_v4_len else spend_v5_len;
    const sigs_base: usize = @as(usize, sc) * groth16_proof_len;
    for (spec.spend_values, 0..) |val, i| {
        const last_only = spec.zero_bvk and oc == 0 and (i + 1 == sc);
        const rcv = if (last_only) rcv_sum.neg() else test_rand_fr(rng);
        rcv_sum.* = rcv_sum.add(rcv);
        bvk_torsion.* = bvk_torsion.add(spec.spend_torsion);
        const cv = test_value_commit(val, rcv, spec.spend_torsion);
        const signed = test_sign_redjubjub(
            .spend,
            test_rand_fr(rng),
            test_rand_fr(rng),
            spec.rk_torsion,
            sighash,
        );
        const slot = spends[i * s_stride ..][0..s_stride];
        @memcpy(slot[0..32], &cv);
        if (is_v4) {
            @memcpy(slot[32..64], &jubjub.Fq.from_u64(10 + i).to_bytes());
            @memcpy(slot[96..128], &signed.vk);
            @memcpy(slot[320..384], &signed.sig);
        } else {
            @memcpy(slot[64..96], &signed.vk);
            @memcpy(auth[sigs_base + i * sig_len ..][0..sig_len], &signed.sig);
        }
    }
}

fn test_build_synthetic_tx(
    bufs: *TestSyntheticBufs,
    spec: TestBundleSpec,
    sighash: [32]u8,
    rng: std.Random,
) transaction.Tx {
    const sc: u32 = @intCast(spec.spend_values.len);
    const oc: u32 = @intCast(spec.output_values.len);
    const is_v4 = spec.version == 4;
    const s_stride: usize = if (is_v4) spend_v4_len else spend_v5_len;
    const o_stride: usize = if (is_v4) output_v4_len else output_v5_len;
    const modern_auth_len: usize = @as(usize, sc) * (groth16_proof_len + sig_len) +
        @as(usize, oc) * groth16_proof_len + sig_len;
    const auth_len: usize = if (is_v4) sig_len else modern_auth_len;

    const spends = bufs.spends[0 .. sc * s_stride];
    const outputs = bufs.outputs[0 .. oc * o_stride];
    const auth = bufs.auth[0..auth_len];
    @memset(spends, 0);
    @memset(outputs, 0);
    @memset(auth, 0);
    bufs.anchor = jubjub.Fq.from_u64(42 + sc).to_bytes();

    var rcv_sum = jubjub.Fr.zero;
    var bvk_torsion = jubjub.Point.identity;
    test_fill_synthetic_spends(spends, auth, spec, sighash, rng, &rcv_sum, &bvk_torsion);

    for (spec.output_values, 0..) |val, i| {
        const rcv = if (spec.zero_bvk and (i + 1 == oc)) rcv_sum else test_rand_fr(rng);
        rcv_sum = rcv_sum.sub(rcv);
        bvk_torsion = bvk_torsion.sub(spec.output_torsion);
        const cv = test_value_commit(val, rcv, spec.output_torsion);
        const epk = jubjub.spend_auth_base().mul(test_rand_fr(rng)).add(spec.rk_torsion).to_bytes();
        const out = outputs[i * o_stride ..][0..o_stride];
        @memcpy(out[0..32], &cv);
        @memcpy(out[32..64], &jubjub.Fq.from_u64(100 + i).to_bytes());
        @memcpy(out[64..96], &epk);
    }

    const bind = test_sign_redjubjub(.binding, rcv_sum, test_rand_fr(rng), bvk_torsion, sighash);
    @memcpy(auth[auth.len - sig_len ..][0..sig_len], &bind.sig);
    return .{
        .version = spec.version,
        .sapling = .{
            .spends = spends,
            .outputs = outputs,
            .spend_count = sc,
            .output_count = oc,
            .balance = spec.balance,
            .anchor = if (!is_v4 and sc > 0) bufs.anchor[0..32] else &.{},
            .auth = auth,
        },
    };
}

fn test_corrupt_real_tx(t: *const transaction.Tx, sighash: [32]u8) !void {
    // 1. Corrupted sighash fails spend signature (if spends exist) or binding signature.
    var bad_hash = sighash;
    bad_hash[0] ^= 0x01;
    const expected_hash_err = if (t.sapling.spend_count > 0)
        error.InvalidSpendSignature
    else
        error.InvalidBindingSignature;
    try std.testing.expectError(expected_hash_err, verify(t, bad_hash));

    // 2. Corrupted valueBalance fails binding signature or range check.
    var bad_bal = t.*;
    bad_bal.sapling.balance = if (t.sapling.spend_count == 0)
        t.sapling.balance - 1
    else
        t.sapling.balance + 1;
    try std.testing.expectError(error.InvalidBindingSignature, verify(&bad_bal, sighash));
    bad_bal.sapling.balance = codec.max_money + 1;
    try std.testing.expectError(error.BalanceOutOfRange, verify(&bad_bal, sighash));
    bad_bal.sapling.balance = std.math.minInt(i64);
    try std.testing.expectError(error.BalanceOutOfRange, verify(&bad_bal, sighash));

    // 3. Corrupted bindingSig (bit flip in S) fails.
    const auth_copy = try std.testing.allocator.dupe(u8, t.sapling.auth);
    defer std.testing.allocator.free(auth_copy);
    auth_copy[auth_copy.len - 32] ^= 0x01;
    var bad_bind = t.*;
    bad_bind.sapling.auth = auth_copy;
    try std.testing.expectError(error.InvalidBindingSignature, verify(&bad_bind, sighash));

    // 4. Corrupted spendAuthSig (bit flip in S) fails when spends exist.
    if (t.sapling.spend_count > 0) {
        if (t.version == 4) {
            const spends_copy = try std.testing.allocator.dupe(u8, t.sapling.spends);
            defer std.testing.allocator.free(spends_copy);
            spends_copy[320 + 32] ^= 0x01;
            var bad_v4_sig = t.*;
            bad_v4_sig.sapling.spends = spends_copy;
            try std.testing.expectError(error.InvalidSpendSignature, verify(&bad_v4_sig, sighash));
        } else {
            @memcpy(auth_copy, t.sapling.auth);
            const sig_s_pos: usize = @as(usize, t.sapling.spend_count) * groth16_proof_len + 32;
            auth_copy[sig_s_pos] ^= 0x01;
            var bad_sig = t.*;
            bad_sig.sapling.auth = auth_copy;
            try std.testing.expectError(error.InvalidSpendSignature, verify(&bad_sig, sighash));
        }
    }
}

fn test_record_outputs(
    utxos: *std.AutoHashMap(TestOutpointKey, TestCoin),
    t: *const transaction.Tx,
) !void {
    const txid = digest_mod.ids(t).txid;
    var out_reader = try codec.Reader.init(t.outputs);
    for (0..t.output_count) |vout_idx| {
        const out = try transaction.Output.read(&out_reader);
        try utxos.put(.{ .hash = txid, .index = @intCast(vout_idx) }, .{
            .amount = out.value,
            .script = out.script,
        });
    }
}

test "known-answer generator V_Sapling matches FindGroupHash and sapling-crypto" {
    const derived = jubjub.find_group_hash("Zcash_cv".*, "v").?;
    try std.testing.expectEqualSlices(u8, &value_commit_value_base_bytes, &derived.to_bytes());
    const base = value_commit_value_base();
    try std.testing.expect(base.eql(derived));
    try std.testing.expect(base.is_prime_order());
    try std.testing.expect(!base.is_small_order());

    const expected_u: u256 =
        0x273f910d9ecc1615d8618ed1d15fef4e9472c89ac043042d36183b2cb4d7ef51;
    const expected_v: u256 =
        0x466a7e3a82f67ab1d32294fd89774ad6bc3332d0fa1ccd18a77a81f50667c8d7;
    const affine = base.to_affine();
    try std.testing.expectEqual(expected_u, affine.u.to_u256());
    try std.testing.expectEqual(expected_v, affine.v.to_u256());
}

test "NU7 mainnet recording verifies all real v4, v5, and v6 Sapling transactions" {
    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    var reader = try reference.Reader.init(data);
    var utxos = std.AutoHashMap(TestOutpointKey, TestCoin).init(std.testing.allocator);
    defer utxos.deinit();

    var coin_reader = try codec.Reader.init(reader.coins);
    while (coin_reader.left() > 0) {
        const coin = try reference.Coin.read(&coin_reader);
        try utxos.put(.{ .hash = coin.id, .index = coin.index }, .{
            .amount = coin.amount,
            .script = coin.script,
        });
    }

    var counts = [9]u32{ 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    var mutated = [3]bool{ false, false, false };
    for (0..reference.count) |_| {
        const rec = try reader.next();
        const parsed = try block_mod.Parsed.parse(rec.bytes, .mainnet);
        const active = rules.epoch(.mainnet, rec.height);
        var tx_reader = try codec.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const t = try transaction.Tx.read(&tx_reader);
            try test_record_outputs(&utxos, &t);
            if (t.sapling.spend_count + t.sapling.output_count == 0) {
                try verify(&t, codec.zero);
                continue;
            }
            const sighash = if (t.version == 4)
                try test_v4_shielded_sighash(&t, active.branch())
            else
                test_modern_shielded_sighash(&t, &utxos) catch |err| switch (err) {
                    error.MissingTestCoin => {
                        try std.testing.expect(rec.height < reference.activation);
                        continue;
                    },
                    else => return err,
                };
            try verify(&t, sighash);
            counts[0] += 1;
            counts[1] += t.sapling.spend_count;
            counts[2] += t.sapling.output_count;
            counts[t.version - 1] += 1; // [3]=v4, [4]=v5, [5]=v6
            counts[if (t.sapling.balance > 0) 6 else if (t.sapling.balance < 0) 7 else 8] += 1;
            const v_idx: usize = t.version - 4;
            if (!mutated[v_idx]) {
                try test_corrupt_real_tx(&t, sighash);
                mutated[v_idx] = true;
            }
        }
    }

    try std.testing.expectEqual(@as(u32, 31), counts[0]);
    try std.testing.expectEqual(@as(u32, 49), counts[1]);
    try std.testing.expectEqual(@as(u32, 65), counts[2]);
    try std.testing.expectEqual(@as(u32, 2), counts[3]);
    try std.testing.expectEqual(@as(u32, 10), counts[4]);
    try std.testing.expectEqual(@as(u32, 19), counts[5]);
    try std.testing.expectEqual(@as(u32, 23), counts[6]);
    try std.testing.expectEqual(@as(u32, 8), counts[7]);
    try std.testing.expect(mutated[0] and mutated[1] and mutated[2]);
}

test "embedded mainnet blocks verify real historical v4 Sapling transactions" {
    const BlockCase = struct { height: u32, bytes: []const u8 };
    const cases = [_]BlockCase{
        .{ .height = 419_200, .bytes = @embedFile("../../testdata/mainnet/main-419200.bin") },
        .{ .height = 902_999, .bytes = @embedFile("../../testdata/mainnet/main-902999.bin") },
        .{ .height = 1_046_400, .bytes = @embedFile("../../testdata/mainnet/main-1046400.bin") },
        .{ .height = 1_687_106, .bytes = @embedFile("../../testdata/mainnet/main-1687106.bin") },
        .{ .height = 1_687_108, .bytes = @embedFile("../../testdata/mainnet/main-1687108.bin") },
        .{ .height = 1_687_121, .bytes = @embedFile("../../testdata/mainnet/main-1687121.bin") },
    };

    var v4_sapling_verified: u32 = 0;
    for (cases) |bc| {
        const parsed = try block_mod.Parsed.parse(bc.bytes, .mainnet);
        const active = rules.epoch(.mainnet, bc.height);
        var tx_reader = try codec.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const t = try transaction.Tx.read(&tx_reader);
            if (t.sapling.spend_count + t.sapling.output_count == 0) {
                try verify(&t, codec.zero);
                continue;
            }
            if (t.version == 4) {
                const sighash = try test_v4_shielded_sighash(&t, active.branch());
                try verify(&t, sighash);
                try test_corrupt_real_tx(&t, sighash);
                v4_sapling_verified += 1;
            }
        }
    }
    try std.testing.expect(v4_sapling_verified > 0);
}

test "synthetic v4, v5, v6 bundles: identity/torsion bvk, torsion keys, signed balances" {
    var prng = std.Random.DefaultPrng.init(0x5a61_706c_696e_6701);
    const rng = prng.random();
    const torsion_pts = test_small_order_points();
    var bufs: TestSyntheticBufs = .{};
    var sighash: [32]u8 = undefined;
    rng.bytes(&sighash);

    const specs = [_]TestBundleSpec{
        .{
            .version = 4,
            .spend_values = &.{ 1000, 500 },
            .output_values = &.{300},
            .balance = 1200,
        },
        .{
            .version = 5,
            .spend_values = &.{200},
            .output_values = &.{ 800, 500 },
            .balance = -1100,
        },
        .{
            .version = 6,
            .spend_values = &.{777},
            .output_values = &.{777},
            .balance = 0,
            .zero_bvk = true,
        },
        .{
            .version = 5,
            .spend_values = &.{},
            .output_values = &.{codec.max_money},
            .balance = -codec.max_money,
        },
        .{
            .version = 6,
            .spend_values = &.{codec.max_money},
            .output_values = &.{},
            .balance = codec.max_money,
        },
        // Non-small-order cv/rk/epk with torsion component, plus non-identity small-order bvk.
        .{
            .version = 5,
            .spend_values = &.{500},
            .output_values = &.{500},
            .balance = 0,
            .zero_bvk = true,
            .spend_torsion = torsion_pts[1],
            .output_torsion = jubjub.Point.identity,
            .rk_torsion = torsion_pts[3],
        },
        .{
            .version = 4,
            .spend_values = &.{ 300, 700 },
            .output_values = &.{ 400, 600 },
            .balance = 0,
            .zero_bvk = false,
            .spend_torsion = torsion_pts[2],
            .output_torsion = torsion_pts[5],
            .rk_torsion = torsion_pts[7],
        },
    };

    for (specs) |spec| {
        const tx = test_build_synthetic_tx(&bufs, spec, sighash, rng);
        try verify(&tx, sighash);
    }
}

test "small-order points rejected in spend cv, spend rk, output cv, and output epk" {
    var prng = std.Random.DefaultPrng.init(0x5a61_706c_696e_6702);
    const rng = prng.random();
    const torsion_pts = test_small_order_points();
    var sighash: [32]u8 = undefined;
    rng.bytes(&sighash);

    for ([_]u32{ 4, 5, 6 }) |ver| {
        var bufs: TestSyntheticBufs = .{};
        const base_tx = test_build_synthetic_tx(&bufs, .{
            .version = ver,
            .spend_values = &.{150},
            .output_values = &.{100},
            .balance = 50,
        }, sighash, rng);
        try verify(&base_tx, sighash);

        const rk_off: usize = if (ver == 4) 96 else 64;
        for (torsion_pts) |tpt| {
            const tbytes = tpt.to_bytes();
            var bad_spends: [spend_v4_len]u8 = undefined;
            const s_len = base_tx.sapling.spends.len;
            @memcpy(bad_spends[0..s_len], base_tx.sapling.spends);
            @memcpy(bad_spends[0..32], &tbytes);
            var tx_bad = base_tx;
            tx_bad.sapling.spends = bad_spends[0..s_len];
            try std.testing.expectError(error.SmallOrderValueCommitment, verify(&tx_bad, sighash));

            @memcpy(bad_spends[0..s_len], base_tx.sapling.spends);
            @memcpy(bad_spends[rk_off .. rk_off + 32], &tbytes);
            tx_bad = base_tx;
            tx_bad.sapling.spends = bad_spends[0..s_len];
            try std.testing.expectError(error.SmallOrderSpendKey, verify(&tx_bad, sighash));

            var bad_outputs: [output_v4_len]u8 = undefined;
            const o_len = base_tx.sapling.outputs.len;
            @memcpy(bad_outputs[0..o_len], base_tx.sapling.outputs);
            @memcpy(bad_outputs[0..32], &tbytes);
            tx_bad = base_tx;
            tx_bad.sapling.outputs = bad_outputs[0..o_len];
            try std.testing.expectError(error.SmallOrderValueCommitment, verify(&tx_bad, sighash));

            @memcpy(bad_outputs[0..o_len], base_tx.sapling.outputs);
            @memcpy(bad_outputs[64..96], &tbytes);
            tx_bad = base_tx;
            tx_bad.sapling.outputs = bad_outputs[0..o_len];
            try std.testing.expectError(error.SmallOrderEphemeralKey, verify(&tx_bad, sighash));
        }
    }
}

test "non-canonical ZIP 216 points rejected for cv, rk, epk, and signature R" {
    var prng = std.Random.DefaultPrng.init(0x5a61_706c_696e_6703);
    const rng = prng.random();
    var bufs: TestSyntheticBufs = .{};
    var sighash: [32]u8 = undefined;
    rng.bytes(&sighash);
    const base_tx = test_build_synthetic_tx(&bufs, .{
        .version = 5,
        .spend_values = &.{150},
        .output_values = &.{100},
        .balance = 50,
    }, sighash, rng);

    var noncanon_id = jubjub.Point.identity.to_bytes();
    noncanon_id[31] |= 0x80;
    var noncanon_neg1 = jubjub.Fq.one.neg().to_bytes();
    noncanon_neg1[31] |= 0x80;
    const bad_encodings = [_][32]u8{ noncanon_id, noncanon_neg1, @splat(0xff) };

    for (bad_encodings) |bad_pt| {
        var bad_spends: [spend_v5_len]u8 = base_tx.sapling.spends[0..spend_v5_len].*;
        @memcpy(bad_spends[0..32], &bad_pt);
        var tx_bad = base_tx;
        tx_bad.sapling.spends = &bad_spends;
        try std.testing.expectError(error.InvalidValueCommitment, verify(&tx_bad, sighash));

        bad_spends = base_tx.sapling.spends[0..spend_v5_len].*;
        @memcpy(bad_spends[64..96], &bad_pt);
        tx_bad = base_tx;
        tx_bad.sapling.spends = &bad_spends;
        try std.testing.expectError(error.InvalidSpendKey, verify(&tx_bad, sighash));

        var bad_outputs: [output_v5_len]u8 = base_tx.sapling.outputs[0..output_v5_len].*;
        @memcpy(bad_outputs[64..96], &bad_pt);
        tx_bad = base_tx;
        tx_bad.sapling.outputs = &bad_outputs;
        try std.testing.expectError(error.InvalidEphemeralKey, verify(&tx_bad, sighash));

        var bad_auth: [groth16_proof_len * 2 + sig_len * 2]u8 = undefined;
        @memcpy(&bad_auth, base_tx.sapling.auth);
        @memcpy(bad_auth[groth16_proof_len .. groth16_proof_len + 32], &bad_pt);
        tx_bad = base_tx;
        tx_bad.sapling.auth = &bad_auth;
        try std.testing.expectError(error.InvalidSpendSignatureEncoding, verify(&tx_bad, sighash));

        @memcpy(&bad_auth, base_tx.sapling.auth);
        @memcpy(bad_auth[bad_auth.len - sig_len .. bad_auth.len - 32], &bad_pt);
        tx_bad = base_tx;
        tx_bad.sapling.auth = &bad_auth;
        try std.testing.expectError(
            error.InvalidBindingSignatureEncoding,
            verify(&tx_bad, sighash),
        );
    }
}

test "non-canonical field anchors, cmu, and signature scalars rejected in v4 and v5" {
    var prng = std.Random.DefaultPrng.init(0x5a61_706c_696e_6704);
    const rng = prng.random();
    var sighash: [32]u8 = undefined;
    rng.bytes(&sighash);

    var fq_mod_bytes: [32]u8 = undefined;
    std.mem.writeInt(u256, &fq_mod_bytes, jubjub.fq_modulus, .little);
    var fr_mod_bytes: [32]u8 = undefined;
    std.mem.writeInt(u256, &fr_mod_bytes, jubjub.fr_modulus, .little);

    // v4 per-spend anchor and spend/binding S >= r_J.
    var bufs_v4: TestSyntheticBufs = .{};
    const tx_v4 = test_build_synthetic_tx(&bufs_v4, .{
        .version = 4,
        .spend_values = &.{200},
        .output_values = &.{100},
        .balance = 100,
    }, sighash, rng);
    var bad_v4_spends: [spend_v4_len]u8 = tx_v4.sapling.spends[0..spend_v4_len].*;
    @memcpy(bad_v4_spends[32..64], &fq_mod_bytes);
    var tx_bad = tx_v4;
    tx_bad.sapling.spends = &bad_v4_spends;
    try std.testing.expectError(error.InvalidAnchor, verify(&tx_bad, sighash));

    bad_v4_spends = tx_v4.sapling.spends[0..spend_v4_len].*;
    @memcpy(bad_v4_spends[352..384], &fr_mod_bytes);
    tx_bad = tx_v4;
    tx_bad.sapling.spends = &bad_v4_spends;
    try std.testing.expectError(error.InvalidSpendSignatureScalar, verify(&tx_bad, sighash));

    // v5 shared anchor, cmu, spend S, and binding S.
    var bufs_v5: TestSyntheticBufs = .{};
    const tx_v5 = test_build_synthetic_tx(&bufs_v5, .{
        .version = 5,
        .spend_values = &.{200},
        .output_values = &.{100},
        .balance = 100,
    }, sighash, rng);
    tx_bad = tx_v5;
    tx_bad.sapling.anchor = &fq_mod_bytes;
    try std.testing.expectError(error.InvalidAnchor, verify(&tx_bad, sighash));

    var bad_out: [output_v5_len]u8 = tx_v5.sapling.outputs[0..output_v5_len].*;
    @memcpy(bad_out[32..64], &fq_mod_bytes);
    tx_bad = tx_v5;
    tx_bad.sapling.outputs = &bad_out;
    try std.testing.expectError(error.InvalidNoteCommitment, verify(&tx_bad, sighash));

    var bad_auth: [groth16_proof_len * 2 + sig_len * 2]u8 = undefined;
    @memcpy(&bad_auth, tx_v5.sapling.auth);
    @memcpy(bad_auth[groth16_proof_len + 32 .. groth16_proof_len + 64], &fr_mod_bytes);
    tx_bad = tx_v5;
    tx_bad.sapling.auth = &bad_auth;
    try std.testing.expectError(error.InvalidSpendSignatureScalar, verify(&tx_bad, sighash));

    @memcpy(&bad_auth, tx_v5.sapling.auth);
    @memcpy(bad_auth[bad_auth.len - 32 .. bad_auth.len], &fr_mod_bytes);
    tx_bad = tx_v5;
    tx_bad.sapling.auth = &bad_auth;
    try std.testing.expectError(error.InvalidBindingSignatureScalar, verify(&tx_bad, sighash));
}

test "version boundaries, empty bundle rules, overflow and malformed bundles" {
    const sighash: [32]u8 = @splat(0xaa);

    for ([_]u32{ 0, 7, std.math.maxInt(u32) }) |bad_v| {
        const tx = transaction.Tx{ .version = bad_v };
        try std.testing.expectError(error.UnsupportedVersion, verify(&tx, sighash));
    }

    for ([_]u32{ 1, 2, 3 }) |pre_v| {
        var pre_tx = transaction.Tx{ .version = pre_v };
        try verify(&pre_tx, sighash);
        pre_tx.sapling.balance = 1;
        try std.testing.expectError(error.UnsupportedVersion, verify(&pre_tx, sighash));
    }

    for ([_]u32{ 4, 5, 6 }) |ver| {
        var empty_tx = transaction.Tx{ .version = ver };
        try verify(&empty_tx, sighash);
        empty_tx.sapling.balance = -1;
        try std.testing.expectError(error.NonZeroEmptyBalance, verify(&empty_tx, sighash));
        empty_tx.sapling.balance = 0;
        empty_tx.sapling.auth = &.{0};
        try std.testing.expectError(error.MalformedBundle, verify(&empty_tx, sighash));
    }

    // Overflowing counts, mismatched slices, unexpected anchor, and impossible balance signs.
    const huge = transaction.Tx{
        .version = 5,
        .sapling = .{ .spend_count = std.math.maxInt(u32) },
    };
    try std.testing.expectError(error.MalformedBundle, verify(&huge, sighash));

    const v4_with_anchor = transaction.Tx{
        .version = 4,
        .sapling = .{ .spend_count = 1, .spends = &.{0}, .anchor = &.{0}, .auth = &.{0} },
    };
    try std.testing.expectError(error.MalformedBundle, verify(&v4_with_anchor, sighash));

    const bad_pos = transaction.Tx{
        .version = 5,
        .sapling = .{ .output_count = 1, .balance = 1 },
    };
    try std.testing.expectError(error.BalanceOutOfRange, verify(&bad_pos, sighash));

    const bad_neg = transaction.Tx{
        .version = 5,
        .sapling = .{ .spend_count = 1, .balance = -1 },
    };
    try std.testing.expectError(error.BalanceOutOfRange, verify(&bad_neg, sighash));
}

test "deterministic seeded property test across random v4, v5, and v6 bundles" {
    var prng = std.Random.DefaultPrng.init(0x5a61_706c_696e_6705);
    const rng = prng.random();
    const torsion_pts = test_small_order_points();
    var bufs: TestSyntheticBufs = .{};

    var trial: u32 = 0;
    while (trial < 24) : (trial += 1) {
        const version: u32 = 4 + (trial % 3);
        var sc: u32 = rng.intRangeAtMost(u32, 0, 3);
        const oc: u32 = rng.intRangeAtMost(u32, 0, 3);
        if (sc == 0 and oc == 0) sc = 1;

        var sv_buf: [3]u64 = .{ 0, 0, 0 };
        var ov_buf: [3]u64 = .{ 0, 0, 0 };
        var bal: i64 = 0;
        for (0..sc) |i| {
            sv_buf[i] = rng.intRangeAtMost(u64, 0, 10_000_000);
            bal += @intCast(sv_buf[i]);
        }
        for (0..oc) |i| {
            ov_buf[i] = rng.intRangeAtMost(u64, 0, 10_000_000);
            bal -= @intCast(ov_buf[i]);
        }

        var sighash: [32]u8 = undefined;
        rng.bytes(&sighash);
        const tx = test_build_synthetic_tx(&bufs, .{
            .version = version,
            .spend_values = sv_buf[0..sc],
            .output_values = ov_buf[0..oc],
            .balance = bal,
            .zero_bvk = (trial % 4 == 0),
            .spend_torsion = torsion_pts[rng.int(u3)],
            .output_torsion = torsion_pts[rng.int(u3)],
            .rk_torsion = torsion_pts[rng.int(u3)],
        }, sighash, rng);
        try verify(&tx, sighash);

        // Single-bit sighash corruption must fail whenever a non-small-order key signs it.
        // When sc == 0 and zero_bvk is true, [8]bvk == O_J so the cofactor check drops c.
        var bad_hash = sighash;
        bad_hash[rng.intRangeAtMost(usize, 0, 31)] ^= @as(u8, 1) << rng.int(u3);
        const zero_bvk = (trial % 4 == 0);
        if (sc > 0) {
            try std.testing.expectError(error.InvalidSpendSignature, verify(&tx, bad_hash));
        } else if (!zero_bvk) {
            try std.testing.expectError(error.InvalidBindingSignature, verify(&tx, bad_hash));
        } else {
            try verify(&tx, bad_hash);
        }

        // Off-by-one valueBalance corruption must always fail.
        var bad_bal = tx;
        bad_bal.sapling.balance = if (sc == 0) bal - 1 else bal + 1;
        try std.testing.expectError(error.InvalidBindingSignature, verify(&bad_bal, sighash));
    }
}
