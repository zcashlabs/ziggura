//! Native Zcash Sapling (V4-V6) and Sprout (V4) Groth16 transaction proof verification.
//!
//! Protocol specification and provenance:
//! - Zcash Protocol Specification §4.3, §4.4, §4.5, §4.17.2, §4.17.3, §5.4.1.4, §5.4.10,
//!   §7.1-§7.4, and ZIP 216 / ZIP 225.
//! - Sapling Spend & Output public input layouts follow `zakura-sapling-crypto`
//!   (`../common/crates/sapling-crypto/src/verifier.rs`, MIT OR Apache-2.0).
//! - Sprout JoinSplit Groth16 public input multipacking and `h_sig` follow `zcash_proofs`
//!   (`../common/crates/zcash_proofs/src/sprout.rs`, MIT OR Apache-2.0), `bellman`
//!   (`../common/crates/bellman/src/gadgets/multipack.rs`, MIT OR Apache-2.0), and
//!   `zakura-consensus` (`../zakura/crates/zakura-consensus/src/primitives/groth16.rs`,
//!   MIT OR Apache-2.0).
//! - RedJubjub spendAuthSig / bindingSig and Sprout Ed25519 joinSplitSig are verified
//!   separately; this module verifies all Groth16 statements, curve encodings, and proofs.
const std = @import("std");
const assert = std.debug.assert;
const bls12 = @import("../../crypto/root.zig").bls12;
const jubjub = @import("../../crypto/root.zig").jubjub;
const codec = @import("../../common/root.zig").codec;
const transaction = @import("../../chain/root.zig").transaction;
const vk = @import("groth16_vk.zig");
const batch = @import("groth16_batch.zig");

pub const Random = batch.Random;
pub const batch_size: u32 = batch.capacity;

pub const Error = vk.Error || error{
    InvalidValueCommitment,
    SmallOrderValueCommitment,
    InvalidSpendAuthKey,
    SmallOrderSpendAuthKey,
    InvalidEphemeralKey,
    SmallOrderEphemeralKey,
    InvalidAnchor,
    InvalidNoteCommitment,
    InvalidJoinSplitValue,
    UnsupportedJoinSplitVersion,
    InvalidBundleLayout,
};

pub const sapling_v4_spend_size: u32 = 384;
pub const sapling_v4_output_size: u32 = 948;
pub const sapling_modern_spend_size: u32 = 96;
pub const sapling_modern_output_size: u32 = 756;
pub const sprout_groth16_joinsplit_size: u32 = 1698;

const sprout_public_bytes_len: u32 = 272;
const bls12_fr_capacity_bits: u32 = 254;
const sprout_input_count: u32 = 9;
const sapling_spend_input_count: u32 = 7;
const sapling_output_input_count: u32 = 5;

/// Pinned, startup-initialized Groth16 verifying keys for Sapling and Sprout (~122 KiB).
/// Zero heap allocation; initialize once in-place via `Keys.init`.
pub const Keys = struct {
    initialized: bool = false,
    sapling_spend: vk.PreparedKey(vk.sapling_spend_ic_count) = undefined,
    sapling_output: vk.PreparedKey(vk.sapling_output_ic_count) = undefined,
    sprout: vk.PreparedKey(vk.sprout_ic_count) = undefined,

    /// Decode, digest-verify, and precompute all embedded Zcash Groth16 verifying keys in-place.
    pub fn init(self: *Keys) Error!void {
        self.initialized = false;
        try self.sapling_spend.init_from_bellman_vk(
            vk.sapling_spend_vk_bytes,
            &vk.sapling_spend_sha256,
        );
        try self.sapling_output.init_from_bellman_vk(
            vk.sapling_output_vk_bytes,
            &vk.sapling_output_sha256,
        );
        try self.sprout.init_from_bellman_vk(
            vk.sprout_vk_bytes,
            &vk.sprout_sha256,
        );
        self.initialized = true;
        assert(self.initialized);
        assert(self.sapling_spend.alpha_g1_beta_g2.eql(&self.sapling_output.alpha_g1_beta_g2));
        assert(self.sapling_spend.alpha_g1_beta_g2.eql(&self.sprout.alpha_g1_beta_g2));
    }
};

/// Verify all Sapling Spend and Output Groth16 proofs in a decoded V4, V5, or V6 transaction.
/// Transactions without Sapling spends or outputs succeed immediately.
pub fn verify_sapling(keys: *const Keys, t: *const transaction.Tx) Error!void {
    assert(keys.initialized);
    assert(t.version >= 1 and t.version <= 6);
    const s = &t.sapling;
    if (s.spend_count == 0 and s.output_count == 0) return;
    try check_layout(t);
    for (0..s.spend_count) |i| {
        const part = try spend(t, @intCast(i));
        try keys.sapling_spend.verify(part.proof, &part.inputs);
    }
    for (0..s.output_count) |i| {
        const part = try output(t, @intCast(i));
        try keys.sapling_output.verify(part.proof, &part.inputs);
    }
}

/// One bounded work item. Number the spends first, then the outputs. A range
/// spanning both circuits must satisfy two different verification equations.
pub fn verify_sapling_range(
    keys: *const Keys,
    t: *const transaction.Tx,
    start: u32,
    end: u32,
    random: ?*Random,
) Error!void {
    assert(keys.initialized);
    try check_layout(t);
    const split = t.sapling.spend_count;
    if (start >= end or end > split + t.sapling.output_count) return error.InvalidBundleLayout;
    if (end - start > batch_size) return error.InvalidBundleLayout;
    if (start < split) {
        const count = @min(end, split) - start;
        assert(count > 0 and count <= batch_size);
        var parts: [batch_size]batch.Statement(7) = undefined;
        for (0..count) |i| parts[i] = try spend(t, start + @as(u32, @intCast(i)));
        try batch.verify(7, &keys.sapling_spend, parts[0..count], random);
    }
    if (end > split) {
        const first = @max(start, split) - split;
        const count = end - split - first;
        assert(count > 0 and count <= batch_size);
        var parts: [batch_size]batch.Statement(5) = undefined;
        for (0..count) |i| parts[i] = try output(t, first + @as(u32, @intCast(i)));
        try batch.verify(5, &keys.sapling_output, parts[0..count], random);
    }
}

/// Verify all Sprout Groth16 JoinSplit proofs in a decoded V4 transaction.
/// Rejects V2/V3 BCTV14 JoinSplits (fail closed); empty JoinSplits succeed in all versions.
pub fn verify_sprout(keys: *const Keys, t: *const transaction.Tx) Error!void {
    assert(keys.initialized);
    assert(t.version >= 1 and t.version <= 6);
    if (t.joinsplits.len == 0) return;
    if (t.version != 4) return error.UnsupportedJoinSplitVersion;
    if (t.joinsplits.len > codec.max_block) return error.InvalidBundleLayout;
    if (t.joinsplits.len % sprout_groth16_joinsplit_size != 0) return error.InvalidBundleLayout;
    if (t.join_key.len != 32) return error.InvalidBundleLayout;
    const js_count: u32 = @intCast(@divExact(t.joinsplits.len, sprout_groth16_joinsplit_size));
    assert(js_count > 0);
    const join_key = t.join_key[0..32];
    var i: u32 = 0;
    while (i < js_count) : (i += 1) {
        const start = i * sprout_groth16_joinsplit_size;
        const js = t.joinsplits[start..][0..sprout_groth16_joinsplit_size];
        try verify_sprout_joinsplit(&keys.sprout, js, join_key);
    }
    assert(i == js_count);
}

/// Verify a single Sapling Spend statement and 192-byte compressed Groth16 proof.
pub fn verify_sapling_spend(
    spend_vk: *const vk.PreparedKey(vk.sapling_spend_ic_count),
    cv_bytes: *const [32]u8,
    anchor_bytes: *const [32]u8,
    nullifier: *const [32]u8,
    rk_bytes: *const [32]u8,
    proof_bytes: *const [vk.proof_size]u8,
) Error!void {
    assert(!spend_vk.neg_gamma_g2.infinity);
    const anchor = bls12.Fr.from_bytes_le(anchor_bytes) catch return error.InvalidAnchor;
    assert(anchor.is_canonical());
    const inputs = try spend_inputs(cv_bytes, &anchor, nullifier, rk_bytes);
    return spend_vk.verify(proof_bytes, &inputs);
}

/// Verify a single Sapling Output statement and 192-byte compressed Groth16 proof.
pub fn verify_sapling_output(
    output_vk: *const vk.PreparedKey(vk.sapling_output_ic_count),
    cv_bytes: *const [32]u8,
    cmu_bytes: *const [32]u8,
    epk_bytes: *const [32]u8,
    proof_bytes: *const [vk.proof_size]u8,
) Error!void {
    assert(!output_vk.neg_gamma_g2.infinity);
    const inputs = try output_inputs(cv_bytes, cmu_bytes, epk_bytes);
    assert(inputs.len == sapling_output_input_count);
    return output_vk.verify(proof_bytes, &inputs);
}

fn output_inputs(
    cv_bytes: *const [32]u8,
    cmu_bytes: *const [32]u8,
    epk_bytes: *const [32]u8,
) Error![sapling_output_input_count]bls12.Fr {
    comptime assert(sapling_output_input_count == 5);
    const cv = try decode_jubjub_non_small(
        cv_bytes,
        error.InvalidValueCommitment,
        error.SmallOrderValueCommitment,
    );
    const epk = try decode_jubjub_non_small(
        epk_bytes,
        error.InvalidEphemeralKey,
        error.SmallOrderEphemeralKey,
    );
    const cmu = bls12.Fr.from_bytes_le(cmu_bytes) catch return error.InvalidNoteCommitment;
    const inputs: [sapling_output_input_count]bls12.Fr = .{
        fq_to_fr(cv.u),
        fq_to_fr(cv.v),
        fq_to_fr(epk.u),
        fq_to_fr(epk.v),
        cmu,
    };
    assert(inputs[4].is_canonical());
    return inputs;
}

/// Verify a single 1698-byte Sprout Groth16 JoinSplit description against `join_key`.
pub fn verify_sprout_joinsplit(
    sprout_vk: *const vk.PreparedKey(vk.sprout_ic_count),
    js: *const [sprout_groth16_joinsplit_size]u8,
    join_key: *const [32]u8,
) Error!void {
    assert(!sprout_vk.neg_gamma_g2.infinity);
    const vpub_old = std.mem.readInt(u64, js[0..8], .little);
    const vpub_new = std.mem.readInt(u64, js[8..16], .little);
    const max_money_u64: u64 = @intCast(codec.max_money);
    if (vpub_old > max_money_u64 or vpub_new > max_money_u64) return error.InvalidJoinSplitValue;
    // Zcash Protocol Specification §4.3: either vpub_old or vpub_new MUST be zero.
    if (vpub_old != 0 and vpub_new != 0) return error.InvalidJoinSplitValue;

    const rt = js[16..48];
    const nf1 = js[48..80];
    const nf2 = js[80..112];
    const cm1 = js[112..144];
    const cm2 = js[144..176];
    const random_seed = js[208..240];
    const mac1 = js[240..272];
    const mac2 = js[272..304];
    const proof_bytes = js[304..496];

    const h_sig = compute_sprout_hsig(random_seed, nf1, nf2, join_key);
    var public_bytes: [sprout_public_bytes_len]u8 = undefined;
    @memcpy(public_bytes[0..32], rt);
    @memcpy(public_bytes[32..64], &h_sig);
    @memcpy(public_bytes[64..96], nf1);
    @memcpy(public_bytes[96..128], mac1);
    @memcpy(public_bytes[128..160], nf2);
    @memcpy(public_bytes[160..192], mac2);
    @memcpy(public_bytes[192..224], cm1);
    @memcpy(public_bytes[224..256], cm2);
    @memcpy(public_bytes[256..264], js[0..8]);
    @memcpy(public_bytes[264..272], js[8..16]);

    const inputs = pack_sprout_inputs(&public_bytes);
    assert(inputs.len == sprout_input_count);
    return sprout_vk.verify(proof_bytes, &inputs);
}

/// Compute Sprout h_Sig = BLAKE2b-256("ZcashComputehSig", random_seed || nf1 || nf2 || join_key).
pub fn compute_sprout_hsig(
    random_seed: *const [32]u8,
    nf1: *const [32]u8,
    nf2: *const [32]u8,
    join_key: *const [32]u8,
) [32]u8 {
    comptime assert("ZcashComputehSig".len == 16);
    const out = codec.digest("ZcashComputehSig", .{ random_seed, nf1, nf2, join_key });
    assert(out.len == 32);
    return out;
}

/// Pack a 32-byte Sapling nullifier (256 LE bits) into 2 BLS12-381 scalars (254 + 2 bits).
pub fn pack_sapling_nullifier(nullifier: *const [32]u8) [2]bls12.Fr {
    comptime assert(bls12_fr_capacity_bits == 254);
    var low = nullifier.*;
    const high: u8 = low[31] >> 6;
    low[31] &= 0x3f;
    const lo = bls12.Fr.from_bytes_le(&low) catch unreachable;
    const hi = bls12.Fr.from_u64(high);
    assert(high <= 3);
    assert(lo.is_canonical());
    return .{ lo, hi };
}

/// Pack 272 Sprout public-input bytes (2176 MSB-first bits per byte) into 9 BLS12-381 scalars.
pub fn pack_sprout_inputs(raw: *const [sprout_public_bytes_len]u8) [sprout_input_count]bls12.Fr {
    comptime assert(sprout_public_bytes_len * 8 == 2176);
    comptime assert(8 * bls12_fr_capacity_bits + 144 == 2176);
    var out: [sprout_input_count]bls12.Fr = undefined;
    var chunk_idx: u32 = 0;
    while (chunk_idx < sprout_input_count) : (chunk_idx += 1) {
        const start_bit = chunk_idx * bls12_fr_capacity_bits;
        const bit_count: u32 = if (chunk_idx < 8) bls12_fr_capacity_bits else 144;
        var limbs = [4]u64{ 0, 0, 0, 0 };
        var k: u32 = 0;
        while (k < bit_count) : (k += 1) {
            const global_bit = start_bit + k;
            const byte_val = raw[global_bit / 8];
            const shift: u3 = @intCast(7 - (global_bit % 8));
            if (((byte_val >> shift) & 1) == 1) {
                limbs[k / 64] |= @as(u64, 1) << @intCast(k % 64);
            }
        }
        assert(limbs[3] < (@as(u64, 1) << 62));
        out[chunk_idx] = bls12.Fr.from_raw_unchecked(limbs);
    }
    assert(chunk_idx == sprout_input_count);
    return out;
}

// --- Internal Helpers ---

fn check_layout(t: *const transaction.Tx) Error!void {
    if (t.version < 4 or t.version > 6) return error.InvalidBundleLayout;
    const s = &t.sapling;
    const legacy = t.version == 4;
    const spend_len = if (legacy) sapling_v4_spend_size else sapling_modern_spend_size;
    const output_len = if (legacy) sapling_v4_output_size else sapling_modern_output_size;
    if (s.spend_count > codec.max_block / spend_len) return error.InvalidBundleLayout;
    if (s.output_count > codec.max_block / output_len) return error.InvalidBundleLayout;
    if (s.spends.len != s.spend_count * spend_len) return error.InvalidBundleLayout;
    if (s.outputs.len != s.output_count * output_len) return error.InvalidBundleLayout;
    assert(s.spends.len <= codec.max_block);
    assert(s.outputs.len <= codec.max_block);
    if (legacy) return;
    if (s.spend_count > 0 and s.anchor.len != 32) return error.InvalidBundleLayout;
    const expected = 256 * s.spend_count + 192 * s.output_count + 64;
    if (s.auth.len != expected) return error.InvalidBundleLayout;
}

fn spend(t: *const transaction.Tx, i: u32) Error!batch.Statement(7) {
    const s = &t.sapling;
    assert(i < s.spend_count);
    assert(t.version >= 4 and t.version <= 6);
    const legacy = t.version == 4;
    const stride = if (legacy) sapling_v4_spend_size else sapling_modern_spend_size;
    const sp = s.spends[i * stride ..][0..stride];
    const anchor_bytes = if (legacy) sp[32..64] else s.anchor[0..32];
    const anchor = bls12.Fr.from_bytes_le(anchor_bytes) catch return error.InvalidAnchor;
    const tail = if (legacy) sp[64..128] else sp[32..96];
    return .{
        .inputs = try spend_inputs(sp[0..32], &anchor, tail[0..32], tail[32..64]),
        .proof = if (legacy) sp[128..320] else s.auth[i * vk.proof_size ..][0..vk.proof_size],
    };
}

fn output(t: *const transaction.Tx, i: u32) Error!batch.Statement(5) {
    const s = &t.sapling;
    assert(i < s.output_count);
    assert(t.version >= 4 and t.version <= 6);
    const legacy = t.version == 4;
    const stride = if (legacy) sapling_v4_output_size else sapling_modern_output_size;
    const out = s.outputs[i * stride ..][0..stride];
    const offset = 256 * s.spend_count + i * vk.proof_size;
    return .{
        .inputs = try output_inputs(out[0..32], out[32..64], out[64..96]),
        .proof = if (legacy) out[756..948] else s.auth[offset..][0..vk.proof_size],
    };
}

fn spend_inputs(
    cv_bytes: *const [32]u8,
    anchor: *const bls12.Fr,
    nullifier: *const [32]u8,
    rk_bytes: *const [32]u8,
) Error![sapling_spend_input_count]bls12.Fr {
    assert(anchor.is_canonical());
    const rk = try decode_jubjub_non_small(
        rk_bytes,
        error.InvalidSpendAuthKey,
        error.SmallOrderSpendAuthKey,
    );
    const cv = try decode_jubjub_non_small(
        cv_bytes,
        error.InvalidValueCommitment,
        error.SmallOrderValueCommitment,
    );
    const packed_nf = pack_sapling_nullifier(nullifier);
    const inputs: [sapling_spend_input_count]bls12.Fr = .{
        fq_to_fr(rk.u),
        fq_to_fr(rk.v),
        fq_to_fr(cv.u),
        fq_to_fr(cv.v),
        anchor.*,
        packed_nf[0],
        packed_nf[1],
    };
    assert(inputs[5].is_canonical());
    return inputs;
}

fn decode_jubjub_non_small(
    bytes: *const [32]u8,
    invalid_err: Error,
    small_err: Error,
) Error!jubjub.AffinePoint {
    const pt = jubjub.AffinePoint.from_bytes(bytes.*) catch return invalid_err;
    if (pt.is_small_order()) return small_err;
    assert(pt.is_on_curve());
    assert(!pt.is_small_order());
    return pt;
}

fn fq_to_fr(coord: jubjub.Fq) bls12.Fr {
    const bytes = coord.to_bytes();
    assert((bytes[31] & 0x80) == 0);
    const out = bls12.Fr.from_bytes_le(&bytes) catch unreachable;
    assert(out.is_canonical());
    return out;
}

comptime {
    const fr_mod_u256: u256 =
        @as(u256, bls12.fr.modulus[0]) |
        (@as(u256, bls12.fr.modulus[1]) << 64) |
        (@as(u256, bls12.fr.modulus[2]) << 128) |
        (@as(u256, bls12.fr.modulus[3]) << 192);
    assert(jubjub.fq_modulus == fr_mod_u256);
    assert(sapling_v4_spend_size == 32 + 32 + 32 + 32 + 192 + 64);
    assert(sapling_v4_output_size == 32 + 32 + 32 + 580 + 80 + 192);
    assert(sapling_modern_spend_size == 32 + 32 + 32);
    assert(sapling_modern_output_size == 32 + 32 + 32 + 580 + 80);
    assert(sprout_groth16_joinsplit_size == 8 + 8 + 32 * 9 + 192 + 601 * 2);
}

// --- Tests ---

test {
    _ = vk;
}

fn parse_reversed_hex32(hex: *const [64]u8) ![32]u8 {
    var out: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&out, hex);
    std.mem.reverse(u8, &out);
    return out;
}

test "Sprout h_sig matches all 4 zcashd test_joinsplit known-answer vectors" {
    // Vectors from zcash/src/gtest/test_joinsplit.cpp (MIT license, display/reversed byte order).
    const cases = [_][5]*const [64]u8{
        .{
            "6161616161616161616161616161616161616161616161616161616161616161",
            "6262626262626262626262626262626262626262626262626262626262626262",
            "6363636363636363636363636363636363636363636363636363636363636363",
            "6464646464646464646464646464646464646464646464646464646464646464",
            "a8cba69f1fa329c055756b4af900f8a00b61e44f4cb8a1824ceb58b90a5b8113",
        },
        .{
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "697322276b5dd93b12fb1fcbd2144b2960f24c73aac6c6a0811447be1e7f1e19",
        },
        .{
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "4961048919f0ca79d49c9378c36a91a8767060001f4212fe6f7d426f3ccf9f32",
        },
        .{
            "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
            "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
            "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
            "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
            "b61110ec162693bc3d9ca7fb0eec3afd2e278e2f41394b3ff11d7cb761ad4b27",
        },
    };
    for (cases) |c| {
        const rs = try parse_reversed_hex32(c[0]);
        const nf1 = try parse_reversed_hex32(c[1]);
        const nf2 = try parse_reversed_hex32(c[2]);
        const pk = try parse_reversed_hex32(c[3]);
        const expected = try parse_reversed_hex32(c[4]);
        const actual = compute_sprout_hsig(&rs, &nf1, &nf2, &pk);
        try std.testing.expectEqualSlices(u8, &expected, &actual);
    }
}

test "Sapling nullifier packing and Sprout multipacking match naive bit accumulation" {
    // Check single-bit boundary transitions across all 256 nullifier bit positions.
    for (0..256) |bit| {
        var nf = [_]u8{0} ** 32;
        nf[bit / 8] = @as(u8, 1) << @intCast(bit % 8);
        const packed_nf = pack_sapling_nullifier(&nf);
        if (bit < 254) {
            try std.testing.expect(packed_nf[1].is_zero());
            try std.testing.expect(!packed_nf[0].is_zero());
        } else {
            try std.testing.expect(packed_nf[0].is_zero());
            const exp_hi = bls12.Fr.from_u64(@as(u64, 1) << @intCast(bit - 254));
            try std.testing.expect(packed_nf[1].eql(&exp_hi));
        }
    }

    // Compare pack_sprout_inputs against direct bit-by-bit Fr.double() + Fr.add() accumulation.
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_7370);
    var buf: [sprout_public_bytes_len]u8 = undefined;
    prng.random().bytes(&buf);
    const fast = pack_sprout_inputs(&buf);
    for (0..sprout_input_count) |chunk_idx| {
        const start_bit: u32 = @intCast(chunk_idx * 254);
        const bit_count: u32 = if (chunk_idx < 8) 254 else 144;
        var acc = bls12.Fr.zero;
        var coeff = bls12.Fr.one;
        for (0..bit_count) |k| {
            const gbit: u32 = start_bit + @as(u32, @intCast(k));
            const b = (buf[gbit / 8] >> @intCast(7 - (gbit % 8))) & 1;
            if (b == 1) acc = acc.add(&coeff);
            coeff = coeff.double();
        }
        try std.testing.expect(fast[chunk_idx].eql(&acc));
    }
}

fn build_zcashd_sprout_joinsplit() ![sprout_groth16_joinsplit_size]u8 {
    // Upstream zcashd test_joinsplit.cpp Groth16 JoinSplit vector (MIT license).
    var js = [_]u8{0} ** sprout_groth16_joinsplit_size;
    std.mem.writeInt(u64, js[0..8], 0x0a, .little);
    std.mem.writeInt(u64, js[8..16], 0, .little);
    _ = try std.fmt.hexToBytes(
        js[16..48],
        "d7c612c817793191a1e68652121876d6b3bde40f4fa52bc314145ce6e5cdd259",
    );
    _ = try std.fmt.hexToBytes(
        js[48..80],
        "f9ad4eed10c97ff8fde3c63512242d3937c0e2836389a95b972c50fb942f775b",
    );
    _ = try std.fmt.hexToBytes(
        js[80..112],
        "df6eb39839a549f0df24cdebbb23ca7107e84d2e6bd0294a8b1bfbd0fae7800c",
    );
    _ = try std.fmt.hexToBytes(
        js[112..144],
        "0d595308a445d07eb62c7c13cb9f2630dfd39e6a060e98a9788c92bddbaea538",
    );
    _ = try std.fmt.hexToBytes(
        js[144..176],
        "ee7d9622c410878a218ed8a8a6a10b11ddbda83cb2a627508354bfa490e0f33e",
    );
    _ = try std.fmt.hexToBytes(
        js[208..240],
        "6a14e910a94ef500043a42417d8d2b4124ab35dc1e14ddf830ebcf972e850807",
    );
    _ = try std.fmt.hexToBytes(
        js[240..272],
        "630d39f963960e9092e518cef4c84853c13ef9fc759cbecdd2ed61d1070c82e6",
    );
    _ = try std.fmt.hexToBytes(
        js[272..304],
        "1c8dcec25f816d0177ac29958d0b8594ec669aed4a32d9fbeec3c57b4503f19a",
    );
    _ = try std.fmt.hexToBytes(
        js[304..496],
        "802bd3d746ba4831e10027c92e0e610618f619e3ce7ee087622bff86f19b5bc3" ++
            "292dacfd27506c8bff4c808035eb9c7685010235d47f1d77c5dcc212323e6972" ++
            "6f04a46e0bbdce17c64eeea36f443e25f21df2c39fe8a996bae899ab8f8ccf52" ++
            "054dc6a5553d0f86283e056aed8e6eabe11d85edf7948005ad9b982759f20e5d" ++
            "e54a59a1b80cd31ad4cc96419492886c91c4d7c521c327b47f4f5688067be2b1" ++
            "9eb8bc0b7bd357bf931ccf8bcc62a7e48a81cd287f00854767b41748f05edd5b",
    );
    return js;
}

test "real zcashd Sprout Groth16 JoinSplit verifies and rejects mutations and V2/V3" {
    var keys: Keys = undefined;
    try keys.init();

    var js = try build_zcashd_sprout_joinsplit();
    var join_key: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(
        &join_key,
        "63a144abc0524c9eade1db9de17aec4a39626a0fdb597b9ec6dda327ee9fe845",
    );

    const tx_valid: transaction.Tx = .{
        .version = 4,
        .joinsplits = &js,
        .join_key = &join_key,
    };
    try verify_sprout(&keys, &tx_valid);

    // Mutated join_key fails verification.
    var bad_key = join_key;
    bad_key[0] ^= 0x01;
    var tx_mut = tx_valid;
    tx_mut.join_key = &bad_key;
    try std.testing.expectError(error.InvalidProof, verify_sprout(&keys, &tx_mut));

    // Mutated anchor fails verification.
    var bad_js = js;
    bad_js[16] ^= 0x01;
    tx_mut = .{ .version = 4, .joinsplits = &bad_js, .join_key = &join_key };
    try std.testing.expectError(error.InvalidProof, verify_sprout(&keys, &tx_mut));

    // Both vpub_old and vpub_new non-zero rejected.
    bad_js = js;
    std.mem.writeInt(u64, bad_js[8..16], 1, .little);
    tx_mut = .{ .version = 4, .joinsplits = &bad_js, .join_key = &join_key };
    try std.testing.expectError(error.InvalidJoinSplitValue, verify_sprout(&keys, &tx_mut));

    // Identity proof A point rejected.
    bad_js = js;
    const id_g1 = bls12.G1Affine.identity.to_compressed();
    @memcpy(bad_js[304..352], &id_g1);
    tx_mut = .{ .version = 4, .joinsplits = &bad_js, .join_key = &join_key };
    try std.testing.expectError(error.IdentityProofPoint, verify_sprout(&keys, &tx_mut));

    // V2/V3 legacy BCTV14 JoinSplits are rejected fail-closed.
    const tx_v2: transaction.Tx = .{ .version = 2, .joinsplits = &js, .join_key = &join_key };
    try std.testing.expectError(error.UnsupportedJoinSplitVersion, verify_sprout(&keys, &tx_v2));
}

fn verify_block_sapling(keys: *const Keys, raw_block: []const u8) !struct {
    txs: u32,
    spends: u32,
    outputs: u32,
} {
    const block = @import("../block.zig");
    const parsed = try block.Parsed.parse(raw_block, .mainnet);
    var r = try codec.Reader.init(parsed.transactions);
    var txs: u32 = 0;
    var spends: u32 = 0;
    var outputs: u32 = 0;
    var i: u32 = 0;
    while (i < parsed.count) : (i += 1) {
        const t = try transaction.Tx.read(&r);
        try verify_sapling(keys, &t);
        try verify_sprout(keys, &t);
        if (t.sapling.spend_count + t.sapling.output_count > 0) {
            txs += 1;
            spends += t.sapling.spend_count;
            outputs += t.sapling.output_count;
        }
    }
    try std.testing.expectEqual(@as(u32, 0), r.left());
    return .{ .txs = txs, .spends = spends, .outputs = outputs };
}

test "real mainnet embedded blocks verify all V4, V5, and V6 Sapling proofs" {
    var keys: Keys = undefined;
    try keys.init();

    const r1 = try verify_block_sapling(&keys, @embedFile(
        "../../testdata/mainnet/main-1687106.bin",
    ));
    try std.testing.expectEqual(@as(u32, 6), r1.spends);
    try std.testing.expectEqual(@as(u32, 5), r1.outputs);

    const r2 = try verify_block_sapling(&keys, @embedFile(
        "../../testdata/mainnet/main-1687108.bin",
    ));
    try std.testing.expectEqual(@as(u32, 4), r2.spends);
    try std.testing.expectEqual(@as(u32, 2), r2.outputs);

    const r3 = try verify_block_sapling(&keys, @embedFile(
        "../../testdata/mainnet/main-1687121.bin",
    ));
    try std.testing.expectEqual(@as(u32, 0), r3.spends);
    try std.testing.expectEqual(@as(u32, 1), r3.outputs);

    const r4 = try verify_block_sapling(&keys, @embedFile(
        "../../testdata/mainnet/main-3543338.bin",
    ));
    try std.testing.expectEqual(@as(u32, 6), r4.spends);
    try std.testing.expectEqual(@as(u32, 7), r4.outputs);
}

test "real mainnet fixtures/nu7.zref verifies all 401 blocks' V4, V5, and V6 Sapling proofs" {
    const reference = @import("../../testing/root.zig").reference;
    const block = @import("../block.zig");
    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    var keys: Keys = undefined;
    try keys.init();

    var reader = try reference.Reader.init(data);
    var v4_proofs: u32 = 0;
    var v5_proofs: u32 = 0;
    var v6_proofs: u32 = 0;
    var blk_idx: u32 = 0;
    while (blk_idx < reference.count) : (blk_idx += 1) {
        const rec = try reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var r = try codec.Reader.init(parsed.transactions);
        var ti: u32 = 0;
        while (ti < parsed.count) : (ti += 1) {
            const t = try transaction.Tx.read(&r);
            const total = t.sapling.spend_count + t.sapling.output_count;
            if (total == 0) continue;
            // Verify every V4 tx plus every V5/V6 Sapling tx in ReleaseSafe (bounded in Debug).
            const full_scan = @import("builtin").mode != .Debug;
            const should_check = full_scan or (t.version == 4) or
                (t.version == 5 and v5_proofs < 4) or (t.version == 6 and v6_proofs < 4);
            if (!should_check) continue;
            try verify_sapling(&keys, &t);
            if (t.version == 4) v4_proofs += total;
            if (t.version == 5) v5_proofs += total;
            if (t.version == 6) v6_proofs += total;
        }
    }
    try std.testing.expectEqual(@as(u32, 2), v4_proofs);
    if (@import("builtin").mode != .Debug) {
        try std.testing.expectEqual(@as(u32, 52), v5_proofs);
        try std.testing.expectEqual(@as(u32, 80), v6_proofs);
    } else {
        try std.testing.expect(v5_proofs >= 4);
        try std.testing.expect(v6_proofs >= 4);
    }
}

fn find_sapling_tx(raw_block: []const u8, version: u32, need_spend: bool) !transaction.Tx {
    const block = @import("../block.zig");
    const parsed = try block.Parsed.parse(raw_block, .mainnet);
    var r = try codec.Reader.init(parsed.transactions);
    var i: u32 = 0;
    while (i < parsed.count) : (i += 1) {
        const t = try transaction.Tx.read(&r);
        if (t.version != version) continue;
        if (need_spend and t.sapling.spend_count > 0 and t.sapling.output_count > 0) return t;
        if (!need_spend and t.sapling.output_count > 0) return t;
    }
    return error.TestUnexpectedResult;
}

test "mutated real mainnet Sapling V5/V6 statements, small-order points, and identity proofs fail" {
    var keys: Keys = undefined;
    try keys.init();

    // Real V6 transaction with both spends and outputs from main-3543338.bin.
    const orig = try find_sapling_tx(@embedFile(
        "../../testdata/mainnet/main-3543338.bin",
    ), 6, true);
    try verify_sapling(&keys, &orig);

    var buf: [65536]u8 = undefined;
    try std.testing.expect(orig.raw.len <= buf.len);

    // 1. Mutate spend nullifier bit -> InvalidProof.
    @memcpy(buf[0..orig.raw.len], orig.raw);
    const nf_off = @intFromPtr(orig.sapling.spends.ptr) - @intFromPtr(orig.raw.ptr) + 32;
    buf[nf_off] ^= 1;
    try std.testing.expectError(
        error.InvalidProof,
        verify_sapling(&keys, &try transaction.Tx.decode(buf[0..orig.raw.len])),
    );

    // 2. Replace spend rk with canonical Jubjub identity (0, 1) -> SmallOrderSpendAuthKey.
    @memcpy(buf[0..orig.raw.len], orig.raw);
    const rk_off = @intFromPtr(orig.sapling.spends.ptr) - @intFromPtr(orig.raw.ptr) + 64;
    const jj_id = jubjub.AffinePoint.identity.to_bytes();
    @memcpy(buf[rk_off..][0..32], &jj_id);
    try std.testing.expectError(
        error.SmallOrderSpendAuthKey,
        verify_sapling(&keys, &try transaction.Tx.decode(buf[0..orig.raw.len])),
    );

    // 3. Replace spend cv with canonical Jubjub identity -> SmallOrderValueCommitment.
    @memcpy(buf[0..orig.raw.len], orig.raw);
    const cv_off = @intFromPtr(orig.sapling.spends.ptr) - @intFromPtr(orig.raw.ptr);
    @memcpy(buf[cv_off..][0..32], &jj_id);
    try std.testing.expectError(
        error.SmallOrderValueCommitment,
        verify_sapling(&keys, &try transaction.Tx.decode(buf[0..orig.raw.len])),
    );

    // 4. Non-canonical anchor (>= r) -> InvalidAnchor.
    @memcpy(buf[0..orig.raw.len], orig.raw);
    const anc_off = @intFromPtr(orig.sapling.anchor.ptr) - @intFromPtr(orig.raw.ptr);
    @memset(buf[anc_off..][0..32], 0xff);
    try std.testing.expectError(
        error.InvalidAnchor,
        verify_sapling(&keys, &try transaction.Tx.decode(buf[0..orig.raw.len])),
    );

    // 5. Replace spend proof A with G1 identity -> IdentityProofPoint.
    @memcpy(buf[0..orig.raw.len], orig.raw);
    const proof_off = @intFromPtr(orig.sapling.auth.ptr) - @intFromPtr(orig.raw.ptr);
    const id_g1 = bls12.G1Affine.identity.to_compressed();
    @memcpy(buf[proof_off..][0..48], &id_g1);
    try std.testing.expectError(
        error.IdentityProofPoint,
        verify_sapling(&keys, &try transaction.Tx.decode(buf[0..orig.raw.len])),
    );
}

test "mutated real mainnet Sapling V4 output statements, epk, cmu, and proof fail" {
    var keys: Keys = undefined;
    try keys.init();

    // Real V4 transaction with Sapling output from main-3543338.bin.
    const orig = try find_sapling_tx(@embedFile(
        "../../testdata/mainnet/main-3543338.bin",
    ), 4, false);
    try verify_sapling(&keys, &orig);

    var buf: [65536]u8 = undefined;
    try std.testing.expect(orig.raw.len <= buf.len);
    const out_off = @intFromPtr(orig.sapling.outputs.ptr) - @intFromPtr(orig.raw.ptr);

    // 1. Mutate output cmu by XORing LSB (stays canonical < r) -> InvalidProof.
    @memcpy(buf[0..orig.raw.len], orig.raw);
    buf[out_off + 32] ^= 1;
    try std.testing.expectError(
        error.InvalidProof,
        verify_sapling(&keys, &try transaction.Tx.decode(buf[0..orig.raw.len])),
    );

    // 2. Non-canonical output cmu (>= r) -> InvalidNoteCommitment.
    @memcpy(buf[0..orig.raw.len], orig.raw);
    @memset(buf[out_off + 32 ..][0..32], 0xff);
    try std.testing.expectError(
        error.InvalidNoteCommitment,
        verify_sapling(&keys, &try transaction.Tx.decode(buf[0..orig.raw.len])),
    );

    // 3. Small-order output epk -> SmallOrderEphemeralKey.
    @memcpy(buf[0..orig.raw.len], orig.raw);
    const jj_id = jubjub.AffinePoint.identity.to_bytes();
    @memcpy(buf[out_off + 64 ..][0..32], &jj_id);
    try std.testing.expectError(
        error.SmallOrderEphemeralKey,
        verify_sapling(&keys, &try transaction.Tx.decode(buf[0..orig.raw.len])),
    );

    // 4. Replace output proof B with G2 identity -> IdentityProofPoint.
    @memcpy(buf[0..orig.raw.len], orig.raw);
    const id_g2 = bls12.G2Affine.identity.to_compressed();
    @memcpy(buf[out_off + 756 + 48 ..][0..96], &id_g2);
    try std.testing.expectError(
        error.IdentityProofPoint,
        verify_sapling(&keys, &try transaction.Tx.decode(buf[0..orig.raw.len])),
    );

    // 5. Swap output proof A with an off-subgroup E1 3-torsion point -> InvalidProofEncoding.
    @memcpy(buf[0..orig.raw.len], orig.raw);
    @memset(buf[out_off + 756 ..][0..48], 0);
    buf[out_off + 756] = 0x80;
    try std.testing.expectError(
        error.InvalidProofEncoding,
        verify_sapling(&keys, &try transaction.Tx.decode(buf[0..orig.raw.len])),
    );
}

test "swapped V4 proofs, non-canonical ZIP 216, order-4 torsion, and bad layouts fail" {
    var keys: Keys = undefined;
    try keys.init();

    // Transparent V1 genesis coinbase passes both verifiers as no-ops.
    const genesis_tx = try transaction.Tx.decode(@embedFile(
        "../../testdata/mainnet/main-0.bin",
    )[1488..]);
    try verify_sapling(&keys, &genesis_tx);
    try verify_sprout(&keys, &genesis_tx);

    // Real V4 multi-spend tx (3 spends, 2 outputs) from main-1687106.bin.
    const orig = try find_sapling_tx(@embedFile(
        "../../testdata/mainnet/main-1687106.bin",
    ), 4, true);
    try verify_sapling(&keys, &orig);
    var buf: [65536]u8 = undefined;
    const sp_off = @intFromPtr(orig.sapling.spends.ptr) - @intFromPtr(orig.raw.ptr);

    // 1. Copy spend 1's valid proof over spend 0's proof -> InvalidProof.
    @memcpy(buf[0..orig.raw.len], orig.raw);
    @memcpy(
        buf[sp_off + 128 ..][0..192],
        orig.sapling.spends[sapling_v4_spend_size + 128 ..][0..192],
    );
    try std.testing.expectError(
        error.InvalidProof,
        verify_sapling(&keys, &try transaction.Tx.decode(buf[0..orig.raw.len])),
    );

    // 2. Non-canonical ZIP 216 Jubjub encoding (0, 1) with sign bit 1 -> InvalidValueCommitment.
    @memcpy(buf[0..orig.raw.len], orig.raw);
    var non_canon_jj = jubjub.AffinePoint.identity.to_bytes();
    non_canon_jj[31] |= 0x80;
    @memcpy(buf[sp_off..][0..32], &non_canon_jj);
    try std.testing.expectError(
        error.InvalidValueCommitment,
        verify_sapling(&keys, &try transaction.Tx.decode(buf[0..orig.raw.len])),
    );

    // 3. Order-4 Jubjub point (all zeros) for spend rk -> SmallOrderSpendAuthKey.
    @memcpy(buf[0..orig.raw.len], orig.raw);
    @memset(buf[sp_off + 96 ..][0..32], 0);
    try std.testing.expectError(
        error.SmallOrderSpendAuthKey,
        verify_sapling(&keys, &try transaction.Tx.decode(buf[0..orig.raw.len])),
    );

    // 4. Identity proof C in V4 spend -> IdentityProofPoint.
    @memcpy(buf[0..orig.raw.len], orig.raw);
    const id_g1 = bls12.G1Affine.identity.to_compressed();
    @memcpy(buf[sp_off + 128 + 144 ..][0..48], &id_g1);
    try std.testing.expectError(
        error.IdentityProofPoint,
        verify_sapling(&keys, &try transaction.Tx.decode(buf[0..orig.raw.len])),
    );

    // 5. Malformed bundle layout fails closed.
    const bad_layout: transaction.Tx = .{
        .version = 5,
        .sapling = .{ .spend_count = 1, .spends = &.{}, .auth = &.{} },
    };
    try std.testing.expectError(error.InvalidBundleLayout, verify_sapling(&keys, &bad_layout));
}

test "Sapling batch checks both circuits and rejects cancellation and identity" {
    const t = std.testing;
    const block = @import("../block.zig");
    const keys = try t.allocator.create(Keys);
    defer t.allocator.destroy(keys);
    try keys.init();
    var rng = Random.init(@splat(27));
    const raw = @embedFile("../../testdata/mainnet/main-1687106.bin");
    const b = try block.Parsed.parse(raw, .mainnet);
    var reader = try codec.Reader.init(b.transactions);
    var spends: [6]batch.Statement(7) = undefined;
    var outputs: [5]batch.Statement(5) = undefined;
    var ns: u32 = 0;
    var no: u32 = 0;
    for (0..b.count) |_| {
        const tr = try transaction.Tx.read(&reader);
        const s = &tr.sapling;
        const total = s.spend_count + s.output_count;
        if (total == 0) continue;
        try verify_sapling_range(keys, &tr, 0, total, &rng);
        try verify_sapling_range(keys, &tr, 0, total, null);
        const bad = error.InvalidBundleLayout;
        try t.expectError(bad, verify_sapling_range(keys, &tr, 0, total + 1, &rng));
        try t.expectError(bad, verify_sapling_range(keys, &tr, total, total, &rng));
        for (0..s.spend_count) |i| {
            spends[ns] = try spend(&tr, @intCast(i));
            ns += 1;
        }
        for (0..s.output_count) |i| {
            outputs[no] = try output(&tr, @intCast(i));
            no += 1;
        }
    }
    try t.expectEqual(spends.len, ns);
    try t.expectEqual(outputs.len, no);
    const svk = &keys.sapling_spend;
    const ovk = &keys.sapling_output;
    try t.expect(batch.combined(7, svk, &spends, &rng));
    try t.expect(batch.combined(5, ovk, &outputs, &rng));
    // With equal weights the two invalid public input offsets would cancel.
    spends[0].inputs[4] = spends[0].inputs[4].add(&bls12.Fr.one);
    spends[5].inputs[4] = spends[5].inputs[4].sub(&bls12.Fr.one);
    try t.expect(!batch.combined(7, svk, &spends, &rng));
    try t.expectError(error.InvalidProof, batch.verify(7, svk, &spends, &rng));
    var proof = outputs[1].proof.*;
    proof[0..48].* = bls12.G1Affine.identity.to_compressed();
    outputs[1].proof = &proof;
    try t.expect(!batch.combined(5, ovk, &outputs, &rng));
    try t.expectError(error.IdentityProofPoint, batch.verify(5, ovk, &outputs, &rng));
    @memset(&proof, 0);
    try t.expectError(error.InvalidProofEncoding, batch.verify(5, ovk, &outputs, &rng));
}
