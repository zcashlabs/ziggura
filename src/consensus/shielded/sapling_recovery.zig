//! Native Zcash Sapling zero-OVK coinbase output recovery and ZIP 212/213 validation.
//!
//! Implements Zcash Protocol Specification §4.20.3 (`DecryptUsingOVK`), §5.4.1.6
//! (`DiversifyHash^Sapling`), §5.4.1.7 (`PedersenHash`), §5.4.2 (`PRF^ock`, `PRF^expand`),
//! §5.4.5.3–5.4.5.4 (`KA^Sapling`, `KDF_Sapling`), §5.4.8.2 (`WindowedPedersenCommit`),
//! §5.5 (Sapling note plaintexts), ZIP 212, ZIP 213, and ZIP 216.
//!
//! Provenance and licenses for public curve constants:
//! - Pedersen hash segment generators `I_0..I_5` and note commitment randomness generator
//!   `R_cm` are defined by `FindGroupHash_J("Zcash_PH", LE32(m))` and
//!   `FindGroupHash_J("Zcash_PH", "r")` in Zcash Protocol Specification §5.4.1.7 / §5.4.8.2;
//!   coordinate literals cross-checked against `librustzcash` (`sapling-crypto/src/constants.rs`,
//!   dual-licensed MIT / Apache-2.0) and independently verified against `jubjub.find_group_hash`.
//!
//! Core verification uses zero heap allocation, zero I/O, bounded loops, explicit error sets,
//! and fails closed on any non-canonical encoding, authentication failure, or commitment mismatch.
const std = @import("std");
const codec = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const jubjub = @import("../../crypto/root.zig").jubjub;
const assert = std.debug.assert;

const Blake2b256 = std.crypto.hash.blake2.Blake2b256;
const Blake2b512 = std.crypto.hash.blake2.Blake2b512;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

pub const Rule = enum {
    before_zip212,
    grace,
    after_zip212,
};

pub const Error = error{
    InvalidTransaction,
    NotCoinbase,
    CoinbaseHasSpends,
    MalformedOutputs,
    InvalidShieldedBalance,
    InvalidValueCommitment,
    InvalidCommitmentEncoding,
    InvalidEphemeralKey,
    OutCiphertextAuthFailed,
    InvalidTransmissionKey,
    InvalidEphemeralSecret,
    EncCiphertextAuthFailed,
    InvalidLeadByte,
    InvalidDiversifier,
    InvalidCommitmentTrapdoor,
    EphemeralSecretMismatch,
    EphemeralKeyMismatch,
    NoteCommitmentMismatch,
    AmountOverflow,
};

pub const RecoveredNote = struct {
    lead_byte: u8,
    diversifier: [11]u8,
    pk_d: [32]u8,
    value: u64,
    rseed: [32]u8,
    memo: [512]u8,
};

pub const output_prefix_bytes: u32 = 756;
pub const v4_output_bytes: u32 = 948;
pub const v5_output_bytes: u32 = 756;
pub const enc_plaintext_bytes: u32 = 564;
pub const enc_ciphertext_bytes: u32 = 580;
pub const out_plaintext_bytes: u32 = 64;
pub const out_ciphertext_bytes: u32 = 80;
pub const max_money: u64 = @intCast(codec.max_money);

pub const zero_ovk: [32]u8 = @splat(0);
const zero_nonce: [12]u8 = @splat(0);

const prf_ock_personalization: [16]u8 = "Zcash_Derive_ock".*;
const kdf_sapling_personalization: [16]u8 = "Zcash_SaplingKDF".*;
const prf_expand_personalization: [16]u8 = "Zcash_ExpandSeed".*;
const diversify_domain: [8]u8 = "Zcash_gd".*;
const pedersen_domain: [8]u8 = "Zcash_PH".*;

const prf_expand_sapling_rcm: u8 = 0x04;
const prf_expand_sapling_esk: u8 = 0x05;

const note_commit_personalization_bits = [6]u1{ 1, 1, 1, 1, 1, 1 };
const pedersen_chunks_per_generator: u32 = 63;
const pedersen_generator_count: u32 = 6;
const pedersen_max_bits: u32 = pedersen_generator_count * pedersen_chunks_per_generator * 3;
const note_commit_message_bits: u32 = 64 + 256 + 256;

fn limbs_to_u256(limbs: [4]u64) u256 {
    const val = @as(u256, limbs[0]) |
        (@as(u256, limbs[1]) << 64) |
        (@as(u256, limbs[2]) << 128) |
        (@as(u256, limbs[3]) << 192);
    assert(@as(u64, @truncate(val)) == limbs[0]);
    assert(@as(u64, @truncate(val >> 192)) == limbs[3]);
    return val;
}

fn comptime_subgroup_point(comptime u_limbs: [4]u64, comptime v_limbs: [4]u64) jubjub.Point {
    @setEvalBranchQuota(50_000);
    const u = jubjub.Fq.from_u256(limbs_to_u256(u_limbs)) catch unreachable;
    const v = jubjub.Fq.from_u256(limbs_to_u256(v_limbs)) catch unreachable;
    const affine = jubjub.AffinePoint.from_coords(u, v) catch unreachable;
    const point = affine.to_extended();
    assert(point.is_on_curve());
    assert(!point.is_identity());
    return point;
}

// Zcash Protocol Spec §5.4.8.2: FindGroupHash_J("Zcash_PH", "r").
// Coordinates cross-checked with librustzcash sapling-crypto (MIT / Apache-2.0).
const note_commitment_randomness_generator: jubjub.Point = comptime_subgroup_point(
    .{ 0xa514_3b34_a8e3_6462, 0xf091_9d06_ffb1_ecda, 0xa140_9aa1_f33b_ec2c, 0x26eb_9f8a_9ec7_2a8c },
    .{ 0xd4fc_6365_796c_77ac, 0x96b7_8bea_fa9c_c44c, 0x949d_7747_6e26_2c95, 0x114b_7501_ad10_4c57 },
);

// Zcash Protocol Spec §5.4.1.7: FindGroupHash_J("Zcash_PH", LE32(0..5)).
// Coordinates cross-checked with librustzcash sapling-crypto (MIT / Apache-2.0).
const pedersen_hash_generators = [pedersen_generator_count]jubjub.Point{
    comptime_subgroup_point(
        .{
            0x194e_4292_6f66_1b51, 0x2f0c_718f_6f0f_badd,
            0xb5ea_25de_7ec0_e378, 0x73c0_16a4_2ded_9578,
        },
        .{
            0x77bf_abd4_3224_3cca, 0xf947_2e8b_c04e_4632,
            0x79c9_166b_837e_dc5e, 0x289e_87a2_d352_1b57,
        },
    ),
    comptime_subgroup_point(
        .{
            0xb981_9dc8_2d90_607e, 0xa361_ee3f_d48f_df77,
            0x52a3_5a8c_1908_dd87, 0x15a3_6d1f_0f39_0d88,
        },
        .{
            0x7b0d_c53c_4ebf_1891, 0x1f3a_beeb_98fa_d3e8,
            0xf789_1142_c001_d925, 0x015d_8c7f_5b43_fe33,
        },
    ),
    comptime_subgroup_point(
        .{
            0x76d6_f7c2_b67f_c475, 0xbae8_e5c4_6641_ae5c,
            0xeb69_ae39_f5c8_4210, 0x6643_21a5_8246_e2f6,
        },
        .{
            0x80ed_502c_9793_d457, 0x8bb2_2a7f_1784_b498,
            0xe000_a46c_8e8c_e853, 0x362e_1500_d24e_ee9e,
        },
    ),
    comptime_subgroup_point(
        .{
            0x4c76_7804_c1c4_a2cc, 0x7d02_d50e_654b_87f2,
            0xedc5_f4a9_cff2_9fd5, 0x323a_6548_ce9d_9876,
        },
        .{
            0x8471_4bec_a335_70e9, 0x5103_afa1_a11f_6a85,
            0x9107_0acb_d8d9_47b7, 0x2f7e_e40c_4b56_cad8,
        },
    ),
    comptime_subgroup_point(
        .{
            0x4680_9430_657f_82d1, 0xefd5_9313_05f2_f0bf,
            0x89b6_4b4e_0336_2796, 0x3bd2_6660_00b5_4796,
        },
        .{
            0x9996_8299_c365_8aef, 0xb3b9_d809_5859_d14c,
            0x3978_3238_1406_c9e5, 0x494b_c521_03ab_9d0a,
        },
    ),
    comptime_subgroup_point(
        .{
            0xcb3c_0232_58d3_2079, 0x1d9e_5ca2_1135_ff6f,
            0xda04_9746_d76d_3ee5, 0x6344_7b2b_a31b_b28a,
        },
        .{
            0x4360_8211_9f8d_629a, 0xa802_00d2_c66b_13a7,
            0x64cd_b107_0a13_6a28, 0x64ec_4689_e8bf_b6e5,
        },
    ),
};

comptime {
    assert(output_prefix_bytes == 32 + 32 + 32 + enc_ciphertext_bytes + out_ciphertext_bytes);
    assert(v4_output_bytes == output_prefix_bytes + 192);
    assert(v5_output_bytes == output_prefix_bytes);
    assert(enc_ciphertext_bytes == enc_plaintext_bytes + ChaCha20Poly1305.tag_length);
    assert(out_ciphertext_bytes == out_plaintext_bytes + ChaCha20Poly1305.tag_length);
    assert(note_commit_message_bits + 6 == 582);
    assert(582 <= pedersen_max_bits);
    assert(ChaCha20Poly1305.key_length == 32);
    assert(ChaCha20Poly1305.nonce_length == 12);
    assert(ChaCha20Poly1305.tag_length == 16);
}

/// Verifies all Sapling outputs of a coinbase transaction under zero OVK (`[0u8; 32]`)
/// and `rule`, returning the exact sum of recovered Sapling note values in zatoshi.
///
/// Rejects non-coinbase transactions, Sapling spends in coinbase, positive Sapling balance,
/// malformed output buffers, non-canonical or small-order curve points, AEAD failures,
/// invalid lead bytes/diversifiers/trapdoors, ephemeral key mismatches, and note commitment
/// mismatches. Callers enforcing value balance must separately check `-t.sapling.balance == sum`.
pub fn verify(t: *const tx.Tx, rule: Rule) Error!u64 {
    if (t.version == 0 or t.version > 6) return error.InvalidTransaction;
    if (t.input_count != 1 or t.inputs.len < 41 or !t.is_coinbase()) return error.NotCoinbase;
    if (t.sapling.spend_count != 0 or t.sapling.spends.len != 0) return error.CoinbaseHasSpends;
    if (t.sapling.balance > 0 or t.sapling.balance < -codec.max_money) {
        return error.InvalidShieldedBalance;
    }

    if (t.sapling.output_count == 0) {
        if (t.sapling.outputs.len != 0) return error.MalformedOutputs;
        if (t.sapling.balance != 0) return error.InvalidShieldedBalance;
        return 0;
    }

    if (t.version < 4) return error.MalformedOutputs;
    const stride: u32 = if (t.version == 4) v4_output_bytes else v5_output_bytes;
    const max_outputs: u32 = codec.max_block / stride;
    if (t.sapling.output_count > max_outputs) return error.MalformedOutputs;
    const expected_bytes: u32 = t.sapling.output_count * stride;
    if (t.sapling.outputs.len != expected_bytes) return error.MalformedOutputs;

    var total_value: u64 = 0;
    for (0..t.sapling.output_count) |idx| {
        const offset: u32 = @as(u32, @intCast(idx)) * stride;
        assert(offset + output_prefix_bytes <= t.sapling.outputs.len);
        const raw_out: *const [output_prefix_bytes]u8 =
            t.sapling.outputs[offset..][0..output_prefix_bytes];
        const recovered = try recover_output_with_ovk(raw_out, zero_ovk, rule);
        if (recovered.value > max_money - total_value) return error.AmountOverflow;
        total_value += recovered.value;
    }
    assert(total_value <= max_money);
    return total_value;
}

/// Executes §4.20.3 `DecryptUsingOVK` for a single 756-byte Sapling output prefix
/// (`cv || cmu || epk || encCiphertext || outCiphertext`).
pub fn recover_output_with_ovk(
    raw_output: *const [output_prefix_bytes]u8,
    ovk: [32]u8,
    rule: Rule,
) Error!RecoveredNote {
    const cv_bytes: [32]u8 = raw_output[0..32].*;
    const cmu_bytes: [32]u8 = raw_output[32..64].*;
    const epk_bytes: [32]u8 = raw_output[64..96].*;
    const enc_ct: *const [enc_ciphertext_bytes]u8 = raw_output[96..676];
    const out_ct: *const [out_ciphertext_bytes]u8 = raw_output[676..756];

    // Consensus §4.5 / §7.4 / ZIP 216 checks on public output encodings.
    _ = jubjub.Point.from_bytes_not_small_order(cv_bytes) catch
        return error.InvalidValueCommitment;
    _ = jubjub.Fq.from_bytes(cmu_bytes) catch return error.InvalidCommitmentEncoding;
    _ = jubjub.Point.from_bytes_not_small_order(epk_bytes) catch
        return error.InvalidEphemeralKey;

    const ock = derive_ock(ovk, cv_bytes, cmu_bytes, epk_bytes);
    const out_pt = try decrypt_out_ciphertext(out_ct, ock);
    const pk_d_bytes: [32]u8 = out_pt[0..32].*;
    const esk_bytes: [32]u8 = out_pt[32..64].*;

    // §4.20.3: pk_d must be canonical, prime-order, and non-identity; esk < r_J.
    const pk_d = jubjub.Point.from_bytes_subgroup(pk_d_bytes) catch
        return error.InvalidTransmissionKey;
    if (pk_d.is_identity()) return error.InvalidTransmissionKey;
    const esk = jubjub.Fr.from_bytes(esk_bytes) catch return error.InvalidEphemeralSecret;
    assert(pk_d.is_prime_order());
    assert(esk.to_u256() < jubjub.fr_modulus);

    const shared = pk_d.mul(esk).mul_by_cofactor();
    assert(shared.is_torsion_free());
    const k_enc = derive_k_enc(shared.to_bytes(), epk_bytes);
    const note_pt = try decrypt_enc_ciphertext(enc_ct, k_enc);

    return validate_recovered_plaintext(&note_pt, pk_d_bytes, esk, epk_bytes, cmu_bytes, rule);
}

fn validate_recovered_plaintext(
    note_pt: *const [enc_plaintext_bytes]u8,
    pk_d_bytes: [32]u8,
    esk: jubjub.Fr,
    epk_bytes: [32]u8,
    cmu_bytes: [32]u8,
    rule: Rule,
) Error!RecoveredNote {
    const lead = note_pt[0];
    if (!lead_byte_allowed(rule, lead)) return error.InvalidLeadByte;

    const diversifier: [11]u8 = note_pt[1..12].*;
    const value = std.mem.readInt(u64, note_pt[12..20], .little);
    const rseed: [32]u8 = note_pt[20..52].*;
    const memo: [512]u8 = note_pt[52..564].*;

    const rcm: jubjub.Fr = if (lead == 0x01) blk: {
        break :blk jubjub.Fr.from_bytes(rseed) catch return error.InvalidCommitmentTrapdoor;
    } else blk: {
        assert(lead == 0x02);
        const derived_esk = prf_expand_scalar(rseed, prf_expand_sapling_esk);
        if (!derived_esk.eql(esk)) return error.EphemeralSecretMismatch;
        break :blk prf_expand_scalar(rseed, prf_expand_sapling_rcm);
    };

    const g_d = jubjub.group_hash(diversify_domain, &diversifier) orelse
        return error.InvalidDiversifier;
    assert(g_d.is_prime_order());

    // §4.20.3: verify both commitment reconstruction and epk == [esk] g_d.
    const computed_cmu = note_commitment_u(g_d.to_bytes(), pk_d_bytes, value, rcm);
    if (!std.mem.eql(u8, &computed_cmu, &cmu_bytes)) return error.NoteCommitmentMismatch;

    const computed_epk = g_d.mul(esk).to_bytes();
    if (!std.mem.eql(u8, &computed_epk, &epk_bytes)) return error.EphemeralKeyMismatch;

    assert(std.mem.eql(u8, &computed_cmu, &cmu_bytes));
    assert(std.mem.eql(u8, &computed_epk, &epk_bytes));
    return .{
        .lead_byte = lead,
        .diversifier = diversifier,
        .pk_d = pk_d_bytes,
        .value = value,
        .rseed = rseed,
        .memo = memo,
    };
}

pub fn lead_byte_allowed(rule: Rule, lead: u8) bool {
    const ok = switch (rule) {
        .before_zip212 => lead == 0x01,
        .grace => lead == 0x01 or lead == 0x02,
        .after_zip212 => lead == 0x02,
    };
    assert(!ok or lead == 0x01 or lead == 0x02);
    assert(rule != .grace or (ok == (lead == 0x01 or lead == 0x02)));
    return ok;
}

/// Computes `PRF^ock(ovk, cv, cmu, epk)` using BLAKE2b-256 ("Zcash_Derive_ock").
pub fn derive_ock(ovk: [32]u8, cv: [32]u8, cmu: [32]u8, epk: [32]u8) [32]u8 {
    var hasher = Blake2b256.init(.{ .context = prf_ock_personalization });
    assert(hasher.buf_len == 0);
    hasher.update(&ovk);
    hasher.update(&cv);
    hasher.update(&cmu);
    hasher.update(&epk);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    assert(out.len == 32);
    return out;
}

/// Computes `KDF_Sapling(shared_secret, epk)` using BLAKE2b-256 ("Zcash_SaplingKDF").
pub fn derive_k_enc(shared_secret: [32]u8, epk: [32]u8) [32]u8 {
    var hasher = Blake2b256.init(.{ .context = kdf_sapling_personalization });
    assert(hasher.buf_len == 0);
    hasher.update(&shared_secret);
    hasher.update(&epk);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    assert(out.len == 32);
    return out;
}

/// Computes `ToScalar(PRF^expand_rseed([domain]))` using BLAKE2b-512 ("Zcash_ExpandSeed").
pub fn prf_expand_scalar(rseed: [32]u8, domain: u8) jubjub.Fr {
    var hasher = Blake2b512.init(.{ .context = prf_expand_personalization });
    assert(hasher.buf_len == 0);
    hasher.update(&rseed);
    const tag = [1]u8{domain};
    hasher.update(&tag);
    var wide: [64]u8 = undefined;
    hasher.final(&wide);
    const scalar = jubjub.Fr.from_bytes_wide(wide);
    assert(scalar.to_u256() < jubjub.fr_modulus);
    return scalar;
}

fn decrypt_out_ciphertext(
    ciphertext: *const [out_ciphertext_bytes]u8,
    ock: [32]u8,
) Error![out_plaintext_bytes]u8 {
    var plaintext: [out_plaintext_bytes]u8 = undefined;
    const tag: [ChaCha20Poly1305.tag_length]u8 = ciphertext[out_plaintext_bytes..].*;
    ChaCha20Poly1305.decrypt(
        &plaintext,
        ciphertext[0..out_plaintext_bytes],
        tag,
        &.{},
        zero_nonce,
        ock,
    ) catch return error.OutCiphertextAuthFailed;
    assert(plaintext.len == out_plaintext_bytes);
    assert(tag.len == 16);
    return plaintext;
}

fn decrypt_enc_ciphertext(
    ciphertext: *const [enc_ciphertext_bytes]u8,
    k_enc: [32]u8,
) Error![enc_plaintext_bytes]u8 {
    var plaintext: [enc_plaintext_bytes]u8 = undefined;
    const tag: [ChaCha20Poly1305.tag_length]u8 = ciphertext[enc_plaintext_bytes..].*;
    ChaCha20Poly1305.decrypt(
        &plaintext,
        ciphertext[0..enc_plaintext_bytes],
        tag,
        &.{},
        zero_nonce,
        k_enc,
    ) catch return error.EncCiphertextAuthFailed;
    assert(plaintext.len == enc_plaintext_bytes);
    assert(tag.len == 16);
    return plaintext;
}

/// Computes Sapling extracted note commitment `cmu = Extract_J(NoteCommit^Sapling_rcm(...))`.
pub fn note_commitment_u(
    g_d_bytes: [32]u8,
    pk_d_bytes: [32]u8,
    value: u64,
    rcm: jubjub.Fr,
) [32]u8 {
    var bits: [note_commit_message_bits]u1 = undefined;
    for (0..64) |i| {
        bits[i] = @truncate(value >> @intCast(i));
    }
    unpack_le_bits(g_d_bytes, bits[64..320]);
    unpack_le_bits(pk_d_bytes, bits[320..576]);

    const hash_point = pedersen_hash(note_commit_personalization_bits, &bits);
    const blind = note_commitment_randomness_generator.mul(rcm);
    const cm = hash_point.add(blind);
    assert(cm.is_on_curve());
    const cmu = cm.extract_u();
    assert((jubjub.Fq.from_bytes(cmu) catch unreachable).to_u256() < jubjub.fq_modulus);
    return cmu;
}

fn unpack_le_bits(bytes: [32]u8, out: *[256]u1) void {
    assert(out.len == 256);
    for (0..32) |byte_idx| {
        const b = bytes[byte_idx];
        for (0..8) |bit_idx| {
            out[byte_idx * 8 + bit_idx] = @truncate(b >> @intCast(bit_idx));
        }
    }
    assert(out[0] == @as(u1, @truncate(bytes[0])));
}

/// Evaluates Sapling `PedersenHashToPoint` (§5.4.1.7) over a 6-bit personalization prefix
/// and bounded message bit slice (`personalization.len + bits.len <= 1134`).
pub fn pedersen_hash(personalization: [6]u1, message_bits: []const u1) jubjub.Point {
    const total_bits: u32 = 6 + @as(u32, @intCast(message_bits.len));
    assert(total_bits <= pedersen_max_bits);

    var result = jubjub.Point.identity;
    var bit_pos: u32 = 0;

    for (0..pedersen_generator_count) |seg_idx| {
        if (bit_pos >= total_bits) break;
        var acc = jubjub.Fr.zero;
        var cur = jubjub.Fr.one;

        for (0..pedersen_chunks_per_generator) |chunk_idx| {
            if (bit_pos >= total_bits) break;
            const s0 = bit_at(personalization, message_bits, bit_pos);
            const s1 = bit_at(personalization, message_bits, bit_pos + 1);
            const s2 = bit_at(personalization, message_bits, bit_pos + 2);
            bit_pos += 3;

            var term = cur;
            if (s0 == 1) term = term.add(cur);
            cur = cur.double();
            if (s1 == 1) term = term.add(cur);
            if (s2 == 1) term = term.neg();
            acc = acc.add(term);

            if (chunk_idx + 1 < pedersen_chunks_per_generator) {
                cur = cur.double().double().double();
            }
        }
        result = result.add(pedersen_hash_generators[seg_idx].mul(acc));
    }

    assert(result.is_on_curve());
    return result;
}

fn bit_at(personalization: [6]u1, message_bits: []const u1, index: u32) u1 {
    assert(index < pedersen_max_bits + 2);
    assert(message_bits.len <= pedersen_max_bits - 6);
    if (index < 6) return personalization[index];
    const msg_idx = index - 6;
    if (msg_idx < message_bits.len) return message_bits[msg_idx];
    return 0;
}

fn encrypt_raw_output(
    out_buf: *[output_prefix_bytes]u8,
    ovk: [32]u8,
    cv: [32]u8,
    cmu_bytes: [32]u8,
    epk_bytes: [32]u8,
    pk_d_bytes: [32]u8,
    esk_bytes: [32]u8,
    shared_secret_bytes: [32]u8,
    note_pt: *const [enc_plaintext_bytes]u8,
) void {
    const k_enc = derive_k_enc(shared_secret_bytes, epk_bytes);
    var enc_ct: [enc_ciphertext_bytes]u8 = undefined;
    var enc_tag: [16]u8 = undefined;
    ChaCha20Poly1305.encrypt(
        enc_ct[0..enc_plaintext_bytes],
        &enc_tag,
        note_pt,
        &.{},
        zero_nonce,
        k_enc,
    );
    @memcpy(enc_ct[enc_plaintext_bytes..], &enc_tag);

    var out_pt: [out_plaintext_bytes]u8 = undefined;
    @memcpy(out_pt[0..32], &pk_d_bytes);
    @memcpy(out_pt[32..64], &esk_bytes);
    const ock = derive_ock(ovk, cv, cmu_bytes, epk_bytes);
    var out_ct: [out_ciphertext_bytes]u8 = undefined;
    var out_tag: [16]u8 = undefined;
    ChaCha20Poly1305.encrypt(
        out_ct[0..out_plaintext_bytes],
        &out_tag,
        &out_pt,
        &.{},
        zero_nonce,
        ock,
    );
    @memcpy(out_ct[out_plaintext_bytes..], &out_tag);

    @memcpy(out_buf[0..32], &cv);
    @memcpy(out_buf[32..64], &cmu_bytes);
    @memcpy(out_buf[64..96], &epk_bytes);
    @memcpy(out_buf[96..676], &enc_ct);
    @memcpy(out_buf[676..756], &out_ct);
    assert(std.mem.eql(u8, out_buf[32..64], &cmu_bytes));
    assert(std.mem.eql(u8, out_buf[64..96], &epk_bytes));
}

fn encrypt_test_output(
    out_buf: *[output_prefix_bytes]u8,
    ovk: [32]u8,
    cv: [32]u8,
    diversifier: [11]u8,
    pk_d: jubjub.Point,
    value: u64,
    rseed: [32]u8,
    lead: u8,
    esk_override: ?jubjub.Fr,
    memo: [512]u8,
) void {
    const g_d = jubjub.group_hash(diversify_domain, &diversifier).?;
    const rcm = if (lead == 0x01)
        jubjub.Fr.from_bytes(rseed) catch unreachable
    else
        prf_expand_scalar(rseed, prf_expand_sapling_rcm);
    const esk = esk_override orelse prf_expand_scalar(rseed, prf_expand_sapling_esk);
    const epk_bytes = g_d.mul(esk).to_bytes();
    const pk_d_bytes = pk_d.to_bytes();
    const cmu_bytes = note_commitment_u(g_d.to_bytes(), pk_d_bytes, value, rcm);

    var note_pt: [enc_plaintext_bytes]u8 = undefined;
    note_pt[0] = lead;
    @memcpy(note_pt[1..12], &diversifier);
    std.mem.writeInt(u64, note_pt[12..20], value, .little);
    @memcpy(note_pt[20..52], &rseed);
    @memcpy(note_pt[52..564], &memo);

    const shared = pk_d.mul(esk).mul_by_cofactor();
    assert(g_d.is_prime_order());
    assert(shared.is_torsion_free());
    encrypt_raw_output(
        out_buf,
        ovk,
        cv,
        cmu_bytes,
        epk_bytes,
        pk_d_bytes,
        esk.to_bytes(),
        shared.to_bytes(),
        &note_pt,
    );
}

fn build_v5_sapling_coinbase(
    buf: []u8,
    outputs: []const [output_prefix_bytes]u8,
    balance: i64,
) ![]const u8 {
    assert(buf.len >= 64);
    var w = codec.Writer{ .bytes = buf };
    try w.int(u32, 0x8000_0005);
    try w.int(u32, tx.groups[5]);
    try w.int(u32, 0xc2d6_d0b4);
    try w.int(u32, 0);
    try w.int(u32, 1_700_000);
    try w.compact(1);
    try w.put(&codec.zero);
    try w.int(u32, 0xffff_ffff);
    try w.compact(2);
    try w.put(&[_]u8{ 0x51, 0x00 });
    try w.int(u32, 0xffff_ffff);
    try w.compact(0);
    try w.compact(0);
    try w.compact(outputs.len);
    for (outputs) |*out| try w.put(out);
    if (outputs.len > 0) {
        try w.int(i64, balance);
        const auth_len: u32 = @intCast(192 * outputs.len + 64);
        for (0..auth_len) |_| try w.int(u8, 0);
    }
    try w.compact(0);
    const written = w.written();
    assert(written.len > 0);
    return written;
}

test "generator tables independently match FindGroupHash_J('Zcash_PH', ...)" {
    const rcm_gen = jubjub.find_group_hash(pedersen_domain, "r").?;
    try std.testing.expect(rcm_gen.eql(note_commitment_randomness_generator));
    for (0..pedersen_generator_count) |m| {
        var idx_bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &idx_bytes, @intCast(m), .little);
        const gen = jubjub.find_group_hash(pedersen_domain, &idx_bytes).?;
        try std.testing.expect(gen.eql(pedersen_hash_generators[m]));
    }
}

test "published zcash-test-vectors sapling_pedersen and sapling_note_encryption" {
    const vectors = @import("../../testing/root.zig").sapling_recovery_vectors;

    for (vectors.pedersen_vectors) |pv| {
        const point = pedersen_hash(note_commit_personalization_bits, pv.bits).to_affine();
        try std.testing.expectEqual(pv.hash_u, point.u.to_u256());
        try std.testing.expectEqual(pv.hash_v, point.v.to_u256());
    }

    const v0 = vectors.note_encryption_v0;
    try std.testing.expectEqual(v0.ock, derive_ock(v0.ovk, v0.cv, v0.cmu, v0.epk));
    try std.testing.expectEqual(v0.k_enc, derive_k_enc(v0.shared_secret, v0.epk));

    const g_d = jubjub.group_hash(diversify_domain, &v0.default_d).?;
    const rcm = try jubjub.Fr.from_bytes(v0.rcm);
    const esk = try jubjub.Fr.from_bytes(v0.esk);
    const computed_cmu = note_commitment_u(g_d.to_bytes(), v0.default_pk_d, v0.v, rcm);
    try std.testing.expectEqual(v0.cmu, computed_cmu);
    try std.testing.expectEqual(v0.epk, g_d.mul(esk).to_bytes());

    var raw_out: [output_prefix_bytes]u8 = undefined;
    @memcpy(raw_out[0..32], &v0.cv);
    @memcpy(raw_out[32..64], &v0.cmu);
    @memcpy(raw_out[64..96], &v0.epk);
    @memcpy(raw_out[96..676], &v0.c_enc);
    @memcpy(raw_out[676..756], &v0.c_out);

    const rec = try recover_output_with_ovk(&raw_out, v0.ovk, .before_zip212);
    try std.testing.expectEqual(@as(u8, 0x01), rec.lead_byte);
    try std.testing.expectEqual(v0.default_d, rec.diversifier);
    try std.testing.expectEqual(v0.default_pk_d, rec.pk_d);
    try std.testing.expectEqual(v0.v, rec.value);
    try std.testing.expectEqual(v0.rcm, rec.rseed);
    try std.testing.expectEqual(@as(u8, 0xf6), rec.memo[0]);
    try std.testing.expectError(
        error.InvalidLeadByte,
        recover_output_with_ovk(&raw_out, v0.ovk, .after_zip212),
    );
    _ = try recover_output_with_ovk(&raw_out, v0.ovk, .grace);
    try std.testing.expectError(
        error.OutCiphertextAuthFailed,
        recover_output_with_ovk(&raw_out, zero_ovk, .before_zip212),
    );
}

test "actual on-chain Mainnet Heartwood (0x01) and Testnet Canopy (0x02) Sapling coinbases" {
    const vectors = @import("../../testing/root.zig").sapling_recovery_vectors;

    // Mainnet block 949,496: Heartwood pre-ZIP 212 shielded Sapling coinbase (500,018,759 zat).
    const main_cb = try tx.Tx.decode(@embedFile("../../testdata/funding/funding-main-949496.bin"));
    try std.testing.expectEqual(@as(u64, 500_018_759), try verify(&main_cb, .before_zip212));
    try std.testing.expectEqual(@as(u64, 500_018_759), try verify(&main_cb, .grace));
    try std.testing.expectError(error.InvalidLeadByte, verify(&main_cb, .after_zip212));
    try std.testing.expectEqual(@as(i64, -500_018_759), main_cb.sapling.balance);

    // Testnet block 1,101,629: Canopy post-ZIP 212 shielded Sapling coinbase (500,000,000 zat).
    var test_raw: [vectors.testnet_1101629_coinbase_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&test_raw, vectors.testnet_1101629_coinbase_hex);
    const test_cb = try tx.Tx.decode(&test_raw);
    try std.testing.expectEqual(@as(u64, 500_000_000), try verify(&test_cb, .after_zip212));
    try std.testing.expectEqual(@as(u64, 500_000_000), try verify(&test_cb, .grace));
    try std.testing.expectError(error.InvalidLeadByte, verify(&test_cb, .before_zip212));
    try std.testing.expectEqual(@as(i64, -500_000_000), test_cb.sapling.balance);
}

test "all 401 recorded Mainnet blocks in fixtures/nu7.zref (runtime test load only)" {
    const reference = @import("../../testing/root.zig").reference;
    const block = @import("../block.zig");

    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    var ref_reader = try reference.Reader.init(data);
    var checked_coinbases: u32 = 0;
    var checked_non_cb_sapling: u32 = 0;

    for (0..reference.count) |_| {
        const rec = try ref_reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tx_reader = try codec.Reader.init(parsed.transactions);

        for (0..parsed.count) |tx_idx| {
            const t = try tx.Tx.read(&tx_reader);
            if (tx_idx == 0) {
                const sum = try verify(&t, .after_zip212);
                try std.testing.expectEqual(@as(i64, -@as(i64, @intCast(sum))), t.sapling.balance);
                checked_coinbases += 1;
            } else if (t.sapling.output_count > 0) {
                // Non-coinbase Sapling tx must fail NotCoinbase, and zero-OVK recovery fails.
                try std.testing.expectError(error.NotCoinbase, verify(&t, .after_zip212));
                const stride: u32 = if (t.version == 4) v4_output_bytes else v5_output_bytes;
                const raw0: *const [output_prefix_bytes]u8 =
                    t.sapling.outputs[0..output_prefix_bytes];
                try std.testing.expectError(
                    error.OutCiphertextAuthFailed,
                    recover_output_with_ovk(raw0, zero_ovk, .after_zip212),
                );
                _ = stride;
                checked_non_cb_sapling += 1;
            }
        }
    }
    try std.testing.expectEqual(reference.count, checked_coinbases);
    try std.testing.expect(checked_non_cb_sapling > 0);
}

test "negative cryptographic and structural checks across ZIP 212 and ZIP 213 rules" {
    const vectors = @import("../../testing/root.zig").sapling_recovery_vectors;
    const v0 = vectors.note_encryption_v0;
    const pk_d = try jubjub.Point.from_bytes_subgroup(v0.default_pk_d);
    const rseed = [32]u8{
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
    };
    const memo: [512]u8 = @splat(0xf6);

    var valid_out: [output_prefix_bytes]u8 = undefined;
    encrypt_test_output(
        &valid_out,
        zero_ovk,
        v0.cv,
        v0.default_d,
        pk_d,
        77_000,
        rseed,
        2,
        null,
        memo,
    );

    var tx_buf: [4096]u8 = undefined;
    const outs2 = [_][output_prefix_bytes]u8{ valid_out, valid_out };
    const raw_tx = try build_v5_sapling_coinbase(&tx_buf, &outs2, -154_000);
    const decoded = try tx.Tx.decode(raw_tx);
    try std.testing.expectEqual(@as(u64, 154_000), try verify(&decoded, .after_zip212));

    // Tampered epk, cmu, cv (identity / small-order), enc tag, out tag.
    var bad = valid_out;
    @memset(bad[0..32], 0);
    bad[0] = 1; // Identity point (0, 1) -> small-order cv!
    try std.testing.expectError(
        error.InvalidValueCommitment,
        recover_output_with_ovk(&bad, zero_ovk, .after_zip212),
    );

    bad = valid_out;
    @memset(bad[32..64], 0xff); // Non-canonical cmu >= q_J
    try std.testing.expectError(
        error.InvalidCommitmentEncoding,
        recover_output_with_ovk(&bad, zero_ovk, .after_zip212),
    );

    bad = valid_out;
    @memset(bad[64..96], 0);
    bad[64] = 1; // Identity point -> small-order epk!
    try std.testing.expectError(
        error.InvalidEphemeralKey,
        recover_output_with_ovk(&bad, zero_ovk, .after_zip212),
    );

    bad = valid_out;
    bad[755] ^= 1; // Corrupt outCiphertext tag
    try std.testing.expectError(
        error.OutCiphertextAuthFailed,
        recover_output_with_ovk(&bad, zero_ovk, .after_zip212),
    );

    bad = valid_out;
    bad[675] ^= 1; // Corrupt encCiphertext tag
    try std.testing.expectError(
        error.EncCiphertextAuthFailed,
        recover_output_with_ovk(&bad, zero_ovk, .after_zip212),
    );

    // ZIP 212 esk mismatch: encrypt lead 0x02 note with wrong esk != PRF^expand(rseed, 5).
    var wrong_esk_out: [output_prefix_bytes]u8 = undefined;
    const wrong_esk = jubjub.Fr.from_u64(42);
    encrypt_test_output(
        &wrong_esk_out,
        zero_ovk,
        v0.cv,
        v0.default_d,
        pk_d,
        77_000,
        rseed,
        2,
        wrong_esk,
        memo,
    );
    try std.testing.expectError(
        error.EphemeralSecretMismatch,
        recover_output_with_ovk(&wrong_esk_out, zero_ovk, .after_zip212),
    );

    // Bad lead byte 0x03 rejected under all rules.
    var bad_lead_out: [output_prefix_bytes]u8 = undefined;
    encrypt_test_output(
        &bad_lead_out,
        zero_ovk,
        v0.cv,
        v0.default_d,
        pk_d,
        77_000,
        rseed,
        3,
        null,
        memo,
    );
    for ([_]Rule{ .before_zip212, .grace, .after_zip212 }) |rule| {
        try std.testing.expectError(
            error.InvalidLeadByte,
            recover_output_with_ovk(&bad_lead_out, zero_ovk, rule),
        );
    }

    // Structural tx errors: spends in coinbase, positive balance, malformed outputs slice.
    var bad_tx = decoded;
    bad_tx.sapling.spend_count = 1;
    try std.testing.expectError(error.CoinbaseHasSpends, verify(&bad_tx, .after_zip212));

    bad_tx = decoded;
    bad_tx.sapling.balance = 1;
    try std.testing.expectError(error.InvalidShieldedBalance, verify(&bad_tx, .after_zip212));

    bad_tx = decoded;
    bad_tx.sapling.outputs = bad_tx.sapling.outputs[0..100];
    try std.testing.expectError(error.MalformedOutputs, verify(&bad_tx, .after_zip212));
}

test "post-AEAD consensus failures: pk_d, esk, rcm, diversifier, cmu, epk, overflow" {
    const vectors = @import("../../testing/root.zig").sapling_recovery_vectors;
    const v0 = vectors.note_encryption_v0;
    const pk_d = try jubjub.Point.from_bytes_subgroup(v0.default_pk_d);
    const rseed: [32]u8 = ([_]u8{ 0x22, 0x33, 0x44, 0x55 } ++ ([1]u8{0x11} ** 28));
    const esk = prf_expand_scalar(rseed, prf_expand_sapling_esk);
    const rcm = prf_expand_scalar(rseed, prf_expand_sapling_rcm);
    const g_d = jubjub.group_hash(diversify_domain, &v0.default_d).?;
    const epk_bytes = g_d.mul(esk).to_bytes();
    const cmu_bytes = note_commitment_u(g_d.to_bytes(), v0.default_pk_d, 50_000, rcm);
    const shared_bytes = pk_d.mul(esk).mul_by_cofactor().to_bytes();

    var note_pt: [enc_plaintext_bytes]u8 = @splat(0);
    note_pt[0] = 0x02;
    @memcpy(note_pt[1..12], &v0.default_d);
    std.mem.writeInt(u64, note_pt[12..20], 50_000, .little);
    @memcpy(note_pt[20..52], &rseed);

    var out: [output_prefix_bytes]u8 = undefined;

    // 1. Identity pk_d inside valid outCiphertext -> InvalidTransmissionKey.
    encrypt_raw_output(
        &out,
        zero_ovk,
        v0.cv,
        cmu_bytes,
        epk_bytes,
        jubjub.Point.identity.to_bytes(),
        esk.to_bytes(),
        shared_bytes,
        &note_pt,
    );
    try std.testing.expectError(
        error.InvalidTransmissionKey,
        recover_output_with_ovk(&out, zero_ovk, .after_zip212),
    );

    // 2. Non-canonical esk (>= r_J) inside valid outCiphertext -> InvalidEphemeralSecret.
    const bad_scalar: [32]u8 = @splat(0xff);
    encrypt_raw_output(
        &out,
        zero_ovk,
        v0.cv,
        cmu_bytes,
        epk_bytes,
        v0.default_pk_d,
        bad_scalar,
        shared_bytes,
        &note_pt,
    );
    try std.testing.expectError(
        error.InvalidEphemeralSecret,
        recover_output_with_ovk(&out, zero_ovk, .after_zip212),
    );

    // 3. Non-canonical rcm (>= r_J) in lead 0x01 note -> InvalidCommitmentTrapdoor.
    var pt_v1 = note_pt;
    pt_v1[0] = 0x01;
    @memcpy(pt_v1[20..52], &bad_scalar);
    encrypt_raw_output(
        &out,
        zero_ovk,
        v0.cv,
        cmu_bytes,
        epk_bytes,
        v0.default_pk_d,
        esk.to_bytes(),
        shared_bytes,
        &pt_v1,
    );
    try std.testing.expectError(
        error.InvalidCommitmentTrapdoor,
        recover_output_with_ovk(&out, zero_ovk, .before_zip212),
    );

    // 4. Invalid diversifier (DiversifyHash(d) == null) -> InvalidDiversifier.
    var bad_d: [11]u8 = @splat(0);
    for (0..256) |i| {
        bad_d[0] = @intCast(i);
        if (jubjub.group_hash(diversify_domain, &bad_d) == null) break;
    }
    var pt_bad_d = note_pt;
    @memcpy(pt_bad_d[1..12], &bad_d);
    encrypt_raw_output(
        &out,
        zero_ovk,
        v0.cv,
        cmu_bytes,
        epk_bytes,
        v0.default_pk_d,
        esk.to_bytes(),
        shared_bytes,
        &pt_bad_d,
    );
    try std.testing.expectError(
        error.InvalidDiversifier,
        recover_output_with_ovk(&out, zero_ovk, .after_zip212),
    );

    // 5. Wrong cmu (canonical F_q element != reconstructed cmu) -> NoteCommitmentMismatch.
    const wrong_cmu = note_commitment_u(g_d.to_bytes(), v0.default_pk_d, 50_001, rcm);
    encrypt_raw_output(
        &out,
        zero_ovk,
        v0.cv,
        wrong_cmu,
        epk_bytes,
        v0.default_pk_d,
        esk.to_bytes(),
        shared_bytes,
        &note_pt,
    );
    try std.testing.expectError(
        error.NoteCommitmentMismatch,
        recover_output_with_ovk(&out, zero_ovk, .after_zip212),
    );

    // 6. Wrong epk (valid non-small-order point != [esk] g_d) -> EphemeralKeyMismatch.
    const wrong_epk = g_d.mul(esk.add(jubjub.Fr.one)).to_bytes();
    encrypt_raw_output(
        &out,
        zero_ovk,
        v0.cv,
        cmu_bytes,
        wrong_epk,
        v0.default_pk_d,
        esk.to_bytes(),
        shared_bytes,
        &note_pt,
    );
    try std.testing.expectError(
        error.EphemeralKeyMismatch,
        recover_output_with_ovk(&out, zero_ovk, .after_zip212),
    );

    // 7. Two outputs summing above MAX_MONEY -> AmountOverflow.
    var big_out: [output_prefix_bytes]u8 = undefined;
    const half_plus = max_money / 2 + 1;
    encrypt_test_output(
        &big_out,
        zero_ovk,
        v0.cv,
        v0.default_d,
        pk_d,
        half_plus,
        rseed,
        2,
        null,
        @splat(0),
    );
    var tx_buf: [4096]u8 = undefined;
    const big_outs = [_][output_prefix_bytes]u8{ big_out, big_out };
    const big_tx = try tx.Tx.decode(try build_v5_sapling_coinbase(&tx_buf, &big_outs, 0));
    try std.testing.expectError(error.AmountOverflow, verify(&big_tx, .after_zip212));
}

test "seeded property checks for multi-output ZIP 212/213 recovery and mutations" {
    const vectors = @import("../../testing/root.zig").sapling_recovery_vectors;
    const v0 = vectors.note_encryption_v0;
    const pk_d = try jubjub.Point.from_bytes_subgroup(v0.default_pk_d);
    var prng = std.Random.DefaultPrng.init(0x7361_706c_696e_6732);
    const random = prng.random();

    var tx_buf: [8192]u8 = undefined;
    for (0..16) |iter| {
        var rseed: [32]u8 = undefined;
        random.bytes(&rseed);
        const lead: u8 = if (iter % 2 == 0) 0x02 else 0x01;
        if (lead == 0x01) rseed[31] &= 0x07; // Ensure canonical < r_J for pre-ZIP 212 rcm.

        const val1 = random.intRangeAtMost(u64, 0, 100_000_000_000);
        const val2 = random.intRangeAtMost(u64, 0, 100_000_000_000);
        const esk1: ?jubjub.Fr = if (lead == 0x01) jubjub.Fr.from_u64(iter + 7) else null;
        const esk2: ?jubjub.Fr = if (lead == 0x01) jubjub.Fr.from_u64(iter + 99) else null;
        var memo: [512]u8 = undefined;
        random.bytes(&memo);

        var outs: [2][output_prefix_bytes]u8 = undefined;
        encrypt_test_output(
            &outs[0],
            zero_ovk,
            v0.cv,
            v0.default_d,
            pk_d,
            val1,
            rseed,
            lead,
            esk1,
            memo,
        );
        encrypt_test_output(
            &outs[1],
            zero_ovk,
            v0.cv,
            v0.default_d,
            pk_d,
            val2,
            rseed,
            lead,
            esk2,
            memo,
        );

        const sum = val1 + val2;
        const raw = try build_v5_sapling_coinbase(&tx_buf, &outs, -@as(i64, @intCast(sum)));
        const decoded = try tx.Tx.decode(raw);
        const rule: Rule = if (lead == 0x02) .after_zip212 else .before_zip212;
        try std.testing.expectEqual(sum, try verify(&decoded, rule));
        try std.testing.expectEqual(sum, try verify(&decoded, .grace));

        const wrong_rule: Rule = if (lead == 0x02) .before_zip212 else .after_zip212;
        try std.testing.expectError(error.InvalidLeadByte, verify(&decoded, wrong_rule));
    }
}
