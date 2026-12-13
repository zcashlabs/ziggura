//! Bit-packing codecs and SHAKE128/SHAKE256 samplers for FIPS 204 ML-DSA-65.
//!
//! Implements Algorithms 14–34 of NIST FIPS 204 (August 2024, public domain) specialized
//! for the ML-DSA-65 parameter set (k = 6, l = 5, eta = 4, gamma1 = 2^19, gamma2 = 261,888,
//! tau = 49, omega = 55, c_tilde = 48 bytes). Zero heap allocation, bounded loops, and
//! secret zeroization on stack scratch buffers.
//!
//! Provenance and license attribution:
//! - Bit-packing layouts, domain separators, and rejection sampling rules are from NIST
//!   FIPS 204 (Module-Lattice-Based Digital Signature Standard, August 2024, U.S. Government
//!   public domain), cross-checked against `libcrux-ml-dsa` v0.0.12 (Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const Shake128 = std.crypto.hash.sha3.Shake128;
const Shake256 = std.crypto.hash.sha3.Shake256;
const ntt_mod = @import("mldsa_ntt.zig");

const Poly = ntt_mod.Poly;
const q_u32 = ntt_mod.q_u32;
const n = ntt_mod.n;
const k = ntt_mod.k;
const l = ntt_mod.l;
const eta = ntt_mod.eta;
const tau = ntt_mod.tau;
const gamma1 = ntt_mod.gamma1;
const omega = ntt_mod.omega;
const c_tilde_bytes = ntt_mod.c_tilde_bytes;

pub const t1_poly_bytes: u32 = 320;
pub const t0_poly_bytes: u32 = 416;
pub const eta4_poly_bytes: u32 = 128;
pub const gamma1_poly_bytes: u32 = 640;
pub const w1_poly_bytes: u32 = 128;
pub const hint_bytes: u32 = omega + k;

/// Defensive upper bound on SHAKE XOF blocks squeezed during rejection sampling.
/// Wycheproof `tcId 59` exercises 150 SHAKE128 blocks; 1024 blocks provides >6x headroom.
const max_xof_blocks: u32 = 1024;

pub const CodecError = error{
    InvalidSecretKey,
    InvalidSignature,
};

comptime {
    assert(t1_poly_bytes == (10 * n) / 8);
    assert(t0_poly_bytes == (13 * n) / 8);
    assert(eta4_poly_bytes == (4 * n) / 8);
    assert(gamma1_poly_bytes == (20 * n) / 8);
    assert(w1_poly_bytes == (4 * n) / 8);
    assert(hint_bytes == 61);
    assert(Shake128.block_length == 168);
    assert(Shake256.block_length == 136);
}

/// Packs a polynomial with coefficients in [0, 2^10 - 1] (FIPS 204 SimpleBitPack, b = 1023).
pub fn pack_t1(poly: *const Poly, out: *[t1_poly_bytes]u8) void {
    comptime assert(t1_poly_bytes == 64 * 5);
    var group: u32 = 0;
    while (group < 64) : (group += 1) {
        const p: usize = @as(usize, group) * 4;
        const o: usize = @as(usize, group) * 5;
        assert(poly[p] >= 0 and poly[p] < 1024);
        assert(poly[p + 3] >= 0 and poly[p + 3] < 1024);
        const c0: u32 = @intCast(poly[p]);
        const c1: u32 = @intCast(poly[p + 1]);
        const c2: u32 = @intCast(poly[p + 2]);
        const c3: u32 = @intCast(poly[p + 3]);
        out[o] = @truncate(c0);
        out[o + 1] = @truncate((c0 >> 8) | (c1 << 2));
        out[o + 2] = @truncate((c1 >> 6) | (c2 << 4));
        out[o + 3] = @truncate((c2 >> 4) | (c3 << 6));
        out[o + 4] = @truncate(c3 >> 2);
    }
}

/// Unpacks a 320-byte t1 polynomial into coefficients in [0, 2^10 - 1].
pub fn unpack_t1(bytes: *const [t1_poly_bytes]u8, out: *Poly) void {
    comptime assert(t1_poly_bytes == 64 * 5);
    var group: u32 = 0;
    while (group < 64) : (group += 1) {
        const p: usize = @as(usize, group) * 4;
        const i: usize = @as(usize, group) * 5;
        const b0: u32 = bytes[i];
        const b1: u32 = bytes[i + 1];
        const b2: u32 = bytes[i + 2];
        const b3: u32 = bytes[i + 3];
        const b4: u32 = bytes[i + 4];
        out[p] = @intCast((b0 | (b1 << 8)) & 0x3ff);
        out[p + 1] = @intCast(((b1 >> 2) | (b2 << 6)) & 0x3ff);
        out[p + 2] = @intCast(((b2 >> 4) | (b3 << 4)) & 0x3ff);
        out[p + 3] = @intCast(((b3 >> 6) | (b4 << 2)) & 0x3ff);
    }
    assert(out[0] >= 0 and out[0] < 1024);
}

/// Packs a t0 polynomial with coefficients in [-4095, 4096] (FIPS 204 BitPack, 13 bits).
pub fn pack_t0(poly: *const Poly, out: *[t0_poly_bytes]u8) void {
    comptime assert(t0_poly_bytes == 32 * 13);
    const shift: i32 = 1 << 12;
    var group: u32 = 0;
    while (group < 32) : (group += 1) {
        const p: usize = @as(usize, group) * 8;
        const o: usize = @as(usize, group) * 13;
        var t: [8]u32 = undefined;
        for (0..8) |j| {
            const diff = shift - poly[p + j];
            assert(diff >= 0 and diff < (1 << 13));
            t[j] = @intCast(diff);
        }
        out[o] = @truncate(t[0]);
        out[o + 1] = @truncate((t[0] >> 8) | (t[1] << 5));
        out[o + 2] = @truncate(t[1] >> 3);
        out[o + 3] = @truncate((t[1] >> 11) | (t[2] << 2));
        out[o + 4] = @truncate((t[2] >> 6) | (t[3] << 7));
        out[o + 5] = @truncate(t[3] >> 1);
        out[o + 6] = @truncate((t[3] >> 9) | (t[4] << 4));
        out[o + 7] = @truncate(t[4] >> 4);
        out[o + 8] = @truncate((t[4] >> 12) | (t[5] << 1));
        out[o + 9] = @truncate((t[5] >> 7) | (t[6] << 6));
        out[o + 10] = @truncate(t[6] >> 2);
        out[o + 11] = @truncate((t[6] >> 10) | (t[7] << 3));
        out[o + 12] = @truncate(t[7] >> 5);
    }
}

/// Unpacks a 416-byte t0 polynomial into coefficients in [-4095, 4096].
pub fn unpack_t0(bytes: *const [t0_poly_bytes]u8, out: *Poly) void {
    comptime assert(t0_poly_bytes == 32 * 13);
    const shift: i32 = 1 << 12;
    var group: u32 = 0;
    while (group < 32) : (group += 1) {
        const p: usize = @as(usize, group) * 8;
        const i: usize = @as(usize, group) * 13;
        const b = bytes[i..][0..13];
        const t0: u32 = (@as(u32, b[0]) | (@as(u32, b[1]) << 8)) & 0x1fff;
        const t1: u32 =
            ((@as(u32, b[1]) >> 5) | (@as(u32, b[2]) << 3) | (@as(u32, b[3]) << 11)) & 0x1fff;
        const t2: u32 = ((@as(u32, b[3]) >> 2) | (@as(u32, b[4]) << 6)) & 0x1fff;
        const t3: u32 =
            ((@as(u32, b[4]) >> 7) | (@as(u32, b[5]) << 1) | (@as(u32, b[6]) << 9)) & 0x1fff;
        const t4: u32 =
            ((@as(u32, b[6]) >> 4) | (@as(u32, b[7]) << 4) | (@as(u32, b[8]) << 12)) & 0x1fff;
        const t5: u32 = ((@as(u32, b[8]) >> 1) | (@as(u32, b[9]) << 7)) & 0x1fff;
        const t6: u32 =
            ((@as(u32, b[9]) >> 6) | (@as(u32, b[10]) << 2) | (@as(u32, b[11]) << 10)) & 0x1fff;
        const t7: u32 = ((@as(u32, b[11]) >> 3) | (@as(u32, b[12]) << 5)) & 0x1fff;
        out[p] = shift - @as(i32, @intCast(t0));
        out[p + 1] = shift - @as(i32, @intCast(t1));
        out[p + 2] = shift - @as(i32, @intCast(t2));
        out[p + 3] = shift - @as(i32, @intCast(t3));
        out[p + 4] = shift - @as(i32, @intCast(t4));
        out[p + 5] = shift - @as(i32, @intCast(t5));
        out[p + 6] = shift - @as(i32, @intCast(t6));
        out[p + 7] = shift - @as(i32, @intCast(t7));
    }
    assert(out[0] > -shift and out[0] <= shift);
}

/// Packs an eta = 4 error polynomial with coefficients in [-4, 4] into 128 bytes.
pub fn pack_eta4(poly: *const Poly, out: *[eta4_poly_bytes]u8) void {
    comptime assert(eta == 4);
    var i: u32 = 0;
    while (i < eta4_poly_bytes) : (i += 1) {
        const c0 = eta - poly[2 * i];
        const c1 = eta - poly[2 * i + 1];
        assert(c0 >= 0 and c0 <= 2 * eta);
        assert(c1 >= 0 and c1 <= 2 * eta);
        out[i] = @as(u8, @intCast(c0)) | (@as(u8, @intCast(c1)) << 4);
    }
}

/// Unpacks a 128-byte eta = 4 error polynomial, rejecting any nibble > 2 * eta = 8.
pub fn unpack_eta4(bytes: *const [eta4_poly_bytes]u8, out: *Poly) CodecError!void {
    comptime assert(eta == 4);
    var i: u32 = 0;
    while (i < eta4_poly_bytes) : (i += 1) {
        const lo: u8 = bytes[i] & 0x0f;
        const hi: u8 = bytes[i] >> 4;
        if (lo > 2 * eta or hi > 2 * eta) return error.InvalidSecretKey;
        out[2 * i] = eta - @as(i32, lo);
        out[2 * i + 1] = eta - @as(i32, hi);
    }
    assert(out[0] >= -eta and out[0] <= eta);
}

/// Packs a gamma1 = 2^19 polynomial with coefficients in [-(gamma1 - 1), gamma1] (640 bytes).
pub fn pack_gamma1(poly: *const Poly, out: *[gamma1_poly_bytes]u8) void {
    comptime assert(gamma1_poly_bytes == 128 * 5);
    var group: u32 = 0;
    while (group < 128) : (group += 1) {
        const p: usize = @as(usize, group) * 2;
        const o: usize = @as(usize, group) * 5;
        const d0 = gamma1 - poly[p];
        const d1 = gamma1 - poly[p + 1];
        assert(d0 >= 0 and d0 < (1 << 20));
        assert(d1 >= 0 and d1 < (1 << 20));
        const t0: u32 = @intCast(d0);
        const t1: u32 = @intCast(d1);
        out[o] = @truncate(t0);
        out[o + 1] = @truncate(t0 >> 8);
        out[o + 2] = @truncate((t0 >> 16) | (t1 << 4));
        out[o + 3] = @truncate(t1 >> 4);
        out[o + 4] = @truncate(t1 >> 12);
    }
}

/// Unpacks a 640-byte gamma1 = 2^19 polynomial into coefficients in [-(gamma1 - 1), gamma1].
pub fn unpack_gamma1(bytes: *const [gamma1_poly_bytes]u8, out: *Poly) void {
    comptime assert(gamma1_poly_bytes == 128 * 5);
    var group: u32 = 0;
    while (group < 128) : (group += 1) {
        const p: usize = @as(usize, group) * 2;
        const i: usize = @as(usize, group) * 5;
        const b0: u32 = bytes[i];
        const b1: u32 = bytes[i + 1];
        const b2: u32 = bytes[i + 2];
        const b3: u32 = bytes[i + 3];
        const b4: u32 = bytes[i + 4];
        const t0: u32 = (b0 | (b1 << 8) | (b2 << 16)) & 0xfffff;
        const t1: u32 = ((b2 >> 4) | (b3 << 4) | (b4 << 12)) & 0xfffff;
        out[p] = gamma1 - @as(i32, @intCast(t0));
        out[p + 1] = gamma1 - @as(i32, @intCast(t1));
    }
    assert(out[0] > -gamma1 and out[0] <= gamma1);
}

/// Packs a w1 commitment polynomial with coefficients in [0, 15] into 128 bytes.
pub fn pack_w1(poly: *const Poly, out: *[w1_poly_bytes]u8) void {
    comptime assert(w1_poly_bytes == 128);
    var i: u32 = 0;
    while (i < w1_poly_bytes) : (i += 1) {
        const c0 = poly[2 * i];
        const c1 = poly[2 * i + 1];
        assert(c0 >= 0 and c0 <= 15);
        assert(c1 >= 0 and c1 <= 15);
        out[i] = @as(u8, @intCast(c0)) | (@as(u8, @intCast(c1)) << 4);
    }
}

/// Packs hint bits `h` into canonical FIPS 204 Algorithm 20 format (omega + k = 61 bytes).
pub fn pack_hints(hints: *const [k][n]u8, out: *[hint_bytes]u8) void {
    @memset(out, 0);
    var count: u32 = 0;
    for (0..k) |i| {
        for (0..n) |j| {
            assert(hints[i][j] <= 1);
            if (hints[i][j] == 1) {
                assert(count < omega);
                out[count] = @intCast(j);
                count += 1;
            }
        }
        out[omega + i] = @intCast(count);
    }
    assert(count <= omega);
}

/// Unpacks canonical FIPS 204 Algorithm 21 hints; rejects unsorted, duplicate, overflowed,
/// or non-zero-padded hint encodings.
pub fn unpack_hints(bytes: *const [hint_bytes]u8, out: *[k][n]u8) CodecError!void {
    comptime assert(hint_bytes == omega + k);
    for (out) |*row| @memset(row, 0);

    var idx: u32 = 0;
    for (0..k) |i| {
        const limit: u32 = bytes[omega + i];
        if (limit < idx or limit > omega) return error.InvalidSignature;
        const first = idx;
        while (idx < limit) : (idx += 1) {
            if (idx > first and bytes[idx] <= bytes[idx - 1]) {
                return error.InvalidSignature;
            }
            out[i][bytes[idx]] = 1;
        }
    }
    var pad: u32 = idx;
    while (pad < omega) : (pad += 1) {
        if (bytes[pad] != 0) return error.InvalidSignature;
    }
    assert(idx <= omega);
}

/// RejNTTPoly (FIPS 204 Algorithm 30 / ExpandA Algorithm 32): samples A_hat[row][col]
/// via SHAKE128(rho || col || row) directly in NTT representation.
pub fn rej_ntt_poly(rho: [32]u8, row: u8, col: u8, out: *Poly) void {
    assert(row < k and col < l);
    var xof = Shake128.init(.{});
    var seed: [34]u8 = undefined;
    @memcpy(seed[0..32], &rho);
    seed[32] = col;
    seed[33] = row;
    xof.update(&seed);

    var buf: [Shake128.block_length]u8 = undefined;
    var count: u32 = 0;
    var block: u32 = 0;
    while (count < n and block < max_xof_blocks) : (block += 1) {
        xof.squeeze(&buf);
        var pos: u32 = 0;
        while (pos + 3 <= Shake128.block_length and count < n) : (pos += 3) {
            const val: u32 =
                @as(u32, buf[pos]) |
                (@as(u32, buf[pos + 1]) << 8) |
                (@as(u32, buf[pos + 2] & 0x7f) << 16);
            if (val < q_u32) {
                out[count] = @intCast(val);
                count += 1;
            }
        }
    }
    assert(count == n);
}

/// RejBoundedPoly (FIPS 204 Algorithm 31 / ExpandS Algorithm 33) for eta = 4.
pub fn rej_bounded_poly(rho_prime: [64]u8, nonce: u16, out: *Poly) void {
    assert(nonce < k + l);
    var xof = Shake256.init(.{});
    var seed: [66]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    @memcpy(seed[0..64], &rho_prime);
    std.mem.writeInt(u16, seed[64..66], nonce, .little);
    xof.update(&seed);

    var buf: [Shake256.block_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    var count: u32 = 0;
    var block: u32 = 0;
    while (count < n and block < max_xof_blocks) : (block += 1) {
        xof.squeeze(&buf);
        for (buf) |byte| {
            const lo: u8 = byte & 0x0f;
            const hi: u8 = byte >> 4;
            if (lo < 9 and count < n) {
                out[count] = eta - @as(i32, lo);
                count += 1;
            }
            if (hi < 9 and count < n) {
                out[count] = eta - @as(i32, hi);
                count += 1;
            }
            if (count == n) break;
        }
    }
    assert(count == n);
}

/// ExpandMask single polynomial (FIPS 204 Algorithm 34) for gamma1 = 2^19.
pub fn expand_mask_poly(rho_prime_prime: [64]u8, nonce: u16, out: *Poly) void {
    comptime assert(gamma1_poly_bytes == 640);
    var xof = Shake256.init(.{});
    var seed: [66]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    @memcpy(seed[0..64], &rho_prime_prime);
    std.mem.writeInt(u16, seed[64..66], nonce, .little);
    xof.update(&seed);

    var raw: [gamma1_poly_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &raw);
    xof.final(&raw);
    unpack_gamma1(&raw, out);
    assert(out[0] > -gamma1 and out[0] <= gamma1);
}

/// SampleInBall (FIPS 204 Algorithm 29): samples challenge c with tau = 49 entries in {-1, 1}.
pub fn sample_in_ball(c_tilde: [c_tilde_bytes]u8, out: *Poly) void {
    @memset(out, 0);
    var xof = Shake256.init(.{});
    xof.update(&c_tilde);

    var buf: [Shake256.block_length]u8 = undefined;
    xof.squeeze(&buf);
    var signs: u64 = std.mem.readInt(u64, buf[0..8], .little);
    var pos: u32 = 8;
    var blocks: u32 = 1;

    var i: u32 = n - tau;
    while (i < n) : (i += 1) {
        var j: u8 = 255;
        var tries: u32 = 0;
        while (tries < max_xof_blocks * Shake256.block_length) : (tries += 1) {
            if (pos == Shake256.block_length) {
                assert(blocks < max_xof_blocks);
                xof.squeeze(&buf);
                pos = 0;
                blocks += 1;
            }
            j = buf[pos];
            pos += 1;
            if (j <= i) break;
        }
        assert(j <= i);
        out[i] = out[j];
        out[j] = 1 - 2 * @as(i32, @intCast(signs & 1));
        signs >>= 1;
    }
    assert(blocks <= max_xof_blocks);
}

/// Computes pure ML-DSA message representative mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || msg).
pub fn hash_mu(tr: [64]u8, message: []const u8, context: []const u8) [64]u8 {
    assert(context.len <= ntt_mod.max_context_bytes);
    var xof = Shake256.init(.{});
    xof.update(&tr);
    const prefix = [2]u8{ 0x00, @intCast(context.len) };
    xof.update(&prefix);
    xof.update(context);
    xof.update(message);
    var mu: [64]u8 = undefined;
    xof.final(&mu);
    assert(mu.len == 64);
    return mu;
}

// -----------------------------------------------------------------------------
// Unit & Boundary Tests
// -----------------------------------------------------------------------------

test "bit-packing roundtrips for t1, t0, eta4, gamma1, and w1 at extreme boundaries" {
    var prng = std.Random.DefaultPrng.init(0x4d4c_4453_4136_3510);
    const rng = prng.random();

    var p_t1: Poly = undefined;
    var p_t0: Poly = undefined;
    var p_eta: Poly = undefined;
    var p_g1: Poly = undefined;
    var p_w1: Poly = undefined;
    for (0..n) |i| {
        p_t1[i] = if (i == 0) 0 else if (i == 1) 1023 else rng.intRangeAtMost(i32, 0, 1023);
        p_t0[i] = if (i == 0) -4095 else if (i == 1) 4096 else rng.intRangeAtMost(i32, -4095, 4096);
        p_eta[i] = if (i == 0) -4 else if (i == 1) 4 else rng.intRangeAtMost(i32, -4, 4);
        p_g1[i] = if (i == 0)
            -(gamma1 - 1)
        else if (i == 1)
            gamma1
        else
            rng.intRangeAtMost(i32, -(gamma1 - 1), gamma1);
        p_w1[i] = rng.intRangeAtMost(i32, 0, 15);
    }

    var b_t1: [t1_poly_bytes]u8 = undefined;
    var d_t1: Poly = undefined;
    pack_t1(&p_t1, &b_t1);
    unpack_t1(&b_t1, &d_t1);
    try std.testing.expectEqual(p_t1, d_t1);

    var b_t0: [t0_poly_bytes]u8 = undefined;
    var d_t0: Poly = undefined;
    pack_t0(&p_t0, &b_t0);
    unpack_t0(&b_t0, &d_t0);
    try std.testing.expectEqual(p_t0, d_t0);

    var b_eta: [eta4_poly_bytes]u8 = undefined;
    var d_eta: Poly = undefined;
    pack_eta4(&p_eta, &b_eta);
    try unpack_eta4(&b_eta, &d_eta);
    try std.testing.expectEqual(p_eta, d_eta);

    var b_g1: [gamma1_poly_bytes]u8 = undefined;
    var d_g1: Poly = undefined;
    pack_gamma1(&p_g1, &b_g1);
    unpack_gamma1(&b_g1, &d_g1);
    try std.testing.expectEqual(p_g1, d_g1);

    var b_w1: [w1_poly_bytes]u8 = undefined;
    pack_w1(&p_w1, &b_w1);
    try std.testing.expectEqual(@as(u8, @intCast(p_w1[0] | (p_w1[1] << 4))), b_w1[0]);
}

test "unpack_eta4 rejects any nibble > 8" {
    var bad: [eta4_poly_bytes]u8 = @splat(0x88);
    var out: Poly = undefined;
    try unpack_eta4(&bad, &out);
    bad[5] = 0x09;
    try std.testing.expectError(error.InvalidSecretKey, unpack_eta4(&bad, &out));
    bad[5] = 0x90;
    try std.testing.expectError(error.InvalidSecretKey, unpack_eta4(&bad, &out));
    bad[5] = 0xff;
    try std.testing.expectError(error.InvalidSecretKey, unpack_eta4(&bad, &out));
}

test "canonical hint packing roundtrip and rejection of every malformed encoding" {
    var hints: [k][n]u8 = @splat(@splat(0));
    hints[0][5] = 1;
    hints[0][100] = 1;
    hints[3][0] = 1;
    hints[5][255] = 1;

    var packed_hints: [hint_bytes]u8 = undefined;
    pack_hints(&hints, &packed_hints);
    var decoded: [k][n]u8 = undefined;
    try unpack_hints(&packed_hints, &decoded);
    try std.testing.expectEqual(hints, decoded);

    // 1. Unsorted indices within row 0.
    var bad = packed_hints;
    bad[0] = 100;
    bad[1] = 5;
    try std.testing.expectError(error.InvalidSignature, unpack_hints(&bad, &decoded));

    // 2. Duplicate index within row 0.
    bad = packed_hints;
    bad[0] = 5;
    bad[1] = 5;
    try std.testing.expectError(error.InvalidSignature, unpack_hints(&bad, &decoded));

    // 3. Non-monotonic row limit.
    bad = packed_hints;
    bad[omega + 1] = 1;
    try std.testing.expectError(error.InvalidSignature, unpack_hints(&bad, &decoded));

    // 4. Limit > omega.
    bad = packed_hints;
    bad[omega + 5] = omega + 1;
    try std.testing.expectError(error.InvalidSignature, unpack_hints(&bad, &decoded));

    // 5. Non-zero trailing padding byte.
    bad = packed_hints;
    bad[omega - 1] = 1;
    try std.testing.expectError(error.InvalidSignature, unpack_hints(&bad, &decoded));
}

test "sample_in_ball always produces exact weight tau = 49 with +/-1 entries" {
    var c_tilde: [c_tilde_bytes]u8 = @splat(0);
    var poly: Poly = undefined;
    var seed: u8 = 0;
    while (seed < 16) : (seed += 1) {
        c_tilde[0] = seed;
        c_tilde[47] = seed ^ 0xa5;
        sample_in_ball(c_tilde, &poly);
        var ones: u32 = 0;
        for (poly) |coeff| {
            try std.testing.expect(coeff == -1 or coeff == 0 or coeff == 1);
            if (coeff != 0) ones += 1;
        }
        try std.testing.expectEqual(tau, ones);
    }
}
