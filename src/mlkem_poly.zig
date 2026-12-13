//! Polynomial ring arithmetic, NTT, sampling, compression, and canonical
//! byte codecs for FIPS 203 ML-KEM-1024 over Z_3329[X]/(X^256 + 1).
//!
//! Provenance & licenses:
//! - Algorithms 5, 6, 7, 8, 9, 10, 11, 12 and Section 4.2.1 compression/
//!   decompression follow NIST FIPS 203 (Module-Lattice-Based Key-Encapsulation
//!   Mechanism Standard, August 13, 2024; U.S. Government public domain).
//! - Pure constant-time integer arithmetic over canonical representatives
//!   [0, q - 1] with zero branches on secret coefficients, zero floating point,
//!   zero heap allocation, and no recursion.

const std = @import("std");
const assert = std.debug.assert;
const sha3 = std.crypto.hash.sha3;

pub const q: u16 = 3329;
pub const q_u32: u32 = 3329;
pub const n: u32 = 256;
pub const zeta_root: u32 = 17;
pub const n_inv_128: u16 = 3303; // 128^(-1) mod 3329

pub const poly_bytes_12: u32 = 384;
pub const poly_bytes_11: u32 = 352;
pub const poly_bytes_5: u32 = 160;
pub const poly_bytes_1: u32 = 32;
pub const cbd2_bytes: u32 = 128;

// Constant-time Barrett reciprocal floor(2^32 / 3329) = 1_290_167.
const barrett_v: u64 = 1_290_167;
// Constant-time compression reciprocal ceil(2^36 / 3329) = 20_642_679.
const compress_m: u64 = 20_642_679;
const compress_shift: u6 = 36;

// Bounded SHAKE128 squeeze limit for SampleNTT (64 * 168 = 10,752 bytes).
const sample_ntt_max_blocks: u32 = 64;
const shake128_rate: u32 = 168;

pub const Poly = struct {
    coeffs: [n]u16 = [_]u16{0} ** n,

    pub fn zeroize(self: *Poly) void {
        assert(self.coeffs.len == n);
        std.crypto.secureZero(u16, &self.coeffs);
        assert(self.coeffs[0] == 0);
    }
};

fn bit_rev_7(x: u8) u8 {
    assert(x < 128);
    var v = x;
    var out: u8 = 0;
    var i: u32 = 0;
    while (i < 7) : (i += 1) {
        out = (out << 1) | (v & 1);
        v >>= 1;
    }
    assert(out < 128);
    return out;
}

fn mod_pow_comptime(base: u32, exp: u32) u16 {
    var result: u32 = 1;
    var b: u32 = base % q_u32;
    var e: u32 = exp;
    while (e > 0) : (e >>= 1) {
        if ((e & 1) == 1) {
            result = (result * b) % q_u32;
        }
        b = (b * b) % q_u32;
    }
    assert(result < q_u32);
    return @intCast(result);
}

/// Forward/inverse NTT twiddle factors: zeta^{BitRev7(i)} mod q (FIPS 203 §4.3).
pub const zetas: [128]u16 = blk: {
    @setEvalBranchQuota(20_000);
    var table: [128]u16 = undefined;
    for (0..128) |i| {
        table[i] = mod_pow_comptime(zeta_root, bit_rev_7(@intCast(i)));
    }
    break :blk table;
};

/// BaseCaseMultiply twiddle factors: zeta^{2*BitRev7(i) + 1} mod q (FIPS 203 Alg. 11).
pub const gammas: [128]u16 = blk: {
    @setEvalBranchQuota(20_000);
    var table: [128]u16 = undefined;
    for (0..128) |i| {
        table[i] = mod_pow_comptime(zeta_root, 2 * @as(u32, bit_rev_7(@intCast(i))) + 1);
    }
    break :blk table;
};

comptime {
    @setEvalBranchQuota(50_000);
    assert(q == 3329);
    assert(n == 256);
    assert((@as(u32, 128) * @as(u32, n_inv_128)) % q_u32 == 1);
    assert(mod_pow_comptime(zeta_root, 128) == q - 1);
    assert(mod_pow_comptime(zeta_root, 256) == 1);
    assert(zetas[0] == 1);
    assert(zetas[1] == 1729);
    for (0..64) |k| {
        assert(gammas[2 * k] == zetas[64 + k]);
        assert(gammas[2 * k + 1] == q - zetas[64 + k]);
    }
    // Verify constant-time Barrett compress matches exact FIPS 203 formula for all x in [0, q).
    for ([_]u4{ 1, 5, 11 }) |d| {
        const mask: u64 = (@as(u64, 1) << d) - 1;
        for (0..q) |x| {
            const t: u64 = (@as(u64, x) << d) + (q_u32 / 2);
            const ct: u16 = @intCast(((t * compress_m) >> compress_shift) & mask);
            const exact: u16 = @intCast((((@as(u64, x) << (@as(u6, d) + 1)) + q_u32) /
                (2 * q_u32)) & mask);
            assert(ct == exact);
        }
    }
}

/// Branchless canonical reduction of `x < 2^27` to `[0, q - 1]`.
pub inline fn barrett_reduce(x: u32) u16 {
    assert(x < (@as(u32, 1) << 27));
    const t: u32 = @intCast((@as(u64, x) * barrett_v) >> 32);
    const r: u32 = x - t * q_u32;
    const diff: u32 = r -% q_u32;
    const borrow: u32 = diff >> 31;
    const mask: u32 = 0 -% borrow;
    const out: u16 = @intCast((r & mask) | (diff & ~mask));
    assert(out < q);
    return out;
}

/// Constant-time modular addition for canonical operands `a, b < q`.
pub inline fn add_mod(a: u16, b: u16) u16 {
    assert(a < q and b < q);
    const s: u32 = @as(u32, a) + @as(u32, b);
    const diff: u32 = s -% q_u32;
    const mask: u32 = 0 -% (diff >> 31);
    const out: u16 = @intCast((s & mask) | (diff & ~mask));
    assert(out < q);
    return out;
}

/// Constant-time modular subtraction for canonical operands `a, b < q`.
pub inline fn sub_mod(a: u16, b: u16) u16 {
    assert(a < q and b < q);
    const s: u32 = @as(u32, a) + q_u32 - @as(u32, b);
    const diff: u32 = s -% q_u32;
    const mask: u32 = 0 -% (diff >> 31);
    const out: u16 = @intCast((s & mask) | (diff & ~mask));
    assert(out < q);
    return out;
}

/// Constant-time modular multiplication for canonical operands `a, b < q`.
pub inline fn mul_mod(a: u16, b: u16) u16 {
    assert(a < q and b < q);
    const out = barrett_reduce(@as(u32, a) * @as(u32, b));
    assert(out < q);
    return out;
}

pub fn add_poly(a: *const Poly, b: *const Poly) Poly {
    assert(a.coeffs[0] < q);
    var out = Poly{};
    var i: u32 = 0;
    while (i < n) : (i += 1) {
        out.coeffs[i] = add_mod(a.coeffs[i], b.coeffs[i]);
    }
    assert(out.coeffs[n - 1] < q);
    return out;
}

pub fn sub_poly(a: *const Poly, b: *const Poly) Poly {
    assert(a.coeffs[0] < q);
    var out = Poly{};
    var i: u32 = 0;
    while (i < n) : (i += 1) {
        out.coeffs[i] = sub_mod(a.coeffs[i], b.coeffs[i]);
    }
    assert(out.coeffs[n - 1] < q);
    return out;
}

/// Forward NTT in place (FIPS 203 Algorithm 9).
pub fn ntt(f: *Poly) void {
    assert(f.coeffs[0] < q);
    var k_idx: u32 = 1;
    var len: u32 = 128;
    while (len >= 2) : (len >>= 1) {
        var start: u32 = 0;
        while (start < n) : (start += 2 * len) {
            const zeta = zetas[k_idx];
            k_idx += 1;
            var j: u32 = start;
            while (j < start + len) : (j += 1) {
                const t = mul_mod(zeta, f.coeffs[j + len]);
                f.coeffs[j + len] = sub_mod(f.coeffs[j], t);
                f.coeffs[j] = add_mod(f.coeffs[j], t);
            }
        }
    }
    assert(k_idx == 128);
}

/// Inverse NTT in place (FIPS 203 Algorithm 10).
pub fn inv_ntt(f: *Poly) void {
    assert(f.coeffs[0] < q);
    var k_idx: u32 = 127;
    var len: u32 = 2;
    while (len <= 128) : (len <<= 1) {
        var start: u32 = 0;
        while (start < n) : (start += 2 * len) {
            const zeta = zetas[k_idx];
            k_idx -= 1;
            var j: u32 = start;
            while (j < start + len) : (j += 1) {
                const t = f.coeffs[j];
                f.coeffs[j] = add_mod(t, f.coeffs[j + len]);
                f.coeffs[j + len] = mul_mod(zeta, sub_mod(f.coeffs[j + len], t));
            }
        }
    }
    assert(k_idx == 0);
    var j: u32 = 0;
    while (j < n) : (j += 1) {
        f.coeffs[j] = mul_mod(f.coeffs[j], n_inv_128);
    }
}

/// Accumulates NTT-domain product `acc += a_hat o b_hat` (FIPS 203 Algorithms 11 & 12).
pub fn mul_ntt_accumulate(acc: *Poly, a: *const Poly, b: *const Poly) void {
    assert(acc.coeffs[0] < q);
    var i: u32 = 0;
    while (i < 128) : (i += 1) {
        const idx = 2 * i;
        const a0 = a.coeffs[idx];
        const a1 = a.coeffs[idx + 1];
        const b0 = b.coeffs[idx];
        const b1 = b.coeffs[idx + 1];
        const prod0 = @as(u32, a0) * @as(u32, b0) +
            @as(u32, mul_mod(a1, b1)) * @as(u32, gammas[i]);
        const prod1 = @as(u32, a0) * @as(u32, b1) + @as(u32, a1) * @as(u32, b0);
        acc.coeffs[idx] = add_mod(acc.coeffs[idx], barrett_reduce(prod0));
        acc.coeffs[idx + 1] = add_mod(acc.coeffs[idx + 1], barrett_reduce(prod1));
    }
    assert(i == 128);
}

/// Samples a uniform NTT polynomial from `SHAKE128(rho || x || y)` (FIPS 203 Algorithm 7).
pub fn sample_ntt(rho: *const [32]u8, x: u8, y: u8) Poly {
    assert(x < 4 and y < 4);
    var xof = sha3.Shake128.init(.{});
    xof.update(rho);
    xof.update(&[_]u8{ x, y });

    var out = Poly{};
    var buf: [shake128_rate]u8 = undefined;
    var count: u32 = 0;
    var block_idx: u32 = 0;
    while (count < n and block_idx < sample_ntt_max_blocks) : (block_idx += 1) {
        xof.squeeze(&buf);
        var pos: u32 = 0;
        while (pos < shake128_rate and count < n) : (pos += 3) {
            const b0: u16 = buf[pos];
            const b1: u16 = buf[pos + 1];
            const b2: u16 = buf[pos + 2];
            const d1: u16 = b0 | ((b1 & 0x0f) << 8);
            const d2: u16 = (b1 >> 4) | (b2 << 4);
            if (d1 < q) {
                out.coeffs[count] = d1;
                count += 1;
            }
            if (d2 < q and count < n) {
                out.coeffs[count] = d2;
                count += 1;
            }
        }
    }
    assert(count == n);
    return out;
}

/// Samples centered binomial distribution poly with eta = 2 (FIPS 203 Algorithm 8).
pub fn sample_cbd2(bytes: *const [cbd2_bytes]u8) Poly {
    assert(bytes.len == 128);
    var out = Poly{};
    var i: u32 = 0;
    while (i < cbd2_bytes) : (i += 1) {
        const b = bytes[i];
        const a0: u16 = (b & 1) + ((b >> 1) & 1);
        const b0: u16 = ((b >> 2) & 1) + ((b >> 3) & 1);
        const a1: u16 = ((b >> 4) & 1) + ((b >> 5) & 1);
        const b1: u16 = ((b >> 6) & 1) + ((b >> 7) & 1);
        out.coeffs[2 * i] = sub_mod(a0, b0);
        out.coeffs[2 * i + 1] = sub_mod(a1, b1);
    }
    assert(out.coeffs[n - 1] < q);
    return out;
}

/// Constant-time `Compress_d(x)` for `d in {1, 5, 11}` (FIPS 203 Section 4.2.1).
pub inline fn compress_coeff(comptime d: u4, x: u16) u16 {
    comptime assert(d == 1 or d == 5 or d == 11);
    assert(x < q);
    const mask: u64 = (@as(u64, 1) << d) - 1;
    const t: u64 = (@as(u64, x) << d) + (q_u32 / 2);
    const out: u16 = @intCast(((t * compress_m) >> compress_shift) & mask);
    assert(out < (@as(u16, 1) << d));
    return out;
}

/// Constant-time `Decompress_d(y)` for `d in {1, 5, 11}` (FIPS 203 Section 4.2.1).
pub inline fn decompress_coeff(comptime d: u4, y: u16) u16 {
    comptime assert(d == 1 or d == 5 or d == 11);
    assert(y < (@as(u16, 1) << d));
    const half: u32 = @as(u32, 1) << (d - 1);
    const out: u16 = @intCast((@as(u32, y) * q_u32 + half) >> d);
    assert(out < q);
    return out;
}

/// Encodes canonical `Poly` using `ByteEncode_12` (FIPS 203 Algorithm 5, d = 12).
pub fn encode_12(poly: *const Poly, out: *[poly_bytes_12]u8) void {
    assert(out.len == 384);
    var i: u32 = 0;
    while (i < 128) : (i += 1) {
        const c0 = poly.coeffs[2 * i];
        const c1 = poly.coeffs[2 * i + 1];
        assert(c0 < q and c1 < q);
        out[3 * i] = @truncate(c0);
        out[3 * i + 1] = @truncate((c0 >> 8) | ((c1 & 0x0f) << 4));
        out[3 * i + 2] = @truncate(c1 >> 4);
    }
    assert(i == 128);
}

/// Strictly decodes `ByteDecode_12`, rejecting any 12-bit coefficient `>= q` (FIPS 203 §7.2).
pub fn decode_12_strict(bytes: *const [poly_bytes_12]u8) ?Poly {
    assert(bytes.len == 384);
    var out = Poly{};
    var invalid_mask: u32 = 0;
    var i: u32 = 0;
    while (i < 128) : (i += 1) {
        const b0: u16 = bytes[3 * i];
        const b1: u16 = bytes[3 * i + 1];
        const b2: u16 = bytes[3 * i + 2];
        const c0: u16 = b0 | ((b1 & 0x0f) << 8);
        const c1: u16 = (b1 >> 4) | (b2 << 4);
        invalid_mask |= (@as(u32, c0) -% q_u32) >> 31 ^ 1;
        invalid_mask |= (@as(u32, c1) -% q_u32) >> 31 ^ 1;
        out.coeffs[2 * i] = c0;
        out.coeffs[2 * i + 1] = c1;
    }
    if (invalid_mask != 0) {
        out.zeroize();
        return null;
    }
    assert(out.coeffs[0] < q);
    return out;
}

/// Compresses and encodes `Poly` with `d = 11` (352 bytes, ML-KEM-1024 `u`).
pub fn encode_compress_11(poly: *const Poly, out: *[poly_bytes_11]u8) void {
    assert(out.len == 352);
    var i: u32 = 0;
    while (i < 32) : (i += 1) {
        var c: [8]u16 = undefined;
        var j: u32 = 0;
        while (j < 8) : (j += 1) {
            c[j] = compress_coeff(11, poly.coeffs[8 * i + j]);
        }
        const dst = out[11 * i ..][0..11];
        dst[0] = @truncate(c[0]);
        dst[1] = @truncate((c[0] >> 8) | (c[1] << 3));
        dst[2] = @truncate((c[1] >> 5) | (c[2] << 6));
        dst[3] = @truncate(c[2] >> 2);
        dst[4] = @truncate((c[2] >> 10) | (c[3] << 1));
        dst[5] = @truncate((c[3] >> 7) | (c[4] << 4));
        dst[6] = @truncate((c[4] >> 4) | (c[5] << 7));
        dst[7] = @truncate(c[5] >> 1);
        dst[8] = @truncate((c[5] >> 9) | (c[6] << 2));
        dst[9] = @truncate((c[6] >> 6) | (c[7] << 5));
        dst[10] = @truncate(c[7] >> 3);
    }
    assert(i == 32);
}

/// Decodes and decompresses `d = 11` bytes (352 bytes) into `Poly`.
pub fn decode_decompress_11(bytes: *const [poly_bytes_11]u8) Poly {
    assert(bytes.len == 352);
    var out = Poly{};
    var i: u32 = 0;
    while (i < 32) : (i += 1) {
        const s = bytes[11 * i ..][0..11];
        const raw = [8]u16{
            (@as(u16, s[0]) | (@as(u16, s[1]) << 8)) & 0x7ff,
            ((@as(u16, s[1]) >> 3) | (@as(u16, s[2]) << 5)) & 0x7ff,
            ((@as(u16, s[2]) >> 6) | (@as(u16, s[3]) << 2) | (@as(u16, s[4]) << 10)) & 0x7ff,
            ((@as(u16, s[4]) >> 1) | (@as(u16, s[5]) << 7)) & 0x7ff,
            ((@as(u16, s[5]) >> 4) | (@as(u16, s[6]) << 4)) & 0x7ff,
            ((@as(u16, s[6]) >> 7) | (@as(u16, s[7]) << 1) | (@as(u16, s[8]) << 9)) & 0x7ff,
            ((@as(u16, s[8]) >> 2) | (@as(u16, s[9]) << 6)) & 0x7ff,
            ((@as(u16, s[9]) >> 5) | (@as(u16, s[10]) << 3)) & 0x7ff,
        };
        var j: u32 = 0;
        while (j < 8) : (j += 1) {
            out.coeffs[8 * i + j] = decompress_coeff(11, raw[j]);
        }
    }
    assert(out.coeffs[n - 1] < q);
    return out;
}

/// Compresses and encodes `Poly` with `d = 5` (160 bytes, ML-KEM-1024 `v`).
pub fn encode_compress_5(poly: *const Poly, out: *[poly_bytes_5]u8) void {
    assert(out.len == 160);
    var i: u32 = 0;
    while (i < 32) : (i += 1) {
        var c: [8]u16 = undefined;
        var j: u32 = 0;
        while (j < 8) : (j += 1) {
            c[j] = compress_coeff(5, poly.coeffs[8 * i + j]);
        }
        const dst = out[5 * i ..][0..5];
        dst[0] = @truncate(c[0] | (c[1] << 5));
        dst[1] = @truncate((c[1] >> 3) | (c[2] << 2) | (c[3] << 7));
        dst[2] = @truncate((c[3] >> 1) | (c[4] << 4));
        dst[3] = @truncate((c[4] >> 4) | (c[5] << 1) | (c[6] << 6));
        dst[4] = @truncate((c[6] >> 2) | (c[7] << 3));
    }
    assert(i == 32);
}

/// Decodes and decompresses `d = 5` bytes (160 bytes) into `Poly`.
pub fn decode_decompress_5(bytes: *const [poly_bytes_5]u8) Poly {
    assert(bytes.len == 160);
    var out = Poly{};
    var i: u32 = 0;
    while (i < 32) : (i += 1) {
        const s = bytes[5 * i ..][0..5];
        const raw = [8]u16{
            s[0] & 0x1f,
            ((@as(u16, s[0]) >> 5) | (@as(u16, s[1]) << 3)) & 0x1f,
            (@as(u16, s[1]) >> 2) & 0x1f,
            ((@as(u16, s[1]) >> 7) | (@as(u16, s[2]) << 1)) & 0x1f,
            ((@as(u16, s[2]) >> 4) | (@as(u16, s[3]) << 4)) & 0x1f,
            (@as(u16, s[3]) >> 1) & 0x1f,
            ((@as(u16, s[3]) >> 6) | (@as(u16, s[4]) << 2)) & 0x1f,
            (@as(u16, s[4]) >> 3) & 0x1f,
        };
        var j: u32 = 0;
        while (j < 8) : (j += 1) {
            out.coeffs[8 * i + j] = decompress_coeff(5, raw[j]);
        }
    }
    assert(out.coeffs[n - 1] < q);
    return out;
}

/// Compresses and encodes a 256-bit message (`d = 1`, 32 bytes).
pub fn encode_compress_1(poly: *const Poly, out: *[poly_bytes_1]u8) void {
    assert(out.len == 32);
    var i: u32 = 0;
    while (i < 32) : (i += 1) {
        var byte: u8 = 0;
        var bit: u3 = 0;
        while (true) {
            const bit_val: u8 = @intCast(compress_coeff(1, poly.coeffs[8 * i + bit]));
            byte |= bit_val << bit;
            if (bit == 7) break;
            bit += 1;
        }
        out[i] = byte;
    }
    assert(i == 32);
}

/// Decodes and decompresses a 32-byte message (`d = 1`) into `Poly`.
pub fn decode_decompress_1(msg: *const [poly_bytes_1]u8) Poly {
    assert(msg.len == 32);
    var out = Poly{};
    var i: u32 = 0;
    while (i < 32) : (i += 1) {
        const byte = msg[i];
        var bit: u3 = 0;
        while (true) {
            const bit_val: u16 = (byte >> bit) & 1;
            out.coeffs[8 * i + bit] = decompress_coeff(1, bit_val);
            if (bit == 7) break;
            bit += 1;
        }
    }
    assert(out.coeffs[n - 1] < q);
    return out;
}

test "NTT round-trip matches schoolbook negacyclic multiplication over Z_3329[X]/(X^256+1)" {
    var a = Poly{};
    var b = Poly{};
    var i: u32 = 0;
    while (i < n) : (i += 1) {
        a.coeffs[i] = @intCast((i * 131 + 17) % q_u32);
        b.coeffs[i] = @intCast((i * 257 + 911) % q_u32);
    }

    // Naive O(n^2) negacyclic convolution mod (X^256 + 1).
    var expected = Poly{};
    i = 0;
    while (i < n) : (i += 1) {
        var j: u32 = 0;
        while (j < n) : (j += 1) {
            const prod = mul_mod(a.coeffs[i], b.coeffs[j]);
            if (i + j < n) {
                expected.coeffs[i + j] = add_mod(expected.coeffs[i + j], prod);
            } else {
                expected.coeffs[i + j - n] = sub_mod(expected.coeffs[i + j - n], prod);
            }
        }
    }

    var a_hat = a;
    var b_hat = b;
    ntt(&a_hat);
    ntt(&b_hat);
    var actual = Poly{};
    mul_ntt_accumulate(&actual, &a_hat, &b_hat);
    inv_ntt(&actual);
    try std.testing.expectEqualSlices(u16, &expected.coeffs, &actual.coeffs);
}

test "byte codecs round-trip and decode_12_strict rejects non-canonical coefficients >= q" {
    var p = Poly{};
    var i: u32 = 0;
    while (i < n) : (i += 1) {
        p.coeffs[i] = @intCast((i * 13) % q_u32);
    }
    var b12: [poly_bytes_12]u8 = undefined;
    encode_12(&p, &b12);
    const dec12 = decode_12_strict(&b12).?;
    try std.testing.expectEqualSlices(u16, &p.coeffs, &dec12.coeffs);

    // Inject coefficient 3329 (0x0d01) at index 0 -> must fail strict decode!
    b12[0] = 0x01;
    b12[1] = (b12[1] & 0xf0) | 0x0d;
    try std.testing.expect(decode_12_strict(&b12) == null);

    // Message d=1 round-trip.
    var msg: [32]u8 = undefined;
    for (&msg, 0..) |*byte, idx| byte.* = @intCast((idx * 37 + 5) & 0xff);
    const mp = decode_decompress_1(&msg);
    var msg_out: [32]u8 = undefined;
    encode_compress_1(&mp, &msg_out);
    try std.testing.expectEqualSlices(u8, &msg, &msg_out);
}
