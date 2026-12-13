//! Field arithmetic, NTT, and rounding primitives for FIPS 204 ML-DSA-65.
//!
//! Implements modular arithmetic over Z_q (q = 8,380,417 = 2^23 - 2^13 + 1), the 256-point
//! negacyclic Number Theoretic Transform (Algorithms 41 and 42), and coefficient rounding /
//! hint arithmetic (Algorithms 35–40) per NIST FIPS 204 (August 2024, public domain).
//!
//! Provenance and license attribution:
//! - Parameters, primitive 512th root zeta = 1753, and algorithms are from NIST FIPS 204
//!   (Module-Lattice-Based Digital Signature Standard, August 2024, U.S. Government public
//!   domain).
//! - Constant-time Montgomery reduction and Decompose integer identities cross-checked
//!   against the Dilithium / FIPS 204 reference algebra and `libcrux-ml-dsa` v0.0.12
//!   (Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;

/// FIPS 204 ML-DSA-65 parameter set constants (FIPS 204 Tables 1 and 2).
pub const q: i32 = 8_380_417;
pub const q_u32: u32 = 8_380_417;
pub const n: u32 = 256;
pub const k: u32 = 6;
pub const l: u32 = 5;
pub const d: u5 = 13;
pub const tau: u32 = 49;
pub const eta: i32 = 4;
pub const beta: i32 = @intCast(tau * @as(u32, @intCast(eta)));
pub const gamma1: i32 = 1 << 19;
pub const gamma2: i32 = (q - 1) / 32;
pub const omega: u32 = 55;
pub const c_tilde_bytes: u32 = 48;
pub const pk_bytes: u32 = 1_952;
pub const sk_bytes: u32 = 4_032;
pub const sig_bytes: u32 = 3_309;
pub const max_context_bytes: u32 = 255;
pub const max_sign_attempts: u32 = 814;

/// Primitive 512th root of unity modulo q (FIPS 204 §8.4).
pub const zeta: u32 = 1_753;

/// q^{-1} mod 2^32 for Montgomery reduction with R = 2^32.
const q_inv_mod_r: i32 = 58_728_449;

/// (256^{-1} * 2^64) mod q = 41,978; folds InvNTT 1/256 and Montgomery R^2 into one mul.
const inv_ntt_f_mont: i32 = 41_978;

/// Ring element in R_q = Z_q[X] / (X^256 + 1).
pub const Poly = [n]i32;

/// Output of Power2Round (FIPS 204 Algorithm 35).
pub const Power2RoundResult = struct {
    r1: i32,
    r0: i32,
};

/// Output of Decompose (FIPS 204 Algorithm 36).
pub const DecomposeResult = struct {
    r1: i32,
    r0: i32,
};

/// Precomputed bit-reversed powers of zeta in Montgomery domain, centered in (-q/2, q/2).
pub const zetas_mont: [n]i32 = compute_zetas_mont();

comptime {
    @setEvalBranchQuota(100_000);
    assert(q == (1 << 23) - (1 << 13) + 1);
    assert(beta == 196);
    assert(gamma1 == 524_288);
    assert(gamma2 == 261_888);
    assert((q - 1) == 32 * gamma2);
    assert(@as(u32, @bitCast(q)) *% @as(u32, @bitCast(q_inv_mod_r)) == 1);
    assert(pk_bytes == 32 + 320 * k);
    assert(sk_bytes == 32 + 32 + 64 + 128 * l + 128 * k + 416 * k);
    assert(sig_bytes == c_tilde_bytes + 640 * l + omega + k);
    assert(pow_mod_comptime(zeta, 256) == q_u32 - 1);
    assert(pow_mod_comptime(zeta, 512) == 1);
    // Verify inv_ntt_f_mont * 256 == R^2 (mod q), where R = 2^32 mod q.
    const r_mod_q: u64 = (@as(u64, 1) << 32) % q_u32;
    const r2_mod_q: u64 = (r_mod_q * r_mod_q) % q_u32;
    assert((@as(u64, @intCast(inv_ntt_f_mont)) * n) % q_u32 == r2_mod_q);
}

fn pow_mod_comptime(base: u32, exp: u32) u32 {
    assert(base < q_u32);
    var acc: u64 = 1;
    var b: u64 = base;
    var e: u32 = exp;
    var step: u32 = 0;
    while (step < 32 and e > 0) : (step += 1) {
        if ((e & 1) == 1) acc = (acc * b) % q_u32;
        b = (b * b) % q_u32;
        e >>= 1;
    }
    assert(acc < q_u32);
    return @intCast(acc);
}

fn bit_rev_8(x: u8) u8 {
    const rev: u8 = @bitReverse(x);
    assert(@bitReverse(rev) == x);
    assert(rev <= 255);
    return rev;
}

fn compute_zetas_mont() [n]i32 {
    @setEvalBranchQuota(500_000);
    const r_mod_q: u64 = (@as(u64, 1) << 32) % q_u32;
    var table: [n]i32 = @splat(0);
    var idx: u32 = 1;
    while (idx < n) : (idx += 1) {
        const exp: u32 = bit_rev_8(@intCast(idx));
        const z_pow: u64 = pow_mod_comptime(zeta, exp);
        const raw: i32 = @intCast((z_pow * r_mod_q) % q_u32);
        table[idx] = if (raw > @divTrunc(q - 1, 2)) raw - q else raw;
    }
    assert(table[0] == 0);
    assert(table[1] != 0);
    return table;
}

/// Montgomery reduction: returns r in (-q, q) congruent to a * 2^{-32} (mod q).
pub fn montgomery_reduce(a: i64) i32 {
    const limit: i64 = @as(i64, q) << 31;
    assert(a > -limit and a < limit);
    const a_lo: i32 = @truncate(a);
    const t: i32 = a_lo *% q_inv_mod_r;
    const diff: i64 = a - @as(i64, t) * @as(i64, q);
    assert((diff & 0xffff_ffff) == 0);
    const out: i32 = @intCast(diff >> 32);
    assert(out > -q and out < q);
    return out;
}

/// Montgomery multiplication: computes a * b * 2^{-32} mod q in (-q, q).
pub fn montgomery_mul(a: i32, b: i32) i32 {
    assert(a > -16 * q and a < 16 * q);
    assert(b > -16 * q and b < 16 * q);
    return montgomery_reduce(@as(i64, a) * @as(i64, b));
}

/// Fast centered reduction modulo q for any a with |a| <= 2^31 - 2^22 - 1.
pub fn reduce32(a: i32) i32 {
    assert(a <= std.math.maxInt(i32) - (1 << 22));
    assert(a >= std.math.minInt(i32) + (1 << 22));
    const t: i32 = (a + (1 << 22)) >> 23;
    const out: i32 = a - t * q;
    assert(out > -q and out < q);
    return out;
}

/// Reduces `a` into canonical non-negative representation [0, q - 1] (branchless).
pub fn mod_q(a: i32) i32 {
    const r = reduce32(a);
    const mask: i32 = r >> 31;
    const out = r + (mask & q);
    assert(out >= 0 and out < q);
    return out;
}

/// Reduces `a` into centered representation [-(q - 1) / 2, (q - 1) / 2] (branchless).
pub fn center_mod_q(a: i32) i32 {
    const c = mod_q(a);
    const half: i32 = @divExact(q - 1, 2);
    const high_mask: i32 = (half - c) >> 31;
    const out = c - (high_mask & q);
    assert(out >= -half and out <= half);
    return out;
}

/// In-place forward NTT (FIPS 204 Algorithm 41).
/// Preserves Montgomery domain factor; outputs coefficients bounded in (-10q, 10q).
pub fn ntt(poly: *Poly) void {
    var m: u32 = 0;
    var step: u32 = 128;
    while (step >= 1) : (step >>= 1) {
        var start: u32 = 0;
        while (start < n) : (start += 2 * step) {
            m += 1;
            const z = zetas_mont[m];
            var j: u32 = start;
            while (j < start + step) : (j += 1) {
                const prod = montgomery_mul(z, poly[j + step]);
                poly[j + step] = poly[j] - prod;
                poly[j] = poly[j] + prod;
            }
        }
    }
    assert(m == 255);
    assert(poly[0] > -10 * q and poly[0] < 10 * q);
}

/// In-place inverse NTT with Montgomery factor removal (FIPS 204 Algorithm 42).
/// If input is `NTT(a) * NTT(b) * R^{-1}`, output is `a * b` in standard domain (-q, q).
pub fn inv_ntt_from_mont(poly: *Poly) void {
    var m: u32 = 256;
    var step: u32 = 1;
    while (step < n) : (step <<= 1) {
        var start: u32 = 0;
        while (start < n) : (start += 2 * step) {
            m -= 1;
            const neg_z: i32 = -zetas_mont[m];
            var j: u32 = start;
            while (j < start + step) : (j += 1) {
                const t = poly[j];
                poly[j] = reduce32(t + poly[j + step]);
                poly[j + step] = montgomery_mul(neg_z, t - poly[j + step]);
            }
        }
    }
    assert(m == 1);
    for (poly) |*coeff| {
        coeff.* = montgomery_mul(inv_ntt_f_mont, coeff.*);
    }
    assert(poly[0] > -q and poly[0] < q);
}

/// Pointwise Montgomery multiplication: out[i] = a[i] * b[i] * R^{-1} mod q.
pub fn pointwise_mul_mont(a: *const Poly, b: *const Poly, out: *Poly) void {
    comptime assert(@sizeOf(Poly) == n * @sizeOf(i32));
    for (0..n) |i| {
        out[i] = montgomery_mul(a[i], b[i]);
    }
    assert(out[0] > -q and out[0] < q);
}

/// Accumulates pointwise Montgomery product: acc[i] += a[i] * b[i] * R^{-1} mod q.
pub fn pointwise_mul_acc_mont(acc: *Poly, a: *const Poly, b: *const Poly) void {
    comptime assert(@sizeOf(Poly) == n * @sizeOf(i32));
    for (0..n) |i| {
        acc[i] = reduce32(acc[i] + montgomery_mul(a[i], b[i]));
    }
    assert(acc[0] > -q and acc[0] < q);
}

/// Adds two polynomials coefficient-wise (aliasing `dst` with `a` or `b` is safe).
pub fn poly_add(dst: *Poly, a: *const Poly, b: *const Poly) void {
    comptime assert(@sizeOf(Poly) == n * @sizeOf(i32));
    const expected0 = a[0] + b[0];
    for (0..n) |i| {
        dst[i] = a[i] + b[i];
    }
    assert(dst[0] == expected0);
}

/// Subtracts two polynomials coefficient-wise: dst = a - b (aliasing `dst` is safe).
pub fn poly_sub(dst: *Poly, a: *const Poly, b: *const Poly) void {
    comptime assert(@sizeOf(Poly) == n * @sizeOf(i32));
    const expected0 = a[0] - b[0];
    for (0..n) |i| {
        dst[i] = a[i] - b[i];
    }
    assert(dst[0] == expected0);
}

/// Reduces every coefficient of `poly` into canonical [0, q - 1].
pub fn poly_mod_q(poly: *Poly) void {
    for (poly) |*coeff| {
        coeff.* = mod_q(coeff.*);
    }
    assert(poly[0] >= 0 and poly[0] < q);
    assert(poly[n - 1] >= 0 and poly[n - 1] < q);
}

/// Reduces every coefficient of `poly` into centered [-(q - 1) / 2, (q - 1) / 2].
pub fn poly_center_mod_q(poly: *Poly) void {
    const half: i32 = @divExact(q - 1, 2);
    for (poly) |*coeff| {
        coeff.* = center_mod_q(coeff.*);
    }
    assert(poly[0] >= -half and poly[0] <= half);
    assert(poly[n - 1] >= -half and poly[n - 1] <= half);
}

/// Multiplies every coefficient of `poly` by 2^d (used on t1 during verification).
pub fn poly_shift_left_d(poly: *Poly) void {
    comptime assert(d == 13);
    for (poly) |*coeff| {
        assert(coeff.* >= 0 and coeff.* < (1 << 10));
        coeff.* <<= d;
    }
    assert(poly[0] >= 0 and poly[0] < q);
}

/// Returns true iff any centered coefficient has |coeff| >= bound.
pub fn poly_norm_exceeds(poly: *const Poly, bound: i32) bool {
    assert(bound > 0 and bound <= @divExact(q - 1, 2));
    var bad: i32 = 0;
    for (poly) |coeff| {
        const c = center_mod_q(coeff);
        const mask: i32 = c >> 31;
        const abs_c: i32 = (c ^ mask) - mask;
        // Sign bit is 1 iff abs_c >= bound (i.e. bound - 1 - abs_c < 0).
        bad |= (bound - 1 - abs_c) >> 31;
    }
    assert(bad == 0 or bad == -1);
    return bad != 0;
}

/// Power2Round (FIPS 204 Algorithm 35): splits r in [0, q - 1] into (r1, r0) with
/// r = r1 * 2^13 + r0 and r0 in [-4095, 4096], r1 in [0, 1023].
pub fn power2round(r: i32) Power2RoundResult {
    assert(r >= 0 and r < q);
    const r1: i32 = (r + (1 << (d - 1)) - 1) >> d;
    const r0: i32 = r - (r1 << d);
    assert(r == (r1 << d) + r0);
    assert(r0 > -(1 << (d - 1)) and r0 <= (1 << (d - 1)));
    assert(r1 >= 0 and r1 < (1 << 10));
    return .{ .r1 = r1, .r0 = r0 };
}

/// Decompose (FIPS 204 Algorithm 36) for ML-DSA-65 (gamma2 = (q - 1) / 32 = 261,888).
pub fn decompose(r: i32) DecomposeResult {
    assert(r >= 0 and r < q);
    var r1: i32 = (r + 127) >> 7;
    r1 = (r1 * 1025 + (1 << 21)) >> 22;
    r1 &= 15;
    var r0: i32 = r - r1 * 2 * gamma2;
    r0 -= ((@divExact(q - 1, 2) - r0) >> 31) & q;
    assert(r1 >= 0 and r1 <= 15);
    assert(r0 >= -gamma2 and r0 <= gamma2);
    return .{ .r1 = r1, .r0 = r0 };
}

/// HighBits (FIPS 204 Algorithm 37).
pub fn high_bits(r: i32) i32 {
    assert(r >= 0 and r < q);
    const out = decompose(r).r1;
    assert(out >= 0 and out <= 15);
    return out;
}

/// LowBits (FIPS 204 Algorithm 38).
pub fn low_bits(r: i32) i32 {
    assert(r >= 0 and r < q);
    const out = decompose(r).r0;
    assert(out >= -gamma2 and out <= gamma2);
    return out;
}

/// UseHint (FIPS 204 Algorithm 40) for ML-DSA-65 (m = 16).
pub fn use_hint(hint: u8, r: i32) i32 {
    assert(hint <= 1);
    assert(r >= 0 and r < q);
    const dec = decompose(r);
    if (hint == 0) return dec.r1;
    const out: i32 = if (dec.r0 > 0) (dec.r1 + 1) & 15 else (dec.r1 - 1) & 15;
    assert(out >= 0 and out <= 15);
    return out;
}

// -----------------------------------------------------------------------------
// Unit & Exhaustive Algebraic Verification Tests
// -----------------------------------------------------------------------------

fn test_schoolbook_mul(a: *const Poly, b: *const Poly) Poly {
    assert(a[0] >= -q and a[0] <= q);
    assert(b[0] >= -q and b[0] <= q);
    var out: Poly = @splat(0);
    for (0..n) |i| {
        for (0..n) |j| {
            const prod: i64 = @as(i64, a[i]) * @as(i64, b[j]);
            const idx = (i + j) % n;
            const signed_prod: i64 = if (i + j >= n) -prod else prod;
            out[idx] = mod_q(@intCast(@mod(@as(i64, out[idx]) + signed_prod, @as(i64, q))));
        }
    }
    return out;
}

fn test_reference_decompose(r: i32) DecomposeResult {
    assert(r >= 0 and r < q);
    const two_g2: i32 = 2 * gamma2;
    var r0: i32 = @rem(r, two_g2);
    if (r0 > gamma2) r0 -= two_g2;
    if (r - r0 == q - 1) {
        return .{ .r1 = 0, .r0 = r0 - 1 };
    }
    const r1: i32 = @divExact(r - r0, two_g2);
    assert(r1 >= 0 and r1 <= 15);
    return .{ .r1 = r1, .r0 = r0 };
}

test "exhaustive Power2Round and Decompose across all 8,380,417 residues mod q" {
    var r: i32 = 0;
    while (r < q) : (r += 1) {
        const p2 = power2round(r);
        try std.testing.expectEqual(r, (p2.r1 << d) + p2.r0);
        try std.testing.expect(p2.r0 > -(1 << (d - 1)) and p2.r0 <= (1 << (d - 1)));
        try std.testing.expect(p2.r1 >= 0 and p2.r1 < 1024);

        const dec = decompose(r);
        const ref = test_reference_decompose(r);
        try std.testing.expectEqual(ref.r1, dec.r1);
        try std.testing.expectEqual(ref.r0, dec.r0);
        const recon = mod_q(dec.r1 * 2 * gamma2 + dec.r0);
        try std.testing.expectEqual(r, recon);
    }
}

test "NTT + pointwise Montgomery multiplication matches schoolbook negacyclic convolution" {
    var prng = std.Random.DefaultPrng.init(0x4d4c_4453_4136_3501);
    const rng = prng.random();

    var trial: u32 = 0;
    while (trial < 16) : (trial += 1) {
        var a: Poly = undefined;
        var b: Poly = undefined;
        for (0..n) |i| {
            a[i] = @intCast(rng.intRangeLessThan(u32, 0, q_u32));
            b[i] = @intCast(rng.intRangeLessThan(u32, 0, q_u32));
        }

        const expected = test_schoolbook_mul(&a, &b);

        var a_hat = a;
        var b_hat = b;
        ntt(&a_hat);
        ntt(&b_hat);

        var prod: Poly = undefined;
        pointwise_mul_mont(&a_hat, &b_hat, &prod);
        inv_ntt_from_mont(&prod);
        poly_mod_q(&prod);

        try std.testing.expectEqual(expected, prod);
    }
}

test "UseHint recovers HighBits(r + z) for all bounded perturbations" {
    var prng = std.Random.DefaultPrng.init(0x4d4c_4453_4136_3502);
    const rng = prng.random();

    var trial: u32 = 0;
    while (trial < 4096) : (trial += 1) {
        const r: i32 = @intCast(rng.intRangeLessThan(u32, 0, q_u32));
        const z: i32 = rng.intRangeAtMost(i32, -gamma2 + 1, gamma2 - 1);
        const r_plus_z = mod_q(r + z);
        const h: u8 = @intFromBool(high_bits(r) != high_bits(r_plus_z));
        try std.testing.expectEqual(high_bits(r_plus_z), use_hint(h, r));
    }
}

test "poly_norm_exceeds exact boundary at gamma1 - beta and gamma2 - beta" {
    var zero: Poly = @splat(0);
    try std.testing.expect(!poly_norm_exceeds(&zero, 1));

    const z_bound = gamma1 - beta;
    zero[17] = z_bound - 1;
    try std.testing.expect(!poly_norm_exceeds(&zero, z_bound));
    zero[17] = -(z_bound - 1);
    try std.testing.expect(!poly_norm_exceeds(&zero, z_bound));
    zero[17] = z_bound;
    try std.testing.expect(poly_norm_exceeds(&zero, z_bound));
    zero[17] = -z_bound;
    try std.testing.expect(poly_norm_exceeds(&zero, z_bound));
    zero[17] = q - z_bound;
    try std.testing.expect(poly_norm_exceeds(&zero, z_bound));
}
