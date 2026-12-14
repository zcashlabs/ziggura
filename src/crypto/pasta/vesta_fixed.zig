//! Fixed-base and batch-affine Vesta MSM accelerators for Halo 2 proof verification.
//!
//! Preserves exact Vesta group equations (`y^2 = x^3 + 5` over `Fq`, prime order `p = |Fp|`,
//! cofactor 1) with zero batching, zero challenge changes, and zero weakened validations.
//! Exploits the structure of Zcash Orchard/Ironwood Halo 2 proofs (`src/crypto/halo2/root.zig`):
//! - 2,048 SRS coefficient bases (`keys.coefficients`) shared across all 3 circuit versions.
//! - 10 SRS Lagrange instance bases (`keys.instances`) evaluated once per Action (`1..330`).
//! - Dynamic proof & VK commitments (`60..7,337` points) evaluated via hoisted-scalar
//!   signed-window Pippenger (fast Jacobian for small/medium counts, defer-queue batch-affine
//!   for large counts).
//!
//! Core algorithmic building blocks (all pure deterministic Zig, zero heap, zero I/O):
//! - Unrolled Pasta-specialized `Fq` Montgomery arithmetic exploiting `q_2 == 0` and
//!   `q_3 == 2^62` (8 reduction multiplies instead of 16, dedicated 10-mul squaring), strictly
//!   preserving `pallas.Fq`'s canonical Montgomery representation (`< q`).
//! - Complete 64-byte cache-line-aligned affine representation (`x == 0` encodes identity, since
//!   `5` is non-square in `Fq`) with Montgomery batch inversion (`6M` amortized per add).
//! - Exact branchless 255-bit signed `{-1, +1}` scalar recoding (`s == sum_{j=0}^{254} (2b_j-1)2^j
//!   mod p`) giving 2x smaller subset-sum tables with zero identity special cases.
//! - 4-way plane-parallel L2-cache-sequential horizontal `±1` Comb (`CombTable(g)`, 1,020
//!   denominators per inversion) for the 2,048 coefficient points.
//! - 2D vertical+horizontal `±1` Comb (`InstanceTable`, 256 KiB) for `keys.instances[0..10]`.
//!
//! Provenance & licenses:
//! - Vesta curve parameters and Pasta modulus structure (`q_2 = 0, q_3 = 2^62`): Zcash Protocol
//!   Specification §5.4.9.6 (Electric Coin Company, CC-BY-SA-4.0 / Zcash ZIPs MIT).
//! - Montgomery's trick batch inversion (P. L. Montgomery, 1987); CIOS Montgomery multiplication
//!   (Koç, Acar, Kaliski 1996); signed `±1` comb recoding (Hedabou, Pinel, Bénéteau 2004 /
//!   Lim-Lee 1994); Jacobian formulas (`dbl-2009-l`, `madd-2007-bl`, `add-2007-bl`) from EFD
//!   (Daniel J. Bernstein and Tanja Lange).
//! - Local field, curve, and Halo 2 SRS interfaces: `src/crypto/pasta/pallas.zig`,
//!   `src/crypto/pasta/vesta.zig`,
//!   `src/crypto/halo2/keys.zig`, and `src/crypto/halo2/root.zig` (zakura-zig).

const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("pallas.zig");
const vesta = @import("vesta.zig");
const halo_keys = @import("../halo2/keys.zig");

pub const Fp = pallas.Fp;
pub const Fq = pallas.Fq;
pub const Point = vesta.Point;
pub const Keys = halo_keys.Keys;
pub const Error = vesta.Error;

/// Number of Halo 2 SRS coefficient bases (`2^11`) and Lagrange instance bases.
pub const coeff_count: u32 = halo_keys.domain_size;
pub const instance_count: u32 = halo_keys.instance_count;
pub const scalar_bits: u32 = 255;

/// A 10-bit table costs 6.41 MiB and fits the bounded verification workspace.
pub const default_comb_bits: u32 = 10;

/// Exact compile-time constants for 255-bit signed `{-1, +1}` recoding mod `p`.
const mask_255: u256 = (@as(u256, 1) << scalar_bits) - 1;
const pm1_even_offset: u256 = (mask_255 - pallas.fp_modulus) >> 1;
const pm1_odd_offset: u256 = @as(u256, 1) << (scalar_bits - 1);

/// Pasta `Fq` modulus limbs and Montgomery inverse `-q^{-1} mod 2^64`.
const fq_m0: u64 = Fq.modulus_limbs[0];
const fq_m1: u64 = Fq.modulus_limbs[1];
const fq_m3: u64 = Fq.modulus_limbs[3];
const fq_mont_inv: u64 = blk: {
    var inv: u64 = 1;
    for (0..6) |_| inv *%= @as(u64, 2) -% (fq_m0 *% inv);
    assert(inv *% fq_m0 == 1);
    break :blk 0 -% inv;
};
const fq_minus_2: [4]u64 = .{
    fq_m0 - 2,
    fq_m1,
    0,
    fq_m3,
};

/// Pasta `Fp` modulus limbs and Montgomery inverse `-p^{-1} mod 2^64` for fast `fp_to_limbs`.
const fp_m0: u64 = Fp.modulus_limbs[0];
const fp_m1: u64 = Fp.modulus_limbs[1];
const fp_m3: u64 = Fp.modulus_limbs[3];
const fp_mont_inv: u64 = blk: {
    var inv: u64 = 1;
    for (0..6) |_| inv *%= @as(u64, 2) -% (fp_m0 *% inv);
    assert(inv *% fp_m0 == 1);
    break :blk 0 -% inv;
};

comptime {
    assert(coeff_count == 2048);
    assert(instance_count == 10);
    assert(scalar_bits == 255);
    assert((pallas.fp_modulus & 1) == 1);
    assert(pallas.fp_modulus < (@as(u256, 1) << scalar_bits));
    assert(((mask_255 - pallas.fp_modulus) & 1) == 0);
    assert(Fq.modulus_limbs[2] == 0);
    assert(fq_m3 == (@as(u64, 1) << 62));
    assert(Fp.modulus_limbs[2] == 0);
    assert(fp_m3 == (@as(u64, 1) << 62));
    assert(fq_m0 >= 2);
    assert(@sizeOf(Affine) == 64);
}

// ---------------------------------------------------------------------------
// Pasta-specialized exact canonical Fq/Fp Montgomery primitives
// ---------------------------------------------------------------------------

inline fn fq_is_zero(a: Fq) bool {
    return (a.limbs[0] | a.limbs[1] | a.limbs[2] | a.limbs[3]) == 0;
}

inline fn fq_eql(a: Fq, b: Fq) bool {
    return ((a.limbs[0] ^ b.limbs[0]) |
        (a.limbs[1] ^ b.limbs[1]) |
        (a.limbs[2] ^ b.limbs[2]) |
        (a.limbs[3] ^ b.limbs[3])) == 0;
}

inline fn fq_is_one(a: Fq) bool {
    return fq_eql(a, Fq.one);
}

/// Fast exact `Fp.to_limbs()` exploiting `p_2 == 0` and `p_3 == 2^62` (8 64x64 multiplies).
pub inline fn fp_to_limbs(s: Fp) [4]u64 {
    comptime {
        assert(Fp.modulus_limbs[2] == 0);
        assert(fp_m3 == (@as(u64, 1) << 62));
    }
    var t = s.limbs;
    inline for (0..4) |_| {
        const k: u64 = t[0] *% fp_mont_inv;
        const p0: u128 = @as(u128, t[0]) +% (@as(u128, k) *% @as(u128, fp_m0));
        const p1: u128 = @as(u128, t[1]) +% (@as(u128, k) *% @as(u128, fp_m1)) +% (p0 >> 64);
        const p2: u128 = @as(u128, t[2]) +% (p1 >> 64);
        const p3: u128 = @as(u128, t[3]) +% (@as(u128, k) << 62) +% (p2 >> 64);
        t = .{ @truncate(p1), @truncate(p2), @truncate(p3), @truncate(p3 >> 64) };
    }
    const lt_p = if (t[3] != fp_m3)
        t[3] < fp_m3
    else if (t[2] != 0)
        false
    else if (t[1] != fp_m1)
        t[1] < fp_m1
    else
        t[0] < fp_m0;
    if (lt_p) return t;
    const d0 = @subWithOverflow(t[0], fp_m0);
    const d1a = @subWithOverflow(t[1], fp_m1);
    const d1 = @subWithOverflow(d1a[0], d0[1]);
    const b1: u64 = @as(u64, d1a[1]) + @as(u64, d1[1]);
    const d2 = @subWithOverflow(t[2], b1);
    const d3 = t[3] -% fp_m3 -% d2[1];
    return .{ d0[0], d1[0], d2[0], d3 };
}

inline fn fq_lt_q(l: [4]u64) bool {
    comptime assert(Fq.modulus_limbs[2] == 0);
    if (l[3] != fq_m3) return l[3] < fq_m3;
    if (l[2] != 0) return false;
    if (l[1] != fq_m1) return l[1] < fq_m1;
    return l[0] < fq_m0;
}

inline fn fq_sub_q(l: [4]u64) [4]u64 {
    comptime assert(Fq.modulus_limbs[2] == 0);
    const d0 = @subWithOverflow(l[0], fq_m0);
    const d1a = @subWithOverflow(l[1], fq_m1);
    const d1 = @subWithOverflow(d1a[0], d0[1]);
    const b1: u64 = @as(u64, d1a[1]) + @as(u64, d1[1]);
    const d2 = @subWithOverflow(l[2], b1);
    const d3 = l[3] -% fq_m3 -% d2[1];
    return .{ d0[0], d1[0], d2[0], d3 };
}

inline fn fq_reduce_once(l: [4]u64) [4]u64 {
    comptime assert(fq_m3 == (@as(u64, 1) << 62));
    return if (fq_lt_q(l)) l else fq_sub_q(l);
}

pub inline fn fq_add(a: Fq, b: Fq) Fq {
    comptime assert(fq_m3 < (@as(u64, 1) << 63));
    const s0 = @addWithOverflow(a.limbs[0], b.limbs[0]);
    const s1a = @addWithOverflow(a.limbs[1], b.limbs[1]);
    const s1 = @addWithOverflow(s1a[0], s0[1]);
    const c1: u64 = @as(u64, s1a[1]) + @as(u64, s1[1]);
    const s2a = @addWithOverflow(a.limbs[2], b.limbs[2]);
    const s2 = @addWithOverflow(s2a[0], c1);
    const c2: u64 = @as(u64, s2a[1]) + @as(u64, s2[1]);
    const s3 = a.limbs[3] +% b.limbs[3] +% c2;
    return .{ .limbs = fq_reduce_once(.{ s0[0], s1[0], s2[0], s3 }) };
}

pub inline fn fq_double(a: Fq) Fq {
    comptime assert(fq_m3 < (@as(u64, 1) << 63));
    return fq_add(a, a);
}

pub inline fn fq_sub(a: Fq, b: Fq) Fq {
    comptime assert(Fq.modulus_limbs[2] == 0);
    const d0 = @subWithOverflow(a.limbs[0], b.limbs[0]);
    const d1a = @subWithOverflow(a.limbs[1], b.limbs[1]);
    const d1 = @subWithOverflow(d1a[0], d0[1]);
    const b1: u64 = @as(u64, d1a[1]) + @as(u64, d1[1]);
    const d2a = @subWithOverflow(a.limbs[2], b.limbs[2]);
    const d2 = @subWithOverflow(d2a[0], b1);
    const b2: u64 = @as(u64, d2a[1]) + @as(u64, d2[1]);
    const d3a = @subWithOverflow(a.limbs[3], b.limbs[3]);
    const d3 = @subWithOverflow(d3a[0], b2);
    const borrow = d3a[1] | d3[1];
    if (borrow == 0) return .{ .limbs = .{ d0[0], d1[0], d2[0], d3[0] } };
    const r0 = @addWithOverflow(d0[0], fq_m0);
    const r1a = @addWithOverflow(d1[0], fq_m1);
    const r1 = @addWithOverflow(r1a[0], r0[1]);
    const c1: u64 = @as(u64, r1a[1]) + @as(u64, r1[1]);
    const r2 = @addWithOverflow(d2[0], c1);
    const r3 = d3[0] +% fq_m3 +% r2[1];
    return .{ .limbs = .{ r0[0], r1[0], r2[0], r3 } };
}

pub inline fn fq_neg(a: Fq) Fq {
    comptime assert(Fq.modulus_limbs[2] == 0);
    if ((a.limbs[0] | a.limbs[1] | a.limbs[2] | a.limbs[3]) == 0) return Fq.zero;
    return fq_sub(.{ .limbs = Fq.modulus_limbs }, a);
}

inline fn fq_mont_reduce_step(t0: u64, t1: u64, t2: u64, t3: u64, t4: u64) [4]u64 {
    comptime {
        assert(Fq.modulus_limbs[2] == 0);
        assert(fq_m3 == (@as(u64, 1) << 62));
    }
    const k: u64 = t0 *% fq_mont_inv;
    const p0: u128 = @as(u128, t0) +% (@as(u128, k) *% @as(u128, fq_m0));
    const c0: u64 = @truncate(p0 >> 64);
    const p1: u128 = @as(u128, t1) +% (@as(u128, k) *% @as(u128, fq_m1)) +% c0;
    const o0: u64 = @truncate(p1);
    const c1: u64 = @truncate(p1 >> 64);
    // m[2] == 0: zero multiplication!
    const p2: u128 = @as(u128, t2) +% c1;
    const o1: u64 = @truncate(p2);
    const c2: u64 = @truncate(p2 >> 64);
    // m[3] == 2^62: shift instead of multiplication!
    const p3: u128 = @as(u128, t3) +% (@as(u128, k) << 62) +% c2;
    const o2: u64 = @truncate(p3);
    const c3: u64 = @truncate(p3 >> 64);
    return .{ o0, o1, o2, t4 +% c3 };
}

/// Unrolled Pasta CIOS Montgomery multiplication (`16 + 8 = 24` 64x64 multiplies).
pub fn fq_mul(a: Fq, b: Fq) Fq {
    comptime {
        assert(Fq.modulus_limbs[2] == 0);
        assert(fq_m3 == (@as(u64, 1) << 62));
    }
    const al = a.limbs;
    const bl = b.limbs;
    var t = [4]u64{ 0, 0, 0, 0 };
    inline for (0..4) |i| {
        const ai: u128 = al[i];
        const m0: u128 = @as(u128, t[0]) +% ai *% bl[0];
        const m1: u128 = @as(u128, t[1]) +% ai *% bl[1] +% (m0 >> 64);
        const m2: u128 = @as(u128, t[2]) +% ai *% bl[2] +% (m1 >> 64);
        const m3: u128 = @as(u128, t[3]) +% ai *% bl[3] +% (m2 >> 64);
        t = fq_mont_reduce_step(
            @truncate(m0),
            @truncate(m1),
            @truncate(m2),
            @truncate(m3),
            @truncate(m3 >> 64),
        );
    }
    return .{ .limbs = fq_reduce_once(t) };
}

/// Dedicated unrolled Pasta Montgomery squaring (`10 + 8 = 18` 64x64 multiplies).
pub fn fq_sq(a: Fq) Fq {
    comptime {
        assert(Fq.modulus_limbs[2] == 0);
        assert(fq_m3 == (@as(u64, 1) << 62));
    }
    const l = a.limbs;
    // Off-diagonal products grouped by exact limb position i + j in {1, 2, 3, 4, 5, 6}.
    const p01: u128 = @as(u128, l[0]) *% l[1];
    const r1: u64 = @truncate(p01);
    const p02: u128 = @as(u128, l[0]) *% l[2] +% (p01 >> 64);
    const r2: u64 = @truncate(p02);
    const p03: u128 = @as(u128, l[0]) *% l[3] +% (p02 >> 64);
    const p12: u128 = @as(u128, @as(u64, @truncate(p03))) +% @as(u128, l[1]) *% l[2];
    const r3: u64 = @truncate(p12);
    const p13: u128 = (p03 >> 64) +% @as(u128, l[1]) *% l[3] +% (p12 >> 64);
    const r4: u64 = @truncate(p13);
    const p23: u128 = @as(u128, l[2]) *% l[3] +% (p13 >> 64);
    const r5: u64 = @truncate(p23);
    const r6: u64 = @truncate(p23 >> 64);

    // Double off-diagonals and fold diagonal squares d0..d3 into 8 limbs s0..s7.
    const d0: u128 = @as(u128, l[0]) *% l[0];
    const d1: u128 = @as(u128, l[1]) *% l[1];
    const d2: u128 = @as(u128, l[2]) *% l[2];
    const d3: u128 = @as(u128, l[3]) *% l[3];

    const s0: u64 = @truncate(d0);
    const e1: u128 = (d0 >> 64) +% (@as(u128, r1) << 1);
    const e2: u128 = (e1 >> 64) +% @as(u128, @as(u64, @truncate(d1))) +% (@as(u128, r2) << 1);
    const e3: u128 = (e2 >> 64) +% (d1 >> 64) +% (@as(u128, r3) << 1);
    const e4: u128 = (e3 >> 64) +% @as(u128, @as(u64, @truncate(d2))) +% (@as(u128, r4) << 1);
    const e5: u128 = (e4 >> 64) +% (d2 >> 64) +% (@as(u128, r5) << 1);
    const e6: u128 = (e5 >> 64) +% @as(u128, @as(u64, @truncate(d3))) +% (@as(u128, r6) << 1);
    const s7: u64 = @truncate((e6 >> 64) +% (d3 >> 64));

    return fq_reduce_8limbs(.{
        s0,
        @truncate(e1),
        @truncate(e2),
        @truncate(e3),
        @truncate(e4),
        @truncate(e5),
        @truncate(e6),
        s7,
    });
}

inline fn fq_reduce_8limbs(s: [8]u64) Fq {
    comptime {
        assert(Fq.modulus_limbs[2] == 0);
        assert(fq_m3 == (@as(u64, 1) << 62));
    }
    var t = s;
    var carry_top: u64 = 0;
    inline for (0..4) |i| {
        const k: u64 = t[i] *% fq_mont_inv;
        const p0: u128 = @as(u128, t[i]) +% @as(u128, k) *% fq_m0;
        const p1: u128 = @as(u128, t[i + 1]) +% @as(u128, k) *% fq_m1 +% (p0 >> 64);
        t[i + 1] = @truncate(p1);
        const p2: u128 = @as(u128, t[i + 2]) +% (p1 >> 64);
        t[i + 2] = @truncate(p2);
        const p3: u128 = @as(u128, t[i + 3]) +% (@as(u128, k) << 62) +% (p2 >> 64);
        t[i + 3] = @truncate(p3);
        const c3: u64 = @truncate(p3 >> 64);
        if (i + 4 < 8) {
            const p4: u128 = @as(u128, t[i + 4]) +% c3 +% carry_top;
            t[i + 4] = @truncate(p4);
            carry_top = @truncate(p4 >> 64);
        }
    }
    return .{ .limbs = fq_reduce_once(.{ t[4], t[5], t[6], t[7] }) };
}

/// Fast windowed Fermat inversion `a^(q - 2)` using 4-bit windows + dedicated `fq_sq`.
pub fn fq_invert(a: Fq) ?Fq {
    assert(fq_lt_q(a.limbs));
    if ((a.limbs[0] | a.limbs[1] | a.limbs[2] | a.limbs[3]) == 0) return null;

    // 4-bit fixed window table: tbl[k] = a^k for k in 0..15 (~255 sq + 64 mul vs 380 mul!).
    var tbl: [16]Fq = undefined;
    tbl[0] = Fq.one;
    tbl[1] = a;
    for (2..16) |k| tbl[k] = fq_mul(tbl[k - 1], a);

    var acc = Fq.one;
    var started = false;
    var limb_rev: usize = 4;
    while (limb_rev > 0) {
        limb_rev -= 1;
        const word = fq_minus_2[limb_rev];
        var nib_rev: u6 = 16;
        while (nib_rev > 0) {
            nib_rev -= 1;
            const nib: usize = @intCast((word >> (nib_rev * 4)) & 0xf);
            if (started) {
                acc = fq_sq(fq_sq(fq_sq(fq_sq(acc))));
                if (nib != 0) acc = fq_mul(acc, tbl[nib]);
            } else if (nib != 0) {
                acc = tbl[nib];
                started = true;
            }
        }
    }
    assert(fq_lt_q(acc.limbs));
    return acc;
}

// ---------------------------------------------------------------------------
// Fast Jacobian point ops using exact Pasta Fq primitives
// ---------------------------------------------------------------------------

fn jac_double(p: Point) Point {
    comptime assert(vesta.curve_b.eql(Fq.from_u64(5)));
    if (fq_is_zero(p.z) or fq_is_zero(p.y)) return Point.identity;
    const a = fq_sq(p.x);
    const b = fq_sq(p.y);
    const c = fq_sq(b);
    const x_plus_b_sq = fq_sq(fq_add(p.x, b));
    const d = fq_double(fq_sub(fq_sub(x_plus_b_sq, a), c));
    const e = fq_add(fq_double(a), a);
    const f = fq_sq(e);
    const x3 = fq_sub(f, fq_double(d));
    const eight_c = fq_double(fq_double(fq_double(c)));
    const y3 = fq_sub(fq_mul(e, fq_sub(d, x3)), eight_c);
    const z3 = fq_double(fq_mul(p.y, p.z));
    return .{ .x = x3, .y = y3, .z = z3 };
}

fn jac_madd(p: Point, q: Affine) Point {
    comptime assert(@sizeOf(Affine) == 64);
    if (q.is_identity()) return p;
    if (fq_is_zero(p.z)) return .{ .x = q.x, .y = q.y, .z = Fq.one };
    const z1z1 = fq_sq(p.z);
    const x2_s = fq_mul(q.x, z1z1);
    const y2_s = fq_mul(fq_mul(q.y, p.z), z1z1);
    if (fq_eql(p.x, x2_s)) {
        if (fq_eql(p.y, y2_s)) return jac_double(p);
        return Point.identity;
    }
    const h = fq_sub(x2_s, p.x);
    const hh = fq_sq(h);
    const ii = fq_double(fq_double(hh));
    const j = fq_mul(h, ii);
    const r = fq_double(fq_sub(y2_s, p.y));
    const v = fq_mul(p.x, ii);
    const x3 = fq_sub(fq_sub(fq_sq(r), j), fq_double(v));
    const y3 = fq_sub(fq_mul(r, fq_sub(v, x3)), fq_double(fq_mul(p.y, j)));
    const z3 = fq_sub(fq_sub(fq_sq(fq_add(p.z, h)), z1z1), hh);
    return .{ .x = x3, .y = y3, .z = z3 };
}

fn jac_add(p: Point, q: Point) Point {
    comptime assert(vesta.curve_b.eql(Fq.from_u64(5)));
    if (fq_is_zero(p.z)) return q;
    if (fq_is_zero(q.z)) return p;
    if (fq_is_one(q.z)) return jac_madd(p, .{ .x = q.x, .y = q.y });
    if (fq_is_one(p.z)) return jac_madd(q, .{ .x = p.x, .y = p.y });
    const z1z1 = fq_sq(p.z);
    const z2z2 = fq_sq(q.z);
    const x1_s = fq_mul(p.x, z2z2);
    const x2_s = fq_mul(q.x, z1z1);
    const y1_s = fq_mul(fq_mul(p.y, q.z), z2z2);
    const y2_s = fq_mul(fq_mul(q.y, p.z), z1z1);
    if (fq_eql(x1_s, x2_s)) {
        if (fq_eql(y1_s, y2_s)) return jac_double(p);
        return Point.identity;
    }
    const h = fq_sub(x2_s, x1_s);
    const ii = fq_sq(fq_double(h));
    const j = fq_mul(h, ii);
    const r = fq_double(fq_sub(y2_s, y1_s));
    const v = fq_mul(x1_s, ii);
    const x3 = fq_sub(fq_sub(fq_sq(r), j), fq_double(v));
    const y3 = fq_sub(fq_mul(r, fq_sub(v, x3)), fq_double(fq_mul(y1_s, j)));
    const z3 = fq_mul(fq_sub(fq_sub(fq_sq(fq_add(p.z, q.z)), z1z1), z2z2), h);
    return .{ .x = x3, .y = y3, .z = z3 };
}

// ---------------------------------------------------------------------------
// 64-byte affine representation & Montgomery batch operations
// ---------------------------------------------------------------------------

/// 64-byte cache-line-aligned Vesta affine point; `x.is_zero()` canonically represents identity.
pub const Affine = struct {
    x: Fq,
    y: Fq,

    pub const identity: Affine = .{ .x = Fq.zero, .y = Fq.zero };

    pub inline fn is_identity(self: Affine) bool {
        return (self.x.limbs[0] | self.x.limbs[1] | self.x.limbs[2] | self.x.limbs[3]) == 0;
    }

    pub inline fn neg(self: Affine) Affine {
        if (self.is_identity()) return identity;
        return .{ .x = self.x, .y = fq_neg(self.y) };
    }

    pub fn from_point(p: Point) Affine {
        const coords = p.coordinates() orelse return identity;
        assert(!coords[0].is_zero());
        assert(fq_lt_q(coords[1].limbs));
        return .{ .x = coords[0], .y = coords[1] };
    }

    pub fn to_point(self: Affine) Point {
        if (self.is_identity()) return Point.identity;
        assert(!fq_is_zero(self.x));
        assert(fq_lt_q(self.y.limbs));
        return .{ .x = self.x, .y = self.y, .z = Fq.one };
    }

    pub fn is_valid(self: Affine) bool {
        comptime assert(vesta.curve_b.eql(Fq.from_u64(5)));
        if (self.is_identity()) return self.y.is_zero();
        assert(fq_lt_q(self.x.limbs));
        const lhs = fq_sq(self.y);
        const rhs = fq_add(fq_mul(fq_sq(self.x), self.x), vesta.curve_b);
        return lhs.eql(rhs);
    }
};

/// Recodes any canonical scalar `s in Fp` into 255 bits `k` such that
/// `sum_{j=0}^{254} (2 * bit(k, j) - 1) * 2^j == s (mod p)`.
pub fn recode_pm1(s: Fp) [4]u64 {
    const limbs = fp_to_limbs(s);
    const u: u256 = (@as(u256, limbs[0])) |
        (@as(u256, limbs[1]) << 64) |
        (@as(u256, limbs[2]) << 128) |
        (@as(u256, limbs[3]) << 192);
    assert(u < pallas.fp_modulus);
    const k: u256 = (u >> 1) + if ((u & 1) == 1) pm1_odd_offset else pm1_even_offset;
    assert(k <= mask_255);
    return .{
        @truncate(k),
        @truncate(k >> 64),
        @truncate(k >> 128),
        @truncate(k >> 192),
    };
}

const BatchAddAction = enum(u8) { copy_rhs, keep_acc, set_identity, add, double };

inline fn affine_apply_chord(p: Affine, q_x: Fq, numer: Fq, inv_d: Fq) Affine {
    const lam = fq_mul(numer, inv_d);
    const x3 = fq_sub(fq_sub(fq_sq(lam), p.x), q_x);
    const y3 = fq_sub(fq_mul(lam, fq_sub(p.x, x3)), p.y);
    return .{ .x = x3, .y = y3 };
}

/// Complete batch-affine addition: sets `acc[i] = acc[i] + rhs[i]` for `i in 0..acc.len`
/// using one Montgomery batch inversion (`<= batch_max`). Handles identity, doubling, and inverse.
pub fn batch_add_affine(
    comptime batch_max: usize,
    acc: []Affine,
    rhs: []const Affine,
) void {
    const n = acc.len;
    assert(n == rhs.len and n <= batch_max);
    if (n == 0) return;

    var actions: [batch_max]BatchAddAction = undefined;
    var prods: [batch_max]Fq = undefined;
    var cur_prod = Fq.one;
    var has_chord = false;

    for (0..n) |i| {
        const p = acc[i];
        const q = rhs[i];
        if (p.is_identity()) {
            actions[i] = .copy_rhs;
        } else if (q.is_identity()) {
            actions[i] = .keep_acc;
        } else if (fq_eql(p.x, q.x)) {
            if (fq_eql(p.y, q.y) and !fq_is_zero(p.y)) {
                actions[i] = .double;
                cur_prod = fq_mul(cur_prod, fq_double(p.y));
                has_chord = true;
            } else {
                actions[i] = .set_identity;
            }
        } else {
            actions[i] = .add;
            cur_prod = fq_mul(cur_prod, fq_sub(q.x, p.x));
            has_chord = true;
        }
        prods[i] = cur_prod;
    }

    var inv_prod = if (has_chord) fq_invert(cur_prod).? else Fq.one;
    var rev: usize = n;
    while (rev > 0) {
        rev -= 1;
        switch (actions[rev]) {
            .copy_rhs => acc[rev] = rhs[rev],
            .keep_acc => {},
            .set_identity => acc[rev] = Affine.identity,
            .add => {
                const p = acc[rev];
                const q = rhs[rev];
                const prev = if (rev == 0) Fq.one else prods[rev - 1];
                const inv_d = fq_mul(inv_prod, prev);
                inv_prod = fq_mul(inv_prod, fq_sub(q.x, p.x));
                acc[rev] = affine_apply_chord(p, q.x, fq_sub(q.y, p.y), inv_d);
            },
            .double => {
                const p = acc[rev];
                const prev = if (rev == 0) Fq.one else prods[rev - 1];
                const inv_d = fq_mul(inv_prod, prev);
                inv_prod = fq_mul(inv_prod, fq_double(p.y));
                const x2 = fq_sq(p.x);
                acc[rev] = affine_apply_chord(p, p.x, fq_add(fq_double(x2), x2), inv_d);
            },
        }
    }
    assert(!cur_prod.is_zero());
}

/// Complete batch-affine doubling: sets `pts[i] = 2 * pts[i]` using one Montgomery batch inversion.
pub fn batch_double_affine(comptime batch_max: usize, pts: []Affine) void {
    const n = pts.len;
    assert(n <= batch_max);
    if (n == 0) return;

    var prods: [batch_max]Fq = undefined;
    var cur_prod = Fq.one;
    var has_active = false;
    for (0..n) |i| {
        const p = pts[i];
        if (!p.is_identity() and !fq_is_zero(p.y)) {
            cur_prod = fq_mul(cur_prod, fq_double(p.y));
            has_active = true;
        }
        prods[i] = cur_prod;
    }

    var inv_prod = if (has_active) fq_invert(cur_prod).? else Fq.one;
    var rev: usize = n;
    while (rev > 0) {
        rev -= 1;
        const p = pts[rev];
        if (p.is_identity() or fq_is_zero(p.y)) {
            pts[rev] = Affine.identity;
        } else {
            const prev = if (rev == 0) Fq.one else prods[rev - 1];
            const inv_d = fq_mul(inv_prod, prev);
            inv_prod = fq_mul(inv_prod, fq_double(p.y));
            const x2 = fq_sq(p.x);
            pts[rev] = affine_apply_chord(p, p.x, fq_add(fq_double(x2), x2), inv_d);
        }
    }
    assert(!cur_prod.is_zero());
}

/// Converts a slice of Jacobian points to affine coordinates in one Montgomery batch inversion.
fn batch_to_affine(comptime batch_max: usize, src: []const Point, dst: []Affine) void {
    const n = src.len;
    assert(n == dst.len and n <= batch_max);
    if (n == 0) return;

    var need_inv = false;
    for (0..n) |i| {
        const p = src[i];
        if (fq_is_zero(p.z)) {
            dst[i] = Affine.identity;
        } else if (fq_is_one(p.z)) {
            dst[i] = .{ .x = p.x, .y = p.y };
        } else {
            need_inv = true;
        }
    }
    if (!need_inv) return;

    var prods: [batch_max]Fq = undefined;
    var cur = Fq.one;
    for (0..n) |i| {
        const p = src[i];
        if (!fq_is_zero(p.z) and !fq_is_one(p.z)) cur = fq_mul(cur, p.z);
        prods[i] = cur;
    }
    var inv_prod = fq_invert(cur).?;
    var rev: usize = n;
    while (rev > 0) {
        rev -= 1;
        const p = src[rev];
        if (!fq_is_zero(p.z) and !fq_is_one(p.z)) {
            const prev = if (rev == 0) Fq.one else prods[rev - 1];
            const z_inv = fq_mul(inv_prod, prev);
            inv_prod = fq_mul(inv_prod, p.z);
            const z2 = fq_sq(z_inv);
            dst[rev] = .{ .x = fq_mul(p.x, z2), .y = fq_mul(p.y, fq_mul(z2, z_inv)) };
        }
    }
    assert(!cur.is_zero());
}

/// Folds `planes[0..count]` via Horner `sum_{j=0}^{count-1} 2^j * planes[j]` in Jacobian form.
fn horner_fold_planes(planes: []const Affine) Point {
    assert(planes.len >= 1 and planes.len <= scalar_bits);
    var acc = Point.identity;
    var j: usize = planes.len;
    while (j > 0) {
        j -= 1;
        if (!acc.z.is_zero()) acc = jac_double(acc);
        if (!planes[j].is_identity()) acc = jac_madd(acc, planes[j]);
    }
    assert(acc.z.is_zero() or !acc.x.is_zero());
    return acc;
}

/// Builds one signed `±1` subset-sum table of size `2^(g-1)` for `g` affine bases in place.
fn build_pm1_group_table(
    comptime g: u32,
    bases: *const [g]Affine,
    table: *[@as(usize, 1) << @intCast(g - 1)]Affine,
) void {
    comptime assert(g >= 2 and g <= 14);
    const half_size: usize = @as(usize, 1) << @intCast(g - 1);

    var doubled: [g - 1]Affine = bases[0 .. g - 1].*;
    batch_double_affine(g - 1, &doubled);

    var base0 = bases[g - 1].to_point();
    for (0..g - 1) |r| {
        if (!bases[r].is_identity()) base0 = jac_madd(base0, bases[r].neg());
    }
    table[0] = Affine.from_point(base0);

    var rhs_batch: [256]Affine = undefined;
    for (0..g - 1) |r| {
        const step: usize = @as(usize, 1) << @intCast(r);
        const addend = doubled[r];
        var off: usize = 0;
        while (off < step) {
            const chunk = @min(step - off, rhs_batch.len);
            @memcpy(table[step + off ..][0..chunk], table[off..][0..chunk]);
            @memset(rhs_batch[0..chunk], addend);
            batch_add_affine(256, table[step + off ..][0..chunk], rhs_batch[0..chunk]);
            off += chunk;
        }
    }
    assert(table[0].is_valid());
    assert(table[half_size - 1].is_valid());
}

// ---------------------------------------------------------------------------
// Fixed-base CombTable(g) (4-way plane-parallel batch affine, 1020 adds/invert)
// ---------------------------------------------------------------------------

/// 4-way plane-parallel horizontal `±1` Comb table over `2,048` fixed Vesta bases.
pub fn CombTable(comptime group_bits: u32) type {
    comptime {
        assert(group_bits >= 8 and group_bits <= 13);
    }
    const lanes: usize = 4;
    const groups: u32 = (coeff_count + group_bits - 1) / group_bits;
    const entries_per_group: usize = @as(usize, 1) << @intCast(group_bits - 1);
    const index_mask: u32 = @intCast(entries_per_group - 1);
    const sign_bit: u32 = @intCast(entries_per_group);
    const wide_batch: usize = lanes * scalar_bits;

    return struct {
        const Self = @This();
        pub const group_width: u32 = group_bits;
        pub const group_count: u32 = groups;
        pub const table_entries: usize = entries_per_group;
        pub const table_bytes: usize = @sizeOf([groups][entries_per_group]Affine);

        comptime {
            assert(table_bytes <= 64 * 1024 * 1024);
            assert(wide_batch == 1020);
        }

        tables: [groups][entries_per_group]Affine,
        initialized: bool,

        /// Precomputes all `group_count` affine `±1` subset-sum tables in place from `bases`.
        pub fn init_from_points(self: *Self, bases: *const [coeff_count]Point) void {
            var affine_bases: [coeff_count]Affine = undefined;
            var off: usize = 0;
            while (off < coeff_count) {
                const chunk = @min(coeff_count - off, 256);
                batch_to_affine(256, bases[off..][0..chunk], affine_bases[off..][0..chunk]);
                off += chunk;
            }
            for (0..groups) |grp| {
                var grp_bases: [group_bits]Affine = @splat(Affine.identity);
                const start = grp * group_bits;
                const avail = @min(@as(usize, group_bits), coeff_count - start);
                @memcpy(grp_bases[0..avail], affine_bases[start..][0..avail]);
                build_pm1_group_table(group_bits, &grp_bases, &self.tables[grp]);
            }
            self.initialized = true;
            assert(self.tables[0][0].is_valid());
            assert(self.tables[groups - 1][entries_per_group - 1].is_valid());
        }

        fn fill_lane(
            self: *const Self,
            scalars: *const [coeff_count]Fp,
            g_idx: usize,
            dst: *[scalar_bits]Affine,
        ) void {
            assert(g_idx < groups);
            var codewords: [group_bits][4]u64 = undefined;
            var masks: [scalar_bits]u16 = undefined;
            const start = g_idx * group_bits;
            const avail = @min(@as(usize, group_bits), coeff_count - start);
            for (0..avail) |r| codewords[r] = recode_pm1(scalars[start + r]);
            for (avail..group_bits) |r| codewords[r] = .{ 0, 0, 0, 0 };
            extract_group_masks(group_bits, &codewords, &masks);
            const tbl = &self.tables[g_idx];
            for (0..scalar_bits) |j| {
                const m: u32 = masks[j];
                dst[j] = if ((m & sign_bit) != 0)
                    tbl[m & index_mask]
                else
                    tbl[(~m) & index_mask].neg();
            }
            assert(avail >= 1);
        }

        /// Evaluates `sum_{i=0}^{2047} scalars[i] * bases[i]` via 4-way batched affine planes.
        pub fn msm(self: *const Self, scalars: *const [coeff_count]Fp) Point {
            assert(self.initialized);
            var planes: [wide_batch]Affine = undefined;
            var rhs: [wide_batch]Affine = undefined;

            const init_lanes = @min(lanes, groups);
            for (0..init_lanes) |lane| {
                self.fill_lane(scalars, lane, planes[lane * scalar_bits ..][0..scalar_bits]);
            }
            if (init_lanes < lanes) {
                @memset(planes[init_lanes * scalar_bits ..], Affine.identity);
            }

            var grp: usize = init_lanes;
            while (grp < groups) {
                const active = @min(lanes, groups - grp);
                for (0..active) |lane| {
                    self.fill_lane(scalars, grp + lane, rhs[lane * scalar_bits ..][0..scalar_bits]);
                }
                const total_ops = active * scalar_bits;
                batch_add_affine(wide_batch, planes[0..total_ops], rhs[0..total_ops]);
                grp += active;
            }
            batch_add_affine(
                2 * scalar_bits,
                planes[0 .. 2 * scalar_bits],
                planes[2 * scalar_bits .. 4 * scalar_bits],
            );
            batch_add_affine(
                scalar_bits,
                planes[0..scalar_bits],
                planes[scalar_bits .. 2 * scalar_bits],
            );
            const res = horner_fold_planes(planes[0..scalar_bits]);
            assert(self.initialized);
            return res;
        }
    };
}

fn extract_group_masks(
    comptime g: u32,
    codewords: *const [g][4]u64,
    out: *[scalar_bits]u16,
) void {
    comptime assert(g >= 2 and g <= 14);
    @memset(out, 0);
    inline for (0..g) |r| {
        const bit_val: u16 = @as(u16, 1) << @intCast(r);
        for (0..3) |limb_idx| {
            var word = codewords[r][limb_idx];
            const base = limb_idx * 64;
            while (word != 0) {
                const tz: usize = @ctz(word);
                out[base + tz] |= bit_val;
                word &= word - 1;
            }
        }
        var top_word = codewords[r][3] & ((@as(u64, 1) << 63) - 1);
        while (top_word != 0) {
            const tz: usize = @ctz(top_word);
            out[192 + tz] |= bit_val;
            top_word &= top_word - 1;
        }
    }
    assert(out[0] < (@as(u16, 1) << @intCast(g)));
    assert(out[scalar_bits - 1] < (@as(u16, 1) << @intCast(g)));
}

// ---------------------------------------------------------------------------
// Defer-queue batch-affine bucket accumulator (eliminates birthday micro-flushes)
// ---------------------------------------------------------------------------

fn BucketAccumulator(comptime bucket_count: usize) type {
    const used_words: usize = (bucket_count + 63) / 64;
    const batch_cap: usize = @min(bucket_count, 256);
    const defer_cap: usize = @min(bucket_count * 2, 512);

    return struct {
        const Self = @This();

        buckets: [bucket_count]Affine,
        acc_batch: [batch_cap]Affine,
        rhs_batch: [batch_cap]Affine,
        slot_batch: [batch_cap]u16,
        defer_pt: [defer_cap]Affine,
        defer_slot: [defer_cap]u16,
        used: [used_words]u64,
        batch_len: usize,
        defer_len: usize,

        fn reset(self: *Self) void {
            @memset(&self.buckets, Affine.identity);
            @memset(&self.used, 0);
            self.batch_len = 0;
            self.defer_len = 0;
            assert(self.batch_len == 0 and self.defer_len == 0);
        }

        fn stage_into_batch(self: *Self, slot: u16, pt: Affine) void {
            assert(slot < bucket_count and self.batch_len < batch_cap);
            const idx = self.batch_len;
            const buckets = &self.buckets;
            const acc_batch = &self.acc_batch;
            const rhs_batch = &self.rhs_batch;
            self.used[slot >> 6] |= @as(u64, 1) << @intCast(slot & 63);
            self.slot_batch[idx] = slot;
            acc_batch[idx] = buckets[slot];
            rhs_batch[idx] = pt;
            self.batch_len = idx + 1;
            assert(self.batch_len <= batch_cap);
        }

        fn push(self: *Self, slot: u16, pt: Affine) void {
            assert(slot < bucket_count);
            if (pt.is_identity()) return;
            const w_idx = slot >> 6;
            const bit: u64 = @as(u64, 1) << @intCast(slot & 63);
            if ((self.used[w_idx] & bit) == 0) {
                if (self.buckets[slot].is_identity()) {
                    self.buckets[slot] = pt;
                    return;
                }
                if (self.batch_len < batch_cap) {
                    self.stage_into_batch(slot, pt);
                    if (self.batch_len == batch_cap) self.flush_and_refill();
                    return;
                }
            }
            if (self.defer_len == defer_cap) self.flush_and_refill();
            if ((self.used[w_idx] & bit) == 0) {
                if (self.buckets[slot].is_identity()) {
                    self.buckets[slot] = pt;
                    return;
                }
                if (self.batch_len < batch_cap) {
                    self.stage_into_batch(slot, pt);
                    return;
                }
            }
            assert(self.defer_len < defer_cap);
            self.defer_slot[self.defer_len] = slot;
            self.defer_pt[self.defer_len] = pt;
            self.defer_len += 1;
        }

        fn flush_and_refill(self: *Self) void {
            const n = self.batch_len;
            assert(n > 0 and n <= batch_cap);
            batch_add_affine(batch_cap, self.acc_batch[0..n], self.rhs_batch[0..n]);
            for (0..n) |k| {
                const slot = self.slot_batch[k];
                self.buckets[slot] = self.acc_batch[k];
                self.used[slot >> 6] = 0;
            }
            self.batch_len = 0;

            var write_idx: usize = 0;
            for (0..self.defer_len) |i| {
                const slot = self.defer_slot[i];
                const pt = self.defer_pt[i];
                const w_idx = slot >> 6;
                const bit: u64 = @as(u64, 1) << @intCast(slot & 63);
                if ((self.used[w_idx] & bit) == 0 and self.buckets[slot].is_identity()) {
                    self.buckets[slot] = pt;
                } else if ((self.used[w_idx] & bit) == 0 and self.batch_len < batch_cap) {
                    self.stage_into_batch(slot, pt);
                } else {
                    self.defer_slot[write_idx] = slot;
                    self.defer_pt[write_idx] = pt;
                    write_idx += 1;
                }
            }
            self.defer_len = write_idx;
            assert(self.batch_len <= batch_cap);
        }

        fn finish(self: *Self) Point {
            var guard: usize = 0;
            while (self.batch_len > 0 or self.defer_len > 0) : (guard += 1) {
                assert(guard <= defer_cap + 2);
                self.flush_and_refill();
            }
            assert(self.batch_len == 0 and self.defer_len == 0);
            return reduce_affine_buckets_fast(bucket_count, &self.buckets);
        }
    };
}

/// Fast Jacobian reduction over affine buckets (`11M` mixed-add + `16M` running sum -> ZERO
/// `Fq.invert()` calls!). Faster than small-batch affine reduction for `B <= 4096`.
fn reduce_affine_buckets_fast(
    comptime bucket_count: usize,
    buckets: *const [bucket_count]Affine,
) Point {
    comptime assert(bucket_count >= 1);
    var running = Point.identity;
    var total = Point.identity;
    var idx: usize = bucket_count;
    while (idx > 0) {
        idx -= 1;
        if (!buckets[idx].is_identity()) running = jac_madd(running, buckets[idx]);
        if (!running.z.is_zero()) total = jac_add(total, running);
    }
    assert(running.z.is_zero() or !running.x.is_zero());
    assert(total.z.is_zero() or !total.x.is_zero());
    return total;
}

// ---------------------------------------------------------------------------
// InstanceTable: 2D vertical+horizontal ±1 Comb (256 KiB) for keys.instances[0..10]
// ---------------------------------------------------------------------------

/// 2D vertical+horizontal `±1` Comb (8 x 512 affine points = 256 KiB) for `keys.instances[0..10]`.
pub const InstanceTable = struct {
    pub const stride_bits: u32 = 32;
    pub const stride_count: u32 = 8;
    pub const entries_per_stride: usize = @as(usize, 1) << (instance_count - 1);
    pub const table_bytes: usize = @sizeOf([stride_count][entries_per_stride]Affine);

    const index_mask: u32 = @intCast(entries_per_stride - 1);
    const sign_bit: u32 = @intCast(entries_per_stride);
    const half_lanes: usize = 4;
    const batch_len: usize = half_lanes * stride_bits;

    comptime {
        assert(entries_per_stride == 512);
        assert(stride_count * stride_bits == 256);
        assert(table_bytes == 256 * 1024);
        assert(batch_len == 128);
    }

    tables: [stride_count][entries_per_stride]Affine,
    initialized: bool,

    pub fn init_from_points(self: *InstanceTable, instances: *const [instance_count]Point) void {
        var cur: [instance_count]Affine = undefined;
        batch_to_affine(instance_count, instances, &cur);
        for (0..stride_count) |s| {
            build_pm1_group_table(instance_count, &cur, &self.tables[s]);
            if (s + 1 < stride_count) {
                for (0..stride_bits) |_| batch_double_affine(instance_count, &cur);
            }
        }
        self.initialized = true;
        assert(self.tables[0][0].is_valid());
        assert(self.tables[stride_count - 1][entries_per_stride - 1].is_valid());
    }

    fn fill_stride(
        self: *const InstanceTable,
        masks: *const [scalar_bits]u16,
        stride: usize,
        dst: *[stride_bits]Affine,
    ) void {
        assert(stride < stride_count);
        const tbl = &self.tables[stride];
        const base = stride * stride_bits;
        const len: usize = @min(@as(usize, stride_bits), scalar_bits - base);
        for (0..len) |j| {
            const m: u32 = masks[base + j];
            dst[j] = if ((m & sign_bit) != 0)
                tbl[m & index_mask]
            else
                tbl[(~m) & index_mask].neg();
        }
        if (len < stride_bits) dst[len] = Affine.identity;
        assert(len >= 31);
    }

    pub fn msm(self: *const InstanceTable, scalars: []const Fp) Error!Point {
        assert(self.initialized);
        if (scalars.len > instance_count) return error.TooManyTerms;
        if (scalars.len == 0) return Point.identity;

        var codewords: [instance_count][4]u64 = undefined;
        for (0..scalars.len) |j| codewords[j] = recode_pm1(scalars[j]);
        for (scalars.len..instance_count) |j| codewords[j] = recode_pm1(Fp.zero);

        var masks: [scalar_bits]u16 = undefined;
        extract_group_masks(instance_count, &codewords, &masks);

        // Fold 8 strides of 32 bits via 4 parallel lanes (3 batch inversions + 32 Horner steps).
        var planes: [batch_len]Affine = undefined;
        var rhs: [batch_len]Affine = undefined;
        for (0..half_lanes) |lane| {
            self.fill_stride(&masks, lane, planes[lane * stride_bits ..][0..stride_bits]);
            self.fill_stride(
                &masks,
                half_lanes + lane,
                rhs[lane * stride_bits ..][0..stride_bits],
            );
        }
        batch_add_affine(batch_len, &planes, &rhs);
        batch_add_affine(
            2 * stride_bits,
            planes[0 .. 2 * stride_bits],
            planes[2 * stride_bits .. batch_len],
        );
        batch_add_affine(
            stride_bits,
            planes[0..stride_bits],
            planes[stride_bits .. 2 * stride_bits],
        );
        const res = horner_fold_planes(planes[0..stride_bits]);
        assert(self.initialized);
        return res;
    }
};

// ---------------------------------------------------------------------------
// Fast dynamic MSM: hoisted-scalar Jacobian (<= 512) + defer-queue batch-affine (> 512)
// ---------------------------------------------------------------------------

/// Fast deterministic Vesta MSM for arbitrary dynamic points (0..=65536 terms, zero heap).
pub fn msm_dynamic(points: []const Point, scalars: []const Fp) Error!Point {
    if (points.len != scalars.len) return error.LengthMismatch;
    if (points.len > vesta.msm_terms_max) return error.TooManyTerms;
    const count: u32 = @intCast(points.len);
    assert(count == scalars.len and count <= vesta.msm_terms_max);
    if (count == 0) return Point.identity;
    if (count <= 8) return msm_dynamic_direct(points, scalars);
    if (count <= 64) return msm_dynamic_jacobian(5, 64, points, scalars);
    if (count <= 512) return msm_dynamic_jacobian(7, 512, points, scalars);
    if (count <= 2048) return msm_dynamic_batched(8, points, scalars);
    if (count <= 8192) return msm_dynamic_batched(10, points, scalars);
    return msm_dynamic_batched(11, points, scalars);
}

fn msm_dynamic_direct(points: []const Point, scalars: []const Fp) Point {
    assert(points.len == scalars.len and points.len <= 8);
    var acc = Point.identity;
    for (0..points.len) |i| {
        if (points[i].z.is_zero() or scalars[i].is_zero()) continue;
        acc = jac_add(acc, mul_fast(points[i], scalars[i]));
    }
    assert(acc.z.is_zero() or !acc.x.is_zero());
    return acc;
}

fn mul_fast(p: Point, s: Fp) Point {
    assert(!p.z.is_zero() and !s.is_zero());
    var tbl: [8]Point = undefined;
    tbl[0] = p;
    tbl[1] = jac_double(p);
    for (2..8) |k| tbl[k] = jac_add(tbl[k - 1], p);
    const limbs = s.to_limbs();
    const w_count: u32 = (scalar_bits + 4) / 4;
    var acc = Point.identity;
    var w: u32 = w_count;
    while (w > 0) {
        w -= 1;
        if (!acc.z.is_zero()) {
            acc = jac_double(jac_double(jac_double(jac_double(acc))));
        }
        const d = signed_window_digit(4, limbs, w);
        if (d > 0) {
            acc = jac_add(acc, tbl[@intCast(d - 1)]);
        } else if (d < 0) {
            const q = tbl[@intCast((-d) - 1)];
            acc = jac_add(acc, .{ .x = q.x, .y = fq_neg(q.y), .z = q.z });
        }
    }
    assert(acc.z.is_zero() or !acc.x.is_zero());
    return acc;
}

noinline fn msm_dynamic_jacobian(
    comptime window_bits: u32,
    comptime max_terms: usize,
    points: []const Point,
    scalars: []const Fp,
) Point {
    const window_count: u32 = (scalar_bits + window_bits) / window_bits;
    const bucket_count: usize = @as(usize, 1) << @intCast(window_bits - 1);
    const n = points.len;
    assert(n > 0 and n <= max_terms);

    var aff: [max_terms]Affine = undefined;
    var limbs: [max_terms][4]u64 = undefined;
    var off: usize = 0;
    while (off < n) {
        const chunk = @min(n - off, 256);
        batch_to_affine(256, points[off..][0..chunk], aff[off..][0..chunk]);
        off += chunk;
    }
    for (0..n) |i| limbs[i] = fp_to_limbs(scalars[i]);

    var buckets: [bucket_count]Point = undefined;
    var acc = Point.identity;
    var win: u32 = window_count;
    while (win > 0) {
        win -= 1;
        @memset(&buckets, Point.identity);
        for (0..n) |i| {
            if (aff[i].is_identity()) continue;
            const d = signed_window_digit(window_bits, limbs[i], win);
            if (d > 0) {
                const slot: usize = @intCast(d - 1);
                buckets[slot] = jac_madd(buckets[slot], aff[i]);
            } else if (d < 0) {
                const slot: usize = @intCast((-d) - 1);
                buckets[slot] = jac_madd(buckets[slot], aff[i].neg());
            }
        }
        var running = Point.identity;
        var win_sum = Point.identity;
        var idx: usize = bucket_count;
        while (idx > 0) {
            idx -= 1;
            if (!fq_is_zero(buckets[idx].z)) running = jac_add(running, buckets[idx]);
            if (!fq_is_zero(running.z)) win_sum = jac_add(win_sum, running);
        }
        if (!fq_is_zero(acc.z)) {
            for (0..window_bits) |_| acc = jac_double(acc);
        }
        acc = jac_add(acc, win_sum);
    }
    assert(fq_is_zero(acc.z) or !fq_is_zero(acc.x));
    return acc;
}

noinline fn msm_dynamic_batched(
    comptime window_bits: u32,
    points: []const Point,
    scalars: []const Fp,
) Point {
    const window_count: u32 = (scalar_bits + window_bits) / window_bits;
    const bucket_count: usize = @as(usize, 1) << @intCast(window_bits - 1);
    const term_count: usize = points.len;
    assert(term_count > 0 and term_count <= vesta.msm_terms_max);

    var bucket_acc: BucketAccumulator(bucket_count) = undefined;
    var tile_pts: [256]Affine = undefined;
    var acc = Point.identity;
    var win: u32 = window_count;
    while (win > 0) {
        win -= 1;
        bucket_acc.reset();
        var tile_off: usize = 0;
        while (tile_off < term_count) {
            const tile_len = @min(term_count - tile_off, 256);
            batch_to_affine(256, points[tile_off..][0..tile_len], tile_pts[0..tile_len]);
            for (0..tile_len) |k| {
                if (tile_pts[k].is_identity()) continue;
                const d = signed_window_digit(window_bits, fp_to_limbs(scalars[tile_off + k]), win);
                if (d > 0) {
                    bucket_acc.push(@intCast(d - 1), tile_pts[k]);
                } else if (d < 0) {
                    bucket_acc.push(@intCast((-d) - 1), tile_pts[k].neg());
                }
            }
            tile_off += tile_len;
        }
        if (!fq_is_zero(acc.z)) {
            for (0..window_bits) |_| acc = jac_double(acc);
        }
        acc = jac_add(acc, bucket_acc.finish());
    }
    assert(fq_is_zero(acc.z) or !fq_is_zero(acc.x));
    return acc;
}

// ---------------------------------------------------------------------------
// Shared Halo 2 SRS Fixed-Base Table
// ---------------------------------------------------------------------------

/// Shared Halo 2 SRS fixed-base precomputation table usable across all 3 circuit versions.
pub const SrsTable = struct {
    pub const CoeffTable = CombTable(default_comb_bits);
    pub const total_bytes: usize = @sizeOf(SrsTable);

    comptime {
        assert(total_bytes <= 64 * 1024 * 1024);
    }

    coeffs: CoeffTable,
    instances: InstanceTable,
    initialized: bool,

    pub fn init(self: *SrsTable, keys: *const Keys) void {
        assert(!keys.coefficients[0].is_identity());
        const c_tbl = &self.coeffs;
        const i_tbl = &self.instances;
        c_tbl.init_from_points(&keys.coefficients);
        i_tbl.init_from_points(&keys.instances);
        self.initialized = true;
        assert(c_tbl.initialized and i_tbl.initialized);
    }

    pub fn msm_coefficients(self: *const SrsTable, scalars: *const [coeff_count]Fp) Point {
        assert(self.initialized);
        const c_tbl = &self.coeffs;
        const res = c_tbl.msm(scalars);
        assert(self.initialized);
        return res;
    }

    pub fn msm_instances(self: *const SrsTable, scalars: []const Fp) Error!Point {
        assert(self.initialized);
        const i_tbl = &self.instances;
        const res = try i_tbl.msm(scalars);
        assert(self.initialized);
        return res;
    }

    pub fn msm_halo(
        self: *const SrsTable,
        coeff_scalars: *const [coeff_count]Fp,
        dynamic_points: []const Point,
        dynamic_scalars: []const Fp,
    ) Error!Point {
        assert(self.initialized);
        const fixed_part = self.msm_coefficients(coeff_scalars);
        const dynamic_part = try msm_dynamic(dynamic_points, dynamic_scalars);
        const res = jac_add(fixed_part, dynamic_part);
        assert(self.initialized);
        return res;
    }
};

fn signed_window_digit(comptime window_bits: u32, limbs: [4]u64, window_index: u32) i32 {
    const window_count: u32 = (scalar_bits + window_bits) / window_bits;
    assert(window_index < window_count);
    const half: i32 = @as(i32, 1) << @intCast(window_bits - 1);
    const radix: i32 = half * 2;
    const bit_offset: u32 = window_index * window_bits;
    const current: i32 = if (bit_offset >= 256) 0 else blk: {
        const li: u32 = bit_offset >> 6;
        const bi: u32 = bit_offset & 63;
        const sr: u6 = @intCast(bi);
        const mask: u64 = (@as(u64, 1) << window_bits) - 1;
        var raw: u64 = limbs[li] >> sr;
        if (bi + window_bits > 64 and li + 1 < 4) {
            raw |= limbs[li + 1] << @intCast(64 - bi);
        }
        break :blk @intCast(raw & mask);
    };
    const carry_in: i32 = if (window_index == 0) 0 else blk: {
        const b = bit_offset - 1;
        break :blk @intCast((limbs[b >> 6] >> @intCast(b & 63)) & 1);
    };
    const carry_out: i32 = if (current >= half) 1 else 0;
    const digit: i32 = current + carry_in - (carry_out * radix);
    assert(digit >= -half and digit <= half);
    return digit;
}

const testing = std.testing;

test {
    testing.refAllDecls(@import("vesta_fixed_test.zig"));
}
