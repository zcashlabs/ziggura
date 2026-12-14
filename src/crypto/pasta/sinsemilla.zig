const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("pallas.zig");
const table = @import("sinsemilla_table.zig");

const Fp = pallas.Fp;
const AffineXY = table.AffineXY;
const Affine29 = table.Affine29;

/// Bits per Sinsemilla message word (k = 10, Zcash Protocol Spec §5.4.1.9).
pub const word_bits: u32 = 10;

/// Bitmask for one 10-bit Sinsemilla word.
pub const word_mask: u16 = (1 << word_bits) - 1;

/// Number of Sinsemilla lookup generators S[0..1024].
pub const generator_count: u32 = 1 << word_bits;

/// Maximum Sinsemilla message length in 10-bit words (c = 253, §5.4.1.9).
pub const max_words: u32 = 253;

/// Maximum Sinsemilla message length in bits (k * c = 2530).
pub const max_bits: u32 = word_bits * max_words;

/// GroupHash_P domain prefix for Sinsemilla Q(D) initial accumulators (§5.4.1.9).
pub const q_personalization = "z.cash:SinsemillaQ";

/// GroupHash_P domain prefix for Sinsemilla S(j) word generators (§5.4.1.9).
pub const s_personalization = "z.cash:SinsemillaS";

/// Domain string for Orchard and Ironwood MerkleCRH (§5.4.1.3).
pub const merkle_crh_domain = "z.cash:Orchard-MerkleCRH";

/// Depth of the Orchard / Ironwood note commitment tree.
pub const merkle_depth: u8 = 32;

/// Number of 10-bit words in one MerkleCRH input (10 + 255 + 255 = 520 bits = 52 words).
pub const merkle_crh_words: u32 = 52;

/// Normative initial accumulator Q("z.cash:Orchard-MerkleCRH") on Pallas.
pub const merkle_crh_q: pallas.Affine = .{
    .x = Fp.from_u256_comptime(
        0x1616d29663a818b9a00f365aef890e99c9beb955c08d1070f8b9c7f97f29c6a0,
    ),
    .y = Fp.from_u256_comptime(
        0x358642a3e3af20992dc4f23e4fa35979e21c96ea0574159686e9aece25f2ea62,
    ),
    .infinity = false,
};

/// Explicit fail-closed error set for Sinsemilla operations.
pub const Error = pallas.Error || error{
    InvalidWord,
    InvalidLevel,
    BitLengthMismatch,
};

// ============================================================================
// Pasta-specialized exact Fp arithmetic (exploits p[2] == 0, p[3] == 2^62)
// ============================================================================

const fp_mod: u256 = pallas.fp_modulus;
const fp_m0: u64 = Fp.modulus_limbs[0];
const fp_m1: u64 = Fp.modulus_limbs[1];
const fp_m3: u64 = Fp.modulus_limbs[3];
const fp_mont_inv: u64 = blk: {
    var inv: u64 = 1;
    for (0..6) |_| inv *%= @as(u64, 2) -% (fp_m0 *% inv);
    assert(inv *% fp_m0 == 1);
    break :blk 0 -% inv;
};
const fp_32: Fp = Fp.from_u256_comptime(32);

const mask29_u32: u32 = (1 << 29) - 1;
const mask29_u64: u64 = (1 << 29) - 1;

// Pallas modulus decomposed into 9 radix-2^29 limbs (p29[0] == 1, p29[5..8] == 0, p29[8] == 2^22).
const p29: [9]u32 = blk: {
    var out: [9]u32 = undefined;
    var rem: u256 = fp_mod;
    for (0..9) |i| {
        out[i] = @intCast(rem & mask29_u64);
        rem >>= 29;
    }
    assert(rem == 0);
    assert(out[0] == 1 and out[5] == 0 and out[6] == 0 and out[7] == 0);
    assert(out[8] == (@as(u32, 1) << 22));
    break :blk out;
};

// Borrow-free multiple-of-p biases for branchless radix-2^29 subtraction.
const bias2: [9]u32 = blk: {
    var out: [9]u32 = undefined;
    out[0] = 2 * p29[0] + (1 << 29);
    for (1..8) |i| out[i] = 2 * p29[i] + (1 << 29) - 1;
    out[8] = 2 * p29[8] - 1;
    var sum: comptime_int = 0;
    for (0..9) |i| sum += @as(comptime_int, out[i]) << (29 * i);
    assert(sum == 2 * @as(comptime_int, fp_mod));
    break :blk out;
};

const bias4: [9]u32 = blk: {
    var out: [9]u32 = undefined;
    out[0] = 4 * p29[0] + (1 << 29);
    for (1..8) |i| out[i] = 4 * p29[i] + (1 << 29) - 1;
    out[8] = 4 * p29[8] - 1;
    var sum: comptime_int = 0;
    for (0..9) |i| sum += @as(comptime_int, out[i]) << (29 * i);
    assert(sum == 4 * @as(comptime_int, fp_mod));
    break :blk out;
};

inline fn to_u256(l: [4]u64) u256 {
    comptime assert(Fp.modulus_limbs[2] == 0 and fp_m3 == (@as(u64, 1) << 62));
    return @as(u256, l[0]) |
        (@as(u256, l[1]) << 64) |
        (@as(u256, l[2]) << 128) |
        (@as(u256, l[3]) << 192);
}

inline fn from_u256(v: u256) [4]u64 {
    comptime assert(@bitSizeOf(u256) == 4 * @bitSizeOf(u64));
    return .{
        @truncate(v),
        @truncate(v >> 64),
        @truncate(v >> 128),
        @truncate(v >> 192),
    };
}

inline fn fp_is_zero(a: Fp) bool {
    comptime assert(@sizeOf(Fp) == 32);
    return (a.limbs[0] | a.limbs[1] | a.limbs[2] | a.limbs[3]) == 0;
}

inline fn fp_reduce_once(l: [4]u64) [4]u64 {
    comptime assert(fp_mod < (@as(u256, 1) << 255));
    const v = to_u256(l);
    const d = v -% fp_mod;
    return from_u256(if ((d >> 255) != 0) v else d);
}

inline fn fp_add(a: Fp, b: Fp) Fp {
    comptime assert(fp_mod < (@as(u256, 1) << 255));
    const s = to_u256(a.limbs) +% to_u256(b.limbs);
    const d = s -% fp_mod;
    return .{ .limbs = from_u256(if ((d >> 255) != 0) s else d) };
}

inline fn fp_double(a: Fp) Fp {
    comptime assert(fp_mod < (@as(u256, 1) << 255));
    const s = to_u256(a.limbs) << 1;
    const d = s -% fp_mod;
    return .{ .limbs = from_u256(if ((d >> 255) != 0) s else d) };
}

inline fn fp_sub(a: Fp, b: Fp) Fp {
    comptime assert(fp_mod < (@as(u256, 1) << 255));
    const d = to_u256(a.limbs) -% to_u256(b.limbs);
    return .{ .limbs = from_u256(if ((d >> 255) != 0) d +% fp_mod else d) };
}

fn fp_mul(a: Fp, b: Fp) Fp {
    comptime assert(Fp.modulus_limbs[2] == 0 and fp_m3 == (@as(u64, 1) << 62));
    comptime assert(fp_mont_inv *% fp_m0 == std.math.maxInt(u64));
    const al = a.limbs;
    const bl = b.limbs;
    var t = [4]u64{ 0, 0, 0, 0 };
    inline for (0..4) |i| {
        const ai: u128 = al[i];
        const m0: u128 = @as(u128, t[0]) +% ai *% bl[0];
        const m1: u128 = @as(u128, t[1]) +% ai *% bl[1] +% (m0 >> 64);
        const m2: u128 = @as(u128, t[2]) +% ai *% bl[2] +% (m1 >> 64);
        const m3: u128 = @as(u128, t[3]) +% ai *% bl[3] +% (m2 >> 64);
        const t4: u64 = @truncate(m3 >> 64);
        const k: u64 = @as(u64, @truncate(m0)) *% fp_mont_inv;
        const q0: u128 = @as(u128, @as(u64, @truncate(m0))) +% @as(u128, k) *% fp_m0;
        const q1: u128 = @as(u128, @as(u64, @truncate(m1))) +%
            @as(u128, k) *% fp_m1 +% (q0 >> 64);
        const q2: u128 = @as(u128, @as(u64, @truncate(m2))) +% (q1 >> 64);
        const q3: u128 = @as(u128, @as(u64, @truncate(m3))) +%
            (@as(u128, k) << 62) +% (q2 >> 64);
        t = .{ @truncate(q1), @truncate(q2), @truncate(q3), t4 +% @as(u64, @truncate(q3 >> 64)) };
    }
    return .{ .limbs = fp_reduce_once(t) };
}

/// Dedicated Pasta Montgomery squaring (`10 + 8 = 18` 64x64 multiplies, `p[2]==0, p[3]==2^62`).
fn fp_sq(a: Fp) Fp {
    comptime assert(Fp.modulus_limbs[2] == 0 and fp_m3 == (@as(u64, 1) << 62));
    comptime assert(fp_mont_inv *% fp_m0 == std.math.maxInt(u64));
    const l = a.limbs;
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

    var t = [8]u64{
        s0,            @truncate(e1), @truncate(e2), @truncate(e3),
        @truncate(e4), @truncate(e5), @truncate(e6), s7,
    };
    var carry_top: u64 = 0;
    inline for (0..4) |i| {
        const k: u64 = t[i] *% fp_mont_inv;
        const q0: u128 = @as(u128, t[i]) +% @as(u128, k) *% fp_m0;
        const q1: u128 = @as(u128, t[i + 1]) +% @as(u128, k) *% fp_m1 +% (q0 >> 64);
        t[i + 1] = @truncate(q1);
        const q2: u128 = @as(u128, t[i + 2]) +% (q1 >> 64);
        t[i + 2] = @truncate(q2);
        const q3: u128 = @as(u128, t[i + 3]) +% (@as(u128, k) << 62) +% (q2 >> 64);
        t[i + 3] = @truncate(q3);
        const c3: u64 = @truncate(q3 >> 64);
        if (i + 4 < 8) {
            const q4: u128 = @as(u128, t[i + 4]) +% c3 +% carry_top;
            t[i + 4] = @truncate(q4);
            carry_top = @truncate(q4 >> 64);
        }
    }
    return .{ .limbs = fp_reduce_once(.{ t[4], t[5], t[6], t[7] }) };
}

fn fp_sq_n(x: Fp, n: u32) Fp {
    assert(n > 0 and n <= 128);
    var acc = x;
    var i: u32 = 0;
    while (i < n) : (i += 1) acc = fp_sq(acc);
    assert(to_u256(acc.limbs) < fp_mod);
    return acc;
}

/// Fast Fermat inversion `a^(p - 2)` exploiting Pallas `p - 2`'s 126-zero run and 32-one tail.
fn fp_invert(a: Fp) ?Fp {
    assert(to_u256(a.limbs) < fp_mod);
    if (fp_is_zero(a)) return null;

    var tbl: [16]Fp = undefined;
    tbl[0] = Fp.one;
    tbl[1] = a;
    for (2..16) |k| tbl[k] = fp_mul(tbl[k - 1], a);

    // Top 128 bits of (p - 2) are 0x40000000_00000000_00000000_00000000 == 2^126.
    var acc = fp_sq_n(a, 126);
    var nib_rev: u6 = 16;
    while (nib_rev > 0) {
        nib_rev -= 1;
        const nib: usize = @intCast((fp_m1 >> (nib_rev * 4)) & 0xf);
        acc = fp_sq_n(acc, 4);
        if (nib != 0) acc = fp_mul(acc, tbl[nib]);
    }
    const w0_hi: u64 = (fp_m0 - 2) >> 32;
    nib_rev = 8;
    while (nib_rev > 0) {
        nib_rev -= 1;
        const nib: usize = @intCast((w0_hi >> (nib_rev * 4)) & 0xf);
        acc = fp_sq_n(acc, 4);
        if (nib != 0) acc = fp_mul(acc, tbl[nib]);
    }
    const run4 = tbl[15];
    const run8 = fp_mul(fp_sq_n(run4, 4), run4);
    const run16 = fp_mul(fp_sq_n(run8, 8), run8);
    const run32 = fp_mul(fp_sq_n(run16, 16), run16);
    const inv = fp_mul(fp_sq_n(acc, 32), run32);
    assert(fp_mul(inv, a).eql(Fp.one));
    return inv;
}

inline fn fp_to_limbs(s: Fp) [4]u64 {
    comptime assert(Fp.modulus_limbs[2] == 0 and fp_m3 == (@as(u64, 1) << 62));
    var t = s.limbs;
    inline for (0..4) |_| {
        const k: u64 = t[0] *% fp_mont_inv;
        const p0: u128 = @as(u128, t[0]) +% (@as(u128, k) *% @as(u128, fp_m0));
        const p1: u128 = @as(u128, t[1]) +% (@as(u128, k) *% @as(u128, fp_m1)) +% (p0 >> 64);
        const p2: u128 = @as(u128, t[2]) +% (p1 >> 64);
        const p3: u128 = @as(u128, t[3]) +% (@as(u128, k) << 62) +% (p2 >> 64);
        t = .{ @truncate(p1), @truncate(p2), @truncate(p3), @truncate(p3 >> 64) };
    }
    return fp_reduce_once(t);
}

// ============================================================================
// Scalar Co-Z Jacobian incomplete double-and-add: (A ⸭ S) ⸭ A
// ============================================================================

const Jac = struct {
    x: Fp,
    y: Fp,
    z: Fp,
};

/// Fused incomplete step `(p ⸭ s) ⸭ p` in Co-Z Jacobian coordinates (12M + 6S).
/// Returns false iff an incomplete-addition exception (⊥) occurs (`x(p) == x(s)` or `2p + s == O`).
fn scalar_co_z_step(p: *Jac, s: *const AffineXY) bool {
    assert(!fp_is_zero(p.z));
    assert(to_u256(p.x.limbs) < fp_mod);
    const z1z1 = fp_sq(p.z);
    const z1z1z1 = fp_mul(p.z, z1z1);
    const ux = fp_mul(s.x, z1z1);
    const s2 = fp_mul(s.y, z1z1z1);
    const h = fp_sub(ux, p.x);
    if (fp_is_zero(h)) return false;

    const r = fp_double(fp_sub(s2, p.y));
    const h2 = fp_sq(h);
    const i_val = fp_double(fp_double(h2));
    const j_val = fp_mul(h, i_val);
    const v = fp_mul(p.x, i_val);
    const w = fp_mul(fp_double(p.y), j_val);
    const r2 = fp_sq(r);
    const d = fp_sub(fp_add(fp_add(fp_double(v), v), j_val), r2);
    if (fp_is_zero(d)) return false;

    const f = fp_sub(fp_double(w), fp_mul(r, d));
    const z_sum = fp_add(p.z, h);
    const z_t = fp_sub(fp_sub(fp_sq(z_sum), z1z1), h2);
    const d2 = fp_sq(d);
    const d3 = fp_mul(d, d2);
    const a_val = fp_mul(v, d2);
    const x3 = fp_add(fp_sub(fp_sq(f), fp_double(a_val)), d3);
    const y3 = fp_sub(fp_mul(f, fp_sub(a_val, x3)), fp_mul(w, d3));
    const z3 = fp_mul(z_t, d);
    p.* = .{ .x = x3, .y = y3, .z = z3 };
    return true;
}

/// First step from affine `q` (`z == 1`), saving 3M + 2S.
fn scalar_co_z_step_z1(q: *const AffineXY, s: *const AffineXY, out: *Jac) bool {
    assert(to_u256(q.x.limbs) < fp_mod);
    assert(to_u256(s.x.limbs) < fp_mod);
    const h = fp_sub(s.x, q.x);
    if (fp_is_zero(h)) return false;

    const r = fp_double(fp_sub(s.y, q.y));
    const h2 = fp_sq(h);
    const i_val = fp_double(fp_double(h2));
    const j_val = fp_mul(h, i_val);
    const v = fp_mul(q.x, i_val);
    const w = fp_mul(fp_double(q.y), j_val);
    const r2 = fp_sq(r);
    const d = fp_sub(fp_add(fp_add(fp_double(v), v), j_val), r2);
    if (fp_is_zero(d)) return false;

    const f = fp_sub(fp_double(w), fp_mul(r, d));
    const z_t = fp_double(h);
    const d2 = fp_sq(d);
    const d3 = fp_mul(d, d2);
    const a_val = fp_mul(v, d2);
    const x3 = fp_add(fp_sub(fp_sq(f), fp_double(a_val)), d3);
    const y3 = fp_sub(fp_mul(f, fp_sub(a_val, x3)), fp_mul(w, d3));
    const z3 = fp_mul(z_t, d);
    out.* = .{ .x = x3, .y = y3, .z = z3 };
    return true;
}

/// Final step when only x-coordinate is needed (skips `y3`, saving 2M).
fn scalar_co_z_step_last_x(p: *Jac, s: *const AffineXY) bool {
    assert(!fp_is_zero(p.z));
    assert(to_u256(p.x.limbs) < fp_mod);
    const z1z1 = fp_sq(p.z);
    const z1z1z1 = fp_mul(p.z, z1z1);
    const ux = fp_mul(s.x, z1z1);
    const s2 = fp_mul(s.y, z1z1z1);
    const h = fp_sub(ux, p.x);
    if (fp_is_zero(h)) return false;

    const r = fp_double(fp_sub(s2, p.y));
    const h2 = fp_sq(h);
    const i_val = fp_double(fp_double(h2));
    const j_val = fp_mul(h, i_val);
    const v = fp_mul(p.x, i_val);
    const w = fp_mul(fp_double(p.y), j_val);
    const r2 = fp_sq(r);
    const d = fp_sub(fp_add(fp_add(fp_double(v), v), j_val), r2);
    if (fp_is_zero(d)) return false;

    const f = fp_sub(fp_double(w), fp_mul(r, d));
    const z_sum = fp_add(p.z, h);
    const z_t = fp_sub(fp_sub(fp_sq(z_sum), z1z1), h2);
    const d2 = fp_sq(d);
    const d3 = fp_mul(d, d2);
    const a_val = fp_mul(v, d2);
    p.x = fp_add(fp_sub(fp_sq(f), fp_double(a_val)), d3);
    p.z = fp_mul(z_t, d);
    return true;
}

fn scalar_merkle_xz(
    level: u8,
    left: Fp,
    right: Fp,
    out_x: *Fp,
    out_z: *Fp,
) bool {
    assert(level < merkle_depth);
    const words = pack_merkle_words_51(left, right);
    const s_tbl = &table.s_xy;
    const q = &table.q_level_xy[level];

    var acc: Jac = undefined;
    if (!scalar_co_z_step_z1(q, &s_tbl[words[0]], &acc)) return false;
    var i: u32 = 1;
    while (i < 50) : (i += 1) {
        if (!scalar_co_z_step(&acc, &s_tbl[words[i]])) return false;
    }
    if (!scalar_co_z_step_last_x(&acc, &s_tbl[words[50]])) return false;
    assert(!fp_is_zero(acc.z));
    out_x.* = acc.x;
    out_z.* = acc.z;
    return true;
}

// ============================================================================
// Portable W-wide SIMD radix-2^29 Co-Z Jacobian engine for `merkle_crh_batch`
// ============================================================================

fn s29_is_zero(x: [9]u32) bool {
    assert(x[0] <= mask29_u32 and x[7] <= mask29_u32);
    var v: u512 = 0;
    inline for (0..9) |i| v += @as(u512, x[i]) << (i * 29);
    const mod512: u512 = fp_mod;
    var step: u32 = 0;
    while (v >= mod512 and step < 16) : (step += 1) v -= mod512;
    assert(v < mod512);
    return v == 0;
}

/// Converts a `< 2p` radix-2^29 Montgomery value (`x * 2^261 mod p`) into canonical `Fp` limbs
/// representing `(32 * x) * 2^256 mod p` with zero multiplications.
fn s29_to_fp_scaled32(x: [9]u32) Fp {
    assert(x[0] <= mask29_u32 and x[7] <= mask29_u32);
    var v: u256 = 0;
    inline for (0..8) |i| v |= @as(u256, x[i]) << (i * 29);
    const full = v + (@as(u256, x[8]) << 232);
    assert(full < 2 * fp_mod);
    const d = full -% fp_mod;
    const red = if ((d >> 255) != 0) full else d;
    return .{ .limbs = from_u256(red) };
}

fn VecKernel(comptime W: comptime_int) type {
    comptime {
        assert(W == 4 or W == 8);
    }
    return struct {
        const V32 = @Vector(W, u32);
        const V64 = @Vector(W, u64);
        const I64 = @Vector(W, i64);
        const VecF = [9]V32;
        const VecJac = struct { x: VecF, y: VecF, z: VecF };
        const vmask29_32: V32 = @splat(mask29_u32);
        const vmask29_64: V64 = @splat(mask29_u64);

        inline fn carry_prop(in: VecF) VecF {
            comptime assert(mask29_u32 == (@as(u32, 1) << 29) - 1);
            var out = in;
            inline for (0..8) |i| {
                const c = out[i] >> @as(V32, @splat(29));
                out[i] &= vmask29_32;
                out[i + 1] +%= c;
            }
            return out;
        }

        inline fn vadd(a: VecF, b: VecF) VecF {
            comptime assert(W == 4 or W == 8);
            var out: VecF = undefined;
            inline for (0..9) |i| out[i] = a[i] +% b[i];
            return carry_prop(out);
        }

        inline fn vdouble(a: VecF) VecF {
            comptime assert(W == 4 or W == 8);
            var out: VecF = undefined;
            inline for (0..9) |i| out[i] = a[i] +% a[i];
            return carry_prop(out);
        }

        inline fn vsub2(a: VecF, b: VecF) VecF {
            comptime assert(bias2[8] == (@as(u32, 1) << 23) - 1);
            var out: VecF = undefined;
            inline for (0..9) |i| out[i] = (a[i] +% @as(V32, @splat(bias2[i]))) -% b[i];
            return carry_prop(out);
        }

        inline fn vsub4(a: VecF, b: VecF) VecF {
            comptime assert(bias4[8] == (@as(u32, 1) << 24) - 1);
            var out: VecF = undefined;
            inline for (0..9) |i| out[i] = (a[i] +% @as(V32, @splat(bias4[i]))) -% b[i];
            return carry_prop(out);
        }

        /// Branchless reduction from `[0, 32*p)` into tight `[0, 2*p)` (`limb[8] <= 2^23 - 1`).
        fn vreduce2p(a: VecF) VecF {
            comptime assert(p29[0] == 1 and p29[8] == (@as(u32, 1) << 22));
            comptime assert(p29[5] == 0 and p29[6] == 0 and p29[7] == 0);
            const q: V32 = a[8] >> @as(V32, @splat(22));
            const one_v: V32 = @splat(1);
            const m: I64 = @as(I64, @max(q, one_v) -% one_v);
            const mask: I64 = @splat(@as(i64, mask29_u64));
            const shift: @Vector(W, u6) = @splat(29);

            var t: [9]I64 = undefined;
            t[0] = @as(I64, a[0]) - m;
            t[1] = @as(I64, a[1]) - m * @as(I64, @splat(@as(i64, p29[1])));
            t[2] = @as(I64, a[2]) - m * @as(I64, @splat(@as(i64, p29[2])));
            t[3] = @as(I64, a[3]) - m * @as(I64, @splat(@as(i64, p29[3])));
            t[4] = @as(I64, a[4]) - m * @as(I64, @splat(@as(i64, p29[4])));
            t[5] = @as(I64, a[5]);
            t[6] = @as(I64, a[6]);
            t[7] = @as(I64, a[7]);
            t[8] = @as(I64, a[8]) - (m << @as(@Vector(W, u6), @splat(22)));

            var out: VecF = undefined;
            inline for (0..8) |i| {
                const carry = t[i] >> shift;
                out[i] = @intCast(@as(V64, @bitCast(t[i] & mask)));
                t[i + 1] += carry;
            }
            out[8] = @intCast(@as(V64, @bitCast(t[8])));
            return out;
        }

        /// Montgomery reduction mod p (radix 2^261) exploiting `p29[0]==1, p29[5..8]==0`.
        inline fn vreduce17(t_in: [17]V64) VecF {
            comptime assert(p29[0] == 1 and p29[8] == (@as(u32, 1) << 22));
            comptime assert(p29[5] == 0 and p29[6] == 0 and p29[7] == 0);
            const vp1: V64 = @splat(@as(u64, p29[1]));
            const vp2: V64 = @splat(@as(u64, p29[2]));
            const vp3: V64 = @splat(@as(u64, p29[3]));
            const vp4: V64 = @splat(@as(u64, p29[4]));

            var t = t_in;
            inline for (0..9) |i| {
                const k = (@as(V64, @splat(0)) -% t[i]) & vmask29_64;
                const c0 = (t[i] +% k) >> @as(V64, @splat(29));
                t[i + 1] +%= c0 +% (k *% vp1);
                t[i + 2] +%= k *% vp2;
                t[i + 3] +%= k *% vp3;
                t[i + 4] +%= k *% vp4;
                if (i + 8 < 17) t[i + 8] +%= k << @as(V64, @splat(22));
            }
            var out: VecF = undefined;
            var carry: V64 = @splat(0);
            inline for (0..8) |j| {
                const s = t[9 + j] +% carry;
                out[j] = @truncate(s & vmask29_64);
                carry = s >> @as(V64, @splat(29));
            }
            out[8] = @truncate(carry);
            return out;
        }

        fn vmul_rows(
            comptime lo: usize,
            comptime hi: usize,
            aw: *const [9]V64,
            bw: *const [9]V64,
            t: *[17]V64,
        ) void {
            comptime assert(lo < hi and hi <= 9);
            comptime assert(W == 4 or W == 8);
            inline for (lo..hi) |i| {
                const ai = aw[i];
                inline for (0..9) |j| t[i + j] +%= ai *% bw[j];
            }
        }

        fn vmul(a: VecF, b: VecF) VecF {
            comptime assert(W == 4 or W == 8);
            comptime assert(mask29_u64 == (@as(u64, 1) << 29) - 1);
            var aw: [9]V64 = undefined;
            var bw: [9]V64 = undefined;
            inline for (0..9) |i| {
                aw[i] = @as(V64, a[i]);
                bw[i] = @as(V64, b[i]);
            }
            var t: [17]V64 = @splat(@splat(0));
            vmul_rows(0, 5, &aw, &bw, &t);
            vmul_rows(5, 9, &aw, &bw, &t);
            return vreduce17(t);
        }

        fn vsq(a: VecF) VecF {
            comptime assert(W == 4 or W == 8);
            comptime assert(mask29_u64 == (@as(u64, 1) << 29) - 1);
            var aw: [9]V64 = undefined;
            var a2: [8]V64 = undefined;
            inline for (0..9) |i| aw[i] = @as(V64, a[i]);
            inline for (0..8) |i| a2[i] = aw[i] +% aw[i];
            var t: [17]V64 = @splat(@splat(0));
            inline for (0..9) |i| {
                t[2 * i] +%= aw[i] *% aw[i];
                inline for (i + 1..9) |j| t[i + j] +%= a2[i] *% aw[j];
            }
            return vreduce17(t);
        }

        /// Exact `a == 0 mod p` filter: every carry-propagated multiple `m*p` (0 <= m <= 1000)
        /// has `a[5] == a[6] == a[7] == 0`. Falls back to exact per-lane check on any hit.
        inline fn check_zero(a: VecF, failed: *[W]bool) void {
            comptime assert(p29[5] == 0 and p29[6] == 0 and p29[7] == 0);
            const z_or = a[5] | a[6] | a[7];
            if (@reduce(.Or, z_or == @as(V32, @splat(0)))) {
                inline for (0..W) |lane| {
                    var al: [9]u32 = undefined;
                    inline for (0..9) |l| al[l] = a[l][lane];
                    if (s29_is_zero(al)) failed[lane] = true;
                }
            }
        }

        fn step_z1(q: *const Affine29, sx: VecF, sy: VecF, failed: *[W]bool) VecJac {
            assert(q.x[8] <= (@as(u32, 1) << 22));
            assert(q.y[8] <= (@as(u32, 1) << 22));
            var qx: VecF = undefined;
            var qy: VecF = undefined;
            inline for (0..9) |l| {
                qx[l] = @splat(q.x[l]);
                qy[l] = @splat(q.y[l]);
            }
            const h = vsub2(sx, qx);
            check_zero(h, failed);
            const r = vdouble(vsub2(sy, qy));
            const h2 = vsq(h);
            const i_val = vdouble(vdouble(h2));
            const j_val = vmul(h, i_val);
            const v = vmul(qx, i_val);
            const w = vmul(vdouble(qy), j_val);
            const d = vsub2(vadd(vadd(vdouble(v), v), j_val), vsq(r));
            check_zero(d, failed);
            const f = vsub2(vdouble(w), vmul(r, d));
            const d2 = vsq(d);
            const d3 = vmul(d, d2);
            const a_val = vmul(v, d2);
            const x3 = vreduce2p(vadd(vsub4(vsq(f), vdouble(a_val)), d3));
            const y3 = vreduce2p(vsub2(vmul(f, vsub2(a_val, x3)), vmul(w, d3)));
            return .{ .x = x3, .y = y3, .z = vmul(vdouble(h), d) };
        }

        fn step_main(p: *VecJac, sx: VecF, sy: VecF, failed: *[W]bool) void {
            comptime assert(W == 4 or W == 8);
            comptime assert(bias2[8] == (@as(u32, 1) << 23) - 1);
            const z1z1 = vsq(p.z);
            const z1z1z1 = vmul(p.z, z1z1);
            const ux = vmul(sx, z1z1);
            const s2 = vmul(sy, z1z1z1);
            const h = vsub2(ux, p.x);
            check_zero(h, failed);
            const r = vdouble(vsub2(s2, p.y));
            const h2 = vsq(h);
            const i_val = vdouble(vdouble(h2));
            const j_val = vmul(h, i_val);
            const v = vmul(p.x, i_val);
            const w = vmul(vdouble(p.y), j_val);
            const d = vsub2(vadd(vadd(vdouble(v), v), j_val), vsq(r));
            check_zero(d, failed);
            const f = vsub2(vdouble(w), vmul(r, d));
            const z_t = vsub4(vsq(vadd(p.z, h)), vadd(z1z1, h2));
            const d2 = vsq(d);
            const d3 = vmul(d, d2);
            const a_val = vmul(v, d2);
            const x3 = vreduce2p(vadd(vsub4(vsq(f), vdouble(a_val)), d3));
            const y3 = vreduce2p(vsub2(vmul(f, vsub2(a_val, x3)), vmul(w, d3)));
            p.* = .{ .x = x3, .y = y3, .z = vmul(z_t, d) };
        }

        fn step_last(p: *VecJac, sx: VecF, sy: VecF, failed: *[W]bool) void {
            comptime assert(W == 4 or W == 8);
            comptime assert(bias2[8] == (@as(u32, 1) << 23) - 1);
            const z1z1 = vsq(p.z);
            const z1z1z1 = vmul(p.z, z1z1);
            const ux = vmul(sx, z1z1);
            const s2 = vmul(sy, z1z1z1);
            const h = vsub2(ux, p.x);
            check_zero(h, failed);
            const r = vdouble(vsub2(s2, p.y));
            const h2 = vsq(h);
            const i_val = vdouble(vdouble(h2));
            const j_val = vmul(h, i_val);
            const v = vmul(p.x, i_val);
            const w = vmul(vdouble(p.y), j_val);
            const d = vsub2(vadd(vadd(vdouble(v), v), j_val), vsq(r));
            check_zero(d, failed);
            const f = vsub2(vdouble(w), vmul(r, d));
            const z_t = vsub4(vsq(vadd(p.z, h)), vadd(z1z1, h2));
            const d2 = vsq(d);
            const d3 = vmul(d, d2);
            const a_val = vmul(v, d2);
            p.x = vreduce2p(vadd(vsub4(vsq(f), vdouble(a_val)), d3));
            p.z = vmul(z_t, d);
        }

        fn gather(
            s_tbl: *const [generator_count]Affine29,
            idxs: [W]u16,
            out_x: *VecF,
            out_y: *VecF,
        ) void {
            comptime assert(W == 4 or W == 8);
            assert(idxs[0] < generator_count);
            for (0..9) |l| {
                for (0..W) |lane| {
                    out_x[l][lane] = s_tbl[idxs[lane]].x[l];
                    out_y[l][lane] = s_tbl[idxs[lane]].y[l];
                }
            }
        }

        fn run_group(
            q: *const Affine29,
            s_tbl: *const [generator_count]Affine29,
            pairs: []const Fp,
            xs: []Fp,
            zs: []Fp,
            failed_out: []bool,
        ) void {
            assert(pairs.len == W * 2 and xs.len == W);
            assert(zs.len == W and failed_out.len == W);
            var ws: [W][51]u16 = undefined;
            for (0..W) |k| ws[k] = pack_merkle_words_51(pairs[2 * k], pairs[2 * k + 1]);

            var failed: [W]bool = @splat(false);
            var idxs: [W]u16 = undefined;
            var sx: VecF = undefined;
            var sy: VecF = undefined;

            for (0..W) |k| idxs[k] = ws[k][0];
            gather(s_tbl, idxs, &sx, &sy);
            var acc = step_z1(q, sx, sy, &failed);

            var step: usize = 1;
            while (step < 50) : (step += 1) {
                for (0..W) |k| idxs[k] = ws[k][step];
                gather(s_tbl, idxs, &sx, &sy);
                step_main(&acc, sx, sy, &failed);
            }
            for (0..W) |k| idxs[k] = ws[k][50];
            gather(s_tbl, idxs, &sx, &sy);
            step_last(&acc, sx, sy, &failed);

            for (0..W) |k| {
                var xl: [9]u32 = undefined;
                var zl: [9]u32 = undefined;
                for (0..9) |l| {
                    xl[l] = acc.x[l][k];
                    zl[l] = acc.z[l][k];
                }
                // `s29_to_fp_scaled32` yields 32*X and 32*Z; scaling X by 32 gives
                // (32^2 * X) / (32 * Z)^2 == X / Z^2, matching unscaled scalar lanes.
                xs[k] = fp_mul(s29_to_fp_scaled32(xl), fp_32);
                zs[k] = s29_to_fp_scaled32(zl);
                failed_out[k] = failed[k];
            }
        }
    };
}

// ============================================================================
// Public Sinsemilla API (Zcash Protocol Spec §5.4.1.9 & §5.4.1.3)
// ============================================================================

/// Returns the precomputed Sinsemilla S[0..1024] affine generator table (zero heap, `.rodata`).
pub fn generators() *const [generator_count]pallas.Affine {
    assert(!table.s_affine[0].is_identity());
    assert(!table.s_affine[generator_count - 1].is_identity());
    return &table.s_affine;
}

/// Sinsemilla hash domain holding the initial accumulator Q(D) (§5.4.1.9).
pub const Domain = struct {
    q: pallas.Point,

    pub fn init(domain: []const u8) Error!Domain {
        const q = try pallas.hash_to_curve(q_personalization, domain);
        assert(!q.is_identity());
        assert(q.eql(q));
        return .{ .q = q };
    }

    pub fn from_q(q: pallas.Point) Domain {
        assert(!q.is_identity());
        assert(q.eql(q));
        return .{ .q = q };
    }

    /// SinsemillaHashToPoint over pre-decoded 10-bit words (§5.4.1.9).
    /// Returns null on incomplete-addition failure (⊥).
    pub fn hash_words_to_point(self: Domain, words: []const u16) Error!?pallas.Point {
        if (words.len > max_words) {
            return error.MessageTooLong;
        }
        const count: u32 = @intCast(words.len);
        assert(count <= max_words);
        assert(!self.q.is_identity());

        const s_tbl = &table.s_xy;
        var acc = Jac{ .x = self.q.x, .y = self.q.y, .z = self.q.z };
        var i: u32 = 0;
        while (i < count) : (i += 1) {
            const word = words[i];
            if (word >= generator_count) {
                return error.InvalidWord;
            }
            if (!scalar_co_z_step(&acc, &s_tbl[word])) return null;
        }
        const out = pallas.Point{ .x = acc.x, .y = acc.y, .z = acc.z };
        assert(!out.is_identity());
        return out;
    }

    /// SinsemillaHash over pre-decoded 10-bit words (§5.4.1.9).
    /// Returns null on incomplete-addition failure (⊥).
    pub fn hash_words(self: Domain, words: []const u16) Error!?Fp {
        if (words.len > max_words) return error.MessageTooLong;
        assert(!self.q.is_identity());
        if (words.len == 0) {
            const z_inv = fp_invert(self.q.z).?;
            return fp_mul(self.q.x, fp_mul(z_inv, z_inv));
        }
        const s_tbl = &table.s_xy;
        var acc = Jac{ .x = self.q.x, .y = self.q.y, .z = self.q.z };
        const last_idx: usize = words.len - 1;
        var i: usize = 0;
        while (i < last_idx) : (i += 1) {
            const word = words[i];
            if (word >= generator_count) return error.InvalidWord;
            if (!scalar_co_z_step(&acc, &s_tbl[word])) return null;
        }
        const last_word = words[last_idx];
        if (last_word >= generator_count) return error.InvalidWord;
        if (!scalar_co_z_step_last_x(&acc, &s_tbl[last_word])) return null;
        assert(!fp_is_zero(acc.z));
        const z_inv = fp_invert(acc.z).?;
        return fp_mul(acc.x, fp_mul(z_inv, z_inv));
    }

    /// SinsemillaHashToPoint over little-endian bit string with zero-padding to 10-bit words.
    pub fn hash_bits_to_point(
        self: Domain,
        bit_bytes: []const u8,
        bit_len: u32,
    ) Error!?pallas.Point {
        if (bit_len > max_bits) {
            return error.MessageTooLong;
        }
        const min_bytes: u32 = (bit_len + 7) / 8;
        if (bit_bytes.len < min_bytes) {
            return error.BitLengthMismatch;
        }
        assert(bit_len <= max_bits);

        const word_count: u32 = (bit_len + word_bits - 1) / word_bits;
        var words: [max_words]u16 = undefined;
        var w_idx: u32 = 0;
        while (w_idx < word_count) : (w_idx += 1) {
            var word: u16 = 0;
            var bit_in_word: u32 = 0;
            while (bit_in_word < word_bits) : (bit_in_word += 1) {
                const bit_pos: u32 = w_idx * word_bits + bit_in_word;
                if (bit_pos >= bit_len) break;
                const byte = bit_bytes[bit_pos >> 3];
                const bit: u16 = (byte >> @intCast(bit_pos & 7)) & 1;
                word |= bit << @intCast(bit_in_word);
            }
            words[w_idx] = word;
        }
        assert(word_count <= max_words);
        return self.hash_words_to_point(words[0..word_count]);
    }

    /// SinsemillaHash over little-endian bit string (§5.4.1.9).
    pub fn hash_bits(self: Domain, bit_bytes: []const u8, bit_len: u32) Error!?Fp {
        assert(!self.q.is_identity());
        const point = (try self.hash_bits_to_point(bit_bytes, bit_len)) orelse return null;
        assert(!point.is_identity());
        const z_inv = fp_invert(point.z).?;
        return fp_mul(point.x, fp_mul(z_inv, z_inv));
    }
};

/// Unpacks the 51 non-level 10-bit words of `left || right` directly from canonical `Fp` limbs.
inline fn pack_merkle_words_51(left: Fp, right: Fp) [merkle_crh_words - 1]u16 {
    comptime assert(merkle_crh_words == 52);
    const l = to_u256(fp_to_limbs(left));
    const r = to_u256(fp_to_limbs(right));
    var words: [merkle_crh_words - 1]u16 = undefined;
    inline for (0..25) |i| {
        words[i] = @intCast((l >> (i * 10)) & word_mask);
    }
    const l_tail: u16 = @intCast((l >> 250) & 0x1f);
    const r_head: u16 = @intCast(r & 0x1f);
    words[25] = l_tail | (r_head << 5);
    inline for (0..25) |j| {
        words[26 + j] = @intCast((r >> (5 + j * 10)) & word_mask);
    }
    return words;
}

/// Packs MerkleCRH^Orchard input `I2LEBSP_10(level) || left || right` into 52 10-bit words.
/// `level` is 0 at the leaf-combining layer (layer 31) through 31 at the root (layer 0).
pub fn pack_merkle_words(level: u8, left: Fp, right: Fp) [merkle_crh_words]u16 {
    assert(level < merkle_depth);
    var words: [merkle_crh_words]u16 = undefined;
    words[0] = level;
    const tail = pack_merkle_words_51(left, right);
    words[1..merkle_crh_words].* = tail;
    assert(words[26] < generator_count);
    return words;
}

/// MerkleCRH^Orchard (shared by Orchard and Ironwood note commitment trees, §5.4.1.3).
/// `level` is 0 when combining leaves up to 31 when computing the tree root.
/// Maps Sinsemilla failure (⊥) to 0 per specification.
pub fn merkle_crh(level: u8, left: Fp, right: Fp) Fp {
    assert(level < merkle_depth);
    var x: Fp = undefined;
    var z: Fp = undefined;
    if (!scalar_merkle_xz(level, left, right, &x, &z)) {
        return Fp.zero;
    }
    assert(!fp_is_zero(z));
    const z_inv = fp_invert(z).?;
    return fp_mul(x, fp_sq(z_inv));
}

/// Evaluates up to 32 MerkleCRH^Orchard hashes at `level` over adjacent pairs
/// `(pairs[2*i], pairs[2*i + 1])`, using 8-wide / 4-wide SIMD radix-2^29 Co-Z Jacobian
/// arithmetic and a single shared field inversion for affine x extraction.
pub fn merkle_crh_batch(level: u8, pairs: []const Fp, out: []Fp) void {
    assert(level < merkle_depth);
    assert(out.len > 0 and out.len <= 32);
    assert(pairs.len == out.len * 2);

    const n = out.len;
    const s_r29 = &table.s_r29;
    const q_r29 = &table.q_level_r29[level];

    var xs: [32]Fp = undefined;
    var zs: [32]Fp = undefined;
    var failed: [32]bool = @splat(false);

    var pos: usize = 0;
    while (pos + 8 <= n) : (pos += 8) {
        VecKernel(8).run_group(
            q_r29,
            s_r29,
            pairs[2 * pos .. 2 * (pos + 8)],
            xs[pos .. pos + 8],
            zs[pos .. pos + 8],
            failed[pos .. pos + 8],
        );
    }
    while (pos + 4 <= n) : (pos += 4) {
        VecKernel(4).run_group(
            q_r29,
            s_r29,
            pairs[2 * pos .. 2 * (pos + 4)],
            xs[pos .. pos + 4],
            zs[pos .. pos + 4],
            failed[pos .. pos + 4],
        );
    }
    while (pos < n) : (pos += 1) {
        if (!scalar_merkle_xz(level, pairs[2 * pos], pairs[2 * pos + 1], &xs[pos], &zs[pos])) {
            failed[pos] = true;
            xs[pos] = Fp.zero;
            zs[pos] = Fp.zero;
        }
    }

    var prefix: [32]Fp = undefined;
    var acc = Fp.one;
    for (0..n) |i| {
        prefix[i] = acc;
        if (!failed[i]) acc = fp_mul(acc, zs[i]);
    }
    var inv = fp_invert(acc).?;
    var i: usize = n;
    while (i > 0) {
        i -= 1;
        if (failed[i]) {
            out[i] = Fp.zero;
            continue;
        }
        const z_inv = fp_mul(prefix[i], inv);
        inv = fp_mul(inv, zs[i]);
        out[i] = fp_mul(xs[i], fp_sq(z_inv));
    }
    assert(inv.eql(Fp.one));
}

/// Checked byte-level wrapper around `merkle_crh` rejecting non-canonical field bytes.
pub fn merkle_crh_bytes(level: u8, left: [32]u8, right: [32]u8) Error![32]u8 {
    if (level >= merkle_depth) {
        return error.InvalidLevel;
    }
    const left_fp = try Fp.from_bytes(left);
    const right_fp = try Fp.from_bytes(right);
    assert(level < merkle_depth);
    const out = merkle_crh(level, left_fp, right_fp).to_bytes();
    assert((out[31] & 0x80) == 0);
    return out;
}

comptime {
    assert(word_bits == 10);
    assert(generator_count == 1024);
    assert(max_words == 253);
    assert(10 + 2 * 255 == merkle_crh_words * word_bits);
    assert(!merkle_crh_q.is_identity());
}

// ============================================================================
// Tests (Sinsemilla tables, arithmetic, SIMD parity, ⊥ handling, vectors)
// ============================================================================

test "Sinsemilla Q, S[0..1024], and Q_level[0..32] match live GroupHash_P" {
    const testing = std.testing;

    const domain = try Domain.init(merkle_crh_domain);
    try testing.expect(domain.q.to_affine().eql(merkle_crh_q));

    const gens = generators();
    const s0_expected = pallas.Affine{
        .x = Fp.from_u256_comptime(
            0x0db5218be6881f0f1431d4ea7d4afc7b29a05bafbede62b55a91eb912044ea5f,
        ),
        .y = Fp.from_u256_comptime(
            0x2f0f40c2f152a01c9caf66298493d5d0944a041c2e65ba0117c24f76bf8e6483,
        ),
        .infinity = false,
    };
    try testing.expect(gens[0].eql(s0_expected));

    // Exhaustively verify all 1,024 precomputed S generators against live hash_to_curve_batch_u32.
    var live_s: [generator_count]pallas.Affine = undefined;
    try pallas.hash_to_curve_batch_u32(s_personalization, &live_s);
    for (0..generator_count) |idx| {
        try testing.expect(gens[idx].eql(live_s[idx]));
        try testing.expect(table.s_xy[idx].x.eql(live_s[idx].x));
        try testing.expect(table.s_xy[idx].y.eql(live_s[idx].y));
        try testing.expect(s29_to_fp_scaled32(table.s_r29[idx].x).eql(live_s[idx].x.mul(fp_32)));
        try testing.expect(s29_to_fp_scaled32(table.s_r29[idx].y).eql(live_s[idx].y.mul(fp_32)));
    }

    // Exhaustively verify all 32 precomputed Q_level accumulators against pallas reference.
    const q0 = merkle_crh_q.to_point();
    for (0..merkle_depth) |lvl| {
        const ref_q = q0.double_and_add_incomplete(live_s[lvl]).?.to_affine();
        try testing.expect(table.q_level_xy[lvl].x.eql(ref_q.x));
        try testing.expect(table.q_level_xy[lvl].y.eql(ref_q.y));
        try testing.expect(s29_to_fp_scaled32(table.q_level_r29[lvl].x).eql(ref_q.x.mul(fp_32)));
        try testing.expect(s29_to_fp_scaled32(table.q_level_r29[lvl].y).eql(ref_q.y.mul(fp_32)));
    }
}

test "Pasta Fp fast mul, invert, and radix-2^29 SIMD match pallas.Fp" {
    const testing = std.testing;
    var prng = std.Random.DefaultPrng.init(0x51a5_e011_a000_0001);
    const rng = prng.random();

    const edges = [_]Fp{
        Fp.zero,
        Fp.one,
        Fp.zero.sub(Fp.one),
        Fp.from_u64(2),
        Fp.from_u64(32),
        merkle_crh_q.x,
        merkle_crh_q.y,
    };

    for (edges) |a| {
        try testing.expectEqual(a.invert() == null, fp_invert(a) == null);
        if (a.invert()) |ref_inv| {
            try testing.expect(fp_invert(a).?.eql(ref_inv));
        }
        try testing.expect(fp_sq(a).eql(a.square()));
        try testing.expectEqualSlices(u64, &a.to_limbs(), &fp_to_limbs(a));
        for (edges) |b| {
            try testing.expect(fp_add(a, b).eql(a.add(b)));
            try testing.expect(fp_sub(a, b).eql(a.sub(b)));
            try testing.expect(fp_mul(a, b).eql(a.mul(b)));
        }
    }

    for (0..256) |_| {
        var b1: [64]u8 = undefined;
        var b2: [64]u8 = undefined;
        rng.bytes(&b1);
        rng.bytes(&b2);
        const a = Fp.from_bytes_wide(b1);
        const b = Fp.from_bytes_wide(b2);
        try testing.expect(fp_add(a, b).eql(a.add(b)));
        try testing.expect(fp_sub(a, b).eql(a.sub(b)));
        try testing.expect(fp_mul(a, b).eql(a.mul(b)));
        try testing.expect(fp_sq(a).eql(a.square()));
        try testing.expect(fp_invert(a).?.eql(a.invert().?));
        try testing.expect(fp_sq(a).eql(a.square()));
        try testing.expectEqualSlices(u64, &a.to_limbs(), &fp_to_limbs(a));
    }
}

test "pack_merkle_words matches bit-level MerkleCRH message layout" {
    const testing = std.testing;

    const edges = [_]Fp{
        Fp.zero,
        Fp.one,
        Fp.from_u64(2),
        Fp.zero.sub(Fp.one),
        Fp.from_u64(std.math.maxInt(u64)),
        Fp.from_bytes_wide([_]u8{0x55} ** 64),
        Fp.from_bytes_wide([_]u8{0xaa} ** 64),
    };

    const domain = Domain.from_q(merkle_crh_q.to_point());
    for ([_]u8{ 0, 1, 15, 31 }) |level| {
        for (edges) |left| {
            for (edges) |right| {
                const words = pack_merkle_words(level, left, right);
                var bit_buf = [_]u8{0} ** 65;
                const left_b = left.to_bytes();
                const right_b = right.to_bytes();
                var pos: u32 = 0;
                while (pos < 10) : (pos += 1) {
                    const bit: u8 = @intCast((@as(u16, level) >> @intCast(pos)) & 1);
                    bit_buf[pos >> 3] |= bit << @intCast(pos & 7);
                }
                var bi: u32 = 0;
                while (bi < 255) : (bi += 1) {
                    const lb: u8 = (left_b[bi >> 3] >> @intCast(bi & 7)) & 1;
                    const lp: u32 = 10 + bi;
                    bit_buf[lp >> 3] |= lb << @intCast(lp & 7);
                    const rb: u8 = (right_b[bi >> 3] >> @intCast(bi & 7)) & 1;
                    const rp: u32 = 265 + bi;
                    bit_buf[rp >> 3] |= rb << @intCast(rp & 7);
                }
                const by_words = (try domain.hash_words(&words)).?;
                const by_bits = (try domain.hash_bits(&bit_buf, 520)).?;
                const by_crh = merkle_crh(level, left, right);
                try testing.expect(by_words.eql(by_bits));
                try testing.expect(by_words.eql(by_crh));
            }
        }
    }
}

test "merkle_crh_batch matches reference double_and_add_incomplete for all batch sizes 1..32" {
    const testing = std.testing;
    var prng = std.Random.DefaultPrng.init(0x7c0de_ba7c_4001);
    const rng = prng.random();

    var pairs: [64]Fp = undefined;
    for (0..64) |i| {
        var wide: [64]u8 = undefined;
        rng.bytes(&wide);
        pairs[i] = Fp.from_bytes_wide(wide);
    }

    const gens = generators();
    for (1..33) |bs| {
        const level: u8 = @intCast((bs * 7) & 31);
        var batch_out: [32]Fp = undefined;
        merkle_crh_batch(level, pairs[0 .. 2 * bs], batch_out[0..bs]);
        for (0..bs) |k| {
            const words = pack_merkle_words(level, pairs[2 * k], pairs[2 * k + 1]);
            var ref_pt = merkle_crh_q.to_point();
            for (words) |w| {
                ref_pt = ref_pt.double_and_add_incomplete(gens[w]).?;
            }
            const ref_x = ref_pt.to_x();
            try testing.expect(batch_out[k].eql(ref_x));
            try testing.expect(merkle_crh(level, pairs[2 * k], pairs[2 * k + 1]).eql(ref_x));
        }
    }
}

test "SIMD VecKernel(8) and VecKernel(4) detect both ⊥ incomplete-addition cases per lane" {
    const testing = std.testing;
    const gens = generators();

    // Case 1 (h == 0): Q == S[0] with first word 0 fails on step 1.
    // Case 2 (h == 0): Q == -S[1] with first word 1 fails on step 1.
    // Case 3 (d == 0): 2*Q == -S[2] (so Q = (-S[2]) / 2) with first word 2 fails on second add.
    const inv2_fq = pallas.Fq.from_u64(2).invert().?;
    const q_case3 = gens[2].neg().to_point().mul(inv2_fq).to_affine();
    try testing.expect(q_case3.to_point().double_and_add_incomplete(gens[2]) == null);
    try testing.expect((try Domain.from_q(q_case3.to_point()).hash_words(&[_]u16{2})) == null);
    try testing.expect(
        (try Domain.from_q(gens[1].neg().to_point()).hash_words(&[_]u16{1})) == null,
    );

    // Also test VecKernel(8) directly with Q == S[0]: lanes whose word[0] == 0 must fail (⊥)
    // while neighboring lanes with word[0] != 0 must compute exact non-⊥ results!
    const q_collide = table.s_r29[0];
    const s_r29 = &table.s_r29;
    var pairs: [16]Fp = undefined;
    for (0..8) |lane| {
        // Choose left so word[0] (bits 0..9 of left) is 0 on lanes 0, 3, 7 and nonzero otherwise.
        const w0: u64 = if (lane == 0 or lane == 3 or lane == 7) 0 else @as(u64, lane + 1);
        pairs[2 * lane] = Fp.from_u64(w0 | (@as(u64, lane + 5) << 12));
        pairs[2 * lane + 1] = Fp.from_u64(100 + lane);
    }
    var xs: [8]Fp = undefined;
    var zs: [8]Fp = undefined;
    var failed: [8]bool = undefined;
    VecKernel(8).run_group(&q_collide, s_r29, &pairs, &xs, &zs, &failed);

    for (0..8) |lane| {
        const expect_fail = (lane == 0 or lane == 3 or lane == 7);
        try testing.expectEqual(expect_fail, failed[lane]);
        if (!expect_fail) {
            const ws = pack_merkle_words_51(pairs[2 * lane], pairs[2 * lane + 1]);
            var ref_pt = gens[0].to_point();
            for (ws) |w| ref_pt = ref_pt.double_and_add_incomplete(gens[w]).?;
            const z_inv = fp_invert(zs[lane]).?;
            const got_x = fp_mul(xs[lane], fp_sq(z_inv));
            try testing.expect(got_x.eql(ref_pt.to_x()));
        }
    }

    // Test VecKernel(4) on d == 0 case (2*Q == -S[2]): lanes with word[0] == 2 must fail (⊥)
    // while neighboring lanes compute exact non-⊥ results.
    const q_d_r29 = Affine29{
        .x = blk: {
            var v = to_u256(q_case3.x.mul(fp_32).limbs);
            var out: [9]u32 = undefined;
            inline for (0..9) |i| {
                out[i] = @intCast(v & mask29_u64);
                v >>= 29;
            }
            break :blk out;
        },
        .y = blk: {
            var v = to_u256(q_case3.y.mul(fp_32).limbs);
            var out: [9]u32 = undefined;
            inline for (0..9) |i| {
                out[i] = @intCast(v & mask29_u64);
                v >>= 29;
            }
            break :blk out;
        },
    };
    var pairs4: [8]Fp = undefined;
    for (0..4) |lane| {
        const w0: u64 = if (lane == 1 or lane == 2) 2 else @as(u64, lane + 5);
        pairs4[2 * lane] = Fp.from_u64(w0 | (@as(u64, lane + 9) << 12));
        pairs4[2 * lane + 1] = Fp.from_u64(200 + lane);
    }
    var xs4: [4]Fp = undefined;
    var zs4: [4]Fp = undefined;
    var failed4: [4]bool = undefined;
    VecKernel(4).run_group(&q_d_r29, s_r29, &pairs4, &xs4, &zs4, &failed4);
    for (0..4) |lane| {
        const expect_fail = (lane == 1 or lane == 2);
        try testing.expectEqual(expect_fail, failed4[lane]);
        if (!expect_fail) {
            const ws = pack_merkle_words_51(pairs4[2 * lane], pairs4[2 * lane + 1]);
            var ref_pt = q_case3.to_point();
            for (ws) |w| ref_pt = ref_pt.double_and_add_incomplete(gens[w]).?;
            const z_inv = fp_invert(zs4[lane]).?;
            const got_x = fp_mul(xs4[lane], fp_sq(z_inv));
            try testing.expect(got_x.eql(ref_pt.to_x()));
        }
    }
}

test "upstream vector: Orchard empty roots levels 0..32 via MerkleCRH" {
    const testing = std.testing;

    const expected_level_1 = [32]u8{
        0xd1, 0xab, 0x25, 0x07, 0xc8, 0x09, 0xc2, 0x71,
        0x3c, 0x00, 0x0f, 0x52, 0x5e, 0x9f, 0xbd, 0xcb,
        0x06, 0xc9, 0x58, 0x38, 0x4e, 0x51, 0xb9, 0xcc,
        0x7f, 0x79, 0x2d, 0xde, 0x6c, 0x97, 0xf4, 0x11,
    };
    const expected_level_2 = [32]u8{
        0xc7, 0x41, 0x3f, 0x46, 0x14, 0xcd, 0x64, 0x04,
        0x3a, 0xbb, 0xab, 0x7c, 0xc1, 0x09, 0x5c, 0x9b,
        0xb1, 0x04, 0x23, 0x1c, 0xea, 0x89, 0xe2, 0xc3,
        0xe0, 0xdf, 0x83, 0x76, 0x95, 0x56, 0xd0, 0x30,
    };
    const expected_level_32 = [32]u8{
        0xae, 0x29, 0x35, 0xf1, 0xdf, 0xd8, 0xa2, 0x4a,
        0xed, 0x7c, 0x70, 0xdf, 0x7d, 0xe3, 0xa6, 0x68,
        0xeb, 0x7a, 0x49, 0xb1, 0x31, 0x98, 0x80, 0xdd,
        0xe2, 0xbb, 0xd9, 0x03, 0x1a, 0xe5, 0xd8, 0x2f,
    };

    var cur = Fp.from_u64(2);
    var level: u8 = 0;
    while (level < merkle_depth) : (level += 1) {
        cur = merkle_crh(level, cur, cur);
        if (level == 0) {
            try testing.expectEqualSlices(u8, &expected_level_1, &cur.to_bytes());
        } else if (level == 1) {
            try testing.expectEqualSlices(u8, &expected_level_2, &cur.to_bytes());
        }
    }
    try testing.expectEqualSlices(u8, &expected_level_32, &cur.to_bytes());
}

test "Sinsemilla error bounds, empty message, and incomplete-addition failure" {
    const testing = std.testing;
    const domain = Domain.from_q(merkle_crh_q.to_point());

    // Empty message returns Q unmodified.
    const empty_pt = (try domain.hash_words_to_point(&.{})).?;
    try testing.expect(empty_pt.to_affine().eql(merkle_crh_q));
    const empty_bits = (try domain.hash_bits(&.{}, 0)).?;
    try testing.expect(empty_bits.eql(merkle_crh_q.x));

    // Invalid word >= 1024 rejected.
    try testing.expectError(error.InvalidWord, domain.hash_words(&[_]u16{1024}));

    // Oversized message > 253 words or > 2530 bits rejected.
    const too_many_words = [_]u16{0} ** (max_words + 1);
    try testing.expectError(error.MessageTooLong, domain.hash_words(&too_many_words));
    const bit_buf = [_]u8{0} ** 318;
    try testing.expectError(error.MessageTooLong, domain.hash_bits(&bit_buf, max_bits + 1));
    try testing.expectError(error.BitLengthMismatch, domain.hash_bits(bit_buf[0..1], 9));

    // Incomplete addition fails (returns null) when Q == S[0] and message word is 0.
    const s0 = generators()[0];
    const colliding = Domain.from_q(s0.to_point());
    try testing.expect((try colliding.hash_words(&[_]u16{0})) == null);
    try testing.expect((try colliding.hash_words_to_point(&[_]u16{0})) == null);

    // merkle_crh_bytes rejects invalid level >= 32 and non-canonical field elements.
    const zero_bytes = [_]u8{0} ** 32;
    const bad_fp = [_]u8{0xff} ** 32;
    try testing.expectError(error.InvalidLevel, merkle_crh_bytes(32, zero_bytes, zero_bytes));
    try testing.expectError(
        error.NonCanonicalFieldElement,
        merkle_crh_bytes(0, bad_fp, zero_bytes),
    );
    try testing.expectError(
        error.NonCanonicalFieldElement,
        merkle_crh_bytes(0, zero_bytes, bad_fp),
    );
}
