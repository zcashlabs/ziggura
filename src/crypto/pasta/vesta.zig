//! Vesta elliptic curve group operations and bounded multi-scalar multiplication (MSM).
//!
//! Vesta is the dual curve of Pallas in the Pasta 2-cycle:
//! - Curve equation: y^2 = x^3 + 5 (a = 0, b = 5) over base field Fq.
//! - Prime order: p = |Fp| (cofactor h = 1).
//! - Standard generator: (-1, 2) = (q - 1, 2).
//! - Canonical compressed encoding: 32-byte little-endian x with y parity in bit 255;
//!   all-zero bytes represent identity (no affine point exists with x = 0).
//!
//! References and attribution:
//! - Curve parameters and encoding rules: Zcash Protocol Specification §5.4.9.6
//!   (Electric Coin Company, CC-BY-SA-4.0 / Zcash ZIPs MIT).
//! - Jacobian projective formulas for a = 0 (`dbl-2009-l`, `add-2007-bl`, `madd-2007-bl`):
//!   Explicit-Formulas Database (Daniel J. Bernstein and Tanja Lange, hyperelliptic.org/EFD).
//! - Signed-window bucket MSM: variable-time Pippenger method for public verifier inputs.
//!
//! All operations execute in bounded stack memory with zero heap allocation and no I/O.

const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("pallas.zig");

/// Vesta scalar field F_p (order of the Vesta group, Zcash Protocol Spec §5.4.9.6).
pub const Fp = pallas.Fp;

/// Vesta base field F_q (coordinate field of Vesta points, Zcash Protocol Spec §5.4.9.6).
pub const Fq = pallas.Fq;

/// Vesta curve constant b = 5 in y^2 = x^3 + 5 (§5.4.9.6).
pub const curve_b: Fq = Fq.from_u256_comptime(5);

/// Maximum number of point-scalar terms supported by `msm`.
pub const msm_terms_max: u32 = 65536;

/// Explicit fail-closed error set for Vesta point decoding and MSM validation.
pub const Error = error{
    NonCanonicalPoint,
    PointNotOnCurve,
    LengthMismatch,
    TooManyTerms,
};

const scalar_bit_len: u32 = 255;
const msm_direct_terms_max: u32 = 8;
const msm_small_terms_max: u32 = 64;
const msm_medium_terms_max: u32 = 512;
const msm_large_terms_max: u32 = 4096;

comptime {
    assert(Fp.modulus_u256 == pallas.fp_modulus);
    assert(Fq.modulus_u256 == pallas.fq_modulus);
    assert(Fp.modulus_u256 > (@as(u256, 1) << (scalar_bit_len - 1)));
    assert(Fp.modulus_u256 < (@as(u256, 1) << scalar_bit_len));
    assert(Fq.modulus_u256 > (@as(u256, 1) << (scalar_bit_len - 1)));
    assert(Fq.modulus_u256 < (@as(u256, 1) << scalar_bit_len));
    assert(msm_terms_max == 65536);
    assert(msm_direct_terms_max < msm_small_terms_max);
    assert(msm_small_terms_max < msm_medium_terms_max);
    assert(msm_medium_terms_max < msm_large_terms_max);
    assert(msm_large_terms_max < msm_terms_max);
    assert(Point.identity.is_valid());
    assert(Point.generator.is_valid());
    assert(!Point.generator.is_identity());
}

/// Vesta curve point in Jacobian projective coordinates (x / z^2, y / z^3),
/// with canonical identity representation (0, 1, 0).
pub const Point = struct {
    x: Fq,
    y: Fq,
    z: Fq,

    /// Canonical additive identity (point at infinity).
    pub const identity: Point = .{
        .x = Fq.zero,
        .y = Fq.one,
        .z = Fq.zero,
    };

    /// Standard Vesta generator (-1, 2) (Zcash Protocol Spec §5.4.9.6).
    pub const generator: Point = .{
        .x = Fq.from_u256_comptime(pallas.fq_modulus - 1),
        .y = Fq.from_u256_comptime(2),
        .z = Fq.one,
    };

    fn is_valid(self: Point) bool {
        if (self.z.is_zero()) {
            return self.x.is_zero() and self.y.eql(Fq.one);
        }
        const z2 = self.z.square();
        const z6 = z2.square().mul(z2);
        const lhs = self.y.square();
        const rhs = self.x.square().mul(self.x).add(curve_b.mul(z6));
        return lhs.eql(rhs);
    }

    /// Returns true if `self` is the additive identity.
    pub fn is_identity(self: Point) bool {
        assert(self.is_valid());
        const zero_z = self.z.is_zero();
        if (zero_z) assert(self.x.is_zero());
        return zero_z;
    }

    /// Constructs a normalized Vesta point from affine coordinates (x, y).
    pub fn from_xy(x: Fq, y: Fq) Error!Point {
        const lhs = y.square();
        const rhs = x.square().mul(x).add(curve_b);
        if (!lhs.eql(rhs)) {
            return error.PointNotOnCurve;
        }
        const point = Point{ .x = x, .y = y, .z = Fq.one };
        assert(point.is_valid());
        assert(!point.is_identity());
        return point;
    }

    /// Returns affine coordinates `{ x, y }` for non-identity points, or `null` for identity.
    pub fn coordinates(self: Point) ?[2]Fq {
        assert(self.is_valid());
        if (self.z.is_zero()) {
            return null;
        }
        if (self.z.eql(Fq.one)) {
            assert(self.y.square().eql(self.x.square().mul(self.x).add(curve_b)));
            return .{ self.x, self.y };
        }
        const z_inv = self.z.invert().?;
        const z_inv_sq = z_inv.square();
        const z_inv_cu = z_inv_sq.mul(z_inv);
        const ax = self.x.mul(z_inv_sq);
        const ay = self.y.mul(z_inv_cu);
        assert(ay.square().eql(ax.square().mul(ax).add(curve_b)));
        return .{ ax, ay };
    }

    /// Decodes a canonical 32-byte compressed Vesta point per Zcash Protocol Spec §5.4.9.6.
    pub fn from_bytes(bytes: [32]u8) Error!Point {
        const sign_bit: u8 = bytes[31] >> 7;
        var x_bytes = bytes;
        x_bytes[31] &= 0x7f;

        var or_all: u8 = 0;
        var byte_index: u32 = 0;
        while (byte_index < 32) : (byte_index += 1) {
            or_all |= x_bytes[byte_index];
        }
        if (or_all == 0) {
            // Identity is encoded as 32 zero bytes; setting bit 255 is non-canonical.
            if (sign_bit != 0) {
                return error.NonCanonicalPoint;
            }
            assert(identity.is_valid());
            return identity;
        }

        const x = Fq.from_bytes(x_bytes) catch return error.NonCanonicalPoint;
        assert(!x.is_zero());

        const rhs = x.square().mul(x).add(curve_b);
        const y_root = rhs.sqrt() orelse return error.PointNotOnCurve;
        const want_odd = (sign_bit == 1);
        const y = if (y_root.is_odd() == want_odd) y_root else y_root.neg();
        // Guard against y == 0 with odd sign bit (impossible on Vesta, kept for defense in depth).
        if (y.is_odd() != want_odd) {
            return error.NonCanonicalPoint;
        }

        const point = Point{ .x = x, .y = y, .z = Fq.one };
        assert(point.is_valid());
        assert(std.mem.eql(u8, &point.to_bytes(), &bytes));
        return point;
    }

    /// Encodes `self` into its canonical 32-byte compressed representation (§5.4.9.6).
    pub fn to_bytes(self: Point) [32]u8 {
        assert(self.is_valid());
        const coords = self.coordinates() orelse return [_]u8{0} ** 32;
        var out = coords[0].to_bytes();
        assert((out[31] & 0x80) == 0);
        if (coords[1].is_odd()) {
            out[31] |= 0x80;
        }
        return out;
    }

    /// Compares two projective points for equality without field inversion.
    pub fn eql(self: Point, other: Point) bool {
        assert(self.is_valid());
        assert(other.is_valid());
        if (self.z.is_zero() or other.z.is_zero()) {
            return self.z.is_zero() and other.z.is_zero();
        }
        const z1_sq = self.z.square();
        const z2_sq = other.z.square();
        const x1_scaled = self.x.mul(z2_sq);
        const x2_scaled = other.x.mul(z1_sq);
        const y1_scaled = self.y.mul(z2_sq.mul(other.z));
        const y2_scaled = other.y.mul(z1_sq.mul(self.z));
        return x1_scaled.eql(x2_scaled) and y1_scaled.eql(y2_scaled);
    }

    /// Returns the additive inverse `-self`.
    pub fn neg(self: Point) Point {
        assert(self.is_valid());
        if (self.z.is_zero()) {
            return identity;
        }
        const res = Point{ .x = self.x, .y = self.y.neg(), .z = self.z };
        assert(res.is_valid());
        return res;
    }

    /// Computes `2 * self` using Jacobian doubling (EFD `dbl-2009-l` for a = 0).
    pub fn double(self: Point) Point {
        assert(self.is_valid());
        const res = self.double_unchecked();
        assert(res.is_valid());
        return res;
    }

    fn double_unchecked(self: Point) Point {
        if (self.z.is_zero()) {
            assert(self.x.is_zero());
            return identity;
        }
        if (self.y.is_zero()) {
            return identity;
        }
        const a = self.x.square();
        const b = self.y.square();
        const c = b.square();
        const x_plus_b_sq = self.x.add(b).square();
        const d = x_plus_b_sq.sub(a).sub(c).double();
        const e = a.double().add(a);
        const f = e.square();
        const x3 = f.sub(d.double());
        const eight_c = c.double().double().double();
        const y3 = e.mul(d.sub(x3)).sub(eight_c);
        const z3 = self.y.mul(self.z).double();

        const res = Point{ .x = x3, .y = y3, .z = z3 };
        assert(!res.z.is_zero());
        return res;
    }

    /// Adds a normalized affine point `(other_x, other_y)` to `self` (EFD `madd-2007-bl`).
    fn add_affine_unchecked(self: Point, other_x: Fq, other_y: Fq) Point {
        if (self.z.is_zero()) {
            assert(self.x.is_zero());
            return Point{ .x = other_x, .y = other_y, .z = Fq.one };
        }

        const z1z1 = self.z.square();
        const x2_scaled = other_x.mul(z1z1);
        const y2_scaled = other_y.mul(self.z).mul(z1z1);

        if (self.x.eql(x2_scaled)) {
            if (self.y.eql(y2_scaled)) {
                return self.double_unchecked();
            }
            return identity;
        }

        const h = x2_scaled.sub(self.x);
        const hh = h.square();
        const i = hh.double().double();
        const j = h.mul(i);
        const r = y2_scaled.sub(self.y).double();
        const v = self.x.mul(i);
        const x3 = r.square().sub(j).sub(v.double());
        const y3 = r.mul(v.sub(x3)).sub(self.y.mul(j).double());
        const z3 = self.z.add(h).square().sub(z1z1).sub(hh);

        const res = Point{ .x = x3, .y = y3, .z = z3 };
        assert(!res.z.is_zero());
        return res;
    }

    fn add_unchecked(self: Point, other: Point) Point {
        if (self.z.is_zero()) {
            assert(self.x.is_zero());
            return other;
        }
        if (other.z.is_zero()) {
            assert(other.x.is_zero());
            return self;
        }
        if (other.z.eql(Fq.one)) return self.add_affine_unchecked(other.x, other.y);
        if (self.z.eql(Fq.one)) return other.add_affine_unchecked(self.x, self.y);

        const z1z1 = self.z.square();
        const z2z2 = other.z.square();
        const x1_scaled = self.x.mul(z2z2);
        const x2_scaled = other.x.mul(z1z1);
        const y1_scaled = self.y.mul(other.z).mul(z2z2);
        const y2_scaled = other.y.mul(self.z).mul(z1z1);

        if (x1_scaled.eql(x2_scaled)) {
            if (y1_scaled.eql(y2_scaled)) {
                return self.double_unchecked();
            }
            return identity;
        }

        const h = x2_scaled.sub(x1_scaled);
        const i = h.double().square();
        const j = h.mul(i);
        const r = y2_scaled.sub(y1_scaled).double();
        const v = x1_scaled.mul(i);
        const x3 = r.square().sub(j).sub(v.double());
        const y3 = r.mul(v.sub(x3)).sub(y1_scaled.mul(j).double());
        const z3 = self.z.add(other.z).square().sub(z1z1).sub(z2z2).mul(h);

        const res = Point{ .x = x3, .y = y3, .z = z3 };
        assert(!res.z.is_zero());
        return res;
    }

    /// Complete Jacobian addition `self + other` (EFD `madd-2007-bl` / `add-2007-bl`).
    pub fn add(self: Point, other: Point) Point {
        assert(self.is_valid());
        assert(other.is_valid());
        const res = self.add_unchecked(other);
        assert(res.is_valid());
        return res;
    }

    /// Computes `self - other`.
    pub fn sub(self: Point, other: Point) Point {
        assert(self.is_valid());
        assert(other.is_valid());
        const res = self.add_unchecked(other.neg());
        assert(res.is_valid());
        return res;
    }

    /// Variable-time scalar multiplication `scalar * self` using signed 4-bit windows.
    pub fn mul(self: Point, scalar: Fp) Point {
        assert(self.is_valid());
        if (self.z.is_zero() or scalar.is_zero()) {
            return identity;
        }

        // Precompute table[k - 1] = k * self for k in 1..8.
        var table: [8]Point = undefined;
        table[0] = self;
        table[1] = self.double_unchecked();
        var idx: u32 = 2;
        while (idx < 8) : (idx += 1) {
            table[idx] = table[idx - 1].add_unchecked(self);
        }

        const limbs = scalar.to_limbs();
        const window_bits: u32 = 4;
        const window_count: u32 = comptime window_count_for_bits(window_bits);
        assert(window_count == 64);

        var acc = identity;
        var window: u32 = window_count;
        while (window > 0) {
            window -= 1;
            if (!acc.z.is_zero()) {
                acc = acc.double_unchecked().double_unchecked();
                acc = acc.double_unchecked().double_unchecked();
            }
            const digit = signed_window_digit(window_bits, limbs, window);
            if (digit > 0) {
                const slot: u32 = @intCast(digit - 1);
                acc = acc.add_unchecked(table[slot]);
            } else if (digit < 0) {
                const slot: u32 = @intCast((-digit) - 1);
                const negated = Point{
                    .x = table[slot].x,
                    .y = table[slot].y.neg(),
                    .z = table[slot].z,
                };
                acc = acc.add_unchecked(negated);
            }
        }

        assert(acc.is_valid());
        return acc;
    }
};

/// Computes the public multi-scalar multiplication `sum_i scalars[i] * points[i]`.
///
/// Supports `0..=65536` terms in bounded stack memory with zero heap allocation.
/// Empty slices return `Point.identity`. Rejects mismatched lengths or more than 65536 terms.
pub fn msm(points: []const Point, scalars: []const Fp) Error!Point {
    if (points.len != scalars.len) {
        return error.LengthMismatch;
    }
    if (points.len > msm_terms_max) {
        return error.TooManyTerms;
    }
    assert(points.len == scalars.len);
    assert(points.len <= msm_terms_max);

    const count: u32 = @intCast(points.len);
    if (count == 0) {
        return Point.identity;
    }
    if (count <= msm_direct_terms_max) {
        return msm_direct(points, scalars);
    }
    if (count <= msm_small_terms_max) {
        return msm_windowed(5, points, scalars);
    }
    if (count <= msm_medium_terms_max) {
        return msm_windowed(7, points, scalars);
    }
    if (count <= msm_large_terms_max) {
        return msm_windowed(9, points, scalars);
    }
    return msm_windowed(10, points, scalars);
}

fn msm_direct(points: []const Point, scalars: []const Fp) Point {
    assert(points.len == scalars.len);
    assert(points.len <= msm_direct_terms_max);

    var acc = Point.identity;
    var i: u32 = 0;
    const count: u32 = @intCast(points.len);
    while (i < count) : (i += 1) {
        assert(points[i].is_valid());
        if (!points[i].z.is_zero() and !scalars[i].is_zero()) {
            acc = acc.add(points[i].mul(scalars[i]));
        }
    }
    assert(acc.is_valid());
    return acc;
}

fn window_count_for_bits(comptime window_bits: u32) u32 {
    comptime assert(window_bits >= 4);
    comptime assert(window_bits <= 11);
    // Require window_count * window_bits >= 256 so bit 255 (always 0 for Fp) sits inside
    // the top window, guaranteeing zero carry out of the most significant window.
    const count: u32 = (scalar_bit_len + window_bits) / window_bits;
    comptime assert(count * window_bits >= scalar_bit_len + 1);
    return count;
}

fn scalar_bit(limbs: [4]u64, bit_index: u32) u1 {
    assert(bit_index < 256);
    const limb_index: u32 = bit_index >> 6;
    const shift: u6 = @intCast(bit_index & 63);
    assert(limb_index < 4);
    return @truncate(limbs[limb_index] >> shift);
}

fn extract_unsigned_window(
    comptime window_bits: u32,
    limbs: [4]u64,
    window_index: u32,
) u32 {
    comptime assert(window_bits >= 4);
    comptime assert(window_bits <= 11);

    const bit_offset: u32 = window_index * window_bits;
    if (bit_offset >= 256) {
        return 0;
    }

    const limb_index: u32 = bit_offset >> 6;
    const bit_in_limb: u32 = bit_offset & 63;
    const shift_right: u6 = @intCast(bit_in_limb);
    const mask: u64 = (@as(u64, 1) << window_bits) - 1;

    var raw: u64 = limbs[limb_index] >> shift_right;
    if (bit_in_limb + window_bits > 64) {
        if (limb_index + 1 < 4) {
            const shift_left: u6 = @intCast(64 - bit_in_limb);
            raw |= limbs[limb_index + 1] << shift_left;
        }
    }
    const chunk: u32 = @intCast(raw & mask);
    assert(chunk < (@as(u32, 1) << window_bits));
    return chunk;
}

/// Computes the Booth-style signed window digit in `[-2^(c-1), +2^(c-1)]` in O(1) time.
/// Because `limbs < p < 2^255` and `window_count * c >= 256`, the carry out of the final
/// window is identically zero and the signed digits sum exactly to `limbs`.
fn signed_window_digit(
    comptime window_bits: u32,
    limbs: [4]u64,
    window_index: u32,
) i32 {
    const window_count: u32 = comptime window_count_for_bits(window_bits);
    assert(window_index < window_count);

    const half: i32 = @as(i32, 1) << @intCast(window_bits - 1);
    const radix: i32 = half * 2;
    const current: i32 = @intCast(extract_unsigned_window(window_bits, limbs, window_index));
    const carry_in: i32 = if (window_index == 0)
        0
    else
        @as(i32, scalar_bit(limbs, window_index * window_bits - 1));
    const carry_out: i32 = if (current >= half) 1 else 0;
    if (window_index + 1 == window_count) assert(carry_out == 0);

    const digit: i32 = current + carry_in - (carry_out * radix);
    assert(digit >= -half);
    assert(digit <= half);
    return digit;
}

fn reduce_buckets(comptime bucket_count: u32, buckets: *const [bucket_count]Point) Point {
    comptime assert(bucket_count >= 1);
    var running_sum = Point.identity;
    var window_sum = Point.identity;

    var idx: u32 = bucket_count;
    while (idx > 0) {
        idx -= 1;
        if (!buckets[idx].z.is_zero()) {
            running_sum = running_sum.add_unchecked(buckets[idx]);
        }
        if (!running_sum.z.is_zero()) {
            window_sum = window_sum.add_unchecked(running_sum);
        }
    }
    assert(running_sum.is_valid());
    assert(window_sum.is_valid());
    return window_sum;
}

/// Bounded stack-only signed-window Pippenger MSM. Marked `noinline` so `msm` only
/// allocates the bucket table for the single selected window width on the stack.
noinline fn msm_windowed(
    comptime window_bits: u32,
    points: []const Point,
    scalars: []const Fp,
) Point {
    assert(points.len == scalars.len);
    assert(points.len > 0);
    assert(points.len <= msm_terms_max);

    const window_count: u32 = comptime window_count_for_bits(window_bits);
    const bucket_count: u32 = @as(u32, 1) << @intCast(window_bits - 1);
    const term_count: u32 = @intCast(points.len);

    // Control-plane check: validate every input point once before entering the hot loop.
    var check_index: u32 = 0;
    while (check_index < term_count) : (check_index += 1) {
        assert(points[check_index].is_valid());
    }

    var buckets: [bucket_count]Point = undefined;
    var acc = Point.identity;

    var window: u32 = window_count;
    while (window > 0) {
        window -= 1;
        @memset(&buckets, Point.identity);

        var term: u32 = 0;
        while (term < term_count) : (term += 1) {
            const point = points[term];
            if (point.z.is_zero() or scalars[term].is_zero()) continue;

            const digit = signed_window_digit(window_bits, scalars[term].to_limbs(), window);
            if (digit > 0) {
                const slot: u32 = @intCast(digit - 1);
                buckets[slot] = buckets[slot].add_unchecked(point);
            } else if (digit < 0) {
                const slot: u32 = @intCast((-digit) - 1);
                const negated = Point{ .x = point.x, .y = point.y.neg(), .z = point.z };
                buckets[slot] = buckets[slot].add_unchecked(negated);
            }
        }

        const window_sum = reduce_buckets(bucket_count, &buckets);
        if (!acc.z.is_zero()) {
            var dbl: u32 = 0;
            while (dbl < window_bits) : (dbl += 1) {
                acc = acc.double_unchecked();
            }
        }
        acc = acc.add_unchecked(window_sum);
    }

    assert(acc.is_valid());
    return acc;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn test_hex_to_bytes32(comptime hex: *const [64]u8) [32]u8 {
    var out: [32]u8 = undefined;
    const written = std.fmt.hexToBytes(&out, hex) catch unreachable;
    assert(written.len == 32);
    return out;
}

/// Independent naive binary double-and-add scalar multiplication for differential testing.
fn test_mul_binary(point: Point, scalar: Fp) Point {
    assert(point.is_valid());
    if (point.is_identity() or scalar.is_zero()) {
        return Point.identity;
    }
    const limbs = scalar.to_limbs();
    var acc = Point.identity;
    var bit: u32 = scalar_bit_len;
    while (bit > 0) {
        bit -= 1;
        acc = acc.double();
        if (scalar_bit(limbs, bit) == 1) {
            acc = acc.add(point);
        }
    }
    assert(acc.is_valid());
    return acc;
}

/// Independent naive MSM via binary scalar multiplication for differential testing.
fn test_msm_naive(points: []const Point, scalars: []const Fp) Point {
    assert(points.len == scalars.len);
    var acc = Point.identity;
    for (points, scalars) |point, scalar| {
        acc = acc.add(test_mul_binary(point, scalar));
    }
    assert(acc.is_valid());
    return acc;
}

fn test_random_fp(random: std.Random) Fp {
    var wide: [64]u8 = undefined;
    random.bytes(&wide);
    return Fp.from_bytes_wide(wide);
}

test "vesta known answer generator multiples and subgroup order" {
    // Independent known answers computed over exact big-integer Vesta arithmetic.
    const g1_hex = "0000000021eb468cdda89409fc98462200000000000000000000000000000040";
    const g2_hex = "03000070de065fede0093144eee2fe0e0000000000000000000000000000001c";
    const g3_hex = "5fce556feb6fee5a15560ddabae10224b026a5d0281af4c613955c39a8797837";
    const g7_hex = "d9b64d40adcf7b8c3155141bc2e813c9c83d49cc66c199856d118b9530ebccb7";
    const g13_hex = "9b8b53cf73dc3db2a1497a3c6c3a10dcf21da5b2304d09ad7c35898d7c5c7416";
    const neg_g_hex = "0000000021eb468cdda89409fc984622000000000000000000000000000000c0";

    const g = Point.generator;
    try testing.expect(!g.is_identity());
    try testing.expectEqualSlices(u8, &test_hex_to_bytes32(g1_hex), &g.to_bytes());

    const g_coords = g.coordinates().?;
    try testing.expect(g_coords[0].eql(Fq.from_u256_comptime(pallas.fq_modulus - 1)));
    try testing.expect(g_coords[1].eql(Fq.from_u64(2)));

    try testing.expectEqualSlices(u8, &test_hex_to_bytes32(g2_hex), &g.double().to_bytes());
    try testing.expectEqualSlices(u8, &test_hex_to_bytes32(g2_hex), &g.add(g).to_bytes());
    try testing.expectEqualSlices(
        u8,
        &test_hex_to_bytes32(g3_hex),
        &g.mul(Fp.from_u64(3)).to_bytes(),
    );
    try testing.expectEqualSlices(
        u8,
        &test_hex_to_bytes32(g7_hex),
        &g.mul(Fp.from_u64(7)).to_bytes(),
    );
    try testing.expectEqualSlices(
        u8,
        &test_hex_to_bytes32(g13_hex),
        &g.mul(Fp.from_u64(13)).to_bytes(),
    );

    // High-bit sign flip on -G = (p - 1) * G, and order check (p - 1)*G + G == identity.
    const neg_g = g.neg();
    try testing.expectEqualSlices(u8, &test_hex_to_bytes32(neg_g_hex), &neg_g.to_bytes());
    const p_minus_1 = Fp.from_u256_comptime(pallas.fp_modulus - 1);
    try testing.expect(g.mul(p_minus_1).eql(neg_g));
    try testing.expect(g.mul(p_minus_1).add(g).is_identity());
    try testing.expect(g.sub(g).is_identity());
    try testing.expect(g.mul(Fp.zero).is_identity());
    try testing.expect(Point.identity.mul(Fp.from_u64(42)).is_identity());
}

test "vesta point decoding, high-bit sign, identity, and malformed encodings" {
    // Identity encoding is 32 zero bytes; coordinates() is null.
    const zero_bytes = [_]u8{0} ** 32;
    const decoded_id = try Point.from_bytes(zero_bytes);
    try testing.expect(decoded_id.is_identity());
    try testing.expect(decoded_id.coordinates() == null);
    try testing.expectEqualSlices(u8, &zero_bytes, &Point.identity.to_bytes());

    // Identity with sign bit set (x = 0, bit 255 = 1) must be rejected.
    var id_with_sign = zero_bytes;
    id_with_sign[31] = 0x80;
    try testing.expectError(error.NonCanonicalPoint, Point.from_bytes(id_with_sign));

    // Generator (even y, sign bit 0) and -Generator (odd y, sign bit 1) roundtrip.
    const g_bytes = Point.generator.to_bytes();
    const neg_g_bytes = Point.generator.neg().to_bytes();
    try testing.expect((g_bytes[31] & 0x80) == 0);
    try testing.expect((neg_g_bytes[31] & 0x80) == 0x80);
    try testing.expect(Point.generator.eql(try Point.from_bytes(g_bytes)));
    try testing.expect(Point.generator.neg().eql(try Point.from_bytes(neg_g_bytes)));

    // 7*G has odd y (sign bit 1); flipping bit 255 produces -(7*G) with even y.
    const g7 = Point.generator.mul(Fp.from_u64(7));
    var g7_bytes = g7.to_bytes();
    try testing.expect((g7_bytes[31] & 0x80) == 0x80);
    try testing.expect(g7.eql(try Point.from_bytes(g7_bytes)));
    g7_bytes[31] ^= 0x80;
    try testing.expect(g7.neg().eql(try Point.from_bytes(g7_bytes)));

    // x = 2 is not a square (2^3 + 5 = 13 is a quadratic non-residue mod q).
    var non_residue = [_]u8{0} ** 32;
    non_residue[0] = 2;
    try testing.expectError(error.PointNotOnCurve, Point.from_bytes(non_residue));
    non_residue[31] = 0x80;
    try testing.expectError(error.PointNotOnCurve, Point.from_bytes(non_residue));

    // Non-canonical x >= q (x == q, x == q + 1, x == 2^255 - 1) with sign bit 0 and 1.
    const bad_x_values = [_]u256{
        pallas.fq_modulus,
        pallas.fq_modulus + 1,
        (@as(u256, 1) << 255) - 1,
    };
    for (bad_x_values) |bad_x| {
        var bytes: [32]u8 = undefined;
        std.mem.writeInt(u256, &bytes, bad_x, .little);
        try testing.expectError(error.NonCanonicalPoint, Point.from_bytes(bytes));
        bytes[31] |= 0x80;
        try testing.expectError(error.NonCanonicalPoint, Point.from_bytes(bytes));
    }

    // Off-curve coordinates rejected by from_xy.
    try testing.expectError(error.PointNotOnCurve, Point.from_xy(Fq.zero, Fq.one));
    try testing.expectError(error.PointNotOnCurve, Point.from_xy(Fq.from_u64(2), Fq.from_u64(3)));
}

test "vesta projective group laws, mixed vs general add, and identity edge cases" {
    const id = Point.identity;
    const g = Point.generator;
    const p2 = g.double(); // Non-unit Z projective point.
    const p3 = p2.add(g); // Non-unit Z projective point.
    const p5 = p2.add(p3); // General projective + projective.

    try testing.expect(!p2.z.eql(Fq.one));
    try testing.expect(!p3.z.eql(Fq.one));
    try testing.expect(id.add(g).eql(g));
    try testing.expect(g.add(id).eql(g));
    try testing.expect(id.add(id).is_identity());
    try testing.expect(id.neg().is_identity());
    try testing.expect(id.double().is_identity());
    try testing.expect(id.sub(g).eql(g.neg()));
    try testing.expect(g.sub(id).eql(g));

    // Associativity, commutativity, and doubling/cancellation through both mixed and general add.
    try testing.expect(p5.eql(p3.add(p2)));
    try testing.expect(p5.eql(g.mul(Fp.from_u64(5))));
    try testing.expect(p2.add(p2).eql(p2.double()));
    try testing.expect(p2.add(p2.neg()).is_identity());
    try testing.expect(p2.sub(p2).is_identity());

    // Mixed addition with normalized copy of p2 gives identical result to projective addition.
    const p2_norm = try Point.from_bytes(p2.to_bytes());
    try testing.expect(p2_norm.z.eql(Fq.one));
    try testing.expect(p2.add(p2_norm).eql(p2.double()));
    try testing.expect(p2_norm.add(p2).eql(p2.double()));
    try testing.expect(p2.add(p2_norm.neg()).is_identity());
    try testing.expect(p2_norm.add(p2.neg()).is_identity());
    try testing.expect(p3.add(p2_norm).eql(p5));
    try testing.expect(p2_norm.add(p3).eql(p5));
}

test "vesta signed window recoding exactness across all window widths" {
    var prng = std.Random.DefaultPrng.init(0x56455354_4157494E);
    const random = prng.random();
    const boundary_scalars = [_]Fp{
        Fp.zero,
        Fp.one,
        Fp.from_u64(2),
        Fp.from_u64(255),
        Fp.from_u64(256),
        Fp.from_u256_comptime(pallas.fp_modulus - 1),
        Fp.from_u256_comptime(pallas.fp_modulus - 2),
        Fp.from_u256_comptime(@as(u256, 1) << 254),
    };

    inline for ([_]u32{ 4, 5, 7, 9, 10 }) |window_bits| {
        const window_count = comptime window_count_for_bits(window_bits);
        for (0..40) |idx| {
            const scalar = if (idx < boundary_scalars.len)
                boundary_scalars[idx]
            else
                test_random_fp(random);
            const limbs = scalar.to_limbs();

            var reconstructed: i512 = 0;
            var w: u32 = window_count;
            while (w > 0) {
                w -= 1;
                reconstructed = (reconstructed << @intCast(window_bits)) +
                    @as(i512, signed_window_digit(window_bits, limbs, w));
            }
            const expected: u256 =
                @as(u256, limbs[0]) |
                (@as(u256, limbs[1]) << 64) |
                (@as(u256, limbs[2]) << 128) |
                (@as(u256, limbs[3]) << 192);
            try testing.expectEqual(@as(i512, expected), reconstructed);
        }
    }
}

test "vesta msm known answer, empty, error bounds, and 65536-term ceiling" {
    // Empty slices return identity.
    const empty_pts = [_]Point{};
    const empty_scs = [_]Fp{};
    try testing.expect((try msm(&empty_pts, &empty_scs)).is_identity());

    // Length mismatch rejected.
    const one_pt = [_]Point{Point.generator};
    const two_scs = [_]Fp{ Fp.one, Fp.one };
    try testing.expectError(error.LengthMismatch, msm(&one_pt, &two_scs));
    try testing.expectError(error.LengthMismatch, msm(&one_pt, &empty_scs));

    // Independent known answer MSM vector computed in Python big-integer arithmetic.
    const pts = [_]Point{
        Point.generator,
        Point.generator.mul(Fp.from_u64(3)),
        Point.generator.mul(Fp.from_u64(17)),
        Point.generator.mul(Fp.from_u64(1000003)),
        Point.generator.mul(Fp.from_u256_comptime(pallas.fp_modulus - 5)),
    };
    const scs = [_]Fp{
        Fp.from_u256_comptime(
            0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0 % pallas.fp_modulus,
        ),
        Fp.from_u256_comptime(pallas.fp_modulus - 1),
        Fp.one,
        Fp.from_u256_comptime(
            0x3fffffffffffffffffffffffffffffff00000000000000000000000000000001,
        ),
        Fp.zero,
    };
    const expected_hex = "6e576808f70a8840463f96dae05140f651dde42bcbe8a34a508ff4b68b723720";
    const direct_res = try msm(&pts, &scs);
    try testing.expectEqualSlices(u8, &test_hex_to_bytes32(expected_hex), &direct_res.to_bytes());
    try testing.expect(direct_res.eql(msm_windowed(5, &pts, &scs)));
    try testing.expect(direct_res.eql(msm_windowed(7, &pts, &scs)));
    try testing.expect(direct_res.eql(msm_windowed(9, &pts, &scs)));
    try testing.expect(direct_res.eql(msm_windowed(10, &pts, &scs)));

    // Exact 65536-term ceiling accepted and 65537 terms rejected with TooManyTerms.
    const static_storage = struct {
        var max_pts: [msm_terms_max + 1]Point = [_]Point{Point.identity} ** (msm_terms_max + 1);
        var max_scs: [msm_terms_max + 1]Fp = [_]Fp{Fp.zero} ** (msm_terms_max + 1);
    };
    static_storage.max_pts[0] = pts[0];
    static_storage.max_scs[0] = scs[0];
    static_storage.max_pts[1] = pts[1];
    static_storage.max_scs[1] = scs[1];
    static_storage.max_pts[32767] = pts[2];
    static_storage.max_scs[32767] = scs[2];
    static_storage.max_pts[msm_terms_max - 1] = pts[3];
    static_storage.max_scs[msm_terms_max - 1] = scs[3];

    try testing.expectError(
        error.TooManyTerms,
        msm(static_storage.max_pts[0..], static_storage.max_scs[0..]),
    );
    const max_res = try msm(
        static_storage.max_pts[0..msm_terms_max],
        static_storage.max_scs[0..msm_terms_max],
    );
    try testing.expect(max_res.eql(direct_res));
}

test "seeded differential property test: mul and msm across all dispatch regimes" {
    var prng = std.Random.DefaultPrng.init(0x56455354_414D534D);
    const random = prng.random();

    // Test every dispatch boundary: 1, 8 (direct), 9, 64 (w=5), 65, 130 (w=7), 513 (w=9).
    const max_test_terms: u32 = 513;
    var pts: [max_test_terms]Point = undefined;
    var scs: [max_test_terms]Fp = undefined;

    var cur = Point.generator;
    for (0..max_test_terms) |i| {
        if (i % 19 == 0) {
            // Mix in identity points and zero/edge scalars to exercise sparse/edge paths.
            pts[i] = Point.identity;
            scs[i] = test_random_fp(random);
        } else {
            pts[i] = if (i % 2 == 0) try Point.from_bytes(cur.to_bytes()) else cur;
            scs[i] = if (i % 23 == 0)
                Fp.zero
            else if (i % 29 == 0)
                Fp.from_u256_comptime(pallas.fp_modulus - 1)
            else
                test_random_fp(random);
            cur = cur.add(Point.generator.double());
        }
    }

    // Differential check Point.mul against independent binary double-and-add.
    for (0..32) |i| {
        const expected = test_mul_binary(pts[i], scs[i]);
        const actual = pts[i].mul(scs[i]);
        try testing.expect(actual.eql(expected));
        // Encoded roundtrip check on non-trivial results.
        const rt = try Point.from_bytes(actual.to_bytes());
        try testing.expect(rt.eql(actual));
    }

    // Differential check msm against naive binary MSM across dispatch thresholds.
    const sizes = [_]u32{ 1, 2, 8, 9, 17, 64, 65, 130, 513 };
    for (sizes) |size| {
        const actual = try msm(pts[0..size], scs[0..size]);
        const expected = test_msm_naive(pts[0..size], scs[0..size]);
        try testing.expect(actual.eql(expected));
    }
}

test "vesta msm duplicate points, bucket cancellation, and Halo2-scale algebraic oracle" {
    var prng = std.Random.DefaultPrng.init(0x48414C4F_324D534D);
    const random = prng.random();

    // Duplicate points and exact cancellation to identity across all window widths.
    const dup_s = test_random_fp(random);
    const dup_pts = [_]Point{
        Point.generator,
        Point.generator,
        Point.generator.neg(),
        Point.generator.neg(),
    };
    const dup_scs = [_]Fp{ dup_s, dup_s, dup_s, dup_s };
    try testing.expect((try msm(&dup_pts, &dup_scs)).is_identity());
    try testing.expect(msm_windowed(5, &dup_pts, &dup_scs).is_identity());
    try testing.expect(msm_windowed(7, &dup_pts, &dup_scs).is_identity());
    try testing.expect(msm_windowed(9, &dup_pts, &dup_scs).is_identity());
    try testing.expect(msm_windowed(10, &dup_pts, &dup_scs).is_identity());

    // Dense 4100-term MSM exercises both w=9 (2200 terms, Halo2 Orchard scale) and w=10 (4100).
    // Verify algebraically: sum_i s_i * (c_i * G) == (sum_i s_i * c_i) * G.
    const large_count: u32 = 4100;
    const storage = struct {
        var pts: [large_count]Point = undefined;
        var scs: [large_count]Fp = undefined;
    };
    var total_2200 = Fp.zero;
    var total_4100 = Fp.zero;
    var cur_point = Point.generator;
    var cur_coeff = Fp.one;
    const step_point = Point.generator.double();
    const step_coeff = Fp.from_u64(2);

    for (0..large_count) |i| {
        const s = test_random_fp(random);
        storage.pts[i] = cur_point;
        storage.scs[i] = s;
        const term = s.mul(cur_coeff);
        if (i < 2200) total_2200 = total_2200.add(term);
        total_4100 = total_4100.add(term);
        cur_point = cur_point.add(step_point);
        cur_coeff = cur_coeff.add(step_coeff);
    }

    const res_2200 = try msm(storage.pts[0..2200], storage.scs[0..2200]);
    try testing.expect(res_2200.eql(Point.generator.mul(total_2200)));

    const res_4100 = try msm(storage.pts[0..large_count], storage.scs[0..large_count]);
    try testing.expect(res_4100.eql(Point.generator.mul(total_4100)));
}

test "seeded property test: random 32-byte point decoding roundtrip and fail-closed rejection" {
    var prng = std.Random.DefaultPrng.init(0x504F494E_54444543);
    const random = prng.random();

    var accepted: u32 = 0;
    var rejected: u32 = 0;
    for (0..256) |_| {
        var bytes: [32]u8 = undefined;
        random.bytes(&bytes);
        if (Point.from_bytes(bytes)) |point| {
            accepted += 1;
            try testing.expectEqualSlices(u8, &bytes, &point.to_bytes());
            if (point.coordinates()) |coords| {
                const lhs = coords[1].square();
                const rhs = coords[0].square().mul(coords[0]).add(curve_b);
                try testing.expect(lhs.eql(rhs));
            }
        } else |_| {
            rejected += 1;
        }
    }
    try testing.expect(accepted > 0);
    try testing.expect(rejected > 0);
}
