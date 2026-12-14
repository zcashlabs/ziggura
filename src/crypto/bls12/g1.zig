//! BLS12-381 prime-order curve group G1 on E1(Fp): y^2 = x^3 + 4.
//! Uses Renes-Costello-Batina complete homogeneous projective formulas and
//! Bowe's exact endomorphism subgroup check [x^2]phi2(P) + P == O.
const std = @import("std");
const assert = std.debug.assert;
const fp = @import("fp.zig");
const fr = @import("fr.zig");
const Fp = fp.Fp;
const Fr = fr.Fr;

pub const Error = error{
    InvalidLength,
    InvalidFlags,
    NonCanonical,
    NotOnCurve,
    NotInSubgroup,
};

pub const compressed_size: u32 = 48;
pub const uncompressed_size: u32 = 96;

const flag_compressed: u8 = 0x80;
const flag_infinity: u8 = 0x40;
const flag_sign: u8 = 0x20;
const flag_mask: u8 = 0xe0;

/// |x| = 0xd201000000010000 for BLS12-381.
pub const x_abs: u64 = 0xd201000000010000;

/// Primitive cube root of unity beta2 in Fp such that phi2(x, y) = (beta2 * x, y)
/// acts as [x^2 - 1] on G1. Then deg(1 + x^2 * phi2) = x^4 - x^2 + 1 = r exactly.
const beta2: Fp = .{ .limbs = .{
    0xcd03c9e48671f071, 0x5dab22461fcda5d2, 0x587042afd3851b95,
    0x8eb60ebe01bacb9e, 0x03f97d6e83d050d2, 0x18f0206554638741,
} };

pub const G1Affine = struct {
    x: Fp,
    y: Fp,
    infinity: bool,

    pub const identity: G1Affine = .{ .x = Fp.zero, .y = Fp.one, .infinity = true };

    pub const generator: G1Affine = .{
        .x = .{ .limbs = .{
            0x5cb38790fd530c16, 0x7817fc679976fff5, 0x154f95c7143ba1c1,
            0xf0ae6acdf3d0e747, 0xedce6ecc21dbf440, 0x120177419e0bfb75,
        } },
        .y = .{ .limbs = .{
            0xbaac93d50ce72271, 0x8c22631a7918fd8e, 0xdd595f13570725ce,
            0x51ac582950405194, 0x0e1c8c3fad0059c0, 0x0bbc3efc5008a26a,
        } },
        .infinity = false,
    };

    pub fn is_valid_repr(self: *const G1Affine) bool {
        if (!self.x.is_canonical() or !self.y.is_canonical()) return false;
        if (self.infinity) return self.x.is_zero() and self.y.is_one();
        return true;
    }

    pub fn is_identity(self: *const G1Affine) bool {
        assert(self.is_valid_repr());
        if (self.infinity) assert(self.x.is_zero());
        return self.infinity;
    }

    pub fn is_on_curve(self: *const G1Affine) bool {
        assert(self.is_valid_repr());
        if (self.infinity) return true;
        const lhs = self.y.square();
        const rhs = self.x.square().mul(&self.x).add(&Fp.four);
        assert(lhs.is_canonical());
        assert(rhs.is_canonical());
        return lhs.eql(&rhs);
    }

    /// Exact prime-order G1 membership test on E1(Fp):
    /// deg(1 + x^2 * phi2) = 1 - x^2 + x^4 = r, so kernel is G1 with zero false positives.
    pub fn is_torsion_free(self: *const G1Affine) bool {
        assert(self.is_valid_repr());
        assert(self.is_on_curve());
        if (self.infinity) return true;
        const phi_p: G1Affine = .{
            .x = self.x.mul(&beta2),
            .y = self.y,
            .infinity = false,
        };
        assert(phi_p.is_on_curve());
        const x_phi = phi_p.to_projective().mul_by_x_abs();
        const x2_phi = x_phi.mul_by_x_abs();
        return x2_phi.add_mixed(self).is_identity();
    }

    pub fn eql(self: *const G1Affine, other: *const G1Affine) bool {
        assert(self.is_valid_repr());
        assert(other.is_valid_repr());
        if (self.infinity or other.infinity) return self.infinity == other.infinity;
        return self.x.eql(&other.x) and self.y.eql(&other.y);
    }

    pub fn neg(self: *const G1Affine) G1Affine {
        assert(self.is_valid_repr());
        if (self.infinity) return identity;
        const res: G1Affine = .{ .x = self.x, .y = self.y.neg(), .infinity = false };
        assert(res.is_valid_repr());
        return res;
    }

    pub fn to_projective(self: *const G1Affine) G1Projective {
        assert(self.is_valid_repr());
        if (self.infinity) return G1Projective.identity;
        const res: G1Projective = .{ .x = self.x, .y = self.y, .z = Fp.one };
        assert(res.is_valid_repr());
        return res;
    }

    /// Decode Zcash canonical 48-byte compressed G1 point with curve and subgroup checks.
    pub fn from_compressed(bytes: []const u8) Error!G1Affine {
        if (bytes.len != compressed_size) return error.InvalidLength;
        const flags = bytes[0] & flag_mask;
        if ((flags & flag_compressed) == 0) return error.InvalidFlags;
        if ((flags & flag_infinity) != 0) {
            if ((flags & flag_sign) != 0) return error.InvalidFlags;
            if (!payload_is_zero(bytes)) return error.NonCanonical;
            return identity;
        }
        var buf: [compressed_size]u8 = bytes[0..compressed_size].*;
        buf[0] &= ~flag_mask;
        const x = Fp.from_bytes_be(&buf) catch return error.NonCanonical;
        const rhs = x.square().mul(&x).add(&Fp.four);
        const y_root = rhs.sqrt() orelse return error.NotOnCurve;
        const want_largest = (flags & flag_sign) != 0;
        if (y_root.is_zero() and want_largest) return error.InvalidFlags;
        const y = if (y_root.lexicographically_largest() == want_largest)
            y_root
        else
            y_root.neg();
        const pt: G1Affine = .{ .x = x, .y = y, .infinity = false };
        assert(pt.is_on_curve());
        if (!pt.is_torsion_free()) return error.NotInSubgroup;
        assert(pt.is_valid_repr());
        return pt;
    }

    /// Encode G1 point in Zcash canonical 48-byte compressed format.
    pub fn to_compressed(self: *const G1Affine) [compressed_size]u8 {
        assert(self.is_valid_repr());
        assert(self.is_on_curve());
        if (self.infinity) {
            var out = [_]u8{0} ** compressed_size;
            out[0] = flag_compressed | flag_infinity;
            return out;
        }
        var out = self.x.to_bytes_be();
        assert((out[0] & flag_mask) == 0);
        out[0] |= flag_compressed;
        if (self.y.lexicographically_largest()) out[0] |= flag_sign;
        return out;
    }

    /// Decode Zcash canonical 96-byte uncompressed G1 point with curve and subgroup checks.
    pub fn from_uncompressed(bytes: []const u8) Error!G1Affine {
        if (bytes.len != uncompressed_size) return error.InvalidLength;
        const flags = bytes[0] & flag_mask;
        if ((flags & flag_compressed) != 0) return error.InvalidFlags;
        if ((flags & flag_sign) != 0) return error.InvalidFlags;
        if ((flags & flag_infinity) != 0) {
            if (!payload_is_zero(bytes)) return error.NonCanonical;
            return identity;
        }
        const x = Fp.from_bytes_be(bytes[0..48]) catch return error.NonCanonical;
        const y = Fp.from_bytes_be(bytes[48..96]) catch return error.NonCanonical;
        const pt: G1Affine = .{ .x = x, .y = y, .infinity = false };
        if (!pt.is_on_curve()) return error.NotOnCurve;
        if (!pt.is_torsion_free()) return error.NotInSubgroup;
        assert(pt.is_valid_repr());
        assert(pt.is_on_curve());
        return pt;
    }

    /// Encode G1 point in Zcash canonical 96-byte uncompressed format.
    pub fn to_uncompressed(self: *const G1Affine) [uncompressed_size]u8 {
        assert(self.is_valid_repr());
        assert(self.is_on_curve());
        var out = [_]u8{0} ** uncompressed_size;
        if (self.infinity) {
            out[0] = flag_infinity;
            return out;
        }
        const xb = self.x.to_bytes_be();
        const yb = self.y.to_bytes_be();
        assert((xb[0] & flag_mask) == 0);
        @memcpy(out[0..48], &xb);
        @memcpy(out[48..96], &yb);
        return out;
    }
};

pub const G1Projective = struct {
    x: Fp,
    y: Fp,
    z: Fp,

    pub const identity: G1Projective = .{ .x = Fp.zero, .y = Fp.one, .z = Fp.zero };
    pub const generator: G1Projective = .{
        .x = G1Affine.generator.x,
        .y = G1Affine.generator.y,
        .z = Fp.one,
    };

    pub fn is_valid_repr(self: *const G1Projective) bool {
        if (!self.x.is_canonical() or !self.y.is_canonical() or !self.z.is_canonical()) {
            return false;
        }
        if (self.z.is_zero()) return self.x.is_zero() and !self.y.is_zero();
        return true;
    }

    pub fn is_identity(self: *const G1Projective) bool {
        assert(self.is_valid_repr());
        if (self.z.is_zero()) assert(self.x.is_zero());
        return self.z.is_zero();
    }

    pub fn eql(self: *const G1Projective, other: *const G1Projective) bool {
        assert(self.is_valid_repr());
        assert(other.is_valid_repr());
        if (self.is_identity() or other.is_identity()) {
            return self.is_identity() == other.is_identity();
        }
        const x_eq = self.x.mul(&other.z).eql(&other.x.mul(&self.z));
        const y_eq = self.y.mul(&other.z).eql(&other.y.mul(&self.z));
        return x_eq and y_eq;
    }

    pub fn neg(self: *const G1Projective) G1Projective {
        assert(self.is_valid_repr());
        if (self.is_identity()) return identity;
        const res: G1Projective = .{ .x = self.x, .y = self.y.neg(), .z = self.z };
        assert(res.is_valid_repr());
        return res;
    }

    /// Renes-Costello-Batina (2015) Algorithm 9 complete doubling for y^2*z = x^3 + 4*z^3.
    pub fn double(self: *const G1Projective) G1Projective {
        assert(self.is_valid_repr());
        const t0 = self.y.square();
        const z3_a = t0.double().double().double();
        const t1 = self.y.mul(&self.z);
        const t2_a = self.z.square();
        const t2 = mul_by_b3(&t2_a);
        const x3_a = t2.mul(&z3_a);
        const y3_a = t0.add(&t2);
        const z3 = t1.mul(&z3_a);
        const t2_3 = t2.double().add(&t2);
        const t0_sub = t0.sub(&t2_3);
        const y3 = t0_sub.mul(&y3_a).add(&x3_a);
        const xy = self.x.mul(&self.y);
        const x3 = t0_sub.mul(&xy).double();
        const res: G1Projective = .{ .x = x3, .y = y3, .z = z3 };
        assert(res.is_valid_repr());
        return res;
    }

    /// Renes-Costello-Batina (2015) Algorithm 7 complete addition for y^2*z = x^3 + 4*z^3.
    pub fn add(self: *const G1Projective, other: *const G1Projective) G1Projective {
        assert(self.is_valid_repr());
        assert(other.is_valid_repr());
        const t0 = self.x.mul(&other.x);
        const t1 = self.y.mul(&other.y);
        const t2 = self.z.mul(&other.z);
        const t3 = self.x.add(&self.y).mul(&other.x.add(&other.y)).sub(&t0.add(&t1));
        const t4 = self.y.add(&self.z).mul(&other.y.add(&other.z)).sub(&t1.add(&t2));
        const y3_a = self.x.add(&self.z).mul(&other.x.add(&other.z)).sub(&t0.add(&t2));
        const t0_3 = t0.double().add(&t0);
        const t2_b3 = mul_by_b3(&t2);
        const z3_a = t1.add(&t2_b3);
        const t1_sub = t1.sub(&t2_b3);
        const y3_b3 = mul_by_b3(&y3_a);
        const x3 = t3.mul(&t1_sub).sub(&t4.mul(&y3_b3));
        const y3 = t1_sub.mul(&z3_a).add(&y3_b3.mul(&t0_3));
        const z3 = z3_a.mul(&t4).add(&t0_3.mul(&t3));
        const res: G1Projective = .{ .x = x3, .y = y3, .z = z3 };
        assert(res.is_valid_repr());
        return res;
    }

    /// Renes-Costello-Batina (2015) Algorithm 8 complete mixed addition (affine rhs).
    pub fn add_mixed(self: *const G1Projective, other: *const G1Affine) G1Projective {
        assert(self.is_valid_repr());
        assert(other.is_valid_repr());
        if (other.infinity) return self.*;
        const t0 = self.x.mul(&other.x);
        const t1 = self.y.mul(&other.y);
        const t3 = other.x.add(&other.y).mul(&self.x.add(&self.y)).sub(&t0.add(&t1));
        const t4 = other.y.mul(&self.z).add(&self.y);
        const y3_a = other.x.mul(&self.z).add(&self.x);
        const t0_3 = t0.double().add(&t0);
        const t2_b3 = mul_by_b3(&self.z);
        const z3_a = t1.add(&t2_b3);
        const t1_sub = t1.sub(&t2_b3);
        const y3_b3 = mul_by_b3(&y3_a);
        const x3 = t3.mul(&t1_sub).sub(&t4.mul(&y3_b3));
        const y3 = t1_sub.mul(&z3_a).add(&y3_b3.mul(&t0_3));
        const z3 = z3_a.mul(&t4).add(&t0_3.mul(&t3));
        const res: G1Projective = .{ .x = x3, .y = y3, .z = z3 };
        assert(res.is_valid_repr());
        return res;
    }

    pub fn sub(self: *const G1Projective, other: *const G1Projective) G1Projective {
        assert(self.is_valid_repr());
        assert(other.is_valid_repr());
        const neg_other = other.neg();
        return self.add(&neg_other);
    }

    pub fn mul_scalar(self: *const G1Projective, scalar: *const Fr) G1Projective {
        assert(self.is_valid_repr());
        assert(scalar.is_canonical());
        const raw = scalar.to_raw();
        var acc = identity;
        var limb_index: u32 = 4;
        while (limb_index > 0) {
            limb_index -= 1;
            const word = raw[limb_index];
            var bit_index: u32 = 64;
            while (bit_index > 0) {
                bit_index -= 1;
                acc = acc.double();
                if (((word >> @intCast(bit_index)) & 1) == 1) {
                    acc = acc.add(self);
                }
            }
        }
        assert(acc.is_valid_repr());
        return acc;
    }

    pub fn mul_by_x_abs(self: *const G1Projective) G1Projective {
        assert(self.is_valid_repr());
        var acc = identity;
        var bit_index: u32 = 64;
        while (bit_index > 0) {
            bit_index -= 1;
            acc = acc.double();
            if (((x_abs >> @intCast(bit_index)) & 1) == 1) {
                acc = acc.add(self);
            }
        }
        assert(acc.is_valid_repr());
        return acc;
    }

    pub fn to_affine(self: *const G1Projective) G1Affine {
        assert(self.is_valid_repr());
        const z_inv = self.z.invert() orelse return G1Affine.identity;
        const res: G1Affine = .{
            .x = self.x.mul(&z_inv),
            .y = self.y.mul(&z_inv),
            .infinity = false,
        };
        assert(res.is_valid_repr());
        return res;
    }
};

/// Compute sum_{i} scalars[i] * bases[i] with zero heap allocation.
pub fn multi_scalar_mul(bases: []const G1Affine, scalars: []const Fr) G1Projective {
    assert(bases.len == scalars.len);
    var acc = G1Projective.identity;
    for (bases, scalars) |*base, *scalar| {
        assert(base.is_valid_repr());
        assert(scalar.is_canonical());
        if (base.infinity or scalar.is_zero()) continue;
        const term = base.to_projective().mul_scalar(scalar);
        acc = acc.add(&term);
    }
    assert(acc.is_valid_repr());
    return acc;
}

fn mul_by_b3(v: *const Fp) Fp {
    assert(v.is_canonical());
    const v2 = v.double();
    const v4 = v2.double();
    const res = v4.double().add(&v4);
    assert(res.is_canonical());
    return res;
}

fn payload_is_zero(bytes: []const u8) bool {
    assert(bytes.len == compressed_size or bytes.len == uncompressed_size);
    var acc: u8 = bytes[0] & ~flag_mask;
    for (bytes[1..]) |b| acc |= b;
    assert((acc == 0) == ((bytes[0] & ~flag_mask) == 0 and std.mem.allEqual(u8, bytes[1..], 0)));
    return acc == 0;
}

comptime {
    assert(compressed_size == 48);
    assert(uncompressed_size == 96);
    assert(G1Affine.identity.is_valid_repr());
    assert(G1Affine.generator.is_valid_repr());
    assert(G1Projective.identity.is_valid_repr());
    assert(G1Projective.generator.is_valid_repr());
    assert(beta2.is_canonical());
}

// --- Tests ---

fn random_fr(rng: std.Random) Fr {
    var raw: [4]u64 = undefined;
    for (0..4) |i| raw[i] = rng.int(u64);
    raw[3] &= (@as(u64, 1) << 62) - 1;
    return Fr.from_raw_unchecked(raw);
}

test "G1 known answer vectors: G1, 2G1, 3G1, -G1, identity, and order r" {
    try std.testing.expect(G1Affine.generator.is_on_curve());
    try std.testing.expect(G1Affine.generator.is_torsion_free());

    // Exact Zcash / IETF compressed KATs.
    var k_g1: [48]u8 = undefined;
    var k_2g1: [48]u8 = undefined;
    var k_3g1: [48]u8 = undefined;
    var k_neg_g1: [48]u8 = undefined;
    _ = try std.fmt.hexToBytes(
        &k_g1,
        "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905" ++
            "a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
    );
    _ = try std.fmt.hexToBytes(
        &k_2g1,
        "a572cbea904d67468808c8eb50a9450c9721db3091280125" ++
            "43902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e",
    );
    _ = try std.fmt.hexToBytes(
        &k_3g1,
        "89ece308f9d1f0131765212deca99697b112d61f9be9a5f1" ++
            "f3780a51335b3ff981747a0b2ca2179b96d2c0c9024e5224",
    );
    _ = try std.fmt.hexToBytes(
        &k_neg_g1,
        "b7f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905" ++
            "a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
    );

    try std.testing.expectEqualSlices(u8, &k_g1, &G1Affine.generator.to_compressed());
    try std.testing.expect((try G1Affine.from_compressed(&k_g1)).eql(&G1Affine.generator));

    const g2_proj = G1Projective.generator.double();
    const g2_add = G1Projective.generator.add(&G1Projective.generator);
    const g2_mix = G1Projective.generator.add_mixed(&G1Affine.generator);
    try std.testing.expect(g2_proj.eql(&g2_add));
    try std.testing.expect(g2_proj.eql(&g2_mix));
    try std.testing.expectEqualSlices(u8, &k_2g1, &g2_proj.to_affine().to_compressed());

    const g3_proj = g2_proj.add_mixed(&G1Affine.generator);
    try std.testing.expectEqualSlices(u8, &k_3g1, &g3_proj.to_affine().to_compressed());
    try std.testing.expect((try G1Affine.from_compressed(&k_3g1)).eql(&g3_proj.to_affine()));
    try std.testing.expectEqualSlices(u8, &k_neg_g1, &G1Affine.generator.neg().to_compressed());

    // Identity round-trips in compressed and uncompressed forms.
    const id_c = G1Affine.identity.to_compressed();
    try std.testing.expectEqual(@as(u8, 0xc0), id_c[0]);
    try std.testing.expect((try G1Affine.from_compressed(&id_c)).is_identity());
    const id_u = G1Affine.identity.to_uncompressed();
    try std.testing.expectEqual(@as(u8, 0x40), id_u[0]);
    try std.testing.expect((try G1Affine.from_uncompressed(&id_u)).is_identity());

    // Generator uncompressed round-trip.
    const gen_u = G1Affine.generator.to_uncompressed();
    try std.testing.expect((try G1Affine.from_uncompressed(&gen_u)).eql(&G1Affine.generator));

    // Order r: (r - 1) * G1 + G1 == O.
    const rm1 = Fr.one.neg();
    const rm1_g = G1Projective.generator.mul_scalar(&rm1);
    try std.testing.expect(rm1_g.to_affine().eql(&G1Affine.generator.neg()));
    try std.testing.expect(rm1_g.add_mixed(&G1Affine.generator).is_identity());
}

test "G1 off-subgroup and off-curve encodings rejected" {
    // 1. Small-subgroup torsion attack vectors on E1:
    //    (0, 2) and (0, -2) have exact order 3; 11-torsion and x=4 cofactor points.
    var tor3_pos = [_]u8{0} ** 48;
    tor3_pos[0] = 0x80;
    try std.testing.expectError(error.NotInSubgroup, G1Affine.from_compressed(&tor3_pos));
    var tor3_neg = [_]u8{0} ** 48;
    tor3_neg[0] = 0xa0;
    try std.testing.expectError(error.NotInSubgroup, G1Affine.from_compressed(&tor3_neg));

    var tor11: [48]u8 = undefined;
    _ = try std.fmt.hexToBytes(
        &tor11,
        "b9b3e2c8c6bbf59d3c326b531fc1e639d29200c28624ac60" ++
            "4f251a12908c9b7f735318617f625954cc71cdf03229b1ef",
    );
    try std.testing.expectError(error.NotInSubgroup, G1Affine.from_compressed(&tor11));

    var off_sub = [_]u8{0} ** 48;
    off_sub[0] = 0x80;
    off_sub[47] = 0x04;
    try std.testing.expectError(error.NotInSubgroup, G1Affine.from_compressed(&off_sub));

    // Also test uncompressed off-subgroup rejection.
    const x4 = Fp.from_u64(4);
    const y4 = x4.square().mul(&x4).add(&Fp.four).sqrt().?;
    var off_sub_u: [96]u8 = undefined;
    @memcpy(off_sub_u[0..48], &x4.to_bytes_be());
    @memcpy(off_sub_u[48..96], &y4.to_bytes_be());
    try std.testing.expectError(error.NotInSubgroup, G1Affine.from_uncompressed(&off_sub_u));

    // 2. Off-curve point: x = 5 -> x^3 + 4 = 129; check if NQR, or perturb valid uncompressed y.
    var bad_curve_u = G1Affine.generator.to_uncompressed();
    bad_curve_u[95] ^= 1;
    try std.testing.expectError(error.NotOnCurve, G1Affine.from_uncompressed(&bad_curve_u));

    // Find an x whose x^3 + 4 is not a quadratic residue in Fp.
    var found_nqr = false;
    for (1..32) |v| {
        const xv = Fp.from_u64(@intCast(v));
        if (xv.square().mul(&xv).add(&Fp.four).sqrt() == null) {
            var cbuf = xv.to_bytes_be();
            cbuf[0] |= 0x80;
            try std.testing.expectError(error.NotOnCurve, G1Affine.from_compressed(&cbuf));
            found_nqr = true;
            break;
        }
    }
    try std.testing.expect(found_nqr);
}

test "G1 malformed flags, non-canonical coordinates, and invalid lengths rejected" {
    // Invalid flag combinations and non-zero infinity payloads.
    var bad_inf_sign = [_]u8{0} ** 48;
    bad_inf_sign[0] = 0xe0;
    try std.testing.expectError(error.InvalidFlags, G1Affine.from_compressed(&bad_inf_sign));

    var bad_inf_payload = [_]u8{0} ** 48;
    bad_inf_payload[0] = 0xc0;
    bad_inf_payload[47] = 1;
    try std.testing.expectError(error.NonCanonical, G1Affine.from_compressed(&bad_inf_payload));

    var missing_comp_flag = G1Affine.generator.to_compressed();
    missing_comp_flag[0] &= ~@as(u8, 0x80);
    try std.testing.expectError(error.InvalidFlags, G1Affine.from_compressed(&missing_comp_flag));

    var uncomp_with_sign = G1Affine.generator.to_uncompressed();
    uncomp_with_sign[0] |= 0x20;
    try std.testing.expectError(error.InvalidFlags, G1Affine.from_uncompressed(&uncomp_with_sign));

    var uncomp_inf_payload = [_]u8{0} ** 96;
    uncomp_inf_payload[0] = 0x40;
    uncomp_inf_payload[95] = 1;
    try std.testing.expectError(
        error.NonCanonical,
        G1Affine.from_uncompressed(&uncomp_inf_payload),
    );

    // 4. Non-canonical x >= p and truncated / oversized slices.
    var non_canon = [_]u8{0xff} ** 48;
    non_canon[0] = 0x9f; // compressed=1, infinity=0, sign=0, x >= p.
    try std.testing.expectError(error.NonCanonical, G1Affine.from_compressed(&non_canon));
    try std.testing.expectError(error.InvalidLength, G1Affine.from_compressed(non_canon[0..47]));
    try std.testing.expectError(error.InvalidLength, G1Affine.from_uncompressed(&non_canon));
}

test "G1 seeded group laws, complete edge cases, and multi-scalar multiplication" {
    // Complete formula edge cases with identity and inverses.
    const g = G1Projective.generator;
    const o = G1Projective.identity;
    try std.testing.expect(o.double().is_identity());
    try std.testing.expect(o.add(&o).is_identity());
    try std.testing.expect(o.add(&g).eql(&g));
    try std.testing.expect(g.add(&o).eql(&g));
    try std.testing.expect(o.add_mixed(&G1Affine.generator).eql(&g));
    try std.testing.expect(g.add_mixed(&G1Affine.identity).eql(&g));
    try std.testing.expect(g.add(&g.neg()).is_identity());
    try std.testing.expect(g.add_mixed(&G1Affine.generator.neg()).is_identity());

    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_4731);
    const rng = prng.random();
    for (0..12) |_| {
        const a = random_fr(rng);
        const b = random_fr(rng);
        const pa = g.mul_scalar(&a);
        const pb = g.mul_scalar(&b);
        const pab = g.mul_scalar(&a.add(&b));
        try std.testing.expect(pa.add(&pb).eql(&pab));
        try std.testing.expect(pa.add_mixed(&pb.to_affine()).eql(&pab));
        try std.testing.expect(pa.mul_scalar(&b).eql(&g.mul_scalar(&a.mul(&b))));

        // Round-trip compressed & uncompressed encoding for random valid subgroup points.
        const pa_aff = pa.to_affine();
        const cbytes = pa_aff.to_compressed();
        const ubytes = pa_aff.to_uncompressed();
        try std.testing.expect((try G1Affine.from_compressed(&cbytes)).eql(&pa_aff));
        try std.testing.expect((try G1Affine.from_uncompressed(&ubytes)).eql(&pa_aff));
    }

    // Multi-scalar multiplication matches explicit sum.
    const bases = [_]G1Affine{
        G1Affine.generator,
        G1Projective.generator.double().to_affine(),
        G1Affine.identity,
    };
    const scalars = [_]Fr{ Fr.from_u64(5), Fr.from_u64(7), Fr.from_u64(99) };
    const msm = multi_scalar_mul(&bases, &scalars);
    const expected = G1Projective.generator.mul_scalar(&Fr.from_u64(19));
    try std.testing.expect(msm.eql(&expected));
}
