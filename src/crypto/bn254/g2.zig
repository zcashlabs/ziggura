//! BN254 (alt_bn128) prime-order twist group G2 on E2(Fq2): y^2 = x^3 + 3 / (9 + t).
//! Implements Renes-Costello-Batina complete homogeneous projective formulas,
//! exact untwist-Frobenius-twist subgroup check psi(P) == [6u^2]P (deg == r),
//! Zcash BCTV14 65-byte FE2IP SORT compressed encoding (Protocol Spec §5.4.9.1), and
//! libsnark 129-byte uncompressed Montgomery encoding for `sprout-verifying.key`.
const std = @import("std");
const assert = std.debug.assert;
const fp = @import("fp.zig");
const fr = @import("fr.zig");
const fp2 = @import("fp2.zig");
const fp6 = @import("fp6.zig");
const Fp = fp.Fp;
const Fr = fr.Fr;
const Fp2 = fp2.Fp2;

pub const Error = error{
    InvalidLength,
    InvalidFlags,
    NonCanonical,
    NotOnCurve,
    NotInSubgroup,
    IdentityPoint,
};

pub const zcash_compressed_size: u32 = 65;
pub const libsnark_uncompressed_size: u32 = 129;

/// BN254 seed u = 4965661367192848881 (positive, 63 bits).
pub const seed_u: u64 = 4965661367192848881;

const lead_smaller: u8 = 0x0a;
const lead_larger: u8 = 0x0b;

const q_u512: u512 = @as(u512, fp.modulus_u256);
const q_sq_u512: u512 = q_u512 * q_u512;

/// D-type Frobenius twist constants: psi(x, y) = (conj(x)*xi^((q-1)/3), conj(y)*xi^((q-1)/2)).
const psi_cx: Fp2 = fp6.frob_c1;
const psi_cy: Fp2 = .{
    .c0 = .{ .limbs = .{
        0xe4bbdd0c2936b629, 0xbb30f162e133bacb, 0x31a9d1b6f9645366, 0x253570bea500f8dd,
    } },
    .c1 = .{ .limbs = .{
        0xa1d77ce45ffe77c7, 0x07affd117826d1db, 0x6d16bd27bb7edc6b, 0x2c87200285defecc,
    } },
};

pub const G2Affine = struct {
    x: Fp2,
    y: Fp2,
    infinity: bool,

    pub const identity: G2Affine = .{ .x = Fp2.zero, .y = Fp2.one, .infinity = true };

    /// Generator G2 per Zcash Protocol Specification §5.4.9.1.
    pub const generator: G2Affine = .{
        .x = .{
            .c0 = .{ .limbs = .{
                0x8e83b5d102bc2026, 0xdceb1935497b0172, 0xfbb8264797811adf, 0x19573841af96503b,
            } },
            .c1 = .{ .limbs = .{
                0xafb4737da84c6140, 0x6043dd5a5802d8c4, 0x09e950fc52a02f86, 0x14fef0833aea7b6b,
            } },
        },
        .y = .{
            .c0 = .{ .limbs = .{
                0x619dfa9d886be9f6, 0xfe7fd297f59e9b78, 0xff9e1a62231b7dfe, 0x28fd7eebae9e4206,
            } },
            .c1 = .{ .limbs = .{
                0x64095b56c71856ee, 0xdc57f922327d3cbb, 0x55f935be33351076, 0x0da4a0e693fd6482,
            } },
        },
        .infinity = false,
    };

    pub fn is_valid_repr(self: *const G2Affine) bool {
        if (!self.x.is_canonical() or !self.y.is_canonical()) return false;
        if (self.infinity) return self.x.is_zero() and self.y.is_one();
        return true;
    }

    pub fn is_identity(self: *const G2Affine) bool {
        assert(self.is_valid_repr());
        if (self.infinity) assert(self.x.is_zero());
        return self.infinity;
    }

    pub fn is_on_curve(self: *const G2Affine) bool {
        assert(self.is_valid_repr());
        if (self.infinity) return true;
        const lhs = self.y.square();
        const rhs = self.x.square().mul(&self.x).add(&Fp2.b_twist);
        assert(lhs.is_canonical());
        assert(rhs.is_canonical());
        return lhs.eql(&rhs);
    }

    /// Untwist-Frobenius-twist endomorphism psi: E2(Fq2) -> E2(Fq2).
    pub fn frobenius_psi(self: *const G2Affine) G2Affine {
        assert(self.is_valid_repr());
        assert(self.is_on_curve());
        if (self.infinity) return identity;
        const res: G2Affine = .{
            .x = self.x.conjugate().mul(&psi_cx),
            .y = self.y.conjugate().mul(&psi_cy),
            .infinity = false,
        };
        assert(res.is_on_curve());
        return res;
    }

    /// Exact prime-order G2 membership test on BN254 E2(Fq2):
    /// deg(psi - [6u^2]) = (6u^2)^2 - (6u^2 + 1)(6u^2) + q = q - 6u^2 = r exactly.
    pub fn is_torsion_free(self: *const G2Affine) bool {
        assert(self.is_valid_repr());
        assert(self.is_on_curve());
        if (self.infinity) return true;
        const psi_p = self.frobenius_psi();
        const p_u = self.to_projective().mul_by_u();
        const p_u2 = p_u.mul_by_u();
        const p_2u2 = p_u2.double();
        const p_6u2 = p_2u2.double().add(&p_2u2);
        return p_6u2.eql(&psi_p.to_projective());
    }

    pub fn eql(self: *const G2Affine, other: *const G2Affine) bool {
        assert(self.is_valid_repr());
        assert(other.is_valid_repr());
        if (self.infinity or other.infinity) return self.infinity == other.infinity;
        return self.x.eql(&other.x) and self.y.eql(&other.y);
    }

    pub fn neg(self: *const G2Affine) G2Affine {
        assert(self.is_valid_repr());
        if (self.infinity) return identity;
        const res: G2Affine = .{ .x = self.x, .y = self.y.neg(), .infinity = false };
        assert(res.is_valid_repr());
        return res;
    }

    pub fn to_projective(self: *const G2Affine) G2Projective {
        assert(self.is_valid_repr());
        if (self.infinity) return G2Projective.identity;
        const res: G2Projective = .{ .x = self.x, .y = self.y, .z = Fp2.one };
        assert(res.is_valid_repr());
        return res;
    }

    /// Decode Zcash BCTV14 65-byte FE2IP SORT compressed G2* point (0x0a/0x0b || BE(x1*q + x0)).
    /// Enforces canonical X < q^2, on-curve, and prime-order G2* subgroup membership.
    pub fn from_zcash_compressed(bytes: []const u8) Error!G2Affine {
        if (bytes.len != zcash_compressed_size) return error.InvalidLength;
        const lead = bytes[0];
        if (lead != lead_smaller and lead != lead_larger) return error.InvalidFlags;
        const x_big = std.mem.readInt(u512, bytes[1..65], .big);
        if (x_big >= q_sq_u512) return error.NonCanonical;
        const qr = divmod_by_q(x_big);
        const x: Fp2 = .{
            .c0 = Fp.from_u256(qr.rem) catch unreachable,
            .c1 = Fp.from_u256(qr.quot) catch unreachable,
        };
        const rhs = x.square().mul(&x).add(&Fp2.b_twist);
        const y_root = rhs.sqrt() orelse return error.NotOnCurve;
        const want_largest = lead == lead_larger;
        if (y_root.is_zero() and want_largest) return error.InvalidFlags;
        const y = if (y_root.lexicographically_largest() == want_largest)
            y_root
        else
            y_root.neg();
        const pt: G2Affine = .{ .x = x, .y = y, .infinity = false };
        assert(pt.is_on_curve());
        if (!pt.is_torsion_free()) return error.NotInSubgroup;
        assert(pt.is_valid_repr());
        return pt;
    }

    /// Encode a non-identity G2* point in Zcash BCTV14 65-byte FE2IP SORT compressed format.
    pub fn to_zcash_compressed(self: *const G2Affine) [zcash_compressed_size]u8 {
        assert(self.is_valid_repr());
        assert(!self.infinity);
        assert(self.is_on_curve());
        const x_big: u512 =
            @as(u512, self.x.c1.to_u256()) * q_u512 + @as(u512, self.x.c0.to_u256());
        assert(x_big < q_sq_u512);
        var out: [zcash_compressed_size]u8 = undefined;
        out[0] = if (self.y.lexicographically_largest()) lead_larger else lead_smaller;
        std.mem.writeInt(u512, out[1..65], x_big, .big);
        return out;
    }

    /// Decode libsnark 129-byte uncompressed Montgomery LE G2* point with subgroup check.
    pub fn from_libsnark_uncompressed(bytes: []const u8) Error!G2Affine {
        if (bytes.len != libsnark_uncompressed_size) return error.InvalidLength;
        if (bytes[0] == '1') return error.IdentityPoint;
        if (bytes[0] != '0') return error.InvalidFlags;
        const xc0 = Fp.from_mont_le(bytes[1..33]) catch return error.NonCanonical;
        const xc1 = Fp.from_mont_le(bytes[33..65]) catch return error.NonCanonical;
        const yc0 = Fp.from_mont_le(bytes[65..97]) catch return error.NonCanonical;
        const yc1 = Fp.from_mont_le(bytes[97..129]) catch return error.NonCanonical;
        const pt: G2Affine = .{
            .x = .{ .c0 = xc0, .c1 = xc1 },
            .y = .{ .c0 = yc0, .c1 = yc1 },
            .infinity = false,
        };
        if (!pt.is_on_curve()) return error.NotOnCurve;
        if (!pt.is_torsion_free()) return error.NotInSubgroup;
        assert(pt.is_valid_repr());
        assert(pt.is_on_curve());
        return pt;
    }
};

pub const G2Projective = struct {
    x: Fp2,
    y: Fp2,
    z: Fp2,

    pub const identity: G2Projective = .{ .x = Fp2.zero, .y = Fp2.one, .z = Fp2.zero };
    pub const generator: G2Projective = .{
        .x = G2Affine.generator.x,
        .y = G2Affine.generator.y,
        .z = Fp2.one,
    };

    pub fn is_valid_repr(self: *const G2Projective) bool {
        if (!self.x.is_canonical() or !self.y.is_canonical() or !self.z.is_canonical()) {
            return false;
        }
        if (self.z.is_zero()) return self.x.is_zero() and !self.y.is_zero();
        return true;
    }

    pub fn is_identity(self: *const G2Projective) bool {
        assert(self.is_valid_repr());
        if (self.z.is_zero()) assert(self.x.is_zero());
        return self.z.is_zero();
    }

    pub fn eql(self: *const G2Projective, other: *const G2Projective) bool {
        assert(self.is_valid_repr());
        assert(other.is_valid_repr());
        if (self.is_identity() or other.is_identity()) {
            return self.is_identity() == other.is_identity();
        }
        return self.x.mul(&other.z).eql(&other.x.mul(&self.z)) and
            self.y.mul(&other.z).eql(&other.y.mul(&self.z));
    }

    pub fn neg(self: *const G2Projective) G2Projective {
        assert(self.is_valid_repr());
        if (self.is_identity()) return identity;
        const res: G2Projective = .{ .x = self.x, .y = self.y.neg(), .z = self.z };
        assert(res.is_valid_repr());
        return res;
    }

    /// Renes-Costello-Batina (2015) Algorithm 9 complete doubling on E2(Fq2).
    pub fn double(self: *const G2Projective) G2Projective {
        assert(self.is_valid_repr());
        const t0 = self.y.square();
        const z3_a = t0.double().double().double();
        const t1 = self.y.mul(&self.z);
        const t2 = self.z.square().mul_by_b3();
        const x3_a = t2.mul(&z3_a);
        const y3_a = t0.add(&t2);
        const z3 = t1.mul(&z3_a);
        const t2_3 = t2.double().add(&t2);
        const t0_sub = t0.sub(&t2_3);
        const y3 = t0_sub.mul(&y3_a).add(&x3_a);
        const xy = self.x.mul(&self.y);
        const x3 = t0_sub.mul(&xy).double();
        const res: G2Projective = .{ .x = x3, .y = y3, .z = z3 };
        assert(res.is_valid_repr());
        return res;
    }

    /// Renes-Costello-Batina (2015) Algorithm 7 complete addition on E2(Fq2).
    pub fn add(self: *const G2Projective, other: *const G2Projective) G2Projective {
        assert(self.is_valid_repr());
        assert(other.is_valid_repr());
        const t0 = self.x.mul(&other.x);
        const t1 = self.y.mul(&other.y);
        const t2 = self.z.mul(&other.z);
        const t3 = self.x.add(&self.y).mul(&other.x.add(&other.y)).sub(&t0.add(&t1));
        const t4 = self.y.add(&self.z).mul(&other.y.add(&other.z)).sub(&t1.add(&t2));
        const y3_a = self.x.add(&self.z).mul(&other.x.add(&other.z)).sub(&t0.add(&t2));
        const t0_3 = t0.double().add(&t0);
        const t2_b3 = t2.mul_by_b3();
        const z3_a = t1.add(&t2_b3);
        const t1_sub = t1.sub(&t2_b3);
        const y3_b3 = y3_a.mul_by_b3();
        const x3 = t3.mul(&t1_sub).sub(&t4.mul(&y3_b3));
        const y3 = t1_sub.mul(&z3_a).add(&y3_b3.mul(&t0_3));
        const z3 = z3_a.mul(&t4).add(&t0_3.mul(&t3));
        const res: G2Projective = .{ .x = x3, .y = y3, .z = z3 };
        assert(res.is_valid_repr());
        return res;
    }

    pub fn add_mixed(self: *const G2Projective, other: *const G2Affine) G2Projective {
        assert(self.is_valid_repr());
        assert(other.is_valid_repr());
        if (other.infinity) return self.*;
        const t0 = self.x.mul(&other.x);
        const t1 = self.y.mul(&other.y);
        const t3 = other.x.add(&other.y).mul(&self.x.add(&self.y)).sub(&t0.add(&t1));
        const t4 = other.y.mul(&self.z).add(&self.y);
        const y3_a = other.x.mul(&self.z).add(&self.x);
        const t0_3 = t0.double().add(&t0);
        const t2_b3 = self.z.mul_by_b3();
        const z3_a = t1.add(&t2_b3);
        const t1_sub = t1.sub(&t2_b3);
        const y3_b3 = y3_a.mul_by_b3();
        const x3 = t3.mul(&t1_sub).sub(&t4.mul(&y3_b3));
        const y3 = t1_sub.mul(&z3_a).add(&y3_b3.mul(&t0_3));
        const z3 = z3_a.mul(&t4).add(&t0_3.mul(&t3));
        const res: G2Projective = .{ .x = x3, .y = y3, .z = z3 };
        assert(res.is_valid_repr());
        return res;
    }

    pub fn mul_by_u(self: *const G2Projective) G2Projective {
        assert(self.is_valid_repr());
        var acc = identity;
        var bit: u32 = 63;
        while (bit > 0) {
            bit -= 1;
            acc = acc.double();
            if (((seed_u >> @intCast(bit)) & 1) == 1) acc = acc.add(self);
        }
        assert(acc.is_valid_repr());
        return acc;
    }

    pub fn mul_scalar(self: *const G2Projective, scalar: *const Fr) G2Projective {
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
                if (((word >> @intCast(bit_index)) & 1) == 1) acc = acc.add(self);
            }
        }
        assert(acc.is_valid_repr());
        return acc;
    }

    pub fn to_affine(self: *const G2Projective) G2Affine {
        assert(self.is_valid_repr());
        const z_inv = self.z.invert() orelse return G2Affine.identity;
        const res: G2Affine = .{
            .x = self.x.mul(&z_inv),
            .y = self.y.mul(&z_inv),
            .infinity = false,
        };
        assert(res.is_valid_repr());
        return res;
    }
};

const DivModResult = struct { quot: u256, rem: u256 };

/// Bounded 508-bit restoring division by BN254 q for FE2IP decoding (x_big < q^2 < 2^508).
fn divmod_by_q(x_big: u512) DivModResult {
    assert(x_big < q_sq_u512);
    var quot: u256 = 0;
    var rem: u256 = 0;
    var bit: u32 = 508;
    while (bit > 0) {
        bit -= 1;
        // rem < q < 2^254 so (rem << 1) | b < 2^255 fits in u256 without overflow.
        const b: u256 = @intCast((x_big >> @intCast(bit)) & 1);
        rem = (rem << 1) | b;
        quot <<= 1;
        if (rem >= fp.modulus_u256) {
            rem -= fp.modulus_u256;
            quot |= 1;
        }
    }
    assert(quot < fp.modulus_u256);
    assert(rem < fp.modulus_u256);
    assert(@as(u512, quot) * q_u512 + @as(u512, rem) == x_big);
    return .{ .quot = quot, .rem = rem };
}

comptime {
    assert(zcash_compressed_size == 65);
    assert(libsnark_uncompressed_size == 129);
    assert((seed_u >> 62) == 1 and (seed_u >> 63) == 0);
    assert(q_sq_u512 < (@as(u512, 1) << 508));
    assert(G2Affine.identity.is_valid_repr());
    assert(G2Affine.generator.is_valid_repr());
    assert(psi_cx.is_canonical());
    assert(psi_cy.is_canonical());
}

// --- Tests ---

test "BN254 G2 KATs, order r, FE2IP compression, and off-subgroup rejection" {
    try std.testing.expect(G2Affine.generator.is_on_curve());
    try std.testing.expect(G2Affine.generator.is_torsion_free());

    var k_g2: [65]u8 = undefined;
    var k_2g2: [65]u8 = undefined;
    var k_neg_g2: [65]u8 = undefined;
    var k_off_sub: [65]u8 = undefined;
    _ = try std.fmt.hexToBytes(
        &k_g2,
        "0a04d4bf3239f77cee7b47c7245e9281b3e9c1182d6381a87bbf81f9f2a6254b73" ++
            "1df569cda95e060bee91ba69b3f2d103658a7aea6b10e5bdc761e5715e7ee4bb",
    );
    _ = try std.fmt.hexToBytes(
        &k_2g2,
        "0b061848379c6bccd9e821e63ff6932738835b78e1e10079a0866073eba5b8bb44" ++
            "4afbb053d16542e2b839477434966e5a9099093b6b3351f84ac19fe28f096548",
    );
    _ = try std.fmt.hexToBytes(
        &k_neg_g2,
        "0b04d4bf3239f77cee7b47c7245e9281b3e9c1182d6381a87bbf81f9f2a6254b73" ++
            "1df569cda95e060bee91ba69b3f2d103658a7aea6b10e5bdc761e5715e7ee4bb",
    );
    _ = try std.fmt.hexToBytes(
        &k_off_sub,
        "0b0000000000000000000000000000000000000000000000000000000000000000" ++
            "60c89ce5c263405370a08b6d0302b0bb2f02d522d0e3951a7841182db0f9fa8f",
    );

    try std.testing.expectEqualSlices(u8, &k_g2, &G2Affine.generator.to_zcash_compressed());
    try std.testing.expect((try G2Affine.from_zcash_compressed(&k_g2)).eql(&G2Affine.generator));
    const g2_2 = G2Projective.generator.double().to_affine();
    try std.testing.expectEqualSlices(u8, &k_2g2, &g2_2.to_zcash_compressed());
    try std.testing.expect((try G2Affine.from_zcash_compressed(&k_2g2)).eql(&g2_2));
    try std.testing.expectEqualSlices(
        u8,
        &k_neg_g2,
        &G2Affine.generator.neg().to_zcash_compressed(),
    );

    // Off-subgroup point on E2(Fq2) MUST be rejected!
    try std.testing.expectError(error.NotInSubgroup, G2Affine.from_zcash_compressed(&k_off_sub));

    // Order r check: (r - 1)*G2 + G2 == O.
    const rm1 = Fr.one.neg();
    const rm1_g = G2Projective.generator.mul_scalar(&rm1);
    try std.testing.expect(rm1_g.to_affine().eql(&G2Affine.generator.neg()));
    try std.testing.expect(rm1_g.add_mixed(&G2Affine.generator).is_identity());

    // Malformed lead byte, X >= q^2, truncated length, libsnark identity.
    var bad_lead = k_g2;
    bad_lead[0] = 0x02;
    try std.testing.expectError(error.InvalidFlags, G2Affine.from_zcash_compressed(&bad_lead));
    var bad_big = [_]u8{0xff} ** 65;
    bad_big[0] = 0x0a;
    try std.testing.expectError(error.NonCanonical, G2Affine.from_zcash_compressed(&bad_big));
    try std.testing.expectError(error.InvalidLength, G2Affine.from_zcash_compressed(k_g2[0..64]));
    var lib_id = [_]u8{0} ** 129;
    lib_id[0] = '1';
    try std.testing.expectError(error.IdentityPoint, G2Affine.from_libsnark_uncompressed(&lib_id));
}

fn random_fr(rng: std.Random) Fr {
    var raw: [4]u64 = undefined;
    for (0..4) |i| raw[i] = rng.int(u64);
    raw[3] &= (@as(u64, 1) << 61) - 1;
    return Fr.from_raw_unchecked(raw);
}

test "BN254 G2 seeded group laws, FE2IP round-trip, and Frobenius endomorphism" {
    var prng = std.Random.DefaultPrng.init(0x424e_3235_345f_4732);
    const rng = prng.random();
    const g = G2Projective.generator;
    for (0..4) |_| {
        const a = random_fr(rng);
        const b = random_fr(rng);
        const pa = g.mul_scalar(&a);
        const pb = g.mul_scalar(&b);
        const pab = g.mul_scalar(&a.add(&b));
        try std.testing.expect(pa.add(&pb).eql(&pab));
        try std.testing.expect(pa.add_mixed(&pb.to_affine()).eql(&pab));
        const aff = pa.to_affine();
        try std.testing.expect(aff.is_on_curve());
        try std.testing.expect(aff.is_torsion_free());
        const enc = aff.to_zcash_compressed();
        try std.testing.expect((try G2Affine.from_zcash_compressed(&enc)).eql(&aff));
    }
}
