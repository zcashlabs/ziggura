//! BN254 (alt_bn128) prime-order curve group G1 on E1(Fq): y^2 = x^3 + 3 (cofactor 1).
//! Implements Renes-Costello-Batina complete homogeneous projective formulas,
//! Zcash BCTV14 33-byte LSB compressed encoding (Protocol Spec §5.4.9.1), and
//! libsnark 65-byte uncompressed Montgomery encoding for `sprout-verifying.key`.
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
    IdentityPoint,
};

pub const zcash_compressed_size: u32 = 33;
pub const libsnark_uncompressed_size: u32 = 65;

const lead_even: u8 = 0x02;
const lead_odd: u8 = 0x03;

pub const G1Affine = struct {
    x: Fp,
    y: Fp,
    infinity: bool,

    pub const identity: G1Affine = .{ .x = Fp.zero, .y = Fp.one, .infinity = true };

    /// Generator G1 = (1, 2) per Zcash Protocol Specification §5.4.9.1.
    pub const generator: G1Affine = .{
        .x = Fp.one,
        .y = Fp.one.double(),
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
        const rhs = self.x.square().mul(&self.x).add(&Fp.three);
        assert(lhs.is_canonical());
        assert(rhs.is_canonical());
        return lhs.eql(&rhs);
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

    /// Decode Zcash BCTV14 33-byte LSB compressed G1* point (0x02/0x03 || 32B BE x).
    /// Point at infinity has no encoding; E1(Fq) has prime order r so every curve point is in G1*.
    pub fn from_zcash_compressed(bytes: []const u8) Error!G1Affine {
        if (bytes.len != zcash_compressed_size) return error.InvalidLength;
        const lead = bytes[0];
        if (lead != lead_even and lead != lead_odd) return error.InvalidFlags;
        const x = Fp.from_bytes_be(bytes[1..33]) catch return error.NonCanonical;
        const rhs = x.square().mul(&x).add(&Fp.three);
        const y_root = rhs.sqrt() orelse return error.NotOnCurve;
        const want_odd = lead == lead_odd;
        if (y_root.is_zero() and want_odd) return error.InvalidFlags;
        const y = if (y_root.is_odd() == want_odd) y_root else y_root.neg();
        const pt: G1Affine = .{ .x = x, .y = y, .infinity = false };
        assert(pt.is_on_curve());
        assert(pt.y.is_odd() == want_odd);
        return pt;
    }

    /// Encode a non-identity G1* point in Zcash BCTV14 33-byte LSB compressed format.
    pub fn to_zcash_compressed(self: *const G1Affine) [zcash_compressed_size]u8 {
        assert(self.is_valid_repr());
        assert(!self.infinity);
        assert(self.is_on_curve());
        var out: [zcash_compressed_size]u8 = undefined;
        out[0] = if (self.y.is_odd()) lead_odd else lead_even;
        const xb = self.x.to_bytes_be();
        @memcpy(out[1..33], &xb);
        return out;
    }

    /// Decode libsnark 65-byte uncompressed Montgomery LE G1* point ('0' || x_mont || y_mont).
    pub fn from_libsnark_uncompressed(bytes: []const u8) Error!G1Affine {
        if (bytes.len != libsnark_uncompressed_size) return error.InvalidLength;
        if (bytes[0] == '1') return error.IdentityPoint;
        if (bytes[0] != '0') return error.InvalidFlags;
        const x = Fp.from_mont_le(bytes[1..33]) catch return error.NonCanonical;
        const y = Fp.from_mont_le(bytes[33..65]) catch return error.NonCanonical;
        const pt: G1Affine = .{ .x = x, .y = y, .infinity = false };
        if (!pt.is_on_curve()) return error.NotOnCurve;
        assert(pt.is_valid_repr());
        assert(pt.is_on_curve());
        return pt;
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
        return self.x.mul(&other.z).eql(&other.x.mul(&self.z)) and
            self.y.mul(&other.z).eql(&other.y.mul(&self.z));
    }

    pub fn neg(self: *const G1Projective) G1Projective {
        assert(self.is_valid_repr());
        if (self.is_identity()) return identity;
        const res: G1Projective = .{ .x = self.x, .y = self.y.neg(), .z = self.z };
        assert(res.is_valid_repr());
        return res;
    }

    /// Renes-Costello-Batina (2015) Algorithm 9 complete doubling for y^2*z = x^3 + 3*z^3.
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

    /// Renes-Costello-Batina (2015) Algorithm 7 complete addition on E1(Fq).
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
                if (((word >> @intCast(bit_index)) & 1) == 1) acc = acc.add(self);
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

/// Multiply by 3*b = 9 using additions only.
fn mul_by_b3(v: *const Fp) Fp {
    assert(v.is_canonical());
    const res = v.double().double().double().add(v);
    assert(res.is_canonical());
    return res;
}

comptime {
    assert(zcash_compressed_size == 33);
    assert(libsnark_uncompressed_size == 65);
    assert(G1Affine.identity.is_valid_repr());
    assert(G1Affine.generator.is_valid_repr());
    assert(G1Projective.identity.is_valid_repr());
    assert(G1Projective.generator.is_valid_repr());
}

// --- Tests ---

fn random_fr(rng: std.Random) Fr {
    var raw: [4]u64 = undefined;
    for (0..4) |i| raw[i] = rng.int(u64);
    raw[3] &= (@as(u64, 1) << 61) - 1;
    return Fr.from_raw_unchecked(raw);
}

test "BN254 G1 generator (1, 2), order r, LSB compression, and malformed rejection" {
    try std.testing.expect(G1Affine.generator.y.eql(&Fp.from_u64(2)));
    try std.testing.expect(G1Affine.generator.is_on_curve());
    const enc = G1Affine.generator.to_zcash_compressed();
    try std.testing.expectEqual(@as(u8, 0x02), enc[0]);
    try std.testing.expectEqual(@as(u8, 0x01), enc[32]);
    try std.testing.expect((try G1Affine.from_zcash_compressed(&enc)).eql(&G1Affine.generator));

    const neg_enc = G1Affine.generator.neg().to_zcash_compressed();
    try std.testing.expectEqual(@as(u8, 0x03), neg_enc[0]);
    try std.testing.expect(
        (try G1Affine.from_zcash_compressed(&neg_enc)).eql(&G1Affine.generator.neg()),
    );

    // Order r check: (r - 1)*G1 + G1 == O.
    const rm1 = Fr.one.neg();
    const rm1_g = G1Projective.generator.mul_scalar(&rm1);
    try std.testing.expect(rm1_g.to_affine().eql(&G1Affine.generator.neg()));
    try std.testing.expect(rm1_g.add_mixed(&G1Affine.generator).is_identity());

    // Reject bad lead bytes, non-canonical x, off-curve x, short length, libsnark identity.
    var bad_lead = enc;
    bad_lead[0] = 0x04;
    try std.testing.expectError(error.InvalidFlags, G1Affine.from_zcash_compressed(&bad_lead));
    var bad_x = [_]u8{0xff} ** 33;
    bad_x[0] = 0x02;
    try std.testing.expectError(error.NonCanonical, G1Affine.from_zcash_compressed(&bad_x));
    var off_curve = [_]u8{0} ** 33;
    off_curve[0] = 0x02; // x = 0 => y^2 = 3 (check if NQR; 3 is NQR mod q on BN254!).
    try std.testing.expectError(error.NotOnCurve, G1Affine.from_zcash_compressed(&off_curve));
    try std.testing.expectError(error.InvalidLength, G1Affine.from_zcash_compressed(enc[0..32]));

    var lib_id = [_]u8{0} ** 65;
    lib_id[0] = '1';
    try std.testing.expectError(error.IdentityPoint, G1Affine.from_libsnark_uncompressed(&lib_id));
}

test "BN254 G1 seeded group laws and multi-scalar multiplication" {
    var prng = std.Random.DefaultPrng.init(0x424e_3235_345f_4731);
    const rng = prng.random();
    const g = G1Projective.generator;
    for (0..8) |_| {
        const a = random_fr(rng);
        const b = random_fr(rng);
        const pa = g.mul_scalar(&a);
        const pb = g.mul_scalar(&b);
        const pab = g.mul_scalar(&a.add(&b));
        try std.testing.expect(pa.add(&pb).eql(&pab));
        try std.testing.expect(pa.add_mixed(&pb.to_affine()).eql(&pab));
        const enc = pa.to_affine().to_zcash_compressed();
        try std.testing.expect((try G1Affine.from_zcash_compressed(&enc)).eql(&pa.to_affine()));
    }
    const bases = [_]G1Affine{ G1Affine.generator, g.double().to_affine() };
    const scalars = [_]Fr{ Fr.from_u64(5), Fr.from_u64(7) };
    try std.testing.expect(multi_scalar_mul(&bases, &scalars).eql(&g.mul_scalar(&Fr.from_u64(19))));
}
