//! BLS12-381 prime-order twist group G2 on E2(Fp2): y^2 = x^3 + 4(1 + u).
//! Uses Renes-Costello-Batina complete homogeneous projective formulas and
//! Scott's exact untwist-Frobenius-twist subgroup check psi(P) + [|x|]P == O.
const std = @import("std");
const assert = std.debug.assert;
const fp = @import("fp.zig");
const fr = @import("fr.zig");
const fp2 = @import("fp2.zig");
const Fp = fp.Fp;
const Fr = fr.Fr;
const Fp2 = fp2.Fp2;

pub const Error = error{
    InvalidLength,
    InvalidFlags,
    NonCanonical,
    NotOnCurve,
    NotInSubgroup,
};

pub const compressed_size: u32 = 96;
pub const uncompressed_size: u32 = 192;

const flag_compressed: u8 = 0x80;
const flag_infinity: u8 = 0x40;
const flag_sign: u8 = 0x20;
const flag_mask: u8 = 0xe0;

/// |x| = 0xd201000000010000 for BLS12-381.
pub const x_abs: u64 = 0xd201000000010000;

/// xi^(-(p - 1) / 3) for untwist-Frobenius-twist endomorphism psi on x.
const psi_cx: Fp2 = .{
    .c0 = Fp.zero,
    .c1 = .{ .limbs = .{
        0x890dc9e4867545c3, 0x2af322533285a5d5, 0x50880866309b7e2c,
        0xa20d1b8c7e881024, 0x14e4f04fe2db9068, 0x14e56d3f1564853a,
    } },
};

/// xi^(-(p - 1) / 2) for untwist-Frobenius-twist endomorphism psi on y.
const psi_cy: Fp2 = .{
    .c0 = .{ .limbs = .{
        0x3e2f585da55c9ad1, 0x4294213d86c18183, 0x382844c88b623732,
        0x92ad2afd19103e18, 0x1d794e4fac7cf0b9, 0x0bd592fc7d825ec8,
    } },
    .c1 = .{ .limbs = .{
        0x7bcfa7a25aa30fda, 0xdc17dec12a927e7c, 0x2f088dd86b4ebef1,
        0xd1ca2087da74d4a7, 0x2da2596696cebc1d, 0x0e2b7eedbbfd87d2,
    } },
};

pub const G2Affine = struct {
    x: Fp2,
    y: Fp2,
    infinity: bool,

    pub const identity: G2Affine = .{ .x = Fp2.zero, .y = Fp2.one, .infinity = true };

    pub const generator: G2Affine = .{
        .x = .{
            .c0 = .{ .limbs = .{
                0xf5f28fa202940a10, 0xb3f5fb2687b4961a, 0xa1a893b53e2ae580,
                0x9894999d1a3caee9, 0x6f67b7631863366b, 0x058191924350bcd7,
            } },
            .c1 = .{ .limbs = .{
                0xa5a9c0759e23f606, 0xaaa0c59dbccd60c3, 0x3bb17e18e2867806,
                0x1b1ab6cc8541b367, 0xc2b6ed0ef2158547, 0x11922a097360edf3,
            } },
        },
        .y = .{
            .c0 = .{ .limbs = .{
                0x4c730af860494c4a, 0x597cfa1f5e369c5a, 0xe7e6856caa0a635a,
                0xbbefb5e96e0d495f, 0x07d3a975f0ef25a2, 0x0083fd8e7e80dae5,
            } },
            .c1 = .{ .limbs = .{
                0xadc0fc92df64b05d, 0x18aa270a2b1461dc, 0x86adac6a3be4eba0,
                0x79495c4ec93da33a, 0xe7175850a43ccaed, 0x0b2bc2a163de1bf2,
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

    /// Exact prime-order G2 membership test on E2(Fp2):
    /// deg(psi - [x]) = p - x = h1 * r and gcd(h2, h1) = 1, so E2(Fp2) \cap ker(psi - [x]) == G2.
    pub fn is_torsion_free(self: *const G2Affine) bool {
        assert(self.is_valid_repr());
        assert(self.is_on_curve());
        if (self.infinity) return true;
        const psi_p: G2Affine = .{
            .x = self.x.conjugate().mul(&psi_cx),
            .y = self.y.conjugate().mul(&psi_cy),
            .infinity = false,
        };
        assert(psi_p.is_on_curve());
        const x_abs_p = self.to_projective().mul_by_x_abs();
        return x_abs_p.add_mixed(&psi_p).is_identity();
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

    /// Decode Zcash canonical 96-byte compressed G2 point (x.c1 || x.c0) with subgroup check.
    pub fn from_compressed(bytes: []const u8) Error!G2Affine {
        if (bytes.len != compressed_size) return error.InvalidLength;
        const flags = bytes[0] & flag_mask;
        if ((flags & flag_compressed) == 0) return error.InvalidFlags;
        if ((flags & flag_infinity) != 0) {
            if ((flags & flag_sign) != 0) return error.InvalidFlags;
            if (!payload_is_zero(bytes)) return error.NonCanonical;
            return identity;
        }
        var c1_buf: [48]u8 = bytes[0..48].*;
        c1_buf[0] &= ~flag_mask;
        const xc1 = Fp.from_bytes_be(&c1_buf) catch return error.NonCanonical;
        const xc0 = Fp.from_bytes_be(bytes[48..96]) catch return error.NonCanonical;
        const x: Fp2 = .{ .c0 = xc0, .c1 = xc1 };
        const rhs = x.square().mul(&x).add(&Fp2.b_twist);
        const y_root = rhs.sqrt() orelse return error.NotOnCurve;
        const want_largest = (flags & flag_sign) != 0;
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

    /// Encode G2 point in Zcash canonical 96-byte compressed format (x.c1 || x.c0).
    pub fn to_compressed(self: *const G2Affine) [compressed_size]u8 {
        assert(self.is_valid_repr());
        assert(self.is_on_curve());
        var out = [_]u8{0} ** compressed_size;
        if (self.infinity) {
            out[0] = flag_compressed | flag_infinity;
            return out;
        }
        const c1_bytes = self.x.c1.to_bytes_be();
        const c0_bytes = self.x.c0.to_bytes_be();
        assert((c1_bytes[0] & flag_mask) == 0);
        @memcpy(out[0..48], &c1_bytes);
        @memcpy(out[48..96], &c0_bytes);
        out[0] |= flag_compressed;
        if (self.y.lexicographically_largest()) out[0] |= flag_sign;
        return out;
    }

    /// Decode Zcash canonical 192-byte uncompressed G2 point (x.c1||x.c0||y.c1||y.c0).
    pub fn from_uncompressed(bytes: []const u8) Error!G2Affine {
        if (bytes.len != uncompressed_size) return error.InvalidLength;
        const flags = bytes[0] & flag_mask;
        if ((flags & flag_compressed) != 0) return error.InvalidFlags;
        if ((flags & flag_sign) != 0) return error.InvalidFlags;
        if ((flags & flag_infinity) != 0) {
            if (!payload_is_zero(bytes)) return error.NonCanonical;
            return identity;
        }
        const xc1 = Fp.from_bytes_be(bytes[0..48]) catch return error.NonCanonical;
        const xc0 = Fp.from_bytes_be(bytes[48..96]) catch return error.NonCanonical;
        const yc1 = Fp.from_bytes_be(bytes[96..144]) catch return error.NonCanonical;
        const yc0 = Fp.from_bytes_be(bytes[144..192]) catch return error.NonCanonical;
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

    /// Encode G2 point in Zcash canonical 192-byte uncompressed format.
    pub fn to_uncompressed(self: *const G2Affine) [uncompressed_size]u8 {
        assert(self.is_valid_repr());
        assert(self.is_on_curve());
        var out = [_]u8{0} ** uncompressed_size;
        if (self.infinity) {
            out[0] = flag_infinity;
            return out;
        }
        const xc1 = self.x.c1.to_bytes_be();
        const xc0 = self.x.c0.to_bytes_be();
        const yc1 = self.y.c1.to_bytes_be();
        const yc0 = self.y.c0.to_bytes_be();
        assert((xc1[0] & flag_mask) == 0);
        @memcpy(out[0..48], &xc1);
        @memcpy(out[48..96], &xc0);
        @memcpy(out[96..144], &yc1);
        @memcpy(out[144..192], &yc0);
        return out;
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
        const x_eq = self.x.mul(&other.z).eql(&other.x.mul(&self.z));
        const y_eq = self.y.mul(&other.z).eql(&other.y.mul(&self.z));
        return x_eq and y_eq;
    }

    pub fn neg(self: *const G2Projective) G2Projective {
        assert(self.is_valid_repr());
        if (self.is_identity()) return identity;
        const res: G2Projective = .{ .x = self.x, .y = self.y.neg(), .z = self.z };
        assert(res.is_valid_repr());
        return res;
    }

    /// Renes-Costello-Batina (2015) Algorithm 9 complete doubling on E2(Fp2).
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

    /// Renes-Costello-Batina (2015) Algorithm 7 complete addition on E2(Fp2).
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

    /// Renes-Costello-Batina (2015) Algorithm 8 complete mixed addition (affine rhs).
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

    pub fn sub(self: *const G2Projective, other: *const G2Projective) G2Projective {
        assert(self.is_valid_repr());
        assert(other.is_valid_repr());
        const neg_other = other.neg();
        return self.add(&neg_other);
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
                if (((word >> @intCast(bit_index)) & 1) == 1) {
                    acc = acc.add(self);
                }
            }
        }
        assert(acc.is_valid_repr());
        return acc;
    }

    pub fn mul_by_x_abs(self: *const G2Projective) G2Projective {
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

fn payload_is_zero(bytes: []const u8) bool {
    assert(bytes.len == compressed_size or bytes.len == uncompressed_size);
    var acc: u8 = bytes[0] & ~flag_mask;
    for (bytes[1..]) |b| acc |= b;
    assert((acc == 0) == ((bytes[0] & ~flag_mask) == 0 and std.mem.allEqual(u8, bytes[1..], 0)));
    return acc == 0;
}

comptime {
    assert(compressed_size == 96);
    assert(uncompressed_size == 192);
    assert(G2Affine.identity.is_valid_repr());
    assert(G2Affine.generator.is_valid_repr());
    assert(G2Projective.identity.is_valid_repr());
    assert(G2Projective.generator.is_valid_repr());
    assert(psi_cx.is_canonical());
    assert(psi_cy.is_canonical());
}

// --- Tests ---

fn random_fr(rng: std.Random) Fr {
    var raw: [4]u64 = undefined;
    for (0..4) |i| raw[i] = rng.int(u64);
    raw[3] &= (@as(u64, 1) << 62) - 1;
    return Fr.from_raw_unchecked(raw);
}

test "G2 known answer vectors: G2, 2G2, 3G2, -G2, identity, and order r" {
    try std.testing.expect(G2Affine.generator.is_on_curve());
    try std.testing.expect(G2Affine.generator.is_torsion_free());

    var k_g2: [96]u8 = undefined;
    var k_2g2: [96]u8 = undefined;
    var k_3g2: [96]u8 = undefined;
    var k_neg_g2: [96]u8 = undefined;
    _ = try std.fmt.hexToBytes(
        &k_g2,
        "93e02b6052719f607dacd3a088274f65596bd0d09920b61a" ++
            "b5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e" ++
            "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02" ++
            "b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8",
    );
    _ = try std.fmt.hexToBytes(
        &k_2g2,
        "aa4edef9c1ed7f729f520e47730a124fd70662a904ba1074" ++
            "728114d1031e1572c6c886f6b57ec72a6178288c47c33577" ++
            "1638533957d540a9d2370f17cc7ed5863bc0b995b8825e0e" ++
            "e1ea1e1e4d00dbae81f14b0bf3611b78c952aacab827a053",
    );
    _ = try std.fmt.hexToBytes(
        &k_3g2,
        "89380275bbc8e5dcea7dc4dd7e0550ff2ac480905396eda5" ++
            "5062650f8d251c96eb480673937cc6d9d6a44aaa56ca66dc" ++
            "122915c824a0857e2ee414a3dccb23ae691ae54329781315" ++
            "a0c75df1c04d6d7a50a030fc866f09d516020ef82324afae",
    );
    _ = try std.fmt.hexToBytes(
        &k_neg_g2,
        "b3e02b6052719f607dacd3a088274f65596bd0d09920b61a" ++
            "b5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e" ++
            "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02" ++
            "b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8",
    );

    try std.testing.expectEqualSlices(u8, &k_g2, &G2Affine.generator.to_compressed());
    try std.testing.expect((try G2Affine.from_compressed(&k_g2)).eql(&G2Affine.generator));

    const g2_2 = G2Projective.generator.double();
    const g2_2_add = G2Projective.generator.add(&G2Projective.generator);
    const g2_2_mix = G2Projective.generator.add_mixed(&G2Affine.generator);
    try std.testing.expect(g2_2.eql(&g2_2_add));
    try std.testing.expect(g2_2.eql(&g2_2_mix));
    try std.testing.expectEqualSlices(u8, &k_2g2, &g2_2.to_affine().to_compressed());

    const g2_3 = g2_2.add_mixed(&G2Affine.generator);
    try std.testing.expectEqualSlices(u8, &k_3g2, &g2_3.to_affine().to_compressed());
    try std.testing.expect((try G2Affine.from_compressed(&k_3g2)).eql(&g2_3.to_affine()));
    try std.testing.expectEqualSlices(u8, &k_neg_g2, &G2Affine.generator.neg().to_compressed());

    // Identity and uncompressed round-trips.
    const id_c = G2Affine.identity.to_compressed();
    try std.testing.expectEqual(@as(u8, 0xc0), id_c[0]);
    try std.testing.expect((try G2Affine.from_compressed(&id_c)).is_identity());
    const id_u = G2Affine.identity.to_uncompressed();
    try std.testing.expectEqual(@as(u8, 0x40), id_u[0]);
    try std.testing.expect((try G2Affine.from_uncompressed(&id_u)).is_identity());
    const gen_u = G2Affine.generator.to_uncompressed();
    try std.testing.expect((try G2Affine.from_uncompressed(&gen_u)).eql(&G2Affine.generator));

    // Order r check: (r - 1) * G2 + G2 == O.
    const rm1 = Fr.one.neg();
    const rm1_g = G2Projective.generator.mul_scalar(&rm1);
    try std.testing.expect(rm1_g.to_affine().eql(&G2Affine.generator.neg()));
    try std.testing.expect(rm1_g.add_mixed(&G2Affine.generator).is_identity());
}

test "G2 off-subgroup and off-curve encodings rejected" {
    // 1. Exact 13-torsion point and x = 1 + 2u off-subgroup point on E2(Fp2).
    var tor13: [96]u8 = undefined;
    _ = try std.fmt.hexToBytes(
        &tor13,
        "b08ac4704eb4303f0bff0e6d6154a52d8dbaa37d8c2fc206" ++
            "5aec7d9a6be88b7f1ecbdd7dbc6ac1e501fc29185d07094f" ++
            "11cc3c284fcd86356dd169fd98573d386a1bd85ba55da643" ++
            "2350e8c1b6dab5df2122109e438ed34e231cb66d80a9e1f4",
    );
    try std.testing.expectError(error.NotInSubgroup, G2Affine.from_compressed(&tor13));

    var off_sub = [_]u8{0} ** 96;
    off_sub[0] = 0x80;
    off_sub[47] = 0x02; // x.c1 = 2
    off_sub[95] = 0x01; // x.c0 = 1
    try std.testing.expectError(error.NotInSubgroup, G2Affine.from_compressed(&off_sub));

    // x = 0 gives y^2 = 4(1 + u), which is a non-square in Fp2 -> NotOnCurve.
    var zero_x = [_]u8{0} ** 96;
    zero_x[0] = 0x80;
    try std.testing.expectError(error.NotOnCurve, G2Affine.from_compressed(&zero_x));

    const x_off: Fp2 = .{ .c0 = Fp.from_u64(1), .c1 = Fp.from_u64(2) };
    const y_off = x_off.square().mul(&x_off).add(&Fp2.b_twist).sqrt().?;
    var off_sub_u: [192]u8 = undefined;
    @memcpy(off_sub_u[0..48], &x_off.c1.to_bytes_be());
    @memcpy(off_sub_u[48..96], &x_off.c0.to_bytes_be());
    @memcpy(off_sub_u[96..144], &y_off.c1.to_bytes_be());
    @memcpy(off_sub_u[144..192], &y_off.c0.to_bytes_be());
    try std.testing.expectError(error.NotInSubgroup, G2Affine.from_uncompressed(&off_sub_u));

    // 2. Off-curve point rejection (uncompressed perturbation and compressed NQR).
    var bad_curve_u = G2Affine.generator.to_uncompressed();
    bad_curve_u[191] ^= 1;
    try std.testing.expectError(error.NotOnCurve, G2Affine.from_uncompressed(&bad_curve_u));

    var found_nqr = false;
    for (1..32) |v| {
        const xv: Fp2 = .{ .c0 = Fp.from_u64(@intCast(v)), .c1 = Fp.from_u64(@intCast(v + 3)) };
        if (xv.square().mul(&xv).add(&Fp2.b_twist).sqrt() == null) {
            var cbuf: [96]u8 = undefined;
            @memcpy(cbuf[0..48], &xv.c1.to_bytes_be());
            @memcpy(cbuf[48..96], &xv.c0.to_bytes_be());
            cbuf[0] |= 0x80;
            try std.testing.expectError(error.NotOnCurve, G2Affine.from_compressed(&cbuf));
            found_nqr = true;
            break;
        }
    }
    try std.testing.expect(found_nqr);
}

test "G2 malformed flags, non-canonical coordinates, and invalid lengths rejected" {
    // Invalid flags, non-zero infinity payload, non-canonical coordinates, bad lengths.
    var bad_inf_sign = [_]u8{0} ** 96;
    bad_inf_sign[0] = 0xe0;
    try std.testing.expectError(error.InvalidFlags, G2Affine.from_compressed(&bad_inf_sign));

    var bad_inf_payload = [_]u8{0} ** 96;
    bad_inf_payload[0] = 0xc0;
    bad_inf_payload[95] = 1;
    try std.testing.expectError(error.NonCanonical, G2Affine.from_compressed(&bad_inf_payload));

    var non_canon_c0 = G2Affine.generator.to_compressed();
    @memset(non_canon_c0[48..96], 0xff);
    try std.testing.expectError(error.NonCanonical, G2Affine.from_compressed(&non_canon_c0));

    var uncomp_with_comp_flag = G2Affine.generator.to_uncompressed();
    uncomp_with_comp_flag[0] |= 0x80;
    try std.testing.expectError(
        error.InvalidFlags,
        G2Affine.from_uncompressed(&uncomp_with_comp_flag),
    );

    try std.testing.expectError(
        error.InvalidLength,
        G2Affine.from_compressed(bad_inf_payload[0..95]),
    );
    try std.testing.expectError(
        error.InvalidLength,
        G2Affine.from_uncompressed(&bad_inf_payload),
    );
}

test "G2 seeded group laws and complete formula edge cases" {
    const g = G2Projective.generator;
    const o = G2Projective.identity;
    try std.testing.expect(o.double().is_identity());
    try std.testing.expect(o.add(&o).is_identity());
    try std.testing.expect(o.add(&g).eql(&g));
    try std.testing.expect(g.add(&o).eql(&g));
    try std.testing.expect(o.add_mixed(&G2Affine.generator).eql(&g));
    try std.testing.expect(g.add_mixed(&G2Affine.identity).eql(&g));
    try std.testing.expect(g.add(&g.neg()).is_identity());
    try std.testing.expect(g.add_mixed(&G2Affine.generator.neg()).is_identity());

    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_4732);
    const rng = prng.random();
    for (0..6) |_| {
        const a = random_fr(rng);
        const b = random_fr(rng);
        const pa = g.mul_scalar(&a);
        const pb = g.mul_scalar(&b);
        const pab = g.mul_scalar(&a.add(&b));
        try std.testing.expect(pa.add(&pb).eql(&pab));
        try std.testing.expect(pa.add_mixed(&pb.to_affine()).eql(&pab));
        try std.testing.expect(pa.mul_scalar(&b).eql(&g.mul_scalar(&a.mul(&b))));

        const pa_aff = pa.to_affine();
        const cbytes = pa_aff.to_compressed();
        const ubytes = pa_aff.to_uncompressed();
        try std.testing.expect((try G2Affine.from_compressed(&cbytes)).eql(&pa_aff));
        try std.testing.expect((try G2Affine.from_uncompressed(&ubytes)).eql(&pa_aff));
    }
}
