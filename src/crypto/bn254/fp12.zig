//! BN254 dodecic extension field Fq12 = Fq6[w] / (w^2 - v).
//! Includes D-type twist sparse mul_by_034, Granger-Scott cyclotomic squaring, and Frobenius maps.
const std = @import("std");
const assert = std.debug.assert;
const fp = @import("fp.zig");
const fr = @import("fr.zig");
const fp2 = @import("fp2.zig");
const fp6 = @import("fp6.zig");
const Fp = fp.Fp;
const Fr = fr.Fr;
const Fp2 = fp2.Fp2;
const Fp6 = fp6.Fp6;

/// xi^((q - 1) / 6) for Frobenius q on w.
pub const frob_c1: Fp2 = .{
    .c0 = .{ .limbs = .{
        0xaf9ba69633144907, 0xca6b1d7387afb78a, 0x11bded5ef08a2087, 0x02f34d751a1f3a7c,
    } },
    .c1 = .{ .limbs = .{
        0xa222ae234c492d72, 0xd00f02a4565de15b, 0xdc2ff3a253dfc926, 0x10a75716b3899551,
    } },
};

/// xi^((q^2 - 1) / 6) in Fq for Frobenius q^2 on w.
pub const frob2_c1: Fp = .{ .limbs = .{
    0xca8d800500fa1bf2, 0xf0c5d61468b39769, 0x0e201271ad0d4418, 0x04290f65bad856e6,
} };

pub const Fp12 = struct {
    c0: Fp6,
    c1: Fp6,

    pub const zero: Fp12 = .{ .c0 = Fp6.zero, .c1 = Fp6.zero };
    pub const one: Fp12 = .{ .c0 = Fp6.one, .c1 = Fp6.zero };

    pub fn is_canonical(self: *const Fp12) bool {
        comptime assert(@sizeOf(Fp12) == 2 * @sizeOf(Fp6));
        return self.c0.is_canonical() and self.c1.is_canonical();
    }

    pub fn is_zero(self: *const Fp12) bool {
        assert(self.is_canonical());
        const res = self.c0.is_zero() and self.c1.is_zero();
        assert(res == self.eql(&zero));
        return res;
    }

    pub fn is_one(self: *const Fp12) bool {
        assert(self.is_canonical());
        const res = self.c0.is_one() and self.c1.is_zero();
        assert(res == self.eql(&one));
        return res;
    }

    pub fn eql(self: *const Fp12, other: *const Fp12) bool {
        assert(self.is_canonical());
        assert(other.is_canonical());
        return self.c0.eql(&other.c0) and self.c1.eql(&other.c1);
    }

    pub fn add(self: *const Fp12, other: *const Fp12) Fp12 {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const res: Fp12 = .{ .c0 = self.c0.add(&other.c0), .c1 = self.c1.add(&other.c1) };
        assert(res.is_canonical());
        return res;
    }

    pub fn sub(self: *const Fp12, other: *const Fp12) Fp12 {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const res: Fp12 = .{ .c0 = self.c0.sub(&other.c0), .c1 = self.c1.sub(&other.c1) };
        assert(res.is_canonical());
        return res;
    }

    pub fn neg(self: *const Fp12) Fp12 {
        assert(self.is_canonical());
        const res: Fp12 = .{ .c0 = self.c0.neg(), .c1 = self.c1.neg() };
        assert(res.is_canonical());
        return res;
    }

    pub fn conjugate(self: *const Fp12) Fp12 {
        assert(self.is_canonical());
        const res: Fp12 = .{ .c0 = self.c0, .c1 = self.c1.neg() };
        assert(res.is_canonical());
        return res;
    }

    pub fn mul(self: *const Fp12, other: *const Fp12) Fp12 {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const t0 = self.c0.mul(&other.c0);
        const t1 = self.c1.mul(&other.c1);
        const sum_a = self.c0.add(&self.c1);
        const sum_b = other.c0.add(&other.c1);
        const res: Fp12 = .{
            .c0 = t1.mul_by_nonresidue().add(&t0),
            .c1 = sum_a.mul(&sum_b).sub(&t0).sub(&t1),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn square(self: *const Fp12) Fp12 {
        assert(self.is_canonical());
        const ab = self.c0.mul(&self.c1);
        const c0 = self.c0.add(&self.c1)
            .mul(&self.c0.add(&self.c1.mul_by_nonresidue()))
            .sub(&ab)
            .sub(&ab.mul_by_nonresidue());
        const res: Fp12 = .{ .c0 = c0, .c1 = ab.double() };
        assert(res.is_canonical());
        return res;
    }

    /// Granger-Scott fast squaring in the cyclotomic subgroup G_{Phi_6}.
    pub fn cyclotomic_square(self: *const Fp12) Fp12 {
        assert(self.is_canonical());
        const z0 = self.c0.c0;
        const z4 = self.c0.c1;
        const z3 = self.c0.c2;
        const z2 = self.c1.c0;
        const z1 = self.c1.c1;
        const z5 = self.c1.c2;

        const a = fp4_square(&z0, &z1);
        const new_z0 = a.c0.sub(&z0).double().add(&a.c0);
        const new_z1 = a.c1.add(&z1).double().add(&a.c1);

        const b = fp4_square(&z2, &z3);
        const c = fp4_square(&z4, &z5);
        const new_z4 = b.c0.sub(&z4).double().add(&b.c0);
        const new_z5 = b.c1.add(&z5).double().add(&b.c1);

        const c1_xi = c.c1.mul_by_nonresidue();
        const new_z2 = c1_xi.add(&z2).double().add(&c1_xi);
        const new_z3 = c.c0.sub(&z3).double().add(&c.c0);

        const res: Fp12 = .{
            .c0 = .{ .c0 = new_z0, .c1 = new_z4, .c2 = new_z3 },
            .c1 = .{ .c0 = new_z2, .c1 = new_z1, .c2 = new_z5 },
        };
        assert(res.is_canonical());
        return res;
    }

    /// Sparse multiply by c0 + (c3 + c4*v)*w for BN254 D-type twist Miller loop lines.
    pub fn mul_by_034(self: *const Fp12, c0: *const Fp2, c3: *const Fp2, c4: *const Fp2) Fp12 {
        assert(self.is_canonical());
        assert(c0.is_canonical());
        assert(c3.is_canonical());
        assert(c4.is_canonical());
        const a = self.c0.mul_by_0(c0);
        const b = self.c1.mul_by_01(c3, c4);
        const c0_c3 = c0.add(c3);
        const e = self.c0.add(&self.c1).mul_by_01(&c0_c3, c4);
        const res: Fp12 = .{
            .c0 = b.mul_by_nonresidue().add(&a),
            .c1 = e.sub(&a).sub(&b),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn invert(self: *const Fp12) ?Fp12 {
        assert(self.is_canonical());
        const norm = self.c0.square().sub(&self.c1.square().mul_by_nonresidue());
        const t = norm.invert() orelse return null;
        const res: Fp12 = .{ .c0 = self.c0.mul(&t), .c1 = self.c1.mul(&t).neg() };
        assert(res.is_canonical());
        assert(self.mul(&res).is_one());
        return res;
    }

    pub fn frobenius_map_1(self: *const Fp12) Fp12 {
        assert(self.is_canonical());
        const c0 = self.c0.frobenius_map_1();
        const f1 = self.c1.frobenius_map_1();
        const res: Fp12 = .{
            .c0 = c0,
            .c1 = .{
                .c0 = f1.c0.mul(&frob_c1),
                .c1 = f1.c1.mul(&frob_c1),
                .c2 = f1.c2.mul(&frob_c1),
            },
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn frobenius_map_2(self: *const Fp12) Fp12 {
        assert(self.is_canonical());
        const c0 = self.c0.frobenius_map_2();
        const f1 = self.c1.frobenius_map_2();
        const res: Fp12 = .{
            .c0 = c0,
            .c1 = .{
                .c0 = f1.c0.mul_fp(&frob2_c1),
                .c1 = f1.c1.mul_fp(&frob2_c1),
                .c2 = f1.c2.mul_fp(&frob2_c1),
            },
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn frobenius_map_3(self: *const Fp12) Fp12 {
        assert(self.is_canonical());
        const res = self.frobenius_map_2().frobenius_map_1();
        assert(res.is_canonical());
        return res;
    }

    pub fn pow_fr(self: *const Fp12, scalar: *const Fr) Fp12 {
        assert(self.is_canonical());
        assert(scalar.is_canonical());
        const raw = scalar.to_raw();
        var res = one;
        var started = false;
        var limb_index: u32 = 4;
        while (limb_index > 0) {
            limb_index -= 1;
            const word = raw[limb_index];
            var bit_index: u32 = 64;
            while (bit_index > 0) {
                bit_index -= 1;
                if (started) res = res.square();
                if (((word >> @intCast(bit_index)) & 1) == 1) {
                    res = if (started) res.mul(self) else self.*;
                    started = true;
                }
            }
        }
        assert(res.is_canonical());
        return res;
    }
};

const Fp4Pair = struct { c0: Fp2, c1: Fp2 };

fn fp4_square(a: *const Fp2, b: *const Fp2) Fp4Pair {
    assert(a.is_canonical());
    assert(b.is_canonical());
    const t0 = a.square();
    const t1 = b.square();
    const c0 = t1.mul_by_nonresidue().add(&t0);
    const c1 = a.add(b).square().sub(&t0).sub(&t1);
    assert(c0.is_canonical());
    assert(c1.is_canonical());
    return .{ .c0 = c0, .c1 = c1 };
}

comptime {
    assert(@sizeOf(Fp12) == 384);
    assert(Fp12.zero.is_canonical());
    assert(Fp12.one.is_canonical());
    assert(frob_c1.is_canonical());
    assert(frob2_c1.is_canonical());
}

// --- Tests ---

fn random_fp(rng: std.Random) Fp {
    var raw: [4]u64 = undefined;
    for (0..4) |i| raw[i] = rng.int(u64);
    raw[3] &= (@as(u64, 1) << 61) - 1;
    return Fp.from_raw_unchecked(raw);
}

fn random_fp2(rng: std.Random) Fp2 {
    return .{ .c0 = random_fp(rng), .c1 = random_fp(rng) };
}

fn random_fp6(rng: std.Random) Fp6 {
    return .{ .c0 = random_fp2(rng), .c1 = random_fp2(rng), .c2 = random_fp2(rng) };
}

fn random_fp12(rng: std.Random) Fp12 {
    return .{ .c0 = random_fp6(rng), .c1 = random_fp6(rng) };
}

fn pow_q(base: *const Fp12) Fp12 {
    var res = Fp12.one;
    var started = false;
    var limb_index: u32 = 4;
    while (limb_index > 0) {
        limb_index -= 1;
        const word = fp.modulus[limb_index];
        var bit_index: u32 = 64;
        while (bit_index > 0) {
            bit_index -= 1;
            if (started) res = res.square();
            if (((word >> @intCast(bit_index)) & 1) == 1) {
                res = if (started) res.mul(base) else base.*;
                started = true;
            }
        }
    }
    return res;
}

test "BN254 Fp12 Frobenius matches literal q-th power, cyclotomic_square, and mul_by_034" {
    try std.testing.expect(Fp12.zero.invert() == null);
    try std.testing.expect(frob_c1.square().eql(&fp6.frob_c1));
    try std.testing.expect(frob2_c1.square().eql(&fp6.frob2_c1));

    var prng = std.Random.DefaultPrng.init(0x424e_3235_345f_1212);
    const rng = prng.random();
    const a = random_fp12(rng);
    try std.testing.expect(a.frobenius_map_1().eql(&pow_q(&a)));
    try std.testing.expect(a.frobenius_map_1().frobenius_map_1().eql(&a.frobenius_map_2()));
    try std.testing.expect(a.frobenius_map_2().frobenius_map_1().eql(&a.frobenius_map_3()));
    try std.testing.expect(
        a.frobenius_map_2().frobenius_map_2().frobenius_map_2().eql(&a.conjugate()),
    );

    const t0 = a.conjugate().mul(&a.invert().?);
    const cyc = t0.frobenius_map_2().mul(&t0);
    try std.testing.expect(cyc.conjugate().eql(&cyc.invert().?));
    try std.testing.expect(cyc.cyclotomic_square().eql(&cyc.square()));

    for (0..12) |_| {
        const x = random_fp12(rng);
        const lc0 = random_fp2(rng);
        const lc3 = random_fp2(rng);
        const lc4 = random_fp2(rng);
        const full: Fp12 = .{
            .c0 = .{ .c0 = lc0, .c1 = Fp2.zero, .c2 = Fp2.zero },
            .c1 = .{ .c0 = lc3, .c1 = lc4, .c2 = Fp2.zero },
        };
        try std.testing.expect(x.mul_by_034(&lc0, &lc3, &lc4).eql(&x.mul(&full)));
    }
}
