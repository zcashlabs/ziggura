//! BLS12-381 dodecic extension field Fp12 = Fp6[w] / (w^2 - v).
//! Elements are represented as c0 + c1*w with canonical Fp6 components.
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

/// xi^((p - 1) / 6) in Fp2 for Frobenius p on w.
pub const frob_c1: Fp2 = .{
    .c0 = .{ .limbs = .{
        0x07089552b319d465, 0xc6695f92b50a8313, 0x97e83cccd117228f,
        0xa35baecab2dc29ee, 0x1ce393ea5daace4d, 0x08f2220fb0fb66eb,
    } },
    .c1 = .{ .limbs = .{
        0xb2f66aad4ce5d646, 0x5842a06bfc497cec, 0xcf4895d42599d394,
        0xc11b9cba40a8e8d0, 0x2e3813cbe5a0de89, 0x110eefda88847faf,
    } },
};

/// xi^((p^2 - 1) / 6) in Fp (pure base field element) for Frobenius p^2 on w.
pub const frob2_c1: Fp = .{ .limbs = .{
    0xecfb361b798dba3a, 0xc100ddb891865a2c, 0x0ec08ff1232bda8e,
    0xd5c13cc6f1ca4721, 0x47222a47bf7b5c04, 0x0110f184e51c5f59,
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
        const res: Fp12 = .{
            .c0 = self.c0.add(&other.c0),
            .c1 = self.c1.add(&other.c1),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn sub(self: *const Fp12, other: *const Fp12) Fp12 {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const res: Fp12 = .{
            .c0 = self.c0.sub(&other.c0),
            .c1 = self.c1.sub(&other.c1),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn neg(self: *const Fp12) Fp12 {
        assert(self.is_canonical());
        const res: Fp12 = .{
            .c0 = self.c0.neg(),
            .c1 = self.c1.neg(),
        };
        assert(res.is_canonical());
        return res;
    }

    /// Frobenius p^6: (c0 + c1*w) -> (c0 - c1*w). Equals inverse in G_{Phi_6}.
    pub fn conjugate(self: *const Fp12) Fp12 {
        assert(self.is_canonical());
        const res: Fp12 = .{
            .c0 = self.c0,
            .c1 = self.c1.neg(),
        };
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
        const res: Fp12 = .{
            .c0 = c0,
            .c1 = ab.double(),
        };
        assert(res.is_canonical());
        return res;
    }

    /// Granger-Scott fast squaring valid for elements in the cyclotomic subgroup G_{Phi_6}.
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

    /// Sparse multiply by (c0 + c1*v) + (c4*v)*w for Miller loop line evaluation.
    pub fn mul_by_014(self: *const Fp12, c0: *const Fp2, c1: *const Fp2, c4: *const Fp2) Fp12 {
        assert(self.is_canonical());
        assert(c0.is_canonical());
        assert(c1.is_canonical());
        assert(c4.is_canonical());
        const aa = self.c0.mul_by_01(c0, c1);
        const bb = self.c1.mul_by_1(c4);
        const o = c1.add(c4);
        const new_c1 = self.c0.add(&self.c1).mul_by_01(c0, &o).sub(&aa).sub(&bb);
        const new_c0 = bb.mul_by_nonresidue().add(&aa);
        const res: Fp12 = .{ .c0 = new_c0, .c1 = new_c1 };
        assert(res.is_canonical());
        return res;
    }

    pub fn invert(self: *const Fp12) ?Fp12 {
        assert(self.is_canonical());
        const norm = self.c0.square().sub(&self.c1.square().mul_by_nonresidue());
        const t = norm.invert() orelse return null;
        const res: Fp12 = .{
            .c0 = self.c0.mul(&t),
            .c1 = self.c1.mul(&t).neg(),
        };
        assert(res.is_canonical());
        assert(self.mul(&res).is_one());
        return res;
    }

    /// Frobenius endomorphism a -> a^p.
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

    /// Frobenius endomorphism a -> a^(p^2).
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

    pub fn pow_u64(self: *const Fp12, exp: u64) Fp12 {
        assert(self.is_canonical());
        var res = one;
        var started = false;
        var bit_index: u32 = 64;
        while (bit_index > 0) {
            bit_index -= 1;
            if (started) res = res.square();
            if (((exp >> @intCast(bit_index)) & 1) == 1) {
                res = if (started) res.mul(self) else self.*;
                started = true;
            }
        }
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

const Fp4Pair = struct {
    c0: Fp2,
    c1: Fp2,
};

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
    assert(@sizeOf(Fp12) == 576);
    assert(Fp12.zero.is_canonical());
    assert(Fp12.one.is_canonical());
    assert(frob_c1.is_canonical());
    assert(frob2_c1.is_canonical());
}

// --- Tests ---

fn random_fp(rng: std.Random) Fp {
    var raw: [6]u64 = undefined;
    for (0..6) |i| raw[i] = rng.int(u64);
    raw[5] &= (@as(u64, 1) << 60) - 1;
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

fn pow_fp_limbs(base: *const Fp12, exp: *const [6]u64) Fp12 {
    var res = Fp12.one;
    var started = false;
    var limb_index: u32 = 6;
    while (limb_index > 0) {
        limb_index -= 1;
        const word = exp[limb_index];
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

test "Fp12 Frobenius matches literal p-th power and cyclotomic squaring matches square" {
    try std.testing.expect(Fp12.zero.invert() == null);
    try std.testing.expect(frob_c1.square().eql(&fp6.frob_c1));
    try std.testing.expect(frob2_c1.square().eql(&fp6.frob2_c1));

    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_4612);
    const rng = prng.random();
    const a = random_fp12(rng);

    // Direct independent check: frobenius_map_1(a) == a^p!
    try std.testing.expect(a.frobenius_map_1().eql(&pow_fp_limbs(&a, &fp.modulus)));
    try std.testing.expect(a.frobenius_map_1().frobenius_map_1().eql(&a.frobenius_map_2()));

    // Applying frobenius_map_2 three times gives a^(p^6) == conjugate(a).
    const f6 = a.frobenius_map_2().frobenius_map_2().frobenius_map_2();
    try std.testing.expect(f6.eql(&a.conjugate()));

    // Project a into G_{Phi_6} via easy part (p^6 - 1)(p^2 + 1).
    const t0 = a.conjugate().mul(&a.invert().?);
    const cyc = t0.frobenius_map_2().mul(&t0);
    try std.testing.expect(cyc.conjugate().eql(&cyc.invert().?));
    try std.testing.expect(cyc.cyclotomic_square().eql(&cyc.square()));
}

test "Fp12 seeded algebraic property tests and mul_by_014" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_1212);
    const rng = prng.random();
    for (0..16) |_| {
        const a = random_fp12(rng);
        const b = random_fp12(rng);
        const c = random_fp12(rng);
        const lc0 = random_fp2(rng);
        const lc1 = random_fp2(rng);
        const lc4 = random_fp2(rng);

        try std.testing.expect(a.add(&b).eql(&b.add(&a)));
        try std.testing.expect(a.mul(&b).eql(&b.mul(&a)));
        try std.testing.expect(a.mul(&b).mul(&c).eql(&a.mul(&b.mul(&c))));
        try std.testing.expect(a.mul(&b.add(&c)).eql(&a.mul(&b).add(&a.mul(&c))));
        try std.testing.expect(a.mul(&a).eql(&a.square()));

        const full: Fp12 = .{
            .c0 = .{ .c0 = lc0, .c1 = lc1, .c2 = Fp2.zero },
            .c1 = .{ .c0 = Fp2.zero, .c1 = lc4, .c2 = Fp2.zero },
        };
        try std.testing.expect(a.mul_by_014(&lc0, &lc1, &lc4).eql(&a.mul(&full)));

        if (!a.is_zero()) {
            const inv_a = a.invert().?;
            try std.testing.expect(a.mul(&inv_a).is_one());
        }
    }
}
