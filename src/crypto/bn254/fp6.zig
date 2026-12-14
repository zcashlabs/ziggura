//! BN254 cubic extension field Fq6 = Fq2[v] / (v^3 - (9 + t)).
const std = @import("std");
const assert = std.debug.assert;
const fp = @import("fp.zig");
const fp2 = @import("fp2.zig");
const Fp = fp.Fp;
const Fp2 = fp2.Fp2;

/// xi^((q - 1) / 3) for Frobenius q on v.
pub const frob_c1: Fp2 = .{
    .c0 = .{ .limbs = .{
        0xb5773b104563ab30, 0x347f91c8a9aa6454, 0x7a007127242e0991, 0x1956bcd8118214ec,
    } },
    .c1 = .{ .limbs = .{
        0x6e849f1ea0aa4757, 0xaa1c7b6d89f89141, 0xb6e713cdfae0ca3a, 0x26694fbb4e82ebc3,
    } },
};

/// xi^(2 * (q - 1) / 3) for Frobenius q on v^2.
pub const frob_c2: Fp2 = .{
    .c0 = .{ .limbs = .{
        0x7361d77f843abe92, 0xa5bb2bd3273411fb, 0x9c941f314b3e2399, 0x15df9cddbb9fd3ec,
    } },
    .c1 = .{ .limbs = .{
        0x5dddfd154bd8c949, 0x62cb29a5a4445b60, 0x37bc870a0c7dd2b9, 0x24830a9d3171f0fd,
    } },
};

/// xi^((q^2 - 1) / 3) in Fq for Frobenius q^2 on v.
pub const frob2_c1: Fp = .{ .limbs = .{
    0x3350c88e13e80b9c, 0x7dce557cdb5e56b9, 0x6001b4b8b615564a, 0x2682e617020217e0,
} };

/// xi^(2 * (q^2 - 1) / 3) in Fq for Frobenius q^2 on v^2.
pub const frob2_c2: Fp = .{ .limbs = .{
    0x71930c11d782e155, 0xa6bb947cffbe3323, 0xaa303344d4741444, 0x2c3b3f0d26594943,
} };

pub const Fp6 = struct {
    c0: Fp2,
    c1: Fp2,
    c2: Fp2,

    pub const zero: Fp6 = .{ .c0 = Fp2.zero, .c1 = Fp2.zero, .c2 = Fp2.zero };
    pub const one: Fp6 = .{ .c0 = Fp2.one, .c1 = Fp2.zero, .c2 = Fp2.zero };

    pub fn is_canonical(self: *const Fp6) bool {
        comptime assert(@sizeOf(Fp6) == 3 * @sizeOf(Fp2));
        return self.c0.is_canonical() and self.c1.is_canonical() and self.c2.is_canonical();
    }

    pub fn is_zero(self: *const Fp6) bool {
        assert(self.is_canonical());
        const res = self.c0.is_zero() and self.c1.is_zero() and self.c2.is_zero();
        assert(res == self.eql(&zero));
        return res;
    }

    pub fn is_one(self: *const Fp6) bool {
        assert(self.is_canonical());
        const res = self.c0.is_one() and self.c1.is_zero() and self.c2.is_zero();
        assert(res == self.eql(&one));
        return res;
    }

    pub fn eql(self: *const Fp6, other: *const Fp6) bool {
        assert(self.is_canonical());
        assert(other.is_canonical());
        return self.c0.eql(&other.c0) and self.c1.eql(&other.c1) and self.c2.eql(&other.c2);
    }

    pub fn add(self: *const Fp6, other: *const Fp6) Fp6 {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const res: Fp6 = .{
            .c0 = self.c0.add(&other.c0),
            .c1 = self.c1.add(&other.c1),
            .c2 = self.c2.add(&other.c2),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn double(self: *const Fp6) Fp6 {
        assert(self.is_canonical());
        const res: Fp6 = .{
            .c0 = self.c0.double(),
            .c1 = self.c1.double(),
            .c2 = self.c2.double(),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn sub(self: *const Fp6, other: *const Fp6) Fp6 {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const res: Fp6 = .{
            .c0 = self.c0.sub(&other.c0),
            .c1 = self.c1.sub(&other.c1),
            .c2 = self.c2.sub(&other.c2),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn neg(self: *const Fp6) Fp6 {
        assert(self.is_canonical());
        const res: Fp6 = .{
            .c0 = self.c0.neg(),
            .c1 = self.c1.neg(),
            .c2 = self.c2.neg(),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn mul(self: *const Fp6, other: *const Fp6) Fp6 {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const t0 = self.c0.mul(&other.c0);
        const t1 = self.c1.mul(&other.c1);
        const t2 = self.c2.mul(&other.c2);

        const c0 = self.c1.add(&self.c2)
            .mul(&other.c1.add(&other.c2))
            .sub(&t1)
            .sub(&t2)
            .mul_by_nonresidue()
            .add(&t0);
        const c1 = self.c0.add(&self.c1)
            .mul(&other.c0.add(&other.c1))
            .sub(&t0)
            .sub(&t1)
            .add(&t2.mul_by_nonresidue());
        const c2 = self.c0.add(&self.c2)
            .mul(&other.c0.add(&other.c2))
            .sub(&t0)
            .sub(&t2)
            .add(&t1);

        const res: Fp6 = .{ .c0 = c0, .c1 = c1, .c2 = c2 };
        assert(res.is_canonical());
        return res;
    }

    pub fn square(self: *const Fp6) Fp6 {
        assert(self.is_canonical());
        const s0 = self.c0.square();
        const s1 = self.c0.mul(&self.c1).double();
        const s2 = self.c0.sub(&self.c1).add(&self.c2).square();
        const s3 = self.c1.mul(&self.c2).double();
        const s4 = self.c2.square();
        const res: Fp6 = .{
            .c0 = s3.mul_by_nonresidue().add(&s0),
            .c1 = s4.mul_by_nonresidue().add(&s1),
            .c2 = s1.add(&s2).add(&s3).sub(&s0).sub(&s4),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn mul_by_nonresidue(self: *const Fp6) Fp6 {
        assert(self.is_canonical());
        const res: Fp6 = .{
            .c0 = self.c2.mul_by_nonresidue(),
            .c1 = self.c0,
            .c2 = self.c1,
        };
        assert(res.is_canonical());
        return res;
    }

    /// Sparse multiply by b0 (element of Fq2).
    pub fn mul_by_0(self: *const Fp6, b0: *const Fp2) Fp6 {
        assert(self.is_canonical());
        assert(b0.is_canonical());
        const res: Fp6 = .{
            .c0 = self.c0.mul(b0),
            .c1 = self.c1.mul(b0),
            .c2 = self.c2.mul(b0),
        };
        assert(res.is_canonical());
        return res;
    }

    /// Sparse multiply by b0 + b1*v.
    pub fn mul_by_01(self: *const Fp6, b0: *const Fp2, b1: *const Fp2) Fp6 {
        assert(self.is_canonical());
        assert(b0.is_canonical());
        assert(b1.is_canonical());
        const aa = self.c0.mul(b0);
        const bb = self.c1.mul(b1);
        const t1 = self.c1.add(&self.c2).mul(b1).sub(&bb).mul_by_nonresidue().add(&aa);
        const t2 = b0.add(b1).mul(&self.c0.add(&self.c1)).sub(&aa).sub(&bb);
        const t3 = self.c0.add(&self.c2).mul(b0).sub(&aa).add(&bb);
        const res: Fp6 = .{ .c0 = t1, .c1 = t2, .c2 = t3 };
        assert(res.is_canonical());
        return res;
    }

    pub fn invert(self: *const Fp6) ?Fp6 {
        assert(self.is_canonical());
        const c0 = self.c0.square().sub(&self.c1.mul(&self.c2).mul_by_nonresidue());
        const c1 = self.c2.square().mul_by_nonresidue().sub(&self.c0.mul(&self.c1));
        const c2 = self.c1.square().sub(&self.c0.mul(&self.c2));
        const norm = self.c1.mul(&c2)
            .add(&self.c2.mul(&c1))
            .mul_by_nonresidue()
            .add(&self.c0.mul(&c0));
        const t = norm.invert() orelse return null;
        const res: Fp6 = .{ .c0 = c0.mul(&t), .c1 = c1.mul(&t), .c2 = c2.mul(&t) };
        assert(res.is_canonical());
        assert(self.mul(&res).is_one());
        return res;
    }

    pub fn frobenius_map_1(self: *const Fp6) Fp6 {
        assert(self.is_canonical());
        const res: Fp6 = .{
            .c0 = self.c0.conjugate(),
            .c1 = self.c1.conjugate().mul(&frob_c1),
            .c2 = self.c2.conjugate().mul(&frob_c2),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn frobenius_map_2(self: *const Fp6) Fp6 {
        assert(self.is_canonical());
        const res: Fp6 = .{
            .c0 = self.c0,
            .c1 = self.c1.mul_fp(&frob2_c1),
            .c2 = self.c2.mul_fp(&frob2_c2),
        };
        assert(res.is_canonical());
        return res;
    }
};

comptime {
    assert(@sizeOf(Fp6) == 192);
    assert(Fp6.zero.is_canonical());
    assert(Fp6.one.is_canonical());
    assert(frob_c1.is_canonical());
    assert(frob_c2.is_canonical());
    assert(frob2_c1.is_canonical());
    assert(frob2_c2.is_canonical());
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

test "BN254 Fp6 sparse muls, Frobenius, and seeded algebraic properties" {
    try std.testing.expect(Fp6.zero.invert() == null);
    try std.testing.expect(frob_c1.square().eql(&frob_c2));
    try std.testing.expect(frob2_c1.square().eql(&frob2_c2));
    try std.testing.expect(frob2_c1.mul(&frob2_c2).is_one());

    var prng = std.Random.DefaultPrng.init(0x424e_3235_345f_4636);
    const rng = prng.random();
    for (0..24) |_| {
        const a = random_fp6(rng);
        const b = random_fp6(rng);
        const b0 = random_fp2(rng);
        const b1 = random_fp2(rng);
        try std.testing.expect(a.mul(&b).eql(&b.mul(&a)));
        try std.testing.expect(a.mul(&a).eql(&a.square()));
        const full_0: Fp6 = .{ .c0 = b0, .c1 = Fp2.zero, .c2 = Fp2.zero };
        const full_01: Fp6 = .{ .c0 = b0, .c1 = b1, .c2 = Fp2.zero };
        try std.testing.expect(a.mul_by_0(&b0).eql(&a.mul(&full_0)));
        try std.testing.expect(a.mul_by_01(&b0, &b1).eql(&a.mul(&full_01)));
        try std.testing.expect(a.frobenius_map_1().frobenius_map_1().eql(&a.frobenius_map_2()));
        const f6 = a.frobenius_map_2().frobenius_map_2().frobenius_map_2();
        try std.testing.expect(f6.eql(&a));
        if (!a.is_zero()) try std.testing.expect(a.mul(&a.invert().?).is_one());
    }
}
