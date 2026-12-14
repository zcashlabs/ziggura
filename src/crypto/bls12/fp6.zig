//! BLS12-381 cubic extension field Fp6 = Fp2[v] / (v^3 - (u + 1)).
//! Elements are represented as c0 + c1*v + c2*v^2 with canonical Fp2 components.
const std = @import("std");
const assert = std.debug.assert;
const fp = @import("fp.zig");
const fp2 = @import("fp2.zig");
const Fp = fp.Fp;
const Fp2 = fp2.Fp2;

/// xi^((p - 1) / 3) in Fp2 for Frobenius p on v.
pub const frob_c1: Fp2 = .{
    .c0 = Fp.zero,
    .c1 = .{ .limbs = .{
        0xcd03c9e48671f071, 0x5dab22461fcda5d2, 0x587042afd3851b95,
        0x8eb60ebe01bacb9e, 0x03f97d6e83d050d2, 0x18f0206554638741,
    } },
};

/// xi^(2 * (p - 1) / 3) in Fp2 for Frobenius p on v^2.
pub const frob_c2: Fp2 = .{
    .c0 = .{ .limbs = .{
        0x890dc9e4867545c3, 0x2af322533285a5d5, 0x50880866309b7e2c,
        0xa20d1b8c7e881024, 0x14e4f04fe2db9068, 0x14e56d3f1564853a,
    } },
    .c1 = Fp.zero,
};

/// xi^((p^2 - 1) / 3) in Fp (pure base field element) for Frobenius p^2 on v.
pub const frob2_c1: Fp = .{ .limbs = .{
    0x30f1361b798a64e8, 0xf3b8ddab7ece5a2a, 0x16a8ca3ac61577f7,
    0xc26a2ff874fd029b, 0x3636b76660701c6e, 0x051ba4ab241b6160,
} };

/// xi^(2 * (p^2 - 1) / 3) in Fp (pure base field element) for Frobenius p^2 on v^2.
pub const frob2_c2: Fp = .{ .limbs = .{
    0xcd03c9e48671f071, 0x5dab22461fcda5d2, 0x587042afd3851b95,
    0x8eb60ebe01bacb9e, 0x03f97d6e83d050d2, 0x18f0206554638741,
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

    /// Multiply by v (non-residue for Fp12 = Fp6[w] / (w^2 - v)).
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

    /// Sparse multiply by b1*v.
    pub fn mul_by_1(self: *const Fp6, b1: *const Fp2) Fp6 {
        assert(self.is_canonical());
        assert(b1.is_canonical());
        const res: Fp6 = .{
            .c0 = self.c2.mul(b1).mul_by_nonresidue(),
            .c1 = self.c0.mul(b1),
            .c2 = self.c1.mul(b1),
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
        const res: Fp6 = .{
            .c0 = c0.mul(&t),
            .c1 = c1.mul(&t),
            .c2 = c2.mul(&t),
        };
        assert(res.is_canonical());
        assert(self.mul(&res).is_one());
        return res;
    }

    /// Frobenius endomorphism a -> a^p.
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

    /// Frobenius endomorphism a -> a^(p^2).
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
    assert(@sizeOf(Fp6) == 288);
    assert(Fp6.zero.is_canonical());
    assert(Fp6.one.is_canonical());
    assert(frob_c1.is_canonical());
    assert(frob_c2.is_canonical());
    assert(frob2_c1.is_canonical());
    assert(frob2_c2.is_canonical());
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

test "Fp6 unit relations, sparse muls, and Frobenius identities" {
    const v: Fp6 = .{ .c0 = Fp2.zero, .c1 = Fp2.one, .c2 = Fp2.zero };
    const v3 = v.square().mul(&v);
    try std.testing.expect(v3.eql(&.{
        .c0 = Fp2.nonresidue,
        .c1 = Fp2.zero,
        .c2 = Fp2.zero,
    }));
    try std.testing.expect(Fp6.zero.invert() == null);
    try std.testing.expect(frob_c1.square().eql(&frob_c2));
    try std.testing.expect(frob2_c1.square().eql(&frob2_c2));
    try std.testing.expect(frob2_c1.mul(&frob2_c2).is_one());
}

test "Fp6 seeded algebraic property tests" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_4636);
    const rng = prng.random();
    for (0..32) |_| {
        const a = random_fp6(rng);
        const b = random_fp6(rng);
        const c = random_fp6(rng);
        const b0 = random_fp2(rng);
        const b1 = random_fp2(rng);

        try std.testing.expect(a.add(&b).eql(&b.add(&a)));
        try std.testing.expect(a.mul(&b).eql(&b.mul(&a)));
        try std.testing.expect(a.mul(&b).mul(&c).eql(&a.mul(&b.mul(&c))));
        try std.testing.expect(a.mul(&b.add(&c)).eql(&a.mul(&b).add(&a.mul(&c))));
        try std.testing.expect(a.mul(&a).eql(&a.square()));

        const full_1: Fp6 = .{ .c0 = Fp2.zero, .c1 = b1, .c2 = Fp2.zero };
        const full_01: Fp6 = .{ .c0 = b0, .c1 = b1, .c2 = Fp2.zero };
        try std.testing.expect(a.mul_by_1(&b1).eql(&a.mul(&full_1)));
        try std.testing.expect(a.mul_by_01(&b0, &b1).eql(&a.mul(&full_01)));

        // Frobenius homomorphism and order 6 on Fp6.
        const fa = a.frobenius_map_1();
        const fb = b.frobenius_map_1();
        try std.testing.expect(a.mul(&b).frobenius_map_1().eql(&fa.mul(&fb)));
        try std.testing.expect(fa.frobenius_map_1().eql(&a.frobenius_map_2()));
        const f6 = a.frobenius_map_2().frobenius_map_2().frobenius_map_2();
        try std.testing.expect(f6.eql(&a));

        if (!a.is_zero()) {
            const inv_a = a.invert().?;
            try std.testing.expect(a.mul(&inv_a).is_one());
        }
    }
}
