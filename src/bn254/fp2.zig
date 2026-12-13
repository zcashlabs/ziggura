//! BN254 quadratic extension field Fq2 = Fq[t] / (t^2 + 1) with non-residue xi = 9 + t.
//! Parameters per Zcash Protocol Specification §5.4.9.1.
const std = @import("std");
const assert = std.debug.assert;
const fp = @import("fp.zig");
const Fp = fp.Fp;

pub const Fp2 = struct {
    c0: Fp,
    c1: Fp,

    pub const zero: Fp2 = .{ .c0 = Fp.zero, .c1 = Fp.zero };
    pub const one: Fp2 = .{ .c0 = Fp.one, .c1 = Fp.zero };
    pub const nonresidue: Fp2 = .{ .c0 = Fp.nine, .c1 = Fp.one };

    /// D-type twist parameter b' = 3 / (9 + t).
    pub const b_twist: Fp2 = .{
        .c0 = .{ .limbs = .{
            0x3bf938e377b802a8, 0x020b1b273633535d, 0x26b7edf049755260, 0x2514c6324384a86d,
        } },
        .c1 = .{ .limbs = .{
            0x38e7ecccd1dcff67, 0x65f0b37d93ce0d3e, 0xd749d0dd22ac00aa, 0x0141b9ce4a688d4d,
        } },
    };

    /// 3 * b' = 9 / (9 + t) for Renes-Costello-Batina complete formulas on E2.
    pub const b3_twist: Fp2 = .{
        .c0 = .{ .limbs = .{
            0x3baa927cb62e0d6a, 0xd71e7c52d1b664fd, 0x03873e63d95d4664, 0x0e75b5b1082ab8f4,
        } },
        .c1 = .{ .limbs = .{
            0xaab7c6667596fe35, 0x31d21a78bb6a27ba, 0x85dd7297680401ff, 0x03c52d6adf39a7e9,
        } },
    };

    pub fn is_canonical(self: *const Fp2) bool {
        comptime assert(@sizeOf(Fp2) == 2 * @sizeOf(Fp));
        return self.c0.is_canonical() and self.c1.is_canonical();
    }

    pub fn is_zero(self: *const Fp2) bool {
        assert(self.is_canonical());
        const res = self.c0.is_zero() and self.c1.is_zero();
        assert(res == self.eql(&zero));
        return res;
    }

    pub fn is_one(self: *const Fp2) bool {
        assert(self.is_canonical());
        const res = self.c0.is_one() and self.c1.is_zero();
        assert(res == self.eql(&one));
        return res;
    }

    pub fn eql(self: *const Fp2, other: *const Fp2) bool {
        assert(self.is_canonical());
        assert(other.is_canonical());
        return self.c0.eql(&other.c0) and self.c1.eql(&other.c1);
    }

    pub fn add(self: *const Fp2, other: *const Fp2) Fp2 {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const res: Fp2 = .{ .c0 = self.c0.add(&other.c0), .c1 = self.c1.add(&other.c1) };
        assert(res.is_canonical());
        return res;
    }

    pub fn double(self: *const Fp2) Fp2 {
        assert(self.is_canonical());
        const res: Fp2 = .{ .c0 = self.c0.double(), .c1 = self.c1.double() };
        assert(res.is_canonical());
        return res;
    }

    pub fn sub(self: *const Fp2, other: *const Fp2) Fp2 {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const res: Fp2 = .{ .c0 = self.c0.sub(&other.c0), .c1 = self.c1.sub(&other.c1) };
        assert(res.is_canonical());
        return res;
    }

    pub fn neg(self: *const Fp2) Fp2 {
        assert(self.is_canonical());
        const res: Fp2 = .{ .c0 = self.c0.neg(), .c1 = self.c1.neg() };
        assert(res.is_canonical());
        return res;
    }

    pub fn mul(self: *const Fp2, other: *const Fp2) Fp2 {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const t0 = self.c0.mul(&other.c0);
        const t1 = self.c1.mul(&other.c1);
        const sum_a = self.c0.add(&self.c1);
        const sum_b = other.c0.add(&other.c1);
        const res: Fp2 = .{
            .c0 = t0.sub(&t1),
            .c1 = sum_a.mul(&sum_b).sub(&t0).sub(&t1),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn mul_fp(self: *const Fp2, scalar: *const Fp) Fp2 {
        assert(self.is_canonical());
        assert(scalar.is_canonical());
        const res: Fp2 = .{ .c0 = self.c0.mul(scalar), .c1 = self.c1.mul(scalar) };
        assert(res.is_canonical());
        return res;
    }

    pub fn square(self: *const Fp2) Fp2 {
        assert(self.is_canonical());
        const ab = self.c0.mul(&self.c1);
        const res: Fp2 = .{
            .c0 = self.c0.add(&self.c1).mul(&self.c0.sub(&self.c1)),
            .c1 = ab.double(),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn conjugate(self: *const Fp2) Fp2 {
        assert(self.is_canonical());
        const res: Fp2 = .{ .c0 = self.c0, .c1 = self.c1.neg() };
        assert(res.is_canonical());
        return res;
    }

    /// Multiply by xi = 9 + t: (9*c0 - c1) + (c0 + 9*c1)*t using additions only.
    pub fn mul_by_nonresidue(self: *const Fp2) Fp2 {
        assert(self.is_canonical());
        const c0_9 = self.c0.double().double().double().add(&self.c0);
        const c1_9 = self.c1.double().double().double().add(&self.c1);
        const res: Fp2 = .{
            .c0 = c0_9.sub(&self.c1),
            .c1 = self.c0.add(&c1_9),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn mul_by_b3(self: *const Fp2) Fp2 {
        assert(self.is_canonical());
        const res = self.mul(&b3_twist);
        assert(res.is_canonical());
        return res;
    }

    pub fn invert(self: *const Fp2) ?Fp2 {
        assert(self.is_canonical());
        const norm = self.c0.square().add(&self.c1.square());
        const norm_inv = norm.invert() orelse return null;
        const res: Fp2 = .{
            .c0 = self.c0.mul(&norm_inv),
            .c1 = self.c1.mul(&norm_inv).neg(),
        };
        assert(res.is_canonical());
        assert(self.mul(&res).is_one());
        return res;
    }

    pub fn sqrt(self: *const Fp2) ?Fp2 {
        assert(self.is_canonical());
        if (self.c1.is_zero()) {
            if (self.c0.sqrt()) |s| {
                const res: Fp2 = .{ .c0 = s, .c1 = Fp.zero };
                assert(res.square().eql(self));
                return res;
            }
            const s = self.c0.neg().sqrt() orelse unreachable;
            const res: Fp2 = .{ .c0 = Fp.zero, .c1 = s };
            assert(res.square().eql(self));
            return res;
        }
        const delta = self.c0.square().add(&self.c1.square());
        const s = delta.sqrt() orelse return null;
        var t_val = self.c0.add(&s).mul(&Fp.inv_two);
        const x0 = t_val.sqrt() orelse blk: {
            t_val = self.c0.sub(&s).mul(&Fp.inv_two);
            break :blk t_val.sqrt() orelse unreachable;
        };
        assert(!x0.is_zero());
        const two_x0_inv = x0.double().invert() orelse unreachable;
        const res: Fp2 = .{ .c0 = x0, .c1 = self.c1.mul(&two_x0_inv) };
        assert(res.is_canonical());
        assert(res.square().eql(self));
        return res;
    }

    /// Zcash SORT sign check: compare c1 first, fall back to c0 if c1 == 0.
    pub fn lexicographically_largest(self: *const Fp2) bool {
        assert(self.is_canonical());
        const res = if (!self.c1.is_zero())
            self.c1.lexicographically_largest()
        else
            self.c0.lexicographically_largest();
        if (self.is_zero()) assert(!res);
        return res;
    }
};

comptime {
    assert(@sizeOf(Fp2) == 64);
    assert(Fp2.zero.is_canonical());
    assert(Fp2.one.is_canonical());
    assert(Fp2.nonresidue.is_canonical());
    assert(Fp2.b_twist.is_canonical());
    assert(Fp2.b3_twist.is_canonical());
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

test "BN254 Fp2 twist constants, nonresidue, and seeded properties" {
    // Verify b_twist * (9 + t) == 3 and b3_twist == 3 * b_twist.
    const three_fp2: Fp2 = .{ .c0 = Fp.three, .c1 = Fp.zero };
    try std.testing.expect(Fp2.b_twist.mul(&Fp2.nonresidue).eql(&three_fp2));
    try std.testing.expect(Fp2.b_twist.double().add(&Fp2.b_twist).eql(&Fp2.b3_twist));
    try std.testing.expect(Fp2.zero.invert() == null);
    try std.testing.expect(Fp2.zero.sqrt().?.is_zero());

    var prng = std.Random.DefaultPrng.init(0x424e_3235_345f_4632);
    const rng = prng.random();
    var non_squares: u32 = 0;
    for (0..64) |_| {
        const a = random_fp2(rng);
        const b = random_fp2(rng);
        try std.testing.expect(a.mul(&b).eql(&b.mul(&a)));
        try std.testing.expect(a.mul(&a).eql(&a.square()));
        try std.testing.expect(a.mul(&Fp2.nonresidue).eql(&a.mul_by_nonresidue()));
        try std.testing.expect(a.mul(&Fp2.b3_twist).eql(&a.mul_by_b3()));
        if (!a.is_zero()) {
            try std.testing.expect(a.mul(&a.invert().?).is_one());
            try std.testing.expect(a.lexicographically_largest() !=
                a.neg().lexicographically_largest());
        }
        const root = a.square().sqrt().?;
        try std.testing.expect(root.eql(&a) or root.eql(&a.neg()));
        if (a.sqrt() == null) non_squares += 1;
    }
    try std.testing.expect(non_squares > 10);
}
