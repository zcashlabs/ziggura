//! BLS12-381 quadratic extension field Fp2 = Fp[u] / (u^2 + 1).
//! Elements are represented as c0 + c1*u with canonical Fp components.
const std = @import("std");
const assert = std.debug.assert;
const fp = @import("fp.zig");
const Fp = fp.Fp;

pub const Fp2 = struct {
    c0: Fp,
    c1: Fp,

    pub const zero: Fp2 = .{ .c0 = Fp.zero, .c1 = Fp.zero };
    pub const one: Fp2 = .{ .c0 = Fp.one, .c1 = Fp.zero };
    pub const nonresidue: Fp2 = .{ .c0 = Fp.one, .c1 = Fp.one };
    pub const b_twist: Fp2 = .{ .c0 = Fp.four, .c1 = Fp.four };
    pub const b3_twist: Fp2 = .{ .c0 = Fp.twelve, .c1 = Fp.twelve };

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
        const res: Fp2 = .{
            .c0 = self.c0.add(&other.c0),
            .c1 = self.c1.add(&other.c1),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn double(self: *const Fp2) Fp2 {
        assert(self.is_canonical());
        const res: Fp2 = .{
            .c0 = self.c0.double(),
            .c1 = self.c1.double(),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn sub(self: *const Fp2, other: *const Fp2) Fp2 {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const res: Fp2 = .{
            .c0 = self.c0.sub(&other.c0),
            .c1 = self.c1.sub(&other.c1),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn neg(self: *const Fp2) Fp2 {
        assert(self.is_canonical());
        const res: Fp2 = .{
            .c0 = self.c0.neg(),
            .c1 = self.c1.neg(),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn mul(self: *const Fp2, other: *const Fp2) Fp2 {
        assert(self.is_canonical());
        assert(other.is_canonical());
        return dot(1, .{self}, .{other});
    }

    /// Since u^2 = -1, a sum of n products in Fp2 is two sums of 2n
    /// products in Fp. Reuse the left-hand coordinates for both sums.
    pub fn dot(comptime n: u32, a: [n]*const Fp2, b: [n]*const Fp2) Fp2 {
        comptime assert(n > 0 and n <= 3);
        var left: [2 * n]*const Fp = undefined;
        var real: [2 * n]*const Fp = undefined;
        var imag: [2 * n]*const Fp = undefined;
        var negatives: [n]Fp = undefined;
        inline for (0..n) |i| {
            negatives[i] = b[i].c1.neg();
            left[2 * i] = &a[i].c0;
            left[2 * i + 1] = &a[i].c1;
            real[2 * i] = &b[i].c0;
            real[2 * i + 1] = &negatives[i];
            imag[2 * i] = &b[i].c1;
            imag[2 * i + 1] = &b[i].c0;
        }
        const res: Fp2 = .{
            .c0 = Fp.dot(2 * n, left, real),
            .c1 = Fp.dot(2 * n, left, imag),
        };
        assert(res.is_canonical());
        return res;
    }

    pub fn mul_fp(self: *const Fp2, scalar: *const Fp) Fp2 {
        assert(self.is_canonical());
        assert(scalar.is_canonical());
        const res: Fp2 = .{
            .c0 = self.c0.mul(scalar),
            .c1 = self.c1.mul(scalar),
        };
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

    /// Frobenius endomorphism a -> a^p = c0 - c1*u.
    pub fn conjugate(self: *const Fp2) Fp2 {
        assert(self.is_canonical());
        const res: Fp2 = .{
            .c0 = self.c0,
            .c1 = self.c1.neg(),
        };
        assert(res.is_canonical());
        return res;
    }

    /// Multiply by quadratic non-residue xi = u + 1: (c0 - c1) + (c0 + c1)*u.
    pub fn mul_by_nonresidue(self: *const Fp2) Fp2 {
        assert(self.is_canonical());
        const res: Fp2 = .{
            .c0 = self.c0.sub(&self.c1),
            .c1 = self.c0.add(&self.c1),
        };
        assert(res.is_canonical());
        return res;
    }

    /// Multiply by 3*b' = 12*(u + 1) using additions only.
    pub fn mul_by_b3(self: *const Fp2) Fp2 {
        assert(self.is_canonical());
        const xi = self.mul_by_nonresidue();
        const x2 = xi.double();
        const x4 = x2.double();
        const res = x4.double().add(&x4);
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

    /// Square root in Fp2 using two Fp exponentiations and no inversion.
    pub fn sqrt(self: *const Fp2) ?Fp2 {
        assert(self.is_canonical());
        if (self.c1.is_zero()) {
            if (self.c0.sqrt()) |s| {
                const res: Fp2 = .{ .c0 = s, .c1 = Fp.zero };
                assert(res.square().eql(self));
                return res;
            }
            const neg_c0 = self.c0.neg();
            const s = neg_c0.sqrt() orelse unreachable;
            const res: Fp2 = .{ .c0 = Fp.zero, .c1 = s };
            assert(res.square().eql(self));
            return res;
        }
        const delta = self.c0.square().add(&self.c1.square());
        const s = delta.sqrt() orelse return null;
        // For b != 0, t = (a+s)/2 is nonzero and t*(a-s)/2 = -b^2/4.
        // Set w = t^((p-3)/4). When t*w^2 = +1 the root is (t*w, b*w/2).
        // Otherwise t*w^2 = -1 and rotating the pair gives the root.
        const t = self.c0.add(&s).mul(&Fp.inv_two);
        assert(!t.is_zero());
        const w = t.inverse_sqrt_factor();
        const x = t.mul(&w);
        const y = self.c1.mul(&Fp.inv_two).mul(&w);
        const res = if (x.square().eql(&t))
            Fp2{ .c0 = x, .c1 = y }
        else
            Fp2{ .c0 = y.neg(), .c1 = x };
        assert(res.is_canonical());
        assert(res.square().eql(self));
        return res;
    }

    /// Zcash lexicographic sign check: inspect c1 first, fall back to c0 if c1 == 0.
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
    assert(@sizeOf(Fp2) == 96);
    assert(Fp2.zero.is_canonical());
    assert(Fp2.one.is_canonical());
    assert(Fp2.nonresidue.is_canonical());
    assert(Fp2.b_twist.is_canonical());
    assert(Fp2.b3_twist.is_canonical());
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

test "Fp2 unit relations, sqrt edge cases, and G2 curve equation" {
    const u: Fp2 = .{ .c0 = Fp.zero, .c1 = Fp.one };
    const minus_one = Fp2.one.neg();
    try std.testing.expect(u.square().eql(&minus_one));
    try std.testing.expect(Fp2.zero.invert() == null);
    try std.testing.expect(Fp2.zero.sqrt().?.is_zero());

    // -1 has square root +/- u in Fp2; c1 == 0 lexicographic sign falls back to c0.
    const sqrt_m1 = minus_one.sqrt().?;
    try std.testing.expect(sqrt_m1.eql(&u) or sqrt_m1.eql(&u.neg()));
    try std.testing.expect(!Fp2.one.lexicographically_largest());
    try std.testing.expect(minus_one.lexicographically_largest());
    try std.testing.expect(!Fp2.zero.lexicographically_largest());
    const pure_u_sq = u.sqrt();
    if (pure_u_sq) |r| try std.testing.expect(r.square().eql(&u));
    const two_fp2: Fp2 = .{ .c0 = Fp.from_u64(2), .c1 = Fp.zero };
    const sqrt_two = two_fp2.sqrt().?;
    try std.testing.expect(sqrt_two.square().eql(&two_fp2));

    // Check G2 generator satisfies y^2 = x^3 + 4(1 + u).
    const g2_x: Fp2 = .{
        .c0 = .{ .limbs = .{
            0xf5f28fa202940a10, 0xb3f5fb2687b4961a, 0xa1a893b53e2ae580,
            0x9894999d1a3caee9, 0x6f67b7631863366b, 0x058191924350bcd7,
        } },
        .c1 = .{ .limbs = .{
            0xa5a9c0759e23f606, 0xaaa0c59dbccd60c3, 0x3bb17e18e2867806,
            0x1b1ab6cc8541b367, 0xc2b6ed0ef2158547, 0x11922a097360edf3,
        } },
    };
    const g2_y: Fp2 = .{
        .c0 = .{ .limbs = .{
            0x4c730af860494c4a, 0x597cfa1f5e369c5a, 0xe7e6856caa0a635a,
            0xbbefb5e96e0d495f, 0x07d3a975f0ef25a2, 0x0083fd8e7e80dae5,
        } },
        .c1 = .{ .limbs = .{
            0xadc0fc92df64b05d, 0x18aa270a2b1461dc, 0x86adac6a3be4eba0,
            0x79495c4ec93da33a, 0xe7175850a43ccaed, 0x0b2bc2a163de1bf2,
        } },
    };
    const rhs = g2_x.square().mul(&g2_x).add(&Fp2.b_twist);
    try std.testing.expect(g2_y.square().eql(&rhs));
    try std.testing.expect(!g2_y.lexicographically_largest());
    try std.testing.expect(g2_y.neg().lexicographically_largest());
    const root = rhs.sqrt().?;
    try std.testing.expect(root.eql(&g2_y) or root.eql(&g2_y.neg()));
}

test "Fp2 seeded algebraic property tests" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_4632);
    const rng = prng.random();
    var non_squares: u32 = 0;
    for (0..64) |_| {
        const a = random_fp2(rng);
        const b = random_fp2(rng);
        const c = random_fp2(rng);
        try std.testing.expect(a.add(&b).eql(&b.add(&a)));
        try std.testing.expect(a.mul(&b).eql(&b.mul(&a)));
        try std.testing.expect(a.add(&b).add(&c).eql(&a.add(&b.add(&c))));
        try std.testing.expect(a.mul(&b).mul(&c).eql(&a.mul(&b.mul(&c))));
        try std.testing.expect(a.mul(&b.add(&c)).eql(&a.mul(&b).add(&a.mul(&c))));
        try std.testing.expect(a.mul(&a).eql(&a.square()));
        try std.testing.expect(a.mul(&Fp2.nonresidue).eql(&a.mul_by_nonresidue()));
        try std.testing.expect(a.mul(&Fp2.b3_twist).eql(&a.mul_by_b3()));
        try std.testing.expect(a.conjugate().conjugate().eql(&a));
        if (!a.is_zero()) {
            const inv_a = a.invert().?;
            try std.testing.expect(a.mul(&inv_a).is_one());
            try std.testing.expect(a.lexicographically_largest() !=
                a.neg().lexicographically_largest());
        }
        const sq = a.square();
        const root = sq.sqrt().?;
        try std.testing.expect(root.eql(&a) or root.eql(&a.neg()));
        if (a.sqrt() == null) non_squares += 1;
    }
    try std.testing.expect(non_squares > 10);
}

test "Fp2 roots agree with the norm and both quadratic character branches" {
    const testing = std.testing;
    var seen = [_]bool{ false, false };
    var rejected: u8 = 0;
    for (1..25) |i| {
        const a = Fp.from_u64(i);
        const b = Fp.from_u64(2 * i + 1);
        const z = Fp2{ .c0 = a, .c1 = b };
        const delta = a.square().add(&b.square());
        if (delta.sqrt()) |s| {
            const t = a.add(&s).mul(&Fp.inv_two);
            const first_square = t.sqrt() != null;
            seen[@intFromBool(first_square)] = true;
            const x = t.sqrt() orelse a.sub(&s).mul(&Fp.inv_two).sqrt().?;
            const y = b.mul(&x.double().invert().?);
            const reference = Fp2{ .c0 = x, .c1 = y };
            const got = z.sqrt().?;
            try testing.expect(got.eql(&reference) or got.eql(&reference.neg()));
            try testing.expectEqual(z, got.square());
        } else {
            try testing.expect(z.sqrt() == null);
            rejected += 1;
        }
    }
    try testing.expect(seen[0] and seen[1] and rejected > 0);
}
