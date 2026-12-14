//! BLS12-381 381-bit prime base field Fp in canonical Montgomery representation.
//! Every Fp value maintains the invariant 0 <= value < modulus in little-endian u64 limbs.
const std = @import("std");
const assert = std.debug.assert;
const Arithmetic = @import("../montgomery.zig").Field(modulus, inv);

pub const Error = error{
    InvalidLength,
    NonCanonical,
};

pub const byte_size: u32 = 48;
pub const limb_count: u32 = 6;

/// Prime modulus p (381-bit):
/// 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf
///   6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab.
pub const modulus = [6]u64{
    0xb9feffffffffaaab,
    0x1eabfffeb153ffff,
    0x6730d2a0f6b0f624,
    0x64774b84f38512bf,
    0x4b1ba7b6434bacd7,
    0x1a0111ea397fe69a,
};

/// -p^{-1} mod 2^64 for Montgomery reduction.
pub const inv: u64 = 0x89f3fffcfffcfffd;

/// R = 2^384 mod p (Montgomery form of 1).
pub const r = [6]u64{
    0x760900000002fffd,
    0xebf4000bc40c0002,
    0x5f48985753c758ba,
    0x77ce585370525745,
    0x5c071a97a256ec6d,
    0x15f65ec3fa80e493,
};

/// R^2 = 2^768 mod p (used to convert integers into Montgomery form).
pub const r2 = [6]u64{
    0xf4df1f341c341746,
    0x0a76e6a609d104f1,
    0x8de5476c4c95b6d5,
    0x67eb88a9939d83c0,
    0x9a793e85b519952d,
    0x11988fe592cae3aa,
};

/// (p - 1) / 2 in standard integer form for lexicographic sign checks.
const p_minus_1_div_2 = [6]u64{
    0xdcff7fffffffd555,
    0x0f55ffff58a9ffff,
    0xb39869507b587b12,
    0xb23ba5c279c2895f,
    0x258dd3db21a5d66b,
    0x0d0088f51cbff34d,
};

/// (p + 1) / 4 in standard integer form for square roots since p = 3 (mod 4).
const p_plus_1_div_4 = [6]u64{
    0xee7fbfffffffeaab,
    0x07aaffffac54ffff,
    0xd9cc34a83dac3d89,
    0xd91dd2e13ce144af,
    0x92c6e9ed90d2eb35,
    0x0680447a8e5ff9a6,
};

/// p - 2 in standard integer form for Fermat inversion.
const p_minus_2 = [6]u64{
    0xb9feffffffffaaa9,
    0x1eabfffeb153ffff,
    0x6730d2a0f6b0f624,
    0x64774b84f38512bf,
    0x4b1ba7b6434bacd7,
    0x1a0111ea397fe69a,
};

pub const Fp = struct {
    limbs: [6]u64,

    pub const zero: Fp = .{ .limbs = .{ 0, 0, 0, 0, 0, 0 } };
    pub const one: Fp = .{ .limbs = r };
    pub const inv_two: Fp = .{ .limbs = .{
        0x1804000000015554,
        0x855000053ab00001,
        0x633cb57c253c276f,
        0x6e22d1ec31ebb502,
        0xd3916126f2d14ca2,
        0x17fbb8571a006596,
    } };
    pub const four: Fp = .{ .limbs = .{
        0xaa270000000cfff3,
        0x53cc0032fc34000a,
        0x478fe97a6b0a807f,
        0xb1d37ebee6ba24d7,
        0x8ec9733bbf78ab2f,
        0x09d645513d83de7e,
    } };
    pub const twelve: Fp = .{ .limbs = .{
        0x447600000027552e,
        0xdcb8009a43480020,
        0x6f7ee9ce4a6e8b59,
        0xb10330b7c0a95bc6,
        0x6140b1fcfb1e54b7,
        0x0381be097f0bb4e1,
    } };

    pub fn is_canonical(self: *const Fp) bool {
        comptime assert(@sizeOf(Fp) == byte_size);
        comptime assert(modulus[5] < (@as(u64, 1) << 61));
        return limbs_lt(&self.limbs, &modulus);
    }

    pub fn is_zero(self: *const Fp) bool {
        assert(self.is_canonical());
        const acc = self.limbs[0] | self.limbs[1] | self.limbs[2] |
            self.limbs[3] | self.limbs[4] | self.limbs[5];
        assert((acc == 0) == std.mem.eql(u64, &self.limbs, &zero.limbs));
        return acc == 0;
    }

    pub fn is_one(self: *const Fp) bool {
        assert(self.is_canonical());
        assert(one.is_canonical());
        return self.eql(&one);
    }

    pub fn eql(self: *const Fp, other: *const Fp) bool {
        assert(self.is_canonical());
        assert(other.is_canonical());
        return (self.limbs[0] ^ other.limbs[0]) |
            (self.limbs[1] ^ other.limbs[1]) |
            (self.limbs[2] ^ other.limbs[2]) |
            (self.limbs[3] ^ other.limbs[3]) |
            (self.limbs[4] ^ other.limbs[4]) |
            (self.limbs[5] ^ other.limbs[5]) == 0;
    }

    pub fn from_u64(value: u64) Fp {
        const raw = [6]u64{ value, 0, 0, 0, 0, 0 };
        assert(limbs_lt(&raw, &modulus));
        const res = from_raw_unchecked(raw);
        assert(res.is_canonical());
        return res;
    }

    pub fn from_raw_unchecked(raw: [6]u64) Fp {
        assert(limbs_lt(&raw, &modulus));
        const res = Fp{ .limbs = Arithmetic.mul(raw, r2) };
        assert(res.is_canonical());
        return res;
    }

    pub fn to_raw(self: *const Fp) [6]u64 {
        assert(self.is_canonical());
        const reduced = Arithmetic.mul(self.limbs, .{1} ++ [_]u64{0} ** 5);
        assert(limbs_lt(&reduced, &modulus));
        return reduced;
    }

    pub fn from_bytes_be(bytes: []const u8) Error!Fp {
        if (bytes.len != byte_size) return error.InvalidLength;
        var raw: [6]u64 = undefined;
        for (0..6) |i| {
            const offset = (5 - i) * 8;
            raw[i] = std.mem.readInt(u64, bytes[offset..][0..8], .big);
        }
        if (!limbs_lt(&raw, &modulus)) return error.NonCanonical;
        const result = from_raw_unchecked(raw);
        assert(result.is_canonical());
        assert(limbs_lt(&raw, &modulus));
        return result;
    }

    pub fn to_bytes_be(self: *const Fp) [48]u8 {
        assert(self.is_canonical());
        const raw = self.to_raw();
        var out: [48]u8 = undefined;
        for (0..6) |i| {
            const offset = (5 - i) * 8;
            std.mem.writeInt(u64, out[offset..][0..8], raw[i], .big);
        }
        assert(out[0] < 0x20);
        return out;
    }

    /// True iff self > (p - 1) / 2 in canonical integer form (Zcash sign bit rule).
    pub fn lexicographically_largest(self: *const Fp) bool {
        assert(self.is_canonical());
        const raw = self.to_raw();
        const larger = limbs_lt(&p_minus_1_div_2, &raw);
        if (self.is_zero()) assert(!larger);
        return larger;
    }

    pub fn add(self: *const Fp, other: *const Fp) Fp {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const res = Fp{ .limbs = Arithmetic.add(self.limbs, other.limbs) };
        assert(res.is_canonical());
        return res;
    }

    pub fn double(self: *const Fp) Fp {
        assert(self.is_canonical());
        const res = self.add(self);
        assert(res.is_canonical());
        return res;
    }

    pub fn sub(self: *const Fp, other: *const Fp) Fp {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const res = Fp{ .limbs = Arithmetic.sub(self.limbs, other.limbs) };
        assert(res.is_canonical());
        return res;
    }

    pub fn neg(self: *const Fp) Fp {
        assert(self.is_canonical());
        if (self.is_zero()) return zero;
        const res = zero.sub(self);
        assert(res.is_canonical());
        assert(!res.is_zero());
        return res;
    }

    pub fn mul(self: *const Fp, other: *const Fp) Fp {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const res = Fp{ .limbs = Arithmetic.mul(self.limbs, other.limbs) };
        assert(res.is_canonical());
        return res;
    }

    pub fn dot(comptime n: u32, a: [n]*const Fp, b: [n]*const Fp) Fp {
        comptime assert(n == 2 or n == 4 or n == 6);
        var left: [n]*const [6]u64 = undefined;
        var right: [n]*const [6]u64 = undefined;
        inline for (0..n) |i| {
            left[i] = &a[i].limbs;
            right[i] = &b[i].limbs;
        }
        const res = Fp{ .limbs = Arithmetic.dot(n, left, right) };
        assert(res.is_canonical());
        return res;
    }

    pub fn square(self: *const Fp) Fp {
        assert(self.is_canonical());
        const res = Fp{ .limbs = Arithmetic.mul(self.limbs, self.limbs) };
        assert(res.is_canonical());
        return res;
    }

    /// Four-bit windows over public exponents. The table contains every
    /// power from zero through fifteen, including zero to the power zero.
    pub fn pow(self: *const Fp, exp: *const [6]u64) Fp {
        assert(self.is_canonical());
        var powers: [16]Fp = undefined;
        powers[0] = one;
        powers[1] = self.*;
        for (2..16) |i| powers[i] = powers[i - 1].mul(self);
        var res = one;
        var started = false;
        for (0..96) |i| {
            const n = 95 - i;
            const digit: u4 = @truncate(exp[n / 16] >> @intCast(4 * (n % 16)));
            if (!started) {
                if (digit == 0) continue;
                res = powers[digit];
                started = true;
                continue;
            }
            inline for (0..4) |_| res = res.square();
            if (digit != 0) res = res.mul(&powers[digit]);
        }
        assert(res.is_canonical());
        return res;
    }

    /// w = a^((p-3)/4), so a*w^2 is the quadratic character of a.
    pub fn inverse_sqrt_factor(self: *const Fp) Fp {
        assert(self.is_canonical());
        const exponent = comptime blk: {
            var words = p_plus_1_div_4;
            assert(words[0] != 0);
            words[0] -= 1;
            break :blk words;
        };
        return self.pow(&exponent);
    }

    pub fn invert(self: *const Fp) ?Fp {
        assert(self.is_canonical());
        if (self.is_zero()) return null;
        const inv_val = self.pow(&p_minus_2);
        assert(inv_val.is_canonical());
        assert(self.mul(&inv_val).is_one());
        return inv_val;
    }

    pub fn sqrt(self: *const Fp) ?Fp {
        assert(self.is_canonical());
        const cand = self.pow(&p_plus_1_div_4);
        assert(cand.is_canonical());
        if (cand.square().eql(self)) return cand;
        return null;
    }
};

fn limbs_lt(a: *const [6]u64, b: *const [6]u64) bool {
    var i: u32 = 6;
    while (i > 0) {
        i -= 1;
        if (a[i] != b[i]) return a[i] < b[i];
    }
    return false;
}

comptime {
    assert(@sizeOf(Fp) == byte_size);
    assert(modulus[0] *% inv +% 1 == 0);
    assert(modulus[0] & 3 == 3);
    assert(modulus[5] < (@as(u64, 1) << 61));
    assert(Fp.zero.is_canonical());
    assert(Fp.one.is_canonical());
    assert(Fp.inv_two.is_canonical());
    assert(Fp.four.is_canonical());
    assert(Fp.twelve.is_canonical());
    // Verify (p - 1) / 2 * 2 + 1 == p in low limb and top limb.
    assert((p_minus_1_div_2[0] << 1) + 1 == modulus[0]);
    assert((p_minus_1_div_2[5] << 1) == modulus[5]);
    assert(p_minus_2[0] + 2 == modulus[0]);
}

// --- Tests ---

fn random_fp(rng: std.Random) Fp {
    var raw: [6]u64 = undefined;
    for (0..6) |i| raw[i] = rng.int(u64);
    // Mask top 3 bits to stay well below modulus on most draws, retry boundedly.
    raw[5] &= (@as(u64, 1) << 61) - 1;
    if (!limbs_lt(&raw, &modulus)) {
        raw[5] &= (@as(u64, 1) << 60) - 1;
    }
    assert(limbs_lt(&raw, &modulus));
    return Fp.from_raw_unchecked(raw);
}

test "Fp constants, boundaries, and malformed byte encodings" {
    const minus_one = Fp.one.neg();
    try std.testing.expect(Fp.one.add(&minus_one).is_zero());
    try std.testing.expect(Fp.zero.sub(&Fp.one).eql(&minus_one));
    try std.testing.expect(minus_one.mul(&minus_one).is_one());
    try std.testing.expect(Fp.inv_two.double().is_one());
    try std.testing.expect(Fp.from_u64(4).eql(&Fp.four));
    try std.testing.expect(Fp.from_u64(12).eql(&Fp.twelve));
    try std.testing.expect(Fp.from_u64(0).is_zero());
    try std.testing.expect(Fp.from_u64(1).is_one());

    // Canonical boundary: p - 1 succeeds, p and p + 1 and 0xff..ff fail.
    const p_minus_1_bytes = minus_one.to_bytes_be();
    const decoded_pm1 = try Fp.from_bytes_be(&p_minus_1_bytes);
    try std.testing.expect(decoded_pm1.eql(&minus_one));

    var p_bytes = p_minus_1_bytes;
    p_bytes[47] += 1; // modulus low byte is 0xab, p-1 low byte is 0xaa.
    try std.testing.expectError(error.NonCanonical, Fp.from_bytes_be(&p_bytes));
    p_bytes[47] += 1;
    try std.testing.expectError(error.NonCanonical, Fp.from_bytes_be(&p_bytes));
    const all_ff = [_]u8{0xff} ** 48;
    try std.testing.expectError(error.NonCanonical, Fp.from_bytes_be(&all_ff));

    // Extreme boundary squaring vs multiplication: p - 1 and max lower limbs.
    try std.testing.expect(minus_one.square().eql(&minus_one.mul(&minus_one)));
    const high_low = Fp.from_raw_unchecked(.{
        std.math.maxInt(u64), std.math.maxInt(u64), std.math.maxInt(u64),
        std.math.maxInt(u64), std.math.maxInt(u64), modulus[5] - 1,
    });
    try std.testing.expect(high_low.square().eql(&high_low.mul(&high_low)));
    try std.testing.expect(high_low.add(&minus_one).sub(&minus_one).eql(&high_low));

    // Limb-by-limb canonical rejection: setting any limb above modulus rejects.
    for (0..6) |limb_idx| {
        var over_limbs = modulus;
        over_limbs[limb_idx] +%= 1;
        if (over_limbs[limb_idx] == 0) continue;
        var over_bytes: [48]u8 = undefined;
        for (0..6) |i| {
            std.mem.writeInt(u64, over_bytes[(5 - i) * 8 ..][0..8], over_limbs[i], .big);
        }
        try std.testing.expectError(error.NonCanonical, Fp.from_bytes_be(&over_bytes));
    }

    // Truncated and oversized slices fail with InvalidLength.
    try std.testing.expectError(error.InvalidLength, Fp.from_bytes_be(p_bytes[0..47]));
    try std.testing.expectError(error.InvalidLength, Fp.from_bytes_be(&.{}));
    const over = [_]u8{0} ** 49;
    try std.testing.expectError(error.InvalidLength, Fp.from_bytes_be(&over));
}

test "Fp square root and known G1 curve equation y^2 = x^3 + 4" {
    try std.testing.expect(Fp.zero.sqrt().?.is_zero());
    const s1 = Fp.one.sqrt().?;
    try std.testing.expect(s1.square().is_one());
    // Since p = 3 (mod 4), -1 is not a quadratic residue in Fp.
    try std.testing.expect(Fp.one.neg().sqrt() == null);
    try std.testing.expect(Fp.zero.invert() == null);

    // G1 generator coordinates satisfy y^2 = x^3 + 4.
    var gx_bytes: [48]u8 = undefined;
    var gy_bytes: [48]u8 = undefined;
    _ = try std.fmt.hexToBytes(
        &gx_bytes,
        "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905" ++
            "a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
    );
    _ = try std.fmt.hexToBytes(
        &gy_bytes,
        "08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af6" ++
            "00db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1",
    );
    const gx = try Fp.from_bytes_be(&gx_bytes);
    const gy = try Fp.from_bytes_be(&gy_bytes);
    const rhs = gx.square().mul(&gx).add(&Fp.four);
    try std.testing.expect(gy.square().eql(&rhs));
    try std.testing.expect(!gy.lexicographically_largest());
    try std.testing.expect(gy.neg().lexicographically_largest());
    const root = rhs.sqrt().?;
    try std.testing.expect(root.eql(&gy) or root.eql(&gy.neg()));
}

test "Fp seeded algebraic property tests" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_4670);
    const rng = prng.random();
    for (0..64) |_| {
        const a = random_fp(rng);
        const b = random_fp(rng);
        const c = random_fp(rng);
        // Field axioms: commutativity, associativity, distributivity.
        try std.testing.expect(a.add(&b).eql(&b.add(&a)));
        try std.testing.expect(a.mul(&b).eql(&b.mul(&a)));
        try std.testing.expect(a.add(&b).add(&c).eql(&a.add(&b.add(&c))));
        try std.testing.expect(a.mul(&b).mul(&c).eql(&a.mul(&b.mul(&c))));
        try std.testing.expect(a.mul(&b.add(&c)).eql(&a.mul(&b).add(&a.mul(&c))));
        // Identities, negation, squaring, doubling.
        try std.testing.expect(a.add(&a).eql(&a.double()));
        try std.testing.expect(a.mul(&a).eql(&a.square()));
        try std.testing.expect(a.sub(&b).add(&b).eql(&a));
        try std.testing.expect(a.neg().neg().eql(&a));
        // Round-trip serialization and lexicographic sign partition.
        const bytes = a.to_bytes_be();
        try std.testing.expect((try Fp.from_bytes_be(&bytes)).eql(&a));
        if (!a.is_zero()) {
            try std.testing.expect(a.lexicographically_largest() !=
                a.neg().lexicographically_largest());
            const a_inv = a.invert().?;
            try std.testing.expect(a.mul(&a_inv).is_one());
        }
        // Square root recovers +/- a from a^2.
        const sq = a.square();
        const root = sq.sqrt().?;
        try std.testing.expect(root.eql(&a) or root.eql(&a.neg()));
    }
}

test "Fp exponent windows equal bit-by-bit multiplication at word boundaries" {
    const testing = std.testing;
    var prng = std.Random.DefaultPrng.init(0x64ca_0003_9023_1110);
    const rng = prng.random();
    for (0..12) |n| {
        const base = if (n < 2) Fp.zero else random_fp(rng);
        var exp: [6]u64 = @splat(0);
        if (n == 1 or n == 2) exp = @splat(std.math.maxInt(u64));
        if (n >= 3 and n < 9) exp[n - 3] = 0x8000_0000_0000_0001;
        if (n >= 9) rng.bytes(std.mem.asBytes(&exp));
        var power = base;
        var expected = Fp.one;
        for (exp) |word| {
            for (0..64) |j| {
                if (word >> @intCast(j) & 1 == 1) expected = expected.mul(&power);
                power = power.square();
            }
        }
        try testing.expectEqual(expected, base.pow(&exp));
    }
}

test "fused Montgomery dot products match separate reductions, including maximal carries" {
    var top = Fp{ .limbs = modulus };
    top.limbs[0] -= 1;
    const edge = [_]Fp{ Fp.zero, Fp.one, Fp.one.neg(), top };
    var prng = std.Random.DefaultPrng.init(0xd074_a2b5_4d63_13fe);
    const rng = prng.random();
    inline for (.{ 2, 4, 6 }) |n| {
        var a: [n]Fp = undefined;
        var b: [n]Fp = undefined;
        var left: [n]*const Fp = undefined;
        var right: [n]*const Fp = undefined;
        for (0..256) |case| {
            var expected = Fp.zero;
            for (0..n) |i| {
                a[i] = if (case < 16) edge[case / 4] else random_fp(rng);
                b[i] = if (case < 16) edge[case % 4] else random_fp(rng);
                left[i] = &a[i];
                right[i] = &b[i];
                expected = expected.add(&a[i].mul(&b[i]));
            }
            const result = Fp.dot(n, left, right);
            try std.testing.expect(result.is_canonical());
            try std.testing.expect(result.eql(&expected));
        }
    }
}
