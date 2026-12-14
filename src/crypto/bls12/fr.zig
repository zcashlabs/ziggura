//! BLS12-381 255-bit prime scalar field Fr in canonical Montgomery representation.
//! Every Fr value maintains the invariant 0 <= value < modulus in little-endian u64 limbs.
const std = @import("std");
const assert = std.debug.assert;

pub const Error = error{
    InvalidLength,
    NonCanonical,
};

pub const byte_size: u32 = 32;
pub const limb_count: u32 = 4;

/// Subgroup order r (255-bit):
/// 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001.
pub const modulus = [4]u64{
    0xffffffff00000001,
    0x53bda402fffe5bfe,
    0x3339d80809a1d805,
    0x73eda753299d7d48,
};

/// -r^{-1} mod 2^64 for Montgomery reduction.
pub const inv: u64 = 0xfffffffeffffffff;

/// R = 2^256 mod r (Montgomery form of 1).
pub const r = [4]u64{
    0x00000001fffffffe,
    0x5884b7fa00034802,
    0x998c4fefecbc4ff5,
    0x1824b159acc5056f,
};

/// R^2 = 2^512 mod r (used to convert integers into Montgomery form).
pub const r2 = [4]u64{
    0xc999e990f3f29c6d,
    0x2b6cedcb87925c23,
    0x05d314967254398f,
    0x0748d9d99f59ff11,
};

/// r - 2 in standard integer form for Fermat inversion.
const r_minus_2 = [4]u64{
    0xfffffffeffffffff,
    0x53bda402fffe5bfe,
    0x3339d80809a1d805,
    0x73eda753299d7d48,
};

pub const Fr = struct {
    limbs: [4]u64,

    pub const zero: Fr = .{ .limbs = .{ 0, 0, 0, 0 } };
    pub const one: Fr = .{ .limbs = r };

    pub fn is_canonical(self: *const Fr) bool {
        comptime assert(@sizeOf(Fr) == byte_size);
        comptime assert(modulus[3] < (@as(u64, 1) << 63));
        return limbs_lt(&self.limbs, &modulus);
    }

    pub fn is_zero(self: *const Fr) bool {
        assert(self.is_canonical());
        const acc = self.limbs[0] | self.limbs[1] | self.limbs[2] | self.limbs[3];
        assert((acc == 0) == std.mem.eql(u64, &self.limbs, &zero.limbs));
        return acc == 0;
    }

    pub fn is_one(self: *const Fr) bool {
        assert(self.is_canonical());
        assert(one.is_canonical());
        return self.eql(&one);
    }

    pub fn eql(self: *const Fr, other: *const Fr) bool {
        assert(self.is_canonical());
        assert(other.is_canonical());
        return (self.limbs[0] ^ other.limbs[0]) |
            (self.limbs[1] ^ other.limbs[1]) |
            (self.limbs[2] ^ other.limbs[2]) |
            (self.limbs[3] ^ other.limbs[3]) == 0;
    }

    pub fn from_u64(value: u64) Fr {
        const raw = [4]u64{ value, 0, 0, 0 };
        assert(limbs_lt(&raw, &modulus));
        const res = from_raw_unchecked(raw);
        assert(res.is_canonical());
        return res;
    }

    pub fn from_raw_unchecked(raw: [4]u64) Fr {
        assert(limbs_lt(&raw, &modulus));
        const wide = mul_wide(&raw, &r2);
        const res = mont_reduce(wide);
        assert(res.is_canonical());
        return res;
    }

    pub fn to_raw(self: *const Fr) [4]u64 {
        assert(self.is_canonical());
        var wide = [_]u64{0} ** 8;
        @memcpy(wide[0..4], &self.limbs);
        const reduced = mont_reduce(wide);
        assert(limbs_lt(&reduced.limbs, &modulus));
        return reduced.limbs;
    }

    /// Parse canonical 32-byte little-endian Zcash/Sapling scalar encoding.
    pub fn from_bytes_le(bytes: []const u8) Error!Fr {
        if (bytes.len != byte_size) return error.InvalidLength;
        var raw: [4]u64 = undefined;
        for (0..4) |i| {
            const offset = i * 8;
            raw[i] = std.mem.readInt(u64, bytes[offset..][0..8], .little);
        }
        if (!limbs_lt(&raw, &modulus)) return error.NonCanonical;
        const result = from_raw_unchecked(raw);
        assert(result.is_canonical());
        assert(limbs_lt(&raw, &modulus));
        return result;
    }

    pub fn to_bytes_le(self: *const Fr) [32]u8 {
        assert(self.is_canonical());
        const raw = self.to_raw();
        var out: [32]u8 = undefined;
        for (0..4) |i| {
            const offset = i * 8;
            std.mem.writeInt(u64, out[offset..][0..8], raw[i], .little);
        }
        assert(out[31] < 0x80);
        return out;
    }

    pub fn from_bytes_be(bytes: []const u8) Error!Fr {
        if (bytes.len != byte_size) return error.InvalidLength;
        var raw: [4]u64 = undefined;
        for (0..4) |i| {
            const offset = (3 - i) * 8;
            raw[i] = std.mem.readInt(u64, bytes[offset..][0..8], .big);
        }
        if (!limbs_lt(&raw, &modulus)) return error.NonCanonical;
        const result = from_raw_unchecked(raw);
        assert(result.is_canonical());
        assert(limbs_lt(&raw, &modulus));
        return result;
    }

    pub fn to_bytes_be(self: *const Fr) [32]u8 {
        assert(self.is_canonical());
        const raw = self.to_raw();
        var out: [32]u8 = undefined;
        for (0..4) |i| {
            const offset = (3 - i) * 8;
            std.mem.writeInt(u64, out[offset..][0..8], raw[i], .big);
        }
        assert(out[0] < 0x80);
        return out;
    }

    pub fn add(self: *const Fr, other: *const Fr) Fr {
        assert(self.is_canonical());
        assert(other.is_canonical());
        var sum: [4]u64 = undefined;
        var carry: u1 = 0;
        inline for (0..4) |i| {
            const r1 = @addWithOverflow(self.limbs[i], other.limbs[i]);
            const r2_add = @addWithOverflow(r1[0], carry);
            sum[i] = r2_add[0];
            carry = r1[1] | r2_add[1];
        }
        // Because r < 2^255, 2*r < 2^256 so carry is always zero.
        assert(carry == 0);
        const res = reduce_once(sum);
        assert(res.is_canonical());
        return res;
    }

    pub fn double(self: *const Fr) Fr {
        assert(self.is_canonical());
        const res = self.add(self);
        assert(res.is_canonical());
        return res;
    }

    pub fn sub(self: *const Fr, other: *const Fr) Fr {
        assert(self.is_canonical());
        assert(other.is_canonical());
        var diff: [4]u64 = undefined;
        var borrow: u1 = 0;
        inline for (0..4) |i| {
            const r1 = @subWithOverflow(self.limbs[i], other.limbs[i]);
            const r2_sub = @subWithOverflow(r1[0], borrow);
            diff[i] = r2_sub[0];
            borrow = r1[1] | r2_sub[1];
        }
        if (borrow != 0) {
            var carry: u1 = 0;
            inline for (0..4) |i| {
                const a1 = @addWithOverflow(diff[i], modulus[i]);
                const a2 = @addWithOverflow(a1[0], carry);
                diff[i] = a2[0];
                carry = a1[1] | a2[1];
            }
            assert(carry == 1);
        }
        const res: Fr = .{ .limbs = diff };
        assert(res.is_canonical());
        return res;
    }

    pub fn neg(self: *const Fr) Fr {
        assert(self.is_canonical());
        if (self.is_zero()) return zero;
        const res = zero.sub(self);
        assert(res.is_canonical());
        assert(!res.is_zero());
        return res;
    }

    pub fn mul(self: *const Fr, other: *const Fr) Fr {
        assert(self.is_canonical());
        assert(other.is_canonical());
        const wide = mul_wide(&self.limbs, &other.limbs);
        const res = mont_reduce(wide);
        assert(res.is_canonical());
        return res;
    }

    pub fn square(self: *const Fr) Fr {
        assert(self.is_canonical());
        const wide = square_wide(&self.limbs);
        const res = mont_reduce(wide);
        assert(res.is_canonical());
        return res;
    }

    pub fn pow(self: *const Fr, exp: *const [4]u64) Fr {
        assert(self.is_canonical());
        var res = one;
        var started = false;
        var limb_index: u32 = 4;
        while (limb_index > 0) {
            limb_index -= 1;
            const word = exp[limb_index];
            var bit_index: u32 = 64;
            while (bit_index > 0) {
                bit_index -= 1;
                if (started) res = res.square();
                const bit: u64 = (word >> @intCast(bit_index)) & 1;
                if (bit == 1) {
                    res = if (started) res.mul(self) else self.*;
                    started = true;
                }
            }
        }
        assert(res.is_canonical());
        return res;
    }

    pub fn invert(self: *const Fr) ?Fr {
        assert(self.is_canonical());
        if (self.is_zero()) return null;
        const inv_val = self.pow(&r_minus_2);
        assert(inv_val.is_canonical());
        assert(self.mul(&inv_val).is_one());
        return inv_val;
    }
};

inline fn mac(a: u64, b: u64, c: u64, carry_in: u64, carry_out: *u64) u64 {
    const prod: u128 = @as(u128, a) + (@as(u128, b) * @as(u128, c)) + @as(u128, carry_in);
    carry_out.* = @intCast(prod >> 64);
    return @truncate(prod);
}

fn limbs_lt(a: *const [4]u64, b: *const [4]u64) bool {
    var i: u32 = 4;
    while (i > 0) {
        i -= 1;
        if (a[i] != b[i]) return a[i] < b[i];
    }
    return false;
}

fn reduce_once(value: [4]u64) Fr {
    var diff: [4]u64 = undefined;
    var borrow: u1 = 0;
    inline for (0..4) |i| {
        const r1 = @subWithOverflow(value[i], modulus[i]);
        const r2_sub = @subWithOverflow(r1[0], borrow);
        diff[i] = r2_sub[0];
        borrow = r1[1] | r2_sub[1];
    }
    const res: Fr = .{ .limbs = if (borrow == 0) diff else value };
    assert(res.is_canonical());
    return res;
}

fn mul_wide(a: *const [4]u64, b: *const [4]u64) [8]u64 {
    assert(limbs_lt(a, &modulus));
    assert(limbs_lt(b, &modulus));
    var out = [_]u64{0} ** 8;
    inline for (0..4) |i| {
        var carry: u64 = 0;
        inline for (0..4) |j| {
            out[i + j] = mac(out[i + j], a[i], b[j], carry, &carry);
        }
        out[i + 4] = carry;
    }
    return out;
}

fn square_wide(a: *const [4]u64) [8]u64 {
    assert(limbs_lt(a, &modulus));
    var out = [_]u64{0} ** 8;
    inline for (0..4) |i| {
        var carry: u64 = 0;
        inline for (i + 1..4) |j| {
            out[i + j] = mac(out[i + j], a[i], a[j], carry, &carry);
        }
        out[i + 4] = carry;
    }
    assert((out[7] >> 63) == 0);
    var shift_carry: u64 = 0;
    inline for (1..8) |k| {
        const next_carry = out[k] >> 63;
        out[k] = (out[k] << 1) | shift_carry;
        shift_carry = next_carry;
    }
    assert(shift_carry == 0);
    var diag_carry: u64 = 0;
    inline for (0..4) |i| {
        out[2 * i] = mac(out[2 * i], a[i], a[i], diag_carry, &diag_carry);
        const sum: u128 = @as(u128, out[2 * i + 1]) + @as(u128, diag_carry);
        out[2 * i + 1] = @truncate(sum);
        diag_carry = @intCast(sum >> 64);
    }
    assert(diag_carry == 0);
    return out;
}

fn mont_reduce(input: [8]u64) Fr {
    var t = input;
    var carry2: u64 = 0;
    inline for (0..4) |i| {
        const k = t[i] *% inv;
        var carry: u64 = 0;
        const low = mac(t[i], k, modulus[0], 0, &carry);
        assert(low == 0);
        inline for (1..4) |j| {
            t[i + j] = mac(t[i + j], k, modulus[j], carry, &carry);
        }
        const sum: u128 = @as(u128, t[i + 4]) + @as(u128, carry) + @as(u128, carry2);
        t[i + 4] = @truncate(sum);
        carry2 = @intCast(sum >> 64);
    }
    assert(carry2 == 0);
    const res = reduce_once(t[4..8].*);
    assert(res.is_canonical());
    return res;
}

comptime {
    assert(@sizeOf(Fr) == byte_size);
    assert(modulus[0] *% inv +% 1 == 0);
    assert(modulus[3] < (@as(u64, 1) << 63));
    assert(Fr.zero.is_canonical());
    assert(Fr.one.is_canonical());
    assert(r_minus_2[0] +% 2 == modulus[0]);
    assert(r_minus_2[1] == modulus[1]);
}

// --- Tests ---

fn random_fr(rng: std.Random) Fr {
    var raw: [4]u64 = undefined;
    for (0..4) |i| raw[i] = rng.int(u64);
    raw[3] &= (@as(u64, 1) << 63) - 1;
    if (!limbs_lt(&raw, &modulus)) {
        raw[3] &= (@as(u64, 1) << 62) - 1;
    }
    assert(limbs_lt(&raw, &modulus));
    return Fr.from_raw_unchecked(raw);
}

test "Fr constants, BLS12-381 x^4 - x^2 + 1 = 0, and malformed encodings" {
    const minus_one = Fr.one.neg();
    try std.testing.expect(Fr.one.add(&minus_one).is_zero());
    try std.testing.expect(Fr.zero.sub(&Fr.one).eql(&minus_one));
    try std.testing.expect(minus_one.mul(&minus_one).is_one());
    try std.testing.expect(Fr.zero.invert() == null);

    // Independent mathematical check: r = x^4 - x^2 + 1 where |x| = 0xd201000000010000.
    const x_abs = Fr.from_u64(0xd201000000010000);
    const x2 = x_abs.square();
    const x4 = x2.square();
    try std.testing.expect(x4.sub(&x2).add(&Fr.one).is_zero());

    // Canonical boundaries in LE and BE.
    const le_max = minus_one.to_bytes_le();
    try std.testing.expect((try Fr.from_bytes_le(&le_max)).eql(&minus_one));
    var le_r = le_max;
    le_r[0] += 1; // modulus[0] ends in 0x01, r-1 ends in 0x00.
    try std.testing.expectError(error.NonCanonical, Fr.from_bytes_le(&le_r));
    le_r[0] += 1;
    try std.testing.expectError(error.NonCanonical, Fr.from_bytes_le(&le_r));

    const be_max = minus_one.to_bytes_be();
    try std.testing.expect((try Fr.from_bytes_be(&be_max)).eql(&minus_one));
    var be_r = be_max;
    be_r[31] += 1;
    try std.testing.expectError(error.NonCanonical, Fr.from_bytes_be(&be_r));

    const all_ff = [_]u8{0xff} ** 32;
    try std.testing.expectError(error.NonCanonical, Fr.from_bytes_le(&all_ff));
    try std.testing.expectError(error.NonCanonical, Fr.from_bytes_be(&all_ff));

    // Extreme boundary squaring vs multiplication: r - 1 and max lower limbs.
    try std.testing.expect(minus_one.square().eql(&minus_one.mul(&minus_one)));
    const high_low = Fr.from_raw_unchecked(.{
        std.math.maxInt(u64), std.math.maxInt(u64), std.math.maxInt(u64), modulus[3] - 1,
    });
    try std.testing.expect(high_low.square().eql(&high_low.mul(&high_low)));
    try std.testing.expect(high_low.add(&minus_one).sub(&minus_one).eql(&high_low));

    // Limb-by-limb canonical rejection in LE and BE.
    for (0..4) |limb_idx| {
        var over_limbs = modulus;
        over_limbs[limb_idx] +%= 1;
        if (over_limbs[limb_idx] == 0) continue;
        var over_le: [32]u8 = undefined;
        var over_be: [32]u8 = undefined;
        for (0..4) |i| {
            std.mem.writeInt(u64, over_le[i * 8 ..][0..8], over_limbs[i], .little);
            std.mem.writeInt(u64, over_be[(3 - i) * 8 ..][0..8], over_limbs[i], .big);
        }
        try std.testing.expectError(error.NonCanonical, Fr.from_bytes_le(&over_le));
        try std.testing.expectError(error.NonCanonical, Fr.from_bytes_be(&over_be));
    }

    // Truncated / oversized inputs rejected.
    try std.testing.expectError(error.InvalidLength, Fr.from_bytes_le(le_max[0..31]));
    try std.testing.expectError(error.InvalidLength, Fr.from_bytes_be(be_max[0..31]));
    const over = [_]u8{0} ** 33;
    try std.testing.expectError(error.InvalidLength, Fr.from_bytes_le(&over));
    try std.testing.expectError(error.InvalidLength, Fr.from_bytes_be(&over));
}

test "Fr seeded algebraic property tests" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_4672);
    const rng = prng.random();
    for (0..64) |_| {
        const a = random_fr(rng);
        const b = random_fr(rng);
        const c = random_fr(rng);
        try std.testing.expect(a.add(&b).eql(&b.add(&a)));
        try std.testing.expect(a.mul(&b).eql(&b.mul(&a)));
        try std.testing.expect(a.add(&b).add(&c).eql(&a.add(&b.add(&c))));
        try std.testing.expect(a.mul(&b).mul(&c).eql(&a.mul(&b.mul(&c))));
        try std.testing.expect(a.mul(&b.add(&c)).eql(&a.mul(&b).add(&a.mul(&c))));
        try std.testing.expect(a.add(&a).eql(&a.double()));
        try std.testing.expect(a.mul(&a).eql(&a.square()));
        try std.testing.expect(a.sub(&b).add(&b).eql(&a));
        try std.testing.expect(a.neg().neg().eql(&a));
        const le = a.to_bytes_le();
        const be = a.to_bytes_be();
        try std.testing.expect((try Fr.from_bytes_le(&le)).eql(&a));
        try std.testing.expect((try Fr.from_bytes_be(&be)).eql(&a));
        // LE and BE are exact byte reverses of each other.
        for (0..32) |i| {
            try std.testing.expectEqual(le[i], be[31 - i]);
        }
        if (!a.is_zero()) {
            const inv_a = a.invert().?;
            try std.testing.expect(a.mul(&inv_a).is_one());
        }
    }
}
