//! BN254 (alt_bn128) 254-bit prime base field Fq in canonical Montgomery representation.
//! Parameters per Zcash Protocol Spec §5.4.9.1 (Barreto-Naehrig curve, u = 4965661367192848881).
//! Every Fp value maintains the invariant 0 <= value < modulus in little-endian u64 limbs.
const std = @import("std");
const assert = std.debug.assert;

pub const Error = error{
    InvalidLength,
    NonCanonical,
};

pub const byte_size: u32 = 32;
pub const limb_count: u32 = 4;

/// Prime modulus q (254-bit):
/// 21888242871839275222246405745257275088696311157297823662689037894645226208583.
pub const modulus = [4]u64{
    0x3c208c16d87cfd47,
    0x97816a916871ca8d,
    0xb85045b68181585d,
    0x30644e72e131a029,
};

pub const modulus_u256: u256 =
    @as(u256, modulus[0]) |
    (@as(u256, modulus[1]) << 64) |
    (@as(u256, modulus[2]) << 128) |
    (@as(u256, modulus[3]) << 192);

/// -q^{-1} mod 2^64 for Montgomery reduction.
pub const inv: u64 = 0x87d20782e4866389;

/// R = 2^256 mod q (Montgomery form of 1).
pub const r = [4]u64{
    0xd35d438dc58f0d9d,
    0x0a78eb28f5c70b3d,
    0x666ea36f7879462c,
    0x0e0a77c19a07df2f,
};

/// R^2 = 2^512 mod q.
pub const r2 = [4]u64{
    0xf32cfc5b538afa89,
    0xb5e71911d44501fb,
    0x47ab1eff0a417ff6,
    0x06d89f71cab8351f,
};

const q_minus_1_div_2 = [4]u64{
    0x9e10460b6c3e7ea3,
    0xcbc0b548b438e546,
    0xdc2822db40c0ac2e,
    0x183227397098d014,
};

/// (q + 1) / 4 for square roots since q = 3 (mod 4).
const q_plus_1_div_4 = [4]u64{
    0x4f082305b61f3f52,
    0x65e05aa45a1c72a3,
    0x6e14116da0605617,
    0x0c19139cb84c680a,
};

const q_minus_2 = [4]u64{
    0x3c208c16d87cfd45,
    0x97816a916871ca8d,
    0xb85045b68181585d,
    0x30644e72e131a029,
};

pub const Fp = struct {
    limbs: [4]u64,

    pub const zero: Fp = .{ .limbs = .{ 0, 0, 0, 0 } };
    pub const one: Fp = .{ .limbs = r };
    pub const inv_two: Fp = .{ .limbs = .{
        0x87bee7d24f060572, 0xd0fd2add2f1c6ae5, 0x8f5f7492fcfd4f44, 0x1f37631a3d9cbfac,
    } };
    pub const three: Fp = .{ .limbs = .{
        0x7a17caa950ad28d7, 0x1f6ac17ae15521b9, 0x334bea4e696bd284, 0x2a1f6744ce179d8e,
    } };
    pub const nine: Fp = .{ .limbs = .{
        0xf60647ce410d7ff7, 0x2f3d6f4dd31bd011, 0x2943337e3940c6d1, 0x1d9598e8a7e39857,
    } };

    pub fn is_canonical(self: *const Fp) bool {
        comptime assert(@sizeOf(Fp) == byte_size);
        comptime assert(modulus[3] < (@as(u64, 1) << 62));
        return limbs_lt(&self.limbs, &modulus);
    }

    pub fn is_zero(self: *const Fp) bool {
        assert(self.is_canonical());
        const acc = self.limbs[0] | self.limbs[1] | self.limbs[2] | self.limbs[3];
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
            (self.limbs[3] ^ other.limbs[3]) == 0;
    }

    pub fn from_u64(value: u64) Fp {
        const raw = [4]u64{ value, 0, 0, 0 };
        assert(limbs_lt(&raw, &modulus));
        const res = from_raw_unchecked(raw);
        assert(res.is_canonical());
        return res;
    }

    pub fn from_raw_unchecked(raw: [4]u64) Fp {
        assert(limbs_lt(&raw, &modulus));
        const wide = mul_wide(&raw, &r2);
        const res = mont_reduce(wide);
        assert(res.is_canonical());
        return res;
    }

    pub fn to_raw(self: *const Fp) [4]u64 {
        assert(self.is_canonical());
        var wide = [_]u64{0} ** 8;
        @memcpy(wide[0..4], &self.limbs);
        const reduced = mont_reduce(wide);
        assert(limbs_lt(&reduced.limbs, &modulus));
        return reduced.limbs;
    }

    pub fn from_u256(value: u256) Error!Fp {
        if (value >= modulus_u256) return error.NonCanonical;
        const raw = [4]u64{
            @truncate(value),
            @truncate(value >> 64),
            @truncate(value >> 128),
            @truncate(value >> 192),
        };
        assert(limbs_lt(&raw, &modulus));
        const res = from_raw_unchecked(raw);
        assert(res.is_canonical());
        return res;
    }

    pub fn to_u256(self: *const Fp) u256 {
        assert(self.is_canonical());
        const raw = self.to_raw();
        const out: u256 =
            @as(u256, raw[0]) |
            (@as(u256, raw[1]) << 64) |
            (@as(u256, raw[2]) << 128) |
            (@as(u256, raw[3]) << 192);
        assert(out < modulus_u256);
        return out;
    }

    pub fn from_bytes_be(bytes: []const u8) Error!Fp {
        if (bytes.len != byte_size) return error.InvalidLength;
        var raw: [4]u64 = undefined;
        for (0..4) |i| {
            raw[i] = std.mem.readInt(u64, bytes[(3 - i) * 8 ..][0..8], .big);
        }
        if (!limbs_lt(&raw, &modulus)) return error.NonCanonical;
        const res = from_raw_unchecked(raw);
        assert(res.is_canonical());
        assert(limbs_lt(&raw, &modulus));
        return res;
    }

    pub fn to_bytes_be(self: *const Fp) [32]u8 {
        assert(self.is_canonical());
        const raw = self.to_raw();
        var out: [32]u8 = undefined;
        for (0..4) |i| {
            std.mem.writeInt(u64, out[(3 - i) * 8 ..][0..8], raw[i], .big);
        }
        assert(out[0] < 0x40);
        return out;
    }

    /// Parse canonical 32-byte little-endian Montgomery limbs (libsnark binary format).
    pub fn from_mont_le(bytes: []const u8) Error!Fp {
        if (bytes.len != byte_size) return error.InvalidLength;
        var limbs: [4]u64 = undefined;
        for (0..4) |i| {
            limbs[i] = std.mem.readInt(u64, bytes[i * 8 ..][0..8], .little);
        }
        if (!limbs_lt(&limbs, &modulus)) return error.NonCanonical;
        const res: Fp = .{ .limbs = limbs };
        assert(res.is_canonical());
        assert(limbs_lt(&limbs, &modulus));
        return res;
    }

    pub fn is_odd(self: *const Fp) bool {
        assert(self.is_canonical());
        const raw = self.to_raw();
        const odd = (raw[0] & 1) == 1;
        if (self.is_zero()) assert(!odd);
        return odd;
    }

    pub fn lexicographically_largest(self: *const Fp) bool {
        assert(self.is_canonical());
        const raw = self.to_raw();
        const larger = limbs_lt(&q_minus_1_div_2, &raw);
        if (self.is_zero()) assert(!larger);
        return larger;
    }

    pub fn add(self: *const Fp, other: *const Fp) Fp {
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
        assert(carry == 0);
        const res = reduce_once(sum);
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
        const res: Fp = .{ .limbs = diff };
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
        const wide = mul_wide(&self.limbs, &other.limbs);
        const res = mont_reduce(wide);
        assert(res.is_canonical());
        return res;
    }

    pub fn square(self: *const Fp) Fp {
        assert(self.is_canonical());
        const wide = square_wide(&self.limbs);
        const res = mont_reduce(wide);
        assert(res.is_canonical());
        return res;
    }

    pub fn pow(self: *const Fp, exp: *const [4]u64) Fp {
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
                if (((word >> @intCast(bit_index)) & 1) == 1) {
                    res = if (started) res.mul(self) else self.*;
                    started = true;
                }
            }
        }
        assert(res.is_canonical());
        return res;
    }

    pub fn invert(self: *const Fp) ?Fp {
        assert(self.is_canonical());
        if (self.is_zero()) return null;
        const inv_val = self.pow(&q_minus_2);
        assert(inv_val.is_canonical());
        assert(self.mul(&inv_val).is_one());
        return inv_val;
    }

    pub fn sqrt(self: *const Fp) ?Fp {
        assert(self.is_canonical());
        const cand = self.pow(&q_plus_1_div_4);
        assert(cand.is_canonical());
        if (cand.square().eql(self)) return cand;
        return null;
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

fn reduce_once(value: [4]u64) Fp {
    var diff: [4]u64 = undefined;
    var borrow: u1 = 0;
    inline for (0..4) |i| {
        const r1 = @subWithOverflow(value[i], modulus[i]);
        const r2_sub = @subWithOverflow(r1[0], borrow);
        diff[i] = r2_sub[0];
        borrow = r1[1] | r2_sub[1];
    }
    const res: Fp = .{ .limbs = if (borrow == 0) diff else value };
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

fn mont_reduce(input: [8]u64) Fp {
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
    assert(@sizeOf(Fp) == byte_size);
    assert(modulus[0] *% inv +% 1 == 0);
    assert(modulus[0] & 3 == 3);
    assert(modulus[3] < (@as(u64, 1) << 62));
    assert(modulus_u256 ==
        21888242871839275222246405745257275088696311157297823662689037894645226208583);
    assert(Fp.zero.is_canonical());
    assert(Fp.one.is_canonical());
    assert(Fp.inv_two.is_canonical());
    assert(Fp.three.is_canonical());
    assert(Fp.nine.is_canonical());
    assert(q_minus_2[0] + 2 == modulus[0]);
}

// --- Tests ---

fn random_fp(rng: std.Random) Fp {
    var raw: [4]u64 = undefined;
    for (0..4) |i| raw[i] = rng.int(u64);
    raw[3] &= (@as(u64, 1) << 61) - 1;
    return Fp.from_raw_unchecked(raw);
}

test "BN254 Fp constants, boundaries, and malformed encodings" {
    const minus_one = Fp.one.neg();
    try std.testing.expect(Fp.one.add(&minus_one).is_zero());
    try std.testing.expect(minus_one.square().is_one());
    try std.testing.expect(Fp.inv_two.double().is_one());
    try std.testing.expect(Fp.from_u64(3).eql(&Fp.three));
    try std.testing.expect(Fp.from_u64(9).eql(&Fp.nine));
    try std.testing.expect(Fp.zero.invert() == null);
    try std.testing.expect(minus_one.sqrt() == null);
    try std.testing.expect(Fp.zero.sqrt().?.is_zero());

    const pm1_be = minus_one.to_bytes_be();
    try std.testing.expect((try Fp.from_bytes_be(&pm1_be)).eql(&minus_one));
    var q_be = pm1_be;
    q_be[31] += 1;
    try std.testing.expectError(error.NonCanonical, Fp.from_bytes_be(&q_be));
    try std.testing.expectError(error.NonCanonical, Fp.from_u256(modulus_u256));
    try std.testing.expectError(error.InvalidLength, Fp.from_bytes_be(q_be[0..31]));
    try std.testing.expectError(error.InvalidLength, Fp.from_mont_le(q_be[0..31]));

    // Montgomery LE round-trip and non-canonical rejection.
    var mont_le: [32]u8 = undefined;
    for (0..4) |i| std.mem.writeInt(u64, mont_le[i * 8 ..][0..8], Fp.one.limbs[i], .little);
    try std.testing.expect((try Fp.from_mont_le(&mont_le)).is_one());
    var bad_mont = [_]u8{0xff} ** 32;
    try std.testing.expectError(error.NonCanonical, Fp.from_mont_le(&bad_mont));
}

test "BN254 Fp seeded algebraic property tests" {
    var prng = std.Random.DefaultPrng.init(0x424e_3235_345f_4670);
    const rng = prng.random();
    for (0..64) |_| {
        const a = random_fp(rng);
        const b = random_fp(rng);
        const c = random_fp(rng);
        try std.testing.expect(a.add(&b).eql(&b.add(&a)));
        try std.testing.expect(a.mul(&b).eql(&b.mul(&a)));
        try std.testing.expect(a.mul(&b.add(&c)).eql(&a.mul(&b).add(&a.mul(&c))));
        try std.testing.expect(a.mul(&a).eql(&a.square()));
        try std.testing.expect(a.sub(&b).add(&b).eql(&a));
        const be = a.to_bytes_be();
        try std.testing.expect((try Fp.from_bytes_be(&be)).eql(&a));
        try std.testing.expect((try Fp.from_u256(a.to_u256())).eql(&a));
        if (!a.is_zero()) {
            try std.testing.expect(a.mul(&a.invert().?).is_one());
            try std.testing.expect(a.is_odd() != a.neg().is_odd());
            try std.testing.expect(a.lexicographically_largest() !=
                a.neg().lexicographically_largest());
        }
        const root = a.square().sqrt().?;
        try std.testing.expect(root.eql(&a) or root.eql(&a.neg()));
    }
}
