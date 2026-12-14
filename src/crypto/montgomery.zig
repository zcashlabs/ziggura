//! Fixed-width arithmetic for the public inputs and points used by the verifiers.
//! Each odd modulus p has a spare high bit. This keeps both a sum of two
//! residues and a Montgomery product before the last subtraction below R.
const std = @import("std");
const assert = std.debug.assert;

/// Use a single carry chain for addition or subtraction. The explicit shifts
/// give the same little-endian limb order on big-endian and little-endian hosts.
pub fn Field(comptime modulus: anytype, comptime inv: u64) type {
    const n = modulus.len;
    const Limbs = [n]u64;
    const bits = n * 64;
    const U = std.meta.Int(.unsigned, bits);
    comptime {
        assert(@TypeOf(modulus) == Limbs);
        assert(n == 4 or n == 6);
        assert(modulus[0] *% inv == std.math.maxInt(u64));
        assert(modulus[n - 1] < 1 << 63);
        assert(modulus[n - 1] != 0);
    }
    return struct {
        const p = integer(modulus);

        inline fn integer(words: Limbs) U {
            var out: U = 0;
            inline for (0..n) |i| out |= @as(U, words[i]) << (64 * i);
            assert(@as(u64, @truncate(out)) == words[0]);
            assert(out >> (bits - 64) == words[n - 1]);
            return out;
        }

        inline fn limbs(value: U) Limbs {
            var out: Limbs = undefined;
            inline for (0..n) |i| out[i] = @truncate(value >> (64 * i));
            assert(out[0] == @as(u64, @truncate(value)));
            assert(integer(out) == value);
            return out;
        }

        /// A borrow is equivalent to the high bit of x - p for 0 <= x < 2p.
        /// The exact signed difference is in [-p,p) and p < R/2.
        inline fn reduced(x: U) Limbs {
            assert(x < 2 * p);
            const d = x -% p;
            const y = if (d >> (bits - 1) != 0) x else d;
            assert(y < p);
            return limbs(y);
        }

        pub inline fn canonical(a: Limbs) bool {
            comptime assert(p < 1 << (bits - 1));
            if (a[n - 1] != modulus[n - 1]) return a[n - 1] < modulus[n - 1];
            assert(a[n - 1] == modulus[n - 1]);
            return integer(a) < p;
        }

        pub fn reduce(a: Limbs) Limbs {
            comptime assert(2 * p < std.math.maxInt(U));
            const out = reduced(integer(a));
            assert(canonical(out));
            return out;
        }

        pub fn add(a: Limbs, b: Limbs) Limbs {
            assert(canonical(a));
            assert(canonical(b));
            return reduced(integer(a) + integer(b));
        }

        pub fn sub(a: Limbs, b: Limbs) Limbs {
            assert(canonical(a));
            assert(canonical(b));
            const d = integer(a) -% integer(b);
            const out = if (d >> (bits - 1) != 0) d +% p else d;
            assert(out < p);
            return limbs(out);
        }

        /// Coarsely integrated operand scanning (CIOS). a may be any value
        /// below R. b must be canonical, including during conversion to or from
        /// Montgomery form. After each iteration t < b+p < R, so the two
        /// final carries always fit in the top limb.
        pub fn mul(a: Limbs, b: Limbs) Limbs {
            assert(canonical(b));
            var t: Limbs = @splat(0);
            inline for (0..n) |i| {
                cancel(&t, accumulate(&t, a[i], b));
            }
            return reduce(t);
        }

        /// Fused dot product. For N inputs, (N+1)p < R bounds the running
        /// sum after each cancellation by (N+1)p. The final result is
        /// below p + N*p*p/R < 2p, so it only needs one subtraction.
        pub fn dot(
            comptime count: u32,
            a: [count]*const Limbs,
            b: [count]*const Limbs,
        ) Limbs {
            comptime assert(count >= 2 and count <= 6);
            comptime assert(p <= @as(U, std.math.maxInt(U)) / (count + 1));
            inline for (a, b) |x, y| {
                assert(canonical(x.*));
                assert(canonical(y.*));
            }
            var t: Limbs = @splat(0);
            for (0..n) |i| {
                var high: u64 = 0;
                inline for (a, b) |x, y| high += accumulate(&t, x[i], y.*);
                cancel(&t, high);
            }
            return reduce(t);
        }

        /// Accumulate the unreduced word product, returning its high limb.
        inline fn accumulate(t: *Limbs, digit: u64, b: Limbs) u64 {
            comptime assert(n == 4 or n == 6);
            var high: u64 = 0;
            inline for (0..n) |j| {
                const acc = mac(t[j], digit, b[j], high);
                t[j] = @truncate(acc);
                high = @truncate(acc >> 64);
            }
            assert(high <= b[n - 1] + 1);
            return high;
        }

        /// Add a multiple of p that clears the low limb, then divide by 2^64.
        inline fn cancel(t: *Limbs, high: u64) void {
            const m = t[0] *% inv;
            const low = mac(t[0], m, modulus[0], 0);
            assert(@as(u64, @truncate(low)) == 0);
            var carry: u64 = @truncate(low >> 64);
            inline for (1..n) |j| {
                const acc = mac(t[j], m, modulus[j], carry);
                t[j - 1] = @truncate(acc);
                carry = @truncate(acc >> 64);
            }
            assert(high <= std.math.maxInt(u64) - carry);
            t[n - 1] = high + carry;
        }

        inline fn mac(acc: u64, x: u64, y: u64, carry: u64) u128 {
            // (2^64-1)^2 + 2(2^64-1) = 2^128-1.
            comptime assert(@bitSizeOf(u128) == 2 * @bitSizeOf(u64));
            comptime assert(std.math.maxInt(u128) == std.math.maxInt(u64) * (1 << 64 | 1));
            return @as(u128, x) * y + acc + carry;
        }
    };
}

// Independent bit-serial oracle. Verify a*b == R*product (mod p) without
// sharing the Montgomery reduction, limb carries or inverse implementation.
fn check_field(comptime p: anytype, random: std.Random) !void {
    const U = @TypeOf(p);
    const bits = @bitSizeOf(U);
    const n = bits / 64;
    const words = comptime blk: {
        var limbs: [n]u64 = undefined;
        for (0..n) |i| limbs[i] = @truncate(p >> (i * 64));
        break :blk limbs;
    };
    const inv = comptime blk: {
        var x: u64 = 1;
        for (0..6) |_| x *%= 2 -% (x *% words[0]);
        break :blk 0 -% x;
    };
    const F = Field(words, inv);
    const t = std.testing;
    const choices = [_]U{ 0, 1, (1 << 64) - 1, 1 << 64, p - 1, p, 2 * p - 1, std.math.maxInt(U) };
    for (0..1024) |i| {
        const a = if (i < 64) choices[i / 8] else random.int(U);
        var b = if (i < 64) choices[i % 8] else random.int(U);
        while (b >= p) b -= p;
        const x = F.limbs(a);
        const y = F.limbs(b);
        try t.expectEqual(a < p, F.canonical(x));
        try t.expectEqual(a, F.integer(x));
        if (a < 2 * p) try t.expectEqual(if (a < p) a else a - p, F.integer(F.reduce(x)));
        if (a < p) {
            const sum = a + b;
            try t.expectEqual(if (sum < p) sum else sum - p, F.integer(F.add(x, y)));
            const diff = if (a < b) a + p - b else a - b;
            try t.expectEqual(diff, F.integer(F.sub(x, y)));
        }
        var actual = F.integer(F.mul(x, y));
        try t.expect(actual < p);
        var expected: U = 0;
        for (0..bits) |j| {
            actual *= 2;
            if (actual >= p) actual -= p;
            expected *= 2;
            if (expected >= p) expected -= p;
            if (a >> @intCast(bits - j - 1) & 1 == 1) expected += b;
            if (expected >= p) expected -= p;
        }
        try t.expectEqual(expected, actual);
    }
}

test "Montgomery fields agree with bit-serial arithmetic across limbs and carry boundaries" {
    var rng = std.Random.DefaultPrng.init(0xab72_49fd_32b8_a114);
    const fp: u384 = @as(u384, 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf) << 192 |
        0x6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;
    const fr: u256 = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    const jj: u256 = 0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7;
    const bn: u256 = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47;
    inline for (.{ fp, fr, jj, bn }) |p| try check_field(p, rng.random());
}
