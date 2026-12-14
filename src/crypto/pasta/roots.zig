//! Square roots of public Pasta field elements. In either field p-1 = 2^32*t
//! for odd t. After the odd-part exponentiation b = x^t, r^2 = x*b.
//! Cancel the exponent of b in the 2-power subgroup one byte at a time.
//! All table indices depend on public verification data.
const std = @import("std");
const assert = std.debug.assert;

pub fn Corrections(comptime F: type, comptime omega: F) type {
    return struct {
        const Table = struct {
            factors: [4][256]F,
            fingerprint: [256]u64,
        };
        var table: Table = undefined;
        var once = std.once(init);

        fn init() void {
            // factors[i][d] = omega ^ floor(d * 256^i / 2).
            // Digit zero must be even. The other three are unconstrained.
            var step = omega;
            for (&table.factors, 0..) |*row, i| {
                row[0] = F.one;
                for (1..256) |d| {
                    const last = row[d - 1];
                    row[d] = if (i == 0 and d & 1 == 1) last else last.mul(step);
                }
                for (0..if (i == 0) @as(u8, 7) else 8) |_| step = step.square();
            }
            assert(!step.eql(F.one));
            assert(step.square().eql(F.one));
            for (&table.fingerprint, table.factors[3]) |*key, power| {
                key.* = power.square().limbs[0];
            }
        }

        fn digit(projected: F) u8 {
            assert(!projected.is_zero());
            // Only 2 KiB to scan. Check the full value before using a match.
            for (&table.fingerprint, 0..) |key, k| {
                if (key != projected.limbs[0]) continue;
                if (!projected.eql(table.factors[3][k].square())) continue;
                const d: u8 = 0 -% @as(u8, @intCast(k));
                assert(@as(u8, @intCast(k)) +% d == 0);
                return d;
            }
            unreachable; // The projection has order dividing 256.
        }

        pub fn apply(r_init: F, b_init: F) ?F {
            assert(!b_init.is_zero());
            once.call();
            var b = b_init;
            var r = r_init;
            for (0..4) |i| {
                // Earlier corrections made the lowest 8*i bits zero. Raise
                // to 2^(24-8*i) to isolate the next byte in the top subgroup.
                var projected = b;
                for (0..24 - 8 * i) |_| projected = projected.square();
                const d = digit(projected);
                if (i == 0 and d & 1 != 0) return null;
                const correction = table.factors[i][d];
                r = r.mul(correction);
                b = b.mul(correction.square());
            }
            assert(b.eql(F.one));
            return r;
        }
    };
}
