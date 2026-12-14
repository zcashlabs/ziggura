//! SplitMix64 for repeatable test choices. This is never an entropy source for
//! keys or proofs. A fixed algorithm keeps failure seeds usable after upgrades.
const std = @import("std");
const assert = std.debug.assert;

pub const Random = struct {
    state: u64,

    pub fn next(self: *Random) u64 {
        const previous = self.state;
        self.state +%= 0x9e3779b97f4a7c15;
        assert(self.state != previous);
        var x = self.state;
        x = (x ^ (x >> 30)) *% 0xbf58476d1ce4e5b9;
        x = (x ^ (x >> 27)) *% 0x94d049bb133111eb;
        assert(self.state -% previous == 0x9e3779b97f4a7c15);
        return x ^ (x >> 31);
    }

    pub fn below(self: *Random, exclusive: u32) u32 {
        assert(exclusive > 0);
        // Multiply-high avoids an unbounded rejection loop. A possible one-count
        // bias out of 2^64 outcomes is fine for test schedules.
        const result: u32 = @intCast((@as(u128, self.next()) * exclusive) >> 64);
        assert(result < exclusive);
        return result;
    }

    pub fn fill(self: *Random, bytes: []u8) void {
        assert(bytes.len <= 4 * 1024 * 1024);
        var word: u64 = 0;
        for (bytes, 0..) |*byte, i| {
            if (i % 8 == 0) word = self.next();
            byte.* = @truncate(word);
            word >>= 8;
        }
        assert(bytes.len % 8 != 0 or word == 0);
    }
};

test "replay seed zero is stable across compiler versions" {
    var random = Random{ .state = 0 };
    try std.testing.expectEqual(0xe220a8397b1dcdaf, random.next());
    try std.testing.expectEqual(0x6e789e6aa1b965f4, random.next());
    try std.testing.expectEqual(0x06c45d188009454f, random.next());
}
