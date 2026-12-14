//! Two binary trees with different right-edge rules. Store only completed powers
//! of two. At most eighteen such subtrees fit in a Zcash block.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const Hash = c.Hash;
pub const Kind = enum { transactions, authorizations };

const max_leaves: u32 = c.max_block / 10;
const levels = std.math.log2_int(u32, max_leaves) + 1;
comptime {
    assert(levels == 18);
    assert(max_leaves < 1 << levels);
}

fn pair(kind: Kind, left: Hash, right: Hash) Hash {
    comptime assert(@sizeOf(Hash) == 32);
    comptime assert(("ZcashAuthDatHash").len == 16);
    return switch (kind) {
        .transactions => c.sha256d(&(left ++ right)),
        .authorizations => c.digest("ZcashAuthDatHash", .{ &left, &right }),
    };
}

pub const Tree = struct {
    kind: Kind,
    count: u32 = 0,
    peaks: [levels]Hash = undefined,

    pub fn push(self: *Tree, leaf: Hash) error{Limit}!void {
        if (self.count == max_leaves) return error.Limit;
        assert(self.count < max_leaves);
        var carry = leaf;
        const level = @ctz(~self.count);
        assert(level < levels);
        for (0..level) |i| carry = pair(self.kind, self.peaks[i], carry);
        self.peaks[level] = carry;
        self.count += 1;
        assert(@ctz(self.count) == level);
    }

    pub fn root(self: *const Tree) Hash {
        assert(self.count != 0);
        assert(self.count <= max_leaves);
        const first = @ctz(self.count);
        const last = std.math.log2_int(u32, self.count);
        var right = self.peaks[first];
        var zero = c.zero;
        var depth: u8 = first;
        for (0..last) |level| {
            const bit = @as(u32, 2) << @intCast(level);
            if (depth == level) {
                right = pair(self.kind, right, if (self.kind == .transactions) right else zero);
                depth += 1;
            }
            if (level >= first and self.count & bit != 0) {
                assert(depth == level + 1);
                right = pair(self.kind, self.peaks[level + 1], right);
                depth += 1;
            }
            if (self.kind == .authorizations) zero = pair(self.kind, zero, zero);
        }
        assert(depth == last + @as(u8, @intFromBool(@popCount(self.count) > 1)));
        return right;
    }
};

// A separate, deliberately ordinary level-by-level computation checks every shape.
// This also tests peeking at a root between successive insertions.
test "streaming roots agree with complete levels across power-of-two boundaries" {
    var values: [256]Hash = undefined;
    for (&values, 0..) |*v, i| v.* = c.sha256d(&[_]u8{@intCast(i)});
    for ([_]Kind{ .transactions, .authorizations }) |kind| {
        var tree: Tree = .{ .kind = kind };
        for (values, 1..) |value, count| {
            try tree.push(value);
            const size = try std.math.ceilPowerOfTwo(usize, count);
            var layer = values;
            var len = count;
            if (kind == .authorizations) {
                @memset(layer[count..size], c.zero);
                len = size;
            }
            while (len > 1) {
                if (len & 1 == 1) layer[len] = layer[len - 1];
                len = (len + 1) / 2;
                for (0..len) |i| layer[i] = pair(kind, layer[2 * i], layer[2 * i + 1]);
            }
            try std.testing.expectEqual(layer[0], tree.root());
        }
    }
}
