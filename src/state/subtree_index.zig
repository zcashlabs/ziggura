//! Completed height-16 note subtrees. The roots come from the same carries that
//! update the three ledger frontiers. No extra block scan or second tree.
//!
//! The single writer publishes a staged suffix only after the journal selects
//! it. A restart derives the table again from verified blocks. Prefix lengths
//! fence off orphaned entries, including after a shorter winning reorganization.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const idx = @import("index/root.zig");
const journal = @import("../storage/root.zig").journal;
const sapling_modulus = @import("../crypto/root.zig").jubjub.fq_modulus;
const orchard_modulus = @import("../crypto/root.zig").pallas.fp_modulus;

pub const leaves: u32 = 1 << 16;
pub const capacity: u32 = 1 << 16;
pub const Error = error{SubtreeMismatch};
pub const Entry = struct { root: c.Hash, end_height: u32 };
pub const Completion = struct { root: c.Hash, slot: u16 };
pub const Delta = [3]?Completion;
pub const none: Delta = @splat(null);

// A modern Sapling output alone takes 756 bytes. Even when ignoring these
// fields every serialized commitment consumes at least 32 bytes. Use that
// weaker bound so changes to transaction layouts cannot invalidate it.
const per_block = c.max_block / @sizeOf(c.Hash);

comptime {
    assert(@sizeOf(Entry) == 36);
    assert(per_block < leaves);
    assert(@as(u64, leaves) * capacity == 1 << 32);
    assert(@typeInfo(idx.Pool).@"enum".fields.len == 3);
}

pub fn complete(delta: *Delta, pool: idx.Pool, size: u64, root: c.Hash) void {
    assert(size > 0 and size <= 1 << 32);
    assert(size % leaves == 0);
    const p = @intFromEnum(pool);
    assert(delta[p] == null);
    delta[p] = .{ .slot = @intCast(size / leaves - 1), .root = root };
}

pub fn Store(comptime blocks: u32) type {
    const limit: u32 = @min(capacity, @as(u64, blocks) * per_block / leaves);
    return struct {
        const Self = @This();
        counts: [3]u32,
        entries: [3][limit]Entry,
        pending: [journal.replacement_max]Delta,

        pub fn reset(self: *Self) void {
            comptime assert(blocks > 0);
            comptime assert(limit <= capacity);
            self.counts = @splat(0);
        }

        pub fn publish(self: *Self, height: u32, delta: *const Delta) void {
            assert(height > 0 and height < blocks);
            for (delta, 0..) |opt, p| {
                const addition = opt orelse continue;
                assert(addition.slot == self.counts[p]);
                assert(addition.slot < limit);
                const row = &self.entries[p];
                if (addition.slot > 0) assert(row[addition.slot - 1].end_height < height);
                row[addition.slot] = .{ .root = addition.root, .end_height = height };
                self.counts[p] += 1;
            }
        }

        /// Index into a bounded staged branch by distance from the common ancestor.
        /// Each successful extension overwrites its slot, including empty deltas.
        pub fn stage(self: *Self, distance: u32, delta: *const Delta) void {
            assert(distance >= 1);
            assert(distance <= self.pending.len);
            self.pending[distance - 1] = delta.*;
        }

        pub fn select(self: *Self, base: u32, count: u32) void {
            assert(count > 0 and count <= self.pending.len);
            assert(base < blocks and count < blocks - base);
            for (&self.counts, 0..) |*used, p| {
                const row = &self.entries[p];
                const previous = used.*;
                for (0..previous) |_| {
                    if (row[used.* - 1].end_height <= base) break;
                    used.* -= 1;
                }
                assert(previous - used.* <= journal.replacement_max);
            }
            const pending = &self.pending;
            for (pending[0..count], 0..) |*delta, i| {
                self.publish(base + 1 + @as(u32, @intCast(i)), delta);
            }
        }

        pub fn range(
            self: *const Self,
            pool: idx.Pool,
            size: u64,
            height: u32,
            start: u16,
            maximum: ?u16,
        ) Error![]const Entry {
            const p = @intFromEnum(pool);
            const used = self.counts[p];
            if (used > limit or size > 1 << 32 or used != size / leaves) {
                return error.SubtreeMismatch;
            }
            const first: u32 = @min(used, start);
            const last: u32 = if (maximum) |n| @min(used, first + n) else used;
            assert(first <= last and last <= limit);
            const row = &self.entries[p];
            var previous: u32 = if (first == 0) 0 else row[first - 1].end_height;
            const modulus = if (pool == .sapling) sapling_modulus else orchard_modulus;
            for (row[first..last]) |*entry| {
                if (entry.end_height <= previous or entry.end_height > height) {
                    return error.SubtreeMismatch;
                }
                if (std.mem.readInt(u256, &entry.root, .little) >= modulus) {
                    return error.SubtreeMismatch;
                }
                previous = entry.end_height;
            }
            assert(last - first <= capacity);
            return row[first..last];
        }

        pub fn check(self: *const Self, sizes: [3]u64, height: u32) Error!void {
            assert(sizes.len == self.counts.len);
            for (sizes, 0..) |size, p| {
                const all = try self.range(@enumFromInt(p), size, height, 0, null);
                assert(all.len == self.counts[p]);
            }
        }
    };
}

test "subtree index stages only the selected ancestry and keeps the pools independent" {
    const expect = std.testing.expect;
    var table: Store(256) = undefined;
    table.reset();
    var first = none;
    complete(&first, .sapling, leaves, @splat(1));
    table.publish(20, &first);
    var old = none;
    complete(&old, .sapling, 2 * leaves, @splat(2));
    complete(&old, .orchard, leaves, @splat(3));
    table.publish(30, &old);
    var winning = none;
    complete(&winning, .orchard, leaves, @splat(4));
    complete(&winning, .ironwood, leaves, @splat(5));
    table.stage(1, &old);
    table.stage(1, &none);
    table.stage(2, &winning);
    try table.check(.{ 2 * leaves + 3, leaves, leaves - 1 }, 30);
    const before = try table.range(.orchard, leaves, 30, 0, null);
    try expect(before.len == 1 and before[0].root[0] == 3);
    const second = try table.range(.sapling, 2 * leaves, 30, 1, 1);
    try expect(second.len == 1 and second[0].end_height == 30);
    table.select(25, 2);
    try table.check(.{ leaves + 1, leaves, leaves + 8 }, 27);
    const after = try table.range(.orchard, leaves, 27, 0, null);
    try expect(after.len == 1 and after[0].root[0] == 4 and after[0].end_height == 27);
    const other = try table.range(.ironwood, leaves + 8, 27, 0, null);
    try expect(other.len == 1 and other[0].root[0] == 5);
    try expect((try table.range(.sapling, leaves, 27, 1, 50)).len == 0);
    try expect((try table.range(.orchard, leaves, 27, 0, 0)).len == 0);
    table.reset();
    try table.check(.{ 0, 0, 0 }, 0);
}

test "subtree index checks counts, root encodings, heights and final depth-32 slot" {
    const bad = error.SubtreeMismatch;
    const expect_error = std.testing.expectError;
    const big = try std.testing.allocator.create(Store(1 << 23));
    defer std.testing.allocator.destroy(big);
    big.reset();
    const row = &big.entries[0];
    const max = capacity - 1;
    row[max - 1] = .{ .root = @splat(1), .end_height = 102_000 };
    big.counts[0] = max;
    var final = none;
    complete(&final, .sapling, 1 << 32, @splat(6));
    big.publish(102_001, &final);
    const last = try big.range(.sapling, 1 << 32, 102_001, max, max);
    try std.testing.expect(last.len == 1 and last[0].root[0] == 6);
    try expect_error(bad, big.range(.sapling, 1 << 32, 102_000, max, null));
    try expect_error(bad, big.range(.sapling, (1 << 32) - 1, 102_001, max, null));
    try expect_error(bad, big.range(.sapling, (1 << 32) + 1, 102_001, max, null));
    row[max].end_height = 102_000;
    try expect_error(bad, big.range(.sapling, 1 << 32, 102_001, max, null));
    row[max].end_height += 1;
    std.mem.writeInt(u256, &row[max].root, sapling_modulus, .little);
    try expect_error(bad, big.range(.sapling, 1 << 32, 102_001, max, null));
}
