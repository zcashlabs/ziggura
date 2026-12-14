//! Mempool query scratch. Transaction sequence is a topological ordering.
//! Reverse propagation of bit sets counts a shared descendant once, including
//! a transaction that spends two parents with the same ancestor.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const rpc = @import("wire/root.zig");
const txpool = @import("../mempool/root.zig").pool;
const tx = @import("../chain/root.zig").transaction;
const limits = txpool.Limits{};
const capacity = limits.max_txs;
const Set = std.StaticBitSet(capacity);

pub const Workspace = struct {
    ids: [capacity]c.Hash,
    entries: [capacity]rpc.MempoolEntry,
    parents: [limits.max_edges]c.Hash,
    sequence: [capacity]u64,
    reach: [capacity]Set,

    pub fn report(
        self: *Workspace,
        pool: *const txpool.Pool,
        verbose: bool,
    ) txpool.Error!rpc.RawMempoolReply {
        const ids = try pool.ordered_txids(&self.ids);
        if (!verbose) return .{ .txids = ids };
        var start: usize = 0;
        const entries = self.entries[0..ids.len];
        for (ids, entries, 0..) |hash, *entry, i| {
            const item = pool.get(hash).?;
            const parents = try pool.parents(hash, self.parents[start..]);
            start += parents.len;
            self.sequence[i] = item.sequence;
            self.reach[i] = Set.initEmpty();
            self.reach[i].set(i);
            entry.* = .{
                .txid = hash,
                .size = @intCast(item.raw.len),
                .fee_zat = @intCast(item.fee),
                .modified_fee_zat = @intCast(item.fee),
                .time = item.added_time,
                .height = item.added_height,
                .descendant_count = 0,
                .descendant_size = 0,
                .descendant_fees_zat = 0,
                .depends = parents,
            };
        }
        assert(start == pool.edge_count);
        try self.summarize(entries, pool);
        assert(entries.len == pool.count);
        return .{ .verbose = entries };
    }

    fn summarize(
        self: *Workspace,
        entries: []rpc.MempoolEntry,
        pool: *const txpool.Pool,
    ) txpool.Error!void {
        var i = entries.len;
        while (i > 0) {
            i -= 1;
            const entry = &entries[i];
            const descendants = &self.reach[i];
            var it = descendants.iterator(.{});
            while (it.next()) |j| {
                assert(j >= i and j < entries.len);
                const cost = entries[j].fee_zat;
                if (entry.descendant_fees_zat > std.math.maxInt(i64) - cost) return error.Money;
                entry.descendant_size += entries[j].size;
                entry.descendant_fees_zat += cost;
                entry.descendant_count += 1;
            }
            for (entry.depends) |id| {
                const prior = pool.get(id).?.sequence;
                const j = find(self.sequence[0..i], prior);
                self.reach[j].setUnion(descendants.*);
            }
            assert(entry.descendant_count >= 1);
            assert(entry.descendant_size <= pool.live_bytes);
        }
    }
};

fn find(sequence: []const u64, value: u64) usize {
    var low: usize = 0;
    var high: usize = sequence.len;
    assert(high <= capacity);
    while (low < high) {
        const mid = low + (high - low) / 2;
        if (sequence[mid] < value) low = mid + 1 else high = mid;
    }
    assert(low < sequence.len and sequence[low] == value);
    return low;
}

const testing = std.testing;
fn insert(pool: *txpool.Pool, parents: []const tx.OutPoint, fee: u64) !c.Hash {
    var raw: [256]u8 = undefined;
    var w = c.Writer{ .bytes = &raw };
    try w.int(u32, 1);
    try w.compact(parents.len);
    for (parents) |p| {
        try w.put(&p.hash);
        try w.int(u32, p.index);
        try w.put(&.{ 0, 0xff, 0xff, 0xff, 0xff });
    }
    try w.compact(2);
    for (0..2) |_| {
        try w.int(u64, 20_000);
        try w.put(&.{ 1, 0x51 });
    }
    try w.int(u32, 0);
    const ids = try pool.insert_bytes(w.written(), .{ .fee = fee, .added_time = 17 }, 10);
    assert(pool.contains_txid(ids.txid));
    assert(w.pos <= raw.len);
    return ids.txid;
}

test "verbose mempool report counts both branches but only one common child" {
    const work = try testing.allocator.create(Workspace);
    defer testing.allocator.destroy(work);
    const Store = txpool.Memory(.{});
    const mem = try testing.allocator.create(Store);
    defer testing.allocator.destroy(mem);
    var pool = mem.init();
    const a = try insert(&pool, &.{.{ .hash = @splat(1), .index = 0 }}, 1);
    const b = try insert(&pool, &.{.{ .hash = a, .index = 0 }}, 2);
    const d = try insert(&pool, &.{.{ .hash = a, .index = 1 }}, 4);
    _ = try insert(&pool, &.{ .{ .hash = b, .index = 0 }, .{ .hash = d, .index = 0 } }, 8);
    const items = (try work.report(&pool, true)).verbose;
    try testing.expectEqual(4, items.len);
    try testing.expectEqual(4, items[0].descendant_count);
    try testing.expectEqual(15, items[0].descendant_fees_zat);
    try testing.expectEqual(pool.live_bytes, items[0].descendant_size);
    try testing.expectEqual(10, items[1].descendant_fees_zat);
    try testing.expectEqual(2, items[3].depends.len);
    try testing.expectEqual(17, items[3].time);
    try testing.expectEqual(8, items[3].descendant_fees_zat);
}
