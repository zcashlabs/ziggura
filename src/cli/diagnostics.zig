//! Inspect the recovered state of one journal or compare two journals.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const node = @import("../node/root.zig").host;
const print = @import("io.zig").print;
const session = @import("session.zig");

pub fn verify(allocator: std.mem.Allocator, host: *node.Production) !void {
    const stats = try @import("../node/root.zig").invariants.check(host);
    assert(stats.height == host.head.chain.height);
    assert(stats.live_entries == host.index.live);
    try print(
        "Checked {d} blocks, {d} live entries, {d} tombstones\n" ++
            "Coins {d} PQ {d} total {d} zatoshis\n" ++
            "Notes Sprout {d} Sapling {d} Orchard {d} Ironwood {d}\n" ++
            "Nullifiers {d} Sprout {d} anchors {d} Sprout {d} history leaves {d}\n",
        .{
            stats.catalog_blocks,
            stats.live_entries,
            stats.tombstones,
            stats.coins,
            stats.pq_coins,
            stats.transparent_coin_sum,
            stats.note_counts[0],
            stats.note_counts[1],
            stats.note_counts[2],
            stats.note_counts[3],
            stats.nullifiers,
            stats.sprout_nullifiers,
            stats.anchors,
            stats.sprout_anchors,
            stats.history_leaves,
        },
    );
    try fingerprint(allocator, host);
}

pub fn fingerprint(allocator: std.mem.Allocator, host: *node.Production) !void {
    const digest = @import("../node/root.zig").digest;
    const storage = try allocator.alloc(u32, digest.required_storage(host));
    defer allocator.free(storage);
    const stamp = host.index.stamp;
    const result = try digest.compute(host, storage);
    try print("state {x}\n", .{result});
    assert(host.index.stamp.same(stamp));
    assert(!host.stopped);
}

pub fn compare(allocator: std.mem.Allocator, left: *node.Production, path: []const u8) !void {
    const diff = @import("../node/root.zig").compare;
    var right: node.Production = undefined;
    const work = &left.memory.work;
    var files = try session.attach(&right, path, false, left.network, left.modern, work.workers);
    defer files.close();
    const a = try allocator.alloc(u32, diff.required_workspace(left));
    defer allocator.free(a);
    const b = try allocator.alloc(u32, diff.required_workspace(&right));
    defer allocator.free(b);
    const r = try diff.compare(left, &right, a, b);
    assert(left.network == right.network and left.modern == right.modern);
    assert(r.left_height == left.catalog.height and r.right_height == right.catalog.height);
    if (r.equal) {
        try print("Equal state at height {d} digest {x}\n", .{ r.left_height, &r.left_digest });
        return;
    }
    try print("Left {d} {x}\nRight {d} {x}\n", .{
        r.left_height, &r.left_digest, r.right_height, &r.right_digest,
    });
    if (r.first_block_divergence) |first| {
        try print("First differing height {d}\n", .{first.height});
        if (first.left_hash) |id| try print("Left block {s}\n", .{&c.display(id)});
        if (first.right_hash) |id| try print("Right block {s}\n", .{&c.display(id)});
    }
    try print("Missing on left {d} right {d}. Changed coins {d} anchors {d} nullifiers {d}\n", .{
        r.missing_in_left,    r.missing_in_right, r.changed_coins, r.changed_anchors,
        r.changed_nullifiers,
    });
    if (r.first_key_diff) |key| {
        try print("First key {x} {s}\n", .{ &key.key, @tagName(key.kind) });
    }
    for (r.balances.left_balances, r.balances.right_balances, 0..) |x, y, i| {
        if (x != y) try print("Pool {d} left {d} right {d}\n", .{ i, x, y });
    }
    try print("History differs {}. Note tree mask {d}. Balance mask {d}\n", .{
        r.history_differs, r.note_trees_diff_mask, r.balances.mask,
    });
    return error.StateMismatch;
}
