//! Make small, reproducible private-chain candidates. The production acceptance
//! path receives raw bytes, just as it does from a peer. No state override exists.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const rules = @import("rules.zig");
const tx = @import("transaction.zig");
const difficulty = @import("difficulty.zig");
const funding = @import("funding.zig");
const ledger = @import("ledger.zig");

pub const Error = c.Error || funding.Error || difficulty.Error || error{
    PrivateNetworkOnly,
    TimestampLimit,
    InvalidPayout,
};
pub const Params = struct {
    nonce: u64,
    tag: u64,
    payout: []const u8 = &.{0x51},
    seconds: ?u32 = null,
};

fn coinbase(height: u32, params: Params, dst: []u8) Error![]const u8 {
    if (params.payout.len == 0 or params.payout.len > 64) return error.InvalidPayout;
    var storage: [6]u8 = undefined;
    const prefix = rules.height_script(height, &storage);
    const subsidy = try funding.scheduled_subsidy(.regtest, height);
    var w = c.Writer{ .bytes = dst };
    try w.int(u32, 0x80000004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&c.zero);
    try w.int(u32, 0xffffffff);
    try w.compact(prefix.len + 9);
    try w.put(prefix);
    try w.int(u8, 8);
    try w.int(u64, params.tag);
    try w.int(u32, 0xffffffff);
    try w.compact(1);
    try w.int(u64, subsidy);
    try w.compact(params.payout.len);
    try w.put(params.payout);
    try w.int(u32, 0);
    try w.int(u32, height);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 0 });
    assert(w.pos <= 192);
    assert(subsidy <= c.max_money);
    return w.written();
}

pub fn candidate(parent: *const ledger.State, params: Params, out: []u8) Error![]const u8 {
    if (parent.chain.network != .regtest) return error.PrivateNetworkOnly;
    if (parent.chain.height >= funding.subsidy.max_height) return error.HeightOutOfRange;
    const height = parent.chain.height + 1;
    var storage: [192]u8 = undefined;
    const reward = try coinbase(height, params, &storage);
    const history = parent.chain.samples[0..parent.chain.count];
    const median = try difficulty.median_time_past(height, history);
    if (median == std.math.maxInt(u32)) return error.TimestampLimit;
    // A reference miner can choose the latest permitted timestamp for many
    // consecutive blocks. Adding the target spacing to that time is invalid.
    const ceiling = median +| difficulty.max_time_since_median_seconds;
    const ideal = history[0].time +| difficulty.post_blossom_spacing_seconds;
    const next = params.seconds orelse std.math.clamp(ideal, median + 1, ceiling);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 4);
    try w.put(&parent.chain.tip);
    try w.put(&c.sha256d(reward));
    try w.put(&(parent.tree.root() orelse c.zero));
    try w.int(u32, next);
    try w.int(u32, difficulty.pow_limit_bits_regtest);
    try w.int(u64, params.nonce);
    try w.put(&@as([24]u8, @splat(0)));
    try w.compact(36);
    try w.put(&@as([36]u8, @splat(0)));
    assert(w.pos == 177);
    try w.compact(1);
    try w.put(reward);
    assert(w.pos == 178 + reward.len);
    return w.written();
}

test "private candidates cross height encoding and subsidy changes" {
    const node = @import("node.zig");
    const journal = @import("journal.zig");
    const testing = std.testing;
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    const disk_memory = try testing.allocator.alloc(u8, 1024 * 1024);
    defer testing.allocator.free(disk_memory);
    const half = disk_memory.len / 2;
    var disk = journal.FaultStore.init(disk_memory[0..half], disk_memory[half..]);
    var host: node.Trial = undefined;
    const now = std.math.maxInt(u32);
    try host.open(mem, &disk, .regtest, @splat(9), now);
    var bytes: [512]u8 = undefined;
    for (1..291) |height| {
        const body = try candidate(&host.head, .{ .tag = height, .nonce = 0 }, &bytes);
        _ = try host.accept(body, now);
        const expected = try funding.subsidy.scheduled_issuance(.regtest, @intCast(height));
        try testing.expectEqual(expected, @as(u128, @intCast(host.head.balances[0])));
        try testing.expectEqual(height, host.head.chain.height);
    }
    const tip = host.head.chain.tip;
    try host.open(mem, &disk, .regtest, @splat(0), now);
    try testing.expectEqual(tip, host.head.chain.tip);
}

test "private generator respects median-time ceiling after a stock miner" {
    const node = @import("node.zig");
    const journal = @import("journal.zig");
    const mem = try std.testing.allocator.create(node.Trial.Memory);
    defer std.testing.allocator.destroy(mem);
    var a: [32768]u8 = undefined;
    var b: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&a, &b);
    var host: node.Trial = undefined;
    const now = std.math.maxInt(u32);
    try host.open(mem, &disk, .regtest, @splat(1), now);
    var storage: [512]u8 = undefined;
    for (0..16) |i| {
        const height = host.head.chain.height + 1;
        const chain = &host.head.chain;
        const median = try difficulty.median_time_past(height, chain.samples[0..chain.count]);
        const maximum = median + difficulty.max_time_since_median_seconds;
        const bytes = try candidate(&host.head, .{
            .nonce = 1,
            .tag = i,
            .seconds = if (i < 15) maximum else null,
        }, &storage);
        _ = try host.accept(bytes, now);
        try std.testing.expect(host.head.chain.samples[0].time > median);
        try std.testing.expect(host.head.chain.samples[0].time <= maximum);
    }
}
