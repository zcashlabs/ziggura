//! Deterministic test suite for `src/sim/p2p/sync.zig` (Specs 04 & 05 DST proptests).
//!
//! Verifies:
//! - Deterministic bit-for-bit transcript digests across repeated runs.
//! - Exactly one startup `Runner` allocation per `run` (zero hot-path allocations).
//! - Invalid case-count rejection (`0` and `max_cases + 1`).
//! - Multi-case sweeps across all 6 sub-suites (wire bounds, fork locator, header exchange,
//!   block wire, block reservation/bidirectional exchange, and multi-peer IBD v2 scheduler).
//! - Every `Fault` injection mode triggers its exact `FailureClass` and replays identically
//!   with `cases = 1`.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const sync_mod = @import("sync.zig");

const CountingAllocator = struct {
    backing: std.mem.Allocator,
    alloc_calls: u32 = 0,
    free_calls: u32 = 0,
    live_bytes: usize = 0,

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        assert(self.alloc_calls >= self.free_calls);
        assert(self.live_bytes <= 64 * 1024 * 1024);
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = std.mem.Allocator.VTable{
        .alloc = alloc_fn,
        .resize = resize_fn,
        .remap = remap_fn,
        .free = free_fn,
    };

    fn alloc_fn(
        ctx: *anyopaque,
        len: usize,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(len > 0);
        const ptr = self.backing.rawAlloc(len, alignment, ret_addr) orelse return null;
        self.alloc_calls += 1;
        self.live_bytes += len;
        assert(self.alloc_calls >= 1);
        return ptr;
    }

    fn resize_fn(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0);
        const ok = self.backing.rawResize(memory, alignment, new_len, ret_addr);
        if (ok) {
            self.live_bytes = self.live_bytes - memory.len + new_len;
        }
        assert(self.alloc_calls >= self.free_calls);
        return ok;
    }

    fn remap_fn(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0);
        const ptr = self.backing.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        self.live_bytes = self.live_bytes - memory.len + new_len;
        assert(self.alloc_calls >= self.free_calls);
        return ptr;
    }

    fn free_fn(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(self.live_bytes >= memory.len);
        self.backing.rawFree(memory, alignment, ret_addr);
        self.free_calls += 1;
        self.live_bytes -= memory.len;
        assert(self.free_calls <= self.alloc_calls);
    }
};

test "p2p_sync: invalid case counts fail closed" {
    var fail = sync_mod.Failure{};
    try testing.expectError(error.InvalidCaseCount, sync_mod.run(testing.allocator, 1, 0, &fail));
    try testing.expectEqual(sync_mod.FailureClass.none, fail.class);
    try testing.expectEqual(@as(usize, 0), fail.text().len);

    try testing.expectError(
        error.InvalidCaseCount,
        sync_mod.run(testing.allocator, 1, sync_mod.max_cases + 1, &fail),
    );
    try testing.expectEqual(sync_mod.FailureClass.none, fail.class);
}

test "p2p_sync: deterministic multi-case pass across all 6 sub-suites" {
    var fail1 = sync_mod.Failure{};
    var fail2 = sync_mod.Failure{};
    const seed: u64 = 0x5459_4E43_0001;
    const cases: u32 = 36;

    const r1 = try sync_mod.run(testing.allocator, seed, cases, &fail1);
    const r2 = try sync_mod.run(testing.allocator, seed, cases, &fail2);
    try testing.expectEqual(seed, r1.seed);
    try testing.expectEqual(cases, r1.cases);
    try testing.expect(r1.steps > cases * 2);
    try testing.expectEqual(sync_mod.FailureClass.none, fail1.class);
    try testing.expectEqualDeep(r1, r2);

    // Distinct seeds produce distinct transcript digests.
    var fail3 = sync_mod.Failure{};
    const r3 = try sync_mod.run(testing.allocator, seed + 100, 12, &fail3);
    try testing.expect(!std.mem.eql(u8, &r1.digest, &r3.digest));

    // Verify every Suite variant is visited in a contiguous 6-seed window.
    var seen = [_]bool{false} ** std.meta.fields(sync_mod.Suite).len;
    for (0..seen.len) |i| {
        seen[@intFromEnum(sync_mod.suite_for_seed(seed +% @as(u64, i)))] = true;
    }
    for (seen) |v| try testing.expect(v);
}

test "p2p_sync: single startup Runner allocation with zero hot-path allocations" {
    var counter = CountingAllocator{ .backing = testing.allocator };
    var fail = sync_mod.Failure{};
    const rep = try sync_mod.run(counter.allocator(), 0xA110_C001, 24, &fail);
    try testing.expectEqual(@as(u32, 24), rep.cases);
    try testing.expectEqual(@as(u32, 1), counter.alloc_calls);
    try testing.expectEqual(@as(u32, 1), counter.free_calls);
    try testing.expectEqual(@as(usize, 0), counter.live_bytes);
}

test "p2p_sync: every Fault triggers expected FailureClass and replays identically with cases=1" {
    const cases = [_]struct {
        fault: sync_mod.Fault,
        expected_class: sync_mod.FailureClass,
        expected_suite: sync_mod.Suite,
    }{
        .{
            .fault = .corrupt_header_wire,
            .expected_class = .header_wire_roundtrip,
            .expected_suite = .header_wire_bounds,
        },
        .{
            .fault = .corrupt_locator_work,
            .expected_class = .locator_work_decision,
            .expected_suite = .fork_locator_planner,
        },
        .{
            .fault = .corrupt_header_credit,
            .expected_class = .header_sub_credit,
            .expected_suite = .header_exchange_dst,
        },
        .{
            .fault = .corrupt_block_wire,
            .expected_class = .block_wire_roundtrip,
            .expected_suite = .block_wire_bounds,
        },
        .{
            .fault = .corrupt_block_resv,
            .expected_class = .block_resv_accounting,
            .expected_suite = .block_exchange_dst,
        },
        .{
            .fault = .corrupt_ibd_inflight,
            .expected_class = .ibd_scheduler_invariant,
            .expected_suite = .ibd_v2_scheduler_dst,
        },
        .{
            .fault = .corrupt_drain_leak,
            .expected_class = .header_sub_leak,
            .expected_suite = .header_exchange_dst,
        },
    };

    for (cases) |tc| {
        var fail = sync_mod.Failure{};
        const err = sync_mod.run_with_fault(testing.allocator, 0x2000, 24, &fail, tc.fault);
        try testing.expectError(error.PropertyFailed, err);
        try testing.expectEqual(tc.expected_class, fail.class);
        try testing.expectEqual(tc.expected_suite, fail.suite);
        try testing.expect(fail.steps >= 1);
        try testing.expect(std.mem.indexOf(u8, fail.text(), @tagName(tc.expected_class)) != null);

        // Single-seed replay (cases = 1) must reproduce identical Failure fields.
        var replay = sync_mod.Failure{};
        const err2 = sync_mod.run_with_fault(testing.allocator, fail.seed, 1, &replay, tc.fault);
        try testing.expectError(error.PropertyFailed, err2);
        try testing.expectEqual(fail.seed, replay.seed);
        try testing.expectEqual(fail.suite, replay.suite);
        try testing.expectEqual(fail.class, replay.class);
        try testing.expectEqual(fail.steps, replay.steps);
        try testing.expectEqualStrings(fail.text(), replay.text());
    }
}
