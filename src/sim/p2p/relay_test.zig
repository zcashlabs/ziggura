//! Tests for `src/sim/p2p/relay.zig` (Specs 06, 07, 08, 09 DST proptest harness).
//!
//! Verifies:
//! - Invalid case count bounds (`0` and `max_cases + 1`) fail closed.
//! - Multi-case deterministic execution across all 6 sub-suites (`tx_relay_wire`, `tx_relay_dst`,
//!   `bpv1_wire_commit`, `bpv1_channels_wants`, `bpv1_mesh_route`, `dual_stack_integration`)
//!   with bit-for-bit identical digests across repeated runs.
//! - Single startup `Runner` allocation and zero hot-path allocations via `CountingAllocator`.
//! - Every `Fault` injection mode triggers its expected `FailureClass` and replays identically
//!   with `cases = 1`.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const relay = @import("relay.zig");

const CountingAllocator = struct {
    parent: std.mem.Allocator,
    allocs: u32 = 0,
    frees: u32 = 0,
    resizes: u32 = 0,
    remaps: u32 = 0,

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        assert(self.frees <= self.allocs);
        assert(self.allocs < 10_000);
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = do_alloc,
                .resize = do_resize,
                .remap = do_remap,
                .free = do_free,
            },
        };
    }

    fn do_alloc(
        ctx: *anyopaque,
        len: usize,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(len > 0);
        assert(self.frees <= self.allocs);
        self.allocs += 1;
        return self.parent.rawAlloc(len, alignment, ret_addr);
    }

    fn do_resize(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0);
        assert(self.frees <= self.allocs);
        self.resizes += 1;
        return self.parent.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn do_remap(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0);
        assert(self.frees <= self.allocs);
        self.remaps += 1;
        return self.parent.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn do_free(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0);
        assert(self.frees < self.allocs);
        self.frees += 1;
        self.parent.rawFree(memory, alignment, ret_addr);
    }
};

test "p2p_relay: invalid case count rejected fail-closed" {
    var fail = relay.Failure{};
    try testing.expectError(error.InvalidCaseCount, relay.run(testing.allocator, 1, 0, &fail));
    try testing.expectError(
        error.InvalidCaseCount,
        relay.run(testing.allocator, 1, relay.max_cases + 1, &fail),
    );
    try testing.expectEqual(relay.FailureClass.none, fail.class);
    try testing.expectEqual(@as(usize, 0), fail.text().len);
}

test "p2p_relay: deterministic multi-case sweep covers all suites with zero hot-path allocs" {
    var counter = CountingAllocator{ .parent = testing.allocator };
    var fail = relay.Failure{};
    var tel = relay.Telemetry{};
    const seed: u64 = 0x0607_0809;
    const cases: u32 = 18;

    const r1 = try relay.run_detailed(counter.allocator(), seed, cases, &fail, .none, &tel);
    try testing.expectEqual(@as(u32, 1), counter.allocs);
    try testing.expectEqual(@as(u32, 1), counter.frees);
    try testing.expectEqual(@as(u32, 0), counter.resizes);
    try testing.expectEqual(@as(u32, 0), counter.remaps);
    try testing.expectEqual(seed, r1.seed);
    try testing.expectEqual(cases, r1.cases);
    try testing.expect(r1.steps >= cases);
    try testing.expectEqual(relay.FailureClass.none, fail.class);
    try testing.expectEqual(@as(usize, 0), fail.text().len);

    // Every one of the 6 suites must have executed exactly 3 times.
    for (tel.suite_counts) |cnt| try testing.expectEqual(@as(u32, 3), cnt);
    try testing.expect(tel.tx_frames_checked >= 20);
    try testing.expect(tel.tx_relays_completed >= 10);
    try testing.expect(tel.tx_faults_verified >= 3);
    try testing.expect(tel.bp_frames_checked >= 15);
    try testing.expect(tel.bp_commitments_checked >= 3);
    try testing.expect(tel.bp_wants_completed >= 12);
    try testing.expect(tel.bp_blocks_recovered >= 3);
    try testing.expect(tel.dual_stack_checks >= 6);

    // Exact determinism across repeated runs & distinct seeds produce distinct digests.
    var fail2 = relay.Failure{};
    const r2 = try relay.run(testing.allocator, seed, cases, &fail2);
    try testing.expectEqualDeep(r1, r2);

    var fail3 = relay.Failure{};
    const r3 = try relay.run(testing.allocator, seed + 1, 6, &fail3);
    try testing.expect(!std.mem.eql(u8, &r1.digest, &r3.digest));
}

test "p2p_relay: every Fault triggers expected FailureClass and replays identically" {
    const cases = [_]struct { fault: relay.Fault, class: relay.FailureClass }{
        .{ .fault = .corrupt_tx_wire, .class = .tx_wire_mismatch },
        .{ .fault = .corrupt_tx_bucket, .class = .tx_bucket_violation },
        .{ .fault = .corrupt_tx_session, .class = .tx_session_invariant },
        .{ .fault = .corrupt_tx_fault_close, .class = .tx_fault_not_closed },
        .{ .fault = .corrupt_bp_wire, .class = .bp_wire_mismatch },
        .{ .fault = .corrupt_bp_commitment, .class = .bp_commitment_violation },
        .{ .fault = .corrupt_bp_channel, .class = .bp_channel_violation },
        .{ .fault = .corrupt_bp_want, .class = .bp_want_invariant },
        .{ .fault = .corrupt_bp_seed_plan, .class = .bp_seed_plan_violation },
        .{ .fault = .corrupt_bp_mesh_route, .class = .bp_mesh_route_violation },
        .{ .fault = .corrupt_dual_stack, .class = .dual_stack_violation },
    };

    for (cases) |tc| {
        var fail = relay.Failure{};
        const err = relay.run_with_fault(testing.allocator, 0x4200, 12, &fail, tc.fault);
        try testing.expectError(error.PropertyFailed, err);
        try testing.expectEqual(tc.class, fail.class);
        try testing.expect(fail.steps >= 1);
        try testing.expect(std.mem.indexOf(u8, fail.text(), @tagName(tc.class)) != null);

        var replay = relay.Failure{};
        const err2 = relay.run_with_fault(testing.allocator, fail.seed, 1, &replay, tc.fault);
        try testing.expectError(error.PropertyFailed, err2);
        try testing.expectEqual(fail.seed, replay.seed);
        try testing.expectEqual(fail.suite, replay.suite);
        try testing.expectEqual(fail.class, replay.class);
        try testing.expectEqual(fail.steps, replay.steps);
        try testing.expectEqualStrings(fail.text(), replay.text());
    }
}
