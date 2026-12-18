//! Unit and fault-injection tests for `src/sim/p2p/transport.zig` (Specs 00, 01, 02 DST).

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const transport = @import("transport.zig");

const CountingAllocator = struct {
    parent: std.mem.Allocator,
    alloc_count: usize = 0,
    resize_count: usize = 0,
    remap_count: usize = 0,
    free_count: usize = 0,

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        assert(self.alloc_count >= self.free_count);
        assert(self.resize_count == 0 or self.alloc_count > 0);
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc_fn,
                .resize = resize_fn,
                .remap = remap_fn,
                .free = free_fn,
            },
        };
    }

    fn alloc_fn(
        ctx: *anyopaque,
        len: usize,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(len > 0);
        const ptr = self.parent.rawAlloc(len, alignment, ret_addr);
        if (ptr != null) self.alloc_count += 1;
        assert(self.alloc_count >= self.free_count);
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
        self.resize_count += 1;
        assert(self.resize_count > 0);
        return self.parent.rawResize(memory, alignment, new_len, ret_addr);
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
        self.remap_count += 1;
        assert(self.remap_count > 0);
        return self.parent.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn free_fn(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0);
        self.free_count += 1;
        assert(self.free_count <= self.alloc_count);
        self.parent.rawFree(memory, alignment, ret_addr);
    }
};

fn expected_class_for_fault(fault: transport.Fault) transport.FailureClass {
    assert(fault != .none);
    const cls: transport.FailureClass = switch (fault) {
        .none => unreachable,
        .corrupt_wire_cap => .registry_wire_mismatch,
        .corrupt_pq_verify => .pq_identity_mismatch,
        .corrupt_quic_amplification => .quic_transport_mismatch,
        .corrupt_control_clamp => .control_handshake_mismatch,
        .corrupt_prelude_policy => .prelude_framing_mismatch,
        .corrupt_mux_hygiene => .mux_session_mismatch,
    };
    assert(cls != .none);
    return cls;
}

test "p2p_transport: invalid case counts fail closed" {
    var failure = transport.Failure{};
    try testing.expectError(
        error.InvalidCaseCount,
        transport.run(testing.allocator, 0x100, 0, &failure),
    );
    try testing.expectError(
        error.InvalidCaseCount,
        transport.run(testing.allocator, 0x100, transport.max_cases + 1, &failure),
    );
    try testing.expectEqual(transport.FailureClass.none, failure.class);
    try testing.expectEqual(@as(usize, 0), failure.text().len);
}

test "p2p_transport: determinism across runs and distinct seeds" {
    var f1 = transport.Failure{};
    var f2 = transport.Failure{};
    var f3 = transport.Failure{};
    const r1 = try transport.run(testing.allocator, 0x7a6b_0001_0000, 6, &f1);
    const r2 = try transport.run(testing.allocator, 0x7a6b_0001_0000, 6, &f2);
    const r3 = try transport.run(testing.allocator, 0x7a6b_0001_0006, 6, &f3);

    try testing.expectEqual(r1.seed, r2.seed);
    try testing.expectEqual(r1.cases, r2.cases);
    try testing.expectEqual(r1.steps, r2.steps);
    try testing.expectEqualSlices(u8, &r1.digest, &r2.digest);
    try testing.expect(!std.mem.eql(u8, &r1.digest, &r3.digest));
}

test "p2p_transport: zero hot-path allocations verified by CountingAllocator" {
    var counter6 = CountingAllocator{ .parent = testing.allocator };
    var f6 = transport.Failure{};
    const r6 = try transport.run(counter6.allocator(), 0x51a0_0000, 6, &f6);
    try testing.expectEqual(@as(usize, 1), counter6.alloc_count);
    try testing.expectEqual(@as(usize, 0), counter6.resize_count);
    try testing.expectEqual(@as(usize, 0), counter6.remap_count);
    try testing.expectEqual(@as(usize, 1), counter6.free_count);
    try testing.expect(r6.steps >= 6);

    var counter12 = CountingAllocator{ .parent = testing.allocator };
    var f12 = transport.Failure{};
    const r12 = try transport.run(counter12.allocator(), 0x51a0_0000, 12, &f12);
    try testing.expectEqual(@as(usize, 1), counter12.alloc_count);
    try testing.expectEqual(@as(usize, 0), counter12.resize_count);
    try testing.expectEqual(@as(usize, 0), counter12.remap_count);
    try testing.expectEqual(@as(usize, 1), counter12.free_count);
    try testing.expect(r12.steps > r6.steps);
}

test "p2p_transport: multi-case pass across all six sub-suites" {
    var failure = transport.Failure{};
    const report = try transport.run(testing.allocator, 0x2026_0000_0000, 24, &failure);
    try testing.expectEqual(@as(u32, 24), report.cases);
    try testing.expect(report.steps >= 24);
    try testing.expectEqual(transport.FailureClass.none, failure.class);
    try testing.expectEqual(@as(usize, 0), failure.text().len);
}

test "p2p_transport: every fault triggers expected failure class and replays identically" {
    const faults = [_]transport.Fault{
        .corrupt_wire_cap,
        .corrupt_pq_verify,
        .corrupt_quic_amplification,
        .corrupt_control_clamp,
        .corrupt_prelude_policy,
        .corrupt_mux_hygiene,
    };
    comptime assert(faults.len == std.meta.fields(transport.Fault).len - 1);

    for (faults) |fault| {
        const expected = expected_class_for_fault(fault);
        var fail = transport.Failure{};
        try testing.expectError(
            error.PropertyFailed,
            transport.run_with_fault(testing.allocator, 0x9000, 12, &fail, fault),
        );
        try testing.expectEqual(expected, fail.class);
        try testing.expect(fail.steps >= 1);
        try testing.expect(fail.text().len > 0);
        try testing.expectEqual(transport.suite_for_seed(fail.seed), fail.suite);

        var replay = transport.Failure{};
        try testing.expectError(
            error.PropertyFailed,
            transport.run_with_fault(testing.allocator, fail.seed, 1, &replay, fault),
        );
        try testing.expectEqual(fail.seed, replay.seed);
        try testing.expectEqual(fail.suite, replay.suite);
        try testing.expectEqual(fail.class, replay.class);
        try testing.expectEqual(fail.steps, replay.steps);
        try testing.expectEqual(@as(u32, 0), replay.case_index);
        try testing.expectEqualStrings(fail.text(), replay.text());
    }
}

test "p2p_transport: every suite enforces tightened T1/T4/T5/T6/T7/S6 invariants" {
    const suite_count = std.meta.fields(transport.Suite).len;
    for (0..suite_count) |idx| {
        const seed: u64 = @intCast(idx);
        const suite = transport.suite_for_seed(seed);
        var failure = transport.Failure{};
        const report = try transport.run(testing.allocator, seed, 1, &failure);
        try testing.expectEqual(transport.FailureClass.none, failure.class);
        const min_steps: u64 = switch (suite) {
            .prelude_framing_dst, .mux_session_hygiene => 4,
            else => 3,
        };
        try testing.expect(report.steps >= min_steps);
    }
}
