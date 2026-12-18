//! Tests for `src/sim/p2p/discovery.zig` (Spec 03 Discovery Reactor DST proptest suite).
//!
//! Verifies:
//! - Deterministic multi-case execution across all 6 sub-suites (`record_codec`, `wire_codec`,
//!   `book_state`, `session_conformant`, `session_adversarial`, `local_and_peers`)
//! - Strict single-allocation startup discipline (zero hot-path allocations via CountingAllocator)
//! - Invalid case-count rejection (`0` and `max_cases + 1`)
//! - Every `Fault` injection mode triggers its exact `FailureClass` and replays identically at
//!   `cases = 1`
//! - Spec 03 §6.5 keyed BLAKE2b-64 disclosure-window known-answer vector.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const dm = @import("discovery.zig");

const CountingAllocator = struct {
    child: std.mem.Allocator,
    allocs: u32 = 0,
    resizes: u32 = 0,
    remaps: u32 = 0,
    frees: u32 = 0,

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        assert(self.frees <= self.allocs);
        assert(self.allocs < 10_000);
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
        const out = self.child.rawAlloc(len, alignment, ret_addr);
        if (out != null) self.allocs += 1;
        assert(self.allocs >= self.frees);
        return out;
    }

    fn resize_fn(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.resizes += 1;
        assert(memory.len > 0);
        assert(self.resizes >= 1);
        return self.child.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remap_fn(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.remaps += 1;
        assert(memory.len > 0);
        assert(self.remaps >= 1);
        return self.child.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn free_fn(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(self.frees < self.allocs);
        self.frees += 1;
        self.child.rawFree(memory, alignment, ret_addr);
        assert(self.frees <= self.allocs);
    }
};

fn hex_nibble(ch: u8) u4 {
    assert((ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f'));
    assert(ch != 0);
    return switch (ch) {
        '0'...'9' => @intCast(ch - '0'),
        'a'...'f' => @intCast(ch - 'a' + 10),
        else => unreachable,
    };
}

fn hex32(comptime hex: []const u8) [32]u8 {
    comptime assert(hex.len == 64);
    var out: [32]u8 = undefined;
    for (0..32) |i| {
        out[i] = (@as(u8, hex_nibble(hex[2 * i])) << 4) | hex_nibble(hex[2 * i + 1]);
    }
    assert(out.len == 32);
    assert(hex.len == 64);
    return out;
}

test "p2p_discovery: multi-case sweep covers all 6 suites deterministically" {
    var fail1 = dm.Failure{};
    var fail2 = dm.Failure{};
    const seed: u64 = 0xD15C_0001;
    const cases: u32 = 18;

    // Verify seed-to-suite mapping hits all 6 suites within the first 6 cases.
    var seen_suites: [6]bool = @splat(false);
    for (0..6) |i| {
        seen_suites[@intFromEnum(dm.suite_for_seed(seed +% i))] = true;
    }
    for (seen_suites) |hit| try testing.expect(hit);

    const r1 = try dm.run(testing.allocator, seed, cases, &fail1);
    const r2 = try dm.run(testing.allocator, seed, cases, &fail2);
    try testing.expectEqual(seed, r1.seed);
    try testing.expectEqual(cases, r1.cases);
    try testing.expect(r1.steps >= cases * 18);
    try testing.expectEqual(dm.FailureClass.none, fail1.class);
    try testing.expectEqual(@as(usize, 0), fail1.text().len);
    try testing.expectEqualDeep(r1, r2);

    var fail3 = dm.Failure{};
    const r3 = try dm.run(testing.allocator, seed + 1_000, 6, &fail3);
    try testing.expect(!std.mem.eql(u8, &r1.digest, &r3.digest));
}

test "p2p_discovery: zero hot-path allocations verified via CountingAllocator" {
    var counter = CountingAllocator{ .child = testing.allocator };
    var fail = dm.Failure{};
    const report = try dm.run(counter.allocator(), 0xD15C_0020, 12, &fail);
    try testing.expectEqual(@as(u32, 12), report.cases);
    try testing.expectEqual(dm.FailureClass.none, fail.class);
    try testing.expectEqual(@as(u32, 1), counter.allocs);
    try testing.expectEqual(@as(u32, 1), counter.frees);
    try testing.expectEqual(@as(u32, 0), counter.resizes);
    try testing.expectEqual(@as(u32, 0), counter.remaps);
}

test "p2p_discovery: invalid case counts fail closed" {
    var fail = dm.Failure{};
    try testing.expectError(error.InvalidCaseCount, dm.run(testing.allocator, 1, 0, &fail));
    try testing.expectError(
        error.InvalidCaseCount,
        dm.run(testing.allocator, 1, dm.max_cases + 1, &fail),
    );
    try testing.expectEqual(dm.FailureClass.none, fail.class);
    try testing.expectEqual(@as(usize, 0), fail.text().len);
}

test "p2p_discovery: every Fault triggers its exact FailureClass and replays at cases=1" {
    const cases = [_]struct {
        fault: dm.Fault,
        suite: dm.Suite,
        class: dm.FailureClass,
    }{
        .{
            .fault = .accept_tampered_record,
            .suite = .record_codec,
            .class = .record_mutation_accepted,
        },
        .{
            .fault = .accept_malformed_wire,
            .suite = .wire_codec,
            .class = .wire_mutation_accepted,
        },
        .{
            .fault = .leak_unconfirmed_in_select,
            .suite = .book_state,
            .class = .book_invariant_violated,
        },
        .{
            .fault = .break_epoch_disclosure_cap,
            .suite = .book_state,
            .class = .book_disclosure_violated,
        },
        .{
            .fault = .drop_session_summary_clear,
            .suite = .session_conformant,
            .class = .session_summary_violated,
        },
        .{
            .fault = .accept_unsolicited_peers,
            .suite = .session_adversarial,
            .class = .adversarial_accepted,
        },
        .{
            .fault = .leak_partial_bad_batch,
            .suite = .session_adversarial,
            .class = .atomic_batch_violated,
        },
        .{
            .fault = .corrupt_peer_book_lease,
            .suite = .local_and_peers,
            .class = .peer_book_violated,
        },
    };

    for (cases) |tc| {
        var fail = dm.Failure{};
        const err = dm.run_with_fault(testing.allocator, 0xD15C_0100, 12, &fail, tc.fault);
        try testing.expectError(error.PropertyFailed, err);
        try testing.expectEqual(tc.suite, fail.suite);
        try testing.expectEqual(tc.class, fail.class);
        try testing.expect(fail.steps >= 1);
        try testing.expect(std.mem.indexOf(u8, fail.text(), @tagName(tc.class)) != null);

        var replay = dm.Failure{};
        const err2 = dm.run_with_fault(testing.allocator, fail.seed, 1, &replay, tc.fault);
        try testing.expectError(error.PropertyFailed, err2);
        try testing.expectEqual(fail.seed, replay.seed);
        try testing.expectEqual(fail.suite, replay.suite);
        try testing.expectEqual(fail.class, replay.class);
        try testing.expectEqual(fail.steps, replay.steps);
        try testing.expectEqualStrings(fail.text(), replay.text());
    }
}

test "p2p_discovery: Spec 03 §6.5 disclosure window BLAKE2b-64 test vector" {
    const Blake2b64 = std.crypto.hash.blake2.Blake2b(64);
    const key = [_]u8{0x07} ** 32;
    const req = hex32("3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29");
    var epoch_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &epoch_le, 123, .little);

    var h = Blake2b64.init(.{ .key = &key, .context = "ZkDiscWindowV1__".* });
    h.update(&req);
    h.update(&epoch_le);
    var out: [8]u8 = undefined;
    h.final(&out);
    const val = std.mem.readInt(u64, &out, .little);
    try testing.expectEqual(@as(u64, 6_598_621_294_292_466_246), val);
}
