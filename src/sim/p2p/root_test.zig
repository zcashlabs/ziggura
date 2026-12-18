//! Integration tests for the unified Zakura v2 P2P specification DST proptest driver.
const std = @import("std");
const assert = std.debug.assert;
const p2p_spec = @import("root.zig");

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualDeep = std.testing.expectEqualDeep;
const expectEqualStrings = std.testing.expectEqualStrings;
const expectError = std.testing.expectError;

fn expect_fault_replays(
    fault: p2p_spec.Fault,
    expected_suite: p2p_spec.Suite,
    expected_class: p2p_spec.FailureClass,
) !void {
    assert(expected_class != .none);
    var first: p2p_spec.Failure = .{};
    try expectError(
        error.PropertyFailed,
        p2p_spec.run_with_fault(std.testing.allocator, 0, 24, &first, fault),
    );
    try expectEqual(expected_suite, first.suite);
    try expectEqual(expected_class, first.class);
    try expect(first.detail != null and first.text().len > 0);

    var replay: p2p_spec.Failure = .{};
    try expectError(
        error.PropertyFailed,
        p2p_spec.run_with_fault(std.testing.allocator, first.seed, 1, &replay, fault),
    );
    try expectEqual(first.seed, replay.seed);
    try expectEqual(first.suite, replay.suite);
    try expectEqual(first.class, replay.class);
    try expectEqual(first.steps, replay.steps);
    try expectEqualStrings(first.text(), replay.text());
    assert(replay.seed == first.seed);
}

test "p2p_spec: uniform 24-seed sweep hits every domain and sub-suite" {
    var domain_hits = [_]u32{0} ** 4;
    var sub_hits = [_][6]u32{[_]u32{0} ** 6} ** 4;
    for (0..24) |i| {
        const s: u64 = @intCast(i);
        const d = @intFromEnum(p2p_spec.suite_for_seed(s));
        const sub = p2p_spec.inner_seed(s) % 6;
        domain_hits[d] += 1;
        sub_hits[d][sub] += 1;
    }
    for (domain_hits, 0..) |count, d| {
        try expectEqual(@as(u32, 6), count);
        for (sub_hits[d]) |sub_count| {
            try expectEqual(@as(u32, 1), sub_count);
        }
    }
}

test "p2p_spec: run rejects invalid case counts and is deterministic across all 24 sub-suites" {
    var f: p2p_spec.Failure = .{};
    try expectError(error.InvalidCaseCount, p2p_spec.run(std.testing.allocator, 0, 0, &f));
    try expectError(
        error.InvalidCaseCount,
        p2p_spec.run(std.testing.allocator, 0, p2p_spec.max_cases + 1, &f),
    );

    const r1 = try p2p_spec.run(std.testing.allocator, 0, 24, &f);
    try expectEqual(@as(u64, 0), r1.seed);
    try expectEqual(@as(u32, 24), r1.cases);
    try expect(r1.steps >= 24);
    try expect(f.detail == null);

    const r2 = try p2p_spec.run(std.testing.allocator, 0, 24, &f);
    try expectEqualDeep(r1, r2);

    const r3 = try p2p_spec.run(std.testing.allocator, 1, 24, &f);
    try expect(!std.mem.eql(u8, &r1.digest, &r3.digest));
}

test "p2p_spec: fault injection across all four domains fails and replays at cases=1" {
    try expect_fault_replays(
        .{ .transport = .corrupt_wire_cap },
        .transport,
        .transport_failed,
    );
    try expect_fault_replays(
        .{ .discovery = .accept_tampered_record },
        .discovery,
        .discovery_failed,
    );
    try expect_fault_replays(
        .{ .sync = .corrupt_header_credit },
        .sync,
        .sync_failed,
    );
    try expect_fault_replays(
        .{ .relay = .corrupt_tx_session },
        .relay,
        .relay_failed,
    );
}
