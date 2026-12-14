//! Deterministic end-to-end tests for `src/propagation_lab.zig`.
//!
//! Covers:
//! - Full 4-case seeded run exercising BOTH initiator `NodeId` orderings, BOTH proposer roles,
//!   real QUIC `StreamMux` loss/reordering/duplication/ACK/loss notifications, `v2_link` sync,
//!   `v2_relay` genuine v7 payment relay, Stream 4 discovery, BPv1 coded propagation, and
//!   BPv1-to-sync fallback, proving exact multi-block ledger equality.
//! - Bit-exact deterministic reproducibility across repeated runs and isolated seed replay on
//!   independent `Runner` instances.
//! - Failing-seed capture (`Runner.failing_seed`) and exact isolated failure reproduction.

const std = @import("std");
const testing = std.testing;
const lab = @import("propagation_lab.zig");

test "propagation_lab: 4-case run covers ID orderings, v7 relay, discovery, BPv1, fallback" {
    const seed: u64 = 0x2026_0001_5a4b_0004;
    const report = try lab.run(testing.allocator, seed, 4);

    try testing.expectEqual(seed, report.seed);
    try testing.expectEqual(@as(u32, 4), report.cases);
    // 3 cases start at h100 (3 blocks each) + 1 catch-up/fallback case starts at h98 (5 blocks).
    try testing.expectEqual(@as(u64, 14), report.blocks);
    try testing.expectEqual(report.blocks, report.accepted);
    try testing.expectEqual(
        report.accepted,
        report.receipts.bp_accepted + report.receipts.sync_accepted,
    );

    // Every subsystem exercised end-to-end across the 4-case run.
    try testing.expect(report.receipts.bp_accepted >= 1);
    try testing.expect(report.receipts.bp_headers_received >= 4);
    try testing.expect(report.receipts.bp_parts_received >= 1);
    try testing.expect(report.receipts.bp_fallbacks >= 1);
    try testing.expect(report.receipts.sync_accepted >= 3);
    try testing.expect(report.receipts.txs_relayed >= 8);
    try testing.expect(report.receipts.discovery_hellos >= 8);
    try testing.expect(report.receipts.discovery_peers_learned >= 8);

    // Network impairment & recovery invariants.
    try testing.expect(report.network.packets_sent > 0);
    try testing.expect(report.network.packets_delivered > 0);
    try testing.expect(report.network.packets_lost > 0);
    try testing.expectEqual(report.network.packets_lost, report.network.loss_notifications);
    try testing.expect(report.network.packets_reordered > 0);
    try testing.expect(report.network.packets_duplicated > 0);
    try testing.expect(report.network.acks_delivered > 0);
    try testing.expect(report.network.frames_delivered >= report.network.packets_delivered);
    try testing.expect(!std.mem.eql(u8, &report.digest, &([_]u8{0} ** 32)));
}

test "propagation_lab: deterministic reproducibility and isolated seed replay" {
    try testing.expectError(error.ZeroCases, lab.run(testing.allocator, 1, 0));

    const runner_a = try lab.Runner.create(testing.allocator);
    defer runner_a.destroy(testing.allocator);

    const seed: u64 = 0x9001_cafe_babe_0002;
    const rep1 = try runner_a.run_cases(seed, 2);
    const rep2 = try runner_a.run_cases(seed, 2);
    try testing.expectEqual(rep1, rep2);
    try testing.expectEqual(@as(?u64, null), runner_a.failing_seed());

    // Isolated replay of case 0 (initiator lower ID) and case 1 (initiator higher ID)
    // on an independent Runner reproduces identical digests and network/receipt counts.
    const s0 = lab.Runner.derive_case_seed(seed, 0);
    const s1 = lab.Runner.derive_case_seed(seed, 1);
    const c0_a = try runner_a.replay_seed(s0);
    const c1_a = try runner_a.replay_seed(s1);
    try testing.expect(c0_a.initiator_lower_id != c1_a.initiator_lower_id);

    const runner_b = try lab.Runner.create(testing.allocator);
    defer runner_b.destroy(testing.allocator);
    const c0_b = try runner_b.replay_seed(s0);
    const c1_b = try runner_b.replay_seed(s1);
    try testing.expectEqual(c0_a, c0_b);
    try testing.expectEqual(c1_a, c1_b);
}

test "propagation_lab: failing seed capture and isolated fault replay" {
    const runner = try lab.Runner.create(testing.allocator);
    defer runner.destroy(testing.allocator);

    const seed: u64 = 0x7777_1234_5678_0001;
    runner.fault = .corrupt_conservation;
    try testing.expectError(error.ConservationMismatch, runner.run_cases(seed, 2));

    const failed_seed = runner.failing_seed() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(lab.Runner.derive_case_seed(seed, 0), failed_seed);
    try testing.expectEqual(@as(u32, 0), runner.last_failure.?.case_index);
    try testing.expectEqual(error.ConservationMismatch, runner.last_failure.?.err);

    // Replaying the captured failing seed reproduces the exact error; clearing the fault passes.
    try testing.expectError(error.ConservationMismatch, runner.replay_seed(failed_seed));
    runner.fault = .none;
    const recovered = try runner.replay_seed(failed_seed);
    try testing.expectEqual(failed_seed, recovered.seed);
    try testing.expectEqual(recovered.blocks, recovered.accepted);
}

test "propagation_lab: replay seeds are consecutive and bounded across wraparound" {
    const end = std.math.maxInt(u64);
    try testing.expectEqual(end, lab.Runner.derive_case_seed(end, 0));
    try testing.expectEqual(0, lab.Runner.derive_case_seed(end, 1));
    try testing.expectEqual(7, lab.Runner.derive_case_seed(end, 8));
    try testing.expectError(error.TooManyCases, lab.run(testing.allocator, 42, lab.max_cases + 1));
}

test "propagation_lab: a delayed Stream 6 response cannot reapply a BPv1 winner" {
    const runner = try lab.Runner.create(testing.allocator);
    defer runner.destroy(testing.allocator);
    // Opposite proposer roles, at the same tip and after another block was mined.
    for ([_]u64{ 16908, 8658, 24744, 25142 }) |seed| {
        const one = try runner.replay_seed(seed);
        try testing.expectEqual(3, one.accepted);
        try testing.expectEqual(1, one.receipts.sync_drained);
        try testing.expectEqual(one.blocks, one.receipts.bp_accepted + one.receipts.sync_accepted);
        try testing.expectEqual(2, one.receipts.txs_relayed);
    }
}
