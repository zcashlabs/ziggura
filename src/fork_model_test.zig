//! Unit and property tests for `src/fork_model.zig`.
//!
//! Verifies dual-replica fork selection & recovery across classic Regtest and Modern Regtest
//! (NU7/NU8), resize ladder (`16 -> 32 -> 64+`), undo cache hits and misses, equal/less-work
//! refusal, `SameChain` and stale-lease refusal, replacement-publication fault recovery,
//! `state_invariants` & `state_compare` divergence detection, and failure-class-preserving
//! counterexample shrinking with single-seed reproduction.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const fm = @import("fork_model.zig");

fn make_program(modern: bool, ops: []const fm.Op) fm.Program {
    assert(ops.len >= 1 and ops.len <= fm.max_ops);
    assert(fm.max_ops == 24);
    var prog = fm.Program{ .modern = modern, .len = @intCast(ops.len) };
    for (ops, 0..) |op, i| prog.ops[i] = op;
    return prog;
}

test "fork_model: seeded dual-replica property run covers both profiles, ladder, undo, faults" {
    var fail = fm.Failure{};
    var tel = fm.Telemetry{};
    const seed: u64 = 0x51a7_f04c_0001;
    const cases: u32 = 24;

    const r1 = try fm.run_detailed(testing.allocator, seed, cases, &fail, .none, &tel);
    try testing.expectEqual(seed, r1.seed);
    try testing.expectEqual(cases, r1.cases);
    try testing.expect(r1.steps >= @as(u64, cases) * fm.min_ops);
    try testing.expectEqual(fm.FailureClass.none, fail.class);

    // Must cover both regtest and modern profiles, index resize ladder, undo hits & misses,
    // refusals, switches, rollbacks, restarts, fault recovery, invariants, and digests.
    try testing.expectEqual(@as(u32, 12), tel.regtest_cases);
    try testing.expectEqual(@as(u32, 12), tel.modern_cases);
    try testing.expect(tel.blocks_accepted > 0);
    try testing.expect(tel.resizes_observed > 0);
    try testing.expect(tel.max_cells_observed >= 32);
    try testing.expect(tel.forks_opened > 0);
    try testing.expect(tel.undo_hits > 0);
    try testing.expect(tel.undo_misses > 0);
    try testing.expect(tel.equal_work_refused > 0);
    try testing.expect(tel.heavier_switches > 0);
    try testing.expect(tel.stale_leases_refused > 0);
    try testing.expect(tel.rollbacks > 0);
    try testing.expect(tel.restarts > 0);
    try testing.expect(tel.replace_faults_recovered > 0);
    try testing.expect(tel.invariant_checks > 0);
    try testing.expect(tel.digest_checks > 0);

    // Determinism check: identical seed produces identical Report and digest.
    var fail2 = fm.Failure{};
    const r2 = try fm.run(testing.allocator, seed, 8, &fail2);
    var fail3 = fm.Failure{};
    const r3 = try fm.run(testing.allocator, seed, 8, &fail3);
    try testing.expectEqualDeep(r2, r3);
}

test "fork_model: explicit ladder, undo hit/miss, refusals, and 3-stage replace faults" {
    const runner = try testing.allocator.create(fm.Runner);
    defer testing.allocator.destroy(runner);

    for ([_]bool{ false, true }) |modern| {
        runner.fault = .none;
        runner.session_counter = 1;
        runner.telemetry = .{};

        // Sequence forces:
        // 1. Small chain (height 3) -> open_fork hits undo cache; SameChain + equal-work refusal
        //    -> extend to heavier -> switch -> consecutive fork-after-fork undo hit!
        // 2. Burst blocks -> forces 16 -> 32 -> 64 resize ladder (resets undo) -> open_fork
        //    forces undo miss (replay fallback).
        // 3. Stale-lease probe (StaleLease & StaleParent) + replacement-publication faults
        //    across sync stages 0, 1, 2 with recovery + rollback + crash-drop restart.
        const ops = [_]fm.Op{
            .{ .kind = .accept_next, .tag = 1 },
            .{ .kind = .accept_next, .tag = 2 },
            .{ .kind = .accept_next, .tag = 3 },
            // Height 3: open fork at 1 (undo hit on regtest; modern may hit or resize at 3).
            .{ .kind = .open_fork, .arg = 1 },
            // Test SameChain refusal (flag=true) + extend 2 blocks (equal work height 3).
            .{ .kind = .extend_fork, .arg = 1, .tag = 10, .flag = true },
            // Equal work must be refused with InsufficientWork.
            .{ .kind = .try_select_fork, .arg = 0, .flag = false },
            // Extend 1 more block (height 4 > 3) -> heavier switch!
            .{ .kind = .extend_fork, .arg = 0, .tag = 11, .flag = false },
            .{ .kind = .try_select_fork, .arg = 0, .flag = false },
            // Probe spent lease (StaleLease).
            .{ .kind = .probe_stale_lease, .flag = true },
            // Consecutive fork-after-fork from height 2 (undo hit when no resize occurred).
            .{ .kind = .open_fork, .arg = 2 },
            // Accept advances parent -> invalidates open fork lease (StaleParent on probe).
            .{ .kind = .accept_next, .tag = 20 },
            .{ .kind = .probe_stale_lease, .flag = false },
            // Force resize ladder (16 -> 32 -> 64) with bursts of 4 blocks.
            .{ .kind = .accept_burst, .arg = 3, .tag = 30 },
            .{ .kind = .accept_burst, .arg = 3, .tag = 31 },
            .{ .kind = .accept_burst, .arg = 3, .tag = 32 },
            // Right after resize / overflow: open_fork must fall back to replay (undo miss).
            .{ .kind = .open_fork, .arg = 1 },
            .{ .kind = .extend_fork, .arg = 2, .tag = 40 },
            // Fault during replacement publication at sync stage 0, 1, 2 (each recovers cleanly).
            .{ .kind = .open_fork, .arg = 16 },
            .{ .kind = .extend_fork, .arg = 2, .tag = 41 },
            .{ .kind = .try_select_fork, .arg = 0, .flag = true },
            .{ .kind = .open_fork, .arg = 16 },
            .{ .kind = .extend_fork, .arg = 2, .tag = 42 },
            .{ .kind = .try_select_fork, .arg = 1, .flag = true },
            .{ .kind = .rollback, .arg = 4 },
        };
        const prog = make_program(modern, &ops);
        const res = runner.eval(&prog);
        try testing.expectEqual(fm.FailureClass.none, res);
        try testing.expect(runner.telemetry.resizes_observed >= 2);
        try testing.expect(runner.telemetry.max_cells_observed >= 64);
        try testing.expect(runner.telemetry.same_chain_refused >= 1);
        try testing.expect(runner.telemetry.equal_work_refused >= 1);
        try testing.expect(runner.telemetry.heavier_switches >= 1);
        try testing.expect(runner.telemetry.stale_leases_refused >= 2);
        try testing.expect(runner.telemetry.replace_faults_recovered >= 2);
        try testing.expect(runner.telemetry.rollbacks == 1);
        try testing.expect(runner.telemetry.undo_misses >= 1);
        if (!modern) try testing.expect(runner.telemetry.undo_hits >= 1);

        // Also explicitly verify sync stage 2 fault + crash-drop restart + rollback to genesis.
        const ops2 = [_]fm.Op{
            .{ .kind = .accept_next, .tag = 50 },
            .{ .kind = .accept_next, .tag = 51 },
            .{ .kind = .open_fork, .arg = 1 },
            .{ .kind = .extend_fork, .arg = 1, .tag = 52 },
            .{ .kind = .try_select_fork, .arg = 2, .flag = true },
            .{ .kind = .restart, .flag = true },
            .{ .kind = .rollback, .arg = 0 },
            .{ .kind = .accept_next, .tag = 53 },
        };
        const prog2 = make_program(modern, &ops2);
        try testing.expectEqual(fm.FailureClass.none, runner.eval(&prog2));
        try testing.expectEqual(@as(u32, 1), runner.oracle.height);
    }
}

test "fork_model: shrinking minimizes failures, preserves class, and replays on one seed" {
    // 1. Shrinking + single-seed reproduction on injected_bug_a.
    var fail = fm.Failure{};
    const err = fm.run_with_fault(testing.allocator, 0x1234, 32, &fail, .shrink_on_switch);
    try testing.expectError(error.PropertyFailed, err);
    try testing.expectEqual(fm.FailureClass.injected_bug_a, fail.class);
    try testing.expect(fail.minimized >= 1);
    try testing.expect(fail.minimized <= 6);
    try testing.expect(fail.minimized < fail.steps);
    try testing.expect(fail.shrink_rounds > 0);
    try testing.expect(std.mem.indexOf(u8, fail.text(), "injected_bug_a") != null);

    // Exact single-seed replay must reproduce identical class, minimized length, and summary.
    var replay = fm.Failure{};
    const err2 = fm.run_with_fault(testing.allocator, fail.seed, 1, &replay, .shrink_on_switch);
    try testing.expectError(error.PropertyFailed, err2);
    try testing.expectEqual(fail.seed, replay.seed);
    try testing.expectEqual(fail.class, replay.class);
    try testing.expectEqual(fail.steps, replay.steps);
    try testing.expectEqual(fail.minimized, replay.minimized);
    try testing.expectEqualStrings(fail.text(), replay.text());

    // 2. Class-slide guard: a program triggering injected_bug_a must NOT slide to injected_bug_b
    //    during shrinking even though injected_bug_b could fire earlier on flag=true extend_fork.
    const runner = try testing.allocator.create(fm.Runner);
    defer testing.allocator.destroy(runner);
    runner.fault = .class_slide_guard;
    runner.session_counter = 1;
    runner.telemetry = .{};

    const slide_ops = [_]fm.Op{
        .{ .kind = .accept_next, .tag = 1 },
        .{ .kind = .accept_next, .tag = 2 },
        .{ .kind = .open_fork, .arg = 1 },
        .{ .kind = .extend_fork, .arg = 1, .tag = 3, .flag = false },
        .{ .kind = .try_select_fork, .arg = 0, .flag = false },
        .{ .kind = .restart, .flag = false },
    };
    const slide_prog = make_program(false, &slide_ops);
    try testing.expectEqual(fm.FailureClass.injected_bug_a, runner.eval(&slide_prog));

    // Flipping extend_fork.flag=true triggers injected_bug_b instead (proving both classes live).
    var prog_b = slide_prog;
    prog_b.ops[3].flag = true;
    try testing.expectEqual(fm.FailureClass.injected_bug_b, runner.eval(&prog_b));
}

test "fork_model: state_invariants and state_compare catch injected replica divergence" {
    // 1. Corrupt Replica A transparent balance -> caught by state_invariants.check.
    var fail_inv = fm.Failure{};
    const r_inv = fm.run_with_fault(testing.allocator, 10, 8, &fail_inv, .corrupt_a_balance);
    try testing.expectError(error.PropertyFailed, r_inv);
    try testing.expectEqual(fm.FailureClass.replica_a_invariant_failed, fail_inv.class);
    try testing.expect(fail_inv.minimized <= 2);
    try testing.expect(std.mem.indexOf(u8, fail_inv.text(), "replica_a_invariant_failed") != null);

    // 2. Diverge Replica B from Replica A -> caught by state_digest + state_compare with detail.
    var fail_cmp = fm.Failure{};
    const r_cmp = fm.run_with_fault(
        testing.allocator,
        10,
        8,
        &fail_cmp,
        .corrupt_a_index_divergent,
    );
    try testing.expectError(error.PropertyFailed, r_cmp);
    try testing.expectEqual(fm.FailureClass.digest_divergence, fail_cmp.class);
    try testing.expect(fail_cmp.minimized <= 2);
    try testing.expect(std.mem.indexOf(u8, fail_cmp.text(), "digest_divergence") != null);
    try testing.expect(std.mem.indexOf(u8, fail_cmp.text(), "cmp h=") != null);
}

test "fork_model: invalid case count fails closed" {
    var fail = fm.Failure{};
    try testing.expectError(error.InvalidCaseCount, fm.run(testing.allocator, 1, 0, &fail));
    try testing.expectError(
        error.InvalidCaseCount,
        fm.run(testing.allocator, 1, fm.max_cases + 1, &fail),
    );
    try testing.expectEqual(fm.FailureClass.none, fail.class);
    try testing.expectEqual(@as(usize, 0), fail.text().len);
}
