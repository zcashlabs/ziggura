//! First-class deterministic model property testing with reproducible case IDs
//! and bounded, failure-class-preserving shrinking across:
//!   1. `src/state/index/root.zig` (all key tags 0..8, overlays, idempotency, stale stamps,
//!     `undo_last`)
//!   2. `src/chain/transaction.zig` + `src/common/codec.zig` + `src/chain/digest.zig` (V1..V6
//!     parser/reader/mutations)
//!   3. Authorized Regtest `src/node/host.zig` + `src/node/branch.zig` + `src/storage/journal.zig`
//!      (forks, work-based branch switching, rollbacks, sync faults, crash recovery)
//!
//! Provenance & licenses:
//! - PRNG: `seed.Random` (SplitMix64, Steele et al. 2014, public domain / CC0).
//! - Shrinking strategy: bounded delta-debugging range removal + argument simplification
//!   preserving exact `FailureClass` (Zeller & Hildebrandt 2002).
//! - Clean-room Zig implementation for `zakura-zig`. Zero wall-clock reads; one startup
//!   workspace allocation per `run` call, zero allocations in hot paths.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const shrink = @import("shrink.zig");
const prop_index = @import("index.zig");
const prop_tx = @import("tx.zig");
const prop_node = @import("node.zig");

pub const Suite = shrink.Suite;
pub const FailureClass = shrink.FailureClass;
pub const max_cases: u32 = 65_536;
pub const default_shrink_budget: u32 = shrink.default_max_evals;

pub const Error = std.mem.Allocator.Error || error{
    InvalidCaseCount,
    PropertyFailed,
};

pub const Report = struct {
    seed: u64,
    cases: u32,
    steps: u64,
    digest: [32]u8,
};

/// Reproducible minimized counterexample populated when `run` returns `error.PropertyFailed`.
/// `detail` points into `storage` while `Failure` remains pinned at the address passed to `run`;
/// `text()` is always safe even if `Failure` is copied by value.
pub const Failure = struct {
    seed: u64 = 0,
    steps: u32 = 0,
    minimized: u32 = 0,
    suite: Suite = .index,
    class: FailureClass = .none,
    case_index: u32 = 0,
    shrink_rounds: u32 = 0,
    detail: ?[]const u8 = null,
    detail_len: u16 = 0,
    storage: [256]u8 = @splat(0),

    pub fn text(self: *const Failure) []const u8 {
        assert(self.detail_len <= self.storage.len);
        assert(self.minimized <= self.steps);
        return self.storage[0..self.detail_len];
    }

    fn set_detail(self: *Failure, summary: []const u8) void {
        assert(self.class != .none);
        const written = std.fmt.bufPrint(
            &self.storage,
            "{s} {s}",
            .{ @tagName(self.class), summary },
        ) catch self.storage[0..0];
        self.detail_len = @intCast(written.len);
        self.detail = self.storage[0..self.detail_len];
        assert(self.detail_len <= self.storage.len);
    }
};

const FaultConfig = struct {
    index: prop_index.Fault = .none,
    tx: prop_tx.Fault = .none,
    node: prop_node.Fault = .none,
};

/// Single startup-allocated workspace reused across all cases and shrink evaluations.
const Workspace = struct {
    index: prop_index.Runner,
    tx: prop_tx.Runner,
    node: prop_node.Runner,
};

/// Maps a case ID (`seed +% i`) deterministically to its property suite.
/// Re-running `run(alloc, failure.seed, 1, &f)` always replays the exact same suite and trace.
pub fn suite_for_seed(case_seed: u64) Suite {
    comptime assert(std.meta.fields(Suite).len == 3);
    const out: Suite = @enumFromInt(case_seed % 3);
    assert(@intFromEnum(out) < 3);
    return out;
}

/// Runs `cases` independent deterministic property cases starting at `seed`.
/// Allocates one reusable `Workspace` up front and performs zero heap allocations in hot paths.
/// On failure, shrinks the failing trace while preserving its exact failure class, writes the
/// reproducible minimal counterexample into `failure`, and returns `error.PropertyFailed`.
pub fn run(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
) Error!Report {
    assert(@sizeOf(Report) >= 48);
    assert(@sizeOf(Failure) >= 256);
    return run_with_faults(allocator, seed, cases, failure, .{});
}

fn run_with_faults(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
    faults: FaultConfig,
) Error!Report {
    if (cases == 0 or cases > max_cases) return error.InvalidCaseCount;
    failure.* = .{};
    const ws = try allocator.create(Workspace);
    defer allocator.destroy(ws);
    ws.index.fault = faults.index;
    ws.tx.fault = faults.tx;
    ws.node.fault = faults.node;

    var hasher = c.hash_init("ZakuraPropRun001".*);
    var total_steps: u64 = 0;
    var i: u32 = 0;
    while (i < cases) : (i += 1) {
        const case_seed = seed +% i;
        const suite = suite_for_seed(case_seed);
        const outcome = run_case(ws, case_seed, i, suite, failure);
        if (!outcome.ok) return error.PropertyFailed;
        total_steps += outcome.steps;
        var seed_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &seed_le, case_seed, .little);
        hasher.update(&seed_le);
        hasher.update(&outcome.digest);
    }
    assert(i == cases);
    assert(total_steps >= cases);
    var digest_out: [32]u8 = undefined;
    hasher.final(&digest_out);
    return .{
        .seed = seed,
        .cases = cases,
        .steps = total_steps,
        .digest = digest_out,
    };
}

const CaseOutcome = struct {
    ok: bool,
    steps: u32 = 0,
    digest: c.Hash = c.zero,
};

fn run_case(
    ws: *Workspace,
    case_seed: u64,
    case_index: u32,
    suite: Suite,
    failure: *Failure,
) CaseOutcome {
    assert(@intFromEnum(suite) < 3);
    assert(case_index < max_cases);
    return switch (suite) {
        .index => run_index_case(&ws.index, case_seed, case_index, failure),
        .tx_codec => run_tx_case(&ws.tx, case_seed, case_index, failure),
        .regtest_node => run_node_case(&ws.node, case_seed, case_index, failure),
    };
}

fn run_index_case(
    runner: *prop_index.Runner,
    case_seed: u64,
    case_index: u32,
    failure: *Failure,
) CaseOutcome {
    assert(case_index < max_cases);
    var prog = prop_index.generate(case_seed);
    assert(prog.len > 0 and prog.len <= prop_index.max_ops);
    const class = runner.eval(&prog);
    if (class == .none) {
        return .{ .ok = true, .steps = prog.len, .digest = runner.last_digest };
    }
    const shrunk = shrink.shrink(
        prop_index.Program,
        prop_index.Runner,
        runner,
        &prog,
        class,
        default_shrink_budget,
    );
    var summary_buf: [200]u8 = undefined;
    const summary = prog.format_summary(&summary_buf);
    record_failure(failure, case_seed, case_index, .index, shrunk, summary);
    return .{ .ok = false };
}

fn run_tx_case(
    runner: *prop_tx.Runner,
    case_seed: u64,
    case_index: u32,
    failure: *Failure,
) CaseOutcome {
    assert(case_index < max_cases);
    var prog = prop_tx.generate(case_seed);
    assert(prog.len > 0 and prog.len <= prop_tx.max_ops);
    const class = runner.eval(&prog);
    if (class == .none) {
        return .{ .ok = true, .steps = prog.len, .digest = runner.last_digest };
    }
    const shrunk = shrink.shrink(
        prop_tx.Program,
        prop_tx.Runner,
        runner,
        &prog,
        class,
        default_shrink_budget,
    );
    var summary_buf: [200]u8 = undefined;
    const summary = prog.format_summary(&summary_buf);
    record_failure(failure, case_seed, case_index, .tx_codec, shrunk, summary);
    return .{ .ok = false };
}

fn run_node_case(
    runner: *prop_node.Runner,
    case_seed: u64,
    case_index: u32,
    failure: *Failure,
) CaseOutcome {
    assert(case_index < max_cases);
    var prog = prop_node.generate(case_seed);
    assert(prog.len > 0 and prog.len <= prop_node.max_ops);
    const class = runner.eval(&prog);
    if (class == .none) {
        return .{ .ok = true, .steps = prog.len, .digest = runner.last_digest };
    }
    const shrunk = shrink.shrink(
        prop_node.Program,
        prop_node.Runner,
        runner,
        &prog,
        class,
        128,
    );
    var summary_buf: [200]u8 = undefined;
    const summary = prog.format_summary(&summary_buf);
    record_failure(failure, case_seed, case_index, .regtest_node, shrunk, summary);
    return .{ .ok = false };
}

fn record_failure(
    failure: *Failure,
    case_seed: u64,
    case_index: u32,
    suite: Suite,
    shrunk: shrink.ShrinkResult,
    summary: []const u8,
) void {
    assert(shrunk.class != .none);
    assert(shrunk.minimized_steps >= 1 and shrunk.minimized_steps <= shrunk.original_steps);
    failure.* = .{
        .seed = case_seed,
        .steps = shrunk.original_steps,
        .minimized = shrunk.minimized_steps,
        .suite = suite,
        .class = shrunk.class,
        .case_index = case_index,
        .shrink_rounds = shrunk.evals,
    };
    failure.set_detail(summary);
}

// -----------------------------------------------------------------------------
// Unit & End-to-End Property Driver Tests
// -----------------------------------------------------------------------------

test {
    _ = shrink;
    _ = prop_index;
    _ = prop_tx;
    _ = prop_node;
}

const CountingAllocator = struct {
    child: std.mem.Allocator,
    alloc_calls: u32 = 0,

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        assert(self.alloc_calls <= 16);
        assert(@sizeOf(CountingAllocator) > 0);
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc_cb,
                .resize = resize_cb,
                .remap = remap_cb,
                .free = free_cb,
            },
        };
    }

    fn alloc_cb(
        ctx: *anyopaque,
        len: usize,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(len > 0);
        self.alloc_calls += 1;
        assert(self.alloc_calls <= 16);
        return self.child.rawAlloc(len, alignment, ret_addr);
    }

    fn resize_cb(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0);
        assert(new_len > 0);
        return self.child.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remap_cb(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0);
        assert(new_len > 0);
        return self.child.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn free_cb(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0);
        assert(self.alloc_calls > 0);
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

test "property.run is deterministic, zero-hot-path-alloc, and rejects invalid case counts" {
    var f: Failure = .{};
    try std.testing.expectError(error.InvalidCaseCount, run(std.testing.allocator, 0, 0, &f));
    try std.testing.expectError(
        error.InvalidCaseCount,
        run(std.testing.allocator, 0, max_cases + 1, &f),
    );

    var counter = CountingAllocator{ .child = std.testing.allocator };
    const r1 = try run(counter.allocator(), 0x5eed, 12, &f);
    // Strictly one startup Workspace allocation across all 12 cases (zero hot-path allocs).
    try std.testing.expectEqual(@as(u32, 1), counter.alloc_calls);
    try std.testing.expectEqual(@as(u64, 0x5eed), r1.seed);
    try std.testing.expectEqual(@as(u32, 12), r1.cases);
    try std.testing.expect(r1.steps >= 12 * 8);
    try std.testing.expect(f.detail == null);

    const r2 = try run(std.testing.allocator, 0x5eed, 12, &f);
    try std.testing.expectEqualDeep(r1, r2);

    const r3 = try run(std.testing.allocator, 0x5eee, 12, &f);
    try std.testing.expect(!std.mem.eql(u8, &r1.digest, &r3.digest));
}

test "injected bugs across index and tx suites shrink stably and replay via failure.seed" {
    // 1. Index tag-8 injected bug: discover in multi-case run, shrink, replay via failure.seed.
    var f_idx: Failure = .{};
    const idx_faults = FaultConfig{ .index = .corrupt_tag8_len };
    try std.testing.expectError(
        error.PropertyFailed,
        run_with_faults(std.testing.allocator, 100, 30, &f_idx, idx_faults),
    );
    try std.testing.expectEqual(Suite.index, f_idx.suite);
    try std.testing.expectEqual(FailureClass.injected_bug_b, f_idx.class);
    try std.testing.expect(f_idx.minimized < f_idx.steps);
    try std.testing.expectEqual(@as(u32, 2), f_idx.minimized);
    try std.testing.expect(f_idx.detail != null and f_idx.text().len > 0);

    // Replaying `failure.seed` with `cases = 1` reproduces the EXACT same minimal counterexample.
    var replay_idx: Failure = .{};
    try std.testing.expectError(
        error.PropertyFailed,
        run_with_faults(std.testing.allocator, f_idx.seed, 1, &replay_idx, idx_faults),
    );
    try std.testing.expectEqual(f_idx.seed, replay_idx.seed);
    try std.testing.expectEqual(f_idx.steps, replay_idx.steps);
    try std.testing.expectEqual(f_idx.minimized, replay_idx.minimized);
    try std.testing.expectEqual(f_idx.class, replay_idx.class);
    try std.testing.expectEqual(f_idx.shrink_rounds, replay_idx.shrink_rounds);
    try std.testing.expectEqualStrings(f_idx.text(), replay_idx.text());

    // 2. Tx V4 truncation injected bug: discover, shrink to 2 ops, replay stably.
    var f_tx: Failure = .{};
    const tx_faults = FaultConfig{ .tx = .accept_truncation_v4 };
    try std.testing.expectError(
        error.PropertyFailed,
        run_with_faults(std.testing.allocator, 200, 30, &f_tx, tx_faults),
    );
    try std.testing.expectEqual(Suite.tx_codec, f_tx.suite);
    try std.testing.expectEqual(FailureClass.injected_bug_a, f_tx.class);
    try std.testing.expectEqual(@as(u32, 2), f_tx.minimized);

    var replay_tx: Failure = .{};
    try std.testing.expectError(
        error.PropertyFailed,
        run_with_faults(std.testing.allocator, f_tx.seed, 1, &replay_tx, tx_faults),
    );
    try std.testing.expectEqualStrings(f_tx.text(), replay_tx.text());
}

test "injected Regtest fork-select bug shrinks stably and replays via failure.seed" {
    var f_node: Failure = .{};
    const node_faults = FaultConfig{ .node = .corrupt_fork_select };
    try std.testing.expectError(
        error.PropertyFailed,
        run_with_faults(std.testing.allocator, 0, 90, &f_node, node_faults),
    );
    try std.testing.expectEqual(Suite.regtest_node, f_node.suite);
    try std.testing.expectEqual(FailureClass.injected_bug_a, f_node.class);
    try std.testing.expect(f_node.minimized >= 4 and f_node.minimized < f_node.steps);
    try std.testing.expect(f_node.detail != null);

    var replay_node: Failure = .{};
    try std.testing.expectError(
        error.PropertyFailed,
        run_with_faults(std.testing.allocator, f_node.seed, 1, &replay_node, node_faults),
    );
    try std.testing.expectEqual(f_node.minimized, replay_node.minimized);
    try std.testing.expectEqual(f_node.shrink_rounds, replay_node.shrink_rounds);
    try std.testing.expectEqualStrings(f_node.text(), replay_node.text());
}

test "property.run passes regression seeds 53 and 11165" {
    var f: Failure = .{};
    const r53 = try run(std.testing.allocator, 53, 1, &f);
    try std.testing.expectEqual(@as(u64, 53), r53.seed);
    try std.testing.expectEqual(@as(u32, 1), r53.cases);
    try std.testing.expect(f.detail == null);

    const r11165 = try run(std.testing.allocator, 11165, 1, &f);
    try std.testing.expectEqual(@as(u64, 11165), r11165.seed);
    try std.testing.expectEqual(@as(u32, 1), r11165.cases);
    try std.testing.expect(f.detail == null);
}
