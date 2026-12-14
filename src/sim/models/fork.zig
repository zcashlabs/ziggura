//! Deterministic fork-selection and recovery property model over TWO real in-memory
//! `node.Node(*journal.FaultStore, limits)` replicas with distinct configurations:
//!   - Replica A (`StressedNode`): small startup index prefix (`16 -> 1024` resize ladder),
//!     bounded undo window (`undo_writes = 20`), competing branches, rollbacks, restarts,
//!     and replacement-publication sync faults.
//!   - Replica B (`RefNode`): large startup index (`start_cells = 1024`), pure canonical
//!     replay from genesis over the oracle's active canonical block bytes.
//!
//! Each seeded program runs 5..24 cheap operations on classic Regtest or Modern Regtest
//! (NU7/NU8), mining distinct competing branches with native `regtest.template` /
//! `regtest.modern_template`, auditing `state_invariants.check` on both replicas, and
//! verifying canonical state equivalence with `state_digest.compute` + `state_compare.compare`.
//!
//! Provenance and licenses:
//! - PRNG: `seed.Random` (SplitMix64, Steele et al. 2014, public domain / CC0).
//! - Shrinking: bounded delta-debugging chunk removal + argument simplification preserving
//!   exact `FailureClass` (Zeller & Hildebrandt 2002).
//! - Regtest / Modern Regtest block construction & PoW work: Zcash Protocol Specification
//!   (CC-BY-SA-4.0 / MIT), `src/node/regtest/root.zig`, `src/node/regtest/modern.zig`,
//!   `src/consensus/pow.zig`.
//! - Clean-room Zig implementation for `zakura-zig`. Zero wall-clock reads, zero recursion,
//!   one startup `Runner` allocation per `run`, zero hot-path allocations.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const block = @import("../../consensus/root.zig").block;
const branch = @import("../../node/root.zig").branch;
const difficulty = @import("../../consensus/root.zig").difficulty;
const journal = @import("../../storage/root.zig").journal;
const ledger = @import("../../state/root.zig").ledger;
const node = @import("../../node/root.zig").host;
const pow = @import("../../consensus/root.zig").pow;
const regtest = @import("../../node/root.zig").regtest;
const txpool = @import("../../mempool/root.zig").pool;
const state_compare = @import("../../node/root.zig").compare;
const state_invariants = @import("../../node/root.zig").invariants;
const Random = @import("../../common/root.zig").seed.Random;

pub const max_cases: u32 = 65_536;
pub const min_ops: u32 = 5;
pub const max_ops: u32 = 24;
pub const default_shrink_budget: u32 = 160;

const max_chain_blocks: u32 = 48;
const max_fork_blocks: u32 = 16;
const max_block_bytes: u32 = 1024;
const disk_bytes: u32 = 256 * 1024;
const fixed_now: u64 = std.math.maxInt(u32);

/// Stressed replica configuration: starts at 16 cells (resizes 16 -> 32 -> 64 -> ... -> 1024)
/// with a small undo ring (`undo_writes = 20`) to exercise both undo hits and undo misses.
pub const stressed_limits: node.Limits = .{
    .index = .{ .cells = 1024, .changes = 128, .scripts = 32 * 1024, .added_scripts = 4096 },
    .start_cells = 16,
    .undo_writes = 20,
    .blocks = 64,
    .bytes = 64 * 1024,
};

/// Reference replica configuration: large startup prefix (1024 cells, no resize) used solely
/// for clean canonical replay from genesis.
pub const ref_limits: node.Limits = .{
    .index = .{ .cells = 1024, .changes = 128, .scripts = 32 * 1024, .added_scripts = 4096 },
    .start_cells = 1024,
    .undo_writes = 8,
    .blocks = 64,
    .bytes = 64 * 1024,
};

pub const StressedNode = node.Node(*journal.FaultStore, stressed_limits);
pub const RefNode = node.Node(*journal.FaultStore, ref_limits);

const EmptyPoolMem = txpool.Memory(.{
    .max_txs = 4,
    .max_bytes = 512,
    .max_tx_bytes = 512,
    .max_conflicts = 4,
    .max_edges = 4,
    .txid_buckets = 8,
    .conflict_buckets = 8,
});

comptime {
    assert(min_ops == 5 and max_ops == 24);
    assert(stressed_limits.start_cells == 16 and stressed_limits.index.cells == 1024);
    assert(ref_limits.start_cells == 1024 and ref_limits.index.cells == 1024);
    assert(disk_bytes % journal.sector_bytes == 0 and disk_bytes >= 64 * journal.sector_bytes);
    assert(max_chain_blocks <= stressed_limits.blocks);
}

pub const Error = std.mem.Allocator.Error || error{
    InvalidCaseCount,
    PropertyFailed,
};

pub const FailureClass = enum(u8) {
    none = 0,
    setup_error,
    accept_error,
    fork_open_error,
    fork_extend_error,
    same_chain_accepted,
    insufficient_work_accepted,
    select_fork_error,
    select_removed_mismatch,
    stale_lease_accepted,
    rollback_error,
    restart_error,
    fault_replace_not_rejected,
    fault_recovery_error,
    oracle_tip_mismatch,
    oracle_height_mismatch,
    oracle_work_mismatch,
    replica_a_invariant_failed,
    replica_b_invariant_failed,
    digest_divergence,
    compare_mismatch,
    injected_bug_a,
    injected_bug_b,
};

/// Test-only fault injection modes proving shrinking, class preservation, and detection.
pub const Fault = enum(u8) {
    none = 0,
    shrink_on_switch,
    class_slide_guard,
    corrupt_a_balance,
    corrupt_a_index_divergent,
};

pub const Report = struct {
    seed: u64,
    cases: u32,
    steps: u64,
    digest: [32]u8,
};

/// Reproducible minimized counterexample populated when `run` returns `error.PropertyFailed`.
pub const Failure = struct {
    seed: u64 = 0,
    steps: u32 = 0,
    minimized: u32 = 0,
    class: FailureClass = .none,
    case_index: u32 = 0,
    shrink_rounds: u32 = 0,
    modern: bool = false,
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
            "{s}: {s}",
            .{ @tagName(self.class), summary },
        ) catch self.storage[0..0];
        self.detail_len = @intCast(written.len);
        self.detail = self.storage[0..self.detail_len];
        assert(self.detail_len <= self.storage.len);
    }
};

/// Aggregated coverage counters exposed via `run_detailed` for testing and diagnostics.
pub const Telemetry = struct {
    regtest_cases: u32 = 0,
    modern_cases: u32 = 0,
    blocks_accepted: u64 = 0,
    forks_opened: u64 = 0,
    undo_hits: u64 = 0,
    undo_misses: u64 = 0,
    same_chain_refused: u64 = 0,
    equal_work_refused: u64 = 0,
    heavier_switches: u64 = 0,
    stale_leases_refused: u64 = 0,
    rollbacks: u64 = 0,
    restarts: u64 = 0,
    replace_faults_recovered: u64 = 0,
    resizes_observed: u64 = 0,
    max_cells_observed: u32 = 0,
    invariant_checks: u64 = 0,
    digest_checks: u64 = 0,
};

pub const OpKind = enum(u8) {
    accept_next = 0,
    accept_burst = 1,
    open_fork = 2,
    extend_fork = 3,
    try_select_fork = 4,
    probe_stale_lease = 5,
    rollback = 6,
    restart = 7,
};

pub const Op = struct {
    kind: OpKind,
    arg: u8 = 0,
    tag: u32 = 1,
    nonce: u32 = 0,
    flag: bool = false,
};

pub const Program = struct {
    modern: bool = false,
    ops: [max_ops]Op = undefined,
    len: u32 = 0,

    pub fn remove_range(self: *const Program, start: u32, count: u32) Program {
        assert(start + count <= self.len);
        assert(count > 0);
        var out = Program{ .modern = self.modern, .len = self.len - count };
        var i: u32 = 0;
        while (i < start) : (i += 1) out.ops[i] = self.ops[i];
        var j: u32 = start + count;
        while (j < self.len) : (j += 1) out.ops[j - count] = self.ops[j];
        return out;
    }

    pub fn simplify_op(self: *const Program, index: u32, step: u32) ?Program {
        assert(index < self.len);
        assert(step < 8);
        var out = self.*;
        const op = &out.ops[index];
        switch (step) {
            0 => if (op.arg > 0) {
                op.arg = 0;
            } else return null,
            1 => if (op.arg > 1) {
                op.arg -= 1;
            } else return null,
            2 => if (op.tag > 1) {
                op.tag = 1;
            } else return null,
            3 => if (op.nonce > 0) {
                op.nonce = 0;
            } else return null,
            4 => if (op.flag) {
                op.flag = false;
            } else return null,
            else => return null,
        }
        return out;
    }

    pub fn format_summary(
        self: *const Program,
        cmp: ?*const state_compare.Report,
        out: []u8,
    ) []const u8 {
        assert(self.len <= max_ops);
        assert(out.len >= 64);
        const prof: []const u8 = if (self.modern) "modern" else "regtest";
        const head = std.fmt.bufPrint(out, "{s} ops={d}:", .{ prof, self.len }) catch return "";
        var pos: usize = head.len;
        const limit: u32 = @min(self.len, 6);
        for (0..limit) |i| {
            const op = self.ops[i];
            const mark: []const u8 = if (op.flag) "!" else "";
            const piece = std.fmt.bufPrint(
                out[pos..],
                " {s}({d}){s}",
                .{ @tagName(op.kind), op.arg, mark },
            ) catch break;
            pos += piece.len;
        }
        if (cmp) |rep| {
            if (!rep.equal) {
                const div_h: i64 = if (rep.first_block_divergence) |d| d.height else -1;
                const extra = std.fmt.bufPrint(
                    out[pos..],
                    " | cmp h={d}/{d} div={d} miss={d}/{d} bal=0x{x}",
                    .{
                        rep.left_height,
                        rep.right_height,
                        div_h,
                        rep.missing_in_left,
                        rep.missing_in_right,
                        rep.balances.mask,
                    },
                ) catch "";
                pos += extra.len;
            }
        }
        return out[0..pos];
    }
};

// =============================================================================
// Class-Preserving Bounded Shrinker
// =============================================================================

const ShrinkResult = struct {
    original_steps: u32,
    minimized_steps: u32,
    evals: u32,
    class: FailureClass,
};

fn shrink_program(
    runner: *Runner,
    program: *Program,
    target: FailureClass,
    max_evals: u32,
) ShrinkResult {
    assert(target != .none);
    assert(program.len > 0 and max_evals > 0);
    const original = program.len;
    var evals: u32 = 0;

    shrink_chunks(runner, program, target, max_evals, &evals);
    shrink_args(runner, program, target, max_evals, &evals);
    shrink_single(runner, program, target, max_evals, &evals);

    const verified = runner.eval(program);
    assert(verified == target);
    assert(program.len >= 1 and program.len <= original);
    return .{
        .original_steps = original,
        .minimized_steps = program.len,
        .evals = evals,
        .class = verified,
    };
}

fn shrink_chunks(
    runner: *Runner,
    best: *Program,
    target: FailureClass,
    max_evals: u32,
    evals: *u32,
) void {
    assert(target != .none and best.len > 0);
    var pass: u32 = 0;
    while (pass < 4 and evals.* < max_evals and best.len > 1) : (pass += 1) {
        var improved = false;
        var chunk: u32 = @max(best.len / 2, 1);
        var halvings: u32 = 0;
        while (chunk >= 1 and halvings < 6 and evals.* < max_evals) : (halvings += 1) {
            if (best.len <= 1) break;
            var pos: u32 = 0;
            while (pos < best.len and evals.* < max_evals and best.len > 1) {
                const count = @min(chunk, best.len - pos);
                if (count == best.len) break;
                const cand = best.remove_range(pos, count);
                evals.* += 1;
                if (runner.eval(&cand) == target) {
                    best.* = cand;
                    improved = true;
                } else {
                    pos += count;
                }
            }
            if (chunk == 1) break;
            chunk /= 2;
        }
        if (!improved) break;
    }
    assert(best.len >= 1);
}

fn shrink_args(
    runner: *Runner,
    best: *Program,
    target: FailureClass,
    max_evals: u32,
    evals: *u32,
) void {
    assert(target != .none and best.len > 0);
    var idx: u32 = 0;
    while (idx < best.len and evals.* < max_evals) : (idx += 1) {
        var step: u32 = 0;
        while (step < 5 and evals.* < max_evals) : (step += 1) {
            const cand = best.simplify_op(idx, step) orelse continue;
            evals.* += 1;
            if (runner.eval(&cand) == target) best.* = cand;
        }
    }
    assert(evals.* <= max_evals);
}

fn shrink_single(
    runner: *Runner,
    best: *Program,
    target: FailureClass,
    max_evals: u32,
    evals: *u32,
) void {
    assert(target != .none and best.len > 0);
    var pos: u32 = 0;
    while (pos < best.len and best.len > 1 and evals.* < max_evals) {
        const cand = best.remove_range(pos, 1);
        evals.* += 1;
        if (runner.eval(&cand) == target) {
            best.* = cand;
        } else {
            pos += 1;
        }
    }
    assert(best.len >= 1);
}

// =============================================================================
// Simple Active Canonical Block-Byte Oracle
// =============================================================================

const Oracle = struct {
    modern: bool = false,
    height: u32 = 0,
    blocks: [max_chain_blocks][max_block_bytes]u8 = undefined,
    lens: [max_chain_blocks]u16 = @splat(0),
    hashes: [max_chain_blocks]c.Hash = @splat(c.zero),
    work: [max_chain_blocks]u256 = @splat(0),

    has_fork: bool = false,
    fork_base: u32 = 0,
    fork_len: u32 = 0,
    fork_work: u256 = 0,
    fork_lease: branch.Lease = undefined,
    fork_blocks: [max_fork_blocks][max_block_bytes]u8 = undefined,
    fork_lens: [max_fork_blocks]u16 = @splat(0),
    fork_hashes: [max_fork_blocks]c.Hash = @splat(c.zero),
    stale_lease: ?branch.Lease = null,

    fn reset(self: *Oracle, modern: bool) void {
        const genesis = block.genesis(.regtest);
        const parsed = block.Parsed.parse(genesis, .regtest) catch unreachable;
        const g_work = block_work(&parsed);
        assert(genesis.len <= max_block_bytes);
        assert(g_work > 0);
        self.modern = modern;
        self.height = 0;
        @memcpy(self.blocks[0][0..genesis.len], genesis);
        self.lens[0] = @intCast(genesis.len);
        self.hashes[0] = parsed.header.hash;
        self.work[0] = g_work;
        self.has_fork = false;
        self.fork_base = 0;
        self.fork_len = 0;
        self.fork_work = 0;
        self.stale_lease = null;
    }

    fn tip_hash(self: *const Oracle) c.Hash {
        assert(self.height < max_chain_blocks);
        assert(self.lens[self.height] > 0);
        return self.hashes[self.height];
    }

    fn active_work(self: *const Oracle) u256 {
        assert(self.height < max_chain_blocks);
        assert(self.work[self.height] > 0);
        return self.work[self.height];
    }

    fn block_slice(self: *const Oracle, height: u32) []const u8 {
        assert(height <= self.height);
        assert(self.lens[height] <= max_block_bytes);
        return self.blocks[height][0..self.lens[height]];
    }

    fn push_canonical(self: *Oracle, raw: []const u8, parsed: *const block.Parsed) void {
        assert(self.height + 1 < max_chain_blocks);
        assert(raw.len <= max_block_bytes);
        const next_h = self.height + 1;
        @memcpy(self.blocks[next_h][0..raw.len], raw);
        self.lens[next_h] = @intCast(raw.len);
        self.hashes[next_h] = parsed.header.hash;
        self.work[next_h] = self.work[self.height] + block_work(parsed);
        self.height = next_h;
    }

    fn push_fork_block(self: *Oracle, raw: []const u8, parsed: *const block.Parsed) void {
        assert(self.has_fork);
        assert(self.fork_len < max_fork_blocks);
        assert(raw.len <= max_block_bytes);
        const idx = self.fork_len;
        @memcpy(self.fork_blocks[idx][0..raw.len], raw);
        self.fork_lens[idx] = @intCast(raw.len);
        self.fork_hashes[idx] = parsed.header.hash;
        self.fork_work += block_work(parsed);
        self.fork_len += 1;
    }

    fn commit_fork(self: *Oracle) void {
        assert(self.has_fork and self.fork_len > 0);
        assert(self.fork_base + self.fork_len < max_chain_blocks);
        self.height = self.fork_base;
        for (0..self.fork_len) |i| {
            const raw = self.fork_blocks[i][0..self.fork_lens[i]];
            const parsed = block.Parsed.parse(raw, .regtest) catch unreachable;
            self.push_canonical(raw, &parsed);
        }
        self.stale_lease = self.fork_lease;
        self.has_fork = false;
        self.fork_len = 0;
    }

    fn invalidate_fork(self: *Oracle) void {
        if (self.has_fork) {
            self.stale_lease = self.fork_lease;
            self.has_fork = false;
            self.fork_len = 0;
        }
        assert(!self.has_fork);
        assert(self.fork_len == 0);
    }
};

fn block_work(parsed: *const block.Parsed) u256 {
    const target = pow.decode_target(parsed.header.bits) catch unreachable;
    const w = pow.work(target);
    assert(target > 0);
    assert(w > 0);
    return w;
}

// =============================================================================
// Dual-Replica Stateful Runner
// =============================================================================

pub const Runner = struct {
    mem_a: StressedNode.Memory,
    mem_b: RefNode.Memory,
    staged_a: [disk_bytes]u8,
    durable_a: [disk_bytes]u8,
    staged_b: [disk_bytes]u8,
    durable_b: [disk_bytes]u8,
    store_a: journal.FaultStore,
    store_b: journal.FaultStore,
    node_a: StressedNode,
    node_b: RefNode,

    pool_mem: EmptyPoolMem,
    empty_pool: txpool.Pool,
    reg_work: regtest.Workspace,
    block_buf: [max_block_bytes]u8,
    ws_a: [stressed_limits.index.cells]u32,
    ws_b: [ref_limits.index.cells]u32,
    oracle: Oracle,

    fault: Fault = .none,
    session_counter: u64 = 1,
    last_digest: c.Hash = c.zero,
    trace_digest: c.Hash = c.zero,
    last_compare: ?state_compare.Report = null,
    telemetry: Telemetry = .{},
    prev_cells_a: u32 = stressed_limits.start_cells,

    fn next_session_id(self: *Runner) journal.JournalId {
        self.session_counter +%= 1;
        var id: journal.JournalId = @splat(0);
        std.mem.writeInt(u64, id[0..8], self.session_counter, .little);
        id[15] = 0x5a;
        assert(self.session_counter > 0);
        assert(id[15] == 0x5a);
        return id;
    }

    fn reset_case(self: *Runner, modern: bool) FailureClass {
        const node_a = &self.node_a;
        const node_b = &self.node_b;
        const store_a = &self.store_a;
        const store_b = &self.store_b;
        const oracle = &self.oracle;
        self.empty_pool = self.pool_mem.init();
        oracle.reset(modern);
        self.last_compare = null;
        self.last_digest = c.zero;
        store_a.* = journal.FaultStore.init(&self.staged_a, &self.durable_a);
        store_b.* = journal.FaultStore.init(&self.staged_b, &self.durable_b);

        const id_a = self.next_session_id();
        const id_b = self.next_session_id();
        node_a.open_profile(
            &self.mem_a,
            store_a,
            .regtest,
            id_a,
            fixed_now,
            modern,
        ) catch return .setup_error;
        node_b.open_profile(
            &self.mem_b,
            store_b,
            .regtest,
            id_b,
            fixed_now,
            modern,
        ) catch return .setup_error;
        self.prev_cells_a = @intCast(node_a.index.table.len);
        assert(self.prev_cells_a == stressed_limits.start_cells);
        assert(node_b.index.table.len == ref_limits.start_cells);
        return self.verify_replicas();
    }

    fn mine_next(self: *Runner, parent: *const ledger.State, tag: u64, nonce: u64) ?[]const u8 {
        assert(parent.chain.network == .regtest);
        const oracle = &self.oracle;
        const params: regtest.Params = .{ .nonce = nonce, .tag = tag };
        const pool = &self.empty_pool;
        const work = &self.reg_work;
        const raw = if (oracle.modern)
            regtest.modern_template(parent, params, pool, work, &self.block_buf)
        else
            regtest.template(parent, params, pool, work, &self.block_buf);
        const slice = raw catch return null;
        assert(slice.len > regtest.header_size and slice.len <= max_block_bytes);
        return slice;
    }

    fn sync_replica_b_from_genesis(self: *Runner) FailureClass {
        const oracle = &self.oracle;
        const node_b = &self.node_b;
        const store_b = &self.store_b;
        store_b.* = journal.FaultStore.init(&self.staged_b, &self.durable_b);
        const id_b = self.next_session_id();
        node_b.open_profile(
            &self.mem_b,
            store_b,
            .regtest,
            id_b,
            fixed_now,
            oracle.modern,
        ) catch return .setup_error;
        var h: u32 = 1;
        while (h <= oracle.height) : (h += 1) {
            const raw = oracle.block_slice(h);
            _ = node_b.accept(raw, fixed_now) catch return .accept_error;
        }
        assert(node_b.catalog.height == oracle.height);
        assert(node_b.index.table.len == ref_limits.start_cells);
        return .none;
    }

    fn note_resize(self: *Runner) void {
        const node_a = &self.node_a;
        const cur: u32 = @intCast(node_a.index.table.len);
        assert(cur >= stressed_limits.start_cells);
        assert(cur <= stressed_limits.index.cells);
        if (cur > self.prev_cells_a) self.telemetry.resizes_observed += 1;
        if (cur > self.telemetry.max_cells_observed) self.telemetry.max_cells_observed = cur;
        self.prev_cells_a = cur;
    }

    fn verify_replicas(self: *Runner) FailureClass {
        const oracle = &self.oracle;
        const node_a = &self.node_a;
        const node_b = &self.node_b;
        self.note_resize();
        if (node_a.catalog.height != oracle.height) return .oracle_height_mismatch;
        if (!std.mem.eql(u8, &node_a.catalog.tip(), &oracle.tip_hash())) {
            return .oracle_tip_mismatch;
        }
        if (node_a.head.chain.work != oracle.active_work()) {
            return .oracle_work_mismatch;
        }
        self.telemetry.invariant_checks += 2;
        _ = state_invariants.check(node_a) catch return .replica_a_invariant_failed;
        _ = state_invariants.check(node_b) catch return .replica_b_invariant_failed;

        self.telemetry.digest_checks += 1;
        const cmp = state_compare.compare(node_a, node_b, &self.ws_a, &self.ws_b) catch
            return .compare_mismatch;
        // compare already computed both canonical state digests.
        self.last_digest = cmp.left_digest;
        if (!cmp.equal) {
            self.last_compare = cmp;
            return .digest_divergence;
        }
        assert(std.mem.eql(u8, &cmp.left_digest, &cmp.right_digest));
        assert(cmp.left_height == oracle.height);
        return .none;
    }

    pub fn eval(self: *Runner, prog: *const Program) FailureClass {
        assert(prog.len >= 1 and prog.len <= max_ops);
        const init_err = self.reset_case(prog.modern);
        if (init_err != .none) return init_err;

        // Two histories can converge at one tip. Hash each operation and the
        // resulting committed state so replay compares the path as well.
        var trace = c.hash_init("ZakuraFrkSeq0001".*);
        trace.update(&.{@intFromBool(prog.modern)});
        var step: u32 = 0;
        while (step < prog.len) : (step += 1) {
            const op = prog.ops[step];
            const err = self.exec_op(op, step);
            if (err != .none) return err;
            trace.update(&.{ @intFromEnum(op.kind), op.arg, @intFromBool(op.flag) });
            var values: [8]u8 = undefined;
            std.mem.writeInt(u32, values[0..4], op.tag, .little);
            std.mem.writeInt(u32, values[4..8], op.nonce, .little);
            trace.update(&values);
            trace.update(&self.last_digest);
        }
        trace.final(&self.trace_digest);

        // Always confirm clean canonical replay from genesis matches Replica A at case end.
        const replay_err = self.sync_replica_b_from_genesis();
        if (replay_err != .none) return replay_err;
        const final_err = self.verify_replicas();
        assert(step == prog.len);
        return final_err;
    }

    fn exec_op(self: *Runner, op: Op, step: u32) FailureClass {
        const oracle = &self.oracle;
        assert(step < max_ops);
        assert(oracle.height < max_chain_blocks);
        return switch (op.kind) {
            .accept_next => self.op_accept(op, 1),
            .accept_burst => self.op_accept(op, 1 + @as(u32, op.arg % 4)),
            .open_fork => self.op_open_fork(op),
            .extend_fork => self.op_extend_fork(op),
            .try_select_fork => self.op_select_fork(op),
            .probe_stale_lease => self.op_probe_stale(op),
            .rollback => self.op_rollback(op),
            .restart => self.op_restart(op),
        };
    }

    fn op_accept(self: *Runner, op: Op, count: u32) FailureClass {
        const oracle = &self.oracle;
        const node_a = &self.node_a;
        const node_b = &self.node_b;
        assert(count >= 1 and count <= 4);
        var i: u32 = 0;
        while (i < count and oracle.height + 1 < max_chain_blocks) : (i += 1) {
            const tag: u64 = (@as(u64, op.tag) << 8) | i;
            const raw = self.mine_next(&node_a.head, tag, op.nonce) orelse
                return .accept_error;
            const parsed = block.Parsed.parse(raw, .regtest) catch return .accept_error;
            _ = node_a.accept(raw, fixed_now) catch return .accept_error;
            _ = node_b.accept(raw, fixed_now) catch return .accept_error;
            oracle.invalidate_fork();
            oracle.push_canonical(raw, &parsed);
            self.telemetry.blocks_accepted += 1;
        }
        if (self.fault == .corrupt_a_balance and oracle.height >= 2) {
            node_a.head.balances[0] += 1;
        } else if (self.fault == .corrupt_a_index_divergent and oracle.height >= 2) {
            node_b.rollback(oracle.height - 1, fixed_now) catch return .rollback_error;
        }
        assert(oracle.height < max_chain_blocks);
        return self.verify_replicas();
    }

    fn op_open_fork(self: *Runner, op: Op) FailureClass {
        const oracle = &self.oracle;
        const node_a = &self.node_a;
        if (oracle.height == 0) return .none;
        const span = oracle.height;
        const base: u32 = if (op.flag) 0 else @as(u32, op.arg) % span;
        assert(base < oracle.height);

        const hits_before = node_a.fork_cache_hits;
        const replays_before = node_a.fork_replays;
        const digest_before = self.last_digest;

        oracle.invalidate_fork();
        const lease = node_a.open_fork(base, fixed_now) catch return .fork_open_error;
        self.telemetry.forks_opened += 1;
        if (node_a.fork_cache_hits > hits_before) self.telemetry.undo_hits += 1;
        if (node_a.fork_replays > replays_before) self.telemetry.undo_misses += 1;

        oracle.has_fork = true;
        oracle.fork_base = base;
        oracle.fork_len = 0;
        oracle.fork_work = oracle.work[base];
        oracle.fork_lease = lease;

        const err = self.verify_replicas();
        if (err != .none) return err;
        if (!std.mem.eql(u8, &self.last_digest, &digest_before)) return .digest_divergence;
        assert(oracle.has_fork);
        return .none;
    }

    fn op_extend_fork(self: *Runner, op: Op) FailureClass {
        const oracle = &self.oracle;
        const node_a = &self.node_a;
        if (!oracle.has_fork) return .none;
        if (self.fault == .class_slide_guard and op.flag and oracle.fork_len == 0) {
            return .injected_bug_b;
        }
        if (oracle.fork_len == 0 and op.flag) {
            const same = oracle.block_slice(oracle.fork_base + 1);
            if (node_a.extend_fork(oracle.fork_lease, same, fixed_now)) |_| {
                return .same_chain_accepted;
            } else |err| {
                if (err != error.SameChain) return .fork_extend_error;
                self.telemetry.same_chain_refused += 1;
            }
        }
        const count: u32 = 1 + @as(u32, op.arg % 3);
        const digest_before = self.last_digest;
        var i: u32 = 0;
        while (i < count and oracle.fork_len < max_fork_blocks and
            oracle.fork_base + oracle.fork_len + 1 < max_chain_blocks) : (i += 1)
        {
            const fork = node_a.candidate(oracle.fork_lease) catch
                return .fork_extend_error;
            const tag: u64 = 0x8000_0000_0000_0000 | (@as(u64, op.tag) << 8) | oracle.fork_len;
            const raw = self.mine_next(&fork.head, tag, op.nonce ^ 0x55aa) orelse
                return .fork_extend_error;
            const parsed = block.Parsed.parse(raw, .regtest) catch return .fork_extend_error;
            node_a.extend_fork(oracle.fork_lease, raw, fixed_now) catch
                return .fork_extend_error;
            oracle.push_fork_block(raw, &parsed);
        }
        const err = self.verify_replicas();
        if (err != .none) return err;
        if (!std.mem.eql(u8, &self.last_digest, &digest_before)) return .digest_divergence;
        assert(oracle.fork_len <= max_fork_blocks);
        return .none;
    }

    fn op_select_fork(self: *Runner, op: Op) FailureClass {
        const oracle = &self.oracle;
        const node_a = &self.node_a;
        if (!oracle.has_fork or oracle.fork_len == 0) return .none;
        const lease = oracle.fork_lease;
        const heavier = oracle.fork_work > oracle.active_work();
        if (!heavier) {
            if (node_a.select_fork(lease)) |_| {
                return .insufficient_work_accepted;
            } else |err| {
                if (err != error.InsufficientWork) return .select_fork_error;
                self.telemetry.equal_work_refused += 1;
                return self.verify_replicas();
            }
        }
        if (self.fault == .shrink_on_switch or self.fault == .class_slide_guard) {
            return .injected_bug_a;
        }
        if (op.flag) return self.op_fault_replace(lease, op.arg % 3);

        const expected_removed = oracle.height - oracle.fork_base;
        const removed = node_a.select_fork(lease) catch return .select_fork_error;
        if (removed != expected_removed) return .select_removed_mismatch;
        self.telemetry.heavier_switches += 1;

        // Immediately re-using the spent lease must fail closed with StaleLease.
        if (node_a.select_fork(lease)) |_| {
            return .stale_lease_accepted;
        } else |err| {
            if (err != error.StaleLease) return .select_fork_error;
            self.telemetry.stale_leases_refused += 1;
        }

        oracle.commit_fork();
        const replay_err = self.sync_replica_b_from_genesis();
        if (replay_err != .none) return replay_err;
        assert(node_a.catalog.height == oracle.height);
        return self.verify_replicas();
    }

    fn op_fault_replace(self: *Runner, lease: branch.Lease, sync_stage: u8) FailureClass {
        const oracle = &self.oracle;
        const node_a = &self.node_a;
        const store_a = &self.store_a;
        assert(sync_stage <= 2);
        store_a.fail_sync_countdown = sync_stage;
        if (node_a.select_fork(lease)) |_| {
            store_a.clear_faults();
            return .fault_replace_not_rejected;
        } else |err| {
            if (err != error.IoError) {
                store_a.clear_faults();
                return .fault_replace_not_rejected;
            }
        }
        // Node must be stopped and refuse mutations until reopened.
        if (node_a.select_fork(lease)) |_| {
            return .fault_recovery_error;
        } else |err| {
            if (err != error.RecoveryRequired) return .fault_recovery_error;
        }
        store_a.crash_drop_unflushed();
        store_a.clear_faults();
        const sid = self.next_session_id();
        node_a.open_profile(
            &self.mem_a,
            store_a,
            .regtest,
            sid,
            fixed_now,
            oracle.modern,
        ) catch return .fault_recovery_error;
        self.prev_cells_a = @intCast(node_a.index.table.len);
        oracle.invalidate_fork();
        self.telemetry.replace_faults_recovered += 1;
        assert(!node_a.stopped);
        return self.verify_replicas();
    }

    fn op_probe_stale(self: *Runner, op: Op) FailureClass {
        const oracle = &self.oracle;
        const node_a = &self.node_a;
        const stale = oracle.stale_lease orelse return .none;
        const digest_before = self.last_digest;
        if (op.flag) {
            const raw = oracle.block_slice(oracle.height);
            if (node_a.extend_fork(stale, raw, fixed_now)) |_| {
                return .stale_lease_accepted;
            } else |err| {
                if (err != error.StaleLease and err != error.StaleParent) return .select_fork_error;
            }
        } else {
            if (node_a.select_fork(stale)) |_| {
                return .stale_lease_accepted;
            } else |err| {
                if (err != error.StaleLease and err != error.StaleParent) return .select_fork_error;
            }
        }
        self.telemetry.stale_leases_refused += 1;
        const err = self.verify_replicas();
        if (err != .none) return err;
        if (!std.mem.eql(u8, &self.last_digest, &digest_before)) return .digest_divergence;
        assert(oracle.stale_lease != null);
        return .none;
    }

    fn op_rollback(self: *Runner, op: Op) FailureClass {
        const oracle = &self.oracle;
        const node_a = &self.node_a;
        if (oracle.height == 0) return .none;
        const target: u32 = @as(u32, op.arg) % oracle.height;
        assert(target < oracle.height);
        node_a.rollback(target, fixed_now) catch return .rollback_error;
        self.prev_cells_a = @intCast(node_a.index.table.len);
        oracle.invalidate_fork();
        oracle.height = target;
        self.telemetry.rollbacks += 1;
        const replay_err = self.sync_replica_b_from_genesis();
        if (replay_err != .none) return replay_err;
        assert(node_a.catalog.height == target);
        return self.verify_replicas();
    }

    fn op_restart(self: *Runner, op: Op) FailureClass {
        const oracle = &self.oracle;
        const node_a = &self.node_a;
        const store_a = &self.store_a;
        if (op.flag) store_a.crash_drop_unflushed();
        const sid = self.next_session_id();
        node_a.open_profile(
            &self.mem_a,
            store_a,
            .regtest,
            sid,
            fixed_now,
            oracle.modern,
        ) catch return .restart_error;
        self.prev_cells_a = @intCast(node_a.index.table.len);
        oracle.invalidate_fork();
        self.telemetry.restarts += 1;
        assert(!node_a.stopped);
        return self.verify_replicas();
    }
};

// =============================================================================
// Deterministic Program Generator & Public Runners
// =============================================================================

pub fn generate(case_seed: u64) Program {
    var rng = Random{ .state = case_seed ^ 0x9e37_79b9_7f4a_7c15 };
    const span = max_ops - min_ops + 1;
    const len: u32 = min_ops + rng.below(span);
    const modern = (case_seed & 1) == 1;
    var prog = Program{ .modern = modern, .len = len };
    var has_fork = false;
    var height: u32 = 0;

    for (0..len) |i| {
        const op = next_op(&rng, &height, &has_fork, @intCast(i));
        prog.ops[i] = op;
    }
    assert(prog.len >= min_ops and prog.len <= max_ops);
    assert(prog.modern == ((case_seed & 1) == 1));
    return prog;
}

fn next_op(rng: *Random, height: *u32, has_fork: *bool, idx: u32) Op {
    assert(idx < max_ops);
    const roll = rng.below(100);
    const tag: u32 = 1 + rng.below(10_000);
    const nonce: u32 = rng.below(10_000);
    const arg: u8 = @intCast(rng.below(32));
    if (height.* == 0) {
        height.* += 1 + (arg % 4);
        return .{ .kind = .accept_burst, .arg = arg, .tag = tag, .nonce = nonce };
    }
    if (!has_fork.*) {
        if (roll < 22) {
            height.* += 1;
            return .{ .kind = .accept_next, .arg = arg, .tag = tag, .nonce = nonce };
        }
        if (roll < 38) {
            height.* += 1 + (arg % 4);
            return .{ .kind = .accept_burst, .arg = arg, .tag = tag, .nonce = nonce };
        }
        if (roll < 72) {
            has_fork.* = true;
            return .{ .kind = .open_fork, .arg = arg, .tag = tag, .flag = rng.below(5) == 0 };
        }
        if (roll < 82) {
            return .{ .kind = .probe_stale_lease, .arg = arg, .flag = rng.below(2) == 0 };
        }
        if (roll < 92) {
            if (height.* > 0) height.* = arg % height.*;
            return .{ .kind = .rollback, .arg = arg };
        }
        return .{ .kind = .restart, .flag = rng.below(2) == 0 };
    }
    assert(has_fork.*);
    if (roll < 42) {
        const flag = rng.below(4) == 0;
        return .{ .kind = .extend_fork, .arg = arg, .tag = tag, .nonce = nonce, .flag = flag };
    }
    if (roll < 74) {
        const inject_fault = rng.below(5) == 0;
        if (inject_fault) has_fork.* = false;
        return .{ .kind = .try_select_fork, .arg = arg, .flag = inject_fault };
    }
    if (roll < 84) {
        has_fork.* = false;
        height.* += 1;
        return .{ .kind = .accept_next, .arg = arg, .tag = tag, .nonce = nonce };
    }
    if (roll < 92) {
        return .{ .kind = .probe_stale_lease, .arg = arg, .flag = rng.below(2) == 0 };
    }
    has_fork.* = false;
    return .{ .kind = .open_fork, .arg = arg, .tag = tag, .flag = rng.below(4) == 0 };
}

/// Runs `cases` independent deterministic fork-selection & recovery cases from `seed`.
/// Each case uses `case_seed = seed +% i`, so `run(alloc, failure.seed, 1, &f)` reproduces
/// the exact failing case and shrunk counterexample.
pub fn run(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
) Error!Report {
    var telemetry: Telemetry = .{};
    const report = try run_detailed(allocator, seed, cases, failure, .none, &telemetry);
    assert(telemetry.regtest_cases + telemetry.modern_cases == cases);
    assert(telemetry.invariant_checks == telemetry.digest_checks * 2);
    return report;
}

pub fn run_with_fault(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
    fault: Fault,
) Error!Report {
    var telemetry: Telemetry = .{};
    const report = try run_detailed(allocator, seed, cases, failure, fault, &telemetry);
    assert(report.steps >= @as(u64, cases) * min_ops);
    assert(report.steps <= @as(u64, cases) * max_ops);
    return report;
}

pub fn run_detailed(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
    fault: Fault,
    telemetry: *Telemetry,
) Error!Report {
    if (cases == 0 or cases > max_cases) return error.InvalidCaseCount;
    failure.* = .{};
    telemetry.* = .{};
    const runner = try allocator.create(Runner);
    defer allocator.destroy(runner);
    runner.fault = fault;
    runner.session_counter = 1;
    runner.telemetry = .{};

    var hasher = c.hash_init("ZakuraFrkRun0001".*);
    var total_steps: u64 = 0;
    var i: u32 = 0;
    while (i < cases) : (i += 1) {
        const case_seed = seed +% i;
        var prog = generate(case_seed);
        if (prog.modern) {
            runner.telemetry.modern_cases += 1;
        } else {
            runner.telemetry.regtest_cases += 1;
        }
        const class = runner.eval(&prog);
        if (class != .none) {
            const shrunk = shrink_program(runner, &prog, class, default_shrink_budget);
            var sum_buf: [200]u8 = undefined;
            const cmp_ptr: ?*const state_compare.Report =
                if (runner.last_compare) |*rep| rep else null;
            const summary = prog.format_summary(cmp_ptr, &sum_buf);
            failure.* = .{
                .seed = case_seed,
                .steps = shrunk.original_steps,
                .minimized = shrunk.minimized_steps,
                .class = shrunk.class,
                .case_index = i,
                .shrink_rounds = shrunk.evals,
                .modern = prog.modern,
            };
            failure.set_detail(summary);
            telemetry.* = runner.telemetry;
            return error.PropertyFailed;
        }
        total_steps += prog.len;
        var seed_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &seed_le, case_seed, .little);
        hasher.update(&seed_le);
        hasher.update(&runner.trace_digest);
        hasher.update(&runner.last_digest);
    }
    assert(i == cases);
    assert(total_steps >= cases);
    telemetry.* = runner.telemetry;
    var out_digest: [32]u8 = undefined;
    hasher.final(&out_digest);
    return .{
        .seed = seed,
        .cases = cases,
        .steps = total_steps,
        .digest = out_digest,
    };
}

comptime {
    if (@import("builtin").is_test) _ = @import("fork_test.zig");
}
