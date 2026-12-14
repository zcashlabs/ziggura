//! Deterministic powercut and crash-consistency property test harness for `node.Trial`
//! and `journal.FaultStore`.
//!
//! Drives real `node.open`, `node.accept`, and `node.rollback` across pre-mined regtest
//! blocks 0..6 while injecting partial/torn writes, ENOSPC, sync failures, read failures,
//! truncate failures, short reads/writes, unflushed-drop crashes, and reordered-sector
//! durability crashes. Precisely distinguishes acknowledged durability from genuinely
//! uncertain durability, and validates every live transition and restart against an
//! independent chain/UTXO/pool/history/reserve accounting oracle.
//!
//! Provenance & licenses:
//!   - PRNG schedule uses `seed.Random` (SplitMix64, Steele et al. 2014, public domain / CC0).
//!   - Regtest blocks `src/testdata/regtest/regtest-0.bin`..`regtest-6.bin` and runtime test
//!     fixture
//!     `fixtures/nu7.zref` (loaded via `reference.zig` in tests only) are local project vectors.
//!   - Original clean-room Zig implementation for `ziggura`. Zero sockets or global state.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;
const digest = @import("../chain/root.zig").digest;
const block = @import("../consensus/root.zig").block;
const history = @import("../consensus/root.zig").history;
const idx = @import("../state/root.zig").index;
const funding = @import("../consensus/root.zig").funding;
const pools = @import("../state/root.zig").pools;
const journal = @import("../storage/root.zig").journal;
const node = @import("../node/root.zig").host;
const seed_mod = @import("../common/root.zig").seed;

pub const steps_max: u32 = 2048;
pub const regtest_height_max: u32 = 6;
const regtest_count: u32 = regtest_height_max + 1;
const max_outputs_per_block: u32 = 8;
const valid_now: u64 = std.math.maxInt(u32);
const personal_digest: [16]u8 = "ZakuraPwrCut0001".*;

const regtest_blocks = [regtest_count][]const u8{
    @embedFile("../testdata/regtest/regtest-0.bin"),
    @embedFile("../testdata/regtest/regtest-1.bin"),
    @embedFile("../testdata/regtest/regtest-2.bin"),
    @embedFile("../testdata/regtest/regtest-3.bin"),
    @embedFile("../testdata/regtest/regtest-4.bin"),
    @embedFile("../testdata/regtest/regtest-5.bin"),
    @embedFile("../testdata/regtest/regtest-6.bin"),
};

pub const Error = node.Error || std.mem.Allocator.Error || error{
    BadStepCount,
    BufferTooSmall,
    OracleMismatch,
    UnexpectedSuccess,
    ExpectedStopped,
    DisallowedRecoveryHeight,
    GenerationRegressed,
    UnexpectedDiskWrite,
};

/// Deterministic counts and rolling outcome digest returned by `run`.
pub const Stats = struct {
    steps: u32 = 0,
    restarts: u32 = 0,
    accepted: u32 = 0,
    rollbacks: u32 = 0,
    rejected_invalid: u32 = 0,
    faults_injected: u32 = 0,
    write_faults: u32 = 0,
    enospc_faults: u32 = 0,
    sync_faults: u32 = 0,
    read_faults: u32 = 0,
    reordered_crashes: u32 = 0,
    drop_crashes: u32 = 0,
    short_io_steps: u32 = 0,
    uncertain_committed: u32 = 0,
    uncertain_rolled_back: u32 = 0,
    recovered_tail_events: u32 = 0,
    final_height: u32 = 0,
    final_generation: u64 = 0,
    digest: c.Hash = c.zero,
};

comptime {
    assert(steps_max >= 512);
    assert(regtest_blocks.len == 7);
    assert(journal.sector_bytes == 512);
    assert(journal.records_start_offset == 8192);
    assert(@sizeOf(Stats) > 0);
}

/// Computes the bounded backing buffer size required by `FaultStore` for `steps` operations.
pub fn disk_bytes_for(steps: u32) u32 {
    assert(steps <= steps_max);
    // Superblock (8 KiB) + genesis (1 KiB) + at most one 1 KiB record per step + slack.
    const raw: u32 = @intCast(journal.records_start_offset + 4096 + (steps + 16) * 1024);
    const rem = raw % journal.superblock_slot_bytes;
    const aligned = if (rem == 0) raw else raw + (journal.superblock_slot_bytes - rem);
    assert(aligned >= 16 * 1024);
    assert(aligned % journal.sector_bytes == 0);
    return aligned;
}

/// Runs a deterministic powercut simulation using startup-only page allocations.
pub fn run(seed: u64, steps: u32) Error!Stats {
    if (steps == 0 or steps > steps_max) return error.BadStepCount;
    const disk_len = disk_bytes_for(steps);
    assert(disk_len % journal.sector_bytes == 0);

    const allocator = std.heap.page_allocator;
    const mem = try allocator.create(node.Trial.Memory);
    defer allocator.destroy(mem);

    const staged = try allocator.alloc(u8, disk_len);
    defer allocator.free(staged);

    const durable = try allocator.alloc(u8, disk_len);
    defer allocator.free(durable);

    const stats = try run_with_memory(mem, staged, durable, seed, steps);
    assert(stats.steps == steps);
    return stats;
}

/// Runs a deterministic powercut simulation over caller-supplied startup memory (zero heap).
pub fn run_with_memory(
    memory: *node.Trial.Memory,
    staged: []u8,
    durable: []u8,
    seed: u64,
    steps: u32,
) Error!Stats {
    if (steps == 0 or steps > steps_max) return error.BadStepCount;
    const min_disk = disk_bytes_for(steps);
    if (staged.len != durable.len or staged.len < min_disk) return error.BufferTooSmall;
    if (staged.len % journal.sector_bytes != 0) return error.BufferTooSmall;

    var env_storage: Harness = undefined;
    const env = &env_storage;
    try env.init(memory, staged, durable, seed);
    for (0..steps) |step_idx| {
        try env.step(@intCast(step_idx));
    }

    // Final powercut restart verification after all steps complete.
    env.disk.clear_faults();
    env.disk.crash_drop_unflushed();
    env.stats.drop_crashes += 1;
    try env.reopen_and_verify(env.ack_height, null, env.ack_gen, false);

    env.stats.steps = steps;
    env.stats.final_height = env.ack_height;
    env.stats.final_generation = env.ack_gen;
    assert(env.stats.steps == steps);
    assert(env.stats.final_height <= regtest_height_max);
    return env.stats;
}

const CoinExpectation = struct {
    txid: c.Hash = c.zero,
    index: u32 = 0,
    amount: i64 = 0,
    script: []const u8 = &.{},
};

const HeightState = struct {
    height: u32,
    raw: []const u8,
    hash: c.Hash,
    parent: c.Hash,
    balances: pools.Balances,
    roots: pools.Roots,
    history_root: ?c.Hash,
    history_leaves: u32,
    reserve: ?funding.ReserveState,
    live_entries: u32,
    coin_count: u32,
    coins: [max_outputs_per_block]CoinExpectation,
};

/// Independent reference accounting oracle built directly from raw regtest-0..6 bytes.
const Oracle = struct {
    states: [regtest_count]HeightState,

    fn init() Error!Oracle {
        var oracle: Oracle = undefined;
        const empty_trees = pools.Trees.init();
        var hist_tree = history.Tree.init(.v1, history.BranchId.heartwood);

        const gen_raw = regtest_blocks[0];
        const gen_parsed = try block.Parsed.parse(gen_raw, .regtest);
        if (!std.mem.eql(u8, &gen_parsed.header.parent, &c.zero)) return error.OracleMismatch;

        oracle.states[0] = .{
            .height = 0,
            .raw = gen_raw,
            .hash = gen_parsed.header.hash,
            .parent = c.zero,
            .balances = @splat(0),
            .roots = empty_trees.roots,
            .history_root = null,
            .history_leaves = 0,
            .reserve = null,
            .live_entries = 3,
            .coin_count = 0,
            .coins = @splat(.{}),
        };

        for (1..regtest_count) |h| {
            oracle.states[h] = try build_height_state(
                @intCast(h),
                &oracle.states[h - 1],
                &hist_tree,
                empty_trees.roots,
            );
        }
        assert(oracle.states[0].height == 0);
        assert(oracle.states[regtest_height_max].height == regtest_height_max);
        return oracle;
    }

    fn verify_node(
        self: *const Oracle,
        host: *const node.Trial,
        height: u32,
        expected_id: journal.JournalId,
    ) Error!void {
        assert(height <= regtest_height_max);
        const want = &self.states[height];
        if (host.stopped or host.log.is_poisoned()) return error.OracleMismatch;
        if (!std.mem.eql(u8, &host.log.journal_id(), &expected_id)) return error.OracleMismatch;

        const log_tip = host.log.tip();
        if (!log_tip.has_genesis or log_tip.height != height) return error.OracleMismatch;
        if (!std.mem.eql(u8, &log_tip.hash, &want.hash)) return error.OracleMismatch;
        if (host.catalog.height != height) return error.OracleMismatch;
        if (!std.mem.eql(u8, &host.catalog.tip(), &want.hash)) return error.OracleMismatch;
        if (host.head.chain.height != height) return error.OracleMismatch;
        if (!std.mem.eql(u8, &host.head.chain.tip, &want.hash)) return error.OracleMismatch;
        if (host.index.state == .preparing) return error.OracleMismatch;
        if (!std.mem.eql(u8, &host.index.stamp.tip, &want.hash)) return error.OracleMismatch;

        try self.verify_accounting(host, want);
        try self.verify_catalog_and_coins(host, height);
    }

    fn verify_accounting(
        self: *const Oracle,
        host: *const node.Trial,
        want: *const HeightState,
    ) Error!void {
        assert(want.height <= regtest_height_max);
        assert(self.states[want.height].height == want.height);
        if (!std.mem.eql(i64, &host.head.balances, &want.balances)) return error.OracleMismatch;
        for (0..3) |i| {
            if (!std.mem.eql(u8, &host.head.notes.roots[i], &want.roots[i])) {
                return error.OracleMismatch;
            }
        }
        if (host.head.tree.leaf_count != want.history_leaves) return error.OracleMismatch;
        if (!opt_hash_eql(host.head.tree.root(), want.history_root)) return error.OracleMismatch;
        if (!opt_reserve_eql(host.head.reserve, want.reserve)) return error.OracleMismatch;
        if (host.index.live != want.live_entries) return error.OracleMismatch;
    }

    fn verify_catalog_and_coins(
        self: *const Oracle,
        host: *const node.Trial,
        height: u32,
    ) Error!void {
        assert(height <= regtest_height_max);
        for (0..regtest_count) |k_usize| {
            const k: u32 = @intCast(k_usize);
            const st = &self.states[k];
            if (k <= height) {
                const raw = host.catalog.at(k) catch return error.OracleMismatch;
                if (!std.mem.eql(u8, raw, st.raw)) return error.OracleMismatch;
                if (host.catalog.height_of(st.hash) != k) return error.OracleMismatch;
                try verify_block_coins_present(&host.index, st);
            } else {
                if (host.catalog.at(k)) |_| return error.OracleMismatch else |err| {
                    if (err != error.UnknownHeight) return error.OracleMismatch;
                }
                if (host.catalog.height_of(st.hash) != null) return error.OracleMismatch;
                try verify_block_coins_absent(&host.index, st);
            }
        }
        assert(host.catalog.height == height);
    }
};

fn build_height_state(
    height: u32,
    prev: *const HeightState,
    hist_tree: *history.Tree,
    empty_roots: pools.Roots,
) Error!HeightState {
    assert(height >= 1 and height <= regtest_height_max);
    const raw = regtest_blocks[height];
    const parsed = try block.Parsed.parse(raw, .regtest);
    if (!std.mem.eql(u8, &parsed.header.parent, &prev.hash)) return error.OracleMismatch;
    if (parsed.count != 1) return error.OracleMismatch;

    const report = try parsed.inspect(.{ .network = .regtest, .height = height });
    var tx_reader = try c.Reader.init(parsed.transactions);
    const coinbase = try tx.Tx.read(&tx_reader);
    if (!coinbase.is_coinbase() or tx_reader.left() != 0) return error.OracleMismatch;
    if (coinbase.output_count > max_outputs_per_block) return error.OracleMismatch;

    const cb_txid = digest.ids(&coinbase).txid;
    var coins: [max_outputs_per_block]CoinExpectation = @splat(.{});
    var out_reader = try c.Reader.init(coinbase.outputs);
    var cb_value: i64 = 0;
    for (0..coinbase.output_count) |n| {
        const output = try tx.Output.read(&out_reader);
        coins[n] = .{
            .txid = cb_txid,
            .index = @intCast(n),
            .amount = output.value,
            .script = output.script,
        };
        cb_value += output.value;
    }

    var delta: pools.Delta = .{};
    delta.account(&coinbase, 0);
    const payout = try funding.validate_coinbase(.regtest, height, &coinbase, 0, prev.reserve);
    const balances = try delta.apply(prev.balances, &payout);
    if (balances[0] != prev.balances[0] + cb_value) return error.OracleMismatch;

    const active = rules.epoch(.regtest, height);
    try pools.commit(hist_tree, active, height, &parsed.header, &report, empty_roots);
    assert(hist_tree.leaf_count == height);
    return .{
        .height = height,
        .raw = raw,
        .hash = parsed.header.hash,
        .parent = parsed.header.parent,
        .balances = balances,
        .roots = empty_roots,
        .history_root = hist_tree.root(),
        .history_leaves = hist_tree.leaf_count,
        .reserve = payout.reserve.next,
        .live_entries = prev.live_entries + coinbase.output_count,
        .coin_count = coinbase.output_count,
        .coins = coins,
    };
}

fn verify_block_coins_present(index: *const idx.Index, st: *const HeightState) Error!void {
    assert(st.coin_count <= max_outputs_per_block);
    for (st.coins[0..st.coin_count]) |coin| {
        const key = idx.outpoint(coin.txid, coin.index);
        const actual = index.lookup(key, false) catch return error.OracleMismatch;
        if (actual.amount != coin.amount or actual.height != st.height) return error.OracleMismatch;
        if (!actual.coinbase) return error.OracleMismatch;
        if (!std.mem.eql(u8, actual.script, coin.script)) return error.OracleMismatch;
    }
    assert(st.height <= regtest_height_max);
}

fn verify_block_coins_absent(index: *const idx.Index, st: *const HeightState) Error!void {
    assert(st.coin_count <= max_outputs_per_block);
    for (st.coins[0..st.coin_count]) |coin| {
        const key = idx.outpoint(coin.txid, coin.index);
        if (index.lookup(key, false)) |_| return error.OracleMismatch else |err| {
            if (err != error.MissingCoin) return error.OracleMismatch;
        }
    }
    assert(st.height <= regtest_height_max);
}

fn opt_hash_eql(a: ?c.Hash, b: ?c.Hash) bool {
    comptime assert(@sizeOf(c.Hash) == 32);
    const av = a orelse return b == null;
    const bv = b orelse return false;
    assert(av.len == bv.len);
    return std.mem.eql(u8, &av, &bv);
}

fn opt_reserve_eql(a: ?funding.ReserveState, b: ?funding.ReserveState) bool {
    comptime assert(@sizeOf(funding.ReserveState) > 0);
    const av = a orelse return b == null;
    const bv = b orelse return false;
    assert(@TypeOf(av) == @TypeOf(bv));
    return std.meta.eql(av, bv);
}

fn std_random_from(rng: *seed_mod.Random) std.Random {
    comptime assert(@sizeOf(seed_mod.Random) == 8);
    const out = std.Random.init(rng, seed_mod.Random.fill);
    assert(out.ptr == @as(*anyopaque, @ptrCast(rng)));
    return out;
}

const FaultPlan = enum(u8) {
    none = 0,
    write_before_super = 1,
    write_super_body = 2,
    write_super_checksum = 3,
    enospc = 4,
    sync_record = 5,
    sync_super_drop = 6,
    sync_super_reorder = 7,
    read_fault = 8,
};

const Harness = struct {
    mem: *node.Trial.Memory,
    disk: journal.FaultStore,
    host: node.Trial,
    oracle: Oracle,
    rng: seed_mod.Random,
    id: journal.JournalId,
    ack_height: u32,
    ack_gen: u64,
    stats: Stats,

    fn init(
        self: *Harness,
        mem: *node.Trial.Memory,
        staged: []u8,
        durable: []u8,
        seed: u64,
    ) Error!void {
        assert(staged.len == durable.len);
        assert(staged.len % journal.sector_bytes == 0);

        self.* = .{
            .mem = mem,
            .disk = journal.FaultStore.init(staged, durable),
            .host = undefined,
            .oracle = try Oracle.init(),
            .rng = .{ .state = seed },
            .id = undefined,
            .ack_height = 0,
            .ack_gen = 1,
            .stats = .{},
        };
        self.rng.fill(&self.id);

        try self.host.open(self.mem, &self.disk, .regtest, self.id, valid_now);
        self.stats.restarts += 1;
        self.ack_height = 0;
        self.ack_gen = self.host.log.generation();
        try self.oracle.verify_node(&self.host, 0, self.id);
    }

    fn std_random(self: *Harness) std.Random {
        assert(self.ack_height <= regtest_height_max);
        assert(self.ack_gen >= 2);
        return std_random_from(&self.rng);
    }

    fn step(self: *Harness, step_idx: u32) Error!void {
        assert(!self.host.stopped);
        assert(self.ack_height <= regtest_height_max);

        self.disk.clear_faults();
        if (self.rng.below(4) == 0) {
            self.disk.partial_read_max = 1 + self.rng.below(127);
            self.disk.partial_write_max = 1 + self.rng.below(191);
            self.stats.short_io_steps += 1;
        }

        const roll = self.rng.below(100);
        if (roll < 12) {
            try self.step_invalid(step_idx);
        } else if (roll < 24) {
            try self.step_clean_restart(step_idx);
        } else if (self.ack_height == regtest_height_max or
            (self.ack_height > 0 and roll < 54))
        {
            try self.step_rollback(step_idx);
        } else {
            try self.step_accept(step_idx);
        }
    }

    fn step_invalid(self: *Harness, step_idx: u32) Error!void {
        assert(!self.host.stopped);
        const h = self.ack_height;
        const writes_before = self.disk.write_calls;
        const syncs_before = self.disk.sync_calls;

        const kind = self.rng.below(4);
        if (kind == 0 or h == regtest_height_max) {
            const bad_target = h + self.rng.below(3);
            if (self.host.rollback(bad_target, valid_now)) |_| {
                return error.UnexpectedSuccess;
            } else |err| {
                if (err != error.InvalidRollback) return err;
            }
        } else if (kind == 1) {
            const wrong_idx: u32 = if (h == 0) 2 else 0;
            if (self.host.accept(regtest_blocks[wrong_idx], valid_now)) |_| {
                return error.UnexpectedSuccess;
            } else |err| {
                if (err != error.WrongParent) return err;
            }
        } else if (kind == 2) {
            var bad: [322]u8 = undefined;
            @memcpy(&bad, regtest_blocks[h + 1]);
            bad[69] ^= 0x40;
            if (self.host.accept(&bad, valid_now)) |_| {
                return error.UnexpectedSuccess;
            } else |err| {
                if (err != error.WrongCommitment) return err;
            }
        } else {
            if (self.host.accept(regtest_blocks[h + 1], 0)) |_| {
                return error.UnexpectedSuccess;
            } else |err| {
                if (err != error.FutureBlock) return err;
            }
        }

        if (self.disk.write_calls != writes_before or self.disk.sync_calls != syncs_before) {
            return error.UnexpectedDiskWrite;
        }
        self.stats.rejected_invalid += 1;
        try self.oracle.verify_node(&self.host, h, self.id);
        self.fold_digest(step_idx, 1, 0, h);
    }

    fn step_clean_restart(self: *Harness, step_idx: u32) Error!void {
        assert(!self.host.stopped);
        assert(self.ack_height <= regtest_height_max);

        if (self.rng.below(2) == 0) {
            self.disk.crash_reordered(self.std_random());
            self.stats.reordered_crashes += 1;
        } else {
            self.disk.crash_drop_unflushed();
            self.stats.drop_crashes += 1;
        }
        const fail_open_once = self.rng.below(3) == 0;
        try self.reopen_and_verify(self.ack_height, null, self.ack_gen, fail_open_once);
        self.fold_digest(step_idx, 2, 0, self.ack_height);
    }

    fn step_accept(self: *Harness, step_idx: u32) Error!void {
        assert(self.ack_height < regtest_height_max);
        const prev_h = self.ack_height;
        const next_h = prev_h + 1;
        const raw = regtest_blocks[next_h];
        const rec_bytes = journal.record_total_bytes(@intCast(raw.len));

        const plan = self.arm_fault(rec_bytes, false);
        if (plan == .none) {
            _ = try self.host.accept(raw, valid_now);
            self.stats.accepted += 1;
            self.ack_height = next_h;
            self.ack_gen = self.host.log.generation();
            try self.oracle.verify_node(&self.host, next_h, self.id);
            self.fold_digest(step_idx, 3, 0, next_h);
            return;
        }

        if (self.host.accept(raw, valid_now)) |_| {
            return error.UnexpectedSuccess;
        } else |err| {
            if (err != error.IoError and err != error.NoSpace) return err;
        }

        try self.assert_stopped_at(prev_h);
        const uncertain = try self.crash_and_reopen_after_fault(plan, prev_h, next_h);
        self.fold_digest(step_idx, 4, @intFromEnum(plan), self.ack_height);
        assert(uncertain == (plan == .sync_super_reorder or plan == .write_super_checksum));
    }

    fn step_rollback(self: *Harness, step_idx: u32) Error!void {
        assert(self.ack_height > 0);
        const prev_h = self.ack_height;
        const target_h = self.rng.below(prev_h);
        const rec_bytes = journal.record_total_bytes(0);
        const writes_before = self.disk.write_calls;

        const host = &self.host;
        const plan = self.arm_fault(rec_bytes, true);
        if (plan == .none) {
            const gen_before = host.index.stamp.generation;
            try host.rollback(target_h, valid_now);
            if (host.index.stamp.generation <= gen_before) return error.OracleMismatch;
            self.stats.rollbacks += 1;
            self.ack_height = target_h;
            self.ack_gen = host.log.generation();
            try self.oracle.verify_node(host, target_h, self.id);
            self.fold_digest(step_idx, 5, 0, target_h);
            return;
        }

        if (host.rollback(target_h, valid_now)) |_| {
            // Read fault countdown may exceed actual read calls; then rollback cleanly succeeded.
            if (plan != .read_fault) return error.UnexpectedSuccess;
            self.stats.rollbacks += 1;
            self.ack_height = target_h;
            self.ack_gen = host.log.generation();
            try self.oracle.verify_node(host, target_h, self.id);
            self.fold_digest(step_idx, 5, @intFromEnum(plan), target_h);
            return;
        } else |err| {
            if (err != error.IoError and err != error.NoSpace) return err;
        }

        if (plan == .read_fault and !host.stopped) {
            if (self.disk.write_calls != writes_before) return error.UnexpectedDiskWrite;
            try self.oracle.verify_node(host, prev_h, self.id);
            self.fold_digest(step_idx, 6, @intFromEnum(plan), prev_h);
            return;
        }

        if (!host.stopped) return error.ExpectedStopped;
        _ = try self.crash_and_reopen_after_fault(plan, prev_h, target_h);
        self.fold_digest(step_idx, 6, @intFromEnum(plan), self.ack_height);
    }

    fn arm_fault(self: *Harness, rec_bytes: u32, allow_read: bool) FaultPlan {
        assert(rec_bytes >= journal.sector_bytes);
        assert(rec_bytes % journal.sector_bytes == 0);
        if (self.rng.below(100) >= 48) return .none;

        self.stats.faults_injected += 1;
        const choices: u32 = if (allow_read) 7 else 6;
        switch (self.rng.below(choices)) {
            0 => {
                self.disk.fail_write_after_bytes = self.rng.below(rec_bytes);
                self.disk.write_fault_error = error.IoError;
                self.stats.write_faults += 1;
                return .write_before_super;
            },
            1 => {
                const sb_cut = self.rng.below(journal.superblock_bytes);
                self.disk.fail_write_after_bytes = @as(u64, rec_bytes) + sb_cut;
                self.disk.write_fault_error = error.IoError;
                self.stats.write_faults += 1;
                // Cuts inside the final 32-byte checksum could coincide with old slot bytes.
                return if (sb_cut < 480) .write_super_body else .write_super_checksum;
            },
            2 => {
                const tail = self.host.log.committed_tail();
                self.disk.space_limit_bytes = tail + self.rng.below(rec_bytes);
                self.disk.partial_on_enospc = self.rng.below(2) == 0;
                self.stats.enospc_faults += 1;
                return .enospc;
            },
            3 => {
                self.disk.fail_sync_countdown = 0;
                self.stats.sync_faults += 1;
                return .sync_record;
            },
            4 => {
                self.disk.fail_sync_countdown = 1;
                self.stats.sync_faults += 1;
                return .sync_super_drop;
            },
            5 => {
                self.disk.fail_sync_countdown = 1;
                self.stats.sync_faults += 1;
                return .sync_super_reorder;
            },
            else => {
                self.disk.fail_read_countdown = self.rng.below(10);
                self.stats.read_faults += 1;
                return .read_fault;
            },
        }
    }

    fn assert_stopped_at(self: *Harness, expected_h: u32) Error!void {
        assert(expected_h <= regtest_height_max);
        assert(self.ack_height == expected_h);
        if (!self.host.stopped) return error.ExpectedStopped;
        if (self.host.catalog.height != expected_h) return error.OracleMismatch;
        if (self.host.head.chain.height != expected_h) return error.OracleMismatch;
        if (!std.mem.eql(u8, &self.host.index.stamp.tip, &self.oracle.states[expected_h].hash)) {
            return error.OracleMismatch;
        }
        if (self.host.accept(regtest_blocks[1], valid_now)) |_| {
            return error.UnexpectedSuccess;
        } else |err| {
            if (err != error.RecoveryRequired) return err;
        }
        if (self.host.rollback(0, valid_now)) |_| {
            return error.UnexpectedSuccess;
        } else |err| {
            if (err != error.RecoveryRequired) return err;
        }
    }

    fn crash_and_reopen_after_fault(
        self: *Harness,
        plan: FaultPlan,
        prev_h: u32,
        target_h: u32,
    ) Error!bool {
        assert(plan != .none);
        assert(prev_h <= regtest_height_max);
        const uncertain = (plan == .sync_super_reorder or plan == .write_super_checksum or
            plan == .read_fault);
        const max_gen = if (uncertain) self.ack_gen + 1 else self.ack_gen;

        switch (plan) {
            .sync_super_drop => {
                self.disk.crash_drop_unflushed();
                self.stats.drop_crashes += 1;
            },
            .sync_super_reorder, .sync_record, .read_fault => {
                self.disk.crash_reordered(self.std_random());
                self.stats.reordered_crashes += 1;
            },
            .write_before_super, .write_super_body, .write_super_checksum, .enospc => {
                if (self.rng.below(2) == 0) {
                    self.disk.crash_reordered(self.std_random());
                    self.stats.reordered_crashes += 1;
                } else {
                    // Flush exact torn staged bytes to media to stress exact-cut recovery.
                    self.disk.clear_faults();
                    try self.disk.sync();
                }
            },
            .none => unreachable,
        }

        const fail_open_once = self.rng.below(4) == 0;
        try self.reopen_and_verify(
            prev_h,
            if (uncertain) target_h else null,
            max_gen,
            fail_open_once,
        );
        if (uncertain) {
            if (self.ack_height == target_h) {
                self.stats.uncertain_committed += 1;
            } else {
                self.stats.uncertain_rolled_back += 1;
            }
        }
        return uncertain;
    }

    fn reopen_and_verify(
        self: *Harness,
        base_h: u32,
        alt_h: ?u32,
        max_gen: u64,
        fail_open_once: bool,
    ) Error!void {
        assert(base_h <= regtest_height_max);
        assert(max_gen >= self.ack_gen);

        if (fail_open_once) {
            self.disk.clear_faults();
            switch (self.rng.below(3)) {
                0 => self.disk.fail_read_countdown = self.rng.below(3),
                1 => self.disk.fail_truncate_next = true,
                else => self.disk.fail_sync_countdown = 0,
            }
            if (self.host.open(self.mem, &self.disk, .regtest, self.id, valid_now)) |_| {
                // Recovery may not truncate/sync if tail was already clean.
                self.stats.restarts += 1;
            } else |err| {
                if (err != error.IoError) return err;
                if (!self.host.stopped) return error.ExpectedStopped;
                self.disk.crash_reordered(self.std_random());
                self.stats.reordered_crashes += 1;
            }
        }

        if (self.host.stopped) {
            self.disk.clear_faults();
            if (self.rng.below(2) == 0) {
                self.disk.partial_read_max = 1 + self.rng.below(97);
                self.stats.short_io_steps += 1;
            }
            try self.host.open(self.mem, &self.disk, .regtest, self.id, valid_now);
            self.stats.restarts += 1;
        }
        self.disk.clear_faults();

        if (self.host.log.recovered_tail_bytes() > 0) self.stats.recovered_tail_events += 1;
        const actual_h = self.host.catalog.height;
        const allowed = (actual_h == base_h) or (alt_h != null and actual_h == alt_h.?);
        if (!allowed) return error.DisallowedRecoveryHeight;

        const actual_gen = self.host.log.generation();
        if (actual_gen < self.ack_gen) return error.GenerationRegressed;
        if (actual_gen > max_gen) return error.OracleMismatch;

        try self.oracle.verify_node(&self.host, actual_h, self.id);
        self.ack_height = actual_h;
        self.ack_gen = actual_gen;
    }

    fn fold_digest(self: *Harness, step_idx: u32, op: u8, fault: u8, height: u32) void {
        assert(height <= regtest_height_max);
        var buf: [30]u8 = undefined;
        std.mem.writeInt(u32, buf[0..4], step_idx, .little);
        buf[4] = op;
        buf[5] = fault;
        std.mem.writeInt(u32, buf[6..10], height, .little);
        std.mem.writeInt(u64, buf[10..18], self.ack_gen, .little);
        std.mem.writeInt(i64, buf[18..26], self.host.head.balances[0], .little);
        std.mem.writeInt(u32, buf[26..30], self.host.index.live, .little);
        const tip = self.host.catalog.tip();
        self.stats.digest = c.digest(&personal_digest, .{ &self.stats.digest, &buf, &tip });
        assert(!std.mem.eql(u8, &self.stats.digest, &c.zero));
    }
};

// ============================================================================
// Tests: Determinism, Targeted Powercuts, Negative Corruption & NU7 Fixture
// ============================================================================

test "powercut: deterministic run repeatability, distinct seeds and step bounds" {
    try std.testing.expectError(error.BadStepCount, run(1, 0));
    try std.testing.expectError(error.BadStepCount, run(1, steps_max + 1));

    const first = try run(0x5a61_6b75_7261_0001, 80);
    const second = try run(0x5a61_6b75_7261_0001, 80);
    try std.testing.expectEqualDeep(first, second);

    const other = try run(0x5a61_6b75_7261_0002, 80);
    try std.testing.expect(!std.mem.eql(u8, &first.digest, &other.digest));
    try std.testing.expect(first.accepted > 0);
    try std.testing.expect(first.rollbacks > 0);
    try std.testing.expect(first.faults_injected > 0);
    try std.testing.expect(first.restarts > 1);
}

test "powercut: multi-seed property suite hits all fault, crash and uncertain durability modes" {
    const alloc = std.testing.allocator;
    const steps: u32 = 100;
    const disk_len = disk_bytes_for(steps);

    const mem = try alloc.create(node.Trial.Memory);
    defer alloc.destroy(mem);
    const staged = try alloc.alloc(u8, disk_len);
    defer alloc.free(staged);
    const durable = try alloc.alloc(u8, disk_len);
    defer alloc.free(durable);

    var total: Stats = .{};
    for ([_]u64{ 0x101, 0x202, 0x303, 0x404 }) |seed| {
        const s = try run_with_memory(mem, staged, durable, seed, steps);
        total.steps += s.steps;
        total.restarts += s.restarts;
        total.accepted += s.accepted;
        total.rollbacks += s.rollbacks;
        total.rejected_invalid += s.rejected_invalid;
        total.write_faults += s.write_faults;
        total.enospc_faults += s.enospc_faults;
        total.sync_faults += s.sync_faults;
        total.read_faults += s.read_faults;
        total.reordered_crashes += s.reordered_crashes;
        total.drop_crashes += s.drop_crashes;
        total.short_io_steps += s.short_io_steps;
        total.uncertain_committed += s.uncertain_committed;
        total.uncertain_rolled_back += s.uncertain_rolled_back;
        total.recovered_tail_events += s.recovered_tail_events;
    }

    try std.testing.expectEqual(@as(u32, 400), total.steps);
    try std.testing.expect(total.accepted > 0);
    try std.testing.expect(total.rollbacks > 0);
    try std.testing.expect(total.rejected_invalid > 0);
    try std.testing.expect(total.write_faults > 0);
    try std.testing.expect(total.enospc_faults > 0);
    try std.testing.expect(total.sync_faults > 0);
    try std.testing.expect(total.read_faults > 0);
    try std.testing.expect(total.reordered_crashes > 0);
    try std.testing.expect(total.drop_crashes > 0);
    try std.testing.expect(total.short_io_steps > 0);
    try std.testing.expect(total.uncertain_committed > 0);
    try std.testing.expect(total.uncertain_rolled_back > 0);
    try std.testing.expect(total.recovered_tail_events > 0);
}

test "powercut: genesis append crash during open and interior corruption stop fail-closed" {
    const alloc = std.testing.allocator;
    const mem = try alloc.create(node.Trial.Memory);
    defer alloc.destroy(mem);

    var staged: [32 * 1024]u8 = undefined;
    var durable: [32 * 1024]u8 = undefined;
    var disk = journal.FaultStore.init(&staged, &durable);
    const id: journal.JournalId = "genesis-open-cut".*;
    const oracle = try Oracle.init();
    var host: node.Trial = undefined;

    // Fault during genesis append right after Journal.init synced Slot 0.
    disk.fail_sync_countdown = 1;
    try std.testing.expectError(
        error.IoError,
        host.open(mem, &disk, .regtest, id, valid_now),
    );
    try std.testing.expect(host.stopped);

    var splitmix: seed_mod.Random = .{ .state = 0xfeed_face };
    disk.crash_reordered(std_random_from(&splitmix));
    disk.clear_faults();
    try host.open(mem, &disk, .regtest, id, valid_now);
    try oracle.verify_node(&host, 0, id);

    // Accept all 6 regtest blocks, verify height 6 accounting, then corrupt interior block 2.
    for (1..regtest_count) |h| {
        _ = try host.accept(regtest_blocks[h], valid_now);
    }
    try oracle.verify_node(&host, 6, id);

    const b2_off = host.memory.offsets[2];
    disk.corrupt_byte(b2_off + journal.record_header_bytes + 8, 0x80);
    try std.testing.expectError(
        error.ChecksumMismatch,
        host.open(mem, &disk, .regtest, id, valid_now),
    );
    try std.testing.expect(host.stopped);
}

test "powercut: real NU7 transactions from fixtures/nu7.zref survive FaultStore crashes" {
    const reference = @import("../audit/root.zig").reference;
    const alloc = std.testing.allocator;
    const zref = try std.fs.cwd().readFileAlloc(alloc, "fixtures/nu7.zref", reference.file_size);
    defer alloc.free(zref);

    var ref_reader = try reference.Reader.init(zref);
    const disk_len: usize = 512 * 1024;
    const staged = try alloc.alloc(u8, disk_len);
    defer alloc.free(staged);
    const durable = try alloc.alloc(u8, disk_len);
    defer alloc.free(durable);
    const scratch = try alloc.alloc(u8, c.max_block);
    defer alloc.free(scratch);

    var disk = journal.FaultStore.init(staged, durable);
    const id: journal.JournalId = "nu7-powercut-log".*;
    var j = try journal.FaultJournal.init(&disk, .{ .network = .mainnet, .journal_id = id });
    const gen_raw = block.genesis(.mainnet);
    const gen_parsed = try block.Parsed.parse(gen_raw, .mainnet);
    _ = try j.append(0, gen_parsed.header.hash, c.zero, gen_raw);

    var splitmix: seed_mod.Random = .{ .state = 0x7719_0ad9_2026 };
    const std_rng = std_random_from(&splitmix);
    var saved_heights: [4]u32 = undefined;
    var saved_hashes: [4]c.Hash = undefined;
    var saved_auths: [4]c.Hash = undefined;
    var saved_offsets: [4]u64 = undefined;
    var saved_count: usize = 0;

    for (0..reference.count) |_| {
        const rec = try ref_reader.next();
        const pick = (rec.height == reference.activation - 1) or
            (rec.height == reference.activation) or
            (rec.height == reference.activation + 1) or
            (rec.height == reference.last);
        if (!pick) continue;

        // First attempt hits an injected torn write + reordered crash, then recovers and commits.
        const pre_count = j.record_count();
        const parent_hash = j.tip().hash;
        const seq_h: u32 = j.tip().height + 1;
        disk.fail_write_after_bytes = 512 + splitmix.below(400);
        try std.testing.expectError(
            error.IoError,
            j.append(seq_h, rec.hash, parent_hash, rec.bytes),
        );
        try std.testing.expect(j.is_poisoned());
        disk.crash_reordered(std_rng);
        disk.clear_faults();
        disk.partial_read_max = 89;
        j = try journal.FaultJournal.open(&disk, .{
            .network = .mainnet,
            .expected_journal_id = id,
        });
        try std.testing.expectEqual(pre_count, j.record_count());
        disk.clear_faults();

        const meta = try j.append(seq_h, rec.hash, parent_hash, rec.bytes);
        saved_heights[saved_count] = rec.height;
        saved_hashes[saved_count] = rec.hash;
        saved_auths[saved_count] = rec.auth;
        saved_offsets[saved_count] = meta.offset;
        saved_count += 1;
    }
    try std.testing.expectEqual(@as(usize, 4), saved_count);

    // Reopen under short reads, verify every real block and decode all real v4/v5/v6 txs.
    disk.crash_drop_unflushed();
    disk.partial_read_max = 131;
    j = try journal.FaultJournal.open(&disk, .{
        .network = .mainnet,
        .expected_journal_id = id,
    });
    var txs_decoded: u32 = 0;
    var saw_v4 = false;
    var saw_v5 = false;
    var saw_v6 = false;
    for (0..saved_count) |i| {
        const view = try j.read_at(saved_offsets[i], scratch);
        const parsed = try block.Parsed.parse(view.body, .mainnet);
        try std.testing.expectEqual(saved_hashes[i], parsed.header.hash);
        const report = try parsed.inspect(.{ .network = .mainnet, .height = saved_heights[i] });
        try std.testing.expectEqual(saved_auths[i], report.auth_root);
        var tr = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const decoded = try tx.Tx.read(&tr);
            if (decoded.version == 4) saw_v4 = true;
            if (decoded.version == 5) saw_v5 = true;
            if (decoded.version == 6) saw_v6 = true;
            txs_decoded += 1;
        }
        try std.testing.expectEqual(@as(u32, 0), tr.left());
    }
    try std.testing.expect(txs_decoded >= 10);
    try std.testing.expect(saw_v4 and saw_v5 and saw_v6);

    // Negative check: bit-flip in a confirmed real NU7 block stops journal reopen.
    disk.clear_faults();
    disk.corrupt_byte(saved_offsets[1] + journal.record_header_bytes + 32, 0x01);
    try std.testing.expectError(
        error.ChecksumMismatch,
        journal.FaultJournal.open(&disk, .{ .network = .mainnet }),
    );
}

test "powercut: real mainnet node.Trial survives torn write, rollback and network check" {
    const main1 = @embedFile("../testdata/mainnet/main-1.bin");
    const main2 = @embedFile("../testdata/mainnet/main-2.bin");
    const alloc = std.testing.allocator;
    const mem = try alloc.create(node.Trial.Memory);
    defer alloc.destroy(mem);

    var staged: [32 * 1024]u8 = undefined;
    var durable: [32 * 1024]u8 = undefined;
    var disk = journal.FaultStore.init(&staged, &durable);
    const id: journal.JournalId = "main-powercut-01".*;
    var host: node.Trial = undefined;

    try host.open(mem, &disk, .mainnet, id, valid_now);
    _ = try host.accept(main1, valid_now);
    const bal_h1 = host.head.balances;

    // Torn write during main-2 must poison, recover to height 1, and allow clean retry.
    disk.fail_write_after_bytes = 900;
    try std.testing.expectError(error.IoError, host.accept(main2, valid_now));
    try std.testing.expect(host.stopped);
    var splitmix: seed_mod.Random = .{ .state = 0x2026_0001 };
    disk.crash_reordered(std_random_from(&splitmix));
    disk.clear_faults();
    disk.partial_read_max = 61;
    try host.open(mem, &disk, .mainnet, id, valid_now);
    try std.testing.expectEqual(@as(u32, 1), host.catalog.height);
    try std.testing.expectEqual(bal_h1, host.head.balances);

    disk.clear_faults();
    _ = try host.accept(main2, valid_now);
    try std.testing.expectEqual(@as(u32, 2), host.catalog.height);
    try host.rollback(1, valid_now);
    try std.testing.expectEqual(bal_h1, host.head.balances);
    try std.testing.expectError(
        error.NetworkMismatch,
        host.open(mem, &disk, .regtest, id, valid_now),
    );
}
