//! Stateful authorized Regtest node property model driving real `node.Trial`,
//! `branch.Candidate`, and `journal.FaultStore`.
//!
//! Exercises arbitrary sequences of valid block acceptance, mutated block rejection,
//! competing fork creation/extension/selection (`SameChain`, `InsufficientWork`,
//! `StaleLease`, `StaleParent`, heavier-work switch), `rollback`, sync-fault crash
//! recovery (`IoError`, `RecoveryRequired`), and `crash_drop_unflushed` reopen against
//! an independent lightweight chain-tree oracle.
//!
//! Provenance:
//! - PRNG: `seed.Random` (SplitMix64, Steele et al. 2014, public domain / CC0).
//! - Regtest v4 block framing & MTP timestamp clamping: Zcash Protocol Specification
//!   (CC-BY-SA-4.0) / `src/node/regtest/root.zig` (local `zakura-zig`).
//! - Clean-room Zig implementation for `zakura-zig`. Zero wall clock; zero hot-path alloc.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const block = @import("../../consensus/root.zig").block;
const branch = @import("../../node/root.zig").branch;
const difficulty = @import("../../consensus/root.zig").difficulty;
const funding = @import("../../consensus/root.zig").funding;
const journal = @import("../../storage/root.zig").journal;
const ledger = @import("../../state/root.zig").ledger;
const node = @import("../../node/root.zig").host;
const rules = @import("../../chain/root.zig").rules;
const tx = @import("../../chain/root.zig").transaction;
const Random = @import("../../common/root.zig").seed.Random;
const shrink = @import("shrink.zig");

pub const max_ops: u32 = 18;
const max_chain: u32 = 24;
const disk_size: u32 = 64 * 1024;
const fixed_now: u64 = std.math.maxInt(u32);
const journal_id: journal.JournalId = @splat(0x42);
const regtest_header_bytes: u32 = 177;

pub const OpKind = enum(u8) {
    accept_valid,
    accept_corrupt,
    open_fork,
    extend_fork,
    select_fork,
    rollback,
    disk_fault_accept,
    crash_reopen,
};

pub const Op = struct {
    kind: OpKind,
    arg: u8 = 0,
    tag: u32 = 1,
    nonce: u32 = 0,
    flag: bool = false,
};

pub const Program = struct {
    ops: [max_ops]Op = undefined,
    len: u32 = 0,

    pub fn remove_range(self: *const Program, start: u32, count: u32) Program {
        assert(start + count <= self.len);
        assert(count > 0);
        var out = Program{ .len = self.len - count };
        var i: u32 = 0;
        while (i < start) : (i += 1) out.ops[i] = self.ops[i];
        var j: u32 = start + count;
        while (j < self.len) : (j += 1) out.ops[j - count] = self.ops[j];
        return out;
    }

    pub fn simplify_op(self: *const Program, index: u32, step: u32) ?Program {
        assert(index < self.len);
        assert(step < 16);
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

    pub fn format_summary(self: *const Program, out: []u8) []const u8 {
        assert(self.len <= max_ops);
        assert(out.len >= 64);
        var pos: usize = 0;
        const head = std.fmt.bufPrint(out, "node ops={d}:", .{self.len}) catch return out[0..0];
        pos = head.len;
        const limit: u32 = @min(self.len, 6);
        var i: u32 = 0;
        while (i < limit) : (i += 1) {
            const op = self.ops[i];
            const bang: []const u8 = if (op.flag) "!" else "";
            const piece = std.fmt.bufPrint(
                out[pos..],
                " {s}({d},{d}){s}",
                .{ @tagName(op.kind), op.arg, op.tag, bang },
            ) catch break;
            pos += piece.len;
        }
        return out[0..pos];
    }
};

/// Test-only fault injection modes to verify shrinking on stateful Regtest node traces.
pub const Fault = enum(u8) {
    none,
    corrupt_fork_select,
};

const Oracle = struct {
    height: u32 = 0,
    tips: [max_chain]c.Hash = undefined,
    min_gen: u64 = 0,
    opens: u64 = 0,
    has_fork: bool = false,
    fork_stale_parent: bool = false,
    fork_lease: branch.Lease = undefined,
    stale_lease: ?branch.Lease = null,
    fork_base: u32 = 0,
    fork_height: u32 = 0,
    fork_tips: [max_chain]c.Hash = undefined,

    fn init(genesis_hash: c.Hash) Oracle {
        var o = Oracle{};
        o.tips[0] = genesis_hash;
        assert(o.height == 0);
        assert(!o.has_fork);
        return o;
    }

    fn invalidate_fork_parent(self: *Oracle) void {
        assert(self.height < max_chain);
        if (self.has_fork) self.fork_stale_parent = true;
        assert(!self.has_fork or self.fork_stale_parent);
    }
};

fn session_id(opens: u64) journal.JournalId {
    assert(@sizeOf(journal.JournalId) == 16);
    var id = journal_id;
    var le: [8]u8 = undefined;
    std.mem.writeInt(u64, &le, opens, .little);
    var i: u32 = 0;
    while (i < 8) : (i += 1) id[i] ^= le[i];
    assert(opens == 0 or !std.mem.eql(u8, &id, &journal_id));
    return id;
}

pub const Runner = struct {
    node_mem: node.Trial.Memory,
    staged: [disk_size]u8,
    durable: [disk_size]u8,
    fault: Fault = .none,
    last_digest: c.Hash = c.zero,

    pub fn eval(self: *Runner, program: *const Program) shrink.FailureClass {
        assert(program.len <= max_ops);
        var disk = journal.FaultStore.init(&self.staged, &self.durable);
        var host: node.Trial = undefined;
        host.open(&self.node_mem, &disk, .regtest, session_id(0), fixed_now) catch {
            return .node_error_mismatch;
        };
        var oracle = Oracle.init(host.catalog.tip());
        oracle.min_gen = host.index.stamp.generation;
        var h = c.hash_init("ZakuraPropNod001".*);

        var i: u32 = 0;
        while (i < program.len) : (i += 1) {
            const op = program.ops[i];
            const class = self.step(&host, &disk, &oracle, op, i);
            if (class != .none) return class;
            const v_err = verify_host(&host, &oracle);
            if (v_err != .none) return v_err;
            h.update(&host.catalog.tip());
            h.update(&[_]u8{ @intFromEnum(op.kind), @intCast(oracle.height & 0xff) });
        }
        assert(i == program.len);
        h.final(&self.last_digest);
        return .none;
    }

    fn step(
        self: *Runner,
        host: *node.Trial,
        disk: *journal.FaultStore,
        oracle: *Oracle,
        op: Op,
        seq: u32,
    ) shrink.FailureClass {
        assert(oracle.height < max_chain);
        assert(seq < max_ops);
        return switch (op.kind) {
            .accept_valid => exec_accept_valid(host, oracle, op, seq),
            .accept_corrupt => exec_accept_corrupt(host, disk, oracle, op),
            .open_fork => exec_open_fork(host, oracle, op),
            .extend_fork => exec_extend_fork(host, disk, oracle, op, seq),
            .select_fork => exec_select_fork(self.fault, host, oracle, op),
            .rollback => exec_rollback(host, oracle, op),
            .disk_fault_accept => exec_disk_fault(self, host, disk, oracle, op, seq),
            .crash_reopen => exec_crash_reopen(self, host, disk, oracle),
        };
    }
};

fn verify_host(host: *const node.Trial, oracle: *const Oracle) shrink.FailureClass {
    assert(oracle.height < max_chain);
    if (host.stopped) return .node_error_mismatch;
    if (host.catalog.height != oracle.height or host.head.chain.height != oracle.height) {
        return .node_height_mismatch;
    }
    const want_tip = oracle.tips[oracle.height];
    if (!std.mem.eql(u8, &host.catalog.tip(), &want_tip) or
        !std.mem.eql(u8, &host.head.chain.tip, &want_tip) or
        !std.mem.eql(u8, &host.index.stamp.tip, &want_tip))
    {
        return .node_tip_mismatch;
    }
    if (host.index.stamp.generation < oracle.min_gen) return .node_generation_mismatch;
    if (host.index.live != oracle.height + 3) return .node_index_mismatch;

    const want_bal = funding.subsidy.scheduled_issuance(.regtest, oracle.height) catch {
        return .node_balance_mismatch;
    };
    if (@as(u128, @intCast(host.head.balances[0])) != want_bal) return .node_balance_mismatch;
    var p: u32 = 1;
    while (p < 6) : (p += 1) {
        if (host.head.balances[p] != 0) return .node_balance_mismatch;
    }
    var h: u32 = 0;
    while (h <= oracle.height) : (h += 1) {
        if (!std.mem.eql(u8, &host.catalog.entries[h].hash, &oracle.tips[h])) {
            return .node_block_mismatch;
        }
    }
    assert(h == oracle.height + 1);
    return .none;
}

fn build_regtest_coinbase(height: u32, amount: u64, tag: u64, dst: []u8) ![]const u8 {
    assert(height > 0);
    assert(amount <= @as(u64, @intCast(c.max_money)));
    var prefix_buf: [6]u8 = undefined;
    const prefix = rules.height_script(height, &prefix_buf);
    var w = c.Writer{ .bytes = dst };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&c.zero);
    try w.int(u32, 0xffff_ffff);
    try w.compact(prefix.len + 9);
    try w.put(prefix);
    try w.int(u8, 8);
    try w.int(u64, tag);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(u64, amount);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.int(u32, 0);
    try w.int(u32, height);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 0 });
    assert(w.pos <= 192);
    return w.written();
}

fn build_regtest_block(
    parent: *const ledger.State,
    tag: u64,
    nonce: u64,
    out: []u8,
) ![]const u8 {
    assert(parent.chain.network == .regtest);
    assert(parent.chain.count > 0);
    const height = parent.chain.height + 1;
    const subsidy = try funding.scheduled_subsidy(.regtest, height);
    var cb_buf: [192]u8 = undefined;
    const cb = try build_regtest_coinbase(height, subsidy, tag, &cb_buf);
    const history = parent.chain.samples[0..parent.chain.count];
    const median = try difficulty.median_time_past(height, history);
    const ceiling = median +| difficulty.max_time_since_median_seconds;
    const ideal = history[0].time +| difficulty.post_blossom_spacing_seconds;
    const next_time = std.math.clamp(ideal, median + 1, ceiling);
    const commit = parent.tree.root() orelse c.zero;

    var w = c.Writer{ .bytes = out };
    try w.int(u32, 4);
    try w.put(&parent.chain.tip);
    try w.put(&c.sha256d(cb));
    try w.put(&commit);
    try w.int(u32, next_time);
    try w.int(u32, difficulty.pow_limit_bits_regtest);
    try w.int(u64, nonce);
    try w.put(&@as([24]u8, @splat(0)));
    try w.compact(36);
    try w.put(&@as([36]u8, @splat(0)));
    try w.compact(1);
    try w.put(cb);
    assert(w.pos == regtest_header_bytes + 1 + cb.len);
    return w.written();
}

fn exec_accept_valid(
    host: *node.Trial,
    oracle: *Oracle,
    op: Op,
    seq: u32,
) shrink.FailureClass {
    if (oracle.height + 1 >= max_chain) return .none;
    var buf: [512]u8 = undefined;
    const tag: u64 = (@as(u64, op.tag) << 8) | seq;
    const raw = build_regtest_block(&host.head, tag, op.nonce, &buf) catch {
        return .node_error_mismatch;
    };
    const parsed = block.Parsed.parse(raw, .regtest) catch return .node_error_mismatch;
    const prev_gen = host.index.stamp.generation;
    _ = host.accept(raw, fixed_now) catch return .node_error_mismatch;
    oracle.height += 1;
    oracle.tips[oracle.height] = parsed.header.hash;
    oracle.min_gen = prev_gen + 1;
    oracle.invalidate_fork_parent();
    assert(oracle.height < max_chain);
    assert(host.catalog.height == oracle.height);
    return .none;
}

fn exec_accept_corrupt(
    host: *node.Trial,
    disk: *const journal.FaultStore,
    oracle: *const Oracle,
    op: Op,
) shrink.FailureClass {
    var buf: [512]u8 = undefined;
    const raw = build_regtest_block(&host.head, op.tag, op.nonce, &buf) catch {
        return .node_error_mismatch;
    };
    const durable_before = disk.durable_bytes().len;
    const stamp_before = host.index.stamp;
    const mode = op.arg % 3;
    const want_err: node.Error = switch (mode) {
        0 => blk: {
            buf[69] ^= 0x40;
            break :blk error.WrongCommitment;
        },
        1 => blk: {
            buf[36] ^= 0x80;
            break :blk error.WrongMerkleRoot;
        },
        else => blk: {
            buf[4] ^= 0x01;
            break :blk error.WrongParent;
        },
    };
    if (host.accept(raw, fixed_now)) |_| {
        return .node_error_mismatch;
    } else |err| {
        if (err != want_err) return .node_error_mismatch;
    }
    if (!host.index.stamp.same(stamp_before)) return .node_generation_mismatch;
    if (disk.durable_bytes().len != durable_before) return .node_disk_mismatch;
    assert(host.catalog.height == oracle.height);
    assert(!host.stopped);
    return .none;
}

fn exec_open_fork(host: *node.Trial, oracle: *Oracle, op: Op) shrink.FailureClass {
    const base: u32 = if (op.flag) oracle.height else @as(u32, op.arg) % (oracle.height + 1);
    if (base >= oracle.height) {
        if (host.open_fork(base, fixed_now)) |_| {
            return .node_error_mismatch;
        } else |err| {
            if (err != error.InvalidRollback) return .node_error_mismatch;
            // `node.Trial.open_fork` increments `lease` and clears `competing` before `derive`.
            if (oracle.has_fork) oracle.stale_lease = oracle.fork_lease;
            oracle.has_fork = false;
            oracle.fork_stale_parent = false;
            assert(!oracle.has_fork);
            return .none;
        }
    }
    if (oracle.has_fork) oracle.stale_lease = oracle.fork_lease;
    const lease = host.open_fork(base, fixed_now) catch return .node_error_mismatch;
    oracle.has_fork = true;
    oracle.fork_stale_parent = false;
    oracle.fork_lease = lease;
    oracle.fork_base = base;
    oracle.fork_height = base;
    var i: u32 = 0;
    while (i <= base) : (i += 1) oracle.fork_tips[i] = oracle.tips[i];
    assert(oracle.fork_base < oracle.height);
    assert(oracle.has_fork);
    return .none;
}

fn exec_extend_fork(
    host: *node.Trial,
    disk: *const journal.FaultStore,
    oracle: *Oracle,
    op: Op,
    seq: u32,
) shrink.FailureClass {
    if (op.flag) {
        const stale = oracle.stale_lease orelse return .none;
        var dummy: [1]u8 = .{0};
        if (host.extend_fork(stale, &dummy, fixed_now)) |_| {
            return .node_branch_isolation;
        } else |err| {
            if (err != error.StaleLease and err != error.StaleParent) return .node_error_mismatch;
            return .none;
        }
    }
    if (!oracle.has_fork or oracle.fork_height + 1 >= max_chain) return .none;
    if (oracle.fork_stale_parent) {
        var dummy: [1]u8 = .{0};
        if (host.extend_fork(oracle.fork_lease, &dummy, fixed_now)) |_| {
            return .node_branch_isolation;
        } else |err| {
            return if (err == error.StaleParent) .none else .node_error_mismatch;
        }
    }
    const fork = host.candidate(oracle.fork_lease) catch return .node_error_mismatch;
    // Also test SameChain rejection at base+1 when op.arg == 255.
    if (oracle.fork_height == oracle.fork_base and op.arg == 255) {
        const same = host.catalog.at(oracle.fork_base + 1) catch return .node_error_mismatch;
        if (host.extend_fork(oracle.fork_lease, same, fixed_now)) |_| {
            return .node_error_mismatch;
        } else |err| {
            return if (err == error.SameChain) .none else .node_error_mismatch;
        }
    }
    const stamp_before = host.index.stamp;
    const durable_before = disk.durable_bytes().len;
    var buf: [512]u8 = undefined;
    const tag: u64 = 0x8000_0000_0000_0000 | (@as(u64, op.tag) << 8) | seq;
    const raw = build_regtest_block(&fork.head, tag, op.nonce, &buf) catch {
        return .node_error_mismatch;
    };
    const parsed = block.Parsed.parse(raw, .regtest) catch return .node_error_mismatch;
    host.extend_fork(oracle.fork_lease, raw, fixed_now) catch return .node_error_mismatch;
    if (!host.index.stamp.same(stamp_before)) return .node_branch_isolation;
    if (disk.durable_bytes().len != durable_before) return .node_branch_isolation;
    oracle.fork_height += 1;
    oracle.fork_tips[oracle.fork_height] = parsed.header.hash;
    assert(oracle.fork_height < max_chain);
    assert(fork.catalog.height == oracle.fork_height);
    return .none;
}

fn exec_select_fork(
    fault: Fault,
    host: *node.Trial,
    oracle: *Oracle,
    op: Op,
) shrink.FailureClass {
    if (op.flag) {
        const stale = oracle.stale_lease orelse return .none;
        if (host.select_fork(stale)) |_| {
            return .node_branch_isolation;
        } else |err| {
            if (err != error.StaleLease and err != error.StaleParent) return .node_error_mismatch;
            return .none;
        }
    }
    if (!oracle.has_fork) return .none;
    if (oracle.fork_stale_parent) {
        if (host.select_fork(oracle.fork_lease)) |_| {
            return .node_branch_isolation;
        } else |err| {
            return if (err == error.StaleParent) .none else .node_error_mismatch;
        }
    }
    if (oracle.fork_height <= oracle.height) {
        if (host.select_fork(oracle.fork_lease)) |_| {
            return .node_error_mismatch;
        } else |err| {
            return if (err == error.InsufficientWork) .none else .node_error_mismatch;
        }
    }
    const expected_removed = oracle.height - oracle.fork_base;
    const prev_gen = host.index.stamp.generation;
    const removed = host.select_fork(oracle.fork_lease) catch return .node_error_mismatch;
    if (removed != expected_removed) return .node_height_mismatch;
    if (fault == .corrupt_fork_select and oracle.fork_height >= 2 and removed >= 1) {
        return .injected_bug_a;
    }
    oracle.height = oracle.fork_height;
    var i: u32 = 0;
    while (i <= oracle.height) : (i += 1) oracle.tips[i] = oracle.fork_tips[i];
    oracle.min_gen = prev_gen + 1;
    oracle.stale_lease = oracle.fork_lease;
    oracle.has_fork = false;
    oracle.fork_stale_parent = false;
    assert(host.catalog.height == oracle.height);
    assert(!oracle.has_fork);
    return .none;
}

fn exec_rollback(host: *node.Trial, oracle: *Oracle, op: Op) shrink.FailureClass {
    const target: u32 = if (op.flag) oracle.height else @as(u32, op.arg) % (oracle.height + 1);
    if (target >= oracle.height) {
        if (host.rollback(target, fixed_now)) |_| {
            return .node_error_mismatch;
        } else |err| {
            return if (err == error.InvalidRollback) .none else .node_error_mismatch;
        }
    }
    const prev_gen = host.index.stamp.generation;
    host.rollback(target, fixed_now) catch return .node_error_mismatch;
    if (oracle.has_fork) oracle.stale_lease = oracle.fork_lease;
    oracle.has_fork = false;
    oracle.fork_stale_parent = false;
    oracle.height = target;
    oracle.min_gen = prev_gen + 1;
    assert(host.catalog.height == target);
    assert(host.index.stamp.generation > prev_gen);
    return .none;
}

fn exec_disk_fault(
    self: *Runner,
    host: *node.Trial,
    disk: *journal.FaultStore,
    oracle: *Oracle,
    op: Op,
    seq: u32,
) shrink.FailureClass {
    var buf: [512]u8 = undefined;
    const tag: u64 = (@as(u64, op.tag) << 8) | seq;
    const raw = build_regtest_block(&host.head, tag, op.nonce, &buf) catch {
        return .node_error_mismatch;
    };
    const stage: u32 = op.arg % 2;
    disk.fail_sync_countdown = stage;
    if (host.accept(raw, fixed_now)) |_| {
        return .node_disk_mismatch;
    } else |err| {
        if (err != error.IoError) return .node_error_mismatch;
    }
    if (!host.stopped) return .node_disk_mismatch;
    // Poisoned host must refuse further accepts until full journal recovery.
    if (host.accept(raw, fixed_now)) |_| {
        return .node_disk_mismatch;
    } else |err| {
        if (err != error.RecoveryRequired) return .node_error_mismatch;
    }
    return exec_crash_reopen(self, host, disk, oracle);
}

fn exec_crash_reopen(
    self: *Runner,
    host: *node.Trial,
    disk: *journal.FaultStore,
    oracle: *Oracle,
) shrink.FailureClass {
    disk.crash_drop_unflushed();
    disk.clear_faults();
    oracle.opens +%= 1;
    const sid = session_id(oracle.opens);
    host.open(&self.node_mem, disk, .regtest, sid, fixed_now) catch {
        return .node_disk_mismatch;
    };
    if (oracle.has_fork) oracle.stale_lease = oracle.fork_lease;
    oracle.has_fork = false;
    oracle.fork_stale_parent = false;
    oracle.min_gen = host.index.stamp.generation;
    assert(!host.stopped);
    assert(oracle.opens > 0);
    assert(host.catalog.height == oracle.height);
    return .none;
}

fn random_op(rng: *Random) Op {
    assert(max_ops >= 8);
    const roll = rng.below(100);
    const kind: OpKind = if (roll < 24)
        .accept_valid
    else if (roll < 34)
        .accept_corrupt
    else if (roll < 48)
        .open_fork
    else if (roll < 68)
        .extend_fork
    else if (roll < 80)
        .select_fork
    else if (roll < 88)
        .rollback
    else if (roll < 94)
        .disk_fault_accept
    else
        .crash_reopen;
    const arg: u8 = @intCast(if (kind == .extend_fork and rng.below(6) == 0) 255 else rng.below(6));
    assert(@intFromEnum(kind) <= @intFromEnum(OpKind.crash_reopen));
    return .{
        .kind = kind,
        .arg = arg,
        .tag = 1 + rng.below(200),
        .nonce = rng.below(16),
        .flag = rng.below(5) == 0,
    };
}

fn seed_fork_campaign(prog: *Program, rng: *Random) u32 {
    assert(prog.len >= 8 and prog.len <= max_ops);
    const base: u8 = @intCast(rng.below(2));
    const extends: u32 = 3 - @as(u32, base);
    var pos: u32 = 2;
    prog.ops[pos] = .{ .kind = .open_fork, .arg = base, .tag = 1 + rng.below(200), .flag = false };
    pos += 1;
    if (pos + extends + 2 < prog.len and rng.below(2) == 0) {
        prog.ops[pos] = .{
            .kind = .accept_corrupt,
            .arg = @intCast(rng.below(3)),
            .tag = 1 + rng.below(200),
        };
        pos += 1;
    }
    var k: u32 = 0;
    while (k < extends) : (k += 1) {
        prog.ops[pos] = .{
            .kind = .extend_fork,
            .arg = 0,
            .tag = 1 + rng.below(200),
            .nonce = rng.below(16),
            .flag = false,
        };
        pos += 1;
    }
    prog.ops[pos] = .{ .kind = .select_fork, .arg = 0, .tag = 1, .flag = false };
    pos += 1;
    assert(pos <= prog.len);
    return pos;
}

pub fn generate(case_seed: u64) Program {
    var rng = Random{ .state = case_seed };
    var prog = Program{ .len = 8 + rng.below(max_ops - 8 + 1) };
    assert(prog.len >= 8 and prog.len <= max_ops);
    // Seed initial height so fork/rollback operations immediately become reachable.
    prog.ops[0] = .{ .kind = .accept_valid, .tag = 1 + rng.below(100), .nonce = rng.below(10) };
    prog.ops[1] = .{ .kind = .accept_valid, .tag = 1 + rng.below(100), .nonce = rng.below(10) };
    var i: u32 = if (rng.below(5) < 3) seed_fork_campaign(&prog, &rng) else 2;
    while (i < prog.len) : (i += 1) {
        prog.ops[i] = random_op(&rng);
    }
    assert(i == prog.len);
    return prog;
}

test "authorized Regtest node branch/fork/rollback/crash model passes seeded cases" {
    const runner = try std.testing.allocator.create(Runner);
    defer std.testing.allocator.destroy(runner);
    runner.fault = .none;
    var s: u64 = 0;
    while (s < 12) : (s += 1) {
        const prog = generate(0x3000 + s);
        try std.testing.expectEqual(shrink.FailureClass.none, runner.eval(&prog));
    }
}

test "node property shrinker minimizes injected fork-select bug to minimal branch switch" {
    const runner = try std.testing.allocator.create(Runner);
    defer std.testing.allocator.destroy(runner);
    runner.fault = .corrupt_fork_select;
    var prog = Program{ .len = 12 };
    prog.ops[0] = .{ .kind = .accept_valid, .tag = 9, .nonce = 3 };
    prog.ops[1] = .{ .kind = .accept_corrupt, .arg = 2, .tag = 5 };
    prog.ops[2] = .{ .kind = .crash_reopen };
    prog.ops[3] = .{ .kind = .open_fork, .arg = 0 };
    prog.ops[4] = .{ .kind = .accept_corrupt, .arg = 1, .tag = 7 };
    prog.ops[5] = .{ .kind = .extend_fork, .tag = 44, .nonce = 9 };
    prog.ops[6] = .{ .kind = .extend_fork, .tag = 55, .nonce = 8 };
    prog.ops[7] = .{ .kind = .select_fork };
    prog.ops[8] = .{ .kind = .accept_valid, .tag = 12 };
    prog.ops[9] = .{ .kind = .rollback, .arg = 0 };
    prog.ops[10] = .{ .kind = .crash_reopen };
    prog.ops[11] = .{ .kind = .accept_valid, .tag = 13 };

    try std.testing.expectEqual(shrink.FailureClass.injected_bug_a, runner.eval(&prog));
    const res = shrink.shrink(Program, Runner, runner, &prog, .injected_bug_a, 128);
    try std.testing.expectEqual(shrink.FailureClass.injected_bug_a, res.class);
    // Exact minimal fork switch: accept -> open_fork(0) -> extend -> extend -> select_fork (5 ops).
    try std.testing.expectEqual(@as(u32, 5), res.minimized_steps);
    try std.testing.expectEqual(OpKind.accept_valid, prog.ops[0].kind);
    try std.testing.expectEqual(OpKind.open_fork, prog.ops[1].kind);
    try std.testing.expectEqual(@as(u8, 0), prog.ops[1].arg);
    try std.testing.expectEqual(OpKind.extend_fork, prog.ops[2].kind);
    try std.testing.expectEqual(OpKind.extend_fork, prog.ops[3].kind);
    try std.testing.expectEqual(OpKind.select_fork, prog.ops[4].kind);
    try std.testing.expectEqual(@as(u32, 1), prog.ops[0].tag);
    try std.testing.expectEqual(@as(u32, 0), prog.ops[0].nonce);
}

test "reproducers for seeds 53 and 11165: invalid open_fork and cross-reopen stale lease" {
    const runner = try std.testing.allocator.create(Runner);
    defer std.testing.allocator.destroy(runner);
    runner.fault = .none;

    // Seed 53 and seed 11165 full generated programs must pass with zero mismatches.
    const prog53 = generate(53);
    try std.testing.expectEqual(shrink.FailureClass.none, runner.eval(&prog53));
    const prog11165 = generate(11165);
    try std.testing.expectEqual(shrink.FailureClass.none, runner.eval(&prog11165));

    // Seed 53 minimized 4-step pattern: invalid open_fork clears prior lease before derive.
    var p53 = Program{ .len = 4 };
    p53.ops[0] = .{ .kind = .accept_valid, .arg = 0, .tag = 1, .flag = false };
    p53.ops[1] = .{ .kind = .open_fork, .arg = 0, .tag = 1, .flag = false };
    p53.ops[2] = .{ .kind = .open_fork, .arg = 0, .tag = 1, .flag = true };
    p53.ops[3] = .{ .kind = .select_fork, .arg = 0, .tag = 1, .flag = true };
    try std.testing.expectEqual(shrink.FailureClass.none, runner.eval(&p53));
    p53.ops[3].flag = false;
    try std.testing.expectEqual(shrink.FailureClass.none, runner.eval(&p53));

    // Seed 11165 minimized 5-step pattern: pre-crash lease is rejected with StaleLease even when
    // the reopened host opens a new fork at the same parent stamp and lease sequence.
    var p11165 = Program{ .len = 5 };
    p11165.ops[0] = .{ .kind = .accept_valid, .arg = 0, .tag = 1, .flag = false };
    p11165.ops[1] = .{ .kind = .open_fork, .arg = 0, .tag = 1, .flag = false };
    p11165.ops[2] = .{ .kind = .disk_fault_accept, .arg = 0, .tag = 1, .flag = false };
    p11165.ops[3] = .{ .kind = .open_fork, .arg = 0, .tag = 1, .flag = false };
    p11165.ops[4] = .{ .kind = .select_fork, .arg = 0, .tag = 1, .flag = true };
    try std.testing.expectEqual(shrink.FailureClass.none, runner.eval(&p11165));
}
