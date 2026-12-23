//! Deterministic model-based property suite (`groups`) comparing offline grouped
//! publication (`node.Trial.append_offline`) against independent sequential single-block
//! replay (`node.Trial.accept`) across buffered and mapped catalog modes.
//!
//! Provenance & licenses:
//! - PRNG: `seed.Random` (SplitMix64, Steele et al. 2014, public domain / CC0).
//! - Shrinking: bounded delta-debugging chunk removal + arg simplification preserving
//!   exact `FailureClass` (Zeller & Hildebrandt 2002).
//! - Regtest v4 block framing & MTP clamping: Zcash Protocol Specification (CC-BY-SA-4.0)
//!   / local `src/node/regtest/candidate.zig`, `src/node/host.zig`, `src/storage/journal.zig`.
//! - Clean-room Zig implementation for `ziggura`. Zero wall clock; one startup alloc.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const branch = @import("../../node/root.zig").branch;
const difficulty = @import("../../consensus/root.zig").difficulty;
const funding = @import("../../consensus/root.zig").funding;
const journal = @import("../../storage/root.zig").journal;
const ledger = @import("../../state/root.zig").ledger;
const node = @import("../../node/root.zig").host;
const rules = @import("../../chain/root.zig").rules;
const tx = @import("../../chain/root.zig").transaction;
const Random = @import("../../common/root.zig").seed.Random;

pub const max_cases: u32 = 65_536;
pub const max_ops: u32 = 16;
pub const max_group: u32 = 8;
pub const default_shrink_budget: u32 = 128;

const max_chain: u32 = 48;
const disk_size: u32 = 128 * 1024;
const fixed_now: u64 = std.math.maxInt(u32);
const base_journal_id: journal.JournalId = @splat(0x5a);
const regtest_header_bytes: u32 = 177;
const record_size = journal.record_total_bytes(regtest_header_bytes + 1 + 192);

comptime {
    assert(max_cases == 65_536);
    assert(max_group <= journal.replacement_max);
    assert(disk_size % journal.sector_bytes == 0);
}

pub const Error = std.mem.Allocator.Error || error{ InvalidCaseCount, PropertyFailed };
pub const SourceError = error{SourceFailed};

pub const FailureClass = enum(u8) {
    none,
    height_mismatch,
    tip_mismatch,
    state_mismatch,
    body_mismatch,
    index_mismatch,
    count_mismatch,
    error_mismatch,
    generation_mismatch,
    disk_mismatch,
    partial_group_durable,
    fork_guard_mismatch,
    injected_bug_a,
    injected_bug_b,
};

pub const Report = struct { seed: u64, cases: u32, steps: u64, digest: [32]u8 };

pub const Failure = struct {
    seed: u64 = 0,
    steps: u32 = 0,
    minimized: u32 = 0,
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
        const w = std.fmt.bufPrint(&self.storage, "{s} {s}", .{
            @tagName(self.class), summary,
        }) catch self.storage[0..0];
        self.detail_len = @intCast(w.len);
        self.detail = self.storage[0..self.detail_len];
        assert(self.detail_len <= self.storage.len);
    }
};

pub const Fault = enum(u8) { none, partial_eof_bug, disk_fault_bug, class_slide_guard };

pub const OpKind = enum(u8) {
    append_group,
    append_bad_size,
    append_corrupt,
    append_disk_fault,
    accept_single,
    fork_guard,
    rollback,
    crash_reopen,
};

pub const Op = struct {
    kind: OpKind,
    limit: u8 = 2,
    avail: u8 = 2,
    arg: u8 = 0,
    tag: u16 = 1,
    flag: bool = false,
};

pub const Program = struct {
    mapped: bool = false,
    ops: [max_ops]Op = undefined,
    len: u32 = 0,

    pub fn remove_range(self: *const Program, start: u32, count: u32) Program {
        assert(start + count <= self.len and count > 0);
        var out = Program{ .mapped = self.mapped, .len = self.len - count };
        var i: u32 = 0;
        while (i < start) : (i += 1) out.ops[i] = self.ops[i];
        var j: u32 = start + count;
        while (j < self.len) : (j += 1) out.ops[j - count] = self.ops[j];
        assert(out.len + count == self.len);
        return out;
    }

    pub fn simplify_op(self: *const Program, index: u32, step: u32) ?Program {
        assert(index < self.len and step < 8);
        var out = self.*;
        const op = &out.ops[index];
        if (step == 0 and op.limit > 1) {
            op.limit -= 1;
        } else if (step == 1 and op.avail > 0) {
            op.avail -= 1;
        } else if (step == 2 and op.arg > 0) {
            op.arg = 0;
        } else if (step == 3 and op.tag > 1) {
            op.tag = 1;
        } else if (step == 4 and op.flag) {
            op.flag = false;
        } else return null;
        assert(out.len == self.len);
        return out;
    }

    pub fn format_summary(self: *const Program, out: []u8) []const u8 {
        assert(self.len <= max_ops and out.len >= 64);
        const mode: []const u8 = if (self.mapped) "map" else "buf";
        const head = std.fmt.bufPrint(out, "groups({s}) ops={d}:", .{ mode, self.len }) catch
            return out[0..0];
        var pos: usize = head.len;
        var i: u32 = 0;
        while (i < @min(self.len, 6)) : (i += 1) {
            const op = self.ops[i];
            const bang: []const u8 = if (op.flag) "!" else "";
            const piece = std.fmt.bufPrint(out[pos..], " {s}({d}/{d},{d}){s}", .{
                @tagName(op.kind),
                op.limit,
                op.avail,
                op.arg,
                bang,
            }) catch break;
            pos += piece.len;
        }
        assert(pos <= out.len);
        return out[0..pos];
    }
};

pub const ShrinkResult = struct {
    class: FailureClass,
    original_steps: u32,
    minimized_steps: u32,
    evals: u32,
};

pub fn shrink(
    runner: *Runner,
    program: *Program,
    target_class: FailureClass,
    max_evals: u32,
) ShrinkResult {
    assert(target_class != .none and program.len >= 1 and max_evals >= 1);
    const original = program.len;
    var evals: u32 = 0;
    if (program.mapped and evals < max_evals) {
        var unmapped = program.*;
        unmapped.mapped = false;
        evals += 1;
        if (runner.eval(&unmapped) == target_class) program.* = unmapped;
    }
    remove_chunks(runner, program, target_class, max_evals, &evals);
    simplify_args(runner, program, target_class, max_evals, &evals);
    var i: u32 = 0;
    while (i < program.len and program.len > 1 and evals < max_evals) {
        const cand = program.remove_range(i, 1);
        evals += 1;
        if (runner.eval(&cand) == target_class) {
            program.* = cand;
        } else i += 1;
    }
    assert(program.len >= 1 and program.len <= original);
    assert(runner.eval(program) == target_class);
    return .{
        .class = target_class,
        .original_steps = original,
        .minimized_steps = program.len,
        .evals = evals,
    };
}

fn remove_chunks(
    runner: *Runner,
    program: *Program,
    target: FailureClass,
    max_evals: u32,
    evals: *u32,
) void {
    assert(program.len >= 1 and evals.* <= max_evals);
    var gran: u32 = 2;
    while (program.len > 1 and evals.* < max_evals) {
        const chunk: u32 = @max(@as(u32, 1), program.len / gran);
        var reduced = false;
        var start: u32 = 0;
        while (start < program.len and evals.* < max_evals) {
            const count: u32 = @min(chunk, program.len - start);
            if (count == program.len) {
                start += count;
                continue;
            }
            const cand = program.remove_range(start, count);
            evals.* += 1;
            if (runner.eval(&cand) == target) {
                program.* = cand;
                reduced = true;
            } else start += count;
        }
        if (reduced) {
            gran = @max(@as(u32, 2), gran / 2);
        } else if (chunk == 1) {
            break;
        } else gran = @min(program.len, gran * 2);
    }
    assert(program.len >= 1);
}

fn simplify_args(
    runner: *Runner,
    program: *Program,
    target: FailureClass,
    max_evals: u32,
    evals: *u32,
) void {
    assert(program.len >= 1 and evals.* <= max_evals);
    var round: u32 = 0;
    while (round < 2 and evals.* < max_evals) : (round += 1) {
        var changed = false;
        var i: u32 = 0;
        while (i < program.len and evals.* < max_evals) : (i += 1) {
            var s: u32 = 0;
            while (s < 5 and evals.* < max_evals) : (s += 1) {
                const cand = program.simplify_op(i, s) orelse continue;
                evals.* += 1;
                if (runner.eval(&cand) == target) {
                    program.* = cand;
                    changed = true;
                }
            }
        }
        if (!changed) break;
    }
    assert(evals.* <= max_evals);
}

pub fn build_regtest_block(
    parent: *const ledger.State,
    tag: u64,
    nonce: u64,
    out: []u8,
) ![]const u8 {
    assert(parent.chain.network == .regtest and parent.chain.count > 0);
    const height = parent.chain.height + 1;
    const subsidy = try funding.scheduled_subsidy(.regtest, height);
    var pbuf: [6]u8 = undefined;
    const prefix = rules.height_script(height, &pbuf);
    var cb_buf: [192]u8 = undefined;
    var cw = c.Writer{ .bytes = &cb_buf };
    try cw.int(u32, 0x8000_0004);
    try cw.int(u32, tx.groups[4]);
    try cw.compact(1);
    try cw.put(&c.zero);
    try cw.int(u32, 0xffff_ffff);
    try cw.compact(prefix.len + 9);
    try cw.put(prefix);
    try cw.int(u8, 8);
    try cw.int(u64, tag);
    try cw.int(u32, 0xffff_ffff);
    try cw.compact(1);
    try cw.int(u64, subsidy);
    try cw.compact(1);
    try cw.int(u8, 0x51);
    try cw.int(u32, 0);
    try cw.int(u32, height);
    try cw.int(i64, 0);
    try cw.put(&.{ 0, 0, 0 });
    const cb = cw.written();

    const hist = parent.chain.samples[0..parent.chain.count];
    const median = try difficulty.median_time_past(height, hist);
    const next_t = std.math.clamp(
        hist[0].time +| difficulty.post_blossom_spacing_seconds,
        median + 1,
        median +| difficulty.max_time_since_median_seconds,
    );
    const commit = parent.tree.root() orelse c.zero;
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 4);
    try w.put(&parent.chain.tip);
    try w.put(&c.sha256d(cb));
    try w.put(&commit);
    try w.int(u32, next_t);
    try w.int(u32, difficulty.pow_limit_bits_regtest);
    try w.int(u64, nonce);
    try w.put(&@as([24]u8, @splat(0)));
    try w.compact(36);
    try w.put(&@as([36]u8, @splat(0)));
    try w.compact(1);
    try w.put(cb);
    assert(w.pos == regtest_header_bytes + 1 + cb.len);
    assert(journal.record_total_bytes(w.pos) == record_size);
    return w.written();
}

pub const SourceFault = enum(u8) {
    none,
    bad_parent,
    bad_merkle,
    bad_commitment,
    truncated,
    source_err,
};

pub const BlockSource = struct {
    available: u32,
    produced: u32 = 0,
    tag_base: u64,
    nonce: u64 = 0,
    fault: SourceFault = .none,
    fault_at: u32 = 0,
    captured: u32 = 0,
    bodies: [max_group][512]u8 = undefined,
    lens: [max_group]u16 = undefined,

    pub fn next(
        self: *BlockSource,
        parent: *const ledger.State,
        scratch: *[c.max_block]u8,
    ) !?[]const u8 {
        assert(self.available <= max_group + 4);
        if (self.produced >= self.available) return null;
        const idx_n = self.produced;
        self.produced += 1;
        if (self.fault == .source_err and idx_n == self.fault_at) return error.SourceFailed;
        const raw = try build_regtest_block(
            parent,
            self.tag_base +% idx_n,
            self.nonce,
            scratch[0..512],
        );
        if (self.fault != .none and idx_n == self.fault_at) {
            if (self.fault == .truncated) return raw[0 .. raw.len - 1];
            const off: usize = switch (self.fault) {
                .bad_parent => 4,
                .bad_merkle => 36,
                .bad_commitment => 69,
                else => unreachable,
            };
            scratch[off] ^= 0x41;
            return raw;
        }
        if (self.captured < max_group) {
            @memcpy(self.bodies[self.captured][0..raw.len], raw);
            self.lens[self.captured] = @intCast(raw.len);
            self.captured += 1;
        }
        assert(raw.len <= 512);
        return raw;
    }

    pub fn body(self: *const BlockSource, i: u32) []const u8 {
        assert(i < self.captured and self.lens[i] <= 512);
        return self.bodies[i][0..self.lens[i]];
    }
};

fn session_id(opens: u64) journal.JournalId {
    assert(@sizeOf(journal.JournalId) == 16);
    var id = base_journal_id;
    var le: [8]u8 = undefined;
    std.mem.writeInt(u64, &le, opens, .little);
    for (0..8) |i| id[i] ^= le[i];
    assert(opens == 0 or !std.mem.eql(u8, &id, &base_journal_id));
    return id;
}

const Session = struct {
    g_host: *node.Trial,
    s_host: *node.Trial,
    g_disk: *journal.FaultStore,
    mapped: bool,
    opens: u64 = 0,
};

pub const Runner = struct {
    g_mem: node.Trial.Memory,
    s_mem: node.Trial.Memory,
    g_staged: [disk_size]u8,
    g_durable: [disk_size]u8,
    s_staged: [disk_size]u8,
    s_durable: [disk_size]u8,
    src: BlockSource = .{ .available = 0, .tag_base = 1 },
    fault: Fault = .none,
    last_digest: c.Hash = c.zero,

    pub fn eval(self: *Runner, program: *const Program) FailureClass {
        assert(program.len <= max_ops);
        var g_disk = journal.FaultStore.init(&self.g_staged, &self.g_durable);
        var s_disk = journal.FaultStore.init(&self.s_staged, &self.s_durable);
        var g_host: node.Trial = undefined;
        var s_host: node.Trial = undefined;
        const map: ?[]const u8 = if (program.mapped) &self.g_staged else null;
        const sid0 = session_id(0);
        g_host.open_mapped(&self.g_mem, &g_disk, .regtest, sid0, fixed_now, false, map) catch
            return .error_mismatch;
        s_host.open(&self.s_mem, &s_disk, .regtest, sid0, fixed_now) catch
            return .error_mismatch;
        var sess = Session{
            .g_host = &g_host,
            .s_host = &s_host,
            .g_disk = &g_disk,
            .mapped = program.mapped,
        };
        var h = c.hash_init("ZakuraGrpMod0001".*);
        var i: u32 = 0;
        while (i < program.len) : (i += 1) {
            const op = program.ops[i];
            const err = self.step(&sess, op, i);
            if (err != .none) return err;
            const eq = verify_equal(sess.g_host, sess.s_host);
            if (eq != .none) return eq;
            h.update(&sess.g_host.catalog.tip());
            h.update(&[_]u8{ @intFromEnum(op.kind), @truncate(sess.g_host.catalog.height) });
        }
        assert(i == program.len);
        h.final(&self.last_digest);
        return .none;
    }

    fn step(self: *Runner, sess: *Session, op: Op, seq: u32) FailureClass {
        assert(seq < max_ops and !sess.g_host.stopped and !sess.s_host.stopped);
        const res = switch (op.kind) {
            .append_group => self.exec_append_group(sess, op, seq),
            .append_bad_size => self.exec_bad_size(sess, op),
            .append_corrupt => self.exec_corrupt(sess, op, seq),
            .append_disk_fault => self.exec_disk_fault(sess, op, seq),
            .accept_single => exec_accept_single(sess, op, seq),
            .fork_guard => self.exec_fork_guard(sess, op, seq),
            .rollback => exec_rollback(sess, op),
            .crash_reopen => self.exec_reopen(sess),
        };
        assert(res != .none or !sess.g_host.stopped);
        return res;
    }

    fn exec_append_group(self: *Runner, sess: *Session, op: Op, seq: u32) FailureClass {
        const room = max_chain -| sess.g_host.catalog.height;
        if (room == 0) return .none;
        const limit: u32 = 1 + (@as(u32, op.limit) % max_group);
        const avail: u32 = @min(room, @as(u32, op.avail) % (max_group + 2));
        const want_n = @min(limit, avail);
        const stamp0 = sess.g_host.index.stamp;
        const dur0 = sess.g_disk.durable_bytes().len;

        self.src = .{
            .available = avail,
            .tag_base = (@as(u64, op.tag) << 12) | (@as(u64, seq) << 4) | 1,
            .nonce = op.arg,
        };
        const got = sess.g_host.append_offline(&self.src, limit, fixed_now) catch
            return .error_mismatch;
        if (got != want_n) return .count_mismatch;
        if (want_n == 0) {
            if (!sess.g_host.index.stamp.same(stamp0)) return .generation_mismatch;
            if (sess.g_disk.durable_bytes().len != dur0) return .disk_mismatch;
            return .none;
        }
        if (sess.g_host.index.stamp.generation != stamp0.generation + want_n) {
            return .generation_mismatch;
        }
        if (self.fault == .partial_eof_bug and avail > 0 and avail < limit) return .injected_bug_a;
        if (self.fault == .class_slide_guard) {
            return if (avail > 0 and avail < limit) .injected_bug_a else .injected_bug_b;
        }
        assert(self.src.captured == want_n);
        for (0..want_n) |k| {
            _ = sess.s_host.accept(self.src.body(@intCast(k)), fixed_now) catch
                return .error_mismatch;
        }
        assert(sess.g_host.catalog.height == sess.s_host.catalog.height);
        return .none;
    }

    fn exec_bad_size(self: *Runner, sess: *Session, op: Op) FailureClass {
        const bad: u32 = if (op.flag) journal.replacement_max + 1 else 0;
        const stamp0 = sess.g_host.index.stamp;
        const dur0 = sess.g_disk.durable_bytes().len;
        self.src = .{ .available = 2, .tag_base = 0x9000 +% op.tag };
        if (sess.g_host.append_offline(&self.src, bad, fixed_now)) |_| {
            return .error_mismatch;
        } else |err| if (err != error.InvalidGroupSize) return .error_mismatch;
        if (self.src.produced != 0) return .count_mismatch;
        if (!sess.g_host.index.stamp.same(stamp0)) return .generation_mismatch;
        if (sess.g_disk.durable_bytes().len != dur0) return .disk_mismatch;
        assert(!sess.g_host.stopped);
        assert(self.src.produced == 0);
        return .none;
    }

    fn exec_corrupt(self: *Runner, sess: *Session, op: Op, seq: u32) FailureClass {
        const room = max_chain -| sess.g_host.catalog.height;
        if (room < 2) return .none;
        const limit: u32 = @min(room, 2 + (@as(u32, op.limit) % (max_group - 1)));
        const fault_kind: SourceFault = @enumFromInt(1 + (op.arg % 5));
        const stamp0 = sess.g_host.index.stamp;
        const dur0 = sess.g_disk.durable_bytes().len;
        self.src = .{
            .available = limit,
            .tag_base = (@as(u64, op.tag) << 12) | (@as(u64, seq) << 4) | 0x2000,
            .fault = fault_kind,
            .fault_at = @as(u32, op.avail) % limit,
        };
        if (sess.g_host.append_offline(&self.src, limit, fixed_now)) |_| {
            return .error_mismatch;
        } else |err| {
            const ok = switch (fault_kind) {
                .bad_parent => err == error.WrongParent,
                .bad_merkle => err == error.WrongMerkleRoot,
                .bad_commitment => err == error.WrongCommitment,
                .truncated => err == error.Truncated,
                .source_err => err == error.SourceFailed,
                .none => false,
            };
            if (!ok) return .error_mismatch;
        }
        if (sess.g_host.stopped or sess.g_disk.durable_bytes().len != dur0) return .disk_mismatch;
        if (!sess.g_host.index.stamp.same(stamp0)) return .generation_mismatch;
        assert(!sess.g_host.stopped);
        assert(sess.g_host.index.stamp.same(stamp0));
        return .none;
    }

    fn exec_disk_fault(self: *Runner, sess: *Session, op: Op, seq: u32) FailureClass {
        const room = max_chain -| sess.g_host.catalog.height;
        if (room == 0) return .none;
        const limit: u32 = @min(room, 1 + (@as(u32, op.limit) % max_group));
        const avail: u32 = @min(room, 1 + (@as(u32, op.avail) % max_group));
        const group_n = @min(limit, avail);
        const h0 = sess.g_host.catalog.height;
        self.src = .{
            .available = avail,
            .tag_base = (@as(u64, op.tag) << 12) | (@as(u64, seq) << 4) | 0x4000,
            .nonce = op.arg,
        };
        if (op.flag) {
            // A grouped write also persists a one-sector intent before the block records.
            const intent: u64 = if (limit > 1) journal.sector_bytes else 0;
            const total_w = intent + @as(u64, group_n) * record_size + journal.superblock_bytes;
            const budget: u64 = 128 + (@as(u64, op.arg) * 256) % (total_w - 128);
            assert(budget >= 128 and budget < total_w);
            sess.g_disk.fail_write_after_bytes = budget;
        } else {
            const stages: u32 = if (limit == 1) 2 else 3;
            sess.g_disk.fail_sync_countdown = @as(u32, op.arg) % stages;
        }
        if (sess.g_host.append_offline(&self.src, limit, fixed_now)) |_| {
            sess.g_disk.clear_faults();
            return .disk_mismatch;
        } else |err| if (err != error.IoError) {
            sess.g_disk.clear_faults();
            return .error_mismatch;
        }
        if (!sess.g_host.stopped) return .disk_mismatch;
        var empty_src = BlockSource{ .available = 0, .tag_base = 1 };
        if (sess.g_host.append_offline(&empty_src, 1, fixed_now)) |_| {
            return .disk_mismatch;
        } else |err| if (err != error.RecoveryRequired) return .error_mismatch;

        const r_err = self.exec_reopen(sess);
        if (r_err != .none) return r_err;
        if (self.fault == .disk_fault_bug and group_n >= 2) return .injected_bug_a;
        const h1 = sess.g_host.catalog.height;
        if (h1 == h0) return .none;
        if (h1 == h0 + group_n) {
            for (0..group_n) |k| {
                _ = sess.s_host.accept(self.src.body(@intCast(k)), fixed_now) catch
                    return .error_mismatch;
            }
            assert(sess.g_host.catalog.height == sess.s_host.catalog.height);
            return .none;
        }
        assert(h1 != h0 and h1 != h0 + group_n);
        return .partial_group_durable;
    }

    fn exec_fork_guard(self: *Runner, sess: *Session, op: Op, seq: u32) FailureClass {
        const cur_h = sess.g_host.catalog.height;
        if (cur_h == 0 or cur_h + 2 >= max_chain) return .none;
        const base: u32 = @as(u32, op.arg) % cur_h;
        const lease = sess.g_host.open_fork(base, fixed_now) catch return .error_mismatch;

        const stamp0 = sess.g_host.index.stamp;
        const dur0 = sess.g_disk.durable_bytes().len;
        self.src = .{ .available = 2, .tag_base = 0x7000 +% seq };
        if (sess.g_host.append_offline(&self.src, 2, fixed_now)) |_| {
            return .fork_guard_mismatch;
        } else |err| if (err != error.ForkInProgress) return .fork_guard_mismatch;
        if (self.src.produced != 0 or !sess.g_host.index.stamp.same(stamp0) or
            sess.g_disk.durable_bytes().len != dur0)
        {
            return .fork_guard_mismatch;
        }
        const need = (cur_h - base) + 1;
        if (op.flag and need <= max_group and base + need < max_chain) {
            return self.switch_fork_and_sync(sess, lease, base, need, op, seq);
        }
        if (sess.g_host.open_fork(cur_h, fixed_now)) |_| {
            return .error_mismatch;
        } else |err| if (err != error.InvalidRollback) return .error_mismatch;
        assert(!sess.g_host.competing);
        assert(sess.g_host.catalog.height == cur_h);
        return .none;
    }

    fn switch_fork_and_sync(
        self: *Runner,
        sess: *Session,
        lease: branch.Lease,
        base: u32,
        need: u32,
        op: Op,
        seq: u32,
    ) FailureClass {
        assert(need >= 1 and need <= max_group);
        var buf: [512]u8 = undefined;
        for (0..need) |k| {
            const fork = sess.g_host.candidate(lease) catch return .error_mismatch;
            const tag: u64 = 0x8000_0000_0000_0000 | (@as(u64, op.tag) << 12) |
                (@as(u64, seq) << 4) | k;
            const raw = build_regtest_block(&fork.head, tag, op.arg, &buf) catch
                return .error_mismatch;
            sess.g_host.extend_fork(lease, raw, fixed_now) catch return .error_mismatch;
            @memcpy(self.src.bodies[k][0..raw.len], raw);
            self.src.lens[k] = @intCast(raw.len);
        }
        self.src.captured = need;
        _ = sess.g_host.select_fork(lease) catch return .error_mismatch;
        sess.s_host.rollback(base, fixed_now) catch return .error_mismatch;
        for (0..need) |j| {
            _ = sess.s_host.accept(self.src.body(@intCast(j)), fixed_now) catch
                return .error_mismatch;
        }
        assert(!sess.g_host.competing);
        assert(sess.g_host.catalog.height == base + need);
        return .none;
    }

    fn exec_reopen(self: *Runner, sess: *Session) FailureClass {
        sess.g_disk.crash_drop_unflushed();
        sess.g_disk.clear_faults();
        sess.opens +%= 1;
        const map: ?[]const u8 = if (sess.mapped) &self.g_staged else null;
        const sid = session_id(sess.opens);
        const g = sess.g_host;
        g.open_mapped(&self.g_mem, sess.g_disk, .regtest, sid, fixed_now, false, map) catch
            return .disk_mismatch;
        assert(!sess.g_host.stopped);
        assert(sess.opens > 0);
        return .none;
    }
};

fn exec_accept_single(sess: *Session, op: Op, seq: u32) FailureClass {
    if (sess.g_host.catalog.height + 1 >= max_chain) return .none;
    var buf: [512]u8 = undefined;
    const tag: u64 = (@as(u64, op.tag) << 12) | (@as(u64, seq) << 4) | 0x1000;
    const raw = build_regtest_block(&sess.g_host.head, tag, op.arg, &buf) catch
        return .error_mismatch;
    _ = sess.g_host.accept(raw, fixed_now) catch return .error_mismatch;
    _ = sess.s_host.accept(raw, fixed_now) catch return .error_mismatch;
    assert(sess.g_host.catalog.height == sess.s_host.catalog.height);
    assert(std.mem.eql(u8, &sess.g_host.catalog.tip(), &sess.s_host.catalog.tip()));
    return .none;
}

fn exec_rollback(sess: *Session, op: Op) FailureClass {
    const h = sess.g_host.catalog.height;
    if (h == 0) return .none;
    const target: u32 = @as(u32, op.arg) % h;
    sess.g_host.rollback(target, fixed_now) catch return .error_mismatch;
    sess.s_host.rollback(target, fixed_now) catch return .error_mismatch;
    assert(sess.g_host.catalog.height == target);
    assert(sess.s_host.catalog.height == target);
    return .none;
}

pub fn verify_equal(g: *const node.Trial, s: *const node.Trial) FailureClass {
    if (g.stopped or s.stopped) return .disk_mismatch;
    if (g.catalog.height != s.catalog.height or g.head.chain.height != s.head.chain.height) {
        return .height_mismatch;
    }
    if (!std.mem.eql(u8, &g.catalog.tip(), &s.catalog.tip()) or
        !std.mem.eql(u8, &g.head.chain.tip, &s.head.chain.tip) or
        !std.mem.eql(u8, &g.index.stamp.tip, &s.index.stamp.tip))
    {
        return .tip_mismatch;
    }
    if (g.head.chain.work != s.head.chain.work or
        !std.mem.eql(i64, &g.head.balances, &s.head.balances) or
        !std.meta.eql(g.head.tree.root(), s.head.tree.root()) or
        !std.meta.eql(g.head.notes.roots, s.head.notes.roots) or
        !std.mem.eql(u8, &g.head.sprout_tree.root(), &s.head.sprout_tree.root()))
    {
        return .state_mismatch;
    }
    if (g.index.live != s.index.live or g.index.used != s.index.used) return .index_mismatch;
    var h: u32 = 0;
    while (h <= g.catalog.height) : (h += 1) {
        if (!std.mem.eql(u8, &g.catalog.entries[h].hash, &s.catalog.entries[h].hash)) {
            return .body_mismatch;
        }
        const gb = g.catalog.at(h) catch return .body_mismatch;
        const sb = s.catalog.at(h) catch return .body_mismatch;
        if (!std.mem.eql(u8, gb, sb)) return .body_mismatch;
    }
    assert(h == g.catalog.height + 1);
    assert(g.catalog.height == s.catalog.height);
    return .none;
}

pub fn generate(case_seed: u64) Program {
    var rng = Random{ .state = case_seed };
    var prog = Program{
        .mapped = (case_seed & 1) == 1,
        .len = 6 + rng.below(max_ops - 6 + 1),
    };
    assert(prog.len >= 6 and prog.len <= max_ops);
    prog.ops[0] = .{
        .kind = .append_group,
        .limit = @intCast(2 + rng.below(4)),
        .avail = @intCast(2 + rng.below(5)),
        .arg = @intCast(rng.below(4)),
        .tag = @intCast(1 + rng.below(500)),
    };
    var i: u32 = 1;
    while (i < prog.len) : (i += 1) {
        const r = rng.below(100);
        const kind: OpKind = if (r < 34) .append_group else if (r < 42)
            .append_bad_size
        else if (r < 58) .append_corrupt else if (r < 70)
            .append_disk_fault
        else if (r < 80) .accept_single else if (r < 89)
            .fork_guard
        else if (r < 95) .rollback else .crash_reopen;
        prog.ops[i] = .{
            .kind = kind,
            .limit = @intCast(rng.below(max_group)),
            .avail = @intCast(rng.below(max_group + 2)),
            .arg = @intCast(rng.below(8)),
            .tag = @intCast(1 + rng.below(1000)),
            .flag = rng.below(2) == 0,
        };
    }
    assert(i == prog.len);
    return prog;
}

/// Runs `cases` independent deterministic `groups` cases starting at `seed`.
/// Allocates one reusable `Runner` up front; zero hot-path allocations.
pub fn run(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
) Error!Report {
    assert(@sizeOf(Report) >= 48);
    assert(@sizeOf(Failure) >= 256);
    return run_with_fault(allocator, seed, cases, failure, .none);
}

pub fn run_with_fault(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
    fault: Fault,
) Error!Report {
    if (cases == 0 or cases > max_cases) return error.InvalidCaseCount;
    failure.* = .{};
    const runner = try allocator.create(Runner);
    defer allocator.destroy(runner);
    runner.fault = fault;

    var hasher = c.hash_init("ZakuraGrpRun0001".*);
    var total_steps: u64 = 0;
    var i: u32 = 0;
    while (i < cases) : (i += 1) {
        const case_seed = seed +% i;
        var prog = generate(case_seed);
        const class = runner.eval(&prog);
        if (class != .none) {
            const shrunk = shrink(runner, &prog, class, default_shrink_budget);
            var sum_buf: [200]u8 = undefined;
            const summary = prog.format_summary(&sum_buf);
            failure.* = .{
                .seed = case_seed,
                .steps = shrunk.original_steps,
                .minimized = shrunk.minimized_steps,
                .class = shrunk.class,
                .case_index = i,
                .shrink_rounds = shrunk.evals,
            };
            failure.set_detail(summary);
            return error.PropertyFailed;
        }
        total_steps += prog.len;
        var seed_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &seed_le, case_seed, .little);
        hasher.update(&seed_le);
        hasher.update(&runner.last_digest);
    }
    assert(i == cases);
    assert(total_steps >= cases);
    var out_digest: [32]u8 = undefined;
    hasher.final(&out_digest);
    return .{ .seed = seed, .cases = cases, .steps = total_steps, .digest = out_digest };
}

test {
    _ = @import("group_test.zig");
}
