//! Independent deterministic first-class property testing runner (`utxo`) for
//! `src/state/utxo_stats.zig` and `src/state/index/root.zig` with reproducible case IDs (`seed +%
//! i`)
//! and failure-class-preserving bounded shrinking.
//!
//! Independently re-evaluates every `TxOutSetInfo` field from a brute-force active-UTXO
//! set without calling `rpc_control.compute_txoutset_info` or `rpc_control.hash_utxo_entry`:
//!   - Distinct `txid` counts shared across legacy (namespace `0`) and ZIP 273 PQ
//!     (namespace `9`) outputs, multiple outputs per `txid`, and free-list reuse
//!   - Independent BLAKE2b-256 (`"ZcashUtxoEntry01"`) modular `u256` commitment over
//!     `key[37] || height_le[4] || coinbase_u8[1] || amount_i64_le[8] || script`
//!   - Incremental `.published` delta vs. full-table rebuild paths across linear blocks,
//!     empty/no-op syncs, staged overlay discards, `undo_last` reversals, competing-branch
//!     fork rebuilds, multi-block generation gaps, compaction, and in-place table resize
//!   - Interleaved non-UTXO index namespaces (`1..8` nullifiers, anchors, Sprout anchors)
//!     and fail-closed negative guards (`NotSynced`, `StaleStats`, `NodeStopped`,
//!     `BalanceMismatch`, `IndexOutOfSync`, `CorruptIndex`, `CapacityExceeded`, `Poisoned`)
//!
//! Provenance & licenses:
//! - PRNG: `seed.Random` (SplitMix64, Steele et al. 2014, public domain / CC0).
//! - Shrinking: bounded delta-debugging chunk removal + arg simplification preserving
//!   exact `FailureClass` (Zeller & Hildebrandt 2002).
//! - `GetBogoSize` overhead (`50`): Bitcoin Core / `zcashd` (`src/rpc/blockchain.cpp`, MIT).
//! - PQ UTXO namespace `9` and `34`-byte lock payload: draft ZIP 273 (MIT).
//! - BLAKE2b-256 (`std.crypto.hash.blake2.Blake2b256`, Zig stdlib, MIT) with
//!   personalization `"ZcashUtxoEntry01"` per `src/rpc/control.zig`.
//! - Clean-room Zig implementation for `zakura-zig`. Zero wall clock; one startup alloc.

const std = @import("std");
const assert = std.debug.assert;
const Blake2b256 = std.crypto.hash.blake2.Blake2b256;
const c = @import("../../common/root.zig").codec;
const idx = @import("../../state/root.zig").index;
const compact = @import("../../state/root.zig").index_compact;
const resize = @import("../../state/root.zig").index_resize;
const ledger = @import("../../state/root.zig").ledger;
const rpc_control = @import("../../rpc/root.zig").control;
const utxo_stats = @import("../../state/root.zig").utxo_stats;
const Random = @import("../../common/root.zig").seed.Random;

pub const max_cases: u32 = 65_536;
pub const max_ops: u32 = 16;
pub const default_shrink_budget: u32 = 128;

const bogo_overhead: u64 = 50;
const pq_namespace: u8 = 9;
const pq_lock_len: u32 = 34;
const commit_personal: [16]u8 = "ZcashUtxoEntry01".*;

const start_cells: u32 = 64;
const max_cells: u32 = 128;
const IndexLimits: idx.Limits = .{
    .cells = max_cells,
    .changes = 32,
    .scripts = 4_096,
    .added_scripts = 1_024,
};
const IndexMem = idx.Memory(IndexLimits);

const stats_head_len: u32 = 8;
const stats_cell_len: u32 = 32;
const max_utxos: u32 = 24;
const max_script: u32 = 40;
const txid_pool_len: u32 = 10;

comptime {
    assert(max_cases == 65_536);
    assert(std.math.isPowerOfTwo(start_cells));
    assert(std.math.isPowerOfTwo(max_cells));
    assert(std.math.isPowerOfTwo(stats_head_len));
    assert(max_script >= pq_lock_len);
    assert(commit_personal.len == 16);
}

pub const Error = std.mem.Allocator.Error || error{ InvalidCaseCount, PropertyFailed };

pub const FailureClass = enum(u8) {
    none,
    height_mismatch,
    tip_mismatch,
    txid_count_mismatch,
    txout_count_mismatch,
    kind_count_mismatch,
    script_bytes_mismatch,
    bogosize_mismatch,
    amount_mismatch,
    commitment_mismatch,
    sync_path_mismatch,
    error_mismatch,
    injected_bug_a,
    injected_bug_b,
};

pub const Report = struct { seed: u64, cases: u32, steps: u64, digest: [32]u8 };

/// Reproducible minimized counterexample populated when `run` returns `error.PropertyFailed`.
/// `detail` points into `storage` while `Failure` stays pinned; `text()` is always copy-safe.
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

/// Test-only fault injection modes proving shrinking and strict class preservation.
pub const Fault = enum(u8) {
    none,
    shared_txid_bug,
    undo_rebuild_bug,
    gap_sync_bug,
    class_slide_guard,
};

pub const OpKind = enum(u8) {
    publish_block,
    noop_sync,
    staged_discard,
    undo_block,
    generation_gap,
    fork_rebuild,
    compact_resize,
    negative_guard,
};

pub const Op = struct {
    kind: OpKind,
    mode: u8 = 0,
    arg: u8 = 0,
    count: u8 = 1,
    tx_sel: u8 = 0,
    vout: u8 = 0,
    tag: u16 = 1,
    flag: bool = false,
};

pub const Program = struct {
    ops: [max_ops]Op = undefined,
    len: u32 = 0,
    stats_seed: u64 = 1,

    pub fn remove_range(self: *const Program, start: u32, count: u32) Program {
        assert(start + count <= self.len and count > 0);
        var out = Program{ .len = self.len - count, .stats_seed = self.stats_seed };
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
        if (step == 0 and op.mode > 0) {
            op.mode = 0;
        } else if (step == 1 and op.arg > 0) {
            op.arg = 0;
        } else if (step == 2 and op.count > 1) {
            op.count -= 1;
        } else if (step == 3 and op.tx_sel > 0) {
            op.tx_sel = 0;
        } else if (step == 4 and op.vout > 0) {
            op.vout = 0;
        } else if (step == 5 and op.tag > 1) {
            op.tag = 1;
        } else if (step == 6 and op.flag) {
            op.flag = false;
        } else return null;
        assert(out.len == self.len);
        return out;
    }

    pub fn format_summary(self: *const Program, out: []u8) []const u8 {
        assert(self.len <= max_ops and out.len >= 64);
        const head = std.fmt.bufPrint(out, "utxo ops={d}:", .{self.len}) catch return out[0..0];
        var pos: usize = head.len;
        var i: u32 = 0;
        while (i < @min(self.len, 6)) : (i += 1) {
            const op = self.ops[i];
            const bang: []const u8 = if (op.flag) "!" else "";
            const piece = std.fmt.bufPrint(out[pos..], " {s}(m{d},c{d}){s}", .{
                @tagName(op.kind), op.mode, op.count, bang,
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
            while (s < 7 and evals.* < max_evals) : (s += 1) {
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

// -----------------------------------------------------------------------------
// Independent Brute-Force Reference Model & Commitment Evaluator
// -----------------------------------------------------------------------------

pub const RefUtxo = struct {
    active: bool = false,
    key: idx.Key = @splat(0),
    amount: i64 = 0,
    height: u32 = 0,
    coinbase: bool = false,
    script_len: u8 = 0,
    script: [max_script]u8 = @splat(0),

    pub fn script_slice(self: *const RefUtxo) []const u8 {
        assert(self.script_len <= max_script);
        assert(!self.active or self.key[0] != pq_namespace or self.script_len == pq_lock_len);
        return self.script[0..self.script_len];
    }
};

pub const ExpectedInfo = struct {
    height: u32,
    best_block: c.Hash,
    transactions: u32,
    txouts: u32,
    legacy_txouts: u32,
    pq_txouts: u32,
    bogosize: u64,
    script_bytes: u64,
    total_amount_zat: i64,
    utxo_commitment: c.Hash,
};

/// Independently computes the documented per-UTXO BLAKE2b-256 (`"ZcashUtxoEntry01"`)
/// 256-bit little-endian integer contribution without calling production code.
pub fn independent_entry_u256(
    key: *const idx.Key,
    height: u32,
    coinbase: bool,
    amount: i64,
    script: []const u8,
) u256 {
    assert(key[0] == 0 or (key[0] == pq_namespace and script.len == pq_lock_len));
    assert(amount >= 0 and amount <= c.max_money);
    var hasher = Blake2b256.init(.{ .context = commit_personal });
    var meta: [13]u8 = undefined;
    std.mem.writeInt(u32, meta[0..4], height, .little);
    meta[4] = @intFromBool(coinbase);
    std.mem.writeInt(i64, meta[5..13], amount, .little);
    hasher.update(key);
    hasher.update(&meta);
    hasher.update(script);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return std.mem.readInt(u256, &out, .little);
}

const RefState = struct {
    utxos: [max_utxos]RefUtxo = [_]RefUtxo{.{}} ** max_utxos,
    count: u32 = 0,
    height: u32 = 0,
    tip: c.Hash = c.zero,
    balance: i64 = 0,

    fn reset(self: *RefState, genesis_tip: c.Hash) void {
        const utxos = &self.utxos;
        for (utxos) |*u| u.active = false;
        self.count = 0;
        self.height = 0;
        self.tip = genesis_tip;
        self.balance = 0;
        assert(self.count == 0 and self.balance == 0);
        assert(std.mem.eql(u8, &self.tip, &genesis_tip));
    }

    fn copy_from(dst: *RefState, src: *const RefState) void {
        assert(src.count <= max_utxos);
        assert(src.balance >= 0);
        @memcpy(std.mem.asBytes(dst), std.mem.asBytes(src));
    }

    fn find_key(self: *const RefState, key: *const idx.Key) ?u32 {
        assert(self.count <= max_utxos);
        const utxos = &self.utxos;
        var i: u32 = 0;
        while (i < max_utxos) : (i += 1) {
            const u = &utxos[i];
            if (u.active and std.mem.eql(u8, &u.key, key)) return i;
        }
        assert(i == max_utxos);
        return null;
    }

    fn nth_active(self: *const RefState, n: u32) u32 {
        assert(n < self.count);
        const utxos = &self.utxos;
        var rem = n;
        var i: u32 = 0;
        while (i < max_utxos) : (i += 1) {
            const u = &utxos[i];
            if (!u.active) continue;
            if (rem == 0) return i;
            rem -= 1;
        }
        unreachable;
    }

    fn add(
        self: *RefState,
        key: idx.Key,
        amount: i64,
        height: u32,
        coinbase: bool,
        script: []const u8,
    ) void {
        assert(self.count < max_utxos);
        assert(script.len <= max_script);
        assert(self.find_key(&key) == null);
        const utxos = &self.utxos;
        var slot: u32 = max_utxos;
        var i: u32 = 0;
        while (i < max_utxos) : (i += 1) {
            const u = &utxos[i];
            if (!u.active) {
                slot = i;
                break;
            }
        }
        assert(slot < max_utxos);
        const u = &utxos[slot];
        u.active = true;
        u.key = key;
        u.amount = amount;
        u.height = height;
        u.coinbase = coinbase;
        u.script_len = @intCast(script.len);
        @memcpy(u.script[0..script.len], script);
        self.count += 1;
        self.balance += amount;
    }

    fn remove_slot(self: *RefState, slot: u32) i64 {
        const utxos = &self.utxos;
        const u = &utxos[slot];
        assert(slot < max_utxos and u.active);
        const amt = u.amount;
        u.active = false;
        self.count -= 1;
        self.balance -= amt;
        assert(self.balance >= 0);
        return amt;
    }

    fn has_shared_legacy_pq_txid(self: *const RefState) bool {
        assert(self.count <= max_utxos);
        const utxos = &self.utxos;
        var i: u32 = 0;
        while (i < max_utxos) : (i += 1) {
            const a = &utxos[i];
            if (!a.active or a.key[0] != 0) continue;
            var j: u32 = 0;
            while (j < max_utxos) : (j += 1) {
                const b = &utxos[j];
                if (!b.active or b.key[0] != pq_namespace) continue;
                if (std.mem.eql(u8, a.key[1..33], b.key[1..33])) return true;
            }
        }
        assert(i == max_utxos);
        return false;
    }

    /// Brute-force O(N^2) evaluation of all `TxOutSetInfo` fields from raw active entries.
    fn compute_expected(self: *const RefState) ExpectedInfo {
        assert(self.count <= max_utxos);
        const utxos = &self.utxos;
        var distinct_txids: u32 = 0;
        var txouts: u32 = 0;
        var legacy: u32 = 0;
        var pq: u32 = 0;
        var script_bytes: u64 = 0;
        var bogosize: u64 = 0;
        var total_amount: i128 = 0;
        var commit_acc: u256 = 0;

        var i: u32 = 0;
        while (i < max_utxos) : (i += 1) {
            const u = &utxos[i];
            if (!u.active) continue;
            var seen_earlier = false;
            var j: u32 = 0;
            while (j < i) : (j += 1) {
                const prev = &utxos[j];
                if (prev.active and std.mem.eql(u8, prev.key[1..33], u.key[1..33])) {
                    seen_earlier = true;
                    break;
                }
            }
            if (!seen_earlier) distinct_txids += 1;
            txouts += 1;
            if (u.key[0] == 0) legacy += 1 else pq += 1;
            script_bytes += u.script_len;
            bogosize += bogo_overhead + u.script_len;
            total_amount += u.amount;
            commit_acc +%= independent_entry_u256(
                &u.key,
                u.height,
                u.coinbase,
                u.amount,
                u.script_slice(),
            );
        }
        assert(txouts == self.count and txouts == legacy + pq);
        var commit_bytes: c.Hash = undefined;
        std.mem.writeInt(u256, &commit_bytes, commit_acc, .little);
        return .{
            .height = self.height,
            .best_block = self.tip,
            .transactions = distinct_txids,
            .txouts = txouts,
            .legacy_txouts = legacy,
            .pq_txouts = pq,
            .bogosize = bogosize,
            .script_bytes = script_bytes,
            .total_amount_zat = @intCast(total_amount),
            .utxo_commitment = commit_bytes,
        };
    }
};

fn compare_info(got: rpc_control.TxOutSetInfo, want: ExpectedInfo) FailureClass {
    assert(want.txouts == want.legacy_txouts + want.pq_txouts);
    assert(want.transactions <= want.txouts);
    if (got.height != want.height) return .height_mismatch;
    if (!std.mem.eql(u8, &got.best_block, &want.best_block)) return .tip_mismatch;
    if (got.transactions != want.transactions) return .txid_count_mismatch;
    if (got.txouts != want.txouts) return .txout_count_mismatch;
    if (got.legacy_txouts != want.legacy_txouts or got.pq_txouts != want.pq_txouts) {
        return .kind_count_mismatch;
    }
    if (got.script_bytes != want.script_bytes) return .script_bytes_mismatch;
    if (got.bogosize != want.bogosize) return .bogosize_mismatch;
    if (got.total_amount_zat != want.total_amount_zat) return .amount_mismatch;
    if (!std.mem.eql(u8, &got.utxo_commitment, &want.utxo_commitment)) return .commitment_mismatch;
    return .none;
}

fn make_key(is_pq: bool, txid: c.Hash, vout: u32) idx.Key {
    var k = idx.outpoint(txid, vout);
    if (is_pq) k[0] = pq_namespace;
    assert(k[0] == (if (is_pq) pq_namespace else 0));
    assert(std.mem.readInt(u32, k[33..37], .little) == vout);
    return k;
}

fn synth_hash(domain: u8, tag: u64) c.Hash {
    assert(domain != 0);
    var buf: [9]u8 = undefined;
    buf[0] = domain;
    std.mem.writeInt(u64, buf[1..9], tag, .little);
    var out: c.Hash = undefined;
    Blake2b256.hash(&buf, &out, .{});
    assert(!std.mem.eql(u8, &out, &c.zero));
    return out;
}

fn make_script(is_pq: bool, mode: u8, tag: u16, buf: *[max_script]u8) []const u8 {
    assert(buf.len == max_script);
    if (is_pq) {
        buf[0] = 0;
        buf[1] = 1;
        const h = synth_hash(0x90, (@as(u64, mode) << 16) | tag);
        @memcpy(buf[2..pq_lock_len], &h);
        assert(buf[0] == 0 and buf[1] == 1);
        return buf[0..pq_lock_len];
    }
    const lengths = [_]u32{ 0, 1, 2, 11, 25, 34, 38 };
    const len = lengths[mode % lengths.len];
    var i: u32 = 0;
    while (i < len) : (i += 1) {
        buf[i] = @truncate((@as(u32, tag) +% i *% 31) ^ 0x51);
    }
    assert(len <= max_script);
    return buf[0..len];
}

fn find_colliding_vout(is_pq: bool, txid: c.Hash, target_slot: u32, table_len: usize) u32 {
    const mask: u32 = @intCast(table_len - 1);
    assert(std.math.isPowerOfTwo(table_len) and target_slot < table_len);
    var v: u32 = 64;
    while (v < 64 + 16_384) : (v += 1) {
        const k = make_key(is_pq, txid, v);
        const h: u32 = @truncate(std.hash.Wyhash.hash(0, &k));
        if ((h & mask) == target_slot) return v;
    }
    unreachable;
}

// -----------------------------------------------------------------------------
// Stateful Zero-Hot-Path-Allocation Runner
// -----------------------------------------------------------------------------

pub const Runner = struct {
    mem: IndexMem,
    spare_mem: IndexMem,
    index: idx.Index,
    head: ledger.State,
    genesis_tip: c.Hash,
    stats_heads: [stats_head_len]u32,
    stats_cells: [stats_cell_len]utxo_stats.Entry,
    stats: utxo_stats.Stats,
    ref: RefState,
    prev_ref: RefState,
    prev_valid: bool,
    fork_ref: RefState,
    fork_valid: bool,
    txids: [txid_pool_len]c.Hash,
    tip_seq: u64,
    noise_seq: u64,
    fault: Fault,
    last_digest: c.Hash,

    pub fn init_in_place(self: *Runner) !void {
        const mem = &self.mem;
        const head = &self.head;
        const reg_chain = try @import("../../consensus/root.zig").headers.Chain.init(.regtest);
        var boot_idx = try resize.init_prefix(mem, reg_chain.tip, start_cells);
        head.* = try ledger.State.init(.regtest, &boot_idx);
        self.genesis_tip = reg_chain.tip;
        self.fault = .none;
        self.last_digest = c.zero;
        assert(head.chain.network == .regtest);
        assert(head.chain.count == 1);
    }

    fn reset_case(self: *Runner, stats_seed: u64) FailureClass {
        const mem = &self.mem;
        const head = &self.head;
        const ix = &self.index;
        const stats = &self.stats;
        const ref = &self.ref;
        const txids = &self.txids;

        ix.* = resize.init_prefix(mem, self.genesis_tip, start_cells) catch {
            return .error_mismatch;
        };
        head.chain.network = .regtest;
        head.chain.height = 0;
        head.chain.tip = self.genesis_tip;
        head.chain.count = 1;
        head.modern = false;
        head.balances = @splat(0);
        ref.reset(self.genesis_tip);
        self.prev_valid = false;
        self.fork_valid = false;
        self.tip_seq = 1;
        self.noise_seq = 1;

        var i: u32 = 0;
        while (i < txid_pool_len) : (i += 1) {
            txids[i] = synth_hash(0x41, (stats_seed ^ 0x9e37_79b9) +% i);
        }
        stats.init(&self.stats_heads, &self.stats_cells, stats_seed) catch return .error_mismatch;
        if (stats.get(head, ix)) |_| return .error_mismatch else |err| {
            if (err != error.NotSynced) return .error_mismatch;
        }
        stats.sync(head, ix) catch return .error_mismatch;
        if (stats.rebuilds != 1 or stats.incremental_updates != 0) return .sync_path_mismatch;
        assert(ix.live == 0 and ref.count == 0);
        return self.check_matches();
    }

    pub fn eval(self: *Runner, program: *const Program) FailureClass {
        assert(program.len <= max_ops);
        const init_err = self.reset_case(program.stats_seed);
        if (init_err != .none) return init_err;

        var hasher = c.hash_init("ZakuraUtxoMod001".*);
        const stats = &self.stats;
        const head = &self.head;
        const ix = &self.index;
        var i: u32 = 0;
        while (i < program.len) : (i += 1) {
            const op = program.ops[i];
            const err = self.step(op, i);
            if (err != .none) return err;
            const info = stats.get(head, ix) catch return .error_mismatch;
            const ref = &self.ref;
            if (self.fault == .shared_txid_bug and ref.has_shared_legacy_pq_txid()) {
                return .injected_bug_a;
            }
            if (self.fault == .class_slide_guard and op.kind == .noop_sync and op.flag and
                ref.count >= 1)
            {
                if (ref.has_shared_legacy_pq_txid()) return .injected_bug_a;
                return .injected_bug_b;
            }
            hasher.update(&[_]u8{
                @intFromEnum(op.kind),
                @truncate(info.transactions),
                @truncate(info.txouts),
                @truncate(info.height),
            });
            hasher.update(info.utxo_commitment[0..8]);
        }
        assert(i == program.len);
        hasher.final(&self.last_digest);
        return .none;
    }

    fn step(self: *Runner, op: Op, seq: u32) FailureClass {
        const ref = &self.ref;
        assert(seq < max_ops);
        assert(ref.count <= max_utxos);
        return switch (op.kind) {
            .publish_block => self.exec_publish_block(op, seq),
            .noop_sync => self.exec_noop_sync(op),
            .staged_discard => self.exec_staged_discard(op, seq),
            .undo_block => self.exec_undo_block(),
            .generation_gap => self.exec_generation_gap(op, seq),
            .fork_rebuild => self.exec_fork_rebuild(op, seq),
            .compact_resize => self.exec_compact_resize(op),
            .negative_guard => self.exec_negative_guard(op, seq),
        };
    }

    fn check_matches(self: *const Runner) FailureClass {
        const stats = &self.stats;
        const head = &self.head;
        const ix = &self.index;
        const ref = &self.ref;
        const got = stats.get(head, ix) catch return .error_mismatch;
        const want = ref.compute_expected();
        const diff = compare_info(got, want);
        assert(head.balances[0] == ref.balance);
        assert(stats.txouts == got.txouts);
        return diff;
    }

    fn apply_block_mutations(self: *Runner, op: Op, seq: u32, sync_after: bool) FailureClass {
        const ix = &self.index;
        const head = &self.head;
        const ref = &self.ref;
        const prev = &self.prev_ref;
        const stats = &self.stats;

        if (ix.used > IndexLimits.scripts - 1_024) {
            const err = self.run_compact_internal();
            if (err != .none) return err;
            if (sync_after) {
                stats.sync(head, ix) catch return .error_mismatch;
            }
        }
        prev.copy_from(ref);
        if (!self.fork_valid and ref.count >= 2) {
            (&self.fork_ref).copy_from(ref);
            self.fork_valid = true;
        }
        const before_rebuilds = stats.rebuilds;
        const before_inc = stats.incremental_updates;
        const can_delta = sync_after and stats.synced and !stats.poisoned and
            ix.stamp.same(stats.stamp) and head.chain.height == stats.height;

        ix.begin(ix.stamp) catch return .error_mismatch;
        const next_h = head.chain.height + 1;
        const delta = self.stage_utxo_ops(op, seq, next_h);
        const next_tip = synth_hash(0x71, self.tip_seq);
        self.tip_seq += 1;
        ix.publish(next_tip);
        head.chain.height = next_h;
        head.chain.tip = next_tip;
        head.balances[0] += delta;
        ref.height = next_h;
        ref.tip = next_tip;
        self.prev_valid = true;
        assert(head.balances[0] == ref.balance);

        if (!sync_after) return .none;
        if (stats.get(head, ix)) |_| return .error_mismatch else |err| {
            if (err != error.StaleStats) return .error_mismatch;
        }
        stats.sync(head, ix) catch return .error_mismatch;
        if (can_delta) {
            if (stats.rebuilds != before_rebuilds or stats.incremental_updates != before_inc + 1) {
                return .sync_path_mismatch;
            }
        }
        return self.check_matches();
    }

    fn stage_utxo_ops(self: *Runner, op: Op, seq: u32, next_h: u32) i64 {
        const ix = &self.index;
        const ref = &self.ref;
        assert(ix.state == .preparing);
        var delta: i64 = 0;

        // Mode 3: force exact same-slot collision replacement (spend old, insert colliding new).
        if (op.mode == 3 and ref.count > 0) {
            delta += self.stage_same_slot_replace(op, seq, next_h);
        } else {
            // Spend 0..2 existing UTXOs first.
            const spends: u32 = if (ref.count > 0 and (op.mode == 1 or op.count >= 2))
                @min(ref.count, 1 + @as(u32, op.arg % 2))
            else
                0;
            var s: u32 = 0;
            while (s < spends) : (s += 1) {
                const slot = ref.nth_active((@as(u32, op.arg) + s) % ref.count);
                const utxos = &ref.utxos;
                const key = (&utxos[slot]).key;
                _ = ix.spend(key) catch break;
                delta -= ref.remove_slot(slot);
            }
            // Insert 1..3 outputs (incl. shared txid across legacy + PQ, multi-vout, zero-amount).
            const adds: u32 = 1 + @as(u32, op.count % 3);
            var a: u32 = 0;
            while (a < adds and ref.count < max_utxos) : (a += 1) {
                delta += self.stage_one_insert(op, seq, next_h, a);
            }
        }
        // Optional intra-block create + immediate spend (net zero UTXO delta).
        if (op.flag) {
            var sbuf: [max_script]u8 = undefined;
            const scr = make_script(false, 2, op.tag, &sbuf);
            const tmp_k = make_key(false, synth_hash(0x55, self.noise_seq), 0);
            self.noise_seq += 1;
            if (ix.insert(tmp_k, .{
                .amount = 777,
                .height = next_h,
                .coinbase = false,
                .script = scr,
            })) |_| {
                _ = ix.spend(tmp_k) catch unreachable;
            } else |_| {}
        }
        // Interleave non-UTXO tags (nullifiers, anchors, Sprout anchors) to verify exclusion.
        if (op.mode == 2 or op.flag) {
            const nh = synth_hash(0x66, self.noise_seq);
            self.noise_seq += 1;
            const tag_sel = (op.arg +% @as(u8, @truncate(seq))) % 5;
            if (tag_sel == 0) {
                ix.mark(idx.nullifier(.sapling, nh), next_h) catch {};
            } else if (tag_sel == 1) {
                ix.mark(idx.anchor(.orchard, nh), next_h) catch {};
            } else if (tag_sel == 2) {
                ix.mark(idx.nullifier(.ironwood, nh), next_h) catch {};
            } else if (tag_sel == 3) {
                ix.mark(idx.sprout_nullifier(nh), next_h) catch {};
            } else {
                ix.insert_sprout_anchor(nh, next_h, "sprout-root") catch {};
            }
        }
        assert(ix.state == .preparing);
        return delta;
    }

    fn stage_one_insert(self: *Runner, op: Op, seq: u32, next_h: u32, sub: u32) i64 {
        const ix = &self.index;
        const ref = &self.ref;
        const txids = &self.txids;
        assert(ref.count < max_utxos);
        // Mode 0/4 shares the same txid across legacy + PQ outputs; mode 2 varies txids.
        const tid_idx: u32 = if (op.mode == 0 or op.mode == 4)
            @as(u32, op.tx_sel) % txid_pool_len
        else
            (@as(u32, op.tx_sel) + sub) % txid_pool_len;
        const txid = txids[tid_idx];
        const sub8: u8 = @truncate(sub);
        const is_pq = if (op.mode == 4) (sub & 1) == 1 else ((op.mode +% sub8) & 1) == 1;
        const vout: u32 = (@as(u32, op.vout) + sub) % 16;
        const key = make_key(is_pq, txid, vout);
        if (ref.find_key(&key) != null) return 0;

        var sbuf: [max_script]u8 = undefined;
        const scr = make_script(is_pq, op.arg +% @as(u8, @truncate(sub)), op.tag, &sbuf);
        const amount: i64 = if (op.mode == 2 and sub == 0)
            0
        else if (op.flag and sub == 0)
            @as(i64, 5_000_000_000) + @as(i64, op.tag)
        else
            @as(i64, 100 + @as(u32, op.tag) * 7 + seq + sub);
        const coinbase = (sub == 0) and ((op.arg & 1) == 1);
        ix.insert(key, .{
            .amount = amount,
            .height = next_h,
            .coinbase = coinbase,
            .script = scr,
        }) catch return 0;
        ref.add(key, amount, next_h, coinbase, scr);
        assert(ref.find_key(&key) != null);
        return amount;
    }

    fn stage_same_slot_replace(self: *Runner, op: Op, seq: u32, next_h: u32) i64 {
        const ix = &self.index;
        const ref = &self.ref;
        const txids = &self.txids;
        assert(ref.count > 0);
        const slot_r = ref.nth_active(op.arg % ref.count);
        const utxos = &ref.utxos;
        const old_key = (&utxos[slot_r]).key;

        var table_slot: u32 = std.math.maxInt(u32);
        for (ix.table, 0..) |*cell, i| {
            if (cell.tag == .present and std.mem.eql(u8, &cell.key, &old_key)) {
                table_slot = @intCast(i);
                break;
            }
        }
        assert(table_slot < ix.table.len);
        _ = ix.spend(old_key) catch return 0;
        var delta: i64 = -ref.remove_slot(slot_r);

        const is_pq = (op.vout & 1) == 1;
        const txid = txids[(@as(u32, op.tx_sel) + 1) % txid_pool_len];
        const col_vout = find_colliding_vout(is_pq, txid, table_slot, ix.table.len);
        const new_key = make_key(is_pq, txid, col_vout);
        if (ref.find_key(&new_key) != null) return delta;
        var sbuf: [max_script]u8 = undefined;
        const scr = make_script(is_pq, op.arg, op.tag +% @as(u16, @truncate(seq)), &sbuf);
        const amt: i64 = 1_500 + @as(i64, op.tag);
        ix.insert(new_key, .{
            .amount = amt,
            .height = next_h,
            .coinbase = op.flag,
            .script = scr,
        }) catch return delta;
        ref.add(new_key, amt, next_h, op.flag, scr);
        delta += amt;
        return delta;
    }

    fn exec_publish_block(self: *Runner, op: Op, seq: u32) FailureClass {
        const ref = &self.ref;
        assert(seq < max_ops);
        assert(ref.count <= max_utxos);
        return self.apply_block_mutations(op, seq, true);
    }

    fn exec_noop_sync(self: *Runner, op: Op) FailureClass {
        const stats = &self.stats;
        const head = &self.head;
        const ix = &self.index;
        assert(stats.synced and !stats.poisoned);
        const reb0 = stats.rebuilds;
        const inc0 = stats.incremental_updates;

        if (!op.flag) {
            // Pure unchanged sync: MUST be a complete no-op (no rebuild, no incremental update).
            stats.sync(head, ix) catch return .error_mismatch;
            if (stats.rebuilds != reb0 or stats.incremental_updates != inc0) {
                return .sync_path_mismatch;
            }
            return self.check_matches();
        }
        // Empty published block (changed == 0): linear incremental update with zero delta.
        const prev = &self.prev_ref;
        const ref = &self.ref;
        prev.copy_from(ref);
        ix.begin(ix.stamp) catch return .error_mismatch;
        const next_tip = synth_hash(0x72, self.tip_seq);
        self.tip_seq += 1;
        ix.publish(next_tip);
        head.chain.height += 1;
        head.chain.tip = next_tip;
        ref.height = head.chain.height;
        ref.tip = next_tip;
        self.prev_valid = true;

        stats.sync(head, ix) catch return .error_mismatch;
        if (stats.rebuilds != reb0 or stats.incremental_updates != inc0 + 1) {
            return .sync_path_mismatch;
        }
        return self.check_matches();
    }

    fn exec_staged_discard(self: *Runner, op: Op, seq: u32) FailureClass {
        const ix = &self.index;
        const head = &self.head;
        const stats = &self.stats;
        const ref = &self.ref;
        assert(ix.state != .preparing);
        const was_published = ix.state == .published;

        ix.begin(ix.stamp) catch return .error_mismatch;
        var sbuf: [max_script]u8 = undefined;
        const is_pq = (op.mode & 1) == 1;
        const scr = make_script(is_pq, op.arg, op.tag, &sbuf);
        const k = make_key(is_pq, synth_hash(0x56, self.noise_seq), op.vout);
        self.noise_seq += 1;
        ix.insert(k, .{
            .amount = 333,
            .height = head.chain.height + 1,
            .coinbase = false,
            .script = scr,
        }) catch {};
        if (ref.count > 0 and (op.mode & 2) != 0) {
            const slot = ref.nth_active(op.arg % ref.count);
            const utxos = &ref.utxos;
            _ = ix.spend((&utxos[slot]).key) catch {};
        }

        // While `.preparing`, `get` MUST fail with NodeStopped without altering committed stats.
        if (stats.get(head, ix)) |_| return .error_mismatch else |err| {
            if (err != error.NodeStopped) return .error_mismatch;
        }
        if (op.flag) {
            // Calling `sync` while `.preparing` fails with NodeStopped and poisons `stats`.
            if (stats.sync(head, ix)) |_| return .error_mismatch else |err| {
                if (err != error.NodeStopped) return .error_mismatch;
            }
            if (!stats.poisoned) return .error_mismatch;
            if (stats.get(head, ix)) |_| return .error_mismatch else |err| {
                if (err != error.Poisoned) return .error_mismatch;
            }
        }
        ix.discard();
        self.prev_valid = false;
        const r_before = stats.rebuilds;
        stats.sync(head, ix) catch return .error_mismatch;
        if ((op.flag or was_published) and stats.rebuilds != r_before + 1) {
            return .sync_path_mismatch;
        }
        if (!op.flag and !was_published and stats.rebuilds != r_before) {
            return .sync_path_mismatch;
        }
        assert(!stats.poisoned and stats.synced);
        _ = seq;
        return self.check_matches();
    }

    fn exec_undo_block(self: *Runner) FailureClass {
        const ix = &self.index;
        const head = &self.head;
        const stats = &self.stats;
        const ref = &self.ref;
        const prev = &self.prev_ref;
        assert(ref.count <= max_utxos);
        if (ix.state != .published or !self.prev_valid) {
            if (ix.state == .idle) {
                if (ix.undo_last(ix.stamp)) |_| return .error_mismatch else |err| {
                    if (err != error.NoUndo) return .error_mismatch;
                }
            }
            return .none;
        }
        const r_before = stats.rebuilds;
        ix.undo_last(ix.stamp) catch return .error_mismatch;
        ref.copy_from(prev);
        self.prev_valid = false;
        head.chain.height = ref.height;
        head.chain.tip = ref.tip;
        head.balances[0] = ref.balance;
        assert(ix.state == .idle);

        if (stats.get(head, ix)) |_| return .error_mismatch else |err| {
            if (err != error.StaleStats) return .error_mismatch;
        }
        stats.sync(head, ix) catch return .error_mismatch;
        if (stats.rebuilds != r_before + 1) return .sync_path_mismatch;
        if (self.fault == .undo_rebuild_bug) return .injected_bug_a;
        return self.check_matches();
    }

    fn exec_generation_gap(self: *Runner, op: Op, seq: u32) FailureClass {
        const stats = &self.stats;
        const head = &self.head;
        const ix = &self.index;
        assert(stats.synced and !stats.poisoned);
        const r_before = stats.rebuilds;
        const i_before = stats.incremental_updates;
        const steps: u32 = 2 + @as(u32, op.count % 2);
        var k: u32 = 0;
        while (k < steps) : (k += 1) {
            var sub_op = op;
            sub_op.tag +%= @intCast(k * 13);
            sub_op.arg +%= @intCast(k);
            const err = self.apply_block_mutations(sub_op, seq, false);
            if (err != .none) return err;
        }
        if (stats.get(head, ix)) |_| return .error_mismatch else |err| {
            if (err != error.StaleStats) return .error_mismatch;
        }
        stats.sync(head, ix) catch return .error_mismatch;
        if (stats.rebuilds != r_before + 1 or stats.incremental_updates != i_before) {
            return .sync_path_mismatch;
        }
        if (self.fault == .gap_sync_bug) return .injected_bug_a;
        assert(stats.height == head.chain.height);
        return self.check_matches();
    }

    fn exec_fork_rebuild(self: *Runner, op: Op, seq: u32) FailureClass {
        const mem = &self.mem;
        const ix = &self.index;
        const head = &self.head;
        const stats = &self.stats;
        const ref = &self.ref;
        assert(stats.synced);
        const r_before = stats.rebuilds;
        const old_gen = ix.stamp.generation;
        const cur_cells: u32 = @intCast(ix.table.len);

        const fork_tip = synth_hash(0x79, self.tip_seq);
        self.tip_seq += 1;
        ix.* = resize.init_prefix(mem, fork_tip, cur_cells) catch return .error_mismatch;
        ix.stamp.generation = old_gen + 1 + @as(u64, op.arg % 3);
        ref.reset(fork_tip);

        const err = self.populate_fork_branch(op, seq);
        if (err != .none) return err;
        head.chain.height = ref.height;
        head.chain.tip = ref.tip;
        head.balances[0] = ref.balance;
        self.prev_valid = false;

        if (stats.get(head, ix)) |_| return .error_mismatch else |e| {
            if (e != error.StaleStats) return .error_mismatch;
        }
        stats.sync(head, ix) catch return .error_mismatch;
        if (stats.rebuilds != r_before + 1) return .sync_path_mismatch;
        return self.check_matches();
    }

    fn populate_fork_branch(self: *Runner, op: Op, seq: u32) FailureClass {
        const ix = &self.index;
        const head = &self.head;
        const ref = &self.ref;
        assert(ix.live == 0 and ref.count == 0);
        ix.begin(ix.stamp) catch return .error_mismatch;
        const next_h: u32 = if (self.fork_valid and op.flag) blk: {
            const fref = &self.fork_ref;
            const futxos = &fref.utxos;
            var i: u32 = 0;
            while (i < max_utxos) : (i += 1) {
                const u = &futxos[i];
                if (!u.active) continue;
                ix.insert(u.key, .{
                    .amount = u.amount,
                    .height = u.height,
                    .coinbase = u.coinbase,
                    .script = u.script_slice(),
                }) catch return .error_mismatch;
                ref.add(u.key, u.amount, u.height, u.coinbase, u.script_slice());
            }
            break :blk fref.height + 1;
        } else blk: {
            const fork_h: u32 = if (op.mode == 0 and head.chain.height > 0)
                head.chain.height
            else
                1 + @as(u32, op.arg % 5);
            const adds: u32 = 1 + @as(u32, op.count % 3);
            var a: u32 = 0;
            while (a < adds) : (a += 1) _ = self.stage_one_insert(op, seq, fork_h, a);
            break :blk fork_h;
        };
        const branch_tip = synth_hash(0x7a, self.tip_seq);
        self.tip_seq += 1;
        ix.publish(branch_tip);
        ref.height = next_h;
        ref.tip = branch_tip;
        assert(ix.state == .published);
        return .none;
    }

    fn run_compact_internal(self: *Runner) FailureClass {
        const ix = &self.index;
        const spare_mem = &self.spare_mem;
        assert(ix.state != .preparing);
        const cur_cells: u32 = @intCast(ix.table.len);
        var spare = resize.init_prefix(spare_mem, c.zero, cur_cells) catch return .error_mismatch;
        compact.compact(ix, &spare) catch return .error_mismatch;
        self.prev_valid = false;
        assert(ix.state == .idle);
        return .none;
    }

    fn exec_compact_resize(self: *Runner, op: Op) FailureClass {
        const ix = &self.index;
        const head = &self.head;
        const stats = &self.stats;
        assert(ix.state != .preparing);
        const r_before = stats.rebuilds;
        const was_pub = stats.last_published;
        const old_used = ix.used;

        if (op.flag and ix.table.len < max_cells) {
            const next_cells: u32 = @intCast(ix.table.len * 2);
            resize.resize_in_place(ix, &self.mem, &self.spare_mem, next_cells) catch {
                return .error_mismatch;
            };
            self.prev_valid = false;
            stats.sync(head, ix) catch return .error_mismatch;
            if (stats.rebuilds != r_before + 1) return .sync_path_mismatch;
            assert(ix.table.len == next_cells);
            return self.check_matches();
        }
        const err = self.run_compact_internal();
        if (err != .none) return err;
        stats.sync(head, ix) catch return .error_mismatch;
        if ((was_pub or ix.used != old_used) and stats.rebuilds != r_before + 1) {
            return .sync_path_mismatch;
        }
        return self.check_matches();
    }

    fn exec_negative_guard(self: *Runner, op: Op, seq: u32) FailureClass {
        const ix = &self.index;
        const head = &self.head;
        const stats = &self.stats;
        const ref = &self.ref;
        assert(stats.synced and !stats.poisoned);

        switch (op.mode % 4) {
            0 => {
                head.balances[0] += 1;
                if (stats.get(head, ix)) |_| return .error_mismatch else |e| {
                    if (e != error.BalanceMismatch) return .error_mismatch;
                }
                if (stats.sync(head, ix)) |_| return .error_mismatch else |e| {
                    if (e != error.BalanceMismatch) return .error_mismatch;
                }
                if (!stats.poisoned) return .error_mismatch;
                if (stats.get(head, ix)) |_| return .error_mismatch else |e| {
                    if (e != error.Poisoned) return .error_mismatch;
                }
                head.balances[0] -= 1;
                stats.sync(head, ix) catch return .error_mismatch;
            },
            1 => {
                const saved_tip = head.chain.tip;
                head.chain.tip = synth_hash(0xee, self.tip_seq + seq);
                if (stats.get(head, ix)) |_| return .error_mismatch else |e| {
                    if (e != error.IndexOutOfSync) return .error_mismatch;
                }
                if (stats.sync(head, ix)) |_| return .error_mismatch else |e| {
                    if (e != error.IndexOutOfSync) return .error_mismatch;
                }
                head.chain.tip = saved_tip;
                stats.sync(head, ix) catch return .error_mismatch;
            },
            2 => {
                const err = self.probe_corrupt_pq();
                if (err != .none) return err;
            },
            else => {
                const want = ref.compute_expected();
                if (want.transactions < 2) return .none;
                var tiny_h: [2]u32 = undefined;
                var tiny_c: [1]utxo_stats.Entry = undefined;
                var tiny: utxo_stats.Stats = undefined;
                tiny.init(&tiny_h, &tiny_c, 7) catch return .error_mismatch;
                if (tiny.sync(head, ix)) |_| return .error_mismatch else |e| {
                    if (e != error.CapacityExceeded) return .error_mismatch;
                }
                if (!tiny.poisoned) return .error_mismatch;
            },
        }
        assert(!stats.poisoned and stats.synced);
        return self.check_matches();
    }

    fn probe_corrupt_pq(self: *Runner) FailureClass {
        const ix = &self.index;
        const head = &self.head;
        const stats = &self.stats;
        assert(stats.synced and !stats.poisoned);
        if (ix.used > IndexLimits.scripts - 64) return .none;
        const bad_k = make_key(true, synth_hash(0xef, self.noise_seq), 0);
        self.noise_seq += 1;
        ix.begin(ix.stamp) catch return .error_mismatch;
        ix.insert(bad_k, .{
            .amount = 10,
            .height = head.chain.height + 1,
            .coinbase = false,
            .script = "bad-pq",
        }) catch {
            ix.discard();
            self.prev_valid = false;
            return .none;
        };
        const saved_tip = head.chain.tip;
        const bad_tip = synth_hash(0xec, self.tip_seq);
        self.tip_seq += 1;
        ix.publish(bad_tip);
        head.chain.height += 1;
        head.chain.tip = bad_tip;
        head.balances[0] += 10;
        if (stats.sync(head, ix)) |_| return .error_mismatch else |e| {
            if (e != error.CorruptIndex) return .error_mismatch;
        }
        if (!stats.poisoned) return .error_mismatch;
        ix.undo_last(ix.stamp) catch return .error_mismatch;
        head.chain.height -= 1;
        head.chain.tip = saved_tip;
        head.balances[0] -= 10;
        self.prev_valid = false;
        stats.sync(head, ix) catch return .error_mismatch;
        assert(!stats.poisoned and stats.synced);
        return .none;
    }
};

// -----------------------------------------------------------------------------
// Deterministic Schedule Generator & Public Entrypoint
// -----------------------------------------------------------------------------

pub fn generate(case_seed: u64) Program {
    var rng = Random{ .state = case_seed };
    var prog = Program{
        .len = 6 + rng.below(max_ops - 6 + 1),
        .stats_seed = rng.next(),
    };
    assert(prog.len >= 6 and prog.len <= max_ops);

    // Seed an opening publish block so immediately following ops see non-empty UTXO state.
    prog.ops[0] = .{
        .kind = .publish_block,
        .mode = @intCast(rng.below(5)),
        .arg = @intCast(rng.below(8)),
        .count = @intCast(1 + rng.below(3)),
        .tx_sel = @intCast(rng.below(txid_pool_len)),
        .vout = @intCast(rng.below(4)),
        .tag = @intCast(1 + rng.below(500)),
        .flag = rng.below(2) == 0,
    };
    var i: u32 = 1;
    while (i < prog.len) : (i += 1) {
        const r = rng.below(100);
        const kind: OpKind = if (r < 40)
            .publish_block
        else if (r < 50)
            .noop_sync
        else if (r < 60)
            .staged_discard
        else if (r < 70)
            .undo_block
        else if (r < 80)
            .generation_gap
        else if (r < 88)
            .fork_rebuild
        else if (r < 95)
            .compact_resize
        else
            .negative_guard;
        prog.ops[i] = .{
            .kind = kind,
            .mode = @intCast(rng.below(5)),
            .arg = @intCast(rng.below(8)),
            .count = @intCast(1 + rng.below(3)),
            .tx_sel = @intCast(rng.below(txid_pool_len)),
            .vout = @intCast(rng.below(8)),
            .tag = @intCast(1 + rng.below(1000)),
            .flag = rng.below(2) == 0,
        };
    }
    assert(i == prog.len);
    return prog;
}

/// Runs `cases` independent deterministic `utxo` cases starting at `seed`.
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
    runner.init_in_place() catch return error.PropertyFailed;
    runner.fault = fault;

    var hasher = c.hash_init("ZakuraUtxoRun001".*);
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
    _ = @import("utxo_test.zig");
}
