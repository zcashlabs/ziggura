//! Independent deterministic model-based property testing for `src/mempool/pool.zig`
//! with reproducible case IDs (`seed +% i`) and first-class, failure-class-preserving
//! bounded shrinking.
//!
//! Exercises hard-to-cover mempool semantics against an independent brute-force oracle:
//!   - Bounded random DAGs of v4/v5/v6 parent-child transactions (chains, diamonds,
//!     multi-parent merges, multi-output same-parent edge deduplication)
//!   - Transparent outpoint and per-pool shielded nullifier conflicts (Sapling v4 384B &
//!     v5/v6 96B, Orchard, Ironwood)
//!   - Tight capacity limits (`TxCapacity`, `ByteCapacity`, `ConflictCapacity`, mid-insert
//!     `EdgeCapacity` atomic rollback) and fragmented body-arena compaction
//!   - Same-block ancestor+descendant confirmation, same-block parent + conflicting sibling
//!     replacement cascades, external double-spend eviction, and malformed block fail-closed
//!   - ZIP 203 expiry boundaries (`0`, `expiry == next_height`, `expiry < next_height`,
//!     and parent confirmation saving an immortal child)
//!   - ZIP 239/244/229 auth-ID (`WtxId`) separation (`AlreadyPresent` vs `DifferentAuth`
//!     vs same-txid different-auth confirmation preserving children)
//!   - Pure rollbacks and competing-branch reorgs with deterministic ancestor-first
//!     disconnected-branch + surviving-pool replay
//!
//! Provenance & licenses:
//! - PRNG: `seed.Random` (SplitMix64, Steele et al. 2014, public domain / CC0).
//! - Shrinking: bounded delta-debugging chunk removal + argument simplification
//!   preserving exact `FailureClass` (Zeller & Hildebrandt 2002).
//! - Zcash v4/v5/v6 wire formats, ZIP 203 expiry threshold (`500_000_000`), and
//!   ZIP 239/244/229 `WtxId` digests: Zcash Protocol Specification (CC-BY-SA-4.0 / MIT).
//! - Clean-room Zig implementation for `zakura-zig`. Zero wall-clock reads; one startup
//!   workspace allocation per `run`, zero heap allocations in hot paths.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const idx = @import("../../state/root.zig").index;
const block = @import("../../consensus/root.zig").block;
const txpool = @import("../../mempool/root.zig").pool;
const Random = @import("../../common/root.zig").seed.Random;

pub const max_cases: u32 = 65_536;
pub const max_ops: u32 = 36;
pub const default_shrink_budget: u32 = 256;

/// Tight explicit pool bounds that force frequent capacity checks, edge rollbacks,
/// and body-arena compactions within short schedules.
pub const ModelLimits: txpool.Limits = .{
    .max_txs = 10,
    .max_bytes = 4_608,
    .max_tx_bytes = 3_072,
    .max_conflicts = 20,
    .max_edges = 8,
    .txid_buckets = 32,
    .conflict_buckets = 64,
};

const max_pool: u32 = ModelLimits.max_txs;
const max_raw: u32 = ModelLimits.max_tx_bytes;
const max_tx_inputs: u32 = 3;
const max_tx_conflicts: u32 = 6;
const max_tx_parents: u32 = 3;
const max_blocks: u32 = 8;
const max_block_txs: u32 = 4;
const max_replay: u32 = max_blocks * max_block_txs + max_pool;
const base_height: u32 = 100;
const regtest_header_bytes: u32 = 177;

comptime {
    assert(max_pool == 10);
    assert(max_raw == 3_072);
    assert(max_replay == 42);
    assert(ModelLimits.max_tx_bytes <= ModelLimits.max_bytes);
}

pub const Error = std.mem.Allocator.Error || error{
    InvalidCaseCount,
    PropertyFailed,
};

pub const FailureClass = enum(u8) {
    none,
    stats_mismatch,
    lookup_mismatch,
    topology_mismatch,
    conflict_mismatch,
    unspent_mismatch,
    report_mismatch,
    error_mismatch,
    auth_id_mismatch,
    expiry_mismatch,
    reorg_mismatch,
    compaction_mismatch,
    injected_bug_a,
    injected_bug_b,
};

pub const Report = struct {
    seed: u64,
    cases: u32,
    steps: u64,
    digest: [32]u8,
};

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

/// Test-only fault injection modes proving shrinking and strict class preservation.
pub const Fault = enum(u8) {
    none,
    confirm_same_block_bug,
    reorg_replay_bug,
    auth_variant_bug,
    class_slide_guard,
};

pub const OpKind = enum(u8) {
    insert_dag,
    insert_auth_variant,
    insert_adversarial,
    remove_tx,
    evict_oldest,
    expire_height,
    mine_block,
    reorg_rollback,
};

pub const Op = struct {
    kind: OpKind,
    version: u8 = 5,
    mode: u8 = 0,
    arg: u8 = 0,
    parent_sel: u8 = 0,
    out_count: u8 = 1,
    shield_bits: u8 = 0,
    expiry_mode: u8 = 0,
    salt: u16 = 1,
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
            0 => if (op.mode > 0) {
                op.mode = 0;
            } else return null,
            1 => if (op.arg > 0) {
                op.arg = 0;
            } else return null,
            2 => if (op.arg > 1) {
                op.arg -= 1;
            } else return null,
            3 => if (op.shield_bits > 0) {
                op.shield_bits = 0;
            } else return null,
            4 => if (op.expiry_mode > 0) {
                op.expiry_mode = 0;
            } else return null,
            5 => if (op.out_count > 1) {
                op.out_count = 1;
            } else return null,
            6 => if (op.version > 5) {
                op.version = 5;
            } else return null,
            7 => if (op.salt > 1) {
                op.salt = 1;
            } else return null,
            8 => if (op.flag) {
                op.flag = false;
            } else return null,
            else => return null,
        }
        return out;
    }

    pub fn format_summary(self: *const Program, out: []u8) []const u8 {
        assert(self.len <= max_ops);
        assert(out.len >= 64);
        const head = std.fmt.bufPrint(out, "txpool ops={d}:", .{self.len}) catch return out[0..0];
        var pos: usize = head.len;
        const limit: u32 = @min(self.len, 6);
        var i: u32 = 0;
        while (i < limit) : (i += 1) {
            const op = self.ops[i];
            const bang: []const u8 = if (op.flag) "!" else "";
            const piece = std.fmt.bufPrint(
                out[pos..],
                " {s}(m{d},a{d}){s}",
                .{ @tagName(op.kind), op.mode, op.arg, bang },
            ) catch break;
            pos += piece.len;
        }
        return out[0..pos];
    }
};

// -----------------------------------------------------------------------------
// First-Class Class-Preserving Bounded Shrinker
// -----------------------------------------------------------------------------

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
    assert(target_class != .none);
    assert(program.len >= 1 and max_evals >= 1);
    const original = program.len;
    var evals: u32 = 0;

    remove_chunks(runner, program, target_class, max_evals, &evals);
    simplify_args(runner, program, target_class, max_evals, &evals);
    remove_singles(runner, program, target_class, max_evals, &evals);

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
    target_class: FailureClass,
    max_evals: u32,
    evals: *u32,
) void {
    assert(program.len >= 1);
    assert(evals.* <= max_evals);
    var granularity: u32 = 2;
    while (program.len > 1 and evals.* < max_evals) {
        const chunk: u32 = @max(@as(u32, 1), program.len / granularity);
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
            if (runner.eval(&cand) == target_class) {
                program.* = cand;
                reduced = true;
            } else {
                start += count;
            }
        }
        if (reduced) {
            granularity = @max(@as(u32, 2), granularity / 2);
        } else {
            if (chunk == 1) break;
            granularity = @min(program.len, granularity * 2);
        }
    }
}

fn simplify_args(
    runner: *Runner,
    program: *Program,
    target_class: FailureClass,
    max_evals: u32,
    evals: *u32,
) void {
    assert(program.len >= 1);
    assert(evals.* <= max_evals);
    var round: u32 = 0;
    while (round < 2 and evals.* < max_evals) : (round += 1) {
        var changed = false;
        var i: u32 = 0;
        while (i < program.len and evals.* < max_evals) : (i += 1) {
            var step: u32 = 0;
            while (step < 9 and evals.* < max_evals) : (step += 1) {
                const cand = program.simplify_op(i, step) orelse continue;
                evals.* += 1;
                if (runner.eval(&cand) == target_class) {
                    program.* = cand;
                    changed = true;
                }
            }
        }
        if (!changed) break;
    }
}

fn remove_singles(
    runner: *Runner,
    program: *Program,
    target_class: FailureClass,
    max_evals: u32,
    evals: *u32,
) void {
    assert(program.len >= 1);
    assert(evals.* <= max_evals);
    var i: u32 = 0;
    while (i < program.len and program.len > 1 and evals.* < max_evals) {
        const cand = program.remove_range(i, 1);
        evals.* += 1;
        if (runner.eval(&cand) == target_class) {
            program.* = cand;
        } else {
            i += 1;
        }
    }
}

// -----------------------------------------------------------------------------
// Canonical v4/v5/v6 Transaction & Block Builders (Zero Heap)
// -----------------------------------------------------------------------------

pub const TxSpec = struct {
    version: u32 = 5,
    branch: u32 = 0x7719_0ad9,
    expiry: u32 = 0,
    inputs: []const tx.OutPoint = &.{},
    script_sig: []const u8 = "\x51",
    output_count: u32 = 1,
    sapling_nfs: []const c.Hash = &.{},
    orchard_nfs: []const c.Hash = &.{},
    ironwood_nfs: []const c.Hash = &.{},
    tag: u8 = 0,
};

pub fn make_hash(domain: u8, n: u64) c.Hash {
    assert(@sizeOf(c.Hash) == 32);
    var buf: [9]u8 = undefined;
    buf[0] = domain;
    std.mem.writeInt(u64, buf[1..9], n, .little);
    const h = c.sha256d(&buf);
    assert(!std.mem.eql(u8, &h, &c.zero));
    return h;
}

pub fn build_tx(buf: []u8, spec: TxSpec) c.Error![]const u8 {
    assert(spec.version >= 4 and spec.version <= 6);
    assert(buf.len >= 128);
    if (spec.version == 4) return build_v4_tx(buf, spec);
    return build_v56_tx(buf, spec);
}

fn build_v4_tx(buf: []u8, spec: TxSpec) c.Error![]const u8 {
    assert(spec.version == 4);
    assert(spec.orchard_nfs.len == 0 and spec.ironwood_nfs.len == 0);
    var w = c.Writer{ .bytes = buf };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try write_transparent(&w, spec);
    try w.int(u32, 0);
    try w.int(u32, spec.expiry);
    try w.int(i64, 0);
    try w.compact(spec.sapling_nfs.len);
    for (spec.sapling_nfs) |nf| {
        try w.put(&@as([64]u8, @splat(0)));
        try w.put(&nf);
        try w.put(&@as([288]u8, @splat(spec.tag)));
    }
    try w.compact(0);
    try w.compact(0);
    if (spec.sapling_nfs.len > 0) try w.put(&@as([64]u8, @splat(spec.tag)));
    return w.written();
}

fn build_v56_tx(buf: []u8, spec: TxSpec) c.Error![]const u8 {
    assert(spec.version == 5 or spec.version == 6);
    assert(spec.version == 6 or spec.ironwood_nfs.len == 0);
    var w = c.Writer{ .bytes = buf };
    try w.int(u32, spec.version | 0x8000_0000);
    try w.int(u32, tx.groups[spec.version]);
    try w.int(u32, spec.branch);
    try w.int(u32, 0);
    try w.int(u32, spec.expiry);
    try write_transparent(&w, spec);
    try w.compact(spec.sapling_nfs.len);
    for (spec.sapling_nfs) |nf| {
        try w.put(&c.zero);
        try w.put(&nf);
        try w.put(&c.zero);
    }
    try w.compact(0);
    if (spec.sapling_nfs.len > 0) {
        try w.int(i64, 0);
        try w.put(&c.zero);
        const auth_len: usize = 256 * spec.sapling_nfs.len + 64;
        for (0..auth_len) |_| try w.int(u8, spec.tag);
    }
    try write_actions(&w, spec.orchard_nfs, spec.tag);
    if (spec.version == 6) try write_actions(&w, spec.ironwood_nfs, spec.tag);
    return w.written();
}

fn write_transparent(w: *c.Writer, spec: TxSpec) c.Error!void {
    assert(spec.script_sig.len <= 64);
    assert(spec.output_count <= 8);
    try w.compact(spec.inputs.len);
    for (spec.inputs) |prev| {
        try w.put(&prev.hash);
        try w.int(u32, prev.index);
        try w.compact(spec.script_sig.len);
        try w.put(spec.script_sig);
        try w.int(u32, 0xffff_ffff);
    }
    try w.compact(spec.output_count);
    for (0..spec.output_count) |i| {
        try w.int(i64, 1_000 + @as(i64, @intCast(i)));
        try w.compact(2);
        try w.put(&[_]u8{ 0x6a, spec.tag });
    }
}

fn write_actions(w: *c.Writer, nfs: []const c.Hash, tag: u8) c.Error!void {
    assert(nfs.len <= 2);
    try w.compact(nfs.len);
    for (nfs) |nf| {
        try w.put(&c.zero);
        try w.put(&nf);
        for (0..820 - 64) |_| try w.int(u8, tag);
    }
    if (nfs.len > 0) {
        try w.int(u8, 3);
        try w.int(i64, 0);
        try w.put(&c.zero);
        try w.compact(1);
        try w.int(u8, tag);
        for (0..64 * (nfs.len + 1)) |_| try w.int(u8, tag);
    }
    assert(w.pos <= w.bytes.len);
}

fn build_coinbase_tx(height: u32, buf: []u8) c.Error![]const u8 {
    assert(height > 0);
    assert(buf.len >= 128);
    var w = c.Writer{ .bytes = buf };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&c.zero);
    try w.int(u32, 0xffff_ffff);
    try w.compact(5);
    try w.int(u8, 4);
    try w.int(u32, height);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(i64, 10_000);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.int(u32, 0);
    try w.int(u32, height);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 0 });
    return w.written();
}

/// Builds a parseable Regtest block containing a coinbase plus `txs` for `pool.confirm_block`.
fn build_confirm_block(
    height: u32,
    txs: []const []const u8,
    out: []u8,
) !block.Parsed {
    assert(height > 0);
    assert(txs.len <= max_block_txs);
    var cb_buf: [160]u8 = undefined;
    const cb = try build_coinbase_tx(height, &cb_buf);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 4);
    try w.put(&make_hash(0xbb, height));
    try w.put(&c.sha256d(cb));
    try w.put(&c.zero);
    try w.int(u32, 1_700_000_000 + height * 75);
    try w.int(u32, 0x200f_0f0f);
    try w.put(&@as([32]u8, @splat(0)));
    try w.compact(36);
    try w.put(&@as([36]u8, @splat(0)));
    assert(w.pos == regtest_header_bytes);
    try w.compact(1 + txs.len);
    try w.put(cb);
    for (txs) |raw| try w.put(raw);
    return block.Parsed.parse(w.written(), .regtest);
}

// -----------------------------------------------------------------------------
// Independent Brute-Force Pool & Chain Oracles
// -----------------------------------------------------------------------------

const OracleEntry = struct {
    active: bool = false,
    ids: txpool.Ids = .{ .txid = c.zero, .auth = c.zero },
    version: u32 = 0,
    expiry: u32 = 0,
    output_count: u32 = 0,
    fee: u64 = 0,
    added_height: u32 = 0,
    added_time: u32 = 0,
    sequence: u64 = 0,
    raw_len: u16 = 0,
    raw: [max_raw]u8 = undefined,
    conflict_len: u8 = 0,
    conflicts: [max_tx_conflicts]txpool.Key = undefined,
    parent_len: u8 = 0,
    parents: [max_tx_parents]c.Hash = undefined,

    fn raw_slice(self: *const OracleEntry) []const u8 {
        assert(self.active);
        assert(self.raw_len <= max_raw);
        return self.raw[0..self.raw_len];
    }

    fn has_parent(self: *const OracleEntry, pid: c.Hash) bool {
        assert(self.parent_len <= max_tx_parents);
        var i: u32 = 0;
        while (i < self.parent_len) : (i += 1) {
            if (std.mem.eql(u8, &self.parents[i], &pid)) return true;
        }
        assert(i == self.parent_len);
        return false;
    }

    fn detach_parent(self: *OracleEntry, pid: c.Hash) bool {
        assert(self.parent_len <= max_tx_parents);
        var i: u32 = 0;
        while (i < self.parent_len) : (i += 1) {
            if (std.mem.eql(u8, &self.parents[i], &pid)) {
                self.parents[i] = self.parents[self.parent_len - 1];
                self.parent_len -= 1;
                assert(!self.has_parent(pid));
                return true;
            }
        }
        return false;
    }
};

const PoolOracle = struct {
    entries: [max_pool]OracleEntry = [_]OracleEntry{.{}} ** max_pool,
    count: u32 = 0,
    live_bytes: u32 = 0,
    conflict_count: u32 = 0,
    edge_count: u32 = 0,
    next_sequence: u64 = 1,

    fn clear(self: *PoolOracle) void {
        const entries = &self.entries;
        for (entries) |*e| e.active = false;
        self.count = 0;
        self.live_bytes = 0;
        self.conflict_count = 0;
        self.edge_count = 0;
        self.next_sequence = 1;
        assert(self.count == 0);
        assert(self.edge_count == 0);
    }

    fn find_txid(self: *const PoolOracle, txid: c.Hash) ?u32 {
        assert(self.count <= max_pool);
        const entries = &self.entries;
        var i: u32 = 0;
        while (i < max_pool) : (i += 1) {
            const e = &entries[i];
            if (e.active and std.mem.eql(u8, &e.ids.txid, &txid)) {
                return i;
            }
        }
        assert(i == max_pool);
        return null;
    }

    fn find_conflict_owner(self: *const PoolOracle, key: txpool.Key) ?u32 {
        assert(self.count <= max_pool);
        const entries = &self.entries;
        var i: u32 = 0;
        while (i < max_pool) : (i += 1) {
            const e = &entries[i];
            if (!e.active) continue;
            var k: u32 = 0;
            while (k < e.conflict_len) : (k += 1) {
                if (std.mem.eql(u8, &e.conflicts[k], &key)) return i;
            }
        }
        assert(i == max_pool);
        return null;
    }

    fn insert(
        self: *PoolOracle,
        t: *const tx.Tx,
        meta: txpool.Meta,
        next_height: u32,
    ) txpool.Error!txpool.Ids {
        assert(self.count <= max_pool);
        const entries = &self.entries;
        if (t.raw.len == 0) return error.EmptyTx;
        if (t.raw.len > ModelLimits.max_tx_bytes) return error.TxTooLarge;
        if (t.is_coinbase()) return error.Coinbase;
        if (t.joinsplits.len != 0) return error.UnsupportedJoinSplit;
        if (t.expiry >= txpool.expiry_threshold) return error.InvalidExpiry;
        if (txpool.is_expired(t.expiry, next_height)) return error.Expired;
        const ids = digest.ids(t);
        if (self.find_txid(ids.txid)) |pos| {
            const existing = &entries[pos];
            if (std.mem.eql(u8, &existing.ids.auth, &ids.auth)) return error.AlreadyPresent;
            return error.DifferentAuth;
        }
        const needed_c: u32 = t.input_count + t.sapling.spend_count +
            t.orchard.count + t.ironwood.count;
        if (self.count == max_pool) return error.TxCapacity;
        if (t.raw.len > ModelLimits.max_bytes - self.live_bytes) return error.ByteCapacity;
        if (needed_c > ModelLimits.max_conflicts - self.conflict_count) {
            return error.ConflictCapacity;
        }
        const free = self.find_free_slot();
        const entry = &entries[free];
        assert(!entry.active);
        entry.ids = ids;
        entry.version = t.version;
        entry.expiry = t.expiry;
        entry.output_count = t.output_count;
        entry.fee = meta.fee;
        entry.added_height = meta.added_height;
        entry.added_time = meta.added_time;
        entry.sequence = self.next_sequence;
        entry.raw_len = @intCast(t.raw.len);
        entry.conflict_len = 0;
        entry.parent_len = 0;
        @memcpy(entry.raw[0..t.raw.len], t.raw);
        try self.validate_tx_links(t, entry);
        entry.active = true;
        self.count += 1;
        self.live_bytes += @intCast(t.raw.len);
        self.conflict_count += entry.conflict_len;
        self.edge_count += entry.parent_len;
        self.next_sequence += 1;
        assert(self.count <= max_pool);
        return ids;
    }

    fn validate_tx_links(
        self: *const PoolOracle,
        t: *const tx.Tx,
        entry: *OracleEntry,
    ) txpool.Error!void {
        assert(entry.conflict_len == 0 and entry.parent_len == 0);
        const entries = &self.entries;
        var r = try c.Reader.init(t.inputs);
        for (0..t.input_count) |_| {
            const inp = try tx.Input.read(&r);
            if (inp.prev.is_null()) return error.NullPrevout;
            if (std.mem.eql(u8, &inp.prev.hash, &entry.ids.txid)) return error.SelfSpend;
            const key = idx.outpoint(inp.prev.hash, inp.prev.index);
            try self.push_conflict(entry, key, error.InputConflict);
            if (self.find_txid(inp.prev.hash)) |pidx| {
                const parent = &entries[pidx];
                if (inp.prev.index >= parent.output_count) {
                    return error.InvalidParentOutput;
                }
                if (!entry.has_parent(inp.prev.hash)) {
                    if (self.edge_count + entry.parent_len >= ModelLimits.max_edges) {
                        return error.EdgeCapacity;
                    }
                    assert(entry.parent_len < max_tx_parents);
                    entry.parents[entry.parent_len] = inp.prev.hash;
                    entry.parent_len += 1;
                }
            }
        }
        try self.push_shielded_conflicts(t, entry);
        assert(r.left() == 0);
    }

    fn push_shielded_conflicts(
        self: *const PoolOracle,
        t: *const tx.Tx,
        entry: *OracleEntry,
    ) txpool.Error!void {
        const modern = t.version >= 5;
        const stride: u32 = if (modern) 96 else 384;
        assert(t.sapling.spends.len == stride * t.sapling.spend_count);
        for (0..t.sapling.spend_count) |i| {
            const sp = t.sapling.spends[i * stride ..];
            const nf = if (modern) sp[32..64].* else sp[64..96].*;
            try self.push_conflict(entry, idx.nullifier(.sapling, nf), error.NullifierConflict);
        }
        for (0..t.orchard.count) |i| {
            const nf = t.orchard.items[i * 820 + 32 ..][0..32].*;
            try self.push_conflict(entry, idx.nullifier(.orchard, nf), error.NullifierConflict);
        }
        for (0..t.ironwood.count) |i| {
            const nf = t.ironwood.items[i * 820 + 32 ..][0..32].*;
            try self.push_conflict(entry, idx.nullifier(.ironwood, nf), error.NullifierConflict);
        }
        assert(entry.conflict_len <= max_tx_conflicts);
    }

    fn push_conflict(
        self: *const PoolOracle,
        entry: *OracleEntry,
        key: txpool.Key,
        conflict_err: txpool.Error,
    ) txpool.Error!void {
        assert(entry.conflict_len < max_tx_conflicts);
        var j: u32 = 0;
        while (j < entry.conflict_len) : (j += 1) {
            if (std.mem.eql(u8, &entry.conflicts[j], &key)) return error.DuplicateConflict;
        }
        if (self.find_conflict_owner(key) != null) return conflict_err;
        entry.conflicts[entry.conflict_len] = key;
        entry.conflict_len += 1;
        assert(entry.conflict_len <= max_tx_conflicts);
    }

    fn find_free_slot(self: *const PoolOracle) u32 {
        assert(self.count < max_pool);
        const entries = &self.entries;
        var i: u32 = 0;
        while (i < max_pool) : (i += 1) {
            const e = &entries[i];
            if (!e.active) return i;
        }
        unreachable;
    }

    fn remove_marked_with_descendants(self: *PoolOracle, marked: *[max_pool]bool) struct {
        total: u32,
        bytes: u32,
    } {
        assert(self.count <= max_pool);
        const entries = &self.entries;
        var changed = true;
        while (changed) {
            changed = false;
            var i: u32 = 0;
            while (i < max_pool) : (i += 1) {
                const e = &entries[i];
                if (!e.active or marked[i]) continue;
                var p: u32 = 0;
                while (p < e.parent_len) : (p += 1) {
                    if (self.find_txid(e.parents[p])) |pidx| {
                        if (marked[pidx]) {
                            marked[i] = true;
                            changed = true;
                            break;
                        }
                    }
                }
            }
        }
        var total: u32 = 0;
        var bytes: u32 = 0;
        var i: u32 = 0;
        while (i < max_pool) : (i += 1) {
            if (!marked[i]) continue;
            const e = &entries[i];
            assert(e.active);
            bytes += e.raw_len;
            total += 1;
            self.remove_slot_only(i);
        }
        assert(self.count <= max_pool);
        return .{ .total = total, .bytes = bytes };
    }

    fn remove_slot_only(self: *PoolOracle, slot_idx: u32) void {
        const entries = &self.entries;
        const target = &entries[slot_idx];
        assert(slot_idx < max_pool and target.active);
        const tid = target.ids.txid;
        self.live_bytes -= target.raw_len;
        self.conflict_count -= target.conflict_len;
        self.edge_count -= target.parent_len;
        target.active = false;
        self.count -= 1;
        var i: u32 = 0;
        while (i < max_pool) : (i += 1) {
            const e = &entries[i];
            if (!e.active) continue;
            if (e.detach_parent(tid)) self.edge_count -= 1;
        }
        assert(!target.active);
    }

    fn remove(self: *PoolOracle, txid: c.Hash) txpool.Error!txpool.RemoveReport {
        const pos = self.find_txid(txid) orelse return error.NotFound;
        var marked: [max_pool]bool = @splat(false);
        marked[pos] = true;
        const res = self.remove_marked_with_descendants(&marked);
        assert(res.total >= 1);
        assert(self.find_txid(txid) == null);
        return .{
            .removed = res.total,
            .descendants_removed = res.total - 1,
            .bytes_freed = res.bytes,
        };
    }

    fn evict_oldest(self: *PoolOracle) ?txpool.RemoveReport {
        if (self.count == 0) return null;
        const entries = &self.entries;
        var best: u32 = max_pool;
        var best_seq: u64 = std.math.maxInt(u64);
        var i: u32 = 0;
        while (i < max_pool) : (i += 1) {
            const e = &entries[i];
            if (e.active and e.sequence < best_seq) {
                best_seq = e.sequence;
                best = i;
            }
        }
        assert(best < max_pool);
        const best_e = &entries[best];
        const rep = self.remove(best_e.ids.txid) catch unreachable;
        assert(rep.removed >= 1);
        return rep;
    }

    fn expire(self: *PoolOracle, next_height: u32) txpool.RemoveReport {
        const entries = &self.entries;
        var marked: [max_pool]bool = @splat(false);
        var direct: u32 = 0;
        var i: u32 = 0;
        while (i < max_pool) : (i += 1) {
            const e = &entries[i];
            if (e.active and txpool.is_expired(e.expiry, next_height)) {
                marked[i] = true;
                direct += 1;
            }
        }
        if (direct == 0) return .{};
        const res = self.remove_marked_with_descendants(&marked);
        assert(res.total >= direct);
        assert(res.bytes > 0);
        return .{
            .removed = res.total,
            .descendants_removed = res.total - direct,
            .bytes_freed = res.bytes,
        };
    }

    fn confirm_txs(self: *PoolOracle, block_height: u32, txs: []const tx.Tx) txpool.ConfirmReport {
        assert(self.count <= max_pool);
        var report: txpool.ConfirmReport = .{};
        for (txs) |*t| {
            if (t.is_coinbase()) continue;
            const id = digest.ids(t).txid;
            if (self.find_txid(id)) |pos| {
                self.remove_slot_only(pos);
                report.confirmed += 1;
            }
        }
        var marked: [max_pool]bool = @splat(false);
        var direct: u32 = 0;
        for (txs) |*t| self.mark_tx_conflicts(t, &marked, &direct);
        if (direct > 0) {
            const rem = self.remove_marked_with_descendants(&marked);
            report.conflicted = direct;
            report.descendants_removed += rem.total - direct;
        }
        const next_h = std.math.add(u32, block_height, 1) catch std.math.maxInt(u32);
        const exp = self.expire(next_h);
        report.expired = exp.removed - exp.descendants_removed;
        report.descendants_removed += exp.descendants_removed;
        assert(self.count <= max_pool);
        return report;
    }

    fn mark_tx_conflicts(
        self: *const PoolOracle,
        t: *const tx.Tx,
        marked: *[max_pool]bool,
        direct: *u32,
    ) void {
        if (!t.is_coinbase()) {
            var r = c.Reader.init(t.inputs) catch unreachable;
            for (0..t.input_count) |_| {
                const inp = tx.Input.read(&r) catch unreachable;
                self.mark_key(idx.outpoint(inp.prev.hash, inp.prev.index), marked, direct);
            }
            assert(r.left() == 0);
        }
        const modern = t.version >= 5;
        const stride: u32 = if (modern) 96 else 384;
        for (0..t.sapling.spend_count) |i| {
            const sp = t.sapling.spends[i * stride ..];
            const nf = if (modern) sp[32..64].* else sp[64..96].*;
            self.mark_key(idx.nullifier(.sapling, nf), marked, direct);
        }
        for (0..t.orchard.count) |i| {
            const nf = t.orchard.items[i * 820 + 32 ..][0..32].*;
            self.mark_key(idx.nullifier(.orchard, nf), marked, direct);
        }
        for (0..t.ironwood.count) |i| {
            const nf = t.ironwood.items[i * 820 + 32 ..][0..32].*;
            self.mark_key(idx.nullifier(.ironwood, nf), marked, direct);
        }
        assert(direct.* <= self.count);
    }

    fn mark_key(
        self: *const PoolOracle,
        key: txpool.Key,
        marked: *[max_pool]bool,
        direct: *u32,
    ) void {
        assert(direct.* <= self.count);
        const owner = self.find_conflict_owner(key) orelse return;
        if (!marked[owner]) {
            marked[owner] = true;
            direct.* += 1;
        }
        assert(direct.* <= self.count);
    }

    fn ordered_txids(self: *const PoolOracle, out: *[max_pool]c.Hash) []c.Hash {
        const entries = &self.entries;
        var idx_buf: [max_pool]u32 = undefined;
        var n: u32 = 0;
        var i: u32 = 0;
        while (i < max_pool) : (i += 1) {
            const e = &entries[i];
            if (e.active) {
                idx_buf[n] = i;
                n += 1;
            }
        }
        assert(n == self.count);
        sort_slots_by_seq(self, idx_buf[0..n]);
        var k: u32 = 0;
        while (k < n) : (k += 1) {
            const e = &entries[idx_buf[k]];
            out[k] = e.ids.txid;
        }
        assert(k == self.count);
        return out[0..n];
    }

    fn child_count_of(self: *const PoolOracle, tid: c.Hash) u32 {
        assert(self.count <= max_pool);
        const entries = &self.entries;
        var total: u32 = 0;
        var i: u32 = 0;
        while (i < max_pool) : (i += 1) {
            const e = &entries[i];
            if (e.active and e.has_parent(tid)) total += 1;
        }
        assert(total <= self.count);
        return total;
    }
};

fn sort_slots_by_seq(oracle: *const PoolOracle, slots: []u32) void {
    assert(slots.len <= max_pool);
    const entries = &oracle.entries;
    var i: usize = 1;
    while (i < slots.len) : (i += 1) {
        const cur = slots[i];
        const cur_e = &entries[cur];
        const cur_seq = cur_e.sequence;
        var j: usize = i;
        while (j > 0) {
            const prev_e = &entries[slots[j - 1]];
            if (prev_e.sequence <= cur_seq) break;
            slots[j] = slots[j - 1];
            j -= 1;
        }
        slots[j] = cur;
    }
    if (slots.len >= 2) {
        const first_e = &entries[slots[0]];
        const last_e = &entries[slots[slots.len - 1]];
        assert(first_e.sequence < last_e.sequence);
    }
}

const StoredTx = struct {
    ids: txpool.Ids = .{ .txid = c.zero, .auth = c.zero },
    meta: txpool.Meta = .{},
    raw_len: u16 = 0,
    raw: [max_raw]u8 = undefined,
    conflict_len: u8 = 0,
    conflicts: [max_tx_conflicts]txpool.Key = undefined,

    fn init_into(out: *StoredTx, t: *const tx.Tx, meta: txpool.Meta) void {
        assert(t.raw.len <= max_raw);
        out.ids = digest.ids(t);
        out.meta = meta;
        out.raw_len = @intCast(t.raw.len);
        out.conflict_len = 0;
        const raw = &out.raw;
        const conflicts = &out.conflicts;
        @memcpy(raw[0..t.raw.len], t.raw);
        if (!t.is_coinbase()) {
            var r = c.Reader.init(t.inputs) catch unreachable;
            for (0..t.input_count) |_| {
                const inp = tx.Input.read(&r) catch unreachable;
                if (out.conflict_len < max_tx_conflicts) {
                    conflicts[out.conflict_len] = idx.outpoint(inp.prev.hash, inp.prev.index);
                    out.conflict_len += 1;
                }
            }
        }
        const modern = t.version >= 5;
        const stride: u32 = if (modern) 96 else 384;
        for (0..t.sapling.spend_count) |i| {
            if (out.conflict_len >= max_tx_conflicts) break;
            const sp = t.sapling.spends[i * stride ..];
            const nf = if (modern) sp[32..64].* else sp[64..96].*;
            conflicts[out.conflict_len] = idx.nullifier(.sapling, nf);
            out.conflict_len += 1;
        }
        for (0..t.orchard.count) |i| {
            if (out.conflict_len >= max_tx_conflicts) break;
            conflicts[out.conflict_len] = idx.nullifier(
                .orchard,
                t.orchard.items[i * 820 + 32 ..][0..32].*,
            );
            out.conflict_len += 1;
        }
        for (0..t.ironwood.count) |i| {
            if (out.conflict_len >= max_tx_conflicts) break;
            conflicts[out.conflict_len] = idx.nullifier(
                .ironwood,
                t.ironwood.items[i * 820 + 32 ..][0..32].*,
            );
            out.conflict_len += 1;
        }
        assert(out.raw_len == t.raw.len);
    }

    fn raw_slice(self: *const StoredTx) []const u8 {
        assert(self.raw_len > 0 and self.raw_len <= max_raw);
        return self.raw[0..self.raw_len];
    }
};

const MinedBlock = struct {
    height: u32 = 0,
    tx_len: u8 = 0,
    txs: [max_block_txs]StoredTx = undefined,
};

const ChainOracle = struct {
    height: u32 = base_height,
    depth: u32 = 0,
    blocks: [max_blocks]MinedBlock = undefined,
    next_utxo: u64 = 1,
    next_nf: u64 = 1,

    fn reset(self: *ChainOracle) void {
        self.height = base_height;
        self.depth = 0;
        self.next_utxo = 1;
        self.next_nf = 1;
        assert(self.height == base_height);
        assert(self.depth == 0);
    }

    fn is_confirmed_txid(self: *const ChainOracle, txid: c.Hash) bool {
        assert(self.depth <= max_blocks);
        const blocks = &self.blocks;
        var b: u32 = 0;
        while (b < self.depth) : (b += 1) {
            const blk = &blocks[b];
            const txs = &blk.txs;
            var i: u32 = 0;
            while (i < blk.tx_len) : (i += 1) {
                const st = &txs[i];
                if (std.mem.eql(u8, &st.ids.txid, &txid)) return true;
            }
        }
        assert(b == self.depth);
        return false;
    }

    fn is_confirmed_spent(self: *const ChainOracle, key: txpool.Key) bool {
        assert(self.depth <= max_blocks);
        const blocks = &self.blocks;
        var b: u32 = 0;
        while (b < self.depth) : (b += 1) {
            const blk = &blocks[b];
            const txs = &blk.txs;
            var i: u32 = 0;
            while (i < blk.tx_len) : (i += 1) {
                const st = &txs[i];
                var k: u32 = 0;
                while (k < st.conflict_len) : (k += 1) {
                    if (std.mem.eql(u8, &st.conflicts[k], &key)) return true;
                }
            }
        }
        assert(b == self.depth);
        return false;
    }

    fn conflicts_with_chain(self: *const ChainOracle, st: *const StoredTx) bool {
        assert(st.conflict_len <= max_tx_conflicts);
        var k: u32 = 0;
        while (k < st.conflict_len) : (k += 1) {
            if (self.is_confirmed_spent(st.conflicts[k])) return true;
        }
        assert(k == st.conflict_len);
        return false;
    }

    fn alloc_block(self: *ChainOracle, height: u32) *MinedBlock {
        assert(height == self.height + 1);
        const blocks = &self.blocks;
        const slot: u32 = if (self.depth < max_blocks) blk: {
            const idx_b = self.depth;
            self.depth += 1;
            break :blk idx_b;
        } else blk: {
            // Slide bounded history window so deeper runs still allow rollbacks.
            var i: u32 = 1;
            while (i < max_blocks) : (i += 1) {
                @memcpy(std.mem.asBytes(&blocks[i - 1]), std.mem.asBytes(&blocks[i]));
            }
            break :blk max_blocks - 1;
        };
        const out = &blocks[slot];
        out.height = height;
        out.tx_len = 0;
        self.height = height;
        assert(self.depth <= max_blocks);
        return out;
    }
};

// -----------------------------------------------------------------------------
// Full Equivalence Verification (Production Pool vs Independent Oracle)
// -----------------------------------------------------------------------------

fn verify_equivalence(
    pool: *const txpool.Pool,
    oracle: *const PoolOracle,
    probe_absent: ?c.Hash,
) FailureClass {
    pool.check_invariants();
    const st = pool.stats();
    if (st.tx_count != oracle.count or st.live_bytes != oracle.live_bytes or
        st.conflict_count != oracle.conflict_count or st.edge_count != oracle.edge_count)
    {
        return .stats_mismatch;
    }
    var p_ord_buf: [max_pool]c.Hash = undefined;
    var o_ord_buf: [max_pool]c.Hash = undefined;
    const p_ord = pool.ordered_txids(&p_ord_buf) catch return .topology_mismatch;
    const o_ord = oracle.ordered_txids(&o_ord_buf);
    if (p_ord.len != o_ord.len) return .topology_mismatch;
    for (p_ord, o_ord) |a, b| {
        if (!std.mem.eql(u8, &a, &b)) return .topology_mismatch;
    }
    const e_err = verify_all_entries(pool, oracle, p_ord);
    if (e_err != .none) return e_err;
    if (probe_absent) |tid| {
        if (oracle.find_txid(tid) == null) {
            if (pool.contains_txid(tid) or pool.get(tid) != null) return .lookup_mismatch;
        }
    }
    assert(st.tx_count == oracle.count);
    assert(p_ord.len == oracle.count);
    return .none;
}

fn verify_all_entries(
    pool: *const txpool.Pool,
    oracle: *const PoolOracle,
    ordered: []const c.Hash,
) FailureClass {
    assert(ordered.len == oracle.count);
    const entries = &oracle.entries;
    for (ordered, 0..) |tid, pos| {
        const slot = oracle.find_txid(tid) orelse return .lookup_mismatch;
        const e = &entries[slot];
        if (!pool.contains_txid(tid) or !pool.contains_wtxid(e.ids)) return .lookup_mismatch;
        var flipped = e.ids;
        flipped.auth[0] ^= 0xff;
        if (pool.contains_wtxid(flipped) or pool.get_by_wtxid(flipped) != null) {
            return .auth_id_mismatch;
        }
        const view = pool.get(tid) orelse return .lookup_mismatch;
        const wview = pool.get_by_wtxid(e.ids) orelse return .auth_id_mismatch;
        if (!std.mem.eql(u8, view.raw, e.raw_slice()) or
            !std.mem.eql(u8, wview.raw, e.raw_slice()))
        {
            return .compaction_mismatch;
        }
        if (view.version != e.version or view.expiry != e.expiry or
            view.output_count != e.output_count or view.fee != e.fee or
            view.sequence != e.sequence or view.parent_count != e.parent_len or
            view.child_count != oracle.child_count_of(tid))
        {
            return .lookup_mismatch;
        }
        const g_err = verify_entry_graph(pool, oracle, e, ordered[0..pos]);
        if (g_err != .none) return g_err;
    }
    assert(ordered.len <= max_pool);
    return .none;
}

fn verify_entry_graph(
    pool: *const txpool.Pool,
    oracle: *const PoolOracle,
    e: *const OracleEntry,
    earlier: []const c.Hash,
) FailureClass {
    assert(e.active);
    var pbuf: [max_pool]c.Hash = undefined;
    const p_parents = pool.parents(e.ids.txid, &pbuf) catch return .topology_mismatch;
    if (p_parents.len != e.parent_len) return .topology_mismatch;
    for (p_parents) |pid| {
        if (!e.has_parent(pid)) return .topology_mismatch;
        if (!slice_contains_hash(earlier, pid)) return .topology_mismatch;
    }
    var cbuf: [max_pool]c.Hash = undefined;
    const p_children = pool.children(e.ids.txid, &cbuf) catch return .topology_mismatch;
    if (p_children.len != oracle.child_count_of(e.ids.txid)) return .topology_mismatch;
    const entries = &oracle.entries;
    for (p_children) |cid| {
        const cslot = oracle.find_txid(cid) orelse return .topology_mismatch;
        const ce = &entries[cslot];
        if (!ce.has_parent(e.ids.txid)) return .topology_mismatch;
    }
    var k: u32 = 0;
    while (k < e.conflict_len) : (k += 1) {
        const owner = pool.conflict_owner(e.conflicts[k]) orelse return .conflict_mismatch;
        if (!std.mem.eql(u8, &owner, &e.ids.txid)) return .conflict_mismatch;
    }
    var vout: u32 = 0;
    while (vout < e.output_count) : (vout += 1) {
        const want = oracle.find_conflict_owner(idx.outpoint(e.ids.txid, vout)) == null;
        if (pool.has_unspent_output(.{ .hash = e.ids.txid, .index = vout }) != want) {
            return .unspent_mismatch;
        }
    }
    if (pool.has_unspent_output(.{ .hash = e.ids.txid, .index = e.output_count })) {
        return .unspent_mismatch;
    }
    assert(k == e.conflict_len);
    return .none;
}

fn slice_contains_hash(haystack: []const c.Hash, needle: c.Hash) bool {
    assert(haystack.len <= max_pool);
    for (haystack) |h| {
        if (std.mem.eql(u8, &h, &needle)) return true;
    }
    assert(haystack.len < max_pool or haystack.len == max_pool);
    return false;
}

// -----------------------------------------------------------------------------
// Stateful Property Runner & Operation Executors (Zero Hot-Path Heap)
// -----------------------------------------------------------------------------

pub const Runner = struct {
    pool_mem: txpool.Memory(ModelLimits),
    oracle: PoolOracle,
    chain: ChainOracle,
    tx_buf: [max_raw]u8,
    blk_tx_bufs: [max_block_txs][max_raw]u8,
    blk_raw: [max_block_txs * max_raw + 1024]u8,
    replay_lost: [max_replay]StoredTx,
    replay_pool: [max_pool]StoredTx,
    fault: Fault = .none,
    last_digest: c.Hash = c.zero,
    last_removed: ?c.Hash = null,

    pub fn eval(self: *Runner, program: *const Program) FailureClass {
        assert(program.len <= max_ops);
        const oracle = &self.oracle;
        const chain = &self.chain;
        var pool = self.pool_mem.init();
        oracle.clear();
        chain.reset();
        self.last_removed = null;
        var hasher = c.hash_init("ZakuraTxPoolM001".*);

        var i: u32 = 0;
        while (i < program.len) : (i += 1) {
            const op = program.ops[i];
            const err = self.step(&pool, op, i);
            if (err != .none) return err;
            const v_err = verify_equivalence(&pool, oracle, self.last_removed);
            if (v_err != .none) return v_err;
            const st = pool.stats();
            hasher.update(&[_]u8{
                @intFromEnum(op.kind),
                @truncate(st.tx_count),
                @truncate(st.edge_count),
                @truncate(chain.height),
            });
        }
        assert(i == program.len);
        hasher.final(&self.last_digest);
        return .none;
    }

    fn step(self: *Runner, pool: *txpool.Pool, op: Op, seq: u32) FailureClass {
        assert(seq < max_ops);
        const oracle = &self.oracle;
        assert(oracle.count <= max_pool);
        return switch (op.kind) {
            .insert_dag => self.exec_insert_dag(pool, op, seq),
            .insert_auth_variant => self.exec_insert_auth_variant(pool, op),
            .insert_adversarial => self.exec_insert_adversarial(pool, op, seq),
            .remove_tx => self.exec_remove(pool, op),
            .evict_oldest => self.exec_evict_oldest(pool),
            .expire_height => self.exec_expire(pool, op),
            .mine_block => self.exec_mine_block(pool, op, seq),
            .reorg_rollback => self.exec_reorg_rollback(pool, op, seq),
        };
    }

    fn exec_insert_dag(self: *Runner, pool: *txpool.Pool, op: Op, seq: u32) FailureClass {
        assert(seq < max_ops);
        const chain = &self.chain;
        var inputs: [max_tx_inputs]tx.OutPoint = undefined;
        const in_len = self.choose_dag_inputs(op, seq, &inputs);
        var sap_nf: [1]c.Hash = undefined;
        var orc_nf: [1]c.Hash = undefined;
        var irw_nf: [1]c.Hash = undefined;
        const version: u32 = if (op.version < 4 or op.version > 6) 5 else op.version;
        const want_sap = (op.shield_bits & 1) != 0;
        const want_orc = version >= 5 and (op.shield_bits & 2) != 0;
        const want_irw = version == 6 and (op.shield_bits & 4) != 0;
        if (want_sap) sap_nf[0] = self.choose_nf(0x11, op.flag);
        if (want_orc) orc_nf[0] = self.choose_nf(0x22, op.flag);
        if (want_irw) irw_nf[0] = self.choose_nf(0x33, op.flag);

        const next_h = chain.height + 1;
        const expiry: u32 = switch (op.expiry_mode % 4) {
            0 => 0,
            1 => next_h,
            2 => next_h + 2,
            else => if (next_h > 1) next_h - 1 else 1,
        };
        const raw = build_tx(&self.tx_buf, .{
            .version = version,
            .expiry = expiry,
            .inputs = inputs[0..in_len],
            .output_count = 1 + (op.out_count % 3),
            .sapling_nfs = if (want_sap) sap_nf[0..1] else &.{},
            .orchard_nfs = if (want_orc) orc_nf[0..1] else &.{},
            .ironwood_nfs = if (want_irw) irw_nf[0..1] else &.{},
            .tag = @truncate(op.salt ^ seq),
        }) catch return .error_mismatch;

        const meta = txpool.Meta{
            .fee = 1_000 + @as(u64, op.salt) * 10,
            .added_height = chain.height,
            .added_time = 1_700_000_000 + seq,
        };
        assert(raw.len <= max_raw);
        return self.compare_insert(pool, raw, meta, next_h);
    }

    fn choose_dag_inputs(self: *Runner, op: Op, seq: u32, out: *[max_tx_inputs]tx.OutPoint) u32 {
        const oracle = &self.oracle;
        const entries = &oracle.entries;
        const chain = &self.chain;
        assert(oracle.count <= max_pool);
        var n: u32 = 0;
        const active_n = oracle.count;
        if (active_n > 0 and op.mode > 0) {
            const p1 = self.nth_active_slot(op.parent_sel % active_n);
            const e1 = &entries[p1];
            const v1 = self.find_unspent_vout(e1) orelse (op.arg % e1.output_count);
            out[n] = .{ .hash = e1.ids.txid, .index = v1 };
            n += 1;
            if (op.mode == 2 and e1.output_count >= 2) {
                // Multi-output spend from the SAME unconfirmed parent (tests edge deduplication!).
                const v2: u32 = (v1 + 1) % e1.output_count;
                out[n] = .{ .hash = e1.ids.txid, .index = v2 };
                n += 1;
            } else if (op.mode >= 3 and active_n >= 2) {
                // Multi-parent merge / diamond DAG.
                const p2 = self.nth_active_slot((op.parent_sel + 1) % active_n);
                const e2 = &entries[p2];
                const v2 = self.find_unspent_vout(e2) orelse 0;
                out[n] = .{ .hash = e2.ids.txid, .index = v2 };
                n += 1;
            }
        }
        if (n == 0 or (op.mode == 4 and n < max_tx_inputs)) {
            const uid = chain.next_utxo;
            chain.next_utxo += 1;
            out[n] = .{ .hash = make_hash(0x01, uid + seq * 13), .index = 0 };
            n += 1;
        }
        assert(n >= 1 and n <= max_tx_inputs);
        return n;
    }

    fn choose_nf(self: *Runner, domain: u8, reuse_existing: bool) c.Hash {
        assert(domain != 0);
        const oracle = &self.oracle;
        const entries = &oracle.entries;
        const chain = &self.chain;
        if (reuse_existing and oracle.count > 0) {
            var i: u32 = 0;
            while (i < max_pool) : (i += 1) {
                const e = &entries[i];
                if (!e.active) continue;
                var k: u32 = 0;
                while (k < e.conflict_len) : (k += 1) {
                    if (e.conflicts[k][0] >= 1 and e.conflicts[k][0] <= 3) {
                        return e.conflicts[k][1..33].*;
                    }
                }
            }
        }
        const id = chain.next_nf;
        chain.next_nf += 1;
        assert(id > 0);
        return make_hash(domain, id);
    }

    fn exec_insert_auth_variant(self: *Runner, pool: *txpool.Pool, op: Op) FailureClass {
        const oracle = &self.oracle;
        const entries = &oracle.entries;
        const chain = &self.chain;
        if (oracle.count == 0) return .none;
        const slot = self.nth_active_slot(op.arg % oracle.count);
        const e = &entries[slot];
        assert(e.active);
        const orig = tx.Tx.decode(e.raw_slice()) catch return .error_mismatch;
        if (orig.version < 5 or orig.input_count == 0) {
            // Replay exact bytes -> must return AlreadyPresent.
            return self.compare_insert(pool, e.raw_slice(), .{}, chain.height + 1);
        }
        if (self.fault == .auth_variant_bug and op.flag) return .injected_bug_a;
        const script_sig: []const u8 = if (op.flag) "\x52\x75" else "\x51";
        const rebuilt = self.rebuild_with_script_sig(&orig, script_sig) catch {
            return .error_mismatch;
        };
        const dec = tx.Tx.decode(rebuilt) catch return .error_mismatch;
        const new_ids = digest.ids(&dec);
        if (!std.mem.eql(u8, &new_ids.txid, &e.ids.txid)) return .auth_id_mismatch;
        if (op.flag and std.mem.eql(u8, &new_ids.auth, &e.ids.auth)) return .auth_id_mismatch;
        return self.compare_insert(pool, rebuilt, .{}, chain.height + 1);
    }

    fn rebuild_with_script_sig(
        self: *Runner,
        orig: *const tx.Tx,
        script_sig: []const u8,
    ) tx.Error![]const u8 {
        assert(orig.version == 5 or orig.version == 6);
        assert(orig.input_count <= max_tx_inputs);
        var in_buf: [max_tx_inputs]tx.OutPoint = undefined;
        var r = try c.Reader.init(orig.inputs);
        for (0..orig.input_count) |i| in_buf[i] = (try tx.Input.read(&r)).prev;
        var sap: [1]c.Hash = undefined;
        var orc: [1]c.Hash = undefined;
        var irw: [1]c.Hash = undefined;
        if (orig.sapling.spend_count == 1) sap[0] = orig.sapling.spends[32..64].*;
        if (orig.orchard.count == 1) orc[0] = orig.orchard.items[32..64].*;
        if (orig.ironwood.count == 1) irw[0] = orig.ironwood.items[32..64].*;
        const tag: u8 = if (orig.outputs.len >= 11) orig.outputs[10] else 0;
        return build_tx(&self.tx_buf, .{
            .version = orig.version,
            .branch = orig.branch,
            .expiry = orig.expiry,
            .inputs = in_buf[0..orig.input_count],
            .script_sig = script_sig,
            .output_count = orig.output_count,
            .sapling_nfs = if (orig.sapling.spend_count == 1) sap[0..1] else &.{},
            .orchard_nfs = if (orig.orchard.count == 1) orc[0..1] else &.{},
            .ironwood_nfs = if (orig.ironwood.count == 1) irw[0..1] else &.{},
            .tag = tag,
        });
    }

    fn exec_insert_adversarial(self: *Runner, pool: *txpool.Pool, op: Op, seq: u32) FailureClass {
        assert(seq < max_ops);
        const oracle = &self.oracle;
        const entries = &oracle.entries;
        const chain = &self.chain;
        const next_h = chain.height + 1;
        var inputs: [2]tx.OutPoint = undefined;
        var in_len: u32 = 1;
        var expiry: u32 = 0;
        switch (op.mode % 5) {
            0 => { // Null prevout (Coinbase or NullPrevout)
                inputs[0] = .{ .hash = c.zero, .index = 0xffff_ffff };
            },
            1 => { // InvalidParentOutput after a valid first input (tests mid-insert rollback!)
                if (oracle.count == 0) return .none;
                const slot = self.nth_active_slot(op.arg % oracle.count);
                const parent = &entries[slot];
                inputs[0] = .{ .hash = make_hash(0x99, chain.next_utxo + seq), .index = 0 };
                inputs[1] = .{ .hash = parent.ids.txid, .index = parent.output_count };
                in_len = 2;
            },
            2 => { // Intra-tx DuplicateConflict
                const dup = tx.OutPoint{ .hash = make_hash(0x88, seq + 1), .index = 0 };
                inputs[0] = dup;
                inputs[1] = dup;
                in_len = 2;
            },
            3 => { // InvalidExpiry (>= expiry_threshold)
                inputs[0] = .{ .hash = make_hash(0x77, seq + 1), .index = 0 };
                expiry = txpool.expiry_threshold;
            },
            else => { // Already-owned transparent conflict after fresh input (rollback check)
                if (oracle.count == 0) return .none;
                const slot = self.nth_active_slot(op.arg % oracle.count);
                const e = &entries[slot];
                const t_in = tx.Tx.decode(e.raw_slice()) catch return .error_mismatch;
                if (t_in.input_count == 0) return .none;
                var r = c.Reader.init(t_in.inputs) catch return .error_mismatch;
                const first_in = tx.Input.read(&r) catch return .error_mismatch;
                inputs[0] = .{ .hash = make_hash(0x66, seq + 1), .index = 0 };
                inputs[1] = first_in.prev;
                in_len = 2;
            },
        }
        const raw = build_tx(&self.tx_buf, .{
            .version = 5,
            .expiry = expiry,
            .inputs = inputs[0..in_len],
            .output_count = 1,
            .tag = @truncate(seq),
        }) catch return .error_mismatch;
        assert(raw.len <= max_raw);
        return self.compare_insert(pool, raw, .{}, next_h);
    }

    fn compare_insert(
        self: *Runner,
        pool: *txpool.Pool,
        raw: []const u8,
        meta: txpool.Meta,
        next_height: u32,
    ) FailureClass {
        assert(raw.len > 0 and raw.len <= max_raw);
        const oracle = &self.oracle;
        const decoded = tx.Tx.decode(raw) catch return .error_mismatch;
        const want = oracle.insert(&decoded, meta, next_height);
        const got = pool.insert_bytes(raw, meta, next_height);
        if (want) |w_ids| {
            const g_ids = got catch return .error_mismatch;
            if (!std.mem.eql(u8, &w_ids.txid, &g_ids.txid) or
                !std.mem.eql(u8, &w_ids.auth, &g_ids.auth))
            {
                return .auth_id_mismatch;
            }
            return .none;
        } else |w_err| {
            if (got) |_| return .error_mismatch else |g_err| {
                if (g_err != w_err) return .error_mismatch;
            }
            return .none;
        }
    }

    fn exec_remove(self: *Runner, pool: *txpool.Pool, op: Op) FailureClass {
        const oracle = &self.oracle;
        const entries = &oracle.entries;
        assert(oracle.count <= max_pool);
        if (oracle.count == 0 or op.flag) {
            const absent = make_hash(0xee, op.salt);
            if (oracle.find_txid(absent) != null) return .none;
            if (pool.remove(absent)) |_| return .error_mismatch else |err| {
                return if (err == error.NotFound) .none else .error_mismatch;
            }
        }
        const slot = self.nth_active_slot(op.arg % oracle.count);
        const target = &entries[slot];
        const tid = target.ids.txid;
        self.last_removed = tid;
        const w_rep = oracle.remove(tid) catch return .error_mismatch;
        const g_rep = pool.remove(tid) catch return .error_mismatch;
        if (!std.meta.eql(w_rep, g_rep)) return .report_mismatch;
        assert(oracle.find_txid(tid) == null);
        return .none;
    }

    fn exec_evict_oldest(self: *Runner, pool: *txpool.Pool) FailureClass {
        const oracle = &self.oracle;
        assert(oracle.count <= max_pool);
        const w_rep = oracle.evict_oldest();
        const g_rep = pool.evict_oldest();
        if (!std.meta.eql(w_rep, g_rep)) return .report_mismatch;
        assert((w_rep == null) == (g_rep == null));
        return .none;
    }

    fn exec_expire(self: *Runner, pool: *txpool.Pool, op: Op) FailureClass {
        const chain = &self.chain;
        const oracle = &self.oracle;
        assert(chain.height >= base_height);
        const probe_h = chain.height + 1 + @as(u32, op.arg % 4);
        const w_rep = oracle.expire(probe_h);
        const g_rep = pool.expire(probe_h);
        if (!std.meta.eql(w_rep, g_rep)) return .expiry_mismatch;
        assert(g_rep.descendants_removed <= g_rep.removed);
        return .none;
    }

    fn exec_mine_block(self: *Runner, pool: *txpool.Pool, op: Op, seq: u32) FailureClass {
        assert(seq < max_ops);
        const chain = &self.chain;
        const oracle = &self.oracle;
        const next_h = chain.height + 1;
        var blk_txs: [max_block_txs]tx.Tx = undefined;
        var raw_slices: [max_block_txs][]const u8 = undefined;
        var count: u32 = 0;
        var has_same_block_pair = false;

        self.compose_block_txs(op, seq, &blk_txs, &raw_slices, &count, &has_same_block_pair);
        if (self.fault == .confirm_same_block_bug and has_same_block_pair) return .injected_bug_a;
        if (self.fault == .class_slide_guard and count >= 1) {
            if (has_same_block_pair) return .injected_bug_a;
            return .injected_bug_b;
        }

        // Occasionally probe a malformed truncated block on `confirm_block`: must fail closed.
        if (op.flag and count > 0) {
            var bad = block.Parsed{
                .header = undefined,
                .count = 1,
                .transactions = raw_slices[0][0 .. raw_slices[0].len - 1],
            };
            if (pool.confirm_block(next_h, &bad)) |_| return .error_mismatch else |err| {
                if (err != error.Truncated) return .error_mismatch;
            }
        }

        const w_rep = oracle.confirm_txs(next_h, blk_txs[0..count]);
        const g_rep = if (op.flag) blk: {
            const parsed = build_confirm_block(next_h, raw_slices[0..count], &self.blk_raw) catch {
                return .error_mismatch;
            };
            break :blk pool.confirm_block(next_h, &parsed) catch return .error_mismatch;
        } else pool.confirm_txs(next_h, blk_txs[0..count]) catch return .error_mismatch;

        if (!std.meta.eql(w_rep, g_rep)) return .report_mismatch;

        const mined = chain.alloc_block(next_h);
        mined.tx_len = @intCast(count);
        const mined_txs = &mined.txs;
        var i: u32 = 0;
        while (i < count) : (i += 1) {
            StoredTx.init_into(&mined_txs[i], &blk_txs[i], .{ .added_height = next_h });
        }
        assert(chain.height == next_h);
        return .none;
    }

    fn compose_block_txs(
        self: *Runner,
        op: Op,
        seq: u32,
        blk_txs: *[max_block_txs]tx.Tx,
        raw_slices: *[max_block_txs][]const u8,
        count: *u32,
        has_pair: *bool,
    ) void {
        assert(count.* == 0);
        const oracle = &self.oracle;
        const entries = &oracle.entries;
        const active_n = oracle.count;
        const mode = op.mode % 5;
        if (active_n > 0 and mode == 0) {
            // Same-block ancestor + descendant pair (or root tx if flat).
            if (self.find_child_slot(op.arg)) |cslot| {
                const ce = &entries[cslot];
                const pslot = oracle.find_txid(ce.parents[0]).?;
                self.append_pool_tx(pslot, blk_txs, raw_slices, count);
                self.append_pool_tx(cslot, blk_txs, raw_slices, count);
                has_pair.* = true;
            } else {
                const s0 = self.nth_active_slot(op.arg % active_n);
                self.append_pool_tx(s0, blk_txs, raw_slices, count);
            }
        } else if (active_n > 0 and mode == 1) {
            // Same-block parent confirm + conflicting sibling replacing pooled child!
            if (self.find_child_slot(op.arg)) |cslot| {
                const ce = &entries[cslot];
                self.append_pool_tx(oracle.find_txid(ce.parents[0]).?, blk_txs, raw_slices, count);
                const c_dec = tx.Tx.decode(ce.raw_slice()) catch unreachable;
                var r = c.Reader.init(c_dec.inputs) catch unreachable;
                const first_in = tx.Input.read(&r) catch unreachable;
                const spec: TxSpec = .{
                    .version = 5,
                    .inputs = &.{first_in.prev},
                    .tag = @truncate(0xa0 +% seq),
                };
                self.append_synth_tx(spec, blk_txs, raw_slices, count);
            }
        } else if (active_n > 0 and mode == 2) {
            // External double-spend conflicting with a pooled tx's outpoint or nullifier.
            const slot = self.nth_active_slot(op.arg % active_n);
            const e = &entries[slot];
            if (e.conflict_len > 0) {
                const key = e.conflicts[op.parent_sel % e.conflict_len];
                self.append_conflict_tx(key, seq, blk_txs, raw_slices, count);
            }
        } else if (active_n > 0 and mode == 3) {
            // Same-txid, different-auth confirmation of a pooled v5/v6 tx (preserves children!).
            const slot = self.nth_active_slot(op.arg % active_n);
            const e = &entries[slot];
            const orig = tx.Tx.decode(e.raw_slice()) catch unreachable;
            if (orig.version >= 5 and orig.input_count > 0) {
                if (self.rebuild_with_script_sig(&orig, "\x53\x75")) |rebuilt| {
                    const idx_n = count.*;
                    const bufs = &self.blk_tx_bufs;
                    const dst = &bufs[idx_n];
                    @memcpy(dst[0..rebuilt.len], rebuilt);
                    raw_slices[idx_n] = dst[0..rebuilt.len];
                    blk_txs[idx_n] = tx.Tx.decode(raw_slices[idx_n]) catch unreachable;
                    count.* += 1;
                } else |_| {}
            } else {
                self.append_pool_tx(slot, blk_txs, raw_slices, count);
            }
        }
        assert(count.* <= max_block_txs);
    }

    fn append_pool_tx(
        self: *Runner,
        slot: u32,
        blk_txs: *[max_block_txs]tx.Tx,
        raw_slices: *[max_block_txs][]const u8,
        count: *u32,
    ) void {
        assert(count.* < max_block_txs);
        const oracle = &self.oracle;
        const entries = &oracle.entries;
        const e = &entries[slot];
        const raw = e.raw_slice();
        const idx_n = count.*;
        const bufs = &self.blk_tx_bufs;
        const dst = &bufs[idx_n];
        @memcpy(dst[0..raw.len], raw);
        raw_slices[idx_n] = dst[0..raw.len];
        blk_txs[idx_n] = tx.Tx.decode(raw_slices[idx_n]) catch unreachable;
        count.* += 1;
        assert(count.* <= max_block_txs);
    }

    fn append_synth_tx(
        self: *Runner,
        spec: TxSpec,
        blk_txs: *[max_block_txs]tx.Tx,
        raw_slices: *[max_block_txs][]const u8,
        count: *u32,
    ) void {
        assert(count.* < max_block_txs);
        const idx_n = count.*;
        const bufs = &self.blk_tx_bufs;
        const raw = build_tx(&bufs[idx_n], spec) catch unreachable;
        raw_slices[idx_n] = raw;
        blk_txs[idx_n] = tx.Tx.decode(raw) catch unreachable;
        count.* += 1;
        assert(count.* <= max_block_txs);
    }

    fn append_conflict_tx(
        self: *Runner,
        key: txpool.Key,
        seq: u32,
        blk_txs: *[max_block_txs]tx.Tx,
        raw_slices: *[max_block_txs][]const u8,
        count: *u32,
    ) void {
        assert(count.* < max_block_txs);
        const chain = &self.chain;
        const tag: u8 = @truncate(0xc0 +% seq);
        if (key[0] == 0) {
            const prev = tx.OutPoint{
                .hash = key[1..33].*,
                .index = std.mem.readInt(u32, key[33..37], .little),
            };
            const spec: TxSpec = .{ .version = 5, .inputs = &.{prev}, .tag = tag };
            self.append_synth_tx(spec, blk_txs, raw_slices, count);
        } else {
            const nf = key[1..33].*;
            const dummy_in = tx.OutPoint{
                .hash = make_hash(0xdd, chain.next_utxo + seq),
                .index = 0,
            };
            const spec: TxSpec = switch (key[0]) {
                1 => .{ .version = 5, .inputs = &.{dummy_in}, .sapling_nfs = &.{nf}, .tag = tag },
                2 => .{ .version = 5, .inputs = &.{dummy_in}, .orchard_nfs = &.{nf}, .tag = tag },
                else => .{
                    .version = 6,
                    .inputs = &.{dummy_in},
                    .ironwood_nfs = &.{nf},
                    .tag = tag,
                },
            };
            self.append_synth_tx(spec, blk_txs, raw_slices, count);
        }
        assert(count.* <= max_block_txs);
    }

    fn exec_reorg_rollback(self: *Runner, pool: *txpool.Pool, op: Op, seq: u32) FailureClass {
        const chain = &self.chain;
        const blocks = &chain.blocks;
        const oracle = &self.oracle;
        const entries = &oracle.entries;
        const replay_lost = &self.replay_lost;
        const replay_pool = &self.replay_pool;
        if (chain.depth == 0) return .none;
        const rollback_n: u32 = 1 + (@as(u32, op.arg) % chain.depth);
        assert(rollback_n >= 1 and rollback_n <= chain.depth);

        // 1. Capture disconnected losing-branch txs in ascending (height, tx_index) order.
        const start_b = chain.depth - rollback_n;
        var lost_n: u32 = 0;
        var b: u32 = start_b;
        while (b < chain.depth) : (b += 1) {
            const item = &blocks[b];
            const item_txs = &item.txs;
            var j: u32 = 0;
            while (j < item.tx_len) : (j += 1) {
                @memcpy(std.mem.asBytes(&replay_lost[lost_n]), std.mem.asBytes(&item_txs[j]));
                lost_n += 1;
            }
        }
        // 2. Capture surviving pooled txs in sequence order before clearing.
        var ord_buf: [max_pool]c.Hash = undefined;
        const ord = oracle.ordered_txids(&ord_buf);
        var pool_n: u32 = 0;
        for (ord) |tid| {
            const slot = oracle.find_txid(tid).?;
            const e = &entries[slot];
            const dec = tx.Tx.decode(e.raw_slice()) catch return .reorg_mismatch;
            StoredTx.init_into(&replay_pool[pool_n], &dec, .{
                .fee = e.fee,
                .added_height = e.added_height,
                .added_time = e.added_time,
            });
            pool_n += 1;
        }

        // 3. Rewind committed chain to ancestor and optionally mine winning branch blocks.
        chain.depth = start_b;
        chain.height -= rollback_n;
        const win_blocks: u32 = if (op.mode == 0) 0 else 1 + (op.mode % 3);
        self.mine_winning_branch(win_blocks, lost_n, op, seq);

        if (self.fault == .reorg_replay_bug and lost_n >= 1) return .injected_bug_a;

        // 4. Clear pool (as Pending.update does on reorg/rollback) and replay disconnected
        //    branch txs first, then surviving pooled txs at `new_height + 1`.
        pool.clear();
        oracle.clear();
        const replay_h = chain.height + 1;
        if (self.replay_slice(pool, replay_lost[0..lost_n], replay_h) != .none) {
            return .reorg_mismatch;
        }
        if (self.replay_slice(pool, replay_pool[0..pool_n], replay_h) != .none) {
            return .reorg_mismatch;
        }
        assert(pool.stats().tx_count == oracle.count);
        return .none;
    }

    fn mine_winning_branch(self: *Runner, win_blocks: u32, lost_n: u32, op: Op, seq: u32) void {
        const chain = &self.chain;
        const replay_lost = &self.replay_lost;
        assert(win_blocks <= 3);
        var w: u32 = 0;
        while (w < win_blocks) : (w += 1) {
            const h = chain.height + 1;
            const blk = chain.alloc_block(h);
            const blk_txs = &blk.txs;
            if (w == 0 and lost_n > 0) {
                const first = &replay_lost[0];
                if (op.flag) {
                    // Re-confirm first losing tx on winning branch (tests AlreadyConfirmed skip).
                    @memcpy(std.mem.asBytes(&blk_txs[0]), std.mem.asBytes(first));
                    blk.tx_len = 1;
                } else if (first.conflict_len > 0) {
                    // Confirm a double-spend conflicting with the first losing tx.
                    var tmp_txs: [max_block_txs]tx.Tx = undefined;
                    var tmp_raws: [max_block_txs][]const u8 = undefined;
                    var tmp_n: u32 = 0;
                    self.append_conflict_tx(
                        first.conflicts[0],
                        seq + w,
                        &tmp_txs,
                        &tmp_raws,
                        &tmp_n,
                    );
                    if (tmp_n == 1) {
                        StoredTx.init_into(&blk_txs[0], &tmp_txs[0], .{ .added_height = h });
                        blk.tx_len = 1;
                    }
                }
            }
        }
        assert(w == win_blocks);
    }

    fn replay_slice(
        self: *Runner,
        pool: *txpool.Pool,
        items: []const StoredTx,
        replay_height: u32,
    ) FailureClass {
        assert(items.len <= max_replay);
        const chain = &self.chain;
        const oracle = &self.oracle;
        for (items) |*st| {
            if (chain.is_confirmed_txid(st.ids.txid)) continue;
            if (chain.conflicts_with_chain(st)) continue;
            const res = self.compare_insert(pool, st.raw_slice(), st.meta, replay_height);
            if (res != .none) return res;
        }
        assert(oracle.count <= max_pool);
        return .none;
    }

    fn nth_active_slot(self: *const Runner, n: u32) u32 {
        const oracle = &self.oracle;
        const entries = &oracle.entries;
        assert(n < oracle.count);
        var rem = n;
        var i: u32 = 0;
        while (i < max_pool) : (i += 1) {
            const e = &entries[i];
            if (!e.active) continue;
            if (rem == 0) return i;
            rem -= 1;
        }
        unreachable;
    }

    fn find_child_slot(self: *const Runner, hint: u8) ?u32 {
        const oracle = &self.oracle;
        const entries = &oracle.entries;
        assert(oracle.count <= max_pool);
        var i: u32 = 0;
        while (i < max_pool) : (i += 1) {
            const slot = (@as(u32, hint) + i) % max_pool;
            const e = &entries[slot];
            if (e.active and e.parent_len > 0) {
                return slot;
            }
        }
        assert(i == max_pool);
        return null;
    }

    fn find_unspent_vout(self: *const Runner, parent: *const OracleEntry) ?u32 {
        assert(parent.active);
        const oracle = &self.oracle;
        var v: u32 = 0;
        while (v < parent.output_count) : (v += 1) {
            if (oracle.find_conflict_owner(idx.outpoint(parent.ids.txid, v)) == null) {
                return v;
            }
        }
        assert(v == parent.output_count);
        return null;
    }
};

// -----------------------------------------------------------------------------
// Deterministic Schedule Generator & Public Entrypoint
// -----------------------------------------------------------------------------

pub fn generate(case_seed: u64) Program {
    var rng = Random{ .state = case_seed };
    var prog = Program{ .len = 12 + rng.below(max_ops - 12 + 1) };
    assert(prog.len >= 12 and prog.len <= max_ops);

    // Seed an initial root + child so DAG/conflict/confirm/reorg states are immediately rich.
    prog.ops[0] = .{
        .kind = .insert_dag,
        .version = 5,
        .mode = 0,
        .out_count = 2,
        .salt = @intCast(1 + rng.below(500)),
    };
    prog.ops[1] = .{
        .kind = .insert_dag,
        .version = @intCast(4 + rng.below(3)),
        .mode = 1,
        .parent_sel = 0,
        .out_count = 2,
        .salt = @intCast(1 + rng.below(500)),
    };
    var i: u32 = 2;
    while (i < prog.len) : (i += 1) prog.ops[i] = random_op(&rng);
    assert(i == prog.len);
    return prog;
}

fn random_op(rng: *Random) Op {
    assert(max_ops >= 12);
    const roll = rng.below(100);
    const kind: OpKind = if (roll < 38)
        .insert_dag
    else if (roll < 46)
        .insert_auth_variant
    else if (roll < 55)
        .insert_adversarial
    else if (roll < 64)
        .remove_tx
    else if (roll < 70)
        .evict_oldest
    else if (roll < 76)
        .expire_height
    else if (roll < 90)
        .mine_block
    else
        .reorg_rollback;
    const shield: u8 = if (rng.below(4) == 0) @intCast(1 + rng.below(7)) else 0;
    assert(@intFromEnum(kind) <= @intFromEnum(OpKind.reorg_rollback));
    return .{
        .kind = kind,
        .version = @intCast(4 + rng.below(3)),
        .mode = @intCast(rng.below(5)),
        .arg = @intCast(rng.below(8)),
        .parent_sel = @intCast(rng.below(8)),
        .out_count = @intCast(1 + rng.below(3)),
        .shield_bits = shield,
        .expiry_mode = @intCast(rng.below(4)),
        .salt = @intCast(1 + rng.below(2000)),
        .flag = rng.below(3) == 0,
    };
}

/// Runs `cases` independent deterministic txpool model cases starting at `seed`.
/// Allocates one reusable `Runner` up front and performs zero heap allocations in hot paths.
/// Each case uses `case_seed = seed +% i`, so `run(alloc, failure.seed, 1, &f)` replays the
/// exact failing case and shrunk counterexample in complete isolation.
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

    var hasher = c.hash_init("ZakuraTxpRun0001".*);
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
    return .{
        .seed = seed,
        .cases = cases,
        .steps = total_steps,
        .digest = out_digest,
    };
}

test {
    _ = @import("txpool_test.zig");
}
