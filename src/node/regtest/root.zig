//! Make small, reproducible private-chain candidates and deterministic mempool
//! block templates. The production acceptance path receives raw bytes, just as
//! it does from a peer. No state override or wall clock exists.
//!
//! Provenance and licenses:
//! - Regtest block/header framing, MTP clamping, and Canopy v4 coinbase rules:
//!   Zcash Protocol Specification (CC-BY-SA-4.0) / existing `src/node/regtest/root.zig`.
//! - Deterministic ZIP 317 block template admission (conventional-fee priority,
//!   unpaid action cap = 50, sigops <= 20,000, size <= 2 MB): ZIP 317 (MIT).
//! - Modern Regtest NU7/NU8 candidate rules: `src/node/regtest/modern.zig` and
//!   `src/state/modern_regtest.zig` (ZIPs 218, 221, 229, 244, 248, 271, 280, MIT).

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const merkle = @import("../../chain/root.zig").merkle;
const difficulty = @import("../../consensus/root.zig").difficulty;
const funding = @import("../../consensus/root.zig").funding;
const ledger = @import("../../state/root.zig").ledger;
const policy = @import("../../mempool/root.zig").policy;
const sigops = @import("../../consensus/root.zig").sigops;
const txpool = @import("../../mempool/root.zig").pool;
const modern_regtest = @import("../../state/root.zig").modern_regtest;
const modern = @import("modern.zig");

pub const modern_candidate = modern.modern_candidate;
pub const modern_candidate_with = modern.modern_candidate_with;
pub const modern_template = modern.modern_template;
pub const modern_template_with = modern.modern_template_with;

pub const Error = c.Error || funding.Error || difficulty.Error || txpool.Error ||
    policy.Error || sigops.Error || rules.Error || modern_regtest.Error || error{
    PrivateNetworkOnly,
    TimestampLimit,
    InvalidPayout,
    BlockTooLarge,
    UnsupportedBpCommitment,
};

pub const CandidateError = Error || @import("../../consensus/root.zig").headers.Error ||
    @import("../../wire/root.zig").propagation.BlockError;

/// An optional assembler can retain a candidate and supply a commitment for its coinbase.
/// The caller keeps context alive until detach. Returned bytes are borrowed through the
/// next assembly. Selection and durable acceptance remain with the node.
pub const TemplateSource = struct {
    context: *anyopaque,
    build: *const fn (
        context: *anyopaque,
        parent: *const ledger.State,
        params: Params,
        pending: *const txpool.Pool,
        work: *Workspace,
    ) CandidateError![]const u8,
};

pub const Params = struct {
    nonce: u64,
    tag: u64,
    payout: []const u8 = &.{0x51},
    seconds: ?u32 = null,
    /// Optional already-computed 32-byte BPv1 commitment hash `C` appended as one
    /// zero-value canonical `OP_RETURN` output on modern NU7/NU8 coinbases only.
    bp_commitment: ?[32]u8 = null,
};

/// Regtest serialized header size: 140 base bytes + 1 compact len + 36 solution bytes.
pub const header_size: u32 = 177;

/// Bounded caller-owned capacity for deterministic mempool template construction.
pub const max_pool_txs: u32 = 4_096;
pub const max_parents_per_tx: u32 = 256;

const lookup_buckets: u32 = 8_192;
const lookup_mask: u32 = lookup_buckets - 1;
const none: u32 = std.math.maxInt(u32);

comptime {
    assert(header_size == 140 + 1 + 36);
    assert(std.math.isPowerOfTwo(lookup_buckets));
    assert(lookup_buckets >= 2 * max_pool_txs);
}

/// Caller-owned scratch buffers for `template` and `modern_candidate` (zero heap).
pub const Workspace = struct {
    txids: [max_pool_txs]c.Hash = undefined,
    selected: [max_pool_txs]u32 = undefined,
    selected_len: u32 = 0,
    included: [max_pool_txs]bool = @splat(false),
    parent_buf: [max_parents_per_tx]c.Hash = undefined,
    index_table: [lookup_buckets]u32 = @splat(none),
    coinbase_buf: [512]u8 = undefined,

    pub fn init(self: *Workspace) void {
        self.selected_len = 0;
        @memset(&self.included, false);
        @memset(&self.index_table, none);
        assert(self.selected_len == 0);
        assert(self.index_table[0] == none);
    }

    pub fn index_insert(self: *Workspace, txid: *const c.Hash, pos: u32) void {
        assert(pos < max_pool_txs);
        var slot = hash_txid(txid) & lookup_mask;
        for (0..lookup_buckets) |_| {
            if (self.index_table[slot] == none) {
                self.index_table[slot] = pos;
                assert(self.index_table[slot] == pos);
                return;
            }
            slot = (slot + 1) & lookup_mask;
        }
        unreachable;
    }

    pub fn index_lookup(self: *const Workspace, txid: *const c.Hash, count: u32) ?u32 {
        assert(count <= max_pool_txs);
        var slot = hash_txid(txid) & lookup_mask;
        for (0..lookup_buckets) |_| {
            const idx = self.index_table[slot];
            if (idx == none) return null;
            assert(idx < count);
            if (std.mem.eql(u8, &self.txids[idx], txid)) return idx;
            slot = (slot + 1) & lookup_mask;
        }
        return null;
    }
};

fn hash_txid(txid: *const c.Hash) u32 {
    comptime assert(@sizeOf(c.Hash) == 32);
    const a = std.mem.readInt(u32, txid[0..4], .little);
    const b = std.mem.readInt(u32, txid[16..20], .little);
    const mixed = (a ^ b) *% 0x9e37_79b1;
    assert(lookup_mask == lookup_buckets - 1);
    return mixed;
}

pub fn next_timestamp(
    parent: *const ledger.State,
    height: u32,
    spacing_s: u32,
    override: ?u32,
) Error!u32 {
    assert(height > 0);
    assert(parent.chain.count > 0);
    const history = parent.chain.samples[0..parent.chain.count];
    const median = try difficulty.median_time_past(height, history);
    if (median == std.math.maxInt(u32)) return error.TimestampLimit;
    // A reference miner can choose the latest permitted timestamp for many
    // consecutive blocks. Adding the target spacing to that time is invalid.
    const ceiling = median +| difficulty.max_time_since_median_seconds;
    const ideal = history[0].time +| spacing_s;
    const next = override orelse std.math.clamp(ideal, median + 1, ceiling);
    assert(override != null or next > median);
    return next;
}

pub fn write_header(
    w: *c.Writer,
    parent_tip: c.Hash,
    merkle_root: c.Hash,
    commitment: c.Hash,
    timestamp: u32,
    nonce: u64,
) Error!void {
    const start = w.pos;
    try w.int(u32, 4);
    try w.put(&parent_tip);
    try w.put(&merkle_root);
    try w.put(&commitment);
    try w.int(u32, timestamp);
    try w.int(u32, difficulty.pow_limit_bits_regtest);
    try w.int(u64, nonce);
    try w.put(&@as([24]u8, @splat(0)));
    try w.compact(36);
    try w.put(&@as([36]u8, @splat(0)));
    assert(w.pos - start == header_size);
    assert(header_size == 177);
}

fn coinbase_v4(height: u32, amount: u64, params: Params, dst: []u8) Error![]const u8 {
    if (params.payout.len == 0 or params.payout.len > 64) return error.InvalidPayout;
    if (amount > @as(u64, @intCast(c.max_money))) return error.InvalidAmount;
    var storage: [6]u8 = undefined;
    const prefix = rules.height_script(height, &storage);
    var w = c.Writer{ .bytes = dst };
    try w.int(u32, 0x80000004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&c.zero);
    try w.int(u32, 0xffffffff);
    try w.compact(prefix.len + 9);
    try w.put(prefix);
    try w.int(u8, 8);
    try w.int(u64, params.tag);
    try w.int(u32, 0xffffffff);
    try w.compact(1);
    try w.int(u64, amount);
    try w.compact(params.payout.len);
    try w.put(params.payout);
    try w.int(u32, 0);
    try w.int(u32, height);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 0 });
    assert(w.pos <= 192);
    assert(amount <= c.max_money);
    return w.written();
}

pub fn candidate(parent: *const ledger.State, params: Params, out: []u8) Error![]const u8 {
    if (parent.chain.network != .regtest) return error.PrivateNetworkOnly;
    if (params.bp_commitment != null) return error.UnsupportedBpCommitment;
    if (parent.chain.height >= funding.subsidy.max_height) return error.HeightOutOfRange;
    const height = parent.chain.height + 1;
    const subsidy = try funding.scheduled_subsidy(.regtest, height);
    var storage: [192]u8 = undefined;
    const reward = try coinbase_v4(height, subsidy, params, &storage);
    const next = try next_timestamp(
        parent,
        height,
        difficulty.post_blossom_spacing_seconds,
        params.seconds,
    );
    var w = c.Writer{ .bytes = out };
    try write_header(
        &w,
        parent.chain.tip,
        c.sha256d(reward),
        parent.tree.root() orelse c.zero,
        next,
        params.nonce,
    );
    try w.compact(1);
    try w.put(reward);
    assert(w.pos == header_size + 1 + reward.len);
    assert(w.pos <= c.max_block);
    return w.written();
}

const SelectionState = struct {
    height: u32,
    active: rules.Epoch,
    next_time: u32,
    subsidy: u64,
    cb_len: u32,
    size_limit: u64,
    selected_bytes: u64 = 0,
    sigop_budget: sigops.Budget = .{},
    shielded_budget: rules.Budget = .{},
    fee_budget: policy.TemplateBudget = .{},
};

/// Construct a deterministic Regtest block template from `parent` and `pending` mempool.
/// Prevalidated pool transactions are admitted in topological parent-before-child order
/// (conventional-fee transactions first, then remaining transactions within ZIP 317 unpaid
/// action, size, sigop, shielded budget, branch, expiry, and locktime limits). Coinbase
/// claims scheduled subsidy plus permitted miner fees.
pub fn template(
    parent: *const ledger.State,
    params: Params,
    pending: *const txpool.Pool,
    work: *Workspace,
    dst: []u8,
) Error![]const u8 {
    if (parent.chain.network != .regtest) return error.PrivateNetworkOnly;
    if (params.bp_commitment != null) return error.UnsupportedBpCommitment;
    if (parent.chain.height >= funding.subsidy.max_height) return error.HeightOutOfRange;
    if (params.payout.len == 0 or params.payout.len > 64) return error.InvalidPayout;

    const height = parent.chain.height + 1;
    const active = rules.epoch(.regtest, height);
    const sub = try funding.scheduled_subsidy(.regtest, height);
    const next_time = try next_timestamp(
        parent,
        height,
        difficulty.post_blossom_spacing_seconds,
        params.seconds,
    );

    work.init();
    const probe_cb = try coinbase_v4(height, sub, params, &work.coinbase_buf);
    const probe_tx = try tx.Tx.decode(probe_cb);
    const min_block_bytes = header_size + 1 + probe_cb.len;
    if (dst.len < min_block_bytes) return error.NoSpace;

    var state: SelectionState = .{
        .height = height,
        .active = active,
        .next_time = next_time,
        .subsidy = sub,
        .cb_len = @intCast(probe_cb.len),
        .size_limit = @min(dst.len, c.max_block),
    };
    _ = try state.sigop_budget.charge_legacy(&probe_tx);

    const ordered = try pending.ordered_txids(&work.txids);
    for (ordered, 0..) |*id, i| work.index_insert(id, @intCast(i));

    // ZIP 317 deterministic two-pass selection: conventional-fee txs first, then unpaid budget.
    select_pass(pending, work, ordered, &state, true);
    select_pass(pending, work, ordered, &state, false);

    const fee_share = try funding.fee_split(.regtest, height, state.fee_budget.total_fees);
    const claim = std.math.add(u64, sub, fee_share.miner) catch return error.InvalidAmount;
    const final_cb = try coinbase_v4(height, claim, params, &work.coinbase_buf);
    assert(final_cb.len == state.cb_len);

    return assemble_template_block(parent, params, pending, work, final_cb, next_time, dst);
}

fn select_pass(
    pending: *const txpool.Pool,
    work: *Workspace,
    ordered: []const c.Hash,
    state: *SelectionState,
    conventional_only: bool,
) void {
    assert(ordered.len <= max_pool_txs);
    assert(work.selected_len <= ordered.len);
    for (ordered, 0..) |id, i| {
        const idx: u32 = @intCast(i);
        if (work.included[idx]) continue;
        try_select_tx(pending, work, id, idx, @intCast(ordered.len), state, conventional_only);
    }
}

fn try_select_tx(
    pending: *const txpool.Pool,
    work: *Workspace,
    id: c.Hash,
    idx: u32,
    ordered_len: u32,
    state: *SelectionState,
    conventional_only: bool,
) void {
    const entry = pending.get(id) orelse return;
    if (!parents_all_included(pending, work, id, entry.parent_count, ordered_len)) return;

    const decoded = tx.Tx.decode(entry.raw) catch return;
    if (decoded.is_coinbase() or decoded.joinsplits.len != 0) return;
    rules.transaction_rules(&decoded, state.active, state.height, state.next_time, false) catch {
        return;
    };

    const rep = policy.assess_for(&decoded, entry.fee, .regtest, state.height) catch return;
    if (!rep.mempool_admissible) return;
    if (conventional_only and !rep.pays_conventional_fee) return;

    const next_count: u64 = @as(u64, work.selected_len) + 2;
    const projected_size: u64 = @as(u64, header_size) +
        c.compact_len(next_count) +
        state.cb_len +
        state.selected_bytes +
        entry.raw.len;
    if (projected_size > state.size_limit) return;

    var next_sigops = state.sigop_budget;
    _ = next_sigops.charge_legacy(&decoded) catch return;

    var next_shielded = state.shielded_budget;
    next_shielded.charge(&decoded, state.active) catch return;

    var next_fees = state.fee_budget;
    const fits_fees = next_fees.try_add(&rep, c.max_block) catch return;
    if (!fits_fees) return;

    const split_fees = funding.fee_split(.regtest, state.height, next_fees.total_fees) catch return;
    const claim = std.math.add(u64, state.subsidy, split_fees.miner) catch return;
    if (claim > @as(u64, @intCast(c.max_money))) return;

    state.selected_bytes += entry.raw.len;
    state.sigop_budget = next_sigops;
    state.shielded_budget = next_shielded;
    state.fee_budget = next_fees;
    work.included[idx] = true;
    work.selected[work.selected_len] = idx;
    work.selected_len += 1;
    assert(work.selected_len <= ordered_len);
    assert(projected_size <= state.size_limit);
}

pub fn parents_all_included(
    pending: *const txpool.Pool,
    work: *Workspace,
    id: c.Hash,
    parent_count: u32,
    ordered_len: u32,
) bool {
    assert(ordered_len <= max_pool_txs);
    if (parent_count == 0) return true;
    if (parent_count > max_parents_per_tx) return false;
    const parents = pending.parents(id, &work.parent_buf) catch return false;
    assert(parents.len == parent_count);
    for (parents) |*parent_id| {
        const parent_idx = work.index_lookup(parent_id, ordered_len) orelse return false;
        if (!work.included[parent_idx]) return false;
    }
    return true;
}

fn assemble_template_block(
    parent: *const ledger.State,
    params: Params,
    pending: *const txpool.Pool,
    work: *const Workspace,
    cb_bytes: []const u8,
    next_time: u32,
    dst: []u8,
) Error![]const u8 {
    const txids = &work.txids;
    const selected = work.selected[0..work.selected_len];
    var tx_tree: merkle.Tree = .{ .kind = .transactions };
    try tx_tree.push(c.sha256d(cb_bytes));
    for (selected) |idx| {
        const entry = pending.get(txids[idx]).?;
        try tx_tree.push(entry.ids.txid);
    }

    const total_txs: u64 = 1 + @as(u64, work.selected_len);
    var w: c.Writer = .{ .bytes = dst };
    try write_header(
        &w,
        parent.chain.tip,
        tx_tree.root(),
        parent.tree.root() orelse c.zero,
        next_time,
        params.nonce,
    );
    try w.compact(total_txs);
    try w.put(cb_bytes);
    for (selected) |idx| {
        const entry = pending.get(txids[idx]).?;
        try w.put(entry.raw);
    }
    assert(w.pos <= c.max_block);
    assert(tx_tree.count == total_txs);
    return w.written();
}

test "private candidates cross height encoding and subsidy changes" {
    const node = @import("../host.zig");
    const journal = @import("../../storage/root.zig").journal;
    const testing = std.testing;
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    const disk_memory = try testing.allocator.alloc(u8, 1024 * 1024);
    defer testing.allocator.free(disk_memory);
    const half = disk_memory.len / 2;
    var disk = journal.FaultStore.init(disk_memory[0..half], disk_memory[half..]);
    var host: node.Trial = undefined;
    const now = std.math.maxInt(u32);
    try host.open(mem, &disk, .regtest, @splat(9), now);
    var bytes: [512]u8 = undefined;
    for (1..291) |height| {
        const body = try candidate(&host.head, .{ .tag = height, .nonce = 0 }, &bytes);
        _ = try host.accept(body, now);
        const expected = try funding.subsidy.scheduled_issuance(.regtest, @intCast(height));
        try testing.expectEqual(expected, @as(u128, @intCast(host.head.balances[0])));
        try testing.expectEqual(height, host.head.chain.height);
    }
    const tip = host.head.chain.tip;
    try host.open(mem, &disk, .regtest, @splat(0), now);
    try testing.expectEqual(tip, host.head.chain.tip);
}

test "private generator respects median-time ceiling after a stock miner" {
    const node = @import("../host.zig");
    const journal = @import("../../storage/root.zig").journal;
    const mem = try std.testing.allocator.create(node.Trial.Memory);
    defer std.testing.allocator.destroy(mem);
    var a: [32768]u8 = undefined;
    var b: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&a, &b);
    var host: node.Trial = undefined;
    const now = std.math.maxInt(u32);
    try host.open(mem, &disk, .regtest, @splat(1), now);
    var storage: [512]u8 = undefined;
    for (0..16) |i| {
        const height = host.head.chain.height + 1;
        const chain = &host.head.chain;
        const median = try difficulty.median_time_past(height, chain.samples[0..chain.count]);
        const maximum = median + difficulty.max_time_since_median_seconds;
        const bytes = try candidate(&host.head, .{
            .nonce = 1,
            .tag = i,
            .seconds = if (i < 15) maximum else null,
        }, &storage);
        _ = try host.accept(bytes, now);
        try std.testing.expect(host.head.chain.samples[0].time > median);
        try std.testing.expect(host.head.chain.samples[0].time <= maximum);
    }
}

test "regtest template and modern_candidate test suite" {
    _ = @import("template_test.zig");
    _ = @import("modern_test.zig");
}
