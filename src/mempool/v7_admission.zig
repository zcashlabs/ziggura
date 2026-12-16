//! Pure v7 (NU8 and draft NU9) mempool admission built directly on unified `txpool.Pool`,
//! `v7_ledger`, `v7_bridge`, `policy`, and `modern_regtest` APIs.
//!
//! Mirrors `admission.Workspace.submit`: validates a candidate v7 transaction against one
//! committed parent state by installing requested unconfirmed parent outputs (legacy ns 0
//! and PQ ns 9) from `txpool.Pool` into a disposable overlay, executing full consensus
//! verification (legacy Variant 0 ECDSA scripts, ZIP 273 PQ scripts + Bonsai signatures,
//! Sapling RedJubjub/Groth16, Orchard and Ironwood RedPallas/Halo 2, pool balance bounds,
//! and ZIP 317 Rev 3 or 4 relay fees), discarding the overlay unconditionally, and
//! publishing atomically to `txpool.Pool` via `insert_v7` only on acceptance.
//!
//! Cycle avoidance and profile handling:
//! - Does NOT import `ledger.zig`. Accepts `*const ledger.State` (reading `.modern: bool`
//!   via comptime field check), `StateView`, or any compatible parent state via `StateView.from`.
//! - When `state.modern == true`, requires `network == .regtest` and resolves epochs via
//!   `modern_regtest.Profile.phase7_default()` (NU8 at height 25, draft NU9 at height 256).
//! - Default `submit` uses `Options{ .pq_storage = .index_namespace_9 }`, sharing a single
//!   `index.Index` overlay for both legacy (ns 0) and PQ (ns 9) UTXOs.
//!
//! Protocol specifications and provenance:
//! - ZIP 248 (v7 format, Variant 0 sighash), ZIP 280 (NU8), ZIP 273 (PQ transparent outputs,
//!   shared outpoint numbering, namespace-9 isolation, PQ fee discount), ZIP 274 (Bonsai),
//!   ZIP 317 Rev 3 (proportional transfer fees), ZIP 203 (expiry), ZIP 2002 (explicit fees)
//!   (MIT License).
//! - Architecture and invariants aligned with local `src/mempool/admission.zig`,
//!   `src/mempool/pool.zig`,
//!   `src/mempool/pool_v7.zig`, `src/mempool/policy.zig`, `src/state/modern_regtest.zig`,
//!   `src/state/v7/bridge.zig`,
//!   and `src/state/v7/ledger.zig`.
//!
//! Core guarantees: zero heap allocation, zero recursion, zero hidden I/O, bounded
//! caller-owned workspace memory, explicit error sets, and zero active state mutation
//! (`confirmed`, `options.pq_storage`, and `pending`) on rejection.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;
const block = @import("../consensus/root.zig").block;
const idx = @import("../state/root.zig").index;
const pools = @import("../state/root.zig").pools;
const sigops = @import("../consensus/root.zig").sigops;
const policy = @import("policy.zig");
const txpool = @import("pool.zig");
const modern_regtest = @import("../state/root.zig").modern_regtest;
const v7 = @import("../chain/root.zig").v7;
const bridge = @import("../state/root.zig").v7_bridge;
const v7_ledger = @import("../state/root.zig").v7_ledger;

/// Re-export unified `txpool` for callers inspecting pool types via `v7_admission.pool`.
pub const pool = txpool;

comptime {
    assert(v7.tx_version == 7);
    assert(v7_ledger.pq_utxo_namespace == 9);
    assert(txpool.pq_utxo_namespace == v7_ledger.pq_utxo_namespace);
    assert(v7_ledger.max_tx_inputs == c.max_block / 40);
    assert(txpool.expiry_threshold == 500_000_000);
    assert(has_v7_publish(*txpool.Pool));
}

pub const Error = v7_ledger.Error || policy.Error || txpool.Error ||
    modern_regtest.Error || error{
    NextHeightOverflow,
    InsufficientRelayFee,
    ConcurrentMutation,
    InvalidModernProfile,
};

/// Non-cyclic read-only view of committed parent state (mirrors `ledger.State`).
pub const StateView = struct {
    network: rules.Network,
    tip: c.Hash,
    height: u32,
    notes: *const pools.Trees,
    balances: pools.Balances,
    modern: bool = false,

    /// Extracts a `StateView` from `StateView`, `*const StateView`, `*const ledger.State`,
    /// or any compatible parent state struct (reading `.modern` if present, else `false`).
    pub fn from(state: anytype) StateView {
        const Raw = @TypeOf(state);
        const info = @typeInfo(Raw);
        const T = if (info == .pointer) info.pointer.child else Raw;
        if (T == StateView) {
            const view = if (info == .pointer) state.* else state;
            assert(view.tip.len == 32);
            assert(view.balances.len == 6);
            return view;
        }
        const ptr = if (info == .pointer) state else &state;
        const is_modern: bool = if (@hasField(T, "modern")) ptr.modern else false;
        assert(ptr.chain.tip.len == 32);
        assert(ptr.balances.len == 6);
        return .{
            .network = ptr.chain.network,
            .tip = ptr.chain.tip,
            .height = ptr.chain.height,
            .notes = &ptr.notes,
            .balances = ptr.balances,
            .modern = is_modern,
        };
    }
};

/// Optional admission configuration (defaults to single-index namespace-9 PQ storage and
/// the ZIP 317 relay policy for the active epoch).
pub const Options = struct {
    pq_storage: v7_ledger.PqStorage = .index_namespace_9,
    policy_override: ?policy.Policy = null,
};

/// Receipt returned on successful v7 validation or mempool admission.
pub const Receipt = struct {
    ids: txpool.Ids,
    pricing: policy.Report,
    stats: v7_ledger.TxStats,
    active: rules.Epoch,
};

const Request = struct {
    hash: c.Hash,
    index: u32,
    kind: bridge.InputKind,
};

const OverlayOutcome = struct {
    pricing: policy.Report,
    stats: v7_ledger.TxStats,
};

const PqSnapshot = struct {
    stamp: idx.Stamp,
    live: u32,
};

/// Resolves the candidate block's active consensus epoch, enforcing that `.modern`
/// (`modern_regtest.Profile.phase7_default()`, NU8 at height 25) is only valid on `.regtest`.
pub fn resolve_epoch(network: rules.Network, modern: bool, next_height: u32) Error!rules.Epoch {
    if (modern) {
        if (network != .regtest) return error.InvalidModernProfile;
        const profile = modern_regtest.Profile.phase7_default();
        const active = try modern_regtest.epoch(&profile, next_height);
        assert(next_height < profile.nu8 or active.at_least(.nu8));
        assert(network == .regtest);
        return active;
    }
    const active = rules.epoch(network, next_height);
    assert(next_height > 0 or active == .sprout);
    assert(!modern);
    return active;
}

/// Extracts ZIP 317 byte and action counts, including the Rev 4 delivery entry size.
/// Legacy input bytes `T` include both effecting and auth data (including `sighashInfo`);
/// PQ input bytes `P` include outpoint, sequence, `sighashInfo`, and length-prefixed script.
pub fn policy_counts(t: *const bridge.V7Tx) policy.Counts {
    assert(t.view.version == v7.tx_version);
    const tr = &t.view.transparent;
    assert(tr.inputs.len == tr.input_count * 40);
    assert(tr.pq_inputs.len == tr.pq_input_count * 40);
    const legacy_in_bytes: u32 = @intCast(tr.inputs.len + tr.legacy_auth_raw.len);
    const pq_in_bytes: u32 = @intCast(tr.pq_inputs.len + tr.pq_auth_raw.len);
    assert(legacy_in_bytes <= t.view.raw.len);
    assert(pq_in_bytes <= t.view.raw.len);
    return .{
        .tx_size = @intCast(t.view.raw.len),
        .transparent_in_bytes = legacy_in_bytes,
        .transparent_out_bytes = @intCast(tr.outputs.len),
        .pq_in_bytes = pq_in_bytes,
        .pq_out_count = tr.pq_output_count,
        .joinsplit_count = 0,
        .sapling_spends = t.view.sapling.spend_count,
        .sapling_outputs = t.view.sapling.output_count,
        .orchard_actions = t.view.orchard.count,
        .ironwood_actions = t.view.ironwood.count,
        .delivery_len = if (t.view.ironwood.delivery) |d| d.len else 0,
    };
}

/// Applies the ZIP 317 fee policy for the active v7 epoch.
pub fn assess_policy(
    t: *const bridge.V7Tx,
    paid_fee: u64,
    active: rules.Epoch,
    override: ?policy.Policy,
) Error!policy.Report {
    if (!active.at_least(.nu8)) return error.UnsupportedVersion;
    const p = override orelse policy.Policy.for_revision(policy.Revision.modern(active));
    const counts = policy_counts(t);
    const report = try policy.assess_counts(counts, paid_fee, t.is_coinbase(), p);
    assert(report.tx_size == counts.tx_size);
    assert(report.paid_fee == paid_fee);
    return report;
}

/// Returns the explicit non-coinbase transaction fee (`-deltas.fee`, ZIP 2002).
pub fn explicit_fee(t: *const bridge.V7Tx) Error!u64 {
    assert(t.view.version == v7.tx_version);
    if (t.is_coinbase()) return error.Coinbase;
    if (t.view.deltas.fee > 0) return error.BadBalance;
    const paid: u64 = @intCast(-t.view.deltas.fee);
    if (paid > @as(u64, @intCast(c.max_money))) return error.Money;
    assert(paid <= @as(u64, @intCast(c.max_money)));
    return paid;
}

/// Total conflict-table entries required by `t` (legacy inputs, PQ inputs, and nullifiers).
pub fn conflict_count(t: *const bridge.V7Tx) u32 {
    assert(t.view.version == v7.tx_version);
    const total = txpool.count_v7_conflicts(t);
    assert(total >= t.view.transparent.input_count + t.view.transparent.pq_input_count);
    return total;
}

/// Returns true iff `PoolType` exposes native v7 mempool precheck and atomic insertion.
pub fn has_v7_publish(comptime PoolType: type) bool {
    const T = switch (@typeInfo(PoolType)) {
        .pointer => |p| p.child,
        else => PoolType,
    };
    return @hasDecl(T, "precheck_insert_v7") and @hasDecl(T, "insert_v7");
}

/// Reusable caller-owned workspace for pure v7 mempool pre-validation and admission.
pub const Workspace = struct {
    needed: [v7_ledger.max_tx_inputs]Request,

    /// Pre-validates and atomically submits `raw` into unified `txpool.Pool` using default
    /// `Options` (single-index namespace-9 PQ storage in `confirmed`, ZIP 317 policy).
    pub fn submit(
        self: *Workspace,
        pending: *txpool.Pool,
        confirmed: *idx.Index,
        parent: anytype,
        scratch: *v7_ledger.Workspace,
        raw: []const u8,
        seconds: u32,
    ) Error!Receipt {
        assert(self.needed.len == v7_ledger.max_tx_inputs);
        assert(confirmed.table.len > 0);
        return self.submit_with(pending, confirmed, parent, scratch, raw, seconds, .{});
    }

    /// Pre-validates `raw` in a disposable overlay and atomically publishes it into `pending`.
    /// Leaves `confirmed`, `options.pq_storage`, and `pending` untouched on any failure.
    pub fn submit_with(
        self: *Workspace,
        pending: *txpool.Pool,
        confirmed: *idx.Index,
        parent: anytype,
        scratch: *v7_ledger.Workspace,
        raw: []const u8,
        seconds: u32,
        options: Options,
    ) Error!Receipt {
        const state = StateView.from(parent);
        const prepared = try self.run_validation(
            pending,
            confirmed,
            &state,
            scratch,
            raw,
            seconds,
            options,
        );
        const next_height = state.height + 1;
        const added = try pending.insert_v7(&prepared.tx, .{
            .added_height = state.height,
            .added_time = seconds,
            .fee = prepared.receipt.pricing.paid_fee,
        }, next_height);
        assert(std.meta.eql(added, prepared.receipt.ids));
        assert(confirmed.state == .idle);
        return prepared.receipt;
    }

    /// Executes full pre-validation, conflict checks, disposable overlay execution, and
    /// ZIP 317 fee admissibility check WITHOUT mutating `pending`, `confirmed`, or
    /// `options.pq_storage`.
    pub fn validate_only(
        self: *Workspace,
        pending: *const txpool.Pool,
        confirmed: *idx.Index,
        parent: anytype,
        scratch: *v7_ledger.Workspace,
        raw: []const u8,
        seconds: u32,
        options: Options,
    ) Error!Receipt {
        const state = StateView.from(parent);
        const prepared = try self.run_validation(
            pending,
            confirmed,
            &state,
            scratch,
            raw,
            seconds,
            options,
        );
        assert(confirmed.state == .idle);
        assert(prepared.receipt.pricing.mempool_admissible);
        return prepared.receipt;
    }

    const Prepared = struct {
        tx: bridge.V7Tx,
        receipt: Receipt,
    };

    fn run_validation(
        self: *Workspace,
        pending: *const txpool.Pool,
        confirmed: *idx.Index,
        state: *const StateView,
        scratch: *v7_ledger.Workspace,
        raw: []const u8,
        seconds: u32,
        options: Options,
    ) Error!Prepared {
        const next_height = try check_parent_and_bounds(pending, confirmed, state, raw, options);
        const active = try resolve_epoch(state.network, state.modern, next_height);
        const decoded = try decode_and_preflight(raw, active, next_height, seconds, options);
        try precheck_pool(pending, &decoded, next_height);

        const before_stamp = confirmed.stamp;
        const before_live = confirmed.live;
        const pq_before: ?PqSnapshot = if (options.pq_storage == .table)
            .{ .stamp = options.pq_storage.table.stamp, .live = options.pq_storage.table.live }
        else
            null;

        const outcome = try self.validate_in_overlay(
            pending,
            confirmed,
            state,
            scratch,
            &decoded,
            active,
            next_height,
            seconds,
            options,
        );
        assert(confirmed.stamp.same(before_stamp));
        assert(confirmed.state == .idle and confirmed.live == before_live);
        if (pq_before) |snap| {
            const tbl = options.pq_storage.table;
            assert(tbl.stamp.same(snap.stamp));
            assert(tbl.state == .idle and tbl.live == snap.live);
        }
        if (!outcome.pricing.mempool_admissible) return error.InsufficientRelayFee;
        return .{
            .tx = decoded,
            .receipt = .{
                .ids = decoded.tx_ids,
                .pricing = outcome.pricing,
                .stats = outcome.stats,
                .active = active,
            },
        };
    }

    fn validate_in_overlay(
        self: *Workspace,
        pending: *const txpool.Pool,
        confirmed: *idx.Index,
        state: *const StateView,
        scratch: *v7_ledger.Workspace,
        t: *const bridge.V7Tx,
        active: rules.Epoch,
        next_height: u32,
        seconds: u32,
        options: Options,
    ) Error!OverlayOutcome {
        const count = try self.collect_parents(pending, t);
        const needed_edges = count_distinct_parents(self.needed[0..count]);
        const st = pending.stats();
        if (needed_edges > st.max_edges - st.edge_count) return error.EdgeCapacity;

        try confirmed.begin(confirmed.stamp);
        defer confirmed.discard();

        var pq_opened = false;
        if (options.pq_storage == .table) {
            try options.pq_storage.table.begin(options.pq_storage.table.stamp);
            pq_opened = true;
        }
        defer if (pq_opened) options.pq_storage.table.discard();

        try self.install_parents(pending, confirmed, options.pq_storage, count, next_height);
        var notes_copy = state.notes.*;
        notes_copy.completed = @import("../state/root.zig").subtree_index.none;
        var delta = pools.Delta{};
        var sig_budget = sigops.Budget{};
        var sh_budget = rules.Budget{};
        const stats = try v7_ledger.apply(
            confirmed,
            &notes_copy,
            &delta,
            &sig_budget,
            .{
                .network = state.network,
                .active = active,
                .height = next_height,
                .block_time = seconds,
                .first = false,
                .shielded_budget = &sh_budget,
                .pq_storage = options.pq_storage,
            },
            t,
            scratch,
        );
        assert(stats.fees == try explicit_fee(t));
        assert(stats.spent == t.view.transparent.input_count + t.view.transparent.pq_input_count);

        for (1..delta.amounts.len) |i| {
            const amount = state.balances[i] + delta.amounts[i];
            if (amount < 0 or amount > c.max_money) return error.BadPoolBalance;
        }
        const pricing = try assess_policy(t, stats.fees, active, options.policy_override);
        return .{ .pricing = pricing, .stats = stats };
    }

    fn collect_parents(
        self: *Workspace,
        pending: *const txpool.Pool,
        t: *const bridge.V7Tx,
    ) Error!u32 {
        const tr = &t.view.transparent;
        const total = tr.input_count + tr.pq_input_count;
        if (total > self.needed.len) return error.TooManyInputs;
        var count: u32 = 0;
        for (0..tr.input_count) |i| {
            const prev = tr.legacy_input(@intCast(i)).prev;
            if (pending.get(prev.hash)) |found| {
                if (prev.index >= found.output_count) return error.InvalidParentOutput;
                self.needed[count] = .{ .hash = prev.hash, .index = prev.index, .kind = .legacy };
                count += 1;
            }
        }
        for (0..tr.pq_input_count) |i| {
            const prev = tr.pq_input(@intCast(i)).prev;
            if (pending.get(prev.hash)) |found| {
                if (prev.index >= found.output_count) return error.InvalidParentOutput;
                self.needed[count] = .{ .hash = prev.hash, .index = prev.index, .kind = .pq };
                count += 1;
            }
        }
        assert(count <= total);
        assert(count <= self.needed.len);
        std.sort.heap(Request, self.needed[0..count], {}, less_request);
        return count;
    }

    fn install_parents(
        self: *Workspace,
        pending: *const txpool.Pool,
        confirmed: *idx.Index,
        pq_storage: v7_ledger.PqStorage,
        count: u32,
        height: u32,
    ) Error!void {
        assert(confirmed.state == .preparing);
        const needed = self.needed[0..count];
        var pos: u32 = 0;
        while (pos < count) {
            const hash = needed[pos].hash;
            const entry = pending.get(hash) orelse return error.MissingCoin;
            const group_end = find_group_end(needed, pos, &hash);
            const slice = needed[pos..group_end];
            if (is_v7_bytes(entry.raw)) {
                try install_v7_parent(confirmed, pq_storage, entry.raw, hash, slice, height);
            } else {
                try install_legacy_parent(confirmed, entry.raw, hash, slice, height);
            }
            pos = group_end;
        }
        assert(pos == count);
    }
};

fn check_parent_and_bounds(
    pending: *const txpool.Pool,
    confirmed: *const idx.Index,
    state: *const StateView,
    raw: []const u8,
    options: Options,
) Error!u32 {
    if (raw.len == 0) return error.EmptyTx;
    if (raw.len > c.max_block or raw.len > pending.max_tx_bytes) return error.TxTooLarge;
    if (!std.mem.eql(u8, &confirmed.stamp.tip, &state.tip)) return error.StaleParent;
    if (confirmed.state == .preparing) return error.ConcurrentMutation;
    if (options.pq_storage == .table) {
        const tbl = options.pq_storage.table;
        if (!std.mem.eql(u8, &tbl.stamp.tip, &state.tip)) return error.StaleParent;
        if (tbl.state == .preparing) return error.ConcurrentMutation;
    }
    if (state.height == std.math.maxInt(u32)) return error.NextHeightOverflow;
    const next_height = state.height + 1;
    assert(next_height > state.height);
    assert(raw.len <= pending.max_tx_bytes);
    return next_height;
}

fn decode_and_preflight(
    raw: []const u8,
    active: rules.Epoch,
    next_height: u32,
    seconds: u32,
    options: Options,
) Error!bridge.V7Tx {
    if (!is_v7_bytes(raw)) return error.Version;
    const decoded = try bridge.V7Tx.decode(raw);
    if (decoded.is_coinbase()) return error.Coinbase;
    try decoded.check_context(active, next_height, seconds, false);
    var sh_budget = rules.Budget{};
    try sh_budget.charge(&decoded.standard, active);
    const tr = &decoded.view.transparent;
    if ((tr.pq_input_count > 0 or tr.pq_output_count > 0) and !options.pq_storage.is_enabled()) {
        return error.UnsupportedPqStorage;
    }
    assert(decoded.view.version == v7.tx_version);
    assert(!decoded.is_coinbase());
    return decoded;
}

fn precheck_pool(pending: *const txpool.Pool, t: *const bridge.V7Tx, next_height: u32) Error!void {
    const ids = try pending.precheck_insert_v7(t, next_height);
    assert(std.meta.eql(ids, t.tx_ids));
    try check_pool_transparent_conflicts(pending, t);
    try check_pool_shielded_conflicts(pending, t);
    assert(t.view.raw.len <= pending.max_tx_bytes);
}

fn check_pool_transparent_conflicts(pending: *const txpool.Pool, t: *const bridge.V7Tx) Error!void {
    const tr = &t.view.transparent;
    assert(tr.inputs.len == tr.input_count * 40);
    assert(tr.pq_inputs.len == tr.pq_input_count * 40);
    for (0..tr.input_count) |i| {
        const prev = tr.legacy_input(@intCast(i)).prev;
        if (prev.is_null()) return error.NullPrevout;
        if (std.mem.eql(u8, &prev.hash, &t.tx_ids.txid)) return error.SelfSpend;
        const key = idx.outpoint(prev.hash, prev.index);
        if (pending.conflict_owner(key) != null) return error.InputConflict;
    }
    for (0..tr.pq_input_count) |i| {
        const prev = tr.pq_input(@intCast(i)).prev;
        if (prev.is_null()) return error.NullPrevout;
        if (std.mem.eql(u8, &prev.hash, &t.tx_ids.txid)) return error.SelfSpend;
        const key = txpool.pq_outpoint(prev.hash, prev.index);
        if (pending.conflict_owner(key) != null) return error.InputConflict;
    }
}

fn check_pool_shielded_conflicts(pending: *const txpool.Pool, t: *const bridge.V7Tx) Error!void {
    const s = &t.standard.sapling;
    assert(s.spends.len == s.spend_count * 96);
    for (0..s.spend_count) |i| {
        const nf = s.spends[i * 96 + 32 ..][0..32].*;
        if (pending.conflict_owner(idx.nullifier(.sapling, nf)) != null) {
            return error.NullifierConflict;
        }
    }
    const o = &t.standard.orchard;
    assert(o.items.len == o.count * 820);
    for (0..o.count) |i| {
        const nf = o.items[i * 820 + 32 ..][0..32].*;
        if (pending.conflict_owner(idx.nullifier(.orchard, nf)) != null) {
            return error.NullifierConflict;
        }
    }
    const iw = &t.standard.ironwood;
    assert(iw.items.len == iw.count * 820);
    for (0..iw.count) |i| {
        const nf = iw.items[i * 820 + 32 ..][0..32].*;
        if (pending.conflict_owner(idx.nullifier(.ironwood, nf)) != null) {
            return error.NullifierConflict;
        }
    }
}

fn install_legacy_parent(
    confirmed: *idx.Index,
    raw: []const u8,
    hash: c.Hash,
    requests: []const Request,
    height: u32,
) Error!void {
    assert(confirmed.state == .preparing);
    const parent_tx = try tx.Tx.decode(raw);
    var reader = try c.Reader.init(parent_tx.outputs);
    var next: u32 = 0;
    for (requests) |req| {
        if (req.index >= parent_tx.output_count) return error.InvalidParentOutput;
        if (req.kind != .legacy) return error.SpendKindMismatch;
        if (req.index < next) return error.DuplicateConflict;
        while (next < req.index) : (next += 1) _ = try tx.Output.read(&reader);
        const out = try tx.Output.read(&reader);
        next += 1;
        try confirmed.insert(idx.outpoint(hash, req.index), .{
            .height = height,
            .coinbase = false,
            .amount = out.value,
            .script = out.script,
        });
    }
    assert(next <= parent_tx.output_count);
}

fn install_v7_parent(
    confirmed: *idx.Index,
    pq_storage: v7_ledger.PqStorage,
    raw: []const u8,
    hash: c.Hash,
    requests: []const Request,
    height: u32,
) Error!void {
    assert(confirmed.state == .preparing);
    const pv = try v7.decode(raw);
    const tr = &pv.transparent;
    const total_out = try v7.pq_output_index(tr.output_count, tr.pq_output_count);
    var legacy_reader = try c.Reader.init(tr.outputs);
    var next_legacy: u32 = 0;
    var last_pq: ?u32 = null;

    for (requests) |req| {
        if (req.index >= total_out) return error.InvalidParentOutput;
        if (req.index < tr.output_count) {
            if (req.kind != .legacy) return error.SpendKindMismatch;
            if (req.index < next_legacy) return error.DuplicateConflict;
            while (next_legacy < req.index) : (next_legacy += 1) {
                _ = try v7.read_legacy_output(&legacy_reader);
            }
            const out = try v7.read_legacy_output(&legacy_reader);
            next_legacy += 1;
            try confirmed.insert(idx.outpoint(hash, req.index), .{
                .height = height,
                .coinbase = false,
                .amount = out.value,
                .script = out.script,
            });
            continue;
        }
        if (req.kind != .pq) return error.SpendKindMismatch;
        if (last_pq) |prev_idx| {
            if (req.index <= prev_idx) return error.DuplicateConflict;
        }
        last_pq = req.index;
        const pq_out = tr.pq_output(req.index - tr.output_count);
        const encoded_lock = v7_ledger.encode_pq_lock(.{
            .format = pq_out.format,
            .scheme = pq_out.scheme,
            .commitment = pq_out.commitment,
        });
        try pq_storage.insert_coin(confirmed, hash, req.index, .{
            .height = height,
            .coinbase = false,
            .amount = @intCast(pq_out.value),
            .script = &encoded_lock,
        });
    }
    assert(next_legacy <= tr.output_count);
}

const is_v7_bytes = @import("pool_v7.zig").is_v7_bytes;

fn count_distinct_parents(sorted: []const Request) u32 {
    assert(sorted.len <= v7_ledger.max_tx_inputs);
    if (sorted.len == 0) return 0;
    var distinct: u32 = 1;
    for (1..sorted.len) |i| {
        if (!std.mem.eql(u8, &sorted[i - 1].hash, &sorted[i].hash)) {
            distinct += 1;
        }
    }
    assert(distinct >= 1 and distinct <= sorted.len);
    return distinct;
}

fn find_group_end(needed: []const Request, start: u32, hash: *const c.Hash) u32 {
    assert(start < needed.len);
    var end: u32 = start + 1;
    while (end < needed.len and std.mem.eql(u8, &needed[end].hash, hash)) : (end += 1) {}
    assert(end > start and end <= needed.len);
    return end;
}

fn less_request(_: void, a: Request, b: Request) bool {
    comptime assert(@sizeOf(c.Hash) == 32);
    comptime assert(@sizeOf(u32) == 4);
    return switch (std.mem.order(u8, &a.hash, &b.hash)) {
        .lt => true,
        .eq => a.index < b.index,
        .gt => false,
    };
}

/// Epoch- and `.modern`-aware pending pool tracker mirroring `admission.Pending`.
/// Clears the pool on reorg or epoch transition (including modern regtest height 24 -> 25)
/// and confirms blocks via `PoolType.confirm_block` (use `Pending(txpool.Pool)`).
pub fn Pending(comptime PoolType: type) type {
    return struct {
        pool: PoolType,
        stamp: idx.Stamp,
        next_epoch: rules.Epoch,

        pub fn init(p: PoolType, parent: anytype, stamp: idx.Stamp) Error!@This() {
            const state = StateView.from(parent);
            assert(p.count == 0);
            assert(std.mem.eql(u8, &state.tip, &stamp.tip));
            const next_height = state.height +| 1;
            const active = try resolve_epoch(state.network, state.modern, next_height);
            return .{
                .pool = p,
                .stamp = stamp,
                .next_epoch = active,
            };
        }

        pub fn update(
            self: *@This(),
            parent: anytype,
            stamp: idx.Stamp,
            parsed: *const block.Parsed,
        ) void {
            const state = StateView.from(parent);
            assert(std.mem.eql(u8, &state.tip, &stamp.tip));
            assert(std.mem.eql(u8, &parsed.header.hash, &stamp.tip));
            const active = resolve_epoch(state.network, state.modern, state.height +| 1) catch {
                self.pool.clear();
                self.stamp = stamp;
                return;
            };
            if (self.next_epoch != active or
                !std.mem.eql(u8, &parsed.header.parent, &self.stamp.tip))
            {
                self.pool.clear();
            } else {
                _ = self.pool.confirm_block(state.height, parsed) catch {
                    self.pool.clear();
                    self.stamp = stamp;
                    self.next_epoch = active;
                    return;
                };
            }
            self.stamp = stamp;
            self.next_epoch = active;
        }
    };
}

test {
    _ = @import("../testing/root.zig").v7_admission_fixture;
    _ = @import("v7_admission_test.zig");
}
