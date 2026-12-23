//! Modern Regtest block candidate and mempool template builder
//! (NU6.3 & NU7 at height 1, NU8 at height 25).
//!
//! Uses `modern_regtest.Profile.phase7_default()` (exact match to
//! `../zakura-clean-room/phase7/tools/regtest.py` and Zakura `Parameters::new_regtest`):
//! - Heights 1..24 (NU7, branch `0x77190ad9`): v6 coinbase, height-1 0-zat P2SH lockbox
//!   disbursement output to `t2RnBRiqrN1nW4ecZs1Fj3WWjNdnSs4kiX8`, permits prevalidated
//!   v5/v6 mempool txs under ZIP 317 Rev 2, ZIP 218 shielded budgets, and ZIP 235 fee split.
//! - Heights >= 25 (NU8, branch `0x42e13092`): ZIP 248 v7 coinbase (`mValuePoolDeltas`,
//!   including `bundle_fee` and signed `bundle_coinbase`), permits prevalidated v5/v6/v7
//!   mempool txs (including ZIP 273 PQ inputs/outputs and ZIP 233 NSM burns) under ZIP 317
//!   Rev 3, ZIP 218/219/235/244/248/273/280, and ZIP 221 `ZcashBlockCommit`.
//! - Genesis `parent.reserve` may be `null` (seeded from `profile.seed_reserve()`) or pre-seeded.
//!
//! Provenance and licenses:
//! - Zcash ZIPs 218, 219, 221, 229, 233, 234, 235, 236, 244, 248, 258, 259, 271, 273, 280,
//!   317, 2002, 2003, 2009 (MIT License).
//! - Zakura `Parameters::new_regtest` / `v7_coinbase.rs` (MIT / Apache-2.0).
//!
//! Zero heap allocation, zero wall clock, zero floats; uses caller-owned `regtest.Workspace`.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const rules = @import("../../chain/root.zig").rules;
const digest = @import("../../chain/root.zig").digest;
const merkle = @import("../../chain/root.zig").merkle;
const funding = @import("../../consensus/root.zig").funding;
const ledger = @import("../../state/root.zig").ledger;
const policy = @import("../../mempool/root.zig").policy;
const sigops = @import("../../consensus/root.zig").sigops;
const txpool = @import("../../mempool/root.zig").pool;
const v7 = @import("../../chain/root.zig").v7;
const v7_bridge = @import("../../state/root.zig").v7_bridge;
const modern_regtest = @import("../../state/root.zig").modern_regtest;
const bp_commitment = @import("../../wire/root.zig").propagation.commitment;
const regtest = @import("candidate.zig");

const max_coinbase_bytes: u32 = 512;
const v7_delta_entry_bytes: u32 = 10;

/// Build a coinbase-only modern Regtest block candidate using
/// `modern_regtest.Profile.phase7_default()`. Caller supplies `work` and `out`.
pub fn modern_candidate(
    parent: *const ledger.State,
    params: regtest.Params,
    work: *regtest.Workspace,
    out: []u8,
) regtest.Error![]const u8 {
    const profile = modern_regtest.Profile.phase7_default();
    assert(profile.nu6_3 == 1 and profile.nu7 == 1 and profile.nu8 == 25);
    assert(profile.initial_nsm_reserve == 1_000_000_000);
    return modern_candidate_with(&profile, parent, params, work, out);
}

/// Build a coinbase-only modern Regtest block candidate for an explicit profile.
pub fn modern_candidate_with(
    profile: *const modern_regtest.Profile,
    parent: *const ledger.State,
    params: regtest.Params,
    work: *regtest.Workspace,
    out: []u8,
) regtest.Error![]const u8 {
    const ctx = try prepare_block_context(profile, parent, params);
    const zero_fees: funding.FeeSplit = .{ .miner = 0, .nsm_removed = 0 };
    const cb = try encode_modern_coinbase(
        profile,
        ctx.height,
        ctx.active,
        ctx.reward,
        0,
        zero_fees,
        params,
        work,
    );
    work.selected_len = 0;
    const block_bytes = try assemble_modern_block(
        parent,
        params,
        null,
        work,
        cb,
        ctx.next_time,
        out,
    );
    assert(block_bytes.len >= regtest.header_size + 1 + cb.bytes.len);
    assert(block_bytes.len <= c.max_block);
    return block_bytes;
}

/// Build a deterministic modern Regtest (NU7/NU8) block template from `parent` and unified
/// `pending` mempool (prevalidated v5/v6/v7 transactions).
///
/// Enforces topological parent-before-child ordering, ZIP 317 Rev 2 (NU7) / Rev 3 (NU8)
/// fee priority and unpaid-action cap (50), block size, legacy + PQ sigops (<= 20,000),
/// ZIP 218 shielded budgets, branch/expiry/locktime rules, ZIP 219, ZIP 235 fee split,
/// ZIP 233 NSM burn/reserve bounds, and ZIP 221/244 `ZcashBlockCommit`.
pub fn modern_template(
    parent: *const ledger.State,
    params: regtest.Params,
    pending: *const txpool.Pool,
    work: *regtest.Workspace,
    dst: []u8,
) regtest.Error![]const u8 {
    const profile = modern_regtest.Profile.phase7_default();
    assert(profile.nu6_3 == 1 and profile.nu7 == 1 and profile.nu8 == 25);
    assert(profile.initial_nsm_reserve == 1_000_000_000);
    return modern_template_with(&profile, parent, params, pending, work, dst);
}

/// Build a deterministic modern Regtest block template for an explicit profile.
pub fn modern_template_with(
    profile: *const modern_regtest.Profile,
    parent: *const ledger.State,
    params: regtest.Params,
    pending: *const txpool.Pool,
    work: *regtest.Workspace,
    dst: []u8,
) regtest.Error![]const u8 {
    const ctx = try prepare_block_context(profile, parent, params);
    work.init();

    const zero_fees: funding.FeeSplit = .{ .miner = 0, .nsm_removed = 0 };
    const probe_cb = try encode_modern_coinbase(
        profile,
        ctx.height,
        ctx.active,
        ctx.reward,
        0,
        zero_fees,
        params,
        work,
    );
    const min_block_bytes = regtest.header_size + 1 + probe_cb.bytes.len;
    if (dst.len < min_block_bytes) return error.NoSpace;

    var state = try init_selection_state(ctx, probe_cb.bytes, dst.len);
    const ordered = try pending.ordered_txids(&work.txids);
    for (ordered, 0..) |*id, i| work.index_insert(id, @intCast(i));

    // Two-pass ZIP 317 selection: conventional-fee txs first, then unpaid action budget.
    select_modern_pass(profile, pending, work, ordered, &state, true);
    select_modern_pass(profile, pending, work, ordered, &state, false);

    const gross_fees = state.fee_budget.total_fees;
    const fee_share = try modern_regtest.fee_split(profile, ctx.height, gross_fees);
    const final_cb = try encode_modern_coinbase(
        profile,
        ctx.height,
        ctx.active,
        ctx.reward,
        gross_fees,
        fee_share,
        params,
        work,
    );
    assert(final_cb.bytes.len <= state.cb_max_len);
    const block_bytes = try assemble_modern_block(
        parent,
        params,
        pending,
        work,
        final_cb,
        ctx.next_time,
        dst,
    );
    assert(block_bytes.len <= dst.len);
    assert(block_bytes.len <= c.max_block);
    return block_bytes;
}

const BlockContext = struct {
    height: u32,
    active: rules.Epoch,
    parent_reserve: ?funding.ReserveState,
    reward: funding.Split,
    next_time: u32,
};

fn prepare_block_context(
    profile: *const modern_regtest.Profile,
    parent: *const ledger.State,
    params: regtest.Params,
) regtest.Error!BlockContext {
    try profile.validate();
    if (parent.chain.network != .regtest) return error.PrivateNetworkOnly;
    if (params.payout.len == 0 or params.payout.len > 64) return error.InvalidPayout;
    if (parent.chain.height >= funding.subsidy.max_height) return error.HeightOutOfRange;

    const height = parent.chain.height + 1;
    const active = try modern_regtest.epoch(profile, height);
    if (!active.at_least(.nu6_3)) return error.InvalidConfig;
    if (params.bp_commitment != null and !active.at_least(.nu7)) {
        return error.UnsupportedBpCommitment;
    }
    const parent_reserve = try resolve_parent_reserve(profile, parent);
    const reward = try modern_regtest.split(profile, height, parent_reserve);
    const spacing = try modern_regtest.target_spacing_s(profile, height);
    const next_time = try regtest.next_timestamp(parent, height, spacing, params.seconds);
    assert(height > 0);
    assert(active.at_least(.nu6_3));
    return .{
        .height = height,
        .active = active,
        .parent_reserve = parent_reserve,
        .reward = reward,
        .next_time = next_time,
    };
}

const ModernSelection = struct {
    height: u32,
    active: rules.Epoch,
    next_time: u32,
    parent_reserve: ?funding.ReserveState,
    reward: funding.Split,
    cb_max_len: u32,
    size_limit: u64,
    selected_bytes: u64 = 0,
    total_burns: u64 = 0,
    sigop_budget: sigops.Budget = .{},
    shielded_budget: rules.Budget = .{},
    fee_budget: policy.TemplateBudget = .{},
};

fn init_selection_state(
    ctx: BlockContext,
    probe_cb_bytes: []const u8,
    dst_len: usize,
) regtest.Error!ModernSelection {
    // Adding gross fees to a v7 coinbase adds at most `bundle_fee` (+10B), or up to 3 delta
    // entries (+30B) if zero subsidy elided both transparent and coinbase deltas in the probe.
    const extra_v7: u32 = if (!ctx.active.at_least(.nu8))
        0
    else if (ctx.reward.total_subsidy > 0)
        v7_delta_entry_bytes
    else
        3 * v7_delta_entry_bytes;
    const cb_max_len: u32 = @as(u32, @intCast(probe_cb_bytes.len)) + extra_v7;
    assert(cb_max_len <= max_coinbase_bytes);

    var state: ModernSelection = .{
        .height = ctx.height,
        .active = ctx.active,
        .next_time = ctx.next_time,
        .parent_reserve = ctx.parent_reserve,
        .reward = ctx.reward,
        .cb_max_len = cb_max_len,
        .size_limit = @min(dst_len, c.max_block),
    };
    if (ctx.active.at_least(.nu8)) {
        const probe_v7 = v7_bridge.V7Tx.decode(probe_cb_bytes) catch return error.InvalidConfig;
        const ops = probe_v7.legacy_sigops() catch return error.InvalidConfig;
        try state.sigop_budget.charge(ops);
    } else {
        const probe_tx = try tx.Tx.decode(probe_cb_bytes);
        _ = try state.sigop_budget.charge_legacy(&probe_tx);
    }
    assert(state.size_limit <= c.max_block);
    return state;
}

fn select_modern_pass(
    profile: *const modern_regtest.Profile,
    pending: *const txpool.Pool,
    work: *regtest.Workspace,
    ordered: []const c.Hash,
    state: *ModernSelection,
    conventional_only: bool,
) void {
    assert(ordered.len <= regtest.max_pool_txs);
    assert(work.selected_len <= ordered.len);
    for (ordered, 0..) |id, i| {
        const idx: u32 = @intCast(i);
        if (work.included[idx]) continue;
        try_select_modern_tx(
            profile,
            pending,
            work,
            id,
            idx,
            @intCast(ordered.len),
            state,
            conventional_only,
        );
    }
}

fn try_select_modern_tx(
    profile: *const modern_regtest.Profile,
    pending: *const txpool.Pool,
    work: *regtest.Workspace,
    id: c.Hash,
    idx: u32,
    ordered_len: u32,
    state: *ModernSelection,
    conventional_only: bool,
) void {
    const entry = pending.get(id) orelse return;
    if (!regtest.parents_all_included(pending, work, id, entry.parent_count, ordered_len)) return;

    const ltx = v7_bridge.LedgerTx.decode(entry.raw) catch return;
    if (!check_modern_tx_rules(&ltx, &entry, state)) return;

    const rep = assess_modern_policy(&ltx, entry.fee, state.active) catch return;
    if (!rep.mempool_admissible) return;
    if (conventional_only and !rep.pays_conventional_fee) return;

    const next_count: u64 = @as(u64, work.selected_len) + 2;
    const projected_size: u64 = @as(u64, regtest.header_size) +
        c.compact_len(next_count) +
        state.cb_max_len +
        state.selected_bytes +
        entry.raw.len;
    if (projected_size > state.size_limit) return;

    var next_sigops = state.sigop_budget;
    if (!charge_modern_sigops(&next_sigops, &ltx)) return;

    var next_shielded = state.shielded_budget;
    next_shielded.charge(ltx.standard_tx(), state.active) catch return;

    var next_fees = state.fee_budget;
    const fits_fees = next_fees.try_add(&rep, c.max_block) catch return;
    if (!fits_fees) return;

    const tx_burn: u64 = switch (ltx) {
        .legacy => 0,
        .v7 => |*v| v.nsm_removed(),
    };
    const next_burns = check_modern_money(
        profile,
        state,
        next_fees.total_fees,
        tx_burn,
    ) orelse return;

    state.selected_bytes += entry.raw.len;
    state.total_burns = next_burns;
    state.sigop_budget = next_sigops;
    state.shielded_budget = next_shielded;
    state.fee_budget = next_fees;
    work.included[idx] = true;
    work.selected[work.selected_len] = idx;
    work.selected_len += 1;
    assert(work.selected_len <= ordered_len);
    assert(projected_size <= state.size_limit);
}

fn check_modern_tx_rules(
    ltx: *const v7_bridge.LedgerTx,
    entry: *const txpool.EntryView,
    state: *const ModernSelection,
) bool {
    assert(state.height > 0);
    assert(state.active.at_least(.nu6_3));
    if (ltx.is_coinbase()) return false;
    if (!state.active.permits(ltx.version())) return false;

    const computed_ids = ltx.ids();
    if (!std.mem.eql(u8, &computed_ids.txid, &entry.ids.txid)) return false;
    if (!std.mem.eql(u8, &computed_ids.auth, &entry.ids.auth)) return false;

    switch (ltx.*) {
        .legacy => |*decoded| {
            if (decoded.joinsplits.len != 0) return false;
            rules.transaction_rules(
                decoded,
                state.active,
                state.height,
                state.next_time,
                false,
            ) catch return false;
            // ZIP 219 closes Sapling deposits from NU8 onward.
            if (state.active.at_least(.nu8) and decoded.sapling.balance < 0) return false;
        },
        .v7 => |*vt| {
            vt.check_context(state.active, state.height, state.next_time, false) catch {
                return false;
            };
            if (vt.view.deltas.fee > 0) return false;
            const explicit_fee: u64 = @intCast(-vt.view.deltas.fee);
            if (explicit_fee != entry.fee) return false;
        },
    }
    return true;
}

fn assess_modern_policy(
    ltx: *const v7_bridge.LedgerTx,
    fee: u64,
    active: rules.Epoch,
) policy.Error!policy.Report {
    const rev: policy.Revision = if (active.at_least(.nu8)) .rev3 else .rev2;
    const pol = policy.Policy.for_revision(rev);
    assert(pol.include_ironwood);
    assert(pol.marginal_fee == 1_000);
    return switch (ltx.*) {
        .legacy => |*decoded| policy.assess_with(decoded, fee, pol),
        .v7 => |*vt| blk: {
            const view = &vt.view;
            const tr = &view.transparent;
            const counts: policy.Counts = .{
                .tx_size = @intCast(view.raw.len),
                .transparent_in_bytes = @intCast(tr.inputs.len + tr.legacy_auth_raw.len),
                .transparent_out_bytes = @intCast(tr.outputs.len),
                .pq_in_bytes = @intCast(tr.pq_inputs.len + tr.pq_auth_raw.len),
                .pq_out_count = tr.pq_output_count,
                .joinsplit_count = 0,
                .sapling_spends = view.sapling.spend_count,
                .sapling_outputs = view.sapling.output_count,
                .orchard_actions = view.orchard.count,
                .ironwood_actions = view.ironwood.count,
            };
            break :blk policy.assess_counts(counts, fee, false, pol);
        },
    };
}

fn charge_modern_sigops(budget: *sigops.Budget, ltx: *const v7_bridge.LedgerTx) bool {
    assert(budget.used <= sigops.max_block);
    switch (ltx.*) {
        .legacy => |*decoded| {
            _ = budget.charge_legacy(decoded) catch return false;
        },
        .v7 => |*vt| {
            const leg = vt.legacy_sigops() catch return false;
            const pq = vt.pq_sigops() catch return false;
            budget.charge(leg) catch return false;
            budget.charge(pq) catch return false;
        },
    }
    assert(budget.used <= sigops.max_block);
    return true;
}

fn check_modern_money(
    profile: *const modern_regtest.Profile,
    state: *const ModernSelection,
    next_total_fees: u64,
    tx_burn: u64,
) ?u64 {
    const money_max: u64 = @intCast(c.max_money);
    assert(state.total_burns <= money_max);
    if (tx_burn > money_max) return null;
    const next_burns = std.math.add(u64, state.total_burns, tx_burn) catch return null;
    if (next_burns > money_max) return null;

    const fee_part = modern_regtest.fee_split(profile, state.height, next_total_fees) catch {
        return null;
    };
    const claim = std.math.add(u64, state.reward.miner, fee_part.miner) catch return null;
    if (claim > money_max) return null;

    if (state.active.at_least(.nu8)) {
        const cb_delta: i128 = @as(i128, state.reward.total_subsidy) -
            @as(i128, fee_part.nsm_removed);
        if (cb_delta < -c.max_money or cb_delta > c.max_money) return null;
    }
    _ = modern_regtest.advance_reserve(
        profile,
        state.height,
        next_total_fees,
        next_burns,
        state.parent_reserve,
    ) catch return null;

    assert(next_burns <= money_max);
    return next_burns;
}

fn resolve_parent_reserve(
    profile: *const modern_regtest.Profile,
    parent: *const ledger.State,
) regtest.Error!?funding.ReserveState {
    assert(profile.nu7 >= 1);
    if (parent.reserve) |r| {
        assert(r.balance <= @as(u64, @intCast(c.max_money)));
        return r;
    }
    if (parent.chain.height == 0) {
        return try profile.seed_reserve();
    }
    return null;
}

const BuiltCoinbase = struct {
    bytes: []const u8,
    ids: digest.Ids,
};

fn encode_modern_coinbase(
    profile: *const modern_regtest.Profile,
    height: u32,
    active: rules.Epoch,
    reward: funding.Split,
    gross_fees: u64,
    fee_share: funding.FeeSplit,
    params: regtest.Params,
    work: *regtest.Workspace,
) regtest.Error!BuiltCoinbase {
    assert(active.at_least(.nu6_3));
    assert(fee_share.miner + fee_share.nsm_removed == gross_fees);
    if (active.at_least(.nu8)) {
        return encode_v7_coinbase(
            profile,
            height,
            active.branch(),
            reward.total_subsidy,
            gross_fees,
            fee_share,
            params,
            work,
        );
    }
    const claim = std.math.add(u64, reward.miner, fee_share.miner) catch {
        return error.InvalidAmount;
    };
    if (claim > @as(u64, @intCast(c.max_money))) return error.InvalidAmount;
    return encode_v6_coinbase(profile, height, active.branch(), claim, params, work);
}

fn encode_v6_coinbase(
    profile: *const modern_regtest.Profile,
    height: u32,
    branch: u32,
    miner_amount: u64,
    params: regtest.Params,
    work: *regtest.Workspace,
) regtest.Error!BuiltCoinbase {
    var hbuf: [6]u8 = undefined;
    const prefix = rules.height_script(height, &hbuf);
    const has_disb = height == profile.nu6_1;
    const disb = if (has_disb) profile.disbursements() else &.{};

    var w: c.Writer = .{ .bytes = &work.coinbase_buf };
    try w.int(u32, 0x8000_0006);
    try w.int(u32, tx.groups[6]);
    try w.int(u32, branch);
    try w.int(u32, 0); // lock_time
    try w.int(u32, height); // expiry = height (NU5+ coinbase rule)
    // Single coinbase input.
    try w.compact(1);
    try w.put(&c.zero);
    try w.int(u32, 0xffff_ffff);
    try w.compact(prefix.len + 9);
    try w.put(prefix);
    try w.int(u8, 8);
    try w.int(u64, params.tag);
    try w.int(u32, 0xffff_ffff);
    // Transparent outputs: miner payout, any NU6.1 disbursements, then optional BPv1 output.
    const has_bp = params.bp_commitment != null;
    try w.compact(1 + disb.len + @as(usize, @intFromBool(has_bp)));
    try w.int(u64, miner_amount);
    try w.compact(params.payout.len);
    try w.put(params.payout);
    for (disb) |item| {
        const s = item.script.slice();
        try w.int(u64, item.amount);
        try w.compact(s.len);
        try w.put(s);
    }
    if (params.bp_commitment) |commit_hash| {
        const bp_script = bp_commitment.commitment_script(commit_hash);
        try w.int(u64, 0);
        try w.compact(bp_script.len);
        try w.put(&bp_script);
    }
    // Empty Sapling (spends=0, outputs=0), Orchard (0), Ironwood (0).
    try w.put(&.{ 0, 0, 0, 0 });
    assert(w.pos <= max_coinbase_bytes);

    const bytes = w.written();
    const decoded = try tx.Tx.decode(bytes);
    assert(decoded.version == 6);
    assert(decoded.is_coinbase());
    return .{ .bytes = bytes, .ids = digest.ids(&decoded) };
}

fn encode_v7_coinbase(
    profile: *const modern_regtest.Profile,
    height: u32,
    branch: u32,
    block_subsidy: u64,
    gross_fees: u64,
    fee_share: funding.FeeSplit,
    params: regtest.Params,
    work: *regtest.Workspace,
) regtest.Error!BuiltCoinbase {
    const has_disb = height == profile.nu6_1;
    const disb = if (has_disb) profile.disbursements() else &.{};
    for (disb) |item| {
        if (item.amount != 0) return error.UnsupportedLockboxDisbursementInV7;
    }

    const miner_amount = std.math.add(u64, block_subsidy, fee_share.miner) catch {
        return error.InvalidAmount;
    };
    if (miner_amount > @as(u64, @intCast(c.max_money))) return error.InvalidAmount;
    const cb_delta_i128: i128 = @as(i128, block_subsidy) - @as(i128, fee_share.nsm_removed);
    if (cb_delta_i128 < -c.max_money or cb_delta_i128 > c.max_money) return error.InvalidAmount;
    const cb_delta: i64 = @intCast(cb_delta_i128);
    assert(-@as(i128, miner_amount) + cb_delta_i128 + @as(i128, gross_fees) == 0);

    var trans_buf: [320]u8 = undefined;
    const trans_bytes = try encode_v7_transparent(
        &trans_buf,
        miner_amount,
        params.payout,
        disb,
        params.bp_commitment,
    );
    var cb_buf: [128]u8 = undefined;
    const cb_bytes = try encode_v7_coinbase_bundle(&cb_buf, height, block_subsidy, params.tag);

    var w: c.Writer = .{ .bytes = &work.coinbase_buf };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, branch);
    try w.int(u32, height); // expiry = height
    try write_v7_cb_deltas(&w, miner_amount, cb_delta, gross_fees);

    try w.compact(2);
    try write_v7_bundle(&w, v7.bundle_transparent, trans_bytes);
    try write_v7_bundle(&w, v7.bundle_coinbase, cb_bytes);
    try w.compact(0); // auth bundles
    assert(w.pos <= max_coinbase_bytes);

    const bytes = w.written();
    const view = try v7.decode(bytes);
    const ids = try v7.ids(&view);
    assert(view.is_coinbase());
    return .{ .bytes = bytes, .ids = .{ .txid = ids.txid, .auth = ids.auth } };
}

fn write_v7_cb_deltas(
    w: *c.Writer,
    miner_amount: u64,
    cb_delta: i64,
    gross_fees: u64,
) regtest.Error!void {
    const count: u32 = @as(u32, @intFromBool(miner_amount > 0)) +
        @as(u32, @intFromBool(cb_delta != 0)) +
        @as(u32, @intFromBool(gross_fees > 0));
    try w.compact(count);
    if (miner_amount > 0) {
        try w.compact(v7.bundle_transparent);
        try w.compact(0);
        try w.int(i64, -@as(i64, @intCast(miner_amount)));
    }
    if (cb_delta != 0) {
        try w.compact(v7.bundle_coinbase);
        try w.compact(0);
        try w.int(i64, cb_delta);
    }
    if (gross_fees > 0) {
        try w.compact(v7.bundle_fee);
        try w.compact(0);
        try w.int(i64, @intCast(gross_fees));
    }
    assert(count <= 3);
    assert(w.pos >= 1);
}

fn write_v7_bundle(w: *c.Writer, kind: u32, payload: []const u8) regtest.Error!void {
    assert(payload.len > 0);
    try w.compact(kind);
    try w.compact(0);
    try w.compact(payload.len);
    try w.put(payload);
    assert(w.pos >= payload.len);
}

fn encode_v7_transparent(
    buf: []u8,
    miner_amount: u64,
    payout: []const u8,
    disb: []const modern_regtest.LockboxDisbursement,
    bp_commit: ?[32]u8,
) regtest.Error![]const u8 {
    assert(payout.len > 0 and payout.len <= 64);
    const out_count: usize = 1 + disb.len + @as(usize, @intFromBool(bp_commit != null));
    var w: c.Writer = .{ .bytes = buf };
    try w.compact(0); // legacy inputs
    try w.compact(out_count);
    try w.int(u64, miner_amount);
    try w.compact(payout.len);
    try w.put(payout);
    for (disb) |item| {
        const s = item.script.slice();
        try w.int(u64, item.amount);
        try w.compact(s.len);
        try w.put(s);
    }
    if (bp_commit) |commit_hash| {
        const bp_script = bp_commitment.commitment_script(commit_hash);
        try w.int(u64, 0);
        try w.compact(bp_script.len);
        try w.put(&bp_script);
    }
    try w.compact(0); // pq inputs
    try w.compact(0); // pq outputs
    assert(w.pos > 0);
    return w.written();
}

fn encode_v7_coinbase_bundle(
    buf: []u8,
    height: u32,
    block_subsidy: u64,
    tag: u64,
) regtest.Error![]const u8 {
    assert(height > 0);
    var w: c.Writer = .{ .bytes = buf };
    try w.int(u32, height);
    try w.int(u64, block_subsidy);
    try w.compact(0); // lockbox deposits (empty for Regtest default)
    try w.compact(8); // coinbase data (8-byte tag, <= 94 bytes)
    try w.int(u64, tag);
    try w.compact(0); // signals (no poll digest)
    assert(w.pos == 23);
    return w.written();
}

fn assemble_modern_block(
    parent: *const ledger.State,
    params: regtest.Params,
    pending: ?*const txpool.Pool,
    work: *const regtest.Workspace,
    cb: BuiltCoinbase,
    next_time: u32,
    dst: []u8,
) regtest.Error![]const u8 {
    const txids = &work.txids;
    var tx_tree: merkle.Tree = .{ .kind = .transactions };
    var auth_tree: merkle.Tree = .{ .kind = .authorizations };
    try tx_tree.push(cb.ids.txid);
    try auth_tree.push(cb.ids.auth);

    const selected = work.selected[0..work.selected_len];
    if (selected.len > 0) {
        const pool = pending.?;
        for (selected) |idx| {
            const entry = pool.get(txids[idx]).?;
            try tx_tree.push(entry.ids.txid);
            try auth_tree.push(entry.ids.auth);
        }
    }

    const history_root = parent.tree.root() orelse c.zero;
    const auth_root = auth_tree.root();
    const commitment = c.digest("ZcashBlockCommit", .{ &history_root, &auth_root, &c.zero });

    const total_txs: u64 = 1 + @as(u64, selected.len);
    var w: c.Writer = .{ .bytes = dst };
    try regtest.write_header(
        &w,
        parent.chain.tip,
        tx_tree.root(),
        commitment,
        next_time,
        params.nonce,
    );
    try w.compact(total_txs);
    try w.put(cb.bytes);
    if (selected.len > 0) {
        const pool = pending.?;
        for (selected) |idx| {
            const entry = pool.get(txids[idx]).?;
            try w.put(entry.raw);
        }
    }
    if (w.pos > c.max_block) return error.BlockTooLarge;
    assert(tx_tree.count == total_txs);
    assert(auth_tree.count == total_txs);
    return w.written();
}
