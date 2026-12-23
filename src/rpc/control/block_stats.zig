//! Count block activity and resolve fees against the selected transaction index.
const std = @import("std");
const types = @import("types.zig");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const rules = @import("../../chain/root.zig").rules;
const block = @import("../../consensus/root.zig").block;
const difficulty = @import("../../consensus/root.zig").difficulty;
const funding = @import("../../consensus/root.zig").funding;
const catalog = @import("../../storage/root.zig").catalog;
const ledger = @import("../../state/root.zig").ledger;
const tx_lookup = @import("../../storage/root.zig").tx_lookup;
const tx_window = @import("../../storage/root.zig").tx_window;
const tx_archive = @import("../../storage/root.zig").tx_archive;
const modern_regtest = @import("../../state/root.zig").modern_regtest;
const block_tx = @import("../../consensus/root.zig").block_transaction;
const rpc = @import("../wire/root.zig");
const v7_profile = @import("../query/v7.zig");
const max_blockstats_txs = types.max_blockstats_txs;
const max_blockstats_prevouts = types.max_blockstats_prevouts;
const Error = types.Error;
const FeerateEntry = types.FeerateEntry;
const Workspace = types.Workspace;
const GetBlockStatsParams = types.GetBlockStatsParams;
const BlockStats = types.BlockStats;
const resolve_block_ref = @import("../blocks.zig").resolve_block_ref;
const parse_catalog_header = @import("../blocks.zig").parse_catalog_header;
const LookupView = @import("lookup.zig").LookupView;
const block_json = @import("block_json.zig");

/// Computes deterministic per-block statistics for `target` against `cat`, `head`, and optional
/// single-bank `lookup` (`tx_lookup.Index`). Fails closed with `error.IndexOutOfSync` if `lookup`
/// disagrees with `cat`, and sets `fees_available = false` (omitting fee fields, never fabricating
/// zeros) if any spent prevout lies outside the indexed window or exceeds the bounded lookup cap.
pub fn compute_block_stats(
    work: *Workspace,
    cat: *const catalog.Catalog,
    head: *const ledger.State,
    lookup: ?*const tx_lookup.Index,
    target: rpc.BlockRef,
) Error!BlockStats {
    return compute_block_stats_view(work, cat, head, LookupView.from_index(lookup), target);
}

/// Computes deterministic per-block statistics using a two-bank `tx_window.Window` (such as
/// `QueryIndex.window`), checking both `newer` and `older` banks for legacy prevout resolution.
pub fn compute_block_stats_window(
    work: *Workspace,
    cat: *const catalog.Catalog,
    head: *const ledger.State,
    lookup: ?*const tx_window.Window,
    target: rpc.BlockRef,
) Error!BlockStats {
    return compute_block_stats_view(work, cat, head, LookupView.from_window(lookup), target);
}

/// Computes deterministic per-block statistics using a full-catalog `tx_archive.Archive`.
/// Verifies archive tip/height/hash sync against `cat` and resolves exact historical prevouts
/// without copying; fails closed if the archive is empty, unsynced, or probe-limited.
pub fn compute_block_stats_archive(
    work: *Workspace,
    cat: *const catalog.Catalog,
    head: *const ledger.State,
    lookup: *const tx_archive.Archive,
    target: rpc.BlockRef,
) Error!BlockStats {
    return compute_block_stats_view(work, cat, head, LookupView.from_archive(lookup), target);
}

fn compute_block_stats_view(
    work: *Workspace,
    cat: *const catalog.Catalog,
    head: *const ledger.State,
    lookup: LookupView,
    target: rpc.BlockRef,
) Error!BlockStats {
    try check_head_and_catalog(head, cat);
    const height = try resolve_block_ref(cat, target);
    try lookup.check_sync(cat);
    try lookup.check_height_hash(cat, height);
    const raw = cat.at(height) catch return error.CorruptBlock;
    const parsed = block.Parsed.parse(raw, cat.network) catch return error.CorruptBlock;
    if (!std.mem.eql(u8, &parsed.header.hash, &cat.entries[height].hash)) {
        return error.CorruptBlock;
    }
    const active = v7_profile.active_epoch(cat.network, head.modern, height);
    const report = parsed.inspect_active(
        .{ .network = cat.network, .height = height },
        active,
    ) catch return error.CorruptBlock;
    const mediantime = try compute_block_mediantime(cat, height);
    const subsidy = try compute_block_subsidy(head, height);

    var stats: BlockStats = .{
        .blockhash = parsed.header.hash,
        .height = height,
        .time = parsed.header.time,
        .mediantime = mediantime,
        .block_size = @intCast(raw.len),
        .txs = parsed.count,
        .ins = 0,
        .outs = report.outputs,
        .total_size = 0,
        .total_out = 0,
        .avgtxsize = 0,
        .mintxsize = 0,
        .maxtxsize = 0,
        .utxo_increase = 0,
        .subsidy = subsidy,
        .sigops = report.sigops.used,
        .sapling_spends = 0,
        .sapling_outputs = 0,
        .orchard_actions = 0,
        .ironwood_actions = 0,
        .v7_txs = report.v7_tx,
        .pq_ins = report.pq_inputs,
        .pq_outs = report.pq_outputs,
        .fees_available = true,
    };
    try scan_block_transactions(work, cat, lookup, &parsed, active, &stats);
    assert(stats.txs == parsed.count);
    assert(stats.height == height);
    return stats;
}

fn scan_block_transactions(
    work: *Workspace,
    cat: *const catalog.Catalog,
    lookup: LookupView,
    parsed: *const block.Parsed,
    active: rules.Epoch,
    stats: *BlockStats,
) Error!void {
    var r = c.Reader.init(parsed.transactions) catch return error.CorruptBlock;
    const non_cb_count = parsed.count - 1;
    if (non_cb_count > max_blockstats_txs) stats.fees_available = false;

    var prevout_lookups: u32 = 0;
    var feerate_count: u32 = 0;

    for (0..parsed.count) |i| {
        const btx = block_tx.BlockTx.read_for_epoch(&r, active) catch
            return error.CorruptTransaction;
        accumulate_shielded_counts(&btx, stats);
        if (i == 0) continue;

        const tx_size: u32 = @intCast(btx.raw_bytes().len);
        stats.ins += btx.total_input_count();
        stats.total_size += tx_size;
        if (i == 1 or tx_size < stats.mintxsize) stats.mintxsize = tx_size;
        if (tx_size > stats.maxtxsize) stats.maxtxsize = tx_size;
        const out_val = try tx_transparent_out_value(&btx);
        stats.total_out = std.math.add(u64, stats.total_out, out_val) catch
            return error.SupplyOverflow;

        if (stats.fees_available) {
            const fee_opt = try resolve_tx_fee(
                cat,
                lookup,
                &btx,
                stats.height,
                @intCast(i),
                &prevout_lookups,
            );
            if (fee_opt) |tx_fee| {
                record_tx_fee(work, stats, tx_fee, tx_size, &feerate_count);
            } else {
                clear_fee_stats(stats);
            }
        }
    }
    if (r.left() != 0) return error.CorruptBlock;
    finalize_block_stats(work, stats, non_cb_count, feerate_count);
    assert(r.left() == 0);
}

fn accumulate_shielded_counts(btx: *const block_tx.BlockTx, stats: *BlockStats) void {
    const std_tx = btx.standard_tx();
    stats.sapling_spends += std_tx.sapling.spend_count;
    stats.sapling_outputs += std_tx.sapling.output_count;
    stats.orchard_actions += std_tx.orchard.count;
    stats.ironwood_actions += std_tx.ironwood.count;
    assert(std_tx.version >= 1);
    assert(std_tx.version <= 7);
}

fn tx_transparent_out_value(btx: *const block_tx.BlockTx) Error!u64 {
    const total: u64 = switch (btx.*) {
        .legacy => |*l| blk: {
            if (l.output_value < 0 or l.output_value > c.max_money) return error.SupplyOverflow;
            break :blk @intCast(l.output_value);
        },
        .v7 => |*v| blk: {
            const sum = std.math.add(
                u64,
                v.view.transparent.output_value,
                v.view.transparent.pq_output_value,
            ) catch return error.SupplyOverflow;
            if (sum > @as(u64, @intCast(c.max_money))) return error.SupplyOverflow;
            break :blk sum;
        },
    };
    assert(total <= @as(u64, @intCast(c.max_money)));
    assert(btx.raw_bytes().len >= 10);
    return total;
}

fn resolve_tx_fee(
    cat: *const catalog.Catalog,
    lookup: LookupView,
    btx: *const block_tx.BlockTx,
    block_height: u32,
    tx_index: u32,
    prevout_lookups: *u32,
) Error!?u64 {
    switch (btx.*) {
        .v7 => |*v| {
            if (v.view.deltas.fee > 0) return error.CorruptTransaction;
            const fee: u64 = @intCast(-@as(i128, v.view.deltas.fee));
            assert(fee <= @as(u64, @intCast(c.max_money)));
            return fee;
        },
        .legacy => |*l| {
            var input_sum: i64 = 0;
            if (l.input_count > 0) {
                if (lookup == .none) return null;
                input_sum = (try resolve_legacy_inputs(
                    cat,
                    lookup,
                    l,
                    block_height,
                    tx_index,
                    prevout_lookups,
                )) orelse return null;
            }
            const fee = ledger.fee(input_sum, l) catch return error.CorruptTransaction;
            assert(fee <= @as(u64, @intCast(c.max_money)));
            return fee;
        },
    }
}

fn resolve_legacy_inputs(
    cat: *const catalog.Catalog,
    lookup: LookupView,
    t: *const tx.Tx,
    block_height: u32,
    tx_index: u32,
    prevout_lookups: *u32,
) Error!?i64 {
    var in_r = c.Reader.init(t.inputs) catch return error.CorruptTransaction;
    var sum: i64 = 0;
    for (0..t.input_count) |_| {
        if (prevout_lookups.* >= max_blockstats_prevouts) return null;
        prevout_lookups.* += 1;
        const inp = tx.Input.read(&in_r) catch return error.CorruptTransaction;
        if (inp.prev.is_null()) return error.CorruptTransaction;
        const prev = (try lookup.lookup_raw(cat, inp.prev.hash)) orelse return null;
        if (prev.location.height > block_height) return null;
        if (prev.location.height == block_height and prev.location.tx_index >= tx_index) {
            return null;
        }
        const val = (try read_legacy_output_value(prev.bytes, inp.prev.index)) orelse return null;
        if (val < 0 or val > c.max_money - sum) return error.SupplyOverflow;
        sum += val;
    }
    assert(in_r.left() == 0);
    assert(sum >= 0);
    return sum;
}

fn read_legacy_output_value(raw_tx: []const u8, vout: u32) Error!?i64 {
    var r = c.Reader.init(raw_tx) catch return error.CorruptTransaction;
    const prev = block_tx.BlockTx.read(&r) catch return error.CorruptTransaction;
    const std_tx = prev.standard_tx();
    if (vout >= std_tx.output_count) return null;
    var out_r = c.Reader.init(std_tx.outputs) catch return error.CorruptTransaction;
    for (0..vout + 1) |idx_out| {
        const out = tx.Output.read(&out_r) catch return error.CorruptTransaction;
        if (idx_out == vout) {
            assert(out.value >= 0);
            assert(out.value <= c.max_money);
            return out.value;
        }
    }
    unreachable;
}

fn record_tx_fee(
    work: *Workspace,
    stats: *BlockStats,
    tx_fee: u64,
    tx_size: u32,
    feerate_count: *u32,
) void {
    assert(tx_size > 0);
    assert(feerate_count.* < max_blockstats_txs);
    const feerate: u64 = tx_fee / tx_size;
    if (feerate_count.* == 0) {
        stats.minfee = tx_fee;
        stats.maxfee = tx_fee;
        stats.minfeerate = feerate;
        stats.maxfeerate = feerate;
    } else {
        if (tx_fee < stats.minfee) stats.minfee = tx_fee;
        if (tx_fee > stats.maxfee) stats.maxfee = tx_fee;
        if (feerate < stats.minfeerate) stats.minfeerate = feerate;
        if (feerate > stats.maxfeerate) stats.maxfeerate = feerate;
    }
    stats.totalfee += tx_fee;
    work.storage.feerate_entries[feerate_count.*] = .{ .feerate = feerate, .size = tx_size };
    feerate_count.* += 1;
}

fn clear_fee_stats(stats: *BlockStats) void {
    stats.fees_available = false;
    stats.totalfee = 0;
    stats.avgfee = 0;
    stats.minfee = 0;
    stats.maxfee = 0;
    stats.avgfeerate = 0;
    stats.minfeerate = 0;
    stats.maxfeerate = 0;
    stats.feerate_percentiles = @splat(0);
    assert(!stats.fees_available);
    assert(stats.totalfee == 0);
}

fn finalize_block_stats(
    work: *Workspace,
    stats: *BlockStats,
    non_cb_count: u32,
    feerate_count: u32,
) void {
    stats.utxo_increase = if (stats.height == 0)
        0
    else
        @as(i64, stats.outs) - @as(i64, stats.ins);
    if (non_cb_count == 0) {
        assert(stats.total_size == 0);
        assert(stats.totalfee == 0);
        return;
    }
    stats.avgtxsize = stats.total_size / non_cb_count;
    if (!stats.fees_available) return;
    assert(feerate_count == non_cb_count);
    stats.avgfee = stats.totalfee / non_cb_count;
    stats.avgfeerate = if (stats.total_size > 0) stats.totalfee / stats.total_size else 0;
    compute_feerate_percentiles(
        work.storage.feerate_entries[0..feerate_count],
        stats.total_size,
        &stats.feerate_percentiles,
    );
}

fn less_feerate(_: void, a: FeerateEntry, b: FeerateEntry) bool {
    if (a.feerate != b.feerate) return a.feerate < b.feerate;
    return a.size < b.size;
}

fn compute_feerate_percentiles(
    entries: []FeerateEntry,
    total_size: u64,
    out: *[5]u64,
) void {
    assert(entries.len >= 1);
    assert(total_size > 0);
    std.sort.heap(FeerateEntry, entries, {}, less_feerate);
    const targets = [5]u64{
        total_size / 10,
        total_size / 4,
        total_size / 2,
        (total_size * 3) / 4,
        (total_size * 9) / 10,
    };
    var cum: u64 = 0;
    var next_p: u32 = 0;
    for (entries) |entry| {
        cum += entry.size;
        while (next_p < 5 and cum >= targets[next_p]) : (next_p += 1) {
            out[next_p] = entry.feerate;
        }
    }
    while (next_p < 5) : (next_p += 1) {
        out[next_p] = entries[entries.len - 1].feerate;
    }
    assert(out[0] <= out[4]);
}

/// Encodes `getblockstats` (single-bank `tx_lookup.Index`) as canonical server JSON into `dst`.
pub fn encode_block_stats(
    work: *Workspace,
    cat: *const catalog.Catalog,
    head: *const ledger.State,
    lookup: ?*const tx_lookup.Index,
    params: GetBlockStatsParams,
    dst: []u8,
) Error![]const u8 {
    const stats = try compute_block_stats(work, cat, head, lookup, params.target);
    return block_json.encode(&stats, params.filter_mask, dst);
}

/// Encodes `getblockstats` (two-bank `tx_window.Window`) as canonical server JSON into `dst`.
pub fn encode_block_stats_window(
    work: *Workspace,
    cat: *const catalog.Catalog,
    head: *const ledger.State,
    lookup: ?*const tx_window.Window,
    params: GetBlockStatsParams,
    dst: []u8,
) Error![]const u8 {
    const stats = try compute_block_stats_window(work, cat, head, lookup, params.target);
    return block_json.encode(&stats, params.filter_mask, dst);
}

/// Encodes `getblockstats` (full-catalog `tx_archive.Archive`) as canonical server JSON into `dst`.
pub fn encode_block_stats_archive(
    work: *Workspace,
    cat: *const catalog.Catalog,
    head: *const ledger.State,
    lookup: *const tx_archive.Archive,
    params: GetBlockStatsParams,
    dst: []u8,
) Error![]const u8 {
    const stats = try compute_block_stats_archive(work, cat, head, lookup, params.target);
    return block_json.encode(&stats, params.filter_mask, dst);
}

fn check_head_and_catalog(head: *const ledger.State, cat: *const catalog.Catalog) Error!void {
    try head.check_context();
    if (cat.network != head.chain.network) return error.InvalidProfile;
    if (cat.height != head.chain.height) return error.IndexOutOfSync;
    if (!std.mem.eql(u8, &cat.tip(), &head.chain.tip)) return error.IndexOutOfSync;
    assert(cat.height == head.chain.height);
}

fn compute_block_mediantime(cat: *const catalog.Catalog, height: u32) Error!u32 {
    assert(height <= cat.height);
    const span: u32 = @min(height +| 1, difficulty.median_block_span);
    var samples: [difficulty.median_block_span]difficulty.Sample = undefined;
    for (0..span) |offset| {
        const h: u32 = height - @as(u32, @intCast(offset));
        const hdr = try parse_catalog_header(cat, h);
        samples[offset] = .{ .time = hdr.time, .bits = hdr.bits };
    }
    const mtp = difficulty.median_time_past(span, samples[0..span]) catch
        return error.CorruptBlock;
    assert(span >= 1);
    return mtp;
}

fn compute_block_subsidy(head: *const ledger.State, height: u32) Error!u64 {
    if (height == 0) return 0;
    if (height > funding.subsidy.max_height) return error.HeightOutOfRange;
    if (head.modern) {
        const profile = modern_regtest.Profile.phase7_default();
        const sub = modern_regtest.scheduled_subsidy(&profile, height) catch
            return error.HeightOutOfRange;
        assert(sub <= funding.subsidy.max_block_subsidy);
        return sub;
    }
    const net: funding.Network = switch (head.chain.network) {
        .mainnet => .mainnet,
        .testnet => .testnet,
        .regtest => .regtest,
    };
    const sub = funding.scheduled_subsidy(net, height) catch return error.HeightOutOfRange;
    assert(sub <= funding.subsidy.max_block_subsidy);
    return sub;
}
