//! Resolve cumulative transaction counts and compute rates over a bounded interval.
const std = @import("std");
const types = @import("types.zig");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const block = @import("../../consensus/root.zig").block;
const catalog = @import("../../storage/root.zig").catalog;
const tx_lookup = @import("../../storage/root.zig").tx_lookup;
const tx_window = @import("../../storage/root.zig").tx_window;
const tx_archive = @import("../../storage/root.zig").tx_archive;
const json = @import("../wire/json.zig");
const max_txstats_window = types.max_txstats_window;
const default_txstats_window = types.default_txstats_window;
const Error = types.Error;
const GetChainTxStatsParams = types.GetChainTxStatsParams;
const map_json_error = types.map_json_error;
const parse_catalog_header = @import("../blocks.zig").parse_catalog_header;
const LookupView = @import("lookup.zig").LookupView;
const TxCountPair = @import("lookup.zig").TxCountPair;

/// Verified chain transaction-rate window statistics (`getchaintxstats`).
pub const ChainTxStats = struct {
    time: u32,
    txcount: u64,
    window_final_block_hash: c.Hash,
    window_final_block_height: u32,
    window_block_count: u32,
    window_tx_count: ?u64 = null,
    window_interval: ?i64 = null,
    txrate: ?f64 = null,
};

/// Computes exact chain transaction counts and bounded window transaction rate (`getchaintxstats`)
/// using an optional single-bank `tx_lookup.Index`. Uses O(1) prefix counts only when
/// `lookup.is_complete()` (`base_height == 0`) and synced; falls back to bounded catalog counting
/// when `final_height <= max_txstats_window`; fails closed with `error.IndexOutOfSync` otherwise.
pub fn compute_chain_tx_stats(
    cat: *const catalog.Catalog,
    lookup: ?*const tx_lookup.Index,
    params: GetChainTxStatsParams,
) Error!ChainTxStats {
    return compute_chain_tx_stats_view(cat, LookupView.from_index(lookup), params);
}

/// Computes exact chain transaction counts using a two-bank `tx_window.Window` (such as
/// `QueryIndex.window`), supporting O(1) prefix counts across both banks when complete from
/// genesis, bounded catalog fallback when `final_height <= max_txstats_window`, and fail-closed
/// `error.IndexOutOfSync` otherwise (never reporting bank-relative counts as cumulative `txcount`).
pub fn compute_chain_tx_stats_window(
    cat: *const catalog.Catalog,
    lookup: ?*const tx_window.Window,
    params: GetChainTxStatsParams,
) Error!ChainTxStats {
    return compute_chain_tx_stats_view(cat, LookupView.from_window(lookup), params);
}

/// Computes exact chain transaction counts using a full-catalog `tx_archive.Archive` in O(1).
/// Supports historical `final_height` beyond `max_txstats_window` (while keeping `nblocks`
/// bounded by `max_txstats_window`); fails closed on empty, stale, or mismatched archives.
pub fn compute_chain_tx_stats_archive(
    cat: *const catalog.Catalog,
    lookup: *const tx_archive.Archive,
    params: GetChainTxStatsParams,
) Error!ChainTxStats {
    return compute_chain_tx_stats_view(cat, LookupView.from_archive(lookup), params);
}

fn compute_chain_tx_stats_view(
    cat: *const catalog.Catalog,
    lookup: LookupView,
    params: GetChainTxStatsParams,
) Error!ChainTxStats {
    if (cat.height >= cat.entries.len) return error.CorruptBlock;
    const final_height: u32 = if (params.block_hash) |bh|
        cat.height_of(bh) orelse return error.BlockNotFound
    else
        cat.height;
    const final_hdr = try parse_catalog_header(cat, final_height);

    const window_blocks: u32 = if (params.nblocks) |n| blk: {
        if (n == 0 or n > final_height) return error.InvalidWindow;
        if (n > max_txstats_window) return error.WindowTooLarge;
        break :blk n;
    } else @min(final_height, default_txstats_window);

    const counts = try resolve_chain_tx_counts(cat, lookup, final_height, window_blocks);
    var res: ChainTxStats = .{
        .time = final_hdr.time,
        .txcount = counts.total_txs,
        .window_final_block_hash = final_hdr.hash,
        .window_final_block_height = final_height,
        .window_block_count = window_blocks,
    };
    if (window_blocks > 0) {
        const start_height = final_height - window_blocks;
        const start_hdr = try parse_catalog_header(cat, start_height);
        const dt: i64 = @as(i64, final_hdr.time) - @as(i64, start_hdr.time);
        res.window_tx_count = counts.window_txs;
        res.window_interval = dt;
        if (dt > 0) {
            res.txrate = @as(f64, @floatFromInt(counts.window_txs)) / @as(f64, @floatFromInt(dt));
        }
    }
    assert(res.txcount >= 1);
    assert(res.window_block_count <= final_height);
    return res;
}

fn resolve_chain_tx_counts(
    cat: *const catalog.Catalog,
    lookup: LookupView,
    final_height: u32,
    window_blocks: u32,
) Error!TxCountPair {
    assert(window_blocks <= final_height);
    const start_height = final_height - window_blocks;
    try lookup.check_sync(cat);
    if (try lookup.cumulative_tx_counts(cat, final_height, start_height)) |pair| return pair;
    if (final_height > max_txstats_window) return error.IndexOutOfSync;
    var total: u64 = 0;
    var window_txs: u64 = 0;
    var h: u32 = 0;
    while (h <= final_height) : (h += 1) {
        const raw = cat.at(h) catch return error.CorruptBlock;
        const parsed = block.Parsed.parse(raw, cat.network) catch return error.CorruptBlock;
        total += parsed.count;
        if (h > start_height) window_txs += parsed.count;
    }
    assert(total >= window_txs);
    return .{ .total_txs = total, .window_txs = window_txs };
}

/// Encodes `getchaintxstats` (single-bank `tx_lookup.Index`) as canonical server JSON into `dst`.
pub fn encode_chain_tx_stats(
    cat: *const catalog.Catalog,
    lookup: ?*const tx_lookup.Index,
    params: GetChainTxStatsParams,
    dst: []u8,
) Error![]const u8 {
    const stats = try compute_chain_tx_stats(cat, lookup, params);
    return encode_computed_chain_tx_stats(&stats, dst);
}

/// Encodes `getchaintxstats` (two-bank `tx_window.Window`) as canonical server JSON into `dst`.
pub fn encode_chain_tx_stats_window(
    cat: *const catalog.Catalog,
    lookup: ?*const tx_window.Window,
    params: GetChainTxStatsParams,
    dst: []u8,
) Error![]const u8 {
    const stats = try compute_chain_tx_stats_window(cat, lookup, params);
    return encode_computed_chain_tx_stats(&stats, dst);
}

/// Encodes `getchaintxstats` (full `tx_archive.Archive`) as canonical server JSON into `dst`.
pub fn encode_chain_tx_stats_archive(
    cat: *const catalog.Catalog,
    lookup: *const tx_archive.Archive,
    params: GetChainTxStatsParams,
    dst: []u8,
) Error![]const u8 {
    const stats = try compute_chain_tx_stats_archive(cat, lookup, params);
    return encode_computed_chain_tx_stats(&stats, dst);
}

fn encode_computed_chain_tx_stats(stats: *const ChainTxStats, dst: []u8) Error![]const u8 {
    var w: json.Writer = .{ .bytes = dst };
    write_chain_tx_stats_json(&w, stats) catch |err| return map_json_error(err);
    const out = w.written();
    assert(out.len >= 2);
    assert(out[0] == '{');
    return out;
}

fn write_chain_tx_stats_json(w: *json.Writer, s: *const ChainTxStats) json.Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("time", true);
    try w.put_int(u32, s.time);
    try w.put_key("txcount", false);
    try w.put_int(u64, s.txcount);
    try w.put_key("window_final_block_hash", false);
    try w.put_hash_display(s.window_final_block_hash);
    try w.put_key("window_final_block_height", false);
    try w.put_int(u32, s.window_final_block_height);
    try w.put_key("window_block_count", false);
    try w.put_int(u32, s.window_block_count);
    if (s.window_tx_count) |wtx| {
        try w.put_key("window_tx_count", false);
        try w.put_int(u64, wtx);
    }
    if (s.window_interval) |wi| {
        try w.put_key("window_interval", false);
        try w.put_int(i64, wi);
    }
    if (s.txrate) |rate| {
        try w.put_key("txrate", false);
        try w.put_f64(rate);
    }
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}
