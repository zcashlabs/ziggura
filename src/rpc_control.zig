//! Strictly local, zero-heap, owner read-only Zcash control and chain-statistics RPC payloads:
//! - `getdifficulty`
//! - `gettxoutsetinfo` (active legacy namespace-0 and ZIP 273 PQ namespace-9 UTXOs only)
//! - `getblockstats` (bounded per-block metrics, with exact fees and percentiles when resolvable)
//! - `getchaintxstats` (bounded window transaction counts, interval, and rate)
//! - `getmempoolinfo` (exact live `txpool.Pool` counts, byte usage, and policy fee floors)
//! - `getnetworkinfo` (real local client/protocol/service/peer counts only; no invented addresses)
//!
//! Deliberately excluded / omitted:
//! - `listunspent`: excluded (wallet RPC; no wallet or private keys in node core).
//! - `getnettotals`: omitted because the daemon transport does not currently maintain cumulative
//!   network RX/TX byte counters (never invent synthetic zeros or unverified telemetry).
//!
//! All functions operate on caller-owned memory (`Workspace` + output slice `dst: []u8`),
//! perform zero heap allocation, zero recursion, zero hidden I/O, and emit canonical RFC 8259
//! JSON values compatible with `rpc_wire.validate_server_json_object` and `rpc.zig`.
//!
//! Provenance and licensing:
//! - Zcash / Bitcoin Core RPC schemas (`getdifficulty`, `gettxoutsetinfo`, `getblockstats`,
//!   `getchaintxstats`, `getmempoolinfo`, `getnetworkinfo`), `GetBogoSize` (`50 + script_len`),
//!   and size-weighted feerate percentiles `[10, 25, 50, 75, 90]`: Bitcoin Core / `zcashd`
//!   (`src/rpc/blockchain.cpp`, `src/rpc/net.cpp`, MIT License) and Zebra / Zakura
//!   (MIT OR Apache-2.0).
//! - Zcash difficulty (`PoWLimit / target`), ZIP 218/235/248/273 UTXO namespaces (`0` legacy,
//!   `9` PQ), ZIP 317/2009 relay fee floors, and P2P service flags: Zcash Protocol Spec
//!   (CC-BY-SA-4.0 / Zcash ZIPs MIT) & `src/{difficulty,index,policy,v7_ledger_pq,wire}.zig`.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const tx = @import("transaction.zig");
const rules = @import("rules.zig");
const block = @import("block.zig");
const pow = @import("pow.zig");
const difficulty = @import("difficulty.zig");
const funding = @import("funding.zig");
const catalog = @import("catalog.zig");
const idx = @import("index.zig");
const ledger = @import("ledger.zig");
const peer = @import("peer.zig");
const wire = @import("wire.zig");
const tx_lookup = @import("tx_lookup.zig");
const tx_archive = @import("tx_archive.zig");
const txpool = @import("txpool.zig");
const modern_regtest = @import("modern_regtest.zig");
const block_tx = @import("v7_block_tx.zig");
const v7_pq = @import("v7_ledger_pq.zig");
const rpc = @import("rpc_wire.zig");
const json = @import("rpc_wire_json.zig");
const v7_profile = @import("rpc_query_v7.zig");

/// Software version metadata matching `src/main.zig` and `src/rpc_query.zig`.
pub const client_version: u64 = 10_000;
pub const client_subversion = "/zakura-zig:0.1.0/";
pub const protocol_version: u32 = peer.local_version;

/// Strict upper bounds preventing unbounded scans over untrusted parameters or oversized tables.
pub const max_utxo_scan_cells: u32 = 1 << 20;
pub const max_utxo_distinct_txids: u32 = 32_768;
pub const max_txstats_window: u32 = rpc.max_txstats_window;
pub const default_txstats_window: u32 = 4_096;
pub const max_blockstats_txs: u32 = 4_096;
pub const max_blockstats_prevouts: u32 = 4_096;
pub const max_blockstats_fields: u32 = rpc.max_blockstats_filter_items;
pub const max_params_bytes: u32 = rpc.max_blockstats_params_bytes;

const utxo_txid_buckets: u32 = 65_536;
const utxo_txid_mask: u32 = utxo_txid_buckets - 1;
const utxo_entry_personal = "ZcashUtxoEntry01";
pub const bogo_utxo_overhead: u64 = 50;

comptime {
    assert(std.math.isPowerOfTwo(utxo_txid_buckets));
    assert(utxo_txid_buckets == 2 * max_utxo_distinct_txids);
    assert(default_txstats_window <= max_txstats_window);
    assert(utxo_entry_personal.len == 16);
    assert(v7_pq.pq_utxo_namespace == 9);
    assert(v7_pq.pq_lock_bytes == 34);
    assert(std.meta.fields(StatField).len == 32);
    assert(@sizeOf(Workspace) == utxo_txid_buckets * @sizeOf(u32));
}

pub const Error = error{
    NodeStopped,
    InvalidProfile,
    MissingChainState,
    InvalidParams,
    InvalidStatName,
    InvalidWindow,
    WindowTooLarge,
    HeightOutOfRange,
    BlockNotFound,
    IndexOutOfSync,
    ScanLimitExceeded,
    FeeDataUnavailable,
    InvalidTarget,
    CorruptIndex,
    CorruptBlock,
    CorruptTransaction,
    SupplyOverflow,
    NoSpace,
    InvalidJsonOutput,
};

const FeerateEntry = extern struct {
    feerate: u64,
    size: u32,
    _pad: u32 = 0,
};

/// Fixed caller-owned scratch memory (256 KiB, zero heap) reused across sequential RPC calls.
/// Overlays the mutually exclusive `gettxoutsetinfo` and `getblockstats` scratch buffers.
pub const Workspace = struct {
    storage: extern union {
        utxo_txid_slots: [utxo_txid_buckets]u32,
        feerate_entries: [max_blockstats_txs]FeerateEntry,
    } = undefined,

    pub fn init(self: *Workspace) void {
        const slots = &self.storage.utxo_txid_slots;
        @memset(slots, 0);
        assert(slots[0] == 0);
        assert(slots[utxo_txid_buckets - 1] == 0);
    }
};

/// Verified active UTXO set aggregate (`gettxoutsetinfo`).
pub const TxOutSetInfo = struct {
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

/// Selectable `getblockstats` fields (shared single source of truth with `rpc_wire`).
pub const StatField = rpc.BlockStatField;
pub const GetBlockStatsParams = rpc.GetBlockStatsParams;
pub const GetChainTxStatsParams = rpc.GetChainTxStatsParams;

/// Verified per-block statistics (`getblockstats`).
pub const BlockStats = struct {
    blockhash: c.Hash,
    height: u32,
    time: u32,
    mediantime: u32,
    block_size: u32,
    txs: u32,
    ins: u32,
    outs: u32,
    total_size: u64,
    total_out: u64,
    avgtxsize: u64,
    mintxsize: u32,
    maxtxsize: u32,
    utxo_increase: i64,
    subsidy: u64,
    sigops: u32,
    sapling_spends: u32,
    sapling_outputs: u32,
    orchard_actions: u32,
    ironwood_actions: u32,
    v7_txs: u32,
    pq_ins: u32,
    pq_outs: u32,
    fees_available: bool,
    totalfee: u64 = 0,
    avgfee: u64 = 0,
    minfee: u64 = 0,
    maxfee: u64 = 0,
    avgfeerate: u64 = 0,
    minfeerate: u64 = 0,
    maxfeerate: u64 = 0,
    feerate_percentiles: [5]u64 = @splat(0),
};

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

/// Verified live mempool telemetry (`getmempoolinfo`).
pub const MempoolInfo = struct {
    loaded: bool,
    size: u32,
    bytes: u32,
    usage: u64,
    max_mempool: u32,
    max_txs: u32,
    mempool_min_fee_zat: u64,
    min_relay_tx_fee_zat: u64,
};

pub const NetworkOptions = struct {
    network_active: bool = true,
    local_relay: bool = false,
};

/// Verified local node network info (`getnetworkinfo`).
pub const NetworkInfo = struct {
    version: u64,
    subversion: []const u8,
    protocol_version: u32,
    local_services: u64,
    time_offset: i64,
    connections: u32,
    connections_in: u32,
    connections_out: u32,
    network_active: bool,
    local_relay: bool,
    relay_fee_zat: u64,
};

// =============================================================================
// Error Mapping
// =============================================================================

/// Maps a control-RPC `Error` to a canonical Zcash / JSON-RPC `RpcError`.
pub fn to_rpc_error(err: Error) rpc.RpcError {
    comptime assert(@intFromEnum(rpc.ErrorCode.invalid_parameter) == -8);
    comptime assert(@intFromEnum(rpc.ErrorCode.invalid_address_or_key) == -5);
    const make = rpc.RpcError.from_code;
    return switch (err) {
        error.NodeStopped => make(.internal_error, "Node is stopped or preparing state update"),
        error.InvalidProfile => make(.internal_error, "Invalid network profile configuration"),
        error.MissingChainState => make(.internal_error, "Missing committed chain state"),
        error.InvalidParams => make(.invalid_params, "Invalid RPC parameters"),
        error.InvalidStatName => make(.invalid_parameter, "Unknown getblockstats field name"),
        error.InvalidWindow => make(.invalid_parameter, "Invalid getchaintxstats window size"),
        error.WindowTooLarge => make(.invalid_parameter, "Requested window exceeds scan limit"),
        error.HeightOutOfRange => make(.invalid_parameter, "Block height out of range"),
        error.BlockNotFound => make(.invalid_address_or_key, "Block not found"),
        error.IndexOutOfSync => make(.database, "Transaction index does not cover range"),
        error.ScanLimitExceeded => make(.misc, "Requested aggregation exceeds scan limit"),
        error.FeeDataUnavailable => make(.misc, "Fee statistics unavailable for block"),
        error.InvalidTarget => make(.internal_error, "Invalid block compact target bits"),
        error.CorruptIndex, error.CorruptBlock => make(.database, "Corrupt chain or coin index"),
        error.CorruptTransaction => make(.deserialization, "Failed to decode transaction"),
        error.SupplyOverflow => make(.internal_error, "Monetary sum exceeds maximum supply"),
        error.NoSpace => make(.response_too_large, "Encoded RPC payload exceeds caller buffer"),
        error.InvalidJsonOutput => make(.internal_error, "Failed to encode canonical JSON"),
    };
}

/// Maps a control-RPC `Error` to its HTTP status code.
pub fn to_http_status(err: Error) rpc.HttpStatus {
    comptime assert(@intFromEnum(rpc.HttpStatus.bad_request) == 400);
    comptime assert(@intFromEnum(rpc.HttpStatus.internal_server_error) == 500);
    return switch (err) {
        error.InvalidParams => .bad_request,
        else => .internal_server_error,
    };
}

// =============================================================================
// 1. getdifficulty
// =============================================================================

/// Computes exact floating-point Zcash difficulty at the current chain tip (`PoWLimit / target`).
pub fn difficulty_value(head: *const ledger.State) Error!f64 {
    try check_head_state(head);
    const diff = try bits_to_difficulty(head.chain.network, head.chain.samples[0].bits);
    assert(std.math.isFinite(diff));
    assert(diff > 0.0);
    return diff;
}

/// Encodes `getdifficulty` as a canonical JSON number into `dst`.
pub fn encode_difficulty(head: *const ledger.State, dst: []u8) Error![]const u8 {
    const diff = try difficulty_value(head);
    var w: json.Writer = .{ .bytes = dst };
    w.put_f64(diff) catch |err| return map_json_error(err);
    const out = w.written();
    assert(out.len >= 1);
    assert(out.len <= 64);
    return out;
}

// =============================================================================
// 2. gettxoutsetinfo (Active Legacy + PQ UTXOs Only)
// =============================================================================

/// Aggregates only active (`.present`) legacy namespace-0 and ZIP 273 PQ namespace-9 UTXOs
/// from `index`, strictly skipping `.empty` slots, `.erased` tombstones, nullifiers, and anchors.
pub fn compute_txoutset_info(
    work: *Workspace,
    head: *const ledger.State,
    index: *const idx.Index,
) Error!TxOutSetInfo {
    try check_head_state(head);
    if (index.state == .preparing) return error.NodeStopped;
    if (!std.mem.eql(u8, &index.stamp.tip, &head.chain.tip)) return error.IndexOutOfSync;
    if (index.table.len > max_utxo_scan_cells) return error.ScanLimitExceeded;

    @memset(&work.storage.utxo_txid_slots, 0);
    var info: TxOutSetInfo = .{
        .height = head.chain.height,
        .best_block = head.chain.tip,
        .transactions = 0,
        .txouts = 0,
        .legacy_txouts = 0,
        .pq_txouts = 0,
        .bogosize = 0,
        .script_bytes = 0,
        .total_amount_zat = 0,
        .utxo_commitment = c.zero,
    };
    var seen_present: u32 = 0;
    var total_amount: i128 = 0;
    var commit_acc: u256 = 0;

    for (index.table, 0..) |*cell, slot_usize| {
        if (cell.tag != .present) continue;
        seen_present += 1;
        const ns = cell.key[0];
        if (ns != 0 and ns != v7_pq.pq_utxo_namespace) continue;

        try accumulate_active_utxo(
            work,
            index,
            @intCast(slot_usize),
            cell,
            &info,
            &total_amount,
            &commit_acc,
        );
    }
    if (seen_present != index.live) return error.CorruptIndex;
    if (total_amount < 0 or total_amount > c.max_money) return error.SupplyOverflow;

    info.total_amount_zat = @intCast(total_amount);
    std.mem.writeInt(u256, &info.utxo_commitment, commit_acc, .little);
    assert(info.txouts == info.legacy_txouts + info.pq_txouts);
    assert(info.transactions <= info.txouts);
    return info;
}

fn accumulate_active_utxo(
    work: *Workspace,
    index: *const idx.Index,
    slot: u32,
    cell: anytype,
    info: *TxOutSetInfo,
    total_amount: *i128,
    commit_acc: *u256,
) Error!void {
    const val = cell.value;
    if (val.amount < 0 or val.amount > c.max_money) return error.CorruptIndex;
    if (val.start > index.used or val.size > index.used - val.start) return error.CorruptIndex;
    if (cell.key[0] == v7_pq.pq_utxo_namespace and val.size != v7_pq.pq_lock_bytes) {
        return error.CorruptIndex;
    }

    const script = index.scripts[val.start..][0..val.size];
    if (try record_utxo_txid(work, index, slot, info.transactions)) {
        info.transactions += 1;
    }
    info.txouts += 1;
    if (cell.key[0] == 0) info.legacy_txouts += 1 else info.pq_txouts += 1;
    info.script_bytes += val.size;
    info.bogosize += bogo_utxo_overhead + val.size;
    total_amount.* += val.amount;
    if (total_amount.* > c.max_money) return error.SupplyOverflow;

    const entry_hash = hash_utxo_entry(&cell.key, val.height, val.coinbase, val.amount, script);
    commit_acc.* +%= std.mem.readInt(u256, &entry_hash, .little);
    assert(info.txouts >= info.transactions);
    assert(info.bogosize >= info.script_bytes);
}

fn record_utxo_txid(
    work: *Workspace,
    index: *const idx.Index,
    slot: u32,
    current_distinct: u32,
) Error!bool {
    assert(slot < index.table.len);
    const txid = index.table[slot].key[1..33];
    var bucket = hash_txid_32(txid) & utxo_txid_mask;
    const slots = &work.storage.utxo_txid_slots;
    for (0..utxo_txid_buckets) |_| {
        const cur = slots[bucket];
        if (cur == 0) {
            if (current_distinct >= max_utxo_distinct_txids) return error.ScanLimitExceeded;
            slots[bucket] = slot + 1;
            return true;
        }
        const prev_slot = cur - 1;
        assert(prev_slot < index.table.len);
        if (std.mem.eql(u8, index.table[prev_slot].key[1..33], txid)) return false;
        bucket = (bucket + 1) & utxo_txid_mask;
    }
    return error.ScanLimitExceeded;
}

pub fn hash_utxo_entry(
    key: *const idx.Key,
    height: u32,
    coinbase: bool,
    amount: i64,
    script: []const u8,
) c.Hash {
    var meta: [13]u8 = undefined;
    std.mem.writeInt(u32, meta[0..4], height, .little);
    meta[4] = @intFromBool(coinbase);
    std.mem.writeInt(i64, meta[5..13], amount, .little);
    const h = c.digest(utxo_entry_personal, .{ key, &meta, script });
    assert(h.len == 32);
    assert(key[0] == 0 or key[0] == v7_pq.pq_utxo_namespace);
    return h;
}

/// Encodes `gettxoutsetinfo` as a canonical server JSON object into `dst`.
pub fn encode_txoutset_info(
    work: *Workspace,
    head: *const ledger.State,
    index: *const idx.Index,
    dst: []u8,
) Error![]const u8 {
    const info = try compute_txoutset_info(work, head, index);
    assert(info.height == head.chain.height);
    assert(info.transactions <= info.txouts);
    return encode_txoutset_values(&info, dst);
}

/// The direct scan and the incremental projection share the same RPC encoding.
pub fn encode_txoutset_values(info: *const TxOutSetInfo, dst: []u8) Error![]const u8 {
    var w: json.Writer = .{ .bytes = dst };
    write_txoutset_json(&w, info) catch |err| return map_json_error(err);
    const out = w.written();
    assert(out.len >= 2);
    assert(out[0] == '{');
    return out;
}

fn write_txoutset_json(w: *json.Writer, info: *const TxOutSetInfo) json.Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("height", true);
    try w.put_int(u32, info.height);
    try w.put_key("bestblock", false);
    try w.put_hash_display(info.best_block);
    try w.put_key("transactions", false);
    try w.put_int(u32, info.transactions);
    try w.put_key("txouts", false);
    try w.put_int(u32, info.txouts);
    try w.put_key("legacy_txouts", false);
    try w.put_int(u32, info.legacy_txouts);
    try w.put_key("pq_txouts", false);
    try w.put_int(u32, info.pq_txouts);
    try w.put_key("bogosize", false);
    try w.put_int(u64, info.bogosize);
    try w.put_key("script_bytes", false);
    try w.put_int(u64, info.script_bytes);
    try w.put_key("total_amount", false);
    try w.put_zat_as_zec(info.total_amount_zat);
    try w.put_key("total_amount_zat", false);
    try w.put_int(i64, info.total_amount_zat);
    try w.put_key("utxo_commitment", false);
    try w.put_hash_display(info.utxo_commitment);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

// =============================================================================
// 3. getblockstats (With Exact Fees When Resolvable, Fail-Closed Otherwise)
// =============================================================================

/// Parses optional JSON positional params `[hash_or_height]` or `[hash_or_height, [stats...]]`.
pub fn parse_blockstats_params(raw_params_json: ?[]const u8) Error!GetBlockStatsParams {
    const raw = raw_params_json orelse return error.InvalidParams;
    if (raw.len < 2 or raw.len > max_params_bytes) return error.InvalidParams;
    var sc = json.Scanner.init(raw) catch return error.InvalidParams;
    sc.expect_byte('[') catch return error.InvalidParams;
    sc.skip_ws();
    if (sc.peek() == ']') return error.InvalidParams;

    const first = sc.scan_value() catch return error.InvalidParams;
    const target = try parse_block_ref_span(first);
    sc.skip_ws();
    if (sc.peek() == ']') {
        sc.pos += 1;
        sc.expect_eof() catch return error.InvalidParams;
        assert(sc.pos == raw.len);
        return .{ .target = target, .filter_mask = 0 };
    }
    sc.expect_byte(',') catch return error.InvalidParams;
    sc.skip_ws();
    const second = sc.scan_value() catch return error.InvalidParams;
    sc.skip_ws();
    sc.expect_byte(']') catch return error.InvalidParams;
    sc.expect_eof() catch return error.InvalidParams;

    const mask = try parse_stat_filter(second);
    assert(sc.pos == raw.len);
    return .{ .target = target, .filter_mask = mask };
}

fn parse_stat_filter(span: json.Span) Error!u64 {
    if (span.kind == .null_val) return 0;
    if (span.kind != .array) return error.InvalidParams;
    var sc = json.Scanner.init(span.raw) catch return error.InvalidParams;
    sc.expect_byte('[') catch return error.InvalidParams;
    sc.skip_ws();
    if (sc.peek() == ']') {
        sc.pos += 1;
        sc.expect_eof() catch return error.InvalidParams;
        return 0;
    }
    var mask: u64 = 0;
    var count: u32 = 0;
    for (0..max_blockstats_fields) |i| {
        if (i > 0) {
            sc.skip_ws();
            if (sc.peek() == ']') {
                sc.pos += 1;
                sc.expect_eof() catch return error.InvalidParams;
                assert(count >= 1);
                return mask;
            }
            sc.expect_byte(',') catch return error.InvalidParams;
            sc.skip_ws();
        }
        const item = sc.scan_scalar() catch return error.InvalidParams;
        if (item.kind != .string) return error.InvalidParams;
        var buf: [32]u8 = undefined;
        const name = json.unescape_string(item.raw, &buf) catch return error.InvalidStatName;
        const field = StatField.parse(name) orelse return error.InvalidStatName;
        mask |= field.bit();
        count += 1;
    }
    sc.skip_ws();
    if (sc.peek() != ']') return error.InvalidParams;
    sc.pos += 1;
    sc.expect_eof() catch return error.InvalidParams;
    assert(count == max_blockstats_fields);
    return mask;
}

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

/// Computes deterministic per-block statistics using a two-bank `tx_lookup.Window` (such as
/// `QueryIndex.window`), checking both `newer` and `older` banks for legacy prevout resolution.
pub fn compute_block_stats_window(
    work: *Workspace,
    cat: *const catalog.Catalog,
    head: *const ledger.State,
    lookup: ?*const tx_lookup.Window,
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
    return encode_computed_block_stats(&stats, params.filter_mask, dst);
}

/// Encodes `getblockstats` (two-bank `tx_lookup.Window`) as canonical server JSON into `dst`.
pub fn encode_block_stats_window(
    work: *Workspace,
    cat: *const catalog.Catalog,
    head: *const ledger.State,
    lookup: ?*const tx_lookup.Window,
    params: GetBlockStatsParams,
    dst: []u8,
) Error![]const u8 {
    const stats = try compute_block_stats_window(work, cat, head, lookup, params.target);
    return encode_computed_block_stats(&stats, params.filter_mask, dst);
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
    return encode_computed_block_stats(&stats, params.filter_mask, dst);
}

fn encode_computed_block_stats(
    stats: *const BlockStats,
    filter_mask: u64,
    dst: []u8,
) Error![]const u8 {
    if (filter_mask != 0 and !stats.fees_available) {
        const fee_mask: u64 = StatField.totalfee.bit() |
            StatField.avgfee.bit() |
            StatField.minfee.bit() |
            StatField.maxfee.bit() |
            StatField.avgfeerate.bit() |
            StatField.minfeerate.bit() |
            StatField.maxfeerate.bit() |
            StatField.feerate_percentiles.bit();
        if ((filter_mask & fee_mask) != 0) return error.FeeDataUnavailable;
    }
    var w: json.Writer = .{ .bytes = dst };
    write_block_stats_json(&w, stats, filter_mask) catch |err| return map_json_error(err);
    const out = w.written();
    assert(out.len >= 2);
    assert(out[0] == '{');
    return out;
}

fn want_stat(mask: u64, field: StatField, fees_available: bool) bool {
    if (field.is_fee_field() and !fees_available) return false;
    assert(@intFromEnum(field) < 32);
    return mask == 0 or (mask & field.bit()) != 0;
}

fn write_block_stats_json(w: *json.Writer, s: *const BlockStats, mask: u64) json.Error!void {
    const before = w.pos;
    var first: bool = true;
    try w.put_byte('{');
    try write_block_stats_core(w, s, mask, &first);
    try write_block_stats_shielded(w, s, mask, &first);
    try write_block_stats_fees(w, s, mask, &first);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_block_stats_core(
    w: *json.Writer,
    s: *const BlockStats,
    mask: u64,
    first: *bool,
) json.Error!void {
    const before = w.pos;
    if (want_stat(mask, .blockhash, s.fees_available)) {
        try put_key_track(w, "blockhash", first);
        try w.put_hash_display(s.blockhash);
    }
    if (want_stat(mask, .height, s.fees_available)) {
        try put_key_track(w, "height", first);
        try w.put_int(u32, s.height);
    }
    if (want_stat(mask, .time, s.fees_available)) {
        try put_key_track(w, "time", first);
        try w.put_int(u32, s.time);
    }
    if (want_stat(mask, .mediantime, s.fees_available)) {
        try put_key_track(w, "mediantime", first);
        try w.put_int(u32, s.mediantime);
    }
    if (want_stat(mask, .block_size, s.fees_available)) {
        try put_key_track(w, "block_size", first);
        try w.put_int(u32, s.block_size);
    }
    if (want_stat(mask, .txs, s.fees_available)) {
        try put_key_track(w, "txs", first);
        try w.put_int(u32, s.txs);
    }
    if (want_stat(mask, .ins, s.fees_available)) {
        try put_key_track(w, "ins", first);
        try w.put_int(u32, s.ins);
    }
    if (want_stat(mask, .outs, s.fees_available)) {
        try put_key_track(w, "outs", first);
        try w.put_int(u32, s.outs);
    }
    if (want_stat(mask, .total_size, s.fees_available)) {
        try put_key_track(w, "total_size", first);
        try w.put_int(u64, s.total_size);
    }
    if (want_stat(mask, .total_out, s.fees_available)) {
        try put_key_track(w, "total_out", first);
        try w.put_int(u64, s.total_out);
    }
    if (want_stat(mask, .avgtxsize, s.fees_available)) {
        try put_key_track(w, "avgtxsize", first);
        try w.put_int(u64, s.avgtxsize);
    }
    if (want_stat(mask, .mintxsize, s.fees_available)) {
        try put_key_track(w, "mintxsize", first);
        try w.put_int(u32, s.mintxsize);
    }
    if (want_stat(mask, .maxtxsize, s.fees_available)) {
        try put_key_track(w, "maxtxsize", first);
        try w.put_int(u32, s.maxtxsize);
    }
    if (want_stat(mask, .utxo_increase, s.fees_available)) {
        try put_key_track(w, "utxo_increase", first);
        try w.put_int(i64, s.utxo_increase);
    }
    if (want_stat(mask, .subsidy, s.fees_available)) {
        try put_key_track(w, "subsidy", first);
        try w.put_int(u64, s.subsidy);
    }
    assert(w.pos >= before);
    assert(w.pos <= w.bytes.len);
}

fn write_block_stats_shielded(
    w: *json.Writer,
    s: *const BlockStats,
    mask: u64,
    first: *bool,
) json.Error!void {
    const before = w.pos;
    if (want_stat(mask, .sigops, s.fees_available)) {
        try put_key_track(w, "sigops", first);
        try w.put_int(u32, s.sigops);
    }
    if (want_stat(mask, .sapling_spends, s.fees_available)) {
        try put_key_track(w, "sapling_spends", first);
        try w.put_int(u32, s.sapling_spends);
    }
    if (want_stat(mask, .sapling_outputs, s.fees_available)) {
        try put_key_track(w, "sapling_outputs", first);
        try w.put_int(u32, s.sapling_outputs);
    }
    if (want_stat(mask, .orchard_actions, s.fees_available)) {
        try put_key_track(w, "orchard_actions", first);
        try w.put_int(u32, s.orchard_actions);
    }
    if (want_stat(mask, .ironwood_actions, s.fees_available)) {
        try put_key_track(w, "ironwood_actions", first);
        try w.put_int(u32, s.ironwood_actions);
    }
    if (want_stat(mask, .v7_txs, s.fees_available)) {
        try put_key_track(w, "v7_txs", first);
        try w.put_int(u32, s.v7_txs);
    }
    if (want_stat(mask, .pq_ins, s.fees_available)) {
        try put_key_track(w, "pq_ins", first);
        try w.put_int(u32, s.pq_ins);
    }
    if (want_stat(mask, .pq_outs, s.fees_available)) {
        try put_key_track(w, "pq_outs", first);
        try w.put_int(u32, s.pq_outs);
    }
    if (want_stat(mask, .fees_available, s.fees_available)) {
        try put_key_track(w, "fees_available", first);
        try w.put_bool(s.fees_available);
    }
    assert(w.pos >= before);
    assert(w.pos <= w.bytes.len);
}

fn write_block_stats_fees(
    w: *json.Writer,
    s: *const BlockStats,
    mask: u64,
    first: *bool,
) json.Error!void {
    const before = w.pos;
    if (want_stat(mask, .totalfee, s.fees_available)) {
        try put_key_track(w, "totalfee", first);
        try w.put_int(u64, s.totalfee);
    }
    if (want_stat(mask, .avgfee, s.fees_available)) {
        try put_key_track(w, "avgfee", first);
        try w.put_int(u64, s.avgfee);
    }
    if (want_stat(mask, .minfee, s.fees_available)) {
        try put_key_track(w, "minfee", first);
        try w.put_int(u64, s.minfee);
    }
    if (want_stat(mask, .maxfee, s.fees_available)) {
        try put_key_track(w, "maxfee", first);
        try w.put_int(u64, s.maxfee);
    }
    if (want_stat(mask, .avgfeerate, s.fees_available)) {
        try put_key_track(w, "avgfeerate", first);
        try w.put_int(u64, s.avgfeerate);
    }
    if (want_stat(mask, .minfeerate, s.fees_available)) {
        try put_key_track(w, "minfeerate", first);
        try w.put_int(u64, s.minfeerate);
    }
    if (want_stat(mask, .maxfeerate, s.fees_available)) {
        try put_key_track(w, "maxfeerate", first);
        try w.put_int(u64, s.maxfeerate);
    }
    if (want_stat(mask, .feerate_percentiles, s.fees_available)) {
        try put_key_track(w, "feerate_percentiles", first);
        try w.put_byte('[');
        for (s.feerate_percentiles, 0..) |p, idx_p| {
            if (idx_p > 0) try w.put_byte(',');
            try w.put_int(u64, p);
        }
        try w.put_byte(']');
    }
    assert(w.pos >= before);
    assert(w.pos <= w.bytes.len);
}

// =============================================================================
// 4. getchaintxstats
// =============================================================================

/// Parses optional JSON positional params `[]`, `[nblocks]`, `[nblocks, blockhash]`, or `[null]`.
pub fn parse_chaintxstats_params(raw_params_json: ?[]const u8) Error!GetChainTxStatsParams {
    const raw = raw_params_json orelse return .{};
    if (raw.len < 2 or raw.len > max_params_bytes) return error.InvalidParams;
    var sc = json.Scanner.init(raw) catch return error.InvalidParams;
    sc.expect_byte('[') catch return error.InvalidParams;
    sc.skip_ws();
    if (sc.peek() == ']') {
        sc.pos += 1;
        sc.expect_eof() catch return error.InvalidParams;
        assert(sc.pos == raw.len);
        return .{};
    }
    var out: GetChainTxStatsParams = .{};
    const a0 = sc.scan_value() catch return error.InvalidParams;
    if (a0.kind != .null_val) {
        if (a0.kind != .number) return error.InvalidParams;
        const n = json.parse_i64(a0.raw) catch return error.InvalidParams;
        if (n <= 0 or n > std.math.maxInt(u32)) return error.InvalidWindow;
        out.nblocks = @intCast(n);
    }
    sc.skip_ws();
    if (sc.peek() == ']') {
        sc.pos += 1;
        sc.expect_eof() catch return error.InvalidParams;
        assert(sc.pos == raw.len);
        return out;
    }
    sc.expect_byte(',') catch return error.InvalidParams;
    sc.skip_ws();
    const a1 = sc.scan_value() catch return error.InvalidParams;
    if (a1.kind != .null_val) {
        out.block_hash = try parse_hash_span(a1);
    }
    sc.skip_ws();
    sc.expect_byte(']') catch return error.InvalidParams;
    sc.expect_eof() catch return error.InvalidParams;
    assert(sc.pos == raw.len);
    return out;
}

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

/// Computes exact chain transaction counts using a two-bank `tx_lookup.Window` (such as
/// `QueryIndex.window`), supporting O(1) prefix counts across both banks when complete from
/// genesis, bounded catalog fallback when `final_height <= max_txstats_window`, and fail-closed
/// `error.IndexOutOfSync` otherwise (never reporting bank-relative counts as cumulative `txcount`).
pub fn compute_chain_tx_stats_window(
    cat: *const catalog.Catalog,
    lookup: ?*const tx_lookup.Window,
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

const TxCountPair = struct {
    total_txs: u64,
    window_txs: u64,
};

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

/// Encodes `getchaintxstats` (two-bank `tx_lookup.Window`) as canonical server JSON into `dst`.
pub fn encode_chain_tx_stats_window(
    cat: *const catalog.Catalog,
    lookup: ?*const tx_lookup.Window,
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

// =============================================================================
// 5. getmempoolinfo
// =============================================================================

/// Computes exact live mempool usage and policy fee floor (`getmempoolinfo`).
pub fn compute_mempool_info(
    head: *const ledger.State,
    pending: *const txpool.Pool,
) Error!MempoolInfo {
    try check_head_state(head);
    const stats = pending.stats();
    const slot_size: u64 = @sizeOf(@TypeOf(pending.slots[0]));
    const conflict_size: u64 = @sizeOf(@TypeOf(pending.conflict_nodes[0]));
    const edge_size: u64 = @sizeOf(@TypeOf(pending.edges[0]));
    const usage: u64 = @as(u64, stats.live_bytes) +
        @as(u64, stats.tx_count) * slot_size +
        @as(u64, stats.conflict_count) * conflict_size +
        @as(u64, stats.edge_count) * edge_size;
    const next_height = head.chain.height +| 1;
    const relay_fee = v7_profile.relay_fee_per_kb(head.chain.network, head.modern, next_height);
    assert(usage >= stats.live_bytes);
    assert(relay_fee <= @as(u64, @intCast(c.max_money)));
    return .{
        .loaded = true,
        .size = stats.tx_count,
        .bytes = stats.live_bytes,
        .usage = usage,
        .max_mempool = stats.max_bytes,
        .max_txs = stats.max_txs,
        .mempool_min_fee_zat = relay_fee,
        .min_relay_tx_fee_zat = relay_fee,
    };
}

/// Encodes `getmempoolinfo` as a canonical server JSON object into `dst`.
pub fn encode_mempool_info(
    head: *const ledger.State,
    pending: *const txpool.Pool,
    dst: []u8,
) Error![]const u8 {
    const info = try compute_mempool_info(head, pending);
    var w: json.Writer = .{ .bytes = dst };
    write_mempool_info_json(&w, &info) catch |err| return map_json_error(err);
    const out = w.written();
    assert(out.len >= 2);
    assert(out[0] == '{');
    return out;
}

fn write_mempool_info_json(w: *json.Writer, info: *const MempoolInfo) json.Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("loaded", true);
    try w.put_bool(info.loaded);
    try w.put_key("size", false);
    try w.put_int(u32, info.size);
    try w.put_key("bytes", false);
    try w.put_int(u32, info.bytes);
    try w.put_key("usage", false);
    try w.put_int(u64, info.usage);
    try w.put_key("maxmempool", false);
    try w.put_int(u32, info.max_mempool);
    try w.put_key("maxtxs", false);
    try w.put_int(u32, info.max_txs);
    try w.put_key("mempoolminfee", false);
    try w.put_zat_as_zec(@intCast(info.mempool_min_fee_zat));
    try w.put_key("minrelaytxfee", false);
    try w.put_zat_as_zec(@intCast(info.min_relay_tx_fee_zat));
    try w.put_key("mempoolminfee_zat", false);
    try w.put_int(u64, info.mempool_min_fee_zat);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

// =============================================================================
// 6. getnetworkinfo
// =============================================================================

/// Computes local node network metadata strictly from live state and connected peer list.
pub fn compute_network_info(
    head: *const ledger.State,
    peers: []const rpc.PeerInfo,
    opts: NetworkOptions,
) Error!NetworkInfo {
    try check_head_state(head);
    var in_count: u32 = 0;
    var out_count: u32 = 0;
    for (peers) |*p| {
        if (p.inbound) in_count += 1 else out_count += 1;
    }
    const next_height = head.chain.height +| 1;
    const relay_fee = v7_profile.relay_fee_per_kb(head.chain.network, head.modern, next_height);
    assert(in_count + out_count == peers.len);
    assert(protocol_version >= wire.protocol_version_min);
    return .{
        .version = client_version,
        .subversion = client_subversion,
        .protocol_version = protocol_version,
        .local_services = wire.service_network,
        .time_offset = 0,
        .connections = @intCast(peers.len),
        .connections_in = in_count,
        .connections_out = out_count,
        .network_active = opts.network_active,
        .local_relay = opts.local_relay,
        .relay_fee_zat = relay_fee,
    };
}

/// Encodes `getnetworkinfo` as a canonical server JSON object into `dst`.
pub fn encode_network_info(
    head: *const ledger.State,
    peers: []const rpc.PeerInfo,
    opts: NetworkOptions,
    dst: []u8,
) Error![]const u8 {
    const info = try compute_network_info(head, peers, opts);
    var w: json.Writer = .{ .bytes = dst };
    write_network_info_json(&w, &info) catch |err| return map_json_error(err);
    const out = w.written();
    assert(out.len >= 2);
    assert(out[0] == '{');
    return out;
}

fn write_network_info_json(w: *json.Writer, info: *const NetworkInfo) json.Error!void {
    const before = w.pos;
    var services_be: [8]u8 = undefined;
    std.mem.writeInt(u64, &services_be, info.local_services, .big);

    try w.put_byte('{');
    try w.put_key("version", true);
    try w.put_int(u64, info.version);
    try w.put_key("subversion", false);
    try w.put_string(info.subversion);
    try w.put_key("protocolversion", false);
    try w.put_int(u32, info.protocol_version);
    try w.put_key("localservices", false);
    try w.put_hex_string(&services_be);
    try w.put_key("localrelay", false);
    try w.put_bool(info.local_relay);
    try w.put_key("timeoffset", false);
    try w.put_int(i64, info.time_offset);
    try w.put_key("networkactive", false);
    try w.put_bool(info.network_active);
    try w.put_key("connections", false);
    try w.put_int(u32, info.connections);
    try w.put_key("connections_in", false);
    try w.put_int(u32, info.connections_in);
    try w.put_key("connections_out", false);
    try w.put_int(u32, info.connections_out);
    try w.put_key("networks", false);
    try w.put_raw("[]");
    try w.put_key("relayfee", false);
    try w.put_zat_as_zec(@intCast(info.relay_fee_zat));
    try w.put_key("localaddresses", false);
    try w.put_raw("[]");
    try w.put_key("warnings", false);
    try w.put_string("");
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

// =============================================================================
// Shared Validation & Arithmetic Helpers
// =============================================================================

fn check_head_state(head: *const ledger.State) Error!void {
    if (head.modern and head.chain.network != .regtest) return error.InvalidProfile;
    if (head.chain.count == 0 or head.chain.count > difficulty.need_history) {
        return error.MissingChainState;
    }
    assert(!head.modern or head.chain.network == .regtest);
    assert(head.chain.count >= 1);
}

fn check_head_and_catalog(head: *const ledger.State, cat: *const catalog.Catalog) Error!void {
    try check_head_state(head);
    if (cat.network != head.chain.network) return error.InvalidProfile;
    if (cat.height != head.chain.height) return error.IndexOutOfSync;
    if (!std.mem.eql(u8, &cat.tip(), &head.chain.tip)) return error.IndexOutOfSync;
    assert(cat.height == head.chain.height);
}

const LookupView = union(enum) {
    none,
    single: *const tx_lookup.Index,
    window: *const tx_lookup.Window,
    archive: *const tx_archive.Archive,

    fn from_index(opt: ?*const tx_lookup.Index) LookupView {
        const view: LookupView = if (opt) |p| .{ .single = p } else .none;
        assert((view == .none) == (opt == null));
        return view;
    }

    fn from_window(opt: ?*const tx_lookup.Window) LookupView {
        const view: LookupView = if (opt) |p| .{ .window = p } else .none;
        assert((view == .none) == (opt == null));
        return view;
    }

    fn from_archive(arch: *const tx_archive.Archive) LookupView {
        const view: LookupView = .{ .archive = arch };
        assert(view == .archive);
        assert(view.archive == arch);
        return view;
    }

    fn check_sync(self: LookupView, cat: *const catalog.Catalog) Error!void {
        assert(cat.height < cat.entries.len);
        switch (self) {
            .none => {},
            .single => |idx_ref| try check_lookup_sync(cat, idx_ref),
            .window => |win_ref| try check_window_sync(cat, win_ref),
            .archive => |arch_ref| try check_archive_sync(cat, arch_ref),
        }
    }

    fn check_height_hash(self: LookupView, cat: *const catalog.Catalog, height: u32) Error!void {
        assert(height <= cat.height);
        switch (self) {
            .none => {},
            .single => |idx_ref| {
                if (idx_ref.block_hash_at(height)) |h| {
                    if (!std.mem.eql(u8, &h, &cat.entries[height].hash)) {
                        return error.IndexOutOfSync;
                    }
                }
            },
            .window => |win_ref| {
                if (win_ref.block_hash_at(height)) |h| {
                    if (!std.mem.eql(u8, &h, &cat.entries[height].hash)) {
                        return error.IndexOutOfSync;
                    }
                }
            },
            .archive => |arch_ref| {
                if (!archive_hash_matches(arch_ref, height, &cat.entries[height].hash)) {
                    return error.IndexOutOfSync;
                }
            },
        }
    }

    fn lookup_raw(
        self: LookupView,
        cat: *const catalog.Catalog,
        txid: c.Hash,
    ) Error!?tx_lookup.RawTx {
        assert(cat.height < cat.entries.len);
        return switch (self) {
            .none => null,
            .single => |idx_ref| idx_ref.lookup_raw(cat, txid) catch |err| {
                return switch (err) {
                    error.CatalogMismatch => error.IndexOutOfSync,
                    else => error.CorruptBlock,
                };
            },
            .window => |win_ref| blk: {
                const res = win_ref.lookup_raw(cat, txid) catch |err| {
                    return switch (err) {
                        error.CatalogMismatch => error.IndexOutOfSync,
                        else => error.CorruptBlock,
                    };
                };
                break :blk switch (res) {
                    .found => |raw| raw,
                    .absent, .outside_window => null,
                };
            },
            .archive => |arch_ref| arch_ref.lookup_raw(cat, txid) catch |err| {
                return switch (err) {
                    error.EmptyIndex, error.CatalogMismatch => error.IndexOutOfSync,
                    error.ProbeLimit => null,
                    else => error.CorruptBlock,
                };
            },
        };
    }

    fn cumulative_tx_counts(
        self: LookupView,
        cat: *const catalog.Catalog,
        final_height: u32,
        start_height: u32,
    ) Error!?TxCountPair {
        assert(start_height <= final_height);
        return switch (self) {
            .none => null,
            .single => |idx_ref| single_cumulative_counts(cat, idx_ref, final_height, start_height),
            .window => |win_ref| window_cumulative_counts(cat, win_ref, final_height, start_height),
            .archive => |arch_ref| try archive_cumulative_counts(
                cat,
                arch_ref,
                final_height,
                start_height,
            ),
        };
    }
};

fn archive_hash_matches(
    archive: *const tx_archive.Archive,
    height: u32,
    expected: *const c.Hash,
) bool {
    assert(height < archive.block_count);
    assert(archive.block_count <= archive.blocks.len);
    comptime assert(@TypeOf(archive.blocks[0].hash) == c.Hash);
    return std.mem.eql(u8, expected, &archive.blocks[height].hash);
}

fn check_archive_sync(cat: *const catalog.Catalog, archive: *const tx_archive.Archive) Error!void {
    assert(cat.height < cat.entries.len);
    if (archive.block_count == 0) return error.IndexOutOfSync;
    if (archive.block_count > archive.blocks.len) return error.CorruptIndex;
    if (archive.entry_count > archive.entries.len) return error.CorruptIndex;
    if (archive.entry_count < archive.block_count) return error.CorruptIndex;
    const net = archive.network orelse return error.CorruptIndex;
    if (net != cat.network) return error.IndexOutOfSync;
    const tip_h = archive.tip_height().?;
    if (tip_h != cat.height) return error.IndexOutOfSync;
    if (!std.mem.eql(u8, &archive.genesis_hash, &cat.entries[0].hash)) {
        return error.IndexOutOfSync;
    }
    if (!std.mem.eql(u8, &archive.tip_hash_bytes, &cat.entries[tip_h].hash)) {
        return error.IndexOutOfSync;
    }
    if (!archive_hash_matches(archive, 0, &cat.entries[0].hash) or
        !archive_hash_matches(archive, tip_h, &cat.entries[tip_h].hash))
    {
        return error.IndexOutOfSync;
    }
    assert(tip_h == cat.height);
}

fn archive_cumulative_counts(
    cat: *const catalog.Catalog,
    archive: *const tx_archive.Archive,
    final_height: u32,
    start_height: u32,
) Error!TxCountPair {
    assert(start_height <= final_height);
    assert(final_height <= cat.height);
    const total = try archive_cumulative_at(cat, archive, final_height);
    const prior = try archive_cumulative_at(cat, archive, start_height);
    if (total < prior) return error.CorruptIndex;
    return .{ .total_txs = total, .window_txs = total - prior };
}

fn archive_cumulative_at(
    cat: *const catalog.Catalog,
    archive: *const tx_archive.Archive,
    height: u32,
) Error!u64 {
    assert(height <= cat.height);
    assert(archive.block_count == cat.height + 1);
    if (!archive_hash_matches(archive, height, &cat.entries[height].hash)) {
        return error.IndexOutOfSync;
    }
    const meta = archive.blocks[height];
    if (meta.tx_end < height + 1 or meta.tx_end > archive.entry_count) {
        return error.CorruptIndex;
    }
    const end = archive.cumulative_tx_count(height) orelse return error.IndexOutOfSync;
    assert(end == meta.tx_end);
    return end;
}

fn single_cumulative_counts(
    cat: *const catalog.Catalog,
    idx_ref: *const tx_lookup.Index,
    final_height: u32,
    start_height: u32,
) Error!?TxCountPair {
    if (!idx_ref.is_complete()) return null;
    assert(idx_ref.base_height == 0);
    const tip_h = idx_ref.tip_height().?;
    if (final_height > tip_h) return null;
    const f_span = idx_ref.blocks[final_height];
    const s_span = idx_ref.blocks[start_height];
    if (!std.mem.eql(u8, &f_span.block_hash, &cat.entries[final_height].hash) or
        !std.mem.eql(u8, &s_span.block_hash, &cat.entries[start_height].hash))
    {
        return error.IndexOutOfSync;
    }
    const total: u64 = @as(u64, f_span.entry_start) + f_span.entry_count;
    const prior: u64 = @as(u64, s_span.entry_start) + s_span.entry_count;
    assert(total >= prior);
    return .{ .total_txs = total, .window_txs = total - prior };
}

fn window_cumulative_counts(
    cat: *const catalog.Catalog,
    win: *const tx_lookup.Window,
    final_height: u32,
    start_height: u32,
) Error!?TxCountPair {
    if (!win.is_complete()) return null;
    const tip_h = win.tip_height().?;
    if (final_height > tip_h) return null;
    const total = try window_cumulative_at(cat, win, final_height);
    const prior = try window_cumulative_at(cat, win, start_height);
    assert(total >= prior);
    assert(total >= 1);
    return .{ .total_txs = total, .window_txs = total - prior };
}

fn window_cumulative_at(
    cat: *const catalog.Catalog,
    win: *const tx_lookup.Window,
    height: u32,
) Error!u64 {
    assert(win.is_complete());
    assert(height <= win.tip_height().?);
    const older = win.older();
    const newer = win.newer();
    if (older.block_count > 0 and height < newer.base_height) {
        assert(older.base_height == 0);
        const span = older.blocks[height];
        if (!std.mem.eql(u8, &span.block_hash, &cat.entries[height].hash)) {
            return error.IndexOutOfSync;
        }
        return @as(u64, span.entry_start) + span.entry_count;
    }
    const slot = height - newer.base_height;
    const span = newer.blocks[slot];
    if (!std.mem.eql(u8, &span.block_hash, &cat.entries[height].hash)) {
        return error.IndexOutOfSync;
    }
    return @as(u64, older.entry_count) + span.entry_start + span.entry_count;
}

fn check_window_sync(cat: *const catalog.Catalog, win: *const tx_lookup.Window) Error!void {
    assert(cat.height < cat.entries.len);
    const newer = &win.banks[win.newer_side];
    const older = &win.banks[win.newer_side ^ 1];
    if (newer.block_count == 0) {
        if (older.block_count != 0) return error.CorruptIndex;
        return;
    }
    try check_lookup_sync(cat, newer);
    if (older.block_count > 0) {
        try check_lookup_sync(cat, older);
        const older_tip = older.tip_height().?;
        if (older_tip >= newer.base_height or older_tip + 1 != newer.base_height) {
            return error.CorruptIndex;
        }
        assert(older_tip + 1 == newer.base_height);
    }
}

fn check_lookup_sync(cat: *const catalog.Catalog, lookup: *const tx_lookup.Index) Error!void {
    assert(cat.height < cat.entries.len);
    if (lookup.block_count == 0) return;
    if (lookup.block_count > lookup.blocks.len) return error.CorruptIndex;
    if (lookup.base_height > cat.height) return error.IndexOutOfSync;
    if (lookup.block_count - 1 > cat.height - lookup.base_height) return error.IndexOutOfSync;
    const tip_h = lookup.tip_height().?;
    assert(tip_h <= cat.height);
    if (!std.mem.eql(u8, &lookup.blocks[0].block_hash, &cat.entries[lookup.base_height].hash)) {
        return error.IndexOutOfSync;
    }
    if (!std.mem.eql(u8, &lookup.tip_hash().?, &cat.entries[tip_h].hash)) {
        return error.IndexOutOfSync;
    }
}

fn resolve_block_ref(cat: *const catalog.Catalog, target: rpc.BlockRef) Error!u32 {
    const height: u32 = switch (target) {
        .hash => |h| cat.height_of(h) orelse return error.BlockNotFound,
        .height => |raw| blk: {
            const tip: i64 = @intCast(cat.height);
            const resolved: i64 = if (raw >= 0) @as(i64, raw) else tip + 1 + @as(i64, raw);
            if (resolved < 0 or resolved > tip) return error.HeightOutOfRange;
            break :blk @intCast(resolved);
        },
    };
    assert(height <= cat.height);
    assert(cat.height < cat.entries.len);
    return height;
}

fn parse_catalog_header(cat: *const catalog.Catalog, height: u32) Error!block.Header {
    assert(height <= cat.height);
    const raw_hdr = cat.header(height) catch return error.CorruptBlock;
    var r = c.Reader.init(raw_hdr) catch return error.CorruptBlock;
    const hdr = block.Header.read(&r, cat.network) catch return error.CorruptBlock;
    if (r.left() != 0) return error.CorruptBlock;
    if (!std.mem.eql(u8, &hdr.hash, &cat.entries[height].hash)) return error.CorruptBlock;
    assert(hdr.raw.len == raw_hdr.len);
    return hdr;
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

fn bits_to_difficulty(network: rules.Network, bits: u32) Error!f64 {
    _ = pow.decode_target(bits) catch return error.InvalidTarget;
    const net: difficulty.Network = @enumFromInt(@intFromEnum(network));
    const limit_bits = difficulty.pow_limit_bits(net);
    const limit_shift: i32 = @intCast((limit_bits >> 24) & 0xff);
    const limit_mant: u32 = limit_bits & 0x007f_ffff;
    assert(limit_shift >= 3);
    assert(limit_mant > 0);

    const raw_shift: u8 = @intCast((bits >> 24) & 0xff);
    const raw_mant: u32 = bits & 0x007f_ffff;
    const eff_shift: i32 = if (raw_shift <= 3) 3 else @intCast(raw_shift);
    const eff_mant: u32 = if (raw_shift <= 3)
        raw_mant >> @intCast(8 * (3 - raw_shift))
    else
        raw_mant;
    assert(eff_mant > 0);

    var diff: f64 = @as(f64, @floatFromInt(limit_mant)) / @as(f64, @floatFromInt(eff_mant));
    var shift = eff_shift;
    for (0..35) |_| {
        if (shift == limit_shift) break;
        if (shift < limit_shift) {
            diff *= 256.0;
            shift += 1;
        } else {
            diff /= 256.0;
            shift -= 1;
        }
    }
    assert(shift == limit_shift);
    assert(std.math.isFinite(diff));
    return diff;
}

fn parse_hash_span(span: json.Span) Error!c.Hash {
    if (span.kind != .string) return error.InvalidParams;
    if (json.string_has_escape(span.raw)) return error.InvalidParams;
    const inner = json.string_inner(span.raw);
    const hash = json.decode_display_hash(inner) catch return error.InvalidParams;
    assert(inner.len == 64);
    assert(hash.len == 32);
    return hash;
}

fn parse_block_ref_span(span: json.Span) Error!rpc.BlockRef {
    if (span.kind == .number) {
        const h = json.parse_i32(span.raw) catch return error.InvalidParams;
        assert(span.raw.len >= 1);
        return .{ .height = h };
    }
    if (span.kind != .string) return error.InvalidParams;
    if (json.string_has_escape(span.raw)) return error.InvalidParams;
    const inner = json.string_inner(span.raw);
    if (inner.len == 64) {
        const hash = json.decode_display_hash(inner) catch return error.InvalidParams;
        assert(hash.len == 32);
        return .{ .hash = hash };
    }
    const h = json.parse_i32(inner) catch return error.InvalidParams;
    assert(inner.len <= 11);
    return .{ .height = h };
}

fn put_key_track(w: *json.Writer, key: []const u8, first: *bool) json.Error!void {
    try w.put_key(key, first.*);
    first.* = false;
    assert(!first.*);
    assert(w.pos <= w.bytes.len);
}

fn hash_txid_32(txid: []const u8) u32 {
    assert(txid.len == 32);
    const a = std.mem.readInt(u32, txid[0..4], .little);
    const b = std.mem.readInt(u32, txid[16..20], .little);
    const mixed = (a ^ b) *% 0x9e37_79b1;
    assert(utxo_txid_mask == utxo_txid_buckets - 1);
    return mixed;
}

fn map_json_error(err: json.Error) Error {
    comptime assert(json.max_depth == 8);
    comptime assert(json.max_json_bytes >= 2 * c.max_block);
    return switch (err) {
        error.NoSpace => error.NoSpace,
        else => error.InvalidJsonOutput,
    };
}

test "rpc_control unit, fixture, and property test suite" {
    _ = @import("rpc_control_test.zig");
}
