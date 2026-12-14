//! Control RPC errors, field selections, scratch space and result types.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const block = @import("../../consensus/root.zig").block;
const utxo = @import("../../state/root.zig").utxo;
const rpc = @import("../wire/root.zig");
const json = @import("../wire/json.zig");

/// Strict upper bounds preventing unbounded scans over untrusted parameters or oversized tables.
pub const max_utxo_scan_cells = utxo.max_utxo_scan_cells;
pub const max_utxo_distinct_txids = utxo.max_utxo_distinct_txids;
pub const max_txstats_window: u32 = rpc.max_txstats_window;
pub const default_txstats_window: u32 = 4_096;
pub const max_blockstats_txs: u32 = 4_096;
pub const max_blockstats_prevouts: u32 = 4_096;
pub const max_blockstats_fields: u32 = rpc.max_blockstats_filter_items;
pub const max_params_bytes: u32 = rpc.max_blockstats_params_bytes;

const utxo_txid_buckets = utxo.utxo_txid_buckets;
pub const bogo_utxo_overhead = utxo.bogo_utxo_overhead;
pub const hash_utxo_entry = utxo.hash_utxo_entry;

comptime {
    assert(std.math.isPowerOfTwo(utxo_txid_buckets));
    assert(utxo_txid_buckets == 2 * max_utxo_distinct_txids);
    assert(default_txstats_window <= max_txstats_window);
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

pub const FeerateEntry = extern struct {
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

pub const TxOutSetInfo = utxo.TxOutSetInfo;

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

pub fn put_key_track(w: *json.Writer, key: []const u8, first: *bool) json.Error!void {
    try w.put_key(key, first.*);
    first.* = false;
    assert(!first.*);
    assert(w.pos <= w.bytes.len);
}

pub fn map_json_error(err: json.Error) Error {
    comptime assert(json.max_depth == 8);
    comptime assert(json.max_json_bytes >= 2 * c.max_block);
    return switch (err) {
        error.NoSpace => error.NoSpace,
        else => error.InvalidJsonOutput,
    };
}
