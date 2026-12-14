//! Read-only RPC queries over the local node. Callers own the workspace and output.
//! The wire layer parses live requests. Offline callers can use the same parsers below.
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
const call = @import("../wire/call.zig");
const types = @import("types.zig");
const info = @import("info.zig");
const block_stats = @import("block_stats.zig");
const chain_stats = @import("chain_stats.zig");

pub const max_utxo_scan_cells = types.max_utxo_scan_cells;
pub const max_utxo_distinct_txids = types.max_utxo_distinct_txids;
pub const max_txstats_window = types.max_txstats_window;
pub const default_txstats_window = types.default_txstats_window;
pub const max_blockstats_txs = types.max_blockstats_txs;
pub const max_blockstats_prevouts = types.max_blockstats_prevouts;
pub const max_blockstats_fields = types.max_blockstats_fields;
pub const max_params_bytes = types.max_params_bytes;
pub const bogo_utxo_overhead = types.bogo_utxo_overhead;
pub const hash_utxo_entry = types.hash_utxo_entry;
pub const Error = types.Error;
pub const Workspace = types.Workspace;
pub const TxOutSetInfo = types.TxOutSetInfo;
pub const StatField = types.StatField;
pub const GetBlockStatsParams = types.GetBlockStatsParams;
pub const GetChainTxStatsParams = types.GetChainTxStatsParams;
pub const BlockStats = types.BlockStats;
pub const to_rpc_error = types.to_rpc_error;
pub const to_http_status = types.to_http_status;

pub const client_version = info.client_version;
pub const client_subversion = info.client_subversion;
pub const protocol_version = info.protocol_version;
pub const MempoolInfo = info.MempoolInfo;
pub const NetworkOptions = info.NetworkOptions;
pub const NetworkInfo = info.NetworkInfo;
pub const difficulty_value = info.difficulty_value;
pub const difficulty_at = info.difficulty_at;
pub const encode_difficulty = info.encode_difficulty;
pub const compute_txoutset_info = info.compute_txoutset_info;
pub const encode_txoutset_info = info.encode_txoutset_info;
pub const encode_txoutset_values = info.encode_txoutset_values;
pub const compute_mempool_info = info.compute_mempool_info;
pub const encode_mempool_info = info.encode_mempool_info;
pub const compute_network_info = info.compute_network_info;
pub const encode_network_info = info.encode_network_info;

pub const compute_block_stats = block_stats.compute_block_stats;
pub const compute_block_stats_window = block_stats.compute_block_stats_window;
pub const compute_block_stats_archive = block_stats.compute_block_stats_archive;
pub const encode_block_stats = block_stats.encode_block_stats;
pub const encode_block_stats_window = block_stats.encode_block_stats_window;
pub const encode_block_stats_archive = block_stats.encode_block_stats_archive;

pub const ChainTxStats = chain_stats.ChainTxStats;
pub const compute_chain_tx_stats = chain_stats.compute_chain_tx_stats;
pub const compute_chain_tx_stats_window = chain_stats.compute_chain_tx_stats_window;
pub const compute_chain_tx_stats_archive = chain_stats.compute_chain_tx_stats_archive;
pub const encode_chain_tx_stats = chain_stats.encode_chain_tx_stats;
pub const encode_chain_tx_stats_window = chain_stats.encode_chain_tx_stats_window;
pub const encode_chain_tx_stats_archive = chain_stats.encode_chain_tx_stats_archive;

/// Accept a height or hash and an optional set of statistics.
pub fn parse_blockstats_params(raw_params_json: ?[]const u8) Error!GetBlockStatsParams {
    const raw = raw_params_json orelse return error.InvalidParams;
    if (raw.len < 2 or raw.len > max_params_bytes) return error.InvalidParams;
    const parsed = call.decode_control_call(.getblockstats, .{
        .kind = .array,
        .raw = raw,
    }) catch |err|
        return switch (err) {
            error.InvalidParameter => error.InvalidStatName,
            else => error.InvalidParams,
        };
    assert(parsed == .getblockstats);
    assert(raw.len <= max_params_bytes);
    return parsed.getblockstats;
}

/// Accept a transaction-count window and optional block hash.
pub fn parse_chaintxstats_params(raw_params_json: ?[]const u8) Error!GetChainTxStatsParams {
    const raw = raw_params_json orelse return .{};
    const params = call.parse_chain_stats_args(raw) catch |err| return switch (err) {
        error.InvalidParameter => error.InvalidWindow,
        else => error.InvalidParams,
    };
    assert(params.nblocks == null or params.nblocks.? > 0);
    assert(raw.len <= max_params_bytes);
    return params;
}

test "rpc_control unit, fixture, and property test suite" {
    _ = @import("control_test.zig");
}
