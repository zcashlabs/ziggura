//! Local difficulty, UTXO, memory pool and network status.
const std = @import("std");
const types = @import("types.zig");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rpc_diff = @import("../difficulty.zig");
const difficulty = @import("../../consensus/root.zig").difficulty;
const idx = @import("../../state/root.zig").index;
const ledger = @import("../../state/root.zig").ledger;
const peer = @import("../../p2p/root.zig").peer;
const wire = @import("../../wire/root.zig").legacy;
const txpool = @import("../../mempool/root.zig").pool;
const utxo = @import("../../state/root.zig").utxo;
const rpc = @import("../wire/root.zig");
const json = @import("../wire/json.zig");
const v7_profile = @import("../query/v7.zig");
const Error = types.Error;
const Workspace = types.Workspace;
const TxOutSetInfo = types.TxOutSetInfo;
const map_json_error = types.map_json_error;

/// Software version metadata matching `src/cli/root.zig` and `src/rpc/query/root.zig`.
pub const client_version: u64 = 10_000;
pub const client_subversion = "/zakura-zig:0.1.0/";
pub const protocol_version: u32 = peer.local_version;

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

/// Returns the expected difficulty at the tip timestamp for offline callers.
pub fn difficulty_value(head: *const ledger.State) Error!f64 {
    try head.check_context();
    const diff = try rpc_diff.next(&head.chain, null);
    assert(std.math.isFinite(diff));
    assert(diff > 0.0);
    return diff;
}

pub fn difficulty_at(head: *const ledger.State, now: u32) Error!f64 {
    try head.check_context();
    const diff = try rpc_diff.next(&head.chain, now);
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

/// The service uses the cached projection when available. Bound the direct scan separately.
pub fn compute_txoutset_info(
    work: *Workspace,
    head: *const ledger.State,
    index: *const idx.Index,
) Error!TxOutSetInfo {
    const info = try utxo.scan(&work.storage.utxo_txid_slots, head, index);
    assert(info.height == head.chain.height);
    assert(info.transactions <= info.txouts);
    return info;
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

/// Computes exact live mempool usage and policy fee floor (`getmempoolinfo`).
pub fn compute_mempool_info(
    head: *const ledger.State,
    pending: *const txpool.Pool,
) Error!MempoolInfo {
    try head.check_context();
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

/// Computes local node network metadata strictly from live state and connected peer list.
pub fn compute_network_info(
    head: *const ledger.State,
    peers: []const rpc.PeerInfo,
    opts: NetworkOptions,
) Error!NetworkInfo {
    try head.check_context();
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
