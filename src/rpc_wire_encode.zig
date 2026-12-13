//! Typed Zcash JSON-RPC 1.0 / 2.0 response and error encoders over caller-supplied buffers.
//!
//! Produces canonical RFC 8259 JSON with zero heap allocation and zero recursion. Supports
//! 2 MiB raw blocks (4 MiB hex) and streams decoded `tx.Tx` / `block.Parsed` structures directly
//! into the output buffer without intermediate copies.
//!
//! Provenance:
//! - JSON-RPC 1.0 / 2.0 envelope and `-32700..-32603` codes: JSON-RPC 2.0 Specification.
//! - Legacy RPC error codes (`-1..-30`) and response field names: Bitcoin Core / zcashd
//!   (`src/rpc/protocol.h`, `src/rpc/blockchain.cpp`, `src/rpc/rawtransaction.cpp`, MIT License)
//!   and Zebra / Zakura RPC schemas (MIT OR Apache-2.0).
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const tx = @import("transaction.zig");
const block = @import("block.zig");
const digest = @import("digest.zig");
const http = @import("rpc_wire_http.zig");
const json = @import("rpc_wire_json.zig");

pub const max_reply_bytes: u32 = 2 * c.max_block + 65_536;
pub const max_http_response_bytes: u32 = http.response_header_reserve + max_reply_bytes;

comptime {
    assert(max_reply_bytes >= 2 * c.max_block);
    assert(max_http_response_bytes <= std.math.maxInt(u32) / 2);
}

pub const Error = json.Error || http.Error || tx.Error;

pub const Version = enum(u8) {
    v1,
    v2,
};

pub const RequestId = union(enum) {
    null_id,
    integer: i64,
    string: []const u8,
    absent,

    pub fn is_notification(self: RequestId) bool {
        const absent = self == .absent;
        if (absent) assert(self == .absent);
        if (!absent) assert(self != .absent);
        return absent;
    }
};

/// Standard JSON-RPC 2.0 and Zcash/Bitcoin Core legacy RPC error codes.
pub const ErrorCode = enum(i32) {
    parse_error = -32700,
    invalid_request = -32600,
    method_not_found = -32601,
    invalid_params = -32602,
    internal_error = -32603,
    request_too_large = -32007,
    response_too_large = -32008,
    misc = -1,
    forbidden_by_safe_mode = -2,
    type_error = -3,
    invalid_address_or_key = -5,
    out_of_memory = -7,
    invalid_parameter = -8,
    client_not_connected = -9,
    client_in_initial_download = -10,
    database = -20,
    deserialization = -22,
    verify = -25,
    verify_rejected = -26,
    verify_already_in_chain = -27,
    in_warmup = -28,
    _,
};

pub const RpcError = struct {
    code: i32,
    message: []const u8,

    pub fn from_code(code: ErrorCode, message: []const u8) RpcError {
        const raw: i32 = @intFromEnum(code);
        assert(raw != 0);
        assert(message.len <= 1024);
        return .{ .code = raw, .message = message };
    }
};

pub const ValuePool = struct {
    id: []const u8,
    chain_value_zat: i64,
    monitored: bool,
    value_delta_zat: ?i64 = null,
};

pub const UpgradeStatus = enum(u8) {
    active,
    pending,
    disabled,
};

pub const UpgradeInfo = struct {
    branch_id: u32,
    name: []const u8,
    activation_height: u32,
    status: UpgradeStatus,
};

pub const ConsensusBranches = struct {
    chain_tip: u32,
    next_block: u32,
};

pub const BlockTrees = struct {
    sapling_size: u64 = 0,
    orchard_size: u64 = 0,
    ironwood_size: ?u64 = null,
};

pub const BlockHeaderInfo = struct {
    hash: c.Hash,
    confirmations: i64,
    height: u32,
    version: u32,
    merkle_root: c.Hash,
    block_commitments: c.Hash,
    final_sapling_root: c.Hash,
    time: i64,
    nonce: c.Hash,
    solution: []const u8,
    bits: u32,
    difficulty: f64,
    previous_block_hash: ?c.Hash = null,
    next_block_hash: ?c.Hash = null,

    pub fn from_header(
        header: *const block.Header,
        confirmations: i64,
        height: u32,
        difficulty: f64,
        final_sapling_root: c.Hash,
        next_block_hash: ?c.Hash,
    ) BlockHeaderInfo {
        assert(header.raw.len >= 140);
        assert(header.solution.len <= 1344);
        const ver = std.mem.readInt(u32, header.raw[0..4], .little);
        const nonce: c.Hash = header.raw[108..140].*;
        const prev: ?c.Hash = if (height == 0) null else header.parent;
        return .{
            .hash = header.hash,
            .confirmations = confirmations,
            .height = height,
            .version = ver,
            .merkle_root = header.merkle_root,
            .block_commitments = header.commitment,
            .final_sapling_root = final_sapling_root,
            .time = header.time,
            .nonce = nonce,
            .solution = header.solution,
            .bits = header.bits,
            .difficulty = difficulty,
            .previous_block_hash = prev,
            .next_block_hash = next_block_hash,
        };
    }
};

pub const BlockInfo = struct {
    hash: c.Hash,
    confirmations: i64,
    size: u32,
    height: u32,
    version: u32,
    merkle_root: c.Hash,
    block_commitments: c.Hash,
    final_sapling_root: ?c.Hash = null,
    final_orchard_root: ?c.Hash = null,
    tx_ids: []const c.Hash,
    time: i64,
    nonce: c.Hash,
    solution: []const u8,
    bits: u32,
    difficulty: f64,
    trees: BlockTrees = .{},
    previous_block_hash: ?c.Hash = null,
    next_block_hash: ?c.Hash = null,
};

/// Streams verbose `getblock` (verbosity=1) directly from a decoded `block.Parsed` without
/// allocating an intermediate `[]c.Hash` txid slice.
pub const ParsedBlockInfo = struct {
    parsed: *const block.Parsed,
    raw_size: u32,
    confirmations: i64,
    height: u32,
    difficulty: f64,
    final_sapling_root: ?c.Hash = null,
    final_orchard_root: ?c.Hash = null,
    trees: BlockTrees = .{},
    next_block_hash: ?c.Hash = null,
};

pub const BlockchainInfo = struct {
    chain: []const u8,
    blocks: u32,
    headers: u32,
    best_block_hash: c.Hash,
    difficulty: f64,
    verification_progress: f64,
    chain_work: u64,
    pruned: bool = false,
    prune_height: ?u32 = null,
    size_on_disk: u64 = 0,
    commitments: u64 = 0,
    estimated_height: u32,
    chain_supply: ?ValuePool = null,
    value_pools: []const ValuePool = &.{},
    upgrades: []const UpgradeInfo = &.{},
    consensus: ConsensusBranches,
};

pub const RawTransactionInfo = struct {
    decoded: *const tx.Tx,
    block_hash: ?c.Hash = null,
    confirmations: ?i64 = null,
    time: ?i64 = null,
    block_time: ?i64 = null,
};

pub const MempoolEntry = struct {
    txid: c.Hash,
    size: u32,
    fee_zat: i64,
    modified_fee_zat: i64,
    time: i64,
    height: u32,
    descendant_count: u32,
    descendant_size: u32,
    descendant_fees_zat: i64,
    depends: []const c.Hash = &.{},
};

pub const NodeInfo = struct {
    version: u64,
    build: []const u8,
    subversion: []const u8,
    protocol_version: u32,
    blocks: u32,
    connections: u32,
    proxy: ?[]const u8 = null,
    difficulty: f64,
    testnet: bool,
    pay_tx_fee_zat: i64 = 0,
    relay_fee_zat: i64 = 0,
    errors: []const u8 = "",
    errors_timestamp: i64 = 0,
};

pub const PoolTreeState = struct {
    final_root: ?c.Hash = null,
    final_state: ?[]const u8 = null,
};

pub const TreeStateInfo = struct {
    hash: c.Hash,
    height: u32,
    time: u32,
    sprout: ?PoolTreeState = null,
    sapling: PoolTreeState = .{},
    orchard: PoolTreeState = .{},
    ironwood: ?PoolTreeState = null,
};

pub const PeerInfo = struct {
    addr: []const u8,
    subver: ?[]const u8 = null,
    version: ?u32 = null,
    inbound: bool,
    starting_height: i64 = -1,
    ping_time: ?f64 = null,
    ping_wait: ?f64 = null,
};

pub const BlockHeaderReply = union(enum) {
    raw: []const u8,
    verbose: BlockHeaderInfo,
};

pub const BlockReply = union(enum) {
    raw: []const u8,
    verbose: BlockInfo,
    parsed_verbose: ParsedBlockInfo,
};

pub const RawTransactionReply = union(enum) {
    raw: []const u8,
    verbose: RawTransactionInfo,
};

pub const RawMempoolReply = union(enum) {
    txids: []const c.Hash,
    verbose: []const MempoolEntry,
};

pub const SubmitBlockReply = union(enum) {
    accepted,
    rejected: []const u8,
};

pub const Reply = union(enum) {
    block_count: u32,
    best_block_hash: c.Hash,
    block_hash: c.Hash,
    block_header: BlockHeaderReply,
    block: BlockReply,
    blockchain_info: BlockchainInfo,
    raw_transaction: RawTransactionReply,
    raw_mempool: RawMempoolReply,
    node_info: NodeInfo,
    tree_state: TreeStateInfo,
    peer_info: []const PeerInfo,
    send_raw_transaction: c.Hash,
    submit_block: SubmitBlockReply,
    generate: []const c.Hash,
};

pub fn encode_reply(
    out: []u8,
    version: Version,
    id: RequestId,
    reply: Reply,
) Error![]const u8 {
    assert(out.len <= std.math.maxInt(u32));
    var w: json.Writer = .{ .bytes = out };
    try w.put_byte('{');
    if (version == .v2) {
        try w.put_key("jsonrpc", true);
        try w.put_raw("\"2.0\"");
        try w.put_key("result", false);
        try write_reply_value(&w, reply);
    } else {
        try w.put_key("result", true);
        try write_reply_value(&w, reply);
        try w.put_key("error", false);
        try w.put_null();
    }
    try w.put_key("id", false);
    try write_request_id(&w, id);
    try w.put_byte('}');
    const written = w.written();
    assert(written.len >= 16);
    return written;
}

pub fn encode_error(
    out: []u8,
    version: Version,
    id: RequestId,
    err: RpcError,
) Error![]const u8 {
    assert(out.len <= std.math.maxInt(u32));
    var w: json.Writer = .{ .bytes = out };
    try w.put_byte('{');
    if (version == .v2) {
        try w.put_key("jsonrpc", true);
        try w.put_raw("\"2.0\"");
    } else {
        try w.put_key("result", true);
        try w.put_null();
    }
    try w.put_key("error", false);
    try w.put_byte('{');
    try w.put_key("code", true);
    try w.put_int(i32, err.code);
    try w.put_key("message", false);
    try w.put_string(err.message);
    try w.put_byte('}');
    try w.put_key("id", false);
    try write_request_id(&w, id);
    try w.put_byte('}');
    const written = w.written();
    assert(written.len >= 32);
    return written;
}

/// Encodes an HTTP/1.1 + JSON-RPC reply into one caller buffer without copying the body.
/// Returns a subslice of `out` that may start after offset 0.
pub fn encode_http_reply(
    out: []u8,
    version: Version,
    id: RequestId,
    reply: Reply,
    keep_alive: bool,
) Error![]const u8 {
    const reserve = http.response_header_reserve;
    if (out.len <= reserve) return error.NoSpace;
    const body = try encode_reply(out[reserve..], version, id, reply);
    if (body.len > http.max_body_bytes) return error.PayloadTooLarge;
    var hdr_tmp: [reserve]u8 = undefined;
    const hdr = try http.encode_headers(&hdr_tmp, .ok, @intCast(body.len), keep_alive);
    const start: u32 = reserve - @as(u32, @intCast(hdr.len));
    @memcpy(out[start..reserve], hdr);
    const end: u32 = reserve + @as(u32, @intCast(body.len));
    assert(end <= out.len);
    assert(end - start == hdr.len + body.len);
    return out[start..end];
}

/// Encodes an HTTP/1.1 + JSON-RPC error response into one caller buffer without copying the body.
/// Returns a subslice of `out` that may start after offset 0.
pub fn encode_http_error(
    out: []u8,
    status: http.Status,
    version: Version,
    id: RequestId,
    err: RpcError,
    keep_alive: bool,
) Error![]const u8 {
    const reserve = http.response_header_reserve;
    if (out.len <= reserve) return error.NoSpace;
    const body = try encode_error(out[reserve..], version, id, err);
    if (body.len > http.max_body_bytes) return error.PayloadTooLarge;
    var hdr_tmp: [reserve]u8 = undefined;
    const hdr = try http.encode_headers(&hdr_tmp, status, @intCast(body.len), keep_alive);
    const start: u32 = reserve - @as(u32, @intCast(hdr.len));
    @memcpy(out[start..reserve], hdr);
    const end: u32 = reserve + @as(u32, @intCast(body.len));
    assert(end <= out.len);
    assert(end - start == hdr.len + body.len);
    return out[start..end];
}

fn write_request_id(w: *json.Writer, id: RequestId) Error!void {
    const before = w.pos;
    switch (id) {
        .null_id, .absent => try w.put_null(),
        .integer => |v| try w.put_int(i64, v),
        .string => |s| try w.put_string(s),
    }
    assert(w.pos > before);
    assert(w.pos <= w.bytes.len);
}

fn write_reply_value(w: *json.Writer, reply: Reply) Error!void {
    const before = w.pos;
    switch (reply) {
        .block_count => |n| try w.put_int(u32, n),
        .best_block_hash, .block_hash, .send_raw_transaction => |h| try w.put_hash_display(h),
        .block_header => |hdr| switch (hdr) {
            .raw => |raw| try w.put_hex_string(raw),
            .verbose => |info| try write_block_header_info(w, &info),
        },
        .block => |blk| switch (blk) {
            .raw => |raw| try w.put_hex_string(raw),
            .verbose => |info| try write_block_info(w, &info),
            .parsed_verbose => |info| try write_parsed_block_info(w, &info),
        },
        .blockchain_info => |info| try write_blockchain_info(w, &info),
        .raw_transaction => |rtx| switch (rtx) {
            .raw => |raw| try w.put_hex_string(raw),
            .verbose => |info| try write_raw_tx_info(w, &info),
        },
        .raw_mempool => |mp| try write_raw_mempool(w, mp),
        .node_info => |info| try write_node_info(w, &info),
        .tree_state => |info| try write_tree_state(w, &info),
        .peer_info => |peers| try write_peer_info_list(w, peers),
        .submit_block => |sb| switch (sb) {
            .accepted => try w.put_null(),
            .rejected => |reason| try w.put_string(reason),
        },
        .generate => |hashes| try write_hash_array(w, hashes),
    }
    assert(w.pos > before);
    assert(w.pos <= w.bytes.len);
}

fn write_hash_array(w: *json.Writer, hashes: []const c.Hash) Error!void {
    const before = w.pos;
    try w.put_byte('[');
    for (hashes, 0..) |h, i| {
        if (i > 0) try w.put_byte(',');
        try w.put_hash_display(h);
    }
    try w.put_byte(']');
    assert(w.pos >= before + 2);
    assert(w.pos <= w.bytes.len);
}

fn write_block_header_info(w: *json.Writer, info: *const BlockHeaderInfo) Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("hash", true);
    try w.put_hash_display(info.hash);
    try w.put_key("confirmations", false);
    try w.put_int(i64, info.confirmations);
    try w.put_key("height", false);
    try w.put_int(u32, info.height);
    try w.put_key("version", false);
    try w.put_int(u32, info.version);
    try w.put_key("merkleroot", false);
    try w.put_hash_display(info.merkle_root);
    try w.put_key("blockcommitments", false);
    try w.put_hash_display(info.block_commitments);
    try w.put_key("finalsaplingroot", false);
    try w.put_hash_display(info.final_sapling_root);
    try w.put_key("time", false);
    try w.put_int(i64, info.time);
    try w.put_key("nonce", false);
    try w.put_hash_display(info.nonce);
    try w.put_key("solution", false);
    try w.put_hex_string(info.solution);
    try w.put_key("bits", false);
    try w.put_u32_be_hex(info.bits);
    try w.put_key("difficulty", false);
    try w.put_f64(info.difficulty);
    if (info.previous_block_hash) |prev| {
        try w.put_key("previousblockhash", false);
        try w.put_hash_display(prev);
    }
    if (info.next_block_hash) |next| {
        try w.put_key("nextblockhash", false);
        try w.put_hash_display(next);
    }
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_block_info(w: *json.Writer, info: *const BlockInfo) Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try write_block_common_head(w, info.hash, info.confirmations, info.size, info.height);
    try w.put_key("version", false);
    try w.put_int(u32, info.version);
    try w.put_key("merkleroot", false);
    try w.put_hash_display(info.merkle_root);
    try w.put_key("blockcommitments", false);
    try w.put_hash_display(info.block_commitments);
    try write_optional_block_roots(w, info.final_sapling_root, info.final_orchard_root);
    try w.put_key("nTx", false);
    try w.put_int(u32, @intCast(info.tx_ids.len));
    try w.put_key("tx", false);
    try write_hash_array(w, info.tx_ids);
    try write_block_common_tail(
        w,
        info.time,
        info.nonce,
        info.solution,
        info.bits,
        info.difficulty,
        &info.trees,
        info.previous_block_hash,
        info.next_block_hash,
    );
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_parsed_block_info(w: *json.Writer, info: *const ParsedBlockInfo) Error!void {
    const before = w.pos;
    const hdr = &info.parsed.header;
    assert(hdr.raw.len >= 140);
    const ver = std.mem.readInt(u32, hdr.raw[0..4], .little);
    const nonce: c.Hash = hdr.raw[108..140].*;
    try w.put_byte('{');
    try write_block_common_head(w, hdr.hash, info.confirmations, info.raw_size, info.height);
    try w.put_key("version", false);
    try w.put_int(u32, ver);
    try w.put_key("merkleroot", false);
    try w.put_hash_display(hdr.merkle_root);
    try w.put_key("blockcommitments", false);
    try w.put_hash_display(hdr.commitment);
    try write_optional_block_roots(w, info.final_sapling_root, info.final_orchard_root);
    try w.put_key("nTx", false);
    try w.put_int(u32, info.parsed.count);
    try w.put_key("tx", false);
    try write_parsed_block_txids(w, info.parsed);
    const prev: ?c.Hash = if (info.height == 0) null else hdr.parent;
    try write_block_common_tail(
        w,
        hdr.time,
        nonce,
        hdr.solution,
        hdr.bits,
        info.difficulty,
        &info.trees,
        prev,
        info.next_block_hash,
    );
    try w.put_byte('}');
    assert(w.pos > before);
}

fn write_parsed_block_txids(w: *json.Writer, parsed: *const block.Parsed) Error!void {
    assert(parsed.count >= 1);
    var r = try c.Reader.init(parsed.transactions);
    try w.put_byte('[');
    for (0..parsed.count) |i| {
        if (i > 0) try w.put_byte(',');
        const t = try tx.Tx.read(&r);
        try w.put_hash_display(digest.ids(&t).txid);
    }
    if (r.left() != 0) return error.TrailingData;
    try w.put_byte(']');
    assert(r.left() == 0);
}

fn write_block_common_head(
    w: *json.Writer,
    hash: c.Hash,
    confirmations: i64,
    size: u32,
    height: u32,
) Error!void {
    const before = w.pos;
    try w.put_key("hash", true);
    try w.put_hash_display(hash);
    try w.put_key("confirmations", false);
    try w.put_int(i64, confirmations);
    try w.put_key("size", false);
    try w.put_int(u32, size);
    try w.put_key("height", false);
    try w.put_int(u32, height);
    assert(w.pos > before);
    assert(w.pos <= w.bytes.len);
}

fn write_optional_block_roots(
    w: *json.Writer,
    sapling_root: ?c.Hash,
    orchard_root: ?c.Hash,
) Error!void {
    const before = w.pos;
    if (sapling_root) |root| {
        try w.put_key("finalsaplingroot", false);
        try w.put_hash_display(root);
    }
    if (orchard_root) |root| {
        try w.put_key("finalorchardroot", false);
        try w.put_hash_display(root);
    }
    assert(w.pos >= before);
    assert(w.pos <= w.bytes.len);
}

fn write_block_common_tail(
    w: *json.Writer,
    time: i64,
    nonce: c.Hash,
    solution: []const u8,
    bits: u32,
    difficulty: f64,
    trees: *const BlockTrees,
    prev: ?c.Hash,
    next: ?c.Hash,
) Error!void {
    const before = w.pos;
    try w.put_key("time", false);
    try w.put_int(i64, time);
    try w.put_key("nonce", false);
    try w.put_hash_display(nonce);
    try w.put_key("solution", false);
    try w.put_hex_string(solution);
    try w.put_key("bits", false);
    try w.put_u32_be_hex(bits);
    try w.put_key("difficulty", false);
    try w.put_f64(difficulty);
    try w.put_key("trees", false);
    try write_block_trees(w, trees);
    if (prev) |h| {
        try w.put_key("previousblockhash", false);
        try w.put_hash_display(h);
    }
    if (next) |h| {
        try w.put_key("nextblockhash", false);
        try w.put_hash_display(h);
    }
    assert(w.pos > before);
    assert(w.pos <= w.bytes.len);
}

fn write_block_trees(w: *json.Writer, trees: *const BlockTrees) Error!void {
    const before = w.pos;
    try w.put_byte('{');
    var first = true;
    if (trees.sapling_size > 0) {
        try w.put_key("sapling", first);
        first = false;
        try w.put_raw("{\"size\":");
        try w.put_int(u64, trees.sapling_size);
        try w.put_byte('}');
    }
    if (trees.orchard_size > 0) {
        try w.put_key("orchard", first);
        first = false;
        try w.put_raw("{\"size\":");
        try w.put_int(u64, trees.orchard_size);
        try w.put_byte('}');
    }
    if (trees.ironwood_size) |sz| {
        try w.put_key("ironwood", first);
        try w.put_raw("{\"size\":");
        try w.put_int(u64, sz);
        try w.put_byte('}');
    }
    try w.put_byte('}');
    assert(w.pos >= before + 2);
    assert(w.pos <= w.bytes.len);
}

fn write_blockchain_info(w: *json.Writer, info: *const BlockchainInfo) Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("chain", true);
    try w.put_string(info.chain);
    try w.put_key("blocks", false);
    try w.put_int(u32, info.blocks);
    try w.put_key("headers", false);
    try w.put_int(u32, info.headers);
    try w.put_key("bestblockhash", false);
    try w.put_hash_display(info.best_block_hash);
    try w.put_key("difficulty", false);
    try w.put_f64(info.difficulty);
    try w.put_key("verificationprogress", false);
    try w.put_f64(info.verification_progress);
    try w.put_key("chainwork", false);
    try w.put_int(u64, info.chain_work);
    try w.put_key("pruned", false);
    try w.put_bool(info.pruned);
    if (info.prune_height) |ph| {
        try w.put_key("pruneheight", false);
        try w.put_int(u32, ph);
    }
    try w.put_key("size_on_disk", false);
    try w.put_int(u64, info.size_on_disk);
    try w.put_key("commitments", false);
    try w.put_int(u64, info.commitments);
    try w.put_key("estimatedheight", false);
    try w.put_int(u32, info.estimated_height);
    try write_blockchain_info_tail(w, info);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_blockchain_info_tail(w: *json.Writer, info: *const BlockchainInfo) Error!void {
    const before = w.pos;
    if (info.chain_supply) |supply| {
        try w.put_key("chainSupply", false);
        try write_value_pool(w, &supply);
    }
    try w.put_key("valuePools", false);
    try w.put_byte('[');
    for (info.value_pools, 0..) |*pool, i| {
        if (i > 0) try w.put_byte(',');
        try write_value_pool(w, pool);
    }
    try w.put_byte(']');
    try w.put_key("upgrades", false);
    try w.put_byte('{');
    for (info.upgrades, 0..) |*up, i| {
        if (i > 0) try w.put_byte(',');
        try w.put_u32_be_hex(up.branch_id);
        try w.put_byte(':');
        try write_upgrade_info(w, up);
    }
    try w.put_byte('}');
    try w.put_key("consensus", false);
    try w.put_byte('{');
    try w.put_key("chaintip", true);
    try w.put_u32_be_hex(info.consensus.chain_tip);
    try w.put_key("nextblock", false);
    try w.put_u32_be_hex(info.consensus.next_block);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.pos <= w.bytes.len);
}

fn write_value_pool(w: *json.Writer, pool: *const ValuePool) Error!void {
    const before = w.pos;
    try w.put_byte('{');
    var first = true;
    if (pool.id.len > 0) {
        try w.put_key("id", first);
        first = false;
        try w.put_string(pool.id);
    }
    try w.put_key("chainValue", first);
    try w.put_zat_as_zec(pool.chain_value_zat);
    try w.put_key("chainValueZat", false);
    try w.put_int(i64, pool.chain_value_zat);
    try w.put_key("monitored", false);
    try w.put_bool(pool.monitored);
    if (pool.value_delta_zat) |delta| {
        try w.put_key("valueDelta", false);
        try w.put_zat_as_zec(delta);
        try w.put_key("valueDeltaZat", false);
        try w.put_int(i64, delta);
    }
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_upgrade_info(w: *json.Writer, up: *const UpgradeInfo) Error!void {
    const before = w.pos;
    const status_str: []const u8 = switch (up.status) {
        .active => "active",
        .pending => "pending",
        .disabled => "disabled",
    };
    try w.put_byte('{');
    try w.put_key("name", true);
    try w.put_string(up.name);
    try w.put_key("activationheight", false);
    try w.put_int(u32, up.activation_height);
    try w.put_key("status", false);
    try w.put_string(status_str);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_raw_tx_info(w: *json.Writer, info: *const RawTransactionInfo) Error!void {
    const t = info.decoded;
    assert(t.version >= 1);
    assert(t.version <= 6);
    const ids = digest.ids(t);
    try w.put_byte('{');
    try w.put_key("hex", true);
    try w.put_hex_string(t.raw);
    try w.put_key("txid", false);
    try w.put_hash_display(ids.txid);
    if (t.version >= 5) {
        try w.put_key("authdigest", false);
        try w.put_hash_display(ids.auth);
    }
    try w.put_key("overwintered", false);
    try w.put_bool(t.version >= 3);
    try w.put_key("version", false);
    try w.put_int(u32, t.version);
    if (t.version >= 3) {
        try w.put_key("versiongroupid", false);
        try w.put_u32_be_hex(tx.groups[t.version]);
    }
    try w.put_key("locktime", false);
    try w.put_int(u32, t.lock_time);
    if (t.version >= 3) {
        try w.put_key("expiryheight", false);
        try w.put_int(u32, t.expiry);
    }
    try w.put_key("size", false);
    try w.put_int(u32, @intCast(t.raw.len));
    try write_raw_tx_io_and_context(w, info);
    try w.put_byte('}');
}

fn write_raw_tx_io_and_context(w: *json.Writer, info: *const RawTransactionInfo) Error!void {
    const t = info.decoded;
    const before = w.pos;
    try w.put_key("vin", false);
    try write_tx_inputs(w, t);
    try w.put_key("vout", false);
    try write_tx_outputs(w, t);
    if (t.version >= 4 and (t.sapling.spend_count > 0 or t.sapling.output_count > 0)) {
        try w.put_key("valueBalance", false);
        try w.put_zat_as_zec(t.sapling.balance);
        try w.put_key("valueBalanceZat", false);
        try w.put_int(i64, t.sapling.balance);
    }
    if (info.block_hash) |bh| {
        try w.put_key("blockhash", false);
        try w.put_hash_display(bh);
    }
    if (info.confirmations) |conf| {
        try w.put_key("confirmations", false);
        try w.put_int(i64, conf);
    }
    if (info.time) |tm| {
        try w.put_key("time", false);
        try w.put_int(i64, tm);
    }
    if (info.block_time) |bt| {
        try w.put_key("blocktime", false);
        try w.put_int(i64, bt);
    }
    assert(w.pos > before);
    assert(w.pos <= w.bytes.len);
}

fn write_tx_inputs(w: *json.Writer, t: *const tx.Tx) Error!void {
    var r = try c.Reader.init(t.inputs);
    const is_cb = t.is_coinbase();
    try w.put_byte('[');
    for (0..t.input_count) |i| {
        if (i > 0) try w.put_byte(',');
        const inp = try tx.Input.read(&r);
        try w.put_byte('{');
        if (is_cb) {
            try w.put_key("coinbase", true);
            try w.put_hex_string(inp.script);
            try w.put_key("sequence", false);
            try w.put_int(u32, inp.sequence);
        } else {
            try w.put_key("txid", true);
            try w.put_hash_display(inp.prev.hash);
            try w.put_key("vout", false);
            try w.put_int(u32, inp.prev.index);
            try w.put_key("scriptSig", false);
            try w.put_raw("{\"hex\":");
            try w.put_hex_string(inp.script);
            try w.put_byte('}');
            try w.put_key("sequence", false);
            try w.put_int(u32, inp.sequence);
        }
        try w.put_byte('}');
    }
    if (r.left() != 0) return error.TrailingData;
    try w.put_byte(']');
    assert(r.left() == 0);
    assert(w.pos <= w.bytes.len);
}

fn write_tx_outputs(w: *json.Writer, t: *const tx.Tx) Error!void {
    var r = try c.Reader.init(t.outputs);
    try w.put_byte('[');
    for (0..t.output_count) |i| {
        if (i > 0) try w.put_byte(',');
        const out = try tx.Output.read(&r);
        try w.put_byte('{');
        try w.put_key("value", true);
        try w.put_zat_as_zec(out.value);
        try w.put_key("valueZat", false);
        try w.put_int(i64, out.value);
        try w.put_key("n", false);
        try w.put_int(u32, @intCast(i));
        try w.put_key("scriptPubKey", false);
        try w.put_raw("{\"hex\":");
        try w.put_hex_string(out.script);
        try w.put_byte('}');
        try w.put_byte('}');
    }
    if (r.left() != 0) return error.TrailingData;
    try w.put_byte(']');
    assert(r.left() == 0);
    assert(w.pos <= w.bytes.len);
}

fn write_raw_mempool(w: *json.Writer, mp: RawMempoolReply) Error!void {
    const before = w.pos;
    switch (mp) {
        .txids => |hashes| try write_hash_array(w, hashes),
        .verbose => |entries| {
            try w.put_byte('{');
            for (entries, 0..) |*e, i| {
                if (i > 0) try w.put_byte(',');
                try w.put_hash_display(e.txid);
                try w.put_byte(':');
                try write_mempool_entry(w, e);
            }
            try w.put_byte('}');
        },
    }
    assert(w.pos >= before + 2);
    assert(w.pos <= w.bytes.len);
}

fn write_mempool_entry(w: *json.Writer, e: *const MempoolEntry) Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("size", true);
    try w.put_int(u32, e.size);
    try w.put_key("fee", false);
    try w.put_zat_as_zec(e.fee_zat);
    try w.put_key("modifiedfee", false);
    try w.put_zat_as_zec(e.modified_fee_zat);
    try w.put_key("time", false);
    try w.put_int(i64, e.time);
    try w.put_key("height", false);
    try w.put_int(u32, e.height);
    try w.put_key("descendantcount", false);
    try w.put_int(u32, e.descendant_count);
    try w.put_key("descendantsize", false);
    try w.put_int(u32, e.descendant_size);
    try w.put_key("descendantfees", false);
    try w.put_int(i64, e.descendant_fees_zat);
    try w.put_key("depends", false);
    try write_hash_array(w, e.depends);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_node_info(w: *json.Writer, info: *const NodeInfo) Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("version", true);
    try w.put_int(u64, info.version);
    try w.put_key("build", false);
    try w.put_string(info.build);
    try w.put_key("subversion", false);
    try w.put_string(info.subversion);
    try w.put_key("protocolversion", false);
    try w.put_int(u32, info.protocol_version);
    try w.put_key("blocks", false);
    try w.put_int(u32, info.blocks);
    try w.put_key("connections", false);
    try w.put_int(u32, info.connections);
    if (info.proxy) |proxy| {
        try w.put_key("proxy", false);
        try w.put_string(proxy);
    }
    try w.put_key("difficulty", false);
    try w.put_f64(info.difficulty);
    try w.put_key("testnet", false);
    try w.put_bool(info.testnet);
    try w.put_key("paytxfee", false);
    try w.put_zat_as_zec(info.pay_tx_fee_zat);
    try w.put_key("relayfee", false);
    try w.put_zat_as_zec(info.relay_fee_zat);
    try w.put_key("errors", false);
    try w.put_string(info.errors);
    try w.put_key("errorstimestamp", false);
    try w.put_int(i64, info.errors_timestamp);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_tree_state(w: *json.Writer, info: *const TreeStateInfo) Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("hash", true);
    try w.put_hash_display(info.hash);
    try w.put_key("height", false);
    try w.put_int(u32, info.height);
    try w.put_key("time", false);
    try w.put_int(u32, info.time);
    if (info.sprout) |sp| {
        try w.put_key("sprout", false);
        try write_pool_tree_state(w, &sp);
    }
    try w.put_key("sapling", false);
    try write_pool_tree_state(w, &info.sapling);
    try w.put_key("orchard", false);
    try write_pool_tree_state(w, &info.orchard);
    if (info.ironwood) |irn| {
        try w.put_key("ironwood", false);
        try write_pool_tree_state(w, &irn);
    }
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_pool_tree_state(w: *json.Writer, state: *const PoolTreeState) Error!void {
    const before = w.pos;
    try w.put_raw("{\"commitments\":{");
    var first = true;
    if (state.final_root) |root| {
        try w.put_key("finalRoot", first);
        first = false;
        try w.put_hash_display(root);
    }
    if (state.final_state) |bytes| {
        try w.put_key("finalState", first);
        try w.put_hex_string(bytes);
    }
    try w.put_raw("}}");
    assert(w.pos >= before + 18);
    assert(w.pos <= w.bytes.len);
}

fn write_peer_info_list(w: *json.Writer, peers: []const PeerInfo) Error!void {
    const before = w.pos;
    try w.put_byte('[');
    for (peers, 0..) |*peer, i| {
        if (i > 0) try w.put_byte(',');
        try write_peer_info(w, peer);
    }
    try w.put_byte(']');
    assert(w.pos >= before + 2);
    assert(w.pos <= w.bytes.len);
}

fn write_peer_info(w: *json.Writer, peer: *const PeerInfo) Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("addr", true);
    try w.put_string(peer.addr);
    if (peer.subver) |sv| {
        try w.put_key("subver", false);
        try w.put_string(sv);
    }
    if (peer.version) |ver| {
        try w.put_key("version", false);
        try w.put_int(u32, ver);
    }
    try w.put_key("inbound", false);
    try w.put_bool(peer.inbound);
    try w.put_key("startingheight", false);
    try w.put_int(i64, peer.starting_height);
    if (peer.ping_time) |pt| {
        try w.put_key("pingtime", false);
        try w.put_f64(pt);
    }
    if (peer.ping_wait) |pw| {
        try w.put_key("pingwait", false);
        try w.put_f64(pw);
    }
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

test "JSON-RPC 1.0 and 2.0 envelopes preserve IDs and canonical escaping" {
    var buf: [512]u8 = undefined;
    const r2 = try encode_reply(&buf, .v2, .{ .integer = -7 }, .{ .block_count = 3_543_405 });
    try std.testing.expectEqualStrings(
        "{\"jsonrpc\":\"2.0\",\"result\":3543405,\"id\":-7}",
        r2,
    );
    const r1 = try encode_reply(&buf, .v1, .{ .string = "cli\"1" }, .{ .submit_block = .accepted });
    try std.testing.expectEqualStrings(
        "{\"result\":null,\"error\":null,\"id\":\"cli\\\"1\"}",
        r1,
    );
    const e2 = try encode_error(
        &buf,
        .v2,
        .null_id,
        RpcError.from_code(.parse_error, "bad\njson"),
    );
    try std.testing.expectEqualStrings(
        "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32700,\"message\":\"bad\\njson\"},\"id\":null}",
        e2,
    );
    const e1 = try encode_error(
        &buf,
        .v1,
        .{ .integer = 9 },
        RpcError.from_code(.method_not_found, "Method not found"),
    );
    try std.testing.expectEqualStrings(
        "{\"result\":null,\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":9}",
        e1,
    );
}
