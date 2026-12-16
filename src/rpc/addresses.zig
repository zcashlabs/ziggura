//! Zero-heap JSON-RPC handlers for Zcash transparent address & spent-outpoint queries:
//! - Phase 1 (Zakura parity): `getaddressbalance`, `getaddressutxos`, `getaddresstxids`
//! - Phase 2: `getaddressdeltas`, `getaddressmempool`
//! - Phase 3 (`--spent-index`): `getspentinfo`
//!
//! Strictly tip-bound and fail-closed: disabled, warming, lagging, or poisoned indexes return
//! explicit JSON-RPC errors (never false zero balances or silent truncation).
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const rules = @import("../chain/root.zig").rules;
const tx = @import("../chain/root.zig").transaction;
const addr = @import("../chain/root.zig").address;
const block_tx = @import("../consensus/root.zig").block_transaction;
const transparent = @import("../storage/root.zig").transparent;
const idx = @import("../state/root.zig").index;
const pq_state = @import("../state/root.zig").v7_pq;
const txpool = @import("../mempool/root.zig").pool;
const rpc = @import("wire/root.zig");
const json = @import("wire/json.zig");

pub const max_request_addresses: u32 = 32;
pub const max_rpc_utxos: u32 = 14_000;
pub const max_rpc_txids: u32 = 60_000;
pub const max_rpc_deltas: u32 = 16_000;
pub const max_rpc_mempool: u32 = 4_096;

comptime {
    assert(max_request_addresses <= transparent.types.max_query_addresses);
    assert(max_rpc_utxos >= 1_000 and max_rpc_txids >= 10_000);
}

pub const Error = error{
    InvalidParams,
    InvalidAddress,
    IndexUnavailable,
    IndexOutOfSync,
    SpentIndexDisabled,
    NotFound,
    ResponseTooLarge,
    CorruptIndex,
    InternalError,
};

pub const MempoolDelta = struct {
    key: addr.AddrKey,
    txid: c.Hash,
    index: u32,
    satoshis: i64,
    timestamp: u32,
    prevtxid: ?c.Hash,
    prevout: u32,
};

const scratch_bytes: usize = @max(
    @max(
        @as(usize, max_rpc_utxos) * @sizeOf(transparent.UtxoHit),
        @as(usize, max_rpc_txids) * (@sizeOf(u32) + @sizeOf(c.Hash)),
    ),
    @max(
        @as(usize, max_rpc_deltas) * @sizeOf(transparent.DeltaHit),
        @as(usize, max_rpc_mempool) * @sizeOf(MempoolDelta),
    ),
);

pub const Workspace = struct {
    addrs: [max_request_addresses]addr.AddrKey,
    pool_ids: [(txpool.Limits{}).max_txs]c.Hash,
    raw_scratch: [scratch_bytes]u8 align(8),

    fn utxo_buf(self: *Workspace) []transparent.UtxoHit {
        comptime assert(@alignOf(transparent.UtxoHit) <= 8);
        assert(self.raw_scratch.len >= max_rpc_utxos * @sizeOf(transparent.UtxoHit));
        const ptr: [*]transparent.UtxoHit = @ptrCast(@alignCast(&self.raw_scratch));
        return ptr[0..max_rpc_utxos];
    }

    fn txid_ords(self: *Workspace) []u32 {
        comptime assert(@alignOf(u32) <= 8);
        assert(self.raw_scratch.len >= max_rpc_txids * @sizeOf(u32));
        return @as([*]u32, @ptrCast(@alignCast(&self.raw_scratch)))[0..max_rpc_txids];
    }

    fn txid_hashes(self: *Workspace) []c.Hash {
        const off = max_rpc_txids * @sizeOf(u32);
        assert(off + max_rpc_txids * @sizeOf(c.Hash) <= self.raw_scratch.len);
        assert(off % 8 == 0);
        return @as([*]c.Hash, @ptrCast(@alignCast(self.raw_scratch[off..].ptr)))[0..max_rpc_txids];
    }

    fn delta_buf(self: *Workspace) []transparent.DeltaHit {
        comptime assert(@alignOf(transparent.DeltaHit) <= 8);
        assert(self.raw_scratch.len >= max_rpc_deltas * @sizeOf(transparent.DeltaHit));
        const ptr: [*]transparent.DeltaHit = @ptrCast(@alignCast(&self.raw_scratch));
        return ptr[0..max_rpc_deltas];
    }

    fn mempool_buf(self: *Workspace) []MempoolDelta {
        comptime assert(@alignOf(MempoolDelta) <= 8);
        assert(self.raw_scratch.len >= max_rpc_mempool * @sizeOf(MempoolDelta));
        return @as([*]MempoolDelta, @ptrCast(@alignCast(&self.raw_scratch)))[0..max_rpc_mempool];
    }
};

const ParsedAddrReq = struct {
    addr_count: u32,
    start: ?u32 = null,
    end: ?u32 = null,
    chain_info: bool = false,
};

const ParsedSpentReq = struct {
    txid: c.Hash,
    index: u32,
};

pub fn to_rpc_error(err: Error) rpc.RpcError {
    comptime assert(@intFromEnum(rpc.ErrorCode.invalid_address_or_key) == -5);
    comptime assert(@intFromEnum(rpc.ErrorCode.database) == -20);
    const make = rpc.RpcError.from_code;
    return switch (err) {
        error.InvalidParams => make(.invalid_params, "Invalid address RPC parameters"),
        error.InvalidAddress => make(.invalid_address_or_key, "Invalid transparent or PQ address"),
        error.IndexUnavailable => make(.database, "Transparent index is disabled or unavailable"),
        error.IndexOutOfSync => make(.in_warmup, "Transparent index is out of sync with tip"),
        error.SpentIndexDisabled => make(.database, "Spent index is not enabled"),
        error.NotFound => make(.invalid_address_or_key, "No spent info available for outpoint"),
        error.ResponseTooLarge => make(
            .response_too_large,
            "Result exceeds RPC limit; narrow height range or address list",
        ),
        error.CorruptIndex => make(.database, "Corrupt transparent index state"),
        error.InternalError => make(.internal_error, "Failed to encode address RPC response"),
    };
}

pub fn encode_balance(
    work: *Workspace,
    owner: anytype,
    raw_param: []const u8,
    dst: []u8,
) Error![]const u8 {
    const tr = try require_ready(owner);
    const req = try parse_addr_request(raw_param, owner.host.network, &work.addrs, false, false);
    const bal = query_balance(owner, tr, work.addrs[0..req.addr_count]) catch |err| {
        return map_index_error(err);
    };
    var w: json.Writer = .{ .bytes = dst };
    write_balance_json(&w, bal) catch |err| return map_json_error(err);
    const out = w.written();
    assert(out.len >= 2 and out[0] == '{');
    return out;
}

pub fn encode_utxos(
    work: *Workspace,
    owner: anytype,
    raw_param: []const u8,
    dst: []u8,
) Error![]const u8 {
    const tr = try require_ready(owner);
    const req = try parse_addr_request(raw_param, owner.host.network, &work.addrs, false, true);
    const hits = query_utxos(
        owner,
        tr,
        work.addrs[0..req.addr_count],
        work.utxo_buf(),
    ) catch |err| {
        return map_index_error(err);
    };
    var w: json.Writer = .{ .bytes = dst };
    write_utxos_json(&w, owner, hits, req.chain_info) catch |err| return map_json_error(err);
    const out = w.written();
    assert(out.len >= 2 and (out[0] == '[' or out[0] == '{'));
    return out;
}

pub fn encode_txids(
    work: *Workspace,
    owner: anytype,
    raw_param: []const u8,
    dst: []u8,
) Error![]const u8 {
    const tr = try require_ready(owner);
    const req = try parse_addr_request(raw_param, owner.host.network, &work.addrs, true, false);
    const range = try resolve_height_range(req.start, req.end, owner.host.catalog.height);
    const hashes = query_txids(
        owner,
        tr,
        work.addrs[0..req.addr_count],
        range.start,
        range.end,
        work.txid_ords(),
        work.txid_hashes(),
    ) catch |err| return map_index_error(err);
    var w: json.Writer = .{ .bytes = dst };
    write_txids_json(&w, hashes) catch |err| return map_json_error(err);
    const out = w.written();
    assert(out.len >= 2 and out[0] == '[');
    return out;
}

pub fn encode_deltas(
    work: *Workspace,
    owner: anytype,
    raw_param: []const u8,
    dst: []u8,
) Error![]const u8 {
    const tr = try require_ready(owner);
    const req = try parse_addr_request(raw_param, owner.host.network, &work.addrs, true, true);
    const range = try resolve_height_range(req.start, req.end, owner.host.catalog.height);
    const hits = query_deltas(
        owner,
        tr,
        work.addrs[0..req.addr_count],
        range.start,
        range.end,
        work.delta_buf(),
    ) catch |err| return map_index_error(err);
    var w: json.Writer = .{ .bytes = dst };
    write_deltas_json(&w, owner, hits, range.start, range.end, req.chain_info) catch |err| {
        return map_json_error(err);
    };
    const out = w.written();
    assert(out.len >= 2 and (out[0] == '[' or out[0] == '{'));
    return out;
}

pub fn encode_mempool(
    work: *Workspace,
    owner: anytype,
    raw_param: []const u8,
    dst: []u8,
) Error![]const u8 {
    _ = try require_ready(owner);
    const req = try parse_addr_request(raw_param, owner.host.network, &work.addrs, false, false);
    const wanted = work.addrs[0..req.addr_count];
    const items = try collect_mempool_deltas(work, owner, wanted);
    var w: json.Writer = .{ .bytes = dst };
    write_mempool_json(&w, owner.host.network, items) catch |err| return map_json_error(err);
    const out = w.written();
    assert(out.len >= 2 and out[0] == '[');
    return out;
}

pub fn encode_spent_info(
    owner: anytype,
    raw_param: []const u8,
    dst: []u8,
) Error![]const u8 {
    const tr = try require_ready(owner);
    const req = try parse_spent_request(raw_param);
    const hit_opt = query_spent(owner, tr, req.txid, req.index) catch |err| {
        return map_index_error(err);
    };
    const hit = hit_opt orelse return error.NotFound;
    var w: json.Writer = .{ .bytes = dst };
    write_spent_json(&w, hit) catch |err| return map_json_error(err);
    const out = w.written();
    assert(out.len >= 2 and out[0] == '{');
    return out;
}

// =============================================================================
// Store Dispatch Wrappers (Persistent Store vs. In-Memory)
// =============================================================================

fn require_ready(owner: anytype) Error!*const transparent.TransparentIndex {
    const tr = owner.transparent orelse return error.IndexUnavailable;
    if (tr.status != .ready) return error.IndexUnavailable;
    if (!tr.is_synced_with(&owner.host.catalog)) return error.IndexOutOfSync;
    assert(tr.status == .ready);
    assert(tr.block_count == owner.host.catalog.height + 1);
    return tr;
}

fn query_balance(
    owner: anytype,
    tr: *const transparent.TransparentIndex,
    addrs: []const addr.AddrKey,
) transparent.Error!transparent.Balance {
    assert(tr.status == .ready);
    if (owner.transparent_store) |store| {
        assert(owner.transparent_io.len > 0);
        return tr.get_balance(&owner.host.catalog, addrs, store, owner.transparent_io);
    }
    return tr.get_balance(&owner.host.catalog, addrs, null, owner.transparent_io);
}

fn query_utxos(
    owner: anytype,
    tr: *const transparent.TransparentIndex,
    addrs: []const addr.AddrKey,
    out: []transparent.UtxoHit,
) transparent.Error![]transparent.UtxoHit {
    assert(tr.status == .ready);
    if (owner.transparent_store) |store| {
        return tr.get_utxos(&owner.host.catalog, addrs, store, out);
    }
    return tr.get_utxos(&owner.host.catalog, addrs, null, out);
}

fn query_txids(
    owner: anytype,
    tr: *const transparent.TransparentIndex,
    addrs: []const addr.AddrKey,
    start_h: u32,
    end_h: u32,
    ords: []u32,
    hashes: []c.Hash,
) transparent.Error![]c.Hash {
    assert(start_h <= end_h);
    if (owner.transparent_store) |store| {
        return tr.get_txids(
            &owner.host.catalog,
            addrs,
            start_h,
            end_h,
            store,
            owner.transparent_io,
            ords,
            hashes,
        );
    }
    return tr.get_txids(
        &owner.host.catalog,
        addrs,
        start_h,
        end_h,
        null,
        owner.transparent_io,
        ords,
        hashes,
    );
}

fn query_deltas(
    owner: anytype,
    tr: *const transparent.TransparentIndex,
    addrs: []const addr.AddrKey,
    start_h: u32,
    end_h: u32,
    out: []transparent.DeltaHit,
) transparent.Error![]transparent.DeltaHit {
    assert(start_h <= end_h);
    if (owner.transparent_store) |store| {
        return tr.get_deltas(
            &owner.host.catalog,
            addrs,
            start_h,
            end_h,
            store,
            owner.transparent_io,
            out,
        );
    }
    return tr.get_deltas(
        &owner.host.catalog,
        addrs,
        start_h,
        end_h,
        null,
        owner.transparent_io,
        out,
    );
}

fn query_spent(
    owner: anytype,
    tr: *const transparent.TransparentIndex,
    txid: c.Hash,
    vout: u32,
) transparent.Error!?transparent.SpentHit {
    assert(tr.status == .ready);
    if (!tr.limits.enable_spent_index) return error.SpentIndexDisabled;
    if (owner.lookup.full) |arch| {
        const raw_opt = arch.lookup_raw(&owner.host.catalog, txid) catch
            return error.IndexOutOfSync;
        const raw = raw_opt orelse return null;
        if (raw.location.height >= tr.block_count) return error.IndexOutOfSync;
        const tx_ord = tr.block_tx_start(raw.location.height) + raw.location.tx_index;
        if (owner.transparent_store) |store| {
            return tr.get_spent_info_by_ord(
                &owner.host.catalog,
                tx_ord,
                vout,
                store,
                owner.transparent_io,
            );
        }
        return tr.get_spent_info_by_ord(
            &owner.host.catalog,
            tx_ord,
            vout,
            null,
            owner.transparent_io,
        );
    }
    if (tr.tx_count > 65_536) return error.IndexUnavailable;
    if (owner.transparent_store) |store| {
        return tr.get_spent_info(&owner.host.catalog, txid, vout, store, owner.transparent_io);
    }
    return tr.get_spent_info(&owner.host.catalog, txid, vout, null, owner.transparent_io);
}

// =============================================================================
// Request Decoders
// =============================================================================

fn parse_addr_request(
    raw: []const u8,
    network: rules.Network,
    out_addrs: *[max_request_addresses]addr.AddrKey,
    allow_range: bool,
    allow_chain_info: bool,
) Error!ParsedAddrReq {
    var sc = json.Scanner.init(raw) catch return error.InvalidParams;
    const span = sc.scan_value() catch return error.InvalidParams;
    sc.expect_eof() catch return error.InvalidParams;
    if (span.kind == .string) {
        out_addrs[0] = try parse_json_addr_string(span.raw, network);
        assert(out_addrs[0].is_valid());
        return .{ .addr_count = 1 };
    }
    if (span.kind != .object) return error.InvalidParams;
    return parse_addr_object(span.raw, network, out_addrs, allow_range, allow_chain_info);
}

fn parse_addr_object(
    raw: []const u8,
    network: rules.Network,
    out_addrs: *[max_request_addresses]addr.AddrKey,
    allow_range: bool,
    allow_chain_info: bool,
) Error!ParsedAddrReq {
    var sc = json.Scanner.init(raw) catch return error.InvalidParams;
    sc.expect_byte('{') catch return error.InvalidParams;
    sc.skip_ws();
    var req = ParsedAddrReq{ .addr_count = 0 };
    var saw_addresses = false;
    if (sc.peek() == '}') return error.InvalidParams;

    var fields: u32 = 0;
    while (fields < 16) : (fields += 1) {
        const key_span = sc.scan_value() catch return error.InvalidParams;
        if (key_span.kind != .string) return error.InvalidParams;
        sc.skip_ws();
        sc.expect_byte(':') catch return error.InvalidParams;
        const val_span = sc.scan_value() catch return error.InvalidParams;

        var key_buf: [32]u8 = undefined;
        const key = json.unescape_string(key_span.raw, &key_buf) catch return error.InvalidParams;
        if (std.mem.eql(u8, key, "addresses")) {
            if (saw_addresses or val_span.kind != .array) return error.InvalidParams;
            req.addr_count = try parse_addr_array(val_span.raw, network, out_addrs);
            saw_addresses = true;
        } else if (allow_range and std.mem.eql(u8, key, "start")) {
            if (val_span.kind != .null_val) {
                if (val_span.kind != .number) return error.InvalidParams;
                req.start = json.parse_u32(val_span.raw) catch return error.InvalidParams;
            }
        } else if (allow_range and std.mem.eql(u8, key, "end")) {
            if (val_span.kind != .null_val) {
                if (val_span.kind != .number) return error.InvalidParams;
                req.end = json.parse_u32(val_span.raw) catch return error.InvalidParams;
            }
        } else if (allow_chain_info and std.mem.eql(u8, key, "chainInfo")) {
            if (val_span.kind != .bool_val) return error.InvalidParams;
            req.chain_info = json.parse_bool(val_span.raw) catch return error.InvalidParams;
        } else {
            return error.InvalidParams;
        }
        sc.skip_ws();
        const next = sc.peek() orelse return error.InvalidParams;
        if (next == '}') {
            sc.pos += 1;
            break;
        }
        sc.expect_byte(',') catch return error.InvalidParams;
    }
    sc.expect_eof() catch return error.InvalidParams;
    if (!saw_addresses) return error.InvalidParams;
    assert(req.addr_count <= max_request_addresses);
    return req;
}

fn parse_addr_array(
    raw: []const u8,
    network: rules.Network,
    out_addrs: *[max_request_addresses]addr.AddrKey,
) Error!u32 {
    var sc = json.Scanner.init(raw) catch return error.InvalidParams;
    sc.expect_byte('[') catch return error.InvalidParams;
    sc.skip_ws();
    if (sc.peek() == ']') {
        sc.pos += 1;
        sc.expect_eof() catch return error.InvalidParams;
        return 0;
    }
    var count: u32 = 0;
    while (count < max_request_addresses + 1) {
        if (count >= max_request_addresses) return error.ResponseTooLarge;
        const item = sc.scan_value() catch return error.InvalidParams;
        if (item.kind != .string) return error.InvalidParams;
        out_addrs[count] = try parse_json_addr_string(item.raw, network);
        count += 1;
        sc.skip_ws();
        const next = sc.peek() orelse return error.InvalidParams;
        if (next == ']') {
            sc.pos += 1;
            break;
        }
        sc.expect_byte(',') catch return error.InvalidParams;
    }
    sc.expect_eof() catch return error.InvalidParams;
    assert(count <= max_request_addresses);
    return count;
}

fn parse_json_addr_string(raw: []const u8, network: rules.Network) Error!addr.AddrKey {
    var str_buf: [addr.max_pq_lookup_bytes + 4]u8 = undefined;
    const text = json.unescape_string(raw, &str_buf) catch return error.InvalidAddress;
    const key = addr.parse_address(text, network) catch return error.InvalidAddress;
    assert(key.is_valid());
    assert(text.len > 0);
    return key;
}

fn parse_spent_request(raw: []const u8) Error!ParsedSpentReq {
    var sc = json.Scanner.init(raw) catch return error.InvalidParams;
    sc.expect_byte('{') catch return error.InvalidParams;
    sc.skip_ws();
    var txid_opt: ?c.Hash = null;
    var index_opt: ?u32 = null;
    if (sc.peek() == '}') return error.InvalidParams;

    var fields: u32 = 0;
    while (fields < 8) : (fields += 1) {
        const key_span = sc.scan_value() catch return error.InvalidParams;
        if (key_span.kind != .string) return error.InvalidParams;
        sc.skip_ws();
        sc.expect_byte(':') catch return error.InvalidParams;
        const val_span = sc.scan_value() catch return error.InvalidParams;

        var key_buf: [16]u8 = undefined;
        const key = json.unescape_string(key_span.raw, &key_buf) catch return error.InvalidParams;
        if (std.mem.eql(u8, key, "txid")) {
            if (txid_opt != null or val_span.kind != .string) return error.InvalidParams;
            var hex_buf: [64]u8 = undefined;
            const hex = json.unescape_string(val_span.raw, &hex_buf) catch
                return error.InvalidParams;
            txid_opt = json.decode_display_hash(hex) catch return error.InvalidParams;
        } else if (std.mem.eql(u8, key, "index")) {
            if (index_opt != null or val_span.kind != .number) return error.InvalidParams;
            index_opt = json.parse_u32(val_span.raw) catch return error.InvalidParams;
        } else {
            return error.InvalidParams;
        }
        sc.skip_ws();
        const next = sc.peek() orelse return error.InvalidParams;
        if (next == '}') {
            sc.pos += 1;
            break;
        }
        sc.expect_byte(',') catch return error.InvalidParams;
    }
    sc.expect_eof() catch return error.InvalidParams;
    const txid = txid_opt orelse return error.InvalidParams;
    const index = index_opt orelse return error.InvalidParams;
    assert(txid.len == 32);
    return .{ .txid = txid, .index = index };
}

/// Exact Zakura `build_height_range` semantics (`end == 0` or null means tip height).
fn resolve_height_range(
    start_opt: ?u32,
    end_opt: ?u32,
    tip_height: u32,
) Error!struct { start: u32, end: u32 } {
    const start = @min(start_opt orelse 0, tip_height);
    const end = if (end_opt == null or end_opt.? == 0)
        tip_height
    else
        @min(end_opt.?, tip_height);
    if (start > end) return error.InvalidParams;
    assert(start <= end and end <= tip_height);
    return .{ .start = start, .end = end };
}

// =============================================================================
// On-The-Fly Mempool Overlay (`getaddressmempool`)
// =============================================================================

fn collect_mempool_deltas(
    work: *Workspace,
    owner: anytype,
    wanted: []const addr.AddrKey,
) Error![]const MempoolDelta {
    const pool = &owner.pending.pool;
    const ids = pool.ordered_txids(&work.pool_ids) catch return error.InternalError;
    const out = work.mempool_buf();
    var count: u32 = 0;

    for (ids) |txid| {
        const entry = pool.get(txid) orelse continue;
        var r = c.Reader.init(entry.raw) catch return error.CorruptIndex;
        const btx = block_tx.BlockTx.read(&r) catch return error.CorruptIndex;
        try scan_mempool_inputs(&btx, txid, entry.added_time, owner, wanted, out, &count);
        try scan_mempool_outputs(&btx, txid, entry.added_time, wanted, out, &count);
    }
    assert(count <= out.len);
    assert(ids.len <= work.pool_ids.len);
    return out[0..count];
}

fn scan_mempool_inputs(
    btx: *const block_tx.BlockTx,
    txid: c.Hash,
    timestamp: u32,
    owner: anytype,
    wanted: []const addr.AddrKey,
    out: []MempoolDelta,
    count: *u32,
) Error!void {
    assert(count.* <= out.len);
    switch (btx.*) {
        .legacy => |*l| {
            var r = c.Reader.init(l.inputs) catch return error.CorruptIndex;
            var vin: u32 = 0;
            while (vin < l.input_count) : (vin += 1) {
                const inp = tx.Input.read(&r) catch return error.CorruptIndex;
                try record_mempool_spend(
                    owner,
                    txid,
                    vin,
                    timestamp,
                    inp.prev.hash,
                    inp.prev.index,
                    false,
                    wanted,
                    out,
                    count,
                );
            }
        },
        .v7 => |*v| {
            const tr = &v.view.transparent;
            var vin: u32 = 0;
            while (vin < tr.input_count) : (vin += 1) {
                const inp = tr.legacy_input(vin);
                try record_mempool_spend(
                    owner,
                    txid,
                    vin,
                    timestamp,
                    inp.prev.hash,
                    inp.prev.index,
                    false,
                    wanted,
                    out,
                    count,
                );
            }
            var j: u32 = 0;
            while (j < tr.pq_input_count) : (j += 1) {
                const inp = tr.pq_input(j);
                try record_mempool_spend(
                    owner,
                    txid,
                    tr.input_count + j,
                    timestamp,
                    inp.prev.hash,
                    inp.prev.index,
                    true,
                    wanted,
                    out,
                    count,
                );
            }
        },
    }
    assert(count.* <= out.len);
}

fn record_mempool_spend(
    owner: anytype,
    txid: c.Hash,
    vin: u32,
    timestamp: u32,
    prev_txid: c.Hash,
    prev_vout: u32,
    is_pq: bool,
    wanted: []const addr.AddrKey,
    out: []MempoolDelta,
    count: *u32,
) Error!void {
    const resolved = (try resolve_prevout_for_mempool(owner, prev_txid, prev_vout, is_pq)) orelse
        return;
    if (!matches_any(wanted, resolved.key)) return;
    if (count.* >= out.len) return error.ResponseTooLarge;
    out[count.*] = .{
        .key = resolved.key,
        .txid = txid,
        .index = vin,
        .satoshis = -@as(i64, @intCast(resolved.value)),
        .timestamp = timestamp,
        .prevtxid = prev_txid,
        .prevout = prev_vout,
    };
    count.* += 1;
    assert(count.* <= out.len);
}

fn resolve_prevout_for_mempool(
    owner: anytype,
    prev_txid: c.Hash,
    prev_vout: u32,
    is_pq: bool,
) Error!?struct { key: addr.AddrKey, value: u64 } {
    // Check unconfirmed parent inside mempool first, then confirmed UTXO index.
    if (owner.pending.pool.get(prev_txid)) |parent| {
        var r = c.Reader.init(parent.raw) catch return error.CorruptIndex;
        const btx = block_tx.BlockTx.read(&r) catch return error.CorruptIndex;
        const std_tx = btx.standard_tx();
        if (!is_pq and prev_vout < std_tx.output_count) {
            var ordr = c.Reader.init(std_tx.outputs) catch return error.CorruptIndex;
            var i: u32 = 0;
            while (i <= prev_vout) : (i += 1) {
                const o = tx.Output.read(&ordr) catch return error.CorruptIndex;
                if (i == prev_vout) {
                    const key = addr.classify_legacy_script(o.script) orelse return null;
                    return .{ .key = key, .value = @intCast(o.value) };
                }
            }
        } else if (is_pq and btx == .v7 and prev_vout >= std_tx.output_count) {
            const j = prev_vout - std_tx.output_count;
            if (j < btx.v7.view.transparent.pq_output_count) {
                const pq_out = btx.v7.view.transparent.pq_output(j);
                const key = addr.AddrKey.from_pq(pq_out.format, pq_out.scheme, pq_out.commitment);
                return .{ .key = key, .value = pq_out.value };
            }
        }
    }
    const uindex = &owner.host.index;
    const key_id = if (is_pq)
        pq_state.pq_outpoint(prev_txid, prev_vout)
    else
        idx.outpoint(prev_txid, prev_vout);
    const coin = uindex.lookup(key_id, false) catch return null;
    const addr_key = if (is_pq) blk: {
        const lock = pq_state.decode_pq_lock(coin.script) catch return error.CorruptIndex;
        break :blk addr.AddrKey.from_pq(lock.format, lock.scheme, lock.commitment);
    } else addr.classify_legacy_script(coin.script) orelse return null;
    assert(coin.amount >= 0);
    return .{ .key = addr_key, .value = @intCast(coin.amount) };
}

fn scan_mempool_outputs(
    btx: *const block_tx.BlockTx,
    txid: c.Hash,
    timestamp: u32,
    wanted: []const addr.AddrKey,
    out: []MempoolDelta,
    count: *u32,
) Error!void {
    const std_tx = btx.standard_tx();
    var r = c.Reader.init(std_tx.outputs) catch return error.CorruptIndex;
    var vout: u32 = 0;
    while (vout < std_tx.output_count) : (vout += 1) {
        const o = tx.Output.read(&r) catch return error.CorruptIndex;
        const key = addr.classify_legacy_script(o.script) orelse continue;
        if (!matches_any(wanted, key)) continue;
        if (count.* >= out.len) return error.ResponseTooLarge;
        out[count.*] = .{
            .key = key,
            .txid = txid,
            .index = vout,
            .satoshis = o.value,
            .timestamp = timestamp,
            .prevtxid = null,
            .prevout = 0,
        };
        count.* += 1;
    }
    if (btx.* == .v7) {
        const tr = &btx.v7.view.transparent;
        var j: u32 = 0;
        while (j < tr.pq_output_count) : (j += 1) {
            const pq_out = tr.pq_output(j);
            const key = addr.AddrKey.from_pq(pq_out.format, pq_out.scheme, pq_out.commitment);
            if (!matches_any(wanted, key)) continue;
            if (count.* >= out.len) return error.ResponseTooLarge;
            out[count.*] = .{
                .key = key,
                .txid = txid,
                .index = tr.output_count + j,
                .satoshis = @intCast(pq_out.value),
                .timestamp = timestamp,
                .prevtxid = null,
                .prevout = 0,
            };
            count.* += 1;
        }
    }
    assert(count.* <= out.len);
}

fn matches_any(wanted: []const addr.AddrKey, key: addr.AddrKey) bool {
    assert(key.is_valid());
    for (wanted) |w| {
        if (w.eql(key)) return true;
    }
    assert(wanted.len <= max_request_addresses);
    return false;
}

// =============================================================================
// JSON Encoders (Matching Zakura / zcashd Field Names & Order)
// =============================================================================

fn write_balance_json(w: *json.Writer, bal: transparent.Balance) json.Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("balance", true);
    try w.put_int(u64, bal.balance_zat);
    try w.put_key("received", false);
    try w.put_int(u64, bal.received_zat);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_utxos_json(
    w: *json.Writer,
    owner: anytype,
    hits: []const transparent.UtxoHit,
    chain_info: bool,
) json.Error!void {
    const before = w.pos;
    if (chain_info) {
        try w.put_byte('{');
        try w.put_key("utxos", true);
    }
    try w.put_byte('[');
    var addr_buf: [addr.max_formatted_addr_bytes]u8 = undefined;
    for (hits, 0..) |hit, i| {
        if (i > 0) try w.put_byte(',');
        const formatted = addr.format_address(hit.key, owner.host.network, &addr_buf) catch
            return error.InvalidString;
        const script_bytes: []const u8 = if (hit.key.is_pq()) &.{} else blk: {
            if (owner.host.index.lookup(idx.outpoint(hit.txid, hit.vout), false)) |coin| {
                break :blk coin.script;
            } else |_| {
                break :blk &.{};
            }
        };
        try w.put_byte('{');
        try w.put_key("address", true);
        try w.put_string(formatted);
        try w.put_key("txid", false);
        try w.put_hash_display(hit.txid);
        try w.put_key("outputIndex", false);
        try w.put_int(u32, hit.vout);
        try w.put_key("script", false);
        try w.put_hex_string(script_bytes);
        try w.put_key("satoshis", false);
        try w.put_int(u64, hit.value_zat);
        try w.put_key("height", false);
        try w.put_int(u32, hit.height);
        try w.put_byte('}');
    }
    try w.put_byte(']');
    if (chain_info) {
        try w.put_key("hash", false);
        try w.put_hash_display(owner.host.catalog.tip());
        try w.put_key("height", false);
        try w.put_int(u32, owner.host.catalog.height);
        try w.put_byte('}');
    }
    assert(w.pos > before);
}

fn write_txids_json(w: *json.Writer, hashes: []const c.Hash) json.Error!void {
    const before = w.pos;
    try w.put_byte('[');
    for (hashes, 0..) |h, i| {
        if (i > 0) try w.put_byte(',');
        try w.put_hash_display(h);
    }
    try w.put_byte(']');
    assert(w.pos > before);
    assert(w.bytes[before] == '[');
}

fn write_deltas_json(
    w: *json.Writer,
    owner: anytype,
    hits: []const transparent.DeltaHit,
    start_h: u32,
    end_h: u32,
    chain_info: bool,
) json.Error!void {
    const before = w.pos;
    if (chain_info) {
        try w.put_byte('{');
        try w.put_key("deltas", true);
    }
    try w.put_byte('[');
    var addr_buf: [addr.max_formatted_addr_bytes]u8 = undefined;
    for (hits, 0..) |hit, i| {
        if (i > 0) try w.put_byte(',');
        const formatted = addr.format_address(hit.key, owner.host.network, &addr_buf) catch
            return error.InvalidString;
        try w.put_byte('{');
        try w.put_key("satoshis", true);
        try w.put_int(i64, hit.satoshis);
        try w.put_key("txid", false);
        try w.put_hash_display(hit.txid);
        try w.put_key("index", false);
        try w.put_int(u32, hit.io_index);
        try w.put_key("blockindex", false);
        try w.put_int(u32, hit.block_index);
        try w.put_key("height", false);
        try w.put_int(u32, hit.height);
        try w.put_key("address", false);
        try w.put_string(formatted);
        try w.put_byte('}');
    }
    try w.put_byte(']');
    if (chain_info) {
        try w.put_key("start", false);
        try write_range_anchor(w, owner.host.catalog.entries[start_h].hash, start_h);
        try w.put_key("end", false);
        try write_range_anchor(w, owner.host.catalog.entries[end_h].hash, end_h);
        try w.put_byte('}');
    }
    assert(w.pos > before);
}

fn write_range_anchor(w: *json.Writer, hash: c.Hash, height: u32) json.Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("hash", true);
    try w.put_hash_display(hash);
    try w.put_key("height", false);
    try w.put_int(u32, height);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_mempool_json(
    w: *json.Writer,
    network: rules.Network,
    items: []const MempoolDelta,
) json.Error!void {
    const before = w.pos;
    try w.put_byte('[');
    var addr_buf: [addr.max_formatted_addr_bytes]u8 = undefined;
    for (items, 0..) |item, i| {
        if (i > 0) try w.put_byte(',');
        const formatted = addr.format_address(item.key, network, &addr_buf) catch
            return error.InvalidString;
        try w.put_byte('{');
        try w.put_key("address", true);
        try w.put_string(formatted);
        try w.put_key("txid", false);
        try w.put_hash_display(item.txid);
        try w.put_key("index", false);
        try w.put_int(u32, item.index);
        try w.put_key("satoshis", false);
        try w.put_int(i64, item.satoshis);
        try w.put_key("timestamp", false);
        try w.put_int(u32, item.timestamp);
        if (item.prevtxid) |prev| {
            try w.put_key("prevtxid", false);
            try w.put_hash_display(prev);
            try w.put_key("prevout", false);
            try w.put_int(u32, item.prevout);
        }
        try w.put_byte('}');
    }
    try w.put_byte(']');
    assert(w.pos > before);
    assert(w.bytes[before] == '[');
}

fn write_spent_json(w: *json.Writer, hit: transparent.SpentHit) json.Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("txid", true);
    try w.put_hash_display(hit.spend_txid);
    try w.put_key("index", false);
    try w.put_int(u32, hit.vin);
    try w.put_key("height", false);
    try w.put_int(u32, hit.height);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn map_index_error(err: transparent.Error) Error {
    const out: Error = switch (err) {
        error.IndexUnavailable => error.IndexUnavailable,
        error.IndexOutOfSync => error.IndexOutOfSync,
        error.SpentIndexDisabled => error.SpentIndexDisabled,
        error.ResponseTooLarge, error.BufferTooSmall => error.ResponseTooLarge,
        error.InvalidConfig => error.InvalidParams,
        else => error.CorruptIndex,
    };
    assert(@intFromError(out) != 0);
    assert(@intFromError(err) != 0);
    return out;
}

fn map_json_error(err: json.Error) Error {
    const out: Error = switch (err) {
        error.NoSpace, error.LimitExceeded => error.ResponseTooLarge,
        else => error.InternalError,
    };
    assert(out == error.ResponseTooLarge or out == error.InternalError);
    assert(@intFromError(err) != 0);
    return out;
}
