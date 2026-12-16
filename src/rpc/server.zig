//! Authenticated HTTP/JSON-RPC boundary. Each call consumes a complete
//! request and yields one immutable response in the connection's output area.
//! The caller owns transport deadlines, credentials, and all memory.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const rpc = @import("wire/root.zig");
const query = @import("query/root.zig");
const control = @import("control/root.zig");
const addresses = @import("addresses.zig");
const coins = @import("coins.zig");
const subtrees = @import("subtrees.zig");
const inventory = @import("pool.zig");
const mining = @import("template/root.zig");
const block_tx = @import("../consensus/root.zig").block_transaction;
const service = @import("../node/root.zig").service;
const encoder = std.base64.standard.Encoder;
const cookie_prefix = "__cookie__:";
const auth_prefix = "Basic ";
const raw_len = cookie_prefix.len + 64;
const auth_len = auth_prefix.len + encoder.calcSize(raw_len);
const Header = [auth_len]u8;
const no_content = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
pub const max_in = rpc.max_http_request_bytes;
pub const max_out = rpc.max_http_response_bytes;

pub const Cookie = struct {
    bytes: [raw_len]u8,
    header: Header,

    pub fn init(self: *Cookie, nonce: [32]u8) void {
        const value = std.fmt.bytesToHex(nonce, .lower);
        self.bytes = cookie_prefix.* ++ value;
        @memcpy(self.header[0..auth_prefix.len], auth_prefix);
        const dst = self.header[auth_prefix.len..];
        const encoded = encoder.encode(dst, &self.bytes);
        assert(encoded.len + auth_prefix.len == auth_len);
        assert(encoded.ptr == dst.ptr);
    }

    pub fn matches(self: *const Cookie, value: ?[]const u8) bool {
        const raw = value orelse return false;
        if (raw.len != self.header.len) return false;
        assert(raw.len > auth_prefix.len);
        comptime assert(auth_len <= 128);
        return std.crypto.timing_safe.eql(Header, self.header, raw[0..auth_len].*);
    }

    pub fn clear(self: *Cookie) void {
        std.crypto.secureZero(u8, &self.header);
        std.crypto.secureZero(u8, &self.bytes);
        assert(self.bytes[0] == 0);
        assert(self.header[0] == 0);
    }
};

const Response = union(enum) {
    value: rpc.Reply,
    failure: rpc.RpcError,
};

fn reject(code: rpc.ErrorCode, message: []const u8) Response {
    assert(@intFromEnum(code) < 0);
    assert(message.len != 0);
    return .{ .failure = rpc.RpcError.from_code(code, message) };
}

pub const Workspace = struct {
    scratch: rpc.Scratch,
    reader: query.Workspace,
    pool: inventory.Workspace,
    control_work: control.Workspace,
    address_work: addresses.Workspace,
    unconfirmed: block_tx.BlockTx,
    response_json: [rpc.max_server_json_bytes]u8,

    pub fn init(self: *Workspace) void {
        self.scratch = .{};
        self.reader.init();
        self.control_work.init();
        comptime assert(max_in >= 2 * c.max_block);
        comptime assert(max_out >= 2 * c.max_block);
    }

    // A null response asks for more input. Every other outcome closes the
    // connection after writing the returned bytes. Never process a prefix
    // of an ambiguous or pipelined HTTP request.
    pub fn handle(
        self: *Workspace,
        owner: anytype,
        cookie: *const Cookie,
        input: []const u8,
        out: []u8,
        now: u32,
        peers: []const rpc.PeerInfo,
    ) !?[]const u8 {
        assert(input.len <= max_in);
        assert(out.len >= max_out);
        const parsed = rpc.parse_http_frame(input, rpc.max_http_body_bytes) catch |err|
            return try http_error(out, rpc.http_error_status(err));
        const frame = switch (parsed) {
            .incomplete => return null,
            .ready => |ready| ready,
        };
        if (input.len != frame.total_bytes) return try http_error(out, .bad_request);
        if (!cookie.matches(frame.authorization)) return try http_error(out, .unauthorized);
        if (!std.mem.eql(u8, frame.target, "/")) return try http_error(out, .not_found);
        const decoded = rpc.decode_endpoint_request(frame.body, &self.scratch);
        switch (decoded) {
            .failure => |f| return try rpc.encode_http_error(
                out,
                f.http_status,
                f.version,
                f.id,
                f.rpc_error(),
                false,
            ),
            .request => |*r| {
                const response = self.dispatch(owner, &r.call, now, peers);
                if (r.id.is_notification()) return no_content;
                return try encode(out, r, response);
            },
        }
    }

    fn dispatch(
        self: *Workspace,
        owner: anytype,
        call: *const rpc.EndpointCall,
        now: u32,
        peers: []const rpc.PeerInfo,
    ) Response {
        owner.refresh() catch |err| return reject(.database, @errorName(err));
        assert(owner.pending.stamp.same(owner.host.index.stamp));
        assert(!owner.host.stopped);
        return switch (call.*) {
            .control => |*ctrl_call| self.dispatch_control(owner, ctrl_call, now, peers),
            .core => |*core_call| self.dispatch_core(owner, core_call, now, peers),
        };
    }

    fn dispatch_core(
        self: *Workspace,
        owner: anytype,
        call: *const rpc.Call,
        now: u32,
        peers: []const rpc.PeerInfo,
    ) Response {
        assert(owner.pending.stamp.same(owner.host.index.stamp));
        assert(!owner.host.stopped);
        const buf = &owner.memory.raw;
        switch (call.*) {
            .getblocktemplate, .getmininginfo => return self.template(owner, call, now),
            .getpeerinfo => return .{ .value = .{ .peer_info = peers } },
            .getrawmempool => |p| {
                const view = self.pool.report(&owner.pending.pool, p.verbose) catch |err|
                    return reject(.internal_error, @errorName(err));
                return .{ .value = .{ .raw_mempool = view } };
            },
            .sendrawtransaction => |p| {
                const raw = p.decode_bytes(buf) catch return reject(.deserialization, "Bad hex");
                const receipt = owner.submit(raw, now) catch |err| switch (err) {
                    error.AlreadyConfirmed => return reject(
                        .verify_already_in_chain,
                        "Confirmed",
                    ),
                    error.AlreadyPresent => return reject(.verify, "Already in mempool"),
                    else => return reject(.verify_rejected, @errorName(err)),
                };
                return .{ .value = .{ .send_raw_transaction = receipt.ids.txid } };
            },
            .submitblock => |p| {
                const raw = p.decode_bytes(buf) catch return reject(.deserialization, "Bad hex");
                owner.accept(raw, now) catch |err| {
                    if (owner.host.stopped) return reject(.database, @errorName(err));
                    return .{ .value = .{ .submit_block = .{ .rejected = @errorName(err) } } };
                };
                return .{ .value = .{ .submit_block = .accepted } };
            },
            .generate => |p| {
                if (p.max_tries == 0) return reject(.invalid_parameter, "Zero tries");
                const ids = owner.generate(p.num_blocks, now) catch |err| switch (err) {
                    error.GenerateLimit => return reject(.invalid_parameter, "Use 1 to 256 blocks"),
                    error.PrivateNetworkOnly => return reject(.method_not_found, "Regtest only"),
                    else => return reject(.database, @errorName(err)),
                };
                return .{ .value = .{ .generate = ids } };
            },
            else => return self.read(owner, call, now, peers),
        }
    }

    fn utxo_info(self: *Workspace, owner: anytype) control.Error![]const u8 {
        const h = owner.host;
        assert(owner.pending.stamp.same(h.index.stamp));
        assert(!h.stopped);
        if (owner.utxos) |cache| {
            const info = cache.get(&h.head, &h.index) catch |err| return switch (err) {
                error.NotSynced, error.Poisoned, error.StaleStats => error.IndexOutOfSync,
                else => error.CorruptIndex,
            };
            return control.encode_txoutset_values(&info, &self.response_json);
        }
        return control.encode_txoutset_info(
            &self.control_work,
            &h.head,
            &h.index,
            &self.response_json,
        );
    }

    fn dispatch_control(
        self: *Workspace,
        owner: anytype,
        call: *const rpc.ControlCall,
        now: u32,
        peers: []const rpc.PeerInfo,
    ) Response {
        assert(owner.pending.stamp.same(owner.host.index.stamp));
        assert(!owner.host.stopped);
        return switch (call.*) {
            .gettxout,
            .getbestblockheightandhash,
            .z_getsubtreesbyindex,
            => self.dispatch_state(owner, call),
            .getaddressbalance,
            .getaddressutxos,
            .getaddresstxids,
            .getaddressdeltas,
            .getaddressmempool,
            .getspentinfo,
            => self.dispatch_address(owner, call),
            else => self.dispatch_stats(owner, call, now, peers),
        };
    }

    fn dispatch_stats(
        self: *Workspace,
        owner: anytype,
        call: *const rpc.ControlCall,
        now: u32,
        peers: []const rpc.PeerInfo,
    ) Response {
        assert(owner.pending.stamp.same(owner.host.index.stamp));
        assert(!owner.host.stopped);
        const head = &owner.host.head;
        const cat = &owner.host.catalog;
        const win = if (owner.indexed) &owner.lookup.window else null;
        const full = if (owner.indexed) owner.lookup.full else null;
        const dst = &self.response_json;
        return switch (call.*) {
            .getdifficulty => blk: {
                const diff = control.difficulty_at(head, now) catch |err|
                    break :blk .{ .failure = control.to_rpc_error(err) };
                break :blk .{ .value = .{ .difficulty = diff } };
            },
            .getblockstats => |params| blk: {
                const work = &self.control_work;
                const result = if (full) |archive|
                    control.encode_block_stats_archive(work, cat, head, archive, params, dst)
                else
                    control.encode_block_stats_window(work, cat, head, win, params, dst);
                const out = result catch |err| break :blk .{ .failure = control.to_rpc_error(err) };
                break :blk .{ .value = .{ .block_stats = out } };
            },
            .getchaintxstats => |params| blk: {
                const result = if (full) |archive|
                    control.encode_chain_tx_stats_archive(cat, archive, params, dst)
                else
                    control.encode_chain_tx_stats_window(cat, win, params, dst);
                const out = result catch |err| break :blk .{ .failure = control.to_rpc_error(err) };
                break :blk .{ .value = .{ .chain_tx_stats = out } };
            },
            .getmempoolinfo => blk: {
                const out = control.encode_mempool_info(
                    head,
                    &owner.pending.pool,
                    &self.response_json,
                ) catch |err| break :blk .{ .failure = control.to_rpc_error(err) };
                break :blk .{ .value = .{ .mempool_info = out } };
            },
            .gettxoutsetinfo => blk: {
                const out = self.utxo_info(owner) catch |err|
                    break :blk .{ .failure = control.to_rpc_error(err) };
                break :blk .{ .value = .{ .txoutset_info = out } };
            },
            .getnetworkinfo => blk: {
                const opts: control.NetworkOptions = .{
                    .network_active = true,
                    .local_relay = owner.indexed,
                };
                const out = control.encode_network_info(
                    head,
                    peers,
                    opts,
                    &self.response_json,
                ) catch |err| break :blk .{ .failure = control.to_rpc_error(err) };
                break :blk .{ .value = .{ .network_info = out } };
            },
            else => unreachable,
        };
    }

    fn dispatch_state(self: *Workspace, owner: anytype, call: *const rpc.ControlCall) Response {
        const host = owner.host;
        const head = &host.head;
        const height = head.chain.height;
        const buf = &self.response_json;
        assert(!host.stopped and height == host.catalog.height);
        assert(std.mem.eql(u8, &head.chain.tip, &host.catalog.tip()));
        return switch (call.*) {
            .gettxout => |p| blk: {
                const out = coins.encode(owner, p.txid, p.n, p.include_mempool, buf) catch |err|
                    break :blk .{ .failure = coins.to_rpc_error(err) };
                break :blk .{ .value = .{ .tx_out = out } };
            },
            .getbestblockheightandhash => blk: {
                const out = subtrees.tip(height, head.chain.tip, buf) catch
                    return reject(.internal_error, "Cannot encode chain tip");
                break :blk .{ .value = .{ .height_and_hash = out } };
            },
            .z_getsubtreesbyindex => |p| blk: {
                const pool: @import("../state/root.zig").index.Pool = switch (p.pool) {
                    .sapling => .sapling,
                    .orchard => .orchard,
                    .ironwood => .ironwood,
                };
                const sizes = head.notes.sizes();
                const out = subtrees.subtrees(
                    &host.memory.subtrees,
                    pool,
                    sizes[@intFromEnum(pool)],
                    height,
                    p.start_index,
                    p.limit,
                    buf,
                ) catch |err| switch (err) {
                    error.SubtreeMismatch => return reject(.database, "Subtree index mismatch"),
                    error.NoSpace => return reject(.response_too_large, "Reduce subtree limit"),
                    else => return reject(.internal_error, "Cannot encode subtrees"),
                };
                break :blk .{ .value = .{ .subtrees = out } };
            },
            else => unreachable,
        };
    }

    fn dispatch_address(
        self: *Workspace,
        owner: anytype,
        call: *const rpc.ControlCall,
    ) Response {
        assert(!owner.host.stopped);
        assert(owner.pending.stamp.same(owner.host.index.stamp));
        const buf = &self.response_json;
        const result: addresses.Error![]const u8 = switch (call.*) {
            .getaddressbalance => |p| addresses.encode_balance(&self.address_work, owner, p, buf),
            .getaddressutxos => |p| addresses.encode_utxos(&self.address_work, owner, p, buf),
            .getaddresstxids => |p| addresses.encode_txids(&self.address_work, owner, p, buf),
            .getaddressdeltas => |p| addresses.encode_deltas(&self.address_work, owner, p, buf),
            .getaddressmempool => |p| addresses.encode_mempool(&self.address_work, owner, p, buf),
            .getspentinfo => |p| addresses.encode_spent_info(owner, p, buf),
            else => unreachable,
        };
        const out = result catch |err| return .{ .failure = addresses.to_rpc_error(err) };
        return .{ .value = .{ .address_result = out } };
    }

    fn template(self: *Workspace, owner: anytype, call: *const rpc.Call, now: u32) Response {
        const parent = &owner.host.head;
        assert(owner.pending.stamp.same(owner.host.index.stamp));
        const pool = &owner.pending.pool;
        if (call.* == .getmininginfo) {
            const info = mining.reply_mining_info_at(
                parent,
                pool,
                now,
                &self.response_json,
            ) catch |err| return .{ .failure = mining.to_rpc_error(err) };
            return .{ .value = info };
        }
        assert(call.* == .getblocktemplate);
        const request = mining.parse_template_request(call.getblocktemplate) catch |err|
            return .{ .failure = mining.to_rpc_error(err) };
        const raw = owner.candidate_at(now) catch |err| return reject(.database, @errorName(err));
        const result = mining.encode_with_request(
            parent,
            raw,
            pool,
            &request,
            &self.response_json,
        ) catch |err| return .{ .failure = mining.to_rpc_error(err) };
        assert(result.len <= self.response_json.len);
        return .{ .value = .{ .block_template = result } };
    }

    fn read(
        self: *Workspace,
        owner: anytype,
        call: *const rpc.Call,
        now: u32,
        peers: []const rpc.PeerInfo,
    ) Response {
        assert(owner.pending.stamp.same(owner.host.index.stamp));
        assert(!owner.host.stopped);
        if (call.* == .getrawtransaction) {
            const p = call.getrawtransaction;
            if (p.block_hash == null) {
                if (owner.raw_transaction(p.txid)) |entry| {
                    if (!p.verbose) {
                        return .{ .value = .{ .raw_transaction = .{ .raw = entry.raw } } };
                    }
                    var r = c.Reader.init(entry.raw) catch
                        return reject(.internal_error, "Bad transaction length");
                    self.unconfirmed = block_tx.BlockTx.read(&r) catch
                        return reject(.internal_error, "Bad mempool entry");
                    if (r.left() != 0) return reject(.internal_error, "Trailing transaction data");
                    return .{ .value = .{ .raw_transaction = .{ .verbose_block_tx = .{
                        .decoded = &self.unconfirmed,
                        .confirmations = 0,
                    } } } };
                }
            }
        }
        if (!owner.indexed and call.* == .getrawtransaction) {
            return reject(.database, "Transaction index is unavailable");
        }
        var result = query.query_at(&self.reader, owner.host, &owner.lookup, call, now) catch |err|
            return .{ .failure = query.to_rpc_error(err) };
        if (result == .node_info) result.node_info.connections = @intCast(peers.len);
        return .{ .value = result };
    }
};

fn http_error(out: []u8, code: rpc.HttpStatus) ![]const u8 {
    assert(code != .ok);
    assert(out.len >= rpc.http.response_header_reserve);
    return rpc.encode_http_response(out, code, "{}", false);
}

fn encode(out: []u8, request: *const rpc.EndpointRequest, response: Response) ![]const u8 {
    assert(!request.id.is_notification());
    assert(out.len >= max_out);
    const v = request.version;
    const id = request.id;
    switch (response) {
        .failure => |failure| return rpc.encode_http_error(out, .ok, v, id, failure, false),
        .value => |value| return rpc.encode_http_reply(out, v, id, value, false) catch
            return rpc.encode_http_error(
                out,
                .ok,
                v,
                id,
                rpc.RpcError.from_code(.response_too_large, "Cannot encode response"),
                false,
            ),
    }
}

const testing = std.testing;
const node = @import("../node/root.zig").host;
const journal = @import("../storage/root.zig").journal;

fn post(buf: []u8, body: []const u8, header: []const u8) ![]const u8 {
    assert(body.len > 0);
    assert(header.len > 0);
    return std.fmt.bufPrint(buf, "POST / HTTP/1.1\r\nHost: localhost\r\n" ++
        "Content-Type: application/json\r\n" ++
        "Authorization: {s}\r\nContent-Length: {d}\r\n\r\n{s}", .{
        header,
        body.len,
        body,
    });
}

test "authenticated RPC executes exactly once and publishes durable tip and transaction lookup" {
    const alloc = testing.allocator;
    const memory = try alloc.create(node.Trial.Memory);
    defer alloc.destroy(memory);
    const scratch = try alloc.create(Workspace);
    defer alloc.destroy(scratch);
    const data = try alloc.create(service.Memory);
    defer alloc.destroy(data);
    const out = try alloc.alloc(u8, max_out);
    defer alloc.free(out);
    var raw: [2 * 65536]u8 = undefined;
    var disk = journal.FaultStore.init(raw[0..65536], raw[65536..]);
    var host: node.Trial = undefined;
    const now = 1_900_000_000;
    try host.open(memory, &disk, .regtest, @splat(1), now);
    var owner: service.Trial = undefined;
    try owner.init(&host, data, 66);
    scratch.init();
    var cookie: Cookie = undefined;
    cookie.init(@splat(0x75));
    defer cookie.clear();
    var buf: [2048]u8 = undefined;
    const body = "{\"id\":1,\"method\":\"generate\",\"params\":[3],\"jsonrpc\":\"2.0\"}";
    const first = try post(&buf, body, "Basic unknown");
    const denied = (try scratch.handle(&owner, &cookie, first, out, now, &.{})).?;
    try testing.expect(std.mem.startsWith(u8, denied, "HTTP/1.1 401"));
    try testing.expectEqual(0, host.catalog.height);
    const message = try post(&buf, body, &cookie.header);
    for (0..message.len) |i| {
        try testing.expect(try scratch.handle(
            &owner,
            &cookie,
            message[0..i],
            out,
            now,
            &.{},
        ) == null);
    }
    try testing.expectEqual(0, host.catalog.height);
    const accepted = (try scratch.handle(&owner, &cookie, message, out, now, &.{})).?;
    try testing.expect(std.mem.startsWith(u8, accepted, "HTTP/1.1 200"));
    try testing.expectEqual(3, host.catalog.height);
    try testing.expectEqual(3, owner.lookup.tip_height().?);
    try testing.expect(std.mem.indexOf(u8, accepted, &c.display(host.catalog.tip())) != null);
    const invalid = (try scratch.handle(
        &owner,
        &cookie,
        buf[0 .. message.len + 1],
        out,
        now,
        &.{},
    )).?;
    try testing.expect(std.mem.startsWith(u8, invalid, "HTTP/1.1 400"));
    const tip = host.catalog.tip();
    disk.crash_drop_unflushed();
    try host.open(memory, &disk, .regtest, @splat(0), now);
    try testing.expectEqual(tip, host.catalog.tip());
    try owner.init(&host, data, 4);
    try testing.expectEqual(3, owner.lookup.tip_height().?);
    const query_body = "{\"id\":4,\"method\":\"getblockcount\",\"params\":[]}";
    const read_back = try post(&buf, query_body, &cookie.header);
    const reply = (try scratch.handle(&owner, &cookie, read_back, out, now, &.{})).?;
    try testing.expect(std.mem.indexOf(u8, reply, "\"result\":3") != null);
}

fn http_body_of(resp: []const u8) []const u8 {
    const sep = std.mem.indexOf(u8, resp, "\r\n\r\n").?;
    assert(sep + 4 <= resp.len);
    assert(sep > 0);
    return resp[sep + 4 ..];
}

test "authenticated endpoint executes all 6 rpc_control methods accurately on real chain" {
    const alloc = testing.allocator;
    const memory = try alloc.create(node.Trial.Memory);
    defer alloc.destroy(memory);
    const scratch = try alloc.create(Workspace);
    defer alloc.destroy(scratch);
    const data = try alloc.create(service.Memory);
    defer alloc.destroy(data);
    const out = try alloc.alloc(u8, max_out);
    defer alloc.free(out);
    var raw: [2 * 65536]u8 = undefined;
    var disk = journal.FaultStore.init(raw[0..65536], raw[65536..]);
    var host: node.Trial = undefined;
    const now: u32 = 1_900_000_000;
    try host.open(memory, &disk, .regtest, @splat(2), now);
    var owner: service.Trial = undefined;
    try owner.init(&host, data, 77);
    scratch.init();
    var cookie: Cookie = undefined;
    cookie.init(@splat(0x42));
    defer cookie.clear();

    var buf: [2048]u8 = undefined;
    const gen_req = try post(
        &buf,
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"generate\",\"params\":[3]}",
        &cookie.header,
    );
    const gen_resp = (try scratch.handle(&owner, &cookie, gen_req, out, now, &.{})).?;
    try testing.expect(std.mem.startsWith(u8, gen_resp, "HTTP/1.1 200"));
    try testing.expectEqual(@as(u32, 3), host.catalog.height);

    const peers = [_]rpc.PeerInfo{
        .{ .addr = "127.0.0.1:18233", .inbound = true, .version = 170_200 },
        .{ .addr = "127.0.0.1:18234", .inbound = false, .version = 170_200 },
    };

    // Unauthenticated control call fails closed with 401.
    const unauth = try post(
        &buf,
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"getdifficulty\",\"params\":[]}",
        "Basic invalid",
    );
    const denied = (try scratch.handle(&owner, &cookie, unauth, out, now, &peers)).?;
    try testing.expect(std.mem.startsWith(u8, denied, "HTTP/1.1 401"));

    // 1) getdifficulty
    const r_diff = (try scratch.handle(&owner, &cookie, try post(
        &buf,
        "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"getdifficulty\",\"params\":[]}",
        &cookie.header,
    ), out, now, &peers)).?;
    try testing.expect(std.mem.startsWith(u8, r_diff, "HTTP/1.1 200"));
    var p_diff = try std.json.parseFromSlice(std.json.Value, alloc, http_body_of(r_diff), .{});
    defer p_diff.deinit();
    try testing.expectEqual(@as(i64, 1), p_diff.value.object.get("result").?.integer);
    try testing.expectEqual(@as(i64, 10), p_diff.value.object.get("id").?.integer);

    // 2) gettxoutsetinfo matches live active UTXO set and host.head.balances[0]
    const r_utxo = (try scratch.handle(&owner, &cookie, try post(
        &buf,
        "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"gettxoutsetinfo\",\"params\":[]}",
        &cookie.header,
    ), out, now, &peers)).?;
    try testing.expect(std.mem.startsWith(u8, r_utxo, "HTTP/1.1 200"));
    var p_utxo = try std.json.parseFromSlice(std.json.Value, alloc, http_body_of(r_utxo), .{});
    defer p_utxo.deinit();
    const uobj = p_utxo.value.object.get("result").?.object;
    try testing.expectEqual(@as(i64, 3), uobj.get("height").?.integer);
    try testing.expectEqual(@as(i64, 3), uobj.get("txouts").?.integer);
    try testing.expectEqual(@as(i64, 3), uobj.get("transactions").?.integer);
    try testing.expectEqual(host.head.balances[0], uobj.get("total_amount_zat").?.integer);

    // 3) getblockstats (unfiltered at tip -1 and filtered at height 2)
    const r_bs_tip = (try scratch.handle(&owner, &cookie, try post(
        &buf,
        "{\"jsonrpc\":\"2.0\",\"id\":120,\"method\":\"getblockstats\",\"params\":[-1]}",
        &cookie.header,
    ), out, now, &peers)).?;
    try testing.expect(std.mem.startsWith(u8, r_bs_tip, "HTTP/1.1 200"));
    var p_bs_tip = try std.json.parseFromSlice(
        std.json.Value,
        alloc,
        http_body_of(r_bs_tip),
        .{},
    );
    defer p_bs_tip.deinit();
    const btip = p_bs_tip.value.object.get("result").?.object;
    try testing.expectEqual(@as(i64, 3), btip.get("height").?.integer);
    try testing.expectEqualStrings(
        &c.display(host.catalog.tip()),
        btip.get("blockhash").?.string,
    );
    try testing.expect(btip.get("fees_available").?.bool);

    const r_bs = (try scratch.handle(&owner, &cookie, try post(
        &buf,
        "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"getblockstats\"," ++
            "\"params\":[2,[\"height\",\"txs\",\"subsidy\",\"totalfee\"]]}",
        &cookie.header,
    ), out, now, &peers)).?;
    try testing.expect(std.mem.startsWith(u8, r_bs, "HTTP/1.1 200"));
    var p_bs = try std.json.parseFromSlice(std.json.Value, alloc, http_body_of(r_bs), .{});
    defer p_bs.deinit();
    const bobj = p_bs.value.object.get("result").?.object;
    try testing.expectEqual(@as(usize, 4), bobj.count());
    try testing.expectEqual(@as(i64, 2), bobj.get("height").?.integer);
    try testing.expectEqual(@as(i64, 1), bobj.get("txs").?.integer);
    try testing.expectEqual(@as(i64, 625_000_000), bobj.get("subsidy").?.integer);
    try testing.expectEqual(@as(i64, 0), bobj.get("totalfee").?.integer);

    // 4) getchaintxstats (default full window [] + sub-window by hash)
    const r_cts_all = (try scratch.handle(&owner, &cookie, try post(
        &buf,
        "{\"jsonrpc\":\"2.0\",\"id\":130,\"method\":\"getchaintxstats\",\"params\":[]}",
        &cookie.header,
    ), out, now, &peers)).?;
    try testing.expect(std.mem.startsWith(u8, r_cts_all, "HTTP/1.1 200"));
    var p_cts_all = try std.json.parseFromSlice(
        std.json.Value,
        alloc,
        http_body_of(r_cts_all),
        .{},
    );
    defer p_cts_all.deinit();
    const call_obj = p_cts_all.value.object.get("result").?.object;
    try testing.expectEqual(@as(i64, 4), call_obj.get("txcount").?.integer);
    try testing.expectEqual(@as(i64, 3), call_obj.get("window_block_count").?.integer);
    try testing.expectEqual(@as(i64, 3), call_obj.get("window_tx_count").?.integer);

    var hash_req_buf: [256]u8 = undefined;
    const h2_hex = c.display(host.catalog.entries[2].hash);
    const cts_body = try std.fmt.bufPrint(
        &hash_req_buf,
        "{{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"getchaintxstats\",\"params\":[2,\"{s}\"]}}",
        .{h2_hex},
    );
    const r_cts = (try scratch.handle(
        &owner,
        &cookie,
        try post(&buf, cts_body, &cookie.header),
        out,
        now,
        &peers,
    )).?;
    try testing.expect(std.mem.startsWith(u8, r_cts, "HTTP/1.1 200"));
    var p_cts = try std.json.parseFromSlice(std.json.Value, alloc, http_body_of(r_cts), .{});
    defer p_cts.deinit();
    const cobj = p_cts.value.object.get("result").?.object;
    try testing.expectEqual(@as(i64, 3), cobj.get("txcount").?.integer);
    try testing.expectEqual(@as(i64, 2), cobj.get("window_block_count").?.integer);
    try testing.expectEqual(@as(i64, 2), cobj.get("window_tx_count").?.integer);

    // 5) getmempoolinfo
    const r_mp = (try scratch.handle(&owner, &cookie, try post(
        &buf,
        "{\"jsonrpc\":\"2.0\",\"id\":14,\"method\":\"getmempoolinfo\",\"params\":[]}",
        &cookie.header,
    ), out, now, &peers)).?;
    try testing.expect(std.mem.startsWith(u8, r_mp, "HTTP/1.1 200"));
    var p_mp = try std.json.parseFromSlice(std.json.Value, alloc, http_body_of(r_mp), .{});
    defer p_mp.deinit();
    const mobj = p_mp.value.object.get("result").?.object;
    try testing.expect(mobj.get("loaded").?.bool);
    try testing.expectEqual(@as(i64, 0), mobj.get("size").?.integer);
    try testing.expectEqual(@as(i64, 0), mobj.get("bytes").?.integer);
    try testing.expect(mobj.get("maxmempool").?.integer > 0);

    // 6) getnetworkinfo reflects live peers and owner.indexed relay truth
    const r_net = (try scratch.handle(&owner, &cookie, try post(
        &buf,
        "{\"jsonrpc\":\"2.0\",\"id\":15,\"method\":\"getnetworkinfo\",\"params\":[]}",
        &cookie.header,
    ), out, now, &peers)).?;
    try testing.expect(std.mem.startsWith(u8, r_net, "HTTP/1.1 200"));
    var p_net = try std.json.parseFromSlice(std.json.Value, alloc, http_body_of(r_net), .{});
    defer p_net.deinit();
    const nobj = p_net.value.object.get("result").?.object;
    try testing.expectEqual(@as(i64, 2), nobj.get("connections").?.integer);
    try testing.expectEqual(@as(i64, 1), nobj.get("connections_in").?.integer);
    try testing.expectEqual(@as(i64, 1), nobj.get("connections_out").?.integer);
    try testing.expect(nobj.get("localrelay").?.bool);

    // When owner.indexed == false, localrelay reports false and getchaintxstats uses safe fallback.
    owner.indexed = false;
    const r_net_off = (try scratch.handle(&owner, &cookie, try post(
        &buf,
        "{\"jsonrpc\":\"2.0\",\"id\":16,\"method\":\"getnetworkinfo\",\"params\":[]}",
        &cookie.header,
    ), out, now, &peers)).?;
    var p_net_off = try std.json.parseFromSlice(
        std.json.Value,
        alloc,
        http_body_of(r_net_off),
        .{},
    );
    defer p_net_off.deinit();
    try testing.expect(!p_net_off.value.object.get("result").?.object.get("localrelay").?.bool);
    owner.indexed = true;

    // Negative structured parameter & execution errors preserve id and emit exact codes.
    const bad_reqs = [_]struct { body: []const u8, code: i64 }{
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":20,\"method\":\"getblockstats\"," ++
                "\"params\":[1,[\"unknown_field\"]]}",
            .code = -8,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":21,\"method\":\"getblockstats\",\"params\":[99]}",
            .code = -8,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":22,\"method\":\"getchaintxstats\",\"params\":[0]}",
            .code = -8,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":23,\"method\":\"getchaintxstats\"," ++
                "\"params\":[16385]}",
            .code = -8,
        },
        .{
            .body = "{\"jsonrpc\":\"2.0\",\"id\":24,\"method\":\"getmempoolinfo\",\"params\":{}}",
            .code = -32602,
        },
    };
    for (bad_reqs, 20..) |br, exp_id| {
        const resp = (try scratch.handle(
            &owner,
            &cookie,
            try post(&buf, br.body, &cookie.header),
            out,
            now,
            &peers,
        )).?;
        var parsed = try std.json.parseFromSlice(std.json.Value, alloc, http_body_of(resp), .{});
        defer parsed.deinit();
        try testing.expectEqual(
            @as(i64, @intCast(exp_id)),
            parsed.value.object.get("id").?.integer,
        );
        try testing.expectEqual(
            br.code,
            parsed.value.object.get("error").?.object.get("code").?.integer,
        );
    }

    // Notification (no id) returns 204 No Content.
    const notif = (try scratch.handle(&owner, &cookie, try post(
        &buf,
        "{\"jsonrpc\":\"2.0\",\"method\":\"getdifficulty\",\"params\":[]}",
        &cookie.header,
    ), out, now, &peers)).?;
    try testing.expectEqualStrings(no_content, notif);
}
