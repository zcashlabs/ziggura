//! Live loopback RPC CPU miner driving `getblocktemplate` -> Equihash(200, 9) -> `submitblock`.
//!
//! Works against `ziggura daemon testnet|mainnet` with `--miner-address` or `--miner-pq-lock`.
//! Allocates one `MAP_NORESERVE` `equihash_solver.Workspace` per call and refreshes templates
//! every `nonces_per_template` nonces so Testnet tracks tip changes and ZIP 205 min-difficulty.
const std = @import("std");
const p = std.posix;
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const equihash = @import("../consensus/root.zig").equihash_solver;
const pow = @import("../consensus/root.zig").pow;
const rpc_client = @import("../daemon/root.zig").rpc_client;
const print = @import("io.zig").print;
const session = @import("session.zig");

const reserve_flags: p.MAP = blk: {
    var flags: p.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true };
    if (@hasField(p.MAP, "NORESERVE")) flags.NORESERVE = true;
    break :blk flags;
};

const resp_bytes: usize = 6 * 1024 * 1024;
const submit_bytes: usize = 4 * 1024 * 1024 + 256;
const default_nonces_per_template: u32 = 16;
const max_templates_per_run: u32 = 1_000_000;
const gbt_request =
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getblocktemplate\",\"params\":[{}]}";

comptime {
    assert(reserve_flags.TYPE == .PRIVATE and reserve_flags.ANONYMOUS);
    assert(submit_bytes > 2 * c.max_block);
}

const TemplateFields = struct {
    height: u32,
    version: u32,
    prev_hash: c.Hash,
    merkle_root: c.Hash,
    commitment: c.Hash,
    curtime: u32,
    bits: u32,
    target: u256,
    coinbase_hex: []const u8,
};

const Buffers = struct {
    ws: *equihash.Workspace,
    resp: []u8,
    submit: []u8,
    block: []u8,
    mapping: []align(std.heap.page_size_min) u8,

    fn map() !Buffers {
        const ws_size = std.mem.alignForward(usize, @sizeOf(equihash.Workspace), 64);
        const total = ws_size + resp_bytes + submit_bytes + c.max_block;
        const arena = try p.mmap(
            null,
            total,
            p.PROT.READ | p.PROT.WRITE,
            reserve_flags,
            -1,
            0,
        );
        const ws: *equihash.Workspace = @ptrCast(@alignCast(arena.ptr));
        const resp = arena[ws_size..][0..resp_bytes];
        const submit = arena[ws_size + resp_bytes ..][0..submit_bytes];
        const block = arena[ws_size + resp_bytes + submit_bytes ..][0..c.max_block];
        assert(arena.len == total);
        assert(block.len == c.max_block);
        return .{ .ws = ws, .resp = resp, .submit = submit, .block = block, .mapping = arena };
    }

    fn unmap(self: *const Buffers) void {
        assert(self.mapping.len >= @sizeOf(equihash.Workspace));
        assert(self.block.len == c.max_block);
        p.munmap(self.mapping);
    }
};

fn find_json_string(json: []const u8, key: []const u8) ![]const u8 {
    assert(key.len > 0);
    var needle_buf: [96]u8 = undefined;
    const needle = std.fmt.bufPrint(&needle_buf, "\"{s}\":\"", .{key}) catch
        return error.BadTemplate;
    const pos = std.mem.indexOf(u8, json, needle) orelse return error.BadTemplate;
    const start = pos + needle.len;
    const end = std.mem.indexOfScalarPos(u8, json, start, '"') orelse return error.BadTemplate;
    assert(end >= start);
    return json[start..end];
}

fn find_json_u32(json: []const u8, key: []const u8) !u32 {
    assert(key.len > 0);
    var needle_buf: [96]u8 = undefined;
    const needle = std.fmt.bufPrint(&needle_buf, "\"{s}\":", .{key}) catch
        return error.BadTemplate;
    const pos = std.mem.indexOf(u8, json, needle) orelse return error.BadTemplate;
    const start = pos + needle.len;
    var end = start;
    while (end < json.len and json[end] >= '0' and json[end] <= '9') : (end += 1) {}
    if (end == start) return error.BadTemplate;
    const val = std.fmt.parseUnsigned(u32, json[start..end], 10) catch return error.BadTemplate;
    assert(end > start);
    return val;
}

fn parse_be_hash(hex: []const u8) !c.Hash {
    if (hex.len != 64) return error.BadTemplate;
    var be: c.Hash = undefined;
    _ = std.fmt.hexToBytes(&be, hex) catch return error.BadTemplate;
    var le: c.Hash = undefined;
    for (0..32) |i| le[i] = be[31 - i];
    assert(le[0] == be[31]);
    return le;
}

fn parse_template(body: []const u8) !TemplateFields {
    if (std.mem.indexOf(u8, body, "\"error\":null") == null and
        std.mem.indexOf(u8, body, "\"result\":{") == null)
    {
        return error.RpcTemplateRejected;
    }
    const cb_pos = std.mem.indexOf(u8, body, "\"coinbasetxn\":{") orelse return error.BadTemplate;
    const bits_hex = try find_json_string(body, "bits");
    if (bits_hex.len != 8) return error.BadTemplate;
    const bits = std.fmt.parseUnsigned(u32, bits_hex, 16) catch return error.BadTemplate;
    const target = try pow.decode_target(bits);
    assert(target > 0);
    return .{
        .height = try find_json_u32(body, "height"),
        .version = try find_json_u32(body, "version"),
        .prev_hash = try parse_be_hash(try find_json_string(body, "previousblockhash")),
        .merkle_root = try parse_be_hash(try find_json_string(body, "merkleroot")),
        .commitment = try parse_be_hash(try find_json_string(body, "blockcommitmentshash")),
        .curtime = try find_json_u32(body, "curtime"),
        .bits = bits,
        .target = target,
        .coinbase_hex = try find_json_string(body[cb_pos..], "data"),
    };
}

fn assemble_template_block(
    tpl: TemplateFields,
    body: []const u8,
    nonce: [32]u8,
    dst: []u8,
) ![]const u8 {
    var w = c.Writer{ .bytes = dst };
    w.int(u32, tpl.version) catch return error.NoSpace;
    w.put(&tpl.prev_hash) catch return error.NoSpace;
    w.put(&tpl.merkle_root) catch return error.NoSpace;
    w.put(&tpl.commitment) catch return error.NoSpace;
    w.int(u32, tpl.curtime) catch return error.NoSpace;
    w.int(u32, tpl.bits) catch return error.NoSpace;
    w.put(&nonce) catch return error.NoSpace;
    w.put(&.{ 0xfd, 0x40, 0x05 }) catch return error.NoSpace;
    if (dst.len - w.pos < pow.solution_bytes) return error.NoSpace;
    @memset(dst[w.pos..][0..pow.solution_bytes], 0);
    w.pos += pow.solution_bytes;
    assert(w.pos == equihash.header_bytes);

    const txs_slice = find_txs_array(body);
    const extra_count = count_tx_data(txs_slice);
    w.compact(1 + extra_count) catch return error.NoSpace;
    try append_hex_bytes(&w, tpl.coinbase_hex);
    try append_tx_array(&w, txs_slice);
    assert(w.pos > equihash.header_bytes);
    return dst[0..w.pos];
}

fn find_txs_array(body: []const u8) []const u8 {
    const start_key = std.mem.indexOf(u8, body, "\"transactions\":[") orelse return "";
    const start = start_key + "\"transactions\":[".len;
    const end = std.mem.indexOfScalarPos(u8, body, start, ']') orelse return "";
    assert(end >= start);
    assert(end <= body.len);
    return body[start..end];
}

fn count_tx_data(txs_slice: []const u8) u32 {
    var count: u32 = 0;
    var pos: usize = 0;
    for (0..8192) |_| {
        const hit = std.mem.indexOfPos(u8, txs_slice, pos, "\"data\":\"") orelse break;
        count += 1;
        pos = hit + "\"data\":\"".len;
    }
    assert(pos <= txs_slice.len);
    return count;
}

fn append_tx_array(w: *c.Writer, txs_slice: []const u8) !void {
    var pos: usize = 0;
    for (0..8192) |_| {
        const hit = std.mem.indexOfPos(u8, txs_slice, pos, "\"data\":\"") orelse break;
        const start = hit + "\"data\":\"".len;
        const end = std.mem.indexOfScalarPos(u8, txs_slice, start, '"') orelse
            return error.BadTemplate;
        try append_hex_bytes(w, txs_slice[start..end]);
        pos = end + 1;
    }
    assert(pos <= txs_slice.len);
}

fn append_hex_bytes(w: *c.Writer, hex: []const u8) !void {
    if ((hex.len & 1) != 0) return error.BadTemplate;
    const n = hex.len / 2;
    if (w.bytes.len - w.pos < n) return error.NoSpace;
    _ = std.fmt.hexToBytes(w.bytes[w.pos..][0..n], hex) catch return error.BadTemplate;
    w.pos += @intCast(n);
    assert(w.pos <= w.bytes.len);
}

fn submit_solved(port: u16, auth: []const u8, raw_block: []const u8, buf: *Buffers) ![]const u8 {
    const prefix = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"submitblock\",\"params\":[\"";
    const suffix = "\"]}";
    const need = prefix.len + raw_block.len * 2 + suffix.len;
    if (need > buf.submit.len) return error.NoSpace;
    var pos: usize = 0;
    @memcpy(buf.submit[pos..][0..prefix.len], prefix);
    pos += prefix.len;
    const hex_chars = "0123456789abcdef";
    for (raw_block) |b| {
        buf.submit[pos] = hex_chars[b >> 4];
        buf.submit[pos + 1] = hex_chars[b & 0x0f];
        pos += 2;
    }
    @memcpy(buf.submit[pos..][0..suffix.len], suffix);
    pos += suffix.len;
    assert(pos == need);
    return rpc_client.post(port, auth, buf.submit[0..pos], buf.resp);
}

/// Runs the live loopback RPC Equihash(200, 9) miner against a running Ziggura daemon.
pub fn run(args: *std.process.ArgIterator) !void {
    const port_str = args.next() orelse return error.MissingRpcPort;
    const port = try std.fmt.parseUnsigned(u16, port_str, 10);
    const cookie_path = args.next() orelse return error.MissingPath;
    const max_blocks = if (args.next()) |s| try std.fmt.parseUnsigned(u32, s, 10) else 0;
    const per_tpl = if (args.next()) |s|
        try std.fmt.parseUnsigned(u32, s, 10)
    else
        default_nonces_per_template;
    if (args.next() != null or port == 0 or per_tpl == 0) return error.InvalidArguments;

    var auth_buf: [256]u8 = undefined;
    const auth = try rpc_client.encode_cookie_auth(cookie_path, &auth_buf);
    var buf = try Buffers.map();
    defer buf.unmap();
    var elapsed = try session.Elapsed.start();
    var mined: u32 = 0;
    for (0..max_templates_per_run) |_| {
        const body = try rpc_client.post(port, auth, gbt_request, buf.resp);
        const tpl = try parse_template(body);
        var nonce: [32]u8 = undefined;
        session.entropy.bytes(&nonce);
        const raw = try assemble_template_block(tpl, body, nonce, buf.block);
        const res = equihash.mine_header(
            buf.ws,
            buf.block[0..equihash.header_bytes],
            tpl.target,
            per_tpl,
            null,
        );
        if (res.found) {
            const reply = try submit_solved(port, auth, raw, &buf);
            mined += 1;
            try print("mined height {d} hash {s} nonces {d} sols {d} ms {d} rpc {s}\n", .{
                tpl.height,
                &c.display(res.hash),
                res.nonces_checked,
                res.solutions_checked,
                elapsed.ms(),
                reply,
            });
            if (max_blocks > 0 and mined >= max_blocks) break;
        }
    }
    assert(max_blocks == 0 or mined <= max_blocks);
}
