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
const max_miner_workers: u32 = 32;
const default_nonces_per_template: u32 = 16;
const max_templates_per_run: u32 = 1_000_000;
const max_consecutive_rejections: u32 = 16;
const gbt_request =
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getblocktemplate\",\"params\":[{}]}";

comptime {
    assert(reserve_flags.TYPE == .PRIVATE and reserve_flags.ANONYMOUS);
    assert(submit_bytes > 2 * c.max_block);
    assert(max_miner_workers >= 1 and max_miner_workers <= 32);
}

const WorkerSlot = struct {
    ws: *equihash.Workspace = undefined,
    header: [equihash.header_bytes]u8 = undefined,
    target: u256 = 0,
    max_nonces: u32 = 0,
    stop: *std.atomic.Value(bool) = undefined,
    res: equihash.MineResult = undefined,
};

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
    workers: u32,
    slots: *[max_miner_workers]WorkerSlot,
    resp: []u8,
    submit: []u8,
    block: []u8,
    mapping: []align(std.heap.page_size_min) u8,

    fn map(workers: u32) !Buffers {
        assert(workers >= 1 and workers <= max_miner_workers);
        const ws_size = std.mem.alignForward(usize, @sizeOf(equihash.Workspace), 64);
        const slots_size = std.mem.alignForward(usize, @sizeOf([max_miner_workers]WorkerSlot), 64);
        const all_ws = ws_size * @as(usize, workers);
        const total = all_ws + slots_size + resp_bytes + submit_bytes + c.max_block;
        const arena = try p.mmap(
            null,
            total,
            p.PROT.READ | p.PROT.WRITE,
            reserve_flags,
            -1,
            0,
        );
        const slots: *[max_miner_workers]WorkerSlot = @ptrCast(@alignCast(arena[all_ws..].ptr));
        for (0..workers) |i| {
            slots[i].ws = @ptrCast(@alignCast(arena[i * ws_size ..].ptr));
        }
        const off = all_ws + slots_size;
        const resp = arena[off..][0..resp_bytes];
        const submit = arena[off + resp_bytes ..][0..submit_bytes];
        const block = arena[off + resp_bytes + submit_bytes ..][0..c.max_block];
        assert(arena.len == total);
        assert(block.len == c.max_block);
        return .{
            .workers = workers,
            .slots = slots,
            .resp = resp,
            .submit = submit,
            .block = block,
            .mapping = arena,
        };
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

    const txs_slice = rpc_client.find_json_array(body, "transactions");
    const extra_count = count_tx_data(txs_slice);
    w.compact(1 + extra_count) catch return error.NoSpace;
    try append_hex_bytes(&w, tpl.coinbase_hex);
    try append_tx_array(&w, txs_slice);
    assert(w.pos > equihash.header_bytes);
    return dst[0..w.pos];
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

fn worker_main(slot: *WorkerSlot) void {
    assert(slot.max_nonces > 0);
    slot.res = equihash.mine_header(
        slot.ws,
        &slot.header,
        slot.target,
        slot.max_nonces,
        slot.stop,
    );
    if (slot.res.found) slot.stop.store(true, .release);
    assert(slot.res.nonces_checked <= slot.max_nonces);
}

fn mine_parallel(
    buf: *Buffers,
    target: u256,
    per_tpl: u32,
) !struct { found: bool, hash: c.Hash, nonces: u64, sols: u64 } {
    assert(buf.workers >= 1 and buf.workers <= max_miner_workers);
    if (buf.workers == 1) {
        const res = equihash.mine_header(
            buf.slots[0].ws,
            buf.block[0..equihash.header_bytes],
            target,
            per_tpl,
            null,
        );
        return .{
            .found = res.found,
            .hash = res.hash,
            .nonces = res.nonces_checked,
            .sols = res.solutions_checked,
        };
    }
    var stop = std.atomic.Value(bool).init(false);
    var threads: [max_miner_workers]std.Thread = undefined;
    const base_hdr = buf.block[0..equihash.header_bytes];
    for (0..buf.workers) |i| {
        const s = &buf.slots[i];
        @memcpy(&s.header, base_hdr);
        session.entropy.bytes(s.header[108..140]);
        s.target = target;
        s.max_nonces = per_tpl;
        s.stop = &stop;
        s.res = .{ .found = false, .nonces_checked = 0, .solutions_checked = 0, .hash = c.zero };
        threads[i] = try std.Thread.spawn(.{}, worker_main, .{s});
    }
    var winner: ?usize = null;
    var nonces: u64 = 0;
    var sols: u64 = 0;
    for (0..buf.workers) |i| {
        threads[i].join();
        nonces += buf.slots[i].res.nonces_checked;
        sols += buf.slots[i].res.solutions_checked;
        if (winner == null and buf.slots[i].res.found) winner = i;
    }
    if (winner) |w| {
        @memcpy(buf.block[0..equihash.header_bytes], &buf.slots[w].header);
        assert(buf.slots[w].res.found);
        return .{ .found = true, .hash = buf.slots[w].res.hash, .nonces = nonces, .sols = sols };
    }
    assert(!stop.load(.acquire));
    return .{ .found = false, .hash = c.zero, .nonces = nonces, .sols = sols };
}

/// Runs the live loopback RPC Equihash(200, 9) miner against a running Ziggura daemon.
pub fn run(args: *std.process.ArgIterator, workers: u32) !void {
    const port_str = args.next() orelse return error.MissingRpcPort;
    const port = try std.fmt.parseUnsigned(u16, port_str, 10);
    const cookie_path = args.next() orelse return error.MissingPath;
    const max_blocks = if (args.next()) |s| try std.fmt.parseUnsigned(u32, s, 10) else 0;
    const per_tpl = if (args.next()) |s|
        try std.fmt.parseUnsigned(u32, s, 10)
    else
        default_nonces_per_template;
    if (args.next() != null or port == 0 or per_tpl == 0) return error.InvalidArguments;
    if (workers == 0 or workers > max_miner_workers) return error.InvalidWorkerCount;

    var auth_buf: [256]u8 = undefined;
    const auth = try rpc_client.encode_cookie_auth(cookie_path, &auth_buf);
    var buf = try Buffers.map(workers);
    defer buf.unmap();
    var elapsed = try session.Elapsed.start();
    var mined: u32 = 0;
    var consecutive_rejects: u32 = 0;
    var last_prev: c.Hash = c.zero;
    var total_sols: u64 = 0;
    for (0..max_templates_per_run) |_| {
        const body = try rpc_client.post(port, auth, gbt_request, buf.resp);
        const tpl = try parse_template(body);
        if (!std.mem.eql(u8, &last_prev, &tpl.prev_hash)) {
            last_prev = tpl.prev_hash;
            consecutive_rejects = 0;
        }
        var nonce: [32]u8 = undefined;
        session.entropy.bytes(&nonce);
        const raw = try assemble_template_block(tpl, body, nonce, buf.block);
        const res = try mine_parallel(&buf, tpl.target, per_tpl);
        total_sols += res.sols;
        if (res.found) {
            const reply = try submit_solved(port, auth, raw, &buf);
            const accepted = std.mem.indexOf(u8, reply, "\"result\":null") != null;
            if (accepted) {
                mined += 1;
                consecutive_rejects = 0;
            } else {
                consecutive_rejects += 1;
            }
            try print("mined height {d} hash {s} nonces {d} sols {d} ms {d} rpc {s}\n", .{
                tpl.height,
                &c.display(res.hash),
                res.nonces,
                res.sols,
                elapsed.ms(),
                reply,
            });
            if (!accepted and consecutive_rejects >= max_consecutive_rejections) {
                return error.SubmitRejected;
            }
            if (accepted and max_blocks > 0 and mined >= max_blocks) break;
        } else {
            const ms = @max(elapsed.ms(), 1);
            const solps = (@as(f64, @floatFromInt(total_sols)) * 1000.0) /
                @as(f64, @floatFromInt(ms));
            try print("mining height {d} bits {x:0>8} workers {d} sols {d} rate {d:.1} Sol/s\n", .{
                tpl.height, tpl.bits, workers, total_sols, solps,
            });
        }
    }
    assert(max_blocks == 0 or mined <= max_blocks);
}
