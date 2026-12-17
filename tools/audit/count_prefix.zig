//! Independent Sprout Mainnet prefix oracle (heights 1..400 / 800 / 1200) and
//! checkpoint-table validator. Intentionally independent of `src/` consensus code.
const std = @import("std");
const assert = std.debug.assert;
const print = std.debug.print;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Blake2b256 = std.crypto.hash.blake2.Blake2b(256);

pub const genesis_hex = "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08";
pub const header_size: usize = 1487;
pub const max_block_size: usize = 2_000_000;

pub const Anchor = struct {
    height: u32,
    hash_hex: []const u8,
    fixture: []const u8,
};

pub const anchors = [_]Anchor{
    .{
        .height = 400,
        .hash_hex = "0000009761546757b8cfb247829029e4fced863b39d54208a7f4238f23508192",
        .fixture = "fixtures/main-400.bin",
    },
    .{
        .height = 800,
        .hash_hex = "00000003d45d644c0bb4c12cdda2f1c697ec21840ab806fb119ea93350d7b21c",
        .fixture = "fixtures/main-401-800.bin",
    },
    .{
        .height = 1200,
        .hash_hex = "00000009a3826143f06c460c2ef739934ca382be65210fab93d44160af5582cd",
        .fixture = "fixtures/main-801-1200.bin",
    },
};

pub const Stats = struct {
    txs: u64 = 0,
    outputs: u64 = 0,
    spends: u64 = 0,
    version_1: u64 = 0,
    version_2: u64 = 0,
    joinsplits: u64 = 0,
    joinsplit_txs: u64 = 0,
    sprout: i128 = 0,
    fees: i128 = 0,
    unclaimed: i128 = 0,
    utxos: u64 = 0,
    transparent: i128 = 0,
    origins: u64 = 0,
    script_bytes: u64 = 0,
    commitment: u256 = 0,
};

pub const BlockRow = struct {
    height: u32,
    txs: u32,
    fees: i64,
};

const OutPoint = struct {
    txid: [32]u8,
    index: u32,
};

const Coin = struct {
    amount: u64,
    height: u32,
    coinbase: bool,
    script: []const u8,
};

const Reader = struct {
    data: []const u8,
    pos: usize = 0,

    fn take(self: *Reader, n: usize) ![]const u8 {
        if (n > self.data.len - self.pos) return error.Truncated;
        const out = self.data[self.pos .. self.pos + n];
        self.pos += n;
        return out;
    }

    fn int(self: *Reader, comptime T: type) !T {
        const bytes = try self.take(@sizeOf(T));
        return std.mem.readInt(T, bytes[0..@sizeOf(T)], .little);
    }

    fn compact(self: *Reader) !u64 {
        const first = try self.int(u8);
        if (first < 253) return first;
        if (first == 253) {
            const v = try self.int(u16);
            if (v < 253) return error.NonCanonical;
            return v;
        }
        if (first == 254) {
            const v = try self.int(u32);
            if (v < 65536) return error.NonCanonical;
            return v;
        }
        const v = try self.int(u64);
        if (v < (1 << 32)) return error.NonCanonical;
        return v;
    }
};

pub fn sha256d(data: []const u8) [32]u8 {
    var first: [32]u8 = undefined;
    Sha256.hash(data, &first, .{});
    var second: [32]u8 = undefined;
    Sha256.hash(&first, &second, .{});
    return second;
}

pub fn hash_to_display_hex(hash: [32]u8, out: *[64]u8) []const u8 {
    const alphabet = "0123456789abcdef";
    for (0..32) |i| {
        const b = hash[31 - i];
        out[i * 2] = alphabet[b >> 4];
        out[i * 2 + 1] = alphabet[b & 0x0f];
    }
    return out;
}

pub fn display_hex_to_hash(hex: []const u8) ![32]u8 {
    if (hex.len != 64) return error.InvalidHash;
    var out: [32]u8 = undefined;
    for (0..32) |i| {
        const hi = try std.fmt.charToDigit(hex[i * 2], 16);
        const lo = try std.fmt.charToDigit(hex[i * 2 + 1], 16);
        out[31 - i] = (hi << 4) | lo;
    }
    return out;
}

fn merkle_root(alloc: std.mem.Allocator, leaves_in: []const [32]u8) ![32]u8 {
    assert(leaves_in.len >= 1);
    var cur = try alloc.dupe([32]u8, leaves_in);
    defer alloc.free(cur);
    var rounds: u32 = 0;
    while (cur.len > 1) : (rounds += 1) {
        if (rounds >= 32) return error.TreeTooDeep;
        const next_len = (cur.len + 1) / 2;
        var next = try alloc.alloc([32]u8, next_len);
        for (0..next_len) |i| {
            var pair: [64]u8 = undefined;
            @memcpy(pair[0..32], &cur[i * 2]);
            const right = if (i * 2 + 1 < cur.len) cur[i * 2 + 1] else cur[i * 2];
            @memcpy(pair[32..64], &right);
            next[i] = sha256d(&pair);
        }
        alloc.free(cur);
        cur = next;
    }
    return cur[0];
}

fn entry_hash(op: OutPoint, coin: Coin) u256 {
    var key: [37]u8 = undefined;
    key[0] = 0;
    @memcpy(key[1..33], &op.txid);
    std.mem.writeInt(u32, key[33..37], op.index, .little);

    var meta: [13]u8 = undefined;
    std.mem.writeInt(u32, meta[0..4], coin.height, .little);
    meta[4] = if (coin.coinbase) 1 else 0;
    std.mem.writeInt(i64, meta[5..13], @intCast(coin.amount), .little);

    var h = Blake2b256.init(.{ .context = "ZcashUtxoEntry01".* });
    h.update(&key);
    h.update(&meta);
    h.update(coin.script);
    var digest: [32]u8 = undefined;
    h.final(&digest);
    return std.mem.readInt(u256, &digest, .little);
}

fn read_tx(
    alloc: std.mem.Allocator,
    r: *Reader,
    coins: *std.AutoHashMap(OutPoint, Coin),
    stats: *Stats,
    coinbase: bool,
    height: u32,
    txids: *std.ArrayList([32]u8),
) !i128 {
    const start = r.pos;
    const version = try r.int(u32);
    if (version == 1) {
        stats.version_1 += 1;
    } else if (version == 2) {
        stats.version_2 += 1;
    } else return error.UnexpectedVersion;

    var inputs: i128 = 0;
    const vin_count = try r.compact();
    if (coinbase and vin_count != 1) return error.InvalidCoinbase;
    for (0..vin_count) |_| {
        const prev_hash = (try r.take(32))[0..32].*;
        const prev_idx = try r.int(u32);
        const script_len = try r.compact();
        _ = try r.take(@intCast(script_len));
        _ = try r.int(u32);
        if (coinbase) {
            if (!std.mem.eql(u8, &prev_hash, &([_]u8{0} ** 32)) or prev_idx != 0xffff_ffff) {
                return error.InvalidCoinbase;
            }
        } else {
            const removed = coins.fetchRemove(.{ .txid = prev_hash, .index = prev_idx }) orelse
                return error.MissingOutpoint;
            const c = removed.value;
            if (c.coinbase and c.height + 100 > height) return error.ImmatureCoinbase;
            inputs += @as(i128, c.amount);
            stats.spends += 1;
        }
    }

    const vout_count = try r.compact();
    var out_vals = try alloc.alloc(u64, @intCast(vout_count));
    defer alloc.free(out_vals);
    var out_scripts = try alloc.alloc([]const u8, @intCast(vout_count));
    defer alloc.free(out_scripts);
    var out_sum: i128 = 0;
    for (0..@as(usize, @intCast(vout_count))) |i| {
        const val = try r.int(u64);
        const slen = try r.compact();
        const scr = try r.take(@intCast(slen));
        out_vals[i] = val;
        out_scripts[i] = scr;
        out_sum += @as(i128, val);
    }
    _ = try r.int(u32); // locktime
    const js_count = if (version == 2) try r.compact() else 0;
    for (0..@as(usize, @intCast(js_count))) |_| {
        const old_v = try r.int(u64);
        const new_v = try r.int(u64);
        if (old_v != 0 and new_v != 0) return error.InvalidJoinSplit;
        const to_pool: i128 = @as(i128, old_v) - @as(i128, new_v);
        inputs -= to_pool;
        stats.sprout += to_pool;
        _ = try r.take(1802 - 16);
    }
    if (js_count > 0) {
        _ = try r.take(32 + 64);
        stats.joinsplits += js_count;
        stats.joinsplit_txs += 1;
    }

    const txid = sha256d(r.data[start..r.pos]);
    try txids.append(alloc, txid);
    for (out_vals, 0..) |val, i| {
        const op = OutPoint{ .txid = txid, .index = @intCast(i) };
        if (coins.contains(op)) return error.DuplicateOutpoint;
        try coins.put(op, .{
            .amount = val,
            .height = height,
            .coinbase = coinbase,
            .script = out_scripts[i],
        });
    }
    stats.txs += 1;
    stats.outputs += vout_count;
    if (coinbase) {
        if (js_count != 0) return error.CoinbaseJoinSplit;
        return out_sum;
    }
    const fee = inputs - out_sum;
    if (fee < 0) return error.NegativeFee;
    return fee;
}

pub fn load_recording(alloc: std.mem.Allocator, through: u32) ![]u8 {
    var found = false;
    for (anchors) |a| {
        if (a.height == through) found = true;
    }
    if (!found) return error.UnknownAnchor;
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(alloc);
    for (anchors) |a| {
        if (a.height > through) continue;
        const bytes = try std.fs.cwd().readFileAlloc(alloc, a.fixture, 64 * 1024 * 1024);
        defer alloc.free(bytes);
        try buf.appendSlice(alloc, bytes);
    }
    return buf.toOwnedSlice(alloc);
}

pub fn audit_bytes(
    alloc: std.mem.Allocator,
    data: []const u8,
    through: u32,
    per_block: ?*std.ArrayList(BlockRow),
) !Stats {
    var expected_tip: ?[]const u8 = null;
    for (anchors) |a| {
        if (a.height == through) expected_tip = a.hash_hex;
    }
    if (expected_tip == null or through >= 10_000) return error.UnknownAnchor;

    var prev = try display_hex_to_hash(genesis_hex);
    var coins = std.AutoHashMap(OutPoint, Coin).init(alloc);
    defer coins.deinit();
    var stats = Stats{};
    var archive = Reader{ .data = data };

    var height: u32 = 1;
    while (height <= through) : (height += 1) {
        const blen = try archive.int(u32);
        const block_raw = try archive.take(blen);
        var br = Reader{ .data = block_raw };
        const hdr = try br.take(header_size);
        if (!std.mem.eql(u8, hdr[4..36], &prev)) return error.WrongParent;
        prev = sha256d(hdr);
        var hex_buf: [64]u8 = undefined;
        const cur_hex = hash_to_display_hex(prev, &hex_buf);
        for (anchors) |a| {
            if (a.height == height and !std.mem.eql(u8, cur_hex, a.hash_hex)) {
                return error.AnchorMismatch;
            }
        }
        const tx_count = try br.compact();
        if (tx_count == 0) return error.EmptyBlock;
        var txids: std.ArrayList([32]u8) = .empty;
        defer txids.deinit(alloc);
        const reward = try read_tx(alloc, &br, &coins, &stats, true, height, &txids);
        var fees: i128 = 0;
        for (1..@as(usize, @intCast(tx_count))) |_| {
            fees += try read_tx(alloc, &br, &coins, &stats, false, height, &txids);
        }
        const root = try merkle_root(alloc, txids.items);
        if (!std.mem.eql(u8, &root, hdr[36..68])) return error.MerkleMismatch;
        if (br.pos != br.data.len) return error.TrailingBlockData;
        const subsidy: i128 = @as(i128, height) * 62_500;
        if (reward > subsidy + fees) return error.ExcessSubsidy;
        stats.unclaimed += subsidy + fees - reward;
        stats.fees += fees;
        if (per_block) |pb| {
            try pb.append(alloc, .{
                .height = height,
                .txs = @intCast(tx_count),
                .fees = @intCast(fees),
            });
        }
    }
    if (archive.pos != archive.data.len) return error.TrailingArchiveData;

    var origin_set = std.AutoHashMap([32]u8, void).init(alloc);
    defer origin_set.deinit();
    var it = coins.iterator();
    while (it.next()) |kv| {
        stats.utxos += 1;
        stats.transparent += @as(i128, kv.value_ptr.amount);
        stats.script_bytes += kv.value_ptr.script.len;
        stats.commitment +%= entry_hash(kv.key_ptr.*, kv.value_ptr.*);
        try origin_set.put(kv.key_ptr.txid, {});
    }
    stats.origins = origin_set.count();
    const issued: i128 = @divExact(@as(i128, 62_500) * through * (through + 1), 2);
    if (stats.transparent + stats.sprout + stats.unclaimed != issued) {
        return error.ConservationFailure;
    }
    assert(stats.utxos > 0);
    return stats;
}

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var through: u32 = 400;
    var archive_path: ?[]const u8 = null;
    var args = try std.process.argsWithAllocator(alloc);
    defer args.deinit();
    _ = args.skip();
    var n: u32 = 0;
    while (args.next()) |arg| : (n += 1) {
        if (n >= 16) return error.InvalidArguments;
        if (std.mem.eql(u8, arg, "--through")) {
            const v = args.next() orelse return error.InvalidArguments;
            through = try std.fmt.parseUnsigned(u32, v, 10);
        } else if (std.mem.eql(u8, arg, "--archive")) {
            archive_path = args.next() orelse return error.InvalidArguments;
        } else return error.InvalidArguments;
    }
    const raw = if (archive_path) |p|
        try std.fs.cwd().readFileAlloc(alloc, p, 64 * 1024 * 1024)
    else
        try load_recording(alloc, through);
    const st = try audit_bytes(alloc, raw, through, null);
    print(
        "PASS count_prefix through={d} txs={d} outputs={d} spends={d} utxos={d} " ++
            "transparent={d} sprout={d} unclaimed={d} fees={d} joinsplits={d} " ++
            "commitment={x:0>64}\n",
        .{
            through,        st.txs,    st.outputs,   st.spends, st.utxos,
            st.transparent, st.sprout, st.unclaimed, st.fees,   st.joinsplits,
            st.commitment,
        },
    );
}
