//! Fixed, independent Mainnet recording for offline differential checks.
//! This is an analysis input only. It cannot seed the live node's chain.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const block = @import("../consensus/root.zig").block;
const rules = @import("../chain/root.zig").rules;
const history = @import("../consensus/root.zig").history;
const headers = @import("../consensus/root.zig").headers;
const difficulty = @import("../consensus/root.zig").difficulty;
pub const first = 3_543_291;
pub const last = 3_543_691;
pub const activation = 3_543_405;
pub const count = last - first + 1;
pub const file_size = 7_872_646;
const seed_size_limit = 128 * 1024;
const fingerprint = "99031dc7f6eea2f53ff8fcb9ea054c9b7c2ef7b0ee0378a130a288d3084d209c";
pub const Error = headers.Error || history.Error || error{
    WrongRecording,
    WrongPosition,
    WrongAuthorization,
    WrongHistory,
    WrongBalance,
};
pub const Pools = [6]i64;
pub const Record = struct {
    height: u32,
    bytes: []const u8,
    hash: c.Hash,
    auth: c.Hash,
    history: c.Hash,
    roots: [3]c.Hash,
    balances: Pools,
};

pub const Coin = struct {
    id: c.Hash,
    index: u32,
    amount: i64,
    height: u32,
    coinbase: bool,
    script: []const u8,

    pub fn read(r: *c.Reader) Error!Coin {
        const id = (try r.fixed(32)).*;
        const index = try r.int(u32);
        const amount = try r.int(i64);
        const height = try r.int(u32);
        const flag = try r.int(u8);
        if (flag > 1 or amount < 0 or amount > c.max_money) return error.WrongRecording;
        const script = try r.take(try r.int(u32));
        assert(r.pos >= 53);
        assert(script.len <= seed_size_limit);
        return .{
            .id = id,
            .index = index,
            .amount = amount,
            .height = height,
            .coinbase = flag == 1,
            .script = script,
        };
    }
};

pub const Reader = struct {
    data: []const u8,
    coins: []const u8,
    anchors: []const u8,
    trees: [3][]const u8,
    next_height: u32 = first,

    pub fn init(bytes: []const u8) Error!Reader {
        if (bytes.len != file_size) return error.WrongRecording;
        var checksum: c.Hash = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes, &checksum, .{});
        const text = std.fmt.bytesToHex(checksum, .lower);
        if (!std.mem.eql(u8, &text, fingerprint)) return error.WrongRecording;
        var r = try c.Reader.init(bytes[0..seed_size_limit]);
        if (!std.mem.eql(u8, try r.take(8), "ZREF0001")) return error.WrongRecording;
        if (try r.int(u32) != first) return error.WrongRecording;
        if (try r.int(u32) != count) return error.WrongRecording;
        const coins = try r.int(u32);
        const anchors = try r.int(u32);
        if (coins != 286 or anchors != 6) return error.WrongRecording;
        const start = r.pos;
        for (0..coins) |_| _ = try Coin.read(&r);
        const coin_data = r.span(start);
        const anchor_data = try r.take(anchors * 37);
        var trees: [3][]const u8 = undefined;
        for (&trees) |*tree| tree.* = try r.take(try r.int(u32));
        assert(coin_data.len >= coins * 53);
        assert(r.pos < seed_size_limit);
        return .{
            .data = bytes[r.pos..],
            .coins = coin_data,
            .anchors = anchor_data,
            .trees = trees,
        };
    }

    pub fn next(self: *Reader) Error!Record {
        if (self.next_height > last) return error.WrongPosition;
        var r = try c.Reader.init(self.data[0..@min(self.data.len, c.max_message)]);
        const height = try r.int(u32);
        if (height != self.next_height) return error.WrongPosition;
        const length = try r.int(u32);
        if (length > c.max_block) return error.Limit;
        const hash = try r.fixed(32);
        const auth = try r.fixed(32);
        const tree = try r.fixed(32);
        var roots: [3]c.Hash = undefined;
        for (&roots) |*root| root.* = (try r.fixed(32)).*;
        var balances: Pools = undefined;
        for (&balances) |*balance| balance.* = try r.int(i64);
        assert(r.pos == 248);
        const body = try r.take(length);
        self.data = self.data[r.pos..];
        self.next_height += 1;
        if (height == last and self.data.len != 0) return error.TrailingData;
        assert(self.next_height == height + 1);
        return .{
            .height = height,
            .hash = hash.*,
            .auth = auth.*,
            .history = tree.*,
            .roots = roots,
            .balances = balances,
            .bytes = body,
        };
    }
};

pub const Stats = struct {
    blocks: u32 = 0,
    transactions: u32 = 0,
    contextual_headers: u32 = 0,
    history_matches: u32 = 0,
    bundle_checks_needed: u32 = 0,
    tip: c.Hash = c.zero,
};

pub const Check = struct {
    chain: ?headers.Chain = null,
    tree: history.Tree = history.Tree.init(.v3, rules.Epoch.nu7.branch()),
    stats: Stats = .{},

    pub fn add(self: *Check, record: *const Record) Error!void {
        if (self.stats.blocks + first != record.height) return error.WrongPosition;
        const parsed = try block.Parsed.parse(record.bytes, .mainnet);
        const header = &parsed.header;
        if (!std.mem.eql(u8, &record.hash, &header.hash)) return error.WrongId;
        const report = try parsed.inspect(.{ .network = .mainnet, .height = record.height });
        if (!std.mem.eql(u8, &record.auth, &report.auth_root)) return error.WrongAuthorization;
        try report.check_commitment(header, record.history);
        const work = try headers.check_pow(.mainnet, header);
        if (self.chain) |*chain| {
            const need = difficulty.need_history_for(.mainnet, record.height);
            if (chain.count >= need) {
                try chain.check_context(header, header.time);
                self.stats.contextual_headers += 1;
            }
            try chain.extend_recording(header, work);
        } else {
            self.chain = headers.Chain.seed(.mainnet, record.height, header, work);
        }
        if (record.height >= activation) try self.check_history(record, header, &report);
        self.stats.blocks += 1;
        self.stats.transactions += parsed.count;
        self.stats.bundle_checks_needed += report.orchard_tx + report.ironwood_tx;
        self.stats.tip = header.hash;
        assert(self.chain.?.height == record.height);
        assert(self.stats.blocks <= count);
    }

    fn check_history(
        self: *Check,
        record: *const Record,
        header: *const block.Header,
        report: *const block.Report,
    ) Error!void {
        assert(record.height >= activation);
        if (self.tree.root()) |root| {
            if (!std.mem.eql(u8, &root, &record.history)) return error.WrongHistory;
            self.stats.history_matches += 1;
        }
        try self.tree.append(&.{
            .block_hash = header.hash,
            .timestamp = header.time,
            .target_bits = header.bits,
            .height = record.height,
            .sapling = .{ .root = record.roots[0], .tx_count = report.sapling_tx },
            .orchard = .{ .root = record.roots[1], .tx_count = report.orchard_tx },
            .ironwood = .{ .root = record.roots[2], .tx_count = report.ironwood_tx },
        });
        assert(self.tree.leaf_count == record.height - activation + 1);
    }
};

pub fn run(bytes: []const u8) Error!Stats {
    var reader = try Reader.init(bytes);
    var check = Check{};
    for (0..count) |_| {
        const record = try reader.next();
        check.add(&record) catch |err| {
            std.debug.print("Reference mismatch at {d} ({s})\n", .{
                record.height, @errorName(err),
            });
            return err;
        };
    }
    assert(check.stats.blocks == count);
    assert(check.stats.history_matches == last - activation);
    return check.stats;
}

test "all 401 recorded headers, transaction roots, auth roots, and history commitments" {
    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        file_size,
    );
    defer std.testing.allocator.free(data);
    const stats = try run(data);
    try std.testing.expectEqual(401, stats.blocks);
    try std.testing.expectEqual(286, stats.history_matches);
    try std.testing.expectEqual(373, stats.contextual_headers);
    const tip = "00000000001109dafbbeef4cb1209b54bea512f2cd54accb6441ee52e6da633d";
    try std.testing.expectEqualStrings(tip, &c.display(stats.tip));
    data[data.len - 1] ^= 0x40;
    try std.testing.expectError(error.WrongRecording, run(data));
}
