//! Structural inspection never authorizes publication. A caller must separately
//! validate chain context, proof of work, scripts, proofs, balances and commitments.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const tx = @import("transaction.zig");
const digest = @import("digest.zig");
const merkle = @import("merkle.zig");
const rules = @import("rules.zig");

pub const Error = rules.Error || error{
    BadHeaderVersion,
    WrongSolution,
    EmptyBlock,
    WrongGenesis,
    WrongParent,
    WrongMerkleRoot,
    WrongCommitment,
    WrongId,
};

pub const Context = struct {
    network: rules.Network,
    height: u32,
};

pub fn genesis(network: rules.Network) []const u8 {
    const bytes: []const u8 = switch (network) {
        .mainnet => @embedFile("testdata/main-0.bin"),
        .testnet => @embedFile("testdata/test-0.bin"),
        .regtest => @embedFile("testdata/regtest-0.bin"),
    };
    assert(bytes.len > 140);
    assert(bytes.len <= c.max_block);
    return bytes;
}

pub const Header = struct {
    raw: []const u8,
    hash: c.Hash,
    parent: c.Hash,
    merkle_root: c.Hash,
    commitment: c.Hash,
    time: u32,
    bits: u32,
    solution: []const u8,

    pub fn read(r: *c.Reader, network: rules.Network) Error!Header {
        const start = r.pos;
        errdefer r.pos = start;
        if (try r.int(i32) < 4) return error.BadHeaderVersion;
        const parent = try r.fixed(32);
        const root = try r.fixed(32);
        const commitment = try r.fixed(32);
        const time = try r.int(u32);
        const bits = try r.int(u32);
        _ = try r.take(32);
        assert(r.pos - start == 140);
        const solution = try r.vector(1);
        const expected: u32 = if (network == .regtest) 36 else 1344;
        if (solution.len != expected) return error.WrongSolution;
        const raw = r.span(start);
        assert(raw.len == 140 + c.compact_len(solution.len) + solution.len);
        return .{
            .raw = raw,
            .hash = c.sha256d(raw),
            .parent = parent.*,
            .merkle_root = root.*,
            .commitment = commitment.*,
            .time = time,
            .bits = bits,
            .solution = solution,
        };
    }
};

pub const Parsed = struct {
    header: Header,
    count: u32,
    transactions: []const u8,

    pub fn parse(bytes: []const u8, network: rules.Network) Error!Parsed {
        if (bytes.len > c.max_block) return error.Limit;
        var r = try c.Reader.init(bytes);
        const header = try Header.read(&r, network);
        const count = try r.count(10);
        if (count == 0) return error.EmptyBlock;
        assert(count <= c.max_block / 10);
        assert(r.pos > header.raw.len);
        return .{ .header = header, .count = count, .transactions = bytes[r.pos..] };
    }

    pub fn inspect(self: *const Parsed, context: Context) Error!Report {
        assert(self.count >= 1);
        assert(self.count <= c.max_block / 10);
        const active = rules.epoch(context.network, context.height);
        var r = try c.Reader.init(self.transactions);
        var effects: merkle.Tree = .{ .kind = .transactions };
        var auth: merkle.Tree = .{ .kind = .authorizations };
        var report = Report{};
        for (0..self.count) |i| {
            const t = try tx.Tx.read(&r);
            try rules.transaction_rules(&t, active, context.height, self.header.time, i == 0);
            try report.budget.charge(&t, active);
            const ids = digest.ids(&t);
            try effects.push(ids.txid);
            try auth.push(ids.auth);
            report.inputs += t.input_count;
            report.outputs += t.output_count;
            report.sapling_tx += @intFromBool(t.sapling.spend_count + t.sapling.output_count > 0);
            report.orchard_tx += @intFromBool(t.orchard.count != 0);
            report.ironwood_tx += @intFromBool(t.ironwood.count != 0);
        }
        if (r.left() != 0) return error.TrailingData;
        if (!std.mem.eql(u8, &effects.root(), &self.header.merkle_root)) {
            return error.WrongMerkleRoot;
        }
        assert(effects.count == auth.count);
        assert(effects.count == self.count);
        report.auth_root = auth.root();
        return report;
    }
};

pub const Report = struct {
    inputs: u32 = 0,
    outputs: u32 = 0,
    sapling_tx: u32 = 0,
    orchard_tx: u32 = 0,
    ironwood_tx: u32 = 0,
    budget: rules.Budget = .{},
    auth_root: c.Hash = c.zero,

    pub fn check_commitment(
        self: *const Report,
        header: *const Header,
        history: c.Hash,
    ) Error!void {
        assert(self.inputs != 0);
        assert(header.raw.len >= 140);
        const expected = c.digest("ZcashBlockCommit", .{ &history, &self.auth_root, &c.zero });
        if (!std.mem.eql(u8, &expected, &header.commitment)) return error.WrongCommitment;
    }
};

pub fn inspect(bytes: []const u8, context: Context) Error!Report {
    if (context.height == 0 and !std.mem.eql(u8, bytes, genesis(context.network))) {
        return error.WrongGenesis;
    }
    const block = try Parsed.parse(bytes, context.network);
    const report = try block.inspect(context);
    assert(report.inputs > 0);
    assert(report.sapling_tx <= block.count);
    return report;
}

test "three genesis blocks and real historical activation vectors" {
    for ([_]rules.Network{ .mainnet, .testnet, .regtest }) |network| {
        _ = try inspect(genesis(network), .{ .network = network, .height = 0 });
    }
    inline for (.{
        1,       2,       3,       4,       5,       6,       7,       8,
        9,       10,      347500,  419200,  902999,  1046400, 1687106, 1687108,
        1687121, 3543338, 3543405, 3543406, 3543691,
    }) |height| {
        const file = std.fmt.comptimePrint("testdata/main-{d}.bin", .{height});
        _ = inspect(@embedFile(file), .{ .network = .mainnet, .height = height }) catch |err| {
            std.debug.print("height {d}: {s}\n", .{ height, @errorName(err) });
            return err;
        };
    }
}

test "mixed v4 v5 and v6 authorization trees agree with recorded RPC results" {
    const cases = .{
        .{ 3543338, "ea7c8200771b2d1e71970f65478de0a871fa3e880341bae7c560f78c3d731091" },
        .{ 3543405, "e861d567fdf728b5a25f4514e5674295af2ae4a6a0db27d17e4129bc2d154f75" },
        .{ 3543691, "a81c51174f2dba4de1b9f9067b6d383036f9b2f785b95c7f9506439458ef6b11" },
    };
    inline for (cases) |item| {
        const bytes = @embedFile(std.fmt.comptimePrint("testdata/main-{d}.bin", .{item[0]}));
        const report = try inspect(bytes, .{ .network = .mainnet, .height = item[0] });
        try std.testing.expectEqual(try c.parse_hash(item[1]), report.auth_root);
    }
}

test "all truncations, suffix bytes, wrong heights, mutations and genesis pin" {
    const bytes = @embedFile("testdata/main-1.bin");
    const context: Context = .{ .network = .mainnet, .height = 1 };
    for (0..bytes.len) |len| {
        if (inspect(bytes[0..len], context)) |_| return error.AcceptedTruncation else |_| {}
    }
    try std.testing.expectError(error.TrailingData, inspect(bytes ++ "!", context));
    try std.testing.expectError(error.CoinbaseHeight, inspect(bytes, .{
        .network = .mainnet,
        .height = 2,
    }));
    var corrupt = bytes.*;
    corrupt[36] ^= 0x80;
    try std.testing.expectError(error.WrongMerkleRoot, inspect(&corrupt, context));
    try std.testing.expectError(error.WrongGenesis, inspect(bytes, .{
        .network = .mainnet,
        .height = 0,
    }));
}
