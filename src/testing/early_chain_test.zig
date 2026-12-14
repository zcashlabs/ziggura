//! Genesis through Mainnet checkpoint 400. This recording needs no UTXOs,
//! proofs or tree frontiers from a separate node. Raw block provenance and
//! the recording format are in tools/fixtures/pack_prefix.py. tools/audit/count_prefix.py
//! provides independent transaction, supply and spend counts.
const std = @import("std");
const testing = std.testing;
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const node = @import("../node/root.zig").host;
const stream = @import("../storage/root.zig").chain_stream;
const block = @import("../consensus/root.zig").block;
const tx = @import("../chain/root.zig").transaction;
const journal = @import("../storage/root.zig").journal;
const limit = 1 << 20;
const Host = node.Node(*journal.FaultStore, .{
    .blocks = 512,
    .bytes = limit,
    .index = .{ .cells = 4096, .changes = 128, .scripts = 131072, .added_scripts = 8192 },
    .undo_writes = 512,
});

const checkpoint = "0000009761546757b8cfb247829029e4fced863b39d54208a7f4238f23508192";
const root_396 = "6a5710d1ca7d079baf1ce6ed1ea1b0756e219e9f3ebb9c0ec5b8ca1ff81c8f06";
const file_digest = "39d185e4b117e37722a95819e8d94ba902029f40414e49831f34839e94fdd657";

fn verify_prefix(host: *Host, raw: []const u8) !void {
    assert(host.network == .mainnet);
    assert(host.catalog.height == 0);
    var reader: stream.Decoder = undefined;
    reader.init(&host.memory.scratch);
    var joinsplits: u32 = 0;
    var spent: u32 = 0;
    var transactions: u32 = 0;
    var data = raw;
    while (data.len != 0) {
        const used = try reader.feed(data);
        assert(used > 0 and used <= data.len);
        data = data[used..];
        const body = reader.body() orelse continue;
        const stats = try host.accept(body, 1_500_000_000);
        transactions += stats.transactions;
        spent += stats.spent;
        const h = host.catalog.height;
        try testing.expectEqual(0, stats.fees);
        if (h == 396 or h == 397) {
            const parsed = try block.Parsed.parse(body, .mainnet);
            var r = try c.Reader.init(parsed.transactions);
            const cb = try tx.Tx.read(&r);
            const spend = try tx.Tx.read(&r);
            try testing.expectEqual(1, cb.version);
            try testing.expectEqual(2, spend.version);
            try testing.expectEqual(1802, spend.joinsplits.len);
            try testing.expectEqual(0, r.left());
            joinsplits += 1;
        }
        if (h == 396) {
            try testing.expectEqual(try c.parse_hash(root_396), host.head.sprout_tree.root());
        }
        reader.release();
    }
    try reader.finish();
    try testing.expectEqual(400, reader.report().records);
    try testing.expectEqual(402, transactions);
    try testing.expectEqual(2, spent);
    try testing.expectEqual(2, joinsplits);
    try testing.expectEqual(4, host.head.sprout_tree.size());
    try testing.expectEqual(4_980_050_000, host.head.balances[0]);
    try testing.expectEqual(27_450_000, host.head.balances[1]);
    try testing.expectEqual(try c.parse_hash(checkpoint), host.catalog.tip());
}

test "Mainnet 1 through 400 without supplied parent state, including both Sprout transfers" {
    const allocator = testing.allocator;
    const raw = try std.fs.cwd().readFileAlloc(allocator, "fixtures/main-400.bin", limit);
    defer allocator.free(raw);
    var hash: c.Hash = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw, &hash, .{});
    try testing.expectEqualStrings(file_digest, &std.fmt.bytesToHex(hash, .lower));
    const mem = try allocator.create(Host.Memory);
    defer allocator.destroy(mem);
    const stage = try allocator.alloc(u8, limit);
    defer allocator.free(stage);
    const durable = try allocator.alloc(u8, limit);
    defer allocator.free(durable);
    var disk = journal.FaultStore.init(stage, durable);
    var host: Host = undefined;
    try host.open(mem, &disk, .mainnet, @splat(1), 1_500_000_000);
    try verify_prefix(&host, raw);
    const balances = host.head.balances;
    const root = host.head.sprout_tree.root();
    disk.crash_drop_unflushed();
    try host.open(mem, &disk, .mainnet, @splat(2), 1_500_000_000);
    try testing.expectEqual(400, host.catalog.height);
    try testing.expectEqual(try c.parse_hash(checkpoint), host.catalog.tip());
    try testing.expectEqual(balances, host.head.balances);
    try testing.expectEqual(root, host.head.sprout_tree.root());
}
