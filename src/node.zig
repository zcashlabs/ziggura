//! Single owner of the verified branch. Opening an existing log verifies seals and
//! then re-executes only the selected ancestry from genesis. The serving catalog,
//! coin index and commitment state are derived, never trusted on restart.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const rules = @import("rules.zig");
const ledger = @import("ledger.zig");
const idx = @import("index.zig");
const book = @import("catalog.zig");
const block = @import("block.zig");
const journal = @import("journal.zig");

pub const Error = ledger.Error || journal.Error || book.Error || error{
    InconsistentLog,
    RecoveryRequired,
};

pub const Limits = struct {
    index: idx.Limits = .{},
    blocks: u32 = 16_384,
    bytes: u32 = 64 * 1024 * 1024,
};
pub const small: Limits = .{
    .index = .{ .cells = 1024, .changes = 128, .scripts = 65536, .added_scripts = 4096 },
    .blocks = 512,
    .bytes = 256 * 1024,
};
pub const Production = Node(journal.FileStore, .{});
pub const Trial = Node(*journal.FaultStore, small);

pub fn Node(comptime Store: type, comptime limits: Limits) type {
    comptime {
        assert(limits.blocks > 1);
        assert(limits.blocks <= journal.max_records);
        assert(limits.bytes >= 2048);
    }
    const Journal = journal.Journal(Store);
    return struct {
        const Self = @This();
        pub const Memory = struct {
            index: idx.Memory(limits.index),
            entries: [limits.blocks]book.Entry,
            offsets: [limits.blocks]u64,
            bytes: [limits.bytes]u8,
            scratch: [c.max_block]u8,
            work: ledger.Workspace,
        };

        memory: *Memory,
        log: Journal,
        network: rules.Network,
        catalog: book.Catalog,
        index: idx.Index,
        head: ledger.State,
        stopped: bool,

        pub fn open(
            self: *Self,
            memory: *Memory,
            store: Store,
            network: rules.Network,
            id: journal.JournalId,
            now: u64,
        ) Error!void {
            self.stopped = true;
            self.memory = memory;
            memory.work.verification.init();
            self.network = network;
            const net: journal.Network = switch (network) {
                .mainnet => .mainnet,
                .testnet => .testnet,
                .regtest => .regtest,
            };
            self.log = if (try store.size() == 0)
                try Journal.init(store, .{ .network = net, .journal_id = id })
            else
                try Journal.open(store, .{ .network = net });
            if (!self.log.tip().has_genesis) {
                const bytes = block.genesis(network);
                const genesis = try block.Parsed.parse(bytes, network);
                _ = try self.log.append(0, genesis.header.hash, c.zero, bytes);
            }
            assert(self.log.network() == net);
            try self.recover(now, 0);
            assert(!self.stopped);
        }

        fn recover(self: *Self, now: u64, generation: u64) Error!void {
            self.stopped = true;
            const mem = self.memory;
            self.catalog = try book.Catalog.init(self.network, &mem.entries, &mem.bytes);
            self.index = mem.index.init(self.catalog.tip());
            self.index.stamp.generation = generation;
            self.head = try ledger.State.init(self.network, &self.index);
            const tip = self.log.tip();
            if (tip.height >= mem.offsets.len) return error.CatalogFull;
            var offset = tip.block_offset;
            // Chase only the selected parent links. A rollback must never cause us
            // to validate the discarded suffix again for each replayed record.
            for (0..tip.height + 1) |back| {
                const height = tip.height - @as(u32, @intCast(back));
                const meta = try self.log.read_meta_at(offset);
                if (meta.kind != .block or meta.height != height) return error.InconsistentLog;
                mem.offsets[height] = offset;
                offset = meta.parent_offset;
            }
            if (offset != 0) return error.InconsistentLog;
            const first = try self.log.read_at(mem.offsets[0], &mem.scratch);
            if (!std.mem.eql(u8, first.body, block.genesis(self.network))) {
                return error.WrongGenesis;
            }
            if (!std.mem.eql(u8, &first.meta.hash, &self.catalog.tip())) return error.WrongGenesis;
            for (mem.offsets[1 .. tip.height + 1]) |position| {
                const record = try self.log.read_at(position, &mem.scratch);
                const parsed = try block.Parsed.parse(record.body, self.network);
                if (!std.mem.eql(u8, &parsed.header.hash, &record.meta.hash)) {
                    return error.InconsistentLog;
                }
                try self.prepare(&parsed, record.body.len, now);
                self.publish(&parsed, record.body);
            }
            if (!std.mem.eql(u8, &self.catalog.tip(), &tip.hash)) return error.InconsistentLog;
            self.stopped = false;
            self.check();
            assert(self.catalog.height == tip.height);
        }

        fn check(self: *const Self) void {
            assert(!self.stopped);
            assert(!self.log.is_poisoned());
            const tip = self.log.tip();
            assert(tip.has_genesis);
            assert(tip.height == self.catalog.height);
            assert(tip.height == self.head.chain.height);
            assert(std.mem.eql(u8, &tip.hash, &self.catalog.tip()));
            assert(std.mem.eql(u8, &tip.hash, &self.index.stamp.tip));
            assert(std.mem.eql(u8, &tip.hash, &self.head.chain.tip));
            assert(self.index.state != .preparing);
        }

        fn prepare(self: *Self, parsed: *const block.Parsed, size: usize, now: u64) Error!void {
            try self.catalog.reserve(parsed, size);
            assert(self.head.chain.height == self.catalog.height);
            assert(self.index.state != .preparing);
            try self.memory.work.prepare(&self.index, &self.head, parsed, now);
            assert(self.index.state == .preparing);
        }

        fn publish(self: *Self, parsed: *const block.Parsed, bytes: []const u8) void {
            const work = &self.memory.work;
            assert(work.next.chain.height == self.head.chain.height + 1);
            assert(std.mem.eql(u8, &work.next.chain.tip, &parsed.header.hash));
            self.catalog.publish(parsed, bytes);
            self.index.publish(parsed.header.hash);
            self.head = work.next;
            assert(self.index.state == .published);
        }

        pub fn accept(self: *Self, bytes: []const u8, now: u64) Error!ledger.Stats {
            if (self.stopped) return error.RecoveryRequired;
            self.check();
            const parsed = try block.Parsed.parse(bytes, self.network);
            const stamp = self.index.stamp;
            try self.prepare(&parsed, bytes.len, now);
            assert(stamp.same(self.index.stamp));
            const height = self.head.chain.height + 1;
            const hash = parsed.header.hash;
            const meta = self.log.append(height, hash, stamp.tip, bytes) catch |err| {
                self.index.discard();
                self.stopped = self.log.is_poisoned();
                assert(self.index.stamp.same(stamp));
                return err;
            };
            // No fallible work after acknowledgement by the store.
            self.memory.offsets[height] = meta.offset;
            self.publish(&parsed, bytes);
            self.check();
            assert(self.head.chain.height == height);
            const work = &self.memory.work;
            return work.stats;
        }

        pub fn rollback(self: *Self, height: u32, now: u64) Error!void {
            if (self.stopped) return error.RecoveryRequired;
            self.check();
            if (height >= self.catalog.height) return error.InvalidRollback;
            const hash = self.catalog.entries[height].hash;
            const generation = self.index.stamp.generation;
            const end = std.math.maxInt(u64) - @as(u64, height);
            if (generation >= end) return error.GenerationExhausted;
            _ = self.log.rollback(height, hash) catch |err| {
                self.stopped = self.log.is_poisoned();
                return err;
            };
            try self.recover(now, generation);
            assert(self.index.stamp.generation > generation);
            assert(self.catalog.height == height);
            self.check();
        }
    };
}

const testing = std.testing;
const reg1 = @embedFile("testdata/regtest-1.bin");
const reg2 = @embedFile("testdata/regtest-2.bin");
const reg3 = @embedFile("testdata/regtest-3.bin");
const never = std.math.maxInt(u32);
const known_id: journal.JournalId = @splat(1);

test "node restart and rollback rebuild only the durable ancestry" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var node: Trial = undefined;
    try node.open(mem, &disk, .regtest, known_id, never);
    _ = try node.accept(reg1, never);
    const snapshot = node.head.balances;
    _ = try node.accept(reg2, never);
    _ = try node.accept(reg3, never);
    const expected = node.catalog.tip();
    const stamp = node.index.stamp;
    try node.rollback(1, never);
    try testing.expectEqual(snapshot, node.head.balances);
    try testing.expect(node.index.stamp.generation > stamp.generation);
    disk.crash_drop_unflushed();
    try node.open(mem, &disk, .regtest, known_id, never);
    try testing.expectEqual(1, node.catalog.height);
    _ = try node.accept(reg2, never);
    _ = try node.accept(reg3, never);
    try testing.expectEqual(expected, node.catalog.tip());
    const wrong = node.open(mem, &disk, .mainnet, known_id, never);
    try testing.expectError(error.NetworkMismatch, wrong);
}

test "node failed sync never publishes and poisoned writer needs recovery" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var node: Trial = undefined;
    try node.open(mem, &disk, .regtest, known_id, never);
    _ = try node.accept(reg1, never);
    for (0..2) |stage| {
        const stamp = node.index.stamp;
        disk.fail_sync_countdown = @intCast(stage);
        try testing.expectError(error.IoError, node.accept(reg2, never));
        try testing.expect(node.index.stamp.same(stamp));
        try testing.expectEqual(1, node.catalog.height);
        try testing.expectError(error.RecoveryRequired, node.accept(reg2, never));
        disk.crash_drop_unflushed();
        disk.clear_faults();
        try node.open(mem, &disk, .regtest, known_id, never);
        try testing.expectEqual(1, node.catalog.height);
    }
    _ = try node.accept(reg2, never);
    try testing.expectEqual(2, node.catalog.height);
}

test "node rejection during late commitment verification leaves no change" {
    const mem = try testing.allocator.create(Trial.Memory);
    defer testing.allocator.destroy(mem);
    var volatile_bytes: [32768]u8 = undefined;
    var stable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&volatile_bytes, &stable);
    var node: Trial = undefined;
    try node.open(mem, &disk, .regtest, known_id, never);
    _ = try node.accept(reg1, never);
    const stamp = node.index.stamp;
    const balances = node.head.balances;
    const calls = disk.write_calls;
    const count = node.index.live;
    var candidate = reg2.*;
    candidate[69] ^= 0x40;
    try testing.expectError(error.WrongCommitment, node.accept(&candidate, never));
    try testing.expect(node.index.stamp.same(stamp));
    try testing.expectEqual(balances, node.head.balances);
    try testing.expectEqual(calls, disk.write_calls);
    try testing.expectEqual(count, node.index.live);
    _ = try node.accept(reg2, never);
    try testing.expectEqual(2, node.catalog.height);
}
