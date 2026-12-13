//! Parent state, a bounded overlay, and exact before-images. No pointer into a
//! frame is retained. Reads of the parent remain stable until publication.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const tx = @import("transaction.zig");
pub const Hash = c.Hash;
pub const Error = error{
    AlreadyPresent,
    MissingCoin,
    IndexCapacity,
    WriteCapacity,
    ScriptCapacity,
    StaleParent,
    GenerationExhausted,
    NoUndo,
    WrongChild,
};

pub const Pool = enum(u8) { sapling, orchard, ironwood };
pub const Key = [37]u8;
const Tag = enum(u8) { empty, present, erased };
const max_probes: u32 = 128;

pub fn outpoint(hash: Hash, index: u32) Key {
    var key: Key = undefined;
    key[0] = 0;
    @memcpy(key[1..33], &hash);
    std.mem.writeInt(u32, key[33..37], index, .little);
    assert(key[0] == 0);
    assert(std.mem.readInt(u32, key[33..37], .little) == index);
    return key;
}

pub fn nullifier(pool: Pool, hash: Hash) Key {
    var key = outpoint(hash, 0);
    key[0] = 1 + @as(u8, @intFromEnum(pool));
    assert(key[0] >= 1);
    assert(key[0] <= 3);
    return key;
}

pub fn anchor(pool: Pool, hash: Hash) Key {
    var key = nullifier(pool, hash);
    key[0] += 3;
    assert(key[0] >= 4);
    assert(key[0] <= 6);
    return key;
}

const Value = struct {
    amount: i64 = 0,
    height: u32,
    start: u32 = 0,
    size: u32 = 0,
    coinbase: bool = false,
};

const Cell = struct {
    key: Key = @splat(0),
    tag: Tag = .empty,
    value: Value = .{ .height = 0 },
};

const Write = struct { slot: u32, cell: Cell };
const Search = struct { slot: u32, found: bool };

pub const Coin = struct {
    amount: i64,
    height: u32,
    coinbase: bool,
    script: []const u8,
};

pub const Stamp = struct {
    generation: u64,
    tip: Hash,

    pub fn same(self: Stamp, other: Stamp) bool {
        comptime assert(@bitSizeOf(u64) == 64);
        comptime assert(@sizeOf(Hash) == 32);
        return self.generation == other.generation and std.mem.eql(u8, &self.tip, &other.tip);
    }
};

pub const Limits = struct {
    cells: u32 = 1 << 18,
    changes: u32 = 1 << 16,
    scripts: u32 = 16 * 1024 * 1024,
    added_scripts: u32 = c.max_block,
};

// A deployment chooses the bounds at compile time. All tests below use the very
// same operations on a deliberately smaller store, including the full-table case.
pub fn Memory(comptime limits: Limits) type {
    comptime {
        assert(limits.cells >= 4 and std.math.isPowerOfTwo(limits.cells));
        assert(limits.changes >= 1 and limits.changes <= limits.cells);
        assert(limits.scripts >= limits.added_scripts);
        assert(limits.scripts <= std.math.maxInt(u32) - limits.added_scripts);
    }
    return struct {
        table: [limits.cells]Cell,
        scripts: [limits.scripts]u8,
        mapping: [limits.cells]u32,
        writes: [limits.changes]Write,
        added_scripts: [limits.added_scripts]u8,

        pub fn init(self: *@This(), tip: Hash) Index {
            @memset(&self.table, .{});
            @memset(&self.mapping, 0);
            const index = Index{
                .stamp = .{ .generation = 0, .tip = tip },
                .table = &self.table,
                .scripts = &self.scripts,
                .mapping = &self.mapping,
                .writes = &self.writes,
                .added_scripts = &self.added_scripts,
            };
            assert(index.live == 0);
            assert(index.state == .idle);
            return index;
        }
    };
}

pub const Index = struct {
    stamp: Stamp,
    table: []Cell,
    scripts: []u8,
    mapping: []u32,
    writes: []Write,
    added_scripts: []u8,
    live: u32 = 0,
    used: u32 = 0,
    state: enum { idle, preparing, published } = .idle,
    changed: u32 = 0,
    pending_live: u32 = 0,
    pending_used: u32 = 0,
    prior: Stamp = .{ .generation = 0, .tip = c.zero },
    prior_live: u32 = 0,
    prior_used: u32 = 0,

    pub fn begin(self: *Index, parent: Stamp) Error!void {
        assert(self.state != .preparing);
        if (!self.stamp.same(parent)) return error.StaleParent;
        if (parent.generation == std.math.maxInt(u64)) return error.GenerationExhausted;
        self.changed = 0;
        self.pending_live = self.live;
        self.pending_used = self.used;
        self.prior = parent;
        self.prior_used = self.used;
        self.prior_live = self.live;
        self.state = .preparing;
        assert(self.stamp.same(self.prior));
    }

    fn at(self: *const Index, slot: u32, overlay: bool) *const Cell {
        assert(slot < self.table.len);
        if (!overlay or self.mapping[slot] == 0) return &self.table[slot];
        const change = self.mapping[slot] - 1;
        assert(change < self.changed);
        assert(self.writes[change].slot == slot);
        return &self.writes[change].cell;
    }

    fn locate(self: *const Index, key: *const Key, overlay: bool) Error!Search {
        assert(!overlay or self.state == .preparing);
        const mask: u32 = @intCast(self.table.len - 1);
        assert(std.math.isPowerOfTwo(self.table.len));
        // Hashing only selects a search window. Equality always compares all 37 bytes.
        const hash: u32 = @truncate(std.hash.Wyhash.hash(0, key));
        var empty: ?u32 = null;
        for (0..@min(self.table.len, max_probes)) |i| {
            const slot = (hash +% @as(u32, @intCast(i))) & mask;
            const cell = self.at(slot, overlay);
            switch (cell.tag) {
                .empty => return .{ .slot = empty orelse slot, .found = false },
                .erased => if (empty == null) {
                    empty = slot;
                },
                .present => if (std.mem.eql(u8, &cell.key, key)) {
                    return .{ .slot = slot, .found = true };
                },
            }
        }
        if (empty) |slot| return .{ .slot = slot, .found = false };
        return error.IndexCapacity;
    }

    fn put(self: *Index, slot: u32, cell: Cell) Error!void {
        assert(self.state == .preparing);
        assert(slot < self.table.len);
        if (self.mapping[slot] == 0) {
            if (self.changed == self.writes.len) return error.WriteCapacity;
            self.changed += 1;
            self.mapping[slot] = self.changed;
        }
        self.writes[self.mapping[slot] - 1] = .{ .slot = slot, .cell = cell };
        assert(self.at(slot, true).tag == cell.tag);
    }

    pub fn insert(self: *Index, key: Key, coin: Coin) Error!void {
        assert(key[0] == 0);
        assert(coin.amount >= 0 and coin.amount <= c.max_money);
        const result = try self.locate(&key, true);
        if (result.found) return error.AlreadyPresent;
        const start = self.pending_used - self.used;
        if (coin.script.len > self.added_scripts.len - start) return error.ScriptCapacity;
        if (coin.script.len > self.scripts.len - self.pending_used) return error.ScriptCapacity;
        const size: u32 = @intCast(coin.script.len);
        try self.put(result.slot, .{
            .key = key,
            .tag = .present,
            .value = .{
                .amount = coin.amount,
                .height = coin.height,
                .coinbase = coin.coinbase,
                .start = self.pending_used,
                .size = size,
            },
        });
        @memcpy(self.added_scripts[start..][0..size], coin.script);
        self.pending_used += size;
        self.pending_live += 1;
        assert(self.pending_live <= self.table.len);
    }

    pub fn mark(self: *Index, key: Key, height: u32) Error!void {
        assert(key[0] >= 1 and key[0] <= 6);
        const result = try self.locate(&key, true);
        if (result.found) {
            // An unchanged note tree is a valid final anchor for many blocks.
            if (key[0] >= 4) return;
            return error.AlreadyPresent;
        }
        try self.put(result.slot, .{
            .tag = .present,
            .key = key,
            .value = .{ .height = height },
        });
        self.pending_live += 1;
        assert(self.pending_live <= self.table.len);
    }

    pub fn contains(self: *const Index, key: Key) Error!bool {
        const result = try self.locate(&key, false);
        assert(result.slot < self.table.len);
        assert(!result.found or self.table[result.slot].tag == .present);
        return result.found;
    }

    pub fn lookup(self: *const Index, key: Key, overlay: bool) Error!Coin {
        assert(key[0] == 0);
        const result = try self.locate(&key, overlay);
        if (!result.found) return error.MissingCoin;
        const value = self.at(result.slot, overlay).value;
        const end = value.start + value.size;
        assert(end <= if (overlay) self.pending_used else self.used);
        const script = if (end <= self.used)
            self.scripts[value.start..end]
        else
            self.added_scripts[value.start - self.used .. end - self.used];
        assert(script.len == value.size);
        return .{
            .amount = value.amount,
            .height = value.height,
            .coinbase = value.coinbase,
            .script = script,
        };
    }

    pub fn spend(self: *Index, key: Key) Error!Coin {
        assert(self.state == .preparing);
        const coin = try self.lookup(key, true);
        const result = try self.locate(&key, true);
        assert(result.found);
        try self.put(result.slot, .{ .tag = .erased });
        self.pending_live -= 1;
        return coin;
    }

    pub fn discard(self: *Index) void {
        assert(self.state == .preparing);
        for (self.writes[0..self.changed]) |write| self.mapping[write.slot] = 0;
        self.changed = 0;
        self.state = .idle;
        assert(self.used == self.prior_used);
        assert(self.live == self.prior_live);
    }

    // Once a durable commit succeeds there is no fallible operation left to publish.
    pub fn publish(self: *Index, child: Hash) void {
        assert(self.state == .preparing);
        assert(self.stamp.same(self.prior));
        const append = self.pending_used - self.used;
        @memcpy(self.scripts[self.used..self.pending_used], self.added_scripts[0..append]);
        for (self.writes[0..self.changed]) |*write| {
            std.mem.swap(Cell, &self.table[write.slot], &write.cell);
            self.mapping[write.slot] = 0;
        }
        self.live = self.pending_live;
        self.used = self.pending_used;
        self.stamp = .{ .tip = child, .generation = self.prior.generation + 1 };
        self.state = .published;
        assert(self.live <= self.table.len);
        assert(self.used <= self.scripts.len);
    }

    // An immediate reversal uses the retained before-images. Longer reversals are
    // rebuilt from the journal. Both restore content but never recycle a generation.
    pub fn undo_last(self: *Index, child: Stamp) Error!void {
        if (self.state != .published) return error.NoUndo;
        if (!self.stamp.same(child)) return error.WrongChild;
        if (self.stamp.generation == std.math.maxInt(u64)) return error.GenerationExhausted;
        assert(self.prior.generation + 1 == self.stamp.generation);
        for (self.writes[0..self.changed]) |write| self.table[write.slot] = write.cell;
        self.live = self.prior_live;
        self.used = self.prior_used;
        self.stamp = .{ .tip = self.prior.tip, .generation = self.stamp.generation + 1 };
        self.changed = 0;
        self.state = .idle;
        assert(!self.stamp.same(self.prior));
    }
};

const Tiny = Memory(.{ .cells = 16, .changes = 8, .scripts = 64, .added_scripts = 32 });
const expect = std.testing.expect;
const expect_error = std.testing.expectError;
const sample: Coin = .{ .height = 0, .amount = 7, .coinbase = false, .script = "one" };

test "parent snapshots, intra-block chains, consumed outputs, and stale generations" {
    var memory: Tiny = undefined;
    var index = memory.init(c.zero);
    const parent = index.stamp;
    const a = outpoint(c.zero, 1);
    const b = outpoint(c.zero, 2);
    try index.begin(parent);
    try index.insert(a, sample);
    try expect(!try index.contains(a));
    try expect_error(error.AlreadyPresent, index.insert(a, sample));
    const previous = try index.spend(a);
    try expect_error(error.MissingCoin, index.spend(a));
    try index.insert(b, sample);
    try std.testing.expectEqualStrings("one", previous.script);
    index.publish(@splat(7));
    try expect(!try index.contains(a));
    try expect(try index.contains(b));
    try expect_error(error.WrongChild, index.undo_last(parent));
    try index.undo_last(index.stamp);
    try expect(!try index.contains(b));
    try expect(index.used == 0 and index.live == 0);
    try expect_error(error.StaleParent, index.begin(parent));
    try expect_error(error.NoUndo, index.undo_last(index.stamp));
}

test "pool namespaces, repeated anchors and capacity failures never change the parent" {
    var memory: Tiny = undefined;
    var index = memory.init(c.zero);
    const nf = nullifier(.sapling, c.zero);
    const root = anchor(.sapling, c.zero);
    try index.begin(index.stamp);
    for (0..3) |id| {
        try index.mark(nullifier(@enumFromInt(id), c.zero), 1);
        try index.mark(anchor(@enumFromInt(id), c.zero), 1);
    }
    try expect_error(error.AlreadyPresent, index.mark(nf, 1));
    try index.mark(root, 1);
    try expect(!try index.contains(root));
    try index.insert(outpoint(c.zero, 0), sample);
    try index.insert(outpoint(c.zero, 1), sample);
    try expect_error(error.WriteCapacity, index.insert(outpoint(c.zero, 2), sample));
    index.discard();
    try expect(index.used == 0 and index.live == 0);
    try expect(!try index.contains(nf));
    try expect(!try index.contains(root));
}
