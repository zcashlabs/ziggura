//! Parent state, a bounded overlay, and exact before-images. No pointer into a
//! frame is retained. Reads of the parent remain stable until publication.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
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
pub const max_probes: u32 = 128;

/// Triangular offsets visit each slot once in a power-of-two table before truncation.
/// For 0 <= j < i < N, the factors of 2(T_i - T_j) = (i - j)(i + j + 1) have opposite
/// parity. The even factor is less than 2N, so the difference cannot be a multiple of N.
pub fn probe_slot(hash: u32, mask: u32, ordinal: usize) u32 {
    assert(ordinal < max_probes);
    assert(ordinal <= mask);
    const i: u32 = @intCast(ordinal);
    return (hash +% (i * (i + 1) / 2)) & mask;
}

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

pub fn sprout_nullifier(hash: Hash) Key {
    var key = outpoint(hash, 0);
    key[0] = 7;
    assert(key[0] == 7);
    assert(std.mem.eql(u8, key[1..33], &hash));
    return key;
}

pub fn sprout_anchor(hash: Hash) Key {
    var key = outpoint(hash, 0);
    key[0] = 8;
    assert(key[0] == 8);
    assert(std.mem.eql(u8, key[1..33], &hash));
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
    ordinal: u8 = 0, // Successful probe, stored in the existing cell padding.
    value: Value = .{ .height = 0 },
};

/// Counts needed by compaction. Track the number of long probes so removing
/// the last one clears the trigger without a scan for a new maximum.
pub const Usage = struct {
    pub const long_probe = max_probes / 2;
    erased: u32 = 0,
    live_bytes: u32 = 0,
    long_probes: u32 = 0,

    pub fn record(self: *Usage, before: *const Cell, after: *const Cell) void {
        assert(@intFromPtr(before) != @intFromPtr(after));
        if (before.tag == .erased) self.erased -= 1;
        if (after.tag == .erased) self.erased += 1;
        if (before.tag == .present) {
            self.live_bytes -= before.value.size;
            self.long_probes -= @intFromBool(before.ordinal >= long_probe - 1);
        }
        if (after.tag == .present) {
            self.live_bytes += after.value.size;
            self.long_probes += @intFromBool(after.ordinal >= long_probe - 1);
        }
        assert(after.tag != .present or self.live_bytes >= after.value.size);
    }
};

const Write = struct { slot: u32, cell: Cell };
const Search = struct { slot: u32, ordinal: u8, found: bool };

comptime {
    assert(@sizeOf(Cell) == 64);
    assert(max_probes - 1 <= std.math.maxInt(u8));
}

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

/// Slices over a fixed startup reservation. A large bank can exceed the compiler's
/// 32-bit struct-size limit. The layout is process-local and never serialized.
pub const Reservation = struct {
    table: []Cell,
    mapping: []u32,
    scripts: []u8,
    writes: []Write,
    added_scripts: []u8,

    pub const alignment = @max(@alignOf(Cell), @alignOf(Write), @alignOf(u32));

    pub fn size(comptime limits: Limits) usize {
        comptime {
            assert(@bitSizeOf(usize) >= 64);
            assert(limits.cells >= 4 and std.math.isPowerOfTwo(limits.cells));
            assert(limits.changes >= 1 and limits.changes <= limits.cells);
            assert(limits.scripts >= limits.added_scripts);
            assert(limits.scripts <= std.math.maxInt(u32) - limits.added_scripts);
            assert(@sizeOf(Cell) % alignment == 0);
            assert(@sizeOf(Write) % alignment == 0);
        }
        const values = @as(usize, limits.cells) * (@sizeOf(Cell) + @sizeOf(u32));
        const edits = @as(usize, limits.changes) * @sizeOf(Write);
        return std.mem.alignForward(
            usize,
            values + edits + limits.scripts + limits.added_scripts,
            alignment,
        );
    }

    pub fn bind(comptime limits: Limits, bytes: []align(alignment) u8) Reservation {
        assert(bytes.len == size(limits));
        const table_end = @as(usize, limits.cells) * @sizeOf(Cell);
        const write_end = table_end + @as(usize, limits.changes) * @sizeOf(Write);
        const map_end = write_end + @as(usize, limits.cells) * @sizeOf(u32);
        const script_end = map_end + limits.scripts;
        const added_end = script_end + limits.added_scripts;
        assert(added_end <= bytes.len and bytes.len - added_end < alignment);
        const layout = Reservation{
            .table = @alignCast(std.mem.bytesAsSlice(Cell, bytes[0..table_end])),
            .writes = @alignCast(std.mem.bytesAsSlice(Write, bytes[table_end..write_end])),
            .mapping = @alignCast(std.mem.bytesAsSlice(u32, bytes[write_end..map_end])),
            .scripts = bytes[map_end..script_end],
            .added_scripts = bytes[script_end..added_end],
        };
        assert(layout.table.len == limits.cells and layout.mapping.len == limits.cells);
        assert(layout.writes.len == limits.changes);
        return layout;
    }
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
    // Derived only from committed cells. An imported or rewound view
    // starts unmeasured, and maintenance seeds it at the next check.
    usage: ?Usage = null,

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
        var empty: ?Search = null;
        for (0..@min(self.table.len, max_probes)) |i| {
            const slot = probe_slot(hash, mask, i);
            const cell = self.at(slot, overlay);
            const ordinal: u8 = @intCast(i);
            switch (cell.tag) {
                .empty => return empty orelse .{ .slot = slot, .ordinal = ordinal, .found = false },
                .erased => if (empty == null) {
                    empty = .{ .slot = slot, .ordinal = ordinal, .found = false };
                },
                .present => if (std.mem.eql(u8, &cell.key, key)) {
                    return .{ .slot = slot, .ordinal = ordinal, .found = true };
                },
            }
        }
        if (empty) |available| return available;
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

    const Payload = struct { value: Value, bytes: []const u8 };

    fn insert_payload(self: *Index, key: Key, value: Value, payload: []const u8) Error!void {
        assert(self.state == .preparing);
        assert(key[0] == 0 or key[0] == 8 or key[0] == 9);
        const result = try self.locate(&key, true);
        if (result.found) {
            if (key[0] == 8) return;
            return error.AlreadyPresent;
        }
        const start = self.pending_used - self.used;
        if (payload.len > self.added_scripts.len - start) return error.ScriptCapacity;
        if (payload.len > self.scripts.len - self.pending_used) return error.ScriptCapacity;
        const size: u32 = @intCast(payload.len);
        var stored = value;
        stored.start = self.pending_used;
        stored.size = size;
        try self.put(result.slot, .{
            .key = key,
            .tag = .present,
            .ordinal = result.ordinal,
            .value = stored,
        });
        @memcpy(self.added_scripts[start..][0..size], payload);
        self.pending_used += size;
        self.pending_live += 1;
        assert(self.pending_live <= self.table.len);
    }

    fn payload_at_slot(self: *const Index, slot: u32, overlay: bool) Payload {
        assert(slot < self.table.len);
        const value = self.at(slot, overlay).value;
        const end = value.start + value.size;
        assert(end <= if (overlay) self.pending_used else self.used);
        const bytes = if (end <= self.used)
            self.scripts[value.start..end]
        else
            self.added_scripts[value.start - self.used .. end - self.used];
        assert(bytes.len == value.size);
        return .{ .value = value, .bytes = bytes };
    }

    fn lookup_payload(self: *const Index, key: Key, overlay: bool) Error!?Payload {
        assert(key[0] == 0 or key[0] == 8 or key[0] == 9);
        const result = try self.locate(&key, overlay);
        if (!result.found) return null;
        return self.payload_at_slot(result.slot, overlay);
    }

    pub fn insert(self: *Index, key: Key, coin: Coin) Error!void {
        assert(key[0] == 0 or key[0] == 9);
        assert(coin.amount >= 0 and coin.amount <= c.max_money);
        try self.insert_payload(key, .{
            .amount = coin.amount,
            .height = coin.height,
            .coinbase = coin.coinbase,
        }, coin.script);
    }

    pub fn insert_sprout_anchor(
        self: *Index,
        root: Hash,
        height: u32,
        encoded: []const u8,
    ) Error!void {
        assert(encoded.len > 0 and encoded.len <= c.max_block);
        const key = sprout_anchor(root);
        assert(key[0] == 8);
        try self.insert_payload(key, .{ .height = height }, encoded);
    }

    pub fn mark(self: *Index, key: Key, height: u32) Error!void {
        assert(key[0] >= 1 and key[0] <= 7);
        const result = try self.locate(&key, true);
        if (result.found) {
            // An unchanged Sapling/Orchard/Ironwood note tree stays a valid final anchor.
            if (key[0] >= 4 and key[0] <= 6) return;
            return error.AlreadyPresent;
        }
        try self.put(result.slot, .{
            .tag = .present,
            .ordinal = result.ordinal,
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
        assert(key[0] == 0 or key[0] == 9);
        const found = (try self.lookup_payload(key, overlay)) orelse return error.MissingCoin;
        assert(found.bytes.len == found.value.size);
        return .{
            .amount = found.value.amount,
            .height = found.value.height,
            .coinbase = found.value.coinbase,
            .script = found.bytes,
        };
    }

    pub fn lookup_sprout_anchor(
        self: *const Index,
        root: Hash,
        overlay: bool,
    ) Error!?[]const u8 {
        const key = sprout_anchor(root);
        assert(key[0] == 8);
        const found = (try self.lookup_payload(key, overlay)) orelse return null;
        assert(found.bytes.len > 0);
        return found.bytes;
    }

    pub fn spend(self: *Index, key: Key) Error!Coin {
        assert(self.state == .preparing);
        assert(key[0] == 0 or key[0] == 9);
        const result = try self.locate(&key, true);
        if (!result.found) return error.MissingCoin;
        const found = self.payload_at_slot(result.slot, true);
        const coin = Coin{
            .amount = found.value.amount,
            .height = found.value.height,
            .coinbase = found.value.coinbase,
            .script = found.bytes,
        };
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
            const slot = &self.table[write.slot];
            if (self.usage) |*usage| usage.record(slot, &write.cell);
            std.mem.swap(Cell, slot, &write.cell);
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
        self.usage = null;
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

test "sprout tags 7 and 8 reuse payload storage, isolate overlay, publish, undo, and discard" {
    var memory: Tiny = undefined;
    var index = memory.init(c.zero);
    const h: Hash = @splat(0x42);
    const nf = sprout_nullifier(h);
    const anc = sprout_anchor(h);
    try expect(nf[0] == 7 and anc[0] == 8);

    try index.begin(index.stamp);
    try index.mark(nf, 5);
    try expect_error(error.AlreadyPresent, index.mark(nf, 5));
    try index.insert_sprout_anchor(h, 5, "frontier-a");
    // Repeated anchor is idempotent and does not consume additional payload bytes.
    try index.insert_sprout_anchor(h, 6, "frontier-b");
    try expect(index.pending_used == "frontier-a".len);
    // Parent snapshot never sees uncommitted overlay writes.
    try expect(!try index.contains(nf));
    try expect(!try index.contains(anc));
    try expect((try index.lookup_sprout_anchor(h, false)) == null);
    try std.testing.expectEqualStrings("frontier-a", (try index.lookup_sprout_anchor(h, true)).?);
    index.publish(@splat(9));

    try expect(try index.contains(nf));
    try expect(try index.contains(anc));
    try std.testing.expectEqualStrings("frontier-a", (try index.lookup_sprout_anchor(h, false)).?);
    // Tag-7 nullifier collision across blocks fails; tag-8 anchor remains idempotent; undo reverts.
    try index.undo_last(index.stamp);
    try expect(index.used == 0 and index.live == 0);
    try expect(!try index.contains(nf));
    try expect((try index.lookup_sprout_anchor(h, false)) == null);

    // ScriptCapacity overflow on tag 8 rolls back cleanly on discard.
    try index.begin(index.stamp);
    try index.mark(nf, 7);
    const oversized = [_]u8{0xaa} ** 33;
    try expect_error(error.ScriptCapacity, index.insert_sprout_anchor(h, 7, &oversized));
    index.discard();
    try expect(index.used == 0 and index.live == 0);
    try expect(!try index.contains(nf));
}

test "triangular probes visit distinct slots including wrapped small tables" {
    const testing = std.testing;
    var n: u32 = 4;
    while (n <= 1 << 27) : (n *= 2) {
        const mask = n - 1;
        for ([_]u32{ 0, mask, n, 0x7fff_fffc, 0xffff_ffff }) |home| {
            var seen: [max_probes]u32 = undefined;
            var expected = home & mask;
            for (0..@min(max_probes, n)) |i| {
                const actual = probe_slot(home, mask, i);
                try testing.expectEqual(expected, actual);
                try testing.expect(std.mem.indexOfScalar(u32, seen[0..i], actual) == null);
                seen[i] = actual;
                expected = (expected + @as(u32, @intCast(i + 1))) & mask;
            }
        }
    }
}

test "dense index resolves live and absent keys after overlay rollback" {
    const testing = std.testing;
    const slots = 1 << 18;
    const batch = 1 << 12;
    const live = slots * 3 / 4;
    const Mem = Memory(.{
        .cells = slots,
        .changes = batch,
        .scripts = 64,
        .added_scripts = 64,
    });
    const mem = try testing.allocator.create(Mem);
    defer testing.allocator.destroy(mem);
    var db = mem.init(c.zero);
    const hash: Hash = @splat(0x33);
    const coin = Coin{ .amount = 17, .height = 1, .script = "", .coinbase = false };
    for (0..live / batch) |b| {
        try db.begin(db.stamp);
        for (b * batch..(b + 1) * batch) |i| {
            try db.insert(outpoint(hash, @intCast(i)), coin);
        }
        db.publish(@splat(@intCast(b + 1)));
    }
    try testing.expectEqual(live, db.live);
    for (0..2) |round| {
        try db.begin(db.stamp);
        for (0..batch / 2) |i| {
            _ = try db.spend(outpoint(hash, @intCast(i * 83)));
            try db.insert(outpoint(hash, @intCast(live + i)), coin);
        }
        if (round == 0) {
            db.discard();
        } else {
            db.publish(@splat(0xfe));
            try db.undo_last(db.stamp);
        }
        try testing.expectEqual(live, db.live);
    }
    for (0..slots) |i| {
        const key = outpoint(hash, @intCast(i));
        const result = try db.locate(&key, false);
        try testing.expectEqual(i < live, result.found);
        if (result.found) {
            try testing.expectEqual(result.ordinal, db.table[result.slot].ordinal);
        }
    }
}
