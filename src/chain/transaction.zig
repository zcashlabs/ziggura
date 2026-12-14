//! Borrow immutable wire bytes for the lifetime of a single block operation.
//! The decoder checks structure. Activation, spendability and proof validity are separate.
const std = @import("std");
const codec = @import("../common/root.zig").codec;
const assert = std.debug.assert;
const Reader = codec.Reader;
const Hash = codec.Hash;

pub const Error = codec.Error || error{
    Version,
    Group,
    Money,
    Flags,
    TrailingData,
};

pub const groups = [_]u32{
    0, 0, 0, 0x03c48270, 0x892f2085, 0x26a7270a, 0xd884b698, 0x8787a320,
};

pub const OutPoint = struct {
    hash: Hash,
    index: u32,

    pub fn is_null(self: *const OutPoint) bool {
        comptime assert(@sizeOf(u32) == 4);
        comptime assert(@sizeOf(Hash) == 32);
        return self.index == 0xffffffff and std.mem.eql(u8, &self.hash, &codec.zero);
    }
};

pub const Input = struct {
    prev: OutPoint,
    script: []const u8,
    sequence: u32,
    raw: []const u8,

    pub fn read(r: *Reader) Error!Input {
        const start = r.pos;
        const hash = (try r.fixed(32)).*;
        const index = try r.int(u32);
        const script = try r.vector(1);
        const sequence = try r.int(u32);
        const bytes = r.span(start);
        assert(bytes.len >= 41);
        assert(bytes.len == 40 + codec.compact_len(script.len) + script.len);
        return .{
            .prev = .{ .hash = hash, .index = index },
            .script = script,
            .sequence = sequence,
            .raw = bytes,
        };
    }
};

pub const Output = struct {
    value: i64,
    script: []const u8,
    raw: []const u8,

    pub fn read(r: *Reader) Error!Output {
        const start = r.pos;
        const value = try r.int(i64);
        if (value < 0 or value > codec.max_money) return error.Money;
        const script = try r.vector(1);
        const bytes = r.span(start);
        assert(bytes.len >= 9);
        assert(bytes.len == 8 + codec.compact_len(script.len) + script.len);
        return .{ .value = value, .script = script, .raw = bytes };
    }
};

pub const Sapling = struct {
    spends: []const u8 = &.{},
    outputs: []const u8 = &.{},
    spend_count: u32 = 0,
    output_count: u32 = 0,
    balance: i64 = 0,
    anchor: []const u8 = &.{},
    auth: []const u8 = &.{},

    fn modern(r: *Reader) Error!Sapling {
        var sapling: Sapling = .{};
        sapling.spends = try r.vector(96);
        sapling.outputs = try r.vector(756);
        sapling.spend_count = @intCast(@divExact(sapling.spends.len, 96));
        sapling.output_count = @intCast(@divExact(sapling.outputs.len, 756));
        if (sapling.spend_count + sapling.output_count == 0) return sapling;
        sapling.balance = try read_balance(r);
        if (sapling.spend_count > 0) sapling.anchor = try r.take(32);
        // Grouped proofs, spend signatures, output proofs, then binding signature.
        assert(sapling.spend_count <= codec.max_message / 96);
        assert(sapling.output_count <= codec.max_message / 756);
        sapling.auth = try r.take(256 * sapling.spend_count + 192 * sapling.output_count + 64);
        assert(sapling.auth.len >= 256);
        return sapling;
    }
};

pub const Actions = struct {
    items: []const u8 = &.{},
    count: u32 = 0,
    flags: u8 = 0,
    balance: i64 = 0,
    anchor: []const u8 = &.{},
    proof: []const u8 = &.{},
    auth: []const u8 = &.{},

    fn read(r: *Reader, ironwood: bool) Error!Actions {
        var bundle: Actions = .{};
        bundle.items = try r.vector(820);
        bundle.count = @intCast(@divExact(bundle.items.len, 820));
        if (bundle.count == 0) return bundle;
        bundle.flags = try r.int(u8);
        const allowed: u8 = if (ironwood) 7 else 3;
        if (bundle.flags & ~allowed != 0) return error.Flags;
        bundle.balance = try read_balance(r);
        bundle.anchor = try r.take(32);
        // The size prefix is not part of the authorization digest.
        bundle.proof = try r.vector(1);
        const start: u32 = r.pos - @as(u32, @intCast(bundle.proof.len));
        assert(bundle.count <= codec.max_message / 820);
        _ = try r.take(64 * bundle.count + 64);
        bundle.auth = r.span(start);
        assert(bundle.auth.len - bundle.proof.len == 64 * (bundle.count + 1));
        return bundle;
    }
};

fn read_balance(r: *Reader) Error!i64 {
    const balance = try r.int(i64);
    if (balance < -codec.max_money or balance > codec.max_money) return error.Money;
    assert(balance >= -codec.max_money);
    assert(balance <= codec.max_money);
    return balance;
}

pub const Tx = struct {
    raw: []const u8 = &.{},
    header: []const u8 = &.{},
    version: u32 = 0,
    branch: u32 = 0,
    lock_time: u32 = 0,
    expiry: u32 = 0,
    input_count: u32 = 0,
    inputs: []const u8 = &.{},
    output_count: u32 = 0,
    outputs: []const u8 = &.{},
    output_value: i64 = 0,
    joinsplits: []const u8 = &.{},
    join_key: []const u8 = &.{},
    join_signature: []const u8 = &.{},
    sapling: Sapling = .{},
    orchard: Actions = .{},
    ironwood: Actions = .{},

    pub fn decode(bytes: []const u8) Error!Tx {
        if (bytes.len > codec.max_block) return error.Limit;
        var r = try Reader.init(bytes);
        const tx = try read(&r);
        if (r.left() != 0) return error.TrailingData;
        assert(tx.raw.len == bytes.len);
        assert(tx.version > 0);
        return tx;
    }

    pub fn read(r: *Reader) Error!Tx {
        const start = r.pos;
        errdefer r.pos = start;
        var tx: Tx = .{};
        const encoded = try r.int(u32);
        const overwinter = encoded & 0x80000000 != 0;
        tx.version = encoded & 0x7fffffff;
        if (tx.version == 0 or tx.version > 6) return error.Version;
        if (overwinter != (tx.version >= 3)) return error.Version;
        if (overwinter and try r.int(u32) != groups[tx.version]) return error.Group;
        if (tx.version >= 5) {
            tx.branch = try r.int(u32);
            tx.lock_time = try r.int(u32);
            tx.expiry = try r.int(u32);
        }
        tx.header = r.span(start);
        try tx.transparent(r);
        if (tx.version >= 5) {
            tx.sapling = try Sapling.modern(r);
            tx.orchard = try Actions.read(r, false);
            if (tx.version == 6) tx.ironwood = try Actions.read(r, true);
        } else {
            try tx.historical(r);
        }
        tx.raw = r.span(start);
        if (tx.raw.len > codec.max_block) return error.Limit;
        assert(tx.raw.len >= 10);
        assert((tx.version >= 5) == (tx.header.len == 20));
        return tx;
    }

    fn transparent(self: *Tx, r: *Reader) Error!void {
        self.input_count = try r.count(41);
        const inputs_start = r.pos;
        for (0..self.input_count) |_| _ = try Input.read(r);
        self.inputs = r.span(inputs_start);
        self.output_count = try r.count(9);
        const outputs_start = r.pos;
        for (0..self.output_count) |_| {
            const output = try Output.read(r);
            self.output_value += output.value;
            if (self.output_value > codec.max_money) return error.Money;
        }
        self.outputs = r.span(outputs_start);
        assert(self.inputs.len >= self.input_count * 41);
        assert(self.outputs.len >= self.output_count * 9);
    }

    fn historical(self: *Tx, r: *Reader) Error!void {
        assert(self.version >= 1);
        assert(self.version <= 4);
        self.lock_time = try r.int(u32);
        if (self.version >= 3) self.expiry = try r.int(u32);
        if (self.version == 4) {
            const s = &self.sapling;
            s.balance = try read_balance(r);
            s.spends = try r.vector(384);
            s.outputs = try r.vector(948);
            s.spend_count = @intCast(@divExact(s.spends.len, 384));
            s.output_count = @intCast(@divExact(s.outputs.len, 948));
        }
        if (self.version >= 2) {
            self.joinsplits = try r.vector(if (self.version == 4) 1698 else 1802);
            if (self.joinsplits.len > 0) {
                self.join_key = try r.take(32);
                self.join_signature = try r.take(64);
            }
        }
        if (self.sapling.spends.len + self.sapling.outputs.len > 0) {
            self.sapling.auth = try r.take(64);
        }
        assert((self.joinsplits.len == 0) == (self.join_key.len == 0));
    }

    pub fn is_coinbase(self: *const Tx) bool {
        if (self.input_count != 1) return false;
        // Only called on a decoded transaction, so the first prevout exists.
        assert(self.inputs.len >= 41);
        const index = std.mem.readInt(u32, self.inputs[32..36], .little);
        const prev = OutPoint{ .hash = self.inputs[0..32].*, .index = index };
        assert(self.raw.len > self.inputs.len);
        return prev.is_null();
    }
};

test "historical coinbase length, prevout and every truncated prefix" {
    const block = @embedFile("../testdata/mainnet/main-1.bin");
    const bytes = block[1488..];
    const tx = try Tx.decode(bytes);
    try std.testing.expect(tx.is_coinbase());
    try std.testing.expectEqual(1, tx.version);
    try std.testing.expectEqual(1, tx.input_count);
    try std.testing.expectEqual(2, tx.output_count);
    for (0..bytes.len) |len| {
        var r = try Reader.init(bytes[0..len]);
        try std.testing.expectError(error.Truncated, Tx.read(&r));
        try std.testing.expectEqual(0, r.pos);
    }
}

test "wrong version flags, group, excessive value and trailing data" {
    var bytes = @embedFile("../testdata/mainnet/main-1.bin")[1488..].*;
    bytes[3] = 128;
    try std.testing.expectError(error.Version, Tx.decode(&bytes));
    bytes[0] = 6;
    try std.testing.expectError(error.Group, Tx.decode(&bytes));
    bytes = @embedFile("../testdata/mainnet/main-1.bin")[1488..].*;
    const tx = try Tx.decode(&bytes);
    const start = @intFromPtr(tx.outputs.ptr) - @intFromPtr(&bytes);
    @memset(bytes[start..][0..8], 255);
    try std.testing.expectError(error.Money, Tx.decode(&bytes));
    const valid = @embedFile("../testdata/mainnet/main-0.bin")[1488..];
    try std.testing.expectError(error.TrailingData, Tx.decode(valid ++ "\x00"));
}
