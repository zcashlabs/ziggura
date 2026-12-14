//! The ledger thread owns allocation and reclamation. Workers only read their
//! views. Store one copy of each resolved input until its FIFO completion.
const std = @import("std");
const assert = std.debug.assert;
const Coin = @import("../../consensus/root.zig").authorization.Coin;
const PqSpent = @import("../../chain/root.zig").v7.PqSpent;
const typed = @import("../v7/verify.zig");

const alignment = @max(@alignOf(Coin), @alignOf(PqSpent));
// A Mainnet consolidation can spend thousands of P2PKH outputs. Keep all
// standard P2PKH inputs asynchronous even at the transparent input ceiling.
pub const max_scripts = 2 * 1024 * 1024;
const capacity = 16 * 1024 * 1024;
const max_payload = (@sizeOf(Coin) + @sizeOf(PqSpent)) * typed.max_tx_inputs + max_scripts;

comptime {
    assert(@sizeOf(Coin) % alignment == 0);
    assert(@sizeOf(PqSpent) % alignment == 0);
    // A copy must fit even if we also have to skip an incomplete tail.
    assert(2 * max_payload <= capacity);
    assert(max_scripts >= typed.max_tx_inputs * 25);
    assert(capacity % alignment == 0);
}

pub const View = struct {
    coins: []const Coin,
    pq: []const PqSpent,
    end: u64,
};

pub const Source = struct {
    coins: []const Coin = &.{},
    pq: []const PqSpent = &.{},

    /// Oversized scripts are valid. The caller must drain the queue and
    /// authorize synchronously while the original scripts remain accessible.
    pub fn size(self: Source) ?u32 {
        assert(self.coins.len <= typed.max_tx_inputs);
        assert(self.pq.len <= typed.max_tx_inputs);
        var scripts: u32 = 0;
        for (self.coins) |coin| {
            if (coin.script.len > max_scripts - scripts) return null;
            scripts += @intCast(coin.script.len);
        }
        const raw = self.coins.len * @sizeOf(Coin) + self.pq.len * @sizeOf(PqSpent) + scripts;
        assert(raw <= max_payload);
        return @intCast(std.mem.alignForward(usize, raw, alignment));
    }
};

pub const Ring = struct {
    bytes: []align(alignment) u8,
    read: u64 = 0,
    write: u64 = 0,

    pub fn init(allocator: std.mem.Allocator) !Ring {
        const bytes = try allocator.alignedAlloc(u8, .fromByteUnits(alignment), capacity);
        assert(bytes.len == capacity);
        assert(@intFromPtr(bytes.ptr) % alignment == 0);
        return .{ .bytes = bytes };
    }

    pub fn deinit(self: *Ring, allocator: std.mem.Allocator) void {
        assert(self.write == self.read);
        assert(self.bytes.len == capacity);
        allocator.free(self.bytes);
    }

    pub fn copy(self: *Ring, src: Source, len: u32) ?View {
        assert(len <= max_payload and len % alignment == 0);
        assert(self.write - self.read <= capacity);
        const pos: u32 = @intCast(self.write % capacity);
        const pad = if (pos + len > capacity) capacity - pos else 0;
        const end = self.write + pad + len;
        if (end - self.read > capacity) return null;
        const start = if (pad == 0) pos else 0;
        const mem = self.bytes[start..][0..len];
        const coins_end = src.coins.len * @sizeOf(Coin);
        const pq_end = coins_end + src.pq.len * @sizeOf(PqSpent);
        const coins: []Coin = @alignCast(std.mem.bytesAsSlice(Coin, mem[0..coins_end]));
        const pq: []PqSpent = @alignCast(std.mem.bytesAsSlice(PqSpent, mem[coins_end..pq_end]));
        @memcpy(pq, src.pq);
        var off = pq_end;
        for (src.coins, coins) |from, *to| {
            const dst = mem[off..][0..from.script.len];
            @memcpy(dst, from.script);
            to.* = .{ .value = from.value, .script = dst };
            off += dst.len;
        }
        assert(std.mem.alignForward(usize, off, alignment) == len);
        self.write = end;
        return .{ .coins = coins, .pq = pq, .end = end };
    }

    pub fn release(self: *Ring, end: u64) void {
        assert(self.read <= end);
        assert(end <= self.write);
        self.read = end;
    }
};

test "FIFO input ownership spans wraparound, backpressure and empty views" {
    const t = std.testing;
    var ring = try Ring.init(t.allocator);
    defer ring.deinit(t.allocator);
    const script = try t.allocator.alloc(u8, max_scripts);
    defer t.allocator.free(script);
    const coin = Coin{ .value = 7, .script = script };
    const pq = PqSpent{ .value = 8, .format = 0, .scheme = 0, .commitment = @splat(1) };
    const src = Source{ .coins = &.{coin}, .pq = &.{pq} };
    const len = src.size().?;
    var views: [128]View = undefined;
    const count = capacity / len;
    try t.expect(count < views.len);
    for (0..count) |i| {
        @memset(script, @intCast(i));
        views[i] = ring.copy(src, len).?;
    }
    const before = ring.write;
    try t.expect(ring.copy(src, len) == null);
    try t.expectEqual(before, ring.write);
    const empty = ring.copy(.{}, 0).?;
    try t.expectEqual(0, empty.coins.len);
    ring.release(views[0].end);
    @memset(script, 0xee);
    const wrapped = ring.copy(src, len).?;
    try t.expectEqual(views[0].coins.ptr, wrapped.coins.ptr);
    for (1..count) |i| {
        try t.expectEqual(i, views[i].coins[0].script[0]);
        try t.expectEqual(pq, views[i].pq[0]);
        ring.release(views[i].end);
    }
    ring.release(empty.end);
    try t.expectEqualSlices(u8, script, wrapped.coins[0].script);
    ring.release(wrapped.end);
    try t.expectEqual(ring.read, ring.write);
}
