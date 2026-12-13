//! Bounded serving cache of the selected chain. The journal is authoritative.
//! A prospective body reserves its exact space before any durable mutation.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const rules = @import("rules.zig");
const block = @import("block.zig");

pub const Error = block.Error || error{ CatalogFull, BodyCapacity, UnknownHeight };
pub const Entry = struct {
    hash: c.Hash,
    start: u32,
    len: u32,
    header_len: u16,
};

pub const Catalog = struct {
    network: rules.Network,
    entries: []Entry,
    bodies: []u8,
    height: u32,
    used: u32,

    pub fn init(network: rules.Network, entries: []Entry, bytes: []u8) Error!Catalog {
        if (entries.len == 0 or entries.len > 1 << 20) return error.CatalogFull;
        if (bytes.len > std.math.maxInt(u32)) return error.BodyCapacity;
        const genesis = block.genesis(network);
        if (bytes.len < genesis.len) return error.BodyCapacity;
        const parsed = try block.Parsed.parse(genesis, network);
        @memcpy(bytes[0..genesis.len], genesis);
        entries[0] = .{
            .hash = parsed.header.hash,
            .start = 0,
            .len = @intCast(genesis.len),
            .header_len = @intCast(parsed.header.raw.len),
        };
        const self = Catalog{
            .network = network,
            .height = 0,
            .entries = entries,
            .bodies = bytes,
            .used = @intCast(genesis.len),
        };
        assert(self.used <= self.bodies.len);
        assert(self.entries[0].len > self.entries[0].header_len);
        return self;
    }

    pub fn tip(self: *const Catalog) c.Hash {
        assert(self.height < self.entries.len);
        assert(self.used == self.entries[self.height].start + self.entries[self.height].len);
        return self.entries[self.height].hash;
    }

    pub fn height_of(self: *const Catalog, hash: c.Hash) ?u32 {
        assert(self.height < self.entries.len);
        // Prefer recent blocks. The catalog limit also bounds misses.
        for (0..self.height + 1) |back| {
            const height = self.height - @as(u32, @intCast(back));
            const candidate = &self.entries[height];
            if (std.mem.eql(u8, &hash, &candidate.hash)) {
                assert(height <= self.height);
                return height;
            }
        }
        return null;
    }

    pub fn at(self: *const Catalog, height: u32) Error![]const u8 {
        if (height > self.height) return error.UnknownHeight;
        const entry = &self.entries[height];
        assert(entry.len <= c.max_block);
        assert(entry.start + entry.len <= self.used);
        return self.bodies[entry.start..][0..entry.len];
    }

    pub fn header(self: *const Catalog, height: u32) Error![]const u8 {
        const bytes = try self.at(height);
        const len = self.entries[height].header_len;
        assert(len < bytes.len);
        assert(len == 177 or len == 1487);
        return bytes[0..len];
    }

    pub fn reserve(self: *const Catalog, parsed: *const block.Parsed, size: usize) Error!void {
        if (!std.mem.eql(u8, &parsed.header.parent, &self.tip())) return error.WrongParent;
        if (self.height + 1 >= self.entries.len) return error.CatalogFull;
        if (size > self.bodies.len - self.used) return error.BodyCapacity;
        assert(size <= c.max_block);
        assert(size > parsed.header.raw.len);
    }

    pub fn publish(self: *Catalog, parsed: *const block.Parsed, bytes: []const u8) void {
        self.reserve(parsed, bytes.len) catch unreachable;
        assert(parsed.header.raw.ptr == bytes.ptr);
        const len: u32 = @intCast(bytes.len);
        @memcpy(self.bodies[self.used..][0..len], bytes);
        self.height += 1;
        self.entries[self.height] = .{
            .hash = parsed.header.hash,
            .start = self.used,
            .len = len,
            .header_len = @intCast(parsed.header.raw.len),
        };
        self.used += len;
        assert(std.mem.eql(u8, &self.tip(), &parsed.header.hash));
    }

    pub fn rewind(self: *Catalog, height: u32) void {
        assert(height <= self.height);
        self.used = self.entries[height].start + self.entries[height].len;
        self.height = height;
        assert(self.used <= self.bodies.len);
    }

    pub fn locator(self: *const Catalog, hashes: *[64]c.Hash) []const c.Hash {
        var height = self.height;
        var step: u32 = 1;
        for (hashes, 0..) |*hash, index| {
            hash.* = self.entries[height].hash;
            if (height == 0) {
                assert(std.mem.eql(u8, &hashes[0], &self.tip()));
                assert(std.mem.eql(u8, hash, &self.entries[0].hash));
                return hashes[0 .. index + 1];
            }
            height -|= step;
            if (index >= 10) step *= 2;
        }
        unreachable; // Eleven direct parents plus twenty doublings span the catalog.
    }
};

test "every prefix is visible at its exact height, and rewind hides the suffix" {
    var entries: [11]Entry = undefined;
    var buffer: [32 * 1024]u8 = undefined;
    var chain = try Catalog.init(.mainnet, &entries, &buffer);
    var locator: [64]c.Hash = undefined;
    inline for (1..11) |i| {
        const bytes = @embedFile(std.fmt.comptimePrint("testdata/main-{d}.bin", .{i}));
        const parsed = try block.Parsed.parse(bytes, .mainnet);
        try chain.reserve(&parsed, bytes.len);
        try std.testing.expectEqual(i - 1, chain.height);
        chain.publish(&parsed, bytes);
        try std.testing.expectEqualSlices(u8, bytes, try chain.at(i));
        try std.testing.expectEqual(i + 1, chain.locator(&locator).len);
    }
    const last = chain.tip();
    chain.rewind(4);
    try std.testing.expect(chain.height_of(last) == null);
    try std.testing.expectError(error.UnknownHeight, chain.at(5));
    try std.testing.expectEqual(5, chain.locator(&locator).len);
}
