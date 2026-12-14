//! Bounded read-only chain source adapter for Zakura P2P v2 header and block serving.
//!
//! Bridges `catalog.Catalog` (the node's authoritative serving cache) into the sans-I/O
//! `v2_exchange` header-sync and block-sync engines with zero heap allocation and zero I/O.
//! Also permits deterministic test sources (such as Mainnet NU7 recording slices) without
//! altering production serving invariants.

const std = @import("std");
const assert = std.debug.assert;
const catalog = @import("../../../storage/root.zig").catalog;
const v2 = @import("../../../wire/root.zig").v2;

/// Maximum unique locator hashes carried by Stream 5 Version 9 `SubscribeHeaders(Open)`.
pub const max_v9_locators: usize = v2.header_sync.max_locator_hashes;

comptime {
    assert(max_v9_locators == 13);
}

/// Snapshot of a local chain's servable range and cumulative work.
pub const ChainTip = struct {
    low_height: u32,
    high_height: u32,
    anchor_hash: [32]u8,
    tip_hash: [32]u8,
    work: u256,

    pub fn assert_valid(self: ChainTip) void {
        assert(self.low_height <= self.high_height);
        assert(self.high_height <= v2.codec.height_max);
    }
};

/// Read-only chain source interface consumed by `v2_exchange` serving and locator builders.
pub const ChainSource = struct {
    ctx: *const anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        tip: *const fn (ctx: *const anyopaque) ChainTip,
        height_of: *const fn (ctx: *const anyopaque, hash: [32]u8) ?u32,
        header_at: *const fn (ctx: *const anyopaque, height: u32) ?[]const u8,
        block_at: *const fn (ctx: *const anyopaque, height: u32) ?[]const u8,
        fill_locator: *const fn (ctx: *const anyopaque, out: *[max_v9_locators][32]u8) u8,
    };

    pub fn tip(self: ChainSource) ChainTip {
        assert(@intFromPtr(self.ctx) != 0);
        const result = self.vtable.tip(self.ctx);
        result.assert_valid();
        assert(result.high_height >= result.low_height);
        return result;
    }

    pub fn height_of(self: ChainSource, hash: [32]u8) ?u32 {
        assert(@intFromPtr(self.ctx) != 0);
        const maybe_h = self.vtable.height_of(self.ctx, hash);
        if (maybe_h) |h| {
            const t = self.tip();
            assert(h >= t.low_height and h <= t.high_height);
        }
        return maybe_h;
    }

    pub fn header_at(self: ChainSource, height: u32) ?[]const u8 {
        assert(@intFromPtr(self.ctx) != 0);
        const maybe = self.vtable.header_at(self.ctx, height);
        if (maybe) |hdr| {
            assert(hdr.len == v2.header_sync.common_header_bytes or
                hdr.len == v2.header_sync.regtest_header_bytes);
        }
        return maybe;
    }

    pub fn block_at(self: ChainSource, height: u32) ?[]const u8 {
        assert(@intFromPtr(self.ctx) != 0);
        const maybe = self.vtable.block_at(self.ctx, height);
        if (maybe) |blk| {
            assert(blk.len > 0 and blk.len <= v2.codec.max_block_bytes);
        }
        return maybe;
    }

    pub fn fill_locator(self: ChainSource, out: *[max_v9_locators][32]u8) []const [32]u8 {
        const count = self.vtable.fill_locator(self.ctx, out);
        assert(count >= 1 and count <= max_v9_locators);
        const t = self.tip();
        assert(std.mem.eql(u8, &out[0], &t.tip_hash));
        return out[0..count];
    }
};

/// Zero-allocation adapter binding a node's `catalog.Catalog` and `u256` cumulative chain work.
pub const CatalogSource = struct {
    cat: *const catalog.Catalog,
    chain_work: u256 = 0,

    pub fn init(cat: *const catalog.Catalog, chain_work: u256) CatalogSource {
        assert(cat.height < cat.entries.len);
        assert(cat.used <= cat.bodies.len);
        return .{ .cat = cat, .chain_work = chain_work };
    }

    pub fn as_source(self: *const CatalogSource) ChainSource {
        assert(self.cat.height < self.cat.entries.len);
        assert(self.cat.used <= self.cat.bodies.len);
        return .{ .ctx = @ptrCast(self), .vtable = &vtable };
    }

    const vtable = ChainSource.VTable{
        .tip = tip_fn,
        .height_of = height_of_fn,
        .header_at = header_at_fn,
        .block_at = block_at_fn,
        .fill_locator = fill_locator_fn,
    };

    fn from_ctx(ctx: *const anyopaque) *const CatalogSource {
        const ptr: *const CatalogSource = @ptrCast(@alignCast(ctx));
        assert(ptr.cat.height < ptr.cat.entries.len);
        assert(ptr.cat.used <= ptr.cat.bodies.len);
        return ptr;
    }

    fn tip_fn(ctx: *const anyopaque) ChainTip {
        const self = from_ctx(ctx);
        const result = ChainTip{
            .low_height = 0,
            .high_height = self.cat.height,
            .anchor_hash = self.cat.entries[0].hash,
            .tip_hash = self.cat.tip(),
            .work = self.chain_work,
        };
        result.assert_valid();
        assert(result.low_height == 0);
        assert(result.high_height == self.cat.height);
        return result;
    }

    fn height_of_fn(ctx: *const anyopaque, hash: [32]u8) ?u32 {
        const self = from_ctx(ctx);
        const found = self.cat.height_of(hash);
        if (found) |h| {
            assert(h <= self.cat.height);
            assert(std.mem.eql(u8, &self.cat.entries[h].hash, &hash));
        }
        return found;
    }

    fn header_at_fn(ctx: *const anyopaque, height: u32) ?[]const u8 {
        const self = from_ctx(ctx);
        const hdr = self.cat.header(height) catch return null;
        assert(height <= self.cat.height);
        assert(hdr.len == 177 or hdr.len == 1487);
        return hdr;
    }

    fn block_at_fn(ctx: *const anyopaque, height: u32) ?[]const u8 {
        const self = from_ctx(ctx);
        const blk = self.cat.at(height) catch return null;
        assert(height <= self.cat.height);
        assert(blk.len <= v2.codec.max_block_bytes);
        return blk;
    }

    fn fill_locator_fn(ctx: *const anyopaque, out: *[max_v9_locators][32]u8) u8 {
        const self = from_ctx(ctx);
        var full: [64][32]u8 = undefined;
        const locs = self.cat.locator(&full);
        assert(locs.len >= 1);
        if (locs.len <= max_v9_locators) {
            for (locs, 0..) |h, i| out[i] = h;
            return @intCast(locs.len);
        }
        for (0..max_v9_locators - 1) |i| {
            out[i] = locs[i];
        }
        out[max_v9_locators - 1] = locs[locs.len - 1];
        assert(std.mem.eql(u8, &out[0], &self.cat.tip()));
        return max_v9_locators;
    }
};

/// Encodes a `u256` cumulative chain work into 32 little-endian bytes for Stream 5 `Status`.
pub fn work_to_le_bytes(work: u256) [32]u8 {
    var out: [32]u8 = undefined;
    std.mem.writeInt(u256, &out, work, .little);
    assert(std.mem.readInt(u256, &out, .little) == work);
    assert(out.len == 32);
    return out;
}
