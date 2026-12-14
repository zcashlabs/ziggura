//! Resolve height and hash arguments against the selected chain for all RPCs.
//! Always check the stored header bytes against the corresponding catalog hash.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const block = @import("../consensus/root.zig").block;
const catalog = @import("../storage/root.zig").catalog;
const rpc = @import("wire/root.zig");

pub const Error = error{ HeightOutOfRange, BlockNotFound, CorruptBlock };

pub fn resolve_height(tip_height: u32, raw_height: i32) Error!u32 {
    const tip: i64 = @intCast(tip_height);
    const h: i64 = if (raw_height >= 0)
        @as(i64, raw_height)
    else
        tip + 1 + @as(i64, raw_height);
    if (h < 0 or h > tip) return error.HeightOutOfRange;
    const resolved: u32 = @intCast(h);
    assert(resolved <= tip_height);
    assert(raw_height >= 0 or resolved <= tip_height);
    return resolved;
}

pub fn resolve_block_ref(cat: *const catalog.Catalog, target: rpc.BlockRef) Error!u32 {
    const height = switch (target) {
        .hash => |h| cat.height_of(h) orelse return error.BlockNotFound,
        .height => |raw| try resolve_height(cat.height, raw),
    };
    assert(height <= cat.height);
    assert(cat.height < cat.entries.len);
    return height;
}

pub fn parse_catalog_header(cat: *const catalog.Catalog, height: u32) Error!block.Header {
    assert(height <= cat.height);
    const raw_hdr = cat.header(height) catch return error.CorruptBlock;
    var r = c.Reader.init(raw_hdr) catch return error.CorruptBlock;
    const hdr = block.Header.read(&r, cat.network) catch return error.CorruptBlock;
    if (r.left() != 0) return error.CorruptBlock;
    if (!std.mem.eql(u8, &hdr.hash, &cat.entries[height].hash)) return error.CorruptBlock;
    assert(hdr.raw.len == raw_hdr.len);
    return hdr;
}
