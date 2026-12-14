//! Stock Zakura getbestblockheightandhash and z_getsubtreesbyindex.
//! See zakura-rpc/src/methods/trees.rs and zakura-chain/src/subtree.rs
//! (MIT OR Apache-2.0). Subtree roots keep field byte order on the RPC wire.
//! The stock GetBlockHeightAndHashResponse serializes its block::Hash
//! field as a 32-byte JSON array, in internal order.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const idx = @import("../state/root.zig").index;
const trees = @import("../state/root.zig").subtree_index;
const json = @import("wire/json.zig");

pub const Error = json.Error || trees.Error;
pub const max_rows = (json.max_scan_items - 3) / 3;

pub fn tip(height: u32, hash: c.Hash, dst: []u8) Error![]const u8 {
    var w = json.Writer{ .bytes = dst };
    try w.put_raw("{\"height\":");
    try w.put_int(u32, height);
    try w.put_raw(",\"hash\":[");
    for (hash, 0..) |byte, i| {
        if (i > 0) try w.put_byte(',');
        try w.put_int(u8, byte);
    }
    try w.put_raw("]}");
    assert(w.pos > hash.len * 2);
    assert(w.pos <= dst.len);
    return dst[0..w.pos];
}

pub fn subtrees(
    table: anytype,
    pool: idx.Pool,
    size: u64,
    height: u32,
    start: u16,
    limit: ?u16,
    dst: []u8,
) Error![]const u8 {
    const rows = try table.range(pool, size, height, start, limit);
    // The enclosing JSON parser counts three fields plus each row and its
    // two fields. Never silently shorten the requested range.
    if (rows.len > max_rows) return error.NoSpace;
    assert(rows.len <= trees.capacity);
    if (limit) |n| assert(rows.len <= n);

    var w = json.Writer{ .bytes = dst };
    try w.put_raw("{\"pool\":");
    try w.put_string(@tagName(pool));
    try w.put_raw(",\"start_index\":");
    try w.put_int(u16, start);
    try w.put_raw(",\"subtrees\":[");
    for (rows, 0..) |*row, i| {
        if (i > 0) try w.put_byte(',');
        try w.put_raw("{\"root\":");
        try w.put_hash_raw(row.root);
        try w.put_raw(",\"end_height\":");
        try w.put_int(u32, row.end_height);
        try w.put_byte('}');
    }
    try w.put_raw("]}");
    assert(w.pos <= dst.len);
    return dst[0..w.pos];
}

test "RPC uses a raw block hash array, raw subtree roots, and exact pagination" {
    const testing = std.testing;
    var table: trees.Store(256) = undefined;
    table.reset();
    var buf: [512]u8 = undefined;
    const hash = [1]u8{0x17} ++ [_]u8{0xab} ** 30 ++ [1]u8{0x21};
    try testing.expectEqualStrings(
        "{\"height\":20,\"hash\":[23," ++ "171," ** 30 ++ "33]}",
        try tip(20, hash, &buf),
    );
    var first = trees.none;
    var second = trees.none;
    trees.complete(&first, .orchard, trees.leaves, @splat(1));
    trees.complete(&second, .orchard, 2 * trees.leaves, hash);
    table.publish(20, &first);
    table.publish(24, &second);
    const count = 2 * trees.leaves + 9;
    const page = try subtrees(&table, .orchard, count, 25, 1, null, &buf);
    try testing.expectEqualStrings(
        "{\"pool\":\"orchard\",\"start_index\":1,\"subtrees\":[{\"root\":\"17" ++
            "ab" ** 30 ++ "21\",\"end_height\":24}]}",
        page,
    );
    try testing.expectError(error.NoSpace, subtrees(
        &table,
        .orchard,
        count,
        25,
        1,
        null,
        buf[0 .. page.len - 1],
    ));
    try testing.expectError(error.SubtreeMismatch, subtrees(
        &table,
        .orchard,
        count,
        23,
        1,
        1,
        &buf,
    ));
    try testing.expectEqualStrings(
        "{\"pool\":\"sapling\",\"start_index\":65535,\"subtrees\":[]}",
        try subtrees(&table, .sapling, 32, 25, 65535, null, &buf),
    );
    try testing.expectEqualStrings(
        "{\"pool\":\"ironwood\",\"start_index\":0,\"subtrees\":[]}",
        try subtrees(&table, .ironwood, 0, 25, 0, 1, &buf),
    );
}

test "RPC largest subtree page passes the same JSON bounds as ordinary responses" {
    const testing = std.testing;
    const store = try testing.allocator.create(trees.Store(1 << 23));
    defer testing.allocator.destroy(store);
    const dst = try testing.allocator.alloc(u8, 128 * max_rows);
    defer testing.allocator.free(dst);
    store.reset();
    for (0..max_rows + 1) |i| {
        var delta = trees.none;
        trees.complete(&delta, .ironwood, (i + 1) * trees.leaves, @splat(33));
        store.publish(@intCast(1 + i), &delta);
    }
    const size = (max_rows + 1) * trees.leaves;
    const height = max_rows + 1;
    const data = try subtrees(store, .ironwood, size, height, 0, max_rows, dst);
    try @import("wire/encode.zig").validate_server_json_object(data);
    try testing.expectError(error.NoSpace, subtrees(store, .ironwood, size, height, 0, null, dst));
    const tail = try subtrees(store, .ironwood, size, height, max_rows, null, dst);
    try @import("wire/encode.zig").validate_server_json_object(tail);
}
