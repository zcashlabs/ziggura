//! Header-first block exchange. There is one requested body per connection.
//! Bytes do not change the durable state until the caller validates and commits.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const wire = @import("../../wire/root.zig").legacy;
const peer = @import("peer.zig");
const block = @import("../../consensus/root.zig").block;
const headers = @import("../../consensus/root.zig").headers;
const Catalog = catalog_api.Catalog;
const Message = peer.Message;
const catalog_api = @import("../../storage/root.zig").catalog;

pub const Error = headers.Error || catalog_api.Error || peer.Error || error{
    ExpectedHeaders,
    ExpectedBlock,
    WrongBody,
    WrongTip,
    NonzeroCount,
    HeaderLimit,
    NotFound,
    NoProgress,
    ResponseInProgress,
};
pub const header_limit: u32 = wire.headers_count_max;
pub const locator_bytes: u32 = 4 + 1 + 64 * 32 + 32;
pub const response_bytes: u32 = header_limit * (1487 + 1) + 1;
pub const block_inventory_limit = 500;
pub const served_per_request = 128;

comptime {
    assert(header_limit <= 252);
    assert(response_bytes <= wire.payload_bytes_max);
    assert(64 <= wire.locator_hashes_max);
    assert(block_inventory_limit * 36 + 3 <= response_bytes);
}

pub const Start = struct { parent: u32, payload: []const u8 };

// A sparse block locator may match before the true fork point. Skip only a
// connected sequence of already verified headers. Never skip new work.
pub fn start_at(
    catalog: *const Catalog,
    payload: []const u8,
    out: *[response_bytes]u8,
) Error!Start {
    if (payload.len > out.len) return error.HeaderLimit;
    var reader = try c.Reader.init(payload);
    const length = try reader.compact();
    if (length > header_limit) return error.HeaderLimit;
    var height = catalog.height;
    for (0..@intCast(length)) |i| {
        const offset = reader.pos;
        const header = try block.Header.read(&reader, catalog.network);
        if (try reader.compact() != 0) return error.NonzeroCount;
        if (i == 0) height = catalog.height_of(header.parent) orelse return error.WrongParent;
        if (!std.mem.eql(u8, &header.parent, &catalog.entries[height].hash)) {
            return error.WrongParent;
        }
        const extending = height == catalog.height;
        if (extending or !std.mem.eql(u8, &header.hash, &catalog.entries[height + 1].hash)) {
            const remaining = payload[offset..];
            assert(remaining.len < out.len);
            assert(length - i >= 1);
            out[0] = @intCast(length - i);
            @memcpy(out[1..][0..remaining.len], remaining);
            return .{ .parent = height, .payload = out[0 .. remaining.len + 1] };
        }
        height += 1;
    }
    if (reader.left() != 0) return error.TrailingData;
    // The entire response is a known prefix, including the empty response.
    out[0] = 0;
    return .{ .parent = catalog.height, .payload = out[0..1] };
}

/// Validate the framing of a response to an obsolete locator. A concurrent
/// fork may have removed its parent, so never select a branch from this page.
pub fn drain_headers(catalog: *const Catalog, payload: []const u8) Error!void {
    if (payload.len > response_bytes) return error.HeaderLimit;
    var reader = try c.Reader.init(payload);
    const count = try reader.compact();
    if (count > header_limit) return error.HeaderLimit;
    var prior: ?c.Hash = null;
    for (0..@intCast(count)) |_| {
        const h = try block.Header.read(&reader, catalog.network);
        if (try reader.compact() != 0) return error.NonzeroCount;
        if (prior) |id| {
            if (!std.mem.eql(u8, &id, &h.parent)) return error.WrongParent;
        }
        prior = h.hash;
    }
    if (reader.left() != 0) return error.TrailingData;
    assert((prior != null) == (count > 0));
    assert(reader.pos == payload.len);
}

pub const Download = struct {
    phase: enum { idle, headers, body, complete } = .idle,
    expected: [header_limit]c.Hash = undefined,
    header_count: u32 = 0,
    cursor: u32 = 0,
    count: u32 = 0,
    until: u32 = std.math.maxInt(u32),
    parent: c.Hash = c.zero,
    last_progress_ms: u64 = 0,

    pub fn request(
        self: *Download,
        catalog: *const Catalog,
        limits: wire.Limits,
        out: []u8,
        now_ms: u64,
    ) Error!?Message {
        if (self.phase != .idle and self.phase != .complete) return error.ResponseInProgress;
        if (catalog.height >= self.until) {
            self.phase = .complete;
            return null;
        }
        var hashes: [64]c.Hash = undefined;
        const locator = wire.BlockLocator{
            .hashes = catalog.locator(&hashes),
            .version = limits.protocol_version,
            .stop_hash = c.zero,
        };
        const payload = try wire.write_locator(out, &locator, limits);
        self.parent = catalog.tip();
        self.phase = .headers;
        self.last_progress_ms = now_ms;
        assert(locator.hashes.len > 0);
        assert(payload.len <= locator_bytes);
        return .{ .command = "getheaders", .payload = payload };
    }

    pub fn on_headers(
        self: *Download,
        parent: *const headers.Chain,
        payload: []const u8,
        now: u64,
        now_ms: u64,
    ) Error!void {
        if (self.phase != .headers) return error.ExpectedHeaders;
        if (!std.mem.eql(u8, &self.parent, &parent.tip)) return error.WrongParent;
        var r = try c.Reader.init(payload);
        const length = try r.compact();
        if (length > header_limit) return error.HeaderLimit;
        var fork = parent.*;
        for (0..@intCast(length)) |i| {
            const header = try block.Header.read(&r, parent.network);
            if (try r.compact() != 0) return error.NonzeroCount;
            try fork.advance(&header, now);
            self.expected[i] = header.hash;
        }
        if (r.left() != 0) return error.TrailingData;
        self.header_count = @intCast(length);
        self.cursor = 0;
        self.count = @intCast(@min(length, self.until - parent.height));
        self.phase = if (self.count == 0) .complete else .body;
        self.last_progress_ms = now_ms;
        assert(self.count <= header_limit);
        assert(fork.height == parent.height + length);
    }

    pub fn body_request(self: *const Download, limits: wire.Limits, out: []u8) Error!Message {
        if (self.phase != .body) return error.ExpectedBlock;
        assert(self.cursor < self.count);
        const item = wire.InventoryItem{ .block = self.expected[self.cursor] };
        const payload = try wire.write_inventory(out, &.{item}, limits);
        assert(payload.len == 37);
        return .{ .command = "getdata", .payload = payload };
    }

    pub fn expected_body(self: *const Download, parsed: *const block.Parsed) Error!void {
        if (self.phase != .body) return error.ExpectedBlock;
        assert(self.count <= header_limit);
        assert(self.cursor < self.count);
        if (!std.mem.eql(u8, &parsed.header.parent, &self.parent)) return error.WrongParent;
        if (!std.mem.eql(u8, &parsed.header.hash, &self.expected[self.cursor])) {
            return error.WrongBody;
        }
    }

    pub fn committed(self: *Download, catalog: *const Catalog, now_ms: u64) Error!void {
        if (self.phase != .body) return error.ExpectedBlock;
        if (!std.mem.eql(u8, &catalog.tip(), &self.expected[self.cursor])) return error.WrongTip;
        assert(self.cursor < self.count);
        self.parent = catalog.tip();
        self.cursor += 1;
        self.last_progress_ms = now_ms;
        if (self.cursor == self.count) self.phase = .idle;
        if (catalog.height >= self.until) self.phase = .complete;
        assert(self.cursor <= self.count);
    }

    pub fn tick(self: *const Download, now_ms: u64) Error!void {
        if (self.phase == .idle or self.phase == .complete) return;
        assert(self.phase == .headers or self.phase == .body);
        if (now_ms < self.last_progress_ms) return error.TimeReversed;
        if (now_ms - self.last_progress_ms >= 30_000) return error.NoProgress;
        assert(now_ms >= self.last_progress_ms);
    }
};

fn response_range(
    catalog: *const Catalog,
    locator: *const wire.BlockLocator,
    is_headers: bool,
) struct { start: u32, length: u32 } {
    assert(locator.hashes.len <= wire.locator_hashes_max);
    const stop = if (std.mem.eql(u8, &locator.stop_hash, &c.zero))
        null
    else
        catalog.height_of(locator.stop_hash);
    if (is_headers and locator.hashes.len == 0) {
        return .{ .start = stop orelse 0, .length = @intFromBool(stop != null) };
    }
    const match = for (locator.hashes) |hash| {
        if (catalog.height_of(hash)) |height| break height;
    } else @as(u32, 0);
    const start = match + 1;
    const end = if (stop) |value|
        value + @as(u32, @intFromBool(is_headers))
    else
        catalog.height + 1;
    const cap: u32 = if (is_headers) header_limit else block_inventory_limit;
    assert(start <= catalog.height + 1);
    return .{ .start = start, .length = @min(cap, end -| start) };
}

pub fn locate(
    catalog: *const Catalog,
    limits: wire.Limits,
    payload: []const u8,
    is_headers: bool,
    out: []u8,
) Error!Message {
    const locator = try wire.read_locator(payload, limits);
    const range = response_range(catalog, &locator, is_headers);
    var w = c.Writer{ .bytes = out };
    try w.compact(range.length);
    assert(range.start + range.length <= catalog.height + 1);
    for (range.start..range.start + range.length) |height| {
        if (is_headers) {
            try w.put(try catalog.header(@intCast(height)));
            try w.compact(0);
        } else {
            try w.int(u32, @intFromEnum(wire.InventoryType.block));
            try w.put(&catalog.entries[height].hash);
        }
    }
    assert(w.pos <= response_bytes);
    return .{ .command = if (is_headers) "headers" else "inv", .payload = w.written() };
}

// Limit responses per request independently of what fits on the wire. This
// bounds I/O even when every inventory item names the maximum-size block.
pub const DataRequest = struct {
    items: [served_per_request]wire.InventoryItem = undefined,
    count: u32 = 0,
    cursor: u32 = 0,

    pub fn init(self: *DataRequest, payload: []const u8, limits: wire.Limits) Error!void {
        assert(self.cursor == self.count);
        const items = try wire.read_inventory(payload, &self.items, limits);
        self.count = @intCast(items.len);
        self.cursor = 0;
        assert(self.count <= served_per_request);
    }

    pub fn next(
        self: *DataRequest,
        catalog: *const Catalog,
        limits: wire.Limits,
        out: []u8,
    ) Error!?Message {
        assert(self.cursor <= self.count);
        if (self.cursor == self.count) return null;
        const item = self.items[self.cursor];
        if (item == .block) {
            if (catalog.height_of(item.block)) |height| {
                const bytes = try catalog.at(height);
                self.cursor += 1;
                return .{ .command = "block", .payload = bytes };
            }
        }
        const payload = try wire.write_inventory(out, &.{item}, limits);
        self.cursor += 1;
        assert(self.cursor <= self.count);
        return .{ .command = "notfound", .payload = payload };
    }
};

test "only the requested body advances sync and a stalled request expires" {
    const expect = std.testing.expect;
    const expect_error = std.testing.expectError;
    var a_entries: [4]catalog_api.Entry = undefined;
    var b_entries: [4]catalog_api.Entry = undefined;
    var a_bytes: [8192]u8 = undefined;
    var b_bytes: [8192]u8 = undefined;
    var seed = try Catalog.init(.mainnet, &a_entries, &a_bytes);
    var follower = try Catalog.init(.mainnet, &b_entries, &b_bytes);
    const one = @embedFile("../../testdata/mainnet/main-1.bin");
    const two = @embedFile("../../testdata/mainnet/main-2.bin");
    const body1 = try block.Parsed.parse(one, .mainnet);
    const body2 = try block.Parsed.parse(two, .mainnet);
    seed.publish(&body1, one);
    seed.publish(&body2, two);
    var output: [8192]u8 = undefined;
    var request: [locator_bytes]u8 = undefined;
    var download = Download{};
    const get = (try download.request(&follower, .{}, &request, 10)).?;
    try expect_error(error.NoProgress, download.tick(30_010));
    const reply = try locate(&seed, .{}, get.payload, true, &output);
    const chain = try headers.Chain.init(.mainnet);
    try download.on_headers(&chain, reply.payload, 2_000_000_000, 11);
    try expect_error(error.WrongParent, download.expected_body(&body2));
    try expect_error(error.WrongTip, download.committed(&follower, 15));
    try expect(download.count == 2 and download.cursor == 0);
    var serving = DataRequest{};
    for (1..3) |i| {
        const get_data = try download.body_request(.{}, &request);
        try serving.init(get_data.payload, .{});
        const data = (try serving.next(&seed, .{}, &output)).?;
        const parsed = try block.Parsed.parse(data.payload, .mainnet);
        try download.expected_body(&parsed);
        follower.publish(&parsed, data.payload);
        try download.committed(&follower, 30);
        try expect(follower.height == i);
        try expect(try serving.next(&seed, .{}, &output) == null);
    }
    try expect(download.phase == .idle);
    try expect(std.mem.eql(u8, &seed.tip(), &follower.tip()));
}
