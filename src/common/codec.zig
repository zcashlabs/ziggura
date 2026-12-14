//! Canonical little-endian wire primitives. Offset arithmetic is always relative to
//! a bounded message. A failed operation does not move the cursor.
const std = @import("std");
const assert = std.debug.assert;

pub const max_block: u32 = 2_000_000;
pub const max_message: u32 = 2_097_152;
pub const max_money: i64 = 21_000_000 * 100_000_000;
pub const Error = error{ Truncated, NonCanonical, Limit, NoSpace };
pub const Hash = [32]u8;
pub const zero: Hash = @splat(0);
pub const Blake = std.crypto.hash.blake2.Blake2b256;
const Sha = std.crypto.hash.sha2.Sha256;

comptime {
    assert(max_message >= max_block);
    assert(max_message <= std.math.maxInt(u32) / 2);
    assert(Blake.digest_length == @sizeOf(Hash));
    assert(Sha.digest_length == @sizeOf(Hash));
}

pub const Reader = struct {
    bytes: []const u8,
    pos: u32 = 0,

    pub fn init(bytes: []const u8) Error!Reader {
        if (bytes.len > max_message) return error.Limit;
        const result: Reader = .{ .bytes = bytes };
        assert(result.pos == 0);
        assert(result.left() == bytes.len);
        return result;
    }

    pub fn left(self: *const Reader) u32 {
        assert(self.bytes.len <= max_message);
        assert(self.pos <= self.bytes.len);
        return @intCast(self.bytes.len - self.pos);
    }

    pub fn take(self: *Reader, size: u32) Error![]const u8 {
        const before = self.left();
        if (size > before) return error.Truncated;
        const start = self.pos;
        self.pos += size;
        assert(self.left() == before - size);
        assert(self.pos >= start);
        return self.bytes[start..self.pos];
    }

    pub fn fixed(self: *Reader, comptime size: u32) Error!*const [size]u8 {
        comptime assert(size <= max_message);
        const bytes = try self.take(size);
        assert(bytes.len == size);
        return bytes[0..size];
    }

    pub fn int(self: *Reader, comptime T: type) Error!T {
        comptime assert(@bitSizeOf(T) == 8 * @sizeOf(T));
        const raw = try self.fixed(@sizeOf(T));
        assert(self.pos >= raw.len);
        return std.mem.readInt(T, raw, .little);
    }

    pub fn compact(self: *Reader) Error!u64 {
        const start = self.pos;
        errdefer self.pos = start;
        const tag = try self.int(u8);
        const result: u64 = switch (tag) {
            253 => try self.int(u16),
            254 => try self.int(u32),
            255 => try self.int(u64),
            else => tag,
        };
        assert(self.pos > start);
        if (self.pos - start != compact_len(result)) return error.NonCanonical;
        assert(self.pos - start <= 9);
        return result;
    }

    // Check division before multiplication so even 0xffffffffffffffff is harmless.
    pub fn count(self: *Reader, stride: u32) Error!u32 {
        assert(stride > 0);
        const start = self.pos;
        errdefer self.pos = start;
        const n = try self.compact();
        if (n > self.left() / stride) return error.Truncated;
        assert(n * stride <= self.left());
        assert(n <= max_message);
        return @intCast(n);
    }

    pub fn vector(self: *Reader, stride: u32) Error![]const u8 {
        const count_value = try self.count(stride);
        const len = count_value * stride;
        assert(len <= self.left());
        const bytes = try self.take(len);
        assert(bytes.len % stride == 0);
        return bytes;
    }

    pub fn span(self: *const Reader, start: u32) []const u8 {
        assert(start <= self.pos);
        assert(self.pos <= self.bytes.len);
        return self.bytes[start..self.pos];
    }
};

pub const Writer = struct {
    bytes: []u8,
    pos: u32 = 0,

    pub fn put(self: *Writer, data: []const u8) Error!void {
        assert(self.pos <= self.bytes.len);
        assert(self.bytes.len <= std.math.maxInt(u32));
        if (data.len > self.bytes.len - self.pos) return error.NoSpace;
        @memcpy(self.bytes[self.pos..][0..data.len], data);
        self.pos += @intCast(data.len);
        assert(self.pos <= self.bytes.len);
    }

    pub fn int(self: *Writer, comptime T: type, value: T) Error!void {
        comptime assert(@bitSizeOf(T) == 8 * @sizeOf(T));
        const before = self.pos;
        var data: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &data, value, .little);
        try self.put(&data);
        assert(self.pos == before + data.len);
    }

    pub fn compact(self: *Writer, value: u64) Error!void {
        const len = compact_len(value);
        assert(self.pos <= self.bytes.len);
        if (len > self.bytes.len - self.pos) return error.NoSpace;
        const start = self.pos;
        switch (len) {
            1 => try self.int(u8, @intCast(value)),
            3 => {
                try self.int(u8, 253);
                try self.int(u16, @intCast(value));
            },
            5 => {
                try self.int(u8, 254);
                try self.int(u32, @intCast(value));
            },
            9 => {
                try self.int(u8, 255);
                try self.int(u64, value);
            },
            else => unreachable,
        }
        assert(self.pos == start + len);
    }

    pub fn written(self: *const Writer) []const u8 {
        assert(self.pos <= self.bytes.len);
        assert(self.bytes.len <= std.math.maxInt(u32));
        return self.bytes[0..self.pos];
    }
};

pub fn compact_len(value: u64) u8 {
    const length: u8 = switch (value) {
        0...252 => 1,
        253...0xffff => 3,
        0x10000...0xffffffff => 5,
        else => 9,
    };
    assert(length <= 9);
    assert((length == 1) == (value < 253));
    return length;
}

pub fn sha256d(bytes: []const u8) Hash {
    comptime assert(Sha.digest_length == 32);
    var first: Hash = undefined;
    var second: Hash = undefined;
    Sha.hash(bytes, &first, .{});
    Sha.hash(&first, &second, .{});
    assert(first.len == second.len);
    return second;
}

pub fn hash_init(personal: [16]u8) Blake {
    comptime assert(Blake.digest_length == 32);
    const hasher = Blake.init(.{ .context = personal });
    assert(hasher.buf_len == 0);
    return hasher;
}

pub fn digest(personal: *const [16]u8, parts: anytype) Hash {
    var hasher = hash_init(personal.*);
    comptime assert(parts.len <= 16);
    inline for (parts) |bytes| hasher.update(bytes);
    var result: Hash = undefined;
    hasher.final(&result);
    assert(result.len == zero.len);
    return result;
}

pub fn display(hash: Hash) [64]u8 {
    var reversed: Hash = hash;
    std.mem.reverse(u8, &reversed);
    assert(reversed[0] == hash[31]);
    const text = std.fmt.bytesToHex(reversed, .lower);
    assert(text.len == 2 * hash.len);
    return text;
}

pub fn parse_hash(bytes: []const u8) error{InvalidHash}!Hash {
    if (bytes.len != 64) return error.InvalidHash;
    var hash: Hash = undefined;
    const raw = std.fmt.hexToBytes(&hash, bytes) catch return error.InvalidHash;
    assert(raw.len == hash.len);
    const first = hash[0];
    std.mem.reverse(u8, &hash);
    assert(hash[31] == first);
    return hash;
}

test "CompactSize round-trips every 16-bit value and the wide boundaries" {
    for (0..65536) |n| try check_compact(n);
    for ([_]u64{ 65536, 0xffff_ffff, 0x1_0000_0000, std.math.maxInt(u64) }) |n| {
        try check_compact(n);
    }
}

fn check_compact(value: u64) !void {
    var buffer: [9]u8 = undefined;
    var writer: Writer = .{ .bytes = &buffer };
    try writer.compact(value);
    try std.testing.expectEqual(compact_len(value), writer.pos);
    var reader = try Reader.init(writer.written());
    try std.testing.expectEqual(value, try reader.compact());
    try std.testing.expectEqual(@as(u32, 0), reader.left());
    for (0..writer.pos) |len| {
        var short = try Reader.init(buffer[0..len]);
        try std.testing.expectError(error.Truncated, short.compact());
        try std.testing.expectEqual(0, short.pos);
        var sink: Writer = .{ .bytes = buffer[0..len] };
        try std.testing.expectError(error.NoSpace, sink.compact(value));
        try std.testing.expectEqual(0, sink.pos);
    }
}

test "reject nonminimal encodings and length overflow without consuming a byte" {
    for ([_]u8{ 253, 254, 255 }) |tag| {
        var buffer = [_]u8{0} ** 9;
        buffer[0] = tag;
        var reader = try Reader.init(&buffer);
        try std.testing.expectError(error.NonCanonical, reader.compact());
        try std.testing.expectEqual(0, reader.pos);
    }
    var reader = try Reader.init(&@as([9]u8, @splat(255)));
    try std.testing.expectError(error.Truncated, reader.vector(820));
    try std.testing.expectEqual(0, reader.pos);
}

test "Genesis hash from original 1487 byte header, exact display order" {
    const block = @embedFile("../testdata/mainnet/main-0.bin");
    const text = "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08";
    const hash = sha256d(block[0..1487]);
    try std.testing.expectEqualStrings(text, &display(hash));
    try std.testing.expectEqual(hash, try parse_hash(text));
    try std.testing.expectError(error.InvalidHash, parse_hash(text[1..]));
}
