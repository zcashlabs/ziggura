//! Shared Zakura P2P v2 framing, stream prelude, message-rule, and bounded reader primitives.
//!
//! All codecs operate on caller-provided buffers with zero heap allocation and no network I/O.
//! External inputs are validated defensively and fail closed with explicit errors.

const std = @import("std");
const assert = std.debug.assert;

/// Exact byte length of a Zakura v2 raw stream frame header (type u16 + flags u16 + len u32).
pub const frame_header_bytes: u32 = 8;

/// Magic bytes prefixed to every Zakura v2 per-stream prelude.
pub const stream_prelude_magic = [4]u8{ 'Z', 'K', 'S', 'T' };

/// Encoded byte length of a `StreamPrelude` without or with an optional request ID.
pub const stream_prelude_min_bytes: u32 = 4 + 2 + 2 + 1 + 4;
pub const stream_prelude_max_bytes: u32 = stream_prelude_min_bytes + 8;

/// Current native Zakura v2 transport protocol versions and ALPN (SPEC WIRE-2).
pub const protocol_version_min_native: u16 = 5;
pub const protocol_version_current: u16 = 5;
pub const alpn_prefix = "p2p-v2/";
pub const alpn_current = "p2p-v2/5";

/// Consensus maximum block height (`u32::MAX / 2 == 2^31 - 1`, per Zcash spec).
pub const height_max: u32 = std.math.maxInt(i32);

/// Consensus maximum serialized Zcash block size in bytes.
pub const max_block_bytes: u32 = 2_000_000;

comptime {
    assert(frame_header_bytes == 2 + 2 + 4);
    assert(stream_prelude_min_bytes == 13);
    assert(stream_prelude_max_bytes == 21);
    assert(protocol_version_min_native == 5);
    assert(protocol_version_current >= protocol_version_min_native);
    assert(height_max == 0x7fff_ffff);
    assert(max_block_bytes == 2_000_000);
}

/// Shared structural codec error set for Zakura P2P v2 framing and bounded readers.
pub const CodecError = error{
    BufferTooSmall,
    CountExceedsPayload,
    CountOutOfRange,
    HeightOutOfRange,
    InvalidBool,
    InvalidFlag,
    InvalidMagic,
    MismatchedMessageType,
    NonCanonicalCompactSize,
    OutOfRange,
    OversizedPayload,
    PayloadLength,
    ReservedFlags,
    TrailingBytes,
    Truncated,
    UnknownMessageType,
};

/// Decoded Zakura v2 raw frame whose `payload` borrows directly from input bytes.
pub const Frame = struct {
    message_type: u16,
    flags: u16,
    payload: []const u8,
    consumed: u32,
};

/// Per-stream Zakura v2 prelude written immediately after opening a stream.
pub const StreamPrelude = struct {
    magic: [4]u8 = stream_prelude_magic,
    stream_kind: u16,
    stream_version: u16,
    request_id: ?u64,
    max_frame_bytes: u32,
};

/// Closed byte-length interval `[min, max]` for one message family's payload.
pub const PayloadLen = struct {
    min: u32,
    max: u32,

    pub fn exact(len: u32) PayloadLen {
        return .{ .min = len, .max = len };
    }

    pub fn between(min_len: u32, max_len: u32) PayloadLen {
        assert(min_len <= max_len);
        assert(max_len < std.math.maxInt(u32));
        return .{ .min = min_len, .max = max_len };
    }

    pub fn contains(self: PayloadLen, actual: usize) bool {
        assert(self.min <= self.max);
        const within = actual >= self.min and actual <= self.max;
        if (within) assert(actual <= std.math.maxInt(u32));
        return within;
    }
};

/// Schema row pairing a frame `message_type` with its legal payload byte bounds.
pub const MessageRule = struct {
    message_type: u16,
    payload: PayloadLen,

    pub fn find(rules: []const MessageRule, message_type: u16) ?MessageRule {
        assert(rules.len > 0);
        for (rules) |rule| {
            assert(rule.payload.min <= rule.payload.max);
            if (rule.message_type == message_type) return rule;
        }
        return null;
    }
};

/// Decoded CompactSize integer and byte count consumed.
pub const CompactSizeResult = struct {
    value: u64,
    consumed: u32,
};

/// Returns whether a frame cap can carry the 8-byte header plus at least one payload byte.
pub fn frame_cap_carries_payload(max_frame_bytes: u32) bool {
    const carries = max_frame_bytes > frame_header_bytes;
    if (carries) assert(max_frame_bytes - frame_header_bytes >= 1);
    if (!carries) assert(max_frame_bytes <= frame_header_bytes);
    return carries;
}

/// Parses a Zakura ALPN (for example `"p2p-v2/5"`) into a supported native protocol version.
pub fn protocol_for_alpn(alpn: []const u8) ?u16 {
    if (!std.mem.startsWith(u8, alpn, alpn_prefix)) return null;
    const suffix = alpn[alpn_prefix.len..];
    if (suffix.len == 0 or suffix.len > 5) return null;
    // Reject leading zeroes like "p2p-v2/05" so ALPN matching is canonical.
    if (suffix.len > 1 and suffix[0] == '0') return null;

    var value: u32 = 0;
    for (suffix) |ch| {
        if (ch < '0' or ch > '9') return null;
        value = value * 10 + (ch - '0');
        if (value > std.math.maxInt(u16)) return null;
    }

    const version: u16 = @intCast(value);
    if (version < protocol_version_min_native) return null;
    if (version > protocol_version_current) return null;
    assert(version >= protocol_version_min_native);
    assert(version <= protocol_version_current);
    return version;
}

/// Returns total framed length (`8 + payload_len`) from a frame header under `max_frame_bytes`.
pub fn frame_size(header: []const u8, max_frame_bytes: u32) CodecError!u32 {
    if (header.len < frame_header_bytes) return error.Truncated;
    const payload_len = std.mem.readInt(u32, header[4..8], .little);
    const max_payload = max_frame_bytes -| frame_header_bytes;
    if (payload_len > max_payload) return error.OversizedPayload;

    const total: u32 = frame_header_bytes + payload_len;
    assert(total >= frame_header_bytes);
    assert(total <= max_frame_bytes);
    return total;
}

/// Encodes a Zakura v2 raw frame into `buffer`, enforcing `max_frame_bytes`.
pub fn encode_frame(
    buffer: []u8,
    message_type: u16,
    flags: u16,
    payload: []const u8,
    max_frame_bytes: u32,
) CodecError![]const u8 {
    const max_payload = max_frame_bytes -| frame_header_bytes;
    if (payload.len > max_payload) return error.OversizedPayload;

    const payload_len: u32 = @intCast(payload.len);
    const total: u32 = frame_header_bytes + payload_len;
    if (buffer.len < total) return error.BufferTooSmall;

    const target = buffer[0..total];
    assert(!slices_overlap(target, payload));

    std.mem.writeInt(u16, target[0..2], message_type, .little);
    std.mem.writeInt(u16, target[2..4], flags, .little);
    std.mem.writeInt(u32, target[4..8], payload_len, .little);
    if (payload.len > 0) {
        @memcpy(target[frame_header_bytes..total], payload);
    }

    assert(target.len == total);
    assert(std.mem.readInt(u32, target[4..8], .little) == payload_len);
    return target;
}

/// Decodes one Zakura v2 raw frame from a stream prefix, returning `Frame` with exact `consumed`.
pub fn decode_frame(bytes: []const u8, max_frame_bytes: u32) CodecError!Frame {
    const total = try frame_size(bytes, max_frame_bytes);
    if (bytes.len < total) return error.Truncated;

    const message_type = std.mem.readInt(u16, bytes[0..2], .little);
    const flags = std.mem.readInt(u16, bytes[2..4], .little);
    const payload = bytes[frame_header_bytes..total];

    assert(payload.len == total - frame_header_bytes);
    assert(total <= max_frame_bytes);
    return Frame{
        .message_type = message_type,
        .flags = flags,
        .payload = payload,
        .consumed = total,
    };
}

/// Decodes one complete Zakura v2 raw frame and rejects any trailing bytes beyond it.
pub fn decode_frame_exact(bytes: []const u8, max_frame_bytes: u32) CodecError!Frame {
    if (bytes.len > max_frame_bytes) return error.OversizedPayload;
    const frame = try decode_frame(bytes, max_frame_bytes);
    if (frame.consumed != bytes.len) return error.TrailingBytes;
    assert(frame.consumed == bytes.len);
    assert(frame.payload.len + frame_header_bytes == bytes.len);
    return frame;
}

/// Checks a decoded frame against `rules`: zero flags, known message type, and payload bounds.
pub fn check_frame_rules(frame: Frame, rules: []const MessageRule) CodecError!MessageRule {
    if (frame.flags != 0) return error.ReservedFlags;
    const rule = MessageRule.find(rules, frame.message_type) orelse {
        return error.UnknownMessageType;
    };
    if (!rule.payload.contains(frame.payload.len)) return error.PayloadLength;
    assert(frame.flags == 0);
    assert(rule.message_type == frame.message_type);
    return rule;
}

/// Encodes a per-stream `StreamPrelude` into `buffer`.
pub fn encode_stream_prelude(
    buffer: []u8,
    prelude: *const StreamPrelude,
) CodecError![]const u8 {
    const total: u32 = if (prelude.request_id != null)
        stream_prelude_max_bytes
    else
        stream_prelude_min_bytes;
    if (buffer.len < total) return error.BufferTooSmall;

    const target = buffer[0..total];
    @memcpy(target[0..4], &prelude.magic);
    std.mem.writeInt(u16, target[4..6], prelude.stream_kind, .little);
    std.mem.writeInt(u16, target[6..8], prelude.stream_version, .little);
    var offset: u32 = 8;
    if (prelude.request_id) |request_id| {
        target[offset] = 1;
        offset += 1;
        std.mem.writeInt(u64, target[offset .. offset + 8][0..8], request_id, .little);
        offset += 8;
    } else {
        target[offset] = 0;
        offset += 1;
    }
    std.mem.writeInt(u32, target[offset .. offset + 4][0..4], prelude.max_frame_bytes, .little);
    offset += 4;

    assert(offset == total);
    assert(total == stream_prelude_min_bytes or total == stream_prelude_max_bytes);
    return target;
}

/// Decodes a `StreamPrelude`, validating magic, option flag, and rejecting trailing bytes.
pub fn decode_stream_prelude(bytes: []const u8) CodecError!StreamPrelude {
    var reader = BoundedReader.init(bytes);
    const magic = try reader.read_array(4);
    if (!std.mem.eql(u8, &magic, &stream_prelude_magic)) return error.InvalidMagic;

    const stream_kind = try reader.read_u16();
    const stream_version = try reader.read_u16();
    const has_request_id = try reader.read_u8();
    const request_id: ?u64 = switch (has_request_id) {
        0 => null,
        1 => try reader.read_u64(),
        else => return error.InvalidFlag,
    };
    const max_frame_bytes = try reader.read_u32();
    try reader.finish();

    assert(std.mem.eql(u8, &magic, &stream_prelude_magic));
    assert(reader.remaining() == 0);
    return StreamPrelude{
        .magic = magic,
        .stream_kind = stream_kind,
        .stream_version = stream_version,
        .request_id = request_id,
        .max_frame_bytes = max_frame_bytes,
    };
}

/// Returns the canonical CompactSize encoded length in bytes for `value`.
pub fn compact_size_len(value: u64) u32 {
    const len: u32 = if (value < 0xfd)
        1
    else if (value <= std.math.maxInt(u16))
        3
    else if (value <= std.math.maxInt(u32))
        5
    else
        9;
    assert(len == 1 or len == 3 or len == 5 or len == 9);
    assert(len <= 9);
    return len;
}

/// Writes `value` in canonical CompactSize format into `buffer` and returns bytes written.
pub fn write_compact_size(buffer: []u8, value: u64) CodecError!u32 {
    const needed = compact_size_len(value);
    if (buffer.len < needed) return error.BufferTooSmall;

    if (value < 0xfd) {
        buffer[0] = @intCast(value);
    } else if (value <= std.math.maxInt(u16)) {
        buffer[0] = 0xfd;
        std.mem.writeInt(u16, buffer[1..3], @intCast(value), .little);
    } else if (value <= std.math.maxInt(u32)) {
        buffer[0] = 0xfe;
        std.mem.writeInt(u32, buffer[1..5], @intCast(value), .little);
    } else {
        buffer[0] = 0xff;
        std.mem.writeInt(u64, buffer[1..9], value, .little);
    }

    assert(needed >= 1);
    assert(needed <= buffer.len);
    return needed;
}

/// Cursor-free bounded reader over one payload slice. Every read checks remaining bytes.
pub const BoundedReader = struct {
    unread: []const u8,

    pub fn init(payload: []const u8) BoundedReader {
        return .{ .unread = payload };
    }

    pub fn remaining(self: BoundedReader) usize {
        return self.unread.len;
    }

    pub fn read_bytes(self: *BoundedReader, len: usize) CodecError![]const u8 {
        if (len > self.unread.len) return error.Truncated;
        const before = self.unread.len;
        const result = self.unread[0..len];
        self.unread = self.unread[len..];
        assert(result.len == len);
        assert(self.unread.len + len == before);
        return result;
    }

    pub fn read_array(self: *BoundedReader, comptime n: usize) CodecError![n]u8 {
        const before = self.unread.len;
        const slice = try self.read_bytes(n);
        const result = slice[0..n].*;
        assert(result.len == n);
        assert(self.unread.len + n == before);
        return result;
    }

    pub fn read_u8(self: *BoundedReader) CodecError!u8 {
        const before = self.unread.len;
        const raw = try self.read_array(1);
        assert(self.unread.len + 1 == before);
        assert(raw.len == 1);
        return raw[0];
    }

    pub fn read_bool(self: *BoundedReader) CodecError!bool {
        const raw = try self.read_u8();
        if (raw == 0) {
            assert(raw == 0);
            return false;
        }
        if (raw == 1) {
            assert(raw == 1);
            return true;
        }
        return error.InvalidBool;
    }

    pub fn read_u16(self: *BoundedReader) CodecError!u16 {
        const before = self.unread.len;
        const raw = try self.read_array(2);
        assert(self.unread.len + 2 == before);
        assert(raw.len == 2);
        return std.mem.readInt(u16, &raw, .little);
    }

    pub fn read_u32(self: *BoundedReader) CodecError!u32 {
        const before = self.unread.len;
        const raw = try self.read_array(4);
        assert(self.unread.len + 4 == before);
        assert(raw.len == 4);
        return std.mem.readInt(u32, &raw, .little);
    }

    pub fn read_u64(self: *BoundedReader) CodecError!u64 {
        const before = self.unread.len;
        const raw = try self.read_array(8);
        assert(self.unread.len + 8 == before);
        assert(raw.len == 8);
        return std.mem.readInt(u64, &raw, .little);
    }

    pub fn read_height(self: *BoundedReader) CodecError!u32 {
        const before = self.unread.len;
        const height = try self.read_u32();
        if (height > height_max) return error.HeightOutOfRange;
        assert(height <= height_max);
        assert(self.unread.len + 4 == before);
        return height;
    }

    pub fn read_compact_size(self: *BoundedReader) CodecError!u64 {
        const prefix = try self.read_u8();
        if (prefix < 0xfd) {
            assert(compact_size_len(prefix) == 1);
            return prefix;
        }
        if (prefix == 0xfd) {
            const value = try self.read_u16();
            if (value < 0xfd) return error.NonCanonicalCompactSize;
            assert(compact_size_len(value) == 3);
            return value;
        }
        if (prefix == 0xfe) {
            const value = try self.read_u32();
            if (value <= std.math.maxInt(u16)) return error.NonCanonicalCompactSize;
            assert(compact_size_len(value) == 5);
            return value;
        }
        assert(prefix == 0xff);
        const value = try self.read_u64();
        if (value <= std.math.maxInt(u32)) return error.NonCanonicalCompactSize;
        assert(compact_size_len(value) == 9);
        return value;
    }

    pub fn take_remaining(self: *BoundedReader) []const u8 {
        const tail = self.unread;
        self.unread = self.unread[self.unread.len..];
        assert(self.unread.len == 0);
        return tail;
    }

    pub fn finish(self: BoundedReader) CodecError!void {
        if (self.unread.len != 0) return error.TrailingBytes;
        assert(self.unread.len == 0);
    }
};

/// Returns true if byte slices `a` and `b` overlap in memory.
pub fn slices_overlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const a_end = a_start + a.len;
    const b_start = @intFromPtr(b.ptr);
    const b_end = b_start + b.len;
    assert(a_end > a_start);
    assert(b_end > b_start);
    return a_start < b_end and b_start < a_end;
}

const testing = std.testing;

test "alpn parsing accepts canonical current version and rejects malformed forms" {
    try testing.expectEqual(@as(?u16, 5), protocol_for_alpn(alpn_current));
    const rejected = [_][]const u8{
        "p2p-v2/2",
        "p2p-v2/3",
        "p2p-v2/4",
        "p2p-v2/05",
        "p2p-v2/6",
        "p2p-v2/",
        "p2p-v2/99999999",
        "zakura-wallet/1",
    };
    for (rejected) |alpn| {
        try testing.expectEqual(@as(?u16, null), protocol_for_alpn(alpn));
    }
}

test "known-answer raw frame and stream prelude encodings and malformed rejections" {
    // Raw frame: message_type=2 (02 00), flags=0 (00 00), len=3 (03 00 00 00), payload=aa bb cc.
    const expected_frame = [_]u8{
        0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc,
    };
    var buf: [64]u8 = undefined;
    const encoded = try encode_frame(&buf, 2, 0, &.{ 0xaa, 0xbb, 0xcc }, 64);
    try testing.expectEqualSlices(u8, &expected_frame, encoded);
    try testing.expectEqual(@as(u32, 11), try frame_size(encoded, 64));

    const decoded = try decode_frame_exact(encoded, 64);
    try testing.expectEqual(@as(u16, 2), decoded.message_type);
    try testing.expectEqual(@as(u16, 0), decoded.flags);
    try testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb, 0xcc }, decoded.payload);
    try testing.expectEqual(@as(u32, 11), decoded.consumed);

    // Reject truncation, trailing bytes, oversized payload, and small frame caps.
    for (0..encoded.len) |cut| {
        try testing.expectError(error.Truncated, decode_frame_exact(encoded[0..cut], 64));
    }
    var trailing: [12]u8 = undefined;
    @memcpy(trailing[0..11], encoded);
    trailing[11] = 0;
    try testing.expectError(error.TrailingBytes, decode_frame_exact(&trailing, 64));
    try testing.expectError(error.OversizedPayload, decode_frame_exact(encoded, 10));
    try testing.expectError(error.OversizedPayload, encode_frame(&buf, 2, 0, "abc", 10));
    try testing.expect(!frame_cap_carries_payload(frame_header_bytes));
    try testing.expect(frame_cap_carries_payload(frame_header_bytes + 1));

    // StreamPrelude known-answer vectors without and with request_id.
    const persistent = StreamPrelude{
        .stream_kind = 5,
        .stream_version = 9,
        .request_id = null,
        .max_frame_bytes = 2_097_160,
    };
    const p_bytes = try encode_stream_prelude(&buf, &persistent);
    try testing.expectEqual(@as(usize, 13), p_bytes.len);
    try testing.expectEqualSlices(u8, "ZKST", p_bytes[0..4]);
    try testing.expectEqualDeep(persistent, try decode_stream_prelude(p_bytes));

    const with_req = StreamPrelude{
        .stream_kind = 6,
        .stream_version = 3,
        .request_id = 0x0102_0304_0506_0708,
        .max_frame_bytes = 3_145_728,
    };
    const r_bytes = try encode_stream_prelude(&buf, &with_req);
    try testing.expectEqual(@as(usize, 21), r_bytes.len);
    try testing.expectEqualDeep(with_req, try decode_stream_prelude(r_bytes));

    // Bad magic, bad option flag, truncation, and trailing bytes fail closed.
    var bad = p_bytes[0..13].*;
    bad[0] = 'X';
    try testing.expectError(error.InvalidMagic, decode_stream_prelude(&bad));
    bad[0] = 'Z';
    bad[8] = 2;
    try testing.expectError(error.InvalidFlag, decode_stream_prelude(&bad));
    for (0..p_bytes.len) |cut| {
        try testing.expectError(error.Truncated, decode_stream_prelude(p_bytes[0..cut]));
    }
}
