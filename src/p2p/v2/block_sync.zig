//! Zakura P2P v2 Stream 6, Version 3 regulated block-sync wire codec.
//!
//! Encodes and decodes `Status`, `GetBlocks`, `Block`, `BlocksDone`, and `RangeUnavailable`
//! messages with exact payload length checks and zero heap allocation.

const std = @import("std");
const assert = std.debug.assert;
const codec = @import("codec.zig");

/// Stream kind, stream version, and capability bit for regulated block sync.
pub const stream_kind: u16 = 6;
pub const stream_version: u16 = 3;
pub const capability: u64 = 1 << 8;

/// Stream-6 message discriminators (carried in both frame `message_type` and payload byte 0).
pub const msg_status: u8 = 1;
pub const msg_get_blocks: u8 = 2;
pub const msg_block: u8 = 3;
pub const msg_blocks_done: u8 = 4;
pub const msg_range_unavailable: u8 = 5;

/// Protocol bounds for Stream 6, Version 3 block sync.
pub const max_blocks_per_request: u32 = 128;
pub const max_inflight_requests: u32 = 32_768;
pub const max_response_bytes: u32 = 32 * 1024 * 1024;
pub const max_block_bytes: u32 = codec.max_block_bytes;
pub const max_message_bytes: u32 = 3 * 1024 * 1024;
pub const status_payload_bytes: u32 = 53;
pub const range_payload_bytes: u32 = 9;
pub const block_payload_min_bytes: u32 = 2;
pub const block_payload_max_bytes: u32 = 1 + max_block_bytes;

/// Message rule table matching Zakura's `block_sync::regulated::wire::RULES`.
pub const rules = [_]codec.MessageRule{
    .{ .message_type = msg_status, .payload = codec.PayloadLen.exact(status_payload_bytes) },
    .{ .message_type = msg_get_blocks, .payload = codec.PayloadLen.exact(range_payload_bytes) },
    .{
        .message_type = msg_block,
        .payload = codec.PayloadLen.between(block_payload_min_bytes, block_payload_max_bytes),
    },
    .{ .message_type = msg_blocks_done, .payload = codec.PayloadLen.exact(range_payload_bytes) },
    .{
        .message_type = msg_range_unavailable,
        .payload = codec.PayloadLen.exact(range_payload_bytes),
    },
};

comptime {
    assert(status_payload_bytes == 1 + 4 + 4 + 32 + 4 + 4 + 4);
    assert(range_payload_bytes == 1 + 4 + 4);
    assert(block_payload_max_bytes == 2_000_001);
    assert(max_message_bytes > max_block_bytes);
    assert(max_message_bytes < 4 * 1024 * 1024);
}

/// Discriminator enum for Stream 6 messages.
pub const MessageType = enum(u8) {
    status = msg_status,
    get_blocks = msg_get_blocks,
    block = msg_block,
    blocks_done = msg_blocks_done,
    range_unavailable = msg_range_unavailable,
};

/// Block-sync peer status advertisement (53-byte payload including type tag).
pub const Status = struct {
    servable_low: u32,
    servable_high: u32,
    tip_hash: [32]u8,
    max_blocks_per_response: u32,
    max_inflight_requests: u32,
    max_response_bytes: u32,
};

/// Contiguous height range carried by `GetBlocks`, `BlocksDone`, and `RangeUnavailable`.
pub const BlockRange = struct {
    start_height: u32,
    count: u32,
};

/// Decoded Stream 6 message. `.block` borrows raw serialized block bytes directly from input.
pub const Message = union(MessageType) {
    status: Status,
    get_blocks: BlockRange,
    block: []const u8,
    blocks_done: BlockRange,
    range_unavailable: BlockRange,
};

/// Framed decode result pairing the decoded message with exact bytes consumed.
pub const DecodedFrame = struct {
    message: Message,
    consumed: u32,
};

/// Encodes a Stream 6 payload (`[u8 tag][bounded fields...]`) into `buffer`.
pub fn encode_payload(buffer: []u8, message: *const Message) codec.CodecError![]const u8 {
    switch (message.*) {
        .status => |status| return encode_status(buffer, &status),
        .get_blocks => |range| {
            try validate_get_blocks_range(range);
            return encode_range_payload(buffer, msg_get_blocks, range);
        },
        .block => |raw_block| return encode_block_payload(buffer, raw_block),
        .blocks_done => |range| {
            try validate_ending_range(range);
            return encode_range_payload(buffer, msg_blocks_done, range);
        },
        .range_unavailable => |range| {
            try validate_ending_range(range);
            return encode_range_payload(buffer, msg_range_unavailable, range);
        },
    }
}

/// Decodes a Stream 6 payload (`[u8 tag][bounded fields...]`) with full range/length checks.
pub fn decode_payload(payload: []const u8) codec.CodecError!Message {
    if (payload.len > max_message_bytes) return error.OversizedPayload;
    var reader = codec.BoundedReader.init(payload);
    const tag = try reader.read_u8();
    const rule = codec.MessageRule.find(&rules, tag) orelse return error.UnknownMessageType;
    if (!rule.payload.contains(payload.len)) return error.PayloadLength;

    const message: Message = switch (tag) {
        msg_status => .{ .status = try decode_status_body(&reader) },
        msg_get_blocks => .{ .get_blocks = try decode_get_blocks_body(&reader) },
        msg_block => .{ .block = try decode_block_body(&reader) },
        msg_blocks_done => .{ .blocks_done = try decode_ending_body(&reader) },
        msg_range_unavailable => .{ .range_unavailable = try decode_ending_body(&reader) },
        else => unreachable,
    };
    try reader.finish();
    assert(reader.remaining() == 0);
    assert(payload.len <= max_message_bytes);
    return message;
}

/// Encodes `message` into a complete Zakura v2 frame under `max_frame_bytes`.
pub fn encode_frame(
    buffer: []u8,
    message: *const Message,
    max_frame_bytes: u32,
) codec.CodecError![]const u8 {
    const tag: u16 = @intFromEnum(message.*);
    if (buffer.len < codec.frame_header_bytes) return error.BufferTooSmall;
    const payload = try encode_payload(buffer[codec.frame_header_bytes..], message);
    const payload_len: u32 = @intCast(payload.len);
    const max_payload = max_frame_bytes -| codec.frame_header_bytes;
    if (payload_len > max_payload) return error.OversizedPayload;

    const total: u32 = codec.frame_header_bytes + payload_len;
    std.mem.writeInt(u16, buffer[0..2], tag, .little);
    std.mem.writeInt(u16, buffer[2..4], 0, .little);
    std.mem.writeInt(u32, buffer[4..8], payload_len, .little);
    assert(total <= max_frame_bytes);
    assert(buffer[codec.frame_header_bytes] == @as(u8, @intCast(tag)));
    return buffer[0..total];
}

/// Decodes one framed Stream 6 message, verifying flags, type agreement, and payload rules.
pub fn decode_frame(bytes: []const u8, max_frame_bytes: u32) codec.CodecError!DecodedFrame {
    const frame = try codec.decode_frame(bytes, max_frame_bytes);
    _ = try codec.check_frame_rules(frame, &rules);
    if (frame.payload.len == 0) return error.Truncated;
    if (@as(u16, frame.payload[0]) != frame.message_type) return error.MismatchedMessageType;

    const message = try decode_payload(frame.payload);
    assert(@intFromEnum(message) == frame.message_type);
    assert(frame.consumed == codec.frame_header_bytes + frame.payload.len);
    return DecodedFrame{
        .message = message,
        .consumed = frame.consumed,
    };
}

fn validate_status(status: *const Status) codec.CodecError!void {
    if (status.servable_low > codec.height_max) return error.HeightOutOfRange;
    if (status.servable_high > codec.height_max) return error.HeightOutOfRange;
    if (status.servable_low > status.servable_high) return error.OutOfRange;
    if (status.max_blocks_per_response == 0 or
        status.max_blocks_per_response > max_blocks_per_request)
    {
        return error.OutOfRange;
    }
    if (status.max_inflight_requests == 0 or
        status.max_inflight_requests > max_inflight_requests)
    {
        return error.OutOfRange;
    }
    if (status.max_response_bytes == 0 or status.max_response_bytes > max_response_bytes) {
        return error.OutOfRange;
    }
    assert(status.servable_low <= status.servable_high);
    assert(status.max_blocks_per_response <= max_blocks_per_request);
}

fn validate_get_blocks_range(range: BlockRange) codec.CodecError!void {
    if (range.start_height > codec.height_max) return error.HeightOutOfRange;
    if (range.count == 0 or range.count > max_blocks_per_request) return error.OutOfRange;
    const last = std.math.add(u32, range.start_height, range.count - 1) catch {
        return error.HeightOutOfRange;
    };
    if (last > codec.height_max) return error.HeightOutOfRange;
    assert(range.count >= 1);
    assert(last <= codec.height_max);
}

fn validate_ending_range(range: BlockRange) codec.CodecError!void {
    if (range.start_height > codec.height_max) return error.HeightOutOfRange;
    if (range.count == 0 or range.count > max_blocks_per_request) return error.OutOfRange;
    assert(range.count >= 1);
    assert(range.start_height <= codec.height_max);
}

fn encode_status(buffer: []u8, status: *const Status) codec.CodecError![]const u8 {
    try validate_status(status);
    if (buffer.len < status_payload_bytes) return error.BufferTooSmall;

    const target = buffer[0..status_payload_bytes];
    target[0] = msg_status;
    std.mem.writeInt(u32, target[1..5], status.servable_low, .little);
    std.mem.writeInt(u32, target[5..9], status.servable_high, .little);
    @memcpy(target[9..41], &status.tip_hash);
    std.mem.writeInt(u32, target[41..45], status.max_blocks_per_response, .little);
    std.mem.writeInt(u32, target[45..49], status.max_inflight_requests, .little);
    std.mem.writeInt(u32, target[49..53], status.max_response_bytes, .little);
    assert(target[0] == msg_status);
    assert(target.len == status_payload_bytes);
    return target;
}

fn encode_range_payload(
    buffer: []u8,
    tag: u8,
    range: BlockRange,
) codec.CodecError![]const u8 {
    assert(tag == msg_get_blocks or tag == msg_blocks_done or tag == msg_range_unavailable);
    if (buffer.len < range_payload_bytes) return error.BufferTooSmall;
    const target = buffer[0..range_payload_bytes];
    target[0] = tag;
    std.mem.writeInt(u32, target[1..5], range.start_height, .little);
    std.mem.writeInt(u32, target[5..9], range.count, .little);
    assert(target.len == range_payload_bytes);
    return target;
}

fn encode_block_payload(buffer: []u8, raw_block: []const u8) codec.CodecError![]const u8 {
    if (raw_block.len == 0) return error.PayloadLength;
    if (raw_block.len > max_block_bytes) return error.OversizedPayload;
    const total: u32 = 1 + @as(u32, @intCast(raw_block.len));
    if (buffer.len < total) return error.BufferTooSmall;

    const target = buffer[0..total];
    assert(!codec.slices_overlap(target, raw_block));
    target[0] = msg_block;
    @memcpy(target[1..total], raw_block);
    assert(target[0] == msg_block);
    return target;
}

fn decode_status_body(reader: *codec.BoundedReader) codec.CodecError!Status {
    const status = Status{
        .servable_low = try reader.read_height(),
        .servable_high = try reader.read_height(),
        .tip_hash = try reader.read_array(32),
        .max_blocks_per_response = try reader.read_u32(),
        .max_inflight_requests = try reader.read_u32(),
        .max_response_bytes = try reader.read_u32(),
    };
    try validate_status(&status);
    assert(reader.remaining() == 0);
    assert(status.servable_low <= status.servable_high);
    return status;
}

fn decode_get_blocks_body(reader: *codec.BoundedReader) codec.CodecError!BlockRange {
    const range = BlockRange{
        .start_height = try reader.read_height(),
        .count = try reader.read_u32(),
    };
    try validate_get_blocks_range(range);
    assert(reader.remaining() == 0);
    assert(range.count >= 1);
    return range;
}

fn decode_ending_body(reader: *codec.BoundedReader) codec.CodecError!BlockRange {
    const range = BlockRange{
        .start_height = try reader.read_height(),
        .count = try reader.read_u32(),
    };
    try validate_ending_range(range);
    assert(reader.remaining() == 0);
    assert(range.count >= 1);
    return range;
}

fn decode_block_body(reader: *codec.BoundedReader) codec.CodecError![]const u8 {
    const raw_block = reader.take_remaining();
    if (raw_block.len == 0 or raw_block.len > max_block_bytes) return error.PayloadLength;
    assert(raw_block.len >= 1);
    assert(raw_block.len <= max_block_bytes);
    return raw_block;
}

const testing = std.testing;

test "block sync known-answer status, get_blocks, block, and endings round-trip" {
    var buf: [4096]u8 = undefined;
    const cap: u32 = max_message_bytes + codec.frame_header_bytes;

    // Known-answer GetBlocks: tag=2, start=100 (64 00 00 00), count=1 (01 00 00 00).
    const expected_get = [_]u8{
        0x02, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00,
        0x02, 0x64, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00,
    };
    const get_msg = Message{ .get_blocks = .{ .start_height = 100, .count = 1 } };
    const get_frame = try encode_frame(&buf, &get_msg, cap);
    try testing.expectEqualSlices(u8, &expected_get, get_frame);
    const get_dec = try decode_frame(get_frame, cap);
    try testing.expectEqualDeep(get_msg, get_dec.message);
    try testing.expectEqual(@as(u32, 17), get_dec.consumed);

    // Status (53-byte payload + 8-byte frame header = 61 bytes).
    const status_msg = Message{ .status = .{
        .servable_low = 0,
        .servable_high = 3_543_405,
        .tip_hash = [_]u8{0xab} ** 32,
        .max_blocks_per_response = 1,
        .max_inflight_requests = 32_000,
        .max_response_bytes = max_response_bytes,
    } };
    const st_frame = try encode_frame(&buf, &status_msg, cap);
    try testing.expectEqual(@as(usize, 61), st_frame.len);
    try testing.expectEqualDeep(status_msg, (try decode_frame(st_frame, cap)).message);

    // Real mainnet genesis block wrapped in Stream 6 Block frame.
    const genesis = @embedFile("../../testdata/mainnet/main-0.bin");
    const blk_msg = Message{ .block = genesis };
    const blk_frame = try encode_frame(&buf, &blk_msg, cap);
    try testing.expectEqual(@as(usize, codec.frame_header_bytes + 1 + genesis.len), blk_frame.len);
    const blk_dec = try decode_frame(blk_frame, cap);
    try testing.expectEqualSlices(u8, genesis, blk_dec.message.block);

    // BlocksDone and RangeUnavailable.
    const done_msg = Message{ .blocks_done = .{ .start_height = 100, .count = 1 } };
    const done_frame = try encode_frame(&buf, &done_msg, cap);
    try testing.expectEqualDeep(done_msg, (try decode_frame(done_frame, cap)).message);

    const unavail_msg = Message{ .range_unavailable = .{ .start_height = 200, .count = 128 } };
    const unavail_frame = try encode_frame(&buf, &unavail_msg, cap);
    try testing.expectEqualDeep(unavail_msg, (try decode_frame(unavail_frame, cap)).message);
}

test "block sync rejects malformed flags, mismatched types, bad lengths, and out-of-range fields" {
    var buf: [128]u8 = undefined;
    const cap: u32 = 1024;
    const valid = try encode_frame(
        &buf,
        &Message{ .get_blocks = .{ .start_height = 10, .count = 2 } },
        cap,
    );

    // Nonzero frame flags fail closed.
    var bad_flags = valid[0..17].*;
    bad_flags[2] = 1;
    try testing.expectError(error.ReservedFlags, decode_frame(&bad_flags, cap));

    // Mismatched frame message_type vs payload byte 0 fails closed.
    var mismatch = valid[0..17].*;
    mismatch[8] = msg_blocks_done;
    try testing.expectError(error.MismatchedMessageType, decode_frame(&mismatch, cap));

    // Wrong payload length (8 bytes instead of 9) fails PayloadLength.
    const short_payload = [_]u8{ 2, 0, 0, 0, 0, 1, 0, 0 };
    const short_frame = try codec.encode_frame(&buf, msg_get_blocks, 0, &short_payload, cap);
    try testing.expectError(error.PayloadLength, decode_frame(short_frame, cap));

    // Empty block body (tag only, 1 byte) fails PayloadLength.
    const empty_blk = try codec.encode_frame(&buf, msg_block, 0, &.{msg_block}, cap);
    try testing.expectError(error.PayloadLength, decode_frame(empty_blk, cap));

    // Height overflow in GetBlocks (start = height_max, count = 2) fails HeightOutOfRange.
    const overflow_msg = Message{ .get_blocks = .{ .start_height = codec.height_max, .count = 2 } };
    try testing.expectError(error.HeightOutOfRange, encode_payload(&buf, &overflow_msg));

    // Zero count and count > 128 fail OutOfRange.
    try testing.expectError(
        error.OutOfRange,
        encode_payload(&buf, &Message{ .get_blocks = .{ .start_height = 0, .count = 0 } }),
    );
    try testing.expectError(
        error.OutOfRange,
        encode_payload(&buf, &Message{ .get_blocks = .{ .start_height = 0, .count = 129 } }),
    );

    // Inverted servable_low > servable_high fails OutOfRange.
    const bad_status = Message{ .status = .{
        .servable_low = 10,
        .servable_high = 9,
        .tip_hash = [_]u8{0} ** 32,
        .max_blocks_per_response = 1,
        .max_inflight_requests = 1,
        .max_response_bytes = 1,
    } };
    try testing.expectError(error.OutOfRange, encode_payload(&buf, &bad_status));
}
