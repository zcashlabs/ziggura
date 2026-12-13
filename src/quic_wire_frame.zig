//! QUIC version 1 bounded frame codec (RFC 9000 Sections 12.4 and 19).
//!
//! Provenance:
//! - Frame wire layouts, packet-number-space rules (Table 3), and field limits follow IETF
//!   RFC 9000 (May 2021), Sections 12.4, 12.5, and 19.
//! - Zero heap allocation, zero I/O; variable-length payloads borrow directly from input slices.
//! - Returns explicit `error.UnsupportedFrame` for unknown/extension frame types and
//!   `error.FrameDisallowedInSpace` for frames illegal in the packet's encryption level.

const std = @import("std");
const assert = std.debug.assert;
const varint = @import("quic_wire_varint.zig");

/// Maximum additional ACK ranges accepted in one bounded `AckFrame`.
pub const max_ack_ranges: u8 = 64;

/// Maximum valid value for `MAX_STREAMS` / `STREAMS_BLOCKED` (2^60, RFC 9000 Section 19.11).
pub const max_streams_limit: u64 = @as(u64, 1) << 60;

/// Maximum Connection ID length in `NEW_CONNECTION_ID` frames (RFC 9000 Section 19.15).
pub const max_cid_bytes: u8 = 20;

comptime {
    assert(max_ack_ranges == 64);
    assert(max_streams_limit == 0x1000_0000_0000_0000);
    assert(max_cid_bytes == 20);
}

/// Explicit error set for QUIC v1 frame encoding and decoding.
pub const FrameError = error{
    BufferTooSmall,
    EmptyNewToken,
    FrameDisallowedInSpace,
    InvalidAckRange,
    InvalidCidLength,
    InvalidPaddingCount,
    InvalidRetirePriorTo,
    MaxStreamsOverflow,
    PayloadEmpty,
    TooManyAckRanges,
    Truncated,
    UnsupportedFrame,
    VarIntOverflow,
};

/// Packet number space governing which frames are legal (RFC 9000 Section 12.4 Table 3).
pub const PacketSpace = enum(u8) {
    initial = 0,
    handshake = 1,
    application = 2,
};

/// One gap + range length pair inside an `ACK` frame (RFC 9000 Section 19.3.1).
pub const AckRange = struct {
    gap: u64,
    ack_range_length: u64,
};

/// Optional ECN counters carried by `ACK` frames of type `0x03` (RFC 9000 Section 19.3.2).
pub const EcnCounts = struct {
    ect0: u64,
    ect1: u64,
    ecn_ce: u64,
};

/// Bounded `ACK` frame (`0x02` / `0x03`).
pub const AckFrame = struct {
    largest_acknowledged: u64,
    ack_delay: u64,
    first_ack_range: u64,
    range_count: u8 = 0,
    ranges: [max_ack_ranges]AckRange = [_]AckRange{.{ .gap = 0, .ack_range_length = 0 }} **
        max_ack_ranges,
    ecn_counts: ?EcnCounts = null,
};

/// `RESET_STREAM` frame (`0x04`).
pub const ResetStreamFrame = struct {
    stream_id: u64,
    app_error_code: u64,
    final_size: u64,
};

/// `STOP_SENDING` frame (`0x05`).
pub const StopSendingFrame = struct {
    stream_id: u64,
    app_error_code: u64,
};

/// `CRYPTO` frame (`0x06`). `data` borrows directly from input bytes on decode.
pub const CryptoFrame = struct {
    offset: u64,
    data: []const u8,
};

/// `STREAM` frame (`0x08..=0x0f`). `data` borrows directly from input bytes on decode.
pub const StreamFrame = struct {
    stream_id: u64,
    offset: u64 = 0,
    fin: bool = false,
    has_length: bool = true,
    data: []const u8,
};

/// `MAX_STREAM_DATA` (`0x11`) and `STREAM_DATA_BLOCKED` (`0x15`) payload.
pub const StreamDataLimit = struct {
    stream_id: u64,
    limit: u64,
};

/// `MAX_STREAMS` (`0x12`/`0x13`) and `STREAMS_BLOCKED` (`0x16`/`0x17`) payload.
pub const StreamsLimit = struct {
    bidirectional: bool,
    limit: u64,
};

/// `NEW_CONNECTION_ID` frame (`0x18`).
pub const NewConnectionIdFrame = struct {
    sequence_number: u64,
    retire_prior_to: u64,
    cid_len: u8,
    cid: [max_cid_bytes]u8 = [_]u8{0} ** max_cid_bytes,
    stateless_reset_token: [16]u8,

    pub fn cid_slice(self: *const NewConnectionIdFrame) []const u8 {
        assert(self.cid_len >= 1);
        assert(self.cid_len <= max_cid_bytes);
        return self.cid[0..self.cid_len];
    }
};

/// `CONNECTION_CLOSE` frame (`0x1c` transport or `0x1d` application).
pub const ConnectionCloseFrame = struct {
    is_application: bool,
    error_code: u64,
    frame_type: ?u64 = null,
    reason: []const u8 = "",
};

/// Tagged union of all RFC 9000 v1 frame types (`0x00..=0x1e`).
pub const Frame = union(enum) {
    padding: u32,
    ping: void,
    ack: AckFrame,
    reset_stream: ResetStreamFrame,
    stop_sending: StopSendingFrame,
    crypto: CryptoFrame,
    new_token: []const u8,
    stream: StreamFrame,
    max_data: u64,
    max_stream_data: StreamDataLimit,
    max_streams: StreamsLimit,
    data_blocked: u64,
    stream_data_blocked: StreamDataLimit,
    streams_blocked: StreamsLimit,
    new_connection_id: NewConnectionIdFrame,
    retire_connection_id: u64,
    path_challenge: [8]u8,
    path_response: [8]u8,
    connection_close: ConnectionCloseFrame,
    handshake_done: void,
};

/// Decoded frame and exact byte length consumed from the packet payload.
pub const DecodedFrame = struct {
    frame: Frame,
    consumed: u32,
};

/// Returns whether RFC 9000 permits raw frame type `frame_type` in `space`.
pub fn is_allowed_in_space(frame_type: u64, space: PacketSpace) bool {
    assert(@intFromEnum(space) <= @intFromEnum(PacketSpace.application));
    if (frame_type > 0x1e) return false;
    const allowed = switch (space) {
        .initial, .handshake => switch (frame_type) {
            0x00, 0x01, 0x02, 0x03, 0x06, 0x1c => true,
            else => false,
        },
        .application => true,
    };
    if (allowed) assert(frame_type <= 0x1e);
    return allowed;
}

/// Validates every frame in a decrypted packet `payload` in O(1) memory, returning frame count.
pub fn validate_payload(payload: []const u8, space: PacketSpace) FrameError!u32 {
    if (payload.len == 0) return error.PayloadEmpty;
    var offset: usize = 0;
    var count: u32 = 0;
    while (offset < payload.len) {
        const dec = try decode_frame(payload[offset..], space);
        assert(dec.consumed >= 1);
        offset += dec.consumed;
        count += 1;
    }
    assert(offset == payload.len);
    assert(count >= 1);
    return count;
}

/// Decodes one RFC 9000 frame from `bytes`, checking packet-space legality and field bounds.
pub fn decode_frame(bytes: []const u8, space: PacketSpace) FrameError!DecodedFrame {
    if (bytes.len == 0) return error.Truncated;

    const type_res = map_varint_err(varint.decode(bytes)) catch |err| return err;
    const ftype = type_res.value;
    if (ftype > 0x1e) return error.UnsupportedFrame;
    if (!is_allowed_in_space(ftype, space)) return error.FrameDisallowedInSpace;

    var offset: usize = type_res.consumed;
    const frame: Frame = switch (ftype) {
        0x00 => blk: {
            while (offset < bytes.len and bytes[offset] == 0x00) : (offset += 1) {}
            break :blk .{ .padding = @intCast(offset) };
        },
        0x01 => .ping,
        0x02, 0x03 => .{ .ack = try decode_ack(bytes, &offset, ftype == 0x03) },
        0x04 => .{ .reset_stream = try decode_reset_stream(bytes, &offset) },
        0x05 => .{ .stop_sending = try decode_stop_sending(bytes, &offset) },
        0x06 => .{ .crypto = try decode_crypto(bytes, &offset) },
        0x07 => .{ .new_token = try decode_new_token(bytes, &offset) },
        0x08...0x0f => .{ .stream = try decode_stream(bytes, &offset, @intCast(ftype)) },
        0x10 => .{ .max_data = try read_vi(bytes, &offset) },
        0x11 => .{ .max_stream_data = try decode_stream_data_limit(bytes, &offset) },
        0x12, 0x13 => .{ .max_streams = try decode_streams_limit(bytes, &offset, ftype == 0x12) },
        0x14 => .{ .data_blocked = try read_vi(bytes, &offset) },
        0x15 => .{ .stream_data_blocked = try decode_stream_data_limit(bytes, &offset) },
        0x16, 0x17 => .{
            .streams_blocked = try decode_streams_limit(bytes, &offset, ftype == 0x16),
        },
        0x18 => .{ .new_connection_id = try decode_new_cid(bytes, &offset) },
        0x19 => .{ .retire_connection_id = try read_vi(bytes, &offset) },
        0x1a => .{ .path_challenge = try read_fixed_8(bytes, &offset) },
        0x1b => .{ .path_response = try read_fixed_8(bytes, &offset) },
        0x1c, 0x1d => .{ .connection_close = try decode_close(bytes, &offset, ftype == 0x1d) },
        0x1e => .handshake_done,
        else => unreachable,
    };

    assert(offset >= 1);
    assert(offset <= bytes.len);
    return DecodedFrame{ .frame = frame, .consumed = @intCast(offset) };
}

/// Encodes one RFC 9000 `frame` into `buffer`, enforcing packet-space legality and field bounds.
pub fn encode_frame(
    buffer: []u8,
    frame: *const Frame,
    space: PacketSpace,
) FrameError![]const u8 {
    const ftype = frame_wire_type(frame);
    if (!is_allowed_in_space(ftype, space)) return error.FrameDisallowedInSpace;

    var off: usize = 0;
    switch (frame.*) {
        .padding => |count| {
            if (count == 0) return error.InvalidPaddingCount;
            if (buffer.len < count) return error.BufferTooSmall;
            @memset(buffer[0..count], 0);
            off = count;
        },
        .ping, .handshake_done => try write_vi(buffer, &off, ftype),
        .ack => |*ack| try encode_ack(buffer, &off, ack),
        .reset_stream => |rs| {
            try write_vi(buffer, &off, 0x04);
            try write_vi(buffer, &off, rs.stream_id);
            try write_vi(buffer, &off, rs.app_error_code);
            try write_vi(buffer, &off, rs.final_size);
        },
        .stop_sending => |ss| {
            try write_vi(buffer, &off, 0x05);
            try write_vi(buffer, &off, ss.stream_id);
            try write_vi(buffer, &off, ss.app_error_code);
        },
        .crypto => |cr| try encode_crypto(buffer, &off, cr),
        .new_token => |tok| try encode_new_token(buffer, &off, tok),
        .stream => |st| try encode_stream(buffer, &off, st),
        .max_data, .data_blocked, .retire_connection_id => |val| {
            try write_vi(buffer, &off, ftype);
            try write_vi(buffer, &off, val);
        },
        .max_stream_data, .stream_data_blocked => |sdl| {
            try write_vi(buffer, &off, ftype);
            try write_vi(buffer, &off, sdl.stream_id);
            try write_vi(buffer, &off, sdl.limit);
        },
        .max_streams, .streams_blocked => |sl| {
            if (sl.limit > max_streams_limit) return error.MaxStreamsOverflow;
            try write_vi(buffer, &off, ftype);
            try write_vi(buffer, &off, sl.limit);
        },
        .new_connection_id => |*nc| try encode_new_cid(buffer, &off, nc),
        .path_challenge, .path_response => |data| {
            try write_vi(buffer, &off, ftype);
            try write_slice(buffer, &off, &data);
        },
        .connection_close => |cc| try encode_close(buffer, &off, cc),
    }

    assert(off >= 1);
    assert(off <= buffer.len);
    return buffer[0..off];
}

fn frame_wire_type(frame: *const Frame) u64 {
    return switch (frame.*) {
        .padding => 0x00,
        .ping => 0x01,
        .ack => |ack| if (ack.ecn_counts != null) 0x03 else 0x02,
        .reset_stream => 0x04,
        .stop_sending => 0x05,
        .crypto => 0x06,
        .new_token => 0x07,
        .stream => |st| stream_type_byte(st),
        .max_data => 0x10,
        .max_stream_data => 0x11,
        .max_streams => |sl| if (sl.bidirectional) 0x12 else 0x13,
        .data_blocked => 0x14,
        .stream_data_blocked => 0x15,
        .streams_blocked => |sl| if (sl.bidirectional) 0x16 else 0x17,
        .new_connection_id => 0x18,
        .retire_connection_id => 0x19,
        .path_challenge => 0x1a,
        .path_response => 0x1b,
        .connection_close => |cc| if (cc.is_application) 0x1d else 0x1c,
        .handshake_done => 0x1e,
    };
}

fn stream_type_byte(st: StreamFrame) u8 {
    var tag: u8 = 0x08;
    if (st.fin) tag |= 0x01;
    if (st.has_length) tag |= 0x02;
    if (st.offset != 0) tag |= 0x04;
    assert(tag >= 0x08 and tag <= 0x0f);
    assert((tag & 0x08) != 0);
    return tag;
}

fn decode_ack(bytes: []const u8, off: *usize, has_ecn: bool) FrameError!AckFrame {
    const largest = try read_vi(bytes, off);
    const delay = try read_vi(bytes, off);
    const count_u64 = try read_vi(bytes, off);
    if (count_u64 > max_ack_ranges) return error.TooManyAckRanges;
    const first_range = try read_vi(bytes, off);
    if (first_range > largest) return error.InvalidAckRange;

    var ack = AckFrame{
        .largest_acknowledged = largest,
        .ack_delay = delay,
        .first_ack_range = first_range,
        .range_count = @intCast(count_u64),
    };
    var smallest: u64 = largest - first_range;
    for (0..ack.range_count) |i| {
        const gap = try read_vi(bytes, off);
        const range_len = try read_vi(bytes, off);
        const gap_step = std.math.add(u64, gap, 2) catch return error.InvalidAckRange;
        if (gap_step > smallest) return error.InvalidAckRange;
        const next_largest = smallest - gap_step;
        if (range_len > next_largest) return error.InvalidAckRange;
        smallest = next_largest - range_len;
        ack.ranges[i] = .{ .gap = gap, .ack_range_length = range_len };
    }
    if (has_ecn) {
        ack.ecn_counts = .{
            .ect0 = try read_vi(bytes, off),
            .ect1 = try read_vi(bytes, off),
            .ecn_ce = try read_vi(bytes, off),
        };
    }
    assert(ack.range_count <= max_ack_ranges);
    assert(ack.first_ack_range <= ack.largest_acknowledged);
    return ack;
}

fn encode_ack(buffer: []u8, off: *usize, ack: *const AckFrame) FrameError!void {
    if (ack.range_count > max_ack_ranges) return error.TooManyAckRanges;
    if (ack.first_ack_range > ack.largest_acknowledged) return error.InvalidAckRange;
    var smallest = ack.largest_acknowledged - ack.first_ack_range;
    for (0..ack.range_count) |i| {
        const r = ack.ranges[i];
        const gap_step = std.math.add(u64, r.gap, 2) catch return error.InvalidAckRange;
        if (gap_step > smallest) return error.InvalidAckRange;
        const next_largest = smallest - gap_step;
        if (r.ack_range_length > next_largest) return error.InvalidAckRange;
        smallest = next_largest - r.ack_range_length;
    }

    try write_vi(buffer, off, if (ack.ecn_counts != null) 0x03 else 0x02);
    try write_vi(buffer, off, ack.largest_acknowledged);
    try write_vi(buffer, off, ack.ack_delay);
    try write_vi(buffer, off, ack.range_count);
    try write_vi(buffer, off, ack.first_ack_range);
    for (0..ack.range_count) |i| {
        try write_vi(buffer, off, ack.ranges[i].gap);
        try write_vi(buffer, off, ack.ranges[i].ack_range_length);
    }
    if (ack.ecn_counts) |ecn| {
        try write_vi(buffer, off, ecn.ect0);
        try write_vi(buffer, off, ecn.ect1);
        try write_vi(buffer, off, ecn.ecn_ce);
    }
    assert(ack.range_count <= max_ack_ranges);
    assert(off.* <= buffer.len);
}

fn decode_reset_stream(bytes: []const u8, off: *usize) FrameError!ResetStreamFrame {
    const start = off.*;
    const frame = ResetStreamFrame{
        .stream_id = try read_vi(bytes, off),
        .app_error_code = try read_vi(bytes, off),
        .final_size = try read_vi(bytes, off),
    };
    assert(off.* >= start + 3);
    assert(off.* <= bytes.len);
    return frame;
}

fn decode_stop_sending(bytes: []const u8, off: *usize) FrameError!StopSendingFrame {
    const start = off.*;
    const frame = StopSendingFrame{
        .stream_id = try read_vi(bytes, off),
        .app_error_code = try read_vi(bytes, off),
    };
    assert(off.* >= start + 2);
    assert(off.* <= bytes.len);
    return frame;
}

fn decode_crypto(bytes: []const u8, off: *usize) FrameError!CryptoFrame {
    const offset = try read_vi(bytes, off);
    const len_u64 = try read_vi(bytes, off);
    const data = try read_slice(bytes, off, len_u64);
    assert(data.len == len_u64);
    assert(off.* <= bytes.len);
    return CryptoFrame{ .offset = offset, .data = data };
}

fn encode_crypto(buffer: []u8, off: *usize, cr: CryptoFrame) FrameError!void {
    try write_vi(buffer, off, 0x06);
    try write_vi(buffer, off, cr.offset);
    try write_vi(buffer, off, cr.data.len);
    try write_slice(buffer, off, cr.data);
    assert(off.* >= 3);
    assert(off.* <= buffer.len);
}

fn decode_new_token(bytes: []const u8, off: *usize) FrameError![]const u8 {
    const len_u64 = try read_vi(bytes, off);
    if (len_u64 == 0) return error.EmptyNewToken;
    const token = try read_slice(bytes, off, len_u64);
    assert(token.len >= 1);
    assert(off.* <= bytes.len);
    return token;
}

fn encode_new_token(buffer: []u8, off: *usize, tok: []const u8) FrameError!void {
    if (tok.len == 0) return error.EmptyNewToken;
    try write_vi(buffer, off, 0x07);
    try write_vi(buffer, off, tok.len);
    try write_slice(buffer, off, tok);
    assert(off.* >= 3);
    assert(off.* <= buffer.len);
}

fn decode_stream(bytes: []const u8, off: *usize, tag: u8) FrameError!StreamFrame {
    assert(tag >= 0x08 and tag <= 0x0f);
    const stream_id = try read_vi(bytes, off);
    const offset: u64 = if ((tag & 0x04) != 0) try read_vi(bytes, off) else 0;
    const has_length = (tag & 0x02) != 0;
    const data: []const u8 = if (has_length) blk: {
        const len_u64 = try read_vi(bytes, off);
        break :blk try read_slice(bytes, off, len_u64);
    } else blk: {
        const tail = bytes[off.*..];
        off.* = bytes.len;
        break :blk tail;
    };
    assert(off.* <= bytes.len);
    return StreamFrame{
        .stream_id = stream_id,
        .offset = offset,
        .fin = (tag & 0x01) != 0,
        .has_length = has_length,
        .data = data,
    };
}

fn encode_stream(buffer: []u8, off: *usize, st: StreamFrame) FrameError!void {
    try write_vi(buffer, off, stream_type_byte(st));
    try write_vi(buffer, off, st.stream_id);
    if (st.offset != 0) try write_vi(buffer, off, st.offset);
    if (st.has_length) try write_vi(buffer, off, st.data.len);
    try write_slice(buffer, off, st.data);
    assert(off.* >= 2);
    assert(off.* <= buffer.len);
}

fn decode_stream_data_limit(bytes: []const u8, off: *usize) FrameError!StreamDataLimit {
    const start = off.*;
    const sdl = StreamDataLimit{
        .stream_id = try read_vi(bytes, off),
        .limit = try read_vi(bytes, off),
    };
    assert(off.* >= start + 2);
    assert(off.* <= bytes.len);
    return sdl;
}

fn decode_streams_limit(bytes: []const u8, off: *usize, bidi: bool) FrameError!StreamsLimit {
    const limit = try read_vi(bytes, off);
    if (limit > max_streams_limit) return error.MaxStreamsOverflow;
    assert(limit <= max_streams_limit);
    assert(off.* <= bytes.len);
    return StreamsLimit{ .bidirectional = bidi, .limit = limit };
}

fn decode_new_cid(bytes: []const u8, off: *usize) FrameError!NewConnectionIdFrame {
    const seq = try read_vi(bytes, off);
    const retire = try read_vi(bytes, off);
    if (retire > seq) return error.InvalidRetirePriorTo;
    if (off.* >= bytes.len) return error.Truncated;
    const cid_len = bytes[off.*];
    off.* += 1;
    if (cid_len == 0 or cid_len > max_cid_bytes) return error.InvalidCidLength;
    const cid_slice = try read_slice(bytes, off, cid_len);
    const token_slice = try read_slice(bytes, off, 16);

    var frame = NewConnectionIdFrame{
        .sequence_number = seq,
        .retire_prior_to = retire,
        .cid_len = cid_len,
        .stateless_reset_token = token_slice[0..16].*,
    };
    @memcpy(frame.cid[0..cid_len], cid_slice);
    assert(frame.retire_prior_to <= frame.sequence_number);
    assert(frame.cid_len >= 1 and frame.cid_len <= max_cid_bytes);
    return frame;
}

fn encode_new_cid(buffer: []u8, off: *usize, nc: *const NewConnectionIdFrame) FrameError!void {
    if (nc.retire_prior_to > nc.sequence_number) return error.InvalidRetirePriorTo;
    if (nc.cid_len == 0 or nc.cid_len > max_cid_bytes) return error.InvalidCidLength;
    try write_vi(buffer, off, 0x18);
    try write_vi(buffer, off, nc.sequence_number);
    try write_vi(buffer, off, nc.retire_prior_to);
    try write_slice(buffer, off, &.{nc.cid_len});
    try write_slice(buffer, off, nc.cid[0..nc.cid_len]);
    try write_slice(buffer, off, &nc.stateless_reset_token);
    assert(off.* <= buffer.len);
    assert(nc.cid_len <= max_cid_bytes);
}

fn decode_close(bytes: []const u8, off: *usize, is_app: bool) FrameError!ConnectionCloseFrame {
    const error_code = try read_vi(bytes, off);
    const frame_type: ?u64 = if (is_app) null else try read_vi(bytes, off);
    const reason_len = try read_vi(bytes, off);
    const reason = try read_slice(bytes, off, reason_len);
    assert(reason.len == reason_len);
    assert(off.* <= bytes.len);
    return ConnectionCloseFrame{
        .is_application = is_app,
        .error_code = error_code,
        .frame_type = frame_type,
        .reason = reason,
    };
}

fn encode_close(buffer: []u8, off: *usize, cc: ConnectionCloseFrame) FrameError!void {
    try write_vi(buffer, off, if (cc.is_application) 0x1d else 0x1c);
    try write_vi(buffer, off, cc.error_code);
    if (!cc.is_application) {
        try write_vi(buffer, off, cc.frame_type orelse 0);
    }
    try write_vi(buffer, off, cc.reason.len);
    try write_slice(buffer, off, cc.reason);
    assert(off.* <= buffer.len);
    assert(off.* >= 3);
}

fn read_vi(bytes: []const u8, off: *usize) FrameError!u64 {
    const res = try map_varint_err(varint.decode(bytes[off.*..]));
    off.* += res.consumed;
    assert(off.* <= bytes.len);
    assert(res.value <= varint.varint_max);
    return res.value;
}

fn write_vi(buffer: []u8, off: *usize, value: u64) FrameError!void {
    const n = try map_varint_err(varint.encode(buffer[off.*..], value));
    off.* += n;
    assert(off.* <= buffer.len);
    assert(n >= 1);
}

fn read_slice(bytes: []const u8, off: *usize, len_u64: u64) FrameError![]const u8 {
    if (len_u64 > bytes.len - off.*) return error.Truncated;
    const len: usize = @intCast(len_u64);
    const slice = bytes[off.* .. off.* + len];
    off.* += len;
    assert(slice.len == len);
    assert(off.* <= bytes.len);
    return slice;
}

fn read_fixed_8(bytes: []const u8, off: *usize) FrameError![8]u8 {
    const slice = try read_slice(bytes, off, 8);
    assert(slice.len == 8);
    assert(off.* <= bytes.len);
    return slice[0..8].*;
}

fn write_slice(buffer: []u8, off: *usize, data: []const u8) FrameError!void {
    if (data.len > buffer.len - off.*) return error.BufferTooSmall;
    if (data.len > 0) @memcpy(buffer[off.* .. off.* + data.len], data);
    off.* += data.len;
    assert(off.* <= buffer.len);
    assert(data.len <= off.*);
}

fn map_varint_err(res: anytype) FrameError!@typeInfo(@TypeOf(res)).error_union.payload {
    return res catch |err| switch (err) {
        error.BufferTooSmall => error.BufferTooSmall,
        error.Truncated => error.Truncated,
        error.VarIntOverflow => error.VarIntOverflow,
        else => unreachable,
    };
}

const testing = std.testing;

test "QUIC frame round-trip for CRYPTO, ACK/ECN, STREAM, and peer control frames" {
    var buf: [512]u8 = undefined;
    var ack = AckFrame{
        .largest_acknowledged = 100,
        .ack_delay = 25,
        .first_ack_range = 10,
        .range_count = 2,
        .ecn_counts = .{ .ect0 = 10, .ect1 = 0, .ecn_ce = 1 },
    };
    ack.ranges[0] = .{ .gap = 3, .ack_range_length = 5 };
    ack.ranges[1] = .{ .gap = 0, .ack_range_length = 2 };

    var new_cid = NewConnectionIdFrame{
        .sequence_number = 5,
        .retire_prior_to = 2,
        .cid_len = 8,
        .stateless_reset_token = [_]u8{0xab} ** 16,
    };
    @memcpy(new_cid.cid[0..8], &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 });

    const frames = [_]Frame{
        .{ .padding = 7 },
        .ping,
        .{ .ack = ack },
        .{ .reset_stream = .{ .stream_id = 4, .app_error_code = 1, .final_size = 999 } },
        .{ .stop_sending = .{ .stream_id = 4, .app_error_code = 2 } },
        .{ .crypto = .{ .offset = 0, .data = "ClientHello" } },
        .{ .new_token = "retry-tok" },
        .{ .stream = .{
            .stream_id = 8,
            .offset = 64,
            .fin = true,
            .has_length = true,
            .data = "hi",
        } },
        .{ .max_data = 1_048_576 },
        .{ .max_stream_data = .{ .stream_id = 8, .limit = 65_536 } },
        .{ .max_streams = .{ .bidirectional = true, .limit = 128 } },
        .{ .data_blocked = 1_048_576 },
        .{ .stream_data_blocked = .{ .stream_id = 8, .limit = 65_536 } },
        .{ .streams_blocked = .{ .bidirectional = false, .limit = 64 } },
        .{ .new_connection_id = new_cid },
        .{ .retire_connection_id = 2 },
        .{ .path_challenge = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 } },
        .{ .path_response = [_]u8{ 8, 7, 6, 5, 4, 3, 2, 1 } },
        .{ .connection_close = .{
            .is_application = false,
            .error_code = 0x0a,
            .frame_type = 0x06,
            .reason = "proto",
        } },
        .{ .connection_close = .{
            .is_application = true,
            .error_code = 0x01,
            .reason = "done",
        } },
        .handshake_done,
    };

    for (frames) |f| {
        const wire = try encode_frame(&buf, &f, .application);
        const dec = try decode_frame(wire, .application);
        try testing.expectEqual(@as(u32, @intCast(wire.len)), dec.consumed);
        try testing.expectEqualDeep(f, dec.frame);
    }
}

test "QUIC frame rejects unsupported types, wrong packet space, and invalid bounds" {
    // Explicit UnsupportedFrame for unknown / extension types (e.g. 0x1f, 0x30 DATAGRAM).
    try testing.expectError(error.UnsupportedFrame, decode_frame(&.{0x1f}, .application));
    try testing.expectError(error.UnsupportedFrame, decode_frame(&.{0x30}, .application));
    try testing.expectError(error.PayloadEmpty, validate_payload(&.{}, .initial));

    // STREAM, HANDSHAKE_DONE, and application CONNECTION_CLOSE (0x1d) illegal in Initial/Handshake.
    var buf: [64]u8 = undefined;
    const stream_f = Frame{ .stream = .{ .stream_id = 0, .data = "abc" } };
    try testing.expectError(error.FrameDisallowedInSpace, encode_frame(&buf, &stream_f, .initial));
    try testing.expectError(
        error.FrameDisallowedInSpace,
        encode_frame(&buf, &stream_f, .handshake),
    );
    try testing.expectError(error.FrameDisallowedInSpace, decode_frame(&.{0x1e}, .handshake));
    try testing.expectError(error.FrameDisallowedInSpace, decode_frame(&.{ 0x1d, 0, 0 }, .initial));

    // ACK range underflow, empty NEW_TOKEN, MAX_STREAMS > 2^60, bad NEW_CONNECTION_ID.
    try testing.expectError(error.InvalidAckRange, decode_frame(&.{ 0x02, 5, 0, 0, 6 }, .initial));
    try testing.expectError(error.EmptyNewToken, decode_frame(&.{ 0x07, 0x00 }, .application));
    const over_streams = Frame{
        .max_streams = .{ .bidirectional = true, .limit = max_streams_limit + 1 },
    };
    try testing.expectError(
        error.MaxStreamsOverflow,
        encode_frame(&buf, &over_streams, .application),
    );

    const bad_cid = Frame{ .new_connection_id = .{
        .sequence_number = 1,
        .retire_prior_to = 2,
        .cid_len = 4,
        .stateless_reset_token = [_]u8{0} ** 16,
    } };
    try testing.expectError(error.InvalidRetirePriorTo, encode_frame(&buf, &bad_cid, .application));
}
