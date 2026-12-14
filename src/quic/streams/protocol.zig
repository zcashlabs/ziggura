//! RFC 9000 stream IDs, frame size calculations and the shared stream types.
const std = @import("std");
const assert = std.debug.assert;
const reassembly = @import("../reassembly.zig");
const wire_frame = @import("../wire/frame.zig");
const varint = @import("../wire/varint.zig");
const quic_params = @import("../params.zig");

pub const Role = quic_params.Role;
pub const RecvState = reassembly.State;
pub const RecvRange = reassembly.Range;
pub const ReadResult = reassembly.ReadResult;
pub const Frame = wire_frame.Frame;

/// Maximum QUIC 62-bit stream ID / offset / application error code (2^62 - 1, RFC 9000 §16).
pub const max_quic_offset: u64 = reassembly.max_quic_offset;
/// Maximum QUIC `MAX_STREAMS` / `STREAMS_BLOCKED` count (2^60, RFC 9000 §19.11).
pub const max_streams_limit: u64 = wire_frame.max_streams_limit;
/// Hard upper bound on concurrent caller-supplied stream slots.
pub const max_slots: u32 = 1_024;
/// Hard upper bound on caller-supplied in-flight frame tracking entries.
pub const max_in_flight: u32 = 4_096;
/// Upper bound on per-stream caller-supplied receive/send ring buffer bytes.
pub const max_stream_buffer_bytes: u32 = reassembly.max_buffer_bytes;
/// Minimum caller-supplied send range slots per stream (split evenly: acked + retransmit).
pub const min_send_ranges_per_stream: u32 = 4;
pub const closed_history_cap: u32 = 64;

comptime {
    assert(max_quic_offset == 0x3fff_ffff_ffff_ffff);
    assert(max_streams_limit == (@as(u64, 1) << 60));
    assert(min_send_ranges_per_stream >= 4);
    assert(max_slots <= 1_024);
    assert(closed_history_cap == 64);
}

/// QUIC stream directionality (RFC 9000 §2.1, bit 1 of Stream ID).
pub const Direction = enum(u8) {
    bidi = 0,
    uni = 1,
};

/// QUIC send-stream lifecycle states (RFC 9000 §3.1, Figure 2).
pub const SendState = enum(u8) {
    ready,
    send,
    data_sent,
    data_recvd,
    reset_sent,
    reset_recvd,
};

/// Half-open logical send byte interval `[start, end)`.
pub const ByteRange = struct {
    start: u64,
    end: u64,
};

/// Frame kinds emitted and tracked by `StreamMux` against caller packet numbers.
pub const InFlightKind = enum(u8) {
    stream_data,
    reset_stream,
    stop_sending,
    max_data,
    max_stream_data,
    max_streams_bidi,
    max_streams_uni,
    data_blocked,
    stream_data_blocked,
    streams_blocked_bidi,
    streams_blocked_uni,
};

/// One in-flight emitted frame tracked by caller-assigned packet number.
pub const InFlightFrame = struct {
    packet_number: u64,
    stream_id: u64,
    offset: u64,
    len: u32,
    fin: bool,
    kind: InFlightKind,
};

/// Metadata describing one frame encoded by `StreamMux.poll_frame`.
pub const EmittedFrame = struct {
    kind: InFlightKind,
    stream_id: u64,
    offset: u64,
    data_len: u32,
    fin: bool,
    bytes_written: u32,
};

/// Snapshot of one active stream's send/receive states and flow-control cursors.
pub const StreamInfo = struct {
    stream_id: u64,
    send_state: ?SendState,
    recv_state: ?RecvState,
    readable_bytes: u32,
    send_buffered_bytes: u32,
    send_window_available: u64,
    recv_offset: u64,
    recv_limit: u64,
    send_offset: u64,
    send_acked_offset: u64,
    send_limit: u64,
    stop_sending_error: ?u64,
    reset_recv_error: ?u64,
};

/// Explicit fail-closed error set for QUIC stream multiplexing and flow control.
pub const Error = error{
    InvalidConfig,
    InvalidStreamId,
    InvalidErrorCode,
    OffsetOverflow,
    MaxStreamsOverflow,
    StreamState,
    StreamLimit,
    StreamNotFound,
    StreamTableFull,
    FlowControlLimit,
    LimitDecrease,
    BufferFull,
    RangeTableFull,
    FinalSize,
    ConflictingData,
    StreamReset,
    StreamClosed,
    NotEnoughData,
    NotReset,
    NotStreamFrame,
    WireError,
};

/// Static configuration parameters for one `StreamMux` instance.
pub const Config = struct {
    role: Role,
    recv_buf_per_stream: u32,
    recv_ranges_per_stream: u32,
    send_buf_per_stream: u32,
    send_ranges_per_stream: u32,
    local_initial_max_data: u64,
    local_initial_max_stream_data_bidi_local: u64,
    local_initial_max_stream_data_bidi_remote: u64,
    local_initial_max_stream_data_uni: u64,
    local_initial_max_streams_bidi: u64,
    local_initial_max_streams_uni: u64,
    peer_initial_max_data: u64,
    peer_initial_max_stream_data_bidi_local: u64,
    peer_initial_max_stream_data_bidi_remote: u64,
    peer_initial_max_stream_data_uni: u64,
    peer_initial_max_streams_bidi: u64,
    peer_initial_max_streams_uni: u64,
    auto_flow_control: bool = true,
};

/// Returns the initiating endpoint role for `stream_id` (RFC 9000 §2.1, bit 0).
pub fn stream_initiator(stream_id: u64) Role {
    assert(stream_id <= max_quic_offset);
    const role: Role = if ((stream_id & 0x01) == 0) .client else .server;
    assert(@intFromEnum(role) == (stream_id & 0x01));
    return role;
}

/// Returns the directionality of `stream_id` (RFC 9000 §2.1, bit 1).
pub fn stream_direction(stream_id: u64) Direction {
    assert(stream_id <= max_quic_offset);
    const dir: Direction = if ((stream_id & 0x02) == 0) .bidi else .uni;
    assert(@intFromEnum(dir) == ((stream_id >> 1) & 0x01));
    return dir;
}

/// Returns the 0-based per-type sequence number `stream_id >> 2` (RFC 9000 §2.1).
pub fn stream_sequence(stream_id: u64) u64 {
    assert(stream_id <= max_quic_offset);
    const seq = stream_id >> 2;
    assert(seq < max_streams_limit);
    return seq;
}

/// Constructs a valid 62-bit QUIC stream ID from initiator, direction, and 0-based sequence.
pub fn make_stream_id(initiator: Role, dir: Direction, seq: u64) Error!u64 {
    if (seq >= max_streams_limit) return error.InvalidStreamId;
    const id = (seq << 2) |
        (@as(u64, @intFromEnum(dir)) << 1) |
        @as(u64, @intFromEnum(initiator));
    assert(id <= max_quic_offset);
    assert(stream_sequence(id) == seq);
    return id;
}

/// Returns whether `stream_id` was initiated by `local_role`.
pub fn is_local_initiated(local_role: Role, stream_id: u64) bool {
    assert(stream_id <= max_quic_offset);
    assert(@intFromEnum(local_role) <= 1);
    return stream_initiator(stream_id) == local_role;
}

/// Returns whether `local_role` is permitted to send on `stream_id` (RFC 9000 §2.1).
pub fn can_send(local_role: Role, stream_id: u64) bool {
    assert(stream_id <= max_quic_offset);
    assert(@intFromEnum(local_role) <= 1);
    return stream_direction(stream_id) == .bidi or is_local_initiated(local_role, stream_id);
}

/// Returns whether `local_role` is permitted to receive on `stream_id` (RFC 9000 §2.1).
pub fn can_recv(local_role: Role, stream_id: u64) bool {
    assert(stream_id <= max_quic_offset);
    assert(@intFromEnum(local_role) <= 1);
    return stream_direction(stream_id) == .bidi or !is_local_initiated(local_role, stream_id);
}

/// Returns whether `frame` is a stream or flow-control frame handled by `StreamMux.on_frame`.
pub fn is_stream_frame(frame: *const Frame) bool {
    comptime assert(@intFromEnum(wire_frame.PacketSpace.application) == 2);
    comptime assert(max_streams_limit == (@as(u64, 1) << 60));
    return switch (frame.*) {
        .stream,
        .reset_stream,
        .stop_sending,
        .max_data,
        .max_stream_data,
        .max_streams,
        .data_blocked,
        .stream_data_blocked,
        .streams_blocked,
        => true,
        else => false,
    };
}

/// Computes exact maximum payload bytes for a `STREAM` frame (`has_length = true`) fitting
/// inside `budget` bytes, accounting for QUIC varint length-field boundary jumps (63 / 16383).
pub fn max_stream_payload_len(stream_id: u64, offset: u64, budget: usize) ?u32 {
    const id_len = varint.encoded_len(stream_id) catch return null;
    const off_len: u8 = if (offset != 0) (varint.encoded_len(offset) catch return null) else 0;
    const fixed_hdr: usize = 1 + @as(usize, id_len) + @as(usize, off_len);
    if (budget < fixed_hdr + 1) return null;

    const rem = budget - fixed_hdr;
    const max_data: usize = if (rem <= 64)
        rem - 1
    else if (rem == 65)
        63
    else if (rem <= 16_385)
        rem - 2
    else if (rem <= 16_387)
        16_383
    else
        @min(rem - 4, @as(usize, max_stream_buffer_bytes));

    const len_vi = varint.encoded_len(max_data) catch unreachable;
    assert(fixed_hdr + len_vi + max_data <= budget);
    assert(max_data <= max_stream_buffer_bytes);
    return @intCast(max_data);
}
