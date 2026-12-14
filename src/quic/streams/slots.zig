//! Backing storage, per-stream credit, receive state and slot reuse.
const std = @import("std");
const assert = std.debug.assert;
const protocol = @import("protocol.zig");
const SendStream = @import("send.zig").SendStream;
const reassembly = @import("../reassembly.zig");
const RecvRange = protocol.RecvRange;
const ByteRange = protocol.ByteRange;
const Config = protocol.Config;
const InFlightFrame = protocol.InFlightFrame;
const Error = protocol.Error;
const max_quic_offset = protocol.max_quic_offset;
const max_slots = protocol.max_slots;
const max_in_flight = protocol.max_in_flight;
const max_stream_buffer_bytes = protocol.max_stream_buffer_bytes;
const max_streams_limit = protocol.max_streams_limit;
const min_send_ranges_per_stream = protocol.min_send_ranges_per_stream;

/// Caller-supplied fixed-capacity backing buffers for one `StreamMux`.
pub const Storage = struct {
    streams: []StreamSlot,
    recv_bytes: []u8,
    recv_ranges: []RecvRange,
    send_bytes: []u8,
    send_ranges: []ByteRange,
    in_flight: []InFlightFrame,

    pub fn validate(storage: Storage, cfg: Config) Error!void {
        if (storage.streams.len == 0 or storage.streams.len > max_slots) return error.InvalidConfig;
        if (storage.in_flight.len == 0 or storage.in_flight.len > max_in_flight) {
            return error.InvalidConfig;
        }
        if (cfg.recv_buf_per_stream == 0 or cfg.recv_buf_per_stream > max_stream_buffer_bytes) {
            return error.InvalidConfig;
        }
        if (cfg.recv_ranges_per_stream == 0 or cfg.recv_ranges_per_stream > reassembly.max_ranges) {
            return error.InvalidConfig;
        }
        if (cfg.send_buf_per_stream == 0 or cfg.send_buf_per_stream > max_stream_buffer_bytes) {
            return error.InvalidConfig;
        }
        if (cfg.send_ranges_per_stream < min_send_ranges_per_stream or
            cfg.send_ranges_per_stream > reassembly.max_ranges)
        {
            return error.InvalidConfig;
        }
        const n: u64 = storage.streams.len;
        if (storage.recv_bytes.len < n * cfg.recv_buf_per_stream) return error.InvalidConfig;
        if (storage.recv_ranges.len < n * cfg.recv_ranges_per_stream) return error.InvalidConfig;
        if (storage.send_bytes.len < n * cfg.send_buf_per_stream) return error.InvalidConfig;
        if (storage.send_ranges.len < n * cfg.send_ranges_per_stream) return error.InvalidConfig;

        const offsets = [_]u64{
            cfg.local_initial_max_data,
            cfg.local_initial_max_stream_data_bidi_local,
            cfg.local_initial_max_stream_data_bidi_remote,
            cfg.local_initial_max_stream_data_uni,
            cfg.peer_initial_max_data,
            cfg.peer_initial_max_stream_data_bidi_local,
            cfg.peer_initial_max_stream_data_bidi_remote,
            cfg.peer_initial_max_stream_data_uni,
        };
        for (offsets) |v| {
            if (v > max_quic_offset) return error.OffsetOverflow;
        }
        const stream_limits = [_]u64{
            cfg.local_initial_max_streams_bidi,
            cfg.local_initial_max_streams_uni,
            cfg.peer_initial_max_streams_bidi,
            cfg.peer_initial_max_streams_uni,
        };
        for (stream_limits) |v| {
            if (v > max_streams_limit) return error.MaxStreamsOverflow;
        }
        assert(n >= 1 and n <= max_slots);
        assert(cfg.send_ranges_per_stream >= min_send_ranges_per_stream);
    }
};

/// Per-stream receive wrapper around `reassembly.Reassembler` plus credit & `STOP_SENDING` state.
pub const RecvSide = struct {
    rx: reassembly.Reassembler,
    window_size: u64,
    acked_max_stream_data: u64 = 0,
    send_max_stream_data: bool = false,
    stop_sending_code: ?u64 = null,
    stop_sending_pending: bool = false,
    stop_sending_acked: bool = false,

    pub fn init(
        storage: []u8,
        ranges: []RecvRange,
        initial_limit: u64,
    ) Error!RecvSide {
        assert(storage.len > 0 and ranges.len > 0);
        const rx = map_reassembly_err(reassembly.Reassembler.init(storage, ranges, .{
            .kind = .stream,
            .max_stream_offset = initial_limit,
        })) catch |err| return err;
        const win = @min(initial_limit, @as(u64, @intCast(storage.len)));
        assert(win <= storage.len);
        return .{
            .rx = rx,
            .window_size = win,
            .acked_max_stream_data = initial_limit,
        };
    }

    pub fn maybe_advance_window(self: *RecvSide) void {
        assert(self.window_size <= self.rx.buffer_capacity());
        if (self.rx.state() != .recv or self.window_size == 0) return;
        const target = @min(self.rx.read_offset() + self.window_size, max_quic_offset);
        const cur = self.rx.max_stream_offset();
        if (target <= cur) return;
        const threshold = @max(self.window_size / 2, 1);
        if (target - cur >= threshold) {
            self.rx.increase_limit(target) catch unreachable;
            self.send_max_stream_data = true;
        }
        assert(self.rx.max_stream_offset() <= max_quic_offset);
    }
};

/// Caller-allocatable fixed slot representing one active or free QUIC stream.
pub const StreamSlot = struct {
    active: bool = false,
    stream_id: u64 = 0,
    has_send: bool = false,
    has_recv: bool = false,
    tx: SendStream = undefined,
    rx: RecvSide = undefined,

    pub fn reapable(slot: *const StreamSlot) bool {
        assert(slot.active);
        assert(slot.has_send or slot.has_recv);
        if (slot.has_send) {
            const done = slot.tx.state == .data_recvd or slot.tx.state == .reset_recvd;
            if (!done or slot.tx.reset_pending) return false;
        }
        if (slot.has_recv) {
            const st = slot.rx.rx.state();
            const done = st == .data_read or st == .reset_read;
            if (!done or slot.rx.stop_sending_pending) return false;
        }
        return true;
    }
};

pub fn map_reassembly_err(res: anytype) Error!@typeInfo(@TypeOf(res)).error_union.payload {
    comptime assert(max_quic_offset == reassembly.max_quic_offset);
    comptime assert(max_stream_buffer_bytes == reassembly.max_buffer_bytes);
    return res catch |err| switch (err) {
        error.InvalidConfig => error.InvalidConfig,
        error.OffsetOverflow => error.OffsetOverflow,
        error.FlowControlLimit => error.FlowControlLimit,
        error.LimitDecrease => error.LimitDecrease,
        error.BufferFull => error.BufferFull,
        error.RangeTableFull => error.RangeTableFull,
        error.FinalSize => error.FinalSize,
        error.ConflictingData => error.ConflictingData,
        error.InvalidErrorCode => error.InvalidErrorCode,
        error.StreamReset => error.StreamReset,
        error.NotEnoughData => error.NotEnoughData,
        error.NotReset => error.NotReset,
        error.FinNotAllowed, error.ResetNotAllowed => unreachable,
    };
}
