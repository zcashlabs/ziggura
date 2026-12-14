//! Deterministic, zero-heap QUIC v1 stream multiplexer for native loopback transport.
//!
//! Reuses `src/quic/reassembly.zig` for inbound per-stream byte reassembly and
//! `src/quic/wire/frame.zig` / `src/quic/wire/varint.zig` for RFC 9000 frame wire encoding
//! and decoding. All storage (stream table, receive rings, receive ranges, send rings,
//! send range tables, and in-flight frame tracking) is caller-supplied and fixed-capacity.
//! Does not implement TLS, packet encryption, UDP sockets, or link-level loss timers.
//!
//! Protocol provenance & licenses:
//! - Stream IDs, opening roles, implicit creation, stream state machines, flow control,
//!   final-size immutability, and frame loss/retransmission semantics follow IETF RFC 9000
//!   ("QUIC: A UDP-Based Multiplexed and Secure Transport", May 2021; IETF Trust Legal
//!   Provisions / Simplified BSD License):
//!     * Stream types & IDs (RFC 9000 §2.1): bits 0 (initiator) and 1 (directionality)
//!     * Send & receive stream states (RFC 9000 §3.1, §3.2, §3.5)
//!     * Per-stream & connection flow control and `MAX_STREAMS` (RFC 9000 §4.1–§4.6)
//!     * Retransmission of frames & control limits on loss (RFC 9000 §13.3)
//!     * PTO probe selection & late-ACK idempotency (RFC 9002 §6.2.4)
//!     * Transport parameter stream limits `bidi_local` vs `bidi_remote` (RFC 9000 §18.2)
//!     * Stream & flow-control frame validation (RFC 9000 §19.4–§19.14)
//! - Clean-room Zig implementation for `zakura-zig`. Fail closed; atomic error handling.

const std = @import("std");
const assert = std.debug.assert;
const protocol = @import("protocol.zig");
const wire_frame = @import("../wire/frame.zig");
const slots = @import("slots.zig");
const RangeSet = @import("range_set.zig").RangeSet;
const SendStream = @import("send.zig").SendStream;
const Flight = @import("flight.zig").Flight;
const RecvSide = slots.RecvSide;
const closed_history_cap = protocol.closed_history_cap;

pub const Role = protocol.Role;
pub const RecvState = protocol.RecvState;
pub const RecvRange = protocol.RecvRange;
pub const ReadResult = protocol.ReadResult;
pub const Frame = protocol.Frame;
pub const max_quic_offset = protocol.max_quic_offset;
pub const max_streams_limit = protocol.max_streams_limit;
pub const max_slots = protocol.max_slots;
pub const max_in_flight = protocol.max_in_flight;
pub const max_stream_buffer_bytes = protocol.max_stream_buffer_bytes;
pub const min_send_ranges_per_stream = protocol.min_send_ranges_per_stream;
pub const Direction = protocol.Direction;
pub const SendState = protocol.SendState;
pub const ByteRange = protocol.ByteRange;
pub const InFlightKind = protocol.InFlightKind;
pub const InFlightFrame = protocol.InFlightFrame;
pub const EmittedFrame = protocol.EmittedFrame;
pub const StreamInfo = protocol.StreamInfo;
pub const Error = protocol.Error;
pub const Config = protocol.Config;
pub const stream_initiator = protocol.stream_initiator;
pub const stream_direction = protocol.stream_direction;
pub const stream_sequence = protocol.stream_sequence;
pub const make_stream_id = protocol.make_stream_id;
pub const is_local_initiated = protocol.is_local_initiated;
pub const can_send = protocol.can_send;
pub const can_recv = protocol.can_recv;
pub const is_stream_frame = protocol.is_stream_frame;
pub const Storage = slots.Storage;
pub const StreamSlot = slots.StreamSlot;

const ClosedRecord = struct {
    stream_id: u64 = 0,
    recv_final_size: ?u64 = null,
};

/// Bounded, zero-heap QUIC stream multiplexer backed exclusively by caller-owned `Storage`.
pub const StreamMux = struct {
    config: Config,
    streams: []StreamSlot,
    recv_bytes: []u8,
    recv_ranges: []RecvRange,
    send_bytes: []u8,
    send_ranges: []ByteRange,
    flight: Flight,
    active_count: u32 = 0,
    tx_cursor: u32 = 0,

    next_local_bidi_seq: u64 = 0,
    next_local_uni_seq: u64 = 0,
    next_peer_bidi_seq: u64 = 0,
    next_peer_uni_seq: u64 = 0,
    retired_peer_bidi: u64 = 0,
    retired_peer_uni: u64 = 0,

    local_max_streams_bidi: u64,
    local_max_streams_uni: u64,
    acked_local_max_streams_bidi: u64,
    acked_local_max_streams_uni: u64,
    peer_max_streams_bidi: u64,
    peer_max_streams_uni: u64,

    local_max_data: u64,
    acked_local_max_data: u64,
    peer_max_data: u64,
    conn_recv_highest: u64 = 0,
    conn_recv_consumed: u64 = 0,
    conn_sent_high: u64 = 0,
    retired_recv_highest: u64 = 0,
    retired_sent_high: u64 = 0,

    send_max_data: bool = false,
    send_max_streams_bidi: bool = false,
    send_max_streams_uni: bool = false,
    send_data_blocked: bool = false,
    last_conn_blocked_limit: ?u64 = null,
    acked_data_blocked_limit: ?u64 = null,
    send_streams_blocked_bidi: bool = false,
    send_streams_blocked_uni: bool = false,
    acked_streams_blocked_bidi_limit: ?u64 = null,
    acked_streams_blocked_uni_limit: ?u64 = null,
    peer_data_blocked_count: u32 = 0,

    closed_ring: [closed_history_cap]ClosedRecord = [_]ClosedRecord{.{}} ** closed_history_cap,
    closed_head: u32 = 0,
    closed_count: u32 = 0,

    const Self = @This();

    /// Initializes a QUIC stream multiplexer over caller-supplied fixed `storage`.
    pub fn init(storage: Storage, config: Config) Error!Self {
        try storage.validate(config);
        for (storage.streams) |*slot| slot.* = .{};

        const mux: Self = .{
            .config = config,
            .streams = storage.streams,
            .recv_bytes = storage.recv_bytes,
            .recv_ranges = storage.recv_ranges,
            .send_bytes = storage.send_bytes,
            .send_ranges = storage.send_ranges,
            .flight = .{ .frames = storage.in_flight },
            .local_max_streams_bidi = config.local_initial_max_streams_bidi,
            .local_max_streams_uni = config.local_initial_max_streams_uni,
            .acked_local_max_streams_bidi = config.local_initial_max_streams_bidi,
            .acked_local_max_streams_uni = config.local_initial_max_streams_uni,
            .peer_max_streams_bidi = config.peer_initial_max_streams_bidi,
            .peer_max_streams_uni = config.peer_initial_max_streams_uni,
            .local_max_data = config.local_initial_max_data,
            .acked_local_max_data = config.local_initial_max_data,
            .peer_max_data = config.peer_initial_max_data,
        };
        mux.assert_invariants();
        assert(mux.active_count == 0 and mux.flight.count == 0);
        assert(mux.local_max_data <= max_quic_offset);
        return mux;
    }

    /// Opens the next locally-initiated stream of direction `dir` (RFC 9000 §2.1, §4.6).
    pub fn open_stream(self: *Self, dir: Direction) Error!u64 {
        self.assert_invariants();
        const seq = if (dir == .bidi) self.next_local_bidi_seq else self.next_local_uni_seq;
        const limit = if (dir == .bidi) self.peer_max_streams_bidi else self.peer_max_streams_uni;
        if (seq >= limit) {
            if (dir == .bidi) {
                self.send_streams_blocked_bidi = true;
                self.acked_streams_blocked_bidi_limit = null;
            } else {
                self.send_streams_blocked_uni = true;
                self.acked_streams_blocked_uni_limit = null;
            }
            return error.StreamLimit;
        }
        const slot_idx = self.find_free_slot() orelse return error.StreamTableFull;
        const stream_id = try make_stream_id(self.config.role, dir, seq);
        try self.init_slot(slot_idx, stream_id);
        if (dir == .bidi) {
            self.next_local_bidi_seq += 1;
        } else {
            self.next_local_uni_seq += 1;
        }
        assert(is_local_initiated(self.config.role, stream_id));
        assert(stream_direction(stream_id) == dir);
        self.assert_invariants();
        return stream_id;
    }

    /// Buffers up to `data.len` outbound bytes on `stream_id`. Returns bytes accepted.
    pub fn write_stream(self: *Self, stream_id: u64, data: []const u8) Error!u32 {
        self.assert_invariants();
        const slot = try self.get_active_slot(stream_id);
        if (!slot.has_send) return error.StreamState;
        const n = try slot.tx.write(data);
        assert(n <= data.len);
        assert(slot.tx.buffered_bytes() <= self.config.send_buf_per_stream);
        self.assert_invariants();
        return n;
    }

    /// Marks the outbound half of `stream_id` finished (queues FIN after buffered bytes).
    pub fn finish_stream(self: *Self, stream_id: u64) Error!void {
        self.assert_invariants();
        const slot = try self.get_active_slot(stream_id);
        if (!slot.has_send) return error.StreamState;
        try slot.tx.finish();
        assert(slot.tx.fin_queued or slot.tx.state == .data_sent or slot.tx.state == .data_recvd);
        assert(slot.tx.state != .reset_sent);
        self.assert_invariants();
    }

    /// Aborts the outbound half of `stream_id`, queueing a `RESET_STREAM` frame.
    pub fn reset_stream(self: *Self, stream_id: u64, app_error_code: u64) Error!void {
        self.assert_invariants();
        const slot = try self.get_active_slot(stream_id);
        if (!slot.has_send) return error.StreamState;
        try slot.tx.reset(app_error_code);
        assert(slot.tx.state == .reset_sent);
        assert(slot.tx.reset_code.? == app_error_code);
        self.assert_invariants();
    }

    /// Requests the peer to stop transmitting on `stream_id`, queueing `STOP_SENDING`.
    pub fn stop_sending(self: *Self, stream_id: u64, app_error_code: u64) Error!void {
        self.assert_invariants();
        if (app_error_code > max_quic_offset) return error.InvalidErrorCode;
        const slot = try self.get_active_slot(stream_id);
        if (!slot.has_recv) return error.StreamState;
        switch (slot.rx.rx.state()) {
            .recv, .size_known => {
                slot.rx.stop_sending_code = app_error_code;
                slot.rx.stop_sending_pending = true;
                slot.rx.stop_sending_acked = false;
            },
            .data_recvd, .data_read => return error.StreamClosed,
            .reset_recvd, .reset_read => return error.StreamReset,
        }
        assert(slot.rx.stop_sending_pending);
        assert(slot.rx.stop_sending_code.? == app_error_code);
        self.assert_invariants();
    }

    /// Reads contiguous inbound bytes from `stream_id` and updates auto flow-control windows.
    pub fn read_stream(self: *Self, stream_id: u64, out: []u8) Error!ReadResult {
        self.assert_invariants();
        const slot = try self.get_active_slot(stream_id);
        if (!slot.has_recv) return error.StreamState;
        const res = slots.map_reassembly_err(slot.rx.rx.read(out)) catch |err| return err;
        assert(res.bytes <= out.len);
        if (res.bytes > 0) {
            self.conn_recv_consumed += res.bytes;
            if (self.config.auto_flow_control) {
                slot.rx.maybe_advance_window();
                self.maybe_advance_conn_window();
            }
        }
        assert(self.conn_recv_consumed <= self.conn_recv_highest);
        self.assert_invariants();
        return res;
    }

    /// Returns the largest zero-copy contiguous unread slice for `stream_id`.
    pub fn peek_stream(self: *const Self, stream_id: u64) Error![]const u8 {
        self.assert_invariants();
        const slot = try self.get_active_slot_const(stream_id);
        if (!slot.has_recv) return error.StreamState;
        if (slot.rx.rx.is_reset()) return error.StreamReset;
        const slice = slot.rx.rx.peek();
        assert(slice.len <= self.config.recv_buf_per_stream);
        assert(slice.len <= slot.rx.rx.available());
        return slice;
    }

    /// Consumes `count` contiguous unread bytes from `stream_id`, advancing flow-control windows.
    pub fn drop_stream(self: *Self, stream_id: u64, count: u32) Error!void {
        self.assert_invariants();
        const slot = try self.get_active_slot(stream_id);
        if (!slot.has_recv) return error.StreamState;
        try slots.map_reassembly_err(slot.rx.rx.drop(count));
        if (count > 0) {
            self.conn_recv_consumed += count;
            if (self.config.auto_flow_control) {
                slot.rx.maybe_advance_window();
                self.maybe_advance_conn_window();
            }
        }
        assert(self.conn_recv_consumed <= self.conn_recv_highest);
        assert(slot.rx.rx.buffered_bytes() <= self.config.recv_buf_per_stream);
        self.assert_invariants();
    }

    /// Acknowledges a peer `RESET_STREAM` (`reset_recvd` -> `reset_read`) and returns error code.
    pub fn ack_reset(self: *Self, stream_id: u64) Error!u64 {
        self.assert_invariants();
        const slot = try self.get_active_slot(stream_id);
        if (!slot.has_recv) return error.StreamState;
        const code = try slots.map_reassembly_err(slot.rx.rx.ack_reset());
        assert(code <= max_quic_offset);
        assert(slot.rx.rx.state() == .reset_read);
        self.assert_invariants();
        return code;
    }

    /// Returns the first active stream ID with readable bytes, unread FIN, or unacked peer reset.
    pub fn next_readable_stream(self: *const Self) ?u64 {
        assert(self.active_count <= self.streams.len);
        self.assert_invariants();
        for (self.streams) |*slot| {
            if (!slot.active or !slot.has_recv) continue;
            const st = slot.rx.rx.state();
            if (slot.rx.rx.available() > 0 or st == .data_recvd or st == .reset_recvd) {
                assert(slot.stream_id <= max_quic_offset);
                return slot.stream_id;
            }
        }
        return null;
    }

    /// Returns a diagnostic snapshot of active `stream_id`.
    pub fn stream_info(self: *const Self, stream_id: u64) Error!StreamInfo {
        self.assert_invariants();
        const slot = try self.get_active_slot_const(stream_id);
        const conn_rem = self.peer_max_data - self.conn_sent_high;
        const send_win: u64 = if (slot.has_send)
            @min(slot.tx.peer_max_data - slot.tx.sent_high, conn_rem)
        else
            0;
        assert(slot.stream_id == stream_id);
        assert(send_win <= conn_rem);
        return .{
            .stream_id = slot.stream_id,
            .send_state = if (slot.has_send) slot.tx.state else null,
            .recv_state = if (slot.has_recv) slot.rx.rx.state() else null,
            .readable_bytes = if (slot.has_recv) slot.rx.rx.available() else 0,
            .send_buffered_bytes = if (slot.has_send) slot.tx.buffered_bytes() else 0,
            .send_window_available = send_win,
            .recv_offset = if (slot.has_recv) slot.rx.rx.read_offset() else 0,
            .recv_limit = if (slot.has_recv) slot.rx.rx.max_stream_offset() else 0,
            .send_offset = if (slot.has_send) slot.tx.sent_high else 0,
            .send_acked_offset = if (slot.has_send) slot.tx.ack_offset else 0,
            .send_limit = if (slot.has_send) slot.tx.peer_max_data else 0,
            .stop_sending_error = if (slot.has_send) slot.tx.stop_sending_recvd else null,
            .reset_recv_error = if (slot.has_recv) slot.rx.rx.reset_code() else null,
        };
    }

    /// Reclaims all terminal streams whose send and receive halves are both complete,
    /// advancing peer `MAX_STREAMS` credit when `auto_flow_control` is enabled.
    pub fn reap_closed(self: *Self) u32 {
        self.assert_invariants();
        const before = self.active_count;
        var reaped: u32 = 0;
        for (self.streams) |*slot| {
            if (!slot.active or !slot.reapable()) continue;
            const recv_fs: ?u64 = if (slot.has_recv) slot.rx.rx.final_size() else null;
            if (slot.has_recv) self.retired_recv_highest += slot.rx.rx.highest_offset();
            if (slot.has_send) self.retired_sent_high += slot.tx.sent_high;
            self.record_closed(slot.stream_id, recv_fs);

            if (!is_local_initiated(self.config.role, slot.stream_id)) {
                if (stream_direction(slot.stream_id) == .bidi) {
                    self.retired_peer_bidi += 1;
                } else {
                    self.retired_peer_uni += 1;
                }
            }
            slot.* = .{};
            self.active_count -= 1;
            reaped += 1;
        }
        if (reaped > 0 and self.config.auto_flow_control) self.maybe_advance_stream_limits();
        assert(self.active_count + reaped == before);
        assert(reaped <= self.streams.len);
        self.assert_invariants();
        return reaped;
    }

    /// Manually advances the connection-level inbound `MAX_DATA` limit and queues `MAX_DATA`.
    pub fn grant_connection_data(self: *Self, new_max_data: u64) Error!void {
        self.assert_invariants();
        if (new_max_data > max_quic_offset) return error.OffsetOverflow;
        if (new_max_data < self.local_max_data) return error.LimitDecrease;
        if (new_max_data > self.local_max_data) {
            self.local_max_data = new_max_data;
            self.send_max_data = true;
        }
        assert(self.local_max_data == new_max_data);
        assert(self.local_max_data >= self.conn_recv_highest);
        self.assert_invariants();
    }

    /// Manually advances an active receive stream's `MAX_STREAM_DATA` limit.
    pub fn grant_stream_data(self: *Self, stream_id: u64, new_max_stream_data: u64) Error!void {
        self.assert_invariants();
        const slot = try self.get_active_slot(stream_id);
        if (!slot.has_recv) return error.StreamState;
        const old = slot.rx.rx.max_stream_offset();
        try slots.map_reassembly_err(slot.rx.rx.increase_limit(new_max_stream_data));
        if (new_max_stream_data > old and slot.rx.rx.state() == .recv) {
            slot.rx.send_max_stream_data = true;
        }
        assert(slot.rx.rx.max_stream_offset() == new_max_stream_data);
        assert(slot.rx.rx.max_stream_offset() >= old);
        self.assert_invariants();
    }

    /// Manually advances the peer-initiated `MAX_STREAMS` limit for direction `dir`.
    pub fn grant_streams(self: *Self, dir: Direction, new_max_streams: u64) Error!void {
        self.assert_invariants();
        if (new_max_streams > max_streams_limit) return error.MaxStreamsOverflow;
        if (dir == .bidi) {
            if (new_max_streams < self.local_max_streams_bidi) return error.LimitDecrease;
            if (new_max_streams > self.local_max_streams_bidi) {
                self.local_max_streams_bidi = new_max_streams;
                self.send_max_streams_bidi = true;
            }
            assert(self.local_max_streams_bidi == new_max_streams);
        } else {
            if (new_max_streams < self.local_max_streams_uni) return error.LimitDecrease;
            if (new_max_streams > self.local_max_streams_uni) {
                self.local_max_streams_uni = new_max_streams;
                self.send_max_streams_uni = true;
            }
            assert(self.local_max_streams_uni == new_max_streams);
        }
        self.assert_invariants();
    }

    /// Processes one inbound RFC 9000 stream or flow-control frame. Atomic on error.
    pub fn on_frame(self: *Self, frame: Frame) Error!void {
        self.assert_invariants();
        switch (frame) {
            .stream => |st| try self.handle_stream_frame(st),
            .reset_stream => |rs| try self.handle_reset_stream(rs),
            .stop_sending => |ss| try self.handle_stop_sending(ss),
            .max_data => |limit| try self.handle_max_data(limit),
            .max_stream_data => |sdl| try self.handle_max_stream_data(sdl),
            .max_streams => |sl| try self.handle_max_streams(sl),
            .data_blocked => |limit| try self.handle_data_blocked(limit),
            .stream_data_blocked => |sdl| try self.handle_stream_data_blocked(sdl),
            .streams_blocked => |sl| try self.handle_streams_blocked(sl),
            else => return error.NotStreamFrame,
        }
        assert(is_stream_frame(&frame));
        assert(self.active_count <= self.streams.len);
        self.assert_invariants();
    }

    /// Returns whether any stream data, FIN, reset, or flow-control frame is ready to send.
    pub fn has_pending_frames(self: *const Self) bool {
        assert(self.flight.count <= self.flight.frames.len);
        assert(self.conn_sent_high <= self.peer_max_data);
        self.assert_invariants();
        if (self.flight.count == self.flight.frames.len) return false;
        if (self.send_max_data or self.send_max_streams_bidi or self.send_max_streams_uni) {
            return true;
        }
        if (self.send_data_blocked or
            self.send_streams_blocked_bidi or
            self.send_streams_blocked_uni)
        {
            return true;
        }
        const conn_room = self.peer_max_data - self.conn_sent_high;
        const conn_can_block = self.last_conn_blocked_limit != self.peer_max_data;
        for (self.streams) |*slot| {
            if (!slot.active) continue;
            if (slot.has_send and slot.tx.has_pending(conn_room, conn_can_block)) {
                return true;
            }
            if (slot.has_recv and (slot.rx.send_max_stream_data or slot.rx.stop_sending_pending)) {
                return true;
            }
        }
        return false;
    }

    /// Encodes the next ready stream or flow-control frame into `out` and tracks it under
    /// `packet_number`. Returns `null` if nothing is sendable or `out` cannot fit the next frame.
    pub fn poll_frame(self: *Self, packet_number: u64, out: []u8) Error!?EmittedFrame {
        self.assert_invariants();
        if (packet_number > max_quic_offset) return error.OffsetOverflow;
        if (self.flight.count == self.flight.frames.len or out.len == 0) return null;

        if (try self.poll_control_frame(packet_number, out)) |em| {
            assert(em.bytes_written > 0 and em.bytes_written <= out.len);
            self.assert_invariants();
            return em;
        }
        if (try self.poll_blocked_frame(packet_number, out)) |em| {
            assert(em.bytes_written > 0 and em.bytes_written <= out.len);
            self.assert_invariants();
            return em;
        }
        const em = try self.poll_stream_data_frame(packet_number, out);
        if (em) |e| assert(e.bytes_written > 0 and e.bytes_written <= out.len);
        self.assert_invariants();
        return em;
    }

    /// Enqueues the oldest live outstanding retransmittable frame (STREAM data/FIN,
    /// RESET_STREAM, STOP_SENDING, or MAX_*/BLOCKED control frame) for PTO probing
    /// without removing original in-flight packet tracking (RFC 9002 §6.2.4).
    /// No-op if new/pending frames are already ready to send or no live frame is in flight.
    pub fn probe(self: *Self) void {
        self.assert_invariants();
        if (self.flight.count == 0 or self.flight.count == self.flight.frames.len) return;
        if (self.has_pending_frames()) return;

        var best_idx: ?u32 = null;
        var best_copies: u32 = std.math.maxInt(u32);
        var best_pn: u64 = std.math.maxInt(u64);
        var i: u32 = 0;
        while (i < self.flight.count) : (i += 1) {
            const entry = self.flight.frames[i];
            if (!self.is_entry_live(entry)) continue;
            const copies = self.flight.count_copies(entry, if (entry.kind == .stream_data)
                self.entry_first_unacked_byte(entry)
            else
                null);
            assert(copies >= 1);
            if (copies < best_copies or
                (copies == best_copies and entry.packet_number < best_pn))
            {
                best_idx = i;
                best_copies = copies;
                best_pn = entry.packet_number;
            }
        }
        if (best_idx) |idx| {
            self.enqueue_probe_entry(self.flight.frames[idx]);
            assert(self.has_pending_frames());
        }
        self.assert_invariants();
    }

    /// Retires all tracked frames carried in acknowledged `packet_number`.
    pub fn on_packet_acked(self: *Self, packet_number: u64) void {
        const before = self.flight.count;
        self.on_packet_range_acked(packet_number, packet_number);
        assert(self.flight.count <= before);
        assert(self.flight.count <= self.flight.frames.len);
    }

    /// Re-queues lost frames carried in lost `packet_number` per RFC 9000 §13.3.
    pub fn on_packet_lost(self: *Self, packet_number: u64) void {
        const before = self.flight.count;
        self.on_packet_range_lost(packet_number, packet_number);
        assert(self.flight.count <= before);
        assert(self.flight.count <= self.flight.frames.len);
    }

    /// Retires all tracked frames whose packet number lies in `[first_pn, last_pn]`.
    pub fn on_packet_range_acked(self: *Self, first_pn: u64, last_pn: u64) void {
        self.assert_invariants();
        if (first_pn > last_pn) return;
        const before = self.flight.count;
        var i: u32 = 0;
        while (self.flight.take(&i, first_pn, last_pn)) |entry| {
            self.apply_acked_entry(entry);
        }
        assert(self.flight.count <= before);
        assert(i == self.flight.count);
        self.assert_invariants();
    }

    /// Re-queues lost frames whose packet number lies in `[first_pn, last_pn]`.
    pub fn on_packet_range_lost(self: *Self, first_pn: u64, last_pn: u64) void {
        self.assert_invariants();
        if (first_pn > last_pn) return;
        const before = self.flight.count;
        var i: u32 = 0;
        while (self.flight.take(&i, first_pn, last_pn)) |entry| {
            self.apply_lost_entry(entry);
        }
        assert(self.flight.count <= before);
        assert(i == self.flight.count);
        self.assert_invariants();
    }

    pub fn active_stream_count(self: *const Self) u32 {
        assert(self.active_count <= self.streams.len);
        assert(self.flight.count <= self.flight.frames.len);
        return self.active_count;
    }

    pub fn in_flight_count(self: *const Self) u32 {
        assert(self.flight.count <= self.flight.frames.len);
        assert(self.active_count <= self.streams.len);
        return self.flight.count;
    }

    pub fn conn_send_window_remaining(self: *const Self) u64 {
        assert(self.conn_sent_high <= self.peer_max_data);
        assert(self.peer_max_data <= max_quic_offset);
        return self.peer_max_data - self.conn_sent_high;
    }

    pub fn conn_recv_window_remaining(self: *const Self) u64 {
        assert(self.conn_recv_highest <= self.local_max_data);
        assert(self.local_max_data <= max_quic_offset);
        return self.local_max_data - self.conn_recv_highest;
    }

    fn handle_stream_frame(self: *Self, st: wire_frame.StreamFrame) Error!void {
        if (st.stream_id > max_quic_offset) return error.InvalidStreamId;
        if (!can_recv(self.config.role, st.stream_id)) return error.StreamState;
        const end = std.math.add(u64, st.offset, st.data.len) catch return error.OffsetOverflow;
        if (end > max_quic_offset) return error.OffsetOverflow;

        const maybe_slot = try self.resolve_or_open_stream(st.stream_id);
        const slot = maybe_slot orelse {
            return self.check_closed_stream_data(st.stream_id, end, st.fin);
        };
        assert(slot.has_recv);

        const old_high = slot.rx.rx.highest_offset();
        const proj_high = @max(old_high, end);
        const proj_delta = proj_high - old_high;
        const next_conn = std.math.add(u64, self.conn_recv_highest, proj_delta) catch {
            return error.FlowControlLimit;
        };
        if (next_conn > self.local_max_data) return error.FlowControlLimit;

        _ = try slots.map_reassembly_err(slot.rx.rx.push(st.offset, st.data, st.fin));
        const actual_high = slot.rx.rx.highest_offset();
        assert(actual_high >= old_high);
        self.conn_recv_highest += actual_high - old_high;
        if (slot.rx.rx.state() != .recv) {
            slot.rx.send_max_stream_data = false;
            if (slot.rx.rx.state() == .data_recvd or slot.rx.rx.state() == .data_read) {
                slot.rx.stop_sending_pending = false;
            }
        }
    }

    fn handle_reset_stream(self: *Self, rs: wire_frame.ResetStreamFrame) Error!void {
        if (rs.stream_id > max_quic_offset) return error.InvalidStreamId;
        if (rs.app_error_code > max_quic_offset) return error.InvalidErrorCode;
        if (rs.final_size > max_quic_offset) return error.OffsetOverflow;
        if (!can_recv(self.config.role, rs.stream_id)) return error.StreamState;

        const maybe_slot = try self.resolve_or_open_stream(rs.stream_id);
        const slot = maybe_slot orelse {
            return self.check_closed_stream_reset(rs.stream_id, rs.final_size);
        };
        assert(slot.has_recv);

        const old_high = slot.rx.rx.highest_offset();
        const old_read = slot.rx.rx.read_offset();
        const was_terminal = slot.rx.rx.is_reset() or
            slot.rx.rx.state() == .data_recvd or
            slot.rx.rx.state() == .data_read;
        const proj_high = @max(old_high, rs.final_size);
        const proj_delta = proj_high - old_high;
        const next_conn = std.math.add(u64, self.conn_recv_highest, proj_delta) catch {
            return error.FlowControlLimit;
        };
        if (next_conn > self.local_max_data) return error.FlowControlLimit;

        try slots.map_reassembly_err(slot.rx.rx.reset(rs.final_size, rs.app_error_code));
        const actual_high = slot.rx.rx.highest_offset();
        assert(actual_high >= old_high);
        self.conn_recv_highest += actual_high - old_high;
        if (!was_terminal and slot.rx.rx.is_reset()) {
            assert(rs.final_size >= old_read);
            self.conn_recv_consumed += rs.final_size - old_read;
            slot.rx.send_max_stream_data = false;
            slot.rx.stop_sending_pending = false;
            if (self.config.auto_flow_control) self.maybe_advance_conn_window();
        }
    }

    fn handle_stop_sending(self: *Self, ss: wire_frame.StopSendingFrame) Error!void {
        if (ss.stream_id > max_quic_offset) return error.InvalidStreamId;
        if (ss.app_error_code > max_quic_offset) return error.InvalidErrorCode;
        if (!can_send(self.config.role, ss.stream_id)) return error.StreamState;

        const slot = (try self.resolve_or_open_stream(ss.stream_id)) orelse return;
        assert(slot.has_send);
        slot.tx.on_stop_sending(ss.app_error_code);
    }

    fn handle_max_data(self: *Self, limit: u64) Error!void {
        assert(self.peer_max_data <= max_quic_offset);
        if (limit > max_quic_offset) return error.OffsetOverflow;
        if (limit > self.peer_max_data) {
            self.peer_max_data = limit;
            self.send_data_blocked = false;
        }
        assert(self.peer_max_data <= max_quic_offset);
    }

    fn handle_max_stream_data(self: *Self, sdl: wire_frame.StreamDataLimit) Error!void {
        if (sdl.stream_id > max_quic_offset) return error.InvalidStreamId;
        if (sdl.limit > max_quic_offset) return error.OffsetOverflow;
        if (!can_send(self.config.role, sdl.stream_id)) return error.StreamState;

        const slot = (try self.resolve_or_open_stream(sdl.stream_id)) orelse return;
        assert(slot.has_send);
        slot.tx.on_max_stream_data(sdl.limit);
    }

    fn handle_max_streams(self: *Self, sl: wire_frame.StreamsLimit) Error!void {
        assert(self.peer_max_streams_bidi <= max_streams_limit);
        if (sl.limit > max_streams_limit) return error.MaxStreamsOverflow;
        if (sl.bidirectional) {
            if (sl.limit > self.peer_max_streams_bidi) {
                self.peer_max_streams_bidi = sl.limit;
                self.send_streams_blocked_bidi = false;
            }
        } else {
            if (sl.limit > self.peer_max_streams_uni) {
                self.peer_max_streams_uni = sl.limit;
                self.send_streams_blocked_uni = false;
            }
        }
        assert(self.peer_max_streams_uni <= max_streams_limit);
    }

    fn handle_data_blocked(self: *Self, limit: u64) Error!void {
        assert(self.local_max_data <= max_quic_offset);
        if (limit > max_quic_offset) return error.OffsetOverflow;
        self.peer_data_blocked_count +|= 1;
        if (self.local_max_data > limit) {
            self.acked_local_max_data = @min(self.acked_local_max_data, limit);
            self.send_max_data = true;
        }
        assert(self.local_max_data <= max_quic_offset);
    }

    fn handle_stream_data_blocked(self: *Self, sdl: wire_frame.StreamDataLimit) Error!void {
        if (sdl.stream_id > max_quic_offset) return error.InvalidStreamId;
        if (sdl.limit > max_quic_offset) return error.OffsetOverflow;
        if (!can_recv(self.config.role, sdl.stream_id)) return error.StreamState;

        const slot = (try self.resolve_or_open_stream(sdl.stream_id)) orelse return;
        assert(slot.has_recv);
        if (slot.rx.rx.state() == .recv and slot.rx.rx.max_stream_offset() > sdl.limit) {
            slot.rx.acked_max_stream_data = @min(slot.rx.acked_max_stream_data, sdl.limit);
            slot.rx.send_max_stream_data = true;
        }
    }

    fn handle_streams_blocked(self: *Self, sl: wire_frame.StreamsLimit) Error!void {
        assert(self.local_max_streams_bidi <= max_streams_limit);
        if (sl.limit > max_streams_limit) return error.MaxStreamsOverflow;
        if (sl.bidirectional) {
            if (self.local_max_streams_bidi > sl.limit) {
                self.acked_local_max_streams_bidi =
                    @min(self.acked_local_max_streams_bidi, sl.limit);
                self.send_max_streams_bidi = true;
            }
        } else {
            if (self.local_max_streams_uni > sl.limit) {
                self.acked_local_max_streams_uni =
                    @min(self.acked_local_max_streams_uni, sl.limit);
                self.send_max_streams_uni = true;
            }
        }
        assert(self.local_max_streams_uni <= max_streams_limit);
    }

    fn resolve_or_open_stream(self: *Self, stream_id: u64) Error!?*StreamSlot {
        assert(stream_id <= max_quic_offset);
        if (self.find_slot(stream_id)) |slot| return slot;

        const dir = stream_direction(stream_id);
        const seq = stream_sequence(stream_id);
        if (is_local_initiated(self.config.role, stream_id)) {
            const next_local = if (dir == .bidi)
                self.next_local_bidi_seq
            else
                self.next_local_uni_seq;
            if (seq >= next_local) return error.StreamState;
            return null; // Already closed and reaped.
        }

        const local_limit = if (dir == .bidi)
            self.local_max_streams_bidi
        else
            self.local_max_streams_uni;
        if (seq >= local_limit) return error.StreamLimit;

        const next_peer = if (dir == .bidi) self.next_peer_bidi_seq else self.next_peer_uni_seq;
        if (seq < next_peer) return null; // Already closed and reaped.

        // RFC 9000 §2.1: implicitly open all lower peer streams of the same type atomically.
        const to_open = seq + 1 - next_peer;
        const free_slots: u64 = self.streams.len - self.active_count;
        if (to_open > free_slots) return error.StreamTableFull;

        const peer_role: Role = if (self.config.role == .client) .server else .client;
        var cur = next_peer;
        var target_slot: ?*StreamSlot = null;
        while (cur <= seq) : (cur += 1) {
            const idx = self.find_free_slot().?;
            const id = make_stream_id(peer_role, dir, cur) catch unreachable;
            try self.init_slot(idx, id);
            if (cur == seq) target_slot = &self.streams[idx];
        }
        if (dir == .bidi) {
            self.next_peer_bidi_seq = seq + 1;
        } else {
            self.next_peer_uni_seq = seq + 1;
        }
        assert(target_slot != null);
        return target_slot;
    }

    fn init_slot(self: *Self, slot_idx: u32, stream_id: u64) Error!void {
        assert(slot_idx < self.streams.len);
        assert(!self.streams[slot_idx].active);

        const local = is_local_initiated(self.config.role, stream_id);
        const dir = stream_direction(stream_id);
        const send_ok = can_send(self.config.role, stream_id);
        const recv_ok = can_recv(self.config.role, stream_id);

        // RFC 9000 §18.2: bidi_local/bidi_remote are from the parameter sender's perspective.
        const send_limit: u64 = switch (dir) {
            .bidi => if (local)
                self.config.peer_initial_max_stream_data_bidi_remote
            else
                self.config.peer_initial_max_stream_data_bidi_local,
            .uni => self.config.peer_initial_max_stream_data_uni,
        };
        const recv_limit: u64 = switch (dir) {
            .bidi => if (local)
                self.config.local_initial_max_stream_data_bidi_local
            else
                self.config.local_initial_max_stream_data_bidi_remote,
            .uni => self.config.local_initial_max_stream_data_uni,
        };

        var slot: StreamSlot = .{
            .active = true,
            .stream_id = stream_id,
            .has_send = send_ok,
            .has_recv = recv_ok,
        };
        if (send_ok) {
            const sb_off: usize = @as(usize, slot_idx) * self.config.send_buf_per_stream;
            const sr_off: usize = @as(usize, slot_idx) * self.config.send_ranges_per_stream;
            slot.tx = SendStream.init(
                self.send_bytes[sb_off .. sb_off + self.config.send_buf_per_stream],
                self.send_ranges[sr_off .. sr_off + self.config.send_ranges_per_stream],
                send_limit,
            );
        }
        if (recv_ok) {
            const rb_off: usize = @as(usize, slot_idx) * self.config.recv_buf_per_stream;
            const rr_off: usize = @as(usize, slot_idx) * self.config.recv_ranges_per_stream;
            slot.rx = try RecvSide.init(
                self.recv_bytes[rb_off .. rb_off + self.config.recv_buf_per_stream],
                self.recv_ranges[rr_off .. rr_off + self.config.recv_ranges_per_stream],
                recv_limit,
            );
        }
        self.streams[slot_idx] = slot;
        self.active_count += 1;
    }

    fn poll_control_frame(self: *Self, pn: u64, out: []u8) Error!?EmittedFrame {
        assert(self.flight.count < self.flight.frames.len);
        assert(out.len > 0);
        for (self.streams) |*slot| {
            if (!slot.active) continue;
            if (slot.has_send and slot.tx.reset_pending) {
                const fs = slot.tx.reset_final_size.?;
                const frame: Frame = .{ .reset_stream = .{
                    .stream_id = slot.stream_id,
                    .app_error_code = slot.tx.reset_code.?,
                    .final_size = fs,
                } };
                if (try self.emit_ctrl(pn, out, &frame, .reset_stream, slot.stream_id, fs)) |em| {
                    slot.tx.reset_pending = false;
                    return em;
                }
            }
            if (slot.has_recv and slot.rx.stop_sending_pending) {
                const code = slot.rx.stop_sending_code.?;
                const frame: Frame = .{ .stop_sending = .{
                    .stream_id = slot.stream_id,
                    .app_error_code = code,
                } };
                if (try self.emit_ctrl(pn, out, &frame, .stop_sending, slot.stream_id, code)) |em| {
                    slot.rx.stop_sending_pending = false;
                    return em;
                }
            }
        }
        return self.poll_credit_frame(pn, out);
    }

    fn poll_credit_frame(self: *Self, pn: u64, out: []u8) Error!?EmittedFrame {
        assert(self.flight.count < self.flight.frames.len);
        assert(out.len > 0);
        if (self.send_max_data) {
            const f: Frame = .{ .max_data = self.local_max_data };
            if (try self.emit_ctrl(pn, out, &f, .max_data, 0, self.local_max_data)) |em| {
                self.send_max_data = false;
                return em;
            }
        }
        if (self.send_max_streams_bidi) {
            const lim = self.local_max_streams_bidi;
            const f: Frame = .{ .max_streams = .{ .bidirectional = true, .limit = lim } };
            if (try self.emit_ctrl(pn, out, &f, .max_streams_bidi, 0, lim)) |em| {
                self.send_max_streams_bidi = false;
                return em;
            }
        }
        if (self.send_max_streams_uni) {
            const lim = self.local_max_streams_uni;
            const f: Frame = .{ .max_streams = .{ .bidirectional = false, .limit = lim } };
            if (try self.emit_ctrl(pn, out, &f, .max_streams_uni, 0, lim)) |em| {
                self.send_max_streams_uni = false;
                return em;
            }
        }
        for (self.streams) |*slot| {
            if (!slot.active or !slot.has_recv or !slot.rx.send_max_stream_data) continue;
            const lim = slot.rx.rx.max_stream_offset();
            const f: Frame = .{ .max_stream_data = .{ .stream_id = slot.stream_id, .limit = lim } };
            if (try self.emit_ctrl(pn, out, &f, .max_stream_data, slot.stream_id, lim)) |em| {
                slot.rx.send_max_stream_data = false;
                return em;
            }
        }
        return null;
    }

    fn poll_blocked_frame(self: *Self, pn: u64, out: []u8) Error!?EmittedFrame {
        assert(self.flight.count < self.flight.frames.len);
        assert(out.len > 0);
        if (self.send_data_blocked) {
            const f: Frame = .{ .data_blocked = self.peer_max_data };
            if (try self.emit_ctrl(pn, out, &f, .data_blocked, 0, self.peer_max_data)) |em| {
                self.send_data_blocked = false;
                return em;
            }
        }
        if (self.send_streams_blocked_bidi) {
            const lim = self.peer_max_streams_bidi;
            const f: Frame = .{ .streams_blocked = .{ .bidirectional = true, .limit = lim } };
            if (try self.emit_ctrl(pn, out, &f, .streams_blocked_bidi, 0, lim)) |em| {
                self.send_streams_blocked_bidi = false;
                return em;
            }
        }
        if (self.send_streams_blocked_uni) {
            const lim = self.peer_max_streams_uni;
            const f: Frame = .{ .streams_blocked = .{ .bidirectional = false, .limit = lim } };
            if (try self.emit_ctrl(pn, out, &f, .streams_blocked_uni, 0, lim)) |em| {
                self.send_streams_blocked_uni = false;
                return em;
            }
        }
        for (self.streams) |*slot| {
            if (!slot.active or !slot.has_send or !slot.tx.send_stream_data_blocked) continue;
            const lim = slot.tx.peer_max_data;
            const f: Frame = .{
                .stream_data_blocked = .{ .stream_id = slot.stream_id, .limit = lim },
            };
            if (try self.emit_ctrl(pn, out, &f, .stream_data_blocked, slot.stream_id, lim)) |em| {
                slot.tx.send_stream_data_blocked = false;
                return em;
            }
        }
        return null;
    }

    fn poll_stream_data_frame(self: *Self, pn: u64, out: []u8) Error!?EmittedFrame {
        assert(self.flight.count < self.flight.frames.len);
        const total: u32 = @intCast(self.streams.len);
        assert(total > 0);
        const start_idx = self.tx_cursor % total;

        var step: u32 = 0;
        while (step < total) : (step += 1) {
            const idx = (start_idx + step) % total;
            const slot = &self.streams[idx];
            if (!slot.active or !slot.has_send) continue;
            if (try self.try_emit_stream_slice(slot, pn, out)) |em| {
                self.tx_cursor = (idx + 1) % total;
                return em;
            }
        }
        // Emit any newly triggered DATA_BLOCKED or STREAM_DATA_BLOCKED immediately if it fits.
        return self.poll_blocked_frame(pn, out);
    }

    fn try_emit_stream_slice(
        self: *Self,
        slot: *StreamSlot,
        pn: u64,
        out: []u8,
    ) Error!?EmittedFrame {
        const tx = &slot.tx;
        if (tx.state == .reset_sent or tx.state == .reset_recvd or tx.state == .data_recvd) {
            return null;
        }
        // 1. Retransmit lost ranges first (does not consume new flow-control credit).
        if (tx.retransmit.count > 0) {
            const head = tx.retransmit.items[0];
            const max_data = protocol.max_stream_payload_len(
                slot.stream_id,
                head.start,
                out.len,
            ) orelse return null;
            if (max_data == 0) return null;
            const want: u32 = @intCast(@min(head.end - head.start, @as(u64, max_data)));
            const seg = tx.peek_ring_segment(head.start, want);
            const seg_len: u32 = @intCast(seg.len);
            const popped = tx.retransmit.pop_front(seg_len).?;
            assert(popped.start == head.start and popped.end - popped.start == seg_len);
            const fin = tx.fin_retransmit and popped.end == tx.write_offset;
            if (fin) tx.fin_retransmit = false;
            return try self.emit_stream_bytes(pn, out, slot.stream_id, popped.start, seg, fin);
        }
        // 2. Retransmit standalone lost FIN if no lost bytes remain.
        if (tx.fin_retransmit) {
            _ = protocol.max_stream_payload_len(slot.stream_id, tx.write_offset, out.len) orelse {
                return null;
            };
            tx.fin_retransmit = false;
            return try self.emit_stream_bytes(pn, out, slot.stream_id, tx.write_offset, "", true);
        }
        return self.try_emit_fresh_stream_slice(slot, pn, out);
    }

    fn try_emit_fresh_stream_slice(
        self: *Self,
        slot: *StreamSlot,
        pn: u64,
        out: []u8,
    ) Error!?EmittedFrame {
        const tx = &slot.tx;
        assert(tx.sent_high <= tx.write_offset);
        assert(self.conn_sent_high <= self.peer_max_data);

        const unsent = tx.write_offset - tx.sent_high;
        if (unsent > 0) {
            const stream_room = tx.peer_max_data - tx.sent_high;
            const conn_room = self.peer_max_data - self.conn_sent_high;
            if (stream_room == 0) {
                if (tx.last_blocked_limit != tx.peer_max_data) {
                    tx.last_blocked_limit = tx.peer_max_data;
                    tx.send_stream_data_blocked = true;
                }
                return null;
            }
            if (conn_room == 0) {
                if (self.last_conn_blocked_limit != self.peer_max_data) {
                    self.last_conn_blocked_limit = self.peer_max_data;
                    self.send_data_blocked = true;
                }
                return null;
            }
            const max_data = protocol.max_stream_payload_len(
                slot.stream_id,
                tx.sent_high,
                out.len,
            ) orelse return null;
            if (max_data == 0) return null;
            const cap_u64 = @min(@min(unsent, stream_room), @min(conn_room, @as(u64, max_data)));
            const seg = tx.peek_ring_segment(tx.sent_high, @intCast(cap_u64));
            const seg_len: u32 = @intCast(seg.len);
            const off = tx.sent_high;
            tx.sent_high += seg_len;
            self.conn_sent_high += seg_len;
            const fin = tx.fin_queued and !tx.fin_sent and tx.sent_high == tx.write_offset;
            if (fin) {
                tx.fin_sent = true;
                tx.state = .data_sent;
            } else if (tx.state == .ready) {
                tx.state = .send;
            }
            return try self.emit_stream_bytes(pn, out, slot.stream_id, off, seg, fin);
        }
        // 3. Standalone fresh FIN (zero bytes remaining; requires 0 flow-control credit).
        if (tx.fin_queued and !tx.fin_sent) {
            _ = protocol.max_stream_payload_len(slot.stream_id, tx.write_offset, out.len) orelse {
                return null;
            };
            tx.fin_sent = true;
            tx.state = .data_sent;
            return try self.emit_stream_bytes(pn, out, slot.stream_id, tx.write_offset, "", true);
        }
        return null;
    }

    fn emit_stream_bytes(
        self: *Self,
        pn: u64,
        out: []u8,
        stream_id: u64,
        offset: u64,
        data: []const u8,
        fin: bool,
    ) Error!EmittedFrame {
        assert(self.flight.count < self.flight.frames.len);
        const frame: Frame = .{ .stream = .{
            .stream_id = stream_id,
            .offset = offset,
            .fin = fin,
            .has_length = true,
            .data = data,
        } };
        const wire = wire_frame.encode_frame(out, &frame, .application) catch {
            return error.WireError;
        };
        const len_u32: u32 = @intCast(data.len);
        self.flight.track(.{
            .packet_number = pn,
            .stream_id = stream_id,
            .offset = offset,
            .len = len_u32,
            .fin = fin,
            .kind = .stream_data,
        });
        assert(wire.len > 0 and wire.len <= out.len);
        return .{
            .kind = .stream_data,
            .stream_id = stream_id,
            .offset = offset,
            .data_len = len_u32,
            .fin = fin,
            .bytes_written = @intCast(wire.len),
        };
    }

    fn emit_ctrl(
        self: *Self,
        pn: u64,
        out: []u8,
        frame: *const Frame,
        kind: InFlightKind,
        stream_id: u64,
        value: u64,
    ) Error!?EmittedFrame {
        assert(self.flight.count < self.flight.frames.len);
        assert(kind != .stream_data);
        const wire = wire_frame.encode_frame(out, frame, .application) catch |err| switch (err) {
            error.BufferTooSmall => return null,
            else => return error.WireError,
        };
        self.flight.track(.{
            .packet_number = pn,
            .stream_id = stream_id,
            .offset = value,
            .len = 0,
            .fin = false,
            .kind = kind,
        });
        return .{
            .kind = kind,
            .stream_id = stream_id,
            .offset = value,
            .data_len = 0,
            .fin = false,
            .bytes_written = @intCast(wire.len),
        };
    }

    fn apply_acked_entry(self: *Self, entry: InFlightFrame) void {
        assert(entry.packet_number <= max_quic_offset);
        assert(self.flight.count <= self.flight.frames.len);
        switch (entry.kind) {
            .stream_data => {
                if (self.find_slot(entry.stream_id)) |slot| {
                    if (slot.has_send) {
                        slot.tx.on_range_acked(entry.offset, entry.offset + entry.len, entry.fin);
                    }
                }
            },
            .reset_stream => {
                if (self.find_slot(entry.stream_id)) |slot| {
                    if (slot.has_send and slot.tx.state == .reset_sent) {
                        slot.tx.state = .reset_recvd;
                        slot.tx.reset_pending = false;
                    }
                }
            },
            .stop_sending => {
                if (self.find_slot(entry.stream_id)) |slot| {
                    if (slot.has_recv) {
                        slot.rx.stop_sending_acked = true;
                        slot.rx.stop_sending_pending = false;
                    }
                }
            },
            .max_data => {
                if (entry.offset > self.acked_local_max_data) {
                    self.acked_local_max_data = @min(entry.offset, self.local_max_data);
                }
                if (self.acked_local_max_data >= self.local_max_data) self.send_max_data = false;
            },
            .max_stream_data => {
                if (self.find_slot(entry.stream_id)) |slot| {
                    if (slot.has_recv) {
                        const lim = slot.rx.rx.max_stream_offset();
                        if (entry.offset > slot.rx.acked_max_stream_data) {
                            slot.rx.acked_max_stream_data = @min(entry.offset, lim);
                        }
                        if (slot.rx.acked_max_stream_data >= lim) {
                            slot.rx.send_max_stream_data = false;
                        }
                    }
                }
            },
            .max_streams_bidi => {
                if (entry.offset > self.acked_local_max_streams_bidi) {
                    self.acked_local_max_streams_bidi =
                        @min(entry.offset, self.local_max_streams_bidi);
                }
                if (self.acked_local_max_streams_bidi >= self.local_max_streams_bidi) {
                    self.send_max_streams_bidi = false;
                }
            },
            .max_streams_uni => {
                if (entry.offset > self.acked_local_max_streams_uni) {
                    self.acked_local_max_streams_uni =
                        @min(entry.offset, self.local_max_streams_uni);
                }
                if (self.acked_local_max_streams_uni >= self.local_max_streams_uni) {
                    self.send_max_streams_uni = false;
                }
            },
            else => self.apply_acked_blocked_entry(entry),
        }
    }

    fn apply_acked_blocked_entry(self: *Self, entry: InFlightFrame) void {
        assert(entry.packet_number <= max_quic_offset);
        assert(self.flight.count <= self.flight.frames.len);
        switch (entry.kind) {
            .data_blocked => {
                if (entry.offset == self.peer_max_data) {
                    self.acked_data_blocked_limit = entry.offset;
                    self.send_data_blocked = false;
                }
            },
            .stream_data_blocked => {
                if (self.find_slot(entry.stream_id)) |slot| {
                    if (slot.has_send and entry.offset == slot.tx.peer_max_data) {
                        slot.tx.acked_blocked_limit = entry.offset;
                        slot.tx.send_stream_data_blocked = false;
                    }
                }
            },
            .streams_blocked_bidi => {
                if (entry.offset == self.peer_max_streams_bidi) {
                    self.acked_streams_blocked_bidi_limit = entry.offset;
                    self.send_streams_blocked_bidi = false;
                }
            },
            .streams_blocked_uni => {
                if (entry.offset == self.peer_max_streams_uni) {
                    self.acked_streams_blocked_uni_limit = entry.offset;
                    self.send_streams_blocked_uni = false;
                }
            },
            else => unreachable,
        }
    }

    fn apply_lost_entry(self: *Self, entry: InFlightFrame) void {
        assert(entry.packet_number <= max_quic_offset);
        assert(self.flight.count <= self.flight.frames.len);
        // RFC 9000 §13.3: retransmit only non-obsolete, unacked data with no live copy in flight.
        if (entry.kind == .stream_data) {
            self.apply_lost_stream_entry(entry);
            return;
        }
        if (!self.is_entry_live(entry)) return;
        if (self.flight.has_control(entry)) return;
        self.requeue_ctrl_entry(entry);
    }

    fn apply_lost_stream_entry(self: *Self, entry: InFlightFrame) void {
        assert(entry.kind == .stream_data);
        const slot = self.find_slot(entry.stream_id) orelse return;
        if (!slot.has_send) return;
        const tx = &slot.tx;
        if (tx.state == .reset_sent or tx.state == .reset_recvd or tx.state == .data_recvd) {
            return;
        }
        if (entry.fin and tx.fin_sent and !tx.fin_acked) {
            if (!self.flight.has_fin(entry.stream_id)) tx.fin_retransmit = true;
        }
        if (entry.len > 0) {
            const clamped_end = @min(entry.offset + entry.len, tx.sent_high);
            const s = @max(entry.offset, tx.ack_offset);
            if (s < clamped_end) {
                if (!self.flight.overlaps(entry.stream_id, s, clamped_end)) {
                    tx.retransmit.insert_subtracting(s, clamped_end, &tx.acked);
                } else {
                    var rem_buf: [64]ByteRange = undefined;
                    var rem = RangeSet.init(&rem_buf);
                    rem.insert_subtracting(s, clamped_end, &tx.acked);
                    self.flight.subtract(entry.stream_id, &rem);
                    var i: u32 = 0;
                    while (i < rem.count) : (i += 1) {
                        tx.retransmit.insert_or_coalesce(rem.items[i].start, rem.items[i].end);
                    }
                }
            }
        }
        assert(tx.retransmit.count <= tx.retransmit.items.len);
        tx.assert_invariants();
    }

    fn enqueue_probe_entry(self: *Self, entry: InFlightFrame) void {
        assert(self.is_entry_live(entry));
        assert(self.flight.count < self.flight.frames.len);
        if (entry.kind == .stream_data) {
            const slot = self.find_slot(entry.stream_id).?;
            assert(slot.has_send);
            slot.tx.on_range_lost(entry.offset, entry.offset + entry.len, entry.fin);
            return;
        }
        self.requeue_ctrl_entry(entry);
    }

    fn requeue_ctrl_entry(self: *Self, entry: InFlightFrame) void {
        assert(entry.kind != .stream_data);
        assert(entry.packet_number <= max_quic_offset);
        switch (entry.kind) {
            .reset_stream => self.find_slot(entry.stream_id).?.tx.reset_pending = true,
            .stop_sending => self.find_slot(entry.stream_id).?.rx.stop_sending_pending = true,
            .max_data => self.send_max_data = true,
            .max_stream_data => self.find_slot(entry.stream_id).?.rx.send_max_stream_data = true,
            .max_streams_bidi => self.send_max_streams_bidi = true,
            .max_streams_uni => self.send_max_streams_uni = true,
            .data_blocked => self.send_data_blocked = true,
            .stream_data_blocked => {
                self.find_slot(entry.stream_id).?.tx.send_stream_data_blocked = true;
            },
            .streams_blocked_bidi => self.send_streams_blocked_bidi = true,
            .streams_blocked_uni => self.send_streams_blocked_uni = true,
            .stream_data => unreachable,
        }
    }

    fn is_entry_live(self: *const Self, entry: InFlightFrame) bool {
        assert(entry.packet_number <= max_quic_offset);
        assert(self.flight.count <= self.flight.frames.len);
        if (entry.kind == .stream_data) {
            const slot = self.find_slot_const(entry.stream_id) orelse return false;
            if (!slot.has_send) return false;
            const tx = &slot.tx;
            if (tx.state == .reset_sent or tx.state == .reset_recvd or tx.state == .data_recvd) {
                return false;
            }
            if (entry.fin and tx.fin_sent and !tx.fin_acked) return true;
            return self.entry_first_unacked_byte(entry) != null;
        }
        return self.is_ctrl_entry_live(entry);
    }

    fn is_ctrl_entry_live(self: *const Self, entry: InFlightFrame) bool {
        assert(entry.kind != .stream_data);
        assert(entry.packet_number <= max_quic_offset);
        return switch (entry.kind) {
            .reset_stream => blk: {
                const slot = self.find_slot_const(entry.stream_id) orelse break :blk false;
                break :blk slot.has_send and slot.tx.state == .reset_sent;
            },
            .stop_sending => blk: {
                const slot = self.find_slot_const(entry.stream_id) orelse break :blk false;
                if (!slot.has_recv or slot.rx.stop_sending_acked) break :blk false;
                const st = slot.rx.rx.state();
                break :blk st == .recv or st == .size_known;
            },
            .max_data => entry.offset == self.local_max_data and
                entry.offset > self.acked_local_max_data,
            .max_stream_data => blk: {
                const slot = self.find_slot_const(entry.stream_id) orelse break :blk false;
                if (!slot.has_recv or slot.rx.rx.state() != .recv) break :blk false;
                const lim = slot.rx.rx.max_stream_offset();
                break :blk entry.offset == lim and entry.offset > slot.rx.acked_max_stream_data;
            },
            .max_streams_bidi => entry.offset == self.local_max_streams_bidi and
                entry.offset > self.acked_local_max_streams_bidi,
            .max_streams_uni => entry.offset == self.local_max_streams_uni and
                entry.offset > self.acked_local_max_streams_uni,
            .data_blocked => entry.offset == self.peer_max_data and
                self.conn_sent_high == self.peer_max_data and
                self.acked_data_blocked_limit != entry.offset,
            .stream_data_blocked => blk: {
                const slot = self.find_slot_const(entry.stream_id) orelse break :blk false;
                if (!slot.has_send) break :blk false;
                const tx = &slot.tx;
                if (tx.state == .reset_sent or
                    tx.state == .reset_recvd or
                    tx.state == .data_recvd)
                {
                    break :blk false;
                }
                break :blk entry.offset == tx.peer_max_data and
                    tx.sent_high == tx.peer_max_data and
                    tx.write_offset > tx.sent_high and
                    tx.acked_blocked_limit != entry.offset;
            },
            .streams_blocked_bidi => entry.offset == self.peer_max_streams_bidi and
                self.next_local_bidi_seq >= self.peer_max_streams_bidi and
                self.acked_streams_blocked_bidi_limit != entry.offset,
            .streams_blocked_uni => entry.offset == self.peer_max_streams_uni and
                self.next_local_uni_seq >= self.peer_max_streams_uni and
                self.acked_streams_blocked_uni_limit != entry.offset,
            .stream_data => unreachable,
        };
    }

    fn entry_first_unacked_byte(self: *const Self, entry: InFlightFrame) ?u64 {
        assert(entry.kind == .stream_data);
        assert(self.flight.count <= self.flight.frames.len);
        if (entry.len == 0) return null;
        const slot = self.find_slot_const(entry.stream_id) orelse return null;
        if (!slot.has_send) return null;
        const tx = &slot.tx;
        const clamped_end = @min(entry.offset + entry.len, tx.sent_high);
        const s = @max(entry.offset, tx.ack_offset);
        if (s >= clamped_end) return null;
        return tx.acked.first_uncovered(s, clamped_end);
    }

    fn maybe_advance_conn_window(self: *Self) void {
        assert(self.conn_recv_consumed <= self.conn_recv_highest);
        const win = self.config.local_initial_max_data;
        if (win == 0) return;
        const target = @min(self.conn_recv_consumed + win, max_quic_offset);
        if (target <= self.local_max_data) return;
        const threshold = @max(win / 2, 1);
        if (target - self.local_max_data >= threshold) {
            self.local_max_data = target;
            self.send_max_data = true;
        }
        assert(self.local_max_data <= max_quic_offset);
    }

    fn maybe_advance_stream_limits(self: *Self) void {
        assert(self.local_max_streams_bidi <= max_streams_limit);
        const target_bidi = @min(
            self.config.local_initial_max_streams_bidi + self.retired_peer_bidi,
            max_streams_limit,
        );
        if (target_bidi > self.local_max_streams_bidi) {
            self.local_max_streams_bidi = target_bidi;
            self.send_max_streams_bidi = true;
        }
        const target_uni = @min(
            self.config.local_initial_max_streams_uni + self.retired_peer_uni,
            max_streams_limit,
        );
        if (target_uni > self.local_max_streams_uni) {
            self.local_max_streams_uni = target_uni;
            self.send_max_streams_uni = true;
        }
        assert(self.local_max_streams_uni <= max_streams_limit);
    }

    fn record_closed(self: *Self, stream_id: u64, recv_final_size: ?u64) void {
        assert(self.closed_head < closed_history_cap);
        assert(self.closed_count <= closed_history_cap);
        self.closed_ring[self.closed_head] = .{
            .stream_id = stream_id,
            .recv_final_size = recv_final_size,
        };
        self.closed_head = (self.closed_head + 1) % closed_history_cap;
        if (self.closed_count < closed_history_cap) self.closed_count += 1;
    }

    fn find_closed_final_size(self: *const Self, stream_id: u64) ?u64 {
        assert(self.closed_count <= closed_history_cap);
        assert(stream_id <= max_quic_offset);
        var i: u32 = 0;
        while (i < self.closed_count) : (i += 1) {
            if (self.closed_ring[i].stream_id == stream_id) {
                return self.closed_ring[i].recv_final_size;
            }
        }
        return null;
    }

    fn check_closed_stream_data(self: *const Self, stream_id: u64, end: u64, fin: bool) Error!void {
        assert(end <= max_quic_offset);
        assert(stream_id <= max_quic_offset);
        if (self.find_closed_final_size(stream_id)) |fs| {
            if (end > fs) return error.FinalSize;
            if (fin and end != fs) return error.FinalSize;
        }
    }

    fn check_closed_stream_reset(self: *const Self, stream_id: u64, final_size: u64) Error!void {
        assert(final_size <= max_quic_offset);
        assert(stream_id <= max_quic_offset);
        if (self.find_closed_final_size(stream_id)) |fs| {
            if (final_size != fs) return error.FinalSize;
        }
    }

    fn find_slot(self: *Self, stream_id: u64) ?*StreamSlot {
        assert(self.active_count <= self.streams.len);
        assert(stream_id <= max_quic_offset);
        for (self.streams) |*slot| {
            if (slot.active and slot.stream_id == stream_id) return slot;
        }
        return null;
    }

    fn find_slot_const(self: *const Self, stream_id: u64) ?*const StreamSlot {
        assert(self.active_count <= self.streams.len);
        assert(stream_id <= max_quic_offset);
        for (self.streams) |*slot| {
            if (slot.active and slot.stream_id == stream_id) return slot;
        }
        return null;
    }

    fn get_active_slot(self: *Self, stream_id: u64) Error!*StreamSlot {
        assert(self.active_count <= self.streams.len);
        if (stream_id > max_quic_offset) return error.InvalidStreamId;
        const slot = self.find_slot(stream_id) orelse return error.StreamNotFound;
        assert(slot.active);
        return slot;
    }

    fn get_active_slot_const(self: *const Self, stream_id: u64) Error!*const StreamSlot {
        assert(self.active_count <= self.streams.len);
        if (stream_id > max_quic_offset) return error.InvalidStreamId;
        const slot = self.find_slot_const(stream_id) orelse return error.StreamNotFound;
        assert(slot.active);
        return slot;
    }

    fn find_free_slot(self: *const Self) ?u32 {
        assert(self.active_count <= self.streams.len);
        for (self.streams, 0..) |*slot, i| {
            if (!slot.active) {
                assert(i < self.streams.len);
                return @intCast(i);
            }
        }
        return null;
    }

    fn assert_invariants(self: *const Self) void {
        assert(self.streams.len >= 1 and self.streams.len <= max_slots);
        assert(self.flight.frames.len >= 1 and self.flight.frames.len <= max_in_flight);
        assert(self.flight.count <= self.flight.frames.len);
        assert(self.active_count <= self.streams.len);
        assert(self.conn_recv_consumed <= self.conn_recv_highest);
        assert(self.conn_recv_highest <= self.local_max_data);
        assert(self.local_max_data <= max_quic_offset);
        assert(self.acked_local_max_data <= self.local_max_data);
        assert(self.conn_sent_high <= self.peer_max_data);
        assert(self.peer_max_data <= max_quic_offset);
        assert(self.local_max_streams_bidi <= max_streams_limit);
        assert(self.local_max_streams_uni <= max_streams_limit);
        assert(self.acked_local_max_streams_bidi <= self.local_max_streams_bidi);
        assert(self.acked_local_max_streams_uni <= self.local_max_streams_uni);
        assert(self.peer_max_streams_bidi <= max_streams_limit);
        assert(self.peer_max_streams_uni <= max_streams_limit);

        var counted: u32 = 0;
        var sum_rx = self.retired_recv_highest;
        var sum_tx = self.retired_sent_high;
        for (self.streams) |*slot| {
            if (!slot.active) continue;
            counted += 1;
            if (slot.has_recv) {
                assert(slot.rx.acked_max_stream_data <= slot.rx.rx.max_stream_offset());
                sum_rx += slot.rx.rx.highest_offset();
            }
            if (slot.has_send) sum_tx += slot.tx.sent_high;
        }
        assert(counted == self.active_count);
        assert(sum_rx == self.conn_recv_highest);
        assert(sum_tx == self.conn_sent_high);
    }
};

test {
    _ = @import("flow_test.zig");
    _ = @import("chaos_test.zig");
    _ = @import("probe_test.zig");
}
