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
const reassembly = @import("reassembly.zig");
const wire_frame = @import("wire/frame.zig");
const varint = @import("wire/varint.zig");
const quic_params = @import("params.zig");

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
const closed_history_cap: u32 = 64;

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

/// Caller-supplied fixed-capacity backing buffers for one `StreamMux`.
pub const Storage = struct {
    streams: []StreamSlot,
    recv_bytes: []u8,
    recv_ranges: []RecvRange,
    send_bytes: []u8,
    send_ranges: []ByteRange,
    in_flight: []InFlightFrame,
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

/// Fixed-capacity sorted, disjoint, coalesced set of half-open `[start, end)` byte ranges.
const RangeSet = struct {
    items: []ByteRange,
    count: u32 = 0,

    fn init(items: []ByteRange) RangeSet {
        assert(items.len >= 2);
        assert(items.len <= reassembly.max_ranges);
        return .{ .items = items, .count = 0 };
    }

    fn clear(self: *RangeSet) void {
        assert(self.count <= self.items.len);
        self.count = 0;
        assert(self.count == 0);
    }

    fn pop_head(self: *RangeSet) void {
        assert(self.count > 0);
        const rem = self.count - 1;
        if (rem > 0) {
            std.mem.copyForwards(ByteRange, self.items[0..rem], self.items[1..self.count]);
        }
        self.count = rem;
        assert(self.count <= self.items.len);
    }

    /// Inserts `[start, end)` merging overlapping/adjacent ranges. Returns `false` only if full
    /// and the new interval does not touch any existing range.
    fn insert_merge(self: *RangeSet, start: u64, end: u64) bool {
        assert(start < end);
        assert(self.count <= self.items.len);

        var first: u32 = 0;
        while (first < self.count and self.items[first].end < start) : (first += 1) {}
        var after: u32 = first;
        while (after < self.count and self.items[after].start <= end) : (after += 1) {}

        const merged = after - first;
        if (merged == 0 and self.count == self.items.len) return false;

        const lo = if (merged > 0) @min(start, self.items[first].start) else start;
        const hi = if (merged > 0) @max(end, self.items[after - 1].end) else end;
        const tail = self.count - after;

        if (merged == 0) {
            const dst = self.items[first + 1 .. first + 1 + tail];
            const src = self.items[first .. first + tail];
            std.mem.copyBackwards(ByteRange, dst, src);
            self.count += 1;
        } else if (merged > 1) {
            const dst = self.items[first + 1 .. first + 1 + tail];
            const src = self.items[after .. after + tail];
            std.mem.copyForwards(ByteRange, dst, src);
            self.count -= merged - 1;
        }
        self.items[first] = .{ .start = lo, .end = hi };
        self.assert_invariants();
        return true;
    }

    /// Merges the two adjacent ranges separated by the smallest gap, freeing 1 slot.
    fn merge_smallest_gap(self: *RangeSet) void {
        assert(self.count >= 2);
        var best: u32 = 0;
        var best_gap: u64 = self.items[1].start - self.items[0].end;
        var i: u32 = 1;
        while (i + 1 < self.count) : (i += 1) {
            const gap = self.items[i + 1].start - self.items[i].end;
            if (gap < best_gap) {
                best_gap = gap;
                best = i;
            }
        }
        self.items[best].end = self.items[best + 1].end;
        const tail = self.count - (best + 2);
        if (tail > 0) {
            const dst = self.items[best + 1 .. best + 1 + tail];
            const src = self.items[best + 2 .. best + 2 + tail];
            std.mem.copyForwards(ByteRange, dst, src);
        }
        self.count -= 1;
        assert(self.count >= 1);
        self.assert_invariants();
    }

    /// Losslessly inserts `[start, end)`, coalescing the smallest gap first if full.
    fn insert_or_coalesce(self: *RangeSet, start: u64, end: u64) void {
        assert(start < end);
        assert(self.items.len >= 2);
        if (self.insert_merge(start, end)) return;
        self.merge_smallest_gap();
        const ok = self.insert_merge(start, end);
        assert(ok);
    }

    /// Removes `[start, end)` from the set. If splitting an interior range would exceed capacity,
    /// leaves that range intact (safe for retransmit sets where duplicate sends are idempotent).
    fn remove_range(self: *RangeSet, start: u64, end: u64) void {
        assert(start <= end);
        assert(self.count <= self.items.len);
        if (start == end or self.count == 0) return;

        var i: u32 = 0;
        while (i < self.count) {
            const cur = self.items[i];
            if (cur.end <= start) {
                i += 1;
                continue;
            }
            if (cur.start >= end) break;
            if (start <= cur.start and end >= cur.end) {
                const tail = self.count - (i + 1);
                if (tail > 0) {
                    std.mem.copyForwards(
                        ByteRange,
                        self.items[i .. i + tail],
                        self.items[i + 1 .. i + 1 + tail],
                    );
                }
                self.count -= 1;
            } else if (start <= cur.start) {
                self.items[i].start = end;
                i += 1;
            } else if (end >= cur.end) {
                self.items[i].end = start;
                i += 1;
            } else {
                if (self.count == self.items.len) return;
                const tail = self.count - (i + 1);
                std.mem.copyBackwards(
                    ByteRange,
                    self.items[i + 2 .. i + 2 + tail],
                    self.items[i + 1 .. i + 1 + tail],
                );
                self.items[i].end = start;
                self.items[i + 1] = .{ .start = end, .end = cur.end };
                self.count += 1;
                break;
            }
        }
        self.assert_invariants();
    }

    /// Inserts every sub-interval of `[start, end)` not covered by `exclude`.
    fn insert_subtracting(self: *RangeSet, start: u64, end: u64, exclude: *const RangeSet) void {
        assert(start < end);
        assert(exclude.count <= exclude.items.len);
        var cur = start;
        var i: u32 = 0;
        while (i < exclude.count and cur < end) : (i += 1) {
            const ex = exclude.items[i];
            if (ex.end <= cur) continue;
            if (ex.start >= end) break;
            if (ex.start > cur) self.insert_or_coalesce(cur, ex.start);
            cur = @max(cur, ex.end);
        }
        if (cur < end) self.insert_or_coalesce(cur, end);
    }

    /// Pops up to `max_len` bytes from the lowest-offset range in the set.
    fn pop_front(self: *RangeSet, max_len: u32) ?ByteRange {
        assert(max_len > 0);
        if (self.count == 0) return null;
        const head = self.items[0];
        const take: u64 = @min(head.end - head.start, @as(u64, max_len));
        const out: ByteRange = .{ .start = head.start, .end = head.start + take };
        if (out.end == head.end) {
            self.pop_head();
        } else {
            self.items[0].start = out.end;
        }
        assert(out.start < out.end);
        return out;
    }

    /// Returns the lowest offset in `[start, end)` not covered by `self`, or `null` if all covered.
    fn first_uncovered(self: *const RangeSet, start: u64, end: u64) ?u64 {
        assert(start < end);
        assert(self.count <= self.items.len);
        var cur = start;
        var i: u32 = 0;
        while (i < self.count and cur < end) : (i += 1) {
            const r = self.items[i];
            if (r.end <= cur) continue;
            if (r.start > cur) return cur;
            cur = @max(cur, r.end);
        }
        return if (cur < end) cur else null;
    }

    fn assert_invariants(self: *const RangeSet) void {
        assert(self.count <= self.items.len);
        var i: u32 = 0;
        while (i < self.count) : (i += 1) {
            assert(self.items[i].start < self.items[i].end);
            if (i > 0) assert(self.items[i - 1].end < self.items[i].start);
        }
    }
};

/// Per-stream send buffer, range tracker, and RFC 9000 §3.1 send state machine.
const SendStream = struct {
    storage: []u8,
    acked: RangeSet,
    retransmit: RangeSet,
    state: SendState = .ready,
    ack_offset: u64 = 0,
    sent_high: u64 = 0,
    write_offset: u64 = 0,
    peer_max_data: u64 = 0,
    fin_queued: bool = false,
    fin_sent: bool = false,
    fin_acked: bool = false,
    fin_retransmit: bool = false,
    reset_pending: bool = false,
    reset_code: ?u64 = null,
    reset_final_size: ?u64 = null,
    stop_sending_recvd: ?u64 = null,
    send_stream_data_blocked: bool = false,
    last_blocked_limit: ?u64 = null,
    acked_blocked_limit: ?u64 = null,

    fn init(storage: []u8, range_pool: []ByteRange, initial_peer_limit: u64) SendStream {
        assert(storage.len > 0 and storage.len <= max_stream_buffer_bytes);
        assert(range_pool.len >= min_send_ranges_per_stream);
        const half: u32 = @intCast(range_pool.len / 2);
        const s: SendStream = .{
            .storage = storage,
            .acked = RangeSet.init(range_pool[0..half]),
            .retransmit = RangeSet.init(range_pool[half .. half * 2]),
            .peer_max_data = initial_peer_limit,
        };
        s.assert_invariants();
        return s;
    }

    fn buffered_bytes(self: *const SendStream) u32 {
        assert(self.write_offset >= self.ack_offset);
        const diff = self.write_offset - self.ack_offset;
        assert(diff <= self.storage.len);
        return @intCast(diff);
    }

    fn write(self: *SendStream, data: []const u8) Error!u32 {
        self.assert_invariants();
        if (self.state == .reset_sent or self.state == .reset_recvd) return error.StreamReset;
        if (self.fin_queued or self.state == .data_sent or self.state == .data_recvd) {
            return error.StreamClosed;
        }
        const cap: u32 = @intCast(self.storage.len);
        const used = self.buffered_bytes();
        const free = cap - used;
        const max_off_room = max_quic_offset - self.write_offset;
        const want: u32 = @intCast(@min(data.len, @as(usize, cap)));
        const count: u32 = @intCast(@min(@as(u64, @min(want, free)), max_off_room));
        assert(count <= free and count <= data.len);
        if (count > 0) {
            self.ring_write(self.write_offset, data[0..count]);
            self.write_offset += count;
            if (self.state == .ready) self.state = .send;
        }
        assert(self.write_offset <= max_quic_offset);
        self.assert_invariants();
        return count;
    }

    fn finish(self: *SendStream) Error!void {
        self.assert_invariants();
        if (self.state == .reset_sent or self.state == .reset_recvd) return error.StreamReset;
        if (self.fin_queued or self.state == .data_sent or self.state == .data_recvd) return;
        self.fin_queued = true;
        if (self.state == .ready) self.state = .send;
        assert(self.fin_queued);
        assert(self.state == .send);
        self.assert_invariants();
    }

    fn reset(self: *SendStream, app_error_code: u64) Error!void {
        self.assert_invariants();
        if (app_error_code > max_quic_offset) return error.InvalidErrorCode;
        if (self.state == .data_recvd) return error.StreamClosed;
        if (self.state == .reset_sent or self.state == .reset_recvd) return error.StreamReset;
        self.abort_with_reset(app_error_code);
        assert(self.state == .reset_sent);
        assert(self.reset_pending);
        self.assert_invariants();
    }

    fn abort_with_reset(self: *SendStream, app_error_code: u64) void {
        assert(app_error_code <= max_quic_offset);
        assert(self.state != .data_recvd);
        // RFC 9000 §3.1/§19.4: final_size is the highest offset already transmitted.
        self.write_offset = self.sent_high;
        self.ack_offset = self.sent_high;
        self.acked.clear();
        self.retransmit.clear();
        self.fin_retransmit = false;
        self.send_stream_data_blocked = false;
        self.reset_code = app_error_code;
        self.reset_final_size = self.sent_high;
        self.reset_pending = true;
        self.state = .reset_sent;
    }

    fn on_stop_sending(self: *SendStream, app_error_code: u64) void {
        assert(app_error_code <= max_quic_offset);
        if (self.stop_sending_recvd == null) self.stop_sending_recvd = app_error_code;
        switch (self.state) {
            .ready, .send, .data_sent => self.abort_with_reset(app_error_code),
            .data_recvd, .reset_sent, .reset_recvd => {},
        }
        assert(self.stop_sending_recvd != null);
        self.assert_invariants();
    }

    fn on_max_stream_data(self: *SendStream, limit: u64) void {
        assert(limit <= max_quic_offset);
        if (limit > self.peer_max_data) {
            self.peer_max_data = limit;
            self.send_stream_data_blocked = false;
        }
        assert(self.peer_max_data >= self.sent_high);
        self.assert_invariants();
    }

    fn on_range_acked(self: *SendStream, start: u64, end: u64, fin: bool) void {
        assert(start <= end);
        self.assert_invariants();
        if (self.state == .reset_sent or self.state == .reset_recvd) return;
        if (fin and self.fin_sent) {
            self.fin_acked = true;
            self.fin_retransmit = false;
        }
        if (start < end) {
            const clamped_end = @min(end, self.sent_high);
            if (clamped_end > self.ack_offset) {
                const s = @max(start, self.ack_offset);
                if (s < clamped_end) {
                    self.retransmit.remove_range(s, clamped_end);
                    if (s == self.ack_offset) {
                        self.ack_offset = clamped_end;
                        self.drain_contiguous_acked();
                    } else if (!self.acked.insert_merge(s, clamped_end)) {
                        self.retransmit.insert_or_coalesce(s, clamped_end);
                    }
                    if (self.ack_offset > 0) self.retransmit.remove_range(0, self.ack_offset);
                }
            }
        }
        if (self.fin_acked and self.ack_offset == self.write_offset) {
            self.state = .data_recvd;
            self.retransmit.clear();
            self.acked.clear();
        }
        assert(self.ack_offset <= self.sent_high);
        self.assert_invariants();
    }

    fn on_range_lost(self: *SendStream, start: u64, end: u64, fin: bool) void {
        assert(start <= end);
        self.assert_invariants();
        if (self.state == .reset_sent or self.state == .reset_recvd or self.state == .data_recvd) {
            return;
        }
        if (fin and self.fin_sent and !self.fin_acked) {
            self.fin_retransmit = true;
        }
        if (start < end) {
            const clamped_end = @min(end, self.sent_high);
            const s = @max(start, self.ack_offset);
            if (s < clamped_end) {
                self.retransmit.insert_subtracting(s, clamped_end, &self.acked);
            }
        }
        assert(self.retransmit.count <= self.retransmit.items.len);
        self.assert_invariants();
    }

    fn drain_contiguous_acked(self: *SendStream) void {
        assert(self.ack_offset <= self.sent_high);
        while (self.acked.count > 0 and self.acked.items[0].start <= self.ack_offset) {
            if (self.acked.items[0].end > self.ack_offset) {
                self.ack_offset = self.acked.items[0].end;
            }
            self.acked.pop_head();
        }
        assert(self.ack_offset <= self.sent_high);
    }

    fn ring_write(self: *SendStream, logical_start: u64, bytes: []const u8) void {
        const cap: u32 = @intCast(self.storage.len);
        assert(bytes.len <= cap);
        assert(logical_start >= self.ack_offset);
        const start: u32 = @intCast(logical_start % cap);
        const len: u32 = @intCast(bytes.len);
        const first: u32 = @min(len, cap - start);
        @memcpy(self.storage[start .. start + first], bytes[0..first]);
        if (len > first) @memcpy(self.storage[0 .. len - first], bytes[first..len]);
    }

    /// Returns the largest zero-copy non-wrapping slice of `[logical_start .. logical_start+want)`.
    fn peek_ring_segment(self: *const SendStream, logical_start: u64, want: u32) []const u8 {
        assert(logical_start >= self.ack_offset);
        assert(logical_start + want <= self.write_offset);
        if (want == 0) return &.{};
        const cap: u32 = @intCast(self.storage.len);
        const start: u32 = @intCast(logical_start % cap);
        const len: u32 = @min(want, cap - start);
        assert(len > 0 and start + len <= cap);
        return self.storage[start .. start + len];
    }

    fn assert_invariants(self: *const SendStream) void {
        assert(self.storage.len > 0 and self.storage.len <= max_stream_buffer_bytes);
        assert(self.ack_offset <= self.sent_high);
        assert(self.sent_high <= self.write_offset);
        assert(self.write_offset <= max_quic_offset);
        assert(self.write_offset - self.ack_offset <= self.storage.len);
        assert(self.sent_high <= self.peer_max_data);
        self.acked.assert_invariants();
        self.retransmit.assert_invariants();
        if (self.acked.count > 0) {
            assert(self.acked.items[0].start > self.ack_offset);
            assert(self.acked.items[self.acked.count - 1].end <= self.sent_high);
        }
        if (self.retransmit.count > 0) {
            assert(self.retransmit.items[0].start >= self.ack_offset);
            assert(self.retransmit.items[self.retransmit.count - 1].end <= self.sent_high);
        }
    }
};

/// Per-stream receive wrapper around `reassembly.Reassembler` plus credit & `STOP_SENDING` state.
const RecvSide = struct {
    rx: reassembly.Reassembler,
    window_size: u64,
    acked_max_stream_data: u64 = 0,
    send_max_stream_data: bool = false,
    stop_sending_code: ?u64 = null,
    stop_sending_pending: bool = false,
    stop_sending_acked: bool = false,

    fn init(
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

    fn maybe_advance_window(self: *RecvSide) void {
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
};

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
    in_flight: []InFlightFrame,
    in_flight_len: u32 = 0,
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
        try validate_storage_and_config(storage, config);
        for (storage.streams) |*slot| slot.* = .{};

        const mux: Self = .{
            .config = config,
            .streams = storage.streams,
            .recv_bytes = storage.recv_bytes,
            .recv_ranges = storage.recv_ranges,
            .send_bytes = storage.send_bytes,
            .send_ranges = storage.send_ranges,
            .in_flight = storage.in_flight,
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
        assert(mux.active_count == 0 and mux.in_flight_len == 0);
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
        const res = map_reassembly_err(slot.rx.rx.read(out)) catch |err| return err;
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
        try map_reassembly_err(slot.rx.rx.drop(count));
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
        const code = try map_reassembly_err(slot.rx.rx.ack_reset());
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
            if (!slot.active or !is_slot_reapable(slot)) continue;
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
        try map_reassembly_err(slot.rx.rx.increase_limit(new_max_stream_data));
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
        assert(self.in_flight_len <= self.in_flight.len);
        assert(self.conn_sent_high <= self.peer_max_data);
        self.assert_invariants();
        if (self.in_flight_len == self.in_flight.len) return false;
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
            if (slot.has_send and slot_has_pending_tx(&slot.tx, conn_room, conn_can_block)) {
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
        if (self.in_flight_len == self.in_flight.len or out.len == 0) return null;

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
        if (self.in_flight_len == 0 or self.in_flight_len == self.in_flight.len) return;
        if (self.has_pending_frames()) return;

        var best_idx: ?u32 = null;
        var best_copies: u32 = std.math.maxInt(u32);
        var best_pn: u64 = std.math.maxInt(u64);
        var i: u32 = 0;
        while (i < self.in_flight_len) : (i += 1) {
            const entry = self.in_flight[i];
            if (!self.is_entry_live(entry)) continue;
            const copies = self.count_covering_copies(entry);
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
            self.enqueue_probe_entry(self.in_flight[idx]);
            assert(self.has_pending_frames());
        }
        self.assert_invariants();
    }

    /// Retires all tracked frames carried in acknowledged `packet_number`.
    pub fn on_packet_acked(self: *Self, packet_number: u64) void {
        const before = self.in_flight_len;
        self.on_packet_range_acked(packet_number, packet_number);
        assert(self.in_flight_len <= before);
        assert(self.in_flight_len <= self.in_flight.len);
    }

    /// Re-queues lost frames carried in lost `packet_number` per RFC 9000 §13.3.
    pub fn on_packet_lost(self: *Self, packet_number: u64) void {
        const before = self.in_flight_len;
        self.on_packet_range_lost(packet_number, packet_number);
        assert(self.in_flight_len <= before);
        assert(self.in_flight_len <= self.in_flight.len);
    }

    /// Retires all tracked frames whose packet number lies in `[first_pn, last_pn]`.
    pub fn on_packet_range_acked(self: *Self, first_pn: u64, last_pn: u64) void {
        self.assert_invariants();
        if (first_pn > last_pn) return;
        const before = self.in_flight_len;
        var i: u32 = 0;
        while (i < self.in_flight_len) {
            const pn = self.in_flight[i].packet_number;
            if (pn >= first_pn and pn <= last_pn) {
                const entry = self.in_flight[i];
                self.in_flight_len -= 1;
                self.in_flight[i] = self.in_flight[self.in_flight_len];
                self.apply_acked_entry(entry);
            } else {
                i += 1;
            }
        }
        assert(self.in_flight_len <= before);
        assert(i == self.in_flight_len);
        self.assert_invariants();
    }

    /// Re-queues lost frames whose packet number lies in `[first_pn, last_pn]`.
    pub fn on_packet_range_lost(self: *Self, first_pn: u64, last_pn: u64) void {
        self.assert_invariants();
        if (first_pn > last_pn) return;
        const before = self.in_flight_len;
        var i: u32 = 0;
        while (i < self.in_flight_len) {
            const pn = self.in_flight[i].packet_number;
            if (pn >= first_pn and pn <= last_pn) {
                const entry = self.in_flight[i];
                self.in_flight_len -= 1;
                self.in_flight[i] = self.in_flight[self.in_flight_len];
                self.apply_lost_entry(entry);
            } else {
                i += 1;
            }
        }
        assert(self.in_flight_len <= before);
        assert(i == self.in_flight_len);
        self.assert_invariants();
    }

    pub fn active_stream_count(self: *const Self) u32 {
        assert(self.active_count <= self.streams.len);
        assert(self.in_flight_len <= self.in_flight.len);
        return self.active_count;
    }

    pub fn in_flight_count(self: *const Self) u32 {
        assert(self.in_flight_len <= self.in_flight.len);
        assert(self.active_count <= self.streams.len);
        return self.in_flight_len;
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

        _ = try map_reassembly_err(slot.rx.rx.push(st.offset, st.data, st.fin));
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

        try map_reassembly_err(slot.rx.rx.reset(rs.final_size, rs.app_error_code));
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
        assert(self.in_flight_len < self.in_flight.len);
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
        assert(self.in_flight_len < self.in_flight.len);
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
        assert(self.in_flight_len < self.in_flight.len);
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
        assert(self.in_flight_len < self.in_flight.len);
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
            const max_data = max_stream_payload_len(slot.stream_id, head.start, out.len) orelse {
                return null;
            };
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
            _ = max_stream_payload_len(slot.stream_id, tx.write_offset, out.len) orelse {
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
            const max_data = max_stream_payload_len(slot.stream_id, tx.sent_high, out.len) orelse {
                return null;
            };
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
            _ = max_stream_payload_len(slot.stream_id, tx.write_offset, out.len) orelse {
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
        assert(self.in_flight_len < self.in_flight.len);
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
        self.in_flight[self.in_flight_len] = .{
            .packet_number = pn,
            .stream_id = stream_id,
            .offset = offset,
            .len = len_u32,
            .fin = fin,
            .kind = .stream_data,
        };
        self.in_flight_len += 1;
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
        assert(self.in_flight_len < self.in_flight.len);
        assert(kind != .stream_data);
        const wire = wire_frame.encode_frame(out, frame, .application) catch |err| switch (err) {
            error.BufferTooSmall => return null,
            else => return error.WireError,
        };
        self.in_flight[self.in_flight_len] = .{
            .packet_number = pn,
            .stream_id = stream_id,
            .offset = value,
            .len = 0,
            .fin = false,
            .kind = kind,
        };
        self.in_flight_len += 1;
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
        assert(self.in_flight_len <= self.in_flight.len);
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
        assert(self.in_flight_len <= self.in_flight.len);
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
        assert(self.in_flight_len <= self.in_flight.len);
        // RFC 9000 §13.3: retransmit only non-obsolete, unacked data with no live copy in flight.
        if (entry.kind == .stream_data) {
            self.apply_lost_stream_entry(entry);
            return;
        }
        if (!self.is_entry_live(entry)) return;
        if (self.has_other_in_flight_ctrl(entry)) return;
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
            if (!self.has_other_in_flight_fin(entry.stream_id)) tx.fin_retransmit = true;
        }
        if (entry.len > 0) {
            const clamped_end = @min(entry.offset + entry.len, tx.sent_high);
            const s = @max(entry.offset, tx.ack_offset);
            if (s < clamped_end) {
                if (!self.has_other_in_flight_stream(entry.stream_id, s, clamped_end)) {
                    tx.retransmit.insert_subtracting(s, clamped_end, &tx.acked);
                } else {
                    var rem_buf: [64]ByteRange = undefined;
                    var rem = RangeSet.init(&rem_buf);
                    rem.insert_subtracting(s, clamped_end, &tx.acked);
                    self.subtract_in_flight_stream(entry.stream_id, &rem);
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
        assert(self.in_flight_len < self.in_flight.len);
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
        assert(self.in_flight_len <= self.in_flight.len);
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
        assert(self.in_flight_len <= self.in_flight.len);
        if (entry.len == 0) return null;
        const slot = self.find_slot_const(entry.stream_id) orelse return null;
        if (!slot.has_send) return null;
        const tx = &slot.tx;
        const clamped_end = @min(entry.offset + entry.len, tx.sent_high);
        const s = @max(entry.offset, tx.ack_offset);
        if (s >= clamped_end) return null;
        return tx.acked.first_uncovered(s, clamped_end);
    }

    fn count_covering_copies(self: *const Self, entry: InFlightFrame) u32 {
        assert(self.in_flight_len <= self.in_flight.len);
        var count: u32 = 0;
        if (entry.kind == .stream_data) {
            const target_byte = self.entry_first_unacked_byte(entry);
            for (self.in_flight[0..self.in_flight_len]) |other| {
                if (other.kind != .stream_data or other.stream_id != entry.stream_id) continue;
                if (target_byte) |b| {
                    if (other.offset <= b and other.offset + other.len > b) count += 1;
                } else if (other.fin) {
                    count += 1;
                }
            }
            assert(count <= self.in_flight_len);
            return count;
        }
        for (self.in_flight[0..self.in_flight_len]) |other| {
            if (ctrl_entry_matches(other, entry)) count += 1;
        }
        assert(count <= self.in_flight_len);
        return count;
    }

    fn has_other_in_flight_fin(self: *const Self, stream_id: u64) bool {
        assert(self.in_flight_len <= self.in_flight.len);
        assert(stream_id <= max_quic_offset);
        for (self.in_flight[0..self.in_flight_len]) |other| {
            if (other.kind == .stream_data and other.stream_id == stream_id and other.fin) {
                return true;
            }
        }
        return false;
    }

    fn has_other_in_flight_stream(
        self: *const Self,
        stream_id: u64,
        start: u64,
        end: u64,
    ) bool {
        assert(start < end);
        assert(self.in_flight_len <= self.in_flight.len);
        for (self.in_flight[0..self.in_flight_len]) |other| {
            if (other.kind != .stream_data or other.stream_id != stream_id or other.len == 0) {
                continue;
            }
            if (other.offset < end and other.offset + other.len > start) return true;
        }
        return false;
    }

    fn subtract_in_flight_stream(self: *const Self, stream_id: u64, rem: *RangeSet) void {
        assert(self.in_flight_len <= self.in_flight.len);
        assert(stream_id <= max_quic_offset);
        for (self.in_flight[0..self.in_flight_len]) |other| {
            if (rem.count == 0) break;
            if (other.kind != .stream_data or other.stream_id != stream_id or other.len == 0) {
                continue;
            }
            rem.remove_range(other.offset, other.offset + other.len);
        }
    }

    fn has_other_in_flight_ctrl(self: *const Self, entry: InFlightFrame) bool {
        assert(entry.kind != .stream_data);
        assert(self.in_flight_len <= self.in_flight.len);
        for (self.in_flight[0..self.in_flight_len]) |other| {
            if (ctrl_entry_matches(other, entry)) return true;
        }
        return false;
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
        assert(self.in_flight.len >= 1 and self.in_flight.len <= max_in_flight);
        assert(self.in_flight_len <= self.in_flight.len);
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

fn ctrl_entry_matches(a: InFlightFrame, b: InFlightFrame) bool {
    assert(b.kind != .stream_data);
    assert(b.packet_number <= max_quic_offset);
    if (a.kind != b.kind) return false;
    return switch (b.kind) {
        .reset_stream, .stop_sending => a.stream_id == b.stream_id,
        .max_data,
        .max_streams_bidi,
        .max_streams_uni,
        .data_blocked,
        .streams_blocked_bidi,
        .streams_blocked_uni,
        => a.offset == b.offset,
        .max_stream_data, .stream_data_blocked => a.stream_id == b.stream_id and
            a.offset == b.offset,
        .stream_data => unreachable,
    };
}

fn validate_storage_and_config(storage: Storage, cfg: Config) Error!void {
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

fn is_slot_reapable(slot: *const StreamSlot) bool {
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

fn slot_has_pending_tx(tx: *const SendStream, conn_room: u64, conn_can_block: bool) bool {
    assert(tx.sent_high <= tx.write_offset);
    assert(tx.sent_high <= tx.peer_max_data);
    if (tx.reset_pending or tx.send_stream_data_blocked) return true;
    if (tx.state == .reset_sent or tx.state == .reset_recvd or tx.state == .data_recvd) {
        return false;
    }
    if (tx.retransmit.count > 0 or tx.fin_retransmit) return true;
    if (tx.write_offset > tx.sent_high) {
        if (tx.peer_max_data == tx.sent_high) return tx.last_blocked_limit != tx.peer_max_data;
        if (conn_room == 0) return conn_can_block;
        return true;
    }
    return tx.fin_queued and !tx.fin_sent;
}

/// Computes exact maximum payload bytes for a `STREAM` frame (`has_length = true`) fitting
/// inside `budget` bytes, accounting for QUIC varint length-field boundary jumps (63 / 16383).
fn max_stream_payload_len(stream_id: u64, offset: u64, budget: usize) ?u32 {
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

fn map_reassembly_err(res: anytype) Error!@typeInfo(@TypeOf(res)).error_union.payload {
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

// ============================================================================
// Tests: RFC 9000 Stream Multiplexer, Flow Control, Chaos Model & Zcash NU7 Txs
// ============================================================================

const testing = std.testing;

fn TestEndpoint(
    comptime slots: u32,
    comptime buf: u32,
    comptime rngs: u32,
    comptime infl: u32,
) type {
    return struct {
        stream_slots: [slots]StreamSlot = undefined,
        recv_bytes: [slots * buf]u8 = undefined,
        recv_ranges: [slots * rngs]RecvRange = undefined,
        send_bytes: [slots * buf]u8 = undefined,
        send_ranges: [slots * rngs]ByteRange = undefined,
        in_flight: [infl]InFlightFrame = undefined,
        mux: StreamMux = undefined,
        next_pn: u64 = 1,

        const Self = @This();

        fn init_with(self: *Self, cfg: Config) Error!void {
            assert(slots >= 1 and buf >= 1);
            assert(rngs >= min_send_ranges_per_stream and infl >= 1);
            self.mux = try StreamMux.init(.{
                .streams = &self.stream_slots,
                .recv_bytes = &self.recv_bytes,
                .recv_ranges = &self.recv_ranges,
                .send_bytes = &self.send_bytes,
                .send_ranges = &self.send_ranges,
                .in_flight = &self.in_flight,
            }, cfg);
            self.next_pn = 1;
        }

        fn build_packet(self: *Self, out: []u8) Error!struct { pn: u64, len: u32, frames: u32 } {
            assert(out.len > 0);
            assert(self.next_pn <= max_quic_offset);
            const pn = self.next_pn;
            var off: u32 = 0;
            var frames: u32 = 0;
            while (off < out.len) {
                const em = (try self.mux.poll_frame(pn, out[off..])) orelse break;
                off += em.bytes_written;
                frames += 1;
            }
            if (frames > 0) self.next_pn += 1;
            return .{ .pn = pn, .len = off, .frames = frames };
        }

        fn deliver_payload(self: *Self, payload: []const u8) Error!u32 {
            assert(payload.len <= 65_536);
            var off: u32 = 0;
            var frames: u32 = 0;
            while (off < payload.len) {
                const dec = wire_frame.decode_frame(payload[off..], .application) catch {
                    return error.WireError;
                };
                try self.mux.on_frame(dec.frame);
                off += dec.consumed;
                frames += 1;
            }
            assert(off == payload.len);
            return frames;
        }
    };
}

fn default_cfg(
    role: Role,
    buf: u32,
    rngs: u32,
    conn_win: u64,
    stream_win: u64,
    max_st: u64,
) Config {
    assert(buf >= 1 and rngs >= min_send_ranges_per_stream);
    assert(stream_win <= max_quic_offset and conn_win <= max_quic_offset);
    return .{
        .role = role,
        .recv_buf_per_stream = buf,
        .recv_ranges_per_stream = rngs,
        .send_buf_per_stream = buf,
        .send_ranges_per_stream = rngs,
        .local_initial_max_data = conn_win,
        .local_initial_max_stream_data_bidi_local = stream_win,
        .local_initial_max_stream_data_bidi_remote = stream_win,
        .local_initial_max_stream_data_uni = stream_win,
        .local_initial_max_streams_bidi = max_st,
        .local_initial_max_streams_uni = max_st,
        .peer_initial_max_data = conn_win,
        .peer_initial_max_stream_data_bidi_local = stream_win,
        .peer_initial_max_stream_data_bidi_remote = stream_win,
        .peer_initial_max_stream_data_uni = stream_win,
        .peer_initial_max_streams_bidi = max_st,
        .peer_initial_max_streams_uni = max_st,
        .auto_flow_control = true,
    };
}

test "RFC 9000 stream ID bit layout, role directionality, and frame classification" {
    try testing.expectEqual(@as(u64, 0), try make_stream_id(.client, .bidi, 0));
    try testing.expectEqual(@as(u64, 1), try make_stream_id(.server, .bidi, 0));
    try testing.expectEqual(@as(u64, 2), try make_stream_id(.client, .uni, 0));
    try testing.expectEqual(@as(u64, 3), try make_stream_id(.server, .uni, 0));
    try testing.expectEqual(@as(u64, 4), try make_stream_id(.client, .bidi, 1));
    try testing.expectEqual(@as(u64, 7), try make_stream_id(.server, .uni, 1));

    const max_id = try make_stream_id(.server, .uni, max_streams_limit - 1);
    try testing.expectEqual(max_quic_offset, max_id);
    try testing.expectError(
        error.InvalidStreamId,
        make_stream_id(.client, .bidi, max_streams_limit),
    );

    try testing.expect(can_send(.client, 0) and can_recv(.client, 0));
    try testing.expect(can_send(.client, 2) and !can_recv(.client, 2));
    try testing.expect(!can_send(.client, 3) and can_recv(.client, 3));
    try testing.expect(!can_send(.server, 2) and can_recv(.server, 2));
    try testing.expect(can_send(.server, 3) and !can_recv(.server, 3));

    const sf: Frame = .{ .stream = .{ .stream_id = 0, .data = "" } };
    const pf: Frame = .ping;
    const cf: Frame = .{ .crypto = .{ .offset = 0, .data = "" } };
    try testing.expect(is_stream_frame(&sf));
    try testing.expect(!is_stream_frame(&pf));
    try testing.expect(!is_stream_frame(&cf));
}

test "init rejects invalid caller storage sizes and RFC 9000 parameter overflows" {
    var slots: [2]StreamSlot = undefined;
    var rb: [32]u8 = undefined;
    var rr: [8]RecvRange = undefined;
    var sb: [32]u8 = undefined;
    var sr: [8]ByteRange = undefined;
    var infl: [8]InFlightFrame = undefined;
    const good_st: Storage = .{
        .streams = &slots,
        .recv_bytes = &rb,
        .recv_ranges = &rr,
        .send_bytes = &sb,
        .send_ranges = &sr,
        .in_flight = &infl,
    };
    const good_cfg = default_cfg(.client, 16, 4, 64, 16, 2);

    var bad_st = good_st;
    bad_st.streams = slots[0..0];
    try testing.expectError(error.InvalidConfig, StreamMux.init(bad_st, good_cfg));

    bad_st = good_st;
    bad_st.in_flight = infl[0..0];
    try testing.expectError(error.InvalidConfig, StreamMux.init(bad_st, good_cfg));

    bad_st = good_st;
    bad_st.recv_bytes = rb[0..31];
    try testing.expectError(error.InvalidConfig, StreamMux.init(bad_st, good_cfg));

    bad_st = good_st;
    bad_st.send_ranges = sr[0..7];
    try testing.expectError(error.InvalidConfig, StreamMux.init(bad_st, good_cfg));

    var bad_cfg = good_cfg;
    bad_cfg.send_ranges_per_stream = 3;
    try testing.expectError(error.InvalidConfig, StreamMux.init(good_st, bad_cfg));

    bad_cfg = good_cfg;
    bad_cfg.local_initial_max_data = max_quic_offset + 1;
    try testing.expectError(error.OffsetOverflow, StreamMux.init(good_st, bad_cfg));

    bad_cfg = good_cfg;
    bad_cfg.peer_initial_max_streams_bidi = max_streams_limit + 1;
    try testing.expectError(error.MaxStreamsOverflow, StreamMux.init(good_st, bad_cfg));
}

test "RFC 9000 §18.2 bidi_local vs bidi_remote asymmetric initial flow control limits" {
    var cli: TestEndpoint(4, 64, 8, 16) = .{};
    var srv: TestEndpoint(4, 64, 8, 16) = .{};
    var c_cfg = default_cfg(.client, 64, 8, 512, 64, 4);
    c_cfg.local_initial_max_stream_data_bidi_local = 17;
    c_cfg.local_initial_max_stream_data_bidi_remote = 23;
    c_cfg.local_initial_max_stream_data_uni = 11;
    c_cfg.peer_initial_max_stream_data_bidi_local = 31;
    c_cfg.peer_initial_max_stream_data_bidi_remote = 29;
    c_cfg.peer_initial_max_stream_data_uni = 13;

    var s_cfg = default_cfg(.server, 64, 8, 512, 64, 4);
    s_cfg.local_initial_max_stream_data_bidi_local = 31;
    s_cfg.local_initial_max_stream_data_bidi_remote = 29;
    s_cfg.local_initial_max_stream_data_uni = 13;
    s_cfg.peer_initial_max_stream_data_bidi_local = 17;
    s_cfg.peer_initial_max_stream_data_bidi_remote = 23;
    s_cfg.peer_initial_max_stream_data_uni = 11;

    try cli.init_with(c_cfg);
    try srv.init_with(s_cfg);

    const c_bidi = try cli.mux.open_stream(.bidi); // ID 0
    const s_bidi = try srv.mux.open_stream(.bidi); // ID 1
    const c_uni = try cli.mux.open_stream(.uni); // ID 2
    const s_uni = try srv.mux.open_stream(.uni); // ID 3
    try testing.expectEqual(@as(u64, 0), c_bidi);
    try testing.expectEqual(@as(u64, 1), s_bidi);
    try testing.expectEqual(@as(u64, 2), c_uni);
    try testing.expectEqual(@as(u64, 3), s_uni);

    // Client-bidi: client sends up to server bidi_remote (29), recvs up to client bidi_local (17).
    const ci0 = try cli.mux.stream_info(0);
    try testing.expectEqual(@as(u64, 29), ci0.send_limit);
    try testing.expectEqual(@as(u64, 17), ci0.recv_limit);
    try srv.mux.on_frame(.{ .stream = .{ .stream_id = 0, .data = "" } });
    const si0 = try srv.mux.stream_info(0);
    try testing.expectEqual(@as(u64, 17), si0.send_limit);
    try testing.expectEqual(@as(u64, 29), si0.recv_limit);

    // Server-bidi: server sends up to client bidi_remote (23), recvs up to server bidi_local (31).
    const si1 = try srv.mux.stream_info(1);
    try testing.expectEqual(@as(u64, 23), si1.send_limit);
    try testing.expectEqual(@as(u64, 31), si1.recv_limit);
    try cli.mux.on_frame(.{ .stream = .{ .stream_id = 1, .data = "" } });
    const ci1 = try cli.mux.stream_info(1);
    try testing.expectEqual(@as(u64, 31), ci1.send_limit);
    try testing.expectEqual(@as(u64, 23), ci1.recv_limit);

    // Uni streams match peer's uni limit on send and local uni limit on recv.
    try testing.expectEqual(@as(u64, 13), (try cli.mux.stream_info(2)).send_limit);
    try srv.mux.on_frame(.{ .stream = .{ .stream_id = 2, .data = "" } });
    try testing.expectEqual(@as(u64, 13), (try srv.mux.stream_info(2)).recv_limit);
}

test "negative RFC 9000 validation: stream direction, unopened local, limits, implicit creation" {
    var srv: TestEndpoint(2, 32, 4, 16) = .{};
    try srv.init_with(default_cfg(.server, 32, 4, 128, 32, 4));

    // Non-stream frame rejected fail-closed.
    try testing.expectError(error.NotStreamFrame, srv.mux.on_frame(.ping));
    try testing.expectError(
        error.InvalidStreamId,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = max_quic_offset + 1, .data = "" } }),
    );

    // Send-only server uni stream (ID 3) rejects STREAM / RESET_STREAM / STREAM_DATA_BLOCKED.
    try testing.expectError(
        error.StreamState,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = 3, .data = "a" } }),
    );
    try testing.expectError(
        error.StreamState,
        srv.mux.on_frame(.{ .reset_stream = .{
            .stream_id = 3,
            .app_error_code = 0,
            .final_size = 0,
        } }),
    );
    try testing.expectError(
        error.StreamState,
        srv.mux.on_frame(.{ .stream_data_blocked = .{ .stream_id = 3, .limit = 0 } }),
    );

    // Recv-only client uni stream (ID 2) rejects STOP_SENDING / MAX_STREAM_DATA.
    try testing.expectError(
        error.StreamState,
        srv.mux.on_frame(.{ .stop_sending = .{ .stream_id = 2, .app_error_code = 1 } }),
    );
    try testing.expectError(
        error.StreamState,
        srv.mux.on_frame(.{ .max_stream_data = .{ .stream_id = 2, .limit = 64 } }),
    );

    // Unopened locally-initiated bidi stream (ID 1) rejects inbound frames.
    try testing.expectError(
        error.StreamState,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = 1, .data = "x" } }),
    );
    try testing.expectError(
        error.StreamState,
        srv.mux.on_frame(.{ .max_stream_data = .{ .stream_id = 1, .limit = 64 } }),
    );

    // Peer-initiated bidi stream beyond local_max_streams_bidi (4 -> seq 4 = ID 16) -> StreamLimit.
    try testing.expectError(
        error.StreamLimit,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = 16, .data = "x" } }),
    );

    // Implicit creation of seq 0,1,2 (ID 8) needs 3 slots; only 2 slots -> atomic StreamTableFull.
    try testing.expectError(
        error.StreamTableFull,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = 8, .data = "hi" } }),
    );
    try testing.expectEqual(@as(u32, 0), srv.mux.active_stream_count());

    // Implicit creation of seq 0,1 (ID 4) fits in 2 slots and creates both ID 0 and ID 4.
    try srv.mux.on_frame(.{ .stream = .{ .stream_id = 4, .data = "hi" } });
    try testing.expectEqual(@as(u32, 2), srv.mux.active_stream_count());
    _ = try srv.mux.stream_info(0);
    _ = try srv.mux.stream_info(4);

    // Decreasing MAX_DATA / MAX_STREAM_DATA / MAX_STREAMS are safely ignored (RFC 9000 §19.9-11).
    try srv.mux.on_frame(.{ .max_data = 10 });
    try srv.mux.on_frame(.{ .max_stream_data = .{ .stream_id = 4, .limit = 1 } });
    try srv.mux.on_frame(.{ .max_streams = .{ .bidirectional = true, .limit = 1 } });
    try testing.expectEqual(@as(u64, 128), srv.mux.conn_send_window_remaining());
    try testing.expectEqual(@as(u64, 32), (try srv.mux.stream_info(4)).send_limit);
}

test "connection MAX_DATA across multiple streams, RESET_STREAM final_size, and closed history" {
    var srv: TestEndpoint(4, 128, 8, 16) = .{};
    var cfg = default_cfg(.server, 128, 8, 120, 100, 4);
    cfg.auto_flow_control = false;
    try srv.init_with(cfg);

    const payload70 = [_]u8{'a'} ** 70;
    const payload50 = [_]u8{'b'} ** 50;
    try srv.mux.on_frame(.{ .stream = .{ .stream_id = 0, .data = &payload70, .fin = true } });
    try srv.mux.on_frame(.{ .stream = .{ .stream_id = 4, .data = &payload50 } });
    try testing.expectEqual(@as(u64, 0), srv.mux.conn_recv_window_remaining());

    // Exceeding connection MAX_DATA fails atomically even with 50B per-stream credit remaining.
    try testing.expectError(
        error.FlowControlLimit,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = 4, .offset = 50, .data = "x" } }),
    );
    // RESET_STREAM final_size counts against connection MAX_DATA (RFC 9000 §4.5).
    try testing.expectError(
        error.FlowControlLimit,
        srv.mux.on_frame(.{ .reset_stream = .{
            .stream_id = 8,
            .app_error_code = 5,
            .final_size = 1,
        } }),
    );
    // Conflicting data & final size fail atomically.
    try testing.expectError(
        error.ConflictingData,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = 0, .offset = 10, .data = "Z" } }),
    );
    try testing.expectError(
        error.FinalSize,
        srv.mux.on_frame(.{ .reset_stream = .{
            .stream_id = 0,
            .app_error_code = 1,
            .final_size = 69,
        } }),
    );

    // Finish stream 0 completely, reap it, then verify closed history still enforces FINAL_SIZE.
    var read_buf: [128]u8 = undefined;
    const rr = try srv.mux.read_stream(0, &read_buf);
    try testing.expectEqual(@as(u32, 70), rr.bytes);
    try testing.expect(rr.fin);
    try srv.mux.finish_stream(0);
    var pkt: [64]u8 = undefined;
    const built = try srv.build_packet(&pkt);
    srv.mux.on_packet_acked(built.pn);
    try testing.expectEqual(@as(u32, 1), srv.mux.reap_closed());

    // Late duplicate for reaped stream 0 with matching FIN is ignored; mismatched final_size fails!
    try srv.mux.on_frame(.{ .stream = .{ .stream_id = 0, .offset = 70, .data = "", .fin = true } });
    try testing.expectError(
        error.FinalSize,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = 0, .offset = 70, .data = "x" } }),
    );
    try testing.expectError(
        error.FinalSize,
        srv.mux.on_frame(.{ .reset_stream = .{
            .stream_id = 0,
            .app_error_code = 0,
            .final_size = 71,
        } }),
    );
}

test "empty FIN retransmit, RESET_STREAM with in-flight data, and STOP_SENDING auto-reset" {
    var cli: TestEndpoint(4, 128, 8, 32) = .{};
    var srv: TestEndpoint(4, 128, 8, 32) = .{};
    try cli.init_with(default_cfg(.client, 128, 8, 512, 128, 4));
    try srv.init_with(default_cfg(.server, 128, 8, 512, 128, 4));
    var wire_buf: [256]u8 = undefined;

    // 1. Empty 0-byte FIN stream: lost on first send, retransmitted, then ACKed.
    const s0 = try cli.mux.open_stream(.uni);
    try cli.mux.finish_stream(s0);
    const p1 = try cli.build_packet(&wire_buf);
    try testing.expectEqual(@as(u32, 1), p1.frames);
    cli.mux.on_packet_lost(p1.pn);
    try testing.expect(cli.mux.has_pending_frames());
    const p2 = try cli.build_packet(&wire_buf);
    try testing.expectEqual(@as(u32, 1), p2.frames);
    _ = try srv.deliver_payload(wire_buf[0..p2.len]);
    cli.mux.on_packet_acked(p2.pn);
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s0)).send_state.?);
    var tmp: [8]u8 = undefined;
    const rr0 = try srv.mux.read_stream(s0, &tmp);
    try testing.expectEqual(@as(u32, 0), rr0.bytes);
    try testing.expect(rr0.fin);

    // 2. Local reset_stream while data is in flight and unsent data is buffered.
    const s1 = try cli.mux.open_stream(.uni);
    const data60 = [_]u8{'z'} ** 60;
    try testing.expectEqual(@as(u32, 60), try cli.mux.write_stream(s1, &data60));
    const p_part = try cli.build_packet(wire_buf[0..34]); // Emits ~30B, leaves ~30B unsent.
    const sent_before_reset = (try cli.mux.stream_info(s1)).send_offset;
    try testing.expect(sent_before_reset > 0 and sent_before_reset < 60);
    try cli.mux.reset_stream(s1, 99);
    // Losing pre-reset data packet must NOT retransmit stream bytes.
    cli.mux.on_packet_lost(p_part.pn);
    const p_rst1 = try cli.build_packet(&wire_buf);
    const dec_rst = try wire_frame.decode_frame(wire_buf[0..p_rst1.len], .application);
    try testing.expectEqual(sent_before_reset, dec_rst.frame.reset_stream.final_size);
    try testing.expectEqual(@as(u64, 99), dec_rst.frame.reset_stream.app_error_code);
    // Lose RESET_STREAM -> must retransmit RESET_STREAM -> deliver & ACK.
    cli.mux.on_packet_lost(p_rst1.pn);
    const p_rst2 = try cli.build_packet(&wire_buf);
    _ = try srv.deliver_payload(wire_buf[0..p_rst2.len]);
    cli.mux.on_packet_acked(p_rst2.pn);
    try testing.expectEqual(SendState.reset_recvd, (try cli.mux.stream_info(s1)).send_state.?);
    try testing.expectEqual(@as(u64, 99), try srv.mux.ack_reset(s1));

    // 3. Peer STOP_SENDING triggers automatic RESET_STREAM with matching app error code.
    const s2 = try cli.mux.open_stream(.bidi);
    _ = try cli.mux.write_stream(s2, "hello");
    const p_hi = try cli.build_packet(&wire_buf);
    _ = try srv.deliver_payload(wire_buf[0..p_hi.len]);
    cli.mux.on_packet_acked(p_hi.pn);
    try srv.mux.stop_sending(s2, 777);
    const p_ss1 = try srv.build_packet(&wire_buf);
    srv.mux.on_packet_lost(p_ss1.pn); // Lost STOP_SENDING retransmits!
    const p_ss2 = try srv.build_packet(&wire_buf);
    _ = try cli.deliver_payload(wire_buf[0..p_ss2.len]);
    srv.mux.on_packet_acked(p_ss2.pn);
    try testing.expectEqual(@as(?u64, 777), (try cli.mux.stream_info(s2)).stop_sending_error);
    const p_auto_rst = try cli.build_packet(&wire_buf);
    _ = try srv.deliver_payload(wire_buf[0..p_auto_rst.len]);
    try testing.expectEqual(@as(u64, 777), try srv.mux.ack_reset(s2));
}

test "per-stream MAX_STREAM_DATA, connection MAX_DATA, MAX_STREAMS credit and loss recovery" {
    var cli: TestEndpoint(4, 64, 8, 64) = .{};
    var srv: TestEndpoint(4, 64, 8, 64) = .{};
    // Tight limits: conn window 48B, stream window 32B, max 2 bidi streams.
    try cli.init_with(default_cfg(.client, 64, 8, 48, 32, 2));
    try srv.init_with(default_cfg(.server, 64, 8, 48, 32, 2));

    const id0 = try cli.mux.open_stream(.bidi);
    const id4 = try cli.mux.open_stream(.bidi);
    // 3rd bidi stream hits peer_max_streams_bidi == 2 and queues STREAMS_BLOCKED.
    try testing.expectError(error.StreamLimit, cli.mux.open_stream(.bidi));

    const msg0 = [_]u8{0x11} ** 64;
    const msg4 = [_]u8{0x22} ** 64;
    try testing.expectEqual(@as(u32, 64), try cli.mux.write_stream(id0, &msg0));
    try testing.expectEqual(@as(u32, 64), try cli.mux.write_stream(id4, &msg4));
    try cli.mux.finish_stream(id0);
    try cli.mux.finish_stream(id4);

    // Pump client until blocked; should send 32B on id0, 16B on id4 (= 48B conn limit) + blocked.
    var pkt: [256]u8 = undefined;
    var saw_stream_blocked = false;
    var saw_data_blocked = false;
    var saw_streams_blocked = false;
    var round: u32 = 0;
    while (round < 8 and cli.mux.has_pending_frames()) : (round += 1) {
        const em = (try cli.mux.poll_frame(cli.next_pn, &pkt)) orelse break;
        if (em.kind == .stream_data_blocked) saw_stream_blocked = true;
        if (em.kind == .data_blocked) saw_data_blocked = true;
        if (em.kind == .streams_blocked_bidi) saw_streams_blocked = true;
        _ = try srv.deliver_payload(pkt[0..em.bytes_written]);
        cli.mux.on_packet_acked(cli.next_pn);
        cli.next_pn += 1;
    }
    try testing.expect(saw_stream_blocked);
    try testing.expect(saw_data_blocked);
    try testing.expect(saw_streams_blocked);
    try testing.expectEqual(@as(u64, 0), cli.mux.conn_send_window_remaining());

    // Server drains both streams -> auto-generates MAX_DATA and MAX_STREAM_DATA; lose once, retry!
    var got0: [64]u8 = undefined;
    var got4: [64]u8 = undefined;
    var pos0: u32 = 0;
    var pos4: u32 = 0;
    var dropped_credit_once = false;
    var step: u32 = 0;
    while (step < 64) : (step += 1) {
        if (srv.mux.stream_info(id0) catch null) |_| {
            const r0 = try srv.mux.read_stream(id0, got0[pos0..]);
            pos0 += r0.bytes;
        }
        if (srv.mux.stream_info(id4) catch null) |_| {
            const r4 = try srv.mux.read_stream(id4, got4[pos4..]);
            pos4 += r4.bytes;
        }
        const sp = try srv.build_packet(&pkt);
        if (sp.frames > 0) {
            if (!dropped_credit_once) {
                dropped_credit_once = true;
                srv.mux.on_packet_lost(sp.pn); // Force RFC 9000 §13.3 credit retransmission!
            } else {
                _ = try cli.deliver_payload(pkt[0..sp.len]);
                srv.mux.on_packet_acked(sp.pn);
            }
        }
        const cp = try cli.build_packet(&pkt);
        if (cp.frames > 0) {
            _ = try srv.deliver_payload(pkt[0..cp.len]);
            cli.mux.on_packet_acked(cp.pn);
        }
        if (pos0 == 64 and pos4 == 64 and
            (try cli.mux.stream_info(id0)).send_state.? == .data_recvd and
            (try cli.mux.stream_info(id4)).send_state.? == .data_recvd) break;
    }
    try testing.expectEqualSlices(u8, &msg0, &got0);
    try testing.expectEqualSlices(u8, &msg4, &got4);

    // Close server send halves, reap closed streams -> emits MAX_STREAMS -> client opens ID 8!
    try srv.mux.finish_stream(id0);
    try srv.mux.finish_stream(id4);
    const sp_fin = try srv.build_packet(&pkt);
    _ = try cli.deliver_payload(pkt[0..sp_fin.len]);
    srv.mux.on_packet_acked(sp_fin.pn);
    try testing.expectEqual(@as(u32, 2), srv.mux.reap_closed());
    const sp_ms = try srv.build_packet(&pkt);
    _ = try cli.deliver_payload(pkt[0..sp_ms.len]);
    srv.mux.on_packet_acked(sp_ms.pn);
    try testing.expectEqual(@as(u64, 8), try cli.mux.open_stream(.bidi));
}

test "sender varint boundaries (63/64/65), spurious loss, and tiny range-table coalescing" {
    // 1. Exact varint length-field boundary jumps in max_stream_payload_len (stream 0, offset 0).
    // Fixed header = 2B (type + stream_id 0). rem = budget - 2.
    try testing.expectEqual(@as(?u32, 63), max_stream_payload_len(0, 0, 66)); // rem=64 -> 1+63
    try testing.expectEqual(@as(?u32, 63), max_stream_payload_len(0, 0, 67)); // rem=65 -> 1+63
    try testing.expectEqual(@as(?u32, 64), max_stream_payload_len(0, 0, 68)); // rem=66 -> 2+64
    try testing.expectEqual(@as(?u32, 16_383), max_stream_payload_len(0, 0, 16_387));
    try testing.expectEqual(@as(?u32, 16_383), max_stream_payload_len(0, 0, 16_388));
    try testing.expectEqual(@as(?u32, 16_383), max_stream_payload_len(0, 0, 16_389));
    try testing.expectEqual(@as(?u32, 16_384), max_stream_payload_len(0, 0, 16_390));

    // 2. Tiny send_ranges_per_stream=4 (2 acked + 2 retransmit slots) under heavy fragmentation.
    var cli: TestEndpoint(1, 256, 4, 64) = .{};
    var srv: TestEndpoint(1, 256, 32, 64) = .{};
    try cli.init_with(default_cfg(.client, 256, 4, 1024, 256, 1));
    try srv.init_with(default_cfg(.server, 256, 32, 1024, 256, 1));

    const id = try cli.mux.open_stream(.uni);
    var src: [160]u8 = undefined;
    for (&src, 0..) |*b, i| b.* = @intCast((i * 31 + 7) & 0xff);
    try testing.expectEqual(@as(u32, 160), try cli.mux.write_stream(id, &src));
    try cli.mux.finish_stream(id);

    // Emit 8 separate 20-byte packets (pn 1..8) by bounding packet buffer size.
    var pkts: [8][32]u8 = undefined;
    var lens: [8]u32 = undefined;
    var pns: [8]u64 = undefined;
    for (0..8) |i| {
        const built = try cli.build_packet(pkts[i][0..24]);
        try testing.expectEqual(@as(u32, 1), built.frames);
        lens[i] = built.len;
        pns[i] = built.pn;
    }

    // Out-of-order ACKs exceeding 2-slot acked table (pn 2, 4, 6, 8) + losses (pn 1, 3, 5, 7).
    for ([_]usize{ 1, 3, 5, 7 }) |idx| {
        _ = try srv.deliver_payload(pkts[idx][0..lens[idx]]);
        cli.mux.on_packet_acked(pns[idx]);
    }
    for ([_]usize{ 0, 2, 4, 6 }) |idx| cli.mux.on_packet_lost(pns[idx]);

    // Spurious loss: delayed pn 3 arrives anyway and is ACKed!
    _ = try srv.deliver_payload(pkts[2][0..lens[2]]);
    cli.mux.on_packet_acked(pns[2]);

    // Drain all remaining retransmissions (including any coalesced/re-queued overflow ranges).
    var wire_buf: [64]u8 = undefined;
    var guard: u32 = 0;
    while (cli.mux.has_pending_frames() and guard < 64) : (guard += 1) {
        const built = try cli.build_packet(&wire_buf);
        if (built.frames == 0) break;
        _ = try srv.deliver_payload(wire_buf[0..built.len]);
        cli.mux.on_packet_acked(built.pn);
    }
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(id)).send_state.?);

    var dst: [160]u8 = undefined;
    const rr = try srv.mux.read_stream(id, &dst);
    try testing.expectEqual(@as(u32, 160), rr.bytes);
    try testing.expect(rr.fin);
    try testing.expectEqualSlices(u8, &src, &dst);
}

const ChaosPacket = struct {
    from_client: bool = true,
    pn: u64 = 0,
    len: u32 = 0,
    lost_declared: bool = false,
    dup_delivered: bool = false,
    data: [192]u8 = undefined,
};

const ChaosNet = struct {
    queue: [64]ChaosPacket = undefined,
    count: u32 = 0,
    dropped: u32 = 0,
    duplicated: u32 = 0,
    spurious: u32 = 0,
    delivered: u32 = 0,

    fn push(self: *ChaosNet, from_client: bool, pn: u64, payload: []const u8) bool {
        assert(payload.len > 0 and payload.len <= 192);
        assert(self.count <= self.queue.len);
        if (self.count == self.queue.len) return false;
        var pkt: ChaosPacket = .{
            .from_client = from_client,
            .pn = pn,
            .len = @intCast(payload.len),
        };
        @memcpy(pkt.data[0..payload.len], payload);
        self.queue[self.count] = pkt;
        self.count += 1;
        return true;
    }

    fn remove(self: *ChaosNet, idx: u32) void {
        assert(idx < self.count);
        self.count -= 1;
        self.queue[idx] = self.queue[self.count];
        assert(self.count <= self.queue.len);
    }

    fn step_one(self: *ChaosNet, rng: std.Random, cli: anytype, srv: anytype) Error!void {
        assert(self.count <= self.queue.len);
        if (self.count == 0) return;
        const idx = rng.uintLessThan(u32, self.count);
        const pkt = &self.queue[idx];
        const sender = if (pkt.from_client) &cli.mux else &srv.mux;
        const receiver = if (pkt.from_client) srv else cli;
        const roll = rng.uintLessThan(u8, 100);

        if (roll < 22 and !pkt.dup_delivered) {
            sender.on_packet_lost(pkt.pn);
            self.dropped += 1;
            self.remove(idx);
        } else if (roll < 36 and !pkt.lost_declared and !pkt.dup_delivered) {
            // Spurious loss: declare lost now, deliver & ACK later!
            sender.on_packet_lost(pkt.pn);
            pkt.lost_declared = true;
            self.spurious += 1;
        } else if (roll < 56 and !pkt.dup_delivered) {
            _ = try receiver.deliver_payload(pkt.data[0..pkt.len]);
            sender.on_packet_acked(pkt.pn);
            pkt.dup_delivered = true;
            self.duplicated += 1;
            self.delivered += 1;
        } else {
            _ = try receiver.deliver_payload(pkt.data[0..pkt.len]);
            sender.on_packet_acked(pkt.pn);
            self.delivered += 1;
            self.remove(idx);
        }
        assert(self.count <= self.queue.len);
    }
};

const HalfSpec = struct {
    stream_id: u64,
    from_client: bool,
    payload_len: u32,
    written: u32 = 0,
    read_len: u32 = 0,
    fin_queued: bool = false,
    fin_read: bool = false,
    reset_at: ?u32 = null,
    reset_code: u64 = 0,
    reset_sent: bool = false,
    reset_acked: bool = false,
    stop_at: ?u32 = null,
    stop_code: u64 = 0,
    stop_sent: bool = false,
    src: [280]u8 = undefined,
    dst: [280]u8 = undefined,

    fn fill(self: *HalfSpec, rng: std.Random) void {
        assert(self.payload_len <= self.src.len);
        assert(self.written == 0);
        rng.bytes(self.src[0..self.payload_len]);
    }

    fn is_done(self: *const HalfSpec) bool {
        assert(self.read_len <= self.payload_len);
        assert(self.written <= self.payload_len);
        if (self.reset_at != null or self.stop_at != null) return self.reset_acked;
        return self.fin_read and self.read_len == self.payload_len;
    }
};

fn pump_half_write(spec: *HalfSpec, mux: *StreamMux, rng: std.Random) Error!void {
    assert(spec.written <= spec.payload_len);
    assert(spec.payload_len <= spec.src.len);
    if (spec.reset_sent or spec.fin_queued) return;
    const info = mux.stream_info(spec.stream_id) catch return;
    if (info.send_state.? == .reset_sent or info.send_state.? == .reset_recvd) {
        spec.reset_sent = true;
        return;
    }
    if (spec.reset_at) |r_at| {
        if (spec.written >= r_at) {
            try mux.reset_stream(spec.stream_id, spec.reset_code);
            spec.reset_sent = true;
            return;
        }
    }
    if (spec.written < spec.payload_len) {
        const chunk = 1 + rng.uintLessThan(u32, 37);
        const end = @min(spec.written + chunk, spec.payload_len);
        const n = try mux.write_stream(spec.stream_id, spec.src[spec.written..end]);
        spec.written += n;
    }
    if (spec.written == spec.payload_len and spec.reset_at == null) {
        try mux.finish_stream(spec.stream_id);
        spec.fin_queued = true;
    }
}

fn pump_half_read(spec: *HalfSpec, mux: *StreamMux, rng: std.Random) Error!void {
    assert(spec.read_len <= spec.dst.len);
    assert(spec.payload_len <= spec.dst.len);
    if (spec.is_done()) return;
    const info = mux.stream_info(spec.stream_id) catch return;
    if (info.recv_state.? == .reset_recvd or info.recv_state.? == .reset_read) {
        const code = try mux.ack_reset(spec.stream_id);
        const want = if (spec.stop_at != null) spec.stop_code else spec.reset_code;
        assert(code == want);
        spec.reset_acked = true;
        return;
    }
    if (spec.stop_at) |s_at| {
        if (!spec.stop_sent and spec.read_len >= s_at) {
            try mux.stop_sending(spec.stream_id, spec.stop_code);
            spec.stop_sent = true;
            return;
        }
    }
    const want = 1 + rng.uintLessThan(u32, 29);
    const space = spec.dst.len - spec.read_len;
    const end = spec.read_len + @min(want, space);
    const rr = try mux.read_stream(spec.stream_id, spec.dst[spec.read_len..end]);
    spec.read_len += rr.bytes;
    if (rr.fin) spec.fin_read = true;
}

fn init_chaos_specs(
    cli: *StreamMux,
    srv: *StreamMux,
    rng: std.Random,
) Error![9]HalfSpec {
    assert(cli.config.role == .client);
    assert(srv.config.role == .server);
    const c_b0 = try cli.open_stream(.bidi); // 0
    const s_b0 = try srv.open_stream(.bidi); // 1
    const c_u0 = try cli.open_stream(.uni); // 2
    const s_u0 = try srv.open_stream(.uni); // 3
    const c_u1 = try cli.open_stream(.uni); // 6 (client resets mid-stream)
    const s_b1 = try srv.open_stream(.bidi); // 5 (client sends STOP_SENDING)

    var specs = [9]HalfSpec{
        .{ .stream_id = c_b0, .from_client = true, .payload_len = 240 },
        .{ .stream_id = c_b0, .from_client = false, .payload_len = 200 },
        .{ .stream_id = s_b0, .from_client = false, .payload_len = 185 },
        .{ .stream_id = s_b0, .from_client = true, .payload_len = 215 },
        .{ .stream_id = c_u0, .from_client = true, .payload_len = 165 },
        .{ .stream_id = s_u0, .from_client = false, .payload_len = 145 },
        .{
            .stream_id = c_u1,
            .from_client = true,
            .payload_len = 120,
            .reset_at = 40,
            .reset_code = 0xbeef,
        },
        .{
            .stream_id = s_b1,
            .from_client = false,
            .payload_len = 180,
            .stop_at = 24,
            .stop_code = 0xcafe,
        },
        .{ .stream_id = s_b1, .from_client = true, .payload_len = 32 },
    };
    for (&specs) |*sp| sp.fill(rng);
    return specs;
}

fn drive_chaos_specs(
    specs: []HalfSpec,
    cli: anytype,
    srv: anytype,
    net: *ChaosNet,
    rng: std.Random,
) Error!void {
    assert(specs.len >= 1);
    var pkt_buf: [192]u8 = undefined;
    var tick: u32 = 0;
    while (tick < 4_000) : (tick += 1) {
        for (specs) |*sp| {
            const tx_m = if (sp.from_client) &cli.mux else &srv.mux;
            const rx_m = if (sp.from_client) &srv.mux else &cli.mux;
            try pump_half_write(sp, tx_m, rng);
            try pump_half_read(sp, rx_m, rng);
        }
        const mtu_c = 28 + rng.uintLessThan(u32, 120);
        if (net.count < 56 and cli.mux.has_pending_frames()) {
            const b = try cli.build_packet(pkt_buf[0..mtu_c]);
            if (b.frames > 0) _ = net.push(true, b.pn, pkt_buf[0..b.len]);
        }
        const mtu_s = 28 + rng.uintLessThan(u32, 120);
        if (net.count < 56 and srv.mux.has_pending_frames()) {
            const b = try srv.build_packet(pkt_buf[0..mtu_s]);
            if (b.frames > 0) _ = net.push(false, b.pn, pkt_buf[0..b.len]);
        }
        try net.step_one(rng, cli, srv);
        _ = cli.mux.reap_closed();
        _ = srv.mux.reap_closed();

        var all_done = true;
        for (specs) |*sp| {
            if (!sp.is_done()) all_done = false;
        }
        if (all_done and net.count == 0 and !cli.mux.has_pending_frames() and
            !srv.mux.has_pending_frames())
        {
            break;
        }
    }
    for (specs) |*sp| {
        assert(sp.is_done());
        if (sp.reset_at == null and sp.stop_at == null) {
            assert(std.mem.eql(u8, sp.src[0..sp.payload_len], sp.dst[0..sp.payload_len]));
        }
    }
}

fn run_chaos_seed(seed: u64) Error!void {
    assert(seed != 0);
    var prng = std.Random.DefaultPrng.init(seed);
    const rng = prng.random();

    var cli: TestEndpoint(6, 96, 16, 128) = .{};
    var srv: TestEndpoint(6, 96, 16, 128) = .{};
    try cli.init_with(default_cfg(.client, 96, 16, 144, 80, 3));
    try srv.init_with(default_cfg(.server, 96, 16, 144, 80, 3));

    var specs = try init_chaos_specs(&cli.mux, &srv.mux, rng);
    var net: ChaosNet = .{};
    try drive_chaos_specs(&specs, &cli, &srv, &net, rng);
    assert(net.dropped > 0 and net.duplicated > 0 and net.spurious > 0);
    assert(cli.mux.active_stream_count() == 0 and srv.mux.active_stream_count() == 0);

    // Wave 2: open follow-up bidi stream after slot reclamation & MAX_STREAMS credit renewal.
    const next_id = try cli.mux.open_stream(.bidi);
    assert(next_id == 4);
    var wave2 = [2]HalfSpec{
        .{ .stream_id = next_id, .from_client = true, .payload_len = 180 },
        .{ .stream_id = next_id, .from_client = false, .payload_len = 160 },
    };
    for (&wave2) |*sp| sp.fill(rng);
    try drive_chaos_specs(&wave2, &cli, &srv, &net, rng);
    assert(cli.mux.active_stream_count() == 0 and srv.mux.active_stream_count() == 0);
}

test "deterministic seeded loopback chaos model across 8 seeds (loss, dup, reorder, resets)" {
    var s: u64 = 0x9000_0001;
    while (s <= 0x9000_0008) : (s += 1) {
        try run_chaos_seed(s);
    }
}

test "runtime fixtures/nu7.zref real Zcash Mainnet txs multiplexed over lossy QUIC streams" {
    const reference = @import("../testing/root.zig").reference;
    const block = @import("../consensus/root.zig").block;
    const tx_mod = @import("../chain/root.zig").transaction;
    const digest = @import("../chain/root.zig").digest;
    const codec = @import("../common/root.zig").codec;

    const zref = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size + 1,
    );
    defer testing.allocator.free(zref);

    // Collect 4 diverse real Mainnet Zcash transactions (bounded <= 8 KiB each) from nu7.zref.
    const tx_cap: u32 = 8_192;
    var tx_raw: [4][tx_cap]u8 = undefined;
    var tx_len: [4]u32 = @splat(0);
    var tx_ids: [4]digest.Ids = undefined;
    var collected: u32 = 0;

    var ref_reader = try reference.Reader.init(zref);
    var blk_i: u32 = 0;
    while (blk_i < reference.count and collected < 4) : (blk_i += 1) {
        const rec = try ref_reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tr = try codec.Reader.init(parsed.transactions);
        var ti: u32 = 0;
        while (ti < parsed.count and collected < 4) : (ti += 1) {
            const t = try tx_mod.Tx.read(&tr);
            const want_large = (collected >= 2);
            if (t.raw.len <= tx_cap and (!want_large or t.raw.len >= 1_500)) {
                @memcpy(tx_raw[collected][0..t.raw.len], t.raw);
                tx_len[collected] = @intCast(t.raw.len);
                tx_ids[collected] = digest.ids(&t);
                collected += 1;
            }
        }
    }
    try testing.expectEqual(@as(u32, 4), collected);

    // Multiplex all 4 real transactions simultaneously over lossy/reordered loopback QUIC streams.
    const Ep = TestEndpoint(4, 1_024, 32, 256);
    var cli_box = try testing.allocator.create(Ep);
    defer testing.allocator.destroy(cli_box);
    var srv_box = try testing.allocator.create(Ep);
    defer testing.allocator.destroy(srv_box);
    cli_box.* = .{};
    srv_box.* = .{};
    try cli_box.init_with(default_cfg(.client, 1_024, 32, 2_048, 1_024, 4));
    try srv_box.init_with(default_cfg(.server, 1_024, 32, 2_048, 1_024, 4));

    const ids = [_]u64{
        try cli_box.mux.open_stream(.bidi),
        try cli_box.mux.open_stream(.uni),
        try srv_box.mux.open_stream(.bidi),
        try srv_box.mux.open_stream(.uni),
    };
    const from_cli = [_]bool{ true, true, false, false };
    var sent: [4]u32 = @splat(0);
    var fin_sent: [4]bool = @splat(false);
    var recvd: [4]u32 = @splat(0);
    var fin_recvd: [4]bool = @splat(false);
    var rx_raw: [4][tx_cap]u8 = undefined;

    var prng = std.Random.DefaultPrng.init(0x2026_0707);
    const rng = prng.random();
    var net: ChaosNet = .{};
    var pkt_buf: [192]u8 = undefined;
    var step: u32 = 0;
    while (step < 12_000) : (step += 1) {
        for (0..4) |k| {
            const tx_m = if (from_cli[k]) &cli_box.mux else &srv_box.mux;
            const rx_m = if (from_cli[k]) &srv_box.mux else &cli_box.mux;
            if (sent[k] < tx_len[k]) {
                sent[k] += try tx_m.write_stream(ids[k], tx_raw[k][sent[k]..tx_len[k]]);
            }
            if (sent[k] == tx_len[k] and !fin_sent[k]) {
                try tx_m.finish_stream(ids[k]);
                fin_sent[k] = true;
            }
            if (!fin_recvd[k]) {
                if (rx_m.stream_info(ids[k]) catch null) |_| {
                    const rr = try rx_m.read_stream(ids[k], rx_raw[k][recvd[k]..]);
                    recvd[k] += rr.bytes;
                    if (rr.fin) fin_recvd[k] = true;
                }
            }
        }
        if (net.count < 56 and cli_box.mux.has_pending_frames()) {
            const b = try cli_box.build_packet(&pkt_buf);
            if (b.frames > 0) _ = net.push(true, b.pn, pkt_buf[0..b.len]);
        }
        if (net.count < 56 and srv_box.mux.has_pending_frames()) {
            const b = try srv_box.build_packet(&pkt_buf);
            if (b.frames > 0) _ = net.push(false, b.pn, pkt_buf[0..b.len]);
        }
        try net.step_one(rng, cli_box, srv_box);
        if (fin_recvd[0] and fin_recvd[1] and fin_recvd[2] and fin_recvd[3] and net.count == 0) {
            break;
        }
    }

    try testing.expect(net.dropped > 0 and net.duplicated > 0);
    for (0..4) |k| {
        try testing.expect(fin_recvd[k]);
        try testing.expectEqual(tx_len[k], recvd[k]);
        try testing.expectEqualSlices(u8, tx_raw[k][0..tx_len[k]], rx_raw[k][0..recvd[k]]);
        var tr = try codec.Reader.init(rx_raw[k][0..recvd[k]]);
        const parsed_tx = try tx_mod.Tx.read(&tr);
        try testing.expectEqual(@as(u32, 0), tr.left());
        try testing.expectEqual(tx_ids[k], digest.ids(&parsed_tx));
    }
}

test "probe: no-op when new data pending; keeps original tracked across 2-probe PTO" {
    var cli: TestEndpoint(4, 256, 16, 32) = .{};
    try cli.init_with(default_cfg(.client, 256, 16, 1024, 256, 4));
    const s0 = try cli.mux.open_stream(.bidi);
    try testing.expectEqual(@as(u32, 40), try cli.mux.write_stream(s0, &([_]u8{'a'} ** 40)));

    // Calling probe() while unsent data is ready must NOT disturb in-flight or double-queue.
    cli.mux.probe();
    try testing.expectEqual(@as(u32, 0), cli.mux.in_flight_count());
    try testing.expect(cli.mux.has_pending_frames());

    // Emit 20 bytes in pn=1, leaving 20 unsent bytes still pending.
    var pkt: [64]u8 = undefined;
    const p1 = try cli.build_packet(pkt[0..25]);
    try testing.expectEqual(@as(u32, 1), p1.frames);
    try testing.expect(cli.mux.has_pending_frames());
    // Probe #1 while unsent data remains: no-op -> poll emits fresh bytes, NOT a duplicate of pn=1.
    cli.mux.probe();
    const em2 = (try cli.mux.poll_frame(2, &pkt)).?;
    try testing.expect(em2.offset > 0);
    try testing.expect(!cli.mux.has_pending_frames());
    try testing.expectEqual(@as(u32, 2), cli.mux.in_flight_count());

    // Now no new data remains: probe() called twice without poll_frame() is idempotent.
    cli.mux.probe();
    cli.mux.probe();
    try testing.expect(cli.mux.has_pending_frames());
    try testing.expectEqual(@as(u32, 2), cli.mux.in_flight_count());

    // Probe #1 emits oldest outstanding (pn=1, offset=0); original pn=1 remains tracked.
    const pr1 = (try cli.mux.poll_frame(3, &pkt)).?;
    try testing.expectEqual(InFlightKind.stream_data, pr1.kind);
    try testing.expectEqual(@as(u64, 0), pr1.offset);
    try testing.expectEqual(@as(u32, 3), cli.mux.in_flight_count());
    try testing.expect(!cli.mux.has_pending_frames());

    // Probe #2 on same PTO (no data left): picks next unprobed frame (pn=2, offset=em2.offset).
    cli.mux.probe();
    const pr2 = (try cli.mux.poll_frame(4, &pkt)).?;
    try testing.expectEqual(InFlightKind.stream_data, pr2.kind);
    try testing.expectEqual(em2.offset, pr2.offset);
    try testing.expectEqual(em2.data_len, pr2.data_len);
    try testing.expectEqual(@as(u32, 4), cli.mux.in_flight_count());

    // Single outstanding frame probed twice in one PTO: both probes carry real stream data.
    var single: TestEndpoint(2, 128, 16, 16) = .{};
    try single.init_with(default_cfg(.client, 128, 16, 512, 128, 2));
    const sid = try single.mux.open_stream(.uni);
    _ = try single.mux.write_stream(sid, "solo-frame");
    try single.mux.finish_stream(sid);
    const orig = (try single.mux.poll_frame(10, &pkt)).?;
    try testing.expect(orig.fin);
    try testing.expect(!single.mux.has_pending_frames());

    single.mux.probe();
    const copy1 = (try single.mux.poll_frame(11, &pkt)).?;
    try testing.expectEqual(orig.offset, copy1.offset);
    try testing.expectEqual(orig.data_len, copy1.data_len);
    try testing.expect(copy1.fin);

    single.mux.probe();
    const copy2 = (try single.mux.poll_frame(12, &pkt)).?;
    try testing.expectEqual(orig.offset, copy2.offset);
    try testing.expectEqual(orig.data_len, copy2.data_len);
    try testing.expect(copy2.fin);
    try testing.expectEqual(@as(u32, 3), single.mux.in_flight_count());
}

test "probe: delivered but ACK lost stays idempotent with zero spurious retransmit" {
    var cli: TestEndpoint(2, 256, 16, 32) = .{};
    var srv: TestEndpoint(2, 256, 16, 32) = .{};
    try cli.init_with(default_cfg(.client, 256, 16, 1024, 256, 2));
    try srv.init_with(default_cfg(.server, 256, 16, 1024, 256, 2));

    const payload = "delivered-once-ack-dropped-on-return-path";
    const s0 = try cli.mux.open_stream(.bidi);
    try testing.expectEqual(@as(u32, payload.len), try cli.mux.write_stream(s0, payload));
    try cli.mux.finish_stream(s0);

    var wire1: [128]u8 = undefined;
    const p1 = try cli.build_packet(&wire1);
    // Receiver gets pn=1 and consumes it, but the peer's ACK is lost in flight.
    _ = try srv.deliver_payload(wire1[0..p1.len]);
    var rx: [128]u8 = undefined;
    const r1 = try srv.mux.read_stream(s0, &rx);
    try testing.expectEqual(@as(u32, payload.len), r1.bytes);
    try testing.expect(r1.fin);
    try testing.expectEqualStrings(payload, rx[0..r1.bytes]);

    // PTO fires on sender: probes oldest outstanding frame under pn=2; pn=1 stays tracked.
    cli.mux.probe();
    var wire2: [128]u8 = undefined;
    const p2 = try cli.build_packet(&wire2);
    try testing.expectEqual(@as(u32, 2), cli.mux.in_flight_count());
    // Duplicate delivery at receiver is idempotent; no extra bytes produced.
    _ = try srv.deliver_payload(wire2[0..p2.len]);
    const r2 = try srv.mux.read_stream(s0, &rx);
    try testing.expectEqual(@as(u32, 0), r2.bytes);
    try testing.expect(r2.fin);

    // Case A: ACK arrives for probe pn=2 while original pn=1 is declared lost.
    cli.mux.on_packet_acked(p2.pn);
    cli.mux.on_packet_lost(p1.pn);
    try testing.expectEqual(@as(u32, 0), cli.mux.in_flight_count());
    try testing.expect(!cli.mux.has_pending_frames());
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s0)).send_state.?);

    // Case B: ACK arrives covering BOTH pn=1 and pn=2 on a second stream.
    const s4 = try cli.mux.open_stream(.bidi);
    _ = try cli.mux.write_stream(s4, "ack-both-copies");
    try cli.mux.finish_stream(s4);
    const b1 = try cli.build_packet(&wire1);
    _ = try srv.deliver_payload(wire1[0..b1.len]);
    cli.mux.probe();
    const b2 = try cli.build_packet(&wire2);
    _ = try srv.deliver_payload(wire2[0..b2.len]);
    cli.mux.on_packet_acked(b1.pn);
    cli.mux.on_packet_acked(b2.pn);
    try testing.expectEqual(@as(u32, 0), cli.mux.in_flight_count());
    try testing.expect(!cli.mux.has_pending_frames());
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s4)).send_state.?);
}

test "probe: original arrives after probe and late ACK retires both before or after poll" {
    var cli: TestEndpoint(4, 256, 16, 32) = .{};
    var srv: TestEndpoint(4, 256, 16, 32) = .{};
    try cli.init_with(default_cfg(.client, 256, 16, 1024, 256, 4));
    try srv.init_with(default_cfg(.server, 256, 16, 1024, 256, 4));

    // Subcase 1: original arrives AFTER probe was transmitted, and probe is later declared lost.
    const s0 = try cli.mux.open_stream(.uni);
    const msg = "delayed-original-beats-lost-probe";
    _ = try cli.mux.write_stream(s0, msg);
    try cli.mux.finish_stream(s0);

    var w_orig: [128]u8 = undefined;
    var w_probe: [128]u8 = undefined;
    const p_orig = try cli.build_packet(&w_orig);
    cli.mux.probe();
    const p_probe = try cli.build_packet(&w_probe);
    try testing.expectEqual(@as(u32, 2), cli.mux.in_flight_count());

    // Original arrives late and is ACKed; probe is lost. Must NOT trigger spurious retransmit.
    _ = try srv.deliver_payload(w_orig[0..p_orig.len]);
    cli.mux.on_packet_acked(p_orig.pn);
    cli.mux.on_packet_lost(p_probe.pn);
    try testing.expectEqual(@as(u32, 0), cli.mux.in_flight_count());
    try testing.expect(!cli.mux.has_pending_frames());
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s0)).send_state.?);
    var out: [64]u8 = undefined;
    const rr = try srv.mux.read_stream(s0, &out);
    try testing.expect(rr.fin);
    try testing.expectEqualStrings(msg, out[0..rr.bytes]);

    // Subcase 2: late ACK arrives AFTER probe() queued retransmit but BEFORE poll_frame() runs.
    const s2 = try cli.mux.open_stream(.uni);
    _ = try cli.mux.write_stream(s2, "acked-before-probe-emitted");
    try cli.mux.finish_stream(s2);
    const p2 = try cli.build_packet(&w_orig);
    cli.mux.probe();
    try testing.expect(cli.mux.has_pending_frames());
    cli.mux.on_packet_acked(p2.pn);
    try testing.expect(!cli.mux.has_pending_frames());
    try testing.expectEqual(@as(u32, 0), cli.mux.in_flight_count());
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s2)).send_state.?);
}

test "probe: multiple outstanding ranges, out-of-order ACK, standalone FIN, and reset supersede" {
    var cli: TestEndpoint(4, 256, 16, 64) = .{};
    try cli.init_with(default_cfg(.client, 256, 16, 1024, 256, 4));
    var pkt: [128]u8 = undefined;

    // 1. Emit 3 ranges across stream 0; ACK middle range out of order.
    const s0 = try cli.mux.open_stream(.bidi);
    var data: [90]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @intCast(i);
    _ = try cli.mux.write_stream(s0, &data);
    try cli.mux.finish_stream(s0);

    const e1 = (try cli.mux.poll_frame(10, pkt[0..35])).?;
    const e2 = (try cli.mux.poll_frame(11, pkt[0..35])).?;
    const e3 = (try cli.mux.poll_frame(12, &pkt)).?;
    try testing.expectEqual(@as(u64, 0), e1.offset);
    try testing.expectEqual(@as(u64, e1.data_len), e2.offset);
    try testing.expectEqual(@as(u64, e1.data_len + e2.data_len), e3.offset);
    try testing.expect(e3.fin);

    // Out-of-order ACK for middle range pn=11.
    cli.mux.on_packet_acked(11);
    try testing.expect(!cli.mux.has_pending_frames());

    // 2-probe PTO: probe #1 must pick oldest unacked (pn=10), probe #2 must pick pn=12 (with FIN).
    cli.mux.probe();
    const pr1 = (try cli.mux.poll_frame(13, &pkt)).?;
    try testing.expectEqual(e1.offset, pr1.offset);
    try testing.expectEqual(e1.data_len, pr1.data_len);
    try testing.expect(!pr1.fin);

    cli.mux.probe();
    const pr2 = (try cli.mux.poll_frame(14, &pkt)).?;
    try testing.expectEqual(e3.offset, pr2.offset);
    try testing.expectEqual(e3.data_len, pr2.data_len);
    try testing.expect(pr2.fin);

    // ACK probe #1 and original #3; lose original #1 and probe #2 -> cleanly retired!
    cli.mux.on_packet_acked(13);
    cli.mux.on_packet_acked(12);
    cli.mux.on_packet_lost(10);
    cli.mux.on_packet_lost(14);
    try testing.expectEqual(@as(u32, 0), cli.mux.in_flight_count());
    try testing.expect(!cli.mux.has_pending_frames());
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s0)).send_state.?);

    // 2. Standalone 0-byte FIN as sole outstanding frame.
    const s4 = try cli.mux.open_stream(.bidi);
    _ = try cli.mux.write_stream(s4, "abc");
    _ = (try cli.mux.poll_frame(20, &pkt)).?;
    cli.mux.on_packet_acked(20);
    try cli.mux.finish_stream(s4);
    const fin_orig = (try cli.mux.poll_frame(21, &pkt)).?;
    try testing.expectEqual(@as(u32, 0), fin_orig.data_len);
    try testing.expect(fin_orig.fin);

    cli.mux.probe();
    const fin_probe = (try cli.mux.poll_frame(22, &pkt)).?;
    try testing.expectEqual(@as(u64, 3), fin_probe.offset);
    try testing.expectEqual(@as(u32, 0), fin_probe.data_len);
    try testing.expect(fin_probe.fin);
    cli.mux.on_packet_acked(22);
    cli.mux.on_packet_lost(21);
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s4)).send_state.?);

    // 3. RESET_STREAM supersedes older in-flight STREAM data: probe() must skip obsolete STREAM.
    const s8 = try cli.mux.open_stream(.bidi);
    _ = try cli.mux.write_stream(s8, "aborted-payload");
    _ = (try cli.mux.poll_frame(30, &pkt)).?;
    try cli.mux.reset_stream(s8, 77);
    const rst_orig = (try cli.mux.poll_frame(31, &pkt)).?;
    try testing.expectEqual(InFlightKind.reset_stream, rst_orig.kind);

    cli.mux.probe();
    const rst_probe = (try cli.mux.poll_frame(32, &pkt)).?;
    try testing.expectEqual(InFlightKind.reset_stream, rst_probe.kind);
    try testing.expectEqual(s8, rst_probe.stream_id);
    cli.mux.on_packet_acked(32);
    cli.mux.on_packet_lost(30);
    cli.mux.on_packet_lost(31);
    try testing.expectEqual(SendState.reset_recvd, (try cli.mux.stream_info(s8)).send_state.?);
    try testing.expect(!cli.mux.has_pending_frames());
}

test "probe: both copies lost (sequential, range-lost, and partial-overlap probe)" {
    var cli: TestEndpoint(4, 256, 16, 64) = .{};
    try cli.init_with(default_cfg(.client, 256, 16, 1024, 256, 4));
    var pkt: [128]u8 = undefined;

    // 1. Sequential loss: losing pn=1 while probe pn=2 is in flight must NOT spuriously requeue;
    //    losing pn=2 too MUST immediately requeue the exact range + FIN.
    const s0 = try cli.mux.open_stream(.uni);
    const data = "both-copies-dropped-must-recover-cleanly";
    _ = try cli.mux.write_stream(s0, data);
    try cli.mux.finish_stream(s0);
    const orig = (try cli.mux.poll_frame(1, &pkt)).?;
    cli.mux.probe();
    const pr = (try cli.mux.poll_frame(2, &pkt)).?;
    try testing.expectEqual(orig.data_len, pr.data_len);
    try testing.expect(pr.fin);

    cli.mux.on_packet_lost(1);
    try testing.expect(!cli.mux.has_pending_frames()); // pn=2 still covers full range + FIN!
    cli.mux.on_packet_lost(2);
    try testing.expect(cli.mux.has_pending_frames()); // Both copies lost -> must recover!
    const rec = (try cli.mux.poll_frame(3, &pkt)).?;
    try testing.expectEqual(@as(u64, 0), rec.offset);
    try testing.expectEqual(@as(u32, data.len), rec.data_len);
    try testing.expect(rec.fin);
    cli.mux.on_packet_acked(3);
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s0)).send_state.?);

    // 2. Range loss: on_packet_range_lost covering BOTH original and probe in one call.
    const s2 = try cli.mux.open_stream(.uni);
    _ = try cli.mux.write_stream(s2, "range-loss-both");
    try cli.mux.finish_stream(s2);
    _ = (try cli.mux.poll_frame(10, &pkt)).?;
    cli.mux.probe();
    _ = (try cli.mux.poll_frame(11, &pkt)).?;
    cli.mux.on_packet_range_lost(10, 11);
    try testing.expect(cli.mux.has_pending_frames());
    const rec2 = (try cli.mux.poll_frame(12, &pkt)).?;
    try testing.expectEqual(@as(u64, 0), rec2.offset);
    try testing.expectEqual(@as(u32, 15), rec2.data_len);
    try testing.expect(rec2.fin);
    cli.mux.on_packet_acked(12);
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s2)).send_state.?);

    // 3. Partial-overlap probe: pn=20 sent [0..50)+FIN; tiny-MTU probe pn=21 sent only prefix;
    //    pn=22 sent suffix+FIN. Losing pn=20 while pn=21+pn=22 are in flight does NOT requeue;
    //    then losing pn=21 requeues ONLY the prefix (without FIN).
    const s6 = try cli.mux.open_stream(.uni);
    const d50 = [_]u8{'q'} ** 50;
    _ = try cli.mux.write_stream(s6, &d50);
    try cli.mux.finish_stream(s6);
    _ = (try cli.mux.poll_frame(20, &pkt)).?;
    cli.mux.probe();
    const part1 = (try cli.mux.poll_frame(21, pkt[0..25])).?;
    try testing.expect(part1.data_len > 0 and part1.data_len < 50);
    try testing.expect(!part1.fin);
    const part2 = (try cli.mux.poll_frame(22, &pkt)).?;
    try testing.expectEqual(@as(u64, part1.data_len), part2.offset);
    try testing.expectEqual(@as(u32, 50 - part1.data_len), part2.data_len);
    try testing.expect(part2.fin);

    cli.mux.on_packet_lost(20);
    try testing.expect(!cli.mux.has_pending_frames());
    cli.mux.on_packet_lost(21);
    try testing.expect(cli.mux.has_pending_frames());
    const only_prefix = (try cli.mux.poll_frame(23, &pkt)).?;
    try testing.expectEqual(@as(u64, 0), only_prefix.offset);
    try testing.expectEqual(part1.data_len, only_prefix.data_len);
    try testing.expect(!only_prefix.fin);
    cli.mux.on_packet_acked(22);
    cli.mux.on_packet_acked(23);
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s6)).send_state.?);
}

test "probe: control frames (STOP_SENDING, MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS)" {
    var cli: TestEndpoint(4, 256, 16, 64) = .{};
    var srv: TestEndpoint(4, 256, 16, 64) = .{};
    try cli.init_with(default_cfg(.client, 256, 16, 512, 128, 4));
    try srv.init_with(default_cfg(.server, 256, 16, 512, 128, 4));
    var pkt: [128]u8 = undefined;

    // 1. MAX_DATA: superseded old value skipped; probe emits latest; late ACK prevents retransmit;
    //    double loss re-queues cleanly.
    try srv.mux.grant_connection_data(700);
    const md_old = (try srv.mux.poll_frame(1, &pkt)).?;
    try testing.expectEqual(InFlightKind.max_data, md_old.kind);
    try srv.mux.grant_connection_data(900);
    const md_new = (try srv.mux.poll_frame(2, &pkt)).?;
    try testing.expectEqual(@as(u64, 900), md_new.offset);
    try testing.expect(!srv.mux.has_pending_frames());

    srv.mux.probe();
    const md_pr = (try srv.mux.poll_frame(3, &pkt)).?;
    try testing.expectEqual(InFlightKind.max_data, md_pr.kind);
    try testing.expectEqual(@as(u64, 900), md_pr.offset);
    // Losing pn=2 while probe pn=3 is in flight must NOT requeue; losing pn=3 too MUST requeue!
    srv.mux.on_packet_lost(1);
    srv.mux.on_packet_lost(2);
    try testing.expect(!srv.mux.has_pending_frames());
    srv.mux.on_packet_lost(3);
    try testing.expect(srv.mux.has_pending_frames());
    const md_rec = (try srv.mux.poll_frame(4, &pkt)).?;
    try testing.expectEqual(@as(u64, 900), md_rec.offset);
    // Probe again -> ACK probe pn=5, then lose pn=4 -> NO spurious retransmit!
    srv.mux.probe();
    const md_pr2 = (try srv.mux.poll_frame(5, &pkt)).?;
    try testing.expectEqual(@as(u64, 900), md_pr2.offset);
    srv.mux.on_packet_acked(5);
    srv.mux.on_packet_lost(4);
    try testing.expect(!srv.mux.has_pending_frames());
    try testing.expectEqual(@as(u32, 0), srv.mux.in_flight_count());

    // 2. MAX_STREAMS (bidi & uni): probe, late ACK, double loss.
    try srv.mux.grant_streams(.bidi, 6);
    const msb1 = (try srv.mux.poll_frame(10, &pkt)).?;
    try testing.expectEqual(InFlightKind.max_streams_bidi, msb1.kind);
    srv.mux.probe();
    const msb2 = (try srv.mux.poll_frame(11, &pkt)).?;
    try testing.expectEqual(InFlightKind.max_streams_bidi, msb2.kind);
    try testing.expectEqual(@as(u64, 6), msb2.offset);
    srv.mux.on_packet_acked(10); // Original arrives after probe!
    srv.mux.on_packet_lost(11);
    try testing.expect(!srv.mux.has_pending_frames());

    try srv.mux.grant_streams(.uni, 5);
    _ = (try srv.mux.poll_frame(12, &pkt)).?;
    srv.mux.probe();
    _ = (try srv.mux.poll_frame(13, &pkt)).?;
    srv.mux.on_packet_range_lost(12, 13);
    const msu_rec = (try srv.mux.poll_frame(14, &pkt)).?;
    try testing.expectEqual(InFlightKind.max_streams_uni, msu_rec.kind);
    try testing.expectEqual(@as(u64, 5), msu_rec.offset);
    srv.mux.on_packet_acked(14);

    // 3. MAX_STREAM_DATA + STOP_SENDING on an active peer stream.
    const s0 = try cli.mux.open_stream(.bidi);
    _ = try cli.mux.write_stream(s0, "open-stream");
    const cp = try cli.build_packet(&pkt);
    _ = try srv.deliver_payload(pkt[0..cp.len]);
    cli.mux.on_packet_acked(cp.pn);

    try srv.mux.grant_stream_data(s0, 256);
    const msd1 = (try srv.mux.poll_frame(20, &pkt)).?;
    try testing.expectEqual(InFlightKind.max_stream_data, msd1.kind);
    srv.mux.probe();
    const msd2 = (try srv.mux.poll_frame(21, &pkt)).?;
    try testing.expectEqual(InFlightKind.max_stream_data, msd2.kind);
    try testing.expectEqual(@as(u64, 256), msd2.offset);
    srv.mux.on_packet_acked(21);
    srv.mux.on_packet_lost(20);
    try testing.expect(!srv.mux.has_pending_frames());

    try srv.mux.stop_sending(s0, 321);
    const ss1 = (try srv.mux.poll_frame(22, &pkt)).?;
    try testing.expectEqual(InFlightKind.stop_sending, ss1.kind);
    srv.mux.probe();
    const ss2 = (try srv.mux.poll_frame(23, &pkt)).?;
    try testing.expectEqual(InFlightKind.stop_sending, ss2.kind);
    srv.mux.on_packet_lost(22);
    try testing.expect(!srv.mux.has_pending_frames());
    srv.mux.on_packet_lost(23);
    try testing.expect(srv.mux.has_pending_frames());
    const ss3 = (try srv.mux.poll_frame(24, &pkt)).?;
    try testing.expectEqual(InFlightKind.stop_sending, ss3.kind);
    srv.mux.on_packet_acked(24);
    try testing.expectEqual(@as(u32, 0), srv.mux.in_flight_count());
}

const PtoSimNet = struct {
    const cap = 64;
    const Slot = struct {
        active: bool = false,
        from_client: bool = true,
        pn: u64 = 0,
        len: u32 = 0,
        data: [192]u8 = undefined,
        delivered_ack_lost: bool = false,
        delay: u8 = 0,
    };
    slots: [cap]Slot = [_]Slot{.{}} ** cap,
    count: u32 = 0,
    probes: u32 = 0,
    ack_lost: u32 = 0,
    double_lost: u32 = 0,
    late_orig_acks: u32 = 0,

    fn push(self: *PtoSimNet, from_client: bool, pn: u64, bytes: []const u8, delay: u8) bool {
        assert(bytes.len <= 192);
        assert(self.count <= cap);
        if (self.count == cap) return false;
        for (&self.slots) |*s| {
            if (!s.active) {
                s.* = .{
                    .active = true,
                    .from_client = from_client,
                    .pn = pn,
                    .len = @intCast(bytes.len),
                    .delay = delay,
                };
                @memcpy(s.data[0..bytes.len], bytes);
                self.count += 1;
                return true;
            }
        }
        unreachable;
    }

    fn step(self: *PtoSimNet, rng: std.Random, cli: anytype, srv: anytype) Error!void {
        assert(self.count <= cap);
        if (self.count == 0) return;
        const pick = rng.uintLessThan(u32, self.count);
        var seen: u32 = 0;
        for (&self.slots) |*s| {
            if (!s.active) continue;
            if (seen == pick) {
                if (s.delay > 0) {
                    s.delay -= 1;
                    return;
                }
                const src = if (s.from_client) cli else srv;
                const dst = if (s.from_client) srv else cli;
                const roll = rng.uintLessThan(u8, 100);
                if (roll < 22) {
                    // Drop packet completely.
                    src.mux.on_packet_lost(s.pn);
                    self.double_lost += 1;
                    s.active = false;
                    self.count -= 1;
                } else if (roll < 38 and !s.delivered_ack_lost) {
                    // Deliver to receiver, but lose ACK (leave tracked for PTO!).
                    _ = try dst.deliver_payload(s.data[0..s.len]);
                    s.delivered_ack_lost = true;
                    s.delay = 4;
                    self.ack_lost += 1;
                } else {
                    if (!s.delivered_ack_lost) _ = try dst.deliver_payload(s.data[0..s.len]);
                    if (s.delivered_ack_lost) self.late_orig_acks += 1;
                    src.mux.on_packet_acked(s.pn);
                    s.active = false;
                    self.count -= 1;
                }
                return;
            }
            seen += 1;
        }
        assert(self.count <= cap);
    }
};

fn emit_pto_pair(ep: anytype, from_client: bool, net: *PtoSimNet, rng: std.Random) Error!void {
    assert(net.count <= PtoSimNet.cap);
    var pkt: [192]u8 = undefined;
    var k: u32 = 0;
    while (k < 2 and net.count < PtoSimNet.cap - 4) : (k += 1) {
        if (!ep.mux.has_pending_frames()) ep.mux.probe();
        if (!ep.mux.has_pending_frames()) break;
        const b = try ep.build_packet(pkt[0..140]);
        if (b.frames > 0) {
            const delay: u8 = if (rng.uintLessThan(u8, 4) == 0) 3 else 0;
            if (net.push(from_client, b.pn, pkt[0..b.len], delay)) net.probes += 1;
        }
    }
    assert(k <= 2);
}

fn run_pto_chaos_seed(seed: u64) Error!void {
    assert(seed != 0);
    var prng = std.Random.DefaultPrng.init(seed);
    const rng = prng.random();

    var cli: TestEndpoint(6, 128, 16, 128) = .{};
    var srv: TestEndpoint(6, 128, 16, 128) = .{};
    try cli.init_with(default_cfg(.client, 128, 16, 192, 96, 3));
    try srv.init_with(default_cfg(.server, 128, 16, 192, 96, 3));

    var specs = try init_chaos_specs(&cli.mux, &srv.mux, rng);
    var net: PtoSimNet = .{};
    var pkt: [192]u8 = undefined;
    var tick: u32 = 0;
    while (tick < 6_000) : (tick += 1) {
        for (&specs) |*sp| {
            const tx_m = if (sp.from_client) &cli.mux else &srv.mux;
            const rx_m = if (sp.from_client) &srv.mux else &cli.mux;
            try pump_half_write(sp, tx_m, rng);
            try pump_half_read(sp, rx_m, rng);
        }
        if (net.count < 52 and cli.mux.has_pending_frames()) {
            const b = try cli.build_packet(pkt[0..120]);
            const d: u8 = if (rng.uintLessThan(u8, 5) == 0) 4 else 0;
            if (b.frames > 0) _ = net.push(true, b.pn, pkt[0..b.len], d);
        }
        if (net.count < 52 and srv.mux.has_pending_frames()) {
            const b = try srv.build_packet(pkt[0..120]);
            const d: u8 = if (rng.uintLessThan(u8, 5) == 0) 4 else 0;
            if (b.frames > 0) _ = net.push(false, b.pn, pkt[0..b.len], d);
        }
        // Trigger 2-probe PTO whenever an endpoint has unacked flight and no pending data.
        if (tick % 9 == 0 and cli.mux.in_flight_count() > 0) {
            try emit_pto_pair(&cli, true, &net, rng);
        }
        if (tick % 11 == 0 and srv.mux.in_flight_count() > 0) {
            try emit_pto_pair(&srv, false, &net, rng);
        }
        try net.step(rng, &cli, &srv);
        _ = cli.mux.reap_closed();
        _ = srv.mux.reap_closed();
        var done = true;
        for (&specs) |*sp| {
            if (!sp.is_done()) done = false;
        }
        if (done and net.count == 0 and !cli.mux.has_pending_frames() and
            !srv.mux.has_pending_frames()) break;
    }
    assert(net.probes > 0 and net.ack_lost > 0 and net.double_lost > 0 and net.late_orig_acks > 0);
    for (&specs) |*sp| {
        assert(sp.is_done());
        if (sp.reset_at == null and sp.stop_at == null) {
            assert(std.mem.eql(u8, sp.src[0..sp.payload_len], sp.dst[0..sp.payload_len]));
        }
    }
    assert(cli.mux.in_flight_count() == 0 and srv.mux.in_flight_count() == 0);
}

test "probe: deterministic seeded PTO chaos model across 6 seeds (ACK loss, reorder, double loss)" {
    var s: u64 = 0x5054_4f01;
    while (s <= 0x5054_4f06) : (s += 1) {
        try run_pto_chaos_seed(s);
    }
}

test "probe: runtime fixtures/nu7.zref real Mainnet txs recovered via PTO probes under tail loss" {
    const reference = @import("../testing/root.zig").reference;
    const block = @import("../consensus/root.zig").block;
    const tx_mod = @import("../chain/root.zig").transaction;
    const digest = @import("../chain/root.zig").digest;
    const codec = @import("../common/root.zig").codec;

    const zref = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size + 1,
    );
    defer testing.allocator.free(zref);

    var ref_reader = try reference.Reader.init(zref);
    var tx_raw: [2][4096]u8 = undefined;
    var tx_len: [2]u32 = @splat(0);
    var tx_ids: [2]digest.Ids = undefined;
    var got: u32 = 0;
    var blk_i: u32 = 0;
    while (blk_i < reference.count and got < 2) : (blk_i += 1) {
        const rec = try ref_reader.next();
        if (rec.height <= reference.activation) continue;
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tr = try codec.Reader.init(parsed.transactions);
        var ti: u32 = 0;
        while (ti < parsed.count and got < 2) : (ti += 1) {
            const t = try tx_mod.Tx.read(&tr);
            if (t.raw.len >= 200 and t.raw.len <= 4096) {
                @memcpy(tx_raw[got][0..t.raw.len], t.raw);
                tx_len[got] = @intCast(t.raw.len);
                tx_ids[got] = digest.ids(&t);
                got += 1;
            }
        }
    }
    try testing.expectEqual(@as(u32, 2), got);

    const Ep = TestEndpoint(2, 4096, 32, 128);
    var cli = try testing.allocator.create(Ep);
    defer testing.allocator.destroy(cli);
    var srv = try testing.allocator.create(Ep);
    defer testing.allocator.destroy(srv);
    cli.* = .{};
    srv.* = .{};
    try cli.init_with(default_cfg(.client, 4096, 32, 8192, 4096, 2));
    try srv.init_with(default_cfg(.server, 4096, 32, 8192, 4096, 2));

    const s0 = try cli.mux.open_stream(.bidi);
    const s4 = try cli.mux.open_stream(.bidi);
    try testing.expectEqual(tx_len[0], try cli.mux.write_stream(s0, tx_raw[0][0..tx_len[0]]));
    try cli.mux.finish_stream(s0);
    try testing.expectEqual(tx_len[1], try cli.mux.write_stream(s4, tx_raw[1][0..tx_len[1]]));
    try cli.mux.finish_stream(s4);

    // Deliver all packets except silently drop the final 2 tail packets (no loss declared yet!).
    var tail_pns: [2]u64 = .{ 0, 0 };
    var tail_cnt: u32 = 0;
    var pkt: [192]u8 = undefined;
    var queued: [96][192]u8 = undefined;
    var q_len: [96]u32 = @splat(0);
    var q_pn: [96]u64 = @splat(0);
    var q_n: u32 = 0;
    while (cli.mux.has_pending_frames()) {
        const b = try cli.build_packet(&pkt);
        assert(q_n < queued.len);
        @memcpy(queued[q_n][0..b.len], pkt[0..b.len]);
        q_len[q_n] = b.len;
        q_pn[q_n] = b.pn;
        q_n += 1;
    }
    try testing.expect(q_n >= 4);
    for (0..q_n - 2) |idx| {
        _ = try srv.deliver_payload(queued[idx][0..q_len[idx]]);
        cli.mux.on_packet_acked(q_pn[idx]);
    }
    tail_pns[0] = q_pn[q_n - 2];
    tail_pns[1] = q_pn[q_n - 1];
    tail_cnt = 2;
    try testing.expectEqual(@as(u32, 2), tail_cnt);
    try testing.expect(!cli.mux.has_pending_frames());
    try testing.expect(cli.mux.in_flight_count() >= 2);

    // Fire 2-probe PTO: probe #1 and probe #2 recover BOTH silent tail losses!
    for (0..2) |_| {
        cli.mux.probe();
        try testing.expect(cli.mux.has_pending_frames());
        const pr = try cli.build_packet(&pkt);
        _ = try srv.deliver_payload(pkt[0..pr.len]);
        cli.mux.on_packet_acked(pr.pn);
    }
    cli.mux.on_packet_lost(tail_pns[0]);
    cli.mux.on_packet_lost(tail_pns[1]);
    try testing.expectEqual(@as(u32, 0), cli.mux.in_flight_count());
    try testing.expect(!cli.mux.has_pending_frames());

    var rx: [4096]u8 = undefined;
    const sids = [_]u64{ s0, s4 };
    for (0..2) |k| {
        const rr = try srv.mux.read_stream(sids[k], &rx);
        try testing.expect(rr.fin);
        try testing.expectEqual(tx_len[k], rr.bytes);
        var tr = try codec.Reader.init(rx[0..rr.bytes]);
        const decoded = try tx_mod.Tx.read(&tr);
        try testing.expectEqual(@as(u32, 0), tr.left());
        try testing.expectEqual(tx_ids[k], digest.ids(&decoded));
    }
}
