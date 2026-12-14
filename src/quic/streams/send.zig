//! Per-stream transmit state. The send ring retains bytes until they are acknowledged.
const std = @import("std");
const assert = std.debug.assert;
const protocol = @import("protocol.zig");
const RangeSet = @import("range_set.zig").RangeSet;
const max_quic_offset = protocol.max_quic_offset;
const max_stream_buffer_bytes = protocol.max_stream_buffer_bytes;
const min_send_ranges_per_stream = protocol.min_send_ranges_per_stream;
const SendState = protocol.SendState;
const ByteRange = protocol.ByteRange;
const Error = protocol.Error;

/// Per-stream send buffer, range tracker, and RFC 9000 §3.1 send state machine.
pub const SendStream = struct {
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

    pub fn init(storage: []u8, range_pool: []ByteRange, initial_peer_limit: u64) SendStream {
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

    pub fn buffered_bytes(self: *const SendStream) u32 {
        assert(self.write_offset >= self.ack_offset);
        const diff = self.write_offset - self.ack_offset;
        assert(diff <= self.storage.len);
        return @intCast(diff);
    }

    pub fn write(self: *SendStream, data: []const u8) Error!u32 {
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

    pub fn finish(self: *SendStream) Error!void {
        self.assert_invariants();
        if (self.state == .reset_sent or self.state == .reset_recvd) return error.StreamReset;
        if (self.fin_queued or self.state == .data_sent or self.state == .data_recvd) return;
        self.fin_queued = true;
        if (self.state == .ready) self.state = .send;
        assert(self.fin_queued);
        assert(self.state == .send);
        self.assert_invariants();
    }

    pub fn reset(self: *SendStream, app_error_code: u64) Error!void {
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

    pub fn on_stop_sending(self: *SendStream, app_error_code: u64) void {
        assert(app_error_code <= max_quic_offset);
        if (self.stop_sending_recvd == null) self.stop_sending_recvd = app_error_code;
        switch (self.state) {
            .ready, .send, .data_sent => self.abort_with_reset(app_error_code),
            .data_recvd, .reset_sent, .reset_recvd => {},
        }
        assert(self.stop_sending_recvd != null);
        self.assert_invariants();
    }

    pub fn on_max_stream_data(self: *SendStream, limit: u64) void {
        assert(limit <= max_quic_offset);
        if (limit > self.peer_max_data) {
            self.peer_max_data = limit;
            self.send_stream_data_blocked = false;
        }
        assert(self.peer_max_data >= self.sent_high);
        self.assert_invariants();
    }

    pub fn on_range_acked(self: *SendStream, start: u64, end: u64, fin: bool) void {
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

    pub fn on_range_lost(self: *SendStream, start: u64, end: u64, fin: bool) void {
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
    pub fn peek_ring_segment(self: *const SendStream, logical_start: u64, want: u32) []const u8 {
        assert(logical_start >= self.ack_offset);
        assert(logical_start + want <= self.write_offset);
        if (want == 0) return &.{};
        const cap: u32 = @intCast(self.storage.len);
        const start: u32 = @intCast(logical_start % cap);
        const len: u32 = @min(want, cap - start);
        assert(len > 0 and start + len <= cap);
        return self.storage[start .. start + len];
    }

    pub fn assert_invariants(self: *const SendStream) void {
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

    pub fn has_pending(tx: *const SendStream, conn_room: u64, conn_can_block: bool) bool {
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
};
