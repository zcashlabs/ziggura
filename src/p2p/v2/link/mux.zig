//! Bounded QUIC `StreamMux` backpressure and rejected-stream helpers for `v2_link`.
//!
//! Pure sans-I/O, zero heap allocation, fixed-capacity structures that handle partial
//! `StreamMux.write_stream` backpressure, deferred `open_stream` under `StreamLimit`,
//! safe stream reset + `STOP_SENDING`, and draining of peer-opened unidirectional or
//! unsupported/optional streams so `StreamMux` flow control and reaping never stall.
//!
//! Provenance: QUIC stream reset, `STOP_SENDING`, and stream direction rules follow
//! RFC 9000 §2.1, §3.1–§3.5 (IETF Simplified BSD) and Zakura close codes
//! (`zakura-network/src/zakura/handler.rs`, MIT / Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const quic_streams = @import("../../../quic/root.zig").streams;
const v2 = @import("../../../wire/root.zig").v2;
const v2_exchange = @import("../exchange/root.zig");

/// Maximum outbound frame byte length staged in `PendingTx` (covers Stream 5 and Stream 6).
pub const max_tx_bytes: usize = v2.header_sync.frame_cap;

/// Fixed capacity for tracking rejected/discarded peer stream IDs without heap allocation.
pub const max_discard_streams: usize = 32;

/// Bounded per-pump chunk cap when draining bytes from rejected/unidirectional streams.
const max_discard_reads_per_slot: usize = 16;

comptime {
    assert(max_tx_bytes == 2 * 1024 * 1024 + 8);
    assert(max_tx_bytes >= v2.frame_header_bytes + v2.block_sync.block_payload_max_bytes);
    assert(max_discard_streams >= v2_exchange.max_pending_streams);
    assert(@sizeOf(PendingTx) <= 64);
}

/// Bounded FIFO ring of rejected/optional stream IDs whose inbound bytes are discarded.
pub const DiscardSet = struct {
    ids: [max_discard_streams]u64 = [_]u64{0} ** max_discard_streams,
    len: usize = 0,
    cursor: usize = 0,

    pub fn contains(self: *const DiscardSet, stream_id: u64) bool {
        assert(self.len <= max_discard_streams);
        assert(self.cursor < max_discard_streams);
        for (self.ids[0..self.len]) |id| {
            if (id == stream_id) return true;
        }
        return false;
    }

    pub fn add(self: *DiscardSet, stream_id: u64) void {
        assert(self.len <= max_discard_streams);
        if (self.contains(stream_id)) return;
        if (self.len < max_discard_streams) {
            self.ids[self.len] = stream_id;
            self.len += 1;
        } else {
            self.ids[self.cursor] = stream_id;
            self.cursor = (self.cursor + 1) % max_discard_streams;
        }
        assert(self.contains(stream_id));
    }

    pub fn remove(self: *DiscardSet, stream_id: u64) void {
        assert(self.len <= max_discard_streams);
        for (self.ids[0..self.len], 0..) |id, idx| {
            if (id == stream_id) {
                const tail = self.len - 1;
                if (idx < tail) {
                    std.mem.copyForwards(u64, self.ids[idx..tail], self.ids[idx + 1 .. self.len]);
                }
                self.len = tail;
                assert(self.len < max_discard_streams);
                return;
            }
        }
        assert(self.len <= max_discard_streams);
    }
};

/// Result of attempting to flush one staged outbound frame into `StreamMux`.
pub const FlushOutcome = enum(u8) {
    idle,
    flushed,
    backpressured,
    stream_reset,
};

/// Compact outbound stream-write state handling `StreamMux` write & open backpressure.
/// The backing `tx_buf` lives separately on `Link` so field accesses never touch a 2 MiB struct.
pub const PendingTx = struct {
    active: bool = false,
    needs_open: bool = false,
    role: v2_exchange.StreamRole = .control,
    stream_id: u64 = 0,
    pos: u32 = 0,
    len: u32 = 0,
    fin: bool = false,

    pub fn clear(self: *PendingTx) void {
        assert(self.pos <= self.len);
        self.active = false;
        self.needs_open = false;
        self.pos = 0;
        self.len = 0;
        self.fin = false;
        assert(!self.active);
    }

    /// Marks bytes already encoded into `tx_buf[0..byte_len]` as ready for `mux` delivery.
    pub fn arm(
        self: *PendingTx,
        role: v2_exchange.StreamRole,
        stream_id: u64,
        byte_len: usize,
        fin: bool,
        needs_open: bool,
    ) void {
        assert(!self.active);
        assert(byte_len <= max_tx_bytes);
        self.active = true;
        self.needs_open = needs_open;
        self.role = role;
        self.stream_id = stream_id;
        self.pos = 0;
        self.len = @intCast(byte_len);
        self.fin = fin;
        assert(self.pos <= self.len);
    }

    /// Flushes staged bytes from `tx_buf` into `mux`, preserving partial progress on backpressure.
    pub fn flush(
        self: *PendingTx,
        tx_buf: []const u8,
        mux: *quic_streams.StreamMux,
        bytes_written_out: *u64,
    ) quic_streams.Error!FlushOutcome {
        assert(self.pos <= self.len);
        assert(self.len <= tx_buf.len);
        if (!self.active) return .idle;
        if (self.needs_open) {
            const opened = mux.open_stream(.bidi) catch |err| switch (err) {
                error.StreamLimit, error.StreamTableFull => return .backpressured,
                else => return err,
            };
            if (opened != self.stream_id) return error.InvalidStreamId;
            self.needs_open = false;
        }
        if (self.pos < self.len) {
            const slice = tx_buf[self.pos..self.len];
            const written = mux.write_stream(self.stream_id, slice) catch |err| {
                return switch (err) {
                    error.StreamReset, error.StreamClosed, error.StreamNotFound => blk: {
                        self.clear();
                        break :blk .stream_reset;
                    },
                    else => err,
                };
            };
            self.pos += written;
            bytes_written_out.* +|= written;
            if (self.pos < self.len) {
                assert(self.active);
                return .backpressured;
            }
        }
        if (self.fin) {
            mux.finish_stream(self.stream_id) catch |err| switch (err) {
                error.StreamReset, error.StreamClosed, error.StreamNotFound => {
                    self.clear();
                    return .stream_reset;
                },
                else => return err,
            };
        }
        self.clear();
        assert(!self.active);
        return .flushed;
    }
};

/// Resets send half and sends `STOP_SENDING` on recv half of `stream_id`, ignoring terminal states.
pub fn abort_mux_stream(mux: *quic_streams.StreamMux, stream_id: u64, error_code: u32) void {
    assert(stream_id <= quic_streams.max_quic_offset);
    assert(error_code <= quic_streams.max_quic_offset);
    mux.reset_stream(stream_id, error_code) catch {};
    mux.stop_sending(stream_id, error_code) catch {};
}

/// Drains and stops peer unidirectional streams and rejected bidi streams so `mux` never stalls.
pub fn drain_ignored_streams(
    mux: *quic_streams.StreamMux,
    discards: *DiscardSet,
    scratch: []u8,
) void {
    assert(scratch.len > 0);
    assert(discards.len <= max_discard_streams);
    for (mux.streams) |*slot| {
        if (!slot.active) continue;
        const sid = slot.stream_id;
        const is_peer_uni = !quic_streams.is_local_initiated(mux.config.role, sid) and
            quic_streams.stream_direction(sid) == .uni;
        const is_discarded = discards.contains(sid);
        if (!is_peer_uni and !is_discarded) continue;

        if (is_peer_uni) {
            mux.stop_sending(sid, v2_exchange.control.close_unknown_stream) catch {};
        }
        drain_one_ignored(mux, sid, scratch);
    }
}

fn drain_one_ignored(mux: *quic_streams.StreamMux, stream_id: u64, scratch: []u8) void {
    assert(scratch.len > 0);
    const info = mux.stream_info(stream_id) catch return;
    if (info.recv_state) |rs| {
        switch (rs) {
            .reset_recvd => {
                _ = mux.ack_reset(stream_id) catch {};
            },
            .recv, .size_known, .data_recvd => {
                for (0..max_discard_reads_per_slot) |_| {
                    const res = mux.read_stream(stream_id, scratch) catch break;
                    if (res.fin or res.bytes == 0) break;
                }
            },
            .data_read, .reset_read => {},
        }
    }
    assert(stream_id <= quic_streams.max_quic_offset);
}
