//! Bounded QUIC `StreamMux` transport, prelude-handoff, and discard helpers for `v2_relay_link`.
//!
//! Pure sans-I/O, zero heap allocation, fixed-capacity helpers ensuring `v2_relay_link` never
//! steals, drains, or resets streams owned by `v2_link` (control 0, header sync 5, block sync 6)
//! and vice versa. Keeps `PendingTx` tiny (<= 64 B) separated from `tx_buf` on `Adapter` so
//! Debug x86_64 stack frames never copy 2 MiB buffers.
//!
//! Provenance and licensing:
//! - QUIC stream opening, reset, `STOP_SENDING`, and direction rules: IETF RFC 9000 §2.1,
//!   §3.1–§3.5 (IETF Simplified BSD).
//! - Zakura multi-stream 21-byte prelude (`StreamPrelude` 13 B + non-zero `wire_id` 8 B LE)
//!   and close codes: stock Zakura (`zakura-network/src/zakura/handler/{mod.rs,
//!   service_session.rs}`, dual-licensed MIT / Apache-2.0) and local `src/p2p/v2/link/mux.zig`.

const std = @import("std");
const assert = std.debug.assert;
const quic_streams = @import("../../../quic/root.zig").streams;
const v2 = @import("../../../wire/root.zig").v2;
const v2_relay = @import("root.zig");

/// Maximum outbound frame byte length staged in `Adapter.tx_buf` (covers full 2 MiB `Tx`).
pub const max_tx_bytes: usize = v2_relay.data_frame_cap;

/// Fixed capacity of relay-owned rejected/reset streams drained locally without touching `v2_link`.
pub const max_discard_streams: usize = 16;

/// Bounded concurrent incoming relay streams awaiting their 21-byte multi-stream prelude.
pub const max_pending_preludes: usize = 4;

/// Bounded per-slot trailing byte storage for bytes coalesced immediately after a 21-byte prelude.
pub const max_prelude_tail_bytes: usize = 4096;

/// Bounded per-pump chunk reads when draining a discarded relay stream.
const max_discard_reads_per_slot: usize = 16;

comptime {
    assert(max_tx_bytes == 2_004_096);
    assert(max_tx_bytes >= v2.frame_header_bytes + v2_relay.wire.tx_payload_max_bytes);
    assert(max_prelude_tail_bytes >= v2_relay.wire.session_prelude_bytes);
    assert(@sizeOf(PendingTx) <= 64);
}

/// High-level stream-kind classification separating `v2_link` streams from `v2_relay_link` streams.
pub const StreamKindClass = enum(u8) {
    control,
    sync,
    tx_relay,
    other,
};

/// Classifies a decoded `StreamPrelude.stream_kind` so routers never misroute streams.
pub fn classify_stream_kind(stream_kind: u16) StreamKindClass {
    const class: StreamKindClass = switch (stream_kind) {
        0 => .control,
        v2.header_sync.stream_kind, v2.block_sync.stream_kind => .sync,
        v2_relay.data_stream_kind, v2_relay.state_stream_kind => .tx_relay,
        else => .other,
    };
    assert(class != .tx_relay or
        stream_kind == v2_relay.data_stream_kind or
        stream_kind == v2_relay.state_stream_kind);
    return class;
}

/// Bounded ring of ONLY relay-owned discarded/reset stream IDs so `v2_link` streams are untouched.
pub const DiscardSet = struct {
    ids: [max_discard_streams]u64 = [_]u64{0} ** max_discard_streams,
    len: usize = 0,
    cursor: usize = 0,

    pub fn clear(self: *DiscardSet) void {
        self.len = 0;
        self.cursor = 0;
        assert(self.len == 0);
        assert(self.cursor == 0);
    }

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

    /// Drains ONLY stream IDs in this set so `StreamMux` reaps them without touching `v2_link`.
    pub fn drain(self: *DiscardSet, mux: *quic_streams.StreamMux, scratch: []u8) void {
        assert(self.len <= max_discard_streams);
        assert(scratch.len > 0);
        var write_idx: usize = 0;
        for (0..self.len) |i| {
            const sid = self.ids[i];
            if (drain_one_discard(mux, sid, scratch)) {
                self.ids[write_idx] = sid;
                write_idx += 1;
            }
        }
        self.len = write_idx;
        if (self.cursor >= self.len and self.len > 0) self.cursor = 0;
        assert(self.len <= max_discard_streams);
    }
};

fn drain_one_discard(mux: *quic_streams.StreamMux, stream_id: u64, scratch: []u8) bool {
    assert(scratch.len > 0);
    const info = mux.stream_info(stream_id) catch return false;
    const rs = info.recv_state orelse return false;
    switch (rs) {
        .reset_recvd => {
            _ = mux.ack_reset(stream_id) catch {};
            return false;
        },
        .recv, .size_known, .data_recvd => {
            for (0..max_discard_reads_per_slot) |_| {
                const res = mux.read_stream(stream_id, scratch) catch return false;
                if (res.fin) return false;
                if (res.bytes == 0) break;
            }
            assert(stream_id <= quic_streams.max_quic_offset);
            return true;
        },
        .data_read, .reset_read => return false,
    }
}

/// Resets send half and sends `STOP_SENDING` on recv half of one relay stream.
pub fn abort_mux_stream(mux: *quic_streams.StreamMux, stream_id: u64, error_code: u32) void {
    assert(stream_id <= quic_streams.max_quic_offset);
    assert(error_code <= quic_streams.max_quic_offset);
    mux.reset_stream(stream_id, error_code) catch {};
    mux.stop_sending(stream_id, error_code) catch {};
}

/// Result returned by `PendingTx.flush`.
pub const FlushResult = struct {
    status: FlushStatus,
    opened_stream_id: ?u64 = null,
    opened_role: v2_relay.StreamRole = .data,
    flushed_have: bool = false,
    reset_stream_id: ?u64 = null,
};

pub const FlushStatus = enum(u8) {
    idle,
    flushed,
    backpressured,
    stream_reset,
};

/// Compact outbound stream-write state supporting deferred `open_stream(.bidi)` and backpressure.
pub const PendingTx = struct {
    active: bool = false,
    needs_open: bool = false,
    is_have: bool = false,
    role: v2_relay.StreamRole = .data,
    stream_id: u64 = 0,
    pos: u32 = 0,
    len: u32 = 0,

    pub fn clear(self: *PendingTx) void {
        assert(self.pos <= self.len);
        self.active = false;
        self.needs_open = false;
        self.is_have = false;
        self.stream_id = 0;
        self.pos = 0;
        self.len = 0;
        assert(!self.active);
    }

    pub fn arm_open(self: *PendingTx, role: v2_relay.StreamRole, byte_len: usize) void {
        assert(!self.active);
        assert(byte_len == v2_relay.wire.session_prelude_bytes);
        self.active = true;
        self.needs_open = true;
        self.is_have = false;
        self.role = role;
        self.stream_id = 0;
        self.pos = 0;
        self.len = @intCast(byte_len);
        assert(self.pos <= self.len);
    }

    pub fn arm_write(
        self: *PendingTx,
        role: v2_relay.StreamRole,
        stream_id: u64,
        byte_len: usize,
        is_have: bool,
    ) void {
        assert(!self.active);
        assert(byte_len > 0 and byte_len <= max_tx_bytes);
        self.active = true;
        self.needs_open = false;
        self.is_have = is_have;
        self.role = role;
        self.stream_id = stream_id;
        self.pos = 0;
        self.len = @intCast(byte_len);
        assert(self.pos <= self.len);
    }

    /// Flushes staged bytes from `tx_buf` into `mux`, dynamically opening a bidi stream if armed.
    pub fn flush(
        self: *PendingTx,
        tx_buf: []const u8,
        mux: *quic_streams.StreamMux,
        bytes_written_out: *u64,
    ) quic_streams.Error!FlushResult {
        assert(self.pos <= self.len);
        assert(self.len <= tx_buf.len);
        if (!self.active) return .{ .status = .idle };

        var opened_id: ?u64 = null;
        if (self.needs_open) {
            const sid = mux.open_stream(.bidi) catch |err| switch (err) {
                error.StreamLimit, error.StreamTableFull => {
                    return .{ .status = .backpressured };
                },
                else => return err,
            };
            self.stream_id = sid;
            self.needs_open = false;
            opened_id = sid;
        }
        const sid = self.stream_id;
        const written = mux.write_stream(sid, tx_buf[self.pos..self.len]) catch |err| {
            return switch (err) {
                error.StreamReset, error.StreamClosed, error.StreamNotFound => blk: {
                    self.clear();
                    break :blk .{
                        .status = .stream_reset,
                        .opened_stream_id = opened_id,
                        .opened_role = self.role,
                        .reset_stream_id = sid,
                    };
                },
                else => err,
            };
        };
        self.pos += written;
        bytes_written_out.* +|= written;
        if (self.pos < self.len) {
            return .{
                .status = .backpressured,
                .opened_stream_id = opened_id,
                .opened_role = self.role,
            };
        }
        const was_have = self.is_have;
        const role = self.role;
        self.clear();
        assert(!self.active);
        return .{
            .status = .flushed,
            .opened_stream_id = opened_id,
            .opened_role = role,
            .flushed_have = was_have,
        };
    }
};

/// Errors returned by `PreludeCollector`.
pub const CollectorError = v2_relay.wire.Error || error{
    CollectorFull,
    DuplicateStreamId,
    TailBufferFull,
};

/// One complete decoded incoming relay stream prelude plus any coalesced trailing bytes.
pub const ReadyPrelude = struct {
    stream_id: u64,
    prelude: v2_relay.SessionPrelude,
    tail_len: u16,
    fin: bool,
};

const PreludeSlot = struct {
    active: bool = false,
    stream_id: u64 = 0,
    started_ms: u64 = 0,
    has_base_prelude: bool = false,
    base_prelude: v2.StreamPrelude = undefined,
    buf_len: u16 = 0,
    fin: bool = false,
    buf: [max_prelude_tail_bytes]u8 = undefined,
};

/// Collects multi-stream 21-byte preludes for both `v2_link` 13-byte handoffs and raw mux streams.
pub const PreludeCollector = struct {
    slots: [max_pending_preludes]PreludeSlot = undefined,
    active_count: u8 = 0,

    pub fn clear(self: *PreludeCollector) void {
        for (&self.slots) |*slot| {
            slot.active = false;
            slot.stream_id = 0;
            slot.buf_len = 0;
            slot.fin = false;
        }
        self.active_count = 0;
        assert(self.active_count == 0);
        assert(self.slots.len == max_pending_preludes);
    }

    pub fn contains(self: *const PreludeCollector, stream_id: u64) bool {
        assert(self.active_count <= max_pending_preludes);
        const found = self.find_index(stream_id) != null;
        assert(!found or self.active_count > 0);
        return found;
    }

    /// Registers a `v2_link`-delegated relay stream whose 13-byte `StreamPrelude` was already read.
    pub fn add_handoff(
        self: *PreludeCollector,
        stream_id: u64,
        base: v2.StreamPrelude,
        tail: []const u8,
        fin: bool,
        now_ms: u64,
    ) CollectorError!void {
        if (self.contains(stream_id)) return error.DuplicateStreamId;
        if (base.request_id != null) return error.UnexpectedRequestId;
        if (tail.len > max_prelude_tail_bytes) return error.TailBufferFull;
        const idx = self.alloc_slot() orelse return error.CollectorFull;
        const slot = &self.slots[idx];
        slot.active = true;
        slot.stream_id = stream_id;
        slot.started_ms = now_ms;
        slot.has_base_prelude = true;
        slot.base_prelude = base;
        slot.buf_len = @intCast(tail.len);
        slot.fin = fin;
        if (tail.len > 0) @memcpy(slot.buf[0..tail.len], tail);
        self.active_count += 1;
        assert(self.active_count <= max_pending_preludes);
    }

    /// Registers a raw peer-opened relay stream before any prelude bytes are read from `mux`.
    pub fn add_raw(self: *PreludeCollector, stream_id: u64, now_ms: u64) CollectorError!void {
        if (self.contains(stream_id)) return error.DuplicateStreamId;
        const idx = self.alloc_slot() orelse return error.CollectorFull;
        const slot = &self.slots[idx];
        slot.active = true;
        slot.stream_id = stream_id;
        slot.started_ms = now_ms;
        slot.has_base_prelude = false;
        slot.buf_len = 0;
        slot.fin = false;
        self.active_count += 1;
        assert(self.active_count <= max_pending_preludes);
    }

    /// Appends newly read bytes from `mux` for `stream_id`.
    pub fn feed(
        self: *PreludeCollector,
        stream_id: u64,
        bytes: []const u8,
        fin: bool,
    ) CollectorError!void {
        const idx = self.find_index(stream_id) orelse return;
        const slot = &self.slots[idx];
        assert(slot.active);
        if (bytes.len > max_prelude_tail_bytes - slot.buf_len) return error.TailBufferFull;
        if (bytes.len > 0) {
            @memcpy(slot.buf[slot.buf_len..][0..bytes.len], bytes);
            slot.buf_len += @intCast(bytes.len);
        }
        if (fin) slot.fin = true;
        assert(slot.buf_len <= max_prelude_tail_bytes);
    }

    /// Attempts to finish decoding the prelude in slot `idx`, copying any trailing frame bytes
    /// into `tail_out` and releasing the slot. Returns `null` if more bytes are still needed.
    pub fn try_take_ready(
        self: *PreludeCollector,
        idx: usize,
        tail_out: []u8,
    ) CollectorError!?ReadyPrelude {
        assert(idx < max_pending_preludes);
        const slot = &self.slots[idx];
        if (!slot.active) return null;

        const need: usize = if (slot.has_base_prelude)
            v2_relay.wire.wire_id_bytes
        else
            v2_relay.wire.session_prelude_bytes;
        if (slot.buf_len < need) {
            if (slot.fin) {
                self.release_slot(idx);
                return error.Truncated;
            }
            return null;
        }
        const prelude = self.decode_slot_prelude(slot) catch |err| {
            self.release_slot(idx);
            return err;
        };
        const tail_len: usize = slot.buf_len - need;
        if (tail_len > tail_out.len) {
            self.release_slot(idx);
            return error.TailBufferFull;
        }
        if (tail_len > 0) @memcpy(tail_out[0..tail_len], slot.buf[need..slot.buf_len]);
        const res = ReadyPrelude{
            .stream_id = slot.stream_id,
            .prelude = prelude,
            .tail_len = @intCast(tail_len),
            .fin = slot.fin,
        };
        self.release_slot(idx);
        assert(!self.slots[idx].active);
        return res;
    }

    /// Removes and returns one expired incomplete prelude stream ID, if any exceeded timeout.
    pub fn expire_one(self: *PreludeCollector, now_ms: u64, timeout_ms: u64) ?u64 {
        assert(timeout_ms > 0);
        for (&self.slots, 0..) |*slot, i| {
            if (slot.active and now_ms >= slot.started_ms +| timeout_ms) {
                const sid = slot.stream_id;
                self.release_slot(i);
                assert(!self.slots[i].active);
                return sid;
            }
        }
        return null;
    }

    pub fn remove(self: *PreludeCollector, stream_id: u64) bool {
        const idx = self.find_index(stream_id) orelse return false;
        self.release_slot(idx);
        assert(!self.contains(stream_id));
        return true;
    }

    pub fn earliest_deadline_ms(self: *const PreludeCollector, timeout_ms: u64) ?u64 {
        assert(timeout_ms > 0);
        var earliest: ?u64 = null;
        for (&self.slots) |*slot| {
            if (!slot.active) continue;
            const d = slot.started_ms +| timeout_ms;
            earliest = if (earliest) |cur| @min(cur, d) else d;
        }
        assert(self.active_count == 0 or earliest != null);
        return earliest;
    }

    fn decode_slot_prelude(
        self: *const PreludeCollector,
        slot: *const PreludeSlot,
    ) CollectorError!v2_relay.SessionPrelude {
        _ = self;
        assert(slot.active);
        if (slot.has_base_prelude) {
            const wire_id = std.mem.readInt(u64, slot.buf[0..8], .little);
            const parsed = v2_relay.SessionPrelude{
                .stream_kind = slot.base_prelude.stream_kind,
                .stream_version = slot.base_prelude.stream_version,
                .max_frame_bytes = slot.base_prelude.max_frame_bytes,
                .wire_id = wire_id,
            };
            try v2_relay.wire.validate_session_prelude(parsed);
            assert(parsed.wire_id != 0);
            return parsed;
        }
        const parsed = try v2_relay.wire.decode_session_prelude(
            slot.buf[0..v2_relay.wire.session_prelude_bytes],
        );
        assert(parsed.wire_id != 0);
        return parsed;
    }

    fn alloc_slot(self: *const PreludeCollector) ?usize {
        assert(self.active_count <= max_pending_preludes);
        for (&self.slots, 0..) |*slot, i| {
            if (!slot.active) return i;
        }
        return null;
    }

    fn find_index(self: *const PreludeCollector, stream_id: u64) ?usize {
        assert(self.active_count <= max_pending_preludes);
        for (&self.slots, 0..) |*slot, i| {
            if (slot.active and slot.stream_id == stream_id) return i;
        }
        return null;
    }

    fn release_slot(self: *PreludeCollector, idx: usize) void {
        assert(idx < max_pending_preludes);
        assert(self.slots[idx].active);
        self.slots[idx].active = false;
        self.slots[idx].stream_id = 0;
        self.slots[idx].buf_len = 0;
        self.slots[idx].fin = false;
        self.active_count -= 1;
        assert(self.active_count < max_pending_preludes);
    }
};

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "v2_relay_link_mux: classify_stream_kind separates control, sync, and tx_relay" {
    try testing.expectEqual(StreamKindClass.control, classify_stream_kind(0));
    try testing.expectEqual(StreamKindClass.sync, classify_stream_kind(5));
    try testing.expectEqual(StreamKindClass.sync, classify_stream_kind(6));
    try testing.expectEqual(StreamKindClass.tx_relay, classify_stream_kind(9));
    try testing.expectEqual(StreamKindClass.tx_relay, classify_stream_kind(10));
    try testing.expectEqual(StreamKindClass.other, classify_stream_kind(4));
    try testing.expectEqual(StreamKindClass.other, classify_stream_kind(11));
}

test "v2_relay_link_mux: PreludeCollector handles split handoff and raw 21-byte preludes" {
    const col = try testing.allocator.create(PreludeCollector);
    defer testing.allocator.destroy(col);
    col.clear();
    var encoded: [64]u8 = undefined;
    const expected = v2_relay.SessionPrelude{
        .stream_kind = v2_relay.state_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = v2_relay.state_frame_cap,
        .wire_id = 0x1122_3344_5566_7788,
    };
    const raw = try v2_relay.wire.encode_session_prelude(&encoded, expected);
    const hello = try v2_relay.wire.encode_hello_frame(
        encoded[21..],
        .{ .serves = 16, .max_tx_bytes = v2_relay.wire.max_tx_bytes },
        v2_relay.state_frame_cap,
    );
    const base = try v2.decode_stream_prelude(raw[0..13]);

    // Handoff with 3 bytes of wire_id, then remaining 5 + coalesced Hello frame.
    try col.add_handoff(12, base, raw[13..16], false, 1_000);
    var tail: [64]u8 = undefined;
    try testing.expectEqual(@as(?ReadyPrelude, null), try col.try_take_ready(0, &tail));
    try col.feed(12, raw[16..21], false);
    try col.feed(12, hello, false);
    const ready = (try col.try_take_ready(0, &tail)).?;
    try testing.expectEqual(@as(u64, 12), ready.stream_id);
    try testing.expectEqual(expected, ready.prelude);
    try testing.expectEqual(hello.len, ready.tail_len);
    try testing.expectEqualSlices(u8, hello, tail[0..ready.tail_len]);

    // Raw 21-byte admission 1 byte at a time.
    try col.add_raw(16, 1_100);
    for (0..20) |i| {
        try col.feed(16, raw[i .. i + 1], false);
        try testing.expectEqual(@as(?ReadyPrelude, null), try col.try_take_ready(0, &tail));
    }
    try col.feed(16, raw[20..21], false);
    const ready2 = (try col.try_take_ready(0, &tail)).?;
    try testing.expectEqual(expected, ready2.prelude);
    try testing.expectEqual(@as(u16, 0), ready2.tail_len);
}

test "v2_relay_link_mux: PreludeCollector rejects truncated FIN and expires stalled preludes" {
    const col = try testing.allocator.create(PreludeCollector);
    defer testing.allocator.destroy(col);
    col.clear();
    try col.add_raw(20, 1_000);
    try col.feed(20, "ZKST", true);
    var tail: [64]u8 = undefined;
    try testing.expectError(error.Truncated, col.try_take_ready(0, &tail));
    try testing.expectEqual(@as(u8, 0), col.active_count);

    try col.add_raw(24, 2_000);
    try testing.expectEqual(@as(?u64, 5_000), col.earliest_deadline_ms(3_000));
    try testing.expectEqual(@as(?u64, null), col.expire_one(4_999, 3_000));
    try testing.expectEqual(@as(?u64, 24), col.expire_one(5_000, 3_000));
    try testing.expectEqual(@as(u8, 0), col.active_count);
}
