//! Multi-stream persistent session pairing and bounded frame reassembly for Zakura `tx-relay`.
//!
//! Pure zero-heap sans-I/O helpers operating on caller-supplied byte slices so large 2 MiB
//! receive buffers never reside on the call stack or inside copied substructs.
//!
//! Provenance: Multi-stream session pairing (`PendingState`), `wire_id` conflict deferral,
//! duplicate-member rejection, and `prelude_timeout` (`3_000 ms`) expiry derived from stock
//! Zakura (`zakura-network/src/zakura/handler/service_session/state.rs`, MIT / Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const v2 = @import("../../../wire/root.zig").v2;
const wire = @import("../../../wire/root.zig").tx_relay;

/// Default timeout to complete pairing both Data (9) and State (10) member streams.
pub const default_setup_timeout_ms: u64 = 3_000;

/// Logical stream role within one `tx-relay` two-stream session.
pub const StreamRole = enum(u16) {
    data = wire.data_stream_kind,
    state = wire.state_stream_kind,

    pub fn from_kind(kind: u16) ?StreamRole {
        const role: ?StreamRole = switch (kind) {
            wire.data_stream_kind => .data,
            wire.state_stream_kind => .state,
            else => null,
        };
        assert(role == null or @intFromEnum(role.?) == kind);
        return role;
    }

    pub fn frame_cap(self: StreamRole) u32 {
        const cap: u32 = switch (self) {
            .data => wire.data_frame_cap,
            .state => wire.state_frame_cap,
        };
        assert(cap > v2.frame_header_bytes);
        return cap;
    }
};

/// Explicit error set for stream reassembly and multi-stream pairing.
pub const Error = wire.Error || error{
    BufferFull,
    DuplicateStreamMember,
    InvalidServiceSession,
    SetupDeferred,
    SetupExpired,
    StreamFinTruncated,
};

/// One arrived member stream waiting for its sibling in a multi-stream `tx-relay` offer.
pub const PendingMember = struct {
    role: StreamRole,
    stream_id: u64,
    peer_max_frame_bytes: u32,
};

/// Complete paired `tx-relay` two-stream offer ready to activate a session.
pub const PairedStreams = struct {
    wire_id: u64,
    data_stream_id: u64,
    state_stream_id: u64,
    data_peer_cap: u32,
    state_peer_cap: u32,
};

/// Outcome of arriving one member stream prelude in `SetupTracker.arrive`.
pub const ArriveResult = union(enum) {
    /// First member arrived; waiting for its sibling under `wire_id`.
    waiting,
    /// Both Data (9) and State (10) arrived with matching non-zero `wire_id`.
    complete: PairedStreams,
    /// Conflicting `wire_id` arrived while an incomplete offer was open; reset both streams
    /// neutrally and defer new offers until `retry_after_ms`.
    conflict: struct {
        dropped_stream_id: u64,
        incoming_stream_id: u64,
        retry_after_ms: u64,
    },
};

/// Bounded two-member pairing state matching stock Zakura `PendingState` for `tx-relay`.
pub const SetupTracker = struct {
    setup_timeout_ms: u64 = default_setup_timeout_ms,
    pending: ?PendingMember = null,
    pending_wire_id: u64 = 0,
    deadline_ms: u64 = 0,
    retry_after_ms: u64 = 0,

    pub fn init(setup_timeout_ms: u64) SetupTracker {
        assert(setup_timeout_ms > 0);
        const t = SetupTracker{ .setup_timeout_ms = setup_timeout_ms };
        assert(t.pending == null);
        return t;
    }

    pub fn clear(self: *SetupTracker) void {
        assert(self.setup_timeout_ms > 0);
        self.pending = null;
        self.pending_wire_id = 0;
        self.deadline_ms = 0;
        assert(self.pending == null);
    }

    /// Returns whether an incomplete offer has expired at `now_ms`, dropping it and returning
    /// the dropped stream ID so the caller can reset it and defer retries.
    pub fn expire(self: *SetupTracker, now_ms: u64) ?u64 {
        assert(self.setup_timeout_ms > 0);
        const member = self.pending orelse return null;
        if (now_ms < self.deadline_ms) return null;
        const dropped = member.stream_id;
        self.pending = null;
        self.pending_wire_id = 0;
        self.deadline_ms = 0;
        self.retry_after_ms = now_ms +| self.setup_timeout_ms;
        assert(self.retry_after_ms >= now_ms);
        return dropped;
    }

    /// Returns the next setup deadline timestamp if a partial offer is waiting.
    pub fn next_deadline_ms(self: *const SetupTracker) ?u64 {
        assert(self.setup_timeout_ms > 0);
        if (self.pending == null) return null;
        assert(self.pending_wire_id != 0);
        return self.deadline_ms;
    }

    /// Admits one validated incoming `SessionPrelude` for `stream_id` at `now_ms`.
    pub fn arrive(
        self: *SetupTracker,
        stream_id: u64,
        prelude: wire.SessionPrelude,
        now_ms: u64,
    ) Error!ArriveResult {
        try wire.validate_session_prelude(prelude);
        const role = StreamRole.from_kind(prelude.stream_kind) orelse {
            return error.InvalidStreamKind;
        };
        if (now_ms < self.retry_after_ms) return error.SetupDeferred;

        if (self.pending) |first| {
            const first_wire_id = self.pending_wire_id;
            const first_deadline = self.deadline_ms;
            self.clear();
            if (first_wire_id != prelude.wire_id) {
                self.retry_after_ms = now_ms +| self.setup_timeout_ms;
                assert(self.retry_after_ms >= now_ms);
                return .{ .conflict = .{
                    .dropped_stream_id = first.stream_id,
                    .incoming_stream_id = stream_id,
                    .retry_after_ms = self.retry_after_ms,
                } };
            }
            if (now_ms >= first_deadline) {
                self.retry_after_ms = now_ms +| self.setup_timeout_ms;
                return error.SetupExpired;
            }
            if (first.role == role) return error.DuplicateStreamMember;
            const paired = make_paired(first, .{
                .role = role,
                .stream_id = stream_id,
                .peer_max_frame_bytes = prelude.max_frame_bytes,
            }, prelude.wire_id);
            assert(paired.wire_id == prelude.wire_id);
            return .{ .complete = paired };
        }

        self.pending = .{
            .role = role,
            .stream_id = stream_id,
            .peer_max_frame_bytes = prelude.max_frame_bytes,
        };
        self.pending_wire_id = prelude.wire_id;
        self.deadline_ms = now_ms +| self.setup_timeout_ms;
        assert(self.pending != null);
        assert(self.deadline_ms >= now_ms);
        return .waiting;
    }
};

fn make_paired(a: PendingMember, b: PendingMember, wire_id: u64) PairedStreams {
    assert(a.role != b.role);
    assert(wire_id != 0);
    const data_m = if (a.role == .data) a else b;
    const state_m = if (a.role == .state) a else b;
    assert(data_m.role == .data and state_m.role == .state);
    return .{
        .wire_id = wire_id,
        .data_stream_id = data_m.stream_id,
        .state_stream_id = state_m.stream_id,
        .data_peer_cap = data_m.peer_max_frame_bytes,
        .state_peer_cap = state_m.peer_max_frame_bytes,
    };
}

/// Incremental zero-heap frame reassembler over a caller-owned slice.
/// `next_frame` borrows directly from `buf` until the subsequent `compact` or `next_frame` call.
pub const FrameReader = struct {
    buf: []u8,
    read_pos: usize = 0,
    write_pos: usize = 0,
    fin_received: bool = false,

    pub fn init(buf: []u8) FrameReader {
        assert(buf.len >= v2.frame_header_bytes);
        const r = FrameReader{ .buf = buf };
        assert(r.buffered() == 0);
        return r;
    }

    pub fn reset(self: *FrameReader) void {
        assert(self.buf.len >= v2.frame_header_bytes);
        self.read_pos = 0;
        self.write_pos = 0;
        self.fin_received = false;
        assert(self.buffered() == 0);
    }

    pub fn buffered(self: *const FrameReader) usize {
        assert(self.read_pos <= self.write_pos);
        assert(self.write_pos <= self.buf.len);
        return self.write_pos - self.read_pos;
    }

    pub fn compact(self: *FrameReader) void {
        assert(self.read_pos <= self.write_pos);
        assert(self.write_pos <= self.buf.len);
        if (self.read_pos == 0) return;
        const remaining = self.write_pos - self.read_pos;
        if (remaining > 0) {
            const src = self.buf[self.read_pos..self.write_pos];
            std.mem.copyForwards(u8, self.buf[0..remaining], src);
        }
        self.read_pos = 0;
        self.write_pos = remaining;
        assert(self.read_pos == 0);
    }

    /// Appends inbound stream bytes into `self.buf`, compacting consumed prefix first if needed.
    pub fn feed(self: *FrameReader, bytes: []const u8, fin: bool) Error!void {
        assert(self.read_pos <= self.write_pos);
        assert(self.write_pos <= self.buf.len);
        if (bytes.len > self.buf.len - self.write_pos) self.compact();
        if (bytes.len > self.buf.len - self.write_pos) return error.BufferFull;
        if (bytes.len > 0) {
            @memcpy(self.buf[self.write_pos..][0..bytes.len], bytes);
            self.write_pos += bytes.len;
        }
        if (fin) self.fin_received = true;
        assert(self.write_pos <= self.buf.len);
    }

    /// Peeks the next frame header and extracts one complete `v2.Frame` if available.
    /// Fails closed on oversize frame headers or `FIN` mid-frame (`error.StreamFinTruncated`).
    pub fn next_frame(self: *FrameReader, max_frame_bytes: u32) Error!?v2.Frame {
        assert(max_frame_bytes > v2.frame_header_bytes);
        assert(self.read_pos <= self.write_pos);
        const unread = self.buf[self.read_pos..self.write_pos];
        if (unread.len == 0) return null;
        if (unread.len < v2.frame_header_bytes) {
            if (self.fin_received) return error.StreamFinTruncated;
            return null;
        }
        const total = try v2.frame_size(unread, max_frame_bytes);
        if (unread.len < total) {
            if (self.fin_received) return error.StreamFinTruncated;
            return null;
        }
        const frame = try v2.decode_frame(unread[0..total], max_frame_bytes);
        self.read_pos += frame.consumed;
        assert(frame.consumed == total);
        assert(self.read_pos <= self.write_pos);
        return frame;
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "v2_relay_streams: SetupTracker pairs Data and State in either order" {
    var tracker = SetupTracker.init(default_setup_timeout_ms);
    const state_pre = wire.SessionPrelude{
        .stream_kind = wire.state_stream_kind,
        .stream_version = wire.state_stream_version,
        .max_frame_bytes = wire.state_frame_cap,
        .wire_id = 42,
    };
    const data_pre = wire.SessionPrelude{
        .stream_kind = wire.data_stream_kind,
        .stream_version = wire.data_stream_version,
        .max_frame_bytes = wire.data_frame_cap,
        .wire_id = 42,
    };
    try testing.expectEqual(ArriveResult.waiting, try tracker.arrive(16, state_pre, 1_000));
    try testing.expectEqual(@as(?u64, 4_000), tracker.next_deadline_ms());
    const paired = (try tracker.arrive(12, data_pre, 1_500)).complete;
    try testing.expectEqual(@as(u64, 42), paired.wire_id);
    try testing.expectEqual(@as(u64, 12), paired.data_stream_id);
    try testing.expectEqual(@as(u64, 16), paired.state_stream_id);
    try testing.expectEqual(@as(?u64, null), tracker.next_deadline_ms());
}

test "v2_relay_streams: SetupTracker rejects duplicate kind, conflict, and timeout" {
    var tracker = SetupTracker.init(3_000);
    const data_a = wire.SessionPrelude{
        .stream_kind = wire.data_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = wire.data_frame_cap,
        .wire_id = 7,
    };
    const state_b = wire.SessionPrelude{
        .stream_kind = wire.state_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = wire.state_frame_cap,
        .wire_id = 8,
    };
    _ = try tracker.arrive(4, data_a, 100);
    const conflict = (try tracker.arrive(8, state_b, 200)).conflict;
    try testing.expectEqual(@as(u64, 4), conflict.dropped_stream_id);
    try testing.expectEqual(@as(u64, 8), conflict.incoming_stream_id);
    try testing.expectEqual(@as(u64, 3_200), conflict.retry_after_ms);
    try testing.expectError(error.SetupDeferred, tracker.arrive(12, data_a, 1_000));

    _ = try tracker.arrive(12, data_a, 3_200);
    try testing.expectError(error.DuplicateStreamMember, tracker.arrive(16, data_a, 3_300));

    _ = try tracker.arrive(20, data_a, 3_400);
    try testing.expectEqual(@as(?u64, 20), tracker.expire(6_400));
    try testing.expectError(error.SetupDeferred, tracker.arrive(24, data_a, 7_000));
}

test "v2_relay_streams: FrameReader reassembles split frames and rejects truncated FIN" {
    var storage: [256]u8 = undefined;
    var reader = FrameReader.init(&storage);
    var encoded: [64]u8 = undefined;
    const frame_bytes = try wire.encode_hello_frame(
        &encoded,
        .{ .serves = 8, .max_tx_bytes = 500_000 },
        wire.state_frame_cap,
    );
    try reader.feed(frame_bytes[0..5], false);
    try testing.expectEqual(@as(?v2.Frame, null), try reader.next_frame(wire.state_frame_cap));
    try reader.feed(frame_bytes[5..11], false);
    try testing.expectEqual(@as(?v2.Frame, null), try reader.next_frame(wire.state_frame_cap));
    try reader.feed(frame_bytes[11..], false);
    const frame = (try reader.next_frame(wire.state_frame_cap)).?;
    const msg = try wire.decode_state_frame(frame);
    try testing.expectEqual(@as(u16, 8), msg.hello.serves);
    try testing.expectEqual(@as(u32, 500_000), msg.hello.max_tx_bytes);

    try reader.feed(frame_bytes[0..9], true);
    try testing.expectError(error.StreamFinTruncated, reader.next_frame(wire.state_frame_cap));
}
