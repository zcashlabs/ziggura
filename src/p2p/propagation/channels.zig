//! Pure sans-I/O `quic_streams.StreamMux` two-channel adapter for native Zakura BPv1
//! (stream version 2: Control kind 11, Data kind 12, capability `1 << 13`).
//!
//! Provenance & Licenses:
//! - BPv1 `SessionPolicy { opening: SessionOpening::EitherSide, reopen: true }`, deterministic
//!   symmetric opener tiebreak (`local_node_id < remote_node_id`), two-stream persistent layout
//!   (`BPV1_CONTROL_KIND = 11`, `BPV1_DATA_KIND = 12`, `BPV1_STREAM_VERSION = 2`), 21-byte
//!   multi-stream preludes (`StreamPrelude || u64le(wire_id)`), paired offer assembly with
//!   `setup_timeout`, conflict deferral, paired stream teardown, and exponential reopen backoff
//!   (`250 ms..8 s`) are derived from stock Zakura (`zakura-network/src/zakura/{bpv1/service.rs,
//!   bpv1/wire.rs,handler/service_session.rs,handler/service_session/state.rs}`, MIT OR
//!   Apache-2.0).
//! - QUIC stream IDs, flow-control backpressure, and reset handling follow RFC 9000 §§2.1–4.6
//!   (IETF Simplified BSD) via local `src/quic/streams.zig` and `src/wire/propagation/wire.zig`.
//!
//! Integration contract:
//! - Activate only when `ControlHello`/`ControlAck` mutually negotiate `bp_wire.capability`
//!   (`1 << 13`; bit `1 << 12` is retired).
//! - Caller allocates `Channels` once (`@sizeOf(Channels) ~ 3.83 MiB <= 8 MiB`) and calls `init`.
//! - `v2_link`'s 13-byte prelude sniffer passes peer-opened kind 11 / kind 12 streams via
//!   `accept(stream_id, prefix, now_ms)` without consuming byte 13+ (`wire_id` + frames).
//! - `v2_link` skips streams where `channels.owns_stream(sid)` is true.
//! - Zero-copy RX: `next_control()` / `next_data()` borrow directly from fixed `control_rx` /
//!   `data_rx` until `consume_control()` / `consume_data()` releases the slot.
//! - Zero-copy TX: `send_*` methods encode directly into fixed `control_tx` / `data_tx`.

const std = @import("std");
const assert = std.debug.assert;
const codec = @import("../../wire/root.zig").v2.codec;
const wire = @import("../../wire/root.zig").propagation.wire;
const quic_streams = @import("../../quic/root.zig").streams;

pub const Role = quic_streams.Role;

/// Stock Zakura BPv1 stream constants and close codes (`handler.rs`, `service_session/state.rs`).
pub const capability: u64 = wire.capability;
pub const control_stream_kind: u16 = wire.control_stream_kind;
pub const data_stream_kind: u16 = wire.data_stream_kind;
pub const stream_version: u16 = wire.stream_version;
pub const default_setup_timeout_ms: u64 = 3_000;
pub const reopen_backoff_base_ms: u64 = 250;
pub const reopen_backoff_max_ms: u64 = 8_000;

pub const close_neutral: u32 = 0;
pub const close_resource: u32 = 1;
pub const close_bad_prelude: u32 = 2;
pub const close_oversize: u32 = 4;

const max_reset_queue: usize = 8;
const max_rx_reads_per_pump: usize = 32;

comptime {
    assert(capability == (@as(u64, 1) << 13));
    assert(control_stream_kind == 11 and data_stream_kind == 12 and stream_version == 2);
    assert(wire.control_frame_cap == 59 and wire.data_frame_cap == 2_006_286);
    assert(@sizeOf(Channels) <= 8 * 1024 * 1024);
}

/// Lifecycle phase of the paired BPv1 channels.
pub const Phase = enum(u8) {
    uninitialized = 0,
    awaiting_streams,
    active,
    closed,
};

/// Reason recorded when `Channels` fails closed on a protocol or prelude fault.
pub const CloseReason = enum(u8) {
    none = 0,
    local_shutdown,
    bad_prelude,
    oversize_frame,
    protocol_fault,
};

/// Close directive returned by `Channels.close_info()`.
pub const CloseAction = struct {
    error_code: u32,
    reason: CloseReason,
};

/// Explicit fail-closed error set for `Channels`.
pub const Error = wire.Error || quic_streams.Error || error{
    AlreadyClosed,
    InvalidConfig,
    NotActive,
    NotInitialized,
    RoleMismatch,
    SelfPeer,
    TxBusy,
};

/// Static configuration passed to `Channels.init`.
pub const Config = struct {
    role: Role,
    local_node_id: [32]u8,
    remote_node_id: [32]u8,
    initial_wire_id: u64 = 1,
    negotiated_max_frame_bytes: u32 = wire.data_frame_cap,
    setup_timeout_ms: u64 = default_setup_timeout_ms,
    auto_reopen: bool = true,
};

/// Cumulative diagnostics exposed by `Channels.stats()`.
pub const Stats = struct {
    phase: Phase = .uninitialized,
    generation: u64 = 0,
    collision_winner: bool = false,
    control_stream_id: ?u64 = null,
    data_stream_id: ?u64 = null,
    sessions_opened_local: u32 = 0,
    sessions_accepted_remote: u32 = 0,
    collisions_parked: u32 = 0,
    offers_rejected: u32 = 0,
    stream_resets: u32 = 0,
    control_frames_in: u64 = 0,
    control_frames_out: u64 = 0,
    data_frames_in: u64 = 0,
    data_frames_out: u64 = 0,
    bytes_read: u64 = 0,
    bytes_written: u64 = 0,
    tx_backpressure_events: u32 = 0,
};

const PendingMember = struct {
    active: bool = false,
    stream_id: u64 = 0,
    kind: u16 = 0,
    peer_frame_cap: u32 = 0,
    opened_ms: u64 = 0,
    wire_id_len: u8 = 0,
    wire_id_buf: [8]u8 = @splat(0),
    wire_id: u64 = 0,

    fn clear(self: *PendingMember) void {
        self.* = .{};
        assert(!self.active and self.wire_id_len == 0);
        assert(self.wire_id == 0);
    }
};

const ResetEntry = struct {
    stream_id: u64 = 0,
    error_code: u32 = 0,
};

/// Deterministic stock Zakura `EitherSide` opener tiebreak (`local_node_id < remote_node_id`).
pub fn i_open_collision_winner(local_node_id: [32]u8, remote_node_id: [32]u8) bool {
    const ord = std.mem.order(u8, &local_node_id, &remote_node_id);
    assert(ord != .eq);
    const wins = ord == .lt;
    assert(wins == (std.mem.order(u8, &remote_node_id, &local_node_id) == .gt));
    return wins;
}

/// Pure bounded two-channel `StreamMux` adapter for BPv1 Control (11) + Data (12) v2.
///
/// Allocate once in caller storage (`~3.83 MiB <= 8 MiB`) and initialize in-place via `init`.
pub const Channels = struct {
    phase: Phase = .uninitialized,
    role: Role = .client,
    collision_winner: bool = false,
    auto_reopen: bool = true,
    setup_timeout_ms: u64 = default_setup_timeout_ms,
    inbound_control_cap: u32 = wire.control_frame_cap,
    inbound_data_cap: u32 = wire.data_frame_cap,
    outbound_control_cap: u32 = wire.control_frame_cap,
    outbound_data_cap: u32 = wire.data_frame_cap,

    generation: u64 = 0,
    opened_locally: bool = false,
    next_wire_id: u64 = 1,
    reopen_attempts: u8 = 0,
    next_open_ms: u64 = 0,
    offer_defer_until_ms: u64 = 0,

    // Active paired generation streams (both non-null iff `phase == .active`).
    control_stream_id: ?u64 = null,
    data_stream_id: ?u64 = null,

    // Partial local-open state when Control opened before Data had stream credit.
    local_open_control_id: ?u64 = null,
    local_open_wire_id: u64 = 0,
    local_open_started_ms: u64 = 0,

    // Inbound pending offer slots (0 = control kind 11, 1 = data kind 12) + offer deadline.
    pending: [2]PendingMember = .{ .{}, .{} },
    pending_deadline_ms: u64 = 0,

    // Streams awaiting `reset_stream` + `stop_sending` on next `pump`.
    resets: [max_reset_queue]ResetEntry = [_]ResetEntry{.{}} ** max_reset_queue,
    reset_len: u8 = 0,

    // Per-channel RX frame assembly & zero-copy decoded slot cursors.
    ctrl_rx_len: u32 = 0,
    ctrl_rx_target: u32 = 0,
    ctrl_msg: ?wire.ControlMessage = null,
    data_rx_len: u32 = 0,
    data_rx_target: u32 = 0,
    data_msg: ?wire.DataMessage = null,

    // Per-channel TX flush cursors (encoded directly in-place into `control_tx` / `data_tx`).
    ctrl_tx_pos: u32 = 0,
    ctrl_tx_len: u32 = 0,
    data_tx_pos: u32 = 0,
    data_tx_len: u32 = 0,

    close_action: ?CloseAction = null,
    progress: Stats = .{},

    // Fixed RX/TX buffers kept top-level (never copied by value on Debug stack).
    control_rx: [wire.control_frame_cap]u8 = undefined,
    control_tx: [wire.control_frame_cap]u8 = undefined,
    data_rx: [wire.data_frame_cap]u8 = undefined,
    data_tx: [wire.data_frame_cap]u8 = undefined,

    /// Initializes `self` in-place with zero heap allocation and no stack buffer copies.
    pub fn init(self: *Channels, config: Config, now_ms: u64) Error!void {
        if (std.mem.eql(u8, &config.local_node_id, &config.remote_node_id)) return error.SelfPeer;
        if (config.initial_wire_id == 0) return error.InvalidWireId;
        if (config.setup_timeout_ms == 0 or
            !codec.frame_cap_carries_payload(config.negotiated_max_frame_bytes))
        {
            return error.InvalidConfig;
        }
        const winner = i_open_collision_winner(config.local_node_id, config.remote_node_id);
        self.phase = .awaiting_streams;
        self.role = config.role;
        self.collision_winner = winner;
        self.auto_reopen = config.auto_reopen;
        self.setup_timeout_ms = config.setup_timeout_ms;
        self.inbound_control_cap = @min(wire.control_frame_cap, config.negotiated_max_frame_bytes);
        self.inbound_data_cap = @min(wire.data_frame_cap, config.negotiated_max_frame_bytes);
        self.outbound_control_cap = self.inbound_control_cap;
        self.outbound_data_cap = self.inbound_data_cap;
        self.generation = 0;
        self.opened_locally = false;
        self.next_wire_id = config.initial_wire_id;
        self.reopen_attempts = 0;
        self.next_open_ms = now_ms;
        self.offer_defer_until_ms = 0;
        self.control_stream_id = null;
        self.data_stream_id = null;
        self.local_open_control_id = null;
        self.local_open_wire_id = 0;
        self.local_open_started_ms = 0;
        self.pending = .{ .{}, .{} };
        self.pending_deadline_ms = 0;
        self.reset_len = 0;
        self.clear_channel_io();
        self.close_action = null;
        self.progress = .{ .phase = .awaiting_streams, .collision_winner = winner };
        assert(self.phase == .awaiting_streams);
        assert(self.next_wire_id != 0);
    }

    pub fn is_active(self: *const Channels) bool {
        const active = self.phase == .active;
        assert(!active or (self.control_stream_id != null and self.data_stream_id != null));
        assert(self.reset_len <= max_reset_queue);
        return active;
    }

    pub fn is_closed(self: *const Channels) bool {
        const closed = self.phase == .closed;
        assert(!closed or self.close_action != null);
        assert(self.reset_len <= max_reset_queue);
        return closed;
    }

    pub fn close_info(self: *const Channels) ?CloseAction {
        assert(!self.is_closed() or self.close_action != null);
        assert(self.reset_len <= max_reset_queue);
        return self.close_action;
    }

    /// Marks the channels closed locally and clears active stream ownership.
    pub fn close_local(self: *Channels) void {
        assert(self.reset_len <= max_reset_queue);
        if (self.control_stream_id) |sid| self.queue_reset(sid, close_neutral);
        if (self.data_stream_id) |sid| self.queue_reset(sid, close_neutral);
        if (self.local_open_control_id) |sid| self.queue_reset(sid, close_neutral);
        self.drop_pending_offers(close_neutral);
        self.control_stream_id = null;
        self.data_stream_id = null;
        self.local_open_control_id = null;
        self.clear_channel_io();
        self.phase = .closed;
        if (self.close_action == null) {
            self.close_action = .{ .error_code = close_neutral, .reason = .local_shutdown };
        }
        self.sync_stats();
        assert(self.phase == .closed);
    }

    /// Returns whether `stream_id` is owned, opening, pending-offer, or draining reset in `self`.
    pub fn owns_stream(self: *const Channels, stream_id: u64) bool {
        assert(self.reset_len <= max_reset_queue);
        if (self.control_stream_id == stream_id or self.data_stream_id == stream_id) return true;
        if (self.local_open_control_id == stream_id) return true;
        if (self.pending[0].active and self.pending[0].stream_id == stream_id) return true;
        if (self.pending[1].active and self.pending[1].stream_id == stream_id) return true;
        for (self.resets[0..self.reset_len]) |r| {
            if (r.stream_id == stream_id) return true;
        }
        assert(self.phase != .active or self.control_stream_id != null);
        return false;
    }

    /// Returns cumulative diagnostics with synchronized phase, generation, and active stream IDs.
    pub fn stats(self: *const Channels) Stats {
        var out = self.progress;
        out.phase = self.phase;
        out.generation = self.generation;
        out.control_stream_id = self.control_stream_id;
        out.data_stream_id = self.data_stream_id;
        assert(out.phase == self.phase and out.generation == self.generation);
        return out;
    }

    /// Admits a peer-opened BPv1 stream after `v2_link` consumed its exact 13-byte base prelude.
    /// Byte 13..21 (`wire_id`) and following frames remain unread in `StreamMux` for `pump`.
    pub fn accept(
        self: *Channels,
        stream_id: u64,
        prefix: *const [codec.stream_prelude_min_bytes]u8,
        now_ms: u64,
    ) Error!void {
        if (self.phase == .uninitialized) return error.NotInitialized;
        if (self.phase == .closed) return error.AlreadyClosed;
        if (self.owns_stream(stream_id)) return error.InvalidStreamId;
        if (quic_streams.stream_initiator(stream_id) == self.role or
            quic_streams.stream_direction(stream_id) != .bidi)
        {
            return error.InvalidStreamId;
        }
        const pre = codec.decode_stream_prelude(prefix) catch {
            self.queue_reset(stream_id, close_bad_prelude);
            return error.InvalidMagic;
        };
        if (pre.request_id != null) {
            self.queue_reset(stream_id, close_bad_prelude);
            return error.UnexpectedRequestId;
        }
        const slot_idx: usize = switch (pre.stream_kind) {
            control_stream_kind => 0,
            data_stream_kind => 1,
            else => {
                self.queue_reset(stream_id, close_bad_prelude);
                return error.InvalidStreamKind;
            },
        };
        if (pre.stream_version != stream_version) {
            self.queue_reset(stream_id, close_bad_prelude);
            return error.InvalidStreamVersion;
        }
        if (!codec.frame_cap_carries_payload(pre.max_frame_bytes)) {
            self.queue_reset(stream_id, close_bad_prelude);
            return error.OutOfRange;
        }
        self.admit_pending_member(
            slot_idx,
            stream_id,
            pre.stream_kind,
            pre.max_frame_bytes,
            now_ms,
        );
        assert(self.owns_stream(stream_id) or self.reset_len == max_reset_queue);
        assert(self.reset_len <= max_reset_queue);
    }

    /// Returns the next monotonic wake timestamp in milliseconds, or `null` when idle.
    pub fn next_wake_ms(self: *const Channels, now_ms: u64) ?u64 {
        assert(self.reset_len <= max_reset_queue);
        if (self.phase == .uninitialized or self.phase == .closed) return null;
        if (self.reset_len > 0 or self.ctrl_tx_pos < self.ctrl_tx_len or
            self.data_tx_pos < self.data_tx_len)
        {
            return now_ms;
        }
        var best: ?u64 = null;
        if (self.pending[0].active or self.pending[1].active) {
            best = min_opt_u64(best, @max(now_ms, self.pending_deadline_ms));
        }
        if (self.local_open_control_id != null) {
            const dl = self.local_open_started_ms +| self.setup_timeout_ms;
            best = min_opt_u64(best, @max(now_ms, dl));
        }
        if (self.phase == .awaiting_streams and self.should_open_locally()) {
            best = min_opt_u64(best, @max(now_ms, self.next_open_ms));
        }
        assert(best == null or best.? >= now_ms);
        return best;
    }

    /// Advances openings, inbound 8-byte `wire_id` completion, resets, TX flushing, and RX slots.
    pub fn pump(self: *Channels, mux: *quic_streams.StreamMux, now_ms: u64) Error!void {
        if (self.phase == .uninitialized) return error.NotInitialized;
        if (self.phase == .closed) return error.AlreadyClosed;
        if (mux.config.role != self.role) return error.RoleMismatch;
        defer self.sync_stats();

        self.flush_resets(mux);
        self.expire_pending_and_local_open(mux, now_ms);
        try self.pump_pending_offers(mux, now_ms);
        if (self.phase == .closed) return;

        if (self.phase == .awaiting_streams) {
            try self.maybe_open_local_session(mux, now_ms);
        }
        self.flush_resets(mux);
        if (self.phase != .active) return;

        // Check paired resets, then flush Control before Data, then read Control before Data.
        if (self.check_active_resets(mux, now_ms)) return;
        _ = try self.flush_tx_stream(mux, true, now_ms);
        if (self.phase != .active) return;
        _ = try self.flush_tx_stream(mux, false, now_ms);
        if (self.phase != .active) return;

        try self.pump_rx_control(mux, now_ms);
        if (self.phase != .active) return;
        try self.pump_rx_data(mux, now_ms);
        self.flush_resets(mux);
        assert(self.ctrl_rx_len <= wire.control_frame_cap);
        assert(self.data_rx_len <= wire.data_frame_cap);
    }

    /// Returns the currently decoded zero-copy Control message, or `null` if none is ready.
    pub fn next_control(self: *const Channels) ?wire.ControlMessage {
        assert(self.ctrl_rx_len <= wire.control_frame_cap);
        assert(self.ctrl_msg == null or self.phase == .active);
        return self.ctrl_msg;
    }

    /// Releases the borrowed Control RX view so `pump` may read the next Control frame.
    pub fn consume_control(self: *Channels) void {
        assert(self.ctrl_rx_len <= wire.control_frame_cap);
        self.ctrl_msg = null;
        self.ctrl_rx_len = 0;
        self.ctrl_rx_target = 0;
        assert(self.ctrl_msg == null);
        assert(self.ctrl_rx_len == 0);
    }

    /// Returns the currently decoded zero-copy Data message, or `null` if none is ready.
    pub fn next_data(self: *const Channels) ?wire.DataMessage {
        assert(self.data_rx_len <= wire.data_frame_cap);
        assert(self.data_msg == null or self.phase == .active);
        return self.data_msg;
    }

    /// Releases the borrowed Data RX view so `pump` may read the next Data frame.
    pub fn consume_data(self: *Channels) void {
        assert(self.data_rx_len <= wire.data_frame_cap);
        self.data_msg = null;
        self.data_rx_len = 0;
        self.data_rx_target = 0;
        assert(self.data_msg == null);
        assert(self.data_rx_len == 0);
    }

    /// Returns whether the Control TX buffer is free and active to accept a frame.
    pub fn can_send_control(self: *const Channels) bool {
        const ok = self.phase == .active and self.ctrl_tx_len == 0;
        assert(self.ctrl_tx_pos <= self.ctrl_tx_len);
        assert(!ok or self.control_stream_id != null);
        return ok;
    }

    /// Returns whether the Data TX buffer is free and active to accept a frame.
    pub fn can_send_data(self: *const Channels) bool {
        const ok = self.phase == .active and self.data_tx_len == 0;
        assert(self.data_tx_pos <= self.data_tx_len);
        assert(!ok or self.data_stream_id != null);
        return ok;
    }

    /// Encodes `Want` in-place into the Control TX buffer.
    pub fn send_want(self: *Channels, msg: wire.Want) Error!void {
        try self.require_tx_ready(true);
        const enc = try wire.encode_want_frame(&self.control_tx, msg, self.outbound_control_cap);
        self.arm_control_tx(enc.len, true);
        assert(self.ctrl_tx_len == enc.len);
        assert(self.ctrl_tx_pos == 0);
    }

    /// Encodes `StripeDone` in-place into the Control TX buffer.
    pub fn send_stripe_done(self: *Channels, msg: wire.StripeDone) Error!void {
        try self.require_tx_ready(true);
        const enc = try wire.encode_stripe_done_frame(
            &self.control_tx,
            msg,
            self.outbound_control_cap,
        );
        self.arm_control_tx(enc.len, true);
        assert(self.ctrl_tx_len == enc.len);
        assert(self.ctrl_tx_pos == 0);
    }

    /// Encodes `BlockDone` in-place into the Control TX buffer.
    pub fn send_block_done(self: *Channels, msg: wire.BlockDone) Error!void {
        try self.require_tx_ready(true);
        const enc = try wire.encode_block_done_frame(
            &self.control_tx,
            msg,
            self.outbound_control_cap,
        );
        self.arm_control_tx(enc.len, true);
        assert(self.ctrl_tx_len == enc.len);
        assert(self.ctrl_tx_pos == 0);
    }

    /// Encodes `HeaderMeta` in-place into the Data TX buffer.
    pub fn send_header_meta(self: *Channels, msg: *const wire.HeaderMetaView) Error!void {
        try self.require_tx_ready(false);
        const enc = try wire.encode_header_meta_frame(&self.data_tx, msg, self.outbound_data_cap);
        self.arm_data_tx(enc.len, true);
        assert(self.data_tx_len == enc.len);
        assert(self.data_tx_pos == 0);
    }

    /// Encodes `Part` in-place into the Data TX buffer.
    pub fn send_part(self: *Channels, msg: *const wire.PartView) Error!void {
        try self.require_tx_ready(false);
        const enc = try wire.encode_part_frame(&self.data_tx, msg, self.outbound_data_cap);
        self.arm_data_tx(enc.len, true);
        assert(self.data_tx_len == enc.len);
        assert(self.data_tx_pos == 0);
    }

    /// Encodes `Have` in-place into the Data TX buffer.
    pub fn send_have(self: *Channels, msg: wire.HaveEncode) Error!void {
        try self.require_tx_ready(false);
        const enc = try wire.encode_have_frame(&self.data_tx, msg, self.outbound_data_cap);
        self.arm_data_tx(enc.len, true);
        assert(self.data_tx_len == enc.len);
        assert(self.data_tx_pos == 0);
    }

    /// Encodes `WantEnd` in-place into the Data TX buffer.
    pub fn send_want_end(self: *Channels, msg: wire.WantEnd) Error!void {
        try self.require_tx_ready(false);
        const enc = try wire.encode_want_end_frame(&self.data_tx, msg, self.outbound_data_cap);
        self.arm_data_tx(enc.len, true);
        assert(self.data_tx_len == enc.len);
        assert(self.data_tx_pos == 0);
    }

    fn require_tx_ready(self: *const Channels, is_control: bool) Error!void {
        if (self.phase == .uninitialized) return error.NotInitialized;
        if (self.phase == .closed) return error.AlreadyClosed;
        if (self.phase != .active) return error.NotActive;
        const busy = if (is_control) self.ctrl_tx_len != 0 else self.data_tx_len != 0;
        if (busy) return error.TxBusy;
        assert(self.control_stream_id != null);
        assert(self.data_stream_id != null);
    }

    fn arm_control_tx(self: *Channels, len: usize, count_frame: bool) void {
        assert(len > 0 and len <= wire.control_frame_cap);
        self.ctrl_tx_pos = 0;
        self.ctrl_tx_len = @intCast(len);
        if (count_frame) self.progress.control_frames_out +|= 1;
        assert(self.ctrl_tx_pos < self.ctrl_tx_len);
    }

    fn arm_data_tx(self: *Channels, len: usize, count_frame: bool) void {
        assert(len > 0 and len <= wire.data_frame_cap);
        self.data_tx_pos = 0;
        self.data_tx_len = @intCast(len);
        if (count_frame) self.progress.data_frames_out +|= 1;
        assert(self.data_tx_pos < self.data_tx_len);
    }

    fn clear_channel_io(self: *Channels) void {
        self.ctrl_rx_len = 0;
        self.ctrl_rx_target = 0;
        self.ctrl_msg = null;
        self.data_rx_len = 0;
        self.data_rx_target = 0;
        self.data_msg = null;
        self.ctrl_tx_pos = 0;
        self.ctrl_tx_len = 0;
        self.data_tx_pos = 0;
        self.data_tx_len = 0;
        assert(self.ctrl_msg == null and self.data_msg == null);
        assert(self.ctrl_tx_len == 0 and self.data_tx_len == 0);
    }

    fn sync_stats(self: *Channels) void {
        self.progress.phase = self.phase;
        self.progress.generation = self.generation;
        self.progress.control_stream_id = self.control_stream_id;
        self.progress.data_stream_id = self.data_stream_id;
        assert(self.progress.phase == self.phase);
        assert(self.progress.generation == self.generation);
    }

    fn should_open_locally(self: *const Channels) bool {
        const res = self.collision_winner and (self.generation == 0 or self.auto_reopen);
        assert(!res or self.collision_winner);
        assert(self.reset_len <= max_reset_queue);
        return res;
    }

    fn queue_reset(self: *Channels, stream_id: u64, error_code: u32) void {
        assert(self.reset_len <= max_reset_queue);
        for (self.resets[0..self.reset_len]) |r| {
            if (r.stream_id == stream_id) return;
        }
        if (self.reset_len < max_reset_queue) {
            self.resets[self.reset_len] = .{ .stream_id = stream_id, .error_code = error_code };
            self.reset_len += 1;
        }
        assert(self.reset_len <= max_reset_queue);
    }

    fn flush_resets(self: *Channels, mux: *quic_streams.StreamMux) void {
        assert(self.reset_len <= max_reset_queue);
        for (self.resets[0..self.reset_len]) |r| {
            mux.reset_stream(r.stream_id, r.error_code) catch {};
            mux.stop_sending(r.stream_id, r.error_code) catch {};
        }
        self.reset_len = 0;
        assert(self.reset_len == 0);
    }

    fn drop_pending_offers(self: *Channels, error_code: u32) void {
        for (&self.pending) |*m| {
            if (m.active) {
                self.queue_reset(m.stream_id, error_code);
                m.clear();
            }
        }
        self.pending_deadline_ms = 0;
        assert(!self.pending[0].active);
        assert(!self.pending[1].active);
    }

    fn admit_pending_member(
        self: *Channels,
        slot_idx: usize,
        stream_id: u64,
        kind: u16,
        peer_frame_cap: u32,
        now_ms: u64,
    ) void {
        assert(slot_idx < 2);
        // Winner keeps its own local session/open and parks colliding peer offers.
        if (self.collision_winner and
            ((self.phase == .active and self.opened_locally) or self.local_open_control_id != null))
        {
            self.queue_reset(stream_id, close_neutral);
            self.progress.collisions_parked +|= 1;
            return;
        }
        // Already running a remote generation or inside conflict deferral -> park.
        const active_remote = self.phase == .active and !self.opened_locally;
        if (active_remote or now_ms < self.offer_defer_until_ms) {
            self.queue_reset(stream_id, close_neutral);
            self.progress.offers_rejected +|= 1;
            return;
        }
        // Duplicate member kind in an incomplete offer -> conflict & defer.
        if (self.pending[slot_idx].active) {
            self.drop_pending_offers(close_neutral);
            self.queue_reset(stream_id, close_neutral);
            self.offer_defer_until_ms = now_ms +| self.setup_timeout_ms;
            self.progress.offers_rejected +|= 1;
            return;
        }
        const had_other = self.pending[1 - slot_idx].active;
        self.pending[slot_idx] = .{
            .active = true,
            .stream_id = stream_id,
            .kind = kind,
            .peer_frame_cap = peer_frame_cap,
            .opened_ms = now_ms,
        };
        if (!had_other) self.pending_deadline_ms = now_ms +| self.setup_timeout_ms;
        assert(self.pending[slot_idx].active);
    }

    fn expire_pending_and_local_open(
        self: *Channels,
        mux: *quic_streams.StreamMux,
        now_ms: u64,
    ) void {
        if ((self.pending[0].active or self.pending[1].active) and
            now_ms >= self.pending_deadline_ms)
        {
            self.drop_pending_offers(close_neutral);
            self.offer_defer_until_ms = now_ms +| self.setup_timeout_ms;
            self.progress.offers_rejected +|= 1;
        }
        if (self.local_open_control_id) |cid| {
            if (now_ms >= self.local_open_started_ms +| self.setup_timeout_ms) {
                self.queue_reset(cid, close_resource);
                self.local_open_control_id = null;
                self.schedule_reopen_backoff(now_ms);
            }
        }
        self.flush_resets(mux);
        assert(self.reset_len == 0);
        assert(self.phase != .uninitialized);
    }

    fn pump_pending_offers(self: *Channels, mux: *quic_streams.StreamMux, now_ms: u64) Error!void {
        for (&self.pending) |*m| {
            if (!m.active or m.wire_id_len == 8) continue;
            const info = mux.stream_info(m.stream_id) catch {
                self.drop_pending_offers(close_neutral);
                return;
            };
            const rs = info.recv_state orelse continue;
            if (rs == .reset_recvd) {
                _ = mux.ack_reset(m.stream_id) catch {};
                self.drop_pending_offers(close_neutral);
                return;
            }
            if (info.readable_bytes == 0 and rs != .data_recvd) continue;
            const rd = mux.read_stream(m.stream_id, m.wire_id_buf[m.wire_id_len..8]) catch {
                self.drop_pending_offers(close_neutral);
                return;
            };
            self.progress.bytes_read +|= rd.bytes;
            m.wire_id_len += @intCast(rd.bytes);
            if (m.wire_id_len < 8) {
                if (rd.fin) {
                    self.drop_pending_offers(close_bad_prelude);
                    return self.fail_protocol(
                        mux,
                        close_bad_prelude,
                        .bad_prelude,
                        error.Truncated,
                    );
                }
                continue;
            }
            const wid = std.mem.readInt(u64, &m.wire_id_buf, .little);
            if (wid == 0) {
                self.drop_pending_offers(close_bad_prelude);
                return self.fail_protocol(
                    mux,
                    close_bad_prelude,
                    .bad_prelude,
                    error.InvalidWireId,
                );
            }
            m.wire_id = wid;
        }

        if (self.pending[0].active and self.pending[1].active and
            self.pending[0].wire_id_len == 8 and self.pending[1].wire_id_len == 8)
        {
            if (self.pending[0].wire_id != self.pending[1].wire_id) {
                self.drop_pending_offers(close_neutral);
                self.offer_defer_until_ms = now_ms +| self.setup_timeout_ms;
                self.progress.offers_rejected +|= 1;
                return;
            }
            self.install_remote_offer();
        }
        assert(self.reset_len <= max_reset_queue);
        assert(!self.pending[0].active or self.pending[0].wire_id_len <= 8);
    }

    fn install_remote_offer(self: *Channels) void {
        assert(self.pending[0].active and self.pending[1].active);
        assert(self.pending[0].wire_id == self.pending[1].wire_id);
        // Loser replacing any racing local streams resets old local streams cleanly.
        if (self.control_stream_id) |sid| self.queue_reset(sid, close_neutral);
        if (self.data_stream_id) |sid| self.queue_reset(sid, close_neutral);
        if (self.local_open_control_id) |sid| {
            self.queue_reset(sid, close_neutral);
            self.local_open_control_id = null;
        }
        self.control_stream_id = self.pending[0].stream_id;
        self.data_stream_id = self.pending[1].stream_id;
        self.outbound_control_cap = @min(self.inbound_control_cap, self.pending[0].peer_frame_cap);
        self.outbound_data_cap = @min(self.inbound_data_cap, self.pending[1].peer_frame_cap);
        self.pending[0].clear();
        self.pending[1].clear();
        self.pending_deadline_ms = 0;
        self.clear_channel_io();
        self.phase = .active;
        self.opened_locally = false;
        self.generation += 1;
        self.progress.sessions_accepted_remote +|= 1;
        assert(self.phase == .active);
    }

    fn maybe_open_local_session(
        self: *Channels,
        mux: *quic_streams.StreamMux,
        now_ms: u64,
    ) Error!void {
        assert(self.phase == .awaiting_streams);
        if (!self.should_open_locally()) return;
        if (now_ms < self.next_open_ms) return;
        if (self.pending[0].active or self.pending[1].active) return;

        const ctrl_id = self.local_open_control_id orelse blk: {
            const opened = mux.open_stream(.bidi) catch |err| switch (err) {
                error.StreamLimit, error.StreamTableFull => {
                    self.progress.tx_backpressure_events +|= 1;
                    return;
                },
                else => return err,
            };
            const wid = self.next_wire_id;
            self.next_wire_id = if (wid == std.math.maxInt(u64)) 1 else wid + 1;
            self.local_open_control_id = opened;
            self.local_open_wire_id = wid;
            self.local_open_started_ms = now_ms;
            break :blk opened;
        };

        const data_id = mux.open_stream(.bidi) catch |err| switch (err) {
            error.StreamLimit, error.StreamTableFull => {
                self.progress.tx_backpressure_events +|= 1;
                return;
            },
            else => return err,
        };

        const wid = self.local_open_wire_id;
        self.local_open_control_id = null;
        self.control_stream_id = ctrl_id;
        self.data_stream_id = data_id;
        self.outbound_control_cap = self.inbound_control_cap;
        self.outbound_data_cap = self.inbound_data_cap;
        self.clear_channel_io();

        const c_pre = try wire.encode_session_prelude(&self.control_tx, .{
            .stream_kind = control_stream_kind,
            .max_frame_bytes = self.inbound_control_cap,
            .wire_id = wid,
        });
        const d_pre = try wire.encode_session_prelude(&self.data_tx, .{
            .stream_kind = data_stream_kind,
            .max_frame_bytes = self.inbound_data_cap,
            .wire_id = wid,
        });
        self.arm_control_tx(c_pre.len, false);
        self.arm_data_tx(d_pre.len, false);
        self.phase = .active;
        self.opened_locally = true;
        self.generation += 1;
        self.progress.sessions_opened_local +|= 1;
        assert(self.phase == .active);
    }

    fn check_active_resets(self: *Channels, mux: *quic_streams.StreamMux, now_ms: u64) bool {
        assert(self.phase == .active);
        const ids = [2]u64{ self.control_stream_id.?, self.data_stream_id.? };
        for (ids) |sid| {
            const info = mux.stream_info(sid) catch {
                self.teardown_active_generation(mux, now_ms);
                return true;
            };
            if (info.recv_state == .reset_recvd) {
                _ = mux.ack_reset(sid) catch {};
                self.teardown_active_generation(mux, now_ms);
                return true;
            }
            if (info.stop_sending_error != null) {
                self.teardown_active_generation(mux, now_ms);
                return true;
            }
        }
        assert(self.phase == .active);
        return false;
    }

    fn teardown_active_generation(
        self: *Channels,
        mux: *quic_streams.StreamMux,
        now_ms: u64,
    ) void {
        assert(self.control_stream_id != null and self.data_stream_id != null);
        self.queue_reset(self.control_stream_id.?, close_neutral);
        self.queue_reset(self.data_stream_id.?, close_neutral);
        self.flush_resets(mux);
        self.control_stream_id = null;
        self.data_stream_id = null;
        self.clear_channel_io();
        self.phase = .awaiting_streams;
        self.progress.stream_resets +|= 1;
        if (self.should_open_locally()) self.schedule_reopen_backoff(now_ms);
        assert(self.phase == .awaiting_streams);
    }

    fn schedule_reopen_backoff(self: *Channels, now_ms: u64) void {
        const shift: u3 = @intCast(@min(self.reopen_attempts, 5));
        const delay = @min(reopen_backoff_base_ms << shift, reopen_backoff_max_ms);
        self.reopen_attempts +|= 1;
        self.next_open_ms = now_ms +| delay;
        assert(delay >= reopen_backoff_base_ms);
        assert(delay <= reopen_backoff_max_ms);
    }

    fn fail_protocol(
        self: *Channels,
        mux: *quic_streams.StreamMux,
        code: u32,
        reason: CloseReason,
        err: Error,
    ) Error {
        assert(code <= quic_streams.max_quic_offset);
        if (self.control_stream_id) |sid| self.queue_reset(sid, code);
        if (self.data_stream_id) |sid| self.queue_reset(sid, code);
        if (self.local_open_control_id) |sid| self.queue_reset(sid, code);
        self.drop_pending_offers(code);
        self.flush_resets(mux);
        self.control_stream_id = null;
        self.data_stream_id = null;
        self.local_open_control_id = null;
        self.clear_channel_io();
        self.phase = .closed;
        self.close_action = .{ .error_code = code, .reason = reason };
        assert(self.phase == .closed);
        return err;
    }

    fn flush_tx_stream(
        self: *Channels,
        mux: *quic_streams.StreamMux,
        is_control: bool,
        now_ms: u64,
    ) Error!bool {
        const pos = if (is_control) &self.ctrl_tx_pos else &self.data_tx_pos;
        const len = if (is_control) &self.ctrl_tx_len else &self.data_tx_len;
        assert(pos.* <= len.*);
        if (pos.* == len.*) return true;

        const sid = (if (is_control) self.control_stream_id else self.data_stream_id).?;
        const slice = if (is_control)
            self.control_tx[pos.*..len.*]
        else
            self.data_tx[pos.*..len.*];
        const written = mux.write_stream(sid, slice) catch |err| switch (err) {
            error.BufferFull, error.FlowControlLimit => {
                self.progress.tx_backpressure_events +|= 1;
                return false;
            },
            error.StreamReset, error.StreamClosed, error.StreamNotFound => {
                self.teardown_active_generation(mux, now_ms);
                return false;
            },
            else => return err,
        };
        pos.* += written;
        self.progress.bytes_written +|= written;
        if (pos.* < len.*) {
            self.progress.tx_backpressure_events +|= 1;
            return false;
        }
        pos.* = 0;
        len.* = 0;
        assert(pos.* == 0 and len.* == 0);
        return true;
    }

    fn pump_rx_control(self: *Channels, mux: *quic_streams.StreamMux, now_ms: u64) Error!void {
        if (self.ctrl_msg != null) return;
        const sid = self.control_stream_id.?;
        for (0..max_rx_reads_per_pump) |_| {
            if (self.phase != .active or self.ctrl_msg != null) break;
            const ready = try self.step_exact_frame_rx(
                mux,
                sid,
                &self.control_rx,
                &self.ctrl_rx_len,
                &self.ctrl_rx_target,
                &wire.control_rules,
                self.inbound_control_cap,
                now_ms,
            );
            if (!ready) break;
            const total = self.ctrl_rx_target;
            const dec = wire.decode_control_frame_exact(
                self.control_rx[0..total],
                self.inbound_control_cap,
            ) catch |err| {
                return self.fail_protocol(mux, close_bad_prelude, .protocol_fault, err);
            };
            self.ctrl_msg = dec.message;
            self.progress.control_frames_in +|= 1;
            break;
        }
        assert(self.ctrl_rx_len <= wire.control_frame_cap);
        assert(self.ctrl_msg == null or self.ctrl_rx_len == self.ctrl_rx_target);
    }

    fn pump_rx_data(self: *Channels, mux: *quic_streams.StreamMux, now_ms: u64) Error!void {
        if (self.data_msg != null) return;
        const sid = self.data_stream_id.?;
        for (0..max_rx_reads_per_pump) |_| {
            if (self.phase != .active or self.data_msg != null) break;
            const ready = try self.step_exact_frame_rx(
                mux,
                sid,
                &self.data_rx,
                &self.data_rx_len,
                &self.data_rx_target,
                &wire.data_rules,
                self.inbound_data_cap,
                now_ms,
            );
            if (!ready) break;
            const total = self.data_rx_target;
            const dec = wire.decode_data_frame_exact(
                self.data_rx[0..total],
                self.inbound_data_cap,
            ) catch |err| {
                return self.fail_protocol(mux, close_bad_prelude, .protocol_fault, err);
            };
            self.data_msg = dec.message;
            self.progress.data_frames_in +|= 1;
            break;
        }
        assert(self.data_rx_len <= wire.data_frame_cap);
        assert(self.data_msg == null or self.data_rx_len == self.data_rx_target);
    }

    fn step_exact_frame_rx(
        self: *Channels,
        mux: *quic_streams.StreamMux,
        sid: u64,
        buf: []u8,
        rx_len: *u32,
        rx_target: *u32,
        stream_rules: []const codec.MessageRule,
        frame_cap: u32,
        now_ms: u64,
    ) Error!bool {
        assert(frame_cap <= buf.len);
        const info = mux.stream_info(sid) catch {
            self.teardown_active_generation(mux, now_ms);
            return false;
        };
        const rs = info.recv_state orelse return false;
        if (rs == .reset_recvd) {
            _ = mux.ack_reset(sid) catch {};
            self.teardown_active_generation(mux, now_ms);
            return false;
        }
        if (rs == .data_read or rs == .reset_read) return false;
        if (info.readable_bytes == 0 and rs != .data_recvd) return false;

        const want: u32 = if (rx_len.* < codec.frame_header_bytes)
            codec.frame_header_bytes
        else
            rx_target.*;
        const rd = mux.read_stream(sid, buf[rx_len.*..want]) catch |err| switch (err) {
            error.StreamReset, error.StreamNotFound => {
                self.teardown_active_generation(mux, now_ms);
                return false;
            },
            else => return err,
        };
        self.progress.bytes_read +|= rd.bytes;
        rx_len.* += rd.bytes;

        if (rx_len.* < codec.frame_header_bytes) {
            if (rd.fin) {
                if (rx_len.* == 0) {
                    self.teardown_active_generation(mux, now_ms);
                    return false;
                }
                return self.fail_protocol(mux, close_bad_prelude, .protocol_fault, error.Truncated);
            }
            return false;
        }
        if (rx_target.* == 0) {
            rx_target.* = try self.validate_rx_header(mux, buf[0..8], stream_rules, frame_cap);
        }
        if (rx_len.* < rx_target.*) {
            if (rd.fin) {
                return self.fail_protocol(mux, close_bad_prelude, .protocol_fault, error.Truncated);
            }
            return false;
        }
        assert(rx_len.* == rx_target.*);
        return true;
    }

    fn validate_rx_header(
        self: *Channels,
        mux: *quic_streams.StreamMux,
        hdr: *const [8]u8,
        stream_rules: []const codec.MessageRule,
        frame_cap: u32,
    ) Error!u32 {
        const msg_type = std.mem.readInt(u16, hdr[0..2], .little);
        const flags = std.mem.readInt(u16, hdr[2..4], .little);
        const payload_len = std.mem.readInt(u32, hdr[4..8], .little);
        if (flags != 0) {
            return self.fail_protocol(mux, close_bad_prelude, .protocol_fault, error.ReservedFlags);
        }
        const total = codec.frame_size(hdr, frame_cap) catch |err| {
            return self.fail_protocol(mux, close_oversize, .oversize_frame, err);
        };
        const rule = codec.MessageRule.find(stream_rules, msg_type) orelse {
            return self.fail_protocol(
                mux,
                close_bad_prelude,
                .protocol_fault,
                error.UnknownMessageType,
            );
        };
        if (!rule.payload.contains(payload_len)) {
            return self.fail_protocol(mux, close_bad_prelude, .protocol_fault, error.PayloadLength);
        }
        assert(total >= codec.frame_header_bytes and total <= frame_cap);
        assert(rule.message_type == msg_type);
        return total;
    }
};

fn min_opt_u64(a: ?u64, b: u64) u64 {
    const out = if (a) |av| @min(av, b) else b;
    assert(out <= b);
    assert(a == null or out <= a.?);
    return out;
}

test {
    _ = @import("channels_test.zig");
}
