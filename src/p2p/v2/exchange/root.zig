//! Native Zakura P2P v2 (`p2p-v2/5`) sans-I/O exchange state machine.
//!
//! Sits directly above the QUIC stream layer with zero transport, zero cryptography, zero
//! sockets, zero heap allocation, and explicit deterministic time and IDs. Orchestrates:
//! 1. Native `p2p-v2/5` peer control handshake (`ControlHello` / `ControlAck`, stream ID 0).
//! 2. Exact Zakura ordered service stream setup & collision tiebreak:
//!    - Stream 5, Version 9 headers-first sync (`InitiatorOnly`, capability `1 << 10`).
//!    - Stream 6, Version 3 regulated block sync (`EitherSide`, node-ID tiebreak, cap `1 << 8`).
//! 3. Serving from `host.catalog` (`CatalogSource`) and feeding unvalidated candidate block
//!    bodies back for `node.accept` (never trusting or publishing unvalidated bodies).
//!
//! Provenance: Protocol sequencing, prelude admission, frame caps, close codes, and session
//! rules derived from stock Zakura (`zakura-network/src/zakura/{handler.rs,
//! handler/service_session/state.rs,header_sync/v9,block_sync/regulated}`, MIT / Apache-2.0)
//! and QUIC v1 stream ID parity (RFC 9000 §2.1).

const std = @import("std");
const assert = std.debug.assert;
const block = @import("../../../consensus/root.zig").block;
const catalog = @import("../../../storage/root.zig").catalog;
const rules = @import("../../../chain/root.zig").rules;
const v2 = @import("../../../wire/root.zig").v2;

pub const control = @import("control.zig");
pub const header_sync = @import("headers.zig");
pub const block_sync = @import("blocks.zig");
pub const source_mod = @import("source.zig");

pub const Role = control.Role;
pub const Config = control.Config;
pub const Negotiated = control.Negotiated;
pub const CloseReason = control.CloseReason;
pub const CloseAction = control.CloseAction;
pub const ChainTip = source_mod.ChainTip;
pub const ChainSource = source_mod.ChainSource;
pub const CatalogSource = source_mod.CatalogSource;
pub const TrackedHeader = header_sync.TrackedHeader;
pub const HeadersPageEvent = header_sync.HeadersPageEvent;
pub const CandidateBlock = block_sync.CandidateBlock;

/// Bounded stream table limits for one Zakura `p2p-v2/5` peer connection.
pub const max_pending_streams: usize = 16;
pub const max_reset_queue: usize = 16;

comptime {
    assert(max_pending_streams >= 2);
    assert(max_reset_queue >= 2);
    assert(control.close_neutral == 0);
    assert(control.close_bad_prelude == 2);
    assert(control.close_oversize == 4);
    assert(control.close_unknown_stream == 5);
}

/// Explicit error set for the complete `v2_exchange` state machine.
pub const Error = control.Error || header_sync.Error || block_sync.Error || error{
    NotEstablished,
    PendingStreamsFull,
    StreamAlreadyExists,
    StreamNotActive,
    StreamResetByPeer,
    UndersizedFrameCap,
    UnexpectedRequestId,
};

/// Logical role of a QUIC bidirectional stream within a Zakura `p2p-v2/5` exchange.
pub const StreamRole = enum(u8) {
    control = 0,
    header_sync = 5,
    block_sync = 6,
};

/// Caller-provided startup buffers used for bounded zero-heap stream reassembly.
pub const StreamBuffers = struct {
    control_rx: []u8,
    header_rx: []u8,
    block_rx: []u8,
};

/// Outbound QUIC stream open instruction emitted by `poll_action`.
pub const OpenStreamAction = struct {
    role: StreamRole,
    stream_id: u64,
    bytes: []const u8,
    fin: bool,
};

/// Outbound QUIC stream write instruction emitted by `poll_action`.
pub const SendBytesAction = struct {
    role: StreamRole,
    stream_id: u64,
    bytes: []const u8,
    fin: bool,
};

/// Outbound QUIC `RESET_STREAM` instruction emitted by `poll_action`.
pub const ResetStreamAction = struct {
    stream_id: u64,
    error_code: u32,
};

/// Bounded outbound action returned by `poll_action` for the QUIC transport layer.
pub const Action = union(enum) {
    open_stream: OpenStreamAction,
    send_bytes: SendBytesAction,
    reset_stream: ResetStreamAction,
    close_connection: CloseAction,
};

/// Metadata emitted when an inbound Stream 5 or Stream 6 prelude passes admission.
pub const StreamOpened = struct {
    role: StreamRole,
    stream_id: u64,
    stream_kind: u16,
    stream_version: u16,
    outbound_frame_cap: u32,
};

/// Metadata emitted when a non-fatal invalid stream (unknown kind / unnegotiated cap) is reset.
pub const StreamRejected = struct {
    stream_id: u64,
    error_code: u32,
};

/// Inbound application/protocol event returned by `feed_stream_data`.
/// Zero-copy slices inside `.headers_page` and `.candidate_block` borrow their respective
/// `StreamBuffers` slice until the next `feed_stream_data` call on that stream.
pub const Event = union(enum) {
    none,
    handshake_complete: Negotiated,
    stream_opened: StreamOpened,
    stream_rejected: StreamRejected,
    header_status: v2.header_sync.Status,
    header_subscribe: v2.header_sync.SubscribeHeaders,
    headers_page: HeadersPageEvent,
    headers_outcome: v2.header_sync.HeadersOutcome,
    block_status: v2.block_sync.Status,
    block_request: v2.block_sync.BlockRange,
    candidate_block: CandidateBlock,
    blocks_done: v2.block_sync.BlockRange,
    range_unavailable: v2.block_sync.BlockRange,
};

/// Result of feeding one chunk of QUIC stream bytes into `feed_stream_data`.
pub const FeedResult = struct {
    consumed: usize,
    event: Event,
};

/// Result of applying an `Event` against a `Host` (such as `node.Trial`) via `apply_host_event`.
pub const HostOutcome = union(enum) {
    passthrough: Event,
    block_accepted: struct { height: u32, hash: [32]u8 },
};

const PendingStream = struct {
    stream_id: u64,
    deadline_ms: u64,
    buf: [v2.codec.stream_prelude_max_bytes]u8 = undefined,
    len: u8 = 0,
};

const ResponseGate = enum(u8) {
    header_sync_none,
    header_sync_live,
    block_sync_none,
    block_sync_live,

    fn check(self: ResponseGate, msg_type: u16) Error!void {
        assert(@intFromEnum(self) <= @intFromEnum(ResponseGate.block_sync_live));
        assert(msg_type > 0);
        switch (self) {
            .header_sync_none => {
                if (msg_type == v2.header_sync.msg_headers) return error.UnsolicitedHeaders;
                if (msg_type == v2.header_sync.msg_headers_outcome) return error.UnexpectedOutcome;
            },
            .block_sync_none => {
                if (msg_type == v2.block_sync.msg_block) return error.UnsolicitedBlock;
                if (msg_type == v2.block_sync.msg_blocks_done or
                    msg_type == v2.block_sync.msg_range_unavailable)
                {
                    return error.UnexpectedEnding;
                }
            },
            .header_sync_live, .block_sync_live => {},
        }
    }
};

const FrameReader = struct {
    buf: []u8,
    len: usize = 0,
    expected_total: ?u32 = null,

    fn reset(self: *FrameReader) void {
        assert(self.buf.len >= v2.frame_header_bytes);
        self.len = 0;
        self.expected_total = null;
        assert(self.len == 0);
    }

    fn feed(
        self: *FrameReader,
        data: []const u8,
        inbound_cap: u32,
        msg_rules: []const v2.MessageRule,
        gate: ResponseGate,
    ) Error!struct { consumed: usize, frame: ?[]const u8 } {
        var offset: usize = 0;
        if (self.expected_total == null) {
            const need = v2.frame_header_bytes - self.len;
            const take = @min(need, data.len);
            @memcpy(self.buf[self.len .. self.len + take], data[0..take]);
            self.len += take;
            offset += take;
            if (self.len < v2.frame_header_bytes) {
                assert(offset == data.len);
                return .{ .consumed = offset, .frame = null };
            }
            // Spec 02 §8.3 normative header check order:
            // 3. message_type -> 4. flags == 0 -> 5. min_len -> 6. reservation/sub -> 7. cap.
            const msg_type = std.mem.readInt(u16, self.buf[0..2], .little);
            const flags = std.mem.readInt(u16, self.buf[2..4], .little);
            const plen = std.mem.readInt(u32, self.buf[4..8], .little);
            const rule = v2.MessageRule.find(msg_rules, msg_type) orelse {
                return error.UnknownMessageType;
            };
            if (flags != 0) return error.ReservedFlags;
            if (plen < rule.payload.min) return error.PayloadLength;
            try gate.check(msg_type);
            const eff_cap: u32 = @min(inbound_cap, @as(u32, @intCast(self.buf.len)));
            const max_payload = @min(eff_cap -| v2.frame_header_bytes, rule.payload.max);
            if (plen > max_payload) return error.OversizedPayload;
            self.expected_total = v2.frame_header_bytes + plen;
        }
        const total: usize = self.expected_total.?;
        const need = total - self.len;
        const take = @min(need, data.len - offset);
        @memcpy(self.buf[self.len .. self.len + take], data[offset .. offset + take]);
        self.len += take;
        offset += take;
        if (self.len == total) {
            const slice = self.buf[0..total];
            self.len = 0;
            self.expected_total = null;
            assert(offset <= data.len);
            return .{ .consumed = offset, .frame = slice };
        }
        assert(offset == data.len);
        return .{ .consumed = offset, .frame = null };
    }
};

const ActiveServiceStream = struct {
    stream_id: u64,
    opened_locally: bool,
    inbound_frame_cap: u32,
    outbound_frame_cap: u32,
};

/// Complete sans-I/O Zakura `p2p-v2/5` peer exchange state machine.
pub const Exchange = struct {
    ctrl: control.ControlState,
    header_bytes: u32,
    next_local_stream_id: u64,
    last_activity_ms: u64 = 0,
    established_streams_queued: bool = false,
    need_open_header: bool = false,
    need_open_block: bool = false,
    header_stream: ?ActiveServiceStream = null,
    block_stream: ?ActiveServiceStream = null,
    headers: ?header_sync.HeaderSyncState = null,
    blocks: ?block_sync.BlockSyncState = null,
    external_hashes: ?block_sync.ExpectedHashes = null,
    header_reader: FrameReader,
    block_reader: FrameReader,
    pending: [max_pending_streams]PendingStream = undefined,
    pending_len: usize = 0,
    resets: [max_reset_queue]ResetStreamAction = undefined,
    reset_len: usize = 0,
    close_action: ?CloseAction = null,
    close_emitted: bool = false,

    /// Initializes an idle `Exchange` using caller-owned startup `buffers`.
    pub fn init(config: Config, buffers: StreamBuffers) Error!Exchange {
        const hdr_bytes = control.header_bytes_for(config.network);
        const min_hdr_buf = v2.frame_header_bytes + v2.header_sync.smallest_page(hdr_bytes, .none);
        const min_blk_buf = v2.frame_header_bytes + v2.block_sync.status_payload_bytes;
        if (buffers.header_rx.len < min_hdr_buf or buffers.block_rx.len < min_blk_buf) {
            return error.BufferTooSmall;
        }
        const ctrl_state = try control.ControlState.init(config, buffers.control_rx);
        // RFC 9000 §2.1: client bidi IDs are 0, 4, 8...; server bidi IDs are 1, 5, 9...
        const first_id: u64 = if (config.role == .initiator) 0 else 1;
        assert(hdr_bytes == 177 or hdr_bytes == 1487);
        assert((first_id & 0x03) == (if (config.role == .initiator) @as(u64, 0) else 1));
        return Exchange{
            .ctrl = ctrl_state,
            .header_bytes = hdr_bytes,
            .next_local_stream_id = first_id,
            .header_reader = .{ .buf = buffers.header_rx },
            .block_reader = .{ .buf = buffers.block_rx },
        };
    }

    /// Starts the peer exchange at deterministic timestamp `now_ms` with `local_nonce`.
    pub fn start(self: *Exchange, now_ms: u64, local_nonce: [32]u8) Error!void {
        try self.ctrl.start(now_ms, local_nonce);
        self.last_activity_ms = now_ms;
        if (self.ctrl.config.role == .initiator) {
            assert(self.next_local_stream_id == 0);
            self.next_local_stream_id = 4;
        }
        assert(self.ctrl.phase != .idle);
    }

    /// Returns whether the native `p2p-v2/5` control handshake has completed.
    pub fn is_established(self: *const Exchange) bool {
        assert(self.pending_len <= max_pending_streams);
        assert(self.reset_len <= max_reset_queue);
        return self.ctrl.phase == .established and self.close_action == null;
    }

    /// Returns whether the connection has failed closed.
    pub fn is_closed(self: *const Exchange) bool {
        assert(self.pending_len <= max_pending_streams);
        assert(self.reset_len <= max_reset_queue);
        return self.close_action != null or self.ctrl.phase == .closed;
    }

    /// Returns the negotiated handshake parameters once established.
    pub fn negotiated(self: *const Exchange) ?Negotiated {
        assert(self.pending_len <= max_pending_streams);
        const result = self.ctrl.negotiated;
        if (result != null) assert(self.ctrl.phase != .idle);
        return result;
    }

    /// Attaches an external verified-header hash ring for concurrent Stream 6 range matching.
    pub fn set_expected_hashes(
        self: *Exchange,
        hashes: ?block_sync.ExpectedHashes,
    ) void {
        assert(self.pending_len <= max_pending_streams);
        assert(self.reset_len <= max_reset_queue);
        self.external_hashes = hashes;
        if (self.blocks) |*bs| bs.expected_hashes = hashes;
    }

    /// Returns the verified header tracked at `height` by Stream 5, if any.
    pub fn tracked_header(self: *const Exchange, height: u32) ?TrackedHeader {
        assert(self.pending_len <= max_pending_streams);
        const hs = &(self.headers orelse return null);
        const found = hs.tracked_header(height);
        if (found) |h| assert(h.height == height);
        return found;
    }

    /// Notifies the state machine that the remote peer opened bidirectional `stream_id`.
    pub fn on_stream_opened(self: *Exchange, stream_id: u64, now_ms: u64) Error!void {
        if (self.is_closed()) return error.Closed;
        const peer_parity: u64 = if (self.ctrl.config.role == .initiator) 1 else 0;
        if ((stream_id & 0x03) != peer_parity) {
            return self.fail_connection(
                control.close_bad_prelude,
                .bad_prelude,
                error.StreamNotControl,
            );
        }
        if (self.ctrl.phase == .awaiting_control_stream) {
            self.ctrl.accept_control_stream(stream_id, now_ms) catch |err| {
                self.sync_control_close();
                return err;
            };
            self.last_activity_ms = now_ms;
            return;
        }
        if (!self.is_established()) {
            return self.fail_connection(
                control.close_bad_prelude,
                .bad_prelude,
                error.NotEstablished,
            );
        }
        if (self.is_known_stream(stream_id)) {
            return self.fail_connection(
                control.close_bad_prelude,
                .bad_prelude,
                error.StreamAlreadyExists,
            );
        }
        if (self.pending_len >= max_pending_streams) {
            self.enqueue_reset(stream_id, control.close_resource);
            return error.PendingStreamsFull;
        }
        self.pending[self.pending_len] = .{
            .stream_id = stream_id,
            .deadline_ms = now_ms +| self.ctrl.config.prelude_timeout_ms,
        };
        self.pending_len += 1;
        assert(self.pending_len <= max_pending_streams);
    }

    /// Notifies the state machine that the remote peer reset `stream_id` with `error_code`.
    pub fn on_stream_reset(
        self: *Exchange,
        stream_id: u64,
        error_code: u32,
        now_ms: u64,
    ) Error!void {
        _ = error_code;
        if (self.is_closed()) return error.Closed;
        self.last_activity_ms = now_ms;
        if (self.ctrl.control_stream_id) |cid| {
            if (cid == stream_id and self.ctrl.phase != .established) {
                return self.fail_connection(
                    control.close_neutral,
                    .control_malformed,
                    error.StreamResetByPeer,
                );
            }
        }
        if (self.find_pending(stream_id)) |idx| {
            self.remove_pending_at(idx);
            return;
        }
        if (self.header_stream) |hs| {
            if (hs.stream_id == stream_id) {
                self.header_stream = null;
                self.headers = null;
                self.header_reader.reset();
                return;
            }
        }
        if (self.block_stream) |bs| {
            if (bs.stream_id == stream_id) {
                self.block_stream = null;
                self.blocks = null;
                self.block_reader.reset();
                return;
            }
        }
        assert(self.pending_len <= max_pending_streams);
    }

    /// Evaluates deterministic control, stream-prelude, and connection-idle timeouts at `now_ms`.
    pub fn tick(self: *Exchange, now_ms: u64) Error!void {
        if (self.is_closed()) return error.Closed;
        self.ctrl.tick(now_ms) catch |err| {
            self.sync_control_close();
            return err;
        };
        var i: usize = 0;
        while (i < self.pending_len) {
            if (now_ms >= self.pending[i].deadline_ms) {
                const sid = self.pending[i].stream_id;
                self.remove_pending_at(i);
                self.enqueue_reset(sid, control.close_bad_prelude);
                return error.PreludeTimeout;
            }
            i += 1;
        }
        if (self.is_established()) {
            const idle_ms: u64 = self.ctrl.negotiated.?.limits.idle_timeout_millis;
            if (now_ms >= self.last_activity_ms +| idle_ms) {
                return self.fail_connection(
                    control.close_neutral,
                    .idle_timeout,
                    error.IdleTimeout,
                );
            }
        }
        assert(self.pending_len <= max_pending_streams);
    }

    /// Feeds bytes arriving on `stream_id`, processing at most one control message, stream
    /// prelude, or framed protocol message so zero-copy event views stay valid for the caller.
    pub fn feed_stream_data(
        self: *Exchange,
        stream_id: u64,
        data: []const u8,
        fin: bool,
        now_ms: u64,
        source: ?ChainSource,
    ) Error!FeedResult {
        if (self.is_closed()) return error.Closed;
        if (self.ctrl.control_stream_id) |cid| {
            if (cid == stream_id) return try self.feed_control(stream_id, data, fin, now_ms);
        }
        if (self.find_pending(stream_id)) |idx| {
            return try self.feed_prelude(idx, data, fin, now_ms);
        }
        if (self.header_stream) |hs| {
            if (hs.stream_id == stream_id) {
                return try self.feed_header_stream(hs, data, fin, now_ms, source);
            }
        }
        if (self.block_stream) |bs| {
            if (bs.stream_id == stream_id) {
                return try self.feed_block_stream(bs, data, fin, now_ms);
            }
        }
        assert(self.pending_len <= max_pending_streams);
        assert(self.reset_len <= max_reset_queue);
        return error.UnknownStream;
    }

    /// Polls the next deterministic outbound QUIC action into `out_buf`, or `null` if idle.
    pub fn poll_action(
        self: *Exchange,
        source: ?ChainSource,
        out_buf: []u8,
    ) Error!?Action {
        assert(self.pending_len <= max_pending_streams);
        assert(self.reset_len <= max_reset_queue);
        // Spec 02 §10.1: emit queued stream resets before the closing CONNECTION_CLOSE frame.
        if (self.reset_len > 0) {
            return .{ .reset_stream = self.pop_reset() };
        }
        if (self.close_action) |close| {
            if (!self.close_emitted) {
                self.close_emitted = true;
                return .{ .close_connection = close };
            }
            return null;
        }
        if (try self.poll_control_action(out_buf)) |act| return act;
        if (self.is_established()) {
            self.schedule_proactive_streams();
            if (try self.poll_stream_open_action(out_buf)) |act| return act;
            if (self.header_stream) |hs| {
                if (try self.headers.?.poll_outbound(source, out_buf)) |bytes| {
                    return .{ .send_bytes = .{
                        .role = .header_sync,
                        .stream_id = hs.stream_id,
                        .bytes = bytes,
                        .fin = false,
                    } };
                }
            }
            if (self.block_stream) |bs| {
                if (try self.blocks.?.poll_outbound(source, out_buf)) |bytes| {
                    return .{ .send_bytes = .{
                        .role = .block_sync,
                        .stream_id = bs.stream_id,
                        .bytes = bytes,
                        .fin = false,
                    } };
                }
            }
        }
        return null;
    }

    /// Convenience wrapper over `poll_action` accepting a node's `catalog.Catalog` directly.
    pub fn poll_action_catalog(
        self: *Exchange,
        cat: *const catalog.Catalog,
        chain_work: u256,
        out_buf: []u8,
    ) Error!?Action {
        assert(cat.height < cat.entries.len);
        const adapter = CatalogSource.init(cat, chain_work);
        const result = try self.poll_action(adapter.as_source(), out_buf);
        assert(cat.used <= cat.bodies.len);
        return result;
    }

    /// Marks local Stream 5 and Stream 6 `Status` dirty after `host.catalog` advances.
    pub fn advertise_status(self: *Exchange) void {
        assert(self.pending_len <= max_pending_streams);
        if (self.headers) |*hs| hs.mark_status_dirty();
        if (self.blocks) |*bs| bs.mark_status_dirty();
        assert(self.reset_len <= max_reset_queue);
    }

    /// Opens a Stream 5 v9 header subscription toward the peer's advertised selected tip.
    pub fn request_headers(self: *Exchange, source: ChainSource, window_headers: u32) Error!u64 {
        if (!self.is_established()) return error.NotEstablished;
        const hs = &(self.headers orelse return error.StreamNotActive);
        const sub_id = try hs.open_subscription(source, window_headers);
        assert(sub_id >= 1);
        assert(self.header_stream != null);
        return sub_id;
    }

    /// Closes the currently active outbound Stream 5 v9 header subscription.
    pub fn close_header_subscription(self: *Exchange) Error!void {
        if (!self.is_established()) return error.NotEstablished;
        const hs = &(self.headers orelse return error.StreamNotActive);
        try hs.close_subscription();
        assert(self.header_stream != null);
        assert(self.is_established());
    }

    /// Queues a Stream 6 v3 `GetBlocks` request covering `[start_height, start_height + count)`.
    pub fn request_blocks(self: *Exchange, start_height: u32, count: u32) Error!void {
        if (!self.is_established()) return error.NotEstablished;
        const bs = &(self.blocks orelse return error.StreamNotActive);
        try bs.request_range(start_height, count);
        assert(self.block_stream != null);
        assert(bs.has_inflight_requests());
    }

    /// Records that a candidate block body passed `node.accept` and prunes tracked headers.
    pub fn confirm_block_accepted(self: *Exchange, height: u32, hash: [32]u8) void {
        _ = hash;
        assert(height <= v2.codec.height_max);
        if (self.headers) |*hs| hs.prune_tracked_through(height);
        self.advertise_status();
        assert(self.pending_len <= max_pending_streams);
    }

    /// Fails the peer connection closed when `node.accept` rejects a candidate block body.
    pub fn reject_candidate_block(self: *Exchange) void {
        assert(self.pending_len <= max_pending_streams);
        self.close_action = .{
            .error_code = control.close_bad_prelude,
            .reason = .candidate_rejected,
        };
        self.ctrl.phase = .closed;
        assert(self.is_closed());
    }

    /// Plans the next headers-first or block-download step against `source` deterministically.
    pub fn plan_next_sync(self: *Exchange, source: ChainSource) Error!void {
        assert(self.pending_len <= max_pending_streams);
        try self.plan_next_sync_until(source, null);
        assert(self.reset_len <= max_reset_queue);
    }

    /// Plans the next headers-first or block-download step bounded by optional `max_height`.
    pub fn plan_next_sync_until(
        self: *Exchange,
        source: ChainSource,
        max_height: ?u32,
    ) Error!void {
        if (!self.is_established()) return;
        const tip = source.tip();
        if (max_height) |mh| {
            if (tip.high_height >= mh) return;
        }
        if (self.headers) |*hs| {
            if (hs.sub != null) {
                try hs.update_stop_height(max_height);
            } else if (hs.peer_status) |peer| {
                const known = hs.highest_tracked_height() orelse tip.high_height;
                const need_more = if (max_height) |mh| known < mh else true;
                if (need_more and hs.pending_sub_tx == null and
                    hs.free_tracked_slots() > 0 and peer.selected_tip_height > known)
                {
                    _ = try hs.open_subscription_until(
                        source,
                        header_sync.default_sub_window_headers,
                        max_height,
                    );
                }
            }
        }
        if (self.blocks) |*bs| {
            const peer = bs.peer_status orelse return;
            if (bs.has_inflight_requests()) return;
            const next_h = tip.high_height + 1;
            const upper = if (max_height) |mh|
                @min(peer.servable_high, mh)
            else
                peer.servable_high;
            if (next_h < peer.servable_low or next_h > upper) return;
            const hs = &(self.headers orelse return);
            var count: u32 = 0;
            const cap = @min(peer.max_blocks_per_response, upper - next_h + 1);
            while (count < cap) : (count += 1) {
                if (hs.tracked_header(next_h + count) == null) break;
            }
            if (count > 0) try bs.request_range(next_h, count);
        }
        assert(self.pending_len <= max_pending_streams);
        assert(self.reset_len <= max_reset_queue);
    }

    /// Applies an inbound `Event` to `host` (`node.Trial` / `node.Production`), feeding any
    /// `.candidate_block` into `host.accept(bytes, now_seconds)` and failing closed on rejection.
    pub fn apply_host_event(
        self: *Exchange,
        comptime Host: type,
        host: *Host,
        event: Event,
        now_seconds: u64,
    ) !HostOutcome {
        assert(!self.is_closed());
        if (host.stopped) return error.RecoveryRequired;
        switch (event) {
            .candidate_block => |cand| {
                _ = host.accept(cand.bytes, now_seconds) catch |err| {
                    self.reject_candidate_block();
                    return err;
                };
                self.confirm_block_accepted(cand.height, cand.header_hash);
                if (@hasField(Host, "catalog")) assert(host.catalog.height >= cand.height);
                return .{ .block_accepted = .{ .height = cand.height, .hash = cand.header_hash } };
            },
            else => return .{ .passthrough = event },
        }
    }

    fn feed_control(
        self: *Exchange,
        stream_id: u64,
        data: []const u8,
        fin: bool,
        now_ms: u64,
    ) Error!FeedResult {
        assert(self.ctrl.control_stream_id == stream_id);
        const res = self.ctrl.feed(stream_id, data, fin, now_ms) catch |err| {
            self.sync_control_close();
            return err;
        };
        self.last_activity_ms = now_ms;
        assert(res.consumed <= data.len);
        if (res.completed) |neg| {
            assert(self.ctrl.negotiated != null);
            return .{ .consumed = res.consumed, .event = .{ .handshake_complete = neg } };
        }
        return .{ .consumed = res.consumed, .event = .none };
    }

    fn feed_prelude(
        self: *Exchange,
        idx: usize,
        data: []const u8,
        fin: bool,
        now_ms: u64,
    ) Error!FeedResult {
        assert(idx < self.pending_len);
        assert(self.pending[idx].len <= v2.codec.stream_prelude_max_bytes);
        if (now_ms >= self.pending[idx].deadline_ms) {
            const sid = self.pending[idx].stream_id;
            self.remove_pending_at(idx);
            self.enqueue_reset(sid, control.close_bad_prelude);
            return error.PreludeTimeout;
        }
        var p = &self.pending[idx];
        var off: usize = 0;
        const min_len: usize = v2.codec.stream_prelude_min_bytes;
        if (p.len < 9) {
            const take = @min(9 - @as(usize, p.len), data.len);
            @memcpy(p.buf[p.len .. p.len + take], data[0..take]);
            p.len += @intCast(take);
            off += take;
            if (p.len < 9) {
                if (fin) {
                    const sid = p.stream_id;
                    self.remove_pending_at(idx);
                    self.enqueue_reset(sid, control.close_bad_prelude);
                    return error.Truncated;
                }
                return .{ .consumed = off, .event = .none };
            }
        }
        const flag = p.buf[8];
        if (flag > 1) {
            const sid = p.stream_id;
            self.remove_pending_at(idx);
            self.enqueue_reset(sid, control.close_bad_prelude);
            return error.InvalidFlag;
        }
        const target_len: usize = if (flag == 1) v2.codec.stream_prelude_max_bytes else min_len;
        const take = @min(target_len - @as(usize, p.len), data.len - off);
        @memcpy(p.buf[p.len .. p.len + take], data[off .. off + take]);
        p.len += @intCast(take);
        off += take;
        if (p.len < target_len) {
            if (fin) {
                const sid = p.stream_id;
                self.remove_pending_at(idx);
                self.enqueue_reset(sid, control.close_bad_prelude);
                return error.Truncated;
            }
            return .{ .consumed = off, .event = .none };
        }
        const sid = p.stream_id;
        const raw_copy = p.buf;
        self.remove_pending_at(idx);
        const ev = try self.admit_prelude(sid, raw_copy[0..target_len], now_ms);
        assert(off <= data.len);
        return .{ .consumed = off, .event = ev };
    }

    fn admit_prelude(
        self: *Exchange,
        stream_id: u64,
        raw: []const u8,
        now_ms: u64,
    ) Error!Event {
        assert(raw.len == v2.codec.stream_prelude_min_bytes or
            raw.len == v2.codec.stream_prelude_max_bytes);
        assert(self.is_established());
        const prelude = v2.decode_stream_prelude(raw) catch |err| {
            self.enqueue_reset(stream_id, control.close_bad_prelude);
            return err;
        };
        const neg = self.ctrl.negotiated.?;
        const spec = stream_spec(prelude.stream_kind, prelude.stream_version) orelse {
            self.enqueue_reset(stream_id, control.close_unknown_stream);
            return .{ .stream_rejected = .{
                .stream_id = stream_id,
                .error_code = control.close_unknown_stream,
            } };
        };
        if ((neg.accepted_capabilities & spec.cap) != spec.cap) {
            self.enqueue_reset(stream_id, control.close_unknown_stream);
            return .{ .stream_rejected = .{
                .stream_id = stream_id,
                .error_code = control.close_unknown_stream,
            } };
        }
        if (prelude.request_id != null) {
            return self.fail_stream_and_close(
                stream_id,
                control.close_bad_prelude,
                .bad_prelude,
                error.UnexpectedRequestId,
            );
        }
        if (!v2.frame_cap_carries_payload(prelude.max_frame_bytes)) {
            return self.fail_stream_and_close(
                stream_id,
                control.close_bad_prelude,
                .bad_prelude,
                error.UndersizedFrameCap,
            );
        }
        const peer_is_initiator = self.ctrl.config.role == .responder;
        if (!control.may_open_ordered_stream(spec.opening, peer_is_initiator)) {
            return self.fail_stream_and_close(
                stream_id,
                control.close_bad_prelude,
                .ineligible_opener,
                error.IneligibleOpener,
            );
        }
        self.last_activity_ms = now_ms;
        return self.install_remote_stream(stream_id, spec, prelude.max_frame_bytes, neg);
    }

    fn install_remote_stream(
        self: *Exchange,
        stream_id: u64,
        spec: StreamSpec,
        peer_cap: u32,
        neg: Negotiated,
    ) Event {
        assert(spec.role != .control);
        assert(v2.frame_cap_carries_payload(peer_cap));
        const in_cap = compute_inbound_cap(neg.limits, spec.frame_cap);
        const out_cap = compute_outbound_cap(neg.limits, spec.frame_cap, peer_cap);
        const active = ActiveServiceStream{
            .stream_id = stream_id,
            .opened_locally = false,
            .inbound_frame_cap = in_cap,
            .outbound_frame_cap = out_cap,
        };
        switch (spec.role) {
            .header_sync => {
                if (self.header_stream != null) {
                    // Spec 02 §7.4 rule 1: drop duplicate inbound peer member with code 1.
                    self.enqueue_reset(stream_id, control.close_resource);
                    return .{ .stream_rejected = .{
                        .stream_id = stream_id,
                        .error_code = control.close_resource,
                    } };
                }
                self.header_stream = active;
                self.headers = header_sync.HeaderSyncState.init(
                    self.ctrl.config.network,
                    out_cap,
                    neg.limits.max_message_bytes,
                );
                self.header_reader.reset();
            },
            .block_sync => {
                if (self.block_stream) |existing| {
                    // Spec 02 §7.4 rule 1 / §7.5 rule 2: collision winner or duplicate inbound
                    // resets the peer member with code 1; loser retires its own local stream (0).
                    if (!existing.opened_locally or neg.collision_winner) {
                        self.enqueue_reset(stream_id, control.close_resource);
                        return .{ .stream_rejected = .{
                            .stream_id = stream_id,
                            .error_code = control.close_resource,
                        } };
                    }
                    self.enqueue_reset(existing.stream_id, control.close_neutral);
                }
                self.need_open_block = false;
                self.block_stream = active;
                self.blocks = block_sync.BlockSyncState.init(self.ctrl.config.network, out_cap);
                self.blocks.?.expected_hashes = self.external_hashes;
                self.block_reader.reset();
            },
            .control => unreachable,
        }
        assert(out_cap <= peer_cap);
        return .{ .stream_opened = .{
            .role = spec.role,
            .stream_id = stream_id,
            .stream_kind = spec.kind,
            .stream_version = spec.version,
            .outbound_frame_cap = out_cap,
        } };
    }

    fn feed_header_stream(
        self: *Exchange,
        hs: ActiveServiceStream,
        data: []const u8,
        fin: bool,
        now_ms: u64,
        source: ?ChainSource,
    ) Error!FeedResult {
        const rules_tbl: []const v2.MessageRule = if (self.header_bytes == 177)
            &v2.header_sync.regtest_rules
        else
            &v2.header_sync.common_rules;
        const gate: ResponseGate = if (self.headers.?.sub != null)
            .header_sync_live
        else
            .header_sync_none;
        const r = self.header_reader.feed(
            data,
            hs.inbound_frame_cap,
            rules_tbl,
            gate,
        ) catch |err| {
            return self.fail_stream_and_close(
                hs.stream_id,
                control.close_bad_prelude,
                .stream_protocol_fault,
                err,
            );
        };
        if (r.frame) |frame_bytes| {
            self.last_activity_ms = now_ms;
            const ev = self.headers.?.on_frame(
                frame_bytes,
                source,
                hs.inbound_frame_cap,
            ) catch |err| {
                return self.fail_connection(
                    control.close_bad_prelude,
                    .stream_protocol_fault,
                    err,
                );
            };
            assert(r.consumed <= data.len);
            const mapped: Event = switch (ev) {
                .status => |s| .{ .header_status = s },
                .subscribe_received => |u| .{ .header_subscribe = u },
                .headers_page => |p| .{ .headers_page = p },
                .headers_outcome => |o| .{ .headers_outcome = o },
            };
            return .{ .consumed = r.consumed, .event = mapped };
        }
        if (fin and self.header_reader.len > 0) {
            return self.fail_stream_and_close(
                hs.stream_id,
                control.close_bad_prelude,
                .stream_protocol_fault,
                error.UnexpectedFin,
            );
        }
        assert(r.consumed == data.len);
        return .{ .consumed = r.consumed, .event = .none };
    }

    fn feed_block_stream(
        self: *Exchange,
        bs: ActiveServiceStream,
        data: []const u8,
        fin: bool,
        now_ms: u64,
    ) Error!FeedResult {
        const gate: ResponseGate = if (self.blocks.?.has_inflight_requests())
            .block_sync_live
        else
            .block_sync_none;
        const r = self.block_reader.feed(
            data,
            bs.inbound_frame_cap,
            &v2.block_sync.rules,
            gate,
        ) catch |err| {
            return self.fail_stream_and_close(
                bs.stream_id,
                control.close_bad_prelude,
                .stream_protocol_fault,
                err,
            );
        };
        if (r.frame) |frame_bytes| {
            self.last_activity_ms = now_ms;
            const hs_ptr: ?*const header_sync.HeaderSyncState = if (self.headers) |*h| h else null;
            const ev = self.blocks.?.on_frame(
                frame_bytes,
                hs_ptr,
                bs.inbound_frame_cap,
            ) catch |err| {
                // Spec 05 §4.3 rule 3: unexpected block hash retires Stream 6 neutrally (reset 0)
                // without fault-closing the connection so conformant fork peers stay reachable.
                if (err == error.UnexpectedBlockHash) {
                    self.retire_block_session(bs.stream_id);
                    return err;
                }
                return self.fail_connection(
                    control.close_bad_prelude,
                    .stream_protocol_fault,
                    err,
                );
            };
            assert(r.consumed <= data.len);
            const mapped: Event = switch (ev) {
                .status => |s| .{ .block_status = s },
                .get_blocks => |g| .{ .block_request = g },
                .candidate_block => |c| .{ .candidate_block = c },
                .blocks_done => |d| .{ .blocks_done = d },
                .range_unavailable => |u| .{ .range_unavailable = u },
            };
            return .{ .consumed = r.consumed, .event = mapped };
        }
        if (fin and self.block_reader.len > 0) {
            return self.fail_stream_and_close(
                bs.stream_id,
                control.close_bad_prelude,
                .stream_protocol_fault,
                error.UnexpectedFin,
            );
        }
        assert(r.consumed == data.len);
        return .{ .consumed = r.consumed, .event = .none };
    }

    fn poll_control_action(self: *Exchange, out_buf: []u8) Error!?Action {
        const prev_phase = self.ctrl.phase;
        const maybe = try self.ctrl.poll_outbound(out_buf);
        const bytes = maybe orelse return null;
        const sid = self.ctrl.control_stream_id.?;
        assert(bytes.len > control.control_length_bytes);
        if (prev_phase == .sending_hello) {
            return .{ .open_stream = .{
                .role = .control,
                .stream_id = sid,
                .bytes = bytes,
                .fin = true,
            } };
        }
        assert(prev_phase == .sending_ack);
        return .{ .send_bytes = .{
            .role = .control,
            .stream_id = sid,
            .bytes = bytes,
            .fin = true,
        } };
    }

    fn schedule_proactive_streams(self: *Exchange) void {
        if (self.established_streams_queued) return;
        const neg = self.ctrl.negotiated.?;
        assert(self.is_established());
        const is_init = self.ctrl.config.role == .initiator;
        if ((neg.accepted_capabilities & v2.header_sync.capability) != 0 and
            control.opens_ordered_stream_locally(.initiator_only, is_init, neg.collision_winner))
        {
            self.need_open_header = true;
        }
        if ((neg.accepted_capabilities & v2.block_sync.capability) != 0 and
            control.opens_ordered_stream_locally(.either_side, is_init, neg.collision_winner) and
            self.block_stream == null)
        {
            self.need_open_block = true;
        }
        self.established_streams_queued = true;
        assert(self.established_streams_queued);
    }

    fn poll_stream_open_action(self: *Exchange, out_buf: []u8) Error!?Action {
        const neg = self.ctrl.negotiated.?;
        assert(self.is_established());
        assert(self.pending_len <= max_pending_streams);
        if (self.need_open_header) {
            self.need_open_header = false;
            const sid = self.alloc_local_stream_id();
            const cap = compute_inbound_cap(neg.limits, v2.header_sync.frame_cap);
            const prelude = v2.StreamPrelude{
                .stream_kind = v2.header_sync.stream_kind,
                .stream_version = v2.header_sync.stream_version,
                .request_id = null,
                .max_frame_bytes = cap,
            };
            const bytes = try v2.encode_stream_prelude(out_buf, &prelude);
            self.header_stream = .{
                .stream_id = sid,
                .opened_locally = true,
                .inbound_frame_cap = cap,
                .outbound_frame_cap = cap,
            };
            self.headers = header_sync.HeaderSyncState.init(
                self.ctrl.config.network,
                cap,
                neg.limits.max_message_bytes,
            );
            return .{ .open_stream = .{
                .role = .header_sync,
                .stream_id = sid,
                .bytes = bytes,
                .fin = false,
            } };
        }
        if (self.need_open_block) {
            self.need_open_block = false;
            const sid = self.alloc_local_stream_id();
            const blk_cap = v2.block_sync.max_message_bytes + v2.frame_header_bytes;
            const cap = compute_inbound_cap(neg.limits, blk_cap);
            const prelude = v2.StreamPrelude{
                .stream_kind = v2.block_sync.stream_kind,
                .stream_version = v2.block_sync.stream_version,
                .request_id = null,
                .max_frame_bytes = cap,
            };
            const bytes = try v2.encode_stream_prelude(out_buf, &prelude);
            self.block_stream = .{
                .stream_id = sid,
                .opened_locally = true,
                .inbound_frame_cap = cap,
                .outbound_frame_cap = cap,
            };
            self.blocks = block_sync.BlockSyncState.init(self.ctrl.config.network, cap);
            self.blocks.?.expected_hashes = self.external_hashes;
            return .{ .open_stream = .{
                .role = .block_sync,
                .stream_id = sid,
                .bytes = bytes,
                .fin = false,
            } };
        }
        return null;
    }

    fn alloc_local_stream_id(self: *Exchange) u64 {
        const sid = self.next_local_stream_id;
        self.next_local_stream_id += 4;
        const expected: u64 = if (self.ctrl.config.role == .initiator) 0 else 1;
        assert((sid & 0x03) == expected);
        assert(self.next_local_stream_id == sid + 4);
        return sid;
    }

    fn is_known_stream(self: *const Exchange, stream_id: u64) bool {
        assert(self.pending_len <= max_pending_streams);
        assert(self.reset_len <= max_reset_queue);
        if (self.ctrl.control_stream_id == stream_id) return true;
        if (self.header_stream != null and self.header_stream.?.stream_id == stream_id) return true;
        if (self.block_stream != null and self.block_stream.?.stream_id == stream_id) return true;
        return self.find_pending(stream_id) != null;
    }

    fn find_pending(self: *const Exchange, stream_id: u64) ?usize {
        assert(self.pending_len <= max_pending_streams);
        for (self.pending[0..self.pending_len], 0..) |p, idx| {
            if (p.stream_id == stream_id) {
                assert(idx < self.pending_len);
                assert(self.pending[idx].len <= v2.codec.stream_prelude_max_bytes);
                return idx;
            }
        }
        return null;
    }

    fn remove_pending_at(self: *Exchange, idx: usize) void {
        assert(idx < self.pending_len);
        assert(self.pending[idx].len <= v2.codec.stream_prelude_max_bytes);
        const tail = self.pending_len - 1;
        if (idx < tail) {
            std.mem.copyForwards(
                PendingStream,
                self.pending[idx..tail],
                self.pending[idx + 1 .. self.pending_len],
            );
        }
        self.pending_len = tail;
        assert(self.pending_len < max_pending_streams);
    }

    fn enqueue_reset(self: *Exchange, stream_id: u64, error_code: u32) void {
        assert(self.reset_len <= max_reset_queue);
        if (self.reset_len < max_reset_queue) {
            self.resets[self.reset_len] = .{ .stream_id = stream_id, .error_code = error_code };
            self.reset_len += 1;
        }
        assert(self.reset_len <= max_reset_queue);
    }

    fn pop_reset(self: *Exchange) ResetStreamAction {
        assert(self.reset_len > 0);
        const out = self.resets[0];
        const tail = self.reset_len - 1;
        if (tail > 0) {
            std.mem.copyForwards(
                ResetStreamAction,
                self.resets[0..tail],
                self.resets[1..self.reset_len],
            );
        }
        self.reset_len = tail;
        assert(self.reset_len < max_reset_queue);
        return out;
    }

    fn sync_control_close(self: *Exchange) void {
        assert(self.pending_len <= max_pending_streams);
        if (self.ctrl.close_action) |ca| {
            self.close_action = ca;
        }
        assert(self.ctrl.phase == .closed or self.close_action == null);
    }

    fn fail_stream_and_close(
        self: *Exchange,
        stream_id: u64,
        reset_code: u32,
        reason: CloseReason,
        err: Error,
    ) Error {
        assert(reason != .none);
        assert(reset_code <= control.close_unknown_stream);
        self.enqueue_reset(stream_id, reset_code);
        return self.fail_connection(control.close_neutral, reason, err);
    }

    fn retire_block_session(self: *Exchange, stream_id: u64) void {
        assert(self.block_stream != null);
        assert(self.block_stream.?.stream_id == stream_id);
        self.enqueue_reset(stream_id, control.close_neutral);
        self.block_stream = null;
        self.blocks = null;
        self.block_reader.reset();
    }

    fn fail_connection(self: *Exchange, code: u32, reason: CloseReason, err: Error) Error {
        assert(reason != .none);
        self.close_action = .{ .error_code = code, .reason = reason };
        self.ctrl.phase = .closed;
        assert(self.is_closed());
        return err;
    }
};

const StreamSpec = struct {
    role: StreamRole,
    kind: u16,
    version: u16,
    cap: u64,
    frame_cap: u32,
    opening: control.SessionOpening,
};

fn stream_spec(kind: u16, version: u16) ?StreamSpec {
    if (kind == v2.header_sync.stream_kind and version == v2.header_sync.stream_version) {
        return .{
            .role = .header_sync,
            .kind = kind,
            .version = version,
            .cap = v2.header_sync.capability,
            .frame_cap = v2.header_sync.frame_cap,
            .opening = .initiator_only,
        };
    }
    if (kind == v2.block_sync.stream_kind and version == v2.block_sync.stream_version) {
        return .{
            .role = .block_sync,
            .kind = kind,
            .version = version,
            .cap = v2.block_sync.capability,
            .frame_cap = v2.block_sync.max_message_bytes + v2.frame_header_bytes,
            .opening = .either_side,
        };
    }
    assert(kind != 5 or version != 9);
    assert(kind != 6 or version != 3);
    return null;
}

fn compute_inbound_cap(limits: v2.ControlLimits, stream_cap: u32) u32 {
    const app_cap = @min(limits.max_frame_bytes, stream_cap);
    const msg_cap = limits.max_message_bytes +| v2.frame_header_bytes;
    const cap = @min(app_cap, msg_cap);
    assert(v2.frame_cap_carries_payload(cap));
    assert(cap <= stream_cap);
    return cap;
}

fn compute_outbound_cap(limits: v2.ControlLimits, stream_cap: u32, peer_cap: u32) u32 {
    const app_cap = @min(limits.max_frame_bytes, stream_cap);
    const cap = @min(app_cap, peer_cap);
    assert(cap <= peer_cap);
    assert(cap <= stream_cap);
    return cap;
}

// ============================================================================
// Deterministic tests: two independent instances, real node.Trial + regtest,
// real Mainnet NU7 fixtures/nu7.zref, collision, negative & seeded fuzz tests.
// ============================================================================

const testing = std.testing;
const journal = @import("../../../storage/root.zig").journal;
const node = @import("../../../node/root.zig").host;
const reference = @import("../../../testing/root.zig").reference;

const reg1 = @embedFile("../../../testdata/regtest/regtest-1.bin");
const reg2 = @embedFile("../../../testdata/regtest/regtest-2.bin");
const reg3 = @embedFile("../../../testdata/regtest/regtest-3.bin");
const known_id = [_]u8{0x5a} ** 16;
const never_time: u64 = 1_800_000_000;

test {
    testing.refAllDecls(control);
    testing.refAllDecls(header_sync);
    testing.refAllDecls(block_sync);
    testing.refAllDecls(source_mod);
}

fn deliver_bytes_chunked(
    dst: *Exchange,
    stream_id: u64,
    bytes: []const u8,
    fin: bool,
    now_ms: u64,
    src_opt: ?ChainSource,
    comptime Host: type,
    host_opt: ?*Host,
    now_sec: u32,
) !u32 {
    var accepted: u32 = 0;
    var off: usize = 0;
    while (off < bytes.len) {
        const res = try dst.feed_stream_data(
            stream_id,
            bytes[off..],
            fin and off == 0,
            now_ms,
            src_opt,
        );
        try testing.expect(res.consumed > 0);
        off += res.consumed;
        if (host_opt) |h| {
            const out = try dst.apply_host_event(Host, h, res.event, now_sec);
            if (out == .block_accepted) accepted += 1;
        }
    }
    return accepted;
}

fn pump_host_one_way(
    sender: *Exchange,
    src_s: ChainSource,
    receiver: *Exchange,
    src_r: ChainSource,
    host_r: *node.Trial,
    out_buf: []u8,
    now_ms: u64,
    now_sec: u32,
) !struct { moved: bool, accepted: u32 } {
    const act = (try sender.poll_action(src_s, out_buf)) orelse {
        return .{ .moved = false, .accepted = 0 };
    };
    var acc: u32 = 0;
    switch (act) {
        .open_stream => |op| {
            try receiver.on_stream_opened(op.stream_id, now_ms);
            acc = try deliver_bytes_chunked(
                receiver,
                op.stream_id,
                op.bytes,
                op.fin,
                now_ms,
                src_r,
                node.Trial,
                host_r,
                now_sec,
            );
        },
        .send_bytes => |sb| {
            acc = try deliver_bytes_chunked(
                receiver,
                sb.stream_id,
                sb.bytes,
                sb.fin,
                now_ms,
                src_r,
                node.Trial,
                host_r,
                now_sec,
            );
        },
        .reset_stream => |rs| try receiver.on_stream_reset(rs.stream_id, rs.error_code, now_ms),
        .close_connection => return .{ .moved = false, .accepted = 0 },
    }
    return .{ .moved = true, .accepted = acc };
}

fn pump_pair_hosts(
    a: *Exchange,
    host_a: *node.Trial,
    b: *Exchange,
    host_b: *node.Trial,
    out_buf: []u8,
    now_ms: u64,
    now_sec: u32,
) !u32 {
    var total_accepted: u32 = 0;
    for (0..64) |_| {
        const src_a = CatalogSource.init(&host_a.catalog, host_a.head.chain.work);
        const src_b = CatalogSource.init(&host_b.catalog, host_b.head.chain.work);
        try a.plan_next_sync(src_a.as_source());
        try b.plan_next_sync(src_b.as_source());
        const r1 = try pump_host_one_way(
            a,
            src_a.as_source(),
            b,
            src_b.as_source(),
            host_b,
            out_buf,
            now_ms,
            now_sec,
        );
        const r2 = try pump_host_one_way(
            b,
            src_b.as_source(),
            a,
            src_a.as_source(),
            host_a,
            out_buf,
            now_ms,
            now_sec,
        );
        total_accepted += r1.accepted + r2.accepted;
        if (!r1.moved and !r2.moved) break;
    }
    return total_accepted;
}

test "two independent Exchange instances sync regtest blocks 1..3 into node.Trial via node.accept" {
    const mem_a = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_a);
    const mem_b = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_b);
    var vol_a: [32768]u8 = undefined;
    var stab_a: [32768]u8 = undefined;
    var vol_b: [32768]u8 = undefined;
    var stab_b: [32768]u8 = undefined;
    var disk_a = journal.FaultStore.init(&vol_a, &stab_a);
    var disk_b = journal.FaultStore.init(&vol_b, &stab_b);
    var server_node: node.Trial = undefined;
    var follower_node: node.Trial = undefined;
    try server_node.open(mem_a, &disk_a, .regtest, known_id, never_time);
    try follower_node.open(mem_b, &disk_b, .regtest, known_id, never_time);
    _ = try server_node.accept(reg1, never_time);
    _ = try server_node.accept(reg2, never_time);
    _ = try server_node.accept(reg3, never_time);
    try testing.expectEqual(@as(u32, 3), server_node.catalog.height);
    try testing.expectEqual(@as(u32, 0), follower_node.catalog.height);

    var c_a: [512]u8 = undefined;
    var h_a: [16384]u8 = undefined;
    var b_a: [16384]u8 = undefined;
    var c_b: [512]u8 = undefined;
    var h_b: [16384]u8 = undefined;
    var b_b: [16384]u8 = undefined;
    var tx_buf: [16384]u8 = undefined;

    const id_follower = [_]u8{0x22} ** 32;
    const id_server = [_]u8{0x11} ** 32; // server has smaller ID -> server opens Stream 6!
    var follower = try Exchange.init(
        Config.for_network(.initiator, .regtest, id_follower, id_server),
        .{ .control_rx = &c_a, .header_rx = &h_a, .block_rx = &b_a },
    );
    var server = try Exchange.init(
        Config.for_network(.responder, .regtest, id_server, id_follower),
        .{ .control_rx = &c_b, .header_rx = &h_b, .block_rx = &b_b },
    );
    try follower.start(100, [_]u8{0xa1} ** 32);
    try server.start(100, [_]u8{0xb2} ** 32);

    const accepted = try pump_pair_hosts(
        &follower,
        &follower_node,
        &server,
        &server_node,
        &tx_buf,
        110,
        @intCast(never_time),
    );
    try testing.expect(follower.is_established());
    try testing.expect(server.is_established());
    try testing.expectEqual(@as(u64, 4), follower.header_stream.?.stream_id);
    try testing.expectEqual(@as(u64, 1), server.block_stream.?.stream_id);
    try testing.expectEqual(@as(u32, 3), accepted);
    try testing.expectEqual(@as(u32, 3), follower_node.catalog.height);
    try testing.expectEqualSlices(u8, &server_node.catalog.tip(), &follower_node.catalog.tip());
}

const Nu7SliceSource = struct {
    records: []const reference.Record,
    count: usize,

    fn as_source(self: *const Nu7SliceSource) ChainSource {
        return .{ .ctx = @ptrCast(self), .vtable = &vtable };
    }

    const vtable = ChainSource.VTable{
        .tip = tip_fn,
        .height_of = height_of_fn,
        .header_at = header_at_fn,
        .block_at = block_at_fn,
        .fill_locator = fill_locator_fn,
    };

    fn from_ctx(ctx: *const anyopaque) *const Nu7SliceSource {
        return @ptrCast(@alignCast(ctx));
    }

    fn tip_fn(ctx: *const anyopaque) ChainTip {
        const s = from_ctx(ctx);
        return .{
            .low_height = s.records[0].height,
            .high_height = s.records[s.count - 1].height,
            .anchor_hash = s.records[0].hash,
            .tip_hash = s.records[s.count - 1].hash,
            .work = s.count,
        };
    }

    fn height_of_fn(ctx: *const anyopaque, hash: [32]u8) ?u32 {
        const s = from_ctx(ctx);
        for (s.records[0..s.count]) |rec| {
            if (std.mem.eql(u8, &rec.hash, &hash)) return rec.height;
        }
        return null;
    }

    fn header_at_fn(ctx: *const anyopaque, height: u32) ?[]const u8 {
        const s = from_ctx(ctx);
        const base = s.records[0].height;
        if (height < base or height >= base + s.count) return null;
        return s.records[height - base].bytes[0..1487];
    }

    fn block_at_fn(ctx: *const anyopaque, height: u32) ?[]const u8 {
        const s = from_ctx(ctx);
        const base = s.records[0].height;
        if (height < base or height >= base + s.count) return null;
        return s.records[height - base].bytes;
    }

    fn fill_locator_fn(ctx: *const anyopaque, out: *[13][32]u8) u8 {
        const s = from_ctx(ctx);
        const n = @min(s.count, 13);
        for (0..n) |i| {
            out[i] = s.records[s.count - 1 - i].hash;
        }
        return @intCast(n);
    }
};

fn pump_nu7_once(
    sender: *Exchange,
    sender_src: ChainSource,
    receiver: *Exchange,
    receiver_src: ChainSource,
    tx_buf: []u8,
    received_blocks: *u32,
    received_txs: *u32,
    expected_records: []const reference.Record,
) !bool {
    const act = (try sender.poll_action(sender_src, tx_buf)) orelse return false;
    switch (act) {
        .open_stream => |op| {
            try receiver.on_stream_opened(op.stream_id, 500);
            try feed_nu7_bytes(
                receiver,
                op.stream_id,
                op.bytes,
                op.fin,
                receiver_src,
                received_blocks,
                received_txs,
                expected_records,
            );
        },
        .send_bytes => |sb| {
            try feed_nu7_bytes(
                receiver,
                sb.stream_id,
                sb.bytes,
                sb.fin,
                receiver_src,
                received_blocks,
                received_txs,
                expected_records,
            );
        },
        .reset_stream => |rs| try receiver.on_stream_reset(rs.stream_id, rs.error_code, 500),
        .close_connection => return false,
    }
    return true;
}

fn feed_nu7_bytes(
    receiver: *Exchange,
    stream_id: u64,
    bytes: []const u8,
    fin: bool,
    receiver_src: ChainSource,
    received_blocks: *u32,
    received_txs: *u32,
    expected_records: []const reference.Record,
) !void {
    var off: usize = 0;
    while (off < bytes.len) {
        const res = try receiver.feed_stream_data(stream_id, bytes[off..], fin, 500, receiver_src);
        try testing.expect(res.consumed > 0);
        off += res.consumed;
        if (res.event == .candidate_block) {
            const cand = res.event.candidate_block;
            const parsed = try block.Parsed.parse(cand.bytes, .mainnet);
            const report = try parsed.inspect(.{ .network = .mainnet, .height = cand.height });
            const idx = cand.height - expected_records[0].height;
            try testing.expectEqualSlices(u8, expected_records[idx].bytes, cand.bytes);
            try testing.expectEqualSlices(u8, &expected_records[idx].hash, &parsed.header.hash);
            try testing.expectEqualSlices(u8, &expected_records[idx].auth, &report.auth_root);
            try report.check_commitment(&parsed.header, expected_records[idx].history);
            received_blocks.* += 1;
            received_txs.* += parsed.count;
            receiver.confirm_block_accepted(cand.height, cand.header_hash);
        }
    }
}

fn load_nu7_slice(zref: []const u8, out: *[6]reference.Record) !void {
    var reader = try reference.Reader.init(zref);
    var captured: usize = 0;
    const start_h = reference.activation - 1;
    while (captured < out.len) {
        const rec = try reader.next();
        if (rec.height >= start_h) {
            out[captured] = rec;
            captured += 1;
        }
    }
}

test "real Mainnet NU7 activation blocks and transactions synced across two Exchange instances" {
    const zref = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(zref);

    var records: [6]reference.Record = undefined;
    try load_nu7_slice(zref, &records);
    try testing.expectEqual(reference.activation - 1, records[0].height);
    try testing.expectEqual(reference.activation + 4, records[5].height);

    const frame_sz: usize = 256 * 1024;
    const pool = try testing.allocator.alloc(u8, frame_sz * 5 + 1024);
    defer testing.allocator.free(pool);
    var follower = try Exchange.init(
        Config.for_network(.initiator, .mainnet, [_]u8{0x10} ** 32, [_]u8{0x20} ** 32),
        .{
            .control_rx = pool[0..512],
            .header_rx = pool[512 .. 512 + frame_sz],
            .block_rx = pool[512 + frame_sz .. 512 + frame_sz * 2],
        },
    );
    var server = try Exchange.init(
        Config.for_network(.responder, .mainnet, [_]u8{0x20} ** 32, [_]u8{0x10} ** 32),
        .{
            .control_rx = pool[512 + frame_sz * 2 .. 1024 + frame_sz * 2],
            .header_rx = pool[1024 + frame_sz * 2 .. 1024 + frame_sz * 3],
            .block_rx = pool[1024 + frame_sz * 3 .. 1024 + frame_sz * 4],
        },
    );
    const tx_buf = pool[1024 + frame_sz * 4 .. 1024 + frame_sz * 5];
    try establish_pair(&follower, &server, tx_buf, 400);

    const full_src = Nu7SliceSource{ .records = &records, .count = 6 };
    var client_src = Nu7SliceSource{ .records = &records, .count = 1 };
    var got_blocks: u32 = 0;
    var got_txs: u32 = 0;
    for (0..64) |_| {
        client_src.count = 1 + got_blocks;
        try follower.plan_next_sync(client_src.as_source());
        const m1 = try pump_nu7_once(
            &follower,
            client_src.as_source(),
            &server,
            full_src.as_source(),
            tx_buf,
            &got_blocks,
            &got_txs,
            &records,
        );
        const m2 = try pump_nu7_once(
            &server,
            full_src.as_source(),
            &follower,
            client_src.as_source(),
            tx_buf,
            &got_blocks,
            &got_txs,
            &records,
        );
        if (!m1 and !m2) break;
    }
    try testing.expectEqual(@as(u32, 5), got_blocks);
    try testing.expect(got_txs >= 5);
}

test "Stream 6 collision tiebreak, ineligible Stream 5 opener, and unknown stream reset" {
    var bufs_a: [3][4096]u8 = undefined;
    var bufs_b: [3][4096]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;

    var winner = try Exchange.init(
        Config.for_network(.initiator, .regtest, [_]u8{0x01} ** 32, [_]u8{0x02} ** 32),
        .{ .control_rx = &bufs_a[0], .header_rx = &bufs_a[1], .block_rx = &bufs_a[2] },
    );
    var loser = try Exchange.init(
        Config.for_network(.responder, .regtest, [_]u8{0x02} ** 32, [_]u8{0x01} ** 32),
        .{ .control_rx = &bufs_b[0], .header_rx = &bufs_b[1], .block_rx = &bufs_b[2] },
    );
    try establish_pair(&winner, &loser, &tx_buf, 10);

    const s5 = (try winner.poll_action(null, &tx_buf)).?.open_stream;
    const s6 = (try winner.poll_action(null, &tx_buf)).?.open_stream;
    try testing.expectEqual(StreamRole.header_sync, s5.role);
    try testing.expectEqual(StreamRole.block_sync, s6.role);

    var pbuf: [32]u8 = undefined;
    const unk = try v2.encode_stream_prelude(&pbuf, &.{
        .stream_kind = 99,
        .stream_version = 1,
        .request_id = null,
        .max_frame_bytes = 1024,
    });
    try winner.on_stream_opened(1, 20);
    const unk_res = try winner.feed_stream_data(1, unk, false, 20, null);
    try testing.expectEqual(control.close_unknown_stream, unk_res.event.stream_rejected.error_code);
    try testing.expect(winner.is_established());
    const reset_act = (try winner.poll_action(null, &tx_buf)).?.reset_stream;
    try testing.expectEqual(@as(u64, 1), reset_act.stream_id);

    const dup6 = try v2.encode_stream_prelude(&pbuf, &.{
        .stream_kind = v2.block_sync.stream_kind,
        .stream_version = v2.block_sync.stream_version,
        .request_id = null,
        .max_frame_bytes = 4096,
    });
    try winner.on_stream_opened(5, 25);
    const col_res = try winner.feed_stream_data(5, dup6, false, 25, null);
    try testing.expectEqual(control.close_resource, col_res.event.stream_rejected.error_code);
    const col_rst = (try winner.poll_action(null, &tx_buf)).?.reset_stream;
    try testing.expectEqual(@as(u64, 5), col_rst.stream_id);
    try testing.expectEqual(control.close_resource, col_rst.error_code);
    try testing.expectEqual(@as(u64, 8), winner.block_stream.?.stream_id);

    const illegal5 = try v2.encode_stream_prelude(&pbuf, &.{
        .stream_kind = v2.header_sync.stream_kind,
        .stream_version = v2.header_sync.stream_version,
        .request_id = null,
        .max_frame_bytes = 4096,
    });
    try winner.on_stream_opened(9, 30);
    try testing.expectError(
        error.IneligibleOpener,
        winner.feed_stream_data(9, illegal5, false, 30, null),
    );
    try testing.expect(winner.is_closed());
    const bad_rst = (try winner.poll_action(null, &tx_buf)).?.reset_stream;
    try testing.expectEqual(@as(u64, 9), bad_rst.stream_id);
    try testing.expectEqual(control.close_bad_prelude, bad_rst.error_code);
    const bad_close = (try winner.poll_action(null, &tx_buf)).?.close_connection;
    try testing.expectEqual(control.close_neutral, bad_close.error_code);
    try testing.expectEqual(CloseReason.ineligible_opener, bad_close.reason);
}

test "tampered candidate block body is rejected by node.accept and closes exchange" {
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    var vol: [32768]u8 = undefined;
    var stab: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stab);
    var follower_node: node.Trial = undefined;
    try follower_node.open(mem, &disk, .regtest, known_id, never_time);

    var bufs: [3][4096]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;
    var ex = try Exchange.init(
        Config.for_network(.initiator, .regtest, [_]u8{0x01} ** 32, [_]u8{0x02} ** 32),
        .{ .control_rx = &bufs[0], .header_rx = &bufs[1], .block_rx = &bufs[2] },
    );
    try ex.start(100, [_]u8{0x51} ** 32);
    const hello = (try ex.poll_action(null, &tx_buf)).?.open_stream;
    const ack = v2.ControlAck{
        .peer_nonce = [_]u8{0x52} ** 32,
        .remote_peer_nonce = [_]u8{0x51} ** 32,
        .accepted_capabilities = control.default_capabilities,
        .accepted_limits = control.default_limits,
    };
    var ack_raw: [108]u8 = undefined;
    const ack_p = try v2.encode_control_ack(&ack_raw, &ack);
    const ack_f = try control.encode_control_frame(&tx_buf, ack_p, 1024);
    _ = try ex.feed_stream_data(hello.stream_id, ack_f, true, 105, null);
    _ = try ex.poll_action(null, &tx_buf); // open Stream 5
    const s6 = (try ex.poll_action(null, &tx_buf)).?.open_stream;

    // Feed peer block status, request block 1, then feed a tampered reg1 body.
    const st_msg = v2.block_sync.Message{ .status = .{
        .servable_low = 0,
        .servable_high = 1,
        .tip_hash = [_]u8{0x77} ** 32,
        .max_blocks_per_response = 4,
        .max_inflight_requests = 4,
        .max_response_bytes = 65536,
    } };
    const st_f = try v2.block_sync.encode_frame(&tx_buf, &st_msg, 4096);
    _ = try ex.feed_stream_data(s6.stream_id, st_f, false, 110, null);
    try ex.request_blocks(1, 1);
    _ = try ex.poll_action(null, &tx_buf); // send GetBlocks

    var bad_reg1 = reg1.*;
    bad_reg1[69] ^= 0x40; // corrupt header commitment -> fails late verification in node.accept
    const blk_msg = v2.block_sync.Message{ .block = &bad_reg1 };
    const blk_f = try v2.block_sync.encode_frame(&tx_buf, &blk_msg, 4096);
    const fed = try ex.feed_stream_data(s6.stream_id, blk_f, false, 115, null);
    try testing.expect(fed.event == .candidate_block);
    try testing.expectError(
        error.WrongCommitment,
        ex.apply_host_event(node.Trial, &follower_node, fed.event, @intCast(never_time)),
    );
    try testing.expect(ex.is_closed());
    try testing.expectEqual(@as(u32, 0), follower_node.catalog.height);
    const close_act = (try ex.poll_action(null, &tx_buf)).?.close_connection;
    try testing.expectEqual(CloseReason.candidate_rejected, close_act.reason);
}

fn establish_pair(
    a: *Exchange,
    b: *Exchange,
    tx_buf: []u8,
    now_ms: u64,
) !void {
    try a.start(now_ms, [_]u8{0x61} ** 32);
    try b.start(now_ms, [_]u8{0x62} ** 32);
    const h = (try a.poll_action(null, tx_buf)).?.open_stream;
    try b.on_stream_opened(h.stream_id, now_ms + 1);
    _ = try b.feed_stream_data(h.stream_id, h.bytes, true, now_ms + 2, null);
    const ack = (try b.poll_action(null, tx_buf)).?.send_bytes;
    _ = try a.feed_stream_data(ack.stream_id, ack.bytes, true, now_ms + 3, null);
    try testing.expect(a.is_established());
    try testing.expect(b.is_established());
}

fn step_mainnet_catalog_pair(
    cli: *Exchange,
    cli_cat: *catalog.Catalog,
    srv: *Exchange,
    srv_cat: *const catalog.Catalog,
    tx_buf: []u8,
    saw_grant: *bool,
    saw_closed: *bool,
) !bool {
    const s_src = CatalogSource.init(srv_cat, 10);
    const c_src = CatalogSource.init(cli_cat, cli_cat.height + 1);
    var moved = false;
    if (try cli.poll_action(c_src.as_source(), tx_buf)) |act| {
        moved = true;
        switch (act) {
            .open_stream => |op| {
                try srv.on_stream_opened(op.stream_id, 1010);
                _ = try srv.feed_stream_data(
                    op.stream_id,
                    op.bytes,
                    op.fin,
                    1010,
                    s_src.as_source(),
                );
            },
            .send_bytes => |sb| {
                const r = try srv.feed_stream_data(
                    sb.stream_id,
                    sb.bytes,
                    sb.fin,
                    1010,
                    s_src.as_source(),
                );
                if (r.event == .header_subscribe and
                    r.event.header_subscribe.operation == .grant)
                {
                    saw_grant.* = true;
                }
            },
            else => {},
        }
    }
    if (try srv.poll_action(s_src.as_source(), tx_buf)) |act| {
        moved = true;
        if (act == .send_bytes) {
            const sb = act.send_bytes;
            const r = try cli.feed_stream_data(
                sb.stream_id,
                sb.bytes,
                sb.fin,
                1010,
                c_src.as_source(),
            );
            if (r.event == .headers_outcome and
                r.event.headers_outcome.outcome == .subscription_closed)
            {
                saw_closed.* = true;
            }
            if (r.event == .candidate_block) {
                const cand = r.event.candidate_block;
                const parsed = try block.Parsed.parse(cand.bytes, .mainnet);
                try cli_cat.reserve(&parsed, cand.bytes.len);
                cli_cat.publish(&parsed, cand.bytes);
                cli.confirm_block_accepted(cand.height, cand.header_hash);
            }
        }
    }
    return moved;
}

test "Mainnet blocks 0..9 multi-page header grant refill and block sync via Catalog" {
    var entries_srv: [10]catalog.Entry = undefined;
    var bodies_srv: [32 * 1024]u8 = undefined;
    var srv_cat = try catalog.Catalog.init(.mainnet, &entries_srv, &bodies_srv);
    inline for (1..10) |i| {
        const raw = @embedFile(
            std.fmt.comptimePrint("../../../testdata/mainnet/main-{d}.bin", .{i}),
        );
        const parsed = try block.Parsed.parse(raw, .mainnet);
        srv_cat.publish(&parsed, raw);
    }
    var entries_cli: [10]catalog.Entry = undefined;
    var bodies_cli: [32 * 1024]u8 = undefined;
    var cli_cat = try catalog.Catalog.init(.mainnet, &entries_cli, &bodies_cli);

    const pool = try testing.allocator.alloc(u8, 64 * 1024 * 5);
    defer testing.allocator.free(pool);
    var cli = try Exchange.init(
        Config.for_network(.initiator, .mainnet, [_]u8{0x01} ** 32, [_]u8{0x02} ** 32),
        .{
            .control_rx = pool[0..512],
            .header_rx = pool[512 .. 512 + 64 * 1024],
            .block_rx = pool[512 + 64 * 1024 .. 512 + 128 * 1024],
        },
    );
    var srv = try Exchange.init(
        Config.for_network(.responder, .mainnet, [_]u8{0x02} ** 32, [_]u8{0x01} ** 32),
        .{
            .control_rx = pool[512 + 128 * 1024 .. 1024 + 128 * 1024],
            .header_rx = pool[1024 + 128 * 1024 .. 1024 + 192 * 1024],
            .block_rx = pool[1024 + 192 * 1024 .. 1024 + 256 * 1024],
        },
    );
    const tx_buf = pool[1024 + 256 * 1024 .. 64 * 1024 * 5];
    try establish_pair(&cli, &srv, tx_buf, 1000);

    var saw_grant = false;
    var saw_closed = false;
    var sub_opened = false;
    for (0..80) |_| {
        const c_src = CatalogSource.init(&cli_cat, cli_cat.height + 1);
        if (!sub_opened and cli.headers != null and cli.headers.?.peer_status != null) {
            _ = try cli.request_headers(c_src.as_source(), 4);
            sub_opened = true;
        }
        try cli.plan_next_sync(c_src.as_source());
        const moved = try step_mainnet_catalog_pair(
            &cli,
            &cli_cat,
            &srv,
            &srv_cat,
            tx_buf,
            &saw_grant,
            &saw_closed,
        );
        if (!moved) break;
    }
    try testing.expect(saw_grant);
    try testing.expect(saw_closed);
    try testing.expectEqual(@as(u32, 9), cli_cat.height);
    try testing.expectEqualSlices(u8, &srv_cat.tip(), &cli_cat.tip());
}

test "negative protocol faults: timeouts, bad preludes, overlap, unsolicited block" {
    var bufs_a: [3][4096]u8 = undefined;
    var bufs_b: [3][4096]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;

    var cli = try Exchange.init(
        Config.for_network(.initiator, .regtest, [_]u8{0x01} ** 32, [_]u8{0x02} ** 32),
        .{ .control_rx = &bufs_a[0], .header_rx = &bufs_a[1], .block_rx = &bufs_a[2] },
    );
    var srv = try Exchange.init(
        Config.for_network(.responder, .regtest, [_]u8{0x02} ** 32, [_]u8{0x01} ** 32),
        .{ .control_rx = &bufs_b[0], .header_rx = &bufs_b[1], .block_rx = &bufs_b[2] },
    );
    try establish_pair(&cli, &srv, &tx_buf, 100);

    // Prelude timeout resets pending stream without killing connection.
    try srv.on_stream_opened(12, 105);
    const pt = 105 + control.default_prelude_timeout_ms;
    try testing.expectError(error.PreludeTimeout, srv.tick(pt));
    const rst = (try srv.poll_action(null, &tx_buf)).?.reset_stream;
    try testing.expectEqual(@as(u64, 12), rst.stream_id);
    try testing.expect(srv.is_established());

    // Open Stream 5 then Stream 6 (delivering each prelude before reusing tx_buf).
    const s5 = (try cli.poll_action(null, &tx_buf)).?.open_stream;
    try srv.on_stream_opened(s5.stream_id, 110);
    _ = try srv.feed_stream_data(s5.stream_id, s5.bytes, false, 110, null);
    const s6 = (try cli.poll_action(null, &tx_buf)).?.open_stream;
    try srv.on_stream_opened(s6.stream_id, 110);
    _ = try srv.feed_stream_data(s6.stream_id, s6.bytes, false, 110, null);

    // Unsolicited Block on client fails closed.
    const unsol_msg = v2.block_sync.Message{ .block = reg1 };
    const unsol_f = try v2.block_sync.encode_frame(&tx_buf, &unsol_msg, 4096);
    try testing.expectError(
        error.UnsolicitedBlock,
        cli.feed_stream_data(s6.stream_id, unsol_f, false, 112, null),
    );
    try testing.expect(cli.is_closed());

    // Overlapping GetBlocks on server fails closed.
    const g1 = v2.block_sync.Message{ .get_blocks = .{ .start_height = 1, .count = 3 } };
    const g1_f = try v2.block_sync.encode_frame(&tx_buf, &g1, 4096);
    _ = try srv.feed_stream_data(s6.stream_id, g1_f, false, 115, null);
    const g2 = v2.block_sync.Message{ .get_blocks = .{ .start_height = 2, .count = 2 } };
    const g2_f = try v2.block_sync.encode_frame(&tx_buf, &g2, 4096);
    try testing.expectError(
        error.OverlappingRange,
        srv.feed_stream_data(s6.stream_id, g2_f, false, 116, null),
    );
    try testing.expect(srv.is_closed());
}

test "persistent stream with request_id or undersized cap and idle timeout fail closed" {
    var bufs_a: [3][4096]u8 = undefined;
    var bufs_b: [3][4096]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;
    var pbuf: [32]u8 = undefined;

    var cli = try Exchange.init(
        Config.for_network(.initiator, .regtest, [_]u8{0x01} ** 32, [_]u8{0x02} ** 32),
        .{ .control_rx = &bufs_a[0], .header_rx = &bufs_a[1], .block_rx = &bufs_a[2] },
    );
    var srv = try Exchange.init(
        Config.for_network(.responder, .regtest, [_]u8{0x02} ** 32, [_]u8{0x01} ** 32),
        .{ .control_rx = &bufs_b[0], .header_rx = &bufs_b[1], .block_rx = &bufs_b[2] },
    );
    try establish_pair(&cli, &srv, &tx_buf, 100);

    // Persistent Stream 5 with request_id != null fails closed.
    const bad_req = try v2.encode_stream_prelude(&pbuf, &.{
        .stream_kind = v2.header_sync.stream_kind,
        .stream_version = v2.header_sync.stream_version,
        .request_id = 7,
        .max_frame_bytes = 4096,
    });
    try srv.on_stream_opened(4, 110);
    try testing.expectError(
        error.UnexpectedRequestId,
        srv.feed_stream_data(4, bad_req, false, 110, null),
    );
    try testing.expect(srv.is_closed());
    const req_rst = (try srv.poll_action(null, &tx_buf)).?.reset_stream;
    try testing.expectEqual(@as(u64, 4), req_rst.stream_id);
    try testing.expectEqual(control.close_bad_prelude, req_rst.error_code);
    const req_close = (try srv.poll_action(null, &tx_buf)).?.close_connection;
    try testing.expectEqual(control.close_neutral, req_close.error_code);

    // Idle timeout closes established initiator cleanly.
    try testing.expectError(
        error.IdleTimeout,
        cli.tick(103 + control.default_idle_timeout_ms),
    );
    try testing.expect(cli.is_closed());
}

test "Spec 02 §8.3 frame header check order resets stream (2) then closes neutral (0)" {
    var bufs_a: [3][4096]u8 = undefined;
    var bufs_b: [3][4096]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;

    const Case = struct {
        msg_type: u16,
        flags: u16,
        plen: u32,
        expected: Error,
    };
    const cases = [_]Case{
        // Unknown type + nonzero flags + oversized -> UnknownMessageType wins (step 3).
        .{ .msg_type = 99, .flags = 1, .plen = 999_999, .expected = error.UnknownMessageType },
        // Known type + nonzero flags + oversized -> ReservedFlags wins (step 4).
        .{ .msg_type = 1, .flags = 2, .plen = 999_999, .expected = error.ReservedFlags },
        // Known type + flags 0 + below min_len -> PayloadLength wins (step 5).
        .{ .msg_type = 1, .flags = 0, .plen = 4, .expected = error.PayloadLength },
        // Response row + no live reservation + oversized -> UnsolicitedBlock wins (step 6).
        .{ .msg_type = 3, .flags = 0, .plen = 999_999, .expected = error.UnsolicitedBlock },
        // Known non-response row + flags 0 + >= min + > cap -> OversizedPayload (step 7).
        .{ .msg_type = 1, .flags = 0, .plen = 999_999, .expected = error.OversizedPayload },
    };

    for (cases) |tc| {
        var cli = try Exchange.init(
            Config.for_network(.initiator, .regtest, [_]u8{0x01} ** 32, [_]u8{0x02} ** 32),
            .{ .control_rx = &bufs_a[0], .header_rx = &bufs_a[1], .block_rx = &bufs_a[2] },
        );
        var srv = try Exchange.init(
            Config.for_network(.responder, .regtest, [_]u8{0x02} ** 32, [_]u8{0x01} ** 32),
            .{ .control_rx = &bufs_b[0], .header_rx = &bufs_b[1], .block_rx = &bufs_b[2] },
        );
        try establish_pair(&cli, &srv, &tx_buf, 100);
        _ = (try cli.poll_action(null, &tx_buf)).?.open_stream; // Stream 5
        const s6 = (try cli.poll_action(null, &tx_buf)).?.open_stream; // Stream 6
        try srv.on_stream_opened(s6.stream_id, 110);
        _ = try srv.feed_stream_data(s6.stream_id, s6.bytes, false, 110, null);

        var hdr: [v2.frame_header_bytes]u8 = undefined;
        std.mem.writeInt(u16, hdr[0..2], tc.msg_type, .little);
        std.mem.writeInt(u16, hdr[2..4], tc.flags, .little);
        std.mem.writeInt(u32, hdr[4..8], tc.plen, .little);
        try testing.expectError(
            tc.expected,
            srv.feed_stream_data(s6.stream_id, &hdr, false, 115, null),
        );
        try testing.expect(srv.is_closed());
        const rst = (try srv.poll_action(null, &tx_buf)).?.reset_stream;
        try testing.expectEqual(s6.stream_id, rst.stream_id);
        try testing.expectEqual(control.close_bad_prelude, rst.error_code);
        const cls = (try srv.poll_action(null, &tx_buf)).?.close_connection;
        try testing.expectEqual(control.close_neutral, cls.error_code);
    }
}

test "Spec 05 §4.3 rule 3 UnexpectedBlockHash retires Stream 6 neutrally without fault-closing" {
    var bufs_a: [3][4096]u8 = undefined;
    var bufs_b: [3][4096]u8 = undefined;
    var tx_buf: [4096]u8 = undefined;

    var cli = try Exchange.init(
        Config.for_network(.initiator, .regtest, [_]u8{0x01} ** 32, [_]u8{0x02} ** 32),
        .{ .control_rx = &bufs_a[0], .header_rx = &bufs_a[1], .block_rx = &bufs_a[2] },
    );
    var srv = try Exchange.init(
        Config.for_network(.responder, .regtest, [_]u8{0x02} ** 32, [_]u8{0x01} ** 32),
        .{ .control_rx = &bufs_b[0], .header_rx = &bufs_b[1], .block_rx = &bufs_b[2] },
    );
    try establish_pair(&cli, &srv, &tx_buf, 100);
    _ = (try cli.poll_action(null, &tx_buf)).?.open_stream; // Stream 5
    const s6 = (try cli.poll_action(null, &tx_buf)).?.open_stream; // Stream 6

    // Attach an expected hash at height 1 that does NOT match reg1's hash.
    const expected_hashes = [_][32]u8{ [_]u8{0xaa} ** 32, [_]u8{0xbb} ** 32 };
    cli.set_expected_hashes(.{
        .hashes = &expected_hashes,
        .mask = 1,
        .min_height = 1,
        .max_height = 1,
    });
    const st_msg = v2.block_sync.Message{ .status = .{
        .servable_low = 0,
        .servable_high = 2,
        .tip_hash = [_]u8{0x77} ** 32,
        .max_blocks_per_response = 4,
        .max_inflight_requests = 4,
        .max_response_bytes = 65536,
    } };
    const st_f = try v2.block_sync.encode_frame(&tx_buf, &st_msg, 4096);
    _ = try cli.feed_stream_data(s6.stream_id, st_f, false, 110, null);
    try cli.request_blocks(1, 1);
    _ = (try cli.poll_action(null, &tx_buf)).?.send_bytes;

    // Peer sends reg1 whose hash mismatches expected_hashes[1] -> neutral session retirement!
    const blk_f = try v2.block_sync.encode_frame(&tx_buf, &.{ .block = reg1 }, 4096);
    try testing.expectError(
        error.UnexpectedBlockHash,
        cli.feed_stream_data(s6.stream_id, blk_f, false, 115, null),
    );
    try testing.expect(cli.is_established());
    try testing.expect(!cli.is_closed());
    try testing.expect(cli.close_action == null);
    try testing.expect(cli.block_stream == null);
    try testing.expect(cli.header_stream != null);
    const rst = (try cli.poll_action(null, &tx_buf)).?.reset_stream;
    try testing.expectEqual(s6.stream_id, rst.stream_id);
    try testing.expectEqual(control.close_neutral, rst.error_code);
}

test "deterministic seeded fuzzing across control, prelude, and service streams never panics" {
    var prng = std.Random.DefaultPrng.init(0x5632_4558_0000_0001);
    const rand = prng.random();
    var bufs_a: [3][2048]u8 = undefined;
    var bufs_b: [3][2048]u8 = undefined;
    var tx_buf: [2048]u8 = undefined;
    var fuzz: [256]u8 = undefined;

    for (0..200) |iter| {
        const len = rand.intRangeAtMost(usize, 0, fuzz.len);
        rand.bytes(fuzz[0..len]);

        // Fuzz responder control stream.
        var ex = try Exchange.init(
            Config.for_network(.responder, .regtest, [_]u8{0x22} ** 32, [_]u8{0x11} ** 32),
            .{ .control_rx = &bufs_a[0], .header_rx = &bufs_a[1], .block_rx = &bufs_a[2] },
        );
        try ex.start(1000, [_]u8{0xaa} ** 32);
        try ex.on_stream_opened(0, 1001);
        _ = ex.feed_stream_data(0, fuzz[0..len], (iter & 1) == 0, 1002, null) catch {};
        _ = ex.tick(20_000) catch {};

        // Fuzz established Stream 5 / Stream 6 inbound frames.
        var cli = try Exchange.init(
            Config.for_network(.initiator, .regtest, [_]u8{0x01} ** 32, [_]u8{0x02} ** 32),
            .{ .control_rx = &bufs_a[0], .header_rx = &bufs_a[1], .block_rx = &bufs_a[2] },
        );
        var srv = try Exchange.init(
            Config.for_network(.responder, .regtest, [_]u8{0x02} ** 32, [_]u8{0x01} ** 32),
            .{ .control_rx = &bufs_b[0], .header_rx = &bufs_b[1], .block_rx = &bufs_b[2] },
        );
        try establish_pair(&cli, &srv, &tx_buf, 100);
        const s5 = (try cli.poll_action(null, &tx_buf)).?.open_stream;
        try srv.on_stream_opened(s5.stream_id, 110);
        _ = try srv.feed_stream_data(s5.stream_id, s5.bytes, false, 110, null);
        const s6 = (try cli.poll_action(null, &tx_buf)).?.open_stream;
        try srv.on_stream_opened(s6.stream_id, 110);
        _ = try srv.feed_stream_data(s6.stream_id, s6.bytes, false, 110, null);
        _ = srv.feed_stream_data(
            if ((iter & 1) == 0) s5.stream_id else s6.stream_id,
            fuzz[0..len],
            false,
            115,
            null,
        ) catch {};
    }
}
