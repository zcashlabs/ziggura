//! Pure sans-I/O Zakura P2P v2 (`p2p-v2/5`) Stream 4, Version 2 discovery session and
//! `quic_streams.StreamMux` adapter.
//!
//! Provenance & Licenses:
//! - Stream 4 v2 persistent session lifecycle, `InitiatorOnly` opening policy, `reopen: true`
//!   bounded backoff (250 ms..8 s, max 2 consecutive failed sessions before retiring), 15 s send
//!   cadence, 42-token / 7 s inbound cadence buckets, 30 s live service-summary TTL, atomic batch
//!   vetting, and `RecordVerdict` drop-vs-disconnect classification are derived from stock Zakura
//!   (`zakura-network/src/zakura/{discovery/{service,peer,peer/state,pipe,requester,serving,wire,
//!   protocol},handler/service_session/state}.rs`, MIT OR Apache-2.0).
//! - QUIC stream IDs, flow-control backpressure, and reset handling follow RFC 9000 §§2.1–4.6
//!   (IETF Simplified BSD) via local `src/quic/streams/root.zig`.
//!
//! Integration contract:
//! - Activate only when `ControlHello`/`ControlAck` mutually negotiate capability `1 << 9`.
//! - Stream 4 v2 is `InitiatorOnly`: `.client` opens one bidirectional QUIC stream and writes the
//!   exact 13-byte request-id-free `StreamPrelude` (`kind=4, version=2, request_id=null`);
//!   `.server` never opens Stream 4 and never writes a prelude back, waiting for the caller's
//!   prelude sniffer to consume the 13-byte prelude and invoke `Session.accept(stream_id, now_ms)`.
//! - Fixed startup-only struct (`@sizeOf(Session) < 512 KiB < 1 MiB`), zero heap allocation,
//!   zero sockets, zero dialing, zero recursion. Polls strictly the stream owned by `Session`.

const std = @import("std");
const assert = std.debug.assert;
const codec = @import("../../wire/root.zig").v2.codec;
const discovery_book = @import("book.zig");
const discovery_record = @import("../../wire/root.zig").discovery.record;
const wire = @import("../../wire/root.zig").discovery.wire;
const quic_streams = @import("../../quic/root.zig").streams;

pub const Book = discovery_book.Book(64);
pub const Role = quic_streams.Role;
pub const disclosure_window_hash = discovery_book.disclosure_window_hash;

/// Stream 4, Version 2 identifiers and protocol bounds matching stock Zakura.
pub const stream_kind: u16 = wire.stream_kind;
pub const stream_version: u16 = wire.stream_version;
pub const capability: u64 = wire.capability;
pub const max_frame_bytes: u32 = wire.max_frame_bytes;
pub const max_tx_frame_bytes: u32 = codec.frame_header_bytes + wire.served_peers_max_bytes;
pub const max_services_frame_bytes: u32 = codec.frame_header_bytes + wire.services_max_bytes;

/// Cadence, TTL, and bounded-reopen constants matching stock Zakura discovery.
pub const send_interval_ms: u64 = 15_000;
pub const cadence_capacity: u16 = 42;
pub const cadence_refill_ms: u64 = 7_000;
pub const summary_ttl_secs: u64 = 30;
pub const clock_skew_tolerance_secs: u64 = discovery_book.default_clock_skew_tolerance_secs;
pub const max_open_requests: u8 = 2;
pub const reopen_backoff_base_ms: u64 = 250;
pub const reopen_backoff_max_ms: u64 = 8_000;
pub const max_session_failures: u8 = 2;
pub const default_peer_sample_limit: u16 = wire.max_records_per_response;

/// Zakura transport stream abort error codes (`zakura-network/src/zakura/handler.rs`).
pub const close_neutral: u32 = 0;
pub const close_protocol_fault: u32 = 2;
pub const close_oversize: u32 = 4;

const rx_chunk_bytes: usize = 4_096;
const max_read_chunks_per_pump: usize = 64;
const max_frames_per_pump: usize = 16;

comptime {
    assert(stream_kind == 4 and stream_version == 2 and capability == (@as(u64, 1) << 9));
    assert(max_frame_bytes == 307_242 and max_tx_frame_bytes == 67_570);
    assert(max_services_frame_bytes == 2_402 and @sizeOf(Session) < 1024 * 1024);
    assert(max_tx_frame_bytes >= codec.frame_header_bytes + wire.record_max_bytes);
    assert(max_tx_frame_bytes >= codec.frame_header_bytes + wire.get_peers_max_bytes);
    assert(max_open_requests == 2 and clock_skew_tolerance_secs == 300);
}

/// Lifecycle phase of one per-peer Stream 4 v2 discovery session.
pub const Phase = enum(u8) { uninitialized = 0, awaiting_stream, active, retired, closed };

/// Explicit fail-closed error set for Stream 4 v2 discovery sessions.
pub const Error = wire.Error || quic_streams.Error || error{
    AlreadyClosed,
    AuthorMismatch,
    InFlightLimitExceeded,
    IneligibleOpener,
    InvalidLocalRecord,
    MissingLocalRecord,
    NotInitialized,
    RateLimitExceeded,
    ResponseExceedsLimit,
    RoleMismatch,
    SelfPeer,
    StreamAlreadyActive,
    UnexpectedResponse,
    UntrustedRecord,
};

/// Local live service summaries served in response to peer `GET_SERVICES` queries.
pub const LocalSummaries = struct {
    header_sync: ?wire.HeaderSyncSummary = null,
    block_sync: ?wire.BlockSyncSummary = null,
    discovery: wire.DiscoverySummary = .{
        .peer_exchange_slots_free = 1,
        .max_records_per_response = wire.max_records_per_response,
        .expected_disconnect_after_exchange = false,
    },
};

/// Owned raw live service summary entry cached per peer (known, retired tag 1, or opaque).
pub const CachedSummary = struct {
    service_id_len: u8 = 0,
    service_id_buf: [wire.max_service_id_bytes]u8 = @splat(0),
    summary_tag: u16 = 0,
    summary_len: u16 = 0,
    summary_buf: [wire.max_summary_bytes]u8 = @splat(0),

    pub fn service_id(self: *const CachedSummary) []const u8 {
        assert(self.service_id_len <= wire.max_service_id_bytes);
        assert(self.summary_len <= wire.max_summary_bytes);
        return self.service_id_buf[0..self.service_id_len];
    }

    pub fn summary_bytes(self: *const CachedSummary) []const u8 {
        assert(self.summary_len <= wire.max_summary_bytes);
        assert(self.service_id_len <= wire.max_service_id_bytes);
        return self.summary_buf[0..self.summary_len];
    }
};

/// Cached first-party live service summaries received from the authenticated peer (up to 8).
pub const PeerSummaries = struct {
    valid: bool = false,
    expires_at_unix_secs: u64 = 0,
    header_sync: ?wire.HeaderSyncSummary = null,
    header_sync_retired: ?wire.HeaderSyncSummary = null,
    discovery: ?wire.DiscoverySummary = null,
    block_sync: ?wire.BlockSyncSummary = null,
    summary_count: u8 = 0,
    summaries: [wire.max_summaries_per_response]CachedSummary =
        [_]CachedSummary{.{}} ** wire.max_summaries_per_response,

    pub fn summary_at(self: *const PeerSummaries, idx: u8) *const CachedSummary {
        assert(idx < self.summary_count);
        assert(self.summary_count <= wire.max_summaries_per_response);
        return &self.summaries[idx];
    }

    pub fn find_summary(
        self: *const PeerSummaries,
        service_id: []const u8,
        summary_tag: u16,
    ) ?*const CachedSummary {
        assert(self.summary_count <= wire.max_summaries_per_response);
        assert(service_id.len <= wire.max_service_id_bytes);
        for (0..self.summary_count) |i| {
            const item = &self.summaries[i];
            if (item.summary_tag == summary_tag and
                std.mem.eql(u8, item.service_id(), service_id))
            {
                return item;
            }
        }
        return null;
    }
};

/// Cumulative diagnostics and progress counters exposed by `Session.stats()`.
pub const Stats = struct {
    phase: Phase = .uninitialized,
    stream_id: ?u64 = null,
    streams_opened_local: u32 = 0,
    streams_accepted_remote: u32 = 0,
    stream_resets: u32 = 0,
    bytes_read: u64 = 0,
    bytes_written: u64 = 0,
    tx_backpressure_events: u32 = 0,
    hellos_sent: u32 = 0,
    hellos_received: u32 = 0,
    hellos_accepted: u32 = 0,
    hellos_dropped: u32 = 0,
    get_peers_sent: u32 = 0,
    get_peers_served: u32 = 0,
    peers_received: u32 = 0,
    records_imported: u32 = 0,
    records_unchanged: u32 = 0,
    records_dropped: u32 = 0,
    get_services_sent: u32 = 0,
    get_services_served: u32 = 0,
    services_received: u32 = 0,
    protocol_errors: u32 = 0,
    cadence_pauses: u32 = 0,
    sig_verifies_skipped: u32 = 0,
    last_served_epoch: u64 = 0,
    exchange_complete: bool = false,
};

const TokenBucket = struct {
    tokens: u16 = cadence_capacity,
    last_refill_ms: u64 = 0,

    fn reset(self: *TokenBucket, now_ms: u64) void {
        self.tokens = cadence_capacity;
        self.last_refill_ms = now_ms;
        assert(self.tokens == cadence_capacity);
        assert(self.last_refill_ms == now_ms);
    }

    fn refill(self: *TokenBucket, now_ms: u64) void {
        assert(self.tokens <= cadence_capacity);
        if (now_ms > self.last_refill_ms) {
            const elapsed = now_ms - self.last_refill_ms;
            const add = elapsed / cadence_refill_ms;
            if (add > 0) {
                if (@as(u64, self.tokens) + add >= cadence_capacity) {
                    self.tokens = cadence_capacity;
                    self.last_refill_ms = now_ms;
                } else {
                    self.tokens += @intCast(add);
                    self.last_refill_ms += add * cadence_refill_ms;
                }
            }
        }
        assert(self.tokens <= cadence_capacity);
    }

    fn take(self: *TokenBucket, now_ms: u64) bool {
        self.refill(now_ms);
        assert(self.tokens <= cadence_capacity);
        if (self.tokens == 0) return false;
        self.tokens -= 1;
        assert(self.tokens < cadence_capacity);
        return true;
    }

    fn next_refill_ms(self: *const TokenBucket, now_ms: u64) u64 {
        assert(self.tokens == 0);
        const wake = @max(now_ms +| 1, self.last_refill_ms +| cadence_refill_ms);
        assert(wake >= now_ms);
        return wake;
    }
};

const PendingGetPeers = struct {
    limit: u16,
    max_payload_bytes: u32,
};

const ActiveTxKind = enum(u8) { none = 0, other, peers_reply, services_reply };

const GenState = struct {
    need_send_prelude: bool = false,
    rx_len: u32 = 0,
    rx_expected_len: u32 = 0,
    rx_frame_ready: bool = false,
    rx_paused_until_ms: u64 = 0,
    rx_fin_pending: bool = false,
    active_tx_pos: u32 = 0,
    active_tx_len: u32 = 0,
    active_tx_kind: ActiveTxKind = .none,
    queued_peers_head: u8 = 0,
    queued_peers_count: u8 = 0,
    queued_peers_lens: [max_open_requests]u32 = .{ 0, 0 },
    queued_services_head: u8 = 0,
    queued_services_count: u8 = 0,
    queued_services_lens: [max_open_requests]u32 = .{ 0, 0 },
    pending_get_peers: ?PendingGetPeers = null,
    pending_get_services: bool = false,
    has_sent_hello: bool = false,
    last_hello_ms: u64 = 0,
    last_hello_sig: [wire.signature_bytes]u8 = @splat(0),
    has_sent_get_peers: bool = false,
    last_get_peers_ms: u64 = 0,
    has_sent_get_services: bool = false,
    last_get_services_ms: u64 = 0,
    gen_hello_handled: bool = false,
    gen_peers_answered: bool = false,
    gen_services_answered: bool = false,
    bucket_hello: TokenBucket = .{},
    bucket_get_peers: TokenBucket = .{},
    bucket_get_services: TokenBucket = .{},

    fn reset(self: *GenState, now_ms: u64, send_prelude: bool) void {
        self.* = .{ .need_send_prelude = send_prelude };
        self.bucket_hello.reset(now_ms);
        self.bucket_get_peers.reset(now_ms);
        self.bucket_get_services.reset(now_ms);
        assert(self.rx_len == 0 and self.active_tx_len == 0);
        assert(self.queued_peers_count == 0 and self.queued_services_count == 0);
    }
};

/// Plain externally allocated (`< 1 MiB`) Stream 4 v2 discovery session and `StreamMux` adapter.
///
/// Allocate once (e.g. via `page_allocator.create(Session)`) and call `init` in-place.
/// Large buffers are top-level arrays accessed strictly by pointer so Debug stack frames stay
/// small (`< 16 KiB`).
pub const Session = struct {
    phase: Phase = .uninitialized,
    role: Role = .client,
    directory: ?*Book = null,
    local_node_id: [32]u8 = @splat(0),
    peer_id: [32]u8 = @splat(0),
    peer_addr: ?std.net.Address = null,
    network_id: u8 = 0,
    chain_id: [32]u8 = @splat(0),
    protocol_min: u16 = 5,
    protocol_max: u16 = 5,
    outbound_frame_cap: u32 = max_tx_frame_bytes,

    stream_id: ?u64 = null,
    failed_generations: u8 = 0,
    reopen_attempts: u8 = 0,
    next_open_ms: u64 = 0,

    gen: GenState = .{},
    local_summaries: LocalSummaries = .{},
    cached_peer_summaries: PeerSummaries = .{},
    progress: Stats = .{},

    // Large fixed buffers kept top-level so substruct accesses never trigger Debug stack copies.
    decode_storage: wire.DecodeStorage = undefined,
    rx_chunk: [rx_chunk_bytes]u8 = undefined,
    rx_buf: [max_frame_bytes]u8 = undefined,
    active_tx_buf: [max_tx_frame_bytes]u8 = undefined,
    queued_peers_tx: [max_open_requests][max_tx_frame_bytes]u8 = undefined,
    queued_services_tx: [max_open_requests][max_services_frame_bytes]u8 = undefined,

    /// Initializes `self` in-place from a shared `Book(64)` holding a signed local record.
    pub fn init(
        self: *Session,
        directory: *Book,
        peer_id: [32]u8,
        role: Role,
        now_ms: u64,
        now_seconds: u64,
    ) Error!void {
        _ = now_seconds;
        const local = directory.local_record() orelse return error.MissingLocalRecord;
        const parsed = discovery_record.parse(local.raw()) catch return error.InvalidLocalRecord;
        if (!std.mem.eql(u8, &parsed.node_id, &directory.config.local_node_id)) {
            return error.InvalidLocalRecord;
        }
        if (std.mem.eql(u8, &peer_id, &directory.config.local_node_id)) {
            return error.SelfPeer;
        }

        self.phase = .awaiting_stream;
        self.role = role;
        self.directory = directory;
        self.local_node_id = directory.config.local_node_id;
        self.peer_id = peer_id;
        self.peer_addr = null;
        self.network_id = parsed.network_id;
        self.chain_id = parsed.chain_id;
        self.protocol_min = parsed.protocol_min;
        self.protocol_max = parsed.protocol_max;
        self.outbound_frame_cap = max_tx_frame_bytes;
        self.stream_id = null;
        self.failed_generations = 0;
        self.reopen_attempts = 0;
        self.next_open_ms = now_ms;
        self.gen.reset(now_ms, false);
        self.local_summaries = .{};
        self.cached_peer_summaries = .{};
        self.progress = .{ .phase = .awaiting_stream };
        assert(self.phase == .awaiting_stream);
        assert(!std.mem.eql(u8, &self.peer_id, &self.local_node_id));
    }

    /// Records the authenticated peer's remote socket address for IP-only `Hello` confirmation.
    pub fn set_peer_addr(self: *Session, addr: ?std.net.Address) void {
        assert(self.phase != .uninitialized);
        self.peer_addr = addr;
        assert(self.phase != .uninitialized);
    }

    /// Updates local live service summaries served on future `GET_SERVICES` queries.
    pub fn set_local_summaries(self: *Session, summaries: LocalSummaries) void {
        assert(self.phase != .uninitialized);
        assert(summaries.discovery.max_records_per_response <= std.math.maxInt(u16));
        self.local_summaries = summaries;
    }

    /// Clamps outbound frames to a smaller peer-advertised prelude `max_frame_bytes` if needed.
    pub fn set_outbound_frame_cap(self: *Session, peer_max_frame_bytes: u32) Error!void {
        if (self.phase == .uninitialized) return error.NotInitialized;
        if (!codec.frame_cap_carries_payload(peer_max_frame_bytes)) return error.OutOfRange;
        self.outbound_frame_cap = @min(max_tx_frame_bytes, peer_max_frame_bytes);
        assert(self.outbound_frame_cap <= max_tx_frame_bytes);
        assert(codec.frame_cap_carries_payload(self.outbound_frame_cap));
    }

    /// Returns cached peer live service summaries if present and unexpired at `now_seconds`.
    pub fn peer_summaries(self: *const Session, now_seconds: u64) ?PeerSummaries {
        assert(self.phase != .uninitialized or !self.cached_peer_summaries.valid);
        if (!self.cached_peer_summaries.valid) return null;
        if (self.cached_peer_summaries.expires_at_unix_secs <= now_seconds) return null;
        assert(self.cached_peer_summaries.expires_at_unix_secs > now_seconds);
        return self.cached_peer_summaries;
    }

    /// Closes this discovery session locally (stops opening, reading, or writing).
    pub fn close_local(self: *Session) void {
        assert(self.failed_generations <= max_session_failures);
        self.phase = .closed;
        self.stream_id = null;
        self.gen.rx_len = 0;
        self.gen.rx_expected_len = 0;
        self.gen.rx_frame_ready = false;
        self.gen.rx_fin_pending = false;
        self.gen.active_tx_pos = 0;
        self.gen.active_tx_len = 0;
        self.gen.active_tx_kind = .none;
        self.gen.queued_peers_count = 0;
        self.gen.queued_services_count = 0;
        self.progress.phase = .closed;
        self.progress.stream_id = null;
        assert(self.phase == .closed);
    }

    /// Admits a peer-initiated Stream 4 v2 bidi stream after the caller consumed its exact
    /// 13-byte request-id-free discovery prelude. Valid only when `self.role == .server`.
    pub fn accept(self: *Session, stream_id: u64, now_ms: u64) Error!void {
        if (self.phase == .uninitialized) return error.NotInitialized;
        if (self.phase == .closed or self.phase == .retired) return error.AlreadyClosed;
        if (self.role != .server) return error.IneligibleOpener;
        if (quic_streams.stream_initiator(stream_id) != .client or
            quic_streams.stream_direction(stream_id) != .bidi)
        {
            return error.InvalidStreamId;
        }
        if (self.stream_id != null) return error.StreamAlreadyActive;

        self.stream_id = stream_id;
        self.phase = .active;
        self.gen.reset(now_ms, false);
        self.progress.streams_accepted_remote +|= 1;
        self.sync_stats();
        assert(self.owns_stream(stream_id));
        assert(self.phase == .active);
    }

    /// Returns whether `stream_id` is currently owned by this discovery session.
    pub fn owns_stream(self: *const Session, stream_id: u64) bool {
        const owned = self.stream_id != null and self.stream_id.? == stream_id;
        assert(!owned or self.phase == .active);
        assert(self.failed_generations <= max_session_failures);
        return owned;
    }

    /// Returns cumulative session diagnostics and progress counters.
    pub fn stats(self: *const Session) Stats {
        var out = self.progress;
        out.phase = self.phase;
        out.stream_id = self.stream_id;
        assert(out.phase == self.phase);
        assert(out.stream_id == self.stream_id);
        return out;
    }

    /// Returns the next monotonic millisecond timestamp when `pump` should be called, or `null`.
    pub fn next_wake_ms(self: *const Session, now_ms: u64) ?u64 {
        assert(self.failed_generations <= max_session_failures);
        if (self.phase == .uninitialized or self.phase == .closed or self.phase == .retired) {
            return null;
        }
        if (self.stream_id == null) {
            return if (self.role == .client) @max(now_ms, self.next_open_ms) else null;
        }
        const g = &self.gen;
        if (g.active_tx_pos < g.active_tx_len or g.need_send_prelude or
            g.queued_peers_count > 0 or g.queued_services_count > 0)
        {
            assert(self.stream_id != null);
            return now_ms;
        }
        var earliest: ?u64 = null;
        if (g.rx_frame_ready) {
            earliest = min_opt_u64(earliest, @max(now_ms, g.rx_paused_until_ms));
        }
        if (g.pending_get_peers == null) {
            const d = cadence_due(g.has_sent_get_peers, g.last_get_peers_ms, now_ms);
            earliest = min_opt_u64(earliest, d);
        }
        if (!g.pending_get_services) {
            const d = cadence_due(g.has_sent_get_services, g.last_get_services_ms, now_ms);
            earliest = min_opt_u64(earliest, d);
        }
        if (self.local_hello_changed()) {
            const d = cadence_due(g.has_sent_hello, g.last_hello_ms, now_ms);
            earliest = min_opt_u64(earliest, d);
        }
        assert(earliest == null or earliest.? >= now_ms);
        return earliest;
    }

    /// Advances the discovery session against `mux` at deterministic `(now_ms, now_seconds)`.
    pub fn pump(
        self: *Session,
        mux: *quic_streams.StreamMux,
        now_ms: u64,
        now_seconds: u64,
    ) Error!void {
        if (self.phase == .uninitialized) return error.NotInitialized;
        if (self.phase == .closed) return error.AlreadyClosed;
        if (mux.config.role != self.role) return error.RoleMismatch;
        defer self.sync_stats();
        if (self.phase == .retired) return;

        if (self.stream_id == null) {
            try self.maybe_open_client_stream(mux, now_ms);
            if (self.stream_id == null) return;
        }
        if (self.check_stream_reset(mux, now_ms)) return;

        _ = try self.flush_active_tx(mux, now_ms);
        if (self.phase != .active or self.stream_id == null) return;

        try self.pump_inbound(mux, now_ms, now_seconds);
        if (self.phase != .active or self.stream_id == null) return;

        try self.pump_outbound(mux, now_ms, now_seconds);
        assert(self.gen.rx_len <= max_frame_bytes);
        assert(self.gen.active_tx_pos <= self.gen.active_tx_len);
    }

    fn sync_stats(self: *Session) void {
        self.progress.phase = self.phase;
        self.progress.stream_id = self.stream_id;
        assert(self.progress.phase == self.phase);
        assert(self.progress.stream_id == self.stream_id);
    }

    fn maybe_open_client_stream(
        self: *Session,
        mux: *quic_streams.StreamMux,
        now_ms: u64,
    ) Error!void {
        assert(self.stream_id == null);
        if (self.role != .client) return;
        if (now_ms < self.next_open_ms) return;

        const sid = mux.open_stream(.bidi) catch |err| switch (err) {
            error.StreamLimit, error.StreamTableFull => {
                self.progress.tx_backpressure_events +|= 1;
                return;
            },
            else => return err,
        };
        self.stream_id = sid;
        self.phase = .active;
        self.gen.reset(now_ms, true);
        self.progress.streams_opened_local +|= 1;
        assert(self.owns_stream(sid));
        assert(self.gen.need_send_prelude);
    }

    fn check_stream_reset(self: *Session, mux: *quic_streams.StreamMux, now_ms: u64) bool {
        const sid = self.stream_id orelse return false;
        const info = mux.stream_info(sid) catch {
            self.on_stream_ended(now_ms, true);
            return true;
        };
        if (info.recv_state == .reset_recvd) {
            _ = mux.ack_reset(sid) catch {};
            self.on_stream_ended(now_ms, true);
            assert(self.stream_id == null);
            return true;
        }
        if (info.stop_sending_error != null) {
            self.on_stream_ended(now_ms, true);
            assert(self.stream_id == null);
            return true;
        }
        assert(self.stream_id == sid);
        return false;
    }

    fn on_stream_ended(self: *Session, now_ms: u64, aborted: bool) void {
        assert(self.stream_id != null);
        self.stream_id = null;
        self.progress.stream_resets +|= 1;

        const completed_gen = self.gen.gen_hello_handled and
            self.gen.gen_peers_answered and self.gen.gen_services_answered;
        if (completed_gen) {
            self.failed_generations = 0;
        } else if (aborted or self.gen.pending_get_peers != null or self.gen.pending_get_services) {
            self.failed_generations +|= 1;
        }

        if (self.failed_generations >= max_session_failures) {
            self.phase = .retired;
        } else {
            self.phase = .awaiting_stream;
            if (self.role == .client) {
                const shift: u3 = @intCast(@min(self.reopen_attempts, 5));
                const delay = @min(reopen_backoff_base_ms << shift, reopen_backoff_max_ms);
                self.reopen_attempts +|= 1;
                self.next_open_ms = now_ms +| delay;
            }
        }
        self.gen.reset(now_ms, false);
        assert(self.stream_id == null);
    }

    fn fail_protocol(
        self: *Session,
        mux: *quic_streams.StreamMux,
        close_code: u32,
        err: Error,
    ) Error {
        assert(close_code <= quic_streams.max_quic_offset);
        if (self.stream_id) |sid| {
            mux.reset_stream(sid, close_code) catch {};
            mux.stop_sending(sid, close_code) catch {};
        }
        self.progress.protocol_errors +|= 1;
        self.close_local();
        assert(self.phase == .closed);
        return err;
    }

    fn flush_active_tx(self: *Session, mux: *quic_streams.StreamMux, now_ms: u64) Error!bool {
        const g = &self.gen;
        assert(g.active_tx_pos <= g.active_tx_len);
        assert(g.active_tx_len <= max_tx_frame_bytes);
        if (g.active_tx_pos == g.active_tx_len) return true;
        const sid = self.stream_id orelse return false;

        const slice = self.active_tx_buf[g.active_tx_pos..g.active_tx_len];
        const written = mux.write_stream(sid, slice) catch |err| switch (err) {
            error.BufferFull, error.FlowControlLimit => {
                self.progress.tx_backpressure_events +|= 1;
                return false;
            },
            error.StreamReset, error.StreamClosed, error.StreamNotFound => {
                self.on_stream_ended(now_ms, true);
                return false;
            },
            else => return err,
        };
        g.active_tx_pos += written;
        self.progress.bytes_written +|= written;
        if (g.active_tx_pos < g.active_tx_len) {
            self.progress.tx_backpressure_events +|= 1;
            return false;
        }
        g.active_tx_pos = 0;
        g.active_tx_len = 0;
        g.active_tx_kind = .none;
        return true;
    }

    fn pump_inbound(
        self: *Session,
        mux: *quic_streams.StreamMux,
        now_ms: u64,
        now_seconds: u64,
    ) Error!void {
        const sid = self.stream_id orelse return;
        var frames_handled: usize = 0;
        if (self.gen.rx_frame_ready) {
            if (!try self.try_dispatch_parked(mux, now_ms, now_seconds, &frames_handled)) {
                assert(self.gen.rx_frame_ready);
                assert(self.gen.rx_paused_until_ms >= now_ms);
                return;
            }
            if (self.phase != .active or self.stream_id == null) return;
        }
        for (0..max_read_chunks_per_pump) |_| {
            if (self.phase != .active or self.stream_id == null) break;
            if (self.gen.rx_frame_ready or frames_handled >= max_frames_per_pump) break;
            if (!try self.read_one_chunk(mux, sid, now_ms, now_seconds, &frames_handled)) break;
        }
        assert(self.gen.rx_len <= max_frame_bytes);
        assert(self.failed_generations <= max_session_failures);
    }

    fn try_dispatch_parked(
        self: *Session,
        mux: *quic_streams.StreamMux,
        now_ms: u64,
        now_seconds: u64,
        frames_handled: *usize,
    ) Error!bool {
        const g = &self.gen;
        assert(g.rx_frame_ready and g.rx_len == g.rx_expected_len);
        assert(g.rx_len >= codec.frame_header_bytes);
        const msg_type = std.mem.readInt(u16, self.rx_buf[0..2], .little);
        if (self.check_cadence_pause(msg_type, now_ms)) |wake_ms| {
            g.rx_paused_until_ms = wake_ms;
            return false;
        }
        const total = g.rx_expected_len;
        const fin = g.rx_fin_pending;
        g.rx_len = 0;
        g.rx_expected_len = 0;
        g.rx_frame_ready = false;
        g.rx_paused_until_ms = 0;
        g.rx_fin_pending = false;
        frames_handled.* += 1;
        try self.dispatch_frame(mux, self.rx_buf[0..total], now_seconds);
        if (fin and self.phase == .active) self.on_stream_ended(now_ms, false);
        return true;
    }

    fn read_one_chunk(
        self: *Session,
        mux: *quic_streams.StreamMux,
        sid: u64,
        now_ms: u64,
        now_seconds: u64,
        frames_handled: *usize,
    ) Error!bool {
        const info = mux.stream_info(sid) catch {
            self.on_stream_ended(now_ms, true);
            return false;
        };
        const rs = info.recv_state orelse return false;
        if (rs == .reset_recvd) {
            _ = mux.ack_reset(sid) catch {};
            self.on_stream_ended(now_ms, true);
            return false;
        }
        if (rs == .data_read or rs == .reset_read) return false;
        if (info.readable_bytes == 0 and rs != .data_recvd) return false;

        const g = &self.gen;
        const want: usize = if (g.rx_len < codec.frame_header_bytes)
            codec.frame_header_bytes - g.rx_len
        else
            @min(@as(usize, g.rx_expected_len - g.rx_len), rx_chunk_bytes);
        assert(want >= 1 and want <= rx_chunk_bytes);

        const read_res = mux.read_stream(sid, self.rx_chunk[0..want]) catch |err| switch (err) {
            error.StreamReset, error.StreamNotFound => {
                self.on_stream_ended(now_ms, true);
                return false;
            },
            else => return err,
        };
        self.progress.bytes_read +|= read_res.bytes;
        if (read_res.bytes == 0 and !read_res.fin) return false;
        if (read_res.bytes > 0) {
            const dst = self.rx_buf[g.rx_len .. g.rx_len + read_res.bytes];
            @memcpy(dst, self.rx_chunk[0..read_res.bytes]);
            g.rx_len += read_res.bytes;
        }
        return self.advance_inbound_frame(mux, read_res.fin, now_ms, now_seconds, frames_handled);
    }

    fn advance_inbound_frame(
        self: *Session,
        mux: *quic_streams.StreamMux,
        fin: bool,
        now_ms: u64,
        now_seconds: u64,
        frames_handled: *usize,
    ) Error!bool {
        const g = &self.gen;
        if (g.rx_len == codec.frame_header_bytes and g.rx_expected_len == 0) {
            g.rx_expected_len = try self.check_inbound_header(mux);
        }
        if (g.rx_expected_len > 0 and g.rx_len == g.rx_expected_len) {
            const msg_type = std.mem.readInt(u16, self.rx_buf[0..2], .little);
            if (self.check_cadence_pause(msg_type, now_ms)) |wake_ms| {
                g.rx_frame_ready = true;
                g.rx_paused_until_ms = wake_ms;
                g.rx_fin_pending = fin;
                self.progress.cadence_pauses +|= 1;
                return false;
            }
            const total = g.rx_expected_len;
            g.rx_len = 0;
            g.rx_expected_len = 0;
            frames_handled.* += 1;
            try self.dispatch_frame(mux, self.rx_buf[0..total], now_seconds);
            if (fin and self.phase == .active) self.on_stream_ended(now_ms, false);
            return !fin;
        }
        if (fin and self.phase == .active) {
            if (g.rx_len > 0) return self.fail_protocol(mux, close_protocol_fault, error.Truncated);
            self.on_stream_ended(now_ms, false);
            return false;
        }
        assert(g.rx_len <= max_frame_bytes);
        assert(!g.rx_frame_ready);
        return true;
    }

    /// Spec 03 §3, §5.1, §7.3: consumes a cadence token for rows 1, 2, 4 or returns wake_ms.
    fn check_cadence_pause(self: *Session, msg_type: u16, now_ms: u64) ?u64 {
        assert(msg_type >= wire.msg_hello and msg_type <= wire.msg_services);
        const bucket: ?*TokenBucket = switch (msg_type) {
            wire.msg_hello => &self.gen.bucket_hello,
            wire.msg_get_peers => &self.gen.bucket_get_peers,
            wire.msg_get_services => &self.gen.bucket_get_services,
            else => null,
        };
        const b = bucket orelse return null;
        if (b.take(now_ms)) return null;
        const wake = b.next_refill_ms(now_ms);
        assert(wake >= now_ms);
        return wake;
    }

    fn check_inbound_header(self: *Session, mux: *quic_streams.StreamMux) Error!u32 {
        assert(self.gen.rx_len >= codec.frame_header_bytes);
        const hdr = self.rx_buf[0..codec.frame_header_bytes];
        const msg_type = std.mem.readInt(u16, hdr[0..2], .little);
        const flags = std.mem.readInt(u16, hdr[2..4], .little);
        const payload_len = std.mem.readInt(u32, hdr[4..8], .little);
        if (flags != 0) return self.fail_protocol(mux, close_protocol_fault, error.ReservedFlags);
        const total = codec.frame_size(hdr, max_frame_bytes) catch |err| {
            return self.fail_protocol(mux, close_oversize, err);
        };
        const rule = codec.MessageRule.find(&wire.rules, msg_type) orelse {
            return self.fail_protocol(mux, close_protocol_fault, error.UnknownMessageType);
        };
        if (!rule.payload.contains(payload_len)) {
            return self.fail_protocol(mux, close_protocol_fault, error.PayloadLength);
        }
        if (msg_type == wire.msg_peers) {
            const pending = self.gen.pending_get_peers orelse {
                return self.fail_protocol(mux, close_protocol_fault, error.UnexpectedResponse);
            };
            if (payload_len > pending.max_payload_bytes) {
                return self.fail_protocol(mux, close_oversize, error.ResponseExceedsLimit);
            }
        } else if (msg_type == wire.msg_services) {
            if (!self.gen.pending_get_services) {
                return self.fail_protocol(mux, close_protocol_fault, error.UnexpectedResponse);
            }
            if (payload_len > wire.services_cap_bytes(0)) {
                return self.fail_protocol(mux, close_oversize, error.ResponseExceedsLimit);
            }
        }
        assert(total >= codec.frame_header_bytes and total <= max_frame_bytes);
        return total;
    }

    fn dispatch_frame(
        self: *Session,
        mux: *quic_streams.StreamMux,
        frame_bytes: []const u8,
        now_seconds: u64,
    ) Error!void {
        assert(frame_bytes.len >= codec.frame_header_bytes);
        const decoded = wire.decode_frame_exact(
            frame_bytes,
            max_frame_bytes,
            &self.decode_storage,
        ) catch |err| {
            return self.fail_protocol(mux, close_protocol_fault, err);
        };
        switch (decoded.message) {
            .hello => |raw| try self.handle_hello(mux, raw, now_seconds),
            .get_peers => |query| try self.handle_get_peers(mux, query, now_seconds),
            .peers => |records| try self.handle_peers(mux, records, now_seconds),
            .get_services => |query| try self.handle_get_services(mux, query, now_seconds),
            .services => |services| try self.handle_services(mux, services, now_seconds),
        }
        assert(decoded.consumed == frame_bytes.len);
    }

    fn make_record_context(self: *const Session, now_seconds: u64) discovery_record.Context {
        assert(self.network_id >= 1 and self.network_id <= 4);
        assert(self.protocol_min <= self.protocol_max);
        return .{
            .network_id = self.network_id,
            .chain_id = self.chain_id,
            .now = now_seconds,
            .protocol_min = self.protocol_min,
            .protocol_max = self.protocol_max,
        };
    }

    fn maybe_complete_exchange(self: *Session) void {
        assert(self.phase == .active);
        if (self.gen.gen_hello_handled and
            self.gen.gen_peers_answered and self.gen.gen_services_answered)
        {
            self.progress.exchange_complete = true;
        }
        assert(!self.progress.exchange_complete or self.gen.gen_hello_handled or
            self.progress.hellos_received >= 1);
    }

    fn hello_context_matches(self: *const Session, parsed: *const discovery_record.Record) bool {
        assert(self.protocol_min <= self.protocol_max);
        assert(parsed.protocol_min <= parsed.protocol_max);
        if (parsed.network_id != self.network_id) return false;
        if (!std.mem.eql(u8, &parsed.chain_id, &self.chain_id)) return false;
        if (parsed.protocol_max < self.protocol_min or self.protocol_max < parsed.protocol_min) {
            return false;
        }
        return true;
    }

    /// Spec 03 §5.4: author -> context -> stored skip -> key -> sigs -> freshness -> book.
    fn handle_hello(
        self: *Session,
        mux: *quic_streams.StreamMux,
        raw: []const u8,
        now_seconds: u64,
    ) Error!void {
        self.progress.hellos_received +|= 1;
        assert(self.phase == .active);
        var parsed: discovery_record.Record = undefined;
        discovery_record.parse_into(raw, &parsed) catch {
            return self.fail_protocol(mux, close_protocol_fault, error.InvalidRecord);
        };
        if (!std.mem.eql(u8, &parsed.node_id, &self.peer_id)) {
            return self.fail_protocol(mux, close_protocol_fault, error.AuthorMismatch);
        }
        if (!self.hello_context_matches(&parsed)) {
            return self.fail_protocol(mux, close_protocol_fault, error.UntrustedRecord);
        }

        const book = self.directory.?;
        const ctx = self.make_record_context(now_seconds);
        if (!try self.verify_hello_record(mux, book, &parsed, raw, ctx)) return;

        const outcome = book.ingest_verified_hello(
            &parsed,
            raw,
            self.peer_id,
            self.peer_addr,
            ctx,
        ) catch |err| switch (err) {
            error.Expired,
            error.FarFutureExpiry,
            error.NoUsableAddress,
            error.AddressOutOfScope,
            error.BookFull,
            error.SelfRecord,
            error.InvalidService,
            error.RecordTooLarge,
            => {
                self.finish_dropped_hello();
                return;
            },
            error.AuthorMismatch => return self.fail_protocol(
                mux,
                close_protocol_fault,
                error.AuthorMismatch,
            ),
            else => return self.fail_protocol(mux, close_protocol_fault, error.UntrustedRecord),
        };
        switch (outcome) {
            .added, .updated, .unchanged => self.progress.hellos_accepted +|= 1,
            .ignored_older, .kept_conflict => self.progress.hellos_dropped +|= 1,
        }
        self.gen.gen_hello_handled = true;
        self.maybe_complete_exchange();
        assert(self.progress.hellos_received >= 1);
    }

    fn verify_hello_record(
        self: *Session,
        mux: *quic_streams.StreamMux,
        book: *const Book,
        parsed: *const discovery_record.Record,
        raw: []const u8,
        ctx: discovery_record.Context,
    ) Error!bool {
        assert(std.mem.eql(u8, &parsed.node_id, &self.peer_id));
        if (book.get(self.peer_id)) |existing| {
            if (std.mem.eql(u8, existing.raw(), raw)) {
                self.progress.sig_verifies_skipped +|= 1;
                assert(self.progress.sig_verifies_skipped >= 1);
                return true;
            }
        }
        if (parsed.ed25519_key == null or parsed.ml_dsa_fingerprint == null) {
            self.finish_dropped_hello();
            return false;
        }
        discovery_record.verify_parsed(parsed, ctx) catch |err| switch (err) {
            error.Expired, error.FarFutureExpiry => {
                self.finish_dropped_hello();
                return false;
            },
            else => return self.fail_protocol(mux, close_protocol_fault, error.UntrustedRecord),
        };
        assert(parsed.ed25519_key != null);
        return true;
    }

    fn finish_dropped_hello(self: *Session) void {
        assert(self.phase == .active);
        self.progress.hellos_dropped +|= 1;
        self.gen.gen_hello_handled = true;
        self.maybe_complete_exchange();
        assert(self.gen.gen_hello_handled);
    }

    fn open_peers_replies(self: *const Session) u8 {
        const g = &self.gen;
        const active: u8 = @intFromBool(
            g.active_tx_kind == .peers_reply and g.active_tx_pos < g.active_tx_len,
        );
        assert(g.queued_peers_count <= max_open_requests);
        assert(active <= 1);
        return g.queued_peers_count + active;
    }

    fn open_services_replies(self: *const Session) u8 {
        const g = &self.gen;
        const active: u8 = @intFromBool(
            g.active_tx_kind == .services_reply and g.active_tx_pos < g.active_tx_len,
        );
        assert(g.queued_services_count <= max_open_requests);
        assert(active <= 1);
        return g.queued_services_count + active;
    }

    fn handle_get_peers(
        self: *Session,
        mux: *quic_streams.StreamMux,
        query: wire.GetPeers,
        now_seconds: u64,
    ) Error!void {
        if (self.open_peers_replies() >= max_open_requests) {
            return self.fail_protocol(mux, close_protocol_fault, error.InFlightLimitExceeded);
        }
        const g = &self.gen;
        const slot: u8 = (g.queued_peers_head + g.queued_peers_count) % max_open_requests;
        const dst = &self.queued_peers_tx[slot];

        const book = self.directory.?;
        const served_cap = try wire.served_peers_cap_bytes(query.limit);
        const max_cap = self.outbound_frame_cap - codec.frame_header_bytes;
        const eff_payload_cap = @min(served_cap, max_cap);
        var selected: [wire.max_records_per_response][]const u8 = undefined;
        const sel = book.select(.{
            .requester = self.peer_id,
            .now = now_seconds,
            .limit = query.limit,
            .max_response_bytes = eff_payload_cap,
            .wanted_services = query.wanted_services,
            .exclude_node_ids = query.exclude_node_ids,
            .confirmed_only = true,
        }, &selected) catch {
            return self.fail_protocol(mux, close_protocol_fault, error.OutOfRange);
        };
        const msg = wire.Message{ .peers = selected[0..sel.count] };
        const encoded = wire.encode_frame(dst, &msg, self.outbound_frame_cap) catch blk: {
            const empty = wire.Message{ .peers = &.{} };
            break :blk wire.encode_frame(dst, &empty, self.outbound_frame_cap) catch |err| {
                return self.fail_protocol(mux, close_oversize, err);
            };
        };
        g.queued_peers_lens[slot] = @intCast(encoded.len);
        g.queued_peers_count += 1;
        self.progress.get_peers_served +|= 1;
        self.progress.last_served_epoch = sel.epoch;
        assert(g.queued_peers_count <= max_open_requests);
        assert(g.queued_peers_lens[slot] <= max_tx_frame_bytes);
    }

    fn handle_peers(
        self: *Session,
        mux: *quic_streams.StreamMux,
        records: []const []const u8,
        now_seconds: u64,
    ) Error!void {
        const pending = self.gen.pending_get_peers orelse {
            return self.fail_protocol(mux, close_protocol_fault, error.UnexpectedResponse);
        };
        assert(self.phase == .active);
        if (records.len > pending.limit) {
            return self.fail_protocol(mux, close_protocol_fault, error.ResponseExceedsLimit);
        }
        self.gen.pending_get_peers = null;
        self.progress.peers_received +|= 1;

        const book = self.directory.?;
        const ctx = self.make_record_context(now_seconds);
        var valid_mask: [wire.max_records_per_response]bool = @splat(false);

        // Phase 1: vet every record before installing any (atomic batch verification).
        for (records, 0..) |raw, i| {
            var parsed: discovery_record.Record = undefined;
            discovery_record.parse_into(raw, &parsed) catch {
                return self.fail_protocol(mux, close_protocol_fault, error.InvalidRecord);
            };
            if (book.get(parsed.node_id)) |existing| {
                if (std.mem.eql(u8, existing.raw(), raw)) {
                    self.progress.sig_verifies_skipped +|= 1;
                    valid_mask[i] = true;
                    continue;
                }
            }
            discovery_record.verify_parsed(&parsed, ctx) catch |err| switch (err) {
                error.Expired,
                error.FarFutureExpiry,
                error.IncompatibleProtocol,
                error.NoSupportedKey,
                => {
                    self.progress.records_dropped +|= 1;
                    continue;
                },
                else => return self.fail_protocol(mux, close_protocol_fault, error.UntrustedRecord),
            };
            valid_mask[i] = true;
        }

        // Phase 2: install vetted records through Book policy (local drops never disconnect).
        for (records, 0..) |raw, i| {
            if (!valid_mask[i]) continue;
            var parsed: discovery_record.Record = undefined;
            discovery_record.parse_into(raw, &parsed) catch unreachable;
            const outcome = book.ingest_verified_relayed(&parsed, raw, self.peer_id, ctx) catch {
                self.progress.records_dropped +|= 1;
                continue;
            };
            switch (outcome) {
                .added, .updated => self.progress.records_imported +|= 1,
                .unchanged, .ignored_older, .kept_conflict => {
                    self.progress.records_unchanged +|= 1;
                },
            }
        }
        self.gen.gen_peers_answered = true;
        self.maybe_complete_exchange();
        assert(self.gen.pending_get_peers == null);
    }

    fn handle_get_services(
        self: *Session,
        mux: *quic_streams.StreamMux,
        query: wire.GetServices,
        now_seconds: u64,
    ) Error!void {
        if (self.open_services_replies() >= max_open_requests) {
            return self.fail_protocol(mux, close_protocol_fault, error.InFlightLimitExceeded);
        }
        const g = &self.gen;
        const slot: u8 = (g.queued_services_head + g.queued_services_count) % max_open_requests;
        const dst = &self.queued_services_tx[slot];

        var hs_buf: [wire.header_sync_summary_max_bytes]u8 = undefined;
        var ds_buf: [wire.discovery_summary_bytes]u8 = undefined;
        var bs_buf: [wire.block_sync_summary_bytes]u8 = undefined;
        var envs: [3]wire.SummaryEnvelope = undefined;
        var env_count: usize = 0;

        if (wants_service(query.wanted_services, wire.service_id_header_sync)) {
            if (self.local_summaries.header_sync) |hs| {
                if (wire.make_header_sync_envelope(&hs_buf, hs)) |env| {
                    envs[env_count] = env;
                    env_count += 1;
                } else |_| {}
            }
        }
        if (wants_service(query.wanted_services, wire.service_id_discovery)) {
            if (wire.make_discovery_envelope(&ds_buf, self.local_summaries.discovery)) |env| {
                envs[env_count] = env;
                env_count += 1;
            } else |_| {}
        }
        if (wants_service(query.wanted_services, wire.service_id_block_sync)) {
            if (self.local_summaries.block_sync) |bs| {
                if (wire.make_block_sync_envelope(&bs_buf, bs)) |env| {
                    envs[env_count] = env;
                    env_count += 1;
                } else |_| {}
            }
        }

        const msg = wire.Message{
            .services = .{
                .node_id = self.local_node_id,
                .expires_at_unix_secs = now_seconds +| summary_ttl_secs,
                .summaries = envs[0..env_count],
            },
        };
        const cap = @min(self.outbound_frame_cap, max_services_frame_bytes);
        const encoded = wire.encode_frame(dst, &msg, cap) catch |err| {
            return self.fail_protocol(mux, close_oversize, err);
        };
        g.queued_services_lens[slot] = @intCast(encoded.len);
        g.queued_services_count += 1;
        self.progress.get_services_served +|= 1;
        assert(g.queued_services_count <= max_open_requests);
        assert(env_count <= 3);
    }

    /// Spec 03 §4.8, §6.4: 300s skew grace (effective now+30s), clear on expires+300<=now,
    /// cache up to 8 summaries including retired tag 1 and unknown/opaque tags.
    fn handle_services(
        self: *Session,
        mux: *quic_streams.StreamMux,
        services: wire.Services,
        now_seconds: u64,
    ) Error!void {
        if (!self.gen.pending_get_services) {
            return self.fail_protocol(mux, close_protocol_fault, error.UnexpectedResponse);
        }
        if (!std.mem.eql(u8, &services.node_id, &self.peer_id)) {
            return self.fail_protocol(mux, close_protocol_fault, error.AuthorMismatch);
        }
        self.gen.pending_get_services = false;
        self.gen.gen_services_answered = true;
        self.progress.services_received +|= 1;
        self.maybe_complete_exchange();

        const dst = &self.cached_peer_summaries;
        if (services.expires_at_unix_secs +| clock_skew_tolerance_secs <= now_seconds) {
            clear_peer_summaries(dst);
            assert(!dst.valid and dst.summary_count == 0);
            return;
        }
        const eff_exp: u64 = if (services.expires_at_unix_secs <= now_seconds)
            now_seconds +| summary_ttl_secs
        else
            @min(services.expires_at_unix_secs, now_seconds +| summary_ttl_secs);
        store_peer_summaries(dst, services.summaries, eff_exp);
        assert(!self.gen.pending_get_services);
        assert(dst.valid and dst.expires_at_unix_secs > now_seconds);
    }

    fn pump_outbound(
        self: *Session,
        mux: *quic_streams.StreamMux,
        now_ms: u64,
        now_seconds: u64,
    ) Error!void {
        for (0..8) |_| {
            if (self.phase != .active or self.stream_id == null) break;
            if (!try self.flush_active_tx(mux, now_ms)) break;
            if (!try self.stage_next_outbound(now_ms, now_seconds)) break;
        }
        assert(self.gen.active_tx_pos <= self.gen.active_tx_len);
        assert(self.gen.active_tx_len <= max_tx_frame_bytes);
    }

    fn arm_tx(self: *Session, byte_len: usize, kind: ActiveTxKind) void {
        assert(byte_len > 0 and byte_len <= max_tx_frame_bytes);
        self.gen.active_tx_len = @intCast(byte_len);
        self.gen.active_tx_pos = 0;
        self.gen.active_tx_kind = kind;
        assert(self.gen.active_tx_pos < self.gen.active_tx_len);
    }

    fn stage_next_outbound(self: *Session, now_ms: u64, now_seconds: u64) Error!bool {
        const g = &self.gen;
        assert(g.active_tx_len == 0);
        if (g.need_send_prelude) {
            const enc = try wire.encode_stream_prelude(&self.active_tx_buf, null, max_frame_bytes);
            self.arm_tx(enc.len, .other);
            g.need_send_prelude = false;
            return true;
        }
        if (g.queued_peers_count > 0) {
            const slot = g.queued_peers_head;
            const len = g.queued_peers_lens[slot];
            @memcpy(self.active_tx_buf[0..len], self.queued_peers_tx[slot][0..len]);
            self.arm_tx(len, .peers_reply);
            g.queued_peers_head = (slot + 1) % max_open_requests;
            g.queued_peers_count -= 1;
            return true;
        }
        if (g.queued_services_count > 0) {
            const slot = g.queued_services_head;
            const len = g.queued_services_lens[slot];
            @memcpy(self.active_tx_buf[0..len], self.queued_services_tx[slot][0..len]);
            self.arm_tx(len, .services_reply);
            g.queued_services_head = (slot + 1) % max_open_requests;
            g.queued_services_count -= 1;
            return true;
        }
        if (try self.maybe_stage_hello(now_ms, now_seconds)) return true;
        if (try self.maybe_stage_get_peers(now_ms, now_seconds)) return true;
        if (try self.maybe_stage_get_services(now_ms)) return true;
        assert(g.active_tx_len == 0);
        return false;
    }

    fn local_hello_changed(self: *const Session) bool {
        const book = self.directory orelse return false;
        const local = book.local_record() orelse return false;
        const raw = local.raw();
        if (raw.len < wire.record_min_bytes) return false;
        const sig = raw[raw.len - wire.signature_bytes ..];
        assert(sig.len == wire.signature_bytes);
        assert(raw.len <= wire.record_max_bytes);
        return !self.gen.has_sent_hello or !std.mem.eql(u8, &self.gen.last_hello_sig, sig);
    }

    fn maybe_stage_hello(self: *Session, now_ms: u64, now_seconds: u64) Error!bool {
        const g = &self.gen;
        if (g.has_sent_hello and now_ms < g.last_hello_ms +| send_interval_ms) return false;
        const book = self.directory orelse return false;
        const local = book.local_record() orelse return false;
        if (local.expires < now_seconds) return false;
        const raw = local.raw();
        if (raw.len < wire.record_min_bytes) return false;
        if (codec.frame_header_bytes + raw.len > self.outbound_frame_cap) return false;
        const sig = raw[raw.len - wire.signature_bytes ..];
        if (g.has_sent_hello and std.mem.eql(u8, &g.last_hello_sig, sig)) return false;

        const enc = wire.encode_frame(
            &self.active_tx_buf,
            &.{ .hello = raw },
            self.outbound_frame_cap,
        ) catch return false;
        self.arm_tx(enc.len, .other);
        g.has_sent_hello = true;
        g.last_hello_ms = now_ms;
        @memcpy(&g.last_hello_sig, sig);
        self.progress.hellos_sent +|= 1;
        assert(g.active_tx_len <= self.outbound_frame_cap);
        assert(g.has_sent_hello);
        return true;
    }

    fn maybe_stage_get_peers(self: *Session, now_ms: u64, now_seconds: u64) Error!bool {
        const g = &self.gen;
        if (g.pending_get_peers != null) return false;
        if (g.has_sent_get_peers and now_ms < g.last_get_peers_ms +| send_interval_ms) return false;
        const excl = self.collect_exclusions(now_seconds);
        const limit = default_peer_sample_limit;
        const msg = wire.Message{ .get_peers = .{
            .limit = limit,
            .exclude_node_ids = self.decode_storage.exclude_node_ids[0..excl],
        } };
        const enc = try wire.encode_frame(&self.active_tx_buf, &msg, self.outbound_frame_cap);
        self.arm_tx(enc.len, .other);
        g.has_sent_get_peers = true;
        g.last_get_peers_ms = now_ms;
        g.pending_get_peers = .{
            .limit = limit,
            .max_payload_bytes = try wire.peers_cap_bytes(limit),
        };
        self.progress.get_peers_sent +|= 1;
        assert(g.pending_get_peers != null);
        assert(g.active_tx_len <= self.outbound_frame_cap);
        return true;
    }

    fn maybe_stage_get_services(self: *Session, now_ms: u64) Error!bool {
        const g = &self.gen;
        if (g.pending_get_services) return false;
        if (g.has_sent_get_services and now_ms < g.last_get_services_ms +| send_interval_ms) {
            return false;
        }
        const enc = try wire.encode_frame(
            &self.active_tx_buf,
            &.{ .get_services = .{} },
            self.outbound_frame_cap,
        );
        self.arm_tx(enc.len, .other);
        g.has_sent_get_services = true;
        g.last_get_services_ms = now_ms;
        g.pending_get_services = true;
        self.progress.get_services_sent +|= 1;
        assert(g.pending_get_services);
        assert(g.active_tx_len <= self.outbound_frame_cap);
        return true;
    }

    fn collect_exclusions(self: *Session, now_seconds: u64) usize {
        const buf = &self.decode_storage.exclude_node_ids;
        var n: usize = 0;
        buf[n] = self.local_node_id;
        n += 1;
        buf[n] = self.peer_id;
        n += 1;
        if (self.directory) |book| {
            for (&book.entries) |*e| {
                if (!e.occupied or e.expires < now_seconds) continue;
                if (n >= wire.max_excluded_node_ids) break;
                buf[n] = e.node_id;
                n += 1;
            }
        }
        std.mem.sort([32]u8, buf[0..n], {}, less_node_id);
        var unique: usize = 0;
        for (0..n) |i| {
            if (unique > 0 and std.mem.eql(u8, &buf[unique - 1], &buf[i])) continue;
            buf[unique] = buf[i];
            unique += 1;
        }
        assert(unique >= 2);
        assert(unique <= wire.max_excluded_node_ids);
        return unique;
    }
};

fn clear_peer_summaries(dst: *PeerSummaries) void {
    dst.valid = false;
    dst.expires_at_unix_secs = 0;
    dst.header_sync = null;
    dst.header_sync_retired = null;
    dst.discovery = null;
    dst.block_sync = null;
    dst.summary_count = 0;
    assert(!dst.valid);
    assert(dst.summary_count == 0);
}

fn store_peer_summaries(
    dst: *PeerSummaries,
    envelopes: []const wire.SummaryEnvelope,
    expires_at_unix_secs: u64,
) void {
    clear_peer_summaries(dst);
    dst.valid = true;
    dst.expires_at_unix_secs = expires_at_unix_secs;
    const cap: usize = @min(envelopes.len, wire.max_summaries_per_response);
    for (envelopes[0..cap]) |env| {
        assert(env.service_id.len <= wire.max_service_id_bytes);
        assert(env.summary_bytes.len <= wire.max_summary_bytes);
        const item = &dst.summaries[dst.summary_count];
        item.service_id_len = @intCast(env.service_id.len);
        @memcpy(item.service_id_buf[0..env.service_id.len], env.service_id);
        item.summary_tag = env.summary_tag;
        item.summary_len = @intCast(env.summary_bytes.len);
        @memcpy(item.summary_buf[0..env.summary_bytes.len], env.summary_bytes);
        dst.summary_count += 1;
        switch (env.summary_tag) {
            wire.summary_tag_header_sync => {
                dst.header_sync = wire.decode_header_sync_summary(env.summary_bytes) catch null;
            },
            wire.summary_tag_header_sync_retired => {
                dst.header_sync_retired =
                    wire.decode_header_sync_summary(env.summary_bytes) catch null;
            },
            wire.summary_tag_discovery_v1 => {
                dst.discovery = wire.decode_discovery_summary(env.summary_bytes) catch null;
            },
            wire.summary_tag_block_sync_v1 => {
                dst.block_sync = wire.decode_block_sync_summary(env.summary_bytes) catch null;
            },
            else => {},
        }
    }
    assert(dst.summary_count <= wire.max_summaries_per_response);
}

fn wants_service(wanted: []const []const u8, service_id: []const u8) bool {
    assert(service_id.len >= 1 and service_id.len <= wire.max_service_id_bytes);
    if (wanted.len == 0) return true;
    for (wanted) |item| {
        if (std.mem.eql(u8, item, service_id)) return true;
    }
    assert(wanted.len >= 1);
    return false;
}

fn cadence_due(has_sent: bool, last_ms: u64, now_ms: u64) u64 {
    const due = if (has_sent) last_ms +| send_interval_ms else now_ms;
    const clamped = @max(now_ms, due);
    assert(clamped >= now_ms);
    assert(!has_sent or clamped >= last_ms);
    return clamped;
}

fn min_opt_u64(a: ?u64, b: u64) u64 {
    const out = if (a) |av| @min(av, b) else b;
    assert(out <= b);
    assert(a == null or out <= a.?);
    return out;
}

fn less_node_id(_: void, a: [32]u8, b: [32]u8) bool {
    assert(a.len == 32 and b.len == 32);
    return std.mem.order(u8, &a, &b) == .lt;
}

test {
    _ = @import("session_test.zig");
}
