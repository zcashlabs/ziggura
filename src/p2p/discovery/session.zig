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
pub const reopen_backoff_base_ms: u64 = 250;
pub const reopen_backoff_max_ms: u64 = 8_000;
pub const max_session_failures: u8 = 2;
pub const default_peer_sample_limit: u16 = wire.max_records_per_response;

/// Zakura transport stream abort error codes (`zakura-network/src/zakura/handler.rs`).
pub const close_neutral: u32 = 0;
pub const close_protocol_fault: u32 = 2;
pub const close_oversize: u32 = 4;

const rx_chunk_bytes: usize = 4_096;
const max_read_chunks_per_pump: usize = 32;
const max_frames_per_pump: usize = 16;

comptime {
    assert(stream_kind == 4 and stream_version == 2 and capability == (@as(u64, 1) << 9));
    assert(max_frame_bytes == 307_242 and max_tx_frame_bytes == 67_570);
    assert(max_services_frame_bytes == 2_402 and @sizeOf(Session) < 1024 * 1024);
    assert(max_tx_frame_bytes >= codec.frame_header_bytes + wire.record_max_bytes);
    assert(max_tx_frame_bytes >= codec.frame_header_bytes + wire.get_peers_max_bytes);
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

/// Cached first-party live service summaries received from the authenticated peer.
pub const PeerSummaries = struct {
    valid: bool = false,
    expires_at_unix_secs: u64 = 0,
    header_sync: ?wire.HeaderSyncSummary = null,
    discovery: ?wire.DiscoverySummary = null,
    block_sync: ?wire.BlockSyncSummary = null,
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

    fn take(self: *TokenBucket, now_ms: u64) bool {
        assert(self.tokens <= cadence_capacity);
        if (now_ms > self.last_refill_ms) {
            const elapsed = now_ms - self.last_refill_ms;
            const add = elapsed / cadence_refill_ms;
            if (add > 0) {
                const next: u64 = @min(@as(u64, self.tokens) + add, cadence_capacity);
                self.tokens = @intCast(next);
                self.last_refill_ms += add * cadence_refill_ms;
            }
        }
        assert(self.tokens <= cadence_capacity);
        if (self.tokens == 0) return false;
        self.tokens -= 1;
        return true;
    }
};

const PendingGetPeers = struct {
    limit: u16,
    max_payload_bytes: u32,
};

const GenState = struct {
    need_send_prelude: bool = false,
    rx_len: u32 = 0,
    active_tx_pos: u32 = 0,
    active_tx_len: u32 = 0,
    queued_peers_len: u32 = 0,
    queued_services_len: u32 = 0,
    pending_get_peers: ?PendingGetPeers = null,
    pending_get_services: bool = false,
    has_sent_hello: bool = false,
    last_hello_ms: u64 = 0,
    last_hello_sig: [wire.signature_bytes]u8 = @splat(0),
    has_sent_get_peers: bool = false,
    last_get_peers_ms: u64 = 0,
    has_sent_get_services: bool = false,
    last_get_services_ms: u64 = 0,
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
        assert(self.queued_peers_len == 0 and self.queued_services_len == 0);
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
    queued_peers_tx: [max_tx_frame_bytes]u8 = undefined,
    queued_services_tx: [max_services_frame_bytes]u8 = undefined,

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
        self.gen.active_tx_pos = 0;
        self.gen.active_tx_len = 0;
        self.gen.queued_peers_len = 0;
        self.gen.queued_services_len = 0;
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
            g.queued_peers_len > 0 or g.queued_services_len > 0)
        {
            assert(self.stream_id != null);
            return now_ms;
        }
        var earliest: ?u64 = null;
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

        const completed_gen = self.gen.gen_peers_answered and self.gen.gen_services_answered;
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
        for (0..max_read_chunks_per_pump) |_| {
            if (self.phase != .active or self.stream_id == null) break;
            if (frames_handled >= max_frames_per_pump) break;
            const info = mux.stream_info(sid) catch {
                self.on_stream_ended(now_ms, true);
                return;
            };
            const rs = info.recv_state orelse break;
            if (rs == .reset_recvd) {
                _ = mux.ack_reset(sid) catch {};
                self.on_stream_ended(now_ms, true);
                return;
            }
            if (rs == .data_read or rs == .reset_read) break;
            if (info.readable_bytes == 0 and rs != .data_recvd) break;

            const read_res = mux.read_stream(sid, &self.rx_chunk) catch |err| switch (err) {
                error.StreamReset, error.StreamNotFound => {
                    self.on_stream_ended(now_ms, true);
                    return;
                },
                else => return err,
            };
            self.progress.bytes_read +|= read_res.bytes;
            if (read_res.bytes == 0 and !read_res.fin) break;

            try self.feed_inbound_bytes(
                mux,
                self.rx_chunk[0..read_res.bytes],
                read_res.fin,
                now_ms,
                now_seconds,
                &frames_handled,
            );
            if (read_res.fin) break;
        }
        assert(self.gen.rx_len <= max_frame_bytes);
        assert(self.failed_generations <= max_session_failures);
    }

    fn feed_inbound_bytes(
        self: *Session,
        mux: *quic_streams.StreamMux,
        chunk: []const u8,
        fin: bool,
        now_ms: u64,
        now_seconds: u64,
        frames_handled: *usize,
    ) Error!void {
        const g = &self.gen;
        var off: usize = 0;
        while (off < chunk.len) {
            if (g.rx_len < codec.frame_header_bytes) {
                const need = codec.frame_header_bytes - g.rx_len;
                const take: u32 = @intCast(@min(@as(usize, need), chunk.len - off));
                @memcpy(self.rx_buf[g.rx_len .. g.rx_len + take], chunk[off .. off + take]);
                g.rx_len += take;
                off += take;
                if (g.rx_len < codec.frame_header_bytes) break;
            }
            const total = try self.check_inbound_header(mux);
            const need_body = total - g.rx_len;
            const take: u32 = @intCast(@min(@as(usize, need_body), chunk.len - off));
            if (take > 0) {
                @memcpy(self.rx_buf[g.rx_len .. g.rx_len + take], chunk[off .. off + take]);
                g.rx_len += take;
                off += take;
            }
            if (g.rx_len == total) {
                g.rx_len = 0;
                frames_handled.* += 1;
                try self.dispatch_frame(mux, self.rx_buf[0..total], now_ms, now_seconds);
                if (self.phase != .active) return;
            }
        }
        if (fin and self.phase == .active) {
            if (g.rx_len > 0) {
                return self.fail_protocol(mux, close_protocol_fault, error.Truncated);
            }
            self.on_stream_ended(now_ms, false);
        }
        assert(g.rx_len <= max_frame_bytes);
        assert(off == chunk.len or self.phase != .active);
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
        now_ms: u64,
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
            .hello => |raw| try self.handle_hello(mux, raw, now_ms, now_seconds),
            .get_peers => |query| try self.handle_get_peers(mux, query, now_ms, now_seconds),
            .peers => |records| try self.handle_peers(mux, records, now_seconds),
            .get_services => |query| try self.handle_get_services(mux, query, now_ms, now_seconds),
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

    fn handle_hello(
        self: *Session,
        mux: *quic_streams.StreamMux,
        raw: []const u8,
        now_ms: u64,
        now_seconds: u64,
    ) Error!void {
        if (!self.gen.bucket_hello.take(now_ms)) {
            return self.fail_protocol(mux, close_protocol_fault, error.RateLimitExceeded);
        }
        self.progress.hellos_received +|= 1;
        assert(self.phase == .active);
        const parsed = discovery_record.parse(raw) catch {
            return self.fail_protocol(mux, close_protocol_fault, error.InvalidRecord);
        };
        if (!std.mem.eql(u8, &parsed.node_id, &self.peer_id)) {
            return self.fail_protocol(mux, close_protocol_fault, error.AuthorMismatch);
        }

        // The book checks both signatures before installing the record.
        if (parsed.ed25519_key == null or parsed.ml_dsa_fingerprint == null) {
            self.progress.hellos_dropped +|= 1;
            return;
        }
        const ctx = self.make_record_context(now_seconds);
        const book = self.directory.?;
        const outcome = book.ingest_hello(raw, self.peer_id, ctx) catch |err| switch (err) {
            error.Expired,
            error.FarFutureExpiry,
            error.NoUsableAddress,
            error.AddressOutOfScope,
            error.BookFull,
            error.SelfRecord,
            => {
                self.progress.hellos_dropped +|= 1;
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
            // A reconnect can repeat a current, fully verified record.
            .added, .updated, .unchanged => self.progress.hellos_accepted +|= 1,
            .ignored_older => self.progress.hellos_dropped +|= 1,
        }
        assert(self.progress.hellos_received >= 1);
    }

    fn handle_get_peers(
        self: *Session,
        mux: *quic_streams.StreamMux,
        query: wire.GetPeers,
        now_ms: u64,
        now_seconds: u64,
    ) Error!void {
        if (!self.gen.bucket_get_peers.take(now_ms)) {
            return self.fail_protocol(mux, close_protocol_fault, error.RateLimitExceeded);
        }
        if (self.gen.queued_peers_len > 0) {
            return self.fail_protocol(mux, close_protocol_fault, error.InFlightLimitExceeded);
        }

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
        const encoded = wire.encode_frame(
            &self.queued_peers_tx,
            &msg,
            self.outbound_frame_cap,
        ) catch {
            const empty = wire.Message{ .peers = &.{} };
            const fallback = wire.encode_frame(
                &self.queued_peers_tx,
                &empty,
                self.outbound_frame_cap,
            ) catch |err| return self.fail_protocol(mux, close_oversize, err);
            self.gen.queued_peers_len = @intCast(fallback.len);
            self.progress.get_peers_served +|= 1;
            self.progress.last_served_epoch = sel.epoch;
            return;
        };
        self.gen.queued_peers_len = @intCast(encoded.len);
        self.progress.get_peers_served +|= 1;
        self.progress.last_served_epoch = sel.epoch;
        assert(self.gen.queued_peers_len >= codec.frame_header_bytes + wire.peers_min_bytes);
        assert(self.gen.queued_peers_len <= max_tx_frame_bytes);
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
        self.gen.gen_peers_answered = true;
        self.progress.peers_received +|= 1;
        if (self.gen.gen_services_answered) self.progress.exchange_complete = true;

        const book = self.directory.?;
        const ctx = self.make_record_context(now_seconds);
        var valid_mask: [wire.max_records_per_response]bool = @splat(false);

        // Phase 1: vet every record before installing any (atomic batch verification).
        for (records, 0..) |raw, i| {
            const parsed = discovery_record.parse(raw) catch {
                return self.fail_protocol(mux, close_protocol_fault, error.InvalidRecord);
            };
            if (book.get(parsed.node_id)) |existing| {
                if (std.mem.eql(u8, existing.raw(), raw)) {
                    valid_mask[i] = true;
                    continue;
                }
            }
            _ = discovery_record.verify(raw, ctx) catch |err| switch (err) {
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
            const outcome = book.ingest_relayed(raw, self.peer_id, ctx) catch {
                self.progress.records_dropped +|= 1;
                continue;
            };
            switch (outcome) {
                .added, .updated => self.progress.records_imported +|= 1,
                .unchanged, .ignored_older => self.progress.records_unchanged +|= 1,
            }
        }
        assert(self.gen.pending_get_peers == null);
    }

    fn handle_get_services(
        self: *Session,
        mux: *quic_streams.StreamMux,
        query: wire.GetServices,
        now_ms: u64,
        now_seconds: u64,
    ) Error!void {
        if (!self.gen.bucket_get_services.take(now_ms)) {
            return self.fail_protocol(mux, close_protocol_fault, error.RateLimitExceeded);
        }
        if (self.gen.queued_services_len > 0) {
            return self.fail_protocol(mux, close_protocol_fault, error.InFlightLimitExceeded);
        }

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
        const encoded = wire.encode_frame(&self.queued_services_tx, &msg, cap) catch |err| {
            return self.fail_protocol(mux, close_oversize, err);
        };
        self.gen.queued_services_len = @intCast(encoded.len);
        self.progress.get_services_served +|= 1;
        assert(self.gen.queued_services_len <= max_services_frame_bytes);
        assert(env_count <= 3);
    }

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
        if (self.gen.gen_peers_answered) self.progress.exchange_complete = true;

        if (services.expires_at_unix_secs <= now_seconds) return;
        const clamped_exp = @min(services.expires_at_unix_secs, now_seconds +| summary_ttl_secs);
        var next = PeerSummaries{
            .valid = true,
            .expires_at_unix_secs = clamped_exp,
        };
        for (services.summaries) |env| {
            switch (env.summary_tag) {
                wire.summary_tag_header_sync => {
                    next.header_sync =
                        wire.decode_header_sync_summary(env.summary_bytes) catch null;
                },
                wire.summary_tag_discovery_v1 => {
                    next.discovery = wire.decode_discovery_summary(env.summary_bytes) catch null;
                },
                wire.summary_tag_block_sync_v1 => {
                    next.block_sync = wire.decode_block_sync_summary(env.summary_bytes) catch null;
                },
                else => {},
            }
        }
        self.cached_peer_summaries = next;
        assert(!self.gen.pending_get_services);
        assert(self.cached_peer_summaries.expires_at_unix_secs > now_seconds);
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

    fn arm_tx(self: *Session, byte_len: usize) void {
        assert(byte_len > 0 and byte_len <= max_tx_frame_bytes);
        self.gen.active_tx_len = @intCast(byte_len);
        self.gen.active_tx_pos = 0;
        assert(self.gen.active_tx_pos < self.gen.active_tx_len);
    }

    fn stage_next_outbound(self: *Session, now_ms: u64, now_seconds: u64) Error!bool {
        const g = &self.gen;
        assert(g.active_tx_len == 0);
        if (g.need_send_prelude) {
            const enc = try wire.encode_stream_prelude(&self.active_tx_buf, null, max_frame_bytes);
            self.arm_tx(enc.len);
            g.need_send_prelude = false;
            return true;
        }
        if (g.queued_peers_len > 0) {
            const len = g.queued_peers_len;
            @memcpy(self.active_tx_buf[0..len], self.queued_peers_tx[0..len]);
            self.arm_tx(len);
            g.queued_peers_len = 0;
            return true;
        }
        if (g.queued_services_len > 0) {
            const len = g.queued_services_len;
            @memcpy(self.active_tx_buf[0..len], self.queued_services_tx[0..len]);
            self.arm_tx(len);
            g.queued_services_len = 0;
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
        if (local.expires <= now_seconds) return false;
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
        self.arm_tx(enc.len);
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
        self.arm_tx(enc.len);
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
        self.arm_tx(enc.len);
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
                if (!e.occupied or e.expires <= now_seconds) continue;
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
