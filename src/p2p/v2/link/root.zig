//! Sans-I/O Zakura P2P v2 (`p2p-v2/5`) link driver gluing `v2_exchange`, `quic_streams.StreamMux`,
//! and `node.Production` / `node.Trial`.
//!
//! Designed for live mutual-authenticated QUIC integration: after TLS/QUIC finishes, the caller
//! allocates `Link(Host)` once at startup (e.g. via `std.heap.page_allocator.create`) and drives
//! `init` + `pump` with explicit monotonic milliseconds, wall-clock seconds, and `*StreamMux`.
//! Zero runtime heap allocation, zero UDP/sockets, strict fail-closed validation via `host.accept`.
//!
//! Provenance: Control handshake framing, close codes, stream opener/collision tiebreak, and
//! Stream 5 v9 / Stream 6 v3 sync semantics match stock Zakura (`zakura-network/src/zakura`,
//! MIT / Apache-2.0) over RFC 9000 QUIC streams (`src/quic/streams/root.zig`, IETF Simplified BSD).

const std = @import("std");
const test_pages = @import("../../../testing/root.zig").pages.allocator;
const assert = std.debug.assert;
const quic_streams = @import("../../../quic/root.zig").streams;
const rules = @import("../../../chain/root.zig").rules;
const service = @import("../../../node/root.zig").service;
const txpool = @import("../../../mempool/root.zig").pool;
const v2 = @import("../../../wire/root.zig").v2;
const v2_exchange = @import("../exchange/root.zig");
const v2_relay = @import("../relay/root.zig");
const v2_relay_link = @import("../relay/link.zig");
const link_mux = @import("mux.zig");
const link_relay = @import("relay.zig");
const link_sync = @import("sync.zig");
const discovery = @import("discovery.zig");
const bp = @import("bp.zig");

pub const Role = v2_exchange.Role;
pub const CloseAction = v2_exchange.CloseAction;
pub const CloseReason = v2_exchange.CloseReason;
pub const Negotiated = v2_exchange.Negotiated;

/// Fixed per-link receive buffer capacities supporting full 16 KiB control & 2 MiB sync frames.
pub const control_rx_bytes: usize =
    v2_exchange.control.control_length_bytes + v2.handshake.max_control_payload_bytes;
pub const header_rx_bytes: usize = v2.header_sync.frame_cap;
pub const block_rx_bytes: usize = v2.header_sync.frame_cap;
pub const rx_chunk_bytes: usize = 4096;

/// Bounded per-pump work caps ensuring strictly bounded execution per `pump` call.
const max_peer_admits_per_pump: usize = 16;
const max_read_chunks_per_stream: usize = 32;
const max_outbound_actions_per_pump: usize = 64;

/// Default negotiated limits aligned with `Link`'s fixed 2 MiB stream buffers.
pub const default_limits = v2.ControlLimits{
    .max_frame_bytes = v2.header_sync.frame_cap,
    .max_message_bytes = v2.handshake.local_max_message_bytes,
    .max_open_streams = 64,
    .max_inbound_queue_depth = 256,
    .idle_timeout_millis = v2_exchange.control.default_idle_timeout_ms,
};

comptime {
    assert(control_rx_bytes == 4 + 16_384);
    assert(header_rx_bytes == 2 * 1024 * 1024 + 8);
    assert(block_rx_bytes >= v2.frame_header_bytes + v2.block_sync.block_payload_max_bytes);
    assert(default_limits.max_frame_bytes == header_rx_bytes);
    assert(link_mux.max_tx_bytes == header_rx_bytes);
}

/// Sync operating mode of a `Link`, orthogonal to QUIC `.initiator`/`.responder` role.
pub const Mode = union(enum) {
    serve,
    follow: ?u32,
};

/// Lifecycle phase of a `Link`.
pub const Phase = enum(u8) {
    uninitialized = 0,
    handshaking,
    established,
    closed,
};

/// Static configuration passed to `Link(Host).init` after mutual QUIC/TLS authentication.
pub const Config = struct {
    role: Role,
    mode: Mode,
    local_node_id: [32]u8,
    remote_node_id: [32]u8,
    local_nonce: [32]u8,
    alpn: []const u8 = v2.alpn_current,
    handshake_override: ?v2.HandshakeConfig = null,
    limits: v2.ControlLimits = default_limits,
    control_timeout_ms: u64 = v2_exchange.control.default_control_timeout_ms,
    prelude_timeout_ms: u64 = v2_exchange.control.default_prelude_timeout_ms,
};

/// Progress and diagnostic counters exposed by `Link(Host).stats()`.
pub const Stats = struct {
    phase: Phase = .uninitialized,
    local_height: u32 = 0,
    peer_header_height: ?u32 = null,
    peer_block_height: ?u32 = null,
    tracked_header_height: ?u32 = null,
    headers_received: u64 = 0,
    headers_served: u64 = 0,
    blocks_accepted: u32 = 0,
    blocks_drained: u32 = 0,
    blocks_served: u32 = 0,
    removed: u32 = 0,
    reorgs_committed: u32 = 0,
    streams_opened_local: u32 = 0,
    streams_opened_remote: u32 = 0,
    streams_rejected: u32 = 0,
    bytes_read: u64 = 0,
    bytes_written: u64 = 0,
    tx_backpressure_events: u32 = 0,
};

/// Pure sans-I/O Zakura P2P v2 link state machine parameterized over `Host`
/// (`node.Production`, `node.Trial`, or a compatible host exposing `network`, `catalog`,
/// `head.chain.work`, `stopped`, and `accept(bytes, now_seconds)`).
pub fn Link(comptime Host: type) type {
    const accept_ret = @typeInfo(@TypeOf(Host.accept)).@"fn".return_type.?;
    const HostAcceptError = @typeInfo(accept_ret).error_union.error_set;
    const supports_reorg = @hasField(Host, "catalog") and
        @hasDecl(Host, "open_fork") and
        @hasDecl(Host, "extend_fork") and
        @hasDecl(Host, "select_fork");
    const supports_relay = @hasField(Host, "catalog") and
        @hasField(Host, "head") and
        @hasField(Host, "index") and
        @hasField(Host, "memory");
    const SyncField = if (supports_reorg) link_sync.Controller else void;
    const RelayField = if (supports_relay) link_relay.Attachment(Host) else void;

    return struct {
        const Self = @This();

        pub const Error = link_sync.Error || quic_streams.Error || HostAcceptError || error{
            NotInitialized,
            RecoveryRequired,
            RoleMismatch,
            StreamIdMismatch,
        };

        phase: Phase = .uninitialized,
        role: Role = .initiator,
        mode: Mode = .serve,
        network: rules.Network = .mainnet,
        seen_peer_bidi_seq: u64 = 0,
        last_advertised_height: u32 = 0,
        close_info: ?CloseAction = null,
        progress: Stats = .{},
        exchange: v2_exchange.Exchange = undefined,
        sync_ctl: SyncField = if (supports_reorg) .{} else {},
        relay_ctl: RelayField = if (supports_relay) .{} else {},
        discovery_ctl: discovery.Attachment = .{},
        propagation: bp.Attachment = .{},
        discards: link_mux.DiscardSet = .{},
        pending_tx: link_mux.PendingTx = .{},
        tx_buf: [link_mux.max_tx_bytes]u8 = undefined,
        control_rx: [control_rx_bytes]u8 = undefined,
        header_rx: [header_rx_bytes]u8 = undefined,
        block_rx: [block_rx_bytes]u8 = undefined,
        rx_chunk: [rx_chunk_bytes]u8 = undefined,

        /// Initializes `self` in-place at its stable startup address (e.g. `page_allocator`).
        pub fn init(
            self: *Self,
            host: *const Host,
            config: Config,
            now_ms: u64,
        ) Error!void {
            if (host.stopped) return error.RecoveryRequired;
            const proto = v2.protocol_for_alpn(config.alpn) orelse {
                return error.IncompatibleProtocol;
            };
            var ex_cfg = v2_exchange.Config.for_network(
                config.role,
                host.network,
                config.local_node_id,
                config.remote_node_id,
            );
            if (config.handshake_override) |hs| ex_cfg.handshake = hs;
            // Negotiate `cap_tx_relay` ONLY when the caller explicitly invokes `enable_relay`.
            ex_cfg.handshake.supported_capabilities &= ~v2_relay.cap_tx_relay;
            ex_cfg.handshake.supported_capabilities &= ~discovery.capability;
            self.discovery_ctl = .{};
            ex_cfg.handshake.supported_capabilities &= ~bp.capability;
            self.propagation = .{};
            ex_cfg.selected_protocol = proto;
            ex_cfg.limits = config.limits;
            ex_cfg.control_timeout_ms = config.control_timeout_ms;
            ex_cfg.prelude_timeout_ms = config.prelude_timeout_ms;

            self.phase = .uninitialized;
            self.role = config.role;
            self.mode = config.mode;
            self.network = host.network;
            self.seen_peer_bidi_seq = 0;
            self.last_advertised_height = host_height(host);
            self.close_info = null;
            self.discards = .{};
            self.pending_tx.clear();
            self.progress = .{
                .phase = .handshaking,
                .local_height = host_height(host),
            };
            self.exchange = try v2_exchange.Exchange.init(ex_cfg, .{
                .control_rx = &self.control_rx,
                .header_rx = &self.header_rx,
                .block_rx = &self.block_rx,
            });
            if (comptime supports_reorg) {
                self.sync_ctl = try link_sync.Controller.init(&host.catalog);
            }
            if (comptime supports_relay) {
                self.relay_ctl.reset(
                    config.alpn,
                    config.local_node_id,
                    config.remote_node_id,
                    config.local_nonce,
                );
            }
            try self.exchange.start(now_ms, config.local_nonce);
            self.phase = .handshaking;
            assert(self.exchange.ctrl.rx_buf.ptr == (&self.control_rx).ptr);
            assert(self.phase == .handshaking);
        }

        /// Attaches caller-owned `service.Service(Host)` and `v2_relay_link.Adapter(Host)`
        /// right after `init` (before the first `pump`) so the v2 handshake negotiates
        /// `cap_tx_relay` (`1 << 11`) and relays transactions simultaneously over one `StreamMux`.
        pub fn enable_relay(
            self: *Self,
            owner: *service.Service(Host),
            relay: *v2_relay_link.Adapter(Host),
        ) void {
            comptime assert(supports_relay);
            assert(self.phase == .handshaking);
            assert(self.exchange.ctrl.phase == .sending_hello or
                self.exchange.ctrl.phase == .awaiting_control_stream);
            assert(owner.host.network == self.network);
            self.exchange.ctrl.config.handshake.supported_capabilities |= v2_relay.cap_tx_relay;
            self.exchange.ctrl.offered_capabilities |= v2_relay.cap_tx_relay;
            self.relay_ctl.attach(owner, relay);
            assert(self.relay_ctl.is_attached());
        }

        /// Enable signed records before either side writes the control greeting.
        pub fn enable_propagation(self: *Self, storage: *bp.Storage, index: u32) void {
            comptime assert(supports_relay and supports_reorg);
            assert(self.phase == .handshaking);
            assert(self.relay_ctl.is_attached());
            self.propagation.enable(&self.exchange, storage, index);
        }

        pub fn enable_discovery(
            self: *Self,
            book: *discovery.Book,
            storage: *discovery.Session,
        ) void {
            comptime assert(supports_relay);
            assert(self.phase == .handshaking);
            assert(self.exchange.ctrl.phase == .sending_hello or
                self.exchange.ctrl.phase == .awaiting_control_stream);
            self.discovery_ctl.enable(&self.exchange, book, storage);
        }

        /// Queues one newly admitted mempool transaction for immediate `Have` announcement.
        pub fn announce_tx(self: *Self, ids: txpool.Ids) bool {
            assert(self.discards.len <= link_mux.max_discard_streams);
            if (comptime !supports_relay) return false;
            const queued = self.relay_ctl.announce_tx(ids);
            assert(!queued or self.relay_ctl.is_active());
            return queued;
        }

        /// Withdraws an advertised transaction when it leaves the local mempool.
        pub fn forget_tx(self: *Self, ids: txpool.Ids) void {
            assert(self.discards.len <= link_mux.max_discard_streams);
            if (comptime !supports_relay) return;
            self.relay_ctl.forget_tx(ids);
            assert(self.discards.len <= link_mux.max_discard_streams);
        }

        /// Returns whether `enable_relay` was attached on this link.
        pub fn relay_enabled(self: *const Self) bool {
            assert(self.discards.len <= link_mux.max_discard_streams);
            if (comptime !supports_relay) return false;
            const attached = self.relay_ctl.is_attached();
            assert(!attached or self.phase != .uninitialized);
            return attached;
        }

        /// Returns whether `cap_tx_relay` was negotiated and the relay session is active.
        pub fn relay_active(self: *const Self) bool {
            assert(self.discards.len <= link_mux.max_discard_streams);
            if (comptime !supports_relay) return false;
            const active = self.relay_ctl.is_active();
            assert(!active or self.is_established());
            return active;
        }

        /// Returns a snapshot of relay counters when `enable_relay` is attached.
        pub fn relay_stats(self: *const Self) ?v2_relay_link.Stats {
            assert(self.discards.len <= link_mux.max_discard_streams);
            if (comptime !supports_relay) return null;
            const st = self.relay_ctl.stats();
            assert((st != null) == self.relay_ctl.is_attached());
            return st;
        }

        /// Earliest upcoming monotonic millisecond deadline for attached relay timers.
        pub fn next_wake_ms(self: *const Self, now_ms: u64) ?u64 {
            assert(self.discards.len <= link_mux.max_discard_streams);
            if (comptime !supports_relay) return null;
            if (self.is_closed()) return null;
            var next = self.relay_ctl.next_wake_ms(
                now_ms,
                self.exchange.ctrl.config.prelude_timeout_ms,
            );
            if (self.discovery_ctl.session()) |s| {
                if (s.next_wake_ms(now_ms)) |wake| next = @min(wake, next orelse wake);
            }
            if (self.propagation.session()) |s| {
                if (s.next_wake_ms(now_ms)) |wake| next = @min(wake, next orelse wake);
            }
            assert(self.phase != .closed);
            return next;
        }

        /// Returns whether proactive sync streams have been opened so relay may open bidi streams.
        pub fn can_open_relay_streams(self: *const Self) bool {
            const ready = self.exchange.is_established() and
                self.exchange.established_streams_queued and
                !self.exchange.need_open_header and
                !self.exchange.need_open_block and
                !self.pending_tx.needs_open;
            assert(!ready or self.exchange.is_established());
            assert(self.discards.len <= link_mux.max_discard_streams);
            return ready;
        }

        /// Returns whether a `.follow` link has reached its target (or caught up to peer tip).
        pub fn complete(self: *const Self) bool {
            assert(self.discards.len <= link_mux.max_discard_streams);
            if (self.phase == .uninitialized or self.phase == .closed) return false;
            return switch (self.mode) {
                .serve => false,
                .follow => |maybe_target| blk: {
                    if (comptime supports_reorg) {
                        break :blk self.sync_ctl.is_complete(
                            maybe_target,
                            self.progress.local_height,
                            &self.exchange,
                        );
                    }
                    if (maybe_target) |target| {
                        break :blk self.progress.local_height >= target;
                    }
                    if (!self.is_established()) break :blk false;
                    const peer_blk = self.progress.peer_block_height orelse break :blk false;
                    if (self.progress.local_height < peer_blk) break :blk false;
                    if (self.progress.peer_header_height) |ph| {
                        if (self.progress.local_height < ph) break :blk false;
                    }
                    if (self.exchange.blocks) |*bs| {
                        if (bs.has_inflight_requests()) break :blk false;
                    }
                    if (self.exchange.headers) |*hs| {
                        if (hs.sub != null) break :blk false;
                    }
                    assert(self.progress.local_height >= peer_blk);
                    break :blk true;
                },
            };
        }

        /// Returns whether the native `p2p-v2/5` control handshake is established.
        pub fn is_established(self: *const Self) bool {
            assert(self.discards.len <= link_mux.max_discard_streams);
            const ok = self.phase == .established and self.exchange.is_established();
            if (ok) assert(self.close_info == null);
            return ok;
        }

        /// Returns whether the link has failed closed or been shut down locally.
        pub fn is_closed(self: *const Self) bool {
            assert(self.discards.len <= link_mux.max_discard_streams);
            const closed = self.phase == .closed or self.exchange.is_closed();
            if (closed and self.phase == .closed) assert(self.close_info != null);
            return closed;
        }

        /// Returns the Zakura QUIC `CONNECTION_CLOSE` code & reason when closed.
        pub fn close_action(self: *const Self) ?CloseAction {
            assert(self.discards.len <= link_mux.max_discard_streams);
            const ca = self.close_info orelse self.exchange.close_action;
            if (ca != null) assert(self.is_closed());
            return ca;
        }

        /// Returns the negotiated `p2p-v2/5` parameters once established.
        pub fn negotiated(self: *const Self) ?Negotiated {
            assert(self.discards.len <= link_mux.max_discard_streams);
            if (self.phase == .uninitialized) return null;
            const neg = self.exchange.negotiated();
            if (neg != null) assert(self.phase != .uninitialized);
            return neg;
        }

        /// Returns a snapshot of current sync progress and stream counters.
        pub fn stats(self: *const Self) Stats {
            assert(self.discards.len <= link_mux.max_discard_streams);
            var out = self.progress;
            out.phase = self.phase;
            assert(out.phase == self.phase);
            return out;
        }

        /// Marks the link closed locally so the caller can emit `CONNECTION_CLOSE(neutral)`.
        pub fn close_local(self: *Self) void {
            assert(self.discards.len <= link_mux.max_discard_streams);
            self.phase = .closed;
            if (self.close_info == null) {
                self.close_info = .{
                    .error_code = v2_exchange.control.close_neutral,
                    .reason = .local_shutdown,
                };
            }
            if (comptime supports_relay) self.relay_ctl.close_local();
            self.discovery_ctl.close();
            self.propagation.close();
            self.pending_tx.clear();
            assert(self.is_closed());
        }

        /// Advances the link against `host` and `mux` at deterministic `(now_ms, now_seconds)`.
        pub fn pump(
            self: *Self,
            host: *Host,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
            now_seconds: u64,
        ) Error!void {
            try self.check_pump_preconditions(host, mux, now_ms);
            _ = mux.reap_closed();

            self.exchange.tick(now_ms) catch |err| {
                self.sync_closed();
                return err;
            };
            try self.flush_pending(mux, now_ms);
            link_mux.drain_ignored_streams(mux, &self.discards, &self.rx_chunk);

            // Step 1: admit/read control stream first so handshake settles before service streams.
            try self.admit_peer_bidi_streams(mux, now_ms);
            try self.pump_control_stream(host, mux, now_ms, now_seconds);
            if (self.exchange.ctrl.phase == .sending_ack) {
                try self.drain_outbound(host, mux, now_ms);
            }
            if (self.exchange.is_established()) {
                self.phase = .established;
                try self.start_services(mux.config.role, now_ms, now_seconds);
            }

            // Step 2: admit any pipelined peer service/relay streams and read all active ones.
            try self.admit_peer_bidi_streams(mux, now_ms);
            try self.pump_relay_sniffer(host, mux, now_ms, now_seconds);
            try self.check_peer_resets(mux, now_ms);
            try self.pump_propagation(host, mux, now_ms, now_seconds);
            try self.pump_service_streams(host, mux, now_ms, now_seconds);

            // Step 3: plan follow requests (if applicable) and drain outbound actions.
            if (self.exchange.is_established()) {
                self.phase = .established;
                try self.start_services(mux.config.role, now_ms, now_seconds);
                if (self.mode == .follow and !self.claimed_tip()) {
                    if (comptime supports_reorg) {
                        self.sync_ctl.plan_step(
                            Host,
                            host,
                            &self.exchange,
                            self.mode.follow,
                            now_seconds,
                        ) catch |err| {
                            self.exchange.reject_candidate_block();
                            self.sync_closed();
                            return err;
                        };
                    } else {
                        const holder = HostSource(Host).init(host);
                        try self.exchange.plan_next_sync_until(holder.source(), self.mode.follow);
                    }
                }
            }
            try self.drain_outbound(host, mux, now_ms);
            try self.pump_relay(mux, now_ms, now_seconds);
            try self.pump_discovery(host, mux, now_ms, now_seconds);
            _ = mux.reap_closed();
            self.refresh_progress(host);
            assert(self.exchange.ctrl.rx_buf.ptr == (&self.control_rx).ptr);
            assert(self.discards.len <= link_mux.max_discard_streams);
        }

        fn check_pump_preconditions(
            self: *Self,
            host: *Host,
            mux: *const quic_streams.StreamMux,
            now_ms: u64,
        ) Error!void {
            if (self.phase == .uninitialized) return error.NotInitialized;
            if (self.is_closed()) return error.Closed;
            if (host.stopped) return error.RecoveryRequired;
            if (host.network != self.network) return error.WrongNetwork;
            const want_mux_role: quic_streams.Role = if (self.role == .initiator)
                .client
            else
                .server;
            if (mux.config.role != want_mux_role) return error.RoleMismatch;
            assert(self.exchange.ctrl.rx_buf.ptr == (&self.control_rx).ptr);
            assert(self.exchange.header_reader.buf.ptr == (&self.header_rx).ptr);
            const cur_h = host_height(host);
            self.progress.local_height = cur_h;
            const defer_status = if (comptime supports_relay) blk: {
                const session = self.propagation.session() orelse break :blk false;
                break :blk cur_h != self.last_advertised_height and
                    session.defer_tip(&host.head, now_ms);
            } else false;
            if (cur_h != self.last_advertised_height and !defer_status) {
                self.exchange.advertise_status();
                self.last_advertised_height = cur_h;
            }
            if (comptime supports_reorg) {
                if (self.mode == .follow) {
                    try self.sync_ctl.sync_host(host);
                }
            }
        }

        fn flush_pending(
            self: *Self,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
        ) Error!void {
            const pending = &self.pending_tx;
            assert(pending.pos <= pending.len);
            const target_sid = pending.stream_id;
            const outcome = pending.flush(
                &self.tx_buf,
                mux,
                &self.progress.bytes_written,
            ) catch |err| {
                return if (err == error.InvalidStreamId) error.StreamIdMismatch else err;
            };
            switch (outcome) {
                .idle, .flushed => {},
                .backpressured => self.progress.tx_backpressure_events +|= 1,
                .stream_reset => {
                    self.exchange.on_stream_reset(
                        target_sid,
                        v2_exchange.control.close_neutral,
                        now_ms,
                    ) catch |err| {
                        self.sync_closed();
                        return err;
                    };
                },
            }
            assert(pending.pos <= pending.len);
        }

        fn admit_peer_bidi_streams(
            self: *Self,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
        ) Error!void {
            const peer_role: quic_streams.Role = if (mux.config.role == .client)
                .server
            else
                .client;
            var steps: usize = 0;
            while (self.seen_peer_bidi_seq < mux.next_peer_bidi_seq and
                steps < max_peer_admits_per_pump) : (steps += 1)
            {
                if (self.exchange.ctrl.phase == .awaiting_control_stream and
                    self.seen_peer_bidi_seq > 0)
                {
                    break;
                }
                if (!self.exchange.is_established() and
                    self.exchange.ctrl.phase != .awaiting_control_stream)
                {
                    break;
                }
                const sid = try quic_streams.make_stream_id(
                    peer_role,
                    .bidi,
                    self.seen_peer_bidi_seq,
                );
                self.seen_peer_bidi_seq += 1;
                if (comptime supports_relay) {
                    if (self.relay_ctl.needs_sniffing() or
                        self.discovery_ctl.active or self.propagation.active)
                    {
                        if (!self.relay_ctl.sniffer.add(sid, now_ms)) {
                            self.discards.add(sid);
                            link_mux.abort_mux_stream(mux, sid, v2_exchange.control.close_resource);
                            self.progress.streams_rejected +|= 1;
                        } else {
                            self.progress.streams_opened_remote +|= 1;
                        }
                        continue;
                    }
                }
                self.exchange.on_stream_opened(sid, now_ms) catch |err| switch (err) {
                    error.PendingStreamsFull => {
                        self.discards.add(sid);
                        link_mux.abort_mux_stream(mux, sid, v2_exchange.control.close_resource);
                        self.progress.streams_rejected +|= 1;
                        continue;
                    },
                    else => {
                        self.sync_closed();
                        return err;
                    },
                };
                self.progress.streams_opened_remote +|= 1;
            }
            assert(self.seen_peer_bidi_seq <= mux.next_peer_bidi_seq);
            assert(steps <= max_peer_admits_per_pump);
        }

        fn check_peer_resets(
            self: *Self,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
        ) Error!void {
            var tracked_ids: [v2_exchange.max_pending_streams + 3]u64 = undefined;
            var n: usize = 0;
            if (self.exchange.ctrl.control_stream_id) |id| {
                tracked_ids[n] = id;
                n += 1;
            }
            if (self.exchange.header_stream) |hs| {
                tracked_ids[n] = hs.stream_id;
                n += 1;
            }
            if (self.exchange.block_stream) |bs| {
                tracked_ids[n] = bs.stream_id;
                n += 1;
            }
            for (self.exchange.pending[0..self.exchange.pending_len]) |p| {
                tracked_ids[n] = p.stream_id;
                n += 1;
            }
            assert(n <= tracked_ids.len);
            for (tracked_ids[0..n]) |sid| {
                const info = mux.stream_info(sid) catch continue;
                if (info.recv_state == .reset_recvd) {
                    const code = mux.ack_reset(sid) catch 0;
                    const c32: u32 = @intCast(@min(code, std.math.maxInt(u32)));
                    self.notify_stream_reset(sid, c32, now_ms) catch |err| return err;
                    continue;
                }
                const is_service = (self.exchange.header_stream != null and
                    self.exchange.header_stream.?.stream_id == sid) or
                    (self.exchange.block_stream != null and
                        self.exchange.block_stream.?.stream_id == sid);
                if (is_service and info.stop_sending_error != null) {
                    const c32: u32 = @intCast(
                        @min(info.stop_sending_error.?, std.math.maxInt(u32)),
                    );
                    self.notify_stream_reset(sid, c32, now_ms) catch |err| return err;
                }
            }
            assert(self.discards.len <= link_mux.max_discard_streams);
        }

        fn notify_stream_reset(self: *Self, sid: u64, code: u32, now_ms: u64) Error!void {
            const pending = &self.pending_tx;
            assert(sid <= quic_streams.max_quic_offset);
            if (pending.active and pending.stream_id == sid) {
                pending.clear();
            }
            self.exchange.on_stream_reset(sid, code, now_ms) catch |err| {
                self.sync_closed();
                return err;
            };
            assert(!pending.active or pending.stream_id != sid);
        }

        fn pump_control_stream(
            self: *Self,
            host: *Host,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
            now_seconds: u64,
        ) Error!void {
            assert(self.phase != .uninitialized);
            const cid = self.exchange.ctrl.control_stream_id orelse return;
            if (self.exchange.ctrl.phase != .awaiting_hello and
                self.exchange.ctrl.phase != .awaiting_ack)
            {
                return;
            }
            try self.read_and_feed_stream(host, mux, cid, now_ms, now_seconds);
            assert(self.discards.len <= link_mux.max_discard_streams);
        }

        fn pump_service_streams(
            self: *Self,
            host: *Host,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
            now_seconds: u64,
        ) Error!void {
            // Snapshot pending stream IDs because admitting a prelude mutates `exchange.pending`.
            var pending_ids: [v2_exchange.max_pending_streams]u64 = undefined;
            const p_len = self.exchange.pending_len;
            for (self.exchange.pending[0..p_len], 0..) |p, i| pending_ids[i] = p.stream_id;
            for (pending_ids[0..p_len]) |sid| {
                if (self.is_closed()) return;
                try self.read_and_feed_stream(host, mux, sid, now_ms, now_seconds);
            }
            if (self.exchange.header_stream) |hs| {
                if (!self.is_closed()) {
                    try self.read_and_feed_stream(host, mux, hs.stream_id, now_ms, now_seconds);
                }
            }
            if (self.exchange.block_stream) |bs| {
                if (!self.is_closed()) {
                    try self.read_and_feed_stream(host, mux, bs.stream_id, now_ms, now_seconds);
                }
            }
            assert(p_len <= v2_exchange.max_pending_streams);
            assert(self.discards.len <= link_mux.max_discard_streams);
        }

        fn read_and_feed_stream(
            self: *Self,
            host: *Host,
            mux: *quic_streams.StreamMux,
            stream_id: u64,
            now_ms: u64,
            now_seconds: u64,
        ) Error!void {
            assert(stream_id <= quic_streams.max_quic_offset);
            for (0..max_read_chunks_per_stream) |_| {
                if (self.is_closed() or self.discards.contains(stream_id)) break;
                const info = mux.stream_info(stream_id) catch break;
                const rs = info.recv_state orelse break;
                if (rs == .data_read or rs == .reset_read) break;
                if (rs == .reset_recvd) {
                    const code = mux.ack_reset(stream_id) catch 0;
                    try self.notify_stream_reset(
                        stream_id,
                        @intCast(@min(code, std.math.maxInt(u32))),
                        now_ms,
                    );
                    break;
                }
                if (info.readable_bytes == 0 and rs != .data_recvd) break;

                const read_res = mux.read_stream(stream_id, &self.rx_chunk) catch |err| {
                    switch (err) {
                        error.StreamReset, error.StreamNotFound => break,
                        else => return err,
                    }
                };
                self.progress.bytes_read +|= read_res.bytes;
                if (read_res.bytes == 0 and !read_res.fin) break;
                try self.feed_chunk(
                    host,
                    mux,
                    stream_id,
                    self.rx_chunk[0..read_res.bytes],
                    read_res.fin,
                    now_ms,
                    now_seconds,
                );
                if (read_res.fin) break;
            }
            assert(self.discards.len <= link_mux.max_discard_streams);
        }

        fn feed_chunk(
            self: *Self,
            host: *Host,
            mux: *quic_streams.StreamMux,
            stream_id: u64,
            chunk: []const u8,
            fin: bool,
            now_ms: u64,
            now_seconds: u64,
        ) Error!void {
            var off: usize = 0;
            var fed_empty_fin = false;
            while (off < chunk.len or (fin and !fed_empty_fin)) {
                if (self.is_closed() or self.discards.contains(stream_id)) break;
                if (chunk.len == 0) fed_empty_fin = true;
                const holder = HostSource(Host).init(host);
                const slice = chunk[off..];
                const res = self.exchange.feed_stream_data(
                    stream_id,
                    slice,
                    fin,
                    now_ms,
                    holder.source(),
                ) catch |err| {
                    if (self.exchange.is_closed()) self.sync_closed();
                    return err;
                };
                off += res.consumed;
                try self.handle_event(host, mux, res.event, now_seconds);
                if (chunk.len > 0 and off == chunk.len) break;
                if (res.consumed == 0 and chunk.len > 0) break;
            }
            assert(off <= chunk.len);
            assert(self.discards.len <= link_mux.max_discard_streams);
        }

        fn handle_event(
            self: *Self,
            host: *Host,
            mux: *quic_streams.StreamMux,
            event: v2_exchange.Event,
            now_seconds: u64,
        ) Error!void {
            assert(self.phase != .uninitialized);
            switch (event) {
                .none, .stream_opened, .header_subscribe, .block_request, .blocks_done => {},
                .handshake_complete => {
                    if (self.exchange.is_established()) self.phase = .established;
                },
                .stream_rejected => |rej| {
                    self.progress.streams_rejected +|= 1;
                    self.discards.add(rej.stream_id);
                    link_mux.abort_mux_stream(mux, rej.stream_id, rej.error_code);
                },
                .header_status => |st| {
                    self.progress.peer_header_height = st.selected_tip_height;
                    try self.forward_sync_status(host, st);
                },
                .headers_page => |page| {
                    self.progress.headers_received +|= page.count;
                    try self.forward_sync_headers(host, &page, now_seconds);
                },
                .headers_outcome => |out| try self.forward_sync_outcome(host, &out),
                .range_unavailable => {
                    if (comptime supports_reorg) self.sync_ctl.on_range_unavailable(host);
                },
                .block_status => |st| {
                    self.progress.peer_block_height = st.servable_high;
                },
                .candidate_block => |cand| try self.handle_candidate_block(
                    host,
                    event,
                    &cand,
                    now_seconds,
                ),
            }
            assert(self.discards.len <= link_mux.max_discard_streams);
        }

        fn forward_sync_status(
            self: *Self,
            host: *const Host,
            st: v2.header_sync.Status,
        ) Error!void {
            assert(self.phase != .uninitialized);
            if (comptime supports_reorg) {
                if (self.mode == .follow) {
                    self.sync_ctl.on_peer_status(&host.catalog, st) catch |err| {
                        self.exchange.reject_candidate_block();
                        self.sync_closed();
                        return err;
                    };
                }
            }
            assert(self.discards.len <= link_mux.max_discard_streams);
        }

        fn forward_sync_headers(
            self: *Self,
            host: *const Host,
            page: *const v2_exchange.header_sync.HeadersPageEvent,
            now_seconds: u64,
        ) Error!void {
            assert(self.phase != .uninitialized);
            if (comptime supports_reorg) {
                if (self.mode == .follow) {
                    self.sync_ctl.on_headers_page(&host.catalog, page, now_seconds) catch |err| {
                        self.exchange.reject_candidate_block();
                        self.sync_closed();
                        return err;
                    };
                    self.progress.tracked_header_height = self.sync_ctl.tracked_height();
                    return;
                }
            }
            if (self.exchange.headers) |*hs| {
                self.progress.tracked_header_height = hs.highest_tracked_height();
            }
        }

        fn forward_sync_outcome(
            self: *Self,
            host: *const Host,
            out: *const v2.header_sync.HeadersOutcome,
        ) Error!void {
            assert(self.phase != .uninitialized);
            if (comptime supports_reorg) {
                if (self.mode == .follow) {
                    self.sync_ctl.on_outcome(&host.catalog, out) catch |err| {
                        self.exchange.reject_candidate_block();
                        self.sync_closed();
                        return err;
                    };
                }
            }
            assert(self.discards.len <= link_mux.max_discard_streams);
        }

        fn handle_candidate_block(
            self: *Self,
            host: *Host,
            event: v2_exchange.Event,
            cand: *const v2_exchange.CandidateBlock,
            now_seconds: u64,
        ) Error!void {
            assert(self.phase != .uninitialized);
            if (comptime supports_reorg) {
                if (self.mode == .follow and self.sync_ctl.draining_blocks) {
                    self.sync_ctl.drain_block(&host.catalog, cand) catch |err| {
                        self.exchange.reject_candidate_block();
                        self.sync_closed();
                        return err;
                    };
                    self.progress.blocks_drained +|= 1;
                    return;
                }
                if (self.mode == .follow and self.sync_ctl.in_download()) {
                    const res = self.sync_ctl.on_candidate_block(
                        Host,
                        host,
                        &self.exchange,
                        cand,
                        now_seconds,
                        if (supports_relay) self.relay_ctl.owner else null,
                    ) catch |err| {
                        self.sync_closed();
                        return err;
                    };
                    self.progress.blocks_accepted +|= 1;
                    self.progress.removed +|= res.removed;
                    if (res.reorg_committed) self.progress.reorgs_committed +|= 1;
                    self.progress.local_height = host_height(host);
                    self.last_advertised_height = self.progress.local_height;
                    return;
                }
            }
            const out = self.exchange.apply_host_event(
                Host,
                host,
                event,
                now_seconds,
            ) catch |err| {
                self.sync_closed();
                return err;
            };
            if (out == .block_accepted) {
                self.progress.blocks_accepted +|= 1;
                self.progress.local_height = host_height(host);
                self.last_advertised_height = self.progress.local_height;
            }
        }

        fn drain_outbound(
            self: *Self,
            host: *const Host,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
        ) Error!void {
            const pending = &self.pending_tx;
            for (0..max_outbound_actions_per_pump) |_| {
                if (pending.active) break;
                const holder = HostSource(Host).init(host);
                const act = (self.exchange.poll_action(
                    holder.source(),
                    &self.tx_buf,
                ) catch |err| {
                    self.sync_closed();
                    return err;
                }) orelse break;
                switch (act) {
                    .close_connection => |ca| {
                        self.close_info = ca;
                        self.phase = .closed;
                        return error.Closed;
                    },
                    .reset_stream => |rs| {
                        self.discards.add(rs.stream_id);
                        link_mux.abort_mux_stream(mux, rs.stream_id, rs.error_code);
                    },
                    .open_stream => |op| {
                        self.progress.streams_opened_local +|= 1;
                        pending.arm(op.role, op.stream_id, op.bytes.len, op.fin, true);
                        try self.flush_pending(mux, now_ms);
                    },
                    .send_bytes => |sb| {
                        self.count_served_frame(sb.role, sb.bytes);
                        pending.arm(sb.role, sb.stream_id, sb.bytes.len, sb.fin, false);
                        try self.flush_pending(mux, now_ms);
                    },
                }
            }
            assert(pending.pos <= pending.len);
            assert(self.discards.len <= link_mux.max_discard_streams);
        }

        fn count_served_frame(self: *Self, role: v2_exchange.StreamRole, bytes: []const u8) void {
            assert(bytes.len <= link_mux.max_tx_bytes);
            if (bytes.len < v2.frame_header_bytes) return;
            const msg_type = std.mem.readInt(u16, bytes[0..2], .little);
            if (role == .header_sync and msg_type == v2.header_sync.msg_headers and
                bytes.len >= v2.frame_header_bytes + v2.header_sync.headers_fixed_bytes)
            {
                const cnt_off = v2.frame_header_bytes + 76;
                const count = std.mem.readInt(u32, bytes[cnt_off .. cnt_off + 4], .little);
                self.progress.headers_served +|= count;
            } else if (role == .block_sync and msg_type == v2.block_sync.msg_block) {
                self.progress.blocks_served +|= 1;
            }
            assert(self.discards.len <= link_mux.max_discard_streams);
        }

        fn start_services(
            self: *Self,
            role: quic_streams.Role,
            now_ms: u64,
            now_seconds: u64,
        ) Error!void {
            assert(self.exchange.is_established());
            if (comptime !supports_relay) return;
            self.propagation.activate(&self.exchange, role, now_ms) catch {
                return self.propagation_fault();
            };
            self.discovery_ctl.activate(
                &self.exchange,
                role,
                now_ms,
                now_seconds,
            ) catch return self.discovery_fault();
            if (!self.relay_ctl.is_attached() or self.relay_ctl.initialized) return;
            const neg = self.exchange.negotiated() orelse return;
            const relay_role: v2_relay.Role = if (self.role == .initiator)
                .initiator
            else
                .responder;
            self.relay_ctl.maybe_init_after_handshake(relay_role, neg, now_ms) catch {
                self.close_from_relay();
                return error.Closed;
            };
            assert(self.relay_ctl.initialized);
        }

        fn pump_relay_sniffer(
            self: *Self,
            host: *Host,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
            now_seconds: u64,
        ) Error!void {
            if (comptime !supports_relay) return;
            if (self.is_closed()) return;
            if (!self.relay_ctl.is_attached() and
                !self.discovery_ctl.active and !self.propagation.active) return;
            const timeout_ms = self.exchange.ctrl.config.prelude_timeout_ms;
            for (0..link_relay.max_sniff_streams) |_| {
                if (self.is_closed()) return;
                const out = try self.relay_ctl.sniffer.poll_one(
                    mux,
                    now_ms,
                    timeout_ms,
                    &self.progress.bytes_read,
                );
                switch (out) {
                    .none => break,
                    .relay_handoff => |handoff| {
                        if (!self.relay_ctl.needs_sniffing()) {
                            self.discards.add(handoff.stream_id);
                            link_mux.abort_mux_stream(
                                mux,
                                handoff.stream_id,
                                v2_exchange.control.close_bad_prelude,
                            );
                            self.progress.streams_rejected +|= 1;
                            continue;
                        }
                        const ad = self.relay_ctl.adapter.?;
                        ad.accept_handoff(handoff, now_ms) catch {
                            self.discards.add(handoff.stream_id);
                            link_mux.abort_mux_stream(
                                mux,
                                handoff.stream_id,
                                v2_exchange.control.close_resource,
                            );
                            self.progress.streams_rejected +|= 1;
                        };
                    },
                    .exchange_stream => |es| {
                        try self.forward_sniffed_exchange(host, mux, &es, now_ms, now_seconds);
                    },
                    .prelude_timeout => {
                        self.close_info = .{
                            .error_code = v2_exchange.control.close_bad_prelude,
                            .reason = .prelude_timeout,
                        };
                        self.phase = .closed;
                        self.pending_tx.clear();
                        return error.PreludeTimeout;
                    },
                }
            }
            assert(self.relay_ctl.sniffer.active_count <= link_relay.max_sniff_streams);
        }

        fn forward_sniffed_exchange(
            self: *Self,
            host: *Host,
            mux: *quic_streams.StreamMux,
            es: *const link_relay.ExchangeStream,
            now_ms: u64,
            now_seconds: u64,
        ) Error!void {
            assert(es.len <= link_relay.sniff_bytes);
            if (self.propagation.accept(
                es.stream_id,
                es.bytes[0..es.len],
                es.fin,
                now_ms,
            ) catch return self.propagation_fault()) return;
            const handled = self.discovery_ctl.accept(
                es.stream_id,
                es.bytes[0..es.len],
                es.fin,
                now_ms,
            ) catch return self.discovery_fault();
            if (handled) return;
            self.exchange.on_stream_opened(es.stream_id, now_ms) catch |err| switch (err) {
                error.PendingStreamsFull => {
                    self.discards.add(es.stream_id);
                    link_mux.abort_mux_stream(
                        mux,
                        es.stream_id,
                        v2_exchange.control.close_resource,
                    );
                    self.progress.streams_rejected +|= 1;
                    return;
                },
                else => {
                    self.sync_closed();
                    return err;
                },
            };
            try self.feed_chunk(
                host,
                mux,
                es.stream_id,
                es.bytes[0..es.len],
                es.fin,
                now_ms,
                now_seconds,
            );
            assert(self.discards.len <= link_mux.max_discard_streams);
        }

        fn pump_relay(
            self: *Self,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
            now_seconds: u64,
        ) Error!void {
            if (comptime !supports_relay) return;
            if (!self.relay_ctl.negotiated or self.is_closed()) return;
            const svc = self.relay_ctl.owner.?;
            const ad = self.relay_ctl.adapter.?;
            const can_open = self.can_open_relay_streams();
            ad.pump(svc, mux, now_ms, now_seconds, can_open) catch |err| {
                if (err == error.RecoveryRequired) return error.RecoveryRequired;
                if (err == error.RoleMismatch) return error.RoleMismatch;
                self.close_from_relay();
                return error.Closed;
            };
            if (ad.is_closed()) {
                self.close_from_relay();
                return error.Closed;
            }
            assert(self.discards.len <= link_mux.max_discard_streams);
            assert(!ad.is_closed());
        }

        fn claimed_tip(self: *const Self) bool {
            const session = self.propagation.session() orelse return false;
            assert(supports_relay);
            assert(session.stats.negotiated);
            // After a stall, ordinary sync may race the coded delivery. Both
            // paths publish through the single owner and observe tip changes.
            return session.shared.claim != null and session.shared.route.round == 0;
        }

        fn pump_propagation(
            self: *Self,
            host: *Host,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
            seconds: u64,
        ) Error!void {
            if (comptime !supports_relay or !supports_reorg) return;
            const s = self.propagation.session() orelse return;
            if (!self.can_open_relay_streams()) return;
            const owner = self.relay_ctl.owner.?;
            assert(owner.host == host);
            const before = host.catalog.height;
            const allow = !host.has_live_fork() and !self.sync_ctl.in_download();
            const now: u32 = @intCast(@min(seconds, std.math.maxInt(u32)));
            s.pump(owner, mux, now_ms, now, allow) catch |err| {
                if (err == error.RecoveryRequired) return error.RecoveryRequired;
                return self.propagation_fault();
            };
            if (host.catalog.height != before) {
                try self.sync_ctl.sync_host(host);
            }
            assert(s.stats.negotiated);
        }

        fn propagation_fault(self: *Self) error{Closed} {
            assert(self.propagation.storage != null);
            self.propagation.close();
            self.close_info = .{
                .error_code = v2_exchange.control.close_bad_prelude,
                .reason = .stream_protocol_fault,
            };
            self.phase = .closed;
            self.pending_tx.clear();
            assert(self.is_closed());
            return error.Closed;
        }

        fn pump_discovery(
            self: *Self,
            host: *Host,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
            now_seconds: u64,
        ) Error!void {
            if (comptime !supports_relay) return;
            const s = self.discovery_ctl.session() orelse return;
            if (!self.can_open_relay_streams()) return;
            assert(self.exchange.is_established());
            s.set_local_summaries(discovery.summaries(&self.exchange, &host.catalog));
            s.pump(mux, now_ms, now_seconds) catch return self.discovery_fault();
            assert(self.discovery_ctl.active);
        }

        fn discovery_fault(self: *Self) error{Closed} {
            assert(self.discovery_ctl.directory != null);
            self.discovery_ctl.close();
            self.close_info = .{
                .error_code = v2_exchange.control.close_bad_prelude,
                .reason = .stream_protocol_fault,
            };
            self.phase = .closed;
            self.pending_tx.clear();
            assert(self.is_closed());
            return error.Closed;
        }

        fn close_from_relay(self: *Self) void {
            if (comptime !supports_relay) return;
            const ad = self.relay_ctl.adapter;
            const ca = if (ad) |a| a.close_action() else null;
            self.close_info = link_relay.map_relay_close(ca);
            self.phase = .closed;
            self.pending_tx.clear();
            assert(self.close_info != null);
            assert(self.is_closed());
        }

        fn sync_closed(self: *Self) void {
            assert(self.discards.len <= link_mux.max_discard_streams);
            self.phase = .closed;
            self.close_info = self.exchange.close_action orelse .{
                .error_code = v2_exchange.control.close_neutral,
                .reason = .stream_protocol_fault,
            };
            self.pending_tx.clear();
            assert(self.close_info != null);
        }

        fn refresh_progress(self: *Self, host: *const Host) void {
            assert(self.discards.len <= link_mux.max_discard_streams);
            self.progress.phase = self.phase;
            self.progress.local_height = host_height(host);
            if (comptime supports_reorg) {
                if (self.mode == .follow) {
                    self.progress.tracked_header_height = self.sync_ctl.tracked_height();
                    return;
                }
            }
            if (self.exchange.headers) |*hs| {
                self.progress.tracked_header_height = hs.highest_tracked_height();
            }
            assert(self.progress.phase == self.phase);
        }
    };
}

fn host_height(host: anytype) u32 {
    const H = std.meta.Child(@TypeOf(host));
    const h: u32 = if (@hasDecl(H, "chain_height")) host.chain_height() else host.catalog.height;
    assert(h <= v2.codec.height_max);
    assert(h == h);
    return h;
}

fn HostSource(comptime Host: type) type {
    return struct {
        const Holder = @This();
        custom: ?v2_exchange.ChainSource = null,
        cat: v2_exchange.CatalogSource = undefined,

        fn init(host: *const Host) Holder {
            assert(!host.stopped);
            if (@hasDecl(Host, "chain_source")) {
                const cs = host.chain_source();
                assert(cs.tip().low_height <= cs.tip().high_height);
                return .{ .custom = cs };
            }
            const adapter = v2_exchange.CatalogSource.init(&host.catalog, host.head.chain.work);
            assert(adapter.cat.height < adapter.cat.entries.len);
            return .{ .cat = adapter };
        }

        fn source(self: *const Holder) v2_exchange.ChainSource {
            if (self.custom) |cs| {
                assert(cs.tip().low_height <= cs.tip().high_height);
                return cs;
            }
            const cs = self.cat.as_source();
            assert(cs.tip().low_height == 0);
            return cs;
        }
    };
}

// ============================================================================
// Deterministic tests over in-memory QUIC StreamMux wire frames (no UDP/OS IO):
// - Both client/server and lower/higher NodeId combinations with node.Trial
// - Split QUIC packets + small send buffers exercising real backpressure
// - Stock-peer optional/unknown bidi & unidirectional stream rejection
// - Real Mainnet NU7 activation blocks & txs via src/audit/reference.zig + nu7.zref
// - Link(node.Production) page_allocator startup instantiation check
// - Negative faults: bad ALPN, role mismatch, tampered block, timeouts, reset
// ============================================================================

const testing = std.testing;
const block = @import("../../../consensus/root.zig").block;
const journal = @import("../../../storage/root.zig").journal;
const node = @import("../../../node/root.zig").host;
const quic_wire_frame = @import("../../../quic/root.zig").frame;
const reference = @import("../../../testing/root.zig").reference;

const reg1 = @embedFile("../../../testdata/regtest/regtest-1.bin");
const reg2 = @embedFile("../../../testdata/regtest/regtest-2.bin");
const reg3 = @embedFile("../../../testdata/regtest/regtest-3.bin");
const test_journal_id = [_]u8{0x5a} ** 16;
const test_wall_time: u64 = 1_800_000_000;

test {
    testing.refAllDecls(link_mux);
    testing.refAllDecls(link_relay);
    testing.refAllDecls(link_sync);
    _ = @import("reorg_test.zig");
    _ = @import("relay_test.zig");
}

fn TestMuxPeer(comptime slots: u32, comptime buf_bytes: u32) type {
    return struct {
        const Peer = @This();
        stream_slots: [slots]quic_streams.StreamSlot = undefined,
        recv_bytes: [slots * buf_bytes]u8 = undefined,
        recv_ranges: [slots * 16]quic_streams.RecvRange = undefined,
        send_bytes: [slots * buf_bytes]u8 = undefined,
        send_ranges: [slots * 16]quic_streams.ByteRange = undefined,
        in_flight: [512]quic_streams.InFlightFrame = undefined,
        mux: quic_streams.StreamMux = undefined,
        next_pn: u64 = 1,

        fn init(self: *Peer, role: quic_streams.Role, max_streams: u64) !void {
            self.mux = try quic_streams.StreamMux.init(.{
                .streams = &self.stream_slots,
                .recv_bytes = &self.recv_bytes,
                .recv_ranges = &self.recv_ranges,
                .send_bytes = &self.send_bytes,
                .send_ranges = &self.send_ranges,
                .in_flight = &self.in_flight,
            }, .{
                .role = role,
                .recv_buf_per_stream = buf_bytes,
                .recv_ranges_per_stream = 16,
                .send_buf_per_stream = buf_bytes,
                .send_ranges_per_stream = 16,
                .local_initial_max_data = 16 * 1024 * 1024,
                .local_initial_max_stream_data_bidi_local = buf_bytes,
                .local_initial_max_stream_data_bidi_remote = buf_bytes,
                .local_initial_max_stream_data_uni = buf_bytes,
                .local_initial_max_streams_bidi = max_streams,
                .local_initial_max_streams_uni = max_streams,
                .peer_initial_max_data = 16 * 1024 * 1024,
                .peer_initial_max_stream_data_bidi_local = buf_bytes,
                .peer_initial_max_stream_data_bidi_remote = buf_bytes,
                .peer_initial_max_stream_data_uni = buf_bytes,
                .peer_initial_max_streams_bidi = max_streams,
                .peer_initial_max_streams_uni = max_streams,
            });
            self.next_pn = 1;
        }

        fn flush_packets_to(self: *Peer, dst: *Peer, pkt_budget: usize) !u32 {
            var pkt: [1400]u8 = undefined;
            const cap = @min(pkt_budget, pkt.len);
            var sent: u32 = 0;
            for (0..32) |_| {
                var off: usize = 0;
                const pn = self.next_pn;
                while (off < cap) {
                    const em = (try self.mux.poll_frame(pn, pkt[off..cap])) orelse break;
                    off += em.bytes_written;
                }
                if (off == 0) break;
                self.next_pn += 1;
                var rx_off: usize = 0;
                while (rx_off < off) {
                    const dec = try quic_wire_frame.decode_frame(pkt[rx_off..off], .application);
                    try dst.mux.on_frame(dec.frame);
                    rx_off += dec.consumed;
                }
                self.mux.on_packet_acked(pn);
                sent += 1;
            }
            return sent;
        }
    };
}

fn open_trial_host(
    host: *node.Trial,
    mem: *node.Trial.Memory,
    disk: *journal.FaultStore,
    seed_blocks: u32,
) !void {
    try host.open(mem, disk, .regtest, test_journal_id, test_wall_time);
    const blocks = [_][]const u8{ reg1, reg2, reg3 };
    for (0..seed_blocks) |i| _ = try host.accept(blocks[i], test_wall_time);
}

fn run_trial_pair(
    comptime mux_buf: u32,
    pkt_budget: usize,
    init_is_follower: bool,
    init_lower_id: bool,
    follow_target: ?u32,
) !struct { init_stats: Stats, resp_stats: Stats, follower_height: u32 } {
    const mem_a = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_a);
    const mem_b = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_b);
    var bufs_d: [4][32768]u8 = undefined;
    var d_a = journal.FaultStore.init(&bufs_d[0], &bufs_d[1]);
    var d_b = journal.FaultStore.init(&bufs_d[2], &bufs_d[3]);
    var host_init: node.Trial = undefined;
    var host_resp: node.Trial = undefined;
    try open_trial_host(&host_init, mem_a, &d_a, if (init_is_follower) 0 else 3);
    try open_trial_host(&host_resp, mem_b, &d_b, if (init_is_follower) 3 else 0);

    const id_init = if (init_lower_id) [_]u8{0x11} ** 32 else [_]u8{0x22} ** 32;
    const id_resp = if (init_lower_id) [_]u8{0x22} ** 32 else [_]u8{0x11} ** 32;
    const link_init = try test_pages.create(Link(node.Trial));
    defer test_pages.destroy(link_init);
    const link_resp = try test_pages.create(Link(node.Trial));
    defer test_pages.destroy(link_resp);
    try link_init.init(&host_init, .{
        .role = .initiator,
        .mode = if (init_is_follower) .{ .follow = follow_target } else .serve,
        .local_node_id = id_init,
        .remote_node_id = id_resp,
        .local_nonce = [_]u8{0xa1} ** 32,
    }, 100);
    try link_resp.init(&host_resp, .{
        .role = .responder,
        .mode = if (init_is_follower) .serve else .{ .follow = follow_target },
        .local_node_id = id_resp,
        .remote_node_id = id_init,
        .local_nonce = [_]u8{0xb2} ** 32,
    }, 100);

    const Peer = TestMuxPeer(8, mux_buf);
    const mux_init = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(mux_init);
    const mux_resp = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(mux_resp);
    try mux_init.init(.client, 8);
    try mux_resp.init(.server, 8);

    const follower = if (init_is_follower) link_init else link_resp;
    for (0..80) |step| {
        const now_ms: u64 = 110 + step * 5;
        try link_init.pump(&host_init, &mux_init.mux, now_ms, test_wall_time);
        const p1 = try mux_init.flush_packets_to(mux_resp, pkt_budget);
        try link_resp.pump(&host_resp, &mux_resp.mux, now_ms, test_wall_time);
        const p2 = try mux_resp.flush_packets_to(mux_init, pkt_budget);
        if (follower.complete() and p1 == 0 and p2 == 0) break;
    }
    try testing.expect(follower.complete());
    const f_host = if (init_is_follower) &host_init else &host_resp;
    return .{
        .init_stats = link_init.stats(),
        .resp_stats = link_resp.stats(),
        .follower_height = f_host.catalog.height,
    };
}

test "Link(node.Trial) syncs regtest over split StreamMux packets for both role/ID polarities" {
    // Case 1: Initiator follows Responder; Responder has lower NodeId (opens Stream 6);
    // tiny 512-byte StreamMux send buffer + 200-byte packets force multi-pump backpressure.
    const r1 = try run_trial_pair(512, 200, true, false, 3);
    try testing.expectEqual(@as(u32, 3), r1.follower_height);
    try testing.expectEqual(@as(u32, 3), r1.init_stats.blocks_accepted);
    try testing.expectEqual(@as(u32, 3), r1.resp_stats.blocks_served);
    try testing.expect(r1.resp_stats.tx_backpressure_events > 0);

    // Case 2: Responder follows Initiator up to exact target height 2 (< server tip 3);
    // Initiator has lower NodeId (opens both Stream 5 and Stream 6).
    const r2 = try run_trial_pair(4096, 400, false, true, 2);
    try testing.expectEqual(@as(u32, 2), r2.follower_height);
    try testing.expectEqual(@as(u32, 2), r2.resp_stats.blocks_accepted);
    try testing.expectEqual(@as(u32, 2), r2.init_stats.blocks_served);
}

fn inject_optional_stock_streams(mux: *quic_streams.StreamMux) !void {
    const opt_bidi = try mux.open_stream(.bidi);
    var pbuf: [32]u8 = undefined;
    const disc_p = try v2.encode_stream_prelude(&pbuf, &.{
        .stream_kind = 4,
        .stream_version = 1,
        .request_id = null,
        .max_frame_bytes = 4096,
    });
    _ = try mux.write_stream(opt_bidi, disc_p);
    const opt_uni = try mux.open_stream(.uni);
    _ = try mux.write_stream(opt_uni, "optional-uni-noise");
    try mux.finish_stream(opt_uni);
}

test "Link safely rejects optional stock-peer bidi & uni streams without hanging sync" {
    const mem_a = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_a);
    const mem_b = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_b);
    var bufs_disk: [4][32768]u8 = undefined;
    var d_a = journal.FaultStore.init(&bufs_disk[0], &bufs_disk[1]);
    var d_b = journal.FaultStore.init(&bufs_disk[2], &bufs_disk[3]);
    var cli_host: node.Trial = undefined;
    var srv_host: node.Trial = undefined;
    try open_trial_host(&cli_host, mem_a, &d_a, 0);
    try open_trial_host(&srv_host, mem_b, &d_b, 1);

    const cli_link = try test_pages.create(Link(node.Trial));
    defer test_pages.destroy(cli_link);
    const srv_link = try test_pages.create(Link(node.Trial));
    defer test_pages.destroy(srv_link);
    try cli_link.init(&cli_host, .{
        .role = .initiator,
        .mode = .{ .follow = 1 },
        .local_node_id = [_]u8{0x01} ** 32,
        .remote_node_id = [_]u8{0x02} ** 32,
        .local_nonce = [_]u8{0x11} ** 32,
    }, 10);
    try srv_link.init(&srv_host, .{
        .role = .responder,
        .mode = .serve,
        .local_node_id = [_]u8{0x02} ** 32,
        .remote_node_id = [_]u8{0x01} ** 32,
        .local_nonce = [_]u8{0x22} ** 32,
    }, 10);

    const Peer = TestMuxPeer(12, 4096);
    const cli_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(cli_mux);
    const srv_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(srv_mux);
    try cli_mux.init(.client, 12);
    try srv_mux.init(.server, 12);

    var injected = false;
    for (0..50) |step| {
        const now_ms: u64 = 20 + step * 5;
        try cli_link.pump(&cli_host, &cli_mux.mux, now_ms, test_wall_time);
        _ = try cli_mux.flush_packets_to(srv_mux, 600);
        try srv_link.pump(&srv_host, &srv_mux.mux, now_ms, test_wall_time);
        if (!injected and srv_link.is_established()) {
            try inject_optional_stock_streams(&srv_mux.mux);
            injected = true;
        }
        _ = try srv_mux.flush_packets_to(cli_mux, 600);
        if (cli_link.complete()) break;
    }
    try testing.expect(injected);
    try testing.expect(cli_link.complete());
    try testing.expectEqual(@as(u32, 1), cli_host.catalog.height);
    try testing.expect(cli_link.stats().streams_rejected >= 1);
}

const Nu7Host = struct {
    network: rules.Network = .mainnet,
    stopped: bool = false,
    records: []const reference.Record,
    count: usize,
    checker: reference.Check = .{},
    accepted_txs: u32 = 0,

    pub fn chain_height(self: *const Nu7Host) u32 {
        return self.records[self.count - 1].height;
    }

    pub fn chain_source(self: *const Nu7Host) v2_exchange.ChainSource {
        return .{ .ctx = @ptrCast(self), .vtable = &vtable };
    }

    pub fn accept(self: *Nu7Host, raw: []const u8, now: u64) reference.Error!void {
        _ = now;
        const next_idx = self.count;
        if (next_idx >= self.records.len) return error.WrongPosition;
        const expected = self.records[next_idx];
        if (!std.mem.eql(u8, raw, expected.bytes)) return error.WrongId;
        const parsed = try block.Parsed.parse(raw, .mainnet);
        const report = try parsed.inspect(.{ .network = .mainnet, .height = expected.height });
        if (!std.mem.eql(u8, &expected.hash, &parsed.header.hash)) return error.WrongId;
        if (!std.mem.eql(u8, &expected.auth, &report.auth_root)) return error.WrongAuthorization;
        try report.check_commitment(&parsed.header, expected.history);
        self.count += 1;
        self.accepted_txs += parsed.count;
    }

    const vtable = v2_exchange.ChainSource.VTable{
        .tip = tip_fn,
        .height_of = height_of_fn,
        .header_at = header_at_fn,
        .block_at = block_at_fn,
        .fill_locator = fill_locator_fn,
    };

    fn from_ctx(ctx: *const anyopaque) *const Nu7Host {
        return @ptrCast(@alignCast(ctx));
    }

    fn tip_fn(ctx: *const anyopaque) v2_exchange.ChainTip {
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
        for (0..n) |i| out[i] = s.records[s.count - 1 - i].hash;
        return @intCast(n);
    }
};

test "Link(Nu7Host) syncs real Mainnet NU7 activation blocks over StreamMux with backpressure" {
    const zref = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(zref);

    var reader = try reference.Reader.init(zref);
    var records: [6]reference.Record = undefined;
    var captured: usize = 0;
    while (captured < records.len) {
        const rec = try reader.next();
        if (rec.height >= reference.activation - 1) {
            records[captured] = rec;
            captured += 1;
        }
    }

    var cli_host = Nu7Host{ .records = &records, .count = 1 };
    var srv_host = Nu7Host{ .records = &records, .count = 6 };
    const cli_link = try test_pages.create(Link(Nu7Host));
    defer test_pages.destroy(cli_link);
    const srv_link = try test_pages.create(Link(Nu7Host));
    defer test_pages.destroy(srv_link);

    const target_h = records[5].height;
    try cli_link.init(&cli_host, .{
        .role = .initiator,
        .mode = .{ .follow = target_h },
        .local_node_id = [_]u8{0x10} ** 32,
        .remote_node_id = [_]u8{0x20} ** 32,
        .local_nonce = [_]u8{0xc1} ** 32,
    }, 1000);
    try srv_link.init(&srv_host, .{
        .role = .responder,
        .mode = .serve,
        .local_node_id = [_]u8{0x20} ** 32,
        .remote_node_id = [_]u8{0x10} ** 32,
        .local_nonce = [_]u8{0xd2} ** 32,
    }, 1000);

    // 16 KiB StreamMux stream buffers vs large NU7 blocks exercise real chunked backpressure.
    const Peer = TestMuxPeer(8, 16 * 1024);
    const cli_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(cli_mux);
    const srv_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(srv_mux);
    try cli_mux.init(.client, 8);
    try srv_mux.init(.server, 8);

    for (0..300) |step| {
        const now_ms: u64 = 1010 + step * 5;
        try cli_link.pump(&cli_host, &cli_mux.mux, now_ms, test_wall_time);
        _ = try cli_mux.flush_packets_to(srv_mux, 1200);
        try srv_link.pump(&srv_host, &srv_mux.mux, now_ms, test_wall_time);
        _ = try srv_mux.flush_packets_to(cli_mux, 1200);
        if (cli_link.complete()) break;
    }
    try testing.expect(cli_link.complete());
    try testing.expectEqual(@as(usize, 6), cli_host.count);
    try testing.expectEqual(@as(u32, 5), cli_link.stats().blocks_accepted);
    try testing.expect(cli_host.accepted_txs >= 5);
}

test "Link negative checks: bad ALPN, role mismatch, tampered block via StreamMux, timeout" {
    // Verify Link(node.Production) compiles & startup page_allocator layout is bounded.
    comptime assert(@sizeOf(Link(node.Production)) < 8 * 1024 * 1024);

    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    var v: [32768]u8 = undefined;
    var s: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&v, &s);
    var host: node.Trial = undefined;
    try host.open(mem, &disk, .regtest, test_journal_id, test_wall_time);

    const link = try test_pages.create(Link(node.Trial));
    defer test_pages.destroy(link);

    // Unsupported ALPN fails closed in init.
    try testing.expectError(error.IncompatibleProtocol, link.init(&host, .{
        .role = .initiator,
        .mode = .serve,
        .local_node_id = [_]u8{0x01} ** 32,
        .remote_node_id = [_]u8{0x02} ** 32,
        .local_nonce = [_]u8{0xaa} ** 32,
        .alpn = "p2p-v2/4",
    }, 100));

    // Role mismatch (initiator link with server StreamMux) fails closed in pump.
    try link.init(&host, .{
        .role = .initiator,
        .mode = .serve,
        .local_node_id = [_]u8{0x01} ** 32,
        .remote_node_id = [_]u8{0x02} ** 32,
        .local_nonce = [_]u8{0xaa} ** 32,
    }, 100);
    const Peer = TestMuxPeer(6, 4096);
    const wrong_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(wrong_mux);
    try wrong_mux.init(.server, 6);
    try testing.expectError(
        error.RoleMismatch,
        link.pump(&host, &wrong_mux.mux, 110, test_wall_time),
    );

    // Control handshake timeout populates close_action and transitions to closed.
    const ok_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(ok_mux);
    try ok_mux.init(.client, 6);
    const t_exp = 100 + v2_exchange.control.default_control_timeout_ms;
    try testing.expectError(
        error.ControlTimeout,
        link.pump(&host, &ok_mux.mux, t_exp, test_wall_time),
    );
    try testing.expect(link.is_closed());
    try testing.expectEqual(CloseReason.control_timeout, link.close_action().?.reason);
}

fn send_mock_ack(srv_mux: *quic_streams.StreamMux, remote_nonce: [32]u8) !void {
    var raw_ack: [108]u8 = undefined;
    var fbuf: [256]u8 = undefined;
    const ack_p = try v2.encode_control_ack(&raw_ack, &.{
        .peer_nonce = [_]u8{0x52} ** 32,
        .remote_peer_nonce = remote_nonce,
        .accepted_capabilities = v2_exchange.control.default_capabilities,
        .accepted_limits = default_limits,
    });
    const ack_f = try v2_exchange.control.encode_control_frame(&fbuf, ack_p, 1024);
    _ = try srv_mux.write_stream(0, ack_f);
    try srv_mux.finish_stream(0);
}

fn write_mock_block_status(srv_mux: *quic_streams.StreamMux, stream_id: u64) !void {
    var fbuf: [128]u8 = undefined;
    const st_f = try v2.block_sync.encode_frame(&fbuf, &.{ .status = .{
        .servable_low = 0,
        .servable_high = 1,
        .tip_hash = [_]u8{0x77} ** 32,
        .max_blocks_per_response = 4,
        .max_inflight_requests = 4,
        .max_response_bytes = 65536,
    } }, 4096);
    _ = try srv_mux.write_stream(stream_id, st_f);
}

test "Link rejects tampered block over StreamMux via node.Trial.accept and handles stream reset" {
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    var v: [32768]u8 = undefined;
    var s: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&v, &s);
    var host: node.Trial = undefined;
    try open_trial_host(&host, mem, &disk, 0);

    const cli_link = try test_pages.create(Link(node.Trial));
    defer test_pages.destroy(cli_link);
    try cli_link.init(&host, .{
        .role = .initiator,
        .mode = .{ .follow = 1 },
        .local_node_id = [_]u8{0x01} ** 32,
        .remote_node_id = [_]u8{0x02} ** 32,
        .local_nonce = [_]u8{0x51} ** 32,
    }, 100);

    const Peer = TestMuxPeer(8, 4096);
    const cli_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(cli_mux);
    const srv_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(srv_mux);
    try cli_mux.init(.client, 8);
    try srv_mux.init(.server, 8);

    try cli_link.pump(&host, &cli_mux.mux, 105, test_wall_time);
    _ = try cli_mux.flush_packets_to(srv_mux, 1200);
    try send_mock_ack(&srv_mux.mux, [_]u8{0x51} ** 32);
    _ = try srv_mux.flush_packets_to(cli_mux, 1200);

    try cli_link.pump(&host, &cli_mux.mux, 110, test_wall_time);
    try testing.expect(cli_link.is_established());
    _ = try cli_mux.flush_packets_to(srv_mux, 1200);

    // Server resets Stream 5 cleanly -> client survives and stays established.
    try srv_mux.mux.reset_stream(4, v2_exchange.control.close_neutral);
    _ = try srv_mux.flush_packets_to(cli_mux, 1200);
    try cli_link.pump(&host, &cli_mux.mux, 115, test_wall_time);
    try testing.expect(cli_link.is_established());
    try testing.expect(cli_link.exchange.header_stream == null);

    // Server advertises Block Status on Stream 6 (id 8), sends tampered reg1 body -> rejected!
    try write_mock_block_status(&srv_mux.mux, 8);
    _ = try srv_mux.flush_packets_to(cli_mux, 1200);
    try cli_link.pump(&host, &cli_mux.mux, 120, test_wall_time);
    try cli_link.exchange.request_blocks(1, 1);
    try cli_link.pump(&host, &cli_mux.mux, 125, test_wall_time);
    _ = try cli_mux.flush_packets_to(srv_mux, 1200);

    var frame_buf: [4096]u8 = undefined;
    var bad_reg1 = reg1.*;
    bad_reg1[69] ^= 0x40;
    const blk_f = try v2.block_sync.encode_frame(&frame_buf, &.{ .block = &bad_reg1 }, 4096);
    _ = try srv_mux.mux.write_stream(8, blk_f);
    _ = try srv_mux.flush_packets_to(cli_mux, 1200);
    try testing.expectError(
        error.WrongCommitment,
        cli_link.pump(&host, &cli_mux.mux, 130, test_wall_time),
    );
    try testing.expect(cli_link.is_closed());
    try testing.expectEqual(CloseReason.candidate_rejected, cli_link.close_action().?.reason);
    try testing.expectEqual(@as(u32, 0), host.catalog.height);
}

const regtest_genesis = @embedFile("../../../testdata/regtest/regtest-0.bin");

const LongChainHost = struct {
    network: rules.Network = .regtest,
    stopped: bool = false,
    blocks: []const [200]u8,
    hashes: []const [32]u8,
    count: usize,

    pub fn chain_height(self: *const LongChainHost) u32 {
        return @intCast(self.count - 1);
    }

    pub fn chain_source(self: *const LongChainHost) v2_exchange.ChainSource {
        return .{ .ctx = @ptrCast(self), .vtable = &vtable };
    }

    pub fn accept(self: *LongChainHost, raw: []const u8, now: u64) block.Error!void {
        _ = now;
        if (self.count >= self.blocks.len) return error.WrongId;
        const expected = &self.blocks[self.count];
        if (!std.mem.eql(u8, raw, expected)) return error.WrongId;
        var r = try @import("../../../common/root.zig").codec.Reader.init(raw);
        const hdr = try block.Header.read(&r, .regtest);
        if (!std.mem.eql(u8, &hdr.parent, &self.hashes[self.count - 1])) return error.WrongParent;
        if (!std.mem.eql(u8, &hdr.hash, &self.hashes[self.count])) return error.WrongId;
        self.count += 1;
    }

    const vtable = v2_exchange.ChainSource.VTable{
        .tip = tip_fn,
        .height_of = height_of_fn,
        .header_at = header_at_fn,
        .block_at = block_at_fn,
        .fill_locator = fill_locator_fn,
    };

    fn from_ctx(ctx: *const anyopaque) *const LongChainHost {
        return @ptrCast(@alignCast(ctx));
    }

    fn tip_fn(ctx: *const anyopaque) v2_exchange.ChainTip {
        const s = from_ctx(ctx);
        return .{
            .low_height = 0,
            .high_height = @intCast(s.count - 1),
            .anchor_hash = s.hashes[0],
            .tip_hash = s.hashes[s.count - 1],
            .work = s.count,
        };
    }

    fn height_of_fn(ctx: *const anyopaque, hash: [32]u8) ?u32 {
        const s = from_ctx(ctx);
        var i: usize = s.count;
        while (i > 0) {
            i -= 1;
            if (std.mem.eql(u8, &s.hashes[i], &hash)) return @intCast(i);
        }
        return null;
    }

    fn header_at_fn(ctx: *const anyopaque, height: u32) ?[]const u8 {
        const s = from_ctx(ctx);
        if (height >= s.count) return null;
        return s.blocks[height][0..177];
    }

    fn block_at_fn(ctx: *const anyopaque, height: u32) ?[]const u8 {
        const s = from_ctx(ctx);
        if (height >= s.count) return null;
        return &s.blocks[height];
    }

    fn fill_locator_fn(ctx: *const anyopaque, out: *[13][32]u8) u8 {
        const s = from_ctx(ctx);
        var h: usize = s.count - 1;
        var step: usize = 1;
        var n: usize = 0;
        while (n < 12) : (n += 1) {
            out[n] = s.hashes[h];
            if (h == 0) return @intCast(n + 1);
            h -|= step;
            if (n >= 6) step *= 2;
        }
        out[12] = s.hashes[0];
        return 13;
    }
};

fn build_synth_regtest_chain(
    blocks: [][200]u8,
    hashes: [][32]u8,
) !void {
    const codec_chain = @import("../../../common/root.zig").codec;
    @memset(&blocks[0], 0);
    @memcpy(blocks[0][0..177], regtest_genesis[0..177]);
    blocks[0][177] = 1;
    hashes[0] = codec_chain.sha256d(blocks[0][0..177]);

    for (1..blocks.len) |h| {
        blocks[h] = blocks[0];
        @memcpy(blocks[h][4..36], &hashes[h - 1]);
        std.mem.writeInt(u32, blocks[h][100..104], 1_500_000_000 + @as(u32, @intCast(h)), .little);
        std.mem.writeInt(u32, blocks[h][108..112], @intCast(h), .little);
        hashes[h] = codec_chain.sha256d(blocks[h][0..177]);
    }
}

fn run_long_sync_phase(
    cli_host: *LongChainHost,
    srv_host: *LongChainHost,
    target: ?u32,
) !Stats {
    const cli_link = try test_pages.create(Link(LongChainHost));
    defer test_pages.destroy(cli_link);
    const srv_link = try test_pages.create(Link(LongChainHost));
    defer test_pages.destroy(srv_link);
    try cli_link.init(cli_host, .{
        .role = .initiator,
        .mode = .{ .follow = target },
        .local_node_id = [_]u8{0x11} ** 32,
        .remote_node_id = [_]u8{0x22} ** 32,
        .local_nonce = [_]u8{0x71} ** 32,
    }, 1000);
    try srv_link.init(srv_host, .{
        .role = .responder,
        .mode = .serve,
        .local_node_id = [_]u8{0x22} ** 32,
        .remote_node_id = [_]u8{0x11} ** 32,
        .local_nonce = [_]u8{0x72} ** 32,
    }, 1000);

    const Peer = TestMuxPeer(8, 2048);
    const cli_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(cli_mux);
    const srv_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(srv_mux);
    try cli_mux.init(.client, 8);
    try srv_mux.init(.server, 8);

    for (0..4000) |step| {
        const now_ms: u64 = 1010 + step * 2;
        try cli_link.pump(cli_host, &cli_mux.mux, now_ms, test_wall_time);
        _ = try cli_mux.flush_packets_to(srv_mux, 600);
        try srv_link.pump(srv_host, &srv_mux.mux, now_ms, test_wall_time);
        _ = try srv_mux.flush_packets_to(cli_mux, 600);
        if (cli_link.complete()) break;
    }
    try testing.expect(cli_link.complete());
    try testing.expect(!cli_link.is_closed());
    try testing.expect(!srv_link.is_closed());
    return cli_link.stats();
}

test "regression: >321 chain with target 160 < advertised 340 then resume to 340 via backpressure" {
    const total_height: usize = 340;
    const blocks = try testing.allocator.alloc([200]u8, total_height + 1);
    defer testing.allocator.free(blocks);
    const hashes = try testing.allocator.alloc([32]u8, total_height + 1);
    defer testing.allocator.free(hashes);
    try build_synth_regtest_chain(blocks, hashes);

    var srv_host = LongChainHost{ .blocks = blocks, .hashes = hashes, .count = total_height + 1 };
    var cli_host = LongChainHost{ .blocks = blocks, .hashes = hashes, .count = 1 };

    // Phase 1: remote advertises 340 (> 321), follower targets 160 (< 340) over 64-slot ring.
    const st1 = try run_long_sync_phase(&cli_host, &srv_host, 160);
    try testing.expectEqual(@as(u32, 160), cli_host.chain_height());
    try testing.expectEqual(@as(u32, 160), st1.blocks_accepted);
    try testing.expectEqual(@as(u64, 160), st1.headers_received);

    // Phase 2: restart link from height 160 and follow full advertised tip 340 (target = null).
    const st2 = try run_long_sync_phase(&cli_host, &srv_host, null);
    try testing.expectEqual(@as(u32, 340), cli_host.chain_height());
    try testing.expectEqual(@as(u32, 180), st2.blocks_accepted);
    try testing.expectEqual(@as(u64, 180), st2.headers_received);
}
