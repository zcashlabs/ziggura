//! Pure QUIC `StreamMux` multiplexer adapter for Zakura P2P v2 (`p2p-v2/5`) transaction relay.
//!
//! Integrates `src/p2p/v2/relay/root.zig` into a shared `*quic_streams.StreamMux` alongside
//! `p2p/v2/link/root.zig`
//! and validates inbound candidate transactions through `service.Service(Host)` (`svc.submit`,
//! `svc.refresh`, `svc.pending.pool`, `svc.lookup`), tracking chain tip changes and forks.
//!
//! Isolation invariants:
//! - Strictly startup-only fixed memory (initialized in-place via `Adapter(Host).init`, zero
//!   runtime heap allocation, zero UDP/sockets, Debug x86_64 stack frames < 16 KiB).
//! - Never scans `mux.next_peer_bidi_seq` blindly or drains streams owned by `v2_link`: operates
//!   strictly on streams locally opened by `Adapter` (gated by `can_open_local`), delegated by
//!   `v2_link` (`accept_handoff`), or admitted by a router (`admit_peer_stream`).
//! - Exposes `owns_stream(stream_id)` so `v2_link` and `udp_hub` never steal or reset relay
//!   streams, and never bypasses `service.Service(Host).submit` validation on untrusted bodies.
//!
//! Provenance and licensing:
//! - Zakura `tx-relay` two-stream layout (kind 9 Data v1, kind 10 State v1), `InitiatorOnly`
//!   reopening, 21-byte multi-stream preludes, and close taxonomy: stock Zakura
//!   (`zakura-network/src/zakura/{tx_relay,handler/service_session}`, MIT / Apache-2.0).
//! - Shared QUIC `StreamMux` backpressure and `service.Service(Host)` integration: RFC 9000
//!   (IETF Simplified BSD) and local `src/p2p/v2/relay/root.zig`, `src/p2p/v2/link/root.zig`,
//!   `src/node/service.zig`.

const std = @import("std");
const assert = std.debug.assert;
const index = @import("../../../state/root.zig").index;
const node = @import("../../../node/root.zig").host;
const quic_streams = @import("../../../quic/root.zig").streams;
const service = @import("../../../node/root.zig").service;
const txpool = @import("../../../mempool/root.zig").pool;
const v2 = @import("../../../wire/root.zig").v2;
const v2_relay = @import("root.zig");

pub const mux_helpers = @import("link_mux.zig");
pub const relay_mod = v2_relay;

pub const Role = v2_relay.Role;
pub const Phase = v2_relay.Phase;
pub const CloseAction = v2_relay.CloseAction;
pub const CloseReason = v2_relay.CloseReason;
pub const CloseRow = v2_relay.CloseRow;
pub const StreamRole = v2_relay.StreamRole;
pub const StreamKindClass = mux_helpers.StreamKindClass;
pub const classify_stream_kind = mux_helpers.classify_stream_kind;

/// Bounded per-pump work caps ensuring deterministic bounded execution per `pump` call.
const max_read_chunks_per_stream: usize = 32;
const max_events_per_pump: usize = 64;
const max_outbound_actions_per_pump: usize = 64;
const rx_chunk_bytes: usize = 4096;
const sync_scratch_cap: usize = (txpool.Limits{}).max_txs;

comptime {
    assert(rx_chunk_bytes >= v2_relay.wire.session_prelude_bytes);
    assert(mux_helpers.max_tx_bytes == v2_relay.data_frame_cap);
    assert(v2_relay.cap_tx_relay == 1 << 11);
}

/// Peer-opened kind 9 or kind 10 stream handed off from `v2_link` after decoding its 13-byte
/// `StreamPrelude` (before reading/discarding the trailing 8-byte LE `wire_id`).
pub const Handoff = struct {
    stream_id: u64,
    prelude: v2.StreamPrelude,
    tail: []const u8,
    fin: bool,
};

/// Static configuration for one per-peer `Adapter(Host)`.
pub const Config = struct {
    role: Role,
    wire_id: u64 = 1,
    short_id_key: u64 = 0x5a41_4b55_5241_5458,
    local_serves: u16 = v2_relay.wire.max_serves,
    local_max_tx_bytes: u32 = v2_relay.wire.max_tx_bytes,
    negotiated_max_frame_bytes: u32 = v2_relay.data_frame_cap,
    negotiated_max_message_bytes: u32 = v2.handshake.local_max_message_bytes,
    stream_receive_window_bytes: u64 = v2_relay.wire.default_stream_receive_window_bytes,
    setup_timeout_ms: u64 = v2_relay.streams.default_setup_timeout_ms,
    auto_reopen: bool = true,
};

/// Cumulative diagnostics exposed by `Adapter(Host).stats()`.
pub const Stats = struct {
    enabled: bool = false,
    relay: v2_relay.Stats = .{},
    bytes_read: u64 = 0,
    bytes_written: u64 = 0,
    tx_backpressure_events: u32 = 0,
    streams_opened_local: u32 = 0,
    streams_accepted_remote: u32 = 0,
    txs_admitted: u32 = 0,
    txs_rejected_cached: u32 = 0,
    txs_rejected_uncached: u32 = 0,
    txs_already_known: u32 = 0,
    tip_changes: u32 = 0,
    pool_syncs: u32 = 0,
    reopens: u32 = 0,
};

/// Pure sans-I/O `StreamMux` adapter pairing `v2_relay.Relay` with `service.Service(Host)`.
pub fn Adapter(comptime Host: type) type {
    const Service = service.Service(Host);

    return struct {
        const Self = @This();

        pub const Error = v2_relay.Error ||
            mux_helpers.CollectorError ||
            quic_streams.Error ||
            error{
                NotEnabled,
                RecoveryRequired,
                RoleMismatch,
            };

        enabled: bool = false,
        config: Config = .{ .role = .initiator },
        next_wire_id: u64 = 2,
        has_stamp: bool = false,
        last_stamp: index.Stamp = .{ .generation = 0, .tip = [_]u8{0} ** 32 },
        last_changes: u64 = 0,
        last_pool_sequence: u64 = 0,
        last_pool_count: u32 = 0,
        pool_dirty: bool = true,
        close_info: ?CloseAction = null,
        progress: Stats = .{},

        waiting_tail_stream_id: ?u64 = null,
        waiting_tail_len: u16 = 0,
        waiting_tail_fin: bool = false,
        waiting_tail: [mux_helpers.max_prelude_tail_bytes]u8 = undefined,

        relay: v2_relay.Relay = undefined,
        pending_tx: mux_helpers.PendingTx = .{},
        collector: mux_helpers.PreludeCollector = undefined,
        discards: mux_helpers.DiscardSet = .{},

        // Large fixed startup buffers kept at top level so substruct accesses never copy them.
        tx_buf: [mux_helpers.max_tx_bytes]u8 = undefined,
        data_rx: [v2_relay.data_frame_cap]u8 = undefined,
        state_rx: [v2_relay.state_frame_cap]u8 = undefined,
        rx_chunk: [rx_chunk_bytes]u8 = undefined,
        sync_scratch: [sync_scratch_cap][32]u8 = undefined,

        /// Initializes `self` in-place at its startup address and starts the first relay session.
        pub fn init(self: *Self, config: Config, now_ms: u64) Error!void {
            self.enabled = false;
            self.config = config;
            self.next_wire_id = if (config.wire_id == std.math.maxInt(u64))
                1
            else
                config.wire_id + 1;
            self.has_stamp = false;
            self.last_stamp = .{ .generation = 0, .tip = [_]u8{0} ** 32 };
            self.last_changes = 0;
            self.last_pool_sequence = 0;
            self.last_pool_count = 0;
            self.pool_dirty = true;
            self.close_info = null;
            self.progress = .{};
            self.clear_waiting_tail();

            const pending = &self.pending_tx;
            const col = &self.collector;
            const disc = &self.discards;
            const r = &self.relay;
            pending.clear();
            col.clear();
            disc.clear();
            try r.init(.{
                .role = config.role,
                .wire_id = config.wire_id,
                .short_id_key = config.short_id_key,
                .local_serves = config.local_serves,
                .local_max_tx_bytes = config.local_max_tx_bytes,
                .negotiated_max_frame_bytes = config.negotiated_max_frame_bytes,
                .negotiated_max_message_bytes = config.negotiated_max_message_bytes,
                .stream_receive_window_bytes = config.stream_receive_window_bytes,
                .setup_timeout_ms = config.setup_timeout_ms,
                .track_have_flush = true,
            }, .{
                .data_rx = &self.data_rx,
                .state_rx = &self.state_rx,
            });
            try r.start(now_ms);
            self.enabled = true;
            self.progress.enabled = true;
            assert(self.enabled);
            assert(r.data_reader.buf.ptr == (&self.data_rx).ptr);
        }

        /// Initializes `self` only if `alpn` and `accepted_capabilities` negotiated `tx-relay`.
        /// Returns `false` (leaving adapter disabled) when the peer did not negotiate `1 << 11`.
        pub fn init_from_negotiated(
            self: *Self,
            role: Role,
            alpn: []const u8,
            accepted_capabilities: u64,
            limits: v2.ControlLimits,
            wire_id: u64,
            short_id_key: u64,
            now_ms: u64,
        ) Error!bool {
            if (!v2_relay.wire.alpn_supports_tx_relay(alpn) or
                !v2_relay.wire.capabilities_include_tx_relay(accepted_capabilities))
            {
                self.disable();
                assert(!self.enabled);
                return false;
            }
            try self.init(.{
                .role = role,
                .wire_id = wire_id,
                .short_id_key = short_id_key,
                .negotiated_max_frame_bytes = limits.max_frame_bytes,
                .negotiated_max_message_bytes = limits.max_message_bytes,
            }, now_ms);
            assert(self.enabled);
            return true;
        }

        /// Marks `self` disabled (e.g. peer did not negotiate `cap_tx_relay`).
        pub fn disable(self: *Self) void {
            self.enabled = false;
            self.close_info = null;
            self.progress = .{};
            self.clear_waiting_tail();
            const pending = &self.pending_tx;
            const col = &self.collector;
            const disc = &self.discards;
            pending.clear();
            col.clear();
            disc.clear();
            assert(!self.enabled);
            assert(col.active_count == 0);
        }

        /// Returns whether `stream_id` is owned, pending-prelude, staged, or draining in `self`.
        /// Guarantees `v2_link` and `v2_relay_link` never steal or close each other's streams.
        pub fn owns_stream(self: *const Self, stream_id: u64) bool {
            if (!self.enabled) return false;
            const r = &self.relay;
            const pending = &self.pending_tx;
            const col = &self.collector;
            const disc = &self.discards;
            if (r.data_stream_id == stream_id or r.state_stream_id == stream_id) return true;
            if (r.setup.pending) |p| {
                if (p.stream_id == stream_id) return true;
            }
            if (self.waiting_tail_stream_id == stream_id) return true;
            if (pending.active and !pending.needs_open and pending.stream_id == stream_id) {
                return true;
            }
            if (col.contains(stream_id) or disc.contains(stream_id)) return true;
            assert(col.active_count <= mux_helpers.max_pending_preludes);
            assert(disc.len <= mux_helpers.max_discard_streams);
            return false;
        }

        /// Accepts a peer-opened kind 9 or kind 10 stream delegated by `v2_link` after reading
        /// its 13-byte `StreamPrelude`.
        pub fn accept_handoff(self: *Self, handoff: Handoff, now_ms: u64) Error!void {
            if (!self.enabled) return error.NotEnabled;
            if (self.is_closed()) return error.Closed;
            if (classify_stream_kind(handoff.prelude.stream_kind) != .tx_relay) {
                return error.InvalidStreamKind;
            }
            const col = &self.collector;
            try col.add_handoff(
                handoff.stream_id,
                handoff.prelude,
                handoff.tail,
                handoff.fin,
                now_ms,
            );
            self.progress.streams_accepted_remote +|= 1;
            assert(self.owns_stream(handoff.stream_id));
            assert(col.active_count <= mux_helpers.max_pending_preludes);
        }

        /// Admits a raw peer-opened kind 9 or kind 10 stream before its 21-byte prelude is read.
        pub fn admit_peer_stream(self: *Self, stream_id: u64, now_ms: u64) Error!void {
            if (!self.enabled) return error.NotEnabled;
            if (self.is_closed()) return error.Closed;
            const col = &self.collector;
            try col.add_raw(stream_id, now_ms);
            self.progress.streams_accepted_remote +|= 1;
            assert(self.owns_stream(stream_id));
            assert(col.active_count <= mux_helpers.max_pending_preludes);
        }

        /// Queues one newly admitted mempool tx ID directly for outbound `Have` announcement.
        pub fn announce_tx(self: *Self, id: v2_relay.TxId) bool {
            if (!self.enabled) return false;
            const r = &self.relay;
            const queued = r.announce_tx(id);
            assert(self.enabled);
            assert(!queued or r.is_active());
            return queued;
        }

        /// Withdraws an advert for `id` when it leaves the local mempool.
        pub fn forget_tx(self: *Self, id: v2_relay.TxId) void {
            if (!self.enabled) return;
            const r = &self.relay;
            r.forget_tx(id);
            assert(self.enabled);
            assert(!r.announced.contains(id));
        }

        /// Explicitly notifies the relay of a tip/reorg change when driving `pump_context`.
        pub fn notify_tip_change(self: *Self) void {
            if (!self.enabled) return;
            const r = &self.relay;
            r.on_tip_change();
            self.pool_dirty = true;
            self.progress.tip_changes +|= 1;
            assert(r.rejected.len == 0);
            assert(self.pool_dirty);
        }

        /// Advances relay timers, `service.Service(Host)` refresh/tip sync, `StreamMux` I/O,
        /// real `svc.submit` candidate validation, and outbound flushing.
        pub fn pump(
            self: *Self,
            svc: *Service,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
            now_seconds: u64,
            can_open_local: bool,
        ) Error!void {
            if (!self.enabled) return;
            if (self.is_closed()) return error.Closed;
            if (svc.host.stopped) return error.RecoveryRequired;
            try self.check_mux_role(mux);

            svc.refresh() catch |err| {
                if (err == error.RecoveryRequired) return error.RecoveryRequired;
                return error.RecoveryRequired;
            };
            self.observe_service_tip(svc);
            const ctx = service_context(svc);
            const now_u32: u32 = @intCast(@min(now_seconds, std.math.maxInt(u32)));
            var validator = ServiceValidator{
                .svc = svc,
                .adapter = self,
                .now_seconds = now_u32,
            };
            try self.pump_context(ctx, mux, now_ms, can_open_local, &validator);
            self.observe_service_tip(svc);
            const col = &self.collector;
            assert(self.discards.len <= mux_helpers.max_discard_streams);
            assert(col.active_count <= mux_helpers.max_pending_preludes);
        }

        /// Lower-level `StreamMux` pump accepting an explicit `HostContext` and validator object
        /// (`fn validate(*V, CandidateTx) Error!v2_relay.Verdict`).
        pub fn pump_context(
            self: *Self,
            ctx: v2_relay.HostContext,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
            can_open_local: bool,
            validator: anytype,
        ) Error!void {
            if (!self.enabled) return;
            if (self.is_closed()) return error.Closed;
            try self.check_mux_role(mux);

            try self.tick_and_reopen(mux, now_ms, can_open_local);
            if (self.is_closed()) return;

            try self.flush_pending(mux, now_ms);
            const disc = &self.discards;
            disc.drain(mux, &self.rx_chunk);

            try self.pump_incoming_preludes(mux, now_ms);
            try self.check_stream_resets(mux, now_ms);
            try self.pump_active_reads(mux, now_ms);
            try self.drain_events(ctx, mux, now_ms, validator);
            if (self.is_closed()) return;

            try self.sync_pool_if_needed(ctx);
            try self.drain_outbound(ctx, mux, now_ms, can_open_local);
            if (!self.is_closed()) {
                try self.maybe_reopen(now_ms, can_open_local);
                if (!self.is_closed()) try self.drain_outbound(ctx, mux, now_ms, can_open_local);
            }
            assert(self.pending_tx.pos <= self.pending_tx.len);
            assert(self.discards.len <= mux_helpers.max_discard_streams);
        }

        /// Marks the adapter closed locally for clean shutdown.
        pub fn close_local(self: *Self) void {
            if (!self.enabled) return;
            const r = &self.relay;
            r.close_local();
            self.sync_closed();
            assert(self.is_closed());
            assert(!self.pending_tx.active);
        }

        pub fn phase(self: *const Self) Phase {
            if (!self.enabled) return .uninitialized;
            const r = &self.relay;
            const col = &self.collector;
            assert(r.phase != .uninitialized);
            assert(col.active_count <= mux_helpers.max_pending_preludes);
            return r.phase;
        }

        pub fn is_enabled(self: *const Self) bool {
            const relay = &self.relay;
            const col = &self.collector;
            assert(!self.enabled or relay.phase != .uninitialized);
            assert(col.active_count <= mux_helpers.max_pending_preludes);
            return self.enabled;
        }

        pub fn is_active(self: *const Self) bool {
            if (!self.enabled) return false;
            const r = &self.relay;
            assert(r.phase != .uninitialized);
            const active = r.is_active();
            assert(!active or self.close_info == null);
            return active;
        }

        pub fn is_closed(self: *const Self) bool {
            if (!self.enabled) return false;
            const r = &self.relay;
            assert(r.phase != .uninitialized);
            const closed = self.close_info != null or r.is_closed();
            assert(!closed or self.close_info != null or r.close_action() != null);
            return closed;
        }

        pub fn close_action(self: *const Self) ?CloseAction {
            if (!self.enabled) return null;
            const r = &self.relay;
            assert(r.phase != .uninitialized);
            const ca = self.close_info orelse r.close_action();
            assert(ca == null or self.is_closed());
            return ca;
        }

        /// Earliest upcoming monotonic millisecond deadline across relay timers and setup preludes.
        pub fn next_wake_ms(self: *const Self, now_ms: u64) ?u64 {
            if (!self.enabled or self.is_closed()) return null;
            const r = &self.relay;
            const col = &self.collector;
            assert(r.phase != .uninitialized);
            var earliest = r.next_wake_ms(now_ms);
            if (col.earliest_deadline_ms(self.config.setup_timeout_ms)) |d| {
                earliest = if (earliest) |cur| @min(cur, d) else d;
            }
            assert(col.active_count <= mux_helpers.max_pending_preludes);
            return earliest;
        }

        pub fn stats(self: *const Self) Stats {
            var out = self.progress;
            out.enabled = self.enabled;
            if (self.enabled) {
                const r = &self.relay;
                out.relay = r.stats();
            }
            assert(out.enabled == self.enabled);
            assert(self.discards.len <= mux_helpers.max_discard_streams);
            return out;
        }

        // --- Internal implementation helpers ---

        const ServiceValidator = struct {
            svc: *Service,
            adapter: *Self,
            now_seconds: u32,

            pub fn validate(
                self: *ServiceValidator,
                cand: v2_relay.CandidateTx,
            ) Error!v2_relay.Verdict {
                assert(cand.waiter != 0);
                assert(cand.raw.len > 0);
                const receipt = self.svc.submit(cand.raw, self.now_seconds) catch |err| {
                    return self.map_submit_error(err);
                };
                assert(v2_relay.TxId.from_digest_ids(receipt.ids).eql(cand.id));
                self.adapter.progress.txs_admitted +|= 1;
                return .admitted;
            }

            fn map_submit_error(
                self: *ServiceValidator,
                err: service.Error,
            ) Error!v2_relay.Verdict {
                assert(self.adapter.enabled);
                if (err == error.RecoveryRequired) return error.RecoveryRequired;
                const verdict: v2_relay.Verdict = switch (err) {
                    error.AlreadyConfirmed, error.AlreadyPresent => blk: {
                        self.adapter.progress.txs_already_known +|= 1;
                        break :blk .already_present;
                    },
                    error.QueryIndexUnavailable,
                    error.TxCapacity,
                    error.ByteCapacity,
                    error.ConflictCapacity,
                    error.EdgeCapacity,
                    error.ConcurrentMutation,
                    error.StaleParent,
                    error.NextHeightOverflow,
                    error.SequenceExhausted,
                    => .no_room,
                    error.MissingCoin,
                    error.ImmatureCoinbase,
                    error.InputConflict,
                    error.NullifierConflict,
                    error.InsufficientRelayFee,
                    error.Expiry,
                    error.Expired,
                    => blk: {
                        self.adapter.progress.txs_rejected_uncached +|= 1;
                        break :blk .rejected_uncached;
                    },
                    else => blk: {
                        self.adapter.progress.txs_rejected_cached +|= 1;
                        break :blk .rejected_cached;
                    },
                };
                assert(verdict != .admitted);
                return verdict;
            }
        };

        fn service_context(svc: *const Service) v2_relay.HostContext {
            assert(!svc.host.stopped);
            const ctx = v2_relay.HostContext{
                .pool = &svc.pending.pool,
                .tx_index = if (svc.indexed) &svc.lookup else null,
            };
            assert(ctx.pool.count <= ctx.pool.slots.len);
            return ctx;
        }

        fn check_mux_role(self: *const Self, mux: *const quic_streams.StreamMux) Error!void {
            const want: quic_streams.Role = if (self.config.role == .initiator)
                .client
            else
                .server;
            if (mux.config.role != want) return error.RoleMismatch;
            assert(self.enabled);
            assert(mux.config.role == want);
        }

        fn observe_service_tip(self: *Self, svc: *const Service) void {
            assert(self.enabled);
            if (!self.has_stamp) {
                self.last_stamp = svc.pending.stamp;
                self.last_changes = svc.changes;
                self.has_stamp = true;
                self.pool_dirty = true;
                return;
            }
            if (!self.last_stamp.same(svc.pending.stamp) or self.last_changes != svc.changes) {
                const r = &self.relay;
                r.on_tip_change();
                self.last_stamp = svc.pending.stamp;
                self.last_changes = svc.changes;
                self.pool_dirty = true;
                self.progress.tip_changes +|= 1;
            }
            assert(self.last_stamp.same(svc.pending.stamp));
        }

        fn tick_and_reopen(
            self: *Self,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
            can_open_local: bool,
        ) Error!void {
            const r = &self.relay;
            const col = &self.collector;
            const disc = &self.discards;
            while (col.expire_one(now_ms, self.config.setup_timeout_ms)) |sid| {
                disc.add(sid);
                mux_helpers.abort_mux_stream(mux, sid, v2_relay.close_bad_prelude);
            }
            try r.tick(now_ms);
            if (r.is_closed()) {
                self.sync_closed();
                return;
            }
            try self.maybe_reopen(now_ms, can_open_local);
            assert(col.active_count <= mux_helpers.max_pending_preludes);
            assert(disc.len <= mux_helpers.max_discard_streams);
        }

        fn maybe_reopen(self: *Self, now_ms: u64, can_open_local: bool) Error!void {
            const r = &self.relay;
            if (!self.config.auto_reopen or self.pending_tx.active or r.reset_len > 0) return;
            if (r.phase != .ended and r.phase != .parked) return;
            if (now_ms < r.parked_until_ms) return;
            if (self.config.role == .initiator and !can_open_local) return;

            const wire_id = if (self.config.role == .initiator) self.take_wire_id() else 0;
            try r.reopen(wire_id, now_ms);
            self.clear_waiting_tail();
            self.pool_dirty = true;
            self.progress.reopens +|= 1;
            assert(r.phase == .opening or r.phase == .awaiting_streams);
            assert(self.pool_dirty);
        }

        fn take_wire_id(self: *Self) u64 {
            const id = if (self.next_wire_id == 0) @as(u64, 1) else self.next_wire_id;
            self.next_wire_id = if (id == std.math.maxInt(u64)) 1 else id + 1;
            assert(id != 0);
            assert(self.next_wire_id != 0);
            return id;
        }

        fn flush_pending(self: *Self, mux: *quic_streams.StreamMux, now_ms: u64) Error!void {
            const pending = &self.pending_tx;
            const r = &self.relay;
            const res = try pending.flush(&self.tx_buf, mux, &self.progress.bytes_written);
            if (res.opened_stream_id) |sid| {
                self.progress.streams_opened_local +|= 1;
                try r.bind_local_stream(res.opened_role, sid, now_ms);
                if (r.is_active()) self.pool_dirty = true;
            }
            switch (res.status) {
                .idle => {},
                .flushed => {
                    if (res.flushed_have) r.on_have_flushed();
                },
                .backpressured => self.progress.tx_backpressure_events +|= 1,
                .stream_reset => {
                    if (res.reset_stream_id) |sid| {
                        self.handle_stream_reset(sid, v2_relay.close_neutral, now_ms) catch |err| {
                            if (err != error.UnknownStream) return err;
                        };
                    }
                },
            }
            assert(pending.pos <= pending.len);
            assert(self.discards.len <= mux_helpers.max_discard_streams);
        }

        fn pump_incoming_preludes(
            self: *Self,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
        ) Error!void {
            const col = &self.collector;
            const disc = &self.discards;
            for (0..mux_helpers.max_pending_preludes) |idx| {
                if (self.is_closed()) return;
                if (!col.slots[idx].active) continue;
                const sid = col.slots[idx].stream_id;
                try self.read_prelude_slot(mux, sid);
                const ready = (col.try_take_ready(idx, &self.rx_chunk) catch {
                    disc.add(sid);
                    mux_helpers.abort_mux_stream(mux, sid, v2_relay.close_bad_prelude);
                    continue;
                }) orelse continue;
                try self.apply_ready_prelude(mux, ready, self.rx_chunk[0..ready.tail_len], now_ms);
            }
            assert(col.active_count <= mux_helpers.max_pending_preludes);
            assert(disc.len <= mux_helpers.max_discard_streams);
        }

        fn read_prelude_slot(self: *Self, mux: *quic_streams.StreamMux, sid: u64) Error!void {
            const col = &self.collector;
            const info = mux.stream_info(sid) catch return;
            const rs = info.recv_state orelse return;
            if (rs == .reset_recvd) {
                _ = mux.ack_reset(sid) catch {};
                _ = col.remove(sid);
                return;
            }
            if (info.readable_bytes == 0 and rs != .data_recvd) return;
            const res = mux.read_stream(sid, &self.rx_chunk) catch return;
            self.progress.bytes_read +|= res.bytes;
            col.feed(sid, self.rx_chunk[0..res.bytes], res.fin) catch {
                _ = col.remove(sid);
                const disc = &self.discards;
                disc.add(sid);
                mux_helpers.abort_mux_stream(mux, sid, v2_relay.close_bad_prelude);
            };
            assert(col.active_count <= mux_helpers.max_pending_preludes);
            assert(self.discards.len <= mux_helpers.max_discard_streams);
        }

        fn apply_ready_prelude(
            self: *Self,
            mux: *quic_streams.StreamMux,
            ready: mux_helpers.ReadyPrelude,
            tail: []const u8,
            now_ms: u64,
        ) Error!void {
            assert(tail.len <= self.waiting_tail.len);
            const r = &self.relay;
            const disc = &self.discards;
            const outcome = r.on_remote_stream(ready.stream_id, ready.prelude, now_ms) catch |err| {
                disc.add(ready.stream_id);
                mux_helpers.abort_mux_stream(mux, ready.stream_id, v2_relay.close_bad_prelude);
                if (r.is_closed()) {
                    self.sync_closed();
                    return;
                }
                if (err == error.InvalidState or err == error.SetupDeferred) return;
                return err;
            };
            switch (outcome) {
                .waiting_for_sibling => self.stash_waiting_tail(ready.stream_id, tail, ready.fin),
                .setup_conflict_reset => self.clear_waiting_tail(),
                .session_active => {
                    self.pool_dirty = true;
                    self.flush_waiting_tail(now_ms);
                    if ((tail.len > 0 or ready.fin) and r.is_active()) {
                        r.on_stream_bytes(ready.stream_id, tail, ready.fin, now_ms) catch {
                            if (r.is_closed()) self.sync_closed();
                        };
                    }
                },
            }
            assert(disc.len <= mux_helpers.max_discard_streams);
        }

        fn check_stream_resets(self: *Self, mux: *quic_streams.StreamMux, now_ms: u64) Error!void {
            const r = &self.relay;
            var ids: [2]u64 = undefined;
            var n: usize = 0;
            if (r.data_stream_id) |sid| {
                ids[n] = sid;
                n += 1;
            }
            if (r.state_stream_id) |sid| {
                ids[n] = sid;
                n += 1;
            }
            for (ids[0..n]) |sid| {
                const info = mux.stream_info(sid) catch continue;
                if (info.recv_state == .reset_recvd) {
                    const code = mux.ack_reset(sid) catch 0;
                    const c32: u32 = @intCast(@min(code, std.math.maxInt(u32)));
                    try self.handle_stream_reset(sid, c32, now_ms);
                    break;
                }
                if (info.stop_sending_error) |err_code| {
                    const c32: u32 = @intCast(@min(err_code, std.math.maxInt(u32)));
                    try self.handle_stream_reset(sid, c32, now_ms);
                    break;
                }
            }
            assert(n <= 2);
            assert(self.discards.len <= mux_helpers.max_discard_streams);
        }

        fn handle_stream_reset(self: *Self, sid: u64, code: u32, now_ms: u64) Error!void {
            const pending = &self.pending_tx;
            const r = &self.relay;
            if (pending.active and !pending.needs_open and pending.stream_id == sid) {
                pending.clear();
            }
            try r.on_stream_reset(sid, code, now_ms);
            self.clear_waiting_tail();
            assert(!pending.active or pending.stream_id != sid);
            assert(r.phase == .ended or r.phase == .closed);
        }

        fn pump_active_reads(self: *Self, mux: *quic_streams.StreamMux, now_ms: u64) Error!void {
            const r = &self.relay;
            assert(self.enabled);
            if (!r.is_active()) return;
            // Read State stream first so Hello / GetTxs / NotFound are never starved behind Tx.
            if (r.state_stream_id) |sid| {
                try self.read_active_stream(mux, sid, now_ms);
            }
            if (r.is_active()) {
                if (r.data_stream_id) |sid| {
                    try self.read_active_stream(mux, sid, now_ms);
                }
            }
            assert(self.discards.len <= mux_helpers.max_discard_streams);
        }

        fn read_active_stream(
            self: *Self,
            mux: *quic_streams.StreamMux,
            sid: u64,
            now_ms: u64,
        ) Error!void {
            assert(self.enabled);
            const r = &self.relay;
            for (0..max_read_chunks_per_stream) |_| {
                if (!r.is_active() or self.is_closed()) break;
                const info = mux.stream_info(sid) catch break;
                const rs = info.recv_state orelse break;
                if (rs == .data_read or rs == .reset_read) break;
                if (rs == .reset_recvd) {
                    const code = mux.ack_reset(sid) catch 0;
                    const c32: u32 = @intCast(@min(code, std.math.maxInt(u32)));
                    try self.handle_stream_reset(sid, c32, now_ms);
                    break;
                }
                if (info.readable_bytes == 0 and rs != .data_recvd) break;
                const res = mux.read_stream(sid, &self.rx_chunk) catch |err| switch (err) {
                    error.StreamReset, error.StreamNotFound => break,
                    else => return err,
                };
                self.progress.bytes_read +|= res.bytes;
                if (res.bytes == 0 and !res.fin) break;
                r.on_stream_bytes(sid, self.rx_chunk[0..res.bytes], res.fin, now_ms) catch {
                    if (r.is_closed()) self.sync_closed();
                    break;
                };
                if (res.fin) break;
            }
            assert(sid <= quic_streams.max_quic_offset);
        }

        fn drain_events(
            self: *Self,
            ctx: v2_relay.HostContext,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
            validator: anytype,
        ) Error!void {
            assert(self.enabled);
            const r = &self.relay;
            for (0..max_events_per_pump) |_| {
                const ev = (try r.poll_event(ctx, now_ms)) orelse break;
                switch (ev) {
                    .peer_hello,
                    .have_received,
                    .late_tx_dropped,
                    .not_found_received,
                    .get_txs_received,
                    .request_timed_out,
                    .session_parked,
                    .session_ended,
                    => {},
                    .candidate_tx => |cand| {
                        const verdict = try validator.validate(cand);
                        try r.on_verdict(cand.waiter, verdict, now_ms);
                    },
                    .close_connection => |ca| {
                        self.close_info = ca;
                        const pending = &self.pending_tx;
                        pending.clear();
                        break;
                    },
                }
            }
            _ = mux;
            assert(self.discards.len <= mux_helpers.max_discard_streams);
        }

        fn sync_pool_if_needed(self: *Self, ctx: v2_relay.HostContext) Error!void {
            assert(self.enabled);
            const r = &self.relay;
            if (!r.is_active()) return;
            const seq = ctx.pool.next_sequence;
            const count = ctx.pool.count;
            if (!self.pool_dirty and
                seq == self.last_pool_sequence and
                count == self.last_pool_count)
            {
                return;
            }
            if (count <= self.sync_scratch.len) {
                _ = try r.sync_pool(ctx, &self.sync_scratch);
            } else {
                const ann = &r.announced;
                _ = ann.retain_in_pool(ctx.pool);
                for (ctx.pool.slots) |slot| {
                    if (!slot.active) continue;
                    _ = r.announce_tx(v2_relay.TxId.from_digest_ids(slot.ids));
                }
            }
            self.last_pool_sequence = seq;
            self.last_pool_count = count;
            self.pool_dirty = false;
            self.progress.pool_syncs +|= 1;
            assert(!self.pool_dirty);
        }

        fn drain_outbound(
            self: *Self,
            ctx: v2_relay.HostContext,
            mux: *quic_streams.StreamMux,
            now_ms: u64,
            can_open_local: bool,
        ) Error!void {
            const pending = &self.pending_tx;
            const r = &self.relay;
            const disc = &self.discards;
            for (0..max_outbound_actions_per_pump) |_| {
                if (pending.active) break;
                if (r.phase == .opening and !can_open_local) break;
                const act = (try r.poll_action(ctx, &self.tx_buf, now_ms)) orelse break;
                switch (act) {
                    .close_connection => |ca| {
                        self.close_info = ca;
                        pending.clear();
                        break;
                    },
                    .reset_stream => |rs| {
                        disc.add(rs.stream_id);
                        mux_helpers.abort_mux_stream(mux, rs.stream_id, rs.error_code);
                    },
                    .open_stream => |op| {
                        pending.arm_open(op.role, op.bytes.len);
                        try self.flush_pending(mux, now_ms);
                    },
                    .send_bytes => |sb| {
                        pending.arm_write(sb.role, sb.stream_id, sb.bytes.len, sb.is_have);
                        try self.flush_pending(mux, now_ms);
                    },
                }
            }
            assert(pending.pos <= pending.len);
            assert(disc.len <= mux_helpers.max_discard_streams);
        }

        fn stash_waiting_tail(self: *Self, sid: u64, tail: []const u8, fin: bool) void {
            assert(tail.len <= self.waiting_tail.len);
            self.waiting_tail_stream_id = sid;
            self.waiting_tail_len = @intCast(tail.len);
            self.waiting_tail_fin = fin;
            if (tail.len > 0) @memcpy(self.waiting_tail[0..tail.len], tail);
            assert(self.waiting_tail_len == tail.len);
        }

        fn flush_waiting_tail(self: *Self, now_ms: u64) void {
            const sid = self.waiting_tail_stream_id orelse return;
            const len = self.waiting_tail_len;
            const fin = self.waiting_tail_fin;
            self.clear_waiting_tail();
            if (len > 0 or fin) {
                const r = &self.relay;
                r.on_stream_bytes(sid, self.waiting_tail[0..len], fin, now_ms) catch {
                    if (r.is_closed()) self.sync_closed();
                };
            }
            assert(self.waiting_tail_stream_id == null);
            assert(self.waiting_tail_len == 0);
        }

        fn clear_waiting_tail(self: *Self) void {
            self.waiting_tail_stream_id = null;
            self.waiting_tail_len = 0;
            self.waiting_tail_fin = false;
            assert(self.waiting_tail_stream_id == null);
            assert(self.waiting_tail_len == 0);
        }

        fn sync_closed(self: *Self) void {
            const r = &self.relay;
            const pending = &self.pending_tx;
            self.close_info = r.close_action() orelse .{
                .error_code = v2_relay.close_neutral,
                .reason = .local_shutdown,
                .close_row = .none,
            };
            pending.clear();
            assert(self.close_info != null);
            assert(!pending.active);
        }
    };
}

/// Convenience aliases matching `src/node/service.zig`.
pub const Production = Adapter(node.Production);
pub const Trial = Adapter(node.Trial);

test {
    _ = mux_helpers;
    _ = v2_relay;
    _ = @import("link_test.zig");
}
