//! Pure deterministic outbound QUIC `p2p-v2/5` client for the persistent loopback daemon.
//!
//! Manages continuous block following and optional TX relay negotiation (`v2_link.enable_relay`)
//! over a single active outbound QUIC connection, selecting from operator-configured private
//! loopback seeds via `src/peer_book.zig` with deterministic backoff, authenticated remote
//! `NodeId` verification, and strict nonfatal peer-fault isolation. Shares a caller-owned
//! `*const quic_tls.ZakuraIdentity` and loopback UDP socket with inbound `udp_hub.Hub`
//! responders via `claims(port)` port demultiplexing. Zero sockets, zero heap, zero wall clock.
//!
//! Operational invariants:
//! - At most ONE active outbound connection at a time (`peer_book.max_active_leases == 1`).
//! - Configured loopback seeds only (`Scope.loopback_only`, self-dial rejected via `identity`).
//! - Pointer-initialized in place (`init(self: *Self, ...)`) with explicit intermediate pointer
//!   locals so `-O Debug` never materializes multi-megabyte connection buffers on the stack.
//! - Nonfatal QUIC/TLS/v2/bad-block faults fail closed on the active peer, emit best-effort
//!   `CONNECTION_CLOSE`, back off via `peer_book`, and preserve the committed tip verbatim.
//! - Fatal local host errors (`RecoveryRequired`, `WrongNetwork`) clear active state and escape.
//! - Periodic 1-RTT keepalive `PING` (`5 s`) keeps healthy silent peers alive across `udp_hub`'s
//!   `15 s` idle timeout while dead/blackholed peers still expire deterministically at `15 s`.
//!
//! Provenance & licenses:
//! - Outbound QUIC lifecycle, anti-amplification compatibility, and timeout bounds align with
//!   local `src/quic.zig`, `src/udp_hub.zig`, `src/peer_book.zig`, `src/v2_link.zig`,
//!   `src/v2_relay_link.zig`, and `src/service.zig` (zakura-zig).
//! - QUIC v1 connection close, idle expiry, and `PING` keepalive follow IETF RFC 9000
//!   (May 2021, IETF Trust Legal Provisions / Simplified BSD License).
//! - Zakura `p2p-v2/5` authenticated `NodeId` pinning and `cap_tx_relay` negotiation follow
//!   `zakura-quic` v3.0.0 and `zakura-network` (MIT OR Apache-2.0).

const std = @import("std");
const discovery = @import("discovery_session.zig");
const assert = std.debug.assert;
const rules = @import("rules.zig");
const node = @import("node.zig");
const service = @import("service.zig");
const txpool = @import("txpool.zig");
const quic = @import("quic.zig");
const quic_tls = @import("quic_tls.zig");
const peer_book = @import("peer_book.zig");
const udp_hub = @import("udp_hub.zig");
const v2 = @import("v2_link.zig");
const v2_control = @import("v2_exchange_control.zig");
const v2_relay_link = @import("v2_relay_link.zig");

/// One outbound UDP datagram destined for loopback peer `127.0.0.1:port`.
pub const Datagram = udp_hub.Datagram;

/// Maximum configured loopback seeds tracked by one `Core(Host)` instance.
pub const max_seeds: u16 = peer_book.default_capacity;

/// Handshake, idle, and keepalive bounds in microseconds (aligned with `src/udp_hub.zig`).
pub const handshake_timeout_us: u64 = 10 * std.time.us_per_s;
pub const idle_timeout_us: u64 = @import("quic_transport.zig").idle_timeout_us;
pub const keepalive_interval_us: u64 = 5 * std.time.us_per_s;

comptime {
    assert(max_seeds == 64);
    assert(keepalive_interval_us < handshake_timeout_us);
    assert(handshake_timeout_us < idle_timeout_us);
    assert(@hasField(Datagram, "port") and @hasField(Datagram, "bytes"));
}

/// Fatal host/config/seed errors returned to the daemon caller; per-peer errors are isolated.
pub const Error = peer_book.Error || error{
    RecoveryRequired,
    WrongNetwork,
};

/// Cumulative outbound dialing, sync, and isolation counters exposed by `stats()`.
pub const Stats = struct {
    dials_started: u64 = 0,
    handshakes_completed: u64 = 0,
    sessions_established: u64 = 0,
    clean_closes: u64 = 0,
    peer_errors: u64 = 0,
    key_mismatches: u64 = 0,
    timeouts: u64 = 0,
    dropped_ingress: u64 = 0,
    datagrams_sent: u64 = 0,
    announcements_sent: u64 = 0,
    blocks_accepted: u64 = 0,
    reorgs_committed: u64 = 0,
};

const Stage = enum(u8) {
    idle = 0,
    handshaking = 1,
    following = 2,
};

/// Production daemon outbound QUIC `p2p-v2/5` client specialized for `node.Production`.
pub const Dial = Core(node.Production);

/// Pure, zero-IO, pointer-initialized outbound QUIC `p2p-v2/5` client over `Host`.
pub fn Core(comptime Host: type) type {
    const Service = service.Service(Host);
    const Link = v2.Link(Host);
    const Relay = v2_relay_link.Adapter(Host);
    const Book = peer_book.Book(max_seeds);

    return struct {
        const Self = @This();

        memory: quic.Memory,
        client: quic.Client,
        peer: Link,
        relay: Relay,
        directory: ?*discovery.Book,
        discovery_storage: ?*discovery.Session,
        propagation: ?*@import("v2_link_bp.zig").Storage,
        inbox: [quic.max_datagram]u8,
        book: Book,
        owner: *Service,
        identity: *const quic_tls.ZakuraIdentity,
        network: rules.Network,
        stage: Stage,
        active_lease_id: u64,
        active_peer_port: u16,
        active_peer_id: [32]u8,
        started_us: u64,
        last_received_us: u64,
        last_keepalive_us: u64,
        last_now_us: u64,
        link_established_reported: bool,
        initialized: bool,
        stats_val: Stats,

        /// Initializes `self` in place without copying large QUIC/v2/relay buffers onto the stack.
        pub fn init(
            self: *Self,
            owner: *Service,
            identity: *const quic_tls.ZakuraIdentity,
            seed: u64,
        ) Error!void {
            const host = owner.host;
            if (host.stopped) return error.RecoveryRequired;
            const book = &self.book;
            try book.init(.{
                .network = host.network,
                .scope = .loopback_only,
                .self_node_id = identity.node_id,
                .seed = seed,
                .max_active_leases = 1,
                .allow_untrusted_dial = false,
                .dial_timeout_ms = (handshake_timeout_us / std.time.us_per_ms) + 1_000,
            });
            const rel = &self.relay;
            rel.disable();
            @memset(&self.inbox, 0);
            self.owner = owner;
            self.directory = null;
            self.discovery_storage = null;
            self.propagation = null;
            self.identity = identity;
            self.network = host.network;
            self.stage = .idle;
            self.active_lease_id = 0;
            self.active_peer_port = 0;
            self.active_peer_id = @splat(0);
            self.started_us = 0;
            self.last_received_us = 0;
            self.last_keepalive_us = 0;
            self.last_now_us = 0;
            self.link_established_reported = false;
            self.stats_val = .{};
            self.initialized = true;
            assert(self.stage == .idle and self.active_lease_id == 0);
            assert(book.count() == 0);
        }

        pub fn enable_discovery(
            self: *Self,
            directory: *discovery.Book,
            storage: *discovery.Session,
        ) void {
            assert(self.initialized and self.stage == .idle);
            assert(self.directory == null and self.discovery_storage == null);
            self.directory = directory;
            self.discovery_storage = storage;
        }

        /// Registers a configured private loopback seed `(127.0.0.1:port, authenticated_id)`.
        pub fn add(self: *Self, port: u16, id: [32]u8) Error!void {
            assert(self.initialized);
            const book = &self.book;
            const now_ms = self.last_now_us / std.time.us_per_ms;
            try book.add_seed(id, peer_book.Endpoint.loopback_v4(port), now_ms);
            assert(book.lookup_by_node_id(id) != null);
        }

        /// Returns true iff `port` belongs to the currently active outbound peer.
        pub fn claims(self: *const Self, port: u16) bool {
            assert(self.initialized);
            assert((self.stage == .idle) == (self.active_peer_port == 0));
            return self.stage != .idle and port != 0 and self.active_peer_port == port;
        }

        /// Returns the loopback UDP port of the currently active outbound peer, if any.
        pub fn active_port(self: *const Self) ?u16 {
            assert(self.initialized);
            assert((self.stage == .idle) == (self.active_peer_port == 0));
            return if (self.stage == .idle) null else self.active_peer_port;
        }

        /// Returns cumulative counters including live in-flight accepted block counts.
        pub fn stats(self: *const Self) Stats {
            assert(self.initialized);
            var out = self.stats_val;
            if (self.stage == .following) {
                const peer = &self.peer;
                const ps = peer.stats();
                out.blocks_accepted +|= ps.blocks_accepted;
                out.reorgs_committed +|= ps.reorgs_committed;
            }
            assert(self.book.active_count() <= 1);
            return out;
        }

        /// Returns how many configured seeds are currently tracked in the peer book.
        pub fn seed_count(self: *const Self) u16 {
            assert(self.initialized);
            const book = &self.book;
            assert(book.count() <= max_seeds);
            return book.count();
        }

        /// Returns true when the active outbound session negotiated and activated TX relay.
        pub fn relay_active(self: *const Self) bool {
            assert(self.initialized);
            if (self.stage != .following) return false;
            const peer = &self.peer;
            assert(peer.relay_enabled());
            return peer.relay_active();
        }

        /// Returns true when the outbound QUIC handshake is confirmed and v2 following is live.
        pub fn is_following(self: *const Self) bool {
            assert(self.initialized);
            assert((self.stage == .idle) == (self.active_lease_id == 0));
            return self.stage == .following;
        }

        /// Queues a locally admitted mempool transaction for immediate `Have` announcement.
        pub fn announce(self: *Self, ids: txpool.Ids) void {
            assert(self.initialized);
            assert((self.stage == .idle) == (self.active_lease_id == 0));
            if (self.stage != .following) return;
            const peer = &self.peer;
            if (peer.announce_tx(ids)) {
                self.stats_val.announcements_sent +|= 1;
            }
        }

        /// Returns the earliest monotonic microsecond deadline for dial/keepalive/timeout wakeups.
        pub fn next_deadline_us(self: *const Self) ?u64 {
            assert(self.initialized);
            const book = &self.book;
            if (self.stage == .idle) {
                const t_ms = book.next_dial_at_ms() orelse return null;
                return t_ms *| std.time.us_per_ms;
            }
            const cli = &self.client;
            const t = &cli.transport;
            var earliest = t.idle_deadline(self.last_received_us);
            if (self.stage == .handshaking) {
                earliest = @min(earliest, self.started_us +| handshake_timeout_us);
            } else {
                const ka_base = @max(self.last_received_us, self.last_keepalive_us);
                earliest = @min(earliest, ka_base +| keepalive_interval_us);
                const peer = &self.peer;
                if (peer.next_wake_ms(self.last_now_us / std.time.us_per_ms)) |w_ms| {
                    earliest = @min(earliest, w_ms *| std.time.us_per_ms);
                }
            }
            if (t.recovery.next_timer()) |tm| earliest = @min(earliest, tm.deadline_us);
            assert(self.active_peer_port != 0);
            return earliest;
        }

        /// Closes any active outbound peer, wipes ephemeral secrets & inbox, preserves seeds.
        pub fn clear(self: *Self) void {
            assert(self.initialized);
            if (self.stage != .idle) {
                self.drop_active(.clean, self.last_now_us);
            }
            std.crypto.secureZero(u8, &self.inbox);
            const inbox: []const u8 = &self.inbox;
            assert(self.stage == .idle and self.active_lease_id == 0);
            assert(inbox[0] == 0);
        }

        /// Feeds one inbound UDP datagram from `127.0.0.1:port` into the active outbound peer.
        pub fn receive(
            self: *Self,
            port: u16,
            data: []const u8,
            now_us: u64,
            random: std.Random,
        ) Error!void {
            try self.check_host();
            if (now_us > self.last_now_us) self.last_now_us = now_us;
            if (self.stage != .idle and self.is_expired(now_us)) {
                self.stats_val.timeouts +|= 1;
                self.drop_active(.timeout, now_us);
                return;
            }
            if (!self.claims(port) or data.len == 0 or data.len > quic.max_datagram) {
                self.stats_val.dropped_ingress +|= 1;
                return;
            }
            @memcpy(self.inbox[0..data.len], data);
            const cli = &self.client;
            const t = &cli.transport;
            const before = t.stats.packets;
            cli.receive(self.inbox[0..data.len], now_us) catch |err| {
                self.handle_quic_error(err, now_us);
                return;
            };
            if (t.stats.packets != before) self.last_received_us = now_us;
            if (self.stage == .handshaking and t.confirmed) {
                try self.promote_to_following(now_us, random);
            }
            assert(self.book.active_count() <= 1);
        }

        /// Advances seed selection, timers, following/relay pumps, and returns the next datagram.
        pub fn next(
            self: *Self,
            out: *[quic.mtu]u8,
            now_us: u64,
            now_seconds: u64,
            random: std.Random,
        ) Error!?Datagram {
            try self.check_host();
            if (now_us > self.last_now_us) self.last_now_us = now_us;
            if (self.stage != .idle and self.is_expired(now_us)) {
                self.stats_val.timeouts +|= 1;
                self.drop_active(.timeout, now_us);
            }
            if (self.stage == .idle) {
                try self.maybe_start_dial(now_us, random);
                if (self.stage == .idle) return null;
            }
            const cli = &self.client;
            const t = &cli.transport;
            t.tick(now_us) catch {
                self.stats_val.peer_errors +|= 1;
                self.drop_active(.transport, now_us);
                return null;
            };
            if (self.stage == .handshaking and t.confirmed) {
                try self.promote_to_following(now_us, random);
                if (self.stage == .idle) return null;
            }
            if (self.stage == .following) {
                if (try self.pump_following(out, now_us, now_seconds)) |dg| return dg;
                if (self.stage == .idle) return null;
                self.maybe_arm_keepalive(now_us);
            }
            return self.send_active_datagram(out, now_us);
        }

        fn check_host(self: *Self) Error!void {
            assert(self.initialized);
            const host = self.owner.host;
            if (host.stopped) {
                self.clear();
                return error.RecoveryRequired;
            }
            if (host.network != self.network) {
                self.clear();
                return error.WrongNetwork;
            }
            assert(self.book.active_count() <= 1);
        }

        fn sync_owner_service(self: *Self) Error!void {
            const owner = self.owner;
            const host = owner.host;
            if (host.stopped) {
                self.clear();
                return error.RecoveryRequired;
            }
            if (host.network != self.network) {
                self.clear();
                return error.WrongNetwork;
            }
            if (!owner.pending.stamp.same(host.index.stamp)) {
                owner.refresh() catch {
                    self.clear();
                    return error.RecoveryRequired;
                };
            }
            assert(owner.pending.stamp.same(host.index.stamp));
        }

        fn maybe_start_dial(self: *Self, now_us: u64, random: std.Random) Error!void {
            assert(self.stage == .idle and self.active_lease_id == 0);
            const book = &self.book;
            const now_ms = now_us / std.time.us_per_ms;
            const lease = try book.select_next_dial(now_ms) orelse return;
            assert(lease.endpoint.ip.is_loopback() and lease.endpoint.port != 0);

            var entropy: quic.Entropy = undefined;
            entropy.fill(random);
            defer entropy.clear();
            const cli = &self.client;
            cli.init(&self.memory, self.identity, lease.node_id, &entropy) catch {
                self.stats_val.peer_errors +|= 1;
                book.on_disconnected(lease.lease_id, .transport, now_ms) catch {};
                return;
            };
            self.stage = .handshaking;
            self.active_lease_id = lease.lease_id;
            self.active_peer_port = lease.endpoint.port;
            self.active_peer_id = lease.node_id;
            self.started_us = now_us;
            self.last_received_us = now_us;
            self.last_keepalive_us = now_us;
            self.link_established_reported = false;
            self.stats_val.dials_started +|= 1;
            assert(self.stage == .handshaking and self.active_peer_port != 0);
        }

        fn promote_to_following(self: *Self, now_us: u64, random: std.Random) Error!void {
            assert(self.stage == .handshaking and self.active_lease_id != 0);
            const cli = &self.client;
            const sess = &cli.session;
            const peer_id = sess.peer_node_id() orelse {
                self.stats_val.key_mismatches +|= 1;
                self.drop_active(.key_mismatch, now_us);
                return;
            };
            const alpn = sess.negotiated_alpn() orelse {
                self.stats_val.peer_errors +|= 1;
                self.drop_active(.protocol, now_us);
                return;
            };
            const now_ms = now_us / std.time.us_per_ms;
            const book = &self.book;
            book.on_connected(self.active_lease_id, peer_id, now_ms) catch |err| {
                if (err == error.UnexpectedRemoteKey) {
                    self.stats_val.key_mismatches +|= 1;
                } else {
                    self.stats_val.peer_errors +|= 1;
                }
                self.reset_active_without_book();
                return;
            };
            var nonce: [32]u8 = undefined;
            random.bytes(&nonce);
            defer std.crypto.secureZero(u8, &nonce);

            const peer = &self.peer;
            peer.init(self.owner.host, .{
                .role = .initiator,
                .mode = .{ .follow = null },
                .local_node_id = self.identity.node_id,
                .remote_node_id = peer_id,
                .local_nonce = nonce,
                .alpn = alpn,
            }, now_ms) catch |err| {
                if (self.is_host_fatal(err)) {
                    self.clear();
                    return fatal_host_error(err, self.owner.host, self.network);
                }
                self.stats_val.peer_errors +|= 1;
                self.drop_active(.protocol, now_us);
                return;
            };
            peer.enable_relay(self.owner, &self.relay);
            if (self.directory) |directory| {
                peer.enable_discovery(directory, self.discovery_storage.?);
            }
            if (self.propagation) |storage| {
                peer.enable_propagation(storage, @import("v2_link_bp.zig").max_peers - 1);
            }
            self.stage = .following;
            self.last_keepalive_us = now_us;
            self.link_established_reported = false;
            self.stats_val.handshakes_completed +|= 1;
            assert(self.stage == .following and peer.relay_enabled());
        }

        fn pump_following(
            self: *Self,
            out: *[quic.mtu]u8,
            now_us: u64,
            now_seconds: u64,
        ) Error!?Datagram {
            assert(self.stage == .following);
            const peer = &self.peer;
            const cli = &self.client;
            const t = &cli.transport;
            const now_ms = now_us / std.time.us_per_ms;

            peer.pump(self.owner.host, &t.mux, now_ms, now_seconds) catch |err| {
                if (self.is_host_fatal(err)) {
                    self.clear();
                    return fatal_host_error(err, self.owner.host, self.network);
                }
                try self.sync_owner_service();
                const code = peer_close_code(peer);
                const reason = link_failure_reason(peer, code);
                self.stats_val.peer_errors +|= 1;
                return self.close_active_with_frame(out, code, reason, now_us);
            };
            try self.sync_owner_service();
            if (!self.link_established_reported and peer.is_established()) {
                const book = &self.book;
                book.on_success(self.active_lease_id, now_ms) catch {};
                self.link_established_reported = true;
                self.stats_val.sessions_established +|= 1;
            }
            if (peer.is_closed()) {
                const code = peer_close_code(peer);
                const reason = link_failure_reason(peer, code);
                if (code == v2_control.close_neutral) {
                    self.stats_val.clean_closes +|= 1;
                } else {
                    self.stats_val.peer_errors +|= 1;
                }
                return self.close_active_with_frame(out, code, reason, now_us);
            }
            assert(self.stage == .following);
            return null;
        }

        fn maybe_arm_keepalive(self: *Self, now_us: u64) void {
            assert(self.stage == .following);
            const cli = &self.client;
            const t = &cli.transport;
            if (!t.online or !t.confirmed or t.close_code != null) return;
            if (now_us -| self.last_received_us < keepalive_interval_us) return;
            if (now_us -| self.last_keepalive_us < keepalive_interval_us) return;
            const app_idx = @intFromEnum(quic.Space.application);
            if (t.probe[app_idx] == 0) {
                t.probe[app_idx] = 1;
                self.last_keepalive_us = now_us;
            }
            assert(app_idx == 2);
        }

        fn send_active_datagram(self: *Self, out: *[quic.mtu]u8, now_us: u64) ?Datagram {
            assert(self.stage != .idle and self.active_peer_port != 0);
            const cli = &self.client;
            const t = &cli.transport;
            const maybe_bytes = t.send(out, now_us) catch |err| {
                self.handle_quic_error(err, now_us);
                return null;
            };
            const bytes = maybe_bytes orelse return null;
            self.stats_val.datagrams_sent +|= 1;
            assert(bytes.len > 0 and bytes.len <= quic.mtu);
            return Datagram{ .port = self.active_peer_port, .bytes = bytes };
        }

        fn handle_quic_error(self: *Self, err: anyerror, now_us: u64) void {
            assert(self.stage != .idle);
            const cli = &self.client;
            const t = &cli.transport;
            if (err == error.ConnectionClosed and t.close_code == 0) {
                self.stats_val.clean_closes +|= 1;
                self.drop_active(.clean, now_us);
                return;
            }
            if (is_key_mismatch_error(err)) {
                self.stats_val.key_mismatches +|= 1;
                self.drop_active(.key_mismatch, now_us);
                return;
            }
            self.stats_val.peer_errors +|= 1;
            self.drop_active(.transport, now_us);
            assert(self.stage == .idle);
        }

        fn close_active_with_frame(
            self: *Self,
            out: *[quic.mtu]u8,
            code: u64,
            reason: peer_book.FailureReason,
            now_us: u64,
        ) ?Datagram {
            assert(self.stage != .idle and self.active_peer_port != 0);
            const peer_port = self.active_peer_port;
            const cli = &self.client;
            const t = &cli.transport;
            const maybe_bytes: ?[]const u8 = if (t.confirmed and t.close_code == null)
                t.close(out, code) catch null
            else
                null;
            self.drop_active(reason, now_us);
            assert(self.stage == .idle);
            if (maybe_bytes) |bytes| {
                self.stats_val.datagrams_sent +|= 1;
                return Datagram{ .port = peer_port, .bytes = bytes };
            }
            return null;
        }

        fn drop_active(self: *Self, reason: peer_book.FailureReason, now_us: u64) void {
            assert(self.stage != .idle and self.active_lease_id != 0);
            const lease_id = self.active_lease_id;
            const now_ms = now_us / std.time.us_per_ms;
            self.reset_active_without_book();
            const book = &self.book;
            book.on_disconnected(lease_id, reason, now_ms) catch {};
            assert(self.stage == .idle and book.active_count() == 0);
        }

        fn reset_active_without_book(self: *Self) void {
            assert(self.stage != .idle);
            if (self.stage == .following) {
                const peer = &self.peer;
                const ps = peer.stats();
                self.stats_val.blocks_accepted +|= ps.blocks_accepted;
                self.stats_val.reorgs_committed +|= ps.reorgs_committed;
                peer.close_local();
            }
            const rel = &self.relay;
            rel.disable();
            const cli = &self.client;
            cli.clear();
            self.stage = .idle;
            self.active_lease_id = 0;
            self.active_peer_port = 0;
            self.active_peer_id = @splat(0);
            self.started_us = 0;
            self.last_received_us = 0;
            self.last_keepalive_us = 0;
            self.link_established_reported = false;
            assert(self.stage == .idle and self.active_lease_id == 0);
        }

        fn is_expired(self: *const Self, now_us: u64) bool {
            assert(self.stage != .idle);
            if (self.stage == .handshaking) {
                if (now_us -| self.started_us > handshake_timeout_us) return true;
            }
            assert(idle_timeout_us > handshake_timeout_us);
            const cli = &self.client;
            const t = &cli.transport;
            return now_us > t.idle_deadline(self.last_received_us);
        }

        fn is_host_fatal(self: *const Self, err: anyerror) bool {
            assert(self.initialized);
            const host = self.owner.host;
            return host.stopped or
                host.network != self.network or
                err == error.RecoveryRequired or
                err == error.WrongNetwork;
        }

        fn fatal_host_error(err: anyerror, host: *const Host, expected_net: rules.Network) Error {
            assert(host.stopped or host.network != expected_net or
                err == error.RecoveryRequired or err == error.WrongNetwork);
            if (host.network != expected_net or err == error.WrongNetwork) {
                return error.WrongNetwork;
            }
            assert(host.stopped or err == error.RecoveryRequired);
            return error.RecoveryRequired;
        }

        fn is_key_mismatch_error(err: anyerror) bool {
            comptime assert(handshake_timeout_us > 0);
            assert(idle_timeout_us > 0);
            return switch (err) {
                error.PeerIdMismatch,
                error.PeerKeyMismatch,
                error.InvalidSignature,
                error.NoPeerIdentity,
                => true,
                else => false,
            };
        }

        fn peer_close_code(peer: *const Link) u64 {
            assert(peer.phase != .uninitialized);
            if (peer.close_action()) |ca| {
                assert(peer.is_closed());
                return ca.error_code;
            }
            return v2_control.close_neutral;
        }

        fn link_failure_reason(peer: *const Link, code: u64) peer_book.FailureReason {
            assert(peer.phase != .uninitialized);
            assert(v2_control.close_neutral == 0);
            if (peer.close_action()) |ca| {
                if (ca.reason == .control_timeout or ca.reason == .prelude_timeout) {
                    return .timeout;
                }
            }
            return if (code == v2_control.close_neutral) .clean else .protocol;
        }
    };
}

const testing = std.testing;

test {
    testing.refAllDecls(@import("udp_dial_test.zig"));
}
