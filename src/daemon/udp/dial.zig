//! Pure deterministic outbound QUIC `p2p-v2/5` client for the persistent daemon.
//!
//! Manages continuous block following and optional TX relay negotiation (`v2_link.enable_relay`)
//! over a single active outbound QUIC connection, selecting from operator-configured pinned
//! seeds via `src/p2p/peers/book.zig` with deterministic backoff, authenticated remote `NodeId`
//! verification, and strict nonfatal peer-fault isolation. Supports both default loopback-only
//! (`init`) and explicit scoped IPv4/IPv6 unicast pins (`init_scoped`), demultiplexing inbound
//! packets by exact `peer_book.Endpoint` (`claims_endpoint`, `receive_endpoint`) with no
//! port-only fallback. Zero sockets, zero heap, zero wall clock.
//!
//! Operational invariants:
//! - At most ONE active outbound connection at a time (`peer_book.max_active_leases == 1`).
//! - Explicitly pinned seeds only (`allow_untrusted_dial == false`, self-dial rejected via
//!   `identity`); `init` defaults to `Scope.loopback_only`, `init_scoped` selects explicit scope.
//! - Every outbound `Datagram` emitted by the dialer populates `outbound` with the exact active
//!   `peer_book.Endpoint` (including terminal `CONNECTION_CLOSE`, captured before dropping state)
//!   and `port` with its actual UDP port.
//! - Bare-port `add`/`claims`/`receive` are exact `127.0.0.1` shorthands only.
//! - Pointer-initialized in place (`init` / `init_scoped`) with explicit intermediate pointer
//!   locals so `-O Debug` never materializes multi-megabyte connection buffers on the stack.
//! - Nonfatal QUIC/TLS/v2/bad-block faults fail closed on the active peer, emit best-effort
//!   `CONNECTION_CLOSE`, back off via `peer_book`, and preserve the committed tip verbatim.
//! - Fatal local host errors (`RecoveryRequired`, `WrongNetwork`) clear active state and escape.
//! - Periodic 1-RTT keepalive `PING` (`5 s`) keeps healthy silent peers alive across `udp_hub`'s
//!   `15 s` idle timeout while dead/blackholed peers still expire deterministically at `15 s`.
//!
//! Provenance & licenses:
//! - Outbound QUIC lifecycle, anti-amplification compatibility, and timeout bounds align with
//!   local `src/quic/connection.zig`, `src/daemon/udp/hub.zig`, `src/p2p/peers/book.zig`,
//!   `src/p2p/v2/link/root.zig`,
//!   `src/p2p/v2/relay/link.zig`, and `src/node/service.zig` (zakura-zig).
//! - QUIC v1 connection close, idle expiry, and `PING` keepalive follow IETF RFC 9000
//!   (May 2021, IETF Trust Legal Provisions / Simplified BSD License).
//! - Zakura `p2p-v2/5` authenticated `NodeId` pinning and `cap_tx_relay` negotiation follow
//!   `zakura-quic` v3.0.0 and `zakura-network` (MIT OR Apache-2.0).

const std = @import("std");
const discovery = @import("../../p2p/root.zig").discovery_session;
const assert = std.debug.assert;
const rules = @import("../../chain/root.zig").rules;
const node = @import("../../node/root.zig").host;
const service = @import("../../node/root.zig").service;
const txpool = @import("../../mempool/root.zig").pool;
const quic = @import("../../quic/root.zig").connection;
const quic_tls = @import("../../quic/root.zig").tls;
const peer_book = @import("../../p2p/root.zig").peer_book;
const udp_hub = @import("hub.zig");
const v2 = @import("../../p2p/root.zig").v2_link;
const v2_control = @import("../../p2p/root.zig").v2_exchange_control;
const v2_relay_link = @import("../../p2p/root.zig").v2_relay_link;
const v2_link_bp = @import("../../p2p/root.zig").v2_link_bp;

/// One outbound UDP datagram (`outbound` always carries the exact active `peer_book.Endpoint`).
pub const Datagram = udp_hub.Datagram;

/// Maximum configured pinned seeds tracked by one `Core(Host)` instance.
pub const max_seeds: u16 = peer_book.default_capacity;

/// Handshake, idle, and keepalive bounds in microseconds (aligned with `src/daemon/udp/hub.zig`).
pub const handshake_timeout_us: u64 = 10 * std.time.us_per_s;
pub const idle_timeout_us: u64 = @import("../../quic/root.zig").transport.idle_timeout_us;
pub const keepalive_interval_us: u64 = 5 * std.time.us_per_s;

comptime {
    assert(max_seeds == 64);
    assert(keepalive_interval_us < handshake_timeout_us);
    assert(handshake_timeout_us < idle_timeout_us);
    assert(@hasField(Datagram, "port") and @hasField(Datagram, "bytes"));
    assert(@hasField(Datagram, "outbound"));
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
        propagation: ?*v2_link_bp.Storage,
        inbox: [quic.max_datagram]u8,
        book: Book,
        owner: *Service,
        identity: *const quic_tls.ZakuraIdentity,
        network: rules.Network,
        stage: Stage,
        active_lease_id: u64,
        active_peer_endpoint: ?peer_book.Endpoint,
        active_peer_id: [32]u8,
        started_us: u64,
        last_received_us: u64,
        last_keepalive_us: u64,
        last_now_us: u64,
        link_established_reported: bool,
        initialized: bool,
        stats_val: Stats,

        /// Initializes `self` in place for loopback-only seeds without large stack copies.
        pub fn init(
            self: *Self,
            owner: *Service,
            identity: *const quic_tls.ZakuraIdentity,
            seed: u64,
        ) Error!void {
            try self.init_scoped(owner, identity, seed, .loopback_only);
            assert(self.book.config.scope == .loopback_only);
            assert(!self.book.config.allow_untrusted_dial);
        }

        /// Initializes `self` in place with explicit reachability `scope` and pinned-only dialing.
        pub fn init_scoped(
            self: *Self,
            owner: *Service,
            identity: *const quic_tls.ZakuraIdentity,
            seed: u64,
            scope: peer_book.Scope,
        ) Error!void {
            const host = owner.host;
            if (host.stopped) return error.RecoveryRequired;
            const book = &self.book;
            try book.init(.{
                .network = host.network,
                .scope = scope,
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
            self.active_peer_endpoint = null;
            self.active_peer_id = @splat(0);
            self.started_us = 0;
            self.last_received_us = 0;
            self.last_keepalive_us = 0;
            self.last_now_us = 0;
            self.link_established_reported = false;
            self.stats_val = .{};
            self.initialized = true;
            assert(self.stage == .idle and self.active_lease_id == 0);
            assert(self.active_peer_endpoint == null and book.count() == 0);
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

        /// Registers an explicitly pinned seed `(target, id)` validated under configured scope.
        pub fn add_endpoint(self: *Self, target: peer_book.Endpoint, id: [32]u8) Error!void {
            assert(self.initialized);
            const book = &self.book;
            assert(!book.config.allow_untrusted_dial);
            const now_ms = self.last_now_us / std.time.us_per_ms;
            try book.add_seed(id, target, now_ms);
            assert(book.lookup_by_node_id(id) != null);
        }

        /// Exact `127.0.0.1` shorthand registering loopback seed `(127.0.0.1:port, id)`.
        pub fn add(self: *Self, port: u16, id: [32]u8) Error!void {
            assert(self.initialized);
            try self.add_endpoint(peer_book.Endpoint.loopback_v4(port), id);
            assert(self.book.lookup_by_node_id(id) != null);
        }

        /// Returns true iff `source` exactly matches the currently active outbound peer endpoint.
        pub fn claims_endpoint(self: *const Self, source: peer_book.Endpoint) bool {
            assert(self.initialized);
            assert((self.stage == .idle) == (self.active_peer_endpoint == null));
            const active = self.active_peer_endpoint orelse return false;
            assert(active.port != 0);
            return source.port != 0 and active.eql(source);
        }

        /// Exact `127.0.0.1` shorthand returning true iff `127.0.0.1:port` is the active peer.
        pub fn claims(self: *const Self, port: u16) bool {
            assert(self.initialized);
            assert((self.stage == .idle) == (self.active_peer_endpoint == null));
            return self.claims_endpoint(peer_book.Endpoint.loopback_v4(port));
        }

        /// Returns the exact endpoint of the currently active outbound peer, if any.
        pub fn active_endpoint(self: *const Self) ?peer_book.Endpoint {
            assert(self.initialized);
            assert((self.stage == .idle) == (self.active_peer_endpoint == null));
            if (self.active_peer_endpoint) |ep| assert(ep.port != 0);
            return self.active_peer_endpoint;
        }

        /// Returns the UDP port of the currently active outbound peer, if any.
        pub fn active_port(self: *const Self) ?u16 {
            assert(self.initialized);
            assert((self.stage == .idle) == (self.active_peer_endpoint == null));
            const ep = self.active_peer_endpoint orelse return null;
            assert(ep.port != 0);
            return ep.port;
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
            assert(self.active_peer_endpoint != null);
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

        /// Feeds one inbound UDP datagram from exact `source` into the active outbound peer.
        pub fn receive_endpoint(
            self: *Self,
            source: peer_book.Endpoint,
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
            if (!self.claims_endpoint(source) or data.len == 0 or data.len > quic.max_datagram) {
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

        /// Exact `127.0.0.1` shorthand feeding one inbound UDP datagram from `127.0.0.1:port`.
        pub fn receive(
            self: *Self,
            port: u16,
            data: []const u8,
            now_us: u64,
            random: std.Random,
        ) Error!void {
            assert(self.initialized);
            try self.receive_endpoint(
                peer_book.Endpoint.loopback_v4(port),
                data,
                now_us,
                random,
            );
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
            assert(self.active_peer_endpoint == null);
            const book = &self.book;
            assert(!book.config.allow_untrusted_dial);
            const now_ms = now_us / std.time.us_per_ms;
            const lease = try book.select_next_dial(now_ms) orelse return;
            assert(lease.endpoint.port != 0 and !lease.endpoint.ip.is_v4_mapped());
            assert(book.config.scope != .loopback_only or lease.endpoint.ip.is_loopback());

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
            self.active_peer_endpoint = lease.endpoint;
            self.active_peer_id = lease.node_id;
            self.started_us = now_us;
            self.last_received_us = now_us;
            self.last_keepalive_us = now_us;
            self.link_established_reported = false;
            self.stats_val.dials_started +|= 1;
            assert(self.stage == .handshaking and self.active_peer_endpoint != null);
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
                // The signed directory only advertises our loopback listener.
                const target = self.active_peer_endpoint.?;
                if (self.claims(target.port)) {
                    peer.enable_discovery(directory, self.discovery_storage.?);
                }
            }
            if (self.propagation) |storage| {
                peer.enable_propagation(storage, v2_link_bp.max_peers - 1);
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
            assert(self.stage != .idle);
            const peer_ep = self.active_peer_endpoint.?;
            assert(peer_ep.port != 0);
            const cli = &self.client;
            const t = &cli.transport;
            const maybe_bytes = t.send(out, now_us) catch |err| {
                self.handle_quic_error(err, now_us);
                return null;
            };
            const bytes = maybe_bytes orelse return null;
            self.stats_val.datagrams_sent +|= 1;
            assert(bytes.len > 0 and bytes.len <= quic.mtu);
            return Datagram{
                .port = peer_ep.port,
                .bytes = bytes,
                .outbound = peer_ep,
            };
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
            assert(self.stage != .idle);
            const peer_ep = self.active_peer_endpoint.?;
            assert(peer_ep.port != 0);
            const cli = &self.client;
            const t = &cli.transport;
            const maybe_bytes: ?[]const u8 = if (t.confirmed and t.close_code == null)
                t.close(out, code) catch null
            else
                null;
            self.drop_active(reason, now_us);
            assert(self.stage == .idle and self.active_peer_endpoint == null);
            if (maybe_bytes) |bytes| {
                self.stats_val.datagrams_sent +|= 1;
                return Datagram{
                    .port = peer_ep.port,
                    .bytes = bytes,
                    .outbound = peer_ep,
                };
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
                peer.sync_ctl.release_fork(self.owner.host);
                peer.close_local();
            }
            const rel = &self.relay;
            rel.disable();
            const cli = &self.client;
            cli.clear();
            self.stage = .idle;
            self.active_lease_id = 0;
            self.active_peer_endpoint = null;
            self.active_peer_id = @splat(0);
            self.started_us = 0;
            self.last_received_us = 0;
            self.last_keepalive_us = 0;
            self.link_established_reported = false;
            assert(self.stage == .idle and self.active_lease_id == 0);
            assert(self.active_peer_endpoint == null);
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
    testing.refAllDecls(@import("dial_test.zig"));
}
