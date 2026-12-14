//! In-memory multi-peer private-loopback QUIC `p2p-v2/5` listener hub.
//!
//! Multiplexes up to 4 concurrent inbound `p2p-v2/5` peers (or fewer if `Core(Host)` would
//! exceed the 384 MiB static memory cap) over a single caller-owned loopback UDP socket,
//! discriminating peers strictly by source UDP port (`127.0.0.1:port`). The caller owns all
//! socket I/O, monotonic microsecond time, and randomness; this module performs zero I/O,
//! zero runtime heap allocation, and zero stack copies of large connection buffers.
//!
//! Operational invariants:
//! - Strict startup-only memory (`@sizeOf(Hub) <= 384 MiB`), initialized in place via pointers.
//! - Authentic mutual-authenticated hybrid QUIC (`quic_listener.Server`) + `v2_link.Link(Host)`
//!   in `.serve` mode (`blocks_accepted == 0`).
//! - Fair 1-datagram-per-turn round-robin scheduling across active slots in `next()`.
//! - Explicit handshake (10 s) and idle (15 s) expiry freeing dead/stalled slots before
//!   admitting new peers or scheduling sends.
//! - Per-peer QUIC/TLS/v2 faults fail closed in complete isolation (optional best-effort
//!   `CONNECTION_CLOSE` in `next()`, immediate secret wipe and slot release).
//! - Safe mutable serving tip: monotonic forward advances (`host.accept`) update the served
//!   tip seamlessly so connected peers receive fresh `Status` advertisements; non-monotonic
//!   changes (reorg / `select_fork` generation bump or ancestor hash replacement) close stale
//!   `.serving` peers cleanly so mixed-branch headers or blocks can never be served.
//!
//! Provenance & licenses:
//! - Loopback Initial admission, anti-amplification, and single-peer serving flow adapted from
//!   local `src/daemon/udp/serve.zig`, `src/quic/listener.zig`, `src/quic/transport.zig`, and
//!   `src/p2p/v2/link/root.zig` (zakura-zig).
//! - QUIC v1 connection close, idle expiry, and Initial packet sizing follow IETF RFC 9000
//!   (May 2021, IETF Trust Legal Provisions / Simplified BSD License).
//! - Zakura `p2p-v2/5` control close codes and sync semantics follow `zakura-quic` v3.0.0 and
//!   `zakura-network` (MIT OR Apache-2.0).

const std = @import("std");
const discovery = @import("../../p2p/root.zig").discovery_session;
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const node = @import("../../node/root.zig").host;
const quic = @import("../../quic/root.zig").connection;
const quic_tls = @import("../../quic/root.zig").tls;
const listener = @import("../../quic/root.zig").listener;
const v2 = @import("../../p2p/root.zig").v2_link;
const v2_control = @import("../../p2p/root.zig").v2_exchange_control;

/// Static memory ceiling for one `Core(Host)` instance (384 MiB).
pub const memory_budget_bytes: usize = 384 * 1024 * 1024;

/// Maximum concurrent active peer slots (capped further at comptime if memory exceeds 384 MiB).
pub const max_peers_cap: u32 = 4;

/// Handshake and idle timeout bounds in microseconds (matching `src/daemon/udp/serve.zig`).
pub const handshake_timeout_us: u64 = 10 * std.time.us_per_s;
pub const idle_timeout_us: u64 = @import("../../quic/root.zig").transport.idle_timeout_us;

comptime {
    assert(memory_budget_bytes == 384 * 1024 * 1024);
    assert(max_peers_cap == 4);
    assert(handshake_timeout_us <= idle_timeout_us);
}

/// One outbound UDP datagram destined for loopback peer `127.0.0.1:port`.
pub const Datagram = struct {
    port: u16,
    bytes: []const u8,
    /// Set only by the outbound dialer, even for the final connection close.
    outbound: ?@import("../../p2p/root.zig").peer_book.Endpoint = null,
};

/// Host-level fatal errors surfaced to the daemon caller; per-peer errors are isolated.
pub const Error = error{
    RecoveryRequired,
    WrongNetwork,
};

/// Cumulative and live serving diagnostics exposed by `Core(Host).stats()`.
pub const Stats = struct {
    accepted: u64 = 0,
    clean_closes: u64 = 0,
    peer_errors: u64 = 0,
    expired: u64 = 0,
    stale_tip_closed: u64 = 0,
    rejected_full: u64 = 0,
    dropped_ingress: u64 = 0,
    datagrams_sent: u64 = 0,
    headers_served: u64 = 0,
    blocks_served: u64 = 0,
};

const SlotStage = enum(u8) {
    empty = 0,
    handshaking = 1,
    serving = 2,
};

const TipStamp = struct {
    generation: u64 = 0,
    height: u32 = 0,
    tip: c.Hash = c.zero,
};

/// Production daemon multi-peer loopback QUIC hub specialized for `node.Production`.
pub const Hub = Core(node.Production);

/// Pure, zero-IO, pointer-initialized multi-peer QUIC `p2p-v2/5` server core over `Host`.
pub fn Core(comptime Host: type) type {
    const Link = v2.Link(Host);
    const Service = @import("../../node/root.zig").service.Service(Host);
    const Relay = @import("../../p2p/root.zig").v2_relay_link.Adapter(Host);
    const Slot = struct {
        memory: quic.Memory,
        server: listener.Server,
        peer: Link,
        stage: SlotStage,
        port: u16,
        started_us: u64,
        last_received_us: u64,
        served_stamp: TipStamp,
        link_nonce: [32]u8,
    };

    const raw_slots: usize = memory_budget_bytes / @sizeOf(Slot);
    const computed_peers: u32 = @intCast(@min(@as(usize, max_peers_cap), raw_slots));

    return struct {
        const Self = @This();

        pub const max_peers: u32 = computed_peers;

        comptime {
            assert(max_peers >= 1 and max_peers <= max_peers_cap);
            assert(@sizeOf(Self) <= memory_budget_bytes);
        }

        slots: [max_peers]Slot,
        inbox: [quic.max_datagram]u8,
        identity: *const quic_tls.ZakuraIdentity,
        network: rules.Network,
        active_count: u32,
        cursor: u8,
        initialized: bool,
        stats_val: Stats,
        service: ?*Service,
        relays: ?*[max_peers]Relay,
        directory: ?*discovery.Book,
        sessions: ?*[max_peers]discovery.Session,
        propagation: ?*@import("../../p2p/root.zig").v2_link_bp.Storage,
        wall_seconds: ?u64,

        /// Initializes `self` in place without copying large per-slot buffers onto the stack.
        pub fn init(
            self: *Self,
            host: *Host,
            identity: *const quic_tls.ZakuraIdentity,
        ) void {
            self.identity = identity;
            self.service = null;
            self.relays = null;
            self.directory = null;
            self.sessions = null;
            self.propagation = null;
            self.wall_seconds = null;
            self.network = host.network;
            self.active_count = 0;
            self.cursor = 0;
            self.stats_val = .{};
            @memset(&self.inbox, 0);
            for (&self.slots) |*slot| {
                slot.stage = .empty;
                slot.port = 0;
                slot.started_us = 0;
                slot.last_received_us = 0;
                slot.served_stamp = .{};
                @memset(&slot.link_nonce, 0);
            }
            self.initialized = true;
            assert(self.active_count == 0);
            assert(self.cursor == 0);
        }

        /// Attaches one pure transaction relay to each serving slot.
        pub fn enable_relay(
            self: *Self,
            owner: *Service,
            relays: *[max_peers]Relay,
        ) void {
            assert(self.initialized and self.active_count == 0);
            assert(self.network == owner.host.network);
            self.service = owner;
            self.relays = relays;
            for (relays) |*relay| relay.disable();
        }

        pub fn enable_discovery(
            self: *Self,
            directory: *discovery.Book,
            sessions: *[max_peers]discovery.Session,
        ) void {
            assert(self.initialized and self.active_count == 0);
            assert(self.directory == null and self.sessions == null);
            self.directory = directory;
            self.sessions = sessions;
        }

        pub fn announce(self: *Self, ids: @import("../../mempool/root.zig").pool.Ids) void {
            assert(self.initialized);
            assert((self.service == null) == (self.relays == null));
            if (self.service == null) return;
            for (&self.slots) |*s| {
                if (s.stage != .serving) continue;
                _ = s.peer.announce_tx(ids);
            }
        }

        pub fn count(self: *const Self) u32 {
            assert(self.initialized);
            assert(self.active_count <= max_peers);
            return self.active_count;
        }

        /// Returns cumulative hub statistics including live active-slot serving counts.
        pub fn stats(self: *const Self) Stats {
            assert(self.initialized);
            var out = self.stats_val;
            for (&self.slots) |*slot| {
                if (slot.stage == .serving) {
                    const peer = &slot.peer;
                    const s = peer.stats();
                    out.headers_served +|= s.headers_served;
                    out.blocks_served +|= s.blocks_served;
                }
            }
            assert(self.active_count <= max_peers);
            return out;
        }

        /// Returns the earliest monotonic microsecond deadline across active peers, if any.
        pub fn next_deadline_us(self: *const Self) ?u64 {
            assert(self.initialized);
            var earliest: ?u64 = null;
            for (&self.slots) |*slot| {
                if (slot.stage == .empty) continue;
                const srv = &slot.server;
                const t = &srv.transport;
                var d = t.idle_deadline(slot.last_received_us);
                if (slot.stage == .handshaking) {
                    d = @min(d, slot.started_us +| handshake_timeout_us);
                }
                if (t.recovery.next_timer()) |tm| {
                    d = @min(d, tm.deadline_us);
                }
                earliest = if (earliest) |cur| @min(cur, d) else d;
            }
            assert(self.active_count > 0 or earliest == null);
            return earliest;
        }

        /// Closes every active peer, scrubs all ephemeral secret material, and resets slots.
        pub fn clear(self: *Self) void {
            assert(self.initialized);
            for (0..max_peers) |i| {
                const slot = &self.slots[i];
                if (slot.stage != .empty) {
                    self.close_slot(@intCast(i));
                }
            }
            std.crypto.secureZero(u8, &self.inbox);
            const inbox: []const u8 = &self.inbox;
            self.cursor = 0;
            assert(self.active_count == 0);
            assert(inbox[0] == 0);
        }

        /// Feeds one inbound loopback datagram from `127.0.0.1:port` at `now_us`.
        pub fn receive(
            self: *Self,
            host: *Host,
            port: u16,
            data: []const u8,
            now_us: u64,
            random: std.Random,
        ) Error!void {
            try self.check_host(host);
            self.expire_all(now_us);
            if (port == 0 or data.len == 0 or data.len > quic.max_datagram) {
                self.stats_val.dropped_ingress +|= 1;
                return;
            }
            if (self.find_by_port(port)) |idx| {
                self.receive_existing(idx, host, data, now_us);
                assert(self.active_count <= max_peers);
                return;
            }
            self.admit_new_peer(port, data, now_us, random);
            assert(self.active_count <= max_peers);
        }

        /// Advances timers, serving pumps, and tip checks, returning the next fair datagram.
        pub fn next(
            self: *Self,
            host: *Host,
            out: *[quic.mtu]u8,
            now_us: u64,
        ) Error!?Datagram {
            try self.check_host(host);
            self.expire_all(now_us);
            assert(self.cursor < max_peers);
            for (0..max_peers) |step| {
                const idx: u8 = @intCast((@as(u32, self.cursor) + step) % max_peers);
                const slot = &self.slots[idx];
                if (slot.stage == .empty) continue;
                if (self.step_slot(idx, host, out, now_us)) |dg| {
                    assert(dg.port != 0);
                    assert(dg.bytes.len > 0 and dg.bytes.len <= quic.mtu);
                    return dg;
                }
            }
            assert(self.active_count <= max_peers);
            return null;
        }

        fn check_host(self: *Self, host: *const Host) Error!void {
            assert(self.initialized);
            if (host.stopped) {
                self.clear();
                return error.RecoveryRequired;
            }
            if (host.network != self.network) {
                self.clear();
                return error.WrongNetwork;
            }
            assert(self.active_count <= max_peers);
        }

        fn receive_existing(
            self: *Self,
            idx: u8,
            host: *Host,
            data: []const u8,
            now_us: u64,
        ) void {
            const slot = &self.slots[idx];
            assert(slot.stage != .empty);
            assert(data.len > 0 and data.len <= quic.max_datagram);
            if (slot.stage == .serving and !is_compatible_tip(host, slot.served_stamp)) {
                self.stats_val.stale_tip_closed +|= 1;
                self.close_slot(idx);
                return;
            }
            @memcpy(self.inbox[0..data.len], data);
            const srv = &slot.server;
            const t = &srv.transport;
            const before = t.stats.packets;
            srv.receive(self.inbox[0..data.len], now_us) catch |err| {
                if (err == error.ConnectionClosed and t.close_code == 0) {
                    self.stats_val.clean_closes +|= 1;
                } else {
                    self.stats_val.peer_errors +|= 1;
                }
                self.close_slot(idx);
                return;
            };
            if (t.stats.packets != before) slot.last_received_us = now_us;
            if (slot.stage == .handshaking and t.confirmed) {
                self.promote_slot(idx, host, now_us);
            }
        }

        fn admit_new_peer(
            self: *Self,
            port: u16,
            data: []const u8,
            now_us: u64,
            random: std.Random,
        ) void {
            assert(port != 0);
            assert(data.len > 0 and data.len <= quic.max_datagram);
            if (data.len < quic.mtu or (data[0] & 0xf0) != 0xc0) {
                self.stats_val.dropped_ingress +|= 1;
                return;
            }
            const idx = self.find_empty() orelse {
                self.stats_val.rejected_full +|= 1;
                return;
            };
            const slot = &self.slots[idx];
            @memcpy(self.inbox[0..data.len], data);
            var entropy: listener.Entropy = undefined;
            entropy.fill(random);
            defer entropy.clear();
            random.bytes(&slot.link_nonce);

            const srv = &slot.server;
            srv.init(
                &slot.memory,
                self.identity,
                &entropy,
                self.inbox[0..data.len],
                now_us,
            ) catch {
                std.crypto.secureZero(u8, &slot.link_nonce);
                slot.stage = .empty;
                self.stats_val.dropped_ingress +|= 1;
                return;
            };
            slot.stage = .handshaking;
            slot.port = port;
            slot.started_us = now_us;
            slot.last_received_us = now_us;
            slot.served_stamp = .{};
            self.active_count += 1;
            self.stats_val.accepted +|= 1;
        }

        fn step_slot(
            self: *Self,
            idx: u8,
            host: *Host,
            out: *[quic.mtu]u8,
            now_us: u64,
        ) ?Datagram {
            const slot = &self.slots[idx];
            assert(slot.stage != .empty);
            assert(!is_expired(slot, now_us));
            if (slot.stage == .serving) {
                if (!is_compatible_tip(host, slot.served_stamp)) {
                    self.advance_cursor(idx);
                    self.stats_val.stale_tip_closed +|= 1;
                    return self.close_slot_with_frame(idx, out, v2_control.close_neutral);
                }
                if (host.catalog.height > slot.served_stamp.height) {
                    slot.served_stamp = capture_tip_stamp(host);
                }
            }
            const srv = &slot.server;
            const t = &srv.transport;
            t.tick(now_us) catch {
                self.stats_val.peer_errors +|= 1;
                self.close_slot(idx);
                return null;
            };
            if (slot.stage == .handshaking and t.confirmed) {
                self.promote_slot(idx, host, now_us);
                if (slot.stage == .empty) return null;
            }
            if (slot.stage == .serving) {
                if (self.pump_serving_slot(idx, host, out, now_us)) |dg| return dg;
                if (slot.stage == .empty) return null;
            }
            const maybe_bytes = srv.send(out, now_us) catch |err| {
                if (err == error.ConnectionClosed and t.close_code == 0) {
                    self.stats_val.clean_closes +|= 1;
                } else {
                    self.stats_val.peer_errors +|= 1;
                }
                self.close_slot(idx);
                return null;
            };
            const bytes = maybe_bytes orelse return null;
            self.advance_cursor(idx);
            self.stats_val.datagrams_sent +|= 1;
            assert(bytes.len > 0 and bytes.len <= quic.mtu);
            return Datagram{ .port = slot.port, .bytes = bytes };
        }

        fn pump_serving_slot(
            self: *Self,
            idx: u8,
            host: *Host,
            out: *[quic.mtu]u8,
            now_us: u64,
        ) ?Datagram {
            const slot = &self.slots[idx];
            const peer = &slot.peer;
            const srv = &slot.server;
            const t = &srv.transport;
            assert(slot.stage == .serving);
            const now_ms = now_us / std.time.us_per_ms;
            const now_sec = self.wall_seconds orelse (now_us / std.time.us_per_s);
            assert(self.service == null or self.wall_seconds != null);
            peer.pump(host, &t.mux, now_ms, now_sec) catch {
                const code = peer_close_code(peer);
                self.advance_cursor(idx);
                self.stats_val.peer_errors +|= 1;
                return self.close_slot_with_frame(idx, out, code);
            };
            if (peer.is_closed()) {
                const code = peer_close_code(peer);
                self.advance_cursor(idx);
                if (code == v2_control.close_neutral) {
                    self.stats_val.clean_closes +|= 1;
                } else {
                    self.stats_val.peer_errors +|= 1;
                }
                return self.close_slot_with_frame(idx, out, code);
            }
            assert(peer.stats().blocks_accepted == 0);
            return null;
        }

        fn promote_slot(self: *Self, idx: u8, host: *Host, now_us: u64) void {
            const slot = &self.slots[idx];
            const srv = &slot.server;
            const t = &srv.transport;
            const sess = &srv.session;
            const peer = &slot.peer;
            assert(slot.stage == .handshaking);
            assert(t.confirmed);
            defer std.crypto.secureZero(u8, &slot.link_nonce);

            const peer_id = sess.peer_node_id() orelse {
                self.stats_val.peer_errors +|= 1;
                self.close_slot(idx);
                return;
            };
            const alpn = sess.negotiated_alpn() orelse {
                self.stats_val.peer_errors +|= 1;
                self.close_slot(idx);
                return;
            };
            peer.init(host, .{
                .role = .responder,
                .mode = .serve,
                .local_node_id = self.identity.node_id,
                .remote_node_id = peer_id,
                .local_nonce = slot.link_nonce,
                .alpn = alpn,
            }, now_us / std.time.us_per_ms) catch {
                self.stats_val.peer_errors +|= 1;
                self.close_slot(idx);
                return;
            };
            if (self.service) |owner| {
                const relays = self.relays.?;
                assert(owner.host == host);
                peer.enable_relay(owner, &relays[idx]);
            }
            if (self.directory) |directory| {
                const sessions = self.sessions.?;
                peer.enable_discovery(directory, &sessions[idx]);
            }
            if (self.propagation) |storage| peer.enable_propagation(storage, idx);
            slot.served_stamp = capture_tip_stamp(host);
            slot.stage = .serving;
        }

        fn close_slot_with_frame(
            self: *Self,
            idx: u8,
            out: *[quic.mtu]u8,
            code: u64,
        ) ?Datagram {
            const slot = &self.slots[idx];
            const srv = &slot.server;
            const t = &srv.transport;
            assert(slot.stage != .empty);
            const peer_port = slot.port;
            const maybe_bytes: ?[]const u8 = if (t.confirmed and t.close_code == null)
                t.close(out, code) catch null
            else
                null;
            self.close_slot(idx);
            assert(slot.stage == .empty);
            if (maybe_bytes) |bytes| {
                self.stats_val.datagrams_sent +|= 1;
                return Datagram{ .port = peer_port, .bytes = bytes };
            }
            return null;
        }

        fn close_slot(self: *Self, idx: u8) void {
            assert(idx < max_peers);
            const slot = &self.slots[idx];
            const srv = &slot.server;
            const peer = &slot.peer;
            assert(slot.stage != .empty);
            assert(self.active_count > 0);
            if (slot.stage == .serving) {
                const s = peer.stats();
                assert(s.blocks_accepted == 0);
                self.stats_val.headers_served +|= s.headers_served;
                self.stats_val.blocks_served +|= s.blocks_served;
                peer.close_local();
            }
            srv.clear();
            std.crypto.secureZero(u8, &slot.link_nonce);
            slot.stage = .empty;
            slot.port = 0;
            slot.started_us = 0;
            slot.last_received_us = 0;
            slot.served_stamp = .{};
            self.active_count -= 1;
        }

        fn expire_all(self: *Self, now_us: u64) void {
            assert(self.active_count <= max_peers);
            for (0..max_peers) |i| {
                const idx: u8 = @intCast(i);
                const slot = &self.slots[idx];
                if (slot.stage != .empty and is_expired(slot, now_us)) {
                    self.stats_val.expired +|= 1;
                    self.close_slot(idx);
                }
            }
            assert(self.active_count <= max_peers);
        }

        fn find_by_port(self: *const Self, port: u16) ?u8 {
            assert(port != 0);
            assert(self.active_count <= max_peers);
            for (0..max_peers) |i| {
                const slot = &self.slots[i];
                if (slot.stage != .empty and slot.port == port) return @intCast(i);
            }
            return null;
        }

        fn find_empty(self: *const Self) ?u8 {
            assert(self.active_count <= max_peers);
            for (0..max_peers) |i| {
                const slot = &self.slots[i];
                if (slot.stage == .empty) return @intCast(i);
            }
            assert(self.active_count == max_peers);
            return null;
        }

        fn advance_cursor(self: *Self, served_idx: u8) void {
            assert(served_idx < max_peers);
            self.cursor = @intCast((@as(u32, served_idx) + 1) % max_peers);
            assert(self.cursor < max_peers);
        }

        fn is_expired(slot: *const Slot, now_us: u64) bool {
            assert(slot.stage != .empty);
            if (slot.stage == .handshaking) {
                if (now_us -| slot.started_us > handshake_timeout_us) return true;
            }
            assert(idle_timeout_us >= handshake_timeout_us);
            const srv = &slot.server;
            const t = &srv.transport;
            return now_us > t.idle_deadline(slot.last_received_us);
        }

        fn capture_tip_stamp(host: *const Host) TipStamp {
            const height = host.catalog.height;
            assert(height < host.catalog.entries.len);
            const tip = host.catalog.tip();
            const gen: u64 = if (@hasField(Host, "index")) host.index.stamp.generation else 0;
            assert(std.mem.eql(u8, &host.catalog.entries[height].hash, &tip));
            return .{ .generation = gen, .height = height, .tip = tip };
        }

        fn is_compatible_tip(host: *const Host, served: TipStamp) bool {
            if (host.catalog.height < served.height) return false;
            const delta_h: u64 = host.catalog.height - served.height;
            if (@hasField(Host, "index")) {
                const gen = host.index.stamp.generation;
                if (gen < served.generation or gen - served.generation != delta_h) return false;
            }
            assert(served.height < host.catalog.entries.len);
            assert(host.catalog.height < host.catalog.entries.len);
            return std.mem.eql(u8, &host.catalog.entries[served.height].hash, &served.tip);
        }

        fn peer_close_code(peer: *const Link) u64 {
            assert(peer.phase != .uninitialized);
            if (peer.close_action()) |ca| {
                assert(peer.is_closed());
                return ca.error_code;
            }
            return v2_control.close_neutral;
        }
    };
}

const testing = std.testing;
const journal = @import("../../storage/root.zig").journal;
const regtest = @import("../../node/root.zig").regtest;

const TrialHost = node.Trial;
const TrialHub = Core(TrialHost);
const TrialLink = v2.Link(TrialHost);

const TestNode = struct {
    mem: TrialHost.Memory,
    store: journal.FaultStore,
    staged: [64 * 1024]u8,
    durable: [64 * 1024]u8,
    host: TrialHost,

    fn open_regtest(self: *TestNode, id_byte: u8) !void {
        const h = &self.host;
        self.store = journal.FaultStore.init(&self.staged, &self.durable);
        try h.open(&self.mem, &self.store, .regtest, @splat(id_byte), 1_800_000_000);
        assert(!h.stopped);
        assert(h.catalog.height == 0);
    }

    fn mine_blocks(self: *TestNode, count_blocks: u32, tag_base: u64) !void {
        const h = &self.host;
        var block_buf: [1024]u8 = undefined;
        for (0..count_blocks) |i| {
            const raw = try regtest.candidate(&h.head, .{
                .nonce = tag_base + i,
                .tag = tag_base + i,
            }, &block_buf);
            _ = try h.accept(raw, 1_800_000_000 + i * 75);
        }
        assert(h.catalog.height >= count_blocks);
    }
};

const TestPeer = struct {
    node_box: TestNode,
    memory: quic.Memory,
    identity: quic_tls.ZakuraIdentity,
    client: quic.Client,
    link: TrialLink,
    port: u16,
    link_started: bool,
    closed_sent: bool,
    rx_from_hub: u32,

    fn init_peer(
        self: *TestPeer,
        id_byte: u8,
        port: u16,
        server_id: [32]u8,
        rng: std.Random,
    ) !void {
        const nb = &self.node_box;
        const cli = &self.client;
        const ct = &cli.transport;
        try nb.open_regtest(id_byte);
        try self.identity.init_in_place(@splat(id_byte));
        var ce: quic.Entropy = undefined;
        ce.fill(rng);
        defer ce.clear();
        try cli.init(&self.memory, &self.identity, server_id, &ce);
        self.port = port;
        self.link_started = false;
        self.closed_sent = false;
        self.rx_from_hub = 0;
        assert(self.port != 0);
        assert(!ct.online);
    }

    fn clear(self: *TestPeer) void {
        const cli = &self.client;
        const ct = &cli.transport;
        cli.clear();
        self.identity.wipe();
        assert(!ct.online);
        assert(self.identity.ed25519_seed[0] == 0);
    }

    fn host_ptr(self: *TestPeer) *TrialHost {
        const nb = &self.node_box;
        assert(!nb.host.stopped);
        assert(self.port != 0);
        return &nb.host;
    }

    fn pump_client(
        self: *TestPeer,
        goal: ?u32,
        now_us: u64,
        rng: std.Random,
    ) !void {
        const cli = &self.client;
        const t = &cli.transport;
        const sess = &cli.session;
        const lnk = &self.link;
        const h = self.host_ptr();
        try t.tick(now_us);
        if (!t.confirmed) return;
        if (!self.link_started) {
            var nonce: [32]u8 = undefined;
            rng.bytes(&nonce);
            try lnk.init(h, .{
                .role = .initiator,
                .mode = .{ .follow = goal },
                .local_node_id = self.identity.node_id,
                .remote_node_id = sess.peer_node_id().?,
                .local_nonce = nonce,
                .alpn = sess.negotiated_alpn().?,
            }, now_us / 1000);
            self.link_started = true;
        }
        try lnk.pump(
            h,
            &t.mux,
            now_us / 1000,
            1_800_000_000 + now_us / std.time.us_per_s,
        );
        assert(self.link_started);
    }
};

fn pump_hub_and_peers(
    hub: *TrialHub,
    srv_host: *TrialHost,
    peers: []const *TestPeer,
    goal: ?u32,
    rng: std.Random,
    now_us: *u64,
    max_rounds: u32,
) !void {
    var wire_buf: [quic.mtu]u8 = undefined;
    for (0..max_rounds) |_| {
        now_us.* += 20_000;
        for (peers) |p| {
            if (p.closed_sent) continue;
            p.pump_client(goal, now_us.*, rng) catch {};
            const ct = &p.client.transport;
            for (0..4) |_| {
                const dg = ct.send(&wire_buf, now_us.*) catch break orelse break;
                try hub.receive(srv_host, p.port, dg, now_us.*, rng);
            }
        }
        for (0..16) |_| {
            const maybe_dg = try hub.next(srv_host, &wire_buf, now_us.*);
            const dg = maybe_dg orelse break;
            for (peers) |p| {
                if (p.port == dg.port) {
                    p.rx_from_hub +|= 1;
                    const cli = &p.client;
                    cli.receive(wire_buf[0..dg.bytes.len], now_us.*) catch {};
                    break;
                }
            }
        }
        var all_done = true;
        for (peers) |p| {
            if (p.closed_sent) continue;
            const lnk = &p.link;
            if (!p.link_started or !lnk.complete()) all_done = false;
        }
        if (all_done) return;
    }
}

test "Hub Production contract, 384 MiB memory bound, and method signatures" {
    try testing.expect(@sizeOf(Hub) <= memory_budget_bytes);
    try testing.expectEqual(@as(u32, 4), Hub.max_peers);
    try testing.expectEqual(@as(u32, 4), TrialHub.max_peers);
    comptime {
        const init_fn: *const fn (
            *Hub,
            *node.Production,
            *const quic_tls.ZakuraIdentity,
        ) void = &Hub.init;
        const recv_fn: *const fn (
            *Hub,
            *node.Production,
            u16,
            []const u8,
            u64,
            std.Random,
        ) Error!void = &Hub.receive;
        const next_fn: *const fn (
            *Hub,
            *node.Production,
            *[quic.mtu]u8,
            u64,
        ) Error!?Datagram = &Hub.next;
        const count_fn: *const fn (*const Hub) u32 = &Hub.count;
        const clear_fn: *const fn (*Hub) void = &Hub.clear;
        _ = .{ init_fn, recv_fn, next_fn, count_fn, clear_fn };
    }
}

test "4 concurrent peers sync fairly, 5th peer rejected at cap then admitted after close" {
    const alloc = testing.allocator;
    const srv_node = try alloc.create(TestNode);
    defer alloc.destroy(srv_node);
    try srv_node.open_regtest(0x01);
    try srv_node.mine_blocks(5, 100);

    const srv_id = try alloc.create(quic_tls.ZakuraIdentity);
    defer alloc.destroy(srv_id);
    try srv_id.init_in_place(@splat(0xaa));
    defer srv_id.wipe();

    const hub = try alloc.create(TrialHub);
    defer alloc.destroy(hub);
    hub.init(&srv_node.host, srv_id);
    defer hub.clear();

    var prng = std.Random.DefaultPrng.init(0x7a6b_6875_6201);
    const rng = prng.random();
    var peers: [4]*TestPeer = undefined;
    for (0..4) |i| {
        peers[i] = try alloc.create(TestPeer);
        try peers[i].init_peer(@intCast(0x10 + i), @intCast(41_000 + i), srv_id.node_id, rng);
    }
    defer for (peers) |p| {
        p.clear();
        alloc.destroy(p);
    };

    // Initiate all 4 peers (draining full Initial flights), then reject a 5th peer at cap.
    const srv_host = &srv_node.host;
    var wire_buf: [quic.mtu]u8 = undefined;
    var now_us: u64 = 100_000;
    for (peers) |p| {
        const ct = &p.client.transport;
        for (0..4) |_| {
            const init_dg = try ct.send(&wire_buf, now_us) orelse break;
            try hub.receive(srv_host, p.port, init_dg, now_us, rng);
        }
    }
    try testing.expectEqual(@as(u32, 4), hub.count());

    const peer5 = try alloc.create(TestPeer);
    defer {
        peer5.clear();
        alloc.destroy(peer5);
    }
    try peer5.init_peer(0x19, 41_099, srv_id.node_id, rng);
    const p5_ct = &peer5.client.transport;
    const p5_init = (try p5_ct.send(&wire_buf, now_us)).?;
    try hub.receive(srv_host, peer5.port, p5_init, now_us, rng);
    try testing.expectEqual(@as(u32, 4), hub.count());
    try testing.expectEqual(@as(u64, 1), hub.stats().rejected_full);

    // Verify strict 1-datagram-per-turn round-robin scheduling across 2 full rounds of all 4 peers.
    for (0..8) |step| {
        const target = peers[step % 4];
        const dg = (try hub.next(srv_host, &wire_buf, now_us)).?;
        try testing.expectEqual(target.port, dg.port);
        target.rx_from_hub +|= 1;
        const cli = &target.client;
        try cli.receive(wire_buf[0..dg.bytes.len], now_us);
    }

    // Sync all 4 peers concurrently to height 5; verify fairness and convergence.
    try pump_hub_and_peers(hub, srv_host, &peers, 5, rng, &now_us, 800);
    for (peers) |p| {
        const ph = p.host_ptr();
        try testing.expectEqual(@as(u32, 5), ph.catalog.height);
        try testing.expectEqualSlices(u8, &srv_host.catalog.tip(), &ph.catalog.tip());
        try testing.expect(p.rx_from_hub >= 5);
    }

    // Cleanly close all 4 peers, verifying count drops to 0 and peer 5 is now admitted.
    for (peers) |p| {
        const ct = &p.client.transport;
        const close_dg = try ct.close(&wire_buf, 0);
        try hub.receive(srv_host, p.port, close_dg, now_us, rng);
        p.closed_sent = true;
    }
    try testing.expectEqual(@as(u32, 0), hub.count());
    try testing.expectEqual(@as(u64, 4), hub.stats().clean_closes);

    // Re-init peer5 cleanly so its Initial packet is fresh, admit and sync it to height 5.
    peer5.clear();
    try peer5.init_peer(0x20, 41_099, srv_id.node_id, rng);
    const p5_slice = [_]*TestPeer{peer5};
    try pump_hub_and_peers(hub, srv_host, &p5_slice, 5, rng, &now_us, 600);
    const p5_host = peer5.host_ptr();
    try testing.expectEqual(@as(u32, 5), p5_host.catalog.height);
    try testing.expectEqual(@as(u32, 1), hub.count());
}

test "mutable serving tip: forward advance stays online, reorg and rollback close stale peers" {
    const alloc = testing.allocator;
    const srv_node = try alloc.create(TestNode);
    defer alloc.destroy(srv_node);
    try srv_node.open_regtest(0x02);
    try srv_node.mine_blocks(3, 200);
    const srv_host = &srv_node.host;

    const srv_id = try alloc.create(quic_tls.ZakuraIdentity);
    defer alloc.destroy(srv_id);
    try srv_id.init_in_place(@splat(0xbb));
    defer srv_id.wipe();

    const hub = try alloc.create(TrialHub);
    defer alloc.destroy(hub);
    hub.init(srv_host, srv_id);
    defer hub.clear();

    var prng = std.Random.DefaultPrng.init(0x7a6b_6875_6202);
    const rng = prng.random();
    const peer_a = try alloc.create(TestPeer);
    defer {
        peer_a.clear();
        alloc.destroy(peer_a);
    }
    try peer_a.init_peer(0x21, 42_001, srv_id.node_id, rng);

    var now_us: u64 = 100_000;
    const list_a = [_]*TestPeer{peer_a};
    const pa_host = peer_a.host_ptr();
    try pump_hub_and_peers(hub, srv_host, &list_a, 3, rng, &now_us, 600);
    try testing.expectEqual(@as(u32, 3), pa_host.catalog.height);
    try testing.expectEqual(@as(u32, 1), hub.count());

    // Monotonic forward tip advance (height 3 -> 4): peer_a stays connected and syncs block 4.
    try srv_node.mine_blocks(1, 300);
    try testing.expectEqual(@as(u32, 4), srv_host.catalog.height);
    const pa_link = &peer_a.link;
    pa_link.mode = .{ .follow = 4 };
    try pump_hub_and_peers(hub, srv_host, &list_a, 4, rng, &now_us, 600);
    try testing.expectEqual(@as(u32, 4), pa_host.catalog.height);
    try testing.expectEqualSlices(u8, &srv_host.catalog.tip(), &pa_host.catalog.tip());
    try testing.expectEqual(@as(u64, 0), hub.stats().stale_tip_closed);
    try testing.expectEqual(@as(u32, 1), hub.count());

    // Competing fork reorg from height 2 to height 5: stale peer_a is closed cleanly.
    const lease = try srv_host.open_fork(2, 1_800_001_000);
    var fork_buf: [1024]u8 = undefined;
    for (0..3) |i| {
        const cand = try srv_host.candidate(lease);
        const raw = try regtest.candidate(&cand.head, .{
            .nonce = 900 + i,
            .tag = 900 + i,
        }, &fork_buf);
        try srv_host.extend_fork(lease, raw, 1_800_001_100 + i * 75);
    }
    _ = try srv_host.select_fork(lease);
    try testing.expectEqual(@as(u32, 5), srv_host.catalog.height);

    var out: [quic.mtu]u8 = undefined;
    now_us += 20_000;
    const close_dg = (try hub.next(srv_host, &out, now_us)).?;
    try testing.expectEqual(peer_a.port, close_dg.port);
    try testing.expectEqual(@as(u32, 0), hub.count());
    try testing.expectEqual(@as(u64, 1), hub.stats().stale_tip_closed);

    // Fresh peer_b syncs the new branch to height 5, then a rollback closes peer_b cleanly.
    const peer_b = try alloc.create(TestPeer);
    defer {
        peer_b.clear();
        alloc.destroy(peer_b);
    }
    try peer_b.init_peer(0x22, 42_002, srv_id.node_id, rng);
    const list_b = [_]*TestPeer{peer_b};
    const pb_host = peer_b.host_ptr();
    try pump_hub_and_peers(hub, srv_host, &list_b, 5, rng, &now_us, 600);
    try testing.expectEqual(@as(u32, 5), pb_host.catalog.height);
    try testing.expectEqualSlices(u8, &srv_host.catalog.tip(), &pb_host.catalog.tip());

    try srv_host.rollback(2, 1_800_002_000);
    try testing.expectEqual(@as(u32, 2), srv_host.catalog.height);
    now_us += 20_000;
    const rb_close = (try hub.next(srv_host, &out, now_us)).?;
    try testing.expectEqual(peer_b.port, rb_close.port);
    try testing.expectEqual(@as(u32, 0), hub.count());
    try testing.expectEqual(@as(u64, 2), hub.stats().stale_tip_closed);
}

test "peer fault isolation, garbage ingress, handshake/idle expiry, and stopped host" {
    const alloc = testing.allocator;
    const srv_node = try alloc.create(TestNode);
    defer alloc.destroy(srv_node);
    try srv_node.open_regtest(0x03);
    try srv_node.mine_blocks(4, 400);

    const srv_id = try alloc.create(quic_tls.ZakuraIdentity);
    defer alloc.destroy(srv_id);
    try srv_id.init_in_place(@splat(0xcc));
    defer srv_id.wipe();

    const hub = try alloc.create(TrialHub);
    defer alloc.destroy(hub);
    hub.init(&srv_node.host, srv_id);
    defer hub.clear();

    var prng = std.Random.DefaultPrng.init(0x7a6b_6875_6203);
    const rng = prng.random();
    var now_us: u64 = 100_000;

    // 1. Garbage ingress (port 0, short, non-Initial, corrupt Initial) dropped without allocating.
    try hub.receive(&srv_node.host, 0, "abc", now_us, rng);
    try hub.receive(&srv_node.host, 43_000, &.{ 0x40, 0x01 }, now_us, rng);
    var garbage: [quic.mtu]u8 = @splat(0xff);
    garbage[0] = 0xc0;
    try hub.receive(&srv_node.host, 43_001, &garbage, now_us, rng);
    try testing.expectEqual(@as(u32, 0), hub.count());
    try testing.expect(hub.stats().dropped_ingress >= 3);

    // 2. Peer 1 (healthy) + Peer 2 (corrupt v2 control stream) connect simultaneously.
    const good = try alloc.create(TestPeer);
    defer {
        good.clear();
        alloc.destroy(good);
    }
    const bad = try alloc.create(TestPeer);
    defer {
        bad.clear();
        alloc.destroy(bad);
    }
    try good.init_peer(0x31, 43_010, srv_id.node_id, rng);
    try bad.init_peer(0x32, 43_011, srv_id.node_id, rng);

    // Complete QUIC handshake for both peers first.
    const good_cli = &good.client;
    const good_ct = &good_cli.transport;
    const bad_cli = &bad.client;
    const bad_ct = &bad_cli.transport;
    var wire_buf: [quic.mtu]u8 = undefined;
    for (0..120) |_| {
        now_us += 20_000;
        for ([_]*TestPeer{ good, bad }) |p| {
            const ct = &p.client.transport;
            try ct.tick(now_us);
            for (0..4) |_| {
                const dg = try ct.send(&wire_buf, now_us) orelse break;
                try hub.receive(&srv_node.host, p.port, dg, now_us, rng);
            }
        }
        for (0..8) |_| {
            const dg = try hub.next(&srv_node.host, &wire_buf, now_us) orelse break;
            if (dg.port == good.port) try good_cli.receive(wire_buf[0..dg.bytes.len], now_us);
            if (dg.port == bad.port) try bad_cli.receive(wire_buf[0..dg.bytes.len], now_us);
        }
        if (good_ct.confirmed and bad_ct.confirmed) break;
    }
    try testing.expectEqual(@as(u32, 2), hub.count());

    // Bad peer writes malformed control-stream length garbage (0xff_ff_ff_ff) on Stream 0.
    const sid0 = try bad_ct.mux.open_stream(.bidi);
    _ = try bad_ct.mux.write_stream(sid0, &.{ 0xff, 0xff, 0xff, 0xff, 0xaa, 0xbb });
    const bad_dg = (try bad_ct.send(&wire_buf, now_us)).?;
    try hub.receive(&srv_node.host, bad.port, bad_dg, now_us, rng);
    _ = try hub.next(&srv_node.host, &wire_buf, now_us);
    _ = try hub.next(&srv_node.host, &wire_buf, now_us);
    try testing.expectEqual(@as(u32, 1), hub.count());
    try testing.expect(hub.stats().peer_errors >= 1);

    // Good peer finishes syncing to height 4 undisturbed.
    const only_good = [_]*TestPeer{good};
    const good_host = good.host_ptr();
    try pump_hub_and_peers(hub, &srv_node.host, &only_good, 4, rng, &now_us, 600);
    try testing.expectEqual(@as(u32, 4), good_host.catalog.height);

    // 3. Stalled handshake expires at handshake_timeout_us; idle peer expires at idle_timeout_us.
    const stalled = try alloc.create(TestPeer);
    defer {
        stalled.clear();
        alloc.destroy(stalled);
    }
    try stalled.init_peer(0x33, 43_012, srv_id.node_id, rng);
    const stalled_ct = &stalled.client.transport;
    const s_init = (try stalled_ct.send(&wire_buf, now_us)).?;
    try hub.receive(&srv_node.host, stalled.port, s_init, now_us, rng);
    try testing.expectEqual(@as(u32, 2), hub.count());
    try testing.expect(hub.next_deadline_us() != null);

    // Advance past handshake timeout (11 s): stalled expires on first next(), good stays active.
    const srv_host = &srv_node.host;
    now_us += handshake_timeout_us + 1_000_000;
    _ = try hub.next(srv_host, &wire_buf, now_us);
    try testing.expectEqual(@as(u32, 1), hub.count());
    try testing.expectEqual(@as(u64, 1), hub.stats().expired);

    // Advance past idle timeout (+6 s more): good expires too.
    now_us += 6 * std.time.us_per_s;
    _ = try hub.next(srv_host, &wire_buf, now_us);
    try testing.expectEqual(@as(u32, 0), hub.count());
    try testing.expectEqual(@as(u64, 2), hub.stats().expired);

    // 4. Active clear() drops all peers cleanly and allows fresh reuse.
    stalled.clear();
    try stalled.init_peer(0x34, 43_013, srv_id.node_id, rng);
    const s2_ct = &stalled.client.transport;
    const s2_init = (try s2_ct.send(&wire_buf, now_us)).?;
    try hub.receive(srv_host, stalled.port, s2_init, now_us, rng);
    try testing.expectEqual(@as(u32, 1), hub.count());
    hub.clear();
    try testing.expectEqual(@as(u32, 0), hub.count());
    try testing.expect(hub.next_deadline_us() == null);

    // 5. Stopped host and wrong network fail closed with explicit host errors.
    srv_host.stopped = true;
    try testing.expectError(
        error.RecoveryRequired,
        hub.next(srv_host, &wire_buf, now_us),
    );
    try testing.expectError(
        error.RecoveryRequired,
        hub.receive(srv_host, 43_099, &garbage, now_us, rng),
    );
    srv_host.stopped = false;
    srv_host.network = .testnet;
    try testing.expectError(
        error.WrongNetwork,
        hub.next(srv_host, &wire_buf, now_us),
    );
    try testing.expectError(
        error.WrongNetwork,
        hub.receive(srv_host, 43_099, &garbage, now_us, rng),
    );
    srv_host.network = .regtest;
}

test "seeded multi-peer fault simulation (drops, duplicates, noise) converges deterministically" {
    const alloc = testing.allocator;
    const srv_node = try alloc.create(TestNode);
    defer alloc.destroy(srv_node);
    try srv_node.open_regtest(0x04);
    try srv_node.mine_blocks(4, 500);

    const srv_id = try alloc.create(quic_tls.ZakuraIdentity);
    defer alloc.destroy(srv_id);
    try srv_id.init_in_place(@splat(0xdd));
    defer srv_id.wipe();

    const hub = try alloc.create(TrialHub);
    defer alloc.destroy(hub);
    hub.init(&srv_node.host, srv_id);
    defer hub.clear();

    var prng = std.Random.DefaultPrng.init(0x7a6b_6875_6204);
    const rng = prng.random();
    var peers: [3]*TestPeer = undefined;
    for (0..3) |i| {
        peers[i] = try alloc.create(TestPeer);
        try peers[i].init_peer(@intCast(0x40 + i), @intCast(44_000 + i), srv_id.node_id, rng);
    }
    defer for (peers) |p| {
        p.clear();
        alloc.destroy(p);
    };

    var wire_buf: [quic.mtu]u8 = undefined;
    var now_us: u64 = 100_000;
    for (0..1_200) |_| {
        now_us += 25_000;
        // Inject occasional random noise on unused ports.
        if (rng.intRangeLessThan(u8, 0, 16) == 0) {
            const nlen = rng.intRangeAtMost(usize, 1, 64);
            rng.bytes(wire_buf[0..nlen]);
            try hub.receive(&srv_node.host, 45_000, wire_buf[0..nlen], now_us, rng);
        }
        for (peers) |p| {
            try p.pump_client(4, now_us, rng);
            const ct = &p.client.transport;
            for (0..4) |_| {
                const dg = ct.send(&wire_buf, now_us) catch break orelse break;
                const roll = rng.intRangeLessThan(u8, 0, 20);
                if (roll == 0) continue; // 5% drop
                try hub.receive(&srv_node.host, p.port, dg, now_us, rng);
                if (roll == 1) try hub.receive(&srv_node.host, p.port, dg, now_us, rng); // 5% dup
            }
        }
        for (0..12) |_| {
            const dg = try hub.next(&srv_node.host, &wire_buf, now_us) orelse break;
            const roll = rng.intRangeLessThan(u8, 0, 20);
            if (roll == 0) continue; // 5% drop
            for (peers) |p| {
                if (p.port == dg.port) {
                    const cli = &p.client;
                    cli.receive(wire_buf[0..dg.bytes.len], now_us) catch {};
                    if (roll == 1) cli.receive(wire_buf[0..dg.bytes.len], now_us) catch {};
                    break;
                }
            }
        }
        var converged = true;
        for (peers) |p| {
            const lnk = &p.link;
            if (!p.link_started or !lnk.complete()) converged = false;
        }
        if (converged) break;
    }

    const srv_host = &srv_node.host;
    for (peers) |p| {
        const ph = p.host_ptr();
        try testing.expectEqual(@as(u32, 4), ph.catalog.height);
        try testing.expectEqualSlices(u8, &srv_host.catalog.tip(), &ph.catalog.tip());
    }
    for (peers) |p| try testing.expect(p.link_started and p.link.complete());
    try testing.expectEqual(@as(u32, 3), hub.count());
}
