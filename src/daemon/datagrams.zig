//! Private UDP boundary for independent, simultaneous p2p-v2 sessions.
//! All retransmission, flow control and deadlines live in the pure hub.
const std = @import("std");
const assert = std.debug.assert;
const p = std.posix;
const net = @import("socket.zig");
const quic = @import("../quic/root.zig").connection;
const tls = @import("../quic/root.zig").tls;
const Hub = @import("udp/hub.zig").Hub;
const Host = @import("../node/root.zig").host.Production;
const PeerInfo = @import("../rpc/root.zig").wire.PeerInfo;
const DiscoveryInfo = @import("../rpc/root.zig").wire.DiscoveryInfo;
const discovery = @import("../p2p/root.zig").discovery_session;
const local_record = @import("../p2p/root.zig").discovery_local;
const attachment = @import("../p2p/root.zig").v2_link_discovery;
const paths = @import("path.zig");
const endpoint = @import("../p2p/root.zig").endpoint;
const quantum = 32;
const dial_mod = @import("udp/dial.zig");
const Service = @import("../node/root.zig").service.Production;
const Relay = @import("../p2p/root.zig").v2_relay_link.Production;
const Ids = @import("../mempool/root.zig").pool.Ids;
pub const capacity = Hub.max_peers + 1;

pub const Endpoint = struct {
    hub: Hub,
    dial: dial_mod.Dial,
    relays: [Hub.max_peers]Relay,
    directory: discovery.Book,
    publisher: local_record.Local,
    inbound: [Hub.max_peers]discovery.Session,
    outbound: discovery.Session,
    propagation: @import("../p2p/root.zig").v2_link_bp.Storage,
    pruned_at: u64,
    dial_first: bool,
    identity: tls.ZakuraIdentity,
    fd: p.socket_t,
    path: paths.Path,
    port: u16,
    node_id: [64]u8,
    inbox: [quic.max_datagram]u8,
    outbox: [quic.mtu]u8,
    labels: [capacity][endpoint.max_formatted_len]u8,
    peers: [capacity]PeerInfo,
    reschedule: bool,

    pub fn init(self: *Endpoint, owner: *Service, dir: std.fs.Dir, port: u16) !void {
        const flags = p.SOCK.DGRAM | p.SOCK.NONBLOCK | p.SOCK.CLOEXEC;
        self.fd = try p.socket(p.AF.INET, flags, p.IPPROTO.UDP);
        errdefer p.close(self.fd);
        var local = net.address(port);
        var len = local.getOsSockLen();
        try p.bind(self.fd, &local.any, len);
        try p.getsockname(self.fd, &local.any, &len);
        self.port = local.getPort();
        var seed: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        const log = &owner.host.log;
        try @import("identity_store.zig").open(dir, .{
            .network = log.network(),
            .journal_id = log.journal_id(),
        }, std.crypto.random, &seed);
        const identity = &self.identity;
        errdefer identity.wipe();
        try identity.init_in_place(seed);
        self.node_id = std.fmt.bytesToHex(identity.node_id, .lower);
        self.publisher = .{};
        self.pruned_at = 0;
        self.hub.init(owner.host, identity);
        self.hub.enable_relay(owner, &self.relays);
        self.dial_first = true;
        self.path = .{};
        try self.dial.init_scoped(owner, identity, std.crypto.random.int(u64), .any_unicast);
        self.reschedule = false;
        assert(self.port != 0);
        assert(port == 0 or self.port == port);
    }

    pub fn enable_propagation(self: *Endpoint) !void {
        comptime assert(capacity == @import("../p2p/root.zig").v2_link_bp.max_peers);
        const dial = &self.dial;
        const owner = dial.owner;
        if (!owner.host.head.modern) return error.ModernRegtestOnly;
        assert(self.hub.count() == 0);
        assert(owner.template_source == null);
        const storage = &self.propagation;
        const identity = &self.identity;
        storage.init(identity.node_id);
        const shared = &storage.mesh;
        owner.template_source = shared.publisher.template_source();
        self.hub.propagation = storage;
        self.dial.propagation = storage;
    }

    pub fn enable_discovery(self: *Endpoint, dir: std.fs.Dir, seconds: u64) !void {
        assert(self.port != 0 and self.fd >= 0);
        const publisher = &self.publisher;
        const hub = &self.hub;
        try publisher.init(&self.directory, &self.identity, .{
            .dir = dir,
            .network = hub.network,
            .port = self.port,
        }, seconds, std.crypto.random);
        hub.enable_discovery(&self.directory, &self.inbound);
        self.dial.enable_discovery(&self.directory, &self.outbound);
        assert(self.directory.local_record() != null);
    }

    fn maintain_discovery(self: *Endpoint, seconds: u64) !void {
        const publisher = &self.publisher;
        if (!publisher.initialized) return;
        const hub = &self.hub;
        assert(hub.directory == &self.directory);
        if (seconds != self.pruned_at) {
            _ = self.directory.prune_expired(seconds);
            self.pruned_at = seconds;
        }
        if (!publisher.is_fresh(seconds)) {
            _ = try publisher.renew(&self.directory, &self.identity, seconds, std.crypto.random);
        }
        assert(publisher.next_renew_at() > seconds);
    }

    pub fn close(self: *Endpoint) void {
        assert(self.fd >= 0);
        self.path.close();
        self.hub.clear();
        self.dial.clear();
        self.identity.wipe();
        p.close(self.fd);
        self.fd = -1;
        assert(self.fd == -1);
    }

    pub fn accept_path(self: *Endpoint, events: i16, now: u64) !void {
        assert(self.port != 0);
        const remote = &self.path;
        assert(remote.fd != self.fd);
        try remote.receive(&self.dial, events, now, quantum);
    }

    pub fn interest(self: *const Endpoint) net.Poll {
        assert(self.fd >= 0);
        assert(self.port != 0);
        return .{ .fd = self.fd, .events = net.input, .revents = 0 };
    }

    pub fn wait_ms(self: *const Endpoint, now: u64, limit: u64) u64 {
        assert(limit > 0);
        if (self.reschedule) return 0;
        const other = self.dial.next_deadline_us() orelse std.math.maxInt(u64);
        const deadline = @min(self.hub.next_deadline_us() orelse other, other);
        const remain = deadline -| now;
        const ms = remain / std.time.us_per_ms;
        assert(ms <= remain);
        // Poll works in whole milliseconds. Never spin on a past ACK deadline.
        return @min(limit, @max(1, ms));
    }

    fn receive(self: *Endpoint, host: *Host, now: u64) !bool {
        var source = net.address(0);
        var len = source.getOsSockLen();
        const n = p.recvfrom(self.fd, &self.inbox, p.MSG.DONTWAIT, &source.any, &len) catch |err|
            switch (err) {
                error.WouldBlock, error.ConnectionRefused => return false,
                else => return err,
            };
        if (len != source.getOsSockLen() or source.any.family != p.AF.INET) return true;
        const port = source.getPort();
        if (port == 0 or !source.eql(net.address(port))) return true;
        assert(n <= self.inbox.len);
        if (self.dial.claims(port)) {
            try self.dial.receive(port, self.inbox[0..n], now, std.crypto.random);
        } else {
            try self.hub.receive(host, port, self.inbox[0..n], now, std.crypto.random);
        }
        assert(self.hub.count() <= capacity);
        return true;
    }

    pub fn announce(self: *Endpoint, ids: Ids) void {
        assert(self.port != 0);
        assert(self.fd >= 0);
        self.hub.announce(ids);
        self.dial.announce(ids);
        self.reschedule = true;
    }

    fn next(self: *Endpoint, host: *Host, us: u64, seconds: u64) !?dial_mod.Datagram {
        assert(self.fd >= 0);
        const dial = &self.dial;
        assert(dial.owner.host == host);
        for (0..2) |_| {
            const outgoing = self.dial_first;
            self.dial_first = !self.dial_first;
            const dg = if (outgoing)
                try self.dial.next(&self.outbox, us, seconds, std.crypto.random)
            else
                try self.hub.next(host, &self.outbox, us);
            if (dg) |packet| return packet;
        }
        return null;
    }

    pub fn advance(self: *Endpoint, host: *Host, now: u64, seconds: u64, events: i16) !void {
        defer self.path.prune(&self.dial);
        try self.maintain_discovery(seconds);
        self.hub.wall_seconds = seconds;
        if (events & (net.fatal | net.hup) != 0) return error.DatagramFailed;
        if (events & net.input != 0) {
            for (0..quantum) |_| if (!try self.receive(host, now)) break;
        }
        self.reschedule = false;
        for (0..quantum) |_| {
            const dg = try self.next(host, now, seconds) orelse return;
            assert(dg.bytes.len <= self.outbox.len);
            if (dg.outbound) |target| {
                assert(target.port == dg.port);
                if (!paths.shared(target)) {
                    self.path.send(target, dg.bytes);
                    continue;
                }
            }
            const address = net.address(dg.port);
            const sent = p.sendto(
                self.fd,
                dg.bytes,
                p.MSG.DONTWAIT | p.MSG.NOSIGNAL,
                &address.any,
                address.getOsSockLen(),
            ) catch |err| switch (err) {
                // QUIC has already registered the datagram in its loss window.
                error.WouldBlock, error.ConnectionRefused => return,
                else => return err,
            };
            assert(sent == dg.bytes.len);
        }
        self.reschedule = true;
    }

    fn discovery_info(self: *Endpoint, ctl: *const attachment.Attachment) ?DiscoveryInfo {
        const session = ctl.session() orelse return null;
        assert(ctl.directory == &self.directory);
        const progress = session.stats();
        const entry = self.directory.get(session.peer_id);
        assert(entry == null or !entry.?.is_local);
        return .{
            .hello_verified = progress.hellos_accepted > 0 and entry != null and entry.?.confirmed,
            .remote_sequence = if (entry) |e| e.sequence else null,
            .peers_received = progress.peers_received,
            .records_imported = progress.records_imported,
            .services_received = progress.services_received,
            .known_peers = self.directory.count(),
        };
    }

    pub fn info(self: *Endpoint) []const PeerInfo {
        var n: u32 = 0;
        const hub = &self.hub;
        for (&hub.slots) |*slot| {
            if (slot.stage != .serving) continue;
            const addr = std.fmt.bufPrint(&self.labels[n], "127.0.0.1:{d}", .{
                slot.port,
            }) catch unreachable;
            const link = &slot.peer;
            self.peers[n] = .{
                .addr = addr,
                .inbound = true,
                .subver = "p2p-v2/5",
                .bpv1 = link.propagation.stats(),
                .discovery = self.discovery_info(&link.discovery_ctl),
            };
            n += 1;
        }
        assert(n <= hub.count());
        if (self.dial.is_following()) {
            const target = self.dial.active_endpoint().?;
            const remote = endpoint.from_peer(target) catch unreachable;
            const addr = endpoint.format(remote, &self.labels[n]) catch unreachable;
            const link = &self.dial.peer;
            self.peers[n] = .{
                .addr = addr,
                .inbound = false,
                .subver = "p2p-v2/5",
                .bpv1 = link.propagation.stats(),
                .discovery = self.discovery_info(&link.discovery_ctl),
            };
            n += 1;
        }
        assert(n <= capacity);
        return self.peers[0..n];
    }
};
