//! Fixed connection slots. No request may retain a borrowed block, pool entry
//! or RPC object across a poll boundary. Only owned, encoded bytes can wait.
//!
//! Loopback-only inbound P2P/RPC listeners (`127.0.0.1`) with optional explicit
//! numeric outbound TCP upstream (`std.net.Address`, IPv4 or IPv6, no auto-dial).
//! Non-`127.0.0.1` peers carry exact remote `version.addr_recv`, advertise no
//! local listener port (`0.0.0.0:0`), and detach loopback discovery (`directory = null`)
//! so loopback/private addresses are never announced or relayed.
//!
//! Provenance:
//! - Numeric endpoint formatting/conversion via `src/p2p/peers/endpoint.zig` (IETF RFC 1122,
//!   4291, 5952, 6890, Simplified BSD License).
//! - Legacy TCP `version`/`getaddr`/`addr` semantics via `src/p2p/legacy/peer.zig`,
//!   `src/p2p/legacy/discovery.zig`, and `src/p2p/legacy/relay_driver.zig` (Bitcoin/Zcash P2P,
//!   MIT).
const std = @import("std");
const assert = std.debug.assert;
const endpoint = @import("../p2p/root.zig").endpoint;
const rpc = @import("../rpc/root.zig").server;
const wire = @import("../wire/root.zig").legacy;
const peer = @import("../p2p/root.zig").peer;
const discovery = @import("../p2p/root.zig").peer_discovery;
const net = @import("socket.zig");
const relay = @import("../p2p/root.zig").relay_driver;
const node = @import("../node/root.zig").host;
const service = @import("../node/root.zig").service;
const tx = @import("../p2p/root.zig").tx_relay;
const transport = @import("tcp.zig");
const driver = @import("../p2p/root.zig").driver;
const Service = service.Production;
const Endpoint = @import("datagrams.zig").Endpoint;
const PeerInfo = @import("../rpc/root.zig").wire.PeerInfo;
const Clock = driver.Clock;
const journal = @import("../storage/root.zig").journal;
pub const connections = 6;
pub const clients = 4;
const peer_idle_ms = peer.heartbeat_ms + peer.pong_ms + 1_000;

comptime {
    assert(endpoint.max_formatted_len == 47);
    assert(endpoint.max_formatted_len <= std.math.maxInt(u8));
}

fn is_local_ipv4(target: discovery.Endpoint) bool {
    comptime assert(@sizeOf([4]u8) == 4);
    assert(target.port != 0);
    return switch (target.ip) {
        .v4 => |octets| std.mem.eql(u8, &octets, &.{ 127, 0, 0, 1 }),
        .v6 => false,
    };
}

fn version_remote_addr(target: discovery.Endpoint) wire.NetAddr {
    assert(target.port != 0);
    const result = wire.NetAddr{
        .services = 0,
        .ip = discovery.wire_ip_from_endpoint(target),
        .port = target.port,
    };
    assert(result.port == target.port);
    return result;
}

fn validate_upstream(port: u16, upstream: ?std.net.Address) !void {
    assert(port != 0);
    const target = upstream orelse return;
    const ep = try endpoint.to_peer(target);
    if (is_local_ipv4(ep) and ep.port == port) return error.SelfConnection;
    assert(ep.port != 0);
}

fn format_label(address: std.net.Address, dst: *[endpoint.max_formatted_len]u8) !u8 {
    const formatted = try endpoint.format(address, dst);
    assert(formatted.ptr == dst);
    assert(formatted.len > 0 and formatted.len <= dst.len);
    return @intCast(formatted.len);
}

fn configure_relay(
    comptime Host: type,
    engine: *relay.Relay(Host),
    owner: *service.Service(Host),
    remote_ep: discovery.Endpoint,
    port: u16,
    nonce: u64,
    inbound: bool,
    directory: *discovery.DefaultDirectory,
) void {
    const local_loopback = is_local_ipv4(remote_ep);
    assert(!inbound or local_loopback);
    const role: driver.Role = if (inbound) .serve else .{ .follow = null };
    const announce_port: u16 = if (local_loopback) port else 0;
    engine.init(owner, role, nonce, announce_port);
    engine.remote = remote_ep;
    engine.base.session.config.remote = version_remote_addr(remote_ep);
    if (local_loopback) {
        engine.directory = directory;
    } else {
        engine.directory = null;
        engine.gossip.config.allow_outbound_crawl = false;
        engine.gossip.config.serve_getaddr = false;
    }
    assert(engine.remote.?.eql(remote_ep));
    assert(local_loopback or engine.directory == null);
}

const Http = struct {
    io: net.Channel,
    input: [rpc.max_in]u8,
    output: [rpc.max_out]u8,
    count: u32,

    fn advance(
        self: *Http,
        events: i16,
        when: Clock,
        owner: *Service,
        work: *rpc.Workspace,
        auth: *const rpc.Cookie,
        addresses: []const PeerInfo,
    ) !void {
        assert(self.count <= self.input.len);
        if (try self.io.progress(events, when.ms)) return self.close();
        if (events & net.input == 0) return;
        const n = try self.io.read(self.input[self.count..]);
        if (n == 0) return;
        self.count += n;
        const bytes = try work.handle(
            owner,
            auth,
            self.input[0..self.count],
            &self.output,
            when.seconds,
            addresses,
        ) orelse return;
        assert(bytes.len != 0);
        self.io.write(bytes, when.ms);
    }

    fn close(self: *Http) void {
        assert(self.count <= self.input.len);
        self.io.close();
        std.crypto.secureZero(u8, self.input[0..self.count]);
        self.count = 0;
        assert(!self.io.active());
    }
};

const Peer = struct {
    io: net.Channel,
    engine: relay.Relay(node.Production),
    decoder: peer.Decoder,
    buffer: transport.Memory,
    label: [endpoint.max_formatted_len]u8,
    label_len: u8,
    inbound: bool,
    updated: u64,
    partial_deadline: u64,

    fn start(
        self: *Peer,
        owner: *Service,
        when: Clock,
        remote: net.Remote,
        address: std.net.Address,
        port: u16,
        nonce: u64,
        inbound: bool,
        directory: *discovery.DefaultDirectory,
    ) !void {
        assert(nonce != 0);
        assert(port != 0);
        self.io.open(remote, when.ms);
        errdefer {
            self.io.close();
            self.label_len = 0;
        }
        const remote_ep = try endpoint.to_peer(address);
        assert(remote.port == remote_ep.port);
        self.label_len = try format_label(address, &self.label);
        self.inbound = inbound;
        self.updated = owner.changes;
        self.partial_deadline = 0;
        self.decoder = peer.Decoder.init(owner.host.network, &self.buffer.inbox);
        configure_relay(
            node.Production,
            &self.engine,
            owner,
            remote_ep,
            port,
            nonce,
            inbound,
            directory,
        );
        try self.enqueue(try self.engine.start(when, &self.buffer.payload), when.ms);
        assert(self.io.queue.len > 0);
    }

    fn close(self: *Peer) void {
        assert(self.label_len <= self.label.len);
        if (self.io.active()) {
            const base = &self.engine.base;
            if (base.owner) |owner| base.release_fork(owner.host);
        }
        self.io.close();
        self.label_len = 0;
        assert(!self.io.active());
    }

    fn enqueue(self: *Peer, message: peer.Message, now: u64) !void {
        const bytes = try message.encode(self.decoder.network, &self.buffer.outbox);
        assert(bytes.ptr == &self.buffer.outbox);
        assert(bytes.len <= peer.max_frame);
        self.io.write(bytes, now);
    }

    fn outbound(self: *Peer, owner: *Service, when: Clock, nonce: u64) !void {
        assert(self.io.queue.len == 0);
        const out = &self.buffer.payload;
        if (try self.engine.more(owner, out)) |msg| return self.enqueue(msg, when.ms);
        if (try self.engine.tick(when, nonce, out)) |msg| return self.enqueue(msg, when.ms);
        if (self.updated == owner.changes) return;
        const session = self.engine.session();
        if (session.phase != .ready) return;
        const item = wire.InventoryItem{ .block = owner.host.catalog.tip() };
        const inv = try wire.write_inventory(out, &.{item}, session.limits);
        try self.enqueue(.{ .command = "inv", .payload = inv }, when.ms);
        self.updated = owner.changes;
        assert(self.io.queue.len > 0);
    }

    fn advance(self: *Peer, events: i16, when: Clock, owner: *Service, nonce: u64) !void {
        if (self.partial_deadline != 0 and when.ms >= self.partial_deadline) {
            return error.Stalled;
        }
        if (try self.io.progress(events, when.ms)) self.io.expires = when.ms +| peer_idle_ms;
        if (self.io.queue.len != 0) return;
        if (events & net.input != 0) try self.receive(owner, when);
        assert(self.io.active());
        if (self.io.queue.len == 0) try self.outbound(owner, when, nonce);
        assert(self.decoder.filled <= self.decoder.expected);
    }

    fn receive(self: *Peer, owner: *Service, when: Clock) !void {
        const n = try self.io.read(self.decoder.writable());
        if (n == 0) return;
        if (self.decoder.filled == 0) self.partial_deadline = when.ms +| 15_000;
        if (!try self.decoder.received(n)) return;
        defer self.decoder.release();
        self.partial_deadline = 0;
        self.io.expires = when.ms +| peer_idle_ms;
        const before = owner.changes;
        const message = try self.engine.receive(
            owner,
            try self.decoder.frame(),
            when,
            &self.buffer.payload,
        );
        try owner.refresh();
        // A peer that just gave us a block already knows the new tip.
        if (before != owner.changes) self.updated = owner.changes;
        if (message) |msg| try self.enqueue(msg, when.ms);
        assert(self.decoder.filled == self.decoder.expected);
        assert(self.io.expires > when.ms);
    }

    fn info(self: *const Peer) PeerInfo {
        const remote = self.engine.session();
        assert(self.io.active());
        assert(self.label_len > 0 and self.label_len <= self.label.len);
        return .{
            .addr = self.label[0..self.label_len],
            .inbound = self.inbound,
            .version = remote.limits.protocol_version,
            .starting_height = remote.remote_height,
        };
    }
};

pub const Slots = struct {
    peers: [connections]Peer,
    directory: discovery.DefaultDirectory,
    requests: [clients]Http,
    work: rpc.Workspace,
    owner: *Service,
    nonce: u64,
    port: u16,
    upstream: ?std.net.Address,
    next_dial: u64,
    errors: u64,

    pub fn init(
        self: *Slots,
        owner: *Service,
        port: u16,
        upstream: ?std.net.Address,
        now: u32,
    ) !void {
        assert(port != 0);
        try validate_upstream(port, upstream);
        self.work.init();
        self.owner = owner;
        self.port = port;
        self.upstream = upstream;
        self.nonce = std.crypto.random.int(u64) | 1;
        try self.directory.init(.{ .scope = .loopback_only, .seed = self.nonce });
        const local = discovery.Endpoint.init_v4(.{ 127, 0, 0, 1 }, port);
        try self.directory.register_local_listener(local, wire.service_network, now);
        self.errors = 0;
        self.next_dial = 0;
        for (&self.peers) |*slot| {
            slot.io = .{};
            slot.label_len = 0;
        }
        for (&self.requests) |*http| {
            http.io = .{};
            http.count = 0;
        }
        const first = &self.peers[0];
        assert(!first.io.active());
        assert(first.label_len == 0);
    }

    pub fn close(self: *Slots) void {
        for (&self.peers) |*slot| slot.close();
        for (&self.requests) |*http| http.close();
        assert(!self.peers[0].io.active());
        assert(!self.requests[0].io.active());
    }

    pub fn accept(self: *Slots, remote: net.Remote, when: Clock, api: bool) !void {
        assert(remote.port > 0);
        assert(!remote.connecting);
        if (api) {
            for (&self.requests) |*http| {
                if (http.io.active()) continue;
                assert(http.count == 0);
                return http.io.open(remote, when.ms);
            }
        } else {
            const start: usize = @intFromBool(self.upstream != null);
            const remote_addr = net.address(remote.port);
            for (self.peers[start..]) |*slot| {
                if (slot.io.active()) continue;
                return slot.start(
                    self.owner,
                    when,
                    remote,
                    remote_addr,
                    self.port,
                    self.nonce,
                    true,
                    &self.directory,
                );
            }
        }
        std.posix.close(remote.fd);
        self.errors +|= 1;
    }

    pub fn connect(self: *Slots, when: Clock) void {
        const first = &self.peers[0];
        const target = self.upstream orelse return;
        if (first.io.active() or when.ms < self.next_dial) return;
        assert(!target.eql(net.address(self.port)));
        self.next_dial = when.ms +| 2_000;
        const remote = net.dial_address(target) catch return;
        first.start(
            self.owner,
            when,
            remote,
            target,
            self.port,
            self.nonce,
            false,
            &self.directory,
        ) catch {
            self.errors +|= 1;
        };
        assert(self.next_dial >= when.ms);
    }

    pub fn interests(self: *const Slots, fds: *[clients + connections]net.Poll) void {
        for (&self.peers, 0..) |*slot, i| fds[i] = slot.io.interest();
        for (&self.requests, connections..) |*http, i| fds[i] = http.io.interest();
        const peer_io = &self.peers[0].io;
        const client_io = &self.requests[0].io;
        assert(fds[0].fd == peer_io.fd);
        assert(fds[connections].fd == client_io.fd);
    }

    fn announce(self: *Slots, udp: *Endpoint) !void {
        const owner = self.owner;
        try owner.refresh();
        for (owner.drain_announcements()) |ids| {
            const entry = owner.raw_transaction(ids.txid) orelse unreachable;
            assert(std.mem.eql(u8, &entry.ids.txid, &ids.txid));
            assert(entry.raw.len > 0);
            udp.announce(ids);
            const id = tx.TxId.from_pool_entry(&entry);
            for (&self.peers) |*slot| {
                if (slot.io.active() and slot.engine.session().phase == .ready) {
                    slot.engine.announce(id);
                }
            }
        }
    }

    pub fn advance(
        self: *Slots,
        fds: *const [clients + connections]net.Poll,
        when: Clock,
        cookie: *const rpc.Cookie,
        udp: *Endpoint,
    ) !void {
        try self.announce(udp);
        const quic_peers = udp.info();
        const extra = @import("datagrams.zig").capacity;
        assert(quic_peers.len <= extra);
        var info: [connections + extra]PeerInfo = undefined;
        var count: u32 = 0;
        const ping = std.crypto.random.int(u64) | 1;
        for (&self.peers, 0..) |*slot, i| {
            if (!slot.io.active()) continue;
            assert(slot.io.fd == fds[i].fd);
            slot.advance(fds[i].revents, when, self.owner, ping) catch |err| {
                slot.close();
                if (err != error.PeerLost) self.errors +|= 1;
            };
            try self.announce(udp);
            if (slot.io.active()) {
                info[count] = slot.info();
                count += 1;
            }
        }
        assert(count <= connections);
        @memcpy(info[count..][0..quic_peers.len], quic_peers);
        count += @intCast(quic_peers.len);
        for (&self.requests, connections..) |*http, i| {
            if (!http.io.active() or fds[i].revents == 0 and when.ms < http.io.expires) continue;
            assert(http.io.fd == fds[i].fd);
            http.advance(
                fds[i].revents,
                when,
                self.owner,
                &self.work,
                cookie,
                info[0..count],
            ) catch {
                http.close();
                self.errors +|= 1;
            };
            try self.announce(udp);
        }
    }
};

const TestRig = struct {
    const disk_bytes: u32 = 64 * 1024;
    const now_sec: u32 = 1_800_000_000;

    host: node.Trial,
    host_mem: node.Trial.Memory,
    svc: service.Trial,
    svc_mem: service.Memory,
    engine: relay.Trial,
    directory: discovery.DefaultDirectory,
    out: driver.Buffer,
    remote_buf: [512]u8,
    staged: [disk_bytes]u8,
    durable: [disk_bytes]u8,
    disk: journal.FaultStore,

    fn open(self: *TestRig, local_port: u16) !void {
        assert(local_port != 0);
        self.disk = journal.FaultStore.init(&self.staged, &self.durable);
        try self.host.open(&self.host_mem, &self.disk, .regtest, @splat(1), now_sec);
        try self.svc.init(&self.host, &self.svc_mem, 7);
        try self.directory.init(.{ .scope = .loopback_only, .seed = 11 });
        const local = discovery.Endpoint.init_v4(.{ 127, 0, 0, 1 }, local_port);
        try self.directory.register_local_listener(local, wire.service_network, now_sec);
        const private_peer = discovery.Endpoint.init_v4(.{ 127, 0, 0, 1 }, 19_999);
        try self.directory.record_direct_peer(private_peer, wire.service_network, now_sec);
        assert(self.directory.count() == 2);
    }

    fn handshake(self: *TestRig, remote_nonce: u64, when: Clock) !void {
        assert(remote_nonce != 0);
        const peer_ver = wire.Version{
            .version = peer.local_version,
            .services = wire.service_network,
            .timestamp = when.seconds,
            .addr_recv = wire.NetAddr.ipv4(0, .{ 127, 0, 0, 1 }, 0),
            .addr_from = wire.NetAddr.ipv4(wire.service_network, .{ 0, 0, 0, 0 }, 0),
            .nonce = remote_nonce,
            .user_agent = "/test-peer/",
            .start_height = 0,
            .relay = true,
        };
        const limits = self.engine.session().limits;
        const ver_payload = try wire.write_version(&self.remote_buf, &peer_ver, limits);
        const ack = try self.engine.receive(&self.svc, .{
            .command = "version",
            .payload = ver_payload,
            .consumed = @intCast(ver_payload.len + wire.header_bytes),
        }, when, &self.out);
        try std.testing.expect(ack != null and std.mem.eql(u8, ack.?.command, "verack"));
        _ = try self.engine.receive(&self.svc, .{
            .command = "verack",
            .payload = "",
            .consumed = wire.header_bytes,
        }, .{ .ms = when.ms + 5, .seconds = when.seconds }, &self.out);
        assert(self.engine.session().phase == .ready);
    }
};

fn check_remote_privacy(rig: *TestRig, target_text: []const u8, local_port: u16) !void {
    const testing = std.testing;
    const addr = try endpoint.parse(target_text);
    const ep = try endpoint.to_peer(addr);
    assert(!is_local_ipv4(ep));

    var label: [endpoint.max_formatted_len]u8 = undefined;
    const len = try format_label(addr, &label);
    try testing.expectEqualStrings(target_text, label[0..len]);

    configure_relay(node.Trial, &rig.engine, &rig.svc, ep, local_port, 101, false, &rig.directory);
    try testing.expect(rig.engine.directory == null);
    try testing.expect(rig.engine.remote.?.eql(ep));

    const when = Clock{ .ms = 1_000, .seconds = TestRig.now_sec };
    const start_msg = try rig.engine.start(when, &rig.out);
    try testing.expectEqualStrings("version", start_msg.command);
    const decoded = try wire.read_version(start_msg.payload, rig.engine.session().limits);
    try testing.expectEqualSlices(u8, &discovery.wire_ip_from_endpoint(ep), &decoded.addr_recv.ip);
    try testing.expectEqual(ep.port, decoded.addr_recv.port);
    try testing.expectEqual(@as(u16, 0), decoded.addr_from.port);
    try testing.expectEqual(@as(u64, 0), decoded.services);
    try testing.expectEqualSlices(
        u8,
        &wire.NetAddr.ipv4(0, .{ 0, 0, 0, 0 }, 0).ip,
        &decoded.addr_from.ip,
    );

    try rig.handshake(202, .{ .ms = 1_010, .seconds = TestRig.now_sec });
    try testing.expectEqual(@as(u16, 2), rig.directory.count());

    // Inbound getaddr from explicit non-127.0.0.1 remote must return zero addresses.
    const reply = try rig.engine.receive(&rig.svc, .{
        .command = "getaddr",
        .payload = "",
        .consumed = wire.header_bytes,
    }, .{ .ms = 1_020, .seconds = TestRig.now_sec }, &rig.out);
    try testing.expect(reply != null);
    try testing.expectEqualStrings("addr", reply.?.command);
    try testing.expectEqualSlices(u8, &.{0}, reply.?.payload);

    // Inbound addr from remote must not mutate local loopback directory or trigger relay.
    var gossip_buf: [64]u8 = undefined;
    const gossip_entry = [_]discovery.AddrEntry{.{
        .timestamp = TestRig.now_sec,
        .services = wire.service_network,
        .endpoint = discovery.Endpoint.init_v4(.{ 127, 0, 0, 1 }, 21_111),
    }};
    const addr_payload = try discovery.write_addr_payload(&gossip_buf, &gossip_entry);
    const ignored = try rig.engine.receive(&rig.svc, .{
        .command = "addr",
        .payload = addr_payload,
        .consumed = @intCast(addr_payload.len + wire.header_bytes),
    }, .{ .ms = 1_030, .seconds = TestRig.now_sec }, &rig.out);
    try testing.expect(ignored == null);
    try testing.expectEqual(@as(u16, 2), rig.directory.count());

    // Tick before heartbeat must not emit outbound getaddr to non-127.0.0.1 remote.
    const ticked = try rig.engine.tick(.{ .ms = 2_000, .seconds = TestRig.now_sec }, 303, &rig.out);
    try testing.expect(ticked == null);
    assert(rig.engine.directory == null);
}

test "daemon_clients: upstream validation and canonical label persistence up to max_formatted_len" {
    const testing = std.testing;
    const local_port: u16 = 8233;

    try validate_upstream(local_port, null);
    try validate_upstream(local_port, try endpoint.parse("127.0.0.1:8234"));
    try validate_upstream(local_port, try endpoint.parse("127.0.0.2:8233"));
    try validate_upstream(local_port, try endpoint.parse("[::1]:8233"));
    try validate_upstream(local_port, try endpoint.parse("198.51.100.7:8233"));
    try validate_upstream(local_port, try endpoint.parse("[2001:db8::7]:8233"));

    try testing.expectError(
        error.SelfConnection,
        validate_upstream(local_port, try endpoint.parse("127.0.0.1:8233")),
    );
    try testing.expectError(
        error.InvalidPort,
        validate_upstream(local_port, std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 0)),
    );
    try testing.expectError(
        error.DisallowedAddress,
        validate_upstream(local_port, std.net.Address.initIp4(.{ 0, 0, 0, 0 }, 8233)),
    );
    try testing.expectError(
        error.DisallowedAddress,
        validate_upstream(local_port, std.net.Address.initIp4(.{ 224, 0, 0, 1 }, 8233)),
    );
    try testing.expectError(
        error.DisallowedAddress,
        validate_upstream(local_port, std.net.Address.initIp4(.{ 255, 255, 255, 255 }, 8233)),
    );
    const mapped = std.net.Address.initIp6(
        .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1 },
        8233,
        0,
        0,
    );
    try testing.expectError(error.V4MappedV6Disallowed, validate_upstream(local_port, mapped));
    const scoped = std.net.Address.initIp6(
        .{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        8233,
        0,
        3,
    );
    try testing.expectError(error.ScopeIdDisallowed, validate_upstream(local_port, scoped));
    var bad_family: std.net.Address = std.mem.zeroes(std.net.Address);
    bad_family.any.family = std.posix.AF.UNIX;
    try testing.expectError(error.UnsupportedFamily, validate_upstream(local_port, bad_family));

    const max_v6_text = "[2fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535";
    comptime assert(max_v6_text.len == endpoint.max_formatted_len);
    const max_v6 = try endpoint.parse(max_v6_text);
    var label: [endpoint.max_formatted_len]u8 = undefined;
    const n = try format_label(max_v6, &label);
    try testing.expectEqual(@as(u8, endpoint.max_formatted_len), n);
    try testing.expectEqualStrings(max_v6_text, label[0..n]);
}

test "daemon_clients: Slots.init validates optional numeric upstream and keeps null disabled" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const slots = try alloc.create(Slots);
    defer alloc.destroy(slots);
    var dummy_owner: Service = undefined;

    try slots.init(&dummy_owner, 8233, null, TestRig.now_sec);
    try testing.expect(slots.upstream == null);
    try testing.expectEqual(@as(u16, 1), slots.directory.count());
    slots.connect(.{ .ms = 100, .seconds = TestRig.now_sec });
    try testing.expect(!slots.peers[0].io.active());
    try testing.expectEqual(@as(u64, 0), slots.errors);

    const self_addr = try endpoint.parse("127.0.0.1:8233");
    try testing.expectError(
        error.SelfConnection,
        slots.init(&dummy_owner, 8233, self_addr, TestRig.now_sec),
    );
    try testing.expectError(
        error.DisallowedAddress,
        slots.init(
            &dummy_owner,
            8233,
            std.net.Address.initIp4(.{ 0, 0, 0, 0 }, 8233),
            TestRig.now_sec,
        ),
    );

    const remote_v4 = try endpoint.parse("198.51.100.7:8233");
    try slots.init(&dummy_owner, 8233, remote_v4, TestRig.now_sec);
    try testing.expect(slots.upstream.?.eql(remote_v4));

    const remote_v6 = try endpoint.parse("[2001:db8::7]:8233");
    try slots.init(&dummy_owner, 8233, remote_v6, TestRig.now_sec);
    try testing.expect(slots.upstream.?.eql(remote_v6));
}

test "daemon_clients: non-127.0.0.1 remotes get exact version and zero loopback leakage" {
    const alloc = std.testing.allocator;
    const rig = try alloc.create(TestRig);
    defer alloc.destroy(rig);
    try rig.open(18_233);

    const targets = [_][]const u8{
        "127.0.0.2:18233",
        "[::1]:18233",
        "198.51.100.7:8233",
        "[2001:db8::7]:8233",
        "[2fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535",
    };
    for (targets) |target| try check_remote_privacy(rig, target, 18_233);
}

test "daemon_clients: 127.0.0.1 loopback inbound and outbound preserve discovery and version" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const rig = try alloc.create(TestRig);
    defer alloc.destroy(rig);
    const local_port: u16 = 18_233;
    try rig.open(local_port);

    // Inbound 127.0.0.1 peer: serves loopback directory and advertises local listening port.
    const in_addr = try endpoint.parse("127.0.0.1:41234");
    const in_ep = try endpoint.to_peer(in_addr);
    configure_relay(
        node.Trial,
        &rig.engine,
        &rig.svc,
        in_ep,
        local_port,
        111,
        true,
        &rig.directory,
    );
    try testing.expect(rig.engine.directory == &rig.directory);
    const v_in = try rig.engine.start(.{ .ms = 1_000, .seconds = TestRig.now_sec }, &rig.out);
    const d_in = try wire.read_version(v_in.payload, rig.engine.session().limits);
    try testing.expectEqual(local_port, d_in.addr_from.port);
    try testing.expectEqual(@as(u16, 41_234), d_in.addr_recv.port);
    try rig.handshake(222, .{ .ms = 1_010, .seconds = TestRig.now_sec });
    const reply = try rig.engine.receive(&rig.svc, .{
        .command = "getaddr",
        .payload = "",
        .consumed = wire.header_bytes,
    }, .{ .ms = 1_020, .seconds = TestRig.now_sec }, &rig.out);
    try testing.expect(reply != null and std.mem.eql(u8, reply.?.command, "addr"));
    const cursor = try discovery.read_addr_header(reply.?.payload);
    try testing.expect(cursor.total >= 1);

    // Outbound 127.0.0.1 upstream: records direct peer in loopback directory and crawls getaddr.
    const out_addr = try endpoint.parse("127.0.0.1:18234");
    const out_ep = try endpoint.to_peer(out_addr);
    configure_relay(
        node.Trial,
        &rig.engine,
        &rig.svc,
        out_ep,
        local_port,
        333,
        false,
        &rig.directory,
    );
    try testing.expect(rig.engine.directory == &rig.directory);
    const v_out = try rig.engine.start(.{ .ms = 2_000, .seconds = TestRig.now_sec }, &rig.out);
    const d_out = try wire.read_version(v_out.payload, rig.engine.session().limits);
    try testing.expectEqual(local_port, d_out.addr_from.port);
    try testing.expectEqual(@as(u16, 18_234), d_out.addr_recv.port);
    try rig.handshake(444, .{ .ms = 2_010, .seconds = TestRig.now_sec });
    try testing.expect(rig.directory.lookup(out_ep) != null);
    const crawl = try rig.engine.tick(.{ .ms = 2_020, .seconds = TestRig.now_sec }, 555, &rig.out);
    try testing.expect(crawl != null and std.mem.eql(u8, crawl.?.command, "getaddr"));
}
