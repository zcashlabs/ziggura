//! One active QUIC connection at a time on an isolated loopback socket. Keep source
//! binding and entropy at this boundary. The protocol sees only bytes and time.
const std = @import("std");
const assert = std.debug.assert;
const posix = std.posix;
const Address = std.net.Address;
const Host = @import("../../node/root.zig").host.Production;
const clock = @import("../tcp.zig");
const v2 = @import("../../p2p/root.zig").v2_link;
const listener = @import("../../quic/root.zig").listener;
const Identity = @import("../../quic/root.zig").tls.ZakuraIdentity;
const quic = @import("../../quic/root.zig").connection;

const udp_buf_request: i32 = 7_340_032;
const max_udp_burst: u32 = 64;

fn tune_udp_buffers(fd: posix.socket_t) void {
    assert(fd >= 0);
    assert(udp_buf_request >= 1024 * 1024);
    const val = std.mem.asBytes(&udp_buf_request);
    posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVBUF, val) catch {};
    posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDBUF, val) catch {};
}

const Inbound = struct {
    memory: quic.Memory,
    identity: Identity,
    server: listener.Server,
    peer: v2.Link(Host),
    fd: posix.socket_t,
    timer: std.time.Timer,
    inbox: [quic.max_datagram]u8,
    outbox: [quic.mtu]u8,
    last_received: u64,
    port: u16,

    fn open(self: *Inbound, announce: bool) !void {
        const port = self.port;
        const flags = posix.SOCK.DGRAM | posix.SOCK.CLOEXEC;
        self.fd = try posix.socket(posix.AF.INET, flags, posix.IPPROTO.UDP);
        errdefer posix.close(self.fd);
        tune_udp_buffers(self.fd);
        var local = Address.initIp4(.{ 127, 0, 0, 1 }, port);
        var len = local.getOsSockLen();
        try posix.bind(self.fd, &local.any, len);
        try posix.getsockname(self.fd, &local.any, &len);
        const id = std.fmt.bytesToHex(self.identity.node_id, .lower);
        var buffer: [128]u8 = undefined;
        const line = try std.fmt.bufPrint(&buffer, "listening 127.0.0.1 {d} {s}\n", .{
            local.getPort(),
            id,
        });
        if (announce) try std.fs.File.stdout().writeAll(line);
        self.port = local.getPort();
        self.timer = try std.time.Timer.start();
        self.last_received = 0;
        assert(local.getPort() > 0);
        assert(port == 0 or port == local.getPort());
    }

    fn accept(self: *Inbound) !void {
        var remote = Address.initIp4(.{ 0, 0, 0, 0 }, 0);
        var len = remote.getOsSockLen();
        // Drain late packets from a previous connection before pinning this source.
        const n = for (0..256) |_| {
            if (self.time() >= 30_000_000 or !try self.wait(30_000)) return error.AcceptTimeout;
            len = remote.getOsSockLen();
            const size = try posix.recvfrom(self.fd, &self.inbox, 0, &remote.any, &len);
            if (size >= quic.mtu and self.inbox[0] & 0xf0 == 0xc0) break size;
        } else return error.TooManyPackets;
        const expected = Address.initIp4(.{ 127, 0, 0, 1 }, remote.getPort());
        if (!remote.eql(expected) or remote.getPort() == 0) return error.NotLoopback;
        try posix.connect(self.fd, &remote.any, len);
        var entropy: listener.Entropy = undefined;
        entropy.fill(std.crypto.random);
        defer entropy.clear();
        const now = self.time();
        const server = &self.server;
        try server.init(&self.memory, &self.identity, &entropy, self.inbox[0..n], now);
        self.last_received = now;
        assert(n >= quic.mtu);
        assert(!server.validated);
    }

    fn time(self: *Inbound) u64 {
        comptime assert(std.time.ns_per_us == 1000);
        const us = self.timer.read() / std.time.ns_per_us;
        assert(us >= self.last_received);
        return us;
    }

    fn wait(self: *Inbound, ms: i32) !bool {
        var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
        assert(ms > 0);
        const ready = try posix.poll(&fds, ms);
        assert(ready <= fds.len);
        return ready != 0;
    }

    fn step(self: *Inbound) !void {
        const t = &self.server.transport;
        const now = self.time();
        if (now > t.idle_deadline(self.last_received)) return error.IdleTimeout;
        try t.tick(now);
        for (0..max_udp_burst) |_| {
            const data = try self.server.send(&self.outbox, self.time()) orelse break;
            const size = posix.send(self.fd, data, posix.MSG.NOSIGNAL) catch |err| switch (err) {
                error.WouldBlock => break,
                else => return err,
            };
            if (size != data.len) return error.ShortDatagram;
            assert(size <= quic.mtu and size != 0);
        }
        if (!try self.wait(10)) return;
        const before = t.stats.packets;
        for (0..max_udp_burst) |_| {
            const flags = posix.MSG.DONTWAIT;
            const n = posix.recv(self.fd, &self.inbox, flags) catch |err| switch (err) {
                error.WouldBlock => break,
                else => return err,
            };
            assert(n <= self.inbox.len);
            const when = self.time();
            try self.server.receive(self.inbox[0..n], when);
            if (t.stats.packets != before) self.last_received = when;
            if (t.close_code != null) break;
        }
    }

    fn run(self: *Inbound, host: *Host) !v2.Stats {
        const t = &self.server.transport;
        const start = self.time();
        while (!t.confirmed) {
            if (self.time() - start > 10 * std.time.us_per_s) return error.HandshakeTimeout;
            try self.step();
        }
        assert(t.online);
        var nonce: [32]u8 = undefined;
        std.crypto.random.bytes(&nonce);
        try self.peer.init(host, .{
            .role = .responder,
            .mode = .serve,
            .local_node_id = self.identity.node_id,
            .remote_node_id = self.server.session.peer_node_id().?,
            .local_nonce = nonce,
            .alpn = self.server.session.negotiated_alpn().?,
        }, self.time() / 1000);
        while (self.time() - start < 180 * std.time.us_per_s) {
            try self.peer.pump(host, &t.mux, self.time() / 1000, try clock.seconds());
            if (self.peer.is_closed()) return error.PeerClosed;
            self.step() catch |err| {
                if (err != error.ConnectionClosed or t.close_code != 0) return err;
                assert(t.confirmed);
                return self.peer.stats();
            };
        }
        return error.SessionTimeout;
    }
};

pub fn serve(host: *Host, port: u16, count: u16) !v2.Stats {
    if (count == 0 or count > 256) return error.InvalidCount;
    const allocator = std.heap.page_allocator;
    const inbound = try allocator.create(Inbound);
    defer allocator.destroy(inbound);
    var seed: [32]u8 = undefined;
    std.crypto.random.bytes(&seed);
    defer std.crypto.secureZero(u8, &seed);
    try inbound.identity.init_in_place(seed);
    defer inbound.identity.wipe();
    inbound.port = port;
    const before = host.catalog.tip();
    var result: v2.Stats = .{};
    for (0..count) |i| {
        try inbound.open(i == 0);
        defer posix.close(inbound.fd);
        try inbound.accept();
        defer inbound.server.clear();
        const current = try inbound.run(host);
        assert(current.blocks_accepted == 0);
        assert(std.mem.eql(u8, &before, &host.catalog.tip()));
        result.blocks_served +|= current.blocks_served;
        result.headers_served +|= current.headers_served;
        result.bytes_read +|= current.bytes_read;
        result.bytes_written +|= current.bytes_written;
    }
    return result;
}
