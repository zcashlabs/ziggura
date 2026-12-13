//! OS boundary for one authenticated QUIC connection to IPv4 loopback.
//! A connected UDP socket filters datagrams from other endpoints. Identity
//! still comes from the authenticated handshake, never from the address.
const std = @import("std");
const assert = std.debug.assert;
const posix = std.posix;
const quic = @import("quic.zig");
const tls = @import("quic_tls.zig");

pub const Connection = struct {
    memory: quic.Memory,
    client: quic.Client,
    identity: tls.ZakuraIdentity,
    fd: posix.socket_t,
    timer: std.time.Timer,
    inbox: [quic.max_datagram]u8,
    outbox: [quic.mtu]u8,
    last_received: u64,
    remote_id: [32]u8,

    pub fn open(self: *Connection, port: u16, remote: [32]u8) !void {
        if (port == 0) return error.InvalidPort;
        const ip = std.net.Address.initIp4(.{ 127, 0, 0, 1 }, port);
        self.fd = try posix.socket(
            posix.AF.INET,
            posix.SOCK.DGRAM | posix.SOCK.CLOEXEC,
            posix.IPPROTO.UDP,
        );
        errdefer posix.close(self.fd);
        try posix.connect(self.fd, &ip.any, ip.getOsSockLen());
        var seed: [32]u8 = undefined;
        std.crypto.random.bytes(&seed);
        defer std.crypto.secureZero(u8, &seed);
        try self.identity.init_in_place(seed);
        errdefer self.identity.wipe();
        var entropy: quic.Entropy = undefined;
        entropy.fill(std.crypto.random);
        defer entropy.clear();
        try self.client.init(&self.memory, &self.identity, remote, &entropy);
        errdefer self.client.clear();
        self.timer = try std.time.Timer.start();
        self.last_received = 0;
        self.remote_id = remote;
        assert(ip.getPort() == port);
        assert(!self.client.transport.online);
    }

    pub fn close(self: *Connection) void {
        self.client.clear();
        self.identity.wipe();
        posix.close(self.fd);
        assert(!self.client.transport.online);
        assert(!self.client.transport.path.ready(.application));
    }

    pub fn now_us(self: *Connection) u64 {
        comptime assert(std.time.ns_per_us == 1000);
        const us = self.timer.read() / std.time.ns_per_us;
        assert(us >= self.last_received);
        return us;
    }

    pub fn step(self: *Connection) !void {
        const t = &self.client.transport;
        const now = self.now_us();
        if (now - self.last_received > 15 * std.time.us_per_s) return error.IdleTimeout;
        try t.tick(now);
        try self.flush();
        var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
        const deadline = if (t.recovery.next_timer()) |r| r.deadline_us else now + 20_000;
        const ms: i32 = @intCast(@min(20, (deadline -| now) / std.time.us_per_ms + 1));
        if (try posix.poll(&fds, ms) == 0) return;
        const n = try posix.recv(self.fd, &self.inbox, posix.MSG.DONTWAIT);
        assert(n <= self.inbox.len);
        const before = t.stats.packets;
        const when = self.now_us();
        try self.client.receive(self.inbox[0..n], when);
        if (before != t.stats.packets) self.last_received = when;
        assert(t.stats.packets >= before);
    }

    pub fn flush(self: *Connection) !void {
        const t = &self.client.transport;
        for (0..32) |_| {
            const bytes = try t.send(&self.outbox, self.now_us()) orelse return;
            assert(bytes.len <= quic.mtu and bytes.len != 0);
            const n = try posix.send(self.fd, bytes, posix.MSG.NOSIGNAL);
            if (n != bytes.len) return error.ShortDatagram;
            assert(n != 0);
        }
    }

    pub fn handshake(self: *Connection) !void {
        const t = &self.client.transport;
        while (!t.confirmed) {
            if (self.now_us() > 10 * std.time.us_per_s) return error.HandshakeTimeout;
            try self.step();
        }
        try self.flush();
        assert(t.online);
        assert(self.client.session.is_complete());
    }

    pub fn describe_error(self: *Connection) void {
        const t = &self.client.transport;
        assert(!t.confirmed or t.online);
        assert(t.stats.duplicates == 0 or t.stats.packets > 0);
        std.debug.print("QUIC {s}, sent {d} received {d} dropped {d} probes {d} close {?d}\n", .{
            @tagName(self.client.session.state),
            t.stats.sent,
            t.stats.packets,
            t.stats.dropped,
            t.stats.probes,
            t.close_code,
        });
    }
};

pub fn node_id(text: []const u8) ![32]u8 {
    if (text.len != 64) return error.InvalidNodeId;
    var id: [32]u8 = undefined;
    const bytes = try std.fmt.hexToBytes(&id, text);
    assert(bytes.len == 32);
    assert(bytes.ptr == &id);
    return id;
}
