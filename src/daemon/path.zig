//! One connected UDP socket for the daemon's non-localhost QUIC dial.
//! The kernel selects the local address and only accepts this peer's
//! datagrams. The loopback listener stays bound to 127.0.0.1. A route
//! failure can delay this pin until the normal bounded handshake timeout.
const std = @import("std");
const assert = std.debug.assert;
const p = std.posix;
const net = @import("socket.zig");
const Peer = @import("../p2p/root.zig").peer_book.Endpoint;
const endpoint = @import("../p2p/root.zig").endpoint;
const Dial = @import("udp/dial.zig").Dial;
const quic = @import("../quic/root.zig").connection;

pub fn shared(target: Peer) bool {
    assert(target.port != 0);
    const local = Peer.loopback_v4(target.port);
    assert(local.ip.is_loopback());
    return target.eql(local);
}

pub const Path = struct {
    fd: p.socket_t = -1,
    peer: ?Peer = null,

    pub fn close(self: *Path) void {
        assert((self.fd == -1) == (self.peer == null));
        if (self.fd != -1) p.close(self.fd);
        self.* = .{};
        assert(self.fd == -1 and self.peer == null);
    }

    pub fn interest(self: *const Path) net.Poll {
        assert((self.fd == -1) == (self.peer == null));
        if (self.peer) |peer| assert(!shared(peer));
        return .{ .fd = self.fd, .events = net.input, .revents = 0 };
    }

    fn open(self: *Path, target: Peer) !void {
        assert(!shared(target));
        if (self.peer) |current| {
            if (current.eql(target)) return;
            self.close();
        }
        const address = try endpoint.from_peer(target);
        const flags = p.SOCK.DGRAM | p.SOCK.NONBLOCK | p.SOCK.CLOEXEC;
        const fd = try p.socket(address.any.family, flags, p.IPPROTO.UDP);
        errdefer p.close(fd);
        try p.connect(fd, &address.any, address.getOsSockLen());
        self.fd = fd;
        self.peer = target;
        assert(self.fd >= 0);
        assert(self.peer.?.eql(target));
    }

    /// The pure transport already recorded the datagram in its loss window.
    /// Avoid leaving failed file descriptors in the next poll set.
    pub fn send(self: *Path, target: Peer, bytes: []const u8) void {
        assert(!shared(target));
        assert(bytes.len > 0 and bytes.len <= quic.mtu);
        self.open(target) catch return;
        const sent = p.send(self.fd, bytes, p.MSG.DONTWAIT | p.MSG.NOSIGNAL) catch |err| {
            if (err != error.WouldBlock) self.close();
            return;
        };
        assert(sent == bytes.len);
    }

    pub fn prune(self: *Path, dial: *const Dial) void {
        const peer = self.peer orelse return;
        assert(self.fd != -1);
        if (!dial.claims_endpoint(peer)) self.close();
        assert(self.fd == -1 or dial.claims_endpoint(peer));
    }

    pub fn receive(
        self: *Path,
        dial: *Dial,
        events: i16,
        now: u64,
        comptime quantum: u32,
    ) !void {
        const peer = self.peer orelse return;
        assert(!shared(peer));
        assert(self.fd >= 0);
        if (events & (net.fatal | net.hup) != 0) return self.close();
        if (events & net.input == 0) return;
        var inbox: [quic.max_datagram + 1]u8 = undefined;
        for (0..quantum) |_| {
            if (!dial.claims_endpoint(peer)) return self.close();
            const n = p.recv(self.fd, &inbox, p.MSG.DONTWAIT) catch |err| {
                if (err != error.WouldBlock) self.close();
                return;
            };
            assert(n <= inbox.len);
            try dial.receive_endpoint(peer, inbox[0..n], now, std.crypto.random);
        }
    }
};

test "only explicit IPv4 localhost uses the shared QUIC listener" {
    const t = std.testing;
    try t.expect(shared(Peer.loopback_v4(8233)));
    try t.expect(!shared(Peer.loopback_v6(8233)));
    try t.expect(!shared(Peer.init_v4(.{ 127, 0, 0, 2 }, 8233)));
    try t.expect(!shared(Peer.init_v4(.{ 192, 0, 2, 1 }, 8233)));
    var empty = Path{};
    try t.expectEqual(-1, empty.interest().fd);
    empty.close();
    try t.expectEqual(-1, empty.interest().fd);
}
