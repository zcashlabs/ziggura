//! The only stream socket operations in the daemon. A poll turn can consume
//! one bounded read or one bounded write per connected socket. An outbound
//! frame is immutable until the last byte is acknowledged by the kernel.
const std = @import("std");
const assert = std.debug.assert;
const net = std.net;
const p = std.posix;
pub const Poll = p.pollfd;
pub const input = p.POLL.IN;
pub const output = p.POLL.OUT;
pub const fatal = p.POLL.ERR | p.POLL.NVAL;
pub const hup = p.POLL.HUP;
const flags = p.SOCK.CLOEXEC | p.SOCK.NONBLOCK;
const quantum = 64 * 1024;
const invalid = -1;
const timeout_ms = 15_000;

pub fn address(port: u16) net.Address {
    const local = net.Address.initIp4(.{ 127, 0, 0, 1 }, port);
    assert(local.getPort() == port);
    assert(local.any.family == p.AF.INET);
    return local;
}

pub fn listen(port: u16) !net.Server {
    const result = try address(port).listen(.{
        .force_nonblocking = true,
        .reuse_address = true,
        .kernel_backlog = 16,
    });
    assert(result.listen_address.getPort() != 0);
    assert(port == 0 or port == result.listen_address.getPort());
    return result;
}

pub fn reader(server: *net.Server) Poll {
    assert(server.stream.handle >= 0);
    assert(server.listen_address.getPort() != 0);
    return .{ .fd = server.stream.handle, .events = input, .revents = 0 };
}

pub const Remote = struct {
    fd: p.socket_t,
    port: u16,
    connecting: bool = false,
};

pub fn accept(server: *net.Server) !?Remote {
    var remote = address(0);
    var len = remote.getOsSockLen();
    const fd = p.accept(server.stream.handle, &remote.any, &len, flags) catch |err| switch (err) {
        error.WouldBlock, error.ConnectionAborted => return null,
        else => return err,
    };
    if (len != remote.getOsSockLen() or remote.any.family != p.AF.INET or
        !remote.eql(address(remote.getPort())) or remote.getPort() == 0)
    {
        p.close(fd);
        return null;
    }
    assert(fd != server.stream.handle);
    assert(remote.getPort() != 0);
    return .{ .fd = fd, .port = remote.getPort() };
}

pub fn dial(port: u16) !Remote {
    assert(port > 0);
    const result = try dial_address(address(port));
    assert(result.port == port);
    return result;
}

pub fn dial_address(target: net.Address) !Remote {
    const port = target.getPort();
    if (port == 0) return error.InvalidPort;
    assert(target.any.family == p.AF.INET or target.any.family == p.AF.INET6);
    const fd = try p.socket(target.any.family, p.SOCK.STREAM | flags, p.IPPROTO.TCP);
    errdefer p.close(fd);
    p.connect(fd, &target.any, target.getOsSockLen()) catch |err| switch (err) {
        error.WouldBlock, error.ConnectionPending => {
            return .{ .fd = fd, .port = port, .connecting = true };
        },
        else => return err,
    };
    assert(fd >= 0);
    return .{ .fd = fd, .port = port };
}

pub const Channel = struct {
    fd: p.socket_t = invalid,
    connecting: bool = false,
    queue: []const u8 = &.{},
    expires: u64 = 0,

    pub fn open(self: *Channel, remote: Remote, ms: u64) void {
        assert(self.fd == invalid);
        assert(remote.fd >= 0);
        self.* = .{
            .fd = remote.fd,
            .expires = ms +| timeout_ms,
            .connecting = remote.connecting,
        };
    }

    pub fn active(self: *const Channel) bool {
        assert(self.fd >= invalid);
        assert(self.fd != invalid or self.queue.len == 0);
        return self.fd != invalid;
    }

    pub fn close(self: *Channel) void {
        if (self.fd != invalid) p.close(self.fd);
        self.* = .{};
        assert(self.fd == invalid);
        assert(!self.connecting);
    }

    pub fn interest(self: *const Channel) Poll {
        const writing = self.connecting or self.queue.len > 0;
        assert(!writing or self.active());
        assert(!self.connecting or self.expires > 0);
        return .{ .fd = self.fd, .events = if (writing) output else input, .revents = 0 };
    }

    pub fn write(self: *Channel, data: []const u8, now: u64) void {
        assert(self.active());
        assert(self.queue.len == 0);
        assert(data.len != 0);
        self.queue = data;
        self.expires = now +| timeout_ms;
    }

    pub fn progress(self: *Channel, events: i16, now: u64) !bool {
        assert(self.active());
        if (now >= self.expires) return error.Stalled;
        if (events & fatal != 0) return error.PeerLost;
        if (events & (input | output) == 0 and events & hup != 0) return error.PeerLost;
        if (events & output == 0) return false;
        if (self.connecting) {
            try p.getsockoptError(self.fd);
            self.connecting = false;
        }
        assert(self.queue.len != 0);
        const bytes = self.queue[0..@min(self.queue.len, quantum)];
        const n = p.send(self.fd, bytes, p.MSG.NOSIGNAL | p.MSG.DONTWAIT) catch |err| switch (err) {
            error.WouldBlock => return false,
            else => return err,
        };
        if (n == 0) return error.PeerLost;
        assert(n <= bytes.len);
        self.queue = self.queue[n..];
        return self.queue.len == 0;
    }

    pub fn read(self: *Channel, dst: []u8) !u32 {
        assert(self.active());
        assert(self.queue.len == 0);
        if (dst.len == 0) return error.InputLimit;
        const buffer = dst[0..@min(dst.len, quantum)];
        const n = p.recv(self.fd, buffer, p.MSG.DONTWAIT) catch |err| switch (err) {
            error.WouldBlock => return 0,
            else => return err,
        };
        if (n == 0) return error.PeerLost;
        assert(n <= buffer.len);
        return @intCast(n);
    }
};

test "inactive channels cannot receive events, all reads and sends have hard deadlines" {
    const expect = std.testing.expect;
    var channel = Channel{};
    try expect(channel.interest().fd == -1);
    // Inspect the decision before the first system call with a mock descriptor.
    channel.open(.{ .fd = 77, .port = 7 }, 100);
    try expect(channel.interest().events == input);
    try expect(!try channel.progress(0, 100 + timeout_ms - 1));
    try std.testing.expectError(error.Stalled, channel.progress(0, 100 + timeout_ms));
    channel.write("queued", 10_000);
    try expect(channel.interest().events == output);
    try std.testing.expectError(error.Stalled, channel.progress(output, 10_000 + timeout_ms));
    try expect(std.mem.eql(u8, channel.queue, "queued"));
}
