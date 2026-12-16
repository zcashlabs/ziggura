//! Explicit TCP dialer and loopback listener. All decisions about peer state, block requests and
//! progress are in driver.zig. This adapter only supplies time, entropy and I/O.
const std = @import("std");
const assert = std.debug.assert;
const net = std.net;
const posix = std.posix;
const node = @import("../node/root.zig").host;
const peer = @import("../p2p/root.zig").peer;
const driver = @import("../p2p/root.zig").driver;
const sync = @import("../p2p/root.zig").sync;
const Host = node.Production;
const Conversation = driver.Driver(Host);
const Stream = net.Stream;
const steps_limit = 4_000_000;
const Deadline = @import("../p2p/root.zig").sync_progress.Deadline;

pub const Memory = struct {
    inbox: [peer.max_frame]u8,
    outbox: [peer.max_frame]u8,
    payload: driver.Buffer,
};

pub const Stats = struct {
    received: u64 = 0,
    sent: u64 = 0,
    frames: u64 = 0,
    accepted: u32 = 0,
    removed: u32 = 0,
    served: u32 = 0,
    remote: u32 = 0,
    elapsed_ms: u64 = 0,
};

pub const Timer = std.time.Timer;

pub fn start_timer() !Timer {
    const t = try std.time.Timer.start();
    assert(@sizeOf(Timer) > 0);
    return t;
}

pub fn elapsed_ms(timer: *Timer) u64 {
    const ms = timer.read() / std.time.ns_per_ms;
    assert(ms <= std.math.maxInt(u64));
    return ms;
}

pub fn elapsed_us(timer: *Timer) u64 {
    const us = timer.read() / std.time.ns_per_us;
    assert(us <= std.math.maxInt(u64));
    return us;
}

pub fn random_u64() u64 {
    const val = std.crypto.random.int(u64) | 1;
    assert(val != 0);
    return val;
}

pub fn seconds() error{InvalidClock}!u32 {
    const time = std.time.timestamp();
    if (time < 0 or time > std.math.maxInt(u32)) return error.InvalidClock;
    assert(time >= 0);
    assert(time <= std.math.maxInt(u32));
    return @intCast(time);
}

fn loopback(port: u16) net.Address {
    const address = net.Address.initIp4(.{ 127, 0, 0, 1 }, port);
    assert(address.getPort() == port);
    assert(address.any.family == posix.AF.INET);
    return address;
}

fn readable(stream: Stream, timeout: i32) !bool {
    var fds = [_]posix.pollfd{.{
        .fd = stream.handle,
        .events = posix.POLL.IN,
        .revents = 0,
    }};
    assert(timeout > 0);
    const count = try posix.poll(&fds, timeout);
    assert(count <= 1);
    return count == 1;
}

fn connect_to(address: net.Address) !Stream {
    const dial = try @import("socket.zig").dial_address(address);
    errdefer posix.close(dial.fd);
    if (dial.connecting) {
        var fds = [_]posix.pollfd{.{
            .fd = dial.fd,
            .events = posix.POLL.OUT,
            .revents = 0,
        }};
        if (try posix.poll(&fds, 10_000) == 0) return error.ConnectTimeout;
        try posix.getsockoptError(dial.fd);
        if ((fds[0].revents & posix.POLL.OUT) == 0) return error.PeerLost;
    }
    // A new stream has no other mutable status flags. Keep the descriptor close-on-exec.
    _ = try posix.fcntl(dial.fd, posix.F.SETFL, 0);
    assert(dial.fd >= 0);
    assert(dial.port == address.getPort());
    return .{ .handle = dial.fd };
}

pub fn follow(host: *Host, memory: *Memory, target: net.Address, until: ?u32) !Stats {
    if (target.getPort() == 0) return error.InvalidPort;
    if (until) |goal| {
        if (goal < host.catalog.height) return error.TargetBehind;
        if (goal == host.catalog.height) return .{};
    }
    const stream = try connect_to(target);
    defer stream.close();
    const before = host.catalog.height;
    const result = try exchange(host, memory, stream, .{ .follow = until }, 0, target);
    assert(host.catalog.height + result.removed == before + result.accepted);
    assert(until == null or until.? == host.catalog.height);
    return result;
}

pub fn serve(host: *Host, memory: *Memory, port: u16) !Stats {
    var server = try loopback(port).listen(.{ .kernel_backlog = 4 });
    defer server.deinit();
    const local_port = server.listen_address.getPort();
    assert(local_port > 0);
    var line: [64]u8 = undefined;
    const ready = try std.fmt.bufPrint(&line, "listening 127.0.0.1 {d}\n", .{local_port});
    try std.fs.File.stdout().writeAll(ready);
    if (!try readable(server.stream, 30_000)) return error.AcceptTimeout;
    const connection = try server.accept();
    defer connection.stream.close();
    const tip = host.index.stamp;
    const result = try exchange(
        host,
        memory,
        connection.stream,
        .serve,
        local_port,
        connection.address,
    );
    assert(host.index.stamp.same(tip));
    return result;
}

const Link = struct {
    stream: Stream,
    timer: std.time.Timer,
    memory: *Memory,
    stats: Stats = .{},
    protocol: Conversation,
    deadline: Deadline,

    fn clock(self: *Link) !driver.Clock {
        const ms = self.timer.read() / std.time.ns_per_ms;
        if (self.deadline.expired(ms)) return error.ConnectionDeadline;
        assert(ms >= self.deadline.since_ms);
        const tick = driver.Clock{ .ms = ms, .seconds = try seconds() };
        assert(tick.ms == ms);
        return tick;
    }

    fn send(self: *Link, message: peer.Message) !void {
        const network = self.protocol.session.config.network;
        const bytes = try message.encode(network, &self.memory.outbox);
        var offset: u32 = 0;
        const started = (try self.clock()).ms;
        while (offset < bytes.len) {
            if ((try self.clock()).ms - started > 10_000) return error.WriteTimeout;
            const size = try posix.send(self.stream.handle, bytes[offset..], posix.MSG.NOSIGNAL);
            if (size == 0) return error.NoProgress;
            offset += @intCast(size);
            assert(offset <= bytes.len);
        }
        assert(offset == bytes.len);
        self.stats.sent +|= offset;
    }

    fn deliver(self: *Link, host: *Host, decoder: *peer.Decoder) !void {
        const frame = try decoder.frame();
        const out = &self.memory.payload;
        const when = try self.clock();
        const first = try self.protocol.receive(host, frame, when, out);
        self.deadline.observe(host.catalog.height, self.timer.read() / std.time.ns_per_ms);
        if (first) |msg| try self.send(msg);
        for (0..sync.served_per_request) |_| {
            const next = try self.protocol.more(host, out) orelse break;
            try self.send(next);
        }
        assert(self.protocol.request.cursor == self.protocol.request.count);
        decoder.release();
        self.stats.frames += 1;
        assert(decoder.filled == 0);
    }

    fn run(self: *Link, host: *Host) !Stats {
        const out = &self.memory.payload;
        var decoder = peer.Decoder.init(host.network, &self.memory.inbox);
        try self.send(try self.protocol.start(try self.clock(), out));
        // A window can restart only at a strictly higher published height.
        // Leave one final window for completion, including an empty headers reply.
        const windows = host.catalog.entries.len - host.catalog.height;
        for (0..windows) |_| {
            if (try self.run_window(host, &decoder)) break;
        } else return error.StepLimit;
        self.stats.remote = self.protocol.session.remote_height;
        self.stats.accepted = self.protocol.blocks;
        self.stats.removed = self.protocol.removed;
        self.stats.served = self.protocol.served;
        self.stats.elapsed_ms = self.timer.read() / std.time.ns_per_ms;
        assert(self.stats.frames >= 2);
        assert(self.stats.sent > 0 and self.stats.received > 0);
        return self.stats;
    }

    fn run_window(self: *Link, host: *Host, decoder: *peer.Decoder) !bool {
        const out = &self.memory.payload;
        const before = self.deadline.high;
        assert(self.protocol.role == .follow or before == host.catalog.height);
        assert(before >= host.catalog.height);
        for (0..steps_limit) |_| {
            const when = try self.clock();
            const nonce = self.protocol.session.config.nonce +% self.stats.frames;
            if (try self.protocol.tick(when, nonce, out)) |ping| try self.send(ping);
            if (!try readable(self.stream, 500)) continue;
            const count = try self.stream.read(decoder.writable());
            if (count == 0) {
                if (decoder.filled != 0) return error.Truncated;
                if (self.protocol.role == .follow) return error.PrematureClose;
                if (self.protocol.session.phase != .ready) return error.HandshakeOrder;
                return true;
            }
            self.stats.received +|= count;
            if (try decoder.received(@intCast(count))) try self.deliver(host, decoder);
            if (self.protocol.complete()) return true;
            if (self.deadline.high > before) return false;
        } else return error.StepLimit;
    }
};

fn vers_address(address: net.Address) @import("../wire/root.zig").legacy.NetAddr {
    const Addr = @import("../wire/root.zig").legacy.NetAddr;
    const port = address.getPort();
    assert(port != 0);
    if (address.any.family == posix.AF.INET) {
        return Addr.ipv4(0, std.mem.asBytes(&address.in.sa.addr).*, port);
    }
    assert(address.any.family == posix.AF.INET6);
    return .{ .services = 0, .ip = address.in6.sa.addr, .port = port };
}

fn exchange(
    host: *Host,
    mem: *Memory,
    stream: Stream,
    role: driver.Role,
    port: u16,
    remote: net.Address,
) !Stats {
    const timeout = posix.timeval{ .sec = 10, .usec = 0 };
    const bytes = std.mem.asBytes(&timeout);
    try posix.setsockopt(stream.handle, posix.SOL.SOCKET, posix.SO.SNDTIMEO, bytes);
    const nonce = std.crypto.random.int(u64) | 1;
    var link = Link{
        .stream = stream,
        .memory = mem,
        .timer = try std.time.Timer.start(),
        .deadline = .{ .transport = .tcp, .high = host.catalog.height },
        .protocol = Conversation.init(host, role, nonce, port),
    };
    link.protocol.session.config.remote = vers_address(remote);
    assert(nonce != 0);
    assert(link.stats.frames == 0);
    return link.run(host);
}
