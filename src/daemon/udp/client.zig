//! OS boundary for one QUIC connection to a pinned numeric IP endpoint.
//! A connected UDP socket filters datagrams from other endpoints. Identity
//! still comes from the authenticated handshake, never from the address.
const std = @import("std");
const assert = std.debug.assert;
const posix = std.posix;
const quic = @import("../../quic/root.zig").connection;
const tls = @import("../../quic/root.zig").tls;
const sync_progress = @import("../../p2p/root.zig").sync_progress;

const udp_buf_request: i32 = 7_340_032;
const max_udp_burst: u32 = 64;

fn tune_udp_buffers(fd: posix.socket_t) void {
    assert(fd >= 0);
    assert(udp_buf_request >= 1024 * 1024);
    const val = std.mem.asBytes(&udp_buf_request);
    posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVBUF, val) catch {};
    posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDBUF, val) catch {};
}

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

    pub fn open(self: *Connection, ip: std.net.Address, remote: [32]u8) !void {
        if (ip.getPort() == 0) return error.InvalidPort;
        self.fd = try posix.socket(
            ip.any.family,
            posix.SOCK.DGRAM | posix.SOCK.CLOEXEC,
            posix.IPPROTO.UDP,
        );
        errdefer posix.close(self.fd);
        tune_udp_buffers(self.fd);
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
        assert(ip.getPort() != 0);
        const t = &self.client.transport;
        assert(!t.online);
    }

    pub fn close(self: *Connection) void {
        self.client.clear();
        self.identity.wipe();
        posix.close(self.fd);
        const t = &self.client.transport;
        assert(!t.online);
        assert(!t.path.ready(.application));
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
        if (now > t.idle_deadline(self.last_received)) return error.IdleTimeout;
        try t.tick(now);
        try self.flush();
        var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
        const deadline = if (t.recovery.next_timer()) |r| r.deadline_us else now + 20_000;
        const ms: i32 = @intCast(@min(20, (deadline -| now) / std.time.us_per_ms + 1));
        if (try posix.poll(&fds, ms) == 0) return;
        const before = t.stats.packets;
        for (0..max_udp_burst) |_| {
            const flags = posix.MSG.DONTWAIT;
            const n = posix.recv(self.fd, &self.inbox, flags) catch |err| switch (err) {
                error.WouldBlock => break,
                else => return err,
            };
            assert(n <= self.inbox.len);
            const when = self.now_us();
            try self.client.receive(self.inbox[0..n], when);
            if (t.stats.packets != before) self.last_received = when;
            if (t.close_code != null) break;
        }
        assert(t.stats.packets >= before);
    }

    pub fn flush(self: *Connection) !void {
        const t = &self.client.transport;
        for (0..max_udp_burst) |_| {
            const bytes = try t.send(&self.outbox, self.now_us()) orelse return;
            assert(bytes.len <= quic.mtu and bytes.len != 0);
            const n = posix.send(self.fd, bytes, posix.MSG.NOSIGNAL) catch |err| switch (err) {
                error.WouldBlock => return,
                else => return err,
            };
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

    pub fn finish(self: *Connection) !void {
        const t = &self.client.transport;
        const bytes = try t.close(&self.outbox, 0);
        const n = try posix.send(self.fd, bytes, posix.MSG.NOSIGNAL);
        if (n != bytes.len) return error.ShortDatagram;
        assert(n > 0);
        assert(t.close_code == 0);
        // Keep the UDP port alive through the close. A final ACK arriving
        // after close(2) would elicit ICMP before the peer reads our CLOSE.
        const pto = t.recovery.pto_duration_us(.application);
        const until = self.now_us() + @min(3 *| pto, 3 * std.time.us_per_s);
        var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
        for (0..256) |i| {
            const now = self.now_us();
            if (now >= until) return;
            const ms: i32 = @intCast((until - now + 999) / 1000);
            if (try posix.poll(&fds, ms) == 0) return;
            _ = posix.recv(self.fd, &self.inbox, posix.MSG.DONTWAIT) catch |err| switch (err) {
                error.ConnectionRefused => return,
                error.WouldBlock => continue,
                else => return err,
            };
            if (std.math.isPowerOfTwo(i + 1)) {
                _ = posix.send(self.fd, bytes, posix.MSG.NOSIGNAL) catch |err| switch (err) {
                    error.ConnectionRefused => return,
                    else => return err,
                };
            }
        }
    }

    pub fn describe_error(self: *Connection) void {
        const t = &self.client.transport;
        assert(!t.confirmed or t.online);
        assert(t.stats.duplicates == 0 or t.stats.packets > 0);
        std.debug.print("key updates {d} last drop {any}\n", .{
            t.path.rotation.count, t.stats.last_drop,
        });
        const session = &self.client.session;
        std.debug.print("QUIC {s}, sent {d} received {d} dropped {d} probes {d} close {?d}\n", .{
            @tagName(session.state),
            t.stats.sent,
            t.stats.packets,
            t.stats.dropped,
            t.stats.probes,
            t.close_code,
        });
    }
};

pub fn fill_random(out: []u8) void {
    assert(out.len > 0);
    std.crypto.random.bytes(out);
    assert(out.len <= 1024 * 1024);
}

pub fn fill_entropy(out: *quic.Entropy) void {
    out.fill(std.crypto.random);
    assert(out.sender.len >= 8);
    assert(out.recipient.len >= 8);
}

pub fn node_id(text: []const u8) ![32]u8 {
    if (text.len != 64) return error.InvalidNodeId;
    var id: [32]u8 = undefined;
    const bytes = try std.fmt.hexToBytes(&id, text);
    assert(bytes.len == 32);
    assert(bytes.ptr == &id);
    return id;
}

const host_mod = @import("../../node/root.zig").host;
const v2 = @import("../../p2p/root.zig").v2_link;
const Peer = v2.Link(host_mod.Production);

pub fn follow(
    host: *host_mod.Production,
    ip: std.net.Address,
    remote: [32]u8,
    goal: ?u32,
) !v2.Stats {
    if (goal) |height| {
        if (height <= host.catalog.height) return error.TargetBehind;
    }
    const alloc = std.heap.page_allocator;
    const link = try alloc.create(Peer);
    defer alloc.destroy(link);
    const connection = try alloc.create(Connection);
    defer alloc.destroy(connection);
    var budget: @import("../../quic/root.zig").reconnect.Budget = .{};
    const first = host.catalog.height;
    for (0..@import("../../quic/root.zig").reconnect.max_reconnects + 1) |_| {
        const before = host.catalog.height;
        var stats = attempt(host, ip, remote, goal, link, connection) catch |err| {
            if (host.stopped or !budget.reconnect(err)) return err;
            if (goal != null and host.catalog.height >= goal.?) return err;
            continue;
        };
        if (before >= first) stats.blocks_accepted +|= before - first;
        assert(stats.local_height == host.catalog.height);
        return stats;
    }
    unreachable;
}

fn attempt(
    host: *host_mod.Production,
    ip: std.net.Address,
    remote: [32]u8,
    goal: ?u32,
    link: *Peer,
    connection: *Connection,
) !v2.Stats {
    try connection.open(ip, remote);
    defer connection.close();
    errdefer connection.describe_error();
    try connection.handshake();
    var nonce: [32]u8 = undefined;
    std.crypto.random.bytes(&nonce);
    const session = &connection.client.session;
    try link.init(host, .{
        .role = .initiator,
        .mode = .{ .follow = goal },
        .local_node_id = connection.identity.node_id,
        .remote_node_id = session.peer_node_id().?,
        .local_nonce = nonce,
        .alpn = session.negotiated_alpn().?,
    }, connection.now_us() / 1000);
    defer link.sync_ctl.release_fork(host);
    errdefer describe(link);
    const mux = &connection.client.transport.mux;
    const before = host.catalog.height;
    var deadline = sync_progress.Deadline{ .transport = .quic, .high = before };
    while (!link.complete()) {
        const ms = connection.now_us() / 1000;
        if (deadline.expired(ms)) return error.SyncTimeout;
        try link.pump(host, mux, ms, try @import("../tcp.zig").seconds());
        deadline.observe(host.catalog.height, connection.now_us() / 1000);
        if (link.is_closed()) return error.PeerClosed;
        if (link.complete()) break;
        // A one-shot follow command need not wait for a future block that was
        // never advertised. Preserve the reason for refusing a competing tip.
        if (goal != null) try verify_target(link);
        try connection.step();
    }
    try connection.flush();
    try connection.finish();
    const stats = link.stats();
    assert(stats.local_height == host.catalog.height);
    assert(stats.blocks_accepted + before == stats.local_height + stats.removed);
    return stats;
}

fn verify_target(link: *const Peer) !void {
    assert(!link.complete());
    if (!link.is_established()) return;
    const controller = &link.sync_ctl;
    if (controller.in_download()) return;
    if (controller.download_aborted) return error.UnavailableBlock;
    const decision = controller.planner.current_decision() orelse return;
    switch (decision) {
        .same_tip => return error.ShortChain,
        .rejected => |reason| switch (reason) {
            .insufficient_work => return error.InsufficientWork,
            .fork_too_deep => return error.ForkTooDeep,
            .history_pruned => return error.UnavailableBlock,
            else => return error.RejectedChain,
        },
        .select_candidate => assert(controller.initialized),
    }
}

fn describe(link: *const Peer) void {
    const s = link.stats();
    std.debug.print("v2 {s}, streams {d} opened {d} remote, bytes {d} in {d} out, " ++
        "headers {d} blocks {d} remote tip {?d} close {any}\n", .{
        @tagName(s.phase), s.streams_opened_local, s.streams_opened_remote,
        s.bytes_read,      s.bytes_written,        s.headers_received,
        s.blocks_accepted, s.peer_block_height,    link.close_action(),
    });
    assert(s.phase != .uninitialized);
    assert(s.removed <= @import("../../node/root.zig").branch.depth_max or s.reorgs_committed > 1);
}
