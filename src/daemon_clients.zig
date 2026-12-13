//! Fixed connection slots. No request may retain a borrowed block, pool entry
//! or RPC object across a poll boundary. Only owned, encoded bytes can wait.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const rpc = @import("rpc.zig");
const wire = @import("wire.zig");
const peer = @import("peer.zig");
const discovery = @import("peer_discovery.zig");
const net = @import("daemon_socket.zig");
const relay = @import("relay_driver.zig");
const node = @import("node.zig");
const tx = @import("tx_relay.zig");
const transport = @import("transport.zig");
const driver = @import("driver.zig");
const Service = @import("service.zig").Production;
const Endpoint = @import("daemon_udp.zig").Endpoint;
const PeerInfo = @import("rpc_wire.zig").PeerInfo;
const Clock = driver.Clock;
pub const connections = 6;
pub const clients = 4;
const peer_idle_ms = peer.heartbeat_ms + peer.pong_ms + 1_000;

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
    label: [24]u8,
    name: []const u8,
    inbound: bool,
    updated: u64,
    partial_deadline: u64,

    fn start(
        self: *Peer,
        owner: *Service,
        when: Clock,
        endpoint: net.Remote,
        port: u16,
        nonce: u64,
        inbound: bool,
        directory: *discovery.DefaultDirectory,
    ) !void {
        assert(nonce != 0);
        self.io.open(endpoint, when.ms);
        errdefer self.io.close();
        self.inbound = inbound;
        self.updated = owner.changes;
        self.partial_deadline = 0;
        self.name = try std.fmt.bufPrint(&self.label, "127.0.0.1:{d}", .{endpoint.port});
        self.decoder = peer.Decoder.init(owner.host.network, &self.buffer.inbox);
        const role: driver.Role = if (inbound) .serve else .{ .follow = null };
        self.engine.init(owner, role, nonce, port);
        self.engine.directory = directory;
        self.engine.remote = discovery.Endpoint.init_v4(.{ 127, 0, 0, 1 }, endpoint.port);
        try self.enqueue(try self.engine.start(when, &self.buffer.payload), when.ms);
        assert(self.io.queue.len > 0);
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
        assert(self.name.len <= self.label.len);
        return .{
            .addr = self.name,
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
    upstream: u16,
    next_dial: u64,
    errors: u64,

    pub fn init(
        self: *Slots,
        owner: *Service,
        port: u16,
        upstream: u16,
        now: u32,
    ) !void {
        assert(port != 0);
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
        for (&self.peers) |*slot| slot.io = .{};
        for (&self.requests) |*http| {
            http.io = .{};
            http.count = 0;
        }
        assert(!self.peers[0].io.active());
    }

    pub fn close(self: *Slots) void {
        for (&self.peers) |*slot| slot.io.close();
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
            const start: usize = @intFromBool(self.upstream != 0);
            for (self.peers[start..]) |*slot| {
                if (slot.io.active()) continue;
                return slot.start(
                    self.owner,
                    when,
                    remote,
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
        if (self.upstream == 0 or first.io.active() or when.ms < self.next_dial) return;
        assert(self.upstream != self.port);
        self.next_dial = when.ms +| 2_000;
        const fd = net.dial(self.upstream) catch return;
        first.start(self.owner, when, fd, self.port, self.nonce, false, &self.directory) catch {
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
        const extra = @import("daemon_udp.zig").capacity;
        assert(quic_peers.len <= extra);
        var info: [connections + extra]PeerInfo = undefined;
        var count: u32 = 0;
        const ping = std.crypto.random.int(u64) | 1;
        for (&self.peers, 0..) |*slot, i| {
            if (!slot.io.active()) continue;
            assert(slot.io.fd == fds[i].fd);
            slot.advance(fds[i].revents, when, self.owner, ping) catch |err| {
                slot.io.close();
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
