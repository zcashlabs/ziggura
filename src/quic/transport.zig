//! Single-path QUIC v1 transport. All clocks, datagrams, TLS flights, and
//! application bytes come from the caller. The same object runs on UDP and
//! under deterministic simulation. Never move a Transport after initialization.
const std = @import("std");
const assert = std.debug.assert;
const wire = @import("wire/root.zig");
const frames = wire.frame;
const packet = @import("packets.zig");
const params = @import("params.zig");
const loss = @import("loss.zig");
const crypto = @import("crypto_stream.zig");
const streams = @import("streams/root.zig");
const Space = packet.Space;
const max_sent = loss.max_sent_per_space;
const mtu = packet.mtu;
const spaces = [_]Space{ .initial, .handshake, .application };
pub const Error = packet.Error || loss.Error || streams.Error || crypto.Error || error{
    InvalidPacket,
    InvalidFrame,
    UnexpectedHandshakeDone,
    ConnectionClosed,
    UnsupportedMigration,
    EmptyPacket,
    TooManyPackets,
    RetryNotSupported,
};

// The client opens Control, HeaderSync, Discovery and both relay streams. The
// lower NodeId also opens BlockSync and the two BPv1 streams, in either role.
// Reserve room for all eight on the client and one spare on the server.
const client_streams = 5 + 3;
const server_streams = 3 + 1;
pub const max_streams = client_streams + server_streams;
const stream_bytes = 2 * 1024 * 1024;
const ranges = 256;
const in_flight = max_sent * 2;
pub const max_coalesced = 64;
pub const idle_timeout_us: u64 = 15 * std.time.us_per_s;

// RFC 9000 section 10.1 starts a fresh interval on receipt and on the first
// ack-eliciting send after receipt. A train of retransmissions cannot keep a
// dead connection alive. Capture the PTO floor at the start of each interval.
const Idle = struct {
    period: u64 = idle_timeout_us,
    expires: ?u64 = null,
    allow_send: bool = true,

    fn restart(self: *Idle, now: u64, pto: u64, received: bool) void {
        assert(self.period > 0 and self.period <= idle_timeout_us);
        assert(pto > 0);
        if (!received and !self.allow_send) return;
        self.allow_send = received;
        self.expires = now +| @max(self.period, pto *| 3);
        assert(self.expires.? >= now);
    }
};

pub const Memory = struct {
    slots: [max_streams]streams.StreamSlot,
    recv: [max_streams * stream_bytes]u8,
    send: [max_streams * stream_bytes]u8,
    recv_ranges: [max_streams * ranges]streams.RecvRange,
    send_ranges: [max_streams * ranges]streams.ByteRange,
    sent: [in_flight]streams.InFlightFrame,

    fn storage(self: *Memory) streams.Storage {
        comptime assert(stream_bytes > @import("../common/root.zig").codec.max_block);
        comptime assert(client_streams == 8 and server_streams >= 3);
        return .{
            .streams = &self.slots,
            .recv_bytes = &self.recv,
            .send_bytes = &self.send,
            .recv_ranges = &self.recv_ranges,
            .send_ranges = &self.send_ranges,
            .in_flight = &self.sent,
        };
    }
};

pub fn local_params(path: *const packet.Path) Error!params.TransportParameters {
    const original = if (path.role == .server) path.original.slice() else null;
    // The local transport parameter grants credit to the peer.
    const remote_streams: u32 = if (path.role == .server) client_streams else server_streams;
    var p = try params.zakura_default(path.role, &path.source, original, remote_streams);
    p.max_idle_timeout_ms = idle_timeout_us / std.time.us_per_ms;
    // Flow-control credit may never exceed the space reserved for the peer.
    p.initial_max_stream_data_bidi_local = stream_bytes;
    p.initial_max_stream_data_bidi_remote = stream_bytes;
    p.initial_max_stream_data_uni = 0;
    p.initial_max_data = stream_bytes * max_streams;
    p.disable_active_migration = path.role == .server;
    p.active_connection_id_limit = 8;
    assert(p.initial_max_streams_uni == 0);
    assert(p.initial_max_data <= max_streams * stream_bytes);
    return p;
}

pub const Stats = struct {
    packets: u32 = 0,
    dropped: u32 = 0,
    last_drop: ?packet.Error = null,
    duplicates: u32 = 0,
    sent: u32 = 0,
    lost: u32 = 0,
    probes: u32 = 0,
    frames: u32 = 0,
    stream_bytes_in: u64 = 0,
    stream_bytes_out: u64 = 0,
};

pub const Transport = struct {
    path: packet.Path,
    recovery: loss.Recovery,
    flights: [3]crypto.Stream,
    mux: streams.StreamMux,
    memory: *Memory,
    stats: Stats,
    idle: Idle,
    acked: [max_sent]loss.PacketEvent,
    lost: [max_sent]loss.PacketEvent,
    plain: [packet.max_datagram]u8,
    response: ?[8]u8,
    close_code: ?u64,
    probe: [3]u8,
    amplification_limited: bool,
    online: bool,
    confirmed: bool,
    send_done: bool,
    done_packet: ?u64,

    pub fn init(self: *Transport, path: packet.Path, memory: *Memory) Error!void {
        self.path = path;
        self.idle = .{};
        self.memory = memory;
        self.recovery = try loss.Recovery.init(.{ .is_client = path.role == .client });
        for (&self.flights) |*buffer| buffer.init();
        self.stats = .{};
        self.response = null;
        self.close_code = null;
        self.probe = @splat(0);
        self.amplification_limited = false;
        self.online = false;
        self.confirmed = false;
        self.send_done = false;
        self.done_packet = null;
        assert(self.path.ready(.initial));
        assert(self.recovery.can_send(mtu));
    }

    pub fn clear(self: *Transport) void {
        for (spaces) |s| {
            self.path.discard(s);
            self.flight(s).clear();
        }
        self.online = false;
        std.crypto.secureZero(u8, &self.plain);
        assert(!self.path.ready(.initial));
        assert(!self.path.ready(.application));
    }

    pub fn idle_deadline(self: *const Transport, since: u64) u64 {
        assert(self.idle.period > 0);
        assert(self.idle.period <= idle_timeout_us);
        return self.idle.expires orelse since +| self.idle.period;
    }

    pub fn flight(self: *Transport, space: Space) *crypto.Stream {
        comptime assert(spaces.len == 3);
        assert(@intFromEnum(space) < self.flights.len);
        return &self.flights[@intFromEnum(space)];
    }

    pub fn establish(self: *Transport, raw: []const u8) Error!void {
        const client = self.path.role == .client;
        const peer: params.Role = if (client) .server else .client;
        const remote = try params.decode(raw, peer);
        try params.validate_peer_parameters(peer, &remote, &.{
            .initial_source_cid = self.path.target.slice(),
            .original_destination_cid = if (client) self.path.original.slice() else null,
            .retry_source_cid = if (self.path.retried) |*id| id.slice() else null,
        });
        const local = try local_params(&self.path);
        const n = try params.negotiate(&local, self.path.role, &remote, peer);
        assert(n.effective_idle_timeout_ms > 0);
        self.idle.period = n.effective_idle_timeout_ms * std.time.us_per_ms;
        try self.recovery.set_peer_ack_params(
            n.peer_max_ack_delay_ms * 1000,
            @intCast(n.peer_ack_delay_exponent),
        );
        self.mux = try streams.StreamMux.init(self.memory.storage(), .{
            .role = self.path.role,
            .recv_buf_per_stream = stream_bytes,
            .recv_ranges_per_stream = ranges,
            .send_buf_per_stream = stream_bytes,
            .send_ranges_per_stream = ranges,
            .local_initial_max_data = local.initial_max_data,
            .local_initial_max_stream_data_bidi_local = stream_bytes,
            .local_initial_max_stream_data_bidi_remote = stream_bytes,
            .local_initial_max_stream_data_uni = 0,
            .local_initial_max_streams_bidi = local.initial_max_streams_bidi,
            .local_initial_max_streams_uni = 0,
            .peer_initial_max_data = n.send_max_data,
            .peer_initial_max_stream_data_bidi_local = n.send_max_stream_data_bidi_local,
            .peer_initial_max_stream_data_bidi_remote = n.send_max_stream_data_bidi_remote,
            .peer_initial_max_stream_data_uni = n.send_max_stream_data_uni,
            .peer_initial_max_streams_bidi = n.send_max_streams_bidi,
            .peer_initial_max_streams_uni = n.send_max_streams_uni,
        });
        self.online = true;
        if (!client) {
            self.send_done = true;
            try self.confirm();
        }
        assert(self.path.ready(.application));
        assert(self.path.fixed);
    }

    fn discard(self: *Transport, space: Space) Error!void {
        assert(space != .application);
        self.path.discard(space);
        self.flight(space).clear();
        self.probe[@intFromEnum(space)] = 0;
        try self.recovery.discard_space(space);
        assert(!self.path.ready(space));
    }

    fn confirm(self: *Transport) Error!void {
        if (!self.online) return error.UnexpectedHandshakeDone;
        if (self.confirmed) return;
        try self.discard(.initial);
        try self.discard(.handshake);
        self.confirmed = true;
        self.recovery.set_handshake_confirmed();
        assert(self.online);
        assert(self.path.ready(.application));
    }

    // Read exactly one packet. The caller pumps TLS after each packet, so
    // newly derived keys are ready for a coalesced Handshake or 1-RTT packet.
    pub fn read(
        self: *Transport,
        remaining: *[]u8,
        now: u64,
    ) Error!?Space {
        const input = remaining.*;
        assert(input.len != 0 and input.len <= packet.max_datagram);
        const size = extent(input) catch {
            self.stats.last_drop = error.UnknownPacket;
            remaining.* = input[input.len..];
            self.stats.dropped +|= 1;
            return null;
        };
        assert(size <= input.len and size != 0);
        remaining.* = input[size..];
        self.path.expire(now, self.recovery.pto_duration_us(.application));
        const received = self.path.open(input[0..size], &self.plain) catch |err| {
            self.stats.last_drop = err;
            self.stats.dropped +|= 1;
            return null;
        };
        const space = received.space;
        const eliciting = try ack_eliciting(received.payload, space);
        const result = try self.recovery.on_packet_received(space, received.number, now, eliciting);
        if (result.duplicate) {
            self.stats.duplicates +|= 1;
            return null;
        }
        self.stats.packets +|= 1;
        if (space == .handshake and self.path.role == .server and self.path.ready(.initial)) {
            try self.discard(.initial);
        }
        var body = received.payload;
        while (body.len != 0) {
            const decoded = try frames.decode_frame(body, space);
            try self.handle(space, &decoded.frame, now);
            self.stats.frames +|= 1;
            assert(decoded.consumed > 0);
            body = body[decoded.consumed..];
        }
        self.idle.restart(now, self.recovery.pto_duration_us(space), true);
        return space;
    }

    fn handle(self: *Transport, space: Space, f: *const wire.Frame, now: u64) Error!void {
        assert(self.path.ready(space));
        if (streams.is_stream_frame(f)) {
            if (space != .application or !self.online) return error.InvalidFrame;
            try self.mux.on_frame(f.*);
            if (f.* == .stream) self.stats.stream_bytes_in +|= f.stream.data.len;
            return;
        }
        switch (f.*) {
            .crypto => |data| try self.flight(space).push(data.offset, data.data),
            .ack => |*a| try self.ack(space, a, now),
            .handshake_done => {
                if (self.path.role != .client) return error.UnexpectedHandshakeDone;
                try self.confirm();
            },
            .path_challenge => |value| self.response = value,
            .connection_close => |reason| {
                self.close_code = reason.error_code;
                return error.ConnectionClosed;
            },
            .new_connection_id => |cid| {
                // A fixed path uses sequence 0 for its lifetime.
                if (cid.retire_prior_to != 0) return error.UnsupportedMigration;
            },
            .retire_connection_id => return error.UnsupportedMigration,
            .new_token => if (self.path.role != .client) return error.InvalidFrame,
            .ping, .padding, .path_response => {},
            else => return error.InvalidFrame,
        }
        assert(self.close_code == null);
    }

    fn ack(self: *Transport, space: Space, a: *const frames.AckFrame, now: u64) Error!void {
        const r = try self.recovery.on_ack_received(space, a, now, &self.acked, &self.lost);
        assert(r.acked_count + r.lost_count <= max_sent);
        for (self.acked[0..r.acked_count]) |item| {
            self.flight(space).ack(item.pn);
            if (space == .application) {
                if (self.done_packet == item.pn) self.done_packet = null;
                self.mux.on_packet_acked(item.pn);
            }
        }
        self.lose(space, r.lost_count);
        assert(self.path.ready(space));
    }

    fn lose(self: *Transport, space: Space, count: u32) void {
        assert(count <= self.lost.len);
        for (self.lost[0..count]) |item| {
            self.flight(space).lost(item.pn);
            if (space == .application) {
                if (self.done_packet == item.pn) {
                    self.send_done = true;
                    self.done_packet = null;
                }
                self.mux.on_packet_lost(item.pn);
            }
        }
        self.stats.lost +|= count;
        assert(self.stats.lost >= count);
    }

    pub fn tick(self: *Transport, now: u64) Error!void {
        self.path.expire(now, self.recovery.pto_duration_us(.application));
        const timer = self.recovery.loss_timer() orelse return;
        if (timer.deadline_us > now) return;
        // A server barred from sending has no actual probe to back off.
        if (timer.kind == .pto_probe and self.amplification_limited) return;
        const r = try self.recovery.on_timeout(now, &self.lost);
        self.lose(r.space, r.lost_count);
        if (r.kind == .pto_probe) {
            self.schedule_probes(r.space, r.probe_packets);
        }
        assert(r.lost_count <= max_sent);
        assert(r.probe_packets <= 2);
    }

    fn schedule_probes(self: *Transport, due: Space, count: u8) void {
        assert(count > 0 and count <= 2);
        // RFC 9002 section 6.2.4 requires a probe in the expiring number space.
        // Our hybrid ServerHello needs two datagrams. Until both arrive, a client
        // cannot process any Handshake packet, even when the server has its keys.
        const other: Space = if (due == .initial) .handshake else .initial;
        const space = if (self.path.ready(due)) due else other;
        if (!self.path.ready(space)) return;
        const index = @intFromEnum(space);
        self.probe[index] = count;
        if (count < 2 or space == .application or space == other) return;
        if (!self.path.ready(other)) return;
        self.probe[@intFromEnum(other)] = 0;
        if (space == .initial and self.flight(.initial).send_unacked() != 0) return;
        if (self.flight(other).send_unacked() == 0) return;
        self.probe[index] -= 1;
        self.probe[@intFromEnum(other)] = 1;
        assert(self.probe[index] == 1);
    }

    pub fn close(self: *Transport, out: *[mtu]u8, code: u64) Error![]const u8 {
        if (!self.confirmed or self.close_code != null) return error.ConnectionClosed;
        var buffer: [64]u8 = undefined;
        const frame = wire.Frame{ .connection_close = .{
            .is_application = true,
            .error_code = code,
        } };
        const data = try frames.encode_frame(&buffer, &frame, .application);
        const pn = try self.recovery.next_packet_number(.application);
        const result = try self.path.seal(.application, pn, data, out);
        self.close_code = code;
        assert(result.len <= mtu);
        assert(self.online);
        return result;
    }

    pub fn send(self: *Transport, out: *[mtu]u8, now: u64) Error!?[]const u8 {
        if (self.close_code != null) return error.ConnectionClosed;
        for (spaces) |space| {
            if (!self.path.ready(space)) continue;
            // The hybrid ServerHello needs two Initial packets. Sending the certificate
            // chain before both arrive can exhaust the flight with undecryptable packets.
            // A valid client Handshake also proves receipt and discards our Initial keys.
            if (space == .handshake and self.path.role == .server and
                self.path.ready(.initial) and self.flight(.initial).send_unacked() > 0) continue;
            const can_send = self.probe[@intFromEnum(space)] != 0 or self.recovery.can_send(mtu);
            const data = can_send and self.pending(space) and self.recovery.room(space);
            const ack_pending = self.recovery.need_ack(space);
            const ack_due = self.recovery.ack_due(space, now);
            if (!data and !ack_due) continue;
            const pn = try self.recovery.next_packet_number(space);
            var buffer: [mtu]u8 = undefined;
            const payload = buffer[0..self.path.capacity(space)];
            // A lost ACK can strand the peer on the first CRYPTO fragment. Carry the
            // latest ranges on handshake probes. Never send a packet just to repeat an ACK.
            const repeat = data and space != .application and self.probe[@intFromEnum(space)] > 0;
            const used = if (ack_pending or repeat) try self.write_ack(space, now, payload) else 0;
            assert(!ack_pending or used > 0);
            const extra = if (data) try self.elicit(space, pn, payload[used..]) else 0;
            if (extra == 0 and !ack_due) continue;
            const bytes = try self.path.seal(space, pn, payload[0 .. used + extra], out);
            try self.recovery.on_packet_sent(space, .{
                .pn = pn,
                .sent_time_us = now,
                .sent_bytes = @intCast(bytes.len),
                .token = pn,
                .ack_eliciting = extra != 0,
                .in_flight = extra != 0 or space == .initial,
            });
            if (used != 0) try self.recovery.on_ack_sent(space);
            if (extra != 0) {
                self.idle.restart(now, self.recovery.pto_duration_us(space), false);
                self.probe[@intFromEnum(space)] -|= 1;
            }
            if (space == .handshake and self.path.role == .client and self.path.ready(.initial)) {
                try self.discard(.initial);
            }
            self.stats.sent +|= 1;
            assert(bytes.len > 0 and bytes.len <= mtu);
            assert(space != .application or self.online);
            return bytes;
        }
        return null;
    }

    fn write_ack(self: *Transport, space: Space, now: u64, out: []u8) Error!u32 {
        const ranges_ack = try self.recovery.build_ack_frame(space, now) orelse return 0;
        const bytes = try frames.encode_frame(out, &.{ .ack = ranges_ack }, space);
        assert(bytes.len > 0);
        assert(space != .application or self.recovery.need_ack(space));
        return @intCast(bytes.len);
    }

    fn pending(self: *Transport, space: Space) bool {
        assert(self.path.ready(space));
        if (self.probe[@intFromEnum(space)] != 0 or self.flight(space).pending()) return true;
        if (space != .application) return false;
        assert(self.online);
        return self.send_done or self.response != null or self.mux.has_pending_frames();
    }

    fn elicit(self: *Transport, space: Space, pn: u64, out: []u8) Error!u32 {
        assert(self.path.ready(space));
        if (out.len < 32) return 0;
        const probing = self.probe[@intFromEnum(space)] != 0;
        if (probing) {
            self.stats.probes +|= 1;
            const stream = self.flight(space);
            if (!stream.pending()) {
                // In the same number space, cover two gaps before repeating the
                // oldest one. ACK tracking remains attached to both original packets.
                if (self.probe[@intFromEnum(space)] == 2) {
                    stream.probe_pair();
                } else {
                    stream.probe();
                }
            }
            if (space == .application) {
                if (self.done_packet != null) self.send_done = true;
                if (!self.send_done) self.mux.probe();
            }
        }
        if (try self.flight(space).poll(pn, out)) |n| return n;
        if (space == .application) {
            if (self.send_done) {
                self.send_done = false;
                self.done_packet = pn;
                const f = try frames.encode_frame(out, &.handshake_done, space);
                return @intCast(f.len);
            }
            if (self.response) |value| {
                self.response = null;
                const f = try frames.encode_frame(out, &.{ .path_response = value }, space);
                return @intCast(f.len);
            }
            var written: u32 = 0;
            for (0..4) |_| {
                if (out.len - written < 32) break;
                const f = try self.mux.poll_frame(pn, out[written..]) orelse break;
                self.stats.stream_bytes_out +|= f.data_len;
                written += f.bytes_written;
            }
            if (written > 0) {
                assert(written <= out.len);
                return written;
            }
        }
        if (!probing) return 0;
        const f = try frames.encode_frame(out, &.ping, space);
        assert(f.len == 1);
        return 1;
    }
};

fn extent(input: []const u8) Error!usize {
    assert(input.len > 0);
    const kind = try wire.peek_packet_kind(input);
    switch (kind) {
        .initial, .handshake, .zero_rtt => {
            const header = try wire.parse_long_header(input);
            assert(header.total_len <= input.len);
            return header.total_len;
        },
        .short => return input.len,
        else => return error.InvalidPacket,
    }
}

fn ack_eliciting(body: []const u8, space: Space) Error!bool {
    if (body.len == 0) return error.EmptyPacket;
    var rest = body;
    while (rest.len > 0) {
        const f = try frames.decode_frame(rest, space);
        assert(f.consumed > 0 and f.consumed <= rest.len);
        switch (f.frame) {
            .ack, .connection_close, .padding => rest = rest[f.consumed..],
            else => return true,
        }
    }
    assert(rest.len == 0);
    return false;
}

const testing = std.testing;
const keys = @import("tls/keyschedule.zig");

fn arrange(
    client: *Transport,
    server: *Transport,
    client_memory: *Memory,
    server_memory: *Memory,
) !void {
    const source: packet.Id = @splat(1);
    const original: packet.Id = @splat(2);
    try client.init(try packet.Path.connect(source, original), client_memory);
    var out: [mtu]u8 = undefined;
    try client.flight(.initial).write("hello");
    const initial = (try client.send(&out, 1)).?;
    const header = try wire.parse_long_header(initial);
    const remote: packet.Id = @splat(3);
    try server.init(try packet.Path.accept(remote, &header), server_memory);
    var input = out[0..initial.len];
    try testing.expectEqual(Space.initial, try server.read(&input, 2));
    try testing.expectEqualStrings("hello", server.flight(.initial).readable());
    try server.flight(.initial).write("please");
    const response = (try server.send(&out, 3)).?;
    input = out[0..response.len];
    try testing.expectEqual(Space.initial, try client.read(&input, 4));
    try testing.expectEqualStrings("please", client.flight(.initial).readable());
    const secrets = keys.TrafficSecrets{ .client = @splat(0xc3), .server = @splat(0xc4) };
    var raw: [params.max_encoded_bytes]u8 = undefined;
    const parties = [_]*Transport{ client, server };
    for (parties, 0..) |end, i| {
        end.path.install(.application, secrets);
        const peer = parties[1 - i];
        const config = try local_params(&peer.path);
        const encoded = try params.encode(&raw, peer.path.role, &config);
        try end.establish(encoded);
    }
    const done = (try server.send(&out, 5)).?;
    input = out[0..done.len];
    try testing.expectEqual(Space.application, try client.read(&input, 6));
    try testing.expect(client.confirmed and server.confirmed);
    assert(client.online);
    assert(server.online);
}

test "all optional v2 streams fit when the QUIC client wins every opening" {
    const alloc = testing.allocator;
    const client = try alloc.create(Transport);
    defer alloc.destroy(client);
    const server = try alloc.create(Transport);
    defer alloc.destroy(server);
    const ca = try alloc.create(Memory);
    defer alloc.destroy(ca);
    const sa = try alloc.create(Memory);
    defer alloc.destroy(sa);
    try arrange(client, server, ca, sa);
    defer client.clear();
    defer server.clear();
    for (0..8) |i| {
        try testing.expectEqual(@as(u64, i * 4), try client.mux.open_stream(.bidi));
    }
    for (0..4) |i| {
        try testing.expectEqual(@as(u64, i * 4 + 1), try server.mux.open_stream(.bidi));
    }
    try testing.expectError(error.StreamLimit, client.mux.open_stream(.bidi));
    try testing.expectError(error.StreamLimit, server.mux.open_stream(.bidi));
}

fn transfer(from: *Transport, to: *Transport, now: u64, lose_packet: bool) !bool {
    var out: [mtu]u8 = undefined;
    const encoded = try from.send(&out, now) orelse return false;
    assert(encoded.len <= mtu);
    if (lose_packet) return true;
    var input = out[0..encoded.len];
    const result = try to.read(&input, now);
    try testing.expectEqual(Space.application, result);
    assert(input.len == 0);
    return true;
}

test "authenticated stream reassembles after periodic packet loss and long ACK-only traffic" {
    const alloc = testing.allocator;
    const client = try alloc.create(Transport);
    defer alloc.destroy(client);
    const server = try alloc.create(Transport);
    defer alloc.destroy(server);
    const ca = try alloc.create(Memory);
    defer alloc.destroy(ca);
    const sa = try alloc.create(Memory);
    defer alloc.destroy(sa);
    try arrange(client, server, ca, sa);
    defer client.clear();
    defer server.clear();
    const id = try client.mux.open_stream(.bidi);
    // 640 KiB exercises >256 ACK-only server packets under RFC 9000 delayed ACK (1 ACK / 2 pkts).
    const payload = try alloc.alloc(u8, 640 * 1024);
    defer alloc.free(payload);
    var rand = std.Random.DefaultPrng.init(1234);
    rand.random().bytes(payload);
    try testing.expectEqual(payload.len, try client.mux.write_stream(id, payload));
    try client.mux.finish_stream(id);
    var input: usize = 0;
    for (1..5_000) |i| {
        const now = i * 2_000;
        try client.tick(now);
        try server.tick(now);
        _ = try transfer(client, server, now, i % 23 == 9);
        _ = try transfer(server, client, now, false);
        const bytes = try server.mux.peek_stream(id);
        try testing.expectEqualSlices(u8, payload[input..][0..bytes.len], bytes);
        try server.mux.drop_stream(id, @intCast(bytes.len));
        input += bytes.len;
        if (input == payload.len) break;
    }
    try testing.expectEqual(payload.len, input);
    try testing.expect(client.stats.lost > 0);
    try testing.expect(server.stats.sent > 256);
    try testing.expectEqual(payload.len, server.mux.conn_recv_consumed);
}

test "a probe recovers a dropped standalone Initial ACK without an ACK loop" {
    const alloc = testing.allocator;
    const client = try alloc.create(Transport);
    defer alloc.destroy(client);
    const server = try alloc.create(Transport);
    defer alloc.destroy(server);
    const ca = try alloc.create(Memory);
    defer alloc.destroy(ca);
    const sa = try alloc.create(Memory);
    defer alloc.destroy(sa);
    const source: packet.Id = @splat(1);
    const original: packet.Id = @splat(2);
    try client.init(try packet.Path.connect(source, original), ca);
    defer client.clear();
    var out: [mtu]u8 = undefined;
    try client.flight(.initial).write("hello");
    const initial = (try client.send(&out, 1)).?;
    const header = try wire.parse_long_header(initial);
    const remote: packet.Id = @splat(3);
    try server.init(try packet.Path.accept(remote, &header), sa);
    defer server.clear();
    var input = out[0..initial.len];
    try testing.expectEqual(Space.initial, try server.read(&input, 2));
    try server.flight(.initial).write("response");
    const reply = (try server.send(&out, 3)).?;
    input = out[0..reply.len];
    try testing.expectEqual(Space.initial, try client.read(&input, 4));
    try testing.expect(client.recovery.need_ack(.initial));
    _ = (try client.send(&out, 5)).?; // Drop the ACK packet.
    try testing.expect(!client.recovery.need_ack(.initial));
    try testing.expect(try client.send(&out, 6) == null);
    try testing.expectEqual(0, server.flight(.initial).send_acked());

    client.probe[@intFromEnum(Space.initial)] = 1;
    const probe = (try client.send(&out, 7)).?;
    input = out[0..probe.len];
    try testing.expectEqual(Space.initial, try server.read(&input, 8));
    try testing.expectEqual("response".len, server.flight(.initial).send_acked());
    try testing.expect(server.recovery.need_ack(.initial));
    const ack = (try server.send(&out, 9)).?;
    input = out[0..ack.len];
    try testing.expectEqual(Space.initial, try client.read(&input, 10));
    try testing.expect(try client.send(&out, 11) == null);
    try testing.expect(try server.send(&out, 12) == null);
}

test "a lost hybrid ServerHello needs both Initial fragments before Handshake data" {
    const alloc = testing.allocator;
    const client = try alloc.create(Transport);
    defer alloc.destroy(client);
    const server = try alloc.create(Transport);
    defer alloc.destroy(server);
    const ca = try alloc.create(Memory);
    defer alloc.destroy(ca);
    const sa = try alloc.create(Memory);
    defer alloc.destroy(sa);
    try client.init(try packet.Path.connect(@splat(1), @splat(2)), ca);
    defer client.clear();
    var out: [mtu]u8 = undefined;
    try client.flight(.initial).write("hello");
    const initial = (try client.send(&out, 1)).?;
    const header = try wire.parse_long_header(initial);
    try server.init(try packet.Path.accept(@splat(3), &header), sa);
    defer server.clear();
    var input = out[0..initial.len];
    try testing.expectEqual(Space.initial, try server.read(&input, 2));
    server.path.install(.handshake, .{ .client = @splat(0xc3), .server = @splat(0xc4) });
    var hello: [1658]u8 = undefined;
    for (&hello, 0..) |*b, i| b.* = @truncate(i);
    try server.flight(.initial).write(&hello);
    try server.flight(.handshake).write("certificate");
    // Drop both Initial packets. Handshake data still waits for the peer to have keys.
    for (3..5) |now| _ = (try server.send(&out, now)).?;
    try testing.expect(try server.send(&out, 5) == null);
    try testing.expectEqual(0, server.flight(.handshake).send_sent_high);
    const timer = server.recovery.loss_timer().?;
    try testing.expectEqual(Space.initial, timer.space);
    try server.tick(timer.deadline_us);
    try testing.expectEqualSlices(u8, &.{ 2, 0, 0 }, &server.probe);
    for (0..2) |i| {
        const part = (try server.send(&out, timer.deadline_us + i)).?;
        input = out[0..part.len];
        const got = try client.read(&input, timer.deadline_us + 10 + i);
        try testing.expectEqual(Space.initial, got);
    }
    try testing.expectEqualSlices(u8, &hello, client.flight(.initial).readable());
    try testing.expect(try server.send(&out, timer.deadline_us + 12) == null);
    const ack = (try client.send(&out, timer.deadline_us + 14)).?;
    input = out[0..ack.len];
    try testing.expectEqual(Space.initial, try server.read(&input, timer.deadline_us + 20));
    try testing.expectEqual(0, server.flight(.initial).send_unacked());
    client.path.install(.handshake, .{ .client = @splat(0xc3), .server = @splat(0xc4) });
    const cert = (try server.send(&out, timer.deadline_us + 21)).?;
    input = out[0..cert.len];
    const received = try client.read(&input, timer.deadline_us + 22);
    try testing.expectEqual(Space.handshake, received);
    try testing.expectEqualSlices(u8, "certificate", client.flight(.handshake).readable());
    const next = server.recovery.loss_timer().?;
    try testing.expectEqual(Space.handshake, next.space);
    try server.tick(next.deadline_us);
    try testing.expectEqualSlices(u8, &.{ 0, 2, 0 }, &server.probe);
}

test "idle clock restarts once on send and captures the PTO floor at that instant" {
    var timer = Idle{ .period = 15_000_000 };
    timer.restart(1_000, 10_000, true);
    try testing.expectEqual(15_001_000, timer.expires.?);
    timer.restart(4_000, 7_000_000, false);
    try testing.expectEqual(21_004_000, timer.expires.?);
    // A blackholed peer cannot keep extending the timer by making us probe.
    timer.restart(19_000_000, 14_000_000, false);
    try testing.expectEqual(21_004_000, timer.expires.?);
    timer.restart(20_000_000, 100_000, true);
    try testing.expectEqual(35_000_000, timer.expires.?);
    timer.restart(20_050_000, 100_000, false);
    try testing.expectEqual(35_050_000, timer.expires.?);
    timer.restart(std.math.maxInt(u64) - 7, std.math.maxInt(u64), true);
    try testing.expectEqual(std.math.maxInt(u64), timer.expires.?);
}
