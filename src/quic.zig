//! Native outbound p2p-v2/5 handshake. The caller supplies a pinned node
//! identity, fresh randomness, a monotonic clock and datagram I/O.
const std = @import("std");
const assert = std.debug.assert;
const wire = @import("quic_wire.zig");
const packet = @import("quic_packets.zig");
const tls = @import("quic_tls.zig");
const params = @import("quic_params.zig");
const transport = @import("quic_transport.zig");
const loss = @import("quic_loss.zig");
pub const Memory = transport.Memory;
pub const mtu = packet.mtu;
pub const max_datagram = packet.max_datagram;
pub const Space = packet.Space;
pub const Error = tls.Error || transport.Error || error{
    NoPeerIdentity,
    NoHandshakeKeys,
    NoTrafficKeys,
    NoParameters,
    IncorrectProtocol,
    NoProgress,
    DatagramTooLarge,
};

pub const Entropy = struct {
    sender: packet.Id,
    recipient: packet.Id,
    handshake: tls.ClientEntropy,

    pub fn fill(self: *Entropy, random: std.Random) void {
        random.bytes(&self.sender);
        random.bytes(&self.recipient);
        random.bytes(&self.handshake.client_random);
        random.bytes(&self.handshake.ephemeral_x25519_seed);
        random.bytes(&self.handshake.ephemeral_mlkem_seed);
        random.bytes(&self.handshake.ml_dsa_sign_randomness);
        comptime assert(@sizeOf(packet.Id) >= 8);
        comptime assert(@sizeOf(@TypeOf(self.handshake.ephemeral_mlkem_seed)) == 64);
    }

    pub fn clear(self: *Entropy) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        assert(self.handshake.client_random[0] == 0);
        assert(self.handshake.ephemeral_mlkem_seed[0] == 0);
    }
};

pub const Client = struct {
    transport: transport.Transport,
    session: tls.Client,
    hello: [tls.min_flight1_buf_bytes]u8,
    hello_len: u32,
    finish: [tls.wire.max_handshake_message_bytes]u8,
    target: [32]u8,
    retried: bool,

    // The identity and memory must live as long as this instance.
    pub fn init(
        self: *Client,
        memory: *Memory,
        identity: *const tls.ZakuraIdentity,
        expected: [32]u8,
        entropy: *const Entropy,
    ) Error!void {
        const path = try packet.Path.connect(entropy.sender, entropy.recipient);
        const local = try transport.local_params(&path);
        var encoded: [params.max_encoded_bytes]u8 = undefined;
        const raw = try params.encode(&encoded, .client, &local);
        try self.transport.init(path, memory);
        self.retried = false;
        self.target = expected;
        try self.session.init_in_place(&.{
            .peer_auth = .{ .zakura_node_id = expected },
            .client_auth = .{ .zakura_identity = identity },
            .local_transport_params = raw,
        }, &entropy.handshake);
        errdefer self.clear();
        const initial = try self.session.start_handshake(&self.hello);
        assert(initial.level == .initial);
        assert(initial.data.ptr == &self.hello);
        self.hello_len = @intCast(initial.data.len);
        try self.transport.flight(.initial).write(initial.data);
        const t = &self.transport;
        assert(!t.online);
    }

    pub fn clear(self: *Client) void {
        self.transport.clear();
        self.session.wipe_secrets();
        std.crypto.secureZero(u8, &self.hello);
        std.crypto.secureZero(u8, &self.finish);
        const t = &self.transport;
        assert(!t.online);
        assert(self.hello[0] == 0);
    }

    pub fn receive(self: *Client, datagram: []u8, now: u64) Error!void {
        if (datagram.len > max_datagram) return error.DatagramTooLarge;
        if (datagram.len == 0) return;
        const kind = wire.peek_packet_kind(datagram) catch {
            self.transport.stats.dropped +|= 1;
            return;
        };
        if (kind == .retry) return self.retry(datagram);
        var remaining = datagram;
        for (0..transport.max_coalesced) |_| {
            const before = remaining.len;
            if (try self.transport.read(&remaining, now)) |space| try self.crypto(space);
            assert(remaining.len < before);
            if (remaining.len == 0) return;
        }
        assert(remaining.len != 0);
        return error.TooManyPackets;
    }

    fn retry(self: *Client, datagram: []const u8) Error!void {
        const t = &self.transport;
        t.path.retry(datagram) catch {
            t.stats.dropped +|= 1;
            return;
        };
        assert(!self.retried and !t.online);
        // RFC 9000 section 17.2.5.3. Re-send the same ClientHello, preserve
        // packet number continuity, and reset congestion and RTT estimates.
        self.retried = true;
        const next = t.recovery.spaces[0].next_pn;
        t.recovery = try loss.Recovery.init(.{});
        t.recovery.spaces[0].next_pn = next;
        t.flight(.initial).clear();
        try t.flight(.initial).write(self.hello[0..self.hello_len]);
        assert(t.path.retried != null);
    }

    fn crypto(self: *Client, space: Space) Error!void {
        const t = &self.transport;
        const rx = t.flight(space);
        const bytes = rx.readable();
        if (bytes.len == 0) return;
        const level: tls.EncryptionLevel = @enumFromInt(@intFromEnum(space));
        const step = try self.session.feed_crypto(level, bytes, &self.finish);
        if (step.consumed != bytes.len) return error.NoProgress;
        rx.consume(step.consumed);
        if (step.handshake_secrets_ready) {
            const keys = self.session.handshake_secrets() orelse return error.NoHandshakeKeys;
            t.path.install(.handshake, keys);
        }
        if (step.write) |write| {
            const send_space: Space = @enumFromInt(@intFromEnum(write.level));
            try t.flight(send_space).write(write.data);
        }
        if (step.application_secrets_ready) {
            const keys = self.session.application_secrets() orelse return error.NoTrafficKeys;
            t.path.install(.application, keys);
        }
        if (step.handshake_complete) {
            _ = self.session.peer_node_id() orelse return error.NoPeerIdentity;
            const protocol = self.session.negotiated_alpn() orelse return error.IncorrectProtocol;
            if (!std.mem.eql(u8, protocol, tls.default_alpn)) return error.IncorrectProtocol;
            const raw = self.session.peer_transport_params() orelse return error.NoParameters;
            try t.establish(raw);
        }
        assert(rx.readable().len == 0);
        assert(!t.online or self.session.is_complete());
    }
};

test "a pinned hybrid client fragments its hello and retries exactly once" {
    const alloc = std.testing.allocator;
    const client = try alloc.create(Client);
    defer alloc.destroy(client);
    const memory = try alloc.create(Memory);
    defer alloc.destroy(memory);
    var identity = try tls.ZakuraIdentity.init(@splat(1));
    defer identity.wipe();
    const public = "bee4ed7d2e07dd73d681bdc52e8efb8aa4860cfbe832ef5b1479d7b313a9b72f";
    try std.testing.expectEqualStrings(public, &std.fmt.bytesToHex(identity.node_id, .lower));
    var rng = std.Random.DefaultPrng.init(0x711);
    var entropy: Entropy = undefined;
    entropy.fill(rng.random());
    defer entropy.clear();
    try client.init(memory, &identity, @splat(3), &entropy);
    defer client.clear();
    var encoded: [mtu]u8 = undefined;
    var retry_buf: [mtu]u8 = undefined;
    const t = &client.transport;
    try std.testing.expect(client.hello_len > mtu);
    const first = (try t.send(&encoded, 0)).?;
    try std.testing.expectEqual(mtu, first.len);
    const retry = try wire.encode_retry_packet(
        &retry_buf,
        &entropy.recipient,
        &entropy.sender,
        "serverscid",
        "check",
        7,
    );
    try client.receive(retry_buf[0..retry.len], 1);
    try client.receive(retry_buf[0..retry.len], 2);
    try std.testing.expect(client.retried);
    try std.testing.expectEqual(1, t.stats.dropped);
    const retried = (try t.send(&encoded, 2)).?;
    const keys = try wire.crypto.derive_initial_secrets("serverscid");
    var data: [mtu]u8 = undefined;
    const p = try wire.unprotect_long_packet(encoded[0..retried.len], &data, null, &keys.client);
    try std.testing.expectEqualStrings("check", p.token);
    try std.testing.expectEqual(1, p.packet_number);
    try std.testing.expect(!t.online);
    try std.testing.expect((try t.send(&encoded, 3)) != null);
    try std.testing.expect((try t.send(&encoded, 4)) == null);
}
