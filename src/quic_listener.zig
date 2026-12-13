//! Accept one inbound p2p-v2/5 connection. The socket owner pins one UDP
//! source address before initialization. Before a Handshake packet proves
//! address ownership, never send more than three times the bytes received.
const std = @import("std");
const assert = std.debug.assert;
const transport = @import("quic_transport.zig");
const packet = @import("quic_packets.zig");
const wire = @import("quic_wire.zig");
const tls = @import("quic_tls_server.zig");
const client_tls = @import("quic_tls.zig");
const params = @import("quic_params.zig");
const client = @import("quic.zig");
const mtu = packet.mtu;

pub const Error = tls.Error || transport.Error || error{
    ExpectedInitial,
    InvalidDatagram,
    NoProgress,
    NoPeerIdentity,
    NoHandshakeKeys,
    NoTrafficKeys,
    IncorrectProtocol,
    NoParameters,
};

pub const Entropy = struct {
    sender: packet.Id,
    handshake: tls.ServerEntropy,

    pub fn fill(self: *Entropy, random: std.Random) void {
        random.bytes(&self.sender);
        random.bytes(&self.handshake.server_random);
        random.bytes(&self.handshake.ephemeral_x25519_seed);
        random.bytes(&self.handshake.ephemeral_mlkem_entropy);
        random.bytes(&self.handshake.ml_dsa_sign_randomness);
        comptime assert(@sizeOf(packet.Id) >= 8);
        comptime assert(@sizeOf(@TypeOf(self.handshake.ephemeral_mlkem_entropy)) == 32);
    }

    pub fn clear(self: *Entropy) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        assert(self.handshake.server_random[0] == 0);
        assert(self.handshake.ephemeral_mlkem_entropy[0] == 0);
    }
};

pub const Server = struct {
    transport: transport.Transport,
    session: tls.Server,
    output: [tls.min_server_flight_buf_bytes]u8,
    allowance: u64,
    validated: bool,

    pub fn init(
        self: *Server,
        memory: *transport.Memory,
        identity: *const client_tls.ZakuraIdentity,
        entropy: *const Entropy,
        datagram: []u8,
        now: u64,
    ) Error!void {
        if (datagram.len < mtu or datagram.len > packet.max_datagram) return error.ExpectedInitial;
        const header = try wire.parse_long_header(datagram);
        const path = try packet.Path.accept(entropy.sender, &header);
        const local = try transport.local_params(&path);
        var encoded: [params.max_encoded_bytes]u8 = undefined;
        const raw = try params.encode(&encoded, .server, &local);
        try self.transport.init(path, memory);
        self.allowance = 0;
        self.validated = false;
        try self.session.init_in_place(&.{
            .server_auth = .{ .zakura_identity = identity },
            .require_client_auth = true,
            .local_transport_params = raw,
        }, &entropy.handshake);
        errdefer self.clear();
        try self.receive(datagram, now);
        const t = &self.transport;
        if (t.stats.packets == 0) return error.ExpectedInitial;
        assert(t.stats.packets > 0);
        assert(!t.online);
    }

    pub fn clear(self: *Server) void {
        self.transport.clear();
        self.session.wipe_secrets();
        std.crypto.secureZero(u8, &self.output);
        const t = &self.transport;
        assert(!t.online);
        assert(self.output[0] == 0);
    }

    pub fn receive(self: *Server, datagram: []u8, now: u64) Error!void {
        if (datagram.len > packet.max_datagram) return error.InvalidDatagram;
        if (datagram.len == 0) return;
        var remaining = datagram;
        const t = &self.transport;
        const start = t.stats.packets;
        for (0..transport.max_coalesced) |_| {
            const before = remaining.len;
            if (datagram.len < mtu and remaining[0] & 0xf0 == 0xc0) return;
            if (try t.read(&remaining, now)) |space| {
                if (space == .handshake and !self.validated) {
                    self.validated = true;
                    t.recovery.set_peer_validated();
                }
                try self.crypto(space);
            }
            assert(remaining.len < before);
            if (remaining.len == 0) break;
        } else return error.TooManyPackets;
        if (!self.validated and t.stats.packets > start) self.allowance +|= datagram.len * 3;
        t.amplification_limited = !self.validated and self.allowance < mtu;
        assert(!t.online or self.validated);
    }

    pub fn send(self: *Server, out: *[mtu]u8, now: u64) Error!?[]const u8 {
        if (!self.validated and self.allowance < mtu) return null;
        const bytes = try self.transport.send(out, now) orelse return null;
        assert(bytes.len > 0 and bytes.len <= mtu);
        assert(self.validated or self.allowance >= bytes.len);
        if (!self.validated) self.allowance -= bytes.len;
        self.transport.amplification_limited = !self.validated and self.allowance < mtu;
        return bytes;
    }

    fn crypto(self: *Server, space: packet.Space) Error!void {
        const t = &self.transport;
        const rx = t.flight(space);
        const bytes = rx.readable();
        if (bytes.len == 0) return;
        const level: client_tls.EncryptionLevel = @enumFromInt(@intFromEnum(space));
        const step = try self.session.feed_crypto(level, bytes, &self.output);
        if (step.consumed != bytes.len) return error.NoProgress;
        rx.consume(step.consumed);
        if (step.handshake_secrets_ready) {
            const secrets = self.session.handshake_secrets() orelse return error.NoHandshakeKeys;
            t.path.install(.handshake, secrets);
        }
        if (step.initial_write) |initial| try t.flight(.initial).write(initial.data);
        if (step.handshake_write) |reply| try t.flight(.handshake).write(reply.data);
        if (step.application_secrets_ready) {
            const secrets = self.session.application_secrets() orelse return error.NoTrafficKeys;
            t.path.install(.application, secrets);
        }
        if (step.handshake_complete) {
            _ = self.session.peer_node_id() orelse return error.NoPeerIdentity;
            const protocol = self.session.negotiated_alpn() orelse return error.IncorrectProtocol;
            if (!std.mem.eql(u8, protocol, client_tls.default_alpn)) return error.IncorrectProtocol;
            const raw = self.session.peer_transport_params() orelse return error.NoParameters;
            try t.establish(raw);
        }
        assert(!t.online or self.session.is_complete());
        assert(!t.online or t.confirmed);
    }
};

const testing = std.testing;

test "real hybrid credentials cross a QUIC connection through every handshake space" {
    const alloc = testing.allocator;
    const c = try alloc.create(client.Client);
    defer alloc.destroy(c);
    const s = try alloc.create(Server);
    defer alloc.destroy(s);
    const ca = try alloc.create(transport.Memory);
    defer alloc.destroy(ca);
    const sa = try alloc.create(transport.Memory);
    defer alloc.destroy(sa);
    var peer = try client_tls.ZakuraIdentity.init(@splat(1));
    defer peer.wipe();
    var own = try client_tls.ZakuraIdentity.init(@splat(4));
    defer own.wipe();
    var rng = std.Random.DefaultPrng.init(0xfd33_1329);
    var ce: client.Entropy = undefined;
    ce.fill(rng.random());
    defer ce.clear();
    var se: Entropy = undefined;
    se.fill(rng.random());
    defer se.clear();
    try c.init(ca, &own, peer.node_id, &ce);
    defer c.clear();
    var out: [mtu]u8 = undefined;
    const start = (try c.transport.send(&out, 1)).?;
    try s.init(sa, &peer, &se, out[0..start.len], 2);
    defer s.clear();
    const st = &s.transport;
    const ct = &c.transport;
    var server_bytes: u64 = 0;
    var client_bytes: u64 = start.len;
    for (1..200) |i| {
        const now = 100_000 * i;
        try st.tick(now);
        try ct.tick(now);
        if (try ct.send(&out, now)) |data| {
            client_bytes += data.len;
            try s.receive(out[0..data.len], now);
        }
        if (try s.send(&out, now)) |data| {
            server_bytes += data.len;
            if (!s.validated) try testing.expect(server_bytes <= 3 * client_bytes);
            try c.receive(out[0..data.len], now);
        }
        if (ct.confirmed and st.confirmed) break;
    }
    try testing.expect(ct.confirmed and st.confirmed);
    try testing.expectEqual(peer.node_id, c.session.peer_node_id().?);
    try testing.expectEqual(own.node_id, s.session.peer_node_id().?);
    const id = try ct.mux.open_stream(.bidi);
    const text = "one authenticated stream";
    try testing.expectEqual(text.len, try ct.mux.write_stream(id, text));
    const data = (try ct.send(&out, 22_000_000)).?;
    try s.receive(out[0..data.len], 22_000_000);
    try testing.expectEqualStrings(text, try st.mux.peek_stream(id));
}
