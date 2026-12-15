//! The peer automaton consumes explicit time and already checked frames. Neither
//! transport nor storage gets a special way to enter the ready state.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const wire = @import("../../wire/root.zig").legacy;

pub const local_version: u32 = wire.protocol_version_nu8_mainnet;
pub const handshake_ms: u64 = 10_000;
pub const heartbeat_ms: u64 = 30_000;
pub const pong_ms: u64 = 15_000;
pub const max_frame = wire.frame_bytes_max;
pub const Error = wire.Error || error{
    AlreadyStarted,
    HandshakeOrder,
    UnexpectedLength,
    ConnectionToSelf,
    NotStarted,
    Timeout,
    TimeReversed,
    PingPending,
    WrongPong,
    Closed,
    FrameNotReady,
};

pub fn magic(network: rules.Network) [4]u8 {
    comptime assert(wire.magic_mainnet.len == 4);
    comptime assert(wire.magic_regtest[0] != wire.magic_mainnet[0]);
    return switch (network) {
        .mainnet => wire.magic_mainnet,
        .testnet => wire.magic_testnet,
        .regtest => wire.magic_regtest,
    };
}

// One owned buffer per inbound stream. Never read past a frame boundary.
// Its slices remain valid until release, even if the kernel has more bytes.
pub const Decoder = struct {
    buffer: []u8,
    network: rules.Network,
    filled: u32 = 0,
    expected: u32 = wire.header_bytes,

    pub fn init(network: rules.Network, buffer: []u8) Decoder {
        assert(buffer.len >= max_frame);
        assert(max_frame == c.max_message + wire.header_bytes);
        return .{ .buffer = buffer[0..max_frame], .network = network };
    }

    pub fn writable(self: *Decoder) []u8 {
        assert(self.filled <= self.expected);
        assert(self.expected <= self.buffer.len);
        return self.buffer[self.filled..self.expected];
    }

    pub fn received(self: *Decoder, size: u32) Error!bool {
        assert(size <= self.writable().len);
        const before = self.filled;
        self.filled += size;
        if (before < wire.header_bytes and self.filled == wire.header_bytes) {
            self.expected = try wire.frame_size(self.buffer[0..self.filled], magic(self.network));
        }
        assert(self.filled >= before);
        assert(self.filled <= self.expected);
        return self.filled == self.expected;
    }

    pub fn frame(self: *const Decoder) Error!wire.Frame {
        if (self.filled != self.expected) return error.FrameNotReady;
        const decoded = try wire.decode(self.buffer[0..self.filled], magic(self.network));
        assert(decoded.consumed == self.filled);
        assert(decoded.payload.len + wire.header_bytes == self.expected);
        return decoded;
    }

    pub fn release(self: *Decoder) void {
        assert(self.filled == self.expected);
        self.filled = 0;
        self.expected = wire.header_bytes;
        assert(self.writable().len == wire.header_bytes);
    }
};

pub const Phase = enum { initial, version, verack, ready, closed };
pub const Message = struct {
    command: []const u8,
    payload: []const u8 = "",

    pub fn encode(self: Message, network: rules.Network, bytes: []u8) Error![]const u8 {
        const frame = try wire.encode(bytes, magic(network), self.command, self.payload);
        assert(frame.len == wire.header_bytes + self.payload.len);
        assert(frame.len <= max_frame);
        return frame;
    }
};

pub const Event = union(enum) {
    send: Message,
    ready,
    data: Message,
    heartbeat,
    ignored,
};

pub const Config = struct {
    network: rules.Network,
    nonce: u64,
    height: u32,
    port: u16 = 0,
    services: u64 = wire.service_network,
    relay: bool = false,
    remote: wire.NetAddr = wire.NetAddr.ipv4(0, .{ 127, 0, 0, 1 }, 0),
};

pub const Session = struct {
    config: Config,
    phase: Phase = .initial,
    limits: wire.Limits = .{},
    remote_height: u32 = 0,
    remote_services: u64 = 0,
    remote_relay: bool = false,
    last_ms: u64 = 0,
    deadline_ms: u64 = 0,
    ping_nonce: ?u64 = null,

    pub fn init(config: Config) Session {
        assert(config.nonce != 0);
        const nu8_active = rules.epoch(config.network, config.height).at_least(.nu8);
        const minimum: u32 = switch (config.network) {
            .mainnet => if (nu8_active)
                wire.protocol_version_nu8_mainnet
            else
                wire.protocol_version_nu7_mainnet,
            .testnet => if (nu8_active)
                wire.protocol_version_nu8_testnet
            else
                wire.protocol_version_nu7_testnet,
            .regtest => wire.protocol_version_min,
        };
        assert(minimum <= local_version);
        return .{
            .config = config,
            .limits = .{ .protocol_version = local_version, .min_protocol_version = minimum },
        };
    }

    pub fn start(self: *Session, out: []u8, now: u64, wall_seconds: i64) Error!Message {
        if (self.phase != .initial) return error.AlreadyStarted;
        const local = wire.NetAddr.ipv4(self.config.services, .{ 0, 0, 0, 0 }, self.config.port);
        const version = wire.Version{
            .version = local_version,
            .services = self.config.services,
            .timestamp = wall_seconds,
            .addr_recv = self.config.remote,
            .addr_from = local,
            .nonce = self.config.nonce,
            .user_agent = "/ziggura:0.1.0/",
            .start_height = self.config.height,
            .relay = self.config.relay,
        };
        const payload = try wire.write_version(out, &version, self.limits);
        self.phase = .version;
        self.last_ms = now;
        self.deadline_ms = now +| handshake_ms;
        assert(self.deadline_ms >= self.last_ms);
        assert(self.ping_nonce == null);
        return .{ .command = "version", .payload = payload };
    }

    fn clock(self: *Session, now: u64) Error!void {
        if (self.phase == .initial) return error.NotStarted;
        if (self.phase == .closed) return error.Closed;
        if (now < self.last_ms) return error.TimeReversed;
        self.last_ms = now;
        if (now >= self.deadline_ms and (self.phase != .ready or self.ping_nonce != null)) {
            return error.Timeout;
        }
        assert(self.phase != .closed);
        assert(self.last_ms == now);
    }

    pub fn tick(self: *Session, now: u64, nonce: u64, out: *[8]u8) Error!?Message {
        errdefer self.phase = .closed;
        try self.clock(now);
        if (self.phase != .ready or now < self.deadline_ms) return null;
        assert(self.ping_nonce == null);
        self.ping_nonce = nonce;
        self.deadline_ms = now +| pong_ms;
        std.mem.writeInt(u64, out, nonce, .little);
        assert(self.deadline_ms >= now);
        return Message{ .command = "ping", .payload = out };
    }

    pub fn on_frame(self: *Session, frame: wire.Frame, now: u64) Error!Event {
        errdefer self.phase = .closed;
        try self.clock(now);
        const command = frame.command;
        const payload = frame.payload;
        assert(command.len <= wire.command_bytes);
        assert(payload.len <= wire.payload_bytes_max);
        if (std.mem.eql(u8, command, "version")) return self.receive_version(payload);
        if (std.mem.eql(u8, command, "verack")) {
            if (self.phase != .verack) return error.HandshakeOrder;
            if (payload.len != 0) return error.UnexpectedLength;
            self.phase = .ready;
            self.deadline_ms = now +| heartbeat_ms;
            return .ready;
        }
        if (self.phase != .ready) return error.HandshakeOrder;
        if (std.mem.eql(u8, command, "ping")) {
            if (payload.len != 8) return error.UnexpectedLength;
            return .{ .send = .{ .command = "pong", .payload = payload } };
        }
        if (std.mem.eql(u8, command, "pong")) {
            if (payload.len != 8) return error.UnexpectedLength;
            const expected = self.ping_nonce orelse return .ignored;
            if (std.mem.readInt(u64, payload[0..8], .little) != expected) return error.WrongPong;
            self.ping_nonce = null;
            self.deadline_ms = now +| heartbeat_ms;
            return .heartbeat;
        }
        return .{ .data = .{ .command = command, .payload = payload } };
    }

    fn receive_version(self: *Session, payload: []const u8) Error!Event {
        if (self.phase != .version) return error.HandshakeOrder;
        const info = try wire.read_version(payload, self.limits);
        if (info.nonce == self.config.nonce) return error.ConnectionToSelf;
        self.limits = try wire.negotiate_limits(
            local_version,
            info.version,
            self.limits.min_protocol_version,
        );
        self.remote_height = info.start_height;
        self.remote_services = info.services;
        self.remote_relay = info.relay;
        self.phase = .verack;
        assert(self.limits.protocol_version <= info.version);
        assert(self.limits.protocol_version <= local_version);
        return .{ .send = .{ .command = "verack" } };
    }
};

fn fake_frame(message: Message) wire.Frame {
    assert(message.command.len <= 12);
    assert(message.payload.len <= wire.payload_bytes_max);
    return .{
        .command = message.command,
        .payload = message.payload,
        .consumed = @intCast(message.payload.len + 24),
    };
}

test "handshake binds protocol, self nonce and time before data" {
    const expect = std.testing.expect;
    const expect_error = std.testing.expectError;
    var a = Session.init(.{ .network = .mainnet, .nonce = 1, .height = 42 });
    var b = Session.init(.{ .network = .mainnet, .nonce = 2, .height = 73 });
    var buf_a: [512]u8 = undefined;
    var buf_b: [512]u8 = undefined;
    const va = try a.start(&buf_a, 100, 1337);
    const vb = try b.start(&buf_b, 101, 1337);
    const early = fake_frame(.{ .command = "block" });
    var copy = a;
    try expect_error(error.HandshakeOrder, copy.on_frame(early, 102));
    try expect_error(error.Closed, copy.on_frame(fake_frame(vb), 103));
    copy = a;
    try expect_error(error.ConnectionToSelf, copy.on_frame(fake_frame(va), 102));
    copy = a;
    try expect_error(error.Timeout, copy.on_frame(fake_frame(vb), 100 + handshake_ms));
    copy = a;
    try expect_error(error.TimeReversed, copy.on_frame(fake_frame(vb), 99));
    const ack_a = (try a.on_frame(fake_frame(vb), 103)).send;
    const ack_b = (try b.on_frame(fake_frame(va), 103)).send;
    try expect((try a.on_frame(fake_frame(ack_b), 104)) == .ready);
    try expect((try b.on_frame(fake_frame(ack_a), 104)) == .ready);
    try expect(a.remote_height == 73 and b.remote_height == 42);
    var ping_buf: [8]u8 = undefined;
    try expect(try a.tick(110, 31, &ping_buf) == null);
    const ping = (try a.tick(104 + heartbeat_ms, 31, &ping_buf)).?;
    const pong = (try b.on_frame(fake_frame(ping), 105 + heartbeat_ms)).send;
    copy = a;
    try expect_error(error.Timeout, copy.tick(104 + heartbeat_ms + pong_ms, 32, &ping_buf));
    try expect((try a.on_frame(fake_frame(pong), 106 + heartbeat_ms)) == .heartbeat);
    try expect(a.ping_nonce == null);
}

test "incremental decoder tolerates every split and never consumes the next frame" {
    const memory = try std.testing.allocator.alloc(u8, max_frame);
    defer std.testing.allocator.free(memory);
    var decoder = Decoder.init(.mainnet, memory);
    var bytes: [256]u8 = undefined;
    const frame = try wire.encode(&bytes, wire.magic_mainnet, "ping", "12345678");
    for (1..frame.len + 1) |split| {
        var offset: usize = 0;
        for (0..frame.len) |_| {
            const dest = decoder.writable();
            const n = @min(split, frame.len - offset, dest.len);
            @memcpy(dest[0..n], frame[offset..][0..n]);
            offset += n;
            if (try decoder.received(@intCast(n))) break;
            try std.testing.expectError(error.FrameNotReady, decoder.frame());
        }
        try std.testing.expectEqual(frame.len, offset);
        try std.testing.expectEqualStrings("12345678", (try decoder.frame()).payload);
        decoder.release();
    }
}
