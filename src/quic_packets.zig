//! Packet protection for a single fixed QUIC path. Receive buffers belong to
//! the caller. Never update the connection ID or packet number from a packet
//! that fails authentication. The TLS layer authenticates the long header IDs.
const std = @import("std");
const assert = std.debug.assert;
const wire = @import("quic_wire.zig");
const params = @import("quic_params.zig");
const ConnectionId = params.ConnectionId;
const Secrets = @import("quic_tls_keyschedule.zig").TrafficSecrets;
const Keys = wire.PacketKeys;
pub const Space = wire.PacketSpace;
pub const mtu = 1200;
pub const max_datagram = 65_527;
const retry_limit = 768;
const id_bytes = 12;
pub const Id = [id_bytes]u8;
pub const Error = wire.Error || params.Error || error{
    MissingTrafficKeys,
    InvalidDestination,
    UnexpectedSource,
    InvalidRetry,
    UnknownKeyPhase,
    KeyLimit,
    UnknownPacket,
};

const Level = struct {
    write: Keys = undefined,
    read: Keys = undefined,
    ready: bool = false,
    largest: ?u64 = null,

    fn install(self: *Level, role: params.Role, client: Keys, server: Keys) void {
        assert(!self.ready);
        self.write = if (role == .client) client else server;
        self.read = if (role == .client) server else client;
        self.ready = true;
        assert(self.largest == null);
    }

    fn observe(self: *Level, pn: u64) void {
        assert(self.ready);
        self.largest = @max(self.largest orelse 0, pn);
        assert(self.largest.? >= pn);
    }

    fn wipe(self: *Level) void {
        std.crypto.secureZero(u8, std.mem.asBytes(&self.write));
        std.crypto.secureZero(u8, std.mem.asBytes(&self.read));
        self.largest = null;
        self.ready = false;
        assert(!self.ready);
        assert(self.largest == null);
    }
};

// RFC 9001 section 6. Keep the header protection keys for the lifetime
// of the connection. Precompute one next pair. A bad tag cannot rotate
// keys, consume a phase or force repeated key derivation.
const Rotation = struct {
    current: bool = false,
    count: u32 = 0,
    first: ?u64 = null,
    prior: ?Keys = null,
    deadline: u64 = 0,
    now: u64 = 0,
    retention: u64 = 0,
    incoming: Keys = undefined,
    outgoing: Keys = undefined,
    secrets: Secrets = undefined,

    fn prepare(self: *Rotation, role: params.Role, app: *const Level) void {
        const c = wire.crypto.derive_next_secret(self.secrets.client);
        const s = wire.crypto.derive_next_secret(self.secrets.server);
        self.secrets = .{ .client = c, .server = s };
        self.incoming = wire.crypto.derive_packet_keys(if (role == .client) s else c);
        self.outgoing = wire.crypto.derive_packet_keys(if (role == .client) c else s);
        self.incoming.hp = app.read.hp;
        self.outgoing.hp = app.write.hp;
        assert(app.ready);
        assert(self.current == (self.count % 2 == 1));
    }

    fn advance(self: *Rotation, role: params.Role, app: *Level, pn: u64) void {
        assert(app.largest == null or pn > app.largest.?);
        self.prior = app.read;
        self.deadline = self.now +| self.retention;
        self.first = pn;
        self.current = !self.current;
        self.count += 1;
        app.read = self.incoming;
        app.write = self.outgoing;
        self.prepare(role, app);
        assert(self.prior != null);
    }

    fn forget(self: *Rotation) void {
        if (self.prior) |*old| std.crypto.secureZero(u8, std.mem.asBytes(old));
        self.prior = null;
        assert(self.prior == null);
        assert(self.current == (self.count % 2 == 1));
    }
};

pub const Received = struct {
    space: Space,
    number: u64,
    payload: []const u8,
};

pub const Path = struct {
    role: params.Role,
    source: Id,
    original: ConnectionId,
    target: ConnectionId,
    fixed: bool,
    retried: ?ConnectionId = null,
    token: [retry_limit]u8 = undefined,
    token_len: u16 = 0,
    levels: [3]Level = @splat(.{}),
    rotation: Rotation = .{},

    pub fn connect(source: Id, destination: Id) Error!Path {
        const original = try ConnectionId.from_slice(&destination);
        var path = Path{
            .role = .client,
            .source = source,
            .original = original,
            .target = original,
            .fixed = false,
        };
        try path.initial();
        assert(path.target.len >= 8);
        assert(path.ready(.initial));
        return path;
    }

    pub fn accept(source: Id, header: *const wire.LongHeader) Error!Path {
        if (header.packet_type != .initial or header.dcid.len < 8) return error.UnknownPacket;
        if (header.version != wire.version_1 or header.token.len != 0) return error.UnknownPacket;
        var path = Path{
            .role = .server,
            .source = source,
            .original = try ConnectionId.from_slice(header.dcid),
            .target = try ConnectionId.from_slice(header.scid),
            .fixed = true,
        };
        try path.initial();
        assert(path.fixed);
        assert(path.ready(.initial));
        return path;
    }

    fn initial(self: *Path) Error!void {
        const id = if (self.retried) |*id| id.slice() else self.original.slice();
        const secrets = try wire.crypto.derive_initial_secrets(id);
        const initial_keys = &self.levels[0];
        initial_keys.wipe();
        initial_keys.install(self.role, secrets.client, secrets.server);
        assert(self.ready(.initial));
        assert(!self.ready(.handshake));
    }

    pub fn retry(self: *Path, packet: []const u8) Error!void {
        if (self.fixed or self.retried != null) return error.InvalidRetry;
        const r = try wire.decode_retry_packet(packet, self.original.slice());
        if (!std.mem.eql(u8, &self.source, r.dcid)) return error.InvalidRetry;
        if (self.original.eql_slice(r.scid)) return error.InvalidRetry;
        if (r.token.len == 0 or r.token.len > retry_limit) return error.InvalidRetry;
        self.retried = try ConnectionId.from_slice(r.scid);
        self.target = self.retried.?;
        self.token_len = @intCast(r.token.len);
        @memcpy(self.token[0..self.token_len], r.token);
        try self.initial();
        assert(self.role == .client);
        assert(!self.fixed);
    }

    pub fn install(self: *Path, space: Space, secrets: Secrets) void {
        assert(space != .initial);
        const level = &self.levels[@intFromEnum(space)];
        level.install(
            self.role,
            wire.crypto.derive_packet_keys(secrets.client),
            wire.crypto.derive_packet_keys(secrets.server),
        );
        if (space == .application) {
            self.rotation.secrets = secrets;
            self.rotation.prepare(self.role, level);
        }
        assert(level.ready);
    }

    pub fn expire(self: *Path, now: u64, pto: u64) void {
        const r = &self.rotation;
        assert(now >= r.now);
        r.now = now;
        r.retention = pto *| 3;
        if (r.prior != null and now >= r.deadline) r.forget();
        assert(r.prior == null or now < r.deadline);
    }

    pub fn ready(self: *const Path, space: Space) bool {
        comptime assert(@intFromEnum(Space.initial) == 0);
        comptime assert(@intFromEnum(Space.application) == 2);
        return self.levels[@intFromEnum(space)].ready;
    }

    pub fn discard(self: *Path, space: Space) void {
        self.levels[@intFromEnum(space)].wipe();
        if (space == .application) {
            std.crypto.secureZero(u8, std.mem.asBytes(&self.rotation));
            self.rotation = .{};
        }
        if (space == .initial) {
            std.crypto.secureZero(u8, &self.token);
            self.token_len = 0;
        }
        assert(!self.ready(space));
        assert(self.token_len <= retry_limit);
    }

    pub fn open(self: *Path, packet: []u8, plain: []u8) Error!Received {
        assert(packet.len <= max_datagram);
        if (packet.len == 0) return error.Truncated;
        if (packet[0] & 0x80 == 0) return self.open_short(packet, plain);
        const hdr = try wire.parse_long_header(packet);
        if (hdr.total_len != packet.len) return error.UnknownPacket;
        const space = switch (hdr.packet_type) {
            .initial => Space.initial,
            .handshake => Space.handshake,
            else => return error.UnknownPacket,
        };
        const level = &self.levels[@intFromEnum(space)];
        if (!level.ready) return error.MissingTrafficKeys;
        const to_original = self.role == .server and space == .initial and
            self.original.eql_slice(hdr.dcid);
        if (!to_original and !std.mem.eql(u8, &self.source, hdr.dcid)) {
            return error.InvalidDestination;
        }
        if (self.fixed and !self.target.eql_slice(hdr.scid)) return error.UnexpectedSource;
        if (self.role == .client and hdr.token.len != 0) return error.InvalidRetry;
        const result = try wire.unprotect_long_packet(packet, plain, level.largest, &level.read);
        if (!self.fixed) {
            assert(space == .initial);
            self.target = try ConnectionId.from_slice(result.scid);
            self.fixed = true;
        }
        level.observe(result.packet_number);
        assert(result.consumed == packet.len);
        return .{ .space = space, .number = result.packet_number, .payload = result.plaintext };
    }

    fn open_short(self: *Path, packet: []u8, plain: []u8) Error!Received {
        const app = &self.levels[2];
        if (!app.ready) return error.MissingTrafficKeys;
        const hdr = try wire.parse_short_header(packet, self.source.len);
        if (!std.mem.eql(u8, &self.source, hdr.dcid)) return error.InvalidDestination;
        const hp = try wire.crypto.remove_header_protection(packet, hdr.pn_offset, app.read.hp);
        const pn = try wire.varint.decode_packet_number(app.largest, hp.truncated_pn, hp.pn_len);
        const start = hdr.pn_offset + hp.pn_len;
        if (start + wire.crypto.aead_tag_bytes > packet.len) return error.Truncated;
        const r = &self.rotation;
        const change = hp.key_phase != r.current;
        const older = change and r.first != null and pn < r.first.?;
        const keys = if (older and r.prior != null)
            &r.prior.?
        else if (change) &r.incoming else &app.read;
        const data = try wire.crypto.decrypt_payload(
            plain,
            packet[start..],
            packet[0..start],
            pn,
            keys,
        );
        if (older and r.prior == null) return error.UnknownKeyPhase;
        if (change and !older) {
            if (app.largest != null and pn <= app.largest.?) return error.UnknownKeyPhase;
            if (r.count >= 1 << 22) return error.KeyLimit;
            r.advance(self.role, app, pn);
        }
        if (!older) r.first = @min(r.first orelse pn, pn);
        app.observe(pn);
        assert(self.fixed);
        assert(app.ready);
        return .{ .space = .application, .number = pn, .payload = data };
    }

    pub fn capacity(self: *const Path, space: Space) u32 {
        // Reserve a full size CID, a four-byte number, the AEAD tag, and
        // long header fields. The remainder is available to the frame writer.
        comptime assert(mtu >= 1200 and retry_limit < mtu - 80);
        assert(self.token_len <= retry_limit);
        return (mtu - 80) - @as(u32, if (space == .initial) self.token_len else 0);
    }

    pub fn seal(
        self: *const Path,
        space: Space,
        number: u64,
        payload: []const u8,
        dst: *[mtu]u8,
    ) Error![]const u8 {
        const level = &self.levels[@intFromEnum(space)];
        if (!level.ready) return error.MissingTrafficKeys;
        assert(payload.len <= self.capacity(space));
        const id = self.target.slice();
        if (space == .application) {
            // One bounded connection terminates well before the AES-GCM limit.
            if (number >= 1 << 22) return error.KeyLimit;
            return wire.protect_short_packet(dst, &.{
                .key_phase = self.rotation.current,
                .dcid = id,
                .packet_number = number,
                .pn_len = 4,
            }, payload, &level.write);
        }
        const first = space == .initial;
        const token = if (first) self.token[0..self.token_len] else "";
        const bytes = try wire.protect_long_packet(dst, &.{
            .packet_type = if (first) .initial else .handshake,
            .dcid = id,
            .scid = &self.source,
            .token = token,
            .packet_number = number,
            .pn_len = 4,
            .min_total_bytes = if (first) mtu else 0,
        }, payload, &level.write);
        assert(!first or bytes.len == mtu);
        assert(bytes.len <= mtu);
        return bytes;
    }
};

const testing = std.testing;

test "client and server agree on all spaces, rejected packets cannot replace a peer id" {
    const source: Id = @splat(1);
    const original: Id = @splat(2);
    const remote: Id = @splat(3);
    var client = try Path.connect(source, original);
    var out: [mtu]u8 = undefined;
    var plain: [mtu]u8 = undefined;
    const initial = try client.seal(.initial, 0, "test flight", &out);
    const hdr = try wire.parse_long_header(initial);
    var server = try Path.accept(remote, &hdr);
    const first = try server.open(&out, &plain);
    try testing.expectEqualStrings("test flight", first.payload[0..11]);
    try testing.expectEqual(0, first.number);
    _ = try server.seal(.initial, 0, "reply", &out);
    var broken = out;
    broken[mtu - 1] ^= 0x80;
    try testing.expectError(error.AuthenticationFailed, client.open(&broken, &plain));
    try testing.expect(!client.fixed);
    try testing.expect(client.target.eql_slice(&original));
    _ = try client.open(&out, &plain);
    try testing.expect(client.fixed);
    try testing.expect(client.target.eql_slice(&remote));
    var rng = std.Random.DefaultPrng.init(0x6801);
    const spaces = [_]Space{ .initial, .handshake, .application };
    for (spaces[1..], spaces[0..2]) |space, old| {
        const secrets = Secrets{ .client = @splat(@intFromEnum(space)), .server = @splat(0xa7) };
        client.install(space, secrets);
        server.install(space, secrets);
        client.discard(old);
        server.discard(old);
        try testing.expectError(error.MissingTrafficKeys, client.seal(old, 1, "x", &out));
        var payload: [mtu]u8 = undefined;
        for (0..256) |i| {
            const len = rng.random().intRangeAtMost(u32, 1, client.capacity(space));
            rng.random().bytes(payload[0..len]);
            const from = if (i % 2 == 0) &client else &server;
            const to = if (i % 2 == 0) &server else &client;
            const packet = try from.seal(space, i, payload[0..len], &out);
            var corrupt = out;
            corrupt[packet.len - 1] ^= 1;
            try testing.expectError(
                error.AuthenticationFailed,
                to.open(corrupt[0..packet.len], &plain),
            );
            const received = try to.open(out[0..packet.len], &plain);
            try testing.expectEqual(i, received.number);
            try testing.expectEqual(space, received.space);
            try testing.expectEqualSlices(u8, payload[0..len], received.payload);
        }
    }
}

test "accept a single bound Retry, preserve source and change initial protection" {
    const source: Id = @splat(0x81);
    const original: Id = @splat(0x82);
    const remote: Id = @splat(0x83);
    var path = try Path.connect(source, original);
    var out: [mtu]u8 = undefined;
    const retry = try wire.encode_retry_packet(&out, &original, &source, &remote, "opaque", 0);
    out[retry.len - 1] ^= 4;
    try testing.expectError(error.InvalidRetryTag, path.retry(retry));
    try testing.expect(path.retried == null);
    out[retry.len - 1] ^= 4;
    try path.retry(retry);
    try testing.expectError(error.InvalidRetry, path.retry(retry));
    const data = try path.seal(.initial, 4, "retry", &out);
    const keys = try wire.crypto.derive_initial_secrets(&remote);
    var plain: [mtu]u8 = undefined;
    const pkt = try wire.unprotect_long_packet(out[0..data.len], &plain, null, &keys.client);
    try testing.expectEqualStrings("opaque", pkt.token);
    try testing.expectEqualSlices(u8, &remote, pkt.dcid);
    try testing.expectEqualSlices(u8, &source, pkt.scid);
    try testing.expectEqual(4, pkt.packet_number);
}

fn incoming(out: *[mtu]u8, id: *const Id, keys: *const Keys, pn: u64, phase: bool) ![]u8 {
    assert(pn < 10_000);
    const sealed = try wire.protect_short_packet(out, &.{
        .dcid = id,
        .packet_number = pn,
        .pn_len = 2,
        .key_phase = phase,
    }, "payload", keys);
    assert(sealed.len <= out.len);
    return out[0..sealed.len];
}

test "authenticated phase transitions allow reordering and expire after three PTOs" {
    const src: Id = @splat(1);
    var client = try Path.connect(src, @splat(2));
    client.fixed = true;
    const secrets = Secrets{ .client = @splat(0x24), .server = @splat(0x73) };
    client.install(.application, secrets);
    client.expire(0, 1000);
    var old = wire.crypto.derive_packet_keys(secrets.server);
    var remote = secrets.server;
    var local = secrets.client;
    var out: [mtu]u8 = undefined;
    var plain: [mtu]u8 = undefined;
    for (1..33) |i| {
        const pn = i * 10;
        const now = 4000 * i;
        const phase = i % 2 == 1;
        client.expire(now, 1000);
        const first = try incoming(&out, &src, &old, pn, !phase);
        _ = try client.open(first, &plain);
        remote = wire.crypto.derive_next_secret(remote);
        local = wire.crypto.derive_next_secret(local);
        var next = wire.crypto.derive_packet_keys(remote);
        next.hp = old.hp;
        const forged = try incoming(&out, &src, &next, pn + 8, phase);
        forged[forged.len - 1] ^= 0x80;
        try testing.expectError(error.AuthenticationFailed, client.open(forged, &plain));
        try testing.expectEqual(i - 1, client.rotation.count);
        const updated = try incoming(&out, &src, &next, pn + 3, phase);
        const item = try client.open(updated, &plain);
        try testing.expectEqualStrings("payload", item.payload);
        try testing.expectEqual(i, client.rotation.count);
        try testing.expectEqual(phase, client.rotation.current);
        const keys = wire.crypto.derive_packet_keys(local);
        try testing.expectEqual(keys.key, client.levels[2].write.key);
        client.expire(now + 2999, 1000);
        _ = try client.open(try incoming(&out, &src, &old, pn + 1, !phase), &plain);
        try testing.expectEqual(i, client.rotation.count);
        client.expire(now + 3000, 1000);
        try testing.expect(client.rotation.prior == null);
        const late = try incoming(&out, &src, &old, pn + 2, !phase);
        try testing.expectError(error.AuthenticationFailed, client.open(late, &plain));
        try testing.expectEqual(i, client.rotation.count);
        old = next;
    }
}
