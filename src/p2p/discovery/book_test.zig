//! Unit, integration, and property tests for `src/p2p/discovery/book.zig`.
//! Exercises both `Book(capacity)` against the real `src/wire/discovery/record.zig` (dual Ed25519 +
//! FIPS 204 ML-DSA-65 signatures via `quic_tls_auth.ZakuraIdentity`) and `BookWith(MockRecordMod)`
//! for high-count disclosure-budget, rotation, eviction, and seeded property tests.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const Ed25519 = std.crypto.sign.Ed25519;
const auth = @import("../../quic/root.zig").auth;
const drec = @import("../../wire/root.zig").discovery.record;
const db = @import("book.zig");

const MockRecordMod = struct {
    pub const max_record_bytes: u32 = 1024;
    pub const Error = error{
        Malformed,
        BadSignature,
        WrongNetwork,
        WrongChain,
        IncompatibleProtocol,
        Expired,
        FarFutureExpiry,
        NoSpace,
    };

    pub const Record = struct {
        node_id: [32]u8,
        raw: []const u8,
        addrs: [8]std.net.Address,
        addr_count: u8,
        services: [8][]const u8,
        service_count: u8,
        sequence: u64,
        expires: u64,
    };

    pub const Context = struct {
        network_id: u8,
        chain_id: [32]u8,
        now: u64,
        protocol_min: u16 = 5,
        protocol_max: u16 = 5,
    };

    pub fn valid_service(id: []const u8) bool {
        if (id.len == 0 or id.len > 32) return false;
        for (id) |ch| {
            if (ch < 0x21 or ch > 0x7e) return false;
        }
        assert(id.len >= 1 and id.len <= 32);
        return true;
    }

    pub fn parse(raw: []const u8) Error!Record {
        if (raw.len < 4 + 93 + 64 or raw.len > max_record_bytes) return error.Malformed;
        const body_len = std.mem.readInt(u32, raw[0..4], .little);
        if (@as(usize, body_len) + 4 + 64 != raw.len) return error.Malformed;
        const body = raw[4 .. 4 + body_len];
        var rec: Record = .{
            .node_id = body[0..32].*,
            .raw = raw,
            .addrs = undefined,
            .addr_count = 0,
            .services = undefined,
            .service_count = 0,
            .sequence = std.mem.readInt(u64, body[69..77], .little),
            .expires = std.mem.readInt(u64, body[77..85], .little),
        };
        var pos: usize = 85;
        if (pos + 2 > body.len) return error.Malformed;
        rec.addr_count = body[pos];
        pos += 1;
        if (rec.addr_count > 8) return error.Malformed;
        var ai: u8 = 0;
        while (ai < rec.addr_count) : (ai += 1) {
            if (pos >= body.len) return error.Malformed;
            const fam = body[pos];
            pos += 1;
            if (fam == 4) {
                if (pos + 6 > body.len) return error.Malformed;
                const ip = body[pos..][0..4].*;
                const port = std.mem.readInt(u16, body[pos + 4 ..][0..2], .little);
                rec.addrs[ai] = std.net.Address.initIp4(ip, port);
                pos += 6;
            } else if (fam == 6) {
                if (pos + 18 > body.len) return error.Malformed;
                const ip = body[pos..][0..16].*;
                const port = std.mem.readInt(u16, body[pos + 16 ..][0..2], .little);
                rec.addrs[ai] = std.net.Address.initIp6(ip, port, 0, 0);
                pos += 18;
            } else return error.Malformed;
        }
        if (pos >= body.len) return error.Malformed;
        rec.service_count = body[pos];
        pos += 1;
        if (rec.service_count > 8) return error.Malformed;
        var si: u8 = 0;
        while (si < rec.service_count) : (si += 1) {
            if (pos >= body.len) return error.Malformed;
            const slen = body[pos];
            pos += 1;
            if (pos + slen > body.len) return error.Malformed;
            rec.services[si] = body[pos .. pos + slen];
            pos += slen;
        }
        assert(pos <= body.len);
        return rec;
    }

    pub fn verify(raw: []const u8, context: Context) Error!Record {
        const rec = try parse(raw);
        const body_len = std.mem.readInt(u32, raw[0..4], .little);
        const body = raw[4 .. 4 + body_len];
        const sig_bytes = raw[4 + body_len ..][0..64].*;

        if (body[32] != context.network_id) return error.WrongNetwork;
        if (!std.mem.eql(u8, body[33..65], &context.chain_id)) return error.WrongChain;
        const pmin = std.mem.readInt(u16, body[65..67], .little);
        const pmax = std.mem.readInt(u16, body[67..69], .little);
        if (pmin > pmax or pmax < context.protocol_min or pmin > context.protocol_max) {
            return error.IncompatibleProtocol;
        }
        const pk = Ed25519.PublicKey.fromBytes(rec.node_id) catch return error.BadSignature;
        const sig = Ed25519.Signature.fromBytes(sig_bytes);
        sig.verify(body, pk) catch return error.BadSignature;
        assert(rec.raw.len == raw.len);
        return rec;
    }

    fn sign_mock(
        out: []u8,
        kp: Ed25519.KeyPair,
        context: Context,
        sequence: u64,
        expires: u64,
        addrs: []const std.net.Address,
        services: []const []const u8,
        pad_len: usize,
    ) ![]const u8 {
        assert(addrs.len <= 8 and services.len <= 8);
        var pos: usize = 4;
        @memcpy(out[pos..][0..32], &kp.public_key.toBytes());
        pos += 32;
        out[pos] = context.network_id;
        pos += 1;
        @memcpy(out[pos..][0..32], &context.chain_id);
        pos += 32;
        std.mem.writeInt(u16, out[pos..][0..2], context.protocol_min, .little);
        pos += 2;
        std.mem.writeInt(u16, out[pos..][0..2], context.protocol_max, .little);
        pos += 2;
        std.mem.writeInt(u64, out[pos..][0..8], sequence, .little);
        pos += 8;
        std.mem.writeInt(u64, out[pos..][0..8], expires, .little);
        pos += 8;
        out[pos] = @intCast(addrs.len);
        pos += 1;
        for (addrs) |addr| {
            if (addr.any.family == std.posix.AF.INET) {
                out[pos] = 4;
                pos += 1;
                const ip: [4]u8 = @bitCast(addr.in.sa.addr);
                @memcpy(out[pos..][0..4], &ip);
                pos += 4;
                std.mem.writeInt(u16, out[pos..][0..2], addr.getPort(), .little);
                pos += 2;
            } else {
                out[pos] = 6;
                pos += 1;
                @memcpy(out[pos..][0..16], &addr.in6.sa.addr);
                pos += 16;
                std.mem.writeInt(u16, out[pos..][0..2], addr.getPort(), .little);
                pos += 2;
            }
        }
        out[pos] = @intCast(services.len);
        pos += 1;
        for (services) |svc| {
            out[pos] = @intCast(svc.len);
            pos += 1;
            @memcpy(out[pos..][0..svc.len], svc);
            pos += svc.len;
        }
        @memset(out[pos..][0..pad_len], 0x42);
        pos += pad_len;

        const body_len: u32 = @intCast(pos - 4);
        std.mem.writeInt(u32, out[0..4], body_len, .little);
        const sig = try kp.sign(out[4..pos], null);
        @memcpy(out[pos..][0..64], &sig.toBytes());
        pos += 64;
        assert(pos <= max_record_bytes);
        return out[0..pos];
    }
};

fn keypair_for(tag: u32) Ed25519.KeyPair {
    var seed: [32]u8 = @splat(0);
    std.mem.writeInt(u32, seed[0..4], tag, .little);
    seed[31] = 0x99;
    const kp = Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
    assert(kp.public_key.toBytes().len == 32);
    assert(seed[31] == 0x99);
    return kp;
}

fn default_ctx(now: u64) MockRecordMod.Context {
    assert(now < std.math.maxInt(u64));
    assert(db.disclosure_epoch_secs == 600);
    return .{ .network_id = 3, .chain_id = @splat(0xab), .now = now };
}

test "discovery_book: real discovery_record.zig Book(8) dual Ed25519 + ML-DSA-65 integration" {
    const RealBook = db.Book(8);
    const book = try testing.allocator.create(RealBook);
    defer testing.allocator.destroy(book);
    const id_local = try testing.allocator.create(auth.ZakuraIdentity);
    defer testing.allocator.destroy(id_local);
    const id_a = try testing.allocator.create(auth.ZakuraIdentity);
    defer testing.allocator.destroy(id_a);
    const id_b = try testing.allocator.create(auth.ZakuraIdentity);
    defer testing.allocator.destroy(id_b);

    try id_local.init_in_place(@splat(0x11));
    try id_a.init_in_place(@splat(0x22));
    try id_b.init_in_place(@splat(0x33));

    const now: u64 = 1_700_000_000;
    const ctx: drec.Context = .{
        .network_id = drec.network_regtest,
        .chain_id = @splat(0x55),
        .now = now,
    };
    book.init(.{
        .local_node_id = id_local.node_id,
        .disclosure_key = @splat(0x44),
        .scope = .loopback_only,
    });

    const wire_buf = try testing.allocator.alloc(u8, drec.max_record_bytes);
    defer testing.allocator.free(wire_buf);

    const loop_a = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 18233)};
    const loop_b = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 18234)};
    const svcs = [_][]const u8{ drec.service_discovery, drec.service_header_sync };

    const raw_local = try drec.sign(
        wire_buf,
        id_local,
        ctx,
        1,
        now + 3600,
        &loop_a,
        &svcs,
        @splat(0x01),
    );
    try testing.expectEqual(db.IngestOutcome.added, try book.ingest_local(raw_local, ctx));

    const raw_a = try drec.sign(
        wire_buf,
        id_a,
        ctx,
        10,
        now + 3600,
        &loop_a,
        &svcs,
        @splat(0x02),
    );
    try testing.expectError(
        error.AuthorMismatch,
        book.ingest_hello(raw_a, id_b.node_id, loop_a[0], ctx),
    );
    const hello_res = try book.ingest_hello(raw_a, id_a.node_id, loop_a[0], ctx);
    try testing.expectEqual(db.IngestOutcome.added, hello_res);

    // Overwrite caller buffer; book retains verified owned copy that re-verifies cleanly.
    @memset(wire_buf, 0xaa);
    const stored_a = book.get(id_a.node_id).?;
    const reverified = try drec.verify(stored_a.raw(), ctx);
    try testing.expectEqual(id_a.node_id, reverified.node_id);
    try testing.expectEqual(@as(u64, 10), reverified.sequence);

    // Relayed peer B with public IP fails under loopback_only, succeeds with loopback.
    const pub_addr = [_]std.net.Address{std.net.Address.initIp4(.{ 1, 1, 1, 1 }, 8233)};
    const bad_b = try drec.sign(
        wire_buf,
        id_b,
        ctx,
        1,
        now + 3600,
        &pub_addr,
        &svcs,
        @splat(0x03),
    );
    try testing.expectError(
        error.AddressOutOfScope,
        book.ingest_relayed(bad_b, id_a.node_id, ctx),
    );
    const raw_b = try drec.sign(
        wire_buf,
        id_b,
        ctx,
        1,
        now + 3600,
        &loop_b,
        &svcs,
        @splat(0x04),
    );
    try testing.expectEqual(
        db.IngestOutcome.added,
        try book.ingest_relayed(raw_b, id_a.node_id, ctx),
    );

    // Select for requester id_b: returns confirmed id_a, excludes local & requester & unconfirmed.
    var out: [4][]const u8 = undefined;
    const sel = try book.select(.{
        .requester = id_b.node_id,
        .now = now,
        .limit = 4,
        .wanted_services = &.{drec.service_header_sync},
    }, &out);
    try testing.expectEqual(@as(u16, 1), sel.count);
    try testing.expectEqualSlices(u8, stored_a.raw(), out[0]);
}

test "discovery_book: AddressScope public_only, local_allowed, and loopback_only matrix" {
    const pub4 = std.net.Address.initIp4(.{ 1, 1, 1, 1 }, 8233);
    const pub6 = std.net.Address.initIp6(
        .{ 0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        8233,
        0,
        0,
    );
    const loop4 = std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 18233);
    const loop6 = std.net.Address.initIp6(
        .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        18233,
        0,
        0,
    );
    const mapped_loop = std.net.Address.initIp6(
        .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 5 },
        18233,
        0,
        0,
    );
    const priv4 = std.net.Address.initIp4(.{ 10, 0, 0, 5 }, 8233);
    const priv172 = std.net.Address.initIp4(.{ 172, 16, 1, 2 }, 8233);
    const priv192 = std.net.Address.initIp4(.{ 192, 168, 1, 2 }, 8233);
    const ula6 = std.net.Address.initIp6(
        .{ 0xfd, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        8233,
        0,
        0,
    );

    try testing.expect(db.AddressScope.public_only.allows(pub4));
    try testing.expect(db.AddressScope.public_only.allows(pub6));
    try testing.expect(!db.AddressScope.public_only.allows(loop4));
    try testing.expect(!db.AddressScope.public_only.allows(loop6));
    try testing.expect(!db.AddressScope.public_only.allows(mapped_loop));
    try testing.expect(!db.AddressScope.public_only.allows(priv4));

    try testing.expect(db.AddressScope.local_allowed.allows(pub4));
    try testing.expect(db.AddressScope.local_allowed.allows(loop4));
    try testing.expect(db.AddressScope.local_allowed.allows(loop6));
    try testing.expect(db.AddressScope.local_allowed.allows(priv4));
    try testing.expect(db.AddressScope.local_allowed.allows(priv172));
    try testing.expect(db.AddressScope.local_allowed.allows(priv192));
    try testing.expect(db.AddressScope.local_allowed.allows(ula6));

    try testing.expect(db.AddressScope.loopback_only.allows(loop4));
    try testing.expect(db.AddressScope.loopback_only.allows(loop6));
    try testing.expect(db.AddressScope.loopback_only.allows(mapped_loop));
    try testing.expect(!db.AddressScope.loopback_only.allows(pub4));
    try testing.expect(!db.AddressScope.loopback_only.allows(pub6));
    try testing.expect(!db.AddressScope.loopback_only.allows(priv4));
    try testing.expect(!db.AddressScope.loopback_only.allows(ula6));

    const ll6 = [16]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const doc6 = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const nat64_pub = [16]u8{ 0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1 };
    const nat64_priv = [16]u8{ 0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 1 };
    const nat64_loc = [16]u8{ 0x00, 0x64, 0xff, 0x9b, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1 };
    const v4compat_pub = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1 };
    const v4compat_priv = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 1 };
    const v4compat_loop = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1 };
    const sixto4_pub = [16]u8{ 0x20, 0x02, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const sixto4_priv = [16]u8{ 0x20, 0x02, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const sixto4_loop = [16]u8{ 0x20, 0x02, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    // Teredo (2001:0000::/32): last 4 bytes are bitwise-inverted client IPv4.
    const teredo_pub = [16]u8{
        0x20, 0x01, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, 0xfe, 0xfe, 0xfe, 0xfe,
    };
    const teredo_priv = [16]u8{
        0x20, 0x01, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, 0xf5, 0xff, 0xff, 0xfe,
    };
    const teredo_loop = [16]u8{
        0x20, 0x01, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, 0x80, 0xff, 0xff, 0xfe,
    };

    const folded_pub = [_]std.net.Address{
        std.net.Address.initIp6(nat64_pub, 8233, 0, 0),
        std.net.Address.initIp6(v4compat_pub, 8233, 0, 0),
        std.net.Address.initIp6(sixto4_pub, 8233, 0, 0),
        std.net.Address.initIp6(teredo_pub, 8233, 0, 0),
    };
    for (folded_pub) |good| {
        try testing.expect(db.AddressScope.public_only.allows(good));
        try testing.expect(db.AddressScope.local_allowed.allows(good));
        try testing.expect(!db.AddressScope.loopback_only.allows(good));
    }

    const bad_addrs = [_]std.net.Address{
        std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 0),
        std.net.Address.initIp4(.{ 1, 1, 1, 1 }, 0),
        std.net.Address.initIp4(.{ 0, 0, 0, 0 }, 8233),
        std.net.Address.initIp4(.{ 169, 254, 169, 254 }, 8233),
        std.net.Address.initIp4(.{ 100, 64, 0, 1 }, 8233),
        std.net.Address.initIp4(.{ 192, 0, 2, 1 }, 8233),
        std.net.Address.initIp4(.{ 198, 51, 100, 1 }, 8233),
        std.net.Address.initIp4(.{ 203, 0, 113, 1 }, 8233),
        std.net.Address.initIp4(.{ 198, 18, 0, 1 }, 8233),
        std.net.Address.initIp4(.{ 224, 0, 0, 1 }, 8233),
        std.net.Address.initIp4(.{ 240, 0, 0, 1 }, 8233),
        std.net.Address.initIp4(.{ 255, 255, 255, 255 }, 8233),
        std.net.Address.initIp6(ll6, 8233, 0, 0),
        std.net.Address.initIp6(doc6, 8233, 0, 0),
        std.net.Address.initIp6(nat64_priv, 8233, 0, 0),
        std.net.Address.initIp6(nat64_loc, 8233, 0, 0),
        std.net.Address.initIp6(v4compat_priv, 8233, 0, 0),
        std.net.Address.initIp6(v4compat_loop, 8233, 0, 0),
        std.net.Address.initIp6(sixto4_priv, 8233, 0, 0),
        std.net.Address.initIp6(sixto4_loop, 8233, 0, 0),
        std.net.Address.initIp6(teredo_priv, 8233, 0, 0),
        std.net.Address.initIp6(teredo_loop, 8233, 0, 0),
    };
    for (bad_addrs) |bad| {
        try testing.expect(!db.AddressScope.public_only.allows(bad));
        try testing.expect(!db.AddressScope.local_allowed.allows(bad));
        try testing.expect(!db.AddressScope.loopback_only.allows(bad));
    }
}

test "discovery_book: Hello auth, owned wire copy, shared IP isolation, sequence & conflicts" {
    const TestBook = db.BookWith(MockRecordMod, 16);
    const book = try testing.allocator.create(TestBook);
    defer testing.allocator.destroy(book);

    const local_kp = keypair_for(1);
    const peer_a = keypair_for(2);
    const peer_b = keypair_for(3);
    const relay = keypair_for(4);
    const now: u64 = 1_700_000_000;
    const ctx = default_ctx(now);
    const shared = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 18233)};
    const svcs = [_][]const u8{"zakura.discovery.v1"};

    book.init(.{
        .local_node_id = local_kp.public_key.toBytes(),
        .disclosure_key = @splat(0x33),
        .scope = .loopback_only,
    });

    var buf: [MockRecordMod.max_record_bytes]u8 = undefined;
    const local_raw = try MockRecordMod.sign_mock(
        &buf,
        local_kp,
        ctx,
        1,
        now + 3600,
        &shared,
        &svcs,
        0,
    );
    try testing.expectEqual(db.IngestOutcome.added, try book.ingest_local(local_raw, ctx));
    const local_len = local_raw.len;
    var expected_local: [MockRecordMod.max_record_bytes]u8 = undefined;
    @memcpy(expected_local[0..local_len], local_raw);
    @memset(&buf, 0xff);
    try testing.expectEqualSlices(u8, expected_local[0..local_len], book.local_record().?.raw());

    const wrong_local = try MockRecordMod.sign_mock(
        &buf,
        peer_a,
        ctx,
        1,
        now + 3600,
        &shared,
        &svcs,
        0,
    );
    try testing.expectError(error.AuthorMismatch, book.ingest_local(wrong_local, ctx));

    const a_seq10 = try MockRecordMod.sign_mock(
        &buf,
        peer_a,
        ctx,
        10,
        now + 3600,
        &shared,
        &svcs,
        0,
    );
    try testing.expectError(
        error.AuthorMismatch,
        book.ingest_hello(a_seq10, peer_b.public_key.toBytes(), shared[0], ctx),
    );
    try testing.expectError(
        error.SelfRecord,
        book.ingest_hello(
            expected_local[0..local_len],
            local_kp.public_key.toBytes(),
            shared[0],
            ctx,
        ),
    );

    var bad_sig: [MockRecordMod.max_record_bytes]u8 = undefined;
    @memcpy(bad_sig[0..a_seq10.len], a_seq10);
    bad_sig[a_seq10.len - 1] ^= 0x80;
    try testing.expectError(
        error.RecordInvalid,
        book.ingest_hello(bad_sig[0..a_seq10.len], peer_a.public_key.toBytes(), shared[0], ctx),
    );

    try testing.expectEqual(
        db.IngestOutcome.added,
        try book.ingest_relayed(a_seq10, relay.public_key.toBytes(), ctx),
    );
    try testing.expect(!book.get(peer_a.public_key.toBytes()).?.confirmed);
    try testing.expectEqual(
        db.IngestOutcome.unchanged,
        try book.ingest_hello(a_seq10, peer_a.public_key.toBytes(), shared[0], ctx),
    );
    try testing.expect(book.get(peer_a.public_key.toBytes()).?.confirmed);

    const a_seq9 = try MockRecordMod.sign_mock(
        &buf,
        peer_a,
        ctx,
        9,
        now + 3600,
        &shared,
        &svcs,
        0,
    );
    try testing.expectEqual(
        db.IngestOutcome.ignored_older,
        try book.ingest_hello(a_seq9, peer_a.public_key.toBytes(), shared[0], ctx),
    );

    // Spec 03 §6.4: unexpired equal-sequence equivocation keeps stored record silently (no error).
    const a_conf = try MockRecordMod.sign_mock(
        &buf,
        peer_a,
        ctx,
        10,
        now + 3601,
        &shared,
        &svcs,
        0,
    );
    try testing.expectEqual(
        db.IngestOutcome.kept_conflict,
        try book.ingest_hello(a_conf, peer_a.public_key.toBytes(), shared[0], ctx),
    );
    try testing.expectEqual(@as(u64, 1), book.conflict_count);
    try testing.expectEqual(now + 3600, book.get(peer_a.public_key.toBytes()).?.expires);

    // Distinct node_ids sharing the exact same IP:port coexist independently.
    const b_raw = try MockRecordMod.sign_mock(
        &buf,
        peer_b,
        ctx,
        1,
        now + 3600,
        &shared,
        &svcs,
        0,
    );
    try testing.expectEqual(
        db.IngestOutcome.added,
        try book.ingest_hello(b_raw, peer_b.public_key.toBytes(), shared[0], ctx),
    );
    try testing.expectEqual(@as(u16, 2), book.count());

    // Post-expiry recovery allows a restarted author with a lower sequence.
    const later = now + 4000;
    const lctx = default_ctx(later);
    const a_rst = try MockRecordMod.sign_mock(
        &buf,
        peer_a,
        lctx,
        1,
        later + 3600,
        &shared,
        &svcs,
        0,
    );
    try testing.expectEqual(
        db.IngestOutcome.updated,
        try book.ingest_hello(a_rst, peer_a.public_key.toBytes(), shared[0], lctx),
    );
    try testing.expectEqual(@as(u64, 1), book.get(peer_a.public_key.toBytes()).?.sequence);
    try testing.expectEqual(@as(u16, 1), book.prune_expired(later));
    try testing.expectEqual(@as(u16, 1), book.count());

    const max_ttl = db.default_max_record_ttl_secs + db.default_clock_skew_tolerance_secs;
    const far_exp = later + max_ttl + 1;
    const far = try MockRecordMod.sign_mock(&buf, peer_b, lctx, 2, far_exp, &shared, &svcs, 0);
    try testing.expectError(
        error.FarFutureExpiry,
        book.ingest_hello(far, peer_b.public_key.toBytes(), shared[0], lctx),
    );
    const pub_addr = [_]std.net.Address{std.net.Address.initIp4(.{ 8, 8, 8, 8 }, 8233)};
    const bad_s = try MockRecordMod.sign_mock(
        &buf,
        peer_b,
        lctx,
        2,
        later + 3600,
        &pub_addr,
        &svcs,
        0,
    );
    try testing.expectError(
        error.AddressOutOfScope,
        book.ingest_hello(bad_s, peer_b.public_key.toBytes(), pub_addr[0], lctx),
    );
}

test "discovery_book: disclosure budget, fair rotation, services, exclusions, and byte cap" {
    const TestBook = db.BookWith(MockRecordMod, 48);
    const book = try testing.allocator.create(TestBook);
    defer testing.allocator.destroy(book);

    const local_kp = keypair_for(100);
    const req_kp = keypair_for(101);
    const now: u64 = 1_700_000_000;
    const ctx = default_ctx(now);

    book.init(.{
        .local_node_id = local_kp.public_key.toBytes(),
        .disclosure_key = @splat(0x5c),
        .scope = .loopback_only,
        .window_size = 8,
    });

    var buf: [MockRecordMod.max_record_bytes]u8 = undefined;
    const svcs_full = [_][]const u8{ "zakura.discovery.v1", "zakura.block_sync.v1" };
    const svcs_disc = [_][]const u8{"zakura.discovery.v1"};

    for (0..40) |i| {
        const kp = keypair_for(@intCast(200 + i));
        const port: u16 = @intCast(20000 + i);
        const addr = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, port)};
        const svcs: []const []const u8 = if ((i & 1) == 0) &svcs_full else &svcs_disc;
        const pad: usize = if (i % 5 == 0) 300 else 20;
        const raw = try MockRecordMod.sign_mock(&buf, kp, ctx, 1, now + 7200, &addr, svcs, pad);
        _ = try book.ingest_hello(raw, kp.public_key.toBytes(), addr[0], ctx);
    }

    var seen: [40][32]u8 = undefined;
    var seen_len: usize = 0;
    var out: [32][]const u8 = undefined;
    var excludes: [40][32]u8 = undefined;

    for (0..12) |_| {
        const res = try book.select(.{
            .requester = req_kp.public_key.toBytes(),
            .now = now,
            .limit = 8,
            .exclude_node_ids = excludes[0..seen_len],
        }, &out);
        for (out[0..res.count]) |raw| {
            const parsed = try MockRecordMod.parse(raw);
            var dup = false;
            for (seen[0..seen_len]) |s| {
                if (std.mem.eql(u8, &s, &parsed.node_id)) dup = true;
            }
            if (!dup) {
                seen[seen_len] = parsed.node_id;
                excludes[seen_len] = parsed.node_id;
                seen_len += 1;
            }
        }
    }
    try testing.expect(seen_len > 0 and seen_len <= 8);

    // Fair in-window rotation: consecutive limit=2 queries rotate instead of repeating first 2.
    var out_a: [2][]const u8 = undefined;
    var out_b: [2][]const u8 = undefined;
    const req_id = req_kp.public_key.toBytes();
    const ra = try book.select(.{ .requester = req_id, .now = now, .limit = 2 }, &out_a);
    const rb = try book.select(.{ .requester = req_id, .now = now, .limit = 2 }, &out_b);
    try testing.expectEqual(@as(u16, 2), ra.count);
    try testing.expectEqual(@as(u16, 2), rb.count);
    try testing.expect(!std.mem.eql(u8, out_a[0], out_b[0]));

    // Advancing epochs widens peer discovery across epochs.
    var multi_epoch_new: usize = 0;
    for (1..6) |ep| {
        const res = try book.select(.{
            .requester = req_id,
            .now = now + @as(u64, ep) * db.disclosure_epoch_secs,
            .limit = 8,
            .exclude_node_ids = seen[0..seen_len],
        }, &out);
        multi_epoch_new += res.count;
    }
    try testing.expect(multi_epoch_new > 0);

    // Service filtering returns only peers advertising wanted service.
    const sres = try book.select(.{
        .requester = req_id,
        .now = now,
        .limit = 8,
        .wanted_services = &.{"zakura.block_sync.v1"},
    }, &out);
    for (out[0..sres.count]) |raw| {
        const parsed = try MockRecordMod.parse(raw);
        var has_bs = false;
        for (parsed.services[0..parsed.service_count]) |svc| {
            if (std.mem.eql(u8, svc, "zakura.block_sync.v1")) has_bs = true;
        }
        try testing.expect(has_bs);
    }

    // Response byte budget strictly caps `payload_bytes <= max_response_bytes`.
    const byte_cap: u32 = 380;
    const bres = try book.select(.{
        .requester = req_id,
        .now = now,
        .limit = 8,
        .max_response_bytes = byte_cap,
    }, &out);
    try testing.expect(bres.payload_bytes <= byte_cap);
    try testing.expect(bres.count >= 1);
}

test "discovery_book: per-relay quota, confirmed-over-relayed eviction, and seeded property" {
    const SmallBook = db.BookWith(MockRecordMod, 4);
    const book = try testing.allocator.create(SmallBook);
    defer testing.allocator.destroy(book);

    const local_kp = keypair_for(500);
    const relay_kp = keypair_for(501);
    const now: u64 = 1_700_000_000;
    const ctx = default_ctx(now);
    const addr = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 19000)};
    const svcs = [_][]const u8{"zakura.discovery.v1"};
    var buf: [MockRecordMod.max_record_bytes]u8 = undefined;

    book.init(.{
        .local_node_id = local_kp.public_key.toBytes(),
        .disclosure_key = @splat(0x77),
        .scope = .loopback_only,
        .max_records_per_relay = 2,
    });

    const r1 = keypair_for(510);
    const r2 = keypair_for(511);
    const r3 = keypair_for(512);
    const raw1 = try MockRecordMod.sign_mock(&buf, r1, ctx, 1, now + 10, &addr, &svcs, 0);
    _ = try book.ingest_relayed(raw1, relay_kp.public_key.toBytes(), ctx);
    const raw2 = try MockRecordMod.sign_mock(&buf, r2, ctx, 1, now + 1000, &addr, &svcs, 0);
    _ = try book.ingest_relayed(raw2, relay_kp.public_key.toBytes(), ctx);
    const raw3 = try MockRecordMod.sign_mock(&buf, r3, ctx, 1, now + 1000, &addr, &svcs, 0);
    try testing.expectError(
        error.RelayQuotaExceeded,
        book.ingest_relayed(raw3, relay_kp.public_key.toBytes(), ctx),
    );
    const lctx = default_ctx(now + 20);
    const raw3_l = try MockRecordMod.sign_mock(&buf, r3, lctx, 1, now + 1000, &addr, &svcs, 0);
    try testing.expectEqual(
        db.IngestOutcome.added,
        try book.ingest_relayed(raw3_l, relay_kp.public_key.toBytes(), lctx),
    );

    const h1 = keypair_for(520);
    const h2 = keypair_for(521);
    const h3 = keypair_for(522);
    const raw_h1 = try MockRecordMod.sign_mock(&buf, h1, lctx, 1, now + 2000, &addr, &svcs, 0);
    _ = try book.ingest_hello(raw_h1, h1.public_key.toBytes(), addr[0], lctx);
    const raw_h2 = try MockRecordMod.sign_mock(&buf, h2, lctx, 1, now + 2000, &addr, &svcs, 0);
    _ = try book.ingest_hello(raw_h2, h2.public_key.toBytes(), addr[0], lctx);
    try testing.expectEqual(@as(u16, 4), book.count());

    try testing.expect(book.confirm(r2.public_key.toBytes(), now + 20));
    try testing.expect(book.confirm(r3.public_key.toBytes(), now + 20));
    const relay2 = keypair_for(502);
    const r4 = keypair_for(513);
    const raw4 = try MockRecordMod.sign_mock(&buf, r4, lctx, 1, now + 2000, &addr, &svcs, 0);
    try testing.expectError(
        error.BookFull,
        book.ingest_relayed(raw4, relay2.public_key.toBytes(), lctx),
    );

    const raw_h3 = try MockRecordMod.sign_mock(&buf, h3, lctx, 1, now + 2000, &addr, &svcs, 0);
    try testing.expectEqual(
        db.IngestOutcome.added,
        try book.ingest_hello(raw_h3, h3.public_key.toBytes(), addr[0], lctx),
    );
    try testing.expectEqual(@as(u16, 4), book.count());

    var prng = std.Random.DefaultPrng.init(0x4449_5343_424f_4f4b);
    const rng = prng.random();
    var sim_now: u64 = 1_700_000_000;
    var out: [4][]const u8 = undefined;
    for (0..40) |step| {
        sim_now += rng.uintLessThan(u64, 120);
        const sctx = default_ctx(sim_now);
        const kp = keypair_for(@intCast(600 + rng.uintLessThan(u32, 10)));
        const seq = rng.uintLessThan(u64, 5) + 1;
        const raw = try MockRecordMod.sign_mock(
            &buf,
            kp,
            sctx,
            seq,
            sim_now + 600,
            &addr,
            &svcs,
            0,
        );
        if ((step & 1) == 0) {
            _ = book.ingest_hello(raw, kp.public_key.toBytes(), addr[0], sctx) catch {};
        } else {
            _ = book.ingest_relayed(raw, relay2.public_key.toBytes(), sctx) catch {};
        }
        const res = try book.select(.{
            .requester = local_kp.public_key.toBytes(),
            .now = sim_now,
            .limit = 4,
            .max_response_bytes = 500,
        }, &out);
        try testing.expect(res.payload_bytes <= 500);
        try testing.expect(book.count() <= 4);
    }
}

test "discovery_book: Spec 03 §6.5 disclosure window BLAKE2b-64 test vector (D1)" {
    const key = [_]u8{0x07} ** 32;
    const req = [_]u8{
        0x3b, 0x6a, 0x27, 0xbc, 0xce, 0xb6, 0xa4, 0x2d,
        0x62, 0xa3, 0xa8, 0xd0, 0x2a, 0x6f, 0x0d, 0x73,
        0x65, 0x32, 0x15, 0x77, 0x1d, 0xe2, 0x43, 0xa6,
        0x3a, 0xc0, 0x48, 0xa1, 0x8b, 0x59, 0xda, 0x29,
    };
    const h = db.disclosure_window_hash(key, req, 123);
    try testing.expectEqual(@as(u64, 6_598_621_294_292_466_246), h);
}

test "discovery_book: clock-skew tolerance and strict expires < now boundary (D2)" {
    const TestBook = db.BookWith(MockRecordMod, 8);
    const book = try testing.allocator.create(TestBook);
    defer testing.allocator.destroy(book);

    const local_kp = keypair_for(700);
    const p1 = keypair_for(701);
    const p2 = keypair_for(702);
    const p3 = keypair_for(703);
    const now: u64 = 1_700_000_000;
    const ctx = default_ctx(now);
    const addr = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 19100)};
    const svcs = [_][]const u8{"zakura.discovery.v1"};
    var buf: [MockRecordMod.max_record_bytes]u8 = undefined;

    book.init(.{
        .local_node_id = local_kp.public_key.toBytes(),
        .disclosure_key = @splat(0x22),
        .scope = .loopback_only,
    });

    // Lower skew bound: now - 300 accepted, now - 301 rejected as Expired.
    const r_lo_bad = try MockRecordMod.sign_mock(&buf, p1, ctx, 1, now - 301, &addr, &svcs, 0);
    try testing.expectError(
        error.Expired,
        book.ingest_hello(r_lo_bad, p1.public_key.toBytes(), addr[0], ctx),
    );
    const r_lo_ok = try MockRecordMod.sign_mock(&buf, p1, ctx, 1, now - 300, &addr, &svcs, 0);
    try testing.expectEqual(
        db.IngestOutcome.added,
        try book.ingest_hello(r_lo_ok, p1.public_key.toBytes(), addr[0], ctx),
    );

    // Upper skew bound: now + 86400 + 300 accepted, now + 86400 + 301 rejected as FarFutureExpiry.
    const max_ok = now + db.default_max_record_ttl_secs + db.default_clock_skew_tolerance_secs;
    const r_hi_bad = try MockRecordMod.sign_mock(&buf, p2, ctx, 1, max_ok + 1, &addr, &svcs, 0);
    try testing.expectError(
        error.FarFutureExpiry,
        book.ingest_hello(r_hi_bad, p2.public_key.toBytes(), addr[0], ctx),
    );
    const r_hi_ok = try MockRecordMod.sign_mock(&buf, p2, ctx, 1, max_ok, &addr, &svcs, 0);
    try testing.expectEqual(
        db.IngestOutcome.added,
        try book.ingest_hello(r_hi_ok, p2.public_key.toBytes(), addr[0], ctx),
    );

    // Exact boundary expires == now is UNEXPIRED (confirmable, selectable, not pruned).
    const r_eq = try MockRecordMod.sign_mock(&buf, p3, ctx, 1, now, &addr, &svcs, 0);
    try testing.expectEqual(
        db.IngestOutcome.added,
        try book.ingest_relayed(r_eq, p2.public_key.toBytes(), ctx),
    );
    try testing.expect(book.confirm(p3.public_key.toBytes(), now));
    try testing.expect(!book.confirm(p3.public_key.toBytes(), now + 1));
    var out: [4][]const u8 = undefined;
    const sel_eq = try book.select(.{
        .requester = local_kp.public_key.toBytes(),
        .now = now,
        .limit = 4,
    }, &out);
    // p2 (max_ok) and p3 (now) are unexpired; p1 (now - 300) is expired in book.
    try testing.expectEqual(@as(u16, 2), sel_eq.count);
    // At now, only p1 (expires = now - 300 < now) is pruned; p3 (expires == now) survives.
    try testing.expectEqual(@as(u16, 1), book.prune_expired(now));
    try testing.expect(book.get(p3.public_key.toBytes()) != null);
    // At now + 1, p3 (expires = now < now + 1) is pruned.
    try testing.expectEqual(@as(u16, 1), book.prune_expired(now + 1));
    try testing.expect(book.get(p3.public_key.toBytes()) == null);
}

test "discovery_book: IP-only confirmation and expired higher-seq intersection (D3)" {
    const TestBook = db.BookWith(MockRecordMod, 8);
    const book = try testing.allocator.create(TestBook);
    defer testing.allocator.destroy(book);

    const local_kp = keypair_for(800);
    const peer = keypair_for(801);
    const relay = keypair_for(802);
    const now: u64 = 1_700_000_000;
    const ctx = default_ctx(now);
    const svcs = [_][]const u8{"zakura.discovery.v1"};
    var buf: [MockRecordMod.max_record_bytes]u8 = undefined;

    book.init(.{
        .local_node_id = local_kp.public_key.toBytes(),
        .disclosure_key = @splat(0x88),
        .scope = .public_only,
    });

    const ip1 = std.net.Address.initIp4(.{ 198, 50, 1, 10 }, 8233);
    const ip2 = std.net.Address.initIp4(.{ 198, 50, 1, 20 }, 8234);
    const ip3 = std.net.Address.initIp4(.{ 198, 50, 1, 30 }, 8235);
    const addrs12 = [_]std.net.Address{ ip1, ip2 };

    // Hello from an unrelated IP confirms NOTHING.
    const r1 = try MockRecordMod.sign_mock(&buf, peer, ctx, 10, now + 100, &addrs12, &svcs, 0);
    _ = try book.ingest_hello(r1, peer.public_key.toBytes(), ip3, ctx);
    const e0 = book.get(peer.public_key.toBytes()).?;
    try testing.expect(!e0.confirmed);
    try testing.expectEqual(@as(u8, 0), e0.confirmed_mask);

    // Same record via Hello from ip1's IP on a different port confirms ONLY ip1 (bit 0).
    const ip1_other_port = std.net.Address.initIp4(.{ 198, 50, 1, 10 }, 44444);
    try testing.expectEqual(
        db.IngestOutcome.unchanged,
        try book.ingest_hello(r1, peer.public_key.toBytes(), ip1_other_port, ctx),
    );
    const e1 = book.get(peer.public_key.toBytes()).?;
    try testing.expect(e1.confirmed);
    try testing.expect(e1.is_addr_confirmed(0));
    try testing.expect(!e1.is_addr_confirmed(1));

    // After expiry (now + 200), a higher-sequence relayed replacement listing {ip3, ip1}
    // intersects confirmed addresses -> ip1 (now index 1) stays confirmed!
    const lctx = default_ctx(now + 200);
    const addrs31 = [_]std.net.Address{ ip3, ip1 };
    const r2 = try MockRecordMod.sign_mock(&buf, peer, lctx, 11, now + 500, &addrs31, &svcs, 0);
    try testing.expectEqual(
        db.IngestOutcome.updated,
        try book.ingest_relayed(r2, relay.public_key.toBytes(), lctx),
    );
    const e2 = book.get(peer.public_key.toBytes()).?;
    try testing.expect(e2.confirmed);
    try testing.expect(!e2.is_addr_confirmed(0));
    try testing.expect(e2.is_addr_confirmed(1));

    // After expiry again (now + 600), an equal-or-lower sequence relayed replacement CLEARS
    // confirmed addresses.
    const lctx2 = default_ctx(now + 600);
    const r3 = try MockRecordMod.sign_mock(&buf, peer, lctx2, 11, now + 900, &addrs31, &svcs, 0);
    try testing.expectEqual(
        db.IngestOutcome.updated,
        try book.ingest_relayed(r3, relay.public_key.toBytes(), lctx2),
    );
    const e3 = book.get(peer.public_key.toBytes()).?;
    try testing.expect(!e3.confirmed);
    try testing.expectEqual(@as(u8, 0), e3.confirmed_mask);
}
