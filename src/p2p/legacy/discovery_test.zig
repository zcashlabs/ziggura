//! Deterministic unit, known-answer, negative, and seeded property tests for `peer_discovery.zig`.
//!
//! Covers exact legacy TCP `getaddr`/`addr` wire bytes, roundtrips, truncations, non-canonical
//! CompactSize, >1000 entry rejection, address/scope/service validation, fresh/clamped/future/
//! ancient timestamp rules, within-message and cross-message dedup, eviction, rotation,
//! `PeerSession` exchange & repeat-`getaddr` suppression, and strict QUIC `peer_book` isolation.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const disc = @import("discovery.zig");
const peer_book = @import("../peers/book.zig");
const seed_rng = @import("../../common/root.zig").seed;
const wire = @import("../../wire/root.zig").legacy;

const now_base: u32 = 1_760_000_000;

fn total_accounted(r: disc.IngestReport) u32 {
    const sum = r.admitted + r.updated + r.duplicates +
        r.rejected_addr + r.rejected_scope + r.rejected_services +
        r.rejected_ancient + r.rejected_future + r.dropped_limit;
    assert(sum <= disc.max_addrs_per_message);
    assert(r.clamped_future <= r.admitted + r.updated + r.duplicates + r.dropped_limit);
    return sum;
}

test "peer_discovery: exact getaddr and addr wire bytes and roundtrip" {
    var getaddr_buf: [64]u8 = undefined;
    const getaddr_frame = try disc.write_getaddr(&getaddr_buf, wire.magic_mainnet);
    // Exact Bitcoin/Zcash header: mainnet magic, "getaddr\0...", len=0, sha256d("")=5df6e0e2.
    const expected_getaddr = [24]u8{
        0x24, 0xe9, 0x27, 0x64,
        'g',  'e',  't',  'a',
        'd',  'd',  'r',  0,
        0,    0,    0,    0,
        0,    0,    0,    0,
        0x5d, 0xf6, 0xe0, 0xe2,
    };
    try testing.expectEqualSlices(u8, &expected_getaddr, getaddr_frame);
    const dec_ga = try wire.decode(getaddr_frame, wire.magic_mainnet);
    try testing.expectEqualStrings("getaddr", dec_ga.command);
    try disc.read_getaddr_payload(dec_ga.payload);

    const v4_ep = disc.Endpoint.loopback_v4(8233);
    const v6_ip = [16]u8{
        0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88,
    };
    const v6_ep = disc.Endpoint.init_v6(v6_ip, 18233);
    const entries = [_]disc.AddrEntry{
        .{
            .timestamp = 0x65a0_1234,
            .services = disc.service_network | disc.service_p2p_v2,
            .endpoint = v4_ep,
        },
        .{
            .timestamp = 0x65a0_5678,
            .services = disc.service_network,
            .endpoint = v6_ep,
        },
    };
    var frame_buf: [256]u8 = undefined;
    const framed = try disc.encode_addr_frame(&frame_buf, wire.magic_mainnet, &entries);
    const dec = try wire.decode(framed, wire.magic_mainnet);
    try testing.expectEqualStrings("addr", dec.command);
    try testing.expectEqual(@as(usize, 1 + 2 * 30), dec.payload.len);

    // Verify exact byte layout of first 30-byte entry: LE time, LE services, ::ffff:v4, BE port.
    const e0 = dec.payload[1..31];
    try testing.expectEqualSlices(u8, &.{ 0x34, 0x12, 0xa0, 0x65 }, e0[0..4]);
    try testing.expectEqualSlices(u8, &.{ 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0 }, e0[4..12]);
    try testing.expectEqualSlices(
        u8,
        &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1 },
        e0[12..28],
    );
    try testing.expectEqualSlices(u8, &.{ 0x20, 0x29 }, e0[28..30]);

    var cur = try disc.read_addr_header(dec.payload);
    try testing.expectEqual(@as(u32, 2), cur.total);
    try testing.expectEqual(entries[0], cur.next().?);
    try testing.expectEqual(entries[1], cur.next().?);
    try testing.expectEqual(@as(?disc.AddrEntry, null), cur.next());
}

test "peer_discovery: rejects truncations, trailing bytes, non-canonical varint, and >1000 addrs" {
    try testing.expectError(error.UnexpectedPayload, disc.read_getaddr_payload(&.{0x00}));

    var buf: [128]u8 = undefined;
    const payload = try disc.write_addr_payload(&buf, &.{
        .{
            .timestamp = now_base,
            .services = disc.service_network,
            .endpoint = disc.Endpoint.loopback_v4(8233),
        },
        .{
            .timestamp = now_base,
            .services = disc.service_network,
            .endpoint = disc.Endpoint.loopback_v6(8234),
        },
    });
    // Every strict prefix must fail closed with Truncated.
    for (0..payload.len) |cut| {
        try testing.expectError(error.Truncated, disc.read_addr_header(payload[0..cut]));
    }
    // Trailing byte must fail closed with TrailingBytes.
    buf[payload.len] = 0xaa;
    try testing.expectError(error.TrailingBytes, disc.read_addr_header(buf[0 .. payload.len + 1]));

    // Non-canonical CompactSize encoding count = 1 as 0xfd 0x01 0x00.
    var non_canon: [33]u8 = @splat(0);
    non_canon[0] = 0xfd;
    non_canon[1] = 0x01;
    try testing.expectError(error.NonCanonicalCompactSize, disc.read_addr_header(&non_canon));

    // Count = 1001 (0xfd 0xe9 0x03) MUST fail closed before scanning (GHSA-xr93-pcq3-pxf8).
    const oversize = [3]u8{ 0xfd, 0xe9, 0x03 };
    try testing.expectError(error.TooManyAddresses, disc.read_addr_header(&oversize));
}

test "peer_discovery: enforces loopback_only, any_unicast, and public_only address scopes" {
    const loop_v4 = disc.Endpoint.loopback_v4(8233);
    const loop_v6 = disc.Endpoint.loopback_v6(8233);
    const priv_v4 = disc.Endpoint.init_v4(.{ 10, 0, 0, 1 }, 8233);
    const doc_v4 = disc.Endpoint.init_v4(.{ 198, 51, 100, 7 }, 8233);
    const pub_v4 = disc.Endpoint.init_v4(.{ 8, 8, 8, 8 }, 8233);
    const pub_v6 = disc.Endpoint.init_v6(.{
        0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
    }, 8233);
    const ula_v6 = disc.Endpoint.init_v6(.{
        0xfd, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    }, 8233);

    try disc.validate_endpoint(loop_v4, .loopback_only);
    try disc.validate_endpoint(loop_v6, .loopback_only);
    try testing.expectError(
        error.NonLoopbackDisallowed,
        disc.validate_endpoint(pub_v4, .loopback_only),
    );
    try testing.expectError(
        error.NonLoopbackDisallowed,
        disc.validate_endpoint(priv_v4, .loopback_only),
    );

    try disc.validate_endpoint(pub_v4, .public_only);
    try disc.validate_endpoint(pub_v6, .public_only);
    for ([_]disc.Endpoint{ loop_v4, loop_v6, priv_v4, doc_v4, ula_v6 }) |ep| {
        try testing.expectError(error.NonRoutableAddress, disc.validate_endpoint(ep, .public_only));
    }
    try disc.validate_endpoint(priv_v4, .any_unicast);
    try testing.expectError(
        error.InvalidPort,
        disc.validate_endpoint(disc.Endpoint.loopback_v4(0), .any_unicast),
    );
}

test "peer_discovery: enforces required and known service bits" {
    var dir: disc.Directory(16) = undefined;
    try dir.init(.{
        .scope = .loopback_only,
        .required_services = disc.service_network,
        .reject_unknown_services = true,
    });
    var buf: [256]u8 = undefined;
    const payload = try disc.write_addr_payload(&buf, &.{
        .{ .timestamp = now_base, .services = 0, .endpoint = disc.Endpoint.loopback_v4(8231) },
        .{
            .timestamp = now_base,
            .services = disc.service_network | (1 << 40),
            .endpoint = disc.Endpoint.loopback_v4(8232),
        },
        .{
            .timestamp = now_base,
            .services = disc.service_network | disc.service_p2p_v2,
            .endpoint = disc.Endpoint.loopback_v4(8233),
        },
    });
    const rep = try dir.ingest_addr_payload(payload, now_base, 16);
    try testing.expectEqual(@as(u32, 2), rep.rejected_services);
    try testing.expectEqual(@as(u32, 1), rep.admitted);
    try testing.expectEqual(@as(u32, 3), total_accounted(rep));
}

test "peer_discovery: fresh, clamped-future, far-future, ancient ads and 30-min truncation" {
    var dir: disc.Directory(16) = undefined;
    try dir.init(.{ .scope = .loopback_only });

    var buf: [512]u8 = undefined;
    const payload = try disc.write_addr_payload(&buf, &.{
        .{
            .timestamp = 0,
            .services = disc.service_network,
            .endpoint = disc.Endpoint.loopback_v4(9001),
        },
        .{
            .timestamp = now_base - disc.max_admit_age_seconds - 1,
            .services = disc.service_network,
            .endpoint = disc.Endpoint.loopback_v4(9002),
        },
        .{
            .timestamp = now_base - disc.max_active_gossip_age_seconds - 10,
            .services = disc.service_network,
            .endpoint = disc.Endpoint.loopback_v4(9003),
        },
        .{
            .timestamp = now_base + 300,
            .services = disc.service_network,
            .endpoint = disc.Endpoint.loopback_v4(9004),
        },
        .{
            .timestamp = now_base + disc.max_future_skew_seconds + 1,
            .services = disc.service_network,
            .endpoint = disc.Endpoint.loopback_v4(9005),
        },
        .{
            .timestamp = now_base - 45,
            .services = disc.service_network,
            .endpoint = disc.Endpoint.loopback_v4(9006),
        },
    });
    const rep = try dir.ingest_addr_payload(payload, now_base, 16);
    try testing.expectEqual(@as(u32, 2), rep.rejected_ancient);
    try testing.expectEqual(@as(u32, 1), rep.rejected_future);
    try testing.expectEqual(@as(u32, 1), rep.clamped_future);
    try testing.expectEqual(@as(u32, 3), rep.admitted);
    try testing.expectEqual(now_base, dir.lookup(disc.Endpoint.loopback_v4(9004)).?.last_seen);

    // Outbound gossip skips 9003 (> 3 h old) and truncates timestamps to 30-min boundary.
    var resp_buf: [512]u8 = undefined;
    const built = try dir.build_addr_response(now_base, null, &resp_buf);
    try testing.expectEqual(@as(u32, 1), built.count); // ceil(2 eligible / 2) = 1
    var cur = try disc.read_addr_header(built.payload);
    const out_entry = cur.next().?;
    try testing.expect(out_entry.endpoint.port == 9004 or out_entry.endpoint.port == 9006);
    try testing.expectEqual(@as(u32, 0), out_entry.timestamp % disc.timestamp_truncation_seconds);
}

test "peer_discovery: dedup, eviction, direct protection, and response rotation" {
    var dir: disc.Directory(8) = undefined;
    try dir.init(.{ .scope = .loopback_only, .seed = 0xfeed_face });

    const local_ep = disc.Endpoint.loopback_v4(8233);
    const direct_ep = disc.Endpoint.loopback_v4(8234);
    try dir.register_local_listener(local_ep, disc.service_network, now_base);
    try dir.record_direct_peer(direct_ep, disc.service_network, now_base - 10);

    // Attempt to overwrite direct/local entries + send within-message duplicates.
    var buf: [512]u8 = undefined;
    const payload = try disc.write_addr_payload(&buf, &.{
        .{ .timestamp = now_base, .services = disc.service_network, .endpoint = local_ep },
        .{ .timestamp = now_base, .services = disc.service_network, .endpoint = direct_ep },
        .{
            .timestamp = now_base - 500,
            .services = disc.service_network,
            .endpoint = disc.Endpoint.loopback_v4(9100),
        },
        .{
            .timestamp = now_base - 100,
            .services = disc.service_network,
            .endpoint = disc.Endpoint.loopback_v4(9100),
        },
    });
    const rep = try dir.ingest_addr_payload(payload, now_base, 16);
    try testing.expectEqual(@as(u32, 1), rep.admitted);
    try testing.expectEqual(@as(u32, 3), rep.duplicates);
    try testing.expect(dir.lookup(local_ep).?.source == .local_listener);
    try testing.expect(dir.lookup(direct_ep).?.verified_direct);

    // Fill remaining 5 slots (ports 9101..9105), then ingest fresher 9106 to evict stalest 9100.
    for (1..6) |i| {
        const p = try disc.write_addr_payload(&buf, &.{.{
            .timestamp = now_base - 200 + @as(u32, @intCast(i * 10)),
            .services = disc.service_network,
            .endpoint = disc.Endpoint.loopback_v4(@intCast(9100 + i)),
        }});
        _ = try dir.ingest_addr_payload(p, now_base, 16);
    }
    try testing.expectEqual(@as(u16, 8), dir.count());
    const fresh = try disc.write_addr_payload(&buf, &.{.{
        .timestamp = now_base - 5,
        .services = disc.service_network,
        .endpoint = disc.Endpoint.loopback_v4(9106),
    }});
    const ev_rep = try dir.ingest_addr_payload(fresh, now_base, 16);
    try testing.expectEqual(@as(u32, 1), ev_rep.evicted);
    try testing.expect(dir.lookup(disc.Endpoint.loopback_v4(9100)) == null);
    try testing.expect(dir.lookup(disc.Endpoint.loopback_v4(9106)) != null);
    try testing.expect(dir.lookup(local_ep) != null and dir.lookup(direct_ep) != null);

    // Rotation: requester excluded, half-book cap = ceil(7/2) = 4, order rotates across calls.
    var r1: [512]u8 = undefined;
    var r2: [512]u8 = undefined;
    const b1 = try dir.build_addr_response(now_base, direct_ep, &r1);
    const b2 = try dir.build_addr_response(now_base, direct_ep, &r2);
    try testing.expectEqual(@as(u32, 4), b1.count);
    try testing.expectEqual(@as(u32, 4), b2.count);
    var c1 = try disc.read_addr_header(b1.payload);
    while (c1.next()) |e| try testing.expect(!e.endpoint.eql(direct_ep));
    try testing.expect(!std.mem.eql(u8, b1.payload, b2.payload));
}

test "peer_discovery: PeerSession exchange, repeat getaddr block, and peer_book isolation" {
    var book: peer_book.Book(8) = undefined;
    try book.init(.{ .scope = .loopback_only, .allow_untrusted_dial = false });
    const seed_id: peer_book.NodeId = @splat(0x44);
    const seed_ep = disc.Endpoint.loopback_v4(18233);
    try book.add_seed(seed_id, seed_ep, 1_000);

    var server_dir: disc.Directory(16) = undefined;
    try server_dir.init(.{ .scope = .loopback_only });
    try server_dir.register_local_listener(
        disc.Endpoint.loopback_v4(8233),
        disc.service_network,
        now_base,
    );
    const imported = server_dir.import_endpoints_from_peer_book(
        &book,
        disc.service_network,
        now_base,
    );
    try testing.expectEqual(@as(u32, 1), imported);
    try testing.expect(disc.Directory(16).conflicts_with_peer_book(&book, seed_ep));

    var client_dir: disc.Directory(16) = undefined;
    try client_dir.init(.{ .scope = .loopback_only });
    var cli = disc.PeerSession.init(.{ .max_admit_per_connection = 16 });
    var srv = disc.PeerSession.init(.{});

    const req = (try cli.maybe_request_getaddr(1_000)).?;
    try testing.expectEqualStrings("getaddr", req.command);
    try testing.expectEqual(@as(?@TypeOf(req), null), try cli.maybe_request_getaddr(1_100));

    var wire_buf: [512]u8 = undefined;
    var out_buf: [512]u8 = undefined;
    const req_f = try wire.decode(try req.encode(.regtest, &wire_buf), wire.magic_regtest);
    const reply = (try srv.on_frame(16, &server_dir, req_f, 1_050, now_base, null, &out_buf)).reply;
    try testing.expectEqualStrings("addr", reply.command);
    const dup = try srv.on_frame(16, &server_dir, req_f, 1_100, now_base, null, &out_buf);
    try testing.expectEqual(disc.HandleResult.ignored_repeat_getaddr, dup);

    const rep_f = try wire.decode(try reply.encode(.regtest, &wire_buf), wire.magic_regtest);
    const cli_res = try cli.on_frame(16, &client_dir, rep_f, 1_150, now_base, null, &out_buf);
    try testing.expect(cli_res.addr_ingested.admitted >= 1);
    try testing.expectEqual(@as(u16, 1), book.count());
    try testing.expectEqual(seed_id, book.lookup_by_endpoint(seed_ep).?.node_id);
    try testing.expectEqual(peer_book.Trust.seed, book.lookup_by_endpoint(seed_ep).?.trust);

    const t2 = 1_000 + disc.min_getaddr_interval_ms;
    try testing.expectEqualStrings("getaddr", (try cli.maybe_request_getaddr(t2)).?.command);
    try testing.expect(!try cli.tick(t2 + disc.getaddr_timeout_ms - 1));
    try testing.expect(try cli.tick(t2 + disc.getaddr_timeout_ms));
    try testing.expectEqual(@as(u32, 1), cli.stats.getaddr_timeouts);
}

test "peer_discovery: 1000-entry max addr frame roundtrip and 150-entry admission cap" {
    const entries = try testing.allocator.alloc(disc.AddrEntry, disc.max_addrs_per_message);
    defer testing.allocator.free(entries);
    for (entries, 0..) |*e, i| {
        e.* = .{
            .timestamp = now_base - @as(u32, @intCast(i)),
            .services = disc.service_network,
            .endpoint = disc.Endpoint.loopback_v4(@intCast(20_000 + i)),
        };
    }
    const frame_buf = try testing.allocator.alloc(u8, disc.max_addr_frame_bytes);
    defer testing.allocator.free(frame_buf);
    const framed = try disc.encode_addr_frame(frame_buf, wire.magic_mainnet, entries);
    try testing.expectEqual(@as(usize, disc.max_addr_frame_bytes), framed.len);

    const dec = try wire.decode(framed, wire.magic_mainnet);
    try testing.expectEqual(@as(usize, disc.max_addr_payload_bytes), dec.payload.len);
    // 1000 in CompactSize = 0xfd 0xe8 0x03.
    try testing.expectEqualSlices(u8, &.{ 0xfd, 0xe8, 0x03 }, dec.payload[0..3]);

    const dir = try testing.allocator.create(disc.Directory(256));
    defer testing.allocator.destroy(dir);
    try dir.init(.{ .scope = .loopback_only });
    const rep = try dir.ingest_addr_payload(dec.payload, now_base, disc.max_addrs_per_message);
    try testing.expectEqual(@as(u32, 1_000), rep.decoded);
    try testing.expectEqual(@as(u32, 150), rep.admitted);
    try testing.expectEqual(@as(u32, 850), rep.dropped_limit);
    try testing.expectEqual(@as(u32, 1_000), total_accounted(rep));
    try testing.expectEqual(@as(u16, 150), dir.count());
}

test "peer_discovery: deterministic seeded property test across mixed valid and hostile ads" {
    var rng = seed_rng.Random{ .state = 0x5150_cafe_1234_5678 };
    var dir: disc.Directory(32) = undefined;
    try dir.init(.{ .scope = .loopback_only, .seed = 0xabcd_ef01 });
    try dir.register_local_listener(
        disc.Endpoint.loopback_v4(8233),
        disc.service_network,
        now_base,
    );

    var entries: [40]disc.AddrEntry = undefined;
    var frame_buf: [2048]u8 = undefined;
    var resp_buf: [2048]u8 = undefined;

    for (0..32) |round| {
        const now_s = now_base + @as(u32, @intCast(round * 60));
        const n = 1 + rng.below(40);
        for (0..n) |i| {
            const kind = rng.below(6);
            const ep: disc.Endpoint = switch (kind) {
                0, 1, 2 => disc.Endpoint.loopback_v4(@intCast(10_000 + rng.below(48))),
                3 => disc.Endpoint.loopback_v6(@intCast(10_000 + rng.below(16))),
                4 => disc.Endpoint.init_v4(.{ 8, 8, 8, @intCast(1 + rng.below(10)) }, 8233),
                else => disc.Endpoint.loopback_v4(0),
            };
            const ts_kind = rng.below(5);
            const ts: u32 = switch (ts_kind) {
                0 => 0,
                1 => now_s - disc.max_admit_age_seconds - 50,
                2 => now_s + disc.max_future_skew_seconds + 50,
                3 => now_s + 120,
                else => now_s - rng.below(3600),
            };
            const svcs: u64 = if (rng.below(5) == 0) 0 else disc.service_network;
            entries[i] = .{ .timestamp = ts, .services = svcs, .endpoint = ep };
        }
        const framed = try disc.encode_addr_frame(&frame_buf, wire.magic_regtest, entries[0..n]);
        const dec = try wire.decode(framed, wire.magic_regtest);
        const rep = try dir.ingest_addr_payload(dec.payload, now_s, 150);
        try testing.expectEqual(n, rep.decoded);
        try testing.expectEqual(n, total_accounted(rep));
        try testing.expect(dir.count() <= 32);
        try testing.expect(dir.lookup(disc.Endpoint.loopback_v4(8233)).?.source == .local_listener);

        const built = try dir.build_addr_response(now_s, null, &resp_buf);
        var cur = try disc.read_addr_header(built.payload);
        while (cur.next()) |e| {
            try disc.validate_endpoint(e.endpoint, .loopback_only);
            try testing.expectEqual(@as(u32, 0), e.timestamp % disc.timestamp_truncation_seconds);
        }
    }
}
