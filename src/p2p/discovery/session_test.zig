//! Tests for `src/p2p/discovery/session.zig` over real `quic_streams.StreamMux` pairs.
//!
//! Verifies live-compatible Stream 4 v2 `InitiatorOnly` opening, 13-byte prelude handoff via
//! `accept`, `owns_stream` isolation alongside unrelated streams, end-to-end `HELLO`/`GET_PEERS`/
//! `PEERS`/`GET_SERVICES`/`SERVICES`, addressless/no-`HELLO` peers, cadence/epoch/TTL, tight
//! `StreamMux` backpressure, malformed framing, auth/batch vetting, quotas, rate limits, and
//! bounded reopen/retirement.

const std = @import("std");
const testing = std.testing;
const auth = @import("../../quic/root.zig").auth;
const quic_streams = @import("../../quic/root.zig").streams;
const quic_frame = @import("../../quic/root.zig").frame;
const discovery_book = @import("book.zig");
const discovery_record = @import("../../wire/root.zig").discovery.record;
const wire = @import("../../wire/root.zig").discovery.wire;
const ds = @import("session.zig");

const test_now_s: u64 = 1_700_000_000;
const test_chain = [_]u8{0x5a} ** 32;

const MuxRig = struct {
    const slots = 4;
    const ranges = 64;
    const in_flight = 1024;
    mux: quic_streams.StreamMux,
    stream_slots: [slots]quic_streams.StreamSlot = undefined,
    recv_bufs: []u8,
    recv_ranges: [slots * ranges]quic_streams.RecvRange = undefined,
    send_bufs: []u8,
    send_ranges: [slots * ranges]quic_streams.ByteRange = undefined,
    flight: [in_flight]quic_streams.InFlightFrame = undefined,
    pn: u64 = 1,

    fn create(role: quic_streams.Role, buf_per_stream: u32, init_window: u64) !*MuxRig {
        const rig = try testing.allocator.create(MuxRig);
        errdefer testing.allocator.destroy(rig);
        rig.recv_bufs = try testing.allocator.alloc(u8, slots * buf_per_stream);
        errdefer testing.allocator.free(rig.recv_bufs);
        rig.send_bufs = try testing.allocator.alloc(u8, slots * buf_per_stream);
        errdefer testing.allocator.free(rig.send_bufs);
        rig.pn = 1;
        rig.mux = try quic_streams.StreamMux.init(.{
            .streams = &rig.stream_slots,
            .recv_bytes = rig.recv_bufs,
            .recv_ranges = &rig.recv_ranges,
            .send_bytes = rig.send_bufs,
            .send_ranges = &rig.send_ranges,
            .in_flight = &rig.flight,
        }, .{
            .role = role,
            .recv_buf_per_stream = buf_per_stream,
            .recv_ranges_per_stream = ranges,
            .send_buf_per_stream = buf_per_stream,
            .send_ranges_per_stream = ranges,
            .local_initial_max_data = init_window * 4,
            .local_initial_max_stream_data_bidi_local = init_window,
            .local_initial_max_stream_data_bidi_remote = init_window,
            .local_initial_max_stream_data_uni = init_window,
            .local_initial_max_streams_bidi = 4,
            .local_initial_max_streams_uni = 2,
            .peer_initial_max_data = init_window * 4,
            .peer_initial_max_stream_data_bidi_local = init_window,
            .peer_initial_max_stream_data_bidi_remote = init_window,
            .peer_initial_max_stream_data_uni = init_window,
            .peer_initial_max_streams_bidi = 4,
            .peer_initial_max_streams_uni = 2,
        });
        return rig;
    }

    fn destroy(self: *MuxRig) void {
        testing.allocator.free(self.recv_bufs);
        testing.allocator.free(self.send_bufs);
        testing.allocator.destroy(self);
    }
};

fn transfer_mux(src: *MuxRig, dst: *MuxRig) !u32 {
    var pkt: [1200]u8 = undefined;
    var count: u32 = 0;
    while (count < 256) : (count += 1) {
        const pn = src.pn;
        const emitted = (try src.mux.poll_frame(pn, &pkt)) orelse break;
        src.pn += 1;
        const decoded = try quic_frame.decode_frame(pkt[0..emitted.bytes_written], .application);
        try dst.mux.on_frame(decoded.frame);
        src.mux.on_packet_acked(pn);
    }
    return count;
}

fn sniff_accept_discovery(
    server: *ds.Session,
    srv_mux: *quic_streams.StreamMux,
    now_ms: u64,
) !bool {
    if (server.stream_id != null) return false;
    var sid: u64 = 0;
    while (sid <= 16) : (sid += 4) {
        const info = srv_mux.stream_info(sid) catch continue;
        if (info.readable_bytes < 13) continue;
        const peek = srv_mux.peek_stream(sid) catch continue;
        if (peek.len < 13 or !std.mem.eql(u8, peek[0..4], "ZKST")) continue;
        var prelude_bytes: [13]u8 = undefined;
        const res = try srv_mux.read_stream(sid, &prelude_bytes);
        try testing.expectEqual(@as(u32, 13), res.bytes);
        const prelude = try wire.decode_stream_prelude(&prelude_bytes);
        try testing.expectEqual(@as(?u64, null), prelude.request_id);
        try server.set_outbound_frame_cap(prelude.max_frame_bytes);
        try server.accept(sid, now_ms);
        return true;
    }
    return false;
}

fn make_identity(seed_byte: u8) !*auth.ZakuraIdentity {
    const id = try testing.allocator.create(auth.ZakuraIdentity);
    var seed = [_]u8{seed_byte} ** 32;
    seed[0] ^= 0x5c;
    try id.init_in_place(seed);
    return id;
}

fn test_ctx() discovery_record.Context {
    return .{ .network_id = 1, .chain_id = test_chain, .now = test_now_s };
}

fn sign_record(
    out: []u8,
    id: *const auth.ZakuraIdentity,
    seq: u64,
    expires: u64,
    addrs: []const std.net.Address,
    services: []const []const u8,
) ![]const u8 {
    const rnd = [_]u8{@intCast(seq & 0xff)} ** 32;
    return discovery_record.sign(out, id, test_ctx(), seq, expires, addrs, services, rnd);
}

fn init_book_with_local(
    id: *const auth.ZakuraIdentity,
    addrs: []const std.net.Address,
    max_per_relay: u16,
) !*ds.Book {
    const book = try testing.allocator.create(ds.Book);
    errdefer testing.allocator.destroy(book);
    book.init(.{
        .local_node_id = id.node_id,
        .disclosure_key = [_]u8{0x77} ** 32,
        .scope = .loopback_only,
        .max_records_per_relay = max_per_relay,
    });
    const raw_buf = try testing.allocator.alloc(u8, wire.record_max_bytes);
    defer testing.allocator.free(raw_buf);
    const svcs = [_][]const u8{ wire.service_id_discovery, wire.service_id_header_sync };
    const raw = try sign_record(raw_buf, id, 1, test_now_s + 3600, addrs, &svcs);
    _ = try book.ingest_local(raw, test_ctx());
    return book;
}

fn pump_pair(
    cli: *ds.Session,
    srv: *ds.Session,
    cli_mux: *MuxRig,
    srv_mux: *MuxRig,
    now_ms: u64,
    now_s: u64,
    rounds: usize,
) !void {
    for (0..rounds) |_| {
        try cli.pump(&cli_mux.mux, now_ms, now_s);
        _ = try transfer_mux(cli_mux, srv_mux);
        _ = try sniff_accept_discovery(srv, &srv_mux.mux, now_ms);
        try srv.pump(&srv_mux.mux, now_ms, now_s);
        _ = try transfer_mux(srv_mux, cli_mux);
    }
}

fn make_test_summaries() ds.LocalSummaries {
    return .{
        .header_sync = .{
            .best_height = 420,
            .best_hash = [_]u8{0xab} ** 32,
            .finalized_height = 400,
            .serving_headers = true,
            .inbound_slots_free = 5,
            .inbound_slots_max = 16,
            .outbound_slots_free = 3,
            .outbound_slots_max = 8,
        },
        .block_sync = .{
            .servable_low = 0,
            .servable_high = 420,
            .tip_hash = [_]u8{0xcd} ** 32,
            .free_slots = 4,
            .max_blocks_per_response = 64,
            .max_response_bytes = 8 * 1024 * 1024,
        },
    };
}

fn expect_srv_err(
    book_s: *ds.Book,
    peer_id: [32]u8,
    raw_frame: []const u8,
    send_fin: bool,
    expected_err: ds.Error,
) !void {
    const srv = try testing.allocator.create(ds.Session);
    defer testing.allocator.destroy(srv);
    const cm = try MuxRig.create(.client, 32 * 1024, 32 * 1024);
    defer cm.destroy();
    const sm = try MuxRig.create(.server, 32 * 1024, 32 * 1024);
    defer sm.destroy();

    try srv.init(book_s, peer_id, .server, 1_000, test_now_s);
    const sid = try cm.mux.open_stream(.bidi);
    var pbuf: [32]u8 = undefined;
    _ = try cm.mux.write_stream(sid, try wire.encode_stream_prelude(&pbuf, null, 65_536));
    _ = try cm.mux.write_stream(sid, raw_frame);
    if (send_fin) try cm.mux.finish_stream(sid);
    _ = try transfer_mux(cm, sm);
    try testing.expect(try sniff_accept_discovery(srv, &sm.mux, 1_000));
    try testing.expectError(expected_err, srv.pump(&sm.mux, 1_000, test_now_s));
    try testing.expectEqual(ds.Phase.closed, srv.stats().phase);
}

test "end-to-end discovery exchange over StreamMux pair with isolation and summaries" {
    const id_c = try make_identity(1);
    defer testing.allocator.destroy(id_c);
    const id_s = try make_identity(2);
    defer testing.allocator.destroy(id_s);
    const id_3 = try make_identity(3);
    defer testing.allocator.destroy(id_3);

    const addr_c = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 9001)};
    const addr_s = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 9002)};
    const addr_3 = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 9003)};
    const book_c = try init_book_with_local(id_c, &addr_c, 32);
    defer testing.allocator.destroy(book_c);
    const book_s = try init_book_with_local(id_s, &addr_s, 32);
    defer testing.allocator.destroy(book_s);

    const raw_buf = try testing.allocator.alloc(u8, wire.record_max_bytes);
    defer testing.allocator.free(raw_buf);
    const svcs = [_][]const u8{ wire.service_id_discovery, wire.service_id_block_sync };
    const rec_3 = try sign_record(raw_buf, id_3, 5, test_now_s + 3600, &addr_3, &svcs);
    _ = try book_s.ingest_hello(rec_3, id_3.node_id, addr_3[0], test_ctx());

    const cli_mux = try MuxRig.create(.client, 128 * 1024, 128 * 1024);
    defer cli_mux.destroy();
    const srv_mux = try MuxRig.create(.server, 128 * 1024, 128 * 1024);
    defer srv_mux.destroy();
    const other_sid = try cli_mux.mux.open_stream(.bidi);
    _ = try cli_mux.mux.write_stream(other_sid, "CTRL_PAYLOAD_KEEP_INTACT");

    const cli = try testing.allocator.create(ds.Session);
    defer testing.allocator.destroy(cli);
    const srv = try testing.allocator.create(ds.Session);
    defer testing.allocator.destroy(srv);
    try cli.init(book_c, id_s.node_id, .client, 1_000, test_now_s);
    try srv.init(book_s, id_c.node_id, .server, 1_000, test_now_s);
    cli.set_peer_addr(addr_s[0]);
    srv.set_peer_addr(addr_c[0]);
    srv.set_local_summaries(make_test_summaries());

    try pump_pair(cli, srv, cli_mux, srv_mux, 1_000, test_now_s, 6);
    try testing.expect(cli.stats().exchange_complete and srv.stats().exchange_complete);
    try testing.expect(!cli.owns_stream(other_sid) and !srv.owns_stream(other_sid));
    try testing.expect(book_c.get(id_s.node_id) != null and book_c.get(id_3.node_id) != null);
    try testing.expect(book_c.get(id_s.node_id).?.confirmed);
    try testing.expect(book_s.get(id_c.node_id) != null);
    try testing.expect(book_s.get(id_c.node_id).?.confirmed);

    var other_read: [32]u8 = undefined;
    const other_res = try srv_mux.mux.read_stream(other_sid, &other_read);
    try testing.expectEqualSlices(u8, "CTRL_PAYLOAD_KEEP_INTACT", other_read[0..other_res.bytes]);

    const ps = cli.peer_summaries(test_now_s).?;
    try testing.expectEqual(@as(u32, 420), ps.header_sync.?.best_height);
    try testing.expectEqual(@as(u32, 420), ps.block_sync.?.servable_high);
    try testing.expectEqual(@as(?ds.PeerSummaries, null), cli.peer_summaries(test_now_s + 30));
}

test "no-HELLO peer and addressless HELLO succeed without disconnecting" {
    const id_c = try make_identity(11);
    defer testing.allocator.destroy(id_c);
    const id_s = try make_identity(12);
    defer testing.allocator.destroy(id_s);
    const addr_s = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 9102)};

    // Client has NO advertised direct addresses (typical home peer).
    const book_c = try init_book_with_local(id_c, &.{}, 32);
    defer testing.allocator.destroy(book_c);
    const book_s = try init_book_with_local(id_s, &addr_s, 32);
    defer testing.allocator.destroy(book_s);

    const cli_mux = try MuxRig.create(.client, 64 * 1024, 64 * 1024);
    defer cli_mux.destroy();
    const srv_mux = try MuxRig.create(.server, 64 * 1024, 64 * 1024);
    defer srv_mux.destroy();

    const cli = try testing.allocator.create(ds.Session);
    defer testing.allocator.destroy(cli);
    const srv = try testing.allocator.create(ds.Session);
    defer testing.allocator.destroy(srv);

    try cli.init(book_c, id_s.node_id, .client, 1_000, test_now_s);
    try srv.init(book_s, id_c.node_id, .server, 1_000, test_now_s);
    try pump_pair(cli, srv, cli_mux, srv_mux, 1_000, test_now_s, 6);

    // Server dropped client's addressless HELLO harmlessly and still completed exchange.
    try testing.expectEqual(ds.Phase.active, srv.stats().phase);
    try testing.expectEqual(@as(u32, 1), srv.stats().hellos_dropped);
    try testing.expect(cli.stats().exchange_complete);
    try testing.expect(srv.stats().exchange_complete);
    try testing.expectEqual(@as(?*const ds.Book.Entry, null), book_s.get(id_c.node_id));

    // Also test a peer that NEVER sends HELLO at all: server answers GET_PEERS and GET_SERVICES.
    const raw_mux_c = try MuxRig.create(.client, 32 * 1024, 32 * 1024);
    defer raw_mux_c.destroy();
    const raw_mux_s = try MuxRig.create(.server, 32 * 1024, 32 * 1024);
    defer raw_mux_s.destroy();
    try srv.init(book_s, id_c.node_id, .server, 2_000, test_now_s);

    const sid = try raw_mux_c.mux.open_stream(.bidi);
    var fbuf: [128]u8 = undefined;
    _ = try raw_mux_c.mux.write_stream(sid, try wire.encode_stream_prelude(&fbuf, null, 65_536));
    _ = try raw_mux_c.mux.write_stream(
        sid,
        try wire.encode_frame(&fbuf, &.{ .get_peers = .{ .limit = 4 } }, wire.max_frame_bytes),
    );
    _ = try transfer_mux(raw_mux_c, raw_mux_s);
    try testing.expect(try sniff_accept_discovery(srv, &raw_mux_s.mux, 2_000));
    try srv.pump(&raw_mux_s.mux, 2_000, test_now_s);
    try testing.expectEqual(@as(u32, 0), srv.stats().hellos_received);
    try testing.expectEqual(@as(u32, 1), srv.stats().get_peers_served);
}

test "tight StreamMux backpressure and cadence refresh with epoch advance" {
    const id_c = try make_identity(21);
    defer testing.allocator.destroy(id_c);
    const id_s = try make_identity(22);
    defer testing.allocator.destroy(id_s);
    const addr_c = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 9201)};
    const addr_s = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 9202)};

    const book_c = try init_book_with_local(id_c, &addr_c, 32);
    defer testing.allocator.destroy(book_c);
    const book_s = try init_book_with_local(id_s, &addr_s, 32);
    defer testing.allocator.destroy(book_s);

    // Tiny 2 KiB flow-control window forces multi-chunk backpressure on ~5.6 KiB HELLO.
    const cli_mux = try MuxRig.create(.client, 4 * 1024, 2 * 1024);
    defer cli_mux.destroy();
    const srv_mux = try MuxRig.create(.server, 4 * 1024, 2 * 1024);
    defer srv_mux.destroy();

    const cli = try testing.allocator.create(ds.Session);
    defer testing.allocator.destroy(cli);
    const srv = try testing.allocator.create(ds.Session);
    defer testing.allocator.destroy(srv);

    try cli.init(book_c, id_s.node_id, .client, 1_000, test_now_s);
    try srv.init(book_s, id_c.node_id, .server, 1_000, test_now_s);

    try pump_pair(cli, srv, cli_mux, srv_mux, 1_000, test_now_s, 40);
    try testing.expect(cli.stats().tx_backpressure_events > 0);
    try testing.expect(cli.stats().exchange_complete);
    try testing.expect(srv.stats().exchange_complete);

    // Cadence wake is 15s later; pumping before 15s sends no duplicate queries.
    const wake = cli.next_wake_ms(1_000).?;
    try testing.expectEqual(@as(u64, 1_000 + ds.send_interval_ms), wake);
    try pump_pair(cli, srv, cli_mux, srv_mux, wake - 1, test_now_s + 14, 2);
    try testing.expectEqual(@as(u32, 1), cli.stats().get_peers_sent);

    // Advance past 15s cadence and next 600s disclosure epoch.
    const epoch0 = srv.stats().last_served_epoch;
    try pump_pair(cli, srv, cli_mux, srv_mux, wake, test_now_s + 600, 12);
    try testing.expectEqual(@as(u32, 2), cli.stats().get_peers_sent);
    try testing.expectEqual(@as(u32, 2), cli.stats().peers_received);
    try testing.expectEqual(epoch0 + 1, srv.stats().last_served_epoch);
}

test "malformed framing, unsolicited responses, and auth vetting reject fail-closed" {
    const id_c = try make_identity(31);
    defer testing.allocator.destroy(id_c);
    const id_s = try make_identity(32);
    defer testing.allocator.destroy(id_s);
    const id_3 = try make_identity(33);
    defer testing.allocator.destroy(id_3);
    const addr = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 9301)};

    const book_s = try init_book_with_local(id_s, &addr, 32);
    defer testing.allocator.destroy(book_s);
    var fbuf: [64]u8 = undefined;

    const bad_flags = [_]u8{ 4, 0, 1, 0, 2, 0, 0, 0, 0, 0 };
    const trunc_frame = [_]u8{ 4, 0, 0, 0, 2, 0, 0, 0, 0 };
    try expect_srv_err(book_s, id_c.node_id, &bad_flags, false, error.ReservedFlags);
    try expect_srv_err(book_s, id_c.node_id, &trunc_frame, true, error.Truncated);
    const empty_peers = try wire.encode_frame(&fbuf, &.{ .peers = &.{} }, wire.max_frame_bytes);
    try expect_srv_err(book_s, id_c.node_id, empty_peers, false, error.UnexpectedResponse);

    const raw_buf = try testing.allocator.alloc(u8, wire.record_max_bytes);
    defer testing.allocator.free(raw_buf);
    const big_buf = try testing.allocator.alloc(u8, 16 * 1024);
    defer testing.allocator.free(big_buf);
    const svcs = [_][]const u8{wire.service_id_discovery};

    const good_c = try sign_record(raw_buf, id_c, 1, test_now_s + 3600, &addr, &svcs);
    raw_buf[good_c.len - 1] ^= 0xff;
    const bad_h_msg = wire.Message{ .hello = raw_buf[0..good_c.len] };
    const bad_h = try wire.encode_frame(big_buf, &bad_h_msg, wire.max_frame_bytes);
    try expect_srv_err(book_s, id_c.node_id, bad_h, false, error.UntrustedRecord);
    try testing.expectEqual(@as(?*const ds.Book.Entry, null), book_s.get(id_c.node_id));

    const rec_3 = try sign_record(raw_buf, id_3, 1, test_now_s + 3600, &addr, &svcs);
    const wrong_h = try wire.encode_frame(big_buf, &.{ .hello = rec_3 }, wire.max_frame_bytes);
    try expect_srv_err(book_s, id_c.node_id, wrong_h, false, error.AuthorMismatch);
}

test "atomic PEERS batch vetting, relay quota, and rate/in-flight exhaustion" {
    const id_c = try make_identity(41);
    defer testing.allocator.destroy(id_c);
    const id_s = try make_identity(42);
    defer testing.allocator.destroy(id_s);
    const id_a = try make_identity(43);
    defer testing.allocator.destroy(id_a);
    const id_b = try make_identity(44);
    defer testing.allocator.destroy(id_b);
    const id_d = try make_identity(45);
    defer testing.allocator.destroy(id_d);
    const addr = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 9401)};

    // Client book allows max 1 relayed record per relay peer.
    const book_c = try init_book_with_local(id_c, &addr, 1);
    defer testing.allocator.destroy(book_c);
    const cli = try testing.allocator.create(ds.Session);
    defer testing.allocator.destroy(cli);
    const cm = try MuxRig.create(.client, 64 * 1024, 64 * 1024);
    defer cm.destroy();
    const sm = try MuxRig.create(.server, 64 * 1024, 64 * 1024);
    defer sm.destroy();

    try cli.init(book_c, id_s.node_id, .client, 1_000, test_now_s);
    try cli.pump(&cm.mux, 1_000, test_now_s);
    _ = try transfer_mux(cm, sm);
    const sid = cli.stream_id.?;

    const ra_buf = try testing.allocator.alloc(u8, wire.record_max_bytes);
    defer testing.allocator.free(ra_buf);
    const rb_buf = try testing.allocator.alloc(u8, wire.record_max_bytes);
    defer testing.allocator.free(rb_buf);
    const rd_buf = try testing.allocator.alloc(u8, wire.record_max_bytes);
    defer testing.allocator.free(rd_buf);
    const fbuf = try testing.allocator.alloc(u8, 32 * 1024);
    defer testing.allocator.free(fbuf);

    const svcs = [_][]const u8{wire.service_id_discovery};
    const rec_a = try sign_record(ra_buf, id_a, 1, test_now_s + 3600, &addr, &svcs);
    const rec_b = try sign_record(rb_buf, id_b, 1, test_now_s + 3600, &addr, &svcs);
    const rec_d = try sign_record(rd_buf, id_d, 1, test_now_s + 3600, &addr, &svcs);

    // Send 2 valid records: relay quota=1 imports 1 and drops 1 without disconnecting.
    const batch_ok = [_][]const u8{ rec_a, rec_b };
    _ = try sm.mux.write_stream(
        sid,
        try wire.encode_frame(fbuf, &.{ .peers = &batch_ok }, wire.max_frame_bytes),
    );
    _ = try transfer_mux(sm, cm);
    try cli.pump(&cm.mux, 1_000, test_now_s);
    try testing.expectEqual(ds.Phase.active, cli.stats().phase);
    try testing.expectEqual(@as(u32, 1), cli.stats().records_imported);
    try testing.expectEqual(@as(u32, 1), cli.stats().records_dropped);

    // Next cadence: send 1 valid (id_d) + 1 forged record -> atomic rejection imports ZERO of id_d.
    try cli.pump(&cm.mux, 1_000 + ds.send_interval_ms, test_now_s + 15);
    _ = try transfer_mux(cm, sm);
    rb_buf[rec_b.len - 1] ^= 0xff;
    const batch_bad = [_][]const u8{ rec_d, rb_buf[0..rec_b.len] };
    _ = try sm.mux.write_stream(
        sid,
        try wire.encode_frame(fbuf, &.{ .peers = &batch_bad }, wire.max_frame_bytes),
    );
    _ = try transfer_mux(sm, cm);
    try testing.expectError(
        error.UntrustedRecord,
        cli.pump(&cm.mux, 1_000 + ds.send_interval_ms, test_now_s + 15),
    );
    try testing.expectEqual(@as(?*const ds.Book.Entry, null), book_c.get(id_d.node_id));
}

test "rate-limit exhaustion, in-flight limit, bounded reopen, and role guards" {
    const id_c = try make_identity(51);
    defer testing.allocator.destroy(id_c);
    const id_s = try make_identity(52);
    defer testing.allocator.destroy(id_s);
    const addr = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 9501)};

    const book_c = try init_book_with_local(id_c, &addr, 32);
    defer testing.allocator.destroy(book_c);
    const book_s = try init_book_with_local(id_s, &addr, 32);
    defer testing.allocator.destroy(book_s);

    const cli = try testing.allocator.create(ds.Session);
    defer testing.allocator.destroy(cli);
    const srv = try testing.allocator.create(ds.Session);
    defer testing.allocator.destroy(srv);

    // Role and init guards.
    try testing.expectError(
        error.SelfPeer,
        cli.init(book_c, id_c.node_id, .client, 0, test_now_s),
    );
    try cli.init(book_c, id_s.node_id, .client, 1_000, test_now_s);
    try testing.expectError(error.IneligibleOpener, cli.accept(0, 1_000));
    try srv.init(book_s, id_c.node_id, .server, 1_000, test_now_s);
    try testing.expectError(error.InvalidStreamId, srv.accept(1, 1_000));

    // In-flight cap (Spec 03 §4.5, §4.7, §7.2): 2 open requests allowed; 3rd faults REG_CLOSE_5.
    const cm = try MuxRig.create(.client, 64 * 1024, 64 * 1024);
    defer cm.destroy();
    const sm = try MuxRig.create(.server, 64 * 1024, 64 * 1024);
    defer sm.destroy();
    const sid = try cm.mux.open_stream(.bidi);
    var pbuf: [32]u8 = undefined;
    var fbuf: [64]u8 = undefined;
    const pre = try wire.encode_stream_prelude(&pbuf, null, 65_536);
    const gs = try wire.encode_frame(&fbuf, &.{ .get_services = .{} }, wire.max_frame_bytes);
    _ = try cm.mux.write_stream(sid, pre);
    _ = try cm.mux.write_stream(sid, gs);
    _ = try cm.mux.write_stream(sid, gs);
    _ = try transfer_mux(cm, sm);
    try testing.expect(try sniff_accept_discovery(srv, &sm.mux, 1_000));
    try srv.pump(&sm.mux, 1_000, test_now_s);
    try testing.expectEqual(ds.Phase.active, srv.stats().phase);
    try testing.expectEqual(@as(u32, 2), srv.stats().get_services_served);

    // 3 back-to-back GetServices before server flushes -> exceeds 2-open cap -> fault.
    const cm_over = try MuxRig.create(.client, 64 * 1024, 64 * 1024);
    defer cm_over.destroy();
    const sm_over = try MuxRig.create(.server, 64 * 1024, 64 * 1024);
    defer sm_over.destroy();
    try srv.init(book_s, id_c.node_id, .server, 1_000, test_now_s);
    const sid_over = try cm_over.mux.open_stream(.bidi);
    _ = try cm_over.mux.write_stream(sid_over, pre);
    _ = try cm_over.mux.write_stream(sid_over, gs);
    _ = try cm_over.mux.write_stream(sid_over, gs);
    _ = try cm_over.mux.write_stream(sid_over, gs);
    _ = try transfer_mux(cm_over, sm_over);
    try testing.expect(try sniff_accept_discovery(srv, &sm_over.mux, 1_000));
    try testing.expectError(
        error.InFlightLimitExceeded,
        srv.pump(&sm_over.mux, 1_000, test_now_s),
    );

    // Bounded reopen & retirement: server resets twice before exchange completes -> retires.
    const cm2 = try MuxRig.create(.client, 32 * 1024, 32 * 1024);
    defer cm2.destroy();
    const sm2 = try MuxRig.create(.server, 32 * 1024, 32 * 1024);
    defer sm2.destroy();
    try cli.init(book_c, id_s.node_id, .client, 1_000, test_now_s);
    try cli.pump(&cm2.mux, 1_000, test_now_s);
    _ = try transfer_mux(cm2, sm2);
    try sm2.mux.reset_stream(cli.stream_id.?, ds.close_neutral);
    _ = try transfer_mux(sm2, cm2);
    try cli.pump(&cm2.mux, 1_000, test_now_s);
    try testing.expectEqual(ds.Phase.awaiting_stream, cli.stats().phase);
    const reopen_at = cli.next_wake_ms(1_000).?;
    try testing.expectEqual(@as(u64, 1_000 + ds.reopen_backoff_base_ms), reopen_at);

    try cli.pump(&cm2.mux, reopen_at, test_now_s);
    _ = try transfer_mux(cm2, sm2);
    try sm2.mux.reset_stream(cli.stream_id.?, ds.close_neutral);
    _ = try transfer_mux(sm2, cm2);
    try cli.pump(&cm2.mux, reopen_at, test_now_s);
    try testing.expectEqual(ds.Phase.retired, cli.stats().phase);
    try testing.expectEqual(@as(?u64, null), cli.next_wake_ms(reopen_at));
}

test "inbound HELLO cadence bucket exhaustion pauses reader until refill (D5)" {
    const id_c = try make_identity(61);
    defer testing.allocator.destroy(id_c);
    const id_s = try make_identity(62);
    defer testing.allocator.destroy(id_s);
    const addr = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 9601)};

    const book_s = try init_book_with_local(id_s, &addr, 32);
    defer testing.allocator.destroy(book_s);
    const srv = try testing.allocator.create(ds.Session);
    defer testing.allocator.destroy(srv);
    try srv.init(book_s, id_c.node_id, .server, 1_000, test_now_s);

    const cm = try MuxRig.create(.client, 64 * 1024, 64 * 1024);
    defer cm.destroy();
    const sm = try MuxRig.create(.server, 64 * 1024, 64 * 1024);
    defer sm.destroy();
    const sid = try cm.mux.open_stream(.bidi);
    var pbuf: [32]u8 = undefined;
    _ = try cm.mux.write_stream(sid, try wire.encode_stream_prelude(&pbuf, null, 65_536));
    _ = try transfer_mux(cm, sm);
    try testing.expect(try sniff_accept_discovery(srv, &sm.mux, 1_000));

    const raw_buf = try testing.allocator.alloc(u8, wire.record_max_bytes);
    defer testing.allocator.free(raw_buf);
    const fbuf = try testing.allocator.alloc(u8, 16 * 1024);
    defer testing.allocator.free(fbuf);
    const svcs = [_][]const u8{wire.service_id_discovery};
    const rec_c = try sign_record(raw_buf, id_c, 1, test_now_s + 3600, &addr, &svcs);
    const hello_frame = try wire.encode_frame(fbuf, &.{ .hello = rec_c }, wire.max_frame_bytes);

    var rx_drain: [4096]u8 = undefined;
    for (0..ds.cadence_capacity + 1) |_| {
        const n = try cm.mux.write_stream(sid, hello_frame);
        try testing.expectEqual(@as(u32, @intCast(hello_frame.len)), n);
        _ = try transfer_mux(cm, sm);
        try srv.pump(&sm.mux, 1_000, test_now_s);
        _ = try transfer_mux(sm, cm);
        _ = cm.mux.read_stream(sid, &rx_drain) catch {};
    }
    // 43rd message paused reader without closing session (Spec 03 §3, §5.1, §7.3).
    try testing.expectEqual(ds.Phase.active, srv.stats().phase);
    try testing.expectEqual(@as(u32, 0), srv.stats().protocol_errors);
    try testing.expectEqual(@as(u32, ds.cadence_capacity), srv.stats().hellos_received);
    try testing.expectEqual(@as(u32, ds.cadence_capacity), srv.stats().hellos_accepted);
    try testing.expect(srv.stats().cadence_pauses >= 1);
    // Repeated byte-identical Hellos skipped signature verification (D4).
    try testing.expectEqual(@as(u32, ds.cadence_capacity - 1), srv.stats().sig_verifies_skipped);

    // Still paused 1 ms before refill, resumes cleanly at refill boundary (+7,000 ms).
    const refill_at: u64 = 1_000 + ds.cadence_refill_ms;
    try testing.expectEqual(refill_at, srv.next_wake_ms(1_000).?);
    try srv.pump(&sm.mux, refill_at - 1, test_now_s + 6);
    try testing.expectEqual(@as(u32, ds.cadence_capacity), srv.stats().hellos_received);
    try srv.pump(&sm.mux, refill_at, test_now_s + 7);
    try testing.expectEqual(@as(u32, ds.cadence_capacity + 1), srv.stats().hellos_received);
    try testing.expectEqual(ds.Phase.active, srv.stats().phase);
}

fn build_unknown_key_record(
    out: []u8,
    key_byte: u8,
    network_id: u32,
    expires: u64,
) !struct { raw: []const u8, node_id: [32]u8 } {
    var pos: usize = 4;
    out[pos] = 1; // 1 unknown key entry (tag = 99)
    pos += 1;
    std.mem.writeInt(u16, out[pos..][0..2], 99, .little);
    pos += 2;
    @memset(out[pos..][0..32], key_byte);
    pos += 32;
    std.mem.writeInt(u16, out[pos..][0..2], 0, .little); // 0 addrs
    pos += 2;
    std.mem.writeInt(u16, out[pos..][0..2], 0, .little); // 0 services
    pos += 2;
    std.mem.writeInt(u16, out[pos..][0..2], 5, .little); // protocol_min
    pos += 2;
    std.mem.writeInt(u16, out[pos..][0..2], 5, .little); // protocol_max
    pos += 2;
    std.mem.writeInt(u32, out[pos..][0..4], network_id, .little);
    pos += 4;
    @memcpy(out[pos..][0..32], &test_chain);
    pos += 32;
    std.mem.writeInt(u64, out[pos..][0..8], 1, .little); // seq
    pos += 8;
    std.mem.writeInt(u64, out[pos..][0..8], expires, .little);
    pos += 8;
    const body_len: u32 = @intCast(pos - 4);
    std.mem.writeInt(u32, out[0..4], body_len, .little);
    @memset(out[pos..][0..64], 0xaa);
    pos += 64;
    const parsed = try discovery_record.parse(out[0..pos]);
    std.debug.assert(parsed.ed25519_key == null);
    std.debug.assert(parsed.ml_dsa_fingerprint == null);
    return .{ .raw = out[0..pos], .node_id = parsed.node_id };
}

test "D3/D4: Hello check order, equivocation non-fault, and round requires Hello" {
    const id_c = try make_identity(71);
    defer testing.allocator.destroy(id_c);
    const id_s = try make_identity(72);
    defer testing.allocator.destroy(id_s);
    const addr = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 9701)};

    const book_s = try init_book_with_local(id_s, &addr, 32);
    defer testing.allocator.destroy(book_s);
    const book_c = try init_book_with_local(id_c, &addr, 32);
    defer testing.allocator.destroy(book_c);

    // Wrong network + no supported key in Hello -> closes DISCO_CLOSE_7 (Spec 03 §5.4 step 2).
    var urec_buf: [512]u8 = undefined;
    var fbuf: [1024]u8 = undefined;
    const bad_net_nokey = try build_unknown_key_record(&urec_buf, 0x33, 2, test_now_s + 3600);
    const bad_net_frame = try wire.encode_frame(
        &fbuf,
        &.{ .hello = bad_net_nokey.raw },
        wire.max_frame_bytes,
    );
    try expect_srv_err(
        book_s,
        bad_net_nokey.node_id,
        bad_net_frame,
        false,
        error.UntrustedRecord,
    );

    // Matching network + no supported key in Hello -> dropped harmlessly (no close).
    const ok_net_nokey = try build_unknown_key_record(&urec_buf, 0x34, 1, test_now_s + 3600);
    const ok_net_frame = try wire.encode_frame(
        &fbuf,
        &.{ .hello = ok_net_nokey.raw },
        wire.max_frame_bytes,
    );
    const srv = try testing.allocator.create(ds.Session);
    defer testing.allocator.destroy(srv);
    const cm = try MuxRig.create(.client, 64 * 1024, 64 * 1024);
    defer cm.destroy();
    const sm = try MuxRig.create(.server, 64 * 1024, 64 * 1024);
    defer sm.destroy();
    try srv.init(book_s, ok_net_nokey.node_id, .server, 1_000, test_now_s);
    const sid0 = try cm.mux.open_stream(.bidi);
    var pbuf: [32]u8 = undefined;
    _ = try cm.mux.write_stream(sid0, try wire.encode_stream_prelude(&pbuf, null, 65_536));
    _ = try cm.mux.write_stream(sid0, ok_net_frame);
    _ = try transfer_mux(cm, sm);
    try testing.expect(try sniff_accept_discovery(srv, &sm.mux, 1_000));
    try srv.pump(&sm.mux, 1_000, test_now_s);
    try testing.expectEqual(ds.Phase.active, srv.stats().phase);
    try testing.expectEqual(@as(u32, 1), srv.stats().hellos_dropped);

    // Equivocating Hello (same seq, different bytes) does NOT close session (D3).
    const raw_buf = try testing.allocator.alloc(u8, wire.record_max_bytes);
    defer testing.allocator.free(raw_buf);
    const big_buf = try testing.allocator.alloc(u8, 16 * 1024);
    defer testing.allocator.free(big_buf);
    const svcs = [_][]const u8{wire.service_id_discovery};
    const h1 = try sign_record(raw_buf, id_c, 7, test_now_s + 3600, &addr, &svcs);
    const fh1 = try wire.encode_frame(big_buf, &.{ .hello = h1 }, wire.max_frame_bytes);

    const cm2 = try MuxRig.create(.client, 64 * 1024, 64 * 1024);
    defer cm2.destroy();
    const sm2 = try MuxRig.create(.server, 64 * 1024, 64 * 1024);
    defer sm2.destroy();
    try srv.init(book_s, id_c.node_id, .server, 1_000, test_now_s);
    const sid1 = try cm2.mux.open_stream(.bidi);
    _ = try cm2.mux.write_stream(sid1, try wire.encode_stream_prelude(&pbuf, null, 65_536));
    _ = try cm2.mux.write_stream(sid1, fh1);
    _ = try transfer_mux(cm2, sm2);
    try testing.expect(try sniff_accept_discovery(srv, &sm2.mux, 1_000));
    try srv.pump(&sm2.mux, 1_000, test_now_s);

    const h1_eq = try sign_record(raw_buf, id_c, 7, test_now_s + 3601, &addr, &svcs);
    const fh1_eq = try wire.encode_frame(big_buf, &.{ .hello = h1_eq }, wire.max_frame_bytes);
    _ = try cm2.mux.write_stream(sid1, fh1_eq);
    _ = try transfer_mux(cm2, sm2);
    try srv.pump(&sm2.mux, 1_000, test_now_s);
    try testing.expectEqual(ds.Phase.active, srv.stats().phase);
    try testing.expectEqual(@as(u64, 1), book_s.conflict_count);

    // Round completion requires peer Hello (Spec 03 §5.3): Peers + Services alone stays false.
    const cli = try testing.allocator.create(ds.Session);
    defer testing.allocator.destroy(cli);
    const cm3 = try MuxRig.create(.client, 64 * 1024, 64 * 1024);
    defer cm3.destroy();
    const sm3 = try MuxRig.create(.server, 64 * 1024, 64 * 1024);
    defer sm3.destroy();
    try cli.init(book_c, id_s.node_id, .client, 1_000, test_now_s);
    try cli.pump(&cm3.mux, 1_000, test_now_s);
    _ = try transfer_mux(cm3, sm3);
    const csid = cli.stream_id.?;
    const ep = try wire.encode_frame(big_buf, &.{ .peers = &.{} }, wire.max_frame_bytes);
    _ = try sm3.mux.write_stream(csid, ep);
    const es = try wire.encode_frame(big_buf, &.{ .services = .{
        .node_id = id_s.node_id,
        .expires_at_unix_secs = test_now_s + 30,
        .summaries = &.{},
    } }, wire.max_frame_bytes);
    _ = try sm3.mux.write_stream(csid, es);
    _ = try transfer_mux(sm3, cm3);
    try cli.pump(&cm3.mux, 1_000, test_now_s);
    try testing.expect(!cli.stats().exchange_complete);

    const hs_raw = try sign_record(raw_buf, id_s, 1, test_now_s + 3600, &addr, &svcs);
    const hs_frame = try wire.encode_frame(big_buf, &.{ .hello = hs_raw }, wire.max_frame_bytes);
    _ = try sm3.mux.write_stream(csid, hs_frame);
    _ = try transfer_mux(sm3, cm3);
    try cli.pump(&cm3.mux, 1_000, test_now_s);
    try testing.expect(cli.stats().exchange_complete);
}

test "D6: Services 300s skew grace, clear on stale, and 8-summary opaque + tag-1 cache" {
    const id_c = try make_identity(81);
    defer testing.allocator.destroy(id_c);
    const id_s = try make_identity(82);
    defer testing.allocator.destroy(id_s);
    const addr = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 9801)};
    const book_c = try init_book_with_local(id_c, &addr, 32);
    defer testing.allocator.destroy(book_c);

    const cli = try testing.allocator.create(ds.Session);
    defer testing.allocator.destroy(cli);
    const cm = try MuxRig.create(.client, 64 * 1024, 64 * 1024);
    defer cm.destroy();
    const sm = try MuxRig.create(.server, 64 * 1024, 64 * 1024);
    defer sm.destroy();
    try cli.init(book_c, id_s.node_id, .client, 1_000, test_now_s);
    try cli.pump(&cm.mux, 1_000, test_now_s);
    _ = try transfer_mux(cm, sm);
    const sid = cli.stream_id.?;

    // Build 8 summaries: tag 1 (retired header_sync v1) + tag 2 + tag 3 + tag 4 + 4 opaque tags.
    var hs1_buf: [64]u8 = undefined;
    var hs2_buf: [64]u8 = undefined;
    var ds_buf: [16]u8 = undefined;
    var bs_buf: [64]u8 = undefined;
    const sample = make_test_summaries();
    const hs1_bytes = try wire.encode_header_sync_summary(&hs1_buf, sample.header_sync.?);
    const env_tag1 = wire.SummaryEnvelope{
        .service_id = wire.service_id_header_sync_retired,
        .summary_tag = wire.summary_tag_header_sync_retired,
        .summary_bytes = hs1_bytes,
    };
    const env_ds = try wire.make_discovery_envelope(&ds_buf, sample.discovery);
    const env_bs = try wire.make_block_sync_envelope(&bs_buf, sample.block_sync.?);
    const env_hs = try wire.make_header_sync_envelope(&hs2_buf, sample.header_sync.?);
    const envs = [_]wire.SummaryEnvelope{
        env_tag1,
        env_ds,
        env_bs,
        env_hs,
        .{ .service_id = "custom.a.v1", .summary_tag = 100, .summary_bytes = "alpha" },
        .{ .service_id = "custom.b.v1", .summary_tag = 101, .summary_bytes = "beta" },
        .{ .service_id = "custom.c.v1", .summary_tag = 102, .summary_bytes = "gamma" },
        .{ .service_id = "custom.d.v1", .summary_tag = 103, .summary_bytes = "delta" },
    };

    var fbuf: [4096]u8 = undefined;
    // Skew grace: now - 299 <= now is accepted with effective expiry now + 30 s.
    const grace_msg = wire.Message{ .services = .{
        .node_id = id_s.node_id,
        .expires_at_unix_secs = test_now_s - 299,
        .summaries = &envs,
    } };
    const gf = try wire.encode_frame(&fbuf, &grace_msg, wire.max_frame_bytes);
    _ = try sm.mux.write_stream(sid, gf);
    _ = try transfer_mux(sm, cm);
    try cli.pump(&cm.mux, 1_000, test_now_s);

    const ps = cli.peer_summaries(test_now_s).?;
    try testing.expectEqual(test_now_s + ds.summary_ttl_secs, ps.expires_at_unix_secs);
    try testing.expectEqual(@as(u8, 8), ps.summary_count);
    try testing.expectEqual(@as(u32, 420), ps.header_sync_retired.?.best_height);
    try testing.expectEqual(@as(u32, 420), ps.header_sync.?.best_height);
    const op = ps.find_summary("custom.d.v1", 103).?;
    try testing.expectEqualSlices(u8, "delta", op.summary_bytes());

    // Advance 15s for next GetServices, then send expires_at = now - 300 -> CLEARS cache!
    const next_ms = 1_000 + ds.send_interval_ms;
    const next_s = test_now_s + 15;
    try cli.pump(&cm.mux, next_ms, next_s);
    _ = try transfer_mux(cm, sm);
    const stale_msg = wire.Message{ .services = .{
        .node_id = id_s.node_id,
        .expires_at_unix_secs = next_s - ds.clock_skew_tolerance_secs,
        .summaries = &.{env_ds},
    } };
    const sf = try wire.encode_frame(&fbuf, &stale_msg, wire.max_frame_bytes);
    _ = try sm.mux.write_stream(sid, sf);
    _ = try transfer_mux(sm, cm);
    try cli.pump(&cm.mux, next_ms, next_s);
    try testing.expectEqual(@as(?ds.PeerSummaries, null), cli.peer_summaries(next_s));
    try testing.expectEqual(@as(u8, 0), cli.cached_peer_summaries.summary_count);
}
