//! QUIC stream, flow control and final size checks.
const std = @import("std");
const mux = @import("root.zig");
const fixtures = @import("testing.zig");
const TestEndpoint = fixtures.TestEndpoint;
const default_cfg = fixtures.default_cfg;
const testing = std.testing;
const wire_frame = @import("../wire/frame.zig");
const varint = @import("../wire/varint.zig");
const max_stream_payload_len = @import("protocol.zig").max_stream_payload_len;
const RecvRange = mux.RecvRange;
const Frame = mux.Frame;
const max_quic_offset = mux.max_quic_offset;
const max_streams_limit = mux.max_streams_limit;
const SendState = mux.SendState;
const ByteRange = mux.ByteRange;
const InFlightFrame = mux.InFlightFrame;
const Storage = mux.Storage;
const make_stream_id = mux.make_stream_id;
const can_send = mux.can_send;
const can_recv = mux.can_recv;
const is_stream_frame = mux.is_stream_frame;
const StreamSlot = mux.StreamSlot;
const StreamMux = mux.StreamMux;

test "RFC 9000 stream ID bit layout, role directionality, and frame classification" {
    try testing.expectEqual(@as(u64, 0), try make_stream_id(.client, .bidi, 0));
    try testing.expectEqual(@as(u64, 1), try make_stream_id(.server, .bidi, 0));
    try testing.expectEqual(@as(u64, 2), try make_stream_id(.client, .uni, 0));
    try testing.expectEqual(@as(u64, 3), try make_stream_id(.server, .uni, 0));
    try testing.expectEqual(@as(u64, 4), try make_stream_id(.client, .bidi, 1));
    try testing.expectEqual(@as(u64, 7), try make_stream_id(.server, .uni, 1));

    const max_id = try make_stream_id(.server, .uni, max_streams_limit - 1);
    try testing.expectEqual(max_quic_offset, max_id);
    try testing.expectError(
        error.InvalidStreamId,
        make_stream_id(.client, .bidi, max_streams_limit),
    );

    try testing.expect(can_send(.client, 0) and can_recv(.client, 0));
    try testing.expect(can_send(.client, 2) and !can_recv(.client, 2));
    try testing.expect(!can_send(.client, 3) and can_recv(.client, 3));
    try testing.expect(!can_send(.server, 2) and can_recv(.server, 2));
    try testing.expect(can_send(.server, 3) and !can_recv(.server, 3));

    const sf: Frame = .{ .stream = .{ .stream_id = 0, .data = "" } };
    const pf: Frame = .ping;
    const cf: Frame = .{ .crypto = .{ .offset = 0, .data = "" } };
    try testing.expect(is_stream_frame(&sf));
    try testing.expect(!is_stream_frame(&pf));
    try testing.expect(!is_stream_frame(&cf));
}

test "init rejects invalid caller storage sizes and RFC 9000 parameter overflows" {
    var slots: [2]StreamSlot = undefined;
    var rb: [32]u8 = undefined;
    var rr: [8]RecvRange = undefined;
    var sb: [32]u8 = undefined;
    var sr: [8]ByteRange = undefined;
    var infl: [8]InFlightFrame = undefined;
    const good_st: Storage = .{
        .streams = &slots,
        .recv_bytes = &rb,
        .recv_ranges = &rr,
        .send_bytes = &sb,
        .send_ranges = &sr,
        .in_flight = &infl,
    };
    const good_cfg = default_cfg(.client, 16, 4, 64, 16, 2);

    var bad_st = good_st;
    bad_st.streams = slots[0..0];
    try testing.expectError(error.InvalidConfig, StreamMux.init(bad_st, good_cfg));

    bad_st = good_st;
    bad_st.in_flight = infl[0..0];
    try testing.expectError(error.InvalidConfig, StreamMux.init(bad_st, good_cfg));

    bad_st = good_st;
    bad_st.recv_bytes = rb[0..31];
    try testing.expectError(error.InvalidConfig, StreamMux.init(bad_st, good_cfg));

    bad_st = good_st;
    bad_st.send_ranges = sr[0..7];
    try testing.expectError(error.InvalidConfig, StreamMux.init(bad_st, good_cfg));

    var bad_cfg = good_cfg;
    bad_cfg.send_ranges_per_stream = 3;
    try testing.expectError(error.InvalidConfig, StreamMux.init(good_st, bad_cfg));

    bad_cfg = good_cfg;
    bad_cfg.local_initial_max_data = max_quic_offset + 1;
    try testing.expectError(error.OffsetOverflow, StreamMux.init(good_st, bad_cfg));

    bad_cfg = good_cfg;
    bad_cfg.peer_initial_max_streams_bidi = max_streams_limit + 1;
    try testing.expectError(error.MaxStreamsOverflow, StreamMux.init(good_st, bad_cfg));
}

test "RFC 9000 §18.2 bidi_local vs bidi_remote asymmetric initial flow control limits" {
    var cli: TestEndpoint(4, 64, 8, 16) = .{};
    var srv: TestEndpoint(4, 64, 8, 16) = .{};
    var c_cfg = default_cfg(.client, 64, 8, 512, 64, 4);
    c_cfg.local_initial_max_stream_data_bidi_local = 17;
    c_cfg.local_initial_max_stream_data_bidi_remote = 23;
    c_cfg.local_initial_max_stream_data_uni = 11;
    c_cfg.peer_initial_max_stream_data_bidi_local = 31;
    c_cfg.peer_initial_max_stream_data_bidi_remote = 29;
    c_cfg.peer_initial_max_stream_data_uni = 13;

    var s_cfg = default_cfg(.server, 64, 8, 512, 64, 4);
    s_cfg.local_initial_max_stream_data_bidi_local = 31;
    s_cfg.local_initial_max_stream_data_bidi_remote = 29;
    s_cfg.local_initial_max_stream_data_uni = 13;
    s_cfg.peer_initial_max_stream_data_bidi_local = 17;
    s_cfg.peer_initial_max_stream_data_bidi_remote = 23;
    s_cfg.peer_initial_max_stream_data_uni = 11;

    try cli.init_with(c_cfg);
    try srv.init_with(s_cfg);

    const c_bidi = try cli.mux.open_stream(.bidi); // ID 0
    const s_bidi = try srv.mux.open_stream(.bidi); // ID 1
    const c_uni = try cli.mux.open_stream(.uni); // ID 2
    const s_uni = try srv.mux.open_stream(.uni); // ID 3
    try testing.expectEqual(@as(u64, 0), c_bidi);
    try testing.expectEqual(@as(u64, 1), s_bidi);
    try testing.expectEqual(@as(u64, 2), c_uni);
    try testing.expectEqual(@as(u64, 3), s_uni);

    // Client-bidi: client sends up to server bidi_remote (29), recvs up to client bidi_local (17).
    const ci0 = try cli.mux.stream_info(0);
    try testing.expectEqual(@as(u64, 29), ci0.send_limit);
    try testing.expectEqual(@as(u64, 17), ci0.recv_limit);
    try srv.mux.on_frame(.{ .stream = .{ .stream_id = 0, .data = "" } });
    const si0 = try srv.mux.stream_info(0);
    try testing.expectEqual(@as(u64, 17), si0.send_limit);
    try testing.expectEqual(@as(u64, 29), si0.recv_limit);

    // Server-bidi: server sends up to client bidi_remote (23), recvs up to server bidi_local (31).
    const si1 = try srv.mux.stream_info(1);
    try testing.expectEqual(@as(u64, 23), si1.send_limit);
    try testing.expectEqual(@as(u64, 31), si1.recv_limit);
    try cli.mux.on_frame(.{ .stream = .{ .stream_id = 1, .data = "" } });
    const ci1 = try cli.mux.stream_info(1);
    try testing.expectEqual(@as(u64, 31), ci1.send_limit);
    try testing.expectEqual(@as(u64, 23), ci1.recv_limit);

    // Uni streams match peer's uni limit on send and local uni limit on recv.
    try testing.expectEqual(@as(u64, 13), (try cli.mux.stream_info(2)).send_limit);
    try srv.mux.on_frame(.{ .stream = .{ .stream_id = 2, .data = "" } });
    try testing.expectEqual(@as(u64, 13), (try srv.mux.stream_info(2)).recv_limit);
}

test "negative RFC 9000 validation: stream direction, unopened local, limits, implicit creation" {
    var srv: TestEndpoint(2, 32, 4, 16) = .{};
    try srv.init_with(default_cfg(.server, 32, 4, 128, 32, 4));

    // Non-stream frame rejected fail-closed.
    try testing.expectError(error.NotStreamFrame, srv.mux.on_frame(.ping));
    try testing.expectError(
        error.InvalidStreamId,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = max_quic_offset + 1, .data = "" } }),
    );

    // Send-only server uni stream (ID 3) rejects STREAM / RESET_STREAM / STREAM_DATA_BLOCKED.
    try testing.expectError(
        error.StreamState,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = 3, .data = "a" } }),
    );
    try testing.expectError(
        error.StreamState,
        srv.mux.on_frame(.{ .reset_stream = .{
            .stream_id = 3,
            .app_error_code = 0,
            .final_size = 0,
        } }),
    );
    try testing.expectError(
        error.StreamState,
        srv.mux.on_frame(.{ .stream_data_blocked = .{ .stream_id = 3, .limit = 0 } }),
    );

    // Recv-only client uni stream (ID 2) rejects STOP_SENDING / MAX_STREAM_DATA.
    try testing.expectError(
        error.StreamState,
        srv.mux.on_frame(.{ .stop_sending = .{ .stream_id = 2, .app_error_code = 1 } }),
    );
    try testing.expectError(
        error.StreamState,
        srv.mux.on_frame(.{ .max_stream_data = .{ .stream_id = 2, .limit = 64 } }),
    );

    // Unopened locally-initiated bidi stream (ID 1) rejects inbound frames.
    try testing.expectError(
        error.StreamState,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = 1, .data = "x" } }),
    );
    try testing.expectError(
        error.StreamState,
        srv.mux.on_frame(.{ .max_stream_data = .{ .stream_id = 1, .limit = 64 } }),
    );

    // Peer-initiated bidi stream beyond local_max_streams_bidi (4 -> seq 4 = ID 16) -> StreamLimit.
    try testing.expectError(
        error.StreamLimit,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = 16, .data = "x" } }),
    );

    // Implicit creation of seq 0,1,2 (ID 8) needs 3 slots; only 2 slots -> atomic StreamTableFull.
    try testing.expectError(
        error.StreamTableFull,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = 8, .data = "hi" } }),
    );
    try testing.expectEqual(@as(u32, 0), srv.mux.active_stream_count());

    // Implicit creation of seq 0,1 (ID 4) fits in 2 slots and creates both ID 0 and ID 4.
    try srv.mux.on_frame(.{ .stream = .{ .stream_id = 4, .data = "hi" } });
    try testing.expectEqual(@as(u32, 2), srv.mux.active_stream_count());
    _ = try srv.mux.stream_info(0);
    _ = try srv.mux.stream_info(4);

    // Decreasing MAX_DATA / MAX_STREAM_DATA / MAX_STREAMS are safely ignored (RFC 9000 §19.9-11).
    try srv.mux.on_frame(.{ .max_data = 10 });
    try srv.mux.on_frame(.{ .max_stream_data = .{ .stream_id = 4, .limit = 1 } });
    try srv.mux.on_frame(.{ .max_streams = .{ .bidirectional = true, .limit = 1 } });
    try testing.expectEqual(@as(u64, 128), srv.mux.conn_send_window_remaining());
    try testing.expectEqual(@as(u64, 32), (try srv.mux.stream_info(4)).send_limit);
}

test "connection MAX_DATA across multiple streams, RESET_STREAM final_size, and closed history" {
    var srv: TestEndpoint(4, 128, 8, 16) = .{};
    var cfg = default_cfg(.server, 128, 8, 120, 100, 4);
    cfg.auto_flow_control = false;
    try srv.init_with(cfg);

    const payload70 = [_]u8{'a'} ** 70;
    const payload50 = [_]u8{'b'} ** 50;
    try srv.mux.on_frame(.{ .stream = .{ .stream_id = 0, .data = &payload70, .fin = true } });
    try srv.mux.on_frame(.{ .stream = .{ .stream_id = 4, .data = &payload50 } });
    try testing.expectEqual(@as(u64, 0), srv.mux.conn_recv_window_remaining());

    // Exceeding connection MAX_DATA fails atomically even with 50B per-stream credit remaining.
    try testing.expectError(
        error.FlowControlLimit,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = 4, .offset = 50, .data = "x" } }),
    );
    // RESET_STREAM final_size counts against connection MAX_DATA (RFC 9000 §4.5).
    try testing.expectError(
        error.FlowControlLimit,
        srv.mux.on_frame(.{ .reset_stream = .{
            .stream_id = 8,
            .app_error_code = 5,
            .final_size = 1,
        } }),
    );
    // Conflicting data & final size fail atomically.
    try testing.expectError(
        error.ConflictingData,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = 0, .offset = 10, .data = "Z" } }),
    );
    try testing.expectError(
        error.FinalSize,
        srv.mux.on_frame(.{ .reset_stream = .{
            .stream_id = 0,
            .app_error_code = 1,
            .final_size = 69,
        } }),
    );

    // Finish stream 0 completely, reap it, then verify closed history still enforces FINAL_SIZE.
    var read_buf: [128]u8 = undefined;
    const rr = try srv.mux.read_stream(0, &read_buf);
    try testing.expectEqual(@as(u32, 70), rr.bytes);
    try testing.expect(rr.fin);
    try srv.mux.finish_stream(0);
    var pkt: [64]u8 = undefined;
    const built = try srv.build_packet(&pkt);
    srv.mux.on_packet_acked(built.pn);
    try testing.expectEqual(@as(u32, 1), srv.mux.reap_closed());

    // Late duplicate for reaped stream 0 with matching FIN is ignored; mismatched final_size fails!
    try srv.mux.on_frame(.{ .stream = .{ .stream_id = 0, .offset = 70, .data = "", .fin = true } });
    try testing.expectError(
        error.FinalSize,
        srv.mux.on_frame(.{ .stream = .{ .stream_id = 0, .offset = 70, .data = "x" } }),
    );
    try testing.expectError(
        error.FinalSize,
        srv.mux.on_frame(.{ .reset_stream = .{
            .stream_id = 0,
            .app_error_code = 0,
            .final_size = 71,
        } }),
    );
}

test "empty FIN retransmit, RESET_STREAM with in-flight data, and STOP_SENDING auto-reset" {
    var cli: TestEndpoint(4, 128, 8, 32) = .{};
    var srv: TestEndpoint(4, 128, 8, 32) = .{};
    try cli.init_with(default_cfg(.client, 128, 8, 512, 128, 4));
    try srv.init_with(default_cfg(.server, 128, 8, 512, 128, 4));
    var wire_buf: [256]u8 = undefined;

    // 1. Empty 0-byte FIN stream: lost on first send, retransmitted, then ACKed.
    const s0 = try cli.mux.open_stream(.uni);
    try cli.mux.finish_stream(s0);
    const p1 = try cli.build_packet(&wire_buf);
    try testing.expectEqual(@as(u32, 1), p1.frames);
    cli.mux.on_packet_lost(p1.pn);
    try testing.expect(cli.mux.has_pending_frames());
    const p2 = try cli.build_packet(&wire_buf);
    try testing.expectEqual(@as(u32, 1), p2.frames);
    _ = try srv.deliver_payload(wire_buf[0..p2.len]);
    cli.mux.on_packet_acked(p2.pn);
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s0)).send_state.?);
    var tmp: [8]u8 = undefined;
    const rr0 = try srv.mux.read_stream(s0, &tmp);
    try testing.expectEqual(@as(u32, 0), rr0.bytes);
    try testing.expect(rr0.fin);

    // 2. Local reset_stream while data is in flight and unsent data is buffered.
    const s1 = try cli.mux.open_stream(.uni);
    const data60 = [_]u8{'z'} ** 60;
    try testing.expectEqual(@as(u32, 60), try cli.mux.write_stream(s1, &data60));
    const p_part = try cli.build_packet(wire_buf[0..34]); // Emits ~30B, leaves ~30B unsent.
    const sent_before_reset = (try cli.mux.stream_info(s1)).send_offset;
    try testing.expect(sent_before_reset > 0 and sent_before_reset < 60);
    try cli.mux.reset_stream(s1, 99);
    // Losing pre-reset data packet must NOT retransmit stream bytes.
    cli.mux.on_packet_lost(p_part.pn);
    const p_rst1 = try cli.build_packet(&wire_buf);
    const dec_rst = try wire_frame.decode_frame(wire_buf[0..p_rst1.len], .application);
    try testing.expectEqual(sent_before_reset, dec_rst.frame.reset_stream.final_size);
    try testing.expectEqual(@as(u64, 99), dec_rst.frame.reset_stream.app_error_code);
    // Lose RESET_STREAM -> must retransmit RESET_STREAM -> deliver & ACK.
    cli.mux.on_packet_lost(p_rst1.pn);
    const p_rst2 = try cli.build_packet(&wire_buf);
    _ = try srv.deliver_payload(wire_buf[0..p_rst2.len]);
    cli.mux.on_packet_acked(p_rst2.pn);
    try testing.expectEqual(SendState.reset_recvd, (try cli.mux.stream_info(s1)).send_state.?);
    try testing.expectEqual(@as(u64, 99), try srv.mux.ack_reset(s1));

    // 3. Peer STOP_SENDING triggers automatic RESET_STREAM with matching app error code.
    const s2 = try cli.mux.open_stream(.bidi);
    _ = try cli.mux.write_stream(s2, "hello");
    const p_hi = try cli.build_packet(&wire_buf);
    _ = try srv.deliver_payload(wire_buf[0..p_hi.len]);
    cli.mux.on_packet_acked(p_hi.pn);
    try srv.mux.stop_sending(s2, 777);
    const p_ss1 = try srv.build_packet(&wire_buf);
    srv.mux.on_packet_lost(p_ss1.pn); // Lost STOP_SENDING retransmits!
    const p_ss2 = try srv.build_packet(&wire_buf);
    _ = try cli.deliver_payload(wire_buf[0..p_ss2.len]);
    srv.mux.on_packet_acked(p_ss2.pn);
    try testing.expectEqual(@as(?u64, 777), (try cli.mux.stream_info(s2)).stop_sending_error);
    const p_auto_rst = try cli.build_packet(&wire_buf);
    _ = try srv.deliver_payload(wire_buf[0..p_auto_rst.len]);
    try testing.expectEqual(@as(u64, 777), try srv.mux.ack_reset(s2));
}

test "per-stream MAX_STREAM_DATA, connection MAX_DATA, MAX_STREAMS credit and loss recovery" {
    var cli: TestEndpoint(4, 64, 8, 64) = .{};
    var srv: TestEndpoint(4, 64, 8, 64) = .{};
    // Tight limits: conn window 48B, stream window 32B, max 2 bidi streams.
    try cli.init_with(default_cfg(.client, 64, 8, 48, 32, 2));
    try srv.init_with(default_cfg(.server, 64, 8, 48, 32, 2));

    const id0 = try cli.mux.open_stream(.bidi);
    const id4 = try cli.mux.open_stream(.bidi);
    // 3rd bidi stream hits peer_max_streams_bidi == 2 and queues STREAMS_BLOCKED.
    try testing.expectError(error.StreamLimit, cli.mux.open_stream(.bidi));

    const msg0 = [_]u8{0x11} ** 64;
    const msg4 = [_]u8{0x22} ** 64;
    try testing.expectEqual(@as(u32, 64), try cli.mux.write_stream(id0, &msg0));
    try testing.expectEqual(@as(u32, 64), try cli.mux.write_stream(id4, &msg4));
    try cli.mux.finish_stream(id0);
    try cli.mux.finish_stream(id4);

    // Pump client until blocked; should send 32B on id0, 16B on id4 (= 48B conn limit) + blocked.
    var pkt: [256]u8 = undefined;
    var saw_stream_blocked = false;
    var saw_data_blocked = false;
    var saw_streams_blocked = false;
    var round: u32 = 0;
    while (round < 8 and cli.mux.has_pending_frames()) : (round += 1) {
        const em = (try cli.mux.poll_frame(cli.next_pn, &pkt)) orelse break;
        if (em.kind == .stream_data_blocked) saw_stream_blocked = true;
        if (em.kind == .data_blocked) saw_data_blocked = true;
        if (em.kind == .streams_blocked_bidi) saw_streams_blocked = true;
        _ = try srv.deliver_payload(pkt[0..em.bytes_written]);
        cli.mux.on_packet_acked(cli.next_pn);
        cli.next_pn += 1;
    }
    try testing.expect(saw_stream_blocked);
    try testing.expect(saw_data_blocked);
    try testing.expect(saw_streams_blocked);
    try testing.expectEqual(@as(u64, 0), cli.mux.conn_send_window_remaining());

    // Server drains both streams -> auto-generates MAX_DATA and MAX_STREAM_DATA; lose once, retry!
    var got0: [64]u8 = undefined;
    var got4: [64]u8 = undefined;
    var pos0: u32 = 0;
    var pos4: u32 = 0;
    var dropped_credit_once = false;
    var step: u32 = 0;
    while (step < 64) : (step += 1) {
        if (srv.mux.stream_info(id0) catch null) |_| {
            const r0 = try srv.mux.read_stream(id0, got0[pos0..]);
            pos0 += r0.bytes;
        }
        if (srv.mux.stream_info(id4) catch null) |_| {
            const r4 = try srv.mux.read_stream(id4, got4[pos4..]);
            pos4 += r4.bytes;
        }
        const sp = try srv.build_packet(&pkt);
        if (sp.frames > 0) {
            if (!dropped_credit_once) {
                dropped_credit_once = true;
                srv.mux.on_packet_lost(sp.pn); // Force RFC 9000 §13.3 credit retransmission!
            } else {
                _ = try cli.deliver_payload(pkt[0..sp.len]);
                srv.mux.on_packet_acked(sp.pn);
            }
        }
        const cp = try cli.build_packet(&pkt);
        if (cp.frames > 0) {
            _ = try srv.deliver_payload(pkt[0..cp.len]);
            cli.mux.on_packet_acked(cp.pn);
        }
        if (pos0 == 64 and pos4 == 64 and
            (try cli.mux.stream_info(id0)).send_state.? == .data_recvd and
            (try cli.mux.stream_info(id4)).send_state.? == .data_recvd) break;
    }
    try testing.expectEqualSlices(u8, &msg0, &got0);
    try testing.expectEqualSlices(u8, &msg4, &got4);

    // Close server send halves, reap closed streams -> emits MAX_STREAMS -> client opens ID 8!
    try srv.mux.finish_stream(id0);
    try srv.mux.finish_stream(id4);
    const sp_fin = try srv.build_packet(&pkt);
    _ = try cli.deliver_payload(pkt[0..sp_fin.len]);
    srv.mux.on_packet_acked(sp_fin.pn);
    try testing.expectEqual(@as(u32, 2), srv.mux.reap_closed());
    const sp_ms = try srv.build_packet(&pkt);
    _ = try cli.deliver_payload(pkt[0..sp_ms.len]);
    srv.mux.on_packet_acked(sp_ms.pn);
    try testing.expectEqual(@as(u64, 8), try cli.mux.open_stream(.bidi));
}

test "sender varint boundaries (63/64/65), spurious loss, and tiny range-table coalescing" {
    // 1. Exact varint length-field boundary jumps in max_stream_payload_len (stream 0, offset 0).
    // Fixed header = 2B (type + stream_id 0). rem = budget - 2.
    try testing.expectEqual(@as(?u32, 63), max_stream_payload_len(0, 0, 66)); // rem=64 -> 1+63
    try testing.expectEqual(@as(?u32, 63), max_stream_payload_len(0, 0, 67)); // rem=65 -> 1+63
    try testing.expectEqual(@as(?u32, 64), max_stream_payload_len(0, 0, 68)); // rem=66 -> 2+64
    try testing.expectEqual(@as(?u32, 16_383), max_stream_payload_len(0, 0, 16_387));
    try testing.expectEqual(@as(?u32, 16_383), max_stream_payload_len(0, 0, 16_388));
    try testing.expectEqual(@as(?u32, 16_383), max_stream_payload_len(0, 0, 16_389));
    try testing.expectEqual(@as(?u32, 16_384), max_stream_payload_len(0, 0, 16_390));

    // 2. Tiny send_ranges_per_stream=4 (2 acked + 2 retransmit slots) under heavy fragmentation.
    var cli: TestEndpoint(1, 256, 4, 64) = .{};
    var srv: TestEndpoint(1, 256, 32, 64) = .{};
    try cli.init_with(default_cfg(.client, 256, 4, 1024, 256, 1));
    try srv.init_with(default_cfg(.server, 256, 32, 1024, 256, 1));

    const id = try cli.mux.open_stream(.uni);
    var src: [160]u8 = undefined;
    for (&src, 0..) |*b, i| b.* = @intCast((i * 31 + 7) & 0xff);
    try testing.expectEqual(@as(u32, 160), try cli.mux.write_stream(id, &src));
    try cli.mux.finish_stream(id);

    // Emit 8 separate 20-byte packets (pn 1..8) by bounding packet buffer size.
    var pkts: [8][32]u8 = undefined;
    var lens: [8]u32 = undefined;
    var pns: [8]u64 = undefined;
    for (0..8) |i| {
        const built = try cli.build_packet(pkts[i][0..24]);
        try testing.expectEqual(@as(u32, 1), built.frames);
        lens[i] = built.len;
        pns[i] = built.pn;
    }

    // Out-of-order ACKs exceeding 2-slot acked table (pn 2, 4, 6, 8) + losses (pn 1, 3, 5, 7).
    for ([_]usize{ 1, 3, 5, 7 }) |idx| {
        _ = try srv.deliver_payload(pkts[idx][0..lens[idx]]);
        cli.mux.on_packet_acked(pns[idx]);
    }
    for ([_]usize{ 0, 2, 4, 6 }) |idx| cli.mux.on_packet_lost(pns[idx]);

    // Spurious loss: delayed pn 3 arrives anyway and is ACKed!
    _ = try srv.deliver_payload(pkts[2][0..lens[2]]);
    cli.mux.on_packet_acked(pns[2]);

    // Drain all remaining retransmissions (including any coalesced/re-queued overflow ranges).
    var wire_buf: [64]u8 = undefined;
    var guard: u32 = 0;
    while (cli.mux.has_pending_frames() and guard < 64) : (guard += 1) {
        const built = try cli.build_packet(&wire_buf);
        if (built.frames == 0) break;
        _ = try srv.deliver_payload(wire_buf[0..built.len]);
        cli.mux.on_packet_acked(built.pn);
    }
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(id)).send_state.?);

    var dst: [160]u8 = undefined;
    const rr = try srv.mux.read_stream(id, &dst);
    try testing.expectEqual(@as(u32, 160), rr.bytes);
    try testing.expect(rr.fin);
    try testing.expectEqualSlices(u8, &src, &dst);
}
