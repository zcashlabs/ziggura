//! Probe timeout, retransmission and delayed acknowledgement scenarios.
const std = @import("std");
const assert = std.debug.assert;
const mux = @import("root.zig");
const fixtures = @import("testing.zig");
const TestEndpoint = fixtures.TestEndpoint;
const default_cfg = fixtures.default_cfg;
const testing = std.testing;
const SendState = mux.SendState;
const InFlightKind = mux.InFlightKind;
const Error = mux.Error;

test "probe: no-op when new data pending; keeps original tracked across 2-probe PTO" {
    var cli: TestEndpoint(4, 256, 16, 32) = .{};
    try cli.init_with(default_cfg(.client, 256, 16, 1024, 256, 4));
    const s0 = try cli.mux.open_stream(.bidi);
    try testing.expectEqual(@as(u32, 40), try cli.mux.write_stream(s0, &([_]u8{'a'} ** 40)));

    // Calling probe() while unsent data is ready must NOT disturb in-flight or double-queue.
    cli.mux.probe();
    try testing.expectEqual(@as(u32, 0), cli.mux.in_flight_count());
    try testing.expect(cli.mux.has_pending_frames());

    // Emit 20 bytes in pn=1, leaving 20 unsent bytes still pending.
    var pkt: [64]u8 = undefined;
    const p1 = try cli.build_packet(pkt[0..25]);
    try testing.expectEqual(@as(u32, 1), p1.frames);
    try testing.expect(cli.mux.has_pending_frames());
    // Probe #1 while unsent data remains: no-op -> poll emits fresh bytes, NOT a duplicate of pn=1.
    cli.mux.probe();
    const em2 = (try cli.mux.poll_frame(2, &pkt)).?;
    try testing.expect(em2.offset > 0);
    try testing.expect(!cli.mux.has_pending_frames());
    try testing.expectEqual(@as(u32, 2), cli.mux.in_flight_count());

    // Now no new data remains: probe() called twice without poll_frame() is idempotent.
    cli.mux.probe();
    cli.mux.probe();
    try testing.expect(cli.mux.has_pending_frames());
    try testing.expectEqual(@as(u32, 2), cli.mux.in_flight_count());

    // Probe #1 emits oldest outstanding (pn=1, offset=0); original pn=1 remains tracked.
    const pr1 = (try cli.mux.poll_frame(3, &pkt)).?;
    try testing.expectEqual(InFlightKind.stream_data, pr1.kind);
    try testing.expectEqual(@as(u64, 0), pr1.offset);
    try testing.expectEqual(@as(u32, 3), cli.mux.in_flight_count());
    try testing.expect(!cli.mux.has_pending_frames());

    // Probe #2 on same PTO (no data left): picks next unprobed frame (pn=2, offset=em2.offset).
    cli.mux.probe();
    const pr2 = (try cli.mux.poll_frame(4, &pkt)).?;
    try testing.expectEqual(InFlightKind.stream_data, pr2.kind);
    try testing.expectEqual(em2.offset, pr2.offset);
    try testing.expectEqual(em2.data_len, pr2.data_len);
    try testing.expectEqual(@as(u32, 4), cli.mux.in_flight_count());

    // Single outstanding frame probed twice in one PTO: both probes carry real stream data.
    var single: TestEndpoint(2, 128, 16, 16) = .{};
    try single.init_with(default_cfg(.client, 128, 16, 512, 128, 2));
    const sid = try single.mux.open_stream(.uni);
    _ = try single.mux.write_stream(sid, "solo-frame");
    try single.mux.finish_stream(sid);
    const orig = (try single.mux.poll_frame(10, &pkt)).?;
    try testing.expect(orig.fin);
    try testing.expect(!single.mux.has_pending_frames());

    single.mux.probe();
    const copy1 = (try single.mux.poll_frame(11, &pkt)).?;
    try testing.expectEqual(orig.offset, copy1.offset);
    try testing.expectEqual(orig.data_len, copy1.data_len);
    try testing.expect(copy1.fin);

    single.mux.probe();
    const copy2 = (try single.mux.poll_frame(12, &pkt)).?;
    try testing.expectEqual(orig.offset, copy2.offset);
    try testing.expectEqual(orig.data_len, copy2.data_len);
    try testing.expect(copy2.fin);
    try testing.expectEqual(@as(u32, 3), single.mux.in_flight_count());
}

test "probe: delivered but ACK lost stays idempotent with zero spurious retransmit" {
    var cli: TestEndpoint(2, 256, 16, 32) = .{};
    var srv: TestEndpoint(2, 256, 16, 32) = .{};
    try cli.init_with(default_cfg(.client, 256, 16, 1024, 256, 2));
    try srv.init_with(default_cfg(.server, 256, 16, 1024, 256, 2));

    const payload = "delivered-once-ack-dropped-on-return-path";
    const s0 = try cli.mux.open_stream(.bidi);
    try testing.expectEqual(@as(u32, payload.len), try cli.mux.write_stream(s0, payload));
    try cli.mux.finish_stream(s0);

    var wire1: [128]u8 = undefined;
    const p1 = try cli.build_packet(&wire1);
    // Receiver gets pn=1 and consumes it, but the peer's ACK is lost in flight.
    _ = try srv.deliver_payload(wire1[0..p1.len]);
    var rx: [128]u8 = undefined;
    const r1 = try srv.mux.read_stream(s0, &rx);
    try testing.expectEqual(@as(u32, payload.len), r1.bytes);
    try testing.expect(r1.fin);
    try testing.expectEqualStrings(payload, rx[0..r1.bytes]);

    // PTO fires on sender: probes oldest outstanding frame under pn=2; pn=1 stays tracked.
    cli.mux.probe();
    var wire2: [128]u8 = undefined;
    const p2 = try cli.build_packet(&wire2);
    try testing.expectEqual(@as(u32, 2), cli.mux.in_flight_count());
    // Duplicate delivery at receiver is idempotent; no extra bytes produced.
    _ = try srv.deliver_payload(wire2[0..p2.len]);
    const r2 = try srv.mux.read_stream(s0, &rx);
    try testing.expectEqual(@as(u32, 0), r2.bytes);
    try testing.expect(r2.fin);

    // Case A: ACK arrives for probe pn=2 while original pn=1 is declared lost.
    cli.mux.on_packet_acked(p2.pn);
    cli.mux.on_packet_lost(p1.pn);
    try testing.expectEqual(@as(u32, 0), cli.mux.in_flight_count());
    try testing.expect(!cli.mux.has_pending_frames());
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s0)).send_state.?);

    // Case B: ACK arrives covering BOTH pn=1 and pn=2 on a second stream.
    const s4 = try cli.mux.open_stream(.bidi);
    _ = try cli.mux.write_stream(s4, "ack-both-copies");
    try cli.mux.finish_stream(s4);
    const b1 = try cli.build_packet(&wire1);
    _ = try srv.deliver_payload(wire1[0..b1.len]);
    cli.mux.probe();
    const b2 = try cli.build_packet(&wire2);
    _ = try srv.deliver_payload(wire2[0..b2.len]);
    cli.mux.on_packet_acked(b1.pn);
    cli.mux.on_packet_acked(b2.pn);
    try testing.expectEqual(@as(u32, 0), cli.mux.in_flight_count());
    try testing.expect(!cli.mux.has_pending_frames());
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s4)).send_state.?);
}

test "probe: original arrives after probe and late ACK retires both before or after poll" {
    var cli: TestEndpoint(4, 256, 16, 32) = .{};
    var srv: TestEndpoint(4, 256, 16, 32) = .{};
    try cli.init_with(default_cfg(.client, 256, 16, 1024, 256, 4));
    try srv.init_with(default_cfg(.server, 256, 16, 1024, 256, 4));

    // Subcase 1: original arrives AFTER probe was transmitted, and probe is later declared lost.
    const s0 = try cli.mux.open_stream(.uni);
    const msg = "delayed-original-beats-lost-probe";
    _ = try cli.mux.write_stream(s0, msg);
    try cli.mux.finish_stream(s0);

    var w_orig: [128]u8 = undefined;
    var w_probe: [128]u8 = undefined;
    const p_orig = try cli.build_packet(&w_orig);
    cli.mux.probe();
    const p_probe = try cli.build_packet(&w_probe);
    try testing.expectEqual(@as(u32, 2), cli.mux.in_flight_count());

    // Original arrives late and is ACKed; probe is lost. Must NOT trigger spurious retransmit.
    _ = try srv.deliver_payload(w_orig[0..p_orig.len]);
    cli.mux.on_packet_acked(p_orig.pn);
    cli.mux.on_packet_lost(p_probe.pn);
    try testing.expectEqual(@as(u32, 0), cli.mux.in_flight_count());
    try testing.expect(!cli.mux.has_pending_frames());
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s0)).send_state.?);
    var out: [64]u8 = undefined;
    const rr = try srv.mux.read_stream(s0, &out);
    try testing.expect(rr.fin);
    try testing.expectEqualStrings(msg, out[0..rr.bytes]);

    // Subcase 2: late ACK arrives AFTER probe() queued retransmit but BEFORE poll_frame() runs.
    const s2 = try cli.mux.open_stream(.uni);
    _ = try cli.mux.write_stream(s2, "acked-before-probe-emitted");
    try cli.mux.finish_stream(s2);
    const p2 = try cli.build_packet(&w_orig);
    cli.mux.probe();
    try testing.expect(cli.mux.has_pending_frames());
    cli.mux.on_packet_acked(p2.pn);
    try testing.expect(!cli.mux.has_pending_frames());
    try testing.expectEqual(@as(u32, 0), cli.mux.in_flight_count());
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s2)).send_state.?);
}

test "probe: multiple outstanding ranges, out-of-order ACK, standalone FIN, and reset supersede" {
    var cli: TestEndpoint(4, 256, 16, 64) = .{};
    try cli.init_with(default_cfg(.client, 256, 16, 1024, 256, 4));
    var pkt: [128]u8 = undefined;

    // 1. Emit 3 ranges across stream 0; ACK middle range out of order.
    const s0 = try cli.mux.open_stream(.bidi);
    var data: [90]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @intCast(i);
    _ = try cli.mux.write_stream(s0, &data);
    try cli.mux.finish_stream(s0);

    const e1 = (try cli.mux.poll_frame(10, pkt[0..35])).?;
    const e2 = (try cli.mux.poll_frame(11, pkt[0..35])).?;
    const e3 = (try cli.mux.poll_frame(12, &pkt)).?;
    try testing.expectEqual(@as(u64, 0), e1.offset);
    try testing.expectEqual(@as(u64, e1.data_len), e2.offset);
    try testing.expectEqual(@as(u64, e1.data_len + e2.data_len), e3.offset);
    try testing.expect(e3.fin);

    // Out-of-order ACK for middle range pn=11.
    cli.mux.on_packet_acked(11);
    try testing.expect(!cli.mux.has_pending_frames());

    // 2-probe PTO: probe #1 must pick oldest unacked (pn=10), probe #2 must pick pn=12 (with FIN).
    cli.mux.probe();
    const pr1 = (try cli.mux.poll_frame(13, &pkt)).?;
    try testing.expectEqual(e1.offset, pr1.offset);
    try testing.expectEqual(e1.data_len, pr1.data_len);
    try testing.expect(!pr1.fin);

    cli.mux.probe();
    const pr2 = (try cli.mux.poll_frame(14, &pkt)).?;
    try testing.expectEqual(e3.offset, pr2.offset);
    try testing.expectEqual(e3.data_len, pr2.data_len);
    try testing.expect(pr2.fin);

    // ACK probe #1 and original #3; lose original #1 and probe #2 -> cleanly retired!
    cli.mux.on_packet_acked(13);
    cli.mux.on_packet_acked(12);
    cli.mux.on_packet_lost(10);
    cli.mux.on_packet_lost(14);
    try testing.expectEqual(@as(u32, 0), cli.mux.in_flight_count());
    try testing.expect(!cli.mux.has_pending_frames());
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s0)).send_state.?);

    // 2. Standalone 0-byte FIN as sole outstanding frame.
    const s4 = try cli.mux.open_stream(.bidi);
    _ = try cli.mux.write_stream(s4, "abc");
    _ = (try cli.mux.poll_frame(20, &pkt)).?;
    cli.mux.on_packet_acked(20);
    try cli.mux.finish_stream(s4);
    const fin_orig = (try cli.mux.poll_frame(21, &pkt)).?;
    try testing.expectEqual(@as(u32, 0), fin_orig.data_len);
    try testing.expect(fin_orig.fin);

    cli.mux.probe();
    const fin_probe = (try cli.mux.poll_frame(22, &pkt)).?;
    try testing.expectEqual(@as(u64, 3), fin_probe.offset);
    try testing.expectEqual(@as(u32, 0), fin_probe.data_len);
    try testing.expect(fin_probe.fin);
    cli.mux.on_packet_acked(22);
    cli.mux.on_packet_lost(21);
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s4)).send_state.?);

    // 3. RESET_STREAM supersedes older in-flight STREAM data: probe() must skip obsolete STREAM.
    const s8 = try cli.mux.open_stream(.bidi);
    _ = try cli.mux.write_stream(s8, "aborted-payload");
    _ = (try cli.mux.poll_frame(30, &pkt)).?;
    try cli.mux.reset_stream(s8, 77);
    const rst_orig = (try cli.mux.poll_frame(31, &pkt)).?;
    try testing.expectEqual(InFlightKind.reset_stream, rst_orig.kind);

    cli.mux.probe();
    const rst_probe = (try cli.mux.poll_frame(32, &pkt)).?;
    try testing.expectEqual(InFlightKind.reset_stream, rst_probe.kind);
    try testing.expectEqual(s8, rst_probe.stream_id);
    cli.mux.on_packet_acked(32);
    cli.mux.on_packet_lost(30);
    cli.mux.on_packet_lost(31);
    try testing.expectEqual(SendState.reset_recvd, (try cli.mux.stream_info(s8)).send_state.?);
    try testing.expect(!cli.mux.has_pending_frames());
}

test "probe: both copies lost (sequential, range-lost, and partial-overlap probe)" {
    var cli: TestEndpoint(4, 256, 16, 64) = .{};
    try cli.init_with(default_cfg(.client, 256, 16, 1024, 256, 4));
    var pkt: [128]u8 = undefined;

    // 1. Sequential loss: losing pn=1 while probe pn=2 is in flight must NOT spuriously requeue;
    //    losing pn=2 too MUST immediately requeue the exact range + FIN.
    const s0 = try cli.mux.open_stream(.uni);
    const data = "both-copies-dropped-must-recover-cleanly";
    _ = try cli.mux.write_stream(s0, data);
    try cli.mux.finish_stream(s0);
    const orig = (try cli.mux.poll_frame(1, &pkt)).?;
    cli.mux.probe();
    const pr = (try cli.mux.poll_frame(2, &pkt)).?;
    try testing.expectEqual(orig.data_len, pr.data_len);
    try testing.expect(pr.fin);

    cli.mux.on_packet_lost(1);
    try testing.expect(!cli.mux.has_pending_frames()); // pn=2 still covers full range + FIN!
    cli.mux.on_packet_lost(2);
    try testing.expect(cli.mux.has_pending_frames()); // Both copies lost -> must recover!
    const rec = (try cli.mux.poll_frame(3, &pkt)).?;
    try testing.expectEqual(@as(u64, 0), rec.offset);
    try testing.expectEqual(@as(u32, data.len), rec.data_len);
    try testing.expect(rec.fin);
    cli.mux.on_packet_acked(3);
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s0)).send_state.?);

    // 2. Range loss: on_packet_range_lost covering BOTH original and probe in one call.
    const s2 = try cli.mux.open_stream(.uni);
    _ = try cli.mux.write_stream(s2, "range-loss-both");
    try cli.mux.finish_stream(s2);
    _ = (try cli.mux.poll_frame(10, &pkt)).?;
    cli.mux.probe();
    _ = (try cli.mux.poll_frame(11, &pkt)).?;
    cli.mux.on_packet_range_lost(10, 11);
    try testing.expect(cli.mux.has_pending_frames());
    const rec2 = (try cli.mux.poll_frame(12, &pkt)).?;
    try testing.expectEqual(@as(u64, 0), rec2.offset);
    try testing.expectEqual(@as(u32, 15), rec2.data_len);
    try testing.expect(rec2.fin);
    cli.mux.on_packet_acked(12);
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s2)).send_state.?);

    // 3. Partial-overlap probe: pn=20 sent [0..50)+FIN; tiny-MTU probe pn=21 sent only prefix;
    //    pn=22 sent suffix+FIN. Losing pn=20 while pn=21+pn=22 are in flight does NOT requeue;
    //    then losing pn=21 requeues ONLY the prefix (without FIN).
    const s6 = try cli.mux.open_stream(.uni);
    const d50 = [_]u8{'q'} ** 50;
    _ = try cli.mux.write_stream(s6, &d50);
    try cli.mux.finish_stream(s6);
    _ = (try cli.mux.poll_frame(20, &pkt)).?;
    cli.mux.probe();
    const part1 = (try cli.mux.poll_frame(21, pkt[0..25])).?;
    try testing.expect(part1.data_len > 0 and part1.data_len < 50);
    try testing.expect(!part1.fin);
    const part2 = (try cli.mux.poll_frame(22, &pkt)).?;
    try testing.expectEqual(@as(u64, part1.data_len), part2.offset);
    try testing.expectEqual(@as(u32, 50 - part1.data_len), part2.data_len);
    try testing.expect(part2.fin);

    cli.mux.on_packet_lost(20);
    try testing.expect(!cli.mux.has_pending_frames());
    cli.mux.on_packet_lost(21);
    try testing.expect(cli.mux.has_pending_frames());
    const only_prefix = (try cli.mux.poll_frame(23, &pkt)).?;
    try testing.expectEqual(@as(u64, 0), only_prefix.offset);
    try testing.expectEqual(part1.data_len, only_prefix.data_len);
    try testing.expect(!only_prefix.fin);
    cli.mux.on_packet_acked(22);
    cli.mux.on_packet_acked(23);
    try testing.expectEqual(SendState.data_recvd, (try cli.mux.stream_info(s6)).send_state.?);
}

test "probe: control frames (STOP_SENDING, MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS)" {
    var cli: TestEndpoint(4, 256, 16, 64) = .{};
    var srv: TestEndpoint(4, 256, 16, 64) = .{};
    try cli.init_with(default_cfg(.client, 256, 16, 512, 128, 4));
    try srv.init_with(default_cfg(.server, 256, 16, 512, 128, 4));
    var pkt: [128]u8 = undefined;

    // 1. MAX_DATA: superseded old value skipped; probe emits latest; late ACK prevents retransmit;
    //    double loss re-queues cleanly.
    try srv.mux.grant_connection_data(700);
    const md_old = (try srv.mux.poll_frame(1, &pkt)).?;
    try testing.expectEqual(InFlightKind.max_data, md_old.kind);
    try srv.mux.grant_connection_data(900);
    const md_new = (try srv.mux.poll_frame(2, &pkt)).?;
    try testing.expectEqual(@as(u64, 900), md_new.offset);
    try testing.expect(!srv.mux.has_pending_frames());

    srv.mux.probe();
    const md_pr = (try srv.mux.poll_frame(3, &pkt)).?;
    try testing.expectEqual(InFlightKind.max_data, md_pr.kind);
    try testing.expectEqual(@as(u64, 900), md_pr.offset);
    // Losing pn=2 while probe pn=3 is in flight must NOT requeue; losing pn=3 too MUST requeue!
    srv.mux.on_packet_lost(1);
    srv.mux.on_packet_lost(2);
    try testing.expect(!srv.mux.has_pending_frames());
    srv.mux.on_packet_lost(3);
    try testing.expect(srv.mux.has_pending_frames());
    const md_rec = (try srv.mux.poll_frame(4, &pkt)).?;
    try testing.expectEqual(@as(u64, 900), md_rec.offset);
    // Probe again -> ACK probe pn=5, then lose pn=4 -> NO spurious retransmit!
    srv.mux.probe();
    const md_pr2 = (try srv.mux.poll_frame(5, &pkt)).?;
    try testing.expectEqual(@as(u64, 900), md_pr2.offset);
    srv.mux.on_packet_acked(5);
    srv.mux.on_packet_lost(4);
    try testing.expect(!srv.mux.has_pending_frames());
    try testing.expectEqual(@as(u32, 0), srv.mux.in_flight_count());

    // 2. MAX_STREAMS (bidi & uni): probe, late ACK, double loss.
    try srv.mux.grant_streams(.bidi, 6);
    const msb1 = (try srv.mux.poll_frame(10, &pkt)).?;
    try testing.expectEqual(InFlightKind.max_streams_bidi, msb1.kind);
    srv.mux.probe();
    const msb2 = (try srv.mux.poll_frame(11, &pkt)).?;
    try testing.expectEqual(InFlightKind.max_streams_bidi, msb2.kind);
    try testing.expectEqual(@as(u64, 6), msb2.offset);
    srv.mux.on_packet_acked(10); // Original arrives after probe!
    srv.mux.on_packet_lost(11);
    try testing.expect(!srv.mux.has_pending_frames());

    try srv.mux.grant_streams(.uni, 5);
    _ = (try srv.mux.poll_frame(12, &pkt)).?;
    srv.mux.probe();
    _ = (try srv.mux.poll_frame(13, &pkt)).?;
    srv.mux.on_packet_range_lost(12, 13);
    const msu_rec = (try srv.mux.poll_frame(14, &pkt)).?;
    try testing.expectEqual(InFlightKind.max_streams_uni, msu_rec.kind);
    try testing.expectEqual(@as(u64, 5), msu_rec.offset);
    srv.mux.on_packet_acked(14);

    // 3. MAX_STREAM_DATA + STOP_SENDING on an active peer stream.
    const s0 = try cli.mux.open_stream(.bidi);
    _ = try cli.mux.write_stream(s0, "open-stream");
    const cp = try cli.build_packet(&pkt);
    _ = try srv.deliver_payload(pkt[0..cp.len]);
    cli.mux.on_packet_acked(cp.pn);

    try srv.mux.grant_stream_data(s0, 256);
    const msd1 = (try srv.mux.poll_frame(20, &pkt)).?;
    try testing.expectEqual(InFlightKind.max_stream_data, msd1.kind);
    srv.mux.probe();
    const msd2 = (try srv.mux.poll_frame(21, &pkt)).?;
    try testing.expectEqual(InFlightKind.max_stream_data, msd2.kind);
    try testing.expectEqual(@as(u64, 256), msd2.offset);
    srv.mux.on_packet_acked(21);
    srv.mux.on_packet_lost(20);
    try testing.expect(!srv.mux.has_pending_frames());

    try srv.mux.stop_sending(s0, 321);
    const ss1 = (try srv.mux.poll_frame(22, &pkt)).?;
    try testing.expectEqual(InFlightKind.stop_sending, ss1.kind);
    srv.mux.probe();
    const ss2 = (try srv.mux.poll_frame(23, &pkt)).?;
    try testing.expectEqual(InFlightKind.stop_sending, ss2.kind);
    srv.mux.on_packet_lost(22);
    try testing.expect(!srv.mux.has_pending_frames());
    srv.mux.on_packet_lost(23);
    try testing.expect(srv.mux.has_pending_frames());
    const ss3 = (try srv.mux.poll_frame(24, &pkt)).?;
    try testing.expectEqual(InFlightKind.stop_sending, ss3.kind);
    srv.mux.on_packet_acked(24);
    try testing.expectEqual(@as(u32, 0), srv.mux.in_flight_count());
}

const PtoSimNet = struct {
    const cap = 64;
    const Slot = struct {
        active: bool = false,
        from_client: bool = true,
        pn: u64 = 0,
        len: u32 = 0,
        data: [192]u8 = undefined,
        delivered_ack_lost: bool = false,
        delay: u8 = 0,
    };
    slots: [cap]Slot = [_]Slot{.{}} ** cap,
    count: u32 = 0,
    probes: u32 = 0,
    ack_lost: u32 = 0,
    double_lost: u32 = 0,
    late_orig_acks: u32 = 0,

    fn push(self: *PtoSimNet, from_client: bool, pn: u64, bytes: []const u8, delay: u8) bool {
        assert(bytes.len <= 192);
        assert(self.count <= cap);
        if (self.count == cap) return false;
        for (&self.slots) |*s| {
            if (!s.active) {
                s.* = .{
                    .active = true,
                    .from_client = from_client,
                    .pn = pn,
                    .len = @intCast(bytes.len),
                    .delay = delay,
                };
                @memcpy(s.data[0..bytes.len], bytes);
                self.count += 1;
                return true;
            }
        }
        unreachable;
    }

    fn step(self: *PtoSimNet, rng: std.Random, cli: anytype, srv: anytype) Error!void {
        assert(self.count <= cap);
        if (self.count == 0) return;
        const pick = rng.uintLessThan(u32, self.count);
        var seen: u32 = 0;
        for (&self.slots) |*s| {
            if (!s.active) continue;
            if (seen == pick) {
                if (s.delay > 0) {
                    s.delay -= 1;
                    return;
                }
                const src = if (s.from_client) cli else srv;
                const dst = if (s.from_client) srv else cli;
                const roll = rng.uintLessThan(u8, 100);
                if (roll < 22) {
                    // Drop packet completely.
                    src.mux.on_packet_lost(s.pn);
                    self.double_lost += 1;
                    s.active = false;
                    self.count -= 1;
                } else if (roll < 38 and !s.delivered_ack_lost) {
                    // Deliver to receiver, but lose ACK (leave tracked for PTO!).
                    _ = try dst.deliver_payload(s.data[0..s.len]);
                    s.delivered_ack_lost = true;
                    s.delay = 4;
                    self.ack_lost += 1;
                } else {
                    if (!s.delivered_ack_lost) _ = try dst.deliver_payload(s.data[0..s.len]);
                    if (s.delivered_ack_lost) self.late_orig_acks += 1;
                    src.mux.on_packet_acked(s.pn);
                    s.active = false;
                    self.count -= 1;
                }
                return;
            }
            seen += 1;
        }
        assert(self.count <= cap);
    }
};

fn emit_pto_pair(ep: anytype, from_client: bool, net: *PtoSimNet, rng: std.Random) Error!void {
    assert(net.count <= PtoSimNet.cap);
    var pkt: [192]u8 = undefined;
    var k: u32 = 0;
    while (k < 2 and net.count < PtoSimNet.cap - 4) : (k += 1) {
        if (!ep.mux.has_pending_frames()) ep.mux.probe();
        if (!ep.mux.has_pending_frames()) break;
        const b = try ep.build_packet(pkt[0..140]);
        if (b.frames > 0) {
            const delay: u8 = if (rng.uintLessThan(u8, 4) == 0) 3 else 0;
            if (net.push(from_client, b.pn, pkt[0..b.len], delay)) net.probes += 1;
        }
    }
    assert(k <= 2);
}

fn run_pto_chaos_seed(seed: u64) Error!void {
    assert(seed != 0);
    var prng = std.Random.DefaultPrng.init(seed);
    const rng = prng.random();

    var cli: TestEndpoint(6, 128, 16, 128) = .{};
    var srv: TestEndpoint(6, 128, 16, 128) = .{};
    try cli.init_with(default_cfg(.client, 128, 16, 192, 96, 3));
    try srv.init_with(default_cfg(.server, 128, 16, 192, 96, 3));

    var specs = try fixtures.init_chaos_specs(&cli.mux, &srv.mux, rng);
    var net: PtoSimNet = .{};
    var pkt: [192]u8 = undefined;
    var tick: u32 = 0;
    while (tick < 6_000) : (tick += 1) {
        for (&specs) |*sp| {
            const tx_m = if (sp.from_client) &cli.mux else &srv.mux;
            const rx_m = if (sp.from_client) &srv.mux else &cli.mux;
            try fixtures.pump_half_write(sp, tx_m, rng);
            try fixtures.pump_half_read(sp, rx_m, rng);
        }
        if (net.count < 52 and cli.mux.has_pending_frames()) {
            const b = try cli.build_packet(pkt[0..120]);
            const d: u8 = if (rng.uintLessThan(u8, 5) == 0) 4 else 0;
            if (b.frames > 0) _ = net.push(true, b.pn, pkt[0..b.len], d);
        }
        if (net.count < 52 and srv.mux.has_pending_frames()) {
            const b = try srv.build_packet(pkt[0..120]);
            const d: u8 = if (rng.uintLessThan(u8, 5) == 0) 4 else 0;
            if (b.frames > 0) _ = net.push(false, b.pn, pkt[0..b.len], d);
        }
        // Trigger 2-probe PTO whenever an endpoint has unacked flight and no pending data.
        if (tick % 9 == 0 and cli.mux.in_flight_count() > 0) {
            try emit_pto_pair(&cli, true, &net, rng);
        }
        if (tick % 11 == 0 and srv.mux.in_flight_count() > 0) {
            try emit_pto_pair(&srv, false, &net, rng);
        }
        try net.step(rng, &cli, &srv);
        _ = cli.mux.reap_closed();
        _ = srv.mux.reap_closed();
        var done = true;
        for (&specs) |*sp| {
            if (!sp.is_done()) done = false;
        }
        if (done and net.count == 0 and !cli.mux.has_pending_frames() and
            !srv.mux.has_pending_frames()) break;
    }
    assert(net.probes > 0 and net.ack_lost > 0 and net.double_lost > 0 and net.late_orig_acks > 0);
    for (&specs) |*sp| {
        assert(sp.is_done());
        if (sp.reset_at == null and sp.stop_at == null) {
            assert(std.mem.eql(u8, sp.src[0..sp.payload_len], sp.dst[0..sp.payload_len]));
        }
    }
    assert(cli.mux.in_flight_count() == 0 and srv.mux.in_flight_count() == 0);
}

test "probe: deterministic seeded PTO chaos model across 6 seeds (ACK loss, reorder, double loss)" {
    var s: u64 = 0x5054_4f01;
    while (s <= 0x5054_4f06) : (s += 1) {
        try run_pto_chaos_seed(s);
    }
}

test "probe: runtime fixtures/nu7.zref real Mainnet txs recovered via PTO probes under tail loss" {
    const reference = @import("../../testing/root.zig").reference;
    const block = @import("../../consensus/root.zig").block;
    const tx_mod = @import("../../chain/root.zig").transaction;
    const digest = @import("../../chain/root.zig").digest;
    const codec = @import("../../common/root.zig").codec;

    const zref = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size + 1,
    );
    defer testing.allocator.free(zref);

    var ref_reader = try reference.Reader.init(zref);
    var tx_raw: [2][4096]u8 = undefined;
    var tx_len: [2]u32 = @splat(0);
    var tx_ids: [2]digest.Ids = undefined;
    var got: u32 = 0;
    var blk_i: u32 = 0;
    while (blk_i < reference.count and got < 2) : (blk_i += 1) {
        const rec = try ref_reader.next();
        if (rec.height <= reference.activation) continue;
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tr = try codec.Reader.init(parsed.transactions);
        var ti: u32 = 0;
        while (ti < parsed.count and got < 2) : (ti += 1) {
            const t = try tx_mod.Tx.read(&tr);
            if (t.raw.len >= 200 and t.raw.len <= 4096) {
                @memcpy(tx_raw[got][0..t.raw.len], t.raw);
                tx_len[got] = @intCast(t.raw.len);
                tx_ids[got] = digest.ids(&t);
                got += 1;
            }
        }
    }
    try testing.expectEqual(@as(u32, 2), got);

    const Ep = TestEndpoint(2, 4096, 32, 128);
    var cli = try testing.allocator.create(Ep);
    defer testing.allocator.destroy(cli);
    var srv = try testing.allocator.create(Ep);
    defer testing.allocator.destroy(srv);
    cli.* = .{};
    srv.* = .{};
    try cli.init_with(default_cfg(.client, 4096, 32, 8192, 4096, 2));
    try srv.init_with(default_cfg(.server, 4096, 32, 8192, 4096, 2));

    const s0 = try cli.mux.open_stream(.bidi);
    const s4 = try cli.mux.open_stream(.bidi);
    try testing.expectEqual(tx_len[0], try cli.mux.write_stream(s0, tx_raw[0][0..tx_len[0]]));
    try cli.mux.finish_stream(s0);
    try testing.expectEqual(tx_len[1], try cli.mux.write_stream(s4, tx_raw[1][0..tx_len[1]]));
    try cli.mux.finish_stream(s4);

    // Deliver all packets except silently drop the final 2 tail packets (no loss declared yet!).
    var tail_pns: [2]u64 = .{ 0, 0 };
    var tail_cnt: u32 = 0;
    var pkt: [192]u8 = undefined;
    var queued: [96][192]u8 = undefined;
    var q_len: [96]u32 = @splat(0);
    var q_pn: [96]u64 = @splat(0);
    var q_n: u32 = 0;
    while (cli.mux.has_pending_frames()) {
        const b = try cli.build_packet(&pkt);
        assert(q_n < queued.len);
        @memcpy(queued[q_n][0..b.len], pkt[0..b.len]);
        q_len[q_n] = b.len;
        q_pn[q_n] = b.pn;
        q_n += 1;
    }
    try testing.expect(q_n >= 4);
    for (0..q_n - 2) |idx| {
        _ = try srv.deliver_payload(queued[idx][0..q_len[idx]]);
        cli.mux.on_packet_acked(q_pn[idx]);
    }
    tail_pns[0] = q_pn[q_n - 2];
    tail_pns[1] = q_pn[q_n - 1];
    tail_cnt = 2;
    try testing.expectEqual(@as(u32, 2), tail_cnt);
    try testing.expect(!cli.mux.has_pending_frames());
    try testing.expect(cli.mux.in_flight_count() >= 2);

    // Fire 2-probe PTO: probe #1 and probe #2 recover BOTH silent tail losses!
    for (0..2) |_| {
        cli.mux.probe();
        try testing.expect(cli.mux.has_pending_frames());
        const pr = try cli.build_packet(&pkt);
        _ = try srv.deliver_payload(pkt[0..pr.len]);
        cli.mux.on_packet_acked(pr.pn);
    }
    cli.mux.on_packet_lost(tail_pns[0]);
    cli.mux.on_packet_lost(tail_pns[1]);
    try testing.expectEqual(@as(u32, 0), cli.mux.in_flight_count());
    try testing.expect(!cli.mux.has_pending_frames());

    var rx: [4096]u8 = undefined;
    const sids = [_]u64{ s0, s4 };
    for (0..2) |k| {
        const rr = try srv.mux.read_stream(sids[k], &rx);
        try testing.expect(rr.fin);
        try testing.expectEqual(tx_len[k], rr.bytes);
        var tr = try codec.Reader.init(rx[0..rr.bytes]);
        const decoded = try tx_mod.Tx.read(&tr);
        try testing.expectEqual(@as(u32, 0), tr.left());
        try testing.expectEqual(tx_ids[k], digest.ids(&decoded));
    }
}
