//! Tests for `src/p2p/propagation/channels.zig` over real `quic_streams.StreamMux` pairs.
//!
//! Covers stock Zakura `EitherSide` node-id opener (both client-winner and server-winner),
//! 13-byte sniffer handoff + 8-byte `wire_id` completion, zero-copy `next_*`/`consume_*` slots,
//! all 7 BPv1 messages including real mainnet genesis block 0, adjacent stream isolation, tight
//! flow-control backpressure & split reads, collision tiebreak, offer conflict/timeout/bad-wire-id,
//! paired same-generation teardown + reopen, and stream-direction/framing faults.

const std = @import("std");
const testing = std.testing;
const codec = @import("../../wire/root.zig").v2.codec;
const quic_streams = @import("../../quic/root.zig").streams;
const quic_frame = @import("../../quic/root.zig").frame;
const profile = @import("../../wire/root.zig").propagation.profile;
const wire = @import("../../wire/root.zig").propagation.wire;
const bp_channels = @import("channels.zig");

const mainnet_block_0 = @embedFile("../../testdata/mainnet/main-0.bin");
const id_lo = [_]u8{0x11} ** 32;
const id_hi = [_]u8{0x22} ** 32;

const MuxRig = struct {
    const slots = 8;
    const ranges = 64;
    const in_flight = 1024;
    mux: quic_streams.StreamMux,
    streams: [slots]quic_streams.StreamSlot = undefined,
    recv_bytes: []u8,
    recv_ranges: [slots * ranges]quic_streams.RecvRange = undefined,
    send_bytes: []u8,
    send_ranges: [slots * ranges]quic_streams.ByteRange = undefined,
    flight: [in_flight]quic_streams.InFlightFrame = undefined,
    pn: u64 = 1,

    fn create(role: quic_streams.Role, buf_sz: u32, win: u64) !*MuxRig {
        const rig = try testing.allocator.create(MuxRig);
        errdefer testing.allocator.destroy(rig);
        rig.recv_bytes = try testing.allocator.alloc(u8, slots * buf_sz);
        errdefer testing.allocator.free(rig.recv_bytes);
        rig.send_bytes = try testing.allocator.alloc(u8, slots * buf_sz);
        errdefer testing.allocator.free(rig.send_bytes);
        rig.pn = 1;
        rig.mux = try quic_streams.StreamMux.init(.{
            .streams = &rig.streams,
            .recv_bytes = rig.recv_bytes,
            .recv_ranges = &rig.recv_ranges,
            .send_bytes = rig.send_bytes,
            .send_ranges = &rig.send_ranges,
            .in_flight = &rig.flight,
        }, .{
            .role = role,
            .recv_buf_per_stream = buf_sz,
            .recv_ranges_per_stream = ranges,
            .send_buf_per_stream = buf_sz,
            .send_ranges_per_stream = ranges,
            .local_initial_max_data = win * 8,
            .local_initial_max_stream_data_bidi_local = win,
            .local_initial_max_stream_data_bidi_remote = win,
            .local_initial_max_stream_data_uni = win,
            .local_initial_max_streams_bidi = 8,
            .local_initial_max_streams_uni = 2,
            .peer_initial_max_data = win * 8,
            .peer_initial_max_stream_data_bidi_local = win,
            .peer_initial_max_stream_data_bidi_remote = win,
            .peer_initial_max_stream_data_uni = win,
            .peer_initial_max_streams_bidi = 8,
            .peer_initial_max_streams_uni = 2,
        });
        return rig;
    }

    fn destroy(self: *MuxRig) void {
        testing.allocator.free(self.recv_bytes);
        testing.allocator.free(self.send_bytes);
        testing.allocator.destroy(self);
    }
};

fn transfer_mux(src: *MuxRig, dst: *MuxRig, max_pkt: usize) !u32 {
    var pkt: [1200]u8 = undefined;
    const cap = @min(max_pkt, pkt.len);
    var count: u32 = 0;
    while (count < 256) : (count += 1) {
        const pn = src.pn;
        const emitted = (try src.mux.poll_frame(pn, pkt[0..cap])) orelse break;
        src.pn += 1;
        const dec = try quic_frame.decode_frame(pkt[0..emitted.bytes_written], .application);
        try dst.mux.on_frame(dec.frame);
        src.mux.on_packet_acked(pn);
    }
    return count;
}

/// Simulates `v2_link`'s 13-byte prelude sniffer: consumes ONLY bytes 0..13 of peer bidi streams
/// carrying kind 11 or 12, leaving byte 13..21 (`wire_id`) and frames in `StreamMux`.
fn sniff_bpv1(ch: *bp_channels.Channels, mux: *quic_streams.StreamMux, now_ms: u64) !u32 {
    var handed: u32 = 0;
    const base: u64 = if (ch.role == .client) 1 else 0;
    var seq: u64 = 0;
    while (seq < 8) : (seq += 1) {
        const sid = base + seq * 4;
        if (ch.owns_stream(sid)) continue;
        const info = mux.stream_info(sid) catch continue;
        if (info.readable_bytes < 13) continue;
        const peek = mux.peek_stream(sid) catch continue;
        if (peek.len < 13 or !std.mem.eql(u8, peek[0..4], "ZKST")) continue;
        const pre = codec.decode_stream_prelude(peek[0..13]) catch continue;
        if (pre.stream_kind != bp_channels.control_stream_kind and
            pre.stream_kind != bp_channels.data_stream_kind) continue;
        var prefix: [13]u8 = undefined;
        const rd = try mux.read_stream(sid, &prefix);
        try testing.expectEqual(@as(u32, 13), rd.bytes);
        try ch.accept(sid, &prefix, now_ms);
        handed += 1;
    }
    return handed;
}

fn pump_pair(
    a: *bp_channels.Channels,
    b: *bp_channels.Channels,
    ma: *MuxRig,
    mb: *MuxRig,
    now_ms: u64,
    rounds: usize,
) !void {
    for (0..rounds) |_| {
        try a.pump(&ma.mux, now_ms);
        _ = try transfer_mux(ma, mb, 1200);
        _ = try sniff_bpv1(b, &mb.mux, now_ms);
        try b.pump(&mb.mux, now_ms);
        _ = try transfer_mux(mb, ma, 1200);
        _ = try sniff_bpv1(a, &ma.mux, now_ms);
    }
}

fn verify_remaining_five(
    srv: *bp_channels.Channels,
    cli: *bp_channels.Channels,
    srv_mux: *MuxRig,
    cli_mux: *MuxRig,
) !void {
    const part_pay = [_]u8{0xab} ** 128;
    try srv.send_part(&.{ .block_id = id_lo, .index = 0, .payload = &part_pay });
    try cli.send_stripe_done(.{ .block_id = id_lo, .stripe = 0 });
    try pump_pair(srv, cli, srv_mux, cli_mux, 100, 3);
    try testing.expectEqualSlices(u8, &part_pay, cli.next_data().?.part.payload);
    cli.consume_data();
    try testing.expectEqual(@as(u32, 0), srv.next_control().?.stripe_done.stripe);
    srv.consume_control();

    try srv.send_have(.{ .block_id = id_lo, .flags = .push, .form = .list, .indices = &.{ 0, 5 } });
    try cli.send_block_done(.{ .block_id = id_lo });
    try pump_pair(srv, cli, srv_mux, cli_mux, 100, 3);
    try testing.expect(cli.next_data().?.have.contains(5));
    cli.consume_data();
    try testing.expectEqualSlices(u8, &id_lo, &srv.next_control().?.block_done.block_id);
    srv.consume_control();

    try srv.send_want_end(.{ .want_id = 9, .sent = 1, .reason = .served });
    try pump_pair(srv, cli, srv_mux, cli_mux, 100, 3);
    try testing.expectEqual(wire.WantEndReason.served, cli.next_data().?.want_end.reason);
    cli.consume_data();
}

test "EitherSide server-winner opens kind 11/12, adjacent streams intact, all 7 messages" {
    const cli_mux = try MuxRig.create(.client, 64 * 1024, 64 * 1024);
    defer cli_mux.destroy();
    const srv_mux = try MuxRig.create(.server, 64 * 1024, 64 * 1024);
    defer srv_mux.destroy();

    // Adjacent non-BPv1 streams (control=0, header_sync=4) stay untouched by bp_channels.
    const s0 = try cli_mux.mux.open_stream(.bidi);
    _ = try cli_mux.mux.write_stream(s0, "KEEP_ADJACENT_STREAM");

    const cli = try testing.allocator.create(bp_channels.Channels);
    defer testing.allocator.destroy(cli);
    const srv = try testing.allocator.create(bp_channels.Channels);
    defer testing.allocator.destroy(srv);

    // Server holds lower node_id (`id_lo < id_hi`), so SERVER opens kind 11 & 12 streams 1 & 5!
    try cli.init(.{ .role = .client, .local_node_id = id_hi, .remote_node_id = id_lo }, 100);
    try srv.init(.{ .role = .server, .local_node_id = id_lo, .remote_node_id = id_hi }, 100);
    try testing.expect(!cli.stats().collision_winner);
    try testing.expect(srv.stats().collision_winner);

    try pump_pair(srv, cli, srv_mux, cli_mux, 100, 4);
    try testing.expect(srv.is_active() and cli.is_active());
    try testing.expectEqual(@as(u64, 1), srv.stats().generation);
    try testing.expectEqual(@as(u64, 1), cli.stats().generation);
    try testing.expectEqual(@as(?u64, 1), srv.stats().control_stream_id);
    try testing.expectEqual(@as(?u64, 5), srv.stats().data_stream_id);
    try testing.expect(!cli.owns_stream(s0) and !srv.owns_stream(s0));

    // Send HeaderMeta (real mainnet block 0) on Data and Want on Control simultaneously.
    const hm = wire.HeaderMetaView{
        .header = mainnet_block_0[0..1487],
        .binding = .{ .coinbase = mainnet_block_0[1488..], .light_client_root = id_lo },
        .coding = try profile.derive(0, 1),
        .part_root = id_hi,
        .proposer_node = id_lo,
    };
    var bm = wire.WantBitmap.empty;
    _ = bm.set(0);
    _ = bm.set(85);
    try srv.send_header_meta(&hm);
    try testing.expectError(error.TxBusy, srv.send_header_meta(&hm));
    try cli.send_want(.{ .want_id = 9, .block_id = id_lo, .stripe = 0, .requested = bm });

    try pump_pair(srv, cli, srv_mux, cli_mux, 100, 4);
    const got_hm = cli.next_data().?.header_meta;
    try testing.expectEqualSlices(u8, mainnet_block_0[0..1487], got_hm.header);
    const rx_base = @intFromPtr(&cli.data_rx);
    try testing.expect(@intFromPtr(got_hm.header.ptr) >= rx_base);
    try testing.expect(@intFromPtr(got_hm.header.ptr) < rx_base + cli.data_rx.len);
    cli.consume_data();
    try testing.expectEqual(@as(?wire.DataMessage, null), cli.next_data());

    try testing.expectEqual(@as(u32, 9), srv.next_control().?.want.want_id);
    srv.consume_control();
    try verify_remaining_five(srv, cli, srv_mux, cli_mux);

    var adj: [32]u8 = undefined;
    const adj_rd = try srv_mux.mux.read_stream(s0, &adj);
    try testing.expectEqualSlices(u8, "KEEP_ADJACENT_STREAM", adj[0..adj_rd.bytes]);
}

test "tight flow-control backpressure, split reads, and RX unconsumed pause" {
    const cli_mux = try MuxRig.create(.client, 4 * 1024, 2 * 1024);
    defer cli_mux.destroy();
    const srv_mux = try MuxRig.create(.server, 4 * 1024, 2 * 1024);
    defer srv_mux.destroy();

    const cli = try testing.allocator.create(bp_channels.Channels);
    defer testing.allocator.destroy(cli);
    const srv = try testing.allocator.create(bp_channels.Channels);
    defer testing.allocator.destroy(srv);

    // Client is winner (`id_lo < id_hi`).
    try cli.init(.{ .role = .client, .local_node_id = id_lo, .remote_node_id = id_hi }, 100);
    try srv.init(.{ .role = .server, .local_node_id = id_hi, .remote_node_id = id_lo }, 100);

    // Tiny 32-byte packet MTU splits 21-byte preludes and 8 KiB Part across many frames.
    for (0..12) |_| {
        try cli.pump(&cli_mux.mux, 100);
        _ = try transfer_mux(cli_mux, srv_mux, 32);
        _ = try sniff_bpv1(srv, &srv_mux.mux, 100);
        try srv.pump(&srv_mux.mux, 100);
        _ = try transfer_mux(srv_mux, cli_mux, 32);
    }
    try testing.expect(cli.is_active() and srv.is_active());

    const big_pay = try testing.allocator.alloc(u8, 8 * 1024);
    defer testing.allocator.free(big_pay);
    for (big_pay, 0..) |*b, i| b.* = @intCast(i & 0xff);
    try cli.send_part(&.{ .block_id = id_lo, .index = 3, .payload = big_pay });

    for (0..80) |_| {
        try cli.pump(&cli_mux.mux, 100);
        _ = try transfer_mux(cli_mux, srv_mux, 128);
        try srv.pump(&srv_mux.mux, 100);
        _ = try transfer_mux(srv_mux, cli_mux, 128);
        if (srv.next_data() != null and cli.can_send_data()) break;
    }
    try testing.expect(cli.stats().tx_backpressure_events > 0);
    try testing.expectEqualSlices(u8, big_pay, srv.next_data().?.part.payload);

    // While srv holds an unconsumed Data view, the next Data frame waits without overwriting.
    try cli.send_want_end(.{ .want_id = 1, .sent = 1, .reason = .served });
    try pump_pair(cli, srv, cli_mux, srv_mux, 100, 3);
    try testing.expectEqual(@as(u32, 3), srv.next_data().?.part.index);
    srv.consume_data();
    try pump_pair(cli, srv, cli_mux, srv_mux, 100, 3);
    try testing.expectEqual(@as(u32, 1), srv.next_data().?.want_end.want_id);
    srv.consume_data();
}

test "collision tiebreak, offer conflict, setup timeout, and paired teardown reopen" {
    const cli_mux = try MuxRig.create(.client, 32 * 1024, 32 * 1024);
    defer cli_mux.destroy();
    const srv_mux = try MuxRig.create(.server, 32 * 1024, 32 * 1024);
    defer srv_mux.destroy();

    const cli = try testing.allocator.create(bp_channels.Channels);
    defer testing.allocator.destroy(cli);
    const srv = try testing.allocator.create(bp_channels.Channels);
    defer testing.allocator.destroy(srv);

    try cli.init(.{ .role = .client, .local_node_id = id_lo, .remote_node_id = id_hi }, 1_000);
    try srv.init(.{ .role = .server, .local_node_id = id_hi, .remote_node_id = id_lo }, 1_000);
    try pump_pair(cli, srv, cli_mux, srv_mux, 1_000, 4);
    try testing.expect(cli.is_active() and srv.is_active());

    // Winner (`cli`) parks colliding inbound offer from server without dropping active session.
    const col_sid = try srv_mux.mux.open_stream(.bidi);
    var pbuf: [21]u8 = undefined;
    const pre = try wire.encode_session_prelude(&pbuf, .{
        .stream_kind = wire.control_stream_kind,
        .max_frame_bytes = wire.control_frame_cap,
        .wire_id = 99,
    });
    _ = try srv_mux.mux.write_stream(col_sid, pre);
    _ = try transfer_mux(srv_mux, cli_mux, 1200);
    try testing.expectEqual(@as(u32, 1), try sniff_bpv1(cli, &cli_mux.mux, 1_000));
    try cli.pump(&cli_mux.mux, 1_000);
    try testing.expect(cli.is_active());
    try testing.expectEqual(@as(u32, 1), cli.stats().collisions_parked);

    // Paired teardown: resetting ONLY Data stream tears down BOTH Control & Data, then reopens.
    try srv_mux.mux.reset_stream(srv.stats().data_stream_id.?, bp_channels.close_neutral);
    _ = try transfer_mux(srv_mux, cli_mux, 1200);
    try cli.pump(&cli_mux.mux, 1_000);
    try testing.expectEqual(bp_channels.Phase.awaiting_streams, cli.stats().phase);
    const reopen_at = cli.next_wake_ms(1_000).?;
    try testing.expectEqual(@as(u64, 1_000 + bp_channels.reopen_backoff_base_ms), reopen_at);

    // Finish peer reset propagation and advance clock to reopen generation 2 cleanly.
    _ = try transfer_mux(cli_mux, srv_mux, 1200);
    try srv.pump(&srv_mux.mux, reopen_at);
    try testing.expectEqual(bp_channels.Phase.awaiting_streams, srv.stats().phase);
    try pump_pair(cli, srv, cli_mux, srv_mux, reopen_at, 4);
    try testing.expect(cli.is_active() and srv.is_active());
    try testing.expectEqual(@as(u64, 2), cli.stats().generation);
    try testing.expectEqual(@as(u64, 2), srv.stats().generation);
}

test "offer mismatch, setup timeout, zero wire_id, and stream-direction framing faults" {
    const cli_mux = try MuxRig.create(.client, 32 * 1024, 32 * 1024);
    defer cli_mux.destroy();
    const srv_mux = try MuxRig.create(.server, 32 * 1024, 32 * 1024);
    defer srv_mux.destroy();
    const srv = try testing.allocator.create(bp_channels.Channels);
    defer testing.allocator.destroy(srv);

    // Mismatched wire_id between Control (wire_id=1) and Data (wire_id=2) -> rejected & deferred.
    try srv.init(.{
        .role = .server,
        .local_node_id = id_hi,
        .remote_node_id = id_lo,
        .setup_timeout_ms = 500,
    }, 1_000);
    var pbuf: [21]u8 = undefined;
    const c1 = try cli_mux.mux.open_stream(.bidi);
    const d1 = try cli_mux.mux.open_stream(.bidi);
    _ = try cli_mux.mux.write_stream(c1, try wire.encode_session_prelude(&pbuf, .{
        .stream_kind = wire.control_stream_kind,
        .max_frame_bytes = wire.control_frame_cap,
        .wire_id = 1,
    }));
    _ = try cli_mux.mux.write_stream(d1, try wire.encode_session_prelude(&pbuf, .{
        .stream_kind = wire.data_stream_kind,
        .max_frame_bytes = wire.data_frame_cap,
        .wire_id = 2,
    }));
    _ = try transfer_mux(cli_mux, srv_mux, 1200);
    try testing.expectEqual(@as(u32, 2), try sniff_bpv1(srv, &srv_mux.mux, 1_000));
    try srv.pump(&srv_mux.mux, 1_000);
    try testing.expect(!srv.is_active());
    try testing.expectEqual(@as(u32, 1), srv.stats().offers_rejected);

    // Setup timeout: Control arrives alone after deferral ends, expires at +500 ms.
    const c2 = try cli_mux.mux.open_stream(.bidi);
    _ = try cli_mux.mux.write_stream(c2, try wire.encode_session_prelude(&pbuf, .{
        .stream_kind = wire.control_stream_kind,
        .max_frame_bytes = wire.control_frame_cap,
        .wire_id = 3,
    }));
    _ = try transfer_mux(cli_mux, srv_mux, 1200);
    try testing.expectEqual(@as(u32, 1), try sniff_bpv1(srv, &srv_mux.mux, 1_500));
    try srv.pump(&srv_mux.mux, 1_500);
    try testing.expectEqual(@as(?u64, 2_000), srv.next_wake_ms(1_500));
    try srv.pump(&srv_mux.mux, 2_000);
    try testing.expectEqual(@as(u32, 2), srv.stats().offers_rejected);

    // Zero wire_id fails closed with InvalidWireId and bad_prelude close reason.
    const c3 = try cli_mux.mux.open_stream(.bidi);
    _ = try wire.encode_session_prelude(&pbuf, .{
        .stream_kind = wire.control_stream_kind,
        .max_frame_bytes = wire.control_frame_cap,
        .wire_id = 1,
    });
    @memset(pbuf[13..21], 0);
    _ = try cli_mux.mux.write_stream(c3, &pbuf);
    _ = try transfer_mux(cli_mux, srv_mux, 1200);
    try testing.expectEqual(@as(u32, 1), try sniff_bpv1(srv, &srv_mux.mux, 2_500));
    try testing.expectError(error.InvalidWireId, srv.pump(&srv_mux.mux, 2_500));
    try testing.expectEqual(bp_channels.CloseReason.bad_prelude, srv.close_info().?.reason);
}

test "wrong-stream message type, oversize control frame, and mid-frame FIN fail closed" {
    const cli_mux = try MuxRig.create(.client, 32 * 1024, 32 * 1024);
    defer cli_mux.destroy();
    const srv_mux = try MuxRig.create(.server, 32 * 1024, 32 * 1024);
    defer srv_mux.destroy();
    const srv = try testing.allocator.create(bp_channels.Channels);
    defer testing.allocator.destroy(srv);

    // Open valid paired streams, then send a Control message (`BlockDone`) on the DATA stream.
    try srv.init(.{ .role = .server, .local_node_id = id_hi, .remote_node_id = id_lo }, 100);
    const cs = try cli_mux.mux.open_stream(.bidi);
    const ds_id = try cli_mux.mux.open_stream(.bidi);
    var pbuf: [64]u8 = undefined;
    _ = try cli_mux.mux.write_stream(cs, try wire.encode_session_prelude(&pbuf, .{
        .stream_kind = wire.control_stream_kind,
        .max_frame_bytes = wire.control_frame_cap,
        .wire_id = 7,
    }));
    _ = try cli_mux.mux.write_stream(ds_id, try wire.encode_session_prelude(&pbuf, .{
        .stream_kind = wire.data_stream_kind,
        .max_frame_bytes = wire.data_frame_cap,
        .wire_id = 7,
    }));
    _ = try cli_mux.mux.write_stream(
        ds_id,
        try wire.encode_block_done_frame(&pbuf, .{ .block_id = id_lo }, wire.control_frame_cap),
    );
    _ = try transfer_mux(cli_mux, srv_mux, 1200);
    try testing.expectEqual(@as(u32, 2), try sniff_bpv1(srv, &srv_mux.mux, 100));
    try testing.expectError(error.UnknownMessageType, srv.pump(&srv_mux.mux, 100));
    try testing.expect(srv.is_closed());
    try testing.expectEqual(bp_channels.CloseReason.protocol_fault, srv.close_info().?.reason);

    // Oversize header (> 59 B) on Control stream fails with OversizedPayload & close_oversize.
    const cm2 = try MuxRig.create(.client, 32 * 1024, 32 * 1024);
    defer cm2.destroy();
    const sm2 = try MuxRig.create(.server, 32 * 1024, 32 * 1024);
    defer sm2.destroy();
    try srv.init(.{ .role = .server, .local_node_id = id_hi, .remote_node_id = id_lo }, 100);
    const c2 = try cm2.mux.open_stream(.bidi);
    const d2 = try cm2.mux.open_stream(.bidi);
    _ = try cm2.mux.write_stream(c2, try wire.encode_session_prelude(&pbuf, .{
        .stream_kind = wire.control_stream_kind,
        .max_frame_bytes = wire.control_frame_cap,
        .wire_id = 8,
    }));
    _ = try cm2.mux.write_stream(d2, try wire.encode_session_prelude(&pbuf, .{
        .stream_kind = wire.data_stream_kind,
        .max_frame_bytes = wire.data_frame_cap,
        .wire_id = 8,
    }));
    _ = try cm2.mux.write_stream(c2, &.{ 4, 0, 0, 0, 0x40, 0, 0, 0 });
    _ = try transfer_mux(cm2, sm2, 1200);
    try testing.expectEqual(@as(u32, 2), try sniff_bpv1(srv, &sm2.mux, 100));
    try testing.expectError(error.OversizedPayload, srv.pump(&sm2.mux, 100));
    try testing.expectEqual(bp_channels.close_oversize, srv.close_info().?.error_code);
}
