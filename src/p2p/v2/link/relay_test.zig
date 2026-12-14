//! End-to-end deterministic tests for `v2_link.Link` + `v2_relay_link.Adapter` integration.
//!
//! Exercises:
//! - Simultaneous full `v2_link` sync and two-way Regtest transaction relay over one `StreamMux`
//!   and one `ControlHello`/`ControlAck` handshake across BOTH NodeId polarities.
//! - Real NU8 v7 transactions (signed Variant 0 P2PKH + ZIP 273 PQ hashlock) validated and
//!   relayed bidirectionally through `v2_link.Link(node.Trial)` + `service.Service.submit`.
//! - Strict capability negotiation gating: `cap_tx_relay` (`1 << 11`) negotiated ONLY when BOTH
//!   peers call `Link.enable_relay`.
//! - Unknown optional stock stream rejection alongside active relay + `Link(node.Production)`
//!   non-owning memory invariant (`@sizeOf(Link(node.Production)) < 8 MiB`).

const std = @import("std");
const test_pages = @import("../../../testing/root.zig").pages.allocator;
const assert = std.debug.assert;
const testing = std.testing;

const c = @import("../../../common/root.zig").codec;
const index = @import("../../../state/root.zig").index;
const journal = @import("../../../storage/root.zig").journal;
const node = @import("../../../node/root.zig").host;
const quic_streams = @import("../../../quic/root.zig").streams;
const quic_wire_frame = @import("../../../quic/root.zig").frame;
const service = @import("../../../node/root.zig").service;
const tx = @import("../../../chain/root.zig").transaction;
const v2 = @import("../../../wire/root.zig").v2;
const v2_link = @import("root.zig");
const v2_relay = @import("../relay/root.zig");
const v2_relay_link = @import("../relay/link.zig");
const v7_fix = @import("../../../testing/root.zig").v7_admission_fixture;

const test_wall_time: u32 = 1_800_000_000;
const test_journal_id = [_]u8{0x61} ** 16;

fn TestMuxPeer(comptime slots: u32, comptime buf_bytes: u32) type {
    return struct {
        const Peer = @This();
        stream_slots: [slots]quic_streams.StreamSlot = undefined,
        recv_bytes: [slots * buf_bytes]u8 = undefined,
        recv_ranges: [slots * 16]quic_streams.RecvRange = undefined,
        send_bytes: [slots * buf_bytes]u8 = undefined,
        send_ranges: [slots * 16]quic_streams.ByteRange = undefined,
        in_flight: [512]quic_streams.InFlightFrame = undefined,
        mux: quic_streams.StreamMux = undefined,
        next_pn: u64 = 1,

        fn init(self: *Peer, role: quic_streams.Role, max_streams: u64) !void {
            assert(max_streams > 0 and buf_bytes >= 1024);
            self.mux = try quic_streams.StreamMux.init(.{
                .streams = &self.stream_slots,
                .recv_bytes = &self.recv_bytes,
                .recv_ranges = &self.recv_ranges,
                .send_bytes = &self.send_bytes,
                .send_ranges = &self.send_ranges,
                .in_flight = &self.in_flight,
            }, .{
                .role = role,
                .recv_buf_per_stream = buf_bytes,
                .recv_ranges_per_stream = 16,
                .send_buf_per_stream = buf_bytes,
                .send_ranges_per_stream = 16,
                .local_initial_max_data = 16 * 1024 * 1024,
                .local_initial_max_stream_data_bidi_local = buf_bytes,
                .local_initial_max_stream_data_bidi_remote = buf_bytes,
                .local_initial_max_stream_data_uni = buf_bytes,
                .local_initial_max_streams_bidi = max_streams,
                .local_initial_max_streams_uni = max_streams,
                .peer_initial_max_data = 16 * 1024 * 1024,
                .peer_initial_max_stream_data_bidi_local = buf_bytes,
                .peer_initial_max_stream_data_bidi_remote = buf_bytes,
                .peer_initial_max_stream_data_uni = buf_bytes,
                .peer_initial_max_streams_bidi = max_streams,
                .peer_initial_max_streams_uni = max_streams,
            });
            self.next_pn = 1;
            assert(self.next_pn == 1);
        }

        fn flush_packets_to(self: *Peer, dst: *Peer, pkt_budget: usize) !u32 {
            assert(pkt_budget >= 64);
            var pkt: [1400]u8 = undefined;
            const cap = @min(pkt_budget, pkt.len);
            var sent: u32 = 0;
            for (0..32) |_| {
                var off: usize = 0;
                const pn = self.next_pn;
                while (off < cap) {
                    const em = (try self.mux.poll_frame(pn, pkt[off..cap])) orelse break;
                    off += em.bytes_written;
                }
                if (off == 0) break;
                self.next_pn += 1;
                var rx_off: usize = 0;
                while (rx_off < off) {
                    const dec = try quic_wire_frame.decode_frame(pkt[rx_off..off], .application);
                    try dst.mux.on_frame(dec.frame);
                    rx_off += dec.consumed;
                }
                self.mux.on_packet_acked(pn);
                sent += 1;
            }
            assert(sent <= 32);
            return sent;
        }
    };
}

const NodeEnv = struct {
    host_mem: node.Trial.Memory,
    svc_mem: service.Memory,
    disk_a: [256 * 1024]u8,
    disk_b: [256 * 1024]u8,
    disk: journal.FaultStore,
    host: node.Trial,
    svc: service.Trial,
    link: v2_link.Link(node.Trial),
    relay: v2_relay_link.Trial,

    fn create(seed: u64, modern: bool) !*NodeEnv {
        assert(seed != 0);
        const env = try test_pages.create(NodeEnv);
        env.disk = journal.FaultStore.init(&env.disk_a, &env.disk_b);
        try env.host.open_profile(
            &env.host_mem,
            &env.disk,
            .regtest,
            test_journal_id,
            test_wall_time,
            modern,
        );
        try env.svc.init(&env.host, &env.svc_mem, seed);
        assert(env.host.catalog.height == 0);
        return env;
    }

    fn destroy(self: *NodeEnv) void {
        assert(self.disk_a.len == 256 * 1024);
        assert(self.disk_b.len == 256 * 1024);
        test_pages.destroy(self);
    }

    fn seed_op_true_utxos(self: *NodeEnv, txid: c.Hash, count: u32, amount: u64) !void {
        assert(count > 0 and count <= 8);
        assert(self.host.catalog.height >= 1);
        try self.host.index.begin(self.host.index.stamp);
        for (0..count) |i| {
            try self.host.index.insert(index.outpoint(txid, @intCast(i)), .{
                .amount = @intCast(amount),
                .height = 1,
                .coinbase = false,
                .script = &.{0x51},
            });
        }
        self.host.index.publish(self.host.head.chain.tip);
        self.host.head.balances[0] += @as(i64, @intCast(amount)) * @as(i64, @intCast(count));
        self.svc.pending.stamp = self.host.index.stamp;
        assert(self.svc.pending.stamp.same(self.host.index.stamp));
    }
};

fn build_v4_spend(prev: c.Hash, vout: u32, amount: u64, expiry: u32, out: *[256]u8) ![]const u8 {
    assert(amount > 0);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x80000004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&prev);
    try w.int(u32, vout);
    try w.compact(0);
    try w.int(u32, 0xffffffff);
    try w.compact(1);
    try w.int(u64, amount);
    try w.put(&.{ 1, 0x51 });
    try w.int(u32, 0);
    try w.int(u32, expiry);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 0 });
    assert(w.pos > 60 and w.pos <= out.len);
    return w.written();
}

const LinkPair = struct {
    const Peer = TestMuxPeer(16, 16384);
    init_env: *NodeEnv,
    resp_env: *NodeEnv,
    init_mux: *Peer,
    resp_mux: *Peer,
    now_ms: u64 = 1_000,

    fn create(
        modern: bool,
        init_lower_id: bool,
        init_mode: v2_link.Mode,
        resp_mode: v2_link.Mode,
        enable_init_relay: bool,
        enable_resp_relay: bool,
        resp_blocks: u32,
    ) !LinkPair {
        assert(resp_blocks <= 64);
        const init_env = try NodeEnv.create(0x1001, modern);
        errdefer init_env.destroy();
        const resp_env = try NodeEnv.create(0x2002, modern);
        errdefer resp_env.destroy();
        if (resp_blocks > 0) _ = try resp_env.svc.generate(resp_blocks, test_wall_time);

        const id_init = if (init_lower_id) [_]u8{0x11} ** 32 else [_]u8{0x22} ** 32;
        const id_resp = if (init_lower_id) [_]u8{0x22} ** 32 else [_]u8{0x11} ** 32;
        try init_env.link.init(&init_env.host, .{
            .role = .initiator,
            .mode = init_mode,
            .local_node_id = id_init,
            .remote_node_id = id_resp,
            .local_nonce = [_]u8{0xa1} ** 32,
        }, 1_000);
        try resp_env.link.init(&resp_env.host, .{
            .role = .responder,
            .mode = resp_mode,
            .local_node_id = id_resp,
            .remote_node_id = id_init,
            .local_nonce = [_]u8{0xb2} ** 32,
        }, 1_000);
        if (enable_init_relay) init_env.link.enable_relay(&init_env.svc, &init_env.relay);
        if (enable_resp_relay) resp_env.link.enable_relay(&resp_env.svc, &resp_env.relay);

        const init_mux = try testing.allocator.create(Peer);
        errdefer testing.allocator.destroy(init_mux);
        const resp_mux = try testing.allocator.create(Peer);
        errdefer testing.allocator.destroy(resp_mux);
        try init_mux.init(.client, 16);
        try resp_mux.init(.server, 16);
        assert(init_env.link.relay_enabled() == enable_init_relay);
        return .{
            .init_env = init_env,
            .resp_env = resp_env,
            .init_mux = init_mux,
            .resp_mux = resp_mux,
        };
    }

    fn destroy(self: *LinkPair) void {
        assert(self.now_ms >= 1_000);
        testing.allocator.destroy(self.init_mux);
        testing.allocator.destroy(self.resp_mux);
        self.init_env.destroy();
        self.resp_env.destroy();
        assert(self.now_ms >= 1_000);
    }

    fn pump(self: *LinkPair, budget: usize, rounds: usize) !void {
        assert(rounds > 0 and budget >= 64);
        for (0..rounds) |_| {
            try self.init_env.link.pump(
                &self.init_env.host,
                &self.init_mux.mux,
                self.now_ms,
                test_wall_time,
            );
            _ = try self.init_mux.flush_packets_to(self.resp_mux, budget);
            try self.resp_env.link.pump(
                &self.resp_env.host,
                &self.resp_mux.mux,
                self.now_ms,
                test_wall_time,
            );
            _ = try self.resp_mux.flush_packets_to(self.init_mux, budget);
            self.now_ms += 20;
        }
        assert(self.now_ms > 1_000);
    }
};

fn run_sync_and_relay_e2e(init_lower_id: bool) !void {
    assert(v2_relay.cap_tx_relay == 1 << 11);
    var pair = try LinkPair.create(
        false,
        init_lower_id,
        .{ .follow = null },
        .serve,
        true,
        true,
        3,
    );
    defer pair.destroy();

    try pair.pump(700, 60);
    try testing.expect(pair.init_env.link.complete());
    try testing.expectEqual(@as(u32, 3), pair.init_env.host.catalog.height);
    try testing.expect(pair.init_env.link.relay_active() and pair.resp_env.link.relay_active());
    const neg = pair.init_env.link.negotiated().?;
    try testing.expect((neg.accepted_capabilities & v2_relay.cap_tx_relay) != 0);

    const seed_txid: c.Hash = @splat(0xaa);
    try pair.init_env.seed_op_true_utxos(seed_txid, 4, 25_000_000);
    try pair.resp_env.seed_op_true_utxos(seed_txid, 4, 25_000_000);

    var buf: [256]u8 = undefined;
    const p1 = try pair.init_env.svc.submit(
        try build_v4_spend(seed_txid, 0, 24_900_000, 50, &buf),
        test_wall_time,
    );
    try testing.expect(pair.init_env.link.announce_tx(p1.ids));
    const c1 = try pair.init_env.svc.submit(
        try build_v4_spend(p1.ids.txid, 0, 24_800_000, 50, &buf),
        test_wall_time,
    );
    try testing.expect(pair.init_env.link.announce_tx(c1.ids));
    const r1 = try pair.resp_env.svc.submit(
        try build_v4_spend(seed_txid, 1, 24_900_000, 50, &buf),
        test_wall_time,
    );
    try testing.expect(pair.resp_env.link.announce_tx(r1.ids));

    try pair.pump(311, 50);
    try testing.expectEqual(@as(u32, 3), pair.init_env.svc.pending.pool.count);
    try testing.expectEqual(@as(u32, 3), pair.resp_env.svc.pending.pool.count);
    try testing.expect(pair.init_env.svc.pending.pool.contains_wtxid(r1.ids));
    try testing.expect(pair.resp_env.svc.pending.pool.contains_wtxid(p1.ids));
    try testing.expect(pair.resp_env.svc.pending.pool.contains_wtxid(c1.ids));

    // Mine block 4 on Responder confirming all 3 txs; Initiator syncs block 4 via same Link.
    _ = try pair.resp_env.svc.generate(1, test_wall_time);
    try pair.pump(700, 40);
    try testing.expectEqual(@as(u32, 4), pair.init_env.host.catalog.height);
    try testing.expectEqual(@as(u32, 0), pair.init_env.svc.pending.pool.count);
    try testing.expectEqual(@as(u32, 0), pair.resp_env.svc.pending.pool.count);
    try testing.expect(pair.init_env.link.relay_stats().?.tip_changes >= 1);
    assert(pair.resp_env.link.relay_stats().?.tip_changes >= 1);
}

test "v2_link_relay: simultaneous sync and two-way Regtest tx relay on both ID polarities" {
    try run_sync_and_relay_e2e(true);
    try run_sync_and_relay_e2e(false);
}

fn seed_nu8_utxos(
    env: *NodeEnv,
    leg_hash: c.Hash,
    pq_hash: c.Hash,
    sk: u64,
    preimage: []const u8,
) !void {
    assert(env.host.modern and env.host.catalog.height == 25);
    const spk = v7_fix.p2pkh_script(sk);
    const commit = try v7_fix.hashlock_pq_commitment(preimage);
    try v7_fix.seed_legacy_utxo(
        &env.host.index,
        env.host.head.chain.tip,
        leg_hash,
        0,
        25_000_000,
        25,
        false,
        &spk,
    );
    try v7_fix.seed_pq_utxo_ns9(
        &env.host.index,
        env.host.head.chain.tip,
        pq_hash,
        0,
        25_000_000,
        25,
        false,
        commit,
    );
    env.host.head.balances[0] += 50_000_000;
    env.svc.pending.stamp = env.host.index.stamp;
    assert(env.svc.pending.stamp.same(env.host.index.stamp));
}

test "v2_link_relay: real NU8 v7 P2PKH and PQ tx relay end-to-end via Link and service.submit" {
    var pair = try LinkPair.create(true, true, .{ .follow = null }, .serve, true, true, 25);
    defer pair.destroy();

    try pair.pump(1200, 120);
    try testing.expect(pair.init_env.link.complete());
    try testing.expectEqual(@as(u32, 25), pair.init_env.host.catalog.height);
    try testing.expect(pair.init_env.link.relay_active() and pair.resp_env.link.relay_active());

    const leg_hash: c.Hash = @splat(0x31);
    const pq_hash: c.Hash = @splat(0x42);
    const sk: u64 = 0x1337_beef;
    const preimage = "zakura-nu8-v7-pq-relay";
    try seed_nu8_utxos(pair.init_env, leg_hash, pq_hash, sk, preimage);
    try seed_nu8_utxos(pair.resp_env, leg_hash, pq_hash, sk, preimage);

    // Initiator builds & submits a signed NU8 v7 P2PKH tx; Responder submits a ZIP 273 PQ v7 tx.
    const dst_spk = v7_fix.p2pkh_script(0x9999);
    var v7_leg_buf: [2048]u8 = undefined;
    const v7_leg_raw = try v7_fix.sign_v7_p2pkh(&v7_leg_buf, .{
        .prev_hash = leg_hash,
        .prev_index = 0,
        .spent_value = 25_000_000,
        .sk_u64 = sk,
        .leg_out = &.{.{ .value = 24_900_000, .script = &dst_spk }},
        .fee = 100_000,
        .expiry = 80,
    });
    const rec_leg = try pair.init_env.svc.submit(v7_leg_raw, test_wall_time);
    try testing.expect(pair.init_env.link.announce_tx(rec_leg.ids));

    const body = v7_fix.hashlock_pq_body(preimage);
    var pq_sig_buf: [128]u8 = undefined;
    const pq_sig = try v7_fix.hashlock_pq_input_script(&pq_sig_buf, preimage, &body);
    var v7_pq_buf: [2048]u8 = undefined;
    const v7_pq_raw = try v7_fix.build_v7_pq_hashlock(&v7_pq_buf, .{
        .prev_hash = pq_hash,
        .prev_index = 0,
        .pq_script_sig = pq_sig,
        .leg_out = &.{.{ .value = 24_900_000, .script = &dst_spk }},
        .fee = 100_000,
        .expiry = 80,
    });
    const rec_pq = try pair.resp_env.svc.submit(v7_pq_raw, test_wall_time);
    try testing.expect(pair.resp_env.link.announce_tx(rec_pq.ids));

    try pair.pump(400, 60);
    try testing.expectEqual(@as(u32, 2), pair.init_env.svc.pending.pool.count);
    try testing.expectEqual(@as(u32, 2), pair.resp_env.svc.pending.pool.count);
    try testing.expect(pair.init_env.svc.pending.pool.contains_wtxid(rec_pq.ids));
    try testing.expect(pair.resp_env.svc.pending.pool.contains_wtxid(rec_leg.ids));
    try testing.expectEqual(@as(u32, 1), pair.init_env.link.relay_stats().?.txs_admitted);
    try testing.expectEqual(@as(u32, 1), pair.resp_env.link.relay_stats().?.txs_admitted);
}

fn check_gating_case(en_init: bool, en_resp: bool) !void {
    assert(!(en_init and en_resp));
    var pair = try LinkPair.create(false, true, .{ .follow = 3 }, .serve, en_init, en_resp, 3);
    defer pair.destroy();

    try pair.pump(1200, 60);
    try testing.expect(pair.init_env.link.complete());
    try testing.expectEqual(@as(u32, 3), pair.init_env.host.catalog.height);
    const neg_i = pair.init_env.link.negotiated().?;
    const neg_r = pair.resp_env.link.negotiated().?;
    try testing.expectEqual(@as(u64, 0), neg_i.accepted_capabilities & v2_relay.cap_tx_relay);
    try testing.expectEqual(@as(u64, 0), neg_r.accepted_capabilities & v2_relay.cap_tx_relay);
    try testing.expect(!pair.init_env.link.relay_active());
    try testing.expect(!pair.resp_env.link.relay_active());
    assert(!pair.init_env.link.relay_active());
}

test "v2_link_relay: cap_tx_relay is NOT negotiated unless both sides call enable_relay" {
    try check_gating_case(false, false);
    try check_gating_case(true, false);
    try check_gating_case(false, true);
}

test "v2_link_relay: unknown stock stream rejected safely alongside relay and Link size bounded" {
    // Link(node.Production) stores ONLY non-owning pointers (no service.Memory / Adapter).
    comptime assert(@sizeOf(v2_link.Link(node.Production)) < 8 * 1024 * 1024);

    var pair = try LinkPair.create(false, true, .{ .follow = 3 }, .serve, true, true, 3);
    defer pair.destroy();

    try pair.pump(1200, 60);
    try testing.expect(pair.init_env.link.complete());
    try testing.expect(pair.init_env.link.relay_active() and pair.resp_env.link.relay_active());

    // Initiator opens an unsupported optional stream (kind 99) while relay is active.
    const opt_sid = try pair.init_mux.mux.open_stream(.bidi);
    var pre: [13]u8 = undefined;
    const raw = try v2.codec.encode_stream_prelude(&pre, &.{
        .stream_kind = 99,
        .stream_version = 1,
        .max_frame_bytes = 4096,
        .request_id = null,
    });
    _ = try pair.init_mux.mux.write_stream(opt_sid, raw);
    try pair.pump(1200, 15);
    try testing.expect(pair.resp_env.link.stats().streams_rejected >= 1);
    try testing.expect(!pair.resp_env.link.is_closed());
    try testing.expect(pair.resp_env.link.relay_active());

    // Confirm relay still transfers a valid tx cleanly after rejecting the unknown stream.
    const seed_txid: c.Hash = @splat(0x77);
    try pair.init_env.seed_op_true_utxos(seed_txid, 1, 25_000_000);
    try pair.resp_env.seed_op_true_utxos(seed_txid, 1, 25_000_000);
    var tx_buf: [256]u8 = undefined;
    const rec = try pair.init_env.svc.submit(
        try build_v4_spend(seed_txid, 0, 24_900_000, 50, &tx_buf),
        test_wall_time,
    );
    try testing.expect(pair.init_env.link.announce_tx(rec.ids));
    try pair.pump(600, 30);
    try testing.expect(pair.resp_env.svc.pending.pool.contains_wtxid(rec.ids));
}

test "v2_link_relay: relay protocol fault closes parent Link with exact QUIC error code" {
    var pair = try LinkPair.create(false, true, .{ .follow = 3 }, .serve, true, true, 3);
    defer pair.destroy();

    try pair.pump(1200, 60);
    try testing.expect(pair.init_env.link.relay_active() and pair.resp_env.link.relay_active());

    // Forge a duplicate `Hello` on Initiator's State stream (triggers `relay-close-4`, code 2).
    const adapter = &pair.init_env.relay;
    const state_sid = adapter.relay.state_stream_id.?;
    var hello_buf: [64]u8 = undefined;
    const dup_hello = try v2_relay.wire.encode_hello_frame(
        &hello_buf,
        .{ .serves = 16, .max_tx_bytes = v2_relay.wire.max_tx_bytes },
        v2_relay.state_frame_cap,
    );
    _ = try pair.init_mux.mux.write_stream(state_sid, dup_hello);
    _ = try pair.init_mux.flush_packets_to(pair.resp_mux, 1200);

    try testing.expectError(
        error.Closed,
        pair.resp_env.link.pump(
            &pair.resp_env.host,
            &pair.resp_mux.mux,
            pair.now_ms + 20,
            test_wall_time,
        ),
    );
    try testing.expect(pair.resp_env.link.is_closed());
    const ca = pair.resp_env.link.close_action().?;
    try testing.expectEqual(v2_relay.close_bad_prelude, ca.error_code);
}
