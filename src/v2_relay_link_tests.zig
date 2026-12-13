//! Deterministic tests for `v2_relay_link.zig` and `v2_relay_link_mux.zig`.
//!
//! Exercises actual `quic_streams.StreamMux` wire frame exchange (zero UDP/OS sockets),
//! Trial (`admission.Workspace` + `txpool.Pool` + `tx_lookup.QueryIndex`) validation,
//! chain tip changes, side-by-side coexistence with `v2_link.Link(node.Trial)` on a shared
//! `StreamMux`, real public Mainnet v5/v6 transactions loaded at runtime from `fixtures/nu7.zref`
//! via `src/reference.zig`, split-byte `accept_handoff` with coalesced `Hello`, and stream
//! reset + `auto_reopen`.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const block = @import("block.zig");
const c = @import("codec.zig");
const digest = @import("digest.zig");
const index = @import("index.zig");
const journal = @import("journal.zig");
const node = @import("node.zig");
const quic_streams = @import("quic_streams.zig");
const quic_wire_frame = @import("quic_wire_frame.zig");
const reference = @import("reference.zig");
const service = @import("service.zig");
const tx = @import("transaction.zig");
const tx_lookup = @import("tx_lookup_service.zig");
const txpool = @import("txpool.zig");
const v2 = @import("v2.zig");
const v2_link = @import("v2_link.zig");
const v2_relay = @import("v2_relay.zig");
const relay_link = @import("v2_relay_link.zig");

const test_wall_time: u32 = 1_800_000_000;
const test_journal_id = [_]u8{0x52} ** 16;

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
            assert(max_streams > 0);
            assert(buf_bytes >= 1024);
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

const ServiceNode = struct {
    host_mem: node.Trial.Memory,
    svc_mem: service.Memory,
    disk_a: [256 * 1024]u8,
    disk_b: [256 * 1024]u8,
    disk: journal.FaultStore,
    host: node.Trial,
    svc: service.Trial,

    fn create(seed: u64) !*ServiceNode {
        assert(seed != 0);
        const s = try std.heap.page_allocator.create(ServiceNode);
        s.disk = journal.FaultStore.init(&s.disk_a, &s.disk_b);
        try s.host.open(&s.host_mem, &s.disk, .regtest, test_journal_id, test_wall_time);
        try s.svc.init(&s.host, &s.svc_mem, seed);
        assert(s.host.catalog.height == 0);
        return s;
    }

    fn destroy(self: *ServiceNode) void {
        assert(self.disk_a.len == 256 * 1024);
        assert(self.disk_b.len == 256 * 1024);
        std.heap.page_allocator.destroy(self);
    }

    fn replicate_from(self: *ServiceNode, src: *const ServiceNode, start_h: u32, end_h: u32) !void {
        assert(start_h >= 1 and start_h <= end_h);
        assert(end_h <= src.host.catalog.height);
        var h: u32 = start_h;
        while (h <= end_h) : (h += 1) {
            const raw = try src.host.catalog.at(h);
            try self.svc.accept(raw, test_wall_time);
        }
        assert(self.host.catalog.height >= end_h);
    }

    fn seed_spendable_utxos(self: *ServiceNode, txid: c.Hash, count: u32, amount: u64) !void {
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

fn build_v4_spend(
    prev: c.Hash,
    vout: u32,
    amount: u64,
    expiry: u32,
    script_sig: []const u8,
    out: *[256]u8,
) ![]const u8 {
    assert(script_sig.len <= 32);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x80000004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&prev);
    try w.int(u32, vout);
    try w.compact(script_sig.len);
    if (script_sig.len > 0) try w.put(script_sig);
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

fn admit_all_peer_bidi(
    adapter: *relay_link.Trial,
    mux: *quic_streams.StreamMux,
    seen_seq: *u64,
    now_ms: u64,
) !void {
    assert(mux.config.role == .server);
    while (seen_seq.* < mux.next_peer_bidi_seq) {
        const sid = try quic_streams.make_stream_id(.client, .bidi, seen_seq.*);
        seen_seq.* += 1;
        try adapter.admit_peer_stream(sid, now_ms);
    }
    assert(seen_seq.* == mux.next_peer_bidi_seq);
}

fn ServicePairCtx(comptime Peer: type) type {
    return struct {
        a_node: *ServiceNode,
        b_node: *ServiceNode,
        a_link: *relay_link.Trial,
        b_link: *relay_link.Trial,
        a_mux: *Peer,
        b_mux: *Peer,
        b_seen: u64 = 0,
        now_ms: u64 = 1_000,

        fn pump(self: *@This(), pkt_budget: usize, rounds: usize) !void {
            assert(rounds > 0 and pkt_budget >= 64);
            for (0..rounds) |_| {
                try self.a_link.pump(
                    &self.a_node.svc,
                    &self.a_mux.mux,
                    self.now_ms,
                    test_wall_time,
                    true,
                );
                _ = try self.a_mux.flush_packets_to(self.b_mux, pkt_budget);
                try admit_all_peer_bidi(self.b_link, &self.b_mux.mux, &self.b_seen, self.now_ms);
                try self.b_link.pump(
                    &self.b_node.svc,
                    &self.b_mux.mux,
                    self.now_ms,
                    test_wall_time,
                    false,
                );
                _ = try self.b_mux.flush_packets_to(self.a_mux, pkt_budget);
                self.now_ms += 25;
            }
            assert(self.now_ms > 1_000);
        }
    };
}

test "v2_relay_link: bidirectional transfer over StreamMux with Service admission and tip change" {
    const alice = try ServiceNode.create(0x1111);
    defer alice.destroy();
    const bob = try ServiceNode.create(0x2222);
    defer bob.destroy();
    _ = try alice.svc.generate(3, test_wall_time);
    try bob.replicate_from(alice, 1, 3);
    const seed_txid: c.Hash = @splat(0xaa);
    try alice.seed_spendable_utxos(seed_txid, 4, 25_000_000);
    try bob.seed_spendable_utxos(seed_txid, 4, 25_000_000);

    const Peer = TestMuxPeer(16, 4096);
    const a_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(a_mux);
    const b_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(b_mux);
    try a_mux.init(.client, 16);
    try b_mux.init(.server, 16);

    const a_link = try std.heap.page_allocator.create(relay_link.Trial);
    defer std.heap.page_allocator.destroy(a_link);
    const b_link = try std.heap.page_allocator.create(relay_link.Trial);
    defer std.heap.page_allocator.destroy(b_link);
    try a_link.init(.{ .role = .initiator, .wire_id = 77 }, 1_000);
    try b_link.init(.{ .role = .responder }, 1_000);

    var ctx = ServicePairCtx(Peer){
        .a_node = alice,
        .b_node = bob,
        .a_link = a_link,
        .b_link = b_link,
        .a_mux = a_mux,
        .b_mux = b_mux,
    };
    try ctx.pump(311, 20);
    try testing.expect(a_link.is_active() and b_link.is_active());

    var buf: [256]u8 = undefined;
    const p1 = try alice.svc.submit(
        try build_v4_spend(seed_txid, 0, 24_900_000, 50, &.{}, &buf),
        test_wall_time,
    );
    const c1 = try alice.svc.submit(
        try build_v4_spend(p1.ids.txid, 0, 24_800_000, 50, &.{}, &buf),
        test_wall_time,
    );
    const b1 = try bob.svc.submit(
        try build_v4_spend(seed_txid, 1, 24_900_000, 50, &.{}, &buf),
        test_wall_time,
    );

    try ctx.pump(311, 40);
    try testing.expectEqual(@as(u32, 3), alice.svc.pending.pool.count);
    try testing.expectEqual(@as(u32, 3), bob.svc.pending.pool.count);
    try testing.expect(alice.svc.pending.pool.contains_wtxid(b1.ids));
    try testing.expect(bob.svc.pending.pool.contains_wtxid(p1.ids));
    try testing.expect(bob.svc.pending.pool.contains_wtxid(c1.ids));
    try testing.expectEqual(@as(u32, 1), a_link.stats().txs_admitted);
    try testing.expectEqual(@as(u32, 2), b_link.stats().txs_admitted);

    _ = try alice.svc.generate(1, test_wall_time);
    try bob.replicate_from(alice, 4, 4);
    try ctx.pump(311, 10);
    try testing.expectEqual(@as(u32, 0), alice.svc.pending.pool.count);
    try testing.expectEqual(@as(u32, 0), bob.svc.pending.pool.count);
    try testing.expect(a_link.stats().tip_changes >= 1 and b_link.stats().tip_changes >= 1);
}

fn route_responder_relay_streams(
    link_resp: *v2_link.Link(node.Trial),
    relay_resp: *relay_link.Trial,
    mux_resp: *quic_streams.StreamMux,
    now_ms: u64,
) !void {
    assert(mux_resp.config.role == .server);
    // Simulate the minimal `v2_link` 13-byte prelude delegation hook for kinds 9 & 10.
    while (link_resp.seen_peer_bidi_seq < mux_resp.next_peer_bidi_seq and
        link_resp.exchange.header_stream != null and
        link_resp.exchange.block_stream != null)
    {
        const sid = try quic_streams.make_stream_id(.client, .bidi, link_resp.seen_peer_bidi_seq);
        const info = mux_resp.stream_info(sid) catch break;
        if (info.readable_bytes < v2.codec.stream_prelude_min_bytes) break;
        var tmp: [256]u8 = undefined;
        const rd = try mux_resp.read_stream(sid, &tmp);
        const pre_len = v2.codec.stream_prelude_min_bytes;
        const pre = try v2.codec.decode_stream_prelude(tmp[0..pre_len]);
        try testing.expectEqual(
            relay_link.StreamKindClass.tx_relay,
            relay_link.classify_stream_kind(pre.stream_kind),
        );
        link_resp.seen_peer_bidi_seq += 1;
        try relay_resp.accept_handoff(.{
            .stream_id = sid,
            .prelude = pre,
            .tail = tmp[pre_len..rd.bytes],
            .fin = rd.fin,
        }, now_ms);
    }
    assert(link_resp.seen_peer_bidi_seq <= mux_resp.next_peer_bidi_seq);
}

fn init_coexist_links(
    a_node: *ServiceNode,
    b_node: *ServiceNode,
    link_a: *v2_link.Link(node.Trial),
    link_b: *v2_link.Link(node.Trial),
    relay_a: *relay_link.Trial,
    relay_b: *relay_link.Trial,
) !void {
    assert(a_node.host.catalog.height == 0);
    assert(b_node.host.catalog.height >= 3);
    try link_a.init(&a_node.host, .{
        .role = .initiator,
        .mode = .{ .follow = 3 },
        .local_node_id = [_]u8{0x11} ** 32,
        .remote_node_id = [_]u8{0x22} ** 32,
        .local_nonce = [_]u8{0xa1} ** 32,
    }, 1_000);
    try link_b.init(&b_node.host, .{
        .role = .responder,
        .mode = .serve,
        .local_node_id = [_]u8{0x22} ** 32,
        .remote_node_id = [_]u8{0x11} ** 32,
        .local_nonce = [_]u8{0xb2} ** 32,
    }, 1_000);
    try relay_a.init(.{ .role = .initiator, .wire_id = 9 }, 1_000);
    try relay_b.init(.{ .role = .responder }, 1_000);
}

fn CoexistCtx(comptime Peer: type) type {
    return struct {
        a_node: *ServiceNode,
        b_node: *ServiceNode,
        link_a: *v2_link.Link(node.Trial),
        link_b: *v2_link.Link(node.Trial),
        relay_a: *relay_link.Trial,
        relay_b: *relay_link.Trial,
        a_mux: *Peer,
        b_mux: *Peer,
        now_ms: u64 = 1_000,

        fn pump(self: *@This(), budget: usize, rounds: usize, stop_when_ready: bool) !void {
            assert(rounds > 0 and budget >= 64);
            for (0..rounds) |_| {
                const can_open = self.link_a.is_established() and
                    self.link_a.exchange.header_stream != null and
                    self.link_a.exchange.block_stream != null;
                try self.link_a.pump(
                    &self.a_node.host,
                    &self.a_mux.mux,
                    self.now_ms,
                    test_wall_time,
                );
                try self.relay_a.pump(
                    &self.a_node.svc,
                    &self.a_mux.mux,
                    self.now_ms,
                    test_wall_time,
                    can_open,
                );
                _ = try self.a_mux.flush_packets_to(self.b_mux, budget);
                try route_responder_relay_streams(
                    self.link_b,
                    self.relay_b,
                    &self.b_mux.mux,
                    self.now_ms,
                );
                try self.link_b.pump(
                    &self.b_node.host,
                    &self.b_mux.mux,
                    self.now_ms,
                    test_wall_time,
                );
                try self.relay_b.pump(
                    &self.b_node.svc,
                    &self.b_mux.mux,
                    self.now_ms,
                    test_wall_time,
                    false,
                );
                _ = try self.b_mux.flush_packets_to(self.a_mux, budget);
                self.now_ms += 20;
                if (stop_when_ready and self.link_a.complete() and
                    self.relay_a.is_active() and self.relay_b.is_active())
                {
                    break;
                }
            }
            assert(self.now_ms > 1_000);
        }
    };
}

test "v2_relay_link: side-by-side coexistence with v2_link on shared StreamMux" {
    const a_node = try ServiceNode.create(0x3333);
    defer a_node.destroy();
    const b_node = try ServiceNode.create(0x4444);
    defer b_node.destroy();
    _ = try b_node.svc.generate(3, test_wall_time);

    const Peer = TestMuxPeer(16, 16384);
    const a_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(a_mux);
    const b_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(b_mux);
    try a_mux.init(.client, 16);
    try b_mux.init(.server, 16);

    const link_a = try std.heap.page_allocator.create(v2_link.Link(node.Trial));
    defer std.heap.page_allocator.destroy(link_a);
    const link_b = try std.heap.page_allocator.create(v2_link.Link(node.Trial));
    defer std.heap.page_allocator.destroy(link_b);
    const relay_a = try std.heap.page_allocator.create(relay_link.Trial);
    defer std.heap.page_allocator.destroy(relay_a);
    const relay_b = try std.heap.page_allocator.create(relay_link.Trial);
    defer std.heap.page_allocator.destroy(relay_b);
    try init_coexist_links(a_node, b_node, link_a, link_b, relay_a, relay_b);

    var ctx = CoexistCtx(Peer){
        .a_node = a_node,
        .b_node = b_node,
        .link_a = link_a,
        .link_b = link_b,
        .relay_a = relay_a,
        .relay_b = relay_b,
        .a_mux = a_mux,
        .b_mux = b_mux,
    };
    try ctx.pump(1200, 300, true);
    try testing.expect(link_a.complete() and a_node.host.catalog.height == 3);
    try testing.expect(relay_a.is_active() and relay_b.is_active());
    for ([_]u64{ 0, 4, 8 }) |sid| {
        try testing.expect(!relay_a.owns_stream(sid) and !relay_b.owns_stream(sid));
    }
    try testing.expect(relay_a.owns_stream(12) and relay_a.owns_stream(16));
    try testing.expect(relay_b.owns_stream(12) and relay_b.owns_stream(16));

    const seed_txid: c.Hash = @splat(0xbb);
    try a_node.seed_spendable_utxos(seed_txid, 2, 25_000_000);
    try b_node.seed_spendable_utxos(seed_txid, 2, 25_000_000);
    var raw: [256]u8 = undefined;
    _ = try a_node.svc.submit(
        try build_v4_spend(seed_txid, 0, 24_900_000, 50, &.{}, &raw),
        test_wall_time,
    );
    _ = try b_node.svc.submit(
        try build_v4_spend(seed_txid, 1, 24_900_000, 50, &.{}, &raw),
        test_wall_time,
    );
    try ctx.pump(600, 30, false);
    try testing.expectEqual(@as(u32, 2), a_node.svc.pending.pool.count);
    try testing.expectEqual(@as(u32, 2), b_node.svc.pending.pool.count);
}

const RealTxSample = struct {
    version: u32,
    raw: []const u8,
    id: v2_relay.TxId,
};

fn collect_nu7_txs(
    zref: []const u8,
    v5_out: []RealTxSample,
    v6_out: []RealTxSample,
    confirmed_out: *?reference.Record,
) !struct { v5: usize, v6: usize } {
    assert(v5_out.len > 0 and v6_out.len > 0);
    var reader = try reference.Reader.init(zref);
    var v5_n: usize = 0;
    var v6_n: usize = 0;
    for (0..reference.count) |_| {
        const rec = try reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        if (parsed.count <= 1) continue;
        if (confirmed_out.* == null and rec.height < reference.activation) {
            confirmed_out.* = rec;
            continue;
        }
        var txr = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |i| {
            const decoded = try tx.Tx.read(&txr);
            if (i == 0 or decoded.is_coinbase() or decoded.joinsplits.len != 0) continue;
            const sample = RealTxSample{
                .version = decoded.version,
                .raw = decoded.raw,
                .id = v2_relay.TxId.from_digest_ids(digest.ids(&decoded)),
            };
            if (decoded.version == 5 and v5_n < v5_out.len) {
                v5_out[v5_n] = sample;
                v5_n += 1;
            } else if (decoded.version == 6 and v6_n < v6_out.len) {
                v6_out[v6_n] = sample;
                v6_n += 1;
            }
        }
        if (v5_n == v5_out.len and v6_n == v6_out.len) break;
    }
    assert(v5_n <= v5_out.len and v6_n <= v6_out.len);
    return .{ .v5 = v5_n, .v6 = v6_n };
}

const PoolOnlyValidator = struct {
    pool: *txpool.Pool,
    admitted: *u32,

    pub fn validate(self: @This(), cand: v2_relay.CandidateTx) !v2_relay.Verdict {
        assert(cand.raw.len > 0);
        const decoded = try tx.Tx.decode(cand.raw);
        assert(decoded.version == cand.version);
        _ = self.pool.insert_bytes(cand.raw, .{}, 1) catch |err| switch (err) {
            error.AlreadyPresent => return .already_present,
            else => return .rejected_uncached,
        };
        self.admitted.* += 1;
        return .admitted;
    }
};

fn pump_nu7_context_pair(
    a_pool: *txpool.Pool,
    b_pool: *txpool.Pool,
    b_idx: *const tx_lookup.QueryIndex,
) !struct { a_adm: u32, b_adm: u32 } {
    assert(a_pool.count > 0 and b_pool.count > 0);
    const Peer = TestMuxPeer(8, 8192);
    const a_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(a_mux);
    const b_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(b_mux);
    try a_mux.init(.client, 8);
    try b_mux.init(.server, 8);
    const a_link = try std.heap.page_allocator.create(relay_link.Trial);
    defer std.heap.page_allocator.destroy(a_link);
    const b_link = try std.heap.page_allocator.create(relay_link.Trial);
    defer std.heap.page_allocator.destroy(b_link);
    try a_link.init(.{ .role = .initiator, .wire_id = 55 }, 1_000);
    try b_link.init(.{ .role = .responder }, 1_000);

    var a_adm: u32 = 0;
    var b_adm: u32 = 0;
    var b_seen: u64 = 0;
    var now_ms: u64 = 1_000;
    for (0..80) |_| {
        try a_link.pump_context(
            .{ .pool = a_pool },
            &a_mux.mux,
            now_ms,
            true,
            PoolOnlyValidator{ .pool = a_pool, .admitted = &a_adm },
        );
        _ = try a_mux.flush_packets_to(b_mux, 211);
        try admit_all_peer_bidi(b_link, &b_mux.mux, &b_seen, now_ms);
        try b_link.pump_context(
            .{ .pool = b_pool, .tx_index = b_idx },
            &b_mux.mux,
            now_ms,
            false,
            PoolOnlyValidator{ .pool = b_pool, .admitted = &b_adm },
        );
        _ = try b_mux.flush_packets_to(a_mux, 211);
        now_ms += 25;
    }
    assert(a_link.is_active() and b_link.is_active());
    return .{ .a_adm = a_adm, .b_adm = b_adm };
}

test "v2_relay_link: real Mainnet v5 and v6 txs from nu7.zref over StreamMux" {
    const zref = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(zref);

    var v5_txs: [2]RealTxSample = undefined;
    var v6_txs: [2]RealTxSample = undefined;
    var confirmed_rec: ?reference.Record = null;
    const found = try collect_nu7_txs(zref, &v5_txs, &v6_txs, &confirmed_rec);
    try testing.expect(found.v5 == 2 and found.v6 == 2 and confirmed_rec != null);

    const PoolMem = txpool.Memory(.{
        .max_txs = 64,
        .max_bytes = 2 * 1024 * 1024,
        .max_conflicts = 512,
        .max_edges = 256,
        .txid_buckets = 128,
        .conflict_buckets = 1024,
    });
    const a_pmem = try testing.allocator.create(PoolMem);
    defer testing.allocator.destroy(a_pmem);
    const b_pmem = try testing.allocator.create(PoolMem);
    defer testing.allocator.destroy(b_pmem);
    var a_pool = a_pmem.init();
    var b_pool = b_pmem.init();

    const LookupMem = tx_lookup.Memory(.{
        .window = .{ .per_bank = .{ .blocks = 8, .entries = 64, .slots = 128 } },
        .archive_filter_bytes = 1024,
    });
    const lmem = try testing.allocator.create(LookupMem);
    defer testing.allocator.destroy(lmem);
    var b_idx = lmem.init(0xcafe_babe);
    const crec = confirmed_rec.?;
    const cparsed = try block.Parsed.parse(crec.bytes, .mainnet);
    try b_idx.append_block(crec.height, &cparsed, crec.bytes);
    var ctxr = try c.Reader.init(cparsed.transactions);
    _ = try tx.Tx.read(&ctxr);
    const conf_tx = try tx.Tx.read(&ctxr);
    _ = try a_pool.insert(&conf_tx, .{}, 1);
    for (v5_txs) |s| _ = try a_pool.insert_bytes(s.raw, .{}, 1);
    for (v6_txs) |s| _ = try b_pool.insert_bytes(s.raw, .{}, 1);

    const counts = try pump_nu7_context_pair(&a_pool, &b_pool, &b_idx);
    try testing.expectEqual(@as(u32, 2), counts.a_adm);
    try testing.expectEqual(@as(u32, 2), counts.b_adm);
    try testing.expectEqual(@as(u32, 4), b_pool.count);
    try testing.expectEqual(@as(u32, 5), a_pool.count);
    for (v6_txs) |s| try testing.expect(a_pool.contains_wtxid(s.id.to_digest_ids()));
    for (v5_txs) |s| try testing.expect(b_pool.contains_wtxid(s.id.to_digest_ids()));
    try testing.expect(b_pool.get(digest.ids(&conf_tx).txid) == null);
}

test "v2_relay_link: init_from_negotiated gates on ALPN and cap_tx_relay" {
    const a_link = try std.heap.page_allocator.create(relay_link.Trial);
    defer std.heap.page_allocator.destroy(a_link);
    const b_link = try std.heap.page_allocator.create(relay_link.Trial);
    defer std.heap.page_allocator.destroy(b_link);

    const no_cap = try a_link.init_from_negotiated(
        .initiator,
        v2.alpn_current,
        v2.handshake.cap_header_sync,
        .{},
        1,
        0xaa,
        1_000,
    );
    try testing.expect(!no_cap and !a_link.is_enabled());
    const bad_alpn = try a_link.init_from_negotiated(
        .initiator,
        "zakura/p2p-v2/4",
        v2_relay.cap_tx_relay,
        .{},
        1,
        0xaa,
        1_000,
    );
    try testing.expect(!bad_alpn and !a_link.is_enabled());

    const ok_a = try a_link.init_from_negotiated(
        .initiator,
        v2.alpn_current,
        v2.handshake.cap_header_sync | v2_relay.cap_tx_relay,
        .{},
        11,
        0xaa,
        1_000,
    );
    const ok_b = try b_link.init_from_negotiated(
        .responder,
        v2.alpn_current,
        v2.handshake.cap_header_sync | v2_relay.cap_tx_relay,
        .{},
        0,
        0xbb,
        1_000,
    );
    try testing.expect(ok_a and ok_b and a_link.is_enabled() and b_link.is_enabled());
}

test "v2_relay_link: split handoff with coalesced Hello and stream reset auto_reopen" {
    const b_node = try ServiceNode.create(0x6666);
    defer b_node.destroy();
    const b_link = try std.heap.page_allocator.create(relay_link.Trial);
    defer std.heap.page_allocator.destroy(b_link);
    try b_link.init(.{ .role = .responder }, 1_000);

    const Peer = TestMuxPeer(16, 4096);
    const a_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(a_mux);
    const b_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(b_mux);
    try a_mux.init(.client, 16);
    try b_mux.init(.server, 16);

    const s_sid = try a_mux.mux.open_stream(.bidi);
    const d_sid = try a_mux.mux.open_stream(.bidi);
    var sp: [21]u8 = undefined;
    var dp: [21]u8 = undefined;
    _ = try v2_relay.wire.encode_session_prelude(&sp, .{
        .stream_kind = v2_relay.state_stream_kind,
        .stream_version = v2_relay.state_stream_version,
        .max_frame_bytes = v2_relay.state_frame_cap,
        .wire_id = 42,
    });
    _ = try v2_relay.wire.encode_session_prelude(&dp, .{
        .stream_kind = v2_relay.data_stream_kind,
        .stream_version = v2_relay.data_stream_version,
        .max_frame_bytes = v2_relay.data_frame_cap,
        .wire_id = 42,
    });
    var hello_buf: [64]u8 = undefined;
    const hello = try v2_relay.wire.encode_hello_frame(
        &hello_buf,
        .{ .serves = 16, .max_tx_bytes = v2_relay.wire.max_tx_bytes },
        v2_relay.state_frame_cap,
    );
    _ = try a_mux.mux.write_stream(s_sid, sp[0..16]);
    _ = try a_mux.flush_packets_to(b_mux, 1200);
    var pre_tmp: [32]u8 = undefined;
    const rd = try b_mux.mux.read_stream(s_sid, &pre_tmp);
    const pre_len = v2.codec.stream_prelude_min_bytes;
    const dec_s = try v2.codec.decode_stream_prelude(pre_tmp[0..pre_len]);
    try b_link.accept_handoff(.{
        .stream_id = s_sid,
        .prelude = dec_s,
        .tail = pre_tmp[pre_len..rd.bytes],
        .fin = rd.fin,
    }, 1_100);
    _ = try a_mux.mux.write_stream(s_sid, sp[16..21]);
    _ = try a_mux.mux.write_stream(s_sid, hello);
    _ = try a_mux.flush_packets_to(b_mux, 1200);
    try b_link.pump(&b_node.svc, &b_mux.mux, 1_120, test_wall_time, false);
    try testing.expect(!b_link.is_active());

    _ = try a_mux.mux.write_stream(d_sid, &dp);
    _ = try a_mux.flush_packets_to(b_mux, 1200);
    try b_link.admit_peer_stream(d_sid, 1_140);
    try b_link.pump(&b_node.svc, &b_mux.mux, 1_140, test_wall_time, false);
    try testing.expect(b_link.is_active());
    try testing.expectEqual(@as(u16, 16), b_link.relay.peer_hello.?.serves);

    try a_mux.mux.reset_stream(d_sid, v2_relay.close_neutral);
    _ = try a_mux.flush_packets_to(b_mux, 1200);
    try b_link.pump(&b_node.svc, &b_mux.mux, 1_200, test_wall_time, false);
    try testing.expectEqual(relay_link.Phase.awaiting_streams, b_link.phase());
    try testing.expectEqual(@as(u32, 1), b_link.stats().reopens);
}

test "v2_relay_link: invalid candidate tx rejected through Service and Production startup init" {
    const a_node = try ServiceNode.create(0x7777);
    defer a_node.destroy();
    const b_node = try ServiceNode.create(0x8888);
    defer b_node.destroy();
    _ = try a_node.svc.generate(2, test_wall_time);
    try b_node.replicate_from(a_node, 1, 2);

    const Peer = TestMuxPeer(8, 4096);
    const a_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(a_mux);
    const b_mux = try testing.allocator.create(Peer);
    defer testing.allocator.destroy(b_mux);
    try a_mux.init(.client, 8);
    try b_mux.init(.server, 8);

    const a_link = try std.heap.page_allocator.create(relay_link.Trial);
    defer std.heap.page_allocator.destroy(a_link);
    const b_link = try std.heap.page_allocator.create(relay_link.Trial);
    defer std.heap.page_allocator.destroy(b_link);
    try a_link.init(.{ .role = .initiator, .wire_id = 3 }, 1_000);
    try b_link.init(.{ .role = .responder }, 1_000);

    var ctx = ServicePairCtx(Peer){
        .a_node = a_node,
        .b_node = b_node,
        .a_link = a_link,
        .b_link = b_link,
        .a_mux = a_mux,
        .b_mux = b_mux,
    };
    try ctx.pump(512, 16);
    try testing.expect(a_link.is_active() and b_link.is_active());

    // Inject an invalid tx (missing coin) directly into Alice's pool to prove
    // Bob's `Adapter.pump` never bypasses `svc.submit` validation.
    var bad_buf: [256]u8 = undefined;
    const bad_raw = try build_v4_spend([_]u8{0xee} ** 32, 0, 1_000_000, 150, &.{}, &bad_buf);
    _ = try a_node.svc.pending.pool.insert_bytes(bad_raw, .{}, 1);
    try ctx.pump(512, 24);
    try testing.expectEqual(@as(u32, 0), b_node.svc.pending.pool.count);
    try testing.expectEqual(@as(u32, 0), b_link.stats().txs_admitted);
    try testing.expect(b_link.stats().txs_rejected_uncached >= 1);

    // Production adapter initializes cleanly in startup page_allocator memory.
    const prod = try std.heap.page_allocator.create(relay_link.Production);
    defer std.heap.page_allocator.destroy(prod);
    try prod.init(.{ .role = .initiator, .wire_id = 1 }, 1_000);
    try testing.expect(prod.is_enabled());
    try testing.expectEqual(relay_link.Phase.opening, prod.phase());
}
