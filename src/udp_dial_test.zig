//! Deterministic integration and fault tests for `src/udp_dial.zig`.
//!
//! Exercises production API contracts, continuous block following and 25 s keepalive survival
//! over real `udp_hub.Core(node.Trial)`, failover across multiple configured seeds, wrong-key
//! fail-closed quarantine, blackhole idle-timeout tip preservation, optional bidirectional TX
//! relay over real hybrid QUIC (`v2_link.enable_relay`), fatal vs nonfatal error separation,
//! and seeded packet-loss/duplicate simulation. Zero OS sockets, zero OS RNG, zero file I/O.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const c = @import("codec.zig");
const tx = @import("transaction.zig");
const index = @import("index.zig");
const journal = @import("journal.zig");
const node = @import("node.zig");
const regtest = @import("regtest.zig");
const service = @import("service.zig");
const txpool = @import("txpool.zig");
const quic = @import("quic.zig");
const quic_tls = @import("quic_tls.zig");
const listener = @import("quic_listener.zig");
const udp_hub = @import("udp_hub.zig");
const udp_dial = @import("udp_dial.zig");
const v2 = @import("v2_link.zig");
const v2_relay_link = @import("v2_relay_link.zig");

const TrialHost = node.Trial;
const TrialService = service.Trial;
const TrialHub = udp_hub.Core(TrialHost);
const TrialDial = udp_dial.Core(TrialHost);
const page_alloc = std.heap.page_allocator;
const test_wall_sec: u64 = 1_800_000_000;
const client_udp_port: u16 = 49_001;

const NodeBox = struct {
    host_mem: TrialHost.Memory,
    svc_mem: service.Memory,
    staged: [256 * 1024]u8,
    durable: [256 * 1024]u8,
    store: journal.FaultStore,
    host: TrialHost,
    svc: TrialService,
    identity: quic_tls.ZakuraIdentity,

    fn create(id_byte: u8) !*NodeBox {
        assert(id_byte != 0);
        const box = try page_alloc.create(NodeBox);
        errdefer page_alloc.destroy(box);
        box.store = journal.FaultStore.init(&box.staged, &box.durable);
        const h = &box.host;
        const s = &box.svc;
        const id = &box.identity;
        try h.open(&box.host_mem, &box.store, .regtest, @splat(id_byte), test_wall_sec);
        try s.init(h, &box.svc_mem, 0x1000 + @as(u64, id_byte));
        try id.init_in_place(@splat(id_byte));
        assert(!h.stopped and h.catalog.height == 0);
        return box;
    }

    fn destroy(self: *NodeBox) void {
        const id = &self.identity;
        id.wipe();
        assert(id.ed25519_seed[0] == 0);
        assert(self.staged.len == 256 * 1024);
        page_alloc.destroy(self);
    }

    fn mine(self: *NodeBox, count: u32, tag_base: u64) !void {
        assert(count > 0 and count <= 16);
        const h = &self.host;
        const s = &self.svc;
        var buf: [1024]u8 = undefined;
        for (0..count) |i| {
            const raw = try regtest.candidate(&h.head, .{
                .nonce = tag_base + i,
                .tag = tag_base + i,
            }, &buf);
            try s.accept(raw, @intCast(test_wall_sec + (h.catalog.height + 1) * 75));
        }
        assert(s.pending.stamp.same(h.index.stamp));
    }

    fn copy_blocks_from(self: *NodeBox, src: *const NodeBox, up_to: u32) !void {
        const dst_h = &self.host;
        const dst_s = &self.svc;
        const src_h = &src.host;
        assert(up_to <= src_h.catalog.height);
        for (dst_h.catalog.height + 1..up_to + 1) |h_idx| {
            const raw = try src_h.catalog.at(@intCast(h_idx));
            try dst_s.accept(raw, @intCast(test_wall_sec + h_idx * 75));
        }
        assert(dst_h.catalog.height == up_to);
    }

    fn seed_op_true_utxos(self: *NodeBox, txid: c.Hash, count: u32, amount: u64) !void {
        assert(count > 0 and count <= 4);
        const h = &self.host;
        const s = &self.svc;
        assert(h.catalog.height >= 1);
        try h.index.begin(h.index.stamp);
        for (0..count) |i| {
            try h.index.insert(index.outpoint(txid, @intCast(i)), .{
                .amount = @intCast(amount),
                .height = 1,
                .coinbase = false,
                .script = &.{0x51},
            });
        }
        h.index.publish(h.head.chain.tip);
        h.head.balances[0] += @as(i64, @intCast(amount)) * @as(i64, @intCast(count));
        s.pending.stamp = h.index.stamp;
        assert(s.pending.stamp.same(h.index.stamp));
    }
};

const HubPeer = struct {
    port: u16,
    box: *NodeBox,
    hub: *TrialHub,
    blackholed: bool = false,
};

fn step_dial_and_hubs(
    dial: *TrialDial,
    hubs: []const HubPeer,
    now_us: u64,
    rng: std.Random,
) !void {
    assert(hubs.len > 0 and hubs.len <= 4);
    var wire: [quic.mtu]u8 = undefined;
    const now_sec = test_wall_sec + now_us / std.time.us_per_s;
    for (0..8) |_| {
        const dg = try dial.next(&wire, now_us, now_sec, rng) orelse break;
        for (hubs) |hp| {
            if (hp.port == dg.port and !hp.blackholed) {
                const h = &hp.box.host;
                try hp.hub.receive(h, client_udp_port, dg.bytes, now_us, rng);
                break;
            }
        }
    }
    for (hubs) |hp| {
        const h = &hp.box.host;
        for (0..8) |_| {
            const dg = try hp.hub.next(h, &wire, now_us) orelse break;
            if (!hp.blackholed and dg.port == client_udp_port) {
                try dial.receive(hp.port, dg.bytes, now_us, rng);
            }
        }
    }
    assert(dial.seed_count() <= udp_dial.max_seeds);
}

fn pump_until_height(
    dial: *TrialDial,
    dial_box: *NodeBox,
    hubs: []const HubPeer,
    target_height: u32,
    now_us: *u64,
    rng: std.Random,
    max_steps: u32,
) !void {
    assert(max_steps > 0);
    const dh = &dial_box.host;
    for (0..max_steps) |_| {
        now_us.* += 25_000;
        try step_dial_and_hubs(dial, hubs, now_us.*, rng);
        if (dh.catalog.height >= target_height) return;
    }
    assert(dh.catalog.height <= target_height);
}

const RelayServer = struct {
    mem: quic.Memory,
    srv: listener.Server,
    link: v2.Link(TrialHost),
    relay: v2_relay_link.Trial,
    box: *NodeBox,
    port: u16,
    started: bool,
    promoted: bool,
    inbox: [quic.max_datagram]u8,

    fn create(box: *NodeBox, port: u16) !*RelayServer {
        assert(port != 0);
        const rs = try page_alloc.create(RelayServer);
        rs.box = box;
        rs.port = port;
        rs.started = false;
        rs.promoted = false;
        const rel = &rs.relay;
        rel.disable();
        @memset(&rs.inbox, 0);
        assert(!rs.started and !rs.promoted);
        return rs;
    }

    fn destroy(self: *RelayServer) void {
        if (self.promoted) {
            const lnk = &self.link;
            lnk.close_local();
        }
        if (self.started) {
            const s = &self.srv;
            s.clear();
        }
        assert(self.port != 0);
        page_alloc.destroy(self);
    }

    fn receive_dg(self: *RelayServer, data: []const u8, now_us: u64, rng: std.Random) !void {
        assert(data.len > 0 and data.len <= self.inbox.len);
        @memcpy(self.inbox[0..data.len], data);
        const s = &self.srv;
        if (!self.started) {
            var ent: listener.Entropy = undefined;
            ent.fill(rng);
            defer ent.clear();
            try s.init(&self.mem, &self.box.identity, &ent, self.inbox[0..data.len], now_us);
            self.started = true;
        } else {
            try s.receive(self.inbox[0..data.len], now_us);
        }
        try self.maybe_promote(now_us, rng);
        assert(self.started);
    }

    fn maybe_promote(self: *RelayServer, now_us: u64, rng: std.Random) !void {
        if (!self.started or self.promoted) return;
        const s = &self.srv;
        const t = &s.transport;
        const sess = &s.session;
        if (!t.confirmed) return;
        var nonce: [32]u8 = undefined;
        rng.bytes(&nonce);
        const lnk = &self.link;
        try lnk.init(&self.box.host, .{
            .role = .responder,
            .mode = .serve,
            .local_node_id = self.box.identity.node_id,
            .remote_node_id = sess.peer_node_id().?,
            .local_nonce = nonce,
            .alpn = sess.negotiated_alpn().?,
        }, now_us / 1000);
        lnk.enable_relay(&self.box.svc, &self.relay);
        self.promoted = true;
        assert(lnk.relay_enabled());
    }

    fn step_send(self: *RelayServer, out: *[quic.mtu]u8, now_us: u64) !?[]const u8 {
        if (!self.started) return null;
        const s = &self.srv;
        const t = &s.transport;
        try t.tick(now_us);
        if (self.promoted) {
            const lnk = &self.link;
            const now_sec = test_wall_sec + now_us / std.time.us_per_s;
            try lnk.pump(&self.box.host, &t.mux, now_us / 1000, now_sec);
        }
        assert(self.started);
        return try s.send(out, now_us);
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

test "Dial Production contract and exact required method signatures" {
    try testing.expect(udp_dial.Datagram == udp_hub.Datagram);
    comptime {
        const Svc = service.Production;
        const init_fn: *const fn (
            *udp_dial.Dial,
            *Svc,
            *const quic_tls.ZakuraIdentity,
            u64,
        ) udp_dial.Error!void = &udp_dial.Dial.init;
        const add_fn: *const fn (*udp_dial.Dial, u16, [32]u8) udp_dial.Error!void =
            &udp_dial.Dial.add;
        const claims_fn: *const fn (*const udp_dial.Dial, u16) bool = &udp_dial.Dial.claims;
        const recv_fn: *const fn (
            *udp_dial.Dial,
            u16,
            []const u8,
            u64,
            std.Random,
        ) udp_dial.Error!void = &udp_dial.Dial.receive;
        const next_fn: *const fn (
            *udp_dial.Dial,
            *[quic.mtu]u8,
            u64,
            u64,
            std.Random,
        ) udp_dial.Error!?udp_dial.Datagram = &udp_dial.Dial.next;
        const ann_fn: *const fn (*udp_dial.Dial, txpool.Ids) void = &udp_dial.Dial.announce;
        const ddl_fn: *const fn (*const udp_dial.Dial) ?u64 = &udp_dial.Dial.next_deadline_us;
        const port_fn: *const fn (*const udp_dial.Dial) ?u16 = &udp_dial.Dial.active_port;
        const clr_fn: *const fn (*udp_dial.Dial) void = &udp_dial.Dial.clear;
        _ = .{ init_fn, add_fn, claims_fn, recv_fn, next_fn, ann_fn, ddl_fn, port_fn, clr_fn };
    }
}

test "continuous following, 25s keepalive survival, live tip advance, and failover over udp_hub" {
    const box_a = try NodeBox.create(0x11);
    defer box_a.destroy();
    const box_b = try NodeBox.create(0x12);
    defer box_b.destroy();
    const dial_box = try NodeBox.create(0x13);
    defer dial_box.destroy();

    try box_a.mine(4, 100);
    try box_b.copy_blocks_from(box_a, 4);

    const hub_a = try page_alloc.create(TrialHub);
    defer page_alloc.destroy(hub_a);
    hub_a.init(&box_a.host, &box_a.identity);
    defer hub_a.clear();

    const hub_b = try page_alloc.create(TrialHub);
    defer page_alloc.destroy(hub_b);
    hub_b.init(&box_b.host, &box_b.identity);
    defer hub_b.clear();

    const dial = try page_alloc.create(TrialDial);
    defer page_alloc.destroy(dial);
    try dial.init(&dial_box.svc, &dial_box.identity, 0x7a6b_6469_6101);
    defer dial.clear();

    try dial.add(41_001, box_a.identity.node_id);
    try dial.add(41_002, box_b.identity.node_id);
    try testing.expectEqual(@as(u16, 2), dial.seed_count());
    try testing.expect(dial.active_port() == null);

    var prng = std.Random.DefaultPrng.init(0x7a6b_6469_6101);
    const rng = prng.random();
    var hubs = [_]HubPeer{
        .{ .port = 41_001, .box = box_a, .hub = hub_a },
        .{ .port = 41_002, .box = box_b, .hub = hub_b },
    };
    var now_us: u64 = 100_000;

    // 1. Sync blocks 1..4 from seed A; verify ONE active outbound peer and refreshed service stamp.
    try pump_until_height(dial, dial_box, &hubs, 4, &now_us, rng, 600);
    const dh = &dial_box.host;
    const ds = &dial_box.svc;
    try testing.expectEqual(@as(u32, 4), dh.catalog.height);
    try testing.expectEqual(@as(?u16, 41_001), dial.active_port());
    try testing.expect(dial.claims(41_001) and !dial.claims(41_002));
    try testing.expectEqual(@as(u32, 1), hub_a.count());
    try testing.expectEqual(@as(u32, 0), hub_b.count());
    try testing.expect(ds.pending.stamp.same(dh.index.stamp));
    // Stock udp_hub does not advertise cap_tx_relay yet: dial gracefully runs without relay.
    try testing.expect(!dial.relay_active());

    // 2. Survive 25 s of quiet time (> 15 s hub idle timeout) via 5 s keepalive PING/ACK!
    const quiet_end = now_us + 25 * std.time.us_per_s;
    while (now_us < quiet_end) {
        now_us += 250_000;
        try step_dial_and_hubs(dial, &hubs, now_us, rng);
    }
    try testing.expectEqual(@as(?u16, 41_001), dial.active_port());
    try testing.expectEqual(@as(u64, 0), dial.stats().timeouts);
    try testing.expectEqual(@as(u32, 1), hub_a.count());

    // 3. Live tip advance on hub_a (4 -> 5): dial follows block 5 on the SAME session!
    try box_a.mine(1, 200);
    try box_b.copy_blocks_from(box_a, 5);
    try box_b.mine(1, 300);
    try pump_until_height(dial, dial_box, &hubs, 5, &now_us, rng, 400);
    try testing.expectEqual(@as(u32, 5), dh.catalog.height);
    try testing.expectEqual(@as(?u16, 41_001), dial.active_port());
    const tip5 = dh.catalog.tip();

    // 4. Disconnect & blackhole hub_a: dial preserves tip 5, fails over to hub_b, syncs block 6!
    hub_a.clear();
    hubs[0].blackholed = true;
    const expire_target = now_us + udp_dial.idle_timeout_us + 2 * std.time.us_per_s;
    while (now_us < expire_target) {
        now_us += 500_000;
        try step_dial_and_hubs(dial, &hubs, now_us, rng);
    }
    try testing.expectEqual(@as(u32, 5), dh.catalog.height);
    try testing.expectEqualSlices(u8, &tip5, &dh.catalog.tip());

    try pump_until_height(dial, dial_box, &hubs, 6, &now_us, rng, 800);
    try testing.expectEqual(@as(u32, 6), dh.catalog.height);
    try testing.expectEqual(@as(?u16, 41_002), dial.active_port());
    try testing.expectEqualSlices(u8, &box_b.host.catalog.tip(), &dh.catalog.tip());
    try testing.expect(ds.pending.stamp.same(dh.index.stamp));
}

test "wrong remote key quarantined with failover; idle timeout preserves tip and resumes" {
    const bad_box = try NodeBox.create(0x21);
    defer bad_box.destroy();
    const good_box = try NodeBox.create(0x22);
    defer good_box.destroy();
    const dial_box = try NodeBox.create(0x23);
    defer dial_box.destroy();

    try good_box.mine(4, 400);

    const hub_bad = try page_alloc.create(TrialHub);
    defer page_alloc.destroy(hub_bad);
    hub_bad.init(&bad_box.host, &bad_box.identity);
    defer hub_bad.clear();

    const hub_good = try page_alloc.create(TrialHub);
    defer page_alloc.destroy(hub_good);
    hub_good.init(&good_box.host, &good_box.identity);
    defer hub_good.clear();

    const dial = try page_alloc.create(TrialDial);
    defer page_alloc.destroy(dial);
    try dial.init(&dial_box.svc, &dial_box.identity, 0x7a6b_6469_6102);
    defer dial.clear();

    // Seed 1 expects a DIFFERENT key than bad_box actually serves -> TLS PeerIdMismatch!
    const expected_other: [32]u8 = @splat(0x77);
    try dial.add(42_001, expected_other);
    try dial.add(42_002, good_box.identity.node_id);

    var prng = std.Random.DefaultPrng.init(0x7a6b_6469_6102);
    const rng = prng.random();
    var hubs = [_]HubPeer{
        .{ .port = 42_001, .box = bad_box, .hub = hub_bad },
        .{ .port = 42_002, .box = good_box, .hub = hub_good },
    };
    var now_us: u64 = 100_000;

    // Dial fails closed on Seed 1 key mismatch, quarantines it, and syncs height 4 from Seed 2.
    try pump_until_height(dial, dial_box, &hubs, 4, &now_us, rng, 900);
    const dh = &dial_box.host;
    try testing.expectEqual(@as(u32, 4), dh.catalog.height);
    try testing.expect(dial.stats().key_mismatches >= 1);
    try testing.expectEqual(@as(?u16, 42_002), dial.active_port());
    const tip4 = dh.catalog.tip();

    // Blackhole Seed 2 past idle_timeout_us: dial drops cleanly and preserves committed tip 4!
    hubs[1].blackholed = true;
    now_us += udp_dial.idle_timeout_us + 1_000_000;
    try step_dial_and_hubs(dial, &hubs, now_us, rng);
    try testing.expect(dial.active_port() == null);
    try testing.expect(dial.stats().timeouts >= 1);
    try testing.expectEqual(@as(u32, 4), dh.catalog.height);
    try testing.expectEqualSlices(u8, &tip4, &dh.catalog.tip());

    // Recover Seed 2 with block 5 and advance past backoff: dial reconnects and follows block 5!
    hub_good.clear();
    hubs[1].blackholed = false;
    try good_box.mine(1, 500);
    if (dial.next_deadline_us()) |d| {
        if (d > now_us) now_us = d + 10_000;
    }
    try pump_until_height(dial, dial_box, &hubs, 5, &now_us, rng, 800);
    try testing.expectEqual(@as(u32, 5), dh.catalog.height);
    try testing.expectEqualSlices(u8, &good_box.host.catalog.tip(), &dh.catalog.tip());
}

test "optional TX relay negotiation and bidirectional real transaction relay over QUIC" {
    const srv_box = try NodeBox.create(0x31);
    defer srv_box.destroy();
    const dial_box = try NodeBox.create(0x32);
    defer dial_box.destroy();

    try srv_box.mine(2, 600);
    const r_srv = try RelayServer.create(srv_box, 43_001);
    defer r_srv.destroy();

    const dial = try page_alloc.create(TrialDial);
    defer page_alloc.destroy(dial);
    try dial.init(&dial_box.svc, &dial_box.identity, 0x7a6b_6469_6103);
    defer dial.clear();
    try dial.add(43_001, srv_box.identity.node_id);

    var prng = std.Random.DefaultPrng.init(0x7a6b_6469_6103);
    const rng = prng.random();
    var wire: [quic.mtu]u8 = undefined;
    var now_us: u64 = 100_000;

    // 1. Connect over real hybrid QUIC, sync blocks 1..2, and negotiate cap_tx_relay!
    const dh = &dial_box.host;
    for (0..600) |_| {
        now_us += 25_000;
        const now_sec = test_wall_sec + now_us / std.time.us_per_s;
        for (0..8) |_| {
            const dg = try dial.next(&wire, now_us, now_sec, rng) orelse break;
            try r_srv.receive_dg(dg.bytes, now_us, rng);
        }
        for (0..8) |_| {
            const bytes = try r_srv.step_send(&wire, now_us) orelse break;
            try dial.receive(r_srv.port, bytes, now_us, rng);
        }
        if (dh.catalog.height == 2 and dial.relay_active()) break;
    }
    try testing.expectEqual(@as(u32, 2), dh.catalog.height);
    try testing.expect(dial.relay_active());
    try testing.expect(r_srv.link.relay_active());

    // 2. Seed matching OP_TRUE UTXOs on both nodes and relay real signed v4 txs both ways!
    const utxo_txid: c.Hash = @splat(0x42);
    try srv_box.seed_op_true_utxos(utxo_txid, 2, 100_000);
    try dial_box.seed_op_true_utxos(utxo_txid, 2, 100_000);

    var tx1_buf: [256]u8 = undefined;
    const tx1_raw = try build_v4_spend(utxo_txid, 0, 80_000, 100, &tx1_buf);
    const r1 = try dial_box.svc.submit(tx1_raw, @intCast(test_wall_sec + 200));
    dial.announce(r1.ids);
    try testing.expect(dial.stats().announcements_sent >= 1);

    var tx2_buf: [256]u8 = undefined;
    const tx2_raw = try build_v4_spend(utxo_txid, 1, 75_000, 100, &tx2_buf);
    const r2 = try srv_box.svc.submit(tx2_raw, @intCast(test_wall_sec + 200));
    _ = r_srv.link.announce_tx(r2.ids);

    for (0..400) |_| {
        now_us += 25_000;
        const now_sec = test_wall_sec + now_us / std.time.us_per_s;
        for (0..8) |_| {
            const dg = try dial.next(&wire, now_us, now_sec, rng) orelse break;
            try r_srv.receive_dg(dg.bytes, now_us, rng);
        }
        for (0..8) |_| {
            const bytes = try r_srv.step_send(&wire, now_us) orelse break;
            try dial.receive(r_srv.port, bytes, now_us, rng);
        }
        const srv_has_1 = srv_box.svc.pending.pool.contains_wtxid(r1.ids);
        const cli_has_2 = dial_box.svc.pending.pool.contains_wtxid(r2.ids);
        if (srv_has_1 and cli_has_2) break;
    }
    try testing.expect(srv_box.svc.pending.pool.contains_wtxid(r1.ids));
    try testing.expect(dial_box.svc.pending.pool.contains_wtxid(r2.ids));
}

test "validation, ingress isolation, clear, fatal host errors, and seeded loss simulation" {
    const srv_box = try NodeBox.create(0x41);
    defer srv_box.destroy();
    const dial_box = try NodeBox.create(0x42);
    defer dial_box.destroy();
    try srv_box.mine(4, 700);

    const hub = try page_alloc.create(TrialHub);
    defer page_alloc.destroy(hub);
    hub.init(&srv_box.host, &srv_box.identity);
    defer hub.clear();

    const dial = try page_alloc.create(TrialDial);
    defer page_alloc.destroy(dial);
    try dial.init(&dial_box.svc, &dial_box.identity, 0x7a6b_6469_6104);
    defer dial.clear();

    // 1. Seed validation rejects port 0, zero id, self identity, and conflicting port.
    try testing.expectError(error.InvalidPort, dial.add(0, srv_box.identity.node_id));
    try testing.expectError(error.InvalidNodeId, dial.add(44_001, @splat(0)));
    try testing.expectError(error.SelfNodeId, dial.add(44_001, dial_box.identity.node_id));
    try dial.add(44_001, srv_box.identity.node_id);
    try testing.expectError(error.EndpointConflict, dial.add(44_001, @splat(0x99)));

    // 2. Seeded packet-loss (5%), duplicates (5%), and unclaimed-port noise converge cleanly.
    var prng = std.Random.DefaultPrng.init(0x7a6b_6469_6104);
    const rng = prng.random();
    var wire: [quic.mtu]u8 = undefined;
    var now_us: u64 = 100_000;
    const dh = &dial_box.host;
    const sh = &srv_box.host;

    try dial.receive(49_999, "garbage", now_us, rng);
    try testing.expectEqual(@as(u64, 1), dial.stats().dropped_ingress);

    for (0..1_200) |_| {
        now_us += 25_000;
        const now_sec = test_wall_sec + now_us / std.time.us_per_s;
        if (rng.intRangeLessThan(u8, 0, 16) == 0) {
            const nlen = rng.intRangeAtMost(usize, 1, 64);
            rng.bytes(wire[0..nlen]);
            try dial.receive(49_998, wire[0..nlen], now_us, rng);
        }
        for (0..6) |_| {
            const dg = try dial.next(&wire, now_us, now_sec, rng) orelse break;
            const roll = rng.intRangeLessThan(u8, 0, 20);
            if (roll == 0) continue;
            try hub.receive(sh, client_udp_port, dg.bytes, now_us, rng);
            if (roll == 1) try hub.receive(sh, client_udp_port, dg.bytes, now_us, rng);
        }
        for (0..6) |_| {
            const dg = try hub.next(sh, &wire, now_us) orelse break;
            const roll = rng.intRangeLessThan(u8, 0, 20);
            if (roll == 0) continue;
            try dial.receive(44_001, dg.bytes, now_us, rng);
            if (roll == 1) try dial.receive(44_001, dg.bytes, now_us, rng);
        }
        if (dh.catalog.height == 4) break;
    }
    try testing.expectEqual(@as(u32, 4), dh.catalog.height);
    try testing.expectEqualSlices(u8, &sh.catalog.tip(), &dh.catalog.tip());

    // 3. clear() wipes active session while preserving committed tip and seeds.
    dial.clear();
    try testing.expect(dial.active_port() == null);
    try testing.expect(!dial.claims(44_001));
    try testing.expectEqual(@as(u32, 4), dh.catalog.height);
    try testing.expectEqual(@as(u16, 1), dial.seed_count());

    // 4. Fatal host errors escape immediately fail-closed.
    dh.stopped = true;
    try testing.expectError(
        error.RecoveryRequired,
        dial.next(&wire, now_us, test_wall_sec, rng),
    );
    try testing.expectError(
        error.RecoveryRequired,
        dial.receive(44_001, "x", now_us, rng),
    );
    dh.stopped = false;
    dh.network = .testnet;
    try testing.expectError(error.WrongNetwork, dial.next(&wire, now_us, test_wall_sec, rng));
    try testing.expectError(error.WrongNetwork, dial.receive(44_001, "x", now_us, rng));
    dh.network = .regtest;
}
