//! Deterministic tests for `relay_driver.zig`:
//! - Comptime API & bounds verification for `Relay(node.Production)` and `Relay(node.Trial)`
//! - Two-peer regtest end-to-end sync, one-shot post-sync `mempool`, v4 parent-child admission,
//!   announcement fanout and deduplication, `tick()`/`more()` flushing, and continuous
//!   block-`inv` re-query + mempool confirmation without duplicate `mempool` requests
//! - Bounded `.{ .follow = target }` completion semantics and `ShortChain` failure
//! - Mixed `getdata` (blocks + unconfirmed tx + confirmed tx + missing items) and mixed `inv`
//! - Competing fork reorg via block `inv` and `inv`/`headers` race recovery
//! - Real Mainnet v4, v5, and v6 transactions from `fixtures/nu7.zref` (loaded at runtime in
//!   tests only) with full consensus + Groth16 + Halo 2 admission, ZIP 239 `MSG_WTX` witness
//!   malleation rejection & non-blocking valid recovery, pre-NU5 / pre-ZIP-239 / `relay=false`
//! - Negative/misbehavior checks, `notfound` routing, timeouts, `indexed=false`, and seeded fuzz
const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const block = @import("../../consensus/root.zig").block;
const headers = @import("../../consensus/root.zig").headers;
const pools = @import("../../state/root.zig").pools;
const idx = @import("../../state/root.zig").index;
const ledger = @import("../../state/root.zig").ledger;
const book = @import("../../storage/root.zig").catalog;
const branch = @import("../../node/root.zig").branch;
const node = @import("../../node/root.zig").host;
const journal = @import("../../storage/root.zig").journal;
const regtest = @import("../../node/root.zig").regtest;
const wire = @import("../../wire/root.zig").legacy;
const peer = @import("peer.zig");
const sync = @import("sync.zig");
const driver = @import("driver.zig");
const tx_relay = @import("tx_relay.zig");
const service = @import("../../node/root.zig").service;
const reference = @import("../../testing/root.zig").reference;
const Random = @import("../../common/root.zig").seed.Random;
const relay_driver = @import("relay_driver.zig");

const now_sec: u32 = 1_800_000_000;
const disk_bytes: u32 = 128 * 1024;
const max_steps: u32 = 2_000;

const RegtestPeer = struct {
    host: node.Trial,
    host_mem: node.Trial.Memory,
    svc: service.Trial,
    svc_mem: service.Memory,
    proto: relay_driver.Trial,
    out: driver.Buffer,
    staged: [disk_bytes]u8,
    durable: [disk_bytes]u8,
    disk: journal.FaultStore,

    fn open(self: *RegtestPeer, seed: u64, role: driver.Role, nonce: u64, port: u16) !void {
        self.disk = journal.FaultStore.init(&self.staged, &self.durable);
        try self.host.open(&self.host_mem, &self.disk, .regtest, @splat(1), now_sec);
        try self.seed_spendable_utxos();
        try self.svc.init(&self.host, &self.svc_mem, seed);
        self.proto.init(&self.svc, role, nonce, port);
    }

    fn seed_spendable_utxos(self: *RegtestPeer) !void {
        try self.host.index.begin(self.host.index.stamp);
        for (0..4) |n| {
            try self.host.index.insert(idx.outpoint(seed_utxo_txid, @intCast(n)), .{
                .amount = 100_000_000,
                .height = 1,
                .coinbase = false,
                .script = &.{0x51},
            });
            self.host.head.balances[0] += 100_000_000;
        }
        self.host.index.publish(self.host.head.chain.tip);
    }
};

const seed_utxo_txid: c.Hash = @splat(0x42);

const QueueItem = struct {
    to_b: bool,
    len: u32,
    bytes: [peer.max_frame]u8,
};

const WireBus = struct {
    items: [16]QueueItem = undefined,
    head: u32 = 0,
    count: u32 = 0,
    clock: driver.Clock = .{ .ms = 100, .seconds = now_sec },
    inbox: [peer.max_frame]u8 = undefined,
    frames_delivered: u32 = 0,

    fn push(self: *WireBus, net: rules.Network, to_b: bool, msg: peer.Message) !void {
        assert(self.count < self.items.len);
        const slot = (self.head + self.count) % @as(u32, @intCast(self.items.len));
        const encoded = try msg.encode(net, &self.items[slot].bytes);
        self.items[slot].to_b = to_b;
        self.items[slot].len = @intCast(encoded.len);
        self.count += 1;
    }

    fn pop(self: *WireBus) ?*const QueueItem {
        if (self.count == 0) return null;
        const item = &self.items[self.head];
        self.head = (self.head + 1) % @as(u32, @intCast(self.items.len));
        self.count -= 1;
        return item;
    }

    fn decode_frame(self: *WireBus, net: rules.Network, raw: []const u8) !wire.Frame {
        var dec = peer.Decoder.init(net, &self.inbox);
        var off: usize = 0;
        while (off < raw.len) {
            const dst = dec.writable();
            const n = @min(dst.len, raw.len - off);
            @memcpy(dst[0..n], raw[off..][0..n]);
            off += n;
            if (try dec.received(@intCast(n))) break;
        }
        try testing.expectEqual(raw.len, off);
        return try dec.frame();
    }
};

fn fanout_announcement(
    comptime Host: type,
    owner: *service.Service(Host),
    peers: []const *relay_driver.Relay(Host),
) void {
    for (owner.drain_announcements()) |ids| {
        const entry = owner.raw_transaction(ids.txid) orelse unreachable;
        const tx_id = tx_relay.TxId.from_pool_entry(&entry);
        for (peers) |p| p.announce(tx_id);
    }
}

fn deliver_one(
    bus: *WireBus,
    a: *RegtestPeer,
    b: *RegtestPeer,
    item: *const QueueItem,
    auto_fanout: bool,
) !void {
    const target = if (item.to_b) b else a;
    const frame = try bus.decode_frame(.regtest, item.bytes[0..item.len]);
    bus.clock.ms += 1;
    const first = try target.proto.receive(&target.svc, frame, bus.clock, &target.out);
    if (auto_fanout) {
        const list = [_]*relay_driver.Trial{&target.proto};
        fanout_announcement(node.Trial, &target.svc, &list);
    }
    if (first) |msg| try bus.push(.regtest, !item.to_b, msg);
    for (0..relay_driver.max_more_per_receive) |_| {
        const next = try target.proto.more(&target.svc, &target.out) orelse break;
        try bus.push(.regtest, !item.to_b, next);
    }
    bus.frames_delivered += 1;
}

fn run_bus(bus: *WireBus, a: *RegtestPeer, b: *RegtestPeer, auto_fanout: bool) !void {
    for (0..max_steps) |_| {
        const item = bus.pop() orelse return;
        try deliver_one(bus, a, b, item, auto_fanout);
    }
    return error.StepLimit;
}

fn start_handshake(bus: *WireBus, a: *RegtestPeer, b: *RegtestPeer) !void {
    const va = try a.proto.start(bus.clock, &a.out);
    const vb = try b.proto.start(bus.clock, &b.out);
    try bus.push(.regtest, true, va);
    try bus.push(.regtest, false, vb);
}

fn build_v4_spend(
    buf: []u8,
    prev_hash: c.Hash,
    prev_index: u32,
    out_value: u64,
    out_script: []const u8,
    expiry: u32,
) ![]const u8 {
    var w = c.Writer{ .bytes = buf };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&prev_hash);
    try w.int(u32, prev_index);
    try w.compact(0);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(u64, out_value);
    try w.compact(out_script.len);
    try w.put(out_script);
    try w.int(u32, 0);
    try w.int(u32, expiry);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 0 });
    return w.written();
}

fn coinbase_txid_at(host: *const node.Trial, height: u32) !c.Hash {
    const raw = try host.catalog.at(height);
    const parsed = try block.Parsed.parse(raw, .regtest);
    var r = try c.Reader.init(parsed.transactions);
    const cb = try tx.Tx.read(&r);
    return digest.ids(&cb).txid;
}

fn make_frame(msg: peer.Message) wire.Frame {
    return .{
        .command = msg.command,
        .payload = msg.payload,
        .consumed = @intCast(wire.header_bytes + msg.payload.len),
    };
}

test "comptime API contract and bounded struct footprint" {
    comptime {
        const P = relay_driver.Production;
        const T = relay_driver.Trial;
        assert(@sizeOf(P) < 128 * 1024);
        assert(@sizeOf(T) < 128 * 1024);
        _ = @as(*const fn (*P, *service.Production, driver.Role, u64, u16) void, &P.init);
        _ = @as(
            *const fn (*P, driver.Clock, *driver.Buffer) relay_driver.Error!peer.Message,
            &P.start,
        );
        _ = @as(
            *const fn (
                *P,
                *service.Production,
                wire.Frame,
                driver.Clock,
                *driver.Buffer,
            ) relay_driver.Error!?peer.Message,
            &P.receive,
        );
        _ = @as(
            *const fn (
                *P,
                *service.Production,
                *driver.Buffer,
            ) relay_driver.Error!?peer.Message,
            &P.more,
        );
        _ = @as(
            *const fn (*P, driver.Clock, u64, *driver.Buffer) relay_driver.Error!?peer.Message,
            &P.tick,
        );
        _ = @as(*const fn (*P, tx_relay.TxId) void, &P.announce);
        _ = @as(*const fn (*const P) *const peer.Session, &P.session);
        _ = @as(*const fn (*const P) bool, &P.complete);
    }
}

test "continuous regtest sync, one-shot mempool, bidirectional relay, and block inv requery" {
    const a = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(a);
    const b = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(b);
    const bus = try testing.allocator.create(WireBus);
    defer testing.allocator.destroy(bus);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    bus.* = .{};

    try a.open(11, .serve, 0x101, 18233);
    try b.open(22, .{ .follow = null }, 0x202, 0);

    // Mine 5 blocks on server A and submit a real v4 parent -> child chain into A's mempool.
    _ = try a.svc.generate(5, now_sec);

    var tx_buf1: [256]u8 = undefined;
    var tx_buf2: [256]u8 = undefined;
    const raw_parent = try build_v4_spend(&tx_buf1, seed_utxo_txid, 0, 99_900_000, &.{0x51}, 0);
    const rec_parent = try a.svc.submit(raw_parent, now_sec);
    const raw_child = try build_v4_spend(
        &tx_buf2,
        rec_parent.ids.txid,
        0,
        99_800_000,
        &.{0x51},
        0,
    );
    const rec_child = try a.svc.submit(raw_child, now_sec);
    _ = a.svc.drain_announcements();
    try testing.expectEqual(@as(u32, 2), a.svc.pending.pool.count);

    // Full handshake + 5-block sync + automatic one-shot mempool download.
    try start_handshake(bus, a, b);
    try run_bus(bus, a, b, true);

    try testing.expect(a.proto.session().phase == .ready);
    try testing.expect(b.proto.session().phase == .ready);
    try testing.expect(a.proto.session().remote_relay);
    try testing.expect(b.proto.session().remote_relay);
    try testing.expect(!a.proto.complete());
    try testing.expect(!b.proto.complete());
    try testing.expectEqual(@as(u32, 5), b.host.catalog.height);
    try testing.expectEqual(a.host.catalog.tip(), b.host.catalog.tip());
    try testing.expectEqual(@as(u32, 1), b.proto.stats.mempool_requests);
    try testing.expectEqual(@as(u32, 2), b.proto.stats.txs_admitted);
    try testing.expectEqual(@as(u32, 2), b.svc.pending.pool.count);
    try testing.expect(b.svc.pending.pool.contains_txid(rec_parent.ids.txid));
    try testing.expect(b.svc.pending.pool.contains_txid(rec_child.ids.txid));

    // Bidirectional relay: follower B submits grandchild locally; daemon fans out via announce;
    // test tick() flushing the announcement when idle!
    var tx_buf3: [256]u8 = undefined;
    const raw_grand = try build_v4_spend(
        &tx_buf3,
        rec_child.ids.txid,
        0,
        99_700_000,
        &.{0x51},
        0,
    );
    const rec_grand = try b.svc.submit(raw_grand, now_sec);
    try testing.expect(b.svc.event_count != 0);
    fanout_announcement(node.Trial, &b.svc, &.{&b.proto});
    try testing.expect(b.svc.event_count == 0);

    bus.clock.ms += 10;
    const inv_from_tick = (try b.proto.tick(bus.clock, 99, &b.out)).?;
    try testing.expectEqualStrings("inv", inv_from_tick.command);
    try bus.push(.regtest, false, inv_from_tick);
    try run_bus(bus, a, b, true);

    try testing.expectEqual(@as(u32, 3), a.svc.pending.pool.count);
    try testing.expect(a.svc.pending.pool.contains_txid(rec_grand.ids.txid));
    try testing.expectEqual(@as(u32, 1), a.proto.stats.txs_admitted);
    // Dedup check: fanout back to B must NOT echo inv back to B.
    try testing.expect(try a.proto.more(&a.svc, &a.out) == null);

    // Server mines block 6 confirming all 3 mempool txs and announces block 6 via inv.
    var blk_buf: [8192]u8 = undefined;
    const blk6 = try regtest.template(
        &a.host.head,
        .{ .nonce = 6, .tag = 6 },
        &a.svc.pending.pool,
        rwork,
        &blk_buf,
    );
    try a.svc.accept(blk6, now_sec);
    try testing.expectEqual(@as(u32, 6), a.host.catalog.height);
    try testing.expectEqual(@as(u32, 0), a.svc.pending.pool.count);
    try testing.expect(a.svc.lookup.lookup(rec_grand.ids.txid) != null);

    var inv_buf: [128]u8 = undefined;
    const blk_inv_payload = try wire.write_inventory(
        &inv_buf,
        &.{.{ .block = a.host.catalog.tip() }},
        .{},
    );
    try bus.push(.regtest, true, .{ .command = "inv", .payload = blk_inv_payload });
    try run_bus(bus, a, b, true);

    // Follower re-queried headers, downloaded block 6, confirmed its pool, and did NOT re-send
    // mempool a second time.
    try testing.expectEqual(@as(u32, 6), b.host.catalog.height);
    try testing.expectEqual(a.host.catalog.tip(), b.host.catalog.tip());
    try testing.expectEqual(@as(u32, 0), b.svc.pending.pool.count);
    try testing.expect(b.svc.lookup.lookup(rec_grand.ids.txid) != null);
    try testing.expectEqual(@as(u32, 1), b.proto.stats.block_inv_requeries);
    try testing.expectEqual(@as(u32, 1), b.proto.stats.mempool_requests);

    // Re-announcing already-known block 6 must NOT trigger another getheaders.
    const dup_reply = try b.proto.receive(
        &b.svc,
        make_frame(.{ .command = "inv", .payload = blk_inv_payload }),
        bus.clock,
        &b.out,
    );
    try testing.expect(dup_reply == null);
    try testing.expectEqual(@as(u32, 1), b.proto.stats.block_inv_requeries);
}

test "bounded follower completes only after target height and mempool finish, rejects short chain" {
    const a = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(a);
    const b = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(b);
    const bus = try testing.allocator.create(WireBus);
    defer testing.allocator.destroy(bus);
    bus.* = .{};

    try a.open(31, .serve, 0x301, 18233);
    try b.open(32, .{ .follow = 5 }, 0x302, 0);

    _ = try a.svc.generate(5, now_sec);
    var tx_buf: [256]u8 = undefined;
    const raw_tx = try build_v4_spend(&tx_buf, seed_utxo_txid, 0, 99_900_000, &.{0x51}, 0);
    const rec = try a.svc.submit(raw_tx, now_sec);
    _ = a.svc.drain_announcements();

    try start_handshake(bus, a, b);
    var saw_post_blocks_incomplete = false;
    for (0..max_steps) |_| {
        const item = bus.pop() orelse break;
        try deliver_one(bus, a, b, item, true);
        if (b.host.catalog.height == 5 and !b.proto.complete()) {
            saw_post_blocks_incomplete = true;
        }
    }
    try testing.expect(saw_post_blocks_incomplete);
    try testing.expect(b.proto.complete());
    try testing.expectEqual(@as(u32, 1), b.svc.pending.pool.count);
    try testing.expect(b.svc.pending.pool.contains_txid(rec.ids.txid));

    // Already-at-target .{ .follow = 0 } triggers mempool on .ready and completes on empty inv.
    bus.* = .{};
    try a.open(33, .serve, 0x303, 18233);
    try b.open(34, .{ .follow = 0 }, 0x304, 0);
    try start_handshake(bus, a, b);
    try run_bus(bus, a, b, false);
    try testing.expect(b.proto.complete());
    try testing.expectEqual(@as(u32, 1), b.proto.stats.mempool_requests);

    // Bounded target higher than peer chain fails with ShortChain and never sends mempool.
    bus.* = .{};
    try a.open(35, .serve, 0x305, 18233);
    try b.open(36, .{ .follow = 5 }, 0x306, 0);
    _ = try a.svc.generate(2, now_sec);
    try start_handshake(bus, a, b);
    try testing.expectError(error.ShortChain, run_bus(bus, a, b, false));
    try testing.expectEqual(@as(u32, 0), b.proto.stats.mempool_requests);
}

test "mixed getdata serves blocks and txs exactly once, and mixed inv triggers both" {
    const a = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(a);
    const b = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(b);
    const bus = try testing.allocator.create(WireBus);
    defer testing.allocator.destroy(bus);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    bus.* = .{};

    try a.open(41, .serve, 0x401, 18233);
    try b.open(42, .{ .follow = null }, 0x402, 0);
    _ = try a.svc.generate(4, now_sec);

    // Confirm tx1 in block 5, then leave tx2 unconfirmed in server A's mempool.
    var tx1_buf: [256]u8 = undefined;
    var tx2_buf: [256]u8 = undefined;
    const raw_tx1 = try build_v4_spend(&tx1_buf, seed_utxo_txid, 0, 99_900_000, &.{0x51}, 0);
    const rec1 = try a.svc.submit(raw_tx1, now_sec);
    var blk_buf: [8192]u8 = undefined;
    const blk5 = try regtest.template(
        &a.host.head,
        .{ .nonce = 42, .tag = 42 },
        &a.svc.pending.pool,
        rwork,
        &blk_buf,
    );
    try a.svc.accept(blk5, now_sec);
    const raw_tx2 = try build_v4_spend(&tx2_buf, seed_utxo_txid, 1, 99_900_000, &.{0x51}, 0);
    const rec2 = try a.svc.submit(raw_tx2, now_sec);
    _ = a.svc.drain_announcements();

    try start_handshake(bus, a, b);
    try run_bus(bus, a, b, true);
    try testing.expectEqual(@as(u32, 5), b.host.catalog.height);
    try testing.expectEqual(@as(u32, 1), b.svc.pending.pool.count);

    // Send mixed getdata: [block_4, unconfirmed_tx2, confirmed_tx1, missing_block, missing_tx].
    const h4 = a.host.catalog.entries[4].hash;
    const missing_blk: c.Hash = @splat(0xaa);
    const missing_tx: c.Hash = @splat(0xbb);
    const gd_items = [_]wire.InventoryItem{
        .{ .block = h4 },
        .{ .tx = rec2.ids.txid },
        .{ .tx = rec1.ids.txid },
        .{ .block = missing_blk },
        .{ .tx = missing_tx },
    };
    var gd_buf: [512]u8 = undefined;
    const gd_payload = try wire.write_inventory(&gd_buf, &gd_items, .{});

    const served_before = a.proto.base.served;
    bus.clock.ms += 5;
    const first = (try a.proto.receive(
        &a.svc,
        make_frame(.{ .command = "getdata", .payload = gd_payload }),
        bus.clock,
        &a.out,
    )).?;
    try testing.expectEqual(@as(u32, 1), a.proto.stats.mixed_getdata_received);

    // Calling receive() while undrained must fail closed with IncompleteResponse.
    try testing.expectError(
        error.IncompleteResponse,
        a.proto.receive(&a.svc, make_frame(.{ .command = "mempool" }), bus.clock, &a.out),
    );

    var saw_tx1 = false;
    var saw_tx2 = false;
    var saw_blk101 = false;
    var saw_nf_tx = false;
    var saw_nf_blk = false;
    var total_msgs: u32 = 0;

    var cur: ?peer.Message = first;
    while (cur) |msg| {
        total_msgs += 1;
        if (std.mem.eql(u8, msg.command, "tx")) {
            const d = try tx.Tx.decode(msg.payload);
            const id = digest.ids(&d).txid;
            if (std.mem.eql(u8, &id, &rec1.ids.txid)) {
                try testing.expect(!saw_tx1);
                saw_tx1 = true;
            } else if (std.mem.eql(u8, &id, &rec2.ids.txid)) {
                try testing.expect(!saw_tx2);
                saw_tx2 = true;
            } else return error.UnexpectedTx;
        } else if (std.mem.eql(u8, msg.command, "block")) {
            const parsed = try block.Parsed.parse(msg.payload, .regtest);
            try testing.expectEqual(h4, parsed.header.hash);
            try testing.expect(!saw_blk101);
            saw_blk101 = true;
        } else if (std.mem.eql(u8, msg.command, "notfound")) {
            var nf_items: [8]wire.InventoryItem = undefined;
            const parsed_nf = try wire.read_inventory(msg.payload, &nf_items, .{});
            try testing.expectEqual(@as(usize, 1), parsed_nf.len);
            switch (parsed_nf[0]) {
                .tx => |h| {
                    try testing.expectEqual(missing_tx, h);
                    try testing.expect(!saw_nf_tx);
                    saw_nf_tx = true;
                },
                .block => |h| {
                    try testing.expectEqual(missing_blk, h);
                    try testing.expect(!saw_nf_blk);
                    saw_nf_blk = true;
                },
                else => return error.UnexpectedNotFound,
            }
        } else return error.UnexpectedCommand;
        cur = try a.proto.more(&a.svc, &a.out);
    }

    try testing.expectEqual(@as(u32, 5), total_msgs);
    try testing.expect(saw_tx1 and saw_tx2 and saw_blk101 and saw_nf_tx and saw_nf_blk);
    try testing.expectEqual(served_before + 1, a.proto.base.served);

    // Mixed inv([block_6, new_tx3]) on continuous follower B emits getdata first, then
    // getheaders from more(), fetching both block 6 and tx3!
    const blk6 = try regtest.candidate(&a.host.head, .{ .nonce = 6, .tag = 6 }, &blk_buf);
    try a.svc.accept(blk6, now_sec);
    var tx3_buf: [256]u8 = undefined;
    const raw_tx3 = try build_v4_spend(&tx3_buf, seed_utxo_txid, 2, 99_900_000, &.{0x51}, 0);
    const rec3 = try a.svc.submit(raw_tx3, now_sec);
    _ = a.svc.drain_announcements();

    const mixed_inv_items = [_]wire.InventoryItem{
        .{ .block = a.host.catalog.tip() },
        .{ .tx = rec3.ids.txid },
    };
    const mixed_inv_payload = try wire.write_inventory(&gd_buf, &mixed_inv_items, .{});
    bus.clock.ms += 5;
    const m1 = (try b.proto.receive(
        &b.svc,
        make_frame(.{ .command = "inv", .payload = mixed_inv_payload }),
        bus.clock,
        &b.out,
    )).?;
    try testing.expectEqualStrings("getdata", m1.command);
    try bus.push(.regtest, false, m1);
    const m2 = (try b.proto.more(&b.svc, &b.out)).?;
    try testing.expectEqualStrings("getheaders", m2.command);
    try bus.push(.regtest, false, m2);
    try testing.expect(try b.proto.more(&b.svc, &b.out) == null);

    try run_bus(bus, a, b, true);
    try testing.expectEqual(@as(u32, 6), b.host.catalog.height);
    try testing.expectEqual(a.host.catalog.tip(), b.host.catalog.tip());
    try testing.expect(b.svc.pending.pool.contains_txid(rec3.ids.txid));
}

test "competing fork reorg via block inv and headers race recovery" {
    const a = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(a);
    const b = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(b);
    const bus = try testing.allocator.create(WireBus);
    defer testing.allocator.destroy(bus);
    bus.* = .{};

    try a.open(51, .serve, 0x501, 18233);
    try b.open(52, .{ .follow = null }, 0x502, 0);

    // Common prefix of 2 blocks, then A mines a longer 4-block fork and B has a 1-block fork.
    var raw: [512]u8 = undefined;
    for (1..3) |i| {
        const blk = try regtest.candidate(&a.host.head, .{ .nonce = i, .tag = i }, &raw);
        try a.svc.accept(blk, now_sec);
        try b.svc.accept(blk, now_sec);
    }
    const b_fork = try regtest.candidate(&b.host.head, .{ .nonce = 999, .tag = 999 }, &raw);
    try b.svc.accept(b_fork, now_sec);
    try testing.expectEqual(@as(u32, 3), b.host.catalog.height);

    // Sync initially at height 2 on A (A is shorter than B so B stays on its height-3 fork).
    try start_handshake(bus, a, b);
    try run_bus(bus, a, b, false);
    try testing.expectEqual(@as(u32, 3), b.host.catalog.height);

    // Now A extends its fork to height 5 and announces tip via block inv -> B reorgs!
    for (3..6) |i| {
        const blk = try regtest.candidate(&a.host.head, .{ .nonce = i + 50, .tag = i + 50 }, &raw);
        try a.svc.accept(blk, now_sec);
    }
    var inv_buf: [128]u8 = undefined;
    const inv_payload = try wire.write_inventory(
        &inv_buf,
        &.{.{ .block = a.host.catalog.tip() }},
        .{},
    );
    try bus.push(.regtest, true, .{ .command = "inv", .payload = inv_payload });
    try run_bus(bus, a, b, false);
    try testing.expectEqual(@as(u32, 5), b.host.catalog.height);
    try testing.expectEqual(a.host.catalog.tip(), b.host.catalog.tip());
    try testing.expectEqual(@as(u32, 1), b.proto.base.removed);
    try testing.expect(b.svc.indexed);
    try testing.expectEqual(@as(u32, 5), b.svc.lookup.tip_height().?);

    // Race check: announce unknown block while download.phase == .headers, then deliver empty
    // headers(0) -> follower must issue one follow-up getheaders and clear pending_block_inv.
    const blk6 = try regtest.candidate(&a.host.head, .{ .nonce = 60, .tag = 60 }, &raw);
    try a.svc.accept(blk6, now_sec);
    const inv6 = try wire.write_inventory(&inv_buf, &.{.{ .block = a.host.catalog.tip() }}, .{});
    b.proto.base.download.phase = .idle;
    bus.clock.ms += 1;
    _ = try b.proto.base.download.request(
        &b.host.catalog,
        b.proto.session().limits,
        &b.out,
        bus.clock.ms,
    );
    try testing.expect(b.proto.base.download.phase == .headers);
    try testing.expect(try b.proto.receive(
        &b.svc,
        make_frame(.{ .command = "inv", .payload = inv6 }),
        bus.clock,
        &b.out,
    ) == null);
    try testing.expect(b.proto.pending_block_inv != null);
    bus.clock.ms += 1;
    const followup = (try b.proto.receive(
        &b.svc,
        make_frame(.{ .command = "headers", .payload = &.{0} }),
        bus.clock,
        &b.out,
    )).?;
    try testing.expectEqualStrings("getheaders", followup.command);
    try testing.expect(b.proto.pending_block_inv == null);
    try bus.push(.regtest, false, followup);
    try run_bus(bus, a, b, false);
    try testing.expectEqual(@as(u32, 6), b.host.catalog.height);
}

// Minimal test-only Mainnet Host seeded from `fixtures/nu7.zref` (real NU7 coins/anchors/trees)
// so `Relay` + `service.Service` execute full real Groth16 + Halo 2 + ZIP 244 + ZIP 317 admission
// on authentic Mainnet v5 and v6 transactions over ZIP 239 `MSG_WTX`.
const SeededIdxMem = idx.Memory(.{
    .cells = 32768,
    .changes = 8192,
    .scripts = 4 * 1024 * 1024,
    .added_scripts = c.max_block,
});

const SeededHostMemory = struct {
    idx_mem: SeededIdxMem,
    cat_entries: [8]book.Entry,
    cat_bytes: [64 * 1024]u8,
    work: ledger.Workspace,
};

const SeededMainnetHost = struct {
    memory: *SeededHostMemory,
    network: rules.Network = .mainnet,
    catalog: book.Catalog,
    index: idx.Index,
    head: ledger.State,
    stopped: bool = false,

    pub fn accept(self: *SeededMainnetHost, _: []const u8, _: u64) node.Error!ledger.Stats {
        _ = self;
        return error.UnsupportedRule;
    }

    pub fn has_live_fork(_: *const SeededMainnetHost) bool {
        return false;
    }

    pub fn cancel_fork(_: *SeededMainnetHost, _: branch.Lease) bool {
        return false;
    }

    pub fn open_fork(self: *SeededMainnetHost, _: u32, _: u64) node.Error!branch.Lease {
        _ = self;
        return error.UnsupportedRule;
    }

    pub fn candidate(
        self: *SeededMainnetHost,
        _: branch.Lease,
    ) node.Error!*branch.Candidate {
        _ = self;
        return error.UnsupportedRule;
    }

    pub fn extend_fork(
        self: *SeededMainnetHost,
        _: branch.Lease,
        _: []const u8,
        _: u64,
    ) node.Error!void {
        _ = self;
        return error.UnsupportedRule;
    }

    pub fn select_fork(self: *SeededMainnetHost, _: branch.Lease) node.Error!u32 {
        _ = self;
        return error.UnsupportedRule;
    }
};

fn seed_nu7_host(
    host: *SeededMainnetHost,
    mem: *SeededHostMemory,
    recording: []const u8,
) !reference.Reader {
    var reader = try reference.Reader.init(recording);
    mem.work.init();
    host.memory = mem;
    host.network = .mainnet;
    host.stopped = false;
    host.catalog = try book.Catalog.init(.mainnet, &mem.cat_entries, &mem.cat_bytes);
    host.index = mem.idx_mem.init(c.zero);
    try host.index.begin(host.index.stamp);

    var coins = try c.Reader.init(reader.coins);
    for (0..286) |_| {
        const coin = try reference.Coin.read(&coins);
        try host.index.insert(idx.outpoint(coin.id, coin.index), .{
            .amount = coin.amount,
            .height = coin.height,
            .coinbase = coin.coinbase,
            .script = coin.script,
        });
    }
    var anchors = try c.Reader.init(reader.anchors);
    for (0..6) |_| {
        const pool = try anchors.int(u8);
        const h = try anchors.int(u32);
        const root = try anchors.fixed(32);
        try host.index.mark(idx.anchor(@enumFromInt(pool), root.*), h);
    }

    var prefix = reference.Check{};
    var item: reference.Record = undefined;
    for (reference.first..reference.activation + 1) |h| {
        item = try reader.next();
        try prefix.add(&item);
        for (item.roots, 0..) |root, pool| {
            try host.index.mark(idx.anchor(@enumFromInt(pool), root), @intCast(h));
        }
        const parsed = try block.Parsed.parse(item.bytes, .mainnet);
        var tx_r = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const t = try tx.Tx.read(&tx_r);
            const stride: u32 = if (t.version >= 5) 96 else 384;
            const start: u32 = if (t.version >= 5) 32 else 64;
            for (0..t.sapling.spend_count) |i| {
                const nf = t.sapling.spends[i * stride + start ..][0..32].*;
                try host.index.mark(idx.nullifier(.sapling, nf), @intCast(h));
            }
            for ([_]*const tx.Actions{ &t.orchard, &t.ironwood }, 1..) |bundle, pool| {
                for (0..bundle.count) |i| {
                    const nf = bundle.items[i * 820 ..][32..64].*;
                    try host.index.mark(idx.nullifier(@enumFromInt(pool), nf), @intCast(h));
                }
            }
        }
    }
    const trees = try pools.Trees.from_legacy(reader.trees);
    host.head = .{
        .chain = prefix.chain.?,
        .tree = prefix.tree,
        .notes = trees,
        .balances = item.balances,
        .reserve = .{ .balance = 0 },
    };
    host.index.publish(item.hash);
    return reader;
}

const SeededNode = struct {
    host: SeededMainnetHost,
    host_mem: SeededHostMemory,
    svc: service.Service(SeededMainnetHost),
    svc_mem: service.Memory,
    proto: relay_driver.Relay(SeededMainnetHost),
    out: driver.Buffer,
};

fn pump_seeded(bus: *WireBus, a: *SeededNode, b: *SeededNode) !void {
    for (0..max_steps) |_| {
        const item = bus.pop() orelse return;
        const target = if (item.to_b) b else a;
        const frame = try bus.decode_frame(.mainnet, item.bytes[0..item.len]);
        bus.clock.ms += 1;
        const first = try target.proto.receive(&target.svc, frame, bus.clock, &target.out);
        if (first) |msg| try bus.push(.mainnet, !item.to_b, msg);
        for (0..relay_driver.max_more_per_receive) |_| {
            const next = try target.proto.more(&target.svc, &target.out) orelse break;
            try bus.push(.mainnet, !item.to_b, next);
        }
    }
    return error.StepLimit;
}

test "real Mainnet v5 and v6 transactions from fixtures/nu7.zref over ZIP 239 MSG_WTX" {
    const recording = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(recording);

    const a = try testing.allocator.create(SeededNode);
    defer testing.allocator.destroy(a);
    const b = try testing.allocator.create(SeededNode);
    defer testing.allocator.destroy(b);
    const bus = try testing.allocator.create(WireBus);
    defer testing.allocator.destroy(bus);
    bus.* = .{};

    var reader = try seed_nu7_host(&a.host, &a.host_mem, recording);
    _ = try seed_nu7_host(&b.host, &b.host_mem, recording);
    try a.svc.init(&a.host, &a.svc_mem, 71);
    try b.svc.init(&b.host, &b.svc_mem, 72);
    // Align catalog height with seeded NU7 chain height after lookup initialized on genesis.
    a.host.catalog.height = a.host.head.chain.height;
    b.host.catalog.height = b.host.head.chain.height;

    // Scan recorded post-NU7 blocks for real v5 and v6 transactions that pass full admission.
    var block_time: u32 = now_sec;
    var v5_raw: ?[]const u8 = null;
    var v6_raw: ?[]const u8 = null;
    for (0..64) |_| {
        const rec = try reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        block_time = parsed.header.time;
        var r = try c.Reader.init(parsed.transactions);
        _ = try tx.Tx.read(&r); // skip coinbase
        for (1..parsed.count) |_| {
            const t = try tx.Tx.read(&r);
            if (t.version == 5 and v5_raw == null) {
                if (a.svc.submit(t.raw, block_time)) |_| {
                    v5_raw = t.raw;
                } else |_| {}
            } else if (t.version == 6 and v6_raw == null) {
                if (a.svc.submit(t.raw, block_time)) |_| {
                    v6_raw = t.raw;
                } else |_| {}
            }
        }
        if (v5_raw != null and v6_raw != null) break;
    }
    try testing.expect(v5_raw != null);
    try testing.expect(v6_raw != null);
    try testing.expectEqual(@as(u32, 2), a.svc.pending.pool.count);
    _ = a.svc.drain_announcements();
    bus.clock = .{ .ms = 100, .seconds = block_time };

    // Bounded follower already at activation height requests mempool immediately on .ready!
    a.proto.init(&a.svc, .serve, 0x701, 8233);
    b.proto.init(&b.svc, .{ .follow = reference.activation }, 0x702, 0);
    try bus.push(.mainnet, true, try a.proto.start(bus.clock, &a.out));
    try bus.push(.mainnet, false, try b.proto.start(bus.clock, &b.out));
    try pump_seeded(bus, a, b);

    try testing.expect(b.proto.relay.wtx_enabled());
    try testing.expect(b.proto.complete());
    try testing.expectEqual(@as(u32, 1), b.proto.stats.mempool_requests);
    try testing.expectEqual(@as(u32, 2), b.proto.stats.txs_admitted);
    try testing.expectEqual(@as(u32, 2), b.svc.pending.pool.count);
    try testing.expect(b.svc.event_count != 0);

    // ZIP 239 witness malleation test on a real v5/v6 transaction:
    // Locate a real witness byte (signature/proof/scriptSig) so txid is unchanged and
    // auth_digest changes while the transaction stays structurally valid.
    const good_tx = pick_witnessed_tx(v5_raw.?, v6_raw.?);
    const good_dec = try tx.Tx.decode(good_tx);
    const good_ids = digest.ids(&good_dec);
    const bad_tx = try testing.allocator.dupe(u8, good_tx);
    defer testing.allocator.free(bad_tx);
    const flip_pos = find_witness_byte_offset(good_tx, &good_dec).?;
    bad_tx[flip_pos] ^= 0xff;
    const bad_dec = try tx.Tx.decode(bad_tx);
    const bad_ids = digest.ids(&bad_dec);
    try testing.expectEqual(good_ids.txid, bad_ids.txid);
    try testing.expect(!std.mem.eql(u8, &good_ids.auth, &bad_ids.auth));

    // Fresh follower B2 (empty pool): announce (txid, bad_auth), send matching tampered tx ->
    // real admission rejects the bad proof/signature and caches ONLY (txid, bad_auth);
    // then announce real (txid, good_auth) -> MUST still fetch and admit the valid tx!
    const received = b.svc.drain_announcements();
    try testing.expectEqual(2, received.len);
    try testing.expect(!std.mem.eql(u8, &received[0].txid, &received[1].txid));
    for (received) |ids| try testing.expect(b.svc.pending.pool.contains_wtxid(ids));
    try testing.expectEqual(0, b.svc.drain_announcements().len);
    b.svc.pending.pool.clear();
    b.proto.init(&b.svc, .serve, 0x703, 0);
    a.proto.init(&a.svc, .serve, 0x704, 8233);
    bus.* = .{ .clock = .{ .ms = 100, .seconds = block_time } };
    try bus.push(.mainnet, true, try a.proto.start(bus.clock, &a.out));
    try bus.push(.mainnet, false, try b.proto.start(bus.clock, &b.out));
    try pump_seeded(bus, a, b);

    var inv_buf: [128]u8 = undefined;
    const bad_inv = try wire.write_inventory(&inv_buf, &.{.{ .wtx = .{
        .txid = bad_ids.txid,
        .auth_digest = bad_ids.auth,
    } }}, .{});
    bus.clock.ms += 1;
    const gd_bad = (try b.proto.receive(
        &b.svc,
        make_frame(.{ .command = "inv", .payload = bad_inv }),
        bus.clock,
        &b.out,
    )).?;
    try testing.expectEqualStrings("getdata", gd_bad.command);

    // Sending good_tx when bad_auth was requested triggers AuthDigestMismatch (fail closed!).
    var probe = b.proto;
    try testing.expectError(
        error.AuthDigestMismatch,
        probe.receive(
            &b.svc,
            make_frame(.{ .command = "tx", .payload = good_tx }),
            bus.clock,
            &b.out,
        ),
    );

    // Sending bad_tx matches bad_auth on the wire, fails real consensus admission in owner.submit,
    // keeps connection alive, and records (txid, bad_auth) rejected.
    bus.clock.ms += 1;
    try testing.expect(try b.proto.receive(
        &b.svc,
        make_frame(.{ .command = "tx", .payload = bad_tx }),
        bus.clock,
        &b.out,
    ) == null);
    try testing.expectEqual(@as(u32, 1), b.proto.stats.txs_rejected);
    try testing.expectEqual(@as(u32, 0), b.svc.pending.pool.count);

    // Re-announcing bad_auth is skipped; announcing good_auth fetches and admits the real tx!
    bus.clock.ms += 1;
    try testing.expect(try b.proto.receive(
        &b.svc,
        make_frame(.{ .command = "inv", .payload = bad_inv }),
        bus.clock,
        &b.out,
    ) == null);
    const good_inv = try wire.write_inventory(&inv_buf, &.{.{ .wtx = .{
        .txid = good_ids.txid,
        .auth_digest = good_ids.auth,
    } }}, .{});
    bus.clock.ms += 1;
    const gd_good = (try b.proto.receive(
        &b.svc,
        make_frame(.{ .command = "inv", .payload = good_inv }),
        bus.clock,
        &b.out,
    )).?;
    try testing.expectEqualStrings("getdata", gd_good.command);
    bus.clock.ms += 1;
    try testing.expect(try b.proto.receive(
        &b.svc,
        make_frame(.{ .command = "tx", .payload = good_tx }),
        bus.clock,
        &b.out,
    ) == null);
    try testing.expectEqual(@as(u32, 1), b.proto.stats.txs_admitted);
    try testing.expect(b.svc.pending.pool.contains_wtxid(good_ids));
}

fn find_witness_byte_offset(raw: []const u8, decoded: *const tx.Tx) ?usize {
    const base = @intFromPtr(raw.ptr);
    if (decoded.ironwood.auth.len > 0) {
        return @intFromPtr(decoded.ironwood.auth.ptr) - base;
    }
    if (decoded.orchard.auth.len > 0) {
        return @intFromPtr(decoded.orchard.auth.ptr) - base;
    }
    if (decoded.sapling.auth.len > 0) {
        return @intFromPtr(decoded.sapling.auth.ptr) - base;
    }
    if (decoded.input_count > 0) {
        var r = c.Reader.init(decoded.inputs) catch return null;
        const inp = tx.Input.read(&r) catch return null;
        if (inp.script.len > 0) {
            return @intFromPtr(inp.script.ptr) - base;
        }
    }
    return null;
}

fn pick_witnessed_tx(v5: []const u8, v6: []const u8) []const u8 {
    const d5 = tx.Tx.decode(v5) catch unreachable;
    if (find_witness_byte_offset(v5, &d5) != null) return v5;
    const d6 = tx.Tx.decode(v6) catch unreachable;
    assert(find_witness_byte_offset(v6, &d6) != null);
    return v6;
}

test "negative inputs, pre-ZIP-239/relay=false gating, notfound routing, timeouts, indexed=false" {
    const a = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(a);
    const b = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(b);
    const bus = try testing.allocator.create(WireBus);
    defer testing.allocator.destroy(bus);
    bus.* = .{};

    try a.open(81, .serve, 0x801, 18233);
    try b.open(82, .{ .follow = null }, 0x802, 0);
    _ = try a.svc.generate(101, now_sec);

    // Test pre-ZIP-239 peer (version 170_013) + version.relay = false on peer A.
    var ver_buf: [256]u8 = undefined;
    const pre_wtx_ver = wire.Version{
        .version = wire.protocol_version_wtx - 1,
        .services = wire.service_network,
        .timestamp = now_sec,
        .addr_recv = wire.NetAddr.ipv4(0, .{ 127, 0, 0, 1 }, 0),
        .addr_from = wire.NetAddr.ipv4(wire.service_network, .{ 127, 0, 0, 1 }, 18233),
        .nonce = 0x999,
        .user_agent = "/old-peer/",
        .start_height = 0,
        .relay = false,
    };
    const ver_payload = try wire.write_version(&ver_buf, &pre_wtx_ver, .{});
    _ = try a.proto.start(bus.clock, &a.out);
    const verack = (try a.proto.receive(
        &a.svc,
        make_frame(.{ .command = "version", .payload = ver_payload }),
        bus.clock,
        &a.out,
    )).?;
    try testing.expectEqualStrings("verack", verack.command);
    try testing.expect(try a.proto.receive(
        &a.svc,
        make_frame(.{ .command = "verack" }),
        bus.clock,
        &a.out,
    ) == null);
    try testing.expect(!a.proto.session().limits.allow_wtx);
    try testing.expect(!a.proto.session().remote_relay);
    try testing.expect(!a.proto.relay.wtx_enabled());

    // Announcements are suppressed when remote_relay == false.
    a.proto.announce(.{ .legacy = @splat(0x33) });
    try testing.expectEqual(@as(u32, 0), a.proto.relay.announce_count);

    // Inbound MSG_WTX fails closed with UnsupportedInventoryType on pre-ZIP-239 connection.
    var wtx_buf: [128]u8 = undefined;
    const wtx_inv = try wire.write_inventory(
        &wtx_buf,
        &.{.{ .wtx = .{ .txid = @splat(1), .auth_digest = @splat(2) } }},
        .{ .allow_wtx = true },
    );
    try testing.expectError(
        error.UnsupportedInventoryType,
        a.proto.receive(
            &a.svc,
            make_frame(.{ .command = "inv", .payload = wtx_inv }),
            bus.clock,
            &a.out,
        ),
    );

    // Fresh normal session for negative tx, notfound, timeout, and indexed=false tests.
    bus.* = .{};
    try a.open(83, .serve, 0x803, 18233);
    try b.open(84, .{ .follow = null }, 0x804, 0);
    _ = try a.svc.generate(5, now_sec);
    try start_handshake(bus, a, b);
    try run_bus(bus, a, b, true);

    // Non-empty mempool fails closed; unsolicited tx fails closed; coinbase tx fails closed.
    try testing.expectError(
        error.UnexpectedLength,
        a.proto.receive(
            &a.svc,
            make_frame(.{ .command = "mempool", .payload = "x" }),
            bus.clock,
            &a.out,
        ),
    );
    const cb1 = try coinbase_txid_at(&a.host, 1);
    var tx_buf: [256]u8 = undefined;
    const valid_v4 = try build_v4_spend(&tx_buf, seed_utxo_txid, 0, 99_900_000, &.{0x51}, 0);
    try testing.expectError(
        error.UnsolicitedTransaction,
        b.proto.receive(
            &b.svc,
            make_frame(.{ .command = "tx", .payload = valid_v4 }),
            bus.clock,
            &b.out,
        ),
    );
    const raw_b1 = try a.host.catalog.at(1);
    const parsed_b1 = try block.Parsed.parse(raw_b1, .regtest);
    var r_cb = try c.Reader.init(parsed_b1.transactions);
    const cb_tx = try tx.Tx.read(&r_cb);
    try testing.expectError(
        error.CoinbaseTransaction,
        b.proto.receive(
            &b.svc,
            make_frame(.{ .command = "tx", .payload = cb_tx.raw }),
            bus.clock,
            &b.out,
        ),
    );

    // Zero-fee candidate tx (fails policy InsufficientRelayFee) is rejected without disconnecting.
    var bad_fee_buf: [256]u8 = undefined;
    const zero_fee_tx = try build_v4_spend(
        &bad_fee_buf,
        seed_utxo_txid,
        0,
        100_000_000,
        &.{0x51},
        0,
    );
    const zf_dec = try tx.Tx.decode(zero_fee_tx);
    const zf_id = digest.ids(&zf_dec).txid;
    var inv_buf: [128]u8 = undefined;
    const zf_inv = try wire.write_inventory(&inv_buf, &.{.{ .tx = zf_id }}, .{});
    bus.clock.ms += 1;
    const zf_gd = (try b.proto.receive(
        &b.svc,
        make_frame(.{ .command = "inv", .payload = zf_inv }),
        bus.clock,
        &b.out,
    )).?;
    try testing.expectEqualStrings("getdata", zf_gd.command);
    bus.clock.ms += 1;
    try testing.expect(try b.proto.receive(
        &b.svc,
        make_frame(.{ .command = "tx", .payload = zero_fee_tx }),
        bus.clock,
        &b.out,
    ) == null);
    try testing.expectEqual(@as(u32, 1), b.proto.stats.txs_rejected);
    try testing.expect(b.svc.event_count == 0);

    // Tx-only notfound clears pending tx cleanly without raising UnavailableBlock.
    const missing_tx: c.Hash = @splat(0x77);
    const m_inv = try wire.write_inventory(&inv_buf, &.{.{ .tx = missing_tx }}, .{});
    bus.clock.ms += 1;
    _ = try b.proto.receive(
        &b.svc,
        make_frame(.{ .command = "inv", .payload = m_inv }),
        bus.clock,
        &b.out,
    );
    try testing.expectEqual(@as(u32, 1), b.proto.relay.pending_count);
    bus.clock.ms += 1;
    try testing.expect(try b.proto.receive(
        &b.svc,
        make_frame(.{ .command = "notfound", .payload = m_inv }),
        bus.clock,
        &b.out,
    ) == null);
    try testing.expectEqual(@as(u32, 0), b.proto.relay.pending_count);

    // Block notfound matching active download body raises UnavailableBlock, while unrelated block
    // notfound during body phase does NOT spuriously fail.
    const wanted_blk: c.Hash = @splat(0x55);
    const other_blk: c.Hash = @splat(0x66);
    b.proto.base.download.phase = .body;
    b.proto.base.download.expected[0] = wanted_blk;
    b.proto.base.download.count = 1;
    b.proto.base.download.cursor = 0;
    b.proto.base.download.last_progress_ms = bus.clock.ms;
    const nf_other = try wire.write_inventory(&inv_buf, &.{.{ .block = other_blk }}, .{});
    try testing.expect(try b.proto.receive(
        &b.svc,
        make_frame(.{ .command = "notfound", .payload = nf_other }),
        bus.clock,
        &b.out,
    ) == null);
    const nf_wanted = try wire.write_inventory(&inv_buf, &.{.{ .block = wanted_blk }}, .{});
    try testing.expectError(
        error.UnavailableBlock,
        b.proto.receive(
            &b.svc,
            make_frame(.{ .command = "notfound", .payload = nf_wanted }),
            bus.clock,
            &b.out,
        ),
    );
    b.proto.base.download.phase = .complete;

    // Pending tx request expires on tick() after 20s without closing session; heartbeat ping fires
    // at 30s; backwards clock fails with TimeReversed.
    const exp_tx: c.Hash = @splat(0x88);
    const exp_inv = try wire.write_inventory(&inv_buf, &.{.{ .tx = exp_tx }}, .{});
    bus.clock.ms += 1;
    _ = try b.proto.receive(
        &b.svc,
        make_frame(.{ .command = "inv", .payload = exp_inv }),
        bus.clock,
        &b.out,
    );
    try testing.expectEqual(@as(u32, 1), b.proto.relay.pending_count);
    bus.clock.ms += tx_relay.default_request_timeout_ms;
    try testing.expect(try b.proto.tick(bus.clock, 7, &b.out) == null);
    try testing.expectEqual(@as(u32, 0), b.proto.relay.pending_count);
    try testing.expectEqual(@as(u32, 1), b.proto.relay.stats.request_timeouts);
    bus.clock.ms += peer.heartbeat_ms;
    const ping = (try b.proto.tick(bus.clock, 8, &b.out)).?;
    try testing.expectEqualStrings("ping", ping.command);
    var copy = b.proto;
    try testing.expectError(
        error.TimeReversed,
        copy.tick(.{ .ms = bus.clock.ms - 1, .seconds = now_sec }, 9, &b.out),
    );

    // Disabled lookup (`owner.indexed = false`): confirmed tx getdata returns notfound safely.
    a.svc.indexed = false;
    const cb_gd = try wire.write_inventory(&inv_buf, &.{.{ .tx = cb1 }}, .{});
    bus.clock.ms += 1;
    const nf_reply = (try a.proto.receive(
        &a.svc,
        make_frame(.{ .command = "getdata", .payload = cb_gd }),
        bus.clock,
        &a.out,
    )).?;
    try testing.expectEqualStrings("notfound", nf_reply.command);
}

test "seeded deterministic misbehavior and mixed-traffic property fuzz" {
    const a = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(a);
    const b = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(b);
    const bus = try testing.allocator.create(WireBus);
    defer testing.allocator.destroy(bus);
    bus.* = .{};

    try a.open(91, .serve, 0x901, 18233);
    try b.open(92, .{ .follow = null }, 0x902, 0);
    _ = try a.svc.generate(5, now_sec);
    try start_handshake(bus, a, b);
    try run_bus(bus, a, b, false);

    var rng = Random{ .state = 0x5eed_cafe_1234_5678 };
    var buf: [4096]u8 = undefined;
    var items: [16]wire.InventoryItem = undefined;
    var errors_seen: u32 = 0;
    var ok_seen: u32 = 0;

    for (0..128) |step| {
        bus.clock.ms += 1 + rng.below(5_000);
        const target = if (step % 2 == 0) a else b;
        const op = rng.below(7);
        switch (op) {
            0 => {
                // Random mixed inv (blocks + txs)
                const n = 1 + rng.below(6);
                for (0..n) |i| {
                    var h: c.Hash = @splat(0);
                    std.mem.writeInt(u64, h[0..8], rng.next(), .little);
                    items[i] = if (rng.below(2) == 0) .{ .tx = h } else .{ .block = h };
                }
                const payload = try wire.write_inventory(&buf, items[0..n], .{});
                if (target.proto.receive(
                    &target.svc,
                    make_frame(.{ .command = "inv", .payload = payload }),
                    bus.clock,
                    &target.out,
                )) |_| {
                    ok_seen += 1;
                } else |_| {
                    errors_seen += 1;
                }
            },
            1 => {
                // Random mixed getdata (blocks + txs), drained via more()
                const n = 1 + rng.below(6);
                for (0..n) |i| {
                    var h: c.Hash = @splat(0);
                    std.mem.writeInt(u64, h[0..8], rng.next(), .little);
                    items[i] = if (rng.below(2) == 0)
                        .{ .tx = h }
                    else if (rng.below(2) == 0)
                        .{ .block = target.host.catalog.entries[rng.below(6)].hash }
                    else
                        .{ .block = h };
                }
                const payload = try wire.write_inventory(&buf, items[0..n], .{});
                if (target.proto.receive(
                    &target.svc,
                    make_frame(.{ .command = "getdata", .payload = payload }),
                    bus.clock,
                    &target.out,
                )) |_| {
                    ok_seen += 1;
                    for (0..relay_driver.max_more_per_receive) |_| {
                        if (try target.proto.more(&target.svc, &target.out) == null) break;
                    }
                } else |_| {
                    errors_seen += 1;
                }
            },
            2 => {
                // Truncated/corrupt inventory payload
                const garbage = [_]u8{ 3, 1, 0, 0, 0, 0xaa, 0xbb };
                if (target.proto.receive(
                    &target.svc,
                    make_frame(.{ .command = "getdata", .payload = &garbage }),
                    bus.clock,
                    &target.out,
                )) |_| {
                    return error.ExpectedFailure;
                } else |_| {
                    errors_seen += 1;
                }
            },
            3 => {
                // Random announce + drain via more()
                var h: c.Hash = @splat(0);
                std.mem.writeInt(u64, h[0..8], rng.next(), .little);
                target.proto.announce(.{ .legacy = h });
                _ = try target.proto.more(&target.svc, &target.out);
                ok_seen += 1;
            },
            4 => {
                // Random mempool request
                if (target.proto.receive(
                    &target.svc,
                    make_frame(.{ .command = "mempool" }),
                    bus.clock,
                    &target.out,
                )) |reply| {
                    try testing.expect(reply != null);
                    ok_seen += 1;
                } else |_| {
                    errors_seen += 1;
                }
            },
            5 => {
                // Random notfound
                var h: c.Hash = @splat(0);
                std.mem.writeInt(u64, h[0..8], rng.next(), .little);
                const payload = try wire.write_inventory(&buf, &.{.{ .tx = h }}, .{});
                _ = try target.proto.receive(
                    &target.svc,
                    make_frame(.{ .command = "notfound", .payload = payload }),
                    bus.clock,
                    &target.out,
                );
                ok_seen += 1;
            },
            else => {
                // Tick (handle heartbeat ping by sending matching pong so peer stays alive)
                if (target.proto.tick(bus.clock, rng.next() | 1, &target.out)) |maybe_msg| {
                    ok_seen += 1;
                    if (maybe_msg) |msg| {
                        if (std.mem.eql(u8, msg.command, "ping")) {
                            var pong_buf: [8]u8 = undefined;
                            @memcpy(&pong_buf, msg.payload[0..8]);
                            _ = try target.proto.receive(
                                &target.svc,
                                make_frame(.{ .command = "pong", .payload = &pong_buf }),
                                bus.clock,
                                &target.out,
                            );
                        }
                    }
                } else |_| {
                    errors_seen += 1;
                }
            },
        }
        // Core invariants hold after every single step.
        try testing.expect(target.proto.relay.pending_count <= tx_relay.max_pending_requests);
        try testing.expect(target.proto.relay.announce_count <= tx_relay.max_announce_queue);
        try testing.expect(target.proto.base.request.cursor <= target.proto.base.request.count);
        // Reset download phase if a synthetic block inv kicked off getheaders without a peer reply.
        if (target.proto.base.download.phase == .headers) {
            target.proto.base.download.phase = .complete;
        }
    }
    try testing.expect(ok_seen > 0 and errors_seen > 0);
}

fn build_legacy_spend(
    buf: []u8,
    version: u32,
    prev_hash: c.Hash,
    prev_index: u32,
    out_value: u64,
    expiry: u32,
) ![]const u8 {
    var w = c.Writer{ .bytes = buf };
    if (version <= 2) {
        try w.int(u32, version);
    } else {
        try w.int(u32, 0x8000_0000 | version);
        try w.int(u32, tx.groups[version]);
    }
    try w.compact(1);
    try w.put(&prev_hash);
    try w.int(u32, prev_index);
    try w.compact(0);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(u64, out_value);
    try w.put(&.{ 1, 0x51 });
    try w.int(u32, 0);
    if (version >= 3) try w.int(u32, expiry);
    if (version == 2 or version == 3) try w.compact(0); // zero joinsplits
    if (version == 4) {
        try w.int(i64, 0);
        try w.put(&.{ 0, 0, 0 });
    }
    return w.written();
}

test "legacy v1, v2, v3 MSG_TX relay and pre-NU5 ZIP 239 MSG_WTX gating" {
    const a = try testing.allocator.create(SeededNode);
    defer testing.allocator.destroy(a);
    const b = try testing.allocator.create(SeededNode);
    defer testing.allocator.destroy(b);
    const bus = try testing.allocator.create(WireBus);
    defer testing.allocator.destroy(bus);

    // Test v1 and v2 on Sprout (height 1 -> next_epoch = .sprout), and v3 on Overwinter
    // (height 347_500 -> next_epoch = .overwinter). Both are pre-NU5 so allow_v5_relay == false.
    const epochs = [_]struct { height: u32, versions: []const u32 }{
        .{ .height = 1, .versions = &.{ 1, 2 } },
        .{ .height = 347_500, .versions = &.{3} },
    };

    for (epochs) |tc| {
        for ([_]*SeededNode{ a, b }, 0..) |peer_node, side| {
            peer_node.host_mem.work.init();
            peer_node.host.memory = &peer_node.host_mem;
            peer_node.host.network = .mainnet;
            peer_node.host.stopped = false;
            peer_node.host.catalog = try book.Catalog.init(
                .mainnet,
                &peer_node.host_mem.cat_entries,
                &peer_node.host_mem.cat_bytes,
            );
            const tip = peer_node.host.catalog.tip();
            peer_node.host.index = peer_node.host_mem.idx_mem.init(tip);
            peer_node.host.head = try ledger.State.init(.mainnet, &peer_node.host.index);
            peer_node.host.head.chain.height = tc.height;
            try peer_node.host.index.begin(peer_node.host.index.stamp);
            for (0..2) |n| {
                try peer_node.host.index.insert(idx.outpoint(seed_utxo_txid, @intCast(n)), .{
                    .amount = 100_000_000,
                    .height = 1,
                    .coinbase = false,
                    .script = &.{0x51},
                });
                peer_node.host.head.balances[0] += 100_000_000;
            }
            peer_node.host.index.publish(tip);
            try peer_node.svc.init(&peer_node.host, &peer_node.svc_mem, 100 + side);
            peer_node.host.catalog.height = tc.height;
        }

        var tx_buf: [256]u8 = undefined;
        for (tc.versions, 0..) |ver, idx_n| {
            const raw = try build_legacy_spend(
                &tx_buf,
                ver,
                seed_utxo_txid,
                @intCast(idx_n),
                99_900_000,
                0,
            );
            _ = try a.svc.submit(raw, now_sec);
        }
        _ = a.svc.drain_announcements();

        bus.* = .{};
        a.proto.init(&a.svc, .serve, 0xa01, 8233);
        b.proto.init(&b.svc, .{ .follow = tc.height }, 0xa02, 0);
        try bus.push(.mainnet, true, try a.proto.start(bus.clock, &a.out));
        try bus.push(.mainnet, false, try b.proto.start(bus.clock, &b.out));
        try pump_seeded(bus, a, b);

        // Negotiated limits allow_wtx == true, yet pre-NU5 next_epoch disables v5+ relay (ZIP 239).
        try testing.expect(b.proto.session().limits.allow_wtx);
        try testing.expect(!b.proto.relay.wtx_enabled());
        try testing.expect(b.proto.complete());
        try testing.expectEqual(@as(u32, @intCast(tc.versions.len)), b.svc.pending.pool.count);

        // Pre-NU5 peer MUST NOT fetch or advertise MSG_WTX!
        var wtx_buf: [128]u8 = undefined;
        const wtx_inv = try wire.write_inventory(
            &wtx_buf,
            &.{.{ .wtx = .{ .txid = @splat(0x11), .auth_digest = @splat(0x22) } }},
            .{ .allow_wtx = true },
        );
        bus.clock.ms += 1;
        try testing.expect(try b.proto.receive(
            &b.svc,
            make_frame(.{ .command = "inv", .payload = wtx_inv }),
            bus.clock,
            &b.out,
        ) == null);
        try testing.expectEqual(@as(u32, 0), b.proto.relay.pending_count);
        b.proto.announce(.{ .witnessed = .{ .txid = @splat(0x33), .auth_digest = @splat(0x44) } });
        try testing.expectEqual(@as(u32, 0), b.proto.relay.announce_count);
    }
}

test "three-peer announcement fanout propagates A->B->C with zero echo back to A" {
    const a = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(a);
    const b = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(b);
    const d = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(d);
    const bus = try testing.allocator.create(WireBus);
    defer testing.allocator.destroy(bus);
    bus.* = .{};

    // B holds two connections: b.proto (to A) and b_to_d (to C/D).
    const b_to_d = try testing.allocator.create(relay_driver.Trial);
    defer testing.allocator.destroy(b_to_d);
    var b_to_d_out: driver.Buffer = undefined;

    try a.open(111, .serve, 0xb01, 18233);
    try b.open(112, .{ .follow = null }, 0xb02, 18234);
    try d.open(113, .{ .follow = null }, 0xb03, 0);
    _ = try a.svc.generate(3, now_sec);

    // Sync A -> B first.
    try start_handshake(bus, a, b);
    try run_bus(bus, a, b, false);
    try testing.expectEqual(@as(u32, 3), b.host.catalog.height);

    // Connect B (serve) -> D (follow) and sync blocks 1..3.
    b_to_d.init(&b.svc, .serve, 0xb04, 18234);
    try bus.push(.regtest, true, try b_to_d.start(bus.clock, &b_to_d_out));
    try bus.push(.regtest, false, try d.proto.start(bus.clock, &d.out));
    for (0..max_steps) |_| {
        const item = bus.pop() orelse break;
        const frame = try bus.decode_frame(.regtest, item.bytes[0..item.len]);
        bus.clock.ms += 1;
        if (item.to_b) {
            if (try d.proto.receive(&d.svc, frame, bus.clock, &d.out)) |m| {
                try bus.push(.regtest, false, m);
            }
            while (try d.proto.more(&d.svc, &d.out)) |m| try bus.push(.regtest, false, m);
        } else {
            if (try b_to_d.receive(&b.svc, frame, bus.clock, &b_to_d_out)) |m| {
                try bus.push(.regtest, true, m);
            }
            while (try b_to_d.more(&b.svc, &b_to_d_out)) |m| try bus.push(.regtest, true, m);
        }
    }
    try testing.expectEqual(@as(u32, 3), d.host.catalog.height);

    // A submits a new tx and announces it to B. B drains the announcements and sends to both
    // b.proto (back to A) and b_to_d (forward to D).
    var tx_buf: [256]u8 = undefined;
    const raw = try build_v4_spend(&tx_buf, seed_utxo_txid, 0, 99_900_000, &.{0x51}, 0);
    const rec = try a.svc.submit(raw, now_sec);
    fanout_announcement(node.Trial, &a.svc, &.{&a.proto});
    const inv_a = (try a.proto.more(&a.svc, &a.out)).?;
    try testing.expectEqualStrings("inv", inv_a.command);

    // Deliver A -> B inv -> getdata -> tx.
    try bus.push(.regtest, true, inv_a);
    for (0..16) |_| {
        const item = bus.pop() orelse break;
        const target = if (item.to_b) b else a;
        const frame = try bus.decode_frame(.regtest, item.bytes[0..item.len]);
        bus.clock.ms += 1;
        if (try target.proto.receive(&target.svc, frame, bus.clock, &target.out)) |m| {
            try bus.push(.regtest, !item.to_b, m);
        }
        if (item.to_b and b.svc.event_count != 0) {
            fanout_announcement(node.Trial, &b.svc, &.{ &b.proto, b_to_d });
        }
        while (try target.proto.more(&target.svc, &target.out)) |m| {
            try bus.push(.regtest, !item.to_b, m);
        }
    }

    // B admitted the tx, did NOT echo back to A, and queued an announcement to D!
    try testing.expect(b.svc.pending.pool.contains_txid(rec.ids.txid));
    try testing.expectEqual(@as(u32, 0), b.proto.relay.announce_count);
    try testing.expectEqual(@as(u32, 1), b_to_d.relay.announce_count);

    // Drain B -> D announcement and verify D downloads & admits the tx!
    const inv_b_to_d = (try b_to_d.more(&b.svc, &b_to_d_out)).?;
    try testing.expectEqualStrings("inv", inv_b_to_d.command);
    try bus.push(.regtest, true, inv_b_to_d);
    for (0..16) |_| {
        const item = bus.pop() orelse break;
        const frame = try bus.decode_frame(.regtest, item.bytes[0..item.len]);
        bus.clock.ms += 1;
        if (item.to_b) {
            if (try d.proto.receive(&d.svc, frame, bus.clock, &d.out)) |m| {
                try bus.push(.regtest, false, m);
            }
            while (try d.proto.more(&d.svc, &d.out)) |m| try bus.push(.regtest, false, m);
        } else {
            if (try b_to_d.receive(&b.svc, frame, bus.clock, &b_to_d_out)) |m| {
                try bus.push(.regtest, true, m);
            }
            while (try b_to_d.more(&b.svc, &b_to_d_out)) |m| try bus.push(.regtest, true, m);
        }
    }
    try testing.expect(d.svc.pending.pool.contains_txid(rec.ids.txid));
    try testing.expect(d.svc.event_count != 0);
}

test "oversized mixed getdata fails atomically, duplicate tx race, and mempool timeout completion" {
    const a = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(a);
    const b = try testing.allocator.create(RegtestPeer);
    defer testing.allocator.destroy(b);
    const bus = try testing.allocator.create(WireBus);
    defer testing.allocator.destroy(bus);
    bus.* = .{};

    try a.open(121, .serve, 0xc01, 18233);
    try b.open(122, .{ .follow = 0 }, 0xc02, 0);

    // Complete handshake manually on B so B sends "mempool", then never reply to "mempool":
    // B must stay incomplete until 20s timeout expires mempool_pending -> complete() == true.
    const va = try a.proto.start(bus.clock, &a.out);
    const vb = try b.proto.start(bus.clock, &b.out);
    const ack_a = (try a.proto.receive(&a.svc, make_frame(vb), bus.clock, &a.out)).?;
    const ack_b = (try b.proto.receive(&b.svc, make_frame(va), bus.clock, &b.out)).?;
    try testing.expect(try a.proto.receive(&a.svc, make_frame(ack_b), bus.clock, &a.out) == null);
    const mp_req = (try b.proto.receive(&b.svc, make_frame(ack_a), bus.clock, &b.out)).?;
    try testing.expectEqualStrings("mempool", mp_req.command);
    try testing.expect(!b.proto.complete());

    bus.clock.ms += tx_relay.default_request_timeout_ms;
    try testing.expect(try b.proto.tick(bus.clock, 55, &b.out) == null);
    try testing.expect(b.proto.complete());

    // Oversized mixed getdata (129 blocks + 1 tx) fails with BufferTooSmall and leaves A clean.
    var over_items: [sync.served_per_request + 2]wire.InventoryItem = undefined;
    for (0..sync.served_per_request + 1) |i| {
        var h: c.Hash = @splat(0);
        std.mem.writeInt(u32, h[0..4], @intCast(i), .little);
        over_items[i] = .{ .block = h };
    }
    over_items[sync.served_per_request + 1] = .{ .tx = @splat(0xee) };
    var over_buf: [6000]u8 = undefined;
    const over_payload = try wire.write_inventory(&over_buf, &over_items, .{});
    try testing.expectError(
        error.BufferTooSmall,
        a.proto.receive(
            &a.svc,
            make_frame(.{ .command = "getdata", .payload = over_payload }),
            bus.clock,
            &a.out,
        ),
    );
    try testing.expectEqual(@as(u32, 0), a.proto.relay.serve_count);
    try testing.expectEqual(@as(u32, 0), a.proto.base.request.count);

    // Duplicate tx race: A requests tx via inv, meanwhile tx is admitted locally before "tx"
    // arrives -> on_tx increments txs_duplicate without erroring or blacklisting in rejected_ring.
    var tx_buf: [256]u8 = undefined;
    const raw = try build_v4_spend(&tx_buf, seed_utxo_txid, 0, 99_900_000, &.{0x51}, 0);
    const dec = try tx.Tx.decode(raw);
    const id = digest.ids(&dec).txid;
    var inv_buf: [64]u8 = undefined;
    const inv_p = try wire.write_inventory(&inv_buf, &.{.{ .tx = id }}, .{});
    bus.clock.ms += 1;
    _ = (try a.proto.receive(
        &a.svc,
        make_frame(.{ .command = "inv", .payload = inv_p }),
        bus.clock,
        &a.out,
    )).?;
    _ = try a.svc.submit(raw, now_sec);
    _ = a.svc.drain_announcements();
    bus.clock.ms += 1;
    try testing.expect(try a.proto.receive(
        &a.svc,
        make_frame(.{ .command = "tx", .payload = raw }),
        bus.clock,
        &a.out,
    ) == null);
    try testing.expectEqual(@as(u32, 1), a.proto.stats.txs_duplicate);
    try testing.expectEqual(@as(u32, 0), a.proto.stats.txs_rejected);
    try testing.expectEqual(@as(u32, 0), a.proto.relay.rejected_len);
}
