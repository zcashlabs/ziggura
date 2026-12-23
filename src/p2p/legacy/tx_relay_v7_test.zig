//! Comprehensive v7 and mixed v4..v7 legacy P2P relay tests for `tx_relay.zig` and
//! `tx_relay_v7.zig`, including real `service.Trial` modern regtest admission, bulk transport,
//! witness malleation / conflict / corruption rejection, stock version restrictions, confirmed
//! `tx_lookup + catalog` v7 serving, and real mainnet `fixtures/nu7.zref` mixed exchange.
//!
//! Provenance and license attribution:
//! - ZIP 239 (`MSG_WTX`, protocol version 170,014), ZIP 248 (v7 format, Variant 0 sighash,
//!   txid/auth digests), ZIP 273 (PQ transparent outputs & namespace-9 isolation), ZIP 280 (NU8),
//!   ZIP 317 Rev 3 (MIT License).
//! - Real mainnet transactions loaded at runtime (tests only) from `fixtures/nu7.zref` via
//!   `src/audit/reference.zig`.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const block = @import("../../consensus/root.zig").block;
const reference = @import("../../testing/root.zig").reference;
const script = @import("../../consensus/root.zig").script;
const idx = @import("../../state/root.zig").index;
const catalog = @import("../../storage/root.zig").catalog;
const tx_lookup = @import("../../storage/root.zig").tx_lookup;
const txpool = @import("../../mempool/root.zig").pool;
const node = @import("../../node/root.zig").host;
const journal = @import("../../storage/root.zig").journal;
const service = @import("../../node/root.zig").service;
const wire = @import("../../wire/root.zig").legacy;
const peer = @import("peer.zig");
const bonsai = @import("../../crypto/root.zig").bonsai;
const v7 = @import("../../chain/root.zig").v7;
const bridge = @import("../../state/root.zig").v7_bridge;
const v7_ledger = @import("../../state/root.zig").v7_ledger;
const tx_relay = @import("tx_relay.zig");

const v7_builder = @import("../../testing/root.zig").v7_builder;
const make_hash = v7_builder.make_hash;
const p2pkh_script = v7_builder.p2pkh_script;
const make_hashlock_pq_body = v7_builder.make_hashlock_pq_body;
const make_hashlock_pq_script = v7_builder.make_hashlock_pq_script;
const build_v7_tx = v7_builder.build_v7_tx;
const sign_v7_p2pkh = v7_builder.sign_v7_p2pkh;

const Op = script.Op;
const vec4_coinbase = @embedFile("../../testdata/v7/v7-vec-4.bin");
const now_sec: u32 = 1_750_000_000;
const disk_bytes: u32 = 128 * 1024;

// -----------------------------------------------------------------------------
// Deterministic Crypto, V7/V5 Builders, and Modern Regtest Service Harness
// -----------------------------------------------------------------------------

fn build_v5_tx(out: []u8, prev_hash: c.Hash, salt: u8, amount: i64) ![]const u8 {
    assert(out.len >= 128);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0005);
    try w.int(u32, tx.groups[5]);
    try w.int(u32, 0xc2d6_d0b4);
    try w.int(u32, 0);
    try w.int(u32, 0);
    try w.compact(1);
    try w.put(&prev_hash);
    try w.int(u32, 0);
    try w.compact(2);
    try w.int(u8, Op.one);
    try w.int(u8, salt);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(i64, amount);
    try w.compact(1);
    try w.int(u8, Op.one);
    try w.put(&.{ 0, 0, 0 });
    assert(w.pos < out.len);
    return w.written();
}

const ServiceNode = struct {
    host: node.Trial,
    host_mem: node.Trial.Memory,
    svc: service.Trial,
    svc_mem: service.Memory,
    staged: [disk_bytes]u8,
    durable: [disk_bytes]u8,
    disk: journal.FaultStore,

    fn open(self: *ServiceNode, seed: u64, modern: bool) !void {
        self.disk = journal.FaultStore.init(&self.staged, &self.durable);
        try self.host.open_profile(
            &self.host_mem,
            &self.disk,
            .regtest,
            @splat(1),
            now_sec,
            modern,
        );
        try self.svc.init(&self.host, &self.svc_mem, seed);
        assert(self.host.modern == modern);
        assert(self.svc.pending.pool.count == 0);
    }

    fn seed_legacy(self: *ServiceNode, hash: c.Hash, vout: u32, amt: i64, spk: []const u8) !void {
        assert(amt > 0);
        try self.host.index.begin(self.host.index.stamp);
        try self.host.index.insert(idx.outpoint(hash, vout), .{
            .amount = amt,
            .height = 1,
            .coinbase = false,
            .script = spk,
        });
        self.host.head.balances[0] += amt;
        self.host.index.publish(self.host.head.chain.tip);
        self.svc.pending.stamp = self.host.index.stamp;
        assert(self.host.index.state == .published);
    }

    fn seed_pq_ns9(self: *ServiceNode, hash: c.Hash, vout: u32, amt: i64, commit: c.Hash) !void {
        assert(amt > 0);
        const lock = v7_ledger.encode_pq_lock(.{
            .format = bonsai.pq_format_0,
            .scheme = bonsai.pq_scheme_bonsai,
            .commitment = commit,
        });
        try self.host.index.begin(self.host.index.stamp);
        try self.host.index.insert(v7_ledger.pq_outpoint(hash, vout), .{
            .amount = amt,
            .height = 1,
            .coinbase = false,
            .script = &lock,
        });
        self.host.head.balances[0] += amt;
        self.host.index.publish(self.host.head.chain.tip);
        self.svc.pending.stamp = self.host.index.stamp;
        assert(self.host.index.state == .published);
    }

    fn relay_ctx(self: *const ServiceNode) tx_relay.Context {
        assert(!self.host.stopped);
        assert(self.svc.indexed);
        return .{
            .pool = &self.svc.pending.pool,
            .tx_index = &self.svc.lookup,
            .cat = &self.host.catalog,
        };
    }
};

fn sync_modern_regtest_pair(a: *ServiceNode, b: *ServiceNode, target_height: u32) !void {
    assert(target_height >= 1 and target_height <= 30);
    _ = try a.svc.generate(target_height, now_sec);
    for (1..target_height + 1) |h| {
        const raw = try a.host.catalog.at(@intCast(h));
        try b.svc.accept(raw, now_sec);
    }
    assert(a.host.catalog.height == target_height);
    assert(std.mem.eql(u8, &a.host.catalog.tip(), &b.host.catalog.tip()));
}

fn assert_peer_invariants(p: *const tx_relay.Peer) void {
    assert(p.pending_count <= tx_relay.max_pending_requests);
    assert(p.serve_cursor <= p.serve_count);
    assert(p.serve_count <= tx_relay.max_serve_items);
    assert(p.serve_missing_count <= tx_relay.max_serve_items);
    assert(p.announce_count <= tx_relay.max_announce_queue);
    assert(p.known_len <= tx_relay.max_known_ring);
    assert(p.known_cursor < tx_relay.max_known_ring);
    assert(p.rejected_len <= tx_relay.max_rejected_ring);
    assert(p.rejected_cursor < tx_relay.max_rejected_ring);
}

// -----------------------------------------------------------------------------
// 1. Real Modern Regtest service.Trial + tx_relay.Peer V7 Exchange
// -----------------------------------------------------------------------------

test "tx_relay v7: modern regtest service.Trial exchange (P2PKH, PQ, null-script, parent-child)" {
    const node_a = try testing.allocator.create(ServiceNode);
    defer testing.allocator.destroy(node_a);
    const node_b = try testing.allocator.create(ServiceNode);
    defer testing.allocator.destroy(node_b);
    try node_a.open(0x1111, true);
    try node_b.open(0x2222, true);
    try sync_modern_regtest_pair(node_a, node_b, 25);

    const sk: u64 = 0x7373;
    const spk = p2pkh_script(sk);
    const pq_body = make_hashlock_pq_body("relay-v7-secret");
    const pq_commit = try bonsai.body_commitment(&pq_body);
    var pq_sig_buf: [128]u8 = undefined;
    const pq_ssig = try make_hashlock_pq_script(&pq_sig_buf, "relay-v7-secret", &pq_body);

    const src_p2pkh = make_hash(1001);
    const src_null = make_hash(1002);
    const src_pq = make_hash(1003);
    for ([_]*ServiceNode{ node_a, node_b }) |n| {
        try n.seed_legacy(src_p2pkh, 0, 25_000_000, &spk);
        try n.seed_legacy(src_null, 0, 10_000_000, &.{Op.one});
        try n.seed_pq_ns9(src_pq, 0, 10_000_000, pq_commit);
    }

    // 1) Signed v7 P2PKH tx -> legacy output 0 + PQ output 1.
    var b1: [4096]u8 = undefined;
    const raw_p2pkh = try sign_v7_p2pkh(
        &b1,
        src_p2pkh,
        0,
        25_000_000,
        sk,
        &.{.{ .value = 15_000_000, .script = &spk }},
        &.{.{ .value = 9_990_000, .commitment = pq_commit }},
        &.{},
        &.{},
        10_000,
        100,
    );
    const r_p2pkh = try node_a.svc.submit(raw_p2pkh, now_sec);

    // 2) Null-script (OP_TRUE) v7 tx with empty scriptSig.
    var b2: [4096]u8 = undefined;
    const raw_null = try build_v7_tx(&b2, .{
        .expiry = 100,
        .leg_in = &.{.{ .hash = src_null, .index = 0, .script_sig = &.{} }},
        .leg_out = &.{.{ .value = 9_990_000, .script = &spk }},
        .delta_t = 10_000,
        .delta_fee = -10_000,
    });
    _ = try node_a.svc.submit(raw_null, now_sec);

    // 3) Confirmed PQ namespace-9 spend.
    var b3: [4096]u8 = undefined;
    const raw_pq = try build_v7_tx(&b3, .{
        .expiry = 100,
        .pq_in = &.{.{ .hash = src_pq, .index = 0, .script_sig = pq_ssig }},
        .leg_out = &.{.{ .value = 9_990_000, .script = &spk }},
        .delta_t = 10_000,
        .delta_fee = -10_000,
    });
    _ = try node_a.svc.submit(raw_pq, now_sec);

    // 4) Unconfirmed v7 child spending BOTH legacy out 0 and PQ out 1 of tx #1!
    var b4: [4096]u8 = undefined;
    const raw_child = try sign_v7_p2pkh(
        &b4,
        r_p2pkh.ids.txid,
        0,
        15_000_000,
        sk,
        &.{.{ .value = 24_970_000, .script = &spk }},
        &.{},
        &.{.{ .hash = r_p2pkh.ids.txid, .index = 1, .script_sig = pq_ssig }},
        &.{.{
            .value = 9_990_000,
            .format = bonsai.pq_format_0,
            .scheme = bonsai.pq_scheme_bonsai,
            .commitment = pq_commit,
        }},
        20_000,
        100,
    );
    const r_child = try node_a.svc.submit(raw_child, now_sec);
    try testing.expectEqual(@as(u32, 4), node_a.svc.pending.pool.count);

    // Relay all 4 via native ZIP 239 MSG_WTX mempool -> inv -> getdata -> tx -> svc_b.submit!
    var peer_a = tx_relay.Peer.init(.{});
    var peer_b = tx_relay.Peer.init(.{});
    var buf_a: [tx_relay.min_response_buffer_bytes]u8 = undefined;
    var buf_b: [tx_relay.min_response_buffer_bytes]u8 = undefined;

    const req_mp = try peer_b.request_mempool(1_000);
    const inv_msg = (try peer_a.on_message(node_a.relay_ctx(), req_mp, 1_010, &buf_a)).response.?;
    try testing.expectEqualStrings("inv", inv_msg.command);

    // Verify all 4 advertised items are native ZIP 239 MSG_WTX with real auth digests.
    var inv_items: [8]wire.InventoryItem = undefined;
    const parsed_inv = try wire.read_inventory(inv_msg.payload, &inv_items, .{});
    try testing.expectEqual(@as(usize, 4), parsed_inv.len);
    for (parsed_inv) |item| try testing.expect(item == .wtx);
    try testing.expectEqual(r_p2pkh.ids.txid, parsed_inv[0].wtx.txid);
    try testing.expectEqual(r_p2pkh.ids.auth, parsed_inv[0].wtx.auth_digest);
    try testing.expectEqual(r_child.ids.txid, parsed_inv[3].wtx.txid);
    try testing.expectEqual(r_child.ids.auth, parsed_inv[3].wtx.auth_digest);

    const gd_msg = (try peer_b.on_message(node_b.relay_ctx(), inv_msg, 1_020, &buf_b)).response.?;
    try testing.expectEqualStrings("getdata", gd_msg.command);

    var next_msg = (try peer_a.on_message(node_a.relay_ctx(), gd_msg, 1_030, &buf_a)).response;
    var admitted: u32 = 0;
    while (next_msg) |tx_msg| {
        try testing.expectEqualStrings("tx", tx_msg.command);
        const out_b = try peer_b.on_message(node_b.relay_ctx(), tx_msg, 1_040 + admitted, &buf_b);
        const cand = out_b.candidate_tx.?;
        try testing.expectEqual(@as(u32, 7), cand.version);
        try testing.expect(cand.id == .witnessed);
        try testing.expect(cand.solicited);
        const receipt = try node_b.svc.submit(cand.raw, now_sec);
        try testing.expectEqual(cand.ids, receipt.ids);
        admitted += 1;
        next_msg = try peer_a.next_outbound(node_a.relay_ctx(), &buf_a);
    }
    try testing.expectEqual(@as(u32, 4), admitted);
    try testing.expectEqual(@as(u32, 4), node_b.svc.pending.pool.count);
    try testing.expectEqual(@as(u32, 0), peer_b.pending_count);

    // Re-sending inv produces zero duplicate getdata (Peer B's pool holds exact WtxIds).
    const dup = try peer_b.on_message(node_b.relay_ctx(), inv_msg, 2_000, &buf_b);
    try testing.expect(dup.response == null);
    assert_peer_invariants(&peer_a);
    assert_peer_invariants(&peer_b);
}

// -----------------------------------------------------------------------------
// 2. Bad Digest / Malleation / Conflict / Corruption Rejection
// -----------------------------------------------------------------------------

test "tx_relay v7: witness malleation, corruption, coinbase, and service conflict rejection" {
    const node_b = try testing.allocator.create(ServiceNode);
    defer testing.allocator.destroy(node_b);
    try node_b.open(0x3333, true);
    _ = try node_b.svc.generate(25, now_sec);

    const spk = p2pkh_script(0x8888);
    const src1 = make_hash(2001);
    try node_b.seed_legacy(src1, 0, 10_000_000, &.{Op.one});

    // Two v7 txs with IDENTICAL txid and DIFFERENT auth_digest (altered scriptSig).
    var good_buf: [2048]u8 = undefined;
    var bad_buf: [2048]u8 = undefined;
    const good_raw = try build_v7_tx(&good_buf, .{
        .expiry = 100,
        .leg_in = &.{.{ .hash = src1, .index = 0, .script_sig = &.{} }},
        .leg_out = &.{.{ .value = 9_990_000, .script = &spk }},
        .delta_t = 10_000,
        .delta_fee = -10_000,
    });
    const bad_raw = try build_v7_tx(&bad_buf, .{
        .expiry = 100,
        .leg_in = &.{.{ .hash = src1, .index = 0, .script_sig = &.{Op.one} }},
        .leg_out = &.{.{ .value = 9_990_000, .script = &spk }},
        .delta_t = 10_000,
        .delta_fee = -10_000,
    });
    const good_ltx = try bridge.LedgerTx.decode(good_raw);
    const bad_ltx = try bridge.LedgerTx.decode(bad_raw);
    try testing.expectEqual(good_ltx.ids().txid, bad_ltx.ids().txid);
    try testing.expect(!std.mem.eql(u8, &good_ltx.ids().auth, &bad_ltx.ids().auth));
    const good_id = tx_relay.TxId.from_ledger_tx(&good_ltx);
    const bad_id = tx_relay.TxId.from_ledger_tx(&bad_ltx);

    var p = tx_relay.Peer.init(.{});
    var inv_buf: [128]u8 = undefined;
    var out: [tx_relay.min_response_buffer_bytes]u8 = undefined;

    // 1) Request good_id -> deliver malleated bad_raw => AuthDigestMismatch; good_id stays pending.
    const inv_good = try wire.write_inventory(&inv_buf, &.{good_id.to_inventory()}, .{});
    _ = try p.on_message(node_b.relay_ctx(), .{ .command = "inv", .payload = inv_good }, 10, &out);
    try testing.expectError(
        error.AuthDigestMismatch,
        p.on_message(node_b.relay_ctx(), .{ .command = "tx", .payload = bad_raw }, 20, &out),
    );
    try testing.expect(p.is_pending(good_id));

    // 2) Corrupted/truncated/trailing v7 bytes => InvalidTransaction; coinbase => Coinbase.
    try testing.expectError(
        error.InvalidTransaction,
        p.on_message(
            node_b.relay_ctx(),
            .{ .command = "tx", .payload = good_raw[0 .. good_raw.len - 1] },
            21,
            &out,
        ),
    );
    var corrupt: [2048]u8 = undefined;
    @memcpy(corrupt[0..good_raw.len], good_raw);
    corrupt[good_raw.len] = 0xaa;
    try testing.expectError(
        error.InvalidTransaction,
        p.on_message(
            node_b.relay_ctx(),
            .{ .command = "tx", .payload = corrupt[0 .. good_raw.len + 1] },
            22,
            &out,
        ),
    );
    corrupt[8] ^= 0xff; // bad consensus branch id
    try testing.expectError(
        error.InvalidTransaction,
        p.on_message(
            node_b.relay_ctx(),
            .{ .command = "tx", .payload = corrupt[0..good_raw.len] },
            23,
            &out,
        ),
    );
    try testing.expectError(
        error.CoinbaseTransaction,
        p.on_message(node_b.relay_ctx(), .{ .command = "tx", .payload = vec4_coinbase }, 24, &out),
    );

    // 3) Unrelated v7 tx while good_id is pending => HashMismatch.
    var other_buf: [2048]u8 = undefined;
    const other_raw = try build_v7_tx(&other_buf, .{
        .expiry = 100,
        .leg_in = &.{.{ .hash = make_hash(2099), .index = 0, .script_sig = &.{} }},
        .leg_out = &.{.{ .value = 9_990_000, .script = &spk }},
        .delta_t = 10_000,
        .delta_fee = -10_000,
    });
    try testing.expectError(
        error.HashMismatch,
        p.on_message(node_b.relay_ctx(), .{ .command = "tx", .payload = other_raw }, 25, &out),
    );

    // 4) Delivering honest good_raw succeeds and admits cleanly into node_b.svc!
    const ok = try p.on_message(
        node_b.relay_ctx(),
        .{ .command = "tx", .payload = good_raw },
        30,
        &out,
    );
    _ = try node_b.svc.submit(ok.candidate_tx.?.raw, now_sec);

    // 5) Conflicting double-spend v7 tx passes relay framing but fails service.Trial.submit with
    //    InputConflict, and record_rejected suppresses subsequent inv re-fetching!
    var conf_buf: [2048]u8 = undefined;
    const conf_raw = try build_v7_tx(&conf_buf, .{
        .expiry = 101,
        .leg_in = &.{.{ .hash = src1, .index = 0, .script_sig = &.{} }},
        .leg_out = &.{.{ .value = 9_980_000, .script = &spk }},
        .delta_t = 20_000,
        .delta_fee = -20_000,
    });
    const conf_id = tx_relay.TxId.from_ledger_tx(&try bridge.LedgerTx.decode(conf_raw));
    const inv_conf = try wire.write_inventory(&inv_buf, &.{conf_id.to_inventory()}, .{});
    _ = try p.on_message(node_b.relay_ctx(), .{ .command = "inv", .payload = inv_conf }, 40, &out);
    const got_conf = try p.on_message(
        node_b.relay_ctx(),
        .{ .command = "tx", .payload = conf_raw },
        50,
        &out,
    );
    try testing.expectError(
        error.InputConflict,
        node_b.svc.submit(got_conf.candidate_tx.?.raw, now_sec),
    );
    p.record_rejected(conf_id);
    const re_inv = try p.on_message(
        node_b.relay_ctx(),
        .{ .command = "inv", .payload = inv_conf },
        60,
        &out,
    );
    try testing.expect(re_inv.response == null);

    // 6) ZIP 239 non-blocking recovery: rejecting bad_id does NOT block fetching good_id!
    var p2 = tx_relay.Peer.init(.{});
    p2.record_rejected(bad_id);
    const inv_bad = try wire.write_inventory(&inv_buf, &.{bad_id.to_inventory()}, .{});
    try testing.expect((try p2.on_message(
        .{ .pool = &node_b.svc.pending.pool },
        .{ .command = "inv", .payload = inv_bad },
        10,
        &out,
    )).response == null);

    // 7) Requesting MSG_TX(good_txid) and receiving v7 good_raw => TxVersionMismatch.
    const empty_mem = try testing.allocator.create(txpool.Memory(.{
        .max_txs = 16,
        .max_bytes = 64 * 1024,
        .max_tx_bytes = 32 * 1024,
        .max_conflicts = 64,
        .max_edges = 32,
        .txid_buckets = 32,
        .conflict_buckets = 128,
    }));
    defer testing.allocator.destroy(empty_mem);
    var empty_pool = empty_mem.init();
    var p_ver = tx_relay.Peer.init(.{});
    const inv_leg = try wire.write_inventory(&inv_buf, &.{.{ .tx = good_ltx.ids().txid }}, .{});
    _ = try p_ver.on_message(
        .{ .pool = &empty_pool },
        .{ .command = "inv", .payload = inv_leg },
        10,
        &out,
    );
    try testing.expectError(
        error.TxVersionMismatch,
        p_ver.on_message(
            .{ .pool = &empty_pool },
            .{ .command = "tx", .payload = good_raw },
            20,
            &out,
        ),
    );
}

// -----------------------------------------------------------------------------
// 3. Stock Version Restrictions Matrix (Pre-ZIP-239, Pre-NU5, Pre-NU8, Non-Modern)
// -----------------------------------------------------------------------------

test "tx_relay v7: stock version restrictions (pre-ZIP-239, pre-NU5, pre-NU8, non-modern)" {
    const SmallMem = txpool.Memory(.{
        .max_txs = 16,
        .max_bytes = 64 * 1024,
        .max_tx_bytes = 32 * 1024,
        .max_conflicts = 64,
        .max_edges = 32,
        .txid_buckets = 32,
        .conflict_buckets = 128,
    });
    const mem = try testing.allocator.create(SmallMem);
    defer testing.allocator.destroy(mem);
    var pool = mem.init();
    var out: [tx_relay.min_response_buffer_bytes]u8 = undefined;
    var inv_buf: [256]u8 = undefined;

    var v5_buf: [256]u8 = undefined;
    var v7_buf: [2048]u8 = undefined;
    const v5_raw = try build_v5_tx(&v5_buf, make_hash(3001), 1, 100_000);
    const v7_raw = try build_v7_tx(&v7_buf, .{
        .leg_in = &.{.{ .hash = make_hash(3002), .index = 0, .script_sig = &.{} }},
        .leg_out = &.{.{ .value = 100_000, .script = &.{Op.one} }},
        .delta_t = 10_000,
        .delta_fee = -10_000,
    });
    const v5_ids = try pool.insert_bytes(v5_raw, .{}, 30);
    const v7_ids = try pool.insert_bytes(v7_raw, .{}, 30);
    const v5_id = tx_relay.TxId{
        .witnessed = .{ .txid = v5_ids.txid, .auth_digest = v5_ids.auth },
    };
    const v7_id = tx_relay.TxId{
        .witnessed = .{ .txid = v7_ids.txid, .auth_digest = v7_ids.auth },
    };

    // 1) Pre-ZIP-239 peer (protocol_version < 170_014): rejects MSG_WTX and v7 tx, empty mempool.
    const old_lim = try wire.negotiate_limits(
        wire.protocol_version_nu7_mainnet,
        wire.protocol_version_wtx - 1,
        wire.protocol_version_min,
    );
    var p_old = tx_relay.Peer.init(.{ .limits = old_lim });
    try testing.expect(!p_old.v7_enabled());
    try testing.expectError(
        error.UnsupportedTxVersion,
        p_old.on_message(.{ .pool = &pool }, .{ .command = "tx", .payload = v7_raw }, 10, &out),
    );
    const mp_old = (try p_old.on_message(
        .{ .pool = &pool },
        .{ .command = "mempool", .payload = "" },
        20,
        &out,
    )).response.?;
    var items: [8]wire.InventoryItem = undefined;
    try testing.expectEqual(
        @as(usize, 0),
        (try wire.read_inventory(mp_old.payload, &items, old_lim)).len,
    );

    // 2) Pre-NU5 peer (allow_wtx = true, allow_v5_relay = false): rejects v7 tx & skips both.
    var p_pre_nu5 = tx_relay.Peer.init(.{ .allow_v5_relay = false });
    try testing.expect(!p_pre_nu5.v7_enabled());
    try testing.expectError(
        error.UnsupportedTxVersion,
        p_pre_nu5.on_message(.{ .pool = &pool }, .{ .command = "tx", .payload = v7_raw }, 10, &out),
    );

    // 3) Pre-NU8 peer (allow_v5_relay = true, allow_v7_relay = false):
    //    serves v5 via MSG_WTX, hides & refuses v7 on mempool, getdata, and inbound tx!
    var p_pre_nu8 = tx_relay.Peer.init(.{ .allow_v5_relay = true, .allow_v7_relay = false });
    try testing.expect(p_pre_nu8.wtx_enabled());
    try testing.expect(!p_pre_nu8.v7_enabled());
    const mp_nu7 = (try p_pre_nu8.on_message(
        .{ .pool = &pool },
        .{ .command = "mempool", .payload = "" },
        10,
        &out,
    )).response.?;
    const nu7_inv = try wire.read_inventory(mp_nu7.payload, &items, .{});
    try testing.expectEqual(@as(usize, 1), nu7_inv.len);
    try testing.expectEqual(v5_ids.txid, nu7_inv[0].wtx.txid);

    // getdata for [v5_id, v7_id] serves v5 and returns notfound for v7!
    const gd_both = try wire.write_inventory(
        &inv_buf,
        &.{ v5_id.to_inventory(), v7_id.to_inventory() },
        .{},
    );
    const s1 = (try p_pre_nu8.on_message(
        .{ .pool = &pool },
        .{ .command = "getdata", .payload = gd_both },
        20,
        &out,
    )).response.?;
    try testing.expectEqualStrings("tx", s1.command);
    try testing.expectEqualSlices(u8, v5_raw, s1.payload);
    const s2 = (try p_pre_nu8.next_outbound(.{ .pool = &pool }, &out)).?;
    try testing.expectEqualStrings("notfound", s2.command);
    try testing.expectError(
        error.UnsupportedTxVersion,
        p_pre_nu8.on_message(.{ .pool = &pool }, .{ .command = "tx", .payload = v7_raw }, 30, &out),
    );

    // 4) Stock MSG_TX restriction: default serve_v5_on_msg_tx == false returns notfound for v7.
    var p_nu8 = tx_relay.Peer.init(.{});
    const gd_leg_v7 = try wire.write_inventory(&inv_buf, &.{.{ .tx = v7_ids.txid }}, .{});
    const r_leg = (try p_nu8.on_message(
        .{ .pool = &pool },
        .{ .command = "getdata", .payload = gd_leg_v7 },
        10,
        &out,
    )).response.?;
    try testing.expectEqualStrings("notfound", r_leg.command);

    // 5) Non-modern ordinary regtest service.Trial rejects v7 with UnsupportedVersion!
    const stock_node = try testing.allocator.create(ServiceNode);
    defer testing.allocator.destroy(stock_node);
    try stock_node.open(0x4444, false);
    _ = try stock_node.svc.generate(2, now_sec);
    try stock_node.seed_legacy(make_hash(3002), 0, 110_000, &.{Op.one});
    try testing.expectError(error.Version, stock_node.svc.submit(v7_raw, now_sec));
}

// -----------------------------------------------------------------------------
// 4. Serving Confirmed V7 Transactions from tx_lookup + Catalog
// -----------------------------------------------------------------------------

test "tx_relay v7: serving confirmed v7 transactions from tx_lookup + catalog via MSG_WTX" {
    const node_a = try testing.allocator.create(ServiceNode);
    defer testing.allocator.destroy(node_a);
    try node_a.open(0x5555, true);
    _ = try node_a.svc.generate(25, now_sec);

    // Height 25 coinbase in modern regtest is a real NU8 v7 transaction in Catalog + tx_lookup!
    const loc25 = node_a.svc.lookup.block_entry(25, 0).?;
    const wtx_ok = tx_relay.TxId{ .witnessed = .{ .txid = loc25.txid, .auth_digest = loc25.auth } };
    var bad_auth = loc25.auth;
    bad_auth[0] ^= 0xff;
    const wtx_bad = tx_relay.TxId{ .witnessed = .{ .txid = loc25.txid, .auth_digest = bad_auth } };

    var srv = tx_relay.Peer.init(.{});
    var gd_buf: [256]u8 = undefined;
    var out: [tx_relay.min_response_buffer_bytes]u8 = undefined;
    const gd = try wire.write_inventory(
        &gd_buf,
        &.{ wtx_ok.to_inventory(), wtx_bad.to_inventory(), .{ .tx = loc25.txid } },
        .{},
    );
    const r1 = (try srv.on_message(
        node_a.relay_ctx(),
        .{ .command = "getdata", .payload = gd },
        100,
        &out,
    )).response.?;
    try testing.expectEqualStrings("tx", r1.command);
    const decoded = try bridge.LedgerTx.decode(r1.payload);
    try testing.expectEqual(@as(u32, 7), decoded.version());
    try testing.expectEqual(loc25.txid, decoded.ids().txid);
    try testing.expectEqual(loc25.auth, decoded.ids().auth);

    // Both bad_auth and MSG_TX(v7) miss and consolidate into one trailing notfound!
    const r2 = (try srv.next_outbound(node_a.relay_ctx(), &out)).?;
    try testing.expectEqualStrings("notfound", r2.command);
    var nf: [4]wire.InventoryItem = undefined;
    try testing.expectEqual(@as(usize, 2), (try wire.read_inventory(r2.payload, &nf, .{})).len);

    // Pre-NU8 peer (allow_v7_relay = false) does NOT serve confirmed v7 even with exact WtxId!
    var srv_no_v7 = tx_relay.Peer.init(.{ .allow_v7_relay = false });
    const gd_one = try wire.write_inventory(&gd_buf, &.{wtx_ok.to_inventory()}, .{});
    const r_no = (try srv_no_v7.on_message(
        node_a.relay_ctx(),
        .{ .command = "getdata", .payload = gd_one },
        100,
        &out,
    )).response.?;
    try testing.expectEqualStrings("notfound", r_no.command);
}

// -----------------------------------------------------------------------------
// 5. Bulk V7 Transport Stress Test (160 v7 txs across batch/queue caps)
// -----------------------------------------------------------------------------

test "tx_relay v7: bulk transport of 160 v7 transactions across bounded batch and queue caps" {
    const BulkLimits: txpool.Limits = .{
        .max_txs = 256,
        .max_bytes = 512 * 1024,
        .max_tx_bytes = 64 * 1024,
        .max_conflicts = 512,
        .max_edges = 256,
        .txid_buckets = 512,
        .conflict_buckets = 1024,
    };
    const mem_a = try testing.allocator.create(txpool.Memory(BulkLimits));
    defer testing.allocator.destroy(mem_a);
    const mem_b = try testing.allocator.create(txpool.Memory(BulkLimits));
    defer testing.allocator.destroy(mem_b);
    var pool_a = mem_a.init();
    var pool_b = mem_b.init();

    const total_txs: u32 = 160;
    var tx_buf: [1024]u8 = undefined;
    for (0..total_txs) |i| {
        const raw = try build_v7_tx(&tx_buf, .{
            .leg_in = &.{.{ .hash = make_hash(5000 + i), .index = 0, .script_sig = &.{} }},
            .leg_out = &.{.{ .value = 10_000 + i, .script = &.{Op.one} }},
            .delta_t = 10_000,
            .delta_fee = -10_000,
        });
        _ = try pool_a.insert_bytes(raw, .{ .fee = 10_000 }, 30);
    }
    try testing.expectEqual(total_txs, pool_a.count);

    var peer_a = tx_relay.Peer.init(.{});
    var peer_b = tx_relay.Peer.init(.{});
    var buf_a: [tx_relay.min_response_buffer_bytes]u8 = undefined;
    var buf_b: [tx_relay.min_response_buffer_bytes]u8 = undefined;

    // Peer A emits all 160 v7 MSG_WTX items in one mempool inv (<= max_inv_send = 256).
    const mp_req = try peer_b.request_mempool(1_000);
    const inv_msg = (try peer_a.on_message(.{ .pool = &pool_a }, mp_req, 1_010, &buf_a)).response.?;
    var now_ms: u64 = 1_020;

    // Peer B fetches in bounded 64-item batches across 3 rounds (64 + 64 + 32 = 160)!
    var rounds: u32 = 0;
    while (pool_b.count < total_txs) : (rounds += 1) {
        assert(rounds < 8);
        const b_inv = try peer_b.on_message(.{ .pool = &pool_b }, inv_msg, now_ms, &buf_b);
        now_ms += 10;
        const gd = b_inv.response.?;
        try testing.expectEqualStrings("getdata", gd.command);
        try testing.expect(peer_b.pending_count <= tx_relay.max_getdata_batch);

        var next_msg = (try peer_a.on_message(.{ .pool = &pool_a }, gd, now_ms, &buf_a)).response;
        while (next_msg) |tx_msg| {
            try testing.expectEqualStrings("tx", tx_msg.command);
            now_ms += 1;
            const out_b = try peer_b.on_message(.{ .pool = &pool_b }, tx_msg, now_ms, &buf_b);
            const cand = out_b.candidate_tx.?;
            try testing.expectEqual(@as(u32, 7), cand.version);
            _ = try pool_b.insert_bytes(cand.raw, .{ .fee = 10_000 }, 30);
            next_msg = try peer_a.next_outbound(.{ .pool = &pool_a }, &buf_a);
        }
        assert_peer_invariants(&peer_a);
        assert_peer_invariants(&peer_b);
    }
    try testing.expectEqual(@as(u32, 3), rounds);
    try testing.expectEqual(total_txs, pool_b.count);
    try testing.expect(peer_b.stats.backpressure_drops >= total_txs - tx_relay.max_getdata_batch);

    // Outbound v7 announcement queue enforces max_announce_queue = 128 cap cleanly.
    var ann = tx_relay.Peer.init(.{});
    var ordered: [256]c.Hash = undefined;
    const all_ids = try pool_a.ordered_txids(ordered[0..total_txs]);
    for (all_ids[0..tx_relay.max_announce_queue]) |tid| {
        const entry = pool_a.get(tid).?;
        try testing.expect(try ann.queue_announcement(tx_relay.TxId.from_pool_entry(&entry)));
    }
    const overflow_entry = pool_a.get(all_ids[tx_relay.max_announce_queue]).?;
    try testing.expectError(
        error.AnnounceQueueFull,
        ann.queue_announcement(tx_relay.TxId.from_pool_entry(&overflow_entry)),
    );
    try drain_queued(&ann, &pool_a, all_ids[0..tx_relay.max_announce_queue], &buf_a, &buf_b);
    try testing.expectEqual(@as(u32, 0), ann.announce_count);
}

fn drain_queued(
    ann: *tx_relay.Peer,
    pool: *const txpool.Pool,
    ordered: []const c.Hash,
    buf_a: []u8,
    buf_b: []u8,
) !void {
    assert(ordered.len == tx_relay.max_announce_queue);
    const ctx = tx_relay.Context{ .pool = pool };
    var consumed: u32 = 0;
    for (0..tx_relay.max_announce_queue) |i| {
        if (ann.announce_count == 0) break;
        const now = 1_000 + i * 500;
        _ = try ann.tick(now, null);
        const inv = (try ann.next_outbound(ctx, buf_a)).?;
        try testing.expectEqualStrings("inv", inv.command);
        const n = inv.payload[0];
        try testing.expect(n > 0 and n <= 4);
        try testing.expectEqual(@as(u32, n) * 68 + 1, inv.payload.len);
        const ask = @import("peer.zig").Message{ .command = "getdata", .payload = inv.payload };
        const first = try ann.on_message(ctx, ask, now + 1, buf_b);
        for (0..n) |j| {
            const reply = if (j == 0) first.response.? else (try ann.next_outbound(ctx, buf_b)).?;
            try testing.expectEqualStrings("tx", reply.command);
            try testing.expectEqualSlices(u8, pool.get(ordered[consumed]).?.raw, reply.payload);
            consumed += 1;
        }
        try testing.expect(try ann.next_outbound(ctx, buf_b) == null);
    }
    try testing.expectEqual(ordered.len, consumed);
    assert(consumed == tx_relay.max_announce_queue);
}

// -----------------------------------------------------------------------------
// 6. Real Mainnet fixtures/nu7.zref (v4/v5/v6) + NU8 V7 Mixed Relay & Fuzz
// -----------------------------------------------------------------------------

test "tx_relay v7: mixed real mainnet nu7.zref (v4/v5/v6) + NU8 v7 relay and adversarial stress" {
    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    const MixLimits: txpool.Limits = .{
        .max_txs = 64,
        .max_bytes = 2 * 1024 * 1024,
        .max_tx_bytes = c.max_block,
        .max_conflicts = 4096,
        .max_edges = 256,
        .txid_buckets = 128,
        .conflict_buckets = 8192,
    };
    const mem_a = try testing.allocator.create(txpool.Memory(MixLimits));
    defer testing.allocator.destroy(mem_a);
    const mem_b = try testing.allocator.create(txpool.Memory(MixLimits));
    defer testing.allocator.destroy(mem_b);
    var pool_a = mem_a.init();
    var pool_b = mem_b.init();

    var saw_v4: u32 = 0;
    var saw_v5: u32 = 0;
    var saw_v6: u32 = 0;
    var ref_reader = try reference.Reader.init(data);
    for (0..reference.count) |_| {
        const rec = try ref_reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tx_r = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |i| {
            const decoded = try tx.Tx.read(&tx_r);
            if (i == 0) continue;
            if (decoded.version == 4 and saw_v4 >= 2) continue;
            if (decoded.version == 5 and saw_v5 >= 2) continue;
            if (decoded.version == 6 and saw_v6 >= 2) continue;
            if (pool_a.insert(&decoded, .{ .fee = 10_000 }, 0)) |_| {
                if (decoded.version == 4) saw_v4 += 1;
                if (decoded.version == 5) saw_v5 += 1;
                if (decoded.version == 6) saw_v6 += 1;
            } else |_| {}
        }
        if (saw_v4 >= 2 and saw_v5 >= 2 and saw_v6 >= 2) break;
    }

    // Add 3 NU8 v7 transactions alongside the real mainnet v4/v5/v6 transactions.
    var v7_buf: [1024]u8 = undefined;
    for (0..3) |j| {
        const raw = try build_v7_tx(&v7_buf, .{
            .leg_in = &.{.{ .hash = make_hash(8000 + j), .index = 0, .script_sig = &.{} }},
            .pq_out = &.{.{ .value = 50_000, .commitment = make_hash(8100 + j) }},
            .delta_t = 10_000,
            .delta_fee = -10_000,
        });
        _ = try pool_a.insert_bytes(raw, .{ .fee = 10_000 }, 0);
    }
    const expected = pool_a.count;
    try testing.expect(saw_v4 >= 1 and saw_v5 >= 2 and saw_v6 >= 2);

    var pa = tx_relay.Peer.init(.{});
    var pb = tx_relay.Peer.init(.{});
    var ba: [tx_relay.min_response_buffer_bytes]u8 = undefined;
    var bb: [tx_relay.min_response_buffer_bytes]u8 = undefined;

    const req = try pb.request_mempool(100);
    const inv = (try pa.on_message(.{ .pool = &pool_a }, req, 110, &ba)).response.?;
    const gd = (try pb.on_message(.{ .pool = &pool_b }, inv, 120, &bb)).response.?;
    var cur = (try pa.on_message(.{ .pool = &pool_a }, gd, 130, &ba)).response;
    var saw_v7_relayed: u32 = 0;
    while (cur) |msg| {
        const res = try pb.on_message(.{ .pool = &pool_b }, msg, 140 + saw_v7_relayed, &bb);
        const cand = res.candidate_tx.?;
        if (cand.version == 7) saw_v7_relayed += 1;
        _ = try pool_b.insert_bytes(cand.raw, .{ .fee = 10_000 }, 0);
        cur = try pa.next_outbound(.{ .pool = &pool_a }, &ba);
    }
    try testing.expectEqual(@as(u32, 3), saw_v7_relayed);
    try testing.expectEqual(expected, pool_b.count);

    // Seeded adversarial v7 misbehavior loop preserving all bounded peer invariants.
    var prng = std.Random.DefaultPrng.init(0x7637_5245_4c41_5901);
    const rng = prng.random();
    var victim = tx_relay.Peer.init(.{ .request_timeout_ms = 1_500 });
    var scratch: [4096]u8 = undefined;
    var now: u64 = 1_000;
    for (0..80) |step| {
        now += rng.intRangeAtMost(u64, 0, 250);
        switch (rng.uintLessThan(u8, 4)) {
            0 => {
                var h1: c.Hash = undefined;
                var h2: c.Hash = undefined;
                rng.bytes(&h1);
                rng.bytes(&h2);
                const pld = try wire.write_inventory(
                    &scratch,
                    &.{.{ .wtx = .{ .txid = h1, .auth_digest = h2 } }},
                    .{},
                );
                _ = try victim.on_message(
                    .{ .pool = &pool_b },
                    .{ .command = "inv", .payload = pld },
                    now,
                    &bb,
                );
            },
            1 => {
                const raw = try build_v7_tx(&scratch, .{
                    .leg_in = &.{.{
                        .hash = make_hash(9000 + step),
                        .index = 0,
                        .script_sig = &.{},
                    }},
                    .leg_out = &.{.{ .value = 10_000, .script = &.{Op.one} }},
                    .delta_t = 10_000,
                    .delta_fee = -10_000,
                });
                _ = victim.on_message(
                    .{ .pool = &pool_b },
                    .{ .command = "tx", .payload = raw },
                    now,
                    &bb,
                ) catch {};
            },
            2 => {
                const len = 4 + rng.uintLessThan(usize, 48);
                rng.bytes(scratch[0..len]);
                std.mem.writeInt(u32, scratch[0..4], v7.header_word, .little);
                _ = victim.on_message(
                    .{ .pool = &pool_b },
                    .{ .command = "tx", .payload = scratch[0..len] },
                    now,
                    &bb,
                ) catch {};
            },
            else => _ = try victim.tick(now, null),
        }
        assert_peer_invariants(&victim);
    }
}
