//! Comprehensive tests for Zakura P2P v2 authenticated transaction relay (`v2_relay*.zig`).
//!
//! Exercises real public Mainnet v5 and v6 transactions loaded at runtime from `fixtures/nu7.zref`
//! via `src/audit/reference.zig`, full `admission.Workspace` + `txpool.Pool` +
//! `tx_lookup.QueryIndex`
//! integration, protocol violation close rows, `HAVE_RATE` metering across `reopen`, two-stage
//! request deadlines / park / readmitted stall close, stream resets, and deterministic seeded
//! sequences with split-chunk framing.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const admission = @import("../../../mempool/root.zig").admission;
const block = @import("../../../consensus/root.zig").block;
const c = @import("../../../common/root.zig").codec;
const digest = @import("../../../chain/root.zig").digest;
const headers = @import("../../../consensus/root.zig").headers;
const index = @import("../../../state/root.zig").index;
const ledger = @import("../../../state/root.zig").ledger;
const reference = @import("../../../testing/root.zig").reference;
const tx = @import("../../../chain/root.zig").transaction;
const tx_lookup = @import("../../../storage/root.zig").tx_query;
const txpool = @import("../../../mempool/root.zig").pool;
const v2 = @import("../../../wire/root.zig").v2;
const relay = @import("root.zig");

const PoolMem = txpool.Memory(.{
    .max_txs = 128,
    .max_bytes = 2 * 1024 * 1024,
    .max_conflicts = 1024,
    .max_edges = 512,
    .txid_buckets = 256,
    .conflict_buckets = 2048,
});

const PairHarness = struct {
    alice: relay.Relay,
    bob: relay.Relay,
    alice_pool_mem: PoolMem,
    bob_pool_mem: PoolMem,
    alice_pool: txpool.Pool,
    bob_pool: txpool.Pool,
    alice_data_rx: [relay.data_frame_cap]u8,
    alice_state_rx: [relay.state_frame_cap]u8,
    bob_data_rx: [relay.data_frame_cap]u8,
    bob_state_rx: [relay.state_frame_cap]u8,
    tx_buf: [relay.data_frame_cap]u8,
    next_stream_id: u64 = 12,

    fn create() !*PairHarness {
        const h = try testing.allocator.create(PairHarness);
        h.alice_pool = h.alice_pool_mem.init();
        h.bob_pool = h.bob_pool_mem.init();
        h.next_stream_id = 12;
        try h.alice.init(.{ .role = .initiator, .wire_id = 101 }, .{
            .data_rx = &h.alice_data_rx,
            .state_rx = &h.alice_state_rx,
        });
        try h.bob.init(.{ .role = .responder }, .{
            .data_rx = &h.bob_data_rx,
            .state_rx = &h.bob_state_rx,
        });
        return h;
    }

    fn destroy(self: *PairHarness) void {
        testing.allocator.destroy(self);
    }

    fn handshake(self: *PairHarness, now_ms: u64) !void {
        try self.alice.start(now_ms);
        try self.bob.start(now_ms);
        const a_ctx = relay.HostContext{ .pool = &self.alice_pool };
        const b_ctx = relay.HostContext{ .pool = &self.bob_pool };
        for (0..2) |_| {
            const act = (try self.alice.poll_action(a_ctx, &self.tx_buf, now_ms)).?;
            const open = act.open_stream;
            const sid = self.next_stream_id;
            self.next_stream_id += 4;
            try self.alice.bind_local_stream(open.role, sid, now_ms);
            const pre = try relay.wire.decode_session_prelude(open.bytes);
            _ = try self.bob.on_remote_stream(sid, pre, now_ms);
        }
        try testing.expect(self.alice.is_active());
        try testing.expect(self.bob.is_active());
        // Exchange Hello in both directions.
        const a_hello = (try self.alice.poll_action(a_ctx, &self.tx_buf, now_ms)).?.send_bytes;
        try self.bob.on_stream_bytes(a_hello.stream_id, a_hello.bytes, false, now_ms);
        const b_hello = (try self.bob.poll_action(b_ctx, &self.tx_buf, now_ms)).?.send_bytes;
        try self.alice.on_stream_bytes(b_hello.stream_id, b_hello.bytes, false, now_ms);
        try testing.expect((try self.bob.poll_event(b_ctx, now_ms)).? == .peer_hello);
        try testing.expect((try self.alice.poll_event(a_ctx, now_ms)).? == .peer_hello);
    }

    fn pump_once(
        self: *PairHarness,
        from_alice: bool,
        now_ms: u64,
        chunk_size: usize,
    ) !bool {
        const src = if (from_alice) &self.alice else &self.bob;
        const dst = if (from_alice) &self.bob else &self.alice;
        const src_ctx = relay.HostContext{
            .pool = if (from_alice) &self.alice_pool else &self.bob_pool,
        };
        const act = (try src.poll_action(src_ctx, &self.tx_buf, now_ms)) orelse return false;
        switch (act) {
            .send_bytes => |sb| {
                var off: usize = 0;
                while (off < sb.bytes.len) {
                    const n = @min(chunk_size, sb.bytes.len - off);
                    try dst.on_stream_bytes(sb.stream_id, sb.bytes[off .. off + n], false, now_ms);
                    off += n;
                }
                if (sb.is_have) src.on_have_flushed();
                return true;
            },
            else => return false,
        }
    }
};

fn build_v4_spend(
    prev: c.Hash,
    n: u32,
    amount: u64,
    expiry: u32,
    out: *[256]u8,
) ![]const u8 {
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&prev);
    try w.int(u32, n);
    try w.compact(0);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(u64, amount);
    try w.put(&.{ 1, 0x51 });
    try w.int(u32, 0);
    try w.int(u32, expiry);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 0 });
    return w.written();
}

const RealTxSample = struct {
    version: u32,
    raw: []const u8,
    id: relay.TxId,
    height: u32,
};

fn collect_nu7_txs(
    data: []const u8,
    v5_out: []RealTxSample,
    v6_out: []RealTxSample,
    confirmed_block_out: *?reference.Record,
) !struct { v5: usize, v6: usize } {
    var reader = try reference.Reader.init(data);
    var v5_n: usize = 0;
    var v6_n: usize = 0;
    for (0..reference.count) |_| {
        const rec = try reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        if (parsed.count <= 1) continue;
        if (confirmed_block_out.* == null and rec.height < reference.activation) {
            confirmed_block_out.* = rec;
            continue;
        }
        var txr = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |i| {
            const decoded = try tx.Tx.read(&txr);
            if (i == 0 or decoded.is_coinbase() or decoded.joinsplits.len != 0) continue;
            const sample = RealTxSample{
                .version = decoded.version,
                .raw = decoded.raw,
                .id = relay.TxId.from_digest_ids(digest.ids(&decoded)),
                .height = rec.height,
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
    return .{ .v5 = v5_n, .v6 = v6_n };
}

test "v2_relay: real Mainnet v5/v6 txs from nu7.zref with tx_lookup filter" {
    const zref = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(zref);

    var v5_txs: [3]RealTxSample = undefined;
    var v6_txs: [3]RealTxSample = undefined;
    var confirmed_rec: ?reference.Record = null;
    const found = try collect_nu7_txs(zref, &v5_txs, &v6_txs, &confirmed_rec);
    try testing.expect(found.v5 >= 2 and found.v6 >= 2 and confirmed_rec != null);

    const h = try PairHarness.create();
    defer h.destroy();
    try h.handshake(1_000);

    const LookupMem = tx_lookup.Memory(.{
        .window = .{ .per_bank = .{ .blocks = 8, .entries = 64, .slots = 128 } },
        .archive_filter_bytes = 1024,
    });
    const lmem = try testing.allocator.create(LookupMem);
    defer testing.allocator.destroy(lmem);
    var tx_idx = lmem.init(0xdead_beef);
    const crec = confirmed_rec.?;
    const cparsed = try block.Parsed.parse(crec.bytes, .mainnet);
    try tx_idx.append_block(crec.height, &cparsed, crec.bytes);
    var ctxr = try c.Reader.init(cparsed.transactions);
    _ = try tx.Tx.read(&ctxr);
    const confirmed_tx = try tx.Tx.read(&ctxr);
    _ = try h.alice_pool.insert(&confirmed_tx, .{}, 1);

    for (v5_txs[0..2]) |s| _ = try h.alice_pool.insert_bytes(s.raw, .{}, 1);
    for (v6_txs[0..2]) |s| _ = try h.alice_pool.insert_bytes(s.raw, .{}, 1);

    var scratch: [32][32]u8 = undefined;
    const sync_rep = try h.alice.sync_pool(.{ .pool = &h.alice_pool }, &scratch);
    try testing.expectEqual(@as(u32, 5), sync_rep.queued);
    try testing.expect(try h.pump_once(true, 1_100, 37));

    const b_ctx = relay.HostContext{ .pool = &h.bob_pool, .tx_index = &tx_idx };
    const a_ctx = relay.HostContext{ .pool = &h.alice_pool };
    const have_ev = (try h.bob.poll_event(b_ctx, 1_100)).?.have_received;
    try testing.expect(have_ev.count == 5 and have_ev.queued == 4 and have_ev.skipped == 1);

    var got_v5: u32 = 0;
    var got_v6: u32 = 0;
    var now_ms: u64 = 1_200;
    for (0..4) |_| {
        try testing.expect(try h.pump_once(false, now_ms, 19));
        try testing.expect((try h.alice.poll_event(a_ctx, now_ms)).?.get_txs_received.servable);
        now_ms += 100;
        try testing.expect(try h.pump_once(true, now_ms, 257));
        const cand = (try h.bob.poll_event(b_ctx, now_ms)).?.candidate_tx;
        if (cand.version == 5) got_v5 += 1 else if (cand.version == 6) got_v6 += 1;
        _ = try h.bob_pool.insert_bytes(cand.raw, .{}, 1);
        try h.bob.on_verdict(cand.waiter, .admitted, now_ms);
        now_ms += 100;
    }
    try testing.expect(got_v5 == 2 and got_v6 == 2);
    const bob_sync = try h.bob.sync_pool(b_ctx, &scratch);
    try testing.expect(bob_sync.queued == 0 and bob_sync.skipped == 4);
}

test "v2_relay: real v5/v6 auth_digest witness malleation triggers WrongId (relay-close-11)" {
    const zref = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(zref);

    var v5_txs: [1]RealTxSample = undefined;
    var v6_txs: [1]RealTxSample = undefined;
    var dummy: ?reference.Record = null;
    const found = try collect_nu7_txs(zref, &v5_txs, &v6_txs, &dummy);
    try testing.expect(found.v5 == 1 and found.v6 == 1);

    const h = try PairHarness.create();
    defer h.destroy();
    try h.handshake(1_000);
    const sample = v6_txs[0];
    const b_ctx = relay.HostContext{ .pool = &h.bob_pool };
    const data_sid = h.alice.data_stream_id.?;
    const state_sid = h.alice.state_stream_id.?;

    // Forge a `Have` with sample.txid but flipped auth_digest, then send real sample bytes!
    var fake_id = sample.id;
    fake_id.auth[0] ^= 0x80;
    const have_bytes = try relay.wire.encode_have_frame(
        &h.tx_buf,
        &.{.{ .id = fake_id, .size = @intCast(sample.raw.len) }},
        relay.data_frame_cap,
    );
    try h.bob.on_stream_bytes(data_sid, have_bytes, false, 1_100);
    _ = try h.bob.poll_event(b_ctx, 1_100);
    const get_act = (try h.bob.poll_action(b_ctx, &h.tx_buf, 1_100)).?.send_bytes;
    try testing.expectEqual(state_sid, get_act.stream_id);

    const bad_tx = try relay.wire.encode_tx_frame(
        &h.tx_buf,
        fake_id,
        sample.raw,
        relay.data_frame_cap,
    );
    try h.bob.on_stream_bytes(data_sid, bad_tx, false, 1_200);
    const close_ev = (try h.bob.poll_event(b_ctx, 1_200)).?.close_connection;
    try testing.expectEqual(relay.CloseReason.wrong_id, close_ev.reason);
    try testing.expectEqual(relay.CloseRow.relay_close_11, close_ev.close_row);
    try testing.expectEqual(relay.close_bad_prelude, close_ev.error_code);
}

const AdmissionHost = struct {
    workspace: admission.Workspace,
    backing: index.Memory(.{
        .cells = 1024,
        .changes = 512,
        .scripts = 4096,
        .added_scripts = 2048,
    }),
    work: ledger.Workspace,
    coins: index.Index,
    parent: ledger.State,

    fn create() !*AdmissionHost {
        const a = try testing.allocator.create(AdmissionHost);
        a.work.init();
        a.coins = a.backing.init((try headers.Chain.init(.regtest)).tip);
        a.parent = try ledger.State.init(.regtest, &a.coins);
        a.parent.chain.height = 3;
        a.parent.balances[0] = 100_000_000;
        try a.coins.begin(a.coins.stamp);
        for (0..3) |n| try a.coins.insert(index.outpoint(@splat(1), @intCast(n)), .{
            .amount = 25_000_000,
            .height = 1,
            .coinbase = false,
            .script = if (n == 2) &.{0x00} else &.{0x51},
        });
        a.coins.publish(a.parent.chain.tip);
        return a;
    }

    fn destroy(self: *AdmissionHost) void {
        testing.allocator.destroy(self);
    }
};

test "v2_relay: parent-before-child Have order and admission.Workspace host validation" {
    const h = try PairHarness.create();
    defer h.destroy();
    try h.handshake(1_000);
    const host = try AdmissionHost.create();
    defer host.destroy();

    var raw_p: [256]u8 = undefined;
    var raw_c: [256]u8 = undefined;
    var raw_bad: [256]u8 = undefined;
    const p_bytes = try build_v4_spend(@splat(1), 0, 24_900_000, 10, &raw_p);
    const p_ids = try h.alice_pool.insert_bytes(p_bytes, .{}, 4);
    const c_bytes = try build_v4_spend(p_ids.txid, 0, 24_800_000, 10, &raw_c);
    const c_ids = try h.alice_pool.insert_bytes(c_bytes, .{}, 4);
    // Spends OP_FALSE coin (index 2): decodes fine but fails script verification in admission!
    const bad_bytes = try build_v4_spend(@splat(1), 2, 24_900_000, 10, &raw_bad);
    const bad_ids = try h.alice_pool.insert_bytes(bad_bytes, .{}, 4);

    // Queue child BEFORE parent intentionally to verify `take_have_batch` enforces parent-first!
    try testing.expect(h.alice.announce_tx(relay.TxId.from_digest_ids(c_ids)));
    try testing.expect(h.alice.announce_tx(relay.TxId.from_digest_ids(p_ids)));
    try testing.expect(h.alice.announce_tx(relay.TxId.from_digest_ids(bad_ids)));

    const a_ctx = relay.HostContext{ .pool = &h.alice_pool };
    const b_ctx = relay.HostContext{ .pool = &h.bob_pool };
    const have_act = (try h.alice.poll_action(a_ctx, &h.tx_buf, 1_100)).?.send_bytes;
    const have_frame = try v2.decode_frame_exact(have_act.bytes, relay.data_frame_cap);
    const have_msg = try relay.wire.decode_data_frame(have_frame);
    var entries: [4]relay.HaveEntry = undefined;
    const decoded = try relay.wire.decode_have_into(have_msg.have.payload, &entries);
    // First batch must include parent & bad (NOT child before parent!).
    try testing.expectEqual(@as(usize, 2), decoded.len);
    try testing.expect(decoded[0].id.eql(relay.TxId.from_digest_ids(p_ids)));
    try h.bob.on_stream_bytes(have_act.stream_id, have_act.bytes, false, 1_100);
    _ = try h.bob.poll_event(b_ctx, 1_100);
    // Second Have emits child now that parent was sent.
    try testing.expect(try h.pump_once(true, 1_110, 64));
    _ = try h.bob.poll_event(b_ctx, 1_110);

    var admitted_count: u32 = 0;
    var rejected_count: u32 = 0;
    var now_ms: u64 = 1_200;
    for (0..3) |_| {
        try testing.expect(try h.pump_once(false, now_ms, 64));
        _ = try h.alice.poll_event(a_ctx, now_ms);
        now_ms += 100;
        try testing.expect(try h.pump_once(true, now_ms, 128));
        const cand = (try h.bob.poll_event(b_ctx, now_ms)).?.candidate_tx;
        const outcome = relay.admit_candidate(
            &host.workspace,
            &h.bob_pool,
            &host.coins,
            &host.parent,
            &host.work,
            cand,
            1_700_000_000,
        );
        try h.bob.on_verdict(cand.waiter, outcome.verdict, now_ms);
        if (outcome.verdict == .admitted) admitted_count += 1;
        if (outcome.verdict == .rejected_cached) rejected_count += 1;
        now_ms += 100;
    }
    try testing.expectEqual(@as(u32, 2), admitted_count);
    try testing.expectEqual(@as(u32, 1), rejected_count);
    try testing.expectEqual(@as(u32, 2), h.bob_pool.count);
    try testing.expect(h.bob.rejected.contains(relay.TxId.from_digest_ids(bad_ids)));
    h.bob.on_tip_change();
    try testing.expect(!h.bob.rejected.contains(relay.TxId.from_digest_ids(bad_ids)));
}

test "v2_relay: protocol violations map to exact stock close rows and codes" {
    const h = try PairHarness.create();
    defer h.destroy();
    try h.alice.start(1_000);
    // Responder opening a stream toward initiator is IneligibleOpener.
    try testing.expectError(error.IneligibleOpener, h.alice.on_remote_stream(13, .{
        .stream_kind = relay.data_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = relay.data_frame_cap,
        .wire_id = 7,
    }, 1_000));
    try testing.expectEqual(relay.CloseReason.ineligible_opener, h.alice.close_action().?.reason);

    // GetTxs before Hello -> NoHelloFirst (relay-close-6).
    const h2 = try PairHarness.create();
    defer h2.destroy();
    try h2.alice.start(1_000);
    try h2.bob.start(1_000);
    const a_ctx = relay.HostContext{ .pool = &h2.alice_pool };
    const b_ctx = relay.HostContext{ .pool = &h2.bob_pool };
    for (0..2) |_| {
        const open = (try h2.alice.poll_action(a_ctx, &h2.tx_buf, 1_000)).?.open_stream;
        const sid = h2.next_stream_id;
        h2.next_stream_id += 4;
        try h2.alice.bind_local_stream(open.role, sid, 1_000);
        _ = try h2.bob.on_remote_stream(
            sid,
            try relay.wire.decode_session_prelude(open.bytes),
            1_000,
        );
    }
    const gtx = try relay.wire.encode_get_txs_frame(
        &h2.tx_buf,
        relay.TxId.from_legacy(@splat(9)),
        relay.state_frame_cap,
    );
    try h2.bob.on_stream_bytes(h2.bob.state_stream_id.?, gtx, false, 1_050);
    const ev6 = (try h2.bob.poll_event(b_ctx, 1_050)).?.close_connection;
    try testing.expectEqual(relay.CloseReason.no_hello_first, ev6.reason);
    try testing.expectEqual(relay.CloseRow.relay_close_6, ev6.close_row);

    // HelloTwice (relay-close-4) and BadHello (relay-close-5).
    const h3 = try PairHarness.create();
    defer h3.destroy();
    try h3.handshake(1_000);
    const dup_hello = try relay.wire.encode_hello_frame(
        &h3.tx_buf,
        .{ .serves = 4, .max_tx_bytes = 100_000 },
        relay.state_frame_cap,
    );
    try h3.bob.on_stream_bytes(h3.bob.state_stream_id.?, dup_hello, false, 1_100);
    const ev4 = (try h3.bob.poll_event(.{ .pool = &h3.bob_pool }, 1_100)).?.close_connection;
    try testing.expectEqual(relay.CloseReason.hello_twice, ev4.reason);
    try testing.expectEqual(relay.CloseRow.relay_close_4, ev4.close_row);
}

test "v2_relay: WrongSize, Undecodable, Unrequested, and RequestedTwice faults" {
    const h = try PairHarness.create();
    defer h.destroy();
    try h.handshake(1_000);
    const b_ctx = relay.HostContext{ .pool = &h.bob_pool };
    const id = relay.TxId.from_legacy(@splat(0x44));
    const have_bytes = try relay.wire.encode_have_frame(
        &h.tx_buf,
        &.{.{ .id = id, .size = 10 }},
        relay.data_frame_cap,
    );
    try h.bob.on_stream_bytes(h.bob.data_stream_id.?, have_bytes, false, 1_100);
    _ = try h.bob.poll_event(b_ctx, 1_100);
    _ = (try h.bob.poll_action(b_ctx, &h.tx_buf, 1_100)).?.send_bytes;

    // 10 garbage bytes match announced size 10, fail Tx.decode -> Undecodable (relay-close-12).
    const bad_body = [_]u8{ 0xff, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11, 0x22, 0x33 };
    const tx_bytes = try relay.wire.encode_tx_frame(&h.tx_buf, id, &bad_body, relay.data_frame_cap);
    try h.bob.on_stream_bytes(h.bob.data_stream_id.?, tx_bytes, false, 1_200);
    const ev12 = (try h.bob.poll_event(b_ctx, 1_200)).?.close_connection;
    try testing.expectEqual(relay.CloseReason.undecodable, ev12.reason);
    try testing.expectEqual(relay.CloseRow.relay_close_12, ev12.close_row);

    // WrongSize (relay-close-10).
    const h2 = try PairHarness.create();
    defer h2.destroy();
    try h2.handshake(1_000);
    const b_ctx2 = relay.HostContext{ .pool = &h2.bob_pool };
    const have2 = try relay.wire.encode_have_frame(
        &h2.tx_buf,
        &.{.{ .id = id, .size = 10 }},
        relay.data_frame_cap,
    );
    try h2.bob.on_stream_bytes(h2.bob.data_stream_id.?, have2, false, 1_100);
    _ = try h2.bob.poll_event(b_ctx2, 1_100);
    _ = (try h2.bob.poll_action(b_ctx2, &h2.tx_buf, 1_100)).?.send_bytes;
    const wrong_tx = try relay.wire.encode_tx_frame(&h2.tx_buf, id, &.{1}, relay.data_frame_cap);
    try h2.bob.on_stream_bytes(h2.bob.data_stream_id.?, wrong_tx, false, 1_200);
    const ev10 = (try h2.bob.poll_event(b_ctx2, 1_200)).?.close_connection;
    try testing.expectEqual(relay.CloseReason.wrong_size, ev10.reason);
    try testing.expectEqual(relay.CloseRow.relay_close_10, ev10.close_row);

    // Unsolicited NotFound -> Unrequested (relay-close-9).
    const h3 = try PairHarness.create();
    defer h3.destroy();
    try h3.handshake(1_000);
    const nf = try relay.wire.encode_not_found_frame(&h3.tx_buf, id, relay.state_frame_cap);
    try h3.bob.on_stream_bytes(h3.bob.state_stream_id.?, nf, false, 1_100);
    const ev9 = (try h3.bob.poll_event(.{ .pool = &h3.bob_pool }, 1_100)).?.close_connection;
    try testing.expectEqual(relay.CloseReason.unrequested, ev9.reason);
    try testing.expectEqual(relay.CloseRow.relay_close_9, ev9.close_row);
}

test "v2_relay: two-stage timeout, late Tx drop, park cooldown, and readmitted stall close" {
    const h = try PairHarness.create();
    defer h.destroy();
    try h.handshake(1_000);
    const b_ctx = relay.HostContext{ .pool = &h.bob_pool };
    const id1 = relay.TxId.from_legacy(@splat(0x71));
    const id2 = relay.TxId.from_legacy(@splat(0x72));
    const have = try relay.wire.encode_have_frame(
        &h.tx_buf,
        &.{ .{ .id = id1, .size = 100 }, .{ .id = id2, .size = 100 } },
        relay.data_frame_cap,
    );
    try h.bob.on_stream_bytes(h.bob.data_stream_id.?, have, false, 1_000);
    _ = try h.bob.poll_event(b_ctx, 1_000);
    _ = (try h.bob.poll_action(b_ctx, &h.tx_buf, 1_000)).?.send_bytes;
    _ = (try h.bob.poll_action(b_ctx, &h.tx_buf, 1_000)).?.send_bytes;
    const deadline = h.bob.next_wake_ms(1_000).?;

    // First deadline passes -> request_timed_out for both, window halves (5 -> 2).
    try h.bob.tick(deadline);
    try testing.expectEqual(@as(u16, 2), h.bob.window);
    try testing.expect((try h.bob.poll_event(b_ctx, deadline)).? == .request_timed_out);
    try testing.expect((try h.bob.poll_event(b_ctx, deadline)).? == .request_timed_out);

    // Late Tx for id1 arriving before give-up is dropped unread with NO penalty!
    const late_tx = try relay.wire.encode_tx_frame(&h.tx_buf, id1, &.{0xaa}, relay.data_frame_cap);
    try h.bob.on_stream_bytes(h.bob.data_stream_id.?, late_tx, false, deadline + 10);
    const late_ev = (try h.bob.poll_event(b_ctx, deadline + 10)).?.late_tx_dropped;
    try testing.expect(late_ev.eql(id1));

    // Second deadline passes for unanswered id2 -> first stall parks session for 180s.
    const give_up = h.bob.next_wake_ms(deadline + 10).?;
    try h.bob.tick(give_up);
    const park_ev = (try h.bob.poll_event(b_ctx, give_up)).?.session_parked;
    try testing.expectEqual(give_up + relay.state.park_cooldown_ms, park_ev.cooldown_until_ms);
    try testing.expectEqual(relay.Phase.parked, h.bob.phase);
    try testing.expectError(error.ParkCooldownActive, h.bob.reopen(0, give_up + 1_000));

    // Reopen after park cooldown (readmitted = true); a stall now closes the connection!
    const after = park_ev.cooldown_until_ms;
    try h.bob.reopen(0, after);
    try testing.expect(h.bob.readmitted);
    _ = try h.bob.on_remote_stream(20, .{
        .stream_kind = relay.data_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = relay.data_frame_cap,
        .wire_id = 202,
    }, after);
    _ = try h.bob.on_remote_stream(24, .{
        .stream_kind = relay.state_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = relay.state_frame_cap,
        .wire_id = 202,
    }, after);
    try h.bob.on_writer_stalled(after + 5);
    try testing.expect(h.bob.is_closed());
    try testing.expectEqual(relay.CloseReason.stopped_reading, h.bob.close_action().?.reason);
}

test "v2_relay: HAVE_RATE overrun closes with conn-close-18 and reopen buys no extra bytes" {
    const h = try PairHarness.create();
    defer h.destroy();
    try h.bob.init(.{
        .role = .responder,
        .stream_receive_window_bytes = 0,
    }, .{
        .data_rx = &h.bob_data_rx,
        .state_rx = &h.bob_state_rx,
    });
    try h.handshake(1_000);
    const b_ctx = relay.HostContext{ .pool = &h.bob_pool };
    var batch: [100]relay.HaveEntry = undefined;
    for (&batch, 0..) |*e, i| {
        e.* = .{ .id = relay.TxId.from_legacy(@splat(@intCast(i + 1))), .size = 200 };
    }
    const have_frame = try relay.wire.encode_have_frame(&h.tx_buf, &batch, relay.data_frame_cap);
    // Drain opening_allowance (544_000 bytes) in bursts at t=1_000ms (80 frames * 6801 = 544_080).
    var sent: usize = 0;
    while (sent < 79) : (sent += 1) {
        try h.bob.on_stream_bytes(h.bob.data_stream_id.?, have_frame, false, 1_000);
        try testing.expect((try h.bob.poll_event(b_ctx, 1_000)).? == .have_received);
    }
    // Reset and reopen session at same t=1_000ms: bucket MUST stay nearly empty!
    try h.bob.on_stream_reset(h.bob.data_stream_id.?, relay.close_neutral, 1_000);
    try testing.expect((try h.bob.poll_event(b_ctx, 1_000)).? == .session_ended);
    try h.bob.reopen(0, 1_000);
    _ = try h.bob.on_remote_stream(28, .{
        .stream_kind = relay.data_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = relay.data_frame_cap,
        .wire_id = 303,
    }, 1_000);
    _ = try h.bob.on_remote_stream(32, .{
        .stream_kind = relay.state_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = relay.state_frame_cap,
        .wire_id = 303,
    }, 1_000);
    // Next Have immediately overruns!
    try h.bob.on_stream_bytes(28, have_frame, false, 1_000);
    const ev = (try h.bob.poll_event(b_ctx, 1_000)).?.close_connection;
    try testing.expectEqual(relay.CloseReason.byte_rate_overrun, ev.reason);
    try testing.expectEqual(relay.CloseRow.conn_close_18, ev.close_row);
    try testing.expectEqual(relay.close_rate_limit, ev.error_code);
}

test "v2_relay: eviction after GetTxs falls back to NotFound and clears peer skip-set" {
    const h = try PairHarness.create();
    defer h.destroy();
    try h.handshake(1_000);
    var raw: [256]u8 = undefined;
    const bytes = try build_v4_spend(@splat(2), 0, 24_900_000, 10, &raw);
    const ids = try h.alice_pool.insert_bytes(bytes, .{}, 4);
    const tid = relay.TxId.from_digest_ids(ids);
    try testing.expect(h.alice.announce_tx(tid));

    const a_ctx = relay.HostContext{ .pool = &h.alice_pool };
    const b_ctx = relay.HostContext{ .pool = &h.bob_pool };
    try testing.expect(try h.pump_once(true, 1_100, 32));
    _ = try h.bob.poll_event(b_ctx, 1_100);
    try testing.expect(try h.pump_once(false, 1_200, 32));
    const req = (try h.alice.poll_event(a_ctx, 1_200)).?.get_txs_received;
    try testing.expect(req.servable);

    // Evict from Alice's pool BEFORE Alice's poll_action writes Tx -> falls back to NotFound!
    _ = try h.alice_pool.remove(ids.txid);
    try testing.expect(try h.pump_once(true, 1_300, 32));
    const nf_ev = (try h.bob.poll_event(b_ctx, 1_300)).?.not_found_received;
    try testing.expect(nf_ev.eql(tid));
    // Bob forgot tid from its skip-set, so a local admission can later be announced to Alice.
    try testing.expect(!h.bob.known.contains(tid.short_id(h.bob.config.short_id_key)));
}

test "v2_relay: seeded property test for window growth, chunked delivery, and malformed fuzzing" {
    const h = try PairHarness.create();
    defer h.destroy();
    try h.handshake(1_000);
    var prng = std.Random.DefaultPrng.init(0x5a41_4b52_454c_4159);
    const rng = prng.random();

    // Insert 12 distinct valid v4 spends into Alice's pool to exercise window growth past 5!
    var raw: [256]u8 = undefined;
    for (0..12) |i| {
        var prev: c.Hash = @splat(0);
        prev[0] = @intCast(i + 10);
        const bytes = try build_v4_spend(prev, 0, 10_000_000, 100, &raw);
        const ids = try h.alice_pool.insert_bytes(bytes, .{}, 4);
        try testing.expect(h.alice.announce_tx(relay.TxId.from_digest_ids(ids)));
    }
    const a_ctx = relay.HostContext{ .pool = &h.alice_pool };
    const b_ctx = relay.HostContext{ .pool = &h.bob_pool };
    try testing.expect(try h.pump_once(true, 1_100, rng.intRangeAtMost(usize, 7, 41)));
    const have_ev = (try h.bob.poll_event(b_ctx, 1_100)).?.have_received;
    try testing.expectEqual(@as(u32, 12), have_ev.queued);

    // Pump requests up to full window (5), serve, admit -> window must grow > 5!
    var t: u64 = 1_200;
    var admitted: u32 = 0;
    while (admitted < 12) : (t += 10) {
        while (try h.pump_once(false, t, rng.intRangeAtMost(usize, 5, 31))) {}
        while (try h.alice.poll_event(a_ctx, t)) |_| {}
        while (try h.pump_once(true, t, rng.intRangeAtMost(usize, 11, 73))) {}
        while (try h.bob.poll_event(b_ctx, t)) |ev| {
            if (ev == .candidate_tx) {
                const cand = ev.candidate_tx;
                _ = try h.bob_pool.insert_bytes(cand.raw, .{}, 4);
                try h.bob.on_verdict(cand.waiter, .admitted, t);
                admitted += 1;
            }
        }
    }
    try testing.expectEqual(@as(u32, 12), h.bob_pool.count);
    try testing.expect(h.bob.window > relay.state.initial_window);

    // Deterministic malformed-frame fuzzing: must fail closed without panicking.
    for (0..32) |_| {
        var fbuf: [96]u8 = undefined;
        rng.bytes(&fbuf);
        const len = rng.intRangeAtMost(usize, 1, fbuf.len);
        _ = relay.wire.decode_session_prelude(fbuf[0..len]) catch {};
        if (v2.decode_frame(fbuf[0..len], relay.data_frame_cap)) |fr| {
            _ = relay.wire.decode_data_frame(fr) catch {};
            _ = relay.wire.decode_state_frame(fr) catch {};
        } else |_| {}
    }
}

test "v2_relay: BadHello, RequestedTwice, TooManyRequests, TimeReversed, and capability helpers" {
    try testing.expect(relay.wire.alpn_supports_tx_relay("p2p-v2/5"));
    try testing.expect(!relay.wire.alpn_supports_tx_relay("p2p-v2/4"));
    try testing.expect(relay.wire.capabilities_include_tx_relay(relay.cap_tx_relay));
    try testing.expect(!relay.wire.capabilities_include_tx_relay(1 << 10));

    // BadHello (serves = 0) -> relay-close-5.
    const h = try PairHarness.create();
    defer h.destroy();
    try h.alice.start(1_000);
    try h.bob.start(1_000);
    const a_ctx = relay.HostContext{ .pool = &h.alice_pool };
    const b_ctx = relay.HostContext{ .pool = &h.bob_pool };
    for (0..2) |_| {
        const open = (try h.alice.poll_action(a_ctx, &h.tx_buf, 1_000)).?.open_stream;
        const sid = h.next_stream_id;
        h.next_stream_id += 4;
        try h.alice.bind_local_stream(open.role, sid, 1_000);
        _ = try h.bob.on_remote_stream(
            sid,
            try relay.wire.decode_session_prelude(open.bytes),
            1_000,
        );
    }
    const bad_h = try relay.wire.encode_hello_frame(
        &h.tx_buf,
        .{ .serves = 0, .max_tx_bytes = relay.wire.max_tx_bytes },
        relay.state_frame_cap,
    );
    try h.bob.on_stream_bytes(h.bob.state_stream_id.?, bad_h, false, 1_050);
    const ev5 = (try h.bob.poll_event(b_ctx, 1_050)).?.close_connection;
    try testing.expectEqual(relay.CloseReason.bad_hello, ev5.reason);
    try testing.expectEqual(relay.CloseRow.relay_close_5, ev5.close_row);

    // RequestedTwice & TooManyRequests (neutral close) + TimeReversed.
    const h2 = try PairHarness.create();
    defer h2.destroy();
    try h2.alice.init(.{ .role = .initiator, .wire_id = 55, .local_serves = 2 }, .{
        .data_rx = &h2.alice_data_rx,
        .state_rx = &h2.alice_state_rx,
    });
    try h2.handshake(1_000);
    try testing.expectError(error.TimeReversed, h2.alice.tick(999));

    var raw: [256]u8 = undefined;
    var ids_list: [3]relay.TxId = undefined;
    for (&ids_list, 0..) |*slot, i| {
        var prev: c.Hash = @splat(0);
        prev[0] = @intCast(50 + i);
        const bytes = try build_v4_spend(prev, 0, 10_000_000, 100, &raw);
        const inserted = try h2.alice_pool.insert_bytes(bytes, .{}, 4);
        slot.* = relay.TxId.from_digest_ids(inserted);
        try testing.expect(h2.alice.announce_tx(slot.*));
    }
    try testing.expect(try h2.pump_once(true, 1_100, 128));
    // 3 GetTxs to Alice (local_serves == 2) without draining serves -> TooManyRequests.
    const a_ctx2 = relay.HostContext{ .pool = &h2.alice_pool };
    for (ids_list) |tid| {
        const g = try relay.wire.encode_get_txs_frame(&h2.tx_buf, tid, relay.state_frame_cap);
        try h2.alice.on_stream_bytes(h2.alice.state_stream_id.?, g, false, 1_200);
    }
    try testing.expect((try h2.alice.poll_event(a_ctx2, 1_200)).? == .get_txs_received);
    try testing.expect((try h2.alice.poll_event(a_ctx2, 1_200)).? == .get_txs_received);
    const ev_many = (try h2.alice.poll_event(a_ctx2, 1_200)).?.close_connection;
    try testing.expectEqual(relay.CloseReason.too_many_requests, ev_many.reason);
    try testing.expectEqual(relay.close_resource, ev_many.error_code);

    // RequestedTwice also closes with close_resource (Spec 06 §4.3 rule 4, §7.2).
    const h3 = try PairHarness.create();
    defer h3.destroy();
    try h3.handshake(1_000);
    const prev_dup: c.Hash = @splat(0x61);
    const dup_bytes = try build_v4_spend(prev_dup, 0, 10_000_000, 100, &raw);
    const dup_id = relay.TxId.from_digest_ids(try h3.alice_pool.insert_bytes(dup_bytes, .{}, 4));
    try testing.expect(h3.alice.announce_tx(dup_id));
    try testing.expect(try h3.pump_once(true, 1_100, 128));
    const a_ctx3 = relay.HostContext{ .pool = &h3.alice_pool };
    const g_dup = try relay.wire.encode_get_txs_frame(&h3.tx_buf, dup_id, relay.state_frame_cap);
    try h3.alice.on_stream_bytes(h3.alice.state_stream_id.?, g_dup, false, 1_200);
    try h3.alice.on_stream_bytes(h3.alice.state_stream_id.?, g_dup, false, 1_200);
    try testing.expect((try h3.alice.poll_event(a_ctx3, 1_200)).? == .get_txs_received);
    const ev_dup = (try h3.alice.poll_event(a_ctx3, 1_200)).?.close_connection;
    try testing.expectEqual(relay.CloseReason.requested_twice, ev_dup.reason);
    try testing.expectEqual(relay.close_resource, ev_dup.error_code);
}

test "v2_relay: crossed Have+NotFound requeue, one-shot readmission, already_present, size=0" {
    const h = try PairHarness.create();
    defer h.destroy();
    // Read fields through a pointer: in Debug, each `h.bob.field` copies all of `Relay`.
    const bob = &h.bob;
    try h.handshake(1_000);
    const b_ctx = relay.HostContext{ .pool = &h.bob_pool };
    const id = relay.TxId.from_legacy(@splat(0x91));

    // R2: Have(size=100) -> GetTxs -> crossed Have(size=200) -> NotFound preserves newer entry!
    const have1 = try relay.wire.encode_have_frame(
        &h.tx_buf,
        &.{.{ .id = id, .size = 100 }},
        relay.data_frame_cap,
    );
    try bob.on_stream_bytes(bob.data_stream_id.?, have1, false, 1_100);
    _ = try bob.poll_event(b_ctx, 1_100);
    _ = (try bob.poll_action(b_ctx, &h.tx_buf, 1_100)).?.send_bytes;

    const have2 = try relay.wire.encode_have_frame(
        &h.tx_buf,
        &.{.{ .id = id, .size = 200 }},
        relay.data_frame_cap,
    );
    try bob.on_stream_bytes(bob.data_stream_id.?, have2, false, 1_150);
    _ = try bob.poll_event(b_ctx, 1_150);
    const nf = try relay.wire.encode_not_found_frame(&h.tx_buf, id, relay.state_frame_cap);
    try bob.on_stream_bytes(bob.state_stream_id.?, nf, false, 1_200);
    try testing.expect((try bob.poll_event(b_ctx, 1_200)).? == .not_found_received);
    try testing.expect(!bob.tried.contains(id));
    try testing.expect(bob.pending.contains(id));
    try testing.expect(bob.known.contains(id.short_id(bob.config.short_id_key)));
    // Re-queued entry is fetched with new size 200.
    _ = (try bob.poll_action(b_ctx, &h.tx_buf, 1_250)).?.send_bytes;
    try testing.expectEqual(@as(u32, 200), bob.requests.find_const(id).?.size);

    // R4: window > 5 decrements on .already_present.
    bob.window = 7;
    bob.submissions.insert(99, relay.TxId.from_legacy(@splat(0x92)));
    try bob.on_verdict(99, .already_present, 1_260);
    try testing.expectEqual(@as(u16, 6), bob.window);
    bob.window = relay.state.initial_window;
    bob.submissions.insert(100, relay.TxId.from_legacy(@splat(0x93)));
    try bob.on_verdict(100, .already_present, 1_270);
    try testing.expectEqual(relay.state.initial_window, bob.window);

    // R3: Clean end of readmitted session clears readmitted/parked_until_ms so next stall parks.
    try bob.on_writer_stalled(2_000);
    try testing.expectEqual(relay.Phase.parked, bob.phase);
    const after_park = 2_000 + relay.state.park_cooldown_ms;
    try bob.reopen(0, after_park);
    try testing.expect(bob.readmitted);
    try testing.expectEqual(@as(u64, 0), bob.parked_until_ms);
    _ = try bob.on_remote_stream(20, .{
        .stream_kind = relay.data_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = relay.data_frame_cap,
        .wire_id = 202,
    }, after_park);
    _ = try bob.on_remote_stream(24, .{
        .stream_kind = relay.state_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = relay.state_frame_cap,
        .wire_id = 202,
    }, after_park);
    try bob.on_stream_reset(20, relay.close_neutral, after_park + 10);
    try testing.expect(!bob.readmitted);
    try testing.expectEqual(@as(u64, 0), bob.parked_until_ms);
    try bob.reopen(0, after_park + 20);
    try testing.expect(!bob.readmitted);
    _ = try bob.on_remote_stream(28, .{
        .stream_kind = relay.data_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = relay.data_frame_cap,
        .wire_id = 203,
    }, after_park + 20);
    _ = try bob.on_remote_stream(32, .{
        .stream_kind = relay.state_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = relay.state_frame_cap,
        .wire_id = 203,
    }, after_park + 20);
    try bob.on_writer_stalled(after_park + 30);
    try testing.expectEqual(relay.Phase.parked, bob.phase);

    // R4: size == 0 in Have is fetched and closes RELAY_CLOSE_10 on Tx arrival.
    const h0 = try PairHarness.create();
    defer h0.destroy();
    const bob0 = &h0.bob;
    try h0.handshake(1_000);
    const b_ctx0 = relay.HostContext{ .pool = &h0.bob_pool };
    const id0 = relay.TxId.from_legacy(@splat(0x95));
    const have0 = try relay.wire.encode_have_frame(
        &h0.tx_buf,
        &.{.{ .id = id0, .size = 0 }},
        relay.data_frame_cap,
    );
    try bob0.on_stream_bytes(bob0.data_stream_id.?, have0, false, 1_100);
    const hv0 = (try bob0.poll_event(b_ctx0, 1_100)).?.have_received;
    try testing.expectEqual(@as(u32, 1), hv0.queued);
    _ = (try bob0.poll_action(b_ctx0, &h0.tx_buf, 1_100)).?.send_bytes;
    const tx0 = try relay.wire.encode_tx_frame(&h0.tx_buf, id0, &.{0x01}, relay.data_frame_cap);
    try bob0.on_stream_bytes(bob0.data_stream_id.?, tx0, false, 1_200);
    const ev10 = (try bob0.poll_event(b_ctx0, 1_200)).?.close_connection;
    try testing.expectEqual(relay.CloseReason.wrong_size, ev10.reason);
    try testing.expectEqual(relay.CloseRow.relay_close_10, ev10.close_row);
}
