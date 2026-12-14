//! End-to-end production-ledger, node.Trial, negative, and fixture tests for
//! `regtest.modern_template` (modern Regtest NU7 & NU8 with unified v5/v6/v7 `txpool.Pool`).
//!
//! Runtime loading of `fixtures/nu7.zref` occurs in tests only.
//! Provenance: Zcash Protocol Spec, ZIPs 218/219/221/233/235/244/248/273/280/317 (MIT),
//! and Zakura `Parameters::new_regtest` (MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const rules = @import("../../chain/root.zig").rules;
const digest = @import("../../chain/root.zig").digest;
const block = @import("../../consensus/root.zig").block;
const headers = @import("../../consensus/root.zig").headers;
const idx = @import("../../state/root.zig").index;
const ledger = @import("../../state/root.zig").ledger;
const funding = @import("../../consensus/root.zig").funding;
const node = @import("../host.zig");
const journal = @import("../../storage/root.zig").journal;
const txpool = @import("../../mempool/root.zig").pool;
const v7 = @import("../../chain/root.zig").v7;
const v7_bridge = @import("../../state/root.zig").v7_bridge;
const modern_regtest = @import("../../state/root.zig").modern_regtest;
const bp_profile = @import("../../wire/root.zig").propagation.profile;
const bp_commitment = @import("../../wire/root.zig").propagation.commitment;
const regtest = @import("root.zig");

const SmallPoolMem = txpool.Memory(.{
    .max_txs = 64,
    .max_bytes = 256 * 1024,
    .max_tx_bytes = 128 * 1024,
    .max_conflicts = 256,
    .max_edges = 256,
    .txid_buckets = 128,
    .conflict_buckets = 512,
});

const SmallIdxMem = idx.Memory(.{
    .cells = 512,
    .changes = 64,
    .scripts = 16384,
    .added_scripts = 4096,
});

const LegacySpendSpec = struct {
    version: u32,
    branch: u32,
    prev_hash: c.Hash,
    prev_index: u32 = 0,
    sequence: u32 = 0xffff_ffff,
    out_value: u64,
    lock_time: u32 = 0,
    expiry: u32 = 0,
};

fn build_legacy_spend(buf: []u8, spec: LegacySpendSpec) ![]const u8 {
    assert(spec.version >= 4 and spec.version <= 6);
    var w: c.Writer = .{ .bytes = buf };
    try w.int(u32, 0x8000_0000 | spec.version);
    try w.int(u32, tx.groups[spec.version]);
    if (spec.version >= 5) {
        try w.int(u32, spec.branch);
        try w.int(u32, spec.lock_time);
        try w.int(u32, spec.expiry);
    }
    try w.compact(1);
    try w.put(&spec.prev_hash);
    try w.int(u32, spec.prev_index);
    try w.compact(0); // empty scriptSig satisfies OP_TRUE
    try w.int(u32, spec.sequence);
    try w.compact(1);
    try w.int(u64, spec.out_value);
    try w.compact(1);
    try w.int(u8, 0x51); // OP_TRUE
    if (spec.version == 4) {
        try w.int(u32, spec.lock_time);
        try w.int(u32, spec.expiry);
        try w.int(i64, 0);
        try w.put(&.{ 0, 0, 0 });
    } else if (spec.version == 5) {
        try w.put(&.{ 0, 0, 0 });
    } else {
        try w.put(&.{ 0, 0, 0, 0 });
    }
    assert(w.pos <= buf.len);
    return w.written();
}

const V7SpendSpec = struct {
    prev_hash: c.Hash,
    prev_index: u32 = 0,
    sequence: u32 = 0xffff_ffff,
    lock_time: u32 = 0,
    expiry: u32 = 0,
    legacy_out: u64,
    pq_out: u64 = 0,
    fee: u64,
    burn: u64 = 0,
};

fn build_v7_spend(buf: []u8, spec: V7SpendSpec) ![]const u8 {
    assert(spec.fee <= @as(u64, @intCast(c.max_money)));
    const t_delta: i64 = @intCast(spec.fee + spec.burn);
    var w: c.Writer = .{ .bytes = buf };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, v7.nu8_branch_id);
    try w.int(u32, spec.expiry);

    const dcount: u32 = @as(u32, @intFromBool(t_delta != 0)) +
        @as(u32, @intFromBool(spec.fee != 0)) +
        @as(u32, @intFromBool(spec.burn != 0));
    try w.compact(dcount);
    if (t_delta != 0) try put_delta(&w, v7.bundle_transparent, t_delta);
    if (spec.fee != 0) try put_delta(&w, v7.bundle_fee, -@as(i64, @intCast(spec.fee)));
    if (spec.burn != 0) try put_delta(&w, v7.bundle_nsm, -@as(i64, @intCast(spec.burn)));

    var eff_buf: [160]u8 = undefined;
    var ew: c.Writer = .{ .bytes = &eff_buf };
    try ew.compact(1); // 1 legacy input
    try ew.put(&spec.prev_hash);
    try ew.int(u32, spec.prev_index);
    try ew.int(u32, spec.sequence);
    try ew.compact(1); // 1 legacy output
    try ew.int(u64, spec.legacy_out);
    try ew.compact(1);
    try ew.int(u8, 0x51);
    try ew.compact(0); // 0 pq inputs
    if (spec.pq_out > 0) {
        try ew.compact(1); // 1 pq output (outpoint index 1)
        try ew.int(u64, spec.pq_out);
        try ew.int(u8, v7.pq_format_0);
        try ew.int(u8, v7.pq_scheme_bonsai);
        const commit: [32]u8 = @splat(0x5c);
        try ew.put(&commit);
    } else {
        try ew.compact(0);
    }
    try ew.int(u32, spec.lock_time);

    try w.compact(1); // effecting bundle map
    try put_bundle(&w, v7.bundle_transparent, ew.written());

    // Auth bundle: Variant 0 sighashInfo [0x01, 0x00] + empty scriptSig [0x00].
    const auth_payload = [_]u8{ 0x01, v7.sighash_variant_0, 0x00 };
    try w.compact(1);
    try put_bundle(&w, v7.bundle_transparent, &auth_payload);
    assert(w.pos <= buf.len);
    return w.written();
}

fn put_delta(w: *c.Writer, kind: u32, value: i64) !void {
    assert(value != 0);
    try w.compact(kind);
    try w.compact(0);
    try w.int(i64, value);
    assert(w.pos >= 10);
}

fn put_bundle(w: *c.Writer, kind: u32, payload: []const u8) !void {
    assert(payload.len > 0);
    try w.compact(kind);
    try w.compact(0);
    try w.compact(payload.len);
    try w.put(payload);
    assert(w.pos >= payload.len);
}

fn advance_modern_chain(
    index: *idx.Index,
    state: *ledger.State,
    lwork: *ledger.Workspace,
    rwork: *regtest.Workspace,
    target_height: u32,
    now: u64,
) !void {
    assert(state.modern);
    assert(target_height >= state.chain.height);
    var blk_buf: [1024]u8 = undefined;
    while (state.chain.height < target_height) {
        const next_h = state.chain.height + 1;
        const raw = try regtest.modern_candidate(
            state,
            .{ .nonce = next_h, .tag = next_h },
            rwork,
            &blk_buf,
        );
        const parsed = try block.Parsed.parse(raw, .regtest);
        try lwork.prepare(index, state, &parsed, now);
        index.publish(parsed.header.hash);
        state.* = lwork.next;
    }
}

test "modern_template with empty pool matches modern_candidate through node.Trial across NU7->NU8" {
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);

    var a: [65536]u8 = undefined;
    var b: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&a, &b);
    var host: node.Trial = undefined;
    const now = std.math.maxInt(u32);
    try host.open_profile(mem, &disk, .regtest, @splat(0x71), now, true);

    const pool = pool_mem.init();
    var cand_buf: [1024]u8 = undefined;
    var tmpl_buf: [1024]u8 = undefined;
    for (1..28) |h| {
        const params: regtest.Params = .{ .nonce = h, .tag = h * 11 };
        const cand = try regtest.modern_candidate(&host.head, params, rwork, &cand_buf);
        const tmpl = try regtest.modern_template(&host.head, params, &pool, rwork, &tmpl_buf);
        try testing.expectEqualSlices(u8, cand, tmpl);
        const stats = try host.accept(tmpl, now);
        try testing.expectEqual(@as(u32, 1), stats.transactions);
        try testing.expectEqual(@as(u64, 0), stats.fees);
        try testing.expectEqual(@as(u64, 0), stats.burns);
    }
    try testing.expectEqual(@as(u32, 27), host.head.chain.height);
    try testing.expectEqual(rules.Epoch.nu8.branch(), host.head.tree.branch_id);
    try testing.expectEqual(@as(u32, 3), host.head.tree.leaf_count);
    const tip = host.head.chain.tip;
    try host.open_profile(mem, &disk, .regtest, @splat(0), now, true);
    try testing.expectEqual(tip, host.head.chain.tip);
}

test "modern_template NU7 (h=2) v5->v6->v6 chain, ZIP 235 fee split, filtering, production ledger" {
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const lwork = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(lwork);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    lwork.init();

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    var parent = try ledger.State.init_profile(.regtest, &index, true);
    const now = std.math.maxInt(u32);
    try advance_modern_chain(&index, &parent, lwork, rwork, 1, now);

    // Seed a mature non-coinbase OP_TRUE UTXO for block 2.
    const seed_txid: c.Hash = @splat(0x21);
    try index.begin(index.stamp);
    try index.insert(idx.outpoint(seed_txid, 0), .{
        .amount = 100_000,
        .height = 1,
        .coinbase = false,
        .script = &.{0x51},
    });
    index.publish(parent.chain.tip);
    parent.balances[0] += 100_000;

    const nu7_branch = rules.Epoch.nu7.branch();
    var pool = pool_mem.init();
    var buf: [512]u8 = undefined;
    // Valid 3-deep chain: v5 A (fee 10_003) -> v6 B (fee 5_007) -> v6 C (fee 4_001).
    const raw_a = try build_legacy_spend(&buf, .{
        .version = 5,
        .branch = nu7_branch,
        .prev_hash = seed_txid,
        .out_value = 89_997,
    });
    const id_a = try pool.insert_bytes(raw_a, .{ .fee = 10_003 }, 2);
    const raw_b = try build_legacy_spend(&buf, .{
        .version = 6,
        .branch = nu7_branch,
        .prev_hash = id_a.txid,
        .out_value = 84_990,
        .expiry = 10,
    });
    const id_b = try pool.insert_bytes(raw_b, .{ .fee = 5_007 }, 2);
    const raw_c = try build_legacy_spend(&buf, .{
        .version = 6,
        .branch = nu7_branch,
        .prev_hash = id_b.txid,
        .out_value = 80_989,
        .expiry = 2,
    });
    const id_c = try pool.insert_bytes(raw_c, .{ .fee = 4_001 }, 2);

    // Ineligible pool txs at NU7 h=2: v4, v7, NU8-branch v5, expired + child, locked, zero-fee.
    const raw_v4 = try build_legacy_spend(&buf, .{
        .version = 4,
        .branch = 0,
        .prev_hash = @splat(0x31),
        .out_value = 50_000,
    });
    _ = try pool.insert_bytes(raw_v4, .{ .fee = 10_000 }, 2);
    const raw_v7 = try build_v7_spend(&buf, .{
        .prev_hash = @splat(0x32),
        .legacy_out = 50_000,
        .fee = 10_000,
    });
    _ = try pool.insert_bytes(raw_v7, .{ .fee = 10_000 }, 2);
    const raw_nu8 = try build_legacy_spend(&buf, .{
        .version = 5,
        .branch = rules.Epoch.nu8.branch(),
        .prev_hash = @splat(0x33),
        .out_value = 50_000,
    });
    _ = try pool.insert_bytes(raw_nu8, .{ .fee = 10_000 }, 2);
    const raw_exp = try build_legacy_spend(&buf, .{
        .version = 5,
        .branch = nu7_branch,
        .prev_hash = @splat(0x34),
        .out_value = 50_000,
        .expiry = 1,
    });
    const id_exp = try pool.insert_bytes(raw_exp, .{ .fee = 10_000 }, 1);
    const raw_exp_c = try build_legacy_spend(&buf, .{
        .version = 6,
        .branch = nu7_branch,
        .prev_hash = id_exp.txid,
        .out_value = 40_000,
    });
    _ = try pool.insert_bytes(raw_exp_c, .{ .fee = 10_000 }, 1);
    const raw_locked = try build_legacy_spend(&buf, .{
        .version = 6,
        .branch = nu7_branch,
        .prev_hash = @splat(0x35),
        .sequence = 0,
        .out_value = 50_000,
        .lock_time = 99,
    });
    _ = try pool.insert_bytes(raw_locked, .{ .fee = 10_000 }, 2);
    const raw_zero = try build_legacy_spend(&buf, .{
        .version = 5,
        .branch = nu7_branch,
        .prev_hash = @splat(0x36),
        .out_value = 50_000,
    });
    _ = try pool.insert_bytes(raw_zero, .{ .fee = 0 }, 2);

    var blk_buf: [8192]u8 = undefined;
    const b2_raw = try regtest.modern_template(
        &parent,
        .{ .nonce = 2, .tag = 2 },
        &pool,
        rwork,
        &blk_buf,
    );
    const b2 = try block.Parsed.parse(b2_raw, .regtest);
    try testing.expectEqual(@as(u32, 4), b2.count);

    // Total fees = 19_011 -> ZIP 235: nsm_removed = 11_406, miner = 7_605.
    var r = try c.Reader.init(b2.transactions);
    const cb = try tx.Tx.read(&r);
    try testing.expectEqual(@as(u32, 6), cb.version);
    try testing.expectEqual(@as(i64, 208_333_333 + 7_605), cb.output_value);
    try testing.expectEqual(id_a.txid, digest.ids(&try tx.Tx.read(&r)).txid);
    try testing.expectEqual(id_b.txid, digest.ids(&try tx.Tx.read(&r)).txid);
    try testing.expectEqual(id_c.txid, digest.ids(&try tx.Tx.read(&r)).txid);
    try testing.expectEqual(@as(u32, 0), r.left());

    try lwork.prepare(&index, &parent, &b2, now);
    try testing.expectEqual(@as(u32, 4), lwork.stats.transactions);
    try testing.expectEqual(@as(u64, 19_011), lwork.stats.fees);
    try testing.expectEqual(@as(u64, 1_000_000_000 + 11_406), lwork.next.reserve.?.balance);
    try testing.expectEqual(nu7_branch, lwork.next.tree.branch_id);
    try testing.expectEqual(@as(u32, 2), lwork.next.tree.leaf_count);
    index.publish(b2.header.hash);
    const conf = try pool.confirm_block(2, &b2);
    try testing.expectEqual(@as(u32, 3), conf.confirmed);
}

test "modern_template NU8 (h=25..26) v7->v6->v7 chain, PQ out, NSM burns, negative cb delta" {
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const lwork = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(lwork);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    lwork.init();

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    var parent = try ledger.State.init_profile(.regtest, &index, true);
    const now = std.math.maxInt(u32);
    try advance_modern_chain(&index, &parent, lwork, rwork, 24, now);

    // Seed a mature non-coinbase OP_TRUE UTXO (5 ZEC) for NU8 activation block 25.
    const seed_txid: c.Hash = @splat(0x77);
    try index.begin(index.stamp);
    try index.insert(idx.outpoint(seed_txid, 0), .{
        .amount = 500_000_000,
        .height = 1,
        .coinbase = false,
        .script = &.{0x51},
    });
    index.publish(parent.chain.tip);
    parent.balances[0] += 500_000_000;

    const nu8_branch = rules.Epoch.nu8.branch();
    var pool = pool_mem.init();
    var buf: [512]u8 = undefined;
    // Tx A (v7): spends 500M -> 400M legacy + 90M PQ + 12_345 fee + 9_987_655 NSM burn.
    const raw_a = try build_v7_spend(&buf, .{
        .prev_hash = seed_txid,
        .legacy_out = 400_000_000,
        .pq_out = 90_000_000,
        .fee = 12_345,
        .burn = 9_987_655,
    });
    const id_a = try pool.insert_bytes(raw_a, .{ .fee = 12_345 }, 25);
    // Tx B (v6, NU8 branch): spends A[0] (400M) -> 399_990_000 + 10_000 fee.
    const raw_b = try build_legacy_spend(&buf, .{
        .version = 6,
        .branch = nu8_branch,
        .prev_hash = id_a.txid,
        .out_value = 399_990_000,
        .expiry = 30,
    });
    const id_b = try pool.insert_bytes(raw_b, .{ .fee = 10_000 }, 25);
    // Tx C (v7): spends B[0] (399_990_000) -> 399_400_000 + 20_000 fee + 570_000 NSM burn.
    const raw_c = try build_v7_spend(&buf, .{
        .prev_hash = id_b.txid,
        .legacy_out = 399_400_000,
        .fee = 20_000,
        .burn = 570_000,
        .expiry = 25,
    });
    const id_c = try pool.insert_bytes(raw_c, .{ .fee = 20_000 }, 25);

    // Ineligible txs at NU8 h=25: v4, NU7-branch v6, expired v7 + child, locked v7, fee mismatch.
    const raw_v4 = try build_legacy_spend(&buf, .{
        .version = 4,
        .branch = 0,
        .prev_hash = @splat(0x81),
        .out_value = 50_000,
    });
    _ = try pool.insert_bytes(raw_v4, .{ .fee = 10_000 }, 25);
    const raw_nu7 = try build_legacy_spend(&buf, .{
        .version = 6,
        .branch = rules.Epoch.nu7.branch(),
        .prev_hash = @splat(0x82),
        .out_value = 50_000,
    });
    _ = try pool.insert_bytes(raw_nu7, .{ .fee = 10_000 }, 25);
    const raw_exp = try build_v7_spend(&buf, .{
        .prev_hash = @splat(0x83),
        .legacy_out = 50_000,
        .fee = 10_000,
        .expiry = 24,
    });
    const id_exp = try pool.insert_bytes(raw_exp, .{ .fee = 10_000 }, 24);
    const raw_exp_c = try build_v7_spend(&buf, .{
        .prev_hash = id_exp.txid,
        .legacy_out = 40_000,
        .fee = 10_000,
    });
    _ = try pool.insert_bytes(raw_exp_c, .{ .fee = 10_000 }, 24);
    const raw_lock = try build_v7_spend(&buf, .{
        .prev_hash = @splat(0x84),
        .sequence = 0,
        .lock_time = 200,
        .legacy_out = 50_000,
        .fee = 10_000,
    });
    _ = try pool.insert_bytes(raw_lock, .{ .fee = 10_000 }, 25);
    const raw_mismatch = try build_v7_spend(&buf, .{
        .prev_hash = @splat(0x85),
        .legacy_out = 50_000,
        .fee = 5_000,
    });
    _ = try pool.insert_bytes(raw_mismatch, .{ .fee = 6_000 }, 25);

    var blk_buf: [16_384]u8 = undefined;
    const b25_raw = try regtest.modern_template(
        &parent,
        .{ .nonce = 25, .tag = 25 },
        &pool,
        rwork,
        &blk_buf,
    );
    const b25 = try block.Parsed.parse(b25_raw, .regtest);
    try testing.expectEqual(@as(u32, 4), b25.count);

    // Check exact wire order and v7 coinbase fields before production ledger validation.
    var r = try c.Reader.init(b25.transactions);
    const cb25 = try v7_bridge.LedgerTx.read(&r);
    try testing.expect(cb25 == .v7);
    try testing.expectEqual(@as(i64, 42_345), cb25.v7.view.deltas.fee);
    try testing.expectEqual(@as(i64, 208_333_333 - 25_407), cb25.v7.view.deltas.coinbase);
    try testing.expectEqual(id_a.txid, (try v7_bridge.LedgerTx.read(&r)).ids().txid);
    try testing.expectEqual(id_b.txid, (try v7_bridge.LedgerTx.read(&r)).ids().txid);
    try testing.expectEqual(id_c.txid, (try v7_bridge.LedgerTx.read(&r)).ids().txid);
    try testing.expectEqual(@as(u32, 0), r.left());

    // Production ledger acceptance (no bypass): verifies v7+v6 scripts, PQ ns-9, burns, ZIP 221.
    try lwork.prepare(&index, &parent, &b25, now);
    try testing.expectEqual(@as(u32, 4), lwork.stats.transactions);
    try testing.expectEqual(@as(u64, 42_345), lwork.stats.fees);
    try testing.expectEqual(@as(u64, 10_557_655), lwork.stats.burns);
    const expected_res25: u64 = 1_000_000_000 + 25_407 + 10_557_655;
    try testing.expectEqual(expected_res25, lwork.next.reserve.?.balance);
    try testing.expectEqual(nu8_branch, lwork.next.tree.branch_id);
    try testing.expectEqual(@as(u32, 1), lwork.next.tree.leaf_count);
    index.publish(b25.header.hash);
    parent = lwork.next;
    try testing.expect(try index.contains(txpool.pq_outpoint(id_a.txid, 1)));
    const conf25 = try pool.confirm_block(25, &b25);
    try testing.expectEqual(@as(u32, 3), conf25.confirmed);

    // Block 26: huge v7 fee -> nsm_fee (234M) > subsidy (208_333_333) => NEGATIVE cb_delta!
    pool.clear();
    const raw_big = try build_v7_spend(&buf, .{
        .prev_hash = id_c.txid,
        .legacy_out = 8_400_000,
        .fee = 390_000_000,
        .burn = 1_000_000,
    });
    _ = try pool.insert_bytes(raw_big, .{ .fee = 390_000_000 }, 26);

    const b26_raw = try regtest.modern_template(
        &parent,
        .{ .nonce = 26, .tag = 26 },
        &pool,
        rwork,
        &blk_buf,
    );
    const b26 = try block.Parsed.parse(b26_raw, .regtest);
    try testing.expectEqual(@as(u32, 2), b26.count);
    var r26 = try c.Reader.init(b26.transactions);
    const cb26 = try v7_bridge.LedgerTx.read(&r26);
    try testing.expectEqual(@as(i64, 208_333_333 - 234_000_000), cb26.v7.view.deltas.coinbase);
    try testing.expect(cb26.v7.view.deltas.coinbase < 0);

    try lwork.prepare(&index, &parent, &b26, now);
    try testing.expectEqual(@as(u32, 2), lwork.stats.transactions);
    try testing.expectEqual(@as(u64, 390_000_000), lwork.stats.fees);
    try testing.expectEqual(@as(u64, 1_000_000), lwork.stats.burns);
    try testing.expectEqual(
        expected_res25 + 234_000_000 + 1_000_000,
        lwork.next.reserve.?.balance,
    );
}

test "modern_template ZIP 317 Rev 3 priority, unpaid cap, size/reserve guards, error bounds" {
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const lwork = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(lwork);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    lwork.init();

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    var parent = try ledger.State.init_profile(.regtest, &index, true);
    try advance_modern_chain(&index, &parent, lwork, rwork, 24, std.math.maxInt(u32));

    // 1. Conventional-fee priority (Rev 3 marginal_fee=1_000 -> conventional 2_000) + parent order.
    var pool = pool_mem.init();
    var buf: [512]u8 = undefined;
    const raw_low = try build_v7_spend(&buf, .{
        .prev_hash = @splat(0x11),
        .legacy_out = 10_000,
        .fee = 100,
    });
    const id_low = try pool.insert_bytes(raw_low, .{ .fee = 100 }, 25);
    const raw_high = try build_v7_spend(&buf, .{
        .prev_hash = @splat(0x22),
        .legacy_out = 10_000,
        .fee = 2_000,
    });
    const id_high = try pool.insert_bytes(raw_high, .{ .fee = 2_000 }, 25);
    const raw_child = try build_v7_spend(&buf, .{
        .prev_hash = id_low.txid,
        .legacy_out = 5_000,
        .fee = 2_000,
    });
    const id_child = try pool.insert_bytes(raw_child, .{ .fee = 2_000 }, 25);

    var blk_buf: [8192]u8 = undefined;
    const raw = try regtest.modern_template(
        &parent,
        .{ .nonce = 1, .tag = 1 },
        &pool,
        rwork,
        &blk_buf,
    );
    const parsed = try block.Parsed.parse(raw, .regtest);
    try testing.expectEqual(@as(u32, 4), parsed.count);
    var r = try c.Reader.init(parsed.transactions);
    _ = try v7_bridge.LedgerTx.read(&r); // coinbase
    try testing.expectEqual(id_high.txid, (try v7_bridge.LedgerTx.read(&r)).ids().txid);
    try testing.expectEqual(id_low.txid, (try v7_bridge.LedgerTx.read(&r)).ids().txid);
    try testing.expectEqual(id_child.txid, (try v7_bridge.LedgerTx.read(&r)).ids().txid);

    // 2. Unpaid action cap = 50: 25 underpaying 2-action v7 txs fit (= 50), 26th skipped.
    pool.clear();
    for (0..26) |k| {
        var prev: c.Hash = @splat(0x40);
        prev[0] = @intCast(k);
        const item = try build_v7_spend(&buf, .{
            .prev_hash = prev,
            .legacy_out = 1_000,
            .fee = 100,
        });
        _ = try pool.insert_bytes(item, .{ .fee = 100 }, 25);
    }
    var cap_buf: [16_384]u8 = undefined;
    const cap_raw = try regtest.modern_template(
        &parent,
        .{ .nonce = 2, .tag = 2 },
        &pool,
        rwork,
        &cap_buf,
    );
    const cap_parsed = try block.Parsed.parse(cap_raw, .regtest);
    try testing.expectEqual(@as(u32, 26), cap_parsed.count); // 1 coinbase + 25 txs

    // 3. Reserve-overflow burn protection: a v7 burn overflowing max_money is skipped cleanly.
    pool.clear();
    var near_max_parent = parent;
    near_max_parent.reserve = .{ .balance = @as(u64, @intCast(c.max_money)) - 10_000 };
    const raw_overburn = try build_v7_spend(&buf, .{
        .prev_hash = @splat(0x91),
        .legacy_out = 10_000,
        .fee = 2_000,
        .burn = 50_000,
    });
    _ = try pool.insert_bytes(raw_overburn, .{ .fee = 2_000 }, 25);
    const safe_raw = try regtest.modern_template(
        &near_max_parent,
        .{ .nonce = 3, .tag = 3 },
        &pool,
        rwork,
        &blk_buf,
    );
    const safe_parsed = try block.Parsed.parse(safe_raw, .regtest);
    try testing.expectEqual(@as(u32, 1), safe_parsed.count);

    // 4. Tight dst cap (with 10 valid txs in pool) caps tx count cleanly without overflowing.
    pool.clear();
    for (0..10) |k| {
        var prev: c.Hash = @splat(0xa0);
        prev[0] = @intCast(k);
        const item = try build_v7_spend(&buf, .{
            .prev_hash = prev,
            .legacy_out = 10_000,
            .fee = 2_000,
        });
        _ = try pool.insert_bytes(item, .{ .fee = 2_000 }, 25);
    }
    var tight_buf: [600]u8 = undefined;
    const tight_raw = try regtest.modern_template(
        &parent,
        .{ .nonce = 4, .tag = 4 },
        &pool,
        rwork,
        &tight_buf,
    );
    const tight_parsed = try block.Parsed.parse(tight_raw, .regtest);
    try testing.expect(tight_parsed.count >= 2);
    try testing.expect(tight_parsed.count < 11);

    var tiny: [100]u8 = undefined;
    try testing.expectError(
        error.NoSpace,
        regtest.modern_template(&parent, .{ .nonce = 5, .tag = 5 }, &pool, rwork, &tiny),
    );
    const bad_payout: regtest.Params = .{ .nonce = 6, .tag = 6, .payout = &.{} };
    try testing.expectError(
        error.InvalidPayout,
        regtest.modern_template(&parent, bad_payout, &pool, rwork, &blk_buf),
    );
    var main_parent = parent;
    main_parent.chain.network = .mainnet;
    try testing.expectError(
        error.PrivateNetworkOnly,
        regtest.modern_template(&main_parent, .{ .nonce = 7, .tag = 7 }, &pool, rwork, &blk_buf),
    );
    var max_h_parent = parent;
    max_h_parent.chain.height = funding.subsidy.max_height;
    try testing.expectError(
        error.HeightOutOfRange,
        regtest.modern_template(&max_h_parent, .{ .nonce = 8, .tag = 8 }, &pool, rwork, &blk_buf),
    );
}

test "modern_template with real fixtures/nu7.zref txs respects branch/budget and passes inspect" {
    const reference = @import("../../testing/root.zig").reference;
    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const lwork = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(lwork);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    lwork.init();

    var pool = pool_mem.init();
    var ref_reader = try reference.Reader.init(data);
    var loaded: u32 = 0;
    for (0..reference.count) |_| {
        const rec = try ref_reader.next();
        if (rec.height < reference.activation) continue;
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tx_r = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |i| {
            const t = try tx.Tx.read(&tx_r);
            if (i == 0) continue;
            if (t.version >= 5 and t.branch == rules.Epoch.nu7.branch() and loaded < 8) {
                _ = pool.insert(&t, .{ .fee = 20_000 }, 1) catch continue;
                loaded += 1;
            }
        }
        if (loaded >= 8) break;
    }
    try testing.expect(loaded > 0);

    // 1. At modern NU7 h=1: real NU7-branch v5/v6 txs pass structural inspection (shielded/size).
    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    var state = try ledger.State.init_profile(.regtest, &index, true);
    var blk_buf: [65_536]u8 = undefined;
    const raw_nu7 = try regtest.modern_template(
        &state,
        .{ .nonce = 1, .tag = 1 },
        &pool,
        rwork,
        &blk_buf,
    );
    const parsed_nu7 = try block.Parsed.parse(raw_nu7, .regtest);
    const rep_nu7 = try parsed_nu7.inspect_active(.{ .network = .regtest, .height = 1 }, .nu7);
    try testing.expect(parsed_nu7.count >= 2);
    try testing.expect(rep_nu7.budget.sapling <= 300);
    try testing.expect(rep_nu7.budget.sapling + rep_nu7.budget.orchard + rep_nu7.budget.ironwood <=
        330);

    // 2. At modern NU8 h=25: NU7-branch Mainnet txs are filtered out; block passes real ledger.
    try advance_modern_chain(&index, &state, lwork, rwork, 24, std.math.maxInt(u32));
    const raw_nu8 = try regtest.modern_template(
        &state,
        .{ .nonce = 25, .tag = 25 },
        &pool,
        rwork,
        &blk_buf,
    );
    const parsed_nu8 = try block.Parsed.parse(raw_nu8, .regtest);
    try testing.expectEqual(@as(u32, 1), parsed_nu8.count);
    try lwork.prepare(&index, &state, &parsed_nu8, std.math.maxInt(u32));
    try testing.expectEqual(@as(u32, 1), lwork.stats.transactions);
}

fn verify_two_pass_bp_template(
    index: *idx.Index,
    parent: *ledger.State,
    pending: *const txpool.Pool,
    lwork: *ledger.Workspace,
    rwork: *regtest.Workspace,
    active: rules.Epoch,
    base_params: regtest.Params,
    expected_txs: u32,
) !void {
    assert(active.at_least(.nu7));
    assert(base_params.bp_commitment == null);

    var buf1: [16_384]u8 = undefined;
    var buf2: [16_384]u8 = undefined;
    var p1 = base_params;
    p1.bp_commitment = @splat(0);
    const raw1 = try regtest.modern_template(parent, p1, pending, rwork, &buf1);
    const blk1 = try block.Parsed.parse(raw1, .regtest);

    var pwork1: bp_commitment.PathWorkspace = undefined;
    const paths1 = try bp_commitment.coinbase_paths(&blk1, &pwork1);
    const body1 = blk1.transactions[paths1.coinbase.len..];
    const fields: bp_commitment.CommitmentFields = .{
        .chain_id = bp_commitment.chain_id(.regtest),
        .coding = try bp_profile.derive(body1.len, blk1.count),
        .part_root = @splat(0xab),
        .proposer_node = @splat(0xcd),
    };
    const commit = bp_commitment.commit_hash(fields);

    var p2 = base_params;
    p2.bp_commitment = commit;
    const raw2 = try regtest.modern_template(parent, p2, pending, rwork, &buf2);
    const blk2 = try block.Parsed.parse(raw2, .regtest);
    var pwork2: bp_commitment.PathWorkspace = undefined;
    const paths2 = try bp_commitment.coinbase_paths(&blk2, &pwork2);
    const body2 = blk2.transactions[paths2.coinbase.len..];

    // Exact two-pass determinism: identical tx_count, body bytes B', coinbase length, and paths.
    try testing.expectEqual(expected_txs, blk1.count);
    try testing.expectEqual(blk1.count, blk2.count);
    try testing.expectEqual(paths1.coinbase.len, paths2.coinbase.len);
    try testing.expectEqualSlices(u8, body1, body2);
    try testing.expectEqualSlices(c.Hash, paths1.txid_siblings, paths2.txid_siblings);
    try testing.expectEqualSlices(c.Hash, paths1.auth_siblings, paths2.auth_siblings);

    // Verify BPv1 commitment (check-2..check-5) and production ledger acceptance.
    const binding: bp_commitment.CoinbaseBinding = .{
        .coinbase = paths2.coinbase,
        .txid_siblings = paths2.txid_siblings,
        .auth_siblings = paths2.auth_siblings,
        .light_client_root = parent.tree.root() orelse c.zero,
    };
    const dec = try bp_commitment.verify_commitment_active(active, &blk2.header, &binding, fields);
    const expected_ver: u32 = if (active.at_least(.nu8)) 7 else 6;
    try testing.expectEqual(expected_ver, dec.version());
    try lwork.prepare(index, parent, &blk2, std.math.maxInt(u32));
    try testing.expectEqual(expected_txs, lwork.stats.transactions);
    index.publish(blk2.header.hash);
    parent.* = lwork.next;
}

test "two-pass BPv1 modern_template is body-deterministic and ledger-valid in NU7 v6 and NU8 v7" {
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const lwork = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(lwork);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    lwork.init();

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    var parent = try ledger.State.init_profile(.regtest, &index, true);
    const now = std.math.maxInt(u32);
    try advance_modern_chain(&index, &parent, lwork, rwork, 1, now);

    // 1. NU7 v6 (height 2) with 2 mempool txs.
    const seed1: c.Hash = @splat(0x41);
    try index.begin(index.stamp);
    try index.insert(idx.outpoint(seed1, 0), .{
        .amount = 100_000,
        .height = 1,
        .coinbase = false,
        .script = &.{0x51},
    });
    index.publish(parent.chain.tip);
    parent.balances[0] += 100_000;

    var pool = pool_mem.init();
    var tx_buf: [512]u8 = undefined;
    const raw_a = try build_legacy_spend(&tx_buf, .{
        .version = 6,
        .branch = rules.Epoch.nu7.branch(),
        .prev_hash = seed1,
        .out_value = 89_000,
    });
    const id_a = try pool.insert_bytes(raw_a, .{ .fee = 11_000 }, 2);
    const raw_b = try build_legacy_spend(&tx_buf, .{
        .version = 6,
        .branch = rules.Epoch.nu7.branch(),
        .prev_hash = id_a.txid,
        .out_value = 79_000,
    });
    _ = try pool.insert_bytes(raw_b, .{ .fee = 10_000 }, 2);

    try verify_two_pass_bp_template(
        &index,
        &parent,
        &pool,
        lwork,
        rwork,
        .nu7,
        .{ .nonce = 202, .tag = 77 },
        3,
    );

    // 2. NU8 v7 (height 25) with v7 + v6 mempool txs and NSM burn.
    try advance_modern_chain(&index, &parent, lwork, rwork, 24, now);
    const seed2: c.Hash = @splat(0x42);
    try index.begin(index.stamp);
    try index.insert(idx.outpoint(seed2, 0), .{
        .amount = 200_000,
        .height = 1,
        .coinbase = false,
        .script = &.{0x51},
    });
    index.publish(parent.chain.tip);
    parent.balances[0] += 200_000;

    var pool8 = pool_mem.init();
    const raw_v7 = try build_v7_spend(&tx_buf, .{
        .prev_hash = seed2,
        .legacy_out = 180_000,
        .fee = 12_000,
        .burn = 8_000,
    });
    const id_v7 = try pool8.insert_bytes(raw_v7, .{ .fee = 12_000 }, 25);
    const raw_v6 = try build_legacy_spend(&tx_buf, .{
        .version = 6,
        .branch = rules.Epoch.nu8.branch(),
        .prev_hash = id_v7.txid,
        .out_value = 170_000,
    });
    _ = try pool8.insert_bytes(raw_v6, .{ .fee = 10_000 }, 25);

    try verify_two_pass_bp_template(
        &index,
        &parent,
        &pool8,
        lwork,
        rwork,
        .nu8,
        .{ .nonce = 250, .tag = 99 },
        3,
    );
}

test "bp_commitment appends after height-1 disbursement, passes node.Trial, and rejects pre-NU7" {
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);

    var a: [65536]u8 = undefined;
    var b: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&a, &b);
    var host: node.Trial = undefined;
    const now = std.math.maxInt(u32);
    try host.open_profile(mem, &disk, .regtest, @splat(0x72), now, true);

    // Height 1 (NU7): coinbase has payout, height-1 disbursement, then BPv1 OP_RETURN (+46B).
    const coding0 = try bp_profile.derive(0, 1);
    const fields1: bp_commitment.CommitmentFields = .{
        .chain_id = bp_commitment.chain_id(.regtest),
        .coding = coding0,
        .part_root = @splat(0x12),
        .proposer_node = @splat(0x34),
    };
    const commit1 = bp_commitment.commit_hash(fields1);
    var raw_null: [1024]u8 = undefined;
    var raw_bp: [1024]u8 = undefined;
    const blk_null = try regtest.modern_candidate(
        &host.head,
        .{ .nonce = 1, .tag = 1 },
        rwork,
        &raw_null,
    );
    const blk_bp = try regtest.modern_candidate(
        &host.head,
        .{ .nonce = 1, .tag = 1, .bp_commitment = commit1 },
        rwork,
        &raw_bp,
    );
    try testing.expectEqual(blk_null.len + 46, blk_bp.len);

    const parsed1 = try block.Parsed.parse(blk_bp, .regtest);
    var pwork: bp_commitment.PathWorkspace = undefined;
    const paths1 = try bp_commitment.coinbase_paths(&parsed1, &pwork);
    const cb1 = try tx.Tx.decode(paths1.coinbase);
    try testing.expectEqual(@as(u32, 3), cb1.output_count);
    var out_r = try c.Reader.init(cb1.outputs);
    _ = try tx.Output.read(&out_r); // miner payout
    _ = try tx.Output.read(&out_r); // height-1 disbursement
    const bp_out = try tx.Output.read(&out_r);
    try testing.expectEqual(@as(i64, 0), bp_out.value);
    try testing.expectEqualSlices(u8, &bp_commitment.commitment_script(commit1), bp_out.script);

    const binding1: bp_commitment.CoinbaseBinding = .{
        .coinbase = paths1.coinbase,
        .txid_siblings = paths1.txid_siblings,
        .auth_siblings = paths1.auth_siblings,
        .light_client_root = host.head.tree.root() orelse c.zero,
    };
    _ = try bp_commitment.verify_commitment_active(.nu7, &parsed1.header, &binding1, fields1);
    _ = try host.accept(blk_bp, now);

    // Negative 1: ordinary Canopy Regtest candidate & template fail closed with bp_commitment.
    const pool = pool_mem.init();
    var ord_host: node.Trial = undefined;
    var oa: [16384]u8 = undefined;
    var ob: [16384]u8 = undefined;
    var ord_disk = journal.FaultStore.init(&oa, &ob);
    try ord_host.open(mem, &ord_disk, .regtest, @splat(0x73), now);
    const bp_params: regtest.Params = .{ .nonce = 1, .tag = 1, .bp_commitment = commit1 };
    try testing.expectError(
        error.UnsupportedBpCommitment,
        regtest.candidate(&ord_host.head, bp_params, &raw_bp),
    );
    try testing.expectError(
        error.UnsupportedBpCommitment,
        regtest.template(&ord_host.head, bp_params, &pool, rwork, &raw_bp),
    );

    // Negative 2: pre-NU7 height in a custom modern profile (nu6_3=1, nu7=5) fails closed.
    var pre_nu7 = modern_regtest.Profile.phase7_default();
    pre_nu7.nu7 = 5;
    try testing.expectError(
        error.UnsupportedBpCommitment,
        regtest.modern_candidate_with(&pre_nu7, &ord_host.head, bp_params, rwork, &raw_bp),
    );
    try testing.expectError(
        error.UnsupportedBpCommitment,
        regtest.modern_template_with(&pre_nu7, &ord_host.head, bp_params, &pool, rwork, &raw_bp),
    );
}
