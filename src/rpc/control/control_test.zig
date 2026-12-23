//! Local RPC statistics and index consistency tests.
//!
//! Independently validates `gettxoutsetinfo`, `getblockstats`, `getdifficulty`,
//! `getchaintxstats`, `getmempoolinfo`, and `getnetworkinfo` against:
//! - Active vs spent/erased/nullifier/anchor/PQ UTXO sets in `index.Index`
//! - Known Mainnet (`testdata/main-0..10.bin`) and Regtest (`testdata/regtest-0..6.bin`) blocks
//! - Live `node.Trial` and multi-tx blocks with intra-block parent-child fee resolution
//! - NU8 `v7` explicit-fee blocks (`testdata/v7-vec-{0,4,5}.bin`)
//! - Real Mainnet NU7 blocks and transactions loaded at runtime from `fixtures/nu7.zref`
//! - Parameter parsers, buffer boundaries, and fail-closed negative cases

const std = @import("std");
const testing = std.testing;
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const rules = @import("../../chain/root.zig").rules;
const merkle = @import("../../chain/root.zig").merkle;
const block = @import("../../consensus/root.zig").block;
const headers = @import("../../consensus/root.zig").headers;
const catalog = @import("../../storage/root.zig").catalog;
const idx = @import("../../state/root.zig").index;
const ledger = @import("../../state/root.zig").ledger;
const node = @import("../../node/root.zig").host;
const journal = @import("../../storage/root.zig").journal;
const tx_lookup = @import("../../storage/root.zig").tx_lookup;
const tx_window = @import("../../storage/root.zig").tx_window;
const tx_archive = @import("../../storage/root.zig").tx_archive;
const txpool = @import("../../mempool/root.zig").pool;
const v7 = @import("../../chain/root.zig").v7;
const v7_pq = @import("../../state/root.zig").v7_pq;
const block_tx = @import("../../consensus/root.zig").block_transaction;
const modern_regtest = @import("../../state/root.zig").modern_regtest;
const regtest = @import("../../node/root.zig").regtest;
const reference = @import("../../testing/root.zig").reference;
const rpc = @import("../wire/root.zig");
const ctrl = @import("root.zig");

const TinyIdxMem = idx.Memory(.{
    .cells = 64,
    .changes = 32,
    .scripts = 4096,
    .added_scripts = 1024,
});

const AltIdxMem = idx.Memory(.{
    .cells = 128,
    .changes = 32,
    .scripts = 4096,
    .added_scripts = 1024,
});

const SmallPoolMem = txpool.Memory(.{
    .max_txs = 64,
    .max_bytes = 128 * 1024,
    .max_tx_bytes = 64 * 1024,
    .max_conflicts = 256,
    .max_edges = 128,
    .txid_buckets = 128,
    .conflict_buckets = 512,
});

const SmallLookupMem = tx_lookup.Memory(.{
    .blocks = 128,
    .entries = 1024,
    .slots = 2048,
});

const ParsedJson = struct {
    parsed: std.json.Parsed(std.json.Value),

    fn deinit(self: *ParsedJson) void {
        self.parsed.deinit();
    }

    fn obj(self: *const ParsedJson) std.json.ObjectMap {
        assert(self.parsed.value == .object);
        assert(self.parsed.value.object.count() > 0);
        return self.parsed.value.object;
    }
};

fn parse_validated_object(raw: []const u8) !ParsedJson {
    try rpc.validate_server_json_object(raw);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, raw, .{});
    assert(parsed.value == .object);
    assert(raw.len >= 2);
    return .{ .parsed = parsed };
}

fn build_v4_spend(buf: []u8, prev_hash: c.Hash, prev_index: u32, out_value: u64) ![]const u8 {
    assert(buf.len >= 128);
    assert(out_value > 0);
    var w: c.Writer = .{ .bytes = buf };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&prev_hash);
    try w.int(u32, prev_index);
    try w.compact(0);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(u64, out_value);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.int(u32, 0);
    try w.int(u32, 0);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 0 });
    return w.written();
}

fn build_nu5_plus_block(
    out: []u8,
    parent_tip: c.Hash,
    history_root: c.Hash,
    timestamp: u32,
    tx_slices: []const []const u8,
) ![]const u8 {
    assert(tx_slices.len >= 1);
    assert(out.len >= 256);
    var tx_tree: merkle.Tree = .{ .kind = .transactions };
    var auth_tree: merkle.Tree = .{ .kind = .authorizations };
    for (tx_slices) |raw| {
        var r = try c.Reader.init(raw);
        const btx = try block_tx.BlockTx.read(&r);
        try testing.expectEqual(@as(u32, 0), r.left());
        const ids = btx.ids();
        try tx_tree.push(ids.txid);
        try auth_tree.push(ids.auth);
    }
    const auth_root = auth_tree.root();
    const commit = c.digest("ZcashBlockCommit", .{ &history_root, &auth_root, &c.zero });
    var w: c.Writer = .{ .bytes = out };
    try regtest.write_header(&w, parent_tip, tx_tree.root(), commit, timestamp, 0);
    try w.compact(tx_slices.len);
    for (tx_slices) |raw| try w.put(raw);
    return w.written();
}

test "gettxoutsetinfo aggregates only active legacy and PQ UTXOs, order-independent" {
    const work = try testing.allocator.create(ctrl.Workspace);
    defer testing.allocator.destroy(work);
    work.init();

    const chain = try headers.Chain.init(.regtest);
    var mem1: TinyIdxMem = undefined;
    var idx1 = mem1.init(chain.tip);
    var head = try ledger.State.init(.regtest, &idx1);

    const tx_a: c.Hash = @splat(0x11);
    const tx_b: c.Hash = @splat(0x22);
    const tx_c: c.Hash = @splat(0x33);
    const pq_lock = v7_pq.encode_pq_lock(.{
        .format = v7.pq_format_0,
        .scheme = v7.pq_scheme_bonsai,
        .commitment = @splat(0x99),
    });

    // Block 1: insert 2 legacy UTXOs from tx_a, 1 from tx_b, 1 PQ UTXO from tx_c, plus
    // non-UTXO shielded nullifiers/anchors and Sprout nullifier/anchor.
    try idx1.begin(idx1.stamp);
    try idx1.insert(idx.outpoint(tx_a, 0), .{
        .amount = 100_000,
        .height = 1,
        .coinbase = false,
        .script = &.{ 0x76, 0xa9, 0x51 },
    });
    try idx1.insert(idx.outpoint(tx_a, 1), .{
        .amount = 250_000,
        .height = 1,
        .coinbase = false,
        .script = &.{ 0x51, 0x52 },
    });
    try idx1.insert(idx.outpoint(tx_b, 0), .{
        .amount = 500_000,
        .height = 1,
        .coinbase = true,
        .script = &.{0x51},
    });
    try idx1.insert(v7_pq.pq_outpoint(tx_c, 0), .{
        .amount = 750_000,
        .height = 1,
        .coinbase = false,
        .script = &pq_lock,
    });
    try idx1.mark(idx.nullifier(.sapling, @splat(0xaa)), 1);
    try idx1.mark(idx.nullifier(.orchard, @splat(0xbb)), 1);
    try idx1.mark(idx.nullifier(.ironwood, @splat(0xcc)), 1);
    try idx1.mark(idx.anchor(.sapling, @splat(0xdd)), 1);
    try idx1.mark(idx.sprout_nullifier(@splat(0xee)), 1);
    try idx1.insert_sprout_anchor(@splat(0xff), 1, "sprout-frontier-payload");
    const tip1: c.Hash = @splat(0x01);
    idx1.publish(tip1);
    head.chain.height = 1;
    head.chain.tip = tip1;

    // Spend tx_a:0 and tx_b:0 (creates .erased tombstones; tx_b now has 0 active UTXOs).
    try idx1.begin(idx1.stamp);
    _ = try idx1.spend(idx.outpoint(tx_a, 0));
    _ = try idx1.spend(idx.outpoint(tx_b, 0));
    const tip2: c.Hash = @splat(0x02);
    // Uncommitted preparing overlay must be rejected cleanly.
    head.chain.tip = tip1;
    try testing.expectError(error.NodeStopped, ctrl.compute_txoutset_info(work, &head, &idx1));
    idx1.publish(tip2);
    head.chain.height = 2;
    head.chain.tip = tip2;

    var out_buf: [2048]u8 = undefined;
    const raw_json = try ctrl.encode_txoutset_info(work, &head, &idx1, &out_buf);
    var parsed = try parse_validated_object(raw_json);
    defer parsed.deinit();
    const o = parsed.obj();

    // Active set: tx_a:1 (250_000, 2B script) + tx_c:0 PQ (750_000, 34B lock).
    try testing.expectEqual(@as(i64, 2), o.get("height").?.integer);
    try testing.expectEqual(@as(i64, 2), o.get("transactions").?.integer);
    try testing.expectEqual(@as(i64, 2), o.get("txouts").?.integer);
    try testing.expectEqual(@as(i64, 1), o.get("legacy_txouts").?.integer);
    try testing.expectEqual(@as(i64, 1), o.get("pq_txouts").?.integer);
    try testing.expectEqual(@as(i64, 36), o.get("script_bytes").?.integer);
    try testing.expectEqual(@as(i64, 136), o.get("bogosize").?.integer);
    try testing.expectEqual(@as(i64, 1_000_000), o.get("total_amount_zat").?.integer);
    try testing.expectApproxEqAbs(@as(f64, 0.01), o.get("total_amount").?.float, 1e-12);

    // Order-independence check: insert the exact same 2 active UTXOs in reversed order into
    // a differently sized hash table with zero tombstones -> identical utxo_commitment!
    var mem2: AltIdxMem = undefined;
    var idx2 = mem2.init(chain.tip);
    try idx2.begin(idx2.stamp);
    try idx2.insert(v7_pq.pq_outpoint(tx_c, 0), .{
        .amount = 750_000,
        .height = 1,
        .coinbase = false,
        .script = &pq_lock,
    });
    try idx2.insert(idx.outpoint(tx_a, 1), .{
        .amount = 250_000,
        .height = 1,
        .coinbase = false,
        .script = &.{ 0x51, 0x52 },
    });
    idx2.publish(tip2);
    const info1 = try ctrl.compute_txoutset_info(work, &head, &idx1);
    const info2 = try ctrl.compute_txoutset_info(work, &head, &idx2);
    try testing.expectEqualSlices(u8, &info1.utxo_commitment, &info2.utxo_commitment);
    try testing.expectEqual(info1.total_amount_zat, info2.total_amount_zat);
    try testing.expectEqual(info1.bogosize, info2.bogosize);
    try testing.expectEqual(info1.transactions, info2.transactions);

    // Buffer boundary check.
    try testing.expectError(
        error.NoSpace,
        ctrl.encode_txoutset_info(work, &head, &idx1, out_buf[0 .. raw_json.len - 1]),
    );
}

test "live node.Trial cross-checks gettxoutsetinfo total against transparent pool balance" {
    const work = try testing.allocator.create(ctrl.Workspace);
    defer testing.allocator.destroy(work);
    work.init();
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);

    var a: [32_768]u8 = undefined;
    var b: [32_768]u8 = undefined;
    var disk = journal.FaultStore.init(&a, &b);
    var host: node.Trial = undefined;
    const now: u64 = std.math.maxInt(u32);
    try host.open(mem, &disk, .regtest, @splat(0x41), now);

    // At genesis: 0 active UTXOs, 0 balance.
    const info0 = try ctrl.compute_txoutset_info(work, &host.head, &host.index);
    try testing.expectEqual(@as(u32, 0), info0.txouts);
    try testing.expectEqual(@as(i64, 0), info0.total_amount_zat);
    try testing.expectEqual(host.head.balances[0], info0.total_amount_zat);

    // Mine 5 blocks and verify UTXO set total matches head.balances[0] at every height.
    var cand_buf: [512]u8 = undefined;
    for (1..6) |h| {
        const cand = try regtest.candidate(&host.head, .{ .nonce = h, .tag = h * 3 }, &cand_buf);
        _ = try host.accept(cand, now);
        const info = try ctrl.compute_txoutset_info(work, &host.head, &host.index);
        try testing.expectEqual(@as(u32, @intCast(h)), info.height);
        try testing.expectEqual(@as(u32, @intCast(h)), info.txouts);
        try testing.expectEqual(@as(u32, @intCast(h)), info.transactions);
        try testing.expectEqual(host.head.balances[0], info.total_amount_zat);
        try testing.expectEqual(@as(i64, @intCast(h * 625_000_000)), info.total_amount_zat);
    }
}

test "getdifficulty matches Mainnet, Regtest, and real Mainnet NU7 blocks from fixtures/nu7.zref" {
    const chain_reg = try headers.Chain.init(.regtest);
    var reg_mem: TinyIdxMem = undefined;
    var reg_idx = reg_mem.init(chain_reg.tip);
    const reg_head = try ledger.State.init(.regtest, &reg_idx);

    var buf: [64]u8 = undefined;
    try testing.expectEqual(@as(f64, 1.0), try ctrl.difficulty_value(&reg_head));
    try testing.expectEqualStrings("1", try ctrl.encode_difficulty(&reg_head, &buf));

    const chain_main = try headers.Chain.init(.mainnet);
    var main_mem: TinyIdxMem = undefined;
    var main_idx = main_mem.init(chain_main.tip);
    var main_head = try ledger.State.init(.mainnet, &main_idx);
    try testing.expectEqual(@as(f64, 1.0), try ctrl.difficulty_value(&main_head));

    // Real Mainnet NU7 block from fixtures/nu7.zref has much higher difficulty (> 1e6).
    const zref = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(zref);
    var reader = try reference.Reader.init(zref);
    const first_rec = try reader.next();
    const parsed = try block.Parsed.parse(first_rec.bytes, .mainnet);
    main_head.chain = headers.Chain.seed(.mainnet, first_rec.height, &parsed.header, 1);
    // Build the entire NU7 lookback. The next header is an independent known answer.
    for (1..reference.activation - reference.first) |_| {
        const rec = try reader.next();
        const item = try block.Parsed.parse(rec.bytes, .mainnet);
        try main_head.chain.extend_recording(&item.header, 1);
    }
    const candidate = try reader.next();
    try testing.expectEqual(reference.activation, candidate.height);
    const actual = try block.Parsed.parse(candidate.bytes, .mainnet);
    const nu7_diff = try ctrl.difficulty_value(&main_head);
    try testing.expectEqual(
        try @import("../difficulty.zig").from_bits(.mainnet, actual.header.bits),
        nu7_diff,
    );
    try testing.expect(nu7_diff > 1_000_000.0);
    const diff_json = try ctrl.encode_difficulty(&main_head, &buf);
    const parsed_f = try std.fmt.parseFloat(f64, diff_json);
    try testing.expectApproxEqRel(nu7_diff, parsed_f, 1e-12);

    // Invalid target bits fail closed.
    main_head.chain.samples[0].bits = 0;
    try testing.expectError(error.InvalidTarget, ctrl.difficulty_value(&main_head));
    main_head.chain.samples[0].bits = 0x1f80_ffff;
    try testing.expectError(error.InvalidTarget, ctrl.difficulty_value(&main_head));
}

test "getblockstats computes exact fees, percentiles, intra-block spends, and missing-fee" {
    const work = try testing.allocator.create(ctrl.Workspace);
    defer testing.allocator.destroy(work);
    work.init();
    const lwork = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(lwork);
    lwork.init();
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const lkp_mem = try testing.allocator.create(SmallLookupMem);
    defer testing.allocator.destroy(lkp_mem);

    var entries: [16]catalog.Entry = undefined;
    var bodies: [65_536]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &entries, &bodies);
    var imem: TinyIdxMem = undefined;
    var index = imem.init(cat.tip());
    var parent = try ledger.State.init(.regtest, &index);
    const now: u64 = std.math.maxInt(u32);

    // Block 1: coinbase-only (6.25 ZEC).
    var b1_buf: [512]u8 = undefined;
    const b1_raw = try regtest.candidate(&parent, .{ .nonce = 1, .tag = 1 }, &b1_buf);
    const b1 = try block.Parsed.parse(b1_raw, .regtest);
    try lwork.prepare(&index, &parent, &b1, now);
    index.publish(b1.header.hash);
    parent = lwork.next;
    cat.publish(&b1, b1_raw);

    // Build a block 2 with tx A spending b1's coinbase (wait: coinbase needs maturity, so seed
    // tx_seed in a block 1? Even cleaner: build block 2 spending b1's coinbase isn't checked by
    // getblockstats, OR seed an earlier non-coinbase tx in block 1! Let's check: getblockstats
    // resolves prevout value directly from `lookup` + `catalog`, so spending b1 coinbase output
    // 0 (625_000_000 zat) in block 2 AND spending tx A output 0 in tx B (intra-block!) gives
    // exact prevout lookup in catalog without any synthetic UTXO!).
    var cb1_r = try c.Reader.init(b1.transactions);
    const cb1_tx = try tx.Tx.read(&cb1_r);
    const cb1_id = @import("../../chain/root.zig").digest.ids(&cb1_tx).txid;

    var pool = pool_mem.init();
    var tx_a_buf: [256]u8 = undefined;
    // tx A spends cb1:0 (625_000_000) -> 624_990_000 (fee = 10_000).
    const tx_a_raw = try build_v4_spend(&tx_a_buf, cb1_id, 0, 624_990_000);
    const tx_a_ids = try pool.insert_bytes(tx_a_raw, .{ .fee = 10_000, .added_height = 1 }, 2);

    var tx_b_buf: [256]u8 = undefined;
    // tx B spends tx A:0 (624_990_000) -> 624_960_000 (fee = 30_000, intra-block child!).
    const tx_b_raw = try build_v4_spend(&tx_b_buf, tx_a_ids.txid, 0, 624_960_000);
    _ = try pool.insert_bytes(tx_b_raw, .{ .fee = 30_000, .added_height = 1 }, 2);

    var b2_buf: [4096]u8 = undefined;
    const b2_raw = try regtest.template(&parent, .{ .nonce = 2, .tag = 2 }, &pool, rwork, &b2_buf);
    const b2 = try block.Parsed.parse(b2_raw, .regtest);
    try parent.chain.advance(&b2.header, now);
    cat.publish(&b2, b2_raw);

    var lookup = lkp_mem.init(0x77);
    try lookup.rebuild_from_catalog(&cat);

    // 1) With complete lookup: exact fees & percentiles resolved!
    var out_buf: [4096]u8 = undefined;
    const json_full = try ctrl.encode_block_stats(
        work,
        &cat,
        &parent,
        &lookup,
        .{ .target = .{ .height = 2 } },
        &out_buf,
    );
    var parsed = try parse_validated_object(json_full);
    defer parsed.deinit();
    const o = parsed.obj();
    try testing.expectEqual(@as(i64, 2), o.get("height").?.integer);
    try testing.expectEqual(@as(i64, 3), o.get("txs").?.integer);
    try testing.expectEqual(@as(i64, 2), o.get("ins").?.integer);
    try testing.expectEqual(@as(i64, 3), o.get("outs").?.integer);
    try testing.expectEqual(@as(i64, 1), o.get("utxo_increase").?.integer);
    try testing.expectEqual(@as(i64, 625_000_000), o.get("subsidy").?.integer);
    try testing.expect(o.get("fees_available").?.bool);
    try testing.expectEqual(@as(i64, 40_000), o.get("totalfee").?.integer);
    try testing.expectEqual(@as(i64, 20_000), o.get("avgfee").?.integer);
    try testing.expectEqual(@as(i64, 10_000), o.get("minfee").?.integer);
    try testing.expectEqual(@as(i64, 30_000), o.get("maxfee").?.integer);
    const pcts = o.get("feerate_percentiles").?.array.items;
    try testing.expectEqual(@as(usize, 5), pcts.len);
    try testing.expect(pcts[0].integer <= pcts[4].integer);

    // 2) Filtered stats subset works via parse_blockstats_params.
    const f_params = try ctrl.parse_blockstats_params("[-1,[\"height\",\"totalfee\",\"txs\"]]");
    const json_filt = try ctrl.encode_block_stats(work, &cat, &parent, &lookup, f_params, &out_buf);
    var pf = try parse_validated_object(json_filt);
    defer pf.deinit();
    try testing.expectEqual(@as(usize, 3), pf.obj().count());
    try testing.expectEqual(@as(i64, 40_000), pf.obj().get("totalfee").?.integer);

    // 3) Without lookup: fees_available = false, fee fields omitted, fee filter fails closed.
    const json_nolookup = try ctrl.encode_block_stats(
        work,
        &cat,
        &parent,
        null,
        .{ .target = .{ .height = 2 } },
        &out_buf,
    );
    var pn = try parse_validated_object(json_nolookup);
    defer pn.deinit();
    try testing.expect(!pn.obj().get("fees_available").?.bool);
    try testing.expect(pn.obj().get("totalfee") == null);
    try testing.expectError(
        error.FeeDataUnavailable,
        ctrl.encode_block_stats(work, &cat, &parent, null, f_params, &out_buf),
    );
}

test "getblockstats on NU8 v7 explicit-fee block and real Mainnet fixtures/nu7.zref transactions" {
    const work = try testing.allocator.create(ctrl.Workspace);
    defer testing.allocator.destroy(work);
    work.init();

    // Part A: NU8 v7 block with v7-vec-4 (coinbase), v7-vec-0 (shielded), v7-vec-5 (legacy).
    // Even with lookup = null, v7 explicit fees resolve 100% accurately!
    var entries: [32]catalog.Entry = undefined;
    const bodies = try testing.allocator.alloc(u8, 256 * 1024);
    defer testing.allocator.free(bodies);
    var cat = try catalog.Catalog.init(.regtest, &entries, bodies);
    var imem: TinyIdxMem = undefined;
    var index = imem.init(cat.tip());
    var head = try ledger.State.init_profile(.regtest, &index, true);

    const m1 = @embedFile("../../testdata/regtest/modern-1.bin");
    const m1_parsed = try block.Parsed.parse(m1, .regtest);
    var tmp_blk: [65_536]u8 = undefined;
    for (1..25) |h| {
        const b = try build_nu5_plus_block(
            &tmp_blk,
            cat.tip(),
            c.zero,
            1_296_700_000 + @as(u32, @intCast(h)) * 25,
            &.{m1_parsed.transactions},
        );
        const bp = try block.Parsed.parse(b, .regtest);
        cat.publish(&bp, b);
        try head.chain.advance(&bp.header, bp.header.time);
    }

    const m25_parsed = try block.Parsed.parse(@embedFile(
        "../../testdata/regtest/modern-25.bin",
    ), .regtest);
    const v7_cb = m25_parsed.transactions;
    const v7_sh = @embedFile("../../testdata/v7/v7-vec-0.bin");
    const v7_lg = @embedFile("../../testdata/v7/v7-vec-5.bin");
    const b25 = try build_nu5_plus_block(
        &tmp_blk,
        cat.tip(),
        c.zero,
        head.chain.samples[0].time + 25,
        &.{ v7_cb, v7_sh, v7_lg },
    );
    const b25_p = try block.Parsed.parse(b25, .regtest);
    cat.publish(&b25_p, b25);
    try head.chain.advance(&b25_p.header, b25_p.header.time);

    const view0 = try v7.decode(v7_sh);
    const view5 = try v7.decode(v7_lg);
    const want_fee: u64 = @intCast(-view0.deltas.fee - view5.deltas.fee);

    const s25 = try ctrl.compute_block_stats(work, &cat, &head, null, .{ .height = 25 });
    try testing.expect(s25.fees_available);
    try testing.expectEqual(@as(u32, 3), s25.v7_txs);
    try testing.expectEqual(want_fee, s25.totalfee);
    try testing.expectEqual(@as(u64, 208_333_333), s25.subsidy);
    try testing.expect(s25.sapling_spends > 0);
    try testing.expect(s25.orchard_actions > 0);
    try testing.expect(s25.ironwood_actions > 0);

    // Part B: Real Mainnet NU7 transaction from fixtures/nu7.zref (loaded at runtime).
    const zref = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(zref);
    var reader = try reference.Reader.init(zref);
    var rec: reference.Record = undefined;
    for (reference.first..reference.activation + 1) |_| rec = try reader.next();

    var shielded_only_tx: ?[]const u8 = null;
    var expected_sh_fee: u64 = 0;
    const remaining: u32 = reference.last - reference.activation;
    for (0..remaining) |_| {
        const next_rec = try reader.next();
        const mp = try block.Parsed.parse(next_rec.bytes, .mainnet);
        var tr = try c.Reader.init(mp.transactions);
        for (0..mp.count) |ti| {
            const decoded = try tx.Tx.read(&tr);
            if (ti == 0 or decoded.version < 5) continue;
            if (decoded.branch != rules.Epoch.nu7.branch()) continue;
            if (decoded.input_count != 0) continue;
            if (decoded.expiry != 0 and decoded.expiry < 2) continue;
            shielded_only_tx = decoded.raw;
            expected_sh_fee = try ledger.fee(0, &decoded);
            break;
        }
        if (shielded_only_tx != null) break;
    }
    try testing.expect(shielded_only_tx != null);

    // Place the real Mainnet NU7 shielded-only tx into a Modern Regtest NU7 block at height 1.
    var cat2 = try catalog.Catalog.init(.regtest, &entries, bodies);
    var idx2 = imem.init(cat2.tip());
    var head2 = try ledger.State.init_profile(.regtest, &idx2, true);
    const b1_sh = try build_nu5_plus_block(
        &tmp_blk,
        cat2.tip(),
        c.zero,
        head2.chain.samples[0].time + 25,
        &.{ m1_parsed.transactions, shielded_only_tx.? },
    );
    const b1_sh_p = try block.Parsed.parse(b1_sh, .regtest);
    cat2.publish(&b1_sh_p, b1_sh);
    try head2.chain.advance(&b1_sh_p.header, b1_sh_p.header.time);

    // Purely shielded real NU7 tx resolves exact fee even with lookup = null!
    const sh_stats = try ctrl.compute_block_stats(work, &cat2, &head2, null, .{ .height = 1 });
    try testing.expect(sh_stats.fees_available);
    try testing.expectEqual(@as(u32, 2), sh_stats.txs);
    try testing.expectEqual(@as(u32, 0), sh_stats.ins);
    try testing.expectEqual(expected_sh_fee, sh_stats.totalfee);
}

test "getchaintxstats matches Mainnet main-0..10 both with lookup and bounded catalog fallback" {
    var entries: [16]catalog.Entry = undefined;
    var bodies: [65_536]u8 = undefined;
    var cat = try catalog.Catalog.init(.mainnet, &entries, &bodies);
    const lkp_mem = try testing.allocator.create(SmallLookupMem);
    defer testing.allocator.destroy(lkp_mem);

    // Genesis only: txcount = 1, window_block_count = 0, no window_tx_count/interval/txrate.
    var out_buf: [2048]u8 = undefined;
    const gen_json = try ctrl.encode_chain_tx_stats(&cat, null, .{}, &out_buf);
    var gp = try parse_validated_object(gen_json);
    defer gp.deinit();
    try testing.expectEqual(@as(i64, 1), gp.obj().get("txcount").?.integer);
    try testing.expectEqual(@as(i64, 0), gp.obj().get("window_block_count").?.integer);
    try testing.expect(gp.obj().get("window_tx_count") == null);
    try testing.expect(gp.obj().get("txrate") == null);

    // Load contiguous real Mainnet blocks 1..10.
    const main_blocks = [_][]const u8{
        @embedFile("../../testdata/mainnet/main-1.bin"),
        @embedFile("../../testdata/mainnet/main-2.bin"),
        @embedFile("../../testdata/mainnet/main-3.bin"),
        @embedFile("../../testdata/mainnet/main-4.bin"),
        @embedFile("../../testdata/mainnet/main-5.bin"),
        @embedFile("../../testdata/mainnet/main-6.bin"),
        @embedFile("../../testdata/mainnet/main-7.bin"),
        @embedFile("../../testdata/mainnet/main-8.bin"),
        @embedFile("../../testdata/mainnet/main-9.bin"),
        @embedFile("../../testdata/mainnet/main-10.bin"),
    };
    for (main_blocks) |raw| {
        const p = try block.Parsed.parse(raw, .mainnet);
        cat.publish(&p, raw);
    }

    var lookup = lkp_mem.init(0x99);
    try lookup.rebuild_from_catalog(&cat);

    // Full window (0..10): O(1) lookup path and fallback catalog path match byte-for-byte!
    const with_lkp = try ctrl.encode_chain_tx_stats(&cat, &lookup, .{}, &out_buf);
    var buf2: [2048]u8 = undefined;
    const no_lkp = try ctrl.encode_chain_tx_stats(&cat, null, .{}, &buf2);
    try testing.expectEqualStrings(with_lkp, no_lkp);

    var p10 = try parse_validated_object(with_lkp);
    defer p10.deinit();
    const o10 = p10.obj();
    try testing.expectEqual(@as(i64, 11), o10.get("txcount").?.integer);
    try testing.expectEqual(@as(i64, 10), o10.get("window_final_block_height").?.integer);
    try testing.expectEqual(@as(i64, 10), o10.get("window_block_count").?.integer);
    try testing.expectEqual(@as(i64, 10), o10.get("window_tx_count").?.integer);
    const interval = o10.get("window_interval").?.integer;
    try testing.expect(interval > 0);
    const expected_rate = 10.0 / @as(f64, @floatFromInt(interval));
    try testing.expectApproxEqRel(expected_rate, o10.get("txrate").?.float, 1e-12);

    // Sub-window (4 blocks ending at height 8) parsed from JSON params.
    var pbuf: [128]u8 = undefined;
    const h8_hex = c.display(cat.entries[8].hash);
    const pjson = try std.fmt.bufPrint(&pbuf, "[4,\"{s}\"]", .{h8_hex});
    const sub_params = try ctrl.parse_chaintxstats_params(pjson);
    const sub = try ctrl.compute_chain_tx_stats(&cat, &lookup, sub_params);
    try testing.expectEqual(@as(u32, 8), sub.window_final_block_height);
    try testing.expectEqual(@as(u32, 4), sub.window_block_count);
    try testing.expectEqual(@as(u64, 9), sub.txcount);
    try testing.expectEqual(@as(u64, 4), sub.window_tx_count.?);

    // Invalid windows fail closed.
    try testing.expectError(
        error.InvalidWindow,
        ctrl.compute_chain_tx_stats(&cat, &lookup, .{ .nblocks = 0 }),
    );
    try testing.expectError(
        error.InvalidWindow,
        ctrl.compute_chain_tx_stats(&cat, &lookup, .{ .nblocks = 11 }),
    );
    try testing.expectError(
        error.BlockNotFound,
        ctrl.compute_chain_tx_stats(&cat, &lookup, .{ .block_hash = @splat(0x77) }),
    );
}

test "getmempoolinfo and getnetworkinfo report real pool usage, peer counts, and policy fees" {
    const chain = try headers.Chain.init(.regtest);
    var imem: TinyIdxMem = undefined;
    var index = imem.init(chain.tip);
    const head = try ledger.State.init_profile(.regtest, &index, true);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    var pool = pool_mem.init();

    var out_buf: [2048]u8 = undefined;
    const mp_empty = try ctrl.encode_mempool_info(&head, &pool, &out_buf);
    var pe = try parse_validated_object(mp_empty);
    defer pe.deinit();
    try testing.expect(pe.obj().get("loaded").?.bool);
    try testing.expectEqual(@as(i64, 0), pe.obj().get("size").?.integer);
    try testing.expectEqual(@as(i64, 0), pe.obj().get("bytes").?.integer);
    try testing.expectEqual(@as(i64, 0), pe.obj().get("usage").?.integer);
    try testing.expectEqual(@as(i64, 100), pe.obj().get("mempoolminfee_zat").?.integer);

    // Insert 2 dependent transactions into mempool and verify exact live_bytes and usage > bytes.
    var tx_a_buf: [256]u8 = undefined;
    const tx_a = try build_v4_spend(&tx_a_buf, @splat(0xaa), 0, 90_000);
    const id_a = try pool.insert_bytes(tx_a, .{ .fee = 10_000 }, 1);
    var tx_b_buf: [256]u8 = undefined;
    const tx_b = try build_v4_spend(&tx_b_buf, id_a.txid, 0, 75_000);
    _ = try pool.insert_bytes(tx_b, .{ .fee = 15_000 }, 1);

    const mp_full = try ctrl.encode_mempool_info(&head, &pool, &out_buf);
    var pf = try parse_validated_object(mp_full);
    defer pf.deinit();
    try testing.expectEqual(@as(i64, 2), pf.obj().get("size").?.integer);
    const want_bytes: i64 = @intCast(tx_a.len + tx_b.len);
    try testing.expectEqual(want_bytes, pf.obj().get("bytes").?.integer);
    try testing.expect(pf.obj().get("usage").?.integer > pf.obj().get("bytes").?.integer);

    // getnetworkinfo with mixed inbound/outbound peers.
    const peers = [_]rpc.PeerInfo{
        .{ .addr = "127.0.0.1:18233", .inbound = true, .version = 170_200 },
        .{ .addr = "127.0.0.1:18234", .inbound = false, .version = 170_200 },
        .{ .addr = "127.0.0.1:18235", .inbound = true, .version = 170_200 },
    };
    const net_raw = try ctrl.encode_network_info(&head, &peers, .{}, &out_buf);
    var pn = try parse_validated_object(net_raw);
    defer pn.deinit();
    const no = pn.obj();
    try testing.expectEqual(@as(i64, 10_000), no.get("version").?.integer);
    try testing.expectEqualStrings("/ziggura:0.1.0/", no.get("subversion").?.string);
    try testing.expectEqual(@as(i64, 170_210), no.get("protocolversion").?.integer);
    try testing.expectEqualStrings("0000000000000001", no.get("localservices").?.string);
    try testing.expectEqual(@as(i64, 3), no.get("connections").?.integer);
    try testing.expectEqual(@as(i64, 2), no.get("connections_in").?.integer);
    try testing.expectEqual(@as(i64, 1), no.get("connections_out").?.integer);
    try testing.expect(!no.get("localrelay").?.bool);
    try testing.expectEqual(@as(usize, 0), no.get("localaddresses").?.array.items.len);
    try testing.expectEqual(@as(usize, 0), no.get("networks").?.array.items.len);
}

test "negative parameter parsing, corrupt state, and RPC error mapping fail closed" {
    try testing.expectError(error.InvalidParams, ctrl.parse_blockstats_params(null));
    try testing.expectError(error.InvalidParams, ctrl.parse_blockstats_params("[]"));
    try testing.expectError(error.InvalidParams, ctrl.parse_blockstats_params("{}"));
    try testing.expectError(
        error.InvalidStatName,
        ctrl.parse_blockstats_params("[0,[\"not_a_real_stat\"]]"),
    );
    try testing.expectError(error.InvalidParams, ctrl.parse_chaintxstats_params("[\"bad\"]"));
    try testing.expectError(error.InvalidWindow, ctrl.parse_chaintxstats_params("[0]"));
    try testing.expectError(error.InvalidWindow, ctrl.parse_chaintxstats_params("[-5]"));

    const chain = try headers.Chain.init(.mainnet);
    var imem: TinyIdxMem = undefined;
    var index = imem.init(chain.tip);
    var bad_head = try ledger.State.init(.mainnet, &index);
    bad_head.modern = true; // modern=true on mainnet is invalid!
    try testing.expectError(error.InvalidProfile, ctrl.difficulty_value(&bad_head));

    try testing.expectEqual(@as(i32, -8), ctrl.to_rpc_error(error.InvalidStatName).code);
    try testing.expectEqual(@as(i32, -5), ctrl.to_rpc_error(error.BlockNotFound).code);
    try testing.expectEqual(@as(i32, -1), ctrl.to_rpc_error(error.FeeDataUnavailable).code);
    try testing.expectEqual(@as(i32, -20), ctrl.to_rpc_error(error.IndexOutOfSync).code);
    try testing.expectEqual(@as(i32, -32602), ctrl.to_rpc_error(error.InvalidParams).code);
}

fn expect_no_fee_fields(obj: std.json.ObjectMap) !void {
    assert(obj.count() > 0);
    assert(obj.get("fees_available") != null);
    try testing.expect(!obj.get("fees_available").?.bool);
    const fee_keys = [_][]const u8{
        "totalfee",
        "avgfee",
        "minfee",
        "maxfee",
        "avgfeerate",
        "minfeerate",
        "maxfeerate",
        "feerate_percentiles",
    };
    for (fee_keys) |k| try testing.expect(obj.get(k) == null);
}

fn first_txid_of(parsed: *const block.Parsed) !c.Hash {
    assert(parsed.count >= 1);
    assert(parsed.transactions.len >= 10);
    var r = try c.Reader.init(parsed.transactions);
    const cb = try tx.Tx.read(&r);
    return @import("../../chain/root.zig").digest.ids(&cb).txid;
}

test "getblockstats with windowed tx_lookup bank handles old heights, fees, and stale index" {
    const work = try testing.allocator.create(ctrl.Workspace);
    defer testing.allocator.destroy(work);
    work.init();
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const lkp_mem = try testing.allocator.create(SmallLookupMem);
    defer testing.allocator.destroy(lkp_mem);

    var entries: [16]catalog.Entry = undefined;
    var bodies: [65_536]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &entries, &bodies);
    var imem: TinyIdxMem = undefined;
    var index = imem.init(cat.tip());
    var head = try ledger.State.init(.regtest, &index);
    const now: u64 = std.math.maxInt(u32);
    var b_buf: [4096]u8 = undefined;
    var tx_buf1: [256]u8 = undefined;
    var tx_buf2: [256]u8 = undefined;

    // Height 1: coinbase-only (cb1 = 625_000_000 zat).
    const b1_raw = try regtest.candidate(&head, .{ .nonce = 1, .tag = 1 }, &b_buf);
    const b1 = try block.Parsed.parse(b1_raw, .regtest);
    try head.chain.advance(&b1.header, now);
    cat.publish(&b1, b1_raw);
    const cb1_id = try first_txid_of(&b1);

    // Height 2: tx_a spends cb1:0 (fee 10_000); also produces cb2 = 625_000_000 zat.
    var pool = pool_mem.init();
    const tx_a_raw = try build_v4_spend(&tx_buf1, cb1_id, 0, 624_990_000);
    const tx_a_ids = try pool.insert_bytes(tx_a_raw, .{ .fee = 10_000, .added_height = 1 }, 2);
    const b2_raw = try regtest.template(&head, .{ .nonce = 2, .tag = 2 }, &pool, rwork, &b_buf);
    const b2 = try block.Parsed.parse(b2_raw, .regtest);
    try head.chain.advance(&b2.header, now);
    cat.publish(&b2, b2_raw);
    const cb2_id = try first_txid_of(&b2);

    // Height 3: tx_b spends tx_a:0 (from height 2, outside window [3..=5], fee 20_000).
    pool = pool_mem.init();
    const tx_b_raw = try build_v4_spend(&tx_buf1, tx_a_ids.txid, 0, 624_970_000);
    const tx_b_ids = try pool.insert_bytes(tx_b_raw, .{ .fee = 20_000, .added_height = 2 }, 3);
    const b3_raw = try regtest.template(&head, .{ .nonce = 3, .tag = 3 }, &pool, rwork, &b_buf);
    const b3 = try block.Parsed.parse(b3_raw, .regtest);
    try head.chain.advance(&b3.header, now);
    cat.publish(&b3, b3_raw);

    // Height 4: tx_c spends tx_b:0 (from height 3, INSIDE window [3..=5], fee 30_000).
    pool = pool_mem.init();
    const tx_c_raw = try build_v4_spend(&tx_buf1, tx_b_ids.txid, 0, 624_940_000);
    const tx_c_ids = try pool.insert_bytes(tx_c_raw, .{ .fee = 30_000, .added_height = 3 }, 4);
    const b4_raw = try regtest.template(&head, .{ .nonce = 4, .tag = 4 }, &pool, rwork, &b_buf);
    const b4 = try block.Parsed.parse(b4_raw, .regtest);
    try head.chain.advance(&b4.header, now);
    cat.publish(&b4, b4_raw);

    // Height 5: mixed block — tx_d spends tx_c:0 (in window, fee 5_000) AND tx_e spends cb2:0
    // (height 2, outside window [3..=5]). Must never emit phony partial totalfee=5_000.
    pool = pool_mem.init();
    const tx_d_raw = try build_v4_spend(&tx_buf1, tx_c_ids.txid, 0, 624_935_000);
    _ = try pool.insert_bytes(tx_d_raw, .{ .fee = 5_000, .added_height = 4 }, 5);
    const tx_e_raw = try build_v4_spend(&tx_buf2, cb2_id, 0, 624_995_000);
    _ = try pool.insert_bytes(tx_e_raw, .{ .fee = 5_000, .added_height = 4 }, 5);
    const b5_raw = try regtest.template(&head, .{ .nonce = 5, .tag = 5 }, &pool, rwork, &b_buf);
    const b5 = try block.Parsed.parse(b5_raw, .regtest);
    try head.chain.advance(&b5.header, now);
    cat.publish(&b5, b5_raw);

    // Rolling/windowed bank covering only [3..=5] (simulates QueryIndex.newest_bank()).
    var win_lkp = lkp_mem.init(0x55);
    try win_lkp.rebuild_from_source(try tx_lookup.catalog_source_range(&cat, 3, 5));
    try testing.expect(!win_lkp.is_complete());
    try testing.expectEqual(@as(u32, 3), win_lkp.base_height);

    var out_buf: [4096]u8 = undefined;
    const fee_only = try ctrl.parse_blockstats_params("[2,[\"totalfee\"]]");

    // 1) Old coinbase-only block (height 1 < base_height): self-contained, exact zero fees.
    const s1 = try ctrl.compute_block_stats(work, &cat, &head, &win_lkp, .{ .height = 1 });
    try testing.expect(s1.fees_available);
    try testing.expectEqual(@as(u64, 0), s1.totalfee);

    // 2) Old legacy-spend block (height 2 < base_height): no phony fees, filter fails closed.
    const j2 = try ctrl.encode_block_stats(
        work,
        &cat,
        &head,
        &win_lkp,
        .{ .target = .{ .height = 2 } },
        &out_buf,
    );
    var p2 = try parse_validated_object(j2);
    defer p2.deinit();
    try expect_no_fee_fields(p2.obj());
    try testing.expectEqual(@as(i64, 2), p2.obj().get("txs").?.integer);
    try testing.expectError(
        error.FeeDataUnavailable,
        ctrl.encode_block_stats(work, &cat, &head, &win_lkp, fee_only, &out_buf),
    );

    // 3) Height 3 (in window, prevout at height 2 < base_height): fees unavailable, no phony 0.
    const j3 = try ctrl.encode_block_stats(
        work,
        &cat,
        &head,
        &win_lkp,
        .{ .target = .{ .height = 3 } },
        &out_buf,
    );
    var p3 = try parse_validated_object(j3);
    defer p3.deinit();
    try expect_no_fee_fields(p3.obj());
    try testing.expectError(
        error.FeeDataUnavailable,
        ctrl.encode_block_stats(
            work,
            &cat,
            &head,
            &win_lkp,
            try ctrl.parse_blockstats_params("[3,[\"avgfee\"]]"),
            &out_buf,
        ),
    );

    // 4) Height 4 (in window, prevout at height 3 >= base_height): exact fee resolved!
    const s4 = try ctrl.compute_block_stats(work, &cat, &head, &win_lkp, .{ .height = 4 });
    try testing.expect(s4.fees_available);
    try testing.expectEqual(@as(u64, 30_000), s4.totalfee);
    try testing.expectEqual(@as(u64, 30_000), s4.minfee);
    try testing.expectEqual(@as(u64, 30_000), s4.maxfee);

    // 5) Height 5 (mixed in-window + out-of-window inputs): wipes partial fee, fails closed!
    const j5 = try ctrl.encode_block_stats(
        work,
        &cat,
        &head,
        &win_lkp,
        .{ .target = .{ .height = 5 } },
        &out_buf,
    );
    var p5 = try parse_validated_object(j5);
    defer p5.deinit();
    try expect_no_fee_fields(p5.obj());
    try testing.expectError(
        error.FeeDataUnavailable,
        ctrl.encode_block_stats(
            work,
            &cat,
            &head,
            &win_lkp,
            try ctrl.parse_blockstats_params("[5,[\"totalfee\"]]"),
            &out_buf,
        ),
    );

    // 6) Empty bank behaves cleanly without phony fees.
    const empty_lkp = lkp_mem.init(0x55);
    const s4_empty = try ctrl.compute_block_stats(work, &cat, &head, &empty_lkp, .{ .height = 4 });
    try testing.expect(!s4_empty.fees_available);

    // 7) Stale / forked / ahead bank fails closed with error.IndexOutOfSync.
    try win_lkp.rebuild_from_source(try tx_lookup.catalog_source_range(&cat, 3, 5));
    win_lkp.blocks[0].block_hash[0] ^= 0xff;
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_block_stats(work, &cat, &head, &win_lkp, .{ .height = 4 }),
    );
    win_lkp.blocks[0].block_hash[0] ^= 0xff;
    win_lkp.blocks[1].block_hash[0] ^= 0xff;
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_block_stats(work, &cat, &head, &win_lkp, .{ .height = 4 }),
    );
    win_lkp.blocks[1].block_hash[0] ^= 0xff;
    win_lkp.base_height = 4; // tip_height = 6 > cat.height = 5
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_block_stats(work, &cat, &head, &win_lkp, .{ .height = 4 }),
    );
}

test "getchaintxstats with windowed tx_lookup bank rejects stale and high out-of-window heights" {
    var entries: [16]catalog.Entry = undefined;
    var bodies: [65_536]u8 = undefined;
    var cat = try catalog.Catalog.init(.mainnet, &entries, &bodies);
    const lkp_mem = try testing.allocator.create(SmallLookupMem);
    defer testing.allocator.destroy(lkp_mem);

    const main_blocks = [_][]const u8{
        @embedFile("../../testdata/mainnet/main-1.bin"),
        @embedFile("../../testdata/mainnet/main-2.bin"),
        @embedFile("../../testdata/mainnet/main-3.bin"),
        @embedFile("../../testdata/mainnet/main-4.bin"),
        @embedFile("../../testdata/mainnet/main-5.bin"),
        @embedFile("../../testdata/mainnet/main-6.bin"),
        @embedFile("../../testdata/mainnet/main-7.bin"),
        @embedFile("../../testdata/mainnet/main-8.bin"),
        @embedFile("../../testdata/mainnet/main-9.bin"),
        @embedFile("../../testdata/mainnet/main-10.bin"),
    };
    for (main_blocks) |raw| {
        const p = try block.Parsed.parse(raw, .mainnet);
        cat.publish(&p, raw);
    }

    var full_lkp = lkp_mem.init(0x99);
    try full_lkp.rebuild_from_catalog(&cat);
    var out_full: [2048]u8 = undefined;
    const json_full = try ctrl.encode_chain_tx_stats(&cat, &full_lkp, .{}, &out_full);

    // Rolling/windowed bank covering only [5..=10] (base_height > 0, !is_complete()).
    var win_lkp = lkp_mem.init(0x99);
    try win_lkp.rebuild_from_source(try tx_lookup.catalog_source_range(&cat, 5, 10));
    try testing.expect(!win_lkp.is_complete());
    try testing.expectEqual(@as(u32, 5), win_lkp.base_height);

    // Within max_txstats_window: exact full-chain txcount (11), never phony bank-relative (6).
    var out_win: [2048]u8 = undefined;
    const json_win = try ctrl.encode_chain_tx_stats(&cat, &win_lkp, .{}, &out_win);
    try testing.expectEqualStrings(json_full, json_win);

    // Historical height 4 (< base_height) within bounded scan cap yields real exact counts.
    const old_stats = try ctrl.compute_chain_tx_stats(
        &cat,
        &win_lkp,
        .{ .nblocks = 2, .block_hash = cat.entries[4].hash },
    );
    try testing.expectEqual(@as(u64, 5), old_stats.txcount);
    try testing.expectEqual(@as(u64, 2), old_stats.window_tx_count.?);

    // Stale/forked windowed bank fails closed with error.IndexOutOfSync.
    win_lkp.blocks[0].block_hash[0] ^= 0xff;
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_chain_tx_stats(&cat, &win_lkp, .{}),
    );

    // Corrupted middle hash in a complete index fails closed instead of falling through.
    try full_lkp.rebuild_from_catalog(&cat);
    full_lkp.blocks[5].block_hash[0] ^= 0xff;
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_chain_tx_stats(
            &cat,
            &full_lkp,
            .{ .nblocks = 3, .block_hash = cat.entries[8].hash },
        ),
    );

    // High chain (final_height > max_txstats_window) with windowed bank (base_height > 0):
    // must fail closed with error.IndexOutOfSync rather than scanning or faking txcount.
    const hi_height: u32 = ctrl.max_txstats_window + 1;
    const hi_entries = try testing.allocator.alloc(catalog.Entry, hi_height + 1);
    defer testing.allocator.free(hi_entries);
    var hi_bodies: [8192]u8 = undefined;
    var hi_cat = try catalog.Catalog.init(.mainnet, hi_entries, &hi_bodies);
    const m1 = @embedFile("../../testdata/mainnet/main-1.bin");
    const m1_p = try block.Parsed.parse(m1, .mainnet);
    const start_off: u64 = hi_cat.used;
    @memcpy(hi_bodies[@intCast(start_off)..][0..m1.len], m1);
    hi_cat.used += m1.len;
    hi_cat.entries[hi_height] = .{
        .hash = m1_p.header.hash,
        .start = start_off,
        .len = @intCast(m1.len),
        .header_len = @intCast(m1_p.header.raw.len),
    };
    hi_cat.height = hi_height;

    var hi_lkp = lkp_mem.init(0x77);
    try hi_lkp.append_block(hi_height, &m1_p, m1);
    try testing.expect(!hi_lkp.is_complete());
    try testing.expectEqual(hi_height, hi_lkp.base_height);
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_chain_tx_stats(&hi_cat, &hi_lkp, .{ .nblocks = 1 }),
    );
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_chain_tx_stats(&hi_cat, null, .{ .nblocks = 1 }),
    );
    try testing.expectError(
        error.WindowTooLarge,
        ctrl.compute_chain_tx_stats(&hi_cat, &hi_lkp, .{ .nblocks = hi_height }),
    );
}

const TinyWinMem = tx_window.Memory(.{
    .per_bank = .{
        .blocks = 3,
        .entries = 32,
        .slots = 64,
    },
});

test "two-bank tx_window.Window getblockstats and getchaintxstats across bank rotations" {
    const work = try testing.allocator.create(ctrl.Workspace);
    defer testing.allocator.destroy(work);
    work.init();
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const win_mem = try testing.allocator.create(TinyWinMem);
    defer testing.allocator.destroy(win_mem);

    var entries: [16]catalog.Entry = undefined;
    var bodies: [65_536]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &entries, &bodies);
    var imem: TinyIdxMem = undefined;
    var index = imem.init(cat.tip());
    var head = try ledger.State.init(.regtest, &index);
    const now: u64 = std.math.maxInt(u32);
    var b_buf: [4096]u8 = undefined;
    var tx_buf: [256]u8 = undefined;
    var win = win_mem.init(0x31);
    _ = try win.append_from_catalog(&cat, 0);

    // Heights 1..5: chain of spends across bank boundary (older=[0..2], newer=[3..5]).
    // h=1: cb1; h=2: cb2; h=3: coinbase only; h=4: tx_a spends cb2:0 (fee 12_000, in older!);
    // h=5: cb5.
    var cb_ids: [8]c.Hash = @splat(c.zero);
    for (1..6) |h_usize| {
        const h: u32 = @intCast(h_usize);
        var pool = pool_mem.init();
        if (h == 4) {
            const raw_tx = try build_v4_spend(&tx_buf, cb_ids[2], 0, 624_988_000);
            _ = try pool.insert_bytes(raw_tx, .{ .fee = 12_000, .added_height = 3 }, 4);
        }
        const b_raw = try regtest.template(
            &head,
            .{ .nonce = h, .tag = h },
            &pool,
            rwork,
            &b_buf,
        );
        const bp = try block.Parsed.parse(b_raw, .regtest);
        try head.chain.advance(&bp.header, now);
        cat.publish(&bp, b_raw);
        cb_ids[h] = try first_txid_of(&bp);
        _ = try win.append_from_catalog(&cat, h);
    }
    try testing.expect(win.is_complete());
    try testing.expectEqual(@as(u32, 0), win.older().base_height);
    try testing.expectEqual(@as(u32, 3), win.older().block_count);
    try testing.expectEqual(@as(u32, 3), win.newer().base_height);
    try testing.expectEqual(@as(u32, 3), win.newer().block_count);

    // Cross-bank fee resolution: block 4 in `newer` spends cb2:0 in `older`!
    // Single newest_bank() misses height 2, whereas two-bank Window resolves exact fee 12_000.
    const s4_single = try ctrl.compute_block_stats(
        work,
        &cat,
        &head,
        win.newer(),
        .{ .height = 4 },
    );
    try testing.expect(!s4_single.fees_available);
    const s4_win = try ctrl.compute_block_stats_window(
        work,
        &cat,
        &head,
        &win,
        .{ .height = 4 },
    );
    try testing.expect(s4_win.fees_available);
    try testing.expectEqual(@as(u64, 12_000), s4_win.totalfee);

    // O(1) cross-bank getchaintxstats (start=1 in older, final=5 in newer) matches catalog scan.
    var j_win: [2048]u8 = undefined;
    var j_cat: [2048]u8 = undefined;
    const p_cross: ctrl.GetChainTxStatsParams = .{ .nblocks = 4 };
    const out_win = try ctrl.encode_chain_tx_stats_window(&cat, &win, p_cross, &j_win);
    const out_cat = try ctrl.encode_chain_tx_stats_window(&cat, null, p_cross, &j_cat);
    try testing.expectEqualStrings(out_cat, out_win);
    var parsed_c = try parse_validated_object(out_win);
    defer parsed_c.deinit();
    try testing.expectEqual(@as(i64, 7), parsed_c.obj().get("txcount").?.integer);
    try testing.expectEqual(@as(i64, 5), parsed_c.obj().get("window_tx_count").?.integer);

    // Tampered hash inside `older` bank fails closed with error.IndexOutOfSync.
    win.banks[win.newer_side ^ 1].blocks[1].block_hash[0] ^= 0xff;
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_chain_tx_stats_window(&cat, &win, p_cross),
    );
    win.banks[win.newer_side ^ 1].blocks[1].block_hash[0] ^= 0xff;

    // Rotate past genesis: heights 6 & 7 evict [0..2], leaving older=[3..5], newer=[6..7].
    // h=6 spends evicted cb1:0 (height 1 < base_height 3) -> fees_available = false.
    // h=7 spends cb4:0 (height 4 in older [3..5]) -> fees_available = true, exact fee 19_000!
    {
        var pool6 = pool_mem.init();
        const tx6 = try build_v4_spend(&tx_buf, cb_ids[1], 0, 624_985_000);
        _ = try pool6.insert_bytes(tx6, .{ .fee = 15_000, .added_height = 5 }, 6);
        const b6_raw = try regtest.template(
            &head,
            .{ .nonce = 6, .tag = 6 },
            &pool6,
            rwork,
            &b_buf,
        );
        const b6 = try block.Parsed.parse(b6_raw, .regtest);
        try head.chain.advance(&b6.header, now);
        cat.publish(&b6, b6_raw);
        _ = try win.append_from_catalog(&cat, 6);

        // cb4 collected subsidy (625_000_000) + block 4 fee (12_000) = 625_012_000 zat.
        // Spending cb4:0 -> 624_981_000 pays an exact fee of 31_000 zat.
        var pool7 = pool_mem.init();
        const tx7 = try build_v4_spend(&tx_buf, cb_ids[4], 0, 624_981_000);
        _ = try pool7.insert_bytes(tx7, .{ .fee = 31_000, .added_height = 6 }, 7);
        const b7_raw = try regtest.template(
            &head,
            .{ .nonce = 7, .tag = 7 },
            &pool7,
            rwork,
            &b_buf,
        );
        const b7 = try block.Parsed.parse(b7_raw, .regtest);
        try head.chain.advance(&b7.header, now);
        cat.publish(&b7, b7_raw);
        _ = try win.append_from_catalog(&cat, 7);
    }
    try testing.expect(!win.is_complete());
    try testing.expectEqual(@as(u32, 3), win.base_height());

    var out_buf: [4096]u8 = undefined;
    const j6 = try ctrl.encode_block_stats_window(
        work,
        &cat,
        &head,
        &win,
        .{ .target = .{ .height = 6 } },
        &out_buf,
    );
    var p6 = try parse_validated_object(j6);
    defer p6.deinit();
    try expect_no_fee_fields(p6.obj());
    try testing.expectError(
        error.FeeDataUnavailable,
        ctrl.encode_block_stats_window(
            work,
            &cat,
            &head,
            &win,
            .{ .target = .{ .height = 6 }, .filter_mask = ctrl.StatField.totalfee.bit() },
            &out_buf,
        ),
    );

    const s7 = try ctrl.compute_block_stats_window(work, &cat, &head, &win, .{ .height = 7 });
    try testing.expect(s7.fees_available);
    try testing.expectEqual(@as(u64, 31_000), s7.totalfee);

    // Partial two-bank window getchaintxstats computes exact full-chain txcount (11), not phony.
    const ct7 = try ctrl.compute_chain_tx_stats_window(&cat, &win, .{ .nblocks = 4 });
    try testing.expectEqual(@as(u64, 11), ct7.txcount);
    try testing.expectEqual(@as(u64, 7), ct7.window_tx_count.?);

    // Full-catalog tx_archive.Archive resolves evicted height-1 prevout in block 6 AND matches
    // full tx_lookup.Index and two-bank Window byte-for-byte on block 7 and getchaintxstats!
    const arch_limits: tx_archive.Limits = .{ .buckets = 64, .entries = 256, .blocks = 32 };
    const arch_bytes = try testing.allocator.alloc(u8, try tx_archive.needed_bytes(arch_limits));
    defer testing.allocator.free(arch_bytes);
    var arch = try tx_archive.Archive.init(try tx_archive.bind(arch_bytes, arch_limits), 0x7a);
    try arch.rebuild_from_catalog(&cat);

    const lkp_mem = try testing.allocator.create(SmallLookupMem);
    defer testing.allocator.destroy(lkp_mem);
    var full_lkp = lkp_mem.init(0x55);
    try full_lkp.rebuild_from_catalog(&cat);

    // Block 6 spends cb1:0 (height 1, evicted from Window) -> Archive resolves exact 15_000!
    var j6_arch_buf: [4096]u8 = undefined;
    var j6_full_buf: [4096]u8 = undefined;
    const j6_arch = try ctrl.encode_block_stats_archive(
        work,
        &cat,
        &head,
        &arch,
        .{ .target = .{ .height = 6 } },
        &j6_arch_buf,
    );
    const j6_full = try ctrl.encode_block_stats(
        work,
        &cat,
        &head,
        &full_lkp,
        .{ .target = .{ .height = 6 } },
        &j6_full_buf,
    );
    try testing.expectEqualStrings(j6_full, j6_arch);
    const s6_arch = try ctrl.compute_block_stats_archive(
        work,
        &cat,
        &head,
        &arch,
        .{ .height = 6 },
    );
    try testing.expect(s6_arch.fees_available);
    try testing.expectEqual(@as(u64, 15_000), s6_arch.totalfee);

    // Block 7 matches two-bank Window and full Index byte-for-byte.
    var j7_arch_buf: [4096]u8 = undefined;
    var j7_win_buf: [4096]u8 = undefined;
    const j7_arch = try ctrl.encode_block_stats_archive(
        work,
        &cat,
        &head,
        &arch,
        .{ .target = .{ .height = 7 } },
        &j7_arch_buf,
    );
    const j7_win = try ctrl.encode_block_stats_window(
        work,
        &cat,
        &head,
        &win,
        .{ .target = .{ .height = 7 } },
        &j7_win_buf,
    );
    try testing.expectEqualStrings(j7_win, j7_arch);

    // getchaintxstats_archive matches Window and full Index byte-for-byte.
    var ct_arch_buf: [2048]u8 = undefined;
    var ct_win_buf: [2048]u8 = undefined;
    const ct_arch = try ctrl.encode_chain_tx_stats_archive(
        &cat,
        &arch,
        .{ .nblocks = 4 },
        &ct_arch_buf,
    );
    const ct_win = try ctrl.encode_chain_tx_stats_window(
        &cat,
        &win,
        .{ .nblocks = 4 },
        &ct_win_buf,
    );
    try testing.expectEqualStrings(ct_win, ct_arch);
}

test "tx_archive high-height O(1) getchaintxstats, sync errors, probe cap, and prevout guard" {
    const work = try testing.allocator.create(ctrl.Workspace);
    defer testing.allocator.destroy(work);
    work.init();
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);

    // Part A: High-height (> max_txstats_window = 16_384) O(1) getchaintxstats via Archive.
    const hi_tip: u32 = ctrl.max_txstats_window + 500;
    const hi_entries = try testing.allocator.alloc(catalog.Entry, hi_tip + 1);
    defer testing.allocator.free(hi_entries);
    var hi_bodies: [16_384]u8 = undefined;
    var hi_cat = try catalog.Catalog.init(.mainnet, hi_entries, &hi_bodies);

    const m1 = @embedFile("../../testdata/mainnet/main-1.bin");
    const m3 = @embedFile("../../testdata/mainnet/main-3.bin");
    const m1_p = try block.Parsed.parse(m1, .mainnet);
    const m3_p = try block.Parsed.parse(m3, .mainnet);

    const off1: u64 = hi_cat.used;
    @memcpy(hi_bodies[@intCast(off1)..][0..m1.len], m1);
    hi_cat.used += m1.len;
    const off3: u64 = hi_cat.used;
    @memcpy(hi_bodies[@intCast(off3)..][0..m3.len], m3);
    hi_cat.used += m3.len;

    const start_h: u32 = hi_tip - 100;
    const def_start_h: u32 = hi_tip - ctrl.default_txstats_window;
    hi_cat.entries[def_start_h] = .{
        .hash = m1_p.header.hash,
        .start = off1,
        .len = @intCast(m1.len),
        .header_len = @intCast(m1_p.header.raw.len),
    };
    hi_cat.entries[start_h] = hi_cat.entries[def_start_h];
    hi_cat.entries[hi_tip] = .{
        .hash = m3_p.header.hash,
        .start = off3,
        .len = @intCast(m3.len),
        .header_len = @intCast(m3_p.header.raw.len),
    };
    hi_cat.height = hi_tip;

    // Bind a compact Archive matching hi_cat with exact cumulative counts at sampled heights.
    const hi_limits: tx_archive.Limits = .{
        .buckets = 16,
        .entries = hi_tip + 5_000,
        .blocks = hi_tip + 1,
    };
    const hi_mem = try testing.allocator.alloc(u8, try tx_archive.needed_bytes(hi_limits));
    defer testing.allocator.free(hi_mem);
    var hi_arch = try tx_archive.Archive.init(try tx_archive.bind(hi_mem, hi_limits), 0xab);
    hi_arch.network = .mainnet;
    hi_arch.genesis_hash = hi_cat.entries[0].hash;
    hi_arch.tip_hash_bytes = hi_cat.entries[hi_tip].hash;
    hi_arch.block_count = hi_tip + 1;
    hi_arch.entry_count = hi_tip + 3_000;
    hi_arch.blocks[0] = .{
        .tx_end = 1,
        .hash = hi_cat.entries[0].hash,
    };
    hi_arch.blocks[def_start_h] = .{
        .tx_end = def_start_h + 1_000,
        .hash = hi_cat.entries[def_start_h].hash,
    };
    hi_arch.blocks[start_h] = .{
        .tx_end = start_h + 2_600,
        .hash = hi_cat.entries[start_h].hash,
    };
    hi_arch.blocks[hi_tip] = .{
        .tx_end = hi_arch.entry_count,
        .hash = hi_cat.entries[hi_tip].hash,
    };

    // O(1) getchaintxstats succeeds at tip > 16_384 (explicit nblocks=100 and default nblocks=null)
    // while null lookup still fails closed with IndexOutOfSync.
    var hi_json_buf: [2048]u8 = undefined;
    const hi_json = try ctrl.encode_chain_tx_stats_archive(
        &hi_cat,
        &hi_arch,
        .{ .nblocks = 100 },
        &hi_json_buf,
    );
    var p_hi = try parse_validated_object(hi_json);
    defer p_hi.deinit();
    try testing.expectEqual(@as(i64, hi_tip + 3_000), p_hi.obj().get("txcount").?.integer);
    try testing.expectEqual(@as(i64, 500), p_hi.obj().get("window_tx_count").?.integer);
    try testing.expectEqual(
        @as(i64, hi_tip),
        p_hi.obj().get("window_final_block_height").?.integer,
    );
    const st_tip = try ctrl.compute_chain_tx_stats_archive(&hi_cat, &hi_arch, .{ .nblocks = 100 });
    try testing.expectEqual(@as(u64, hi_tip + 3_000), st_tip.txcount);
    try testing.expectEqual(@as(u64, 500), st_tip.window_tx_count.?);
    try testing.expectEqual(hi_tip, st_tip.window_final_block_height);
    const want_dt: i64 = @as(i64, m3_p.header.time) - @as(i64, m1_p.header.time);
    try testing.expectEqual(want_dt, st_tip.window_interval.?);
    if (want_dt > 0) {
        try testing.expectApproxEqRel(
            500.0 / @as(f64, @floatFromInt(want_dt)),
            st_tip.txrate.?,
            1e-12,
        );
    }
    const st_def = try ctrl.compute_chain_tx_stats_archive(&hi_cat, &hi_arch, .{});
    try testing.expectEqual(ctrl.default_txstats_window, st_def.window_block_count);
    try testing.expectEqual(@as(u64, hi_tip + 3_000), st_def.txcount);
    try testing.expectEqual(
        @as(u64, ctrl.default_txstats_window + 2_000),
        st_def.window_tx_count.?,
    );

    // nblocks > 16_384 still fails closed with error.WindowTooLarge even on full Archive!
    try testing.expectError(
        error.WindowTooLarge,
        ctrl.compute_chain_tx_stats_archive(
            &hi_cat,
            &hi_arch,
            .{ .nblocks = ctrl.max_txstats_window + 1 },
        ),
    );
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_chain_tx_stats(&hi_cat, null, .{ .nblocks = 100 }),
    );

    // Corrupt non-monotonic tx_end -> error.CorruptIndex; tampered hash -> IndexOutOfSync.
    const saved_start = hi_arch.blocks[start_h];
    hi_arch.blocks[start_h].tx_end = hi_arch.entry_count;
    hi_arch.blocks[hi_tip].tx_end = hi_arch.entry_count - 1;
    try testing.expectError(
        error.CorruptIndex,
        ctrl.compute_chain_tx_stats_archive(&hi_cat, &hi_arch, .{ .nblocks = 100 }),
    );
    hi_arch.blocks[hi_tip].tx_end = hi_arch.entry_count;
    hi_arch.blocks[start_h] = saved_start;
    hi_arch.blocks[start_h].hash[0] ^= 0xff;
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_chain_tx_stats_archive(&hi_cat, &hi_arch, .{ .nblocks = 100 }),
    );
    hi_arch.blocks[start_h] = saved_start;

    // Part B: Empty, behind, wrong-network, forked, probe-limited, and future-prevout guards.
    var reg_entries: [8]catalog.Entry = undefined;
    var reg_bodies: [32_768]u8 = undefined;
    var rcat = try catalog.Catalog.init(.regtest, &reg_entries, &reg_bodies);
    var imem: TinyIdxMem = undefined;
    var ridx = imem.init(rcat.tip());
    var rhead = try ledger.State.init(.regtest, &ridx);
    const now: u64 = std.math.maxInt(u32);
    var b_buf: [4096]u8 = undefined;
    var tx_buf: [256]u8 = undefined;

    // Height 1: coinbase cb1;
    // Height 2: spends tx_future (which only appears at height 3 -> rejected by the
    //           prevout height <= block_height guard, never crediting height 3 to height 2);
    // Height 3: includes tx_future spending cb1:0 (exact fee 10_000).
    const rb1_raw = try regtest.candidate(&rhead, .{ .nonce = 1, .tag = 1 }, &b_buf);
    const rb1 = try block.Parsed.parse(rb1_raw, .regtest);
    try rhead.chain.advance(&rb1.header, now);
    rcat.publish(&rb1, rb1_raw);
    const rcb1 = try first_txid_of(&rb1);

    var future_tx_buf: [256]u8 = undefined;
    const future_tx = try build_v4_spend(&future_tx_buf, rcb1, 0, 624_990_000);
    var fr = try c.Reader.init(future_tx);
    const future_decoded = try tx.Tx.read(&fr);
    const future_txid = @import("../../chain/root.zig").digest.ids(&future_decoded).txid;

    var p2 = pool_mem.init();
    const early_tx = try build_v4_spend(&tx_buf, future_txid, 0, 624_980_000);
    _ = try p2.insert_bytes(early_tx, .{ .fee = 10_000, .added_height = 1 }, 2);
    const rb2_raw = try regtest.template(&rhead, .{ .nonce = 2, .tag = 2 }, &p2, rwork, &b_buf);
    const rb2 = try block.Parsed.parse(rb2_raw, .regtest);
    try rhead.chain.advance(&rb2.header, now);
    rcat.publish(&rb2, rb2_raw);

    var p3 = pool_mem.init();
    _ = try p3.insert_bytes(future_tx, .{ .fee = 10_000, .added_height = 2 }, 3);
    const rb3_raw = try regtest.template(&rhead, .{ .nonce = 3, .tag = 3 }, &p3, rwork, &b_buf);
    const rb3 = try block.Parsed.parse(rb3_raw, .regtest);
    try rhead.chain.advance(&rb3.header, now);
    rcat.publish(&rb3, rb3_raw);

    const r_limits: tx_archive.Limits = .{ .buckets = 4, .entries = 512, .blocks = 16 };
    const r_mem = try testing.allocator.alloc(u8, try tx_archive.needed_bytes(r_limits));
    defer testing.allocator.free(r_mem);
    var rarch = try tx_archive.Archive.init(try tx_archive.bind(r_mem, r_limits), 0x19);

    // 1) Empty Archive fails closed with error.IndexOutOfSync on both RPCs.
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_block_stats_archive(work, &rcat, &rhead, &rarch, .{ .height = 1 }),
    );
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_chain_tx_stats_archive(&rcat, &rarch, .{}),
    );

    // 2) Behind Archive (synced only to height 2 while cat.height == 3) fails closed!
    for (0..3) |h| try rarch.append_from_catalog(&rcat, @intCast(h));
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_block_stats_archive(work, &rcat, &rhead, &rarch, .{ .height = 1 }),
    );
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_chain_tx_stats_archive(&rcat, &rarch, .{}),
    );

    // 3) Synced Archive: height 3 resolves exact 10_000 fee; height 2's future-height prevout
    //    (found in Archive at height 3 > 2) is rejected so fees_available = false, never fake!
    try rarch.append_from_catalog(&rcat, 3);
    const s3 = try ctrl.compute_block_stats_archive(work, &rcat, &rhead, &rarch, .{ .height = 3 });
    try testing.expect(s3.fees_available);
    try testing.expectEqual(@as(u64, 10_000), s3.totalfee);

    // Confirm Archive genuinely finds future_txid at height 3, yet getblockstats(2) rejects it.
    const found_future = (try rarch.lookup_raw(&rcat, future_txid)).?;
    try testing.expectEqual(@as(u32, 3), found_future.location.height);

    var out_buf: [4096]u8 = undefined;
    const j2 = try ctrl.encode_block_stats_archive(
        work,
        &rcat,
        &rhead,
        &rarch,
        .{ .target = .{ .height = 2 } },
        &out_buf,
    );
    var parsed2 = try parse_validated_object(j2);
    defer parsed2.deinit();
    try expect_no_fee_fields(parsed2.obj());
    try testing.expectError(
        error.FeeDataUnavailable,
        ctrl.encode_block_stats_archive(
            work,
            &rcat,
            &rhead,
            &rarch,
            .{ .target = .{ .height = 2 }, .filter_mask = ctrl.StatField.totalfee.bit() },
            &out_buf,
        ),
    );

    // 4) Wrong network, tampered genesis, tampered tip, tampered target height -> IndexOutOfSync.
    rarch.network = .mainnet;
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_block_stats_archive(work, &rcat, &rhead, &rarch, .{ .height = 3 }),
    );
    rarch.network = .regtest;
    rarch.genesis_hash[0] ^= 0xff;
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_block_stats_archive(work, &rcat, &rhead, &rarch, .{ .height = 3 }),
    );
    rarch.genesis_hash[0] ^= 0xff;
    rarch.tip_hash_bytes[0] ^= 0xff;
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_chain_tx_stats_archive(&rcat, &rarch, .{}),
    );
    rarch.tip_hash_bytes[0] ^= 0xff;
    rarch.blocks[2].hash[0] ^= 0xff;
    try testing.expectError(
        error.IndexOutOfSync,
        ctrl.compute_block_stats_archive(work, &rcat, &rhead, &rarch, .{ .height = 2 }),
    );
    rarch.blocks[2].hash[0] ^= 0xff;

    // 5) Archive ProbeLimit maps to fees_available = false (never fake fee or CorruptBlock).
    const target_fp = tx_archive.fingerprint_txid(rarch.seed, &rcb1);
    const target_b: u32 = @as(u32, @truncate(target_fp)) & rarch.bucket_mask;
    const saved_head = rarch.heads[target_b];
    const saved_entries = rarch.entry_count;
    var cur_head = saved_head;
    for (0..tx_archive.max_chain_probes + 1) |_| {
        const slot_idx = rarch.entry_count;
        rarch.entries[slot_idx] = .{
            .fingerprint = target_fp ^ (@as(u64, 1) << 63),
            .height = 0,
            .next = cur_head,
        };
        cur_head = slot_idx + 1;
        rarch.entry_count = cur_head;
    }
    rarch.heads[target_b] = cur_head;
    const s3_probe = try ctrl.compute_block_stats_archive(
        work,
        &rcat,
        &rhead,
        &rarch,
        .{ .height = 3 },
    );
    try testing.expect(!s3_probe.fees_available);
    try testing.expectError(
        error.FeeDataUnavailable,
        ctrl.encode_block_stats_archive(
            work,
            &rcat,
            &rhead,
            &rarch,
            .{ .target = .{ .height = 3 }, .filter_mask = ctrl.StatField.totalfee.bit() },
            &out_buf,
        ),
    );
    rarch.heads[target_b] = saved_head;
    rarch.entry_count = saved_entries;
}

test "block statistics use identical positional arguments online and offline" {
    const call = @import("../wire/call.zig");
    for ([_][]const u8{
        "[-1]",
        "[\"12\",null]",
        "[0,[]]",
        "[-1,[\"height\",\"txs\",\"totalfee\",\"height\"]]",
        "[\"0000000000000000000000000000000000000000000000000000000000000000\"]",
    }) |raw| {
        const online = try call.decode_control_call(.getblockstats, .{
            .kind = .array,
            .raw = raw,
        });
        const offline = try ctrl.parse_blockstats_params(raw);
        try testing.expectEqualDeep(online.getblockstats, offline);
    }
    const invalid = "[0,[\"unknown\"]]";
    try testing.expectError(error.InvalidStatName, ctrl.parse_blockstats_params(invalid));
    try testing.expectError(error.InvalidParameter, call.decode_control_call(.getblockstats, .{
        .kind = .array,
        .raw = invalid,
    }));
    for ([_][]const u8{ "[0],[]", "[-1,{},0]", "[\"no\"]", "[0, [1]]" }) |raw| {
        try testing.expectError(error.InvalidParams, ctrl.parse_blockstats_params(raw));
    }
}

test "chain statistics keep the live window bound and defer offline limits to the catalog" {
    const call = @import("../wire/call.zig");
    for ([_][]const u8{ "[]", "[1]", "[null]", "[16384,null]" }) |raw| {
        const online = try call.decode_control_call(.getchaintxstats, .{
            .kind = .array,
            .raw = raw,
        });
        const offline = try ctrl.parse_chaintxstats_params(raw);
        try testing.expectEqualDeep(online.getchaintxstats, offline);
    }
    const wide = "[16385]";
    try testing.expectError(error.InvalidParameter, call.decode_control_call(.getchaintxstats, .{
        .kind = .array,
        .raw = wide,
    }));
    const offline = try ctrl.parse_chaintxstats_params(wide);
    try testing.expectEqual(@as(?u32, ctrl.max_txstats_window + 1), offline.nblocks);
    try testing.expectError(error.InvalidWindow, ctrl.parse_chaintxstats_params("[4294967296]"));
    try testing.expectError(error.InvalidParams, ctrl.parse_chaintxstats_params("[1,\"bad\"]"));
}
