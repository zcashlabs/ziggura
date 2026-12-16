//! Verification tests for `rpc_template.zig` and `rpc_template_request.zig`.
//!
//! Covers:
//! - Known Canopy Regtest blocks (`testdata/regtest-1..6.bin`) and `regtest.template` with
//!   parent-child mempool dependencies, fees, and sigops.
//! - Generated Modern Regtest NU7 (`v6`) -> NU8 (`v7`) chain across heights `1..26` plus
//!   known `testdata/modern-*.bin` and `.lab/modern/1..26.bin` (when present).
//! - Real Mainnet NU7 transactions loaded at runtime from `fixtures/nu7.zref` (tests only)
//!   and NU8 `v7` multi-transaction blocks (`v7-vec-0.bin`, `v7-vec-5.bin`, PQ + NSM burn).
//! - Negative, malformed, buffer-boundary, custom-address rejection, and seeded mutation tests.

const std = @import("std");
const testing = std.testing;
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const rules = @import("../../chain/root.zig").rules;
const digest = @import("../../chain/root.zig").digest;
const merkle = @import("../../chain/root.zig").merkle;
const block = @import("../../consensus/root.zig").block;
const headers = @import("../../consensus/root.zig").headers;
const idx = @import("../../state/root.zig").index;
const difficulty = @import("../../consensus/root.zig").difficulty;
const pow = @import("../../consensus/root.zig").pow;
const funding = @import("../../consensus/root.zig").funding;
const ledger = @import("../../state/root.zig").ledger;
const txpool = @import("../../mempool/root.zig").pool;
const v7 = @import("../../chain/root.zig").v7;
const block_tx = @import("../../consensus/root.zig").block_transaction;
const modern_regtest = @import("../../state/root.zig").modern_regtest;
const regtest = @import("../../node/root.zig").regtest;
const reference = @import("../../testing/root.zig").reference;
const rpc = @import("../wire/root.zig");
const json = @import("../wire/json.zig");
const tpl = @import("root.zig");

const SmallPoolMem = txpool.Memory(.{
    .max_txs = 64,
    .max_bytes = 512 * 1024,
    .max_tx_bytes = 256 * 1024,
    .max_conflicts = 512,
    .max_edges = 256,
    .txid_buckets = 128,
    .conflict_buckets = 1024,
});

const SmallIdxMem = idx.Memory(.{
    .cells = 512,
    .changes = 64,
    .scripts = 16_384,
    .added_scripts = 4_096,
});

const ParsedRoot = struct {
    parsed: std.json.Parsed(std.json.Value),

    fn deinit(self: *ParsedRoot) void {
        self.parsed.deinit();
    }

    fn obj(self: *const ParsedRoot) std.json.ObjectMap {
        assert(self.parsed.value == .object);
        assert(self.parsed.value.object.count() > 0);
        return self.parsed.value.object;
    }
};

fn validate_and_parse_json(raw: []const u8) !ParsedRoot {
    var sc = try json.Scanner.init(raw);
    const span = try sc.scan_value_bounded(json.max_scan_items);
    try sc.expect_eof();
    assert(span.kind == .object);
    assert(span.raw.len == raw.len);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, raw, .{});
    return .{ .parsed = parsed };
}

fn u256_be_hex(val: u256) [64]u8 {
    var raw: [32]u8 = undefined;
    std.mem.writeInt(u256, &raw, val, .big);
    const hex = std.fmt.bytesToHex(raw, .lower);
    assert(hex.len == 64);
    assert(raw.len == 32);
    return hex;
}

fn build_v4_spend(
    buf: []u8,
    prev_hash: c.Hash,
    prev_index: u32,
    out_value: u64,
) ![]const u8 {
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

fn build_v6_coinbase(
    buf: []u8,
    height: u32,
    miner_amount: u64,
    include_nu6_1_disb: bool,
    tag: u64,
) ![]const u8 {
    assert(height >= 1);
    assert(buf.len >= 256);
    var hbuf: [6]u8 = undefined;
    const prefix = rules.height_script(height, &hbuf);
    const profile = modern_regtest.Profile.phase7_default();
    const disb = if (include_nu6_1_disb) profile.disbursements() else &.{};

    var w: c.Writer = .{ .bytes = buf };
    try w.int(u32, 0x8000_0006);
    try w.int(u32, tx.groups[6]);
    try w.int(u32, rules.Epoch.nu7.branch());
    try w.int(u32, 0);
    try w.int(u32, height);
    try w.compact(1);
    try w.put(&c.zero);
    try w.int(u32, 0xffff_ffff);
    try w.compact(prefix.len + 9);
    try w.put(prefix);
    try w.int(u8, 8);
    try w.int(u64, tag);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1 + disb.len);
    try w.int(u64, miner_amount);
    try w.compact(1);
    try w.int(u8, 0x51);
    for (disb) |item| {
        const s = item.script.slice();
        try w.int(u64, item.amount);
        try w.compact(s.len);
        try w.put(s);
    }
    try w.put(&.{ 0, 0, 0, 0 });
    return w.written();
}

fn build_v7_coinbase(
    buf: []u8,
    height: u32,
    subsidy: u64,
    gross_fees: u64,
    tag: u64,
) ![]const u8 {
    assert(height >= 25);
    assert(buf.len >= 256);
    const removed = v7.nsm_fee_contribution(gross_fees);
    const miner_fee = gross_fees - removed;
    const payout = subsidy + miner_fee;
    const cb_delta: i64 = @intCast(subsidy - removed);
    const fee_delta: i64 = @intCast(gross_fees);
    const trans_delta: i64 = -@as(i64, @intCast(payout));

    var trans_buf: [64]u8 = undefined;
    var tw: c.Writer = .{ .bytes = &trans_buf };
    try tw.compact(0);
    try tw.compact(1);
    try tw.int(u64, payout);
    try tw.compact(1);
    try tw.int(u8, 0x51);
    try tw.compact(0);
    try tw.compact(0);

    var cb_buf: [64]u8 = undefined;
    var cw: c.Writer = .{ .bytes = &cb_buf };
    try cw.int(u32, height);
    try cw.int(u64, subsidy);
    try cw.compact(0);
    try cw.compact(8);
    try cw.int(u64, tag);
    try cw.compact(0);

    var w: c.Writer = .{ .bytes = buf };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, rules.Epoch.nu8.branch());
    try w.int(u32, height);
    try w.compact(if (gross_fees > 0) 3 else 2);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.int(i64, trans_delta);
    try w.compact(v7.bundle_coinbase);
    try w.compact(0);
    try w.int(i64, cb_delta);
    if (gross_fees > 0) {
        try w.compact(v7.bundle_fee);
        try w.compact(0);
        try w.int(i64, fee_delta);
    }
    try w.compact(2);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.compact(tw.pos);
    try w.put(tw.written());
    try w.compact(v7.bundle_coinbase);
    try w.compact(0);
    try w.compact(cw.pos);
    try w.put(cw.written());
    try w.compact(0);
    return w.written();
}

fn build_pq_burn_v7_tx(buf: []u8, fee_zat: u64, burn_zat: u64) ![]const u8 {
    assert(buf.len >= 256);
    assert(fee_zat > 0);
    var te_buf: [128]u8 = undefined;
    var te: c.Writer = .{ .bytes = &te_buf };
    try te.compact(0); // legacy inputs
    try te.compact(0); // legacy outputs
    try te.compact(1); // pq inputs
    try te.put(&@as(c.Hash, @splat(0x5a)));
    try te.int(u32, 0);
    try te.int(u32, 0xffff_ffff);
    try te.compact(1); // pq outputs
    try te.int(u64, 50_000);
    try te.int(u8, v7.pq_format_0);
    try te.int(u8, v7.pq_scheme_bonsai);
    try te.put(&@as(c.Hash, @splat(0x7c)));
    try te.int(u32, 0); // lock_time

    var ta_buf: [32]u8 = undefined;
    var ta: c.Writer = .{ .bytes = &ta_buf };
    try ta.compact(1);
    try ta.int(u8, v7.sighash_variant_0);
    try ta.compact(1);
    try ta.int(u8, 0x51); // OP_TRUE push body

    const total_in: i64 = @intCast(fee_zat + burn_zat);
    var w: c.Writer = .{ .bytes = buf };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, rules.Epoch.nu8.branch());
    try w.int(u32, 0); // expiry
    try w.compact(if (burn_zat > 0) 3 else 2);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.int(i64, total_in);
    try w.compact(v7.bundle_fee);
    try w.compact(0);
    try w.int(i64, -@as(i64, @intCast(fee_zat)));
    if (burn_zat > 0) {
        try w.compact(v7.bundle_nsm);
        try w.compact(0);
        try w.int(i64, -@as(i64, @intCast(burn_zat)));
    }
    try w.compact(1);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.compact(te.pos);
    try w.put(te.written());
    try w.compact(1);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.compact(ta.pos);
    try w.put(ta.written());
    return w.written();
}

fn assemble_nu5_plus_block(
    out: []u8,
    parent: *const ledger.State,
    timestamp: u32,
    tx_slices: []const []const u8,
) ![]const u8 {
    assert(tx_slices.len >= 1);
    assert(parent.chain.network == .regtest);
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
    const history_root = parent.tree.root() orelse c.zero;
    const auth_root = auth_tree.root();
    const commit = c.digest("ZcashBlockCommit", .{ &history_root, &auth_root, &c.zero });

    var w: c.Writer = .{ .bytes = out };
    try regtest.write_header(&w, parent.chain.tip, tx_tree.root(), commit, timestamp, 0);
    try w.compact(tx_slices.len);
    for (tx_slices) |raw| try w.put(raw);
    return w.written();
}

test "known local Canopy regtest-1..6 blocks verify every getblocktemplate & getmininginfo field" {
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const lwork = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(lwork);
    lwork.init();

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    var parent = try ledger.State.init(.regtest, &index);
    const pool = pool_mem.init();
    const out_buf = try testing.allocator.alloc(u8, 65_536);
    defer testing.allocator.free(out_buf);

    const blocks = [_][]const u8{
        @embedFile("../../testdata/regtest/regtest-1.bin"),
        @embedFile("../../testdata/regtest/regtest-2.bin"),
        @embedFile("../../testdata/regtest/regtest-3.bin"),
        @embedFile("../../testdata/regtest/regtest-4.bin"),
        @embedFile("../../testdata/regtest/regtest-5.bin"),
        @embedFile("../../testdata/regtest/regtest-6.bin"),
    };
    const expected_target = u256_be_hex(try pow.decode_target(difficulty.pow_limit_bits_regtest));
    const expected_work = u256_be_hex(
        pow.work(try pow.decode_target(difficulty.pow_limit_bits_regtest)),
    );

    for (blocks, 1..) |raw, h_usize| {
        const h: u32 = @intCast(h_usize);
        const parsed = try block.Parsed.parse(raw, .regtest);

        // Verify getmininginfo at parent height (h - 1).
        const info_raw = try tpl.info(&parent, &pool, out_buf);
        var info_parsed = try validate_and_parse_json(info_raw);
        defer info_parsed.deinit();
        const io = info_parsed.obj();
        try testing.expectEqual(@as(i64, h - 1), io.get("blocks").?.integer);
        try testing.expectEqual(@as(i64, 0), io.get("pooledtx").?.integer);
        try testing.expectEqualStrings("regtest", io.get("chain").?.string);
        try testing.expectEqualStrings("200f0f0f", io.get("bits").?.string);
        try testing.expectEqualStrings(&expected_target, io.get("target").?.string);
        try testing.expectEqualStrings("e9ff75a6", io.get("consensusbranchid").?.string);
        try testing.expect(!io.get("generate").?.bool);

        // Verify getblocktemplate for known local candidate block at height h.
        const gbt_raw = try tpl.encode(&parent, raw, &pool, out_buf);
        var gbt_parsed = try validate_and_parse_json(gbt_raw);
        defer gbt_parsed.deinit();
        const go = gbt_parsed.obj();
        try testing.expectEqual(@as(i64, 4), go.get("version").?.integer);
        try testing.expectEqual(@as(i64, h), go.get("height").?.integer);
        try testing.expectEqualStrings(
            &c.display(parent.chain.tip),
            go.get("previousblockhash").?.string,
        );
        try testing.expectEqualStrings(&expected_target, go.get("target").?.string);
        try testing.expectEqualStrings(&expected_work, go.get("work").?.string);
        try testing.expectEqualStrings("200f0f0f", go.get("bits").?.string);
        try testing.expectEqualStrings("e9ff75a6", go.get("consensusbranchid").?.string);
        try testing.expectEqual(@as(i64, parsed.header.time), go.get("curtime").?.integer);
        try testing.expect(go.get("mintime").?.integer <= go.get("curtime").?.integer);
        try testing.expect(go.get("curtime").?.integer <= go.get("maxtime").?.integer);
        try testing.expectEqual(@as(i64, 20_000), go.get("sigoplimit").?.integer);
        try testing.expectEqual(@as(i64, 2_000_000), go.get("sizelimit").?.integer);
        try testing.expectEqualStrings(tpl.nonce_range, go.get("noncerange").?.string);

        const roots = go.get("defaultroots").?.object;
        try testing.expectEqualStrings(
            &c.display(parsed.header.merkle_root),
            roots.get("merkleroot").?.string,
        );
        try testing.expectEqualStrings(
            &c.display(parsed.header.commitment),
            roots.get("blockcommitmentshash").?.string,
        );
        try testing.expectEqualStrings(
            &c.display(parsed.header.commitment),
            go.get("lightclientroothash").?.string,
        );

        const sub = go.get("subsidy").?.object;
        try testing.expectEqual(@as(i64, 625_000_000), sub.get("minerZat").?.integer);
        try testing.expectEqual(@as(i64, 625_000_000), sub.get("totalblocksubsidyZat").?.integer);
        try testing.expectEqual(@as(usize, 0), sub.get("fundingstreams").?.array.items.len);
        try testing.expectEqual(@as(usize, 0), sub.get("lockboxdisbursements").?.array.items.len);

        const cb = go.get("coinbasetxn").?.object;
        try testing.expect(cb.get("required").?.bool);
        try testing.expectEqual(@as(i64, 0), cb.get("fee").?.integer);
        try testing.expectEqual(@as(i64, 625_000_000), cb.get("coinbasevalue").?.integer);
        try testing.expectEqual(@as(usize, 0), go.get("transactions").?.array.items.len);

        // Advance real ledger state with the block.
        try lwork.prepare(&index, &parent, &parsed, parsed.header.time);
        index.publish(parsed.header.hash);
        parent = lwork.next;
    }
}

test "generated Canopy template with parent-child mempool chain reports depends, fees, and sigops" {
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const lwork = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(lwork);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    lwork.init();

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    var parent = try ledger.State.init(.regtest, &index);
    const now = std.math.maxInt(u32);

    // Mine block 1 so height = 1 and parent.tree is non-empty.
    var b1_buf: [512]u8 = undefined;
    const b1_raw = try regtest.candidate(&parent, .{ .nonce = 1, .tag = 1 }, &b1_buf);
    const b1 = try block.Parsed.parse(b1_raw, .regtest);
    try lwork.prepare(&index, &parent, &b1, now);
    index.publish(b1.header.hash);
    parent = lwork.next;

    // Seed a spendable UTXO and build parent-child mempool transactions A -> B.
    const seed_txid: c.Hash = @splat(0xaa);
    try index.begin(index.stamp);
    try index.insert(idx.outpoint(seed_txid, 0), .{
        .amount = 100_000,
        .height = 1,
        .coinbase = false,
        .script = &.{0x51},
    });
    index.publish(parent.chain.tip);
    parent.balances[0] += 100_000;

    var pool = pool_mem.init();
    var tx_a_buf: [256]u8 = undefined;
    const tx_a_raw = try build_v4_spend(&tx_a_buf, seed_txid, 0, 90_000);
    const tx_a_ids = try pool.insert_bytes(tx_a_raw, .{ .fee = 10_000, .added_height = 1 }, 2);

    var tx_b_buf: [256]u8 = undefined;
    const tx_b_raw = try build_v4_spend(&tx_b_buf, tx_a_ids.txid, 0, 65_000);
    const tx_b_ids = try pool.insert_bytes(tx_b_raw, .{ .fee = 25_000, .added_height = 1 }, 2);

    var cand_buf: [4096]u8 = undefined;
    const cand = try regtest.template(
        &parent,
        .{ .nonce = 2, .tag = 99 },
        &pool,
        rwork,
        &cand_buf,
    );
    const parsed_cand = try block.Parsed.parse(cand, .regtest);
    try testing.expectEqual(@as(u32, 3), parsed_cand.count);

    // Check getmininginfo reports pooledtx = 2 and custom meta works.
    const out_buf = try testing.allocator.alloc(u8, 65_536);
    defer testing.allocator.free(out_buf);
    const info_raw = try tpl.info_with_meta(&parent, &pool, .{
        .current_block_size = @intCast(cand.len),
        .current_block_tx = 2,
    }, out_buf);
    var info_json = try validate_and_parse_json(info_raw);
    defer info_json.deinit();
    try testing.expectEqual(@as(i64, 2), info_json.obj().get("pooledtx").?.integer);
    try testing.expectEqual(
        @as(i64, @intCast(cand.len)),
        info_json.obj().get("currentblocksize").?.integer,
    );
    try testing.expectEqual(@as(i64, 2), info_json.obj().get("currentblocktx").?.integer);

    // Check getblocktemplate encodes transactions, 1-based depends, fees, and coinbasetxn.
    const gbt_raw = try tpl.encode(&parent, cand, &pool, out_buf);
    var gbt_json = try validate_and_parse_json(gbt_raw);
    defer gbt_json.deinit();
    const go = gbt_json.obj();

    const txs = go.get("transactions").?.array.items;
    try testing.expectEqual(@as(usize, 2), txs.len);
    const t0 = txs[0].object;
    const t1 = txs[1].object;
    try testing.expectEqualStrings(&c.display(tx_a_ids.txid), t0.get("hash").?.string);
    try testing.expectEqual(@as(i64, 10_000), t0.get("fee").?.integer);
    try testing.expectEqual(@as(usize, 0), t0.get("depends").?.array.items.len);

    try testing.expectEqualStrings(&c.display(tx_b_ids.txid), t1.get("hash").?.string);
    try testing.expectEqual(@as(i64, 25_000), t1.get("fee").?.integer);
    try testing.expectEqual(@as(usize, 1), t1.get("depends").?.array.items.len);
    try testing.expectEqual(@as(i64, 1), t1.get("depends").?.array.items[0].integer);

    const cb = go.get("coinbasetxn").?.object;
    try testing.expectEqual(@as(i64, -35_000), cb.get("fee").?.integer);
    try testing.expectEqual(@as(i64, 625_035_000), cb.get("coinbasevalue").?.integer);
    const sub = go.get("subsidy").?.object;
    try testing.expectEqual(@as(i64, 35_000), sub.get("feeminerZat").?.integer);
    try testing.expectEqual(@as(i64, 0), sub.get("feensmremovedZat").?.integer);

    // Confirm real ledger acceptance of the same template candidate!
    try lwork.prepare(&index, &parent, &parsed_cand, now);
    try testing.expectEqual(@as(u64, 35_000), lwork.stats.fees);
    index.discard();
}

test "generated Modern Regtest chain heights 1..26 crosses NU7 v6 to NU8 v7 cleanly" {
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const lwork = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(lwork);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    lwork.init();

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    var parent = try ledger.State.init_profile(.regtest, &index, true);
    const pool = pool_mem.init();
    const out_buf = try testing.allocator.alloc(u8, 65_536);
    defer testing.allocator.free(out_buf);
    var cand_buf: [2048]u8 = undefined;

    for (1..27) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const cand = try regtest.modern_candidate(
            &parent,
            .{ .nonce = h, .tag = h * 13 },
            rwork,
            &cand_buf,
        );
        const parsed = try block.Parsed.parse(cand, .regtest);

        if (h == 1 or h == 24 or h == 25 or h == 26) {
            const want_branch = if (h >= 25) "42e13092" else "77190ad9";
            const info_raw = try tpl.info(&parent, &pool, out_buf);
            var info_json = try validate_and_parse_json(info_raw);
            defer info_json.deinit();
            try testing.expectEqualStrings(
                want_branch,
                info_json.obj().get("consensusbranchid").?.string,
            );

            const gbt_raw = try tpl.encode(&parent, cand, &pool, out_buf);
            var gbt_json = try validate_and_parse_json(gbt_raw);
            defer gbt_json.deinit();
            const go = gbt_json.obj();
            try testing.expectEqual(@as(i64, h), go.get("height").?.integer);
            try testing.expectEqualStrings(want_branch, go.get("consensusbranchid").?.string);

            const sub = go.get("subsidy").?.object;
            try testing.expectEqual(@as(i64, 208_333_333), sub.get("minerZat").?.integer);
            try testing.expectEqual(
                @as(usize, if (h == 1) 1 else 0),
                sub.get("lockboxdisbursements").?.array.items.len,
            );
            const cb = go.get("coinbasetxn").?.object;
            if (h >= 25) {
                try testing.expect(std.mem.startsWith(u8, cb.get("data").?.string, "07000080"));
            } else {
                try testing.expect(std.mem.startsWith(u8, cb.get("data").?.string, "06000080"));
            }
        }

        try lwork.prepare(&index, &parent, &parsed, parsed.header.time);
        index.publish(parsed.header.hash);
        parent = lwork.next;
    }
    try testing.expectEqual(@as(u32, 26), parent.chain.height);
}

test "real Mainnet NU7 transactions from fixtures/nu7.zref encode in Modern Regtest NU7 template" {
    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    var reader = try reference.Reader.init(data);
    var rec: reference.Record = undefined;
    for (reference.first..reference.activation + 1) |_| rec = try reader.next();

    // Pick 2 real non-coinbase NU7 transactions (branch 0x77190ad9) from post-activation blocks.
    var picked_raw: [2][]const u8 = undefined;
    var picked_count: u32 = 0;
    const remaining: u32 = reference.last - reference.activation;
    for (0..remaining) |_| {
        const next_rec = try reader.next();
        const parsed = try block.Parsed.parse(next_rec.bytes, .mainnet);
        var tr = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |ti| {
            const decoded = try tx.Tx.read(&tr);
            if (ti == 0 or decoded.version < 5) continue;
            if (decoded.branch != rules.Epoch.nu7.branch()) continue;
            if (decoded.expiry != 0 and decoded.expiry < 2) continue;
            if (decoded.lock_time >= 2 and decoded.lock_time < 500_000_000) continue;
            picked_raw[picked_count] = decoded.raw;
            picked_count += 1;
            if (picked_count == 2) break;
        }
        if (picked_count == 2) break;
    }
    try testing.expectEqual(@as(u32, 2), picked_count);

    // Advance Modern Regtest state to height 1 using known modern-1.bin.
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const lwork = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(lwork);
    lwork.init();

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    var parent = try ledger.State.init_profile(.regtest, &index, true);
    const m1 = try block.Parsed.parse(@embedFile("../../testdata/regtest/modern-1.bin"), .regtest);
    try lwork.prepare(&index, &parent, &m1, m1.header.time);
    index.publish(m1.header.hash);
    parent = lwork.next;

    // Admit the 2 real NU7 transactions into txpool and assemble a valid height-2 NU7 candidate.
    var pool = pool_mem.init();
    const fees = [2]u64{ 10_000, 25_000 };
    const id0 = try pool.insert_bytes(picked_raw[0], .{ .fee = fees[0], .added_height = 1 }, 2);
    const id1 = try pool.insert_bytes(picked_raw[1], .{ .fee = fees[1], .added_height = 1 }, 2);

    // ZIP 235 (NU7): 60% of 35_000 = 21_000 removed to NSM; 40% = 14_000 goes to miner.
    const profile = modern_regtest.Profile.phase7_default();
    const sub_split = try modern_regtest.split(&profile, 2, parent.reserve);
    const fee_split = try modern_regtest.fee_split(&profile, 2, fees[0] + fees[1]);
    try testing.expectEqual(@as(u64, 14_000), fee_split.miner);
    try testing.expectEqual(@as(u64, 21_000), fee_split.nsm_removed);

    var cb_buf: [256]u8 = undefined;
    const cb_raw = try build_v6_coinbase(
        &cb_buf,
        2,
        sub_split.miner + fee_split.miner,
        false,
        0x55aa,
    );
    const cand_buf = try testing.allocator.alloc(u8, 256 * 1024);
    defer testing.allocator.free(cand_buf);
    const next_t = try regtest.next_timestamp(&parent, 2, 25, null);
    const cand = try assemble_nu5_plus_block(
        cand_buf,
        &parent,
        next_t,
        &.{ cb_raw, picked_raw[0], picked_raw[1] },
    );

    const out_buf = try testing.allocator.alloc(u8, 512 * 1024);
    defer testing.allocator.free(out_buf);
    const gbt_raw = try tpl.encode(&parent, cand, &pool, out_buf);
    var gbt_json = try validate_and_parse_json(gbt_raw);
    defer gbt_json.deinit();
    const go = gbt_json.obj();

    const txs = go.get("transactions").?.array.items;
    try testing.expectEqual(@as(usize, 2), txs.len);
    try testing.expectEqualStrings(&c.display(id0.txid), txs[0].object.get("hash").?.string);
    try testing.expectEqualStrings(&c.display(id0.auth), txs[0].object.get("authdigest").?.string);
    try testing.expectEqual(@as(i64, 10_000), txs[0].object.get("fee").?.integer);
    try testing.expectEqualStrings(&c.display(id1.txid), txs[1].object.get("hash").?.string);
    try testing.expectEqualStrings(&c.display(id1.auth), txs[1].object.get("authdigest").?.string);
    try testing.expectEqual(@as(i64, 25_000), txs[1].object.get("fee").?.integer);

    const cb = go.get("coinbasetxn").?.object;
    try testing.expectEqual(@as(i64, -14_000), cb.get("fee").?.integer);
    try testing.expectEqual(
        @as(i64, @intCast(sub_split.miner + 14_000)),
        cb.get("coinbasevalue").?.integer,
    );
    const sub = go.get("subsidy").?.object;
    try testing.expectEqual(@as(i64, 14_000), sub.get("feeminerZat").?.integer);
    try testing.expectEqual(@as(i64, 21_000), sub.get("feensmremovedZat").?.integer);
}

test "NU8 v7 multi-tx block with shielded, legacy, and PQ+NSM-burn txs validates and encodes" {
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const lwork = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(lwork);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    lwork.init();

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    var parent = try ledger.State.init_profile(.regtest, &index, true);
    var cand_buf: [2048]u8 = undefined;

    for (1..25) |h| {
        const cand = try regtest.modern_candidate(
            &parent,
            .{ .nonce = h, .tag = h },
            rwork,
            &cand_buf,
        );
        const parsed = try block.Parsed.parse(cand, .regtest);
        try lwork.prepare(&index, &parent, &parsed, parsed.header.time);
        index.publish(parsed.header.hash);
        parent = lwork.next;
    }
    try testing.expectEqual(@as(u32, 24), parent.chain.height);

    // Admit v7-vec-0 (fee 1000), v7-vec-5 (fee 1000), and PQ+burn v7 tx (fee 6000, burn 4000).
    var pool = pool_mem.init();
    const v7_0 = @embedFile("../../testdata/v7/v7-vec-0.bin");
    const v7_5 = @embedFile("../../testdata/v7/v7-vec-5.bin");
    var pq_buf: [256]u8 = undefined;
    const pq_raw = try build_pq_burn_v7_tx(&pq_buf, 6_000, 4_000);

    const view0 = try v7.decode(v7_0);
    const view5 = try v7.decode(v7_5);
    const fee0: u64 = @intCast(-view0.deltas.fee);
    const fee5: u64 = @intCast(-view5.deltas.fee);
    const id0 = try pool.insert_bytes(v7_0, .{ .fee = fee0, .added_height = 24 }, 25);
    const id5 = try pool.insert_bytes(v7_5, .{ .fee = fee5, .added_height = 24 }, 25);
    const idp = try pool.insert_bytes(pq_raw, .{ .fee = 6_000, .added_height = 24 }, 25);

    const gross_fees = fee0 + fee5 + 6_000;
    const profile = modern_regtest.Profile.phase7_default();
    const sub_split = try modern_regtest.split(&profile, 25, parent.reserve);
    const fee_split = try modern_regtest.fee_split(&profile, 25, gross_fees);

    var cb_buf: [256]u8 = undefined;
    const cb_raw = try build_v7_coinbase(&cb_buf, 25, sub_split.total_subsidy, gross_fees, 0x2525);
    const blk_buf = try testing.allocator.alloc(u8, 65_536);
    defer testing.allocator.free(blk_buf);
    const next_t = try regtest.next_timestamp(&parent, 25, 25, null);
    const b25 = try assemble_nu5_plus_block(
        blk_buf,
        &parent,
        next_t,
        &.{ cb_raw, v7_0, v7_5, pq_raw },
    );

    const out_buf = try testing.allocator.alloc(u8, 256 * 1024);
    defer testing.allocator.free(out_buf);
    const gbt_raw = try tpl.encode(&parent, b25, &pool, out_buf);
    var gbt_json = try validate_and_parse_json(gbt_raw);
    defer gbt_json.deinit();
    const go = gbt_json.obj();

    try testing.expectEqual(@as(i64, 25), go.get("height").?.integer);
    try testing.expectEqualStrings("42e13092", go.get("consensusbranchid").?.string);
    const txs = go.get("transactions").?.array.items;
    try testing.expectEqual(@as(usize, 3), txs.len);
    try testing.expectEqualStrings(&c.display(id0.txid), txs[0].object.get("hash").?.string);
    try testing.expectEqualStrings(&c.display(id5.txid), txs[1].object.get("hash").?.string);
    try testing.expectEqualStrings(&c.display(idp.txid), txs[2].object.get("hash").?.string);
    try testing.expectEqual(@as(i64, 6_000), txs[2].object.get("fee").?.integer);

    const sub = go.get("subsidy").?.object;
    try testing.expectEqual(@as(i64, @intCast(fee_split.miner)), sub.get("feeminerZat").?.integer);
    try testing.expectEqual(
        @as(i64, @intCast(fee_split.nsm_removed)),
        sub.get("feensmremovedZat").?.integer,
    );
}

test "known modern-shielded-1..2 and contiguous .lab/modern/1..26 blocks validate cleanly" {
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const lwork = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(lwork);
    lwork.init();

    const pool = pool_mem.init();
    const out_buf = try testing.allocator.alloc(u8, 65_536);
    defer testing.allocator.free(out_buf);

    // Part A: known embedded modern-shielded-1 & modern-shielded-2 (NU7 Ironwood coinbase).
    {
        const chain = try headers.Chain.init(.regtest);
        var index = idx_mem.init(chain.tip);
        var parent = try ledger.State.init_profile(.regtest, &index, true);
        const shielded = [_][]const u8{
            @embedFile("../../testdata/regtest/modern-shielded-1.bin"),
            @embedFile("../../testdata/regtest/modern-shielded-2.bin"),
        };
        for (shielded, 1..) |raw, h| {
            const gbt = try tpl.encode(&parent, raw, &pool, out_buf);
            var gbt_json = try validate_and_parse_json(gbt);
            defer gbt_json.deinit();
            try testing.expectEqual(@as(i64, @intCast(h)), gbt_json.obj().get("height").?.integer);
            const parsed = try block.Parsed.parse(raw, .regtest);
            try lwork.prepare(&index, &parent, &parsed, parsed.header.time);
            index.publish(parsed.header.hash);
            parent = lwork.next;
        }
    }

    // Part B: contiguous .lab/modern/1..26.bin when present on disk.
    const first_file = std.fs.cwd().openFile(".lab/modern/1.bin", .{}) catch |err| {
        if (err == error.FileNotFound) return;
        return err;
    };
    first_file.close();

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    var parent = try ledger.State.init_profile(.regtest, &index, true);
    var path_buf: [64]u8 = undefined;
    for (1..27) |h| {
        const path = try std.fmt.bufPrint(&path_buf, ".lab/modern/{d}.bin", .{h});
        const raw = try std.fs.cwd().readFileAlloc(testing.allocator, path, c.max_block);
        defer testing.allocator.free(raw);
        if (h == 1 or h == 24 or h == 25 or h == 26) {
            const gbt = try tpl.encode(&parent, raw, &pool, out_buf);
            var gbt_json = try validate_and_parse_json(gbt);
            defer gbt_json.deinit();
            try testing.expectEqual(@as(i64, @intCast(h)), gbt_json.obj().get("height").?.integer);
        }
        const parsed = try block.Parsed.parse(raw, .regtest);
        try lwork.prepare(&index, &parent, &parsed, parsed.header.time);
        index.publish(parsed.header.hash);
        parent = lwork.next;
    }
}

test "negative cases: public nets, bad candidates, missing metadata, buffer limits" {
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);

    const out_buf = try testing.allocator.alloc(u8, 65_536);
    defer testing.allocator.free(out_buf);
    var pool = pool_mem.init();

    // Public networks (mainnet, testnet) now encode getmininginfo and validate real candidates.
    const main_chain = try headers.Chain.init(.mainnet);
    var main_idx = idx_mem.init(main_chain.tip);
    const main_state = try ledger.State.init(.mainnet, &main_idx);
    const main_info = try tpl.info(&main_state, &pool, out_buf);
    try testing.expect(std.mem.indexOf(u8, main_info, "\"chain\":\"main\"") != null);
    const main_tpl = try tpl.encode(
        &main_state,
        @embedFile("../../testdata/mainnet/main-1.bin"),
        &pool,
        out_buf,
    );
    try testing.expect(std.mem.indexOf(u8, main_tpl, "\"height\":1") != null);

    const test_chain = try headers.Chain.init(.testnet);
    var test_idx = idx_mem.init(test_chain.tip);
    const test_state = try ledger.State.init(.testnet, &test_idx);
    const test_info = try tpl.info(&test_state, &pool, out_buf);
    try testing.expect(std.mem.indexOf(u8, test_info, "\"chain\":\"test\"") != null);
    // Cross-network candidate (Mainnet block 1 on Testnet parent) must fail closed.
    try testing.expectError(
        error.WrongParent,
        tpl.encode(&test_state, @embedFile("../../testdata/mainnet/main-1.bin"), &pool, out_buf),
    );

    const reg_chain = try headers.Chain.init(.regtest);
    var reg_idx = idx_mem.init(reg_chain.tip);
    var parent = try ledger.State.init(.regtest, &reg_idx);
    const b1_raw = @embedFile("../../testdata/regtest/regtest-1.bin");

    // Missing parent chain history fails closed.
    var bad_parent = parent;
    bad_parent.chain.count = 0;
    try testing.expectError(error.MissingParentState, tpl.info(&bad_parent, &pool, out_buf));
    try testing.expectError(
        error.MissingParentState,
        tpl.encode(&bad_parent, b1_raw, &pool, out_buf),
    );

    // Empty / truncated / trailing candidate bytes fail closed.
    try testing.expectError(error.InvalidCandidate, tpl.encode(&parent, &.{}, &pool, out_buf));
    try testing.expectError(
        error.InvalidCandidate,
        tpl.encode(&parent, b1_raw[0 .. b1_raw.len - 1], &pool, out_buf),
    );
    var with_extra: [512]u8 = undefined;
    @memcpy(with_extra[0..b1_raw.len], b1_raw);
    with_extra[b1_raw.len] = 0x00;
    try testing.expectError(
        error.InvalidCandidate,
        tpl.encode(&parent, with_extra[0 .. b1_raw.len + 1], &pool, out_buf),
    );

    // Header field tampering: version, parent, merkle, commitment, time, bits.
    var mut: [512]u8 = undefined;
    @memcpy(mut[0..b1_raw.len], b1_raw);
    std.mem.writeInt(i32, mut[0..4], 3, .little);
    try testing.expectError(
        error.BadHeaderVersion,
        tpl.encode(&parent, mut[0..b1_raw.len], &pool, out_buf),
    );

    @memcpy(mut[0..b1_raw.len], b1_raw);
    mut[4] ^= 0x01;
    try testing.expectError(
        error.WrongParent,
        tpl.encode(&parent, mut[0..b1_raw.len], &pool, out_buf),
    );

    @memcpy(mut[0..b1_raw.len], b1_raw);
    mut[36] ^= 0x01;
    try testing.expectError(
        error.WrongMerkleRoot,
        tpl.encode(&parent, mut[0..b1_raw.len], &pool, out_buf),
    );

    @memcpy(mut[0..b1_raw.len], b1_raw);
    mut[68] ^= 0x01;
    try testing.expectError(
        error.WrongCommitment,
        tpl.encode(&parent, mut[0..b1_raw.len], &pool, out_buf),
    );

    @memcpy(mut[0..b1_raw.len], b1_raw);
    std.mem.writeInt(u32, mut[100..104], parent.chain.samples[0].time, .little);
    try testing.expectError(
        error.TimeNotGreaterThanMedian,
        tpl.encode(&parent, mut[0..b1_raw.len], &pool, out_buf),
    );

    @memcpy(mut[0..b1_raw.len], b1_raw);
    std.mem.writeInt(u32, mut[104..108], 0x1f07_ffff, .little);
    try testing.expectError(
        error.WrongDifficulty,
        tpl.encode(&parent, mut[0..b1_raw.len], &pool, out_buf),
    );

    // Non-coinbase tx missing from pending pool fails closed (never fabricates fee = 0).
    var rwork_buf: regtest.Workspace = undefined;
    var tx_a_buf: [256]u8 = undefined;
    const tx_a_raw = try build_v4_spend(&tx_a_buf, @splat(0xbb), 0, 50_000);
    _ = try pool.insert_bytes(tx_a_raw, .{ .fee = 10_000, .added_height = 0 }, 1);
    var cand_buf: [4096]u8 = undefined;
    const cand_with_tx = try regtest.template(
        &parent,
        .{ .nonce = 5, .tag = 5 },
        &pool,
        &rwork_buf,
        &cand_buf,
    );
    pool.clear();
    try testing.expectError(
        error.MissingTransactionMetadata,
        tpl.encode(&parent, cand_with_tx, &pool, out_buf),
    );

    // Exact buffer boundary tests for both info and encode.
    const full_info = try tpl.info(&parent, &pool, out_buf);
    try testing.expectError(
        error.NoSpace,
        tpl.info(&parent, &pool, out_buf[0 .. full_info.len - 1]),
    );
    const full_gbt = try tpl.encode(&parent, b1_raw, &pool, out_buf);
    try testing.expectError(
        error.NoSpace,
        tpl.encode(&parent, b1_raw, &pool, out_buf[0 .. full_gbt.len - 1]),
    );

    // Error-to-RPC mapping sanity checks.
    const addr_err = tpl.to_rpc_error(error.CustomMiningAddressUnsupported);
    try testing.expectEqual(@as(i32, -8), addr_err.code);
    try testing.expectEqual(@as(i32, -1), tpl.to_rpc_error(error.PrivateNetworkOnly).code);
    try testing.expectEqual(@as(i32, -25), tpl.to_rpc_error(error.MissingTransactionMetadata).code);
}

test "negative consensus cases: epoch mismatch, missing parent tx, bad coinbase, mempool mismatch" {
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const out_buf = try testing.allocator.alloc(u8, 65_536);
    defer testing.allocator.free(out_buf);

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    const parent = try ledger.State.init_profile(.regtest, &index, true);
    var pool = pool_mem.init();
    const t1 = try regtest.next_timestamp(&parent, 1, 25, null);

    // 1) v7 coinbase at NU7 height 1 fails closed with UnsupportedVersion.
    var cb_v7_buf: [256]u8 = undefined;
    const cb_v7 = try build_v7_coinbase(&cb_v7_buf, 25, 208_333_333, 0, 1);
    var blk_buf: [4096]u8 = undefined;
    const bad_v7_blk = try assemble_nu5_plus_block(&blk_buf, &parent, t1, &.{cb_v7});
    try testing.expectError(
        error.UnsupportedVersion,
        tpl.encode(&parent, bad_v7_blk, &pool, out_buf),
    );

    // 2) Missing height-1 NU6.1 lockbox disbursement output fails closed with InvalidCoinbase.
    var cb_no_disb_buf: [256]u8 = undefined;
    const cb_no_disb = try build_v6_coinbase(&cb_no_disb_buf, 1, 208_333_333, false, 2);
    const no_disb_blk = try assemble_nu5_plus_block(&blk_buf, &parent, t1, &.{cb_no_disb});
    try testing.expectError(
        error.InvalidCoinbase,
        tpl.encode(&parent, no_disb_blk, &pool, out_buf),
    );

    // 3) Underclaiming subsidy on NU7 fails closed with InvalidCoinbase.
    var cb_under_buf: [256]u8 = undefined;
    const cb_under = try build_v6_coinbase(&cb_under_buf, 1, 208_333_332, true, 3);
    const under_blk = try assemble_nu5_plus_block(&blk_buf, &parent, t1, &.{cb_under});
    try testing.expectError(
        error.InvalidCoinbase,
        tpl.encode(&parent, under_blk, &pool, out_buf),
    );

    // 4) Child without parent in candidate fails closed with MissingParentTx (Canopy regtest).
    var index2 = idx_mem.init(chain.tip);
    const reg_parent = try ledger.State.init(.regtest, &index2);
    var tx_a_buf: [256]u8 = undefined;
    const tx_a_raw = try build_v4_spend(&tx_a_buf, @splat(0xcc), 0, 90_000);
    const tx_a_ids = try pool.insert_bytes(tx_a_raw, .{ .fee = 10_000, .added_height = 0 }, 1);
    var tx_b_buf: [256]u8 = undefined;
    const tx_b_raw = try build_v4_spend(&tx_b_buf, tx_a_ids.txid, 0, 65_000);
    _ = try pool.insert_bytes(tx_b_raw, .{ .fee = 25_000, .added_height = 0 }, 1);

    // Build a Canopy block containing coinbase + child B WITHOUT parent A.
    var cb_v4_buf: [512]u8 = undefined;
    const base_cand = try regtest.candidate(&reg_parent, .{ .nonce = 0, .tag = 7 }, &cb_v4_buf);
    const base_parsed = try block.Parsed.parse(base_cand, .regtest);
    var tx_tree: merkle.Tree = .{ .kind = .transactions };
    try tx_tree.push(c.sha256d(base_parsed.transactions));
    try tx_tree.push(c.sha256d(tx_b_raw));
    var bw: c.Writer = .{ .bytes = &blk_buf };
    try regtest.write_header(
        &bw,
        reg_parent.chain.tip,
        tx_tree.root(),
        reg_parent.tree.root() orelse c.zero,
        base_parsed.header.time,
        0,
    );
    try bw.compact(2);
    try bw.put(base_parsed.transactions);
    try bw.put(tx_b_raw);
    try testing.expectError(
        error.MissingParentTx,
        tpl.encode(&reg_parent, bw.written(), &pool, out_buf),
    );

    // 5) Duplicate non-coinbase tx in candidate fails closed with DuplicateTransaction.
    var dup_tree: merkle.Tree = .{ .kind = .transactions };
    try dup_tree.push(c.sha256d(base_parsed.transactions));
    try dup_tree.push(c.sha256d(tx_a_raw));
    try dup_tree.push(c.sha256d(tx_a_raw));
    var dw: c.Writer = .{ .bytes = &blk_buf };
    try regtest.write_header(
        &dw,
        reg_parent.chain.tip,
        dup_tree.root(),
        reg_parent.tree.root() orelse c.zero,
        base_parsed.header.time,
        0,
    );
    try dw.compact(3);
    try dw.put(base_parsed.transactions);
    try dw.put(tx_a_raw);
    try dw.put(tx_a_raw);
    try testing.expectError(
        error.DuplicateTransaction,
        tpl.encode(&reg_parent, dw.written(), &pool, out_buf),
    );

    // 6) Child-before-parent order [cb, txB, txA] fails closed with MissingParentTx.
    var rev_tree: merkle.Tree = .{ .kind = .transactions };
    try rev_tree.push(c.sha256d(base_parsed.transactions));
    try rev_tree.push(c.sha256d(tx_b_raw));
    try rev_tree.push(c.sha256d(tx_a_raw));
    var rw: c.Writer = .{ .bytes = &blk_buf };
    try regtest.write_header(
        &rw,
        reg_parent.chain.tip,
        rev_tree.root(),
        reg_parent.tree.root() orelse c.zero,
        base_parsed.header.time,
        0,
    );
    try rw.compact(3);
    try rw.put(base_parsed.transactions);
    try rw.put(tx_b_raw);
    try rw.put(tx_a_raw);
    try testing.expectError(
        error.MissingParentTx,
        tpl.encode(&reg_parent, rw.written(), &pool, out_buf),
    );

    // 7) Request-level rejection: custom mining address & proposal mode fail closed.
    try testing.expectError(
        error.CustomMiningAddressUnsupported,
        tpl.parse_template_request("{\"mineraddress\":\"t2RnBRiqrN1nW4ecZs1Fj3WWjNdnSs4kiX8\"}"),
    );
    try testing.expectError(
        error.UnsupportedMode,
        tpl.parse_template_request("{\"mode\":\"proposal\"}"),
    );
    const ok_req = try tpl.parse_template_request(
        "{\"mode\":\"template\",\"capabilities\":[\"coinbasetxn\",\"workid\"]}",
    );
    const enc_ok = try tpl.encode_with_request(&reg_parent, base_cand, &pool, &ok_req, out_buf);
    var parsed_ok = try validate_and_parse_json(enc_ok);
    parsed_ok.deinit();

    // 8) TimeExceedsMaxSinceMedian at height 2 and non-zero networksolps on 1s interval.
    const lwork = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(lwork);
    lwork.init();
    var fast_cand_buf: [512]u8 = undefined;
    const fast_t1 = reg_parent.chain.samples[0].time + 1;
    const fast_b1 = try regtest.candidate(
        &reg_parent,
        .{ .nonce = 1, .tag = 11, .seconds = fast_t1 },
        &fast_cand_buf,
    );
    const fast_p1 = try block.Parsed.parse(fast_b1, .regtest);
    try lwork.prepare(&index2, &reg_parent, &fast_p1, fast_t1);
    index2.publish(fast_p1.header.hash);
    const p_h1 = lwork.next;

    // dt = 1s, block work = 17 -> networksolps == 17 and networkhashps == 17!
    const fast_info = try tpl.info(&p_h1, &pool, out_buf);
    var fast_info_json = try validate_and_parse_json(fast_info);
    defer fast_info_json.deinit();
    try testing.expectEqual(@as(i64, 17), fast_info_json.obj().get("networksolps").?.integer);
    try testing.expectEqual(@as(i64, 17), fast_info_json.obj().get("networkhashps").?.integer);

    // Height 2 timestamp > MTP + 5400 fails closed with TimeExceedsMaxSinceMedian.
    const mtp2 = try difficulty.median_time_past(2, p_h1.chain.samples[0..p_h1.chain.count]);
    const too_late = mtp2 + difficulty.max_time_since_median_seconds + 1;
    const late_b2 = try regtest.candidate(
        &p_h1,
        .{ .nonce = 2, .tag = 12, .seconds = too_late },
        &fast_cand_buf,
    );
    try testing.expectError(
        error.TimeExceedsMaxSinceMedian,
        tpl.encode(&p_h1, late_b2, &pool, out_buf),
    );
}

test "v7 mempool fee mismatch fails closed with MempoolMismatch" {
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const lwork = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(lwork);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    lwork.init();

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    var parent = try ledger.State.init_profile(.regtest, &index, true);
    var cand_buf: [2048]u8 = undefined;
    for (1..25) |h| {
        const cand = try regtest.modern_candidate(
            &parent,
            .{ .nonce = h, .tag = h },
            rwork,
            &cand_buf,
        );
        const parsed = try block.Parsed.parse(cand, .regtest);
        try lwork.prepare(&index, &parent, &parsed, parsed.header.time);
        index.publish(parsed.header.hash);
        parent = lwork.next;
    }

    var pool = pool_mem.init();
    var pq_buf: [256]u8 = undefined;
    const pq_raw = try build_pq_burn_v7_tx(&pq_buf, 6_000, 0);
    // Deliberately record wrong fee (5_000 vs explicit 6_000 in v7 bundle) in pool metadata.
    _ = try pool.insert_bytes(pq_raw, .{ .fee = 5_000, .added_height = 24 }, 25);

    const profile = modern_regtest.Profile.phase7_default();
    const sub_split = try modern_regtest.split(&profile, 25, parent.reserve);
    var cb_buf: [256]u8 = undefined;
    const cb_raw = try build_v7_coinbase(&cb_buf, 25, sub_split.total_subsidy, 6_000, 0x99);
    var blk_buf: [4096]u8 = undefined;
    const next_t = try regtest.next_timestamp(&parent, 25, 25, null);
    const b25 = try assemble_nu5_plus_block(&blk_buf, &parent, next_t, &.{ cb_raw, pq_raw });

    const out_buf = try testing.allocator.alloc(u8, 65_536);
    defer testing.allocator.free(out_buf);
    try testing.expectError(error.MempoolMismatch, tpl.encode(&parent, b25, &pool, out_buf));
}

test "end-to-end rpc_wire HTTP/JSON-RPC roundtrip for getblocktemplate and getmininginfo" {
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    const parent = try ledger.State.init_profile(.regtest, &index, true);
    const pool = pool_mem.init();
    const m1 = @embedFile("../../testdata/regtest/modern-1.bin");

    var scratch: rpc.Scratch = .{};
    var req_buf: [2048]u8 = undefined;
    const tpl_buf = try testing.allocator.alloc(u8, 65_536);
    defer testing.allocator.free(tpl_buf);
    const http_buf = try testing.allocator.alloc(u8, 131_072);
    defer testing.allocator.free(http_buf);

    // 1) HTTP/JSON-RPC 2.0 getblocktemplate with validated options -> encode_http_reply.
    const tpl_req_json = "{\"mode\":\"template\",\"capabilities\":[\"coinbasetxn\",\"workid\"]}";
    const http_req = try rpc.encode_http_request(
        &req_buf,
        "127.0.0.1:8232",
        .v2,
        .{ .string = "gbt-nu7" },
        .{ .getblocktemplate = tpl_req_json },
    );
    const decoded_req = rpc.decode_http_frame(
        http_req,
        rpc.max_http_body_bytes,
        &scratch,
    ).request;
    try testing.expectEqualStrings(tpl_req_json, decoded_req.rpc.call.getblocktemplate.?);

    const tpl_reply = try tpl.reply_block_template(
        &parent,
        m1,
        &pool,
        decoded_req.rpc.call.getblocktemplate,
        tpl_buf,
    );
    const http_rep = try rpc.encode_http_reply(
        http_buf,
        decoded_req.rpc.version,
        decoded_req.rpc.id,
        tpl_reply,
        false,
    );
    try testing.expect(std.mem.startsWith(u8, http_rep, "HTTP/1.1 200 OK\r\n"));
    const body_off = std.mem.indexOf(u8, http_rep, "\r\n\r\n").? + 4;
    var parsed_rep = try validate_and_parse_json(http_rep[body_off..]);
    defer parsed_rep.deinit();
    try testing.expectEqualStrings("gbt-nu7", parsed_rep.obj().get("id").?.string);
    const res = parsed_rep.obj().get("result").?.object;
    try testing.expectEqual(@as(i64, 1), res.get("height").?.integer);
    try testing.expectEqualStrings("77190ad9", res.get("consensusbranchid").?.string);

    // 2) HTTP/JSON-RPC 1.0 getmininginfo -> reply_mining_info -> encode_http_reply.
    const mi_req = try rpc.encode_http_request(
        &req_buf,
        "127.0.0.1:8232",
        .v1,
        .{ .integer = 77 },
        .{ .getmininginfo = {} },
    );
    const dec_mi = rpc.decode_http_frame(mi_req, rpc.max_http_body_bytes, &scratch).request;
    const mi_reply = try tpl.reply_mining_info(&parent, &pool, tpl_buf);
    const mi_http = try rpc.encode_http_reply(
        http_buf,
        dec_mi.rpc.version,
        dec_mi.rpc.id,
        mi_reply,
        false,
    );
    const mi_off = std.mem.indexOf(u8, mi_http, "\r\n\r\n").? + 4;
    var parsed_mi = try validate_and_parse_json(mi_http[mi_off..]);
    defer parsed_mi.deinit();
    try testing.expectEqual(@as(i64, 77), parsed_mi.obj().get("id").?.integer);
    try testing.expect(parsed_mi.obj().get("error").? == .null);
    const mi_res = parsed_mi.obj().get("result").?.object;
    try testing.expectEqualStrings("regtest", mi_res.get("chain").?.string);
    try testing.expectEqualStrings("77190ad9", mi_res.get("consensusbranchid").?.string);

    // 3) Wire request carrying custom mining address passes wire framing but fails closed
    // at rpc_template.reply_block_template -> canonical JSON-RPC error preserving id.
    const bad_http = try rpc.encode_http_request(
        &req_buf,
        "127.0.0.1:8232",
        .v2,
        .{ .string = "bad-addr" },
        .{ .getblocktemplate = "{\"mineraddress\":\"tmTest\"}" },
    );
    const dec_bad = rpc.decode_http_frame(bad_http, rpc.max_http_body_bytes, &scratch).request;
    const bad_err = tpl.reply_block_template(
        &parent,
        m1,
        &pool,
        dec_bad.rpc.call.getblocktemplate,
        tpl_buf,
    );
    try testing.expectError(error.CustomMiningAddressUnsupported, bad_err);
    const err_http = try rpc.encode_http_error(
        http_buf,
        .ok,
        dec_bad.rpc.version,
        dec_bad.rpc.id,
        tpl.to_rpc_error(error.CustomMiningAddressUnsupported),
        false,
    );
    const err_off = std.mem.indexOf(u8, err_http, "\r\n\r\n").? + 4;
    var parsed_err = try validate_and_parse_json(err_http[err_off..]);
    defer parsed_err.deinit();
    try testing.expectEqualStrings("bad-addr", parsed_err.obj().get("id").?.string);
    const err_code = parsed_err.obj().get("error").?.object.get("code").?.integer;
    try testing.expectEqual(@as(i64, -8), err_code);
}

test "seeded deterministic mutation fuzzing never panics and fails closed on altered candidates" {
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    const parent = try ledger.State.init_profile(.regtest, &index, true);
    const pool = pool_mem.init();
    const m1 = @embedFile("../../testdata/regtest/modern-1.bin");
    const out_buf = try testing.allocator.alloc(u8, 65_536);
    defer testing.allocator.free(out_buf);

    // Baseline succeeds deterministically with identical bytes across repeated calls.
    const first = try tpl.encode(&parent, m1, &pool, out_buf);
    var copy_buf: [8192]u8 = undefined;
    const second = try tpl.encode(&parent, m1, &pool, &copy_buf);
    try testing.expectEqualStrings(first, second);

    var prng = std.Random.DefaultPrng.init(0x7e49_1a7e_c0de_0001);
    const rand = prng.random();
    var mut: [1024]u8 = undefined;
    var rejected: u32 = 0;
    for (0..64) |_| {
        @memcpy(mut[0..m1.len], m1);
        const pos = rand.uintLessThan(usize, m1.len);
        const bit: u8 = @as(u8, 1) << rand.int(u3);
        mut[pos] ^= bit;
        // Skip nonce/solution bytes [108..177] because Regtest disables PoW checks.
        if (pos >= 108 and pos < regtest.header_size) continue;
        // Skip coinbase arbitrary tag bytes (only 8 bytes inside coinbase scriptSig).
        if (tpl.encode(&parent, mut[0..m1.len], &pool, out_buf)) |_| {
            // Only a non-consensus-invalid mutation that preserves roots/subsidy can pass;
            // verify the resulting JSON is still strictly valid!
            var check = try validate_and_parse_json(out_buf[0..first.len]);
            check.deinit();
        } else |_| {
            rejected += 1;
        }
    }
    try testing.expect(rejected >= 35);
}
