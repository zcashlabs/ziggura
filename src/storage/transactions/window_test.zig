//! Deterministic tests for `window.zig` and `tx_lookup.Index` tail rebuilds:
//! - Tiny capacities (1-block, 2-block, tiny entry/slot/spend ceilings) verifying block-cap,
//!   entry-cap, slot-load-cap, and spend-cap rotations without O(chain) work
//! - Full historical coverage (`is_complete() == true`) across 1 and 2 banks transitioning to
//!   bounded window (`is_complete() == false`), proving zero false assertions of absence
//! - Explicit single-block (`lookup_in_block`) and bounded-range (`lookup_*_with_fallback`)
//!   fallbacks for evicted heights, including v1..v6 and NU8 v7 (legacy + PQ transparent inputs)
//! - Duplicate `txid` and `OutPoint` spend shadowing across `older`/`newer` banks, `lookup_wtx`
//!   shadowed-auth fidelity, and exact restoration on `unwind_to` / `pop_block` across bank seams
//! - Reorgs & `sync_from_catalog` (up-to-date, append, rotate, shallow reorg, deep reorg below
//!   window, large jump O(window)), plus atomic fail-closed negative error tests
//! - Mapped `catalog.Catalog` with non-contiguous `u64` offsets and Mainnet-scale height source
//!   near `catalog.max_entries` (`2^24 - 1 = 16_777_215`), proving O(window) work via read counts
//! - Real 401-block Mainnet `fixtures/nu7.zref` (loaded at runtime in tests only) streamed through
//!   a tiny sliding `Window` with spend tracking, cross-checked against a full-range oracle
//! - Deterministic seeded 300-step property test matching every query against a reference model
const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const block = @import("../../consensus/root.zig").block;
const catalog = @import("../catalog.zig");
const rules = @import("../../chain/root.zig").rules;
const reference = @import("../../testing/root.zig").reference;
const block_tx = @import("../../consensus/root.zig").block_transaction;
const v7 = @import("../../chain/root.zig").v7;
const tx_lookup = @import("lookup.zig");
const tx_window = @import("window.zig");
const Random = @import("../../common/root.zig").seed.Random;

const Window = tx_window.Window;
const WindowMemory = tx_window.Memory;

fn build_v1_coinbase(buf: []u8, tag: u32, extra: u32) ![]const u8 {
    var w = c.Writer{ .bytes = buf };
    try w.int(u32, 1);
    try w.compact(1);
    try w.put(&c.zero);
    try w.int(u32, 0xffff_ffff);
    var script: [8]u8 = undefined;
    std.mem.writeInt(u32, script[0..4], tag, .little);
    std.mem.writeInt(u32, script[4..8], extra, .little);
    try w.compact(script.len);
    try w.put(&script);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(u64, 1_000_000);
    try w.put(&.{ 1, 0x51 });
    try w.int(u32, 0);
    return w.written();
}

fn build_v4_spend(
    buf: []u8,
    prevs: []const tx.OutPoint,
    amount: u64,
    lock_time: u32,
) ![]const u8 {
    var w = c.Writer{ .bytes = buf };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(prevs.len);
    for (prevs) |p| {
        try w.put(&p.hash);
        try w.int(u32, p.index);
        try w.compact(0);
        try w.int(u32, 0xffff_ffff);
    }
    try w.compact(1);
    try w.int(u64, amount);
    try w.put(&.{ 1, 0x51 });
    try w.int(u32, lock_time);
    try w.int(u32, 0);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 0 });
    return w.written();
}

fn build_v5_tx(buf: []u8, prev: tx.OutPoint, amount: u64, script_sig_byte: u8) ![]const u8 {
    var w = c.Writer{ .bytes = buf };
    try w.int(u32, 0x8000_0005);
    try w.int(u32, tx.groups[5]);
    try w.int(u32, rules.Epoch.nu5.branch());
    try w.int(u32, 0);
    try w.int(u32, 0);
    try w.compact(1);
    try w.put(&prev.hash);
    try w.int(u32, prev.index);
    try w.compact(1);
    try w.int(u8, script_sig_byte);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(u64, amount);
    try w.put(&.{ 1, 0x51 });
    try w.put(&.{ 0, 0, 0 });
    return w.written();
}

fn build_v7_spend(buf: []u8, leg_prev: tx.OutPoint, pq_prev: tx.OutPoint) ![]const u8 {
    var tr_buf: [256]u8 = undefined;
    var tw = c.Writer{ .bytes = &tr_buf };
    try tw.compact(1); // 1 legacy input
    try tw.put(&leg_prev.hash);
    try tw.int(u32, leg_prev.index);
    try tw.int(u32, 0xffff_ffff);
    try tw.compact(0); // 0 legacy outputs
    try tw.compact(1); // 1 PQ input
    try tw.put(&pq_prev.hash);
    try tw.int(u32, pq_prev.index);
    try tw.int(u32, 0xffff_ffff);
    try tw.compact(1); // 1 PQ output
    try tw.int(u64, 5_000);
    try tw.int(u8, v7.pq_format_0);
    try tw.int(u8, v7.pq_scheme_bonsai);
    try tw.put(&c.sha256d("v7-window-out"));
    try tw.int(u32, 0);
    const tr = tw.written();

    var auth_buf: [64]u8 = undefined;
    var aw = c.Writer{ .bytes = &auth_buf };
    try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0, 0x00 });
    try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0, 0x01, 0x51 });
    const tr_auth = aw.written();

    var w = c.Writer{ .bytes = buf };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, v7.nu8_branch_id);
    try w.int(u32, 0);
    try w.compact(2);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.int(i64, 1_000);
    try w.compact(v7.bundle_fee);
    try w.compact(0);
    try w.int(i64, -1_000);
    try w.compact(1);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.compact(tr.len);
    try w.put(tr);
    try w.compact(1);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.compact(tr_auth.len);
    try w.put(tr_auth);
    return w.written();
}

fn build_regtest_block(
    buf: []u8,
    parent: c.Hash,
    time: u32,
    txs: []const []const u8,
) ![]const u8 {
    var w = c.Writer{ .bytes = buf };
    try w.int(i32, 4);
    try w.put(&parent);
    try w.put(&c.zero);
    try w.put(&c.zero);
    try w.int(u32, time);
    try w.int(u32, 0x200f_0f0f);
    var nonce: [32]u8 = @splat(0);
    std.mem.writeInt(u32, nonce[0..4], time, .little);
    try w.put(&nonce);
    try w.compact(36);
    const sol: [36]u8 = @splat(0);
    try w.put(&sol);
    try w.compact(txs.len);
    for (txs) |raw_tx| try w.put(raw_tx);
    return w.written();
}

fn txid_of(raw_tx: []const u8) !c.Hash {
    var r = try c.Reader.init(raw_tx);
    const bt = try block_tx.BlockTx.read(&r);
    return bt.ids().txid;
}

fn ids_of(raw_tx: []const u8) !digest.Ids {
    var r = try c.Reader.init(raw_tx);
    const bt = try block_tx.BlockTx.read(&r);
    return bt.ids();
}

test "tiny capacity block, entry, slot, and spend rotations with tri-state semantics" {
    // 2 blocks per bank => full historical through 4 blocks (0..3), evicts on block 4!
    const TinyMem = WindowMemory(.{
        .per_bank = .{
            .blocks = 2,
            .entries = 8,
            .slots = 16,
            .spend_entries = 8,
            .spend_slots = 16,
        },
    });
    var win_mem: TinyMem = undefined;
    var win = win_mem.init(0x1111);
    win.check_invariants();
    try testing.expect(win.is_empty());
    try testing.expect(!win.is_complete());
    // Empty window MUST report outside_window, NEVER absent!
    try testing.expectEqual(tx_window.LookupResult.outside_window, win.lookup(@splat(1)));
    try testing.expectEqual(
        tx_window.SpendLookupResult.outside_window,
        win.lookup_spend(.{ .hash = @splat(1), .index = 0 }),
    );

    var cat_entries: [16]catalog.Entry = undefined;
    var cat_bytes: [32 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);

    var txids: [8]c.Hash = undefined;
    var spend_ops: [8]tx.OutPoint = undefined;
    const gen_raw = try cat.at(0);
    const gen_p = try block.Parsed.parse(gen_raw, .regtest);
    var gr = try c.Reader.init(gen_p.transactions);
    txids[0] = (try block_tx.BlockTx.read(&gr)).ids().txid;

    try testing.expectEqual(tx_window.AppendOutcome.appended, try win.append_from_catalog(&cat, 0));
    try testing.expect(win.is_complete());
    try testing.expectEqual(tx_window.LookupResult.absent, win.lookup(@splat(0xee)));

    var cb_buf: [128]u8 = undefined;
    var sp_buf: [256]u8 = undefined;
    var blk_buf: [1024]u8 = undefined;

    for (1..7) |h_usize| {
        const h: u32 = @intCast(h_usize);
        const cb = try build_v1_coinbase(&cb_buf, h, 0);
        spend_ops[h] = .{ .hash = txids[h - 1], .index = 0 };
        const sp = try build_v4_spend(&sp_buf, &.{spend_ops[h]}, 500_000, h);
        txids[h] = try txid_of(sp);
        const raw_blk = try build_regtest_block(&blk_buf, cat.tip(), 1000 + h, &.{ cb, sp });
        const parsed = try block.Parsed.parse(raw_blk, .regtest);
        cat.publish(&parsed, raw_blk);

        const outcome = try win.append_from_catalog(&cat, h);
        win.check_invariants();
        if (h == 2 or h == 4 or h == 6) {
            try testing.expectEqual(tx_window.AppendOutcome.rotated, outcome);
        } else {
            try testing.expectEqual(tx_window.AppendOutcome.appended, outcome);
        }
        if (h <= 3) {
            try testing.expect(win.is_complete());
            try testing.expectEqual(@as(u32, 0), win.base_height());
            try testing.expectEqual(tx_window.LookupResult.absent, win.lookup(@splat(0xee)));
        } else {
            try testing.expect(!win.is_complete());
            try testing.expect(win.base_height() > 0);
            try testing.expectEqual(
                tx_window.LookupResult.outside_window,
                win.lookup(@splat(0xee)),
            );
        }
    }

    // At height 6 with 2 blocks/bank: older = [4..5], newer = [6], base_height = 4.
    const st = win.stats();
    try testing.expectEqual(@as(u32, 4), st.base_height);
    try testing.expectEqual(@as(u32, 6), st.tip_height.?);
    try testing.expectEqual(@as(u32, 3), st.block_count);
    try testing.expectEqual(@as(u64, 3), st.rotations);
    try testing.expectEqual(@as(u64, 4), st.evicted_blocks);

    // Heights 4..6 are found in O(1); heights 0..3 return outside_window (NEVER absent!).
    for (4..7) |h| {
        const hit = win.lookup(txids[h]);
        try testing.expect(hit == .found);
        try testing.expectEqual(@as(u32, @intCast(h)), hit.found.height);
        const sp_hit = win.lookup_spend(spend_ops[h]);
        try testing.expect(sp_hit == .found);
        try testing.expectEqual(@as(u32, @intCast(h)), sp_hit.found.spender.height);
    }
    for (0..4) |h| {
        try testing.expectEqual(tx_window.LookupResult.outside_window, win.lookup(txids[h]));
        if (h > 0) {
            try testing.expectEqual(
                tx_window.SpendLookupResult.outside_window,
                win.lookup_spend(spend_ops[h]),
            );
        }
    }

    // Explicit single-block fallback works for evicted height 0 and height 1!
    const old0 = (try win.lookup_in_block(&cat, 0, cat.entries[0].hash, txids[0])).?;
    try testing.expectEqual(@as(u32, 0), old0.location.height);
    const old1 = (try win.lookup_in_block(&cat, 1, cat.entries[1].hash, txids[1])).?;
    try testing.expectEqual(@as(u32, 1), old1.location.height);
    try testing.expect(try win.lookup_in_block(&cat, 1, cat.entries[1].hash, @splat(0xfe)) == null);

    // Bounded fallback obeys exact budget and returns .absent ONLY when hitting genesis!
    try testing.expectEqual(
        tx_window.RawLookupResult.outside_window,
        try win.lookup_raw_with_fallback(&cat, txids[1], 2), // scans 3, 2 only
    );
    const fb1 = try win.lookup_raw_with_fallback(&cat, txids[1], 3); // scans 3, 2, 1 -> found!
    try testing.expect(fb1 == .found);
    try testing.expectEqual(@as(u32, 1), fb1.found.location.height);
    try testing.expectEqual(
        tx_window.RawLookupResult.outside_window,
        try win.lookup_raw_with_fallback(&cat, @splat(0xfe), 3), // budget 3 < base 4
    );
    try testing.expectEqual(
        tx_window.RawLookupResult.absent,
        try win.lookup_raw_with_fallback(&cat, @splat(0xfe), 4), // reached height 0 -> absent!
    );

    // Spend fallback obeys exact same budget rules!
    try testing.expectEqual(
        tx_window.SpendLookupResult.outside_window,
        try win.lookup_spend_with_fallback(&cat, spend_ops[1], 2),
    );
    const sp_fb = try win.lookup_spend_with_fallback(&cat, spend_ops[1], 3);
    try testing.expect(sp_fb == .found);
    try testing.expectEqual(@as(u32, 1), sp_fb.found.spender.height);
    try testing.expectEqual(
        tx_window.SpendLookupResult.absent,
        try win.lookup_spend_with_fallback(&cat, .{ .hash = @splat(0xfe), .index = 0 }, 4),
    );

    // Also test entry-cap & spend-cap rotation (blocks cap is huge = 16, entries = 3, spends = 1).
    const EntryCapMem = WindowMemory(.{
        .per_bank = .{
            .blocks = 16,
            .entries = 3,
            .slots = 8,
            .spend_entries = 1,
            .spend_slots = 4,
        },
    });
    var e_mem: EntryCapMem = undefined;
    var e_win = e_mem.init(0x2222);
    for (0..7) |h| {
        _ = try e_win.append_from_catalog(&cat, @intCast(h));
        e_win.check_invariants();
    }
    try testing.expect(e_win.rotations >= 3);
    try testing.expectEqual(@as(u32, 6), e_win.tip_height().?);
    try testing.expect(e_win.lookup(txids[6]) == .found);
}

test "duplicate txid, shadowed wtx auth, spend shadowing, and unwind across bank boundary" {
    const Mem = WindowMemory(.{
        .per_bank = .{
            .blocks = 2,
            .entries = 8,
            .slots = 16,
            .spend_entries = 8,
            .spend_slots = 16,
        },
    });
    var mem: Mem = undefined;
    var win = mem.init(0x3333);

    var cat_entries: [10]catalog.Entry = undefined;
    var cat_bytes: [32 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);
    _ = try win.append_from_catalog(&cat, 0);

    // Same v5 txid with two DIFFERENT scriptSig bytes => identical txid, DIFFERENT auth digest!
    const shared_prev = tx.OutPoint{ .hash = @splat(0xaa), .index = 0 };
    var v5_a_buf: [256]u8 = undefined;
    var v5_b_buf: [256]u8 = undefined;
    const v5_a = try build_v5_tx(&v5_a_buf, shared_prev, 10_000, 0x51);
    const v5_b = try build_v5_tx(&v5_b_buf, shared_prev, 10_000, 0x52);
    const ids_a = try ids_of(v5_a);
    const ids_b = try ids_of(v5_b);
    try testing.expectEqual(ids_a.txid, ids_b.txid);
    try testing.expect(!std.mem.eql(u8, &ids_a.auth, &ids_b.auth));

    var cb_buf: [128]u8 = undefined;
    var blk_buf: [1024]u8 = undefined;

    // Height 1 (in bank 0 / older): contains v5_a (spending shared_prev).
    const cb1 = try build_v1_coinbase(&cb_buf, 1, 0);
    const raw1 = try build_regtest_block(&blk_buf, cat.tip(), 2001, &.{ cb1, v5_a });
    const p1 = try block.Parsed.parse(raw1, .regtest);
    cat.publish(&p1, raw1);
    _ = try win.append_from_catalog(&cat, 1);

    // Height 2 (rotates into bank 1 / newer): contains v5_b (same txid, diff auth, same spend!).
    const cb2 = try build_v1_coinbase(&cb_buf, 2, 0);
    const raw2 = try build_regtest_block(&blk_buf, cat.tip(), 2002, &.{ cb2, v5_b });
    const p2 = try block.Parsed.parse(raw2, .regtest);
    cat.publish(&p2, raw2);
    try testing.expectEqual(tx_window.AppendOutcome.rotated, try win.append_from_catalog(&cat, 2));

    // Height 3 (still in newer): intra-block duplicate v5_a followed by v5_b -> tx_index 2 wins!
    const cb3 = try build_v1_coinbase(&cb_buf, 3, 0);
    const raw3 = try build_regtest_block(&blk_buf, cat.tip(), 2003, &.{ cb3, v5_a, v5_b });
    const p3 = try block.Parsed.parse(raw3, .regtest);
    cat.publish(&p3, raw3);
    _ = try win.append_from_catalog(&cat, 3);
    win.check_invariants();

    // Newest wins: height 3, tx_index 2, auth == ids_b.auth!
    const top = win.lookup(ids_a.txid).found;
    try testing.expectEqual(@as(u32, 3), top.height);
    try testing.expectEqual(@as(u32, 2), top.tx_index);
    // lookup_wtx for shadowed ids_a.auth MUST return .absent (NOT leak older height 1!).
    try testing.expectEqual(
        tx_window.LookupResult.absent,
        win.lookup_wtx(ids_a.txid, ids_a.auth),
    );
    try testing.expectEqual(@as(u32, 3), win.lookup_wtx(ids_b.txid, ids_b.auth).found.height);
    // lookup_in_block(height 1) MUST still return height 1's v5_a despite shadowing at height 3!
    const in_b1 = (try win.lookup_in_block(&cat, 1, cat.entries[1].hash, ids_a.txid)).?;
    try testing.expectEqual(@as(u32, 1), in_b1.location.height);
    try testing.expectEqual(ids_a.auth, in_b1.location.auth);
    // Spend lookup returns height 3 tx_index 2!
    try testing.expectEqual(@as(u32, 3), win.lookup_spend(shared_prev).found.spender.height);

    // Pop height 3 -> height 2 (v5_b) restored!
    try win.pop_block();
    win.check_invariants();
    try testing.expectEqual(@as(u32, 2), win.lookup(ids_a.txid).found.height);
    try testing.expectEqual(@as(u32, 2), win.lookup_spend(shared_prev).found.spender.height);

    // Unwind across the bank boundary to height 1 -> promotes older bank, restores v5_a & spend!
    try win.unwind_to(1);
    win.check_invariants();
    try testing.expectEqual(@as(u32, 0), win.older().block_count);
    try testing.expectEqual(@as(u32, 1), win.tip_height().?);
    try testing.expectEqual(ids_a.auth, win.lookup(ids_a.txid).found.auth);
    try testing.expectEqual(@as(u32, 1), win.lookup_wtx(ids_a.txid, ids_a.auth).found.height);
    try testing.expectEqual(@as(u32, 1), win.lookup_spend(shared_prev).found.spender.height);

    // Unwind to height 0 -> tx and spend both gone (and complete => .absent!).
    try win.unwind_to(0);
    try testing.expectEqual(tx_window.LookupResult.absent, win.lookup(ids_a.txid));
    try testing.expectEqual(tx_window.SpendLookupResult.absent, win.lookup_spend(shared_prev));
}

test "sync_from_catalog covers linear, shallow/deep reorg, large jump, and negative errors" {
    const Mem = WindowMemory(.{
        .per_bank = .{ .blocks = 2, .entries = 8, .slots = 16 },
    });
    var mem: Mem = undefined;
    var win = mem.init(0x4444);

    var cat_entries: [16]catalog.Entry = undefined;
    var cat_bytes: [32 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);

    var cb_buf: [128]u8 = undefined;
    var blk_buf: [512]u8 = undefined;

    // Initial empty sync -> rebuilt_tail (height 0, complete).
    try testing.expectEqual(tx_window.SyncOutcome.rebuilt_tail, try win.sync_from_catalog(&cat));
    try testing.expectEqual(tx_window.SyncOutcome.up_to_date, try win.sync_from_catalog(&cat));
    // Spend index disabled -> .disabled.
    try testing.expectEqual(
        tx_window.SpendLookupResult.disabled,
        win.lookup_spend(.{ .hash = @splat(1), .index = 0 }),
    );
    try testing.expectEqual(
        tx_window.SpendLookupResult.disabled,
        try win.lookup_spend_with_fallback(&cat, .{ .hash = @splat(1), .index = 0 }, 10),
    );

    // Advance 6 blocks via sync_from_catalog (verifying append & rotate).
    for (1..7) |h_u| {
        const h: u32 = @intCast(h_u);
        const cb = try build_v1_coinbase(&cb_buf, h, 1);
        const raw = try build_regtest_block(&blk_buf, cat.tip(), 3000 + h, &.{cb});
        const p = try block.Parsed.parse(raw, .regtest);
        cat.publish(&p, raw);
        const out = try win.sync_from_catalog(&cat);
        try testing.expect(out == .appended or out == .rotated);
        win.check_invariants();
    }
    try testing.expectEqual(@as(u32, 4), win.base_height());
    try testing.expectEqual(@as(u32, 6), win.tip_height().?);

    // Raw unwind below window fails closed with BelowWindow without mutating window!
    try testing.expectError(error.BelowWindow, win.unwind_to(3));
    try testing.expectEqual(@as(u32, 6), win.tip_height().?);

    // Wrong height / wrong parent / oversized single block fail BEFORE rotating older bank!
    const bad_cb = try build_v1_coinbase(&cb_buf, 99, 99);
    const bad_raw = try build_regtest_block(&blk_buf, @splat(0xdd), 9999, &.{bad_cb});
    const bad_p = try block.Parsed.parse(bad_raw, .regtest);
    const old_base = win.base_height();
    const old_rot = win.rotations;
    try testing.expectError(error.UnexpectedHeight, win.append_block(9, &bad_p, bad_raw));
    try testing.expectError(error.WrongParent, win.append_block(7, &bad_p, bad_raw));
    // Oversized single block (9 txs > 8 entry bank cap) with valid parent fails atomically!
    var many: [9][]const u8 = undefined;
    var many_bufs: [9][128]u8 = undefined;
    for (0..9) |i| many[i] = try build_v1_coinbase(&many_bufs[i], 7, @intCast(i));
    var big_blk: [4096]u8 = undefined;
    const big_raw = try build_regtest_block(&big_blk, cat.tip(), 4000, &many);
    const big_p = try block.Parsed.parse(big_raw, .regtest);
    try testing.expectError(error.EntryCapacity, win.append_block(7, &big_p, big_raw));
    try testing.expectEqual(old_base, win.base_height());
    try testing.expectEqual(old_rot, win.rotations);
    win.check_invariants();

    // Shallow reorg inside window: rewind catalog to 5, mine fork blocks 6' and 7'.
    cat.rewind(5);
    const fork_cb6 = try build_v1_coinbase(&cb_buf, 6, 777);
    const fork_txid6 = try txid_of(fork_cb6);
    const fork_raw6 = try build_regtest_block(&blk_buf, cat.tip(), 5006, &.{fork_cb6});
    const fork_p6 = try block.Parsed.parse(fork_raw6, .regtest);
    cat.publish(&fork_p6, fork_raw6);
    const rebuilds_before = win.rebuilds;
    const shallow = try win.sync_from_catalog(&cat);
    try testing.expect(shallow == .appended or shallow == .rotated);
    try testing.expectEqual(rebuilds_before, win.rebuilds); // No full tail rebuild needed!
    try testing.expectEqual(@as(u32, 6), win.lookup(fork_txid6).found.height);

    // Pure unwind inside window (rewind catalog to 5 without extending).
    cat.rewind(5);
    try testing.expectEqual(tx_window.SyncOutcome.unwound, try win.sync_from_catalog(&cat));
    try testing.expectEqual(@as(u32, 5), win.tip_height().?);

    // Deep reorg BELOW window (rewind catalog to 1 < base_height 4): triggers rebuilt_tail!
    cat.rewind(1);
    try testing.expectEqual(tx_window.SyncOutcome.rebuilt_tail, try win.sync_from_catalog(&cat));
    try testing.expect(win.is_complete());
    try testing.expectEqual(@as(u32, 0), win.base_height());
    try testing.expectEqual(@as(u32, 1), win.tip_height().?);

    // Large forward jump > max_block_capacity (4): mine 6 blocks on catalog, sync rebuilds tail!
    for (2..8) |h_u| {
        const h: u32 = @intCast(h_u);
        const cb = try build_v1_coinbase(&cb_buf, h, 888);
        const raw = try build_regtest_block(&blk_buf, cat.tip(), 6000 + h, &.{cb});
        const p = try block.Parsed.parse(raw, .regtest);
        cat.publish(&p, raw);
    }
    try testing.expectEqual(tx_window.SyncOutcome.rebuilt_tail, try win.sync_from_catalog(&cat));
    try testing.expectEqual(@as(u32, 4), win.base_height());
    try testing.expectEqual(@as(u32, 7), win.tip_height().?);
    try testing.expectEqual(@as(u32, 4), win.block_count());
    win.check_invariants();
}

test "mapped catalog u64 offsets, v7 fallback scan, and Mainnet-scale 2^24 O(window) rebuild" {
    // 1. Mapped catalog with non-contiguous journal-style holes + NU8 v7 block with legacy & PQ!
    var backing: [32 * 1024]u8 = @splat(0xcd);
    const genesis = block.genesis(.regtest);
    const g_off: u64 = 128; // simulated superblock + header gap
    @memcpy(backing[g_off..][0..genesis.len], genesis);

    var entries: [8]catalog.Entry = undefined;
    var cat = try catalog.Catalog.init_mapped(.regtest, &entries, &backing, g_off);

    const leg_prev = tx.OutPoint{ .hash = @splat(0x12), .index = 0 };
    const pq_prev = tx.OutPoint{ .hash = @splat(0x34), .index = 2 };
    var v7_buf: [512]u8 = undefined;
    const v7_raw = try build_v7_spend(&v7_buf, leg_prev, pq_prev);
    const v7_ids = try ids_of(v7_raw);
    const cb_v7 = @embedFile("../../testdata/v7/v7-vec-4.bin");

    // Place block 1 (v7 block) after a non-contiguous journal-style hole, then blocks 2..4.
    var cursor: u64 = cat.used + 512;
    var blk_buf: [2048]u8 = undefined;
    var cb_buf: [128]u8 = undefined;
    const b1_raw = try build_regtest_block(&blk_buf, cat.tip(), 7001, &.{ cb_v7, v7_raw });
    @memcpy(backing[@intCast(cursor)..][0..b1_raw.len], b1_raw);
    const p1 = try block.Parsed.parse(b1_raw, .regtest);
    try cat.reserve_mapped(&p1, b1_raw.len, cursor);
    cat.publish_mapped(&p1, cursor, b1_raw.len);
    cursor += b1_raw.len + 257; // arbitrary hole simulating journal seal/header

    for (2..5) |h_u| {
        const h: u32 = @intCast(h_u);
        const cb = try build_v1_coinbase(&cb_buf, h, 42);
        const raw = try build_regtest_block(&blk_buf, cat.tip(), 7000 + h, &.{cb});
        @memcpy(backing[@intCast(cursor)..][0..raw.len], raw);
        const p = try block.Parsed.parse(raw, .regtest);
        try cat.reserve_mapped(&p, raw.len, cursor);
        cat.publish_mapped(&p, cursor, raw.len);
        cursor += raw.len + 131;
    }

    // Window with 1 block per bank => at height 4 covers [3..4], evicting v7 block 1!
    const TinyMappedMem = WindowMemory(.{
        .per_bank = .{
            .blocks = 1,
            .entries = 4,
            .slots = 8,
            .spend_entries = 4,
            .spend_slots = 8,
        },
    });
    var tm_mem: TinyMappedMem = undefined;
    var win = tm_mem.init(0x5555);
    try win.rebuild_tail_from_catalog(&cat);
    try testing.expectEqual(@as(u32, 3), win.base_height());
    try testing.expectEqual(@as(u32, 4), win.tip_height().?);
    try testing.expectEqual(tx_window.LookupResult.outside_window, win.lookup(v7_ids.txid));

    // Explicit fallback scans mapped catalog block 1 and recovers v7 tx + BOTH legacy & PQ spends!
    const found_v7 = try win.lookup_wtx_raw_with_fallback(&cat, v7_ids.txid, v7_ids.auth, 4);
    try testing.expect(found_v7 == .found);
    try testing.expectEqualSlices(u8, v7_raw, found_v7.found.bytes);
    const sp_leg = try win.lookup_spend_with_fallback(&cat, leg_prev, 4);
    try testing.expect(sp_leg == .found);
    try testing.expectEqual(@as(u32, 0), sp_leg.found.input_index);
    const sp_pq = try win.lookup_spend_with_fallback(&cat, pq_prev, 4);
    try testing.expect(sp_pq == .found);
    try testing.expectEqual(@as(u32, 1), sp_pq.found.input_index);

    // 2. Mainnet-scale 2^24 ceiling test: BlockSource ending at `catalog.max_entries - 1`
    // (16,777,215) with low_height = 0! Verify `rebuild_tail_from_source` on BOTH `Index` and
    // `Window` touches ONLY O(window) blocks (never scans from height 0) and handles near-2^24!
    const high: u32 = catalog.max_entries - 1;
    const base_h: u32 = high - 5;
    const HighChain = struct {
        low: u32,
        blocks: [6][512]u8 = undefined,
        lens: [6]u32 = undefined,
        hashes: [6]c.Hash = undefined,
        reads: u32 = 0,

        fn block_at(ctx: *const anyopaque, height: u32) ?[]const u8 {
            const self: *@This() = @ptrCast(@alignCast(@constCast(ctx)));
            self.reads += 1;
            if (height < self.low or height > self.low + 5) return null;
            const i = height - self.low;
            return self.blocks[i][0..self.lens[i]];
        }

        fn hash_at(ctx: *const anyopaque, height: u32) ?c.Hash {
            const self: *const @This() = @ptrCast(@alignCast(ctx));
            if (height < self.low or height > self.low + 5) return null;
            return self.hashes[height - self.low];
        }
    };

    var hc = HighChain{ .low = base_h };
    var parent: c.Hash = @splat(0x99);
    for (0..6) |i| {
        const cb = try build_v1_coinbase(&cb_buf, base_h + @as(u32, @intCast(i)), 1);
        const t = 8000 + @as(u32, @intCast(i));
        const raw = try build_regtest_block(&hc.blocks[i], parent, t, &.{cb});
        hc.lens[i] = @intCast(raw.len);
        const p = try block.Parsed.parse(raw, .regtest);
        hc.hashes[i] = p.header.hash;
        parent = p.header.hash;
    }
    const source = tx_lookup.BlockSource{
        .ctx = @ptrCast(&hc),
        .network = .regtest,
        .low_height = 0, // Claims 16.7M block chain!
        .high_height = high,
        .block_at_fn = HighChain.block_at,
        .hash_at_fn = HighChain.hash_at,
    };

    // Single Index.rebuild_tail_from_source with 2 blocks reads at most ~4 blocks (plan + load).
    const SingleMem = tx_lookup.Memory(.{ .blocks = 2, .entries = 8, .slots = 16 });
    var sm: SingleMem = undefined;
    var single = sm.init(0x6666);
    try single.rebuild_tail_from_source(source);
    try testing.expectEqual(high - 1, single.base_height);
    try testing.expectEqual(high, single.tip_height().?);
    try testing.expect(!single.is_complete());
    try testing.expect(hc.reads <= 6); // O(window), NOT 16.7M!

    // Two-bank Window.rebuild_tail_from_source (2 blocks/bank = 4 blocks total) reads O(window)!
    hc.reads = 0;
    const Win2Mem = WindowMemory(.{ .per_bank = .{ .blocks = 2, .entries = 8, .slots = 16 } });
    var w2m: Win2Mem = undefined;
    var w2 = w2m.init(0x7777);
    try w2.rebuild_tail_from_source(source);
    try testing.expectEqual(high - 3, w2.base_height());
    try testing.expectEqual(high, w2.tip_height().?);
    try testing.expectEqual(@as(u32, 4), w2.block_count());
    try testing.expect(hc.reads <= 12);
    w2.check_invariants();
}

test "real 401-block Mainnet fixtures/nu7.zref streamed through tiny sliding Window with spends" {
    const recording = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(recording);

    const Nu7Source = struct {
        bodies: [reference.count][]const u8 = undefined,
        hashes: [reference.count]c.Hash = undefined,

        fn block_at(ctx: *const anyopaque, height: u32) ?[]const u8 {
            const self: *const @This() = @ptrCast(@alignCast(ctx));
            if (height < reference.first or height > reference.last) return null;
            return self.bodies[height - reference.first];
        }

        fn hash_at(ctx: *const anyopaque, height: u32) ?c.Hash {
            const self: *const @This() = @ptrCast(@alignCast(ctx));
            if (height < reference.first or height > reference.last) return null;
            return self.hashes[height - reference.first];
        }
    };

    const src_data = try testing.allocator.create(Nu7Source);
    defer testing.allocator.destroy(src_data);
    var reader = try reference.Reader.init(recording);
    for (0..reference.count) |i| {
        const rec = try reader.next();
        src_data.bodies[i] = rec.bytes;
        src_data.hashes[i] = rec.hash;
    }
    const source = tx_lookup.BlockSource{
        .ctx = @ptrCast(src_data),
        .network = .mainnet,
        .low_height = reference.first,
        .high_height = reference.last,
        .block_at_fn = Nu7Source.block_at,
        .hash_at_fn = Nu7Source.hash_at,
    };

    // Tiny sliding window (32 blocks/bank, 512 entries/bank, 512 spends/bank) over 401 real
    // Mainnet NU6.3 -> NU7 blocks! Forces many rotations on both blocks and entries/spends.
    const SmallNu7Win = WindowMemory(.{
        .per_bank = .{
            .blocks = 32,
            .entries = 512,
            .slots = 1024,
            .spend_entries = 512,
            .spend_slots = 1024,
        },
    });
    const wmem = try testing.allocator.create(SmallNu7Win);
    defer testing.allocator.destroy(wmem);
    var win = wmem.init(0x9999);

    var first_txid: c.Hash = undefined;
    var last_txid: c.Hash = undefined;
    var last_auth: c.Hash = undefined;
    var sample_spend_op: ?tx.OutPoint = null;
    var sample_spend_h: u32 = 0;

    for (0..reference.count) |i| {
        const h: u32 = reference.first + @as(u32, @intCast(i));
        const raw = src_data.bodies[i];
        const parsed = try block.Parsed.parse(raw, .mainnet);
        _ = try win.append_block(h, &parsed, raw);
        win.check_invariants();

        if (i == 0) first_txid = win.block_entry(h, 0).?.txid;
        if (i == reference.count - 1) {
            const loc = win.block_entry(h, 0).?;
            last_txid = loc.txid;
            last_auth = loc.auth;
        }
        if (i >= reference.count - 10 and sample_spend_op == null) {
            var r = try c.Reader.init(parsed.transactions);
            _ = try block_tx.BlockTx.read(&r);
            for (1..parsed.count) |_| {
                const bt = try block_tx.BlockTx.read(&r);
                if (bt == .legacy and bt.legacy.input_count > 0) {
                    var ir = try c.Reader.init(bt.legacy.inputs);
                    const inp = try tx.Input.read(&ir);
                    if (!inp.prev.is_null()) {
                        sample_spend_op = inp.prev;
                        sample_spend_h = h;
                        break;
                    }
                }
            }
        }
    }

    try testing.expect(win.rotations >= 10);
    try testing.expect(win.evicted_blocks > 300);
    try testing.expect(!win.is_complete());
    try testing.expectEqual(reference.last, win.tip_height().?);

    // First block's coinbase was evicted -> MUST be .outside_window, NEVER .absent!
    try testing.expectEqual(tx_window.LookupResult.outside_window, win.lookup(first_txid));
    // Explicit single-block fallback recovers first block's coinbase from source!
    const fb_first = (try tx_window.scan_block_for_tx_from(source, reference.first, first_txid)).?;
    try testing.expectEqual(reference.first, fb_first.location.height);

    // Tip block tx & raw bytes match source exactly!
    const tip_raw = try win.lookup_raw_from(source, last_txid);
    try testing.expect(tip_raw == .found);
    try testing.expectEqual(reference.last, tip_raw.found.location.height);
    try testing.expectEqual(last_auth, tip_raw.found.location.auth);
    if (sample_spend_op) |op| {
        const sp = win.lookup_spend(op);
        try testing.expect(sp == .found);
        try testing.expect(sp.found.spender.height >= sample_spend_h);
    }

    // Rebuilding tail directly from source covers the exact newest suffix and matches tip!
    var win2 = wmem.init(0xaaaa);
    try win2.rebuild_tail_from_source(source);
    win2.check_invariants();
    try testing.expectEqual(reference.last, win2.tip_height().?);
    try testing.expect(win2.block_count() >= 32);
    try testing.expectEqual(last_auth, win2.lookup(last_txid).found.auth);
}

test "seeded 300-step deterministic property oracle verifying Window vs full-history model" {
    const PropMem = WindowMemory(.{
        .per_bank = .{
            .blocks = 3,
            .entries = 12,
            .slots = 32,
            .spend_entries = 12,
            .spend_slots = 32,
        },
    });
    var wmem: PropMem = undefined;
    var win = wmem.init(0xdead_beef);

    var cat_entries: [64]catalog.Entry = undefined;
    var cat_bytes: [128 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);
    _ = try win.sync_from_catalog(&cat);

    // Small fixed pool of reusable tx templates & outpoints to force frequent duplicates & spends!
    var shared_tx_bufs: [6][256]u8 = undefined;
    var shared_txs: [6][]const u8 = undefined;
    var shared_ids: [6]digest.Ids = undefined;
    var shared_ops: [6]tx.OutPoint = undefined;
    for (0..6) |i| {
        shared_ops[i] = .{ .hash = @splat(@intCast(0x20 + i)), .index = @intCast(i % 2) };
        shared_txs[i] = try build_v5_tx(
            &shared_tx_bufs[i],
            shared_ops[i % 3], // intentional spend collisions across templates!
            10_000 + @as(u64, @intCast(i)),
            @intCast(0x51 + (i % 2)),
        );
        shared_ids[i] = try ids_of(shared_txs[i]);
    }
    // Make template 4 & 5 share the SAME txid with DIFFERENT auth digest!
    shared_txs[5] = try build_v5_tx(&shared_tx_bufs[5], shared_ops[4 % 3], 10_004, 0x52);
    shared_ids[5] = try ids_of(shared_txs[5]);
    try testing.expectEqual(shared_ids[4].txid, shared_ids[5].txid);
    try testing.expect(!std.mem.eql(u8, &shared_ids[4].auth, &shared_ids[5].auth));

    var rng = Random{ .state = 0x1234_5678_9abc_def0 };
    var cb_buf: [128]u8 = undefined;
    var blk_buf: [2048]u8 = undefined;
    var step_tag: u32 = 1;

    for (0..300) |_| {
        const op = rng.below(10);
        if (op < 6 and cat.height + 1 < 48) {
            // Append new block with 1..3 txs drawn from shared pool (forcing duplicates & spends).
            step_tag += 1;
            const cb = try build_v1_coinbase(&cb_buf, cat.height + 1, step_tag);
            const extra = rng.below(3);
            var list: [3][]const u8 = undefined;
            list[0] = cb;
            for (0..extra) |j| list[1 + j] = shared_txs[rng.below(6)];
            const raw = try build_regtest_block(
                &blk_buf,
                cat.tip(),
                9000 + step_tag,
                list[0 .. 1 + extra],
            );
            const p = try block.Parsed.parse(raw, .regtest);
            cat.publish(&p, raw);
            _ = try win.sync_from_catalog(&cat);
        } else if (op < 8 and cat.height > 0) {
            // Rewind (both shallow inside window and deep below window!).
            const target = rng.below(cat.height);
            cat.rewind(target);
            _ = try win.sync_from_catalog(&cat);
        } else if (op == 8 and cat.height > 0) {
            // Explicit tail rebuild.
            try win.rebuild_tail_from_catalog(&cat);
        } else {
            // No-op idempotent sync check.
            try testing.expectEqual(
                tx_window.SyncOutcome.up_to_date,
                try win.sync_from_catalog(&cat),
            );
        }

        win.check_invariants();
        try testing.expectEqual(cat.height, win.tip_height().?);
        try testing.expectEqual(cat.tip(), win.tip_hash().?);
        try testing.expectEqual(win.base_height() == 0, win.is_complete());

        // Cross-check every shared txid, wtxid, and spend against full-catalog oracle!
        for (0..6) |k| {
            const want_tx = try oracle_find_tx(&cat, shared_ids[k].txid);
            const got_tx = win.lookup(shared_ids[k].txid);
            switch (got_tx) {
                .found => |loc| {
                    const exp = want_tx.?;
                    try testing.expectEqual(exp.height, loc.height);
                    try testing.expectEqual(exp.tx_index, loc.tx_index);
                    try testing.expectEqual(exp.auth, loc.auth);
                },
                .absent => {
                    try testing.expect(win.is_complete());
                    try testing.expect(want_tx == null);
                },
                .outside_window => {
                    try testing.expect(!win.is_complete());
                    if (want_tx) |exp| try testing.expect(exp.height < win.base_height());
                },
            }

            // Full fallback MUST always match the oracle exactly!
            const fb = try win.lookup_raw_with_fallback(&cat, shared_ids[k].txid, cat.height + 1);
            if (want_tx) |exp| {
                try testing.expect(fb == .found);
                try testing.expectEqual(exp.height, fb.found.location.height);
                try testing.expectEqual(exp.auth, fb.found.location.auth);
            } else {
                try testing.expectEqual(tx_window.RawLookupResult.absent, fb);
            }

            // Wtx fallback MUST match newest-wins shadowing!
            const wfb = try win.lookup_wtx_raw_with_fallback(
                &cat,
                shared_ids[k].txid,
                shared_ids[k].auth,
                cat.height + 1,
            );
            if (want_tx) |exp| {
                if (std.mem.eql(u8, &exp.auth, &shared_ids[k].auth)) {
                    try testing.expect(wfb == .found);
                    try testing.expectEqual(exp.height, wfb.found.location.height);
                } else {
                    try testing.expectEqual(tx_window.RawLookupResult.absent, wfb);
                }
            } else {
                try testing.expectEqual(tx_window.RawLookupResult.absent, wfb);
            }
        }

        // Cross-check spends against full-catalog oracle!
        for (0..3) |s| {
            const want_sp = try oracle_find_spend(&cat, shared_ops[s]);
            const got_sp = try win.lookup_spend_with_fallback(&cat, shared_ops[s], cat.height + 1);
            if (want_sp) |exp| {
                try testing.expect(got_sp == .found);
                try testing.expectEqual(exp.spender.height, got_sp.found.spender.height);
                try testing.expectEqual(exp.spender.tx_index, got_sp.found.spender.tx_index);
                try testing.expectEqual(exp.input_index, got_sp.found.input_index);
            } else {
                try testing.expectEqual(tx_window.SpendLookupResult.absent, got_sp);
            }
        }
    }
}

fn oracle_find_tx(cat: *const catalog.Catalog, txid: c.Hash) !?tx_lookup.Location {
    var h: u32 = cat.height + 1;
    while (h > 0) {
        h -= 1;
        if (try tx_window.scan_block_for_tx(cat, h, txid)) |hit| return hit.location;
    }
    return null;
}

fn oracle_find_spend(cat: *const catalog.Catalog, prev: tx.OutPoint) !?tx_lookup.SpendLocation {
    var h: u32 = cat.height + 1;
    while (h > 0) {
        h -= 1;
        if (try tx_window.scan_block_for_spend(cat, h, prev)) |hit| return hit;
    }
    return null;
}
