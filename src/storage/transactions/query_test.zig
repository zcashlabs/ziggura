//! Deterministic tests for `query.zig` (`QueryIndex`, `ArchiveFilter`, `Memory`):
//! - Comptime drop-in API check against `service.zig`, `rpc/server.zig`, `rpc/query/root.zig`,
//!   `tx_relay`
//! - Capacity transitions (full historical -> sliding window + conservative archive filter, plus
//!   filter-disabled mode), proving zero false negatives for older duplicate txids and O(1)
//!   exclusion of fresh untrusted transactions without O(height) scans
//! - Reprioritized chain / forks: shallow reorg preserving archive, deep reorg resetting archive,
//!   bounded incremental `seed_archive_step`, and large jumps
//! - Explicit capacity failure atomicity: oversized single block, `TableFull` mid-rotation,
//!   out-of-sync catalog tip, invalid filter configs — verifying consistent derived state after
//!   every failure
//! - Old RPC paths parity: `lookup_with_block` with & without `blockhash`, shadowed duplicate
//!   in-block lookup, mapped `u64` catalog with journal holes, and NU8 v7 (legacy + PQ inputs)
//! - Real Mainnet `fixtures/nu7.zref` (401 blocks, loaded at runtime in tests only)
//! - Deterministic 250-step seeded property test verified against a full-catalog oracle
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
const svc_lookup = @import("query.zig");
const Random = @import("../../common/root.zig").seed.Random;

const QueryIndex = svc_lookup.QueryIndex;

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
    try tw.compact(1);
    try tw.put(&leg_prev.hash);
    try tw.int(u32, leg_prev.index);
    try tw.int(u32, 0xffff_ffff);
    try tw.compact(0);
    try tw.compact(1);
    try tw.put(&pq_prev.hash);
    try tw.int(u32, pq_prev.index);
    try tw.int(u32, 0xffff_ffff);
    try tw.compact(1);
    try tw.int(u64, 5_000);
    try tw.int(u8, v7.pq_format_0);
    try tw.int(u8, v7.pq_scheme_bonsai);
    try tw.put(&c.sha256d("v7-service-out"));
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

fn ids_of(raw_tx: []const u8) !digest.Ids {
    var r = try c.Reader.init(raw_tx);
    const bt = try block_tx.BlockTx.read(&r);
    return bt.ids();
}

test "comptime drop-in API contract and lightweight QueryIndex handle size" {
    comptime {
        const QI = svc_lookup.QueryIndex;
        assert(svc_lookup.Index == QI);
        assert(@sizeOf(QI) <= 512);
        const DefaultMem = svc_lookup.Memory(.{});
        _ = @as(*const fn (*DefaultMem, u64) QI, &DefaultMem.init);
        _ = @as(
            *const fn (*QI, *const catalog.Catalog) svc_lookup.Error!void,
            &QI.rebuild_from_catalog,
        );
        _ = @as(
            *const fn (*QI, *const catalog.Catalog, u32) svc_lookup.Error!void,
            &QI.append_from_catalog,
        );
        _ = @as(*const fn (*const QI) ?u32, &QI.tip_height);
        _ = @as(*const fn (*const QI) ?c.Hash, &QI.tip_hash);
        _ = @as(*const fn (*const QI, c.Hash) ?tx_lookup.Location, &QI.lookup);
        _ = @as(*const fn (*const QI, c.Hash, c.Hash) ?tx_lookup.Location, &QI.lookup_wtx);
        _ = @as(
            *const fn (*const QI, *const catalog.Catalog, c.Hash) svc_lookup.Error!?tx_lookup.RawTx,
            &QI.lookup_raw,
        );
        _ = @as(
            *const fn (
                *const QI,
                *const catalog.Catalog,
                c.Hash,
                ?c.Hash,
            ) svc_lookup.Error!tx_lookup.RawTx,
            &QI.lookup_with_block,
        );
        _ = @as(*const fn (*const QI, c.Hash) svc_lookup.Error!void, &QI.ensure_not_confirmed);
        _ = @as(*const fn (*const QI) *const tx_lookup.Index, &QI.newest_bank);
    }
}

test "capacity rollover, conservative archive admission exclusion, and old RPC paths" {
    // Tiny capacity: 2 blocks/bank => 4 blocks exact historical (0..3), then evicts on block 4
    // while absorbing evicted txids into a 1 KiB ArchiveFilter (8192 bits).
    const SmallMem = svc_lookup.Memory(.{
        .window = .{ .per_bank = .{ .blocks = 2, .entries = 8, .slots = 16 } },
        .archive_filter_bytes = 1024,
    });
    var mem: SmallMem = undefined;
    var qi = mem.init(0x1111);
    qi.check_invariants();

    // Empty index fails closed for both admission and chain-wide RPC lookup!
    try testing.expectEqual(
        svc_lookup.ConfirmStatus.cannot_exclude_history,
        qi.check_confirmed(@splat(1)),
    );
    try testing.expectError(error.CannotExcludeHistory, qi.ensure_not_confirmed(@splat(1)));

    var cat_entries: [16]catalog.Entry = undefined;
    var cat_bytes: [64 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);
    try testing.expectError(
        error.IndexOutOfSync,
        qi.lookup_with_block(&cat, @splat(1), null),
    );

    var txids: [11]c.Hash = undefined;
    const gen_raw = try cat.at(0);
    const gen_p = try block.Parsed.parse(gen_raw, .regtest);
    var gr = try c.Reader.init(gen_p.transactions);
    txids[0] = (try block_tx.BlockTx.read(&gr)).ids().txid;

    try qi.rebuild_from_catalog(&cat);
    try testing.expect(qi.is_complete());
    try testing.expect(qi.archive_covers_prefix());
    try testing.expectError(error.AlreadyConfirmed, qi.ensure_not_confirmed(txids[0]));
    try qi.ensure_not_confirmed(@splat(0xee));
    try testing.expectError(
        error.TransactionNotFound,
        qi.lookup_with_block(&cat, @splat(0xee), null),
    );

    // Append blocks 1..10 incrementally (forcing multiple bank rotations & archive absorptions).
    var cb_buf: [128]u8 = undefined;
    var tx_buf: [256]u8 = undefined;
    var blk_buf: [1024]u8 = undefined;
    for (1..11) |h_u| {
        const h: u32 = @intCast(h_u);
        const cb = try build_v1_coinbase(&cb_buf, h, 0);
        const sp = try build_v5_tx(&tx_buf, .{ .hash = txids[h - 1], .index = 0 }, 50_000, 0x51);
        txids[h] = (try ids_of(sp)).txid;
        const raw = try build_regtest_block(&blk_buf, cat.tip(), 1000 + h, &.{ cb, sp });
        const p = try block.Parsed.parse(raw, .regtest);
        cat.publish(&p, raw);
        try qi.append_from_catalog(&cat, h);
        qi.check_invariants();
    }

    // At height 10 with 2 blocks/bank: older=[8..9], newer=[10], base=8, archive covers [0..8).
    const st = qi.stats();
    try testing.expectEqual(@as(u32, 8), st.window.base_height);
    try testing.expectEqual(@as(u32, 10), st.window.tip_height.?);
    try testing.expect(!st.window.is_complete);
    try testing.expect(st.archive_enabled);
    try testing.expect(st.archive_covers_prefix);
    try testing.expectEqual(@as(u32, 8), st.archive_covered_until);
    try testing.expect(st.archive_inserted >= 15);

    // 1) Recent txs (heights 8..10): O(1) AlreadyConfirmed & O(1) lookup_with_block(null)!
    for (8..11) |h| {
        try testing.expectError(error.AlreadyConfirmed, qi.ensure_not_confirmed(txids[h]));
        const got = try qi.lookup_with_block(&cat, txids[h], null);
        try testing.expectEqual(@as(u32, @intCast(h)), got.location.height);
    }

    // 2) Evicted historical txs (heights 0..7):
    //    - ensure_not_confirmed MUST NEVER return ok (zero false negatives) -> CannotExcludeHistory
    //    - lookup_with_block(null) returns CannotExcludeHistory (NO O(height) scan!)
    //    - lookup_with_block(manual blockhash) succeeds via unrestricted single-block fallback!
    for (0..8) |h| {
        try testing.expectError(error.CannotExcludeHistory, qi.ensure_not_confirmed(txids[h]));
        try testing.expectError(
            error.CannotExcludeHistory,
            qi.lookup_with_block(&cat, txids[h], null),
        );
        const manual = try qi.lookup_with_block(&cat, txids[h], cat.entries[h].hash);
        try testing.expectEqual(@as(u32, @intCast(h)), manual.location.height);
        try testing.expectEqual(txids[h], manual.location.txid);
    }

    // 3) Fresh unknown txids: proven absent in O(1) via ArchiveFilter (zero disk scan)!
    var proven_absent: u32 = 0;
    for (0..32) |k| {
        var fresh: c.Hash = @splat(0);
        std.mem.writeInt(u32, fresh[0..4], 0x9000 + @as(u32, @intCast(k)), .little);
        if (qi.check_confirmed(fresh) == .absent) {
            proven_absent += 1;
            try qi.ensure_not_confirmed(fresh);
            try testing.expectError(
                error.TransactionNotFound,
                qi.lookup_with_block(&cat, fresh, null),
            );
        }
    }
    try testing.expect(proven_absent >= 28); // With 15 items in 8192 bits, FPR < 1e-6!

    // 4) Manual blockhash negative checks: unknown hash -> BlockNotFound; wrong block -> NotFound.
    try testing.expectError(
        error.BlockNotFound,
        qi.lookup_with_block(&cat, txids[0], @splat(0xab)),
    );
    try testing.expectError(
        error.TransactionNotFound,
        qi.lookup_with_block(&cat, txids[0], cat.entries[1].hash),
    );
    try testing.expectError(
        error.TransactionNotFound,
        qi.lookup_with_block(&cat, txids[0], cat.entries[9].hash),
    );

    // 5) Filter-disabled mode (`archive_filter_bytes = 0`): always fail-closed below window.
    const NoFilterMem = svc_lookup.Memory(.{
        .window = .{ .per_bank = .{ .blocks = 2, .entries = 8, .slots = 16 } },
        .archive_filter_bytes = 0,
    });
    var nf_mem: NoFilterMem = undefined;
    var nf = nf_mem.init(0x2222);
    try nf.rebuild_from_catalog(&cat);
    try testing.expect(!nf.archive.enabled());
    try testing.expect(!nf.archive_covers_prefix());
    try testing.expectError(error.CannotExcludeHistory, nf.ensure_not_confirmed(@splat(0xee)));
    try testing.expectError(
        error.CannotExcludeHistory,
        nf.lookup_with_block(&cat, @splat(0xee), null),
    );
    // Manual blockhash STILL works when archive filter is disabled!
    const nf_old = try nf.lookup_with_block(&cat, txids[0], cat.entries[0].hash);
    try testing.expectEqual(@as(u32, 0), nf_old.location.height);
}

test "reprioritized chain: shallow reorg preserves archive, deep reorg resets + seed_archive_step" {
    const Mem = svc_lookup.Memory(.{
        .window = .{ .per_bank = .{ .blocks = 2, .entries = 8, .slots = 16 } },
        .archive_filter_bytes = 1024,
    });
    var mem: Mem = undefined;
    var qi = mem.init(0x3333);

    var cat_entries: [20]catalog.Entry = undefined;
    var cat_bytes: [64 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);
    try qi.rebuild_from_catalog(&cat);

    var cb_buf: [128]u8 = undefined;
    var tx_buf: [256]u8 = undefined;
    var blk_buf: [1024]u8 = undefined;
    var chain_a_tx: [10]c.Hash = undefined;

    for (1..10) |h_u| {
        const h: u32 = @intCast(h_u);
        const cb = try build_v1_coinbase(&cb_buf, h, 100);
        const prev = tx.OutPoint{ .hash = @splat(@intCast(h)), .index = 0 };
        const sp = try build_v5_tx(&tx_buf, prev, 20_000, 0x51);
        chain_a_tx[h] = (try ids_of(sp)).txid;
        const raw = try build_regtest_block(&blk_buf, cat.tip(), 2000 + h, &.{ cb, sp });
        const p = try block.Parsed.parse(raw, .regtest);
        cat.publish(&p, raw);
        _ = try qi.sync_from_catalog(&cat);
    }
    try testing.expectEqual(@as(u32, 6), qi.base_height());
    try testing.expect(qi.archive_covers_prefix());

    // 1) Shallow reorg (rewind catalog to 7 >= base 6, extend with fork 8', 9'):
    //    Archive covering [0..6) MUST stay valid and complete!
    cat.rewind(7);
    const cb8f = try build_v1_coinbase(&cb_buf, 8, 200);
    const sp8f = try build_v5_tx(&tx_buf, .{ .hash = @splat(0x88), .index = 0 }, 25_000, 0x51);
    const tx8f = (try ids_of(sp8f)).txid;
    const raw8f = try build_regtest_block(&blk_buf, cat.tip(), 3008, &.{ cb8f, sp8f });
    const p8f = try block.Parsed.parse(raw8f, .regtest);
    cat.publish(&p8f, raw8f);
    const shallow_res = try qi.sync_from_catalog(&cat);
    try testing.expect(shallow_res == .appended or shallow_res == .rotated);
    try testing.expect(qi.archive_covers_prefix());
    try testing.expectError(error.AlreadyConfirmed, qi.ensure_not_confirmed(tx8f));
    try testing.expectError(error.CannotExcludeHistory, qi.ensure_not_confirmed(chain_a_tx[2]));
    qi.check_invariants();

    // 2) Deep reorg (rewind catalog to 2 < base 6, extend competing fork 3'..10' with brand-new
    //    tx `fork_tx3` at height 3', which sits BELOW the new tail window base=7!):
    cat.rewind(2);
    var fork_tx3: c.Hash = undefined;
    for (3..11) |h_u| {
        const h: u32 = @intCast(h_u);
        const cb = try build_v1_coinbase(&cb_buf, h, 300);
        const prev = tx.OutPoint{ .hash = @splat(@intCast(0x50 + h)), .index = 0 };
        const sp = try build_v5_tx(&tx_buf, prev, 30_000, 0x52);
        if (h == 3) fork_tx3 = (try ids_of(sp)).txid;
        const raw = try build_regtest_block(&blk_buf, cat.tip(), 4000 + h, &.{ cb, sp });
        const p = try block.Parsed.parse(raw, .regtest);
        cat.publish(&p, raw);
    }
    try testing.expectEqual(tx_window.SyncOutcome.rebuilt_tail, try qi.sync_from_catalog(&cat));
    try testing.expectEqual(@as(u32, 7), qi.base_height());
    try testing.expectEqual(@as(u32, 10), qi.tip_height().?);
    // Archive was reset so `fork_tx3` at height 3' can NEVER suffer a false negative!
    try testing.expect(!qi.archive_covers_prefix());
    try testing.expectEqual(@as(u32, 0), qi.archive.covered_until);
    try testing.expectError(error.CannotExcludeHistory, qi.ensure_not_confirmed(fork_tx3));

    // 3) Bounded incremental `seed_archive_step` populates [0..7) in chunks of 3 blocks!
    try testing.expectEqual(@as(u32, 4), try qi.seed_archive_step(&cat, 3));
    try testing.expect(!qi.archive_covers_prefix());
    try testing.expectEqual(@as(u32, 1), try qi.seed_archive_step(&cat, 3));
    try testing.expect(!qi.archive_covers_prefix());
    try testing.expectEqual(@as(u32, 0), try qi.seed_archive_step(&cat, 3));
    try testing.expect(qi.archive_covers_prefix());
    try testing.expectEqual(@as(u32, 7), qi.archive.covered_until);

    // Now `fork_tx3` (evicted on the new fork!) is in `archive` -> CannotExcludeHistory,
    // fresh unknown txid -> proven absent in O(1), manual blockhash -> exact RawTx!
    try testing.expectError(error.CannotExcludeHistory, qi.ensure_not_confirmed(fork_tx3));
    try qi.ensure_not_confirmed(@splat(0xf9));
    const got_fork3 = try qi.lookup_with_block(&cat, fork_tx3, cat.entries[3].hash);
    try testing.expectEqual(@as(u32, 3), got_fork3.location.height);
    qi.check_invariants();
}

test "explicit capacity failures and invalid configs leave consistent derived state" {
    // 1) Invalid ArchiveFilter sizes (non-power-of-two or < 64 bytes) fail closed.
    var bad_small: [32]u8 = undefined;
    var bad_odd: [96]u8 = undefined;
    try testing.expectError(error.InvalidConfig, svc_lookup.ArchiveFilter.init(&bad_small, 1));
    try testing.expectError(error.InvalidConfig, svc_lookup.ArchiveFilter.init(&bad_odd, 1));

    // 2) Tiny bank where `entries = 4, slots = 4` (max_load = 3!):
    //    - A 5-tx block fails `EntryCapacity` BEFORE touching `older` or `archive`.
    //    - A 4-unique-tx block fails `TableFull` mid-rotation while leaving `newer` + `archive`
    //      100% consistent (`archive.covered_until == window.base_height()`).
    const TightMem = svc_lookup.Memory(.{
        .window = .{ .per_bank = .{ .blocks = 2, .entries = 4, .slots = 4 } },
        .archive_filter_bytes = 128,
    });
    var mem: TightMem = undefined;
    var qi = mem.init(0x4444);

    var cat_entries: [10]catalog.Entry = undefined;
    var cat_bytes: [32 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);
    try qi.rebuild_from_catalog(&cat);

    var cb_bufs: [5][128]u8 = undefined;
    var blk_buf: [2048]u8 = undefined;
    for (1..4) |h_u| {
        const h: u32 = @intCast(h_u);
        const cb = try build_v1_coinbase(&cb_bufs[0], h, 1);
        const raw = try build_regtest_block(&blk_buf, cat.tip(), 5000 + h, &.{cb});
        const p = try block.Parsed.parse(raw, .regtest);
        cat.publish(&p, raw);
        try qi.append_from_catalog(&cat, h);
    }
    // Now older = [0..1], newer = [2..3] (full!), archive.covered_until = 0.
    try testing.expectEqual(@as(u32, 0), qi.base_height());
    try testing.expectEqual(@as(u32, 3), qi.tip_height().?);

    // Oversized 5-tx block (> entries=4) fails BEFORE modifying older or archive!
    var five: [5][]const u8 = undefined;
    for (0..5) |i| five[i] = try build_v1_coinbase(&cb_bufs[i], 4, @intCast(i));
    const raw5 = try build_regtest_block(&blk_buf, cat.tip(), 5004, &five);
    const p5 = try block.Parsed.parse(raw5, .regtest);
    try testing.expectError(error.EntryCapacity, qi.append_block(4, &p5, raw5));
    try testing.expectEqual(@as(u32, 0), qi.base_height());
    try testing.expectEqual(@as(u32, 0), qi.archive.covered_until);
    qi.check_invariants();

    // 4-unique-tx block passes `entries=4` preflight, rotates & absorbs [0..1] into archive,
    // then hits `TableFull` (`max_load(4) == 3`), leaving `[2..3]` + `archive=[0..2)` intact!
    var four: [4][]const u8 = undefined;
    for (0..4) |i| four[i] = try build_v1_coinbase(&cb_bufs[i], 4, @intCast(10 + i));
    const raw4 = try build_regtest_block(&blk_buf, cat.tip(), 5005, &four);
    const p4 = try block.Parsed.parse(raw4, .regtest);
    try testing.expectError(error.TableFull, qi.append_block(4, &p4, raw4));
    qi.check_invariants();
    try testing.expectEqual(@as(u32, 2), qi.base_height());
    try testing.expectEqual(@as(u32, 3), qi.tip_height().?);
    try testing.expect(qi.archive_covers_prefix());
    try testing.expectEqual(@as(u32, 2), qi.archive.covered_until);

    // Appending a normal 1-tx block at height 4 right after the failure succeeds cleanly!
    const ok4_cb = try build_v1_coinbase(&cb_bufs[0], 4, 99);
    const ok4_raw = try build_regtest_block(&blk_buf, cat.tip(), 5006, &.{ok4_cb});
    const ok4_p = try block.Parsed.parse(ok4_raw, .regtest);
    cat.publish(&ok4_p, ok4_raw);
    try qi.append_from_catalog(&cat, 4);
    qi.check_invariants();
    try testing.expectEqual(@as(u32, 4), qi.tip_height().?);

    // Out-of-sync check: advance catalog to 5 without syncing qi -> lookup_with_block(null)
    // returns IndexOutOfSync, while manual blockhash for height 5 STILL resolves cleanly!
    const cb5 = try build_v1_coinbase(&cb_bufs[0], 5, 101);
    const txid5 = (try ids_of(cb5)).txid;
    const raw5b = try build_regtest_block(&blk_buf, cat.tip(), 5007, &.{cb5});
    const p5b = try block.Parsed.parse(raw5b, .regtest);
    cat.publish(&p5b, raw5b);
    try testing.expectError(
        error.IndexOutOfSync,
        qi.lookup_with_block(&cat, txid5, null),
    );
    const explicit5 = try qi.lookup_with_block(&cat, txid5, cat.entries[5].hash);
    try testing.expectEqual(@as(u32, 5), explicit5.location.height);
}

test "mapped u64 catalog with holes, shadowed duplicates, and NU8 v7 manual RPC lookup" {
    var backing: [32 * 1024]u8 = @splat(0xaa);
    const genesis = block.genesis(.regtest);
    const g_off: u64 = 64;
    @memcpy(backing[g_off..][0..genesis.len], genesis);

    var entries: [8]catalog.Entry = undefined;
    var cat = try catalog.Catalog.init_mapped(.regtest, &entries, &backing, g_off);

    const leg_prev = tx.OutPoint{ .hash = @splat(0x11), .index = 0 };
    const pq_prev = tx.OutPoint{ .hash = @splat(0x22), .index = 1 };
    var v7_buf: [512]u8 = undefined;
    const v7_raw = try build_v7_spend(&v7_buf, leg_prev, pq_prev);
    const v7_ids = try ids_of(v7_raw);
    const cb_v7 = @embedFile("../../testdata/v7/v7-vec-4.bin");

    // Duplicate v5 txid at height 2 (will stay in window) and height 4 (shadows height 2!).
    var v5_old_buf: [256]u8 = undefined;
    var v5_new_buf: [256]u8 = undefined;
    const dup_prev = tx.OutPoint{ .hash = @splat(0x77), .index = 0 };
    const v5_old = try build_v5_tx(&v5_old_buf, dup_prev, 15_000, 0x51);
    const v5_new = try build_v5_tx(&v5_new_buf, dup_prev, 15_000, 0x52);
    const v5_old_ids = try ids_of(v5_old);
    const v5_new_ids = try ids_of(v5_new);
    try testing.expectEqual(v5_old_ids.txid, v5_new_ids.txid);

    var cursor: u64 = cat.used + 256;
    var blk_buf: [2048]u8 = undefined;
    var cb_buf: [128]u8 = undefined;

    const specs = [_][]const []const u8{
        &.{ cb_v7, v7_raw }, // height 1 (evicted below window!)
        &.{ try build_v1_coinbase(&cb_buf, 2, 1), v5_old }, // height 2 (in window, shadowed!)
        &.{try build_v1_coinbase(&cb_buf, 3, 1)}, // height 3
        &.{ try build_v1_coinbase(&cb_buf, 4, 1), v5_new }, // height 4 (tip, shadows height 2!)
    };
    for (specs, 1..) |tx_list, h_u| {
        const t = 6000 + @as(u32, @intCast(h_u));
        const raw = try build_regtest_block(&blk_buf, cat.tip(), t, tx_list);
        @memcpy(backing[@intCast(cursor)..][0..raw.len], raw);
        const p = try block.Parsed.parse(raw, .regtest);
        try cat.reserve_mapped(&p, raw.len, cursor);
        cat.publish_mapped(&p, cursor, raw.len);
        cursor += raw.len + 173;
    }

    const Mem = svc_lookup.Memory(.{
        .window = .{ .per_bank = .{ .blocks = 2, .entries = 8, .slots = 16 } },
        .archive_filter_bytes = 256,
    });
    var mem: Mem = undefined;
    var qi = mem.init(0x5555);
    for (0..5) |h| try qi.append_from_catalog(&cat, @intCast(h));
    qi.check_invariants();

    // Height 1 (v7 block) was evicted into archive!
    try testing.expectEqual(@as(u32, 2), qi.base_height());
    try testing.expectError(error.CannotExcludeHistory, qi.ensure_not_confirmed(v7_ids.txid));
    const got_v7 = try qi.lookup_with_block(&cat, v7_ids.txid, cat.entries[1].hash);
    try testing.expectEqualSlices(u8, v7_raw, got_v7.bytes);
    try testing.expectEqual(v7_ids.auth, got_v7.location.auth);

    // Shadowed duplicate: chain-wide lookup returns height 4 (`v5_new`); manual blockhash for
    // height 2 returns height 2 (`v5_old`)!
    const top_v5 = try qi.lookup_with_block(&cat, v5_old_ids.txid, null);
    try testing.expectEqual(@as(u32, 4), top_v5.location.height);
    try testing.expectEqual(v5_new_ids.auth, top_v5.location.auth);
    const old_v5 = try qi.lookup_with_block(&cat, v5_old_ids.txid, cat.entries[2].hash);
    try testing.expectEqual(@as(u32, 2), old_v5.location.height);
    try testing.expectEqual(v5_old_ids.auth, old_v5.location.auth);
}

test "real Mainnet fixtures/nu7.zref streamed through QueryIndex with wtx and archive safety" {
    const recording = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(recording);

    const Nu7WinMem = svc_lookup.Memory(.{
        .window = .{
            .per_bank = .{ .blocks = 32, .entries = 512, .slots = 1024 },
        },
        .archive_filter_bytes = 64 * 1024,
    });
    const mem = try testing.allocator.create(Nu7WinMem);
    defer testing.allocator.destroy(mem);
    var qi = mem.init(0x7777);

    var reader = try reference.Reader.init(recording);
    var first_txid: c.Hash = undefined;
    var first_body: []const u8 = undefined;
    var last_loc: tx_lookup.Location = undefined;

    for (0..reference.count) |i| {
        const rec = try reader.next();
        const h: u32 = reference.first + @as(u32, @intCast(i));
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        try qi.append_block(h, &parsed, rec.bytes);
        qi.check_invariants();
        if (i == 0) {
            first_txid = qi.block_entry(h, 0).?.txid;
            first_body = rec.bytes;
        }
        if (i == reference.count - 1) {
            last_loc = qi.block_entry(h, 0).?;
        }
    }

    // Partial recording starts at height 3_543_291 (> 0), so archive_covers_prefix MUST remain
    // false (never falsely claiming 0..3_543_290 was archived!).
    try testing.expect(!qi.is_complete());
    try testing.expect(!qi.archive_covers_prefix());
    try testing.expectEqual(reference.last, qi.tip_height().?);
    try testing.expectError(error.CannotExcludeHistory, qi.ensure_not_confirmed(first_txid));
    try testing.expectError(error.AlreadyConfirmed, qi.ensure_not_confirmed(last_loc.txid));
    try testing.expectEqual(
        last_loc.height,
        qi.lookup_wtx(last_loc.txid, last_loc.auth).?.height,
    );
    try testing.expect(qi.newest_bank().lookup(last_loc.txid) != null);
}

test "seeded 250-step deterministic property oracle: zero false negatives across reorgs and RPC" {
    const PropMem = svc_lookup.Memory(.{
        .window = .{ .per_bank = .{ .blocks = 3, .entries = 12, .slots = 32 } },
        .archive_filter_bytes = 512,
    });
    var mem: PropMem = undefined;
    var qi = mem.init(0x8888);

    var cat_entries: [64]catalog.Entry = undefined;
    var cat_bytes: [128 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);
    try qi.rebuild_from_catalog(&cat);

    var pool_bufs: [8][256]u8 = undefined;
    var pool_txs: [8][]const u8 = undefined;
    var pool_ids: [8]digest.Ids = undefined;
    for (0..8) |i| {
        pool_txs[i] = try build_v5_tx(
            &pool_bufs[i],
            .{ .hash = @splat(@intCast(0x30 + i)), .index = 0 },
            10_000 + @as(u64, @intCast(i)),
            0x51,
        );
        pool_ids[i] = try ids_of(pool_txs[i]);
    }

    var rng = Random{ .state = 0xfeed_face_cafe_0001 };
    var cb_buf: [128]u8 = undefined;
    var blk_buf: [2048]u8 = undefined;
    var seq: u32 = 1;

    for (0..250) |_| {
        const op = rng.below(10);
        if (op < 6 and cat.height + 1 < 48) {
            seq += 1;
            const cb = try build_v1_coinbase(&cb_buf, cat.height + 1, seq);
            const extra = rng.below(3);
            var list: [3][]const u8 = undefined;
            list[0] = cb;
            for (0..extra) |j| list[1 + j] = pool_txs[rng.below(8)];
            const raw = try build_regtest_block(
                &blk_buf,
                cat.tip(),
                9000 + seq,
                list[0 .. 1 + extra],
            );
            const p = try block.Parsed.parse(raw, .regtest);
            cat.publish(&p, raw);
            _ = try qi.sync_from_catalog(&cat);
        } else if (op < 8 and cat.height > 0) {
            cat.rewind(rng.below(cat.height));
            _ = try qi.sync_from_catalog(&cat);
        } else if (op == 8 and !qi.archive_covers_prefix()) {
            _ = try qi.seed_archive_step(&cat, 2);
        } else {
            try qi.rebuild_from_catalog(&cat);
        }

        qi.check_invariants();
        try testing.expectEqual(cat.height, qi.tip_height().?);

        for (0..8) |k| {
            const want = try oracle_find_tx(&cat, pool_ids[k].txid);
            const status = qi.check_confirmed(pool_ids[k].txid);
            switch (status) {
                .confirmed => |loc| {
                    try testing.expectEqual(want.?.height, loc.height);
                    try testing.expectEqual(want.?.tx_index, loc.tx_index);
                },
                .absent => {
                    // Soundness guarantee: ZERO false negatives EVER!
                    try testing.expect(want == null);
                },
                .cannot_exclude_history => {
                    // Only possible when base_height > 0 (evicted hit, filter FP, or unseeded).
                    try testing.expect(!qi.is_complete());
                    if (want) |exp| try testing.expect(exp.height < qi.base_height());
                },
            }

            // Explicit manual blockhash RPC lookup ALWAYS finds any confirmed block `want`!
            if (want) |exp| {
                const rpc_hit = try qi.lookup_with_block(
                    &cat,
                    pool_ids[k].txid,
                    cat.entries[exp.height].hash,
                );
                try testing.expectEqual(exp.height, rpc_hit.location.height);
                try testing.expectEqual(exp.tx_index, rpc_hit.location.tx_index);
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
