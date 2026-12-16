const std = @import("std");
const c = @import("../../common/root.zig").codec;
const addr = @import("../../chain/root.zig").address;
const journal = @import("../journal.zig");
const t = @import("types.zig");
const dir_store = @import("dir_store.zig");
const live = @import("live.zig");
const seg = @import("segment.zig");
const man = @import("manifest.zig");

const DummyTxidCtx = struct {
    txids: []const c.Hash,
    pub fn get_txid(self: *const DummyTxidCtx, tx_ord: u32) t.Error!c.Hash {
        if (tx_ord >= self.txids.len) return error.CorruptIndex;
        return self.txids[tx_ord];
    }
    pub fn height_of_tx_ord(_: *const DummyTxidCtx, tx_ord: u32) t.Error!u32 {
        return tx_ord + 1;
    }
};

fn test_limits() t.Limits {
    return .{
        .op_buckets = 64,
        .addr_buckets = 64,
        .live_coins = 512,
        .live_addrs = 256,
        .mem_events = 256,
        .undo_entries = 256,
        .blocks = 512,
        .tail_txids = 512,
        .mem_spents = 256,
        .segment_cut_events = 64,
        .enable_spent_index = true,
        .enable_compaction = true,
    };
}

test "LiveArena tracks zero-valued UTXOs, unaddressed coins, and frees on utxo_count == 0" {
    const limits = test_limits();
    const bytes_len = try t.needed_bytes(limits);
    const backing = try std.testing.allocator.alloc(u8, bytes_len);
    defer std.testing.allocator.free(backing);
    const storage = try t.bind(backing, limits);

    var arena = live.LiveArena.init(storage, 0x1234_5678);
    var txids: [4]c.Hash = undefined;
    for (&txids, 0..) |*h, i| h.* = @splat(@intCast(i + 1));
    const ctx = DummyTxidCtx{ .txids = &txids };

    const alice = addr.AddrKey.from_p2pkh(@splat(0xaa));
    const pq_bob = addr.AddrKey.from_pq(0, 1, @splat(0xbb));

    // Insert 0-zat coin + 500-zat coin for Alice, 1000-zat PQ coin for Bob, 250-zat unaddressed.
    try arena.insert_coin(&txids[0], 0, 0, 0, alice);
    try arena.insert_coin(&txids[0], 0, 1, 500, alice);
    try arena.insert_coin(&txids[1], 1, 0, 1_000, pq_bob);
    try arena.insert_coin(&txids[1], 1, 1, 250, null);

    try std.testing.expectEqual(@as(u64, 500), try arena.live_balance_of(alice));
    try std.testing.expectEqual(@as(u64, 1_000), try arena.live_balance_of(pq_bob));
    try std.testing.expectEqual(@as(u64, 1_750), arena.total_live_balance);
    try std.testing.expectEqual(@as(u64, 250), arena.unaddressed_balance);
    try std.testing.expectEqual(@as(u32, 2), arena.addr_live);

    // Spend Alice's 500-zat coin: balance becomes 0, but 0-zat UTXO still keeps Alice live!
    const sp1 = try arena.spend_coin(&txids[0], 1, &ctx);
    try std.testing.expectEqual(@as(u64, 500), sp1.value_zat);
    try std.testing.expect(sp1.key.?.eql(alice));
    try std.testing.expectEqual(@as(u32, 2), arena.addr_live);
    var utxos: [8]t.UtxoHit = undefined;
    var count: u32 = 0;
    try arena.collect_utxos(alice, &ctx, &ctx, &utxos, &count);
    try std.testing.expectEqual(@as(u32, 1), count);
    try std.testing.expectEqual(@as(u64, 0), utxos[0].value_zat);

    // Spend Alice's 0-zat coin: now utxo_count == 0 -> LiveAddr is freed!
    const sp0 = try arena.spend_coin(&txids[0], 0, &ctx);
    try std.testing.expectEqual(@as(u64, 0), sp0.value_zat);
    try std.testing.expectEqual(@as(u32, 1), arena.addr_live);

    // Spend unaddressed coin: total_live_balance drops to 1000, unaddressed_balance == 0.
    const sp_u = try arena.spend_coin(&txids[1], 1, &ctx);
    try std.testing.expectEqual(@as(?addr.AddrKey, null), sp_u.key);
    try std.testing.expectEqual(@as(u64, 0), arena.unaddressed_balance);
    try std.testing.expectEqual(@as(u64, 1_000), arena.total_live_balance);
}

test "Segment build, lookup, deterministic 5-way adjacent merge, and corruption check" {
    const jid: journal.JournalId = @splat(0x42);
    const alice = addr.AddrKey.from_p2pkh(@splat(0x11));
    const pq_carol = addr.AddrKey.from_pq(0, 1, @splat(0x33));

    var seg_bufs: [5][4096]u8 align(8) = undefined;
    var views: [5]seg.View = undefined;
    var prev_hash: c.Hash = c.zero;

    for (0..5) |i| {
        const h: u32 = @intCast(i + 1);
        const last_hash: c.Hash = @splat(@intCast(i + 10));
        var events = [_]t.MemEvent{
            .{
                .key = pq_carol,
                .tx_ord = h * 2,
                .io_and_dir = 0,
                .height = h,
                .value_zat = 100 * (i + 1),
            },
            .{
                .key = alice,
                .tx_ord = h * 2,
                .io_and_dir = 0,
                .height = h,
                .value_zat = 500,
            },
            .{
                .key = alice,
                .tx_ord = h * 2 + 1,
                .io_and_dir = t.posting_debit_bit | 0,
                .height = h,
                .value_zat = 200,
            },
        };
        var spents = [_]t.SpentRecord{
            .{ .create_tx_ord = h * 2, .vout = 0, .spend_tx_ord = h * 2 + 1, .vin = 0 },
        };
        const built = try seg.build(.{
            .version = seg.format_version,
            .network = .regtest,
            .level = 0,
            .journal_id = jid,
            .start_height = h,
            .end_height = h,
            .start_tx_ord = h * 2,
            .end_tx_ord = h * 2 + 2,
            .first_parent_hash = prev_hash,
            .last_block_hash = last_hash,
            .legacy_dict_count = 0,
            .pq_dict_count = 0,
            .posting_count = 0,
            .spent_count = 0,
        }, &events, &spents, &seg_bufs[i]);
        views[i] = try seg.open(built.bytes, .regtest, jid, built.digest);
        prev_hash = last_hash;
    }

    var merged_buf: [16384]u8 align(8) = undefined;
    const merged = try seg.merge_adjacent(&views, 1, &merged_buf);
    const mview = try seg.open(merged.bytes, .regtest, jid, merged.digest);
    try std.testing.expectEqual(@as(u8, 1), mview.header.level);
    try std.testing.expectEqual(@as(u32, 1), mview.header.start_height);
    try std.testing.expectEqual(@as(u32, 5), mview.header.end_height);

    const a_hit = seg.lookup_dict(&mview, alice) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 10), a_hit.count);
    try std.testing.expectEqual(@as(u64, 2_500), a_hit.received_zat);
    try std.testing.expectEqual(@as(i64, 1_500), a_hit.net_delta_zat);

    const c_hit = seg.lookup_dict(&mview, pq_carol) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 5), c_hit.count);
    try std.testing.expectEqual(@as(u64, 1_500), c_hit.received_zat);

    // Range query [tx_ord 4..8) on Alice returns heights 2 and 3 (4 postings).
    const sub = try seg.posting_range(&mview, a_hit, 4, 8);
    try std.testing.expectEqual(@as(usize, 4), sub.len);

    // Spent record lookup succeeds after merge.
    const sp = seg.lookup_spent(&mview, 6, 0) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 7), sp.spend_tx_ord);

    // Single-bit flip fails closed with CorruptIndex.
    merged_buf[seg.header_bytes] ^= 0x01;
    try std.testing.expectError(
        error.CorruptIndex,
        seg.open(merged.bytes, .regtest, jid, merged.digest),
    );
}

test "Verbatim snapshot and FaultDirStore survive torn writes, orphans, and disk budget" {
    const limits = test_limits();
    const backing = try std.testing.allocator.alloc(u8, try t.needed_bytes(limits));
    defer std.testing.allocator.free(backing);
    const backing2 = try std.testing.allocator.alloc(u8, try t.needed_bytes(limits));
    defer std.testing.allocator.free(backing2);

    var arena1 = live.LiveArena.init(try t.bind(backing, limits), 0xfeed_face);
    var arena2 = live.LiveArena.init(try t.bind(backing2, limits), 0x1111_2222);

    const txid: c.Hash = @splat(0x77);
    const alice = addr.AddrKey.from_p2pkh(@splat(0x99));
    try arena1.insert_coin(&txid, 5, 2, 12_345, alice);

    const jid: journal.JournalId = @splat(0x55);
    const cut_hash: c.Hash = @splat(0x88);

    const staged = try std.testing.allocator.alloc(u8, dir_store.max_fault_files * 65_536);
    defer std.testing.allocator.free(staged);
    const durable = try std.testing.allocator.alloc(u8, dir_store.max_fault_files * 65_536);
    defer std.testing.allocator.free(durable);
    var store = dir_store.FaultDirStore.init(staged, durable);

    const io_buf = try std.testing.allocator.alloc(u8, 65_536);
    defer std.testing.allocator.free(io_buf);

    const snap = try man.encode_snapshot(&arena1, .regtest, jid, 10, cut_hash, 6, io_buf);
    try store.write_atomic(man.snapshot_filename, snap.bytes);

    // Inject torn write on subsequent update and reboot: prior durable snapshot survives.
    store.torn_write_len = 32;
    try std.testing.expectError(
        error.StoreIo,
        store.write_atomic(man.snapshot_filename, snap.bytes),
    );
    store.crash_and_reboot();

    const loaded = try store.read_file(man.snapshot_filename, io_buf);
    try man.decode_snapshot(loaded, .regtest, jid, 10, cut_hash, 6, snap.digest, &arena2);
    try std.testing.expectEqual(@as(u64, 12_345), try arena2.live_balance_of(alice));
    try std.testing.expectEqual(arena1.salt, arena2.salt);

    // Disk budget guard stops writes cleanly before overflowing.
    store.disk_budget_bytes = store.total_staged_bytes() + 16;
    try std.testing.expectError(
        error.DiskBudgetExceeded,
        store.write_atomic("overbudget.bin", snap.bytes),
    );
}
