//! Oracle, edge-case, real-fixture (`fixtures/nu7.zref`), and seeded property tests for
//! `utxo_stats.zig` cross-checked bit-for-bit against `rpc_control.compute_txoutset_info`.
const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const digest = @import("../chain/root.zig").digest;
const block = @import("../consensus/root.zig").block;
const headers = @import("../consensus/root.zig").headers;
const idx = @import("index/root.zig");
const compact = @import("index/compact.zig");
const resize = @import("index/resize.zig");
const ledger = @import("ledger.zig");
const journal = @import("../storage/root.zig").journal;
const node = @import("../node/root.zig").host;
const regtest = @import("../node/root.zig").regtest;
const reference = @import("../testing/root.zig").reference;
const rpc_control = @import("../rpc/root.zig").control;
const seed_rng = @import("../common/root.zig").seed;
const v7_pq = @import("v7/post_quantum.zig");
const utxo_stats = @import("utxo_stats.zig");

const Stats = utxo_stats.Stats;
const Entry = utxo_stats.Entry;

fn Mem(comptime cells: u32, comptime chg: u32, comptime scr: u32, comptime add: u32) type {
    return idx.Memory(.{ .cells = cells, .changes = chg, .scripts = scr, .added_scripts = add });
}
const SmallMem = Mem(16, 16, 4096, 1024);
const MedMem = Mem(1024, 512, 65536, 8192);
const BigMem = Mem(2048, 512, 65536, 8192);

const pq_lock: [v7_pq.pq_lock_bytes]u8 = [_]u8{ 0, 1 } ++ [_]u8{0xab} ** 32;
const sentinel: u8 = 0x5a;
const never: u64 = std.math.maxInt(u32);

fn pq_key(txid: c.Hash, vout: u32) idx.Key {
    var k = idx.outpoint(txid, vout);
    k[0] = v7_pq.pq_utxo_namespace;
    assert(k[0] == 9 and std.mem.readInt(u32, k[33..37], .little) == vout);
    assert(std.mem.eql(u8, k[1..33], &txid));
    return k;
}

fn tag_hash(personal: *const [16]u8, tag: u64) c.Hash {
    var raw: [8]u8 = undefined;
    std.mem.writeInt(u64, &raw, tag, .little);
    const h = c.digest(personal, .{&raw});
    assert(h.len == 32);
    assert(!std.mem.eql(u8, &h, &c.zero));
    return h;
}

fn tip_hash(tag: u64) c.Hash {
    return tag_hash("UtxoStatsTestTip", tag);
}
fn txid_for(tag: u64) c.Hash {
    return tag_hash("UtxoStatsTestTx!", tag);
}
fn make_coin(amount: i64, height: u32, coinbase: bool, script: []const u8) idx.Coin {
    assert(amount >= 0 and amount <= c.max_money);
    assert(script.len <= c.max_block);
    return .{ .amount = amount, .height = height, .coinbase = coinbase, .script = script };
}

fn expect_matches_oracle(
    work: *rpc_control.Workspace,
    stats: *const Stats,
    head: *const ledger.State,
    index: *const idx.Index,
) !rpc_control.TxOutSetInfo {
    const got = try stats.get(head, index);
    const want = try rpc_control.compute_txoutset_info(work, head, index);
    try testing.expectEqualDeep(want, got);
    assert(got.txouts == got.legacy_txouts + got.pq_txouts);
    assert(got.transactions <= got.txouts);
    return got;
}

fn expect_tail_untouched(cells: []const Entry, start_idx: usize) !void {
    assert(start_idx <= cells.len);
    const tail = std.mem.sliceAsBytes(cells[start_idx..]);
    for (tail) |b| try testing.expectEqual(sentinel, b);
    assert(tail.len == (cells.len - start_idx) * @sizeOf(Entry));
}

fn advance_synthetic(head: *ledger.State, index: *idx.Index, delta_zat: i64, tag: u64) void {
    assert(index.state == .preparing);
    const next_tip = tip_hash(tag);
    index.publish(next_tip);
    head.chain.height += 1;
    head.chain.tip = next_tip;
    head.balances[0] += delta_zat;
    assert(head.balances[0] >= 0);
}

fn find_colliding_vout(txid: c.Hash, target_slot: u32, table_len: usize) u32 {
    const mask: u32 = @intCast(table_len - 1);
    assert(std.math.isPowerOfTwo(table_len));
    assert(target_slot < table_len);
    for (0..100_000) |i| {
        const vout: u32 = @intCast(i);
        const k = idx.outpoint(txid, vout);
        const h: u32 = @truncate(std.hash.Wyhash.hash(0, &k));
        if ((h & mask) == target_slot) return vout;
    }
    unreachable;
}

test "utxo_stats: real node.Trial linear blocks, fork switch, rollback, and stale rejection" {
    const alloc = testing.allocator;
    const work = try alloc.create(rpc_control.Workspace);
    defer alloc.destroy(work);
    work.init();
    const mem = try alloc.create(node.Trial.Memory);
    defer alloc.destroy(mem);
    var staged: [64 * 1024]u8 = undefined;
    var durable: [64 * 1024]u8 = undefined;
    var disk = journal.FaultStore.init(&staged, &durable);
    var host: node.Trial = undefined;
    try host.open(mem, &disk, .regtest, @splat(1), never);

    var heads: [64]u32 = undefined;
    var cells: [64]Entry = undefined;
    @memset(std.mem.sliceAsBytes(&cells), sentinel);
    var stats: Stats = undefined;
    try stats.init(&heads, &cells, 0x1234_5678);
    try expect_tail_untouched(&cells, 0);
    try testing.expectError(error.NotSynced, stats.get(&host.head, &host.index));

    try stats.sync(&host.head, &host.index);
    try testing.expect(stats.rebuilds == 1 and stats.incremental_updates == 0);
    const g = try expect_matches_oracle(work, &stats, &host.head, &host.index);
    try testing.expectEqual(@as(u32, 0), g.txouts);
    try stats.sync(&host.head, &host.index);
    try testing.expect(stats.rebuilds == 1 and stats.incremental_updates == 0);

    var cand_buf: [512]u8 = undefined;
    for (1..6) |h| {
        const cand = try regtest.candidate(&host.head, .{ .nonce = h, .tag = h * 7 }, &cand_buf);
        _ = try host.accept(cand, never);
        try testing.expectError(error.StaleStats, stats.get(&host.head, &host.index));
        try stats.sync(&host.head, &host.index);
        try testing.expect(stats.rebuilds == 1 and stats.incremental_updates == h);
        const info = try expect_matches_oracle(work, &stats, &host.head, &host.index);
        try testing.expectEqual(@as(u32, @intCast(h)), info.txouts);
    }
    try expect_tail_untouched(&cells, 5);

    const lease = try host.open_fork(2, never);
    for (1..6) |i| {
        const fork = try host.candidate(lease);
        const p = regtest.Params{ .nonce = 90 + i, .tag = 300 + i };
        try host.extend_fork(lease, try regtest.candidate(&fork.head, p, &cand_buf), never);
    }
    _ = try host.select_fork(lease);
    try testing.expectError(error.StaleStats, stats.get(&host.head, &host.index));
    try stats.sync(&host.head, &host.index);
    try testing.expectEqual(@as(u64, 2), stats.rebuilds);
    const post_fork = try expect_matches_oracle(work, &stats, &host.head, &host.index);
    try testing.expectEqual(@as(u32, 7), post_fork.height);

    const extra = try regtest.candidate(&host.head, .{ .nonce = 777, .tag = 888 }, &cand_buf);
    _ = try host.accept(extra, never);
    try stats.sync(&host.head, &host.index);
    try testing.expect(stats.rebuilds == 2 and stats.incremental_updates == 6);
    _ = try expect_matches_oracle(work, &stats, &host.head, &host.index);
    try host.rollback(3, never);
    try stats.sync(&host.head, &host.index);
    try testing.expectEqual(@as(u64, 3), stats.rebuilds);
    try testing.expectEqual(@as(u32, 3), (try expect_matches_oracle(
        work,
        &stats,
        &host.head,
        &host.index,
    )).height);
    try expect_tail_untouched(&cells, 8);
}

test "utxo_stats: legacy+PQ shared txid, same-slot replace, free-list reuse, full-cap swap" {
    const alloc = testing.allocator;
    const work = try alloc.create(rpc_control.Workspace);
    defer alloc.destroy(work);
    work.init();
    const imem = try alloc.create(SmallMem);
    defer alloc.destroy(imem);
    const chain = try headers.Chain.init(.regtest);
    var index = imem.init(chain.tip);
    var head = try ledger.State.init(.regtest, &index);

    var heads: [8]u32 = undefined;
    var cells: [16]Entry = undefined;
    @memset(std.mem.sliceAsBytes(&cells), sentinel);
    var stats: Stats = undefined;
    try stats.init(&heads, &cells, 0xfeed_beef);
    try stats.sync(&head, &index);

    // Block 1: shared txid `tx_a` has BOTH legacy vout 0 and PQ vout 1 + intra-block spend + tags.
    const tx_a = txid_for(1);
    const k_leg = idx.outpoint(tx_a, 0);
    const k_pq = pq_key(tx_a, 1);
    const k_intra = idx.outpoint(txid_for(99), 0);
    try index.begin(index.stamp);
    try index.insert(k_leg, make_coin(500, 1, false, &.{0x51}));
    try index.insert(k_pq, make_coin(700, 1, false, &pq_lock));
    try index.insert(k_intra, make_coin(999, 1, false, &.{0x52}));
    _ = try index.spend(k_intra);
    try index.mark(idx.nullifier(.sapling, txid_for(500)), 1);
    try index.insert_sprout_anchor(txid_for(501), 1, "frontier");
    advance_synthetic(&head, &index, 1_200, 1);
    try stats.sync(&head, &index);
    const b1 = try expect_matches_oracle(work, &stats, &head, &index);
    try testing.expect(b1.transactions == 1 and b1.txouts == 2);
    try testing.expect(b1.legacy_txouts == 1 and b1.pq_txouts == 1);

    // Block 2: force exact same-slot replacement of `k_leg` with `k_rep` (`tx_a` stays via PQ).
    var leg_slot: u32 = std.math.maxInt(u32);
    for (index.table, 0..) |*cell, i| {
        if (cell.tag == .present and std.mem.eql(u8, &cell.key, &k_leg)) leg_slot = @intCast(i);
    }
    try testing.expect(leg_slot < index.table.len);
    const tx_b = txid_for(2);
    const k_rep = idx.outpoint(tx_b, find_colliding_vout(tx_b, leg_slot, index.table.len));
    try index.begin(index.stamp);
    _ = try index.spend(k_leg);
    try index.insert(k_rep, make_coin(900, 2, true, &.{ 0x51, 0x52 }));
    advance_synthetic(&head, &index, 400, 2);
    var saw_same_slot = false;
    for (index.writes[0..index.changed]) |w| {
        const both = w.cell.tag == .present and index.table[w.slot].tag == .present;
        if (w.slot == leg_slot and both) saw_same_slot = true;
    }
    try testing.expect(saw_same_slot);
    try stats.sync(&head, &index);
    try testing.expect(stats.rebuilds == 1 and stats.incremental_updates == 2);
    const b2 = try expect_matches_oracle(work, &stats, &head, &index);
    try testing.expectEqual(@as(u32, 2), b2.transactions);

    // Block 3 & 4: free `tx_a`, then reuse its slot from `free_head` without growing `used_high`.
    try index.begin(index.stamp);
    _ = try index.spend(k_pq);
    advance_synthetic(&head, &index, -700, 3);
    try stats.sync(&head, &index);
    try testing.expect(stats.free_head != 0 and stats.used_high == 2);
    _ = try expect_matches_oracle(work, &stats, &head, &index);

    try index.begin(index.stamp);
    try index.insert(pq_key(txid_for(3), 0), make_coin(333, 4, false, &pq_lock));
    advance_synthetic(&head, &index, 333, 4);
    try stats.sync(&head, &index);
    try testing.expect(stats.free_head == 0 and stats.used_high == 2);
    _ = try expect_matches_oracle(work, &stats, &head, &index);
    try expect_tail_untouched(&cells, 2);

    // Full-capacity swap (`cells.len == 2`): subtract-old-first frees `tx_b` for `tx_d`.
    var tiny_heads: [4]u32 = undefined;
    var tiny_cells: [2]Entry = undefined;
    var tiny: Stats = undefined;
    try tiny.init(&tiny_heads, &tiny_cells, 42);
    try tiny.sync(&head, &index);
    try index.begin(index.stamp);
    _ = try index.spend(k_rep);
    try index.insert(idx.outpoint(txid_for(4), 0), make_coin(111, 5, false, &.{0x6a}));
    advance_synthetic(&head, &index, 111 - 900, 5);
    try tiny.sync(&head, &index);
    try testing.expect(tiny.rebuilds == 1 and tiny.incremental_updates == 1);
    _ = try expect_matches_oracle(work, &tiny, &head, &index);
}

test "utxo_stats: compaction, resize, and non-contiguous multi-block jumps rebuild cleanly" {
    const alloc = testing.allocator;
    const work = try alloc.create(rpc_control.Workspace);
    defer alloc.destroy(work);
    work.init();
    const m1 = try alloc.create(MedMem);
    defer alloc.destroy(m1);
    const m2 = try alloc.create(MedMem);
    defer alloc.destroy(m2);
    const mbig = try alloc.create(BigMem);
    defer alloc.destroy(mbig);

    const chain = try headers.Chain.init(.regtest);
    var index = m1.init(chain.tip);
    var spare = m2.init(c.zero);
    var bigger = mbig.init(c.zero);
    var head = try ledger.State.init(.regtest, &index);
    var heads: [32]u32 = undefined;
    var cells: [64]Entry = undefined;
    var stats: Stats = undefined;
    try stats.init(&heads, &cells, 999);
    try stats.sync(&head, &index);

    const k1 = idx.outpoint(txid_for(10), 0);
    const k2 = pq_key(txid_for(11), 0);
    try index.begin(index.stamp);
    try index.insert(k1, make_coin(1000, 1, false, "abc"));
    try index.insert(k2, make_coin(2000, 1, false, &pq_lock));
    advance_synthetic(&head, &index, 3000, 10);
    try stats.sync(&head, &index);
    try testing.expectEqual(@as(u64, 1), stats.incremental_updates);

    try compact.compact(&index, &spare);
    try stats.sync(&head, &index);
    try testing.expectEqual(@as(u64, 2), stats.rebuilds);
    _ = try expect_matches_oracle(work, &stats, &head, &index);

    try index.begin(index.stamp);
    _ = try index.spend(k1);
    advance_synthetic(&head, &index, -1000, 11);
    try stats.sync(&head, &index);
    try testing.expect(stats.rebuilds == 2 and stats.incremental_updates == 2);
    _ = try expect_matches_oracle(work, &stats, &head, &index);

    try resize.resize(&index, &bigger);
    try stats.sync(&head, &bigger);
    try testing.expectEqual(@as(u64, 3), stats.rebuilds);
    _ = try expect_matches_oracle(work, &stats, &head, &bigger);

    for (12..14) |t| {
        try bigger.begin(bigger.stamp);
        const coin = make_coin(50, @intCast(t), false, &.{0x51});
        try bigger.insert(idx.outpoint(txid_for(t), 0), coin);
        advance_synthetic(&head, &bigger, 50, t);
    }
    try testing.expectError(error.StaleStats, stats.get(&head, &bigger));
    try stats.sync(&head, &bigger);
    try testing.expectEqual(@as(u64, 4), stats.rebuilds);
    _ = try expect_matches_oracle(work, &stats, &head, &bigger);
}

test "utxo_stats: config errors, capacity, max_probes=256, corrupt index, poison and rebuild" {
    const alloc = testing.allocator;
    const work = try alloc.create(rpc_control.Workspace);
    defer alloc.destroy(work);
    work.init();

    var bad_heads: [8]u32 = undefined;
    var bad_cells: [8]Entry = undefined;
    const bad_h_ptr: [*]u32 = &bad_heads;
    const bad_c_ptr: [*]Entry = &bad_cells;
    var s: Stats = undefined;
    try testing.expectError(error.InvalidConfig, s.init(bad_heads[0..0], &bad_cells, 1));
    try testing.expectError(error.InvalidConfig, s.init(bad_heads[0..3], &bad_cells, 1));
    const over_h = bad_h_ptr[0 .. utxo_stats.max_heads + 1];
    try testing.expectError(error.InvalidConfig, s.init(over_h, &bad_cells, 1));
    try testing.expectError(error.InvalidConfig, s.init(&bad_heads, bad_cells[0..0], 1));
    const over_c = bad_c_ptr[0 .. utxo_stats.max_entries + 1];
    try testing.expectError(error.InvalidConfig, s.init(&bad_heads, over_c, 1));
    var shared: [20]u32 align(@alignOf(Entry)) = undefined;
    const alias_cells: []Entry = std.mem.bytesAsSlice(Entry, std.mem.sliceAsBytes(&shared));
    try testing.expectError(error.InvalidConfig, s.init(shared[0..4], alias_cells[0..2], 1));

    const imem = try alloc.create(MedMem);
    defer alloc.destroy(imem);
    const chain = try headers.Chain.init(.regtest);
    var index = imem.init(chain.tip);
    var head = try ledger.State.init(.regtest, &index);
    var h2: [4]u32 = undefined;
    var c1: [1]Entry = undefined;
    try s.init(&h2, &c1, 7);
    try s.sync(&head, &index);

    try index.begin(index.stamp);
    try index.insert(idx.outpoint(txid_for(1), 0), make_coin(10, 1, false, &.{0x51}));
    advance_synthetic(&head, &index, 10, 1);
    try s.sync(&head, &index);

    try index.begin(index.stamp);
    try index.insert(idx.outpoint(txid_for(2), 0), make_coin(20, 2, false, &.{0x51}));
    advance_synthetic(&head, &index, 20, 2);
    try testing.expectError(error.CapacityExceeded, s.sync(&head, &index));
    try testing.expect(s.poisoned);
    try testing.expectError(error.Poisoned, s.get(&head, &index));
    try index.begin(index.stamp);
    _ = try index.spend(idx.outpoint(txid_for(2), 0));
    advance_synthetic(&head, &index, -20, 3);
    try s.sync(&head, &index);
    try testing.expect(!s.poisoned);
    _ = try expect_matches_oracle(work, &s, &head, &index);

    // BalanceMismatch, NodeStopped, IndexOutOfSync, bad PQ script len, bad live count fail closed.
    head.balances[0] += 1;
    try testing.expectError(error.BalanceMismatch, s.get(&head, &index));
    try testing.expectError(error.BalanceMismatch, s.sync(&head, &index));
    try testing.expect(s.poisoned);
    head.balances[0] -= 1;
    try s.sync(&head, &index);

    try index.begin(index.stamp);
    try testing.expectError(error.NodeStopped, s.get(&head, &index));
    index.discard();

    var bad_pq = index;
    var bad_pq_head = head;
    try bad_pq.begin(bad_pq.stamp);
    try bad_pq.insert(pq_key(txid_for(3), 0), make_coin(5, 4, false, "short"));
    advance_synthetic(&bad_pq_head, &bad_pq, 5, 4);
    try testing.expectError(error.CorruptIndex, s.sync(&bad_pq_head, &bad_pq));
    try testing.expect(s.poisoned);
    try bad_pq.undo_last(bad_pq.stamp);
    try s.sync(&head, &index);
    var bad_live = index;
    bad_live.live += 1;
    try testing.expectError(error.CorruptIndex, s.get(&head, &bad_live));
    try testing.expectError(error.CorruptIndex, s.sync(&head, &bad_live));
    try testing.expect(s.poisoned);
    var bad_tip = head;
    bad_tip.chain.tip = tip_hash(7777);
    try testing.expectError(error.IndexOutOfSync, s.sync(&bad_tip, &index));
    try s.sync(&head, &index);
    try testing.expect(!s.poisoned);

    // Exact `max_probes = 256` single-bucket boundary: 256 succeeds, 257 fails with ProbeLimit.
    const pmem = try alloc.create(MedMem);
    defer alloc.destroy(pmem);
    var p_idx = pmem.init(chain.tip);
    var p_head = try ledger.State.init(.regtest, &p_idx);
    var single_head: [1]u32 = undefined;
    var probe_cells: [260]Entry = undefined;
    var ps: Stats = undefined;
    try ps.init(&single_head, &probe_cells, 55);
    try p_idx.begin(p_idx.stamp);
    for (0..utxo_stats.max_probes) |i| {
        try p_idx.insert(idx.outpoint(txid_for(1_000 + i), 0), make_coin(1, 1, false, &.{0x51}));
    }
    advance_synthetic(&p_head, &p_idx, utxo_stats.max_probes, 100);
    try ps.sync(&p_head, &p_idx);
    const p256 = try expect_matches_oracle(work, &ps, &p_head, &p_idx);
    try testing.expectEqual(utxo_stats.max_probes, p256.transactions);

    try p_idx.begin(p_idx.stamp);
    try p_idx.insert(idx.outpoint(txid_for(9_999), 0), make_coin(1, 2, false, &.{0x51}));
    advance_synthetic(&p_head, &p_idx, 1, 101);
    try testing.expectError(error.ProbeLimit, ps.sync(&p_head, &p_idx));
    try testing.expect(ps.poisoned);
    try testing.expectError(error.Poisoned, ps.get(&p_head, &p_idx));
}

test "utxo_stats: real Mainnet NU7 transactions from fixtures/nu7.zref and seeded property fuzz" {
    const alloc = testing.allocator;
    const work = try alloc.create(rpc_control.Workspace);
    defer alloc.destroy(work);
    work.init();
    const zref = try std.fs.cwd().readFileAlloc(alloc, "fixtures/nu7.zref", reference.file_size);
    defer alloc.free(zref);
    var reader = try reference.Reader.init(zref);

    const imem = try alloc.create(BigMem);
    defer alloc.destroy(imem);
    const chain = try headers.Chain.init(.mainnet);
    var index = imem.init(chain.tip);
    var head = try ledger.State.init(.mainnet, &index);
    var heads: [256]u32 = undefined;
    var cells: [512]Entry = undefined;
    var stats: Stats = undefined;
    try stats.init(&heads, &cells, 0x2026_0001);
    try stats.sync(&head, &index);

    var live_keys: [256]idx.Key = undefined;
    var live_amts: [256]i64 = undefined;
    var live_count: usize = 0;

    for (0..8) |b_i| {
        const rec = try reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tr = try c.Reader.init(parsed.transactions);
        try index.begin(index.stamp);
        var delta: i64 = 0;
        for (0..parsed.count) |ti| {
            const t = try tx.Tx.read(&tr);
            const id = digest.ids(&t).txid;
            var r_out = try c.Reader.init(t.outputs);
            for (0..t.output_count) |vi| {
                const vout = try tx.Output.read(&r_out);
                if (live_count < 180 and vout.script.len <= 128) {
                    const key = idx.outpoint(id, @intCast(vi));
                    const coin = make_coin(vout.value, @intCast(b_i + 1), ti == 0, vout.script);
                    index.insert(key, coin) catch break;
                    delta += vout.value;
                    live_keys[live_count] = key;
                    live_amts[live_count] = vout.value;
                    live_count += 1;
                }
            }
        }
        if (live_count >= 4) {
            live_count -= 1;
            _ = try index.spend(live_keys[live_count]);
            delta -= live_amts[live_count];
        }
        advance_synthetic(&head, &index, delta, 500 + b_i);
        try stats.sync(&head, &index);
        try testing.expectEqual(@as(u64, 1), stats.rebuilds);
        _ = try expect_matches_oracle(work, &stats, &head, &index);
    }

    const smem = try alloc.create(BigMem);
    defer alloc.destroy(smem);
    var spare = smem.init(c.zero);
    var rng = seed_rng.Random{ .state = 0x9e37_79b9_7f4a_7c15 };
    for (0..32) |step| {
        try index.begin(index.stamp);
        var delta: i64 = 0;
        const ops = 1 + rng.below(5);
        for (0..ops) |_| {
            if (live_count > 0 and rng.below(2) == 0) {
                const pick: usize = @intCast(rng.below(@intCast(live_count)));
                _ = try index.spend(live_keys[pick]);
                delta -= live_amts[pick];
                live_count -= 1;
                live_keys[pick] = live_keys[live_count];
                live_amts[pick] = live_amts[live_count];
            } else if (live_count < live_keys.len) {
                const is_pq = rng.below(2) == 1;
                const tid = txid_for(2000 + rng.below(24));
                const vout: u32 = @intCast(rng.below(64));
                const key = if (is_pq) pq_key(tid, vout) else idx.outpoint(tid, vout);
                const amt: i64 = @intCast(1 + rng.below(10_000));
                const scr: []const u8 = if (is_pq) &pq_lock else &.{ 0x51, @intCast(step) };
                index.insert(key, make_coin(amt, @intCast(10 + step), false, scr)) catch continue;
                delta += amt;
                live_keys[live_count] = key;
                live_amts[live_count] = amt;
                live_count += 1;
            }
        }
        advance_synthetic(&head, &index, delta, 1_000 + step);
        if (step % 9 == 4) try compact.compact(&index, &spare);
        try stats.sync(&head, &index);
        _ = try expect_matches_oracle(work, &stats, &head, &index);
    }
}
