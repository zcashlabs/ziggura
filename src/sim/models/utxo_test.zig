//! Independent known-answer, shrinking, class-preservation, u64 seed-wrap, negative-guard,
//! and seeded property tests for `src/sim/models/utxo.zig`.
//!
//! Provenance & licenses:
//! - Clean-room Zig test suite for `zakura-zig`.
//! - Independently verifies BLAKE2b-256 (`"ZcashUtxoEntry01"`) modular `u256` commitments,
//!   Bitcoin Core / `zcashd` `GetBogoSize` (`50 + script.len`, MIT), and ZIP 273 namespace `9`
//!   (`34`-byte PQ lock, MIT).

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const Blake2b256 = std.crypto.hash.blake2.Blake2b256;
const c = @import("../../common/root.zig").codec;
const headers = @import("../../consensus/root.zig").headers;
const idx = @import("../../state/root.zig").index;
const ledger = @import("../../state/root.zig").ledger;
const utxo_stats = @import("../../state/root.zig").utxo_stats;
const model = @import("utxo.zig");

const CountingAllocator = struct {
    child: std.mem.Allocator,
    alloc_calls: u32 = 0,

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        assert(self.alloc_calls <= 16);
        assert(@sizeOf(CountingAllocator) > 0);
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc_cb,
                .resize = resize_cb,
                .remap = remap_cb,
                .free = free_cb,
            },
        };
    }

    fn alloc_cb(
        ctx: *anyopaque,
        len: usize,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(len > 0);
        self.alloc_calls += 1;
        assert(self.alloc_calls <= 16);
        return self.child.rawAlloc(len, alignment, ret_addr);
    }

    fn resize_cb(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0 and new_len > 0);
        return self.child.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remap_cb(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0 and new_len > 0);
        return self.child.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn free_cb(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0 and self.alloc_calls > 0);
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

fn manual_entry_u256(
    ns: u8,
    txid: c.Hash,
    vout: u32,
    height: u32,
    coinbase: bool,
    amount: i64,
    script: []const u8,
) u256 {
    assert(ns == 0 or (ns == 9 and script.len == 34));
    assert(amount >= 0);
    var key: [37]u8 = undefined;
    key[0] = ns;
    @memcpy(key[1..33], &txid);
    std.mem.writeInt(u32, key[33..37], vout, .little);
    var meta: [13]u8 = undefined;
    std.mem.writeInt(u32, meta[0..4], height, .little);
    meta[4] = @intFromBool(coinbase);
    std.mem.writeInt(i64, meta[5..13], amount, .little);
    var h = Blake2b256.init(.{ .context = "ZcashUtxoEntry01".* });
    h.update(&key);
    h.update(&meta);
    h.update(script);
    var raw: [32]u8 = undefined;
    h.final(&raw);
    return std.mem.readInt(u256, &raw, .little);
}

test "utxo_model.run is deterministic, single-alloc, validates bounds, and wraps u64 seeds" {
    var f: model.Failure = .{};
    try testing.expectError(error.InvalidCaseCount, model.run(testing.allocator, 0, 0, &f));
    try testing.expectError(
        error.InvalidCaseCount,
        model.run(testing.allocator, 0, model.max_cases + 1, &f),
    );

    var counter = CountingAllocator{ .child = testing.allocator };
    const r1 = try model.run(counter.allocator(), 0x5500, 64, &f);
    // Strictly one startup Runner allocation across all 64 cases.
    try testing.expectEqual(@as(u32, 1), counter.alloc_calls);
    try testing.expectEqual(@as(u64, 0x5500), r1.seed);
    try testing.expectEqual(@as(u32, 64), r1.cases);
    try testing.expect(r1.steps >= 64 * 6);
    try testing.expect(f.detail == null);

    const r2 = try model.run(testing.allocator, 0x5500, 64, &f);
    try testing.expectEqualDeep(r1, r2);

    const r3 = try model.run(testing.allocator, 0x5501, 64, &f);
    try testing.expect(!std.mem.eql(u8, &r1.digest, &r3.digest));

    // Seed u64 wrap around maxInt(u64) -> 0 without overflow.
    const wrap_seed = std.math.maxInt(u64) - 2;
    const w1 = try model.run(testing.allocator, wrap_seed, 8, &f);
    const w2 = try model.run(testing.allocator, wrap_seed, 8, &f);
    try testing.expectEqualDeep(w1, w2);
    try testing.expectEqual(wrap_seed, w1.seed);
}

test "independent known-answer commitment, shared legacy+PQ txid, empty script, and non-UTXO skip" {
    const SmallMem = idx.Memory(.{
        .cells = 32,
        .changes = 16,
        .scripts = 512,
        .added_scripts = 256,
    });
    const imem = try testing.allocator.create(SmallMem);
    defer testing.allocator.destroy(imem);
    const chain = try headers.Chain.init(.regtest);
    var index = imem.init(chain.tip);
    var head = try ledger.State.init(.regtest, &index);

    var heads: [4]u32 = undefined;
    var cells: [8]utxo_stats.Entry = undefined;
    var stats: utxo_stats.Stats = undefined;
    try stats.init(&heads, &cells, 0x1234);
    try stats.sync(&head, &index);

    const tx_shared: c.Hash = @splat(0xaa);
    const tx_zero: c.Hash = @splat(0xbb);
    const pq_lock: [34]u8 = [_]u8{ 0, 1 } ++ [_]u8{0x7c} ** 32;
    const leg_script = &[_]u8{ 0x76, 0xa9, 0x14 };

    var k_pq = idx.outpoint(tx_shared, 0); // Same (txid, vout=0) in namespace 9 vs namespace 0!
    k_pq[0] = 9;
    const k_leg = idx.outpoint(tx_shared, 0);
    const k_empty = idx.outpoint(tx_zero, 7);

    // Block 1: shared txid across ns 0 + ns 9, empty-script 0-amount legacy UTXO, and tags 1..8.
    try index.begin(index.stamp);
    try index.insert(k_leg, .{
        .amount = 5_000_000_000,
        .height = 1,
        .coinbase = true,
        .script = leg_script,
    });
    try index.insert(k_pq, .{
        .amount = 1_234_567,
        .height = 1,
        .coinbase = false,
        .script = &pq_lock,
    });
    try index.insert(k_empty, .{ .amount = 0, .height = 1, .coinbase = false, .script = "" });
    try index.mark(idx.nullifier(.sapling, @splat(0x11)), 1);
    try index.mark(idx.anchor(.orchard, @splat(0x22)), 1);
    try index.mark(idx.sprout_nullifier(@splat(0x33)), 1);
    try index.insert_sprout_anchor(@splat(0x44), 1, "sprout-anchor-bytes");
    const tip1: c.Hash = @splat(0x01);
    index.publish(tip1);
    head.chain.height = 1;
    head.chain.tip = tip1;
    head.balances[0] = 5_001_234_567;

    try stats.sync(&head, &index);
    const info = try stats.get(&head, &index);
    try testing.expectEqual(@as(u32, 2), info.transactions);
    try testing.expectEqual(@as(u32, 3), info.txouts);
    try testing.expectEqual(@as(u32, 2), info.legacy_txouts);
    try testing.expectEqual(@as(u32, 1), info.pq_txouts);
    try testing.expectEqual(@as(u64, 3 + 34 + 0), info.script_bytes);
    try testing.expectEqual(@as(u64, 3 * 50 + 37), info.bogosize);
    try testing.expectEqual(@as(i64, 5_001_234_567), info.total_amount_zat);

    // Verify independent modular u256 commitment (order-independent across all 3 entries).
    const c1 = manual_entry_u256(0, tx_shared, 0, 1, true, 5_000_000_000, leg_script);
    const c2 = manual_entry_u256(9, tx_shared, 0, 1, false, 1_234_567, &pq_lock);
    const c3 = manual_entry_u256(0, tx_zero, 7, 1, false, 0, "");
    try testing.expectEqual(
        c1,
        model.independent_entry_u256(&k_leg, 1, true, 5_000_000_000, leg_script),
    );
    try testing.expectEqual(
        c2,
        model.independent_entry_u256(&k_pq, 1, false, 1_234_567, &pq_lock),
    );
    var want_commit: c.Hash = undefined;
    std.mem.writeInt(u256, &want_commit, c3 +% c1 +% c2, .little);
    try testing.expectEqualSlices(u8, &want_commit, &info.utxo_commitment);

    // Spend legacy output of shared txid -> tx_shared stays counted via PQ!
    try index.begin(index.stamp);
    _ = try index.spend(k_leg);
    const tip2: c.Hash = @splat(0x02);
    index.publish(tip2);
    head.chain.height = 2;
    head.chain.tip = tip2;
    head.balances[0] = 1_234_567;
    try stats.sync(&head, &index);
    const info2 = try stats.get(&head, &index);
    try testing.expectEqual(@as(u32, 2), info2.transactions);
    try testing.expectEqual(@as(u32, 2), info2.txouts);
    try testing.expectEqual(@as(u32, 1), info2.legacy_txouts);
    try testing.expectEqual(@as(u32, 1), info2.pq_txouts);
    std.mem.writeInt(u256, &want_commit, c2 +% c3, .little);
    try testing.expectEqualSlices(u8, &want_commit, &info2.utxo_commitment);
}

test "first-class shrinker minimizes injected shared-txid/undo/gap bugs and replays stably" {
    const cases = [_]struct { fault: model.Fault, seed: u64, max_min: u32 }{
        .{ .fault = .shared_txid_bug, .seed = 10, .max_min = 2 },
        .{ .fault = .undo_rebuild_bug, .seed = 100, .max_min = 2 },
        .{ .fault = .gap_sync_bug, .seed = 200, .max_min = 1 },
    };
    for (cases) |tc| {
        var fail: model.Failure = .{};
        try testing.expectError(
            error.PropertyFailed,
            model.run_with_fault(testing.allocator, tc.seed, 64, &fail, tc.fault),
        );
        try testing.expectEqual(model.FailureClass.injected_bug_a, fail.class);
        try testing.expect(fail.minimized >= 1 and fail.minimized <= tc.max_min);
        try testing.expect(fail.minimized < fail.steps);
        try testing.expect(fail.detail != null and fail.text().len > 0);

        // Exact isolated 1-case replay via fail.seed reproduces identical failure metadata & text.
        var replay: model.Failure = .{};
        try testing.expectError(
            error.PropertyFailed,
            model.run_with_fault(testing.allocator, fail.seed, 1, &replay, tc.fault),
        );
        try testing.expectEqual(fail.seed, replay.seed);
        try testing.expectEqual(fail.steps, replay.steps);
        try testing.expectEqual(fail.minimized, replay.minimized);
        try testing.expectEqual(fail.shrink_rounds, replay.shrink_rounds);
        try testing.expectEqualStrings(fail.text(), replay.text());
    }
}

test "shrinker preserves exact failure class and never slides from bug_a to bug_b" {
    const runner = try testing.allocator.create(model.Runner);
    defer testing.allocator.destroy(runner);
    try runner.init_in_place();
    runner.fault = .class_slide_guard;

    // 8-op trace where op 3 creates a shared legacy+PQ txid and op 4 triggers class_slide_guard
    // (.injected_bug_a). Dropping op 3 or simplifying its count 2->1 triggers .injected_bug_b,
    // which the shrinker MUST reject to preserve .injected_bug_a (exact 2-op minimal trace).
    var prog = model.Program{ .len = 8, .stats_seed = 42 };
    prog.ops[0] = .{ .kind = .noop_sync, .flag = false };
    prog.ops[1] = .{ .kind = .staged_discard, .mode = 0 };
    prog.ops[2] = .{ .kind = .publish_block, .mode = 2, .count = 1, .tx_sel = 3 };
    prog.ops[3] = .{ .kind = .publish_block, .mode = 4, .count = 2, .tx_sel = 1 };
    prog.ops[4] = .{ .kind = .noop_sync, .flag = true };
    prog.ops[5] = .{ .kind = .compact_resize, .flag = false };
    prog.ops[6] = .{ .kind = .generation_gap, .count = 2 };
    prog.ops[7] = .{ .kind = .fork_rebuild, .flag = false };

    try testing.expectEqual(model.FailureClass.injected_bug_a, runner.eval(&prog));
    const shrunk = model.shrink(runner, &prog, .injected_bug_a, 128);
    try testing.expectEqual(model.FailureClass.injected_bug_a, shrunk.class);
    try testing.expectEqual(@as(u32, 2), shrunk.minimized_steps);
    try testing.expectEqual(model.OpKind.publish_block, prog.ops[0].kind);
    try testing.expectEqual(model.OpKind.noop_sync, prog.ops[1].kind);
    try testing.expectEqual(model.FailureClass.injected_bug_a, runner.eval(&prog));
}

test "utxo_model.run passes 512 seeded cases across linear, staged, undo, gap, fork, and compact" {
    var f: model.Failure = .{};
    const r = try model.run(testing.allocator, 0, 512, &f);
    try testing.expectEqual(@as(u64, 0), r.seed);
    try testing.expectEqual(@as(u32, 512), r.cases);
    try testing.expect(r.steps >= 512 * 6);
    try testing.expect(f.detail == null);
    try testing.expect(!std.mem.eql(u8, &r.digest, &c.zero));
}
