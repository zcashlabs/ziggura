//! Deterministic property, shrinking, topology, conflict, capacity, auth-ID, expiry,
//! reorg/rollback, and real Mainnet `fixtures/nu7.zref` tests for `src/sim/models/txpool.zig`.
//!
//! Provenance & licenses:
//! - Real Mainnet v4/v5/v6 transactions loaded at runtime in tests only from
//!   `fixtures/nu7.zref` via `src/audit/reference.zig`.
//! - Zcash v4/v5/v6 wire formats, ZIP 203/239/244/229 semantics: Zcash Protocol
//!   Specification (CC-BY-SA-4.0 / MIT).

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const idx = @import("../../state/root.zig").index;
const block = @import("../../consensus/root.zig").block;
const txpool = @import("../../mempool/root.zig").pool;
const reference = @import("../../audit/root.zig").reference;
const model = @import("txpool.zig");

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
        assert(memory.len > 0);
        assert(new_len > 0);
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
        assert(memory.len > 0);
        assert(new_len > 0);
        return self.child.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn free_cb(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0);
        assert(self.alloc_calls > 0);
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

test "txpool_model.run is deterministic, zero-hot-path-alloc, and validates case bounds" {
    var f: model.Failure = .{};
    try testing.expectError(error.InvalidCaseCount, model.run(testing.allocator, 0, 0, &f));
    try testing.expectError(
        error.InvalidCaseCount,
        model.run(testing.allocator, 0, model.max_cases + 1, &f),
    );

    var counter = CountingAllocator{ .child = testing.allocator };
    const r1 = try model.run(counter.allocator(), 0x7700, 40, &f);
    // Strictly one startup Runner allocation across all 40 cases (zero hot-path allocations).
    try testing.expectEqual(@as(u32, 1), counter.alloc_calls);
    try testing.expectEqual(@as(u64, 0x7700), r1.seed);
    try testing.expectEqual(@as(u32, 40), r1.cases);
    try testing.expect(r1.steps >= 40 * 12);
    try testing.expect(f.detail == null);

    const r2 = try model.run(testing.allocator, 0x7700, 40, &f);
    try testing.expectEqualDeep(r1, r2);

    const r3 = try model.run(testing.allocator, 0x7701, 40, &f);
    try testing.expect(!std.mem.eql(u8, &r1.digest, &r3.digest));
}

test "first-class shrinker minimizes injected confirm/reorg/auth bugs and replays stably" {
    // 1. Same-block ancestor+descendant confirm bug: shrinks to minimal 3-op trace.
    var f1: model.Failure = .{};
    try testing.expectError(
        error.PropertyFailed,
        model.run_with_fault(testing.allocator, 10, 64, &f1, .confirm_same_block_bug),
    );
    try testing.expectEqual(model.FailureClass.injected_bug_a, f1.class);
    try testing.expectEqual(@as(u32, 3), f1.minimized);
    try testing.expect(f1.minimized < f1.steps);
    try testing.expect(f1.detail != null and f1.text().len > 0);

    var r1: model.Failure = .{};
    try testing.expectError(
        error.PropertyFailed,
        model.run_with_fault(testing.allocator, f1.seed, 1, &r1, .confirm_same_block_bug),
    );
    try testing.expectEqual(f1.seed, r1.seed);
    try testing.expectEqual(f1.steps, r1.steps);
    try testing.expectEqual(f1.minimized, r1.minimized);
    try testing.expectEqual(f1.shrink_rounds, r1.shrink_rounds);
    try testing.expectEqualStrings(f1.text(), r1.text());

    // 2. Reorg disconnected-branch replay bug: shrinks to minimal 3-op trace.
    var f2: model.Failure = .{};
    try testing.expectError(
        error.PropertyFailed,
        model.run_with_fault(testing.allocator, 100, 64, &f2, .reorg_replay_bug),
    );
    try testing.expectEqual(model.FailureClass.injected_bug_a, f2.class);
    try testing.expectEqual(@as(u32, 3), f2.minimized);

    var r2: model.Failure = .{};
    try testing.expectError(
        error.PropertyFailed,
        model.run_with_fault(testing.allocator, f2.seed, 1, &r2, .reorg_replay_bug),
    );
    try testing.expectEqualStrings(f2.text(), r2.text());

    // 3. Auth-variant bug: shrinks to minimal 2-op trace.
    var f3: model.Failure = .{};
    try testing.expectError(
        error.PropertyFailed,
        model.run_with_fault(testing.allocator, 200, 64, &f3, .auth_variant_bug),
    );
    try testing.expectEqual(model.FailureClass.injected_bug_a, f3.class);
    try testing.expectEqual(@as(u32, 2), f3.minimized);

    var r3: model.Failure = .{};
    try testing.expectError(
        error.PropertyFailed,
        model.run_with_fault(testing.allocator, f3.seed, 1, &r3, .auth_variant_bug),
    );
    try testing.expectEqualStrings(f3.text(), r3.text());
}

test "shrinker preserves exact failure class and never slides from bug_a to bug_b" {
    const runner = try testing.allocator.create(model.Runner);
    defer testing.allocator.destroy(runner);
    runner.fault = .class_slide_guard;

    // 10-op trace: contains root -> child -> same-block confirm (.injected_bug_a),
    // surrounded by noise. Dropping child would trigger .injected_bug_b (2 ops),
    // which the shrinker MUST reject to preserve .injected_bug_a (exact 3 ops).
    var prog = model.Program{ .len = 10 };
    prog.ops[0] = .{ .kind = .expire_height, .arg = 2 };
    prog.ops[1] = .{ .kind = .insert_dag, .version = 6, .mode = 0, .out_count = 3, .salt = 99 };
    prog.ops[2] = .{ .kind = .evict_oldest };
    prog.ops[3] = .{ .kind = .insert_dag, .version = 5, .mode = 0, .out_count = 2, .salt = 42 };
    prog.ops[4] = .{ .kind = .insert_adversarial, .mode = 2 };
    prog.ops[5] = .{ .kind = .insert_dag, .version = 5, .mode = 1, .parent_sel = 0, .salt = 77 };
    prog.ops[6] = .{ .kind = .remove_tx, .flag = true, .salt = 55 };
    prog.ops[7] = .{ .kind = .mine_block, .mode = 0, .arg = 0, .flag = true };
    prog.ops[8] = .{ .kind = .insert_dag, .mode = 0, .salt = 88 };
    prog.ops[9] = .{ .kind = .reorg_rollback, .mode = 1, .arg = 0 };

    try testing.expectEqual(model.FailureClass.injected_bug_a, runner.eval(&prog));
    const shrunk = model.shrink(runner, &prog, .injected_bug_a, 256);
    try testing.expectEqual(model.FailureClass.injected_bug_a, shrunk.class);
    try testing.expectEqual(@as(u32, 3), shrunk.minimized_steps);
    try testing.expectEqual(model.OpKind.insert_dag, prog.ops[0].kind);
    try testing.expectEqual(model.OpKind.insert_dag, prog.ops[1].kind);
    try testing.expectEqual(model.OpKind.mine_block, prog.ops[2].kind);
    try testing.expectEqual(model.FailureClass.injected_bug_a, runner.eval(&prog));
}

test "diamond DAG, multi-output parent edge dedup, and mid-insert EdgeCapacity rollback" {
    const TightEdge: txpool.Limits = .{
        .max_txs = 8,
        .max_bytes = 4096,
        .max_tx_bytes = 1024,
        .max_conflicts = 16,
        .max_edges = 4,
        .txid_buckets = 16,
        .conflict_buckets = 32,
    };
    var mem: txpool.Memory(TightEdge) = undefined;
    var pool = mem.init();
    var buf: [512]u8 = undefined;

    // A (3 outputs), B spends A:0 & A:1 (1 deduped edge), C spends A:2 & B:0 (2 edges).
    const raw_a = try model.build_tx(&buf, .{
        .inputs = &.{.{ .hash = model.make_hash(1, 1), .index = 0 }},
        .output_count = 3,
        .tag = 1,
    });
    const id_a = try pool.insert_bytes(raw_a, .{}, 100);
    const raw_b = try model.build_tx(&buf, .{
        .inputs = &.{
            .{ .hash = id_a.txid, .index = 0 },
            .{ .hash = id_a.txid, .index = 1 },
        },
        .output_count = 2,
        .tag = 2,
    });
    const id_b = try pool.insert_bytes(raw_b, .{}, 100);
    try testing.expectEqual(@as(u32, 1), pool.get(id_b.txid).?.parent_count);
    try testing.expectEqual(@as(u32, 1), pool.stats().edge_count);
    try testing.expect(!pool.has_unspent_output(.{ .hash = id_a.txid, .index = 0 }));
    try testing.expect(!pool.has_unspent_output(.{ .hash = id_a.txid, .index = 1 }));
    try testing.expect(pool.has_unspent_output(.{ .hash = id_a.txid, .index = 2 }));

    const raw_c = try model.build_tx(&buf, .{
        .inputs = &.{
            .{ .hash = id_a.txid, .index = 2 },
            .{ .hash = id_b.txid, .index = 0 },
        },
        .output_count = 2,
        .tag = 3,
    });
    const id_c = try pool.insert_bytes(raw_c, .{}, 100);
    // Edges used: A->B, A->C, B->C (3 of 4). Next 2-parent merge M hits EdgeCapacity on 2nd edge!
    try testing.expectEqual(@as(u32, 3), pool.stats().edge_count);
    const stats_before = pool.stats();
    const seq_before = pool.next_sequence;

    const raw_m = try model.build_tx(&buf, .{
        .inputs = &.{
            .{ .hash = id_b.txid, .index = 1 },
            .{ .hash = id_c.txid, .index = 0 },
        },
        .output_count = 1,
        .tag = 4,
    });
    try testing.expectError(error.EdgeCapacity, pool.insert_bytes(raw_m, .{}, 100));
    // Mid-insert rollback must leave zero leaked conflicts, edges, or sequence increments.
    try testing.expectEqual(stats_before, pool.stats());
    try testing.expectEqual(seq_before, pool.next_sequence);
    try testing.expect(pool.has_unspent_output(.{ .hash = id_b.txid, .index = 1 }));
    try testing.expect(pool.has_unspent_output(.{ .hash = id_c.txid, .index = 0 }));
    pool.check_invariants();

    // Removing A cascades cleanly across diamond (A, B, C visited once -> removed=3, desc=2).
    const rem = try pool.remove(id_a.txid);
    try testing.expectEqual(@as(u32, 3), rem.removed);
    try testing.expectEqual(@as(u32, 2), rem.descendants_removed);
    try testing.expectEqual(@as(u32, 0), pool.stats().tx_count);
    pool.check_invariants();
}

test "same-block ancestor/descendant confirm, sibling conflict cascade, and expiry rescue" {
    var mem: txpool.Memory(model.ModelLimits) = undefined;
    var pool = mem.init();
    var bufs: [5][512]u8 = undefined;

    const raw_p = try model.build_tx(&bufs[0], .{
        .expiry = 105,
        .inputs = &.{.{ .hash = model.make_hash(2, 1), .index = 0 }},
        .output_count = 2,
        .tag = 10,
    });
    const id_p = try pool.insert_bytes(raw_p, .{}, 105);
    const raw_c = try model.build_tx(&bufs[1], .{
        .expiry = 0,
        .inputs = &.{.{ .hash = id_p.txid, .index = 0 }},
        .output_count = 1,
        .tag = 11,
    });
    const id_c = try pool.insert_bytes(raw_c, .{}, 105);
    const raw_g = try model.build_tx(&bufs[2], .{
        .expiry = 0,
        .inputs = &.{.{ .hash = id_c.txid, .index = 0 }},
        .output_count = 1,
        .tag = 12,
    });
    const id_g = try pool.insert_bytes(raw_g, .{}, 105);

    // Scenario A: Confirming P at height 105 (its expiry height) BEFORE expire(106) rescues C & G.
    const tx_p = try tx.Tx.decode(raw_p);
    const rep_rescue = try pool.confirm_txs(105, &.{tx_p});
    try testing.expectEqual(@as(u32, 1), rep_rescue.confirmed);
    try testing.expectEqual(@as(u32, 0), rep_rescue.expired);
    try testing.expect(pool.contains_txid(id_c.txid) and pool.contains_txid(id_g.txid));
    try testing.expectEqual(@as(u32, 0), pool.get(id_c.txid).?.parent_count);
    pool.check_invariants();

    // Scenario B: Same-block parent + conflicting sibling C' evicts pooled C and cascades to G.
    pool.clear();
    _ = try pool.insert_bytes(raw_p, .{}, 104);
    _ = try pool.insert_bytes(raw_c, .{}, 104);
    _ = try pool.insert_bytes(raw_g, .{}, 104);
    const raw_c_alt = try model.build_tx(&bufs[3], .{
        .inputs = &.{.{ .hash = id_p.txid, .index = 0 }},
        .output_count = 1,
        .tag = 99,
    });
    const rep_sib = try pool.confirm_txs(104, &.{ tx_p, try tx.Tx.decode(raw_c_alt) });
    try testing.expectEqual(@as(u32, 1), rep_sib.confirmed);
    try testing.expectEqual(@as(u32, 1), rep_sib.conflicted);
    try testing.expectEqual(@as(u32, 1), rep_sib.descendants_removed);
    try testing.expectEqual(@as(u32, 0), pool.stats().tx_count);

    // Scenario C: Same-block P + C confirmation preserves grandchild G as a root.
    pool.clear();
    _ = try pool.insert_bytes(raw_p, .{}, 104);
    _ = try pool.insert_bytes(raw_c, .{}, 104);
    _ = try pool.insert_bytes(raw_g, .{}, 104);
    const rep_pair = try pool.confirm_txs(104, &.{ tx_p, try tx.Tx.decode(raw_c) });
    try testing.expectEqual(@as(u32, 2), rep_pair.confirmed);
    try testing.expectEqual(@as(u32, 0), rep_pair.conflicted);
    try testing.expectEqual(@as(u32, 1), pool.stats().tx_count);
    try testing.expectEqual(@as(u32, 0), pool.get(id_g.txid).?.parent_count);
    pool.check_invariants();
}

test "v5/v6 WtxId auth separation, DifferentAuth rejection, and different-auth confirm" {
    var mem: txpool.Memory(model.ModelLimits) = undefined;
    var pool = mem.init();
    var b1: [512]u8 = undefined;
    var b2: [512]u8 = undefined;
    var b3: [512]u8 = undefined;

    const prev = tx.OutPoint{ .hash = model.make_hash(3, 7), .index = 0 };
    const raw_a = try model.build_tx(&b1, .{
        .version = 5,
        .inputs = &.{prev},
        .script_sig = "\x51",
        .output_count = 1,
        .tag = 5,
    });
    const raw_b = try model.build_tx(&b2, .{
        .version = 5,
        .inputs = &.{prev},
        .script_sig = "\x52\x75",
        .output_count = 1,
        .tag = 5,
    });
    const ids_a = try pool.insert_bytes(raw_a, .{}, 100);
    const tx_b = try tx.Tx.decode(raw_b);
    const ids_b = digest.ids(&tx_b);
    try testing.expectEqualSlices(u8, &ids_a.txid, &ids_b.txid);
    try testing.expect(!std.mem.eql(u8, &ids_a.auth, &ids_b.auth));

    try testing.expectError(error.AlreadyPresent, pool.insert_bytes(raw_a, .{}, 100));
    try testing.expectError(error.DifferentAuth, pool.insert_bytes(raw_b, .{}, 100));
    try testing.expect(pool.contains_wtxid(ids_a));
    try testing.expect(!pool.contains_wtxid(ids_b));
    try testing.expect(pool.get_by_wtxid(ids_b) == null);

    // Attach child spending ids_a:0, then confirm tx_b (different auth, same txid) in block.
    const raw_child = try model.build_tx(&b3, .{
        .version = 6,
        .inputs = &.{.{ .hash = ids_a.txid, .index = 0 }},
        .output_count = 1,
        .tag = 6,
    });
    const ids_c = try pool.insert_bytes(raw_child, .{}, 100);
    const rep = try pool.confirm_txs(100, &.{tx_b});
    try testing.expectEqual(@as(u32, 1), rep.confirmed);
    try testing.expect(!pool.contains_txid(ids_a.txid));
    try testing.expect(pool.contains_wtxid(ids_c));
    try testing.expectEqual(@as(u32, 0), pool.get(ids_c.txid).?.parent_count);
    pool.check_invariants();
}

test "pure rollback re-attaches pooled child to parent and compaction keeps raw intact" {
    var mem: txpool.Memory(model.ModelLimits) = undefined;
    var pool = mem.init();
    var bufs: [4][512]u8 = undefined;

    // Mine P at height 101, then admit child C spending P:0 into the pool as a root.
    const raw_p = try model.build_tx(&bufs[0], .{
        .version = 5,
        .inputs = &.{.{ .hash = model.make_hash(4, 1), .index = 0 }},
        .output_count = 1,
        .tag = 21,
    });
    const id_p = try pool.insert_bytes(raw_p, .{}, 101);
    const rep_m = try pool.confirm_txs(101, &.{try tx.Tx.decode(raw_p)});
    try testing.expectEqual(@as(u32, 1), rep_m.confirmed);

    const raw_c = try model.build_tx(&bufs[1], .{
        .version = 5,
        .inputs = &.{.{ .hash = id_p.txid, .index = 0 }},
        .output_count = 1,
        .tag = 22,
    });
    const id_c = try pool.insert_bytes(raw_c, .{}, 102);
    try testing.expectEqual(@as(u32, 0), pool.get(id_c.txid).?.parent_count);

    // Pure rollback to height 100: clear pool, replay disconnected P then surviving C -> edge P->C!
    pool.clear();
    _ = try pool.insert_bytes(raw_p, .{}, 101);
    _ = try pool.insert_bytes(raw_c, .{}, 101);
    try testing.expectEqual(@as(u32, 1), pool.get(id_p.txid).?.child_count);
    try testing.expectEqual(@as(u32, 1), pool.get(id_c.txid).?.parent_count);

    // Force repeated arena compaction via churning inserts/evictions and verify C's raw bytes.
    var k: u64 = 0;
    while (k < 40) : (k += 1) {
        const tmp = try model.build_tx(&bufs[2], .{
            .version = 5,
            .inputs = &.{.{ .hash = model.make_hash(5, k + 1), .index = 0 }},
            .output_count = 2,
            .tag = @truncate(k),
        });
        const tid = (try pool.insert_bytes(tmp, .{}, 101)).txid;
        _ = try pool.remove(tid);
    }
    try testing.expectEqualSlices(u8, raw_p, pool.get(id_p.txid).?.raw);
    try testing.expectEqualSlices(u8, raw_c, pool.get(id_c.txid).?.raw);
    pool.check_invariants();
}

test "real Mainnet fixtures/nu7.zref blocks: admission, confirm_block, rollback replay, conflicts" {
    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        64 * 1024 * 1024,
    );
    defer testing.allocator.free(data);

    const RealLimits: txpool.Limits = .{
        .max_txs = 256,
        .max_bytes = 2 * 1024 * 1024,
        .max_tx_bytes = 512 * 1024,
        .max_conflicts = 2_048,
        .max_edges = 512,
        .txid_buckets = 512,
        .conflict_buckets = 4_096,
    };
    const mem = try testing.allocator.create(txpool.Memory(RealLimits));
    defer testing.allocator.destroy(mem);
    var pool = mem.init();

    var reader = try reference.Reader.init(data);
    var saw_v4 = false;
    var saw_v5 = false;
    var saw_v6 = false;
    var blocks_checked: u32 = 0;
    var rollback_replayed: u32 = 0;

    for (0..reference.count) |_| {
        const rec = try reader.next();
        if (blocks_checked >= 25 and saw_v4 and saw_v5 and saw_v6) break;
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        if (parsed.count <= 1) continue;
        blocks_checked += 1;

        var r = try c.Reader.init(parsed.transactions);
        var admitted: u32 = 0;
        for (0..parsed.count) |i| {
            const t = try tx.Tx.read(&r);
            if (i == 0) {
                try testing.expectError(error.Coinbase, pool.insert(&t, .{}, rec.height));
                continue;
            }
            if (t.joinsplits.len != 0) {
                try testing.expectError(
                    error.UnsupportedJoinSplit,
                    pool.insert(&t, .{}, rec.height),
                );
                continue;
            }
            if (t.version == 4) saw_v4 = true;
            if (t.version == 5) saw_v5 = true;
            if (t.version == 6) saw_v6 = true;
            const ids = try pool.insert(&t, .{ .added_height = rec.height }, rec.height);
            try testing.expect(pool.contains_wtxid(ids));
            try testing.expectError(error.AlreadyPresent, pool.insert(&t, .{}, rec.height));
            admitted += 1;
        }
        try testing.expectEqual(@as(u32, 0), r.left());

        const rep = try pool.confirm_block(rec.height, &parsed);
        try testing.expectEqual(admitted, rep.confirmed);
        try testing.expectEqual(@as(u32, 0), pool.stats().tx_count);
        pool.check_invariants();

        // Simulate rollback of this real block: replay non-coinbase txs at `rec.height` and
        // re-confirm, checking idempotent pool recovery on real Mainnet transactions.
        if (rollback_replayed < 6 and admitted > 0) {
            var r2 = try c.Reader.init(parsed.transactions);
            var re_admitted: u32 = 0;
            for (0..parsed.count) |i| {
                const t = try tx.Tx.read(&r2);
                if (i == 0 or t.joinsplits.len != 0) continue;
                _ = try pool.insert(&t, .{ .added_height = rec.height - 1 }, rec.height);
                re_admitted += 1;
            }
            try testing.expectEqual(admitted, re_admitted);
            const rep2 = try pool.confirm_block(rec.height, &parsed);
            try testing.expectEqual(admitted, rep2.confirmed);
            try testing.expectEqual(@as(u32, 0), pool.stats().tx_count);
            rollback_replayed += 1;
        }
    }
    try testing.expect(blocks_checked >= 10);
    try testing.expect(rollback_replayed >= 4);
    try testing.expect(saw_v4 and saw_v5 and saw_v6);
}

test "txpool_model.run passes 256 seeded DAG, conflict, capacity, expiry, and reorg cases" {
    var f: model.Failure = .{};
    const r = try model.run(testing.allocator, 0, 256, &f);
    try testing.expectEqual(@as(u64, 0), r.seed);
    try testing.expectEqual(@as(u32, 256), r.cases);
    try testing.expect(r.steps >= 256 * 12);
    try testing.expect(f.detail == null);
    try testing.expect(!std.mem.eql(u8, &r.digest, &c.zero));
}
