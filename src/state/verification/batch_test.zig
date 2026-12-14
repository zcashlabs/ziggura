//! Worker scheduling must leave the observable consensus decision unchanged.
const std = @import("std");
const testing = std.testing;
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const auth = @import("../../consensus/root.zig").authorization;
const batch = @import("batch.zig");
const node = @import("../../node/root.zig").host;
const service = @import("../../node/root.zig").service;
const journal = @import("../../storage/root.zig").journal;
const index = @import("../index/root.zig");
const digest = @import("../../node/root.zig").digest;
const invariants = @import("../../node/root.zig").invariants;
const fix = @import("../../testing/root.zig").v7_admission_fixture;

const now: u32 = 1_900_000_000;
const fee = 100_000;
const secret = "bounded workers";

test "verify_batch: reject invalid counts and join partial startup on allocation failure" {
    var pool: batch.Pool = undefined;
    for ([_]u32{ 0, 1, batch.max_workers + 1 }) |count| {
        try testing.expectError(error.InvalidWorkerCount, pool.init(testing.allocator, count));
    }
    // Include allocation failures after both the first and second thread start.
    for (0..6) |i| {
        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = i });
        try testing.expectError(error.OutOfMemory, pool.init(failing.allocator(), 3));
        try testing.expectEqual(0, pool.count);
        try testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
    }
}

pub fn legacy_payment(buf: *[128]u8) !tx.Tx {
    var w = c.Writer{ .bytes = buf };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&([_]u8{0x42} ** 32));
    try w.int(u32, 0);
    try w.compact(0);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(i64, fee);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.int(u32, 0);
    try w.int(u32, 0);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 0 });
    const payment = try tx.Tx.decode(w.written());
    assert(!payment.is_coinbase());
    assert(payment.input_count == 1);
    return payment;
}

test "verify_batch: FIFO errors, spent coin ownership, empty batches and reuse" {
    var buf: [128]u8 = undefined;
    const t = try legacy_payment(&buf);
    const scratch = try testing.allocator.create(auth.Workspace);
    defer testing.allocator.destroy(scratch);
    scratch.init();
    var pool: batch.Pool = undefined;
    try pool.init(testing.allocator, 3);
    defer pool.deinit();
    pool.begin();
    try pool.finish();
    const locks = [_][]const u8{ &.{0x51}, &.{0x6a}, &.{0x75} };
    var rng = std.Random.DefaultPrng.init(0xd16f_0003);
    for (0..96) |trial| {
        const count = 1 + trial % 17;
        var first: ?batch.Error = null;
        pool.begin();
        for (0..count) |_| {
            const which = if (trial % 4 == 0) 0 else rng.random().uintLessThan(u32, locks.len);
            scratch.coins[0] = .{ .value = 2 * fee, .script = locks[which] };
            auth.verify(scratch, &t, .sapling) catch |err| {
                if (first == null) first = err;
            };
            pool.submit(&t, .sapling, scratch);
            scratch.coins[0] = .{ .value = 0, .script = &.{0} };
        }
        if (first) |err| {
            try testing.expectError(err, pool.finish());
        } else {
            try pool.finish();
        }
        try testing.expectEqual(count, pool.submitted);
        try testing.expectEqual(pool.submitted, pool.joined);
        try testing.expect(!pool.active);
    }
}

const Fixture = struct {
    memory: node.Trial.Memory,
    data: service.Memory,
    disk_bytes: [2][512 * 1024]u8,
    disk: journal.FaultStore,
    host: node.Trial,
    owner: service.Trial,
    slots: [node.small.index.cells]u32,

    fn open(self: *Fixture, tag: u8, workers: ?*batch.Pool) !void {
        assert(tag > 0);
        const disk = &self.disk_bytes;
        if (tag == 1) {
            self.disk = journal.FaultStore.init(&disk[0], &disk[1]);
        } else {
            self.disk.crash_drop_unflushed();
        }
        const h = &self.host;
        try h.open_with_workers(
            &self.memory,
            &self.disk,
            .regtest,
            @splat(tag),
            now,
            true,
            null,
            workers,
        );
        try self.owner.init(h, &self.data, tag);
        assert(h.head.modern);
        assert(!h.stopped);
    }

    fn fingerprint(self: *Fixture) !c.Hash {
        const h = &self.host;
        const report = try invariants.check(h);
        assert(report.height == h.catalog.height);
        assert(std.mem.eql(u8, &report.tip, &h.head.chain.tip));
        return digest.compute(h, &self.slots);
    }

    fn parent(self: *Fixture) !struct { id: c.Hash, value: u64 } {
        const owner = &self.owner;
        const h = &self.host;
        const id = owner.lookup.block_entry(1, 0).?.txid;
        const coin = try h.index.lookup(index.outpoint(id, 0), false);
        assert(coin.coinbase);
        assert(coin.amount > 3 * fee);
        const value: u64 = @intCast(coin.amount - fee);
        const lock = fix.p2pkh_script(1717);
        var buf: [1024]u8 = undefined;
        const payment = try fix.build_v7_tx(&buf, .{
            .leg_in = &.{.{ .hash = id, .index = 0 }},
            .leg_out = &.{.{ .value = fee, .script = &lock }},
            .pq_out = &.{.{
                .value = value - fee,
                .commitment = try fix.hashlock_pq_commitment(secret),
            }},
            .delta_t = fee,
            .delta_fee = -fee,
        });
        const receipt = try owner.submit(payment, now);
        return .{ .id = receipt.ids.txid, .value = value };
    }

    fn child(buf: *[4096]u8, id: c.Hash, value: u64, valid: bool) ![]const u8 {
        const body = fix.hashlock_pq_body(secret);
        const commitment = try fix.hashlock_pq_commitment(secret);
        var input: [128]u8 = undefined;
        const preimage = if (valid) secret else "incorrect bytes";
        const unlock = try fix.hashlock_pq_input_script(&input, preimage, &body);
        assert(value > fee * 2);
        assert(unlock.len > body.len);
        return fix.sign_v7_mixed_legacy_and_pq(buf, .{
            .leg_prev_hash = id,
            .leg_prev_index = 0,
            .leg_spent_value = fee,
            .leg_sk_u64 = 1717,
            .pq_prev_hash = id,
            .pq_prev_index = 1,
            .pq_spent_value = value - fee,
            .pq_commitment = commitment,
            .pq_script_sig = unlock,
            .leg_out = &.{.{ .value = value - fee, .script = &.{0x51} }},
            .fee = fee,
        });
    }
};

test "verify_batch: reject an invalid in-block PQ spend and replay the corrected chain" {
    var workers: batch.Pool = undefined;
    try workers.init(testing.allocator, 2);
    defer workers.deinit();
    const f = try testing.allocator.create(Fixture);
    defer testing.allocator.destroy(f);
    try f.open(1, &workers);
    const owner = &f.owner;
    const host = &f.host;
    _ = try owner.generate(100, now);
    const before = try f.fingerprint();
    const generation = host.log.generation();
    const parent = try f.parent();
    const pool = &owner.pending.pool;
    var buf: [4096]u8 = undefined;
    const bad = try Fixture.child(&buf, parent.id, parent.value, false);
    // Construct an invalid block directly. Normal mempool admission rejects this spend.
    try testing.expectError(error.EvalFalse, owner.submit(bad, now));
    const ids = try pool.insert_bytes(bad, .{ .fee = fee }, 101);
    try testing.expectEqual(0, workers.submitted);
    const invalid = try owner.candidate();
    try testing.expectError(error.EvalFalse, owner.accept(invalid, now));
    try testing.expectEqual(2, workers.submitted);
    try testing.expectEqual(workers.submitted, workers.joined);
    try testing.expect(!workers.active);
    try testing.expectEqual(generation, host.log.generation());
    try testing.expectEqual(before, try f.fingerprint());
    _ = try pool.remove(ids.txid);
    const good = try Fixture.child(&buf, parent.id, parent.value, true);
    _ = try owner.submit(good, now);
    try owner.accept(try owner.candidate(), now);
    try testing.expectEqual(2, workers.joined);
    try testing.expectEqual(0, pool.count);
    const expected = try f.fingerprint();
    try testing.expectEqual(generation + 1, host.log.generation());
    try f.open(2, null);
    try testing.expectEqual(expected, try f.fingerprint());
    try f.open(3, &workers);
    try testing.expectEqual(2, workers.joined);
    try testing.expectEqual(expected, try f.fingerprint());
}
