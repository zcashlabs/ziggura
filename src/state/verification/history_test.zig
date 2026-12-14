//! Range authorization must have the same verdict as checking one block at a time.
const std = @import("std");
const testing = std.testing;
const c = @import("../../common/root.zig").codec;
const auth = @import("../../consensus/root.zig").authorization;
const block = @import("../../consensus/root.zig").block;
const idx = @import("../index/root.zig");
const ledger = @import("../ledger.zig");
const pipeline = @import("pipeline.zig");
const payment = @import("batch_test.zig").legacy_payment;
const Replay = ledger.ArchiveReplay;
const now = 1_900_000_000;
const limits: idx.Limits = .{
    .cells = 1 << 14,
    .changes = 1 << 10,
    .scripts = 4 * 1024 * 1024,
};
const Bytes = [idx.Reservation.size(limits)]u8;

test "history replay checks the first four hundred Mainnet blocks against serial publication" {
    const a = testing.allocator;
    const active = try a.alignedAlloc(u8, .of(u64), @sizeOf(Bytes));
    defer a.free(active);
    const spare = try a.alignedAlloc(u8, .of(u64), @sizeOf(Bytes));
    defer a.free(spare);
    const one = idx.Reservation.bind(limits, active);
    const two = idx.Reservation.bind(limits, spare);
    const runner = try a.create(Replay);
    defer a.destroy(runner);
    try testing.expectError(error.IndexCapacity, runner.init(a, one, one, 1));
    try runner.init(a, one, two, 2);
    defer runner.deinit();
    try testing.expectError(error.InvalidRange, runner.check(&.{}, now));
    const too_many: [Replay.limit + 1][]const u8 = undefined;
    try testing.expectError(error.InvalidRange, runner.check(&too_many, now));

    const data = try std.fs.cwd().readFileAlloc(a, "fixtures/main-400.bin", c.max_block);
    defer a.free(data);
    var reader = try c.Reader.init(data);
    var bodies: [400][]const u8 = undefined;
    for (&bodies) |*body| body.* = try reader.take(try reader.int(u32));
    try testing.expectEqual(0, reader.left());
    const mem = try a.create(idx.Memory(limits));
    defer a.destroy(mem);
    var serial = mem.init(runner.head.chain.tip);
    var state = try ledger.State.init(.mainnet, &serial);
    const work = try a.create(ledger.Workspace);
    defer a.destroy(work);
    work.init();
    var start: usize = 0;
    for ([_]usize{ 1, 202, 395, 400 }) |stop| {
        const batch = bodies[start..stop];
        const receipts = try runner.check(batch, now);
        for (batch, receipts) |body, *receipt| {
            const parsed = try block.Parsed.parse(body, .mainnet);
            try work.prepare(&serial, &state, &parsed, now);
            serial.publish(parsed.header.hash);
            state = work.next;
            try testing.expectEqual(state.chain.tip, receipt.hash);
            try testing.expectEqual(state.notes.roots, receipt.roots);
            try testing.expectEqual(state.balances, receipt.balances);
            try testing.expectEqual(work.stats.fees, receipt.fees);
            try testing.expectEqual(work.stats.transactions, receipt.transactions);
        }
        try testing.expectEqual(stop, runner.verified);
        try testing.expectEqual(serial.live, runner.index.live);
        try testing.expectEqual(state.chain.work, runner.head.chain.work);
        try testing.expectEqual(state.sprout_tree.root(), runner.head.sprout_tree.root());
        try testing.expectEqual(runner.queue.sent, runner.queue.joined);
        start = stop;
    }
    try testing.expect(runner.queue.joined > 0);
}

test "history replay poisons a failed range and never advances the verified cursor" {
    const a = testing.allocator;
    const banks = try a.alignedAlloc(u8, .of(u64), 2 * @sizeOf(Bytes));
    defer a.free(banks);
    const active = idx.Reservation.bind(limits, banks[0..@sizeOf(Bytes)]);
    const spare = idx.Reservation.bind(limits, @alignCast(banks[@sizeOf(Bytes)..]));
    const replay = try a.create(Replay);
    defer a.destroy(replay);
    try replay.init(a, active, spare, 1);
    defer replay.deinit();
    const first = @embedFile("../../testdata/mainnet/main-1.bin");
    const second = @embedFile("../../testdata/mainnet/main-2.bin");
    _ = try replay.check(&.{first}, now);
    try testing.expectError(error.WrongParent, replay.check(&.{ second, second }, now));
    try testing.expectEqual(1, replay.verified);
    try testing.expect(replay.failed);
    try testing.expectEqual(replay.queue.sent, replay.queue.joined);
    try testing.expectError(error.ReplayStopped, replay.check(&.{second}, now));
}

test "history queue owns resolved scripts through wraparound and reports errors in wire order" {
    var p: pipeline.Pool = undefined;
    const a = testing.allocator;
    try p.init(a, 3);
    defer p.deinit();
    const scratch = try a.create(auth.Workspace);
    defer a.destroy(scratch);
    scratch.init();
    var buf: [128]u8 = undefined;
    const t = try payment(&buf);
    var script = [_]u8{0x51};
    scratch.coins[0] = .{ .value = 200_000, .script = &script };
    for (0..pipeline.capacity * 2 + 3) |n| {
        script[0] = 0x51;
        const height: u32 = @intCast(1 + n / 2);
        try p.submit(&t, .sapling, scratch, .{ .height = height, .position = 1 });
        script[0] = 0x6a;
    }
    try p.drain();
    try testing.expectEqual(p.sent, p.joined);
    try testing.expectEqual(pipeline.capacity * 2 + 3, p.joined);
    try p.submit(&t, .sapling, scratch, .{ .height = 900, .position = 3 });
    script[0] = 0;
    try p.submit(&t, .sapling, scratch, .{ .height = 901, .position = 1 });
    try testing.expectError(error.OpReturn, p.drain());
    try testing.expectEqual(p.sent, p.joined);
    try testing.expectEqual(900, p.failed.?.height);
    try testing.expectEqual(3, p.failed.?.position);
    try testing.expectError(error.OpReturn, p.drain());
}

test "history queue drains before synchronous authorization of large spent scripts" {
    var p: pipeline.Pool = undefined;
    const a = testing.allocator;
    try p.init(a, 2);
    defer p.deinit();
    const scratch = try a.create(auth.Workspace);
    defer a.destroy(scratch);
    scratch.init();
    var buf: [128]u8 = undefined;
    const t = try payment(&buf);
    scratch.coins[0] = .{ .value = 200_000, .script = &.{0x51} };
    try p.submit(&t, .sapling, scratch, .{ .height = 1, .position = 1 });
    const large = try a.alloc(u8, @import("inputs.zig").max_scripts + 1);
    defer a.free(large);
    @memset(large, 0x51);
    scratch.coins[0].script = large[0..c.max_message];
    try p.submit(&t, .sapling, scratch, .{ .height = 1, .position = 2 });
    try testing.expectError(error.ScriptSizeExceeded, p.drain());
    p.reset_error();
    scratch.coins[0].script = large;
    try testing.expectError(error.InvalidCoin, p.submit(&t, .sapling, scratch, .{
        .height = 2,
        .position = 2,
    }));
    try testing.expectEqual(2, p.sent);
    try testing.expectEqual(p.sent, p.joined);
    try testing.expectEqual(2, p.failed.?.height);
    try testing.expectError(error.InvalidCoin, p.drain());
}

test "history queue cleans up after failed initialization and rejects invalid worker counts" {
    var p: pipeline.Pool = undefined;
    try testing.expectError(error.InvalidWorkerCount, p.init(testing.allocator, 0));
    const too_many = pipeline.max_threads + 1;
    try testing.expectError(error.InvalidWorkerCount, p.init(testing.allocator, too_many));
    // Include allocation failures after both the first and second thread start.
    for (0..5) |i| {
        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = i });
        try testing.expectError(error.OutOfMemory, p.init(failing.allocator(), 3));
        try testing.expectEqual(0, p.count);
        try testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
    }
}

// Mainnet height 1,694,863, transaction index 6. The 64th proof belongs to
// a different circuit than the 63rd. The last output is in a separate job.
test "Sapling batch splits one mainnet authorization at a circuit and worker boundary" {
    const tx = @import("../../chain/root.zig").transaction;
    const digest = @import("../../chain/root.zig").digest;
    const batch = @import("batch.zig");
    const a = testing.allocator;
    const raw = @embedFile("../../testdata/mainnet/sapling-1694863-6.bin");
    const bytes = try a.dupe(u8, raw);
    defer a.free(bytes);
    const t = try tx.Tx.decode(bytes);
    try testing.expectEqual(63, t.sapling.spend_count);
    try testing.expectEqual(2, t.sapling.output_count);
    try testing.expectEqual(3, auth.job_count(&t));
    const hash = try c.parse_hash(
        "59fc10610c5bb4b9d7eb059f897f37aeb899351d5c7683212966762d13ada2a5",
    );
    try testing.expectEqual(hash, digest.ids(&t).txid);
    const scratch = try a.create(auth.Workspace);
    defer a.destroy(scratch);
    scratch.init();
    try auth.verify(scratch, &t, .nu5);
    var random = std.Random.DefaultCsprng.init(@splat(18));
    var live: batch.Pool = undefined;
    try live.init_with_entropy(a, 2, random.random());
    defer live.deinit();
    live.begin();
    live.submit(&t, .nu5, scratch);
    try live.finish();
    try testing.expectEqual(3, live.joined);
    var p: pipeline.Pool = undefined;
    try p.init_with_entropy(a, 3, random.random());
    defer p.deinit();
    const at = pipeline.Location{ .height = 1_694_863, .position = 6 };
    try p.submit(&t, .nu5, scratch, at);
    try p.drain();
    try testing.expectEqual(3, p.joined);

    const offset = @intFromPtr(t.sapling.auth.ptr) - @intFromPtr(bytes.ptr);
    const last = offset + t.sapling.spend_count * 256 + 192;
    @memset(bytes[last..][0..192], 0);
    try p.submit(&t, .nu5, scratch, at);
    try testing.expectError(error.InvalidProofEncoding, p.drain());
    try testing.expectEqual(at, p.failed.?);
    try testing.expectEqual(6, p.joined);
    try testing.expectEqual(p.sent, p.joined);
    @memcpy(bytes, raw);
    // A bad early spend in a multi-proof job still rejects the entire block.
    @memset(bytes[offset..][0..192], 0);
    live.begin();
    live.submit(&t, .nu5, scratch);
    try testing.expectError(error.InvalidProofEncoding, live.finish());
    try testing.expectEqual(live.submitted, live.joined);
}

test "parallel preflight preserves contextual error order and drains a failed range" {
    const a = testing.allocator;
    const banks = try a.alignedAlloc(u8, .of(u64), 2 * @sizeOf(Bytes));
    defer a.free(banks);
    const active = idx.Reservation.bind(limits, banks[0..@sizeOf(Bytes)]);
    const spare = idx.Reservation.bind(limits, banks[@sizeOf(Bytes)..]);
    const replay = try a.create(Replay);
    defer a.destroy(replay);
    const first = @embedFile("../../testdata/mainnet/main-1.bin");
    const second = @embedFile("../../testdata/mainnet/main-2.bin");
    var bad_header = second.*;
    bad_header[108] ^= 0x80;
    var bad_body = second.*;
    bad_body[bad_body.len - 5] ^= 1;
    const cases = [_]struct { raw: []const u8, want: anyerror }{
        .{ .raw = &bad_header, .want = error.HashExceedsTarget },
        .{ .raw = &bad_body, .want = error.WrongMerkleRoot },
        .{ .raw = first, .want = error.WrongParent },
        .{ .raw = second[0..130], .want = error.Truncated },
    };
    for (cases) |case| {
        try replay.init(a, active, spare, 4);
        defer replay.deinit();
        var frames: [Replay.limit][]const u8 = @splat("");
        frames[0] = first;
        frames[1] = case.raw;
        frames[frames.len - 1] = second;
        try testing.expectError(case.want, replay.check(&frames, now));
        const window = &replay.window;
        try testing.expectEqual(frames.len, window.joined);
        try testing.expectEqual(0, replay.verified);
        try testing.expectEqual(1, replay.head.chain.height);
        try testing.expectEqual(replay.queue.sent, replay.queue.joined);
        try testing.expectError(error.ReplayStopped, replay.check(&.{second}, now));
    }
}

test "checkpoint fast sync matches serial publication on mainnet 1..400" {
    const a = testing.allocator;
    const banks = try a.alignedAlloc(u8, .of(u64), 2 * @sizeOf(Bytes));
    defer a.free(banks);
    const active = idx.Reservation.bind(limits, banks[0..@sizeOf(Bytes)]);
    const spare = idx.Reservation.bind(limits, @alignCast(banks[@sizeOf(Bytes)..]));
    const runner = try a.create(Replay);
    defer a.destroy(runner);
    try runner.init(a, active, spare, 2);
    defer runner.deinit();
    runner.set_fast_sync(true);

    const data = try std.fs.cwd().readFileAlloc(a, "fixtures/main-400.bin", c.max_block);
    defer a.free(data);
    var reader = try c.Reader.init(data);
    var bodies: [400][]const u8 = undefined;
    for (&bodies) |*body| body.* = try reader.take(try reader.int(u32));
    const mem = try a.create(idx.Memory(limits));
    defer a.destroy(mem);
    var serial = mem.init(runner.head.chain.tip);
    var state = try ledger.State.init(.mainnet, &serial);
    const work = try a.create(ledger.Workspace);
    defer a.destroy(work);
    work.init();
    var start: usize = 0;
    for ([_]usize{ 128, 256, 384, 400 }) |stop| {
        const batch = bodies[start..stop];
        const receipts = try runner.check(batch, now);
        for (batch, receipts) |body, *receipt| {
            const parsed = try block.Parsed.parse(body, .mainnet);
            try work.prepare(&serial, &state, &parsed, now);
            serial.publish(parsed.header.hash);
            state = work.next;
            try testing.expectEqual(state.chain.tip, receipt.hash);
            try testing.expectEqual(state.notes.roots, receipt.roots);
            try testing.expectEqual(state.balances, receipt.balances);
            try testing.expectEqual(work.stats.fees, receipt.fees);
            try testing.expectEqual(work.stats.transactions, receipt.transactions);
        }
        try testing.expectEqual(stop, runner.verified);
        try testing.expectEqual(serial.live, runner.index.live);
        try testing.expectEqual(state.sprout_tree.root(), runner.head.sprout_tree.root());
        if (stop <= 384) try testing.expectEqual(@as(u64, 0), runner.queue.joined);
        start = stop;
    }
    try testing.expect(runner.queue.joined > 0);
}

test "checkpoint fast sync rejects tampered body inside an authenticated span" {
    const a = testing.allocator;
    const banks = try a.alignedAlloc(u8, .of(u64), 2 * @sizeOf(Bytes));
    defer a.free(banks);
    const active = idx.Reservation.bind(limits, banks[0..@sizeOf(Bytes)]);
    const spare = idx.Reservation.bind(limits, @alignCast(banks[@sizeOf(Bytes)..]));
    const runner = try a.create(Replay);
    defer a.destroy(runner);
    try runner.init(a, active, spare, 2);
    defer runner.deinit();
    runner.set_fast_sync(true);

    const data = try std.fs.cwd().readFileAlloc(a, "fixtures/main-400.bin", c.max_block);
    defer a.free(data);
    var reader = try c.Reader.init(data);
    var bodies: [128][]const u8 = undefined;
    for (&bodies) |*body| body.* = try reader.take(try reader.int(u32));
    const tampered = try a.dupe(u8, bodies[49]);
    defer a.free(tampered);
    tampered[tampered.len - 5] ^= 1;
    bodies[49] = tampered;
    try testing.expectError(error.WrongMerkleRoot, runner.check(&bodies, now));
    try testing.expectEqual(@as(u32, 0), runner.verified);
    try testing.expect(runner.failed);
}
