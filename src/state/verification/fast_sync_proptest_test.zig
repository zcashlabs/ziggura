//! Deterministic property tests for checkpoint fast-sync batch splitting,
//! single-bit corruption fail-closed behavior, and multi-worker fault-injection parity.
const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const common = @import("../../common/root.zig");
const c = common.codec;
const seed = common.seed;
const auth = @import("../../consensus/root.zig").authorization;
const block = @import("../../consensus/root.zig").block;
const checkpoints = @import("../../consensus/root.zig").checkpoints;
const idx = @import("../index/root.zig");
const ledger = @import("../ledger.zig");
const pools = @import("../pools.zig");
const batch = @import("batch.zig");
const pipeline = @import("pipeline.zig");
const payment = @import("batch_test.zig").legacy_payment;

const Replay = ledger.ArchiveReplay;
const now: u64 = 1_900_000_000;
const mainnet_header_bytes: usize = 1487;
const limits: idx.Limits = .{
    .cells = 1 << 14,
    .changes = 1 << 10,
    .scripts = 4 * 1024 * 1024,
};
const Bytes = [idx.Reservation.size(limits)]u8;

const BlockRef = struct {
    hash: c.Hash,
    balances: pools.Balances,
    roots: pools.Roots,
    fees: u64,
    transactions: u32,
    live: u32,
    work: u256,
    sprout_root: [32]u8,
};

fn load_main_400(allocator: std.mem.Allocator, bodies: *[400][]const u8) ![]u8 {
    assert(bodies.len == 400);
    const data = try std.fs.cwd().readFileAlloc(allocator, "fixtures/main-400.bin", c.max_block);
    errdefer allocator.free(data);
    var reader = try c.Reader.init(data);
    for (bodies) |*body| body.* = try reader.take(try reader.int(u32));
    try testing.expectEqual(@as(usize, 0), reader.left());
    assert(bodies[0].len > mainnet_header_bytes);
    return data;
}

fn compute_serial_reference(
    allocator: std.mem.Allocator,
    bodies: []const []const u8,
    refs: []BlockRef,
) !void {
    assert(bodies.len == refs.len);
    assert(bodies.len == 400);
    const mem = try allocator.create(idx.Memory(limits));
    defer allocator.destroy(mem);
    const genesis = try block.Parsed.parse(block.genesis(.mainnet), .mainnet);
    var serial = mem.init(genesis.header.hash);
    var state = try ledger.State.init(.mainnet, &serial);
    const work = try allocator.create(ledger.Workspace);
    defer allocator.destroy(work);
    work.init();
    for (bodies, refs) |body, *ref| {
        const parsed = try block.Parsed.parse(body, .mainnet);
        try work.prepare(&serial, &state, &parsed, now);
        serial.publish(parsed.header.hash);
        state = work.next;
        ref.* = .{
            .hash = state.chain.tip,
            .balances = state.balances,
            .roots = state.notes.roots,
            .fees = work.stats.fees,
            .transactions = work.stats.transactions,
            .live = serial.live,
            .work = state.chain.work,
            .sprout_root = state.sprout_tree.root(),
        };
    }
}

fn next_chunk_stop(rng: *seed.Random, trial: u32, start: usize, total: usize) usize {
    assert(start < total);
    assert(total == 400);
    const rem = total - start;
    const raw_len: usize = switch (trial % 3) {
        0 => blk: {
            // Land directly on checkpoints 128, 256, 384 (some full 128, some sub-chunks).
            const next_cp: usize = if (start < 128)
                128
            else if (start < 256)
                256
            else if (start < 384)
                384
            else
                total;
            const to_cp = next_cp - start;
            break :blk if (trial == 0 or rng.below(2) == 0)
                to_cp
            else
                1 + rng.below(@intCast(to_cp));
        },
        1 => blk: {
            // Straddle checkpoints 128, 256, 384 with unaligned chunks in 1..128.
            const want: usize = if (start == 0)
                64 + rng.below(63)
            else if (start < 384 and (start % 128) > 0 and (128 - (start % 128)) < 100)
                (128 - (start % 128)) + 1 + rng.below(28)
            else
                1 + rng.below(checkpoints.stride);
            break :blk @min(want, rem);
        },
        2 => @min(@as(usize, 1 + rng.below(checkpoints.stride)), rem),
        else => unreachable,
    };
    const stop = start + @max(@as(usize, 1), @min(raw_len, rem));
    assert(stop > start and stop <= total);
    return stop;
}

fn run_fast_sync_partition(
    allocator: std.mem.Allocator,
    banks: []align(@alignOf(u64)) u8,
    runner: *Replay,
    bodies: []const []const u8,
    refs: []const BlockRef,
    rng: *seed.Random,
    trial: u32,
    workers: u32,
) !void {
    assert(bodies.len == refs.len and bodies.len == 400);
    assert(workers >= 1 and workers <= 8);
    const active = idx.Reservation.bind(limits, banks[0..@sizeOf(Bytes)]);
    const spare = idx.Reservation.bind(limits, @alignCast(banks[@sizeOf(Bytes)..]));
    try runner.init(allocator, active, spare, workers);
    defer runner.deinit();
    runner.set_fast_sync(true);

    var start: usize = 0;
    while (start < bodies.len) {
        const stop = next_chunk_stop(rng, trial, start, bodies.len);
        const receipts = try runner.check(bodies[start..stop], now);
        for (receipts, refs[start..stop]) |*receipt, *ref| {
            try testing.expectEqual(ref.hash, receipt.hash);
            try testing.expectEqual(ref.balances, receipt.balances);
            try testing.expectEqual(ref.roots, receipt.roots);
            try testing.expectEqual(ref.fees, receipt.fees);
            try testing.expectEqual(ref.transactions, receipt.transactions);
        }
        const tip_ref = &refs[stop - 1];
        try testing.expectEqual(@as(u32, @intCast(stop)), runner.verified);
        try testing.expectEqual(tip_ref.live, runner.index.live);
        try testing.expectEqual(tip_ref.work, runner.head.chain.work);
        try testing.expectEqualSlices(u8, &tip_ref.sprout_root, &runner.head.sprout_tree.root());
        try testing.expectEqual(runner.queue.sent, runner.queue.joined);
        if (trial == 0 and stop <= 384) {
            try testing.expectEqual(@as(u64, 0), runner.queue.joined);
        }
        start = stop;
    }
    if (trial == 0) try testing.expect(runner.queue.joined > 0);
}

fn run_corrupted_span_case(
    allocator: std.mem.Allocator,
    banks: []align(@alignOf(u64)) u8,
    runner: *Replay,
    bodies: []const []const u8,
    rng: *seed.Random,
    trial: u32,
) !void {
    assert(bodies.len == 400);
    assert(banks.len == 2 * @sizeOf(Bytes));
    const active = idx.Reservation.bind(limits, banks[0..@sizeOf(Bytes)]);
    const spare = idx.Reservation.bind(limits, @alignCast(banks[@sizeOf(Bytes)..]));
    try runner.init(allocator, active, spare, 2);
    defer runner.deinit();
    runner.set_fast_sync(true);

    const span_idx: usize = trial % 3;
    const span_start: usize = span_idx * checkpoints.stride;
    var advanced: usize = 0;
    while (advanced < span_start) : (advanced += checkpoints.stride) {
        _ = try runner.check(bodies[advanced .. advanced + checkpoints.stride], now);
    }
    try testing.expectEqual(@as(u32, @intCast(span_start)), runner.verified);
    try testing.expectEqual(@as(u64, 0), runner.queue.joined);

    var span: [checkpoints.stride][]const u8 = undefined;
    @memcpy(&span, bodies[span_start .. span_start + checkpoints.stride]);
    const target: usize = rng.below(checkpoints.stride);
    const tampered = try allocator.dupe(u8, span[target]);
    defer allocator.free(tampered);
    assert(tampered.len > mainnet_header_bytes);

    const byte_pos: usize = if ((trial & 1) == 0)
        rng.below(@intCast(mainnet_header_bytes))
    else
        mainnet_header_bytes + rng.below(@intCast(tampered.len - mainnet_header_bytes));
    const bit: u3 = @intCast(rng.below(8));
    tampered[byte_pos] ^= @as(u8, 1) << bit;
    span[target] = tampered;

    const verdict = runner.check(&span, now);
    try testing.expect(std.meta.isError(verdict));
    try testing.expectEqual(@as(u32, @intCast(span_start)), runner.verified);
    try testing.expect(runner.failed);
    try testing.expectEqual(runner.queue.sent, runner.queue.joined);
    try testing.expectError(
        error.ReplayStopped,
        runner.check(bodies[span_start .. span_start + 1], now),
    );
}

fn pick_script_plan(
    rng: *seed.Random,
    trial: u32,
    count: usize,
    scripts: []u8,
) void {
    assert(count >= 1 and count <= scripts.len);
    const bad_ops = [_]u8{ 0x6a, 0x75, 0x00 };
    @memset(scripts[0..count], 0x51);
    const mode = trial % 4;
    if (mode == 0) {
        // Clean valid batch.
        assert(scripts[0] == 0x51);
        return;
    }
    const first_pos: usize = rng.below(@intCast(count));
    const first_op = bad_ops[rng.below(bad_ops.len)];
    scripts[first_pos] = first_op;
    if (mode == 3 and first_pos + 1 < count) {
        // Inject a second distinct fault later to verify strict wire-order reporting.
        const second_pos = first_pos + 1 + rng.below(@intCast(count - first_pos - 1));
        const second_op = bad_ops[(rng.below(bad_ops.len - 1) + 1 + first_pos) % bad_ops.len];
        scripts[second_pos] = second_op;
    }
    assert(scripts[first_pos] != 0x51);
}

fn run_pipeline_fault_trials(
    allocator: std.mem.Allocator,
    workers: u32,
    scratch: *auth.Workspace,
    rng: *seed.Random,
) !void {
    assert(workers >= 1 and workers <= 8);
    var p: pipeline.Pool = undefined;
    try p.init(allocator, workers);
    defer p.deinit();

    var tx_buf: [128]u8 = undefined;
    const t = try payment(&tx_buf);
    var scripts: [pipeline.capacity + 48]u8 = undefined;
    var lock = [_]u8{0x51};

    for (0..24) |tr| {
        const trial: u32 = @intCast(tr);
        const count: usize = if (trial == 23)
            pipeline.capacity + 37
        else
            1 + rng.below(96);
        pick_script_plan(rng, trial, count, &scripts);
        const base_height: u32 = 100 + trial * 10;

        var expected_err: ?pipeline.Error = null;
        var expected_loc: ?pipeline.Location = null;
        var submit_failed = false;
        for (0..count) |i| {
            const loc = pipeline.Location{
                .height = base_height + @as(u32, @intCast(i / 7)),
                .position = 1 + @as(u32, @intCast(i % 7)),
            };
            lock[0] = scripts[i];
            scratch.coins[0] = .{ .value = 200_000, .script = &lock };
            auth.verify(scratch, &t, .sapling) catch |err| {
                if (expected_err == null) {
                    expected_err = err;
                    expected_loc = loc;
                }
            };
            if (!submit_failed) {
                p.submit(&t, .sapling, scratch, loc) catch {
                    submit_failed = true;
                };
            }
            // Mutate caller buffer immediately to verify queue script ownership.
            lock[0] = 0x6a;
            scratch.coins[0] = .{ .value = 0, .script = &.{0} };
        }
        if (expected_err) |err| {
            try testing.expectError(err, p.drain());
            try testing.expectEqual(expected_loc, p.failed);
        } else {
            try p.drain();
            try testing.expectEqual(@as(?pipeline.Location, null), p.failed);
        }
        try testing.expectEqual(p.sent, p.joined);
        p.reset_error();
    }
    assert(p.sent == p.joined);
}

fn run_batch_fault_trials(
    allocator: std.mem.Allocator,
    workers: u32,
    scratch: *auth.Workspace,
    rng: *seed.Random,
) !void {
    assert(workers >= 2 and workers <= 8);
    var pool: batch.Pool = undefined;
    try pool.init(allocator, workers);
    defer pool.deinit();

    var tx_buf: [128]u8 = undefined;
    const t = try payment(&tx_buf);
    var scripts: [96]u8 = undefined;
    var lock = [_]u8{0x51};

    for (0..24) |tr| {
        const trial: u32 = @intCast(tr);
        const count: usize = 1 + rng.below(96);
        pick_script_plan(rng, trial, count, &scripts);

        var expected_err: ?batch.Error = null;
        pool.begin();
        for (0..count) |i| {
            lock[0] = scripts[i];
            scratch.coins[0] = .{ .value = 200_000, .script = &lock };
            auth.verify(scratch, &t, .sapling) catch |err| {
                if (expected_err == null) expected_err = err;
            };
            pool.submit(&t, .sapling, scratch);
            lock[0] = 0x6a;
            scratch.coins[0] = .{ .value = 0, .script = &.{0} };
        }
        if (expected_err) |err| {
            try testing.expectError(err, pool.finish());
        } else {
            try pool.finish();
        }
        try testing.expectEqual(pool.submitted, pool.joined);
        try testing.expect(!pool.active);
    }
    assert(pool.submitted == pool.joined);
}

test "proptest: checkpoint fast sync matches full verification across random batch splits" {
    const a = testing.allocator;
    var bodies: [400][]const u8 = undefined;
    const data = try load_main_400(a, &bodies);
    defer a.free(data);

    const refs = try a.alloc(BlockRef, 400);
    defer a.free(refs);
    try compute_serial_reference(a, &bodies, refs);

    const banks = try a.alignedAlloc(u8, .of(u64), 2 * @sizeOf(Bytes));
    defer a.free(banks);
    const runner = try a.create(Replay);
    defer a.destroy(runner);

    var rng = seed.Random{ .state = 0xfa57_510c_0000_0001 };
    const worker_counts = [_]u32{ 2, 4, 1, 2 };
    for (0..12) |tr| {
        const trial: u32 = @intCast(tr);
        const workers = worker_counts[tr % worker_counts.len];
        try run_fast_sync_partition(a, banks, runner, &bodies, refs, &rng, trial, workers);
    }
}

test "proptest: checkpoint fast sync fails closed on random single-bit header or body flips" {
    const a = testing.allocator;
    var bodies: [400][]const u8 = undefined;
    const data = try load_main_400(a, &bodies);
    defer a.free(data);

    const banks = try a.alignedAlloc(u8, .of(u64), 2 * @sizeOf(Bytes));
    defer a.free(banks);
    const runner = try a.create(Replay);
    defer a.destroy(runner);

    var rng = seed.Random{ .state = 0xfa57_bad0_0000_0002 };
    for (0..18) |tr| {
        try run_corrupted_span_case(a, banks, runner, &bodies, &rng, @intCast(tr));
    }
}

test "proptest: multi-worker pipeline and batch pools match serial fault verdicts and order" {
    const a = testing.allocator;
    const scratch = try a.create(auth.Workspace);
    defer a.destroy(scratch);
    scratch.init();

    var rng = seed.Random{ .state = 0xfa57_fa17_7000_0003 };
    for ([_]u32{ 1, 2, 4, 8 }) |workers| {
        try run_pipeline_fault_trials(a, workers, scratch, &rng);
    }

    var single: batch.Pool = undefined;
    try testing.expectError(error.InvalidWorkerCount, single.init(a, 1));
    for ([_]u32{ 2, 4, 8 }) |workers| {
        try run_batch_fault_trials(a, workers, scratch, &rng);
    }
}
