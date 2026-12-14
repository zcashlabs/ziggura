//! Adversarial deterministic simulation tests for Mainnet checkpoint fast sync.
//!
//! Exercises `node.Trial` and Mainnet `node.Node(*journal.FaultStore, ...)` with
//! `fast_sync = true` over real Mainnet blocks `1..400` (`fixtures/main-400.bin`)
//! across checkpoint boundaries `128`, `256`, and `384`.
//!
//! Adversarial conditions simulated with `common.seed.Random`:
//! - Forged checkpoint hashes, equivocating intermediate headers, and broken parent links.
//! - Truncated windows (falling back to full verification) and straddling windows.
//! - Mid-span block corruption after authenticating a real checkpoint window.
//! - Reorg attempts (`open_fork`) below committed checkpoints (`CheckpointMismatch`).
//! - Valid forks above checkpoints (same-chain/corrupt-block rejection, stale lease,
//!   cancel, and rollback + re-sync convergence).
//! - `journal.FaultStore` sync faults, `RecoveryRequired` poisoning, `crash_drop_unflushed`,
//!   and restarts alternating between `fast_sync = true` and full verification (`false`).
//! - Exact state, root, balance, catalog, and sorted index convergence via `digest.compute`,
//!   `compare.compare`, and `invariants.check` against a full-verify reference node.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const common = @import("../../common/root.zig");
const c = common.codec;
const Random = common.seed.Random;
const block = @import("../../consensus/root.zig").block;
const checkpoints = @import("../../consensus/root.zig").checkpoints;
const journal = @import("../../storage/root.zig").journal;
const pools = @import("../../state/root.zig").pools;
const node_mod = @import("../../node/root.zig");
const host_mod = node_mod.host;
const compare = node_mod.compare;
const digest = node_mod.digest;
const invariants = node_mod.invariants;

const total_blocks: u32 = 400;
const trial_span: u32 = 140;
const fixed_now: u64 = 1_500_000_000;
const disk_bytes: usize = 2 * 1024 * 1024;
const trial_disk_bytes: usize = 512 * 1024;
const mainnet_header_bytes: usize = 1487;
const ref_heights = [_]u32{ 128, 256, 384, 400 };

const MainnetHost = host_mod.Node(*journal.FaultStore, .{
    .blocks = 512,
    .bytes = 1 << 20,
    .index = .{ .cells = 4096, .changes = 128, .scripts = 131072, .added_scripts = 8192 },
    .undo_writes = 512,
});

const Fixture = struct {
    raw: []u8,
    bodies: [total_blocks][]const u8,
    parents: [total_blocks]c.Hash,
    hashes: [total_blocks]c.Hash,

    fn load(allocator: std.mem.Allocator) !*Fixture {
        assert(total_blocks == 400);
        const fx = try allocator.create(Fixture);
        errdefer allocator.destroy(fx);
        fx.raw = try std.fs.cwd().readFileAlloc(allocator, "fixtures/main-400.bin", c.max_block);
        errdefer allocator.free(fx.raw);
        var reader = try c.Reader.init(fx.raw);
        for (0..total_blocks) |i| {
            const len = try reader.int(u32);
            fx.bodies[i] = try reader.take(len);
            var hr = try c.Reader.init(fx.bodies[i]);
            const hdr = try block.Header.read(&hr, .mainnet);
            fx.parents[i] = hdr.parent;
            fx.hashes[i] = hdr.hash;
        }
        try testing.expectEqual(@as(usize, 0), reader.left());
        assert(fx.bodies[0].len > mainnet_header_bytes);
        return fx;
    }

    fn deinit(self: *Fixture, allocator: std.mem.Allocator) void {
        assert(self.raw.len > 0);
        assert(self.bodies.len == total_blocks);
        allocator.free(self.raw);
        allocator.destroy(self);
    }
};

const Snapshot = struct {
    height: u32,
    tip: c.Hash,
    work: u256,
    balances: pools.Balances,
    roots: pools.Roots,
    sprout_root: c.Hash,
    live: u32,
    fingerprint: [32]u8,
};

fn HostRig(comptime HostType: type, comptime store_bytes: usize, comptime ws_len: usize) type {
    return struct {
        const Self = @This();
        mem: *HostType.Memory,
        staged: []u8,
        durable: []u8,
        ws: []u32,
        scratch: []u8,
        disk: journal.FaultStore,
        host: HostType,

        fn create(allocator: std.mem.Allocator) !*Self {
            assert(store_bytes >= 64 * 1024);
            assert(ws_len >= 1024);
            const rig = try allocator.create(Self);
            errdefer allocator.destroy(rig);
            rig.mem = try allocator.create(HostType.Memory);
            errdefer allocator.destroy(rig.mem);
            rig.staged = try allocator.alloc(u8, store_bytes);
            errdefer allocator.free(rig.staged);
            rig.durable = try allocator.alloc(u8, store_bytes);
            errdefer allocator.free(rig.durable);
            rig.ws = try allocator.alloc(u32, ws_len);
            errdefer allocator.free(rig.ws);
            rig.scratch = try allocator.alloc(u8, c.max_block);
            errdefer allocator.free(rig.scratch);
            rig.disk = journal.FaultStore.init(rig.staged, rig.durable);
            return rig;
        }

        fn destroy(self: *Self, allocator: std.mem.Allocator) void {
            assert(self.staged.len == store_bytes);
            assert(self.ws.len == ws_len);
            allocator.free(self.scratch);
            allocator.free(self.ws);
            allocator.free(self.durable);
            allocator.free(self.staged);
            allocator.destroy(self.mem);
            allocator.destroy(self);
        }

        fn open(self: *Self, tag: u8, opens: u32, fast_sync: bool) !void {
            assert(self.staged.len == store_bytes);
            try self.host.open_configured(
                self.mem,
                &self.disk,
                .mainnet,
                session_id(tag, opens),
                fixed_now,
                false,
                null,
                null,
                fast_sync,
            );
            assert(self.host.fast_sync == fast_sync);
        }
    };
}

const MainnetRig = HostRig(MainnetHost, disk_bytes, 4096);
const TrialRig = HostRig(host_mod.Trial, trial_disk_bytes, 1024);

const Reference = struct {
    rig: *MainnetRig,
    snaps: [ref_heights.len]Snapshot,

    fn build(allocator: std.mem.Allocator, fx: *const Fixture) !*Reference {
        assert(fx.bodies.len == total_blocks);
        const ref = try allocator.create(Reference);
        errdefer allocator.destroy(ref);
        ref.rig = try MainnetRig.create(allocator);
        errdefer ref.rig.destroy(allocator);
        try ref.rig.open(0xAA, 0, false);

        var snap_i: usize = 0;
        for (0..total_blocks) |i| {
            _ = try ref.rig.host.accept(fx.bodies[i], fixed_now);
            const h: u32 = @intCast(i + 1);
            if (snap_i < ref_heights.len and h == ref_heights[snap_i]) {
                ref.snaps[snap_i] = try capture_snapshot(&ref.rig.host, ref.rig.ws);
                snap_i += 1;
            }
        }
        assert(snap_i == ref_heights.len);
        _ = try invariants.check(&ref.rig.host);
        return ref;
    }

    fn deinit(self: *Reference, allocator: std.mem.Allocator) void {
        assert(self.snaps.len == ref_heights.len);
        assert(self.rig.host.catalog.height == total_blocks);
        self.rig.destroy(allocator);
        allocator.destroy(self);
    }

    fn at(self: *const Reference, height: u32) ?*const Snapshot {
        assert(height <= total_blocks);
        assert(self.snaps.len == ref_heights.len);
        for (&self.snaps) |*s| {
            if (s.height == height) return s;
        }
        return null;
    }
};

fn session_id(seed_tag: u8, opens: u32) journal.JournalId {
    assert(@sizeOf(journal.JournalId) == 16);
    var id: journal.JournalId = @splat(seed_tag);
    std.mem.writeInt(u32, id[0..4], opens, .little);
    id[4] ^= 0x5A;
    assert(id[4] == (seed_tag ^ 0x5A));
    return id;
}

fn capture_snapshot(host: anytype, ws: []u32) !Snapshot {
    assert(!host.stopped);
    assert(ws.len >= host.index.table.len);
    const fp = try digest.compute(host, ws);
    return .{
        .height = host.catalog.height,
        .tip = host.catalog.tip(),
        .work = host.head.chain.work,
        .balances = host.head.balances,
        .roots = host.head.notes.roots,
        .sprout_root = host.head.sprout_tree.root(),
        .live = host.index.live,
        .fingerprint = fp,
    };
}

fn assert_matches_snapshot(host: anytype, ws: []u32, want: *const Snapshot) !void {
    assert(!host.stopped);
    assert(ws.len >= host.index.table.len);
    const got = try capture_snapshot(host, ws);
    try testing.expectEqual(want.height, got.height);
    try testing.expectEqual(want.tip, got.tip);
    try testing.expectEqual(want.work, got.work);
    try testing.expectEqual(want.balances, got.balances);
    try testing.expectEqual(want.roots, got.roots);
    try testing.expectEqual(want.sprout_root, got.sprout_root);
    try testing.expectEqual(want.live, got.live);
    try testing.expectEqual(want.fingerprint, got.fingerprint);
    _ = try invariants.check(host);
}

fn assert_full_convergence(
    fast: anytype,
    ref_host: anytype,
    ws_fast: []u32,
    ws_ref: []u32,
) !void {
    assert(!fast.stopped and !ref_host.stopped);
    assert(ws_fast.len >= fast.index.table.len and ws_ref.len >= ref_host.index.table.len);
    const report = try compare.compare(fast, ref_host, ws_fast, ws_ref);
    try testing.expect(report.equal);
    try testing.expectEqual(ref_host.catalog.height, fast.catalog.height);
    try testing.expect(!report.meta_differs);
    try testing.expect(!report.chain_differs);
    try testing.expect(!report.history_differs);
    try testing.expectEqual(@as(u8, 0), report.note_trees_diff_mask);
    try testing.expectEqual(@as(u32, 0), report.missing_in_right);
    try testing.expectEqual(@as(u32, 0), report.missing_in_left);
    try testing.expectEqual(@as(u64, 0), report.total_changed_entries());
    _ = try invariants.check(fast);
}

/// Probes forged checkpoint hashes, equivocating headers inside a span,
/// broken parent links, and truncated windows short of the next checkpoint.
fn probe_adversarial_windows(
    host: anytype,
    fx: *const Fixture,
    rng: *Random,
    max_h: u32,
) !void {
    const base = host.catalog.height;
    assert(base < max_h and max_h <= total_blocks);
    const next_cp = ((base / checkpoints.stride) + 1) * checkpoints.stride;
    if (next_cp > max_h) {
        assert(base >= 384 or max_h < 128);
        return;
    }
    const span_len: usize = next_cp - base;
    assert(span_len >= 1 and span_len <= checkpoints.host_window);

    var parents: [checkpoints.host_window]c.Hash = undefined;
    var hashes: [checkpoints.host_window]c.Hash = undefined;
    @memcpy(parents[0..span_len], fx.parents[base..next_cp]);
    @memcpy(hashes[0..span_len], fx.hashes[base..next_cp]);
    const tip = host.catalog.tip();
    const bit: u8 = @as(u8, 1) << @as(u3, @intCast(rng.below(8)));
    const bpos: usize = rng.below(32);

    // 1) Forged checkpoint hash at `next_cp` fails closed with CheckpointMismatch.
    hashes[span_len - 1][bpos] ^= bit;
    try testing.expectError(
        error.CheckpointMismatch,
        host.authenticate_checkpoints(base, tip, parents[0..span_len], hashes[0..span_len]),
    );
    try testing.expectEqual(@as(u32, 0), host.memory.checkpoint_window.len);
    hashes[span_len - 1][bpos] ^= bit;

    // 2) Equivocating intermediate header hash inside span refuses authentication.
    if (span_len > 1) {
        const mid: usize = rng.below(@intCast(span_len - 1));
        hashes[mid][bpos] ^= bit;
        const eq_hdr = try host.authenticate_checkpoints(
            base,
            tip,
            parents[0..span_len],
            hashes[0..span_len],
        );
        try testing.expectEqual(@as(u32, 0), eq_hdr);
        hashes[mid][bpos] ^= bit;
    }

    // 3) Broken parent link inside span refuses authentication (returns 0).
    const break_at: usize = rng.below(@intCast(span_len));
    parents[break_at][bpos] ^= bit;
    const eq_parent = try host.authenticate_checkpoints(
        base,
        tip,
        parents[0..span_len],
        hashes[0..span_len],
    );
    try testing.expectEqual(@as(u32, 0), eq_parent);

    // 4) Truncated window short of `next_cp` returns 0 (full-verify fallback).
    if (span_len > 1) {
        const trunc: usize = 1 + rng.below(@intCast(span_len - 1));
        const got = try host.authenticate_checkpoints(
            base,
            tip,
            fx.parents[base .. base + trunc],
            fx.hashes[base .. base + trunc],
        );
        try testing.expectEqual(@as(u32, 0), got);
    }
}

/// Feeds a single-bit mutated block body/header to `host.accept` and asserts
/// fail-closed rejection with zero state or durable-log mutation.
fn probe_corrupt_block(
    host: anytype,
    disk: *const journal.FaultStore,
    body: []const u8,
    rng: *Random,
    scratch: []u8,
) !void {
    assert(body.len > mainnet_header_bytes and body.len <= scratch.len);
    const stamp_before = host.index.stamp;
    const durable_before = disk.durable_bytes().len;
    const height_before = host.catalog.height;
    @memcpy(scratch[0..body.len], body);

    const mutate_pos: usize = switch (rng.below(3)) {
        0 => rng.below(36),
        1 => 36 + rng.below(64),
        else => mainnet_header_bytes + rng.below(@intCast(body.len - mainnet_header_bytes)),
    };
    const mask: u8 = @as(u8, 1) << @as(u3, @intCast(rng.below(8)));
    scratch[mutate_pos] ^= mask;

    const verdict = host.accept(scratch[0..body.len], fixed_now);
    try testing.expect(std.meta.isError(verdict));
    try testing.expect(!host.stopped);
    try testing.expectEqual(height_before, host.catalog.height);
    try testing.expect(host.index.stamp.same(stamp_before));
    try testing.expectEqual(durable_before, disk.durable_bytes().len);
    assert(host.head.chain.height == height_before);
}

/// Exercises reorg attempts below a committed checkpoint (`CheckpointMismatch`)
/// and valid forks at/above the checkpoint (isolation, same-chain & corrupt rejection).
fn probe_checkpoint_forks(
    host: anytype,
    disk: *const journal.FaultStore,
    fx: *const Fixture,
    rng: *Random,
    scratch: []u8,
) !void {
    const h = host.catalog.height;
    const cp = checkpoints.last_at_or_below(.mainnet, h);
    assert(cp <= h);
    assert(host.fast_sync);

    if (cp > 0) {
        const bad_targets = [_]u32{ 0, cp - 1, rng.below(cp) };
        for (bad_targets) |target| {
            try testing.expectError(error.CheckpointMismatch, host.open_fork(target, fixed_now));
            try testing.expect(!host.has_live_fork());
        }
    }
    if (h == cp) return;

    const base = cp + rng.below(h - cp);
    const lease = try host.open_fork(base, fixed_now);
    const fork = try host.candidate(lease);
    try testing.expectEqual(base, fork.base);
    try testing.expectEqual(base, fork.catalog.height);
    try testing.expectEqual(host.catalog.entries[base].hash, fork.catalog.tip());

    const same_body = fx.bodies[base];
    try testing.expectError(error.SameChain, host.extend_fork(lease, same_body, fixed_now));

    const durable_before = disk.durable_bytes().len;
    @memcpy(scratch[0..same_body.len], same_body);
    scratch[100] ^= 0x01;
    const ext = host.extend_fork(lease, scratch[0..same_body.len], fixed_now);
    try testing.expect(std.meta.isError(ext));
    try testing.expectEqual(durable_before, disk.durable_bytes().len);
    try testing.expect(std.meta.isError(host.select_fork(lease)));
    try testing.expect(host.cancel_fork(lease));
    try testing.expect(!host.has_live_fork());
    try testing.expectError(error.StaleLease, host.select_fork(lease));
}

/// Injects a `FaultStore` sync failure, verifies poisoned `RecoveryRequired`
/// behavior, drops unflushed bytes, and recovers with either `fast_sync` or full verify.
fn inject_crash_and_recover(
    rig: anytype,
    next_body: []const u8,
    rng: *Random,
    tag: u8,
    opens: *u32,
    reopen_fast_sync: bool,
) !void {
    const height_before = rig.host.catalog.height;
    const tip_before = rig.host.catalog.tip();
    assert(!rig.host.stopped);

    rig.disk.fail_sync_countdown = rng.below(2);
    try testing.expectError(error.IoError, rig.host.accept(next_body, fixed_now));
    try testing.expect(rig.host.stopped);
    try testing.expectEqual(height_before, rig.host.catalog.height);
    try testing.expectError(error.RecoveryRequired, rig.host.accept(next_body, fixed_now));

    rig.disk.crash_drop_unflushed();
    rig.disk.clear_faults();
    opens.* += 1;
    try rig.open(tag, opens.*, reopen_fast_sync);
    try testing.expectEqual(height_before, rig.host.catalog.height);
    try testing.expectEqual(tip_before, rig.host.catalog.tip());
    assert(!rig.host.stopped);
}

fn maybe_authenticate_window(
    host: anytype,
    fx: *const Fixture,
    rng: *Random,
    max_h: u32,
) !void {
    const base = host.catalog.height;
    assert(base < max_h and max_h <= total_blocks);
    if (!host.fast_sync) return;
    const next_cp = ((base / checkpoints.stride) + 1) * checkpoints.stride;
    if (next_cp > max_h) return;

    const mode = rng.below(4);
    if (mode == 0) {
        const span = next_cp - base;
        const trunc: usize = if (span > 1) @max(@as(usize, 1), span / 2) else 0;
        const count = try host.authenticate_checkpoints(
            base,
            host.catalog.tip(),
            fx.parents[base .. base + trunc],
            fx.hashes[base .. base + trunc],
        );
        try testing.expectEqual(@as(u32, 0), count);
        return;
    }
    const extra: usize = if (mode == 1) @min(@as(usize, 12), max_h - next_cp) else 0;
    const end = @min(base + checkpoints.host_window, next_cp + extra);
    const want_auth: u32 = next_cp - base;
    if (end - base >= want_auth and end <= max_h) {
        const got = try host.authenticate_checkpoints(
            base,
            host.catalog.tip(),
            fx.parents[base..end],
            fx.hashes[base..end],
        );
        try testing.expectEqual(want_auth, got);
        assert(host.memory.checkpoint_window.len == want_auth);
    }
}

fn step_mainnet_block(
    rig: *MainnetRig,
    fx: *const Fixture,
    ref: *const Reference,
    rng: *Random,
    opens: *u32,
    next_h: u32,
) !void {
    assert(next_h >= 1 and next_h <= total_blocks);
    assert(rig.host.catalog.height == next_h - 1);
    const body = fx.bodies[next_h - 1];
    const near_cp = (next_h == 128 or next_h == 129 or next_h == 256 or
        next_h == 257 or next_h == 384 or next_h == 385);

    if (next_h == 1 or (next_h - 1) % checkpoints.stride == 0 or rng.below(32) == 0) {
        try probe_adversarial_windows(&rig.host, fx, rng, total_blocks);
        try maybe_authenticate_window(&rig.host, fx, rng, total_blocks);
    }
    if (near_cp or rng.below(29) == 0) {
        try probe_corrupt_block(&rig.host, &rig.disk, body, rng, rig.scratch);
    }
    if (near_cp or rng.below(37) == 0) {
        const reopen_fast = (rng.below(3) != 0);
        try inject_crash_and_recover(rig, body, rng, 0x55, opens, reopen_fast);
        if (!rig.host.fast_sync) {
            opens.* += 1;
            try rig.open(0x55, opens.*, true);
        }
        try maybe_authenticate_window(&rig.host, fx, rng, total_blocks);
    }
    _ = try rig.host.accept(body, fixed_now);
    if (near_cp or next_h == total_blocks or rng.below(41) == 0) {
        try probe_checkpoint_forks(&rig.host, &rig.disk, fx, rng, rig.scratch);
    }
    if (ref.at(next_h)) |snap| {
        try assert_matches_snapshot(&rig.host, rig.ws, snap);
    }
}

fn run_mainnet_dst_case(
    allocator: std.mem.Allocator,
    fx: *const Fixture,
    ref: *const Reference,
    case_seed: u64,
) !void {
    var rng = Random{ .state = case_seed };
    const rig = try MainnetRig.create(allocator);
    defer rig.destroy(allocator);
    var opens: u32 = 1;
    try rig.open(0x55, opens, true);
    assert(rig.host.fast_sync);
    assert(rig.host.catalog.height == 0);

    var next_h: u32 = 1;
    while (next_h <= total_blocks) : (next_h += 1) {
        try step_mainnet_block(rig, fx, ref, &rng, &opens, next_h);
    }
    try assert_full_convergence(&rig.host, &ref.rig.host, rig.ws, ref.rig.ws);

    rig.disk.crash_drop_unflushed();
    for ([_]bool{ false, true }) |mode| {
        opens += 1;
        try rig.open(0x55, opens, mode);
        try assert_full_convergence(&rig.host, &ref.rig.host, rig.ws, ref.rig.ws);
    }
}

fn run_trial_dst_case(
    allocator: std.mem.Allocator,
    fx: *const Fixture,
    ref_128: *const Snapshot,
    case_seed: u64,
) !void {
    var rng = Random{ .state = case_seed };
    const fast = try TrialRig.create(allocator);
    defer fast.destroy(allocator);
    const full = try TrialRig.create(allocator);
    defer full.destroy(allocator);
    var opens: u32 = 1;
    try fast.open(0x77, opens, true);
    try full.open(0x88, 0, false);
    assert(fast.host.fast_sync and !full.host.fast_sync);
    assert(trial_span > checkpoints.stride);

    for (0..trial_span) |i| {
        const h: u32 = @intCast(i + 1);
        const body = fx.bodies[i];
        if (h == 1 or h == 64 or h == 128) {
            try probe_adversarial_windows(&fast.host, fx, &rng, trial_span);
            try maybe_authenticate_window(&fast.host, fx, &rng, trial_span);
        }
        if (h == 64 or h == 128 or h == 129 or h == trial_span) {
            try probe_corrupt_block(&fast.host, &fast.disk, body, &rng, fast.scratch);
        }
        if (h == 127 or h == 128 or h == 129) {
            try inject_crash_and_recover(fast, body, &rng, 0x77, &opens, true);
            try maybe_authenticate_window(&fast.host, fx, &rng, trial_span);
        }
        _ = try fast.host.accept(body, fixed_now);
        _ = try full.host.accept(body, fixed_now);
        if (h >= 128) try probe_checkpoint_forks(&fast.host, &fast.disk, fx, &rng, fast.scratch);
        if (h == 128) try assert_matches_snapshot(&fast.host, fast.ws, ref_128);
    }

    try fast.host.rollback(128, fixed_now);
    try assert_matches_snapshot(&fast.host, fast.ws, ref_128);
    for (128..trial_span) |i| _ = try fast.host.accept(fx.bodies[i], fixed_now);
    try assert_full_convergence(&fast.host, &full.host, fast.ws, full.ws);

    fast.disk.crash_drop_unflushed();
    opens += 1;
    try fast.open(0x77, opens, false);
    try assert_full_convergence(&fast.host, &full.host, fast.ws, full.ws);
}

const SliceSource = struct {
    bodies: []const []const u8,
    pos: usize = 0,

    pub fn next(self: *SliceSource, _: anytype, _: []u8) !?[]const u8 {
        assert(self.pos <= self.bodies.len);
        if (self.pos == self.bodies.len) return null;
        const out = self.bodies[self.pos];
        self.pos += 1;
        assert(out.len > mainnet_header_bytes);
        return out;
    }
};

fn inject_group_fault_and_recover(
    rig: *MainnetRig,
    fx: *const Fixture,
    start: usize,
    end: usize,
    opens: *u32,
) !void {
    assert(end > start and end <= 384);
    assert(rig.host.catalog.height == start);
    var bad_src = SliceSource{ .bodies = fx.bodies[start..end] };
    rig.disk.fail_sync_countdown = 0;
    try testing.expectError(
        error.IoError,
        rig.host.append_offline(&bad_src, @intCast(end - start), fixed_now),
    );
    try testing.expect(rig.host.stopped);
    rig.disk.crash_drop_unflushed();
    rig.disk.clear_faults();
    opens.* += 1;
    try rig.open(0x99, opens.*, true);
    try testing.expectEqual(@as(u32, @intCast(start)), rig.host.catalog.height);
    const reauth = try rig.host.authenticate_checkpoints(
        @intCast(start),
        rig.host.catalog.tip(),
        fx.parents[start..end],
        fx.hashes[start..end],
    );
    try testing.expectEqual(@as(u32, @intCast(end - start)), reauth);
}

fn run_offline_group_fault_case(
    allocator: std.mem.Allocator,
    fx: *const Fixture,
    ref: *const Reference,
) !void {
    const rig = try MainnetRig.create(allocator);
    defer rig.destroy(allocator);
    var opens: u32 = 1;
    try rig.open(0x99, opens, true);
    assert(rig.host.fast_sync);
    assert(rig.host.catalog.height == 0);

    const groups = [_][2]usize{ .{ 0, 128 }, .{ 128, 256 }, .{ 256, 384 }, .{ 384, 400 } };
    for (groups, 0..) |g, gi| {
        const start = g[0];
        const end = g[1];
        if (end <= 384) {
            const auth_n = try rig.host.authenticate_checkpoints(
                @intCast(start),
                rig.host.catalog.tip(),
                fx.parents[start..end],
                fx.hashes[start..end],
            );
            try testing.expectEqual(@as(u32, @intCast(end - start)), auth_n);
        }
        if (gi == 1) try inject_group_fault_and_recover(rig, fx, start, end, &opens);
        var src = SliceSource{ .bodies = fx.bodies[start..end] };
        const added = try rig.host.append_offline(&src, @intCast(end - start), fixed_now);
        try testing.expectEqual(@as(u32, @intCast(end - start)), added);
        if (ref.at(@intCast(end))) |snap| {
            try assert_matches_snapshot(&rig.host, rig.ws, snap);
        }
    }
    try assert_full_convergence(&rig.host, &ref.rig.host, rig.ws, ref.rig.ws);
}

test "checkpoint DST: adversarial windows, forks, crashes, and recovery across 1..400" {
    const a = testing.allocator;
    const fx = try Fixture.load(a);
    defer fx.deinit(a);
    const ref = try Reference.build(a, fx);
    defer ref.deinit(a);

    // 1) Exercise `node.Trial` directly across checkpoint 128 with faults & rollback.
    for ([_]u64{ 0xC0DE_0001, 0xC0DE_0002 }) |s| {
        try run_trial_dst_case(a, fx, ref.at(128).?, s);
    }

    // 2) Exercise full Mainnet 1..400 across checkpoints 128, 256, 384 under seeded faults.
    for ([_]u64{ 0xFA57_0128, 0xFA57_0256, 0xFA57_0384 }) |s| {
        try run_mainnet_dst_case(a, fx, ref, s);
    }

    // 3) Exercise batched offline checkpoint fast-sync groups + FaultStore crash recovery.
    try run_offline_group_fault_case(a, fx, ref);
}
