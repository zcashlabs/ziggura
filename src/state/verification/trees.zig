//! Parallel note-commitment tree reduction and root evaluation for historical
//! ranges. Workers read only immutable block bytes and pure tree frontiers.
//! The ledger applies precomputed results in height order and falls back to
//! sequential appends whenever a block has non-canonical or v7 commitments.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const consensus = @import("../../consensus/root.zig");
const block = consensus.block;
const block_tx = consensus.block_transaction;
const sapling = consensus.sapling_tree;
const orchard = consensus.orchard_tree;
const pools = @import("../pools.zig");
const subtrees = @import("../subtree_index.zig");
const preflight = @import("preflight.zig");

pub const limit = preflight.limit;
pub const max_tasks = limit * 3;

const ReduceSapling = struct {
    parsed: *const block.Parsed,
    start_count: u64,
    expected: u32,
    out: *sapling.Summary,
    ok: *bool,
};

const ReduceActions = struct {
    parsed: *const block.Parsed,
    start_count: u64,
    expected: u32,
    is_ironwood: bool,
    out: *orchard.Summary,
    ok: *bool,
};

const RootSapling = struct {
    tree: *const sapling.Tree,
    out: *c.Hash,
};

const RootOrchard = struct {
    tree: *const orchard.Tree,
    out: *c.Hash,
};

pub const Task = struct {
    kind: union(enum) {
        reduce_sapling: ReduceSapling,
        reduce_actions: ReduceActions,
        root_sapling: RootSapling,
        root_orchard: RootOrchard,
    },
    done: std.Thread.Semaphore = .{},

    pub fn execute(self: *Task) void {
        defer self.done.post();
        switch (self.kind) {
            .reduce_sapling => |job| run_reduce_sapling(job),
            .reduce_actions => |job| run_reduce_actions(job),
            .root_sapling => |job| {
                assert(job.tree.size() > 0);
                job.out.* = job.tree.root();
            },
            .root_orchard => |job| {
                assert(job.tree.size() > 0);
                job.out.* = job.tree.root();
            },
        }
    }
};

fn run_reduce_sapling(job: ReduceSapling) void {
    assert(job.expected > 0);
    var builder = sapling.Builder.init(job.start_count);
    var reader = c.Reader.init(job.parsed.transactions) catch {
        job.ok.* = false;
        return;
    };
    for (0..job.parsed.count) |_| {
        const item = block_tx.BlockTx.read(&reader) catch {
            job.ok.* = false;
            return;
        };
        const t = item.standard_tx();
        const bundle = &t.sapling;
        const stride: u32 = if (t.version >= 5) 756 else 948;
        for (0..bundle.output_count) |n| {
            const cmu = bundle.outputs[n * stride + 32 ..][0..32].*;
            builder.push(cmu) catch {
                job.ok.* = false;
                return;
            };
        }
    }
    assert(builder.summary.leaves == job.expected);
    job.out.* = builder.finish();
    job.ok.* = true;
}

fn run_reduce_actions(job: ReduceActions) void {
    assert(job.expected > 0);
    var builder = orchard.Builder.init(job.start_count);
    var reader = c.Reader.init(job.parsed.transactions) catch {
        job.ok.* = false;
        return;
    };
    for (0..job.parsed.count) |_| {
        const item = block_tx.BlockTx.read(&reader) catch {
            job.ok.* = false;
            return;
        };
        const t = item.standard_tx();
        const bundle = if (job.is_ironwood) &t.ironwood else &t.orchard;
        for (0..bundle.count) |n| {
            const cmx = bundle.items[n * 820 + 96 ..][0..32].*;
            builder.push(cmx) catch {
                job.ok.* = false;
                return;
            };
        }
    }
    assert(builder.summary.leaves == job.expected);
    job.out.* = builder.finish();
    job.ok.* = true;
}

const Counts = struct {
    sapling: u32 = 0,
    orchard: u32 = 0,
    ironwood: u32 = 0,
};

pub const Window = struct {
    sapling_sums: [limit]sapling.Summary,
    orchard_sums: [limit]orchard.Summary,
    ironwood_sums: [limit]orchard.Summary,
    counts: [limit]Counts,
    ok: [limit][3]bool,
    dirty: [limit][3]bool,
    states: [limit]pools.Trees,
    tasks: [max_tasks]Task,
    valid_len: u32,
    ready_len: u32,

    pub fn prepare_reductions(
        self: *Window,
        base: *const pools.Trees,
        inspected: []const preflight.Task,
    ) []Task {
        assert(inspected.len > 0 and inspected.len <= limit);
        var s_pos = base.s.size();
        var o_pos = base.o.size();
        var i_pos = base.i.size();
        var n_tasks: u32 = 0;
        var b: u32 = 0;
        while (b < inspected.len) : (b += 1) {
            const info = if (inspected[b].result) |*v| v else |_| break;
            const checks = info.checks catch break;
            const rep = &checks.report;
            if (rep.v7_tx != 0) break;
            const sc = rep.sapling_outputs;
            const oc = rep.budget.orchard;
            const ic = rep.budget.ironwood;
            if (sc >= sapling.subtree_leaves or oc >= orchard.subtree_leaves or
                ic >= orchard.subtree_leaves) break;
            if (sc > sapling.max_leaves - s_pos or oc > orchard.max_leaves - o_pos or
                ic > orchard.max_leaves - i_pos) break;
            self.counts[b] = .{ .sapling = sc, .orchard = oc, .ironwood = ic };
            self.ok[b] = @splat(true);
            if (sc > 0) {
                self.tasks[n_tasks] = .{ .kind = .{ .reduce_sapling = .{
                    .parsed = &info.parsed,
                    .start_count = s_pos,
                    .expected = sc,
                    .out = &self.sapling_sums[b],
                    .ok = &self.ok[b][0],
                } } };
                n_tasks += 1;
                s_pos += sc;
            }
            if (oc > 0) {
                self.tasks[n_tasks] = .{ .kind = .{ .reduce_actions = .{
                    .parsed = &info.parsed,
                    .start_count = o_pos,
                    .expected = oc,
                    .is_ironwood = false,
                    .out = &self.orchard_sums[b],
                    .ok = &self.ok[b][1],
                } } };
                n_tasks += 1;
                o_pos += oc;
            }
            if (ic > 0) {
                self.tasks[n_tasks] = .{ .kind = .{ .reduce_actions = .{
                    .parsed = &info.parsed,
                    .start_count = i_pos,
                    .expected = ic,
                    .is_ironwood = true,
                    .out = &self.ironwood_sums[b],
                    .ok = &self.ok[b][2],
                } } };
                n_tasks += 1;
                i_pos += ic;
            }
        }
        self.valid_len = b;
        self.ready_len = 0;
        assert(n_tasks <= max_tasks);
        return self.tasks[0..n_tasks];
    }

    pub fn merge_and_prepare_roots(
        self: *Window,
        base: *const pools.Trees,
        reduce_count: u32,
    ) []Task {
        assert(reduce_count <= max_tasks);
        for (self.tasks[0..reduce_count]) |*task| task.done.wait();
        var cur = base.*;
        var n_tasks: u32 = 0;
        var b: u32 = 0;
        while (b < self.valid_len) : (b += 1) {
            if (!self.ok[b][0] or !self.ok[b][1] or !self.ok[b][2]) break;
            if (!self.apply_block_summaries(&cur, b)) break;
            self.states[b] = cur;
            self.states[b].dirty = @splat(false);
            self.dirty[b] = cur.dirty;
            if (cur.dirty[0]) {
                self.tasks[n_tasks] = .{ .kind = .{ .root_sapling = .{
                    .tree = &self.states[b].s,
                    .out = &self.states[b].roots[0],
                } } };
                n_tasks += 1;
            }
            if (cur.dirty[1]) {
                self.tasks[n_tasks] = .{ .kind = .{ .root_orchard = .{
                    .tree = &self.states[b].o,
                    .out = &self.states[b].roots[1],
                } } };
                n_tasks += 1;
            }
            if (cur.dirty[2]) {
                self.tasks[n_tasks] = .{ .kind = .{ .root_orchard = .{
                    .tree = &self.states[b].i,
                    .out = &self.states[b].roots[2],
                } } };
                n_tasks += 1;
            }
        }
        self.ready_len = b;
        assert(n_tasks <= max_tasks);
        return self.tasks[0..n_tasks];
    }

    fn apply_block_summaries(self: *const Window, cur: *pools.Trees, b: u32) bool {
        assert(b < self.valid_len);
        const cnt = self.counts[b];
        cur.completed = subtrees.none;
        cur.dirty = @splat(false);
        if (cnt.sapling > 0) {
            const comp = cur.s.append_summary(&self.sapling_sums[b]) catch return false;
            if (comp) |r| {
                const boundary = (cur.s.size() / subtrees.leaves) * subtrees.leaves;
                subtrees.complete(&cur.completed, .sapling, boundary, r);
            }
            cur.dirty[0] = true;
        }
        if (cnt.orchard > 0) {
            const comp = cur.o.append_summary(&self.orchard_sums[b]) catch return false;
            if (comp) |r| {
                const boundary = (cur.o.size() / subtrees.leaves) * subtrees.leaves;
                subtrees.complete(&cur.completed, .orchard, boundary, r);
            }
            cur.dirty[1] = true;
        }
        if (cnt.ironwood > 0) {
            const comp = cur.i.append_summary(&self.ironwood_sums[b]) catch return false;
            if (comp) |r| {
                const boundary = (cur.i.size() / subtrees.leaves) * subtrees.leaves;
                subtrees.complete(&cur.completed, .ironwood, boundary, r);
            }
            cur.dirty[2] = true;
        }
        assert(!cur.dirty[0] or cnt.sapling > 0);
        return true;
    }

    pub fn finish_roots(self: *Window, base: *const pools.Trees, root_count: u32) void {
        assert(root_count <= max_tasks);
        for (self.tasks[0..root_count]) |*task| task.done.wait();
        for (0..self.ready_len) |b| {
            for (0..3) |p| {
                if (!self.dirty[b][p]) {
                    self.states[b].roots[p] = if (b == 0)
                        base.roots[p]
                    else
                        self.states[b - 1].roots[p];
                }
            }
        }
        assert(self.ready_len <= self.valid_len);
    }

    pub fn get(self: *const Window, index: usize) ?*const pools.Trees {
        assert(self.ready_len <= limit);
        assert(index < limit);
        return if (index < self.ready_len) &self.states[index] else null;
    }
};

fn sequential_trees(base: *const pools.Trees, parsed: *const block.Parsed) !pools.Trees {
    var out = base.*;
    out.completed = subtrees.none;
    out.dirty = @splat(false);
    var reader = try c.Reader.init(parsed.transactions);
    for (0..parsed.count) |_| {
        const item = try block_tx.BlockTx.read(&reader);
        const t = item.standard_tx();
        const stride: u32 = if (t.version >= 5) 756 else 948;
        for (0..t.sapling.output_count) |n| {
            const cmu = t.sapling.outputs[n * stride + 32 ..][0..32].*;
            if (try out.s.append_tracking(cmu)) |r| {
                subtrees.complete(&out.completed, .sapling, out.s.size(), r);
            }
            out.dirty[0] = true;
        }
        for (0..t.orchard.count) |n| {
            const cmx = t.orchard.items[n * 820 + 96 ..][0..32].*;
            if (try out.o.append_tracking(cmx)) |r| {
                subtrees.complete(&out.completed, .orchard, out.o.size(), r);
            }
            out.dirty[1] = true;
        }
        for (0..t.ironwood.count) |n| {
            const cmx = t.ironwood.items[n * 820 + 96 ..][0..32].*;
            if (try out.i.append_tracking(cmx)) |r| {
                subtrees.complete(&out.completed, .ironwood, out.i.size(), r);
            }
            out.dirty[2] = true;
        }
    }
    if (out.dirty[0]) out.roots[0] = out.s.root();
    if (out.dirty[1]) out.roots[1] = out.o.root();
    if (out.dirty[2]) out.roots[2] = out.i.root();
    out.dirty = @splat(false);
    assert(reader.left() == 0);
    return out;
}

test "parallel trees Window matches sequential appends on real mainnet blocks and falls back" {
    const testing = std.testing;
    const pipeline = @import("pipeline.zig");
    const a = testing.allocator;
    const raw_blocks = [_][]const u8{
        @embedFile("../../testdata/mainnet/main-1687106.bin"),
        @embedFile("../../testdata/mainnet/main-1687108.bin"),
        @embedFile("../../testdata/mainnet/main-1687121.bin"),
        @embedFile("../../testdata/mainnet/main-3543338.bin"),
    };
    const heights = [_]u32{ 1_687_106, 1_687_108, 1_687_121, 3_543_338 };
    var tasks: [raw_blocks.len]preflight.Task = undefined;
    for (&tasks, raw_blocks, heights) |*task, bytes, h| {
        task.* = .{ .bytes = bytes, .height = h, .done = .{}, .result = undefined };
        task.execute();
        task.done.wait();
    }
    var base = pools.Trees.init();
    try base.s.append([_]u8{1} ++ [_]u8{0} ** 31);
    try base.o.append([_]u8{2} ++ [_]u8{0} ** 31);
    base.roots[0] = base.s.root();
    base.roots[1] = base.o.root();

    var pool: pipeline.Pool = undefined;
    try pool.init(a, 4);
    defer pool.deinit();
    const win = try a.create(Window);
    defer a.destroy(win);

    const reduce = win.prepare_reductions(&base, &tasks);
    try testing.expect(reduce.len > 0);
    pool.run_trees(reduce);
    const roots = win.merge_and_prepare_roots(&base, @intCast(reduce.len));
    if (roots.len > 0) {
        pool.run_trees(roots);
        win.finish_roots(&base, @intCast(roots.len));
    }
    try testing.expectEqual(@as(u32, raw_blocks.len), win.ready_len);
    var expected = base;
    for (0..raw_blocks.len) |i| {
        const info = try tasks[i].result;
        expected = try sequential_trees(&expected, &info.parsed);
        const got = win.get(i).?;
        try testing.expect(std.meta.eql(expected, got.*));
    }

    // Mutate one Sapling cmu in block 1 to non-canonical -> ready_len stops at 1.
    const bad = try a.dupe(u8, raw_blocks[1]);
    defer a.free(bad);
    const parsed1 = try block.Parsed.parse(bad, .mainnet);
    var rd = try c.Reader.init(parsed1.transactions);
    for (0..parsed1.count) |_| {
        const item = try block_tx.BlockTx.read(&rd);
        const t = item.standard_tx();
        if (t.sapling.output_count > 0) {
            const off = @intFromPtr(t.sapling.outputs.ptr) - @intFromPtr(bad.ptr) + 32;
            @memset(bad[off..][0..32], 0xff);
            break;
        }
    }
    tasks[1].result = .{
        .height = heights[1],
        .parsed = try block.Parsed.parse(bad, .mainnet),
        .checks = (try tasks[1].result).checks,
    };
    const reduce2 = win.prepare_reductions(&base, &tasks);
    pool.run_trees(reduce2);
    const roots2 = win.merge_and_prepare_roots(&base, @intCast(reduce2.len));
    if (roots2.len > 0) {
        pool.run_trees(roots2);
        win.finish_roots(&base, @intCast(roots2.len));
    }
    try testing.expectEqual(@as(u32, 1), win.ready_len);
    try testing.expect(win.get(0) != null and win.get(1) == null);
}
