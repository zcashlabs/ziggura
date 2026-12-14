//! One bounded FIFO for historical, grouped and single-block authorization.
//! The sole producer holds transaction bytes immutable until drain(). Workers
//! never read the index and may finish in any order. The ledger observes results
//! in submission order, even after a later transaction or state check fails.
const std = @import("std");
const assert = std.debug.assert;
const rules = @import("../../chain/root.zig").rules;
const tx = @import("../../chain/root.zig").transaction;
const auth = @import("../../consensus/root.zig").authorization;
const bridge = @import("../v7/bridge.zig");
const typed = @import("../v7/verify.zig");
const inputs = @import("inputs.zig");
const spends = auth.spends;
const preflight = @import("preflight.zig");
const trees = @import("trees.zig");

pub const max_threads = 32;
pub const capacity = 512;
pub const Error = auth.Error || typed.Error;

pub const Location = struct {
    height: u32,
    position: u32,
};

const Request = struct {
    transaction: bridge.LedgerTx,
    epoch: rules.Epoch,
    at: Location,
    ordinal: u32 = 0,
};

const Worker = struct {
    standard: auth.Workspace,
    modern: typed.Workspace,

    fn execute(self: *Worker, request: *const Request, src: inputs.Source) Error!void {
        switch (request.transaction) {
            .legacy => |*t| {
                const count = if (request.ordinal == 0 and !t.is_coinbase()) t.input_count else 0;
                assert(count == src.coins.len);
                assert(src.pq.len == 0);
                const work = &self.standard;
                @memcpy(work.coins[0..count], src.coins);
                try auth.verify_job(work, t, request.epoch, request.ordinal);
            },
            .v7 => |*t| {
                const work = &self.modern;
                const count = t.view.transparent.input_count;
                const pq = t.view.transparent.pq_input_count;
                assert(count == src.coins.len and pq == src.pq.len);
                assert(request.ordinal == 0);
                @memcpy(work.legacy_coins[0..count], src.coins);
                @memcpy(work.pq_coins[0..pq], src.pq);
                try typed.verify(t, work, count, pq);
            },
        }
    }
};

const Job = struct {
    request: Request,
    view: inputs.View,
    scripts: ?spends.Range,
    result: ?Error,
    done: std.Thread.Semaphore,

    fn execute(self: *Job, worker: *Worker) void {
        assert(self.result == null);
        const src = inputs.Source{ .coins = self.view.coins, .pq = self.view.pq };
        if (self.scripts) |*range| {
            assert(self.request.ordinal == 0 and src.pq.len == 0);
            const machine = &worker.standard.machine;
            const tx_ptr = &self.request.transaction.legacy;
            range.check(machine, tx_ptr, src.coins) catch |err| {
                self.result = err;
            };
        } else {
            worker.execute(&self.request, src) catch |err| {
                self.result = err;
            };
        }
        assert(self.view.coins.len <= typed.max_tx_inputs);
        self.done.post();
    }
};

const Work = union(enum) {
    authorization: *Job,
    inspect: *preflight.Task,
    tree: *trees.Task,
};

pub const Pool = struct {
    inspections: []preflight.Task,
    tree_tasks: []trees.Task,
    allocator: std.mem.Allocator,
    jobs: []Job,
    ring: inputs.Ring,
    scratch: [max_threads]*Worker,
    threads: [max_threads]std.Thread,
    count: u32,
    mutex: std.Thread.Mutex,
    ready: std.Thread.Condition,
    stopping: bool,
    sent: u64,
    taken: u64,
    joined: u64,
    failed: ?Location,
    first_error: ?Error,

    pub fn init(self: *Pool, allocator: std.mem.Allocator, count: u32) !void {
        return self.init_with_entropy(allocator, count, null);
    }

    /// Keep the pool at the same address until deinit(). Supply OS entropy
    /// to combine proofs. Without it workers check every equation individually.
    pub fn init_with_entropy(
        self: *Pool,
        allocator: std.mem.Allocator,
        count: u32,
        entropy: ?std.Random,
    ) !void {
        self.count = 0;
        if (count < 1 or count > max_threads) return error.InvalidWorkerCount;
        const jobs = try allocator.alloc(Job, capacity);
        const ring = inputs.Ring.init(allocator) catch |err| {
            allocator.free(jobs);
            return err;
        };
        for (jobs) |*job| job.done = .{};
        self.* = .{
            .allocator = allocator,
            .jobs = jobs,
            .inspections = &.{},
            .tree_tasks = &.{},
            .ring = ring,
            .scratch = undefined,
            .threads = undefined,
            .count = 0,
            .mutex = .{},
            .ready = .{},
            .stopping = false,
            .sent = 0,
            .taken = 0,
            .joined = 0,
            .failed = null,
            .first_error = null,
        };
        errdefer self.deinit();
        while (self.count < count) : (self.count += 1) {
            const worker = try allocator.create(Worker);
            errdefer allocator.destroy(worker);
            worker.standard.init();
            worker.modern.init();
            if (entropy) |source| worker.standard.enable_batch(source);
            errdefer worker.standard.wipe_batch();
            self.scratch[self.count] = worker;
            self.threads[self.count] = try std.Thread.spawn(
                .{ .stack_size = 8 * 1024 * 1024 },
                run,
                .{ self, worker },
            );
        }
        assert(self.count == count);
        assert(self.joined == 0);
    }

    pub fn deinit(self: *Pool) void {
        assert(self.joined == self.sent);
        self.mutex.lock();
        self.stopping = true;
        self.ready.broadcast();
        self.mutex.unlock();
        for (0..self.count) |n| {
            self.threads[n].join();
            self.scratch[n].standard.wipe_batch();
            self.allocator.destroy(self.scratch[n]);
        }
        assert(self.taken == self.sent);
        assert(self.inspections.len == 0);
        assert(self.tree_tasks.len == 0);
        self.ring.deinit(self.allocator);
        self.allocator.free(self.jobs);
        self.count = 0;
    }

    pub fn reset_error(self: *Pool) void {
        assert(self.joined == self.sent);
        assert(self.ring.read == self.ring.write);
        self.failed = null;
        self.first_error = null;
    }

    /// Called only between drained ranges. The ledger may submit authorizations
    /// as soon as the first block is ready, while later checks finish.
    pub fn inspect(self: *Pool, tasks: []preflight.Task) void {
        assert(self.joined == self.sent);
        assert(tasks.len > 0 and tasks.len <= preflight.limit);
        self.mutex.lock();
        defer self.mutex.unlock();
        assert(self.inspections.len == 0);
        self.inspections = tasks;
        self.ready.broadcast();
    }

    pub fn run_trees(self: *Pool, tasks: []trees.Task) void {
        assert(self.joined == self.sent);
        assert(tasks.len > 0 and tasks.len <= trees.max_tasks);
        self.mutex.lock();
        defer self.mutex.unlock();
        assert(self.tree_tasks.len == 0);
        self.tree_tasks = tasks;
        self.ready.broadcast();
    }

    fn take(self: *Pool) ?Work {
        self.mutex.lock();
        defer self.mutex.unlock();
        while (self.inspections.len == 0 and self.tree_tasks.len == 0 and
            self.taken == self.sent and !self.stopping)
        {
            self.ready.wait(&self.mutex);
        }
        if (self.stopping) return null;
        if (self.inspections.len != 0) {
            const task = &self.inspections[0];
            self.inspections = self.inspections[1..];
            return .{ .inspect = task };
        }
        if (self.tree_tasks.len != 0) {
            const task = &self.tree_tasks[0];
            self.tree_tasks = self.tree_tasks[1..];
            return .{ .tree = task };
        }
        assert(self.taken < self.sent);
        assert(self.sent - self.taken <= capacity);
        const job = &self.jobs[self.taken % capacity];
        self.taken += 1;
        return .{ .authorization = job };
    }

    fn run(self: *Pool, worker: *Worker) void {
        assert(self.jobs.len == capacity);
        while (self.take()) |task| switch (task) {
            .authorization => |job| job.execute(worker),
            .inspect => |job| job.execute(),
            .tree => |job| job.execute(),
        };
        assert(self.stopping);
    }

    pub fn submit(
        self: *Pool,
        transaction: *const tx.Tx,
        epoch: rules.Epoch,
        src: *const auth.Workspace,
        at: Location,
    ) Error!void {
        assert(self.failed == null);
        assert(epoch.permits(transaction.version));
        const count = auth.job_count(transaction);
        const n = if (transaction.is_coinbase()) 0 else transaction.input_count;
        var request = Request{
            .transaction = .{ .legacy = transaction.* },
            .epoch = epoch,
            .at = at,
        };
        while (request.ordinal < count) : (request.ordinal += 1) {
            const needed = if (request.ordinal == 0) n else 0;
            try self.enqueue(&request, .{ .coins = src.coins[0..needed] });
        }
        assert(request.ordinal == count);
    }

    pub fn submit_v7(
        self: *Pool,
        transaction: *const bridge.V7Tx,
        src: *const typed.Workspace,
        at: Location,
    ) Error!void {
        assert(self.failed == null);
        assert(transaction.view.version == 7);
        const request = Request{ .transaction = .{ .v7 = transaction.* }, .epoch = .nu8, .at = at };
        const t = &transaction.view.transparent;
        try self.enqueue(&request, .{
            .coins = src.legacy_coins[0..t.input_count],
            .pq = src.pq_coins[0..t.pq_input_count],
        });
    }

    fn enqueue(self: *Pool, request: *const Request, src: inputs.Source) Error!void {
        assert(self.sent - self.joined <= capacity);
        const size = src.size() orelse {
            // After a barrier every worker is idle until the next enqueue.
            // Use worker zero's scratch on this thread for oversized scripts.
            try self.drain();
            self.scratch[0].execute(request, src) catch |err| {
                self.failed = request.at;
                self.first_error = err;
                return err;
            };
            return;
        };
        if (request.transaction == .legacy and request.ordinal == 0 and self.count > 1) {
            const t = &request.transaction.legacy;
            if (spends.can_split(t)) {
                const branch = request.epoch.branch();
                const plan = spends.Plan.init(t, branch, src.coins) catch |err| {
                    try self.drain();
                    self.failed = request.at;
                    self.first_error = err;
                    return err;
                };
                return self.publish(request, src, size, &plan);
            }
        }
        try self.publish(request, src, size, null);
    }

    /// Reserve the whole set before copying. The final FIFO slot releases the
    /// shared script storage even when the last range finishes first.
    fn publish(
        self: *Pool,
        request: *const Request,
        src: inputs.Source,
        size: u32,
        plan: ?*const spends.Plan,
    ) Error!void {
        comptime assert(spends.max_parts <= capacity);
        const count = if (plan) |p| p.parts else 1;
        assert(count >= 1 and count <= capacity);
        while (self.sent - self.joined + count > capacity) try self.retire();
        const start = self.ring.write;
        const view = for (0..capacity) |_| {
            if (self.ring.copy(src, size)) |v| break v;
            try self.retire();
        } else unreachable;
        for (0..count) |i| {
            const job = &self.jobs[(self.sent + i) % capacity];
            job.view = view;
            if (i + 1 < count) job.view.end = start;
            job.request = request.*;
            job.scripts = if (plan) |p| p.range(@intCast(i)) else null;
            job.result = null;
        }
        self.mutex.lock();
        self.sent += count;
        if (count == 1) self.ready.signal() else self.ready.broadcast();
        self.mutex.unlock();
    }

    fn retire(self: *Pool) Error!void {
        assert(self.joined < self.sent);
        assert(self.sent - self.joined <= capacity);
        const job = &self.jobs[self.joined % capacity];
        job.done.wait();
        self.joined += 1;
        self.ring.release(job.view.end);
        if (job.result) |err| {
            if (self.failed == null) {
                self.failed = job.request.at;
                self.first_error = err;
            }
            return err;
        }
    }

    pub fn drain(self: *Pool) Error!void {
        assert(self.joined <= self.sent);
        while (self.joined != self.sent) self.retire() catch {};
        assert(self.joined == self.sent);
        assert(self.ring.read == self.ring.write);
        if (self.first_error) |err| return err;
    }
};

test {
    _ = inputs;
    _ = trees;
}
