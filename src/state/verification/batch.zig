//! Fixed authorization workers. Only the ledger owner queues jobs and reaps
//! results. The owner resolves spends in block order and appends the scripts
//! of new outputs to a separate arena. Both script arenas and the raw block
//! must stay in place until finish(), including on every error path.
//!
//! Each semaphore transfers exclusive access to one slot. No worker holds an
//! index, journal, socket or reference to a caller's scratch transaction.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const tx = @import("../../chain/root.zig").transaction;
const auth = @import("../../consensus/root.zig").authorization;
const bridge = @import("../v7/bridge.zig");
const typed = @import("../v7/verify.zig");

pub const Error = auth.Error || typed.Error;
pub const max_workers = 8;
const stack_bytes = 8 * 1024 * 1024;
const Job = union(enum) {
    stop,
    legacy: struct { transaction: tx.Tx, epoch: rules.Epoch },
    v7: bridge.V7Tx,
};

const Lane = struct {
    start: std.Thread.Semaphore,
    done: std.Thread.Semaphore,
    job: Job,
    result: ?Error,
    standard: auth.Workspace,
    modern: typed.Workspace,

    fn init(self: *Lane) void {
        self.start = .{};
        self.done = .{};
        self.job = .stop;
        self.result = null;
        self.standard.init();
        self.modern.init();
        assert(self.start.permits == 0);
        assert(self.done.permits == 0);
    }

    fn execute(self: *Lane) Error!void {
        const job = &self.job;
        assert(job.* != .stop);
        switch (job.*) {
            .stop => unreachable,
            .legacy => |*legacy| {
                assert(legacy.transaction.version <= 6);
                try auth.verify(&self.standard, &legacy.transaction, legacy.epoch);
            },
            .v7 => |*t| {
                const inputs = &t.view.transparent;
                assert(t.view.version == 7);
                try typed.verify(t, &self.modern, inputs.input_count, inputs.pq_input_count);
            },
        }
    }

    fn run(self: *Lane) void {
        // Exactly one wake per job and one final wake for shutdown.
        const job = &self.job;
        self.start.wait();
        while (job.* != .stop) {
            assert(job.* == .legacy or job.* == .v7);
            self.result = null;
            self.execute() catch |err| {
                self.result = err;
            };
            assert(job.* != .stop);
            self.done.post();
            self.start.wait();
        }
    }
};

pub const Pool = struct {
    allocator: std.mem.Allocator,
    lanes: [max_workers]*Lane,
    threads: [max_workers]std.Thread,
    count: u32,
    active: bool,
    submitted: u32,
    joined: u32,
    first_error: ?Error,

    /// Allocate once before opening the journal. Undo a partial startup in
    /// reverse order, even when thread creation fails between allocations.
    pub fn init(self: *Pool, allocator: std.mem.Allocator, count: u32) !void {
        if (count < 2 or count > max_workers) return error.InvalidWorkerCount;
        self.count = 0;
        self.allocator = allocator;
        self.active = false;
        self.submitted = 0;
        self.joined = 0;
        self.first_error = null;
        errdefer self.deinit();
        while (self.count < count) : (self.count += 1) {
            const lane = try allocator.create(Lane);
            errdefer allocator.destroy(lane);
            lane.init();
            self.lanes[self.count] = lane;
            self.threads[self.count] = try std.Thread.spawn(
                .{ .stack_size = stack_bytes },
                Lane.run,
                .{lane},
            );
        }
        assert(self.count == count);
        assert(self.submitted == self.joined);
    }

    pub fn deinit(self: *Pool) void {
        assert(!self.active);
        assert(self.submitted == self.joined);
        while (self.count != 0) {
            self.count -= 1;
            const lane = self.lanes[self.count];
            lane.job = .stop;
            lane.start.post();
            self.threads[self.count].join();
            self.allocator.destroy(lane);
        }
        assert(self.count == 0);
    }

    pub fn begin(self: *Pool) void {
        assert(self.count >= 2 and self.count <= max_workers);
        assert(!self.active and self.joined == self.submitted);
        self.active = true;
        self.submitted = 0;
        self.joined = 0;
        self.first_error = null;
    }

    // Retire in FIFO order. Completion order cannot choose a different error.
    fn reap(self: *Pool) void {
        assert(self.active and self.joined < self.submitted);
        const lane = self.lanes[self.joined % self.count];
        lane.done.wait();
        if (self.first_error == null) self.first_error = lane.result;
        self.joined += 1;
        assert(self.submitted - self.joined < self.count);
    }

    fn acquire(self: *Pool) *Lane {
        assert(self.active and self.submitted >= self.joined);
        assert(self.submitted < c.max_block / 60);
        if (self.submitted - self.joined == self.count) self.reap();
        const lane = self.lanes[self.submitted % self.count];
        self.submitted += 1;
        assert(self.submitted - self.joined <= self.count);
        return lane;
    }

    pub fn submit(
        self: *Pool,
        t: *const tx.Tx,
        epoch: rules.Epoch,
        src: *const auth.Workspace,
    ) void {
        assert(epoch.permits(t.version));
        const count = if (t.is_coinbase()) 0 else t.input_count;
        const lane = self.acquire();
        const scratch = &lane.standard;
        assert(count <= scratch.coins.len);
        if (count > 0) @memcpy(scratch.coins[0..count], src.coins[0..count]);
        lane.job = .{ .legacy = .{ .transaction = t.*, .epoch = epoch } };
        lane.start.post();
    }

    pub fn submit_v7(self: *Pool, t: *const bridge.V7Tx, src: *const typed.Workspace) void {
        const normal = t.view.transparent.input_count;
        const pq = t.view.transparent.pq_input_count;
        assert(normal <= typed.max_tx_inputs);
        assert(pq <= typed.max_tx_inputs);
        const lane = self.acquire();
        const scratch = &lane.modern;
        @memcpy(scratch.legacy_coins[0..normal], src.legacy_coins[0..normal]);
        @memcpy(scratch.pq_coins[0..pq], src.pq_coins[0..pq]);
        lane.job = .{ .v7 = t.* };
        lane.start.post();
    }

    /// This is a barrier on success AND failure. The first authorization error
    /// precedes any subsequent state error because order follows the wire.
    pub fn finish(self: *Pool) Error!void {
        assert(self.active);
        while (self.joined < self.submitted) self.reap();
        assert(self.submitted == self.joined);
        self.active = false;
        if (self.first_error) |err| return err;
    }
};

comptime {
    assert(@sizeOf(Lane) <= 48 * 1024 * 1024);
    assert(@sizeOf(Pool) <= 1024);
    assert(max_workers >= 2);
}
