//! One bounded FIFO for historical, grouped and single-block authorization.
//! The sole producer holds transaction bytes immutable until drain(). Workers
//! never read the index and may finish in any order. The ledger observes results
//! in submission order, even after a later transaction or state check fails.
const std = @import("std");
const assert = std.debug.assert;
const rules = @import("../../chain/root.zig").rules;
const tx = @import("../../chain/root.zig").transaction;
const auth = @import("../../consensus/root.zig").authorization;
const orchard_auth = @import("../../consensus/root.zig").orchard_auth;
const sighash = @import("../../consensus/root.zig").sighash;
const halo = @import("../../crypto/root.zig").halo2;
const queries = @import("../../crypto/root.zig").queries;
const bridge = @import("../v7/bridge.zig");
const typed = @import("../v7/verify.zig");
const inputs = @import("inputs.zig");
const spends = auth.spends;
const preflight = @import("preflight.zig");
const trees = @import("trees.zig");

pub const max_threads = 32;
pub const capacity = 512;
pub const Error = auth.Error || typed.Error;

const halo_batch_slots: usize = 64;
const max_batch_txs: usize = 32;
const max_batch_bundles: usize = max_batch_txs * 2;

const HaloItem = struct {
    transaction: tx.Tx,
    epoch: rules.Epoch,
    at: Location,
    seq: u64,
};

const HaloBatch = struct {
    items: [max_batch_txs]HaloItem,
    count: u32,
    total_actions: u32,
    version: halo.Version,
};

fn halo_version(epoch: rules.Epoch) halo.Version {
    assert(epoch.permits(5) or epoch.permits(6));
    const v: halo.Version = if (epoch.at_least(.nu6_3))
        .post_nu6_3
    else if (epoch == .nu6_2)
        .fixed
    else
        .insecure;
    assert(v == .insecure or v == .fixed or v == .post_nu6_3);
    return v;
}

fn can_batch_halo(transaction: *const tx.Tx, epoch: rules.Epoch) bool {
    if (transaction.version != 5 and transaction.version != 6) return false;
    if (transaction.is_coinbase() or transaction.input_count != 0) return false;
    if (transaction.sapling.spend_count != 0 or transaction.sapling.output_count != 0) return false;
    if (transaction.joinsplits.len != 0) return false;
    const total: u32 = transaction.orchard.count + transaction.ironwood.count;
    if (total == 0 or total > halo.max_batch_actions) return false;
    const limit: u32 = if (epoch.at_least(.nu7)) rules.nu7_action_limit else queries.max_actions;
    assert(limit >= rules.nu7_action_limit);
    assert(halo.max_batch_actions <= queries.max_actions);
    return transaction.orchard.count <= limit and transaction.ironwood.count <= limit;
}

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
    halo_rng: ?std.Random.ChaCha,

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

    fn execute_halo_batch(self: *Worker, batch: *const HaloBatch, job: *Job) void {
        assert(batch.count >= 1 and batch.count <= max_batch_txs);
        assert(batch.total_actions >= 1 and batch.total_actions <= halo.max_batch_actions);
        if (batch.count == 1 or self.halo_rng == null) {
            self.fallback_halo_batch(batch, job);
            return;
        }
        self.try_halo_batch(batch) catch {
            self.fallback_halo_batch(batch, job);
            if (job.result == null) {
                job.failed_at = batch.items[0].at;
                job.failed_seq = batch.items[0].seq;
                job.result = error.InvalidProof;
            }
        };
    }

    fn try_halo_batch(self: *Worker, batch: *const HaloBatch) Error!void {
        const work = &self.standard;
        const post_nu6_3 = batch.version == .post_nu6_3;
        var items: [max_batch_bundles]halo.BatchItem = undefined;
        var item_count: usize = 0;
        var stmt_cursor: usize = 0;

        for (batch.items[0..batch.count]) |*entry| {
            const hash = try sighash.compute(
                &entry.transaction,
                entry.epoch.branch(),
                &.{},
                null,
            );
            if (entry.transaction.orchard.count > 0) {
                const n = entry.transaction.orchard.count;
                const dst = work.prover_inputs[stmt_cursor..][0..n];
                try orchard_auth.verify_and_prepare(
                    &entry.transaction.orchard,
                    hash,
                    .orchard,
                    post_nu6_3,
                    dst,
                );
                items[item_count] = .{
                    .statements = dst,
                    .proof = entry.transaction.orchard.proof,
                };
                item_count += 1;
                stmt_cursor += n;
            }
            if (entry.transaction.ironwood.count > 0) {
                const n = entry.transaction.ironwood.count;
                const dst = work.prover_inputs[stmt_cursor..][0..n];
                try orchard_auth.verify_and_prepare(
                    &entry.transaction.ironwood,
                    hash,
                    .ironwood,
                    post_nu6_3,
                    dst,
                );
                items[item_count] = .{
                    .statements = dst,
                    .proof = entry.transaction.ironwood.proof,
                };
                item_count += 1;
                stmt_cursor += n;
            }
        }
        assert(stmt_cursor == batch.total_actions);
        assert(item_count >= 2 and item_count <= max_batch_bundles);
        try work.proofs.check_batch(
            batch.version,
            items[0..item_count],
            self.halo_rng.?.random(),
        );
    }

    fn fallback_halo_batch(self: *Worker, batch: *const HaloBatch, job: *Job) void {
        assert(batch.count >= 1 and batch.count <= max_batch_txs);
        for (batch.items[0..batch.count]) |*entry| {
            auth.verify(&self.standard, &entry.transaction, entry.epoch) catch |err| {
                job.failed_at = entry.at;
                job.failed_seq = entry.seq;
                job.result = err;
                return;
            };
        }
        assert(job.result == null);
    }
};

const Job = struct {
    request: Request,
    view: inputs.View,
    scripts: ?spends.Range,
    halo_batch: ?*const HaloBatch,
    seq: u64,
    failed_at: Location,
    failed_seq: u64,
    result: ?Error,
    done: std.Thread.Semaphore,

    fn execute(self: *Job, worker: *Worker) void {
        assert(self.result == null);
        if (self.halo_batch) |batch| {
            worker.execute_halo_batch(batch, self);
            self.done.post();
            return;
        }
        const src = inputs.Source{ .coins = self.view.coins, .pq = self.view.pq };
        if (self.scripts) |*range| {
            assert(self.request.ordinal == 0 and src.pq.len == 0);
            const machine = &worker.standard.machine;
            const tx_ptr = &self.request.transaction.legacy;
            range.check(machine, tx_ptr, src.coins) catch |err| {
                self.failed_at = self.request.at;
                self.failed_seq = self.seq;
                self.result = err;
            };
        } else {
            worker.execute(&self.request, src) catch |err| {
                self.failed_at = self.request.at;
                self.failed_seq = self.seq;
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
    halo_batches: []HaloBatch,
    ring: inputs.Ring,
    scratch: [max_threads]*Worker,
    threads: [max_threads]std.Thread,
    count: u32,
    mutex: std.Thread.Mutex,
    ready: std.Thread.Condition,
    stopping: bool,
    has_entropy: bool,
    sent: u64,
    taken: u64,
    joined: u64,
    halo_sent: u64,
    halo_joined: u64,
    next_seq: u64,
    failed_seq: u64,
    failed: ?Location,
    first_error: ?Error,

    pub fn init(self: *Pool, allocator: std.mem.Allocator, count: u32) !void {
        return self.init_with_entropy(allocator, count, null);
    }

    fn spawn_worker(self: *Pool, entropy: ?std.Random) !void {
        assert(self.count < max_threads);
        const worker = try self.allocator.create(Worker);
        errdefer self.allocator.destroy(worker);
        worker.standard.init();
        worker.modern.init();
        worker.halo_rng = null;
        if (entropy) |source| {
            worker.standard.enable_batch(source);
            var seed: [std.Random.ChaCha.secret_seed_length]u8 = undefined;
            defer std.crypto.secureZero(u8, &seed);
            source.bytes(&seed);
            worker.halo_rng = std.Random.ChaCha.init(seed);
        }
        errdefer {
            if (worker.halo_rng) |*rng| std.crypto.secureZero(u8, std.mem.asBytes(rng));
            worker.standard.wipe_batch();
        }
        self.scratch[self.count] = worker;
        self.threads[self.count] = try std.Thread.spawn(
            .{ .stack_size = 8 * 1024 * 1024 },
            run,
            .{ self, worker },
        );
        self.count += 1;
        assert(self.count <= max_threads);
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
        const halo_batches = allocator.alloc(HaloBatch, halo_batch_slots) catch |err| {
            allocator.free(jobs);
            return err;
        };
        const ring = inputs.Ring.init(allocator) catch |err| {
            allocator.free(halo_batches);
            allocator.free(jobs);
            return err;
        };
        for (jobs) |*job| job.done = .{};
        for (halo_batches) |*hb| {
            hb.count = 0;
            hb.total_actions = 0;
        }
        self.* = .{
            .allocator = allocator,
            .jobs = jobs,
            .halo_batches = halo_batches,
            .inspections = &.{},
            .tree_tasks = &.{},
            .ring = ring,
            .scratch = undefined,
            .threads = undefined,
            .count = 0,
            .mutex = .{},
            .ready = .{},
            .stopping = false,
            .has_entropy = entropy != null,
            .sent = 0,
            .taken = 0,
            .joined = 0,
            .halo_sent = 0,
            .halo_joined = 0,
            .next_seq = 0,
            .failed_seq = std.math.maxInt(u64),
            .failed = null,
            .first_error = null,
        };
        errdefer self.deinit();
        while (self.count < count) try self.spawn_worker(entropy);
        assert(self.count == count);
        assert(self.joined == 0);
    }

    pub fn deinit(self: *Pool) void {
        assert(self.joined == self.sent);
        assert(self.halo_joined == self.halo_sent);
        self.mutex.lock();
        self.stopping = true;
        self.ready.broadcast();
        self.mutex.unlock();
        for (0..self.count) |n| {
            self.threads[n].join();
            if (self.scratch[n].halo_rng) |*rng| {
                std.crypto.secureZero(u8, std.mem.asBytes(rng));
                self.scratch[n].halo_rng = null;
            }
            self.scratch[n].standard.wipe_batch();
            self.allocator.destroy(self.scratch[n]);
        }
        assert(self.taken == self.sent);
        assert(self.inspections.len == 0);
        assert(self.tree_tasks.len == 0);
        self.ring.deinit(self.allocator);
        self.allocator.free(self.halo_batches);
        self.allocator.free(self.jobs);
        self.count = 0;
    }

    pub fn reset_error(self: *Pool) void {
        assert(self.joined == self.sent);
        assert(self.ring.read == self.ring.write);
        assert(self.halo_batches[self.halo_sent % halo_batch_slots].count == 0);
        self.failed_seq = std.math.maxInt(u64);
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

    fn flush_halo_batch(self: *Pool) Error!void {
        const slot_idx = self.halo_sent % halo_batch_slots;
        const batch = &self.halo_batches[slot_idx];
        if (batch.count == 0) return;
        assert(batch.count <= max_batch_txs);
        assert(batch.total_actions <= halo.max_batch_actions);
        while (self.sent - self.joined >= capacity) self.retire() catch {};
        const job = &self.jobs[self.sent % capacity];
        job.view = .{ .coins = &.{}, .pq = &.{}, .end = self.ring.write };
        job.scripts = null;
        job.halo_batch = batch;
        job.seq = batch.items[0].seq;
        job.failed_at = batch.items[0].at;
        job.failed_seq = batch.items[0].seq;
        job.result = null;
        self.halo_sent += 1;
        self.mutex.lock();
        self.sent += 1;
        self.ready.signal();
        self.mutex.unlock();
        if (self.first_error) |err| return err;
    }

    fn stage_halo(
        self: *Pool,
        transaction: *const tx.Tx,
        epoch: rules.Epoch,
        at: Location,
        seq: u64,
    ) Error!void {
        const ver = halo_version(epoch);
        const actions: u32 = transaction.orchard.count + transaction.ironwood.count;
        assert(actions >= 1 and actions <= halo.max_batch_actions);
        while (self.halo_sent - self.halo_joined >= halo_batch_slots) try self.retire();
        var batch = &self.halo_batches[self.halo_sent % halo_batch_slots];
        if (batch.count > 0 and (batch.version != ver or
            batch.count == max_batch_txs or
            batch.total_actions + actions > halo.max_batch_actions))
        {
            try self.flush_halo_batch();
            while (self.halo_sent - self.halo_joined >= halo_batch_slots) try self.retire();
            batch = &self.halo_batches[self.halo_sent % halo_batch_slots];
            batch.count = 0;
            batch.total_actions = 0;
        }
        if (batch.count == 0) {
            batch.version = ver;
            batch.total_actions = 0;
        }
        batch.items[batch.count] = .{
            .transaction = transaction.*,
            .epoch = epoch,
            .at = at,
            .seq = seq,
        };
        batch.count += 1;
        batch.total_actions += actions;
        assert(batch.count <= max_batch_txs);
        if (batch.count == max_batch_txs or batch.total_actions == halo.max_batch_actions) {
            try self.flush_halo_batch();
        }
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
        const seq = self.next_seq;
        self.next_seq += 1;
        if (self.has_entropy and can_batch_halo(transaction, epoch)) {
            return self.stage_halo(transaction, epoch, at, seq);
        }
        const count = auth.job_count(transaction);
        const n = if (transaction.is_coinbase()) 0 else transaction.input_count;
        var request = Request{
            .transaction = .{ .legacy = transaction.* },
            .epoch = epoch,
            .at = at,
        };
        while (request.ordinal < count) : (request.ordinal += 1) {
            const needed = if (request.ordinal == 0) n else 0;
            try self.enqueue(&request, .{ .coins = src.coins[0..needed] }, seq);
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
        const seq = self.next_seq;
        self.next_seq += 1;
        const request = Request{
            .transaction = .{ .v7 = transaction.* },
            .epoch = if (transaction.view.branch == rules.Epoch.nu9.branch()) .nu9 else .nu8,
            .at = at,
        };
        const t = &transaction.view.transparent;
        try self.enqueue(&request, .{
            .coins = src.legacy_coins[0..t.input_count],
            .pq = src.pq_coins[0..t.pq_input_count],
        }, seq);
    }

    fn enqueue(self: *Pool, request: *const Request, src: inputs.Source, seq: u64) Error!void {
        assert(self.sent - self.joined <= capacity);
        const size = src.size() orelse {
            // After a barrier every worker is idle until the next enqueue.
            // Use worker zero's scratch on this thread for oversized scripts.
            try self.drain();
            self.scratch[0].execute(request, src) catch |err| {
                self.record_failure(request.at, seq, err);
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
                    self.record_failure(request.at, seq, err);
                    return err;
                };
                return self.publish(request, src, size, &plan, seq);
            }
        }
        try self.publish(request, src, size, null, seq);
    }

    fn record_failure(self: *Pool, at: Location, seq: u64, err: Error) void {
        assert(seq < std.math.maxInt(u64));
        if (seq < self.failed_seq) {
            self.failed_seq = seq;
            self.failed = at;
            self.first_error = err;
        }
        assert(self.failed != null);
    }

    /// Reserve the whole set before copying. The final FIFO slot releases the
    /// shared script storage even when the last range finishes first.
    fn publish(
        self: *Pool,
        request: *const Request,
        src: inputs.Source,
        size: u32,
        plan: ?*const spends.Plan,
        seq: u64,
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
            job.halo_batch = null;
            job.seq = seq;
            job.failed_at = request.at;
            job.failed_seq = seq;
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
        if (job.halo_batch) |hb| {
            const slot = &self.halo_batches[self.halo_joined % halo_batch_slots];
            assert(hb == slot);
            slot.count = 0;
            slot.total_actions = 0;
            self.halo_joined += 1;
        } else {
            self.ring.release(job.view.end);
        }
        if (job.result) |err| {
            self.record_failure(job.failed_at, job.failed_seq, err);
            return err;
        }
    }

    pub fn drain(self: *Pool) Error!void {
        assert(self.joined <= self.sent);
        while (self.halo_sent - self.halo_joined >= halo_batch_slots or
            self.sent - self.joined >= capacity)
        {
            self.retire() catch {};
        }
        if (self.halo_batches[self.halo_sent % halo_batch_slots].count > 0) {
            self.flush_halo_batch() catch {};
        }
        while (self.joined != self.sent) self.retire() catch {};
        assert(self.joined == self.sent);
        assert(self.halo_joined == self.halo_sent);
        assert(self.halo_batches[self.halo_sent % halo_batch_slots].count == 0);
        assert(self.ring.read == self.ring.write);
        if (self.first_error) |err| return err;
    }
};

test {
    _ = inputs;
    _ = trees;
}

test "cross-tx Halo 2 batching verifies valid Orchard/Ironwood txs and isolates failures" {
    const codec = @import("../../common/root.zig").codec;
    const block = @import("../../consensus/root.zig").block;
    const reference = @import("../../testing/root.zig").reference;
    const a = std.testing.allocator;

    const data = try std.fs.cwd().readFileAlloc(a, "fixtures/nu7.zref", reference.file_size);
    defer a.free(data);
    var ref_reader = try reference.Reader.init(data);

    var txs: [8]tx.Tx = undefined;
    var epochs: [8]rules.Epoch = undefined;
    var found: usize = 0;
    var b_idx: u32 = 0;
    while (b_idx < reference.count and found < txs.len) : (b_idx += 1) {
        const rec = try ref_reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        const epoch = rules.epoch(.mainnet, rec.height);
        var r = try codec.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const parsed_tx = try tx.Tx.read(&r);
            if (can_batch_halo(&parsed_tx, epoch) and found < txs.len) {
                txs[found] = parsed_tx;
                epochs[found] = epoch;
                found += 1;
            }
        }
    }
    try std.testing.expect(found >= 4);

    var prng = std.Random.DefaultPrng.init(0x5069_7065_4861_6c6f);
    var pool: Pool = undefined;
    try pool.init_with_entropy(a, 2, prng.random());
    defer pool.deinit();

    const src = try a.create(auth.Workspace);
    defer a.destroy(src);
    src.init();

    // 1. All valid shielded Orchard/Ironwood transactions verify via cross-tx batch.
    for (0..found) |i| {
        try pool.submit(&txs[i], epochs[i], src, .{ .height = 100, .position = @intCast(i) });
    }
    try pool.drain();
    try std.testing.expect(pool.halo_sent >= 1);
    try std.testing.expectEqual(@as(?Location, null), pool.failed);

    // 2. Flip 1 bit in proof of tx[2]: batch fails closed and fallback isolates exact Location!
    pool.reset_error();
    const bad_idx: usize = 2;
    const bad_raw = try a.dupe(u8, txs[bad_idx].raw);
    defer a.free(bad_raw);
    const target_proof = if (txs[bad_idx].orchard.count > 0)
        txs[bad_idx].orchard.proof
    else
        txs[bad_idx].ironwood.proof;
    const proof_off = @intFromPtr(target_proof.ptr) - @intFromPtr(txs[bad_idx].raw.ptr);
    bad_raw[proof_off + target_proof.len - 1] ^= 0x01;
    const bad_tx = try tx.Tx.decode(bad_raw);

    for (0..found) |i| {
        const cur = if (i == bad_idx) &bad_tx else &txs[i];
        try pool.submit(cur, epochs[i], src, .{ .height = 200, .position = @intCast(i) });
    }
    try std.testing.expectError(error.InvalidProof, pool.drain());
    try std.testing.expectEqual(
        @as(?Location, .{ .height = 200, .position = @intCast(bad_idx) }),
        pool.failed,
    );
}
