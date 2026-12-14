//! Genesis-only replay into an isolated state. No journal, no live publication,
//! no imported coins, checkpoints or note frontiers. Authorization can run ahead
//! of the last verified height, but a failed range makes this instance unusable.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const block = @import("../../consensus/root.zig").block;
const checkpoints = @import("../../consensus/root.zig").checkpoints;
const headers = @import("../../consensus/root.zig").headers;
const idx = @import("../index/root.zig");
const resize = @import("../index/resize.zig");
const pipeline = @import("pipeline.zig");
const preflight = @import("preflight.zig");
const trees = @import("trees.zig");
const pools = @import("../pools.zig");

pub fn Replay(
    comptime Workspace: type,
    comptime State: type,
    comptime LedgerError: type,
    comptime prepare: anytype,
) type {
    return struct {
        const Self = @This();
        pub const limit = preflight.limit;
        pub const max_workers = pipeline.max_threads;
        pub const Error = LedgerError || error{ InvalidRange, ReplayStopped };
        pub const Receipt = struct {
            hash: c.Hash,
            balances: pools.Balances,
            reserve: u64,
            roots: pools.Roots,
            transactions: u32,
            spent: u32,
            created: u32,
            fees: u64,
        };

        queue: pipeline.Pool,
        window: preflight.Window,
        trees: trees.Window,
        work: Workspace,
        head: State,
        index: idx.Index,
        backing: idx.Reservation,
        spare: idx.Reservation,
        verified: u32,
        failed: bool,
        fast_sync: bool,
        checkpoint_window: checkpoints.Window,
        receipts: [limit]Receipt,

        /// Both reservations are exclusive to the replay. The queue retains
        /// pointers to its own threads, so keep this object at a fixed address.
        pub fn init(
            self: *Self,
            allocator: std.mem.Allocator,
            backing: idx.Reservation,
            spare: idx.Reservation,
            workers: u32,
        ) !void {
            try self.init_with_entropy(allocator, backing, spare, workers, null);
        }

        pub fn init_with_entropy(
            self: *Self,
            allocator: std.mem.Allocator,
            backing: idx.Reservation,
            spare: idx.Reservation,
            workers: u32,
            entropy: ?std.Random,
        ) !void {
            if (backing.table.len != spare.table.len or
                backing.table.len > resize.max_reserved_cells or
                backing.table.ptr == spare.table.ptr) return error.IndexCapacity;
            self.backing = backing;
            self.spare = spare;
            const size: u32 = @intCast(@min(backing.table.len, resize.default_initial_cells));
            const genesis = try headers.Chain.init(.mainnet);
            _ = try block.inspect(block.genesis(.mainnet), .{ .network = .mainnet, .height = 0 });
            self.index = try resize.init_prefix(&self.backing, genesis.tip, size);
            self.head = try State.init(.mainnet, &self.index);
            const work = &self.work;
            work.init();
            self.failed = false;
            self.fast_sync = false;
            self.checkpoint_window.reset();
            self.verified = 0;
            try self.queue.init_with_entropy(allocator, workers, entropy);
            assert(self.head.chain.height == 0);
            assert(work.workers == null);
        }

        pub fn set_fast_sync(self: *Self, enabled: bool) void {
            assert(self.queue.sent == self.queue.joined);
            self.fast_sync = enabled;
            self.checkpoint_window.clear();
            assert(self.fast_sync == enabled);
        }

        pub fn deinit(self: *Self) void {
            assert(self.queue.sent == self.queue.joined);
            self.queue.deinit();
            self.failed = true;
            assert(self.index.state != .preparing);
        }

        /// All raw blocks must remain immutable until return. No receipt is
        /// released before every signature and proof in the range has passed.
        pub fn check(self: *Self, raw: []const []const u8, now: u64) Error![]const Receipt {
            if (self.failed) return error.ReplayStopped;
            if (raw.len == 0 or raw.len > limit) return error.InvalidRange;
            if (raw.len > std.math.maxInt(u32) - self.verified) return error.HeightOverflow;
            assert(self.queue.joined == self.queue.sent);
            assert(self.head.chain.height == self.verified);
            errdefer self.failed = true;
            const result = self.stage(raw, now);
            try self.queue.drain();
            try result;
            assert(self.head.chain.height == self.verified + raw.len);
            self.verified = self.head.chain.height;
            return self.receipts[0..raw.len];
        }

        fn prepare_trees(self: *Self, tasks: []const preflight.Task) bool {
            assert(tasks.len > 0 and tasks.len <= limit);
            const queue = &self.queue;
            if (queue.count <= 1) return false;
            self.window.wait_all();
            const tree_win = &self.trees;
            const reduce = tree_win.prepare_reductions(&self.head.notes, tasks);
            if (reduce.len == 0) return false;
            queue.run_trees(reduce);
            const roots = tree_win.merge_and_prepare_roots(
                &self.head.notes,
                @intCast(reduce.len),
            );
            if (roots.len > 0) {
                queue.run_trees(roots);
                tree_win.finish_roots(&self.head.notes, @intCast(roots.len));
            }
            assert(tree_win.ready_len <= tasks.len);
            return true;
        }

        fn authenticate_window(self: *Self, tasks: []const preflight.Task) Error!void {
            assert(self.fast_sync);
            assert(tasks.len > 0 and tasks.len <= limit);
            self.window.wait_all();
            var parents: [limit]c.Hash = undefined;
            var hashes: [limit]c.Hash = undefined;
            var count: usize = 0;
            for (tasks) |*task| {
                const inspected = if (task.result) |*v| v else |_| break;
                parents[count] = inspected.parsed.header.parent;
                hashes[count] = inspected.parsed.header.hash;
                count += 1;
            }
            if (count == 0) {
                self.checkpoint_window.clear();
                return;
            }
            _ = try self.checkpoint_window.authenticate(
                .mainnet,
                self.verified,
                self.head.chain.tip,
                parents[0..count],
                hashes[0..count],
            );
        }

        fn stage(self: *Self, raw: []const []const u8, now: u64) Error!void {
            const work = &self.work;
            assert(work.workers == null);
            assert(raw.len > 0 and raw.len <= limit);
            const window = &self.window;
            const tasks = window.begin(self.verified, raw);
            self.queue.inspect(tasks);
            defer window.drain();
            if (self.fast_sync) try self.authenticate_window(tasks);
            const has_trees = self.prepare_trees(tasks);
            for (self.receipts[0..raw.len], 0..) |*receipt, i| {
                const job = try window.next();
                const parsed = &job.parsed;
                const height = self.verified + 1 + @as(u32, @intCast(i));
                if (self.fast_sync) try checkpoints.check(.mainnet, height, parsed.header.hash);
                const skip_auth = self.fast_sync and
                    self.checkpoint_window.is_authenticated(.mainnet, height, parsed.header.hash);
                const notes = if (has_trees) self.trees.get(i) else null;
                try prepare(
                    work,
                    &self.index,
                    &self.head,
                    parsed,
                    now,
                    &self.queue,
                    job,
                    notes,
                    skip_auth,
                );
                self.index.publish(parsed.header.hash);
                self.head = work.next;
                const stats = &work.stats;
                receipt.* = .{
                    .hash = parsed.header.hash,
                    .balances = self.head.balances,
                    .reserve = if (self.head.reserve) |reserve| reserve.balance else 0,
                    .roots = self.head.notes.roots,
                    .transactions = stats.transactions,
                    .spent = stats.spent,
                    .created = stats.created,
                    .fees = stats.fees,
                };
                try self.maintain();
            }
        }

        fn maintain(self: *Self) Error!void {
            const index = &self.index;
            assert(index.state == .published);
            _ = try resize.maintain(index, &self.backing, &self.spare, self.head.chain.height);
            assert(std.mem.eql(u8, &index.stamp.tip, &self.head.chain.tip));
        }
    };
}
