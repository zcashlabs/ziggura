//! Verification barriers for node publication. Single blocks borrow immutable
//! bytes until finish(). Offline imports and recovery keep a bounded copy of
//! several consecutive blocks while the caller owns an unpublished state.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const tx = @import("../../chain/root.zig").transaction;
const auth = @import("../../consensus/root.zig").authorization;
const bridge = @import("../v7/bridge.zig");
const typed = @import("../v7/verify.zig");
const pipeline = @import("pipeline.zig");

pub const Error = pipeline.Error;
pub const max_workers = pipeline.max_threads;
const retained_bytes = 32 * 1024 * 1024;

pub const Pool = struct {
    queue: pipeline.Pool,
    retained: []u8,
    used: u32,
    count: u32,
    active: bool,
    grouping: bool,
    submitted: u64,
    joined: u64,
    first_error: ?Error,

    pub fn init(self: *Pool, allocator: std.mem.Allocator, count: u32) !void {
        return self.init_with_entropy(allocator, count, null);
    }

    /// Keep the pool at one address. Workers are created once at startup.
    pub fn init_with_entropy(
        self: *Pool,
        allocator: std.mem.Allocator,
        count: u32,
        entropy: ?std.Random,
    ) !void {
        self.count = 0;
        if (count < 2 or count > max_workers) return error.InvalidWorkerCount;
        self.retained = try allocator.alloc(u8, retained_bytes);
        errdefer allocator.free(self.retained);
        try self.queue.init_with_entropy(allocator, count, entropy);
        self.count = count;
        self.active = false;
        self.grouping = false;
        self.used = 0;
        self.submitted = 0;
        self.joined = 0;
        self.first_error = null;
        assert(self.count == self.queue.count);
        assert(self.retained.len >= c.max_block);
    }

    pub fn deinit(self: *Pool) void {
        assert(!self.active and !self.grouping);
        assert(self.submitted == self.joined);
        const allocator = self.queue.allocator;
        self.queue.deinit();
        allocator.free(self.retained);
        self.count = 0;
    }

    pub fn begin(self: *Pool) void {
        assert(!self.active and !self.grouping);
        assert(self.submitted == self.joined and self.used == 0);
        self.queue.reset_error();
        self.active = true;
        self.submitted = 0;
        self.joined = 0;
        self.first_error = null;
    }

    /// Allowed only while the host is stopped and no live state is visible.
    pub fn begin_group(self: *Pool) void {
        assert(self.count >= 2);
        self.begin();
        self.grouping = true;
        assert(self.queue.sent == self.queue.joined);
    }

    /// Source scratch may be overwritten by the very next read. Retain the
    /// entire block once, including all proof and authorization byte slices.
    pub fn retain(self: *Pool, bytes: []const u8) Error![]const u8 {
        assert(self.grouping and self.active);
        assert(self.used <= self.retained.len);
        if (bytes.len > c.max_block) return error.Limit;
        if (bytes.len > self.retained.len - self.used) try self.barrier();
        const dest = self.retained[self.used..][0..bytes.len];
        @memcpy(dest, bytes);
        self.used += @intCast(bytes.len);
        assert(self.owns(dest));
        return dest;
    }

    pub fn owns(self: *const Pool, bytes: []const u8) bool {
        assert(self.active and self.grouping);
        assert(self.used <= self.retained.len);
        const start = @intFromPtr(self.retained.ptr);
        const ptr = @intFromPtr(bytes.ptr);
        if (ptr < start or bytes.len > self.used) return false;
        return ptr - start <= self.used - bytes.len;
    }

    pub fn submit(
        self: *Pool,
        t: *const tx.Tx,
        epoch: rules.Epoch,
        src: *const auth.Workspace,
    ) void {
        assert(self.active);
        assert(epoch.permits(t.version));
        assert(!self.grouping or self.owns(t.raw));
        if (self.first_error != null) return;
        const before = self.queue.sent;
        self.queue.submit(t, epoch, src, .{ .height = 0, .position = 0 }) catch |err| {
            self.first_error = err;
        };
        self.submitted += self.queue.sent - before;
    }

    pub fn submit_v7(self: *Pool, t: *const bridge.V7Tx, src: *const typed.Workspace) void {
        assert(self.active);
        assert(t.view.version == 7);
        assert(!self.grouping or self.owns(t.view.raw));
        if (self.first_error != null) return;
        const before = self.queue.sent;
        self.queue.submit_v7(t, src, .{ .height = 0, .position = 0 }) catch |err| {
            self.first_error = err;
        };
        self.submitted += self.queue.sent - before;
    }

    fn barrier(self: *Pool) Error!void {
        assert(self.active);
        self.queue.drain() catch |err| {
            self.first_error = err;
        };
        self.joined = self.submitted;
        self.used = 0;
        assert(self.queue.joined == self.queue.sent);
        if (self.first_error) |err| return err;
    }

    /// Always join every borrower, including on an input or state error.
    pub fn finish(self: *Pool) Error!void {
        assert(self.active);
        assert(self.joined <= self.submitted);
        defer self.active = false;
        defer self.grouping = false;
        try self.barrier();
    }
};

comptime {
    assert(@sizeOf(Pool) <= 1024);
    assert(max_workers >= 2 and max_workers <= 32);
}
