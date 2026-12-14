//! Independent checks over immutable Mainnet frames. The ledger consumes
//! results in height order and checks the parent, difficulty and time itself.
const std = @import("std");
const assert = std.debug.assert;
const headers = @import("../../consensus/root.zig").headers;
const block = @import("../../consensus/root.zig").block;

pub const limit: u32 = 1024;

const Checks = struct {
    work: u256,
    report: block.Report,
};

pub const Inspected = struct {
    height: u32,
    parsed: block.Parsed,
    checks: headers.Error!Checks,

    fn inspect(parsed: *const block.Parsed, height: u32) headers.Error!Checks {
        assert(height > 0);
        const work = try headers.check_pow(.mainnet, &parsed.header);
        const report = try parsed.inspect(.{ .network = .mainnet, .height = height });
        assert(work > 0);
        return .{ .work = work, .report = report };
    }

    /// Keep header context errors ahead of proof and body errors, matching
    /// Chain.advance. Both the computed work and report belong to this header.
    pub fn advance(
        self: *const Inspected,
        chain: *headers.Chain,
        now: u64,
    ) headers.Error!block.Report {
        assert(chain.network == .mainnet);
        assert(self.height == chain.height + 1);
        const header = &self.parsed.header;
        try chain.check_context(header, now);
        const checks = try self.checks;
        try chain.extend_recording(header, checks.work);
        assert(chain.height == self.height);
        return checks.report;
    }
};

pub const Task = struct {
    bytes: []const u8,
    height: u32,
    done: std.Thread.Semaphore,
    result: block.Error!Inspected,

    pub fn execute(self: *Task) void {
        assert(self.height > 0);
        defer self.done.post();
        const parsed = block.Parsed.parse(self.bytes, .mainnet) catch |err| {
            self.result = err;
            return;
        };
        assert(parsed.count > 0);
        self.result = .{
            .height = self.height,
            .parsed = parsed,
            .checks = Inspected.inspect(&parsed, self.height),
        };
    }
};

/// One owner prepares the range, dispatches all tasks and consumes each
/// completion exactly once, including the suffix after the first rejection.
pub const Window = struct {
    tasks: [limit]Task,
    total: u32,
    waited: u32,
    joined: u32,

    pub fn begin(self: *Window, parent: u32, frames: []const []const u8) []Task {
        assert(frames.len > 0 and frames.len <= limit);
        assert(frames.len <= std.math.maxInt(u32) - parent);
        self.total = @intCast(frames.len);
        self.waited = 0;
        self.joined = 0;
        const jobs = self.tasks[0..self.total];
        for (jobs, frames, 0..) |*job, bytes, i| {
            job.bytes = bytes;
            job.height = parent + 1 + @as(u32, @intCast(i));
            job.done = .{};
        }
        return jobs;
    }

    pub fn wait_all(self: *Window) void {
        assert(self.waited <= self.total);
        while (self.waited < self.total) : (self.waited += 1) {
            self.tasks[self.waited].done.wait();
        }
        assert(self.waited == self.total);
    }

    pub fn next(self: *Window) block.Error!*const Inspected {
        assert(self.joined < self.total);
        const job = &self.tasks[self.joined];
        if (self.joined >= self.waited) {
            job.done.wait();
            self.waited = self.joined + 1;
        }
        self.joined += 1;
        if (job.result) |*value| {
            assert(value.height == job.height);
            return value;
        } else |err| return err;
    }

    pub fn drain(self: *Window) void {
        assert(self.joined <= self.total);
        self.wait_all();
        self.joined = self.total;
        assert(self.total <= limit);
    }
};
