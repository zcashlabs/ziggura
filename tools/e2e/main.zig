//! Unified native Zig E2E test runner (`tools/zig build e2e -- --bin PATH [suite]`).
const std = @import("std");
const print = std.debug.print;
const early_history = @import("early_history.zig");
const daemon = @import("daemon.zig");
const pin = @import("pin.zig");

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var binary: []const u8 = ".lab/check-release/bin/ziggura";
    var suite: []const u8 = "all";
    var workers: u32 = 4;
    var group: u32 = 1;
    var count: u32 = 111;
    var modern: bool = false;

    var args = try std.process.argsWithAllocator(alloc);
    defer args.deinit();
    _ = args.skip();
    var seen: u32 = 0;
    while (args.next()) |arg| : (seen += 1) {
        if (seen >= 32) return error.InvalidArguments;
        if (std.mem.eql(u8, arg, "--bin")) {
            binary = args.next() orelse return error.InvalidArguments;
        } else if (std.mem.eql(u8, arg, "--workers")) {
            const v = args.next() orelse return error.InvalidArguments;
            workers = try std.fmt.parseUnsigned(u32, v, 10);
        } else if (std.mem.eql(u8, arg, "--group")) {
            const v = args.next() orelse return error.InvalidArguments;
            group = try std.fmt.parseUnsigned(u32, v, 10);
        } else if (std.mem.eql(u8, arg, "--count")) {
            const v = args.next() orelse return error.InvalidArguments;
            count = try std.fmt.parseUnsigned(u32, v, 10);
        } else if (std.mem.eql(u8, arg, "--modern")) {
            modern = true;
        } else if (arg.len > 0 and arg[0] != '-') {
            suite = arg;
        } else {
            return error.InvalidArguments;
        }
    }

    const run_all = std.mem.eql(u8, suite, "all");
    if (run_all or std.mem.eql(u8, suite, "early_history")) {
        print("\n=== E2E: early_history ===\n", .{});
        try early_history.run_suite(alloc, binary, workers, group);
    }
    if (run_all or std.mem.eql(u8, suite, "daemon")) {
        print("\n=== E2E: daemon ===\n", .{});
        try daemon.run_suite(alloc, binary, count, modern);
    }
    if (run_all or std.mem.eql(u8, suite, "pin")) {
        print("\n=== E2E: pin ===\n", .{});
        try pin.run_suite(alloc, binary, modern);
    }
    if (!run_all and
        !std.mem.eql(u8, suite, "early_history") and
        !std.mem.eql(u8, suite, "daemon") and
        !std.mem.eql(u8, suite, "pin"))
    {
        print("FAIL unknown E2E suite: {s}\n", .{suite});
        std.process.exit(1);
    }
}
