//! The process entry point supplies memory and owns the verification workers.
const std = @import("std");
const batch = @import("../state/root.zig").verify_batch;
const networking = @import("network.zig");
const chain = @import("chain.zig");
const offline = @import("offline.zig");
const simulation = @import("simulation.zig");

const help = @embedFile("usage.txt");

pub fn main() void {
    dispatch() catch |err| {
        std.debug.print("zakura-zig: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}

fn dispatch() !void {
    const allocator = std.heap.page_allocator;
    var args = std.process.args();
    defer args.deinit();
    if (!args.skip()) return error.InvalidArguments;
    var operation = args.next() orelse return std.fs.File.stdout().writeAll(help);
    var pool: batch.Pool = undefined;
    var workers: ?*batch.Pool = null;
    defer if (workers) |p| p.deinit();
    if (std.mem.eql(u8, operation, "--workers")) {
        const value = args.next() orelse return error.InvalidWorkerCount;
        const count = std.fmt.parseUnsigned(u32, value, 10) catch return error.InvalidWorkerCount;
        operation = args.next() orelse return error.InvalidArguments;
        if (std.meta.stringToEnum(chain.Operation, operation) == null and
            !std.mem.eql(u8, operation, "audit")) return error.InvalidArguments;
        if (count != 1) {
            try pool.init(allocator, count);
            workers = &pool;
        }
    }
    if (std.mem.eql(u8, operation, "--help") or std.mem.eql(u8, operation, "-h")) {
        if (args.next() != null) return error.InvalidArguments;
        return std.fs.File.stdout().writeAll(help);
    }
    if (std.meta.stringToEnum(chain.Operation, operation)) |op| {
        return chain.run(allocator, op, &args, workers);
    }
    if (std.meta.stringToEnum(simulation.Operation, operation)) |op| {
        return simulation.run(allocator, op, &args);
    }
    if (std.mem.eql(u8, operation, "handshake")) return networking.handshake(allocator, &args);
    const op = std.meta.stringToEnum(offline.Operation, operation) orelse
        return error.InvalidArguments;
    return offline.run(allocator, op, &args, workers);
}
