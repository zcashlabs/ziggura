//! The process entry point supplies memory and owns the verification workers.
const std = @import("std");
const batch = @import("../state/root.zig").verify_batch;
const session = @import("session.zig");
const networking = @import("network.zig");
const chain = @import("chain.zig");
const offline = @import("offline.zig");
const simulation = @import("simulation.zig");

const history = @import("history.zig");
const miner = @import("miner.zig");
const help = @embedFile("usage.txt");

pub fn main() void {
    dispatch() catch |err| {
        std.debug.print("ziggura: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}

fn dispatch() !void {
    const allocator = std.heap.page_allocator;
    var args = std.process.args();
    defer args.deinit();
    if (!args.skip()) return error.InvalidArguments;
    var operation = args.next() orelse return std.fs.File.stdout().writeAll(help);
    var requested: ?u32 = null;
    var fast_sync = false;
    for (0..2) |_| {
        if (std.mem.eql(u8, operation, "--workers")) {
            if (requested != null) return error.InvalidArguments;
            const value = args.next() orelse return error.InvalidWorkerCount;
            const count = std.fmt.parseUnsigned(u32, value, 10) catch {
                return error.InvalidWorkerCount;
            };
            if (count == 0 or count > batch.max_workers) return error.InvalidWorkerCount;
            requested = count;
            operation = args.next() orelse return error.InvalidArguments;
        } else if (std.mem.eql(u8, operation, "--fast-sync")) {
            if (fast_sync) return error.InvalidArguments;
            fast_sync = true;
            operation = args.next() orelse return error.InvalidArguments;
        } else break;
    }
    if (std.mem.eql(u8, operation, "history")) {
        return history.run(allocator, &args, requested orelse session.default_workers(), fast_sync);
    }
    if (std.mem.eql(u8, operation, "miner")) {
        if (fast_sync) return error.InvalidArguments;
        return miner.run(&args, requested orelse 1);
    }
    if (std.meta.stringToEnum(chain.Operation, operation)) |op| {
        if (fast_sync and op == .verify) return error.InvalidArguments;
        return chain.run(allocator, op, &args, requested, fast_sync);
    }
    if (fast_sync) return error.InvalidArguments;
    if (requested != null and !std.mem.eql(u8, operation, "audit")) return error.InvalidArguments;
    if (std.mem.eql(u8, operation, "--help") or std.mem.eql(u8, operation, "-h")) {
        if (args.next() != null) return error.InvalidArguments;
        return std.fs.File.stdout().writeAll(help);
    }
    if (std.meta.stringToEnum(simulation.Operation, operation)) |op| {
        return simulation.run(allocator, op, &args);
    }
    if (std.mem.eql(u8, operation, "handshake")) return networking.handshake(allocator, &args);
    const op = std.meta.stringToEnum(offline.Operation, operation) orelse
        return error.InvalidArguments;
    var pool: batch.Pool = undefined;
    const workers = try session.start_workers(&pool, allocator, requested orelse 1);
    defer if (workers) |p| p.deinit();
    return offline.run(allocator, op, &args, workers);
}
