//! Command line for the simulators and property models. The node does not contain them.
const std = @import("std");
const assert = std.debug.assert;
const simulation = @import("simulation.zig");
const help = @embedFile("usage.txt");

pub fn main() void {
    comptime assert(help.len > 0);
    dispatch() catch |err| {
        assert(@errorName(err).len > 0);
        std.debug.print("ziggura-lab: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}

fn dispatch() !void {
    comptime assert(std.meta.stringToEnum(simulation.Operation, "--help") == null);
    comptime assert(std.meta.stringToEnum(simulation.Operation, "-h") == null);
    var args = std.process.args();
    defer args.deinit();
    if (!args.skip()) return error.InvalidArguments;
    const name = args.next() orelse return std.fs.File.stdout().writeAll(help);
    if (std.mem.eql(u8, name, "--help") or std.mem.eql(u8, name, "-h")) {
        if (args.next() != null) return error.InvalidArguments;
        return std.fs.File.stdout().writeAll(help);
    }
    const op = std.meta.stringToEnum(simulation.Operation, name) orelse
        return error.InvalidArguments;
    return simulation.run(std.heap.page_allocator, op, &args);
}
