//! Bounded reads, output and journal batch size parsing.
const std = @import("std");
const assert = std.debug.assert;
const reference = @import("../audit/root.zig").reference;
const journal = @import("../storage/root.zig").journal;

pub fn print(comptime fmt: []const u8, args: anytype) !void {
    var buffer: [2048]u8 = undefined;
    const message = try std.fmt.bufPrint(&buffer, fmt, args);
    assert(message.len <= buffer.len);
    assert(message.len > 0);
    try std.fs.File.stdout().writeAll(message);
}

pub fn read_into(path: []const u8, buffer: []u8) ![]const u8 {
    assert(buffer.len > 0);
    assert(buffer.len <= reference.file_size);
    const file = try std.fs.cwd().openFile(path, .{});
    defer file.close();
    if ((try file.stat()).kind != .file) return error.NotRegularFile;
    const size = try file.readAll(buffer);
    var tail: [1]u8 = undefined;
    if (try file.read(&tail) != 0) return error.InputTooLarge;
    assert(size <= buffer.len);
    return buffer[0..size];
}

pub fn group_limit(args: *std.process.ArgIterator) !u32 {
    const raw = args.next() orelse return 1;
    const n = std.fmt.parseUnsigned(u32, raw, 10) catch return error.InvalidGroupSize;
    if (n == 0 or n > journal.replacement_max) return error.InvalidGroupSize;
    assert(n >= 1);
    assert(n <= journal.replacement_max);
    return n;
}
