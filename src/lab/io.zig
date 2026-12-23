//! Bounded report output.
const std = @import("std");
const assert = std.debug.assert;

pub fn print(comptime fmt: []const u8, args: anytype) !void {
    var buffer: [2048]u8 = undefined;
    const message = try std.fmt.bufPrint(&buffer, fmt, args);
    assert(message.len <= buffer.len);
    assert(message.len > 0);
    try std.fs.File.stdout().writeAll(message);
}
