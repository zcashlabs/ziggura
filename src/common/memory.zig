//! Flags for large anonymous mappings. Callers own each mapping and its lifetime.
const std = @import("std");
const assert = std.debug.assert;
const MAP = std.posix.MAP;

/// Reserve address space only. Hosts that lack NORESERVE already commit pages on first use.
pub const reserve_flags: MAP = blk: {
    var flags: MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true };
    if (@hasField(MAP, "NORESERVE")) flags.NORESERVE = true;
    break :blk flags;
};

comptime {
    assert(reserve_flags.TYPE == .PRIVATE);
    assert(reserve_flags.ANONYMOUS);
}
