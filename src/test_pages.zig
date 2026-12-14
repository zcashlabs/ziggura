//! Reserve the large, sparse test arenas without touching every page at startup.
//! Only test binaries can instantiate this allocator.
const std = @import("std");
const builtin = @import("builtin");

comptime {
    if (!builtin.is_test) @compileError("test arenas cannot be used by the node");
}

pub const allocator = std.heap.page_allocator;
