//! Run from the repository root with tools/zig build test.
const zakura = @import("root.zig");
const testing = @import("testing/root.zig");

test {
    _ = zakura.common;
    _ = zakura.chain;
    _ = zakura.crypto;
    _ = zakura.consensus;
    _ = zakura.storage;
    _ = zakura.state;
    _ = zakura.mempool;
    _ = zakura.node;
    _ = zakura.quic;
    _ = zakura.wire;
    _ = zakura.p2p;
    _ = zakura.rpc;
    _ = zakura.daemon;
    _ = zakura.sim;
    _ = zakura.audit;
    _ = testing;
}

// Keep the registry check in the aggregate suite. Standalone module tests remain independent.
test "the complete suite registers all Zig source modules with tests" {
    const std = @import("std");
    var dir = try std.fs.cwd().openDir("src", .{ .iterate = true });
    defer dir.close();
    const registry = @import("builtin").test_functions;
    try testing.inventory.check(std.testing.allocator, dir, registry);
}
