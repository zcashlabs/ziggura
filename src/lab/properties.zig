//! Select independent models and report replayable failures.
const std = @import("std");
const assert = std.debug.assert;
const print = @import("io.zig").print;
const models = @import("../sim/root.zig");

pub fn run(
    allocator: std.mem.Allocator,
    seed: u64,
    count: u32,
    suite_name: []const u8,
) !void {
    const all = std.mem.eql(u8, suite_name, "all");
    inline for (.{
        .{ "core", models.property },
        .{ "headers", models.header_model },
        .{ "pool", models.txpool_model },
        .{ "v7", models.v7_model },
        .{ "forks", models.fork_model },
        .{ "bp", models.bp_model },
        .{ "groups", models.group_model },
        .{ "utxos", models.utxo_model },
        .{ "p2p", models.p2p_spec },
    }) |entry| {
        if (all or std.mem.eql(u8, suite_name, entry[0])) {
            try check_model(allocator, entry[1], entry[0], seed, count);
            if (!all) return;
        }
    }
    if (!all) return error.UnknownModel;
    assert(suite_name.len == 3);
    assert(count > 0);
}

fn check_model(
    allocator: std.mem.Allocator,
    comptime property: type,
    comptime name: []const u8,
    seed: u64,
    count: u32,
) !void {
    var fail = property.Failure{};
    const s = property.run(allocator, seed, count, &fail) catch |err| {
        if (err == error.PropertyFailed) {
            std.debug.print("Replay with proptest {d} 1 {s}\n", .{ fail.seed, name });
            const suite = if (@hasField(property.Failure, "suite")) @tagName(fail.suite) else name;
            std.debug.print("{s} failed {s} in {d} steps", .{
                suite, @tagName(fail.class), fail.steps,
            });
            if (@hasField(property.Failure, "minimized")) {
                std.debug.print(", shrank to {d} steps in {d} rounds", .{
                    fail.minimized, fail.shrink_rounds,
                });
            }
            std.debug.print("\n{s}\n", .{fail.text()});
        }
        return err;
    };
    assert(s.seed == seed);
    assert(s.cases == count);
    if (!std.mem.eql(u8, name, "core")) try print("Model {s}\n", .{name});
    try print("Properties seed {d} cases {d} steps {d}\nDigest {x}\n", .{
        s.seed, s.cases, s.steps, s.digest,
    });
}
