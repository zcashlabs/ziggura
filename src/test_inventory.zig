//! Test-only check of the actual compiler registry. A lazy @import in an unused
//! declaration does not bring that module's tests into the test executable.
//! Zig 0.15.2 names tests as module.test.name or module.test_N (anonymous).
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const TestFn = std.builtin.TestFn;
const max_bytes = 512 * 1024;
const max_entries = 4096;

comptime {
    if (!builtin.is_test) @compileError("test inventory belongs to the test executable");
}

fn declarations(source: [:0]const u8) u32 {
    assert(source.len <= max_bytes);
    var tokens = std.zig.Tokenizer.init(source);
    var count: u32 = 0;
    for (0..source.len + 1) |_| {
        switch (tokens.next().tag) {
            .keyword_test => count += 1,
            .eof => {
                assert(count <= source.len / 4);
                return count;
            },
            else => {},
        }
    }
    unreachable;
}

fn registered(path: []const u8, tests: []const TestFn) u32 {
    assert(std.mem.endsWith(u8, path, ".zig"));
    assert(tests.len <= std.math.maxInt(u32));
    assert(path.len <= std.fs.max_path_bytes);
    const stem = path[0 .. path.len - ".zig".len];
    var storage: [std.fs.max_path_bytes]u8 = undefined;
    const module = storage[0..stem.len];
    for (stem, module) |byte, *out| out.* = if (byte == std.fs.path.sep) '.' else byte;

    var count: u32 = 0;
    for (tests) |entry| {
        if (!std.mem.startsWith(u8, entry.name, module)) continue;
        const suffix = entry.name[module.len..];
        if (std.mem.startsWith(u8, suffix, ".test.")) {
            count += 1;
        } else if (std.mem.startsWith(u8, suffix, ".test_")) {
            const number = suffix[".test_".len..];
            _ = std.fmt.parseInt(u32, number, 10) catch continue;
            count += 1;
        }
    }
    assert(count <= tests.len);
    return count;
}

pub fn check(allocator: std.mem.Allocator, dir: std.fs.Dir, tests: []const TestFn) !void {
    assert(tests.len != 0);
    var entries = try dir.walk(allocator);
    defer entries.deinit();
    var total: u32 = 0;
    var missed: u32 = 0;
    for (0..max_entries) |_| {
        const entry = try entries.next() orelse break;
        if (entry.kind != .file or !std.mem.endsWith(u8, entry.path, ".zig")) continue;
        const data = try entry.dir.readFileAllocOptions(
            allocator,
            entry.basename,
            max_bytes,
            null,
            .of(u8),
            0,
        );
        defer allocator.free(data);
        const declared = declarations(data);
        const actual = registered(entry.path, tests);
        total += declared;
        if (actual == declared) continue;
        std.debug.print("src/{s} declares {d} tests, registered {d}\n", .{
            entry.path, declared, actual,
        });
        missed += 1;
    } else return error.TooManyFiles;
    assert(missed < max_entries);
    if (missed != 0 or total != tests.len) return error.IncompleteTestRegistry;
}

test "count anonymous declarations and ignore test names inside comments and literals" {
    const source =
        \\//! test {}
        \\const example = "test {}";
        \\const @"test" = 2;
        \\// test "disabled" {}
        \\test { _ = @import("real.zig"); }
        \\test "actual" { _ = @"test"; }
    ;
    try std.testing.expectEqual(2, declarations(source));
}

test "match only the requested module, including a nested module with the same basename" {
    const placeholder = struct {
        fn run() !void {
            unreachable;
        }
    }.run;
    const cases = [_]TestFn{
        .{ .name = "a.test_0", .func = placeholder },
        .{ .name = "a.test.hello", .func = placeholder },
        .{ .name = "ab.test.goodbye", .func = placeholder },
        .{ .name = "a.b.test_1", .func = placeholder },
        .{ .name = "a.test_tools.test_0", .func = placeholder },
        .{ .name = "z.b.test.different", .func = placeholder },
    };
    try std.testing.expectEqual(2, registered("a.zig", &cases));
    try std.testing.expectEqual(1, registered("ab.zig", &cases));
    try std.testing.expectEqual(1, registered("a/b.zig", &cases));
    try std.testing.expectEqual(0, registered("b.zig", &cases));
}
