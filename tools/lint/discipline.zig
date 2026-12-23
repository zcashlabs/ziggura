//! Syntax checks for direct uses of ambient resources and external libraries.
//! These checks are deliberately local. They do not prove semantic properties
//! such as termination, allocator lifetimes, or the absence of indirect calls.
const std = @import("std");
const Ast = std.zig.Ast;
pub const architecture = @import("architecture.zig");
const assert = std.debug.assert;
const I = Ast.TokenIndex;
const eql = std.mem.eql;

pub const Issue = enum {
    unconditional_loop,
    external_dependency,
    runtime_safety_override,
    ambient_time,
    ambient_random,
    ambient_heap,
};

const devices = [_][]const u8{
    "cli/session.zig",   "daemon/tcp.zig",       "daemon/udp/client.zig", "daemon/udp/serve.zig",
    "daemon/server.zig", "daemon/datagrams.zig", "daemon/path.zig",       "daemon/clients.zig",
};

// The simulator and executable reserve their storage before driving the core.
const startup = [_][]const u8{
    "cli/root.zig",         "daemon/server.zig", "daemon/udp/client.zig",
    "daemon/udp/serve.zig", "lab/root.zig",      "sim/powercut.zig",
    "testing/pages.zig",
};

fn one_of(value: []const u8, choices: []const []const u8) bool {
    assert(value.len > 0);
    assert(choices.len > 0);
    for (choices) |choice| {
        if (eql(u8, value, choice)) return true;
    }
    return false;
}

fn local_import(path: []const u8, quoted: []const u8) bool {
    if (quoted.len <= 2 or quoted[0] != '"' or quoted[quoted.len - 1] != '"') return false;
    const name = quoted[1 .. quoted.len - 1];
    if (one_of(name, &.{ "builtin", "std" })) return true;
    if (name[0] == '/' or std.mem.indexOfAny(u8, name, "\\:") != null) return false;
    if (!std.mem.endsWith(u8, name, ".zig")) return false;
    // Only canonical sibling and parent paths within src are permitted.
    var rest = name;
    var depth = std.mem.count(u8, path, "/");
    while (std.mem.startsWith(u8, rest, "../")) {
        if (depth == 0) return false;
        rest = rest[3..];
        depth -= 1;
    }
    var parts = std.mem.splitScalar(u8, rest, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or eql(u8, part, "..") or eql(u8, part, ".")) return false;
    }
    // A cross-subsystem import must go through its public entry point.
    if (depth == 0 and std.mem.indexOfScalar(u8, rest, '/') != null) {
        const first = std.mem.indexOfScalar(u8, rest, '/').?;
        if (!eql(u8, rest[first..], "/root.zig")) return false;
    }
    assert(name.len >= 4);
    assert(name[0] != '/');
    return true;
}

fn field(ast: *const Ast, i: I) ?[]const u8 {
    assert(i <= ast.tokens.len);
    if (i + 1 >= ast.tokens.len or ast.tokenTag(i) != .period) return null;
    if (ast.tokenTag(i + 1) != .identifier) return null;
    const member = ast.tokenSlice(i + 1);
    assert(member.len != 0);
    return member;
}

fn std_ref(ast: *const Ast, path: []const u8, start: I) ?Issue {
    const module = field(ast, start) orelse return null;
    if (one_of(module, &.{ "c", "DynLib" })) return .external_dependency;
    const name = field(ast, start + 2) orelse return null;
    if (eql(u8, module, "heap") and !eql(u8, name, "page_size_min")) {
        return if (!one_of(path, &startup)) .ambient_heap else null;
    }
    if (one_of(path, &devices)) return null;
    if (eql(u8, module, "time")) {
        const units = [_][]const u8{
            "ns_per_us", "ns_per_ms", "ns_per_s", "us_per_ms", "us_per_s", "ms_per_s",
        };
        if (!one_of(name, &units)) return .ambient_time;
    }
    if (eql(u8, module, "Thread") and eql(u8, name, "sleep")) return .ambient_time;
    if (eql(u8, module, "crypto") and eql(u8, name, "random")) return .ambient_random;
    if (eql(u8, module, "posix")) return system_ref(name);
    if (eql(u8, module, "os") and eql(u8, name, "linux")) {
        return system_ref(field(ast, start + 4) orelse return null);
    }
    assert(path.len > 0);
    assert(start < ast.tokens.len);
    return null;
}

fn system_ref(name: []const u8) ?Issue {
    assert(name.len > 0);
    assert(name[0] != '.');
    if (one_of(name, &.{ "clock_gettime", "gettimeofday", "nanosleep" })) return .ambient_time;
    if (eql(u8, name, "getrandom")) return .ambient_random;
    return null;
}

fn builtin_ref(ast: *const Ast, path: []const u8, i: I) ?Issue {
    const name = ast.tokenSlice(i);
    if (eql(u8, name, "@setRuntimeSafety")) return .runtime_safety_override;
    if (one_of(name, &.{ "@cImport", "@cInclude", "@extern" })) return .external_dependency;
    if (!eql(u8, name, "@import")) return null;
    if (i + 3 >= ast.tokens.len or ast.tokenTag(i + 2) != .string_literal) {
        return .external_dependency;
    }
    const quoted = ast.tokenSlice(i + 2);
    if (!local_import(path, quoted)) return .external_dependency;
    assert(ast.tokenTag(i + 1) == .l_paren);
    const end = if (ast.tokenTag(i + 3) == .comma) i + 4 else i + 3;
    if (end >= ast.tokens.len or ast.tokenTag(end) != .r_paren) return .external_dependency;
    assert(quoted.len > 2);
    return if (eql(u8, quoted, "\"std\"")) std_ref(ast, path, end + 1) else null;
}

pub fn violation(ast: *const Ast, path: []const u8, i: I) ?Issue {
    assert(i < ast.tokens.len);
    assert(ast.errors.len == 0);
    switch (ast.tokenTag(i)) {
        .keyword_extern => switch (ast.tokenTag(i + 1)) {
            .keyword_struct, .keyword_union => return null,
            else => return .external_dependency,
        },
        .keyword_while => {
            if (i + 3 < ast.tokens.len and ast.tokenTag(i + 1) == .l_paren and
                eql(u8, ast.tokenSlice(i + 2), "true") and ast.tokenTag(i + 3) == .r_paren)
            {
                return .unconditional_loop;
            }
        },
        .builtin => return builtin_ref(ast, path, i),
        .identifier => {
            if (eql(u8, ast.tokenSlice(i), "std")) return std_ref(ast, path, i + 1);
        },
        else => {},
    }
    return null;
}

pub fn direct(ast: *const Ast, i: I, name: []const u8) bool {
    assert(i > 0);
    assert(ast.tokenTag(i) == .identifier);
    if (!eql(u8, name, ast.tokenSlice(i))) return false;
    if (ast.tokenTag(i - 1) != .period) return true;
    if (i < 2 or ast.tokenTag(i - 2) != .identifier) return false;
    return one_of(ast.tokenSlice(i - 2), &.{ "self", "Self" });
}

fn check(path: []const u8, data: [:0]const u8, expected: ?Issue) !void {
    const allocator = std.testing.allocator;
    var ast = try Ast.parse(allocator, data, .zig);
    defer ast.deinit(allocator);
    try std.testing.expectEqual(0, ast.errors.len);
    var found: ?Issue = null;
    for (0..ast.tokens.len) |i| {
        if (violation(&ast, path, @intCast(i))) |issue| {
            try std.testing.expectEqual(null, found);
            found = issue;
        }
    }
    try std.testing.expectEqual(expected, found);
}

test "reject external dependencies and runtime safety overrides" {
    _ = architecture;
    const source = "ledger.zig";
    try check(source, "const p = @import(\"vendor\");", .external_dependency);
    try check(source, "const p = @import(\"../across.zig\");", .external_dependency);
    try check(source, "const p = @import(\"/tmp/e.zig\");", .external_dependency);
    try check(source, "const p = @import(path);", .external_dependency);
    try check(source, "const p = @import(\"a.zig\" ++ b);", .external_dependency);
    try check(source, "extern \"c\" fn f() void;", .external_dependency);
    try check(source, "const x = @cImport({});", .external_dependency);
    try check(source, "comptime { @setRuntimeSafety(false); }", .runtime_safety_override);
    try check(source, "const s = extern struct { h: u32 };", null);
    try check(source, "const u = extern union { h: u32 };", null);
    try check("crypto/bls12/root.zig", "const p = @import(\"fp.zig\");", null);
    try check("crypto/root.zig", "const p = @import(\"bls12/fp.zig\");", null);
    try check("state/ledger.zig", "const c = @import(\"../chain/root.zig\");", null);
    try check("state/ledger.zig", "const c = @import(\"../chain/rules.zig\");", .external_dependency);
    try check("state/ledger.zig", "const c = @import(\"../../root.zig\");", .external_dependency);
    try check(source, "const p = @import(\"a/../b.zig\");", .external_dependency);
}

test "pure code receives explicit clocks, entropy and memory" {
    const source = "ledger.zig";
    try check(source, "const now = std.time.timestamp();", .ambient_time);
    try check(source, "const t = @import(\"std\").time.Timer;", .ambient_time);
    try check(source, "const a = std.crypto.random;", .ambient_random);
    try check(source, "const r = std.os.linux.getrandom;", .ambient_random);
    try check(source, "const a = std.heap.page_allocator;", .ambient_heap);
    try check(source, "const m = std.time.us_per_ms;", null);
    try check(source, "const a = std.crypto.hash;", null);
    try check(source, "const b = std.Random;", null);
    try check("daemon/server.zig", "const r = std.crypto.random;", null);
    try check("daemon/server.zig", "const t = std.time.timestamp;", null);
    try check("cli/root.zig", "const a = std.heap.page_allocator;", null);
    try check("daemon/server.zig", "fn a() void { while (true) {} }", .unconditional_loop);
    try check(source, "fn a() void { while (work) {} }", null);
    try check(source, "// std.crypto.random\nconst a = \"while (true)\";", null);
}

test "direct and method calls differ from delegation" {
    const a = std.testing.allocator;
    const source = "fn f() void { f(); Self.f(); self.f(); other.f(); }";
    var ast = try Ast.parse(a, source, .zig);
    defer ast.deinit(a);
    try std.testing.expectEqual(0, ast.errors.len);
    var hits: u32 = 0;
    for (1..ast.tokens.len) |j| {
        const i: I = @intCast(j);
        if (ast.tokenTag(i) != .identifier or ast.tokenTag(i - 1) == .keyword_fn) continue;
        if (direct(&ast, i, "f")) hits += 1;
    }
    try std.testing.expectEqual(3, hits);
}
