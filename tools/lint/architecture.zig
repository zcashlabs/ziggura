//! Ownership and dependency rules for src. Read imports from the Zig syntax tree so
//! examples in comments or strings cannot create or hide an edge.
const std = @import("std");
const Ast = std.zig.Ast;
const eql = std.mem.eql;
const assert = std.debug.assert;

const Layer = enum {
    common,
    crypto,
    chain,
    consensus,
    storage,
    state,
    mempool,
    quic,
    wire,
    node,
    p2p,
    rpc,
    daemon,
    audit,
    sim,
    cli,
    lab,
    testing,

    fn from_path(path: []const u8) ?Layer {
        const first = std.mem.indexOfScalar(u8, path, '/') orelse return null;
        return std.meta.stringToEnum(Layer, path[0..first]);
    }

    fn dependencies(self: Layer) []const Layer {
        return switch (self) {
            .common, .crypto => &.{},
            .chain => &.{.common},
            .consensus => &.{ .common, .crypto, .chain },
            .storage => &.{ .common, .chain, .consensus },
            .state => &.{ .common, .crypto, .chain, .consensus, .storage },
            .mempool => &.{ .common, .chain, .consensus, .state },
            .quic => &.{ .common, .crypto },
            .wire => &.{ .common, .crypto, .chain, .consensus, .quic },
            .node => &.{ .common, .chain, .consensus, .storage, .state, .mempool, .wire },
            .p2p => &.{
                .common, .crypto,  .chain, .consensus, .storage,
                .state,  .mempool, .quic,  .wire,      .node,
            },
            .rpc => &.{
                .common, .crypto,  .chain, .consensus, .storage,
                .state,  .mempool, .wire,  .node,      .p2p,
            },
            .daemon => &.{
                .common, .chain, .storage, .state, .mempool,
                .quic,   .wire,  .node,    .p2p,   .rpc,
            },
            .audit => &.{ .common, .chain, .consensus, .state, .mempool },
            .sim => &.{
                .common, .crypto, .chain, .consensus, .storage, .state,  .mempool,
                .quic,   .wire,   .node,  .p2p,       .rpc,     .daemon, .audit,
            },
            .cli => &.{
                .common, .chain, .consensus, .storage, .state,
                .node,   .p2p,   .daemon,    .audit,
            },
            .lab => &.{ .common, .sim },
            .testing => &.{},
        };
    }

    fn accepts(self: Layer, target: Layer) bool {
        // Test helpers may be declared lazily alongside unit tests. testing/root.zig
        // raises a compile error if the node actually references a helper.
        if (target == .testing or self == .testing) return true;
        return std.mem.indexOfScalar(Layer, self.dependencies(), target) != null;
    }
};

// A cycle cannot appear in the allowed production graph, even through unused imports.
comptime {
    for (std.enums.values(Layer)) |owner| {
        for (owner.dependencies(), 0..) |target, i| {
            assert(@intFromEnum(target) < @intFromEnum(owner));
            assert(std.mem.indexOfScalar(Layer, owner.dependencies()[0..i], target) == null);
        }
    }
}

pub fn owned(path: []const u8) bool {
    if (Layer.from_path(path) != null) return true;
    return eql(u8, path, "main.zig") or eql(u8, path, "lab.zig") or
        eql(u8, path, "tests.zig") or eql(u8, path, "root.zig");
}

/// The discipline check has already validated path syntax and bounded parent traversals.
fn accepts(path: []const u8, name: []const u8) bool {
    if (eql(u8, name, "std") or eql(u8, name, "builtin")) return true;
    if (std.mem.endsWith(u8, name, "_test.zig")) return false;
    if (eql(u8, path, "main.zig")) return eql(u8, name, "cli/root.zig");
    if (eql(u8, path, "lab.zig")) return eql(u8, name, "lab/root.zig");
    if (eql(u8, path, "tests.zig")) return true;
    if (eql(u8, path, "root.zig")) {
        const dest = Layer.from_path(name) orelse return false;
        return dest != .testing and dest != .cli and dest != .lab;
    }
    const source = Layer.from_path(path) orelse return false;
    var depth = std.mem.count(u8, path, "/");
    var rest = name;
    while (std.mem.startsWith(u8, rest, "../")) {
        if (depth == 0) return false;
        depth -= 1;
        rest = rest[3..];
    }
    if (depth > 0) return true;
    const dest = Layer.from_path(rest) orelse return false;
    return source.accepts(dest);
}

pub fn first_violation(ast: *const Ast, path: []const u8) ?Ast.TokenIndex {
    if (std.mem.endsWith(u8, path, "_test.zig") or Layer.from_path(path) == .testing) return null;
    for (ast.rootDecls()) |decl| {
        if (ast.nodeTag(decl) == .test_decl) continue;
        const end = ast.lastToken(decl);
        for (ast.firstToken(decl)..end) |offset| {
            const i: Ast.TokenIndex = @intCast(offset);
            if (ast.tokenTag(i) != .builtin or !eql(u8, ast.tokenSlice(i), "@import")) continue;
            if (i + 2 > end or ast.tokenTag(i + 2) != .string_literal) return i;
            const literal = ast.tokenSlice(i + 2);
            if (!accepts(path, literal[1 .. literal.len - 1])) return i + 2;
        }
    }
    return null;
}

test "source roots stay small and dependencies point toward the core" {
    const expect = std.testing.expect;
    try expect(owned("state/index/root.zig"));
    try expect(!owned("another_top_level_file.zig"));
    try expect(!owned("misc/helpers.zig"));
    try expect(accepts("state/ledger.zig", "../consensus/root.zig"));
    try expect(accepts("state/index/root.zig", "../../common/root.zig"));
    try expect(accepts("state/index/root.zig", "../ledger.zig"));
    try expect(!accepts("state/index/root.zig", "../../root.zig"));
    try expect(!accepts("state/ledger.zig", "../rpc/root.zig"));
    try expect(!accepts("node/service.zig", "../p2p/root.zig"));
    try expect(!accepts("crypto/pasta/pallas.zig", "../../chain/root.zig"));
    try expect(!accepts("p2p/v2/link/root.zig", "../../../daemon/root.zig"));
    try expect(!accepts("node/service.zig", "reorg_test.zig"));
    try expect(!accepts("cli/root.zig", "../sim/root.zig"));
    try expect(accepts("lab/simulation.zig", "../sim/root.zig"));
    try expect(!accepts("main.zig", "lab/root.zig"));
}

test "a test may use a higher layer without exempting ordinary declarations in the same file" {
    const example =
        \\// @import("../daemon/root.zig")
        \\test { _ = @import("../sim/root.zig"); }
        \\const example = "@import(\"../p2p/root.zig\")";
        \\fn wrong() void { _ = @import("../rpc/root.zig"); }
    ;
    const allocator = std.testing.allocator;
    var ast = try Ast.parse(allocator, example, .zig);
    defer ast.deinit(allocator);
    try std.testing.expectEqual(0, ast.errors.len);
    const token = first_violation(&ast, "state/ledger.zig") orelse return error.ExpectedFailure;
    try std.testing.expectEqualStrings("\"../rpc/root.zig\"", ast.tokenSlice(token));
}
