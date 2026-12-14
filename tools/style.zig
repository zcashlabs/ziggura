//! Mechanical TigerStyle checks for src. Count named functions, including
//! methods inside generic types. A type factory returns a declaration container,
//! so check its methods individually. Count actual assert calls, never comments.
const std = @import("std");
const assert = std.debug.assert;
const Ast = std.zig.Ast;
const discipline = @import("discipline.zig");
const architecture = discipline.architecture;
const eql = std.mem.eql;
const print = std.debug.print;
const max_lines = 70;
const max_columns = 100;
const file_bytes_max = 512 * 1024;

const Totals = struct {
    files: u32 = 0,
    functions: u32 = 0,
    assertions: u32 = 0,
    problems: u32 = 0,
    longest: u32 = 0,
    templates: u32 = 0,

    fn widths(self: *Totals, file: []const u8, data: []const u8) !void {
        var lines = std.mem.splitScalar(u8, data, '\n');
        var number: u32 = 0;
        while (lines.next()) |line| {
            const columns = try std.unicode.utf8CountCodepoints(line);
            number += 1;
            if (columns > max_columns) {
                print("{s}:{d} has {d} columns\n", .{ file, number, columns });
                self.problems += 1;
            }
        }
        assert(number >= 1);
        assert(number <= file_bytes_max + 1);
    }

    fn function(self: *Totals, ast: *const Ast, path: []const u8, node: Ast.Node.Index) void {
        var buffer: [1]Ast.Node.Index = undefined;
        const proto = ast.fullFnProto(&buffer, node).?;
        const name = ast.tokenSlice(proto.name_token.?);
        const result = proto.ast.return_type.unwrap().?;
        if (eql(u8, ast.getNodeSource(result), "type")) {
            self.templates += 1;
            return;
        }
        const body = ast.nodeData(node).node_and_node[1];
        const from = ast.firstToken(body);
        const until = ast.lastToken(body);
        assert(until > from);
        assert(ast.tokenTag(from) == .l_brace);
        const lines: u32 = @intCast(1 + std.mem.count(u8, ast.getNodeSource(node), "\n"));
        if (lines > max_lines) {
            print("{s} {s} has {d} lines\n", .{ path, name, lines });
            self.problems += 1;
        }
        self.functions += 1;
        self.longest = @max(self.longest, lines);
        var i = from + 1;
        while (i < until) : (i += 1) {
            if (ast.tokenTag(i) != .identifier or ast.tokenTag(i + 1) != .l_paren) continue;
            const symbol = ast.tokenSlice(i);
            if (eql(u8, symbol, "assert")) self.assertions += 1;
            if (discipline.direct(ast, i, name)) {
                print("{s} {s} contains a direct self-call\n", .{ path, name });
                self.problems += 1;
            }
        }
    }

    fn check(self: *Totals, dir: std.fs.Dir, path: []const u8) !void {
        var storage = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer storage.deinit();
        const allocator = storage.allocator();
        const data = try dir.readFileAllocOptions(
            allocator,
            path,
            file_bytes_max,
            null,
            .of(u8),
            0,
        );
        try self.widths(path, data);
        const ast = try Ast.parse(allocator, data, .zig);
        if (ast.errors.len != 0) return error.InvalidSyntax;
        if (!architecture.owned(path)) {
            print("{s} is outside a registered subsystem\n", .{path});
            self.problems += 1;
        } else if (architecture.first_violation(&ast, path)) |token| {
            const line = ast.tokenLocation(0, token).line + 1;
            print("{s}:{d} forbidden dependency {s}\n", .{ path, line, ast.tokenSlice(token) });
            self.problems += 1;
        }
        for (0..ast.tokens.len) |i| {
            const token: Ast.TokenIndex = @intCast(i);
            if (discipline.violation(&ast, path, token)) |issue| {
                const line = ast.tokenLocation(0, token).line + 1;
                print("{s}:{d} {s}\n", .{ path, line, @tagName(issue) });
                self.problems += 1;
            }
        }
        for (0..ast.nodes.len) |i| {
            const node: Ast.Node.Index = @enumFromInt(i);
            if (ast.nodeTag(node) != .fn_decl) continue;
            self.function(&ast, path, node);
        }
        assert(data.len <= file_bytes_max);
        assert(ast.nodes.len != 0);
        self.files += 1;
    }
};

pub fn main() !void {
    var src = try std.fs.cwd().openDir("src", .{ .iterate = true });
    defer src.close();
    var entries = try src.walk(std.heap.page_allocator);
    defer entries.deinit();
    var totals = Totals{};
    for (0..4096) |_| {
        const entry = try entries.next() orelse break;
        if (entry.kind != .file or !std.mem.endsWith(u8, entry.path, ".zig")) continue;
        try totals.check(src, entry.path);
    } else return error.TooManyFiles;
    print(
        "{d} source files, {d} named functions, {d} type factories, {d} assert calls, " ++
            "longest function {d} lines\n",
        .{ totals.files, totals.functions, totals.templates, totals.assertions, totals.longest },
    );
    if (totals.files == 0 or totals.functions == 0) return error.NoSources;
    if (totals.assertions < 2 * totals.functions) return error.AssertionDensity;
    if (totals.problems != 0) return error.StyleChecksFailed;
    assert(totals.longest <= max_lines);
    assert(totals.problems == 0);
}
