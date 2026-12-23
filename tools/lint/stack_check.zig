//! Check x86-64 ELF Debug prologues for large stack adjustments, one function at a time.
//! Replaces `tools/lint/stack_check.py` with zero external runtime dependencies beyond `objdump`.
const std = @import("std");
const assert = std.debug.assert;
const print = std.debug.print;

const Entry = struct {
    size: u64,
    name: []u8,
};

const Config = struct {
    executable: []const u8 = "",
    tests: bool = false,
    limit: ?u64 = null,
    lab: bool = false,
    project_limit: ?u64 = null,
};

fn parse_args(alloc: std.mem.Allocator) !Config {
    var cfg = Config{};
    var args = try std.process.argsWithAllocator(alloc);
    defer args.deinit();
    _ = args.skip();
    var count: u32 = 0;
    while (args.next()) |arg| : (count += 1) {
        if (count >= 32) return error.InvalidArguments;
        if (std.mem.eql(u8, arg, "--tests")) {
            cfg.tests = true;
        } else if (std.mem.eql(u8, arg, "--limit")) {
            const val = args.next() orelse return error.InvalidArguments;
            cfg.limit = try std.fmt.parseUnsigned(u64, val, 10);
        } else if (std.mem.eql(u8, arg, "--lab")) {
            cfg.lab = true;
        } else if (std.mem.eql(u8, arg, "--project-limit")) {
            const val = args.next() orelse return error.InvalidArguments;
            cfg.project_limit = try std.fmt.parseUnsigned(u64, val, 10);
        } else if (cfg.executable.len == 0 and arg.len > 0 and arg[0] != '-') {
            cfg.executable = try alloc.dupe(u8, arg);
        } else {
            return error.InvalidArguments;
        }
    }
    if (cfg.executable.len == 0) return error.InvalidArguments;
    assert(cfg.executable.len > 0);
    return cfg;
}

fn check_elf_x86_64(path: []const u8) !void {
    assert(path.len > 0);
    const file = try std.fs.cwd().openFile(path, .{});
    defer file.close();
    var hdr: [20]u8 = undefined;
    const n = try file.readAll(&hdr);
    if (n != 20) return error.NotElfX86_64;
    const magic = [_]u8{ 0x7f, 'E', 'L', 'F', 0x02, 0x01 };
    if (!std.mem.eql(u8, hdr[0..6], &magic) or hdr[18] != 0x3e or hdr[19] != 0x00) {
        return error.NotElfX86_64;
    }
}

fn parse_label(line: []const u8) ?[]const u8 {
    if (!std.mem.endsWith(u8, line, ">:")) return null;
    const open = std.mem.indexOfScalar(u8, line, '<') orelse return null;
    if (open == 0 or open + 2 >= line.len) return null;
    for (line[0..open]) |ch| {
        if (ch == ' ') continue;
        if (!std.ascii.isHex(ch)) return null;
    }
    return line[open + 1 .. line.len - 2];
}

fn parse_hex_tail(text: []const u8) ?u64 {
    if (!std.mem.startsWith(u8, text, "0x")) return null;
    const hex = text[2..];
    if (hex.len == 0 or hex.len > 16) return null;
    return std.fmt.parseUnsigned(u64, hex, 16) catch null;
}

fn parse_sub_rsp(line: []const u8, r10_val: ?u64) ?u64 {
    const pos = std.mem.indexOf(u8, line, "sub") orelse return null;
    if (pos > 0 and std.ascii.isAlphanumeric(line[pos - 1])) return null;
    const rest = std.mem.trimLeft(u8, line[pos + 3 ..], " \t");
    if (!std.mem.startsWith(u8, rest, "rsp,")) return null;
    const rhs = std.mem.trim(u8, rest[4..], " \t\r");
    if (std.mem.eql(u8, rhs, "r10")) return r10_val;
    return parse_hex_tail(rhs);
}

fn parse_mov_r10(line: []const u8) ?u64 {
    const pos = std.mem.indexOf(u8, line, "mov") orelse return null;
    if (pos > 0 and std.ascii.isAlphanumeric(line[pos - 1])) return null;
    const rest = std.mem.trimLeft(u8, line[pos + 3 ..], " \t");
    const after = if (std.mem.startsWith(u8, rest, "r10d,"))
        rest[5..]
    else if (std.mem.startsWith(u8, rest, "r10,"))
        rest[4..]
    else
        return null;
    return parse_hex_tail(std.mem.trim(u8, after, " \t\r"));
}

fn collect_frames(alloc: std.mem.Allocator, exe_path: []const u8) !std.ArrayList(Entry) {
    assert(exe_path.len > 0);
    var child = std.process.Child.init(
        &.{ "objdump", "-d", "-Mintel", "--no-show-raw-insn", exe_path },
        alloc,
    );
    child.stdout_behavior = .Pipe;
    child.stderr_behavior = .Inherit;
    try child.spawn();
    const stdout = child.stdout.?;
    var entries: std.ArrayList(Entry) = .empty;
    var read_buf: [64 * 1024]u8 = undefined;
    var line_buf: std.ArrayList(u8) = .empty;
    defer line_buf.deinit(alloc);

    var owner: ?[]u8 = null;
    defer if (owner) |o| alloc.free(o);
    var r10_val: ?u64 = null;
    var remaining: u32 = 0;

    var reads: u64 = 0;
    while (reads < 1 << 24) : (reads += 1) {
        const n = try stdout.read(&read_buf);
        if (n == 0) break;
        var start: usize = 0;
        for (read_buf[0..n], 0..) |ch, i| {
            if (ch != '\n') continue;
            try line_buf.appendSlice(alloc, read_buf[start..i]);
            const line = std.mem.trimRight(u8, line_buf.items, "\r");
            try process_disasm_line(alloc, line, &owner, &r10_val, &remaining, &entries);
            line_buf.clearRetainingCapacity();
            start = i + 1;
        }
        if (start < n) try line_buf.appendSlice(alloc, read_buf[start..n]);
    }
    if (line_buf.items.len > 0) {
        const line = std.mem.trimRight(u8, line_buf.items, "\r");
        try process_disasm_line(alloc, line, &owner, &r10_val, &remaining, &entries);
    }
    const term = try child.wait();
    switch (term) {
        .Exited => |code| if (code != 0) return error.ObjdumpFailed,
        else => return error.ObjdumpFailed,
    }
    return entries;
}

fn process_disasm_line(
    alloc: std.mem.Allocator,
    line: []const u8,
    owner: *?[]u8,
    r10_val: *?u64,
    remaining: *u32,
    entries: *std.ArrayList(Entry),
) !void {
    if (parse_label(line)) |lbl| {
        if (owner.*) |old| alloc.free(old);
        owner.* = try alloc.dupe(u8, lbl);
        r10_val.* = null;
        remaining.* = 15;
        return;
    }
    if (remaining.* == 0) return;
    remaining.* -= 1;
    if (owner.*) |sym| {
        if (std.mem.indexOf(u8, line, "rsp,") != null) {
            if (parse_sub_rsp(line, r10_val.*)) |amount| {
                if (amount > 0) {
                    try entries.append(alloc, .{
                        .size = amount,
                        .name = try alloc.dupe(u8, sym),
                    });
                }
            }
        }
    }
    r10_val.* = if (std.mem.indexOf(u8, line, "r10") != null) parse_mov_r10(line) else null;
}

fn collect_project_prefixes(alloc: std.mem.Allocator) !std.ArrayList([]u8) {
    var src = try std.fs.cwd().openDir("src", .{ .iterate = true });
    defer src.close();
    var walker = try src.walk(alloc);
    defer walker.deinit();
    var prefixes: std.ArrayList([]u8) = .empty;
    var seen: u32 = 0;
    while (try walker.next()) |ent| : (seen += 1) {
        if (seen >= 8192) return error.TooManySourceFiles;
        if (ent.kind != .file or !std.mem.endsWith(u8, ent.path, ".zig")) continue;
        const stem = ent.path[0 .. ent.path.len - 4];
        var out = try alloc.alloc(u8, stem.len + 1);
        for (stem, 0..) |ch, i| out[i] = if (ch == '/' or ch == '\\') '.' else ch;
        out[stem.len] = '.';
        try prefixes.append(alloc, out);
    }
    assert(prefixes.items.len > 0);
    return prefixes;
}

fn is_project_symbol(name: []const u8, prefixes: []const []u8) bool {
    for (prefixes) |pref| {
        if (std.mem.startsWith(u8, name, pref)) return true;
    }
    return false;
}

fn entry_desc(_: void, a: Entry, b: Entry) bool {
    if (a.size != b.size) return a.size > b.size;
    return std.mem.order(u8, a.name, b.name) == .gt;
}

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const cfg = try parse_args(alloc);
    const limit = cfg.limit orelse (@as(u64, if (cfg.tests) 1024 else 512) * 1024);
    const project_limit = cfg.project_limit orelse (@as(u64, if (cfg.tests) 1024 else 192) * 1024);
    const root_prefix = if (cfg.tests) "tests.test" else if (cfg.lab) "lab.root." else "cli.root.";

    try check_elf_x86_64(cfg.executable);
    var entries = try collect_frames(alloc, cfg.executable);
    std.mem.sort(Entry, entries.items, {}, entry_desc);

    var found_root = false;
    for (entries.items) |ent| {
        if (std.mem.startsWith(u8, ent.name, root_prefix)) {
            found_root = true;
            break;
        }
    }
    if (entries.items.len == 0 or !found_root) {
        print("FAIL no {s} frames found; supply unstripped Debug binary\n", .{root_prefix});
        std.process.exit(1);
    }

    const prefixes = try collect_project_prefixes(alloc);
    var proj_count: usize = 0;
    var proj_max: ?Entry = null;
    var proj_root = false;
    for (entries.items) |ent| {
        if (!is_project_symbol(ent.name, prefixes.items)) continue;
        if (proj_max == null) proj_max = ent;
        if (std.mem.startsWith(u8, ent.name, root_prefix)) proj_root = true;
        proj_count += 1;
    }
    if (proj_count == 0 or !proj_root) {
        print("FAIL could not identify project symbols; run from source checkout\n", .{});
        std.process.exit(1);
    }

    const top_n = @min(entries.items.len, 10);
    for (entries.items[0..top_n]) |ent| {
        print("{d:>9} bytes  {s}\n", .{ ent.size, ent.name });
    }
    if (entries.items[0].size > limit) {
        print("FAIL frame larger than {d} bytes\n", .{limit});
        std.process.exit(1);
    }
    const pm = proj_max.?;
    print("Project maximum {d} bytes in {s}, limit {d}\n", .{ pm.size, pm.name, project_limit });
    if (pm.size > project_limit) {
        print("FAIL project frame larger than {d} bytes in {s}\n", .{ project_limit, pm.name });
        std.process.exit(1);
    }
    print(
        "PASS {d} stack adjustments checked, {d} project adjustments\n",
        .{ entries.items.len, proj_count },
    );
}
