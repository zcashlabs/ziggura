//! Repeatable pure-Zig verification driver for Ziggura (replaces `tools/check.py`).
//!
//! Default offline stages:
//!   1. `tools/zig build check --summary all -Doptimize=ReleaseSafe -jN`
//!   2. `tools/zig build -p .lab/check-{release,debug}` for ReleaseSafe and Debug (`-jN`)
//!   3. `stack_check` on Debug node and lab (<192 KiB) and Debug test (<1024 KiB) binaries
//!      on x86_64 Linux
//!   4. Independent `count_prefix --through 1200` value-conservation + UTXO commitment oracle
//!   5. Exact stdout equality across 2x ReleaseSafe + 1x Debug for node help and 6 lab simulators
//!      using smoke seeds `1` and `2^64 - 2` (`18446744073709551614`, u64 wrap)
//!
//! With `--long`:
//!   - 2x ReleaseSafe 65,536-case deterministic comparisons (proptest, chaos, swarm, propagate, sim)
//!   - `early_history` grouped Mainnet 1,200-block replay (`--group 128`)
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const print = std.debug.print;
const cp = @import("count_prefix");

const u64_wrap_seed = "18446744073709551614";
const smoke_seeds = [_][]const u8{ "1", u64_wrap_seed };
const default_jobs: u32 = 4;
const max_jobs: u32 = 64;

const Config = struct {
    jobs: u32 = default_jobs,
    long: bool = false,
    e2e: bool = false,
};

fn parse_args(alloc: std.mem.Allocator) !Config {
    var cfg = Config{};
    var args = try std.process.argsWithAllocator(alloc);
    defer args.deinit();
    _ = args.skip();
    var count: u32 = 0;
    while (args.next()) |arg| : (count += 1) {
        if (count >= 32) return error.InvalidArguments;
        if (std.mem.eql(u8, arg, "--long")) {
            cfg.long = true;
        } else if (std.mem.eql(u8, arg, "--e2e") or std.mem.eql(u8, arg, "--sockets")) {
            cfg.e2e = true;
        } else if (std.mem.eql(u8, arg, "--jobs") or std.mem.eql(u8, arg, "-j")) {
            const v = args.next() orelse return error.InvalidArguments;
            cfg.jobs = try std.fmt.parseUnsigned(u32, v, 10);
        } else {
            return error.InvalidArguments;
        }
    }
    if (cfg.jobs < 1 or cfg.jobs > max_jobs) return error.InvalidArguments;
    return cfg;
}

fn run_inherit(alloc: std.mem.Allocator, argv: []const []const u8) !void {
    assert(argv.len >= 1);
    print("$", .{});
    for (argv) |part| print(" {s}", .{part});
    print("\n", .{});
    var child = std.process.Child.init(argv, alloc);
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Inherit;
    child.stderr_behavior = .Inherit;
    const term = try child.spawnAndWait();
    switch (term) {
        .Exited => |code| if (code != 0) {
            print("FAIL (exit {d}): {s}\n", .{ code, argv[0] });
            std.process.exit(code);
        },
        else => std.process.exit(1),
    }
}

fn run_captured(alloc: std.mem.Allocator, argv: []const []const u8) ![]u8 {
    assert(argv.len >= 1);
    const res = try std.process.Child.run(.{
        .allocator = alloc,
        .argv = argv,
        .max_output_bytes = 64 * 1024 * 1024,
    });
    errdefer {
        alloc.free(res.stdout);
        alloc.free(res.stderr);
    }
    const ok = switch (res.term) {
        .Exited => |code| code == 0,
        else => false,
    };
    if (!ok) {
        if (res.stdout.len > 0) print("{s}", .{res.stdout});
        if (res.stderr.len > 0) print("{s}", .{res.stderr});
        print("FAIL command failed: {s}\n", .{argv[0]});
        std.process.exit(1);
    }
    alloc.free(res.stderr);
    return res.stdout;
}

fn last_nonempty_line(text: []const u8) []const u8 {
    const trimmed = std.mem.trimRight(u8, text, " \r\n");
    if (std.mem.lastIndexOfScalar(u8, trimmed, '\n')) |idx| {
        return trimmed[idx + 1 ..];
    }
    return trimmed;
}

fn compare_deterministic(
    alloc: std.mem.Allocator,
    rel_bin: []const u8,
    dbg_bin: ?[]const u8,
    cli_args: []const []const u8,
) !void {
    var rel_cmd: std.ArrayList([]const u8) = .empty;
    defer rel_cmd.deinit(alloc);
    try rel_cmd.append(alloc, rel_bin);
    try rel_cmd.appendSlice(alloc, cli_args);

    const rel_first = try run_captured(alloc, rel_cmd.items);
    defer alloc.free(rel_first);
    if (std.mem.trim(u8, rel_first, " \r\n\t").len == 0) return error.EmptyStdout;

    const rel_second = try run_captured(alloc, rel_cmd.items);
    defer alloc.free(rel_second);
    if (!std.mem.eql(u8, rel_first, rel_second)) {
        print("FAIL ReleaseSafe#1 vs ReleaseSafe#2 mismatch\n", .{});
        std.process.exit(1);
    }

    var mode: []const u8 = "rel x2";
    if (dbg_bin) |dbg| {
        var dbg_cmd: std.ArrayList([]const u8) = .empty;
        defer dbg_cmd.deinit(alloc);
        try dbg_cmd.append(alloc, dbg);
        try dbg_cmd.appendSlice(alloc, cli_args);
        const dbg_out = try run_captured(alloc, dbg_cmd.items);
        defer alloc.free(dbg_out);
        if (!std.mem.eql(u8, rel_first, dbg_out)) {
            print("FAIL ReleaseSafe vs Debug stdout mismatch\n", .{});
            std.process.exit(1);
        }
        mode = "rel x2 + dbg";
    }

    print("PASS [{s}]", .{mode});
    for (cli_args) |a| print(" {s}", .{a});
    print(" | {s}\n", .{last_nonempty_line(rel_first)});
}

fn check_help(alloc: std.mem.Allocator, rel_bin: []const u8, dbg_bin: []const u8) !void {
    const usage = try run_captured(alloc, &.{rel_bin});
    defer alloc.free(usage);
    if (!std.mem.startsWith(u8, usage, "ziggura ") or
        std.mem.indexOf(u8, usage, "PEER is a loopback port") == null)
    {
        return error.UnexpectedUsageText;
    }
    for ([_][]const u8{ rel_bin, dbg_bin }) |bin| {
        for ([_][]const []const u8{ &.{bin}, &.{ bin, "-h" }, &.{ bin, "--help" } }) |cmd| {
            const got = try run_captured(alloc, cmd);
            defer alloc.free(got);
            if (!std.mem.eql(u8, got, usage)) return error.HelpMismatch;
        }
    }
    print("PASS help output in Debug and ReleaseSafe\n", .{});
}

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const cfg = try parse_args(alloc);
    var timer = try std.time.Timer.start();

    std.fs.cwd().makePath(".lab") catch {};
    var jbuf: [16]u8 = undefined;
    const jflag = std.fmt.bufPrint(&jbuf, "-j{d}", .{cfg.jobs}) catch unreachable;

    print("\n=== Build Check & Binaries ===\n", .{});
    try run_inherit(
        alloc,
        &.{ "tools/zig", "build", "check", "--summary", "all", "-Doptimize=ReleaseSafe", jflag },
    );
    try run_inherit(
        alloc,
        &.{ "tools/zig", "build", "-p", ".lab/check-release", "-Doptimize=ReleaseSafe", jflag },
    );
    try run_inherit(
        alloc,
        &.{ "tools/zig", "build", "-p", ".lab/check-debug", "-Doptimize=Debug", jflag },
    );

    const rel_bin = ".lab/check-release/bin/ziggura";
    const dbg_bin = ".lab/check-debug/bin/ziggura";
    const rel_lab = ".lab/check-release/bin/ziggura-lab";
    const dbg_lab = ".lab/check-debug/bin/ziggura-lab";

    print("\n=== Stack Frame Check (x86_64 Linux Debug) ===\n", .{});
    if (builtin.os.tag == .linux and builtin.cpu.arch == .x86_64) {
        try run_inherit(alloc, &.{ "tools/zig", "build", "stack-check", "--", dbg_bin });
        try run_inherit(alloc, &.{ "tools/zig", "build", "stack-check", "--", "--lab", dbg_lab });
        const debug_tests = ".lab/check-debug/tests";
        const emit_arg = try std.fmt.allocPrint(alloc, "-femit-bin={s}", .{debug_tests});
        defer alloc.free(emit_arg);
        try run_inherit(
            alloc,
            &.{ "tools/zig", "test", "src/tests.zig", "-O", "Debug", jflag, "--test-no-exec", emit_arg },
        );
        try run_inherit(
            alloc,
            &.{ "tools/zig", "build", "stack-check", "--", "--tests", debug_tests },
        );
    } else {
        print("SKIP stack_check (host is not x86_64 Linux)\n", .{});
    }

    print("\n=== Independent Mainnet Prefix Audit (1..1200) ===\n", .{});
    const raw = try cp.load_recording(alloc, 1200);
    defer alloc.free(raw);
    const st = try cp.audit_bytes(alloc, raw, 1200, null);
    print(
        "PASS count_prefix through=1200 txs={d} utxos={d} transparent={d} sprout={d} " ++
            "commitment={x:0>64}\n",
        .{ st.txs, st.utxos, st.transparent, st.sprout, st.commitment },
    );

    print("\n=== Deterministic Smoke Comparisons (ReleaseSafe x2 vs Debug) ===\n", .{});
    try check_help(alloc, rel_bin, dbg_bin);
    for (smoke_seeds) |seed| {
        try compare_deterministic(alloc, rel_lab, dbg_lab, &.{ "simulate", seed, "4" });
        try compare_deterministic(alloc, rel_lab, dbg_lab, &.{ "powercut", seed, "64" });
        try compare_deterministic(alloc, rel_lab, dbg_lab, &.{ "proptest", seed, "8", "all" });
        try compare_deterministic(alloc, rel_lab, dbg_lab, &.{ "chaos", seed, "4" });
        try compare_deterministic(alloc, rel_lab, dbg_lab, &.{ "swarm", seed, "4" });
        try compare_deterministic(alloc, rel_lab, dbg_lab, &.{ "propagate", seed, "4" });
    }

    if (cfg.long) {
        print("\n=== Long Deterministic Comparisons (ReleaseSafe x2, 65536 cases) ===\n", .{});
        try compare_deterministic(alloc, rel_lab, null, &.{ "proptest", "1", "65536", "all" });
        try compare_deterministic(alloc, rel_lab, null, &.{ "chaos", "1", "65536" });
        try compare_deterministic(alloc, rel_lab, null, &.{ "swarm", "1", "65536" });
        try compare_deterministic(alloc, rel_lab, null, &.{ "propagate", "1", "65536" });
        try compare_deterministic(alloc, rel_lab, null, &.{ "simulate", "1", "65536" });
        try run_inherit(
            alloc,
            &.{ "tools/zig", "build", "e2e", "--", "--bin", rel_bin, "--group", "128", "early_history" },
        );
    }

    if (cfg.e2e) {
        print("\n=== Core Node & Network E2E Suites ===\n", .{});
        try run_inherit(alloc, &.{ "tools/zig", "build", "e2e", "--", "--bin", rel_bin, "all" });
    }

    const elapsed = @as(f64, @floatFromInt(timer.read())) / 1e9;
    print("\nALL CHECKS PASSED ({d:.1}s)\n", .{elapsed});
}
