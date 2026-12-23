const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    if (optimize == .ReleaseFast or optimize == .ReleaseSmall) {
        @panic("Keep safety checks enabled. Use Debug or ReleaseSafe.");
    }

    const node = b.addExecutable(.{
        .name = "ziggura",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .optimize = optimize,
            .target = target,
        }),
    });
    b.installArtifact(node);
    const lab = b.addExecutable(.{
        .name = "ziggura-lab",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/lab.zig"),
            .optimize = optimize,
            .target = target,
        }),
    });
    b.installArtifact(lab);
    deterministic(b, lab);
    const audit = b.addRunArtifact(node);
    audit.addArg("audit");
    b.step("audit", "Run the pinned NU7 differential replay").dependOn(&audit.step);
    const run = b.addRunArtifact(node);
    if (b.args) |args| run.addArgs(args);
    b.step("run", "Run the local node").dependOn(&run.step);

    const style = style_checks(b);
    const tests = test_steps(b, target, optimize);
    const verify = b.step("check", "Check style, tests and the Mainnet recording");
    verify.dependOn(style);
    verify.dependOn(tests);
    verify.dependOn(&audit.step);
    verify.dependOn(traces(b, lab));
    index_load(b, target, optimize);
    zig_tools(b);
}

fn zig_tools(b: *std.Build) void {
    const host = b.graph.host;
    const count_prefix_mod = b.createModule(.{
        .root_source_file = b.path("tools/audit/count_prefix.zig"),
        .optimize = .ReleaseSafe,
        .target = host,
    });

    const stack_exe = b.addExecutable(.{
        .name = "stack-check",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/lint/stack_check.zig"),
            .optimize = .ReleaseSafe,
            .target = host,
        }),
    });
    const stack_run = b.addRunArtifact(stack_exe);
    if (b.args) |args| stack_run.addArgs(args);
    b.step("stack-check", "Check x86-64 Debug stack frame bounds (< 192 KiB)").dependOn(&stack_run.step);

    const prefix_exe = b.addExecutable(.{
        .name = "count-prefix",
        .root_module = count_prefix_mod,
    });
    const prefix_run = b.addRunArtifact(prefix_exe);
    if (b.args) |args| prefix_run.addArgs(args);
    b.step("count-prefix", "Run independent Mainnet Sprout prefix oracle").dependOn(&prefix_run.step);

    const e2e_exe = b.addExecutable(.{
        .name = "e2e",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/e2e/main.zig"),
            .optimize = .ReleaseSafe,
            .target = host,
            .imports = &.{.{ .name = "count_prefix", .module = count_prefix_mod }},
        }),
    });
    const e2e_run = b.addRunArtifact(e2e_exe);
    if (b.args) |args| e2e_run.addArgs(args);
    b.step("e2e", "Run native Zig node and network E2E suites").dependOn(&e2e_run.step);

    const verify_exe = b.addExecutable(.{
        .name = "verify-driver",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/check.zig"),
            .optimize = .ReleaseSafe,
            .target = host,
            .imports = &.{.{ .name = "count_prefix", .module = count_prefix_mod }},
        }),
    });
    const verify_run = b.addRunArtifact(verify_exe);
    if (b.args) |args| verify_run.addArgs(args);
    b.step("verify", "Run full ReleaseSafe+Debug stack check, audit, and determinism driver").dependOn(&verify_run.step);

    const diff_exe = b.addExecutable(.{
        .name = "diff-zakura",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/fuzz/diff_zakura.zig"),
            .optimize = .ReleaseSafe,
            .target = host,
        }),
    });
    const diff_run = b.addRunArtifact(diff_exe);
    if (b.args) |args| diff_run.addArgs(args);
    b.step("diff-zakura", "Run differential consensus fuzzer against sibling ../zakura").dependOn(&diff_run.step);
}

fn style_checks(b: *std.Build) *std.Build.Step {
    const lint = b.addExecutable(.{
        .name = "tigerstyle",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/lint/style.zig"),
            .optimize = .Debug,
            .target = b.graph.host,
        }),
    });
    const lint_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/lint/discipline.zig"),
            .optimize = .Debug,
            .target = b.graph.host,
        }),
    });
    const check_style = b.addRunArtifact(lint);
    const fmt = b.addFmt(.{
        .check = true,
        .paths = &.{ "build.zig", "src", "tools" },
    });
    const style = b.step("style", "Check TigerStyle, ambient resources and imports");
    style.dependOn(&b.addRunArtifact(lint_tests).step);
    style.dependOn(&check_style.step);
    style.dependOn(&fmt.step);

    return style;
}

// A focused test run must never reduce the coverage of the aggregate check step.
fn test_steps(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step {
    const module = b.createModule(.{
        .root_source_file = b.path("src/tests.zig"),
        .optimize = optimize,
        .target = target,
    });
    const suite = b.addRunArtifact(b.addTest(.{ .root_module = module }));
    const filter = b.option([]const u8, "test-filter", "Match a test or module name in build test");
    const selected = if (filter) |name| b.addRunArtifact(b.addTest(.{
        .root_module = module,
        .filters = &.{name},
    })) else suite;
    b.step("test", "Run known answers, properties and simulations").dependOn(&selected.step);
    return &suite.step;
}

fn index_load(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) void {
    const library = b.addModule("ziggura", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const tool = b.addExecutable(.{
        .name = "index-load",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/bench/index_load.zig"),
            .optimize = optimize,
            .target = target,
            .imports = &.{.{ .name = "ziggura", .module = library }},
        }),
    });
    const load = b.step("index-load", "Exercise a production-size index (about 11 GiB)");
    load.dependOn(&b.addRunArtifact(tool).step);
}

const Suite = enum { core, headers, pool, v7, forks, bp, groups, utxos, p2p, all };

fn deterministic(b: *std.Build, lab: *std.Build.Step.Compile) void {
    const seed = b.option(u64, "seed", "First deterministic case seed") orelse 0;
    const cases = b.option(u32, "cases", "Number of cases per model (1..65536)") orelse 33;
    const steps = b.option(u32, "steps", "Journal fault model steps (1..2048)") orelse 64;
    const suite = b.option(Suite, "suite", "Select one property model or all of them") orelse .all;
    if (cases < 1 or cases > 65536) @panic("-Dcases must be in 1..65536");
    if (steps < 1 or steps > 2048) @panic("-Dsteps must be in 1..2048");
    const start = b.fmt("{d}", .{seed});
    const count = b.fmt("{d}", .{cases});
    const all = b.step("exercise", "Run the selected models and all deterministic simulators");
    const programs = [_]struct {
        name: []const u8,
        description: []const u8,
        args: []const []const u8,
    }{
        .{
            .name = "proptest",
            .description = "Check stateful models and minimize failing programs",
            .args = &.{ "proptest", start, count, @tagName(suite) },
        },
        .{
            .name = "sim",
            .description = "Run the deterministic network and crash simulator",
            .args = &.{ "simulate", start, count },
        },
        .{
            .name = "powercut",
            .description = "Reorder journal writes and interrupt disk operations",
            .args = &.{ "powercut", start, b.fmt("{d}", .{steps}) },
        },
        .{
            .name = "chaos",
            .description = "Replay a QUIC connection through packet loss and restarts",
            .args = &.{ "chaos", start, count },
        },
        .{
            .name = "swarm",
            .description = "Replay simultaneous QUIC clients and an isolated faulty peer",
            .args = &.{ "swarm", start, count },
        },
        .{
            .name = "propagate",
            .description = "Race coded propagation, block downloads and transaction relay",
            .args = &.{ "propagate", start, count },
        },
    };
    // Preserve report order and keep peak memory at one simulator per invocation.
    var previous: ?*std.Build.Step = null;
    for (programs) |program| {
        const single = b.addRunArtifact(lab);
        single.addArgs(program.args);
        b.step(program.name, program.description).dependOn(&single.step);
        const chained = b.addRunArtifact(lab);
        chained.addArgs(program.args);
        if (previous) |step| chained.step.dependOn(step);
        previous = &chained.step;
    }
    all.dependOn(previous.?);
}

// Pin complete reports across revisions. Generate each expected report from
// matching Debug and ReleaseSafe runs. Review any change with its replay seed.
fn traces(b: *std.Build, lab: *std.Build.Step.Compile) *std.Build.Step {
    const step = b.step("traces", "Check seeded simulation and property reports byte for byte");
    var records = std.mem.tokenizeSequence(u8, @embedFile("tools/fixtures/traces.txt"), "$ ");
    var previous: ?*std.Build.Step = null;
    var count: u32 = 0;
    while (records.next()) |record| {
        const end = std.mem.indexOfScalar(u8, record, '\n') orelse @panic("missing command");
        const args = record[0..end];
        const expected = record[end + 1 ..];
        if (expected.len == 0) @panic("missing trace");
        const check = b.addRunArtifact(lab);
        check.setName(b.fmt("trace {s}", .{args}));
        var tokens = std.mem.tokenizeScalar(u8, args, ' ');
        while (tokens.next()) |arg| check.addArg(arg);
        check.expectStdOutEqual(expected);
        if (previous) |prev| check.step.dependOn(prev);
        previous = &check.step;
        count += 1;
    }
    if (count != 12) @panic("expected six programs with two seeds each");
    step.dependOn(previous.?);
    return step;
}
