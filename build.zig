const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    if (optimize == .ReleaseFast or optimize == .ReleaseSmall) {
        @panic("Keep safety checks enabled. Use Debug or ReleaseSafe.");
    }

    const node = b.addExecutable(.{
        .name = "zakura-zig",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .optimize = optimize,
            .target = target,
        }),
    });
    b.installArtifact(node);
    const simulation = b.addRunArtifact(node);
    simulation.addArgs(&.{ "simulate", "0", "33" });
    b.step("sim", "Run the deterministic network and crash simulator").dependOn(&simulation.step);
    const audit = b.addRunArtifact(node);
    audit.addArg("audit");
    b.step("audit", "Run the pinned NU7 differential replay").dependOn(&audit.step);
    const run = b.addRunArtifact(node);
    if (b.args) |args| run.addArgs(args);
    b.step("run", "Run the local node").dependOn(&run.step);

    const lint = b.addExecutable(.{
        .name = "tigerstyle",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/style.zig"),
            .optimize = .Debug,
            .target = b.graph.host,
        }),
    });
    const check_style = b.addRunArtifact(lint);
    const fmt = b.addFmt(.{
        .check = true,
        .paths = &.{ "build.zig", "src", "tools/style.zig" },
    });
    const style = b.step("style", "Check format, function size, columns and assertions");
    style.dependOn(&check_style.step);
    style.dependOn(&fmt.step);

    const suite = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tests.zig"),
            .optimize = optimize,
            .target = target,
        }),
    });
    const check = b.addRunArtifact(suite);
    b.step("test", "Run known answers, properties and simulations").dependOn(&check.step);
    const verify = b.step("check", "Check style, tests and the Mainnet recording");
    verify.dependOn(style);
    verify.dependOn(&check.step);
    verify.dependOn(&audit.step);
}
