//! Parse seeds and limits once for every deterministic test command.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const sim = @import("../sim/root.zig").network;
const model = @import("../sim/root.zig").coins;
const cuts = @import("../sim/root.zig").powercut;
const print = @import("io.zig").print;
const properties = @import("properties.zig");
const models = @import("../sim/root.zig");

pub const Operation = enum {
    simulate,
    powercut,
    swarm,
    propagate,
    chaos,
    proptest,

    fn default_count(op: Operation) u32 {
        return switch (op) {
            .simulate => 1,
            .proptest, .powercut => 256,
            .swarm, .propagate, .chaos => 32,
        };
    }
};

pub fn run(allocator: std.mem.Allocator, op: Operation, args: *std.process.ArgIterator) !void {
    const value = args.next() orelse return error.MissingSeed;
    const seed = try std.fmt.parseUnsigned(u64, value, 0);
    const count = if (args.next()) |arg|
        try std.fmt.parseUnsigned(u32, arg, 10)
    else
        op.default_count();
    const mode = args.next();
    if (args.next() != null) return error.InvalidArguments;
    if (mode) |extra| {
        switch (op) {
            .proptest => {},
            .chaos => if (!std.mem.eql(u8, extra, "strict")) return error.InvalidArguments,
            else => return error.InvalidArguments,
        }
    }
    assert(mode == null or op == .chaos or op == .proptest);
    assert(value.len > 0);
    return switch (op) {
        .simulate => simulate(allocator, seed, count),
        .powercut => powercut(seed, count),
        .swarm => swarm(allocator, seed, count),
        .propagate => propagate(allocator, seed, count),
        .chaos => chaos(allocator, seed, count, mode != null),
        .proptest => properties.run(allocator, seed, count, mode orelse "core"),
    };
}

fn simulate(allocator: std.mem.Allocator, seed: u64, count: u32) !void {
    if (count < 1 or count > sim.max_cases) return error.InvalidCaseCount;
    const lab = try allocator.create(sim.Lab);
    defer allocator.destroy(lab);
    const report = lab.run(seed, count) catch |err| {
        std.debug.print("Replay failing case with simulate {d} 1 ({s})\n", .{
            lab.current, @tagName(lab.fault),
        });
        return err;
    };
    const changes = try model.run(seed, 4096);
    assert(report.cases == count);
    assert(report.restarts >= report.cases);
    try print(
        "Seed {d} cases {d} blocks {d} injected failures {d} restarts {d}\n" ++
            "Checked {d} frames in {d} fragments. Transcript {s}\n" ++
            "Index model published {d} rejected {d} reversed {d}. Digest {s}\n",
        .{
            seed,
            count,
            report.blocks,
            report.rejected,
            report.restarts,
            report.frames,
            report.fragments,
            &c.display(report.digest),
            changes.published,
            changes.rejected,
            changes.reversed,
            &c.display(changes.digest),
        },
    );
}

fn powercut(seed: u64, count: u32) !void {
    const stats = try cuts.run(seed, count);
    assert(stats.steps == count);
    assert(stats.final_height <= 6);
    try print(
        "Seed {d} steps {d} faults {d} restarts {d} rollbacks {d} short I/O steps {d}\n" ++
            "Reordered crashes {d}, dropped writes {d}, recovered tails {d}. Digest {s}\n",
        .{
            seed,
            stats.steps,
            stats.faults_injected,
            stats.restarts,
            stats.rollbacks,
            stats.short_io_steps,
            stats.reordered_crashes,
            stats.drop_crashes,
            stats.recovered_tail_events,
            &c.display(stats.digest),
        },
    );
}

fn chaos(allocator: std.mem.Allocator, seed: u64, count: u32, strict: bool) !void {
    var lab = try models.quic.Lab.init(allocator);
    defer lab.deinit();
    lab.strict = strict;
    const s = lab.run(seed, count) catch |err| {
        if (lab.last_failure) |f| {
            std.debug.print(
                "Failure at seed {d}, profile {s}, after {d} us, height {d}/{d}\n",
                .{ f.case_seed, @tagName(f.profile), f.now_us, f.follower_height, f.target_height },
            );
            std.debug.print(
                "Client and server phases {s}/{s}, sent {d}/{d}, probes {d}/{d}, PTO {d}/{d} us\n",
                .{
                    @tagName(f.client_link_phase),
                    @tagName(f.server_link_phase),
                    f.client_stats.sent,
                    f.server_stats.sent,
                    f.client_stats.probes,
                    f.server_stats.probes,
                    f.client_pto,
                    f.server_pto,
                },
            );
        }
        return err;
    };
    assert(s.cases == count);
    assert(s.seed == seed);
    try print(
        "QUIC seed {d} cases {d} handshakes {d} blocks {d} restarts {d}\n" ++
            "Cases retried {d}, reconnects {d}, previously committed blocks {d}\n" ++
            "Packets {d} dropped {d} duplicated {d} corrupt {d} reordered {d} old {d}\n" ++
            "Digest {x}\n",
        .{
            seed,
            count,
            s.handshakes,
            s.blocks,
            s.restarts,
            s.retried_cases,
            s.reconnects,
            s.resumed_blocks,
            s.packets,
            s.dropped,
            s.duplicated,
            s.corrupted,
            s.reordered,
            s.old_injected,
            s.digest,
        },
    );
}

fn swarm(allocator: std.mem.Allocator, seed: u64, count: u32) !void {
    var lab = try models.quic.Swarm.init(allocator);
    defer lab.deinit();
    const s = lab.run(seed, count) catch |err| {
        if (lab.last_failure) |f| {
            std.debug.print("Replay with swarm {d} 1\n", .{f.case_seed});
            std.debug.print("{s} at {d} us, peer heights {any}, target {d}, reconnects {any}\n", .{
                @tagName(f.profile), f.now_us, f.peer_heights, f.target_height, f.peer_reconnects,
            });
        }
        return err;
    };
    assert(s.seed == seed);
    assert(s.cases == count);
    try print("Swarm seed {d} cases {d} peers {d} blocks {d} restarts {d}\n", .{
        s.seed, s.cases, s.peers_synced, s.blocks, s.restarts,
    });
    try print("Reconnects {d} resumed blocks {d} faulty peers {d} expired {d}\n", .{
        s.reconnects, s.resumed_blocks, s.faulty_isolated, s.stalled_expired,
    });
    try print("Hub clean closes {d} late closes {d} expired slots {d}\n", .{
        s.hub_clean_closes, s.late_closes, s.hub_expired,
    });
    try print("Packets {d} dropped {d} duplicates {d} corrupt {d} reordered {d}\nDigest {x}\n", .{
        s.packets, s.dropped, s.duplicated, s.corrupted, s.reordered, s.digest,
    });
}

fn propagate(allocator: std.mem.Allocator, seed: u64, count: u32) !void {
    const lab = models.propagation;
    if (count == 0 or count > lab.max_cases) return error.InvalidCaseCount;
    const runner = try lab.Runner.create(allocator);
    defer runner.destroy(allocator);
    const s = runner.run_cases(seed, count) catch |err| {
        if (runner.failing_seed()) |failed| {
            std.debug.print("Replay with propagate {d} 1\n", .{failed});
        }
        return err;
    };
    const r = &s.receipts;
    const net = &s.network;
    assert(s.seed == seed and s.cases == count);
    assert(s.blocks >= @as(u64, count) * lab.blocks_per_case);
    assert(s.accepted == s.blocks and s.accepted == r.bp_accepted + r.sync_accepted);
    try print("Propagation seed {d} cases {d} expected {d} accepted {d}\n", .{
        s.seed, s.cases, s.blocks, s.accepted,
    });
    try print("BPv1 accepted {d} recovered {d} fallbacks {d} part requests {d} parts {d}\n", .{
        r.bp_accepted, r.bp_recovered, r.bp_fallbacks, r.bp_requests_sent, r.bp_parts_received,
    });
    try print("Sync accepted {d} superseded {d} relayed {d} signed peers {d}\n", .{
        r.sync_accepted, r.sync_drained, r.txs_relayed, r.discovery_peers_learned,
    });
    try print("Sent {d} dropped {d} reordered {d} duplicated {d} probes {d}\nDigest {x}\n", .{
        net.packets_sent, net.packets_lost, net.packets_reordered, net.packets_duplicated,
        net.probes_sent,  s.digest,
    });
}
