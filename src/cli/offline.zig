//! Inspect one block or validate an offline recording without opening a journal.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const rules = @import("../chain/root.zig").rules;
const block = @import("../consensus/root.zig").block;
const headers = @import("../consensus/root.zig").headers;
const reference = @import("../audit/root.zig").reference;
const batch = @import("../state/root.zig").verify_batch;
const audit = @import("../audit/root.zig").replay;
const print = @import("io.zig").print;
const read_into = @import("io.zig").read_into;

pub const Operation = enum { replay, audit, inspect };

pub fn run(
    allocator: std.mem.Allocator,
    op: Operation,
    args: *std.process.ArgIterator,
    workers: ?*batch.Pool,
) !void {
    assert(op == .audit or workers == null);
    if (op == .inspect) {
        const net = args.next() orelse return error.MissingNetwork;
        const network = std.meta.stringToEnum(rules.Network, net) orelse return error.Network;
        const value = args.next() orelse return error.MissingHeight;
        const height = try std.fmt.parseUnsigned(u32, value, 10);
        const path = args.next() orelse return error.MissingPath;
        if (args.next() != null) return error.InvalidArguments;
        return inspect(allocator, network, height, path);
    }
    const path = args.next() orelse "fixtures/nu7.zref";
    if (args.next() != null) return error.InvalidArguments;
    if (op == .audit) return differential(allocator, path, workers);
    assert(op == .replay);
    return replay(allocator, path);
}

fn replay(allocator: std.mem.Allocator, path: []const u8) !void {
    const buffer = try allocator.alloc(u8, reference.file_size);
    defer allocator.free(buffer);
    const recording = try read_into(path, buffer);
    const stats = try reference.run(recording);
    assert(stats.blocks == reference.count);
    assert(stats.transactions >= stats.blocks);
    try print(
        "Checked {d} blocks and {d} transactions, heights {d} to {d}.\n" ++
            "Equihash, proof of work, txid trees and authorization roots matched.\n" ++
            "Contextual header checks {d}. History matches {d} using recorded note roots.\n" ++
            "Structural replay only. Shielded proofs and spends are outside this check.\n" ++
            "Last block {s}\n",
        .{
            stats.blocks,             stats.transactions,    reference.first,       reference.last,
            stats.contextual_headers, stats.history_matches, &c.display(stats.tip),
        },
    );
}

fn inspect(
    allocator: std.mem.Allocator,
    network: rules.Network,
    height: u32,
    path: []const u8,
) !void {
    const buffer = try allocator.alloc(u8, c.max_block);
    defer allocator.free(buffer);
    const bytes = try read_into(path, buffer);
    const parsed = try block.Parsed.parse(bytes, network);
    const report = try block.inspect(bytes, .{ .height = height, .network = network });
    _ = try headers.check_pow(network, &parsed.header);
    assert(parsed.count > 0);
    assert(report.inputs > 0);
    try print(
        "{s} height {d}    {s}\n" ++
            "{d} transactions, {d} transparent inputs, {d} transparent outputs.\n" ++
            "Structure checked. No contextual authorization or publication.\n",
        .{
            @tagName(network), height,        &c.display(parsed.header.hash),
            parsed.count,      report.inputs, report.outputs,
        },
    );
}

fn differential(allocator: std.mem.Allocator, path: []const u8, workers: ?*batch.Pool) !void {
    const memory = try allocator.create(audit.Memory);
    defer allocator.destroy(memory);
    const buffer = try allocator.alloc(u8, reference.file_size);
    defer allocator.free(buffer);
    const bytes = try read_into(path, buffer);
    const stats = audit.run_with_workers(bytes, memory, workers) catch |err| {
        std.debug.print("Stopped at height {d} before publication.\n", .{memory.height});
        return err;
    };
    assert(stats.blocks == 286);
    assert(stats.transactions >= stats.blocks);
    try print(
        "Matched {d} blocks, {d} transactions, {d} transparent spends, {d} zatoshis in fees.\n" ++
            "Checked {d} Groth16 proofs, {d} Halo 2 proofs and {d} shielded signatures.\n" ++
            "Mempool admitted and confirmed {d}, fee policy declined {d}.\n" ++
            "Rejected {d} modified authorizations at the expected checks.\n" ++
            "Staged {d} nullifiers. Matched every final note root and pool balance.\n" ++
            "Assumes the supplied coins, anchors, balances and note frontiers.\n" ++
            "Nullifiers before the recording are outside this check.\n" ++
            "Last block {s}\n",
        .{
            stats.blocks,
            stats.transactions,
            stats.inputs,
            stats.fees,
            stats.proofs,
            stats.bundles,
            stats.signatures,
            stats.admitted,
            stats.policy_rejected,
            stats.rejected,
            stats.nullifiers,
            &c.display(stats.tip),
        },
    );
}
