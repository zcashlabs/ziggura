//! Replay 1,200 historical Mainnet blocks without a trusted opening state.
//! Replaces `tools/tests/node/early_history_test.py` with native Zig + independent oracle.
const std = @import("std");
const assert = std.debug.assert;
const print = std.debug.print;
const Sha256 = std.crypto.hash.sha2.Sha256;
const h = @import("harness.zig");
const cp = @import("count_prefix");

pub const target_height: u32 = 1200;
pub const expected_state = "17d01ea123d6bf885a8bba881a318e47057d673c86551f149501ad303609da10";
pub const expected_input_hash = "0b17d624386922cbb58c8375e46229c70c4a89efbec37e07016243ec50dae210";

fn sha256_hex(data: []const u8, out: *[64]u8) []const u8 {
    var digest: [32]u8 = undefined;
    Sha256.hash(data, &digest, .{});
    const hex = "0123456789abcdef";
    for (digest, 0..) |b, i| {
        out[i * 2] = hex[b >> 4];
        out[i * 2 + 1] = hex[b & 0x0f];
    }
    return out;
}

fn run_history(
    alloc: std.mem.Allocator,
    binary: []const u8,
    workers: ?u32,
    height: u32,
    tip: []const u8,
    paths: []const []const u8,
    expect_err: ?[]const u8,
) ![]u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(alloc);
    var wbuf: [16]u8 = undefined;
    var hbuf: [16]u8 = undefined;
    try argv.append(alloc, binary);
    if (workers) |w| {
        try argv.append(alloc, "--workers");
        try argv.append(alloc, std.fmt.bufPrint(&wbuf, "{d}", .{w}) catch unreachable);
    }
    try argv.appendSlice(alloc, &.{
        "history",
        std.fmt.bufPrint(&hbuf, "{d}", .{height}) catch unreachable,
        tip,
    });
    try argv.appendSlice(alloc, paths);

    const res = try h.run_capture(alloc, argv.items);
    errdefer res.deinit(alloc);
    if (expect_err) |err_name| {
        if (res.code != 1 or res.stdout.len != 0) return error.ExpectedRejection;
        const suffix = try std.fmt.allocPrint(alloc, "ziggura: {s}\n", .{err_name});
        defer alloc.free(suffix);
        if (!std.mem.endsWith(u8, res.stderr, suffix)) {
            print("FAIL expected stderr ending {s}, got {s}\n", .{ suffix, res.stderr });
            return error.WrongErrorName;
        }
        alloc.free(res.stderr);
        return res.stdout;
    }
    if (res.code != 0) {
        print("FAIL history exited {d}: {s}\n", .{ res.code, res.stderr });
        return error.HistoryFailed;
    }
    const ver_needle = try std.fmt.allocPrint(alloc, "Verified {d}/{d},", .{ height, height });
    defer alloc.free(ver_needle);
    if (std.mem.indexOf(u8, res.stderr, ver_needle) == null) return error.MissingVerifiedLine;
    if (workers) |w| {
        const w_needle = try std.fmt.allocPrint(alloc, "with {d} verification workers.", .{w});
        defer alloc.free(w_needle);
        if (std.mem.indexOf(u8, res.stderr, w_needle) == null) return error.MissingWorkerLine;
    }
    alloc.free(res.stderr);
    return res.stdout;
}

fn check_state(alloc: std.mem.Allocator, output: []const u8, st: cp.Stats) !void {
    const tip = cp.anchors[2].hash_hex;
    const checks = [_][]u8{
        try std.fmt.allocPrint(alloc, "height {d} hash {s} ", .{ target_height, tip }),
        try std.fmt.allocPrint(alloc, "state {s}\n", .{expected_state}),
        try std.fmt.allocPrint(
            alloc,
            "Coins {d} PQ 0 total {d} zatoshis",
            .{ st.utxos, st.transparent },
        ),
        try std.fmt.allocPrint(alloc, "Notes Sprout {d} ", .{2 * st.joinsplits}),
        try std.fmt.allocPrint(alloc, "Nullifiers 0 Sprout {d} ", .{2 * st.joinsplits}),
        try std.fmt.allocPrint(alloc, "Checked {d} blocks,", .{target_height + 1}),
    };
    defer for (checks) |s| alloc.free(s);
    for (checks) |needle| {
        if (std.mem.indexOf(u8, output, needle) == null) {
            print("FAIL state check missing '{s}' in:\n{s}\n", .{ needle, output });
            return error.StateMismatch;
        }
    }
}

fn validate_streams(
    alloc: std.mem.Allocator,
    binary: []const u8,
    root: *const h.TempDir,
    workers: u32,
    raw: []const u8,
    st: cp.Stats,
) !void {
    const tip = cp.anchors[2].hash_hex;
    const one = try root.child(alloc, "stream");
    defer alloc.free(one);
    {
        const f = try std.fs.createFileAbsolute(one, .{ .truncate = true });
        defer f.close();
        try f.writeAll(raw);
    }

    const serial = try run_history(alloc, binary, 1, target_height, tip, &.{one}, null);
    defer alloc.free(serial);
    const seg_paths = [_][]const u8{
        cp.anchors[0].fixture,
        cp.anchors[1].fixture,
        cp.anchors[2].fixture,
    };
    const parallel = try run_history(alloc, binary, workers, target_height, tip, &seg_paths, null);
    defer alloc.free(parallel);
    if (!std.mem.eql(u8, serial, parallel)) return error.ParallelParityMismatch;

    const needles = [_][]u8{
        try std.fmt.allocPrint(alloc, "genesis through {d} ({s})", .{ target_height, tip }),
        try std.fmt.allocPrint(
            alloc,
            "{d} post-genesis transactions, {d} spent",
            .{ st.txs, st.spends },
        ),
        try std.fmt.allocPrint(alloc, "{d} created, {d} zatoshis", .{ st.outputs, st.fees }),
        try std.fmt.allocPrint(
            alloc,
            "{d} framed bytes, SHA-256 {s}",
            .{ raw.len, expected_input_hash },
        ),
        try std.fmt.allocPrint(
            alloc,
            "{d} transparent coins worth {d}",
            .{ st.utxos, st.transparent },
        ),
    };
    defer for (needles) |s| alloc.free(s);
    for (needles) |needle| {
        if (std.mem.indexOf(u8, serial, needle) == null) return error.HistoryOutputMismatch;
    }

    const first_len = 4 + std.mem.readInt(u32, raw[0..4], .little);
    const first = raw[0..first_len];
    var g_hex_buf: [64]u8 = undefined;
    const genesis_child = cp.hash_to_display_hex(
        cp.sha256d(first[4 .. 4 + cp.header_size]),
        &g_hex_buf,
    );
    {
        const f = try std.fs.createFileAbsolute(one, .{ .truncate = true });
        defer f.close();
        try f.writeAll(first);
    }
    const def_out = try run_history(alloc, binary, null, 1, genesis_child, &.{one}, null);
    defer alloc.free(def_out);
    const w1_out = try run_history(alloc, binary, 1, 1, genesis_child, &.{one}, null);
    defer alloc.free(w1_out);
    if (!std.mem.eql(u8, def_out, w1_out)) return error.DefaultWorkerMismatch;

    const zero_tip = "0" ** 64;
    alloc.free(try run_history(alloc, binary, workers, 1, zero_tip, &.{one}, "TipMismatch"));
    alloc.free(try run_history(alloc, binary, workers, 2, tip, &.{one}, "WrongHeight"));
    alloc.free(
        try run_history(alloc, binary, workers, 1, genesis_child, &.{ one, one }, "ExtraData"),
    );
    alloc.free(try run_history(alloc, binary, workers, 2, tip, &.{ one, one }, "WrongParent"));
    alloc.free(
        try run_history(alloc, binary, 0, 1, genesis_child, &.{one}, "InvalidWorkerCount"),
    );
    alloc.free(
        try run_history(alloc, binary, 33, 1, genesis_child, &.{one}, "InvalidWorkerCount"),
    );

    const bad_slices = [_]struct { slice: []const u8, err: []const u8 }{
        .{ .slice = first[0 .. first.len - 1], .err = "Truncated" },
        .{ .slice = first[0..2], .err = "Truncated" },
        .{ .slice = "", .err = "EmptyArchive" },
    };
    for (bad_slices) |item| {
        const f = try std.fs.createFileAbsolute(one, .{ .truncate = true });
        defer f.close();
        try f.writeAll(item.slice);
        alloc.free(try run_history(alloc, binary, workers, 1, genesis_child, &.{one}, item.err));
    }
    print(
        "PASS archive verification, serial parity and rejection paths {s}\n",
        .{expected_input_hash},
    );
}

pub fn run_suite(
    alloc: std.mem.Allocator,
    binary: []const u8,
    workers: u32,
    group: u32,
) !void {
    assert(workers >= 2 and workers <= 32);
    assert(group >= 1 and group <= 160);
    const raw = try cp.load_recording(alloc, target_height);
    defer alloc.free(raw);
    const st = try cp.audit_bytes(alloc, raw, target_height, null);
    var in_hex_buf: [64]u8 = undefined;
    const in_hex = sha256_hex(raw, &in_hex_buf);
    if (!std.mem.eql(u8, in_hex, expected_input_hash)) return error.InputHashMismatch;
    if (st.txs != 6257 or st.joinsplits != 1873) return error.OracleCountMismatch;

    var root = try h.TempDir.create(alloc, "zig-history");
    defer root.deinit(alloc);
    try validate_streams(alloc, binary, &root, workers, raw, st);

    const source = try root.child(alloc, "source");
    defer alloc.free(source);
    alloc.free(try h.run_node_workers(alloc, binary, 1, "init", "mainnet", source, &.{}));

    var gbuf: [16]u8 = undefined;
    const gstr = std.fmt.bufPrint(&gbuf, "{d}", .{group}) catch unreachable;
    for (cp.anchors, 0..) |anc, n| {
        var sbuf: [16]u8 = undefined;
        const start_s = std.fmt.bufPrint(&sbuf, "{d}", .{1 + n * 400}) catch unreachable;
        const receipts = try h.run_node_workers(
            alloc,
            binary,
            workers,
            "load",
            "mainnet",
            source,
            &.{ anc.fixture, start_s, gstr },
        );
        defer alloc.free(receipts);
        const h_needle = try std.fmt.allocPrint(
            alloc,
            "height {d} hash {s} ",
            .{ anc.height, anc.hash_hex },
        );
        defer alloc.free(h_needle);
        if (std.mem.indexOf(u8, receipts, h_needle) == null) return error.ReceiptMismatch;
        const fstat = try std.fs.cwd().statFile(anc.fixture);
        const r_needle = try std.fmt.allocPrint(
            alloc,
            "reused 0 records 400 bytes {d} ",
            .{fstat.size},
        );
        defer alloc.free(r_needle);
        if (std.mem.indexOf(u8, receipts, r_needle) == null) return error.ReceiptBytesMismatch;
        print("PASS Mainnet {d} {s}\n", .{ anc.height, anc.hash_hex });
    }

    const serial = try h.run_node_workers(alloc, binary, 1, "verify", "mainnet", source, &.{});
    defer alloc.free(serial);
    try check_state(alloc, serial, st);
    const conc = try h.run_node_workers(alloc, binary, workers, "verify", "mainnet", source, &.{});
    defer alloc.free(conc);
    if (!std.mem.eql(u8, serial, conc)) return error.VerifyParityMismatch;

    const exported = try root.child(alloc, "export");
    defer alloc.free(exported);
    const dump_out = try h.run_node_workers(
        alloc,
        binary,
        workers,
        "dump",
        "mainnet",
        source,
        &.{exported},
    );
    defer alloc.free(dump_out);
    if (std.mem.indexOf(u8, dump_out, expected_input_hash) == null) return error.DumpHashMismatch;
    const exp_bytes = try std.fs.cwd().readFileAlloc(alloc, exported, 64 * 1024 * 1024);
    defer alloc.free(exp_bytes);
    if (!std.mem.eql(u8, exp_bytes, raw)) return error.DumpBytesMismatch;
    print("PASS serial and parallel replay, invariant check and export {s}\n", .{expected_state});
}
