//! Differential oracle for NU9 v7 Ironwood delivery decoding, digests, and ZIP 317 Rev 4 fees.
//!
//! Reads raw transaction file paths (either one CLI argument or newline-delimited stdin paths)
//! and prints one TSV line per case:
//!   decode_ok \t bundle_variant \t delivery_len \t delivery_digest \t txid \t
//!   zip317_rev4_logical_actions \t conventional_fee \t reason
const std = @import("std");
const assert = std.debug.assert;
const ziggura = @import("ziggura");
const c = ziggura.common.codec;
const v7 = ziggura.chain.v7;
const v7_bridge = ziggura.state.v7_bridge;
const v7_admission = ziggura.mempool.v7_admission;

const max_cases: u32 = 200_000;
const max_stdin_bytes: usize = 32 * 1024 * 1024;
const max_file_bytes: usize = c.max_block + 4096;
const max_line_bytes: usize = 512;

comptime {
    assert(v7.tx_version == 7);
    assert(v7.max_delivery_len == 2048);
    assert(max_file_bytes > c.max_block);
}

const Outcome = struct {
    decode_ok: bool = false,
    has_ironwood: bool = false,
    bundle_variant: u32 = 0,
    delivery_len: u32 = 0,
    has_delivery_digest: bool = false,
    delivery_digest: [64]u8 = @splat('-'),
    txid: [64]u8 = @splat('-'),
    logical_actions: u32 = 0,
    conventional_fee: u64 = 0,
    reason: []const u8 = "ok",
};

fn evaluate_tx(raw: []const u8) Outcome {
    assert(raw.len <= max_file_bytes);
    const decoded = v7_bridge.V7Tx.decode(raw) catch |err| {
        return .{ .decode_ok = false, .reason = @errorName(err) };
    };
    const paid: u64 = if (decoded.is_coinbase())
        0
    else
        v7_admission.explicit_fee(&decoded) catch |err| {
            return .{ .decode_ok = false, .reason = @errorName(err) };
        };
    const report = v7_admission.assess_policy(&decoded, paid, .nu9, null) catch |err| {
        return .{ .decode_ok = false, .reason = @errorName(err) };
    };

    var out: Outcome = .{
        .decode_ok = true,
        .has_ironwood = decoded.view.ironwood.present,
        .txid = c.display(decoded.tx_ids.txid),
        .logical_actions = report.actions.logical,
        .conventional_fee = report.conventional_fee,
        .reason = "ok",
    };
    if (decoded.view.ironwood.delivery) |d| {
        assert(decoded.view.ironwood.present);
        out.bundle_variant = v7.BundleId.delivery.variant;
        out.delivery_len = d.len;
        out.has_delivery_digest = true;
        out.delivery_digest = std.fmt.bytesToHex(v7.ironwood_delivery_digest(d), .lower);
    } else if (decoded.view.ironwood.present) {
        out.bundle_variant = v7.BundleId.ironwood.variant;
        out.delivery_len = 0;
    }
    assert(out.decode_ok);
    return out;
}

fn read_case_file(path: []const u8, buf: []u8) ![]const u8 {
    assert(path.len > 0);
    assert(buf.len == max_file_bytes);
    const file = try std.fs.cwd().openFile(path, .{});
    defer file.close();
    const stat = try file.stat();
    if (stat.size > buf.len) return error.Limit;
    const len = try file.readAll(buf);
    assert(len <= buf.len);
    return buf[0..len];
}

fn write_outcome(stdout: std.fs.File, out: Outcome) !void {
    assert(out.reason.len > 0);
    var line_buf: [max_line_bytes]u8 = undefined;
    const line = if (!out.decode_ok)
        try std.fmt.bufPrint(&line_buf, "0\t-\t0\t-\t-\t0\t0\t{s}\n", .{out.reason})
    else blk: {
        var var_buf: [16]u8 = undefined;
        const var_str = if (out.has_ironwood)
            try std.fmt.bufPrint(&var_buf, "{d}", .{out.bundle_variant})
        else
            "-";
        const dig_str: []const u8 = if (out.has_delivery_digest) &out.delivery_digest else "-";
        break :blk try std.fmt.bufPrint(
            &line_buf,
            "1\t{s}\t{d}\t{s}\t{s}\t{d}\t{d}\t{s}\n",
            .{
                var_str,
                out.delivery_len,
                dig_str,
                &out.txid,
                out.logical_actions,
                out.conventional_fee,
                out.reason,
            },
        );
    };
    assert(line.len > 0 and line[line.len - 1] == '\n');
    try stdout.writeAll(line);
}

fn process_path(stdout: std.fs.File, path: []const u8, buf: []u8) !void {
    assert(path.len > 0);
    assert(buf.len == max_file_bytes);
    const raw = read_case_file(path, buf) catch |err| {
        const outcome: Outcome = .{ .decode_ok = false, .reason = @errorName(err) };
        try write_outcome(stdout, outcome);
        return;
    };
    try write_outcome(stdout, evaluate_tx(raw));
}

pub fn main() !void {
    const allocator = std.heap.page_allocator;
    const raw_buf = try allocator.alloc(u8, max_file_bytes);
    defer allocator.free(raw_buf);
    const stdout = std.fs.File.stdout();

    var args = std.process.args();
    defer args.deinit();
    const skipped = args.skip();
    assert(skipped);
    if (args.next()) |single_path| {
        assert(single_path.len > 0);
        try process_path(stdout, single_path, raw_buf);
        return;
    }

    const input = try std.fs.File.stdin().readToEndAlloc(allocator, max_stdin_bytes);
    defer allocator.free(input);
    var lines = std.mem.splitScalar(u8, input, '\n');
    var count: u32 = 0;
    for (0..max_cases) |_| {
        const line = lines.next() orelse break;
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0) continue;
        try process_path(stdout, trimmed, raw_buf);
        count += 1;
    }
    assert(count <= max_cases);
}
