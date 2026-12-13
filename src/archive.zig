//! A block archive contains u32 little-endian lengths and original wire bodies.
//! The caller declares the first height. Repeated records must match the journal
//! byte for byte. Commit one block at a time so an interrupted load can resume.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const stream = @import("chain_stream.zig");
const Host = @import("node.zig").Production;
const File = std.fs.File;
const chunk_size = 64 * 1024;

pub const Result = struct {
    summary: stream.Report,
    first: u32,
    last: u32,
    reused: u32,
};

pub fn load(host: *Host, path: []const u8, first: u32, now: u64) !Result {
    if (first > host.catalog.height + 1) return error.ArchiveGap;
    const input = try std.fs.cwd().openFile(path, .{});
    defer input.close();
    const meta = try input.stat();
    if (meta.kind != .file) return error.NotRegularFile;
    if (meta.size == 0) return error.EmptyArchive;
    const available: u64 = host.catalog.entries.len - first;
    if (meta.size > available * (c.max_block + stream.prefix_bytes)) return error.ArchiveSize;

    var reader: stream.Decoder = undefined;
    reader.init(&host.memory.scratch);
    var chunk: [chunk_size]u8 = undefined;
    var left = meta.size;
    var height = first;
    var reused: u32 = 0;
    var offset: u64 = 0;
    errdefer std.debug.print("archive stopped at height {d}, record offset {d}\n", .{
        height, offset,
    });
    while (left != 0) {
        const n = try input.read(chunk[0..@min(left, chunk.len)]);
        if (n == 0) return error.Truncated;
        var pos: usize = 0;
        while (pos < n) {
            const used = try reader.feed(chunk[pos..n]);
            assert(used > 0 and used <= n - pos);
            pos += used;
            const raw = reader.body() orelse continue;
            if (height <= host.catalog.height) {
                const published = try host.catalog.at(height);
                if (!std.mem.eql(u8, raw, published)) return error.ArchiveConflict;
                reused += 1;
            } else {
                assert(height == host.catalog.height + 1);
                _ = try host.accept(raw, now);
            }
            offset += stream.prefix_bytes + raw.len;
            height += 1;
            reader.release();
        }
        assert(pos == n and left >= n);
        left -= n;
    }
    try reader.finish();
    if ((try input.stat()).size != meta.size) return error.ArchiveChanged;
    const report = reader.report();
    assert(report.records == height - first and report.bytes == meta.size);
    assert(offset == meta.size and height > first);
    return .{ .summary = report, .first = first, .last = height - 1, .reused = reused };
}

pub fn dump(host: *const Host, path: []const u8, first: u32) !Result {
    const last = host.catalog.height;
    if (first > last) return error.EmptyArchive;
    const base = std.fs.path.basename(path);
    var dir = try std.fs.cwd().openDir(std.fs.path.dirname(path) orelse ".", .{ .iterate = true });
    defer dir.close();
    const file = try dir.createFile(base, .{ .exclusive = true, .mode = 0o600 });
    defer file.close();
    var sum = stream.Accumulator.init();
    var height = first;
    while (height <= last) : (height += 1) {
        const raw = try host.catalog.at(height);
        assert(raw.len > 0 and raw.len <= c.max_block);
        const length = try sum.export_record(raw);
        try file.writeAll(&length);
        try file.writeAll(raw);
    }
    try file.sync();
    try std.posix.fsync(dir.fd);
    const report = sum.report();
    assert(report.records == last - first + 1);
    assert(report.bytes == report.body_bytes + report.records * 4);
    return .{ .summary = report, .first = first, .last = last, .reused = 0 };
}
