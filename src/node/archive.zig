//! A block archive contains u32 little-endian lengths and original wire bodies.
//! The caller declares the first height. Repeated records must match the journal
//! byte for byte. An interrupted load can resume at the last committed group.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const ledger = @import("../state/root.zig").ledger;
const journal = @import("../storage/root.zig").journal;
const stream = @import("../storage/root.zig").chain_stream;
const Host = @import("host.zig").Production;
const File = std.fs.File;
const chunk_size = 64 * 1024;

pub const Result = struct {
    summary: stream.Report,
    first: u32,
    last: u32,
    reused: u32,
};

pub fn load(host: *Host, path: []const u8, first: u32, now: u64) !Result {
    assert(!host.stopped);
    assert(host.catalog.height == host.head.chain.height);
    return load_grouped(host, path, first, now, 1);
}

pub fn load_grouped(host: *Host, path: []const u8, first: u32, now: u64, limit: u32) !Result {
    if (limit == 0 or limit > journal.replacement_max) return error.InvalidGroupSize;
    if (first > host.catalog.height + 1) return error.ArchiveGap;
    const input = try std.fs.cwd().openFile(path, .{});
    defer input.close();
    const meta = try input.stat();
    if (meta.kind != .file) return error.NotRegularFile;
    if (meta.size == 0) return error.EmptyArchive;
    const available = host.catalog.entries.len - first;
    if (meta.size > @as(u64, available) * (c.max_block + stream.prefix_bytes)) {
        return error.ArchiveSize;
    }

    var buffer: [chunk_size]u8 = undefined;
    var source = Source{ .file = input, .left = meta.size, .height = first, .chunk = &buffer };
    source.reader.init(&host.memory.scratch);
    errdefer std.debug.print("archive stopped at height {d}, record offset {d}\n", .{
        source.current, source.start,
    });
    var reused: u32 = 0;
    for (first..host.catalog.height + 1) |height| {
        const raw = try source.read_record() orelse break;
        const published = try host.catalog.at(@intCast(height));
        if (!std.mem.eql(u8, raw, published)) return error.ArchiveConflict;
        reused += 1;
    }
    if (source.height > host.catalog.height) {
        for (0..available + 1) |_| {
            const count = try host.append_offline(&source, limit, now);
            if (count < limit) break;
        } else return error.ArchiveSize;
    }
    try source.reader.finish();
    if ((try input.stat()).size != meta.size) return error.ArchiveChanged;
    const report = source.reader.report();
    assert(report.records == source.height - first and report.bytes == meta.size);
    assert(source.height > first and source.left == 0);
    return .{ .summary = report, .first = first, .last = source.height - 1, .reused = reused };
}

// Pull at most one record from a read-ahead buffer. The decoder owns the block
// until the next call. Preexisting blocks never enter an uncommitted group.
const Source = struct {
    file: File,
    left: u64,
    height: u32,
    current: u32 = 0,
    start: u64 = 0,
    end: u64 = 0,
    chunk: *[chunk_size]u8,
    pos: usize = 0,
    used: usize = 0,
    reader: stream.Decoder = undefined,

    pub fn next(
        self: *Source,
        parent: *const ledger.State,
        scratch: *[c.max_block]u8,
    ) !?[]const u8 {
        assert(self.reader.scratch == scratch);
        assert(self.height == parent.chain.height + 1);
        return self.read_record();
    }

    fn read_record(self: *Source) !?[]const u8 {
        if (self.reader.body() != null) self.reader.release();
        self.current = self.height;
        self.start = self.end;
        // A short read can supply just one byte. Every non-EOF turn must advance.
        for (0..c.max_block + stream.prefix_bytes) |_| {
            if (self.pos == self.used) {
                if (self.left == 0) {
                    try self.reader.finish();
                    return null;
                }
                const n = try self.file.read(self.chunk[0..@min(self.left, chunk_size)]);
                if (n == 0) return error.Truncated;
                self.pos = 0;
                self.used = n;
                self.left -= n;
            }
            const n = try self.reader.feed(self.chunk[self.pos..self.used]);
            assert(n != 0 and n <= self.used - self.pos);
            self.pos += n;
            self.end += n;
            if (self.reader.body()) |raw| {
                assert(self.end - self.start == raw.len + stream.prefix_bytes);
                self.height += 1;
                return raw;
            }
        }
        unreachable;
    }
};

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
