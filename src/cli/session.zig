//! Own the journal lock, mapped storage and fresh session identity.
const std = @import("std");
const assert = std.debug.assert;
const rules = @import("../chain/root.zig").rules;
const node = @import("../node/root.zig").host;
const batch = @import("../state/root.zig").verify_batch;
const journal = @import("../storage/root.zig").journal;
const transport = @import("../daemon/root.zig").tcp;

/// Worker pools draw a unique seed per thread before processing any blocks.
pub const entropy = std.crypto.random;

/// Monotonic time for CLI reports. Consensus time is supplied separately.
pub const Elapsed = struct {
    timer: std.time.Timer,

    pub fn start() !Elapsed {
        comptime assert(std.time.ns_per_s == 1_000_000_000);
        comptime assert(std.time.ns_per_ms == 1_000_000);
        return .{ .timer = try std.time.Timer.start() };
    }

    pub fn ms(self: *Elapsed) u64 {
        const elapsed = self.timer.read();
        const result = elapsed / std.time.ns_per_ms;
        assert(result <= elapsed);
        assert(result * std.time.ns_per_ms <= elapsed);
        return result;
    }
};

/// The producer checks chain context and updates the index on its own thread.
pub fn default_workers() u32 {
    const cpus = std.Thread.getCpuCount() catch return 1;
    const count = if (cpus > 2) cpus - 1 else @max(1, cpus);
    assert(count > 0);
    assert(count <= @max(1, cpus));
    return @intCast(@min(count, batch.max_workers));
}

pub fn start_workers(
    pool: *batch.Pool,
    allocator: std.mem.Allocator,
    count: u32,
) !?*batch.Pool {
    if (count == 1) return null;
    try pool.init_with_entropy(allocator, count, entropy);
    assert(pool.count == count);
    assert(!pool.active);
    return pool;
}

fn open_log(create: bool, dir: std.fs.Dir, base: []const u8) !std.fs.File {
    const file = if (create)
        try dir.createFile(base, .{
            .exclusive = true,
            .read = true,
            .lock = .exclusive,
            .lock_nonblocking = true,
            .mode = 0o600,
        })
    else
        try dir.openFile(base, .{
            .mode = .read_write,
            .lock = .exclusive,
            .lock_nonblocking = true,
        });
    errdefer file.close();
    const info = try file.stat();
    if (info.kind != .file) return error.NotRegularFile;
    if (!create and info.size == 0) return error.EmptyJournal;
    assert(info.kind == .file);
    assert(!create or info.size == 0);
    return file;
}

pub const OpenFiles = struct {
    dir: std.fs.Dir,
    file: std.fs.File,
    storage: @import("../node/root.zig").storage.Storage,
    host: *node.Production,

    pub fn close(self: *OpenFiles) void {
        assert(self.dir.fd != self.file.handle);
        assert(self.storage.mapping.len != 0);
        if (!self.host.stopped) self.host.save_checkpoint() catch {};
        self.storage.close();
        self.file.close();
        self.dir.close();
    }
};

pub const Options = struct {
    fast_sync: bool = false,
    checkpoint: bool = true,
};

pub fn attach(
    host: *node.Production,
    path: []const u8,
    create: bool,
    network: rules.Network,
    modern: bool,
    workers: ?*batch.Pool,
) !OpenFiles {
    assert(path.len > 0);
    const result = try attach_configured(host, path, create, network, modern, workers, .{});
    assert(!host.fast_sync);
    return result;
}

pub fn attach_configured(
    host: *node.Production,
    path: []const u8,
    create: bool,
    network: rules.Network,
    modern: bool,
    workers: ?*batch.Pool,
    opts: Options,
) !OpenFiles {
    var dir = try std.fs.cwd().openDir(std.fs.path.dirname(path) orelse ".", .{ .iterate = true });
    errdefer dir.close();
    const base = std.fs.path.basename(path);
    const file = try open_log(create, dir, base);
    errdefer file.close();
    const storage = try @import("../node/root.zig").storage.Storage.open(file);
    errdefer storage.close();
    var id: journal.JournalId = undefined;
    std.crypto.random.bytes(&id);
    try host.open_with_checkpoint(
        storage.memory,
        journal.FileStore.init(file),
        network,
        id,
        try transport.seconds(),
        modern,
        storage.mapping,
        workers,
        opts.fast_sync,
        if (opts.checkpoint) dir else null,
    );
    assert(!host.stopped);
    assert(host.network == network and host.modern == modern);
    return .{ .dir = dir, .file = file, .storage = storage, .host = host };
}
