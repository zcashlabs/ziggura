//! Own the journal lock, mapped storage and fresh session identity.
const std = @import("std");
const assert = std.debug.assert;
const rules = @import("../chain/root.zig").rules;
const node = @import("../node/root.zig").host;
const batch = @import("../state/root.zig").verify_batch;
const journal = @import("../storage/root.zig").journal;
const transport = @import("../daemon/root.zig").tcp;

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

    pub fn close(self: *OpenFiles) void {
        assert(self.dir.fd != self.file.handle);
        assert(self.storage.mapping.len != 0);
        self.storage.close();
        self.file.close();
        self.dir.close();
    }
};

pub fn attach(
    host: *node.Production,
    path: []const u8,
    create: bool,
    network: rules.Network,
    modern: bool,
    workers: ?*batch.Pool,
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
    try host.open_with_workers(
        storage.memory,
        journal.FileStore.init(file),
        network,
        id,
        try transport.seconds(),
        modern,
        storage.mapping,
        workers,
    );
    assert(!host.stopped);
    assert(host.network == network and host.modern == modern);
    return .{ .dir = dir, .file = file, .storage = storage };
}
