//! Daemon identity on disk. Only this I/O boundary reads the long-lived seed.
//! Keep the journal and identity in a private directory. The checksum detects
//! accidental damage. A local user who can replace files can replace a key.
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const p = std.posix;
const journal = @import("../storage/root.zig").journal;
const c = @import("../common/root.zig").codec;
const Dir = std.fs.Dir;
const File = std.fs.File;
const magic = "ZKseed01";
const Seed = [32]u8;
const Record = [92]u8;
const no_replace: u32 = 1; // Linux renameat2, RENAME_NOREPLACE.
const testing = std.testing;

pub const Binding = struct {
    network: journal.Network,
    journal_id: journal.JournalId,

    fn name(self: Binding, dst: *[64]u8) ![:0]const u8 {
        const path = try std.fmt.bufPrintZ(dst, ".ziggura-node-{x}.key", .{&self.journal_id});
        assert(self.journal_id.len == 16);
        assert(path.len == 50);
        return path;
    }

    fn header(self: Binding, out: *[28]u8) void {
        assert(magic.len == 8);
        @memcpy(out[0..8], magic);
        std.mem.writeInt(u32, out[8..12], @intFromEnum(self.network), .little);
        @memcpy(out[12..28], &self.journal_id);
        assert(std.mem.eql(u8, &self.journal_id, out[12..28]));
    }
};

fn seal(record: *const Record) [32]u8 {
    assert(record.len == 28 + 32 + 32);
    assert(magic.len == 8);
    return c.digest("ZakuraNodeSeed01", .{record[0..60]});
}

fn check_file(file: File) !void {
    const info = try p.fstat(file.handle);
    if (!p.S.ISREG(info.mode)) return error.InvalidKeyFile;
    if (info.uid != p.geteuid() or info.nlink != 1) return error.KeyOwnership;
    if (info.mode & 0o7777 != 0o600) return error.KeyPermissions;
    if (info.size != @sizeOf(Record)) return error.KeyLength;
    assert(info.nlink == 1);
    assert(info.mode & 0o077 == 0);
}

fn read_existing(dir: Dir, path: [:0]const u8, binding: Binding, seed: *Seed) !void {
    const fd = try p.openat(dir.fd, path, .{
        .ACCMODE = .RDONLY,
        .NONBLOCK = true,
        .CLOEXEC = true,
        .NOFOLLOW = true,
    }, 0);
    const file = File{ .handle = fd };
    defer file.close();
    try check_file(file);
    var raw: Record = undefined;
    defer std.crypto.secureZero(u8, &raw);
    if (try file.readAll(&raw) != raw.len) return error.KeyLength;
    var want: [28]u8 = undefined;
    binding.header(&want);
    if (!std.mem.eql(u8, &want, raw[0..28])) return error.KeyBinding;
    if (!std.crypto.timing_safe.eql([32]u8, raw[60..92].*, seal(&raw))) return error.KeyChecksum;
    assert(raw.len == 92);
    @memcpy(seed, raw[28..60]);
    assert(seed.len == 32);
}

fn install(dir: Dir, path: [:0]const u8, binding: Binding, random: std.Random) !void {
    var raw: Record = undefined;
    defer std.crypto.secureZero(u8, &raw);
    binding.header(raw[0..28]);
    assert(std.mem.eql(u8, magic, raw[0..magic.len]));
    random.bytes(raw[28..60]);
    raw[60..92].* = seal(&raw);
    var nonce: [16]u8 = undefined;
    random.bytes(&nonce);
    var buf: [64]u8 = undefined;
    const temp = try std.fmt.bufPrintZ(&buf, ".ziggura-key-{x}.tmp", .{&nonce});
    assert(!std.mem.eql(u8, temp, path));
    const file = try dir.createFile(temp, .{ .exclusive = true, .mode = 0o600 });
    defer file.close();
    errdefer dir.deleteFile(temp) catch {};
    try file.writeAll(&raw);
    try check_file(file);
    try file.sync();
    try publish(dir, temp, path);
    try p.fsync(dir.fd);
}

/// Give the complete record its final name. Never replace a key. Linux uses one atomic rename.
/// Other hosts link, then unlink: only the final name appears atomically. If the unlink fails, or
/// the host stops before it is durable, two links stay. check_file then rejects the key until an
/// operator removes the temporary file.
fn publish(dir: Dir, temp: [:0]const u8, path: [:0]const u8) !void {
    assert(temp.len > 0);
    assert(!std.mem.eql(u8, temp, path));
    if (builtin.os.tag != .linux) {
        p.linkatZ(dir.fd, temp, dir.fd, path, 0) catch |err| switch (err) {
            error.PathAlreadyExists => return error.KeyAlreadyExists,
            else => return err,
        };
        return dir.deleteFileZ(temp);
    }
    const rc = std.os.linux.renameat2(dir.fd, temp.ptr, dir.fd, path.ptr, no_replace);
    switch (p.errno(rc)) {
        .SUCCESS => {},
        .EXIST => return error.KeyAlreadyExists,
        else => |err| return p.unexpectedErrno(err),
    }
    assert(rc == 0);
}

/// Caller supplies a cryptographic RNG in production and wipes the output after use.
/// The journal writer lock is held for the whole call. Never regenerate a damaged key.
pub fn open(dir: Dir, binding: Binding, random: std.Random, seed: *Seed) !void {
    std.crypto.secureZero(u8, seed);
    var buf: [64]u8 = undefined;
    const path = try binding.name(&buf);
    assert(path.len < buf.len);
    read_existing(dir, path, binding, seed) catch |err| {
        if (err != error.FileNotFound) return err;
        try install(dir, path, binding, random);
        try read_existing(dir, path, binding, seed);
    };
    assert(seed.len == 32);
}

const example = Binding{ .network = .modern, .journal_id = @splat(1) };

test "identity survives reopen, differs by journal and cannot be overwritten" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var prng = std.Random.DefaultPrng.init(17);
    const rng = prng.random();
    var a: Seed = undefined;
    var b: Seed = undefined;
    try open(tmp.dir, example, rng, &a);
    var buf: [64]u8 = undefined;
    const path = try example.name(&buf);
    try testing.expectError(error.KeyAlreadyExists, install(tmp.dir, path, example, rng));
    var it = tmp.dir.iterate();
    try testing.expectEqualStrings(path, (try it.next()).?.name);
    try testing.expectEqual(null, try it.next()); // No temporary file or second link stays.
    try open(tmp.dir, example, rng, &b);
    try testing.expectEqual(a, b);
    var other = example;
    other.network = .regtest;
    try testing.expectError(error.KeyBinding, open(tmp.dir, other, rng, &b));
    try testing.expectEqual(@as(Seed, @splat(0)), b);
    other.journal_id[0] += 1;
    try open(tmp.dir, other, rng, &b);
    try testing.expect(!std.mem.eql(u8, &a, &b));
}

test "identity rejects a symlink, extra link, loose permissions, damage or truncation" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const dir = tmp.dir;
    var prng = std.Random.DefaultPrng.init(18);
    const rng = prng.random();
    var seed: Seed = undefined;
    var buf: [64]u8 = undefined;
    const path = try example.name(&buf);
    try dir.symLink("absent", path, .{});
    try testing.expectError(error.SymLinkLoop, open(dir, example, rng, &seed));
    try dir.deleteFile(path);
    try open(dir, example, rng, &seed);
    try p.linkat(dir.fd, path, dir.fd, "second", 0);
    try testing.expectError(error.KeyOwnership, open(dir, example, rng, &seed));
    try dir.deleteFile("second");
    const file = try dir.openFile(path, .{ .mode = .read_write });
    defer file.close();
    try file.chmod(0o640);
    try testing.expectError(error.KeyPermissions, open(dir, example, rng, &seed));
    try file.chmod(0o600);
    var byte: [1]u8 = undefined;
    try testing.expectEqual(1, try file.preadAll(&byte, 39));
    byte[0] ^= 0x80;
    try file.pwriteAll(&byte, 39);
    try testing.expectError(error.KeyChecksum, open(dir, example, rng, &seed));
    try file.setEndPos(34);
    try testing.expectError(error.KeyLength, open(dir, example, rng, &seed));
    try testing.expectEqual(@as(Seed, @splat(0)), seed);
    try testing.expectEqual(34, try file.getEndPos());
}
