//! Fixed-offset storage backends for the crash-consistent block journal.
//!
//! Provides `FileStore` over `std.fs.File` and `FaultStore`, a bounded caller-backed
//! in-memory disk model with sector-reordered crash durability, torn writes, ENOSPC,
//! partial reads/writes, and targeted corruption hooks. Core paths perform zero heap
//! allocation and use explicit fixed-size integer types.

const std = @import("std");
const assert = std.debug.assert;

pub const sector_bytes: u32 = 512;

pub const StoreError = error{
    IoError,
    NoSpace,
    InvalidOffset,
};

comptime {
    assert(sector_bytes == 512);
    assert(std.math.isPowerOfTwo(sector_bytes));
}

/// Fixed-offset storage backed by an open `std.fs.File` handle.
pub const FileStore = struct {
    file: std.fs.File,

    pub fn init(file: std.fs.File) FileStore {
        const result: FileStore = .{ .file = file };
        assert(result.file.handle == file.handle);
        assert(@sizeOf(FileStore) == @sizeOf(std.fs.File));
        return result;
    }

    pub fn read_at(self: *const FileStore, offset: u64, buffer: []u8) StoreError!u32 {
        assert(buffer.len <= std.math.maxInt(u32));
        if (buffer.len == 0) return 0;
        const count = self.file.pread(buffer, offset) catch return error.IoError;
        assert(count <= buffer.len);
        return @intCast(count);
    }

    pub fn write_at(self: *const FileStore, offset: u64, data: []const u8) StoreError!u32 {
        assert(data.len <= std.math.maxInt(u32));
        if (data.len == 0) return 0;
        const count = self.file.pwrite(data, offset) catch |err| {
            return map_file_write_error(err);
        };
        if (count == 0) return error.IoError;
        assert(count <= data.len);
        return @intCast(count);
    }

    pub fn size(self: *const FileStore) StoreError!u64 {
        comptime assert(@sizeOf(FileStore) == @sizeOf(std.fs.File));
        const end = self.file.getEndPos() catch return error.IoError;
        assert(end <= std.math.maxInt(i64));
        return end;
    }

    pub fn truncate(self: *const FileStore, new_size: u64) StoreError!void {
        comptime assert(@sizeOf(FileStore) == @sizeOf(std.fs.File));
        assert(new_size <= std.math.maxInt(i64));
        self.file.setEndPos(new_size) catch |err| switch (err) {
            error.FileTooBig => return error.NoSpace,
            else => return error.IoError,
        };
    }

    pub fn sync(self: *const FileStore) StoreError!void {
        comptime assert(@sizeOf(FileStore) == @sizeOf(std.fs.File));
        comptime assert(sector_bytes == 512);
        self.file.sync() catch |err| switch (err) {
            error.NoSpaceLeft, error.DiskQuota => return error.NoSpace,
            else => return error.IoError,
        };
    }

    fn map_file_write_error(err: std.fs.File.PWriteError) StoreError {
        comptime assert(@sizeOf(StoreError) > 0);
        const mapped: StoreError = switch (err) {
            error.NoSpaceLeft, error.DiskQuota, error.FileTooBig => error.NoSpace,
            else => error.IoError,
        };
        assert(mapped == error.NoSpace or mapped == error.IoError);
        return mapped;
    }
};

/// Bounded in-memory storage model separating volatile page cache (`staged`) from
/// persistent media (`durable`) to deterministically test torn writes, reordered sector
/// durability, ENOSPC, sync faults, and partial reads/writes.
pub const FaultStore = struct {
    staged: []u8,
    durable: []u8,
    staged_size: u64 = 0,
    durable_size: u64 = 0,

    // Configurable deterministic fault controls.
    space_limit_bytes: u64,
    partial_on_enospc: bool = true,
    partial_read_max: u32 = 0,
    partial_write_max: u32 = 0,
    fail_write_after_bytes: ?u64 = null,
    write_fault_error: StoreError = error.IoError,
    fail_sync_countdown: ?u32 = null,
    sync_fault_error: StoreError = error.IoError,
    fail_read_countdown: ?u32 = null,
    fail_truncate_next: bool = false,

    // Operation counters for test assertions.
    read_calls: u64 = 0,
    write_calls: u64 = 0,
    sync_calls: u64 = 0,
    truncate_calls: u64 = 0,
    bytes_written_total: u64 = 0,

    pub fn init(staged: []u8, durable: []u8) FaultStore {
        assert(staged.len == durable.len);
        assert(staged.len >= 2 * sector_bytes);
        assert(staged.len % sector_bytes == 0);
        assert(staged.ptr != durable.ptr);
        @memset(staged, 0);
        @memset(durable, 0);
        return .{
            .staged = staged,
            .durable = durable,
            .space_limit_bytes = staged.len,
        };
    }

    pub fn clear_faults(self: *FaultStore) void {
        assert(self.staged.len == self.durable.len);
        assert(self.staged_size <= self.staged.len);
        self.space_limit_bytes = self.staged.len;
        self.partial_on_enospc = true;
        self.partial_read_max = 0;
        self.partial_write_max = 0;
        self.fail_write_after_bytes = null;
        self.write_fault_error = error.IoError;
        self.fail_sync_countdown = null;
        self.sync_fault_error = error.IoError;
        self.fail_read_countdown = null;
        self.fail_truncate_next = false;
    }

    pub fn read_at(self: *FaultStore, offset: u64, buffer: []u8) StoreError!u32 {
        assert(self.staged.len == self.durable.len);
        assert(self.staged_size <= self.staged.len);
        assert(buffer.len <= std.math.maxInt(u32));
        self.read_calls += 1;
        if (self.consume_countdown(&self.fail_read_countdown)) return error.IoError;
        if (buffer.len == 0 or offset >= self.staged_size) return 0;

        const avail: u64 = self.staged_size - offset;
        var count: u32 = @intCast(@min(avail, @as(u64, @intCast(buffer.len))));
        if (self.partial_read_max > 0 and count > self.partial_read_max) {
            count = self.partial_read_max;
        }
        const start: usize = @intCast(offset);
        @memcpy(buffer[0..count], self.staged[start .. start + count]);
        assert(count > 0);
        assert(count <= buffer.len);
        return count;
    }

    pub fn write_at(self: *FaultStore, offset: u64, data: []const u8) StoreError!u32 {
        assert(self.staged.len == self.durable.len);
        assert(self.staged_size <= self.staged.len);
        assert(data.len <= std.math.maxInt(u32));
        self.write_calls += 1;
        if (data.len == 0) return 0;

        const limit = @min(self.space_limit_bytes, @as(u64, self.staged.len));
        if (offset > limit) return error.NoSpace;
        const space_left: u64 = limit - offset;
        if (space_left == 0) return error.NoSpace;
        if (!self.partial_on_enospc and @as(u64, data.len) > space_left) return error.NoSpace;

        var to_write: u32 = @intCast(@min(@as(u64, data.len), space_left));
        if (self.partial_write_max > 0 and to_write > self.partial_write_max) {
            to_write = self.partial_write_max;
        }
        return self.commit_staged_write(offset, data, to_write);
    }

    fn commit_staged_write(
        self: *FaultStore,
        offset: u64,
        data: []const u8,
        capped_len: u32,
    ) StoreError!u32 {
        assert(capped_len > 0);
        assert(capped_len <= data.len);
        var to_write: u32 = capped_len;
        var fail_after_write = false;
        if (self.fail_write_after_bytes) |budget| {
            if (budget == 0) return self.write_fault_error;
            if (@as(u64, to_write) >= budget) {
                to_write = @intCast(budget);
                self.fail_write_after_bytes = 0;
                fail_after_write = true;
            } else {
                self.fail_write_after_bytes = budget - to_write;
            }
        }
        self.apply_staged_bytes(offset, data[0..to_write]);
        if (fail_after_write) return self.write_fault_error;
        return to_write;
    }

    fn apply_staged_bytes(self: *FaultStore, offset: u64, bytes: []const u8) void {
        const end = offset + bytes.len;
        assert(end <= self.staged.len);
        if (offset > self.staged_size) {
            const gap_start: usize = @intCast(self.staged_size);
            const gap_end: usize = @intCast(offset);
            @memset(self.staged[gap_start..gap_end], 0);
        }
        const start: usize = @intCast(offset);
        @memcpy(self.staged[start .. start + bytes.len], bytes);
        if (end > self.staged_size) self.staged_size = end;
        self.bytes_written_total += bytes.len;
        assert(self.staged_size >= end);
    }

    pub fn size(self: *const FaultStore) StoreError!u64 {
        assert(self.staged.len == self.durable.len);
        assert(self.staged_size <= self.staged.len);
        return self.staged_size;
    }

    pub fn truncate(self: *FaultStore, new_size: u64) StoreError!void {
        assert(self.staged.len == self.durable.len);
        assert(self.staged_size <= self.staged.len);
        self.truncate_calls += 1;
        if (self.fail_truncate_next) {
            self.fail_truncate_next = false;
            return error.IoError;
        }
        const limit = @min(self.space_limit_bytes, @as(u64, self.staged.len));
        if (new_size > limit) return error.NoSpace;
        if (new_size < self.staged_size) {
            const from: usize = @intCast(new_size);
            const until: usize = @intCast(self.staged_size);
            @memset(self.staged[from..until], 0);
        } else if (new_size > self.staged_size) {
            const from: usize = @intCast(self.staged_size);
            const until: usize = @intCast(new_size);
            @memset(self.staged[from..until], 0);
        }
        self.staged_size = new_size;
        assert(self.staged_size == new_size);
    }

    pub fn sync(self: *FaultStore) StoreError!void {
        assert(self.staged.len == self.durable.len);
        assert(self.staged_size <= self.staged.len);
        self.sync_calls += 1;
        if (self.consume_countdown(&self.fail_sync_countdown)) return self.sync_fault_error;
        const copy_len: usize = @intCast(@max(self.staged_size, self.durable_size));
        @memcpy(self.durable[0..copy_len], self.staged[0..copy_len]);
        self.durable_size = self.staged_size;
        assert(self.durable_size == self.staged_size);
    }

    /// Simulates an abrupt power loss that drops all unflushed staged changes.
    pub fn crash_drop_unflushed(self: *FaultStore) void {
        assert(self.staged.len == self.durable.len);
        assert(self.durable_size <= self.durable.len);
        const clear_len: usize = @intCast(@max(self.staged_size, self.durable_size));
        @memcpy(self.staged[0..clear_len], self.durable[0..clear_len]);
        self.staged_size = self.durable_size;
        assert(self.staged_size == self.durable_size);
    }

    /// Simulates power loss with arbitrary out-of-order sector durability and intra-sector
    /// tearing on dirty sectors between `durable` and `staged`.
    pub fn crash_reordered(self: *FaultStore, rng: std.Random) void {
        assert(self.staged.len == self.durable.len);
        const max_size = @max(self.staged_size, self.durable_size);
        assert(max_size <= self.durable.len);

        const sector_count: u64 = div_ceil_u64(max_size, sector_bytes);
        for (0..@as(usize, @intCast(sector_count))) |sector_idx| {
            const start = sector_idx * sector_bytes;
            const end = start + sector_bytes;
            if (!std.mem.eql(u8, self.staged[start..end], self.durable[start..end])) {
                apply_dirty_sector_crash(self.staged[start..end], self.durable[start..end], rng);
            }
        }
        self.apply_crashed_size(rng);
        self.crash_drop_unflushed();
    }

    /// Deterministically persists only the sectors selected by `keep_mask` (bit `i` = sector
    /// `base_sector + i`) and sets durable length to `crashed_size`, then reboots staged cache.
    pub fn crash_with_sector_mask(
        self: *FaultStore,
        base_sector: u64,
        sector_count: u6,
        keep_mask: u64,
        crashed_size: u64,
    ) void {
        assert(self.staged.len == self.durable.len);
        assert(crashed_size <= self.durable.len);
        for (0..sector_count) |i| {
            const sector = base_sector + i;
            const start: usize = @intCast(sector * sector_bytes);
            const end = start + sector_bytes;
            assert(end <= self.durable.len);
            if (((keep_mask >> @intCast(i)) & 1) == 1) {
                @memcpy(self.durable[start..end], self.staged[start..end]);
            }
        }
        self.finalize_durable_size(crashed_size);
        self.crash_drop_unflushed();
    }

    /// Returns the durable file slice as currently committed on simulated media.
    pub fn durable_bytes(self: *const FaultStore) []const u8 {
        assert(self.durable_size <= self.durable.len);
        assert(self.staged.len == self.durable.len);
        return self.durable[0..@intCast(self.durable_size)];
    }

    /// Flips bits directly on simulated media (and mirrored staged cache) to model bit-rot.
    pub fn corrupt_byte(self: *FaultStore, offset: u64, xor_mask: u8) void {
        assert(xor_mask != 0);
        assert(offset < self.durable_size);
        const index: usize = @intCast(offset);
        self.durable[index] ^= xor_mask;
        self.staged[index] ^= xor_mask;
    }

    /// Overwrites raw bytes directly on both durable media and staged cache.
    pub fn overwrite_raw(self: *FaultStore, offset: u64, bytes: []const u8) void {
        const end = offset + bytes.len;
        assert(end <= self.durable.len);
        const start: usize = @intCast(offset);
        @memcpy(self.durable[start .. start + bytes.len], bytes);
        @memcpy(self.staged[start .. start + bytes.len], bytes);
        if (end > self.durable_size) self.durable_size = end;
        if (end > self.staged_size) self.staged_size = end;
        assert(self.durable_size >= end);
    }

    /// Forces both durable and staged file length to `new_size` (zeroing truncated tail).
    pub fn force_size(self: *FaultStore, new_size: u64) void {
        assert(new_size <= self.durable.len);
        self.finalize_durable_size(new_size);
        self.crash_drop_unflushed();
        assert(self.staged_size == new_size);
    }

    fn apply_crashed_size(self: *FaultStore, rng: std.Random) void {
        assert(self.staged_size <= self.staged.len);
        assert(self.durable_size <= self.durable.len);
        const low = @min(self.durable_size, self.staged_size);
        const high = @max(self.durable_size, self.staged_size);
        const crashed_size = if (low == high) low else switch (rng.uintLessThan(u8, 3)) {
            0 => low,
            1 => high,
            else => rng.intRangeAtMost(u64, low, high),
        };
        self.finalize_durable_size(crashed_size);
    }

    fn finalize_durable_size(self: *FaultStore, new_size: u64) void {
        assert(new_size <= self.durable.len);
        const old_high: usize = @intCast(@max(self.durable_size, self.staged_size));
        const target: usize = @intCast(new_size);
        if (target < old_high) {
            @memset(self.durable[target..old_high], 0);
        }
        self.durable_size = new_size;
        assert(self.durable_size == new_size);
    }

    fn consume_countdown(self: *FaultStore, counter: *?u32) bool {
        assert(self.staged.len == self.durable.len);
        const value = counter.* orelse return false;
        if (value == 0) {
            counter.* = null;
            return true;
        }
        counter.* = value - 1;
        assert(counter.*.? == value - 1);
        return false;
    }
};

fn apply_dirty_sector_crash(staged_sector: []const u8, durable_sector: []u8, rng: std.Random) void {
    assert(staged_sector.len == sector_bytes);
    assert(durable_sector.len == sector_bytes);
    switch (rng.uintLessThan(u8, 4)) {
        0 => {}, // Drop entire dirty sector.
        1 => @memcpy(durable_sector, staged_sector), // Persist entire dirty sector.
        2 => {
            // Prefix tear within sector.
            const cut: usize = rng.intRangeAtMost(u32, 1, sector_bytes - 1);
            @memcpy(durable_sector[0..cut], staged_sector[0..cut]);
        },
        3 => {
            // Suffix tear within sector.
            const cut: usize = rng.intRangeAtMost(u32, 1, sector_bytes - 1);
            @memcpy(durable_sector[cut..sector_bytes], staged_sector[cut..sector_bytes]);
        },
        else => unreachable,
    }
}

fn div_ceil_u64(numerator: u64, denominator: u32) u64 {
    assert(denominator > 0);
    if (numerator == 0) return 0;
    const denom: u64 = denominator;
    const result = (numerator - 1) / denom + 1;
    assert(result * denom >= numerator);
    return result;
}

test "FileStore basic fixed-offset read, write, truncate and sync in tmpDir" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile("store.bin", .{ .read = true, .truncate = true });
    defer file.close();

    var store = FileStore.init(file);
    try std.testing.expectEqual(@as(u64, 0), try store.size());

    const payload = "zakura-file-store-test";
    const written = try store.write_at(16, payload);
    try std.testing.expectEqual(@as(u32, payload.len), written);
    try store.sync();
    try std.testing.expectEqual(@as(u64, 16 + payload.len), try store.size());

    var buf: [64]u8 = @splat(0xaa);
    const got = try store.read_at(16, buf[0..payload.len]);
    try std.testing.expectEqual(@as(u32, payload.len), got);
    try std.testing.expectEqualStrings(payload, buf[0..got]);

    try store.truncate(20);
    try store.sync();
    try std.testing.expectEqual(@as(u64, 20), try store.size());
}

test "FaultStore enforces staged vs durable separation, partial IO and ENOSPC" {
    var staged_buf: [4096]u8 = undefined;
    var durable_buf: [4096]u8 = undefined;
    var store = FaultStore.init(&staged_buf, &durable_buf);

    store.partial_write_max = 5;
    const wrote = try store.write_at(0, "abcdefghij");
    try std.testing.expectEqual(@as(u32, 5), wrote);
    try std.testing.expectEqual(@as(u64, 5), try store.size());
    try std.testing.expectEqual(@as(usize, 0), store.durable_bytes().len);

    store.crash_drop_unflushed();
    try std.testing.expectEqual(@as(u64, 0), try store.size());

    store.clear_faults();
    store.space_limit_bytes = 8;
    store.partial_on_enospc = false;
    try std.testing.expectError(error.NoSpace, store.write_at(0, "123456789"));
    try std.testing.expectEqual(@as(u64, 0), try store.size());

    store.partial_on_enospc = true;
    try std.testing.expectEqual(@as(u32, 8), try store.write_at(0, "123456789"));
    try std.testing.expectError(error.NoSpace, store.write_at(8, "9"));
    try store.sync();
    try std.testing.expectEqualStrings("12345678", store.durable_bytes());

    store.partial_read_max = 3;
    var out: [8]u8 = undefined;
    try std.testing.expectEqual(@as(u32, 3), try store.read_at(0, &out));
    try std.testing.expectEqualStrings("123", out[0..3]);
}
