//! Injectable directory-level storage backends for crash-consistent multi-file persistence
//! (immutable segments, verbatim live snapshot, `txid.log`, and atomic manifest).
//!
//! Provides:
//! - `FsDirStore`: production backend over `std.fs.Dir` using temp-file + `fsync` + atomic
//!   `renameat` + directory `fsync`, strict `0o600` regular-file permissions, and an optional
//!   byte disk-budget guard so index files can never cause `ENOSPC` on the consensus journal.
//! - `FaultDirStore`: deterministic, caller-backed in-memory directory model separating
//!   staged vs. durable files and directory entries for powercut, torn-write, orphan-file,
//!   ENOSPC, and corruption simulation tests (`sim/models/transparent_test.zig`).
const std = @import("std");
const assert = std.debug.assert;
const p = std.posix;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const journal = @import("../journal.zig");
const t = @import("types.zig");
const seg = @import("segment.zig");

pub const max_name_bytes: usize = 64;
pub const max_fault_files: usize = 64;

const MappedSlot = struct {
    active: bool = false,
    name: [max_name_bytes]u8 = @splat(0),
    name_len: u8 = 0,
    digest: c.Hash = c.zero,
    mapping: []align(std.heap.page_size_min) const u8 = &.{},

    fn matches_name(self: *const MappedSlot, name: []const u8) bool {
        assert(self.name_len <= max_name_bytes);
        assert(name.len < max_name_bytes);
        return self.active and self.name_len == name.len and
            std.mem.eql(u8, self.name[0..self.name_len], name);
    }

    fn unmap(self: *MappedSlot) void {
        assert(self.name_len <= max_name_bytes);
        if (self.active and self.mapping.len > 0) p.munmap(self.mapping);
        self.active = false;
        self.name_len = 0;
        self.mapping = &.{};
        self.digest = c.zero;
        assert(!self.active);
    }
};

comptime {
    assert(max_name_bytes == 64);
    assert(max_fault_files >= 32);
}

fn validate_filename(name: []const u8) t.Error!void {
    if (name.len == 0 or name.len >= max_name_bytes) return error.StoreIo;
    for (name) |ch| {
        if (ch == '/' or ch == 0) return error.StoreIo;
    }
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.StoreIo;
    assert(name.len > 0 and name.len < max_name_bytes);
    assert(name[0] != '/');
}

/// Returns true iff `name` matches a filename owned by Ziggura's transparent index
/// (active files or `.tmp` staging files). Prevents orphan pruning or disk accounting
/// from touching unrelated user files if `--index-dir` points at a shared directory.
pub fn is_owned_filename(name: []const u8) bool {
    assert(name.len < max_name_bytes);
    const owned = std.mem.eql(u8, name, "manifest.bin") or
        std.mem.eql(u8, name, "manifest.bin.tmp") or
        std.mem.eql(u8, name, "txid.log") or
        std.mem.eql(u8, name, "txid.log.tmp") or
        std.mem.eql(u8, name, "live.snap") or
        std.mem.eql(u8, name, "live.snap.tmp") or
        (std.mem.startsWith(u8, name, "live-") and
            (std.mem.endsWith(u8, name, ".snap") or std.mem.endsWith(u8, name, ".snap.tmp"))) or
        (std.mem.startsWith(u8, name, "seg-") and
            (std.mem.endsWith(u8, name, ".bin") or std.mem.endsWith(u8, name, ".bin.tmp")));
    assert(!owned or name.len >= 8);
    return owned;
}

/// Production directory store backed by a real OS `std.fs.Dir`, with bounded read-only `mmap`
/// caching for append-only `txid.log` and immutable verified segments (zero heap allocation).
pub const FsDirStore = struct {
    dir: std.fs.Dir,
    disk_budget_bytes: u64 = 0, // 0 = unlimited
    txid_map: MappedSlot = .{},
    seg_maps: [t.max_segments]MappedSlot = @splat(.{}),
    next_evict: u32 = 0,

    pub fn init(dir: std.fs.Dir, disk_budget_bytes: u64) FsDirStore {
        const out = FsDirStore{
            .dir = dir,
            .disk_budget_bytes = disk_budget_bytes,
        };
        assert(out.next_evict == 0);
        assert(out.disk_budget_bytes == disk_budget_bytes);
        return out;
    }

    pub fn deinit(self: *FsDirStore) void {
        assert(self.next_evict <= t.max_segments);
        self.txid_map.unmap();
        for (&self.seg_maps) |*slot| slot.unmap();
        assert(!self.txid_map.active);
    }

    pub fn owned_disk_bytes(self: *const FsDirStore) t.Error!u64 {
        assert(self.dir.fd >= 0);
        var iter = self.dir.iterate();
        var sum: u64 = 0;
        var count: u32 = 0;
        while (iter.next() catch return error.StoreIo) |entry| {
            if (entry.kind != .file) continue;
            if (entry.name.len == 0 or entry.name.len >= max_name_bytes) continue;
            if (!is_owned_filename(entry.name)) continue;
            const st = self.dir.statFile(entry.name) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return error.StoreIo,
            };
            sum = std.math.add(u64, sum, st.size) catch return error.DiskBudgetExceeded;
            count += 1;
        }
        assert(count <= 10_000);
        return sum;
    }

    pub fn write_atomic(self: *FsDirStore, name: []const u8, data: []const u8) t.Error!void {
        assert(name.len < max_name_bytes);
        try self.write_atomic_slices(name, &.{data});
        assert(name.len > 0);
    }

    pub fn write_atomic_slices(
        self: *FsDirStore,
        name: []const u8,
        slices: []const []const u8,
    ) t.Error!void {
        try validate_filename(name);
        const total = try sum_const_slices(slices);
        if (self.disk_budget_bytes > 0) {
            const used = try self.owned_disk_bytes();
            const peak = std.math.add(u64, used, total) catch return error.DiskBudgetExceeded;
            if (peak > self.disk_budget_bytes) return error.DiskBudgetExceeded;
        }
        var tmp_buf: [max_name_bytes + 8]u8 = undefined;
        const tmp_name = std.fmt.bufPrint(&tmp_buf, "{s}.tmp", .{name}) catch
            return error.StoreIo;
        self.dir.deleteFile(tmp_name) catch {};
        const fd = p.openat(self.dir.fd, tmp_name, .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .EXCL = true,
            .CLOEXEC = true,
            .NOFOLLOW = true,
        }, 0o600) catch |err| return map_fs_error(err);
        const file = std.fs.File{ .handle = fd };
        errdefer self.dir.deleteFile(tmp_name) catch {};
        {
            defer file.close();
            for (slices) |part| {
                if (part.len == 0) continue;
                file.writeAll(part) catch |err| return map_fs_error(err);
            }
            file.sync() catch |err| return map_fs_error(err);
        }
        self.dir.rename(tmp_name, name) catch |err| return map_fs_error(err);
        try self.sync_dir();
        self.invalidate_mapping(name);
        assert(name.len > 0);
    }

    pub fn append_at(
        self: *FsDirStore,
        name: []const u8,
        offset: u64,
        data: []const u8,
    ) t.Error!void {
        try validate_filename(name);
        if (self.disk_budget_bytes > 0) {
            const end = std.math.add(u64, offset, data.len) catch return error.DiskBudgetExceeded;
            const cur = self.file_size(name) catch |err| switch (err) {
                error.NotFound => @as(u64, 0),
                else => return err,
            };
            const growth = if (end > cur) end - cur else 0;
            const used = try self.owned_disk_bytes();
            const peak = std.math.add(u64, used, growth) catch return error.DiskBudgetExceeded;
            if (peak > self.disk_budget_bytes) return error.DiskBudgetExceeded;
        }
        const fd = p.openat(self.dir.fd, name, .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .CLOEXEC = true,
            .NOFOLLOW = true,
        }, 0o600) catch |err| return map_fs_error(err);
        const file = std.fs.File{ .handle = fd };
        defer file.close();
        var written: usize = 0;
        while (written < data.len) {
            const n = file.pwrite(data[written..], offset + written) catch |err|
                return map_fs_error(err);
            if (n == 0) return error.StoreIo;
            written += n;
        }
        file.sync() catch |err| return map_fs_error(err);
        self.invalidate_mapping(name);
        assert(written == data.len);
    }

    pub fn read_file(self: *const FsDirStore, name: []const u8, dst: []u8) t.Error![]const u8 {
        try validate_filename(name);
        const file = self.dir.openFile(name, .{}) catch |err| switch (err) {
            error.FileNotFound => return error.NotFound,
            else => return error.StoreIo,
        };
        defer file.close();
        const st = file.stat() catch return error.StoreIo;
        if (st.kind != .file) return error.CorruptIndex;
        if (st.size > dst.len) return error.BufferTooSmall;
        const size: usize = @intCast(st.size);
        var pos: usize = 0;
        while (pos < size) {
            const n = file.pread(dst[pos..size], pos) catch return error.StoreIo;
            if (n == 0) return error.StoreIo;
            pos += n;
        }
        assert(pos == size);
        return dst[0..size];
    }

    pub fn read_into_slices(
        self: *const FsDirStore,
        name: []const u8,
        slices: []const []u8,
    ) t.Error!void {
        try validate_filename(name);
        const expected = try sum_mut_slices(slices);
        const file = self.dir.openFile(name, .{}) catch |err| switch (err) {
            error.FileNotFound => return error.NotFound,
            else => return error.StoreIo,
        };
        defer file.close();
        const st = file.stat() catch return error.StoreIo;
        if (st.kind != .file or st.size != expected) return error.CorruptIndex;
        var off: u64 = 0;
        for (slices) |part| {
            var pos: usize = 0;
            while (pos < part.len) {
                const n = file.pread(part[pos..], off + pos) catch return error.StoreIo;
                if (n == 0) return error.CorruptIndex;
                pos += n;
            }
            off += part.len;
        }
        assert(off == expected);
    }

    pub fn read_txid_cached(self: *FsDirStore, name: []const u8, tx_ord: u32) t.Error!c.Hash {
        try validate_filename(name);
        const off: usize = @as(usize, tx_ord) * 32;
        const end = off + 32;
        if (!self.txid_map.matches_name(name) or end > self.txid_map.mapping.len) {
            try self.remap_slot(&self.txid_map, name, c.zero);
        }
        if (end > self.txid_map.mapping.len) return error.CorruptIndex;
        assert(self.txid_map.active and end <= self.txid_map.mapping.len);
        return self.txid_map.mapping[off..][0..32].*;
    }

    pub fn map_verified_segment(
        self: *FsDirStore,
        name: []const u8,
        expected_size: u32,
        expected_net: rules.Network,
        expected_journal: journal.JournalId,
        expected_digest: c.Hash,
    ) t.Error!seg.View {
        try validate_filename(name);
        for (&self.seg_maps) |*slot| {
            if (!slot.matches_name(name)) continue;
            if (slot.mapping.len == expected_size and
                std.mem.eql(u8, &slot.digest, &expected_digest))
            {
                return seg.open_verified(
                    slot.mapping,
                    expected_net,
                    expected_journal,
                    expected_digest,
                );
            }
            slot.unmap();
            break;
        }
        const slot = self.alloc_seg_slot();
        try self.remap_slot(slot, name, expected_digest);
        errdefer slot.unmap();
        if (slot.mapping.len != expected_size) return error.CorruptIndex;
        const view = try seg.open(slot.mapping, expected_net, expected_journal, expected_digest);
        assert(slot.active and slot.mapping.len == expected_size);
        return view;
    }

    fn alloc_seg_slot(self: *FsDirStore) *MappedSlot {
        assert(self.next_evict <= t.max_segments);
        for (&self.seg_maps) |*slot| {
            if (!slot.active) return slot;
        }
        const idx = self.next_evict % t.max_segments;
        self.next_evict = (idx + 1) % t.max_segments;
        self.seg_maps[idx].unmap();
        assert(!self.seg_maps[idx].active);
        return &self.seg_maps[idx];
    }

    fn remap_slot(
        self: *FsDirStore,
        slot: *MappedSlot,
        name: []const u8,
        digest: c.Hash,
    ) t.Error!void {
        assert(name.len > 0 and name.len < max_name_bytes);
        slot.unmap();
        const file = self.dir.openFile(name, .{}) catch |err| switch (err) {
            error.FileNotFound => return error.NotFound,
            else => return error.StoreIo,
        };
        defer file.close();
        const st = file.stat() catch return error.StoreIo;
        if (st.kind != .file or st.size == 0) return error.CorruptIndex;
        const size: usize = std.math.cast(usize, st.size) orelse return error.CorruptIndex;
        const mapped = p.mmap(
            null,
            size,
            p.PROT.READ,
            .{ .TYPE = .PRIVATE },
            file.handle,
            0,
        ) catch return error.StoreIo;
        slot.active = true;
        slot.name_len = @intCast(name.len);
        @memcpy(slot.name[0..name.len], name);
        slot.digest = digest;
        slot.mapping = mapped;
        assert(slot.active and slot.mapping.len == size);
    }

    fn invalidate_mapping(self: *FsDirStore, name: []const u8) void {
        assert(name.len > 0 and name.len < max_name_bytes);
        if (self.txid_map.matches_name(name)) self.txid_map.unmap();
        for (&self.seg_maps) |*slot| {
            if (slot.matches_name(name)) slot.unmap();
        }
        assert(!self.txid_map.matches_name(name));
    }

    pub fn read_range(
        self: *const FsDirStore,
        name: []const u8,
        offset: u64,
        dst: []u8,
    ) t.Error!usize {
        try validate_filename(name);
        const file = self.dir.openFile(name, .{}) catch |err| switch (err) {
            error.FileNotFound => return error.NotFound,
            else => return error.StoreIo,
        };
        defer file.close();
        var pos: usize = 0;
        while (pos < dst.len) {
            const n = file.pread(dst[pos..], offset + pos) catch return error.StoreIo;
            if (n == 0) break;
            pos += n;
        }
        assert(pos <= dst.len);
        return pos;
    }

    pub fn file_size(self: *const FsDirStore, name: []const u8) t.Error!u64 {
        try validate_filename(name);
        const file = self.dir.openFile(name, .{}) catch |err| switch (err) {
            error.FileNotFound => return error.NotFound,
            else => return error.StoreIo,
        };
        defer file.close();
        const end = file.getEndPos() catch return error.StoreIo;
        assert(end <= std.math.maxInt(i64));
        return end;
    }

    pub fn remove(self: *FsDirStore, name: []const u8) t.Error!void {
        try validate_filename(name);
        self.invalidate_mapping(name);
        self.dir.deleteFile(name) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return error.StoreIo,
        };
        assert(name.len < max_name_bytes);
    }

    pub fn sync_dir(self: *FsDirStore) t.Error!void {
        assert(self.dir.fd >= 0);
        p.fsync(self.dir.fd) catch |err| switch (err) {
            error.NoSpaceLeft, error.DiskQuota => return error.NoSpace,
            else => return error.StoreIo,
        };
        assert(self.dir.fd >= 0);
    }

    pub fn list_names(
        self: *const FsDirStore,
        out: [][max_name_bytes]u8,
        lens: []u8,
    ) t.Error!u32 {
        assert(out.len == lens.len);
        var iter = self.dir.iterate();
        var count: u32 = 0;
        while (iter.next() catch return error.StoreIo) |entry| {
            if (count >= out.len) break;
            if (entry.kind != .file) continue;
            if (entry.name.len == 0 or entry.name.len >= max_name_bytes) continue;
            if (!is_owned_filename(entry.name)) continue;
            @memcpy(out[count][0..entry.name.len], entry.name);
            lens[count] = @intCast(entry.name.len);
            count += 1;
        }
        assert(count <= out.len);
        return count;
    }

    fn map_fs_error(err: anyerror) t.Error {
        comptime assert(@sizeOf(t.Error) > 0);
        const out: t.Error = switch (err) {
            error.NoSpaceLeft, error.DiskQuota, error.FileTooBig => error.NoSpace,
            error.FileNotFound => error.NotFound,
            else => error.StoreIo,
        };
        assert(out == error.NoSpace or out == error.NotFound or out == error.StoreIo);
        return out;
    }
};

/// In-memory file slot used by `FaultDirStore` for deterministic powercut simulation.
pub const FaultFile = struct {
    present: bool = false,
    name: [max_name_bytes]u8 = @splat(0),
    name_len: u8 = 0,
    offset: usize = 0,
    len: usize = 0,
    cap: usize = 0,

    pub fn name_slice(self: *const FaultFile) []const u8 {
        assert(self.name_len <= max_name_bytes);
        assert(!self.present or self.name_len > 0);
        return self.name[0..self.name_len];
    }
};

/// Deterministic multi-file directory fault simulator separating staged page cache from
/// durable disk state. Supports powercut (`crash_and_reboot`), torn writes, ENOSPC,
/// rename/sync countdown faults, and targeted byte corruption.
pub const FaultDirStore = struct {
    staged_bytes: []u8,
    durable_bytes: []u8,
    staged_files: [max_fault_files]FaultFile = @splat(.{}),
    durable_files: [max_fault_files]FaultFile = @splat(.{}),
    slot_cap: usize,

    disk_budget_bytes: u64 = 0,
    fail_write_countdown: ?u32 = null,
    fail_rename_countdown: ?u32 = null,
    fail_sync_countdown: ?u32 = null,
    fault_error: t.Error = error.StoreIo,
    torn_write_len: ?usize = null,

    write_calls: u64 = 0,
    rename_calls: u64 = 0,
    sync_calls: u64 = 0,

    pub fn init(staged: []u8, durable: []u8) FaultDirStore {
        assert(staged.len == durable.len);
        assert(staged.len >= max_fault_files * 1024);
        assert(staged.ptr != durable.ptr);
        @memset(staged, 0);
        @memset(durable, 0);
        const slot_cap = staged.len / max_fault_files;
        assert(slot_cap >= 1024);
        var store = FaultDirStore{
            .staged_bytes = staged,
            .durable_bytes = durable,
            .slot_cap = slot_cap,
        };
        for (0..max_fault_files) |i| {
            store.staged_files[i].offset = i * slot_cap;
            store.staged_files[i].cap = slot_cap;
            store.durable_files[i].offset = i * slot_cap;
            store.durable_files[i].cap = slot_cap;
        }
        return store;
    }

    pub fn clear_faults(self: *FaultDirStore) void {
        assert(self.slot_cap >= 1024);
        self.fail_write_countdown = null;
        self.fail_rename_countdown = null;
        self.fail_sync_countdown = null;
        self.torn_write_len = null;
        self.fault_error = error.StoreIo;
        assert(self.fail_write_countdown == null);
    }

    /// Simulates sudden power loss: discards all unsynced staged writes/renames and
    /// restores volatile view strictly from `durable_files` / `durable_bytes`.
    pub fn crash_and_reboot(self: *FaultDirStore) void {
        assert(self.staged_bytes.len == self.durable_bytes.len);
        @memcpy(self.staged_bytes, self.durable_bytes);
        self.staged_files = self.durable_files;
        self.clear_faults();
        assert(self.fail_sync_countdown == null);
    }

    pub fn total_staged_bytes(self: *const FaultDirStore) u64 {
        assert(self.slot_cap >= 1024);
        var sum: u64 = 0;
        for (self.staged_files) |f| {
            if (f.present) sum += f.len;
        }
        assert(sum <= self.staged_bytes.len);
        return sum;
    }

    pub fn write_atomic(self: *FaultDirStore, name: []const u8, data: []const u8) t.Error!void {
        assert(name.len < max_name_bytes);
        try self.write_atomic_slices(name, &.{data});
        assert(self.find_staged(name) != null);
    }

    pub fn write_atomic_slices(
        self: *FaultDirStore,
        name: []const u8,
        slices: []const []const u8,
    ) t.Error!void {
        try validate_filename(name);
        self.write_calls += 1;
        const total_u64 = try sum_const_slices(slices);
        const total = std.math.cast(usize, total_u64) orelse return error.NoSpace;
        if (total > self.slot_cap) return error.NoSpace;
        if (self.disk_budget_bytes > 0 and self.total_staged_bytes() + total >
            self.disk_budget_bytes)
        {
            return error.DiskBudgetExceeded;
        }
        var tmp_buf: [max_name_bytes + 8]u8 = undefined;
        const tmp_name = std.fmt.bufPrint(&tmp_buf, "{s}.tmp", .{name}) catch
            return error.StoreIo;
        if (tmp_name.len >= max_name_bytes) return error.StoreIo;

        const tmp_idx = try self.alloc_or_find_staged(tmp_name);
        const slot = &self.staged_files[tmp_idx];
        const dst = self.staged_bytes[slot.offset..][0..total];
        if (self.torn_write_len) |cut| {
            const partial = @min(cut, total);
            copy_slices_prefix(dst[0..partial], slices);
            slot.len = partial;
            self.torn_write_len = null;
            return self.fault_error;
        }
        if (consume_countdown(&self.fail_write_countdown)) return self.fault_error;
        copy_slices_prefix(dst, slices);
        slot.len = total;
        if (consume_countdown(&self.fail_sync_countdown)) return self.fault_error;
        self.durable_files[tmp_idx] = slot.*;
        @memcpy(self.durable_bytes[slot.offset..][0..total], dst);

        self.rename_calls += 1;
        if (consume_countdown(&self.fail_rename_countdown)) return self.fault_error;
        try self.rename_staged(tmp_idx, name);
        try self.sync_dir();
        assert(self.find_staged(name) != null);
    }

    pub fn append_at(
        self: *FaultDirStore,
        name: []const u8,
        offset: u64,
        data: []const u8,
    ) t.Error!void {
        try validate_filename(name);
        self.write_calls += 1;
        const end_u64 = std.math.add(u64, offset, data.len) catch return error.NoSpace;
        if (end_u64 > self.slot_cap) return error.NoSpace;
        const cur_len: u64 = if (self.find_staged(name)) |i| self.staged_files[i].len else 0;
        const growth = if (end_u64 > cur_len) end_u64 - cur_len else 0;
        if (self.disk_budget_bytes > 0 and self.total_staged_bytes() + growth >
            self.disk_budget_bytes)
        {
            return error.DiskBudgetExceeded;
        }
        if (consume_countdown(&self.fail_write_countdown)) return self.fault_error;
        const idx = try self.alloc_or_find_staged(name);
        const slot = &self.staged_files[idx];
        const off: usize = @intCast(offset);
        @memcpy(self.staged_bytes[slot.offset + off ..][0..data.len], data);
        if (off + data.len > slot.len) slot.len = off + data.len;
        if (consume_countdown(&self.fail_sync_countdown)) return self.fault_error;
        self.durable_files[idx] = slot.*;
        @memcpy(
            self.durable_bytes[slot.offset..][0..slot.len],
            self.staged_bytes[slot.offset..][0..slot.len],
        );
        assert(slot.len >= off + data.len);
    }

    pub fn read_file(self: *const FaultDirStore, name: []const u8, dst: []u8) t.Error![]const u8 {
        try validate_filename(name);
        const idx = self.find_staged(name) orelse return error.NotFound;
        const slot = &self.staged_files[idx];
        if (slot.len > dst.len) return error.BufferTooSmall;
        @memcpy(dst[0..slot.len], self.staged_bytes[slot.offset..][0..slot.len]);
        assert(slot.len <= self.slot_cap);
        return dst[0..slot.len];
    }

    pub fn read_into_slices(
        self: *const FaultDirStore,
        name: []const u8,
        slices: []const []u8,
    ) t.Error!void {
        try validate_filename(name);
        const expected = try sum_mut_slices(slices);
        const idx = self.find_staged(name) orelse return error.NotFound;
        const slot = &self.staged_files[idx];
        if (slot.len != expected) return error.CorruptIndex;
        var pos: usize = 0;
        for (slices) |part| {
            if (part.len == 0) continue;
            @memcpy(part, self.staged_bytes[slot.offset + pos ..][0..part.len]);
            pos += part.len;
        }
        assert(pos == slot.len);
    }

    pub fn read_range(
        self: *const FaultDirStore,
        name: []const u8,
        offset: u64,
        dst: []u8,
    ) t.Error!usize {
        try validate_filename(name);
        const idx = self.find_staged(name) orelse return error.NotFound;
        const slot = &self.staged_files[idx];
        if (offset >= slot.len) return 0;
        const off: usize = @intCast(offset);
        const avail = slot.len - off;
        const take = @min(avail, dst.len);
        @memcpy(dst[0..take], self.staged_bytes[slot.offset + off ..][0..take]);
        assert(take <= dst.len);
        return take;
    }

    pub fn file_size(self: *const FaultDirStore, name: []const u8) t.Error!u64 {
        try validate_filename(name);
        const idx = self.find_staged(name) orelse return error.NotFound;
        const len = self.staged_files[idx].len;
        assert(len <= self.slot_cap);
        return len;
    }

    pub fn remove(self: *FaultDirStore, name: []const u8) t.Error!void {
        try validate_filename(name);
        const idx = self.find_staged(name) orelse return;
        self.staged_files[idx].present = false;
        self.staged_files[idx].name_len = 0;
        self.staged_files[idx].len = 0;
        assert(!self.staged_files[idx].present);
    }

    pub fn sync_dir(self: *FaultDirStore) t.Error!void {
        self.sync_calls += 1;
        if (consume_countdown(&self.fail_sync_countdown)) return self.fault_error;
        @memcpy(self.durable_bytes, self.staged_bytes);
        self.durable_files = self.staged_files;
        assert(self.sync_calls > 0);
    }

    pub fn list_names(
        self: *const FaultDirStore,
        out: [][max_name_bytes]u8,
        lens: []u8,
    ) t.Error!u32 {
        assert(out.len == lens.len);
        var count: u32 = 0;
        for (self.staged_files) |f| {
            if (!f.present) continue;
            if (count >= out.len) break;
            @memcpy(out[count][0..f.name_len], f.name[0..f.name_len]);
            lens[count] = f.name_len;
            count += 1;
        }
        assert(count <= out.len);
        return count;
    }

    pub fn corrupt_byte(self: *FaultDirStore, name: []const u8, byte_offset: usize) t.Error!void {
        try validate_filename(name);
        const idx = self.find_staged(name) orelse return error.NotFound;
        const slot = &self.staged_files[idx];
        if (byte_offset >= slot.len) return error.StoreIo;
        self.staged_bytes[slot.offset + byte_offset] ^= 0xff;
        self.durable_bytes[slot.offset + byte_offset] ^= 0xff;
        assert(byte_offset < slot.len);
    }

    fn find_staged(self: *const FaultDirStore, name: []const u8) ?usize {
        assert(name.len > 0 and name.len < max_name_bytes);
        for (self.staged_files, 0..) |f, i| {
            if (f.present and f.name_len == name.len and
                std.mem.eql(u8, f.name[0..f.name_len], name))
            {
                assert(i < max_fault_files);
                return i;
            }
        }
        return null;
    }

    fn alloc_or_find_staged(self: *FaultDirStore, name: []const u8) t.Error!usize {
        assert(name.len > 0 and name.len < max_name_bytes);
        if (self.find_staged(name)) |idx| return idx;
        for (&self.staged_files, 0..) |*f, i| {
            if (!f.present) {
                f.present = true;
                f.name_len = @intCast(name.len);
                @memcpy(f.name[0..name.len], name);
                f.len = 0;
                assert(i < max_fault_files);
                return i;
            }
        }
        return error.NoSpace;
    }

    fn rename_staged(self: *FaultDirStore, src_idx: usize, dst_name: []const u8) t.Error!void {
        assert(src_idx < max_fault_files and self.staged_files[src_idx].present);
        assert(dst_name.len > 0 and dst_name.len < max_name_bytes);
        if (self.find_staged(dst_name)) |old_idx| {
            if (old_idx != src_idx) {
                self.staged_files[old_idx].present = false;
                self.staged_files[old_idx].name_len = 0;
                self.staged_files[old_idx].len = 0;
            }
        }
        var f = &self.staged_files[src_idx];
        f.name_len = @intCast(dst_name.len);
        @memcpy(f.name[0..dst_name.len], dst_name);
    }
};

fn consume_countdown(counter: *?u32) bool {
    const val = counter.* orelse return false;
    assert(counter.* != null);
    if (val == 0) {
        counter.* = null;
        assert(counter.* == null);
        return true;
    }
    counter.* = val - 1;
    assert(counter.*.? == val - 1);
    return false;
}

fn sum_const_slices(slices: []const []const u8) t.Error!u64 {
    assert(slices.len > 0);
    var total: u64 = 0;
    for (slices) |part| {
        total = std.math.add(u64, total, part.len) catch return error.NoSpace;
    }
    assert(slices.len <= 16);
    return total;
}

fn sum_mut_slices(slices: []const []u8) t.Error!u64 {
    assert(slices.len > 0);
    var total: u64 = 0;
    for (slices) |part| {
        total = std.math.add(u64, total, part.len) catch return error.CorruptIndex;
    }
    assert(slices.len <= 16);
    return total;
}

fn copy_slices_prefix(dst: []u8, slices: []const []const u8) void {
    assert(slices.len > 0);
    var pos: usize = 0;
    for (slices) |part| {
        if (pos >= dst.len) break;
        const take = @min(part.len, dst.len - pos);
        if (take > 0) @memcpy(dst[pos..][0..take], part[0..take]);
        pos += take;
    }
    assert(pos <= dst.len);
}
