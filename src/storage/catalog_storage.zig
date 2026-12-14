//! Canonical backing storage abstraction for `src/storage/catalog.zig`.
//!
//! Supports three strictly bounded, zero-allocation, zero-OS storage modes:
//!   - `.buffer`: caller-owned writable `[]u8` slice for sequential in-memory block storage.
//!   - `.mapped`: caller-owned read-only `[]const u8` slice representing a fixed virtual
//!     mapping of a journal file containing superblocks, record headers, block bodies,
//!     padding, seals, holes, and rollback records.
//!   - `.staged`: read-only mapped prefix `[0..=base_height]` paired with a disjoint
//!     writable `scratch: []u8` buffer for provisional fork blocks before durable journal
//!     commit, using contiguous logical offsets on top of `base_used` all `<= mapping.len`.
//!
//! Invariants & contracts:
//!   - All byte offsets and watermarks are `u64`, lifting the 4 GiB `u32` ceiling.
//!   - Read-only safety is enforced statically by Zig (`mapped: []const u8`, never cast to
//!     mutable) and dynamically (`check_append` returns `error.ReadOnlyStorage`).
//!   - No O(capacity) eager memory touch: constructing `Storage` and validating ranges are
//!     O(1) pure arithmetic with zero dereferences of backing memory, so `reserve_mapped`
//!     is safe before the underlying file extends to EOF.
//!   - `slice` returns a borrowed `[]const u8` subslice directly into the backing storage
//!     with zero copies and exact pointer identity (`slice.ptr == backing.ptr + start`).
//!
//! Provenance & licensing:
//!   - Original clean-room Zig implementation for `zakura-zig`. Block body size limit
//!     `codec.max_block` (2,000,000 bytes) follows the Zcash Protocol Specification §7.1
//!     (Electric Coin Company, CC-BY-SA-4.0 / Zcash ZIPs MIT).

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;

pub const Error = error{
    BodyCapacity,
    ReadOnlyStorage,
    WrongStorageMode,
    InvalidRange,
};

pub const Mode = enum(u8) {
    buffer,
    mapped,
    staged,
};

/// Hybrid backing for a forked catalog: read-only mapped prefix `[0..=base_height]`
/// plus a disjoint writable `scratch` buffer for provisional blocks `> base_height`.
pub const Staged = struct {
    mapping: []const u8,
    scratch: []u8,
    base_height: u32,
    base_used: u64,
};

fn slices_overlap(a: []const u8, b: []const u8) bool {
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    assert(a_start <= std.math.maxInt(usize) - a.len);
    assert(b_start <= std.math.maxInt(usize) - b.len);
    if (a.len == 0 or b.len == 0) return false;
    return a_start < b_start + b.len and b_start < a_start + a.len;
}

comptime {
    assert(c.max_block == 2_000_000);
    assert(@sizeOf(Mode) == 1);
    assert(@bitSizeOf(u64) == 64);
}

/// Validates a non-empty block byte range `[offset, offset + size)` against `cap`
/// using pure overflow-checked `u64` arithmetic without touching backing memory.
pub fn validate_range(cap: u64, offset: u64, size: usize) Error!u64 {
    if (size == 0 or size > c.max_block) return error.InvalidRange;
    const size_u64: u64 = @intCast(size);
    const end = std.math.add(u64, offset, size_u64) catch return error.InvalidRange;
    if (end > std.math.maxInt(usize)) return error.InvalidRange;
    if (end > cap) return error.BodyCapacity;
    assert(end > offset);
    assert(end <= cap);
    return end;
}

/// Validates an append-only mapped block range `[offset, offset + size)` with
/// `offset >= min_offset` and `offset + size <= cap` without touching backing memory.
pub fn validate_mapped_range(
    cap: u64,
    min_offset: u64,
    offset: u64,
    size: usize,
) Error!u64 {
    if (min_offset > cap) return error.InvalidRange;
    if (offset < min_offset) return error.InvalidRange;
    const end = try validate_range(cap, offset, size);
    assert(offset >= min_offset);
    assert(end <= cap);
    return end;
}

/// Canonical body storage backing a `catalog.Catalog`.
pub const Storage = union(Mode) {
    buffer: []u8,
    mapped: []const u8,
    staged: Staged,

    /// Wraps a caller-owned writable byte slice without touching its contents.
    pub fn from_buffer(bytes: []u8) Storage {
        const result = Storage{ .buffer = bytes };
        assert(!result.is_read_only());
        assert(result.capacity() == bytes.len);
        return result;
    }

    /// Wraps a caller-owned read-only mapped file slice without touching its contents.
    pub fn from_mapped(mapping: []const u8) Storage {
        const result = Storage{ .mapped = mapping };
        assert(result.is_read_only());
        assert(result.capacity() == mapping.len);
        return result;
    }

    /// Enters fork staging over a mapped prefix without touching `mapping` or `scratch`.
    pub fn from_staged(
        mapping: []const u8,
        scratch: []u8,
        base_height: u32,
        base_used: u64,
    ) Error!Storage {
        if (scratch.len == 0) return error.BodyCapacity;
        if (base_used > mapping.len) return error.InvalidRange;
        if (slices_overlap(mapping, scratch)) return error.InvalidRange;
        const result = Storage{
            .staged = .{
                .mapping = mapping,
                .scratch = scratch,
                .base_height = base_height,
                .base_used = base_used,
            },
        };
        assert(result.is_staged());
        assert(!result.is_read_only());
        return result;
    }

    pub fn mode(self: Storage) Mode {
        const active: Mode = self;
        assert(active == .buffer or active == .mapped or active == .staged);
        assert((active == .mapped) == (self == .mapped));
        return active;
    }

    pub fn is_read_only(self: Storage) bool {
        const ro = self == .mapped;
        assert(ro == (self.mode() == .mapped));
        assert(!ro == (self.mode() == .buffer or self.mode() == .staged));
        return ro;
    }

    pub fn is_mapped(self: Storage) bool {
        const mapped = self == .mapped;
        assert(mapped == self.is_read_only());
        assert(!mapped == (self == .buffer or self == .staged));
        return mapped;
    }

    pub fn is_staged(self: Storage) bool {
        const staged = self == .staged;
        assert(staged == (self.mode() == .staged));
        assert(!staged == (self == .buffer or self == .mapped));
        return staged;
    }

    pub fn bytes_const(self: Storage) []const u8 {
        const out: []const u8 = switch (self) {
            .buffer => |b| b,
            .mapped => |m| m,
            .staged => |s| s.mapping,
        };
        const expected_ptr = switch (self) {
            .buffer => |b| b.ptr,
            .mapped => |m| m.ptr,
            .staged => |s| s.mapping.ptr,
        };
        assert(out.len == self.capacity());
        assert(out.ptr == expected_ptr);
        return out;
    }

    pub fn capacity(self: Storage) u64 {
        const len: usize = switch (self) {
            .buffer => |b| b.len,
            .mapped => |m| m.len,
            .staged => |s| s.mapping.len,
        };
        assert(len <= std.math.maxInt(u64));
        const cap: u64 = @intCast(len);
        assert(cap == len);
        return cap;
    }

    /// Pure arithmetic range check against backing capacity; never dereferences memory.
    pub fn check_range(self: Storage, offset: u64, size: usize) Error!u64 {
        const cap = self.capacity();
        const end = try validate_range(cap, offset, size);
        assert(end > offset);
        assert(end <= cap);
        return end;
    }

    /// Validates a sequential append at logical offset `used`. Fails closed on `.mapped`.
    /// In `.staged` mode, checks BOTH `scratch` capacity and logical `used + size <= mapping.len`.
    pub fn check_append(self: Storage, used: u64, size: usize) Error!u64 {
        switch (self) {
            .mapped => return error.ReadOnlyStorage,
            .buffer => |b| {
                const cap: u64 = @intCast(b.len);
                if (used > cap) return error.InvalidRange;
                const end = try validate_range(cap, used, size);
                assert(end > used);
                assert(end <= cap);
                return end;
            },
            .staged => |s| {
                const map_cap: u64 = @intCast(s.mapping.len);
                const scr_cap: u64 = @intCast(s.scratch.len);
                if (used < s.base_used or used > map_cap) return error.InvalidRange;
                const scr_used = used - s.base_used;
                if (scr_used > scr_cap) return error.InvalidRange;
                _ = try validate_range(scr_cap, scr_used, size);
                const end = try validate_range(map_cap, used, size);
                assert(end > used);
                assert(end <= map_cap);
                return end;
            },
        }
    }

    /// Validates a read-only mapped range `[offset, offset + size)` at or after
    /// `min_offset`. Fails closed on `.buffer` and `.staged`; never touches memory.
    pub fn check_mapped_range(
        self: Storage,
        min_offset: u64,
        offset: u64,
        size: usize,
    ) Error!u64 {
        if (self != .mapped) return error.WrongStorageMode;
        const cap = self.capacity();
        const end = try validate_mapped_range(cap, min_offset, offset, size);
        assert(offset >= min_offset);
        assert(end <= cap);
        return end;
    }

    /// Copies `data` into pre-checked `.buffer` or `.staged` scratch and returns logical end.
    pub fn write_append(self: Storage, used: u64, data: []const u8) u64 {
        const end = self.check_append(used, data.len) catch unreachable;
        switch (self) {
            .buffer => |b| {
                const off: usize = @intCast(used);
                @memcpy(b[off..][0..data.len], data);
            },
            .staged => |s| {
                assert(used >= s.base_used);
                const rel: usize = @intCast(used - s.base_used);
                @memcpy(s.scratch[rel..][0..data.len], data);
            },
            .mapped => unreachable,
        }
        assert(end == used + @as(u64, @intCast(data.len)));
        return end;
    }

    /// Borrows `[start, start + len)` directly from `.buffer` or `.mapped` backing.
    pub fn slice(self: Storage, start: u64, len: u32) []const u8 {
        const backing = self.bytes_const();
        const cap: u64 = @intCast(backing.len);
        assert(len > 0 and len <= c.max_block);
        assert(start <= cap and @as(u64, len) <= cap - start);
        const off: usize = @intCast(start);
        return backing[off..][0..len];
    }

    /// Borrows entry `height`'s body across all modes: `.mapped`/`.buffer` directly, or
    /// in `.staged` mode from `mapping` (`height <= base_height`) or `scratch` (`> base_height`).
    pub fn slice_entry(self: Storage, height: u32, start: u64, len: u32) []const u8 {
        assert(len > 0 and len <= c.max_block);
        switch (self) {
            .buffer, .mapped => return self.slice(start, len),
            .staged => |s| {
                if (height <= s.base_height) {
                    const map_cap: u64 = @intCast(s.mapping.len);
                    assert(s.base_used <= map_cap);
                    assert(start <= s.base_used and @as(u64, len) <= s.base_used - start);
                    const off: usize = @intCast(start);
                    return s.mapping[off..][0..len];
                }
                const scr_cap: u64 = @intCast(s.scratch.len);
                assert(start >= s.base_used);
                const rel = start - s.base_used;
                assert(rel <= scr_cap and @as(u64, len) <= scr_cap - rel);
                const off: usize = @intCast(rel);
                return s.scratch[off..][0..len];
            },
        }
    }

    /// Updates staging watermark when a catalog rewinds; shrinks `base_height` if rewound
    /// into the mapped prefix.
    pub fn rewind_staged(self: *Storage, height: u32, used: u64) void {
        switch (self.*) {
            .buffer, .mapped => {
                assert(used <= self.capacity());
                assert(height <= std.math.maxInt(u32));
            },
            .staged => |*s| {
                assert(used <= s.mapping.len);
                if (height < s.base_height) {
                    assert(used <= s.base_used);
                    s.base_height = height;
                    s.base_used = used;
                } else {
                    assert(used >= s.base_used);
                    assert(used - s.base_used <= s.scratch.len);
                }
            },
        }
    }
};

// =============================================================================
// Tests
// =============================================================================

const testing = std.testing;
const block = @import("../consensus/root.zig").block;
const tx = @import("../chain/root.zig").transaction;
const reference = @import("../testing/root.zig").reference;

test "catalog_storage: buffer mode sequential append, slice pointer identity, and limits" {
    var buf: [64]u8 = @splat(0xee);
    const buf_slice: []u8 = &buf;
    const store = Storage.from_buffer(buf_slice);
    try testing.expect(!store.is_read_only());
    try testing.expect(!store.is_mapped());
    try testing.expectEqual(Mode.buffer, store.mode());
    try testing.expectEqual(@as(u64, 64), store.capacity());
    try testing.expectEqual(@intFromPtr(buf_slice.ptr), @intFromPtr(store.bytes_const().ptr));

    // Mode mismatch and invalid range checks.
    try testing.expectError(error.WrongStorageMode, store.check_mapped_range(0, 0, 8));
    try testing.expectError(error.InvalidRange, store.check_append(0, 0));
    try testing.expectError(error.InvalidRange, store.check_append(0, c.max_block + 1));
    try testing.expectError(error.InvalidRange, store.check_append(65, 1));
    try testing.expectError(error.BodyCapacity, store.check_append(60, 5));

    const end1 = store.write_append(0, "block-zero");
    try testing.expectEqual(@as(u64, 10), end1);
    const end2 = store.write_append(end1, "block-one!");
    try testing.expectEqual(@as(u64, 20), end2);

    const s0 = store.slice(0, 10);
    const s1 = store.slice(10, 10);
    try testing.expectEqualStrings("block-zero", s0);
    try testing.expectEqualStrings("block-one!", s1);
    try testing.expectEqual(@intFromPtr(buf_slice.ptr), @intFromPtr(s0.ptr));
    try testing.expectEqual(@intFromPtr(buf_slice.ptr) + 10, @intFromPtr(s1.ptr));
    // Unused tail untouched (no O(capacity) eager touch).
    try testing.expectEqual(@as(u8, 0xee), buf[20]);
    try testing.expectEqual(@as(u8, 0xee), buf[63]);
}

test "catalog_storage: read-only mapped mode, holes, invalid ranges, and >4 GiB u64 math" {
    var backing: [128]u8 = @splat(0xfe);
    @memcpy(backing[16..26], "genesis-00");
    @memcpy(backing[64..76], "block-one-01");
    const ro_slice: []const u8 = &backing;

    const store = Storage.from_mapped(ro_slice);
    try testing.expect(store.is_read_only());
    try testing.expect(store.is_mapped());
    try testing.expectEqual(Mode.mapped, store.mode());
    try testing.expectEqual(@as(u64, 128), store.capacity());
    try testing.expectEqual(ro_slice.ptr, store.bytes_const().ptr);

    // Read-only enforcement.
    try testing.expectError(error.ReadOnlyStorage, store.check_append(0, 10));

    // Valid non-contiguous mapped ranges with holes between them.
    try testing.expectEqual(@as(u64, 26), try store.check_mapped_range(0, 16, 10));
    try testing.expectEqual(@as(u64, 76), try store.check_mapped_range(26, 64, 12));
    try testing.expectEqual(@as(u64, 128), try store.check_mapped_range(76, 120, 8));

    const g = store.slice(16, 10);
    const b1 = store.slice(64, 12);
    try testing.expectEqualStrings("genesis-00", g);
    try testing.expectEqualStrings("block-one-01", b1);
    try testing.expectEqual(@intFromPtr(ro_slice.ptr) + 16, @intFromPtr(g.ptr));
    try testing.expectEqual(@intFromPtr(ro_slice.ptr) + 64, @intFromPtr(b1.ptr));

    // Invalid ranges: backward/overlap, zero size, oversized, overflow, past capacity.
    try testing.expectError(error.InvalidRange, store.check_mapped_range(26, 25, 4));
    try testing.expectError(error.InvalidRange, store.check_mapped_range(26, 0, 10));
    try testing.expectError(error.InvalidRange, store.check_mapped_range(26, 30, 0));
    try testing.expectError(error.InvalidRange, store.check_mapped_range(26, 30, c.max_block + 1));
    try testing.expectError(
        error.InvalidRange,
        store.check_mapped_range(0, std.math.maxInt(u64) - 4, 16),
    );
    try testing.expectError(error.BodyCapacity, store.check_mapped_range(76, 128, 1));
    try testing.expectError(error.BodyCapacity, store.check_mapped_range(76, 120, 9));

    // Pure u64 arithmetic above 4 GiB and 1 TiB (zero memory allocation).
    const cap_64g: u64 = 64 * 1024 * 1024 * 1024;
    const off_above_4g: u64 = (@as(u64, 1) << 32) + 8448;
    const end_4g = try validate_mapped_range(cap_64g, (@as(u64, 1) << 32), off_above_4g, 2000);
    try testing.expectEqual(off_above_4g + 2000, end_4g);
    const exact_end = try validate_mapped_range(
        cap_64g,
        end_4g,
        cap_64g - c.max_block,
        c.max_block,
    );
    try testing.expectEqual(cap_64g, exact_end);
    try testing.expectError(
        error.BodyCapacity,
        validate_mapped_range(cap_64g, end_4g, cap_64g - c.max_block + 1, c.max_block),
    );
    try testing.expectError(
        error.InvalidRange,
        validate_range(std.math.maxInt(u64), std.math.maxInt(u64) - 10, 20),
    );
}

test "catalog_storage: mapped slices borrow real NU7 blocks and transactions with holes" {
    const alloc = testing.allocator;
    const zref = try std.fs.cwd().readFileAlloc(alloc, "fixtures/nu7.zref", reference.file_size);
    defer alloc.free(zref);

    const backing = try alloc.alloc(u8, 256 * 1024);
    defer alloc.free(backing);
    @memset(backing, 0xfd);

    var reader = try reference.Reader.init(zref);
    const sample_count: usize = 8;
    var offsets: [sample_count]u64 = undefined;
    var lens: [sample_count]u32 = undefined;
    var hashes: [sample_count]c.Hash = undefined;

    // Pack real NU7 blocks with realistic superblock + 256B headers + 512B aligned holes.
    var cursor: u64 = 8192;
    for (0..sample_count) |i| {
        const rec = try reader.next();
        const body_off = cursor + 256;
        @memcpy(backing[@intCast(body_off)..][0..rec.bytes.len], rec.bytes);
        offsets[i] = body_off;
        lens[i] = @intCast(rec.bytes.len);
        hashes[i] = rec.hash;
        cursor = std.mem.alignForward(u64, body_off + rec.bytes.len + 64, 512);
    }

    const ro_map: []const u8 = backing;
    const store = Storage.from_mapped(ro_map);
    var min_off: u64 = 0;
    var decoded_txs: u32 = 0;
    for (0..sample_count) |i| {
        min_off = try store.check_mapped_range(min_off, offsets[i], lens[i]);
        const borrowed = store.slice(offsets[i], lens[i]);
        try testing.expectEqual(@intFromPtr(ro_map.ptr) + offsets[i], @intFromPtr(borrowed.ptr));

        const parsed = try block.Parsed.parse(borrowed, .mainnet);
        try testing.expectEqualSlices(u8, &hashes[i], &parsed.header.hash);
        var tr = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const parsed_tx = try tx.Tx.read(&tr);
            try testing.expect(parsed_tx.raw.len > 0);
            decoded_txs += 1;
        }
    }
    try testing.expect(decoded_txs >= sample_count);
    // Superblock and trailing reserve holes remain untouched.
    try testing.expectEqual(@as(u8, 0xfd), backing[0]);
    try testing.expectEqual(@as(u8, 0xfd), backing[backing.len - 1]);
}

test "catalog_storage: staged mode hybrid reads, scratch/mapping overflows, overlap, rewind" {
    var map_buf: [64]u8 = @splat(0xfe);
    @memcpy(map_buf[8..18], "prefix-000");
    @memcpy(map_buf[24..34], "prefix-001");
    var scratch: [24]u8 = @splat(0xcc);
    const ro_map: []const u8 = &map_buf;
    const scr_slice: []u8 = &scratch;

    // Invalid staging construction: empty scratch, base_used > map, overlapping scratch.
    try testing.expectError(error.BodyCapacity, Storage.from_staged(ro_map, &.{}, 1, 34));
    try testing.expectError(error.InvalidRange, Storage.from_staged(ro_map, scr_slice, 1, 65));
    try testing.expectError(error.InvalidRange, Storage.from_staged(ro_map, map_buf[0..16], 1, 34));

    var store = try Storage.from_staged(ro_map, scr_slice, 1, 34);
    try testing.expect(store.is_staged());
    try testing.expect(!store.is_mapped());
    try testing.expect(!store.is_read_only());
    try testing.expectEqual(Mode.staged, store.mode());
    try testing.expectEqual(ro_map.ptr, store.bytes_const().ptr);
    try testing.expectEqual(@as(u64, 64), store.capacity());
    try testing.expectError(error.WrongStorageMode, store.check_mapped_range(34, 40, 8));

    // Append provisional blocks into scratch with contiguous logical offsets on top of base_used.
    const end2 = store.write_append(34, "fork-block-2"); // logical [34..46), scratch [0..12)
    try testing.expectEqual(@as(u64, 46), end2);
    const end3 = store.write_append(end2, "fork-block-3"); // logical [46..58), scratch [12..24)
    try testing.expectEqual(@as(u64, 58), end3);

    // Scratch exhausted (24/24) while mapping still has 6 bytes -> BodyCapacity.
    try testing.expectError(error.BodyCapacity, store.check_append(end3, 1));
    // Logical mapping ceiling exhausted even when scratch is larger -> BodyCapacity.
    var big_scratch: [64]u8 = @splat(0xdd);
    const tight_map_store = try Storage.from_staged(ro_map, &big_scratch, 1, 50);
    try testing.expectError(error.BodyCapacity, tight_map_store.check_append(50, 15));

    // Hybrid reads: heights 0..=1 borrow from mapping; heights 2..=3 borrow from scratch.
    const s0 = store.slice_entry(0, 8, 10);
    const s1 = store.slice_entry(1, 24, 10);
    const s2 = store.slice_entry(2, 34, 12);
    const s3 = store.slice_entry(3, 46, 12);
    try testing.expectEqualStrings("prefix-000", s0);
    try testing.expectEqualStrings("prefix-001", s1);
    try testing.expectEqualStrings("fork-block-2", s2);
    try testing.expectEqualStrings("fork-block-3", s3);
    try testing.expectEqual(@intFromPtr(ro_map.ptr) + 8, @intFromPtr(s0.ptr));
    try testing.expectEqual(@intFromPtr(ro_map.ptr) + 24, @intFromPtr(s1.ptr));
    try testing.expectEqual(@intFromPtr(scr_slice.ptr), @intFromPtr(s2.ptr));
    try testing.expectEqual(@intFromPtr(scr_slice.ptr) + 12, @intFromPtr(s3.ptr));

    // Rewind within staged suffix and then into mapped prefix.
    store.rewind_staged(2, 46);
    try testing.expectEqual(@as(u32, 1), store.staged.base_height);
    try testing.expectEqual(@as(u64, 34), store.staged.base_used);
    store.rewind_staged(0, 18);
    try testing.expectEqual(@as(u32, 0), store.staged.base_height);
    try testing.expectEqual(@as(u64, 18), store.staged.base_used);
}
