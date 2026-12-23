//! Read from one index, a two-bank window or the full transaction archive.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const catalog = @import("../../storage/root.zig").catalog;
const tx_lookup = @import("../../storage/root.zig").tx_lookup;
const tx_window = @import("../../storage/root.zig").tx_window;
const tx_archive = @import("../../storage/root.zig").tx_archive;
const Error = @import("types.zig").Error;

pub const TxCountPair = struct {
    total_txs: u64,
    window_txs: u64,
};

pub const LookupView = union(enum) {
    none,
    single: *const tx_lookup.Index,
    window: *const tx_window.Window,
    archive: *const tx_archive.Archive,

    pub fn from_index(opt: ?*const tx_lookup.Index) LookupView {
        const view: LookupView = if (opt) |p| .{ .single = p } else .none;
        assert((view == .none) == (opt == null));
        return view;
    }

    pub fn from_window(opt: ?*const tx_window.Window) LookupView {
        const view: LookupView = if (opt) |p| .{ .window = p } else .none;
        assert((view == .none) == (opt == null));
        return view;
    }

    pub fn from_archive(arch: *const tx_archive.Archive) LookupView {
        const view: LookupView = .{ .archive = arch };
        assert(view == .archive);
        assert(view.archive == arch);
        return view;
    }

    pub fn check_sync(self: LookupView, cat: *const catalog.Catalog) Error!void {
        assert(cat.height < cat.entries.len);
        switch (self) {
            .none => {},
            .single => |idx_ref| try check_lookup_sync(cat, idx_ref),
            .window => |win_ref| try check_window_sync(cat, win_ref),
            .archive => |arch_ref| try check_archive_sync(cat, arch_ref),
        }
    }

    pub fn check_height_hash(
        self: LookupView,
        cat: *const catalog.Catalog,
        height: u32,
    ) Error!void {
        assert(height <= cat.height);
        switch (self) {
            .none => {},
            .single => |idx_ref| {
                if (idx_ref.block_hash_at(height)) |h| {
                    if (!std.mem.eql(u8, &h, &cat.entries[height].hash)) {
                        return error.IndexOutOfSync;
                    }
                }
            },
            .window => |win_ref| {
                if (win_ref.block_hash_at(height)) |h| {
                    if (!std.mem.eql(u8, &h, &cat.entries[height].hash)) {
                        return error.IndexOutOfSync;
                    }
                }
            },
            .archive => |arch_ref| {
                if (!archive_hash_matches(arch_ref, height, &cat.entries[height].hash)) {
                    return error.IndexOutOfSync;
                }
            },
        }
    }

    pub fn lookup_raw(
        self: LookupView,
        cat: *const catalog.Catalog,
        txid: c.Hash,
    ) Error!?tx_lookup.RawTx {
        assert(cat.height < cat.entries.len);
        return switch (self) {
            .none => null,
            .single => |idx_ref| idx_ref.lookup_raw(cat, txid) catch |err| {
                return switch (err) {
                    error.CatalogMismatch => error.IndexOutOfSync,
                    else => error.CorruptBlock,
                };
            },
            .window => |win_ref| blk: {
                const res = win_ref.lookup_raw(cat, txid) catch |err| {
                    return switch (err) {
                        error.CatalogMismatch => error.IndexOutOfSync,
                        else => error.CorruptBlock,
                    };
                };
                break :blk switch (res) {
                    .found => |raw| raw,
                    .absent, .outside_window => null,
                };
            },
            .archive => |arch_ref| arch_ref.lookup_raw(cat, txid) catch |err| {
                return switch (err) {
                    error.EmptyIndex, error.CatalogMismatch => error.IndexOutOfSync,
                    error.ProbeLimit => null,
                    else => error.CorruptBlock,
                };
            },
        };
    }

    pub fn cumulative_tx_counts(
        self: LookupView,
        cat: *const catalog.Catalog,
        final_height: u32,
        start_height: u32,
    ) Error!?TxCountPair {
        assert(start_height <= final_height);
        return switch (self) {
            .none => null,
            .single => |idx_ref| single_cumulative_counts(cat, idx_ref, final_height, start_height),
            .window => |win_ref| window_cumulative_counts(cat, win_ref, final_height, start_height),
            .archive => |arch_ref| try archive_cumulative_counts(
                cat,
                arch_ref,
                final_height,
                start_height,
            ),
        };
    }
};

fn archive_hash_matches(
    archive: *const tx_archive.Archive,
    height: u32,
    expected: *const c.Hash,
) bool {
    assert(height < archive.block_count);
    assert(archive.block_count <= archive.blocks.len);
    comptime assert(@TypeOf(archive.blocks[0].hash) == c.Hash);
    return std.mem.eql(u8, expected, &archive.blocks[height].hash);
}

fn check_archive_sync(cat: *const catalog.Catalog, archive: *const tx_archive.Archive) Error!void {
    assert(cat.height < cat.entries.len);
    if (archive.block_count == 0) return error.IndexOutOfSync;
    if (archive.block_count > archive.blocks.len) return error.CorruptIndex;
    if (archive.entry_count > archive.entries.len) return error.CorruptIndex;
    if (archive.entry_count < archive.block_count) return error.CorruptIndex;
    const net = archive.network orelse return error.CorruptIndex;
    if (net != cat.network) return error.IndexOutOfSync;
    const tip_h = archive.tip_height().?;
    if (tip_h != cat.height) return error.IndexOutOfSync;
    if (!std.mem.eql(u8, &archive.genesis_hash, &cat.entries[0].hash)) {
        return error.IndexOutOfSync;
    }
    if (!std.mem.eql(u8, &archive.tip_hash_bytes, &cat.entries[tip_h].hash)) {
        return error.IndexOutOfSync;
    }
    if (!archive_hash_matches(archive, 0, &cat.entries[0].hash) or
        !archive_hash_matches(archive, tip_h, &cat.entries[tip_h].hash))
    {
        return error.IndexOutOfSync;
    }
    assert(tip_h == cat.height);
}

fn archive_cumulative_counts(
    cat: *const catalog.Catalog,
    archive: *const tx_archive.Archive,
    final_height: u32,
    start_height: u32,
) Error!TxCountPair {
    assert(start_height <= final_height);
    assert(final_height <= cat.height);
    const total = try archive_cumulative_at(cat, archive, final_height);
    const prior = try archive_cumulative_at(cat, archive, start_height);
    if (total < prior) return error.CorruptIndex;
    return .{ .total_txs = total, .window_txs = total - prior };
}

fn archive_cumulative_at(
    cat: *const catalog.Catalog,
    archive: *const tx_archive.Archive,
    height: u32,
) Error!u64 {
    assert(height <= cat.height);
    assert(archive.block_count == cat.height + 1);
    if (!archive_hash_matches(archive, height, &cat.entries[height].hash)) {
        return error.IndexOutOfSync;
    }
    const meta = archive.blocks[height];
    if (meta.tx_end < height + 1 or meta.tx_end > archive.entry_count) {
        return error.CorruptIndex;
    }
    const end = archive.cumulative_tx_count(height) orelse return error.IndexOutOfSync;
    assert(end == meta.tx_end);
    return end;
}

fn single_cumulative_counts(
    cat: *const catalog.Catalog,
    idx_ref: *const tx_lookup.Index,
    final_height: u32,
    start_height: u32,
) Error!?TxCountPair {
    if (!idx_ref.is_complete()) return null;
    assert(idx_ref.base_height == 0);
    const tip_h = idx_ref.tip_height().?;
    if (final_height > tip_h) return null;
    const f_span = idx_ref.blocks[final_height];
    const s_span = idx_ref.blocks[start_height];
    if (!std.mem.eql(u8, &f_span.block_hash, &cat.entries[final_height].hash) or
        !std.mem.eql(u8, &s_span.block_hash, &cat.entries[start_height].hash))
    {
        return error.IndexOutOfSync;
    }
    const total: u64 = @as(u64, f_span.entry_start) + f_span.entry_count;
    const prior: u64 = @as(u64, s_span.entry_start) + s_span.entry_count;
    assert(total >= prior);
    return .{ .total_txs = total, .window_txs = total - prior };
}

fn window_cumulative_counts(
    cat: *const catalog.Catalog,
    win: *const tx_window.Window,
    final_height: u32,
    start_height: u32,
) Error!?TxCountPair {
    if (!win.is_complete()) return null;
    const tip_h = win.tip_height().?;
    if (final_height > tip_h) return null;
    const total = try window_cumulative_at(cat, win, final_height);
    const prior = try window_cumulative_at(cat, win, start_height);
    assert(total >= prior);
    assert(total >= 1);
    return .{ .total_txs = total, .window_txs = total - prior };
}

fn window_cumulative_at(
    cat: *const catalog.Catalog,
    win: *const tx_window.Window,
    height: u32,
) Error!u64 {
    assert(win.is_complete());
    assert(height <= win.tip_height().?);
    const older = win.older();
    const newer = win.newer();
    if (older.block_count > 0 and height < newer.base_height) {
        assert(older.base_height == 0);
        const span = older.blocks[height];
        if (!std.mem.eql(u8, &span.block_hash, &cat.entries[height].hash)) {
            return error.IndexOutOfSync;
        }
        return @as(u64, span.entry_start) + span.entry_count;
    }
    const slot = height - newer.base_height;
    const span = newer.blocks[slot];
    if (!std.mem.eql(u8, &span.block_hash, &cat.entries[height].hash)) {
        return error.IndexOutOfSync;
    }
    return @as(u64, older.entry_count) + span.entry_start + span.entry_count;
}

fn check_window_sync(cat: *const catalog.Catalog, win: *const tx_window.Window) Error!void {
    assert(cat.height < cat.entries.len);
    const newer = &win.banks[win.newer_side];
    const older = &win.banks[win.newer_side ^ 1];
    if (newer.block_count == 0) {
        if (older.block_count != 0) return error.CorruptIndex;
        return;
    }
    try check_lookup_sync(cat, newer);
    if (older.block_count > 0) {
        try check_lookup_sync(cat, older);
        const older_tip = older.tip_height().?;
        if (older_tip >= newer.base_height or older_tip + 1 != newer.base_height) {
            return error.CorruptIndex;
        }
        assert(older_tip + 1 == newer.base_height);
    }
}

fn check_lookup_sync(cat: *const catalog.Catalog, lookup: *const tx_lookup.Index) Error!void {
    assert(cat.height < cat.entries.len);
    if (lookup.block_count == 0) return;
    if (lookup.block_count > lookup.blocks.len) return error.CorruptIndex;
    if (lookup.base_height > cat.height) return error.IndexOutOfSync;
    if (lookup.block_count - 1 > cat.height - lookup.base_height) return error.IndexOutOfSync;
    const tip_h = lookup.tip_height().?;
    assert(tip_h <= cat.height);
    if (!std.mem.eql(u8, &lookup.blocks[0].block_hash, &cat.entries[lookup.base_height].hash)) {
        return error.IndexOutOfSync;
    }
    if (!std.mem.eql(u8, &lookup.tip_hash().?, &cat.entries[tip_h].hash)) {
        return error.IndexOutOfSync;
    }
}
