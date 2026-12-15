//! Authenticated, fail-closed durable state checkpoints for sub-second restarts.
//!
//! Stores a sidecar `.ziggura-state-<journal_id>.snap` next to the block journal
//! using temp-file + `fsync` + atomic `renameat` + directory `fsync` with strict
//! `0o600` regular-file permissions (matching `src/daemon/identity_store.zig`).
//!
//! The snapshot is strictly an acceleration cache derived from a verified journal:
//! any missing file, symlink, extra link, ownership/permission violation, layout
//! mismatch, journal binding mismatch, truncation, or streaming BLAKE2b-256
//! checksum failure returns an explicit error so the host discards it and falls
//! back cleanly to full journal replay from genesis.
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const p = std.posix;
const c = @import("../common/root.zig").codec;
const rules = @import("../chain/root.zig").rules;
const difficulty = @import("../consensus/root.zig").difficulty;
const funding = @import("../consensus/root.zig").funding;
const headers = @import("../consensus/root.zig").headers;
const history = @import("../consensus/root.zig").history;
const orchard_tree = @import("../consensus/root.zig").orchard_tree;
const sapling_tree = @import("../consensus/root.zig").sapling_tree;
const sprout_tree = @import("../consensus/root.zig").sprout_tree;
const idx = @import("../state/root.zig").index;
const resize = @import("../state/root.zig").index_resize;
const ledger = @import("../state/root.zig").ledger;
const pools = @import("../state/root.zig").pools;
const subtrees = @import("../state/root.zig").subtree_index;
const journal = @import("../storage/root.zig").journal;
const window = @import("undo_window.zig");

const Dir = std.fs.Dir;
const File = std.fs.File;
const Cell = std.meta.Elem(@TypeOf(@as(idx.Index, undefined).table));
const CellTag = @FieldType(Cell, "tag");
const CellValue = @FieldType(Cell, "value");

pub const magic = [8]u8{ 'Z', 'I', 'G', 'S', 'N', 'A', 'P', '1' };
pub const format_version: u32 = 2;
pub const header_bytes: u32 = 192;
pub const checksum_bytes: u32 = 32;
pub const sparse_entry_bytes: u32 = @sizeOf(u32) + @sizeOf(Cell);
pub const filename_len: usize = 52;

pub const Provenance = enum(u8) {
    full = 0,
    fast_sync = 1,
};

const checksum_personal: [16]u8 = "ZakuraStateSnp01".*;
const layout_personal: [16]u8 = "ZakuraSnapLay001".*;
const temp_personal: [16]u8 = "ZakuraSnapTmp001".*;
const batch_cells: u32 = 480;
const script_chunk_bytes: usize = 256 * 1024;
const cell_tag_offset: usize = @offsetOf(Cell, "tag");
const tag_present_byte: u8 = @intFromEnum(@as(CellTag, .present));
const tag_erased_byte: u8 = @intFromEnum(@as(CellTag, .erased));

pub const Error = error{
    FileNotFound,
    SymLinkLoop,
    InvalidSnapshotFile,
    SnapshotOwnership,
    SnapshotPermissions,
    SnapshotLength,
    SnapshotMagic,
    SnapshotVersion,
    SnapshotBinding,
    LayoutMismatch,
    ChecksumMismatch,
    CorruptSnapshot,
    NotQuiescent,
    SnapshotIo,
} || idx.Error || subtrees.Error;

pub const Binding = struct {
    network: rules.Network,
    modern: bool,
    journal_id: journal.JournalId,
    tip_height: u32,
    tip_hash: c.Hash,
    tip_block_offset: u64,
    committed_tail: u64,
    record_count: u64,
    journal_generation: u64,
};

pub const Header = struct {
    binding: Binding,
    provenance: Provenance,
    cells: u32,
    non_empty: u32,
    live: u32,
    used: u32,
    subtree_counts: [3]u32,
    state_bytes: u32,
    cell_bytes: u32,
    subtree_entry_bytes: u32,
    undo_frames: u32,
    undo_writes: u32,
    frame_meta_bytes: u32,
    write_entry_bytes: u32,
    layout_hash: [32]u8,
};

comptime {
    assert(magic.len == 8);
    assert(header_bytes == 192);
    assert(checksum_bytes == 32);
    assert(@sizeOf(Cell) == 64);
    assert(@sizeOf(CellTag) == 1);
    assert(sparse_entry_bytes == 68);
    assert(batch_cells * sparse_entry_bytes <= 32 * 1024);
    assert(@sizeOf(subtrees.Entry) == 36);
    assert(tag_present_byte != @intFromEnum(@as(CellTag, .empty)));
    assert(tag_erased_byte != @intFromEnum(@as(CellTag, .empty)));
    assert(tag_present_byte != tag_erased_byte);
    assert_plain_data_roots();
}

fn assert_plain_data_roots() void {
    comptime {
        var queue: [256]type = undefined;
        var head: usize = 0;
        var tail: usize = 0;
        queue[tail] = ledger.State;
        tail += 1;
        queue[tail] = Cell;
        tail += 1;
        queue[tail] = subtrees.Entry;
        tail += 1;
        queue[tail] = window.FrameMeta;
        tail += 1;
        queue[tail] = window.Write;
        tail += 1;
        for (0..512) |_| {
            if (head == tail) break;
            const T = queue[head];
            head += 1;
            switch (@typeInfo(T)) {
                .pointer, .@"fn", .@"opaque", .frame, .@"anyframe" => {
                    @compileError("snapshot type contains non-POD pointer: " ++ @typeName(T));
                },
                .@"struct" => |info| {
                    for (info.fields) |field| {
                        assert(tail < queue.len);
                        queue[tail] = field.type;
                        tail += 1;
                    }
                },
                .array => |info| {
                    assert(tail < queue.len);
                    queue[tail] = info.child;
                    tail += 1;
                },
                .optional => |info| {
                    assert(tail < queue.len);
                    queue[tail] = info.child;
                    tail += 1;
                },
                .@"union" => |info| {
                    for (info.fields) |field| {
                        assert(tail < queue.len);
                        queue[tail] = field.type;
                        tail += 1;
                    }
                },
                .int, .bool, .@"enum", .void => {},
                else => @compileError("unsupported snapshot field type: " ++ @typeName(T)),
            }
        }
        assert(head == tail);
    }
}

pub fn filename(journal_id: journal.JournalId, dst: *[64]u8) [:0]const u8 {
    assert(journal_id.len == 16);
    const path = std.fmt.bufPrintZ(dst, ".ziggura-state-{x}.snap", .{&journal_id}) catch
        unreachable;
    assert(path.len == filename_len);
    return path;
}

fn temp_filename(
    session: journal.JournalId,
    binding: Binding,
    save_seq: u64,
    dst: *[64]u8,
) [:0]const u8 {
    var meta: [24]u8 = undefined;
    std.mem.writeInt(u64, meta[0..8], binding.committed_tail, .little);
    std.mem.writeInt(u64, meta[8..16], save_seq, .little);
    std.mem.writeInt(u32, meta[16..20], binding.tip_height, .little);
    std.mem.writeInt(u32, meta[20..24], network_code(binding.network), .little);
    const hash = c.digest(&temp_personal, .{
        &session,
        &binding.journal_id,
        &binding.tip_hash,
        &meta,
    });
    const path = std.fmt.bufPrintZ(dst, ".ziggura-state-{x}.tmp", .{hash[0..16]}) catch
        unreachable;
    assert(path.len == 51);
    assert(path.len < dst.len);
    return path;
}

fn network_code(network: rules.Network) u32 {
    const code: u32 = switch (network) {
        .mainnet => 0,
        .testnet => 1,
        .regtest => 2,
    };
    assert(code <= 2);
    assert((code == 0) == (network == .mainnet));
    return code;
}

fn hash_u32(hasher: *c.Blake, value: u32) void {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, value, .little);
    hasher.update(&buf);
    assert(buf.len == 4);
    assert(c.Blake.digest_length == 32);
}

fn hash_type_layout(hasher: *c.Blake, comptime T: type) void {
    const name = @typeName(T);
    hash_u32(hasher, @intCast(name.len));
    hasher.update(name);
    hash_u32(hasher, @intCast(@sizeOf(T)));
    hash_u32(hasher, @intCast(@alignOf(T)));
    switch (@typeInfo(T)) {
        .@"struct" => |info| {
            hash_u32(hasher, @intCast(info.fields.len));
            inline for (info.fields) |f| {
                hash_u32(hasher, @intCast(f.name.len));
                hasher.update(f.name);
                hash_u32(hasher, @intCast(@offsetOf(T, f.name)));
                hash_u32(hasher, @intCast(@sizeOf(f.type)));
                hash_u32(hasher, @intCast(@alignOf(f.type)));
            }
        },
        .@"enum" => |info| {
            hash_u32(hasher, @intCast(@sizeOf(info.tag_type)));
            hash_u32(hasher, @intCast(info.fields.len));
            inline for (info.fields) |f| {
                hash_u32(hasher, @intCast(f.name.len));
                hasher.update(f.name);
                hash_u32(hasher, @intCast(f.value));
            }
        },
        else => {},
    }
    assert(@sizeOf(T) <= 1 << 20);
    assert(@alignOf(T) >= 1);
}

pub fn layout_fingerprint() [32]u8 {
    var hasher = c.hash_init(layout_personal);
    hash_u32(&hasher, @intFromEnum(builtin.cpu.arch.endian()));
    hash_u32(&hasher, @bitSizeOf(usize));
    hasher.update(@tagName(builtin.cpu.arch));
    hasher.update(builtin.zig_version_string);
    hash_type_layout(&hasher, ledger.State);
    hash_type_layout(&hasher, headers.Chain);
    hash_type_layout(&hasher, difficulty.Sample);
    hash_type_layout(&hasher, history.Tree);
    hash_type_layout(&hasher, history.Node);
    hash_type_layout(&hasher, pools.Trees);
    hash_type_layout(&hasher, sapling_tree.Tree);
    hash_type_layout(&hasher, orchard_tree.Tree);
    hash_type_layout(&hasher, sprout_tree.Tree);
    hash_type_layout(&hasher, funding.ReserveState);
    hash_type_layout(&hasher, subtrees.Completion);
    hash_type_layout(&hasher, subtrees.Entry);
    hash_type_layout(&hasher, Cell);
    hash_type_layout(&hasher, CellValue);
    hash_type_layout(&hasher, CellTag);
    hash_type_layout(&hasher, idx.Stamp);
    hash_type_layout(&hasher, window.FrameMeta);
    hash_type_layout(&hasher, window.Write);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    assert(out.len == 32);
    assert(c.Blake.digest_length == out.len);
    return out;
}

pub fn expected_file_size(header: *const Header) ?u64 {
    assert(header.state_bytes == @sizeOf(ledger.State));
    assert(header.cell_bytes == @sizeOf(Cell));
    const sub_total = @as(u64, header.subtree_counts[0]) +
        @as(u64, header.subtree_counts[1]) +
        @as(u64, header.subtree_counts[2]);
    const sub_bytes = std.math.mul(u64, sub_total, header.subtree_entry_bytes) catch return null;
    const cell_bytes = std.math.mul(u64, header.non_empty, sparse_entry_bytes) catch return null;
    const undo_meta_bytes = std.math.mul(
        u64,
        header.undo_frames,
        header.frame_meta_bytes,
    ) catch return null;
    const undo_state_bytes = std.math.mul(
        u64,
        header.undo_frames,
        header.state_bytes,
    ) catch return null;
    const undo_write_bytes = std.math.mul(
        u64,
        header.undo_writes,
        header.write_entry_bytes,
    ) catch return null;
    var total: u64 = header_bytes;
    total = std.math.add(u64, total, header.state_bytes) catch return null;
    total = std.math.add(u64, total, sub_bytes) catch return null;
    total = std.math.add(u64, total, cell_bytes) catch return null;
    total = std.math.add(u64, total, header.used) catch return null;
    total = std.math.add(u64, total, undo_meta_bytes) catch return null;
    total = std.math.add(u64, total, undo_state_bytes) catch return null;
    total = std.math.add(u64, total, undo_write_bytes) catch return null;
    total = std.math.add(u64, total, checksum_bytes) catch return null;
    return total;
}

fn encode_header(header: *const Header, out: *[header_bytes]u8) void {
    @memset(out, 0);
    var w: c.Writer = .{ .bytes = out };
    w.put(&magic) catch unreachable;
    w.int(u32, format_version) catch unreachable;
    w.int(u32, network_code(header.binding.network)) catch unreachable;
    w.int(u8, @intFromBool(header.binding.modern)) catch unreachable;
    w.int(u8, @intFromEnum(header.provenance)) catch unreachable;
    w.put(&[_]u8{ 0, 0 }) catch unreachable;
    w.put(&header.binding.journal_id) catch unreachable;
    w.int(u32, header.binding.tip_height) catch unreachable;
    w.put(&header.binding.tip_hash) catch unreachable;
    w.int(u64, header.binding.tip_block_offset) catch unreachable;
    w.int(u64, header.binding.committed_tail) catch unreachable;
    w.int(u32, header.cells) catch unreachable;
    w.int(u32, header.non_empty) catch unreachable;
    w.int(u32, header.live) catch unreachable;
    w.int(u32, header.used) catch unreachable;
    for (header.subtree_counts) |count| w.int(u32, count) catch unreachable;
    w.int(u32, header.state_bytes) catch unreachable;
    w.int(u32, header.cell_bytes) catch unreachable;
    w.int(u32, header.subtree_entry_bytes) catch unreachable;
    w.put(&header.layout_hash) catch unreachable;
    w.int(u64, header.binding.record_count) catch unreachable;
    w.int(u64, header.binding.journal_generation) catch unreachable;
    w.int(u32, header.undo_frames) catch unreachable;
    w.int(u32, header.undo_writes) catch unreachable;
    w.int(u32, header.frame_meta_bytes) catch unreachable;
    w.int(u32, header.write_entry_bytes) catch unreachable;
    assert(w.pos == header_bytes);
    assert(std.mem.eql(u8, out[0..8], &magic));
}

fn decode_header(raw: *const [header_bytes]u8, want: Binding, allow_fast_sync: bool) Error!Header {
    var r = c.Reader.init(raw) catch return error.CorruptSnapshot;
    const raw_magic = r.fixed(8) catch return error.CorruptSnapshot;
    if (!std.mem.eql(u8, raw_magic, &magic)) return error.SnapshotMagic;
    const version = r.int(u32) catch return error.CorruptSnapshot;
    if (version != format_version) return error.SnapshotVersion;
    const net_code = r.int(u32) catch return error.CorruptSnapshot;
    const modern_byte = r.int(u8) catch return error.CorruptSnapshot;
    const prov_byte = r.int(u8) catch return error.CorruptSnapshot;
    const pad0 = r.fixed(2) catch return error.CorruptSnapshot;
    if (pad0[0] != 0 or pad0[1] != 0) return error.CorruptSnapshot;
    const provenance: Provenance = switch (prov_byte) {
        0 => .full,
        1 => .fast_sync,
        else => return error.CorruptSnapshot,
    };
    if (provenance == .fast_sync and !allow_fast_sync) return error.SnapshotBinding;
    if (net_code != network_code(want.network) or modern_byte != @intFromBool(want.modern)) {
        return error.SnapshotBinding;
    }
    const jid = r.fixed(16) catch return error.CorruptSnapshot;
    const tip_height = r.int(u32) catch return error.CorruptSnapshot;
    const tip_hash = r.fixed(32) catch return error.CorruptSnapshot;
    const tip_offset = r.int(u64) catch return error.CorruptSnapshot;
    const committed_tail = r.int(u64) catch return error.CorruptSnapshot;
    if (!std.mem.eql(u8, jid, &want.journal_id) or
        tip_height != want.tip_height or
        !std.mem.eql(u8, tip_hash, &want.tip_hash) or
        tip_offset != want.tip_block_offset or
        committed_tail != want.committed_tail)
    {
        return error.SnapshotBinding;
    }
    const header = try decode_header_tail(&r, want, provenance);
    assert(r.pos == header_bytes);
    assert(header.binding.tip_height == want.tip_height);
    return header;
}

fn decode_header_tail(r: *c.Reader, want: Binding, provenance: Provenance) Error!Header {
    const cells = r.int(u32) catch return error.CorruptSnapshot;
    const non_empty = r.int(u32) catch return error.CorruptSnapshot;
    const live = r.int(u32) catch return error.CorruptSnapshot;
    const used = r.int(u32) catch return error.CorruptSnapshot;
    const counts = [3]u32{
        r.int(u32) catch return error.CorruptSnapshot,
        r.int(u32) catch return error.CorruptSnapshot,
        r.int(u32) catch return error.CorruptSnapshot,
    };
    const state_bytes = r.int(u32) catch return error.CorruptSnapshot;
    const cell_bytes = r.int(u32) catch return error.CorruptSnapshot;
    const sub_bytes = r.int(u32) catch return error.CorruptSnapshot;
    const layout_hash = r.fixed(32) catch return error.CorruptSnapshot;
    const record_count = r.int(u64) catch return error.CorruptSnapshot;
    const journal_gen = r.int(u64) catch return error.CorruptSnapshot;
    const undo_frames = r.int(u32) catch return error.CorruptSnapshot;
    const undo_writes = r.int(u32) catch return error.CorruptSnapshot;
    const frame_meta_bytes = r.int(u32) catch return error.CorruptSnapshot;
    const write_entry_bytes = r.int(u32) catch return error.CorruptSnapshot;
    if (record_count != want.record_count or journal_gen != want.journal_generation) {
        return error.SnapshotBinding;
    }
    const want_layout = layout_fingerprint();
    if (state_bytes != @sizeOf(ledger.State) or
        cell_bytes != @sizeOf(Cell) or
        sub_bytes != @sizeOf(subtrees.Entry) or
        frame_meta_bytes != @sizeOf(window.FrameMeta) or
        write_entry_bytes != @sizeOf(window.Write) or
        !std.mem.eql(u8, layout_hash, &want_layout))
    {
        return error.LayoutMismatch;
    }
    if (non_empty > cells or live > non_empty) return error.CorruptSnapshot;
    if (undo_frames > window.depth_max or (undo_frames == 0 and undo_writes != 0)) {
        return error.CorruptSnapshot;
    }
    assert(r.pos == header_bytes);
    assert(live <= non_empty);
    return .{
        .binding = want,
        .provenance = provenance,
        .cells = cells,
        .non_empty = non_empty,
        .live = live,
        .used = used,
        .subtree_counts = counts,
        .state_bytes = state_bytes,
        .cell_bytes = cell_bytes,
        .subtree_entry_bytes = sub_bytes,
        .undo_frames = undo_frames,
        .undo_writes = undo_writes,
        .frame_meta_bytes = frame_meta_bytes,
        .write_entry_bytes = write_entry_bytes,
        .layout_hash = layout_hash.*,
    };
}

fn check_file_stat(file: File, expected_size: ?u64) Error!u64 {
    const info = p.fstat(file.handle) catch return error.SnapshotIo;
    if (!p.S.ISREG(info.mode)) return error.InvalidSnapshotFile;
    if (info.uid != p.geteuid() or info.nlink != 1) return error.SnapshotOwnership;
    if (info.mode & 0o7777 != 0o600) return error.SnapshotPermissions;
    if (info.size < @as(i64, header_bytes + checksum_bytes)) return error.SnapshotLength;
    const file_size: u64 = @intCast(info.size);
    if (expected_size) |want| {
        if (file_size != want) return error.SnapshotLength;
    }
    assert(info.nlink == 1);
    assert(info.mode & 0o077 == 0);
    return file_size;
}

fn write_and_hash(file: File, hasher: *c.Blake, bytes: []const u8) Error!void {
    assert(c.Blake.digest_length == checksum_bytes);
    if (bytes.len == 0) return;
    hasher.update(bytes);
    file.writeAll(bytes) catch return error.SnapshotIo;
    assert(bytes.len > 0);
}

fn read_and_hash(file: File, hasher: *c.Blake, dst: []u8) Error!void {
    assert(c.Blake.digest_length == checksum_bytes);
    if (dst.len == 0) return;
    const got = file.readAll(dst) catch return error.SnapshotIo;
    if (got != dst.len) return error.SnapshotLength;
    hasher.update(dst);
    assert(got == dst.len);
}

fn count_non_empty(table: []const Cell) u32 {
    assert(table.len <= std.math.maxInt(u32));
    var count: u32 = 0;
    for (table) |*cell| {
        if (cell.tag != .empty) count += 1;
    }
    assert(count <= table.len);
    return count;
}

fn write_sparse_table(
    file: File,
    hasher: *c.Blake,
    table: []const Cell,
    expected_non_empty: u32,
) Error!void {
    assert(table.len <= std.math.maxInt(u32));
    var buf: [batch_cells * sparse_entry_bytes]u8 = undefined;
    var pos: usize = 0;
    var written: u32 = 0;
    for (table, 0..) |*cell, slot| {
        if (cell.tag == .empty) continue;
        std.mem.writeInt(u32, buf[pos..][0..4], @intCast(slot), .little);
        @memcpy(buf[pos + 4 ..][0..@sizeOf(Cell)], std.mem.asBytes(cell));
        pos += sparse_entry_bytes;
        written += 1;
        if (pos == buf.len) {
            try write_and_hash(file, hasher, buf[0..pos]);
            pos = 0;
        }
    }
    if (pos > 0) try write_and_hash(file, hasher, buf[0..pos]);
    assert(written == expected_non_empty);
}

fn write_scripts_stream(file: File, hasher: *c.Blake, scripts: []const u8) Error!void {
    assert(scripts.len <= std.math.maxInt(u32));
    var offset: usize = 0;
    while (offset < scripts.len) {
        const end = @min(scripts.len, offset + script_chunk_bytes);
        try write_and_hash(file, hasher, scripts[offset..end]);
        offset = end;
    }
    assert(offset == scripts.len);
}

fn read_sparse_table(
    file: File,
    hasher: *c.Blake,
    table: []Cell,
    non_empty: u32,
) Error!u32 {
    assert(table.len <= std.math.maxInt(u32));
    assert(non_empty <= table.len);
    var buf: [batch_cells * sparse_entry_bytes]u8 = undefined;
    var remaining: u32 = non_empty;
    var has_prev = false;
    var prev_slot: u32 = 0;
    var present_count: u32 = 0;
    while (remaining > 0) {
        const take: u32 = @min(remaining, batch_cells);
        const slice = buf[0 .. @as(usize, take) * sparse_entry_bytes];
        try read_and_hash(file, hasher, slice);
        for (0..take) |i| {
            const rec = slice[i * sparse_entry_bytes ..][0..sparse_entry_bytes];
            const slot = std.mem.readInt(u32, rec[0..4], .little);
            if (slot >= table.len or (has_prev and slot <= prev_slot)) {
                return error.CorruptSnapshot;
            }
            const raw_tag = rec[4 + cell_tag_offset];
            if (raw_tag == tag_present_byte) {
                present_count += 1;
            } else if (raw_tag != tag_erased_byte) {
                return error.CorruptSnapshot;
            }
            @memcpy(std.mem.asBytes(&table[slot]), rec[4..sparse_entry_bytes]);
            prev_slot = slot;
            has_prev = true;
        }
        remaining -= take;
    }
    return present_count;
}

fn read_scripts_stream(file: File, hasher: *c.Blake, dst: []u8) Error!void {
    assert(dst.len <= std.math.maxInt(u32));
    var offset: usize = 0;
    while (offset < dst.len) {
        const end = @min(dst.len, offset + script_chunk_bytes);
        try read_and_hash(file, hasher, dst[offset..end]);
        offset = end;
    }
    assert(offset == dst.len);
}

fn verify_trailer(file: File, hasher: *c.Blake) Error!void {
    var stored: [checksum_bytes]u8 = undefined;
    const got = file.readAll(&stored) catch return error.SnapshotIo;
    if (got != stored.len) return error.SnapshotLength;
    var extra: [1]u8 = undefined;
    const trailing = file.read(&extra) catch return error.SnapshotIo;
    if (trailing != 0) return error.SnapshotLength;
    var computed: [checksum_bytes]u8 = undefined;
    hasher.final(&computed);
    if (!std.crypto.timing_safe.eql([checksum_bytes]u8, stored, computed)) {
        return error.ChecksumMismatch;
    }
    assert(got == checksum_bytes);
    assert(trailing == 0);
}

fn write_undo_window(file: File, hasher: *c.Blake, undo: anytype) Error!void {
    const frames = undo.retained_blocks();
    const total_writes = undo.retained_writes();
    assert(frames <= window.depth_max);
    assert(total_writes <= undo.writes.len);
    if (frames == 0) {
        assert(total_writes == 0);
        return;
    }
    var write_offset: u32 = 0;
    for (0..frames) |i| {
        const slot = undo.logical_slot(@intCast(i));
        var meta = undo.meta[slot];
        meta.write_start = write_offset;
        write_offset += meta.write_count;
        try write_and_hash(file, hasher, std.mem.asBytes(&meta));
    }
    assert(write_offset == total_writes);
    for (0..frames) |i| {
        const slot = undo.logical_slot(@intCast(i));
        try write_and_hash(file, hasher, std.mem.asBytes(&undo.states[slot]));
    }
    const cap = undo.writes.len;
    for (0..frames) |i| {
        const slot = undo.logical_slot(@intCast(i));
        const meta = &undo.meta[slot];
        if (meta.write_count == 0) continue;
        const start: usize = @intCast(meta.write_start);
        const count: usize = @intCast(meta.write_count);
        const first = @min(count, cap - start);
        try write_and_hash(file, hasher, std.mem.sliceAsBytes(undo.writes[start..][0..first]));
        if (first < count) {
            const rest = count - first;
            try write_and_hash(file, hasher, std.mem.sliceAsBytes(undo.writes[0..rest]));
        }
    }
}

fn read_undo_window(
    file: File,
    hasher: *c.Blake,
    dst_undo: anytype,
    frames: u32,
    writes: u32,
) Error!void {
    assert(frames <= window.depth_max);
    assert(writes <= dst_undo.writes.len);
    dst_undo.reset();
    if (frames == 0) {
        assert(writes == 0);
        return;
    }
    try read_and_hash(file, hasher, std.mem.sliceAsBytes(dst_undo.meta[0..frames]));
    for (0..frames) |i| {
        try read_and_hash(file, hasher, std.mem.asBytes(&dst_undo.states[i]));
    }
    const write_bytes = std.mem.sliceAsBytes(dst_undo.writes[0..writes]);
    var offset: usize = 0;
    while (offset < write_bytes.len) {
        const end = @min(write_bytes.len, offset + script_chunk_bytes);
        try read_and_hash(file, hasher, write_bytes[offset..end]);
        offset = end;
    }
    dst_undo.frame_head = 0;
    dst_undo.frame_len = frames;
    dst_undo.write_head = 0;
    dst_undo.write_len = writes;
    assert(dst_undo.frame_len == frames);
    assert(dst_undo.write_len == writes);
}

fn write_payload(
    file: File,
    header: *const Header,
    head: *const ledger.State,
    subtree_store: anytype,
    index: *const idx.Index,
    undo: anytype,
) Error!void {
    var header_raw: [header_bytes]u8 = undefined;
    encode_header(header, &header_raw);
    var hasher = c.hash_init(checksum_personal);
    try write_and_hash(file, &hasher, &header_raw);
    try write_and_hash(file, &hasher, std.mem.asBytes(head));
    for (0..3) |pool_idx| {
        const count = header.subtree_counts[pool_idx];
        assert(count <= subtree_store.entries[pool_idx].len);
        const entries = subtree_store.entries[pool_idx][0..count];
        try write_and_hash(file, &hasher, std.mem.sliceAsBytes(entries));
    }
    try write_sparse_table(file, &hasher, index.table, header.non_empty);
    try write_scripts_stream(file, &hasher, index.scripts[0..header.used]);
    try write_undo_window(file, &hasher, undo);
    var digest: [checksum_bytes]u8 = undefined;
    hasher.final(&digest);
    file.writeAll(&digest) catch return error.SnapshotIo;
    assert(digest.len == checksum_bytes);
}

/// Atomically persists a verified quiescent node snapshot to `dir`.
pub fn save(
    dir: Dir,
    binding: Binding,
    provenance: Provenance,
    head: *const ledger.State,
    subtree_store: anytype,
    index: *const idx.Index,
    undo: anytype,
    session: journal.JournalId,
    save_seq: u64,
) Error!void {
    if (index.state == .preparing) return error.NotQuiescent;
    if (head.chain.network != binding.network or head.modern != binding.modern) {
        return error.SnapshotBinding;
    }
    if (head.chain.height != binding.tip_height or
        !std.mem.eql(u8, &head.chain.tip, &binding.tip_hash))
    {
        return error.SnapshotBinding;
    }
    if (index.used > index.scripts.len or index.live > index.table.len) {
        return error.CorruptSnapshot;
    }
    const non_empty = count_non_empty(index.table);
    if (index.live > non_empty) return error.CorruptSnapshot;
    const undo_frames = undo.retained_blocks();
    const undo_writes = undo.retained_writes();
    if (undo_frames > window.depth_max or undo_writes > undo.writes.len) {
        return error.CorruptSnapshot;
    }
    const header: Header = .{
        .binding = binding,
        .provenance = provenance,
        .cells = @intCast(index.table.len),
        .non_empty = non_empty,
        .live = index.live,
        .used = index.used,
        .subtree_counts = subtree_store.counts,
        .state_bytes = @sizeOf(ledger.State),
        .cell_bytes = @sizeOf(Cell),
        .subtree_entry_bytes = @sizeOf(subtrees.Entry),
        .undo_frames = undo_frames,
        .undo_writes = undo_writes,
        .frame_meta_bytes = @sizeOf(window.FrameMeta),
        .write_entry_bytes = @sizeOf(window.Write),
        .layout_hash = layout_fingerprint(),
    };
    const want_size = expected_file_size(&header) orelse return error.CorruptSnapshot;
    var path_buf: [64]u8 = undefined;
    const path = filename(binding.journal_id, &path_buf);
    var tmp_buf: [64]u8 = undefined;
    const temp = temp_filename(session, binding, save_seq, &tmp_buf);
    assert(!std.mem.eql(u8, temp, path));

    const file = dir.createFileZ(temp, .{ .exclusive = true, .mode = 0o600 }) catch
        return error.SnapshotIo;
    defer file.close();
    errdefer dir.deleteFileZ(temp) catch {};

    try write_payload(file, &header, head, subtree_store, index, undo);
    _ = try check_file_stat(file, want_size);
    file.sync() catch return error.SnapshotIo;
    p.renameatZ(dir.fd, temp, dir.fd, path) catch return error.SnapshotIo;
    p.fsync(dir.fd) catch return error.SnapshotIo;
    assert(header.cells == index.table.len);
}

fn validate_restored_state(
    binding: Binding,
    head: *const ledger.State,
    subtree_store: anytype,
) Error!void {
    head.check_context() catch return error.CorruptSnapshot;
    if (head.chain.network != binding.network or head.modern != binding.modern) {
        return error.SnapshotBinding;
    }
    if (head.chain.height != binding.tip_height or
        !std.mem.eql(u8, &head.chain.tip, &binding.tip_hash))
    {
        return error.SnapshotBinding;
    }
    try subtree_store.check(head.notes.sizes(), binding.tip_height);
    assert(head.chain.height == binding.tip_height);
    assert(head.chain.network == binding.network);
}

fn open_snapshot_file(dir: Dir, path: [:0]const u8) Error!File {
    assert(path.len == filename_len);
    const fd = p.openatZ(dir.fd, path, .{
        .ACCMODE = .RDONLY,
        .NONBLOCK = true,
        .CLOEXEC = true,
        .NOFOLLOW = true,
    }, 0) catch |err| switch (err) {
        error.FileNotFound => return error.FileNotFound,
        error.SymLinkLoop => return error.SymLinkLoop,
        else => return error.SnapshotIo,
    };
    const file = File{ .handle = fd };
    assert(file.handle >= 0);
    return file;
}

fn finalize_loaded_index(
    loaded: *idx.Index,
    header: *const Header,
    generation: u64,
) Error!void {
    const next_gen = std.math.add(u64, generation, 1 + @as(u64, header.binding.tip_height)) catch
        return error.CorruptSnapshot;
    loaded.live = header.live;
    loaded.used = header.used;
    loaded.stamp = .{ .generation = next_gen, .tip = header.binding.tip_hash };
    loaded.state = .idle;
    loaded.changed = 0;
    loaded.pending_live = header.live;
    loaded.pending_used = header.used;
    loaded.prior = loaded.stamp;
    loaded.prior_live = header.live;
    loaded.prior_used = header.used;
    loaded.usage = null;
    assert(loaded.live == header.live);
    assert(loaded.used == header.used);
}

/// Fail-closed load of an authenticated snapshot matching `binding`.
/// On ANY error, caller must discard partially populated buffers and replay from genesis.
pub fn load(
    dir: Dir,
    binding: Binding,
    allow_fast_sync: bool,
    dst_head: *ledger.State,
    dst_subtrees: anytype,
    backing: anytype,
    dst_index: *idx.Index,
    dst_undo: anytype,
    generation: u64,
) Error!Provenance {
    var path_buf: [64]u8 = undefined;
    const path = filename(binding.journal_id, &path_buf);
    const file = try open_snapshot_file(dir, path);
    defer file.close();
    const file_size = try check_file_stat(file, null);

    var header_raw: [header_bytes]u8 = undefined;
    var hasher = c.hash_init(checksum_personal);
    try read_and_hash(file, &hasher, &header_raw);
    const header = try decode_header(&header_raw, binding, allow_fast_sync);
    const max_cells: u32 = @intCast(backing.table.len);
    if (!resize.is_valid_cells(header.cells, max_cells)) return error.IndexCapacity;
    if (header.used > backing.scripts.len) return error.ScriptCapacity;
    if (header.undo_writes > dst_undo.writes.len) return error.CorruptSnapshot;
    for (0..3) |pool_idx| {
        if (header.subtree_counts[pool_idx] > dst_subtrees.entries[pool_idx].len) {
            return error.SubtreeMismatch;
        }
    }
    const want_size = expected_file_size(&header) orelse return error.CorruptSnapshot;
    if (file_size != want_size) return error.SnapshotLength;

    try read_and_hash(file, &hasher, std.mem.asBytes(dst_head));
    dst_subtrees.reset();
    for (0..3) |pool_idx| {
        const count = header.subtree_counts[pool_idx];
        dst_subtrees.counts[pool_idx] = count;
        const entries = dst_subtrees.entries[pool_idx][0..count];
        try read_and_hash(file, &hasher, std.mem.sliceAsBytes(entries));
    }

    var loaded = try resize.init_prefix(backing, binding.tip_hash, header.cells);
    const present = try read_sparse_table(file, &hasher, loaded.table, header.non_empty);
    try read_scripts_stream(file, &hasher, loaded.scripts[0..header.used]);
    try read_undo_window(file, &hasher, dst_undo, header.undo_frames, header.undo_writes);
    try verify_trailer(file, &hasher);
    if (present != header.live) return error.CorruptSnapshot;
    try validate_restored_state(binding, dst_head, dst_subtrees);
    try finalize_loaded_index(&loaded, &header, generation);
    if (!dst_undo.validate_restored(&loaded, dst_head)) return error.CorruptSnapshot;
    dst_index.* = loaded;
    assert(dst_index.live == header.live);
    assert(dst_index.used == header.used);
    return header.provenance;
}

/// Best-effort removal of a stale snapshot sidecar (e.g. after rollback).
pub fn remove(dir: Dir, journal_id: journal.JournalId) void {
    var path_buf: [64]u8 = undefined;
    const path = filename(journal_id, &path_buf);
    assert(path.len == filename_len);
    dir.deleteFileZ(path) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return,
    };
    p.fsync(dir.fd) catch {};
    assert(journal_id.len == 16);
}

test {
    _ = @import("state_checkpoint_test.zig");
}
