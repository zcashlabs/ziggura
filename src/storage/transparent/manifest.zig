//! Atomic manifest (`manifest.bin`) and cut-aligned verbatim live arena snapshot (`live.snap`)
//! for crash-safe transparent index persistence and fast restart.
//!
//! Single commit point discipline:
//! - Every segment, finalized `txid.log` prefix, and cut-aligned verbatim live snapshot is
//!   written and synced before `manifest.bin` is atomically replaced via `DirStore`.
//! - The snapshot MUST represent exact `cut_height` (verified via `cut_hash`, `cut_tx_ord`,
//!   `journal_id`, `network`, `layout_hash`, and streaming BLAKE2b-256 digest).
//! - On open, any file not named by the verified manifest (e.g. `.tmp` or orphaned segments)
//!   is deleted cleanly. Any corruption or binding mismatch fails closed to trigger clean rebuild.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const journal = @import("../journal.zig");
const t = @import("types.zig");
const live = @import("live.zig");
const seg = @import("segment.zig");
const dir_store = @import("dir_store.zig");

pub const manifest_filename = "manifest.bin";
pub const snapshot_filename = "live.snap";
pub const txid_log_filename = "txid.log";

/// Deterministic cut-height-versioned snapshot filename (`live-XXXXXXXXXX.snap`) so writing a
/// newer snapshot never overwrites the prior committed manifest's recovery point before commit.
pub fn snapshot_filename_for(cut_height: u32, buf: *[32]u8) []const u8 {
    const out = std.fmt.bufPrint(buf, "live-{d:0>10}.snap", .{cut_height}) catch unreachable;
    assert(out.len == 20);
    assert(dir_store.is_owned_filename(out));
    return out;
}

const manifest_magic = [8]u8{ 'Z', 'I', 'G', 'T', 'M', 'A', 'N', '1' };
const snapshot_magic = [8]u8{ 'Z', 'I', 'G', 'T', 'L', 'S', 'N', '1' };
const manifest_version: u32 = 1;
const snapshot_version: u32 = 1;
const manifest_personal: [16]u8 = "ZigguraTrMan0001".*;
const snapshot_personal: [16]u8 = "ZigguraTrSnp0001".*;
const layout_personal: [16]u8 = "ZigguraTrLay0001".*;

pub const manifest_header_bytes: usize = 160;
pub const segment_meta_bytes: usize = 64;
pub const snapshot_header_bytes: usize = 192;
pub const digest_bytes: usize = 32;

pub const SegmentMeta = extern struct {
    id: u64,
    start_height: u32,
    end_height: u32,
    start_tx_ord: u32,
    end_tx_ord: u32,
    file_size: u32,
    level: u8,
    _pad: [3]u8 = @splat(0),
    digest: c.Hash,
};

pub const Manifest = struct {
    network: rules.Network,
    spent_enabled: bool,
    journal_id: journal.JournalId,
    cut_height: u32,
    cut_hash: c.Hash,
    cut_tx_ord: u32,
    finalized_txid_bytes: u64,
    next_segment_id: u64,
    snapshot_digest: c.Hash,
    segment_count: u32,
    segments: [t.max_segments]SegmentMeta,
};

comptime {
    assert(@sizeOf(SegmentMeta) == segment_meta_bytes);
    assert(manifest_header_bytes == 160);
    assert(snapshot_header_bytes == 192);
    assert(digest_bytes == 32);
}

/// Computes a deterministic layout hash covering `LiveCoin`, `LiveAddr`, and head capacities
/// so a verbatim arena image can never be loaded into an incompatible layout.
pub fn compute_layout_hash(op_buckets: u32, addr_buckets: u32) c.Hash {
    assert(std.math.isPowerOfTwo(op_buckets));
    assert(std.math.isPowerOfTwo(addr_buckets));
    var buf: [32]u8 = undefined;
    std.mem.writeInt(u32, buf[0..4], @sizeOf(t.LiveCoin), .little);
    std.mem.writeInt(u32, buf[4..8], @alignOf(t.LiveCoin), .little);
    std.mem.writeInt(u32, buf[8..12], @sizeOf(t.LiveAddr), .little);
    std.mem.writeInt(u32, buf[12..16], @alignOf(t.LiveAddr), .little);
    std.mem.writeInt(u32, buf[16..20], op_buckets, .little);
    std.mem.writeInt(u32, buf[20..24], addr_buckets, .little);
    std.mem.writeInt(u32, buf[24..28], @offsetOf(t.LiveCoin, "value_and_tag"), .little);
    std.mem.writeInt(u32, buf[28..32], @offsetOf(t.LiveAddr, "utxo_count"), .little);
    return c.digest(&layout_personal, .{&buf});
}

/// Computes exact serialized size of a cut-aligned verbatim live arena snapshot.
pub fn snapshot_encoded_len(arena: *const live.LiveArena) t.Error!usize {
    assert(arena.coin_used <= arena.coins.len);
    assert(arena.addr_used <= arena.addrs.len);
    const op_b = arena.op_heads.len * @sizeOf(u32);
    const ad_b = arena.addr_heads.len * @sizeOf(u32);
    const c_b = @as(u64, arena.coin_used) * @sizeOf(t.LiveCoin);
    const a_b = @as(u64, arena.addr_used) * @sizeOf(t.LiveAddr);
    const total = @as(u64, snapshot_header_bytes) + op_b + ad_b + c_b + a_b + digest_bytes;
    if (total > std.math.maxInt(usize)) return error.CapacityExceeded;
    return @intCast(total);
}

/// Streams `arena` verbatim directly to `store` (zero `io_buf` copy) at exact finalized
/// boundary `(cut_height, cut_hash, cut_tx_ord)`, returning its BLAKE2b-256 digest.
pub fn write_snapshot(
    store: anytype,
    arena: *const live.LiveArena,
    network: rules.Network,
    journal_id: journal.JournalId,
    cut_height: u32,
    cut_hash: c.Hash,
    cut_tx_ord: u32,
) t.Error!c.Hash {
    assert(arena.coin_live <= arena.coin_used);
    assert(arena.addr_live <= arena.addr_used);
    var hdr: [snapshot_header_bytes]u8 = undefined;
    fill_snapshot_header(&hdr, arena, network, journal_id, cut_height, cut_hash, cut_tx_ord);
    const op_raw = std.mem.sliceAsBytes(arena.op_heads);
    const ad_raw = std.mem.sliceAsBytes(arena.addr_heads);
    const coin_raw = std.mem.sliceAsBytes(arena.coins[0..arena.coin_used]);
    const addr_raw = std.mem.sliceAsBytes(arena.addrs[0..arena.addr_used]);

    var hasher = c.Blake.init(.{ .context = snapshot_personal });
    hasher.update(&hdr);
    hasher.update(op_raw);
    hasher.update(ad_raw);
    hasher.update(coin_raw);
    hasher.update(addr_raw);
    var digest: c.Hash = undefined;
    hasher.final(&digest);

    var snap_buf: [32]u8 = undefined;
    const snap_name = snapshot_filename_for(cut_height, &snap_buf);
    const slices = [_][]const u8{ &hdr, op_raw, ad_raw, coin_raw, addr_raw, &digest };
    try store.write_atomic_slices(snap_name, &slices);
    return digest;
}

/// Streams and authenticates `live-{cut_height}.snap` directly into `arena` (zero `io_buf` copy).
/// Clears `arena` on any read or digest failure so partial loads are never visible.
pub fn read_snapshot(
    store: anytype,
    expected_net: rules.Network,
    expected_journal: journal.JournalId,
    expected_height: u32,
    expected_hash: c.Hash,
    expected_tx_ord: u32,
    expected_digest: c.Hash,
    arena: *live.LiveArena,
) t.Error!void {
    assert(arena.op_heads.len > 0 and arena.addr_heads.len > 0);
    var snap_buf: [32]u8 = undefined;
    const snap_name = snapshot_filename_for(expected_height, &snap_buf);
    var hdr: [snapshot_header_bytes]u8 = undefined;
    const got = try store.read_range(snap_name, 0, &hdr);
    if (got != snapshot_header_bytes) return error.CorruptIndex;
    const counts = try validate_snapshot_header(
        &hdr,
        expected_net,
        expected_journal,
        expected_height,
        expected_hash,
        expected_tx_ord,
        arena,
    );

    errdefer arena.clear();
    var hdr_copy: [snapshot_header_bytes]u8 = undefined;
    var stored_digest: c.Hash = undefined;
    const op_raw = std.mem.sliceAsBytes(arena.op_heads);
    const ad_raw = std.mem.sliceAsBytes(arena.addr_heads);
    const coin_raw = std.mem.sliceAsBytes(arena.coins[0..counts.coin_used]);
    const addr_raw = std.mem.sliceAsBytes(arena.addrs[0..counts.addr_used]);
    const slices = [_][]u8{ &hdr_copy, op_raw, ad_raw, coin_raw, addr_raw, &stored_digest };
    try store.read_into_slices(snap_name, &slices);

    var hasher = c.Blake.init(.{ .context = snapshot_personal });
    hasher.update(&hdr_copy);
    hasher.update(op_raw);
    hasher.update(ad_raw);
    hasher.update(coin_raw);
    hasher.update(addr_raw);
    var computed: c.Hash = undefined;
    hasher.final(&computed);
    if (!std.mem.eql(u8, &stored_digest, &computed)) return error.CorruptIndex;
    if (!std.mem.eql(u8, &stored_digest, &expected_digest)) return error.CorruptIndex;

    apply_snapshot_scalars(&hdr_copy, counts, arena);
    assert(arena.coin_live <= arena.coin_used);
}

fn fill_snapshot_header(
    hdr: *[snapshot_header_bytes]u8,
    arena: *const live.LiveArena,
    network: rules.Network,
    journal_id: journal.JournalId,
    cut_height: u32,
    cut_hash: c.Hash,
    cut_tx_ord: u32,
) void {
    assert(arena.coin_live <= arena.coin_used);
    assert(arena.addr_live <= arena.addr_used);
    const layout_hash = compute_layout_hash(
        @intCast(arena.op_heads.len),
        @intCast(arena.addr_heads.len),
    );
    @memset(hdr, 0);
    @memcpy(hdr[0..8], &snapshot_magic);
    std.mem.writeInt(u32, hdr[8..12], snapshot_version, .little);
    hdr[12] = seg.network_code(network);
    @memcpy(hdr[16..32], &journal_id);
    std.mem.writeInt(u32, hdr[32..36], cut_height, .little);
    std.mem.writeInt(u32, hdr[36..40], cut_tx_ord, .little);
    @memcpy(hdr[40..72], &cut_hash);
    @memcpy(hdr[72..104], &layout_hash);
    std.mem.writeInt(u64, hdr[104..112], arena.salt, .little);
    std.mem.writeInt(u32, hdr[112..116], @intCast(arena.op_heads.len), .little);
    std.mem.writeInt(u32, hdr[116..120], @intCast(arena.addr_heads.len), .little);
    std.mem.writeInt(u32, hdr[120..124], arena.coin_used, .little);
    std.mem.writeInt(u32, hdr[124..128], arena.coin_live, .little);
    std.mem.writeInt(u32, hdr[128..132], arena.coin_free, .little);
    std.mem.writeInt(u32, hdr[132..136], arena.addr_used, .little);
    std.mem.writeInt(u32, hdr[136..140], arena.addr_live, .little);
    std.mem.writeInt(u32, hdr[140..144], arena.addr_free, .little);
    std.mem.writeInt(u32, hdr[144..148], arena.unaddressed_count, .little);
    std.mem.writeInt(u64, hdr[152..160], arena.unaddressed_balance, .little);
    std.mem.writeInt(u64, hdr[160..168], arena.total_live_balance, .little);
}

const SnapshotCounts = struct {
    coin_used: u32,
    coin_live: u32,
    addr_used: u32,
    addr_live: u32,
};

fn validate_snapshot_header(
    hdr: *const [snapshot_header_bytes]u8,
    expected_net: rules.Network,
    expected_journal: journal.JournalId,
    expected_height: u32,
    expected_hash: c.Hash,
    expected_tx_ord: u32,
    arena: *const live.LiveArena,
) t.Error!SnapshotCounts {
    assert(arena.op_heads.len > 0 and arena.addr_heads.len > 0);
    if (!std.mem.eql(u8, hdr[0..8], &snapshot_magic)) return error.CorruptIndex;
    if (std.mem.readInt(u32, hdr[8..12], .little) != snapshot_version) return error.CorruptIndex;
    if ((try seg.decode_network(hdr[12])) != expected_net) return error.CorruptIndex;
    if (!std.mem.eql(u8, hdr[16..32], &expected_journal)) return error.CorruptIndex;
    if (std.mem.readInt(u32, hdr[32..36], .little) != expected_height) return error.CorruptIndex;
    if (std.mem.readInt(u32, hdr[36..40], .little) != expected_tx_ord) return error.CorruptIndex;
    if (!std.mem.eql(u8, hdr[40..72], &expected_hash)) return error.CorruptIndex;

    const op_b = std.mem.readInt(u32, hdr[112..116], .little);
    const ad_b = std.mem.readInt(u32, hdr[116..120], .little);
    if (op_b != arena.op_heads.len or ad_b != arena.addr_heads.len) return error.CorruptIndex;
    const want_layout = compute_layout_hash(op_b, ad_b);
    if (!std.mem.eql(u8, hdr[72..104], &want_layout)) return error.CorruptIndex;

    const coin_used = std.mem.readInt(u32, hdr[120..124], .little);
    const coin_live = std.mem.readInt(u32, hdr[124..128], .little);
    const addr_used = std.mem.readInt(u32, hdr[132..136], .little);
    const addr_live = std.mem.readInt(u32, hdr[136..140], .little);
    if (coin_used > arena.coins.len or coin_live > coin_used) return error.CorruptIndex;
    if (addr_used > arena.addrs.len or addr_live > addr_used) return error.CorruptIndex;
    assert(coin_used <= arena.coins.len);
    return .{
        .coin_used = coin_used,
        .coin_live = coin_live,
        .addr_used = addr_used,
        .addr_live = addr_live,
    };
}

fn apply_snapshot_scalars(
    hdr: *const [snapshot_header_bytes]u8,
    counts: SnapshotCounts,
    arena: *live.LiveArena,
) void {
    assert(counts.coin_live <= counts.coin_used);
    assert(counts.addr_live <= counts.addr_used);
    arena.salt = std.mem.readInt(u64, hdr[104..112], .little);
    arena.coin_used = counts.coin_used;
    arena.coin_live = counts.coin_live;
    arena.coin_free = std.mem.readInt(u32, hdr[128..132], .little);
    arena.addr_used = counts.addr_used;
    arena.addr_live = counts.addr_live;
    arena.addr_free = std.mem.readInt(u32, hdr[140..144], .little);
    arena.unaddressed_count = std.mem.readInt(u32, hdr[144..148], .little);
    arena.unaddressed_balance = std.mem.readInt(u64, hdr[152..160], .little);
    arena.total_live_balance = std.mem.readInt(u64, hdr[160..168], .little);
}

/// Serializes `arena` verbatim at exact finalized boundary `(cut_height, cut_hash, cut_tx_ord)`.
pub fn encode_snapshot(
    arena: *const live.LiveArena,
    network: rules.Network,
    journal_id: journal.JournalId,
    cut_height: u32,
    cut_hash: c.Hash,
    cut_tx_ord: u32,
    dst: []u8,
) t.Error!struct { bytes: []const u8, digest: c.Hash } {
    const total = try snapshot_encoded_len(arena);
    if (total > dst.len) return error.BufferTooSmall;
    fill_snapshot_header(
        dst[0..snapshot_header_bytes],
        arena,
        network,
        journal_id,
        cut_height,
        cut_hash,
        cut_tx_ord,
    );
    var pos: usize = snapshot_header_bytes;
    pos = copy_slice(u32, arena.op_heads, dst, pos);
    pos = copy_slice(u32, arena.addr_heads, dst, pos);
    pos = copy_slice(t.LiveCoin, arena.coins[0..arena.coin_used], dst, pos);
    pos = copy_slice(t.LiveAddr, arena.addrs[0..arena.addr_used], dst, pos);
    const digest = blake_digest(&snapshot_personal, dst[0..pos]);
    @memcpy(dst[pos..][0..digest_bytes], &digest);
    assert(pos + digest_bytes == total);
    assert(arena.coin_live <= arena.coin_used);
    return .{ .bytes = dst[0..total], .digest = digest };
}

/// Loads and verifies a verbatim live snapshot directly into `arena`.
pub fn decode_snapshot(
    bytes: []const u8,
    expected_net: rules.Network,
    expected_journal: journal.JournalId,
    expected_height: u32,
    expected_hash: c.Hash,
    expected_tx_ord: u32,
    expected_digest: c.Hash,
    arena: *live.LiveArena,
) t.Error!void {
    if (bytes.len < snapshot_header_bytes + digest_bytes) return error.CorruptIndex;
    const body_end = bytes.len - digest_bytes;
    const stored: c.Hash = bytes[body_end..][0..digest_bytes].*;
    const computed = blake_digest(&snapshot_personal, bytes[0..body_end]);
    if (!std.mem.eql(u8, &stored, &computed)) return error.CorruptIndex;
    if (!std.mem.eql(u8, &stored, &expected_digest)) return error.CorruptIndex;

    const hdr = bytes[0..snapshot_header_bytes];
    const counts = try validate_snapshot_header(
        hdr,
        expected_net,
        expected_journal,
        expected_height,
        expected_hash,
        expected_tx_ord,
        arena,
    );

    var pos: usize = snapshot_header_bytes;
    const expected_body = pos +
        arena.op_heads.len * @sizeOf(u32) +
        arena.addr_heads.len * @sizeOf(u32) +
        @as(usize, counts.coin_used) * @sizeOf(t.LiveCoin) +
        @as(usize, counts.addr_used) * @sizeOf(t.LiveAddr);
    if (expected_body != body_end) return error.CorruptIndex;

    pos = load_slice(u32, arena.op_heads, bytes, pos);
    pos = load_slice(u32, arena.addr_heads, bytes, pos);
    pos = load_slice(t.LiveCoin, arena.coins[0..counts.coin_used], bytes, pos);
    pos = load_slice(t.LiveAddr, arena.addrs[0..counts.addr_used], bytes, pos);
    assert(pos == body_end);
    apply_snapshot_scalars(hdr, counts, arena);
    assert(arena.coin_live <= arena.coin_used);
}

/// Encodes `Manifest` into `dst` with trailing BLAKE2b-256 digest.
pub fn encode_manifest(m: *const Manifest, dst: []u8) t.Error![]const u8 {
    assert(m.segment_count <= t.max_segments);
    const total = manifest_header_bytes +
        @as(usize, m.segment_count) * segment_meta_bytes + digest_bytes;
    if (total > dst.len) return error.BufferTooSmall;
    var hdr = dst[0..manifest_header_bytes];
    @memset(hdr, 0);
    @memcpy(hdr[0..8], &manifest_magic);
    std.mem.writeInt(u32, hdr[8..12], manifest_version, .little);
    hdr[12] = seg.network_code(m.network);
    hdr[13] = if (m.spent_enabled) 1 else 0;
    @memcpy(hdr[16..32], &m.journal_id);
    std.mem.writeInt(u32, hdr[32..36], m.cut_height, .little);
    std.mem.writeInt(u32, hdr[36..40], m.cut_tx_ord, .little);
    @memcpy(hdr[40..72], &m.cut_hash);
    std.mem.writeInt(u64, hdr[72..80], m.finalized_txid_bytes, .little);
    std.mem.writeInt(u64, hdr[80..88], m.next_segment_id, .little);
    @memcpy(hdr[88..120], &m.snapshot_digest);
    std.mem.writeInt(u32, hdr[120..124], m.segment_count, .little);

    var pos: usize = manifest_header_bytes;
    for (m.segments[0..m.segment_count]) |item| {
        const raw = std.mem.asBytes(&item);
        @memcpy(dst[pos..][0..segment_meta_bytes], raw);
        pos += segment_meta_bytes;
    }
    const digest = blake_digest(&manifest_personal, dst[0..pos]);
    @memcpy(dst[pos..][0..digest_bytes], &digest);
    assert(pos + digest_bytes == total);
    return dst[0..total];
}

/// Decodes and verifies a serialized `Manifest` into `out` (zero-stack return).
pub fn decode_manifest(
    bytes: []const u8,
    expected_net: rules.Network,
    expected_journal: journal.JournalId,
    out: *Manifest,
) t.Error!void {
    if (bytes.len < manifest_header_bytes + digest_bytes) return error.CorruptIndex;
    const body_end = bytes.len - digest_bytes;
    const stored: c.Hash = bytes[body_end..][0..digest_bytes].*;
    const computed = blake_digest(&manifest_personal, bytes[0..body_end]);
    if (!std.mem.eql(u8, &stored, &computed)) return error.CorruptIndex;

    const hdr = bytes[0..manifest_header_bytes];
    if (!std.mem.eql(u8, hdr[0..8], &manifest_magic)) return error.CorruptIndex;
    if (std.mem.readInt(u32, hdr[8..12], .little) != manifest_version) return error.CorruptIndex;
    const net = try seg.decode_network(hdr[12]);
    if (net != expected_net) return error.CorruptIndex;
    if (hdr[13] > 1) return error.CorruptIndex;
    if (!std.mem.eql(u8, hdr[16..32], &expected_journal)) return error.CorruptIndex;
    const seg_count = std.mem.readInt(u32, hdr[120..124], .little);
    if (seg_count > t.max_segments) return error.CorruptIndex;
    if (manifest_header_bytes + @as(usize, seg_count) * segment_meta_bytes != body_end) {
        return error.CorruptIndex;
    }

    out.network = net;
    out.spent_enabled = hdr[13] == 1;
    out.journal_id = hdr[16..32].*;
    out.cut_height = std.mem.readInt(u32, hdr[32..36], .little);
    out.cut_tx_ord = std.mem.readInt(u32, hdr[36..40], .little);
    out.cut_hash = hdr[40..72].*;
    out.finalized_txid_bytes = std.mem.readInt(u64, hdr[72..80], .little);
    out.next_segment_id = std.mem.readInt(u64, hdr[80..88], .little);
    out.snapshot_digest = hdr[88..120].*;
    out.segment_count = seg_count;
    if (out.finalized_txid_bytes != @as(u64, out.cut_tx_ord) * 32) return error.CorruptIndex;

    var pos: usize = manifest_header_bytes;
    for (0..seg_count) |i| {
        @memcpy(std.mem.asBytes(&out.segments[i]), bytes[pos..][0..segment_meta_bytes]);
        if (out.segments[i].level >= t.max_compaction_levels) return error.CorruptIndex;
        pos += segment_meta_bytes;
    }
    assert(pos == body_end);
    assert(out.segment_count == seg_count);
}

/// Removes any index-owned directory file not named by `m` (orphaned `.tmp`, superseded
/// snapshots, or replaced segments). Never touches unrelated files in a shared directory.
pub fn prune_orphans(store: anytype, m: *const Manifest) t.Error!void {
    assert(m.segment_count <= t.max_segments);
    var names: [dir_store.max_fault_files][dir_store.max_name_bytes]u8 = undefined;
    var lens: [dir_store.max_fault_files]u8 = undefined;
    const total = try store.list_names(&names, &lens);
    var removed: u32 = 0;
    for (0..total) |i| {
        const name = names[i][0..lens[i]];
        if (!dir_store.is_owned_filename(name)) continue;
        if (is_referenced(m, name)) continue;
        try store.remove(name);
        removed += 1;
    }
    if (removed > 0) try store.sync_dir();
    assert(removed <= total);
}

fn is_referenced(m: *const Manifest, name: []const u8) bool {
    assert(name.len > 0);
    if (std.mem.eql(u8, name, manifest_filename)) return true;
    var snap_buf: [32]u8 = undefined;
    if (std.mem.eql(u8, name, snapshot_filename_for(m.cut_height, &snap_buf))) return true;
    if (std.mem.eql(u8, name, txid_log_filename)) return true;
    var seg_buf: [32]u8 = undefined;
    for (m.segments[0..m.segment_count]) |item| {
        const seg_name = seg.segment_filename(item.id, item.level, &seg_buf);
        if (std.mem.eql(u8, name, seg_name)) return true;
    }
    assert(m.segment_count <= t.max_segments);
    return false;
}

fn blake_digest(personal: *const [16]u8, body: []const u8) c.Hash {
    assert(body.len > 0);
    comptime assert(c.Blake.digest_length == digest_bytes);
    var hasher = c.Blake.init(.{ .context = personal.* });
    hasher.update(body);
    var out: c.Hash = undefined;
    hasher.final(&out);
    return out;
}

fn copy_slice(comptime T: type, src: []const T, dst: []u8, pos: usize) usize {
    const raw = std.mem.sliceAsBytes(src);
    assert(pos + raw.len <= dst.len);
    if (raw.len > 0) @memcpy(dst[pos..][0..raw.len], raw);
    assert(raw.len == src.len * @sizeOf(T));
    return pos + raw.len;
}

fn load_slice(comptime T: type, dst: []T, src: []const u8, pos: usize) usize {
    const raw = std.mem.sliceAsBytes(dst);
    assert(pos + raw.len <= src.len);
    if (raw.len > 0) @memcpy(raw, src[pos..][0..raw.len]);
    assert(raw.len == dst.len * @sizeOf(T));
    return pos + raw.len;
}
