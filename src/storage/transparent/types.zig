//! Fixed-layout data structures, bounds, and `MAP_NORESERVE`-friendly caller-owned slice
//! binding for Ziggura's optional transparent address & spent-outpoint index.
//!
//! All struct sizes and alignments are verified at comptime. `bind` carves non-overlapping
//! aligned slices from a caller-provided virtual reservation without touching tail pages.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const addr = @import("../../chain/root.zig").address;
const catalog = @import("../catalog.zig");

pub const none: u32 = 0; // 1-based slot index (`slot = idx + 1`); 0 = empty/end.
pub const unaddressed_slot: u32 = std.math.maxInt(u32);
pub const reorg_depth_max: u32 = 100;
pub const max_op_probes: u32 = 256;
pub const max_addr_probes: u32 = 256;
pub const max_segments: u32 = 256;
pub const max_compaction_levels: u32 = 4; // L0..L3 (supports > 2.5B events at 5:1 fan-in)
pub const compaction_fan_in: u32 = 5;
pub const max_level_segments: u32 = 4;
pub const max_query_addresses: u32 = 256;

/// Mainnet production defaults (virtual reservations via `MAP_NORESERVE`).
pub const default_op_buckets: u32 = 1 << 23; // 32 MiB heads
pub const default_addr_buckets: u32 = 1 << 22; // 16 MiB heads
pub const default_live_coins: u32 = 1 << 26; // 67.1M coins (2 GiB virtual)
pub const default_live_addrs: u32 = 1 << 25; // 33.5M live addrs (2 GiB virtual)
pub const default_mem_events: u32 = 1 << 23; // 8.38M in-RAM memtable events (400 MiB virtual)
pub const default_undo_entries: u32 = 1 << 20; // 1.04M logical undo entries (64 MiB virtual)
pub const default_blocks: u32 = 1 << 23; // 8.38M blocks
pub const default_tail_txids: u32 = 1 << 20; // 1.04M mutable-tail txids (32 MiB virtual)
pub const default_segment_cut_events: u32 = 1 << 22; // 4,194,304 events per L0 segment

pub const min_buckets: u32 = 4;
pub const max_buckets: u32 = 1 << 24;
pub const max_live_coins: u32 = 1 << 27;
pub const max_live_addrs: u32 = 1 << 26;
pub const max_mem_events: u32 = 1 << 25;
pub const max_undo_entries: u32 = 1 << 24;
pub const max_blocks: u32 = catalog.max_entries;
pub const max_tail_txids: u32 = 1 << 23;

pub const value_bits_mask: u64 = (@as(u64, 1) << 51) - 1;
pub const posting_debit_bit: u32 = 1 << 31;
pub const posting_io_mask: u32 = posting_debit_bit - 1;

pub const Error = error{
    InvalidConfig,
    BufferTooSmall,
    OverlappingStorage,
    CapacityExceeded,
    ProbeLimit,
    MissingOutpoint,
    DuplicateOutpoint,
    CatalogMismatch,
    MalformedBlock,
    CorruptIndex,
    IndexOutOfSync,
    IndexUnavailable,
    SpentIndexDisabled,
    ResponseTooLarge,
    UndoExhausted,
    DiskBudgetExceeded,
    StoreIo,
    NoSpace,
    NotFound,
};

/// Compact 32-byte live transparent coin in RAM.
/// Packs 51-bit zatoshi value (< 2.1e15 < 2^51) with a 13-bit txid fingerprint tag so
/// outpoint bucket walks perform ~1 exact `txid.log` verification read per spend.
pub const LiveCoin = extern struct {
    tx_ord: u32,
    vout: u32,
    value_and_tag: u64,
    addr_slot: u32,
    next_op: u32,
    next_addr: u32,
    prev_addr: u32,

    pub fn pack_value(amount_zat: u64, tag13: u16) u64 {
        assert(amount_zat <= @as(u64, @intCast(c.max_money)));
        assert(tag13 < (1 << 13));
        return amount_zat | (@as(u64, tag13) << 51);
    }

    pub fn value_zat(self: LiveCoin) u64 {
        const v = self.value_and_tag & value_bits_mask;
        assert(v <= @as(u64, @intCast(c.max_money)));
        assert(value_bits_mask == 0x0007_ffff_ffff_ffff);
        return v;
    }

    pub fn txid_tag(self: LiveCoin) u16 {
        const tag: u16 = @intCast(self.value_and_tag >> 51);
        assert(tag < (1 << 13));
        assert(@as(u64, tag) == (self.value_and_tag >> 51));
        return tag;
    }
};

/// 64-byte live-only address entry in RAM.
/// Allocated when `utxo_count` rises 0 -> 1 and freed strictly when `utxo_count` returns to 0
/// (NOT when `balance == 0`, preserving zero-valued UTXOs).
pub const LiveAddr = extern struct {
    key: addr.AddrKey,
    active: u8,
    utxo_count: u32,
    first_coin: u32,
    next_bucket: u32,
    balance: u64,
    _pad: [8]u8 = @splat(0),
};

/// Dense 16-byte on-disk historical posting sorted by `(addr, tx_ord, io_and_dir)`.
pub const Posting = extern struct {
    tx_ord: u32,
    io_and_dir: u32,
    value_zat: u64,

    pub fn init(tx_ord: u32, io_idx: u32, debit: bool, value_zat: u64) Posting {
        assert(io_idx <= posting_io_mask);
        assert(value_zat <= @as(u64, @intCast(c.max_money)));
        return .{
            .tx_ord = tx_ord,
            .io_and_dir = io_idx | (if (debit) posting_debit_bit else 0),
            .value_zat = value_zat,
        };
    }

    pub fn is_debit(self: Posting) bool {
        assert(self.value_zat <= @as(u64, @intCast(c.max_money)));
        const debit = (self.io_and_dir & posting_debit_bit) != 0;
        assert(debit == ((self.io_and_dir >> 31) == 1));
        return debit;
    }

    pub fn io_index(self: Posting) u32 {
        const idx = self.io_and_dir & posting_io_mask;
        assert(idx <= posting_io_mask);
        assert(self.value_zat <= @as(u64, @intCast(c.max_money)));
        return idx;
    }

    pub fn signed_delta(self: Posting) i64 {
        assert(self.value_zat <= @as(u64, @intCast(c.max_money)));
        const v: i64 = @intCast(self.value_zat);
        assert(v >= 0);
        return if (self.is_debit()) -v else v;
    }
};

/// Per-segment legacy dictionary entry (21-byte key, 48 bytes total).
pub const LegacyDictEntry = extern struct {
    key: addr.LegacyKey,
    _pad: [3]u8 = @splat(0),
    first_posting: u32,
    count: u32,
    received_zat: u64,
    net_delta_zat: i64,
};

/// Per-segment PQ dictionary entry (35-byte key, 64 bytes total).
pub const PqDictEntry = extern struct {
    key: addr.PqKey,
    _pad: [5]u8 = @splat(0),
    first_posting: u32,
    count: u32,
    received_zat: u64,
    net_delta_zat: i64,
};

/// Optional 16-byte spent-outpoint record (`--spent-index`) sorted by `(create_tx_ord, vout)`.
pub const SpentRecord = extern struct {
    create_tx_ord: u32,
    vout: u32,
    spend_tx_ord: u32,
    vin: u32,

    pub fn order(self: SpentRecord, other: SpentRecord) std.math.Order {
        assert(self.create_tx_ord <= self.spend_tx_ord);
        assert(other.create_tx_ord <= other.spend_tx_ord);
        if (self.create_tx_ord != other.create_tx_ord) {
            return std.math.order(self.create_tx_ord, other.create_tx_ord);
        }
        return std.math.order(self.vout, other.vout);
    }
};

/// In-RAM memtable event (unified open L0 batch + <=100-block hot tail).
pub const MemEvent = extern struct {
    key: addr.AddrKey,
    _pad: u8 = 0,
    tx_ord: u32,
    io_and_dir: u32,
    height: u32,
    value_zat: u64,

    pub fn to_posting(self: MemEvent) Posting {
        assert(self.key.is_valid());
        assert(self.value_zat <= @as(u64, @intCast(c.max_money)));
        return .{
            .tx_ord = self.tx_ord,
            .io_and_dir = self.io_and_dir,
            .value_zat = self.value_zat,
        };
    }

    pub fn order_for_segment(self: MemEvent, other: MemEvent) std.math.Order {
        assert(self.key.is_valid());
        assert(other.key.is_valid());
        const key_ord = self.key.order(other.key);
        if (key_ord != .eq) return key_ord;
        if (self.tx_ord != other.tx_ord) return std.math.order(self.tx_ord, other.tx_ord);
        return std.math.order(self.io_and_dir, other.io_and_dir);
    }
};

/// Logical undo record active ONLY for `height > tip - 100` so reorgs unwind in O(removed)
/// without referencing physical consensus slots or touching immutable disk segments.
pub const UndoOp = enum(u8) {
    created_coin = 1,
    spent_coin = 2,
};

pub const UndoEntry = extern struct {
    key: addr.AddrKey,
    op: u8,
    has_addr: u8,
    _pad: [3]u8 = @splat(0),
    tx_ord: u32,
    vout: u32,
    value_zat: u64,
    txid_tag: u16,
    _pad2: [6]u8 = @splat(0),
};

/// Per-block cursor watermark for selected-chain height-to-ordinal resolution and unwind.
pub const BlockMark = extern struct {
    tx_end: u32,
    event_end: u32,
    undo_end: u32,
    spent_end: u32,
    hash: c.Hash,
};

/// Query result structures.
pub const Balance = struct {
    balance_zat: u64,
    received_zat: u64,
};

pub const UtxoHit = struct {
    key: addr.AddrKey,
    txid: c.Hash,
    tx_ord: u32,
    vout: u32,
    value_zat: u64,
    height: u32,
};

pub const DeltaHit = struct {
    key: addr.AddrKey,
    txid: c.Hash,
    tx_ord: u32,
    height: u32,
    block_index: u32,
    io_index: u32,
    satoshis: i64,
};

pub const SpentHit = struct {
    spend_txid: c.Hash,
    spend_tx_ord: u32,
    vin: u32,
    height: u32,
};

pub const Limits = struct {
    op_buckets: u32 = default_op_buckets,
    addr_buckets: u32 = default_addr_buckets,
    live_coins: u32 = default_live_coins,
    live_addrs: u32 = default_live_addrs,
    mem_events: u32 = default_mem_events,
    undo_entries: u32 = default_undo_entries,
    blocks: u32 = default_blocks,
    tail_txids: u32 = default_tail_txids,
    mem_spents: u32 = default_mem_events / 2,
    segment_cut_events: u32 = default_segment_cut_events,
    enable_spent_index: bool = false,
    enable_compaction: bool = false,
};

pub const Storage = struct {
    op_heads: []u32,
    addr_heads: []u32,
    live_coins: []LiveCoin,
    live_addrs: []LiveAddr,
    mem_events: []MemEvent,
    undo_entries: []UndoEntry,
    blocks: []BlockMark,
    tail_txids: []c.Hash,
    mem_spents: []SpentRecord,
};

comptime {
    assert(@sizeOf(LiveCoin) == 32 and @alignOf(LiveCoin) == 8);
    assert(@sizeOf(LiveAddr) == 64 and @alignOf(LiveAddr) == 8);
    assert(@sizeOf(Posting) == 16 and @alignOf(Posting) == 8);
    assert(@sizeOf(LegacyDictEntry) == 48 and @alignOf(LegacyDictEntry) == 8);
    assert(@sizeOf(PqDictEntry) == 64 and @alignOf(PqDictEntry) == 8);
    assert(@sizeOf(SpentRecord) == 16 and @alignOf(SpentRecord) == 4);
    assert(@sizeOf(MemEvent) == 56 and @alignOf(MemEvent) == 8);
    assert(@sizeOf(UndoEntry) == 64 and @alignOf(UndoEntry) == 8);
    assert(@sizeOf(BlockMark) == 48 and @alignOf(BlockMark) == 4);
    assert(@as(u64, @intCast(c.max_money)) <= value_bits_mask);
    assert(none == 0);
}

pub fn validate_limits(limits: Limits) Error!void {
    if (limits.op_buckets < min_buckets or limits.op_buckets > max_buckets) {
        return error.InvalidConfig;
    }
    if (limits.addr_buckets < min_buckets or limits.addr_buckets > max_buckets) {
        return error.InvalidConfig;
    }
    if (!std.math.isPowerOfTwo(limits.op_buckets) or !std.math.isPowerOfTwo(limits.addr_buckets)) {
        return error.InvalidConfig;
    }
    if (limits.live_coins == 0 or limits.live_coins > max_live_coins) return error.InvalidConfig;
    if (limits.live_addrs == 0 or limits.live_addrs > max_live_addrs) return error.InvalidConfig;
    if (limits.mem_events < 64 or limits.mem_events > max_mem_events) return error.InvalidConfig;
    if (limits.undo_entries < 64 or limits.undo_entries > max_undo_entries) {
        return error.InvalidConfig;
    }
    if (limits.blocks == 0 or limits.blocks > max_blocks) return error.InvalidConfig;
    if (limits.tail_txids < 64 or limits.tail_txids > max_tail_txids) return error.InvalidConfig;
    if (limits.segment_cut_events == 0 or limits.segment_cut_events > limits.mem_events) {
        return error.InvalidConfig;
    }
    if (limits.enable_spent_index and limits.mem_spents == 0) return error.InvalidConfig;
    assert(std.math.isPowerOfTwo(limits.op_buckets));
    assert(std.math.isPowerOfTwo(limits.addr_buckets));
}

const Region = struct {
    off: usize,
    len: usize,
};

const Layout = struct {
    op_heads: Region,
    addr_heads: Region,
    live_coins: Region,
    live_addrs: Region,
    mem_events: Region,
    undo_entries: Region,
    blocks: Region,
    tail_txids: Region,
    mem_spents: Region,
    total_bytes: usize,
};

fn place(cursor: *u64, count: u32, elem_size: usize, elem_align: usize) Error!Region {
    assert(elem_align >= 1 and std.math.isPowerOfTwo(elem_align));
    const aligned = std.mem.alignForward(u64, cursor.*, elem_align);
    const bytes = @as(u64, count) * @as(u64, elem_size);
    const next = std.math.add(u64, aligned, bytes) catch return error.InvalidConfig;
    if (next > std.math.maxInt(usize)) return error.InvalidConfig;
    cursor.* = next;
    assert(next >= aligned);
    return .{ .off = @intCast(aligned), .len = @intCast(bytes) };
}

fn compute_layout(limits: Limits) Error!Layout {
    try validate_limits(limits);
    var cur: u64 = 0;
    const op_heads = try place(&cur, limits.op_buckets, @sizeOf(u32), @alignOf(u32));
    const addr_heads = try place(&cur, limits.addr_buckets, @sizeOf(u32), @alignOf(u32));
    const live_coins = try place(&cur, limits.live_coins, @sizeOf(LiveCoin), @alignOf(LiveCoin));
    const live_addrs = try place(&cur, limits.live_addrs, @sizeOf(LiveAddr), @alignOf(LiveAddr));
    const mem_events = try place(&cur, limits.mem_events, @sizeOf(MemEvent), @alignOf(MemEvent));
    const undo_entries = try place(
        &cur,
        limits.undo_entries,
        @sizeOf(UndoEntry),
        @alignOf(UndoEntry),
    );
    const blocks = try place(&cur, limits.blocks, @sizeOf(BlockMark), @alignOf(BlockMark));
    const tail_txids = try place(&cur, limits.tail_txids, @sizeOf(c.Hash), @alignOf(c.Hash));
    const spent_cap: u32 = if (limits.enable_spent_index) limits.mem_spents else 0;
    const mem_spents = try place(&cur, spent_cap, @sizeOf(SpentRecord), @alignOf(SpentRecord));
    const total = std.math.add(u64, cur, 7) catch return error.InvalidConfig;
    if (total > std.math.maxInt(usize)) return error.InvalidConfig;
    assert(total >= cur);
    assert(cur > 0);
    return .{
        .op_heads = op_heads,
        .addr_heads = addr_heads,
        .live_coins = live_coins,
        .live_addrs = live_addrs,
        .mem_events = mem_events,
        .undo_entries = undo_entries,
        .blocks = blocks,
        .tail_txids = tail_txids,
        .mem_spents = mem_spents,
        .total_bytes = @intCast(total),
    };
}

/// Computes exact aligned byte reservation required for `limits`.
pub fn needed_bytes(limits: Limits) Error!usize {
    const layout = try compute_layout(limits);
    assert(layout.total_bytes > 0);
    assert(layout.live_coins.len == @as(usize, limits.live_coins) * @sizeOf(LiveCoin));
    return layout.total_bytes;
}

fn slice_as(comptime T: type, base: []u8, r: Region, count: u32) []T {
    assert(r.len == @as(usize, count) * @sizeOf(T));
    if (count == 0) return &.{};
    const raw = base[r.off..][0..r.len];
    assert(@intFromPtr(raw.ptr) % @alignOf(T) == 0);
    return @as([*]T, @ptrCast(@alignCast(raw.ptr)))[0..count];
}

/// Carves aligned, non-overlapping slices from `buffer` without touching reserved tail pages.
pub fn bind(buffer: []u8, limits: Limits) Error!Storage {
    const layout = try compute_layout(limits);
    if (buffer.len < layout.total_bytes) return error.BufferTooSmall;
    const base_addr = @intFromPtr(buffer.ptr);
    const lead = std.mem.alignForward(usize, base_addr, 8) - base_addr;
    assert(lead < 8);
    const aligned = buffer[lead..];
    const spent_cap: u32 = if (limits.enable_spent_index) limits.mem_spents else 0;
    const out = Storage{
        .op_heads = slice_as(u32, aligned, layout.op_heads, limits.op_buckets),
        .addr_heads = slice_as(u32, aligned, layout.addr_heads, limits.addr_buckets),
        .live_coins = slice_as(LiveCoin, aligned, layout.live_coins, limits.live_coins),
        .live_addrs = slice_as(LiveAddr, aligned, layout.live_addrs, limits.live_addrs),
        .mem_events = slice_as(MemEvent, aligned, layout.mem_events, limits.mem_events),
        .undo_entries = slice_as(UndoEntry, aligned, layout.undo_entries, limits.undo_entries),
        .blocks = slice_as(BlockMark, aligned, layout.blocks, limits.blocks),
        .tail_txids = slice_as(c.Hash, aligned, layout.tail_txids, limits.tail_txids),
        .mem_spents = slice_as(SpentRecord, aligned, layout.mem_spents, spent_cap),
    };
    assert(out.op_heads.len == limits.op_buckets);
    assert(out.live_coins.len == limits.live_coins);
    return out;
}

/// Computes deterministic salted 64-bit outpoint hash and 13-bit txid verification tag.
pub fn outpoint_hash(salt: u64, txid: *const c.Hash, vout: u32) u64 {
    comptime assert(@sizeOf(c.Hash) == 32);
    var buf: [36]u8 = undefined;
    @memcpy(buf[0..32], txid);
    std.mem.writeInt(u32, buf[32..36], vout, .little);
    const h = std.hash.Wyhash.hash(salt ^ 0x7a69_676f_7030_3031, &buf);
    assert(buf.len == 36);
    return h;
}

pub fn txid_tag13(salt: u64, txid: *const c.Hash) u16 {
    comptime assert(@sizeOf(c.Hash) == 32);
    const h = std.hash.Wyhash.hash(salt ^ 0x7a69_6774_6167_3133, txid);
    const tag: u16 = @intCast(h & ((1 << 13) - 1));
    assert(tag < (1 << 13));
    return tag;
}
