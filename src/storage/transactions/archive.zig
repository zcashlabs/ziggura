//! Compact, deterministic, exact full-height historical `txid -> RawTx` archive index
//! over a verified `catalog.Catalog` with zero false positives and zero false negatives.
//!
//! Architecture and memory bounds:
//! - Caller-supplied slice backing (`Storage` via `needed_bytes` + `bind` or direct slices).
//!   No giant structs, zero heap allocation, zero recursion, zero hidden I/O.
//! - Designed for large virtual reservations (up to `2^26` txs = 1 GiB virtual, `2^23..2^24`
//!   blocks = 288..576 MiB virtual, `2^21..2^22` power-of-two bucket heads = 8..16 MiB) with
//!   RSS strictly proportional to live chain length: `bind` never touches memory, `init` zeroes
//!   only `heads`, and `clear`/`unwind_to` never read or write reserved tail pages.
//! - Dense append-only 16-byte `Entry` (`fingerprint: u64`, `height: u32`, `next: u32`) linked
//!   LIFO (newest-first) per bucket via 1-based slot IDs (`0 == none`). Bucket indices derive
//!   from `fingerprint`, giving exact O(removed_txs) LIFO `unwind_to` while restoring shadowed
//!   older duplicate `txid`s without rehashing or reading discarded blocks.
//! - Every fingerprint match verifies the full 32-byte `txid` (and optional `auth` digest)
//!   against `cat` via `tx_window.scan_block_for_tx` / `scan_block_for_wtx` (supporting
//!   `.buffer`, `.mapped` `u64` offsets, `.staged`, v1..v6, and NU8 v7 blocks).
//! - Bounded bucket walks (`max_chain_probes = 256`) fail closed with `error.ProbeLimit`
//!   (never false negatives); stale or divergent catalogs fail closed (`error.CatalogMismatch`).
//!
//! Provenance and licensing:
//! - Separate-chaining salted hash index with dense append-only arena and LIFO unwind:
//!   standard textbook data structure adapted for virtual-memory-backed Zcash indexing.
//! - Deterministic salted fingerprinting: Zig standard library `std.hash.Wyhash` (MIT).
//! - Zcash block/tx framing and `txid`/`auth` rules: Zcash Protocol Specification §7.1.2,
//!   ZIPs 229, 239, 244, 248, 273 (CC-BY-SA-4.0 / MIT), reusing local `src/consensus/block.zig`,
//!   `src/storage/catalog.zig`, `src/consensus/block_transaction.zig`, and
//!   `src/storage/transactions/lookup.zig`.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const block = @import("../../consensus/root.zig").block;
const catalog = @import("../catalog.zig");
const block_tx = @import("../../consensus/root.zig").block_transaction;
const tx_lookup = @import("lookup.zig");
const tx_window = @import("window.zig");

/// Explicit fail-closed error set composing `tx_lookup.Error` with storage binding errors.
pub const Error = tx_lookup.Error || error{ BufferTooSmall, OverlappingStorage };

pub const none: u32 = 0; // 1-based entry slots (`slot = idx + 1`); 0 = empty/end.
pub const min_buckets: u32 = 4;
pub const default_buckets: u32 = 1 << 21; // 2,097,152 buckets (8 MiB heads)
pub const max_buckets: u32 = 1 << 22; // 4,194,304 buckets (16 MiB heads)
pub const default_entries: u32 = 1 << 26; // 67,108,864 txs (1 GiB virtual)
pub const max_entries: u32 = 1 << 26;
pub const default_blocks: u32 = 1 << 23; // 8,388,608 blocks (288 MiB virtual)
pub const max_blocks: u32 = catalog.max_entries; // 1 << 24
pub const max_chain_probes: u32 = 256;

const fingerprint_domain: u64 = 0x7a6b_6172_6368_6976; // "zkarchiv"

/// Compact 16-byte dense append-only hash-chain entry (zero borrowed pointers).
pub const Entry = extern struct { fingerprint: u64, height: u32, next: u32 };

/// The common ancestor on a reorg must match all 32 bytes of the catalog hash.
pub const BlockMeta = extern struct {
    tx_end: u32,
    hash: c.Hash,

    fn matches_hash(self: *const BlockMeta, hash: *const c.Hash) bool {
        assert(self.tx_end > 0);
        comptime assert(@sizeOf(c.Hash) == 32);
        return std.mem.eql(u8, hash, &self.hash);
    }
};

/// Sizing parameters for `needed_bytes` and `bind`.
pub const Limits = struct {
    buckets: u32 = default_buckets,
    entries: u32 = default_entries,
    blocks: u32 = default_blocks,
};

/// Caller-provided slice backing for `Archive.init` (zero giant structs).
pub const Storage = struct { heads: []u32, entries: []Entry, blocks: []BlockMeta };

/// Read-only archive telemetry snapshot.
pub const Stats = struct {
    block_count: u32,
    entry_count: u32,
    bucket_count: u32,
    block_capacity: u32,
    entry_capacity: u32,
    tip_height: ?u32,
    rebuilds: u64,
    unwinds: u64,
};

/// Outcome of synchronizing `Archive` against a `catalog.Catalog`.
pub const SyncOutcome = enum { up_to_date, appended, unwound_and_synced, rebuilt };

comptime {
    assert(@sizeOf(Entry) == 16 and @alignOf(Entry) == 8);
    assert(@sizeOf(BlockMeta) == 36 and @alignOf(BlockMeta) == 4);
    assert(std.math.isPowerOfTwo(min_buckets) and std.math.isPowerOfTwo(default_buckets));
    assert(std.math.isPowerOfTwo(max_buckets));
    assert(min_buckets <= default_buckets and default_buckets <= max_buckets);
    assert(max_entries < std.math.maxInt(u32));
    assert(default_blocks <= max_blocks and max_blocks == catalog.max_entries);
    assert(max_chain_probes >= 16 and max_chain_probes <= 4096 and none == 0);
}

/// Validates sizing limits for `needed_bytes`, `bind`, and `Archive.init`.
pub fn validate_limits(limits: Limits) Error!void {
    if (limits.buckets < min_buckets or limits.buckets > max_buckets) return error.InvalidConfig;
    if (!std.math.isPowerOfTwo(limits.buckets)) return error.InvalidConfig;
    if (limits.entries == 0 or limits.entries > max_entries) return error.InvalidConfig;
    if (limits.blocks == 0 or limits.blocks > max_blocks) return error.InvalidConfig;
    assert(std.math.isPowerOfTwo(limits.buckets));
    assert(limits.entries <= max_entries and limits.blocks <= max_blocks);
}

const Layout = struct {
    heads_bytes: usize,
    blocks_off: usize,
    blocks_bytes: usize,
    entries_off: usize,
    entries_bytes: usize,
    total_bytes: usize,
};

fn compute_layout(limits: Limits) Error!Layout {
    try validate_limits(limits);
    const slack: u64 = @alignOf(Entry) - 1;
    const heads_u64 = @as(u64, limits.buckets) * @sizeOf(u32);
    const blocks_off = std.mem.alignForward(u64, heads_u64, @alignOf(Entry));
    const blocks_u64 = @as(u64, limits.blocks) * @sizeOf(BlockMeta);
    const entries_off = std.mem.alignForward(u64, blocks_off + blocks_u64, @alignOf(Entry));
    const entries_u64 = @as(u64, limits.entries) * @sizeOf(Entry);
    const total = slack + entries_off + entries_u64;
    if (total > std.math.maxInt(usize)) return error.InvalidConfig;
    const out = Layout{
        .heads_bytes = @intCast(heads_u64),
        .blocks_off = @intCast(blocks_off),
        .blocks_bytes = @intCast(blocks_u64),
        .entries_off = @intCast(entries_off),
        .entries_bytes = @intCast(entries_u64),
        .total_bytes = @intCast(total),
    };
    assert(out.blocks_off >= out.heads_bytes);
    assert(out.entries_off >= out.blocks_off + out.blocks_bytes);
    return out;
}

/// Computes exact aligned byte length required to bind `limits` in a caller-owned byte buffer.
pub fn needed_bytes(limits: Limits) Error!usize {
    const layout = try compute_layout(limits);
    assert(layout.total_bytes >= layout.heads_bytes + layout.blocks_bytes + layout.entries_bytes);
    assert(layout.total_bytes > 0);
    return layout.total_bytes;
}

/// Carves aligned, non-overlapping slices for `Storage` from `buffer` without touching memory.
pub fn bind(buffer: []u8, limits: Limits) Error!Storage {
    const layout = try compute_layout(limits);
    if (buffer.len < layout.total_bytes) return error.BufferTooSmall;
    const base_addr = @intFromPtr(buffer.ptr);
    const lead = std.mem.alignForward(usize, base_addr, @alignOf(Entry)) - base_addr;
    assert(lead < @alignOf(Entry));
    const aligned = buffer[lead..];
    assert(aligned.len >= layout.entries_off + layout.entries_bytes);

    const heads_raw = aligned[0..layout.heads_bytes];
    const blocks_raw = aligned[layout.blocks_off..][0..layout.blocks_bytes];
    const entries_raw = aligned[layout.entries_off..][0..layout.entries_bytes];
    const storage = Storage{
        .heads = @as([*]u32, @ptrCast(@alignCast(heads_raw.ptr)))[0..limits.buckets],
        .entries = @as([*]Entry, @ptrCast(@alignCast(entries_raw.ptr)))[0..limits.entries],
        .blocks = @as([*]BlockMeta, @ptrCast(@alignCast(blocks_raw.ptr)))[0..limits.blocks],
    };
    assert(!slices_overlap(heads_raw, entries_raw));
    assert(!slices_overlap(blocks_raw, entries_raw));
    return storage;
}

/// Deterministic salted 64-bit Wyhash fingerprint of a 32-byte transaction ID.
pub fn fingerprint_txid(seed: u64, txid: *const c.Hash) u64 {
    comptime assert(@sizeOf(c.Hash) == 32);
    comptime assert(fingerprint_domain != 0);
    return std.hash.Wyhash.hash(seed ^ fingerprint_domain, txid);
}

fn slices_overlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a0 = @intFromPtr(a.ptr);
    const b0 = @intFromPtr(b.ptr);
    assert(a0 + a.len >= a0 and b0 + b.len >= b0);
    assert(a.len > 0 and b.len > 0);
    return a0 < b0 + b.len and b0 < a0 + a.len;
}

/// Complete, exact historical `txid -> RawTx` index backed by caller-provided slices.
pub const Archive = struct {
    heads: []u32,
    entries: []Entry,
    blocks: []BlockMeta,
    seed: u64,
    bucket_mask: u32,
    block_count: u32 = 0,
    entry_count: u32 = 0,
    network: ?rules.Network = null,
    genesis_hash: c.Hash = c.zero,
    tip_hash_bytes: c.Hash = c.zero,
    rebuilds: u64 = 0,
    unwinds: u64 = 0,

    /// Initializes an empty `Archive`. Zeroes ONLY `storage.heads`, never touching reserved
    /// `entries` or `blocks` tails.
    pub fn init(storage: Storage, seed: u64) Error!Archive {
        if (storage.heads.len > max_buckets) return error.InvalidConfig;
        if (storage.entries.len > max_entries) return error.InvalidConfig;
        if (storage.blocks.len > max_blocks) return error.InvalidConfig;
        try validate_limits(.{
            .buckets = @intCast(storage.heads.len),
            .entries = @intCast(storage.entries.len),
            .blocks = @intCast(storage.blocks.len),
        });
        const hb = std.mem.sliceAsBytes(storage.heads);
        const eb = std.mem.sliceAsBytes(storage.entries);
        const bb = std.mem.sliceAsBytes(storage.blocks);
        if (slices_overlap(hb, eb) or slices_overlap(hb, bb) or slices_overlap(eb, bb)) {
            return error.OverlappingStorage;
        }
        @memset(storage.heads, none);
        const archive = Archive{
            .heads = storage.heads,
            .entries = storage.entries,
            .blocks = storage.blocks,
            .seed = seed,
            .bucket_mask = @as(u32, @intCast(storage.heads.len)) - 1,
        };
        assert(!archive.has_tip() and archive.heads[0] == none);
        assert(archive.bucket_mask + 1 == archive.heads.len);
        return archive;
    }

    /// Resets the archive to empty without touching reserved `entries` or `blocks` tails.
    pub fn clear(self: *Archive) void {
        assert(self.entry_count <= self.entries.len and self.block_count <= self.blocks.len);
        if (self.entry_count > 0) {
            if (self.entry_count <= self.heads.len / 4) {
                var i: u32 = 0;
                while (i < self.entry_count) : (i += 1) {
                    self.heads[self.bucket_of(self.entries[i].fingerprint)] = none;
                }
            } else {
                @memset(self.heads, none);
            }
        }
        self.block_count = 0;
        self.entry_count = 0;
        self.network = null;
        self.genesis_hash = c.zero;
        self.tip_hash_bytes = c.zero;
        assert(!self.has_tip() and self.count() == 0);
    }

    pub fn has_tip(self: *const Archive) bool {
        assert(self.block_count <= self.blocks.len);
        const present = self.block_count > 0;
        assert(present == (self.network != null));
        return present;
    }
    pub fn tip_height(self: *const Archive) ?u32 {
        assert(self.block_count <= self.blocks.len);
        if (self.block_count == 0) return null;
        const tip = self.block_count - 1;
        assert(tip < self.blocks.len);
        return tip;
    }
    pub fn tip_hash(self: *const Archive) ?c.Hash {
        assert(self.block_count <= self.blocks.len);
        if (self.block_count == 0) return null;
        assert(self.network != null);
        return self.tip_hash_bytes;
    }
    pub fn count(self: *const Archive) u32 {
        assert(self.entry_count <= self.entries.len);
        assert((self.entry_count == 0) == (self.block_count == 0));
        return self.entry_count;
    }

    /// Returns total transactions indexed through `height` inclusive (`0..=height`).
    pub fn cumulative_tx_count(self: *const Archive, height: u32) ?u32 {
        assert(self.block_count <= self.blocks.len);
        if (height >= self.block_count) return null;
        const end = self.blocks[height].tx_end;
        assert(end >= height + 1 and end <= self.entry_count);
        return end;
    }

    /// Returns the number of transactions indexed in block `height`.
    pub fn block_tx_count(self: *const Archive, height: u32) ?u32 {
        assert(self.block_count <= self.blocks.len);
        if (height >= self.block_count) return null;
        const start: u32 = if (height == 0) 0 else self.blocks[height - 1].tx_end;
        const end = self.blocks[height].tx_end;
        assert(end > start and end <= self.entry_count);
        return end - start;
    }

    pub fn stats(self: *const Archive) Stats {
        assert(self.block_count <= self.blocks.len);
        assert(self.entry_count <= self.entries.len);
        return .{
            .block_count = self.block_count,
            .entry_count = self.entry_count,
            .bucket_count = @intCast(self.heads.len),
            .block_capacity = @intCast(self.blocks.len),
            .entry_capacity = @intCast(self.entries.len),
            .tip_height = self.tip_height(),
            .rebuilds = self.rebuilds,
            .unwinds = self.unwinds,
        };
    }

    /// Parses and appends block `height` sequentially from `cat` (v1..v6 and NU8 v7).
    /// Atomic: any error rolls back partial entries and leaves `Archive` unchanged.
    pub fn append_from_catalog(
        self: *Archive,
        cat: *const catalog.Catalog,
        height: u32,
    ) Error!void {
        if (height != self.block_count) return error.UnexpectedHeight;
        if (self.block_count >= self.blocks.len) return error.BlockCapacity;
        const raw = try cat.at(height);
        const parsed = try block.Parsed.parse(raw, cat.network);
        try self.validate_append_header(cat, height, &parsed.header);
        if (parsed.count > self.entries.len - self.entry_count) return error.EntryCapacity;

        const prev_entries = self.entry_count;
        errdefer self.pop_entries_to(prev_entries);

        var reader = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const decoded = try block_tx.BlockTx.read(&reader);
            self.push_txid(height, &decoded.ids().txid);
        }
        if (reader.left() != 0) return error.TrailingData;

        self.commit_block(cat.network, height, parsed.header.hash);
        assert(self.entry_count == prev_entries + parsed.count);
        assert(self.tip_height().? == height);
    }

    /// Fast-path sequential append reusing `tx_window.Window.block_entry` txids without
    /// re-parsing transactions. Verifies header continuity against `cat`. Atomic.
    pub fn append_from_window(
        self: *Archive,
        cat: *const catalog.Catalog,
        win: *const tx_window.Window,
        height: u32,
    ) Error!void {
        if (height != self.block_count) return error.UnexpectedHeight;
        if (self.block_count >= self.blocks.len) return error.BlockCapacity;
        const hdr_bytes = try cat.header(height);
        var hr = try c.Reader.init(hdr_bytes);
        const header = try block.Header.read(&hr, cat.network);
        try self.validate_append_header(cat, height, &header);

        const win_hash = win.block_hash_at(height) orelse return error.CatalogMismatch;
        if (!std.mem.eql(u8, &win_hash, &header.hash)) return error.CatalogMismatch;
        const tx_count = win.block_tx_count(height) orelse return error.CatalogMismatch;
        if (tx_count == 0) return error.MalformedBlock;
        if (tx_count > self.entries.len - self.entry_count) return error.EntryCapacity;

        const prev_entries = self.entry_count;
        errdefer self.pop_entries_to(prev_entries);

        var i: u32 = 0;
        while (i < tx_count) : (i += 1) {
            const loc = win.block_entry(height, i) orelse return error.CatalogMismatch;
            if (loc.height != height or loc.tx_index != i) return error.CatalogMismatch;
            self.push_txid(height, &loc.txid);
        }
        self.commit_block(cat.network, height, header.hash);
        assert(self.entry_count == prev_entries + tx_count);
        assert(self.tip_height().? == height);
    }

    /// Rebuilds the complete index from heights `0..=cat.height` in `cat` (one parse/block).
    /// Fails closed on capacity/malformed errors without leaving half-indexed state.
    pub fn rebuild_from_catalog(self: *Archive, cat: *const catalog.Catalog) Error!void {
        assert(cat.height < cat.entries.len);
        if (cat.height >= self.blocks.len) return error.BlockCapacity;
        self.clear();
        errdefer self.clear();

        var h: u32 = 0;
        while (h <= cat.height) : (h += 1) try self.append_from_catalog(cat, h);
        self.rebuilds +|= 1;
        assert(self.block_count == cat.height + 1);
        assert(std.mem.eql(u8, &self.tip_hash_bytes, &cat.tip()));
    }

    /// Unwinds the archive to `0..=target_height` in O(removed_txs) LIFO time without reading
    /// discarded blocks or touching reserved tails. Verifies the target anchor in `cat`.
    pub fn unwind_to(self: *Archive, cat: *const catalog.Catalog, target_height: u32) Error!void {
        if (self.block_count == 0) return error.EmptyIndex;
        if (target_height >= self.block_count) return error.InvalidHeight;
        if (target_height > cat.height or cat.network != self.network.?) {
            return error.CatalogMismatch;
        }
        if (!std.mem.eql(u8, &cat.entries[0].hash, &self.genesis_hash)) {
            return error.CatalogMismatch;
        }
        const anchor = cat.entries[target_height].hash;
        if (!self.blocks[target_height].matches_hash(&anchor)) return error.CatalogMismatch;
        var hr = try c.Reader.init(try cat.header(target_height));
        const hdr = try block.Header.read(&hr, cat.network);
        if (!std.mem.eql(u8, &hdr.hash, &anchor)) return error.CatalogMismatch;

        if (target_height == self.block_count - 1) {
            if (!std.mem.eql(u8, &anchor, &self.tip_hash_bytes)) return error.CatalogMismatch;
            return;
        }
        const target_entries = self.blocks[target_height].tx_end;
        self.pop_entries_to(target_entries);
        self.block_count = target_height + 1;
        self.tip_hash_bytes = anchor;
        self.unwinds +|= 1;
        assert(self.entry_count == target_entries and self.tip_height().? == target_height);
    }

    /// Fork-aware sync against `cat`: O(1) when synced, incremental append on extension,
    /// LIFO unwind + append on forks, or full rebuild on empty/genesis mismatch.
    pub fn sync_from_catalog(self: *Archive, cat: *const catalog.Catalog) Error!SyncOutcome {
        assert(cat.height < cat.entries.len);
        if (!self.has_tip() or cat.network != self.network.? or
            !std.mem.eql(u8, &cat.entries[0].hash, &self.genesis_hash))
        {
            try self.rebuild_from_catalog(cat);
            return .rebuilt;
        }
        const tip_h = self.tip_height().?;
        if (cat.height == tip_h and std.mem.eql(u8, &cat.tip(), &self.tip_hash_bytes)) {
            return .up_to_date;
        }
        if (cat.height > tip_h and
            std.mem.eql(u8, &cat.entries[tip_h].hash, &self.tip_hash_bytes))
        {
            var h = tip_h + 1;
            while (h <= cat.height) : (h += 1) try self.append_from_catalog(cat, h);
            assert(self.tip_height().? == cat.height);
            return .appended;
        }
        var anc: u32 = @min(tip_h, cat.height);
        while (anc > 0) : (anc -= 1) {
            if (self.blocks[anc].matches_hash(&cat.entries[anc].hash)) break;
        }
        try self.unwind_to(cat, anc);
        var h = anc + 1;
        while (h <= cat.height) : (h += 1) try self.append_from_catalog(cat, h);
        assert(self.tip_height().? == cat.height);
        return .unwound_and_synced;
    }

    /// Exact full-chain lookup for `txid` (newest wins). Verifies full `txid` via `cat`.
    pub fn lookup_raw(
        self: *const Archive,
        cat: *const catalog.Catalog,
        txid: c.Hash,
    ) Error!?tx_lookup.RawTx {
        const hit = try self.lookup_raw_impl(cat, txid, null);
        if (hit) |raw| assert(std.mem.eql(u8, &raw.location.txid, &txid));
        assert(self.block_count > 0);
        return hit;
    }

    /// Exact full-chain lookup for ZIP 239 `(txid, auth)` (newest matching occurrence wins).
    pub fn lookup_wtx_raw(
        self: *const Archive,
        cat: *const catalog.Catalog,
        txid: c.Hash,
        auth: c.Hash,
    ) Error!?tx_lookup.RawTx {
        const hit = try self.lookup_raw_impl(cat, txid, auth);
        if (hit) |raw| assert(std.mem.eql(u8, &raw.location.auth, &auth));
        assert(self.block_count > 0);
        return hit;
    }

    /// Exhaustive structural invariant audit (never reads reserved tail entries/blocks).
    pub fn check_invariants(self: *const Archive) void {
        assert(std.math.isPowerOfTwo(self.heads.len));
        assert(self.bucket_mask == @as(u32, @intCast(self.heads.len)) - 1);
        assert(self.block_count <= self.blocks.len and self.entry_count <= self.entries.len);
        if (self.block_count == 0) {
            assert(self.entry_count == 0 and self.network == null);
            for (self.heads) |h| assert(h == none);
            return;
        }
        assert(self.network != null);
        var prev_end: u32 = 0;
        for (self.blocks[0..self.block_count]) |bm| {
            assert(bm.tx_end > prev_end);
            prev_end = bm.tx_end;
        }
        assert(prev_end == self.entry_count);

        var visited: u32 = 0;
        for (self.heads, 0..) |head, b_idx| {
            var slot = head;
            while (slot != none) {
                assert(slot <= self.entry_count);
                const idx = slot - 1;
                const e = self.entries[idx];
                assert(self.bucket_of(e.fingerprint) == b_idx and e.height < self.block_count);
                const start: u32 = if (e.height == 0) 0 else self.blocks[e.height - 1].tx_end;
                assert(idx >= start and idx < self.blocks[e.height].tx_end);
                assert(e.next == none or e.next < slot);
                visited += 1;
                slot = e.next;
            }
        }
        assert(visited == self.entry_count);
    }

    fn bucket_of(self: *const Archive, fp: u64) u32 {
        assert(self.bucket_mask + 1 == self.heads.len);
        const b: u32 = @as(u32, @truncate(fp)) & self.bucket_mask;
        assert(b < self.heads.len);
        return b;
    }

    fn push_txid(self: *Archive, height: u32, txid: *const c.Hash) void {
        assert(self.entry_count < self.entries.len);
        const fp = fingerprint_txid(self.seed, txid);
        const b = self.bucket_of(fp);
        const idx = self.entry_count;
        self.entries[idx] = .{ .fingerprint = fp, .height = height, .next = self.heads[b] };
        self.heads[b] = idx + 1;
        self.entry_count = idx + 1;
        assert(self.heads[b] == self.entry_count);
    }

    fn pop_entries_to(self: *Archive, target_entries: u32) void {
        assert(target_entries <= self.entry_count);
        var idx = self.entry_count;
        while (idx > target_entries) {
            idx -= 1;
            const e = self.entries[idx];
            const b = self.bucket_of(e.fingerprint);
            assert(self.heads[b] == idx + 1);
            self.heads[b] = e.next;
        }
        self.entry_count = target_entries;
        assert(self.entry_count == target_entries);
    }

    fn commit_block(self: *Archive, network: rules.Network, height: u32, hash: c.Hash) void {
        assert(height == self.block_count and height < self.blocks.len);
        if (height == 0) {
            self.network = network;
            self.genesis_hash = hash;
        }
        self.blocks[height] = .{
            .tx_end = self.entry_count,
            .hash = hash,
        };
        self.tip_hash_bytes = hash;
        self.block_count = height + 1;
        assert(self.tip_height().? == height);
    }

    fn validate_append_header(
        self: *const Archive,
        cat: *const catalog.Catalog,
        height: u32,
        header: *const block.Header,
    ) Error!void {
        assert(height == self.block_count);
        if (height > cat.height) return error.UnknownHeight;
        if (!std.mem.eql(u8, &header.hash, &cat.entries[height].hash)) {
            return error.CatalogMismatch;
        }
        if (height == 0) {
            assert(self.network == null);
            return;
        }
        if (cat.network != self.network.?) return error.CatalogMismatch;
        if (!std.mem.eql(u8, &cat.entries[0].hash, &self.genesis_hash)) {
            return error.CatalogMismatch;
        }
        if (!std.mem.eql(u8, &cat.entries[height - 1].hash, &self.tip_hash_bytes)) {
            return error.CatalogMismatch;
        }
        if (!std.mem.eql(u8, &header.parent, &self.tip_hash_bytes)) {
            return error.CatalogMismatch;
        }
    }

    fn validate_catalog_synced(self: *const Archive, cat: *const catalog.Catalog) Error!void {
        if (self.block_count == 0) return error.EmptyIndex;
        const tip_h = self.block_count - 1;
        if (cat.network != self.network.? or cat.height != tip_h) return error.CatalogMismatch;
        if (!std.mem.eql(u8, &cat.entries[0].hash, &self.genesis_hash)) {
            return error.CatalogMismatch;
        }
        if (!std.mem.eql(u8, &cat.entries[tip_h].hash, &self.tip_hash_bytes)) {
            return error.CatalogMismatch;
        }
        assert(cat.height == tip_h and self.entry_count > 0);
    }

    fn lookup_raw_impl(
        self: *const Archive,
        cat: *const catalog.Catalog,
        txid: c.Hash,
        auth_opt: ?c.Hash,
    ) Error!?tx_lookup.RawTx {
        try self.validate_catalog_synced(cat);
        const fp = fingerprint_txid(self.seed, &txid);
        var slot = self.heads[self.bucket_of(fp)];
        var steps: u32 = 0;
        var last_checked_height: ?u32 = null;

        while (slot != none) {
            if (steps >= max_chain_probes) return error.ProbeLimit;
            steps += 1;
            assert(slot <= self.entry_count);
            const e = self.entries[slot - 1];
            assert(e.height < self.block_count and (e.next == none or e.next < slot));
            if (e.fingerprint == fp and last_checked_height != e.height) {
                if (!self.blocks[e.height].matches_hash(&cat.entries[e.height].hash)) {
                    return error.CatalogMismatch;
                }
                const found = if (auth_opt) |auth|
                    try tx_window.scan_block_for_wtx(cat, e.height, txid, auth)
                else
                    try tx_window.scan_block_for_tx(cat, e.height, txid);
                if (found) |raw| {
                    assert(raw.location.height == e.height);
                    return raw;
                }
                last_checked_height = e.height;
            }
            slot = e.next;
        }
        assert(steps <= max_chain_probes);
        return null;
    }
};

test {
    _ = @import("archive_test.zig");
}
