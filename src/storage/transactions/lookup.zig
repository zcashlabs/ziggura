//! Bounded, optional in-memory chain transaction index keyed by `txid` (carrying `auth` digest,
//! block height, transaction index, and raw byte span) for fast RPC lookup and P2P serving.
//!
//! Architecture and bounds:
//! - Zero heap allocation, zero recursion, zero hidden I/O, and zero borrowed memory in entries.
//!   All storage is caller-supplied (explicit slices or startup `Memory(limits)` backing).
//! - Entries live in a contiguous LIFO stack ordered by `(height, tx_index)`. Hash slots store
//!   only 32-bit entry indices (`none = maxInt(u32)` for empty), never pointers.
//! - Deterministic bounded linear probing (`max_probes = 128`) with a strict 75% load ceiling
//!   (`max_load(n) = (n * 3) / 4`), guaranteeing at least 25% empty slots at all times.
//! - Duplicate `txid`s across heights (or within a block) shadow the older entry via an intrusive
//!   `prev_same_txid` link in `Entry`. Lookups always return the newest active entry, and
//!   `unwind_to` / `pop_block` restore shadowed older entries in O(1) without rehashing.
//! - Deleting the last active occurrence of a `txid` uses Knuth Algorithm R backward-shift
//!   deletion, eliminating tombstones permanently and preserving the `< max_probes` invariant.
//! - Failed `append_block` calls roll back atomically via `errdefer`, leaving prior state intact.
//! - Optional spent-outpoint lookup (`SpendEntry` / `spend_slots`, zero-sized when disabled) maps
//!   non-null transparent `OutPoint`s to their spending transaction with the same LIFO unwind and
//!   shadowing semantics.
//!
//! Provenance and licensing:
//! - Zcash transaction ID (`txid`) and authorizing data commitment (`auth`) semantics: Zcash
//!   Protocol Specification §7.1.2, ZIP 229, ZIP 239, ZIP 244, ZIP 248 (v7), ZIP 273 (PQ)
//!   (Electric Coin Company, CC-BY-SA-4.0 / Zcash ZIPs MIT) via local `src/chain/digest.zig`,
//!   `src/chain/transaction.zig`, and `src/consensus/block_transaction.zig`.
//! - Open-addressing backward-shift deletion (Algorithm R): D. E. Knuth, *The Art of Computer
//!   Programming*, Vol. 3, §6.4 (standard textbook algorithm).
//! - Non-cryptographic deterministic slot mixing: Zig standard library `std.hash.Wyhash` (MIT).
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const rules = @import("../../chain/root.zig").rules;
const block = @import("../../consensus/root.zig").block;
const catalog = @import("../catalog.zig");
const block_tx = @import("../../consensus/root.zig").block_transaction;
const v7 = @import("../../chain/root.zig").v7;

pub const window = @import("window.zig");
pub const Window = window.Window;
pub const WindowLimits = window.Limits;
pub const WindowConfig = window.Config;
pub const WindowMemory = window.Memory;
pub const WindowStats = window.Stats;
pub const LookupResult = window.LookupResult;
pub const RawLookupResult = window.RawLookupResult;
pub const SpendLookupResult = window.SpendLookupResult;
pub const SpendRawLookupResult = window.SpendRawLookupResult;
pub const AppendOutcome = window.AppendOutcome;
pub const SyncOutcome = window.SyncOutcome;
pub const scan_block_for_tx = window.scan_block_for_tx;
pub const scan_block_for_wtx = window.scan_block_for_wtx;
pub const scan_block_for_spend = window.scan_block_for_spend;
pub const scan_block_for_tx_from = window.scan_block_for_tx_from;
pub const scan_block_for_wtx_from = window.scan_block_for_wtx_from;
pub const scan_block_for_spend_from = window.scan_block_for_spend_from;

/// Explicit fail-closed error set for transaction indexing, rollback, and catalog lookups.
pub const Error = catalog.Error || error{
    InvalidConfig,
    EmptyIndex,
    InvalidHeight,
    UnexpectedHeight,
    BelowWindow,
    MalformedBlock,
    BlockCapacity,
    EntryCapacity,
    TableFull,
    ProbeLimit,
    SpendCapacity,
    SpendTableFull,
    SpendProbeLimit,
    CatalogMismatch,
    SourceMissingBlock,
};

/// Sentinel index indicating an empty hash slot or the end of a shadowed duplicate chain.
pub const none: u32 = std.math.maxInt(u32);

/// Maximum deterministic cyclic probe distance for any `txid` or `OutPoint` lookup/insert.
pub const max_probes: u32 = 128;

/// Maximum indexed block count, bounded by `catalog.max_entries`.
pub const max_blocks: u32 = catalog.max_entries;

const spend_seed_tag: u64 = 0x51e7_d00d_cafe_babe;

comptime {
    assert(max_probes >= 16 and max_probes <= 1024);
    assert(max_blocks == catalog.max_entries);
    assert(max_blocks < none);
    assert(@sizeOf(Entry) == 84);
    assert(@sizeOf(BlockSpan) == 48);
    assert(@sizeOf(SpendEntry) == 48);
}

/// Owned, pointer-free metadata for one indexed transaction in the chain.
pub const Entry = struct {
    txid: c.Hash,
    auth: c.Hash,
    height: u32,
    tx_index: u32,
    offset: u32,
    len: u32,
    prev_same_txid: u32 = none,
};

/// Per-block LIFO boundary record enabling O(removed) unwind and catalog hash verification.
pub const BlockSpan = struct {
    block_hash: c.Hash,
    entry_start: u32,
    entry_count: u32,
    spend_start: u32,
    spend_count: u32,
};

/// Owned, pointer-free record mapping a spent transparent outpoint to its spending `Entry`.
pub const SpendEntry = struct {
    prev: tx.OutPoint,
    spender_entry: u32,
    input_index: u32,
    prev_same_outpoint: u32 = none,
};

/// Public transaction location returned by `lookup` / `lookup_wtx` / `block_entry`.
pub const Location = struct {
    txid: c.Hash,
    auth: c.Hash,
    height: u32,
    tx_index: u32,
    offset: u32,
    len: u32,
};

/// Raw transaction slice borrowed directly from a `Catalog` or `BlockSource` plus its metadata.
pub const RawTx = struct {
    location: Location,
    bytes: []const u8,
};

/// Public location of the transaction and input index that spent a transparent outpoint.
pub const SpendLocation = struct {
    prev: tx.OutPoint,
    spender: Location,
    input_index: u32,
};

/// Read-only index telemetry and active high-water counts.
pub const Stats = struct {
    base_height: u32,
    block_count: u32,
    entry_count: u32,
    unique_txids: u32,
    spend_count: u32,
    unique_spends: u32,
    max_txid_probe: u32,
    max_spend_probe: u32,
};

/// Caller-supplied backing slices and deterministic probe seed for `Index.init`.
pub const Config = struct {
    blocks: []BlockSpan,
    entries: []Entry,
    slots: []u32,
    spend_entries: []SpendEntry = &.{},
    spend_slots: []u32 = &.{},
    seed: u64 = 0,
};

/// Compile-time capacity bounds for static startup allocation via `Memory(limits)`.
pub const Limits = struct {
    blocks: u32 = 16_384,
    entries: u32 = 1 << 18,
    slots: u32 = 1 << 19,
    spend_entries: u32 = 0,
    spend_slots: u32 = 0,
};

/// Static startup-only backing memory block for `Index` (zero heap allocation).
pub fn Memory(comptime limits: Limits) type {
    comptime {
        assert(limits.blocks >= 1 and limits.blocks <= max_blocks);
        assert(limits.entries >= 1 and limits.entries < none);
        assert(limits.slots >= 4 and std.math.isPowerOfTwo(limits.slots));
        assert((limits.spend_entries == 0) == (limits.spend_slots == 0));
        if (limits.spend_entries > 0) {
            assert(limits.spend_entries < none);
            assert(limits.spend_slots >= 4 and std.math.isPowerOfTwo(limits.spend_slots));
        }
    }
    return struct {
        blocks: [limits.blocks]BlockSpan,
        entries: [limits.entries]Entry,
        slots: [limits.slots]u32,
        spend_entries: [limits.spend_entries]SpendEntry,
        spend_slots: [limits.spend_slots]u32,

        pub fn init(self: *@This(), seed: u64) Index {
            const idx = Index.init(.{
                .blocks = &self.blocks,
                .entries = &self.entries,
                .slots = &self.slots,
                .spend_entries = &self.spend_entries,
                .spend_slots = &self.spend_slots,
                .seed = seed,
            }) catch unreachable;
            assert(idx.block_count == 0);
            assert(idx.entry_count == 0);
            return idx;
        }
    };
}

/// Optional read-only chain source interface for startup rebuilds and raw transaction serving.
pub const BlockSource = struct {
    ctx: *const anyopaque,
    network: rules.Network,
    low_height: u32,
    high_height: u32,
    block_at_fn: *const fn (ctx: *const anyopaque, height: u32) ?[]const u8,
    hash_at_fn: ?*const fn (ctx: *const anyopaque, height: u32) ?c.Hash = null,

    pub fn block_at(self: BlockSource, height: u32) ?[]const u8 {
        assert(@intFromPtr(self.ctx) != 0);
        if (height < self.low_height or height > self.high_height) return null;
        const result = self.block_at_fn(self.ctx, height);
        if (result) |bytes| assert(bytes.len <= c.max_block);
        return result;
    }

    pub fn hash_at(self: BlockSource, height: u32) ?c.Hash {
        assert(@intFromPtr(self.ctx) != 0);
        if (height < self.low_height or height > self.high_height) return null;
        const f = self.hash_at_fn orelse return null;
        const result = f(self.ctx, height);
        assert(self.low_height <= self.high_height);
        return result;
    }
};

/// Zero-allocation `BlockSource` adapter backed by a `catalog.Catalog` over `0..=cat.height`.
pub fn catalog_source(cat: *const catalog.Catalog) BlockSource {
    assert(cat.height < cat.entries.len);
    assert(cat.used <= cat.bodies.len);
    return .{
        .ctx = @ptrCast(cat),
        .network = cat.network,
        .low_height = 0,
        .high_height = cat.height,
        .block_at_fn = catalog_block_at,
        .hash_at_fn = catalog_hash_at,
    };
}

/// Zero-allocation `BlockSource` adapter over an explicit subrange `low_height..=high_height`.
pub fn catalog_source_range(
    cat: *const catalog.Catalog,
    low_height: u32,
    high_height: u32,
) Error!BlockSource {
    assert(cat.height < cat.entries.len);
    assert(cat.used <= cat.bodies.len);
    if (low_height > high_height or high_height > cat.height) return error.InvalidHeight;
    return .{
        .ctx = @ptrCast(cat),
        .network = cat.network,
        .low_height = low_height,
        .high_height = high_height,
        .block_at_fn = catalog_block_at,
        .hash_at_fn = catalog_hash_at,
    };
}

fn catalog_block_at(ctx: *const anyopaque, height: u32) ?[]const u8 {
    const cat: *const catalog.Catalog = @ptrCast(@alignCast(ctx));
    assert(cat.height < cat.entries.len);
    const bytes = cat.at(height) catch return null;
    assert(bytes.len <= c.max_block);
    return bytes;
}

fn catalog_hash_at(ctx: *const anyopaque, height: u32) ?c.Hash {
    const cat: *const catalog.Catalog = @ptrCast(@alignCast(ctx));
    assert(cat.height < cat.entries.len);
    if (height > cat.height) return null;
    assert(cat.entries[height].len <= c.max_block);
    return cat.entries[height].hash;
}

/// Bounded in-memory chain transaction index with deterministic probing and rollback restoration.
pub const Index = struct {
    blocks: []BlockSpan,
    entries: []Entry,
    slots: []u32,
    spend_entries: []SpendEntry,
    spend_slots: []u32,
    seed: u64,
    base_height: u32 = 0,
    block_count: u32 = 0,
    entry_count: u32 = 0,
    unique_txids: u32 = 0,
    spend_count: u32 = 0,
    unique_spends: u32 = 0,
    max_txid_probe: u32 = 0,
    max_spend_probe: u32 = 0,

    pub fn init(cfg: Config) Error!Index {
        if (cfg.blocks.len == 0 or cfg.blocks.len > max_blocks) return error.InvalidConfig;
        if (cfg.entries.len == 0 or cfg.entries.len >= none) return error.InvalidConfig;
        if (cfg.slots.len < 4 or cfg.slots.len >= none) return error.InvalidConfig;
        if (!std.math.isPowerOfTwo(cfg.slots.len)) return error.InvalidConfig;

        const has_spends = cfg.spend_entries.len > 0 or cfg.spend_slots.len > 0;
        if (has_spends) {
            if (cfg.spend_entries.len == 0 or cfg.spend_entries.len >= none) {
                return error.InvalidConfig;
            }
            if (cfg.spend_slots.len < 4 or cfg.spend_slots.len >= none) {
                return error.InvalidConfig;
            }
            if (!std.math.isPowerOfTwo(cfg.spend_slots.len)) return error.InvalidConfig;
        }

        @memset(cfg.slots, none);
        if (cfg.spend_slots.len > 0) @memset(cfg.spend_slots, none);

        const idx = Index{
            .blocks = cfg.blocks,
            .entries = cfg.entries,
            .slots = cfg.slots,
            .spend_entries = cfg.spend_entries,
            .spend_slots = cfg.spend_slots,
            .seed = cfg.seed,
        };
        assert(idx.unique_txids == 0);
        assert(idx.has_spend_index() == has_spends);
        return idx;
    }

    pub fn has_spend_index(self: *const Index) bool {
        assert((self.spend_entries.len > 0) == (self.spend_slots.len > 0));
        assert(self.spend_slots.len == 0 or std.math.isPowerOfTwo(self.spend_slots.len));
        return self.spend_slots.len > 0;
    }

    pub fn clear(self: *Index) void {
        @memset(self.slots, none);
        if (self.spend_slots.len > 0) @memset(self.spend_slots, none);
        self.base_height = 0;
        self.block_count = 0;
        self.entry_count = 0;
        self.unique_txids = 0;
        self.spend_count = 0;
        self.unique_spends = 0;
        self.max_txid_probe = 0;
        self.max_spend_probe = 0;
        assert(self.slots[0] == none);
        assert(self.block_count == 0);
    }

    pub fn tip_height(self: *const Index) ?u32 {
        assert(self.block_count <= self.blocks.len);
        if (self.block_count == 0) return null;
        const tip = self.base_height + self.block_count - 1;
        assert(tip >= self.base_height);
        return tip;
    }

    pub fn tip_hash(self: *const Index) ?c.Hash {
        assert(self.block_count <= self.blocks.len);
        if (self.block_count == 0) return null;
        const hash = self.blocks[self.block_count - 1].block_hash;
        assert(self.tip_height() != null);
        return hash;
    }

    /// True iff this index covers the complete chain from genesis (`0..=tip_height`).
    pub fn is_complete(self: *const Index) bool {
        assert(self.block_count <= self.blocks.len);
        const complete = self.block_count > 0 and self.base_height == 0;
        assert(!complete or self.tip_height().? + 1 == self.block_count);
        return complete;
    }

    /// True iff `height` falls inside `[base_height..=tip_height]`.
    pub fn covers_height(self: *const Index, height: u32) bool {
        assert(self.block_count <= self.blocks.len);
        const covered = self.block_slot(height) != null;
        assert(!covered or height >= self.base_height);
        return covered;
    }

    /// Returns the indexed block hash at `height`, or null if `height` is not covered.
    pub fn block_hash_at(self: *const Index, height: u32) ?c.Hash {
        const slot = self.block_slot(height) orelse return null;
        assert(slot < self.block_count);
        return self.blocks[slot].block_hash;
    }

    pub fn stats(self: *const Index) Stats {
        assert(self.unique_txids <= self.entry_count);
        assert(self.unique_spends <= self.spend_count);
        return .{
            .base_height = self.base_height,
            .block_count = self.block_count,
            .entry_count = self.entry_count,
            .unique_txids = self.unique_txids,
            .spend_count = self.spend_count,
            .unique_spends = self.unique_spends,
            .max_txid_probe = self.max_txid_probe,
            .max_spend_probe = self.max_spend_probe,
        };
    }

    pub fn block_tx_count(self: *const Index, height: u32) ?u32 {
        const slot = self.block_slot(height) orelse return null;
        const count = self.blocks[slot].entry_count;
        assert(count > 0);
        assert(self.blocks[slot].entry_start + count <= self.entry_count);
        return count;
    }

    pub fn block_entry(self: *const Index, height: u32, tx_index: u32) ?Location {
        const slot = self.block_slot(height) orelse return null;
        const span = &self.blocks[slot];
        if (tx_index >= span.entry_count) return null;
        const e = &self.entries[span.entry_start + tx_index];
        assert(e.height == height);
        assert(e.tx_index == tx_index);
        return entry_to_location(e);
    }

    /// Appends one validated parsed block with its raw serialized bytes at sequential `height`.
    /// Atomic: any error leaves the index unchanged (including restoring any shadowed duplicates).
    pub fn append_block(
        self: *Index,
        height: u32,
        parsed: *const block.Parsed,
        raw_block: []const u8,
    ) Error!void {
        const txs_start = try self.validate_append_inputs(height, parsed, raw_block);
        const prev_base = self.base_height;
        const prev_blocks = self.block_count;
        const prev_entries = self.entry_count;
        const prev_spends = self.spend_count;
        errdefer {
            self.rollback_partial(prev_entries, prev_spends, prev_blocks);
            self.base_height = prev_base;
        }

        if (self.block_count == 0) self.base_height = height;

        var reader = try c.Reader.init(raw_block[txs_start..]);
        for (0..parsed.count) |i| {
            const tx_index: u32 = @intCast(i);
            const rel_start = reader.pos;
            const decoded = try block_tx.BlockTx.read(&reader);
            const tx_offset: u32 = txs_start + rel_start;
            const tx_len: u32 = @intCast(decoded.raw_bytes().len);
            assert(tx_offset + tx_len <= raw_block.len);

            const tx_ids = decoded.ids();
            const entry_idx = try self.insert_tx_entry(.{
                .txid = tx_ids.txid,
                .auth = tx_ids.auth,
                .height = height,
                .tx_index = tx_index,
                .offset = tx_offset,
                .len = tx_len,
            });
            if (self.has_spend_index() and tx_index > 0) {
                try self.index_tx_spends(&decoded, entry_idx);
            }
        }
        if (reader.left() != 0) return error.TrailingData;

        self.blocks[self.block_count] = .{
            .block_hash = parsed.header.hash,
            .entry_start = prev_entries,
            .entry_count = self.entry_count - prev_entries,
            .spend_start = prev_spends,
            .spend_count = self.spend_count - prev_spends,
        };
        self.block_count += 1;
        assert(self.entry_count - prev_entries == parsed.count);
        assert(self.tip_height().? == height);
    }

    /// Parses and appends block `height` directly from `cat` (verifying catalog hash equality).
    pub fn append_from_catalog(self: *Index, cat: *const catalog.Catalog, height: u32) Error!void {
        const raw = try cat.at(height);
        const parsed = try block.Parsed.parse(raw, cat.network);
        if (!std.mem.eql(u8, &parsed.header.hash, &cat.entries[height].hash)) {
            return error.CatalogMismatch;
        }
        try self.append_block(height, &parsed, raw);
        assert(self.tip_height().? == height);
        assert(std.mem.eql(u8, &self.tip_hash().?, &cat.entries[height].hash));
    }

    /// Rebuilds the entire index from height `0..=cat.height` in `cat` (atomic fail-closed).
    pub fn rebuild_from_catalog(self: *Index, cat: *const catalog.Catalog) Error!void {
        try self.rebuild_from_source(catalog_source(cat));
        assert(self.block_count == cat.height + 1);
        assert(std.mem.eql(u8, &self.tip_hash().?, &cat.tip()));
    }

    /// Rebuilds the entire index from `source.low_height..=source.high_height` (fail-closed).
    pub fn rebuild_from_source(self: *Index, source: BlockSource) Error!void {
        if (source.low_height > source.high_height) return error.InvalidHeight;
        if (source.high_height == std.math.maxInt(u32)) return error.InvalidHeight;
        self.clear();
        errdefer self.clear();

        const span: u32 = source.high_height - source.low_height;
        if (span >= self.blocks.len) return error.BlockCapacity;

        var offset: u32 = 0;
        while (offset <= span) : (offset += 1) {
            const height = source.low_height + offset;
            const raw = source.block_at(height) orelse return error.SourceMissingBlock;
            const parsed = try block.Parsed.parse(raw, source.network);
            if (source.hash_at(height)) |expected_hash| {
                if (!std.mem.eql(u8, &parsed.header.hash, &expected_hash)) {
                    return error.CatalogMismatch;
                }
            }
            try self.append_block(height, &parsed, raw);
        }
        assert(self.base_height == source.low_height);
        assert(self.tip_height().? == source.high_height);
    }

    /// Rebuilds the maximal newest suffix `[start..=cat.height]` that fits in this `Index`
    /// in O(window_capacity) time without scanning older blocks. When the full chain fits,
    /// `base_height == 0` (`is_complete() == true`), identical to `rebuild_from_catalog`.
    pub fn rebuild_tail_from_catalog(self: *Index, cat: *const catalog.Catalog) Error!void {
        try self.rebuild_tail_from_source(catalog_source(cat));
        assert(self.block_count >= 1);
        assert(self.tip_height().? == cat.height);
        assert(std.mem.eql(u8, &self.tip_hash().?, &cat.tip()));
    }

    /// Rebuilds the maximal newest suffix `[start..=source.high_height]` that fits in this
    /// `Index` in O(window_capacity) time (never O(chain)). Atomic fail-closed on error.
    pub fn rebuild_tail_from_source(self: *Index, source: BlockSource) Error!void {
        if (source.low_height > source.high_height) return error.InvalidHeight;
        if (source.high_height == std.math.maxInt(u32)) return error.InvalidHeight;
        errdefer self.clear();

        var cur_start = try self.plan_tail_start(source);
        for (0..32) |_| {
            const sub = BlockSource{
                .ctx = source.ctx,
                .network = source.network,
                .low_height = cur_start,
                .high_height = source.high_height,
                .block_at_fn = source.block_at_fn,
                .hash_at_fn = source.hash_at_fn,
            };
            self.rebuild_from_source(sub) catch |err| {
                if (!is_capacity_error(err) or cur_start == source.high_height) return err;
                const remaining = source.high_height - cur_start;
                cur_start += @max(@as(u32, 1), remaining / 2);
                continue;
            };
            assert(self.base_height == cur_start);
            assert(self.tip_height().? == source.high_height);
            return;
        }
        return error.ProbeLimit;
    }

    fn plan_tail_start(self: *const Index, source: BlockSource) Error!u32 {
        assert(source.low_height <= source.high_height);
        assert(self.blocks.len >= 1 and self.entries.len >= 1);
        const entry_cap: u32 = @intCast(self.entries.len);
        const slot_cap = max_load(self.slots.len);
        const spend_cap: u32 = @intCast(self.spend_entries.len);
        const spend_slot_cap: u32 = if (self.has_spend_index())
            max_load(self.spend_slots.len)
        else
            0;

        var h = source.high_height;
        var start_height = source.high_height;
        var planned_blocks: u32 = 0;
        var planned_entries: u32 = 0;
        var planned_spends: u32 = 0;
        var expected_parent: c.Hash = undefined;

        while (planned_blocks < self.blocks.len) {
            const raw = source.block_at(h) orelse return error.SourceMissingBlock;
            const parsed = try block.Parsed.parse(raw, source.network);
            if (source.hash_at(h)) |expected_hash| {
                if (!std.mem.eql(u8, &parsed.header.hash, &expected_hash)) {
                    return error.CatalogMismatch;
                }
            }
            if (planned_blocks > 0 and !std.mem.eql(u8, &parsed.header.hash, &expected_parent)) {
                return error.WrongParent;
            }
            if (planned_blocks == 0) {
                if (parsed.count > entry_cap) return error.EntryCapacity;
            } else {
                if (parsed.count > entry_cap - planned_entries) break;
                if (parsed.count > slot_cap -| planned_entries) break;
            }
            const blk_spends: u32 = if (self.has_spend_index())
                try count_block_spends(&parsed, raw)
            else
                0;
            if (self.has_spend_index()) {
                if (planned_blocks == 0) {
                    if (blk_spends > spend_cap) return error.SpendCapacity;
                } else {
                    if (blk_spends > spend_cap - planned_spends) break;
                    if (blk_spends > spend_slot_cap -| planned_spends) break;
                }
            }
            start_height = h;
            expected_parent = parsed.header.parent;
            planned_blocks += 1;
            planned_entries += parsed.count;
            planned_spends += blk_spends;
            if (h == source.low_height) break;
            h -= 1;
        }
        assert(planned_blocks >= 1 and planned_blocks <= self.blocks.len);
        assert(start_height >= source.low_height and start_height <= source.high_height);
        return start_height;
    }

    /// Unwinds the index to keep `base_height..=target_height`, restoring any shadowed txids.
    pub fn unwind_to(self: *Index, target_height: u32) Error!void {
        const tip = self.tip_height() orelse return error.EmptyIndex;
        if (target_height < self.base_height or target_height > tip) return error.InvalidHeight;
        if (target_height == tip) return;

        const keep_blocks: u32 = target_height - self.base_height + 1;
        const first_removed = &self.blocks[keep_blocks];
        const keep_entries = first_removed.entry_start;
        const keep_spends = first_removed.spend_start;
        self.rollback_partial(keep_entries, keep_spends, keep_blocks);
        assert(self.tip_height().? == target_height);
        assert(self.block_count == keep_blocks);
    }

    /// Pops the single highest indexed block (allowing unwind all the way to empty).
    pub fn pop_block(self: *Index) Error!void {
        if (self.block_count == 0) return error.EmptyIndex;
        const keep_blocks = self.block_count - 1;
        const removed = &self.blocks[keep_blocks];
        self.rollback_partial(removed.entry_start, removed.spend_start, keep_blocks);
        if (self.block_count == 0) self.base_height = 0;
        assert(self.block_count == keep_blocks);
        assert(self.entry_count == removed.entry_start);
    }

    /// Deterministic bounded-probe lookup returning the newest active `Location` for `txid`.
    pub fn lookup(self: *const Index, txid: c.Hash) ?Location {
        const slot = self.find_txid_slot(&txid) orelse return null;
        const idx = self.slots[slot];
        assert(idx < self.entry_count);
        const entry = &self.entries[idx];
        assert(std.mem.eql(u8, &entry.txid, &txid));
        return entry_to_location(entry);
    }

    /// Looks up the newest active transaction matching both `txid` and ZIP 239/244 `auth` digest.
    pub fn lookup_wtx(self: *const Index, txid: c.Hash, auth: c.Hash) ?Location {
        const loc = self.lookup(txid) orelse return null;
        assert(std.mem.eql(u8, &loc.txid, &txid));
        if (!std.mem.eql(u8, &loc.auth, &auth)) return null;
        assert(std.mem.eql(u8, &loc.auth, &auth));
        return loc;
    }

    /// Looks up `txid` and returns its raw transaction bytes via `cat.at(height)` after verifying
    /// block hash and span bounds. Does not rehash the catalog or re-parse the block.
    pub fn lookup_raw(
        self: *const Index,
        cat: *const catalog.Catalog,
        txid: c.Hash,
    ) Error!?RawTx {
        const loc = self.lookup(txid) orelse return null;
        const bytes = try self.slice_from_catalog(cat, &loc);
        assert(bytes.len == loc.len);
        assert(std.mem.eql(u8, &loc.txid, &txid));
        return .{ .location = loc, .bytes = bytes };
    }

    /// Looks up `(txid, auth)` and returns raw transaction bytes via `cat.at(height)`.
    pub fn lookup_wtx_raw(
        self: *const Index,
        cat: *const catalog.Catalog,
        txid: c.Hash,
        auth: c.Hash,
    ) Error!?RawTx {
        const loc = self.lookup_wtx(txid, auth) orelse return null;
        const bytes = try self.slice_from_catalog(cat, &loc);
        assert(bytes.len == loc.len);
        assert(std.mem.eql(u8, &loc.auth, &auth));
        return .{ .location = loc, .bytes = bytes };
    }

    /// Looks up `txid` and returns raw transaction bytes from any `BlockSource`.
    pub fn lookup_raw_from(
        self: *const Index,
        source: BlockSource,
        txid: c.Hash,
    ) Error!?RawTx {
        const loc = self.lookup(txid) orelse return null;
        const bytes = try self.slice_from_source(source, &loc);
        assert(bytes.len == loc.len);
        assert(std.mem.eql(u8, &loc.txid, &txid));
        return .{ .location = loc, .bytes = bytes };
    }

    /// Returns true if the optional spend index is enabled and `prev` is currently spent.
    pub fn is_spent(self: *const Index, prev: tx.OutPoint) bool {
        if (!self.has_spend_index()) return false;
        const found = self.find_spend_slot(&prev) != null;
        assert(!found or self.unique_spends > 0);
        return found;
    }

    /// Looks up the newest active transaction that spent `prev` (returns null if unspent or
    /// if the optional spend index is disabled).
    pub fn lookup_spend(self: *const Index, prev: tx.OutPoint) ?SpendLocation {
        if (!self.has_spend_index()) return null;
        const slot = self.find_spend_slot(&prev) orelse return null;
        const s_idx = self.spend_slots[slot];
        assert(s_idx < self.spend_count);
        const spend = &self.spend_entries[s_idx];
        assert(spend.spender_entry < self.entry_count);
        return .{
            .prev = spend.prev,
            .spender = entry_to_location(&self.entries[spend.spender_entry]),
            .input_index = spend.input_index,
        };
    }

    /// Looks up the spending transaction of `prev` and returns its raw bytes via `cat.at`.
    pub fn lookup_spender_raw(
        self: *const Index,
        cat: *const catalog.Catalog,
        prev: tx.OutPoint,
    ) Error!?RawTx {
        const spend = self.lookup_spend(prev) orelse return null;
        const bytes = try self.slice_from_catalog(cat, &spend.spender);
        assert(bytes.len == spend.spender.len);
        assert(spend.prev.index == prev.index);
        return .{ .location = spend.spender, .bytes = bytes };
    }

    fn block_slot(self: *const Index, height: u32) ?u32 {
        if (self.block_count == 0) return null;
        if (height < self.base_height) return null;
        const slot = height - self.base_height;
        if (slot >= self.block_count) return null;
        assert(slot < self.blocks.len);
        return slot;
    }

    fn validate_append_inputs(
        self: *const Index,
        height: u32,
        parsed: *const block.Parsed,
        raw_block: []const u8,
    ) Error!u32 {
        if (self.block_count >= self.blocks.len) return error.BlockCapacity;
        if (self.block_count > 0) {
            const expected_height = std.math.add(u32, self.base_height, self.block_count) catch {
                return error.InvalidHeight;
            };
            if (height != expected_height) return error.UnexpectedHeight;
            const prev_hash = &self.blocks[self.block_count - 1].block_hash;
            if (!std.mem.eql(u8, &parsed.header.parent, prev_hash)) return error.WrongParent;
        } else if (height == std.math.maxInt(u32)) {
            return error.InvalidHeight;
        }
        return validate_block_layout(parsed, raw_block);
    }

    fn slice_from_catalog(
        self: *const Index,
        cat: *const catalog.Catalog,
        loc: *const Location,
    ) Error![]const u8 {
        const slot = self.block_slot(loc.height) orelse return error.CatalogMismatch;
        if (loc.height > cat.height) return error.CatalogMismatch;
        const expected_hash = &self.blocks[slot].block_hash;
        if (!std.mem.eql(u8, expected_hash, &cat.entries[loc.height].hash)) {
            return error.CatalogMismatch;
        }
        const raw_block = try cat.at(loc.height);
        const slice = try checked_tx_slice(raw_block, loc.offset, loc.len);
        assert(slice.len == loc.len);
        assert(loc.height <= cat.height);
        return slice;
    }

    fn slice_from_source(
        self: *const Index,
        source: BlockSource,
        loc: *const Location,
    ) Error![]const u8 {
        const slot = self.block_slot(loc.height) orelse return error.CatalogMismatch;
        if (source.hash_at(loc.height)) |actual_hash| {
            if (!std.mem.eql(u8, &self.blocks[slot].block_hash, &actual_hash)) {
                return error.CatalogMismatch;
            }
        }
        const raw_block = source.block_at(loc.height) orelse return error.SourceMissingBlock;
        const slice = try checked_tx_slice(raw_block, loc.offset, loc.len);
        assert(slice.len == loc.len);
        assert(slot < self.block_count);
        return slice;
    }

    fn insert_tx_entry(self: *Index, entry: Entry) Error!u32 {
        if (self.entry_count >= self.entries.len) return error.EntryCapacity;
        const new_idx = self.entry_count;
        const mask: u32 = @intCast(self.slots.len - 1);
        const home = hash_txid(self.seed, &entry.txid) & mask;
        const limit = probe_limit(self.slots.len);

        var step: u32 = 0;
        while (step < limit) : (step += 1) {
            const slot = (home +% step) & mask;
            const cur = self.slots[slot];
            if (cur == none) {
                if (self.unique_txids >= max_load(self.slots.len)) return error.TableFull;
                self.entries[new_idx] = entry;
                self.entries[new_idx].prev_same_txid = none;
                self.slots[slot] = new_idx;
                self.entry_count += 1;
                self.unique_txids += 1;
                if (step + 1 > self.max_txid_probe) self.max_txid_probe = step + 1;
                assert(self.unique_txids <= max_load(self.slots.len));
                return new_idx;
            }
            if (std.mem.eql(u8, &self.entries[cur].txid, &entry.txid)) {
                assert(cur < new_idx);
                self.entries[new_idx] = entry;
                self.entries[new_idx].prev_same_txid = cur;
                self.slots[slot] = new_idx;
                self.entry_count += 1;
                if (step + 1 > self.max_txid_probe) self.max_txid_probe = step + 1;
                return new_idx;
            }
        }
        return error.ProbeLimit;
    }

    fn index_tx_spends(
        self: *Index,
        decoded: *const block_tx.BlockTx,
        spender_entry: u32,
    ) Error!void {
        assert(self.has_spend_index());
        assert(spender_entry < self.entry_count);
        switch (decoded.*) {
            .legacy => |*l| {
                var reader = try c.Reader.init(l.inputs);
                for (0..l.input_count) |i| {
                    const input = try tx.Input.read(&reader);
                    if (input.prev.is_null()) continue;
                    try self.insert_spend_entry(.{
                        .prev = input.prev,
                        .spender_entry = spender_entry,
                        .input_index = @intCast(i),
                    });
                }
                assert(reader.left() == 0);
            },
            .v7 => |*v| try self.index_v7_spends(&v.view.transparent, spender_entry),
        }
    }

    fn index_v7_spends(
        self: *Index,
        tr: *const v7.Transparent,
        spender_entry: u32,
    ) Error!void {
        assert(self.has_spend_index());
        assert(spender_entry < self.entry_count);
        for (0..tr.input_count) |i| {
            const inp = tr.legacy_input(@intCast(i));
            if (inp.prev.is_null()) continue;
            try self.insert_spend_entry(.{
                .prev = .{ .hash = inp.prev.hash, .index = inp.prev.index },
                .spender_entry = spender_entry,
                .input_index = @intCast(i),
            });
        }
        for (0..tr.pq_input_count) |j| {
            const inp = tr.pq_input(@intCast(j));
            if (inp.prev.is_null()) continue;
            try self.insert_spend_entry(.{
                .prev = .{ .hash = inp.prev.hash, .index = inp.prev.index },
                .spender_entry = spender_entry,
                .input_index = tr.input_count + @as(u32, @intCast(j)),
            });
        }
    }

    fn insert_spend_entry(self: *Index, entry: SpendEntry) Error!void {
        assert(self.has_spend_index());
        if (self.spend_count >= self.spend_entries.len) return error.SpendCapacity;
        const new_idx = self.spend_count;
        const mask: u32 = @intCast(self.spend_slots.len - 1);
        const home = hash_outpoint(self.seed, &entry.prev) & mask;
        const limit = probe_limit(self.spend_slots.len);

        var step: u32 = 0;
        while (step < limit) : (step += 1) {
            const slot = (home +% step) & mask;
            const cur = self.spend_slots[slot];
            if (cur == none) {
                if (self.unique_spends >= max_load(self.spend_slots.len)) {
                    return error.SpendTableFull;
                }
                self.spend_entries[new_idx] = entry;
                self.spend_entries[new_idx].prev_same_outpoint = none;
                self.spend_slots[slot] = new_idx;
                self.spend_count += 1;
                self.unique_spends += 1;
                if (step + 1 > self.max_spend_probe) self.max_spend_probe = step + 1;
                assert(self.unique_spends <= max_load(self.spend_slots.len));
                return;
            }
            if (outpoint_eql(&self.spend_entries[cur].prev, &entry.prev)) {
                assert(cur < new_idx);
                self.spend_entries[new_idx] = entry;
                self.spend_entries[new_idx].prev_same_outpoint = cur;
                self.spend_slots[slot] = new_idx;
                self.spend_count += 1;
                if (step + 1 > self.max_spend_probe) self.max_spend_probe = step + 1;
                return;
            }
        }
        return error.SpendProbeLimit;
    }

    fn rollback_partial(
        self: *Index,
        keep_entries: u32,
        keep_spends: u32,
        keep_blocks: u32,
    ) void {
        assert(keep_entries <= self.entry_count);
        assert(keep_spends <= self.spend_count);
        assert(keep_blocks <= self.block_count);

        while (self.spend_count > keep_spends) {
            self.pop_top_spend();
        }
        while (self.entry_count > keep_entries) {
            self.pop_top_entry();
        }
        self.block_count = keep_blocks;
        assert(self.entry_count == keep_entries);
        assert(self.spend_count == keep_spends);
    }

    fn pop_top_entry(self: *Index) void {
        assert(self.entry_count > 0);
        const top_idx = self.entry_count - 1;
        const top = &self.entries[top_idx];
        const slot = self.find_txid_slot(&top.txid).?;
        assert(self.slots[slot] == top_idx);

        if (top.prev_same_txid != none) {
            assert(top.prev_same_txid < top_idx);
            assert(std.mem.eql(u8, &self.entries[top.prev_same_txid].txid, &top.txid));
            self.slots[slot] = top.prev_same_txid;
        } else {
            self.backward_shift_delete_txid(slot);
            self.unique_txids -= 1;
        }
        self.entry_count = top_idx;
    }

    fn pop_top_spend(self: *Index) void {
        assert(self.has_spend_index());
        assert(self.spend_count > 0);
        const top_idx = self.spend_count - 1;
        const top = &self.spend_entries[top_idx];
        const slot = self.find_spend_slot(&top.prev).?;
        assert(self.spend_slots[slot] == top_idx);

        if (top.prev_same_outpoint != none) {
            assert(top.prev_same_outpoint < top_idx);
            assert(outpoint_eql(&self.spend_entries[top.prev_same_outpoint].prev, &top.prev));
            self.spend_slots[slot] = top.prev_same_outpoint;
        } else {
            self.backward_shift_delete_spend(slot);
            self.unique_spends -= 1;
        }
        self.spend_count = top_idx;
    }

    fn find_txid_slot(self: *const Index, txid: *const c.Hash) ?u32 {
        const mask: u32 = @intCast(self.slots.len - 1);
        const home = hash_txid(self.seed, txid) & mask;
        const limit = probe_limit(self.slots.len);
        assert(std.math.isPowerOfTwo(self.slots.len));

        var step: u32 = 0;
        while (step < limit) : (step += 1) {
            const slot = (home +% step) & mask;
            const cur = self.slots[slot];
            if (cur == none) return null;
            assert(cur < self.entry_count);
            if (std.mem.eql(u8, &self.entries[cur].txid, txid)) return slot;
        }
        return null;
    }

    fn find_spend_slot(self: *const Index, prev: *const tx.OutPoint) ?u32 {
        assert(self.has_spend_index());
        const mask: u32 = @intCast(self.spend_slots.len - 1);
        const home = hash_outpoint(self.seed, prev) & mask;
        const limit = probe_limit(self.spend_slots.len);

        var step: u32 = 0;
        while (step < limit) : (step += 1) {
            const slot = (home +% step) & mask;
            const cur = self.spend_slots[slot];
            if (cur == none) return null;
            assert(cur < self.spend_count);
            if (outpoint_eql(&self.spend_entries[cur].prev, prev)) return slot;
        }
        return null;
    }

    fn backward_shift_delete_txid(self: *Index, removed_slot: u32) void {
        assert(removed_slot < self.slots.len);
        const mask: u32 = @intCast(self.slots.len - 1);
        var hole = removed_slot;
        var scan = (hole +% 1) & mask;
        var steps: usize = 0;
        while (steps < self.slots.len) : (steps += 1) {
            const candidate = self.slots[scan];
            if (candidate == none) {
                self.slots[hole] = none;
                assert(self.slots[hole] == none);
                assert(steps < self.slots.len);
                return;
            }
            const home = hash_txid(self.seed, &self.entries[candidate].txid) & mask;
            if (((hole -% home) & mask) < ((scan -% home) & mask)) {
                self.slots[hole] = candidate;
                hole = scan;
            }
            scan = (scan +% 1) & mask;
        }
        unreachable; // Guaranteed >= 25% empty slots by max_load.
    }

    fn backward_shift_delete_spend(self: *Index, removed_slot: u32) void {
        assert(self.has_spend_index());
        const mask: u32 = @intCast(self.spend_slots.len - 1);
        var hole = removed_slot;
        var scan = (hole +% 1) & mask;
        var steps: usize = 0;
        while (steps < self.spend_slots.len) : (steps += 1) {
            const candidate = self.spend_slots[scan];
            if (candidate == none) {
                self.spend_slots[hole] = none;
                assert(self.spend_slots[hole] == none);
                assert(steps < self.spend_slots.len);
                return;
            }
            const home = hash_outpoint(self.seed, &self.spend_entries[candidate].prev) & mask;
            if (((hole -% home) & mask) < ((scan -% home) & mask)) {
                self.spend_slots[hole] = candidate;
                hole = scan;
            }
            scan = (scan +% 1) & mask;
        }
        unreachable; // Guaranteed >= 25% empty slots by max_load.
    }
};

fn entry_to_location(entry: *const Entry) Location {
    assert(entry.len > 0 and entry.len <= c.max_block);
    assert(entry.offset <= c.max_block - entry.len);
    return .{
        .txid = entry.txid,
        .auth = entry.auth,
        .height = entry.height,
        .tx_index = entry.tx_index,
        .offset = entry.offset,
        .len = entry.len,
    };
}

/// Returns true if `err` represents a bounded table/block/entry capacity ceiling.
pub fn is_capacity_error(err: Error) bool {
    return switch (err) {
        error.BlockCapacity,
        error.EntryCapacity,
        error.TableFull,
        error.ProbeLimit,
        error.SpendCapacity,
        error.SpendTableFull,
        error.SpendProbeLimit,
        => true,
        else => false,
    };
}

/// Validates block framing consistency between `parsed` and `raw_block`, returning the byte
/// offset of the first transaction within `raw_block`.
pub fn validate_block_layout(parsed: *const block.Parsed, raw_block: []const u8) Error!u32 {
    if (raw_block.len == 0 or raw_block.len > c.max_block) return error.MalformedBlock;
    if (parsed.count == 0 or parsed.transactions.len == 0) return error.MalformedBlock;
    const hdr_len = parsed.header.raw.len;
    const count_len = c.compact_len(parsed.count);
    if (hdr_len + count_len + parsed.transactions.len != raw_block.len) {
        return error.MalformedBlock;
    }
    const txs_start: u32 = @intCast(hdr_len + count_len);
    if (parsed.header.raw.ptr != raw_block.ptr or
        parsed.transactions.ptr != raw_block.ptr + txs_start)
    {
        if (!std.mem.eql(u8, parsed.header.raw, raw_block[0..hdr_len])) {
            return error.MalformedBlock;
        }
        if (!std.mem.eql(u8, parsed.transactions, raw_block[txs_start..])) {
            return error.MalformedBlock;
        }
    }
    assert(txs_start < raw_block.len);
    assert(raw_block.len - txs_start == parsed.transactions.len);
    return txs_start;
}

/// Counts non-null transparent inputs across non-coinbase transactions in one block without
/// hashing transactions. Matches the exact spend count indexed by `Index.append_block`.
pub fn count_block_spends(parsed: *const block.Parsed, raw_block: []const u8) Error!u32 {
    const txs_start = try validate_block_layout(parsed, raw_block);
    var reader = try c.Reader.init(raw_block[txs_start..]);
    var spends: u32 = 0;
    for (0..parsed.count) |i| {
        const decoded = try block_tx.BlockTx.read(&reader);
        if (i == 0) continue;
        switch (decoded) {
            .legacy => |*l| {
                var ir = try c.Reader.init(l.inputs);
                for (0..l.input_count) |_| {
                    const inp = try tx.Input.read(&ir);
                    if (!inp.prev.is_null()) spends += 1;
                }
                assert(ir.left() == 0);
            },
            .v7 => |*v| {
                const tr = &v.view.transparent;
                for (0..tr.input_count) |j| {
                    if (!tr.legacy_input(@intCast(j)).prev.is_null()) spends += 1;
                }
                for (0..tr.pq_input_count) |j| {
                    if (!tr.pq_input(@intCast(j)).prev.is_null()) spends += 1;
                }
            },
        }
    }
    if (reader.left() != 0) return error.TrailingData;
    assert(spends <= raw_block.len / 36);
    return spends;
}

pub fn checked_tx_slice(raw_block: []const u8, offset: u32, len: u32) Error![]const u8 {
    if (len == 0 or offset > raw_block.len or len > raw_block.len - offset) {
        return error.CatalogMismatch;
    }
    const slice = raw_block[offset..][0..len];
    assert(slice.len == len);
    assert(offset + len <= raw_block.len);
    return slice;
}

fn probe_limit(slot_count: usize) u32 {
    assert(slot_count >= 4 and std.math.isPowerOfTwo(slot_count));
    const limit: u32 = @intCast(@min(slot_count, max_probes));
    assert(limit >= 4 and limit <= max_probes);
    return limit;
}

pub fn max_load(slot_count: usize) u32 {
    assert(slot_count >= 4 and std.math.isPowerOfTwo(slot_count));
    const limit: u32 = @intCast((slot_count * 3) / 4);
    assert(limit >= 3 and limit < slot_count);
    return limit;
}

fn hash_txid(seed: u64, txid: *const c.Hash) u32 {
    comptime assert(@sizeOf(c.Hash) == 32);
    const h = std.hash.Wyhash.hash(seed, txid);
    const mixed: u32 = @truncate(h ^ (h >> 32));
    assert(mixed == @as(u32, @truncate(h ^ (h >> 32))));
    return mixed;
}

fn hash_outpoint(seed: u64, prev: *const tx.OutPoint) u32 {
    var key: [36]u8 = undefined;
    @memcpy(key[0..32], &prev.hash);
    std.mem.writeInt(u32, key[32..36], prev.index, .little);
    const h = std.hash.Wyhash.hash(seed ^ spend_seed_tag, &key);
    assert(std.mem.readInt(u32, key[32..36], .little) == prev.index);
    return @truncate(h ^ (h >> 32));
}

pub fn outpoint_eql(a: *const tx.OutPoint, b: *const tx.OutPoint) bool {
    comptime assert(@sizeOf(c.Hash) == 32);
    comptime assert(@sizeOf(u32) == 4);
    return a.index == b.index and std.mem.eql(u8, &a.hash, &b.hash);
}

// ============================================================================
// Tests (invariants, mainnet blocks, nu7.zref, duplicate txids, rewinds, property oracle)
// ============================================================================

fn assert_table_invariants(idx: *const Index) void {
    const mask: u32 = @intCast(idx.slots.len - 1);
    const limit = probe_limit(idx.slots.len);
    var occupied: u32 = 0;
    for (idx.slots, 0..) |entry_idx, slot| {
        if (entry_idx == none) continue;
        occupied += 1;
        assert(entry_idx < idx.entry_count);
        const home = hash_txid(idx.seed, &idx.entries[entry_idx].txid) & mask;
        const dist = (@as(u32, @intCast(slot)) -% home) & mask;
        assert(dist < limit);
        var s: u32 = 0;
        while (s < dist) : (s += 1) {
            assert(idx.slots[(home +% s) & mask] != none);
        }
    }
    assert(occupied == idx.unique_txids);
    if (!idx.has_spend_index()) return;

    const smask: u32 = @intCast(idx.spend_slots.len - 1);
    const slimit = probe_limit(idx.spend_slots.len);
    var soccupied: u32 = 0;
    for (idx.spend_slots, 0..) |s_idx, slot| {
        if (s_idx == none) continue;
        soccupied += 1;
        assert(s_idx < idx.spend_count);
        const home = hash_outpoint(idx.seed, &idx.spend_entries[s_idx].prev) & smask;
        const dist = (@as(u32, @intCast(slot)) -% home) & smask;
        assert(dist < slimit);
        var s: u32 = 0;
        while (s < dist) : (s += 1) {
            assert(idx.spend_slots[(home +% s) & smask] != none);
        }
    }
    assert(soccupied == idx.unique_spends);
}

fn build_v5_coinbase_tx(
    out: []u8,
    height: u32,
    tag: u64,
    script_salt: u8,
) ![]const u8 {
    assert(out.len >= 128);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0005);
    try w.int(u32, tx.groups[5]);
    try w.int(u32, rules.Epoch.nu5.branch());
    try w.int(u32, 0);
    try w.int(u32, height);
    try w.compact(1);
    try w.put(&c.zero);
    try w.int(u32, 0xffff_ffff);
    try w.compact(10);
    try w.int(u8, 0x51);
    try w.int(u8, script_salt);
    try w.int(u64, tag);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(i64, 1_000_000);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.put(&.{ 0, 0, 0 }); // 0 sapling spends, 0 outputs, 0 orchard actions
    assert(w.pos < out.len);
    return w.written();
}

fn build_v5_spend_tx(
    out: []u8,
    prevs: []const tx.OutPoint,
    amount: i64,
    nonce_tag: u64,
) ![]const u8 {
    assert(prevs.len >= 1 and prevs.len <= 8);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0005);
    try w.int(u32, tx.groups[5]);
    try w.int(u32, rules.Epoch.nu5.branch());
    try w.int(u32, 0);
    try w.int(u32, 0);
    try w.compact(prevs.len);
    for (prevs) |prev| {
        try w.put(&prev.hash);
        try w.int(u32, prev.index);
        try w.compact(1);
        try w.int(u8, 0x51);
        try w.int(u32, 0xffff_ffff);
    }
    try w.compact(1);
    try w.int(i64, amount);
    try w.compact(9);
    try w.int(u8, 0x08);
    try w.int(u64, nonce_tag);
    try w.put(&.{ 0, 0, 0 });
    assert(w.pos <= out.len);
    return w.written();
}

fn build_regtest_block(
    out: []u8,
    parent_hash: c.Hash,
    nonce: u64,
    txs: []const []const u8,
) ![]const u8 {
    assert(txs.len >= 1);
    assert(out.len >= 256);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 4);
    try w.put(&parent_hash);
    try w.put(&c.zero);
    try w.put(&c.zero);
    try w.int(u32, 1_700_000_000 + @as(u32, @truncate(nonce)));
    try w.int(u32, 0x200f_0f0f);
    try w.int(u64, nonce);
    try w.put(&@as([24]u8, @splat(0)));
    try w.compact(36);
    try w.put(&@as([36]u8, @splat(0)));
    assert(w.pos == 177);
    try w.compact(txs.len);
    for (txs) |raw_tx| try w.put(raw_tx);
    return w.written();
}

test "config validation, empty behavior, and small mainnet catalog incremental + rebuild + rewind" {
    var bad_blocks: [1]BlockSpan = undefined;
    var bad_entries: [4]Entry = undefined;
    var bad_slots: [6]u32 = undefined; // non-power-of-two
    try std.testing.expectError(error.InvalidConfig, Index.init(.{
        .blocks = &bad_blocks,
        .entries = &bad_entries,
        .slots = &bad_slots,
    }));
    var good_slots: [8]u32 = undefined;
    var spend_entries: [4]SpendEntry = undefined;
    try std.testing.expectError(error.InvalidConfig, Index.init(.{
        .blocks = &bad_blocks,
        .entries = &bad_entries,
        .slots = &good_slots,
        .spend_entries = &spend_entries,
    }));

    const SmallMem = Memory(.{
        .blocks = 32,
        .entries = 64,
        .slots = 128,
        .spend_entries = 64,
        .spend_slots = 128,
    });
    var mem: SmallMem = undefined;
    var idx = mem.init(0x1234);

    // Empty queries fail closed or return null.
    try std.testing.expect(idx.lookup(c.zero) == null);
    try std.testing.expect(!idx.is_spent(.{ .hash = c.zero, .index = 0 }));
    try std.testing.expect(idx.tip_height() == null);
    try std.testing.expectError(error.EmptyIndex, idx.unwind_to(0));
    try std.testing.expectError(error.EmptyIndex, idx.pop_block());

    // Build real mainnet catalog with blocks 0..9.
    var cat_entries: [16]catalog.Entry = undefined;
    var cat_bytes: [32 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.mainnet, &cat_entries, &cat_bytes);
    const main_blocks = [_][]const u8{
        @embedFile("../../testdata/mainnet/main-1.bin"),
        @embedFile("../../testdata/mainnet/main-2.bin"),
        @embedFile("../../testdata/mainnet/main-3.bin"),
        @embedFile("../../testdata/mainnet/main-4.bin"),
        @embedFile("../../testdata/mainnet/main-5.bin"),
        @embedFile("../../testdata/mainnet/main-6.bin"),
        @embedFile("../../testdata/mainnet/main-7.bin"),
        @embedFile("../../testdata/mainnet/main-8.bin"),
        @embedFile("../../testdata/mainnet/main-9.bin"),
    };
    for (main_blocks) |raw| {
        const parsed = try block.Parsed.parse(raw, .mainnet);
        cat.publish(&parsed, raw);
    }

    // Incremental append from catalog 0..9.
    for (0..cat.height + 1) |h| {
        try idx.append_from_catalog(&cat, @intCast(h));
    }
    assert_table_invariants(&idx);
    try std.testing.expectEqual(@as(u32, 10), idx.block_count);
    try std.testing.expectEqual(@as(u32, 9), idx.tip_height().?);

    // Verify every transaction in blocks 0..9 via lookup_raw and lookup_wtx_raw.
    var txids: [10]c.Hash = undefined;
    for (0..10) |h| {
        const loc = idx.block_entry(@intCast(h), 0).?;
        txids[h] = loc.txid;
        const found = (try idx.lookup_raw(&cat, loc.txid)).?;
        try std.testing.expectEqual(@as(u32, @intCast(h)), found.location.height);
        const decoded = try tx.Tx.decode(found.bytes);
        const re_ids = digest.ids(&decoded);
        try std.testing.expectEqual(loc.txid, re_ids.txid);
        try std.testing.expectEqual(loc.auth, re_ids.auth);
        try std.testing.expect((try idx.lookup_wtx_raw(&cat, loc.txid, loc.auth)) != null);
    }

    // Rewind catalog without unwinding index -> CatalogMismatch fail-closed for discarded heights.
    cat.rewind(4);
    try std.testing.expectError(error.CatalogMismatch, idx.lookup_raw(&cat, txids[9]));
    try std.testing.expect((try idx.lookup_raw(&cat, txids[4])) != null);

    // Unwind index to match catalog height 4.
    try idx.unwind_to(4);
    assert_table_invariants(&idx);
    try std.testing.expectEqual(@as(u32, 4), idx.tip_height().?);
    try std.testing.expect(idx.lookup(txids[5]) == null);
    try std.testing.expect((try idx.lookup_raw(&cat, txids[4])) != null);

    // Startup rebuild from catalog matches exact state.
    var mem2: SmallMem = undefined;
    var rebuilt = mem2.init(0x9999);
    try rebuilt.rebuild_from_catalog(&cat);
    assert_table_invariants(&rebuilt);
    try std.testing.expectEqual(idx.entry_count, rebuilt.entry_count);
    for (0..5) |h| {
        try std.testing.expectEqual(idx.lookup(txids[h]).?, rebuilt.lookup(txids[h]).?);
    }
}

test "duplicate txid shadowing across heights with distinct auth digests restores on rollback" {
    const TestMem = Memory(.{
        .blocks = 16,
        .entries = 64,
        .slots = 16, // Tight slots (max_load = 12) to exercise shadowing under load too.
        .spend_entries = 64,
        .spend_slots = 16,
    });
    var mem: TestMem = undefined;
    var idx = mem.init(0xabcd);

    var cat_entries: [16]catalog.Entry = undefined;
    var cat_bytes: [64 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);
    try idx.append_from_catalog(&cat, 0);

    // Construct three v5 coinbase transactions with IDENTICAL txid (same height/tag/outputs)
    // but DIFFERENT script_salt -> ZIP 244 guarantees identical txid and distinct auth digests!
    var cb_bufs: [3][256]u8 = undefined;
    var cb_slices: [3][]const u8 = undefined;
    var cb_ids: [3]digest.Ids = undefined;
    for (0..3) |i| {
        cb_slices[i] = try build_v5_coinbase_tx(&cb_bufs[i], 100, 777, @intCast(i + 1));
        cb_ids[i] = digest.ids(&try tx.Tx.decode(cb_slices[i]));
    }
    // Confirm ZIP 244 property: identical txid, distinct auth digests.
    try std.testing.expectEqual(cb_ids[0].txid, cb_ids[1].txid);
    try std.testing.expectEqual(cb_ids[0].txid, cb_ids[2].txid);
    try std.testing.expect(!std.mem.eql(u8, &cb_ids[0].auth, &cb_ids[1].auth));
    try std.testing.expect(!std.mem.eql(u8, &cb_ids[1].auth, &cb_ids[2].auth));

    // Append heights 1, 2, 3 with the duplicate txid.
    var blk_buf: [1024]u8 = undefined;
    for (0..3) |i| {
        const raw = try build_regtest_block(&blk_buf, cat.tip(), @intCast(i + 1), &.{cb_slices[i]});
        const parsed = try block.Parsed.parse(raw, .regtest);
        cat.publish(&parsed, raw);
        try idx.append_block(@intCast(i + 1), &parsed, raw);
        assert_table_invariants(&idx);

        // Newest height and auth digest must always win; unique_txids stays 2 (genesis + dup).
        const loc = idx.lookup(cb_ids[0].txid).?;
        try std.testing.expectEqual(@as(u32, @intCast(i + 1)), loc.height);
        try std.testing.expectEqual(cb_ids[i].auth, loc.auth);
        try std.testing.expectEqual(@as(u32, 2), idx.unique_txids);
    }

    // Wtx lookup only matches the active newest auth digest.
    try std.testing.expect(idx.lookup_wtx(cb_ids[0].txid, cb_ids[2].auth) != null);
    try std.testing.expect(idx.lookup_wtx(cb_ids[0].txid, cb_ids[0].auth) == null);

    // Unwind 3 -> 2 -> 1 -> 0, asserting exact restoration of every shadowed auth and raw slice.
    try idx.unwind_to(2);
    cat.rewind(2);
    assert_table_invariants(&idx);
    const at2 = (try idx.lookup_raw(&cat, cb_ids[0].txid)).?;
    try std.testing.expectEqual(@as(u32, 2), at2.location.height);
    try std.testing.expectEqual(cb_ids[1].auth, at2.location.auth);
    try std.testing.expectEqualSlices(u8, cb_slices[1], at2.bytes);

    try idx.pop_block();
    cat.rewind(1);
    assert_table_invariants(&idx);
    const at1 = (try idx.lookup_raw(&cat, cb_ids[0].txid)).?;
    try std.testing.expectEqual(@as(u32, 1), at1.location.height);
    try std.testing.expectEqual(cb_ids[0].auth, at1.location.auth);
    try std.testing.expectEqualSlices(u8, cb_slices[0], at1.bytes);

    try idx.unwind_to(0);
    cat.rewind(0);
    assert_table_invariants(&idx);
    try std.testing.expect(idx.lookup(cb_ids[0].txid) == null);
    try std.testing.expectEqual(@as(u32, 1), idx.unique_txids);
}

test "atomic rollback on mid-block capacity failure and fork CatalogMismatch rejection" {
    const TinyMem = Memory(.{
        .blocks = 8,
        // Genesis (1) + Block 1 (1) + room for only 2 more -> 3-tx block fails mid-way!
        .entries = 4,
        .slots = 8,
        .spend_entries = 8,
        .spend_slots = 8,
    });
    var mem: TinyMem = undefined;
    var idx = mem.init(0x5555);

    var cat_entries: [8]catalog.Entry = undefined;
    var cat_bytes: [32 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);
    try idx.append_from_catalog(&cat, 0);

    var cb1_buf: [256]u8 = undefined;
    const cb1 = try build_v5_coinbase_tx(&cb1_buf, 1, 10, 1);
    const cb1_id = digest.ids(&try tx.Tx.decode(cb1));
    var blk1_buf: [1024]u8 = undefined;
    const blk1 = try build_regtest_block(&blk1_buf, cat.tip(), 1, &.{cb1});
    const parsed1 = try block.Parsed.parse(blk1, .regtest);
    cat.publish(&parsed1, blk1);
    try idx.append_block(1, &parsed1, blk1);

    // Block 2 has 3 transactions: tx0 shadows cb1_id, tx1 spends cb1_id:0, tx2 overflows entries!
    var cb2_dup_buf: [256]u8 = undefined;
    const cb2_dup = try build_v5_coinbase_tx(&cb2_dup_buf, 1, 10, 2);
    var sp1_buf: [256]u8 = undefined;
    const prev0 = tx.OutPoint{ .hash = cb1_id.txid, .index = 0 };
    const sp1 = try build_v5_spend_tx(&sp1_buf, &.{prev0}, 900_000, 1);
    var sp2_buf: [256]u8 = undefined;
    const prev1 = tx.OutPoint{ .hash = cb1_id.txid, .index = 1 };
    const sp2 = try build_v5_spend_tx(&sp2_buf, &.{prev1}, 800_000, 2);

    var blk2_buf: [2048]u8 = undefined;
    const blk2 = try build_regtest_block(&blk2_buf, cat.tip(), 2, &.{ cb2_dup, sp1, sp2 });
    const parsed2 = try block.Parsed.parse(blk2, .regtest);
    try std.testing.expectError(error.EntryCapacity, idx.append_block(2, &parsed2, blk2));

    // Verify 100% atomic rollback: cb1_id still points to height 1, prev0 is NOT spent!
    assert_table_invariants(&idx);
    try std.testing.expectEqual(@as(u32, 1), idx.tip_height().?);
    try std.testing.expectEqual(@as(u32, 2), idx.entry_count);
    try std.testing.expectEqual(@as(u32, 0), idx.spend_count);
    try std.testing.expectEqual(cb1_id.auth, idx.lookup(cb1_id.txid).?.auth);
    try std.testing.expect(!idx.is_spent(prev0));

    // Wrong parent and wrong height rejected fail-closed.
    try std.testing.expectError(error.UnexpectedHeight, idx.append_block(3, &parsed2, blk2));
    var wrong_parent_buf: [1024]u8 = undefined;
    const wrong_parent = try build_regtest_block(&wrong_parent_buf, c.zero, 99, &.{cb1});
    const parsed_wp = try block.Parsed.parse(wrong_parent, .regtest);
    try std.testing.expectError(error.WrongParent, idx.append_block(2, &parsed_wp, wrong_parent));

    // Replacing block 1 in catalog with a fork without unwinding idx -> CatalogMismatch!
    cat.rewind(0);
    var fork_buf: [1024]u8 = undefined;
    const fork_blk = try build_regtest_block(&fork_buf, cat.tip(), 77, &.{cb2_dup});
    const parsed_fork = try block.Parsed.parse(fork_blk, .regtest);
    cat.publish(&parsed_fork, fork_blk);
    try std.testing.expectError(error.CatalogMismatch, idx.lookup_raw(&cat, cb1_id.txid));
}

test "all 401 recorded Mainnet blocks in fixtures/nu7.zref (runtime test load only)" {
    const reference = @import("../../testing/root.zig").reference;

    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    const RecSlice = struct {
        blocks: [reference.count][]const u8,
        hashes: [reference.count]c.Hash,

        fn get_block(ctx: *const anyopaque, height: u32) ?[]const u8 {
            const self: *const @This() = @ptrCast(@alignCast(ctx));
            return self.blocks[height - reference.first];
        }
        fn get_hash(ctx: *const anyopaque, height: u32) ?c.Hash {
            const self: *const @This() = @ptrCast(@alignCast(ctx));
            return self.hashes[height - reference.first];
        }
    };

    const rec_store = try std.testing.allocator.create(RecSlice);
    defer std.testing.allocator.destroy(rec_store);
    var ref_reader = try reference.Reader.init(data);
    for (0..reference.count) |i| {
        const rec = try ref_reader.next();
        rec_store.blocks[i] = rec.bytes;
        rec_store.hashes[i] = rec.hash;
    }

    const source = BlockSource{
        .ctx = @ptrCast(rec_store),
        .network = .mainnet,
        .low_height = reference.first,
        .high_height = reference.last,
        .block_at_fn = RecSlice.get_block,
        .hash_at_fn = RecSlice.get_hash,
    };

    const Nu7Mem = Memory(.{
        .blocks = 512,
        .entries = 16_384,
        .slots = 32_768,
        .spend_entries = 32_768,
        .spend_slots = 65_536,
    });
    const mem = try std.testing.allocator.create(Nu7Mem);
    defer std.testing.allocator.destroy(mem);
    var idx = mem.init(0x0077_190a_d900_0001);

    try idx.rebuild_from_source(source);
    assert_table_invariants(&idx);
    const full_stats = idx.stats();
    try std.testing.expectEqual(@as(u32, reference.count), full_stats.block_count);
    try std.testing.expectEqual(@as(u32, reference.first), full_stats.base_height);
    try std.testing.expect(full_stats.entry_count > reference.count);
    try std.testing.expect(full_stats.spend_count > 0);
    try std.testing.expect(full_stats.max_txid_probe < max_probes);
    try std.testing.expect(full_stats.max_spend_probe < max_probes);

    // Verify every transaction and transparent spend across all 401 recorded mainnet blocks.
    var verified_txs: u32 = 0;
    var verified_spends: u32 = 0;
    for (0..reference.count) |i| {
        const height: u32 = reference.first + @as(u32, @intCast(i));
        const parsed = try block.Parsed.parse(rec_store.blocks[i], .mainnet);
        var tx_reader = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |tx_idx| {
            const decoded = try tx.Tx.read(&tx_reader);
            const expected_ids = digest.ids(&decoded);
            const raw_res = (try idx.lookup_raw_from(source, expected_ids.txid)).?;
            try std.testing.expectEqual(height, raw_res.location.height);
            try std.testing.expectEqual(@as(u32, @intCast(tx_idx)), raw_res.location.tx_index);
            try std.testing.expectEqual(expected_ids.auth, raw_res.location.auth);
            try std.testing.expectEqualSlices(u8, decoded.raw, raw_res.bytes);
            verified_txs += 1;

            if (tx_idx > 0 and decoded.input_count > 0) {
                var in_reader = try c.Reader.init(decoded.inputs);
                for (0..decoded.input_count) |in_idx| {
                    const inp = try tx.Input.read(&in_reader);
                    if (inp.prev.is_null()) continue;
                    const sp = idx.lookup_spend(inp.prev).?;
                    try std.testing.expectEqual(expected_ids.txid, sp.spender.txid);
                    try std.testing.expectEqual(height, sp.spender.height);
                    try std.testing.expectEqual(@as(u32, @intCast(in_idx)), sp.input_index);
                    verified_spends += 1;
                }
            }
        }
    }
    try std.testing.expectEqual(full_stats.entry_count, verified_txs);
    try std.testing.expectEqual(full_stats.spend_count, verified_spends);

    // Unwind to NU7 activation height (3,543,405), check post-activation gone, then re-append.
    const post_tx = idx.block_entry(reference.activation + 1, 0).?;
    const pre_tx = idx.block_entry(reference.activation, 0).?;
    try idx.unwind_to(reference.activation);
    assert_table_invariants(&idx);
    try std.testing.expect(idx.lookup(post_tx.txid) == null);
    try std.testing.expect(idx.lookup(pre_tx.txid) != null);

    var h: u32 = reference.activation + 1;
    while (h <= reference.last) : (h += 1) {
        const raw = source.block_at(h).?;
        const parsed = try block.Parsed.parse(raw, .mainnet);
        try idx.append_block(h, &parsed, raw);
    }
    assert_table_invariants(&idx);
    try std.testing.expectEqual(full_stats.entry_count, idx.entry_count);
    try std.testing.expectEqual(full_stats.unique_txids, idx.unique_txids);
    try std.testing.expectEqual(full_stats.spend_count, idx.spend_count);
    try std.testing.expect(idx.lookup(post_tx.txid) != null);
}

const OracleTx = struct {
    txid: c.Hash,
    auth: c.Hash,
    height: u32,
    tx_index: u32,
};

const OracleSpend = struct {
    prev: tx.OutPoint,
    spender_txid: c.Hash,
    height: u32,
    input_index: u32,
};

fn oracle_find_tx(list: []const OracleTx, txid: c.Hash) ?OracleTx {
    var i: usize = list.len;
    while (i > 0) {
        i -= 1;
        if (std.mem.eql(u8, &list[i].txid, &txid)) return list[i];
    }
    return null;
}

fn oracle_find_spend(list: []const OracleSpend, prev: tx.OutPoint) ?OracleSpend {
    var i: usize = list.len;
    while (i > 0) {
        i -= 1;
        if (outpoint_eql(&list[i].prev, &prev)) return list[i];
    }
    return null;
}

test "seeded property sequence matches linear reference oracle across duplicates and rewinds" {
    var prng = std.Random.DefaultPrng.init(0x7e57_c0de_f00d_2026);
    const rand = prng.random();

    const PropMem = Memory(.{
        .blocks = 64,
        .entries = 512,
        .slots = 64, // High load + frequent backward-shift deletions!
        .spend_entries = 512,
        .spend_slots = 64,
    });
    var mem: PropMem = undefined;
    var idx = mem.init(0xdead_beef);

    var cat_entries: [64]catalog.Entry = undefined;
    var cat_bytes: [256 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);
    try idx.append_from_catalog(&cat, 0);

    var oracle_txs: [512]OracleTx = undefined;
    var oracle_tx_len: usize = 0;
    var oracle_spends: [512]OracleSpend = undefined;
    var oracle_spend_len: usize = 0;
    var block_tx_ends: [64]usize = undefined;
    var block_spend_ends: [64]usize = undefined;

    const gen_loc = idx.block_entry(0, 0).?;
    oracle_txs[0] = .{ .txid = gen_loc.txid, .auth = gen_loc.auth, .height = 0, .tx_index = 0 };
    oracle_tx_len = 1;
    block_tx_ends[0] = 1;
    block_spend_ends[0] = 0;

    // Track all txids and outpoints ever seen (including unwound ones) to verify negative lookups.
    var history_txids: [256]c.Hash = undefined;
    var history_txid_len: usize = 1;
    history_txids[0] = gen_loc.txid;
    var history_outpoints: [256]tx.OutPoint = undefined;
    var history_outpoint_len: usize = 0;

    var nonce_counter: u64 = 1;
    for (0..120) |step| {
        const do_rewind = cat.height > 0 and (cat.height >= 24 or rand.uintLessThan(u8, 100) < 35);
        if (do_rewind) {
            const target = rand.uintLessThan(u32, cat.height);
            cat.rewind(target);
            try idx.unwind_to(target);
            oracle_tx_len = block_tx_ends[target];
            oracle_spend_len = block_spend_ends[target];
        } else {
            const next_height = cat.height + 1;
            const n_txs: usize = 1 + rand.uintLessThan(usize, 3);
            var tx_bufs: [3][256]u8 = undefined;
            var tx_slices: [3][]const u8 = undefined;

            // Deliberately reuse tag 0..7 frequently to trigger cross-height duplicate txids!
            const cb_tag: u64 = rand.uintLessThan(u64, 8);
            const cb_salt: u8 = @intCast((step % 200) + 1);
            tx_slices[0] = try build_v5_coinbase_tx(&tx_bufs[0], 50, cb_tag, cb_salt);

            var pending_spends: [2]tx.OutPoint = undefined;
            var pending_spend_count: usize = 0;
            for (1..n_txs) |ti| {
                const src_idx = rand.uintLessThan(usize, oracle_tx_len);
                const prev = tx.OutPoint{
                    .hash = oracle_txs[src_idx].txid,
                    .index = rand.uintLessThan(u32, 3),
                };
                pending_spends[pending_spend_count] = prev;
                pending_spend_count += 1;
                tx_slices[ti] = try build_v5_spend_tx(
                    &tx_bufs[ti],
                    &.{prev},
                    500_000,
                    nonce_counter + ti,
                );
            }

            var blk_buf: [2048]u8 = undefined;
            const raw = try build_regtest_block(
                &blk_buf,
                cat.tip(),
                nonce_counter,
                tx_slices[0..n_txs],
            );
            nonce_counter += 1;
            const parsed = try block.Parsed.parse(raw, .regtest);

            if (idx.append_block(next_height, &parsed, raw)) |_| {
                cat.publish(&parsed, raw);
                for (0..n_txs) |ti| {
                    const tids = digest.ids(&try tx.Tx.decode(tx_slices[ti]));
                    oracle_txs[oracle_tx_len] = .{
                        .txid = tids.txid,
                        .auth = tids.auth,
                        .height = next_height,
                        .tx_index = @intCast(ti),
                    };
                    oracle_tx_len += 1;
                    if (history_txid_len < history_txids.len) {
                        history_txids[history_txid_len] = tids.txid;
                        history_txid_len += 1;
                    }
                    if (ti > 0) {
                        const prev = pending_spends[ti - 1];
                        oracle_spends[oracle_spend_len] = .{
                            .prev = prev,
                            .spender_txid = tids.txid,
                            .height = next_height,
                            .input_index = 0,
                        };
                        oracle_spend_len += 1;
                        if (history_outpoint_len < history_outpoints.len) {
                            history_outpoints[history_outpoint_len] = prev;
                            history_outpoint_len += 1;
                        }
                    }
                }
                block_tx_ends[next_height] = oracle_tx_len;
                block_spend_ends[next_height] = oracle_spend_len;
            } else |err| {
                // Capacity exhaustion must fail cleanly and leave state unchanged!
                try std.testing.expect(err == error.TableFull or
                    err == error.ProbeLimit or
                    err == error.SpendTableFull or
                    err == error.SpendProbeLimit or
                    err == error.EntryCapacity or
                    err == error.SpendCapacity);
            }
        }

        // Cross-check EVERY invariant and EVERY historical txid & outpoint against linear oracle.
        assert_table_invariants(&idx);
        try std.testing.expectEqual(cat.height, idx.tip_height().?);
        try std.testing.expectEqual(@as(u32, @intCast(oracle_tx_len)), idx.entry_count);
        try std.testing.expectEqual(@as(u32, @intCast(oracle_spend_len)), idx.spend_count);

        for (history_txids[0..history_txid_len]) |txid| {
            const expected = oracle_find_tx(oracle_txs[0..oracle_tx_len], txid);
            const actual = try idx.lookup_raw(&cat, txid);
            if (expected) |exp| {
                const got = actual.?;
                try std.testing.expectEqual(exp.height, got.location.height);
                try std.testing.expectEqual(exp.tx_index, got.location.tx_index);
                try std.testing.expectEqual(exp.auth, got.location.auth);
                const re_ids = digest.ids(&try tx.Tx.decode(got.bytes));
                try std.testing.expectEqual(exp.txid, re_ids.txid);
                try std.testing.expectEqual(exp.auth, re_ids.auth);
            } else {
                try std.testing.expect(actual == null);
            }
        }

        for (history_outpoints[0..history_outpoint_len]) |op| {
            const expected = oracle_find_spend(oracle_spends[0..oracle_spend_len], op);
            const actual = try idx.lookup_spender_raw(&cat, op);
            if (expected) |exp| {
                const got = actual.?;
                try std.testing.expectEqual(exp.spender_txid, got.location.txid);
                try std.testing.expectEqual(exp.height, got.location.height);
                try std.testing.expect(idx.is_spent(op));
            } else {
                try std.testing.expect(actual == null);
                try std.testing.expect(!idx.is_spent(op));
            }
        }
    }
}

test "exact 75% load ceiling, duplicate-at-full shadowing, malformed raw_block, and no-spend mode" {
    // Minimal table: slots = 4 -> max_load = 3 unique txids, zero spend index backing.
    const BoundMem = Memory(.{
        .blocks = 8,
        .entries = 8,
        .slots = 4,
        .spend_entries = 0,
        .spend_slots = 0,
    });
    var mem: BoundMem = undefined;
    var idx = mem.init(0x2026);
    try std.testing.expect(!idx.has_spend_index());

    var cat_entries: [8]catalog.Entry = undefined;
    var cat_bytes: [32 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);
    try idx.append_from_catalog(&cat, 0); // unique #1 (genesis)

    // Height 1: unique #2.
    var cb1_buf: [256]u8 = undefined;
    const cb1 = try build_v5_coinbase_tx(&cb1_buf, 1, 100, 1);
    const cb1_id = digest.ids(&try tx.Tx.decode(cb1));
    var blk1_buf: [1024]u8 = undefined;
    const blk1 = try build_regtest_block(&blk1_buf, cat.tip(), 1, &.{cb1});
    const p1 = try block.Parsed.parse(blk1, .regtest);

    // Mismatched raw_block copy rejected fail-closed.
    var tampered = blk1_buf;
    tampered[0] ^= 0x01;
    try std.testing.expectError(
        error.MalformedBlock,
        idx.append_block(1, &p1, tampered[0..blk1.len]),
    );
    // Identical separate byte buffer succeeds.
    var copy_buf = blk1_buf;
    cat.publish(&p1, blk1);
    try idx.append_block(1, &p1, copy_buf[0..blk1.len]);

    // Height 2: unique #3 (fills table to exact max_load = 3/4 = 75%).
    var cb2_buf: [256]u8 = undefined;
    const cb2 = try build_v5_coinbase_tx(&cb2_buf, 2, 200, 1);
    var blk2_buf: [1024]u8 = undefined;
    const blk2 = try build_regtest_block(&blk2_buf, cat.tip(), 2, &.{cb2});
    const p2 = try block.Parsed.parse(blk2, .regtest);
    cat.publish(&p2, blk2);
    try idx.append_block(2, &p2, blk2);
    try std.testing.expectEqual(@as(u32, 3), idx.unique_txids);

    // Height 3 with a 4th unique txid MUST fail with TableFull (preserving empty slot invariant).
    var cb3_new_buf: [256]u8 = undefined;
    const cb3_new = try build_v5_coinbase_tx(&cb3_new_buf, 3, 300, 1);
    var blk3_new_buf: [1024]u8 = undefined;
    const blk3_new = try build_regtest_block(&blk3_new_buf, cat.tip(), 3, &.{cb3_new});
    const p3_new = try block.Parsed.parse(blk3_new, .regtest);
    try std.testing.expectError(error.TableFull, idx.append_block(3, &p3_new, blk3_new));
    assert_table_invariants(&idx);

    // Height 3 with a DUPLICATE of cb1_id at exact max_load MUST succeed and shadow height 1!
    var cb3_dup_buf: [256]u8 = undefined;
    const cb3_dup = try build_v5_coinbase_tx(&cb3_dup_buf, 1, 100, 9);
    const cb3_dup_id = digest.ids(&try tx.Tx.decode(cb3_dup));
    try std.testing.expectEqual(cb1_id.txid, cb3_dup_id.txid);
    var blk3_dup_buf: [1024]u8 = undefined;
    const blk3_dup = try build_regtest_block(&blk3_dup_buf, cat.tip(), 4, &.{cb3_dup});
    const p3_dup = try block.Parsed.parse(blk3_dup, .regtest);
    cat.publish(&p3_dup, blk3_dup);
    try idx.append_block(3, &p3_dup, blk3_dup);
    assert_table_invariants(&idx);
    try std.testing.expectEqual(@as(u32, 3), idx.lookup(cb1_id.txid).?.height);
    try std.testing.expectEqual(cb3_dup_id.auth, idx.lookup(cb1_id.txid).?.auth);

    // Popping height 3 restores height 1; popping all blocks empties index cleanly.
    try idx.pop_block();
    assert_table_invariants(&idx);
    try std.testing.expectEqual(@as(u32, 1), idx.lookup(cb1_id.txid).?.height);
    try std.testing.expectEqual(cb1_id.auth, idx.lookup(cb1_id.txid).?.auth);
    try idx.pop_block();
    try idx.pop_block();
    try idx.pop_block();
    assert_table_invariants(&idx);
    try std.testing.expectEqual(@as(u32, 0), idx.block_count);
    try std.testing.expectEqual(@as(u32, 0), idx.unique_txids);

    // Spend-disabled mode returns false/null even when indexing blocks with transparent spends.
    cat.rewind(1);
    try idx.rebuild_from_catalog(&cat);
    const prev = tx.OutPoint{ .hash = cb1_id.txid, .index = 0 };
    var sp_buf: [256]u8 = undefined;
    const sp = try build_v5_spend_tx(&sp_buf, &.{prev}, 900_000, 42);
    var blk_sp_buf: [1024]u8 = undefined;
    const blk_sp = try build_regtest_block(&blk_sp_buf, cat.tip(), 5, &.{ cb3_dup, sp });
    const p_sp = try block.Parsed.parse(blk_sp, .regtest);
    cat.publish(&p_sp, blk_sp);
    try idx.append_block(2, &p_sp, blk_sp);
    try std.testing.expect(!idx.is_spent(prev));
    try std.testing.expect(idx.lookup_spend(prev) == null);
    try std.testing.expect((try idx.lookup_spender_raw(&cat, prev)) == null);
}

const ModernRangeCtx = struct {
    blocks: [2][]const u8,
};

fn modern_range_block_at(ctx: *const anyopaque, height: u32) ?[]const u8 {
    const self: *const ModernRangeCtx = @ptrCast(@alignCast(ctx));
    assert(self.blocks.len == 2);
    if (height == 25) return self.blocks[0];
    if (height == 26) return self.blocks[1];
    assert(height < 25 or height > 26);
    return null;
}

fn build_v7_spend_test_tx(
    out: []u8,
    legacy_prev: tx.OutPoint,
    pq_prev: tx.OutPoint,
) ![]const u8 {
    assert(!legacy_prev.is_null());
    assert(!pq_prev.is_null());
    var tr_buf: [256]u8 = undefined;
    var tw = c.Writer{ .bytes = &tr_buf };
    try tw.compact(1); // 1 legacy input
    try tw.put(&legacy_prev.hash);
    try tw.int(u32, legacy_prev.index);
    try tw.int(u32, 0xffff_ffff);
    try tw.compact(0); // 0 legacy outputs
    try tw.compact(1); // 1 PQ input
    try tw.put(&pq_prev.hash);
    try tw.int(u32, pq_prev.index);
    try tw.int(u32, 0xffff_ffff);
    try tw.compact(1); // 1 PQ output
    try tw.int(u64, 5_000);
    try tw.int(u8, v7.pq_format_0);
    try tw.int(u8, v7.pq_scheme_bonsai);
    try tw.put(&c.sha256d("v7-lookup-out"));
    try tw.int(u32, 0);
    const tr = tw.written();

    var auth_buf: [64]u8 = undefined;
    var aw = c.Writer{ .bytes = &auth_buf };
    try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0, 0x00 });
    try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0, 0x01, 0x51 });
    const tr_auth = aw.written();

    var w = c.Writer{ .bytes = out };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, v7.nu8_branch_id);
    try w.int(u32, 0);
    try w.compact(2);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.int(i64, 1_000);
    try w.compact(v7.bundle_fee);
    try w.compact(0);
    try w.int(i64, -1_000);
    try w.compact(1);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.compact(tr.len);
    try w.put(tr);
    try w.compact(1);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.compact(tr_auth.len);
    try w.put(tr_auth);
    return w.written();
}

test "v7 modern regtest blocks and v7 legacy+PQ spend indexing, rebuild, raw lookup, and unwind" {
    const V7Mem = Memory(.{
        .blocks = 16,
        .entries = 32,
        .slots = 64,
        .spend_entries = 32,
        .spend_slots = 64,
    });
    var mem: V7Mem = undefined;
    var idx = mem.init(0x7777);

    // 1. Rebuild & raw lookup over real stock modern Regtest NU8 blocks 25..26.
    const b25 = @embedFile("../../testdata/regtest/modern-25.bin");
    const b26 = @embedFile("../../testdata/regtest/modern-26.bin");
    const src_ctx = ModernRangeCtx{ .blocks = .{ b25, b26 } };
    const source = BlockSource{
        .ctx = &src_ctx,
        .network = .regtest,
        .low_height = 25,
        .high_height = 26,
        .block_at_fn = modern_range_block_at,
    };
    try idx.rebuild_from_source(source);
    assert_table_invariants(&idx);
    try std.testing.expectEqual(@as(u32, 2), idx.block_count);
    try std.testing.expectEqual(@as(u32, 2), idx.entry_count);

    const p25 = try block.Parsed.parse(b25, .regtest);
    const p26 = try block.Parsed.parse(b26, .regtest);
    const cb25 = try block_tx.V7BlockTx.decode(p25.transactions);
    const cb26 = try block_tx.V7BlockTx.decode(p26.transactions);
    try std.testing.expectEqual(p25.header.merkle_root, cb25.tx_ids.txid);
    try std.testing.expectEqual(p26.header.merkle_root, cb26.tx_ids.txid);

    const loc25 = idx.lookup_wtx(cb25.tx_ids.txid, cb25.tx_ids.auth).?;
    try std.testing.expectEqual(@as(u32, 25), loc25.height);
    const raw25 = (try idx.lookup_raw_from(source, cb25.tx_ids.txid)).?;
    try std.testing.expectEqualSlices(u8, p25.transactions, raw25.bytes);
    const raw26 = (try idx.lookup_raw_from(source, cb26.tx_ids.txid)).?;
    try std.testing.expectEqualSlices(u8, p26.transactions, raw26.bytes);

    // 2. Append a synthetic NU8 block containing v7 coinbase + v7 tx spending legacy & PQ inputs.
    const leg_prev = tx.OutPoint{ .hash = cb25.tx_ids.txid, .index = 0 };
    const pq_prev = tx.OutPoint{ .hash = cb26.tx_ids.txid, .index = 1 };
    var v7_sp_buf: [512]u8 = undefined;
    const v7_sp = try build_v7_spend_test_tx(&v7_sp_buf, leg_prev, pq_prev);
    const v7_sp_tx = try block_tx.V7BlockTx.decode(v7_sp);

    var cat_entries: [8]catalog.Entry = undefined;
    var cat_bytes: [32 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &cat_entries, &cat_bytes);
    var blk_buf: [2048]u8 = undefined;
    const cb_v7 = @embedFile("../../testdata/v7/v7-vec-4.bin");
    const blk1 = try build_regtest_block(&blk_buf, cat.tip(), 100, &.{ cb_v7, v7_sp });
    const p1 = try block.Parsed.parse(blk1, .regtest);
    cat.publish(&p1, blk1);

    try idx.rebuild_from_catalog(&cat);
    assert_table_invariants(&idx);
    const raw_sp = (try idx.lookup_wtx_raw(&cat, v7_sp_tx.tx_ids.txid, v7_sp_tx.tx_ids.auth)).?;
    try std.testing.expectEqualSlices(u8, v7_sp, raw_sp.bytes);

    // Both legacy input (index 0) and PQ input (index 1) are indexed in spend lookup!
    const sp_leg = idx.lookup_spend(leg_prev).?;
    try std.testing.expectEqual(v7_sp_tx.tx_ids.txid, sp_leg.spender.txid);
    try std.testing.expectEqual(@as(u32, 0), sp_leg.input_index);
    const sp_pq = idx.lookup_spend(pq_prev).?;
    try std.testing.expectEqual(v7_sp_tx.tx_ids.txid, sp_pq.spender.txid);
    try std.testing.expectEqual(@as(u32, 1), sp_pq.input_index);
    const raw_spender = (try idx.lookup_spender_raw(&cat, pq_prev)).?;
    try std.testing.expectEqualSlices(u8, v7_sp, raw_spender.bytes);

    // Unwind removes v7 tx and both legacy & PQ spend entries cleanly.
    try idx.unwind_to(0);
    assert_table_invariants(&idx);
    try std.testing.expect(idx.lookup(v7_sp_tx.tx_ids.txid) == null);
    try std.testing.expect(!idx.is_spent(leg_prev));
    try std.testing.expect(!idx.is_spent(pq_prev));
}

test {
    _ = @import("window_test.zig");
}
