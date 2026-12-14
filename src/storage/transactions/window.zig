//! Bounded two-generation sliding-window wrapper over `tx_lookup.Index` plus explicit
//! single-block and bounded-range catalog fallback scanners.
//!
//! Architecture and invariants:
//! - Wraps two independent `tx_lookup.Index` generations (`banks[0]` and `banks[1]`) selected by
//!   `newer_side: u1`: `newer = &banks[newer_side]`, `older = &banks[1 - newer_side]`.
//! - When the chain fits within 1 or 2 banks starting at height `0`, `is_complete() == true`
//!   (full historical coverage, zero overhead beyond O(1) lookup).
//! - When `newer` reaches any capacity ceiling (`blocks`, `entries`, `slots`, or optional
//!   `spend_*`), `append_block` clears `older` (O(bank slots), zero block re-parsing), flips
//!   `newer_side`, and inserts the new block into the freshly cleared generation. Amortized
//!   append cost stays O(txs_in_block) with ZERO O(chain) work at Mainnet scale (`<= 2^24`
//!   blocks, `u64` mapped catalog offsets).
//! - Always retains at least 50% of total two-bank capacity (one full generation) after any
//!   rotation while keeping `older` and `newer` strictly contiguous:
//!   `older.block_count > 0 => newer.block_count > 0`, `older.tip_height + 1 == newer.base_height`.
//! - Tri-state lookup results (`LookupResult`, `RawLookupResult`, `SpendLookupResult`,
//!   `SpendRawLookupResult`) never falsely assert absence when `base_height > 0` or empty:
//!   a miss inside a partial window explicitly returns `.outside_window`, never `.absent`.
//! - Duplicate `txid` and spent `OutPoint` lookups always consult `newer` before `older`,
//!   preserving newest-wins shadowing across generations and restoring shadowed entries cleanly
//!   on `unwind_to` / `pop_block` even across bank boundaries.
//! - Explicit fallback helpers (`lookup_in_block`, `lookup_raw_with_fallback`,
//!   `lookup_wtx_raw_with_fallback`, `lookup_spend_with_fallback`, `scan_block_for_*`) read
//!   older blocks directly from `catalog.Catalog` (`cat.at`, supporting `.buffer`, `.mapped`
//!   with `u64` offsets, and `.staged`) or any `BlockSource`, handling both legacy v1..v6 and
//!   NU8 v7 blocks (including legacy and PQ transparent inputs).
//!
//! Provenance and licensing:
//! - Two-generation double-buffered sliding window pattern: standard generational eviction
//!   design tailored for zero-heap bounded-memory Zcash indexing.
//! - Zcash transaction framing, `txid`/`auth` digests, and v7 transparent/PQ input layouts:
//!   Zcash Protocol Specification §7.1.2, ZIP 229, ZIP 239, ZIP 244, ZIP 248, ZIP 273
//!   (Electric Coin Company, CC-BY-SA-4.0 / Zcash ZIPs MIT) via
//!   `src/storage/transactions/lookup.zig`,
//!   `src/storage/catalog.zig`, and `src/consensus/block_transaction.zig`.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const block = @import("../../consensus/root.zig").block;
const catalog = @import("../catalog.zig");
const block_tx = @import("../../consensus/root.zig").block_transaction;
const tx_lookup = @import("lookup.zig");

const Error = tx_lookup.Error;
const Index = tx_lookup.Index;
const Location = tx_lookup.Location;
const RawTx = tx_lookup.RawTx;
const SpendLocation = tx_lookup.SpendLocation;
const BlockSource = tx_lookup.BlockSource;

const bank_seed_mix: u64 = 0x9e37_79b9_7f4a_7c15;

comptime {
    assert(bank_seed_mix != 0);
    assert((Limits{}).per_bank.blocks * 2 == (tx_lookup.Limits{}).blocks);
    assert((Limits{}).per_bank.entries * 2 == (tx_lookup.Limits{}).entries);
    assert((Limits{}).per_bank.slots * 2 == (tx_lookup.Limits{}).slots);
}

/// Authoritative tri-state result for chain-wide `txid`/`wtxid` lookup.
/// `.absent` is returned ONLY when the window covers `0..=tip_height` (or fallback scanned to 0).
pub const LookupResult = union(enum) {
    found: Location,
    absent,
    outside_window,
};

/// Authoritative tri-state result for chain-wide raw transaction lookup.
pub const RawLookupResult = union(enum) {
    found: RawTx,
    absent,
    outside_window,
};

/// Authoritative tri-state result for spent-outpoint lookup.
pub const SpendLookupResult = union(enum) {
    found: SpendLocation,
    absent,
    outside_window,
    disabled,
};

/// Authoritative tri-state result for raw spending-transaction lookup.
pub const SpendRawLookupResult = union(enum) {
    found: RawTx,
    absent,
    outside_window,
    disabled,
};

/// Outcome of appending one block to `Window`.
pub const AppendOutcome = enum {
    appended,
    rotated,
};

/// Outcome of synchronizing `Window` against a `catalog.Catalog`.
pub const SyncOutcome = enum {
    up_to_date,
    appended,
    rotated,
    unwound,
    rebuilt_tail,
};

/// Compile-time per-bank capacity bounds for static startup allocation via `Memory(limits)`.
/// Default total memory across both banks matches `tx_lookup.Memory(.{})` (~23.75 MiB):
/// 16,384 blocks, 262,144 entries, 524,288 slots, retaining >= 50% on every rotation.
pub const Limits = struct {
    per_bank: tx_lookup.Limits = .{
        .blocks = 8_192,
        .entries = 1 << 17,
        .slots = 1 << 18,
        .spend_entries = 0,
        .spend_slots = 0,
    },
};

/// Caller-supplied backing configurations for the two independent generations of a `Window`.
pub const Config = struct {
    banks: [2]tx_lookup.Config,
};

/// Static startup-only two-bank backing memory for `Window` (zero heap allocation).
pub fn Memory(comptime limits: Limits) type {
    const BankMem = tx_lookup.Memory(limits.per_bank);
    return struct {
        banks: [2]BankMem,

        pub fn init(self: *@This(), seed: u64) Window {
            const win = Window.init(.{
                .banks = .{
                    .{
                        .blocks = &self.banks[0].blocks,
                        .entries = &self.banks[0].entries,
                        .slots = &self.banks[0].slots,
                        .spend_entries = &self.banks[0].spend_entries,
                        .spend_slots = &self.banks[0].spend_slots,
                        .seed = seed,
                    },
                    .{
                        .blocks = &self.banks[1].blocks,
                        .entries = &self.banks[1].entries,
                        .slots = &self.banks[1].slots,
                        .spend_entries = &self.banks[1].spend_entries,
                        .spend_slots = &self.banks[1].spend_slots,
                        .seed = seed ^ bank_seed_mix,
                    },
                },
            }) catch unreachable;
            assert(win.is_empty());
            assert(win.rotations == 0);
            return win;
        }
    };
}

/// Read-only telemetry snapshot for a two-generation `Window`.
pub const Stats = struct {
    base_height: u32,
    tip_height: ?u32,
    is_complete: bool,
    block_count: u32,
    entry_count: u32,
    spend_count: u32,
    older: tx_lookup.Stats,
    newer: tx_lookup.Stats,
    rotations: u64,
    rebuilds: u64,
    evicted_blocks: u64,
};

/// Bounded two-generation sliding-window transaction lookup index.
pub const Window = struct {
    banks: [2]Index,
    newer_side: u1 = 0,
    rotations: u64 = 0,
    rebuilds: u64 = 0,
    evicted_blocks: u64 = 0,

    pub fn init(cfg: Config) Error!Window {
        const b0 = try Index.init(cfg.banks[0]);
        const b1 = try Index.init(cfg.banks[1]);
        if (b0.has_spend_index() != b1.has_spend_index()) return error.InvalidConfig;
        const win = Window{ .banks = .{ b0, b1 } };
        assert(win.is_empty());
        assert(win.banks[0].has_spend_index() == win.banks[1].has_spend_index());
        return win;
    }

    pub fn clear(self: *Window) void {
        self.banks[0].clear();
        self.banks[1].clear();
        self.newer_side = 0;
        assert(self.is_empty());
        assert(self.block_count() == 0);
    }

    pub fn newer(self: *const Window) *const Index {
        assert(self.banks[0].has_spend_index() == self.banks[1].has_spend_index());
        assert(self.older().block_count == 0 or self.banks[self.newer_side].block_count > 0);
        return &self.banks[self.newer_side];
    }

    pub fn older(self: *const Window) *const Index {
        assert(self.banks[0].has_spend_index() == self.banks[1].has_spend_index());
        const other: u1 = self.newer_side ^ 1;
        assert(other != self.newer_side);
        return &self.banks[other];
    }

    fn newer_mut(self: *Window) *Index {
        assert(self.banks[0].has_spend_index() == self.banks[1].has_spend_index());
        assert(self.older().block_count == 0 or self.banks[self.newer_side].block_count > 0);
        return &self.banks[self.newer_side];
    }

    fn older_mut(self: *Window) *Index {
        assert(self.banks[0].has_spend_index() == self.banks[1].has_spend_index());
        const other: u1 = self.newer_side ^ 1;
        assert(other != self.newer_side);
        return &self.banks[other];
    }

    pub fn has_spend_index(self: *const Window) bool {
        const has0 = self.banks[0].has_spend_index();
        assert(has0 == self.banks[1].has_spend_index());
        assert(!has0 or self.banks[0].spend_slots.len >= 4);
        return has0;
    }

    pub fn is_empty(self: *const Window) bool {
        const empty = self.newer().block_count == 0;
        if (empty) assert(self.older().block_count == 0);
        assert(!empty or self.newer().entry_count == 0);
        return empty;
    }

    /// True iff this window covers every block from genesis (`0..=tip_height`).
    pub fn is_complete(self: *const Window) bool {
        assert(self.older().block_count == 0 or self.newer().block_count > 0);
        if (self.is_empty()) return false;
        const complete = self.base_height() == 0;
        assert(!complete or self.tip_height().? + 1 == self.block_count());
        return complete;
    }

    pub fn base_height(self: *const Window) u32 {
        if (self.older().block_count > 0) {
            assert(self.newer().block_count > 0);
            assert(self.older().base_height < self.newer().base_height);
            return self.older().base_height;
        }
        assert(self.older().block_count == 0);
        return self.newer().base_height;
    }

    pub fn tip_height(self: *const Window) ?u32 {
        const tip = self.newer().tip_height();
        if (tip == null) assert(self.older().block_count == 0);
        if (tip) |t| assert(t >= self.base_height());
        return tip;
    }

    pub fn tip_hash(self: *const Window) ?c.Hash {
        const hash = self.newer().tip_hash();
        assert((hash == null) == self.is_empty());
        assert((hash != null) == (self.tip_height() != null));
        return hash;
    }

    pub fn block_count(self: *const Window) u32 {
        const count = self.older().block_count + self.newer().block_count;
        assert(count <= self.max_block_capacity());
        assert((count == 0) == self.is_empty());
        return count;
    }

    pub fn max_block_capacity(self: *const Window) u32 {
        const sum: u64 = @as(u64, self.banks[0].blocks.len) + @as(u64, self.banks[1].blocks.len);
        const cap: u32 = @intCast(@min(sum, @as(u64, tx_lookup.max_blocks)));
        assert(cap >= 2 or self.banks[0].blocks.len == 1);
        assert(cap <= tx_lookup.max_blocks);
        return cap;
    }

    pub fn covers_height(self: *const Window, height: u32) bool {
        const in_new = self.newer().covers_height(height);
        const in_old = self.older().covers_height(height);
        assert(!(in_new and in_old));
        assert(!(in_new or in_old) or !self.is_empty());
        return in_new or in_old;
    }

    pub fn block_hash_at(self: *const Window, height: u32) ?c.Hash {
        if (self.newer().block_hash_at(height)) |h| {
            assert(!self.older().covers_height(height));
            assert(height >= self.newer().base_height);
            return h;
        }
        return self.older().block_hash_at(height);
    }

    pub fn block_tx_count(self: *const Window, height: u32) ?u32 {
        if (self.newer().block_tx_count(height)) |cnt| {
            assert(!self.older().covers_height(height));
            assert(cnt > 0);
            return cnt;
        }
        return self.older().block_tx_count(height);
    }

    pub fn block_entry(self: *const Window, height: u32, tx_index: u32) ?Location {
        if (self.newer().covers_height(height)) {
            assert(!self.older().covers_height(height));
            const loc = self.newer().block_entry(height, tx_index);
            if (loc) |l| assert(l.height == height and l.tx_index == tx_index);
            return loc;
        }
        return self.older().block_entry(height, tx_index);
    }

    pub fn stats(self: *const Window) Stats {
        const older_s = self.older().stats();
        const newer_s = self.newer().stats();
        assert(older_s.block_count == 0 or newer_s.block_count > 0);
        assert(older_s.block_count + newer_s.block_count <= self.max_block_capacity());
        return .{
            .base_height = self.base_height(),
            .tip_height = self.tip_height(),
            .is_complete = self.is_complete(),
            .block_count = older_s.block_count + newer_s.block_count,
            .entry_count = older_s.entry_count + newer_s.entry_count,
            .spend_count = older_s.spend_count + newer_s.spend_count,
            .older = older_s,
            .newer = newer_s,
            .rotations = self.rotations,
            .rebuilds = self.rebuilds,
            .evicted_blocks = self.evicted_blocks,
        };
    }

    /// Appends one validated parsed block at sequential `height`. When `newer` reaches capacity,
    /// clears `older`, rotates in O(1) generation flip (O(slots) memset once per full bank), and
    /// appends into the fresh generation without O(chain) work.
    pub fn append_block(
        self: *Window,
        height: u32,
        parsed: *const block.Parsed,
        raw_block: []const u8,
    ) Error!AppendOutcome {
        try self.validate_append_preconditions(height, parsed, raw_block);
        self.newer_mut().append_block(height, parsed, raw_block) catch |err| {
            if (!tx_lookup.is_capacity_error(err) or self.newer().block_count == 0) return err;
            return self.rotate_and_append(height, parsed, raw_block);
        };
        assert(self.tip_height().? == height);
        assert(std.mem.eql(u8, &self.tip_hash().?, &parsed.header.hash));
        return .appended;
    }

    /// Parses and appends block `height` directly from `cat` (verifying catalog hash equality),
    /// rotating generations gracefully when `newer` reaches capacity.
    pub fn append_from_catalog(
        self: *Window,
        cat: *const catalog.Catalog,
        height: u32,
    ) Error!AppendOutcome {
        const raw = try cat.at(height);
        const parsed = try block.Parsed.parse(raw, cat.network);
        if (!std.mem.eql(u8, &parsed.header.hash, &cat.entries[height].hash)) {
            return error.CatalogMismatch;
        }
        const outcome = try self.append_block(height, &parsed, raw);
        assert(self.tip_height().? == height);
        assert(std.mem.eql(u8, &self.tip_hash().?, &cat.entries[height].hash));
        return outcome;
    }

    /// Unwinds the window to keep `base_height..=target_height`, seamlessly crossing from
    /// `newer` back into `older` and restoring any shadowed duplicates or spends.
    /// Fails closed with `error.BelowWindow` if `target_height < base_height`.
    pub fn unwind_to(self: *Window, target_height: u32) Error!void {
        const tip = self.tip_height() orelse return error.EmptyIndex;
        if (target_height > tip) return error.InvalidHeight;
        if (target_height < self.base_height()) return error.BelowWindow;
        if (target_height == tip) return;

        if (target_height >= self.newer().base_height) {
            try self.newer_mut().unwind_to(target_height);
        } else {
            assert(self.older().block_count > 0);
            self.newer_mut().clear();
            self.newer_side ^= 1;
            try self.newer_mut().unwind_to(target_height);
        }
        assert(self.tip_height().? == target_height);
        assert(self.older().block_count == 0 or
            self.older().tip_height().? + 1 == self.newer().base_height);
    }

    /// Pops the single highest indexed block, promoting `older` if `newer` becomes empty.
    pub fn pop_block(self: *Window) Error!void {
        if (self.is_empty()) return error.EmptyIndex;
        const prev_count = self.block_count();
        try self.newer_mut().pop_block();
        if (self.newer().block_count == 0 and self.older().block_count > 0) {
            self.newer_side ^= 1;
        }
        assert(self.block_count() + 1 == prev_count);
        assert(self.older().block_count == 0 or self.newer().block_count > 0);
    }

    /// Rebuilds the maximal newest two-bank suffix ending at `cat.height` in O(window) time.
    /// When the entire chain `0..=cat.height` fits across 1 or 2 banks, `is_complete() == true`.
    pub fn rebuild_tail_from_catalog(self: *Window, cat: *const catalog.Catalog) Error!void {
        try self.rebuild_tail_from_source(tx_lookup.catalog_source(cat));
        assert(self.tip_height().? == cat.height);
        assert(std.mem.eql(u8, &self.tip_hash().?, &cat.tip()));
    }

    /// Rebuilds the maximal newest two-bank suffix from `source` in O(window) time (fail-closed).
    pub fn rebuild_tail_from_source(self: *Window, source: BlockSource) Error!void {
        if (source.low_height > source.high_height) return error.InvalidHeight;
        if (source.high_height == std.math.maxInt(u32)) return error.InvalidHeight;
        self.clear();
        errdefer self.clear();

        try self.newer_mut().rebuild_tail_from_source(source);
        const mid_start = self.newer().base_height;
        assert(mid_start >= source.low_height and mid_start <= source.high_height);

        if (mid_start > source.low_height) {
            try self.populate_older_tail(source, mid_start);
        }
        self.rebuilds +|= 1;
        assert(self.tip_height().? == source.high_height);
        assert(self.older().block_count == 0 or
            self.older().tip_height().? + 1 == self.newer().base_height);
    }

    /// Synchronizes `Window` to `cat` in the minimum required work:
    /// - O(1) when already up-to-date
    /// - O(txs) for linear appends (rotating gracefully on bank capacity)
    /// - O(unwound + added) for shallow reorgs whose common ancestor is inside the window
    /// - O(window) tail rebuild for deep reorgs below the window or large jumps.
    pub fn sync_from_catalog(self: *Window, cat: *const catalog.Catalog) Error!SyncOutcome {
        assert(cat.height < cat.entries.len);
        if (self.is_empty()) {
            try self.rebuild_tail_from_catalog(cat);
            return .rebuilt_tail;
        }
        const tip_h = self.tip_height().?;
        const cur_tip_hash = self.tip_hash().?;
        if (tip_h == cat.height and std.mem.eql(u8, &cur_tip_hash, &cat.tip())) {
            return .up_to_date;
        }
        if (cat.height == tip_h + 1 and std.mem.eql(u8, &cat.entries[tip_h].hash, &cur_tip_hash)) {
            const out = try self.append_from_catalog(cat, cat.height);
            return if (out == .rotated) .rotated else .appended;
        }
        if (self.find_common_ancestor(cat, tip_h)) |anc| {
            if (cat.height - anc <= self.max_block_capacity()) {
                return self.sync_from_ancestor(cat, tip_h, anc);
            }
        }
        try self.rebuild_tail_from_catalog(cat);
        assert(self.tip_height().? == cat.height);
        return .rebuilt_tail;
    }

    /// Tri-state lookup returning the newest active `Location` for `txid` across `newer` then
    /// `older`. Returns `.outside_window` (never `.absent`) on a miss when `base_height > 0`.
    pub fn lookup(self: *const Window, txid: c.Hash) LookupResult {
        if (self.newer().lookup(txid)) |loc| {
            assert(std.mem.eql(u8, &loc.txid, &txid));
            return .{ .found = loc };
        }
        if (self.older().lookup(txid)) |loc| {
            assert(std.mem.eql(u8, &loc.txid, &txid));
            return .{ .found = loc };
        }
        return if (self.is_complete()) .absent else .outside_window;
    }

    /// Tri-state lookup matching both `txid` and ZIP 239/244 `auth` on the newest active entry.
    /// Shadowed older entries with different `auth` are never exposed when a newer `txid` exists.
    pub fn lookup_wtx(self: *const Window, txid: c.Hash, auth: c.Hash) LookupResult {
        return switch (self.lookup(txid)) {
            .found => |loc| blk: {
                assert(std.mem.eql(u8, &loc.txid, &txid));
                if (std.mem.eql(u8, &loc.auth, &auth)) {
                    assert(std.mem.eql(u8, &loc.auth, &auth));
                    break :blk .{ .found = loc };
                }
                break :blk .absent;
            },
            .absent => .absent,
            .outside_window => .outside_window,
        };
    }

    /// Tri-state raw transaction lookup from `cat` (window-only, O(1), no disk scan fallback).
    pub fn lookup_raw(
        self: *const Window,
        cat: *const catalog.Catalog,
        txid: c.Hash,
    ) Error!RawLookupResult {
        assert(cat.height < cat.entries.len);
        return switch (self.lookup(txid)) {
            .found => |loc| blk: {
                const raw = try self.slice_location_from_catalog(cat, &loc);
                assert(std.mem.eql(u8, &raw.location.txid, &txid));
                break :blk .{ .found = raw };
            },
            .absent => .absent,
            .outside_window => .outside_window,
        };
    }

    /// Tri-state raw `(txid, auth)` lookup from `cat` (window-only, O(1)).
    pub fn lookup_wtx_raw(
        self: *const Window,
        cat: *const catalog.Catalog,
        txid: c.Hash,
        auth: c.Hash,
    ) Error!RawLookupResult {
        assert(cat.height < cat.entries.len);
        return switch (self.lookup_wtx(txid, auth)) {
            .found => |loc| blk: {
                const raw = try self.slice_location_from_catalog(cat, &loc);
                assert(std.mem.eql(u8, &raw.location.auth, &auth));
                break :blk .{ .found = raw };
            },
            .absent => .absent,
            .outside_window => .outside_window,
        };
    }

    /// Tri-state raw transaction lookup from any `BlockSource` (window-only, O(1)).
    pub fn lookup_raw_from(
        self: *const Window,
        source: BlockSource,
        txid: c.Hash,
    ) Error!RawLookupResult {
        assert(source.low_height <= source.high_height);
        return switch (self.lookup(txid)) {
            .found => |loc| blk: {
                const raw = try self.slice_location_from_source(source, &loc);
                assert(std.mem.eql(u8, &raw.location.txid, &txid));
                break :blk .{ .found = raw };
            },
            .absent => .absent,
            .outside_window => .outside_window,
        };
    }

    /// Explicit fallback lookup: checks the O(1) window first; on `.outside_window`, scans
    /// downward from `base_height - 1` up to `max_fallback_blocks` blocks newest-first.
    /// Returns `.absent` ONLY if the search reached height `0`; otherwise `.outside_window`.
    pub fn lookup_raw_with_fallback(
        self: *const Window,
        cat: *const catalog.Catalog,
        txid: c.Hash,
        max_fallback_blocks: u32,
    ) Error!RawLookupResult {
        assert(cat.height < cat.entries.len);
        const fast = try self.lookup_raw(cat, txid);
        if (fast != .outside_window) return fast;
        if (self.is_empty() or max_fallback_blocks == 0) return .outside_window;
        const base = self.base_height();
        assert(base > 0);
        return scan_below_window_for_tx(cat, base, txid, null, max_fallback_blocks);
    }

    /// Explicit fallback `(txid, auth)` lookup: respects newest-wins `txid` shadowing even when
    /// scanning downward below `base_height` up to `max_fallback_blocks` blocks.
    pub fn lookup_wtx_raw_with_fallback(
        self: *const Window,
        cat: *const catalog.Catalog,
        txid: c.Hash,
        auth: c.Hash,
        max_fallback_blocks: u32,
    ) Error!RawLookupResult {
        assert(cat.height < cat.entries.len);
        const fast = try self.lookup_wtx_raw(cat, txid, auth);
        if (fast != .outside_window) return fast;
        if (self.is_empty() or max_fallback_blocks == 0) return .outside_window;
        const base = self.base_height();
        assert(base > 0);
        return scan_below_window_for_tx(cat, base, txid, auth, max_fallback_blocks);
    }

    /// Looks up `txid` inside a specific block `(height, block_hash)`.
    /// Uses the window fast path when `height` is covered, and falls back explicitly to scanning
    /// single block `height` via `cat.at(height)` when `height` is outside the window.
    pub fn lookup_in_block(
        self: *const Window,
        cat: *const catalog.Catalog,
        height: u32,
        block_hash: c.Hash,
        txid: c.Hash,
    ) Error!?RawTx {
        if (height > cat.height) return error.UnknownHeight;
        if (!std.mem.eql(u8, &cat.entries[height].hash, &block_hash)) {
            return error.CatalogMismatch;
        }
        if (!self.covers_height(height)) {
            return scan_block_for_tx(cat, height, txid);
        }
        const indexed_hash = self.block_hash_at(height).?;
        if (!std.mem.eql(u8, &indexed_hash, &block_hash)) return error.CatalogMismatch;

        switch (try self.lookup_raw(cat, txid)) {
            .found => |hit| {
                if (hit.location.height == height) {
                    assert(std.mem.eql(u8, &hit.location.txid, &txid));
                    return hit;
                }
            },
            .absent, .outside_window => {},
        }
        const tx_count = self.block_tx_count(height).?;
        const raw_block = try cat.at(height);
        var i: u32 = tx_count;
        while (i > 0) {
            i -= 1;
            const loc = self.block_entry(height, i).?;
            if (std.mem.eql(u8, &loc.txid, &txid)) {
                const bytes = try tx_lookup.checked_tx_slice(raw_block, loc.offset, loc.len);
                assert(bytes.len == loc.len);
                return .{ .location = loc, .bytes = bytes };
            }
        }
        return null;
    }

    /// Tri-state spent-outpoint lookup across `newer` then `older`.
    /// Never claims an outpoint is unspent (`.absent`) when `base_height > 0` or empty.
    pub fn lookup_spend(self: *const Window, prev: tx.OutPoint) SpendLookupResult {
        if (!self.has_spend_index()) return .disabled;
        if (self.newer().lookup_spend(prev)) |loc| {
            assert(tx_lookup.outpoint_eql(&loc.prev, &prev));
            return .{ .found = loc };
        }
        if (self.older().lookup_spend(prev)) |loc| {
            assert(tx_lookup.outpoint_eql(&loc.prev, &prev));
            return .{ .found = loc };
        }
        return if (self.is_complete()) .absent else .outside_window;
    }

    /// Tri-state raw spending-transaction lookup from `cat` (window-only, O(1)).
    pub fn lookup_spender_raw(
        self: *const Window,
        cat: *const catalog.Catalog,
        prev: tx.OutPoint,
    ) Error!SpendRawLookupResult {
        assert(cat.height < cat.entries.len);
        return switch (self.lookup_spend(prev)) {
            .found => |sp| blk: {
                const raw = try self.slice_location_from_catalog(cat, &sp.spender);
                assert(raw.location.len == raw.bytes.len);
                break :blk .{ .found = raw };
            },
            .absent => .absent,
            .outside_window => .outside_window,
            .disabled => .disabled,
        };
    }

    /// Explicit fallback spend lookup: checks window first; on `.outside_window`, scans downward
    /// from `base_height - 1` up to `max_fallback_blocks` blocks newest-first.
    pub fn lookup_spend_with_fallback(
        self: *const Window,
        cat: *const catalog.Catalog,
        prev: tx.OutPoint,
        max_fallback_blocks: u32,
    ) Error!SpendLookupResult {
        assert(cat.height < cat.entries.len);
        const fast = self.lookup_spend(prev);
        if (fast != .outside_window) return fast;
        if (self.is_empty() or max_fallback_blocks == 0) return .outside_window;
        const base = self.base_height();
        assert(base > 0);
        const limit = @min(base, max_fallback_blocks);
        var step: u32 = 0;
        while (step < limit) : (step += 1) {
            const h = base - 1 - step;
            if (try scan_block_for_spend(cat, h, prev)) |sp| return .{ .found = sp };
        }
        return if (limit == base) .absent else .outside_window;
    }

    /// Verifies structural and cross-generation contiguity invariants (for tests and audits).
    pub fn check_invariants(self: *const Window) void {
        assert(self.banks[0].has_spend_index() == self.banks[1].has_spend_index());
        const old = self.older();
        const new = self.newer();
        assert(old.block_count <= old.blocks.len);
        assert(new.block_count <= new.blocks.len);
        if (new.block_count == 0) {
            assert(old.block_count == 0);
            return;
        }
        if (old.block_count > 0) {
            assert(old.tip_height().? + 1 == new.base_height);
            assert(old.base_height < new.base_height);
        }
        assert(self.base_height() + self.block_count() - 1 == self.tip_height().?);
    }

    fn validate_append_preconditions(
        self: *const Window,
        height: u32,
        parsed: *const block.Parsed,
        raw_block: []const u8,
    ) Error!void {
        if (!self.is_empty()) {
            const tip = self.tip_height().?;
            const expected = std.math.add(u32, tip, 1) catch return error.InvalidHeight;
            if (height != expected) return error.UnexpectedHeight;
            const prev_hash = self.tip_hash().?;
            if (!std.mem.eql(u8, &parsed.header.parent, &prev_hash)) return error.WrongParent;
        } else if (height == std.math.maxInt(u32)) {
            return error.InvalidHeight;
        }
        _ = try tx_lookup.validate_block_layout(parsed, raw_block);
        assert(parsed.count > 0);
        assert(raw_block.len <= c.max_block);
    }

    fn rotate_and_append(
        self: *Window,
        height: u32,
        parsed: *const block.Parsed,
        raw_block: []const u8,
    ) Error!AppendOutcome {
        assert(self.newer().block_count > 0);
        const other = self.older_mut();
        if (parsed.count > other.entries.len) return error.EntryCapacity;
        if (other.has_spend_index()) {
            const blk_spends = try tx_lookup.count_block_spends(parsed, raw_block);
            if (blk_spends > other.spend_entries.len) return error.SpendCapacity;
        }
        const evicted: u64 = other.block_count;
        other.clear();
        errdefer other.clear();
        try other.append_block(height, parsed, raw_block);

        self.newer_side ^= 1;
        self.rotations +|= 1;
        self.evicted_blocks +|= evicted;
        assert(self.older().tip_height().? + 1 == self.newer().base_height);
        assert(self.tip_height().? == height);
        return .rotated;
    }

    fn populate_older_tail(
        self: *Window,
        source: BlockSource,
        mid_start: u32,
    ) Error!void {
        assert(mid_start > source.low_height);
        const mid_raw = source.block_at(mid_start) orelse return error.SourceMissingBlock;
        const mid_parsed = try block.Parsed.parse(mid_raw, source.network);
        const older_source = BlockSource{
            .ctx = source.ctx,
            .network = source.network,
            .low_height = source.low_height,
            .high_height = mid_start - 1,
            .block_at_fn = source.block_at_fn,
            .hash_at_fn = source.hash_at_fn,
        };
        self.older_mut().rebuild_tail_from_source(older_source) catch |err| {
            if (tx_lookup.is_capacity_error(err)) {
                self.older_mut().clear();
                return;
            }
            return err;
        };
        const older_tip_hash = self.older().tip_hash().?;
        if (!std.mem.eql(u8, &mid_parsed.header.parent, &older_tip_hash)) {
            return error.WrongParent;
        }
        assert(self.older().tip_height().? + 1 == mid_start);
    }

    fn find_common_ancestor(
        self: *const Window,
        cat: *const catalog.Catalog,
        tip_h: u32,
    ) ?u32 {
        assert(!self.is_empty());
        const base = self.base_height();
        const start = @min(tip_h, cat.height);
        if (start < base) return null;
        var h = start;
        var steps: u32 = 0;
        while (steps <= start - base) : (steps += 1) {
            const win_hash = self.block_hash_at(h).?;
            if (std.mem.eql(u8, &win_hash, &cat.entries[h].hash)) return h;
            if (h == base) break;
            h -= 1;
        }
        assert(steps == start - base + 1);
        return null;
    }

    fn sync_from_ancestor(
        self: *Window,
        cat: *const catalog.Catalog,
        tip_h: u32,
        anc: u32,
    ) Error!SyncOutcome {
        assert(anc >= self.base_height());
        assert(anc <= tip_h and anc <= cat.height);
        if (anc < tip_h) try self.unwind_to(anc);
        if (anc == cat.height) {
            assert(self.tip_height().? == cat.height);
            return .unwound;
        }
        var rotated = false;
        var h: u32 = anc + 1;
        while (h <= cat.height) : (h += 1) {
            if (try self.append_from_catalog(cat, h) == .rotated) rotated = true;
        }
        assert(self.tip_height().? == cat.height);
        return if (rotated) .rotated else .appended;
    }

    fn slice_location_from_catalog(
        self: *const Window,
        cat: *const catalog.Catalog,
        loc: *const Location,
    ) Error!RawTx {
        const expected = self.block_hash_at(loc.height) orelse return error.CatalogMismatch;
        if (loc.height > cat.height) return error.CatalogMismatch;
        if (!std.mem.eql(u8, &expected, &cat.entries[loc.height].hash)) {
            return error.CatalogMismatch;
        }
        const raw_block = try cat.at(loc.height);
        const bytes = try tx_lookup.checked_tx_slice(raw_block, loc.offset, loc.len);
        assert(bytes.len == loc.len);
        assert(loc.height <= cat.height);
        return .{ .location = loc.*, .bytes = bytes };
    }

    fn slice_location_from_source(
        self: *const Window,
        source: BlockSource,
        loc: *const Location,
    ) Error!RawTx {
        const expected = self.block_hash_at(loc.height) orelse return error.CatalogMismatch;
        if (source.hash_at(loc.height)) |actual| {
            if (!std.mem.eql(u8, &expected, &actual)) return error.CatalogMismatch;
        }
        const raw_block = source.block_at(loc.height) orelse return error.SourceMissingBlock;
        const bytes = try tx_lookup.checked_tx_slice(raw_block, loc.offset, loc.len);
        assert(bytes.len == loc.len);
        assert(self.covers_height(loc.height));
        return .{ .location = loc.*, .bytes = bytes };
    }
};

/// Explicitly scans single block `height` in `cat` for the newest occurrence of `txid`.
/// Works for `.buffer`, `.mapped` (`u64` offsets), and `.staged` catalogs, and v1..v6 + NU8 v7.
pub fn scan_block_for_tx(
    cat: *const catalog.Catalog,
    height: u32,
    txid: c.Hash,
) Error!?RawTx {
    assert(cat.height < cat.entries.len);
    const raw = try cat.at(height);
    const parsed = try block.Parsed.parse(raw, cat.network);
    if (!std.mem.eql(u8, &parsed.header.hash, &cat.entries[height].hash)) {
        return error.CatalogMismatch;
    }
    const found = try scan_parsed_block_for_tx(height, &parsed, raw, txid, null);
    if (found) |hit| assert(hit.location.height == height);
    return found;
}

/// Explicitly scans single block `height` in `cat` for `(txid, auth)`.
pub fn scan_block_for_wtx(
    cat: *const catalog.Catalog,
    height: u32,
    txid: c.Hash,
    auth: c.Hash,
) Error!?RawTx {
    assert(cat.height < cat.entries.len);
    const raw = try cat.at(height);
    const parsed = try block.Parsed.parse(raw, cat.network);
    if (!std.mem.eql(u8, &parsed.header.hash, &cat.entries[height].hash)) {
        return error.CatalogMismatch;
    }
    const found = try scan_parsed_block_for_tx(height, &parsed, raw, txid, auth);
    if (found) |hit| assert(std.mem.eql(u8, &hit.location.auth, &auth));
    return found;
}

/// Explicitly scans single block `height` in `cat` for the newest spend of `prev` (v1..v6 + v7).
pub fn scan_block_for_spend(
    cat: *const catalog.Catalog,
    height: u32,
    prev: tx.OutPoint,
) Error!?SpendLocation {
    assert(cat.height < cat.entries.len);
    const raw = try cat.at(height);
    const parsed = try block.Parsed.parse(raw, cat.network);
    if (!std.mem.eql(u8, &parsed.header.hash, &cat.entries[height].hash)) {
        return error.CatalogMismatch;
    }
    const found = try scan_parsed_block_for_spend(height, &parsed, raw, prev);
    if (found) |sp| assert(sp.spender.height == height);
    return found;
}

/// Explicitly scans single block `height` in `source` for the newest occurrence of `txid`.
pub fn scan_block_for_tx_from(
    source: BlockSource,
    height: u32,
    txid: c.Hash,
) Error!?RawTx {
    assert(source.low_height <= source.high_height);
    const raw = source.block_at(height) orelse return error.SourceMissingBlock;
    const parsed = try block.Parsed.parse(raw, source.network);
    if (source.hash_at(height)) |expected| {
        if (!std.mem.eql(u8, &parsed.header.hash, &expected)) return error.CatalogMismatch;
    }
    const found = try scan_parsed_block_for_tx(height, &parsed, raw, txid, null);
    if (found) |hit| assert(hit.location.height == height);
    return found;
}

/// Explicitly scans single block `height` in `source` for `(txid, auth)`.
pub fn scan_block_for_wtx_from(
    source: BlockSource,
    height: u32,
    txid: c.Hash,
    auth: c.Hash,
) Error!?RawTx {
    assert(source.low_height <= source.high_height);
    const raw = source.block_at(height) orelse return error.SourceMissingBlock;
    const parsed = try block.Parsed.parse(raw, source.network);
    if (source.hash_at(height)) |expected| {
        if (!std.mem.eql(u8, &parsed.header.hash, &expected)) return error.CatalogMismatch;
    }
    const found = try scan_parsed_block_for_tx(height, &parsed, raw, txid, auth);
    if (found) |hit| assert(std.mem.eql(u8, &hit.location.auth, &auth));
    return found;
}

/// Explicitly scans single block `height` in `source` for the newest spend of `prev`.
pub fn scan_block_for_spend_from(
    source: BlockSource,
    height: u32,
    prev: tx.OutPoint,
) Error!?SpendLocation {
    assert(source.low_height <= source.high_height);
    const raw = source.block_at(height) orelse return error.SourceMissingBlock;
    const parsed = try block.Parsed.parse(raw, source.network);
    if (source.hash_at(height)) |expected| {
        if (!std.mem.eql(u8, &parsed.header.hash, &expected)) return error.CatalogMismatch;
    }
    const found = try scan_parsed_block_for_spend(height, &parsed, raw, prev);
    if (found) |sp| assert(sp.spender.height == height);
    return found;
}

fn scan_below_window_for_tx(
    cat: *const catalog.Catalog,
    base: u32,
    txid: c.Hash,
    expected_auth: ?c.Hash,
    max_fallback_blocks: u32,
) Error!RawLookupResult {
    assert(base > 0 and max_fallback_blocks > 0);
    const limit = @min(base, max_fallback_blocks);
    var step: u32 = 0;
    while (step < limit) : (step += 1) {
        const h = base - 1 - step;
        if (try scan_block_for_tx(cat, h, txid)) |hit| {
            if (expected_auth) |want| {
                if (!std.mem.eql(u8, &hit.location.auth, &want)) return .absent;
            }
            assert(std.mem.eql(u8, &hit.location.txid, &txid));
            return .{ .found = hit };
        }
    }
    return if (limit == base) .absent else .outside_window;
}

fn scan_parsed_block_for_tx(
    height: u32,
    parsed: *const block.Parsed,
    raw_block: []const u8,
    txid: c.Hash,
    expected_auth: ?c.Hash,
) Error!?RawTx {
    const txs_start = try tx_lookup.validate_block_layout(parsed, raw_block);
    var reader = try c.Reader.init(raw_block[txs_start..]);
    var best: ?RawTx = null;
    for (0..parsed.count) |i| {
        const rel_start = reader.pos;
        const decoded = try block_tx.BlockTx.read(&reader);
        const ids = decoded.ids();
        if (std.mem.eql(u8, &ids.txid, &txid)) {
            const bytes = decoded.raw_bytes();
            best = .{
                .location = .{
                    .txid = ids.txid,
                    .auth = ids.auth,
                    .height = height,
                    .tx_index = @intCast(i),
                    .offset = txs_start + rel_start,
                    .len = @intCast(bytes.len),
                },
                .bytes = bytes,
            };
        }
    }
    if (reader.left() != 0) return error.TrailingData;
    const hit = best orelse return null;
    if (expected_auth) |want| {
        if (!std.mem.eql(u8, &hit.location.auth, &want)) return null;
    }
    assert(hit.bytes.len == hit.location.len);
    return hit;
}

fn scan_parsed_block_for_spend(
    height: u32,
    parsed: *const block.Parsed,
    raw_block: []const u8,
    prev: tx.OutPoint,
) Error!?SpendLocation {
    const txs_start = try tx_lookup.validate_block_layout(parsed, raw_block);
    var reader = try c.Reader.init(raw_block[txs_start..]);
    var best: ?SpendLocation = null;
    for (0..parsed.count) |i| {
        const rel_start = reader.pos;
        const decoded = try block_tx.BlockTx.read(&reader);
        if (i == 0) continue;
        if (try find_spend_input_index(&decoded, prev)) |input_idx| {
            const ids = decoded.ids();
            best = .{
                .prev = prev,
                .spender = .{
                    .txid = ids.txid,
                    .auth = ids.auth,
                    .height = height,
                    .tx_index = @intCast(i),
                    .offset = txs_start + rel_start,
                    .len = @intCast(decoded.raw_bytes().len),
                },
                .input_index = input_idx,
            };
        }
    }
    if (reader.left() != 0) return error.TrailingData;
    assert(best == null or best.?.spender.height == height);
    return best;
}

fn find_spend_input_index(decoded: *const block_tx.BlockTx, prev: tx.OutPoint) Error!?u32 {
    var best: ?u32 = null;
    switch (decoded.*) {
        .legacy => |*l| {
            var reader = try c.Reader.init(l.inputs);
            for (0..l.input_count) |i| {
                const inp = try tx.Input.read(&reader);
                if (!inp.prev.is_null() and tx_lookup.outpoint_eql(&inp.prev, &prev)) {
                    best = @intCast(i);
                }
            }
            assert(reader.left() == 0);
        },
        .v7 => |*v| {
            const tr = &v.view.transparent;
            for (0..tr.input_count) |i| {
                const inp = tr.legacy_input(@intCast(i));
                const op = tx.OutPoint{ .hash = inp.prev.hash, .index = inp.prev.index };
                if (!op.is_null() and tx_lookup.outpoint_eql(&op, &prev)) best = @intCast(i);
            }
            for (0..tr.pq_input_count) |j| {
                const inp = tr.pq_input(@intCast(j));
                const op = tx.OutPoint{ .hash = inp.prev.hash, .index = inp.prev.index };
                if (!op.is_null() and tx_lookup.outpoint_eql(&op, &prev)) {
                    best = tr.input_count + @as(u32, @intCast(j));
                }
            }
        },
    }
    assert(best == null or !prev.is_null());
    return best;
}
