//! Drop-in service storage wrapper replacing `tx_lookup.Index` inside `service.zig` and
//! supporting RPC `getrawtransaction` (`rpc_query.zig` / `rpc.zig`) on arbitrarily long chains.
//!
//! Architecture (zero duplication of `tx_lookup.Window`):
//! - Composes `tx_lookup.Window` (two-generation bounded sliding window on newest blocks) with
//!   a bounded, zero-heap conservative `ArchiveFilter` (fixed-size Bloom filter covering evicted
//!   historical blocks `0 ..< window.base_height()`).
//! - Full historical mode when in bounds (`base_height == 0`): 100% exact O(1) lookups with zero
//!   false positives, preserving full parity with `tx_lookup.Index`.
//! - Bounded sliding-window mode on longer chains (`base_height > 0`):
//!   * Incremental `append_from_catalog` / `append_block` absorbs the evicted `older` bank's
//!     already-hashed `txid`s into `ArchiveFilter` in RAM right before rotation (O(bank_entries)
//!     once per full bank, zero disk re-reads, zero O(chain) work).
//!   * `rebuild_from_catalog` degrades gracefully to `Window.rebuild_tail_from_catalog` in
//!     O(window) time and clears `ArchiveFilter` (no O(chain) startup stall, no false negatives);
//!     callers may optionally advance `seed_archive_step(cat, max_blocks)` in bounded batches.
//!   * `sync_from_catalog` handles linear appends, rotations, shallow reorgs (preserving the
//!     archive filter when `ancestor >= base_height`), and deep reorgs (clearing stale archive).
//!   * Admission duplicate-txid exclusion (`check_confirmed` / `ensure_not_confirmed`):
//!     - Window hit -> `.confirmed` (`error.AlreadyConfirmed`).
//!     - Complete window miss OR complete `ArchiveFilter` miss -> `.absent` (proven absent in
//!       O(1), zero false negatives, zero O(height) DoS on untrusted transactions).
//!     - Partial window miss with filter hit or incomplete/disabled filter ->
//!       `.cannot_exclude_history` (`error.CannotExcludeHistory`, fail closed).
//!   * RPC `lookup_with_block(cat, txid, block_hash)`:
//!     - Manual `block_hash` supplied -> O(1) window fast path when covered, unrestricted
//!       single-block `cat.at(height)` fallback for any older historical block `0 ..< base_height`.
//!     - `block_hash == null` -> O(1) window + archive filter only; never scans O(height) for
//!       untrusted requests, returning `error.CannotExcludeHistory` if history is not excluded.
//! - Fault-atomic capacity boundaries: oversized single blocks fail before modifying either bank
//!   or the archive filter; any rotation error still preserves `archive.covered_until <= base`.
//!
//! Provenance and licensing:
//! - Double-hashed Bloom filter (`h1 + i * h2` with odd `h2` over power-of-two bit array):
//!   A. Kirsch & M. Mitzenmacher, "Less Hashing, Same Performance: Building a Better Bloom Filter"
//!   (ESA 2006 / Random Structures & Algorithms 2008, standard algorithm).
//! - Deterministic non-cryptographic mixing: Zig standard library `std.hash.Wyhash` (MIT).
//! - Sliding-window indexing and Zcash transaction framing (`v1..v6` and NU8 `v7`): local
//!   `src/tx_lookup.zig`, `src/tx_lookup_window.zig`, `src/catalog.zig`, `src/v7_block_tx.zig`
//!   (Zcash Protocol Specification & ZIPs 229, 239, 244, 248, 273, CC-BY-SA-4.0 / MIT).
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const tx = @import("transaction.zig");
const block = @import("block.zig");
const catalog = @import("catalog.zig");
const block_tx = @import("v7_block_tx.zig");
const tx_lookup = @import("tx_lookup.zig");

const Location = tx_lookup.Location;
const RawTx = tx_lookup.RawTx;
const SpendLocation = tx_lookup.SpendLocation;
const BlockSource = tx_lookup.BlockSource;

/// Explicit fail-closed error set combining `tx_lookup.Error` with service/RPC lookup errors.
pub const Error = tx_lookup.Error || error{
    AlreadyConfirmed,
    CannotExcludeHistory,
    IndexOutOfSync,
    BlockNotFound,
    TransactionNotFound,
};

/// Number of independent double-hashed Bloom probes per `txid` in `ArchiveFilter`.
pub const archive_filter_probes: u32 = 4;

/// Minimum non-zero byte length of `ArchiveFilter` (`64 B = 512 bits`).
pub const min_archive_filter_bytes: u32 = 64;

const filter_seed_tag_1: u64 = 0xa076_1d64_78bd_642f;
const filter_seed_tag_2: u64 = 0xe703_7ed1_a0b4_28db;

comptime {
    assert(archive_filter_probes >= 2 and archive_filter_probes <= 8);
    assert(std.math.isPowerOfTwo(min_archive_filter_bytes));
    assert(filter_seed_tag_1 != filter_seed_tag_2);
    assert(std.math.isPowerOfTwo((Limits{}).archive_filter_bytes));
    assert((Limits{}).archive_filter_bytes >= min_archive_filter_bytes);
}

/// Authoritative confirmation status for admission duplicate-txid checks (no false negatives).
pub const ConfirmStatus = union(enum) {
    /// Transaction is definitively confirmed in the indexed tail window.
    confirmed: Location,
    /// Transaction is mathematically proven absent from `0..=tip_height` (complete window or
    /// complete conservative archive filter miss).
    absent,
    /// Not in the tail window, and historical heights `0..<base_height` cannot be excluded in O(1)
    /// (actual historical duplicate, filter hit, disabled/incomplete filter, or empty index).
    cannot_exclude_history,
};

/// Compile-time storage limits for static startup allocation via `Memory(limits)`.
/// Defaults match `tx_lookup.Memory(.{})` (~23.75 MiB window) + 1 MiB conservative archive filter.
pub const Limits = struct {
    window: tx_lookup.WindowLimits = .{},
    /// Fixed byte size of the conservative historical txid filter (`0` disables the filter).
    /// When non-zero, must be a power of two `>= min_archive_filter_bytes`.
    archive_filter_bytes: u32 = 1 << 20,
};

/// Caller-supplied backing slices and seeds for `QueryIndex.init`.
pub const Config = struct {
    window: tx_lookup.WindowConfig,
    archive_bits: []u8 = &.{},
    archive_seed: u64 = 0,
};

/// Static startup-only backing memory block for `QueryIndex` (zero heap allocation).
pub fn Memory(comptime limits: Limits) type {
    comptime {
        if (limits.archive_filter_bytes != 0) {
            assert(limits.archive_filter_bytes >= min_archive_filter_bytes);
            assert(std.math.isPowerOfTwo(limits.archive_filter_bytes));
        }
    }
    const WinMem = tx_lookup.WindowMemory(limits.window);
    return struct {
        window: WinMem,
        archive_bits: [limits.archive_filter_bytes]u8,

        /// Drop-in equivalent of `tx_lookup.Memory.init(seed)`.
        pub fn init(self: *@This(), seed: u64) QueryIndex {
            const win = self.window.init(seed);
            const archive = ArchiveFilter.init(&self.archive_bits, seed) catch unreachable;
            const qi = QueryIndex{
                .window = win,
                .archive = archive,
            };
            assert(qi.is_empty());
            assert(qi.archive.covered_until == 0);
            return qi;
        }
    };
}

/// Telemetry snapshot for `QueryIndex` (window + conservative historical filter).
pub const Stats = struct {
    window: tx_lookup.WindowStats,
    archive_enabled: bool,
    archive_covers_prefix: bool,
    archive_covered_until: u32,
    archive_inserted: u64,
    archive_bytes: u32,
};

/// Zero-heap conservative historical `txid` Bloom filter over `0 ..< covered_until`.
/// Guarantees zero false negatives for every `txid` inserted from heights `0 ..< covered_until`.
pub const ArchiveFilter = struct {
    bits: []u8,
    seed: u64,
    covered_until: u32 = 0,
    inserted: u64 = 0,

    pub fn init(bits: []u8, seed: u64) Error!ArchiveFilter {
        if (bits.len != 0) {
            if (bits.len < min_archive_filter_bytes or !std.math.isPowerOfTwo(bits.len)) {
                return error.InvalidConfig;
            }
            if (bits.len > (1 << 28)) return error.InvalidConfig;
            @memset(bits, 0);
        }
        const f = ArchiveFilter{ .bits = bits, .seed = seed };
        assert(f.covered_until == 0);
        assert(f.inserted == 0);
        return f;
    }

    pub fn enabled(self: *const ArchiveFilter) bool {
        const on = self.bits.len > 0;
        assert(!on or std.math.isPowerOfTwo(self.bits.len));
        assert(!on or self.bits.len >= min_archive_filter_bytes);
        return on;
    }

    pub fn clear(self: *ArchiveFilter) void {
        if (self.bits.len > 0) @memset(self.bits, 0);
        self.covered_until = 0;
        self.inserted = 0;
        assert(self.covered_until == 0);
        assert(self.inserted == 0);
    }

    pub fn insert(self: *ArchiveFilter, txid: *const c.Hash) void {
        assert(self.enabled());
        const mask = self.bit_mask();
        const h1 = std.hash.Wyhash.hash(self.seed ^ filter_seed_tag_1, txid);
        const h2 = std.hash.Wyhash.hash(self.seed ^ filter_seed_tag_2, txid) | 1;
        for (0..archive_filter_probes) |i| {
            const pos: usize = @intCast((h1 +% (@as(u64, @intCast(i)) *% h2)) & mask);
            self.bits[pos >> 3] |= @as(u8, 1) << @intCast(pos & 7);
        }
        self.inserted +|= 1;
        assert(self.may_contain(txid));
    }

    pub fn may_contain(self: *const ArchiveFilter, txid: *const c.Hash) bool {
        assert(self.bits.len == 0 or std.math.isPowerOfTwo(self.bits.len));
        if (!self.enabled()) return true;
        const mask = self.bit_mask();
        const h1 = std.hash.Wyhash.hash(self.seed ^ filter_seed_tag_1, txid);
        const h2 = std.hash.Wyhash.hash(self.seed ^ filter_seed_tag_2, txid) | 1;
        for (0..archive_filter_probes) |i| {
            const pos: usize = @intCast((h1 +% (@as(u64, @intCast(i)) *% h2)) & mask);
            if ((self.bits[pos >> 3] & (@as(u8, 1) << @intCast(pos & 7))) == 0) {
                assert(mask >= min_archive_filter_bytes * 8 - 1);
                return false;
            }
        }
        return true;
    }

    fn bit_mask(self: *const ArchiveFilter) u64 {
        assert(self.bits.len >= min_archive_filter_bytes);
        assert(std.math.isPowerOfTwo(self.bits.len));
        return (@as(u64, self.bits.len) * 8) - 1;
    }
};

/// Drop-in service storage wrapper replacing `tx_lookup.Index` in `service.zig`.
pub const QueryIndex = struct {
    window: tx_lookup.Window,
    archive: ArchiveFilter,

    pub fn init(cfg: Config) Error!QueryIndex {
        const win = try tx_lookup.Window.init(cfg.window);
        const archive = try ArchiveFilter.init(cfg.archive_bits, cfg.archive_seed);
        const qi = QueryIndex{ .window = win, .archive = archive };
        assert(qi.is_empty());
        assert(qi.archive.covered_until == 0);
        return qi;
    }

    pub fn clear(self: *QueryIndex) void {
        self.window.clear();
        self.archive.clear();
        assert(self.is_empty());
        assert(self.archive.covered_until == 0);
    }

    pub fn is_empty(self: *const QueryIndex) bool {
        const empty = self.window.is_empty();
        assert(!empty or self.archive.covered_until == 0);
        assert(!empty or self.window.block_count() == 0);
        return empty;
    }

    /// True iff the exact in-memory window covers every block from genesis (`0..=tip_height`).
    pub fn is_complete(self: *const QueryIndex) bool {
        const complete = self.window.is_complete();
        assert(!complete or self.archive.covered_until == 0);
        assert(!complete or !self.is_empty());
        return complete;
    }

    /// True iff every historical block `0 ..< base_height` has been inserted into `archive`.
    pub fn archive_covers_prefix(self: *const QueryIndex) bool {
        if (self.is_empty()) return false;
        const base = self.window.base_height();
        if (base == 0) return true;
        assert(self.archive.covered_until <= base);
        assert(self.archive.enabled() or self.archive.covered_until == 0);
        return self.archive.enabled() and self.archive.covered_until == base;
    }

    pub fn base_height(self: *const QueryIndex) u32 {
        const base = self.window.base_height();
        assert(self.archive.covered_until <= base);
        assert(self.archive.enabled() or self.archive.covered_until == 0);
        return base;
    }

    pub fn tip_height(self: *const QueryIndex) ?u32 {
        const tip = self.window.tip_height();
        assert((tip == null) == self.is_empty());
        if (tip) |t| assert(t >= self.base_height());
        return tip;
    }

    pub fn tip_hash(self: *const QueryIndex) ?c.Hash {
        const hash = self.window.tip_hash();
        assert((hash == null) == self.is_empty());
        assert((hash != null) == (self.tip_height() != null));
        return hash;
    }

    pub fn block_count(self: *const QueryIndex) u32 {
        const cnt = self.window.block_count();
        assert((cnt == 0) == self.is_empty());
        assert(cnt <= self.window.max_block_capacity());
        return cnt;
    }

    pub fn covers_height(self: *const QueryIndex, height: u32) bool {
        const cov = self.window.covers_height(height);
        assert(!cov or height >= self.base_height());
        assert(!cov or !self.is_empty());
        return cov;
    }

    pub fn block_hash_at(self: *const QueryIndex, height: u32) ?c.Hash {
        const h = self.window.block_hash_at(height);
        assert((h != null) == self.covers_height(height));
        assert(h == null or !self.is_empty());
        return h;
    }

    pub fn block_tx_count(self: *const QueryIndex, height: u32) ?u32 {
        const cnt = self.window.block_tx_count(height);
        if (cnt) |n| assert(n > 0);
        assert((cnt != null) == self.covers_height(height));
        return cnt;
    }

    pub fn block_entry(self: *const QueryIndex, height: u32, tx_index: u32) ?Location {
        const loc = self.window.block_entry(height, tx_index);
        if (loc) |l| assert(l.height == height and l.tx_index == tx_index);
        assert(loc == null or self.covers_height(height));
        return loc;
    }

    pub fn has_spend_index(self: *const QueryIndex) bool {
        const has = self.window.has_spend_index();
        assert(has == self.window.banks[0].has_spend_index());
        assert(has == self.window.banks[1].has_spend_index());
        return has;
    }

    /// Exposes the newest active `tx_lookup.Index` bank for read-only callers expecting
    /// `*const tx_lookup.Index` (e.g. `tx_relay.Context.tx_index`).
    pub fn newest_bank(self: *const QueryIndex) *const tx_lookup.Index {
        const bank = self.window.newer();
        assert(bank == &self.window.banks[self.window.newer_side]);
        assert(bank.block_count <= bank.blocks.len);
        return bank;
    }

    pub fn stats(self: *const QueryIndex) Stats {
        const ws = self.window.stats();
        assert(self.archive.covered_until <= ws.base_height);
        assert(self.archive.enabled() or self.archive.covered_until == 0);
        return .{
            .window = ws,
            .archive_enabled = self.archive.enabled(),
            .archive_covers_prefix = self.archive_covers_prefix(),
            .archive_covered_until = self.archive.covered_until,
            .archive_inserted = self.archive.inserted,
            .archive_bytes = @intCast(self.archive.bits.len),
        };
    }

    /// Drop-in replacement for `tx_lookup.Index.rebuild_from_catalog`.
    /// Builds full historical coverage when `0..=cat.height` fits across 1 or 2 banks; degrades
    /// gracefully to the maximal newest tail in O(window) time on longer chains.
    pub fn rebuild_from_catalog(self: *QueryIndex, cat: *const catalog.Catalog) Error!void {
        try self.rebuild_from_source(tx_lookup.catalog_source(cat));
        assert(self.tip_height().? == cat.height);
        assert(std.mem.eql(u8, &self.tip_hash().?, &cat.tip()));
    }

    /// Rebuilds the maximal newest tail from `source` in O(window) time, resetting `archive`.
    pub fn rebuild_from_source(self: *QueryIndex, source: BlockSource) Error!void {
        self.archive.clear();
        errdefer self.clear();
        try self.window.rebuild_tail_from_source(source);
        assert(self.archive.covered_until == 0);
        assert(self.tip_height().? == source.high_height);
    }

    /// Drop-in replacement for `tx_lookup.Index.append_from_catalog`.
    /// Appends incrementally and rotates gracefully under capacity limits, absorbing evicted
    /// older txids into `archive` in RAM without O(chain) work.
    pub fn append_from_catalog(
        self: *QueryIndex,
        cat: *const catalog.Catalog,
        height: u32,
    ) Error!void {
        const raw = try cat.at(height);
        const parsed = try block.Parsed.parse(raw, cat.network);
        if (!std.mem.eql(u8, &parsed.header.hash, &cat.entries[height].hash)) {
            return error.CatalogMismatch;
        }
        try self.append_block(height, &parsed, raw);
        assert(self.tip_height().? == height);
        assert(std.mem.eql(u8, &self.tip_hash().?, &cat.entries[height].hash));
    }

    /// Appends one validated parsed block at sequential `height`, absorbing the evicted `older`
    /// bank into `archive` on rotation. Capacity errors leave a consistent derived state.
    pub fn append_block(
        self: *QueryIndex,
        height: u32,
        parsed: *const block.Parsed,
        raw_block: []const u8,
    ) Error!void {
        try self.validate_append_preconditions(height, parsed, raw_block);
        const newer_bank = &self.window.banks[self.window.newer_side];
        newer_bank.append_block(height, parsed, raw_block) catch |err| {
            if (!tx_lookup.is_capacity_error(err) or newer_bank.block_count == 0) return err;
            try self.rotate_and_archive(height, parsed, raw_block);
        };
        assert(self.tip_height().? == height);
        assert(self.archive.covered_until <= self.base_height());
    }

    /// Unwinds the window to `base_height..=target_height`, preserving `archive` over
    /// `0..<base_height`. Fails closed with `error.BelowWindow` if `target_height < base_height`.
    pub fn unwind_to(self: *QueryIndex, target_height: u32) Error!void {
        const before_base = self.base_height();
        try self.window.unwind_to(target_height);
        assert(self.base_height() == before_base);
        assert(self.archive.covered_until <= self.base_height());
    }

    /// Pops the single highest indexed block, clearing `archive` only if the window empties.
    pub fn pop_block(self: *QueryIndex) Error!void {
        try self.window.pop_block();
        if (self.window.is_empty()) self.archive.clear();
        assert(self.archive.covered_until <= self.base_height());
        assert(!self.is_empty() or self.archive.covered_until == 0);
    }

    /// Fork-aware synchronization against `cat`: O(1) when up-to-date, incremental append/rotate
    /// on linear extension, O(unwound + added) on shallow reorgs (preserving `archive`), and
    /// O(window) tail rebuild on deep reorgs below `base_height` or large jumps.
    pub fn sync_from_catalog(
        self: *QueryIndex,
        cat: *const catalog.Catalog,
    ) Error!tx_lookup.SyncOutcome {
        assert(cat.height < cat.entries.len);
        if (self.is_empty()) {
            try self.rebuild_from_catalog(cat);
            return .rebuilt_tail;
        }
        const tip_h = self.tip_height().?;
        const cur_tip = self.tip_hash().?;
        if (tip_h == cat.height and std.mem.eql(u8, &cur_tip, &cat.tip())) {
            return .up_to_date;
        }
        if (cat.height == tip_h + 1 and std.mem.eql(u8, &cat.entries[tip_h].hash, &cur_tip)) {
            const rot_before = self.window.rotations;
            try self.append_from_catalog(cat, cat.height);
            return if (self.window.rotations > rot_before) .rotated else .appended;
        }
        if (self.find_common_ancestor(cat, tip_h)) |anc| {
            if (cat.height - anc <= self.window.max_block_capacity()) {
                return self.sync_from_ancestor(cat, tip_h, anc);
            }
        }
        try self.rebuild_from_catalog(cat);
        assert(self.tip_height().? == cat.height);
        return .rebuilt_tail;
    }

    /// Bounded explicit archive seeding: indexes up to `max_blocks` historical blocks starting at
    /// `archive.covered_until` toward `window.base_height()`. Returns remaining unarchived blocks
    /// (`0` implies `archive_covers_prefix() == true`). Never runs implicitly on untrusted queries.
    pub fn seed_archive_step(
        self: *QueryIndex,
        cat: *const catalog.Catalog,
        max_blocks: u32,
    ) Error!u32 {
        if (self.is_empty()) return error.EmptyIndex;
        const base = self.base_height();
        if (base == 0 or !self.archive.enabled()) return base - self.archive.covered_until;
        if (self.archive.covered_until >= base) return 0;
        if (base > cat.height) return error.CatalogMismatch;
        const win_base_hash = self.block_hash_at(base).?;
        if (!std.mem.eql(u8, &win_base_hash, &cat.entries[base].hash)) {
            return error.CatalogMismatch;
        }

        const remaining = base - self.archive.covered_until;
        const steps = @min(remaining, max_blocks);
        var i: u32 = 0;
        while (i < steps) : (i += 1) {
            const h = self.archive.covered_until;
            try self.archive_block_from_catalog(cat, h);
            self.archive.covered_until = h + 1;
        }
        assert(self.archive.covered_until <= base);
        return base - self.archive.covered_until;
    }

    /// Authoritative tri-state confirmation check for `service.submit()` duplicate-txid admission.
    /// Zero false negatives; O(1); never scans historical blocks for untrusted transactions.
    pub fn check_confirmed(self: *const QueryIndex, txid: c.Hash) ConfirmStatus {
        return switch (self.window.lookup(txid)) {
            .found => |loc| blk: {
                assert(std.mem.eql(u8, &loc.txid, &txid));
                break :blk .{ .confirmed = loc };
            },
            .absent => blk: {
                assert(self.is_complete());
                break :blk .absent;
            },
            .outside_window => blk: {
                if (self.archive_covers_prefix() and !self.archive.may_contain(&txid)) {
                    break :blk .absent;
                }
                break :blk .cannot_exclude_history;
            },
        };
    }

    /// Fail-closed admission guard for `service.submit()`: returns `error.AlreadyConfirmed` on a
    /// known confirmed `txid`, `error.CannotExcludeHistory` when history below the window cannot
    /// be excluded in O(1), and `{}` only when mathematically proven unconfirmed across `0..=tip`.
    pub fn ensure_not_confirmed(self: *const QueryIndex, txid: c.Hash) Error!void {
        assert(self.archive.covered_until <= self.base_height());
        switch (self.check_confirmed(txid)) {
            .confirmed => return error.AlreadyConfirmed,
            .absent => {
                assert(self.is_complete() or self.archive_covers_prefix());
                return;
            },
            .cannot_exclude_history => return error.CannotExcludeHistory,
        }
    }

    /// Drop-in equivalent of `tx_lookup.Index.lookup` (returns window hit or null).
    pub fn lookup(self: *const QueryIndex, txid: c.Hash) ?Location {
        assert(self.archive.covered_until <= self.base_height());
        return switch (self.window.lookup(txid)) {
            .found => |loc| blk: {
                assert(std.mem.eql(u8, &loc.txid, &txid));
                break :blk loc;
            },
            .absent, .outside_window => null,
        };
    }

    /// Drop-in equivalent of `tx_lookup.Index.lookup_wtx` (returns window hit or null).
    pub fn lookup_wtx(self: *const QueryIndex, txid: c.Hash, auth: c.Hash) ?Location {
        assert(self.archive.covered_until <= self.base_height());
        return switch (self.window.lookup_wtx(txid, auth)) {
            .found => |loc| blk: {
                assert(std.mem.eql(u8, &loc.auth, &auth));
                break :blk loc;
            },
            .absent, .outside_window => null,
        };
    }

    /// Drop-in equivalent of `tx_lookup.Index.lookup_raw` (window-only O(1), no disk scan).
    pub fn lookup_raw(
        self: *const QueryIndex,
        cat: *const catalog.Catalog,
        txid: c.Hash,
    ) Error!?RawTx {
        assert(cat.height < cat.entries.len);
        return switch (try self.window.lookup_raw(cat, txid)) {
            .found => |raw| blk: {
                assert(std.mem.eql(u8, &raw.location.txid, &txid));
                break :blk raw;
            },
            .absent, .outside_window => null,
        };
    }

    /// Drop-in equivalent of `tx_lookup.Index.lookup_wtx_raw` (window-only O(1)).
    pub fn lookup_wtx_raw(
        self: *const QueryIndex,
        cat: *const catalog.Catalog,
        txid: c.Hash,
        auth: c.Hash,
    ) Error!?RawTx {
        assert(cat.height < cat.entries.len);
        return switch (try self.window.lookup_wtx_raw(cat, txid, auth)) {
            .found => |raw| blk: {
                assert(std.mem.eql(u8, &raw.location.auth, &auth));
                break :blk raw;
            },
            .absent, .outside_window => null,
        };
    }

    /// Unified RPC `getrawtransaction` lookup supporting full historic manual `block_hash`
    /// fallback and bounded newest-tail lookup without O(height) scanning for untrusted queries.
    pub fn lookup_with_block(
        self: *const QueryIndex,
        cat: *const catalog.Catalog,
        txid: c.Hash,
        block_hash: ?c.Hash,
    ) Error!RawTx {
        assert(cat.height < cat.entries.len);
        const found = if (block_hash) |bh|
            try self.lookup_in_explicit_block(cat, txid, bh)
        else
            try self.lookup_without_block(cat, txid);
        assert(std.mem.eql(u8, &found.location.txid, &txid));
        return found;
    }

    /// Tri-state spend lookup delegated to the underlying window.
    pub fn lookup_spend(self: *const QueryIndex, prev: tx.OutPoint) tx_lookup.SpendLookupResult {
        const res = self.window.lookup_spend(prev);
        if (res == .found) assert(tx_lookup.outpoint_eql(&res.found.prev, &prev));
        assert(res != .disabled or !self.has_spend_index());
        return res;
    }

    /// Tri-state raw spending-transaction lookup delegated to the underlying window.
    pub fn lookup_spender_raw(
        self: *const QueryIndex,
        cat: *const catalog.Catalog,
        prev: tx.OutPoint,
    ) Error!tx_lookup.SpendRawLookupResult {
        assert(cat.height < cat.entries.len);
        const res = try self.window.lookup_spender_raw(cat, prev);
        if (res == .found) assert(res.found.bytes.len == res.found.location.len);
        return res;
    }

    /// Verifies all window and archive-filter invariants (for tests and audits).
    pub fn check_invariants(self: *const QueryIndex) void {
        self.window.check_invariants();
        if (self.window.is_empty()) {
            assert(self.archive.covered_until == 0);
            return;
        }
        assert(self.archive.covered_until <= self.window.base_height());
        assert(self.archive.enabled() or self.archive.covered_until == 0);
    }

    fn lookup_in_explicit_block(
        self: *const QueryIndex,
        cat: *const catalog.Catalog,
        txid: c.Hash,
        block_hash: c.Hash,
    ) Error!RawTx {
        const height = cat.height_of(block_hash) orelse return error.BlockNotFound;
        assert(height <= cat.height);
        const maybe_raw = self.window.lookup_in_block(cat, height, block_hash, txid) catch |err| {
            return if (err == error.CatalogMismatch) error.IndexOutOfSync else err;
        };
        const raw = maybe_raw orelse return error.TransactionNotFound;
        assert(raw.location.height == height);
        assert(std.mem.eql(u8, &raw.location.txid, &txid));
        return raw;
    }

    fn lookup_without_block(
        self: *const QueryIndex,
        cat: *const catalog.Catalog,
        txid: c.Hash,
    ) Error!RawTx {
        if (self.is_empty()) return error.IndexOutOfSync;
        const tip_h = self.tip_height() orelse return error.IndexOutOfSync;
        const cur_tip = self.tip_hash() orelse return error.IndexOutOfSync;
        if (tip_h != cat.height) return error.IndexOutOfSync;
        if (!std.mem.eql(u8, &cur_tip, &cat.tip())) return error.IndexOutOfSync;

        const res = self.window.lookup_raw(cat, txid) catch |err| {
            return if (err == error.CatalogMismatch) error.IndexOutOfSync else err;
        };
        return switch (res) {
            .found => |raw| blk: {
                assert(raw.location.height <= cat.height);
                assert(std.mem.eql(u8, &raw.location.txid, &txid));
                break :blk raw;
            },
            .absent => error.TransactionNotFound,
            .outside_window => {
                if (self.archive_covers_prefix() and !self.archive.may_contain(&txid)) {
                    return error.TransactionNotFound;
                }
                return error.CannotExcludeHistory;
            },
        };
    }

    fn validate_append_preconditions(
        self: *const QueryIndex,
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

    fn rotate_and_archive(
        self: *QueryIndex,
        height: u32,
        parsed: *const block.Parsed,
        raw_block: []const u8,
    ) Error!void {
        const other_side: u1 = self.window.newer_side ^ 1;
        const other = &self.window.banks[other_side];
        if (parsed.count > other.entries.len) return error.EntryCapacity;
        if (other.has_spend_index()) {
            const blk_spends = try tx_lookup.count_block_spends(parsed, raw_block);
            if (blk_spends > other.spend_entries.len) return error.SpendCapacity;
        }

        const evicted: u64 = other.block_count;
        if (other.block_count > 0) {
            self.absorb_bank_into_archive(other);
        }
        other.clear();
        self.window.evicted_blocks +|= evicted;
        errdefer other.clear();
        try other.append_block(height, parsed, raw_block);

        self.window.newer_side = other_side;
        self.window.rotations +|= 1;
        assert(self.window.older().tip_height().? + 1 == self.window.newer().base_height);
        assert(self.archive.covered_until <= self.base_height());
    }

    fn absorb_bank_into_archive(self: *QueryIndex, evicted_bank: *const tx_lookup.Index) void {
        assert(evicted_bank.block_count > 0);
        if (!self.archive.enabled()) return;
        if (self.archive.covered_until != evicted_bank.base_height) return;
        for (evicted_bank.entries[0..evicted_bank.entry_count]) |*entry| {
            self.archive.insert(&entry.txid);
        }
        self.archive.covered_until = evicted_bank.tip_height().? + 1;
        assert(self.archive.covered_until == evicted_bank.base_height + evicted_bank.block_count);
    }

    fn archive_block_from_catalog(
        self: *QueryIndex,
        cat: *const catalog.Catalog,
        height: u32,
    ) Error!void {
        assert(self.archive.enabled());
        const raw = try cat.at(height);
        const parsed = try block.Parsed.parse(raw, cat.network);
        if (!std.mem.eql(u8, &parsed.header.hash, &cat.entries[height].hash)) {
            return error.CatalogMismatch;
        }
        const txs_start = try tx_lookup.validate_block_layout(&parsed, raw);
        var reader = try c.Reader.init(raw[txs_start..]);
        for (0..parsed.count) |_| {
            const decoded = try block_tx.BlockTx.read(&reader);
            const ids = decoded.ids();
            self.archive.insert(&ids.txid);
        }
        if (reader.left() != 0) return error.TrailingData;
        assert(reader.left() == 0);
    }

    fn find_common_ancestor(
        self: *const QueryIndex,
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
        assert(h == base and steps == start - base);
        return null;
    }

    fn sync_from_ancestor(
        self: *QueryIndex,
        cat: *const catalog.Catalog,
        tip_h: u32,
        anc: u32,
    ) Error!tx_lookup.SyncOutcome {
        assert(anc >= self.base_height());
        assert(anc <= tip_h and anc <= cat.height);
        if (anc < tip_h) try self.unwind_to(anc);
        if (anc == cat.height) {
            assert(self.tip_height().? == cat.height);
            return .unwound;
        }
        const rot_before = self.window.rotations;
        var h: u32 = anc + 1;
        while (h <= cat.height) : (h += 1) {
            try self.append_from_catalog(cat, h);
        }
        assert(self.tip_height().? == cat.height);
        return if (self.window.rotations > rot_before) .rotated else .appended;
    }
};

/// Drop-in alias matching `tx_lookup.Index` naming for minimal diff in `service.zig`.
pub const Index = QueryIndex;

test {
    _ = @import("tx_lookup_service_test.zig");
}
