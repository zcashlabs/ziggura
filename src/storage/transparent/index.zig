//! Pull-based, crash-consistent transparent address & spent-outpoint index over
//! Ziggura's committed `catalog.Catalog`.
//!
//! Architecture (unanimous TigerStyle committee spec):
//! - Zero consensus coupling: pulls strictly from committed blocks in `catalog.Catalog`,
//!   with zero hooks inside `ledger.zig`, `branch.zig`, or `host.zig`.
//! - Three explicit boundaries:
//!     `durable_cut (H_cut)` <= `eligible_for_sealing (H_tip - 100)` <= `indexed_height`.
//! - Unified RAM memtable holds events since `H_cut` (pending L0 + <=100-block hot tail).
//! - Logical undo logging activates ONLY for `height > target_tip - 100` (zero undo cost
//!   during backfill). Normal <=100-block reorgs unwind in O(removed) in RAM without
//!   mutating immutable disk segments.
//! - Immutable sorted segments seal at deterministic block boundaries (`>= segment_cut_events`)
//!   past `H_tip - 100`, paired with a cut-aligned verbatim live arena snapshot and ONE
//!   atomic manifest commit via injectable `DirStore`.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const tx = @import("../../chain/root.zig").transaction;
const addr = @import("../../chain/root.zig").address;
const block = @import("../../consensus/root.zig").block;
const block_tx = @import("../../consensus/root.zig").block_transaction;
const catalog = @import("../catalog.zig");
const journal = @import("../journal.zig");
const t = @import("types.zig");
const live = @import("live.zig");
const seg = @import("segment.zig");
const man = @import("manifest.zig");

pub const Status = enum(u8) {
    uninitialized,
    ready,
    poisoned,
};

pub const SyncOutcome = enum(u8) {
    up_to_date,
    appended,
    unwound_and_synced,
    rebuilt,
};

pub const Stats = struct {
    status: Status,
    block_count: u32,
    tx_count: u32,
    live_coins: u32,
    live_addrs: u32,
    segment_count: u32,
    has_cut: bool,
    cut_height: u32,
    mem_events: u32,
    undo_count: u32,
    total_live_balance: u64,
    unaddressed_balance: u64,
    rebuilds: u64,
    unwinds: u64,
    segments_sealed: u64,
    compactions: u64,
};

pub const TransparentIndex = struct {
    limits: t.Limits,
    arena: live.LiveArena,
    mem_events: []t.MemEvent,
    undo_entries: []t.UndoEntry,
    blocks: []t.BlockMark,
    tail_txids: []c.Hash,
    mem_spents: []t.SpentRecord,
    manifest: man.Manifest,

    status: Status = .uninitialized,
    network: ?rules.Network = null,
    journal_id: journal.JournalId = @splat(0),
    genesis_hash: c.Hash = c.zero,
    tip_hash_bytes: c.Hash = c.zero,
    block_count: u32 = 0,
    tx_count: u32 = 0,
    has_cut: bool = false,
    cut_height: u32 = 0,
    cut_tx_ord: u32 = 0,
    mem_event_count: u32 = 0,
    mem_spent_count: u32 = 0,
    undo_count: u32 = 0,
    undo_base_height: u32 = 0,
    undo_active: bool = false,

    rebuilds: u64 = 0,
    unwinds: u64 = 0,
    segments_sealed: u64 = 0,
    compactions: u64 = 0,

    pub fn init(storage: t.Storage, limits: t.Limits, salt: u64) t.Error!TransparentIndex {
        try t.validate_limits(limits);
        if (storage.op_heads.len != limits.op_buckets) return error.InvalidConfig;
        if (storage.addr_heads.len != limits.addr_buckets) return error.InvalidConfig;
        if (storage.live_coins.len != limits.live_coins) return error.InvalidConfig;
        if (storage.live_addrs.len != limits.live_addrs) return error.InvalidConfig;
        if (storage.mem_events.len != limits.mem_events) return error.InvalidConfig;
        if (storage.undo_entries.len != limits.undo_entries) return error.InvalidConfig;
        if (storage.blocks.len != limits.blocks) return error.InvalidConfig;
        if (storage.tail_txids.len != limits.tail_txids) return error.InvalidConfig;
        if (limits.enable_spent_index and storage.mem_spents.len != limits.mem_spents) {
            return error.InvalidConfig;
        }
        const out = TransparentIndex{
            .limits = limits,
            .arena = live.LiveArena.init(storage, salt),
            .mem_events = storage.mem_events,
            .undo_entries = storage.undo_entries,
            .blocks = storage.blocks,
            .tail_txids = storage.tail_txids,
            .mem_spents = storage.mem_spents,
            .manifest = empty_manifest(limits.enable_spent_index),
        };
        assert(out.block_count == 0 and out.status == .uninitialized);
        assert(out.arena.coin_live == 0);
        return out;
    }

    pub fn clear(self: *TransparentIndex) void {
        assert(self.arena.coin_live <= self.arena.coin_used);
        self.arena.clear();
        reset_manifest(&self.manifest, self.limits.enable_spent_index);
        self.status = .uninitialized;
        self.network = null;
        self.genesis_hash = c.zero;
        self.tip_hash_bytes = c.zero;
        self.block_count = 0;
        self.tx_count = 0;
        self.has_cut = false;
        self.cut_height = 0;
        self.cut_tx_ord = 0;
        self.mem_event_count = 0;
        self.mem_spent_count = 0;
        self.undo_count = 0;
        self.undo_base_height = 0;
        self.undo_active = false;
        assert(self.block_count == 0 and self.tx_count == 0);
    }

    pub fn stats(self: *const TransparentIndex) Stats {
        assert(self.arena.coin_live <= self.arena.coin_used);
        assert(self.manifest.segment_count <= t.max_segments);
        return .{
            .status = self.status,
            .block_count = self.block_count,
            .tx_count = self.tx_count,
            .live_coins = self.arena.coin_live,
            .live_addrs = self.arena.addr_live,
            .segment_count = self.manifest.segment_count,
            .has_cut = self.has_cut,
            .cut_height = self.cut_height,
            .mem_events = self.mem_event_count,
            .undo_count = self.undo_count,
            .total_live_balance = self.arena.total_live_balance,
            .unaddressed_balance = self.arena.unaddressed_balance,
            .rebuilds = self.rebuilds,
            .unwinds = self.unwinds,
            .segments_sealed = self.segments_sealed,
            .compactions = self.compactions,
        };
    }

    pub fn tip_height(self: *const TransparentIndex) ?u32 {
        assert(self.block_count <= self.blocks.len);
        assert(self.arena.coin_live <= self.arena.coin_used);
        return if (self.block_count == 0) null else self.block_count - 1;
    }

    pub fn is_synced_with(self: *const TransparentIndex, cat: *const catalog.Catalog) bool {
        assert(cat.height < cat.entries.len);
        if (self.status != .ready) return false;
        if (self.network == null or self.network.? != cat.network) return false;
        if (self.block_count != cat.height + 1) return false;
        const tip = cat.tip();
        assert(self.block_count > 0);
        return std.mem.eql(u8, &self.tip_hash_bytes, &tip);
    }

    pub fn total_live_value(self: *const TransparentIndex) u64 {
        assert(self.arena.coin_live <= self.arena.coin_used);
        assert(self.arena.unaddressed_balance <= self.arena.total_live_balance);
        return self.arena.total_live_balance;
    }

    /// Loads persisted manifest, verifies segment digests + cut hash against `cat`, restores
    /// the cut-aligned verbatim live snapshot, prunes orphans, and replays remaining suffix.
    /// Any corruption or mismatch falls back cleanly to a full re-fold from genesis.
    pub fn open_and_sync(
        self: *TransparentIndex,
        cat: *const catalog.Catalog,
        journal_id: journal.JournalId,
        store: anytype,
        io_buf: []u8,
    ) t.Error!SyncOutcome {
        assert(cat.height < cat.entries.len);
        self.journal_id = journal_id;
        if (self.try_restore_from_store(cat, journal_id, store, io_buf)) |_| {
            const outcome = try self.sync_from_catalog(cat, journal_id, store, io_buf);
            assert(self.is_synced_with(cat));
            return outcome;
        } else |_| {
            self.clear();
            self.journal_id = journal_id;
            const outcome = try self.rebuild_from_catalog(cat, journal_id, store, io_buf);
            assert(self.is_synced_with(cat));
            return outcome;
        }
    }

    /// Synchronizes `self` to `cat`'s selected chain (incremental append, RAM hot-tail
    /// reorg unwind, or clean rebuild if rollback crossed `H_cut` or exhausted undo).
    pub fn sync_from_catalog(
        self: *TransparentIndex,
        cat: *const catalog.Catalog,
        journal_id: journal.JournalId,
        store: anytype,
        io_buf: []u8,
    ) t.Error!SyncOutcome {
        assert(cat.height < cat.entries.len);
        if (cat.height >= self.blocks.len) {
            self.status = .poisoned;
            return error.CapacityExceeded;
        }
        if (self.status == .poisoned) return error.IndexUnavailable;
        self.journal_id = journal_id;
        if (self.block_count == 0 or self.network == null or
            self.network.? != cat.network or
            !std.mem.eql(u8, &self.genesis_hash, &cat.entries[0].hash))
        {
            return self.rebuild_from_catalog(cat, journal_id, store, io_buf);
        }
        if (self.is_synced_with(cat)) return .up_to_date;

        const common = self.find_common_ancestor(cat);
        if (common < self.block_count - 1) {
            if ((self.has_cut and common < self.cut_height) or
                !self.undo_active or common < self.undo_base_height)
            {
                return self.rebuild_from_catalog(cat, journal_id, store, io_buf);
            }
            self.unwind_hot_tail(common, store) catch {
                return self.rebuild_from_catalog(cat, journal_id, store, io_buf);
            };
            self.unwinds +|= 1;
            if (common < cat.height) {
                self.fold_and_maybe_seal(cat, common + 1, cat.height, store, io_buf) catch |err| {
                    self.status = .poisoned;
                    return err;
                };
            } else {
                self.status = .ready;
            }
            assert(self.is_synced_with(cat));
            return .unwound_and_synced;
        }

        self.fold_and_maybe_seal(cat, self.block_count, cat.height, store, io_buf) catch |err| {
            self.status = .poisoned;
            return err;
        };
        assert(self.is_synced_with(cat));
        return .appended;
    }

    fn fold_and_maybe_seal(
        self: *TransparentIndex,
        cat: *const catalog.Catalog,
        start_h: u32,
        end_h: u32,
        store: anytype,
        io_buf: []u8,
    ) t.Error!void {
        assert(start_h <= end_h and end_h < self.blocks.len);
        try self.fold_range(cat, start_h, end_h, store, io_buf);
        if (@TypeOf(store) != @TypeOf(null) and self.needs_incremental_seal()) {
            try self.flush_finalized(cat, store, io_buf);
        }
        assert(self.is_synced_with(cat));
    }

    fn needs_incremental_seal(self: *const TransparentIndex) bool {
        assert(self.tx_count >= self.cut_tx_ord);
        const tip_h = self.tip_height() orelse return false;
        if (tip_h <= t.reorg_depth_max) return false;
        const eligible_h = tip_h - t.reorg_depth_max;
        if (self.has_cut and eligible_h <= self.cut_height) return false;
        if (!self.undo_active or eligible_h < self.undo_base_height) return false;
        // Check ONLY finalized prefix occupancy at `eligible_h` so busy 100-block hot-tail
        // activity cannot force repeated synchronous snapshots on every incoming block.
        const mark = self.blocks[eligible_h];
        const fin_txs = mark.tx_end - self.cut_tx_ord;
        const trigger = mark.event_end >= self.limits.segment_cut_events or
            mark.undo_end >= self.undo_entries.len / 2 or
            fin_txs >= self.tail_txids.len / 2 or
            (self.limits.enable_spent_index and mark.spent_end >= self.mem_spents.len / 2);
        assert(mark.tx_end >= self.cut_tx_ord);
        return trigger;
    }

    fn should_seal_backfill(self: *const TransparentIndex) bool {
        assert(self.tx_count >= self.cut_tx_ord);
        const tail_txs = self.tx_count - self.cut_tx_ord;
        const trigger = self.mem_event_count >= self.limits.segment_cut_events or
            tail_txs >= self.tail_txids.len / 2 or
            (self.limits.enable_spent_index and self.mem_spent_count >= self.mem_spents.len / 2);
        assert(self.mem_event_count <= self.mem_events.len);
        return trigger;
    }

    /// Rebuilds the entire index cleanly from height `0..=cat.height`.
    pub fn rebuild_from_catalog(
        self: *TransparentIndex,
        cat: *const catalog.Catalog,
        journal_id: journal.JournalId,
        store: anytype,
        io_buf: []u8,
    ) t.Error!SyncOutcome {
        assert(cat.height < cat.entries.len);
        if (cat.height >= self.blocks.len) {
            self.status = .poisoned;
            return error.CapacityExceeded;
        }
        self.clear();
        self.journal_id = journal_id;
        self.network = cat.network;
        self.manifest.network = cat.network;
        self.manifest.journal_id = journal_id;
        self.manifest.spent_enabled = self.limits.enable_spent_index;

        self.fold_range(cat, 0, cat.height, store, io_buf) catch |err| {
            self.status = .poisoned;
            return err;
        };
        self.rebuilds +|= 1;
        assert(self.is_synced_with(cat));
        return .rebuilt;
    }

    /// Seals any eligible finalized prefix (`H_cut <= indexed_height - 100`) on clean shutdown
    /// so restart replays at most the `<= 100`-block hot tail.
    pub fn flush_finalized(
        self: *TransparentIndex,
        cat: *const catalog.Catalog,
        store: anytype,
        io_buf: []u8,
    ) t.Error!void {
        if (!self.is_synced_with(cat)) return error.IndexOutOfSync;
        if (@TypeOf(store) == @TypeOf(null)) return;
        const tip_h = self.tip_height() orelse return;
        if (tip_h <= t.reorg_depth_max) return;
        const eligible_h = tip_h - t.reorg_depth_max;
        if (self.has_cut and eligible_h <= self.cut_height) return;
        if (!self.undo_active or eligible_h < self.undo_base_height) return;

        // Guarantee snapshot represents EXACT `eligible_h` (Astra's boundary invariant):
        // reverse mutable suffix `(eligible_h, tip_h]`, seal at `eligible_h`, replay suffix.
        try self.unwind_hot_tail(eligible_h, store);
        try self.seal_at_current_tip(cat, store, io_buf);
        try self.fold_range(cat, eligible_h + 1, tip_h, store, io_buf);
        assert(self.is_synced_with(cat));
    }

    // =========================================================================
    // Tip-Bound Query APIs (Fail-Closed on Lag / Poison / Corruption)
    // =========================================================================

    pub fn get_balance(
        self: *const TransparentIndex,
        cat: *const catalog.Catalog,
        addrs: []const addr.AddrKey,
        store: anytype,
        io_buf: []u8,
    ) t.Error!t.Balance {
        try self.require_synced(cat);
        if (addrs.len > t.max_query_addresses) return error.ResponseTooLarge;
        var dedup: [t.max_query_addresses]addr.AddrKey = undefined;
        const unique = dedup_addrs(addrs, &dedup);
        var total_bal: u64 = 0;
        var total_recv: u64 = 0;

        for (unique) |key| {
            const bal = try self.arena.live_balance_of(key);
            total_bal = std.math.add(u64, total_bal, bal) catch return error.CorruptIndex;
        }
        if (@TypeOf(store) != @TypeOf(null)) {
            for (self.manifest.segments[0..self.manifest.segment_count]) |meta| {
                const view = try self.read_segment(store, meta, io_buf);
                for (unique) |key| {
                    if (seg.lookup_dict(&view, key)) |hit| {
                        total_recv = std.math.add(u64, total_recv, hit.received_zat) catch
                            return error.CorruptIndex;
                    }
                }
            }
        }
        for (self.mem_events[0..self.mem_event_count]) |ev| {
            if ((ev.io_and_dir & t.posting_debit_bit) != 0) continue;
            if (contains_addr(unique, ev.key)) {
                total_recv = std.math.add(u64, total_recv, ev.value_zat) catch
                    return error.CorruptIndex;
            }
        }
        assert(total_bal <= total_recv or unique.len == 0);
        return .{ .balance_zat = total_bal, .received_zat = total_recv };
    }

    pub fn get_utxos(
        self: *const TransparentIndex,
        cat: *const catalog.Catalog,
        addrs: []const addr.AddrKey,
        store: anytype,
        out: []t.UtxoHit,
    ) t.Error![]t.UtxoHit {
        try self.require_synced(cat);
        if (addrs.len > t.max_query_addresses) return error.ResponseTooLarge;
        var dedup: [t.max_query_addresses]addr.AddrKey = undefined;
        const unique = dedup_addrs(addrs, &dedup);
        const tx_ctx = make_txid_reader(self, store);
        var count: u32 = 0;
        for (unique) |key| {
            try self.arena.collect_utxos(key, &tx_ctx, self, out, &count);
        }
        heapsort_utxos(out[0..count]);
        assert(count <= out.len);
        return out[0..count];
    }

    pub fn get_txids(
        self: *const TransparentIndex,
        cat: *const catalog.Catalog,
        addrs: []const addr.AddrKey,
        start_height: u32,
        end_height: u32,
        store: anytype,
        io_buf: []u8,
        ord_scratch: []u32,
        out_hashes: []c.Hash,
    ) t.Error![]c.Hash {
        try self.require_synced(cat);
        if (addrs.len > t.max_query_addresses) return error.ResponseTooLarge;
        if (start_height > end_height or end_height >= self.block_count) {
            return error.InvalidConfig;
        }
        const tx_lo = self.block_tx_start(start_height);
        const tx_hi = self.blocks[end_height].tx_end;
        var dedup: [t.max_query_addresses]addr.AddrKey = undefined;
        const unique = dedup_addrs(addrs, &dedup);

        var raw_count: u32 = 0;
        if (@TypeOf(store) != @TypeOf(null)) {
            for (self.manifest.segments[0..self.manifest.segment_count]) |meta| {
                if (meta.end_height < start_height or meta.start_height > end_height) continue;
                const view = try self.read_segment(store, meta, io_buf);
                for (unique) |key| {
                    const hit = seg.lookup_dict(&view, key) orelse continue;
                    const posts = try seg.posting_range(&view, hit, tx_lo, tx_hi);
                    var seg_prev: ?u32 = null;
                    for (posts) |p| {
                        if (seg_prev != null and seg_prev.? == p.tx_ord) continue;
                        seg_prev = p.tx_ord;
                        if (raw_count >= ord_scratch.len) return error.ResponseTooLarge;
                        ord_scratch[raw_count] = p.tx_ord;
                        raw_count += 1;
                    }
                }
            }
        }
        for (self.mem_events[0..self.mem_event_count]) |ev| {
            if (ev.tx_ord < tx_lo or ev.tx_ord >= tx_hi) continue;
            if (!contains_addr(unique, ev.key)) continue;
            if (raw_count > 0 and ord_scratch[raw_count - 1] == ev.tx_ord) continue;
            if (raw_count >= ord_scratch.len) return error.ResponseTooLarge;
            ord_scratch[raw_count] = ev.tx_ord;
            raw_count += 1;
        }
        heapsort_u32(ord_scratch[0..raw_count]);
        const tx_ctx = make_txid_reader(self, store);
        var out_n: u32 = 0;
        var prev_ord: ?u32 = null;
        for (ord_scratch[0..raw_count]) |ord| {
            if (prev_ord != null and prev_ord.? == ord) continue;
            prev_ord = ord;
            if (out_n >= out_hashes.len) return error.ResponseTooLarge;
            out_hashes[out_n] = try tx_ctx.get_txid(ord);
            out_n += 1;
        }
        assert(out_n <= out_hashes.len);
        return out_hashes[0..out_n];
    }

    pub fn get_deltas(
        self: *const TransparentIndex,
        cat: *const catalog.Catalog,
        addrs: []const addr.AddrKey,
        start_height: u32,
        end_height: u32,
        store: anytype,
        io_buf: []u8,
        out: []t.DeltaHit,
    ) t.Error![]t.DeltaHit {
        try self.require_synced(cat);
        if (addrs.len > t.max_query_addresses) return error.ResponseTooLarge;
        if (start_height > end_height or end_height >= self.block_count) {
            return error.InvalidConfig;
        }
        const tx_lo = self.block_tx_start(start_height);
        const tx_hi = self.blocks[end_height].tx_end;
        var dedup: [t.max_query_addresses]addr.AddrKey = undefined;
        const unique = dedup_addrs(addrs, &dedup);
        const tx_ctx = make_txid_reader(self, store);
        var count: u32 = 0;

        if (@TypeOf(store) != @TypeOf(null)) {
            for (self.manifest.segments[0..self.manifest.segment_count]) |meta| {
                if (meta.end_height < start_height or meta.start_height > end_height) continue;
                const view = try self.read_segment(store, meta, io_buf);
                for (unique) |key| {
                    const hit = seg.lookup_dict(&view, key) orelse continue;
                    const posts = try seg.posting_range(&view, hit, tx_lo, tx_hi);
                    for (posts) |p| {
                        try self.append_delta_hit(key, p, &tx_ctx, out, &count);
                    }
                }
            }
        }
        for (self.mem_events[0..self.mem_event_count]) |ev| {
            if (ev.tx_ord < tx_lo or ev.tx_ord >= tx_hi) continue;
            if (!contains_addr(unique, ev.key)) continue;
            try self.append_delta_hit(ev.key, ev.to_posting(), &tx_ctx, out, &count);
        }
        heapsort_deltas(out[0..count]);
        assert(count <= out.len);
        return out[0..count];
    }

    pub fn get_spent_info(
        self: *const TransparentIndex,
        cat: *const catalog.Catalog,
        create_txid: c.Hash,
        vout: u32,
        store: anytype,
        io_buf: []u8,
    ) t.Error!?t.SpentHit {
        try self.require_synced(cat);
        if (!self.limits.enable_spent_index) return error.SpentIndexDisabled;
        const tx_ctx = make_txid_reader(self, store);
        const create_ord = (try self.find_tx_ord_by_txid(&create_txid, &tx_ctx)) orelse return null;
        assert(create_ord < self.tx_count);
        return self.get_spent_info_by_ord(cat, create_ord, vout, store, io_buf);
    }

    /// O(segments * log N) spent-outpoint lookup when caller already resolved `create_ord`
    /// (e.g. via `Archive.lookup_raw` in O(1)), avoiding any linear `txid.log` scan.
    pub fn get_spent_info_by_ord(
        self: *const TransparentIndex,
        cat: *const catalog.Catalog,
        create_ord: u32,
        vout: u32,
        store: anytype,
        io_buf: []u8,
    ) t.Error!?t.SpentHit {
        try self.require_synced(cat);
        if (!self.limits.enable_spent_index) return error.SpentIndexDisabled;
        if (create_ord >= self.tx_count) return null;
        const tx_ctx = make_txid_reader(self, store);

        for (self.mem_spents[0..self.mem_spent_count]) |rec| {
            if (rec.create_tx_ord == create_ord and rec.vout == vout) {
                return try self.build_spent_hit(rec, &tx_ctx);
            }
        }
        if (@TypeOf(store) != @TypeOf(null)) {
            for (self.manifest.segments[0..self.manifest.segment_count]) |meta| {
                const view = try self.read_segment(store, meta, io_buf);
                if (seg.lookup_spent(&view, create_ord, vout)) |rec| {
                    return try self.build_spent_hit(rec, &tx_ctx);
                }
            }
        }
        assert(create_ord < self.tx_count);
        return null;
    }

    // =========================================================================
    // Core Pull-Fold, Segment Sealing, Compaction & Reorg Unwind
    // =========================================================================

    fn fold_range(
        self: *TransparentIndex,
        cat: *const catalog.Catalog,
        start_h: u32,
        end_h: u32,
        store: anytype,
        io_buf: []u8,
    ) t.Error!void {
        assert(start_h <= end_h and end_h < self.blocks.len);
        const undo_start = if (end_h > t.reorg_depth_max) end_h - t.reorg_depth_max else 0;
        var h: u32 = start_h;
        while (h <= end_h) : (h += 1) {
            const record_undo = h >= undo_start;
            if (record_undo and !self.undo_active) {
                self.undo_active = true;
                self.undo_base_height = if (h == 0) 0 else h - 1;
                self.undo_count = 0;
            }
            try self.apply_block(cat, h, record_undo, store);
            const past_finality = h + t.reorg_depth_max <= end_h;
            if (@TypeOf(store) != @TypeOf(null) and past_finality and
                self.should_seal_backfill())
            {
                try self.seal_at_current_tip(cat, store, io_buf);
            }
        }
        self.status = .ready;
        assert(self.block_count == end_h + 1);
    }

    fn apply_block(
        self: *TransparentIndex,
        cat: *const catalog.Catalog,
        height: u32,
        record_undo: bool,
        store: anytype,
    ) t.Error!void {
        assert(height == self.block_count);
        const raw = cat.at(height) catch return error.CatalogMismatch;
        const parsed = block.Parsed.parse(raw, cat.network) catch return error.MalformedBlock;
        if (!std.mem.eql(u8, &parsed.header.hash, &cat.entries[height].hash)) {
            return error.CatalogMismatch;
        }
        if (height == 0) {
            self.genesis_hash = parsed.header.hash;
        } else if (!std.mem.eql(u8, &parsed.header.parent, &self.tip_hash_bytes)) {
            return error.CatalogMismatch;
        }

        var r = c.Reader.init(parsed.transactions) catch return error.MalformedBlock;
        var tx_idx: u32 = 0;
        while (tx_idx < parsed.count) : (tx_idx += 1) {
            const btx = block_tx.BlockTx.read(&r) catch return error.MalformedBlock;
            try self.apply_tx(&btx, height, tx_idx == 0, record_undo, store);
        }
        if (r.left() != 0) return error.MalformedBlock;

        self.blocks[height] = .{
            .tx_end = self.tx_count,
            .event_end = self.mem_event_count,
            .undo_end = self.undo_count,
            .spent_end = self.mem_spent_count,
            .hash = parsed.header.hash,
        };
        self.block_count = height + 1;
        self.tip_hash_bytes = parsed.header.hash;
        assert(self.blocks[height].tx_end == self.tx_count);
    }

    fn apply_tx(
        self: *TransparentIndex,
        btx: *const block_tx.BlockTx,
        height: u32,
        is_first: bool,
        record_undo: bool,
        store: anytype,
    ) t.Error!void {
        assert(self.tx_count >= self.cut_tx_ord);
        const ids = btx.ids();
        const tx_ord = self.tx_count;
        try self.push_tail_txid(ids.txid);
        self.tx_count += 1;

        // Genesis block (height 0) coinbase is unspendable and omitted from UTXO set.
        if (height == 0) return;

        const tx_ctx = make_txid_reader(self, store);
        if (!is_first) {
            try self.apply_tx_inputs(btx, height, tx_ord, record_undo, &tx_ctx);
        }
        try self.apply_tx_outputs(btx, &ids.txid, height, tx_ord, record_undo);
        assert(self.tx_count == tx_ord + 1);
    }

    fn apply_tx_inputs(
        self: *TransparentIndex,
        btx: *const block_tx.BlockTx,
        height: u32,
        tx_ord: u32,
        record_undo: bool,
        tx_ctx: anytype,
    ) t.Error!void {
        assert(height > 0);
        switch (btx.*) {
            .legacy => |*l| {
                var r = c.Reader.init(l.inputs) catch return error.MalformedBlock;
                var vin: u32 = 0;
                while (vin < l.input_count) : (vin += 1) {
                    const inp = tx.Input.read(&r) catch return error.MalformedBlock;
                    try self.apply_one_spend(
                        &inp.prev.hash,
                        inp.prev.index,
                        height,
                        tx_ord,
                        vin,
                        record_undo,
                        tx_ctx,
                    );
                }
            },
            .v7 => |*v| {
                const tr = &v.view.transparent;
                var vin: u32 = 0;
                while (vin < tr.input_count) : (vin += 1) {
                    const inp = tr.legacy_input(vin);
                    try self.apply_one_spend(
                        &inp.prev.hash,
                        inp.prev.index,
                        height,
                        tx_ord,
                        vin,
                        record_undo,
                        tx_ctx,
                    );
                }
                var pq_i: u32 = 0;
                while (pq_i < tr.pq_input_count) : (pq_i += 1) {
                    const inp = tr.pq_input(pq_i);
                    try self.apply_one_spend(
                        &inp.prev.hash,
                        inp.prev.index,
                        height,
                        tx_ord,
                        tr.input_count + pq_i,
                        record_undo,
                        tx_ctx,
                    );
                }
            },
        }
        assert(self.arena.coin_live <= self.arena.coin_used);
    }

    fn apply_one_spend(
        self: *TransparentIndex,
        prev_txid: *const c.Hash,
        prev_vout: u32,
        height: u32,
        spend_tx_ord: u32,
        vin: u32,
        record_undo: bool,
        tx_ctx: anytype,
    ) t.Error!void {
        assert(height > 0);
        const spent = try self.arena.spend_coin(prev_txid, prev_vout, tx_ctx);
        if (record_undo) {
            try self.push_undo(.{
                .key = spent.key orelse addr.AddrKey.from_p2pkh(@splat(0)),
                .op = @intFromEnum(t.UndoOp.spent_coin),
                .has_addr = if (spent.key != null) 1 else 0,
                .tx_ord = spent.tx_ord,
                .vout = spent.vout,
                .value_zat = spent.value_zat,
                .txid_tag = spent.txid_tag,
            });
        }
        if (spent.key) |key| {
            try self.push_mem_event(key, spend_tx_ord, vin, true, height, spent.value_zat);
        }
        if (self.limits.enable_spent_index) {
            if (self.mem_spent_count >= self.mem_spents.len) return error.CapacityExceeded;
            self.mem_spents[self.mem_spent_count] = .{
                .create_tx_ord = spent.tx_ord,
                .vout = spent.vout,
                .spend_tx_ord = spend_tx_ord,
                .vin = vin,
            };
            self.mem_spent_count += 1;
        }
        assert(spent.tx_ord <= spend_tx_ord);
    }

    fn apply_tx_outputs(
        self: *TransparentIndex,
        btx: *const block_tx.BlockTx,
        txid: *const c.Hash,
        height: u32,
        tx_ord: u32,
        record_undo: bool,
    ) t.Error!void {
        assert(height > 0);
        const std_tx = btx.standard_tx();
        var r = c.Reader.init(std_tx.outputs) catch return error.MalformedBlock;
        var vout: u32 = 0;
        while (vout < std_tx.output_count) : (vout += 1) {
            const out = tx.Output.read(&r) catch return error.MalformedBlock;
            if (out.value < 0 or out.value > c.max_money) return error.MalformedBlock;
            const val: u64 = @intCast(out.value);
            const key_opt = addr.classify_legacy_script(out.script);
            try self.apply_one_output(txid, tx_ord, vout, val, key_opt, height, record_undo);
        }
        if (btx.* == .v7) {
            const tr = &btx.v7.view.transparent;
            var j: u32 = 0;
            while (j < tr.pq_output_count) : (j += 1) {
                const pq_out = tr.pq_output(j);
                if (pq_out.value > @as(u64, @intCast(c.max_money))) return error.MalformedBlock;
                const global_vout = tr.output_count + j;
                const key = addr.AddrKey.from_pq(pq_out.format, pq_out.scheme, pq_out.commitment);
                try self.apply_one_output(
                    txid,
                    tx_ord,
                    global_vout,
                    pq_out.value,
                    key,
                    height,
                    record_undo,
                );
            }
        }
        assert(r.left() == 0);
    }

    fn apply_one_output(
        self: *TransparentIndex,
        txid: *const c.Hash,
        tx_ord: u32,
        vout: u32,
        value_zat: u64,
        key_opt: ?addr.AddrKey,
        height: u32,
        record_undo: bool,
    ) t.Error!void {
        assert(value_zat <= @as(u64, @intCast(c.max_money)));
        try self.arena.insert_coin(txid, tx_ord, vout, value_zat, key_opt);
        if (record_undo) {
            try self.push_undo(.{
                .key = key_opt orelse addr.AddrKey.from_p2pkh(@splat(0)),
                .op = @intFromEnum(t.UndoOp.created_coin),
                .has_addr = if (key_opt != null) 1 else 0,
                .tx_ord = tx_ord,
                .vout = vout,
                .value_zat = value_zat,
                .txid_tag = t.txid_tag13(self.arena.salt, txid),
            });
        }
        if (key_opt) |key| {
            try self.push_mem_event(key, tx_ord, vout, false, height, value_zat);
        }
        assert(self.arena.coin_live > 0);
    }

    fn unwind_hot_tail(self: *TransparentIndex, target_h: u32, store: anytype) t.Error!void {
        assert(target_h < self.block_count);
        if (self.has_cut and target_h < self.cut_height) return error.UndoExhausted;
        const target = self.blocks[target_h];
        const tx_ctx = make_txid_reader(self, store);

        var u = self.undo_count;
        while (u > target.undo_end) {
            u -= 1;
            const rec = self.undo_entries[u];
            const txid = try tx_ctx.get_txid(rec.tx_ord);
            const key_opt: ?addr.AddrKey = if (rec.has_addr != 0) rec.key else null;
            if (rec.op == @intFromEnum(t.UndoOp.created_coin)) {
                try self.arena.remove_created_coin(&txid, rec.tx_ord, rec.vout);
            } else {
                assert(rec.op == @intFromEnum(t.UndoOp.spent_coin));
                try self.arena.insert_coin(&txid, rec.tx_ord, rec.vout, rec.value_zat, key_opt);
            }
        }
        self.undo_count = target.undo_end;
        self.mem_event_count = target.event_end;
        self.mem_spent_count = target.spent_end;
        self.tx_count = target.tx_end;
        self.block_count = target_h + 1;
        self.tip_hash_bytes = target.hash;
        assert(self.tx_count >= self.cut_tx_ord);
    }

    /// Seals immutable segment at current tip `H_cut`, appends finalized `txid.log` bytes,
    /// writes verbatim live snapshot at exact `H_cut`, runs optional compaction, and
    /// atomically publishes `manifest.bin`.
    fn seal_at_current_tip(
        self: *TransparentIndex,
        cat: *const catalog.Catalog,
        store: anytype,
        io_buf: []u8,
    ) t.Error!void {
        assert(self.block_count > 0);
        if (self.manifest.segment_count >= t.max_segments) return error.CapacityExceeded;
        const end_h = self.block_count - 1;
        const start_h: u32 = if (self.has_cut) self.cut_height + 1 else 0;
        const first_parent = if (start_h == 0) c.zero else self.blocks[start_h - 1].hash;
        const seg_id = self.manifest.next_segment_id;

        const built = try seg.build(
            .{
                .version = seg.format_version,
                .network = cat.network,
                .level = 0,
                .journal_id = self.journal_id,
                .start_height = start_h,
                .end_height = end_h,
                .start_tx_ord = self.cut_tx_ord,
                .end_tx_ord = self.tx_count,
                .first_parent_hash = first_parent,
                .last_block_hash = self.tip_hash_bytes,
                .legacy_dict_count = 0,
                .pq_dict_count = 0,
                .posting_count = 0,
                .spent_count = 0,
            },
            self.mem_events[0..self.mem_event_count],
            self.mem_spents[0..self.mem_spent_count],
            io_buf,
        );
        var name_buf: [32]u8 = undefined;
        try store.write_atomic(seg.segment_filename(seg_id, 0, &name_buf), built.bytes);

        const new_tx_n = self.tx_count - self.cut_tx_ord;
        if (new_tx_n > 0) {
            const raw_txids = std.mem.sliceAsBytes(self.tail_txids[0..new_tx_n]);
            try store.append_at(man.txid_log_filename, @as(u64, self.cut_tx_ord) * 32, raw_txids);
        }

        const snap_digest = try man.write_snapshot(
            store,
            &self.arena,
            cat.network,
            self.journal_id,
            end_h,
            self.tip_hash_bytes,
            self.tx_count,
        );
        try self.commit_sealed_segment(
            cat.network,
            seg_id,
            start_h,
            end_h,
            @intCast(built.bytes.len),
            built.digest,
            snap_digest,
            store,
            io_buf,
        );
        assert(self.manifest.cut_height == end_h);
    }

    fn commit_sealed_segment(
        self: *TransparentIndex,
        network: rules.Network,
        seg_id: u64,
        start_h: u32,
        end_h: u32,
        seg_size: u32,
        seg_digest: c.Hash,
        snap_digest: c.Hash,
        store: anytype,
        io_buf: []u8,
    ) t.Error!void {
        assert(self.manifest.segment_count < t.max_segments);
        const m = &self.manifest;
        const segs = &m.segments;
        segs[m.segment_count] = .{
            .id = seg_id,
            .start_height = start_h,
            .end_height = end_h,
            .start_tx_ord = self.cut_tx_ord,
            .end_tx_ord = self.tx_count,
            .file_size = seg_size,
            .level = 0,
            .digest = seg_digest,
        };
        m.segment_count += 1;
        m.next_segment_id = seg_id + 1;
        m.cut_height = end_h;
        m.cut_hash = self.tip_hash_bytes;
        m.cut_tx_ord = self.tx_count;
        m.finalized_txid_bytes = @as(u64, self.tx_count) * 32;
        m.snapshot_digest = snap_digest;
        m.network = network;
        m.journal_id = self.journal_id;
        m.spent_enabled = self.limits.enable_spent_index;

        if (self.limits.enable_compaction) {
            try self.maybe_compact(store, io_buf);
        }
        const man_bytes = try man.encode_manifest(m, io_buf);
        try store.write_atomic(man.manifest_filename, man_bytes);
        try man.prune_orphans(store, m);

        self.blocks[end_h].event_end = 0;
        self.blocks[end_h].spent_end = 0;
        self.blocks[end_h].undo_end = 0;
        self.has_cut = true;
        self.cut_height = end_h;
        self.cut_tx_ord = self.tx_count;
        self.mem_event_count = 0;
        self.mem_spent_count = 0;
        self.undo_count = 0;
        self.undo_active = false;
        self.segments_sealed += 1;
        assert(self.cut_height == end_h);
    }

    fn maybe_compact(self: *TransparentIndex, store: anytype, io_buf: []u8) t.Error!void {
        assert(self.manifest.segment_count <= t.max_segments);
        var level: u8 = 0;
        while (level + 1 < t.max_compaction_levels) : (level += 1) {
            const run = find_adjacent_run(&self.manifest, level) orelse continue;
            try self.compact_run(run.start_idx, level, store, io_buf);
            self.compactions += 1;
        }
        assert(self.manifest.segment_count <= t.max_segments);
    }

    fn compact_run(
        self: *TransparentIndex,
        start_idx: u32,
        level: u8,
        store: anytype,
        io_buf: []u8,
    ) t.Error!void {
        const k = t.compaction_fan_in;
        const m = &self.manifest;
        const segs = &m.segments;
        assert(start_idx + k <= m.segment_count);
        const has_mmap = comptime can_mmap_segments(@TypeOf(store));
        const half = (io_buf.len / 2) & ~@as(usize, 7);
        const read_pool = io_buf[0..half];
        const write_pool = if (has_mmap) io_buf else io_buf[half .. half * 2];

        var views: [k]seg.View = undefined;
        var pos: usize = 0;
        for (0..k) |i| {
            const meta = segs[start_idx + i];
            if (has_mmap) {
                views[i] = try self.read_segment(store, meta, &.{});
            } else {
                const aligned_len = std.mem.alignForward(usize, meta.file_size, 8);
                if (pos + aligned_len > read_pool.len) return error.BufferTooSmall;
                const slice = read_pool[pos..][0..meta.file_size];
                var nbuf: [32]u8 = undefined;
                const fname = seg.segment_filename(meta.id, meta.level, &nbuf);
                const read_bytes = try store.read_file(fname, slice);
                views[i] = try seg.open(read_bytes, m.network, m.journal_id, meta.digest);
                pos += aligned_len;
            }
        }

        const out_level = level + 1;
        const merged = try seg.merge_adjacent(&views, out_level, write_pool);
        const new_id = m.next_segment_id;
        var out_nbuf: [32]u8 = undefined;
        const out_name = seg.segment_filename(new_id, out_level, &out_nbuf);
        try store.write_atomic(out_name, merged.bytes);

        const first_m = segs[start_idx];
        const last_m = segs[start_idx + k - 1];
        segs[start_idx] = .{
            .id = new_id,
            .start_height = first_m.start_height,
            .end_height = last_m.end_height,
            .start_tx_ord = first_m.start_tx_ord,
            .end_tx_ord = last_m.end_tx_ord,
            .file_size = @intCast(merged.bytes.len),
            .level = out_level,
            .digest = merged.digest,
        };
        const tail_start = start_idx + k;
        const tail_len = m.segment_count - tail_start;
        for (0..tail_len) |i| {
            segs[start_idx + 1 + i] = segs[tail_start + i];
        }
        m.segment_count -= (k - 1);
        m.next_segment_id = new_id + 1;
        assert(m.segment_count >= 1);
    }

    fn try_restore_from_store(
        self: *TransparentIndex,
        cat: *const catalog.Catalog,
        journal_id: journal.JournalId,
        store: anytype,
        io_buf: []u8,
    ) t.Error!void {
        if (@TypeOf(store) == @TypeOf(null)) return error.NotFound;
        const m = &self.manifest;
        const man_raw = try store.read_file(man.manifest_filename, io_buf);
        try man.decode_manifest(man_raw, cat.network, journal_id, m);
        if (m.spent_enabled != self.limits.enable_spent_index) return error.CorruptIndex;
        const cut_h = m.cut_height;
        if (cut_h > cat.height or cut_h >= self.blocks.len) return error.CorruptIndex;
        if (!std.mem.eql(u8, &cat.entries[cut_h].hash, &m.cut_hash)) return error.CorruptIndex;
        const txid_sz = try store.file_size(man.txid_log_filename);
        if (txid_sz < m.finalized_txid_bytes) return error.CorruptIndex;

        for (m.segments[0..m.segment_count]) |meta| {
            _ = try self.read_segment(store, meta, io_buf);
        }

        try man.read_snapshot(
            store,
            cat.network,
            journal_id,
            cut_h,
            m.cut_hash,
            m.cut_tx_ord,
            m.snapshot_digest,
            &self.arena,
        );
        try man.prune_orphans(store, m);

        try self.rebuild_block_marks_to_cut(cat, cut_h);
        self.network = cat.network;
        self.genesis_hash = cat.entries[0].hash;
        self.tip_hash_bytes = m.cut_hash;
        self.block_count = cut_h + 1;
        self.tx_count = m.cut_tx_ord;
        self.has_cut = true;
        self.cut_height = cut_h;
        self.cut_tx_ord = m.cut_tx_ord;
        self.mem_event_count = 0;
        self.mem_spent_count = 0;
        self.undo_count = 0;
        self.undo_active = false;
        self.status = .ready;
        assert(self.blocks[cut_h].tx_end == self.cut_tx_ord);
    }

    fn rebuild_block_marks_to_cut(
        self: *TransparentIndex,
        cat: *const catalog.Catalog,
        cut_h: u32,
    ) t.Error!void {
        assert(cut_h <= cat.height and cut_h < self.blocks.len);
        var tx_cum: u32 = 0;
        var h: u32 = 0;
        while (h <= cut_h) : (h += 1) {
            const raw = cat.at(h) catch return error.CatalogMismatch;
            const parsed = block.Parsed.parse(raw, cat.network) catch return error.MalformedBlock;
            tx_cum = std.math.add(u32, tx_cum, parsed.count) catch return error.CorruptIndex;
            self.blocks[h] = .{
                .tx_end = tx_cum,
                .event_end = 0,
                .undo_end = 0,
                .spent_end = 0,
                .hash = parsed.header.hash,
            };
        }
        if (tx_cum != self.manifest.cut_tx_ord) return error.CorruptIndex;
        assert(tx_cum == self.manifest.cut_tx_ord);
    }

    // =========================================================================
    // Internal Lookups & Helpers
    // =========================================================================

    fn require_synced(self: *const TransparentIndex, cat: *const catalog.Catalog) t.Error!void {
        assert(cat.height < cat.entries.len);
        if (self.status == .poisoned or self.status == .uninitialized) {
            return error.IndexUnavailable;
        }
        if (!self.is_synced_with(cat)) return error.IndexOutOfSync;
        assert(self.block_count == cat.height + 1);
    }

    fn find_common_ancestor(self: *const TransparentIndex, cat: *const catalog.Catalog) u32 {
        assert(self.block_count > 0);
        const max_h = @min(self.block_count - 1, cat.height);
        var h = max_h;
        while (h > 0) : (h -= 1) {
            if (std.mem.eql(u8, &self.blocks[h].hash, &cat.entries[h].hash)) {
                assert(h <= max_h);
                return h;
            }
        }
        assert(std.mem.eql(u8, &self.blocks[0].hash, &cat.entries[0].hash));
        return 0;
    }

    fn push_tail_txid(self: *TransparentIndex, txid: c.Hash) t.Error!void {
        assert(self.tx_count >= self.cut_tx_ord);
        const tail_idx = self.tx_count - self.cut_tx_ord;
        if (tail_idx >= self.tail_txids.len) return error.CapacityExceeded;
        self.tail_txids[tail_idx] = txid;
        assert(tail_idx < self.tail_txids.len);
    }

    fn push_mem_event(
        self: *TransparentIndex,
        key: addr.AddrKey,
        tx_ord: u32,
        io_idx: u32,
        is_debit: bool,
        height: u32,
        value_zat: u64,
    ) t.Error!void {
        assert(key.is_valid());
        if (self.mem_event_count >= self.mem_events.len) return error.CapacityExceeded;
        const p = t.Posting.init(tx_ord, io_idx, is_debit, value_zat);
        self.mem_events[self.mem_event_count] = .{
            .key = key,
            .tx_ord = p.tx_ord,
            .io_and_dir = p.io_and_dir,
            .height = height,
            .value_zat = p.value_zat,
        };
        self.mem_event_count += 1;
        assert(self.mem_event_count <= self.mem_events.len);
    }

    fn push_undo(self: *TransparentIndex, entry: t.UndoEntry) t.Error!void {
        assert(entry.op == @intFromEnum(t.UndoOp.created_coin) or
            entry.op == @intFromEnum(t.UndoOp.spent_coin));
        if (self.undo_count >= self.undo_entries.len) return error.UndoExhausted;
        self.undo_entries[self.undo_count] = entry;
        self.undo_count += 1;
        assert(self.undo_count <= self.undo_entries.len);
    }

    fn read_segment(
        self: *const TransparentIndex,
        store: anytype,
        meta: man.SegmentMeta,
        io_buf: []u8,
    ) t.Error!seg.View {
        assert(meta.level < t.max_compaction_levels);
        var nbuf: [32]u8 = undefined;
        const fname = seg.segment_filename(meta.id, meta.level, &nbuf);
        if (comptime can_mmap_segments(@TypeOf(store))) {
            const view = try store.map_verified_segment(
                fname,
                meta.file_size,
                self.manifest.network,
                self.manifest.journal_id,
                meta.digest,
            );
            assert(view.header.end_height == meta.end_height);
            return view;
        }
        const bytes = try store.read_file(fname, io_buf);
        if (bytes.len != meta.file_size) return error.CorruptIndex;
        const view = try seg.open(
            bytes,
            self.manifest.network,
            self.manifest.journal_id,
            meta.digest,
        );
        assert(view.header.end_height == meta.end_height);
        return view;
    }

    pub fn block_tx_start(self: *const TransparentIndex, height: u32) u32 {
        assert(height < self.block_count);
        const out = if (height == 0) 0 else self.blocks[height - 1].tx_end;
        assert(out <= self.blocks[height].tx_end);
        return out;
    }

    pub fn height_of_tx_ord(self: *const TransparentIndex, tx_ord: u32) t.Error!u32 {
        if (tx_ord >= self.tx_count or self.block_count == 0) return error.CorruptIndex;
        var lo: u32 = 0;
        var hi: u32 = self.block_count;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (self.blocks[mid].tx_end <= tx_ord) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        assert(lo < self.block_count and self.blocks[lo].tx_end > tx_ord);
        return lo;
    }

    fn append_delta_hit(
        self: *const TransparentIndex,
        key: addr.AddrKey,
        p: t.Posting,
        tx_ctx: anytype,
        out: []t.DeltaHit,
        count: *u32,
    ) t.Error!void {
        assert(key.is_valid());
        if (count.* >= out.len) return error.ResponseTooLarge;
        const height = try self.height_of_tx_ord(p.tx_ord);
        const block_start = self.block_tx_start(height);
        out[count.*] = .{
            .key = key,
            .txid = try tx_ctx.get_txid(p.tx_ord),
            .tx_ord = p.tx_ord,
            .height = height,
            .block_index = p.tx_ord - block_start,
            .io_index = p.io_index(),
            .satoshis = p.signed_delta(),
        };
        count.* += 1;
        assert(count.* <= out.len);
    }

    fn find_tx_ord_by_txid(
        self: *const TransparentIndex,
        want: *const c.Hash,
        tx_ctx: anytype,
    ) t.Error!?u32 {
        assert(self.tx_count >= self.cut_tx_ord);
        var ord: u32 = self.tx_count;
        while (ord > 0) {
            ord -= 1;
            const cur = try tx_ctx.get_txid(ord);
            if (std.mem.eql(u8, &cur, want)) {
                assert(ord < self.tx_count);
                return ord;
            }
        }
        return null;
    }

    fn build_spent_hit(
        self: *const TransparentIndex,
        rec: t.SpentRecord,
        tx_ctx: anytype,
    ) t.Error!t.SpentHit {
        assert(rec.create_tx_ord <= rec.spend_tx_ord);
        const height = try self.height_of_tx_ord(rec.spend_tx_ord);
        const spend_txid = try tx_ctx.get_txid(rec.spend_tx_ord);
        assert(height < self.block_count);
        return .{
            .spend_txid = spend_txid,
            .spend_tx_ord = rec.spend_tx_ord,
            .vin = rec.vin,
            .height = height,
        };
    }
};

fn make_txid_reader(index: *const TransparentIndex, store: anytype) TxidReader(@TypeOf(store)) {
    assert(index.tx_count >= index.cut_tx_ord);
    comptime assert(@sizeOf(c.Hash) == 32);
    if (@TypeOf(store) == @TypeOf(null)) {
        return .{ .index = index, .store = {} };
    }
    return .{ .index = index, .store = store };
}

fn can_mmap_segments(comptime StorePtr: type) bool {
    if (StorePtr == @TypeOf(null)) return false;
    const info = @typeInfo(StorePtr);
    if (info != .pointer or info.pointer.is_const) return false;
    return @hasDecl(info.pointer.child, "map_verified_segment");
}

fn can_cache_txid(comptime StorePtr: type) bool {
    if (StorePtr == @TypeOf(null)) return false;
    const info = @typeInfo(StorePtr);
    if (info != .pointer or info.pointer.is_const) return false;
    return @hasDecl(info.pointer.child, "read_txid_cached");
}

fn TxidReader(comptime StorePtr: type) type {
    const Stored = if (StorePtr == @TypeOf(null)) void else StorePtr;
    return struct {
        index: *const TransparentIndex,
        store: Stored,

        pub fn get_txid(self: *const @This(), tx_ord: u32) t.Error!c.Hash {
            if (tx_ord >= self.index.tx_count) return error.CorruptIndex;
            if (tx_ord >= self.index.cut_tx_ord) {
                const off = tx_ord - self.index.cut_tx_ord;
                assert(off < self.index.tail_txids.len);
                return self.index.tail_txids[off];
            }
            if (StorePtr == @TypeOf(null)) return error.CorruptIndex;
            if (comptime can_cache_txid(StorePtr)) {
                return self.store.read_txid_cached(man.txid_log_filename, tx_ord);
            }
            var out: c.Hash = undefined;
            const n = try self.store.read_range(
                man.txid_log_filename,
                @as(u64, tx_ord) * 32,
                &out,
            );
            if (n != 32) return error.CorruptIndex;
            assert(n == 32);
            return out;
        }
    };
}

fn reset_manifest(m: *man.Manifest, spent_enabled: bool) void {
    m.network = .mainnet;
    m.spent_enabled = spent_enabled;
    m.journal_id = @splat(0);
    m.cut_height = 0;
    m.cut_hash = c.zero;
    m.cut_tx_ord = 0;
    m.finalized_txid_bytes = 0;
    m.next_segment_id = 1;
    m.snapshot_digest = c.zero;
    m.segment_count = 0;
    assert(m.segment_count == 0);
    assert(m.next_segment_id == 1);
}

fn empty_manifest(spent_enabled: bool) man.Manifest {
    var m: man.Manifest = undefined;
    reset_manifest(&m, spent_enabled);
    assert(m.segment_count == 0);
    assert(m.next_segment_id == 1);
    return m;
}

fn find_adjacent_run(m: *const man.Manifest, level: u8) ?struct { start_idx: u32 } {
    assert(level < t.max_compaction_levels);
    var run_start: u32 = 0;
    var run_len: u32 = 0;
    for (m.segments[0..m.segment_count], 0..) |item, i| {
        if (item.level == level) {
            if (run_len == 0) run_start = @intCast(i);
            run_len += 1;
            if (run_len == t.compaction_fan_in) {
                assert(run_start + t.compaction_fan_in <= m.segment_count);
                return .{ .start_idx = run_start };
            }
        } else {
            run_len = 0;
        }
    }
    return null;
}

fn dedup_addrs(
    src: []const addr.AddrKey,
    dst: *[t.max_query_addresses]addr.AddrKey,
) []const addr.AddrKey {
    assert(src.len <= t.max_query_addresses);
    var n: usize = 0;
    for (src) |key| {
        if (!contains_addr(dst[0..n], key)) {
            dst[n] = key;
            n += 1;
        }
    }
    assert(n <= src.len);
    return dst[0..n];
}

fn contains_addr(list: []const addr.AddrKey, want: addr.AddrKey) bool {
    assert(want.is_valid());
    for (list) |item| {
        if (item.eql(want)) return true;
    }
    assert(list.len <= t.max_query_addresses);
    return false;
}

fn utxo_lt(a: t.UtxoHit, b: t.UtxoHit) bool {
    assert(a.key.is_valid() and b.key.is_valid());
    if (a.tx_ord != b.tx_ord) return a.tx_ord < b.tx_ord;
    assert(a.tx_ord == b.tx_ord);
    return a.vout < b.vout;
}

fn heapsort_utxos(items: []t.UtxoHit) void {
    const n = items.len;
    assert(n <= t.max_live_coins);
    if (n < 2) return;
    var i: usize = n / 2;
    while (i > 0) {
        i -= 1;
        sift_down_utxos(items, i, n);
    }
    var end: usize = n;
    while (end > 1) {
        end -= 1;
        std.mem.swap(t.UtxoHit, &items[0], &items[end]);
        sift_down_utxos(items, 0, end);
    }
    assert(!utxo_lt(items[n - 1], items[0]));
}

fn sift_down_utxos(items: []t.UtxoHit, start: usize, end: usize) void {
    assert(start < end and end <= items.len);
    var root = start;
    var steps: usize = 0;
    while (steps < 64) : (steps += 1) {
        const left = 2 * root + 1;
        if (left >= end) break;
        var swap_idx = root;
        if (utxo_lt(items[swap_idx], items[left])) swap_idx = left;
        const right = left + 1;
        if (right < end and utxo_lt(items[swap_idx], items[right])) swap_idx = right;
        if (swap_idx == root) break;
        std.mem.swap(t.UtxoHit, &items[root], &items[swap_idx]);
        root = swap_idx;
    }
    assert(root < end);
}

fn delta_lt(a: t.DeltaHit, b: t.DeltaHit) bool {
    assert(a.key.is_valid() and b.key.is_valid());
    if (a.tx_ord != b.tx_ord) return a.tx_ord < b.tx_ord;
    if (a.io_index != b.io_index) return a.io_index < b.io_index;
    assert(a.tx_ord == b.tx_ord);
    return a.satoshis < b.satoshis;
}

fn heapsort_deltas(items: []t.DeltaHit) void {
    const n = items.len;
    assert(n <= t.max_mem_events);
    if (n < 2) return;
    var i: usize = n / 2;
    while (i > 0) {
        i -= 1;
        sift_down_deltas(items, i, n);
    }
    var end: usize = n;
    while (end > 1) {
        end -= 1;
        std.mem.swap(t.DeltaHit, &items[0], &items[end]);
        sift_down_deltas(items, 0, end);
    }
    assert(!delta_lt(items[n - 1], items[0]));
}

fn sift_down_deltas(items: []t.DeltaHit, start: usize, end: usize) void {
    assert(start < end and end <= items.len);
    var root = start;
    var steps: usize = 0;
    while (steps < 64) : (steps += 1) {
        const left = 2 * root + 1;
        if (left >= end) break;
        var swap_idx = root;
        if (delta_lt(items[swap_idx], items[left])) swap_idx = left;
        const right = left + 1;
        if (right < end and delta_lt(items[swap_idx], items[right])) swap_idx = right;
        if (swap_idx == root) break;
        std.mem.swap(t.DeltaHit, &items[root], &items[swap_idx]);
        root = swap_idx;
    }
    assert(root < end);
}

fn heapsort_u32(items: []u32) void {
    const n = items.len;
    assert(n <= t.max_mem_events);
    if (n < 2) return;
    var i: usize = n / 2;
    while (i > 0) {
        i -= 1;
        sift_down_u32(items, i, n);
    }
    var end: usize = n;
    while (end > 1) {
        end -= 1;
        std.mem.swap(u32, &items[0], &items[end]);
        sift_down_u32(items, 0, end);
    }
    assert(items[0] <= items[n - 1]);
}

fn sift_down_u32(items: []u32, start: usize, end: usize) void {
    assert(start < end and end <= items.len);
    var root = start;
    var steps: usize = 0;
    while (steps < 64) : (steps += 1) {
        const left = 2 * root + 1;
        if (left >= end) break;
        var swap_idx = root;
        if (items[swap_idx] < items[left]) swap_idx = left;
        const right = left + 1;
        if (right < end and items[swap_idx] < items[right]) swap_idx = right;
        if (swap_idx == root) break;
        std.mem.swap(u32, &items[root], &items[swap_idx]);
        root = swap_idx;
    }
    assert(root < end);
}
