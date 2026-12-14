//! Bounded, zero-allocation incremental cache for daemon `gettxoutsetinfo` RPC.
//!
//! Tracks active legacy (namespace `0`) and ZIP 273 PQ (namespace `9`) transparent UTXOs,
//! matching `rpc_control.compute_txoutset_info` bit-for-bit beyond its 32,768-txid scan cap.
//! Caller reserves power-of-two `heads` (`<= 1 << 22`) and `cells` (`<= 1 << 26`) at startup;
//! unused `cells[used_high..]` tails are never touched. Uses 1-based chained buckets keyed by
//! `Wyhash`, LIFO free-list reuse, and `max_probes = 256`. Linear `.published` blocks apply
//! `index.writes[0..changed]` in two passes (subtract all old, then add all new); startup,
//! compaction, forks, non-contiguous history, and poison recovery rebuild once by scan.
//!
//! Provenance & licenses:
//! - `TxOutSetInfo`, `bogo_utxo_overhead` (`50`, Bitcoin Core / `zcashd`, MIT), and
//!   `hash_utxo_entry`: reused from `src/rpc/control.zig`.
//! - Namespaces `0`/`9` (`34`-byte PQ lock): `src/state/index/root.zig`,
//!   `src/state/v7/post_quantum.zig` (ZIP 273 MIT).
//! - Keyed `Wyhash`: Zig standard library (`std.hash.Wyhash`, MIT).

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const difficulty = @import("../consensus/root.zig").difficulty;
const idx = @import("index/root.zig");
const ledger = @import("ledger.zig");
const rpc_control = @import("../rpc/root.zig").control;
const v7_pq = @import("v7/post_quantum.zig");

pub const max_entries: u32 = 1 << 26;
pub const max_heads: u32 = 1 << 22;
pub const max_probes: u32 = 256;

/// Fixed 40-byte distinct-txid chain node (1-based `next`, `0` terminates bucket or free list).
pub const Entry = struct {
    txid: [32]u8,
    count: u32,
    next: u32,
};

comptime {
    assert(@sizeOf(Entry) == 40);
    assert(max_entries == (1 << 26));
    assert(max_heads == (1 << 22));
    assert(std.math.isPowerOfTwo(max_heads));
    assert(max_probes == 256);
    assert(v7_pq.pq_utxo_namespace == 9);
    assert(v7_pq.pq_lock_bytes == 34);
    assert(rpc_control.bogo_utxo_overhead == 50);
}

/// Explicit fail-closed error set for cache configuration, synchronization, and reads.
pub const Error = error{
    InvalidConfig,
    NodeStopped,
    InvalidProfile,
    MissingChainState,
    IndexOutOfSync,
    NotSynced,
    StaleStats,
    Poisoned,
    CapacityExceeded,
    ProbeLimit,
    CorruptIndex,
    SupplyOverflow,
    BalanceMismatch,
};

/// Bounded, pointer-initialized incremental UTXO statistics cache over caller-owned buffers.
pub const Stats = struct {
    heads: []u32,
    cells: []Entry,
    mask: u32,
    seed: u64,
    used_high: u32 = 0,
    free_head: u32 = 0,
    distinct_txids: u32 = 0,
    txouts: u32 = 0,
    legacy_txouts: u32 = 0,
    pq_txouts: u32 = 0,
    script_bytes: u64 = 0,
    bogosize: u64 = 0,
    total_amount: i128 = 0,
    commit_acc: u256 = 0,
    stamp: idx.Stamp = .{ .generation = 0, .tip = c.zero },
    height: u32 = 0,
    best_block: c.Hash = c.zero,
    last_table_len: usize = 0,
    last_used: u32 = 0,
    last_live: u32 = 0,
    last_published: bool = false,
    synced: bool = false,
    poisoned: bool = false,
    initialized: bool = false,
    rebuilds: u64 = 0,
    incremental_updates: u64 = 0,

    /// Validates caller-owned slices and initializes `self` in place without touching `cells`.
    pub fn init(self: *Stats, heads: []u32, cells: []Entry, seed: u64) Error!void {
        if (heads.len == 0 or heads.len > max_heads or !std.math.isPowerOfTwo(heads.len)) {
            return error.InvalidConfig;
        }
        if (cells.len == 0 or cells.len > max_entries) return error.InvalidConfig;
        if (slices_overlap(heads, cells)) return error.InvalidConfig;

        @memset(heads, 0);
        self.* = .{
            .heads = heads,
            .cells = cells,
            .mask = @intCast(heads.len - 1),
            .seed = seed,
            .initialized = true,
        };
        assert(self.used_high == 0 and self.free_head == 0);
        assert(self.heads[0] == 0 and self.heads[self.mask] == 0);
    }

    /// Synchronizes `self` to `(head, index)` via linear write-delta or full-index rebuild.
    /// Poisons `self` on any failure until a later rebuild succeeds.
    pub fn sync(self: *Stats, head: *const ledger.State, index: *const idx.Index) Error!void {
        assert(self.initialized);
        errdefer self.poison();
        try validate_head_and_index(head, index);

        if (self.is_unchanged(head, index)) {
            if (self.total_amount != head.balances[0]) return error.BalanceMismatch;
            assert(self.txouts == self.legacy_txouts + self.pq_txouts);
            return;
        }

        if (self.can_apply_delta(head, index)) {
            try self.apply_published_delta(head, index);
            self.incremental_updates += 1;
        } else {
            try self.rebuild(head, index);
            self.rebuilds += 1;
        }

        self.stamp = index.stamp;
        self.height = head.chain.height;
        self.best_block = head.chain.tip;
        self.last_table_len = index.table.len;
        self.last_used = index.used;
        self.last_live = index.live;
        self.last_published = index.state == .published;
        self.synced = true;
        self.poisoned = false;
        assert(self.txouts == self.legacy_txouts + self.pq_txouts);
        assert(self.distinct_txids <= self.txouts);
    }

    /// Returns cached `TxOutSetInfo` only when strictly fresh, unpoisoned, and consistent.
    pub fn get(
        self: *const Stats,
        head: *const ledger.State,
        index: *const idx.Index,
    ) Error!rpc_control.TxOutSetInfo {
        assert(self.initialized);
        if (self.poisoned) return error.Poisoned;
        if (!self.synced) return error.NotSynced;
        try validate_head_and_index(head, index);
        if (!self.stamp.same(index.stamp) or self.height != head.chain.height or
            !std.mem.eql(u8, &self.best_block, &head.chain.tip))
        {
            return error.StaleStats;
        }
        if (self.total_amount < 0 or self.total_amount > c.max_money) return error.SupplyOverflow;
        if (self.total_amount != head.balances[0]) return error.BalanceMismatch;
        if (self.last_live != index.live or self.txouts > index.live) return error.CorruptIndex;
        var commitment: c.Hash = undefined;
        std.mem.writeInt(u256, &commitment, self.commit_acc, .little);
        assert(self.txouts == self.legacy_txouts + self.pq_txouts);
        assert(self.distinct_txids <= self.txouts);
        return .{
            .height = self.height,
            .best_block = self.best_block,
            .transactions = self.distinct_txids,
            .txouts = self.txouts,
            .legacy_txouts = self.legacy_txouts,
            .pq_txouts = self.pq_txouts,
            .bogosize = self.bogosize,
            .script_bytes = self.script_bytes,
            .total_amount_zat = @intCast(self.total_amount),
            .utxo_commitment = commitment,
        };
    }

    fn is_unchanged(self: *const Stats, head: *const ledger.State, index: *const idx.Index) bool {
        assert(self.initialized);
        assert(!self.synced or std.mem.eql(u8, &self.best_block, &self.stamp.tip));
        return self.synced and !self.poisoned and self.stamp.same(index.stamp) and
            self.height == head.chain.height and
            std.mem.eql(u8, &self.best_block, &head.chain.tip) and
            self.last_table_len == index.table.len and self.last_used == index.used and
            self.last_live == index.live and !(self.last_published and index.state == .idle);
    }

    fn can_apply_delta(self: *const Stats, head: *const ledger.State, ix: *const idx.Index) bool {
        assert(self.initialized);
        assert(!self.synced or std.mem.eql(u8, &self.best_block, &self.stamp.tip));
        return self.synced and !self.poisoned and ix.state == .published and
            ix.prior.same(self.stamp) and
            self.stamp.generation < std.math.maxInt(u64) and
            ix.stamp.generation == self.stamp.generation + 1 and
            self.height < std.math.maxInt(u32) and head.chain.height == self.height + 1;
    }

    fn poison(self: *Stats) void {
        assert(self.initialized);
        self.synced = false;
        self.poisoned = true;
        assert(!self.synced and self.poisoned);
    }

    fn reset_state(self: *Stats) void {
        assert(self.initialized);
        @memset(self.heads, 0);
        self.used_high = 0;
        self.free_head = 0;
        self.distinct_txids = 0;
        self.txouts = 0;
        self.legacy_txouts = 0;
        self.pq_txouts = 0;
        self.script_bytes = 0;
        self.bogosize = 0;
        self.total_amount = 0;
        self.commit_acc = 0;
        assert(self.used_high == 0 and self.distinct_txids == 0);
    }

    fn rebuild(self: *Stats, head: *const ledger.State, index: *const idx.Index) Error!void {
        assert(self.initialized);
        self.reset_state();
        var seen_present: u32 = 0;
        for (index.table) |*cell| {
            if (cell.tag != .present) continue;
            seen_present += 1;
            if (!is_utxo_cell(cell)) continue;
            try self.add_utxo(index, cell);
        }
        if (seen_present != index.live) return error.CorruptIndex;
        if (self.total_amount < 0 or self.total_amount > c.max_money) return error.SupplyOverflow;
        if (self.total_amount != head.balances[0]) return error.BalanceMismatch;
        assert(self.txouts == self.legacy_txouts + self.pq_txouts);
        assert(self.distinct_txids <= self.txouts);
    }

    fn apply_published_delta(
        self: *Stats,
        head: *const ledger.State,
        index: *const idx.Index,
    ) Error!void {
        assert(self.synced and !self.poisoned);
        assert(index.state == .published and index.prior.same(self.stamp));
        if (index.prior_used > index.used) return error.CorruptIndex;
        if (index.prior_live != self.last_live) return error.CorruptIndex;
        if (index.prior_live > index.table.len) return error.CorruptIndex;

        const writes = index.writes[0..index.changed];
        var old_present: i64 = 0;
        var new_present: i64 = 0;
        for (writes) |*write| {
            if (write.slot >= index.table.len) return error.CorruptIndex;
            old_present += @intFromBool(write.cell.tag == .present);
            new_present += @intFromBool(index.table[write.slot].tag == .present);
        }
        if (@as(i64, index.prior_live) - old_present + new_present != @as(i64, index.live)) {
            return error.CorruptIndex;
        }

        // Subtract ALL before-images first, then add ALL after-images (handles same-slot replace
        // and full-capacity swap without spuriously exceeding `cells.len` or `c.max_money`).
        for (writes) |*write| {
            if (is_utxo_cell(&write.cell)) try self.remove_utxo(index, &write.cell);
        }
        for (writes) |*write| {
            const after = &index.table[write.slot];
            if (is_utxo_cell(after)) try self.add_utxo(index, after);
        }

        if (self.total_amount < 0 or self.total_amount > c.max_money) return error.SupplyOverflow;
        if (self.total_amount != head.balances[0]) return error.BalanceMismatch;
        if (self.txouts > index.live) return error.CorruptIndex;
    }

    fn add_utxo(self: *Stats, index: *const idx.Index, cell: anytype) Error!void {
        const script = try validate_utxo_script(index, cell, index.used);
        const val = cell.value;
        try self.txid_add(cell.key[1..33]);
        if (self.txouts == std.math.maxInt(u32)) return error.CorruptIndex;
        self.txouts += 1;
        if (cell.key[0] == 0) self.legacy_txouts += 1 else self.pq_txouts += 1;
        self.script_bytes += val.size;
        self.bogosize += rpc_control.bogo_utxo_overhead + val.size;
        self.total_amount += val.amount;
        if (self.total_amount > c.max_money) return error.SupplyOverflow;
        self.commit_acc +%= entry_hash_u256(cell, script);
        assert(self.txouts == self.legacy_txouts + self.pq_txouts);
        assert(self.distinct_txids <= self.txouts);
    }

    fn remove_utxo(self: *Stats, index: *const idx.Index, cell: anytype) Error!void {
        const script = try validate_utxo_script(index, cell, index.prior_used);
        const val = cell.value;
        if (self.txouts == 0) return error.CorruptIndex;
        if (cell.key[0] == 0) {
            if (self.legacy_txouts == 0) return error.CorruptIndex;
        } else if (self.pq_txouts == 0) {
            return error.CorruptIndex;
        }
        const bogo_delta = rpc_control.bogo_utxo_overhead + val.size;
        if (self.script_bytes < val.size or self.bogosize < bogo_delta) return error.CorruptIndex;
        if (self.total_amount < val.amount) return error.CorruptIndex;
        try self.txid_remove(cell.key[1..33]);
        self.txouts -= 1;
        if (cell.key[0] == 0) self.legacy_txouts -= 1 else self.pq_txouts -= 1;
        self.script_bytes -= val.size;
        self.bogosize -= bogo_delta;
        self.total_amount -= val.amount;
        self.commit_acc -%= entry_hash_u256(cell, script);
        assert(self.txouts == self.legacy_txouts + self.pq_txouts);
        assert(self.distinct_txids <= self.txouts);
    }

    fn bucket_of(self: *const Stats, txid: *const [32]u8) u32 {
        assert(self.initialized);
        assert(self.mask == self.heads.len - 1);
        const h = std.hash.Wyhash.hash(self.seed, txid);
        const bucket: u32 = @as(u32, @truncate(h)) & self.mask;
        assert(bucket < self.heads.len);
        return bucket;
    }

    fn alloc_entry(self: *Stats) Error!u32 {
        assert(self.used_high <= self.cells.len);
        if (self.free_head != 0) {
            const slot = self.free_head;
            assert(slot <= self.used_high);
            const next = self.cells[slot - 1].next;
            assert(next <= self.used_high);
            self.free_head = next;
            return slot;
        }
        if (self.used_high >= self.cells.len) return error.CapacityExceeded;
        self.used_high += 1;
        assert(self.used_high <= self.cells.len);
        return self.used_high;
    }

    fn txid_add(self: *Stats, txid: *const [32]u8) Error!void {
        const bucket = self.bucket_of(txid);
        var cur = self.heads[bucket];
        var steps: u32 = 0;
        while (cur != 0) : (steps += 1) {
            if (steps >= max_probes) return error.ProbeLimit;
            assert(cur <= self.used_high);
            const entry = &self.cells[cur - 1];
            assert(entry.count > 0);
            if (std.mem.eql(u8, &entry.txid, txid)) {
                if (entry.count == std.math.maxInt(u32)) return error.CorruptIndex;
                entry.count += 1;
                return;
            }
            cur = entry.next;
        }
        if (steps >= max_probes) return error.ProbeLimit;

        const slot = try self.alloc_entry();
        self.cells[slot - 1] = .{ .txid = txid.*, .count = 1, .next = self.heads[bucket] };
        self.heads[bucket] = slot;
        self.distinct_txids += 1;
        assert(self.distinct_txids <= self.used_high);
    }

    fn txid_remove(self: *Stats, txid: *const [32]u8) Error!void {
        const bucket = self.bucket_of(txid);
        var prev: u32 = 0;
        var cur = self.heads[bucket];
        var steps: u32 = 0;
        while (cur != 0) : (steps += 1) {
            if (steps >= max_probes) return error.ProbeLimit;
            assert(cur <= self.used_high);
            const entry = &self.cells[cur - 1];
            assert(entry.count > 0);
            if (std.mem.eql(u8, &entry.txid, txid)) {
                entry.count -= 1;
                if (entry.count == 0) {
                    const link = if (prev == 0) &self.heads[bucket] else &self.cells[prev - 1].next;
                    link.* = entry.next;
                    entry.next = self.free_head;
                    self.free_head = cur;
                    assert(self.distinct_txids > 0);
                    self.distinct_txids -= 1;
                }
                return;
            }
            prev = cur;
            cur = entry.next;
        }
        return error.CorruptIndex;
    }
};

fn validate_head_and_index(head: *const ledger.State, index: *const idx.Index) Error!void {
    if (head.modern and head.chain.network != .regtest) return error.InvalidProfile;
    if (head.chain.count == 0 or head.chain.count > difficulty.need_history) {
        return error.MissingChainState;
    }
    if (index.state == .preparing) return error.NodeStopped;
    if (!std.mem.eql(u8, &index.stamp.tip, &head.chain.tip)) return error.IndexOutOfSync;
    if (index.table.len < 4 or index.table.len > std.math.maxInt(u32) or
        !std.math.isPowerOfTwo(index.table.len))
    {
        return error.CorruptIndex;
    }
    if (index.live > index.table.len or index.used > index.scripts.len) return error.CorruptIndex;
    if (index.changed > index.writes.len) return error.CorruptIndex;
    assert(!head.modern or head.chain.network == .regtest);
    assert(index.live <= index.table.len);
}

fn is_utxo_cell(cell: anytype) bool {
    comptime assert(v7_pq.pq_utxo_namespace == 9);
    assert(@sizeOf(@TypeOf(cell.key)) == 37);
    if (cell.tag != .present) return false;
    const ns = cell.key[0];
    return ns == 0 or ns == v7_pq.pq_utxo_namespace;
}

fn validate_utxo_script(
    index: *const idx.Index,
    cell: anytype,
    script_limit: u32,
) Error![]const u8 {
    assert(is_utxo_cell(cell));
    assert(script_limit <= index.scripts.len);
    const val = cell.value;
    if (val.amount < 0 or val.amount > c.max_money) return error.CorruptIndex;
    if (val.start > script_limit or val.size > script_limit - val.start) {
        return error.CorruptIndex;
    }
    if (cell.key[0] == v7_pq.pq_utxo_namespace and val.size != v7_pq.pq_lock_bytes) {
        return error.CorruptIndex;
    }
    return index.scripts[val.start..][0..val.size];
}

fn entry_hash_u256(cell: anytype, script: []const u8) u256 {
    assert(is_utxo_cell(cell));
    const val = cell.value;
    const h = rpc_control.hash_utxo_entry(&cell.key, val.height, val.coinbase, val.amount, script);
    assert(h.len == 32);
    return std.mem.readInt(u256, &h, .little);
}

fn slices_overlap(heads: []const u32, cells: []const Entry) bool {
    const h_start = @intFromPtr(heads.ptr);
    const h_bytes = heads.len * @sizeOf(u32);
    const c_start = @intFromPtr(cells.ptr);
    const c_bytes = cells.len * @sizeOf(Entry);
    assert(h_start <= std.math.maxInt(usize) - h_bytes);
    assert(c_start <= std.math.maxInt(usize) - c_bytes);
    return h_start < c_start + c_bytes and c_start < h_start + h_bytes;
}

test {
    _ = @import("utxo_stats_test.zig");
}
