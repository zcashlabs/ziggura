//! Bounded, deterministic, dependency-aware mempool for coordinator-verified v1..v7 transactions.
//!
//! All memory is allocated once at startup via `Memory(limits)`. The pool tracks effecting
//! transaction IDs (`txid`), authorizing commitments (`auth`, forming ZIP 239 `WtxId`),
//! serialized transaction bodies, legacy (namespace 0) and ZIP 273 PQ (namespace 9) transparent
//! input conflicts, per-pool shielded nullifier conflicts (`sapling`, `orchard`, `ironwood`),
//! unconfirmed transparent parent-child dependencies (legacy and PQ), and ZIP 203 expiry heights.
//!
//! No consensus authorization, script/proof verification, fee policy, or networking lives
//! here: the caller validates transactions and fee policy prior to admission.
//!
//! Provenance and licensing of protocol constants and formats:
//! - Transaction encodings, ZIP 203 expiry threshold (`500_000_000`), ZIP 225/244/229/248
//!   digests and nullifier offsets, ZIP 273 shared legacy+PQ transparent outpoint numbering and
//!   namespace-9 isolation, and ZIP 239 `WtxId` pairing: Zcash Protocol Specification
//!   (Electric Coin Company, CC-BY-SA-4.0 / Zcash ZIPs MIT).
//! - Key namespacing (`index.Key`, `index.Pool`) and `transaction.Tx` / `digest.Ids` /
//!   `v7_bridge.V7Tx` / `v7_block_tx.BlockTx` integration: local repository modules
//!   `src/state/index/root.zig`, `src/chain/transaction.zig`, `src/chain/digest.zig`,
//!   `src/state/v7/bridge.zig`,
//!   `src/consensus/block_transaction.zig`, and `src/mempool/pool_v7.zig`.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const digest = @import("../chain/root.zig").digest;
const idx = @import("../state/root.zig").index;
const block = @import("../consensus/root.zig").block;
const block_tx = @import("../consensus/root.zig").block_transaction;
const bridge = @import("../state/root.zig").v7_bridge;
const v7_ops = @import("pool_v7.zig");

pub const Hash = c.Hash;
pub const Ids = digest.Ids;
pub const Key = idx.Key;
pub const PoolKind = idx.Pool;
pub const pq_utxo_namespace: u8 = v7_ops.pq_utxo_namespace;
pub const pq_outpoint = v7_ops.pq_outpoint;
pub const count_v7_conflicts = v7_ops.count_v7_conflicts;

/// ZIP 203 upper bound: non-zero expiry heights must be strictly below 500,000,000.
pub const expiry_threshold: u32 = 500_000_000;

const none: u32 = std.math.maxInt(u32);
const hash_seed: u64 = 0x5458_504f_4f4c_5631;

comptime {
    assert(expiry_threshold == 500_000_000);
    assert(@sizeOf(Key) == 37);
    assert(@sizeOf(Hash) == 32);
    assert(c.max_block <= std.math.maxInt(u32) / 2);
}

pub const Error = tx.Error || error{
    Coinbase,
    UnsupportedJoinSplit,
    EmptyTx,
    TxTooLarge,
    InvalidExpiry,
    Expired,
    NullPrevout,
    SelfSpend,
    InvalidParentOutput,
    AlreadyPresent,
    DifferentAuth,
    InputConflict,
    NullifierConflict,
    DuplicateConflict,
    NotFound,
    TxCapacity,
    ByteCapacity,
    ConflictCapacity,
    EdgeCapacity,
    SequenceExhausted,
    BufferTooSmall,
};

pub const Limits = struct {
    max_txs: u32 = 4_096,
    max_bytes: u32 = 16 * 1024 * 1024,
    max_tx_bytes: u32 = c.max_block,
    max_conflicts: u32 = 16_384,
    max_edges: u32 = 8_192,
    txid_buckets: u32 = 8_192,
    conflict_buckets: u32 = 32_768,
};

/// Caller-supplied admission metadata stored alongside each accepted transaction.
pub const Meta = struct {
    fee: u64 = 0,
    added_height: u32 = 0,
    added_time: u32 = 0,
};

/// Immutable view of a pooled transaction. `raw` remains valid until the next mutation.
pub const EntryView = struct {
    ids: Ids,
    raw: []const u8,
    version: u32,
    expiry: u32,
    output_count: u32,
    fee: u64,
    added_height: u32,
    added_time: u32 = 0,
    sequence: u64,
    parent_count: u32,
    child_count: u32,
};

pub const Stats = struct {
    tx_count: u32,
    max_txs: u32,
    live_bytes: u32,
    max_bytes: u32,
    conflict_count: u32,
    max_conflicts: u32,
    edge_count: u32,
    max_edges: u32,
};

pub const RemoveReport = struct {
    removed: u32 = 0,
    descendants_removed: u32 = 0,
    bytes_freed: u32 = 0,
};

pub const ConfirmReport = struct {
    confirmed: u32 = 0,
    conflicted: u32 = 0,
    expired: u32 = 0,
    descendants_removed: u32 = 0,
};

const Slot = struct {
    active: bool = false,
    ids: Ids = .{ .txid = c.zero, .auth = c.zero },
    version: u32 = 0,
    expiry: u32 = 0,
    legacy_output_count: u32 = 0,
    pq_output_count: u32 = 0,
    output_count: u32 = 0,
    fee: u64 = 0,
    added_height: u32 = 0,
    added_time: u32 = 0,
    sequence: u64 = 0,
    body_offset: u32 = 0,
    body_len: u32 = 0,
    conflict_head: u32 = none,
    conflict_count: u32 = 0,
    parent_head: u32 = none,
    parent_count: u32 = 0,
    child_head: u32 = none,
    child_count: u32 = 0,
};

const ConflictNode = struct {
    key: Key = @splat(0),
    owner: u32 = none,
    next: u32 = none,
};

const Edge = struct {
    parent: u32 = none,
    child: u32 = none,
    parent_prev: u32 = none,
    parent_next: u32 = none,
    child_prev: u32 = none,
    child_next: u32 = none,
};

const QueueRemoval = struct {
    total: u32,
    bytes: u32,
};

/// Startup-allocated backing storage for a `Pool`.
pub fn Memory(comptime limits: Limits) type {
    comptime {
        assert(limits.max_txs >= 1);
        assert(limits.max_txs < none);
        assert(limits.max_bytes >= 60);
        assert(limits.max_tx_bytes >= 60);
        assert(limits.max_tx_bytes <= limits.max_bytes);
        assert(limits.max_tx_bytes <= c.max_block);
        assert(limits.max_conflicts >= 1);
        assert(limits.max_conflicts < none);
        assert(limits.max_edges >= 1);
        assert(limits.max_edges < none);
        assert(std.math.isPowerOfTwo(limits.txid_buckets));
        assert(limits.txid_buckets >= 2 * limits.max_txs);
        assert(std.math.isPowerOfTwo(limits.conflict_buckets));
        assert(limits.conflict_buckets >= 2 * limits.max_conflicts);
    }
    return struct {
        slots: [limits.max_txs]Slot,
        slot_free: [limits.max_txs]u32,
        txid_table: [limits.txid_buckets]u32,
        conflict_nodes: [limits.max_conflicts]ConflictNode,
        conflict_free: [limits.max_conflicts]u32,
        conflict_table: [limits.conflict_buckets]u32,
        edges: [limits.max_edges]Edge,
        edge_free: [limits.max_edges]u32,
        body_bytes: [limits.max_bytes]u8,
        bfs_queue: [limits.max_txs]u32,
        visited: [limits.max_txs]bool,

        pub fn init(self: *@This()) Pool {
            var pool = Pool{
                .max_tx_bytes = limits.max_tx_bytes,
                .slots = &self.slots,
                .slot_free = &self.slot_free,
                .slot_free_len = 0,
                .txid_table = &self.txid_table,
                .conflict_nodes = &self.conflict_nodes,
                .conflict_free = &self.conflict_free,
                .conflict_free_len = 0,
                .conflict_table = &self.conflict_table,
                .edges = &self.edges,
                .edge_free = &self.edge_free,
                .edge_free_len = 0,
                .body_bytes = &self.body_bytes,
                .bfs_queue = &self.bfs_queue,
                .visited = &self.visited,
            };
            pool.clear();
            assert(pool.count == 0);
            assert(pool.slot_free_len == limits.max_txs);
            return pool;
        }
    };
}

/// Returns true iff a transaction with `expiry` cannot be mined at `next_height`.
pub fn is_expired(expiry: u32, next_height: u32) bool {
    assert(expiry < expiry_threshold);
    assert(expiry == 0 or expiry <= expiry_threshold - 1);
    return expiry != 0 and next_height > expiry;
}

pub const Pool = struct {
    max_tx_bytes: u32,
    slots: []Slot,
    slot_free: []u32,
    slot_free_len: u32,
    txid_table: []u32,
    conflict_nodes: []ConflictNode,
    conflict_free: []u32,
    conflict_free_len: u32,
    conflict_table: []u32,
    edges: []Edge,
    edge_free: []u32,
    edge_free_len: u32,
    body_bytes: []u8,
    bfs_queue: []u32,
    visited: []bool,

    count: u32 = 0,
    live_bytes: u32 = 0,
    body_tail: u32 = 0,
    conflict_count: u32 = 0,
    edge_count: u32 = 0,
    next_sequence: u64 = 1,

    /// Resets the pool to empty without reallocating backing memory.
    pub fn clear(self: *Pool) void {
        @memset(self.slots, .{});
        @memset(self.txid_table, none);
        @memset(self.conflict_nodes, .{});
        @memset(self.conflict_table, none);
        @memset(self.edges, .{});
        @memset(self.visited, false);
        init_free_stack(self.slot_free);
        init_free_stack(self.conflict_free);
        init_free_stack(self.edge_free);
        self.slot_free_len = @intCast(self.slots.len);
        self.conflict_free_len = @intCast(self.conflict_nodes.len);
        self.edge_free_len = @intCast(self.edges.len);
        self.count = 0;
        self.live_bytes = 0;
        self.body_tail = 0;
        self.conflict_count = 0;
        self.edge_count = 0;
        self.next_sequence = 1;
        assert(self.slot_free_len == self.slots.len);
        assert(self.conflict_free_len == self.conflict_nodes.len);
    }

    pub fn stats(self: *const Pool) Stats {
        assert(self.count <= self.slots.len);
        assert(self.live_bytes <= self.body_bytes.len);
        return .{
            .tx_count = self.count,
            .max_txs = @intCast(self.slots.len),
            .live_bytes = self.live_bytes,
            .max_bytes = @intCast(self.body_bytes.len),
            .conflict_count = self.conflict_count,
            .max_conflicts = @intCast(self.conflict_nodes.len),
            .edge_count = self.edge_count,
            .max_edges = @intCast(self.edges.len),
        };
    }

    pub fn contains_txid(self: *const Pool, txid: Hash) bool {
        const found = self.txid_lookup(&txid);
        assert(found == null or self.slots[found.?].active);
        assert(self.count <= self.slots.len);
        return found != null;
    }

    pub fn contains_wtxid(self: *const Pool, ids: Ids) bool {
        const slot_idx = self.txid_lookup(&ids.txid) orelse return false;
        const slot = &self.slots[slot_idx];
        assert(slot.active);
        assert(std.mem.eql(u8, &slot.ids.txid, &ids.txid));
        return std.mem.eql(u8, &slot.ids.auth, &ids.auth);
    }

    pub fn get(self: *const Pool, txid: Hash) ?EntryView {
        const slot_idx = self.txid_lookup(&txid) orelse return null;
        return self.view_slot(slot_idx);
    }

    pub fn get_by_wtxid(self: *const Pool, ids: Ids) ?EntryView {
        const slot_idx = self.txid_lookup(&ids.txid) orelse return null;
        const slot = &self.slots[slot_idx];
        assert(slot.active);
        if (!std.mem.eql(u8, &slot.ids.auth, &ids.auth)) return null;
        return self.view_slot(slot_idx);
    }

    pub fn conflict_owner(self: *const Pool, key: Key) ?Hash {
        const node_idx = self.conflict_lookup(&key) orelse return null;
        const owner = self.conflict_nodes[node_idx].owner;
        assert(owner < self.slots.len);
        assert(self.slots[owner].active);
        return self.slots[owner].ids.txid;
    }

    /// Returns true if `prev` is an unspent legacy output created by a pooled transaction.
    pub fn has_unspent_output(self: *const Pool, prev: tx.OutPoint) bool {
        const slot_idx = self.txid_lookup(&prev.hash) orelse return false;
        const slot = &self.slots[slot_idx];
        assert(slot.active);
        if (prev.index >= slot.legacy_output_count) return false;
        const key = idx.outpoint(prev.hash, prev.index);
        assert(key[0] == 0);
        return self.conflict_lookup(&key) == null;
    }

    /// Returns true if `prev` is an unspent ZIP 273 PQ output created by a pooled v7 tx.
    pub fn has_unspent_pq_output(self: *const Pool, prev: tx.OutPoint) bool {
        const slot_idx = self.txid_lookup(&prev.hash) orelse return false;
        const slot = &self.slots[slot_idx];
        assert(slot.active);
        if (prev.index < slot.legacy_output_count or prev.index >= slot.output_count) {
            return false;
        }
        const key = v7_ops.pq_outpoint(prev.hash, prev.index);
        assert(key[0] == pq_utxo_namespace);
        return self.conflict_lookup(&key) == null;
    }

    /// Copies direct unconfirmed parent txids of `txid` into `out` in sequence order.
    pub fn parents(self: *const Pool, txid: Hash, out: []Hash) Error![]Hash {
        const slot_idx = self.txid_lookup(&txid) orelse return error.NotFound;
        const slot = &self.slots[slot_idx];
        if (out.len < slot.parent_count) return error.BufferTooSmall;
        var written: u32 = 0;
        var edge_idx = slot.parent_head;
        while (edge_idx != none) : (edge_idx = self.edges[edge_idx].parent_next) {
            assert(written < slot.parent_count);
            const parent = self.edges[edge_idx].parent;
            assert(self.slots[parent].active);
            out[written] = self.slots[parent].ids.txid;
            written += 1;
        }
        assert(written == slot.parent_count);
        std.sort.heap(Hash, out[0..written], self, less_txid_by_sequence);
        return out[0..written];
    }

    /// Copies direct unconfirmed child txids of `txid` into `out` in sequence order.
    pub fn children(self: *const Pool, txid: Hash, out: []Hash) Error![]Hash {
        const slot_idx = self.txid_lookup(&txid) orelse return error.NotFound;
        const slot = &self.slots[slot_idx];
        if (out.len < slot.child_count) return error.BufferTooSmall;
        var written: u32 = 0;
        var edge_idx = slot.child_head;
        while (edge_idx != none) : (edge_idx = self.edges[edge_idx].child_next) {
            assert(written < slot.child_count);
            const child = self.edges[edge_idx].child;
            assert(self.slots[child].active);
            out[written] = self.slots[child].ids.txid;
            written += 1;
        }
        assert(written == slot.child_count);
        std.sort.heap(Hash, out[0..written], self, less_txid_by_sequence);
        return out[0..written];
    }

    /// Copies all live txids into `out` in deterministic topological (parent-before-child) order.
    pub fn ordered_txids(self: *const Pool, out: []Hash) Error![]Hash {
        if (out.len < self.count) return error.BufferTooSmall;
        var written: u32 = 0;
        for (self.slots) |slot| {
            if (slot.active) {
                assert(written < self.count);
                out[written] = slot.ids.txid;
                written += 1;
            }
        }
        assert(written == self.count);
        std.sort.heap(Hash, out[0..written], self, less_txid_by_sequence);
        return out[0..written];
    }

    /// Decodes `bytes` (v1..v6 or NU8 v7) and inserts the transaction via `insert` / `insert_v7`.
    pub fn insert_bytes(
        self: *Pool,
        bytes: []const u8,
        meta: Meta,
        next_height: u32,
    ) Error!Ids {
        if (bytes.len == 0) return error.EmptyTx;
        if (bytes.len > self.max_tx_bytes) return error.TxTooLarge;
        if (v7_ops.is_v7_bytes(bytes)) {
            const decoded = v7_ops.decode_v7_tx(bytes) catch |err| return map_v7_error(err);
            assert(decoded.view.raw.len == bytes.len);
            return self.insert_v7(&decoded, meta, next_height);
        }
        const decoded = try tx.Tx.decode(bytes);
        assert(decoded.raw.len == bytes.len);
        assert(decoded.raw.len <= self.max_tx_bytes);
        return self.insert(&decoded, meta, next_height);
    }

    /// Admits a coordinator-verified v1..v6 transaction into the pool atomically.
    /// Rejects conflicts, duplicates, invalid expiry, and capacity overflow without mutation.
    pub fn insert(
        self: *Pool,
        t: *const tx.Tx,
        meta: Meta,
        next_height: u32,
    ) Error!Ids {
        const ids = try self.precheck_insert(t, next_height);
        const slot_idx = self.alloc_slot();
        self.slots[slot_idx] = .{
            .active = false,
            .ids = ids,
            .version = t.version,
            .expiry = t.expiry,
            .legacy_output_count = t.output_count,
            .pq_output_count = 0,
            .output_count = t.output_count,
            .fee = meta.fee,
            .added_height = meta.added_height,
            .added_time = meta.added_time,
            .sequence = self.next_sequence,
        };
        errdefer self.rollback_slot(slot_idx);

        try self.attach_inputs_and_parents(slot_idx, t, &ids.txid);
        try self.attach_shielded_nullifiers(slot_idx, t);
        self.commit_slot(slot_idx, t.raw);

        assert(self.live_bytes <= self.body_tail);
        assert(self.count + self.slot_free_len == self.slots.len);
        return ids;
    }

    /// Admits a coordinator-verified NU8 v7 transaction into the pool atomically.
    /// Rejects conflicts, duplicates, invalid expiry, and capacity overflow without mutation.
    pub fn insert_v7(
        self: *Pool,
        t: *const bridge.V7Tx,
        meta: Meta,
        next_height: u32,
    ) Error!Ids {
        const ids = try self.precheck_insert_v7(t, next_height);
        const tr = &t.view.transparent;
        const total_out = v7_ops.total_output_count(t).?;
        const slot_idx = self.alloc_slot();
        self.slots[slot_idx] = .{
            .active = false,
            .ids = ids,
            .version = t.view.version,
            .expiry = t.view.expiry,
            .legacy_output_count = tr.output_count,
            .pq_output_count = tr.pq_output_count,
            .output_count = total_out,
            .fee = meta.fee,
            .added_height = meta.added_height,
            .added_time = meta.added_time,
            .sequence = self.next_sequence,
        };
        errdefer self.rollback_slot(slot_idx);

        try self.attach_v7_inputs(slot_idx, t, &ids.txid);
        try self.attach_shielded_nullifiers(slot_idx, &t.standard);
        self.commit_slot(slot_idx, t.view.raw);

        assert(self.live_bytes <= self.body_tail);
        assert(self.count + self.slot_free_len == self.slots.len);
        return ids;
    }

    fn commit_slot(self: *Pool, slot_idx: u32, raw: []const u8) void {
        assert(!self.slots[slot_idx].active);
        const body_len: u32 = @intCast(raw.len);
        if (body_len > self.body_bytes.len - self.body_tail) self.compact_bodies();
        assert(body_len <= self.body_bytes.len - self.body_tail);
        const offset = self.body_tail;
        @memcpy(self.body_bytes[offset..][0..body_len], raw);
        self.slots[slot_idx].body_offset = offset;
        self.slots[slot_idx].body_len = body_len;
        self.slots[slot_idx].active = true;
        self.body_tail += body_len;
        self.live_bytes += body_len;
        self.txid_insert(slot_idx);
        self.count += 1;
        self.next_sequence += 1;
    }

    /// Removes `txid` and all unconfirmed transitive descendants from the pool.
    pub fn remove(self: *Pool, txid: Hash) Error!RemoveReport {
        const slot_idx = self.txid_lookup(&txid) orelse return error.NotFound;
        assert(self.slots[slot_idx].active);
        @memset(self.visited, false);
        self.visited[slot_idx] = true;
        self.bfs_queue[0] = slot_idx;
        const removed = self.expand_and_remove_queue(1);
        assert(removed.total >= 1);
        return .{
            .removed = removed.total,
            .descendants_removed = removed.total - 1,
            .bytes_freed = removed.bytes,
        };
    }

    /// Deterministically evicts the oldest (lowest-sequence) transaction and its descendants.
    pub fn evict_oldest(self: *Pool) ?RemoveReport {
        if (self.count == 0) return null;
        var oldest_slot: u32 = none;
        var oldest_seq: u64 = std.math.maxInt(u64);
        for (self.slots, 0..) |slot, i| {
            if (slot.active and slot.sequence < oldest_seq) {
                oldest_seq = slot.sequence;
                oldest_slot = @intCast(i);
            }
        }
        assert(oldest_slot != none);
        assert(self.slots[oldest_slot].active);
        @memset(self.visited, false);
        self.visited[oldest_slot] = true;
        self.bfs_queue[0] = oldest_slot;
        const removed = self.expand_and_remove_queue(1);
        assert(removed.total >= 1);
        return .{
            .removed = removed.total,
            .descendants_removed = removed.total - 1,
            .bytes_freed = removed.bytes,
        };
    }

    /// Evicts every transaction expired for `next_height` and all unconfirmed descendants.
    pub fn expire(self: *Pool, next_height: u32) RemoveReport {
        @memset(self.visited, false);
        var q_tail: u32 = 0;
        for (self.slots, 0..) |slot, i| {
            if (slot.active and is_expired(slot.expiry, next_height)) {
                const slot_idx: u32 = @intCast(i);
                self.visited[slot_idx] = true;
                self.bfs_queue[q_tail] = slot_idx;
                q_tail += 1;
            }
        }
        if (q_tail == 0) return .{};
        const removed = self.expand_and_remove_queue(q_tail);
        assert(removed.total >= q_tail);
        return .{
            .removed = removed.total,
            .descendants_removed = removed.total - q_tail,
            .bytes_freed = removed.bytes,
        };
    }

    /// Applies a confirmed block (v1..v6 and/or NU8 v7) at `block_height`: confirms matching
    /// txids (preserving children), evicts conflicting txs + descendants, and expires txs for
    /// `block_height + 1`. Validates every tx before mutating any pool state.
    pub fn confirm_block(
        self: *Pool,
        block_height: u32,
        parsed: *const block.Parsed,
    ) Error!ConfirmReport {
        v7_ops.validate_block_txs(parsed.transactions, parsed.count) catch |err| {
            return map_v7_error(err);
        };

        var report: ConfirmReport = .{};
        var r1 = c.Reader.init(parsed.transactions) catch unreachable;
        for (0..parsed.count) |_| {
            const btx = block_tx.BlockTx.read(&r1) catch unreachable;
            if (!v7_ops.is_block_tx_coinbase(&btx)) {
                const id = btx.ids().txid;
                if (self.txid_lookup(&id)) |slot_idx| {
                    self.remove_slot_now(slot_idx);
                    report.confirmed += 1;
                }
            }
        }
        assert(r1.left() == 0);

        @memset(self.visited, false);
        var q_tail: u32 = 0;
        var r2 = c.Reader.init(parsed.transactions) catch unreachable;
        for (0..parsed.count) |_| {
            const btx = block_tx.BlockTx.read(&r2) catch unreachable;
            self.collect_block_tx_conflicts(&btx, &q_tail);
        }
        assert(r2.left() == 0);
        self.finish_confirm_report(block_height, q_tail, &report);
        return report;
    }

    /// Applies a slice of already-decoded confirmed block transactions at `block_height`.
    pub fn confirm_txs(
        self: *Pool,
        block_height: u32,
        txs: []const tx.Tx,
    ) Error!ConfirmReport {
        var report: ConfirmReport = .{};
        for (txs) |*t| {
            if (!t.is_coinbase()) {
                const id = digest.ids(t).txid;
                if (self.txid_lookup(&id)) |slot_idx| {
                    self.remove_slot_now(slot_idx);
                    report.confirmed += 1;
                }
            }
        }
        @memset(self.visited, false);
        var q_tail: u32 = 0;
        for (txs) |*t| self.collect_tx_conflicts(t, &q_tail);
        self.finish_confirm_report(block_height, q_tail, &report);
        assert(self.count <= self.slots.len);
        assert(self.live_bytes <= self.body_tail);
        return report;
    }

    /// Verifies all internal structural, graph, hash-table, and arena invariants.
    pub fn check_invariants(self: *const Pool) void {
        assert(self.count + self.slot_free_len == self.slots.len);
        assert(self.conflict_count + self.conflict_free_len == self.conflict_nodes.len);
        assert(self.edge_count + self.edge_free_len == self.edges.len);
        assert(self.live_bytes <= self.body_tail);
        assert(self.body_tail <= self.body_bytes.len);

        var active_txs: u32 = 0;
        var bytes_sum: u32 = 0;
        var conflicts_sum: u32 = 0;
        var parents_sum: u32 = 0;
        var children_sum: u32 = 0;
        for (self.slots, 0..) |slot, i| {
            if (!slot.active) continue;
            const slot_idx: u32 = @intCast(i);
            active_txs += 1;
            bytes_sum += slot.body_len;
            conflicts_sum += slot.conflict_count;
            parents_sum += slot.parent_count;
            children_sum += slot.child_count;
            assert(slot.legacy_output_count + slot.pq_output_count == slot.output_count);
            assert(slot.body_offset + slot.body_len <= self.body_tail);
            assert(self.txid_lookup(&slot.ids.txid).? == slot_idx);
            self.check_slot_links(slot_idx);
        }
        assert(active_txs == self.count);
        assert(bytes_sum == self.live_bytes);
        assert(conflicts_sum == self.conflict_count);
        assert(parents_sum == self.edge_count);
        assert(children_sum == self.edge_count);
        assert(count_occupied(self.txid_table) == self.count);
        assert(count_occupied(self.conflict_table) == self.conflict_count);
    }

    fn check_slot_links(self: *const Pool, slot_idx: u32) void {
        const slot = &self.slots[slot_idx];
        var cn: u32 = 0;
        var node_idx = slot.conflict_head;
        while (node_idx != none) : (node_idx = self.conflict_nodes[node_idx].next) {
            const node = &self.conflict_nodes[node_idx];
            assert(node.owner == slot_idx);
            assert(self.conflict_lookup(&node.key).? == node_idx);
            cn += 1;
        }
        assert(cn == slot.conflict_count);

        var pn: u32 = 0;
        var pe = slot.parent_head;
        while (pe != none) : (pe = self.edges[pe].parent_next) {
            const edge = &self.edges[pe];
            assert(edge.child == slot_idx);
            assert(self.slots[edge.parent].active);
            assert(self.slots[edge.parent].sequence < slot.sequence);
            pn += 1;
        }
        assert(pn == slot.parent_count);

        var ch: u32 = 0;
        var ce = slot.child_head;
        while (ce != none) : (ce = self.edges[ce].child_next) {
            const edge = &self.edges[ce];
            assert(edge.parent == slot_idx);
            assert(self.slots[edge.child].active);
            assert(slot.sequence < self.slots[edge.child].sequence);
            ch += 1;
        }
        assert(ch == slot.child_count);
    }

    pub fn precheck_insert(self: *const Pool, t: *const tx.Tx, next_height: u32) Error!Ids {
        if (t.raw.len == 0) return error.EmptyTx;
        if (t.raw.len > self.max_tx_bytes) return error.TxTooLarge;
        if (t.is_coinbase()) return error.Coinbase;
        if (t.joinsplits.len != 0) return error.UnsupportedJoinSplit;
        if (t.expiry >= expiry_threshold) return error.InvalidExpiry;
        if (is_expired(t.expiry, next_height)) return error.Expired;
        if (self.next_sequence == std.math.maxInt(u64)) return error.SequenceExhausted;

        const ids = digest.ids(t);
        try self.check_insert_capacity(ids, @intCast(t.raw.len), count_legacy_conflicts(t));
        assert(self.slot_free_len > 0);
        assert(t.raw.len <= self.body_bytes.len - self.live_bytes);
        return ids;
    }

    pub fn precheck_insert_v7(
        self: *const Pool,
        t: *const bridge.V7Tx,
        next_height: u32,
    ) Error!Ids {
        if (t.view.raw.len == 0) return error.EmptyTx;
        if (t.view.raw.len > self.max_tx_bytes) return error.TxTooLarge;
        if (t.is_coinbase()) return error.Coinbase;
        if (t.view.expiry >= expiry_threshold) return error.InvalidExpiry;
        if (is_expired(t.view.expiry, next_height)) return error.Expired;
        if (self.next_sequence == std.math.maxInt(u64)) return error.SequenceExhausted;
        if (v7_ops.total_output_count(t) == null) return error.InvalidParentOutput;

        const ids = t.tx_ids;
        try self.check_insert_capacity(ids, @intCast(t.view.raw.len), count_v7_conflicts(t));
        assert(self.slot_free_len > 0);
        assert(t.view.raw.len <= self.body_bytes.len - self.live_bytes);
        return ids;
    }

    fn check_insert_capacity(
        self: *const Pool,
        ids: Ids,
        raw_len: u32,
        needed_conflicts: u32,
    ) Error!void {
        if (self.txid_lookup(&ids.txid)) |existing| {
            if (std.mem.eql(u8, &self.slots[existing].ids.auth, &ids.auth)) {
                return error.AlreadyPresent;
            }
            return error.DifferentAuth;
        }
        if (self.count == self.slots.len) return error.TxCapacity;
        if (raw_len > self.body_bytes.len - self.live_bytes) return error.ByteCapacity;
        if (needed_conflicts > self.conflict_free_len) return error.ConflictCapacity;
        assert(self.count < self.slots.len);
        assert(needed_conflicts <= self.conflict_nodes.len - self.conflict_count);
    }

    fn attach_inputs_and_parents(
        self: *Pool,
        slot_idx: u32,
        t: *const tx.Tx,
        txid: *const Hash,
    ) Error!void {
        assert(!self.slots[slot_idx].active);
        var reader = try c.Reader.init(t.inputs);
        for (0..t.input_count) |_| {
            const input = try tx.Input.read(&reader);
            if (input.prev.is_null()) return error.NullPrevout;
            if (std.mem.eql(u8, &input.prev.hash, txid)) return error.SelfSpend;
            const key = idx.outpoint(input.prev.hash, input.prev.index);
            try self.attach_conflict_key(slot_idx, key, error.InputConflict);
            if (self.txid_lookup(&input.prev.hash)) |parent_slot| {
                assert(parent_slot != slot_idx);
                if (input.prev.index >= self.slots[parent_slot].legacy_output_count) {
                    return error.InvalidParentOutput;
                }
                try self.attach_parent_edge(parent_slot, slot_idx);
            }
        }
        assert(reader.left() == 0);
    }

    fn attach_v7_inputs(
        self: *Pool,
        slot_idx: u32,
        t: *const bridge.V7Tx,
        txid: *const Hash,
    ) Error!void {
        assert(!self.slots[slot_idx].active);
        const tr = &t.view.transparent;
        for (0..tr.input_count) |i| {
            const prev = tr.legacy_input(@intCast(i)).prev;
            if (prev.is_null()) return error.NullPrevout;
            if (std.mem.eql(u8, &prev.hash, txid)) return error.SelfSpend;
            const key = idx.outpoint(prev.hash, prev.index);
            try self.attach_conflict_key(slot_idx, key, error.InputConflict);
            if (self.txid_lookup(&prev.hash)) |parent_slot| {
                assert(parent_slot != slot_idx);
                if (prev.index >= self.slots[parent_slot].legacy_output_count) {
                    return error.InvalidParentOutput;
                }
                try self.attach_parent_edge(parent_slot, slot_idx);
            }
        }
        for (0..tr.pq_input_count) |i| {
            const prev = tr.pq_input(@intCast(i)).prev;
            if (prev.is_null()) return error.NullPrevout;
            if (std.mem.eql(u8, &prev.hash, txid)) return error.SelfSpend;
            const legacy_key = idx.outpoint(prev.hash, prev.index);
            if (self.conflict_lookup(&legacy_key)) |existing| {
                if (self.conflict_nodes[existing].owner == slot_idx) {
                    return error.DuplicateConflict;
                }
            }
            const pq_key = v7_ops.pq_outpoint(prev.hash, prev.index);
            try self.attach_conflict_key(slot_idx, pq_key, error.InputConflict);
            if (self.txid_lookup(&prev.hash)) |parent_slot| {
                const parent = &self.slots[parent_slot];
                if (prev.index < parent.legacy_output_count or prev.index >= parent.output_count) {
                    return error.InvalidParentOutput;
                }
                try self.attach_parent_edge(parent_slot, slot_idx);
            }
        }
        assert(self.slots[slot_idx].conflict_count == tr.input_count + tr.pq_input_count);
    }

    fn attach_shielded_nullifiers(self: *Pool, slot_idx: u32, t: *const tx.Tx) Error!void {
        assert(!self.slots[slot_idx].active);
        const s = &t.sapling;
        const modern = t.version >= 5;
        const stride: u32 = if (modern) 96 else 384;
        assert(s.spends.len == stride * s.spend_count);
        for (0..s.spend_count) |i| {
            const spend = s.spends[i * stride ..];
            const nf = if (modern) spend[32..64].* else spend[64..96].*;
            try self.attach_conflict_key(
                slot_idx,
                idx.nullifier(.sapling, nf),
                error.NullifierConflict,
            );
        }
        try self.attach_action_nullifiers(slot_idx, .orchard, &t.orchard);
        try self.attach_action_nullifiers(slot_idx, .ironwood, &t.ironwood);
    }

    fn attach_action_nullifiers(
        self: *Pool,
        slot_idx: u32,
        pool_kind: PoolKind,
        bundle: *const tx.Actions,
    ) Error!void {
        assert(pool_kind != .sapling);
        assert(bundle.items.len == bundle.count * 820);
        for (0..bundle.count) |i| {
            const action = bundle.items[i * 820 ..];
            const key = idx.nullifier(pool_kind, action[32..64].*);
            try self.attach_conflict_key(slot_idx, key, error.NullifierConflict);
        }
    }

    fn attach_conflict_key(
        self: *Pool,
        slot_idx: u32,
        key: Key,
        conflict_err: Error,
    ) Error!void {
        assert(!self.slots[slot_idx].active);
        if (self.conflict_lookup(&key)) |existing_node| {
            if (self.conflict_nodes[existing_node].owner == slot_idx) {
                return error.DuplicateConflict;
            }
            return conflict_err;
        }
        const node_idx = self.alloc_conflict_node();
        self.conflict_nodes[node_idx] = .{
            .key = key,
            .owner = slot_idx,
            .next = self.slots[slot_idx].conflict_head,
        };
        self.slots[slot_idx].conflict_head = node_idx;
        self.slots[slot_idx].conflict_count += 1;
        self.conflict_insert(node_idx);
        self.conflict_count += 1;
        assert(self.conflict_lookup(&key).? == node_idx);
    }

    fn attach_parent_edge(self: *Pool, parent_slot: u32, child_slot: u32) Error!void {
        assert(parent_slot != child_slot);
        assert(self.slots[parent_slot].sequence < self.slots[child_slot].sequence);
        // Deduplicate multiple outputs spent from the same unconfirmed parent.
        var cur = self.slots[child_slot].parent_head;
        while (cur != none) : (cur = self.edges[cur].parent_next) {
            if (self.edges[cur].parent == parent_slot) return;
        }
        if (self.edge_free_len == 0) return error.EdgeCapacity;
        const edge_idx = self.alloc_edge();
        const old_parent_head = self.slots[child_slot].parent_head;
        const old_child_head = self.slots[parent_slot].child_head;
        self.edges[edge_idx] = .{
            .parent = parent_slot,
            .child = child_slot,
            .parent_prev = none,
            .parent_next = old_parent_head,
            .child_prev = none,
            .child_next = old_child_head,
        };
        if (old_parent_head != none) self.edges[old_parent_head].parent_prev = edge_idx;
        if (old_child_head != none) self.edges[old_child_head].child_prev = edge_idx;
        self.slots[child_slot].parent_head = edge_idx;
        self.slots[child_slot].parent_count += 1;
        self.slots[parent_slot].child_head = edge_idx;
        self.slots[parent_slot].child_count += 1;
        self.edge_count += 1;
    }

    fn rollback_slot(self: *Pool, slot_idx: u32) void {
        const slot = &self.slots[slot_idx];
        assert(!slot.active);
        assert(slot.child_head == none and slot.child_count == 0);
        self.unlink_slot_conflicts(slot_idx);
        self.unlink_slot_edges(slot_idx);
        slot.* = .{};
        self.free_slot(slot_idx);
    }

    fn remove_slot_now(self: *Pool, slot_idx: u32) void {
        const slot = &self.slots[slot_idx];
        assert(slot.active);
        assert(self.count > 0);
        self.txid_delete(&slot.ids.txid);
        self.unlink_slot_conflicts(slot_idx);
        self.unlink_slot_edges(slot_idx);
        assert(self.live_bytes >= slot.body_len);
        self.live_bytes -= slot.body_len;
        self.count -= 1;
        slot.* = .{};
        self.free_slot(slot_idx);
        if (self.count == 0) {
            assert(self.live_bytes == 0);
            self.body_tail = 0;
        }
    }

    fn unlink_slot_conflicts(self: *Pool, slot_idx: u32) void {
        const slot = &self.slots[slot_idx];
        var removed: u32 = 0;
        var node_idx = slot.conflict_head;
        while (node_idx != none) {
            const next = self.conflict_nodes[node_idx].next;
            self.conflict_delete(&self.conflict_nodes[node_idx].key);
            self.conflict_nodes[node_idx] = .{};
            self.free_conflict_node(node_idx);
            self.conflict_count -= 1;
            removed += 1;
            node_idx = next;
        }
        assert(removed == slot.conflict_count);
        slot.conflict_head = none;
        slot.conflict_count = 0;
    }

    fn unlink_slot_edges(self: *Pool, slot_idx: u32) void {
        const slot = &self.slots[slot_idx];
        while (slot.parent_head != none) self.detach_edge(slot.parent_head);
        while (slot.child_head != none) self.detach_edge(slot.child_head);
        assert(slot.parent_count == 0);
        assert(slot.child_count == 0);
    }

    fn detach_edge(self: *Pool, edge_idx: u32) void {
        const edge = self.edges[edge_idx];
        assert(edge.parent != none and edge.child != none);
        const child = &self.slots[edge.child];
        const parent = &self.slots[edge.parent];
        if (edge.parent_prev != none) {
            self.edges[edge.parent_prev].parent_next = edge.parent_next;
        } else {
            child.parent_head = edge.parent_next;
        }
        if (edge.parent_next != none) {
            self.edges[edge.parent_next].parent_prev = edge.parent_prev;
        }
        if (edge.child_prev != none) {
            self.edges[edge.child_prev].child_next = edge.child_next;
        } else {
            parent.child_head = edge.child_next;
        }
        if (edge.child_next != none) {
            self.edges[edge.child_next].child_prev = edge.child_prev;
        }
        assert(child.parent_count > 0 and parent.child_count > 0);
        child.parent_count -= 1;
        parent.child_count -= 1;
        self.edge_count -= 1;
        self.edges[edge_idx] = .{};
        self.free_edge(edge_idx);
    }

    fn expand_and_remove_queue(self: *Pool, initial_count: u32) QueueRemoval {
        assert(initial_count > 0);
        assert(initial_count <= self.count);
        var head: u32 = 0;
        var tail: u32 = initial_count;
        while (head < tail) : (head += 1) {
            const slot_idx = self.bfs_queue[head];
            assert(self.slots[slot_idx].active);
            var edge_idx = self.slots[slot_idx].child_head;
            while (edge_idx != none) : (edge_idx = self.edges[edge_idx].child_next) {
                const child = self.edges[edge_idx].child;
                assert(self.slots[child].active);
                if (!self.visited[child]) {
                    self.visited[child] = true;
                    assert(tail < self.bfs_queue.len);
                    self.bfs_queue[tail] = child;
                    tail += 1;
                }
            }
        }
        var freed_bytes: u32 = 0;
        for (self.bfs_queue[0..tail]) |slot_idx| {
            freed_bytes += self.slots[slot_idx].body_len;
            self.remove_slot_now(slot_idx);
        }
        return .{ .total = tail, .bytes = freed_bytes };
    }

    fn collect_block_tx_conflicts(self: *Pool, btx: *const block_tx.BlockTx, q_tail: *u32) void {
        assert(q_tail.* <= self.count);
        switch (btx.*) {
            .legacy => |*l| self.collect_tx_conflicts(l, q_tail),
            .v7 => |*v| {
                if (!v.view.is_coinbase()) {
                    const tr = &v.view.transparent;
                    for (0..tr.input_count) |i| {
                        const prev = tr.legacy_input(@intCast(i)).prev;
                        self.enqueue_conflict_key(idx.outpoint(prev.hash, prev.index), q_tail);
                    }
                    for (0..tr.pq_input_count) |i| {
                        const prev = tr.pq_input(@intCast(i)).prev;
                        self.enqueue_conflict_key(
                            v7_ops.pq_outpoint(prev.hash, prev.index),
                            q_tail,
                        );
                    }
                }
                self.collect_shielded_conflicts(&v.standard, q_tail);
            },
        }
        assert(q_tail.* <= self.count);
    }

    fn collect_tx_conflicts(self: *Pool, t: *const tx.Tx, q_tail: *u32) void {
        assert(q_tail.* <= self.count);
        if (!t.is_coinbase()) {
            var reader = c.Reader.init(t.inputs) catch unreachable;
            for (0..t.input_count) |_| {
                const input = tx.Input.read(&reader) catch unreachable;
                self.enqueue_conflict_key(idx.outpoint(input.prev.hash, input.prev.index), q_tail);
            }
            assert(reader.left() == 0);
        }
        self.collect_shielded_conflicts(t, q_tail);
    }

    fn collect_shielded_conflicts(self: *Pool, t: *const tx.Tx, q_tail: *u32) void {
        assert(q_tail.* <= self.count);
        const s = &t.sapling;
        const modern = t.version >= 5;
        const stride: u32 = if (modern) 96 else 384;
        assert(s.spends.len == stride * s.spend_count);
        for (0..s.spend_count) |i| {
            const spend = s.spends[i * stride ..];
            const nf = if (modern) spend[32..64].* else spend[64..96].*;
            self.enqueue_conflict_key(idx.nullifier(.sapling, nf), q_tail);
        }
        for (0..t.orchard.count) |i| {
            const nf = t.orchard.items[i * 820 + 32 ..][0..32].*;
            self.enqueue_conflict_key(idx.nullifier(.orchard, nf), q_tail);
        }
        for (0..t.ironwood.count) |i| {
            const nf = t.ironwood.items[i * 820 + 32 ..][0..32].*;
            self.enqueue_conflict_key(idx.nullifier(.ironwood, nf), q_tail);
        }
    }

    fn enqueue_conflict_key(self: *Pool, key: Key, q_tail: *u32) void {
        const node_idx = self.conflict_lookup(&key) orelse return;
        const owner = self.conflict_nodes[node_idx].owner;
        assert(self.slots[owner].active);
        if (!self.visited[owner]) {
            self.visited[owner] = true;
            assert(q_tail.* < self.bfs_queue.len);
            self.bfs_queue[q_tail.*] = owner;
            q_tail.* += 1;
        }
    }

    fn finish_confirm_report(
        self: *Pool,
        block_height: u32,
        direct_conflicts: u32,
        report: *ConfirmReport,
    ) void {
        assert(direct_conflicts <= self.count);
        if (direct_conflicts > 0) {
            const removed = self.expand_and_remove_queue(direct_conflicts);
            report.conflicted = direct_conflicts;
            report.descendants_removed += removed.total - direct_conflicts;
        }
        const next_height = std.math.add(u32, block_height, 1) catch std.math.maxInt(u32);
        const exp = self.expire(next_height);
        assert(exp.removed >= exp.descendants_removed);
        report.expired = exp.removed - exp.descendants_removed;
        report.descendants_removed += exp.descendants_removed;
    }

    fn compact_bodies(self: *Pool) void {
        assert(self.live_bytes <= self.body_tail);
        assert(self.body_tail <= self.body_bytes.len);
        var n: u32 = 0;
        for (self.slots, 0..) |slot, i| {
            if (slot.active) {
                self.bfs_queue[n] = @intCast(i);
                n += 1;
            }
        }
        assert(n == self.count);
        std.sort.heap(u32, self.bfs_queue[0..n], self, less_slot_by_body_offset);
        var cursor: u32 = 0;
        for (self.bfs_queue[0..n]) |slot_idx| {
            const slot = &self.slots[slot_idx];
            assert(cursor <= slot.body_offset);
            assert(slot.body_offset + slot.body_len <= self.body_tail);
            if (cursor != slot.body_offset) {
                std.mem.copyForwards(
                    u8,
                    self.body_bytes[cursor..][0..slot.body_len],
                    self.body_bytes[slot.body_offset..][0..slot.body_len],
                );
                slot.body_offset = cursor;
            }
            cursor += slot.body_len;
        }
        self.body_tail = cursor;
        assert(self.body_tail == self.live_bytes);
    }

    fn view_slot(self: *const Pool, slot_idx: u32) EntryView {
        const slot = &self.slots[slot_idx];
        assert(slot.active);
        assert(slot.body_offset + slot.body_len <= self.body_tail);
        return .{
            .ids = slot.ids,
            .raw = self.body_bytes[slot.body_offset..][0..slot.body_len],
            .version = slot.version,
            .expiry = slot.expiry,
            .output_count = slot.output_count,
            .fee = slot.fee,
            .added_height = slot.added_height,
            .added_time = slot.added_time,
            .sequence = slot.sequence,
            .parent_count = slot.parent_count,
            .child_count = slot.child_count,
        };
    }

    fn txid_lookup(self: *const Pool, txid: *const Hash) ?u32 {
        const mask: u32 = @intCast(self.txid_table.len - 1);
        assert(std.math.isPowerOfTwo(self.txid_table.len));
        var bucket = hash_bytes(txid) & mask;
        var steps: u32 = 0;
        while (steps < self.txid_table.len) : (steps += 1) {
            const slot_idx = self.txid_table[bucket];
            if (slot_idx == none) return null;
            assert(self.slots[slot_idx].active);
            if (std.mem.eql(u8, &self.slots[slot_idx].ids.txid, txid)) return slot_idx;
            bucket = (bucket + 1) & mask;
        }
        unreachable;
    }

    fn txid_insert(self: *Pool, slot_idx: u32) void {
        const mask: u32 = @intCast(self.txid_table.len - 1);
        assert(self.slots[slot_idx].active);
        var bucket = hash_bytes(&self.slots[slot_idx].ids.txid) & mask;
        var steps: u32 = 0;
        while (steps < self.txid_table.len) : (steps += 1) {
            if (self.txid_table[bucket] == none) {
                self.txid_table[bucket] = slot_idx;
                assert(self.txid_lookup(&self.slots[slot_idx].ids.txid).? == slot_idx);
                return;
            }
            bucket = (bucket + 1) & mask;
        }
        unreachable;
    }

    fn txid_delete(self: *Pool, txid: *const Hash) void {
        const mask: u32 = @intCast(self.txid_table.len - 1);
        assert(std.math.isPowerOfTwo(self.txid_table.len));
        var hole = hash_bytes(txid) & mask;
        var steps: u32 = 0;
        while (steps < self.txid_table.len) : (steps += 1) {
            const slot_idx = self.txid_table[hole];
            assert(slot_idx != none);
            if (std.mem.eql(u8, &self.slots[slot_idx].ids.txid, txid)) break;
            hole = (hole + 1) & mask;
        }
        assert(steps < self.txid_table.len);
        var cur = (hole + 1) & mask;
        var shift_steps: u32 = 0;
        while (shift_steps < self.txid_table.len) : (shift_steps += 1) {
            const entry = self.txid_table[cur];
            if (entry == none) break;
            const home = hash_bytes(&self.slots[entry].ids.txid) & mask;
            if (((hole -% home) & mask) < ((cur -% home) & mask)) {
                self.txid_table[hole] = entry;
                hole = cur;
            }
            cur = (cur + 1) & mask;
        }
        assert(shift_steps < self.txid_table.len);
        self.txid_table[hole] = none;
    }

    fn conflict_lookup(self: *const Pool, key: *const Key) ?u32 {
        const mask: u32 = @intCast(self.conflict_table.len - 1);
        assert(std.math.isPowerOfTwo(self.conflict_table.len));
        var bucket = hash_bytes(key) & mask;
        var steps: u32 = 0;
        while (steps < self.conflict_table.len) : (steps += 1) {
            const node_idx = self.conflict_table[bucket];
            if (node_idx == none) return null;
            assert(self.conflict_nodes[node_idx].owner != none);
            if (std.mem.eql(u8, &self.conflict_nodes[node_idx].key, key)) return node_idx;
            bucket = (bucket + 1) & mask;
        }
        unreachable;
    }

    fn conflict_insert(self: *Pool, node_idx: u32) void {
        const mask: u32 = @intCast(self.conflict_table.len - 1);
        assert(self.conflict_nodes[node_idx].owner != none);
        var bucket = hash_bytes(&self.conflict_nodes[node_idx].key) & mask;
        var steps: u32 = 0;
        while (steps < self.conflict_table.len) : (steps += 1) {
            if (self.conflict_table[bucket] == none) {
                self.conflict_table[bucket] = node_idx;
                assert(self.conflict_lookup(&self.conflict_nodes[node_idx].key).? == node_idx);
                return;
            }
            bucket = (bucket + 1) & mask;
        }
        unreachable;
    }

    fn conflict_delete(self: *Pool, key: *const Key) void {
        const mask: u32 = @intCast(self.conflict_table.len - 1);
        assert(std.math.isPowerOfTwo(self.conflict_table.len));
        var hole = hash_bytes(key) & mask;
        var steps: u32 = 0;
        while (steps < self.conflict_table.len) : (steps += 1) {
            const node_idx = self.conflict_table[hole];
            assert(node_idx != none);
            if (std.mem.eql(u8, &self.conflict_nodes[node_idx].key, key)) break;
            hole = (hole + 1) & mask;
        }
        assert(steps < self.conflict_table.len);
        var cur = (hole + 1) & mask;
        var shift_steps: u32 = 0;
        while (shift_steps < self.conflict_table.len) : (shift_steps += 1) {
            const entry = self.conflict_table[cur];
            if (entry == none) break;
            const home = hash_bytes(&self.conflict_nodes[entry].key) & mask;
            if (((hole -% home) & mask) < ((cur -% home) & mask)) {
                self.conflict_table[hole] = entry;
                hole = cur;
            }
            cur = (cur + 1) & mask;
        }
        assert(shift_steps < self.conflict_table.len);
        self.conflict_table[hole] = none;
    }

    fn alloc_slot(self: *Pool) u32 {
        assert(self.slot_free_len > 0);
        self.slot_free_len -= 1;
        const slot_idx = self.slot_free[self.slot_free_len];
        assert(!self.slots[slot_idx].active);
        return slot_idx;
    }

    fn free_slot(self: *Pool, slot_idx: u32) void {
        assert(slot_idx < self.slots.len);
        assert(self.slot_free_len < self.slot_free.len);
        self.slot_free[self.slot_free_len] = slot_idx;
        self.slot_free_len += 1;
    }

    fn alloc_conflict_node(self: *Pool) u32 {
        assert(self.conflict_free_len > 0);
        self.conflict_free_len -= 1;
        const node_idx = self.conflict_free[self.conflict_free_len];
        assert(self.conflict_nodes[node_idx].owner == none);
        return node_idx;
    }

    fn free_conflict_node(self: *Pool, node_idx: u32) void {
        assert(node_idx < self.conflict_nodes.len);
        assert(self.conflict_free_len < self.conflict_free.len);
        self.conflict_free[self.conflict_free_len] = node_idx;
        self.conflict_free_len += 1;
    }

    fn alloc_edge(self: *Pool) u32 {
        assert(self.edge_free_len > 0);
        self.edge_free_len -= 1;
        const edge_idx = self.edge_free[self.edge_free_len];
        assert(self.edges[edge_idx].parent == none);
        return edge_idx;
    }

    fn free_edge(self: *Pool, edge_idx: u32) void {
        assert(edge_idx < self.edges.len);
        assert(self.edge_free_len < self.edge_free.len);
        self.edge_free[self.edge_free_len] = edge_idx;
        self.edge_free_len += 1;
    }

    fn less_txid_by_sequence(self: *const Pool, a: Hash, b: Hash) bool {
        const sa = self.txid_lookup(&a).?;
        const sb = self.txid_lookup(&b).?;
        assert(self.slots[sa].active and self.slots[sb].active);
        return self.slots[sa].sequence < self.slots[sb].sequence;
    }

    fn less_slot_by_body_offset(self: *const Pool, a: u32, b: u32) bool {
        assert(self.slots[a].active and self.slots[b].active);
        return self.slots[a].body_offset < self.slots[b].body_offset;
    }
};

fn init_free_stack(stack: []u32) void {
    assert(stack.len >= 1);
    assert(stack.len < none);
    for (stack, 0..) |*slot, i| {
        slot.* = @intCast(stack.len - 1 - i);
    }
}

fn hash_bytes(bytes: []const u8) u32 {
    assert(bytes.len == 32 or bytes.len == 37);
    const full = std.hash.Wyhash.hash(hash_seed, bytes);
    assert(@sizeOf(@TypeOf(full)) == 8);
    return @truncate(full);
}

pub fn count_legacy_conflicts(t: *const tx.Tx) u32 {
    assert(t.version >= 1 and t.version <= 6);
    const sum: u64 = @as(u64, t.input_count) +
        @as(u64, t.sapling.spend_count) +
        @as(u64, t.orchard.count) +
        @as(u64, t.ironwood.count);
    assert(sum <= c.max_block / 41);
    return @intCast(sum);
}

fn map_v7_error(err: bridge.Error) Error {
    comptime assert(@typeInfo(Error).error_set != null);
    comptime assert(@typeInfo(bridge.Error).error_set != null);
    return switch (err) {
        error.Truncated => error.Truncated,
        error.NonCanonical => error.NonCanonical,
        error.Limit => error.Limit,
        error.NoSpace => error.NoSpace,
        error.Version => error.Version,
        error.Group => error.Group,
        error.Money => error.Money,
        error.Flags => error.Flags,
        error.TrailingData => error.TrailingData,
        error.NullPrevout => error.NullPrevout,
        error.DuplicatePrevout => error.DuplicateConflict,
        error.Expiry => error.InvalidExpiry,
        error.CoinbaseRule, error.CoinbaseField => error.Coinbase,
        else => error.NonCanonical,
    };
}

fn count_occupied(table: []const u32) u32 {
    assert(std.math.isPowerOfTwo(table.len));
    var total: u32 = 0;
    for (table) |entry| {
        if (entry != none) total += 1;
    }
    assert(total <= table.len);
    return total;
}

// =============================================================================
// Tests
// =============================================================================

const testing = std.testing;
const reference = @import("../testing/root.zig").reference;

const SyntheticSpec = struct {
    version: u32 = 6,
    branch: u32 = 0x77190ad9,
    expiry: u32 = 0,
    inputs: []const tx.OutPoint = &.{},
    script_sig: []const u8 = "\x51",
    output_count: u32 = 1,
    sapling_nfs: []const Hash = &.{},
    orchard_nfs: []const Hash = &.{},
    ironwood_nfs: []const Hash = &.{},
    tag: u8 = 0,
};

fn make_hash(seed: u64) Hash {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, seed, .little);
    return c.sha256d(&buf);
}

fn build_synthetic_tx(buf: []u8, spec: SyntheticSpec) ![]const u8 {
    assert(spec.version == 5 or spec.version == 6);
    var w: c.Writer = .{ .bytes = buf };
    try w.int(u32, spec.version | 0x8000_0000);
    try w.int(u32, tx.groups[spec.version]);
    try w.int(u32, spec.branch);
    try w.int(u32, 0);
    try w.int(u32, spec.expiry);
    try w.compact(spec.inputs.len);
    for (spec.inputs) |prev| {
        try w.put(&prev.hash);
        try w.int(u32, prev.index);
        try w.compact(spec.script_sig.len);
        try w.put(spec.script_sig);
        try w.int(u32, 0xffff_ffff);
    }
    try w.compact(spec.output_count);
    for (0..spec.output_count) |i| {
        try w.int(i64, 1_000 + @as(i64, @intCast(i)));
        try w.compact(2);
        try w.put(&[_]u8{ 0x6a, spec.tag });
    }
    // Sapling v5/v6 bundle.
    try w.compact(spec.sapling_nfs.len);
    for (spec.sapling_nfs) |nf| {
        try w.put(&c.zero);
        try w.put(&nf);
        try w.put(&c.zero);
    }
    try w.compact(0);
    if (spec.sapling_nfs.len > 0) {
        try w.int(i64, 0);
        try w.put(&c.zero);
        const auth_len: usize = 256 * spec.sapling_nfs.len + 64;
        for (0..auth_len) |_| try w.int(u8, spec.tag);
    }
    try write_actions_bundle(&w, spec.orchard_nfs, spec.tag);
    if (spec.version == 6) try write_actions_bundle(&w, spec.ironwood_nfs, spec.tag);
    return w.written();
}

fn write_actions_bundle(w: *c.Writer, nfs: []const Hash, tag: u8) !void {
    try w.compact(nfs.len);
    for (nfs) |nf| {
        try w.put(&c.zero);
        try w.put(&nf);
        var rest: [820 - 64]u8 = @splat(tag);
        try w.put(&rest);
    }
    if (nfs.len > 0) {
        try w.int(u8, 3);
        try w.int(i64, 0);
        try w.put(&c.zero);
        try w.compact(1);
        try w.int(u8, tag);
        for (0..64 * (nfs.len + 1)) |_| try w.int(u8, tag);
    }
}

const SmallLimits: Limits = .{
    .max_txs = 16,
    .max_bytes = 32 * 1024,
    .max_tx_bytes = 8 * 1024,
    .max_conflicts = 64,
    .max_edges = 32,
    .txid_buckets = 32,
    .conflict_buckets = 128,
};

test "per-pool nullifier isolation, transparent conflicts, and WtxId auth separation" {
    var mem: Memory(SmallLimits) = undefined;
    var pool = mem.init();
    var buf1: [4096]u8 = undefined;
    var buf2: [4096]u8 = undefined;
    var buf3: [4096]u8 = undefined;

    const shared_nf = make_hash(77);
    const base_in = tx.OutPoint{ .hash = make_hash(1), .index = 0 };

    // Same 32-byte nullifier in Sapling, Orchard, and Ironwood MUST NOT conflict.
    const raw_s = try build_synthetic_tx(&buf1, .{
        .inputs = &.{base_in},
        .sapling_nfs = &.{shared_nf},
        .tag = 1,
    });
    const raw_o = try build_synthetic_tx(&buf2, .{
        .inputs = &.{.{ .hash = make_hash(2), .index = 0 }},
        .orchard_nfs = &.{shared_nf},
        .tag = 2,
    });
    const raw_i = try build_synthetic_tx(&buf3, .{
        .inputs = &.{.{ .hash = make_hash(3), .index = 0 }},
        .ironwood_nfs = &.{shared_nf},
        .tag = 3,
    });
    const ids_s = try pool.insert_bytes(raw_s, .{ .fee = 100 }, 10);
    const ids_o = try pool.insert_bytes(raw_o, .{ .fee = 200 }, 10);
    const ids_i = try pool.insert_bytes(raw_i, .{ .fee = 300 }, 10);
    pool.check_invariants();

    try testing.expectEqual(ids_s.txid, pool.conflict_owner(idx.nullifier(.sapling, shared_nf)).?);
    try testing.expectEqual(ids_o.txid, pool.conflict_owner(idx.nullifier(.orchard, shared_nf)).?);
    try testing.expectEqual(ids_i.txid, pool.conflict_owner(idx.nullifier(.ironwood, shared_nf)).?);
    try testing.expectEqual(ids_s.txid, pool.conflict_owner(idx.outpoint(base_in.hash, 0)).?);

    // Exact duplicate fails with AlreadyPresent; same effecting tx with altered scriptSig
    // (same txid, different auth) fails with DifferentAuth.
    try testing.expectError(error.AlreadyPresent, pool.insert_bytes(raw_s, .{}, 10));
    var alt_buf: [4096]u8 = undefined;
    const raw_s_alt = try build_synthetic_tx(&alt_buf, .{
        .inputs = &.{base_in},
        .sapling_nfs = &.{shared_nf},
        .script_sig = "\x52",
        .tag = 1,
    });
    const ids_alt = digest.ids(&try tx.Tx.decode(raw_s_alt));
    try testing.expectEqual(ids_s.txid, ids_alt.txid);
    try testing.expect(!std.mem.eql(u8, &ids_s.auth, &ids_alt.auth));
    try testing.expectError(error.DifferentAuth, pool.insert_bytes(raw_s_alt, .{}, 10));
    try testing.expect(pool.contains_wtxid(ids_s));
    try testing.expect(!pool.contains_wtxid(ids_alt));
    try testing.expect(pool.get_by_wtxid(ids_alt) == null);

    // Same-pool nullifier conflict and transparent input conflict fail closed.
    const dup_orchard = try build_synthetic_tx(&alt_buf, .{
        .inputs = &.{.{ .hash = make_hash(4), .index = 0 }},
        .orchard_nfs = &.{shared_nf},
        .tag = 4,
    });
    try testing.expectError(error.NullifierConflict, pool.insert_bytes(dup_orchard, .{}, 10));
    const dup_in = try build_synthetic_tx(&alt_buf, .{
        .inputs = &.{base_in},
        .tag = 5,
    });
    try testing.expectError(error.InputConflict, pool.insert_bytes(dup_in, .{}, 10));
    pool.check_invariants();
}

const DiamondFixture = struct {
    a_buf: [2048]u8 = undefined,
    b_buf: [2048]u8 = undefined,
    c_buf: [2048]u8 = undefined,
    d_buf: [2048]u8 = undefined,
    raw_a: []const u8 = &.{},
    ids_a: Ids = .{ .txid = c.zero, .auth = c.zero },
    ids_b: Ids = .{ .txid = c.zero, .auth = c.zero },
    ids_c: Ids = .{ .txid = c.zero, .auth = c.zero },
    ids_d: Ids = .{ .txid = c.zero, .auth = c.zero },

    fn insert_into(self: *DiamondFixture, pool: *Pool) !void {
        // A has 3 outputs; B spends A:0 & A:1 (single deduped edge); C spends A:2; D spends B & C.
        self.raw_a = try build_synthetic_tx(&self.a_buf, .{
            .inputs = &.{.{ .hash = make_hash(100), .index = 0 }},
            .output_count = 3,
            .tag = 1,
        });
        self.ids_a = try pool.insert_bytes(self.raw_a, .{}, 10);
        const raw_b = try build_synthetic_tx(&self.b_buf, .{
            .inputs = &.{
                .{ .hash = self.ids_a.txid, .index = 0 },
                .{ .hash = self.ids_a.txid, .index = 1 },
            },
            .output_count = 1,
            .tag = 2,
        });
        self.ids_b = try pool.insert_bytes(raw_b, .{}, 10);
        const raw_c = try build_synthetic_tx(&self.c_buf, .{
            .inputs = &.{.{ .hash = self.ids_a.txid, .index = 2 }},
            .output_count = 1,
            .tag = 3,
        });
        self.ids_c = try pool.insert_bytes(raw_c, .{}, 10);
        const raw_d = try build_synthetic_tx(&self.d_buf, .{
            .inputs = &.{
                .{ .hash = self.ids_b.txid, .index = 0 },
                .{ .hash = self.ids_c.txid, .index = 0 },
            },
            .output_count = 1,
            .tag = 4,
        });
        self.ids_d = try pool.insert_bytes(raw_d, .{}, 10);
    }
};

test "diamond DAG, multi-output parent spend, removal cascade vs confirmation preservation" {
    var mem: Memory(SmallLimits) = undefined;
    var pool = mem.init();
    var d: DiamondFixture = .{};
    try d.insert_into(&pool);
    pool.check_invariants();

    try testing.expect(!pool.has_unspent_output(.{ .hash = d.ids_a.txid, .index = 0 }));
    try testing.expect(pool.has_unspent_output(.{ .hash = d.ids_d.txid, .index = 0 }));
    try testing.expect(!pool.has_unspent_output(.{ .hash = d.ids_d.txid, .index = 1 }));
    try testing.expectEqual(@as(u32, 1), pool.get(d.ids_b.txid).?.parent_count);
    try testing.expectEqual(@as(u32, 2), pool.get(d.ids_a.txid).?.child_count);

    // Out-of-range parent vout rejected atomically.
    var bad_buf: [1024]u8 = undefined;
    const bad_child = try build_synthetic_tx(&bad_buf, .{
        .inputs = &.{.{ .hash = d.ids_d.txid, .index = 5 }},
        .tag = 9,
    });
    try testing.expectError(error.InvalidParentOutput, pool.insert_bytes(bad_child, .{}, 10));

    // Confirming A (even with altered witness auth, same txid) preserves B, C, and D.
    var alt_a_buf: [2048]u8 = undefined;
    const alt_a_raw = try build_synthetic_tx(&alt_a_buf, .{
        .inputs = &.{.{ .hash = make_hash(100), .index = 0 }},
        .script_sig = "\x52",
        .output_count = 3,
        .tag = 1,
    });
    const conf = try pool.confirm_txs(10, &.{try tx.Tx.decode(alt_a_raw)});
    try testing.expectEqual(@as(u32, 1), conf.confirmed);
    try testing.expectEqual(@as(u32, 0), conf.descendants_removed);
    try testing.expect(!pool.contains_txid(d.ids_a.txid));
    try testing.expectEqual(@as(u32, 0), pool.get(d.ids_b.txid).?.parent_count);
    try testing.expectEqual(@as(u32, 2), pool.get(d.ids_d.txid).?.parent_count);

    // Removing B cascades to D, leaving C intact with child_count == 0.
    const rem = try pool.remove(d.ids_b.txid);
    try testing.expectEqual(@as(u32, 2), rem.removed);
    try testing.expectEqual(@as(u32, 1), rem.descendants_removed);
    try testing.expect(pool.contains_txid(d.ids_c.txid));
    try testing.expectEqual(@as(u32, 0), pool.get(d.ids_c.txid).?.child_count);
    try testing.expect(!pool.contains_txid(d.ids_d.txid));
    pool.check_invariants();
}

test "topological queries, capacity rollbacks, and malformed block confirm fail closed" {
    const CapLimits: Limits = .{
        .max_txs = 4,
        .max_bytes = 256,
        .max_tx_bytes = 256,
        .max_conflicts = 4,
        .max_edges = 1,
        .txid_buckets = 8,
        .conflict_buckets = 8,
    };
    var mem: Memory(CapLimits) = undefined;
    var pool = mem.init();
    var b1: [256]u8 = undefined;
    var b2: [256]u8 = undefined;
    var b3: [256]u8 = undefined;

    const r1 = try build_synthetic_tx(&b1, .{
        .inputs = &.{.{ .hash = make_hash(1), .index = 0 }},
        .output_count = 2,
        .tag = 1,
    });
    const id1 = try pool.insert_bytes(r1, .{}, 10);
    const r2 = try build_synthetic_tx(&b2, .{
        .inputs = &.{.{ .hash = id1.txid, .index = 0 }},
        .tag = 2,
    });
    const id2 = try pool.insert_bytes(r2, .{}, 10);

    // Query APIs: ordered_txids, parents, children, BufferTooSmall, NotFound.
    var small_out: [1]Hash = undefined;
    try testing.expectError(error.BufferTooSmall, pool.ordered_txids(&small_out));
    try testing.expectError(error.NotFound, pool.parents(make_hash(999), &small_out));
    var out2: [2]Hash = undefined;
    const ord = try pool.ordered_txids(&out2);
    try testing.expectEqualSlices(Hash, &.{ id1.txid, id2.txid }, ord);
    try testing.expectEqualSlices(Hash, &.{id1.txid}, try pool.parents(id2.txid, &small_out));
    try testing.expectEqualSlices(Hash, &.{id2.txid}, try pool.children(id1.txid, &small_out));

    // EdgeCapacity rollback leaves zero leaked conflict keys or slots.
    const r3 = try build_synthetic_tx(&b3, .{
        .inputs = &.{.{ .hash = id1.txid, .index = 1 }},
        .tag = 3,
    });
    try testing.expectError(error.EdgeCapacity, pool.insert_bytes(r3, .{}, 10));
    try testing.expect(pool.conflict_owner(idx.outpoint(id1.txid, 1)) == null);

    // ByteCapacity and ConflictCapacity fail closed.
    const big = try build_synthetic_tx(&b3, .{
        .inputs = &.{
            .{ .hash = make_hash(2), .index = 0 },
            .{ .hash = make_hash(3), .index = 0 },
            .{ .hash = make_hash(4), .index = 0 },
        },
        .tag = 4,
    });
    try testing.expectError(error.ByteCapacity, pool.insert_bytes(big, .{}, 10));

    // Malformed block in confirm_block mutates nothing.
    var bad_parsed = block.Parsed{
        .header = undefined,
        .count = 1,
        .transactions = r1[0 .. r1.len - 1],
    };
    try testing.expectError(error.Truncated, pool.confirm_block(10, &bad_parsed));
    try testing.expectEqual(@as(u32, 2), pool.stats().tx_count);
    pool.check_invariants();
}

test "expiry boundaries, conflict cascade on confirm, capacity backpressure, and compaction" {
    const Tiny: Limits = .{
        .max_txs = 4,
        .max_bytes = 512,
        .max_tx_bytes = 256,
        .max_conflicts = 6,
        .max_edges = 2,
        .txid_buckets = 8,
        .conflict_buckets = 16,
    };
    var mem: Memory(Tiny) = undefined;
    var pool = mem.init();
    var buf: [256]u8 = undefined;

    // Invalid expiry (>= 500_000_000) and already-expired fail closed.
    const bad_exp = try build_synthetic_tx(&buf, .{
        .inputs = &.{.{ .hash = make_hash(1), .index = 0 }},
        .expiry = expiry_threshold,
    });
    try testing.expectError(error.InvalidExpiry, pool.insert_bytes(bad_exp, .{}, 10));
    const old_exp = try build_synthetic_tx(&buf, .{
        .inputs = &.{.{ .hash = make_hash(1), .index = 0 }},
        .expiry = 10,
    });
    try testing.expectError(error.Expired, pool.insert_bytes(old_exp, .{}, 11));

    // Parent expires at height 20, child never expires (expiry = 0).
    const p_raw = try build_synthetic_tx(&buf, .{
        .inputs = &.{.{ .hash = make_hash(10), .index = 0 }},
        .expiry = 20,
        .tag = 1,
    });
    const p_id = try pool.insert_bytes(p_raw, .{}, 20);
    var c_buf: [256]u8 = undefined;
    const c_raw = try build_synthetic_tx(&c_buf, .{
        .inputs = &.{.{ .hash = p_id.txid, .index = 0 }},
        .expiry = 0,
        .tag = 2,
    });
    _ = try pool.insert_bytes(c_raw, .{}, 20);
    try testing.expectEqual(@as(u32, 0), pool.expire(20).removed);
    const exp = pool.expire(21);
    try testing.expectEqual(@as(u32, 2), exp.removed);
    try testing.expectEqual(@as(u32, 1), exp.descendants_removed);
    pool.check_invariants();

    // Repeated insert + evict_oldest forces body arena compaction and tests TxCapacity.
    for (0..20) |round| {
        const raw = try build_synthetic_tx(&buf, .{
            .inputs = &.{.{ .hash = make_hash(1000 + round), .index = 0 }},
            .tag = @truncate(round),
        });
        if (pool.stats().tx_count == Tiny.max_txs) {
            try testing.expectError(error.TxCapacity, pool.insert_bytes(raw, .{}, 10));
            const evicted = pool.evict_oldest().?;
            try testing.expectEqual(@as(u32, 1), evicted.removed);
        }
        _ = try pool.insert_bytes(raw, .{}, 10);
        pool.check_invariants();
    }
    try testing.expectEqual(Tiny.max_txs, pool.stats().tx_count);
}

test "negative inputs: coinbase, null prevout, intra-tx duplicates, and bad block confirm" {
    var mem: Memory(SmallLimits) = undefined;
    var pool = mem.init();
    const coinbase_raw = @embedFile("../testdata/mainnet/main-1.bin")[1488..];
    try testing.expectError(error.Coinbase, pool.insert_bytes(coinbase_raw, .{}, 10));
    try testing.expectError(error.EmptyTx, pool.insert_bytes(&.{}, .{}, 10));

    var buf: [2048]u8 = undefined;
    const dup_in = try build_synthetic_tx(&buf, .{
        .inputs = &.{
            .{ .hash = make_hash(50), .index = 0 },
            .{ .hash = make_hash(50), .index = 0 },
        },
    });
    try testing.expectError(error.DuplicateConflict, pool.insert_bytes(dup_in, .{}, 10));

    const dup_nf = try build_synthetic_tx(&buf, .{
        .inputs = &.{.{ .hash = make_hash(51), .index = 0 }},
        .orchard_nfs = &.{ make_hash(99), make_hash(99) },
    });
    try testing.expectError(error.DuplicateConflict, pool.insert_bytes(dup_nf, .{}, 10));

    const null_in = try build_synthetic_tx(&buf, .{
        .inputs = &.{
            .{ .hash = make_hash(52), .index = 0 },
            .{ .hash = c.zero, .index = 0xffff_ffff },
        },
    });
    try testing.expectError(error.NullPrevout, pool.insert_bytes(null_in, .{}, 10));
    try testing.expectEqual(@as(u32, 0), pool.stats().tx_count);
    pool.check_invariants();
}

// =============================================================================
// Independent Reference Model (brute-force linear scans, no shared internals)
// =============================================================================

const ModelLimits: Limits = .{
    .max_txs = 12,
    .max_bytes = 6 * 1024,
    .max_tx_bytes = 2 * 1024,
    .max_conflicts = 48,
    .max_edges = 24,
    .txid_buckets = 32,
    .conflict_buckets = 128,
};

const ModelEntry = struct {
    active: bool = false,
    ids: Ids = .{ .txid = c.zero, .auth = c.zero },
    expiry: u32 = 0,
    output_count: u32 = 0,
    sequence: u64 = 0,
    raw: [ModelLimits.max_tx_bytes]u8 = undefined,
    raw_len: u32 = 0,
    keys: [16]Key = undefined,
    key_count: u32 = 0,
    parents: [16]u32 = undefined,
    parent_count: u32 = 0,
};

const RefModel = struct {
    entries: [ModelLimits.max_txs]ModelEntry = [_]ModelEntry{.{}} ** ModelLimits.max_txs,
    count: u32 = 0,
    live_bytes: u32 = 0,
    conflicts: u32 = 0,
    edges: u32 = 0,
    next_seq: u64 = 1,

    fn find_txid(self: *const RefModel, txid: Hash) ?u32 {
        for (self.entries, 0..) |e, i| {
            if (e.active and std.mem.eql(u8, &e.ids.txid, &txid)) return @intCast(i);
        }
        return null;
    }

    fn find_key(self: *const RefModel, key: Key) ?u32 {
        for (self.entries, 0..) |e, i| {
            if (!e.active) continue;
            for (e.keys[0..e.key_count]) |k| {
                if (std.mem.eql(u8, &k, &key)) return @intCast(i);
            }
        }
        return null;
    }

    fn insert(self: *RefModel, raw: []const u8, next_height: u32) Error!Ids {
        if (raw.len == 0) return error.EmptyTx;
        if (raw.len > ModelLimits.max_tx_bytes) return error.TxTooLarge;
        const t = try tx.Tx.decode(raw);
        if (t.is_coinbase()) return error.Coinbase;
        if (t.joinsplits.len != 0) return error.UnsupportedJoinSplit;
        if (t.expiry >= expiry_threshold) return error.InvalidExpiry;
        if (is_expired(t.expiry, next_height)) return error.Expired;
        const ids = digest.ids(&t);
        if (self.find_txid(ids.txid)) |idx_e| {
            return if (std.mem.eql(u8, &self.entries[idx_e].ids.auth, &ids.auth))
                error.AlreadyPresent
            else
                error.DifferentAuth;
        }
        if (self.count == ModelLimits.max_txs) return error.TxCapacity;
        if (raw.len > ModelLimits.max_bytes - self.live_bytes) return error.ByteCapacity;

        var entry = ModelEntry{
            .active = true,
            .ids = ids,
            .expiry = t.expiry,
            .output_count = t.output_count,
            .sequence = self.next_seq,
            .raw_len = @intCast(raw.len),
        };
        @memcpy(entry.raw[0..raw.len], raw);
        try self.populate_entry(&entry, &t);
        if (self.conflicts + entry.key_count > ModelLimits.max_conflicts) {
            return error.ConflictCapacity;
        }
        if (self.edges + entry.parent_count > ModelLimits.max_edges) return error.EdgeCapacity;

        for (&self.entries) |*slot| {
            if (!slot.active) {
                slot.* = entry;
                self.count += 1;
                self.live_bytes += entry.raw_len;
                self.conflicts += entry.key_count;
                self.edges += entry.parent_count;
                self.next_seq += 1;
                return ids;
            }
        }
        unreachable;
    }

    fn populate_entry(self: *const RefModel, entry: *ModelEntry, t: *const tx.Tx) Error!void {
        var r = try c.Reader.init(t.inputs);
        for (0..t.input_count) |_| {
            const inp = try tx.Input.read(&r);
            if (inp.prev.is_null()) return error.NullPrevout;
            if (std.mem.eql(u8, &inp.prev.hash, &entry.ids.txid)) return error.SelfSpend;
            const k = idx.outpoint(inp.prev.hash, inp.prev.index);
            try self.append_key(entry, k, error.InputConflict);
            if (self.find_txid(inp.prev.hash)) |p| {
                if (inp.prev.index >= self.entries[p].output_count) {
                    return error.InvalidParentOutput;
                }
                var seen = false;
                for (entry.parents[0..entry.parent_count]) |ep| {
                    if (ep == p) seen = true;
                }
                if (!seen) {
                    entry.parents[entry.parent_count] = p;
                    entry.parent_count += 1;
                }
            }
        }
        const stride: u32 = if (t.version >= 5) 96 else 384;
        for (0..t.sapling.spend_count) |i| {
            const off = i * stride + (if (t.version >= 5) @as(usize, 32) else 64);
            try self.append_key(
                entry,
                idx.nullifier(.sapling, t.sapling.spends[off..][0..32].*),
                error.NullifierConflict,
            );
        }
        for (0..t.orchard.count) |i| {
            try self.append_key(
                entry,
                idx.nullifier(.orchard, t.orchard.items[i * 820 + 32 ..][0..32].*),
                error.NullifierConflict,
            );
        }
        for (0..t.ironwood.count) |i| {
            try self.append_key(
                entry,
                idx.nullifier(.ironwood, t.ironwood.items[i * 820 + 32 ..][0..32].*),
                error.NullifierConflict,
            );
        }
    }

    fn append_key(
        self: *const RefModel,
        entry: *ModelEntry,
        k: Key,
        conflict_err: Error,
    ) Error!void {
        for (entry.keys[0..entry.key_count]) |prev| {
            if (std.mem.eql(u8, &prev, &k)) return error.DuplicateConflict;
        }
        if (self.find_key(k) != null) return conflict_err;
        entry.keys[entry.key_count] = k;
        entry.key_count += 1;
    }

    fn detach_parent_ref(self: *RefModel, removed_idx: u32) void {
        for (&self.entries) |*e| {
            if (!e.active) continue;
            var j: u32 = 0;
            while (j < e.parent_count) {
                if (e.parents[j] == removed_idx) {
                    e.parents[j] = e.parents[e.parent_count - 1];
                    e.parent_count -= 1;
                    self.edges -= 1;
                } else {
                    j += 1;
                }
            }
        }
    }

    fn erase_marked(self: *RefModel, initial: [ModelLimits.max_txs]bool) RemoveReport {
        var mark = initial;
        var changed = true;
        while (changed) {
            changed = false;
            for (self.entries, 0..) |e, i| {
                if (!e.active or mark[i]) continue;
                for (e.parents[0..e.parent_count]) |p| {
                    if (mark[p]) {
                        mark[i] = true;
                        changed = true;
                        break;
                    }
                }
            }
        }
        var report: RemoveReport = .{};
        for (&self.entries, 0..) |*e, i| {
            if (!mark[i]) continue;
            report.removed += 1;
            if (!initial[i]) report.descendants_removed += 1;
            report.bytes_freed += e.raw_len;
            self.count -= 1;
            self.live_bytes -= e.raw_len;
            self.conflicts -= e.key_count;
            self.edges -= e.parent_count;
            e.active = false;
            self.detach_parent_ref(@intCast(i));
        }
        return report;
    }

    fn remove(self: *RefModel, txid: Hash) Error!RemoveReport {
        const i = self.find_txid(txid) orelse return error.NotFound;
        var mark: [ModelLimits.max_txs]bool = @splat(false);
        mark[i] = true;
        return self.erase_marked(mark);
    }

    fn expire(self: *RefModel, next_height: u32) RemoveReport {
        var mark: [ModelLimits.max_txs]bool = @splat(false);
        for (self.entries, 0..) |e, i| {
            if (e.active and is_expired(e.expiry, next_height)) mark[i] = true;
        }
        return self.erase_marked(mark);
    }

    fn confirm_txs(self: *RefModel, block_height: u32, txs: []const tx.Tx) ConfirmReport {
        var report: ConfirmReport = .{};
        for (txs) |*t| {
            if (t.is_coinbase()) continue;
            if (self.find_txid(digest.ids(t).txid)) |i| {
                const e = &self.entries[i];
                self.count -= 1;
                self.live_bytes -= e.raw_len;
                self.conflicts -= e.key_count;
                self.edges -= e.parent_count;
                e.active = false;
                self.detach_parent_ref(i);
                report.confirmed += 1;
            }
        }
        var mark: [ModelLimits.max_txs]bool = @splat(false);
        var direct: u32 = 0;
        for (txs) |*t| {
            if (!t.is_coinbase()) {
                var r = c.Reader.init(t.inputs) catch unreachable;
                for (0..t.input_count) |_| {
                    const inp = tx.Input.read(&r) catch unreachable;
                    if (self.find_key(idx.outpoint(inp.prev.hash, inp.prev.index))) |o| {
                        if (!mark[o]) {
                            mark[o] = true;
                            direct += 1;
                        }
                    }
                }
            }
            const stride: u32 = if (t.version >= 5) 96 else 384;
            for (0..t.sapling.spend_count) |i| {
                const off = i * stride + (if (t.version >= 5) @as(usize, 32) else 64);
                if (self.find_key(idx.nullifier(.sapling, t.sapling.spends[off..][0..32].*))) |o| {
                    if (!mark[o]) {
                        mark[o] = true;
                        direct += 1;
                    }
                }
            }
            for (0..t.orchard.count) |i| {
                const nf = t.orchard.items[i * 820 + 32 ..][0..32].*;
                if (self.find_key(idx.nullifier(.orchard, nf))) |o| {
                    if (!mark[o]) {
                        mark[o] = true;
                        direct += 1;
                    }
                }
            }
            for (0..t.ironwood.count) |i| {
                const nf = t.ironwood.items[i * 820 + 32 ..][0..32].*;
                if (self.find_key(idx.nullifier(.ironwood, nf))) |o| {
                    if (!mark[o]) {
                        mark[o] = true;
                        direct += 1;
                    }
                }
            }
        }
        const rem = self.erase_marked(mark);
        report.conflicted = direct;
        report.descendants_removed += rem.descendants_removed;
        const exp = self.expire(std.math.add(u32, block_height, 1) catch std.math.maxInt(u32));
        report.expired = exp.removed - exp.descendants_removed;
        report.descendants_removed += exp.descendants_removed;
        return report;
    }
};

fn compare_pool_and_model(pool: *const Pool, model: *const RefModel) !void {
    pool.check_invariants();
    const st = pool.stats();
    try testing.expectEqual(model.count, st.tx_count);
    try testing.expectEqual(model.live_bytes, st.live_bytes);
    try testing.expectEqual(model.conflicts, st.conflict_count);
    try testing.expectEqual(model.edges, st.edge_count);
    for (model.entries) |e| {
        if (!e.active) continue;
        const view = pool.get(e.ids.txid) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(e.ids, view.ids);
        try testing.expectEqual(e.parent_count, view.parent_count);
        try testing.expectEqualSlices(u8, e.raw[0..e.raw_len], view.raw);
        for (e.keys[0..e.key_count]) |k| {
            try testing.expectEqual(e.ids.txid, pool.conflict_owner(k).?);
        }
    }
}

fn step_model_insert(
    pool: *Pool,
    model: *RefModel,
    rng: std.Random,
    height: u32,
    next_utxo: *u64,
    tx_buf: []u8,
) !void {
    var inputs: [2]tx.OutPoint = undefined;
    var in_count: usize = 1;
    const live_idx = pick_active_model(model, rng);
    if (live_idx != null and rng.intRangeLessThan(u8, 0, 3) == 0) {
        const p = &model.entries[live_idx.?];
        inputs[0] = .{ .hash = p.ids.txid, .index = rng.intRangeLessThan(u32, 0, 3) };
        if (rng.boolean()) {
            inputs[1] = .{ .hash = make_hash(next_utxo.*), .index = 0 };
            next_utxo.* += 1;
            in_count = 2;
        }
    } else if (live_idx != null and rng.intRangeLessThan(u8, 0, 6) == 0) {
        const p = &model.entries[live_idx.?];
        inputs[0] = .{
            .hash = p.keys[0][1..33].*,
            .index = std.mem.readInt(u32, p.keys[0][33..37], .little),
        };
    } else {
        inputs[0] = .{ .hash = make_hash(next_utxo.*), .index = 0 };
        next_utxo.* += 1;
    }
    var nf_s: [1]Hash = undefined;
    var nf_o: [1]Hash = undefined;
    const use_s = rng.intRangeLessThan(u8, 0, 5) == 0;
    const use_o = rng.intRangeLessThan(u8, 0, 5) == 0;
    if (use_s) nf_s[0] = make_hash(rng.intRangeLessThan(u64, 1, 20));
    if (use_o) nf_o[0] = make_hash(rng.intRangeLessThan(u64, 1, 20));
    const exp: u32 = if (rng.intRangeLessThan(u8, 0, 4) == 0)
        height + rng.intRangeLessThan(u32, 0, 6)
    else
        0;
    const raw = try build_synthetic_tx(tx_buf, .{
        .inputs = inputs[0..in_count],
        .output_count = 2,
        .expiry = exp,
        .sapling_nfs = if (use_s) &nf_s else &.{},
        .orchard_nfs = if (use_o) &nf_o else &.{},
        .tag = rng.int(u8),
    });
    const r_pool = pool.insert_bytes(raw, .{ .added_height = height }, height);
    const r_model = model.insert(raw, height);
    if (r_model) |m_ids| {
        try testing.expectEqual(m_ids, try r_pool);
    } else |m_err| {
        try testing.expectError(m_err, r_pool);
    }
}

fn step_model_confirm(
    pool: *Pool,
    model: *RefModel,
    rng: std.Random,
    height: u32,
    blk_bufs: *[3][2048]u8,
) !void {
    var blk_txs: [3]tx.Tx = undefined;
    var blk_len: usize = 0;
    for (0..rng.intRangeLessThan(usize, 1, 4)) |slot| {
        if (pick_active_model(model, rng)) |i| {
            const e = &model.entries[i];
            if (rng.boolean()) {
                @memcpy(blk_bufs[slot][0..e.raw_len], e.raw[0..e.raw_len]);
                blk_txs[blk_len] = try tx.Tx.decode(blk_bufs[slot][0..e.raw_len]);
                blk_len += 1;
            } else if (e.keys[0][0] == 0) {
                const raw = try build_synthetic_tx(&blk_bufs[slot], .{
                    .inputs = &.{.{
                        .hash = e.keys[0][1..33].*,
                        .index = std.mem.readInt(u32, e.keys[0][33..37], .little),
                    }},
                    .tag = rng.int(u8),
                });
                blk_txs[blk_len] = try tx.Tx.decode(raw);
                blk_len += 1;
            }
        }
    }
    const m_rep = model.confirm_txs(height, blk_txs[0..blk_len]);
    const p_rep = try pool.confirm_txs(height, blk_txs[0..blk_len]);
    try testing.expectEqual(m_rep, p_rep);
}

test "seeded differential model comparison across inserts, DAGs, conflicts, expiry, and blocks" {
    var mem: Memory(ModelLimits) = undefined;
    var pool = mem.init();
    var model = RefModel{};
    var prng = std.Random.DefaultPrng.init(0x5458_504f_4f4c_2026);
    const rng = prng.random();

    var height: u32 = 100;
    var next_utxo: u64 = 1;
    var tx_buf: [2048]u8 = undefined;
    var blk_bufs: [3][2048]u8 = undefined;

    for (0..500) |_| {
        const op = rng.intRangeLessThan(u8, 0, 10);
        if (op < 6) {
            try step_model_insert(&pool, &model, rng, height, &next_utxo, &tx_buf);
        } else if (op == 6) {
            if (pick_active_model(&model, rng)) |i| {
                const tid = model.entries[i].ids.txid;
                try testing.expectEqual(try model.remove(tid), try pool.remove(tid));
            }
        } else if (op == 7) {
            height += rng.intRangeLessThan(u32, 1, 4);
            try testing.expectEqual(model.expire(height), pool.expire(height));
        } else {
            try step_model_confirm(&pool, &model, rng, height, &blk_bufs);
            height += 1;
        }
        try compare_pool_and_model(&pool, &model);
    }
}

fn pick_active_model(model: *const RefModel, rng: std.Random) ?u32 {
    if (model.count == 0) return null;
    var target = rng.intRangeLessThan(u32, 0, model.count);
    for (model.entries, 0..) |e, i| {
        if (!e.active) continue;
        if (target == 0) return @intCast(i);
        target -= 1;
    }
    unreachable;
}

const ReplaySummary = struct {
    admitted: u32 = 0,
    confirmed: u32 = 0,
    saw_v4: bool = false,
    saw_v5: bool = false,
    saw_v6: bool = false,
    saw_shielded_conflict_evict: bool = false,
};

fn replay_nu7_block(
    pool: *Pool,
    record: *const reference.Record,
    summary: *ReplaySummary,
) !void {
    const parsed = try block.Parsed.parse(record.bytes, .mainnet);
    var r = try c.Reader.init(parsed.transactions);
    var block_non_cb: u32 = 0;
    var extra_buf: [2048]u8 = undefined;
    var injected_conflict = false;

    for (0..parsed.count) |i| {
        const t = try tx.Tx.read(&r);
        if (i == 0) {
            try testing.expectError(error.Coinbase, pool.insert(&t, .{}, record.height));
            continue;
        }
        if (t.version == 4) summary.saw_v4 = true;
        if (t.version == 5) summary.saw_v5 = true;
        if (t.version == 6) summary.saw_v6 = true;

        if (!summary.saw_shielded_conflict_evict and t.orchard.count > 0) {
            const fake = try build_synthetic_tx(&extra_buf, .{
                .inputs = &.{.{ .hash = make_hash(999_999), .index = 0 }},
                .orchard_nfs = &.{t.orchard.items[32..64].*},
                .tag = 0xaa,
            });
            _ = try pool.insert_bytes(fake, .{}, record.height);
            injected_conflict = true;
            continue;
        }
        const ids = try pool.insert(&t, .{ .added_height = record.height }, record.height);
        try testing.expect(pool.contains_wtxid(ids));
        block_non_cb += 1;
        summary.admitted += 1;
    }
    try testing.expectEqual(@as(u32, 0), r.left());

    const report = try pool.confirm_block(record.height, &parsed);
    try testing.expectEqual(block_non_cb, report.confirmed);
    if (injected_conflict) {
        try testing.expectEqual(@as(u32, 1), report.conflicted);
        summary.saw_shielded_conflict_evict = true;
    } else {
        try testing.expectEqual(@as(u32, 0), report.conflicted);
    }
    try testing.expectEqual(@as(u32, 0), pool.stats().tx_count);
    pool.check_invariants();
    summary.confirmed += report.confirmed;
}

test "real Mainnet NU7 recording replay: admission, confirmation, and double-spend eviction" {
    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    const ReplayLimits: Limits = .{
        .max_txs = 256,
        .max_bytes = 2 * 1024 * 1024,
        .max_tx_bytes = c.max_block,
        .max_conflicts = 4_096,
        .max_edges = 512,
        .txid_buckets = 512,
        .conflict_buckets = 8_192,
    };
    const mem = try testing.allocator.create(Memory(ReplayLimits));
    defer testing.allocator.destroy(mem);
    var pool = mem.init();

    var ref_reader = try reference.Reader.init(data);
    var summary: ReplaySummary = .{};
    for (0..reference.count) |_| {
        const record = try ref_reader.next();
        try replay_nu7_block(&pool, &record, &summary);
    }
    try testing.expect(summary.admitted > 100);
    try testing.expectEqual(summary.admitted, summary.confirmed);
    try testing.expect(summary.saw_v4 and summary.saw_v5 and summary.saw_v6);
    try testing.expect(summary.saw_shielded_conflict_evict);
}

test {
    _ = @import("pool_v7_test.zig");
}
