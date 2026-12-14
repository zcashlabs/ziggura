//! Bounded zero-heap per-session bookkeeping tables for Zakura P2P v2 `tx-relay`.
//!
//! All tables use fixed compile-time capacities and in-place pointer initialization (`clear`)
//! so Debug x86_64 stack frames stay tiny and runtime memory is strictly startup-bounded.
//!
//! Provenance: Request window, `MAX_OUTSTANDING_BYTES`, deadline extension (`BASE_DEADLINE`,
//! `MIN_RATE`, `SENDER_ALLOWANCE`, `max_span`), parent-before-child `Have` ordering, skip-set
//! semantics, and two-stage timeout rules derived from stock Zakura (`zakura-network/src/zakura/
//! tx_relay/machine/{mod.rs,peer.rs,session.rs}`, dual-licensed MIT / Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const txpool = @import("../../../mempool/root.zig").pool;
const wire = @import("../../../wire/root.zig").tx_relay;

/// Stock Zakura request-window and deadline constants.
pub const initial_window: u16 = 5;
pub const max_outstanding_bytes: u64 = @as(u64, initial_window) * @as(u64, wire.max_tx_bytes);
pub const base_deadline_ms: u64 = 8_000;
pub const min_rate_bytes_per_sec: u64 = 100_000;
pub const park_cooldown_ms: u64 = 180_000;
pub const max_span_ms: u64 = base_deadline_ms +
    ((max_outstanding_bytes + wire.have_sender_allowance_bytes) * 1_000) / min_rate_bytes_per_sec;

/// Fixed per-session table bounds (zero-heap, bounded memory footprint).
pub const max_pending_txs: u32 = 512;
pub const max_announced_txs: u32 = 512;
pub const max_known_shorts: u32 = 2_048;
pub const max_tried_txs: u32 = 256;
pub const max_rejected_txs: u32 = 128;
pub const max_not_found_queue: u32 = 64;
pub const max_parent_check: usize = 64;

comptime {
    assert(initial_window >= 1 and initial_window <= wire.max_serves);
    assert(max_outstanding_bytes == 10_000_000);
    assert(max_span_ms == 113_242);
    assert(max_pending_txs >= wire.max_serves);
    assert(max_announced_txs >= wire.max_serves);
    assert(max_known_shorts >= max_pending_txs * 2);
}

/// One pending transaction announced by the peer and eligible to fetch once `Hello` arrives.
pub const PendingEntry = struct {
    id: wire.TxId,
    size: u32,
    ready_at_ms: u64,
};

/// Bounded FIFO queue of announced transaction IDs awaiting a fetch slot.
pub const PendingQueue = struct {
    items: [max_pending_txs]PendingEntry = undefined,
    len: u32 = 0,

    pub fn clear(self: *PendingQueue) void {
        self.len = 0;
        assert(self.len == 0);
        assert(self.items.len == max_pending_txs);
    }

    pub fn contains(self: *const PendingQueue, id: wire.TxId) bool {
        assert(self.len <= max_pending_txs);
        for (self.items[0..self.len]) |entry| {
            if (entry.id.eql(id)) return true;
        }
        assert(self.len <= self.items.len);
        return false;
    }

    /// Appends `(id, size)` if not already present and space remains; returns false on overflow.
    pub fn push(self: *PendingQueue, id: wire.TxId, size: u32, now_ms: u64) bool {
        assert(self.len <= max_pending_txs);
        if (self.contains(id)) return true;
        if (self.len >= max_pending_txs) return false;
        self.items[self.len] = .{ .id = id, .size = size, .ready_at_ms = now_ms };
        self.len += 1;
        assert(self.len <= max_pending_txs);
        return true;
    }

    /// Removes `id` preserving FIFO order of remaining entries.
    pub fn remove(self: *PendingQueue, id: wire.TxId) bool {
        assert(self.len <= max_pending_txs);
        for (0..self.len) |i| {
            if (self.items[i].id.eql(id)) {
                var j = i;
                while (j + 1 < self.len) : (j += 1) {
                    self.items[j] = self.items[j + 1];
                }
                self.len -= 1;
                assert(self.len < max_pending_txs);
                return true;
            }
        }
        return false;
    }

    /// Takes the oldest ready entry that fits under `max_outstanding_bytes` and is not already
    /// in flight. Stops at the first ready entry that exceeds the byte cap (anti-starvation).
    pub fn take_next_claim(
        self: *PendingQueue,
        now_ms: u64,
        asked_bytes: u64,
        requests: *const RequestTable,
    ) ?PendingEntry {
        assert(self.len <= max_pending_txs);
        for (0..self.len) |i| {
            const entry = self.items[i];
            if (entry.ready_at_ms > now_ms) continue;
            if (requests.contains(entry.id)) continue;
            if (asked_bytes +| entry.size > max_outstanding_bytes) return null;
            var j = i;
            while (j + 1 < self.len) : (j += 1) {
                self.items[j] = self.items[j + 1];
            }
            self.len -= 1;
            assert(self.len < max_pending_txs);
            return entry;
        }
        return null;
    }
};

/// One in-flight `GetTxs` request sent to the peer, with two-stage timeout tracking.
pub const InFlightRequest = struct {
    id: wire.TxId,
    size: u32,
    sent_ms: u64,
    deadline_ms: u64,
    gives_up_at_ms: u64,
    active: bool,
    reannounced: bool,
    reannounced_size: u32,
};

/// Bounded table of up to `MAX_SERVES` (16) outstanding `GetTxs` requests.
pub const RequestTable = struct {
    items: [wire.max_serves]InFlightRequest = undefined,
    len: u32 = 0,

    pub fn clear(self: *RequestTable) void {
        self.len = 0;
        assert(self.len == 0);
        assert(self.items.len == wire.max_serves);
    }

    pub fn contains(self: *const RequestTable, id: wire.TxId) bool {
        assert(self.len <= wire.max_serves);
        const found = self.find_index(id) != null;
        assert(!found or self.len > 0);
        return found;
    }

    pub fn find(self: *RequestTable, id: wire.TxId) ?*InFlightRequest {
        assert(self.len <= wire.max_serves);
        const idx = self.find_index(id) orelse return null;
        assert(idx < self.len);
        return &self.items[idx];
    }

    pub fn find_const(self: *const RequestTable, id: wire.TxId) ?*const InFlightRequest {
        assert(self.len <= wire.max_serves);
        const idx = self.find_index(id) orelse return null;
        assert(idx < self.len);
        return &self.items[idx];
    }

    pub fn outstanding_bytes(self: *const RequestTable) u64 {
        assert(self.len <= wire.max_serves);
        var total: u64 = 0;
        for (self.items[0..self.len]) |req| {
            total +|= req.size;
        }
        assert(self.len == 0 or total >= 0);
        return total;
    }

    /// Inserts a newly sent request and extends all active request deadlines per stock rules.
    pub fn insert_sent(self: *RequestTable, id: wire.TxId, size: u32, now_ms: u64) void {
        assert(self.len < wire.max_serves);
        assert(!self.contains(id));
        self.items[self.len] = .{
            .id = id,
            .size = size,
            .sent_ms = now_ms,
            .deadline_ms = now_ms,
            .gives_up_at_ms = 0,
            .active = true,
            .reannounced = false,
            .reannounced_size = 0,
        };
        self.len += 1;

        const bytes: u64 = self.outstanding_bytes() +| wire.have_sender_allowance_bytes;
        const transfer_ms: u64 = (bytes *| 1_000) / min_rate_bytes_per_sec;
        const span_ms: u64 = base_deadline_ms +| transfer_ms;
        for (self.items[0..self.len]) |*req| {
            if (!req.active) continue;
            const cap = req.sent_ms +| max_span_ms;
            const proposed = @max(req.deadline_ms, now_ms +| span_ms);
            req.deadline_ms = @min(proposed, cap);
        }
        assert(self.len <= wire.max_serves);
    }

    /// Removes `id` preserving request order and returns its entry if found.
    pub fn remove(self: *RequestTable, id: wire.TxId) ?InFlightRequest {
        assert(self.len <= wire.max_serves);
        const idx = self.find_index(id) orelse return null;
        const removed = self.items[idx];
        var j: usize = idx;
        while (j + 1 < self.len) : (j += 1) {
            self.items[j] = self.items[j + 1];
        }
        self.len -= 1;
        assert(self.len < wire.max_serves);
        return removed;
    }

    /// Earliest upcoming active deadline or late give-up timestamp across all requests.
    pub fn next_deadline_ms(self: *const RequestTable) ?u64 {
        assert(self.len <= wire.max_serves);
        var earliest: ?u64 = null;
        for (self.items[0..self.len]) |req| {
            const at = if (req.active) req.deadline_ms else req.gives_up_at_ms;
            earliest = if (earliest) |cur| @min(cur, at) else at;
        }
        assert(self.len == 0 or earliest != null);
        return earliest;
    }

    fn find_index(self: *const RequestTable, id: wire.TxId) ?usize {
        assert(self.len <= wire.max_serves);
        for (0..self.len) |i| {
            if (self.items[i].id.eql(id)) return i;
        }
        return null;
    }
};

/// Bounded FIFO queue of accepted peer `GetTxs` requests waiting to be written on Data stream.
pub const ServeQueue = struct {
    items: [wire.max_serves]wire.TxId = undefined,
    len: u32 = 0,

    pub fn clear(self: *ServeQueue) void {
        self.len = 0;
        assert(self.len == 0);
        assert(self.items.len == wire.max_serves);
    }

    pub fn contains(self: *const ServeQueue, id: wire.TxId) bool {
        assert(self.len <= wire.max_serves);
        for (self.items[0..self.len]) |entry| {
            if (entry.eql(id)) return true;
        }
        assert(self.len <= self.items.len);
        return false;
    }

    pub fn push(self: *ServeQueue, id: wire.TxId) void {
        assert(self.len < wire.max_serves);
        assert(!self.contains(id));
        self.items[self.len] = id;
        self.len += 1;
        assert(self.len <= wire.max_serves);
    }

    pub fn pop_front(self: *ServeQueue) ?wire.TxId {
        assert(self.len <= wire.max_serves);
        if (self.len == 0) return null;
        const first = self.items[0];
        var i: usize = 0;
        while (i + 1 < self.len) : (i += 1) {
            self.items[i] = self.items[i + 1];
        }
        self.len -= 1;
        assert(self.len < wire.max_serves);
        return first;
    }
};

/// Bounded FIFO queue of `NotFound` answers waiting to be written on State stream.
pub const NotFoundQueue = struct {
    items: [max_not_found_queue]wire.TxId = undefined,
    len: u32 = 0,

    pub fn clear(self: *NotFoundQueue) void {
        self.len = 0;
        assert(self.len == 0);
        assert(self.items.len == max_not_found_queue);
    }

    pub fn push(self: *NotFoundQueue, id: wire.TxId) bool {
        assert(self.len <= max_not_found_queue);
        if (self.len >= max_not_found_queue) return false;
        self.items[self.len] = id;
        self.len += 1;
        assert(self.len <= max_not_found_queue);
        return true;
    }

    pub fn pop_front(self: *NotFoundQueue) ?wire.TxId {
        assert(self.len <= max_not_found_queue);
        if (self.len == 0) return null;
        const first = self.items[0];
        var i: usize = 0;
        while (i + 1 < self.len) : (i += 1) {
            self.items[i] = self.items[i + 1];
        }
        self.len -= 1;
        assert(self.len < max_not_found_queue);
        return first;
    }
};

/// One verified candidate body awaiting host admission verdict.
pub const Submission = struct {
    waiter: u64,
    id: wire.TxId,
};

/// Bounded table of submissions awaiting `on_verdict`.
pub const SubmissionTable = struct {
    items: [wire.max_serves]Submission = undefined,
    len: u32 = 0,

    pub fn clear(self: *SubmissionTable) void {
        self.len = 0;
        assert(self.len == 0);
        assert(self.items.len == wire.max_serves);
    }

    pub fn contains_id(self: *const SubmissionTable, id: wire.TxId) bool {
        assert(self.len <= wire.max_serves);
        for (self.items[0..self.len]) |sub| {
            if (sub.id.eql(id)) return true;
        }
        assert(self.len <= self.items.len);
        return false;
    }

    pub fn insert(self: *SubmissionTable, waiter: u64, id: wire.TxId) void {
        assert(self.len < wire.max_serves);
        assert(waiter != 0);
        self.items[self.len] = .{ .waiter = waiter, .id = id };
        self.len += 1;
        assert(self.len <= wire.max_serves);
    }

    pub fn remove_waiter(self: *SubmissionTable, waiter: u64) ?Submission {
        assert(self.len <= wire.max_serves);
        for (0..self.len) |i| {
            if (self.items[i].waiter == waiter) {
                const sub = self.items[i];
                var j = i;
                while (j + 1 < self.len) : (j += 1) {
                    self.items[j] = self.items[j + 1];
                }
                self.len -= 1;
                assert(self.len < wire.max_serves);
                return sub;
            }
        }
        return null;
    }
};

/// One announced-to-peer entry (`sent == false` while queued for `Have`, `true` once sent).
pub const AnnouncedEntry = struct {
    id: wire.TxId,
    sent: bool,
    seq: u64,
};

/// Bounded set of transactions queued or sent to this peer, enforcing parent-before-child order.
pub const AnnouncedSet = struct {
    items: [max_announced_txs]AnnouncedEntry = undefined,
    len: u32 = 0,

    pub fn clear(self: *AnnouncedSet) void {
        self.len = 0;
        assert(self.len == 0);
        assert(self.items.len == max_announced_txs);
    }

    pub fn contains(self: *const AnnouncedSet, id: wire.TxId) bool {
        assert(self.len <= max_announced_txs);
        const found = self.find_index(id) != null;
        assert(!found or self.len > 0);
        return found;
    }

    pub fn is_sent(self: *const AnnouncedSet, id: wire.TxId) bool {
        assert(self.len <= max_announced_txs);
        const idx = self.find_index(id) orelse return false;
        assert(idx < self.len);
        return self.items[idx].sent;
    }

    pub fn queued_count(self: *const AnnouncedSet) u32 {
        assert(self.len <= max_announced_txs);
        var count: u32 = 0;
        for (self.items[0..self.len]) |entry| {
            if (!entry.sent) count += 1;
        }
        assert(count <= self.len);
        return count;
    }

    pub fn queue(self: *AnnouncedSet, id: wire.TxId, seq: u64) bool {
        assert(self.len <= max_announced_txs);
        if (self.contains(id)) return false;
        if (self.len >= max_announced_txs) return false;
        self.items[self.len] = .{ .id = id, .sent = false, .seq = seq };
        self.len += 1;
        assert(self.len <= max_announced_txs);
        return true;
    }

    pub fn remove(self: *AnnouncedSet, id: wire.TxId) void {
        assert(self.len <= max_announced_txs);
        const idx = self.find_index(id) orelse return;
        var j: usize = idx;
        while (j + 1 < self.len) : (j += 1) {
            self.items[j] = self.items[j + 1];
        }
        self.len -= 1;
        assert(self.len < max_announced_txs);
    }

    pub fn remove_if_queued(self: *AnnouncedSet, id: wire.TxId) void {
        assert(self.len <= max_announced_txs);
        const idx = self.find_index(id) orelse return;
        if (!self.items[idx].sent) self.remove(id);
        assert(self.len <= max_announced_txs);
    }

    /// Withdraws adverts for IDs that are no longer present in `pool` with exact `(txid, auth)`.
    pub fn retain_in_pool(self: *AnnouncedSet, pool: *const txpool.Pool) u32 {
        assert(self.len <= max_announced_txs);
        var write_idx: u32 = 0;
        var removed: u32 = 0;
        for (0..self.len) |i| {
            const entry = self.items[i];
            if (pool.contains_wtxid(entry.id.to_digest_ids())) {
                self.items[write_idx] = entry;
                write_idx += 1;
            } else {
                removed += 1;
            }
        }
        self.len = write_idx;
        assert(self.len <= max_announced_txs);
        return removed;
    }

    /// Takes up to `out.len` queued IDs that `pool` still holds, skipping any child whose direct
    /// unconfirmed parent is still queued and unsent so parents always precede children.
    pub fn take_have_batch(
        self: *AnnouncedSet,
        pool: *const txpool.Pool,
        out: []wire.HaveEntry,
    ) u32 {
        assert(self.len <= max_announced_txs);
        var taken: u32 = 0;
        var parents_buf: [max_parent_check][32]u8 = undefined;
        for (0..self.len) |i| {
            if (taken >= out.len) break;
            if (self.items[i].sent) continue;
            const id = self.items[i].id;
            const view = pool.get_by_wtxid(id.to_digest_ids()) orelse continue;
            if (view.raw.len == 0 or view.raw.len > wire.max_tx_bytes) continue;
            if (self.has_unsent_parent(pool, id.txid, &parents_buf)) continue;
            self.items[i].sent = true;
            out[taken] = .{ .id = id, .size = @intCast(view.raw.len) };
            taken += 1;
        }
        assert(taken <= out.len);
        return taken;
    }

    fn has_unsent_parent(
        self: *const AnnouncedSet,
        pool: *const txpool.Pool,
        txid: [32]u8,
        parents_buf: *[max_parent_check][32]u8,
    ) bool {
        const parents = pool.parents(txid, parents_buf) catch |err| switch (err) {
            error.NotFound => return false,
            error.BufferTooSmall => return true,
            else => return false,
        };
        for (parents) |parent_txid| {
            const pview = pool.get(parent_txid) orelse continue;
            const pid = wire.TxId.from_digest_ids(pview.ids);
            if (self.find_index(pid)) |pidx| {
                if (!self.items[pidx].sent) return true;
            }
        }
        assert(parents.len <= parents_buf.len);
        return false;
    }

    fn find_index(self: *const AnnouncedSet, id: wire.TxId) ?usize {
        assert(self.len <= max_announced_txs);
        for (0..self.len) |i| {
            if (self.items[i].id.eql(id)) return i;
        }
        return null;
    }
};

/// Bounded keyed short-ID skip set (oldest-evicted), mirroring stock Zakura `Known`.
pub const KnownEntry = struct {
    short_id: u64,
    seq: u64,
};

pub const KnownSet = struct {
    items: [max_known_shorts]KnownEntry = undefined,
    len: u32 = 0,
    cursor: u32 = 0,

    pub fn clear(self: *KnownSet) void {
        self.len = 0;
        self.cursor = 0;
        assert(self.len == 0);
        assert(self.cursor == 0);
    }

    pub fn contains(self: *const KnownSet, short_id: u64) bool {
        assert(self.len <= max_known_shorts);
        for (self.items[0..self.len]) |entry| {
            if (entry.short_id == short_id) return true;
        }
        assert(self.cursor < max_known_shorts);
        return false;
    }

    pub fn mark(self: *KnownSet, short_id: u64, seq: u64) void {
        assert(self.len <= max_known_shorts);
        assert(self.cursor < max_known_shorts);
        for (self.items[0..self.len]) |*entry| {
            if (entry.short_id == short_id) {
                entry.seq = @max(entry.seq, seq);
                return;
            }
        }
        if (self.len < max_known_shorts) {
            self.items[self.len] = .{ .short_id = short_id, .seq = seq };
            self.len += 1;
        } else {
            self.items[self.cursor] = .{ .short_id = short_id, .seq = seq };
            self.cursor = (self.cursor + 1) % max_known_shorts;
        }
        assert(self.len <= max_known_shorts);
    }

    pub fn forget(self: *KnownSet, short_id: u64) void {
        assert(self.len <= max_known_shorts);
        for (0..self.len) |i| {
            if (self.items[i].short_id == short_id) {
                self.items[i] = self.items[self.len - 1];
                self.len -= 1;
                if (self.cursor >= self.len and self.len > 0) self.cursor = 0;
                assert(self.len < max_known_shorts);
                return;
            }
        }
    }
};

/// Bounded ring of exact `TxId`s (used for tried-by-peer and tip-scoped rejection caches).
pub fn IdRing(comptime cap: u32) type {
    comptime assert(cap > 0);
    return struct {
        const Self = @This();
        items: [cap]wire.TxId = undefined,
        len: u32 = 0,
        cursor: u32 = 0,

        pub fn clear(self: *Self) void {
            self.len = 0;
            self.cursor = 0;
            assert(self.len == 0);
            assert(self.cursor == 0);
        }

        pub fn contains(self: *const Self, id: wire.TxId) bool {
            assert(self.len <= cap);
            for (self.items[0..self.len]) |entry| {
                if (entry.eql(id)) return true;
            }
            assert(self.cursor < cap);
            return false;
        }

        pub fn insert(self: *Self, id: wire.TxId) void {
            assert(self.len <= cap);
            assert(self.cursor < cap);
            if (self.contains(id)) return;
            if (self.len < cap) {
                self.items[self.len] = id;
                self.len += 1;
            } else {
                self.items[self.cursor] = id;
                self.cursor = (self.cursor + 1) % cap;
            }
            assert(self.len <= cap);
        }

        pub fn remove(self: *Self, id: wire.TxId) void {
            assert(self.len <= cap);
            for (0..self.len) |i| {
                if (self.items[i].eql(id)) {
                    self.items[i] = self.items[self.len - 1];
                    self.len -= 1;
                    if (self.cursor >= self.len and self.len > 0) self.cursor = 0;
                    assert(self.len < cap);
                    return;
                }
            }
        }
    };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "v2_relay_state: RequestTable deadline extension and max_span cap" {
    var reqs: RequestTable = .{};
    reqs.clear();
    const id1 = wire.TxId.from_legacy(@splat(1));
    const id2 = wire.TxId.from_legacy(@splat(2));

    reqs.insert_sent(id1, 100_000, 1_000);
    // bytes = 100_000 + 524_288 = 624_288 -> transfer = 6_242ms -> span = 14_242ms
    const r1 = reqs.find_const(id1).?;
    try testing.expectEqual(@as(u64, 15_242), r1.deadline_ms);

    // Adding a second large request later extends id1's deadline, capped at sent + max_span_ms.
    reqs.insert_sent(id2, wire.max_tx_bytes, 100_000);
    try testing.expectEqual(@as(u64, 1_000 + max_span_ms), reqs.find_const(id1).?.deadline_ms);
    try testing.expect(reqs.find_const(id2).?.deadline_ms > 100_000 + base_deadline_ms);
    try testing.expect(reqs.remove(id1) != null);
    try testing.expectEqual(@as(u32, 1), reqs.len);
}

test "v2_relay_state: PendingQueue respects max_outstanding_bytes anti-starvation" {
    var pending: PendingQueue = .{};
    pending.clear();
    var reqs: RequestTable = .{};
    reqs.clear();
    const big = wire.TxId.from_legacy(@splat(0xaa));
    const small = wire.TxId.from_legacy(@splat(0xbb));
    try testing.expect(pending.push(big, wire.max_tx_bytes, 100));
    try testing.expect(pending.push(small, 500, 100));

    // When 9_000_000 bytes are already asked, `big` (2_000_000) exceeds 10_000_000, so `small`
    // must NOT jump ahead of `big`.
    const expected_null: ?PendingEntry = null;
    try testing.expectEqual(expected_null, pending.take_next_claim(100, 9_000_000, &reqs));
    const claimed = pending.take_next_claim(100, 8_000_000, &reqs).?;
    try testing.expect(claimed.id.eql(big));
    const claimed2 = pending.take_next_claim(100, 8_000_000, &reqs).?;
    try testing.expect(claimed2.id.eql(small));
}

test "v2_relay_state: KnownSet and IdRing dedup and wrap cleanly" {
    var known: KnownSet = .{};
    known.clear();
    known.mark(0x1234, 1);
    try testing.expect(known.contains(0x1234));
    known.forget(0x1234);
    try testing.expect(!known.contains(0x1234));

    var ring: IdRing(4) = .{};
    ring.clear();
    for (0..6) |i| {
        ring.insert(wire.TxId.from_legacy(@splat(@intCast(i + 1))));
    }
    try testing.expectEqual(@as(u32, 4), ring.len);
    try testing.expect(!ring.contains(wire.TxId.from_legacy(@splat(1))));
    try testing.expect(ring.contains(wire.TxId.from_legacy(@splat(6))));
}
