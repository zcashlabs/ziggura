//! Pure, bounded legacy Zcash P2P transaction relay state machine for `inv`, `getdata`,
//! `notfound`, `tx`, `mempool`, and ZIP 239 `MSG_WTX` (`wtx`) inventory exchange.
//!
//! Design and safety invariants:
//! - Strictly bounded per-peer fixed-capacity arrays: zero heap allocation, zero recursion, zero
//!   networking I/O, and zero automatic admission of untrusted transactions.
//! - Read-only `txpool.Pool`, optional `tx_lookup.QueryIndex`, and optional `catalog.Catalog`
//!   (`*const` pointers in `Context`): inbound `"tx"` frames are decoded, checked for coinbase
//!   prohibition, matched against pending `MSG_TX` / `MSG_WTX` requests, and emitted as an
//!   untrusted `CandidateTx` event for the caller's separate validation and admission service.
//! - Full ZIP 239 separation between `v1..v4` (`MSG_TX`, 32-byte `txid`) and `v5..v7` (`MSG_WTX`,
//!   64-byte `txid || auth_digest`): rejects mismatched `auth_digest` (witness malleation),
//!   version/type mismatches, unexpected hashes, pre-ZIP-239 `MSG_WTX`, pre-NU5 v5+ relay, and
//!   pre-NU8 v7 relay when `allow_v7_relay == false`.
//! - Inbound inventory payloads (`inv`, `getdata`, `notfound`) are fully validated in O(1) space
//!   via `wire.validate_inventory` before mutating peer state, then streamed with bounded queue
//!   backpressure (`max_pending_requests`, `max_serve_items`, `max_announce_queue`).
//!
//! Provenance and licensing of protocol rules and constants:
//! - Legacy P2P message framing (`inv`, `getdata`, `notfound`, `tx`, `mempool`), BIP 35 mempool,
//!   ZIP 239 `MSG_WTX` (type 5, protocol version 170,014), and ZIP 248/273/280 NU8 v7 digests:
//!   Zcash Protocol Specification & Zcash ZIPs (Electric Coin Company, CC-BY-SA-4.0 / MIT).
//! - Per-peer request timeout (`20s`), consolidated trailing `notfound` after `tx` batches, empty
//!   `inv` reply to empty `mempool`, and tx-inventory batch caps: stock Zakura / Zebra P2P
//!   behavior (`zakura-network/src/{constants.rs,peer/connection.rs}`, MIT OR Apache-2.0).
//! - Local wire, pool, and lookup integration: `src/wire/legacy.zig`,
//!   `src/p2p/legacy/peer.zig`, `src/mempool/pool.zig`,
//!   `src/storage/transactions/lookup.zig`, `src/storage/catalog.zig`,
//!   `src/chain/transaction.zig`, `src/chain/digest.zig`,
//!   `src/state/v7/bridge.zig`, `src/p2p/legacy/tx_relay_v7.zig`.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const wire = @import("../../wire/root.zig").legacy;
const peer = @import("peer.zig");
const txpool = @import("../../mempool/root.zig").pool;
const tx_lookup = @import("../../storage/root.zig").tx_query;
const catalog = @import("../../storage/root.zig").catalog;
const bridge = @import("../../state/root.zig").v7_bridge;
const v7_relay = @import("tx_relay_v7.zig");

/// Explicit fail-closed error set for per-peer transaction relay handling.
pub const Error = wire.Error || tx_lookup.Error || error{
    UnexpectedLength,
    TimeReversed,
    ResponseInProgress,
    MempoolRequestPending,
    AnnounceQueueFull,
    InvalidTransaction,
    CoinbaseTransaction,
    UnsupportedTxVersion,
    AuthDigestMismatch,
    TxVersionMismatch,
    HashMismatch,
    UnsolicitedTransaction,
};

/// Default Zakura per-peer request timeout in milliseconds (`REQUEST_TIMEOUT = 20s`).
pub const default_request_timeout_ms: u64 = 20_000;

/// Maximum concurrent in-flight transaction `getdata` requests tracked per peer.
pub const max_pending_requests: u32 = 64;

/// Maximum transaction items requested in one outbound `getdata` message.
pub const max_getdata_batch: u32 = 64;

/// Maximum transaction items accepted per inbound `getdata` serving batch (matches `sync.zig`).
pub const max_serve_items: u32 = 128;

/// Maximum outbound transaction announcements buffered per peer before backpressure.
pub const max_announce_queue: u32 = 128;

/// Maximum transaction inventory items emitted in one outbound `inv` / `mempool` reply.
pub const max_inv_send: u32 = 256;

/// Bounded per-peer deduplication ring of recently announced/received transaction IDs.
pub const max_known_ring: u32 = 256;

/// Bounded per-peer cache of exact rejected `TxId`s (keyed by full `WtxId` for v5+ per ZIP 239).
pub const max_rejected_ring: u32 = 64;

/// Minimum caller output buffer size guaranteed to hold any encoded `inv`/`getdata`/`notfound`.
pub const min_response_buffer_bytes: u32 = 3 + max_inv_send * wire.inv_wtx_entry_bytes;

comptime {
    assert(max_getdata_batch <= max_pending_requests);
    assert(max_pending_requests <= wire.inventory_items_max);
    assert(max_serve_items <= wire.inventory_items_max);
    assert(max_announce_queue <= max_inv_send);
    assert(max_inv_send <= wire.inventory_items_max);
    assert(min_response_buffer_bytes == 3 + 256 * 68);
    assert(min_response_buffer_bytes <= wire.payload_bytes_max);
}

/// Canonical unmined/relayed transaction identifier separating legacy `v1..v4` and ZIP 239 `v5+`.
pub const TxId = union(enum) {
    legacy: c.Hash,
    witnessed: wire.WtxId,

    pub fn txid(self: TxId) c.Hash {
        comptime assert(@sizeOf(c.Hash) == 32);
        const h = switch (self) {
            .legacy => |id| id,
            .witnessed => |w| w.txid,
        };
        assert(h.len == 32);
        return h;
    }

    pub fn eql(self: TxId, other: TxId) bool {
        comptime assert(@sizeOf(wire.WtxId) == 64);
        return switch (self) {
            .legacy => |a| switch (other) {
                .legacy => |b| std.mem.eql(u8, &a, &b),
                .witnessed => false,
            },
            .witnessed => |a| switch (other) {
                .legacy => false,
                .witnessed => |b| std.mem.eql(u8, &a.txid, &b.txid) and
                    std.mem.eql(u8, &a.auth_digest, &b.auth_digest),
            },
        };
    }

    pub fn to_inventory(self: TxId) wire.InventoryItem {
        comptime assert(@intFromEnum(wire.InventoryType.tx) == 1);
        comptime assert(@intFromEnum(wire.InventoryType.wtx) == 5);
        return switch (self) {
            .legacy => |id| .{ .tx = id },
            .witnessed => |w| .{ .wtx = w },
        };
    }

    pub fn from_inventory(item: wire.InventoryItem) ?TxId {
        comptime assert(std.meta.fields(wire.InventoryType).len == 4);
        return switch (item) {
            .tx => |id| .{ .legacy = id },
            .wtx => |w| .{ .witnessed = w },
            .block, .filtered_block => null,
        };
    }

    pub fn from_decoded(t: *const tx.Tx, ids: digest.Ids) TxId {
        assert(t.version >= 1 and t.version <= 6);
        assert(t.raw.len > 0);
        if (t.version <= 4) return .{ .legacy = ids.txid };
        return .{ .witnessed = .{ .txid = ids.txid, .auth_digest = ids.auth } };
    }

    pub fn from_ledger_tx(t: *const bridge.LedgerTx) TxId {
        const ver = t.version();
        const ids = t.ids();
        assert(ver >= 1 and ver <= 7);
        assert(t.raw_bytes().len > 0);
        if (ver <= 4) return .{ .legacy = ids.txid };
        return .{ .witnessed = .{ .txid = ids.txid, .auth_digest = ids.auth } };
    }

    pub fn from_v7(t: *const bridge.V7Tx) TxId {
        assert(t.view.version == 7);
        assert(t.view.raw.len > 0);
        return .{ .witnessed = .{ .txid = t.tx_ids.txid, .auth_digest = t.tx_ids.auth } };
    }

    pub fn from_pool_entry(entry: *const txpool.EntryView) TxId {
        assert(entry.version >= 1 and entry.version <= 7);
        assert(entry.raw.len > 0);
        if (entry.version <= 4) return .{ .legacy = entry.ids.txid };
        return .{ .witnessed = .{ .txid = entry.ids.txid, .auth_digest = entry.ids.auth } };
    }
};

/// Per-peer transaction relay configuration and negotiated feature gates.
pub const Config = struct {
    limits: wire.Limits = .{},
    /// True once NU5+ is active (ZIP 239: before NU5, MUST NOT advertise/fetch/serve v5+ txs).
    allow_v5_relay: bool = true,
    /// True once NU8+ v7 relay is permitted (requires `wtx_enabled()` as well).
    allow_v7_relay: bool = true,
    /// Mirrors the remote peer's BIP 37 `version.relay` flag (false suppresses outbound `inv`).
    peer_relay: bool = true,
    /// Fail-closed default: reject unsolicited `"tx"` messages unless explicitly enabled.
    allow_unsolicited_tx: bool = false,
    /// Bound on unsolicited candidate transactions accepted when `allow_unsolicited_tx == true`.
    max_unsolicited_txs: u32 = 8,
    /// When false (Zakura `UnminedTxId` default), `MSG_TX` only serves `v1..v4` transactions.
    /// When true, `MSG_TX` may also serve confirmed `v5+` transactions from `tx_lookup`.
    serve_v5_on_msg_tx: bool = false,
    /// Request timeout for pending `getdata` and `mempool` queries in milliseconds.
    request_timeout_ms: u64 = default_request_timeout_ms,
};

/// Read-only node state passed into relay operations. `tx_relay` never mutates any of these.
pub const Context = struct {
    pool: *const txpool.Pool,
    tx_index: ?*const tx_lookup.QueryIndex = null,
    cat: ?*const catalog.Catalog = null,
};

/// Untrusted candidate transaction decoded from an inbound `"tx"` frame.
/// `raw` borrows directly from the inbound frame payload; caller must validate before admitting.
pub const CandidateTx = struct {
    id: TxId,
    ids: digest.Ids,
    version: u32,
    raw: []const u8,
    solicited: bool,
};

/// Result of handling one inbound peer message through `Peer.on_message`.
pub const Outcome = struct {
    response: ?peer.Message = null,
    candidate_tx: ?CandidateTx = null,
    handled: bool = true,
    has_blocks: bool = false,
    has_more_outbound: bool = false,
    matched_notfound: u32 = 0,
};

/// Result of advancing the per-peer relay clock via `Peer.tick`.
pub const TickReport = struct {
    expired_requests: u32 = 0,
    expired_copied: u32 = 0,
    mempool_timed_out: bool = false,
};

/// Read-only per-peer counters for observability, misbehavior scoring, and tests.
pub const Stats = struct {
    invs_received: u32 = 0,
    getdata_received: u32 = 0,
    mempool_received: u32 = 0,
    txs_received: u32 = 0,
    txs_served: u32 = 0,
    notfound_sent: u32 = 0,
    notfound_matched: u32 = 0,
    notfound_unexpected: u32 = 0,
    invs_sent: u32 = 0,
    hash_mismatches: u32 = 0,
    unsolicited_rejected: u32 = 0,
    request_timeouts: u32 = 0,
    mempool_timeouts: u32 = 0,
    backpressure_drops: u32 = 0,
    truncated_serve_items: u32 = 0,
    announce_drops: u32 = 0,
};

const PendingRequest = struct {
    id: TxId,
    requested_at_ms: u64,
    deadline_ms: u64,
};

const InvCursor = struct {
    payload: []const u8,
    offset: u32,
    remaining: u32,
    allow_wtx: bool,

    fn init(payload: []const u8, count: u32, allow_wtx: bool) InvCursor {
        const res = wire.read_compact_size(payload) catch unreachable;
        assert(res.value == count);
        assert(res.consumed <= payload.len);
        return .{
            .payload = payload,
            .offset = res.consumed,
            .remaining = count,
            .allow_wtx = allow_wtx,
        };
    }

    fn next(self: *InvCursor) ?wire.InventoryItem {
        if (self.remaining == 0) return null;
        assert(self.offset + wire.inv_hash_entry_bytes <= self.payload.len);
        const raw_type = std.mem.readInt(u32, self.payload[self.offset..][0..4], .little);
        const kind: wire.InventoryType = @enumFromInt(raw_type);
        self.offset += wire.inv_type_bytes;
        self.remaining -= 1;
        return switch (kind) {
            .tx => blk: {
                const h = self.payload[self.offset..][0..32].*;
                self.offset += 32;
                break :blk .{ .tx = h };
            },
            .block => blk: {
                const h = self.payload[self.offset..][0..32].*;
                self.offset += 32;
                break :blk .{ .block = h };
            },
            .filtered_block => blk: {
                const h = self.payload[self.offset..][0..32].*;
                self.offset += 32;
                break :blk .{ .filtered_block = h };
            },
            .wtx => blk: {
                assert(self.allow_wtx);
                const id = self.payload[self.offset..][0..32].*;
                const auth = self.payload[self.offset + 32 ..][0..32].*;
                self.offset += 64;
                break :blk .{ .wtx = .{ .txid = id, .auth_digest = auth } };
            },
        };
    }
};

/// Allow four unrequested transaction IDs per peer. Stock Zakura queues at most
/// five downloads from one peer. A timer alone can overflow its queue after a stall.
/// A request releases one slot after a short interval for validating the reply.
/// Peers that already have a transaction may ignore it. Expire those slots too.
const Allowance = struct {
    const capacity: u32 = 4;
    const interval_ms: u64 = 250;
    const timeout_ms: u64 = 10_000;

    const Slot = struct {
        item: ?TxId = null,
        available_at: u64 = 0,
    };
    slots: [capacity]Slot = @splat(.{}),

    fn available(self: *const Allowance, now: u64) u32 {
        var count: u32 = 0;
        for (&self.slots) |*s| count += @intFromBool(s.available_at <= now);
        assert(count <= capacity);
        comptime assert(interval_ms < timeout_ms);
        return count;
    }

    fn reserve(self: *Allowance, id: TxId, now: u64) void {
        assert(self.available(now) > 0);
        for (&self.slots) |*s| {
            if (s.available_at > now) continue;
            s.* = .{ .item = id, .available_at = now +| timeout_ms };
            assert(s.available_at >= now);
            return;
        }
        unreachable;
    }

    fn observed(self: *Allowance, id: TxId, now: u64) void {
        assert(self.slots.len == capacity);
        for (&self.slots) |*s| {
            const item = s.item orelse continue;
            if (!item.eql(id)) continue;
            s.item = null;
            // A late request cannot extend an existing reservation.
            s.available_at = @min(s.available_at, now +| interval_ms);
            assert(s.available_at <= now +| interval_ms);
            return;
        }
    }
};

/// Bounded per-peer legacy P2P transaction relay state machine.
pub const Peer = struct {
    config: Config,
    last_ms: u64 = 0,

    pending: [max_pending_requests]PendingRequest = undefined,
    pending_count: u32 = 0,

    mempool_pending: bool = false,
    mempool_deadline_ms: u64 = 0,

    serve_items: [max_serve_items]TxId = undefined,
    serve_count: u32 = 0,
    serve_cursor: u32 = 0,
    serve_missing: [max_serve_items]TxId = undefined,
    serve_missing_count: u32 = 0,

    announce_queue: [max_announce_queue]TxId = undefined,
    announce_count: u32 = 0,
    allowance: Allowance = .{},

    known_ring: [max_known_ring]TxId = undefined,
    known_len: u32 = 0,
    known_cursor: u32 = 0,

    rejected_ring: [max_rejected_ring]TxId = undefined,
    rejected_len: u32 = 0,
    rejected_cursor: u32 = 0,

    unsolicited_count: u32 = 0,
    stats: Stats = .{},

    pub fn init(config: Config) Peer {
        config.limits.assert_valid();
        assert(config.request_timeout_ms > 0);
        return .{ .config = config };
    }

    pub fn wtx_enabled(self: *const Peer) bool {
        self.config.limits.assert_valid();
        assert(self.config.request_timeout_ms > 0);
        return self.config.limits.allow_wtx and self.config.allow_v5_relay;
    }

    pub fn v7_enabled(self: *const Peer) bool {
        self.config.limits.assert_valid();
        assert(self.config.request_timeout_ms > 0);
        return self.wtx_enabled() and self.config.allow_v7_relay;
    }

    fn version_relay_allowed(self: *const Peer, version: u32) bool {
        const wtx = self.wtx_enabled();
        const v7_ok = self.v7_enabled();
        assert(!v7_ok or wtx);
        assert(self.pending_count <= max_pending_requests);
        return v7_relay.version_allowed(version, wtx, v7_ok);
    }

    pub fn has_pending_outbound(self: *const Peer) bool {
        assert(self.serve_cursor <= self.serve_count);
        assert(self.announce_count <= max_announce_queue);
        return self.serve_cursor < self.serve_count or
            self.serve_missing_count > 0 or
            self.announce_count > 0;
    }

    pub fn is_pending(self: *const Peer, id: TxId) bool {
        assert(self.pending_count <= max_pending_requests);
        const found = self.find_pending_exact(id) != null;
        assert(!found or self.pending_count > 0);
        return found;
    }

    /// Records an exact `TxId` rejected by the caller's separate validation/admission service.
    /// Per ZIP 239, rejecting `(txid, bad_auth)` does not block later fetching `(txid, good_auth)`.
    pub fn record_rejected(self: *Peer, id: TxId) void {
        assert(self.rejected_len <= max_rejected_ring);
        assert(self.rejected_cursor < max_rejected_ring);
        if (self.is_rejected(id)) return;
        self.rejected_ring[self.rejected_cursor] = id;
        self.rejected_cursor = (self.rejected_cursor + 1) % max_rejected_ring;
        if (self.rejected_len < max_rejected_ring) self.rejected_len += 1;
        assert(self.is_rejected(id));
    }

    /// Initiates an outbound BIP 35 `"mempool"` query if none is already pending.
    pub fn request_mempool(self: *Peer, now_ms: u64) Error!peer.Message {
        try self.advance_clock(now_ms);
        if (self.mempool_pending) return error.MempoolRequestPending;
        self.mempool_pending = true;
        self.mempool_deadline_ms = now_ms +| self.config.request_timeout_ms;
        assert(self.mempool_deadline_ms >= now_ms);
        assert(self.mempool_pending);
        return .{ .command = "mempool", .payload = "" };
    }

    /// Queues a local transaction ID for outbound `"inv"` announcement to this peer.
    /// Returns false if skipped (peer opted out, ZIP 239 ineligible, or already known/queued).
    pub fn queue_announcement(self: *Peer, id: TxId) Error!bool {
        assert(self.announce_count <= max_announce_queue);
        if (!self.config.peer_relay) return false;
        if (id == .witnessed and !self.wtx_enabled()) return false;
        if (self.is_known_by_peer(id)) return false;
        if (self.is_queued_announce(id)) return false;
        if (self.announce_count >= max_announce_queue) {
            self.stats.announce_drops +|= 1;
            return error.AnnounceQueueFull;
        }
        self.announce_queue[self.announce_count] = id;
        self.announce_count += 1;
        assert(self.announce_count <= max_announce_queue);
        return true;
    }

    /// Advances the per-peer clock, pruning timed-out pending `getdata` and `mempool` requests.
    /// Expired `TxId`s are copied into `expired_out` when provided so the caller can retry them.
    pub fn tick(self: *Peer, now_ms: u64, expired_out: ?[]TxId) Error!TickReport {
        try self.advance_clock(now_ms);
        var report: TickReport = .{};

        if (self.mempool_pending and now_ms >= self.mempool_deadline_ms) {
            self.mempool_pending = false;
            self.stats.mempool_timeouts +|= 1;
            report.mempool_timed_out = true;
        }

        var write_idx: u32 = 0;
        for (0..self.pending_count) |i| {
            const req = self.pending[i];
            if (now_ms >= req.deadline_ms) {
                report.expired_requests += 1;
                self.stats.request_timeouts +|= 1;
                if (expired_out) |buf| {
                    if (report.expired_copied < buf.len) {
                        buf[report.expired_copied] = req.id;
                        report.expired_copied += 1;
                    }
                }
            } else {
                self.pending[write_idx] = req;
                write_idx += 1;
            }
        }
        self.pending_count = write_idx;
        assert(self.pending_count <= max_pending_requests);
        assert(report.expired_copied <= report.expired_requests);
        return report;
    }

    /// Processes one inbound decoded legacy P2P message (`inv`, `getdata`, `notfound`, `tx`,
    /// `mempool`). Returns `Outcome{ .handled = false }` for unrelated commands (e.g. `headers`).
    pub fn on_message(
        self: *Peer,
        ctx: Context,
        msg: peer.Message,
        now_ms: u64,
        out: []u8,
    ) Error!Outcome {
        try self.advance_clock(now_ms);
        assert(msg.command.len <= wire.command_bytes);
        assert(out.len <= wire.payload_bytes_max or out.len > 0);

        if (std.mem.eql(u8, msg.command, "inv")) {
            return self.handle_inv(ctx, msg.payload, now_ms, out);
        }
        if (std.mem.eql(u8, msg.command, "getdata")) {
            return self.handle_getdata(ctx, msg.payload, out);
        }
        if (std.mem.eql(u8, msg.command, "notfound")) {
            return self.handle_notfound(msg.payload);
        }
        if (std.mem.eql(u8, msg.command, "tx")) {
            return self.handle_tx(ctx, msg.payload);
        }
        if (std.mem.eql(u8, msg.command, "mempool")) {
            return self.handle_mempool(ctx, msg.payload, out);
        }
        return .{ .handled = false, .has_more_outbound = self.has_pending_outbound() };
    }

    /// Pulls the next outbound message (`"tx"`, trailing consolidated `"notfound"`, or batched
    /// `"inv"` announcement). `"tx"` payloads borrow directly from `ctx.pool` or `ctx.cat`.
    pub fn next_outbound(self: *Peer, ctx: Context, out: []u8) Error!?peer.Message {
        assert(self.serve_cursor <= self.serve_count);
        assert(self.serve_missing_count <= max_serve_items);

        while (self.serve_cursor < self.serve_count) {
            const id = self.serve_items[self.serve_cursor];
            self.serve_cursor += 1;
            self.allowance.observed(id, self.last_ms);
            if (try self.lookup_servable(ctx, id)) |raw_tx| {
                self.stats.txs_served +|= 1;
                self.remember_known(id);
                return .{ .command = "tx", .payload = raw_tx };
            }
            assert(self.serve_missing_count < max_serve_items);
            self.serve_missing[self.serve_missing_count] = id;
            self.serve_missing_count += 1;
        }

        if (self.serve_missing_count > 0) {
            const payload = try self.encode_missing_notfound(out);
            self.stats.notfound_sent +|= 1;
            return .{ .command = "notfound", .payload = payload };
        }

        if (self.announce_count > 0 and self.allowance.available(self.last_ms) != 0) {
            return try self.flush_announcements(out);
        }
        return null;
    }

    fn handle_inv(
        self: *Peer,
        ctx: Context,
        payload: []const u8,
        now_ms: u64,
        out: []u8,
    ) Error!Outcome {
        const count = try wire.validate_inventory(payload, self.config.limits);
        self.stats.invs_received +|= 1;

        var cursor = InvCursor.init(payload, count, self.config.limits.allow_wtx);
        var batch: [max_getdata_batch]wire.InventoryItem = undefined;
        var batch_len: u32 = 0;
        var has_blocks = false;
        var saw_non_tx = false;

        while (cursor.next()) |item| {
            switch (item) {
                .block => {
                    has_blocks = true;
                    saw_non_tx = true;
                },
                .filtered_block => saw_non_tx = true,
                .tx, .wtx => {
                    const id = TxId.from_inventory(item).?;
                    if (id == .witnessed and !self.wtx_enabled()) continue;
                    self.allowance.observed(id, now_ms);
                    self.remember_known(id);
                    if (self.should_skip_fetch(ctx, id)) continue;
                    if (self.pending_count >= max_pending_requests or
                        batch_len >= max_getdata_batch)
                    {
                        self.stats.backpressure_drops +|= 1;
                        continue;
                    }
                    self.pending[self.pending_count] = .{
                        .id = id,
                        .requested_at_ms = now_ms,
                        .deadline_ms = now_ms +| self.config.request_timeout_ms,
                    };
                    self.pending_count += 1;
                    batch[batch_len] = item;
                    batch_len += 1;
                },
            }
        }
        assert(cursor.remaining == 0);
        if (self.mempool_pending and !saw_non_tx) self.mempool_pending = false;

        var response: ?peer.Message = null;
        if (batch_len > 0) {
            const encoded = try wire.write_inventory(
                out,
                batch[0..batch_len],
                self.config.limits,
            );
            response = .{ .command = "getdata", .payload = encoded };
        }
        assert(self.pending_count <= max_pending_requests);
        return .{
            .response = response,
            .has_blocks = has_blocks,
            .has_more_outbound = self.has_pending_outbound(),
        };
    }

    fn handle_getdata(
        self: *Peer,
        ctx: Context,
        payload: []const u8,
        out: []u8,
    ) Error!Outcome {
        const count = try wire.validate_inventory(payload, self.config.limits);
        if (self.serve_cursor < self.serve_count or self.serve_missing_count > 0) {
            return error.ResponseInProgress;
        }
        self.stats.getdata_received +|= 1;
        self.serve_count = 0;
        self.serve_cursor = 0;
        self.serve_missing_count = 0;

        var cursor = InvCursor.init(payload, count, self.config.limits.allow_wtx);
        var has_blocks = false;
        while (cursor.next()) |item| {
            switch (item) {
                .block, .filtered_block => has_blocks = true,
                .tx, .wtx => {
                    const id = TxId.from_inventory(item).?;
                    if (self.serve_count >= max_serve_items) {
                        self.stats.truncated_serve_items +|= 1;
                        continue;
                    }
                    self.serve_items[self.serve_count] = id;
                    self.serve_count += 1;
                },
            }
        }
        assert(cursor.remaining == 0);
        assert(self.serve_count <= max_serve_items);
        const first = try self.next_outbound(ctx, out);
        return .{
            .response = first,
            .has_blocks = has_blocks,
            .has_more_outbound = self.has_pending_outbound(),
        };
    }

    fn handle_notfound(self: *Peer, payload: []const u8) Error!Outcome {
        const count = try wire.validate_inventory(payload, self.config.limits);
        var cursor = InvCursor.init(payload, count, self.config.limits.allow_wtx);
        var matched: u32 = 0;
        var has_blocks = false;

        while (cursor.next()) |item| {
            switch (item) {
                .block, .filtered_block => {
                    has_blocks = true;
                    self.stats.notfound_unexpected +|= 1;
                },
                .tx, .wtx => {
                    const id = TxId.from_inventory(item).?;
                    if (self.remove_pending_exact(id)) {
                        matched += 1;
                        self.stats.notfound_matched +|= 1;
                    } else {
                        self.stats.notfound_unexpected +|= 1;
                    }
                },
            }
        }
        assert(cursor.remaining == 0);
        assert(self.pending_count <= max_pending_requests);
        return .{
            .has_blocks = has_blocks,
            .has_more_outbound = self.has_pending_outbound(),
            .matched_notfound = matched,
        };
    }

    fn handle_tx(self: *Peer, ctx: Context, payload: []const u8) Error!Outcome {
        if (payload.len == 0 or payload.len > self.config.limits.payload_bytes_max) {
            return error.InvalidTransaction;
        }
        const decoded = v7_relay.decode_tx(payload) catch return error.InvalidTransaction;
        if (decoded.is_coinbase) return error.CoinbaseTransaction;
        if (!self.version_relay_allowed(decoded.version)) return error.UnsupportedTxVersion;

        const ids = decoded.ids;
        const actual_id: TxId = if (decoded.version <= 4)
            .{ .legacy = ids.txid }
        else
            .{ .witnessed = .{ .txid = ids.txid, .auth_digest = ids.auth } };
        assert(decoded.version >= 1 and decoded.version <= 7);
        assert(!decoded.is_coinbase);

        if (self.remove_pending_exact(actual_id)) {
            self.remember_known(actual_id);
            self.stats.txs_received +|= 1;
            return .{
                .candidate_tx = .{
                    .id = actual_id,
                    .ids = ids,
                    .version = decoded.version,
                    .raw = payload,
                    .solicited = true,
                },
                .has_more_outbound = self.has_pending_outbound(),
            };
        }

        if (self.find_pending_by_txid(ids.txid)) |pending_idx| {
            self.stats.hash_mismatches +|= 1;
            const expected = self.pending[pending_idx].id;
            if (expected == .witnessed and actual_id == .witnessed) {
                return error.AuthDigestMismatch;
            }
            return error.TxVersionMismatch;
        }

        if (self.pending_count > 0) {
            self.stats.hash_mismatches +|= 1;
            return error.HashMismatch;
        }
        return self.handle_unsolicited_tx(ctx, actual_id, ids, decoded.version, payload);
    }

    fn handle_unsolicited_tx(
        self: *Peer,
        ctx: Context,
        id: TxId,
        ids: digest.Ids,
        version: u32,
        payload: []const u8,
    ) Error!Outcome {
        assert(self.pending_count == 0);
        if (!self.config.allow_unsolicited_tx or
            self.unsolicited_count >= self.config.max_unsolicited_txs)
        {
            self.stats.unsolicited_rejected +|= 1;
            return error.UnsolicitedTransaction;
        }
        self.remember_known(id);
        if (self.already_known_locally(ctx, id) or self.is_rejected(id)) {
            return .{ .has_more_outbound = self.has_pending_outbound() };
        }
        self.unsolicited_count += 1;
        self.stats.txs_received +|= 1;
        assert(self.unsolicited_count <= self.config.max_unsolicited_txs);
        return .{
            .candidate_tx = .{
                .id = id,
                .ids = ids,
                .version = version,
                .raw = payload,
                .solicited = false,
            },
            .has_more_outbound = self.has_pending_outbound(),
        };
    }

    fn handle_mempool(
        self: *Peer,
        ctx: Context,
        payload: []const u8,
        out: []u8,
    ) Error!Outcome {
        if (payload.len != 0) return error.UnexpectedLength;
        self.stats.mempool_received +|= 1;

        var items: [max_inv_send]wire.InventoryItem = undefined;
        const count = self.collect_mempool_inv(ctx.pool, &items);
        const encoded = try wire.write_inventory(out, items[0..count], self.config.limits);
        self.stats.invs_sent +|= 1;
        assert(count <= max_inv_send);
        assert(encoded.len <= out.len);
        return .{
            .response = .{ .command = "inv", .payload = encoded },
            .has_more_outbound = self.has_pending_outbound(),
        };
    }

    fn collect_mempool_inv(
        self: *Peer,
        pool: *const txpool.Pool,
        out_items: *[max_inv_send]wire.InventoryItem,
    ) u32 {
        var written: u32 = 0;
        if (pool.count <= max_inv_send) {
            var ordered: [max_inv_send]c.Hash = undefined;
            const hashes = pool.ordered_txids(ordered[0..pool.count]) catch unreachable;
            for (hashes) |txid| {
                const entry = pool.get(txid).?;
                if (!self.version_relay_allowed(entry.version)) continue;
                const id = TxId.from_pool_entry(&entry);
                self.remember_known(id);
                out_items[written] = id.to_inventory();
                written += 1;
            }
            assert(written <= max_inv_send);
            assert(written <= pool.count);
            return written;
        }
        // Pool exceeds single-message cap: deterministically take up to `max_inv_send` live slots.
        for (pool.slots) |slot| {
            if (!slot.active) continue;
            if (!self.version_relay_allowed(slot.version)) continue;
            const id: TxId = if (slot.version <= 4)
                .{ .legacy = slot.ids.txid }
            else
                .{ .witnessed = .{ .txid = slot.ids.txid, .auth_digest = slot.ids.auth } };
            self.remember_known(id);
            out_items[written] = id.to_inventory();
            written += 1;
            if (written == max_inv_send) break;
        }
        assert(written <= max_inv_send);
        return written;
    }

    fn flush_announcements(self: *Peer, out: []u8) Error!peer.Message {
        assert(self.announce_count > 0);
        assert(self.announce_count <= max_announce_queue);
        var items: [Allowance.capacity]wire.InventoryItem = undefined;
        const count = @min(self.announce_count, self.allowance.available(self.last_ms));
        assert(count > 0 and count <= items.len);
        const queue = &self.announce_queue;
        for (queue[0..count], 0..) |id, i| items[i] = id.to_inventory();
        const encoded = try wire.write_inventory(out, items[0..count], self.config.limits);
        for (queue[0..count]) |id| {
            self.allowance.reserve(id, self.last_ms);
            self.remember_known(id);
        }
        const remaining = self.announce_count - count;
        std.mem.copyForwards(TxId, queue[0..remaining], queue[count..self.announce_count]);
        self.announce_count = remaining;
        self.stats.invs_sent +|= 1;
        return .{ .command = "inv", .payload = encoded };
    }

    fn encode_missing_notfound(self: *Peer, out: []u8) Error![]const u8 {
        assert(self.serve_missing_count > 0);
        assert(self.serve_missing_count <= max_serve_items);
        var items: [max_serve_items]wire.InventoryItem = undefined;
        const count = self.serve_missing_count;
        for (0..count) |i| {
            items[i] = self.serve_missing[i].to_inventory();
        }
        const encoded = try wire.write_inventory(out, items[0..count], self.config.limits);
        self.serve_missing_count = 0;
        return encoded;
    }

    fn lookup_servable(self: *const Peer, ctx: Context, id: TxId) Error!?[]const u8 {
        switch (id) {
            .witnessed => |w| {
                if (!self.wtx_enabled()) return null;
                if (ctx.pool.get_by_wtxid(.{ .txid = w.txid, .auth = w.auth_digest })) |entry| {
                    if (entry.version >= 5 and self.version_relay_allowed(entry.version)) {
                        return entry.raw;
                    }
                    return null;
                }
                if (ctx.tx_index) |tidx| {
                    if (ctx.cat) |cat| {
                        const raw = (try tidx.lookup_wtx_raw(cat, w.txid, w.auth_digest)) orelse {
                            return null;
                        };
                        const version = v7_relay.read_tx_version(raw.bytes) orelse return null;
                        if (version >= 5 and self.version_relay_allowed(version)) {
                            return raw.bytes;
                        }
                        return null;
                    }
                }
                return null;
            },
            .legacy => |txid| {
                if (ctx.pool.get(txid)) |entry| {
                    if (entry.version <= 4) return entry.raw;
                    if (self.config.serve_v5_on_msg_tx and
                        self.version_relay_allowed(entry.version))
                    {
                        return entry.raw;
                    }
                    return null;
                }
                if (ctx.tx_index) |tidx| {
                    if (ctx.cat) |cat| {
                        const raw = (try tidx.lookup_raw(cat, txid)) orelse return null;
                        const version = v7_relay.read_tx_version(raw.bytes) orelse return null;
                        if (version <= 4) return raw.bytes;
                        if (self.config.serve_v5_on_msg_tx and
                            self.version_relay_allowed(version))
                        {
                            return raw.bytes;
                        }
                        return null;
                    }
                }
                assert(ctx.pool.get(txid) == null);
                return null;
            },
        }
    }

    fn should_skip_fetch(self: *const Peer, ctx: Context, id: TxId) bool {
        assert(self.pending_count <= max_pending_requests);
        assert(self.rejected_len <= max_rejected_ring);
        if (self.is_pending(id) or self.is_rejected(id)) return true;
        return self.already_known_locally(ctx, id);
    }

    fn already_known_locally(self: *const Peer, ctx: Context, id: TxId) bool {
        assert(self.pending_count <= max_pending_requests);
        switch (id) {
            .legacy => |txid| {
                if (ctx.pool.contains_txid(txid)) return true;
                if (ctx.tx_index) |tidx| return tidx.lookup(txid) != null;
                return false;
            },
            .witnessed => |w| {
                const pair = digest.Ids{ .txid = w.txid, .auth = w.auth_digest };
                if (ctx.pool.contains_wtxid(pair)) return true;
                if (ctx.tx_index) |tidx| return tidx.lookup_wtx(w.txid, w.auth_digest) != null;
                return false;
            },
        }
    }

    fn advance_clock(self: *Peer, now_ms: u64) Error!void {
        if (now_ms < self.last_ms) return error.TimeReversed;
        self.last_ms = now_ms;
        assert(self.last_ms == now_ms);
        assert(self.pending_count <= max_pending_requests);
    }

    fn find_pending_exact(self: *const Peer, id: TxId) ?u32 {
        assert(self.pending_count <= max_pending_requests);
        for (0..self.pending_count) |i| {
            if (self.pending[i].id.eql(id)) return @intCast(i);
        }
        assert(self.pending_count <= max_pending_requests);
        return null;
    }

    fn find_pending_by_txid(self: *const Peer, txid: c.Hash) ?u32 {
        assert(self.pending_count <= max_pending_requests);
        for (0..self.pending_count) |i| {
            const h = self.pending[i].id.txid();
            if (std.mem.eql(u8, &h, &txid)) return @intCast(i);
        }
        assert(self.pending_count <= max_pending_requests);
        return null;
    }

    fn remove_pending_exact(self: *Peer, id: TxId) bool {
        const pos = self.find_pending_exact(id) orelse return false;
        assert(pos < self.pending_count);
        const last = self.pending_count - 1;
        if (pos != last) self.pending[pos] = self.pending[last];
        self.pending_count = last;
        assert(self.pending_count < max_pending_requests);
        return true;
    }

    fn remember_known(self: *Peer, id: TxId) void {
        assert(self.known_len <= max_known_ring);
        assert(self.known_cursor < max_known_ring);
        if (self.is_known_by_peer(id)) return;
        self.known_ring[self.known_cursor] = id;
        self.known_cursor = (self.known_cursor + 1) % max_known_ring;
        if (self.known_len < max_known_ring) self.known_len += 1;
    }

    fn is_known_by_peer(self: *const Peer, id: TxId) bool {
        assert(self.known_len <= max_known_ring);
        for (0..self.known_len) |i| {
            if (self.known_ring[i].eql(id)) return true;
        }
        assert(self.known_cursor < max_known_ring);
        return false;
    }

    fn is_queued_announce(self: *const Peer, id: TxId) bool {
        assert(self.announce_count <= max_announce_queue);
        for (0..self.announce_count) |i| {
            if (self.announce_queue[i].eql(id)) return true;
        }
        assert(self.announce_count <= max_announce_queue);
        return false;
    }

    fn is_rejected(self: *const Peer, id: TxId) bool {
        assert(self.rejected_len <= max_rejected_ring);
        for (0..self.rejected_len) |i| {
            if (self.rejected_ring[i].eql(id)) return true;
        }
        assert(self.rejected_cursor < max_rejected_ring);
        return false;
    }
};

// ============================================================================
// Tests (real mainnet nu7.zref exchange, ZIP 239, catalog serving, timeouts, seeded misbehavior)
// ============================================================================

const SmallPoolMem = txpool.Memory(.{
    .max_txs = 64,
    .max_bytes = 512 * 1024,
    .max_tx_bytes = 256 * 1024,
    .max_conflicts = 512,
    .max_edges = 256,
    .txid_buckets = 128,
    .conflict_buckets = 1024,
});

fn assert_peer_invariants(p: *const Peer) void {
    assert(p.pending_count <= max_pending_requests);
    assert(p.serve_cursor <= p.serve_count);
    assert(p.serve_count <= max_serve_items);
    assert(p.serve_missing_count <= max_serve_items);
    assert(p.announce_count <= max_announce_queue);
    assert(p.known_len <= max_known_ring);
    assert(p.known_cursor < max_known_ring);
    assert(p.rejected_len <= max_rejected_ring);
    assert(p.rejected_cursor < max_rejected_ring);
}

fn build_v5_test_tx(out: []u8, prev_hash: c.Hash, salt: u8, amount: i64) ![]const u8 {
    assert(out.len >= 128);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0005);
    try w.int(u32, tx.groups[5]);
    try w.int(u32, 0xc2d6_d0b4); // NU5 branch
    try w.int(u32, 0);
    try w.int(u32, 0);
    try w.compact(1);
    try w.put(&prev_hash);
    try w.int(u32, 0);
    try w.compact(2);
    try w.int(u8, 0x51);
    try w.int(u8, salt);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(i64, amount);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.put(&.{ 0, 0, 0 });
    assert(w.pos < out.len);
    return w.written();
}

fn build_v4_test_tx(out: []u8, prev_hash: c.Hash, amount: i64) ![]const u8 {
    assert(out.len >= 128);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&prev_hash);
    try w.int(u32, 0);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(i64, amount);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.int(u32, 0);
    try w.int(u32, 0);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 0 });
    assert(w.pos < out.len);
    return w.written();
}

test "two peers exchange real mainnet v4, v5, and v6 transactions from fixtures/nu7.zref" {
    const reference = @import("../../testing/root.zig").reference;
    const block = @import("../../consensus/root.zig").block;

    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    const mem_a = try std.testing.allocator.create(SmallPoolMem);
    defer std.testing.allocator.destroy(mem_a);
    const mem_b = try std.testing.allocator.create(SmallPoolMem);
    defer std.testing.allocator.destroy(mem_b);
    var pool_a = mem_a.init();
    var pool_b = mem_b.init();

    // Harvest real mainnet non-coinbase v4, v5, and v6 transactions into Peer A's mempool.
    var saw_v4: u32 = 0;
    var saw_v5: u32 = 0;
    var saw_v6: u32 = 0;
    var ref_reader = try reference.Reader.init(data);
    for (0..reference.count) |_| {
        const rec = try ref_reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tx_reader = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |tx_idx| {
            const decoded = try tx.Tx.read(&tx_reader);
            if (tx_idx == 0) continue;
            if (decoded.version == 4 and saw_v4 >= 4) continue;
            if (decoded.version == 5 and saw_v5 >= 4) continue;
            if (decoded.version == 6 and saw_v6 >= 4) continue;
            if (pool_a.insert(&decoded, .{ .fee = 10_000 }, 0)) |_| {
                if (decoded.version == 4) saw_v4 += 1;
                if (decoded.version == 5) saw_v5 += 1;
                if (decoded.version == 6) saw_v6 += 1;
            } else |_| {}
        }
        if (saw_v4 >= 4 and saw_v5 >= 4 and saw_v6 >= 4) break;
    }
    try std.testing.expect(saw_v4 >= 1);
    try std.testing.expect(saw_v5 >= 2);
    try std.testing.expect(saw_v6 >= 2);
    const expected_total = pool_a.count;

    var peer_a = Peer.init(.{});
    var peer_b = Peer.init(.{});
    var buf_a: [min_response_buffer_bytes]u8 = undefined;
    var buf_b: [min_response_buffer_bytes]u8 = undefined;

    // 1. Peer B requests mempool -> Peer A replies with mixed MSG_TX (v4) and MSG_WTX (v5/v6) inv.
    const req_mp = try peer_b.request_mempool(1_000);
    try std.testing.expectEqualStrings("mempool", req_mp.command);
    try std.testing.expectError(error.MempoolRequestPending, peer_b.request_mempool(1_001));

    const a_mp = try peer_a.on_message(.{ .pool = &pool_a }, req_mp, 1_010, &buf_a);
    const inv_msg = a_mp.response.?;
    try std.testing.expectEqualStrings("inv", inv_msg.command);

    // 2. Peer B receives inv -> clears mempool_pending and emits getdata for all unknown txs.
    const b_inv = try peer_b.on_message(.{ .pool = &pool_b }, inv_msg, 1_020, &buf_b);
    try std.testing.expect(!peer_b.mempool_pending);
    const getdata_msg = b_inv.response.?;
    try std.testing.expectEqualStrings("getdata", getdata_msg.command);
    try std.testing.expectEqual(expected_total, peer_b.pending_count);

    // 3. Peer A serves getdata -> streams raw txs; Peer B verifies hashes & emits candidates.
    const a_out = try peer_a.on_message(.{ .pool = &pool_a }, getdata_msg, 1_030, &buf_a);
    var admitted: u32 = 0;
    var next_msg = a_out.response;
    while (next_msg) |tx_msg| {
        try std.testing.expectEqualStrings("tx", tx_msg.command);
        const b_tx = try peer_b.on_message(.{ .pool = &pool_b }, tx_msg, 1_040 + admitted, &buf_b);
        const cand = b_tx.candidate_tx.?;
        try std.testing.expect(cand.solicited);
        // Separate caller admission into Peer B's pool (tx_relay never mutates pool_b!).
        try std.testing.expect(!pool_b.contains_txid(cand.ids.txid));
        _ = try pool_b.insert_bytes(cand.raw, .{ .fee = 10_000 }, 0);
        admitted += 1;
        next_msg = try peer_a.next_outbound(.{ .pool = &pool_a }, &buf_a);
    }

    try std.testing.expectEqual(expected_total, admitted);
    try std.testing.expectEqual(expected_total, pool_b.count);
    try std.testing.expectEqual(@as(u32, 0), peer_b.pending_count);
    assert_peer_invariants(&peer_a);
    assert_peer_invariants(&peer_b);

    // 4. Re-sending the same inv produces no duplicate getdata (everything is already in pool_b).
    const b_dup = try peer_b.on_message(.{ .pool = &pool_b }, inv_msg, 2_000, &buf_b);
    try std.testing.expect(b_dup.response == null);
    try std.testing.expectEqual(@as(u32, 0), peer_b.pending_count);
}

test "ZIP 239 witness malleation rejection, non-blocking recovery, and version gating" {
    const mem = try std.testing.allocator.create(SmallPoolMem);
    defer std.testing.allocator.destroy(mem);
    var pool = mem.init();
    var out: [min_response_buffer_bytes]u8 = undefined;

    // Build two v5 transactions with IDENTICAL txid and DIFFERENT auth_digest (ZIP 244/239).
    const prev_hash = [_]u8{0x42} ** 32;
    var good_buf: [256]u8 = undefined;
    var bad_buf: [256]u8 = undefined;
    const good_raw = try build_v5_test_tx(&good_buf, prev_hash, 1, 500_000);
    const bad_raw = try build_v5_test_tx(&bad_buf, prev_hash, 2, 500_000);
    const good_ids = digest.ids(&try tx.Tx.decode(good_raw));
    const bad_ids = digest.ids(&try tx.Tx.decode(bad_raw));
    try std.testing.expectEqual(good_ids.txid, bad_ids.txid);
    try std.testing.expect(!std.mem.eql(u8, &good_ids.auth, &bad_ids.auth));

    const good_id = TxId{ .witnessed = .{ .txid = good_ids.txid, .auth_digest = good_ids.auth } };
    const bad_id = TxId{ .witnessed = .{ .txid = bad_ids.txid, .auth_digest = bad_ids.auth } };

    // 1. Peer announces good_id -> we request it -> peer replies with malleated bad_raw!
    var p = Peer.init(.{});
    var inv_buf: [128]u8 = undefined;
    const inv_good = try wire.write_inventory(&inv_buf, &.{good_id.to_inventory()}, .{});
    const r1 = try p.on_message(
        .{ .pool = &pool },
        .{ .command = "inv", .payload = inv_good },
        10,
        &out,
    );
    try std.testing.expect(r1.response != null);
    try std.testing.expect(p.is_pending(good_id));

    try std.testing.expectError(
        error.AuthDigestMismatch,
        p.on_message(.{ .pool = &pool }, .{ .command = "tx", .payload = bad_raw }, 20, &out),
    );
    try std.testing.expectEqual(@as(u32, 1), p.stats.hash_mismatches);
    // Pending good_id remains pending until actually delivered or timed out.
    try std.testing.expect(p.is_pending(good_id));

    // Sending a completely unrelated v4 tx while good_id is pending -> HashMismatch.
    var v4_buf: [256]u8 = undefined;
    const v4_raw = try build_v4_test_tx(&v4_buf, [_]u8{0x77} ** 32, 100_000);
    try std.testing.expectError(
        error.HashMismatch,
        p.on_message(.{ .pool = &pool }, .{ .command = "tx", .payload = v4_raw }, 25, &out),
    );

    // Now delivering the honest good_raw succeeds and clears pending!
    const ok = try p.on_message(
        .{ .pool = &pool },
        .{ .command = "tx", .payload = good_raw },
        30,
        &out,
    );
    try std.testing.expectEqual(good_ids.auth, ok.candidate_tx.?.ids.auth);
    try std.testing.expectEqual(@as(u32, 0), p.pending_count);

    // 2. ZIP 239 core property: rejecting bad_id does NOT suppress fetching good_id!
    var p2 = Peer.init(.{});
    p2.record_rejected(bad_id);
    var inv_bad_buf: [128]u8 = undefined;
    const inv_bad = try wire.write_inventory(&inv_bad_buf, &.{bad_id.to_inventory()}, .{});
    const r_bad = try p2.on_message(
        .{ .pool = &pool },
        .{ .command = "inv", .payload = inv_bad },
        10,
        &out,
    );
    try std.testing.expect(r_bad.response == null);
    const r_good = try p2.on_message(
        .{ .pool = &pool },
        .{ .command = "inv", .payload = inv_good },
        20,
        &out,
    );
    try std.testing.expect(r_good.response != null);
    try std.testing.expect(p2.is_pending(good_id));

    // 3. Pre-ZIP-239 peer (allow_wtx = false) rejects MSG_WTX and skips v5+ announcements.
    const old_limits = try wire.negotiate_limits(
        wire.protocol_version_nu7_mainnet,
        wire.protocol_version_min,
        wire.protocol_version_min,
    );
    try std.testing.expect(!old_limits.allow_wtx);
    var p_old = Peer.init(.{ .limits = old_limits });
    try std.testing.expectError(
        error.UnsupportedInventoryType,
        p_old.on_message(.{ .pool = &pool }, .{ .command = "inv", .payload = inv_good }, 10, &out),
    );
    try std.testing.expect(!(try p_old.queue_announcement(good_id)));

    // 4. Pre-NU5 peer (allow_wtx = true, allow_v5_relay = false) parses MSG_WTX inv without
    //    error, MUST NOT fetch v5 txs, and rejects inbound v5 `"tx"`.
    var p_pre_nu5 = Peer.init(.{ .allow_v5_relay = false });
    const pre = try p_pre_nu5.on_message(
        .{ .pool = &pool },
        .{ .command = "inv", .payload = inv_good },
        10,
        &out,
    );
    try std.testing.expect(pre.response == null);
    try std.testing.expectError(
        error.UnsupportedTxVersion,
        p_pre_nu5.on_message(
            .{ .pool = &pool },
            .{ .command = "tx", .payload = good_raw },
            20,
            &out,
        ),
    );

    // 4b. Requesting MSG_TX(good_ids.txid) and receiving v5 good_raw -> TxVersionMismatch.
    var p_ver = Peer.init(.{});
    var inv_leg_buf: [128]u8 = undefined;
    const inv_leg = try wire.write_inventory(&inv_leg_buf, &.{.{ .tx = good_ids.txid }}, .{});
    _ = try p_ver.on_message(
        .{ .pool = &pool },
        .{ .command = "inv", .payload = inv_leg },
        10,
        &out,
    );
    try std.testing.expectError(
        error.TxVersionMismatch,
        p_ver.on_message(.{ .pool = &pool }, .{ .command = "tx", .payload = good_raw }, 20, &out),
    );

    // 5. Server must NOT serve good_raw when peer requests bad_id via MSG_WTX!
    _ = try pool.insert_bytes(good_raw, .{ .fee = 1_000 }, 0);
    var srv = Peer.init(.{});
    const gd_bad = try wire.write_inventory(&inv_buf, &.{bad_id.to_inventory()}, .{});
    const srv_out = try srv.on_message(
        .{ .pool = &pool },
        .{ .command = "getdata", .payload = gd_bad },
        10,
        &out,
    );
    try std.testing.expectEqualStrings("notfound", srv_out.response.?.command);
}

test "serving confirmed txs from tx_lookup + Catalog, consolidated notfound, and timeouts" {
    const block = @import("../../consensus/root.zig").block;

    const mem = try std.testing.allocator.create(SmallPoolMem);
    defer std.testing.allocator.destroy(mem);
    var pool = mem.init();

    // Populate real mainnet Catalog (blocks 0..2) and tx_lookup.QueryIndex.
    var cat_entries: [8]catalog.Entry = undefined;
    var cat_bytes: [16 * 1024]u8 = undefined;
    var cat = try catalog.Catalog.init(.mainnet, &cat_entries, &cat_bytes);
    const blk1 = @embedFile("../../testdata/mainnet/main-1.bin");
    const blk2 = @embedFile("../../testdata/mainnet/main-2.bin");
    const p1 = try block.Parsed.parse(blk1, .mainnet);
    const p2 = try block.Parsed.parse(blk2, .mainnet);
    cat.publish(&p1, blk1);
    cat.publish(&p2, blk2);

    const LookupMem = tx_lookup.Memory(.{
        .window = .{ .per_bank = .{ .blocks = 8, .entries = 16, .slots = 32 } },
        .archive_filter_bytes = 1024,
    });
    var lmem: LookupMem = undefined;
    var tidx = lmem.init(0x1111);
    try tidx.rebuild_from_catalog(&cat);
    const hist_txid = tidx.block_entry(2, 0).?.txid;
    const missing_txid = [_]u8{0xee} ** 32;

    // Peer requests [confirmed hist_txid, missing_txid] via getdata.
    var srv = Peer.init(.{});
    var gd_buf: [256]u8 = undefined;
    var out: [min_response_buffer_bytes]u8 = undefined;
    const gd = try wire.write_inventory(&gd_buf, &.{
        .{ .tx = hist_txid },
        .{ .tx = missing_txid },
    }, .{});
    const ctx = Context{ .pool = &pool, .tx_index = &tidx, .cat = &cat };
    const r1 = try srv.on_message(ctx, .{ .command = "getdata", .payload = gd }, 100, &out);
    try std.testing.expectEqualStrings("tx", r1.response.?.command);
    const served_tx = try tx.Tx.decode(r1.response.?.payload);
    try std.testing.expectEqual(hist_txid, digest.ids(&served_tx).txid);

    // Backpressure: a second getdata before draining the trailing notfound fails closed!
    try std.testing.expectError(
        error.ResponseInProgress,
        srv.on_message(ctx, .{ .command = "getdata", .payload = gd }, 101, &out),
    );

    const r2 = (try srv.next_outbound(ctx, &out)).?;
    try std.testing.expectEqualStrings("notfound", r2.command);
    var nf_items: [4]wire.InventoryItem = undefined;
    const parsed_nf = try wire.read_inventory(r2.payload, &nf_items, .{});
    try std.testing.expectEqual(@as(usize, 1), parsed_nf.len);
    try std.testing.expectEqual(missing_txid, parsed_nf[0].tx);
    try std.testing.expect((try srv.next_outbound(ctx, &out)) == null);

    // Timeout tracking and reversed clock rejection.
    var client = Peer.init(.{ .request_timeout_ms = 5_000 });
    var inv_buf: [128]u8 = undefined;
    const inv = try wire.write_inventory(&inv_buf, &.{.{ .tx = missing_txid }}, .{});
    _ = try client.on_message(
        .{ .pool = &pool },
        .{ .command = "inv", .payload = inv },
        1_000,
        &out,
    );
    _ = try client.request_mempool(1_000);
    try std.testing.expectError(error.TimeReversed, client.tick(999, null));

    const t1 = try client.tick(5_999, null);
    try std.testing.expectEqual(@as(u32, 0), t1.expired_requests);
    try std.testing.expect(!t1.mempool_timed_out);

    var expired: [4]TxId = undefined;
    const t2 = try client.tick(6_000, &expired);
    try std.testing.expectEqual(@as(u32, 1), t2.expired_requests);
    try std.testing.expectEqual(@as(u32, 1), t2.expired_copied);
    try std.testing.expect(t2.mempool_timed_out);
    try std.testing.expectEqual(missing_txid, expired[0].txid());
    try std.testing.expectEqual(@as(u32, 0), client.pending_count);
}

test "announcements, backpressure, coinbase/unsolicited rejection, and seeded misbehavior" {
    const mem = try std.testing.allocator.create(SmallPoolMem);
    defer std.testing.allocator.destroy(mem);
    var pool = mem.init();
    var out: [min_response_buffer_bytes]u8 = undefined;

    // 1. Outbound announcement queue dedup + backpressure cap.
    var ann = Peer.init(.{});
    for (0..max_announce_queue) |i| {
        var h: c.Hash = @splat(0);
        std.mem.writeInt(u32, h[0..4], @intCast(i + 1), .little);
        try std.testing.expect(try ann.queue_announcement(.{ .legacy = h }));
        try std.testing.expect(!(try ann.queue_announcement(.{ .legacy = h }))); // dedup
    }
    try std.testing.expectError(
        error.AnnounceQueueFull,
        ann.queue_announcement(.{ .legacy = [_]u8{0xff} ** 32 }),
    );
    const flushed = (try ann.next_outbound(.{ .pool = &pool }, &out)).?;
    try std.testing.expectEqualStrings("inv", flushed.command);
    try std.testing.expectEqual(max_announce_queue - Allowance.capacity, ann.announce_count);
    try std.testing.expectEqual(Allowance.capacity, flushed.payload[0]);
    try std.testing.expect(try ann.next_outbound(.{ .pool = &pool }, &out) == null);
    var offset: u32 = Allowance.capacity;
    while (offset < max_announce_queue) : (offset += Allowance.capacity) {
        const when = (offset / Allowance.capacity) * Allowance.timeout_ms;
        _ = try ann.tick(when - 1, null);
        try std.testing.expect(try ann.next_outbound(.{ .pool = &pool }, &out) == null);
        _ = try ann.tick(when, null);
        const next = (try ann.next_outbound(.{ .pool = &pool }, &out)).?;
        try std.testing.expectEqual(Allowance.capacity, next.payload[0]);
        try std.testing.expectEqual(offset + 1, std.mem.readInt(u32, next.payload[5..9], .little));
    }
    try std.testing.expectEqual(@as(u32, 0), ann.announce_count);

    // Peer with relay = false suppresses announcements.
    var no_relay = Peer.init(.{ .peer_relay = false });
    try std.testing.expect(!(try no_relay.queue_announcement(.{ .legacy = [_]u8{1} ** 32 })));

    // 2. A fresh peer rejects a coinbase or unsolicited transaction.
    ann = Peer.init(.{});
    const block = @import("../../consensus/root.zig").block;
    const main1 = @embedFile("../../testdata/mainnet/main-1.bin");
    const parsed1 = try block.Parsed.parse(main1, .mainnet);
    var r = try c.Reader.init(parsed1.transactions);
    const cb_tx = try tx.Tx.read(&r);
    try std.testing.expectError(
        error.CoinbaseTransaction,
        ann.on_message(.{ .pool = &pool }, .{ .command = "tx", .payload = cb_tx.raw }, 10, &out),
    );
    var v4_buf: [256]u8 = undefined;
    const v4_raw = try build_v4_test_tx(&v4_buf, [_]u8{0xaa} ** 32, 1000);
    try std.testing.expectError(
        error.UnsolicitedTransaction,
        ann.on_message(.{ .pool = &pool }, .{ .command = "tx", .payload = v4_raw }, 20, &out),
    );
    // Non-empty mempool payload rejected; unrelated command returns handled = false.
    try std.testing.expectError(
        error.UnexpectedLength,
        ann.on_message(.{ .pool = &pool }, .{ .command = "mempool", .payload = "\x00" }, 30, &out),
    );
    const other = try ann.on_message(
        .{ .pool = &pool },
        .{ .command = "headers", .payload = "\x00" },
        35,
        &out,
    );
    try std.testing.expect(!other.handled);

    // Optional bounded unsolicited push mode admits up to max_unsolicited_txs then rejects.
    var push_peer = Peer.init(.{ .allow_unsolicited_tx = true, .max_unsolicited_txs = 1 });
    const push_ok = try push_peer.on_message(
        .{ .pool = &pool },
        .{ .command = "tx", .payload = v4_raw },
        40,
        &out,
    );
    try std.testing.expect(!push_ok.candidate_tx.?.solicited);
    var v4_buf2: [256]u8 = undefined;
    const v4_raw2 = try build_v4_test_tx(&v4_buf2, [_]u8{0xbb} ** 32, 2000);
    try std.testing.expectError(
        error.UnsolicitedTransaction,
        push_peer.on_message(
            .{ .pool = &pool },
            .{ .command = "tx", .payload = v4_raw2 },
            41,
            &out,
        ),
    );

    // 3. Seeded adversarial misbehavior & backpressure stress test.
    var prng = std.Random.DefaultPrng.init(0xbadc_0ffe_2390_0001);
    const rand = prng.random();
    var victim = Peer.init(.{ .request_timeout_ms = 2_000 });
    var scratch: [8192]u8 = undefined;
    var now: u64 = 1_000;

    for (0..120) |step| {
        now += rand.intRangeAtMost(u64, 0, 400);
        const mode = rand.uintLessThan(u8, 6);
        switch (mode) {
            0 => {
                // Flood inv with 1..90 random legacy/wtx/block items to test pending backpressure.
                const n = 1 + rand.uintLessThan(usize, 90);
                var items: [90]wire.InventoryItem = undefined;
                for (0..n) |j| {
                    var h1: c.Hash = undefined;
                    var h2: c.Hash = undefined;
                    rand.bytes(&h1);
                    rand.bytes(&h2);
                    items[j] = switch (j % 3) {
                        0 => .{ .tx = h1 },
                        1 => .{ .wtx = .{ .txid = h1, .auth_digest = h2 } },
                        else => .{ .block = h1 },
                    };
                }
                const pld = try wire.write_inventory(&scratch, items[0..n], .{});
                _ = try victim.on_message(
                    .{ .pool = &pool },
                    .{ .command = "inv", .payload = pld },
                    now,
                    &out,
                );
            },
            1 => {
                // Random malformed or truncated tx bytes.
                const len = rand.uintLessThan(usize, 64);
                rand.bytes(scratch[0..len]);
                _ = victim.on_message(
                    .{ .pool = &pool },
                    .{ .command = "tx", .payload = scratch[0..len] },
                    now,
                    &out,
                ) catch {};
            },
            2 => {
                // Random mismatched valid v5 tx while pending requests may exist.
                var prev: c.Hash = undefined;
                rand.bytes(&prev);
                const raw = try build_v5_test_tx(&scratch, prev, @truncate(step), 123_456);
                _ = victim.on_message(
                    .{ .pool = &pool },
                    .{ .command = "tx", .payload = raw },
                    now,
                    &out,
                ) catch {};
            },
            3 => {
                // Random notfound (mix of pending and bogus ids).
                var item: wire.InventoryItem = undefined;
                if (victim.pending_count > 0 and (step & 1) == 0) {
                    item = victim.pending[0].id.to_inventory();
                } else {
                    var bogus: c.Hash = undefined;
                    rand.bytes(&bogus);
                    item = .{ .tx = bogus };
                }
                const pld = try wire.write_inventory(&scratch, &.{item}, .{});
                _ = try victim.on_message(
                    .{ .pool = &pool },
                    .{ .command = "notfound", .payload = pld },
                    now,
                    &out,
                );
            },
            4 => {
                // Oversized getdata (150 items > max_serve_items = 128) + full drain.
                var items: [150]wire.InventoryItem = undefined;
                for (0..150) |j| {
                    var h: c.Hash = @splat(0);
                    std.mem.writeInt(u32, h[0..4], @intCast(j), .little);
                    items[j] = .{ .tx = h };
                }
                const pld = try wire.write_inventory(&scratch, &items, .{});
                _ = victim.on_message(
                    .{ .pool = &pool },
                    .{ .command = "getdata", .payload = pld },
                    now,
                    &out,
                ) catch {};
                while (try victim.next_outbound(.{ .pool = &pool }, &out)) |_| {}
            },
            else => {
                _ = try victim.tick(now, null);
            },
        }
        assert_peer_invariants(&victim);
    }
    try std.testing.expect(victim.stats.backpressure_drops > 0);
    try std.testing.expect(victim.stats.truncated_serve_items > 0);
    try std.testing.expect(victim.stats.hash_mismatches + victim.stats.unsolicited_rejected > 0);
}

test {
    _ = @import("tx_relay_v7_test.zig");
}

test "a stalled receiver bounds the outstanding inventory until exact getdata" {
    const testing = std.testing;
    const memory = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(memory);
    const pool = memory.init();
    const ctx = Context{ .pool = &pool };
    var ann = Peer.init(.{ .limits = .{ .allow_wtx = true } });
    var out: [min_response_buffer_bytes]u8 = undefined;
    var request: [128]u8 = undefined;
    var ids: [32]TxId = undefined;
    for (&ids, 0..) |*id, n| {
        id.* = .{ .witnessed = .{ .txid = @splat(@intCast(n)), .auth_digest = @splat(1) } };
        try testing.expect(try ann.queue_announcement(id.*));
    }
    const first = (try ann.next_outbound(ctx, &out)).?;
    try testing.expectEqualStrings("inv", first.command);
    try testing.expectEqual(Allowance.capacity, first.payload[0]);
    _ = try ann.tick(6_000, null);
    try testing.expect(try ann.next_outbound(ctx, &out) == null);
    var variant = ids[1];
    variant.witnessed.auth_digest[0] ^= 1;
    const ask = try wire.write_inventory(&request, &.{variant.to_inventory()}, ann.config.limits);
    const wrong = peer.Message{ .command = "getdata", .payload = ask };
    const miss = try ann.on_message(ctx, wrong, 6_000, &out);
    try testing.expectEqualStrings("notfound", miss.response.?.command);
    _ = try ann.tick(6_500, null);
    try testing.expect(try ann.next_outbound(ctx, &out) == null);
    const exact = try wire.write_inventory(&request, &.{ids[1].to_inventory()}, ann.config.limits);
    const query = peer.Message{ .command = "getdata", .payload = exact };
    for (0..2) |_| {
        const answer = try ann.on_message(ctx, query, 6_500, &out);
        try testing.expectEqualStrings("notfound", answer.response.?.command);
    }
    _ = try ann.tick(6_500 + Allowance.interval_ms - 1, null);
    try testing.expect(try ann.next_outbound(ctx, &out) == null);
    _ = try ann.tick(6_500 + Allowance.interval_ms, null);
    const next = (try ann.next_outbound(ctx, &out)).?;
    try testing.expectEqualStrings("inv", next.command);
    try testing.expectEqual(1, next.payload[0]);
    try testing.expectEqualSlices(u8, &ids[Allowance.capacity].txid(), next.payload[5..37]);
    try testing.expect(try ann.next_outbound(ctx, &out) == null);
}
