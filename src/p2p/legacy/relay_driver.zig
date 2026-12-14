//! Pure, bounded legacy Zcash P2P network driver composing `driver.zig` (block sync/serving)
//! with `tx_relay.zig` (v1-v6 transaction inventory, `mempool`, `inv`, `getdata`, `notfound`,
//! `tx`, and ZIP 239 `MSG_WTX`) against a single `service.Service(Host)` owner.
//!
//! Design and safety invariants:
//! - Zero heap allocation, zero recursion, zero sockets/wall-clock I/O; initialized in-place.
//! - Reuses `driver.Driver(Host)` via composition without modifying `driver.zig`, `service.zig`,
//!   or `peer.zig`. Every inbound frame is passed through `peer.Session.on_frame` once and routed
//!   so no message or inventory item is handled twice.
//! - Mixed `getdata` (blocks + transactions) partitions block/filtered-block entries into
//!   `driver.Driver.request` and tx/wtx entries into `tx_relay.Peer`, draining all tx responses
//!   (plus consolidated tx `notfound`) and all block responses cleanly through `receive` + `more`.
//! - Continuous follower (`role == .{ .follow = null }`) stays active after initial block sync
//!   (`complete() == false`), requests remote `mempool` once after catching up, and re-queries
//!   `getheaders` when peers announce unknown blocks in `inv`.
//! - Bounded follower (`role == .{ .follow = height }`) syncs to `height`, requests remote
//!   `mempool` once, and reports `complete() == true` once block and initial mempool sync finish.
//! - Candidate transactions are never trusted or directly inserted into `txpool`; every candidate
//!   must pass `owner.submit(...)`, then wait for the caller to drain announcements and
//!   fan out via `announce(...)` across peers.
//!
//! Provenance and licensing of protocol rules and constants:
//! - Legacy P2P framing, BIP 35 `mempool`, BIP 37 `version.relay`, and ZIP 239 `MSG_WTX`
//!   activation/version gating: Zcash Protocol Specification & ZIP 239 (CC-BY-SA-4.0 / MIT).
//! - Continuous header re-query on block `inv`, one-shot post-sync `mempool`, consolidated
//!   trailing `notfound`, and `20s` tx request timeouts: stock Zakura / Zebra legacy P2P
//!   behavior (`zakura-network/src/{constants.rs,peer/connection.rs}`, MIT OR Apache-2.0).
//! - Local composition boundaries: `src/p2p/legacy/driver.zig`, `src/node/service.zig`,
//!   `src/p2p/legacy/peer.zig`,
//!   `src/p2p/legacy/sync.zig`, `src/wire/legacy.zig`, `src/p2p/legacy/tx_relay.zig`,
//!   `src/mempool/pool.zig`.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const wire = @import("../../wire/root.zig").legacy;
const peer = @import("peer.zig");
const discovery = @import("discovery.zig");
const sync = @import("sync.zig");
const driver = @import("driver.zig");
const node = @import("../../node/root.zig").host;
const catalog = @import("../../storage/root.zig").catalog;
const txpool = @import("../../mempool/root.zig").pool;
const tx_relay = @import("tx_relay.zig");
const service = @import("../../node/root.zig").service;

/// Explicit fail-closed error set for the composed legacy relay driver.
pub const Error = driver.Error || tx_relay.Error || service.Error || discovery.Error;

/// Upper bound on consecutive non-null `more()` calls after one `receive()`.
/// Covers up to `max_serve_items` txs + 1 tx `notfound` + `served_per_request` blocks +
/// 1 deferred `getheaders` + 1 batched `inv` announcement.
pub const max_more_per_receive: u32 =
    tx_relay.max_serve_items + sync.served_per_request + 3;

const block_getdata_bytes: u32 = 3 + sync.served_per_request * wire.inv_hash_entry_bytes;

const empty_pool: txpool.Pool = .{
    .max_tx_bytes = 0,
    .slots = &.{},
    .slot_free = &.{},
    .slot_free_len = 0,
    .txid_table = &.{},
    .conflict_nodes = &.{},
    .conflict_free = &.{},
    .conflict_free_len = 0,
    .conflict_table = &.{},
    .edges = &.{},
    .edge_free = &.{},
    .edge_free_len = 0,
    .body_bytes = &.{},
    .bfs_queue = &.{},
    .visited = &.{},
};

comptime {
    assert(@sizeOf(driver.Buffer) == sync.response_bytes);
    assert(sync.response_bytes >= tx_relay.min_response_buffer_bytes);
    assert(sync.response_bytes >= block_getdata_bytes);
    assert(block_getdata_bytes == 3 + 128 * 36);
    assert(max_more_per_receive == tx_relay.max_serve_items + sync.served_per_request + 3);
}

/// Observability counters specific to the composed relay driver layer.
pub const Stats = struct {
    txs_admitted: u32 = 0,
    txs_duplicate: u32 = 0,
    txs_rejected: u32 = 0,
    block_inv_requeries: u32 = 0,
    mempool_requests: u32 = 0,
    mixed_getdata_received: u32 = 0,
};

const InvCounts = struct {
    blocks: u32 = 0,
    txs: u32 = 0,
};

const InvScanner = struct {
    payload: []const u8,
    offset: u32,
    remaining: u32,

    fn init(payload: []const u8, count: u32) InvScanner {
        const res = wire.read_compact_size(payload) catch unreachable;
        assert(res.value == count);
        assert(res.consumed <= payload.len);
        return .{ .payload = payload, .offset = res.consumed, .remaining = count };
    }

    fn next(self: *InvScanner) ?wire.InventoryItem {
        if (self.remaining == 0) return null;
        assert(self.offset + wire.inv_hash_entry_bytes <= self.payload.len);
        const raw_type = std.mem.readInt(u32, self.payload[self.offset..][0..4], .little);
        const kind: wire.InventoryType = @enumFromInt(raw_type);
        self.offset += wire.inv_type_bytes;
        self.remaining -= 1;
        return switch (kind) {
            .tx => .{ .tx = self.take_hash() },
            .block => .{ .block = self.take_hash() },
            .filtered_block => .{ .filtered_block = self.take_hash() },
            .wtx => .{ .wtx = .{ .txid = self.take_hash(), .auth_digest = self.take_hash() } },
        };
    }

    fn take_hash(self: *InvScanner) c.Hash {
        assert(self.offset + wire.hash_bytes <= self.payload.len);
        const h = self.payload[self.offset..][0..wire.hash_bytes].*;
        self.offset += wire.hash_bytes;
        assert(self.offset <= self.payload.len);
        return h;
    }
};

fn validated_inv_count(payload: []const u8) u32 {
    const res = wire.read_compact_size(payload) catch unreachable;
    assert(res.value <= wire.inventory_items_max);
    assert(res.consumed <= payload.len);
    return @intCast(res.value);
}

fn count_inventory_kinds(payload: []const u8, count: u32) InvCounts {
    var scanner = InvScanner.init(payload, count);
    var counts: InvCounts = .{};
    while (scanner.next()) |item| {
        switch (item) {
            .block, .filtered_block => counts.blocks += 1,
            .tx, .wtx => counts.txs += 1,
        }
    }
    assert(scanner.remaining == 0);
    assert(counts.blocks + counts.txs == count);
    return counts;
}

fn extract_block_getdata(
    payload: []const u8,
    count: u32,
    limits: wire.Limits,
    dst: *[block_getdata_bytes]u8,
) Error![]const u8 {
    var items: [sync.served_per_request]wire.InventoryItem = undefined;
    var len: u32 = 0;
    var scanner = InvScanner.init(payload, count);
    while (scanner.next()) |item| {
        switch (item) {
            .block, .filtered_block => {
                if (len >= sync.served_per_request) return error.BufferTooSmall;
                items[len] = item;
                len += 1;
            },
            .tx, .wtx => {},
        }
    }
    assert(scanner.remaining == 0);
    assert(len > 0 and len <= sync.served_per_request);
    return try wire.write_inventory(dst, items[0..len], limits);
}

fn first_unknown_block(
    cat: *const catalog.Catalog,
    payload: []const u8,
    count: u32,
) ?c.Hash {
    var scanner = InvScanner.init(payload, count);
    var unknown: ?c.Hash = null;
    while (scanner.next()) |item| {
        if (item == .block and cat.height_of(item.block) == null) {
            unknown = item.block;
        }
    }
    assert(scanner.remaining == 0);
    assert(unknown == null or cat.height_of(unknown.?) == null);
    return unknown;
}

fn notfound_matches_block(payload: []const u8, count: u32, target: c.Hash) bool {
    var scanner = InvScanner.init(payload, count);
    var matched = false;
    while (scanner.next()) |item| {
        switch (item) {
            .block, .filtered_block => |h| {
                if (std.mem.eql(u8, &h, &target)) matched = true;
            },
            .tx, .wtx => {},
        }
    }
    assert(scanner.remaining == 0);
    assert(count > 0 or !matched);
    return matched;
}

/// Pure legacy P2P connection driver uniting block sync/serving with v1-v6 transaction relay.
pub fn Relay(comptime Host: type) type {
    return struct {
        const Self = @This();
        const Owner = service.Service(Host);

        base: driver.Driver(Host),
        directory: ?*discovery.DefaultDirectory,
        remote: ?discovery.Endpoint,
        gossip: discovery.PeerSession,
        relay: tx_relay.Peer,
        mempool_requested: bool = false,
        pending_getheaders: bool = false,
        pending_getheaders_ms: u64 = 0,
        pending_block_inv: ?c.Hash = null,
        stats: Stats = .{},

        /// Initializes the driver in-place against `owner`, advertising `version.relay = true`.
        pub fn init(
            self: *Self,
            owner: *Owner,
            role: driver.Role,
            nonce: u64,
            port: u16,
        ) void {
            assert(!owner.host.stopped);
            assert(owner.host.head.chain.height == owner.host.catalog.height);
            self.base = driver.Driver(Host).init(owner.host, role, nonce, port);
            self.base.owner = owner;
            self.directory = null;
            self.remote = null;
            self.gossip = discovery.PeerSession.init(.{ .allow_outbound_crawl = role == .follow });
            self.base.session.config.relay = true;
            self.reset_relay(owner, false, 0);
            self.mempool_requested = false;
            self.pending_getheaders = false;
            self.pending_getheaders_ms = 0;
            self.pending_block_inv = null;
            self.stats = .{};
            assert(self.base.session.phase == .initial);
            assert(self.base.session.config.relay);
        }

        /// Begins the legacy handshake by producing the outbound `"version"` message.
        pub fn start(self: *Self, when: driver.Clock, out: *driver.Buffer) Error!peer.Message {
            const msg = try self.base.start(when, out);
            assert(self.base.session.phase == .version);
            assert(msg.payload.len > 0);
            return msg;
        }

        /// Exposes the read-only underlying peer session state.
        pub fn session(self: *const Self) *const peer.Session {
            assert(self.base.request.cursor <= self.base.request.count);
            assert(self.relay.pending_count <= tx_relay.max_pending_requests);
            return &self.base.session;
        }

        /// Returns true only for bounded followers (`.{ .follow = target }`) once block sync
        /// and initial remote mempool download have finished with no pending outbound work.
        /// Continuous followers (`.{ .follow = null }`) and servers (`.serve`) always return false.
        pub fn complete(self: *const Self) bool {
            assert(self.base.request.cursor <= self.base.request.count);
            assert(self.base.download.cursor <= self.base.download.count);
            return switch (self.base.role) {
                .serve => false,
                .follow => |maybe_target| blk: {
                    if (maybe_target == null) break :blk false;
                    if (self.base.download.phase != .complete) break :blk false;
                    if (!self.mempool_requested) break :blk false;
                    if (self.relay.mempool_pending) break :blk false;
                    if (self.relay.pending_count != 0) break :blk false;
                    if (self.has_outbound()) break :blk false;
                    break :blk true;
                },
            };
        }

        /// Queues a locally admitted transaction ID for outbound `"inv"` announcement.
        /// Silently skips pre-ready sessions, opted-out peers, duplicates, and queue overflow.
        pub fn announce(self: *Self, id: tx_relay.TxId) void {
            assert(self.relay.announce_count <= tx_relay.max_announce_queue);
            if (self.base.session.phase != .ready) return;
            _ = self.relay.queue_announcement(id) catch |err| switch (err) {
                error.AnnounceQueueFull => return,
                else => unreachable,
            };
            assert(self.relay.announce_count <= tx_relay.max_announce_queue);
        }

        /// Advances protocol timers: checks block-sync progress, peer heartbeat/timeout, and
        /// transaction/mempool request expiry; flushes queued `"inv"` when otherwise idle.
        pub fn tick(
            self: *Self,
            when: driver.Clock,
            nonce: u64,
            out: *driver.Buffer,
        ) Error!?peer.Message {
            const relay = &self.relay;
            assert(self.base.request.cursor <= self.base.request.count);
            assert(relay.pending_count <= tx_relay.max_pending_requests);
            const control = try self.base.tick(when, nonce, out);
            if (self.base.session.phase == .ready) {
                _ = try relay.tick(when.ms, null);
            }
            if (control) |msg| return msg;
            if (self.base.session.phase == .ready and
                !self.has_undrained_serve() and
                !self.pending_getheaders and
                relay.announce_count > 0)
            {
                return try self.flush_announcements_only(out);
            }
            if (self.directory != null and self.base.session.phase == .ready) {
                _ = try self.gossip.tick(when.ms);
                if (!self.has_undrained_serve()) return self.gossip.maybe_request_getaddr(when.ms);
            }
            return null;
        }

        /// Processes one decoded inbound frame, ensuring each message is handled at most once.
        /// Candidate transactions go through `owner.submit`, which queues the announcement on
        /// admission. The caller drains it and announces to each interested peer.
        pub fn receive(
            self: *Self,
            owner: *Owner,
            frame: wire.Frame,
            when: driver.Clock,
            out: *driver.Buffer,
        ) Error!?peer.Message {
            if (owner.host.stopped) return error.RecoveryRequired;
            if (self.has_undrained_serve()) return error.IncompleteResponse;
            try owner.refresh();
            assert(owner.host.network == self.base.session.config.network);
            const event = try self.base.session.on_frame(frame, when.ms);
            if (self.directory) |dir| {
                if (event == .ready and self.remote != null and self.base.role == .follow) {
                    const services = self.base.session.remote_services;
                    if (services & wire.service_network != 0) {
                        try dir.record_direct_peer(self.remote.?, services, when.seconds);
                    }
                }
                if (event == .data) {
                    const result = try self.gossip.on_frame(
                        discovery.default_directory_capacity,
                        dir,
                        frame,
                        when.ms,
                        when.seconds,
                        self.remote,
                        out,
                    );
                    switch (result) {
                        .reply => |msg| return msg,
                        .unhandled => {},
                        .addr_ingested, .ignored_repeat_getaddr => return null,
                    }
                }
            }
            return switch (event) {
                .send => |msg| msg,
                .ignored, .heartbeat => null,
                .ready => self.on_ready(owner, when, out),
                .data => |msg| self.on_data(owner, msg, when, out),
            };
        }

        /// Drains additional outbound messages queued by `receive` or `announce`: served `"tx"`,
        /// consolidated tx `"notfound"`, served `"block"` / block `"notfound"`, deferred
        /// `"getheaders"`, and batched `"inv"` announcements.
        pub fn more(
            self: *Self,
            owner: *Owner,
            out: *driver.Buffer,
        ) Error!?peer.Message {
            if (owner.host.stopped) return error.RecoveryRequired;
            if (self.base.session.phase != .ready) return null;
            try owner.refresh();
            self.sync_relay_config(owner);
            const ctx = relay_context(owner);

            if (self.has_undrained_tx_serve()) {
                const next = try self.relay.next_outbound(ctx, out);
                assert(next != null);
                return next;
            }
            if (self.base.request.cursor < self.base.request.count) {
                const next = try self.base.more(owner.host, out);
                assert(next != null);
                return next;
            }
            if (self.pending_getheaders) {
                self.pending_getheaders = false;
                if (try self.maybe_start_headers(owner, self.pending_getheaders_ms, out)) |gh| {
                    return gh;
                }
            }
            if (self.relay.announce_count > 0) {
                return self.relay.next_outbound(ctx, out);
            }
            return null;
        }

        fn reset_relay(
            self: *Self,
            owner: *const Owner,
            peer_relay: bool,
            now_ms: u64,
        ) void {
            const limits = self.base.session.limits;
            limits.assert_valid();
            self.relay.config = .{
                .limits = limits,
                .allow_v5_relay = owner.pending.next_epoch.at_least(.nu5),
                .peer_relay = peer_relay,
            };
            self.relay.last_ms = now_ms;
            self.relay.pending_count = 0;
            self.relay.mempool_pending = false;
            self.relay.mempool_deadline_ms = 0;
            self.relay.serve_count = 0;
            self.relay.serve_cursor = 0;
            self.relay.serve_missing_count = 0;
            self.relay.announce_count = 0;
            self.relay.allowance = .{};
            self.relay.known_len = 0;
            self.relay.known_cursor = 0;
            self.relay.rejected_len = 0;
            self.relay.rejected_cursor = 0;
            self.relay.unsolicited_count = 0;
            self.relay.stats = .{};
            assert(self.relay.pending_count == 0);
            assert(self.relay.announce_count == 0);
        }

        fn sync_relay_config(self: *Self, owner: *const Owner) void {
            assert(self.base.session.phase == .ready);
            assert(owner.pending.stamp.same(owner.host.index.stamp));
            self.relay.config.allow_v5_relay = owner.pending.next_epoch.at_least(.nu5);
        }

        fn relay_context(owner: *const Owner) tx_relay.Context {
            assert(!owner.host.stopped);
            assert(owner.pending.stamp.same(owner.host.index.stamp));
            return .{
                .pool = &owner.pending.pool,
                .tx_index = if (owner.indexed) &owner.lookup else null,
                .cat = if (owner.indexed) &owner.host.catalog else null,
            };
        }

        fn has_undrained_tx_serve(self: *const Self) bool {
            const relay = &self.relay;
            assert(relay.serve_cursor <= relay.serve_count);
            assert(relay.serve_missing_count <= tx_relay.max_serve_items);
            return relay.serve_cursor < relay.serve_count or
                relay.serve_missing_count > 0;
        }

        fn has_undrained_serve(self: *const Self) bool {
            assert(self.base.request.cursor <= self.base.request.count);
            return self.base.request.cursor < self.base.request.count or
                self.has_undrained_tx_serve();
        }

        fn has_outbound(self: *const Self) bool {
            assert(self.relay.announce_count <= tx_relay.max_announce_queue);
            return self.has_undrained_serve() or
                self.pending_getheaders or
                self.relay.announce_count > 0;
        }

        fn flush_announcements_only(self: *Self, out: *driver.Buffer) Error!?peer.Message {
            const relay = &self.relay;
            assert(relay.serve_cursor == relay.serve_count);
            assert(relay.serve_missing_count == 0);
            assert(relay.announce_count > 0);
            return relay.next_outbound(.{ .pool = &empty_pool }, out);
        }

        fn maybe_request_mempool(self: *Self, now_ms: u64) Error!?peer.Message {
            assert(self.base.session.phase == .ready);
            if (self.mempool_requested) return null;
            const msg = try self.relay.request_mempool(now_ms);
            self.mempool_requested = true;
            self.stats.mempool_requests +|= 1;
            assert(self.relay.mempool_pending);
            return msg;
        }

        fn maybe_start_headers(
            self: *Self,
            owner: *const Owner,
            now_ms: u64,
            out: *driver.Buffer,
        ) Error!?peer.Message {
            assert(self.base.session.phase == .ready);
            if (self.base.role != .follow) return null;
            if (self.base.resume_by_ms != null) return null;
            if (owner.host.catalog.height >= self.base.download.until) return null;
            if (self.base.download.phase != .complete and self.base.download.phase != .idle) {
                return null;
            }
            self.base.download.phase = .idle;
            self.stats.block_inv_requeries +|= 1;
            const msg = try self.base.download.request(
                &owner.host.catalog,
                self.base.session.limits,
                out,
                now_ms,
            );
            assert(msg != null);
            return msg;
        }

        fn on_ready(
            self: *Self,
            owner: *const Owner,
            when: driver.Clock,
            out: *driver.Buffer,
        ) Error!?peer.Message {
            assert(self.base.session.phase == .ready);
            self.reset_relay(owner, self.base.session.remote_relay, when.ms);
            if (self.base.role == .serve) return null;
            const limits = self.base.session.limits;
            if (try self.base.download.request(&owner.host.catalog, limits, out, when.ms)) |msg| {
                return msg;
            }
            assert(self.base.download.phase == .complete);
            return self.maybe_request_mempool(when.ms);
        }

        fn on_data(
            self: *Self,
            owner: *Owner,
            msg: peer.Message,
            when: driver.Clock,
            out: *driver.Buffer,
        ) Error!?peer.Message {
            assert(self.base.session.phase == .ready);
            assert(!self.has_undrained_serve());
            self.sync_relay_config(owner);
            const cmd = msg.command;
            if (std.mem.eql(u8, cmd, "inv")) return self.on_inv(owner, msg, when, out);
            if (std.mem.eql(u8, cmd, "getdata")) return self.on_getdata(owner, msg, when, out);
            if (std.mem.eql(u8, cmd, "notfound")) return self.on_notfound(owner, msg, when, out);
            if (std.mem.eql(u8, cmd, "tx")) return self.on_tx(owner, msg, when, out);
            if (std.mem.eql(u8, cmd, "mempool")) return self.on_mempool(owner, msg, when, out);
            return self.on_base_data(owner, msg, when, out);
        }

        fn on_base_data(
            self: *Self,
            owner: *Owner,
            msg: peer.Message,
            when: driver.Clock,
            out: *driver.Buffer,
        ) Error!?peer.Message {
            assert(self.base.session.phase == .ready);
            assert(!self.has_undrained_serve());
            const reply = try self.base.data(owner.host, msg, when, out);
            try owner.refresh();
            self.sync_relay_config(owner);
            if (reply != null) return reply;
            if (self.base.role == .follow and self.base.download.phase == .complete) {
                return self.on_sync_caught_up(owner, when, out);
            }
            return null;
        }

        fn on_sync_caught_up(
            self: *Self,
            owner: *const Owner,
            when: driver.Clock,
            out: *driver.Buffer,
        ) Error!?peer.Message {
            assert(self.base.role == .follow);
            assert(self.base.download.phase == .complete);
            if (self.pending_block_inv) |hash| {
                self.pending_block_inv = null;
                if (owner.host.catalog.height_of(hash) == null) {
                    if (try self.maybe_start_headers(owner, when.ms, out)) |gh| return gh;
                }
            }
            return self.maybe_request_mempool(when.ms);
        }

        fn on_inv(
            self: *Self,
            owner: *const Owner,
            msg: peer.Message,
            when: driver.Clock,
            out: *driver.Buffer,
        ) Error!?peer.Message {
            const ctx = relay_context(owner);
            const outcome = try self.relay.on_message(ctx, msg, when.ms, out);
            assert(outcome.handled);
            if (!outcome.has_blocks or self.base.role != .follow) return outcome.response;
            if (owner.host.catalog.height >= self.base.download.until) return outcome.response;

            const count = validated_inv_count(msg.payload);
            const unknown = first_unknown_block(&owner.host.catalog, msg.payload, count) orelse {
                return outcome.response;
            };
            if (self.base.download.phase == .complete or self.base.download.phase == .idle) {
                if (outcome.response == null) {
                    return self.maybe_start_headers(owner, when.ms, out);
                }
                self.pending_getheaders = true;
                self.pending_getheaders_ms = when.ms;
            } else {
                self.pending_block_inv = unknown;
                self.pending_getheaders_ms = when.ms;
            }
            return outcome.response;
        }

        fn on_getdata(
            self: *Self,
            owner: *Owner,
            msg: peer.Message,
            when: driver.Clock,
            out: *driver.Buffer,
        ) Error!?peer.Message {
            const limits = self.base.session.limits;
            const count = try wire.validate_inventory(msg.payload, limits);
            const kinds = count_inventory_kinds(msg.payload, count);
            assert(kinds.blocks + kinds.txs == count);

            if (kinds.txs == 0 and kinds.blocks > 0) {
                return self.base.data(owner.host, msg, when, out);
            }
            const ctx = relay_context(owner);
            if (kinds.blocks == 0) {
                const outcome = try self.relay.on_message(ctx, msg, when.ms, out);
                assert(outcome.handled);
                return outcome.response;
            }
            if (kinds.blocks > sync.served_per_request) return error.BufferTooSmall;
            var block_buf: [block_getdata_bytes]u8 = undefined;
            const block_payload = try extract_block_getdata(
                msg.payload,
                count,
                limits,
                &block_buf,
            );
            const outcome = try self.relay.on_message(ctx, msg, when.ms, out);
            assert(outcome.handled);
            assert(outcome.response != null);
            try self.base.request.init(block_payload, limits);
            self.stats.mixed_getdata_received +|= 1;
            assert(self.base.request.count == kinds.blocks);
            return outcome.response;
        }

        fn on_notfound(
            self: *Self,
            owner: *Owner,
            msg: peer.Message,
            when: driver.Clock,
            out: *driver.Buffer,
        ) Error!?peer.Message {
            const ctx = relay_context(owner);
            const outcome = try self.relay.on_message(ctx, msg, when.ms, out);
            assert(outcome.handled);
            assert(outcome.response == null);
            if (outcome.has_blocks and
                self.base.role == .follow and
                self.base.download.phase == .body)
            {
                const count = validated_inv_count(msg.payload);
                const wanted = self.base.download.expected[self.base.download.cursor];
                if (notfound_matches_block(msg.payload, count, wanted)) {
                    return self.base.data(owner.host, msg, when, out);
                }
            }
            return null;
        }

        fn on_tx(
            self: *Self,
            owner: *Owner,
            msg: peer.Message,
            when: driver.Clock,
            out: *driver.Buffer,
        ) Error!?peer.Message {
            const ctx = relay_context(owner);
            const outcome = try self.relay.on_message(ctx, msg, when.ms, out);
            assert(outcome.handled);
            assert(outcome.response == null);
            const cand = outcome.candidate_tx orelse return null;
            _ = owner.submit(cand.raw, when.seconds) catch |err| switch (err) {
                error.RecoveryRequired => return error.RecoveryRequired,
                error.AlreadyPresent, error.AlreadyConfirmed => {
                    self.stats.txs_duplicate +|= 1;
                    return null;
                },
                else => {
                    self.relay.record_rejected(cand.id);
                    self.stats.txs_rejected +|= 1;
                    return null;
                },
            };
            self.stats.txs_admitted +|= 1;
            assert(owner.event_count != 0);
            return null;
        }

        fn on_mempool(
            self: *Self,
            owner: *const Owner,
            msg: peer.Message,
            when: driver.Clock,
            out: *driver.Buffer,
        ) Error!?peer.Message {
            const ctx = relay_context(owner);
            const outcome = try self.relay.on_message(ctx, msg, when.ms, out);
            assert(outcome.handled);
            assert(outcome.response != null);
            return outcome.response;
        }
    };
}

pub const Production = Relay(node.Production);
pub const Trial = Relay(node.Trial);

test {
    _ = @import("relay_driver_test.zig");
}
