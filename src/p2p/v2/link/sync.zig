//! Reorg-capable sync controller bridging `chain_locator.Planner`, `v2_exchange`,
//! and `node.Production` / `node.Trial` (`open_fork` / `extend_fork` / `select_fork` / `accept`).
//!
//! Pure sans-I/O, zero heap allocation, zero wall clock, zero recursion. Ensures:
//! - Straight-line extensions (`ancestor == local_height`) use `host.accept` in bounded
//!   `<= 160`-block verified batches, continuing cleanly across >64 and >160 blocks.
//! - Competing forks (`ancestor < local_height`, depth `<= 100`) are only opened via
//!   `host.open_fork` after `chain_locator.Planner` proves strictly greater PoW work
//!   (`peer_suffix_work > local_suffix_work`) with full contextual difficulty checks.
//! - Equal-work or lower-work forks keep the original chain (`removed == 0`).
//! - Every downloaded Stream 6 block hash is verified against the planner's retained header
//!   before `host.accept` or `host.extend_fork`, failing closed on any mismatch or rejection.
//! - Reorgs longer than `journal.replacement_max` (160) commit at the first winning batch
//!   (`<= 160` blocks) via `host.select_fork` and seamlessly resume straight-line sync.
//!
//! Provenance: Zakura Stream 5 v9 / Stream 6 v3 sync semantics (`src/v2_exchange*.zig`,
//! MIT / Apache-2.0) and atomic inactive-bank fork replacement (`src/node/host.zig`,
//! `src/node/branch.zig`).

const std = @import("std");
const assert = std.debug.assert;
const branch = @import("../../../node/root.zig").branch;
const catalog = @import("../../../storage/root.zig").catalog;
const locator = @import("../locator.zig");
const v2 = @import("../../../wire/root.zig").v2;
const v2_exchange = @import("../exchange/root.zig");

pub const Error = locator.Error || v2_exchange.Error;

pub const BlockApplyResult = struct {
    removed: u32 = 0,
    reorg_committed: bool = false,
};

const Download = struct {
    active: bool = false,
    is_reorg: bool = false,
    lease: branch.Lease = undefined,
    ancestor_height: u32 = 0,
    next_height: u32 = 0,
    end_height: u32 = 0,
    expected_local_height: u32 = 0,
    expected_local_tip: [32]u8 = @splat(0),
};

/// Bounded per-link chain-selection and fork-download controller for `Host` types supporting
/// `catalog`, `open_fork`, `extend_fork`, and `select_fork`.
pub const Controller = struct {
    planner: locator.Planner = undefined,
    initialized: bool = false,
    download: Download = .{},
    download_aborted: bool = false,
    // A competing input (another peer, BPv1 or a local block) advanced the
    // owner during a Stream 6 request. Drain its remaining frames through
    // BlocksDone or RangeUnavailable before issuing a new range on this stream.
    draining_blocks: bool = false,
    latest_peer_status: ?v2.header_sync.Status = null,
    settled_peer_hash: ?[32]u8 = null,
    settled_peer_height: u32 = 0,

    pub fn init(cat: *const catalog.Catalog) Error!Controller {
        const planner = try locator.Planner.init(cat, .{});
        assert(planner.snapshot_height == cat.height);
        assert(!planner.is_stale(cat));
        return .{
            .planner = planner,
            .initialized = true,
        };
    }

    pub fn in_download(self: *const Controller) bool {
        assert(self.initialized);
        assert(!self.download.active or self.download.next_height <= self.download.end_height);
        return self.download.active;
    }

    pub fn tracked_height(self: *const Controller) ?u32 {
        assert(self.initialized);
        if (self.download.active) return self.download.end_height;
        if (self.planner.retained_len > 0) {
            return self.planner.retained[self.planner.retained_len - 1].height;
        }
        return null;
    }

    pub fn release_fork(self: *Controller, host: anytype) void {
        assert(self.initialized);
        if (!self.download.active or !self.download.is_reorg) return;
        _ = host.cancel_fork(self.download.lease);
        assert(!host.owns_fork(self.download.lease));
    }

    /// The other transport can replace a pending fork without changing the selected tip.
    pub fn sync_host(self: *Controller, host: anytype) Error!void {
        assert(self.initialized);
        if (self.download.active and self.download.is_reorg) {
            if (!host.owns_fork(self.download.lease) or !host.has_live_fork()) {
                self.release_fork(host);
                self.begin_drain(&host.catalog);
                return;
            }
            assert(self.download.lease.parent.same(host.index.stamp));
        }
        try self.sync_local_tip(&host.catalog);
    }

    fn begin_drain(self: *Controller, cat: *const catalog.Catalog) void {
        assert(self.download.active);
        self.draining_blocks = true;
        self.download = .{};
        self.download_aborted = false;
        self.reset_and_reseed(cat);
        assert(!self.planner.is_stale(cat));
    }

    /// Detects unexpected external changes to `host.catalog` and resets stale state safely.
    pub fn sync_local_tip(self: *Controller, cat: *const catalog.Catalog) Error!void {
        assert(self.initialized);
        if (self.download.active) {
            const moved = cat.height != self.download.expected_local_height or
                !std.mem.eql(u8, &cat.tip(), &self.download.expected_local_tip);
            if (!moved) return;
            self.begin_drain(cat);
            return;
        }
        if (self.planner.is_stale(cat)) {
            self.download_aborted = false;
            self.reset_and_reseed(cat);
        }
        assert(!self.planner.is_stale(cat));
    }

    // The Stream 6 decoder already checked the outstanding request and any
    // tracked header. An obsolete response cannot publish a block. Detect
    // conflicting payloads for a known header even on this discard path.
    pub fn drain_block(
        self: *const Controller,
        cat: *const catalog.Catalog,
        cand: *const v2_exchange.CandidateBlock,
    ) Error!void {
        assert(self.initialized and self.draining_blocks);
        assert(!self.download.active);
        if (cand.height > cat.height) return;
        const entry = &cat.entries[cand.height];
        if (!std.mem.eql(u8, &entry.hash, &cand.header_hash)) return;
        const bytes = cat.at(cand.height) catch return error.UnexpectedBlockHash;
        if (!std.mem.eql(u8, bytes, cand.bytes)) return error.UnexpectedBlockHash;
        assert(bytes.len == cand.bytes.len);
    }

    pub fn on_peer_status(
        self: *Controller,
        cat: *const catalog.Catalog,
        status: v2.header_sync.Status,
    ) Error!void {
        assert(self.initialized);
        self.latest_peer_status = status;
        if (self.download.active) return;

        if (self.planner.is_settled()) {
            if (!self.status_changed_from_settled(&status)) return;
            self.download_aborted = false;
            self.planner.reset_for_tip(cat);
            self.settled_peer_hash = null;
        } else {
            self.download_aborted = false;
        }
        try self.planner.on_peer_status(cat, status);
    }

    fn status_changed_from_settled(
        self: *const Controller,
        status: *const v2.header_sync.Status,
    ) bool {
        assert(self.planner.is_settled());
        if (self.settled_peer_hash) |h| {
            return self.settled_peer_height != status.selected_tip_height or
                !std.mem.eql(u8, &h, &status.selected_tip_hash);
        }
        if (!self.download_aborted) {
            if (self.planner.current_decision()) |dec| {
                if (dec == .select_candidate) {
                    const plan = dec.select_candidate;
                    return plan.peer_target_height != status.selected_tip_height or
                        !std.mem.eql(u8, &plan.peer_target_hash, &status.selected_tip_hash);
                }
            }
        }
        return true;
    }

    pub fn on_headers_page(
        self: *Controller,
        cat: *const catalog.Catalog,
        ev: *const v2_exchange.header_sync.HeadersPageEvent,
        now_seconds: u64,
    ) Error!void {
        assert(self.initialized);
        if (self.download.active) {
            if (self.planner.draining) |*d| {
                if (ev.subscription_id != d.sub_id) return error.UnsolicitedHeaders;
                if (!std.mem.eql(u8, &ev.page.initial_target_tip_hash, &d.target_hash)) {
                    return error.TargetMismatch;
                }
                d.pages_received += 1;
                if (ev.reaches_initial_target) d.reached_target = true;
                d.cursor = .{
                    .height = ev.last_height,
                    .hash = ev.last_hash,
                    .headers = d.cursor.headers + ev.count,
                    .bytes = d.cursor.bytes + ev.payload_len,
                };
                return;
            }
            return error.UnsolicitedHeaders;
        }
        try self.planner.on_headers_page(cat, &ev.page, ev.payload_len, now_seconds);
    }

    pub fn on_outcome(
        self: *Controller,
        cat: *const catalog.Catalog,
        out: *const v2.header_sync.HeadersOutcome,
    ) Error!void {
        assert(self.initialized);
        if (self.download.active) {
            try self.planner.consume_draining_outcome(out);
            return;
        }
        try self.planner.on_outcome(cat, out);
    }

    pub fn on_header_stream_reset(self: *Controller, cat: *const catalog.Catalog) void {
        assert(self.initialized);
        self.planner.clear_draining();
        if (!self.download.active) self.reset_and_reseed(cat);
        assert(!self.planner.has_draining());
    }

    pub fn on_range_unavailable(self: *Controller, host: anytype) void {
        assert(self.initialized);
        if (self.download.active) {
            self.release_fork(host);
            self.download = .{};
            self.download_aborted = true;
            self.planner.close_paused_subscription();
            if (self.latest_peer_status) |st| {
                self.settled_peer_hash = st.selected_tip_hash;
                self.settled_peer_height = st.selected_tip_height;
            }
        }
        assert(!self.download.active);
    }

    /// Validates and applies one Stream 6 `CandidateBlock` to `host.accept` or `host.extend_fork`,
    /// committing `host.select_fork` atomically once the winning fork batch completes.
    pub fn on_candidate_block(
        self: *Controller,
        comptime Host: type,
        host: *Host,
        exchange: *v2_exchange.Exchange,
        cand: *const v2_exchange.CandidateBlock,
        now_seconds: u64,
        owner: ?*@import("../../../node/root.zig").service.Service(Host),
    ) !BlockApplyResult {
        assert(self.initialized and self.download.active);
        if (cand.height != self.download.next_height or cand.height > self.download.end_height) {
            exchange.reject_candidate_block();
            return error.UnexpectedBlockHash;
        }
        const expected = self.planner.retained_header(cand.height) orelse {
            exchange.reject_candidate_block();
            return error.UnexpectedBlockHash;
        };
        if (!std.mem.eql(u8, &cand.header_hash, &expected.hash)) {
            exchange.reject_candidate_block();
            return error.UnexpectedBlockHash;
        }
        if (!self.download.is_reorg) {
            _ = host.accept(cand.bytes, now_seconds) catch |err| {
                exchange.reject_candidate_block();
                return err;
            };
            // The next candidate in this pump can overwrite the index before-images.
            // Refresh service projections while this publication is still available.
            if (owner) |svc| svc.refresh() catch return error.RecoveryRequired;
            self.download.expected_local_height = host.catalog.height;
            self.download.expected_local_tip = host.catalog.tip();
            self.download.next_height += 1;
            exchange.advertise_status();
            if (self.download.next_height > self.download.end_height) {
                self.finish_download(&host.catalog);
            }
            return .{};
        }

        host.extend_fork(self.download.lease, cand.bytes, now_seconds) catch |err| {
            exchange.reject_candidate_block();
            return err;
        };
        self.download.next_height += 1;
        if (self.download.next_height > self.download.end_height) {
            if (owner) |svc| assert(svc.host == host);
            const lease = self.download.lease;
            const selected = if (owner) |svc| svc.select_fork(lease) else host.select_fork(lease);
            const removed = selected catch |err| {
                exchange.reject_candidate_block();
                return err;
            };
            exchange.advertise_status();
            self.finish_download(&host.catalog);
            assert(removed >= 1);
            return .{ .removed = removed, .reorg_committed = true };
        }
        return .{};
    }

    /// Drives the next Stream 5 probe action or Stream 6 block-batch request.
    pub fn plan_step(
        self: *Controller,
        comptime Host: type,
        host: *Host,
        exchange: *v2_exchange.Exchange,
        follow_target: ?u32,
        now_seconds: u64,
    ) !void {
        assert(self.initialized);
        if (!exchange.is_established()) return;
        if (self.draining_blocks) {
            assert(!self.download.active);
            if (exchange.blocks) |*bs| {
                if (bs.has_inflight_requests()) return;
            }
            self.draining_blocks = false;
        }

        if (self.download.active) {
            try self.pump_download_requests(host, exchange);
            return;
        }
        const hs = &(exchange.headers orelse {
            self.planner.clear_draining();
            return;
        });
        if (self.planner.needs_draining_close()) {
            if (hs.pending_sub_tx != null) return;
            const act = try self.planner.poll_action(&host.catalog);
            try self.dispatch_action(Host, host, exchange, hs, act, follow_target, now_seconds);
            return;
        }
        if (self.download_aborted) return;
        if (follow_target) |target| {
            if (host.catalog.height >= target) return;
        }
        if (self.planner.phase == .idle) {
            if (self.latest_peer_status) |st| {
                try self.planner.on_peer_status(&host.catalog, st);
            } else return;
        }
        if (self.planner.phase == .need_open and
            (hs.sub != null or hs.pending_sub_tx != null or self.planner.has_draining()))
        {
            return;
        }
        if (hs.pending_sub_tx != null and self.planner.phase != .decided) return;
        const act = try self.planner.poll_action(&host.catalog);
        try self.dispatch_action(Host, host, exchange, hs, act, follow_target, now_seconds);
    }

    fn dispatch_action(
        self: *Controller,
        comptime Host: type,
        host: *Host,
        exchange: *v2_exchange.Exchange,
        hs: *v2_exchange.header_sync.HeaderSyncState,
        act: locator.Action,
        follow_target: ?u32,
        now_seconds: u64,
    ) !void {
        assert(self.initialized);
        switch (act) {
            .idle => {},
            .open_subscription => |req| {
                hs.clear_tracked();
                try hs.open_custom_subscription(
                    req.subscription_id,
                    req.target_hash,
                    self.planner.active.target_height,
                    req.acknowledged,
                    req.locators.slice(),
                    req.locators.height_slice(),
                    req.added_credit_headers,
                    req.added_credit_bytes,
                );
            },
            .grant_credit => |req| {
                try hs.queue_custom_grant(
                    req.subscription_id,
                    req.update_sequence,
                    req.target_hash,
                    req.acknowledged,
                    req.added_credit_headers,
                    req.added_credit_bytes,
                );
            },
            .close_subscription => |req| {
                try hs.queue_custom_close(
                    req.subscription_id,
                    req.update_sequence,
                    req.target_hash,
                    req.acknowledged,
                );
            },
            .decided => |dec| try self.handle_decision(
                Host,
                host,
                exchange,
                dec,
                follow_target,
                now_seconds,
            ),
        }
    }

    /// Returns whether a `.follow` link using this controller has settled or reached `target`.
    pub fn is_complete(
        self: *const Controller,
        follow_target: ?u32,
        local_height: u32,
        exchange: *const v2_exchange.Exchange,
    ) bool {
        assert(self.initialized);
        if (self.download.active) return false;
        if (follow_target) |target| return local_height >= target;
        if (!exchange.is_established()) return false;
        const bs = &(exchange.blocks orelse return false);
        if (bs.peer_status == null or bs.has_inflight_requests()) return false;
        const hs = &(exchange.headers orelse return false);
        if (hs.peer_status == null or hs.sub != null or hs.pending_sub_tx != null) return false;
        if (self.download_aborted) return true;
        const dec = self.planner.current_decision() orelse return false;
        return switch (dec) {
            .same_tip, .rejected => true,
            .select_candidate => false,
        };
    }

    fn handle_decision(
        self: *Controller,
        comptime Host: type,
        host: *Host,
        exchange: *v2_exchange.Exchange,
        dec: locator.Decision,
        follow_target: ?u32,
        now_seconds: u64,
    ) !void {
        switch (dec) {
            .same_tip, .rejected => {
                if (self.latest_peer_status) |st| {
                    self.settled_peer_hash = st.selected_tip_hash;
                    self.settled_peer_height = st.selected_tip_height;
                }
            },
            .select_candidate => |plan| {
                const bs = &(exchange.blocks orelse return);
                const bpeer = bs.peer_status orelse return;
                if (bs.has_inflight_requests()) return;
                const end_h = if (!plan.is_reorg and follow_target != null)
                    @min(plan.end_height, follow_target.?)
                else
                    plan.end_height;
                if (plan.start_height < bpeer.servable_low) {
                    self.download_aborted = true;
                    self.planner.close_paused_subscription();
                    if (self.latest_peer_status) |st| {
                        self.settled_peer_hash = st.selected_tip_hash;
                        self.settled_peer_height = st.selected_tip_height;
                    }
                    return;
                }
                const dl_end = if (plan.is_reorg) blk: {
                    if (end_h > bpeer.servable_high) return;
                    break :blk end_h;
                } else blk: {
                    if (bpeer.servable_high < plan.start_height) return;
                    break :blk @min(end_h, bpeer.servable_high);
                };

                if (plan.is_reorg) {
                    const lease = try host.open_fork(plan.ancestor_height, now_seconds);
                    self.download = .{
                        .active = true,
                        .is_reorg = true,
                        .lease = lease,
                        .ancestor_height = plan.ancestor_height,
                        .next_height = plan.start_height,
                        .end_height = dl_end,
                        .expected_local_height = host.catalog.height,
                        .expected_local_tip = host.catalog.tip(),
                    };
                } else {
                    if (@hasDecl(Host, "authenticate_checkpoints")) {
                        try self.authenticate_straight(Host, host);
                    }
                    self.download = .{
                        .active = true,
                        .ancestor_height = plan.ancestor_height,
                        .next_height = plan.start_height,
                        .end_height = dl_end,
                        .expected_local_height = host.catalog.height,
                        .expected_local_tip = host.catalog.tip(),
                    };
                }
                try self.pump_download_requests(host, exchange);
            },
        }
    }

    fn authenticate_straight(self: *const Controller, comptime Host: type, host: *Host) !void {
        assert(self.initialized);
        const base_h = host.catalog.height;
        const n: usize = self.planner.retained_len;
        if (n == 0) return;
        var parents: [locator.max_retained_headers][32]u8 = undefined;
        var hashes: [locator.max_retained_headers][32]u8 = undefined;
        var count: usize = 0;
        for (self.planner.retained[0..n]) |hdr| {
            if (hdr.height != base_h + 1 + @as(u32, @intCast(count))) break;
            parents[count] = hdr.parent;
            hashes[count] = hdr.hash;
            count += 1;
        }
        if (count == 0) return;
        assert(count <= locator.max_retained_headers);
        _ = try host.authenticate_checkpoints(
            base_h,
            host.catalog.tip(),
            parents[0..count],
            hashes[0..count],
        );
    }

    fn pump_download_requests(
        self: *Controller,
        host: anytype,
        exchange: *v2_exchange.Exchange,
    ) Error!void {
        assert(self.download.active);
        const bs = &(exchange.blocks orelse return);
        const bpeer = bs.peer_status orelse return;
        if (bs.has_inflight_requests()) return;
        if (self.download.next_height > self.download.end_height) return;
        if (self.download.next_height < bpeer.servable_low or
            self.download.next_height > bpeer.servable_high)
        {
            self.on_range_unavailable(host);
            return;
        }
        const remaining = self.download.end_height - self.download.next_height + 1;
        const avail = bpeer.servable_high - self.download.next_height + 1;
        const count = @min(remaining, @min(avail, bpeer.max_blocks_per_response));
        assert(count >= 1);
        try bs.request_range(self.download.next_height, count);
    }

    fn finish_download(self: *Controller, cat: *const catalog.Catalog) void {
        self.download = .{};
        if (!self.planner.resume_after_batch(cat)) {
            self.settled_peer_hash = null;
        }
        assert(!self.download.active);
        assert(!self.planner.is_stale(cat));
    }

    fn reset_and_reseed(self: *Controller, cat: *const catalog.Catalog) void {
        self.planner.reset_for_tip(cat);
        self.settled_peer_hash = null;
        assert(self.planner.snapshot_height == cat.height);
    }
};
