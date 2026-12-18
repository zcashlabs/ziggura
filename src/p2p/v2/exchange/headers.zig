//! Zakura P2P v2 Stream 5, Version 9 headers-first sync state machine.
//!
//! Pure sans-I/O publisher and subscriber state machine built on `v2.header_sync` codecs,
//! `block.Header`, `headers.check_pow`, and `ChainSource`. Zero heap allocation, zero I/O,
//! bounded credit and verified-header tracking.
//!
//! Provenance: Stream 5 v9 state rules (`Status`, `SubscribeHeaders` open/grant/close,
//! `Headers` linkage/target-marker/credit checks, and `HeadersOutcome`) derived from stock
//! Zakura (`zakura-network/src/zakura/header_sync/v9/{publisher,subscriber}.rs`, MIT/Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const block = @import("../../../consensus/root.zig").block;
const codec_chain = @import("../../../common/root.zig").codec;
const headers = @import("../../../consensus/root.zig").headers;
const rules = @import("../../../chain/root.zig").rules;
const v2 = @import("../../../wire/root.zig").v2;
const ctrl = @import("control.zig");
const src = @import("source.zig");

/// Compile-time bounds for bounded zero-heap serving and verified header tracking.
pub const max_serve_page_headers: u32 = 8;
pub const max_tracked_headers: usize = 64;
pub const default_sub_window_headers: u32 = 32;
pub const max_pub_tombstones: usize = 8;
pub const max_pub_cursor_history: usize = 512;

comptime {
    assert(max_serve_page_headers >= 1);
    assert(max_serve_page_headers <= v2.header_sync.max_range);
    assert(max_tracked_headers >= default_sub_window_headers);
    assert(default_sub_window_headers <= v2.header_sync.max_push_credit_headers);
    assert(max_pub_tombstones >= 1);
    assert(max_pub_cursor_history >= 256);
    assert(max_pub_cursor_history <= 4_096);
}

/// Explicit error set for Stream 5, Version 9 header-sync state transitions.
pub const Error = v2.CodecError || headers.Error || error{
    AboveAdvertisedCaps,
    ChangedSubscriptionFields,
    CreditExhausted,
    CreditOverflow,
    DuplicateSubscription,
    InvalidAckCursor,
    InvalidLinkage,
    InvalidMarker,
    InvalidParent,
    InvalidSequence,
    LowerLocatorPassed,
    MissingPeerStatus,
    MissingSource,
    NoLiveSubscription,
    PastTarget,
    ReusedSubscriptionId,
    SchemaMismatch,
    TargetHeightMismatch,
    TargetMismatch,
    TrackedHeadersFull,
    UnadvertisedSchema,
    UnexpectedOutcome,
    UnsolicitedHeaders,
};

/// One structurally parsed and PoW-verified header retained for Stream 6 block verification.
pub const TrackedHeader = struct {
    height: u32,
    hash: [32]u8,
    parent: [32]u8,
    body_size: u32,
};

/// Summary emitted when a `Headers` page passes all linkage, PoW, credit, and marker checks.
pub const HeadersPageEvent = struct {
    subscription_id: u64,
    first_height: u32,
    last_height: u32,
    count: u32,
    payload_len: u32,
    last_hash: [32]u8,
    reaches_initial_target: bool,
    page: v2.header_sync.HeadersPage,
};

/// Inbound Stream 5 event returned from `on_frame`.
pub const Event = union(enum) {
    status: v2.header_sync.Status,
    subscribe_received: v2.header_sync.SubscribeHeaders,
    headers_page: HeadersPageEvent,
    headers_outcome: v2.header_sync.HeadersOutcome,
};

const PendingSubscribe = struct {
    operation: v2.header_sync.Operation,
    subscription_id: u64,
    update_sequence: u32,
    target_hash: [32]u8,
    acknowledged: v2.header_sync.Cursor,
    locators: [src.max_v9_locators][32]u8,
    locator_count: u8,
    added_credit_headers: u32,
    added_credit_bytes: u32,
    schema: v2.header_sync.AuxSchema,
};

const LiveSub = struct {
    id: u64,
    next_seq: u32,
    target_hash: [32]u8,
    target_height: u32,
    caps_headers: u32,
    caps_bytes: u32,
    locators: [src.max_v9_locators][32]u8,
    locator_heights: [src.max_v9_locators]u32,
    locator_count: u8,
    matched_locator_index: ?u8,
    schema: v2.header_sync.AuxSchema,
    reached_target: bool,
    close_sent: bool,
    pages_received: u32,
    credit_headers: u32,
    credit_bytes: u32,
    window_headers: u32,
    stop_height: ?u32,
    cursor: v2.header_sync.Cursor,
    external_tracking: bool = false,
};

const LivePub = struct {
    id: u64,
    last_seq: u32,
    target_hash: [32]u8,
    target_height: u32,
    cursor_height: u32,
    cursor_hash: [32]u8,
    ack_cursor: v2.header_sync.Cursor,
    granted_headers: u64,
    granted_bytes: u64,
    sent_headers: u64,
    sent_bytes: u64,
    credit_headers: u32,
    credit_bytes: u32,
    schema: v2.header_sync.AuxSchema,
};

const PubTombstone = struct {
    id: u64,
    last_seq: u32,
    granted_headers: u64,
    granted_bytes: u64,
    consumed_headers: u64,
    consumed_bytes: u64,
    closed: bool,
};

/// Bounded Stream 5, Version 9 header-sync state machine.
pub const HeaderSyncState = struct {
    network: rules.Network,
    header_bytes: u32,
    outbound_frame_cap: u32,
    max_message_bytes: u32,
    status_dirty: bool = true,
    peer_status: ?v2.header_sync.Status = null,
    next_sub_id: u64 = 1,
    sub: ?LiveSub = null,
    pub_sub: ?LivePub = null,
    pending_sub_tx: ?PendingSubscribe = null,
    pending_outcome_tx: ?v2.header_sync.HeadersOutcome = null,
    tracked: [max_tracked_headers]TrackedHeader = undefined,
    tracked_head: usize = 0,
    tracked_len: usize = 0,
    pub_tombstones: [max_pub_tombstones]PubTombstone = undefined,
    pub_tombstone_head: usize = 0,
    pub_tombstone_len: usize = 0,
    pub_cursors: [max_pub_cursor_history]u64 = undefined,
    pub_cursors_head: usize = 0,
    pub_cursors_len: usize = 0,

    pub fn init(
        network: rules.Network,
        outbound_frame_cap: u32,
        max_message_bytes: u32,
    ) HeaderSyncState {
        const hdr_bytes = ctrl.header_bytes_for(network);
        const eff_msg = @min(
            max_message_bytes,
            @min(v2.header_sync.max_message_bytes, outbound_frame_cap -| v2.frame_header_bytes),
        );
        assert(hdr_bytes == 177 or hdr_bytes == 1487);
        assert(eff_msg >= v2.header_sync.smallest_page(hdr_bytes, .none));
        return .{
            .network = network,
            .header_bytes = hdr_bytes,
            .outbound_frame_cap = outbound_frame_cap,
            .max_message_bytes = eff_msg,
        };
    }

    /// Marks local `Status` dirty so the next `poll_outbound` advertises updated tip/work.
    pub fn mark_status_dirty(self: *HeaderSyncState) void {
        assert(self.header_bytes == 177 or self.header_bytes == 1487);
        assert(self.tracked_len <= max_tracked_headers);
        self.status_dirty = true;
    }

    /// Returns the verified header tracked at `height`, if present in the bounded ring.
    pub fn tracked_header(self: *const HeaderSyncState, height: u32) ?TrackedHeader {
        assert(self.tracked_len <= max_tracked_headers);
        for (0..self.tracked_len) |i| {
            const idx = (self.tracked_head + i) % max_tracked_headers;
            if (self.tracked[idx].height == height) {
                assert(self.tracked[idx].height == height);
                return self.tracked[idx];
            }
        }
        return null;
    }

    /// Returns the highest verified header height currently stored in the bounded ring.
    pub fn highest_tracked_height(self: *const HeaderSyncState) ?u32 {
        assert(self.tracked_len <= max_tracked_headers);
        if (self.tracked_len == 0) return null;
        const last_idx = (self.tracked_head + self.tracked_len - 1) % max_tracked_headers;
        const h = self.tracked[last_idx].height;
        assert(h <= v2.codec.height_max);
        return h;
    }

    /// Returns the number of free slots remaining in the bounded verified-header ring.
    pub fn free_tracked_slots(self: *const HeaderSyncState) u32 {
        assert(self.tracked_len <= max_tracked_headers);
        const free: u32 = @intCast(max_tracked_headers - self.tracked_len);
        assert(free <= max_tracked_headers);
        return free;
    }

    /// Clears all entries from the bounded verified-header ring.
    pub fn clear_tracked(self: *HeaderSyncState) void {
        assert(self.tracked_len <= max_tracked_headers);
        self.tracked_head = 0;
        self.tracked_len = 0;
        assert(self.tracked_len == 0);
    }

    /// Removes verified headers at heights `<= height` once accepted into the durable catalog,
    /// resuming header credit grants when backpressure clears.
    pub fn prune_tracked_through(self: *HeaderSyncState, height: u32) void {
        assert(self.tracked_len <= max_tracked_headers);
        while (self.tracked_len > 0) {
            if (self.tracked[self.tracked_head].height > height) break;
            self.tracked_head = (self.tracked_head + 1) % max_tracked_headers;
            self.tracked_len -= 1;
        }
        if (self.sub) |*live| {
            if (!live.external_tracking) self.maybe_queue_grant(live);
        }
        assert(self.tracked_len <= max_tracked_headers);
    }

    /// Updates the optional stop height on an active subscription, closing or granting as due.
    pub fn update_stop_height(self: *HeaderSyncState, max_height: ?u32) Error!void {
        assert(self.tracked_len <= max_tracked_headers);
        const live = &(self.sub orelse return);
        live.stop_height = max_height;
        if (max_height) |sh| {
            if (live.cursor.height >= sh) {
                if (!live.close_sent and self.pending_sub_tx == null) {
                    try self.close_subscription();
                }
                return;
            }
        }
        self.maybe_queue_grant(live);
        assert(self.tracked_len + live.credit_headers <= max_tracked_headers);
    }

    /// Queues a `SubscribeHeaders(Open)` toward the peer's latest `Status` tip.
    pub fn open_subscription(
        self: *HeaderSyncState,
        source: src.ChainSource,
        window_headers: u32,
    ) Error!u64 {
        assert(self.tracked_len <= max_tracked_headers);
        const id = try self.open_subscription_until(source, window_headers, null);
        assert(id >= 1);
        return id;
    }

    /// Queues a `SubscribeHeaders(Open)` bounded by both free tracked slots and `max_height`.
    pub fn open_subscription_until(
        self: *HeaderSyncState,
        source: src.ChainSource,
        window_headers: u32,
        max_height: ?u32,
    ) Error!u64 {
        const peer = self.peer_status orelse return error.MissingPeerStatus;
        if (self.sub != null or self.pending_sub_tx != null) return error.DuplicateSubscription;
        const free_slots = self.free_tracked_slots();
        if (free_slots == 0) return error.TrackedHeadersFull;

        const desired = @min(
            @max(window_headers, 1),
            @min(default_sub_window_headers, v2.header_sync.max_push_credit_headers),
        );
        const tip = source.tip();
        const limit_h = if (max_height) |mh|
            @min(peer.selected_tip_height, mh)
        else
            peer.selected_tip_height;
        const initial = @min(desired, @min(free_slots, @max(limit_h -| tip.high_height, 1)));
        const smallest = v2.header_sync.smallest_page(self.header_bytes, .none);
        const credit_bytes: u32 = @intCast(@min(
            @as(u64, initial) * @as(u64, smallest),
            @as(u64, v2.header_sync.max_push_credit_bytes),
        ));
        const loc_info = try build_open_locators(source, &peer);
        const sub_id = self.next_sub_id;
        self.next_sub_id = if (sub_id == std.math.maxInt(u64)) 1 else sub_id + 1;
        const start_cursor = v2.header_sync.Cursor{
            .height = tip.high_height,
            .hash = tip.tip_hash,
            .headers = 0,
            .bytes = 0,
        };
        self.install_open_sub(
            sub_id,
            &peer,
            &loc_info,
            start_cursor,
            initial,
            credit_bytes,
            desired,
            max_height,
        );
        assert(self.tracked_len + initial <= max_tracked_headers);
        assert(sub_id >= 1);
        return sub_id;
    }

    fn install_open_sub(
        self: *HeaderSyncState,
        sub_id: u64,
        peer: *const v2.header_sync.Status,
        loc_info: *const OpenLocators,
        start_cursor: v2.header_sync.Cursor,
        initial: u32,
        credit_bytes: u32,
        desired: u32,
        max_height: ?u32,
    ) void {
        self.sub = LiveSub{
            .id = sub_id,
            .next_seq = 1,
            .target_hash = peer.selected_tip_hash,
            .target_height = peer.selected_tip_height,
            .caps_headers = peer.max_headers_per_response,
            .caps_bytes = peer.max_message_bytes,
            .locators = loc_info.locators,
            .locator_heights = loc_info.heights,
            .locator_count = loc_info.count,
            .matched_locator_index = null,
            .schema = .none,
            .reached_target = loc_info.reached,
            .close_sent = false,
            .pages_received = 0,
            .credit_headers = initial,
            .credit_bytes = credit_bytes,
            .window_headers = desired,
            .stop_height = max_height,
            .cursor = start_cursor,
        };
        self.pending_sub_tx = PendingSubscribe{
            .operation = .open,
            .subscription_id = sub_id,
            .update_sequence = 0,
            .target_hash = peer.selected_tip_hash,
            .acknowledged = start_cursor,
            .locators = loc_info.locators,
            .locator_count = loc_info.count,
            .added_credit_headers = initial,
            .added_credit_bytes = credit_bytes,
            .schema = .none,
        };
        assert(self.sub != null);
        assert(self.pending_sub_tx != null);
    }

    const OpenLocators = struct {
        locators: [src.max_v9_locators][32]u8,
        heights: [src.max_v9_locators]u32,
        count: u8,
        reached: bool,
    };

    fn build_open_locators(
        source: src.ChainSource,
        peer: *const v2.header_sync.Status,
    ) Error!OpenLocators {
        var locs: [src.max_v9_locators][32]u8 = undefined;
        const slice = source.fill_locator(&locs);
        var heights = [_]u32{0} ** src.max_v9_locators;
        var reached = false;
        for (slice, 0..) |h, i| {
            const lh = source.height_of(h) orelse 0;
            heights[i] = lh;
            if (std.mem.eql(u8, &h, &peer.selected_tip_hash)) {
                if (lh != peer.selected_tip_height) return error.TargetHeightMismatch;
                reached = true;
            }
        }
        assert(slice.len >= 1);
        assert(slice.len <= src.max_v9_locators);
        return .{
            .locators = locs,
            .heights = heights,
            .count = @intCast(slice.len),
            .reached = reached,
        };
    }

    /// Opens an externally-driven Stream 5 v9 subscription (e.g. `chain_locator.Planner`)
    /// bypassing the 64-slot ring so reorg probes can span >64 headers cleanly.
    pub fn open_custom_subscription(
        self: *HeaderSyncState,
        sub_id: u64,
        target_hash: [32]u8,
        target_height: u32,
        acknowledged: v2.header_sync.Cursor,
        locators: []const [32]u8,
        locator_heights: []const u32,
        credit_headers: u32,
        credit_bytes: u32,
    ) Error!void {
        const peer = self.peer_status orelse return error.MissingPeerStatus;
        if (self.sub != null or self.pending_sub_tx != null) return error.DuplicateSubscription;
        if (locators.len == 0 or locators.len > src.max_v9_locators or
            locators.len != locator_heights.len)
        {
            return error.CountOutOfRange;
        }
        var locs: [src.max_v9_locators][32]u8 = undefined;
        var heights = [_]u32{0} ** src.max_v9_locators;
        var reached = false;
        for (locators, locator_heights, 0..) |h, lh, i| {
            locs[i] = h;
            heights[i] = lh;
            if (std.mem.eql(u8, &h, &target_hash)) {
                if (lh != target_height) return error.TargetHeightMismatch;
                reached = true;
            }
        }
        self.sub = LiveSub{
            .id = sub_id,
            .next_seq = 1,
            .target_hash = target_hash,
            .target_height = target_height,
            .caps_headers = peer.max_headers_per_response,
            .caps_bytes = peer.max_message_bytes,
            .locators = locs,
            .locator_heights = heights,
            .locator_count = @intCast(locators.len),
            .matched_locator_index = null,
            .schema = .none,
            .reached_target = reached,
            .close_sent = false,
            .pages_received = 0,
            .credit_headers = credit_headers,
            .credit_bytes = credit_bytes,
            .window_headers = credit_headers,
            .stop_height = null,
            .cursor = acknowledged,
            .external_tracking = true,
        };
        self.pending_sub_tx = PendingSubscribe{
            .operation = .open,
            .subscription_id = sub_id,
            .update_sequence = 0,
            .target_hash = target_hash,
            .acknowledged = acknowledged,
            .locators = locs,
            .locator_count = @intCast(locators.len),
            .added_credit_headers = credit_headers,
            .added_credit_bytes = credit_bytes,
            .schema = .none,
        };
        assert(self.sub != null and self.sub.?.external_tracking);
        assert(self.pending_sub_tx != null);
    }

    /// Queues an externally-driven `SubscribeHeaders(Grant)` frame for an active custom sub.
    pub fn queue_custom_grant(
        self: *HeaderSyncState,
        sub_id: u64,
        seq: u32,
        target_hash: [32]u8,
        acknowledged: v2.header_sync.Cursor,
        add_headers: u32,
        add_bytes: u32,
    ) Error!void {
        const live = &(self.sub orelse return error.NoLiveSubscription);
        if (!live.external_tracking or live.id != sub_id) return error.NoLiveSubscription;
        if (self.pending_sub_tx != null or live.close_sent) return error.InvalidSequence;
        live.credit_headers += add_headers;
        live.credit_bytes += add_bytes;
        live.next_seq = seq + 1;
        self.pending_sub_tx = PendingSubscribe{
            .operation = .grant,
            .subscription_id = sub_id,
            .update_sequence = seq,
            .target_hash = target_hash,
            .acknowledged = acknowledged,
            .locators = undefined,
            .locator_count = 0,
            .added_credit_headers = add_headers,
            .added_credit_bytes = add_bytes,
            .schema = .none,
        };
        assert(live.credit_headers <= v2.header_sync.max_push_credit_headers);
        assert(self.pending_sub_tx != null);
    }

    /// Queues an externally-driven `SubscribeHeaders(Close)` frame for an active custom sub.
    pub fn queue_custom_close(
        self: *HeaderSyncState,
        sub_id: u64,
        seq: u32,
        target_hash: [32]u8,
        acknowledged: v2.header_sync.Cursor,
    ) Error!void {
        const live = &(self.sub orelse return error.NoLiveSubscription);
        if (!live.external_tracking or live.id != sub_id) return error.NoLiveSubscription;
        if (self.pending_sub_tx != null or live.close_sent) return error.InvalidSequence;
        live.close_sent = true;
        live.next_seq = seq + 1;
        self.pending_sub_tx = PendingSubscribe{
            .operation = .close,
            .subscription_id = sub_id,
            .update_sequence = seq,
            .target_hash = target_hash,
            .acknowledged = acknowledged,
            .locators = undefined,
            .locator_count = 0,
            .added_credit_headers = 0,
            .added_credit_bytes = 0,
            .schema = .none,
        };
        assert(live.close_sent);
        assert(self.pending_sub_tx != null);
    }

    /// Queues a `SubscribeHeaders(Close)` for the currently active outbound subscription.
    pub fn close_subscription(self: *HeaderSyncState) Error!void {
        const live = &(self.sub orelse return error.NoLiveSubscription);
        if (live.close_sent or self.pending_sub_tx != null) return error.InvalidSequence;
        const seq = live.next_seq;
        live.next_seq += 1;
        live.close_sent = true;
        self.pending_sub_tx = PendingSubscribe{
            .operation = .close,
            .subscription_id = live.id,
            .update_sequence = seq,
            .target_hash = live.target_hash,
            .acknowledged = live.cursor,
            .locators = undefined,
            .locator_count = 0,
            .added_credit_headers = 0,
            .added_credit_bytes = 0,
            .schema = live.schema,
        };
        assert(seq >= 1);
        assert(live.close_sent);
    }

    /// Processes one decoded Stream 5 Version 9 frame payload from `frame_bytes`.
    pub fn on_frame(
        self: *HeaderSyncState,
        frame_bytes: []const u8,
        source: ?src.ChainSource,
        inbound_frame_cap: u32,
    ) Error!Event {
        assert(self.header_bytes == 177 or self.header_bytes == 1487);
        const decoded = try v2.header_sync.decode_frame(
            frame_bytes,
            self.header_bytes,
            inbound_frame_cap,
        );
        assert(decoded.consumed == frame_bytes.len);
        const payload_len: u32 = @intCast(frame_bytes.len - v2.frame_header_bytes);
        return switch (decoded.message) {
            .status => |st| {
                self.peer_status = st;
                if (self.sub) |*live| {
                    live.caps_headers = st.max_headers_per_response;
                    live.caps_bytes = st.max_message_bytes;
                }
                return .{ .status = st };
            },
            .subscribe_headers => |upd| {
                try self.handle_subscribe(&upd, source);
                return .{ .subscribe_received = upd };
            },
            .headers => |page| .{ .headers_page = try self.handle_headers(page, payload_len) },
            .headers_outcome => |out| {
                try self.handle_outcome(&out);
                return .{ .headers_outcome = out };
            },
        };
    }

    /// Encodes the next pending Stream 5 frame into `out_buf`, or returns `null` if idle.
    pub fn poll_outbound(
        self: *HeaderSyncState,
        source: ?src.ChainSource,
        out_buf: []u8,
    ) Error!?[]const u8 {
        assert(self.header_bytes == 177 or self.header_bytes == 1487);
        if (self.status_dirty) {
            if (source) |s| {
                const st = self.build_status(s);
                const encoded = try v2.header_sync.encode_status_frame(
                    out_buf,
                    &st,
                    self.header_bytes,
                );
                self.status_dirty = false;
                assert(encoded.len <= self.outbound_frame_cap);
                return encoded;
            }
        }
        if (self.pending_outcome_tx) |outcome| {
            const encoded = try v2.header_sync.encode_outcome_frame(out_buf, &outcome);
            self.pending_outcome_tx = null;
            return encoded;
        }
        if (self.pending_sub_tx) |upd| {
            const msg = v2.header_sync.SubscribeHeaders{
                .operation = upd.operation,
                .subscription_id = upd.subscription_id,
                .update_sequence = upd.update_sequence,
                .initial_target_tip_hash = upd.target_hash,
                .acknowledged = upd.acknowledged,
                .locator_hashes = upd.locators[0..upd.locator_count],
                .added_credit_headers = upd.added_credit_headers,
                .added_credit_bytes = upd.added_credit_bytes,
                .tree_aux_schema = upd.schema,
            };
            const encoded = try v2.header_sync.encode_subscribe_frame(
                out_buf,
                &msg,
                self.header_bytes,
            );
            self.pending_sub_tx = null;
            return encoded;
        }
        if (self.pub_sub != null) {
            if (source) |s| return try self.emit_next_page(s, out_buf);
        }
        return null;
    }

    fn build_status(self: *const HeaderSyncState, source: src.ChainSource) v2.header_sync.Status {
        const t = source.tip();
        const st = v2.header_sync.Status{
            .work_anchor_height = t.low_height,
            .work_anchor_hash = t.anchor_hash,
            .selected_tip_height = t.high_height,
            .selected_tip_hash = t.tip_hash,
            .suffix_cumulative_work = src.work_to_le_bytes(t.work),
            .oldest_retained_height = t.low_height,
            .max_headers_per_response = max_serve_page_headers,
            .max_subscriptions = v2.header_sync.max_subscriptions,
            .max_message_bytes = self.max_message_bytes,
            .tree_aux_schema_mask = 0,
        };
        assert(st.max_subscriptions == 1);
        assert(st.work_anchor_height <= st.selected_tip_height);
        return st;
    }

    fn handle_subscribe(
        self: *HeaderSyncState,
        upd: *const v2.header_sync.SubscribeHeaders,
        source: ?src.ChainSource,
    ) Error!void {
        assert(upd.subscription_id != 0);
        assert(upd.locator_hashes.len <= src.max_v9_locators);
        switch (upd.operation) {
            .open => try self.handle_pub_open(upd, source),
            .grant => try self.handle_pub_grant(upd),
            .close => try self.handle_pub_close(upd),
        }
    }

    fn handle_pub_open(
        self: *HeaderSyncState,
        upd: *const v2.header_sync.SubscribeHeaders,
        maybe_source: ?src.ChainSource,
    ) Error!void {
        if (upd.tree_aux_schema != .none) return error.UnadvertisedSchema;
        if (self.pub_sub) |live| {
            if (live.id == upd.subscription_id) return error.ReusedSubscriptionId;
        }
        if (self.find_pub_tombstone(upd.subscription_id) != null) {
            return error.ReusedSubscriptionId;
        }
        if (self.pub_sub != null or self.pending_outcome_tx != null) {
            return error.DuplicateSubscription;
        }
        const source = maybe_source orelse return error.MissingSource;

        const target_height = source.height_of(upd.initial_target_tip_hash) orelse {
            self.finish_pub_immediate(upd, .target_not_retained);
            return;
        };
        var best_height: ?u32 = null;
        var best_hash: [32]u8 = undefined;
        for (upd.locator_hashes) |loc| {
            if (source.height_of(loc)) |h| {
                if (h <= target_height and (best_height == null or h > best_height.?)) {
                    best_height = h;
                    best_hash = loc;
                }
            }
        }
        const ancestor_h = best_height orelse {
            self.finish_pub_immediate(upd, .no_locator_intersection);
            return;
        };
        self.pub_cursors_head = 0;
        self.pub_cursors_len = 0;
        self.pub_sub = LivePub{
            .id = upd.subscription_id,
            .last_seq = upd.update_sequence,
            .target_hash = upd.initial_target_tip_hash,
            .target_height = target_height,
            .cursor_height = ancestor_h,
            .cursor_hash = best_hash,
            .ack_cursor = upd.acknowledged,
            .granted_headers = upd.added_credit_headers,
            .granted_bytes = upd.added_credit_bytes,
            .sent_headers = 0,
            .sent_bytes = 0,
            .credit_headers = upd.added_credit_headers,
            .credit_bytes = upd.added_credit_bytes,
            .schema = upd.tree_aux_schema,
        };
        assert(self.pub_sub.?.cursor_height <= self.pub_sub.?.target_height);
        assert(self.pub_sub.?.id == upd.subscription_id);
    }

    fn finish_pub_immediate(
        self: *HeaderSyncState,
        upd: *const v2.header_sync.SubscribeHeaders,
        code: v2.header_sync.OutcomeCode,
    ) void {
        assert(self.pub_sub == null);
        assert(upd.subscription_id != 0);
        self.record_pub_tombstone(.{
            .id = upd.subscription_id,
            .last_seq = upd.update_sequence,
            .granted_headers = upd.added_credit_headers,
            .granted_bytes = upd.added_credit_bytes,
            .consumed_headers = 0,
            .consumed_bytes = 0,
            .closed = false,
        });
        self.pending_outcome_tx = .{
            .subscription_id = upd.subscription_id,
            .initial_target_tip_hash = upd.initial_target_tip_hash,
            .outcome = code,
        };
    }

    fn handle_pub_grant(
        self: *HeaderSyncState,
        upd: *const v2.header_sync.SubscribeHeaders,
    ) Error!void {
        const pub_sub = &(self.pub_sub orelse return self.handle_tombstone_grant(upd));
        if (pub_sub.id != upd.subscription_id) return self.handle_tombstone_grant(upd);
        if (!std.mem.eql(u8, &pub_sub.target_hash, &upd.initial_target_tip_hash) or
            pub_sub.schema != upd.tree_aux_schema)
        {
            return error.ChangedSubscriptionFields;
        }
        const next_seq = std.math.add(u32, pub_sub.last_seq, 1) catch {
            return error.InvalidSequence;
        };
        if (upd.update_sequence != next_seq) return error.InvalidSequence;
        const pop_n = try self.validate_pub_ack(pub_sub, &upd.acknowledged);
        const new_granted_h = std.math.add(
            u64,
            pub_sub.granted_headers,
            upd.added_credit_headers,
        ) catch return error.CreditOverflow;
        const new_granted_b = std.math.add(
            u64,
            pub_sub.granted_bytes,
            upd.added_credit_bytes,
        ) catch return error.CreditOverflow;
        const win_h = new_granted_h - upd.acknowledged.headers;
        const win_b = new_granted_b - upd.acknowledged.bytes;
        if (win_h > v2.header_sync.max_push_credit_headers or
            win_b > v2.header_sync.max_push_credit_bytes)
        {
            return error.CreditOverflow;
        }
        if (pop_n > 0) {
            self.pop_pub_cursors(pop_n);
            pub_sub.ack_cursor = upd.acknowledged;
        }
        pub_sub.last_seq = upd.update_sequence;
        pub_sub.granted_headers = new_granted_h;
        pub_sub.granted_bytes = new_granted_b;
        pub_sub.credit_headers = @intCast(new_granted_h - pub_sub.sent_headers);
        pub_sub.credit_bytes = @intCast(new_granted_b - pub_sub.sent_bytes);
        assert(pub_sub.credit_headers <= v2.header_sync.max_push_credit_headers);
        assert(pub_sub.credit_bytes <= v2.header_sync.max_push_credit_bytes);
    }

    fn handle_tombstone_grant(
        self: *HeaderSyncState,
        upd: *const v2.header_sync.SubscribeHeaders,
    ) Error!void {
        const tomb = self.find_pub_tombstone(upd.subscription_id) orelse {
            return error.NoLiveSubscription;
        };
        if (tomb.closed) return error.InvalidSequence;
        const next_seq = std.math.add(u32, tomb.last_seq, 1) catch return error.InvalidSequence;
        if (upd.update_sequence != next_seq) return error.InvalidSequence;
        const new_h = std.math.add(u64, tomb.granted_headers, upd.added_credit_headers) catch {
            return error.CreditOverflow;
        };
        const new_b = std.math.add(u64, tomb.granted_bytes, upd.added_credit_bytes) catch {
            return error.CreditOverflow;
        };
        if (new_h > tomb.consumed_headers + v2.header_sync.max_push_credit_headers or
            new_b > tomb.consumed_bytes + v2.header_sync.max_push_credit_bytes)
        {
            return error.CreditOverflow;
        }
        tomb.last_seq = upd.update_sequence;
        tomb.granted_headers = new_h;
        tomb.granted_bytes = new_b;
        assert(tomb.last_seq == upd.update_sequence);
        assert(!tomb.closed);
    }

    fn handle_pub_close(
        self: *HeaderSyncState,
        upd: *const v2.header_sync.SubscribeHeaders,
    ) Error!void {
        const pub_sub = self.pub_sub orelse return self.handle_tombstone_close(upd);
        if (pub_sub.id != upd.subscription_id) return self.handle_tombstone_close(upd);
        if (!std.mem.eql(u8, &pub_sub.target_hash, &upd.initial_target_tip_hash) or
            pub_sub.schema != upd.tree_aux_schema)
        {
            return error.ChangedSubscriptionFields;
        }
        const next_seq = std.math.add(u32, pub_sub.last_seq, 1) catch {
            return error.InvalidSequence;
        };
        if (upd.update_sequence != next_seq) return error.InvalidSequence;
        _ = try self.validate_pub_ack(&pub_sub, &upd.acknowledged);
        self.record_pub_tombstone(.{
            .id = pub_sub.id,
            .last_seq = upd.update_sequence,
            .granted_headers = pub_sub.granted_headers,
            .granted_bytes = pub_sub.granted_bytes,
            .consumed_headers = pub_sub.sent_headers,
            .consumed_bytes = pub_sub.sent_bytes,
            .closed = true,
        });
        self.pub_sub = null;
        self.pub_cursors_head = 0;
        self.pub_cursors_len = 0;
        self.pending_outcome_tx = .{
            .subscription_id = upd.subscription_id,
            .initial_target_tip_hash = upd.initial_target_tip_hash,
            .outcome = .subscription_closed,
        };
        assert(self.pub_sub == null);
        assert(self.pending_outcome_tx != null);
    }

    fn handle_tombstone_close(
        self: *HeaderSyncState,
        upd: *const v2.header_sync.SubscribeHeaders,
    ) Error!void {
        const tomb = self.find_pub_tombstone(upd.subscription_id) orelse {
            return error.NoLiveSubscription;
        };
        if (tomb.closed) return error.InvalidSequence;
        const next_seq = std.math.add(u32, tomb.last_seq, 1) catch return error.InvalidSequence;
        if (upd.update_sequence != next_seq) return error.InvalidSequence;
        tomb.last_seq = upd.update_sequence;
        tomb.closed = true;
        assert(tomb.closed);
        assert(tomb.last_seq == upd.update_sequence);
    }

    fn find_pub_tombstone(self: *HeaderSyncState, id: u64) ?*PubTombstone {
        assert(self.pub_tombstone_len <= max_pub_tombstones);
        assert(id != 0);
        for (0..self.pub_tombstone_len) |i| {
            const idx = (self.pub_tombstone_head + i) % max_pub_tombstones;
            if (self.pub_tombstones[idx].id == id) return &self.pub_tombstones[idx];
        }
        return null;
    }

    fn record_pub_tombstone(self: *HeaderSyncState, tomb: PubTombstone) void {
        assert(self.pub_tombstone_len <= max_pub_tombstones);
        assert(tomb.id != 0);
        if (self.pub_tombstone_len == max_pub_tombstones) {
            self.pub_tombstones[self.pub_tombstone_head] = tomb;
            self.pub_tombstone_head = (self.pub_tombstone_head + 1) % max_pub_tombstones;
        } else {
            const pos = (self.pub_tombstone_head + self.pub_tombstone_len) % max_pub_tombstones;
            self.pub_tombstones[pos] = tomb;
            self.pub_tombstone_len += 1;
        }
        assert(self.pub_tombstone_len <= max_pub_tombstones);
    }

    fn push_pub_cursor(self: *HeaderSyncState, cur: *const v2.header_sync.Cursor) void {
        assert(self.pub_cursors_len <= max_pub_cursor_history);
        const tag = cursor_digest(cur);
        if (self.pub_cursors_len == max_pub_cursor_history) {
            self.pub_cursors[self.pub_cursors_head] = tag;
            self.pub_cursors_head = (self.pub_cursors_head + 1) % max_pub_cursor_history;
        } else {
            const pos = (self.pub_cursors_head + self.pub_cursors_len) % max_pub_cursor_history;
            self.pub_cursors[pos] = tag;
            self.pub_cursors_len += 1;
        }
        assert(self.pub_cursors_len <= max_pub_cursor_history);
    }

    fn validate_pub_ack(
        self: *const HeaderSyncState,
        pub_sub: *const LivePub,
        ack: *const v2.header_sync.Cursor,
    ) Error!usize {
        assert(self.pub_cursors_len <= max_pub_cursor_history);
        if (cursors_equal(ack, &pub_sub.ack_cursor)) return 0;
        if (ack.headers > pub_sub.sent_headers or ack.bytes > pub_sub.sent_bytes) {
            return error.InvalidAckCursor;
        }
        const want = cursor_digest(ack);
        for (0..self.pub_cursors_len) |i| {
            const idx = (self.pub_cursors_head + i) % max_pub_cursor_history;
            if (self.pub_cursors[idx] == want) {
                assert(i + 1 <= self.pub_cursors_len);
                return i + 1;
            }
        }
        return error.InvalidAckCursor;
    }

    fn pop_pub_cursors(self: *HeaderSyncState, count: usize) void {
        assert(count <= self.pub_cursors_len);
        assert(self.pub_cursors_len <= max_pub_cursor_history);
        self.pub_cursors_head = (self.pub_cursors_head + count) % max_pub_cursor_history;
        self.pub_cursors_len -= count;
    }

    fn emit_next_page(
        self: *HeaderSyncState,
        source: src.ChainSource,
        out_buf: []u8,
    ) Error!?[]const u8 {
        const pub_sub = &(self.pub_sub orelse return null);
        if (pub_sub.cursor_height >= pub_sub.target_height) return null;
        const entry_sz = v2.header_sync.entry_bytes(self.header_bytes, .none);
        const smallest = v2.header_sync.headers_fixed_bytes + entry_sz;
        if (pub_sub.credit_headers == 0 or pub_sub.credit_bytes < smallest) return null;

        const max_out_payload = @min(
            self.max_message_bytes,
            @as(u32, @intCast(out_buf.len -| v2.frame_header_bytes)),
        );
        const byte_budget = @min(pub_sub.credit_bytes, max_out_payload);
        if (byte_budget < smallest) return error.BufferTooSmall;
        const max_by_bytes = (byte_budget - v2.header_sync.headers_fixed_bytes) / entry_sz;
        const remaining = pub_sub.target_height - pub_sub.cursor_height;
        const count = @min(
            remaining,
            @min(pub_sub.credit_headers, @min(max_serve_page_headers, max_by_bytes)),
        );
        assert(count >= 1 and count <= max_serve_page_headers);

        const max_hdr_scratch = max_serve_page_headers * v2.header_sync.common_header_bytes;
        var hdr_scratch: [max_hdr_scratch]u8 = undefined;
        var sizes_scratch: [max_serve_page_headers]u32 = undefined;
        var last_hash = pub_sub.cursor_hash;
        for (0..count) |i| {
            const h = pub_sub.cursor_height + 1 + @as(u32, @intCast(i));
            const hdr = source.header_at(h) orelse {
                self.prune_pub_sub(pub_sub);
                return null;
            };
            const blk = source.block_at(h) orelse return error.MissingSource;
            const off = i * self.header_bytes;
            @memcpy(hdr_scratch[off .. off + self.header_bytes], hdr);
            sizes_scratch[i] = @intCast(blk.len);
            last_hash = codec_chain.sha256d(hdr);
        }

        const end_height = pub_sub.cursor_height + count;
        const reaches = end_height == pub_sub.target_height and
            std.mem.eql(u8, &last_hash, &pub_sub.target_hash);
        const input = v2.header_sync.HeadersInput{
            .subscription_id = pub_sub.id,
            .initial_target_tip_hash = pub_sub.target_hash,
            .common_ancestor_height = pub_sub.cursor_height,
            .common_ancestor_hash = pub_sub.cursor_hash,
            .reaches_initial_target = reaches,
            .tree_aux_schema = .none,
            .headers_bytes = hdr_scratch[0 .. count * self.header_bytes],
            .body_sizes = sizes_scratch[0..count],
            .tree_aux_records = &.{},
        };
        const encoded = try v2.header_sync.encode_headers_frame(out_buf, &input, self.header_bytes);
        const payload_len: u32 = @intCast(encoded.len - v2.frame_header_bytes);
        self.record_pub_page_sent(pub_sub, end_height, last_hash, count, payload_len);
        assert(encoded.len <= self.outbound_frame_cap);
        return encoded;
    }

    fn record_pub_page_sent(
        self: *HeaderSyncState,
        pub_sub: *LivePub,
        end_height: u32,
        last_hash: [32]u8,
        count: u32,
        payload_len: u32,
    ) void {
        assert(count <= pub_sub.credit_headers);
        assert(payload_len <= pub_sub.credit_bytes);
        pub_sub.cursor_height = end_height;
        pub_sub.cursor_hash = last_hash;
        pub_sub.sent_headers += count;
        pub_sub.sent_bytes += payload_len;
        pub_sub.credit_headers -= count;
        pub_sub.credit_bytes -= payload_len;
        self.push_pub_cursor(&.{
            .height = end_height,
            .hash = last_hash,
            .headers = pub_sub.sent_headers,
            .bytes = pub_sub.sent_bytes,
        });
    }

    fn prune_pub_sub(self: *HeaderSyncState, pub_sub: *const LivePub) void {
        assert(self.pub_sub != null);
        assert(pub_sub.id != 0);
        self.record_pub_tombstone(.{
            .id = pub_sub.id,
            .last_seq = pub_sub.last_seq,
            .granted_headers = pub_sub.granted_headers,
            .granted_bytes = pub_sub.granted_bytes,
            .consumed_headers = pub_sub.sent_headers,
            .consumed_bytes = pub_sub.sent_bytes,
            .closed = false,
        });
        self.pending_outcome_tx = .{
            .subscription_id = pub_sub.id,
            .initial_target_tip_hash = pub_sub.target_hash,
            .outcome = .history_pruned,
        };
        self.pub_sub = null;
        self.pub_cursors_head = 0;
        self.pub_cursors_len = 0;
    }

    fn handle_headers(
        self: *HeaderSyncState,
        page: v2.header_sync.HeadersPage,
        payload_len: u32,
    ) Error!HeadersPageEvent {
        assert(page.count >= 1);
        try v2.header_sync.validate_tree_aux_for_network(&page, self.network);
        const live = &(self.sub orelse return error.UnsolicitedHeaders);
        if (page.subscription_id != live.id) return error.UnsolicitedHeaders;
        if (!std.mem.eql(u8, &page.initial_target_tip_hash, &live.target_hash)) {
            return error.TargetMismatch;
        }
        if (page.tree_aux_schema != live.schema) return error.SchemaMismatch;
        if (page.count > live.caps_headers or payload_len > live.caps_bytes) {
            return error.AboveAdvertisedCaps;
        }
        if (page.count > live.credit_headers or payload_len > live.credit_bytes) {
            return error.CreditExhausted;
        }
        if (page.reaches_initial_target and live.reached_target) return error.InvalidMarker;

        try self.verify_page_parent(live, &page);
        const last_hash = try self.verify_and_track_page(live, &page, !live.external_tracking);

        const last_height = page.common_ancestor_height + page.count;
        const ends_at_target = std.mem.eql(u8, &last_hash, &live.target_hash);
        if (!live.reached_target) {
            if (page.reaches_initial_target != ends_at_target) return error.InvalidMarker;
            if (ends_at_target and last_height != live.target_height) {
                return error.TargetHeightMismatch;
            }
            if (!ends_at_target and last_height >= live.target_height) return error.PastTarget;
        }

        live.credit_headers -= page.count;
        live.credit_bytes -= payload_len;
        live.pages_received += 1;
        if (page.reaches_initial_target) live.reached_target = true;
        live.cursor = .{
            .height = last_height,
            .hash = last_hash,
            .headers = live.cursor.headers + page.count,
            .bytes = live.cursor.bytes + payload_len,
        };
        if (!live.external_tracking) {
            try self.advance_internal_sub(live, ends_at_target, last_height);
        }
        assert(live.cursor.height == last_height);
        return HeadersPageEvent{
            .subscription_id = page.subscription_id,
            .first_height = page.common_ancestor_height + 1,
            .last_height = last_height,
            .count = page.count,
            .payload_len = payload_len,
            .last_hash = last_hash,
            .reaches_initial_target = page.reaches_initial_target,
            .page = page,
        };
    }

    fn advance_internal_sub(
        self: *HeaderSyncState,
        live: *LiveSub,
        ends_at_target: bool,
        last_height: u32,
    ) Error!void {
        const reached_stop = if (live.stop_height) |sh| last_height >= sh else false;
        if (ends_at_target) live.reached_target = true;
        if (ends_at_target or reached_stop) {
            if (!live.close_sent and self.pending_sub_tx == null) {
                try self.close_subscription();
            }
        } else {
            self.maybe_queue_grant(live);
        }
        assert(!live.external_tracking);
        assert(self.tracked_len + live.credit_headers <= max_tracked_headers);
    }

    fn verify_page_parent(
        self: *const HeaderSyncState,
        live: *LiveSub,
        page: *const v2.header_sync.HeadersPage,
    ) Error!void {
        _ = self;
        assert(page.count >= 1);
        if (live.pages_received == 0) {
            if (live.reached_target) {
                if (page.common_ancestor_height != live.target_height or
                    !std.mem.eql(u8, &page.common_ancestor_hash, &live.target_hash))
                {
                    return error.InvalidParent;
                }
            }
            for (live.locators[0..live.locator_count], 0..) |loc, i| {
                if (std.mem.eql(u8, &loc, &page.common_ancestor_hash)) {
                    if (live.locator_heights[i] != page.common_ancestor_height) {
                        return error.InvalidParent;
                    }
                    live.matched_locator_index = @intCast(i);
                    assert(live.matched_locator_index.? < live.locator_count);
                    return;
                }
            }
            return error.InvalidParent;
        }
        if (page.common_ancestor_height != live.cursor.height or
            !std.mem.eql(u8, &page.common_ancestor_hash, &live.cursor.hash))
        {
            return error.InvalidParent;
        }
    }

    fn verify_and_track_page(
        self: *HeaderSyncState,
        live: *const LiveSub,
        page: *const v2.header_sync.HeadersPage,
        track_headers: bool,
    ) Error![32]u8 {
        var prev_hash = page.common_ancestor_hash;
        for (0..page.count) |i| {
            const idx: u32 = @intCast(i);
            const raw = page.header_at(idx);
            var reader = try codec_chain.Reader.init(raw);
            const parsed = try block.Header.read(&reader, self.network);
            if (reader.left() != 0) return error.TrailingBytes;
            if (!std.mem.eql(u8, &parsed.parent, &prev_hash)) return error.InvalidLinkage;
            _ = try headers.check_pow(self.network, &parsed);
            if (!live.reached_target and idx + 1 < page.count and
                std.mem.eql(u8, &parsed.hash, &live.target_hash))
            {
                return error.PastTarget;
            }
            if (!live.reached_target) {
                for (live.locators[0..live.locator_count]) |loc| {
                    if (std.mem.eql(u8, &parsed.hash, &loc)) return error.LowerLocatorPassed;
                }
            }
            if (track_headers) {
                const h = page.common_ancestor_height + 1 + idx;
                try self.push_tracked(.{
                    .height = h,
                    .hash = parsed.hash,
                    .parent = parsed.parent,
                    .body_size = page.body_size_at(idx),
                });
            }
            prev_hash = parsed.hash;
        }
        assert(page.count >= 1);
        assert(!std.mem.eql(u8, &prev_hash, &page.common_ancestor_hash));
        return prev_hash;
    }

    fn push_tracked(self: *HeaderSyncState, item: TrackedHeader) Error!void {
        assert(self.tracked_len <= max_tracked_headers);
        if (self.tracked_len == max_tracked_headers) return error.TrackedHeadersFull;
        const pos = (self.tracked_head + self.tracked_len) % max_tracked_headers;
        self.tracked[pos] = item;
        self.tracked_len += 1;
        assert(self.tracked_len <= max_tracked_headers);
    }

    fn maybe_queue_grant(self: *HeaderSyncState, live: *LiveSub) void {
        assert(self.tracked_len + live.credit_headers <= max_tracked_headers);
        if (live.reached_target or live.close_sent or self.pending_sub_tx != null) return;

        const limit_h = if (live.stop_height) |sh|
            @min(live.target_height, sh)
        else
            live.target_height;
        const authorized_tip = live.cursor.height +| live.credit_headers;
        const need_remaining = limit_h -| authorized_tip;
        if (need_remaining == 0) return;

        const free_slots = self.free_tracked_slots();
        const room_in_ring = free_slots -| live.credit_headers;
        if (room_in_ring == 0) return;
        const room_in_window = live.window_headers -| live.credit_headers;
        const add_headers = @min(room_in_ring, @min(need_remaining, room_in_window));
        if (add_headers == 0) return;

        const threshold = @max(live.window_headers / 2, 1);
        const can_resume = live.credit_headers == 0 and
            (self.tracked_len == 0 or add_headers >= threshold or add_headers == need_remaining);
        if (add_headers < threshold and add_headers < need_remaining and !can_resume) return;

        const smallest = v2.header_sync.smallest_page(self.header_bytes, live.schema);
        const target_bytes: u32 = @intCast(@min(
            @as(u64, live.credit_headers + add_headers) * @as(u64, smallest),
            @as(u64, v2.header_sync.max_push_credit_bytes),
        ));
        const add_bytes = target_bytes -| live.credit_bytes;
        const seq = live.next_seq;
        live.next_seq += 1;
        live.credit_headers += add_headers;
        live.credit_bytes += add_bytes;
        self.pending_sub_tx = PendingSubscribe{
            .operation = .grant,
            .subscription_id = live.id,
            .update_sequence = seq,
            .target_hash = live.target_hash,
            .acknowledged = live.cursor,
            .locators = undefined,
            .locator_count = 0,
            .added_credit_headers = add_headers,
            .added_credit_bytes = add_bytes,
            .schema = live.schema,
        };
        assert(self.tracked_len + live.credit_headers <= max_tracked_headers);
    }

    fn outcome_in_window(live: *const LiveSub, code: v2.header_sync.OutcomeCode) bool {
        assert(live.id != 0);
        return switch (code) {
            .no_locator_intersection,
            .target_not_retained,
            .target_not_selected,
            => live.pages_received == 0,
            .history_pruned => !live.reached_target,
            .subscription_superseded => true,
            .subscription_closed => live.close_sent,
        };
    }

    fn handle_outcome(
        self: *HeaderSyncState,
        outcome: *const v2.header_sync.HeadersOutcome,
    ) Error!void {
        const live = self.sub orelse return error.UnexpectedOutcome;
        if (outcome.subscription_id != live.id) return error.UnexpectedOutcome;
        if (!std.mem.eql(u8, &outcome.initial_target_tip_hash, &live.target_hash)) {
            return error.TargetMismatch;
        }
        if (!outcome_in_window(&live, outcome.outcome)) return error.UnexpectedOutcome;
        self.sub = null;
        assert(self.sub == null);
        assert(outcome.subscription_id == live.id);
    }
};

fn cursors_equal(a: *const v2.header_sync.Cursor, b: *const v2.header_sync.Cursor) bool {
    assert(a.height <= v2.codec.height_max);
    assert(b.height <= v2.codec.height_max);
    return a.height == b.height and
        a.headers == b.headers and
        a.bytes == b.bytes and
        std.mem.eql(u8, &a.hash, &b.hash);
}

fn cursor_digest(cur: *const v2.header_sync.Cursor) u64 {
    var raw: [52]u8 = undefined;
    std.mem.writeInt(u32, raw[0..4], cur.height, .little);
    @memcpy(raw[4..36], &cur.hash);
    std.mem.writeInt(u64, raw[36..44], cur.headers, .little);
    std.mem.writeInt(u64, raw[44..52], cur.bytes, .little);
    var hasher = codec_chain.hash_init("ZakuraHdrCurV901".*);
    hasher.update(&raw);
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    assert(raw.len == 52);
    assert(digest.len == 32);
    return std.mem.readInt(u64, digest[0..8], .little);
}

const testing = std.testing;
const catalog = @import("../../../storage/root.zig").catalog;

test "header sync emits target_not_retained and no_locator_intersection outcomes" {
    var entries: [2]catalog.Entry = undefined;
    var bodies: [4096]u8 = undefined;
    var cat = try catalog.Catalog.init(.regtest, &entries, &bodies);
    const adapter = src.CatalogSource.init(&cat, 1);

    var pub_st = HeaderSyncState.init(.regtest, v2.header_sync.frame_cap, 65536);
    pub_st.status_dirty = false;
    var frame_buf: [1024]u8 = undefined;

    // Unknown target hash -> target_not_retained.
    const bad_target = [_]u8{0x99} ** 32;
    const open_missing = v2.header_sync.SubscribeHeaders{
        .operation = .open,
        .subscription_id = 1,
        .update_sequence = 0,
        .initial_target_tip_hash = bad_target,
        .acknowledged = .{ .height = 0, .hash = cat.tip(), .headers = 0, .bytes = 0 },
        .locator_hashes = &.{cat.tip()},
        .added_credit_headers = 4,
        .added_credit_bytes = 4096,
        .tree_aux_schema = .none,
    };
    const f1 = try v2.header_sync.encode_subscribe_frame(&frame_buf, &open_missing, 177);
    _ = try pub_st.on_frame(f1, adapter.as_source(), v2.header_sync.frame_cap);
    const out1 = (try pub_st.poll_outbound(adapter.as_source(), &frame_buf)).?;
    const dec1 = try v2.header_sync.decode_frame(out1, 177, v2.header_sync.frame_cap);
    try testing.expectEqual(
        v2.header_sync.OutcomeCode.target_not_retained,
        dec1.message.headers_outcome.outcome,
    );

    // Known target but disjoint locator -> no_locator_intersection.
    const bad_loc = [_]u8{0x88} ** 32;
    const open_disjoint = v2.header_sync.SubscribeHeaders{
        .operation = .open,
        .subscription_id = 2,
        .update_sequence = 0,
        .initial_target_tip_hash = cat.tip(),
        .acknowledged = .{ .height = 0, .hash = bad_loc, .headers = 0, .bytes = 0 },
        .locator_hashes = &.{bad_loc},
        .added_credit_headers = 4,
        .added_credit_bytes = 4096,
        .tree_aux_schema = .none,
    };
    const f2 = try v2.header_sync.encode_subscribe_frame(&frame_buf, &open_disjoint, 177);
    _ = try pub_st.on_frame(f2, adapter.as_source(), v2.header_sync.frame_cap);
    const out2 = (try pub_st.poll_outbound(adapter.as_source(), &frame_buf)).?;
    const dec2 = try v2.header_sync.decode_frame(out2, 177, v2.header_sync.frame_cap);
    try testing.expectEqual(
        v2.header_sync.OutcomeCode.no_locator_intersection,
        dec2.message.headers_outcome.outcome,
    );

    // S2: Crossed Grant/Close for tombstoned ID 1 is ignored cleanly; ID reuse fails closed!
    const crossed_grant = v2.header_sync.SubscribeHeaders{
        .operation = .grant,
        .subscription_id = 1,
        .update_sequence = 1,
        .initial_target_tip_hash = bad_target,
        .acknowledged = open_missing.acknowledged,
        .locator_hashes = &.{},
        .added_credit_headers = 2,
        .added_credit_bytes = 2048,
        .tree_aux_schema = .none,
    };
    const fg = try v2.header_sync.encode_subscribe_frame(&frame_buf, &crossed_grant, 177);
    _ = try pub_st.on_frame(fg, adapter.as_source(), v2.header_sync.frame_cap);
    try testing.expect(pub_st.pending_outcome_tx == null);

    // Sequence gap on tombstoned subscription fails closed (REG_CLOSE_12).
    var gap_close = crossed_grant;
    gap_close.operation = .close;
    gap_close.update_sequence = 3;
    gap_close.added_credit_headers = 0;
    gap_close.added_credit_bytes = 0;
    const fgc = try v2.header_sync.encode_subscribe_frame(&frame_buf, &gap_close, 177);
    try testing.expectError(
        error.InvalidSequence,
        pub_st.on_frame(fgc, adapter.as_source(), v2.header_sync.frame_cap),
    );

    // Exact seq=2 crossed Close succeeds cleanly, then seq=3 update after Close fails closed.
    gap_close.update_sequence = 2;
    const fc2 = try v2.header_sync.encode_subscribe_frame(&frame_buf, &gap_close, 177);
    _ = try pub_st.on_frame(fc2, adapter.as_source(), v2.header_sync.frame_cap);
    gap_close.update_sequence = 3;
    const fc3 = try v2.header_sync.encode_subscribe_frame(&frame_buf, &gap_close, 177);
    try testing.expectError(
        error.InvalidSequence,
        pub_st.on_frame(fc3, adapter.as_source(), v2.header_sync.frame_cap),
    );

    // Reusing tombstoned ID 1 in Open fails closed (REG_CLOSE_18).
    const f_reuse = try v2.header_sync.encode_subscribe_frame(&frame_buf, &open_missing, 177);
    try testing.expectError(
        error.ReusedSubscriptionId,
        pub_st.on_frame(f_reuse, adapter.as_source(), v2.header_sync.frame_cap),
    );
}
