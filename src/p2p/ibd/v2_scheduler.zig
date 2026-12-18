//! Pure deterministic multi-peer Zakura P2P v2 (`p2p-v2/5`) range IBD state machine.
//!
//! Zero sockets, zero wall clock, zero RNG, zero heap allocation, zero recursion.
//! Drives Stream 5 v9 continuous header streaming (`external_tracking = true`) and
//! Stream 6 v3 pipelined multi-range block downloads across up to `max_peers` peers,
//! feeding validated block bodies into the shared `MAP_NORESERVE` `ibd.Arena` for
//! 160-block grouped commits (`host.accept_group`).
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const block = @import("../../consensus/root.zig").block;
const headers = @import("../../consensus/root.zig").headers;
const v2 = @import("../../wire/root.zig").v2;
const exchange = @import("../v2/exchange/root.zig");
const t = @import("types.zig");

pub const max_peers: u8 = 16;
pub const max_peer_ranges: u8 = @intCast(exchange.block_sync.max_req_ranges);
pub const max_range_blocks: u32 = 64;
pub const max_inflight_blocks_per_peer: u32 = 512;
pub const target_range_bytes: u32 = 2 * 1024 * 1024;
pub const header_window_headers: u32 = 2_048;
pub const header_refill_low: u32 = 1_024;
pub const header_window_bytes: u32 = 4 * 1024 * 1024;
pub const header_timeout_ms: u64 = 4_000;
pub const hedge_stall_ms: u64 = 1_500;
pub const peer_stall_ms: u64 = 10_000;
pub const unavailable_avoid_ms: u64 = 50;
pub const floor_avoid_cooldown_ms: u64 = 8_000;
pub const max_strikes: u8 = 3;

comptime {
    assert(max_peers < t.no_peer);
    assert(max_peer_ranges <= exchange.block_sync.max_req_ranges);
    assert(max_range_blocks <= v2.block_sync.max_blocks_per_request);
    assert(header_window_headers <= v2.header_sync.max_push_credit_headers);
    assert(header_window_bytes <= v2.header_sync.max_push_credit_bytes);
    assert(header_refill_low < header_window_headers);
}

pub const ActiveRange = struct {
    start_height: u32 = 0,
    count: u32 = 0,
    received: u32 = 0,
    sent_ms: u64 = 0,
};

pub const PeerSlot = struct {
    active: bool = false,
    counted_ready: bool = false,
    headers_ready: bool = false,
    blocks_ready: bool = false,
    gen: u32 = 0,
    header_tip_height: u32 = 0,
    header_tip_hash: c.Hash = c.zero,
    header_work: u256 = 0,
    header_max_per_response: u32 = 0,
    header_max_message_bytes: u32 = 0,
    servable_low: u32 = 0,
    servable_high: u32 = 0,
    max_blocks_per_response: u32 = 0,
    max_inflight_requests: u32 = 0,
    max_response_bytes: u32 = 0,
    sub_active: bool = false,
    sub_closing: bool = false,
    sub_id: u64 = 0,
    sub_seq: u32 = 0,
    sub_credit_headers: u32 = 0,
    sub_credit_bytes: u32 = 0,
    sub_target_hash: c.Hash = c.zero,
    sub_target_height: u32 = 0,
    sub_cursor: v2.header_sync.Cursor = .{
        .height = 0,
        .hash = c.zero,
        .headers = 0,
        .bytes = 0,
    },
    sub_last_progress_ms: u64 = 0,
    ranges: [max_peer_ranges]ActiveRange = [_]ActiveRange{.{}} ** max_peer_ranges,
    ranges_len: u8 = 0,
    in_flight_blocks: u32 = 0,
    ewma_ms: u32 = 150,
    last_progress_ms: u64 = 0,
    last_block_progress_ms: u64 = 0,
    avoid_start: u32 = 0,
    avoid_end: u32 = 0,
    avoid_until_ms: u64 = 0,
    strikes: u8 = 0,
    caught_up: bool = false,

    pub fn reset(self: *PeerSlot) void {
        self.* = .{};
        assert(!self.active);
        assert(self.ranges_len == 0);
    }

    pub fn is_ready(self: *const PeerSlot) bool {
        assert(self.ranges_len <= max_peer_ranges);
        assert(!self.counted_ready or self.active);
        return self.active and self.blocks_ready and self.max_blocks_per_response > 0 and
            self.max_inflight_requests > 0;
    }

    pub fn can_request(self: *const PeerSlot) bool {
        assert(self.ranges_len <= max_peer_ranges);
        assert(self.in_flight_blocks <= @as(u32, max_peer_ranges) *
            v2.block_sync.max_blocks_per_request);
        if (!self.is_ready()) return false;
        const limit: u32 = @min(@as(u32, max_peer_ranges), self.max_inflight_requests);
        return self.ranges_len < limit and self.in_flight_blocks < max_inflight_blocks_per_peer;
    }

    pub fn covers(self: *const PeerSlot, start: u32, count: u32) bool {
        assert(count > 0);
        assert(self.ranges_len <= max_peer_ranges);
        if (!self.is_ready()) return false;
        const end = std.math.add(u32, start, count - 1) catch return false;
        return start >= self.servable_low and end <= self.servable_high;
    }

    pub fn overlaps_active(self: *const PeerSlot, start: u32, count: u32) bool {
        assert(count > 0);
        assert(self.ranges_len <= max_peer_ranges);
        const end = start + count - 1;
        for (self.ranges[0..self.ranges_len]) |r| {
            const r_end = r.start_height + r.count - 1;
            if (start <= r_end and r.start_height <= end) return true;
        }
        return false;
    }

    pub fn avoids(self: *const PeerSlot, start: u32, count: u32, now_ms: u64) bool {
        assert(count > 0);
        assert(self.ranges_len <= max_peer_ranges);
        if (now_ms >= self.avoid_until_ms or self.avoid_end < self.avoid_start) return false;
        const end = start +| (count - 1);
        return start <= self.avoid_end and self.avoid_start <= end;
    }

    pub fn set_avoid(self: *PeerSlot, start: u32, count: u32, until_ms: u64) void {
        assert(count > 0);
        assert(self.ranges_len <= max_peer_ranges);
        self.avoid_start = start;
        self.avoid_end = start +| (count - 1);
        self.avoid_until_ms = until_ms;
    }
};

pub const HeaderAction = union(enum) {
    none,
    open: struct {
        sub_id: u64,
        target_hash: c.Hash,
        target_height: u32,
        acknowledged: v2.header_sync.Cursor,
        locators: [exchange.source_mod.max_v9_locators]c.Hash,
        locator_heights: [exchange.source_mod.max_v9_locators]u32,
        locator_count: u8,
        credit_headers: u32,
        credit_bytes: u32,
    },
    grant: struct {
        sub_id: u64,
        seq: u32,
        target_hash: c.Hash,
        acknowledged: v2.header_sync.Cursor,
        add_headers: u32,
        add_bytes: u32,
    },
    close: struct {
        sub_id: u64,
        seq: u32,
        target_hash: c.Hash,
        acknowledged: v2.header_sync.Cursor,
    },
};

pub const RangeAssignment = struct {
    slot: u8,
    start_height: u32,
    count: u32,
};

pub const V2Engine = struct {
    network: rules.Network,
    genesis_hash: c.Hash,
    committed_height: u32,
    committed_tip: c.Hash,
    discovered_height: u32,
    window_filled_height: u32,
    target_height: u32,
    best_remote_height: u32,
    header_peer: u8 = t.no_peer,
    last_header_peer: u8 = t.no_peer,
    next_sub_id: u64 = 1,
    last_commit_ms: u64 = 0,
    avg_block_bytes: u32 = 4_096,
    ready_peer_count: u8 = 0,
    next_peer_gen: u32 = 1,
    buffered_bytes: u64 = 0,
    peers: [max_peers]PeerSlot = [_]PeerSlot{.{}} ** max_peers,
    hashes: []c.Hash = &.{},
    window: [t.window_size]t.WindowSlot = [_]t.WindowSlot{.{}} ** t.window_size,
    stats: t.Stats = .{},

    pub fn init(
        self: *V2Engine,
        network: rules.Network,
        start_height: u32,
        start_tip: c.Hash,
        genesis_hash: c.Hash,
        target_height: ?u32,
        arena: *t.Arena,
    ) void {
        self.network = network;
        self.genesis_hash = genesis_hash;
        self.committed_height = start_height;
        self.committed_tip = start_tip;
        self.discovered_height = start_height;
        self.window_filled_height = start_height;
        self.target_height = target_height orelse std.math.maxInt(u32);
        self.best_remote_height = start_height;
        self.header_peer = t.no_peer;
        self.last_header_peer = t.no_peer;
        self.next_sub_id = 1;
        self.last_commit_ms = 0;
        self.avg_block_bytes = 4_096;
        self.ready_peer_count = 0;
        self.next_peer_gen = 1;
        self.buffered_bytes = 0;
        self.hashes = arena.hashes;
        const peers: []PeerSlot = &self.peers;
        for (peers) |*p| p.reset();
        const win: []t.WindowSlot = &self.window;
        for (win) |*s| s.reset();
        self.stats = .{};
        self.hashes[start_height & t.hash_queue_mask] = start_tip;
        assert(self.committed_height == self.discovered_height);
        assert(self.target_height >= self.committed_height);
    }

    pub fn expected_hashes(self: *const V2Engine) exchange.block_sync.ExpectedHashes {
        assert(self.hashes.len == t.hash_queue_cap);
        assert(self.discovered_height >= self.committed_height);
        return .{
            .hashes = self.hashes,
            .mask = t.hash_queue_mask,
            .min_height = self.committed_height,
            .max_height = self.discovered_height,
        };
    }

    pub fn activate_peer(self: *V2Engine, slot: u8, now_ms: u64) void {
        assert(slot < max_peers);
        const p = &self.peers[slot];
        assert(!p.active);
        p.reset();
        p.active = true;
        self.next_peer_gen +%= 1;
        if (self.next_peer_gen == 0) self.next_peer_gen = 1;
        p.gen = self.next_peer_gen;
        p.last_progress_ms = now_ms;
        assert(p.active and p.gen != 0);
    }

    pub fn on_disconnect(self: *V2Engine, slot: u8, now_ms: u64) void {
        assert(slot < max_peers);
        const p = &self.peers[slot];
        if (!p.active) return;
        if (p.counted_ready) {
            assert(self.ready_peer_count > 0);
            self.ready_peer_count -= 1;
        }
        if (self.header_peer == slot) self.header_peer = t.no_peer;
        self.release_peer_slots(slot, now_ms);
        p.reset();
        self.recompute_best_remote_height();
        self.stats.disconnects +|= 1;
        assert(!p.active);
    }

    fn recompute_best_remote_height(self: *V2Engine) void {
        var best: u32 = self.committed_height;
        const peers: []const PeerSlot = &self.peers;
        for (peers) |*p| {
            if (!p.active or !p.headers_ready) continue;
            if (p.header_tip_height > best) best = p.header_tip_height;
        }
        self.best_remote_height = best;
        assert(self.best_remote_height >= self.committed_height);
    }

    fn release_peer_slots(self: *V2Engine, slot: u8, now_ms: u64) void {
        _ = now_ms;
        assert(slot < max_peers);
        const p = &self.peers[slot];
        for (p.ranges[0..p.ranges_len]) |r| {
            self.release_range_slots(slot, r.start_height, r.count);
        }
        p.ranges_len = 0;
        p.in_flight_blocks = 0;
        assert(p.ranges_len == 0);
    }

    fn release_range_slots(self: *V2Engine, slot: u8, start: u32, count: u32) void {
        assert(slot < max_peers);
        assert(count > 0);
        const end = start +| count;
        var h = start;
        while (h < end) : (h += 1) {
            if (h <= self.committed_height or h > self.committed_height + t.window_size) continue;
            const ws = &self.window[h & t.window_mask];
            if (ws.height != h or ws.state != .assigned) continue;
            if (ws.primary_peer == slot) ws.primary_peer = t.no_peer;
            if (ws.hedge_peer == slot) ws.hedge_peer = t.no_peer;
            if (ws.primary_peer == t.no_peer and ws.hedge_peer == t.no_peer) {
                ws.state = .pending;
            } else if (ws.primary_peer == t.no_peer) {
                ws.primary_peer = ws.hedge_peer;
                ws.hedge_peer = t.no_peer;
            }
        }
    }

    pub fn on_header_status(
        self: *V2Engine,
        slot: u8,
        st: v2.header_sync.Status,
        now_ms: u64,
    ) void {
        assert(slot < max_peers);
        const p = &self.peers[slot];
        if (!p.active) return;
        p.headers_ready = true;
        p.header_tip_height = st.selected_tip_height;
        p.header_tip_hash = st.selected_tip_hash;
        p.header_work = std.mem.readInt(u256, &st.suffix_cumulative_work, .little);
        p.header_max_per_response = st.max_headers_per_response;
        p.header_max_message_bytes = st.max_message_bytes;
        p.last_progress_ms = now_ms;
        if (st.selected_tip_height > self.discovered_height) p.caught_up = false;
        self.recompute_best_remote_height();
        assert(self.best_remote_height >= self.committed_height);
    }

    pub fn on_block_status(
        self: *V2Engine,
        slot: u8,
        st: v2.block_sync.Status,
        now_ms: u64,
    ) void {
        assert(slot < max_peers);
        const p = &self.peers[slot];
        if (!p.active) return;
        p.blocks_ready = true;
        p.servable_low = st.servable_low;
        p.servable_high = st.servable_high;
        p.max_blocks_per_response = st.max_blocks_per_response;
        p.max_inflight_requests = st.max_inflight_requests;
        p.max_response_bytes = st.max_response_bytes;
        p.last_progress_ms = now_ms;
        if (p.is_ready() and !p.counted_ready) {
            p.counted_ready = true;
            self.ready_peer_count += 1;
        }
        assert(self.ready_peer_count <= max_peers);
    }

    pub fn on_headers_page(
        self: *V2Engine,
        slot: u8,
        ev: *const exchange.HeadersPageEvent,
        now_ms: u64,
    ) bool {
        assert(slot < max_peers);
        const p = &self.peers[slot];
        if (!p.active or ev.subscription_id != p.sub_id) return false;
        if (p.sub_closing) {
            p.sub_credit_headers -|= ev.count;
            p.sub_credit_bytes -|= ev.payload_len;
            p.sub_cursor = .{
                .height = ev.last_height,
                .hash = ev.last_hash,
                .headers = p.sub_cursor.headers + ev.count,
                .bytes = p.sub_cursor.bytes + ev.payload_len,
            };
            return true;
        }
        if (!p.sub_active) return false;
        const ends_at_target = std.mem.eql(u8, &ev.last_hash, &p.sub_target_hash);
        if (ev.reaches_initial_target != ends_at_target) return false;
        if (ends_at_target and ev.last_height != p.sub_target_height) return false;
        if (!ends_at_target and ev.last_height >= p.sub_target_height) return false;
        const anc_h = ev.page.common_ancestor_height;
        if (p.sub_cursor.headers > 0 and anc_h != p.sub_cursor.height) return false;
        if (anc_h < self.committed_height or anc_h > self.discovered_height) return false;
        const expected_anc = self.hash_at(anc_h);
        if (!std.mem.eql(u8, &expected_anc, &ev.page.common_ancestor_hash)) return false;
        if (!self.validate_header_page(anc_h, expected_anc, &ev.page)) return false;
        const before_disc = self.discovered_height;
        self.commit_header_page(anc_h, &ev.page);

        p.sub_credit_headers -|= ev.count;
        p.sub_credit_bytes -|= ev.payload_len;
        p.sub_cursor = .{
            .height = ev.last_height,
            .hash = ev.last_hash,
            .headers = p.sub_cursor.headers + ev.count,
            .bytes = p.sub_cursor.bytes + ev.payload_len,
        };
        if (self.discovered_height > before_disc or ends_at_target) {
            p.sub_last_progress_ms = now_ms;
        }
        p.last_progress_ms = now_ms;
        if (ends_at_target) p.caught_up = true;
        self.fill_window();
        assert(self.discovered_height >= self.committed_height);
        return true;
    }

    fn validate_header_page(
        self: *const V2Engine,
        anc_h: u32,
        anc_hash: c.Hash,
        page: *const v2.header_sync.HeadersPage,
    ) bool {
        assert(page.count >= 1);
        var prev = anc_hash;
        var i: u32 = 0;
        while (i < page.count) : (i += 1) {
            const h = std.math.add(u32, anc_h, i + 1) catch return false;
            const raw = page.header_at(i);
            var reader = c.Reader.init(raw) catch return false;
            const hdr = block.Header.read(&reader, self.network) catch return false;
            _ = headers.check_pow(self.network, &hdr) catch return false;
            if (!std.mem.eql(u8, &hdr.parent, &prev)) return false;
            if (h <= self.discovered_height) {
                if (!std.mem.eql(u8, &self.hash_at(h), &hdr.hash)) return false;
            }
            prev = hdr.hash;
        }
        assert(i == page.count);
        return true;
    }

    fn commit_header_page(
        self: *V2Engine,
        anc_h: u32,
        page: *const v2.header_sync.HeadersPage,
    ) void {
        assert(page.count >= 1);
        var i: u32 = 0;
        while (i < page.count) : (i += 1) {
            const h = anc_h + i + 1;
            if (h > self.target_height) break;
            if (h > self.committed_height + t.hash_queue_cap - 1) break;
            if (h <= self.discovered_height) continue;
            assert(h == self.discovered_height + 1);
            self.hashes[h & t.hash_queue_mask] = c.sha256d(page.header_at(i));
            self.discovered_height = h;
        }
        assert(self.discovered_height >= self.committed_height);
    }

    pub fn on_headers_outcome(self: *V2Engine, slot: u8, now_ms: u64) void {
        assert(slot < max_peers);
        const p = &self.peers[slot];
        if (!p.active) return;
        p.sub_active = false;
        p.sub_closing = false;
        p.last_progress_ms = now_ms;
        if (self.header_peer == slot) {
            self.last_header_peer = slot;
            self.header_peer = t.no_peer;
        }
        assert(!p.sub_active and !p.sub_closing);
    }

    pub fn poll_header_action(
        self: *V2Engine,
        slot: u8,
        now_ms: u64,
        has_pending_tx: bool,
        has_exchange_sub: bool,
    ) HeaderAction {
        assert(slot < max_peers);
        if (has_pending_tx) return .none;
        const p = &self.peers[slot];
        if (!p.active or !p.headers_ready) return .none;
        if (p.sub_active) return self.poll_active_sub(slot, now_ms);
        if (p.sub_closing) {
            if (!has_exchange_sub) p.sub_closing = false;
            return .none;
        }
        if (has_exchange_sub) return .none;
        if (self.header_peer != t.no_peer and self.header_peer != slot) return .none;
        if (!self.needs_more_headers()) return .none;
        if (self.select_header_peer() != slot) return .none;
        return self.build_open_sub(slot, now_ms);
    }

    fn poll_active_sub(self: *V2Engine, slot: u8, now_ms: u64) HeaderAction {
        assert(slot < max_peers);
        const p = &self.peers[slot];
        assert(p.sub_active);
        const done = p.sub_closing or p.caught_up or self.discovered_height >= self.target_height or
            self.header_peer != slot;
        if (done) {
            const seq = p.sub_seq;
            p.sub_seq += 1;
            p.sub_active = false;
            p.sub_closing = true;
            if (self.header_peer == slot) {
                self.last_header_peer = slot;
                self.header_peer = t.no_peer;
            }
            return .{ .close = .{
                .sub_id = p.sub_id,
                .seq = seq,
                .target_hash = p.sub_target_hash,
                .acknowledged = p.sub_cursor,
            } };
        }
        if (!self.needs_more_headers()) return .none;
        if (p.sub_credit_headers > header_refill_low and
            p.sub_credit_bytes > header_window_bytes / 2)
        {
            return .none;
        }
        const add_h = @min(
            header_window_headers -| p.sub_credit_headers,
            v2.header_sync.max_push_credit_headers -| p.sub_credit_headers,
        );
        const add_b = @min(
            header_window_bytes -| p.sub_credit_bytes,
            v2.header_sync.max_push_credit_bytes -| p.sub_credit_bytes,
        );
        if (add_h == 0 or add_b < v2.header_sync.smallest_page(self.header_bytes(), .none)) {
            return .none;
        }
        const seq = p.sub_seq;
        p.sub_seq += 1;
        p.sub_credit_headers += add_h;
        p.sub_credit_bytes += add_b;
        p.sub_last_progress_ms = now_ms;
        return .{ .grant = .{
            .sub_id = p.sub_id,
            .seq = seq,
            .target_hash = p.sub_target_hash,
            .acknowledged = p.sub_cursor,
            .add_headers = add_h,
            .add_bytes = add_b,
        } };
    }

    fn build_open_sub(self: *V2Engine, slot: u8, now_ms: u64) HeaderAction {
        assert(slot < max_peers);
        const p = &self.peers[slot];
        assert(p.headers_ready and !p.sub_active and !p.sub_closing);
        const sub_id = self.next_sub_id;
        self.next_sub_id = if (sub_id == std.math.maxInt(u64)) 1 else sub_id + 1;
        var locs: [exchange.source_mod.max_v9_locators]c.Hash = undefined;
        var heights: [exchange.source_mod.max_v9_locators]u32 = [_]u32{0} **
            exchange.source_mod.max_v9_locators;
        const count = self.fill_locators(&locs, &heights);
        const ack = v2.header_sync.Cursor{
            .height = self.discovered_height,
            .hash = self.hash_at(self.discovered_height),
            .headers = 0,
            .bytes = 0,
        };
        const credit_h = @min(header_window_headers, v2.header_sync.max_push_credit_headers);
        const credit_b = @min(header_window_bytes, v2.header_sync.max_push_credit_bytes);
        self.header_peer = slot;
        p.sub_active = true;
        p.sub_closing = false;
        p.sub_id = sub_id;
        p.sub_seq = 1;
        p.sub_credit_headers = credit_h;
        p.sub_credit_bytes = credit_b;
        p.sub_target_hash = p.header_tip_hash;
        p.sub_target_height = p.header_tip_height;
        p.sub_cursor = ack;
        p.sub_last_progress_ms = now_ms;
        self.stats.locators_sent +|= 1;
        return .{ .open = .{
            .sub_id = sub_id,
            .target_hash = p.header_tip_hash,
            .target_height = p.header_tip_height,
            .acknowledged = ack,
            .locators = locs,
            .locator_heights = heights,
            .locator_count = count,
            .credit_headers = credit_h,
            .credit_bytes = credit_b,
        } };
    }

    fn fill_locators(
        self: *const V2Engine,
        locs: *[exchange.source_mod.max_v9_locators]c.Hash,
        heights: *[exchange.source_mod.max_v9_locators]u32,
    ) u8 {
        var n: u8 = 0;
        var h: u32 = self.discovered_height;
        var step: u32 = 1;
        while (n + 1 < exchange.source_mod.max_v9_locators) {
            locs[n] = self.hash_at(h);
            heights[n] = h;
            n += 1;
            if (h <= self.committed_height) break;
            if (h - self.committed_height <= step) {
                h = self.committed_height;
            } else {
                h -= step;
            }
            if (n >= 6) step = @min(step *| 2, 4_096);
        }
        if (heights[n - 1] != 0 and n < exchange.source_mod.max_v9_locators) {
            locs[n] = self.genesis_hash;
            heights[n] = 0;
            n += 1;
        }
        assert(n >= 1 and n <= exchange.source_mod.max_v9_locators);
        return n;
    }

    fn needs_more_headers(self: *const V2Engine) bool {
        assert(self.discovered_height >= self.committed_height);
        if (self.discovered_height >= self.target_height) return false;
        const queued = self.discovered_height - self.committed_height;
        assert(queued <= t.hash_queue_cap);
        return queued + 4_096 < t.hash_queue_cap;
    }

    fn select_header_peer(self: *const V2Engine) u8 {
        var best: u8 = t.no_peer;
        var best_work: u256 = 0;
        var best_tie: u64 = 0;
        for (0..max_peers) |i| {
            const slot: u8 = @intCast(i);
            const p = &self.peers[slot];
            if (!p.active or !p.headers_ready or p.caught_up or p.sub_closing) continue;
            if (p.header_tip_height <= self.discovered_height) continue;
            var tie: u64 = @as(u64, p.header_tip_height) * 16;
            if (slot != self.last_header_peer) tie += 8;
            tie -|= @min(@as(u64, p.ewma_ms) / 64, 7);
            const better = best == t.no_peer or p.header_work > best_work or
                (p.header_work == best_work and tie > best_tie);
            if (better) {
                best = slot;
                best_work = p.header_work;
                best_tie = tie;
            }
        }
        assert(best == t.no_peer or best < max_peers);
        return best;
    }

    pub fn fill_window(self: *V2Engine) void {
        const cap = @min(
            self.discovered_height,
            @min(self.target_height, self.committed_height +| t.window_size),
        );
        while (self.window_filled_height < cap) {
            const h = self.window_filled_height + 1;
            const ws = &self.window[h & t.window_mask];
            assert(ws.state == .empty);
            ws.reset();
            ws.state = .pending;
            ws.height = h;
            ws.hash = self.hashes[h & t.hash_queue_mask];
            self.window_filled_height = h;
        }
        assert(self.window_filled_height <= self.discovered_height);
        assert(self.window_filled_height - self.committed_height <= t.window_size);
    }

    pub fn next_range_assignment(self: *V2Engine, now_ms: u64) ?RangeAssignment {
        assert(self.window_filled_height >= self.committed_height);
        if (self.pick_hedge_range(now_ms)) |hedge| return hedge;
        const head_only = self.buffered_bytes >= t.max_buffered_bytes;
        return self.pick_pending_range(now_ms, head_only);
    }

    fn pick_pending_range(self: *V2Engine, now_ms: u64, head_only: bool) ?RangeAssignment {
        const limit = if (head_only)
            @min(self.window_filled_height, self.committed_height + t.head_zone)
        else
            self.window_filled_height;
        var h = self.committed_height + 1;
        while (h <= limit) : (h += 1) {
            const ws = &self.window[h & t.window_mask];
            if (ws.height != h or ws.state != .pending) continue;
            var run: u32 = 1;
            const max_run = @min(max_range_blocks, limit - h + 1);
            while (run < max_run) : (run += 1) {
                const next_ws = &self.window[(h + run) & t.window_mask];
                if (next_ws.height != h + run or next_ws.state != .pending) break;
            }
            const peer_slot = self.pick_peer_for_range(h, 1, t.no_peer, now_ms) orelse return null;
            const p = &self.peers[peer_slot];
            const adaptive = self.adaptive_range_len(p.max_blocks_per_response);
            var count = @min(run, adaptive);
            while (count > 1 and (!p.covers(h, count) or p.overlaps_active(h, count))) {
                count -= 1;
            }
            if (!p.covers(h, count) or p.overlaps_active(h, count)) continue;
            self.record_assignment(peer_slot, h, count, false, now_ms);
            self.stats.batches_sent +|= 1;
            return .{ .slot = peer_slot, .start_height = h, .count = count };
        }
        return null;
    }

    /// Floor-watchdog revocation (Spec 05 §6.3 rule 5): revokes a stalled head-zone range
    /// from its current owner and reassigns exclusive ownership to another peer so no height
    /// is ever owned by two peers at once; the revoked request stays on the wire and any late
    /// body from the previous owner is dropped cleanly.
    fn pick_hedge_range(self: *V2Engine, now_ms: u64) ?RangeAssignment {
        const limit = @min(self.window_filled_height, self.committed_height + t.head_zone);
        var h = self.committed_height + 1;
        while (h <= limit) : (h += 1) {
            const ws = &self.window[h & t.window_mask];
            if (ws.height != h or ws.state != .assigned) continue;
            if (now_ms < ws.assigned_ms + hedge_stall_ms) continue;
            const exclude = ws.primary_peer;
            const peer_slot = self.pick_peer_for_range(h, 1, exclude, now_ms) orelse continue;
            const p = &self.peers[peer_slot];
            var run: u32 = 1;
            const cap = @min(
                self.adaptive_range_len(p.max_blocks_per_response),
                limit - h + 1,
            );
            while (run < cap) : (run += 1) {
                const nws = &self.window[(h + run) & t.window_mask];
                if (nws.height != h + run or nws.state != .assigned) break;
                if (nws.primary_peer != exclude) break;
                if (!p.covers(h, run + 1) or p.overlaps_active(h, run + 1)) break;
            }
            if (!p.covers(h, run) or p.overlaps_active(h, run)) continue;
            if (exclude < max_peers and self.peers[exclude].active) {
                self.peers[exclude].set_avoid(h, run, now_ms +| floor_avoid_cooldown_ms);
            }
            self.record_assignment(peer_slot, h, run, true, now_ms);
            self.stats.hedges_issued +|= 1;
            self.stats.batches_sent +|= 1;
            return .{ .slot = peer_slot, .start_height = h, .count = run };
        }
        return null;
    }

    fn record_assignment(
        self: *V2Engine,
        slot: u8,
        start: u32,
        count: u32,
        is_revocation: bool,
        now_ms: u64,
    ) void {
        assert(slot < max_peers and count > 0);
        const p = &self.peers[slot];
        assert(p.ranges_len < max_peer_ranges);
        if (p.ranges_len == 0) p.last_block_progress_ms = now_ms;
        p.ranges[p.ranges_len] = .{
            .start_height = start,
            .count = count,
            .received = 0,
            .sent_ms = now_ms,
        };
        p.ranges_len += 1;
        p.in_flight_blocks += count;
        for (0..count) |i| {
            const h = start + @as(u32, @intCast(i));
            const ws = &self.window[h & t.window_mask];
            assert(ws.height == h);
            ws.state = .assigned;
            ws.primary_peer = slot;
            ws.hedge_peer = t.no_peer;
            ws.assigned_ms = now_ms;
            if (is_revocation) {
                ws.hedge_ms = now_ms;
                ws.retries +|= 1;
            }
        }
    }

    fn pick_peer_for_range(
        self: *const V2Engine,
        start: u32,
        min_count: u32,
        exclude: u8,
        now_ms: u64,
    ) ?u8 {
        var best: ?u8 = null;
        var best_cost: u64 = std.math.maxInt(u64);
        var fallback: ?u8 = null;
        var fallback_cost: u64 = std.math.maxInt(u64);
        for (0..max_peers) |i| {
            const slot: u8 = @intCast(i);
            if (slot == exclude) continue;
            const p = &self.peers[slot];
            if (!p.can_request()) continue;
            if (!p.covers(start, min_count) or p.overlaps_active(start, min_count)) continue;
            const cost: u64 = @as(u64, p.ewma_ms) * (1 + @as(u64, p.ranges_len));
            if (p.avoids(start, min_count, now_ms)) {
                if (cost < fallback_cost) {
                    fallback_cost = cost;
                    fallback = slot;
                }
            } else if (cost < best_cost) {
                best_cost = cost;
                best = slot;
            }
        }
        const chosen = best orelse fallback;
        assert(chosen == null or chosen.? < max_peers);
        return chosen;
    }

    fn adaptive_range_len(self: *const V2Engine, peer_cap: u32) u32 {
        assert(peer_cap > 0);
        const est = @max(self.avg_block_bytes, 1_024);
        const by_bytes = @max(4, target_range_bytes / est);
        const out = @min(@min(max_range_blocks, peer_cap), by_bytes);
        assert(out >= 1 and out <= peer_cap);
        return out;
    }

    pub fn on_candidate_block(
        self: *V2Engine,
        slot: u8,
        cand: *const exchange.CandidateBlock,
        now_ms: u64,
        arena: *t.Arena,
    ) bool {
        assert(slot < max_peers);
        const p = &self.peers[slot];
        if (!p.active or cand.bytes.len == 0 or cand.bytes.len > c.max_block) return false;
        const h = cand.height;
        self.bump_range_received(p, h);
        p.last_progress_ms = now_ms;
        p.last_block_progress_ms = now_ms;
        if (h <= self.committed_height or h > self.discovered_height) return true;
        const expected = self.hashes[h & t.hash_queue_mask];
        if (!std.mem.eql(u8, &expected, &cand.header_hash)) return false;
        const parsed = block.Parsed.parse(cand.bytes, self.network) catch return false;
        // `rules.epoch(.regtest, h)` hardcodes `.canopy` and would reject modern regtest
        // NU5/NU6.3/NU8 v5/v6/v7 blocks; full epoch-aware inspection runs in `host.accept_group`.
        if (self.network != .regtest) {
            _ = parsed.inspect(.{ .network = self.network, .height = h }) catch return false;
        }

        if (h > self.window_filled_height) return true;
        const ws = &self.window[h & t.window_mask];
        if (ws.height != h or ws.state == .ready) return true;
        if (ws.state == .assigned and ws.primary_peer != slot) return true;
        const dst = arena.slice_mut(h);
        @memcpy(dst[0..cand.bytes.len], cand.bytes);
        ws.state = .ready;
        ws.body_len = @intCast(cand.bytes.len);
        ws.supplier_peer = slot;
        ws.supplier_gen = p.gen;
        ws.primary_peer = t.no_peer;
        ws.hedge_peer = t.no_peer;
        self.buffered_bytes += cand.bytes.len;
        self.stats.downloaded_blocks +|= 1;
        self.stats.downloaded_bytes +|= cand.bytes.len;
        const len_u32: u32 = @intCast(cand.bytes.len);
        self.avg_block_bytes = @intCast((@as(u64, self.avg_block_bytes) * 15 + len_u32) / 16);
        assert(ws.state == .ready);
        return true;
    }

    fn bump_range_received(self: *V2Engine, p: *PeerSlot, height: u32) void {
        _ = self;
        assert(p.ranges_len <= max_peer_ranges);
        for (p.ranges[0..p.ranges_len]) |*r| {
            if (height >= r.start_height and height < r.start_height + r.count) {
                if (r.received < r.count) r.received += 1;
                if (p.in_flight_blocks > 0) p.in_flight_blocks -= 1;
                return;
            }
        }
        assert(p.in_flight_blocks <= @as(u32, max_peer_ranges) *
            v2.block_sync.max_blocks_per_request);
    }

    pub fn on_blocks_done(
        self: *V2Engine,
        slot: u8,
        ending: v2.block_sync.BlockRange,
        now_ms: u64,
    ) void {
        assert(slot < max_peers);
        const p = &self.peers[slot];
        if (!p.active) return;
        const idx = find_active_range(p, ending.start_height) orelse return;
        const r = p.ranges[idx];
        const remaining = r.count -| r.received;
        p.in_flight_blocks -|= remaining;
        const elapsed: u32 = @intCast(@min(now_ms -| r.sent_ms, 10_000));
        p.ewma_ms = @max(10, (p.ewma_ms * 3 + elapsed) / 4);
        p.last_progress_ms = now_ms;
        p.last_block_progress_ms = now_ms;
        remove_active_range(p, idx);
        self.release_range_slots(slot, r.start_height, r.count);
        assert(p.ranges_len < max_peer_ranges);
    }

    /// Handles `RangeUnavailable` as a non-fault (Spec 05 §4.5 rule 4 & §6.4 rule 4):
    /// releases the range, avoids retrying it on `slot` for 50 ms so other peers pick it up
    /// first, never charges strikes, and keeps the peer connected.
    pub fn on_range_unavailable(
        self: *V2Engine,
        slot: u8,
        ending: v2.block_sync.BlockRange,
        now_ms: u64,
    ) bool {
        assert(slot < max_peers);
        const p = &self.peers[slot];
        if (!p.active) return false;
        const idx = find_active_range(p, ending.start_height) orelse return true;
        const r = p.ranges[idx];
        p.in_flight_blocks -|= (r.count -| r.received);
        remove_active_range(p, idx);
        self.release_range_slots(slot, r.start_height, r.count);
        p.set_avoid(r.start_height, r.count, now_ms +| unavailable_avoid_ms);
        p.last_progress_ms = now_ms;
        if (r.start_height == self.committed_height + 1 and
            r.start_height <= self.window_filled_height)
        {
            const ws = &self.window[r.start_height & t.window_mask];
            if (ws.height == r.start_height) {
                ws.notfound_count +|= 1;
                if (ws.notfound_count >= t.max_notfound_rollbacks and
                    self.pick_peer_for_range(r.start_height, 1, slot, now_ms) == null)
                {
                    self.rollback_discovered(self.committed_height);
                }
            }
        }
        assert(p.ranges_len < max_peer_ranges);
        return true;
    }

    pub fn tick(self: *V2Engine, now_ms: u64) ?u8 {
        assert(self.committed_height <= self.discovered_height);
        if (self.header_peer != t.no_peer) {
            const hp = &self.peers[self.header_peer];
            const min_bytes = v2.header_sync.smallest_page(self.header_bytes(), .none);
            const has_credit = hp.sub_credit_headers > 0 and hp.sub_credit_bytes >= min_bytes;
            const stalled_hdr = hp.sub_active and !hp.sub_closing and !hp.caught_up and
                has_credit and now_ms >= hp.sub_last_progress_ms + header_timeout_ms;
            if (!hp.active or stalled_hdr) {
                const stalled = self.header_peer;
                self.last_header_peer = stalled;
                self.header_peer = t.no_peer;
                hp.sub_active = false;
                return stalled;
            }
        }
        for (0..max_peers) |i| {
            const slot: u8 = @intCast(i);
            const p = &self.peers[slot];
            if (!p.active or p.ranges_len == 0) continue;
            if (now_ms >= p.last_block_progress_ms + peer_stall_ms) return slot;
        }
        assert(self.ready_peer_count <= max_peers);
        return null;
    }

    pub fn ready_group_len(self: *const V2Engine, now_ms: u64) u32 {
        var count: u32 = 0;
        const limit = @min(self.window_filled_height, self.committed_height + t.group_max);
        var h = self.committed_height + 1;
        while (h <= limit) : (h += 1) {
            const ws = &self.window[h & t.window_mask];
            if (ws.height != h or ws.state != .ready) break;
            count += 1;
        }
        assert(count <= t.group_max);
        if (count == 0) return 0;
        if (count == t.group_max) return count;
        if (self.buffered_bytes >= t.max_buffered_bytes / 2) return count;
        if (self.committed_height + count >= self.target_height) return count;
        if (self.committed_height + count >= self.best_remote_height) return count;
        if (now_ms >= self.last_commit_ms + t.partial_drain_ms and
            self.committed_height + count == self.discovered_height)
        {
            return count;
        }
        return 0;
    }

    pub fn group_source(self: *const V2Engine, arena: *const t.Arena, count: u32) t.GroupSource {
        assert(count > 0 and count <= t.group_max);
        assert(self.committed_height + count <= self.window_filled_height);
        return .{
            .arena = arena,
            .slots = &self.window,
            .next_height = self.committed_height + 1,
            .end_height = self.committed_height + 1 + count,
        };
    }

    pub fn mark_committed(self: *V2Engine, count: u32, new_tip: c.Hash, now_ms: u64) void {
        assert(count > 0 and count <= t.group_max);
        assert(self.committed_height + count <= self.window_filled_height);
        for (0..count) |i| {
            const h = self.committed_height + 1 + @as(u32, @intCast(i));
            const ws = &self.window[h & t.window_mask];
            if (ws.state == .ready) self.buffered_bytes -|= ws.body_len;
            ws.reset();
        }
        self.committed_height += count;
        self.committed_tip = new_tip;
        self.hashes[self.committed_height & t.hash_queue_mask] = new_tip;
        self.last_commit_ms = now_ms;
        self.stats.committed_blocks +|= count;
        self.fill_window();
        assert(self.committed_height <= self.discovered_height);
    }

    pub fn first_malformed_in_group(
        self: *const V2Engine,
        arena: *const t.Arena,
        count: u32,
    ) ?u32 {
        assert(count > 0 and count <= t.group_max);
        const base = self.committed_height;
        const win: []const t.WindowSlot = &self.window;
        for (0..count) |i| {
            const h = base + 1 + @as(u32, @intCast(i));
            const ws = &win[h & t.window_mask];
            assert(ws.state == .ready and ws.height == h);
            const raw = arena.slice_const(h, ws.body_len);
            _ = block.Parsed.parse(raw, self.network) catch return h;
        }
        return null;
    }

    pub fn quarantine_bad_block(self: *V2Engine, bad_height: u32, now_ms: u64) ?u8 {
        assert(bad_height > self.committed_height);
        assert(bad_height <= self.window_filled_height);
        const win: []t.WindowSlot = &self.window;
        const bad_slot = &win[bad_height & t.window_mask];
        const culprit = bad_slot.supplier_peer;
        const culprit_gen = bad_slot.supplier_gen;
        var h = self.committed_height + 1;
        while (h < bad_height) : (h += 1) {
            const ws = &win[h & t.window_mask];
            if (ws.state == .ready and
                ws.supplier_peer == culprit and ws.supplier_gen == culprit_gen)
            {
                self.buffered_bytes -|= ws.body_len;
                ws.state = .pending;
                ws.body_len = 0;
                ws.supplier_peer = t.no_peer;
                ws.supplier_gen = 0;
                ws.retries +|= 1;
            }
        }
        self.rollback_discovered(bad_height - 1);
        const peers: []const PeerSlot = &self.peers;
        if (culprit != t.no_peer and culprit < max_peers and
            peers[culprit].active and peers[culprit].gen == culprit_gen)
        {
            self.on_disconnect(culprit, now_ms);
            self.stats.bans +|= 1;
            return culprit;
        }
        return null;
    }

    fn rollback_discovered(self: *V2Engine, new_height: u32) void {
        assert(new_height >= self.committed_height);
        assert(new_height <= self.discovered_height);
        var h = new_height + 1;
        while (h <= self.window_filled_height) : (h += 1) {
            const ws = &self.window[h & t.window_mask];
            if (ws.state == .ready) self.buffered_bytes -|= ws.body_len;
            ws.reset();
        }
        self.window_filled_height = @min(self.window_filled_height, new_height);
        self.discovered_height = new_height;
        self.header_peer = t.no_peer;
        for (&self.peers) |*p| {
            if (p.sub_active) p.sub_closing = true;
            p.caught_up = false;
        }
    }

    pub fn is_complete(self: *const V2Engine) bool {
        if (self.committed_height >= self.target_height) return true;
        if (self.target_height != std.math.maxInt(u32)) return false;
        if (self.ready_peer_count == 0) return false;
        if (self.discovered_height > self.committed_height) return false;
        if (self.header_peer != t.no_peer) return false;
        if (self.committed_height < self.best_remote_height) return false;
        var headers_ready_peers: u8 = 0;
        for (&self.peers) |*p| {
            if (!p.active) continue;
            if (!p.headers_ready) return false;
            headers_ready_peers += 1;
            if (!p.caught_up and p.header_tip_height > self.committed_height) return false;
        }
        if (headers_ready_peers == 0) return false;
        assert(self.window_filled_height == self.committed_height);
        return true;
    }

    pub fn in_flight_total(self: *const V2Engine) u32 {
        var total: u32 = 0;
        for (&self.peers) |*p| {
            if (p.active) total += p.in_flight_blocks;
        }
        assert(total <= @as(u32, max_peers) * max_peer_ranges *
            v2.block_sync.max_blocks_per_request);
        return total;
    }

    pub fn hash_at(self: *const V2Engine, height: u32) c.Hash {
        assert(height >= self.committed_height);
        assert(height <= self.discovered_height);
        if (height == self.committed_height) return self.committed_tip;
        return self.hashes[height & t.hash_queue_mask];
    }

    fn header_bytes(self: *const V2Engine) u32 {
        const n = exchange.control.header_bytes_for(self.network);
        assert(n == 177 or n == 1487);
        assert(n <= v2.header_sync.common_header_bytes);
        return n;
    }
};

fn find_active_range(p: *const PeerSlot, start_height: u32) ?usize {
    assert(p.ranges_len <= max_peer_ranges);
    for (p.ranges[0..p.ranges_len], 0..) |r, i| {
        if (r.start_height == start_height) {
            assert(i < p.ranges_len);
            return i;
        }
    }
    return null;
}

fn remove_active_range(p: *PeerSlot, idx: usize) void {
    assert(idx < p.ranges_len);
    const tail = p.ranges_len - 1;
    if (idx < tail) {
        std.mem.copyForwards(ActiveRange, p.ranges[idx..tail], p.ranges[idx + 1 .. p.ranges_len]);
    }
    p.ranges_len = @intCast(tail);
    assert(p.ranges_len < max_peer_ranges);
}
