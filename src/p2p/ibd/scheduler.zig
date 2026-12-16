//! Pure deterministic multi-peer pipelined IBD state machine.
//!
//! Zero sockets, zero wall clock, zero RNG, zero heap allocation. Every transition is driven
//! by explicit `(now_ms, now_sec)` timestamps, wire frames, and caller-owned `Arena` storage.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const block = @import("../../consensus/root.zig").block;
const wire = @import("../../wire/root.zig").legacy;
const peer = @import("../legacy/peer.zig");
const t = @import("types.zig");

pub const Error = peer.Error || wire.Error || block.Error || error{
    InvalidPeerSlot,
    PeerAlreadyActive,
    WindowOverflow,
};

pub const Engine = struct {
    network: rules.Network,
    crawl_peers: bool = true,
    genesis_hash: c.Hash,
    committed_height: u32,
    committed_tip: c.Hash,
    discovered_height: u32,
    window_filled_height: u32,
    target_height: u32,
    best_remote_height: u32,
    locator_peer: u8 = t.no_peer,
    last_locator_peer: u8 = t.no_peer,
    last_commit_ms: u64 = 0,
    avg_block_bytes: u32 = 4_096,
    ready_peer_count: u8 = 0,
    next_peer_gen: u32 = 1,
    buffered_bytes: u64 = 0,
    peers: [t.max_peers]t.PeerSlot = [_]t.PeerSlot{.{}} ** t.max_peers,
    hashes: []c.Hash = &.{},
    window: [t.window_size]t.WindowSlot = [_]t.WindowSlot{.{}} ** t.window_size,
    stats: t.Stats = .{},

    pub fn init(
        self: *Engine,
        network: rules.Network,
        start_height: u32,
        start_tip: c.Hash,
        genesis_hash: c.Hash,
        target_height: ?u32,
        crawl_peers: bool,
        arena: *t.Arena,
    ) void {
        self.network = network;
        self.crawl_peers = crawl_peers;
        self.genesis_hash = genesis_hash;
        self.committed_height = start_height;
        self.committed_tip = start_tip;
        self.discovered_height = start_height;
        self.window_filled_height = start_height;
        self.target_height = target_height orelse std.math.maxInt(u32);
        self.best_remote_height = start_height;
        self.locator_peer = t.no_peer;
        self.last_locator_peer = t.no_peer;
        self.last_commit_ms = 0;
        self.avg_block_bytes = 4_096;
        self.ready_peer_count = 0;
        self.next_peer_gen = 1;
        self.buffered_bytes = 0;
        self.hashes = arena.hashes;
        const peers: []t.PeerSlot = &self.peers;
        for (peers) |*p| p.reset();
        const win: []t.WindowSlot = &self.window;
        for (win) |*s| s.reset();
        self.stats = .{};
        self.hashes[start_height & t.hash_queue_mask] = start_tip;
        assert(self.committed_height == self.discovered_height);
        assert(self.target_height >= self.committed_height);
    }

    pub fn connect_peer(
        self: *Engine,
        slot: u8,
        remote: wire.NetAddr,
        nonce: u64,
        now_ms: u64,
        now_sec: i64,
        out: []u8,
    ) Error!peer.Message {
        if (slot >= t.max_peers) return error.InvalidPeerSlot;
        const peers: []t.PeerSlot = &self.peers;
        const p = &peers[slot];
        if (p.active) return error.PeerAlreadyActive;
        p.reset();
        p.active = true;
        self.next_peer_gen +%= 1;
        if (self.next_peer_gen == 0) self.next_peer_gen = 1;
        p.gen = self.next_peer_gen;
        p.session = peer.Session.init(.{
            .network = self.network,
            .nonce = nonce | 1,
            .height = self.committed_height,
            .port = 0,
            .services = 0,
            .relay = false,
            .remote = remote,
        });
        p.last_progress_ms = now_ms;
        const msg = try p.session.start(out, now_ms, now_sec);
        assert(p.active and p.session.phase == .version);
        assert(msg.payload.len > 0);
        return msg;
    }

    pub fn on_disconnect(self: *Engine, slot: u8, now_ms: u64) void {
        assert(slot < t.max_peers);
        const peers: []t.PeerSlot = &self.peers;
        const p = &peers[slot];
        if (!p.active) return;
        if (p.counted_ready) {
            assert(self.ready_peer_count > 0);
            self.ready_peer_count -= 1;
        }
        if (self.locator_peer == slot) self.locator_peer = t.no_peer;
        self.release_peer_slots(slot, now_ms);
        p.reset();
        self.recompute_best_remote_height();
        self.stats.disconnects +|= 1;
        assert(!p.active);
    }

    fn recompute_best_remote_height(self: *Engine) void {
        var best: u32 = self.committed_height;
        const peers: []const t.PeerSlot = &self.peers;
        for (peers) |*p| {
            if (p.is_ready() and p.remote_height > best) best = p.remote_height;
        }
        self.best_remote_height = best;
        assert(self.best_remote_height >= self.committed_height);
    }

    fn release_peer_slots(self: *Engine, slot: u8, now_ms: u64) void {
        _ = now_ms;
        assert(slot < t.max_peers);
        const p = &self.peers[slot];
        const items = p.in_flight[0..p.in_flight_len];
        for (items) |item| {
            if (item.height <= self.committed_height) continue;
            if (item.height > self.committed_height + t.window_size) continue;
            const ws = &self.window[item.height & t.window_mask];
            if (ws.height != item.height or ws.state != .assigned) continue;
            if (ws.primary_peer == slot) ws.primary_peer = t.no_peer;
            if (ws.hedge_peer == slot) ws.hedge_peer = t.no_peer;
            if (ws.primary_peer == t.no_peer and ws.hedge_peer == t.no_peer) {
                ws.state = .pending;
            } else if (ws.primary_peer == t.no_peer) {
                ws.primary_peer = ws.hedge_peer;
                ws.hedge_peer = t.no_peer;
            }
        }
        p.in_flight_len = 0;
        assert(p.in_flight_len == 0);
    }

    pub fn on_frame(
        self: *Engine,
        slot: u8,
        frame: wire.Frame,
        now_ms: u64,
        arena: *t.Arena,
    ) t.FrameEffect {
        assert(slot < t.max_peers);
        const p = &self.peers[slot];
        if (!p.active) return .disconnect;
        const event = p.session.on_frame(frame, now_ms) catch return .disconnect;
        switch (event) {
            .send => |msg| return .{ .send = msg },
            .ignored, .heartbeat => return .none,
            .ready => {
                p.remote_height = p.session.remote_height;
                p.last_progress_ms = now_ms;
                const pruned = (p.session.remote_services & t.service_pruned) != 0;
                const historical = p.remote_height > self.committed_height +| 5_000;
                if (pruned and historical) return .disconnect;
                if (p.remote_height > self.best_remote_height) {
                    self.best_remote_height = p.remote_height;
                }
                if (!p.counted_ready) {
                    p.counted_ready = true;
                    self.ready_peer_count += 1;
                }
                assert(self.ready_peer_count <= t.max_peers);
                return .none;
            },
            .data => |msg| return self.on_data(slot, msg, now_ms, arena),
        }
    }

    fn on_data(
        self: *Engine,
        slot: u8,
        msg: peer.Message,
        now_ms: u64,
        arena: *t.Arena,
    ) t.FrameEffect {
        assert(slot < t.max_peers);
        const cmd = msg.command;
        if (std.mem.eql(u8, cmd, "block")) {
            return if (self.on_block(slot, msg.payload, now_ms, arena)) .none else .disconnect;
        }
        if (std.mem.eql(u8, cmd, "inv")) {
            return if (self.on_inv(slot, msg.payload, now_ms)) .none else .disconnect;
        }
        if (std.mem.eql(u8, cmd, "headers")) {
            return if (self.on_headers(slot, msg.payload, now_ms)) .none else .disconnect;
        }
        if (std.mem.eql(u8, cmd, "notfound")) {
            return if (self.on_notfound(slot, msg.payload, now_ms)) .none else .disconnect;
        }
        if (std.mem.eql(u8, cmd, "addr")) return .{ .addr_payload = msg.payload };
        if (std.mem.eql(u8, cmd, "getaddr")) {
            return .{ .send = .{ .command = "addr", .payload = &.{0} } };
        }
        if (std.mem.eql(u8, cmd, "getheaders")) {
            return .{ .send = .{ .command = "headers", .payload = &.{0} } };
        }
        if (std.mem.eql(u8, cmd, "reject")) return .disconnect;
        return .none;
    }

    fn on_inv(self: *Engine, slot: u8, payload: []const u8, now_ms: u64) bool {
        const p = &self.peers[slot];
        var items_buf: [512]wire.InventoryItem = undefined;
        const count = wire.validate_inventory(payload, p.session.limits) catch return false;
        if (count == 0) {
            if (self.locator_peer == slot and p.locator_pending) {
                self.finish_empty_locator(slot, now_ms);
            }
            return true;
        }
        if (count > items_buf.len) {
            if (self.locator_peer == slot) self.finish_empty_locator(slot, now_ms);
            return true;
        }
        const items = wire.read_inventory(payload, items_buf[0..count], p.session.limits) catch
            return false;
        var hashes: [512]c.Hash = undefined;
        var n_blocks: u32 = 0;
        for (items) |item| {
            switch (item) {
                .block => |h| {
                    hashes[n_blocks] = h;
                    n_blocks += 1;
                },
                else => {},
            }
        }
        // Ignore single-block gossip adverts while waiting on a locator; if it was our locator
        // response and we are near tip, still append it.
        if (n_blocks == 0) {
            if (self.locator_peer == slot) self.finish_empty_locator(slot, now_ms);
            return true;
        }
        if (n_blocks == 501) n_blocks = 500; // Strip zcashd trailing hash.
        // Ignore unsolicited gossip `inv` (e.g. live tip announcements during historical IBD)
        // so a tip hash can never poison our historical locator queue!
        if (self.locator_peer != slot) return true;
        // Also ignore 1-block tip adverts that arrived on the locator peer while we are far
        // behind the advertised tip (`getblocks` returns 500 hashes during historical IBD).
        if (n_blocks == 1 and self.discovered_height +| 20 < self.best_remote_height) {
            return true;
        }
        self.locator_peer = t.no_peer;
        p.locator_pending = false;
        p.last_progress_ms = now_ms;
        p.update_rtt(now_ms -| p.locator_sent_ms, self.byte_cap_batch());
        const added = self.append_discovered(hashes[0..n_blocks], slot);
        if (added == 0 and p.remote_height > self.discovered_height) {
            p.locator_mode = .headers;
        } else if (added == 0) {
            p.caught_up = true;
        }
        assert(self.discovered_height >= self.committed_height);
        return true;
    }

    fn on_headers(self: *Engine, slot: u8, payload: []const u8, now_ms: u64) bool {
        const p = &self.peers[slot];
        var r = c.Reader.init(payload) catch return false;
        const count = r.compact() catch return false;
        if (count > wire.headers_count_max) return false;
        if (count == 0) {
            if (self.locator_peer == slot) self.finish_empty_locator(slot, now_ms);
            return true;
        }
        var hashes: [wire.headers_count_max]c.Hash = undefined;
        var prev: ?c.Hash = null;
        for (0..@intCast(count)) |i| {
            const hdr = block.Header.read(&r, self.network) catch return false;
            if ((r.compact() catch return false) != 0) return false;
            if (prev) |expected_parent| {
                if (!std.mem.eql(u8, &hdr.parent, &expected_parent)) return false;
            }
            hashes[i] = hdr.hash;
            prev = hdr.hash;
        }
        if (r.left() != 0) return false;
        if (self.locator_peer == slot) {
            self.locator_peer = t.no_peer;
            p.locator_pending = false;
            p.last_progress_ms = now_ms;
            p.update_rtt(now_ms -| p.locator_sent_ms, self.byte_cap_batch());
            const added = self.append_discovered(hashes[0..@intCast(count)], slot);
            if (added == 0) p.caught_up = true;
        }
        assert(self.discovered_height >= self.committed_height);
        return true;
    }

    fn finish_empty_locator(self: *Engine, slot: u8, now_ms: u64) void {
        assert(slot < t.max_peers);
        const p = &self.peers[slot];
        if (self.locator_peer == slot) self.locator_peer = t.no_peer;
        p.locator_pending = false;
        p.last_progress_ms = now_ms;
        if (p.locator_mode == .blocks and p.remote_height > self.discovered_height) {
            p.locator_mode = .headers;
        } else {
            p.caught_up = true;
        }
        assert(!p.locator_pending);
    }

    fn append_discovered(self: *Engine, hashes: []const c.Hash, slot: u8) u32 {
        assert(slot < t.max_peers);
        var start: usize = 0;
        // Skip any leading hashes already in our committed..discovered history.
        while (start < hashes.len) : (start += 1) {
            if (!self.is_known_hash(&hashes[start])) break;
        }
        var added: u32 = 0;
        const max_height = @min(self.target_height, self.committed_height +| t.hash_queue_cap);
        for (hashes[start..]) |h| {
            if (self.discovered_height >= max_height) break;
            if (self.is_known_hash(&h)) continue;
            self.discovered_height += 1;
            self.hashes[self.discovered_height & t.hash_queue_mask] = h;
            added += 1;
        }
        if (added > 0) {
            self.last_locator_peer = slot;
            for (&self.peers) |*p| {
                if (p.active) p.caught_up = false;
            }
            self.fill_window();
        }
        assert(self.discovered_height - self.committed_height <= t.hash_queue_cap);
        return added;
    }

    fn is_known_hash(self: *const Engine, h: *const c.Hash) bool {
        if (std.mem.eql(u8, h, &self.committed_tip)) return true;
        if (std.mem.eql(u8, h, &self.genesis_hash)) return true;
        const span = self.discovered_height - self.committed_height;
        const check_len = @min(span, 600);
        var i: u32 = 0;
        while (i < check_len) : (i += 1) {
            const height = self.discovered_height - i;
            if (std.mem.eql(u8, &self.hashes[height & t.hash_queue_mask], h)) return true;
        }
        assert(check_len <= t.hash_queue_cap);
        return false;
    }

    fn fill_window(self: *Engine) void {
        const limit = @min(self.discovered_height, self.committed_height +| t.window_size);
        assert(limit >= self.window_filled_height);
        while (self.window_filled_height < limit) {
            const h = self.window_filled_height + 1;
            const ws = &self.window[h & t.window_mask];
            assert(ws.state == .empty);
            ws.* = .{
                .state = .pending,
                .height = h,
                .hash = self.hashes[h & t.hash_queue_mask],
            };
            self.window_filled_height = h;
        }
        assert(self.window_filled_height <= self.discovered_height);
    }

    fn on_block(
        self: *Engine,
        slot: u8,
        payload: []const u8,
        now_ms: u64,
        arena: *t.Arena,
    ) bool {
        assert(slot < t.max_peers);
        if (payload.len > c.max_block) return false;
        var r = c.Reader.init(payload) catch return false;
        const hdr = block.Header.read(&r, self.network) catch return false;
        const p = &self.peers[slot];
        const idx = p.find_in_flight(&hdr.hash) orelse return true; // Ignore unsolicited / late.
        const item = p.remove_in_flight_at(idx);
        p.last_progress_ms = now_ms;
        p.blocks_delivered +|= 1;
        p.batch_delivered +|= 1;
        p.bytes_delivered +|= payload.len;
        const clamped_len: u32 = @intCast(@min(payload.len, c.max_block));
        self.avg_block_bytes = (self.avg_block_bytes * 7 + clamped_len) / 8;
        // Measure first-block RTT or amortized per-block stream latency (never blame block #64
        // for total batch duration!).
        const elapsed = now_ms -| item.sent_ms;
        const sample = if (p.batch_delivered <= 1) elapsed else elapsed / p.batch_delivered;
        p.update_rtt(sample, self.byte_cap_batch());
        if (item.height <= self.committed_height or
            item.height > self.committed_height + t.window_size)
        {
            return true;
        }
        // Verify cryptographic parent linkage against the discovered hash chain!
        const expected_parent = self.hash_at(item.height - 1);
        if (!std.mem.eql(u8, &hdr.parent, &expected_parent)) {
            self.rollback_discovered(item.height - 1);
            return false;
        }
        const ws = &self.window[item.height & t.window_mask];
        if (ws.height == item.height and ws.state != .ready) {
            const is_head = (item.height == self.committed_height + 1);
            if (!is_head and self.buffered_bytes + payload.len > t.max_buffered_bytes) {
                self.return_slot_from_peer(item.height, slot);
                return true;
            }
            const dst = arena.slice_mut(item.height);
            @memcpy(dst[0..payload.len], payload);
            ws.body_len = @intCast(payload.len);
            ws.supplier_peer = slot;
            ws.supplier_gen = p.gen;
            ws.primary_peer = t.no_peer;
            ws.hedge_peer = t.no_peer;
            ws.state = .ready;
            self.buffered_bytes += payload.len;
            self.stats.downloaded_blocks +|= 1;
            self.stats.downloaded_bytes +|= payload.len;
        }
        assert(p.in_flight_len <= t.max_in_flight_per_peer);
        return true;
    }

    fn rollback_discovered(self: *Engine, keep_height: u32) void {
        assert(keep_height >= self.committed_height);
        assert(keep_height <= self.discovered_height);
        var h = keep_height + 1;
        while (h <= self.window_filled_height) : (h += 1) {
            const ws = &self.window[h & t.window_mask];
            if (ws.state == .ready) self.buffered_bytes -|= ws.body_len;
            ws.reset();
        }
        self.window_filled_height = @min(self.window_filled_height, keep_height);
        self.discovered_height = keep_height;
        self.locator_peer = t.no_peer;
        for (&self.peers) |*p| {
            if (!p.active) continue;
            p.locator_pending = false;
            var i: u8 = 0;
            while (i < p.in_flight_len) {
                if (p.in_flight[i].height > keep_height) {
                    _ = p.remove_in_flight_at(i);
                } else {
                    i += 1;
                }
            }
        }
    }

    fn on_notfound(self: *Engine, slot: u8, payload: []const u8, now_ms: u64) bool {
        const p = &self.peers[slot];
        var items_buf: [256]wire.InventoryItem = undefined;
        const count = wire.validate_inventory(payload, p.session.limits) catch return false;
        if (count > items_buf.len) return false;
        const items = wire.read_inventory(payload, items_buf[0..count], p.session.limits) catch
            return false;
        var matched = false;
        var rollback_to: ?u32 = null;
        for (items) |item| {
            const hash = switch (item) {
                .block => |h| h,
                else => continue,
            };
            const idx = p.find_in_flight(&hash) orelse continue;
            matched = true;
            const removed = p.remove_in_flight_at(idx);
            self.return_slot_from_peer(removed.height, slot);
            if (removed.height > self.committed_height and
                removed.height <= self.window_filled_height)
            {
                const ws = &self.window[removed.height & t.window_mask];
                if (ws.height == removed.height) {
                    ws.notfound_count +|= 1;
                    if (ws.notfound_count >= t.max_notfound_rollbacks) {
                        const keep = removed.height - 1;
                        rollback_to = if (rollback_to) |prev| @min(prev, keep) else keep;
                    }
                }
            }
            if (removed.height +| 5_000 < p.remote_height) p.strikes +|= 1;
        }
        if (matched) p.last_progress_ms = now_ms;
        if (rollback_to) |keep| self.rollback_discovered(keep);
        assert(p.in_flight_len <= t.max_in_flight_per_peer);
        return p.strikes < t.max_strikes;
    }

    fn return_slot_from_peer(self: *Engine, height: u32, slot: u8) void {
        assert(slot < t.max_peers);
        if (height <= self.committed_height or height > self.committed_height + t.window_size) {
            return;
        }
        const ws = &self.window[height & t.window_mask];
        if (ws.height != height or ws.state != .assigned) return;
        if (ws.primary_peer == slot) ws.primary_peer = t.no_peer;
        if (ws.hedge_peer == slot) ws.hedge_peer = t.no_peer;
        if (ws.primary_peer == t.no_peer and ws.hedge_peer == t.no_peer) {
            ws.state = .pending;
            ws.retries +|= 1;
        } else if (ws.primary_peer == t.no_peer) {
            ws.primary_peer = ws.hedge_peer;
            ws.hedge_peer = t.no_peer;
        }
        assert(ws.state == .pending or ws.primary_peer != t.no_peer);
    }

    pub fn next_outbound(
        self: *Engine,
        slot: u8,
        now_ms: u64,
        out: []u8,
    ) Error!?peer.Message {
        assert(slot < t.max_peers);
        const p = &self.peers[slot];
        if (!p.is_ready()) return null;
        if (self.crawl_peers and !p.getaddr_sent) {
            p.getaddr_sent = true;
            return .{ .command = "getaddr", .payload = "" };
        }
        if (self.should_send_locator(slot)) {
            return try self.build_locator_request(slot, now_ms, out);
        }
        if (self.can_dispatch_blocks(slot)) {
            return try self.build_getdata_batch(slot, now_ms, out);
        }
        return null;
    }

    fn should_send_locator(self: *const Engine, slot: u8) bool {
        if (self.locator_peer != t.no_peer) return false;
        if (self.discovered_height >= self.target_height) return false;
        if (self.discovered_height - self.committed_height >= t.locator_refill_threshold) {
            return false;
        }
        const best = self.best_locator_peer();
        assert(best == t.no_peer or best < t.max_peers);
        return best == slot;
    }

    fn best_locator_peer(self: *const Engine) u8 {
        var best_blocks: u8 = t.no_peer;
        var best_blocks_rtt: u32 = std.math.maxInt(u32);
        var best_headers: u8 = t.no_peer;
        var best_headers_rtt: u32 = std.math.maxInt(u32);
        for (&self.peers, 0..) |*p, i| {
            if (!p.is_ready() or p.caught_up or p.locator_pending) continue;
            if (p.locator_mode == .blocks) {
                if (p.ewma_ms < best_blocks_rtt) {
                    best_blocks_rtt = p.ewma_ms;
                    best_blocks = @intCast(i);
                }
            } else if (p.ewma_ms < best_headers_rtt) {
                best_headers_rtt = p.ewma_ms;
                best_headers = @intCast(i);
            }
        }
        assert(self.ready_peer_count <= t.max_peers);
        return if (best_blocks != t.no_peer) best_blocks else best_headers;
    }

    fn build_locator_request(
        self: *Engine,
        slot: u8,
        now_ms: u64,
        out: []u8,
    ) Error!peer.Message {
        const p = &self.peers[slot];
        var locs: [t.max_locator_hashes]c.Hash = undefined;
        const n = self.fill_locator(&locs);
        const locator = wire.BlockLocator{
            .version = p.session.limits.protocol_version,
            .hashes = locs[0..n],
            .stop_hash = c.zero,
        };
        const payload = try wire.write_locator(out, &locator, p.session.limits);
        self.locator_peer = slot;
        p.locator_pending = true;
        p.locator_sent_ms = now_ms;
        p.locator_base_height = self.discovered_height;
        self.stats.locators_sent +|= 1;
        const cmd: []const u8 = if (p.locator_mode == .blocks) "getblocks" else "getheaders";
        assert(n >= 1);
        assert(payload.len > 0);
        return .{ .command = cmd, .payload = payload };
    }

    fn fill_locator(self: *const Engine, dst: *[t.max_locator_hashes]c.Hash) usize {
        var n: usize = 0;
        var h = self.discovered_height;
        var step: u32 = 1;
        for (0..t.max_locator_hashes - 1) |_| {
            if (h < self.committed_height) break;
            dst[n] = self.hash_at(h);
            n += 1;
            if (h == self.committed_height) break;
            if (n >= 10) step *|= 2;
            h = if (h > self.committed_height + step) h - step else self.committed_height;
        }
        if (n == 0 or !std.mem.eql(u8, &dst[n - 1], &self.genesis_hash)) {
            dst[n] = self.genesis_hash;
            n += 1;
        }
        assert(n >= 1 and n <= t.max_locator_hashes);
        return n;
    }

    fn byte_cap_batch(self: *const Engine) u8 {
        const avg = @max(self.avg_block_bytes, 1_500);
        const cap = @max(@as(u32, t.min_batch_size), t.target_batch_bytes / avg);
        const res: u8 = @intCast(@min(cap, t.max_batch_size));
        assert(res >= t.min_batch_size and res <= t.max_batch_size);
        return res;
    }

    fn can_dispatch_blocks(self: *const Engine, slot: u8) bool {
        const p = &self.peers[slot];
        // Strict half-duplex per peer: Zebra/Zakura serves one getdata at a time.
        assert(p.in_flight_len <= t.max_in_flight_per_peer);
        return p.in_flight_len == 0 and self.window_filled_height > self.committed_height;
    }

    fn fast_peer_cutoff(self: *const Engine) u32 {
        var best: u32 = std.math.maxInt(u32);
        var proven_count: u8 = 0;
        for (&self.peers) |*p| {
            if (!p.is_ready() or p.blocks_delivered < t.probe_batch_size) continue;
            proven_count += 1;
            if (p.ewma_ms < best) best = p.ewma_ms;
        }
        assert(proven_count <= t.max_peers);
        if (proven_count < 4) return std.math.maxInt(u32);
        return @min(best *| 2 +| 150, 700);
    }

    fn should_hedge(self: *const Engine, ws: *const t.WindowSlot, slot: u8, now_ms: u64) bool {
        if (ws.state != .assigned or ws.primary_peer == slot or ws.hedge_peer == slot) return false;
        if (ws.hedge_peer != t.no_peer and now_ms < ws.hedge_ms + t.hedge_quiet_ms) return false;
        assert(ws.primary_peer < t.max_peers);
        const owner = &self.peers[ws.primary_peer];
        const quiet = !owner.active or now_ms >= owner.last_progress_ms + t.hedge_quiet_ms;
        const overdue = now_ms >= ws.assigned_ms + t.hedge_stall_ms;
        return quiet or overdue;
    }

    fn build_getdata_batch(
        self: *Engine,
        slot: u8,
        now_ms: u64,
        out: []u8,
    ) Error!?peer.Message {
        const p = &self.peers[slot];
        assert(p.in_flight_len == 0);
        p.batch_delivered = 0;
        const want: u8 = @min(p.batch_size, self.byte_cap_batch());
        var items: [t.max_batch_size]wire.InventoryItem = undefined;
        var n: u8 = 0;
        const proven = p.blocks_delivered >= t.probe_batch_size;
        const cutoff = self.fast_peer_cutoff();
        const is_fast = proven and p.ewma_ms <= cutoff;
        const tail_start = self.committed_height +| t.head_zone;
        var h: u32 = if (!is_fast and cutoff < std.math.maxInt(u32) and
            self.window_filled_height > tail_start)
            tail_start
        else
            self.committed_height + 1;
        while (h <= self.window_filled_height and n < want) : (h += 1) {
            const ws = &self.window[h & t.window_mask];
            assert(ws.height == h);
            if (ws.state == .pending) {
                ws.state = .assigned;
                ws.primary_peer = slot;
                ws.assigned_ms = now_ms;
                p.push_in_flight(h, ws.hash, now_ms);
                items[n] = .{ .block = ws.hash };
                n += 1;
            } else if (is_fast and
                h <= self.committed_height + t.head_zone and
                self.should_hedge(ws, slot, now_ms))
            {
                ws.hedge_peer = slot;
                ws.hedge_ms = now_ms;
                p.push_in_flight(h, ws.hash, now_ms);
                items[n] = .{ .block = ws.hash };
                n += 1;
                self.stats.hedges_issued +|= 1;
            }
        }
        if (n == 0) return null;
        const payload = try wire.write_inventory(out, items[0..n], p.session.limits);
        self.stats.batches_sent +|= 1;
        assert(payload.len > 0);
        return .{ .command = "getdata", .payload = payload };
    }

    /// Returns ready peer slots sorted fastest-proven-first for head-of-line priority dispatch.
    pub fn ordered_ready_peers(self: *const Engine, out: *[t.max_peers]u8) u8 {
        var n: u8 = 0;
        for (&self.peers, 0..) |*p, i| {
            if (!p.is_ready()) continue;
            out[n] = @intCast(i);
            n += 1;
        }
        // Small insertion sort (n <= 32): proven peers first, then ascending ewma_ms.
        if (n > 1) {
            for (1..n) |i| {
                const key = out[i];
                var j = i;
                while (j > 0 and self.peer_beats(key, out[j - 1])) : (j -= 1) {
                    out[j] = out[j - 1];
                }
                out[j] = key;
            }
        }
        assert(n <= t.max_peers);
        return n;
    }

    fn peer_beats(self: *const Engine, a: u8, b: u8) bool {
        const pa = &self.peers[a];
        const pb = &self.peers[b];
        const a_proven = pa.blocks_delivered >= t.probe_batch_size;
        const b_proven = pb.blocks_delivered >= t.probe_batch_size;
        if (a_proven != b_proven) return a_proven;
        assert(a < t.max_peers and b < t.max_peers);
        return pa.ewma_ms < pb.ewma_ms;
    }

    /// Checks timeouts, releases truncated Zebra/Zakura 1 MB batch tails, and returns
    /// bitmask of peer slots that should be disconnected for stalling.
    pub fn tick(self: *Engine, now_ms: u64) u64 {
        var disconnect_mask: u64 = 0;
        if (self.locator_peer != t.no_peer) {
            const lp = &self.peers[self.locator_peer];
            if (!lp.active or now_ms >= lp.locator_sent_ms + t.locator_timeout_ms) {
                if (lp.active) {
                    lp.locator_pending = false;
                    lp.strikes +|= 1;
                    if (lp.locator_mode == .blocks) lp.locator_mode = .headers;
                }
                self.locator_peer = t.no_peer;
            }
        }
        for (&self.peers, 0..) |*p, i| {
            if (!p.active) continue;
            // If peer delivered part of its batch then went quiet, it hit Zebra/Zakura's
            // 1 MB GETDATA_SENT_BYTES_LIMIT: release the tail and shrink batch_size cleanly!
            if (p.in_flight_len > 0 and p.batch_delivered > 0 and
                now_ms >= p.last_progress_ms + t.batch_tail_ms)
            {
                const cap = @max(t.min_batch_size, p.batch_delivered);
                if (p.batch_size > cap) p.batch_size = cap;
                self.release_peer_slots(@intCast(i), now_ms);
                p.batch_delivered = 0;
                continue;
            }
            const stall_limit = if (p.blocks_delivered == 0)
                t.unproven_stall_ms
            else
                t.peer_stall_ms;
            const stalled_work = p.in_flight_len > 0 and
                now_ms >= p.last_progress_ms + stall_limit;
            const handshake_timeout = p.session.phase != .ready and
                now_ms >= p.last_progress_ms + peer.handshake_ms;
            const chronic_slow = self.ready_peer_count >= 16 and
                p.blocks_delivered >= t.probe_batch_size and
                p.ewma_ms > t.slow_peer_ewma_ms;
            if (stalled_work or handshake_timeout or chronic_slow or p.strikes >= t.max_strikes) {
                disconnect_mask |= (@as(u64, 1) << @intCast(i));
            }
        }
        assert(self.discovered_height >= self.committed_height);
        return disconnect_mask;
    }

    pub fn ready_group_len(self: *const Engine, now_ms: u64) u32 {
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

    pub fn group_source(self: *const Engine, arena: *const t.Arena, count: u32) t.GroupSource {
        assert(count > 0 and count <= t.group_max);
        assert(self.committed_height + count <= self.window_filled_height);
        return .{
            .arena = arena,
            .slots = &self.window,
            .next_height = self.committed_height + 1,
            .end_height = self.committed_height + 1 + count,
        };
    }

    pub fn mark_committed(self: *Engine, count: u32, new_tip: c.Hash, now_ms: u64) void {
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

    /// Pre-parses the next `count` ready block bodies and returns the first malformed height,
    /// catching corrupted payloads before `host.append_offline` can trigger a journal replay.
    pub fn first_malformed_in_group(
        self: *const Engine,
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

    /// Quarantines invalid block `bad_height`, rolls back the discovered chain to `bad_height - 1`,
    /// clears uncommitted blocks from the supplier (matched by generation), and returns the slot to
    /// ban only if the original supplier still occupies it.
    pub fn quarantine_bad_block(self: *Engine, bad_height: u32, now_ms: u64) ?u8 {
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
        const peers: []const t.PeerSlot = &self.peers;
        if (culprit != t.no_peer and culprit < t.max_peers and
            peers[culprit].active and peers[culprit].gen == culprit_gen)
        {
            self.on_disconnect(culprit, now_ms);
            self.stats.bans +|= 1;
            return culprit;
        }
        return null;
    }

    pub fn is_complete(self: *const Engine) bool {
        if (self.committed_height >= self.target_height) return true;
        if (self.target_height != std.math.maxInt(u32)) return false;
        if (self.ready_peer_count == 0) return false;
        if (self.discovered_height > self.committed_height) return false;
        if (self.locator_peer != t.no_peer) return false;
        if (self.committed_height +| 10 < self.best_remote_height) return false;
        for (&self.peers) |*p| {
            if (p.is_ready() and !p.caught_up) return false;
        }
        assert(self.window_filled_height == self.committed_height);
        return true;
    }

    pub fn in_flight_total(self: *const Engine) u32 {
        var total: u32 = 0;
        for (&self.peers) |*p| {
            if (p.active) total += p.in_flight_len;
        }
        assert(total <= @as(u32, t.max_peers) * t.max_in_flight_per_peer);
        return total;
    }

    pub fn hash_at(self: *const Engine, height: u32) c.Hash {
        assert(height >= self.committed_height);
        assert(height <= self.discovered_height);
        if (height == self.committed_height) return self.committed_tip;
        return self.hashes[height & t.hash_queue_mask];
    }
};
