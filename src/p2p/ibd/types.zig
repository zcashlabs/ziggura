//! Fixed-capacity data structures for the TigerStyle pipelined multi-peer IBD engine.
//!
//! All storage is statically sized and caller-owned. `Arena` should be backed by a single
//! `MAP_NORESERVE` anonymous mapping so typical 5-30 KiB Testnet blocks consume only a few
//! megabytes of physical RAM while still supporting worst-case 2 MiB blocks with O(1) indexing.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const wire = @import("../../wire/root.zig").legacy;
const peer = @import("../legacy/peer.zig");

pub const max_peers: u8 = 64;
pub const window_size: u32 = 4096;
pub const window_mask: u32 = window_size - 1;
pub const hash_queue_cap: u32 = 32_768;
pub const hash_queue_mask: u32 = hash_queue_cap - 1;
pub const group_max: u32 = 160;
pub const head_zone: u32 = 480;
pub const min_batch_size: u8 = 1;
pub const probe_batch_size: u8 = 16;
pub const default_batch_size: u8 = 48;
pub const max_batch_size: u8 = 64;
pub const max_in_flight_per_peer: u8 = 64;
pub const target_batch_bytes: u32 = 850_000;
pub const service_pruned: u64 = 1 << 25;
pub const no_peer: u8 = 0xff;

pub const hedge_quiet_ms: u64 = 500;
pub const hedge_stall_ms: u64 = 1_500;
pub const batch_tail_ms: u64 = 1_000;
pub const unproven_stall_ms: u64 = 5_000;
pub const peer_stall_ms: u64 = 8_000;
pub const slow_peer_ewma_ms: u32 = 1_500;
pub const locator_timeout_ms: u64 = 3_000;
pub const partial_drain_ms: u64 = 250;
pub const locator_refill_threshold: u32 = 16_384;
pub const max_locator_hashes: u32 = 32;
pub const max_strikes: u8 = 3;
pub const max_notfound_rollbacks: u8 = 3;
pub const max_buffered_bytes: u64 = 256 * 1024 * 1024;

comptime {
    assert(std.math.isPowerOfTwo(window_size));
    assert(std.math.isPowerOfTwo(hash_queue_cap));
    assert(hash_queue_cap >= window_size * 4);
    assert(group_max <= window_size);
    assert(max_batch_size <= max_in_flight_per_peer);
    assert(max_peers < no_peer);
}

/// Caller-owned MAP_NORESERVE block body & hash ring indexed O(1) by `height & mask`.
pub const Arena = struct {
    mapping: []align(std.heap.page_size_min) u8,
    slots: [*][c.max_block]u8,
    hashes: *[hash_queue_cap]c.Hash,

    const slots_bytes: usize = @as(usize, window_size) * c.max_block;
    const hashes_bytes: usize = @as(usize, hash_queue_cap) * @sizeOf(c.Hash);
    const total_bytes: usize = std.mem.alignForward(
        usize,
        slots_bytes + hashes_bytes,
        std.heap.page_size_min,
    );

    const reserve_flags: std.posix.MAP = blk: {
        var flags: std.posix.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true };
        if (@hasField(std.posix.MAP, "NORESERVE")) flags.NORESERVE = true;
        break :blk flags;
    };

    pub fn map() !Arena {
        comptime assert(total_bytes >= slots_bytes + hashes_bytes);
        const raw = try std.posix.mmap(
            null,
            total_bytes,
            std.posix.PROT.READ | std.posix.PROT.WRITE,
            reserve_flags,
            -1,
            0,
        );
        assert(raw.len == total_bytes);
        return .{
            .mapping = raw,
            .slots = @ptrCast(@alignCast(raw.ptr)),
            .hashes = @ptrCast(@alignCast(raw.ptr + slots_bytes)),
        };
    }

    pub fn unmap(self: *Arena) void {
        assert(self.mapping.len == total_bytes);
        std.posix.munmap(self.mapping);
        self.mapping = &.{};
    }

    pub fn slice_mut(self: *Arena, height: u32) *[c.max_block]u8 {
        const idx = height & window_mask;
        assert(idx < window_size);
        assert(self.mapping.len == total_bytes);
        return &self.slots[idx];
    }

    pub fn slice_const(self: *const Arena, height: u32, len: u32) []const u8 {
        const idx = height & window_mask;
        assert(idx < window_size);
        assert(len <= c.max_block);
        return self.slots[idx][0..len];
    }
};

pub const SlotState = enum(u8) {
    empty,
    pending,
    assigned,
    ready,
};

pub const WindowSlot = struct {
    state: SlotState = .empty,
    height: u32 = 0,
    hash: c.Hash = c.zero,
    body_len: u32 = 0,
    primary_peer: u8 = no_peer,
    hedge_peer: u8 = no_peer,
    supplier_peer: u8 = no_peer,
    supplier_gen: u32 = 0,
    assigned_ms: u64 = 0,
    hedge_ms: u64 = 0,
    retries: u8 = 0,
    notfound_count: u8 = 0,

    pub fn reset(self: *WindowSlot) void {
        self.* = .{};
        assert(self.state == .empty);
        assert(self.primary_peer == no_peer);
    }
};

pub const LocatorMode = enum(u8) {
    blocks,
    headers,
};

pub const InFlightItem = struct {
    height: u32 = 0,
    hash: c.Hash = c.zero,
    sent_ms: u64 = 0,
};

pub const PeerSlot = struct {
    active: bool = false,
    counted_ready: bool = false,
    gen: u32 = 0,
    session: peer.Session = undefined,
    remote_height: u32 = 0,
    locator_mode: LocatorMode = .blocks,
    locator_pending: bool = false,
    locator_sent_ms: u64 = 0,
    locator_base_height: u32 = 0,
    getaddr_sent: bool = false,
    caught_up: bool = false,
    batch_delivered: u8 = 0,
    batch_size: u8 = probe_batch_size,
    ewma_ms: u32 = 250,
    blocks_delivered: u64 = 0,
    bytes_delivered: u64 = 0,
    last_progress_ms: u64 = 0,
    strikes: u8 = 0,
    in_flight: [max_in_flight_per_peer]InFlightItem = undefined,
    in_flight_len: u8 = 0,

    pub fn reset(self: *PeerSlot) void {
        self.active = false;
        self.counted_ready = false;
        self.gen = 0;
        self.remote_height = 0;
        self.locator_mode = .blocks;
        self.locator_pending = false;
        self.locator_sent_ms = 0;
        self.locator_base_height = 0;
        self.getaddr_sent = false;
        self.caught_up = false;
        self.batch_delivered = 0;
        self.batch_size = probe_batch_size;
        self.ewma_ms = 250;
        self.blocks_delivered = 0;
        self.bytes_delivered = 0;
        self.last_progress_ms = 0;
        self.strikes = 0;
        self.in_flight_len = 0;
        assert(!self.active);
        assert(self.in_flight_len == 0);
    }

    pub fn is_ready(self: *const PeerSlot) bool {
        assert(self.in_flight_len <= max_in_flight_per_peer);
        return self.active and self.counted_ready and self.session.phase == .ready;
    }

    pub fn find_in_flight(self: *const PeerSlot, hash: *const c.Hash) ?u8 {
        assert(self.in_flight_len <= max_in_flight_per_peer);
        const items = self.in_flight[0..self.in_flight_len];
        for (items, 0..) |item, i| {
            if (std.mem.eql(u8, &item.hash, hash)) return @intCast(i);
        }
        return null;
    }

    pub fn push_in_flight(self: *PeerSlot, height: u32, hash: c.Hash, now_ms: u64) void {
        assert(self.in_flight_len < max_in_flight_per_peer);
        assert(height > 0);
        self.in_flight[self.in_flight_len] = .{
            .height = height,
            .hash = hash,
            .sent_ms = now_ms,
        };
        self.in_flight_len += 1;
        assert(self.in_flight_len <= max_in_flight_per_peer);
    }

    pub fn remove_in_flight_at(self: *PeerSlot, idx: u8) InFlightItem {
        assert(idx < self.in_flight_len);
        assert(self.in_flight_len <= max_in_flight_per_peer);
        const removed = self.in_flight[idx];
        const last = self.in_flight_len - 1;
        if (idx != last) self.in_flight[idx] = self.in_flight[last];
        self.in_flight_len = last;
        return removed;
    }

    pub fn update_rtt(self: *PeerSlot, sample_ms: u64, byte_cap_batch: u8) void {
        const clamped: u32 = @intCast(@min(sample_ms, 30_000));
        // EWMA with alpha = 1/4: ewma = (3 * ewma + sample) / 4.
        self.ewma_ms = (self.ewma_ms * 3 + clamped) / 4;
        if (self.blocks_delivered >= probe_batch_size and
            self.ewma_ms < 1_000 and self.batch_size < byte_cap_batch)
        {
            const step: u8 = @max(8, self.batch_size / 2);
            self.batch_size = @min(byte_cap_batch, self.batch_size +| step);
        } else if (self.ewma_ms > 2_500 and self.batch_size > min_batch_size) {
            self.batch_size = @max(min_batch_size, self.batch_size / 2);
        }
        if (self.batch_size > byte_cap_batch) self.batch_size = byte_cap_batch;
        assert(self.batch_size >= min_batch_size and self.batch_size <= max_batch_size);
        assert(self.ewma_ms <= 30_000);
    }
};

pub const FrameEffect = union(enum) {
    none,
    send: peer.Message,
    addr_payload: []const u8,
    disconnect,
};

pub const Stats = struct {
    committed_blocks: u64 = 0,
    downloaded_blocks: u64 = 0,
    downloaded_bytes: u64 = 0,
    hedges_issued: u64 = 0,
    disconnects: u64 = 0,
    bans: u64 = 0,
    locators_sent: u64 = 0,
    batches_sent: u64 = 0,
};

/// Adapter exposing a contiguous ready prefix in `Arena` to `host.append_offline`.
pub const GroupSource = struct {
    arena: *const Arena,
    slots: *const [window_size]WindowSlot,
    next_height: u32,
    end_height: u32,

    pub fn next(self: *GroupSource, head: anytype, scratch: *[c.max_block]u8) !?[]const u8 {
        _ = head;
        _ = scratch;
        assert(self.next_height <= self.end_height);
        if (self.next_height == self.end_height) return null;
        const idx = self.next_height & window_mask;
        const slot = &self.slots[idx];
        assert(slot.state == .ready);
        assert(slot.height == self.next_height);
        assert(slot.body_len >= 177 and slot.body_len <= c.max_block);
        const bytes = self.arena.slice_const(self.next_height, slot.body_len);
        self.next_height += 1;
        return bytes;
    }
};
