//! Per-block delivery reservations for the bounded single-stripe profile.
//! BPv1 sections 3, 6 and 7 (Zakura, MIT OR Apache-2.0) count the union of
//! held and pending indices. Request authorization belongs to bp_wants and
//! outlives a routing timeout, so a valid late reply can still complete the body.
const std = @import("std");
const assert = std.debug.assert;
const seeds = @import("bp_seeds.zig");

pub const max_peers = 5;
pub const max_parts = seeds.max_parts;
pub const Mask = u128;
const pull_timeout_ms = 500;
const pull_window = 2;

pub fn mask(index: u32) Mask {
    assert(index < max_parts);
    const result = @as(Mask, 1) << @intCast(index);
    assert(@popCount(result) == 1);
    return result;
}

pub fn all(n: u32) Mask {
    assert(n <= max_parts);
    const result = (@as(Mask, 1) << @intCast(n)) - 1;
    assert(@popCount(result) == n);
    return result;
}

const Peer = struct {
    pushes: Mask = 0,
    pulls: Mask = 0,
    push_end_ms: u64 = 0,
    push_deadline: [max_parts]u64 = undefined,
    pull_deadline: [max_parts]u64 = undefined,
    pull_id: [max_parts]u32 = undefined,

    fn advance(self: *Peer, now: u64) u64 {
        var next: u64 = std.math.maxInt(u64);
        inline for (.{ "pushes", "pulls" }, .{ "push_deadline", "pull_deadline" }) |bits, ends| {
            const active = &@field(self, bits);
            const deadlines = &@field(self, ends);
            var rest = active.*;
            while (rest != 0) : (rest &= rest - 1) {
                const index = @ctz(rest);
                assert(index < max_parts);
                if (deadlines[index] <= now) {
                    active.* &= ~mask(index);
                } else {
                    next = @min(next, deadlines[index]);
                }
            }
        }
        assert(next >= now);
        return next;
    }
};

pub const Route = struct {
    peers: [max_peers]Peer,
    next_ms: u64,
    stall_ms: u64,
    interval_ms: u64,
    round: u8,
    service_ms: u64,

    pub fn init(self: *Route, part_bytes: u32, now: u64) void {
        // Use the unmeasured connection rate. No wall clock or OS bandwidth estimate.
        const bytes_per_ms = seeds.default_unmeasured_rate_bps / 1000;
        self.service_ms = @max(1, (@as(u64, part_bytes) + bytes_per_ms - 1) / bytes_per_ms);
        self.interval_ms = @max(100, 2 * self.service_ms);
        self.stall_ms = now +| self.interval_ms;
        self.next_ms = std.math.maxInt(u64);
        self.round = 0;
        for (&self.peers) |*p| p.* = .{};
        assert(self.service_ms > 0);
        assert(self.stall_ms >= now);
    }

    pub fn release(self: *Route, slot: u32) void {
        assert(slot < max_peers);
        self.peers[slot] = .{};
        const peer = &self.peers[slot];
        assert(peer.pushes == 0 and peer.pulls == 0);
    }

    pub fn next_wake(self: *const Route) u64 {
        assert(self.interval_ms >= 100);
        assert(self.service_ms != 0);
        return @min(self.next_ms, self.stall_ms);
    }

    pub fn advance(self: *Route, now: u64) void {
        if (self.next_ms <= now) {
            self.next_ms = std.math.maxInt(u64);
            for (&self.peers) |*p| self.next_ms = @min(self.next_ms, p.advance(now));
        }
        if (self.stall_ms <= now) {
            self.round +|= 1;
            self.interval_ms *|= 2;
            self.stall_ms = now +| self.interval_ms;
        }
        assert(self.next_ms >= now);
        assert(self.stall_ms >= now);
    }

    pub fn received(self: *Route, index: u32, now: u64) void {
        assert(index < max_parts);
        const clear = ~mask(index);
        for (&self.peers) |*p| {
            p.pulls &= clear;
            p.pushes &= clear;
        }
        self.stall_ms = now +| self.interval_ms;
        assert(self.stall_ms >= now);
    }

    pub fn expect_push(self: *Route, slot: u32, indices: Mask, now: u64) void {
        assert(slot < max_peers);
        assert(indices & ~all(max_parts) == 0);
        const p = &self.peers[slot];
        var rest = indices & ~p.pushes;
        while (rest != 0) : (rest &= rest - 1) {
            const i = @ctz(rest);
            p.push_end_ms = @max(now, p.push_end_ms) +| self.service_ms;
            p.push_deadline[i] = p.push_end_ms +| self.interval_ms;
            self.next_ms = @min(self.next_ms, p.push_deadline[i]);
        }
        p.pushes |= indices;
    }

    pub fn reserve(self: *Route, slot: u32, want: u32, indices: Mask, now: u64) void {
        const p = &self.peers[slot];
        assert(want != 0 and indices != 0);
        assert(indices & ~all(max_parts) == 0 and indices & p.pulls == 0);
        var rest = indices;
        const expiry = now +| pull_timeout_ms;
        while (rest != 0) : (rest &= rest - 1) {
            const i = @ctz(rest);
            p.pull_id[i] = want;
            p.pull_deadline[i] = expiry;
        }
        p.pulls |= indices;
        self.next_ms = @min(self.next_ms, expiry);
        assert(@popCount(p.pulls) <= pull_window);
    }

    pub fn finish(self: *Route, slot: u32, want: u32) void {
        assert(slot < max_peers);
        assert(want != 0);
        const p = &self.peers[slot];
        var rest = p.pulls;
        while (rest != 0) : (rest &= rest - 1) {
            const i = @ctz(rest);
            if (p.pull_id[i] == want) p.pulls &= ~mask(i);
        }
    }

    /// The caller reserves this result in the same single-owner turn, after
    /// checking that the stream has room. No speculative state change on failure.
    pub fn select(self: *const Route, slot: u32, k: u32, held: Mask, offered: Mask) Mask {
        assert(slot < max_peers and k > 0 and k <= max_parts);
        assert(@popCount(held) < k);
        var committed = held;
        for (&self.peers) |*p| committed |= p.pulls | p.pushes;
        if (@popCount(committed) >= k) return 0;
        const p = &self.peers[slot];
        const used = @popCount((p.pulls | p.pushes) & ~held);
        if (used >= pull_window) return 0;
        const count = @min(k - @popCount(committed), pull_window - used);
        var rest = offered & ~committed;
        var chosen: Mask = 0;
        while (rest != 0 and @popCount(chosen) < count) : (rest &= rest - 1) {
            chosen |= mask(@ctz(rest));
        }
        assert(chosen & committed == 0);
        assert(@popCount(chosen | committed) <= k);
        return chosen;
    }
};

comptime {
    assert(max_peers <= seeds.max_peers);
    assert(max_parts < @bitSizeOf(Mask));
    assert(@sizeOf(Route) < 10 * 1024);
}

const testing = std.testing;

test "BPv1 one missing source warrants a single pull across all sessions" {
    var r: Route = undefined;
    r.init(4096, 8);
    const first = r.select(0, 1, 0, all(2));
    try testing.expectEqual(mask(0), first);
    r.reserve(0, 1, first, 9);
    for (0..max_peers) |i| try testing.expectEqual(0, r.select(@intCast(i), 1, 0, all(2)));
    r.advance(508);
    try testing.expectEqual(0, r.select(1, 1, 0, mask(1)));
    r.advance(509);
    try testing.expectEqual(mask(1), r.select(1, 1, 0, mask(1)));
    r.reserve(1, 1, mask(1), 509);
    r.finish(0, 1);
    try testing.expectEqual(0, r.select(0, 1, 0, all(2)));
    r.release(1);
    try testing.expectEqual(mask(0), r.select(0, 1, 0, all(2)));
}

test "BPv1 pending pushes share credit until arrival, expiry or disconnect" {
    var r: Route = undefined;
    r.init(4096, 0);
    r.expect_push(0, mask(1), 0);
    r.expect_push(0, mask(2), 1);
    r.expect_push(1, mask(1), 1);
    try testing.expectEqual(mask(0), r.select(2, 3, 0, all(4)));
    try testing.expectEqual(0, r.select(0, 3, 0, all(4)));
    try testing.expectEqual(100, r.next_wake());
    r.advance(100);
    try testing.expectEqual(1, r.round);
    try testing.expectEqual(141, r.next_wake());
    r.advance(141);
    try testing.expectEqual(mask(0), r.select(2, 3, 0, all(4)));
    r.release(1);
    try testing.expectEqual(mask(0) | mask(1), r.select(2, 3, 0, all(4)));
    r.received(2, 155);
    try testing.expectEqual(mask(1) | mask(3), r.select(0, 3, mask(2), all(4) & ~mask(0)));
    r.advance(354);
    try testing.expectEqual(1, r.round);
    r.advance(355);
    try testing.expectEqual(2, r.round);
}

test "BPv1 disjoint reservations, response IDs and a fresh block at clock saturation" {
    var r: Route = undefined;
    r.init(31296, 7);
    var taken: Mask = 0;
    for (0..max_peers) |s| {
        const slot: u32 = @intCast(s);
        const got = r.select(slot, 64, 0, all(86));
        try testing.expectEqual(2, @popCount(got));
        try testing.expect(taken & got == 0);
        r.reserve(slot, 4, got, 7);
        try testing.expectEqual(0, r.select(slot, 64, 0, all(86)));
        taken |= got;
    }
    r.finish(3, 5);
    try testing.expectEqual(0, r.select(3, 64, 0, all(86)));
    r.finish(3, 4);
    try testing.expectEqual(mask(6) | mask(7), r.select(3, 64, 0, all(86)));
    r.init(4096, std.math.maxInt(u64) - 5);
    try testing.expectEqual(mask(84) | mask(85), r.select(2, 3, 0, all(86) ^ all(84)));
    r.reserve(2, 5, mask(85), std.math.maxInt(u64) - 3);
    r.advance(std.math.maxInt(u64));
    try testing.expectEqual(mask(85), r.select(2, 1, 0, mask(85)));
}
