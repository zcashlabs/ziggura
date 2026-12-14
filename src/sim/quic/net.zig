//! Deterministic bounded network scheduler and fault injector for `quic_lab.zig`.
//!
//! Simulates a lossy, reordering, duplicating, corrupting, and stale-packet-replaying
//! UDP datagram medium over virtual microsecond time with zero OS networking and zero
//! heap allocation. All queues and old-packet archives have fixed compile-time capacity.
//!
//! Provenance:
//! - Datagram size bounds match `src/quic/packets.zig` (`mtu = 1200`) and RFC 9000
//!   Section 14 (IETF Trust Legal Provisions / Simplified BSD License).
//! - Clean-room Zig implementation for `zakura-zig` TigerStyle fault simulation.

const std = @import("std");
const assert = std.debug.assert;
const packet = @import("../../quic/root.zig").packets;
const c = @import("../../common/root.zig").codec;
const Random = @import("../../common/root.zig").seed.Random;

pub const max_datagram: u32 = packet.mtu;
pub const queue_cap: u32 = 128;
pub const archive_cap: u32 = 24;

comptime {
    assert(max_datagram == 1_200);
    assert(max_datagram <= packet.max_datagram);
    assert(queue_cap >= 64 and archive_cap >= 8);
}

/// Direction of an encrypted UDP datagram between the two simulated QUIC endpoints.
pub const Dir = enum(u8) {
    client_to_server = 0,
    server_to_client = 1,
};

/// Deterministic fault regime selected per case from the case seed.
pub const Profile = enum(u8) {
    clean = 0,
    loss_light = 1,
    reorder_dup = 2,
    corrupt_and_old = 3,
    burst_loss = 4,
    loss_heavy = 5,
    handshake_storm = 6,

    pub const count: u32 = @typeInfo(Profile).@"enum".fields.len;

    pub fn from_seed(case_seed: u64) Profile {
        comptime assert(count == 7);
        const idx: u8 = @intCast(case_seed % count);
        assert(idx < count);
        return @enumFromInt(idx);
    }

    pub fn params(self: Profile, in_handshake: bool) FaultParams {
        assert(@intFromEnum(self) < count);
        const table = [_]FaultParams{
            fp(0, 0, 0, 0, 0, 2_000, 0),
            fp(8, 8, 5, 4, 0, 4_000, 35_000),
            fp(5, 24, 6, 8, 0, 2_000, 120_000),
            fp(8, 12, 16, 18, 0, 3_000, 50_000),
            fp(6, 10, 6, 6, 10, 4_000, 45_000),
            fp(18, 14, 10, 10, 5, 5_000, 75_000),
            fp(6, 8, 4, 6, 0, 3_000, 30_000),
        };
        const p = if (self == .handshake_storm and in_handshake)
            fp(20, 20, 14, 12, 0, 3_000, 80_000)
        else
            table[@intFromEnum(self)];
        assert(p.drop_pct <= 50 and p.corrupt_pct <= 50);
        return p;
    }
};

fn fp(
    drop_pct: u32,
    dup_pct: u32,
    corrupt_pct: u32,
    old_pct: u32,
    burst_pct: u32,
    min_delay_us: u64,
    jitter_us: u64,
) FaultParams {
    assert(drop_pct <= 50 and corrupt_pct <= 50);
    assert(min_delay_us > 0);
    return .{
        .drop_pct = drop_pct,
        .dup_pct = dup_pct,
        .corrupt_pct = corrupt_pct,
        .old_pct = old_pct,
        .burst_pct = burst_pct,
        .min_delay_us = min_delay_us,
        .jitter_us = jitter_us,
    };
}

pub const FaultParams = struct {
    drop_pct: u32,
    dup_pct: u32,
    corrupt_pct: u32,
    old_pct: u32,
    burst_pct: u32,
    min_delay_us: u64,
    jitter_us: u64,
};

/// One in-flight encrypted datagram scheduled for delivery at `deliver_at_us`.
pub const Datagram = struct {
    active: bool = false,
    dir: Dir = .client_to_server,
    deliver_at_us: u64 = 0,
    seq: u64 = 0,
    len: u16 = 0,
    corrupted: bool = false,
    duplicate: bool = false,
    old_packet: bool = false,
    bytes: [max_datagram]u8 = undefined,

    pub fn slice(self: *Datagram) []u8 {
        assert(self.active);
        assert(self.len <= max_datagram);
        return self.bytes[0..self.len];
    }
};

/// Fixed-capacity ring storing encrypted datagrams from earlier phases or prior cases
/// to replay as stale/old packets in subsequent steps or larger case runs.
pub const OldArchive = struct {
    entries: [archive_cap]Archived = [_]Archived{.{}} ** archive_cap,
    head: u32 = 0,
    count: u32 = 0,

    const Archived = struct {
        dir: Dir = .client_to_server,
        len: u16 = 0,
        bytes: [max_datagram]u8 = undefined,
    };

    pub fn reset(self: *OldArchive) void {
        self.head = 0;
        self.count = 0;
        assert(self.head == 0);
        assert(self.count == 0);
    }

    pub fn record(self: *OldArchive, dir: Dir, data: []const u8) void {
        assert(data.len > 0 and data.len <= max_datagram);
        assert(self.head < archive_cap and self.count <= archive_cap);
        var slot = &self.entries[self.head];
        slot.dir = dir;
        slot.len = @intCast(data.len);
        @memcpy(slot.bytes[0..data.len], data);
        self.head = (self.head + 1) % archive_cap;
        if (self.count < archive_cap) self.count += 1;
        assert(self.count > 0 and self.count <= archive_cap);
    }

    pub fn pick(self: *const OldArchive, rng: *Random) ?*const Archived {
        assert(self.count <= archive_cap);
        if (self.count == 0) return null;
        const idx = rng.below(self.count);
        assert(idx < self.count);
        return &self.entries[idx];
    }
};

/// Counters accumulated by `Net` over a case or run.
pub const Counters = struct {
    packets: u64 = 0,
    delivered: u64 = 0,
    dropped: u64 = 0,
    duplicated: u64 = 0,
    corrupted: u64 = 0,
    reordered: u64 = 0,
    old_injected: u64 = 0,
};

/// Bounded deterministic packet queue with seeded loss, burst drops, reordering,
/// duplication, bit/truncation corruption, and stale-packet injection.
pub const Net = struct {
    slots: [queue_cap]Datagram = [_]Datagram{.{}} ** queue_cap,
    active_count: u32 = 0,
    next_seq: u64 = 1,
    last_deliver_us: [2]u64 = .{ 0, 0 },
    burst_drop_left: [2]u32 = .{ 0, 0 },
    profile: Profile = .clean,
    stats: Counters = .{},

    pub fn reset(self: *Net, profile: Profile) void {
        for (&self.slots) |*s| s.active = false;
        self.active_count = 0;
        self.next_seq = 1;
        self.last_deliver_us = .{ 0, 0 };
        self.burst_drop_left = .{ 0, 0 };
        self.profile = profile;
        self.stats = .{};
        assert(self.active_count == 0);
        assert(self.next_seq == 1);
    }

    /// Submits one outgoing encrypted datagram into the fault medium at `now_us`.
    pub fn send(
        self: *Net,
        dir: Dir,
        data: []const u8,
        now_us: u64,
        in_handshake: bool,
        rng: *Random,
        archive: *OldArchive,
        trace: *c.Blake,
    ) void {
        assert(data.len > 0 and data.len <= max_datagram);
        assert(self.active_count <= queue_cap);
        self.stats.packets +|= 1;

        // Sample packets into the stale-packet archive for later replay.
        if (archive.count < archive_cap or rng.below(5) == 0) {
            archive.record(dir, data);
        }

        const p = self.profile.params(in_handshake);
        const dir_idx = @intFromEnum(dir);
        if (self.should_drop(dir_idx, p, rng)) {
            self.stats.dropped +|= 1;
            trace_event(trace, 1, dir, now_us, @intCast(data.len));
            return;
        }

        const deliver_us = self.pick_delivery_time(dir_idx, now_us, p, rng);
        if (p.corrupt_pct > 0 and rng.below(100) < p.corrupt_pct) {
            // Corrupt a copy in transit (either replacing or racing the original).
            const replace = rng.below(2) == 0;
            if (self.enqueue(dir, data, deliver_us, true, false, false)) |slot| {
                corrupt_datagram(slot, rng);
                self.stats.corrupted +|= 1;
                trace_event(trace, 2, dir, deliver_us, slot.len);
            } else {
                self.stats.dropped +|= 1;
            }
            if (replace) return;
        }

        const orig_us = self.pick_delivery_time(dir_idx, now_us, p, rng);
        if (self.enqueue(dir, data, orig_us, false, false, false) != null) {
            trace_event(trace, 3, dir, orig_us, @intCast(data.len));
        } else {
            self.stats.dropped +|= 1;
            return;
        }

        if (p.dup_pct > 0 and rng.below(100) < p.dup_pct) {
            const dup_us = now_us + p.min_delay_us +
                (if (p.jitter_us > 0) rng.below(@intCast(p.jitter_us + 1)) else 0) + 1_000;
            if (self.enqueue(dir, data, dup_us, false, true, false) != null) {
                self.stats.duplicated +|= 1;
                trace_event(trace, 4, dir, dup_us, @intCast(data.len));
            }
        }
    }

    /// Optionally injects one stale datagram from `archive` according to `profile`.
    pub fn maybe_inject_old(
        self: *Net,
        now_us: u64,
        in_handshake: bool,
        rng: *Random,
        archive: *const OldArchive,
        trace: *c.Blake,
    ) void {
        assert(self.active_count <= queue_cap);
        const p = self.profile.params(in_handshake);
        if (p.old_pct == 0 or archive.count == 0) return;
        if (rng.below(100) >= p.old_pct) return;
        const old = archive.pick(rng) orelse return;
        const deliver_us = now_us + 1_000 + rng.below(10_000);
        if (self.enqueue(old.dir, old.bytes[0..old.len], deliver_us, false, false, true) != null) {
            self.stats.old_injected +|= 1;
            trace_event(trace, 5, old.dir, deliver_us, old.len);
        }
        assert(self.active_count <= queue_cap);
    }

    /// Returns the earliest scheduled delivery timestamp among active packets, or `null`.
    pub fn earliest_delivery(self: *const Net) ?u64 {
        assert(self.active_count <= queue_cap);
        if (self.active_count == 0) return null;
        var best: ?u64 = null;
        for (&self.slots) |*s| {
            if (!s.active) continue;
            best = if (best) |b| @min(b, s.deliver_at_us) else s.deliver_at_us;
        }
        assert(best != null);
        return best;
    }

    /// Pops the next due datagram (`deliver_at_us <= now_us`) in deterministic `(time, seq)` order.
    pub fn pop_due(self: *Net, now_us: u64, out: *Datagram) bool {
        assert(self.active_count <= queue_cap);
        if (self.active_count == 0) return false;
        var best_idx: ?u32 = null;
        for (&self.slots, 0..) |*s, idx| {
            if (!s.active or s.deliver_at_us > now_us) continue;
            if (best_idx) |bi| {
                const b = &self.slots[bi];
                if (s.deliver_at_us < b.deliver_at_us or
                    (s.deliver_at_us == b.deliver_at_us and s.seq < b.seq))
                {
                    best_idx = @intCast(idx);
                }
            } else {
                best_idx = @intCast(idx);
            }
        }
        const bi = best_idx orelse return false;
        const chosen = &self.slots[bi];
        out.* = chosen.*;
        chosen.active = false;
        self.active_count -= 1;
        self.stats.delivered +|= 1;
        assert(out.active and out.len <= max_datagram);
        return true;
    }

    fn should_drop(self: *Net, dir_idx: usize, p: FaultParams, rng: *Random) bool {
        assert(dir_idx < 2);
        assert(p.drop_pct <= 50);
        if (self.burst_drop_left[dir_idx] > 0) {
            self.burst_drop_left[dir_idx] -= 1;
            return true;
        }
        if (p.burst_pct > 0 and rng.below(100) < p.burst_pct) {
            self.burst_drop_left[dir_idx] = 1 + rng.below(2);
            return true;
        }
        return p.drop_pct > 0 and rng.below(100) < p.drop_pct;
    }

    fn pick_delivery_time(
        self: *Net,
        dir_idx: usize,
        now_us: u64,
        p: FaultParams,
        rng: *Random,
    ) u64 {
        assert(dir_idx < 2);
        const jitter: u64 = if (p.jitter_us > 0) rng.below(@intCast(p.jitter_us + 1)) else 0;
        const deliver = now_us + p.min_delay_us + jitter;
        if (deliver < self.last_deliver_us[dir_idx]) {
            self.stats.reordered +|= 1;
        } else {
            self.last_deliver_us[dir_idx] = deliver;
        }
        assert(deliver >= now_us);
        return deliver;
    }

    fn enqueue(
        self: *Net,
        dir: Dir,
        data: []const u8,
        deliver_at_us: u64,
        corrupted: bool,
        duplicate: bool,
        old_packet: bool,
    ) ?*Datagram {
        assert(data.len > 0 and data.len <= max_datagram);
        assert(self.active_count <= queue_cap);
        if (self.active_count == queue_cap) return null;
        for (&self.slots) |*s| {
            if (s.active) continue;
            s.active = true;
            s.dir = dir;
            s.deliver_at_us = deliver_at_us;
            s.seq = self.next_seq;
            s.len = @intCast(data.len);
            s.corrupted = corrupted;
            s.duplicate = duplicate;
            s.old_packet = old_packet;
            @memcpy(s.bytes[0..data.len], data);
            self.next_seq += 1;
            self.active_count += 1;
            return s;
        }
        unreachable;
    }
};

fn corrupt_datagram(d: *Datagram, rng: *Random) void {
    assert(d.active and d.len > 0 and d.len <= max_datagram);
    const mode = rng.below(4);
    switch (mode) {
        0 => {
            // Single-bit flip anywhere in datagram.
            const pos = rng.below(d.len);
            d.bytes[pos] ^= @as(u8, 1) << @intCast(rng.below(8));
        },
        1 => {
            // Flip bit in first byte (header form / fixed bit / key phase).
            d.bytes[0] ^= @as(u8, 1) << @intCast(rng.below(8));
        },
        2 => {
            // Truncate datagram to a shorter length.
            if (d.len > 1) {
                d.len = @intCast(1 + rng.below(d.len - 1));
            } else {
                d.bytes[0] ^= 0x55;
            }
        },
        else => {
            // Flip bytes in the AEAD authentication tag tail.
            const tail: u32 = @min(@as(u32, d.len), 16);
            const pos = d.len - 1 - rng.below(tail);
            d.bytes[pos] ^= 0xff;
        },
    }
    assert(d.len > 0 and d.len <= max_datagram);
}

fn trace_event(trace: *c.Blake, tag: u8, dir: Dir, when_us: u64, len: u16) void {
    assert(len <= max_datagram);
    var buf: [12]u8 = undefined;
    buf[0] = tag;
    buf[1] = @intFromEnum(dir);
    std.mem.writeInt(u64, buf[2..10], when_us, .little);
    std.mem.writeInt(u16, buf[10..12], len, .little);
    trace.update(&buf);
    assert(buf[0] == tag);
}

test "deterministic bounded network scheduler reorders, drops, duplicates, corrupts, replays old" {
    const net = try std.testing.allocator.create(Net);
    defer std.testing.allocator.destroy(net);
    var archive: OldArchive = .{};
    archive.reset();
    net.reset(.corrupt_and_old);
    var rng = Random{ .state = 0x1234_5678 };
    var trace = c.hash_init("QuicLabNetTest01".*);

    var payload: [64]u8 = @splat(0xab);
    for (0..40) |i| {
        payload[0] = @intCast(i);
        net.send(.client_to_server, &payload, i * 1_000, i < 10, &rng, &archive, &trace);
        net.maybe_inject_old(i * 1_000, i < 10, &rng, &archive, &trace);
    }
    try std.testing.expectEqual(@as(u64, 40), net.stats.packets);
    try std.testing.expect(net.stats.dropped > 0);
    try std.testing.expect(net.stats.corrupted > 0);
    try std.testing.expect(net.stats.duplicated > 0);
    try std.testing.expect(net.stats.reordered > 0);
    try std.testing.expect(net.stats.old_injected > 0);

    var out: Datagram = undefined;
    var prev_us: u64 = 0;
    var popped: u32 = 0;
    while (net.earliest_delivery()) |t| {
        try std.testing.expect(t >= prev_us);
        while (net.pop_due(t, &out)) {
            try std.testing.expect(out.deliver_at_us <= t);
            popped += 1;
        }
        prev_us = t;
    }
    try std.testing.expectEqual(@as(u32, 0), net.active_count);
    try std.testing.expect(popped > 0);
}
