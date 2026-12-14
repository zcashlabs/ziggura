//! A one-shot transfer can outlast the stall deadline. Only a new high
//! point on the published chain renews it. Header announcements, duplicate
//! blocks, provisional forks and repeated reorganizations earn no time.
const std = @import("std");
const assert = std.debug.assert;

pub const Transport = enum {
    tcp,
    quic,

    pub fn limit_ms(self: Transport) u64 {
        return switch (self) {
            .tcp => 300_000,
            .quic => 120_000,
        };
    }
};

pub const Deadline = struct {
    transport: Transport,
    high: u32,
    since_ms: u64 = 0,

    pub fn expired(self: *const Deadline, now_ms: u64) bool {
        assert(now_ms >= self.since_ms);
        const delta = now_ms - self.since_ms;
        assert(delta <= now_ms);
        return delta > self.transport.limit_ms();
    }

    /// Call after processing a message, using the durable selected tip and
    /// the time after local proof verification and journal publication.
    pub fn observe(self: *Deadline, height: u32, now_ms: u64) void {
        assert(now_ms >= self.since_ms);
        if (height <= self.high) return;
        self.high = height;
        self.since_ms = now_ms;
        assert(!self.expired(now_ms));
    }
};

test "only new committed heights allow a sync to outlive its first deadline" {
    const t = std.testing;
    for ([_]Transport{ .tcp, .quic }) |transport| {
        var clock = Deadline{ .transport = transport, .high = 400 };
        const timeout = transport.limit_ms();
        try t.expect(!clock.expired(timeout));
        try t.expect(clock.expired(timeout + 1));
        for (1..501) |i| {
            const now = i * timeout;
            try t.expect(!clock.expired(now));
            clock.observe(@intCast(400 + i), now);
            try t.expect(!clock.expired(now + timeout));
            try t.expect(clock.expired(now + timeout + 1));
        }
        const start = clock.since_ms;
        for ([_]u32{ 900, 850, 890, 900 }) |height| {
            clock.observe(height, start + timeout);
            try t.expectEqual(start, clock.since_ms);
            try t.expect(clock.expired(start + timeout + 1));
        }
        clock.observe(901, start + timeout);
        try t.expectEqual(@as(u32, 901), clock.high);
        try t.expect(!clock.expired(start + timeout + 1));
    }
}

test "deadline across long catchup, idle traffic and stepwise fork replacement" {
    var random = std.Random.DefaultPrng.init(0x01c2_18bd_baa6);
    const r = random.random();
    for ([_]Transport{ .tcp, .quic }) |transport| {
        var watch = Deadline{ .transport = transport, .high = 0 };
        var now: u64 = 0;
        var end: u64 = transport.limit_ms();
        var peak: u32 = 0;
        for (0..100_000) |_| {
            now += r.intRangeAtMost(u32, 0, 3_000);
            if (watch.expired(now)) {
                try std.testing.expect(now > end);
                now = 0;
                end = transport.limit_ms();
                watch = .{ .transport = transport, .high = peak };
            }
            const height = peak + r.intRangeAtMost(u32, 0, 9) -| r.intRangeAtMost(u32, 0, 100);
            if (height > peak) end = now + transport.limit_ms();
            peak = @max(peak, height);
            watch.observe(height, now);
            try std.testing.expectEqual(peak, watch.high);
            try std.testing.expect(!watch.expired(end));
            try std.testing.expect(watch.expired(end + 1));
        }
    }
}
