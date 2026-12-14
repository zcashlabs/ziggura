//! Same TCP driver as the daemon, with the other publisher scheduled by the test.
const std = @import("std");
const testing = std.testing;
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const driver = @import("driver.zig");
const peer = @import("peer.zig");
const wire = @import("../../wire/root.zig").legacy;
const node = @import("../../node/root.zig").host;
const journal = @import("../../storage/root.zig").journal;
const regtest = @import("../../node/root.zig").regtest;
const Trial = node.Trial;
const one = @embedFile("../../testdata/regtest/regtest-1.bin");
const two = @embedFile("../../testdata/regtest/regtest-2.bin");
const head = regtest.header_size;
const page = "\x02" ++ one[0..head] ++ "\x00" ++ two[0..head] ++ "\x00";
const when = driver.Clock{ .ms = 123, .seconds = std.math.maxInt(u32) };

const Race = struct {
    memory: Trial.Memory,
    host: Trial,
    tcp: driver.Driver(Trial),
    output: driver.Buffer,
    temporary: [65536]u8,
    durable: [65536]u8,
    disk: journal.FaultStore,

    fn create() !*Race {
        const self = try testing.allocator.create(Race);
        errdefer testing.allocator.destroy(self);
        self.disk = journal.FaultStore.init(&self.temporary, &self.durable);
        try self.host.open(&self.memory, &self.disk, .regtest, @splat(1), when.seconds);
        assert(self.host.catalog.height == 0);
        assert(!self.host.competing);
        return self;
    }

    fn request(self: *Race, until: ?u32) !void {
        const tcp = &self.tcp;
        tcp.* = driver.Driver(Trial).init(&self.host, .{ .follow = until }, 12, 0);
        tcp.session.phase = .ready;
        const limits = tcp.session.limits;
        const first = try tcp.download.request(&self.host.catalog, limits, &self.output, when.ms);
        try testing.expectEqualStrings("getheaders", first.?.command);
        assert(tcp.download.phase == .headers);
        assert(tcp.superseded == 0);
    }

    fn receive(self: *Race, cmd: []const u8, body: []const u8) !?peer.Message {
        const tcp = &self.tcp;
        assert(tcp.session.phase == .ready);
        assert(tcp.role == .follow);
        const msg = peer.Message{ .command = cmd, .payload = body };
        return tcp.data(&self.host, msg, when, &self.output);
    }

    fn expect_new_locator(self: *Race, reply: ?peer.Message) !void {
        const tcp = &self.tcp;
        try testing.expectEqualStrings("getheaders", reply.?.command);
        const locator = try wire.read_locator(reply.?.payload, tcp.session.limits);
        try testing.expectEqual(self.host.catalog.tip(), locator.hashes[0]);
        try testing.expectEqual(1, tcp.superseded);
        try testing.expectEqual(0, tcp.blocks);
        try testing.expect(tcp.fork == null);
        assert(tcp.download.phase == .headers);
        assert(tcp.download.count == 0);
    }
};

test "TCP race: stale headers require a new locator and cannot conceal bad framing" {
    const s = try Race.create();
    defer testing.allocator.destroy(s);
    try s.request(null);
    _ = try s.host.accept(one, when.seconds);
    const stamp = s.host.index.stamp;
    const generation = s.host.log.generation();
    const bad_count = "\x01" ++ one[0..head] ++ "\x01";
    try testing.expectError(error.NonzeroCount, s.receive("headers", bad_count));
    try testing.expectError(error.TrailingData, s.receive("headers", page ++ "\x00"));
    const disconnected = "\x02" ++ one[0..head] ++ "\x00" ++ one[0..head] ++ "\x00";
    try testing.expectError(error.WrongParent, s.receive("headers", disconnected));
    try testing.expectEqual(0, s.tcp.superseded);
    try s.expect_new_locator(try s.receive("headers", page));
    try testing.expect(stamp.same(s.host.index.stamp));
    try testing.expectEqual(generation, s.host.log.generation());

    // Retry from the new tip. Only the second block reaches the journal.
    const msg = (try s.receive("headers", page)).?;
    try testing.expectEqualStrings("getdata", msg.command);
    try testing.expectEqualStrings("getheaders", (try s.receive("block", two)).?.command);
    try testing.expectEqual(1, s.tcp.blocks);
    try testing.expectEqual(generation + 1, s.host.log.generation());
    try testing.expectEqual(2, s.host.catalog.height);
}

test "TCP race: check exact block bytes behind the new tip and respect the caller's target" {
    const s = try Race.create();
    defer testing.allocator.destroy(s);
    try s.request(2);
    try testing.expectEqualStrings("getdata", (try s.receive("headers", page)).?.command);
    _ = try s.host.accept(one, when.seconds);
    _ = try s.host.accept(two, when.seconds);
    const generation = s.host.log.generation();
    var changed = one[0..one.len].*;
    changed[one.len - 1] ^= 1;
    try testing.expectError(error.WrongBody, s.receive("block", &changed));
    try testing.expectError(error.WrongParent, s.receive("block", two));
    try testing.expectEqual(0, s.tcp.superseded);
    try testing.expect(try s.receive("block", one) == null);
    try testing.expect(s.tcp.complete());
    try testing.expectEqual(0, s.tcp.blocks);
    try testing.expectEqual(1, s.tcp.superseded);
    try testing.expectEqual(generation, s.host.log.generation());
}

test "TCP race: a delayed body leaves the newer fork lease intact" {
    const s = try Race.create();
    defer testing.allocator.destroy(s);
    var raw: [4096]u8 = undefined;
    const other = try regtest.candidate(&s.host.head, .{ .tag = 701, .nonce = 0 }, &raw);
    _ = try s.host.accept(other, when.seconds);
    try s.request(null);
    try testing.expectEqualStrings("getdata", (try s.receive("headers", page)).?.command);
    const stale = s.tcp.fork.?;
    const live = try s.host.open_fork(0, when.seconds);
    try testing.expectError(error.StaleLease, s.host.candidate(stale));
    const selected = s.host.index.stamp;
    const generation = s.host.log.generation();
    try s.expect_new_locator(try s.receive("block", one));
    try testing.expect(selected.same(s.host.index.stamp));
    try testing.expectEqual(generation, s.host.log.generation());
    try testing.expectEqual(0, (try s.host.candidate(live)).catalog.height);
    try s.host.extend_fork(live, one, when.seconds);
    try s.host.extend_fork(live, two, when.seconds);
    try testing.expectEqual(1, try s.host.select_fork(live));
    try testing.expectEqual(2, s.host.catalog.height);
}

test "TCP race: a missing body only restarts a superseded request" {
    const s = try Race.create();
    defer testing.allocator.destroy(s);
    try s.request(null);
    _ = try s.receive("headers", page);
    var buf: [37]u8 = undefined;
    const hash = c.sha256d(one[0..head]);
    const missing = try wire.write_inventory(&buf, &.{.{ .block = hash }}, s.tcp.session.limits);
    try testing.expectError(error.UnavailableBlock, s.receive("notfound", missing));
    _ = try s.host.accept(one, when.seconds);
    try s.expect_new_locator(try s.receive("notfound", missing));
    try testing.expectEqual(1, s.host.catalog.height);
}

test "TCP race: disconnect releases the pending fork and cannot cancel a later lease" {
    const s = try Race.create();
    defer testing.allocator.destroy(s);
    var raw: [4096]u8 = undefined;
    const other = try regtest.candidate(&s.host.head, .{ .tag = 355, .nonce = 0 }, &raw);
    _ = try s.host.accept(other, when.seconds);
    const selected = s.host.index.stamp;
    const generation = s.host.log.generation();
    try s.request(null);
    _ = try s.receive("headers", page);
    const old = s.tcp.fork.?;
    _ = try s.receive("block", one);
    try testing.expect(s.host.has_live_fork());
    try testing.expectEqual(1, (try s.host.candidate(old)).catalog.height);
    var wrong = old;
    wrong.parent.generation +%= 1;
    try testing.expect(!s.host.cancel_fork(wrong));
    wrong = old;
    wrong.session[1] ^= 1;
    try testing.expect(!s.host.cancel_fork(wrong));
    try testing.expect(s.host.owns_fork(old));
    s.tcp.release_fork(&s.host);
    try testing.expect(!s.host.has_live_fork() and s.tcp.fork == null);
    try testing.expectError(error.StaleLease, s.host.candidate(old));
    const next = try s.host.open_fork(0, when.seconds);
    s.tcp.release_fork(&s.host);
    try testing.expect(!s.host.cancel_fork(old));
    try testing.expect(s.host.owns_fork(next));
    try testing.expectEqual(0, (try s.host.candidate(next)).catalog.height);
    try testing.expect(s.host.cancel_fork(next));
    try testing.expect(selected.same(s.host.index.stamp));
    try testing.expectEqual(generation, s.host.log.generation());

    try s.request(null);
    _ = try s.receive("headers", page);
    try testing.expect(s.host.has_live_fork());
    try testing.expectError(error.WrongParent, s.receive("block", two));
    try testing.expect(!s.host.has_live_fork() and s.tcp.fork == null);
    try testing.expect(selected.same(s.host.index.stamp));
    try testing.expectEqual(generation, s.host.log.generation());
}

test "TCP race: QUIC drains a replaced fork at the same tip and preserves the TCP winner" {
    const s = try Race.create();
    defer testing.allocator.destroy(s);
    var raw: [4096]u8 = undefined;
    const other = try regtest.candidate(&s.host.head, .{ .tag = 679, .nonce = 0 }, &raw);
    _ = try s.host.accept(other, when.seconds);
    const generation = s.host.log.generation();
    var ctl = try @import("../v2/link/sync.zig").Controller.init(&s.host.catalog);
    const first = try s.host.open_fork(0, when.seconds);
    ctl.download = .{
        .active = true,
        .is_reorg = true,
        .lease = first,
        .next_height = 1,
        .end_height = 2,
        .expected_local_height = s.host.catalog.height,
        .expected_local_tip = s.host.catalog.tip(),
    };
    try ctl.sync_host(&s.host);
    try testing.expect(ctl.in_download() and !ctl.draining_blocks);
    try s.request(null);
    _ = try s.receive("headers", page);
    const live = s.tcp.fork.?;
    try testing.expect(live.parent.same(first.parent));
    try testing.expect(live.sequence > first.sequence);
    try ctl.sync_host(&s.host);
    try testing.expect(!ctl.in_download() and ctl.draining_blocks);
    ctl.release_fork(&s.host);
    try testing.expect(s.host.owns_fork(live));
    try testing.expectEqual(generation, s.host.log.generation());

    _ = try s.receive("block", one);
    _ = try s.receive("block", two);
    try testing.expectEqual(1, s.tcp.removed);
    try testing.expectEqual(2, s.host.catalog.height);
    try testing.expect(!s.host.competing);
    try testing.expectEqualSlices(u8, two, try s.host.catalog.at(2));
}

test "TCP race: unavailable QUIC ranges and new publications retire only the pending lease" {
    const s = try Race.create();
    defer testing.allocator.destroy(s);
    _ = try s.host.accept(one, when.seconds);
    const ctl_type = @import("../v2/link/sync.zig").Controller;
    var ctl = try ctl_type.init(&s.host.catalog);
    const start = s.host.log.generation();
    for (0..2) |i| {
        const lease = try s.host.open_fork(0, when.seconds);
        ctl.download = .{
            .active = true,
            .is_reorg = true,
            .lease = lease,
            .next_height = 1,
            .end_height = 2,
            .expected_local_height = s.host.catalog.height,
            .expected_local_tip = s.host.catalog.tip(),
        };
        try testing.expect(s.host.has_live_fork());
        if (i == 0) {
            ctl.on_range_unavailable(&s.host);
            try testing.expect(ctl.download_aborted);
            try testing.expectEqual(start, s.host.log.generation());
        } else {
            _ = try s.host.accept(two, when.seconds);
            try testing.expect(s.host.owns_fork(lease));
            try testing.expect(!s.host.has_live_fork());
            try testing.expectError(error.StaleParent, s.host.candidate(lease));
            try ctl.sync_host(&s.host);
            try testing.expect(ctl.draining_blocks and !ctl.in_download());
        }
        try testing.expect(!s.host.competing);
        try testing.expectError(error.StaleLease, s.host.candidate(lease));
    }
    try testing.expectEqual(start + 1, s.host.log.generation());
    try testing.expectEqualSlices(u8, two, try s.host.catalog.at(2));
}

test "TCP race: relayed downloads give the winner time but resume after release or five seconds" {
    const s = try Race.create();
    defer testing.allocator.destroy(s);
    var raw: [4096]u8 = undefined;
    const other = try regtest.candidate(&s.host.head, .{ .tag = 998, .nonce = 0 }, &raw);
    _ = try s.host.accept(other, when.seconds);
    const service = @import("../../node/root.zig").service;
    const memory = try testing.allocator.create(service.Memory);
    defer testing.allocator.destroy(memory);
    var owner: service.Trial = undefined;
    try owner.init(&s.host, memory, 11);
    for (0..2) |i| {
        try s.request(null);
        s.tcp.owner = &owner;
        s.tcp.session.deadline_ms = when.ms + 10_000;
        _ = try s.receive("headers", page);
        const live = try s.host.open_fork(0, when.seconds);
        try testing.expect(try s.receive("block", one) == null);
        try testing.expect(s.host.owns_fork(live));
        try testing.expect(s.tcp.fork == null and s.tcp.download.phase == .idle);
        var later = when;
        later.ms += 4_999;
        try testing.expect(try s.tcp.tick(later, 17, &s.output) == null);
        if (i == 0) {
            try testing.expect(s.host.cancel_fork(live));
        } else {
            later.ms += 1;
        }
        try s.expect_new_locator(try s.tcp.tick(later, 17, &s.output));
        try testing.expect(s.tcp.resume_by_ms == null);
        if (i == 1) try testing.expect(s.host.cancel_fork(live));
    }
}
