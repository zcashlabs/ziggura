//! Deterministic two-peer network, time and storage. This runs the actual frame
//! decoder, protocol driver, ledger, journal and recovery, including after faults.
//! A trial is addressable by one u64, without the RNG state from earlier trials.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const node = @import("../node/root.zig").host;
const journal = @import("../storage/root.zig").journal;
const driver = @import("../p2p/root.zig").driver;
const peer = @import("../p2p/root.zig").peer;
const wire = @import("../wire/root.zig").legacy;
const regtest = @import("../node/root.zig").regtest;
const Random = @import("../common/root.zig").seed.Random;
const invariants = @import("../node/root.zig").invariants;
const Host = node.Trial;
const Driver = driver.Driver(Host);
const Message = peer.Message;
const max_height: u32 = 32;
const disk_size: u32 = 64 * 1024;
const now: u32 = 1_800_000_000;
pub const max_cases: u32 = 65536;
pub const Error = driver.Error || regtest.Error || invariants.Error || error{
    PacketCut,
    UnexpectedSuccess,
    UnexpectedFault,
    LostPrefix,
    ModelMismatch,
    MissingReply,
    InvalidCaseCount,
    FailedConvergence,
};

pub const Fault = enum(u8) {
    none,
    wrong_network,
    checksum,
    delay,
    cut,
    wrong_hash,
    bad_merkle,
    disk,
    duplicate,
    bad_ack,
    late_header,

    fn expected(self: Fault) ?Error {
        return switch (self) {
            .none => null,
            .wrong_network => error.InvalidMagic,
            .checksum => error.InvalidChecksum,
            .delay => error.NoProgress,
            .cut => error.PacketCut,
            .wrong_hash => error.WrongBody,
            .bad_merkle => error.WrongMerkleRoot,
            .disk => error.IoError,
            .duplicate => error.WrongParent,
            .bad_ack => error.UnexpectedLength,
            .late_header => error.Timeout,
        };
    }
};
const faults = std.meta.fields(Fault).len;
pub const Report = struct {
    cases: u32 = 0,
    rejected: u32 = 0,
    restarts: u32 = 0,
    frames: u64 = 0,
    fragments: u64 = 0,
    blocks: u64 = 0,
    digest: c.Hash = c.zero,
};

const Machine = struct {
    host: Host,
    memory: *Host.Memory,
    protocol: Driver,
    out: driver.Buffer,
    staged: [disk_size]u8,
    durable: [disk_size]u8,
    disk: journal.FaultStore,

    fn init(self: *Machine, memory: *Host.Memory) Error!void {
        self.memory = memory;
        self.disk = journal.FaultStore.init(&self.staged, &self.durable);
        try self.host.open(self.memory, &self.disk, .regtest, @splat(1), now);
        assert(self.host.catalog.height == 0);
        assert(self.host.log.record_count() == 1);
    }

    fn restart(self: *Machine) Error!void {
        const old = self.host.catalog.tip();
        const count = self.host.log.record_count();
        self.disk.crash_drop_unflushed();
        self.disk.clear_faults();
        try self.host.open(self.memory, &self.disk, .regtest, @splat(1), now);
        if (!std.mem.eql(u8, &old, &self.host.catalog.tip())) return error.LostPrefix;
        assert(!self.host.stopped);
        // The journal retains the abandoned suffix after a fork.
        assert(self.host.log.record_count() == count);
        assert(count >= self.host.catalog.height + 1);
    }
};

pub const Lab = struct {
    source: Machine,
    follower: Machine,
    source_memory: Host.Memory,
    follower_memory: Host.Memory,
    outgoing: [peer.max_frame]u8,
    incoming: [peer.max_frame]u8,
    clock: driver.Clock,
    random: Random,
    report: Report,
    trace: c.Blake,
    current: u64,
    fault: Fault,
    at: u32,

    pub fn run(self: *Lab, first: u64, count: u32) Error!Report {
        if (count == 0 or count > max_cases) return error.InvalidCaseCount;
        self.report = .{};
        self.trace = c.hash_init("ZigNetworkSim001".*);
        for (0..count) |i| {
            self.current = first +% i;
            self.fault = @enumFromInt(self.current % faults);
            try self.scenario();
            self.report.cases += 1;
        }
        const log = @import("../chain/root.zig").digest.finish(&self.trace);
        self.report.digest = c.digest("ZigNetworkSim002", .{&log});
        assert(self.report.cases == count);
        assert(self.report.fragments >= self.report.frames);
        return self.report;
    }

    fn scenario(self: *Lab) Error!void {
        const host = &self.follower.host;
        self.random = .{ .state = self.current };
        self.clock = .{ .ms = 0, .seconds = now };
        try self.source.init(&self.source_memory);
        try self.follower.init(&self.follower_memory);
        const height = 3 + self.random.below(max_height - 2);
        self.at = 1 + self.random.below(height - 1);
        try self.generate(height);
        assert(self.at < height);
        if (self.fault.expected()) |expected| {
            if (self.exchange(self.fault)) {
                return error.UnexpectedSuccess;
            } else |observed| {
                if (observed != expected) return observed;
            }
            const accepted = switch (self.fault) {
                .bad_ack, .late_header => 0,
                .duplicate => self.at,
                else => self.at - 1,
            };
            if (host.catalog.height != accepted) return error.LostPrefix;
            self.report.rejected += 1;
            try self.follower.restart();
            self.report.restarts += 1;
        }
        try self.exchange(.none);
        try self.follower.restart();
        self.report.restarts += 1;
        try self.compare();
        self.trace.update(&host.catalog.tip());
        self.report.blocks += height;
        assert(host.catalog.height == height);
    }

    fn generate(self: *Lab, count: u32) Error!void {
        const host = &self.source.host;
        const height = host.catalog.height + count;
        assert(count >= 3);
        assert(height <= max_height);
        var bytes: [512]u8 = undefined;
        for (0..count) |_| {
            const params = regtest.Params{ .tag = self.random.next(), .nonce = self.random.next() };
            const raw = try regtest.candidate(&host.head, params, &bytes);
            _ = try host.accept(raw, now);
        }
        assert(host.catalog.height == height);
    }

    fn compare(self: *Lab) Error!void {
        const a = &self.source.host;
        const b = &self.follower.host;
        if (a.catalog.height != b.catalog.height) return error.FailedConvergence;
        _ = try invariants.check(a);
        _ = try invariants.check(b);
        if (!std.meta.eql(a.head.balances, b.head.balances)) return error.ModelMismatch;
        if (!std.meta.eql(a.head.notes.roots, b.head.notes.roots)) return error.ModelMismatch;
        if (!std.meta.eql(a.head.tree.root(), b.head.tree.root())) return error.ModelMismatch;
        if (a.index.live != b.index.live) return error.ModelMismatch;
        for (0..a.catalog.height + 1) |i| {
            const height: u32 = @intCast(i);
            const left = try a.catalog.at(height);
            const right = try b.catalog.at(height);
            if (!std.mem.eql(u8, left, right)) return error.ModelMismatch;
        }
        const original = self.source.disk.durable_bytes();
        const rebuilt = self.follower.disk.durable_bytes();
        if (!std.mem.eql(u8, original, rebuilt)) return error.ModelMismatch;
        assert(a.index.live == a.catalog.height + 3);
        assert(a.log.record_count() == b.log.record_count());
    }

    fn exchange(self: *Lab, fault: Fault) Error!void {
        const source = &self.source;
        const follower = &self.follower;
        const target = source.host.catalog.height;
        var request = try self.handshake(fault, target);
        for (0..max_height + 2) |_| {
            const reply = try self.deliver(source, request, .none) orelse
                return error.MissingReply;
            const body = std.mem.eql(u8, reply.command, "block");
            const chosen = body and follower.host.catalog.height + 1 == self.at;
            const inject = if (chosen) fault else .none;
            if (inject == .disk) follower.disk.fail_sync_countdown = self.random.below(2);
            const next = try self.deliver(follower, reply, inject);
            if (inject == .duplicate) {
                _ = try self.deliver(follower, reply, .none);
                return error.UnexpectedSuccess;
            }
            if (next) |message| {
                request = message;
            } else {
                if (!follower.protocol.complete()) return error.FailedConvergence;
                assert(follower.host.catalog.height == target);
                const protocol = &source.protocol;
                assert(protocol.served <= target);
                return;
            }
        }
        return error.FailedConvergence;
    }

    fn handshake(self: *Lab, fault: Fault, height: u32) Error!Message {
        const server = &self.source;
        const client = &self.follower;
        server.protocol = Driver.init(&server.host, .serve, self.random.next() | 1, 2001);
        client.protocol = Driver.init(&client.host, .{ .follow = height }, 2, 0);
        const c_version = try client.protocol.start(self.clock, &client.out);
        const s_version = try server.protocol.start(self.clock, &server.out);
        const s_ack = try self.deliver(server, c_version, .none) orelse return error.MissingReply;
        if (fault == .late_header) self.clock.ms += peer.handshake_ms;
        const c_ack = try self.deliver(client, s_version, .none) orelse return error.MissingReply;
        if (try self.deliver(server, c_ack, .none) != null) return error.UnexpectedSuccess;
        assert(server.protocol.session.phase == .ready);
        assert(s_ack.payload.len == 0);
        const ack = if (fault == .bad_ack)
            Message{ .command = "verack", .payload = "x" }
        else
            s_ack;
        return try self.deliver(client, ack, .none) orelse error.MissingReply;
    }

    fn deliver(self: *Lab, to: *Machine, msg: Message, fault: Fault) Error!?Message {
        if (fault == .delay) self.clock.ms += 31_000;
        self.clock.ms += 1 + self.random.below(10);
        var body: [512]u8 = undefined;
        var message = msg;
        if (fault == .wrong_hash or fault == .bad_merkle) {
            assert(msg.payload.len <= body.len);
            assert(msg.payload.len > 240);
            @memcpy(body[0..msg.payload.len], msg.payload);
            // Change either the nonce or the transaction's coinbase tag. Reframe
            // with a valid wire checksum so deeper checks see the corruption.
            if (fault == .wrong_hash) body[108] ^= 1 else body[228] ^= 1;
            message.payload = body[0..msg.payload.len];
        }
        const encoded = try message.encode(.regtest, &self.outgoing);
        if (fault == .wrong_network) self.outgoing[0] ^= 1;
        if (fault == .checksum) self.outgoing[20] ^= 1;
        const available = if (fault == .cut)
            self.random.below(@intCast(encoded.len))
        else
            encoded.len;
        self.report.frames += 1;
        self.trace.update(encoded[0..wire.header_bytes]);
        var decoder = peer.Decoder.init(.regtest, &self.incoming);
        while (decoder.filled < available) {
            const dst = decoder.writable();
            const size = @min(available - decoder.filled, dst.len);
            const n = 1 + self.random.below(@intCast(@min(size, 113)));
            @memcpy(dst[0..n], encoded[decoder.filled..][0..n]);
            self.report.fragments += 1;
            self.trace.update(&.{@intCast(n)});
            if (try decoder.received(n)) break;
        }
        if (fault == .cut) return error.PacketCut;
        assert(decoder.filled == encoded.len);
        const frame = try decoder.frame();
        const response = try to.protocol.receive(&to.host, frame, self.clock, &to.out);
        assert(to.protocol.request.count == to.protocol.request.cursor);
        decoder.release();
        return response;
    }
};

test "every transport fault has a stable replay and converges after restart" {
    const lab = try std.testing.allocator.create(Lab);
    defer std.testing.allocator.destroy(lab);
    const first = try lab.run(0, faults);
    const replay = try lab.run(0, faults);
    try std.testing.expectEqualDeep(first, replay);
    try std.testing.expectEqual(faults - 1, first.rejected);
    try std.testing.expectEqual(2 * faults - 1, first.restarts);
    try std.testing.expect(first.blocks >= 3 * faults);
    const different = try lab.run(1, faults);
    try std.testing.expect(!std.mem.eql(u8, &first.digest, &different.digest));
}

test "a sparse locator finds the true fork point and publishes only the heavier branch" {
    const lab = try std.testing.allocator.create(Lab);
    defer std.testing.allocator.destroy(lab);
    lab.current = 0;
    lab.at = 0;
    lab.trace = c.hash_init("ZigNetworkSim001".*);
    lab.report = .{};
    lab.random = .{ .state = 0x1122_3344 };
    lab.clock = .{ .ms = 0, .seconds = now };
    try lab.source.init(&lab.source_memory);
    try lab.follower.init(&lab.follower_memory);
    try lab.generate(25);
    try lab.exchange(.none);
    try lab.compare();
    const follower = &lab.follower;
    const source = &lab.source;
    const before = follower.host.index.stamp;
    const generation = follower.host.log.generation();
    try source.host.rollback(7, now);
    try lab.generate(19);
    try lab.exchange(.none);
    try std.testing.expectEqual(18, follower.protocol.removed);
    try std.testing.expectEqual(19, follower.protocol.blocks);
    try std.testing.expectEqual(generation + 1, follower.host.log.generation());
    try std.testing.expect(!before.same(follower.host.index.stamp));
    try std.testing.expectEqual(26 + 1 + 19, follower.host.log.record_count());
    try follower.restart();
    try std.testing.expectEqual(source.host.catalog.tip(), follower.host.catalog.tip());
    try std.testing.expectEqual(source.host.head.balances, follower.host.head.balances);
    for (0..27) |i| {
        const height: u32 = @intCast(i);
        try std.testing.expectEqualSlices(
            u8,
            try source.host.catalog.at(height),
            try follower.host.catalog.at(height),
        );
    }
}
