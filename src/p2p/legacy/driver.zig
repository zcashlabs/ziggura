//! Same protocol driver for the virtual network and TCP. It accepts explicit
//! times and frames. No access to sockets, randomness, allocators or wall time.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const wire = @import("../../wire/root.zig").legacy;
const peer = @import("peer.zig");
const block = @import("../../consensus/root.zig").block;
const node = @import("../../node/root.zig").host;
const branch = @import("../../node/root.zig").branch;
const sync = @import("sync.zig");
pub const Clock = struct { ms: u64, seconds: u32 };
pub const Error = node.Error || sync.Error || error{
    ShortChain,
    UnavailableBlock,
    RejectedByPeer,
    IncompleteResponse,
    AlreadyComplete,
};
pub const Role = union(enum) { serve, follow: ?u32 };
pub const Buffer = [sync.response_bytes]u8;
const Message = peer.Message;

pub fn Driver(comptime Host: type) type {
    return struct {
        const Self = @This();
        session: peer.Session,
        role: Role,
        download: sync.Download = .{},
        request: sync.DataRequest = .{},
        blocks: u32 = 0,
        removed: u32 = 0,
        superseded: u32 = 0,
        fork: ?branch.Lease = null,
        // A live follower that lost the bank to a competing download gives
        // it time to publish. Bound the wait even if the other peer stalls.
        resume_by_ms: ?u64 = null,
        owner: ?*@import("../../node/root.zig").service.Service(Host) = null,
        served: u32 = 0,

        pub fn init(host: *const Host, role: Role, nonce: u64, listening_port: u16) Self {
            assert(!host.stopped);
            assert(host.head.chain.height == host.catalog.height);
            return .{
                .session = peer.Session.init(.{
                    .network = host.network,
                    .height = host.catalog.height,
                    .nonce = nonce,
                    .port = listening_port,
                    .services = if (role == .serve) wire.service_network else 0,
                }),
                .role = role,
                .download = .{
                    .until = if (role == .follow) role.follow orelse std.math.maxInt(u32) else 0,
                },
            };
        }

        pub fn complete(self: *const Self) bool {
            assert(self.request.cursor <= self.request.count);
            assert(self.download.cursor <= self.download.count);
            return self.role == .follow and self.download.phase == .complete;
        }

        pub fn start(self: *Self, when: Clock, out: *Buffer) Error!Message {
            const message = try self.session.start(out, when.ms, when.seconds);
            assert(self.session.phase == .version);
            assert(message.payload.len > 0);
            return message;
        }

        pub fn tick(self: *Self, when: Clock, nonce: u64, out: *Buffer) Error!?Message {
            try self.download.tick(when.ms);
            assert(self.session.phase != .initial);
            assert(self.request.cursor <= self.request.count);
            if (try self.session.tick(when.ms, nonce, out[0..8])) |msg| return msg;
            const deadline = self.resume_by_ms orelse return null;
            const host = self.owner.?.host;
            assert(self.download.phase == .idle and self.fork == null);
            if (host.has_live_fork() and when.ms < deadline) return null;
            self.resume_by_ms = null;
            return self.advance(host, when, out);
        }

        pub fn receive(
            self: *Self,
            host: *Host,
            frame: wire.Frame,
            when: Clock,
            out: *Buffer,
        ) Error!?Message {
            if (host.stopped) return error.RecoveryRequired;
            if (self.request.cursor != self.request.count) return error.IncompleteResponse;
            if (self.complete()) return error.AlreadyComplete;
            try self.download.tick(when.ms);
            assert(host.network == self.session.config.network);
            const event = try self.session.on_frame(frame, when.ms);
            switch (event) {
                .send => |msg| return msg,
                .ignored, .heartbeat => return null,
                .ready => {
                    assert(self.session.phase == .ready);
                    if (self.role == .serve) return null;
                    return self.advance(host, when, out);
                },
                .data => |msg| return self.data(host, msg, when, out),
            }
        }

        pub fn data(
            self: *Self,
            host: *Host,
            msg: Message,
            when: Clock,
            out: *Buffer,
        ) Error!?Message {
            errdefer self.release_fork(host);
            const cmd = msg.command;
            const limits = self.session.limits;
            const headers = std.mem.eql(u8, cmd, "getheaders");
            assert(self.session.phase == .ready);
            assert(self.request.cursor == self.request.count);
            if (headers or std.mem.eql(u8, cmd, "getblocks")) {
                return try sync.locate(&host.catalog, limits, msg.payload, headers, out);
            }
            if (std.mem.eql(u8, cmd, "getdata")) {
                try self.request.init(msg.payload, limits);
                return self.more(host, out);
            }
            if (std.mem.eql(u8, cmd, "getaddr")) {
                // No public addresses to advertise in the private profile.
                return Message{ .command = "addr", .payload = &.{0} };
            }
            if (self.role != .follow) return null;
            if (std.mem.eql(u8, cmd, "headers")) {
                try self.on_headers(host, msg.payload, when, out);
            } else if (std.mem.eql(u8, cmd, "block")) {
                try self.on_body(host, msg.payload, when);
            } else if (std.mem.eql(u8, cmd, "notfound")) {
                if (self.download.phase != .body or !try self.moved(host)) {
                    return error.UnavailableBlock;
                }
                self.restart(host, when.ms);
            } else if (std.mem.eql(u8, cmd, "reject")) {
                return error.RejectedByPeer;
            } else {
                // Inventory and extension messages cannot advance a block request.
                return null;
            }
            return self.advance(host, when, out);
        }

        pub fn release_fork(self: *Self, host: *Host) void {
            if (self.fork) |lease| {
                assert(self.role == .follow);
                _ = host.cancel_fork(lease);
                self.fork = null;
            }
            assert(self.fork == null);
        }

        // Only one TCP reply is outstanding per download. If a simultaneous
        // QUIC or local publication won, drain this reply before reissuing a
        // locator. A newer fork lease belongs to its owner and stays intact.
        fn restart(self: *Self, host: *Host, now_ms: u64) void {
            assert(self.download.phase == .body or self.download.phase == .headers);
            self.download.phase = .idle;
            self.download.cursor = 0;
            self.download.count = 0;
            const lost_fork = self.fork != null;
            self.release_fork(host);
            if (lost_fork and self.owner != null and host.has_live_fork()) {
                self.resume_by_ms = now_ms +| 5_000;
            }
            self.superseded +|= 1;
            assert(self.superseded > 0);
        }

        fn moved(self: *const Self, host: *Host) Error!bool {
            assert(self.download.phase == .body);
            assert(self.download.cursor < self.download.count);
            if (self.fork) |lease| {
                _ = host.candidate(lease) catch |err| switch (err) {
                    error.StaleLease, error.StaleParent => return true,
                    else => return err,
                };
                return false;
            }
            return !std.mem.eql(u8, &self.download.parent, &host.catalog.tip());
        }

        fn on_headers(
            self: *Self,
            host: *Host,
            payload: []const u8,
            when: Clock,
            out: *Buffer,
        ) Error!void {
            if (self.download.phase != .headers) return error.ExpectedHeaders;
            if (!std.mem.eql(u8, &self.download.parent, &host.catalog.tip())) {
                try sync.drain_headers(&host.catalog, payload);
                self.restart(host, when.ms);
                return;
            }
            const plan = try sync.start_at(&host.catalog, payload, out);
            assert(self.fork == null);
            if (plan.parent < host.catalog.height) {
                const lease = try host.open_fork(plan.parent, when.seconds);
                self.fork = lease;
                const candidate = try host.candidate(lease);
                self.download.parent = candidate.head.chain.tip;
                try self.download.on_headers(
                    &candidate.head.chain,
                    plan.payload,
                    when.seconds,
                    when.ms,
                );
            } else {
                try self.download.on_headers(
                    &host.head.chain,
                    plan.payload,
                    when.seconds,
                    when.ms,
                );
                if (@hasDecl(Host, "authenticate_checkpoints") and
                    self.download.header_count > 0)
                {
                    const n: usize = self.download.header_count;
                    var parents: [sync.header_limit]c.Hash = undefined;
                    parents[0] = host.head.chain.tip;
                    for (1..n) |i| parents[i] = self.download.expected[i - 1];
                    _ = try host.authenticate_checkpoints(
                        host.head.chain.height,
                        host.head.chain.tip,
                        parents[0..n],
                        self.download.expected[0..n],
                    );
                }
            }
            assert(self.download.phase != .headers);
        }

        fn on_body(self: *Self, host: *Host, bytes: []const u8, when: Clock) Error!void {
            const parsed = try block.Parsed.parse(bytes, host.network);
            try self.download.expected_body(&parsed);
            if (try self.moved(host)) {
                if (host.catalog.height_of(parsed.header.hash)) |height| {
                    const known = try host.catalog.at(height);
                    if (!std.mem.eql(u8, known, bytes)) return error.WrongBody;
                }
                self.restart(host, when.ms);
                return;
            }
            if (self.fork) |lease| {
                try host.extend_fork(lease, bytes, when.seconds);
                const candidate = try host.candidate(lease);
                try self.download.committed(&candidate.catalog, when.ms);
                if (self.download.phase == .body) return;
                const added = candidate.catalog.height - candidate.base;
                if (self.owner) |owner| assert(owner.host == host);
                self.removed += if (self.owner) |owner|
                    try owner.select_fork(lease)
                else
                    try host.select_fork(lease);
                self.blocks += added;
                self.fork = null;
            } else {
                _ = try host.accept(bytes, when.seconds);
                try self.download.committed(&host.catalog, when.ms);
                self.blocks += 1;
            }
            assert(std.mem.eql(u8, &host.catalog.tip(), &parsed.header.hash));
            assert(self.fork == null);
        }

        fn advance(self: *Self, host: *const Host, when: Clock, out: *Buffer) Error!?Message {
            const limits = self.session.limits;
            assert(self.role == .follow);
            assert(self.session.phase == .ready);
            switch (self.download.phase) {
                .idle => {
                    if (self.resume_by_ms != null) return null;
                    return self.download.request(&host.catalog, limits, out, when.ms);
                },
                .body => return try self.download.body_request(limits, out),
                .headers => unreachable,
                .complete => {
                    if (self.role.follow) |target| {
                        if (host.catalog.height < target) return error.ShortChain;
                    }
                    return null;
                },
            }
        }

        pub fn more(self: *Self, host: *const Host, out: *Buffer) Error!?Message {
            if (host.stopped) return error.RecoveryRequired;
            const next = try self.request.next(&host.catalog, self.session.limits, out);
            if (next) |message| {
                assert(self.request.cursor > 0);
                if (std.mem.eql(u8, message.command, "block")) self.served +|= 1;
            }
            assert(self.request.cursor <= self.request.count);
            return next;
        }
    };
}
