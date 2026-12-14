//! Optional BPv1 attachment. The daemon owns the storage, Link only borrows a slot.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../../common/root.zig").codec;
const v2 = @import("../../../wire/root.zig").v2;
const ex = @import("../exchange/root.zig");
const wire = @import("../../../wire/root.zig").propagation.wire;
const bp = @import("../../propagation/session.zig");
const streams = @import("../../../quic/root.zig").streams;

pub const capability = bp.capability;
pub const Stats = bp.Stats;
pub const max_peers = bp.max_peers;
pub const Storage = struct {
    mesh: bp.Mesh,
    slots: [max_peers]bp.Session,

    pub fn init(self: *Storage, node: c.Hash) void {
        assert(self.slots.len == max_peers);
        const shared = &self.mesh;
        shared.init(node);
        assert(shared.claim == null);
    }
};

pub const Attachment = struct {
    storage: ?*Storage = null,
    index: u32 = 0,
    active: bool = false,

    pub fn enable(self: *Attachment, exchange: *ex.Exchange, storage: *Storage, index: u32) void {
        assert(index < max_peers);
        assert(self.storage == null and !self.active);
        const ctrl = &exchange.ctrl;
        const shared = &storage.mesh;
        const publisher = &shared.publisher;
        assert(std.mem.eql(u8, &publisher.node_id, &ctrl.config.local_node_id));
        self.storage = storage;
        self.index = index;
        ctrl.config.handshake.supported_capabilities |= capability;
        ctrl.offered_capabilities |= capability;
    }

    pub fn activate(
        self: *Attachment,
        exchange: *const ex.Exchange,
        role: streams.Role,
        now_ms: u64,
    ) !void {
        assert(exchange.is_established());
        if (self.active) return;
        const storage = self.storage orelse return;
        const negotiated = exchange.negotiated() orelse return;
        if (negotiated.accepted_capabilities & capability == 0) return;
        const slots = &storage.slots;
        const slot = &slots[self.index];
        const cfg = &exchange.ctrl.config;
        try slot.init(&storage.mesh, self.index, .{
            .role = role,
            .local_node_id = cfg.local_node_id,
            .remote_node_id = cfg.remote_node_id,
            .negotiated_max_frame_bytes = negotiated.limits.max_frame_bytes,
        }, now_ms);
        self.active = true;
        assert(self.session() == slot);
    }

    pub fn session(self: *const Attachment) ?*bp.Session {
        assert(self.index < max_peers);
        assert(!self.active or self.storage != null);
        const slots = &(self.storage orelse return null).slots;
        return if (self.active) &slots[self.index] else null;
    }

    pub fn stats(self: *const Attachment) ?Stats {
        if (self.storage == null) return null;
        assert(self.index < max_peers);
        const s = self.session() orelse return .{};
        assert(s.stats.negotiated);
        return s.stats;
    }

    pub fn accept(
        self: *Attachment,
        stream: u64,
        prefix: []const u8,
        fin: bool,
        now_ms: u64,
    ) !bool {
        const s = self.session() orelse return false;
        const size = v2.codec.stream_prelude_min_bytes;
        if (prefix.len != size) return false;
        const pre = v2.decode_stream_prelude(prefix) catch return false;
        if (pre.stream_kind != wire.control_stream_kind and
            pre.stream_kind != wire.data_stream_kind) return false;
        if (fin) return error.ClosedPropagation;
        assert(pre.stream_kind == 11 or pre.stream_kind == 12);
        try s.pipe.accept(stream, prefix[0..size], now_ms);
        assert(self.active);
        return true;
    }

    pub fn close(self: *Attachment) void {
        assert(self.index < max_peers);
        if (self.session()) |s| s.close();
        self.active = false;
        assert(self.session() == null);
    }
};

comptime {
    assert(@sizeOf(Attachment) <= 32);
    assert(@sizeOf(Storage) <= 48 * 1024 * 1024);
}
