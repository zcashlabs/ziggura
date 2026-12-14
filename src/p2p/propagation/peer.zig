//! Connection-local send-once and receive-once state for a bounded set of BPv1 offers.
//! Each QUIC stream pair owns its records. No flag grants credit to another peer.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const wire = @import("../../wire/root.zig").propagation.wire;
const mesh = @import("mesh.zig");
const Block = @import("block.zig").Block;
const Mask = mesh.Mask;

pub const Error = error{
    UnauthorizedRelay,
    TooManyPushes,
    UnknownBlock,
    InvalidStripe,
    InvalidHave,
    RepeatHave,
    RepeatPart,
    RepeatDone,
    InvalidPart,
    DropLimit,
};

pub const View = struct {
    id: c.Hash,
    header_received: bool = false,
    header_sent: bool = false,
    block_done: bool = false,
    stripe_done: bool = false,
    done_sent: bool = false,
    dropped: bool = false,
    dropped_indices: u32 = 0,
    dropped_parts: u32 = 0,
    announces: Mask = 0,
    pushes: Mask = 0,
    relays: Mask = 0,
    received: Mask = 0,
    requested: Mask = 0,
    advertised: Mask = 0,
    flagged: Mask = 0,
    sent: Mask = 0,

    pub fn knows(self: *const View) bool {
        assert(self.flagged & ~self.advertised == 0);
        assert(self.relays & ~self.pushes == 0);
        return self.header_received or self.header_sent;
    }

    pub fn done(self: *View, stripe: ?u32, current: ?*const Block) Error!void {
        if (stripe) |i| {
            if (i != 0) return error.InvalidStripe;
            if (current) |b| {
                const parts = &b.parts;
                if (parts.coding.stripes == 0) return error.InvalidStripe;
            }
            if (self.stripe_done) return error.RepeatDone;
            self.stripe_done = true;
        } else {
            if (self.block_done) return error.RepeatDone;
            self.block_done = true;
        }
        assert(self.block_done or self.stripe_done);
        assert(self.may_send() == 0);
    }

    pub fn have(self: *View, msg: wire.HaveView, b: *const Block, proposer: bool) Error!void {
        const parts = &b.parts;
        const coding = parts.coding;
        if (!msg.form.fits(coding.n) or msg.count > coding.n) return error.InvalidHave;
        if (!self.knows()) return error.UnknownBlock;
        var announced: Mask = 0;
        var cursor = msg.cursor();
        for (0..msg.count) |_| {
            const index = cursor.next() orelse return error.InvalidHave;
            if (index >= coding.n) return error.InvalidHave;
            announced |= mesh.mask(index);
        }
        if (@popCount(announced) != msg.count or self.announces & announced != 0) {
            return error.RepeatHave;
        }
        if (msg.flags.is_relay() and !proposer) return error.UnauthorizedRelay;
        const parity = coding.n - coding.k;
        const pushes = if (msg.flags.is_push()) self.pushes | announced else self.pushes;
        const relays = if (msg.flags.is_relay()) self.relays | announced else self.relays;
        if (@popCount(pushes) > (if (proposer) coding.n else parity)) return error.TooManyPushes;
        if (@popCount(relays) > parity) return error.TooManyPushes;
        self.announces |= announced;
        self.pushes = pushes;
        self.relays = relays;
        assert(self.pushes & ~self.announces == 0);
        assert(self.relays & ~self.pushes == 0);
    }

    pub fn validate(self: *const View, msg: *const wire.PartView, b: *const Block) Error!Mask {
        const parts = &b.parts;
        const coding = parts.coding;
        if (!self.knows()) return error.UnknownBlock;
        const len = coding.wire_len(msg.index) orelse return error.InvalidPart;
        if (msg.payload.len != len) return error.InvalidPart;
        if (msg.siblings.bytes.len != coding.tree_depth() * @sizeOf(c.Hash)) {
            return error.InvalidPart;
        }
        const bit = mesh.mask(msg.index);
        if (self.received & bit != 0) return error.RepeatPart;
        assert(msg.index < coding.n);
        assert(@popCount(bit) == 1);
        return bit;
    }

    pub fn may_send(self: *const View) Mask {
        if (self.block_done or self.stripe_done or self.dropped) return 0;
        assert(self.relays & ~self.announces == 0);
        assert(self.flagged & ~self.advertised == 0);
        return ~(self.sent | self.received | self.announces);
    }

    pub fn drop(self: *View, indices: u32, parts: u32) Error!void {
        if (!self.knows()) return error.UnknownBlock;
        if (indices > mesh.max_parts - self.dropped_indices) return error.DropLimit;
        if (parts > mesh.max_parts - self.dropped_parts) return error.DropLimit;
        self.dropped_indices += indices;
        self.dropped_parts += parts;
        self.dropped = true;
        assert(self.dropped_indices <= mesh.max_parts);
        assert(self.dropped_parts <= mesh.max_parts);
    }
};

pub const Views = struct {
    records: [wire.propagation_depth]View,
    count: u32,
    next: u32,

    pub fn clear(self: *Views) void {
        self.count = 0;
        self.next = 0;
        assert(self.count < self.records.len);
        assert(self.next == self.count);
    }

    pub fn find(self: *Views, id: c.Hash) ?*View {
        assert(self.count <= self.records.len);
        assert(self.next < self.records.len);
        for (self.records[0..self.count]) |*v| {
            if (mesh.same(v.id, id)) return v;
        }
        return null;
    }

    /// Only known metadata can allocate records. A control frame can race ahead
    /// on the other stream, but cannot evict a live data reservation.
    pub fn ensure(self: *Views, id: c.Hash) *View {
        if (self.find(id)) |v| return v;
        assert(self.next < self.records.len);
        const v = &self.records[self.next];
        v.* = .{ .id = id };
        self.next = (self.next + 1) % wire.propagation_depth;
        self.count = @min(wire.propagation_depth, self.count + 1);
        assert(self.count <= self.records.len);
        return v;
    }
};

comptime {
    assert(@sizeOf(View) <= 256);
    assert(@sizeOf(Views) <= 4096);
    assert(wire.propagation_depth == 16);
}
