//! Connection-local send-once and receive-once state for a bounded set of BPv1 offers.
//! Each QUIC stream pair owns its records. No flag grants credit to another peer.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const wire = @import("../../wire/root.zig").propagation.wire;
const mesh = @import("mesh.zig");
const Block = @import("block.zig").Block;
pub const Mask = mesh.Mask;

/// Shared dropped-metadata allowance cap (`4 * 86 = 344` parts/indices, Spec 07 §5.7).
pub const dropped_allowance_cap: u32 = 4 * mesh.max_parts;
/// Per-height allowance refill step (`+86` per height advance, Spec 07 §5.7).
pub const dropped_allowance_step: u32 = mesh.max_parts;
/// Retired block record lifetime window (`top <= height + 32`, Spec 07 §5.7).
pub const retired_window_heights: u32 = 32;
/// Bounded retired block counter records retained per session.
pub const max_retired_records: u32 = 32;
/// Bounded dropped-metadata block marks retained per session (Spec 07 §8).
pub const max_dropped_marks: u32 = 64;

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

pub const RetiredRecord = struct {
    id: c.Hash,
    height: u32,
    remaining_parts: u32,
    remaining_indices: u32,
    header_received: bool,
    header_crossed: bool,
};

pub const Views = struct {
    records: [wire.propagation_depth]View,
    count: u32,
    next: u32,
    top_height: u32 = 0,
    dropped_parts_allowance: u32 = dropped_allowance_cap,
    dropped_indices_allowance: u32 = dropped_allowance_cap,
    retired: [max_retired_records]RetiredRecord = undefined,
    retired_count: u32 = 0,
    dropped_marks: [max_dropped_marks]c.Hash = undefined,
    dropped_mark_count: u32 = 0,
    dropped_mark_next: u32 = 0,

    pub fn clear(self: *Views) void {
        self.count = 0;
        self.next = 0;
        self.top_height = 0;
        self.dropped_parts_allowance = dropped_allowance_cap;
        self.dropped_indices_allowance = dropped_allowance_cap;
        self.retired_count = 0;
        self.dropped_mark_count = 0;
        self.dropped_mark_next = 0;
        assert(self.count < self.records.len);
        assert(self.dropped_parts_allowance == dropped_allowance_cap);
    }

    pub fn find(self: *Views, id: c.Hash) ?*View {
        assert(self.count <= self.records.len);
        assert(self.next < self.records.len);
        for (self.records[0..self.count]) |*v| {
            if (mesh.same(v.id, id)) return v;
        }
        return null;
    }

    pub fn find_const(self: *const Views, id: c.Hash) ?*const View {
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

    /// Advances monotonic `top_height`, refilling the shared dropped-metadata allowances by
    /// `+86` per height up to `344` and expiring retired records past `top > height + 32`.
    pub fn advance_top(self: *Views, height: u32) void {
        assert(self.dropped_parts_allowance <= dropped_allowance_cap);
        assert(self.dropped_indices_allowance <= dropped_allowance_cap);
        if (height <= self.top_height) return;
        const delta: u64 = height - self.top_height;
        self.top_height = height;
        const gain: u32 = @intCast(@min(
            delta *| dropped_allowance_step,
            dropped_allowance_cap,
        ));
        self.dropped_parts_allowance = @min(
            dropped_allowance_cap,
            self.dropped_parts_allowance + gain,
        );
        self.dropped_indices_allowance = @min(
            dropped_allowance_cap,
            self.dropped_indices_allowance + gain,
        );
        self.prune_retired();
        assert(self.dropped_parts_allowance <= dropped_allowance_cap);
        assert(self.dropped_indices_allowance <= dropped_allowance_cap);
    }

    /// Records `id` in the 64-entry dropped-metadata mark ring (Spec 07 §5.7/§8).
    pub fn mark_dropped(self: *Views, id: c.Hash) void {
        assert(self.dropped_mark_count <= max_dropped_marks);
        assert(self.dropped_mark_next < max_dropped_marks);
        for (self.dropped_marks[0..self.dropped_mark_count]) |mark| {
            if (mesh.same(mark, id)) return;
        }
        self.dropped_marks[self.dropped_mark_next] = id;
        self.dropped_mark_next = (self.dropped_mark_next + 1) % max_dropped_marks;
        self.dropped_mark_count = @min(max_dropped_marks, self.dropped_mark_count + 1);
        assert(self.dropped_mark_count <= max_dropped_marks);
    }

    /// Returns whether `id` has a dropped-metadata mark on this session.
    pub fn is_dropped(self: *const Views, id: c.Hash) bool {
        assert(self.dropped_mark_count <= max_dropped_marks);
        for (self.dropped_marks[0..self.dropped_mark_count]) |mark| {
            if (mesh.same(mark, id)) return true;
        }
        if (self.find_const(id)) |v| return v.dropped;
        assert(self.count <= self.records.len);
        return false;
    }

    /// Retires `id` at `height` with `total_parts`, initializing per-block remaining part/index
    /// counters from the current `View` (or `total_parts` if unadmitted) for `top <= height + 32`.
    pub fn retire(self: *Views, id: c.Hash, height: u32, total_parts: u32) void {
        assert(self.retired_count <= max_retired_records);
        if (self.find_retired(id) != null) return;
        var rem_parts = total_parts;
        var rem_indices = total_parts;
        var header_received = false;
        var header_crossed = false;
        if (self.find(id)) |v| {
            rem_parts = total_parts -| @as(u32, @popCount(v.received));
            rem_indices = total_parts -| @as(u32, @popCount(v.announces));
            header_received = v.header_received;
            header_crossed = v.knows();
        }
        if (self.top_height > height +| retired_window_heights) {
            if (header_crossed) self.mark_dropped(id);
            assert(self.retired_count <= max_retired_records);
            return;
        }
        if (self.retired_count == max_retired_records) {
            const evicted = self.retired[0];
            var i: u32 = 0;
            while (i + 1 < self.retired_count) : (i += 1) {
                self.retired[i] = self.retired[i + 1];
            }
            self.retired_count -= 1;
            if (evicted.header_crossed) self.mark_dropped(evicted.id);
        }
        self.retired[self.retired_count] = .{
            .id = id,
            .height = height,
            .remaining_parts = rem_parts,
            .remaining_indices = rem_indices,
            .header_received = header_received,
            .header_crossed = header_crossed,
        };
        self.retired_count += 1;
        assert(self.retired_count <= max_retired_records);
    }

    pub fn find_retired(self: *Views, id: c.Hash) ?*RetiredRecord {
        assert(self.retired_count <= max_retired_records);
        for (self.retired[0..self.retired_count]) |*rec| {
            if (mesh.same(rec.id, id)) return rec;
        }
        assert(self.count <= self.records.len);
        return null;
    }

    /// Charges `indices`/`parts` against a retired block's counters (`Row15RetiredCounterExhausted`
    /// on exhaustion). Returns `false` if `id` is not currently retired.
    pub fn charge_retired(self: *Views, id: c.Hash, indices: u32, parts: u32) Error!bool {
        assert(self.retired_count <= max_retired_records);
        const rec = self.find_retired(id) orelse return false;
        if (indices > rec.remaining_indices or parts > rec.remaining_parts) {
            return error.DropLimit;
        }
        rec.remaining_indices -= indices;
        rec.remaining_parts -= parts;
        assert(self.top_height <= rec.height +| retired_window_heights);
        return true;
    }

    /// Charges `indices`/`parts` against the session's shared 344-unit dropped-metadata allowance.
    /// Fails closed with `UnknownBlock` (`Row21DataBeforeHeaderMeta`) if metadata never crossed.
    pub fn charge_dropped(self: *Views, id: c.Hash, indices: u32, parts: u32) Error!void {
        assert(self.dropped_parts_allowance <= dropped_allowance_cap);
        assert(self.dropped_indices_allowance <= dropped_allowance_cap);
        const maybe_v = self.find(id);
        const known = self.is_dropped(id) or (maybe_v != null and maybe_v.?.knows());
        if (!known) return error.UnknownBlock;
        if (indices > self.dropped_indices_allowance or parts > self.dropped_parts_allowance) {
            return error.DropLimit;
        }
        self.dropped_indices_allowance -= indices;
        self.dropped_parts_allowance -= parts;
        if (maybe_v) |v| v.dropped = true;
        self.mark_dropped(id);
        assert(self.dropped_parts_allowance <= dropped_allowance_cap);
        assert(self.dropped_indices_allowance <= dropped_allowance_cap);
    }

    fn prune_retired(self: *Views) void {
        assert(self.retired_count <= max_retired_records);
        var write_idx: u32 = 0;
        var i: u32 = 0;
        while (i < self.retired_count) : (i += 1) {
            const rec = self.retired[i];
            if (self.top_height > rec.height +| retired_window_heights) {
                if (rec.header_crossed) self.mark_dropped(rec.id);
            } else {
                self.retired[write_idx] = rec;
                write_idx += 1;
            }
        }
        self.retired_count = write_idx;
        assert(self.retired_count <= max_retired_records);
    }
};

comptime {
    assert(@sizeOf(View) <= 256);
    assert(@sizeOf(Views) <= 8192);
    assert(wire.propagation_depth == 16);
    assert(dropped_allowance_cap == 344);
    assert(dropped_allowance_step == 86);
    assert(retired_window_heights == 32);
}
