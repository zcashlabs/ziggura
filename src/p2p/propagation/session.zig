//! One authenticated BPv1 stream pair. All clocks are explicit. Each pump has bounded
//! receive, pull and push work, including when a peer withholds transport credit.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const wire = @import("../../wire/root.zig").propagation.wire;
const bp = @import("block.zig");
const body = @import("../../wire/root.zig").propagation.body;
const channels = @import("channels.zig");
const peer = @import("peer.zig");
const wants = @import("wants.zig");
const mesh = @import("mesh.zig");
const streams = @import("../../quic/root.zig").streams;
const ledger = @import("../../state/root.zig").ledger;

pub const Error = mesh.Error || channels.Error || peer.Error || wants.Error || error{
    PeerClosed,
    ResponseTimeout,
    UnwantedPart,
    DuplicateHeaderMeta,
};
pub const Mesh = mesh.Mesh;
pub const Stats = mesh.Stats;
pub const max_peers = mesh.max_peers;
pub const capability = wire.capability;
pub const early_control_cap: u32 = 64;
const Mask = mesh.Mask;
const View = peer.View;
const Block = bp.Block;
const frame_turns = 8;
const push_grace_ms = 250;

/// One early `StripeDone` or `BlockDone` held until its block is admitted (Spec 07 §5.6 rule 3).
pub const EarlyControl = struct {
    block_id: c.Hash,
    stripe: ?u32,
};

/// 64-entry per-session control early-record buffer obeying Spec 07 §5.6 rule 3 eviction rules.
pub const EarlyControlBuffer = struct {
    items: [early_control_cap]EarlyControl = undefined,
    len: u32 = 0,

    pub fn clear(self: *EarlyControlBuffer) void {
        self.len = 0;
        assert(self.len == 0);
        assert(self.items.len == early_control_cap);
    }

    pub fn push_block_done(self: *EarlyControlBuffer, block_id: c.Hash) void {
        assert(self.len <= early_control_cap);
        var write_idx: u32 = 0;
        var i: u32 = 0;
        while (i < self.len) : (i += 1) {
            const entry = self.items[i];
            if (entry.stripe != null and mesh.same(entry.block_id, block_id)) continue;
            self.items[write_idx] = entry;
            write_idx += 1;
        }
        self.len = write_idx;
        if (self.len == early_control_cap) {
            const evict_idx = self.oldest_stripe_done() orelse 0;
            self.remove_at(evict_idx);
        }
        self.items[self.len] = .{ .block_id = block_id, .stripe = null };
        self.len += 1;
        assert(self.len <= early_control_cap);
    }

    pub fn push_stripe_done(self: *EarlyControlBuffer, block_id: c.Hash, stripe: u32) void {
        assert(self.len <= early_control_cap);
        if (self.len == early_control_cap) {
            const evict_idx = self.oldest_stripe_done() orelse return;
            self.remove_at(evict_idx);
        }
        self.items[self.len] = .{ .block_id = block_id, .stripe = stripe };
        self.len += 1;
        assert(self.len <= early_control_cap);
    }

    pub fn take_next(self: *EarlyControlBuffer, block_id: c.Hash) ?EarlyControl {
        assert(self.len <= early_control_cap);
        var i: u32 = 0;
        while (i < self.len) : (i += 1) {
            if (mesh.same(self.items[i].block_id, block_id)) {
                const entry = self.items[i];
                self.remove_at(i);
                assert(self.len < early_control_cap);
                return entry;
            }
        }
        return null;
    }

    fn oldest_stripe_done(self: *const EarlyControlBuffer) ?u32 {
        assert(self.len <= early_control_cap);
        var i: u32 = 0;
        while (i < self.len) : (i += 1) {
            if (self.items[i].stripe != null) return i;
        }
        assert(i == self.len);
        return null;
    }

    fn remove_at(self: *EarlyControlBuffer, idx: u32) void {
        assert(idx < self.len and self.len <= early_control_cap);
        var j: u32 = idx;
        while (j + 1 < self.len) : (j += 1) {
            self.items[j] = self.items[j + 1];
        }
        self.len -= 1;
        assert(self.len < early_control_cap);
    }
};

pub const Session = struct {
    pipe: channels.Channels,
    shared: *Mesh,
    slot: u32,
    remote: c.Hash,
    generation: u64,
    stats: Stats,
    views: peer.Views,
    client: wants.Client,
    server: wants.Server,
    end_pending: bool,
    early_control: EarlyControlBuffer,
    stall_strikes: u8,
    stall_since_ms: u64,
    pull_paused_until_ms: u64,
    next_work_ms: ?u64,
    grace: ?struct { id: c.Hash, until: u64 },

    pub fn init(
        self: *Session,
        shared: *Mesh,
        slot: u32,
        cfg: channels.Config,
        now_ms: u64,
    ) Error!void {
        assert(slot < max_peers);
        const publisher = &shared.publisher;
        assert(mesh.same(publisher.node_id, cfg.local_node_id));
        try self.pipe.init(cfg, now_ms);
        try shared.attach(slot, cfg.remote_node_id);
        self.shared = shared;
        self.slot = slot;
        self.remote = cfg.remote_node_id;
        self.stats = .{ .negotiated = true };
        self.reset();
        assert(self.generation == 0);
    }

    fn reset(self: *Session) void {
        const pipe = &self.pipe;
        self.generation = pipe.generation;
        if (self.shared.claim != null) self.shared.route.release(self.slot);
        self.views.clear();
        self.client.init();
        self.server.init();
        self.end_pending = false;
        self.early_control.clear();
        self.stall_strikes = 0;
        self.stall_since_ms = 0;
        self.pull_paused_until_ms = 0;
        self.next_work_ms = null;
        self.grace = null;
        assert(self.client.pending() == 0);
        assert(self.server.pending() == 0);
    }

    pub fn close(self: *Session) void {
        assert(self.slot < max_peers);
        self.pipe.close_local();
        self.shared.detach(self.slot);
        self.stats.active = false;
        assert(!self.pipe.is_active());
    }

    pub fn next_wake_ms(self: *const Session, now_ms: u64) ?u64 {
        assert(self.slot < max_peers);
        var next = self.pipe.next_wake_ms(now_ms);
        if (self.next_work_ms) |target| earlier(&next, target);
        if (self.stall_deadline_ms()) |d| earlier(&next, d);
        if (self.pull_paused_until_ms > now_ms) earlier(&next, self.pull_paused_until_ms);
        if (self.grace) |g| if (g.until > now_ms) earlier(&next, g.until);
        if (self.shared.claim) |claim| {
            earlier(&next, self.shared.route.next_wake());
            earlier(&next, claim.deadline_ms);
        }
        assert(self.client.pending() <= wire.max_wants_inflight);
        return @max(now_ms, next orelse return null);
    }

    /// Let the metadata lead the normal tip announcement by a bounded interval.
    /// No demand, an expired timer or a completed peer immediately releases the tip.
    pub fn defer_tip(self: *Session, head: *const ledger.State, now_ms: u64) bool {
        assert(self.slot < max_peers);
        const b = self.shared.offer(head);
        if (self.stats.active and b != null) {
            const id = b.?.id;
            if (self.grace == null or !mesh.same(id, self.grace.?.id)) {
                self.grace = .{ .id = id, .until = now_ms +| push_grace_ms };
            }
            const known = self.views.find(id);
            if (now_ms < self.grace.?.until and (known == null or !known.?.block_done)) {
                assert(self.pipe.is_active());
                return true;
            }
        }
        self.grace = null;
        return false;
    }

    pub fn pump(
        self: *Session,
        owner: anytype,
        mux: *streams.StreamMux,
        now_ms: u64,
        now: u32,
        allow: bool,
    ) Error!void {
        const pipe = &self.pipe;
        assert(self.stats.negotiated);
        const state = &owner.host.head;
        self.views.advance_top(state.chain.height);
        self.shared.expire(state, now_ms, &self.stats);
        self.sync_retired();
        self.next_work_ms = null;
        for (0..frame_turns) |_| {
            try self.pipe.pump(mux, now_ms);
            if (self.pipe.is_closed()) return error.PeerClosed;
            const connected = self.pipe.is_active();
            self.stats.active = connected;
            self.shared.peers[self.slot].?.ready = connected;
            if (!connected) return;
            if (self.generation != pipe.generation) self.reset();
            if (self.end_pending and self.pipe.can_send_data()) {
                self.server.pop();
                self.end_pending = false;
            }
            var progressed = false;
            if (self.pipe.next_control()) |msg| {
                try self.control(state, msg);
                self.pipe.consume_control();
                progressed = true;
            }
            if (self.pipe.next_data()) |msg| {
                try self.data(owner, &msg, now_ms, now, allow);
                self.pipe.consume_data();
                progressed = true;
            }
            if (self.check_stall(now_ms)) return error.ResponseTimeout;
            if (try self.queue(state, now_ms)) progressed = true;
            if (!progressed) return;
        }
        self.next_work_ms = now_ms;
        assert(self.pipe.is_active());
    }

    pub fn stall_deadline_ms(self: *const Session) ?u64 {
        assert(self.slot < max_peers);
        if (self.client.pending() == 0) return null;
        const deadline = self.stall_since_ms +| self.client.stall_duration_ms();
        assert(deadline >= self.stall_since_ms);
        return deadline;
    }

    /// Two-strike stall policy (Spec 07 §5.10): strike 1 pauses pulls for 30 s; strike 2 closes.
    pub fn check_stall(self: *Session, now_ms: u64) bool {
        assert(self.slot < max_peers);
        const deadline = self.stall_deadline_ms() orelse return false;
        if (now_ms < deadline) return false;
        self.stall_strikes +|= 1;
        if (self.stall_strikes == 1) {
            self.pull_paused_until_ms = now_ms +| wants.liveness_cooldown_ms;
            self.stall_since_ms = now_ms;
            if (self.shared.claim != null) self.shared.route.release(self.slot);
            assert(self.pull_paused_until_ms >= now_ms);
            return false;
        }
        assert(self.stall_strikes >= 2);
        return true;
    }

    fn sync_retired(self: *Session) void {
        assert(self.slot < max_peers);
        const rid = self.shared.retired orelse return;
        if (self.views.find_retired(rid) != null or self.views.is_dropped(rid)) return;
        self.views.retire(rid, self.shared.retired_height, self.shared.retired_parts);
        assert(self.views.retired_count <= peer.max_retired_records);
    }

    fn control(self: *Session, head: *const ledger.State, msg: wire.ControlMessage) Error!void {
        assert(self.pipe.is_active());
        switch (msg) {
            .want => |want| {
                const b = self.shared.find(head, want.block_id);
                const coding = if (b) |known| blk: {
                    const parts = &known.parts;
                    break :blk parts.coding;
                } else null;
                const old = b == null and
                    (self.views.find_retired(want.block_id) != null or
                        self.views.find(want.block_id) != null);
                try self.server.admit(want, coding, old);
                self.stats.requests_received +|= 1;
                assert(self.server.pending() > 0);
            },
            .block_done => |done| {
                if (self.views.find_retired(done.block_id) != null) return;
                const b = self.shared.find(head, done.block_id);
                const v = self.views.find(done.block_id);
                if (b == null or v == null or v.?.dropped) {
                    self.early_control.push_block_done(done.block_id);
                    return;
                }
                try v.?.done(null, b);
            },
            .stripe_done => |done| {
                if (self.views.find_retired(done.block_id) != null) return;
                const b = self.shared.find(head, done.block_id);
                const v = self.views.find(done.block_id);
                if (b == null or v == null or v.?.dropped) {
                    self.early_control.push_stripe_done(done.block_id, done.stripe);
                    return;
                }
                try v.?.done(done.stripe, b);
            },
        }
        assert(self.stats.negotiated);
    }

    fn replay_early_control(self: *Session, v: *View, current: ?*const Block) Error!void {
        assert(v.knows());
        var count: u32 = 0;
        while (count < early_control_cap) : (count += 1) {
            const entry = self.early_control.take_next(v.id) orelse break;
            try v.done(entry.stripe, current);
        }
        assert(count <= early_control_cap);
    }

    fn data(
        self: *Session,
        owner: anytype,
        msg: *const wire.DataMessage,
        now_ms: u64,
        now: u32,
        allow: bool,
    ) Error!void {
        assert(self.pipe.is_active());
        const shared = self.shared;
        switch (msg.*) {
            .header_meta => |*meta| try self.handle_header_meta(owner, meta, now_ms, now, allow),
            .have => |have| {
                if (try self.views.charge_retired(have.block_id, have.count, 0)) return;
                const b = shared.find(&owner.host.head, have.block_id) orelse {
                    return self.views.charge_dropped(have.block_id, have.count, 0);
                };
                const v = self.views.find(have.block_id) orelse return error.UnknownBlock;
                if (v.dropped) return self.views.charge_dropped(have.block_id, have.count, 0);
                const previous = v.pushes;
                try v.have(have, b, mesh.same(b.proposer, self.remote));
                const pushes = v.pushes & ~previous;
                if (pushes != 0) {
                    try shared.pushed(self.slot, b, pushes, have.flags.is_relay(), now_ms);
                }
            },
            .part => |*part| try self.receive(owner, part, now_ms, now),
            .want_end => |end| {
                try self.client.finish(end);
                self.stall_since_ms = if (self.client.pending() > 0) now_ms else 0;
                if (shared.claim != null) shared.route.finish(self.slot, end.want_id);
            },
        }
        assert(self.stats.negotiated);
    }

    fn handle_header_meta(
        self: *Session,
        owner: anytype,
        meta: *const wire.HeaderMetaView,
        now_ms: u64,
        now: u32,
        allow: bool,
    ) Error!void {
        assert(self.pipe.is_active());
        if (meta.header.len != 177) return error.WrongSolution;
        const id = c.sha256d(meta.header);
        if (self.views.find_retired(id)) |rec| {
            if (rec.header_received) return error.DuplicateHeaderMeta;
            rec.header_received = true;
            rec.header_crossed = true;
            return;
        }
        if (self.views.find(id)) |existing| {
            if (existing.header_received) return error.DuplicateHeaderMeta;
        }
        const status = try self.shared.admit(owner, meta, now_ms, now, allow, &self.stats);
        self.views.advance_top(owner.host.head.chain.height);
        self.sync_retired();
        const v = self.views.ensure(id);
        v.header_received = true;
        if (status == .deferred or status == .fallback) {
            v.dropped = true;
            self.views.mark_dropped(id);
        } else {
            try self.replay_early_control(v, self.shared.find(&owner.host.head, id));
        }
        assert(v.knows());
    }

    fn receive(
        self: *Session,
        owner: anytype,
        p: *const wire.PartView,
        now_ms: u64,
        now: u32,
    ) Error!void {
        if (try self.views.charge_retired(p.block_id, 0, 1)) return;
        const b = self.shared.find(&owner.host.head, p.block_id) orelse {
            return self.views.charge_dropped(p.block_id, 0, 1);
        };
        const v = self.views.find(p.block_id) orelse return error.UnknownBlock;
        const parts = &b.parts;
        if (v.dropped) return self.views.charge_dropped(p.block_id, 0, 1);
        const bit = try v.validate(p, b);
        const pushed = (v.pushes & bit) != 0;
        try self.client.attribute(p.block_id, p.index, pushed);
        if (!pushed) self.stall_since_ms = now_ms;
        assert(v.received & bit == 0);
        if (b.phase == .assembled) {
            // Ordered push traffic can cross a BlockDone. Check late proofs as well.
            try @import("../../wire/root.zig").propagation.tree.verify_part(
                parts.coding,
                parts.root,
                p.index,
                p.payload,
                std.mem.bytesAsSlice(c.Hash, p.siblings.bytes),
            );
            self.stats.parts_received +|= 1;
        } else {
            const result = try self.shared.receive(owner, p, now_ms, now, &self.stats);
            self.views.advance_top(owner.host.head.chain.height);
            if (result == .fallback) {
                v.dropped = true;
                self.views.mark_dropped(p.block_id);
                self.sync_retired();
            }
        }
        v.received |= bit;
        assert(v.knows());
    }

    fn queue(self: *Session, state: *const ledger.State, now: u64) Error!bool {
        const pipe = &self.pipe;
        assert(pipe.is_active());
        const offer = self.shared.offer(state);
        if (offer) |b| {
            const v = self.views.ensure(b.id);
            if (!v.knows() and pipe.can_send_data()) {
                const meta = try b.metadata();
                try pipe.send_header_meta(&meta);
                v.header_sent = true;
                try self.replay_early_control(v, b);
                self.stats.headers_sent +|= 1;
                return true;
            }
            if (v.knows() and !v.done_sent and pipe.can_send_control()) {
                try pipe.send_block_done(.{ .block_id = b.id });
                v.done_sent = true;
                return true;
            }
        }
        if (pipe.can_send_control() and try self.pull(now)) return true;
        if (!pipe.can_send_data()) return false;
        if (self.server.front()) |request| {
            try self.respond(state, request);
            return true;
        }
        const b = offer orelse return false;
        const v = self.views.find(b.id).?;
        if (!v.done_sent or v.block_done or v.stripe_done) return false;
        assert(v.knows());
        return self.push(b, v);
    }

    fn pull(self: *Session, now: u64) Error!bool {
        if (now < self.pull_paused_until_ms) return false;
        const claim = self.shared.claim orelse return false;
        const b = self.shared.pending().?;
        const parts = &b.parts;
        const v = self.views.find(b.id) orelse return false;
        const room = wants.pull_window_parts -| self.client.outstanding_parts();
        if (v.dropped or !v.knows() or
            self.client.pending() >= wire.max_wants_inflight or room == 0)
        {
            return false;
        }
        const coding = parts.coding;
        const route = &self.shared.route;
        const repair = route.round != 0 and (v.block_done or v.stripe_done);
        if (!repair and mesh.same(b.proposer, self.remote)) return false;
        const available = if (repair) mesh.all(coding.n) else v.announces & ~v.pushes;
        const flags = route.select(self.slot, coding.k, claim.received, available & ~v.requested);
        if (flags == 0) return false;
        var request = wire.WantBitmap.empty;
        var selected: Mask = 0;
        var rest = flags;
        var taken: u32 = 0;
        while (rest != 0 and taken < room) : (taken += 1) {
            const slot: u32 = @ctz(rest);
            rest &= rest - 1;
            const marked = request.set(slot);
            assert(marked);
            selected |= mesh.mask(slot);
        }
        assert(request.count() <= coding.k - parts.count);
        const want = try self.client.reserve(b.id, coding, 0, request, now);
        if (self.client.pending() == 1) self.stall_since_ms = now;
        try self.pipe.send_want(want);
        route.reserve(self.slot, want.want_id, selected, now);
        v.requested |= selected;
        self.stats.requests_sent +|= 1;
        return true;
    }

    fn respond(self: *Session, state: *const ledger.State, request: *wants.Request) Error!void {
        assert(self.pipe.can_send_data());
        assert(!self.end_pending);
        const id = request.want.block_id;
        if (self.shared.find(state, id)) |b| {
            const parts = &b.parts;
            if (self.views.find(id)) |v| {
                while (request.next()) |index| {
                    if (v.may_send() & mesh.mask(index) == 0) continue;
                    if (parts.state != .ready and !parts.present[index]) continue;
                    try self.send_part(b, v, index);
                    request.sent_one();
                    return;
                }
            }
        }
        try self.pipe.send_want_end(request.end());
        self.end_pending = true;
    }

    fn send_part(self: *Session, b: *const Block, v: *View, index: u32) Error!void {
        assert(v.may_send() & mesh.mask(index) != 0);
        assert(mesh.same(b.id, v.id));
        var proof: body.Proof = undefined;
        const p = try b.part(index, &proof);
        try self.pipe.send_part(&p);
        v.sent |= mesh.mask(index);
        self.stats.parts_sent +|= 1;
    }

    fn push(self: *Session, b: *const Block, v: *View) Error!bool {
        const parts = &b.parts;
        assert(v.knows() and v.done_sent);
        assert(b.phase == .assembled);
        const coding = parts.coding;
        if (coding.n == 0 or mesh.same(b.proposer, self.remote)) return false;
        const available = if (parts.state == .ready) mesh.all(coding.n) else mesh.all(coding.k);
        const eligible = v.may_send() & available;
        const pending = eligible & v.flagged;
        if (pending != 0) {
            try self.send_part(b, v, @ctz(pending));
            return true;
        }
        const fresh = eligible & ~v.advertised;
        if (fresh == 0) return false;
        inline for (.{ .relay, .cover, .direct }) |kind| {
            const send = fresh & try self.shared.actions(self.slot, b, kind);
            const flags: wire.HaveFlags = if (kind == .relay) .relay else .push;
            if (send != 0) {
                try self.advertise(b, v, send, flags);
                return true;
            }
        }
        if (self.shared.originated(b)) return false;
        try self.advertise(b, v, fresh, .plain);
        return true;
    }

    fn advertise(
        self: *Session,
        b: *const Block,
        v: *View,
        set: Mask,
        flags: wire.HaveFlags,
    ) Error!void {
        const parts = &b.parts;
        var indices: [mesh.max_parts]u32 = undefined;
        var count: u32 = 0;
        var rest = set;
        while (rest != 0) : (rest &= rest - 1) {
            indices[count] = @ctz(rest);
            count += 1;
        }
        assert(count > 0 and count <= parts.coding.n);
        assert(v.advertised & set == 0);
        try self.pipe.send_have(.{
            .block_id = b.id,
            .flags = flags,
            .form = wire.HaveForm.smaller(parts.coding.n, count),
            .indices = indices[0..count],
        });
        v.advertised |= set;
        if (flags.is_push()) v.flagged |= set;
    }
};

fn earlier(best: *?u64, target: u64) void {
    const old = best.*;
    best.* = @min(best.* orelse target, target);
    assert(best.*.? <= target);
    assert(old == null or best.*.? <= old.?);
}

comptime {
    assert(@sizeOf(Session) <= 5 * 1024 * 1024);
    assert(frame_turns <= mesh.max_parts);
}
