//! Shared, single-owner BPv1 state for the private daemon. Keep at most one claim on
//! the next height and the last confirmed block for repair. Header and block sync own
//! all other heights, including unknown parents, simultaneous forks and catch-up.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const bp = @import("block.zig");
const profile = @import("../../wire/root.zig").propagation.profile;
const wire = @import("../../wire/root.zig").propagation.wire;
const seeds = @import("seeds.zig");
const ledger = @import("../../state/root.zig").ledger;

const route = @import("route.zig");
pub const max_peers = route.max_peers;
pub const max_parts = route.max_parts;
pub const Mask = route.Mask;
pub const mask = route.mask;
pub const all = route.all;
pub const Error = bp.Error || seeds.Error || error{
    NoClaim,
    RecoveryRequired,
    DuplicatePeer,
    WrongNetwork,
    InvalidRelayClaim,
};

pub const Stats = struct {
    active: bool = false,
    negotiated: bool = false,
    headers_sent: u64 = 0,
    headers_received: u64 = 0,
    parts_sent: u64 = 0,
    parts_received: u64 = 0,
    recovered: u64 = 0,
    accepted: u64 = 0,
    fallbacks: u64 = 0,
    requests_sent: u64 = 0,
    requests_received: u64 = 0,
};

pub fn same(a: c.Hash, b: c.Hash) bool {
    assert(a.len == 32);
    assert(b.len == 32);
    return std.mem.eql(u8, &a, &b);
}

const Connection = struct {
    remote: c.Hash,
    ready: bool = false,
    seed_slot: ?u32 = null,
};

const Claim = struct {
    side: u1,
    parent: c.Hash,
    deadline_ms: u64,
    received: Mask = 0,
    relay: Mask = 0,
};

pub const Admission = enum { admitted, known, deferred, fallback, accepted };
pub const Mesh = struct {
    publisher: bp.Publisher,
    blocks: [2]bp.Block,
    peers: [max_peers]?Connection,
    claim: ?Claim,
    route: route.Route,
    held: ?u1,
    held_relay: Mask,
    planned: ?c.Hash,
    plan: seeds.Plan,
    retired: ?c.Hash,
    retired_height: u32 = 0,
    retired_parts: u32 = 0,

    pub fn init(self: *Mesh, node: c.Hash) void {
        self.publisher.init(node);
        const blocks = &self.blocks;
        for (blocks) |*b| b.init();
        self.peers = @splat(null);
        self.claim = null;
        self.held = null;
        self.held_relay = 0;
        self.planned = null;
        self.retired = null;
        self.retired_height = 0;
        self.retired_parts = 0;
        const first = &blocks[0];
        const second = &blocks[1];
        assert(first.phase == .idle);
        assert(second.phase == .idle);
    }

    pub fn attach(self: *Mesh, slot: u32, remote: c.Hash) Error!void {
        assert(slot < max_peers);
        const publisher = &self.publisher;
        assert(!same(publisher.node_id, remote));
        if (self.peers[slot] != null) return error.DuplicatePeer;
        for (&self.peers) |*peer| {
            if (peer.*) |*p| if (same(p.remote, remote)) return error.DuplicatePeer;
        }
        self.peers[slot] = .{ .remote = remote };
    }

    pub fn detach(self: *Mesh, slot: u32) void {
        assert(slot < max_peers);
        if (self.claim != null) self.route.release(slot);
        self.peers[slot] = null;
        assert(self.peers[slot] == null);
    }

    /// The plan is frozen when the first link observes the newly committed tip.
    /// Slots are invalidated on disconnect and never inherited by a replacement peer.
    fn plan_tip(self: *Mesh, block: *const bp.Block) Error!void {
        const parts = &block.parts;
        if (self.planned) |id| if (same(id, block.id)) return;
        var ids: [max_peers]c.Hash = undefined;
        var count: u32 = 0;
        for (&self.peers) |*peer| {
            if (peer.*) |*p| {
                p.seed_slot = null;
                if (!p.ready) continue;
                ids[count] = p.remote;
                p.seed_slot = count;
                count += 1;
            }
        }
        assert(count <= max_peers);
        if (count == 0) return;
        try self.plan.init(parts.coding, block.id, ids[0..count]);
        self.planned = block.id;
        assert(self.plan.peer_count == count);
    }

    /// The coinbase names a proposer. Only our own published slots own a seed plan.
    pub fn originated(self: *const Mesh, b: *const bp.Block) bool {
        const publisher = &self.publisher;
        const slots = &publisher.slots;
        const local = b == &slots[0] or b == &slots[1];
        assert(b.phase == .assembled);
        assert(!local or same(b.proposer, publisher.node_id));
        return local;
    }

    pub fn actions(
        self: *Mesh,
        slot: u32,
        block: *const bp.Block,
        kind: seeds.Action,
    ) Error!Mask {
        const parts = &block.parts;
        assert(slot < max_peers);
        assert(block.phase == .assembled);
        const peer = self.peers[slot] orelse return 0;
        if (!peer.ready) return 0;
        if (!self.originated(block)) {
            if (kind != .cover or same(peer.remote, block.proposer)) return 0;
            const held = self.held orelse return 0;
            const blocks = &self.blocks;
            if (&blocks[held] != block) return 0;
            return self.held_relay;
        }
        try self.plan_tip(block);
        const index = self.peers[slot].?.seed_slot orelse return 0;
        var result: Mask = 0;
        for (0..parts.coding.n) |i| {
            const j: u32 = @intCast(i);
            if (self.plan.action(index, j) == kind) result |= mask(j);
        }
        assert((result & ~all(parts.coding.n)) == 0);
        return result;
    }

    pub fn offer(self: *const Mesh, state: *const ledger.State) ?*const bp.Block {
        if (self.publisher.current(state)) |local| return local;
        const side = self.held orelse return null;
        const blocks = &self.blocks;
        const b = &blocks[side];
        if (!same(b.id, state.chain.tip)) return null;
        assert(b.phase == .assembled);
        assert(b.height == state.chain.height);
        return b;
    }

    pub fn pending(self: *Mesh) ?*bp.Block {
        const claim = self.claim orelse return null;
        const blocks = &self.blocks;
        assert(self.held != claim.side);
        const active = &blocks[claim.side];
        assert(active.phase != .idle);
        return active;
    }

    pub fn find(self: *Mesh, state: *const ledger.State, id: c.Hash) ?*const bp.Block {
        if (self.pending()) |b| {
            assert(self.claim != null);
            if (same(b.id, id)) return b;
        }
        const current = self.offer(state) orelse return null;
        assert(current.phase == .assembled);
        if (same(current.id, id)) return current;
        return null;
    }

    fn fallback(self: *Mesh, stats: *Stats) void {
        const b = self.pending().?;
        const parts = &b.parts;
        assert(self.claim != null);
        self.retired = b.id;
        self.retired_height = b.height;
        self.retired_parts = parts.coding.n;
        b.clear();
        self.claim = null;
        stats.fallbacks +|= 1;
        assert(self.pending() == null);
    }

    pub fn expire(self: *Mesh, state: *const ledger.State, now_ms: u64, stats: *Stats) void {
        const claim = self.claim orelse return;
        self.route.advance(now_ms);
        assert(self.held != claim.side);
        if (now_ms >= claim.deadline_ms or !same(claim.parent, state.chain.tip)) {
            self.fallback(stats);
        }
        assert(self.claim == null or now_ms < claim.deadline_ms);
    }

    /// Peers do not get to extend a live deadline by replaying the metadata.
    pub fn admit(
        self: *Mesh,
        owner: anytype,
        meta: *const wire.HeaderMetaView,
        now_ms: u64,
        now: u32,
        allow: bool,
        stats: *Stats,
    ) Error!Admission {
        const state = &owner.host.head;
        if (!state.modern or state.chain.network != .regtest) return error.WrongNetwork;
        self.expire(state, now_ms, stats);
        if (meta.header.len != 177) return error.WrongSolution;
        try profile.Profile.w2.validate_coding(
            meta.coding,
            meta.header.len,
            meta.binding.coinbase.len,
        );
        const id = c.sha256d(meta.header);
        stats.headers_received +|= 1;
        if (self.find(state, id) != null) return .known;
        if (self.retired) |retired| if (same(retired, id)) return .deferred;
        if (!allow or self.claim != null or
            !std.mem.eql(u8, meta.header[4..36], &state.chain.tip))
        {
            return .deferred;
        }
        const blocks = &self.blocks;
        const side: u1 = if (self.held) |h| h ^ 1 else 0;
        const b = &blocks[side];
        try b.admit(state, meta, now);
        assert(same(id, b.id));
        assert(b.height == state.chain.height + 1);
        // Keep the reservation finite even on a silent peer. Larger bodies have
        // extra time at the unmeasured path rate of 100,000 bytes per second.
        self.claim = .{
            .side = side,
            .parent = state.chain.tip,
            .deadline_ms = now_ms +| 2_000 +| (meta.coding.body_bytes / 100),
        };
        self.route.init(meta.coding.part_bytes, now_ms);
        if (b.phase == .assembled) return self.publish(owner, now, stats);
        return .admitted;
    }

    /// A relay flag belongs to the index. The verified bytes can come from
    /// another holder, or from the successful re-encode of this stripe.
    pub fn pushed(
        self: *Mesh,
        slot: u32,
        b: *const bp.Block,
        indices: Mask,
        relay: bool,
        now_ms: u64,
    ) Error!void {
        const parts = &b.parts;
        const coding = parts.coding;
        assert(indices != 0 and indices & ~all(coding.n) == 0);
        const remote = (self.peers[slot] orelse return error.InvalidRelayClaim).remote;
        const pending_block = self.pending() == b;
        const relays = if (pending_block) &self.claim.?.relay else blk: {
            const side = self.held orelse return;
            const blocks = &self.blocks;
            if (&blocks[side] != b) return;
            break :blk &self.held_relay;
        };
        if (relay) {
            if (!same(remote, b.proposer)) return error.InvalidRelayClaim;
            if (@popCount(relays.* | indices) > coding.n - coding.k) {
                return error.InvalidRelayClaim;
            }
            relays.* |= indices;
        }
        if (pending_block) self.route.expect_push(slot, indices & ~self.claim.?.received, now_ms);
        assert(@popCount(relays.*) <= coding.n - coding.k);
    }

    pub fn receive(
        self: *Mesh,
        owner: anytype,
        part: *const wire.PartView,
        now_ms: u64,
        now: u32,
        stats: *Stats,
    ) Error!Admission {
        const b = self.pending() orelse return error.NoClaim;
        const parts = &b.parts;
        assert(b.phase == .receiving);
        const result = b.accept(part) catch |err| {
            // A valid part proof can expose a bad codeword or a body/header mismatch.
            // Retire that claim and leave the ordinary sync path intact.
            if (b.phase != .failed) return err;
            self.fallback(stats);
            return .fallback;
        };
        const claim = &self.claim.?;
        stats.parts_received +|= 1;
        claim.received |= mask(part.index);
        if (result != .duplicate) self.route.received(part.index, now_ms);
        assert(@popCount(claim.received) == parts.count);
        if (result != .complete) return .admitted;
        return self.publish(owner, now, stats);
    }

    fn publish(self: *Mesh, owner: anytype, now: u32, stats: *Stats) Error!Admission {
        const b = self.pending().?;
        const parts = &b.parts;
        const raw = b.raw().?;
        const claim = self.claim.?;
        const head = &owner.host.head;
        assert(b.phase == .assembled);
        assert(self.held != claim.side);
        if (!same(claim.parent, head.chain.tip)) {
            self.fallback(stats);
            return .fallback;
        }
        owner.accept(raw, now) catch |err| {
            if (owner.host.stopped or err == error.RecoveryRequired) return error.RecoveryRequired;
            self.fallback(stats);
            return .fallback;
        };
        assert(same(b.id, head.chain.tip));
        assert(b.height == head.chain.height);
        self.held = claim.side;
        self.held_relay = claim.relay;
        self.claim = null;
        stats.accepted +|= 1;
        if (parts.sources < parts.coding.k) stats.recovered +|= 1;
        return .accepted;
    }
};

comptime {
    assert(max_peers <= seeds.max_peers);
    assert(max_parts < @bitSizeOf(Mask));
    assert(@sizeOf(Mesh) <= 20 * 1024 * 1024);
}
