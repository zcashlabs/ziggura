//! Deterministic bounded W2 single-stripe BPv1 proposer seed planner (no-timing-estimates mode).
//!
//! Computes per-peer, per-part proposer seed actions (`.relay`, `.cover`, `.direct`, `.none`)
//! for up to 16 authenticated peers without sockets, wire encoding, or live RTT/bandwidth
//! measurements.
//!
//! Explicit scope & timing limitation:
//! - Targets canonical W2 single-stripe blocks (`stripes <= 1`, `body_bytes <= 2_000_000`,
//!   `n <= 86`) in the **no-timing-estimates** regime (equivalent to stock `PeerPaths::default()`:
//!   uniform `min_rtt = 0`, `rate_in = rate_out = 100_000 B/s`). Under uniform unmeasured paths,
//!   every peer passes `SLOW_X = 2` eligibility, and arrival comparisons reduce exactly to
//!   byte-weighted nanosecond durations (`10_000 ns/byte`).
//! - Peers are sorted canonically by 32-byte `NodeId` and deterministically rotated by
//!   `block_id` (`u64_le(block_id[0..8]) % peers.len`) so plans are invariant to input slice order
//!   while rotating tie-breaks and remainder parts across blocks. Setting `block_id = [0; 32]`
//!   (or `options.rotate_by_block = false`) reproduces literal stock lex-order tie-breaking.
//!
//! Provenance and license attribution:
//! - Three-deal proposer seed policy (deal-1 relay cap `min(n - k, ceil(real / eligible))` with
//!   push-only overflow for `< ceil(real / (n - k))` peers, deal-2 single-neighbour-loss cover
//!   `bpv1-67`, deal-3 idle direct copies ordered latest `push_arrival` first, and optional
//!   `source_first_push`) and default unmeasured rate (`100_000 B/s`) derived from stock Zakura
//!   (`docs/specs/bpv1.md` §7, `zakura-network/src/zakura/bpv1/{proposer,paths}.rs`;
//!   MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const profile = @import("../../wire/root.zig").propagation.profile;

/// Maximum proposer neighbours supported by one bounded `Plan`.
pub const max_peers: usize = 16;
/// Maximum coded parts per W2 single-stripe block (`64 + ceil(64 / 3) = 86`).
pub const max_parts: usize = profile.w2_max_n;
/// Stock unmeasured bandwidth fallback (`DEFAULT_UNMEASURED_RATE_BPS = 100_000 B/s`).
pub const default_unmeasured_rate_bps: u64 = 100_000;
/// Exact nanoseconds per byte at `100_000 B/s` (`1_000_000_000 / 100_000 = 10_000`).
pub const ns_per_unmeasured_byte: u64 = 1_000_000_000 / default_unmeasured_rate_bps;

comptime {
    assert(max_peers == 16);
    assert(max_parts == 86);
    assert(max_parts <= 128);
    assert(default_unmeasured_rate_bps == 100_000);
    assert(ns_per_unmeasured_byte == 10_000);
    assert(@sizeOf(Plan) < 2_048);
}

/// Explicit fail-closed error set for proposer seed planning.
pub const Error = error{
    DuplicatePeer,
    InvalidCoding,
    TooManyPeers,
};

/// Per-peer, per-part proposer transmission action.
pub const Action = enum(u8) {
    /// Do not seed this part to this peer.
    none = 0,
    /// Deal-1 pushed seed: send behind `Have(Push | Relay)` so the neighbour relays it onward.
    relay = 1,
    /// Deal-1 cap-overflow or deal-2 cover copy: send behind `Have(Push)` only (no relay flag).
    cover = 2,
    /// Deal-3 idle direct copy: send later behind `Have(Push)` only while the link is idle.
    direct = 3,
};

/// Optional policy knobs (defaults enable full stock 3-deal planning with block rotation).
pub const Options = struct {
    direct_copies: bool = true,
    source_first_push: bool = false,
    rotate_by_block: bool = true,
};

/// Summary counts of planned actions for one peer.
pub const PeerCounts = struct {
    relay: u8 = 0,
    cover: u8 = 0,
    direct: u8 = 0,
    total: u8 = 0,
};

const PeerSlot = struct {
    id: [32]u8,
    input_index: u8,
};

const Share = struct {
    input_index: u8 = 0,
    bytes: u64 = 0,
    pushed_bytes: u64 = 0,
    held_bits: u128 = 0,
    held_count: u8 = 0,
    pushed_count: u8 = 0,

    fn give(self: *Share, index: u32, wire_bytes: u64, pushed: bool) void {
        assert(index < max_parts);
        const bit: u128 = @as(u128, 1) << @intCast(index);
        assert((self.held_bits & bit) == 0);
        self.held_bits |= bit;
        self.held_count += 1;
        self.bytes +|= wire_bytes;
        if (pushed) {
            self.pushed_count += 1;
            self.pushed_bytes +|= wire_bytes;
        }
    }
};

const Scratch = struct {
    shares: [max_peers]Share = [_]Share{.{}} ** max_peers,
    pushed_by: [max_parts]u8 = [_]u8{no_holder} ** max_parts,
    pushed_through: [max_parts]u64 = [_]u64{0} ** max_parts,
    wire_lens: [max_parts]u64 = [_]u64{0} ** max_parts,
    peer_count: u8 = 0,
    part_count: u8 = 0,
};

const no_holder: u8 = 0xff;

/// Bounded deterministic proposer seed plan indexed by original caller `peer_index` and wire
/// `part_index`. Compact (`< 2 KiB`) with zero heap allocation.
pub const Plan = struct {
    coding: profile.Coding = undefined,
    peer_count: u8 = 0,
    part_count: u8 = 0,
    relay_cap: u8 = 0,
    rotation: u8 = 0,
    direct_order_len: u8 = 0,
    direct_order: [max_parts]u8 = [_]u8{0} ** max_parts,
    peer_relay: [max_peers]u8 = [_]u8{0} ** max_peers,
    peer_cover: [max_peers]u8 = [_]u8{0} ** max_peers,
    peer_direct: [max_peers]u8 = [_]u8{0} ** max_peers,
    actions: [max_peers][max_parts]Action = [_][max_parts]Action{[_]Action{.none} ** max_parts} **
        max_peers,

    /// Builds a proposer seed plan using stock default policy (`direct_copies = true`,
    /// `source_first_push = false`, `rotate_by_block = true`).
    pub fn build(
        coding: profile.Coding,
        block_id: [32]u8,
        peers: []const [32]u8,
    ) Error!Plan {
        var plan: Plan = undefined;
        try plan.init(coding, block_id, peers);
        assert(plan.peer_count == peers.len);
        assert(plan.part_count == (coding.total_parts() orelse 0));
        return plan;
    }

    /// Builds a proposer seed plan with explicit `Options`.
    pub fn build_with_options(
        coding: profile.Coding,
        block_id: [32]u8,
        peers: []const [32]u8,
        options: Options,
    ) Error!Plan {
        var plan: Plan = undefined;
        try plan.init_with_options(coding, block_id, peers, options);
        assert(plan.peer_count == peers.len);
        assert(plan.part_count == (coding.total_parts() orelse 0));
        return plan;
    }

    /// Initializes `self` in place using stock default policy.
    pub fn init(
        self: *Plan,
        coding: profile.Coding,
        block_id: [32]u8,
        peers: []const [32]u8,
    ) Error!void {
        try self.init_with_options(coding, block_id, peers, .{});
        assert(self.peer_count == peers.len);
        assert(self.part_count <= max_parts);
    }

    /// Initializes `self` in place with explicit `Options`.
    pub fn init_with_options(
        self: *Plan,
        coding: profile.Coding,
        block_id: [32]u8,
        peers: []const [32]u8,
        options: Options,
    ) Error!void {
        coding.validate() catch return error.InvalidCoding;
        if (coding.stripes > 1 or coding.n > max_parts) return error.InvalidCoding;
        if (peers.len > max_peers) return error.TooManyPeers;

        var ring: [max_peers]PeerSlot = undefined;
        const rot = try canonical_peer_ring(peers, block_id, options.rotate_by_block, &ring);

        self.reset(coding, @intCast(peers.len), @intCast(coding.n), rot);
        if (peers.len == 0 or coding.stripes == 0) {
            assert(self.part_count == 0 or self.peer_count == 0);
            return;
        }

        var scratch = Scratch{
            .peer_count = self.peer_count,
            .part_count = self.part_count,
        };
        for (0..self.peer_count) |r| scratch.shares[r].input_index = ring[r].input_index;
        for (0..self.part_count) |idx| {
            scratch.wire_lens[idx] = coding.wire_len(@intCast(idx)).?;
        }

        self.run_deal_one(&scratch, options.source_first_push);
        self.run_deal_two(&scratch);
        if (options.direct_copies) {
            self.run_deal_three(&scratch);
        }
        assert(self.relay_cap <= coding.n - coding.k);
    }

    /// Returns the planned `Action` for caller `peer_index` and wire `part_index`.
    /// Out-of-range indices safely return `.none`.
    pub fn action(self: *const Plan, peer_index: u32, part_index: u32) Action {
        assert(self.peer_count <= max_peers);
        assert(self.part_count <= max_parts);
        if (peer_index >= self.peer_count or part_index >= self.part_count) return .none;
        return self.actions[peer_index][part_index];
    }

    /// Returns per-action counts for caller `peer_index` (zeros if out of range).
    pub fn peer_stats(self: *const Plan, peer_index: u32) PeerCounts {
        assert(self.peer_count <= max_peers);
        if (peer_index >= self.peer_count) return .{};
        const r = self.peer_relay[peer_index];
        const c = self.peer_cover[peer_index];
        const d = self.peer_direct[peer_index];
        assert(@as(u16, r) + c + d <= max_parts);
        return .{ .relay = r, .cover = c, .direct = d, .total = r + c + d };
    }

    /// Collects all wire part indices assigned `kind` for `peer_index` into `out`.
    /// For `.direct`, indices are emitted in stock deal-3 order (latest `push_arrival` first);
    /// for `.relay` and `.cover`, indices are emitted in ascending wire index order.
    pub fn collect_indices(
        self: *const Plan,
        peer_index: u32,
        kind: Action,
        out: *[max_parts]u32,
    ) []const u32 {
        assert(self.peer_count <= max_peers);
        assert(self.part_count <= max_parts);
        if (peer_index >= self.peer_count or kind == .none) return out[0..0];

        var len: usize = 0;
        if (kind == .direct) {
            var pos: usize = 0;
            while (pos < self.direct_order_len) : (pos += 1) {
                const idx = self.direct_order[pos];
                if (self.actions[peer_index][idx] == .direct) {
                    out[len] = idx;
                    len += 1;
                }
            }
            return out[0..len];
        }
        var idx: u32 = 0;
        while (idx < self.part_count) : (idx += 1) {
            if (self.actions[peer_index][idx] == kind) {
                out[len] = idx;
                len += 1;
            }
        }
        return out[0..len];
    }

    /// Returns the input `peer_index` of the unique `.relay` holder of `part_index`, if any.
    pub fn part_relay_holder(self: *const Plan, part_index: u32) ?u32 {
        assert(self.peer_count <= max_peers);
        assert(self.part_count <= max_parts);
        if (part_index >= self.part_count) return null;
        var p: u32 = 0;
        while (p < self.peer_count) : (p += 1) {
            if (self.actions[p][part_index] == .relay) return p;
        }
        return null;
    }

    /// Counts peers receiving `part_index` as a covering seed (`.relay` or `.cover`).
    pub fn part_seed_holders(self: *const Plan, part_index: u32) u8 {
        assert(self.peer_count <= max_peers);
        assert(self.part_count <= max_parts);
        if (part_index >= self.part_count) return 0;
        var count: u8 = 0;
        var p: u32 = 0;
        while (p < self.peer_count) : (p += 1) {
            const act = self.actions[p][part_index];
            if (act == .relay or act == .cover) count += 1;
        }
        return count;
    }

    fn reset(
        self: *Plan,
        coding: profile.Coding,
        peer_count: u8,
        part_count: u8,
        rotation: u8,
    ) void {
        assert(peer_count <= max_peers);
        assert(part_count <= max_parts);
        self.coding = coding;
        self.peer_count = peer_count;
        self.part_count = part_count;
        self.relay_cap = 0;
        self.rotation = rotation;
        self.direct_order_len = 0;
        @memset(&self.direct_order, 0);
        @memset(&self.peer_relay, 0);
        @memset(&self.peer_cover, 0);
        @memset(&self.peer_direct, 0);
        for (0..max_peers) |p| @memset(&self.actions[p], .none);
    }

    fn assign(self: *Plan, scratch: *Scratch, rank: u8, index: u32, act: Action) void {
        assert(rank < self.peer_count);
        assert(index < self.part_count);
        assert(act != .none);
        const input_idx = scratch.shares[rank].input_index;
        assert(self.actions[input_idx][index] == .none);
        self.actions[input_idx][index] = act;
        scratch.shares[rank].give(index, scratch.wire_lens[index], act == .relay);
        switch (act) {
            .relay => {
                self.peer_relay[input_idx] += 1;
                scratch.pushed_by[index] = rank;
                scratch.pushed_through[index] = scratch.shares[rank].pushed_bytes;
            },
            .cover => self.peer_cover[input_idx] += 1,
            .direct => self.peer_direct[input_idx] += 1,
            .none => unreachable,
        }
    }

    fn run_deal_one(self: *Plan, scratch: *Scratch, source_first_push: bool) void {
        const parity: u32 = self.coding.n - self.coding.k;
        const push_limit: u32 = if (source_first_push) self.coding.k else self.coding.n;
        const even_share = div_ceil_u32(push_limit, self.peer_count);
        const cap: u8 = @intCast(@min(parity, even_share));
        self.relay_cap = cap;
        assert(cap >= 1 and cap <= parity);

        var idx: u32 = 0;
        while (idx < push_limit) : (idx += 1) {
            if (self.coding.is_padding(idx)) continue;
            if (earliest_relay_holder(scratch, idx, cap)) |rank| {
                self.assign(scratch, rank, idx, .relay);
            } else {
                const rank = earliest_seed_peer(scratch, idx, null).?;
                self.assign(scratch, rank, idx, .cover);
            }
        }

        if (!source_first_push) return;
        // Source-first policy: all stripe parity parts go as `.cover` to one peer with fewest
        // pushed seeds, then earliest seed arrival, then lowest rotated rank.
        var parity_bytes: u64 = 0;
        idx = self.coding.k;
        while (idx < self.coding.n) : (idx += 1) parity_bytes +|= scratch.wire_lens[idx];
        const holder = fewest_pushed_peer(scratch, parity_bytes);
        idx = self.coding.k;
        while (idx < self.coding.n) : (idx += 1) {
            self.assign(scratch, holder, idx, .cover);
        }
    }

    fn run_deal_two(self: *Plan, scratch: *Scratch) void {
        assert(self.peer_count >= 1);
        if (self.peer_count < 2) return;
        const k: u32 = self.coding.k;
        assert(k <= self.part_count);

        var lost: u8 = 0;
        while (lost < self.peer_count) : (lost += 1) {
            var guard: u32 = 0;
            while (guard <= k) : (guard += 1) {
                var others_bits: u128 = 0;
                var r: u8 = 0;
                while (r < self.peer_count) : (r += 1) {
                    if (r != lost) others_bits |= scratch.shares[r].held_bits;
                }
                if (@popCount(others_bits) >= k) break;
                const unique_lost = scratch.shares[lost].held_bits & ~others_bits;
                assert(unique_lost != 0);
                const idx: u32 = @ctz(unique_lost);
                const dest = earliest_seed_peer(scratch, idx, lost).?;
                self.assign(scratch, dest, idx, .cover);
            }
        }
    }

    fn run_deal_three(self: *Plan, scratch: *Scratch) void {
        const k: u8 = @intCast(self.coding.k);
        assert(self.part_count <= max_parts);

        // Compute post-deal-2 `push_arrival` for each part; unpushed parts count as latest.
        var push_at: [max_parts]u64 = [_]u64{std.math.maxInt(u64)} ** max_parts;
        var idx: u32 = 0;
        while (idx < self.part_count) : (idx += 1) {
            const rank = scratch.pushed_by[idx];
            if (rank != no_holder) {
                push_at[idx] = arrival_ns(
                    scratch.shares[rank].bytes +| scratch.pushed_through[idx],
                );
            }
            self.direct_order[idx] = @intCast(idx);
        }
        self.direct_order_len = self.part_count;
        sort_direct_order(self.direct_order[0..self.part_count], &push_at);

        // Process peers closest-first by seed arrival after deal-1 and deal-2.
        var closest: [max_peers]u8 = undefined;
        for (0..self.peer_count) |r| closest[r] = @intCast(r);
        sort_closest_peers(closest[0..self.peer_count], scratch);

        for (closest[0..self.peer_count]) |rank| {
            var pos: usize = 0;
            while (pos < self.part_count and scratch.shares[rank].held_count < k) : (pos += 1) {
                const part = self.direct_order[pos];
                const bit: u128 = @as(u128, 1) << @intCast(part);
                if ((scratch.shares[rank].held_bits & bit) != 0) continue;
                self.assign(scratch, rank, part, .direct);
            }
        }
    }
};

fn canonical_peer_ring(
    peers: []const [32]u8,
    block_id: [32]u8,
    rotate_by_block: bool,
    ring_out: *[max_peers]PeerSlot,
) Error!u8 {
    assert(peers.len <= max_peers);
    if (peers.len == 0) return 0;

    var sorted: [max_peers]PeerSlot = undefined;
    for (peers, 0..) |id, i| {
        sorted[i] = .{ .id = id, .input_index = @intCast(i) };
    }
    // Insertion sort over <= 16 entries by lexicographical 32-byte NodeId ascending.
    var i: usize = 1;
    while (i < peers.len) : (i += 1) {
        const key = sorted[i];
        var j: usize = i;
        while (j > 0 and std.mem.order(u8, &key.id, &sorted[j - 1].id) == .lt) : (j -= 1) {
            sorted[j] = sorted[j - 1];
        }
        sorted[j] = key;
    }
    // Reject duplicate NodeIds fail-closed.
    var check: usize = 1;
    while (check < peers.len) : (check += 1) {
        if (std.mem.eql(u8, &sorted[check - 1].id, &sorted[check].id)) {
            return error.DuplicatePeer;
        }
    }

    const rot: usize = if (rotate_by_block)
        @intCast(std.mem.readInt(u64, block_id[0..8], .little) % peers.len)
    else
        0;
    for (0..peers.len) |r| {
        ring_out[r] = sorted[(rot + r) % peers.len];
    }
    assert(rot < peers.len);
    return @intCast(rot);
}

fn arrival_ns(bytes: u64) u64 {
    const ns = bytes *| ns_per_unmeasured_byte;
    assert(ns >= bytes or bytes == 0);
    assert(ns_per_unmeasured_byte == 10_000);
    return ns;
}

fn earliest_relay_holder(scratch: *const Scratch, index: u32, cap: u8) ?u8 {
    assert(scratch.peer_count >= 1);
    assert(index < scratch.part_count);
    const wlen = scratch.wire_lens[index];
    var best_rank: ?u8 = null;
    var best_ns: u64 = std.math.maxInt(u64);

    var r: u8 = 0;
    while (r < scratch.peer_count) : (r += 1) {
        const s = &scratch.shares[r];
        if (s.pushed_count >= cap) continue;
        const finish_ns = arrival_ns((s.bytes +| wlen) +| (s.pushed_bytes +| wlen));
        if (best_rank == null or finish_ns < best_ns) {
            best_rank = r;
            best_ns = finish_ns;
        }
    }
    return best_rank;
}

fn earliest_seed_peer(scratch: *const Scratch, index: u32, exclude: ?u8) ?u8 {
    assert(scratch.peer_count >= 1);
    assert(index < scratch.part_count);
    const wlen = scratch.wire_lens[index];
    var best_rank: ?u8 = null;
    var best_ns: u64 = std.math.maxInt(u64);

    var r: u8 = 0;
    while (r < scratch.peer_count) : (r += 1) {
        if (exclude != null and r == exclude.?) continue;
        const seed_ns = arrival_ns(scratch.shares[r].bytes +| wlen);
        if (best_rank == null or seed_ns < best_ns) {
            best_rank = r;
            best_ns = seed_ns;
        }
    }
    return best_rank;
}

fn fewest_pushed_peer(scratch: *const Scratch, parity_bytes: u64) u8 {
    assert(scratch.peer_count >= 1);
    var best_rank: u8 = 0;
    var best_pushed: u8 = scratch.shares[0].pushed_count;
    var best_ns: u64 = arrival_ns(scratch.shares[0].bytes +| parity_bytes);

    var r: u8 = 1;
    while (r < scratch.peer_count) : (r += 1) {
        const p = scratch.shares[r].pushed_count;
        const ns = arrival_ns(scratch.shares[r].bytes +| parity_bytes);
        if (p < best_pushed or (p == best_pushed and ns < best_ns)) {
            best_rank = r;
            best_pushed = p;
            best_ns = ns;
        }
    }
    assert(best_rank < scratch.peer_count);
    return best_rank;
}

fn sort_direct_order(order: []u8, push_at: *const [max_parts]u64) void {
    assert(order.len <= max_parts);
    var i: usize = 1;
    while (i < order.len) : (i += 1) {
        const key = order[i];
        var j: usize = i;
        while (j > 0) : (j -= 1) {
            const prev = order[j - 1];
            const key_before = push_at[key] > push_at[prev] or
                (push_at[key] == push_at[prev] and key < prev);
            if (!key_before) break;
            order[j] = prev;
        }
        order[j] = key;
    }
    assert(order.len == 0 or push_at[order[0]] >= push_at[order[order.len - 1]]);
}

fn sort_closest_peers(closest: []u8, scratch: *const Scratch) void {
    assert(closest.len <= max_peers);
    var i: usize = 1;
    while (i < closest.len) : (i += 1) {
        const key = closest[i];
        var j: usize = i;
        while (j > 0) : (j -= 1) {
            const prev = closest[j - 1];
            const key_ns = arrival_ns(scratch.shares[key].bytes);
            const prev_ns = arrival_ns(scratch.shares[prev].bytes);
            const key_before = key_ns < prev_ns or (key_ns == prev_ns and key < prev);
            if (!key_before) break;
            closest[j] = prev;
        }
        closest[j] = key;
    }
    assert(closest.len == 0 or
        scratch.shares[closest[0]].bytes <= scratch.shares[closest[closest.len - 1]].bytes);
}

fn div_ceil_u32(num: u32, den: u32) u32 {
    assert(den > 0);
    const q = num / den;
    const rem = num % den;
    const out = q + @intFromBool(rem != 0);
    assert(out >= q);
    return out;
}

test {
    _ = @import("seeds_test.zig");
}
