//! Native Zakura BPv1 per-session `Want` server and requester accounting.
//!
//! Provenance & Licenses:
//! - Reservation bounds (`max_client_wants = 64`, `max_server_wants = 2 * 64 = 128`), `Want`
//!   shape/disjointness/id-uniqueness validation (`bpv1-close-2`, `bpv1-close-8`, `bpv1-close-9`),
//!   `WantEnd` count bounds (`attributed <= sent <= popcount(requested)`, `bpv1-close-18`),
//!   push-before-Want `Part` attribution precedence (`bpv1-13`, `bpv1-69`, `bpv1-close-14`),
//!   and hard request deadline sizing (`8_000 ms + ceil(outstanding_bytes * 1000 / 100_000)`,
//!   `decision-3`, `bpv1-31`) are derived from stock Zakura (`docs/specs/bpv1.md` §3/§5 and
//!   `zakura-network/src/zakura/bpv1/{peer,close,wire}.rs`, MIT OR Apache-2.0).
//! - Clean-room TigerStyle Zig: zero heap allocation, zero recursion, zero I/O, transport-agnostic
//!   pure bounded state machines reusing `src/wire/propagation/wire.zig` and
//!   `src/wire/propagation/profile.zig` directly.

const std = @import("std");
const assert = std.debug.assert;
const profile = @import("../../wire/root.zig").propagation.profile;
const wire = @import("../../wire/root.zig").propagation.wire;

/// Maximum live `Want` reservations held by a requester (`MAX_WANTS_INFLIGHT = 64`).
pub const max_client_wants: u32 = wire.max_wants_inflight;

/// Maximum total outstanding requested parts across all live `Want`s (`PULL_WINDOW = 64`).
pub const pull_window_parts: u32 = 64;

/// Hard ceiling of live `Want` commitments held by a server (`2 * MAX_WANTS_INFLIGHT = 128`).
pub const max_server_wants: u32 = wire.max_wants_inflight * 2;

/// Hard request deadline base timeout (`8 s`, stock `REQUEST_BASE_TIMEOUT`).
pub const request_base_timeout_ms: u64 = 8_000;

/// Minimum transfer rate for hard deadline sizing (`100 KB/s`, stock `REQUEST_MIN_RATE_BPS`).
pub const request_min_rate_bps: u64 = 100_000;

/// Stall timeout multiplier (`4 * (8 s + bytes / 100 KB/s)` >= 32 s, Spec 07 §5.10).
pub const stall_multiplier: u64 = 4;

/// First-stall pull pause duration (`30 s`, stock `LIVENESS_COOLDOWN`, Spec 07 §5.10).
pub const liveness_cooldown_ms: u64 = 30_000;

const high_bits_mask: u8 = 0b1100_0000;

comptime {
    assert(max_client_wants == 64);
    assert(pull_window_parts == 64);
    assert(max_server_wants == 128);
    assert(request_base_timeout_ms == 8_000);
    assert(request_min_rate_bps == 100_000);
    assert(stall_multiplier == 4);
    assert(liveness_cooldown_ms == 30_000);
    assert(profile.w2_max_n == 86);
}

/// Explicit fail-closed error set for BPv1 `Want` / `WantEnd` and `Part` attribution accounting.
pub const Error = error{
    ZeroWantId,
    EmptyWantBitmap,
    HighBitsSet,
    InvalidCoding,
    StripeOutOfRange,
    SlotOutOfRange,
    DuplicateWantId,
    OverlappingWant,
    TooManyWants,
    CodingMismatch,
    UnwantedPart,
    DuplicatePart,
    UnknownWantId,
    InvalidWantEndCount,
};

/// One admitted incoming `Want` commitment held by `Server` until its `WantEnd` is written.
pub const Request = struct {
    want: wire.Want,
    reason: wire.WantEndReason,
    cursor: u32,
    sent: u16,
    yielded: u16,

    /// Iterates requested stripe-relative slots (`0..n`) exactly once in ascending order
    /// (source before parity). Returns `null` when exhausted or for unknown/retired blocks.
    pub fn next(self: *Request) ?u32 {
        assert(self.want.want_id != 0);
        assert(self.sent <= self.yielded);
        if (self.reason != .served or self.cursor >= profile.w2_max_n) return null;
        const slot = self.want.requested.next_set(self.cursor) orelse {
            self.cursor = profile.w2_max_n;
            return null;
        };
        assert(slot >= self.cursor and slot < profile.w2_max_n);
        self.cursor = slot + 1;
        self.yielded += 1;
        assert(self.yielded <= self.want.requested.count());
        return slot;
    }

    /// Records that the caller actually queued one `Part` for a slot yielded by `next()`.
    pub fn sent_one(self: *Request) void {
        assert(self.reason == .served);
        assert(self.sent < self.yielded);
        self.sent += 1;
        assert(self.sent <= self.want.requested.count());
    }

    /// Builds the terminal `WantEnd` message for this request.
    pub fn end(self: *const Request) wire.WantEnd {
        assert(self.want.want_id != 0);
        assert(self.sent <= self.want.requested.count());
        assert(self.reason == .served or self.sent == 0);
        return .{
            .want_id = self.want.want_id,
            .sent = self.sent,
            .reason = self.reason,
        };
    }
};

/// Bounded FIFO server accounting for up to `128` live incoming `Want`s (including unwritten ends).
pub const Server = struct {
    queue: [max_server_wants]Request = undefined,
    head: u32 = 0,
    count: u32 = 0,

    /// Initializes an empty server queue.
    pub fn init(self: *Server) void {
        self.head = 0;
        self.count = 0;
        assert(self.head == 0 and self.count == 0);
        assert(self.pending() == 0);
    }

    /// Validates and admits one incoming `Want`.
    /// When `retired` is true, queues a zero-part `.retired` end. Otherwise if `coding` is `null`,
    /// queues a zero-part `.unknown_block` end. On known active `coding`, validates stripe/slot
    /// geometry before admitting for serving.
    pub fn admit(
        self: *Server,
        want: wire.Want,
        coding: ?profile.Coding,
        retired: bool,
    ) Error!void {
        assert(self.head < max_server_wants and self.count <= max_server_wants);
        if (want.want_id == 0) return error.ZeroWantId;
        try validate_bitmap_syntax(want.requested);
        try self.check_admit_reservations(want);

        const reason: wire.WantEndReason = if (retired)
            .retired
        else if (coding) |c| blk: {
            try validate_want_shape(c, want.stripe, want.requested);
            break :blk .served;
        } else .unknown_block;

        const tail = (self.head + self.count) % max_server_wants;
        const dst = &self.queue[tail];
        dst.* = .{
            .want = want,
            .reason = reason,
            .cursor = if (reason == .served) 0 else profile.w2_max_n,
            .sent = 0,
            .yielded = 0,
        };
        self.count += 1;
        assert(self.count >= 1 and self.count <= max_server_wants);
    }

    /// Returns a pointer to the oldest live `Request`, or `null` if none are pending.
    pub fn front(self: *Server) ?*Request {
        assert(self.head < max_server_wants and self.count <= max_server_wants);
        if (self.count == 0) return null;
        const req = &self.queue[self.head];
        assert(req.want.want_id != 0);
        return req;
    }

    /// Releases the oldest live `Request` once its queued `WantEnd` has been fully written.
    pub fn pop(self: *Server) void {
        assert(self.count > 0 and self.count <= max_server_wants);
        assert(self.head < max_server_wants);
        self.head = (self.head + 1) % max_server_wants;
        self.count -= 1;
        assert(self.head < max_server_wants and self.count < max_server_wants);
    }

    /// Number of live incoming `Want` commitments (`0..=128`).
    pub fn pending(self: *const Server) u32 {
        assert(self.count <= max_server_wants);
        assert(self.head < max_server_wants);
        return self.count;
    }

    fn check_admit_reservations(self: *const Server, want: wire.Want) Error!void {
        assert(self.head < max_server_wants and self.count <= max_server_wants);
        var i: u32 = 0;
        while (i < self.count) : (i += 1) {
            const idx = (self.head + i) % max_server_wants;
            const live = &self.queue[idx];
            if (live.want.want_id == want.want_id) return error.DuplicateWantId;
            if (live.want.stripe == want.stripe and
                std.mem.eql(u8, &live.want.block_id, &want.block_id) and
                live.want.requested.intersects(want.requested))
            {
                return error.OverlappingWant;
            }
        }
        if (self.count >= max_server_wants) return error.TooManyWants;
        assert(i == self.count and self.count < max_server_wants);
    }
};

const ClientEntry = struct {
    want_id: u32 = 0,
    block_id: [32]u8 = @splat(0),
    coding: profile.Coding = zero_coding,
    stripe: u32 = 0,
    requested: wire.WantBitmap = wire.WantBitmap.empty,
    received: wire.WantBitmap = wire.WantBitmap.empty,
    deadline_ms: u64 = 0,
};

const zero_coding = profile.Coding{
    .codec_id = 0,
    .body_bytes = 0,
    .tx_count = 0,
    .part_bytes = 0,
    .stripes = 0,
    .k = 0,
    .n = 0,
};

/// Bounded requester accounting for up to `64` live outgoing `Want`s on one session.
pub const Client = struct {
    entries: [max_client_wants]ClientEntry = undefined,
    count: u32 = 0,
    next_want_id: u32 = 1,

    /// Initializes an empty client reservation table with monotone `want_id` starting at `1`.
    pub fn init(self: *Client) void {
        for (&self.entries) |*entry| entry.want_id = 0;
        self.count = 0;
        self.next_want_id = 1;
        assert(self.count == 0 and self.next_want_id == 1);
        assert(self.pending() == 0);
    }

    /// Reserves a new outgoing `Want` before transmitting it, allocating the next nonzero
    /// monotone sequential `want_id` and recording its hard deadline.
    pub fn reserve(
        self: *Client,
        block_id: [32]u8,
        coding: profile.Coding,
        stripe: u32,
        requested: wire.WantBitmap,
        now_ms: u64,
    ) Error!wire.Want {
        assert(self.count <= max_client_wants and self.next_want_id != 0);
        try validate_bitmap_syntax(requested);
        try validate_want_shape(coding, stripe, requested);
        const req_parts = requested.count();
        if (self.count >= max_client_wants or
            self.outstanding_parts() + req_parts > pull_window_parts)
        {
            return error.TooManyWants;
        }

        const free_idx = try self.check_reserve_and_find_slot(block_id, coding, stripe, requested);
        const total_outstanding = self.outstanding_bytes() +|
            (@as(u64, req_parts) *| @as(u64, coding.part_bytes));
        const deadline_ms = compute_deadline_ms(now_ms, total_outstanding);
        const want_id = self.alloc_want_id();

        const dst = &self.entries[free_idx];
        dst.* = .{
            .want_id = want_id,
            .block_id = block_id,
            .coding = coding,
            .stripe = stripe,
            .requested = requested,
            .received = wire.WantBitmap.empty,
            .deadline_ms = deadline_ms,
        };
        self.count += 1;
        assert(self.count >= 1 and self.count <= max_client_wants);
        assert(self.outstanding_parts() <= pull_window_parts);
        return .{
            .want_id = want_id,
            .block_id = block_id,
            .stripe = stripe,
            .requested = requested,
        };
    }

    /// Attributes an incoming `Part` (`block_id`, global wire `index`) against live `Want`s.
    /// Following stock Zakura (`bpv1.md` §3, `peer.rs`), a `pushed` part is attributed to its
    /// push slot first and never spends a live `Want` even when both overlap. If `!pushed`,
    /// exactly one live `Want` must authorize `(block_id, index)` and not yet have received it.
    pub fn attribute(self: *Client, block_id: [32]u8, index: u32, pushed: bool) Error!void {
        assert(self.count <= max_client_wants and self.next_want_id != 0);
        if (pushed) return;

        for (&self.entries) |*entry| {
            if (entry.want_id == 0) continue;
            if (!std.mem.eql(u8, &entry.block_id, &block_id)) continue;
            const split = entry.coding.split_index(index) orelse continue;
            if (split.stripe != entry.stripe) continue;
            if (!entry.requested.contains(split.slot)) continue;
            if (entry.received.contains(split.slot)) return error.DuplicatePart;
            const marked = entry.received.set(split.slot);
            assert(marked);
            assert(entry.received.count() <= entry.requested.count());
            return;
        }
        return error.UnwantedPart;
    }

    /// Validates and consumes the live `Want` named by `msg` (`attributed <= sent <= popcount`).
    pub fn finish(self: *Client, msg: wire.WantEnd) Error!void {
        assert(self.count <= max_client_wants and self.next_want_id != 0);
        if (msg.want_id == 0) return error.UnknownWantId;
        const idx = self.find_by_id(msg.want_id) orelse return error.UnknownWantId;
        const entry = &self.entries[idx];
        const requested_count = entry.requested.count();
        const attributed = entry.received.count();
        assert(attributed <= requested_count);
        if (msg.sent > requested_count or msg.sent < attributed) {
            return error.InvalidWantEndCount;
        }
        entry.want_id = 0;
        self.count -= 1;
        assert(self.count < max_client_wants);
    }

    /// Number of live outgoing `Want` reservations (`0..=64`).
    pub fn pending(self: *const Client) u32 {
        assert(self.count <= max_client_wants);
        assert(self.next_want_id != 0);
        return self.count;
    }

    /// Total unreceived requested parts across all live outgoing `Want`s (`0..=64`).
    pub fn outstanding_parts(self: *const Client) u32 {
        assert(self.count <= max_client_wants);
        var total: u32 = 0;
        var seen: u32 = 0;
        for (&self.entries) |*entry| {
            if (entry.want_id == 0) continue;
            seen += 1;
            const remaining = entry.requested.count() - entry.received.count();
            total += remaining;
        }
        assert(seen == self.count);
        assert(total <= pull_window_parts);
        return total;
    }

    /// Session stall duration `4 * (8 s + outstanding_bytes / 100 KB/s)` (>= 32 s, Spec 07 §5.10).
    pub fn stall_duration_ms(self: *const Client) u64 {
        assert(self.count <= max_client_wants);
        const bytes = self.outstanding_bytes();
        const transfer_ms = div_ceil_u64(bytes *| 1_000, request_min_rate_bps);
        const base = request_base_timeout_ms +| transfer_ms;
        const stall_ms = base *| stall_multiplier;
        assert(stall_ms >= request_base_timeout_ms * stall_multiplier);
        return stall_ms;
    }

    /// Whether any live outgoing `Want` has reached its hard deadline (`now_ms >= deadline`).
    pub fn expired(self: *const Client, now_ms: u64) bool {
        assert(self.count <= max_client_wants);
        const next_ms = self.next_deadline_ms() orelse return false;
        const is_expired = now_ms >= next_ms;
        assert(self.count > 0);
        return is_expired;
    }

    /// Returns the earliest hard deadline among live outgoing `Want`s, or `null` if none are live.
    pub fn next_deadline_ms(self: *const Client) ?u64 {
        assert(self.count <= max_client_wants);
        if (self.count == 0) return null;
        var earliest: ?u64 = null;
        var seen: u32 = 0;
        for (&self.entries) |*entry| {
            if (entry.want_id == 0) continue;
            seen += 1;
            earliest = if (earliest) |cur| @min(cur, entry.deadline_ms) else entry.deadline_ms;
        }
        assert(seen == self.count and earliest != null);
        return earliest;
    }

    fn check_reserve_and_find_slot(
        self: *const Client,
        block_id: [32]u8,
        coding: profile.Coding,
        stripe: u32,
        requested: wire.WantBitmap,
    ) Error!usize {
        assert(self.count < max_client_wants);
        var free_idx: ?usize = null;
        for (&self.entries, 0..) |*entry, idx| {
            if (entry.want_id == 0) {
                if (free_idx == null) free_idx = idx;
                continue;
            }
            if (!std.mem.eql(u8, &entry.block_id, &block_id)) continue;
            if (!coding_eql(entry.coding, coding)) return error.CodingMismatch;
            if (entry.stripe == stripe and entry.requested.intersects(requested)) {
                return error.OverlappingWant;
            }
        }
        assert(free_idx != null);
        return free_idx.?;
    }

    fn outstanding_bytes(self: *const Client) u64 {
        assert(self.count <= max_client_wants);
        var total: u64 = 0;
        var seen: u32 = 0;
        for (&self.entries) |*entry| {
            if (entry.want_id == 0) continue;
            seen += 1;
            const remaining = entry.requested.count() - entry.received.count();
            total +|= @as(u64, remaining) *| @as(u64, entry.coding.part_bytes);
        }
        assert(seen == self.count);
        return total;
    }

    fn find_by_id(self: *const Client, want_id: u32) ?usize {
        assert(want_id != 0 and self.count <= max_client_wants);
        for (&self.entries, 0..) |*entry, idx| {
            if (entry.want_id == want_id) {
                assert(idx < max_client_wants);
                return idx;
            }
        }
        return null;
    }

    fn alloc_want_id(self: *Client) u32 {
        assert(self.count < max_client_wants and self.next_want_id != 0);
        var attempts: u32 = 0;
        while (attempts <= max_client_wants) : (attempts += 1) {
            const id = self.next_want_id;
            self.next_want_id +%= 1;
            if (self.next_want_id == 0) self.next_want_id = 1;
            if (id != 0 and self.find_by_id(id) == null) {
                assert(self.next_want_id != 0);
                return id;
            }
        }
        unreachable;
    }
};

fn validate_bitmap_syntax(requested: wire.WantBitmap) Error!void {
    if ((requested.bytes[10] & high_bits_mask) != 0) return error.HighBitsSet;
    if (requested.is_empty()) return error.EmptyWantBitmap;
    assert((requested.bytes[10] & high_bits_mask) == 0);
    assert(requested.count() >= 1 and requested.count() <= profile.w2_max_n);
}

fn validate_want_shape(coding: profile.Coding, stripe: u32, requested: wire.WantBitmap) Error!void {
    assert((requested.bytes[10] & high_bits_mask) == 0 and !requested.is_empty());
    if (coding.n > profile.w2_max_n or coding.total_parts() == null) {
        return error.InvalidCoding;
    }
    if (stripe >= coding.stripes) return error.StripeOutOfRange;
    if (!requested.all_below(coding.n)) return error.SlotOutOfRange;
    assert(stripe < coding.stripes and coding.n >= 1);
}

fn coding_eql(a: profile.Coding, b: profile.Coding) bool {
    const eq = a.codec_id == b.codec_id and
        a.body_bytes == b.body_bytes and
        a.tx_count == b.tx_count and
        a.part_bytes == b.part_bytes and
        a.stripes == b.stripes and
        a.k == b.k and
        a.n == b.n;
    assert(eq == std.mem.eql(u8, &a.to_bytes(), &b.to_bytes()));
    assert(!eq or a.n == b.n);
    return eq;
}

fn compute_deadline_ms(now_ms: u64, total_outstanding_bytes: u64) u64 {
    const scaled = total_outstanding_bytes *| 1_000;
    const transfer_ms = div_ceil_u64(scaled, request_min_rate_bps);
    const duration_ms = request_base_timeout_ms +| transfer_ms;
    const deadline = now_ms +| duration_ms;
    assert(duration_ms >= request_base_timeout_ms);
    assert(deadline >= now_ms);
    return deadline;
}

fn div_ceil_u64(num: u64, den: u64) u64 {
    assert(den > 0);
    if (num == 0) return 0;
    const out = ((num - 1) / den) + 1;
    assert(out >= 1);
    return out;
}

test {
    _ = @import("wants_test.zig");
}
