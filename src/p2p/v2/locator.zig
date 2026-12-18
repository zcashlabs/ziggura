//! Pure, deterministic v2 QUIC fork-probing and chain-selection planner.
//!
//! Operates strictly over caller-supplied `catalog.Catalog`, Zakura Stream 5 v9
//! (`v2.header_sync`) protocol messages, `headers.Chain`, and explicit deterministic
//! timestamps (`now_seconds`). Zero heap allocation, zero I/O, zero wall-clock reads,
//! zero recursion, and strictly bounded work per call.
//!
//! Capabilities:
//! - Pinpoints any common ancestor up to `max_depth` (default `branch.depth_max = 100`)
//!   blocks below the local tip using 13-hash `SubscribeHeaders(Open)` locators and
//!   bounded multi-round narrowing when `max_depth > 130`.
//! - Validates every peer header for network header size, parent linkage, Zcash PoW
//!   (`headers.check_pow`), contextual difficulty (`difficulty.expected_bits`), and
//!   timestamp bounds (`difficulty.check_time`) seeded from local `Catalog` history.
//! - Computes exact local vs peer suffix work from `ancestor_height + 1` onward; never
//!   trusts peer-advertised `Status.suffix_cumulative_work` or height alone, and never
//!   selects a chain unless verified `peer_suffix_work > local_suffix_work`.
//! - Continues deterministically across arbitrarily many small header pages via bounded
//!   `SubscribeHeaders(Grant)` credit replenishment up to `max_probe_headers`.
//! - Fails closed on stale local tips, peer tip races, wrong-network/malformed headers,
//!   dishonest locator responses (`LowerLocatorPassed`), and forks deeper than `max_depth`.
//!
//! Provenance and licensing:
//! - Zakura Stream 5 v9 `Status` / `SubscribeHeaders` / `Headers` / `HeadersOutcome`
//!   semantics and caps (`max_locator_hashes = 13`, `max_subscriptions = 1`): stock Zakura
//!   (`zakura-network/src/zakura/header_sync/v9`, MIT / Apache-2.0) and local
//!   `src/wire/v2/root.zig`.
//! - Reorg depth bound (`branch.depth_max = 100`), replacement ceiling
//!   (`journal.replacement_max = 160`), and Zcash difficulty/PoW rules: Zcash Protocol
//!   Specification (Electric Coin Company, CC-BY-SA-4.0 / Zcash ZIPs MIT) and local
//!   `src/node/branch.zig`, `src/consensus/headers.zig`, `src/consensus/difficulty.zig`,
//!   `src/storage/catalog.zig`.

const std = @import("std");
const assert = std.debug.assert;
const block = @import("../../consensus/root.zig").block;
const branch = @import("../../node/root.zig").branch;
const catalog = @import("../../storage/root.zig").catalog;
const codec_chain = @import("../../common/root.zig").codec;
const difficulty = @import("../../consensus/root.zig").difficulty;
const headers = @import("../../consensus/root.zig").headers;
const journal = @import("../../storage/root.zig").journal;
const pow = @import("../../consensus/root.zig").pow;
const rules = @import("../../chain/root.zig").rules;
const v2 = @import("../../wire/root.zig").v2;
const ctrl = @import("exchange/control.zig");

pub const default_max_depth: u32 = branch.depth_max;
pub const max_locators: usize = v2.header_sync.max_locator_hashes;
pub const max_retained_headers: usize = journal.replacement_max;
pub const default_max_probe_headers: u32 = 1_024;
pub const default_page_window_headers: u32 = 32;
pub const default_max_rounds: u32 = 8;
pub const default_max_tip_restarts: u32 = 4;
const max_direct_overlap: u32 = 12;

comptime {
    assert(default_max_depth == 100);
    assert(max_locators == 13);
    assert(max_retained_headers == 160);
    assert(max_direct_overlap < max_locators);
    assert(default_page_window_headers <= v2.header_sync.max_push_credit_headers);
}

pub const Error = headers.Error || v2.CodecError || error{
    InvalidConfig,
    InvalidPeerStatus,
    PeerHeightMismatch,
    StaleLocalTip,
    UnsolicitedHeaders,
    UnexpectedOutcome,
    TargetMismatch,
    SchemaMismatch,
    AboveAdvertisedCaps,
    CreditExhausted,
    InvalidMarker,
    InvalidParent,
    InvalidLinkage,
    LowerLocatorPassed,
    PastTarget,
    TargetHeightMismatch,
    ForkTooDeep,
    ProbeBudgetExhausted,
    WrongHeaderSize,
    InvalidTargetClaim,
    TrailingBytes,
};

pub const Config = struct {
    max_depth: u32 = default_max_depth,
    max_probe_headers: u32 = default_max_probe_headers,
    page_window_headers: u32 = default_page_window_headers,
    max_rounds: u32 = default_max_rounds,
    max_tip_restarts: u32 = default_max_tip_restarts,
    max_local_message_bytes: u32 = v2.header_sync.max_message_bytes,

    pub fn validate(self: Config, network: rules.Network) Error!void {
        const hdr_bytes = ctrl.header_bytes_for(network);
        const smallest = v2.header_sync.smallest_page(hdr_bytes, .none);
        if (self.max_depth == 0 or self.max_depth > catalog.max_entries) {
            return error.InvalidConfig;
        }
        if (self.max_probe_headers == 0 or self.max_probe_headers > 100_000) {
            return error.InvalidConfig;
        }
        if (self.page_window_headers == 0 or
            self.page_window_headers > v2.header_sync.max_push_credit_headers)
        {
            return error.InvalidConfig;
        }
        if (self.max_rounds == 0 or self.max_rounds > 32) return error.InvalidConfig;
        if (self.max_tip_restarts > 16) return error.InvalidConfig;
        if (self.max_local_message_bytes < smallest or
            self.max_local_message_bytes > v2.header_sync.max_message_bytes)
        {
            return error.InvalidConfig;
        }
        assert(self.max_depth >= 1);
        assert(self.page_window_headers >= 1);
    }
};

/// Ordered set of up to 13 unique strictly-descending local locator hashes and heights.
pub const LocatorSet = struct {
    hashes: [max_locators][32]u8 = undefined,
    heights: [max_locators]u32 = @splat(0),
    count: u8 = 0,

    pub fn slice(self: *const LocatorSet) []const [32]u8 {
        assert(self.count <= max_locators);
        assert(self.count >= 1);
        return self.hashes[0..self.count];
    }

    pub fn height_slice(self: *const LocatorSet) []const u32 {
        assert(self.count <= max_locators);
        assert(self.count >= 1);
        return self.heights[0..self.count];
    }
};

/// Verified fork header summary retained for Stream 6 block download / `branch.Candidate`.
pub const ForkHeader = struct {
    height: u32,
    hash: [32]u8,
    parent: [32]u8,
    body_size: u32,
};

/// Proven higher-work candidate chain yielded only when `peer_suffix_work > local_suffix_work`.
pub const CandidatePlan = struct {
    ancestor_height: u32,
    ancestor_hash: [32]u8,
    start_height: u32,
    end_height: u32,
    end_hash: [32]u8,
    peer_target_height: u32,
    peer_target_hash: [32]u8,
    reaches_peer_tip: bool,
    is_reorg: bool,
    local_height_at_decision: u32,
    local_tip_at_decision: [32]u8,
    local_suffix_work: u256,
    peer_suffix_work: u256,
    retained_count: u32,
};

pub const RejectReason = enum(u8) {
    peer_behind,
    no_common_ancestor,
    fork_too_deep,
    insufficient_work,
    history_pruned,
    peer_tip_moved,
    premature_close,
};

pub const Decision = union(enum) {
    same_tip,
    select_candidate: CandidatePlan,
    rejected: RejectReason,
};

pub const OpenRequest = struct {
    subscription_id: u64,
    target_hash: [32]u8,
    acknowledged: v2.header_sync.Cursor,
    locators: LocatorSet,
    added_credit_headers: u32,
    added_credit_bytes: u32,
};

pub const GrantRequest = struct {
    subscription_id: u64,
    update_sequence: u32,
    target_hash: [32]u8,
    acknowledged: v2.header_sync.Cursor,
    added_credit_headers: u32,
    added_credit_bytes: u32,
};

pub const CloseRequest = struct {
    subscription_id: u64,
    update_sequence: u32,
    target_hash: [32]u8,
    acknowledged: v2.header_sync.Cursor,
};

pub const Action = union(enum) {
    idle,
    open_subscription: OpenRequest,
    grant_credit: GrantRequest,
    close_subscription: CloseRequest,
    decided: Decision,
};

pub const Phase = enum(u8) {
    idle,
    need_open,
    probing,
    need_narrow_close,
    await_narrow_close,
    need_final_close,
    decided,
};

/// Builds up to 13 strictly-descending unique locator hashes covering `[lo, hi]` in `cat`.
/// Always includes `hi` at index 0 and `lo` at index `count - 1`. For `hi - lo <= 100`,
/// adjacent gaps are at most 10 blocks while giving exact hits at `hi`, `hi - 1`, `hi - 2`.
pub fn build_probe_locators(cat: *const catalog.Catalog, lo: u32, hi: u32) LocatorSet {
    assert(lo <= hi);
    assert(hi <= cat.height);
    var out: LocatorSet = .{};
    const span = hi - lo;
    if (span < max_locators) {
        for (0..span + 1) |i| {
            const h = hi - @as(u32, @intCast(i));
            out.heights[i] = h;
            out.hashes[i] = cat.entries[h].hash;
        }
        out.count = @intCast(span + 1);
    } else {
        // Pin hi, hi-1, hi-2 for exact shallow reorg hits, then interpolate 10 steps to lo.
        const fixed = [_]u32{ hi, hi - 1, hi - 2 };
        var idx: u8 = 0;
        for (fixed) |h| {
            out.heights[idx] = h;
            out.hashes[idx] = cat.entries[h].hash;
            idx += 1;
        }
        const rem_span: u64 = (hi - 2) - lo;
        const slots: u64 = max_locators - fixed.len;
        for (1..slots + 1) |k| {
            const step: u32 = @intCast((@as(u64, k) * rem_span) / slots);
            const h = (hi - 2) - step;
            if (h < out.heights[idx - 1]) {
                out.heights[idx] = h;
                out.hashes[idx] = cat.entries[h].hash;
                idx += 1;
            }
        }
        if (out.heights[idx - 1] != lo) {
            out.heights[idx - 1] = lo;
            out.hashes[idx - 1] = cat.entries[lo].hash;
        }
        out.count = idx;
    }
    assert(out.count >= 1 and out.count <= max_locators);
    assert(out.heights[0] == hi and out.heights[out.count - 1] == lo);
    return out;
}

/// Computes exact cumulative PoW work of local `cat` blocks strictly above `ancestor_height`.
pub fn compute_local_suffix_work(cat: *const catalog.Catalog, ancestor_height: u32) Error!u256 {
    assert(ancestor_height <= cat.height);
    var total: u256 = 0;
    var h = ancestor_height;
    while (h < cat.height) {
        h += 1;
        const w = header_work_from_catalog(cat, h);
        total = std.math.add(u256, total, w) catch return error.WorkOverflow;
    }
    assert((total == 0) == (ancestor_height == cat.height));
    return total;
}

fn header_work_from_catalog(cat: *const catalog.Catalog, height: u32) u256 {
    assert(height <= cat.height);
    const raw_hdr = cat.header(height) catch unreachable;
    var r = codec_chain.Reader.init(raw_hdr) catch unreachable;
    const parsed = block.Header.read(&r, cat.network) catch unreachable;
    const target = pow.decode_target(parsed.bits) catch unreachable;
    const w = pow.work(target);
    assert(w > 0);
    return w;
}

fn seed_fork_chain(cat: *const catalog.Catalog, ancestor_height: u32) Error!headers.Chain {
    assert(ancestor_height <= cat.height);
    const start_h = ancestor_height -| (difficulty.need_history - 1);
    const first_raw = cat.header(start_h) catch unreachable;
    var r0 = codec_chain.Reader.init(first_raw) catch unreachable;
    const h0 = block.Header.read(&r0, cat.network) catch unreachable;
    const w0 = pow.work(pow.decode_target(h0.bits) catch unreachable);
    var chain = headers.Chain.seed(cat.network, start_h, &h0, w0);
    var h = start_h;
    while (h < ancestor_height) {
        h += 1;
        const raw = cat.header(h) catch unreachable;
        var r = codec_chain.Reader.init(raw) catch unreachable;
        const hdr = block.Header.read(&r, cat.network) catch unreachable;
        const w = pow.work(pow.decode_target(hdr.bits) catch unreachable);
        try chain.extend_recording(&hdr, w);
    }
    assert(chain.height == ancestor_height);
    assert(std.mem.eql(u8, &chain.tip, &cat.entries[ancestor_height].hash));
    return chain;
}

const ActiveProbe = struct {
    sub_id: u64 = 0,
    next_seq: u32 = 1,
    target_hash: [32]u8 = @splat(0),
    target_height: u32 = 0,
    caps_headers: u32 = 0,
    caps_bytes: u32 = 0,
    locators: LocatorSet = .{},
    matched_index: ?u8 = null,
    pages_received: u32 = 0,
    total_headers: u32 = 0,
    credit_headers: u32 = 0,
    credit_bytes: u32 = 0,
    cursor: v2.header_sync.Cursor = .{ .height = 0, .hash = @splat(0), .headers = 0, .bytes = 0 },
    grant_pending: bool = false,
    grant_req: GrantRequest = undefined,
    ancestor_height: u32 = 0,
    ancestor_hash: [32]u8 = @splat(0),
    diverged: bool = false,
    ancestor_seed_work: u256 = 0,
    local_suffix_work: u256 = 0,
    peer_suffix_work: u256 = 0,
    reached_target: bool = false,
    paused_for_batch: bool = false,
    fork_chain: headers.Chain = undefined,
};

const DrainingSub = struct {
    sub_id: u64,
    target_hash: [32]u8,
    target_height: u32,
    caps_headers: u32,
    caps_bytes: u32,
    locators: LocatorSet,
    next_seq: u32,
    credit_headers: u32,
    credit_bytes: u32,
    cursor: v2.header_sync.Cursor,
    pages_received: u32 = 0,
    reached_target: bool = false,
    close_sent: bool,
};

/// Stream 5 v9 legal outcome window (stock Zakura `header_sync/v9/publisher/state.rs` `is_legal`).
fn outcome_in_window(
    pages_received: u32,
    reached_target: bool,
    close_sent: bool,
    code: v2.header_sync.OutcomeCode,
) bool {
    return switch (code) {
        .no_locator_intersection, .target_not_retained, .target_not_selected => pages_received == 0,
        .history_pruned => !reached_target,
        .subscription_superseded => true,
        .subscription_closed => close_sent,
    };
}

/// Bounded deterministic fork-probing and chain-selection state machine.
pub const Planner = struct {
    network: rules.Network,
    header_bytes: u32,
    config: Config,
    snapshot_height: u32,
    snapshot_tip: [32]u8,
    phase: Phase = .idle,
    next_sub_id: u64 = 1,
    rounds_used: u32 = 0,
    tip_restarts: u32 = 0,
    probe_lo: u32 = 0,
    probe_hi: u32 = 0,
    latest_peer_status: ?v2.header_sync.Status = null,
    active: ActiveProbe = .{},
    draining: ?DrainingSub = null,
    decision: ?Decision = null,
    retained: [max_retained_headers]ForkHeader = undefined,
    retained_len: u32 = 0,

    pub fn init(cat: *const catalog.Catalog, config: Config) Error!Planner {
        try config.validate(cat.network);
        const hdr_bytes = ctrl.header_bytes_for(cat.network);
        const tip = cat.tip();
        assert(hdr_bytes == 177 or hdr_bytes == 1487);
        assert(cat.height < cat.entries.len);
        return .{
            .network = cat.network,
            .header_bytes = hdr_bytes,
            .config = config,
            .snapshot_height = cat.height,
            .snapshot_tip = tip,
        };
    }

    /// Returns true if the local catalog moved since this planner snapshot was taken.
    pub fn is_stale(self: *const Planner, cat: *const catalog.Catalog) bool {
        assert(cat.height < cat.entries.len);
        assert(self.network == cat.network);
        return cat.height != self.snapshot_height or
            !std.mem.eql(u8, &cat.tip(), &self.snapshot_tip);
    }

    /// Returns true when the planner has reached a terminal decision for the current snapshot.
    pub fn is_settled(self: *const Planner) bool {
        assert((self.phase == .decided) == (self.decision != null and self.phase == .decided));
        assert(self.retained_len <= max_retained_headers);
        return self.phase == .decided;
    }

    /// Returns the terminal decision once settled, or `null` while idle/probing.
    pub fn current_decision(self: *const Planner) ?Decision {
        assert(self.retained_len <= max_retained_headers);
        if (self.phase != .decided) return null;
        assert(self.decision != null);
        return self.decision;
    }

    /// Returns true if an old Stream 5 subscription is still awaiting `HeadersOutcome`.
    pub fn has_draining(self: *const Planner) bool {
        assert(self.retained_len <= max_retained_headers);
        assert(self.draining == null or self.draining.?.sub_id != 0);
        return self.draining != null;
    }

    /// Returns true if a draining subscription still needs its `SubscribeHeaders(Close)` sent.
    pub fn needs_draining_close(self: *const Planner) bool {
        assert(self.retained_len <= max_retained_headers);
        if (self.draining) |d| {
            assert(d.sub_id != 0);
            return !d.close_sent;
        }
        return false;
    }

    /// Clears any outstanding draining or paused subscription when Stream 5 itself is reset.
    pub fn clear_draining(self: *Planner) void {
        assert(self.retained_len <= max_retained_headers);
        self.draining = null;
        if (self.active.paused_for_batch) {
            self.active.paused_for_batch = false;
            self.active.sub_id = 0;
        }
        assert(self.draining == null);
    }

    /// Returns true if a straight-line subscription is paused at zero credit between batches.
    pub fn has_paused_subscription(self: *const Planner) bool {
        assert(self.retained_len <= max_retained_headers);
        assert(!self.active.paused_for_batch or self.active.sub_id != 0);
        return self.active.paused_for_batch;
    }

    fn make_draining_from_active(self: *const Planner, close_sent: bool) DrainingSub {
        const a = &self.active;
        assert(a.sub_id != 0);
        assert(a.locators.count >= 1);
        return .{
            .sub_id = a.sub_id,
            .target_hash = a.target_hash,
            .target_height = a.target_height,
            .caps_headers = a.caps_headers,
            .caps_bytes = a.caps_bytes,
            .locators = a.locators,
            .next_seq = a.next_seq,
            .credit_headers = a.credit_headers,
            .credit_bytes = a.credit_bytes,
            .cursor = a.cursor,
            .pages_received = a.pages_received,
            .reached_target = a.reached_target,
            .close_sent = close_sent,
        };
    }

    /// Moves a paused straight-line subscription into `draining` so `poll_action` emits `Close`.
    pub fn close_paused_subscription(self: *Planner) void {
        assert(self.retained_len <= max_retained_headers);
        if (!self.active.paused_for_batch or self.active.sub_id == 0) return;
        assert(self.draining == null);
        self.draining = self.make_draining_from_active(false);
        self.active.paused_for_batch = false;
        self.active.sub_id = 0;
        assert(self.draining != null);
    }

    /// Resumes a paused straight-line subscription via `Grant` after `cat` commits its batch,
    /// avoiding stock Zakura's `OPEN_WALKS` rate limit; falls back to `reset_for_tip` otherwise.
    pub fn resume_after_batch(self: *Planner, cat: *const catalog.Catalog) bool {
        assert(self.network == cat.network);
        assert(cat.height < cat.entries.len);
        const a = &self.active;
        const can_resume = a.paused_for_batch and a.sub_id != 0 and self.draining == null and
            cat.height == a.cursor.height and
            std.mem.eql(u8, &cat.tip(), &a.cursor.hash) and
            a.target_height > cat.height;
        if (!can_resume) {
            self.reset_for_tip(cat);
            return false;
        }
        self.snapshot_height = cat.height;
        self.snapshot_tip = cat.tip();
        a.paused_for_batch = false;
        a.total_headers = 0;
        a.ancestor_height = cat.height;
        a.ancestor_hash = cat.tip();
        a.diverged = false;
        a.ancestor_seed_work = 0;
        a.local_suffix_work = 0;
        a.peer_suffix_work = 0;
        a.grant_pending = false;
        self.retained_len = 0;
        self.decision = null;
        self.phase = .probing;
        self.maybe_prepare_grant();
        assert(a.grant_pending);
        assert(self.phase == .probing);
        return true;
    }

    /// Strictly consumes one expected `HeadersOutcome` for a draining or paused subscription.
    /// Verifies `subscription_id`, `initial_target_tip_hash`, and Stream 5 v9 outcome window.
    pub fn consume_draining_outcome(
        self: *Planner,
        outcome: *const v2.header_sync.HeadersOutcome,
    ) Error!void {
        if (self.draining) |d| {
            assert(d.sub_id != 0);
            if (outcome.subscription_id != d.sub_id) return error.UnexpectedOutcome;
            if (!std.mem.eql(u8, &outcome.initial_target_tip_hash, &d.target_hash)) {
                return error.TargetMismatch;
            }
            if (!outcome_in_window(
                d.pages_received,
                d.reached_target,
                d.close_sent,
                outcome.outcome,
            )) {
                return error.UnexpectedOutcome;
            }
            self.draining = null;
            assert(self.draining == null);
            return;
        }
        if (self.active.paused_for_batch) {
            assert(self.active.sub_id != 0);
            if (outcome.subscription_id != self.active.sub_id) return error.UnexpectedOutcome;
            if (!std.mem.eql(u8, &outcome.initial_target_tip_hash, &self.active.target_hash)) {
                return error.TargetMismatch;
            }
            if (!outcome_in_window(
                self.active.pages_received,
                self.active.reached_target,
                false,
                outcome.outcome,
            )) {
                return error.UnexpectedOutcome;
            }
            self.active.paused_for_batch = false;
            self.active.sub_id = 0;
            assert(!self.active.paused_for_batch);
            return;
        }
        return error.UnexpectedOutcome;
    }

    /// Resets the planner against a freshly moved local tip, preserving any outstanding
    /// Stream 5 subscription in `draining` until its matching `HeadersOutcome` arrives.
    pub fn reset_for_tip(self: *Planner, cat: *const catalog.Catalog) void {
        assert(self.network == cat.network);
        assert(cat.height < cat.entries.len);
        const had_live_sub = self.phase == .probing or self.phase == .need_narrow_close or
            self.phase == .await_narrow_close or self.phase == .need_final_close or
            self.active.paused_for_batch;
        if (had_live_sub and self.active.sub_id != 0) {
            assert(self.draining == null);
            self.draining = self.make_draining_from_active(self.phase == .await_narrow_close);
        }
        self.snapshot_height = cat.height;
        self.snapshot_tip = cat.tip();
        self.phase = .idle;
        self.rounds_used = 0;
        self.tip_restarts = 0;
        self.probe_lo = 0;
        self.probe_hi = 0;
        self.active = .{};
        self.decision = null;
        self.retained_len = 0;
    }

    /// Returns a verified retained fork header at `height`, if present.
    pub fn retained_header(self: *const Planner, height: u32) ?ForkHeader {
        assert(self.retained_len <= max_retained_headers);
        for (self.retained[0..self.retained_len]) |item| {
            if (item.height == height) {
                assert(item.height == height);
                return item;
            }
        }
        return null;
    }

    /// Feeds a Stream 5 v9 `Status` advertisement from the remote peer.
    pub fn on_peer_status(
        self: *Planner,
        cat: *const catalog.Catalog,
        status: v2.header_sync.Status,
    ) Error!void {
        try self.check_fresh(cat);
        try self.validate_status(&status);
        self.latest_peer_status = status;

        if (self.phase == .probing) {
            self.active.caps_headers = status.max_headers_per_response;
            self.active.caps_bytes = status.max_message_bytes;
            return;
        }
        if (self.phase != .idle) return;
        try self.begin_from_status(cat, &status);
    }

    /// Returns the next deterministic Stream 5 action (or terminal decision) to execute.
    pub fn poll_action(self: *Planner, cat: *const catalog.Catalog) Error!Action {
        try self.check_fresh(cat);
        if (self.draining) |*d| {
            if (!d.close_sent) {
                const seq = d.next_seq;
                d.next_seq += 1;
                d.close_sent = true;
                assert(d.sub_id >= 1 and seq >= 1);
                return .{ .close_subscription = .{
                    .subscription_id = d.sub_id,
                    .update_sequence = seq,
                    .target_hash = d.target_hash,
                    .acknowledged = d.cursor,
                } };
            }
        }
        switch (self.phase) {
            .idle, .await_narrow_close => return .idle,
            .need_open => {
                if (self.draining != null) return .idle;
                const req = self.build_open_request(cat);
                self.phase = .probing;
                assert(req.locators.count >= 1 and req.locators.count <= max_locators);
                return .{ .open_subscription = req };
            },
            .probing => {
                if (self.active.grant_pending) {
                    const req = self.active.grant_req;
                    self.active.grant_pending = false;
                    return .{ .grant_credit = req };
                }
                return .idle;
            },
            .need_narrow_close => {
                const req = self.build_close_request();
                self.phase = .await_narrow_close;
                return .{ .close_subscription = req };
            },
            .need_final_close => {
                const req = self.build_close_request();
                assert(self.draining == null);
                self.draining = self.make_draining_from_active(true);
                self.phase = .decided;
                assert(self.decision != null);
                return .{ .close_subscription = req };
            },
            .decided => {
                assert(self.decision != null);
                return .{ .decided = self.decision.? };
            },
        }
    }

    /// Processes a received Stream 5 v9 `HeadersPage` with deterministic timestamp `now_seconds`.
    pub fn on_headers_page(
        self: *Planner,
        cat: *const catalog.Catalog,
        page: *const v2.header_sync.HeadersPage,
        payload_len: u32,
        now_seconds: u64,
    ) Error!void {
        try self.check_fresh(cat);
        if (self.draining) |*d| {
            if (page.subscription_id == d.sub_id) {
                return self.handle_draining_page(d, page, payload_len);
            }
        }
        if (self.phase != .probing) return error.UnsolicitedHeaders;
        try self.check_page_envelope(page, payload_len);

        const a = &self.active;
        if (a.pages_received == 0) {
            const idx = try self.match_first_page_locator(page);
            a.matched_index = idx;
            a.ancestor_height = page.common_ancestor_height;
            a.ancestor_hash = page.common_ancestor_hash;
            if (self.should_narrow_locator(idx, page.common_ancestor_height)) {
                self.phase = .need_narrow_close;
                return;
            }
        } else if (page.common_ancestor_height != a.cursor.height or
            !std.mem.eql(u8, &page.common_ancestor_hash, &a.cursor.hash))
        {
            return error.InvalidParent;
        }

        const last_hash = try self.process_page_headers(cat, page, now_seconds);
        const last_height = page.common_ancestor_height + page.count;
        const ends_at_target = std.mem.eql(u8, &last_hash, &a.target_hash);
        if (page.reaches_initial_target != ends_at_target) return error.InvalidMarker;
        if (ends_at_target and last_height != a.target_height) {
            return error.TargetHeightMismatch;
        }
        if (!ends_at_target and last_height >= a.target_height) return error.PastTarget;

        a.credit_headers -= page.count;
        a.credit_bytes -= payload_len;
        a.pages_received += 1;
        a.total_headers += page.count;
        a.cursor = .{
            .height = last_height,
            .hash = last_hash,
            .headers = a.cursor.headers + page.count,
            .bytes = a.cursor.bytes + payload_len,
        };
        try self.finish_or_continue_probe(cat, ends_at_target);
    }

    /// Processes a Stream 5 v9 `HeadersOutcome` frame from the remote peer.
    pub fn on_outcome(
        self: *Planner,
        cat: *const catalog.Catalog,
        outcome: *const v2.header_sync.HeadersOutcome,
    ) Error!void {
        try self.check_fresh(cat);
        if (self.draining != null or self.active.paused_for_batch) {
            return self.consume_draining_outcome(outcome);
        }
        if (self.phase != .probing and self.phase != .await_narrow_close and
            self.phase != .need_narrow_close and self.phase != .need_final_close)
        {
            return error.UnexpectedOutcome;
        }
        if (outcome.subscription_id != self.active.sub_id) return error.UnexpectedOutcome;
        if (!std.mem.eql(u8, &outcome.initial_target_tip_hash, &self.active.target_hash)) {
            return error.TargetMismatch;
        }
        try self.handle_active_outcome(cat, outcome.outcome);
    }

    fn check_fresh(self: *const Planner, cat: *const catalog.Catalog) Error!void {
        if (cat.network != self.network) return error.WrongHeaderSize;
        if (self.is_stale(cat)) return error.StaleLocalTip;
        assert(cat.height == self.snapshot_height);
    }

    fn validate_status(self: *const Planner, st: *const v2.header_sync.Status) Error!void {
        const smallest = v2.header_sync.smallest_page(self.header_bytes, .none);
        if (st.selected_tip_height > v2.codec.height_max) return error.InvalidPeerStatus;
        if (st.work_anchor_height > st.selected_tip_height) return error.InvalidPeerStatus;
        if (st.oldest_retained_height > st.selected_tip_height) return error.InvalidPeerStatus;
        if (st.max_headers_per_response == 0 or st.max_subscriptions == 0) {
            return error.InvalidPeerStatus;
        }
        if (st.max_message_bytes < smallest) return error.InvalidPeerStatus;
        assert(st.max_headers_per_response >= 1);
    }

    fn begin_from_status(
        self: *Planner,
        cat: *const catalog.Catalog,
        st: *const v2.header_sync.Status,
    ) Error!void {
        if (cat.height_of(st.selected_tip_hash)) |local_h| {
            if (local_h != st.selected_tip_height) return error.PeerHeightMismatch;
            self.decision = if (local_h == cat.height)
                .same_tip
            else
                .{ .rejected = .peer_behind };
            self.phase = .decided;
            return;
        }
        const floor = cat.height -| self.config.max_depth;
        if (st.selected_tip_height < floor) {
            self.decision = .{ .rejected = .fork_too_deep };
            self.phase = .decided;
            return;
        }
        // Stock Zakura Stream 5 v9 `Status.oldest_retained_height` reports the peer's
        // non-finalized header DAG retention floor (often equal to its finalized anchor
        // after restart), NOT its canonical finalized history floor. Publishers resolve
        // finalized locators down to genesis (`CanonicalHeaderPathPosition::Finalized`)
        // and answer with `HeadersOutcome(HistoryPruned)` only if history is truly absent.
        self.probe_lo = floor;
        self.probe_hi = @min(cat.height, st.selected_tip_height);
        assert(self.probe_lo <= self.probe_hi);
        self.active = .{
            .target_hash = st.selected_tip_hash,
            .target_height = st.selected_tip_height,
            .caps_headers = st.max_headers_per_response,
            .caps_bytes = st.max_message_bytes,
        };
        self.retained_len = 0;
        self.rounds_used = 0;
        self.phase = .need_open;
        assert(self.probe_hi <= cat.height);
    }

    fn build_open_request(self: *Planner, cat: *const catalog.Catalog) OpenRequest {
        const sub_id = self.next_sub_id;
        self.next_sub_id = if (sub_id == std.math.maxInt(u64)) 1 else sub_id + 1;
        const locs = build_probe_locators(cat, self.probe_lo, self.probe_hi);
        const credit = self.compute_credit(self.config.page_window_headers);
        const start_cursor = v2.header_sync.Cursor{
            .height = locs.heights[0],
            .hash = locs.hashes[0],
            .headers = 0,
            .bytes = 0,
        };
        assert(std.mem.eql(u8, &start_cursor.hash, &locs.hashes[0]));
        self.active.sub_id = sub_id;
        self.active.next_seq = 1;
        self.active.locators = locs;
        self.active.matched_index = null;
        self.active.pages_received = 0;
        self.active.total_headers = 0;
        self.active.credit_headers = credit.headers;
        self.active.credit_bytes = credit.bytes;
        self.active.cursor = start_cursor;
        self.active.grant_pending = false;
        self.active.diverged = false;
        self.active.reached_target = false;
        self.active.paused_for_batch = false;
        self.retained_len = 0;
        self.rounds_used += 1;
        assert(self.rounds_used <= self.config.max_rounds);
        return .{
            .subscription_id = sub_id,
            .target_hash = self.active.target_hash,
            .acknowledged = start_cursor,
            .locators = locs,
            .added_credit_headers = credit.headers,
            .added_credit_bytes = credit.bytes,
        };
    }

    fn build_close_request(self: *Planner) CloseRequest {
        const seq = self.active.next_seq;
        self.active.next_seq += 1;
        self.active.grant_pending = false;
        assert(seq >= 1);
        assert(self.active.sub_id >= 1);
        return .{
            .subscription_id = self.active.sub_id,
            .update_sequence = seq,
            .target_hash = self.active.target_hash,
            .acknowledged = self.active.cursor,
        };
    }

    const Credit = struct { headers: u32, bytes: u32 };

    fn compute_credit(self: *const Planner, desired_headers: u32) Credit {
        const budget_left = self.config.max_probe_headers -| self.active.total_headers;
        const cap_headers = @min(
            @max(desired_headers, 1),
            @min(budget_left, v2.header_sync.max_push_credit_headers),
        );
        const headers_grant = @max(cap_headers, 1);
        const smallest = v2.header_sync.smallest_page(self.header_bytes, .none);
        const max_bytes = @min(
            @as(u64, headers_grant) * @as(u64, smallest),
            @as(u64, v2.header_sync.max_push_credit_bytes),
        );
        const bytes_grant: u32 = @intCast(@max(max_bytes, smallest));
        assert(headers_grant >= 1);
        assert(bytes_grant >= smallest);
        return .{ .headers = headers_grant, .bytes = bytes_grant };
    }

    fn check_page_envelope(
        self: *const Planner,
        page: *const v2.header_sync.HeadersPage,
        payload_len: u32,
    ) Error!void {
        const a = &self.active;
        if (page.count == 0) return error.InvalidMarker;
        if (page.header_bytes != self.header_bytes) return error.WrongHeaderSize;
        if (page.subscription_id != a.sub_id) return error.UnsolicitedHeaders;
        if (!std.mem.eql(u8, &page.initial_target_tip_hash, &a.target_hash)) {
            return error.TargetMismatch;
        }
        if (page.tree_aux_schema != .none) return error.SchemaMismatch;
        if (page.count > a.caps_headers or payload_len > a.caps_bytes) {
            return error.AboveAdvertisedCaps;
        }
        if (page.count > a.credit_headers or payload_len > a.credit_bytes) {
            return error.CreditExhausted;
        }
        assert(page.count >= 1);
    }

    fn handle_draining_page(
        self: *const Planner,
        d: *DrainingSub,
        page: *const v2.header_sync.HeadersPage,
        payload_len: u32,
    ) Error!void {
        assert(page.subscription_id == d.sub_id);
        if (page.count == 0) return error.InvalidMarker;
        if (page.header_bytes != self.header_bytes) return error.WrongHeaderSize;
        if (!std.mem.eql(u8, &page.initial_target_tip_hash, &d.target_hash)) {
            return error.TargetMismatch;
        }
        if (page.tree_aux_schema != .none) return error.SchemaMismatch;
        if (page.count > d.caps_headers or payload_len > d.caps_bytes) {
            return error.AboveAdvertisedCaps;
        }
        if (page.count > d.credit_headers or payload_len > d.credit_bytes) {
            return error.CreditExhausted;
        }
        if (page.reaches_initial_target and d.reached_target) return error.InvalidMarker;
        try verify_draining_parent(d, page);
        const last_hash = try self.verify_draining_headers(d, page);
        const last_height = page.common_ancestor_height + page.count;
        const ends_at_target = std.mem.eql(u8, &last_hash, &d.target_hash);
        if (!d.reached_target) {
            if (page.reaches_initial_target != ends_at_target) return error.InvalidMarker;
            if (ends_at_target and last_height != d.target_height) {
                return error.TargetHeightMismatch;
            }
            if (!ends_at_target and last_height >= d.target_height) return error.PastTarget;
        }
        d.credit_headers -= page.count;
        d.credit_bytes -= payload_len;
        d.pages_received += 1;
        if (page.reaches_initial_target) d.reached_target = true;
        d.cursor = .{
            .height = last_height,
            .hash = last_hash,
            .headers = d.cursor.headers + page.count,
            .bytes = d.cursor.bytes + payload_len,
        };
        assert(d.cursor.height == last_height);
    }

    fn verify_draining_parent(
        d: *const DrainingSub,
        page: *const v2.header_sync.HeadersPage,
    ) Error!void {
        assert(page.count >= 1);
        assert(d.locators.count >= 1);
        if (d.pages_received == 0) {
            if (d.reached_target) {
                if (page.common_ancestor_height != d.target_height or
                    !std.mem.eql(u8, &page.common_ancestor_hash, &d.target_hash))
                {
                    return error.InvalidParent;
                }
            }
            for (d.locators.slice(), d.locators.height_slice()) |loc, lh| {
                if (std.mem.eql(u8, &loc, &page.common_ancestor_hash)) {
                    if (lh != page.common_ancestor_height) return error.InvalidParent;
                    return;
                }
            }
            return error.InvalidParent;
        }
        if (page.common_ancestor_height != d.cursor.height or
            !std.mem.eql(u8, &page.common_ancestor_hash, &d.cursor.hash))
        {
            return error.InvalidParent;
        }
    }

    fn verify_draining_headers(
        self: *const Planner,
        d: *const DrainingSub,
        page: *const v2.header_sync.HeadersPage,
    ) Error![32]u8 {
        var prev_hash = page.common_ancestor_hash;
        for (0..page.count) |i| {
            const idx: u32 = @intCast(i);
            const raw = page.header_at(idx);
            var reader = try codec_chain.Reader.init(raw);
            const parsed = try block.Header.read(&reader, self.network);
            if (reader.left() != 0) return error.TrailingBytes;
            if (!std.mem.eql(u8, &parsed.parent, &prev_hash)) return error.InvalidLinkage;
            if (!d.reached_target and idx + 1 < page.count and
                std.mem.eql(u8, &parsed.hash, &d.target_hash))
            {
                return error.PastTarget;
            }
            if (!d.reached_target) {
                for (d.locators.slice()) |loc| {
                    if (std.mem.eql(u8, &parsed.hash, &loc)) return error.LowerLocatorPassed;
                }
            }
            prev_hash = parsed.hash;
        }
        assert(page.count >= 1);
        assert(!std.mem.eql(u8, &prev_hash, &page.common_ancestor_hash));
        return prev_hash;
    }

    fn match_first_page_locator(
        self: *const Planner,
        page: *const v2.header_sync.HeadersPage,
    ) Error!u8 {
        if (self.active.reached_target) {
            if (page.common_ancestor_height != self.active.target_height or
                !std.mem.eql(u8, &page.common_ancestor_hash, &self.active.target_hash))
            {
                return error.InvalidParent;
            }
        }
        const locs = self.active.locators.slice();
        const heights = self.active.locators.height_slice();
        for (locs, heights, 0..) |loc, lh, i| {
            if (std.mem.eql(u8, &loc, &page.common_ancestor_hash)) {
                if (lh != page.common_ancestor_height) return error.InvalidParent;
                assert(i < max_locators);
                return @intCast(i);
            }
        }
        return error.InvalidParent;
    }

    fn should_narrow_locator(self: *Planner, matched_idx: u8, matched_height: u32) bool {
        if (matched_idx == 0) return false;
        const higher_h = self.active.locators.heights[matched_idx - 1];
        assert(higher_h > matched_height);
        if (higher_h - matched_height <= max_direct_overlap) return false;
        if (self.rounds_used >= self.config.max_rounds) return false;
        self.probe_lo = matched_height;
        self.probe_hi = higher_h - 1;
        assert(self.probe_lo <= self.probe_hi);
        return true;
    }

    fn process_page_headers(
        self: *Planner,
        cat: *const catalog.Catalog,
        page: *const v2.header_sync.HeadersPage,
        now_seconds: u64,
    ) Error![32]u8 {
        const a = &self.active;
        var prev_hash = page.common_ancestor_hash;
        for (0..page.count) |i| {
            const idx: u32 = @intCast(i);
            const h = page.common_ancestor_height + 1 + idx;
            const raw = page.header_at(idx);
            var reader = try codec_chain.Reader.init(raw);
            const parsed = try block.Header.read(&reader, self.network);
            if (reader.left() != 0) return error.TrailingBytes;
            if (!std.mem.eql(u8, &parsed.parent, &prev_hash)) return error.InvalidLinkage;
            if (idx + 1 < page.count and std.mem.eql(u8, &parsed.hash, &a.target_hash)) {
                return error.PastTarget;
            }
            for (a.locators.slice()) |loc| {
                if (std.mem.eql(u8, &parsed.hash, &loc)) return error.LowerLocatorPassed;
            }
            try self.apply_single_header(cat, h, &parsed, page.body_size_at(idx), now_seconds);
            prev_hash = parsed.hash;
        }
        assert(!std.mem.eql(u8, &prev_hash, &page.common_ancestor_hash));
        return prev_hash;
    }

    fn apply_single_header(
        self: *Planner,
        cat: *const catalog.Catalog,
        height: u32,
        parsed: *const block.Header,
        body_size: u32,
        now_seconds: u64,
    ) Error!void {
        const a = &self.active;
        if (!a.diverged and height <= cat.height and
            std.mem.eql(u8, &parsed.hash, &cat.entries[height].hash))
        {
            _ = try headers.check_pow(self.network, parsed);
            a.ancestor_height = height;
            a.ancestor_hash = parsed.hash;
            return;
        }
        if (!a.diverged) {
            if (cat.height - a.ancestor_height > self.config.max_depth) return error.ForkTooDeep;
            a.fork_chain = try seed_fork_chain(cat, a.ancestor_height);
            a.ancestor_seed_work = a.fork_chain.work;
            a.local_suffix_work = try compute_local_suffix_work(cat, a.ancestor_height);
            a.peer_suffix_work = 0;
            a.diverged = true;
        }
        try a.fork_chain.advance(parsed, now_seconds);
        assert(a.fork_chain.height == height);
        assert(a.fork_chain.work > a.ancestor_seed_work);
        a.peer_suffix_work = a.fork_chain.work - a.ancestor_seed_work;
        if (self.retained_len < max_retained_headers) {
            self.retained[self.retained_len] = .{
                .height = height,
                .hash = parsed.hash,
                .parent = parsed.parent,
                .body_size = body_size,
            };
            self.retained_len += 1;
        }
    }

    fn finish_or_continue_probe(
        self: *Planner,
        cat: *const catalog.Catalog,
        ends_at_target: bool,
    ) Error!void {
        const a = &self.active;
        if (ends_at_target) a.reached_target = true;
        const fork_window_full = a.diverged and self.retained_len >= max_retained_headers;
        const budget_done = a.total_headers >= self.config.max_probe_headers or fork_window_full;
        if (ends_at_target or budget_done) {
            if (ends_at_target and !a.diverged) return error.InvalidTargetClaim;
            const is_reorg = a.ancestor_height < cat.height;
            if (a.diverged and a.peer_suffix_work > a.local_suffix_work) {
                self.decision = .{ .select_candidate = .{
                    .ancestor_height = a.ancestor_height,
                    .ancestor_hash = a.ancestor_hash,
                    .start_height = a.ancestor_height + 1,
                    .end_height = a.cursor.height,
                    .end_hash = a.cursor.hash,
                    .peer_target_height = a.target_height,
                    .peer_target_hash = a.target_hash,
                    .reaches_peer_tip = ends_at_target,
                    .is_reorg = is_reorg,
                    .local_height_at_decision = cat.height,
                    .local_tip_at_decision = cat.tip(),
                    .local_suffix_work = a.local_suffix_work,
                    .peer_suffix_work = a.peer_suffix_work,
                    .retained_count = self.retained_len,
                } };
                // Pause straight-line partial batches at zero credit so the next batch
                // resumes via `Grant` without consuming stock Zakura's `OPEN_WALKS` budget.
                if (!ends_at_target and !is_reorg and a.credit_headers == 0) {
                    a.paused_for_batch = true;
                    self.phase = .decided;
                    return;
                }
            } else {
                self.decision = .{ .rejected = .insufficient_work };
            }
            self.phase = .need_final_close;
            return;
        }
        self.maybe_prepare_grant();
    }

    fn maybe_prepare_grant(self: *Planner) void {
        const a = &self.active;
        if (a.grant_pending) return;
        const threshold = @max(self.config.page_window_headers / 2, 1);
        const remaining_to_target = a.target_height -| a.cursor.height;
        const remaining_budget = self.config.max_probe_headers -| a.total_headers;
        const remaining_retain: u32 = if (a.diverged)
            @as(u32, max_retained_headers) -| self.retained_len
        else
            remaining_budget;
        const want_total = @min(remaining_to_target, @min(remaining_budget, remaining_retain));
        if (want_total <= a.credit_headers) return;
        if (a.credit_headers > threshold) return;

        const room_window = self.config.page_window_headers -| a.credit_headers;
        const add_headers = @min(room_window, want_total - a.credit_headers);
        if (add_headers == 0) return;

        const smallest = v2.header_sync.smallest_page(self.header_bytes, .none);
        const target_bytes: u32 = @intCast(@min(
            @as(u64, a.credit_headers + add_headers) * @as(u64, smallest),
            @as(u64, v2.header_sync.max_push_credit_bytes),
        ));
        const add_bytes = target_bytes -| a.credit_bytes;
        const seq = a.next_seq;
        a.next_seq += 1;
        a.credit_headers += add_headers;
        a.credit_bytes += add_bytes;
        a.grant_req = .{
            .subscription_id = a.sub_id,
            .update_sequence = seq,
            .target_hash = a.target_hash,
            .acknowledged = a.cursor,
            .added_credit_headers = add_headers,
            .added_credit_bytes = add_bytes,
        };
        a.grant_pending = true;
        assert(a.credit_headers <= v2.header_sync.max_push_credit_headers);
        assert(a.credit_bytes <= v2.header_sync.max_push_credit_bytes);
    }

    fn handle_active_outcome(
        self: *Planner,
        cat: *const catalog.Catalog,
        code: v2.header_sync.OutcomeCode,
    ) Error!void {
        // Enforce Stream 5 v9 legal outcome windows (permit premature `subscription_closed`
        // to fail closed as `.premature_close` for standalone Planner callers).
        if ((code == .no_locator_intersection or code == .target_not_retained or
            code == .target_not_selected) and self.active.pages_received > 0)
        {
            return error.UnexpectedOutcome;
        }
        if (code == .history_pruned and self.active.reached_target) {
            return error.UnexpectedOutcome;
        }
        if (self.phase == .await_narrow_close or self.phase == .need_narrow_close) {
            if (code == .subscription_closed) {
                self.phase = .need_open;
                return;
            }
        }
        if (self.phase == .need_final_close) {
            self.phase = .decided;
            assert(self.decision != null);
            return;
        }
        switch (code) {
            .no_locator_intersection => {
                self.decision = .{ .rejected = .no_common_ancestor };
                self.phase = .decided;
            },
            .history_pruned => {
                self.decision = .{ .rejected = .history_pruned };
                self.phase = .decided;
            },
            .target_not_retained, .target_not_selected, .subscription_superseded => {
                if (try self.try_restart_moved_tip(cat)) return;
                self.decision = .{ .rejected = if (code == .subscription_superseded)
                    .premature_close
                else
                    .peer_tip_moved };
                self.phase = .decided;
            },
            .subscription_closed => {
                self.decision = .{ .rejected = .premature_close };
                self.phase = .decided;
            },
        }
        assert(self.phase == .decided);
    }

    fn try_restart_moved_tip(self: *Planner, cat: *const catalog.Catalog) Error!bool {
        assert(self.tip_restarts <= self.config.max_tip_restarts);
        const latest = self.latest_peer_status orelse return false;
        const changed = !std.mem.eql(u8, &latest.selected_tip_hash, &self.active.target_hash);
        if (!changed or self.tip_restarts >= self.config.max_tip_restarts) return false;
        self.tip_restarts += 1;
        try self.begin_from_status(cat, &latest);
        assert(self.tip_restarts <= self.config.max_tip_restarts);
        return true;
    }
};

test {
    _ = @import("locator_test.zig");
}
