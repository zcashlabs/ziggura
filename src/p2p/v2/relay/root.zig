//! Pure sans-I/O Zakura P2P v2 (`p2p-v2/5`) authenticated transaction relay state machine.
//!
//! Implements the two-stream Zakura `tx-relay` protocol (Data stream kind 9 v1, State stream
//! kind 10 v1, capability bit `1 << 11`) directly above the QUIC stream layer:
//! - Strictly bounded, startup-only memory (zero heap allocation, zero recursion, zero sockets).
//! - Explicit deterministic monotonic time (`now_ms: u64`) and non-zero multi-stream `wire_id`.
//! - Faithful stock Zakura rules: `InitiatorOnly` stream opening with 21-byte multi-stream
//!   preludes (`StreamPrelude || wire_id`), `Hello` negotiation (`1..=16` serves, `<= 2_000_000`
//!   bytes), `HAVE_RATE` sender/receiver byte-rate token buckets (`256_000` / `288_000` B/s),
//!   per-peer keyed skip-sets, parent-before-child `Have` ordering, adaptive request window
//!   (`initial = 5`, `MAX_OUTSTANDING_BYTES = 10_000_000`), two-stage request deadlines
//!   (first stall parks session for 180s; stall after readmission closes connection), and
//!   mempool-only exact-`WtxId` serving.
//! - Zero trust of unvalidated transaction bodies: inbound `Tx` frames are verified for exact
//!   announced size, structural decode (`transaction.Tx.decode`), and exact ZIP 239/244/229
//!   `digest.ids` match, then emitted as `.candidate_tx` events for separate host validation via
//!   `admission.Workspace.submit` (`admit_candidate` helper) and `on_verdict`.
//!
//! Provenance and licensing:
//! - Wire layout, close rows (`relay-close-3..12`, `conn-close-14..18`, `reg-close-1..4`),
//!   opening policy, `HAVE_RATE`, request window, and stall/park semantics: stock Zakura
//!   (`zakura-network/src/zakura/{tx_relay,handler/service_session,regulation/cadence.rs,
//!   transport/close.rs}`, dual-licensed MIT / Apache-2.0).
//! - Local pool, index, admission, and v2 codec integration: `src/mempool/pool.zig`,
//!   `src/storage/transactions/lookup.zig`,
//!   `src/mempool/admission.zig`, `src/chain/transaction.zig`, `src/chain/digest.zig`,
//!   `src/wire/v2/root.zig`.

const std = @import("std");
const assert = std.debug.assert;
const admission = @import("../../../mempool/root.zig").admission;
const bridge = @import("../../../state/root.zig").v7_bridge;
const digest = @import("../../../chain/root.zig").digest;
const index = @import("../../../state/root.zig").index;
const ledger = @import("../../../state/root.zig").ledger;
const tx_lookup = @import("../../../storage/root.zig").tx_query;
const txpool = @import("../../../mempool/root.zig").pool;
const v2 = @import("../../../wire/root.zig").v2;

pub const wire = @import("../../../wire/root.zig").tx_relay;
pub const streams = @import("streams.zig");
pub const state = @import("state.zig");

pub const cap_tx_relay: u64 = wire.cap_tx_relay;
pub const service_id = wire.service_id;
pub const data_stream_kind: u16 = wire.data_stream_kind;
pub const state_stream_kind: u16 = wire.state_stream_kind;
pub const data_stream_version: u16 = wire.data_stream_version;
pub const state_stream_version: u16 = wire.state_stream_version;
pub const data_frame_cap: u32 = wire.data_frame_cap;
pub const state_frame_cap: u32 = wire.state_frame_cap;

pub const TxId = wire.TxId;
pub const Hello = wire.Hello;
pub const HaveEntry = wire.HaveEntry;
pub const SessionPrelude = wire.SessionPrelude;
pub const StreamRole = streams.StreamRole;

/// QUIC application error codes matching stock Zakura `handler.rs` and `v2_exchange_control.zig`.
pub const close_neutral: u32 = 0;
pub const close_resource: u32 = 1;
pub const close_bad_prelude: u32 = 2;
pub const close_rate_limit: u32 = 3;
pub const close_oversize: u32 = 4;
pub const close_unknown_stream: u32 = 5;

/// Bounded per-frame outbound `Have` batch cap keeping `poll_action` stack frames tiny (< 8 KiB).
pub const max_have_emit_batch: u32 = 64;
const max_reset_queue: usize = 8;

comptime {
    assert(cap_tx_relay == 1 << 11);
    assert(max_have_emit_batch >= 1 and max_have_emit_batch <= wire.max_have_entries);
    assert(wire.have_payload_bound(max_have_emit_batch) + v2.frame_header_bytes <= data_frame_cap);
}

/// Explicit fail-closed error set for `Relay`.
pub const Error = wire.Error || streams.Error || txpool.Error || error{
    Closed,
    IneligibleOpener,
    InvalidConfig,
    InvalidState,
    NotInitialized,
    ParkCooldownActive,
    StreamMismatch,
    TimeReversed,
    UnknownStream,
    UnknownWaiter,
};

/// Connection role governing `SessionOpening::InitiatorOnly` stream setup.
pub const Role = enum(u8) {
    initiator = 1,
    responder = 2,
};

/// Lifecycle phase of a `Relay` session.
pub const Phase = enum(u8) {
    uninitialized = 0,
    opening,
    awaiting_streams,
    active,
    parked,
    ended,
    closed,
};

/// Stock Zakura close-spec row names recorded alongside `CloseAction`.
pub const CloseRow = enum(u8) {
    none = 0,
    relay_close_3,
    relay_close_4,
    relay_close_5,
    relay_close_6,
    relay_close_9,
    relay_close_10,
    relay_close_11,
    relay_close_12,
    conn_close_14,
    conn_close_16,
    conn_close_17,
    conn_close_18,
    reg_close_1,
    reg_close_2,
    reg_close_3,
    reg_close_4,
};

/// Machine close reason mirroring stock Zakura `tx_relay::machine::CloseReason`.
pub const CloseReason = enum(u8) {
    none = 0,
    ineligible_opener,
    bad_session_setup,
    malformed_frame,
    byte_rate_overrun,
    hello_twice,
    bad_hello,
    no_hello_first,
    requested_twice,
    too_many_requests,
    unrequested,
    wrong_size,
    wrong_id,
    undecodable,
    unresponsive,
    stopped_reading,
    local_shutdown,
};

/// Connection-level close instruction for the QUIC transport layer.
pub const CloseAction = struct {
    error_code: u32,
    reason: CloseReason,
    close_row: CloseRow = .none,
};

/// Static configuration for one per-peer `Relay` session.
pub const Config = struct {
    role: Role,
    /// Non-zero session wire ID used by `.initiator` when opening Data & State streams.
    wire_id: u64 = 1,
    /// Key for 64-bit keyed short IDs in the skip set (seed deterministically per node).
    short_id_key: u64 = 0x5a41_4b55_5241_5458,
    /// Requests we advertise in local `Hello.serves` (`1..=16`).
    local_serves: u16 = wire.max_serves,
    /// Largest tx body we accept in local `Hello.max_tx_bytes` (`1..=2_000_000`).
    local_max_tx_bytes: u32 = wire.max_tx_bytes,
    /// Negotiated connection-level `max_frame_bytes` from `ControlAck`.
    negotiated_max_frame_bytes: u32 = data_frame_cap,
    /// Negotiated connection-level `max_message_bytes` from `ControlAck`.
    negotiated_max_message_bytes: u32 = v2.handshake.local_max_message_bytes,
    /// Stream receive window sizing the receiver `HAVE_RATE` bucket depth.
    stream_receive_window_bytes: u64 = wire.default_stream_receive_window_bytes,
    /// Timeout for pairing both Data & State streams (`prelude_timeout`).
    setup_timeout_ms: u64 = streams.default_setup_timeout_ms,
    /// When true, `poll_action` holds further `Have` emission until `on_have_flushed()` is called.
    track_have_flush: bool = false,

    pub fn validate(self: Config) Error!void {
        if (self.role == .initiator and self.wire_id == 0) return error.InvalidConfig;
        if (self.local_serves == 0 or self.local_serves > wire.max_serves) {
            return error.InvalidConfig;
        }
        if (self.local_max_tx_bytes == 0 or self.local_max_tx_bytes > wire.max_tx_bytes) {
            return error.InvalidConfig;
        }
        if (!v2.frame_cap_carries_payload(self.negotiated_max_frame_bytes)) {
            return error.InvalidConfig;
        }
        if (self.negotiated_max_message_bytes == 0 or self.setup_timeout_ms == 0) {
            return error.InvalidConfig;
        }
        assert(self.local_serves >= 1 and self.local_serves <= wire.max_serves);
        assert(self.local_max_tx_bytes <= wire.max_tx_bytes);
    }
};

/// Startup caller-owned receive buffers borrowed by `Relay` (zero stack/heap copies).
pub const Buffers = struct {
    data_rx: []u8,
    state_rx: []u8,
};

/// Read-only host context supplied on event/action pumps (`Relay` never mutates `pool`).
pub const HostContext = struct {
    pool: *const txpool.Pool,
    tx_index: ?*const tx_lookup.QueryIndex = null,
};

/// Verified-hash untrusted transaction body emitted for separate host admission validation.
/// `raw` borrows directly from `Buffers.data_rx` until the next `poll_event` call.
pub const CandidateTx = struct {
    waiter: u64,
    id: TxId,
    version: u32,
    raw: []const u8,
};

/// Host validation verdict reported back via `Relay.on_verdict`.
pub const Verdict = enum(u8) {
    admitted = 0,
    already_present,
    rejected_cached,
    rejected_uncached,
    no_room,
};

/// Result of `admit_candidate` bridging `CandidateTx` into `admission.Workspace.submit`.
pub const AdmitOutcome = struct {
    verdict: Verdict,
    receipt: ?admission.Receipt = null,
    err: ?admission.Error = null,
};

/// Summary returned by `Relay.sync_pool`.
pub const SyncReport = struct {
    queued: u32 = 0,
    withdrawn: u32 = 0,
    skipped: u32 = 0,
};

/// Outbound QUIC stream open instruction emitted by `poll_action` (`.initiator` only).
pub const OpenStreamAction = struct {
    role: StreamRole,
    wire_id: u64,
    bytes: []const u8,
};

/// Outbound QUIC stream write instruction emitted by `poll_action`.
pub const SendBytesAction = struct {
    role: StreamRole,
    stream_id: u64,
    bytes: []const u8,
    is_have: bool,
};

/// Outbound QUIC `RESET_STREAM` instruction emitted by `poll_action`.
pub const ResetStreamAction = struct {
    stream_id: u64,
    error_code: u32,
};

/// Bounded outbound transport action returned by `Relay.poll_action`.
pub const Action = union(enum) {
    open_stream: OpenStreamAction,
    send_bytes: SendBytesAction,
    reset_stream: ResetStreamAction,
    close_connection: CloseAction,
};

/// Summary emitted when an inbound `Have` frame is processed.
pub const HaveSummary = struct {
    count: u32,
    queued: u32,
    skipped: u32,
    overflow: u32,
};

/// Inbound or timer event emitted by `Relay.poll_event`.
pub const Event = union(enum) {
    peer_hello: Hello,
    have_received: HaveSummary,
    candidate_tx: CandidateTx,
    late_tx_dropped: TxId,
    not_found_received: TxId,
    get_txs_received: struct { id: TxId, servable: bool },
    request_timed_out: TxId,
    session_parked: struct { cooldown_until_ms: u64 },
    session_ended,
    close_connection: CloseAction,
};

/// Result of `Relay.on_remote_stream`.
pub const RemoteStreamOutcome = enum(u8) {
    waiting_for_sibling,
    session_active,
    setup_conflict_reset,
};

/// Read-only per-session observability counters.
pub const Stats = struct {
    phase: Phase = .uninitialized,
    window: u16 = state.initial_window,
    in_flight_requests: u32 = 0,
    in_flight_submissions: u32 = 0,
    pending_count: u32 = 0,
    announced_count: u32 = 0,
    serving_count: u32 = 0,
    have_frames_received: u32 = 0,
    have_frames_sent: u32 = 0,
    have_overflow_drops: u32 = 0,
    get_txs_sent: u32 = 0,
    get_txs_received: u32 = 0,
    txs_served: u32 = 0,
    txs_received: u32 = 0,
    late_txs_dropped: u32 = 0,
    not_found_sent: u32 = 0,
    not_found_received: u32 = 0,
    request_timeouts: u32 = 0,
    parks: u32 = 0,
};

const ResetEntry = struct {
    stream_id: u64,
    error_code: u32,
};

/// Pure sans-I/O Zakura P2P v2 authenticated transaction relay state machine.
/// Initialize in-place via `init` at startup storage to avoid large stack frames.
pub const Relay = struct {
    phase: Phase = .uninitialized,
    config: Config = .{ .role = .initiator },
    last_ms: u64 = 0,
    pool_seq: u64 = 0,

    // Connection-scoped state preserved across `reopen` (stock invariants).
    have_tx_bucket: wire.ByteBucket = undefined,
    have_rx_bucket: wire.ByteBucket = undefined,
    parked_until_ms: u64 = 0,
    readmitted: bool = false,
    buckets_initialized: bool = false,

    // Stream binding & framing.
    setup: streams.SetupTracker = .{},
    data_stream_id: ?u64 = null,
    state_stream_id: ?u64 = null,
    data_open_emitted: bool = false,
    state_open_emitted: bool = false,
    data_inbound_cap: u32 = data_frame_cap,
    state_inbound_cap: u32 = state_frame_cap,
    data_outbound_cap: u32 = data_frame_cap,
    state_outbound_cap: u32 = state_frame_cap,
    data_reader: streams.FrameReader = undefined,
    state_reader: streams.FrameReader = undefined,

    // Session protocol state.
    hello_sent: bool = false,
    peer_hello: ?Hello = null,
    window: u16 = state.initial_window,
    next_waiter: u64 = 1,
    have_in_flight: bool = false,
    have_retry_at_ms: ?u64 = null,
    close_info: ?CloseAction = null,
    close_action_emitted: bool = false,
    pending_park_event: bool = false,
    pending_end_event: bool = false,
    pending_close_event: bool = false,

    // Reset & timeout event queues.
    reset_queue: [max_reset_queue]ResetEntry = undefined,
    reset_len: u32 = 0,
    timeout_queue: [wire.max_serves]TxId = undefined,
    timeout_len: u32 = 0,

    // Bounded bookkeeping tables (always accessed via pointer helpers).
    pending: state.PendingQueue = .{},
    requests: state.RequestTable = .{},
    serving: state.ServeQueue = .{},
    not_found_out: state.NotFoundQueue = .{},
    submissions: state.SubmissionTable = .{},
    announced: state.AnnouncedSet = .{},
    known: state.KnownSet = .{},
    tried: state.IdRing(state.max_tried_txs) = .{},
    rejected: state.IdRing(state.max_rejected_txs) = .{},
    counters: Stats = .{},

    /// Initializes `self` in-place with caller-owned startup `buffers`.
    pub fn init(self: *Relay, config: Config, buffers: Buffers) Error!void {
        try config.validate();
        const data_in = inbound_cap(config, data_frame_cap);
        const state_in = inbound_cap(config, state_frame_cap);
        if (buffers.data_rx.len < data_in or buffers.state_rx.len < state_in) {
            return error.BufferTooSmall;
        }
        self.phase = .uninitialized;
        self.config = config;
        self.last_ms = 0;
        self.pool_seq = 0;
        self.parked_until_ms = 0;
        self.readmitted = false;
        self.buckets_initialized = false;
        self.data_inbound_cap = data_in;
        self.state_inbound_cap = state_in;
        self.data_reader = streams.FrameReader.init(buffers.data_rx);
        self.state_reader = streams.FrameReader.init(buffers.state_rx);
        self.setup = streams.SetupTracker.init(config.setup_timeout_ms);
        self.close_info = null;
        self.close_action_emitted = false;
        self.pending_close_event = false;
        self.reset_len = 0;
        self.counters = .{};
        self.clear_session_tables();
        self.phase = .ended;
        assert(self.data_reader.buf.ptr == buffers.data_rx.ptr);
        assert(self.state_reader.buf.ptr == buffers.state_rx.ptr);
    }

    /// Starts the first `tx-relay` session after `p2p-v2/5` control handshake completes.
    pub fn start(self: *Relay, now_ms: u64) Error!void {
        if (self.phase == .uninitialized) return error.NotInitialized;
        if (self.phase == .closed) return error.Closed;
        if (self.phase != .ended) return error.InvalidState;
        try self.advance_clock(now_ms);
        self.have_tx_bucket = wire.ByteBucket.init_have_sender(now_ms);
        self.have_rx_bucket = wire.ByteBucket.init_have_receiver(
            self.config.stream_receive_window_bytes,
            now_ms,
            now_ms,
        );
        self.buckets_initialized = true;
        self.begin_session(self.config.wire_id);
        assert(self.buckets_initialized);
        assert(self.phase == .opening or self.phase == .awaiting_streams);
    }

    /// Reopens a clean session on the same connection (`reopen: true`), preserving the
    /// connection's `HAVE_RATE` buckets and park/readmission state.
    pub fn reopen(self: *Relay, new_wire_id: u64, now_ms: u64) Error!void {
        if (self.phase == .uninitialized) return error.NotInitialized;
        if (self.phase == .closed) return error.Closed;
        if (self.phase != .ended and self.phase != .parked) return error.InvalidState;
        if (!self.buckets_initialized) return error.InvalidState;
        try self.advance_clock(now_ms);
        if (self.config.role == .initiator and new_wire_id == 0) return error.ZeroWireId;
        if (now_ms < self.parked_until_ms) return error.ParkCooldownActive;
        if (self.phase == .parked or self.parked_until_ms > 0) {
            self.readmitted = true;
            self.parked_until_ms = 0;
        } else {
            self.readmitted = false;
        }
        self.config.wire_id = new_wire_id;
        self.begin_session(new_wire_id);
        assert(self.phase == .opening or self.phase == .awaiting_streams);
        assert(self.peer_hello == null);
    }

    /// Binds an initiator-opened QUIC bidirectional stream ID after `poll_action(.open_stream)`.
    pub fn bind_local_stream(
        self: *Relay,
        role: StreamRole,
        stream_id: u64,
        now_ms: u64,
    ) Error!void {
        if (self.phase != .opening) return error.InvalidState;
        if (self.config.role != .initiator) return error.IneligibleOpener;
        try self.advance_clock(now_ms);
        switch (role) {
            .data => {
                if (self.data_stream_id != null) return error.InvalidState;
                self.data_stream_id = stream_id;
            },
            .state => {
                if (self.state_stream_id != null) return error.InvalidState;
                self.state_stream_id = stream_id;
            },
        }
        if (self.data_stream_id != null and self.state_stream_id != null) {
            if (self.data_stream_id.? == self.state_stream_id.?) return error.StreamMismatch;
            self.phase = .active;
            assert(self.data_stream_id.? != self.state_stream_id.?);
        }
        assert(self.data_stream_id != null or self.state_stream_id != null);
    }

    /// Admits an incoming remote Data (9) or State (10) stream prelude (`.responder` only).
    pub fn on_remote_stream(
        self: *Relay,
        stream_id: u64,
        prelude: SessionPrelude,
        now_ms: u64,
    ) Error!RemoteStreamOutcome {
        if (self.phase == .uninitialized) return error.NotInitialized;
        if (self.phase == .closed) return error.Closed;
        try self.advance_clock(now_ms);
        if (self.config.role != .responder) {
            self.fail_close(close_bad_prelude, .ineligible_opener, .conn_close_17);
            return error.IneligibleOpener;
        }
        if (self.phase != .awaiting_streams) return error.InvalidState;
        const arrival = self.setup.arrive(stream_id, prelude, now_ms) catch |err| {
            self.fail_close(close_bad_prelude, .bad_session_setup, .conn_close_17);
            return err;
        };
        return switch (arrival) {
            .waiting => .waiting_for_sibling,
            .conflict => |c| blk: {
                self.enqueue_reset(c.dropped_stream_id, close_resource);
                self.enqueue_reset(c.incoming_stream_id, close_resource);
                break :blk .setup_conflict_reset;
            },
            .complete => |paired| blk: {
                self.data_stream_id = paired.data_stream_id;
                self.state_stream_id = paired.state_stream_id;
                self.data_outbound_cap = @min(self.data_inbound_cap, paired.data_peer_cap);
                self.state_outbound_cap = @min(self.state_inbound_cap, paired.state_peer_cap);
                self.phase = .active;
                assert(self.data_stream_id.? != self.state_stream_id.?);
                assert(v2.frame_cap_carries_payload(self.data_outbound_cap));
                break :blk .session_active;
            },
        };
    }

    /// Feeds raw inbound QUIC bytes for either the Data or State stream into the frame reader.
    pub fn on_stream_bytes(
        self: *Relay,
        stream_id: u64,
        bytes: []const u8,
        fin: bool,
        now_ms: u64,
    ) Error!void {
        if (self.phase == .uninitialized) return error.NotInitialized;
        if (self.phase == .closed) return error.Closed;
        if (self.phase != .active and self.phase != .opening) return error.InvalidState;
        try self.advance_clock(now_ms);

        const role = self.role_for_stream(stream_id) orelse return error.UnknownStream;
        const reader = if (role == .data) &self.data_reader else &self.state_reader;
        reader.feed(bytes, fin) catch |err| {
            self.fail_close(close_oversize, .malformed_frame, .reg_close_1);
            return err;
        };
        assert(reader.buffered() <= reader.buf.len);
        assert(!fin or reader.fin_received);
    }

    /// Handles a peer `RESET_STREAM` or `STOP_SENDING` on one of the two relay streams.
    pub fn on_stream_reset(self: *Relay, stream_id: u64, error_code: u32, now_ms: u64) Error!void {
        _ = error_code;
        if (self.phase == .uninitialized) return error.NotInitialized;
        if (self.phase == .closed) return;
        try self.advance_clock(now_ms);
        const role = self.role_for_stream(stream_id) orelse return error.UnknownStream;
        const sibling = if (role == .data) self.state_stream_id else self.data_stream_id;
        if (sibling) |sid| self.enqueue_reset(sid, close_neutral);
        self.retire_session(.ended);
        self.pending_end_event = true;
        assert(self.phase == .ended);
        assert(self.data_stream_id == null and self.state_stream_id == null);
    }

    /// Signals that the transport writer queue is full (peer stopped reading -> stall rule).
    pub fn on_writer_stalled(self: *Relay, now_ms: u64) Error!void {
        if (self.phase == .uninitialized) return error.NotInitialized;
        if (self.phase != .active) return;
        try self.advance_clock(now_ms);
        self.handle_stall(.stopped_reading, now_ms);
        assert(self.phase == .parked or self.phase == .closed);
        assert(self.data_stream_id == null or self.phase == .closed);
    }

    /// Notifies `Relay` that the last emitted `Have` frame has been written to the QUIC stream.
    pub fn on_have_flushed(self: *Relay) void {
        assert(self.phase != .uninitialized);
        self.have_in_flight = false;
        assert(!self.have_in_flight);
    }

    /// Advances deterministic timers: setup timeout and two-stage request deadlines.
    pub fn tick(self: *Relay, now_ms: u64) Error!void {
        if (self.phase == .uninitialized) return error.NotInitialized;
        if (self.phase == .closed) return;
        try self.advance_clock(now_ms);

        if (self.phase == .awaiting_streams) {
            if (self.setup.expire(now_ms)) |dropped| {
                self.enqueue_reset(dropped, close_resource);
            }
            return;
        }
        if (self.phase != .active) return;
        self.expire_requests(now_ms);
        assert(self.phase == .active or self.phase == .parked or self.phase == .closed);
        assert(self.last_ms == now_ms);
    }

    /// Applies the host's admission verdict for a previously emitted `.candidate_tx`.
    pub fn on_verdict(self: *Relay, waiter: u64, verdict: Verdict, now_ms: u64) Error!void {
        if (self.phase == .uninitialized) return error.NotInitialized;
        try self.advance_clock(now_ms);
        const subs = &self.submissions;
        const was_full = self.in_flight_count() >= self.window;
        const sub = subs.remove_waiter(waiter) orelse return error.UnknownWaiter;
        const known = &self.known;
        known.mark(sub.id.short_id(self.config.short_id_key), self.pool_seq);

        switch (verdict) {
            .admitted => {
                if (was_full) {
                    const cap = if (self.peer_hello) |h| h.serves else state.initial_window;
                    self.window = @min(self.window +| 1, cap);
                }
            },
            .already_present => self.shrink_window(),
            .rejected_cached => {
                self.shrink_window();
                const rej = &self.rejected;
                rej.insert(sub.id);
                const tried = &self.tried;
                tried.insert(sub.id);
            },
            .rejected_uncached => {
                self.shrink_window();
                const tried = &self.tried;
                tried.insert(sub.id);
            },
            .no_room => {
                self.shrink_window();
            },
        }
        assert(self.window >= 1 and self.window <= wire.max_serves);
        assert(!subs.contains_id(sub.id) or subs.len > 0);
    }

    /// Clears the tip-scoped exact rejection cache when the local best chain tip changes.
    pub fn on_tip_change(self: *Relay) void {
        assert(self.phase != .uninitialized);
        const rej = &self.rejected;
        rej.clear();
        assert(rej.len == 0);
    }

    /// Queues one newly admitted mempool transaction for `Have` announcement if not skipped.
    pub fn announce_tx(self: *Relay, id: TxId) bool {
        assert(self.phase != .uninitialized);
        if (self.phase != .active) return false;
        if (self.should_skip_advert(id)) return false;
        self.pool_seq +|= 1;
        const ann = &self.announced;
        const queued = ann.queue(id, self.pool_seq);
        assert(!queued or ann.contains(id));
        return queued;
    }

    /// Withdraws an announcement when a transaction leaves the local mempool.
    pub fn forget_tx(self: *Relay, id: TxId) void {
        assert(self.phase != .uninitialized);
        const ann = &self.announced;
        ann.remove(id);
        const known = &self.known;
        known.forget(id.short_id(self.config.short_id_key));
        assert(!ann.contains(id));
    }

    /// Synchronizes outbound adverts against `ctx.pool` using caller-supplied `scratch_txids`.
    pub fn sync_pool(self: *Relay, ctx: HostContext, scratch_txids: [][32]u8) Error!SyncReport {
        if (self.phase == .uninitialized) return error.NotInitialized;
        var report: SyncReport = .{};
        const ann = &self.announced;
        report.withdrawn = ann.retain_in_pool(ctx.pool);
        if (self.phase != .active or ctx.pool.count == 0) return report;

        const ordered = try ctx.pool.ordered_txids(scratch_txids);
        self.pool_seq +|= 1;
        for (ordered) |txid| {
            const view = ctx.pool.get(txid) orelse continue;
            const id = TxId.from_digest_ids(view.ids);
            if (self.should_skip_advert(id) or ann.contains(id)) {
                report.skipped += 1;
                continue;
            }
            if (ann.queue(id, self.pool_seq)) {
                report.queued += 1;
            } else {
                report.skipped += 1;
            }
        }
        assert(report.queued + report.skipped == ordered.len);
        assert(ann.len <= state.max_announced_txs);
        return report;
    }

    /// Processes and returns the next decoded inbound frame or lifecycle event (zero heap).
    pub fn poll_event(self: *Relay, ctx: HostContext, now_ms: u64) Error!?Event {
        if (self.phase == .uninitialized) return error.NotInitialized;
        try self.advance_clock(now_ms);
        assert(self.last_ms == now_ms);

        if (self.pending_close_event) {
            self.pending_close_event = false;
            return .{ .close_connection = self.close_info.? };
        }
        if (self.pending_park_event) {
            self.pending_park_event = false;
            return .{ .session_parked = .{ .cooldown_until_ms = self.parked_until_ms } };
        }
        if (self.pending_end_event) {
            self.pending_end_event = false;
            return .session_ended;
        }
        if (self.timeout_len > 0) {
            return .{ .request_timed_out = self.pop_timeout_event() };
        }
        if (self.phase != .active) return null;

        assert(self.data_stream_id != null and self.state_stream_id != null);
        if (try self.poll_state_stream(ctx, now_ms)) |ev| return ev;
        if (try self.poll_data_stream(ctx, now_ms)) |ev| return ev;
        return self.check_clean_fin();
    }

    /// Emits the next bounded outbound transport action into `out_buf` (zero heap).
    pub fn poll_action(self: *Relay, ctx: HostContext, out_buf: []u8, now_ms: u64) Error!?Action {
        if (self.phase == .uninitialized) return error.NotInitialized;
        try self.advance_clock(now_ms);
        assert(self.last_ms == now_ms);

        if (self.close_info) |ca| {
            if (!self.close_action_emitted) {
                self.close_action_emitted = true;
                return .{ .close_connection = ca };
            }
            return null;
        }
        if (self.reset_len > 0) {
            const rst = self.pop_reset();
            return .{ .reset_stream = .{
                .stream_id = rst.stream_id,
                .error_code = rst.error_code,
            } };
        }
        if (self.phase == .opening) return self.poll_open_action(out_buf);
        if (self.phase != .active) return null;

        assert(self.data_stream_id != null and self.state_stream_id != null);
        if (try self.poll_state_outbound(out_buf, now_ms)) |act| return act;
        return self.poll_data_outbound(ctx, out_buf, now_ms);
    }

    /// Marks the relay closed locally for clean shutdown.
    pub fn close_local(self: *Relay) void {
        assert(self.phase != .uninitialized);
        self.fail_close(close_neutral, .local_shutdown, .none);
        assert(self.phase == .closed);
    }

    /// Earliest upcoming timer timestamp (`now_ms` scale) so callers never busy-poll.
    pub fn next_wake_ms(self: *const Relay, now_ms: u64) ?u64 {
        assert(self.phase != .uninitialized);
        if (self.phase == .closed) return null;
        if (self.phase == .awaiting_streams) return self.setup.next_deadline_ms();
        if (self.phase == .parked) {
            return if (self.parked_until_ms > now_ms) self.parked_until_ms else null;
        }
        if (self.phase != .active) return null;
        const reqs = &self.requests;
        var earliest = reqs.next_deadline_ms();
        if (self.have_retry_at_ms) |at| {
            if (at > now_ms) {
                earliest = if (earliest) |cur| @min(cur, at) else at;
            }
        }
        assert(reqs.len <= wire.max_serves);
        return earliest;
    }

    /// Returns whether the relay is actively exchanging messages on both paired streams.
    pub fn is_active(self: *const Relay) bool {
        const active = self.phase == .active;
        assert(!active or (self.data_stream_id != null and self.state_stream_id != null));
        assert(!active or self.close_info == null);
        return active;
    }

    /// Returns whether the relay has failed closed or shut down locally.
    pub fn is_closed(self: *const Relay) bool {
        const closed = self.phase == .closed;
        assert(!closed or self.close_info != null);
        assert(self.phase != .active or !closed);
        return closed;
    }

    /// Returns the recorded `CloseAction` once closed.
    pub fn close_action(self: *const Relay) ?CloseAction {
        if (self.close_info != null) assert(self.phase == .closed);
        assert(self.close_info == null or self.close_info.?.reason != .none);
        return self.close_info;
    }

    /// Returns a snapshot of current relay counters and window state.
    pub fn stats(self: *const Relay) Stats {
        const reqs = &self.requests;
        const subs = &self.submissions;
        const pend = &self.pending;
        const ann = &self.announced;
        const srv = &self.serving;
        var out = self.counters;
        out.phase = self.phase;
        out.window = self.window;
        out.in_flight_requests = reqs.len;
        out.in_flight_submissions = subs.len;
        out.pending_count = pend.len;
        out.announced_count = ann.len;
        out.serving_count = srv.len;
        assert(out.in_flight_requests <= wire.max_serves);
        assert(out.serving_count <= wire.max_serves);
        return out;
    }

    // --- Internal helpers ---

    fn advance_clock(self: *Relay, now_ms: u64) Error!void {
        if (now_ms < self.last_ms) return error.TimeReversed;
        self.last_ms = now_ms;
        assert(self.last_ms == now_ms);
        assert(self.window >= 1);
    }

    fn begin_session(self: *Relay, wire_id: u64) void {
        assert(self.buckets_initialized);
        self.clear_session_tables();
        self.setup.clear();
        self.data_stream_id = null;
        self.state_stream_id = null;
        self.data_open_emitted = false;
        self.state_open_emitted = false;
        self.data_outbound_cap = self.data_inbound_cap;
        self.state_outbound_cap = self.state_inbound_cap;
        self.data_reader.reset();
        self.state_reader.reset();
        self.hello_sent = false;
        self.peer_hello = null;
        self.window = state.initial_window;
        self.have_in_flight = false;
        self.have_retry_at_ms = null;
        self.pending_park_event = false;
        self.pending_end_event = false;
        self.timeout_len = 0;
        self.config.wire_id = wire_id;
        self.phase = if (self.config.role == .initiator) .opening else .awaiting_streams;
        assert(self.phase == .opening or self.phase == .awaiting_streams);
    }

    fn clear_session_tables(self: *Relay) void {
        const pend = &self.pending;
        const reqs = &self.requests;
        const srv = &self.serving;
        const nf = &self.not_found_out;
        const subs = &self.submissions;
        const ann = &self.announced;
        const known = &self.known;
        const tried = &self.tried;
        const rej = &self.rejected;
        pend.clear();
        reqs.clear();
        srv.clear();
        nf.clear();
        subs.clear();
        ann.clear();
        known.clear();
        tried.clear();
        rej.clear();
        assert(pend.len == 0 and reqs.len == 0);
        assert(ann.len == 0 and srv.len == 0);
    }

    fn retire_session(self: *Relay, next_phase: Phase) void {
        assert(next_phase == .ended or next_phase == .parked);
        self.clear_session_tables();
        self.data_stream_id = null;
        self.state_stream_id = null;
        self.data_reader.reset();
        self.state_reader.reset();
        self.peer_hello = null;
        self.hello_sent = false;
        self.have_in_flight = false;
        if (next_phase == .ended) {
            self.readmitted = false;
            self.parked_until_ms = 0;
        }
        self.phase = next_phase;
        assert(self.phase == next_phase);
    }

    fn fail_close(self: *Relay, code: u32, reason: CloseReason, row: CloseRow) void {
        assert(reason != .none);
        if (self.close_info == null) {
            self.close_info = .{ .error_code = code, .reason = reason, .close_row = row };
            self.pending_close_event = true;
        }
        self.phase = .closed;
        assert(self.phase == .closed);
    }

    fn handle_stall(self: *Relay, reason: CloseReason, now_ms: u64) void {
        assert(reason == .unresponsive or reason == .stopped_reading);
        if (!self.readmitted) {
            if (self.data_stream_id) |sid| self.enqueue_reset(sid, close_neutral);
            if (self.state_stream_id) |sid| self.enqueue_reset(sid, close_neutral);
            self.parked_until_ms = now_ms +| state.park_cooldown_ms;
            self.counters.parks +|= 1;
            self.retire_session(.parked);
            self.pending_park_event = true;
            assert(self.phase == .parked);
        } else {
            self.fail_close(close_neutral, reason, .none);
            assert(self.phase == .closed);
        }
    }

    fn role_for_stream(self: *const Relay, stream_id: u64) ?StreamRole {
        assert(self.data_stream_id == null or
            self.state_stream_id == null or
            self.data_stream_id.? != self.state_stream_id.?);
        if (self.data_stream_id) |id| {
            if (id == stream_id) return .data;
        }
        if (self.state_stream_id) |id| {
            if (id == stream_id) return .state;
        }
        assert(self.data_stream_id != stream_id and self.state_stream_id != stream_id);
        return null;
    }

    fn in_flight_count(self: *const Relay) u32 {
        const reqs = &self.requests;
        const subs = &self.submissions;
        assert(reqs.len <= wire.max_serves);
        const total = reqs.len + subs.len;
        assert(total <= wire.max_serves * 2);
        return total;
    }

    fn shrink_window(self: *Relay) void {
        assert(self.window >= 1);
        if (self.window > state.initial_window) {
            self.window -= 1;
        }
        assert(self.window >= 1);
    }

    fn should_skip_advert(self: *const Relay, id: TxId) bool {
        const known = &self.known;
        const pend = &self.pending;
        const reqs = &self.requests;
        const subs = &self.submissions;
        const short = id.short_id(self.config.short_id_key);
        const skip = known.contains(short) or
            pend.contains(id) or
            reqs.contains(id) or
            subs.contains_id(id);
        assert(reqs.len <= wire.max_serves);
        assert(subs.len <= wire.max_serves);
        return skip;
    }

    fn enqueue_reset(self: *Relay, stream_id: u64, error_code: u32) void {
        assert(self.reset_len <= max_reset_queue);
        if (self.reset_len >= max_reset_queue) return;
        self.reset_queue[self.reset_len] = .{ .stream_id = stream_id, .error_code = error_code };
        self.reset_len += 1;
        assert(self.reset_len <= max_reset_queue);
    }

    fn pop_reset(self: *Relay) ResetEntry {
        assert(self.reset_len > 0 and self.reset_len <= max_reset_queue);
        const first = self.reset_queue[0];
        var i: usize = 0;
        while (i + 1 < self.reset_len) : (i += 1) {
            self.reset_queue[i] = self.reset_queue[i + 1];
        }
        self.reset_len -= 1;
        assert(self.reset_len < max_reset_queue);
        return first;
    }

    fn pop_timeout_event(self: *Relay) TxId {
        assert(self.timeout_len > 0 and self.timeout_len <= wire.max_serves);
        const first = self.timeout_queue[0];
        var i: usize = 0;
        while (i + 1 < self.timeout_len) : (i += 1) {
            self.timeout_queue[i] = self.timeout_queue[i + 1];
        }
        self.timeout_len -= 1;
        assert(self.timeout_len < wire.max_serves);
        return first;
    }

    fn expire_requests(self: *Relay, now_ms: u64) void {
        const reqs = &self.requests;
        const tried = &self.tried;
        var missed_any = false;
        var unresponsive = false;
        for (reqs.items[0..reqs.len]) |*req| {
            if (req.active and now_ms >= req.deadline_ms) {
                const span = req.deadline_ms -| req.sent_ms;
                req.gives_up_at_ms = req.deadline_ms +| span;
                req.active = false;
                missed_any = true;
                self.counters.request_timeouts +|= 1;
                tried.insert(req.id);
                if (self.timeout_len < wire.max_serves) {
                    self.timeout_queue[self.timeout_len] = req.id;
                    self.timeout_len += 1;
                }
                if (now_ms >= req.gives_up_at_ms) unresponsive = true;
            } else if (!req.active and now_ms >= req.gives_up_at_ms) {
                unresponsive = true;
            }
        }
        if (missed_any) self.window = @max(self.window / 2, 1);
        if (unresponsive) self.handle_stall(.unresponsive, now_ms);
        assert(self.window >= 1);
        assert(self.timeout_len <= wire.max_serves);
    }

    fn poll_state_stream(self: *Relay, ctx: HostContext, now_ms: u64) Error!?Event {
        assert(self.phase == .active);
        assert(self.state_inbound_cap <= state_frame_cap);
        const frame = self.state_reader.next_frame(self.state_inbound_cap) catch |err| {
            return self.close_on_frame_error(err);
        } orelse return null;
        const msg = wire.decode_state_frame(frame) catch |err| {
            return self.close_on_frame_error(err);
        };
        return switch (msg) {
            .hello => |h| self.handle_hello(h),
            .get_txs => |id| self.handle_get_txs(ctx, id, now_ms),
            .not_found => |id| self.handle_not_found(ctx, id, now_ms),
        };
    }

    fn poll_data_stream(self: *Relay, ctx: HostContext, now_ms: u64) Error!?Event {
        assert(self.phase == .active);
        assert(self.data_inbound_cap <= data_frame_cap);
        const frame = self.data_reader.next_frame(self.data_inbound_cap) catch |err| {
            return self.close_on_frame_error(err);
        } orelse return null;
        const msg = wire.decode_data_frame(frame) catch |err| {
            return self.close_on_frame_error(err);
        };
        return switch (msg) {
            .have => |view| self.handle_have(ctx, view, frame.payload.len, now_ms),
            .tx => |tx_view| self.handle_tx(tx_view),
        };
    }

    fn check_clean_fin(self: *Relay) ?Event {
        assert(self.phase == .active);
        const data_eof = self.data_reader.fin_received and self.data_reader.buffered() == 0;
        const state_eof = self.state_reader.fin_received and self.state_reader.buffered() == 0;
        if (!data_eof and !state_eof) return null;
        if (data_eof) {
            if (self.state_stream_id) |sid| self.enqueue_reset(sid, close_neutral);
        } else if (self.data_stream_id) |sid| {
            self.enqueue_reset(sid, close_neutral);
        }
        self.retire_session(.ended);
        assert(self.phase == .ended);
        return .session_ended;
    }

    fn close_on_frame_error(self: *Relay, err: anyerror) Event {
        const mapped = map_frame_error(err);
        self.fail_close(mapped.error_code, mapped.reason, mapped.close_row);
        self.pending_close_event = false;
        assert(self.phase == .closed);
        assert(self.close_info != null);
        return .{ .close_connection = self.close_info.? };
    }

    fn handle_hello(self: *Relay, hello: Hello) Event {
        if (self.peer_hello != null) {
            self.fail_close(close_bad_prelude, .hello_twice, .relay_close_4);
            self.pending_close_event = false;
            return .{ .close_connection = self.close_info.? };
        }
        if (hello.serves == 0 or
            hello.serves > wire.max_serves or
            hello.max_tx_bytes > wire.max_tx_bytes)
        {
            self.fail_close(close_bad_prelude, .bad_hello, .relay_close_5);
            self.pending_close_event = false;
            return .{ .close_connection = self.close_info.? };
        }
        self.peer_hello = hello;
        self.window = @min(state.initial_window, hello.serves);
        assert(self.window >= 1 and self.window <= hello.serves);
        assert(self.peer_hello != null);
        return .{ .peer_hello = hello };
    }

    fn handle_get_txs(self: *Relay, ctx: HostContext, id: TxId, now_ms: u64) Event {
        const hello = self.peer_hello orelse {
            self.fail_close(close_bad_prelude, .no_hello_first, .relay_close_6);
            self.pending_close_event = false;
            return .{ .close_connection = self.close_info.? };
        };
        const srv = &self.serving;
        if (srv.contains(id)) {
            self.fail_close(close_resource, .requested_twice, .none);
            self.pending_close_event = false;
            return .{ .close_connection = self.close_info.? };
        }
        if (srv.len >= self.config.local_serves) {
            self.fail_close(close_resource, .too_many_requests, .none);
            self.pending_close_event = false;
            return .{ .close_connection = self.close_info.? };
        }
        self.counters.get_txs_received +|= 1;
        const ann = &self.announced;
        const was_sent = ann.is_sent(id);
        const maybe_view = ctx.pool.get_by_wtxid(id.to_digest_ids());
        const servable = was_sent and
            maybe_view != null and
            maybe_view.?.raw.len > 0 and
            maybe_view.?.raw.len <= hello.max_tx_bytes;
        if (servable) {
            srv.push(id);
        } else {
            if (was_sent) ann.remove(id);
            const nf = &self.not_found_out;
            if (!nf.push(id)) {
                self.handle_stall(.stopped_reading, now_ms);
                self.pending_park_event = false;
                self.pending_close_event = false;
                if (self.phase == .parked) {
                    return .{ .session_parked = .{ .cooldown_until_ms = self.parked_until_ms } };
                }
                return .{ .close_connection = self.close_info.? };
            }
        }
        assert(srv.len <= self.config.local_serves);
        assert(srv.len <= wire.max_serves);
        return .{ .get_txs_received = .{ .id = id, .servable = servable } };
    }

    fn handle_not_found(self: *Relay, ctx: HostContext, id: TxId, now_ms: u64) Event {
        const reqs = &self.requests;
        const req = reqs.remove(id) orelse {
            self.fail_close(close_bad_prelude, .unrequested, .relay_close_9);
            self.pending_close_event = false;
            return .{ .close_connection = self.close_info.? };
        };
        self.counters.not_found_received +|= 1;
        if (req.reannounced) {
            self.requeue_reannounced(ctx, id, req.reannounced_size, now_ms);
        } else {
            const known = &self.known;
            known.forget(id.short_id(self.config.short_id_key));
            const tried = &self.tried;
            tried.insert(id);
        }
        if (req.active) self.shrink_window();
        assert(!reqs.contains(id));
        assert(req.reannounced or self.tried.contains(id));
        return .{ .not_found_received = id };
    }

    fn requeue_reannounced(self: *Relay, ctx: HostContext, id: TxId, size: u32, now_ms: u64) void {
        const pend = &self.pending;
        const subs = &self.submissions;
        const rej = &self.rejected;
        assert(!self.requests.contains(id));
        const confirmed = ctx.tx_index != null and ctx.tx_index.?.lookup(id.txid) != null;
        if (size > self.config.local_max_tx_bytes or
            ctx.pool.contains_wtxid(id.to_digest_ids()) or
            confirmed or
            rej.contains(id) or
            subs.contains_id(id) or
            pend.contains(id))
        {
            return;
        }
        if (!pend.push(id, size, now_ms)) {
            self.counters.have_overflow_drops +|= 1;
        }
        assert(pend.len <= state.max_pending_txs);
    }

    fn handle_have(
        self: *Relay,
        ctx: HostContext,
        view: wire.HaveView,
        payload_len: usize,
        now_ms: u64,
    ) Event {
        if (!self.have_rx_bucket.try_pay(payload_len, now_ms)) {
            self.fail_close(close_rate_limit, .byte_rate_overrun, .conn_close_18);
            self.pending_close_event = false;
            return .{ .close_connection = self.close_info.? };
        }
        self.counters.have_frames_received +|= 1;
        var summary = HaveSummary{ .count = view.count, .queued = 0, .skipped = 0, .overflow = 0 };
        var cur = view.cursor();
        while (cur.next()) |entry| {
            self.ingest_have_entry(ctx, entry, now_ms, &summary);
        }
        assert(cur.remaining == 0);
        assert(summary.queued + summary.skipped + summary.overflow == summary.count);
        return .{ .have_received = summary };
    }

    fn ingest_have_entry(
        self: *Relay,
        ctx: HostContext,
        entry: HaveEntry,
        now_ms: u64,
        summary: *HaveSummary,
    ) void {
        const known = &self.known;
        const ann = &self.announced;
        const reqs = &self.requests;
        const subs = &self.submissions;
        const pend = &self.pending;
        const tried = &self.tried;
        const rej = &self.rejected;

        known.mark(entry.id.short_id(self.config.short_id_key), self.pool_seq);
        ann.remove_if_queued(entry.id);
        if (reqs.find(entry.id)) |req| {
            req.reannounced = true;
            req.reannounced_size = entry.size;
            summary.skipped += 1;
            return;
        }
        const confirmed = ctx.tx_index != null and ctx.tx_index.?.lookup(entry.id.txid) != null;
        if (entry.size > self.config.local_max_tx_bytes or
            ctx.pool.contains_wtxid(entry.id.to_digest_ids()) or
            confirmed or
            rej.contains(entry.id) or
            tried.contains(entry.id) or
            subs.contains_id(entry.id) or
            pend.contains(entry.id))
        {
            summary.skipped += 1;
            return;
        }
        if (pend.push(entry.id, entry.size, now_ms)) {
            summary.queued += 1;
        } else {
            summary.overflow += 1;
            self.counters.have_overflow_drops +|= 1;
        }
        assert(pend.len <= state.max_pending_txs);
        assert(summary.queued + summary.skipped + summary.overflow <= summary.count);
    }

    fn handle_tx(self: *Relay, tx_view: wire.TxView) Event {
        const reqs = &self.requests;
        const req = reqs.find_const(tx_view.id) orelse {
            self.fail_close(close_bad_prelude, .unrequested, .relay_close_9);
            self.pending_close_event = false;
            return .{ .close_connection = self.close_info.? };
        };
        if (!req.active) {
            _ = reqs.remove(tx_view.id);
            self.counters.late_txs_dropped +|= 1;
            return .{ .late_tx_dropped = tx_view.id };
        }
        if (tx_view.body.len != req.size) {
            self.fail_close(close_bad_prelude, .wrong_size, .relay_close_10);
            self.pending_close_event = false;
            return .{ .close_connection = self.close_info.? };
        }
        const decoded = bridge.LedgerTx.decode(tx_view.body) catch {
            self.fail_close(close_bad_prelude, .undecodable, .relay_close_12);
            self.pending_close_event = false;
            return .{ .close_connection = self.close_info.? };
        };
        const computed = TxId.from_digest_ids(decoded.ids());
        if (!computed.eql(tx_view.id)) {
            self.fail_close(close_bad_prelude, .wrong_id, .relay_close_11);
            self.pending_close_event = false;
            return .{ .close_connection = self.close_info.? };
        }
        _ = reqs.remove(tx_view.id);
        const known = &self.known;
        known.mark(tx_view.id.short_id(self.config.short_id_key), self.pool_seq);
        const waiter = self.next_waiter;
        self.next_waiter += 1;
        const subs = &self.submissions;
        subs.insert(waiter, tx_view.id);
        self.counters.txs_received +|= 1;
        assert(computed.eql(tx_view.id));
        assert(subs.len <= wire.max_serves);
        return .{ .candidate_tx = .{
            .waiter = waiter,
            .id = tx_view.id,
            .version = decoded.version(),
            .raw = tx_view.body,
        } };
    }

    fn poll_open_action(self: *Relay, out_buf: []u8) Error!?Action {
        assert(self.config.role == .initiator);
        if (!self.data_open_emitted) {
            const bytes = try wire.encode_session_prelude(out_buf, .{
                .stream_kind = data_stream_kind,
                .stream_version = data_stream_version,
                .max_frame_bytes = self.data_inbound_cap,
                .wire_id = self.config.wire_id,
            });
            self.data_open_emitted = true;
            return .{ .open_stream = .{
                .role = .data,
                .wire_id = self.config.wire_id,
                .bytes = bytes,
            } };
        }
        if (!self.state_open_emitted) {
            const bytes = try wire.encode_session_prelude(out_buf, .{
                .stream_kind = state_stream_kind,
                .stream_version = state_stream_version,
                .max_frame_bytes = self.state_inbound_cap,
                .wire_id = self.config.wire_id,
            });
            self.state_open_emitted = true;
            return .{ .open_stream = .{
                .role = .state,
                .wire_id = self.config.wire_id,
                .bytes = bytes,
            } };
        }
        assert(self.data_open_emitted and self.state_open_emitted);
        return null;
    }

    fn poll_state_outbound(self: *Relay, out_buf: []u8, now_ms: u64) Error!?Action {
        assert(self.phase == .active);
        const state_sid = self.state_stream_id orelse return null;
        assert(v2.frame_cap_carries_payload(self.state_outbound_cap));
        if (!self.hello_sent) {
            const bytes = try wire.encode_hello_frame(out_buf, .{
                .serves = self.config.local_serves,
                .max_tx_bytes = self.config.local_max_tx_bytes,
            }, self.state_outbound_cap);
            self.hello_sent = true;
            return .{ .send_bytes = .{
                .role = .state,
                .stream_id = state_sid,
                .bytes = bytes,
                .is_have = false,
            } };
        }
        const nf = &self.not_found_out;
        if (nf.pop_front()) |id| {
            const bytes = try wire.encode_not_found_frame(out_buf, id, self.state_outbound_cap);
            self.counters.not_found_sent +|= 1;
            return .{ .send_bytes = .{
                .role = .state,
                .stream_id = state_sid,
                .bytes = bytes,
                .is_have = false,
            } };
        }
        return self.poll_claim_get_txs(state_sid, out_buf, now_ms);
    }

    fn poll_claim_get_txs(self: *Relay, state_sid: u64, out_buf: []u8, now_ms: u64) Error!?Action {
        if (self.peer_hello == null) return null;
        const reqs = &self.requests;
        if (self.in_flight_count() >= self.window or reqs.len >= wire.max_serves) return null;
        const pend = &self.pending;
        const entry = pend.take_next_claim(now_ms, reqs.outstanding_bytes(), reqs) orelse {
            return null;
        };
        const bytes = try wire.encode_get_txs_frame(out_buf, entry.id, self.state_outbound_cap);
        reqs.insert_sent(entry.id, entry.size, now_ms);
        self.counters.get_txs_sent +|= 1;
        assert(reqs.len <= wire.max_serves);
        assert(reqs.contains(entry.id));
        return .{ .send_bytes = .{
            .role = .state,
            .stream_id = state_sid,
            .bytes = bytes,
            .is_have = false,
        } };
    }

    fn poll_data_outbound(
        self: *Relay,
        ctx: HostContext,
        out_buf: []u8,
        now_ms: u64,
    ) Error!?Action {
        assert(self.phase == .active);
        const data_sid = self.data_stream_id orelse return null;
        const state_sid = self.state_stream_id orelse return null;
        assert(data_sid != state_sid);
        const srv = &self.serving;
        if (srv.pop_front()) |id| {
            const limit = if (self.peer_hello) |h| h.max_tx_bytes else 0;
            const maybe_view = ctx.pool.get_by_wtxid(id.to_digest_ids());
            if (maybe_view) |view| {
                const fits = view.raw.len > 0 and
                    view.raw.len <= limit and
                    v2.frame_header_bytes + wire.tx_id_bytes + view.raw.len <=
                        self.data_outbound_cap;
                if (fits) {
                    const bytes = try wire.encode_tx_frame(
                        out_buf,
                        id,
                        view.raw,
                        self.data_outbound_cap,
                    );
                    self.counters.txs_served +|= 1;
                    return .{ .send_bytes = .{
                        .role = .data,
                        .stream_id = data_sid,
                        .bytes = bytes,
                        .is_have = false,
                    } };
                }
            }
            const ann = &self.announced;
            ann.remove(id);
            const bytes = try wire.encode_not_found_frame(out_buf, id, self.state_outbound_cap);
            self.counters.not_found_sent +|= 1;
            return .{ .send_bytes = .{
                .role = .state,
                .stream_id = state_sid,
                .bytes = bytes,
                .is_have = false,
            } };
        }
        return self.poll_have_outbound(ctx, data_sid, out_buf, now_ms);
    }

    fn poll_have_outbound(
        self: *Relay,
        ctx: HostContext,
        data_sid: u64,
        out_buf: []u8,
        now_ms: u64,
    ) Error!?Action {
        if (self.have_in_flight) return null;
        const ann = &self.announced;
        const queued = ann.queued_count();
        if (queued == 0) return null;

        const out_cap: u32 = @intCast(@min(out_buf.len, data_frame_cap));
        const cap_bytes = @min(self.data_outbound_cap, out_cap);
        if (cap_bytes <= v2.frame_header_bytes + wire.have_payload_min_bytes - 1) return null;
        const max_by_cap: u32 = (cap_bytes - v2.frame_header_bytes - 3) / wire.have_entry_bytes;
        const want: u32 = @min(queued, @min(max_have_emit_batch, max_by_cap));
        if (want == 0) return null;

        const bound: u64 = wire.have_payload_bound(want);
        const ready = self.have_tx_bucket.ready_at_ms(bound, now_ms) orelse return null;
        if (ready > now_ms) {
            self.have_retry_at_ms = ready;
            return null;
        }
        self.have_retry_at_ms = null;

        var entries: [max_have_emit_batch]HaveEntry = undefined;
        const taken = ann.take_have_batch(ctx.pool, entries[0..want]);
        if (taken == 0) return null;

        const bytes = try wire.encode_have_frame(
            out_buf,
            entries[0..taken],
            self.data_outbound_cap,
        );
        const payload_len: u64 = bytes.len - v2.frame_header_bytes;
        const paid = self.have_tx_bucket.try_pay(payload_len, now_ms);
        assert(paid);
        assert(payload_len <= bound);
        if (self.config.track_have_flush) self.have_in_flight = true;
        self.counters.have_frames_sent +|= 1;
        return .{ .send_bytes = .{
            .role = .data,
            .stream_id = data_sid,
            .bytes = bytes,
            .is_have = true,
        } };
    }
};

/// Bridges an untrusted `CandidateTx` event through `admission.Workspace.submit` into a `Verdict`.
pub fn admit_candidate(
    workspace: *admission.Workspace,
    pending: *txpool.Pool,
    confirmed: *index.Index,
    parent: *const ledger.State,
    scratch: *ledger.Workspace,
    candidate: CandidateTx,
    now_seconds: u32,
) AdmitOutcome {
    assert(candidate.waiter != 0);
    assert(candidate.raw.len > 0);
    const receipt = workspace.submit(
        pending,
        confirmed,
        parent,
        scratch,
        candidate.raw,
        now_seconds,
    ) catch |err| {
        const verdict: Verdict = switch (err) {
            error.AlreadyPresent => .already_present,
            error.TxCapacity,
            error.ByteCapacity,
            error.ConflictCapacity,
            error.EdgeCapacity,
            error.ConcurrentMutation,
            error.StaleParent,
            error.NextHeightOverflow,
            error.SequenceExhausted,
            => .no_room,
            error.MissingCoin,
            error.ImmatureCoinbase,
            error.InputConflict,
            error.NullifierConflict,
            error.InsufficientRelayFee,
            error.Expiry,
            error.Expired,
            => .rejected_uncached,
            else => .rejected_cached,
        };
        return .{ .verdict = verdict, .err = err };
    };
    assert(TxId.from_digest_ids(receipt.ids).eql(candidate.id));
    return .{ .verdict = .admitted, .receipt = receipt };
}

fn inbound_cap(config: Config, stream_cap: u32) u32 {
    const msg_cap = config.negotiated_max_message_bytes +| v2.frame_header_bytes;
    const cap = @min(@min(config.negotiated_max_frame_bytes, stream_cap), msg_cap);
    assert(cap > v2.frame_header_bytes);
    assert(cap <= stream_cap);
    return cap;
}

fn map_frame_error(err: anyerror) CloseAction {
    const action: CloseAction = switch (err) {
        error.OversizedPayload => .{
            .error_code = close_oversize,
            .reason = .malformed_frame,
            .close_row = .reg_close_1,
        },
        error.UnknownMessageType => .{
            .error_code = close_bad_prelude,
            .reason = .malformed_frame,
            .close_row = .reg_close_2,
        },
        error.ReservedFlags => .{
            .error_code = close_bad_prelude,
            .reason = .malformed_frame,
            .close_row = .reg_close_3,
        },
        error.PayloadLength => .{
            .error_code = close_bad_prelude,
            .reason = .malformed_frame,
            .close_row = .reg_close_4,
        },
        error.StreamFinTruncated => .{
            .error_code = close_bad_prelude,
            .reason = .malformed_frame,
            .close_row = .conn_close_18,
        },
        else => .{
            .error_code = close_bad_prelude,
            .reason = .malformed_frame,
            .close_row = .relay_close_3,
        },
    };
    assert(action.reason == .malformed_frame);
    assert(action.close_row != .none);
    return action;
}

test {
    _ = wire;
    _ = streams;
    _ = state;
    _ = @import("relay_test.zig");
}
