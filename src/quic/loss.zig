//! Bounded native QUIC v1 packet-number tracking, ACK range generation, loss
//! recovery, PTO probe scheduling, and NewReno congestion control across all
//! three packet number spaces (Initial, Handshake, Application Data).
//!
//! Provenance & licenses:
//! - Loss detection, RTT estimation, PTO backoff, persistent congestion, and
//!   NewReno congestion control algorithms and constants follow IETF RFC 9002
//!   (May 2021), Sections 5, 6, 7, and Appendix A, and ACK frame semantics
//!   follow IETF RFC 9000 (May 2021), Sections 12.3, 13.2, 18.2, and 19.3
//!   (IETF Trust Legal Provisions / Simplified BSD License).
//! - Reuses `wire/frame.zig` (`PacketSpace`, `AckFrame`, `AckRange`,
//!   `max_ack_ranges`) directly for wire-compatible ACK frames.
//! - Zero sockets, zero packet encryption, zero heap allocation, no recursion;
//!   explicit monotonic microsecond timestamps and fixed compile-time bounds.

const std = @import("std");
const assert = std.debug.assert;
const frame = @import("wire/frame.zig");

pub const PacketSpace = frame.PacketSpace;
pub const AckFrame = frame.AckFrame;
pub const AckRange = frame.AckRange;
pub const max_ack_ranges = frame.max_ack_ranges;

/// Number of packet number spaces (Initial, Handshake, Application Data).
pub const space_count: usize = 3;

/// Maximum valid QUIC packet number: 2^62 - 1 (RFC 9000 Section 12.3).
pub const max_packet_number: u64 = (@as(u64, 1) << 62) - 1;

/// Packet reordering threshold kPacketThreshold (RFC 9002 Section 6.1.1).
pub const packet_threshold: u64 = 3;

/// Time reordering threshold kTimeThreshold = 9/8 (RFC 9002 Section 6.1.2).
pub const time_threshold_num: u64 = 9;
pub const time_threshold_den: u64 = 8;

/// System timer granularity kGranularity = 1 ms in microseconds (RFC 9002 Section 6.1.2).
pub const granularity_us: u64 = 1_000;

/// Initial RTT estimate kInitialRtt = 333 ms in microseconds (RFC 9002 Section 6.2.2).
pub const initial_rtt_us: u64 = 333_000;

/// Default max_ack_delay = 25 ms in microseconds (RFC 9000 Section 18.2).
pub const default_max_ack_delay_us: u64 = 25_000;

/// Default ack_delay_exponent = 3 (8 us units) and maximum = 20 (RFC 9000 Section 18.2).
pub const default_ack_delay_exponent: u8 = 3;
pub const max_ack_delay_exponent: u8 = 20;

/// Persistent congestion threshold kPersistentCongestionThreshold = 3 (RFC 9002 Section 7.6).
pub const persistent_congestion_threshold: u64 = 3;

/// Default, minimum, and maximum UDP datagram payload size (RFC 9000 Section 14).
pub const default_max_datagram_size: u32 = 1_200;
pub const min_max_datagram_size: u32 = 1_200;
pub const max_max_datagram_size: u32 = 65_527;

/// Upper bound on tracked in-flight/sent packets per packet number space.
pub const max_sent_per_space: u32 = 256;

/// Upper bound on contiguous received packet-number ranges per space (first + 64 extra).
pub const max_recv_ranges: u32 = @as(u32, frame.max_ack_ranges) + 1;

/// Maximum PTO exponential backoff exponent (caps shift at 2^16 = 65536).
pub const max_pto_count: u8 = 16;

/// Application Data ACK-eliciting packets before immediate ACK (RFC 9000 Section 13.2.1).
pub const ack_eliciting_threshold: u32 = 2;

/// Upper bound on congestion window to prevent arithmetic overflow (256 MiB).
pub const max_cwnd_bytes: u64 = 256 * 1024 * 1024;

comptime {
    assert(space_count == 3);
    assert(@intFromEnum(PacketSpace.initial) == 0);
    assert(@intFromEnum(PacketSpace.handshake) == 1);
    assert(@intFromEnum(PacketSpace.application) == 2);
    assert(max_recv_ranges == 65);
    assert(max_sent_per_space == 256);
    assert(packet_threshold == 3);
    assert(time_threshold_num == 9 and time_threshold_den == 8);
    assert(initial_rtt_us == 333_000);
    assert(granularity_us == 1_000);
}

/// Explicit fail-closed error set for QUIC loss recovery and ACK processing.
pub const Error = error{
    InvalidConfig,
    SpaceDiscarded,
    CannotDiscardApplicationSpace,
    PacketNumberExhausted,
    NonMonotonicPacketNumber,
    SentQueueFull,
    InvalidSentPacket,
    InvalidAckFrame,
    AckForUnsentPacket,
    TimeWentBackwards,
    OutputBufferTooSmall,
    InvalidPacketNumber,
};

/// Static configuration parameters for one QUIC connection's recovery state.
pub const Config = struct {
    is_client: bool = true,
    max_datagram_size: u32 = default_max_datagram_size,
    local_max_ack_delay_us: u64 = default_max_ack_delay_us,
    local_ack_delay_exponent: u8 = default_ack_delay_exponent,
    peer_max_ack_delay_us: u64 = default_max_ack_delay_us,
    peer_ack_delay_exponent: u8 = default_ack_delay_exponent,
};

/// RTT estimator state (RFC 9002 Section 5).
pub const RttStats = struct {
    has_sample: bool = false,
    latest_rtt_us: u64 = 0,
    min_rtt_us: u64 = 0,
    smoothed_rtt_us: u64 = initial_rtt_us,
    rttvar_us: u64 = initial_rtt_us / 2,
    first_rtt_sample_us: u64 = 0,
};

/// NewReno congestion controller state (RFC 9002 Section 7).
pub const CongestionState = struct {
    max_datagram_size: u32,
    cwnd: u64,
    ssthresh: u64,
    bytes_in_flight: u64,
    recovery_start_us: ?u64,
    ca_accumulator: u64,

    pub fn min_window(self: *const CongestionState) u64 {
        assert(self.max_datagram_size >= min_max_datagram_size);
        assert(self.max_datagram_size <= max_max_datagram_size);
        return @as(u64, self.max_datagram_size) * 2;
    }

    pub fn in_recovery(self: *const CongestionState, sent_time_us: u64) bool {
        assert(self.cwnd >= self.min_window());
        assert(self.cwnd <= max_cwnd_bytes);
        if (self.recovery_start_us) |start| {
            return sent_time_us <= start;
        }
        return false;
    }
};

/// Metadata for one transmitted packet tracked via caller-owned opaque `token`.
pub const SentPacket = struct {
    pn: u64,
    sent_time_us: u64,
    sent_bytes: u32,
    token: u64,
    ack_eliciting: bool,
    in_flight: bool,
};

/// Compact notification entry emitted when a tracked packet is acknowledged or lost.
pub const PacketEvent = struct {
    pn: u64,
    token: u64,
    sent_time_us: u64,
    sent_bytes: u32,
    ack_eliciting: bool,
    in_flight: bool,
};

/// Result of recording a received packet number for ACK generation.
pub const RecvOutcome = struct {
    duplicate: bool,
    ack_immediate: bool,
    ack_alarm_us: ?u64,
};

/// Result of processing an incoming `AckFrame`.
pub const AckOutcome = struct {
    acked_count: u32,
    lost_count: u32,
    persistent_congestion: bool,
    rtt_updated: bool,
};

/// Active timer classification returned by `loss_timer`, `ack_timer`, and `next_timer`.
pub const TimerKind = enum(u8) {
    none = 0,
    loss_detection = 1,
    pto_probe = 2,
    ack_delay = 3,
};

/// Next scheduled control timer with explicit microsecond deadline.
pub const Timer = struct {
    kind: TimerKind,
    space: PacketSpace,
    deadline_us: u64,
};

/// Result of driving the scheduler on a timeout at `now_us`.
pub const TimeoutOutcome = struct {
    kind: TimerKind,
    space: PacketSpace,
    lost_count: u32,
    probe_packets: u8,
    persistent_congestion: bool,
};

const PnRange = struct {
    start: u64 = 0,
    end: u64 = 0,
};

/// Bounded descending list of disjoint, non-adjacent inclusive received PN ranges.
const RecvState = struct {
    ranges: [max_recv_ranges]PnRange = [_]PnRange{.{}} ** max_recv_ranges,
    len: u32 = 0,
    largest_recv_time_us: u64 = 0,
    ack_eliciting_since_ack: u32 = 0,
    ack_needed: bool = false,
    ack_alarm_us: ?u64 = null,

    fn insert(self: *RecvState, pn: u64, now_us: u64) bool {
        assert(pn <= max_packet_number);
        assert(self.len <= max_recv_ranges);
        var idx: u32 = 0;
        while (idx < self.len) : (idx += 1) {
            const r = self.ranges[idx];
            if (pn >= r.start and pn <= r.end) {
                return true; // Duplicate.
            }
            if (pn > r.end) {
                break;
            }
        }
        const is_new_largest = (self.len == 0 or pn > self.ranges[0].end);
        self.insert_at(idx, pn);
        if (is_new_largest) {
            self.largest_recv_time_us = now_us;
        }
        assert(self.len >= 1 and self.len <= max_recv_ranges);
        return false;
    }

    fn insert_at(self: *RecvState, idx: u32, pn: u64) void {
        assert(idx <= self.len);
        assert(self.len <= max_recv_ranges);
        const extend_prev = (idx > 0 and self.ranges[idx - 1].start == pn + 1);
        const extend_curr = (idx < self.len and self.ranges[idx].end + 1 == pn);

        if (extend_prev and extend_curr) {
            self.ranges[idx - 1].start = self.ranges[idx].start;
            self.remove_at(idx);
            return;
        }
        if (extend_prev) {
            self.ranges[idx - 1].start = pn;
            return;
        }
        if (extend_curr) {
            self.ranges[idx].end = pn;
            return;
        }
        if (idx == max_recv_ranges) {
            return; // Older than all tracked 65 ranges; drop cleanly.
        }
        const new_len: u32 = @min(self.len + 1, max_recv_ranges);
        var j: u32 = new_len - 1;
        while (j > idx) : (j -= 1) {
            self.ranges[j] = self.ranges[j - 1];
        }
        self.ranges[idx] = .{ .start = pn, .end = pn };
        self.len = new_len;
    }

    fn remove_at(self: *RecvState, idx: u32) void {
        assert(idx < self.len);
        assert(self.len <= max_recv_ranges);
        var j: u32 = idx;
        while (j + 1 < self.len) : (j += 1) {
            self.ranges[j] = self.ranges[j + 1];
        }
        self.len -= 1;
        self.ranges[self.len] = .{};
    }

    fn build_ack(
        self: *const RecvState,
        now_us: u64,
        ack_delay_exponent: u8,
    ) ?AckFrame {
        assert(self.len <= max_recv_ranges);
        assert(ack_delay_exponent <= max_ack_delay_exponent);
        if (self.len == 0) return null;

        const first = self.ranges[0];
        // RFC 9000 section 13.2.5. Even an immediate Initial or Handshake ACK
        // can be repeated on a much later PTO for the same largest packet.
        const delay_us = now_us -| self.largest_recv_time_us;
        const scaled = delay_us >> @intCast(ack_delay_exponent);
        const encoded_delay = @min(scaled, max_packet_number);
        var ack = AckFrame{
            .largest_acknowledged = first.end,
            .ack_delay = encoded_delay,
            .first_ack_range = first.end - first.start,
            .range_count = @intCast(self.len - 1),
        };
        var i: u32 = 1;
        while (i < self.len) : (i += 1) {
            const prev_smallest = self.ranges[i - 1].start;
            const cur = self.ranges[i];
            assert(prev_smallest >= cur.end + 2);
            ack.ranges[i - 1] = .{
                .gap = prev_smallest - cur.end - 2,
                .ack_range_length = cur.end - cur.start,
            };
        }
        return ack;
    }
};

const SpaceState = struct {
    discarded: bool = false,
    next_pn: u64 = 0,
    largest_sent_pn: ?u64 = null,
    largest_acked_pn: ?u64 = null,
    time_of_last_ack_eliciting_us: ?u64 = null,
    loss_time_us: ?u64 = null,
    ack_eliciting_in_flight: u32 = 0,
    sent: [max_sent_per_space]SentPacket = undefined,
    sent_len: u32 = 0,
    recv: RecvState = .{},
};

/// Bounded QUIC loss recovery, ACK scheduler, and NewReno congestion controller.
pub const Recovery = struct {
    config: Config,
    rtt: RttStats = .{},
    cc: CongestionState,
    spaces: [space_count]SpaceState = [_]SpaceState{.{}} ** space_count,
    handshake_confirmed: bool = false,
    peer_validated: bool,
    pto_count: u8 = 0,
    last_time_us: u64 = 0,

    /// Initializes recovery state with explicit bounded limits (RFC 9002 Section 7.2).
    pub fn init(config: Config) Error!Recovery {
        if (config.max_datagram_size < min_max_datagram_size or
            config.max_datagram_size > max_max_datagram_size)
        {
            return error.InvalidConfig;
        }
        if (config.local_ack_delay_exponent > max_ack_delay_exponent or
            config.peer_ack_delay_exponent > max_ack_delay_exponent)
        {
            return error.InvalidConfig;
        }
        const mds: u64 = config.max_datagram_size;
        const init_cwnd = @min(mds * 10, @max(mds * 2, 14_720));
        assert(init_cwnd >= mds * 2);
        assert(init_cwnd <= max_cwnd_bytes);
        return .{
            .config = config,
            .cc = .{
                .max_datagram_size = config.max_datagram_size,
                .cwnd = init_cwnd,
                .ssthresh = std.math.maxInt(u64),
                .bytes_in_flight = 0,
                .recovery_start_us = null,
                .ca_accumulator = 0,
            },
            // RFC 9002 section 6.2.2.1. The client must unblock a server whose
            // amplification allowance ran out. This is distinct from our own
            // address validation, enforced by the listener before each send.
            .peer_validated = !config.is_client,
        };
    }

    /// Updates peer ACK delay transport parameters once received in handshake.
    pub fn set_peer_ack_params(
        self: *Recovery,
        max_ack_delay_us: u64,
        ack_delay_exponent: u8,
    ) Error!void {
        if (ack_delay_exponent > max_ack_delay_exponent) {
            return error.InvalidConfig;
        }
        assert(ack_delay_exponent <= max_ack_delay_exponent);
        self.config.peer_max_ack_delay_us = max_ack_delay_us;
        self.config.peer_ack_delay_exponent = ack_delay_exponent;
        assert(self.config.peer_ack_delay_exponent == ack_delay_exponent);
    }

    /// Marks the TLS/QUIC handshake as confirmed (RFC 9001 Section 4.1.2).
    pub fn set_handshake_confirmed(self: *Recovery) void {
        self.handshake_confirmed = true;
        self.peer_validated = true;
        assert(self.handshake_confirmed);
        assert(self.peer_validated);
    }

    /// The peer can send without an amplification limit (RFC 9002 section 6.2.2.1).
    pub fn set_peer_validated(self: *Recovery) void {
        self.peer_validated = true;
        assert(self.peer_validated);
        assert(self.cc.cwnd >= self.cc.min_window());
    }

    /// Discards Initial or Handshake packet number space (RFC 9002 Section 6.4).
    pub fn discard_space(self: *Recovery, space: PacketSpace) Error!void {
        if (space == .application) {
            return error.CannotDiscardApplicationSpace;
        }
        const sp = &self.spaces[@intFromEnum(space)];
        if (sp.discarded) {
            return;
        }
        var i: u32 = 0;
        while (i < sp.sent_len) : (i += 1) {
            if (sp.sent[i].in_flight) {
                assert(self.cc.bytes_in_flight >= sp.sent[i].sent_bytes);
                self.cc.bytes_in_flight -= sp.sent[i].sent_bytes;
            }
        }
        sp.discarded = true;
        sp.sent_len = 0;
        sp.ack_eliciting_in_flight = 0;
        sp.time_of_last_ack_eliciting_us = null;
        sp.loss_time_us = null;
        sp.recv = .{};
        self.pto_count = 0;
        assert(sp.discarded);
        assert(sp.sent_len == 0);
    }

    /// Allocates the next strictly increasing packet number in `space`.
    pub fn next_packet_number(self: *Recovery, space: PacketSpace) Error!u64 {
        const sp = &self.spaces[@intFromEnum(space)];
        if (sp.discarded) return error.SpaceDiscarded;
        if (sp.next_pn > max_packet_number) return error.PacketNumberExhausted;
        const pn = sp.next_pn;
        sp.next_pn += 1;
        assert(pn <= max_packet_number);
        assert(sp.next_pn == pn + 1);
        return pn;
    }

    /// Returns whether sending `bytes` fits within the current congestion window.
    pub fn can_send(self: *const Recovery, bytes: u32) bool {
        assert(self.cc.cwnd >= self.cc.min_window());
        assert(self.cc.cwnd <= max_cwnd_bytes);
        if (bytes == 0) return true;
        return self.cc.bytes_in_flight +| @as(u64, bytes) <= self.cc.cwnd;
    }

    /// Returns remaining congestion-window headroom in bytes.
    pub fn available_cwnd(self: *const Recovery) u64 {
        assert(self.cc.cwnd >= self.cc.min_window());
        assert(self.cc.cwnd <= max_cwnd_bytes);
        if (self.cc.bytes_in_flight >= self.cc.cwnd) return 0;
        return self.cc.cwnd - self.cc.bytes_in_flight;
    }

    /// Records a sent packet (tracked via opaque `pkt.token`) in `space`.
    pub fn on_packet_sent(self: *Recovery, space: PacketSpace, pkt: SentPacket) Error!void {
        const sp = &self.spaces[@intFromEnum(space)];
        if (sp.discarded) return error.SpaceDiscarded;
        if (pkt.pn > max_packet_number) return error.InvalidPacketNumber;
        if (pkt.sent_time_us < self.last_time_us) return error.TimeWentBackwards;
        if (pkt.ack_eliciting and !pkt.in_flight) return error.InvalidSentPacket;
        if (pkt.in_flight and pkt.sent_bytes == 0) return error.InvalidSentPacket;
        if (sp.largest_sent_pn) |prev| {
            if (pkt.pn <= prev) return error.NonMonotonicPacketNumber;
        }
        if (pkt.in_flight and sp.sent_len >= max_sent_per_space) return error.SentQueueFull;

        self.last_time_us = pkt.sent_time_us;
        // An ACK-only packet receives no ACK of its own. Preserve packet
        // number checks without occupying the bounded retransmission queue.
        if (pkt.in_flight) {
            sp.sent[sp.sent_len] = pkt;
            sp.sent_len += 1;
        }
        sp.largest_sent_pn = pkt.pn;
        if (sp.next_pn <= pkt.pn) {
            sp.next_pn = pkt.pn + 1;
        }
        if (pkt.in_flight) {
            self.cc.bytes_in_flight += pkt.sent_bytes;
        }
        if (pkt.ack_eliciting) {
            sp.ack_eliciting_in_flight += 1;
            sp.time_of_last_ack_eliciting_us = pkt.sent_time_us;
        }
        assert(sp.sent_len <= max_sent_per_space);
        assert(sp.ack_eliciting_in_flight <= sp.sent_len);
    }

    pub fn room(self: *const Recovery, space: PacketSpace) bool {
        const sp = &self.spaces[@intFromEnum(space)];
        assert(sp.sent_len <= max_sent_per_space);
        assert(sp.ack_eliciting_in_flight <= sp.sent_len);
        return !sp.discarded and sp.sent_len < max_sent_per_space;
    }

    pub fn need_ack(self: *const Recovery, space: PacketSpace) bool {
        const sp = &self.spaces[@intFromEnum(space)];
        assert(sp.recv.len <= max_recv_ranges);
        assert(!sp.recv.ack_needed or sp.recv.len != 0);
        return sp.recv.ack_needed;
    }

    /// Returns true when a standalone ACK packet should be transmitted in `space`
    /// at `now_us` (RFC 9000 Section 13.2.1: immediate on Initial/Handshake, 2+
    /// ack-eliciting packets, out-of-order gaps, or once `ack_alarm_us` expires).
    pub fn ack_due(self: *const Recovery, space: PacketSpace, now_us: u64) bool {
        const sp = &self.spaces[@intFromEnum(space)];
        assert(sp.recv.len <= max_recv_ranges);
        assert(!sp.recv.ack_needed or sp.recv.ack_alarm_us != null);
        if (!sp.recv.ack_needed) return false;
        const alarm = sp.recv.ack_alarm_us orelse return true;
        return now_us >= alarm;
    }

    /// Records a received packet number in `space` and updates ACK scheduling.
    pub fn on_packet_received(
        self: *Recovery,
        space: PacketSpace,
        pn: u64,
        now_us: u64,
        ack_eliciting: bool,
    ) Error!RecvOutcome {
        const sp = &self.spaces[@intFromEnum(space)];
        if (sp.discarded) return error.SpaceDiscarded;
        if (pn > max_packet_number) return error.InvalidPacketNumber;
        if (now_us < self.last_time_us) return error.TimeWentBackwards;
        self.last_time_us = now_us;

        const prev_largest: ?u64 = if (sp.recv.len > 0) sp.recv.ranges[0].end else null;
        const duplicate = sp.recv.insert(pn, now_us);
        if (duplicate or !ack_eliciting) {
            return .{
                .duplicate = duplicate,
                .ack_immediate = false,
                .ack_alarm_us = sp.recv.ack_alarm_us,
            };
        }

        sp.recv.ack_needed = true;
        sp.recv.ack_eliciting_since_ack += 1;
        // RFC 9000 Section 13.2.1: Initial/Handshake ACK immediately; Application
        // ACKs immediately on 2+ packets or out-of-order gaps, else after max_ack_delay.
        const out_of_order = if (prev_largest) |prev|
            (pn < prev or pn > prev + 1)
        else
            false;
        const immediate = (space != .application) or
            (sp.recv.ack_eliciting_since_ack >= ack_eliciting_threshold) or
            out_of_order;
        if (immediate) {
            sp.recv.ack_alarm_us = now_us;
        } else if (sp.recv.ack_alarm_us == null) {
            sp.recv.ack_alarm_us = now_us +| self.config.local_max_ack_delay_us;
        }
        assert(sp.recv.ack_needed);
        assert(sp.recv.ack_alarm_us != null);
        return .{
            .duplicate = false,
            .ack_immediate = immediate,
            .ack_alarm_us = sp.recv.ack_alarm_us,
        };
    }

    /// Builds a wire-compatible `AckFrame` for `space` at `now_us`, or `null` if
    /// no packets have been received in `space`.
    pub fn build_ack_frame(
        self: *const Recovery,
        space: PacketSpace,
        now_us: u64,
    ) Error!?AckFrame {
        const sp = &self.spaces[@intFromEnum(space)];
        if (sp.discarded) return error.SpaceDiscarded;
        if (now_us < self.last_time_us) return error.TimeWentBackwards;
        assert(self.config.local_ack_delay_exponent <= max_ack_delay_exponent);
        const maybe_ack = sp.recv.build_ack(
            now_us,
            self.config.local_ack_delay_exponent,
        );
        if (maybe_ack) |ack| {
            assert(ack.range_count <= max_ack_ranges);
        }
        return maybe_ack;
    }

    /// Clears pending ACK state in `space` after the caller sends an ACK frame.
    pub fn on_ack_sent(self: *Recovery, space: PacketSpace) Error!void {
        const sp = &self.spaces[@intFromEnum(space)];
        if (sp.discarded) return error.SpaceDiscarded;
        sp.recv.ack_eliciting_since_ack = 0;
        sp.recv.ack_needed = false;
        sp.recv.ack_alarm_us = null;
        assert(!sp.recv.ack_needed);
        assert(sp.recv.ack_alarm_us == null);
    }

    /// Validates and processes an incoming `AckFrame` in `space` at `now_us`,
    /// writing newly acknowledged and newly lost packet tokens to caller buffers.
    pub fn on_ack_received(
        self: *Recovery,
        space: PacketSpace,
        ack: *const AckFrame,
        now_us: u64,
        acked_out: []PacketEvent,
        lost_out: []PacketEvent,
    ) Error!AckOutcome {
        const sp = &self.spaces[@intFromEnum(space)];
        if (sp.discarded) return error.SpaceDiscarded;
        if (now_us < self.last_time_us) return error.TimeWentBackwards;
        try validate_ack_frame(ack);
        const largest_sent = sp.largest_sent_pn orelse return error.AckForUnsentPacket;
        if (ack.largest_acknowledged > largest_sent) return error.AckForUnsentPacket;

        // Pre-check output capacity before mutating state.
        const counts = preview_ack_counts(sp, ack, now_us);
        if (counts.acked > acked_out.len or counts.lost > lost_out.len) {
            return error.OutputBufferTooSmall;
        }
        self.last_time_us = now_us;

        if (sp.largest_acked_pn) |prev| {
            if (ack.largest_acknowledged > prev) sp.largest_acked_pn = ack.largest_acknowledged;
        } else {
            sp.largest_acked_pn = ack.largest_acknowledged;
        }

        const acked_info = self.apply_ack_removals(sp, ack, acked_out);
        if (acked_info.count == 0) {
            return .{
                .acked_count = 0,
                .lost_count = 0,
                .persistent_congestion = false,
                .rtt_updated = false,
            };
        }

        var rtt_updated = false;
        if (acked_info.largest_sent_time_us) |sent_time_us| {
            if (acked_info.includes_ack_eliciting and now_us >= sent_time_us) {
                self.update_rtt(now_us - sent_time_us, ack.ack_delay, now_us);
                rtt_updated = true;
            }
        }
        const loss = self.detect_lost_packets(space, now_us, lost_out);
        if (loss.in_flight_lost) {
            self.on_congestion_event(loss.largest_lost_sent_us, now_us, loss.persistent);
        }
        if (!loss.persistent) {
            self.apply_acked_cwnd(acked_out[0..acked_info.count]);
        }
        if (space == .handshake) self.set_peer_validated();
        if (self.peer_validated) {
            self.pto_count = 0;
        }
        assert(acked_info.count <= acked_out.len);
        assert(loss.count <= lost_out.len);
        return .{
            .acked_count = acked_info.count,
            .lost_count = loss.count,
            .persistent_congestion = loss.persistent,
            .rtt_updated = rtt_updated,
        };
    }

    /// Computes the PTO duration in microseconds for `space` (RFC 9002 Section 6.2.1).
    pub fn pto_duration_us(self: *const Recovery, space: PacketSpace) u64 {
        const rtt_var_term = @max(self.rtt.rttvar_us *| 4, granularity_us);
        var base = self.rtt.smoothed_rtt_us +| rtt_var_term;
        if (space == .application) {
            base +|= self.config.peer_max_ack_delay_us;
        }
        const shift: u6 = @intCast(@min(self.pto_count, max_pto_count));
        const backoff: u64 = @as(u64, 1) << shift;
        const result = base *| backoff;
        assert(result >= granularity_us);
        assert(backoff >= 1);
        return result;
    }

    /// Returns the next loss-detection or PTO timer across all spaces, or `null`.
    pub fn loss_timer(self: *const Recovery) ?Timer {
        if (self.earliest_loss_time()) |t| {
            assert(t.kind == .loss_detection);
            return t;
        }
        return self.earliest_pto_time();
    }

    /// Returns the earliest pending ACK-delay timer across all spaces, or `null`.
    pub fn ack_timer(self: *const Recovery) ?Timer {
        var best: ?Timer = null;
        var idx: usize = 0;
        while (idx < space_count) : (idx += 1) {
            const sp = &self.spaces[idx];
            if (sp.discarded) continue;
            const alarm = sp.recv.ack_alarm_us orelse continue;
            const candidate = Timer{
                .kind = .ack_delay,
                .space = @enumFromInt(idx),
                .deadline_us = alarm,
            };
            if (best == null or candidate.deadline_us < best.?.deadline_us) {
                best = candidate;
            }
        }
        if (best) |b| assert(b.kind == .ack_delay);
        assert(idx == space_count);
        return best;
    }

    /// Returns the earliest timer among loss/PTO and ACK-delay timers, or `null`.
    pub fn next_timer(self: *const Recovery) ?Timer {
        const lt = self.loss_timer();
        const at = self.ack_timer();
        if (lt != null and at != null) {
            assert(lt.?.kind != .none and at.?.kind == .ack_delay);
            return if (lt.?.deadline_us <= at.?.deadline_us) lt else at;
        }
        return lt orelse at;
    }

    /// Drives the loss-detection / PTO / ACK timeout at `now_us`.
    pub fn on_timeout(
        self: *Recovery,
        now_us: u64,
        lost_out: []PacketEvent,
    ) Error!TimeoutOutcome {
        if (now_us < self.last_time_us) return error.TimeWentBackwards;

        if (self.earliest_loss_time()) |lt| {
            if (now_us >= lt.deadline_us) {
                const sp = &self.spaces[@intFromEnum(lt.space)];
                const need = self.count_time_lost(sp, now_us);
                if (need > lost_out.len) return error.OutputBufferTooSmall;
                self.last_time_us = now_us;
                const loss = self.detect_lost_packets(lt.space, now_us, lost_out);
                if (loss.in_flight_lost) {
                    self.on_congestion_event(loss.largest_lost_sent_us, now_us, loss.persistent);
                }
                assert(loss.count <= lost_out.len);
                return .{
                    .kind = .loss_detection,
                    .space = lt.space,
                    .lost_count = loss.count,
                    .probe_packets = 0,
                    .persistent_congestion = loss.persistent,
                };
            }
        }

        if (self.earliest_pto_time()) |pt| {
            if (now_us >= pt.deadline_us) {
                self.last_time_us = now_us;
                if (self.pto_count < max_pto_count) {
                    self.pto_count += 1;
                }
                const sp = &self.spaces[@intFromEnum(pt.space)];
                const probes: u8 = if (sp.ack_eliciting_in_flight > 0) 2 else 1;
                assert(probes >= 1 and probes <= 2);
                return .{
                    .kind = .pto_probe,
                    .space = pt.space,
                    .lost_count = 0,
                    .probe_packets = probes,
                    .persistent_congestion = false,
                };
            }
        }

        if (self.ack_timer()) |at| {
            if (now_us >= at.deadline_us) {
                self.last_time_us = now_us;
                return .{
                    .kind = .ack_delay,
                    .space = at.space,
                    .lost_count = 0,
                    .probe_packets = 0,
                    .persistent_congestion = false,
                };
            }
        }

        self.last_time_us = now_us;
        return .{
            .kind = .none,
            .space = .initial,
            .lost_count = 0,
            .probe_packets = 0,
            .persistent_congestion = false,
        };
    }

    // -- Internal helpers ----------------------------------------------------

    fn loss_delay_us(self: *const Recovery) u64 {
        const max_rtt = @max(self.rtt.latest_rtt_us, self.rtt.smoothed_rtt_us);
        const scaled = (max_rtt *| time_threshold_num) / time_threshold_den;
        const result = @max(scaled, granularity_us);
        assert(result >= granularity_us);
        assert(max_rtt >= self.rtt.smoothed_rtt_us);
        return result;
    }

    fn update_rtt(
        self: *Recovery,
        latest_rtt_us: u64,
        encoded_ack_delay: u64,
        now_us: u64,
    ) void {
        assert(self.config.peer_ack_delay_exponent <= max_ack_delay_exponent);
        self.rtt.latest_rtt_us = latest_rtt_us;
        if (!self.rtt.has_sample) {
            self.rtt.min_rtt_us = latest_rtt_us;
            self.rtt.smoothed_rtt_us = latest_rtt_us;
            self.rtt.rttvar_us = latest_rtt_us / 2;
            self.rtt.first_rtt_sample_us = now_us;
            self.rtt.has_sample = true;
            assert(self.rtt.has_sample);
            return;
        }
        self.rtt.min_rtt_us = @min(self.rtt.min_rtt_us, latest_rtt_us);

        // RFC 9002 section 5.3. Never subtract through min_rtt. Before
        // confirmation a repeated ACK may be much older than max_ack_delay.
        const shift: u6 = @intCast(self.config.peer_ack_delay_exponent);
        const scaled = encoded_ack_delay *| (@as(u64, 1) << shift);
        const delay = if (self.handshake_confirmed)
            @min(scaled, self.config.peer_max_ack_delay_us)
        else
            scaled;
        const fits = delay <= latest_rtt_us - self.rtt.min_rtt_us;
        // Keep fresh low samples even when the measured RTT sets a new minimum.
        // An old, repeated handshake ACK must not inflate the next probe timer.
        if (!fits and !self.handshake_confirmed and delay > self.config.peer_max_ack_delay_us) {
            return;
        }
        const adjusted_rtt = if (fits) latest_rtt_us - delay else latest_rtt_us;
        assert(adjusted_rtt >= self.rtt.min_rtt_us);
        const diff = if (self.rtt.smoothed_rtt_us >= adjusted_rtt)
            self.rtt.smoothed_rtt_us - adjusted_rtt
        else
            adjusted_rtt - self.rtt.smoothed_rtt_us;
        self.rtt.rttvar_us = (self.rtt.rttvar_us *| 3 +| diff) / 4;
        self.rtt.smoothed_rtt_us = (self.rtt.smoothed_rtt_us *| 7 +| adjusted_rtt) / 8;
        assert(self.rtt.min_rtt_us <= latest_rtt_us);
    }

    const PreviewCounts = struct {
        acked: u32,
        lost: u32,
    };

    fn preview_ack_counts(
        sp: *const SpaceState,
        ack: *const AckFrame,
        now_us: u64,
    ) PreviewCounts {
        assert(sp.sent_len <= max_sent_per_space);
        var acked: u32 = 0;
        var largest_acked = ack.largest_acknowledged;
        if (sp.largest_acked_pn) |prev| {
            largest_acked = @max(largest_acked, prev);
        }
        var i: u32 = 0;
        while (i < sp.sent_len) : (i += 1) {
            if (ack_contains(ack, sp.sent[i].pn)) {
                acked += 1;
            }
        }
        if (acked == 0) return .{ .acked = 0, .lost = 0 };
        // Conservative upper bound on lost count: unacked packets with pn < largest_acked.
        var lost_upper: u32 = 0;
        i = 0;
        while (i < sp.sent_len) : (i += 1) {
            const p = sp.sent[i];
            if (!ack_contains(ack, p.pn) and p.pn < largest_acked) {
                if (largest_acked - p.pn >= packet_threshold or
                    (now_us >= p.sent_time_us and
                        now_us - p.sent_time_us >= granularity_us))
                {
                    lost_upper += 1;
                }
            }
        }
        assert(acked + lost_upper <= sp.sent_len);
        return .{ .acked = acked, .lost = lost_upper };
    }

    const AckedInfo = struct {
        count: u32,
        includes_ack_eliciting: bool,
        largest_sent_time_us: ?u64,
    };

    fn apply_ack_removals(
        self: *Recovery,
        sp: *SpaceState,
        ack: *const AckFrame,
        acked_out: []PacketEvent,
    ) AckedInfo {
        assert(sp.sent_len <= max_sent_per_space);
        var out_idx: u32 = 0;
        var keep_idx: u32 = 0;
        var includes_ae = false;
        var largest_sent_time_us: ?u64 = null;

        var i: u32 = 0;
        while (i < sp.sent_len) : (i += 1) {
            const p = sp.sent[i];
            if (ack_contains(ack, p.pn)) {
                if (p.in_flight) {
                    assert(self.cc.bytes_in_flight >= p.sent_bytes);
                    self.cc.bytes_in_flight -= p.sent_bytes;
                }
                if (p.ack_eliciting) {
                    assert(sp.ack_eliciting_in_flight >= 1);
                    sp.ack_eliciting_in_flight -= 1;
                    includes_ae = true;
                }
                if (p.pn == ack.largest_acknowledged) {
                    largest_sent_time_us = p.sent_time_us;
                }
                acked_out[out_idx] = packet_event(p);
                out_idx += 1;
            } else {
                sp.sent[keep_idx] = p;
                keep_idx += 1;
            }
        }
        sp.sent_len = keep_idx;
        assert(sp.sent_len + out_idx <= max_sent_per_space);
        return .{
            .count = out_idx,
            .includes_ack_eliciting = includes_ae,
            .largest_sent_time_us = largest_sent_time_us,
        };
    }

    fn count_time_lost(self: *const Recovery, sp: *const SpaceState, now_us: u64) u32 {
        assert(sp.sent_len <= max_sent_per_space);
        const largest_acked = sp.largest_acked_pn orelse return 0;
        const delay = self.loss_delay_us();
        var count: u32 = 0;
        var i: u32 = 0;
        while (i < sp.sent_len) : (i += 1) {
            const p = sp.sent[i];
            if (p.pn > largest_acked) break;
            const by_pn = (largest_acked - p.pn >= packet_threshold);
            const by_time = (now_us >= p.sent_time_us and now_us - p.sent_time_us >= delay);
            if (by_pn or by_time) count += 1;
        }
        assert(count <= sp.sent_len);
        return count;
    }

    const LossResult = struct {
        count: u32,
        in_flight_lost: bool,
        largest_lost_sent_us: u64,
        persistent: bool,
    };

    const PersistentTracker = struct {
        pc_period_us: u64,
        first_rtt_sample_us: u64,
        has_rtt_sample: bool,
        span_start_us: ?u64 = null,
        prev_pn: u64 = 0,
        detected: bool = false,

        fn observe(self: *PersistentTracker, p: SentPacket) void {
            assert(self.pc_period_us >= granularity_us * persistent_congestion_threshold);
            assert(p.pn <= max_packet_number);
            if (!p.ack_eliciting or !self.has_rtt_sample or
                p.sent_time_us < self.first_rtt_sample_us)
            {
                self.span_start_us = null;
                return;
            }
            if (self.span_start_us) |s_us| {
                if (p.pn == self.prev_pn + 1) {
                    if (p.sent_time_us >= s_us and p.sent_time_us - s_us >= self.pc_period_us) {
                        self.detected = true;
                    }
                } else {
                    self.span_start_us = p.sent_time_us;
                }
            } else {
                self.span_start_us = p.sent_time_us;
            }
            self.prev_pn = p.pn;
        }
    };

    fn detect_lost_packets(
        self: *Recovery,
        space: PacketSpace,
        now_us: u64,
        lost_out: []PacketEvent,
    ) LossResult {
        const sp = &self.spaces[@intFromEnum(space)];
        assert(sp.sent_len <= max_sent_per_space);
        sp.loss_time_us = null;
        const largest_acked = sp.largest_acked_pn orelse {
            return .{
                .count = 0,
                .in_flight_lost = false,
                .largest_lost_sent_us = 0,
                .persistent = false,
            };
        };

        const delay = self.loss_delay_us();
        var tracker = PersistentTracker{
            .pc_period_us = self.persistent_congestion_duration_us(),
            .first_rtt_sample_us = self.rtt.first_rtt_sample_us,
            .has_rtt_sample = self.rtt.has_sample,
        };
        var out_idx: u32 = 0;
        var keep_idx: u32 = 0;
        var in_flight_lost = false;
        var largest_lost_sent_us: u64 = 0;

        var i: u32 = 0;
        while (i < sp.sent_len) : (i += 1) {
            const p = sp.sent[i];
            if (p.pn > largest_acked) {
                sp.sent[keep_idx] = p;
                keep_idx += 1;
                continue;
            }
            const by_pn = (largest_acked - p.pn >= packet_threshold);
            const by_time = (now_us >= p.sent_time_us and now_us - p.sent_time_us >= delay);
            if (by_pn or by_time) {
                if (p.in_flight) {
                    assert(self.cc.bytes_in_flight >= p.sent_bytes);
                    self.cc.bytes_in_flight -= p.sent_bytes;
                    in_flight_lost = true;
                    largest_lost_sent_us = @max(largest_lost_sent_us, p.sent_time_us);
                }
                if (p.ack_eliciting) {
                    assert(sp.ack_eliciting_in_flight >= 1);
                    sp.ack_eliciting_in_flight -= 1;
                }
                tracker.observe(p);
                lost_out[out_idx] = packet_event(p);
                out_idx += 1;
            } else {
                const deadline = p.sent_time_us +| delay;
                sp.loss_time_us = if (sp.loss_time_us) |cur| @min(cur, deadline) else deadline;
                sp.sent[keep_idx] = p;
                keep_idx += 1;
            }
        }
        sp.sent_len = keep_idx;
        return .{
            .count = out_idx,
            .in_flight_lost = in_flight_lost,
            .largest_lost_sent_us = largest_lost_sent_us,
            .persistent = tracker.detected,
        };
    }

    fn persistent_congestion_duration_us(self: *const Recovery) u64 {
        const var_term = @max(self.rtt.rttvar_us *| 4, granularity_us);
        const pto_unit = self.rtt.smoothed_rtt_us +| var_term +| self.config.peer_max_ack_delay_us;
        const duration = pto_unit *| persistent_congestion_threshold;
        assert(duration >= granularity_us * persistent_congestion_threshold);
        assert(pto_unit >= granularity_us);
        return duration;
    }

    fn apply_acked_cwnd(self: *Recovery, acked: []const PacketEvent) void {
        assert(self.cc.cwnd >= self.cc.min_window());
        const mds: u64 = self.cc.max_datagram_size;
        var i: usize = 0;
        while (i < acked.len) : (i += 1) {
            const ev = acked[i];
            if (!ev.in_flight) continue;
            if (self.cc.in_recovery(ev.sent_time_us)) continue;
            if (self.cc.cwnd < self.cc.ssthresh) {
                self.cc.cwnd = @min(self.cc.cwnd +| ev.sent_bytes, max_cwnd_bytes);
            } else {
                self.cc.ca_accumulator +|= @as(u64, ev.sent_bytes) *| mds;
                if (self.cc.ca_accumulator >= self.cc.cwnd) {
                    const inc = self.cc.ca_accumulator / self.cc.cwnd;
                    self.cc.ca_accumulator %= self.cc.cwnd;
                    self.cc.cwnd = @min(self.cc.cwnd +| inc, max_cwnd_bytes);
                }
            }
        }
        assert(self.cc.cwnd <= max_cwnd_bytes);
    }

    fn on_congestion_event(
        self: *Recovery,
        largest_lost_sent_us: u64,
        now_us: u64,
        persistent: bool,
    ) void {
        assert(self.cc.cwnd >= self.cc.min_window());
        const min_win = self.cc.min_window();
        if (!self.cc.in_recovery(largest_lost_sent_us)) {
            self.cc.recovery_start_us = now_us;
            self.cc.cwnd = @max(self.cc.cwnd / 2, min_win);
            self.cc.ssthresh = self.cc.cwnd;
            self.cc.ca_accumulator = 0;
        }
        if (persistent) {
            self.cc.cwnd = min_win;
            self.cc.recovery_start_us = null;
            self.cc.ca_accumulator = 0;
        }
        assert(self.cc.cwnd >= min_win);
    }

    fn earliest_loss_time(self: *const Recovery) ?Timer {
        var best: ?Timer = null;
        var idx: usize = 0;
        while (idx < space_count) : (idx += 1) {
            const sp = &self.spaces[idx];
            if (sp.discarded) continue;
            const lt = sp.loss_time_us orelse continue;
            const candidate = Timer{
                .kind = .loss_detection,
                .space = @enumFromInt(idx),
                .deadline_us = lt,
            };
            if (best == null or candidate.deadline_us < best.?.deadline_us) {
                best = candidate;
            }
        }
        if (best) |b| assert(b.kind == .loss_detection);
        assert(idx == space_count);
        return best;
    }

    fn earliest_pto_time(self: *const Recovery) ?Timer {
        var any_ae_in_flight = false;
        var best: ?Timer = null;
        var idx: usize = 0;
        while (idx < space_count) : (idx += 1) {
            const space: PacketSpace = @enumFromInt(idx);
            const sp = &self.spaces[idx];
            if (sp.discarded or sp.ack_eliciting_in_flight == 0) continue;
            any_ae_in_flight = true;
            if (space == .application and !self.handshake_confirmed) continue;
            const last_sent = sp.time_of_last_ack_eliciting_us orelse continue;
            const deadline = last_sent +| self.pto_duration_us(space);
            const candidate = Timer{
                .kind = .pto_probe,
                .space = space,
                .deadline_us = deadline,
            };
            if (best == null or candidate.deadline_us < best.?.deadline_us) {
                best = candidate;
            }
        }
        if (any_ae_in_flight) return best;

        // Anti-deadlock PTO for client before address validation (RFC 9002 Section 6.2.2.1).
        if (self.peer_validated) return null;
        const probe_space: PacketSpace = if (self.spaces[0].discarded) .handshake else .initial;
        if (self.spaces[@intFromEnum(probe_space)].discarded) return null;
        const deadline = self.last_time_us +| self.pto_duration_us(probe_space);
        assert(probe_space != .application);
        return .{ .kind = .pto_probe, .space = probe_space, .deadline_us = deadline };
    }
};

fn packet_event(p: SentPacket) PacketEvent {
    assert(p.pn <= max_packet_number);
    assert(!p.ack_eliciting or p.in_flight);
    return .{
        .pn = p.pn,
        .token = p.token,
        .sent_time_us = p.sent_time_us,
        .sent_bytes = p.sent_bytes,
        .ack_eliciting = p.ack_eliciting,
        .in_flight = p.in_flight,
    };
}

fn validate_ack_frame(ack: *const AckFrame) Error!void {
    if (ack.range_count > max_ack_ranges) return error.InvalidAckFrame;
    if (ack.largest_acknowledged > max_packet_number) return error.InvalidAckFrame;
    if (ack.first_ack_range > ack.largest_acknowledged) return error.InvalidAckFrame;
    var smallest: u64 = ack.largest_acknowledged - ack.first_ack_range;
    var i: u32 = 0;
    while (i < ack.range_count) : (i += 1) {
        const r = ack.ranges[i];
        const gap_step = std.math.add(u64, r.gap, 2) catch return error.InvalidAckFrame;
        if (gap_step > smallest) return error.InvalidAckFrame;
        const next_largest = smallest - gap_step;
        if (r.ack_range_length > next_largest) return error.InvalidAckFrame;
        smallest = next_largest - r.ack_range_length;
    }
    assert(ack.range_count <= max_ack_ranges);
    assert(smallest <= ack.largest_acknowledged);
}

fn ack_contains(ack: *const AckFrame, pn: u64) bool {
    assert(ack.range_count <= max_ack_ranges);
    assert(ack.first_ack_range <= ack.largest_acknowledged);
    if (pn > ack.largest_acknowledged) return false;
    var smallest: u64 = ack.largest_acknowledged - ack.first_ack_range;
    if (pn >= smallest) return true;
    var i: u32 = 0;
    while (i < ack.range_count) : (i += 1) {
        const r = ack.ranges[i];
        const next_largest = smallest - (r.gap + 2);
        smallest = next_largest - r.ack_range_length;
        if (pn > next_largest) return false;
        if (pn >= smallest) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "ACK range generation handles reordering, merging, duplicates, and wire round-trip" {
    var rec = try Recovery.init(.{});

    // Receive out-of-order: 10, 8, 5, then fill 9 (8..10), 7 (7..10), 6 (5..10).
    const r0 = try rec.on_packet_received(.application, 10, 1_000, true);
    try std.testing.expect(!r0.duplicate);
    try std.testing.expect(!r0.ack_immediate); // First app packet -> delayed ACK.

    const r1 = try rec.on_packet_received(.application, 8, 2_000, true);
    try std.testing.expect(!r1.duplicate);
    try std.testing.expect(r1.ack_immediate); // Out-of-order + 2nd packet -> immediate ACK.

    _ = try rec.on_packet_received(.application, 5, 3_000, true);
    const dup = try rec.on_packet_received(.application, 8, 4_000, true);
    try std.testing.expect(dup.duplicate);

    // Check 3 disjoint ranges: [10..10], [8..8], [5..5].
    const ack_a = (try rec.build_ack_frame(.application, 5_000)).?;
    try std.testing.expectEqual(@as(u64, 10), ack_a.largest_acknowledged);
    try std.testing.expectEqual(@as(u64, 0), ack_a.first_ack_range);
    try std.testing.expectEqual(@as(u8, 2), ack_a.range_count);
    try std.testing.expectEqual(@as(u64, 0), ack_a.ranges[0].gap); // gap=0 -> skips pn 9
    try std.testing.expectEqual(@as(u64, 0), ack_a.ranges[0].ack_range_length);
    try std.testing.expectEqual(@as(u64, 1), ack_a.ranges[1].gap); // gap=1 -> skips pn 6,7
    try std.testing.expectEqual(@as(u64, 0), ack_a.ranges[1].ack_range_length);
    // ack_delay = (5_000 - 1_000) >> 3 = 500.
    try std.testing.expectEqual(@as(u64, 500), ack_a.ack_delay);

    // Wire round-trip via quic_wire_frame.
    var wire_buf: [256]u8 = undefined;
    const f_in = frame.Frame{ .ack = ack_a };
    const encoded = try frame.encode_frame(&wire_buf, &f_in, .application);
    const decoded = try frame.decode_frame(encoded, .application);
    try std.testing.expectEqual(@as(u64, 10), decoded.frame.ack.largest_acknowledged);
    try std.testing.expectEqual(@as(u8, 2), decoded.frame.ack.range_count);

    // Fill the gaps: 9, 7, 6 -> collapses to one single range [5..10]!
    _ = try rec.on_packet_received(.application, 9, 6_000, true);
    _ = try rec.on_packet_received(.application, 7, 7_000, true);
    _ = try rec.on_packet_received(.application, 6, 8_000, true);
    const ack_b = (try rec.build_ack_frame(.application, 9_000)).?;
    try std.testing.expectEqual(@as(u64, 10), ack_b.largest_acknowledged);
    try std.testing.expectEqual(@as(u64, 5), ack_b.first_ack_range);
    try std.testing.expectEqual(@as(u8, 0), ack_b.range_count);

    try rec.on_ack_sent(.application);
    try std.testing.expect(rec.ack_timer() == null);
}

test "bounded ACK range table evicts oldest ranges beyond 65 disjoint ranges" {
    var rec = try Recovery.init(.{});
    // Receive 70 non-adjacent even packet numbers: 0, 2, 4, ..., 138.
    var k: u64 = 0;
    while (k < 70) : (k += 1) {
        _ = try rec.on_packet_received(.application, k * 2, 100 + k * 10, true);
    }
    const ack = (try rec.build_ack_frame(.application, 1_000)).?;
    try std.testing.expectEqual(@as(u64, 138), ack.largest_acknowledged);
    try std.testing.expectEqual(max_ack_ranges, ack.range_count);
    // Most recent 65 even PNs [10..138] retained; oldest [0..8] evicted.
    try std.testing.expect(ack_contains(&ack, 138));
    try std.testing.expect(ack_contains(&ack, 10));
    try std.testing.expect(!ack_contains(&ack, 8));

    // Must encode cleanly with quic_wire_frame.
    var wire_buf: [512]u8 = undefined;
    const f_in = frame.Frame{ .ack = ack };
    const encoded = try frame.encode_frame(&wire_buf, &f_in, .application);
    const dec = try frame.decode_frame(encoded, .application);
    try std.testing.expectEqual(max_ack_ranges, dec.frame.ack.range_count);
}

test "RTT estimation, packet-threshold loss, time-threshold loss, and NewReno cwnd" {
    var rec = try Recovery.init(.{});
    rec.set_handshake_confirmed();

    // Send 5 packets at t = 10_000, 20_000, 30_000, 40_000, 50_000.
    var i: u64 = 0;
    while (i < 5) : (i += 1) {
        const pn = try rec.next_packet_number(.application);
        try rec.on_packet_sent(.application, .{
            .pn = pn,
            .sent_time_us = (i + 1) * 10_000,
            .sent_bytes = 1_200,
            .token = 1_000 + i,
            .ack_eliciting = true,
            .in_flight = true,
        });
    }
    try std.testing.expectEqual(@as(u64, 6_000), rec.cc.bytes_in_flight);
    const init_cwnd = rec.cc.cwnd;

    // Peer ACKs pn=3 only at t=140_000 (RTT sample = 140_000 - 40_000 = 100_000 us).
    // pn=0 is 3 behind pn=3 -> immediately lost by packet threshold!
    // pn=1, pn=2 are < 3 behind -> time threshold loss_delay = 100_000 * 9 / 8 = 112_500 us.
    // At t=140_000: pn=1 sent at 20_000 -> age 120_000 >= 112_500 -> ALSO lost by time!
    // pn=2 sent at 30_000 -> age 110_000 < 112_500 -> armed on loss_timer at 142_500!
    const ack1 = AckFrame{
        .largest_acknowledged = 3,
        .ack_delay = 0,
        .first_ack_range = 0,
    };
    var acked: [16]PacketEvent = undefined;
    var lost: [16]PacketEvent = undefined;
    const out1 = try rec.on_ack_received(.application, &ack1, 140_000, &acked, &lost);
    try std.testing.expect(out1.rtt_updated);
    try std.testing.expectEqual(@as(u32, 1), out1.acked_count);
    try std.testing.expectEqual(@as(u64, 1_003), acked[0].token);
    try std.testing.expectEqual(@as(u32, 2), out1.lost_count);
    try std.testing.expectEqual(@as(u64, 1_000), lost[0].token);
    try std.testing.expectEqual(@as(u64, 1_001), lost[1].token);
    try std.testing.expectEqual(@as(u64, 100_000), rec.rtt.smoothed_rtt_us);
    try std.testing.expectEqual(@as(u64, 50_000), rec.rtt.rttvar_us);
    // Congestion event halved cwnd.
    try std.testing.expectEqual(init_cwnd / 2, rec.cc.cwnd);
    try std.testing.expectEqual(rec.cc.cwnd, rec.cc.ssthresh);

    // Loss timer armed for pn=2 at 30_000 + 112_500 = 142_500.
    const lt = rec.loss_timer().?;
    try std.testing.expectEqual(TimerKind.loss_detection, lt.kind);
    try std.testing.expectEqual(@as(u64, 142_500), lt.deadline_us);

    // Fire loss timer at t = 142_500 -> pn=2 declared lost!
    const tout = try rec.on_timeout(142_500, &lost);
    try std.testing.expectEqual(TimerKind.loss_detection, tout.kind);
    try std.testing.expectEqual(@as(u32, 1), tout.lost_count);
    try std.testing.expectEqual(@as(u64, 1_002), lost[0].token);
    // Only pn=4 remains in flight (1200 bytes).
    try std.testing.expectEqual(@as(u64, 1_200), rec.cc.bytes_in_flight);

    // NewReno recovery exit & congestion avoidance:
    // Acking pn=4 (sent at 50_000 <= recovery_start 140_000) does NOT grow cwnd.
    const cwnd_in_recovery = rec.cc.cwnd;
    const ack4 = AckFrame{ .largest_acknowledged = 4, .ack_delay = 0, .first_ack_range = 0 };
    _ = try rec.on_ack_received(.application, &ack4, 150_000, &acked, &lost);
    try std.testing.expectEqual(cwnd_in_recovery, rec.cc.cwnd);

    // Sending a fresh packet pn=5 after recovery_start (at t=160_000) and acking it
    // enters Congestion Avoidance (~ +max_datagram_size per full cwnd acked).
    const pn5 = try rec.next_packet_number(.application);
    try rec.on_packet_sent(.application, .{
        .pn = pn5,
        .sent_time_us = 160_000,
        .sent_bytes = 1_200,
        .token = 1_005,
        .ack_eliciting = true,
        .in_flight = true,
    });
    const ack5 = AckFrame{ .largest_acknowledged = 5, .ack_delay = 0, .first_ack_range = 0 };
    _ = try rec.on_ack_received(.application, &ack5, 260_000, &acked, &lost);
    // 1200 * 1200 / 6000 = 240 bytes added in congestion avoidance!
    try std.testing.expect(rec.cc.cwnd > cwnd_in_recovery);
}

test "PTO exponential backoff, handshake space discard, and persistent congestion" {
    var rec = try Recovery.init(.{ .is_client = true });

    // Send Initial pn=0 at t = 1_000.
    try rec.on_packet_sent(.initial, .{
        .pn = try rec.next_packet_number(.initial),
        .sent_time_us = 1_000,
        .sent_bytes = 1_200,
        .token = 42,
        .ack_eliciting = true,
        .in_flight = true,
    });

    // Initial PTO = 333_000 + 4 * 166_500 = 999_000 us -> deadline 1_000_000.
    const pto0 = rec.loss_timer().?;
    try std.testing.expectEqual(TimerKind.pto_probe, pto0.kind);
    try std.testing.expectEqual(PacketSpace.initial, pto0.space);
    try std.testing.expectEqual(@as(u64, 1_000_000), pto0.deadline_us);

    // Fire PTO #1 -> probes=2, pto_count becomes 1 (2x backoff).
    var lost: [16]PacketEvent = undefined;
    const t1 = try rec.on_timeout(1_000_000, &lost);
    try std.testing.expectEqual(TimerKind.pto_probe, t1.kind);
    try std.testing.expectEqual(@as(u8, 2), t1.probe_packets);
    try std.testing.expectEqual(@as(u8, 1), rec.pto_count);
    // Next PTO deadline doubles: 1_000 + 2 * 999_000 = 1_999_000.
    try std.testing.expectEqual(@as(u64, 1_999_000), rec.loss_timer().?.deadline_us);

    // Discard Initial space -> clears bytes_in_flight and resets pto_count.
    try rec.discard_space(.initial);
    try std.testing.expectEqual(@as(u64, 0), rec.cc.bytes_in_flight);
    try std.testing.expectEqual(@as(u8, 0), rec.pto_count);
    try std.testing.expectError(
        error.CannotDiscardApplicationSpace,
        rec.discard_space(.application),
    );

    // Persistent congestion test in Application space.
    rec.set_handshake_confirmed();
    // Establish an RTT sample of 10_000 us first (pn=0 sent at 2_000_000, acked at 2_010_000).
    try rec.on_packet_sent(.application, .{
        .pn = try rec.next_packet_number(.application),
        .sent_time_us = 2_000_000,
        .sent_bytes = 1_200,
        .token = 1,
        .ack_eliciting = true,
        .in_flight = true,
    });
    var acked: [16]PacketEvent = undefined;
    const ack_seed = AckFrame{ .largest_acknowledged = 0, .ack_delay = 0, .first_ack_range = 0 };
    _ = try rec.on_ack_received(.application, &ack_seed, 2_010_000, &acked, &lost);
    // Congestion period = (10_000 + 4 * 5_000 + 25_000) * 3 = 165_000 us.
    // Send pn=1 at 2_020_000, pn=2 at 2_250_000 (gap 230_000 >= 165_000), pn=3..5 at 2_260_000+.
    const send_times = [_]u64{ 2_020_000, 2_250_000, 2_260_000, 2_261_000, 2_262_000 };
    for (send_times, 0..) |ts, k| {
        try rec.on_packet_sent(.application, .{
            .pn = try rec.next_packet_number(.application),
            .sent_time_us = ts,
            .sent_bytes = 1_200,
            .token = 10 + k,
            .ack_eliciting = true,
            .in_flight = true,
        });
    }
    // Ack pn=5 only -> pn=1 and pn=2 are both lost contiguously spanning 230_000 us -> persistent!
    const ack_pc = AckFrame{ .largest_acknowledged = 5, .ack_delay = 0, .first_ack_range = 0 };
    const out_pc = try rec.on_ack_received(.application, &ack_pc, 2_272_000, &acked, &lost);
    try std.testing.expect(out_pc.persistent_congestion);
    try std.testing.expectEqual(rec.cc.min_window(), rec.cc.cwnd);
}

test "negative validation rejects malformed ACKs, unsent ACKs, backwards time, and bad config" {
    try std.testing.expectError(error.InvalidConfig, Recovery.init(.{ .max_datagram_size = 500 }));
    try std.testing.expectError(
        error.InvalidConfig,
        Recovery.init(.{ .local_ack_delay_exponent = 21 }),
    );

    var rec = try Recovery.init(.{});
    var acked: [8]PacketEvent = undefined;
    var lost: [8]PacketEvent = undefined;

    // ACK before any packet sent -> AckForUnsentPacket.
    const ack0 = AckFrame{ .largest_acknowledged = 0, .ack_delay = 0, .first_ack_range = 0 };
    try std.testing.expectError(
        error.AckForUnsentPacket,
        rec.on_ack_received(.initial, &ack0, 1_000, &acked, &lost),
    );

    // Invalid sent packet flags (ack_eliciting without in_flight; zero bytes in_flight).
    try std.testing.expectError(error.InvalidSentPacket, rec.on_packet_sent(.initial, .{
        .pn = 0,
        .sent_time_us = 1_000,
        .sent_bytes = 1_200,
        .token = 1,
        .ack_eliciting = true,
        .in_flight = false,
    }));
    try std.testing.expectError(error.InvalidSentPacket, rec.on_packet_sent(.initial, .{
        .pn = 0,
        .sent_time_us = 1_000,
        .sent_bytes = 0,
        .token = 1,
        .ack_eliciting = false,
        .in_flight = true,
    }));

    // Send pn=0 at t=5_000, then check non-monotonic PN and backwards clock.
    try rec.on_packet_sent(.initial, .{
        .pn = 0,
        .sent_time_us = 5_000,
        .sent_bytes = 1_200,
        .token = 1,
        .ack_eliciting = true,
        .in_flight = true,
    });
    try std.testing.expectError(error.NonMonotonicPacketNumber, rec.on_packet_sent(.initial, .{
        .pn = 0,
        .sent_time_us = 6_000,
        .sent_bytes = 1_200,
        .token = 2,
        .ack_eliciting = true,
        .in_flight = true,
    }));
    try std.testing.expectError(
        error.TimeWentBackwards,
        rec.on_packet_received(.initial, 0, 4_000, true),
    );

    // Malformed AckFrame (first_ack_range > largest_acknowledged; gap underflow).
    const bad_ack1 = AckFrame{ .largest_acknowledged = 2, .ack_delay = 0, .first_ack_range = 3 };
    try std.testing.expectError(
        error.InvalidAckFrame,
        rec.on_ack_received(.initial, &bad_ack1, 6_000, &acked, &lost),
    );
    var bad_ack2 = AckFrame{
        .largest_acknowledged = 0,
        .ack_delay = 0,
        .first_ack_range = 0,
        .range_count = 1,
    };
    bad_ack2.ranges[0] = .{ .gap = 0, .ack_range_length = 0 };
    try std.testing.expectError(
        error.InvalidAckFrame,
        rec.on_ack_received(.initial, &bad_ack2, 6_000, &acked, &lost),
    );

    // Undersized output buffer fails cleanly without losing state.
    var zero_buf: [0]PacketEvent = .{};
    try std.testing.expectError(
        error.OutputBufferTooSmall,
        rec.on_ack_received(.initial, &ack0, 6_000, &zero_buf, &lost),
    );
    // State is intact: retrying with adequate buffer succeeds!
    const ok_out = try rec.on_ack_received(.initial, &ack0, 6_000, &acked, &lost);
    try std.testing.expectEqual(@as(u32, 1), ok_out.acked_count);
    try std.testing.expectEqual(@as(u64, 0), rec.cc.bytes_in_flight);
}

test "injection simulation under dropped, delayed, and reordered packets across 2 endpoints" {
    var client = try Recovery.init(.{ .is_client = true });
    var server = try Recovery.init(.{ .is_client = false });
    client.set_handshake_confirmed();
    server.set_handshake_confirmed();

    // Deterministic network injection over 40 logical tokens (0..40):
    // - Drop every 5th transmission (except retransmissions after 2nd attempt)
    // - Reorder adjacent packets by swapping delivery times (delay 15..55 ms)
    const InFlightNet = struct {
        pn: u64 = 0,
        deliver_us: u64 = 0,
        active: bool = false,
    };
    var net_to_server = [_]InFlightNet{.{}} ** 64;
    var token_acked = [_]bool{false} ** 40;
    var token_requeue = [_]bool{false} ** 40;
    var next_fresh_token: u32 = 0;
    var drop_counter: u32 = 0;
    var now_us: u64 = 10_000;
    var total_lost: u32 = 0;
    var total_ptos: u32 = 0;
    var acked_buf: [max_sent_per_space]PacketEvent = undefined;
    var lost_buf: [max_sent_per_space]PacketEvent = undefined;

    var step: u32 = 0;
    while (step < 400) : (step += 1) {
        // 1. Send any requeued lost tokens or fresh tokens if cwnd allows.
        var tok_opt: ?u32 = null;
        for (0..40) |t| {
            if (token_requeue[t]) {
                tok_opt = @intCast(t);
                token_requeue[t] = false;
                break;
            }
        }
        if (tok_opt == null and next_fresh_token < 40 and client.can_send(1_200)) {
            tok_opt = next_fresh_token;
            next_fresh_token += 1;
        }
        if (tok_opt) |tok| {
            const pn = try client.next_packet_number(.application);
            try client.on_packet_sent(.application, .{
                .pn = pn,
                .sent_time_us = now_us,
                .sent_bytes = 1_200,
                .token = tok,
                .ack_eliciting = true,
                .in_flight = true,
            });
            drop_counter += 1;
            const drop = (drop_counter % 5 == 0);
            if (!drop) {
                const jitter_us: u64 = if ((pn & 1) == 0) 45_000 else 15_000; // Reorders pairs!
                for (&net_to_server) |*slot| {
                    if (!slot.active) {
                        slot.* = .{ .pn = pn, .deliver_us = now_us + jitter_us, .active = true };
                        break;
                    }
                }
            }
        }

        // 2. Deliver packets arriving at server by now_us.
        var server_received = false;
        for (&net_to_server) |*slot| {
            if (slot.active and slot.deliver_us <= now_us) {
                slot.active = false;
                _ = try server.on_packet_received(.application, slot.pn, now_us, true);
                server_received = true;
            }
        }

        // 3. If server has an ACK due, wire-encode & deliver it back to client.
        const ack_due = if (server.ack_timer()) |at| at.deadline_us <= now_us else false;
        if (server_received or ack_due) {
            if (try server.build_ack_frame(.application, now_us)) |ack_frame| {
                var wire_buf: [512]u8 = undefined;
                const f = frame.Frame{ .ack = ack_frame };
                const bytes = try frame.encode_frame(&wire_buf, &f, .application);
                const wire_ack = (try frame.decode_frame(bytes, .application)).frame.ack;
                try server.on_ack_sent(.application);

                const res = try client.on_ack_received(
                    .application,
                    &wire_ack,
                    now_us,
                    &acked_buf,
                    &lost_buf,
                );
                for (acked_buf[0..res.acked_count]) |ev| {
                    if (ev.token < 40) token_acked[@intCast(ev.token)] = true;
                }
                for (lost_buf[0..res.lost_count]) |ev| {
                    total_lost += 1;
                    if (ev.token < 40 and !token_acked[@intCast(ev.token)]) {
                        token_requeue[@intCast(ev.token)] = true;
                    }
                }
            }
        }

        // 4. Drive client timers.
        if (client.loss_timer()) |t| {
            if (t.deadline_us <= now_us) {
                const tout = try client.on_timeout(now_us, &lost_buf);
                if (tout.kind == .pto_probe) {
                    total_ptos += 1;
                    // Send a probe packet with sentinel token 999.
                    const pn = try client.next_packet_number(.application);
                    try client.on_packet_sent(.application, .{
                        .pn = pn,
                        .sent_time_us = now_us,
                        .sent_bytes = 1_200,
                        .token = 999,
                        .ack_eliciting = true,
                        .in_flight = true,
                    });
                    for (&net_to_server) |*slot| {
                        if (!slot.active) {
                            slot.* = .{ .pn = pn, .deliver_us = now_us + 20_000, .active = true };
                            break;
                        }
                    }
                }
                for (lost_buf[0..tout.lost_count]) |ev| {
                    total_lost += 1;
                    if (ev.token < 40 and !token_acked[@intCast(ev.token)]) {
                        token_requeue[@intCast(ev.token)] = true;
                    }
                }
            }
        }

        // Stop early once all 40 tokens are acknowledged and flight is empty.
        var all_done = true;
        for (token_acked) |ok| {
            if (!ok) {
                all_done = false;
                break;
            }
        }
        if (all_done and client.cc.bytes_in_flight == 0) break;
        now_us += 10_000;
    }

    for (token_acked) |ok| {
        try std.testing.expect(ok);
    }
    try std.testing.expect(total_lost > 0);
    try std.testing.expect(client.rtt.has_sample);
    try std.testing.expect(client.cc.bytes_in_flight == 0);
}

test "three spaces isolate PNs, handshake confirmation gates app PTO, and ack_delay clamps" {
    var srv = try Recovery.init(.{
        .is_client = false,
        .peer_max_ack_delay_us = 25_000,
        .peer_ack_delay_exponent = 3,
    });

    // Server before peer validation with no in-flight packets arms anti-deadlock Initial PTO.
    try std.testing.expect(srv.loss_timer() == null);
    var client = try Recovery.init(.{ .is_client = true });
    const anti_deadlock = client.loss_timer().?;
    try std.testing.expectEqual(TimerKind.pto_probe, anti_deadlock.kind);
    try std.testing.expectEqual(PacketSpace.initial, anti_deadlock.space);
    try client.discard_space(.initial);
    try std.testing.expectEqual(PacketSpace.handshake, client.loss_timer().?.space);
    client.set_handshake_confirmed();
    try std.testing.expect(client.loss_timer() == null);

    // Send pn=0 in all three spaces independently.
    const p_init = try srv.next_packet_number(.initial);
    const p_hs = try srv.next_packet_number(.handshake);
    const p_app = try srv.next_packet_number(.application);
    try std.testing.expectEqual(@as(u64, 0), p_init);
    try std.testing.expectEqual(@as(u64, 0), p_hs);
    try std.testing.expectEqual(@as(u64, 0), p_app);

    try srv.on_packet_sent(.initial, .{
        .pn = p_init,
        .sent_time_us = 1_000,
        .sent_bytes = 1_200,
        .token = 10,
        .ack_eliciting = true,
        .in_flight = true,
    });
    try srv.on_packet_sent(.handshake, .{
        .pn = p_hs,
        .sent_time_us = 2_000,
        .sent_bytes = 1_200,
        .token = 20,
        .ack_eliciting = true,
        .in_flight = true,
    });
    try srv.on_packet_sent(.application, .{
        .pn = p_app,
        .sent_time_us = 3_000,
        .sent_bytes = 1_200,
        .token = 30,
        .ack_eliciting = true,
        .in_flight = true,
    });

    // Discard Initial and Handshake; before handshake_confirmed, Application PTO is NOT armed!
    srv.set_peer_validated();
    try srv.discard_space(.initial);
    try srv.discard_space(.handshake);
    try std.testing.expect(srv.loss_timer() == null);

    // Once handshake is confirmed, Application PTO is armed!
    srv.set_handshake_confirmed();
    const app_pto = srv.loss_timer().?;
    try std.testing.expectEqual(TimerKind.pto_probe, app_pto.kind);
    try std.testing.expectEqual(PacketSpace.application, app_pto.space);

    // Establish min_rtt = 50_000 on pn=0 (sent at 3_000, acked at 53_000).
    var acked: [8]PacketEvent = undefined;
    var lost: [8]PacketEvent = undefined;
    const ack0 = AckFrame{ .largest_acknowledged = 0, .ack_delay = 0, .first_ack_range = 0 };
    _ = try srv.on_ack_received(.application, &ack0, 53_000, &acked, &lost);
    try std.testing.expectEqual(@as(u64, 50_000), srv.rtt.min_rtt_us);

    // Next sample has latest_rtt = 100_000 and peer reports huge ack_delay = 80_000 us
    // (10_000 << 3). After handshake confirmation it must clamp to peer_max_ack_delay_us = 25_000,
    // so adjusted_rtt = 100_000 - 25_000 = 75_000 -> smoothed_rtt = (7*50_000 + 75_000)/8 = 53_125.
    const p_app1 = try srv.next_packet_number(.application);
    try srv.on_packet_sent(.application, .{
        .pn = p_app1,
        .sent_time_us = 60_000,
        .sent_bytes = 1_200,
        .token = 31,
        .ack_eliciting = true,
        .in_flight = true,
    });
    const ack1 = AckFrame{ .largest_acknowledged = 1, .ack_delay = 10_000, .first_ack_range = 0 };
    _ = try srv.on_ack_received(.application, &ack1, 160_000, &acked, &lost);
    try std.testing.expectEqual(@as(u64, 53_125), srv.rtt.smoothed_rtt_us);
}

test "one-way traffic can send thousands of pure ACKs without exhausting its queue" {
    var rec = try Recovery.init(.{});
    for (0..4096) |n| {
        try rec.on_packet_sent(.application, .{
            .pn = n,
            .sent_time_us = n,
            .sent_bytes = 40,
            .token = 0,
            .ack_eliciting = false,
            .in_flight = false,
        });
        try std.testing.expect(rec.room(.application));
    }
    try std.testing.expectEqual(0, rec.cc.bytes_in_flight);
    const ack = AckFrame{ .largest_acknowledged = 4095, .ack_delay = 0, .first_ack_range = 4095 };
    const result = try rec.on_ack_received(.application, &ack, 4096, &.{}, &.{});
    try std.testing.expectEqual(0, result.acked_count);
    try std.testing.expectEqual(0, result.lost_count);
}

test "repeated Initial and Handshake ACKs encode elapsed time without arming new ACKs" {
    const expect = std.testing.expect;
    const eq = std.testing.expectEqual;
    for ([_]PacketSpace{ .initial, .handshake }) |space| {
        var rec = try Recovery.init(.{});
        _ = try rec.on_packet_received(space, 11, 1_000, true);
        try expect(rec.need_ack(space));
        const first = (try rec.build_ack_frame(space, 1_000)).?;
        try eq(@as(u64, 0), first.ack_delay);
        try rec.on_ack_sent(space);
        const repeated = (try rec.build_ack_frame(space, 801_000)).?;
        try eq(@as(u64, 100_000), repeated.ack_delay);
        try eq(first.largest_acknowledged, repeated.largest_acknowledged);
        try expect(!rec.need_ack(space));
        _ = try rec.on_packet_received(space, 10, 801_001, true);
        const reordered = (try rec.build_ack_frame(space, 801_008)).?;
        try eq(@as(u64, 100_001), reordered.ack_delay);
        try eq(@as(u64, 1), reordered.first_ack_range);
    }
}

test "probe RTT keeps a raw first sample and allows uncapped handshake delays above the floor" {
    const eq = std.testing.expectEqual;
    var rec = try Recovery.init(.{});
    rec.update_rtt(50_000, 1_000, 50_000);
    try eq(@as(u64, 50_000), rec.rtt.min_rtt_us);
    try eq(@as(u64, 50_000), rec.rtt.smoothed_rtt_us);
    rec.update_rtt(850_000, 100_000, 1_000_000);
    try eq(@as(u64, 50_000), rec.rtt.smoothed_rtt_us);
    try eq(@as(u64, 18_750), rec.rtt.rttvar_us);
    // 800 ms of delay cannot fit a 840 ms sample with a 50 ms path minimum.
    rec.update_rtt(840_000, 100_000, 1_900_000);
    try eq(@as(u64, 50_000), rec.rtt.smoothed_rtt_us);
    try eq(@as(u64, 18_750), rec.rtt.rttvar_us);
    // A genuinely faster sample updates the floor even with a small encoded delay.
    rec.update_rtt(42_000, 1, 2_000_000);
    try eq(@as(u64, 42_000), rec.rtt.min_rtt_us);
    try eq(@as(u64, 49_000), rec.rtt.smoothed_rtt_us);
}

test "ack_due defers single in-order Application packet until max_ack_delay or second packet" {
    const expect = std.testing.expect;
    var rec = try Recovery.init(.{ .local_max_ack_delay_us = 25_000 });
    try expect(!rec.ack_due(.application, 1_000));

    // Single in-order Application packet arms delayed ACK without immediate standalone emit.
    _ = try rec.on_packet_received(.application, 0, 1_000, true);
    try expect(rec.need_ack(.application));
    try expect(!rec.ack_due(.application, 1_000));
    try expect(!rec.ack_due(.application, 25_999));
    try expect(rec.ack_due(.application, 26_000));

    // Second in-order Application packet makes standalone ACK immediately due.
    _ = try rec.on_packet_received(.application, 1, 1_500, true);
    try expect(rec.ack_due(.application, 1_500));
    try rec.on_ack_sent(.application);
    try expect(!rec.ack_due(.application, 1_500));

    // Initial/Handshake ACK immediately even on a single packet.
    _ = try rec.on_packet_received(.initial, 0, 2_000, true);
    try expect(rec.ack_due(.initial, 2_000));
}
