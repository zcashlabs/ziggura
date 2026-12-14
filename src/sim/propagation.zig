//! Deterministic end-to-end property simulation over paired QUIC `StreamMux` and
//! `v2_link.Link(node.Trial)` with `service.Trial`, tx relay (`v2_relay_link`), Stream 4
//! discovery (`v2_link_discovery`), and BPv1 coded block propagation (`v2_link_bp`) all active.
//!
//! Exercises both initiator `NodeId` orderings (`low < high` and `high > low`), both proposer
//! roles, genuine NU8 v7 transactions (multi-part coinbase spend + ECDSA-signed v7 P2PKH spend),
//! packet loss, out-of-order delivery, duplication, delayed ACKs, loss notifications, PTO probes,
//! catch-up sync, and BPv1-to-sync fallback, proving exact multi-block ledger equality via
//! `state_invariants.check` and `state_digest.compute`.
//!
//! Provenance & Licenses:
//! - PRNG: `seed.Random` (SplitMix64, Steele et al. 2014, public domain / CC0).
//! - QUIC stream multiplexing, loss retransmission, and PTO probe semantics: RFC 9000 / RFC 9002
//!   (IETF Trust Legal Provisions / Simplified BSD) via local `src/quic/streams.zig`.
//! - Zakura P2P v2 (`p2p-v2/5`), tx relay, Stream 4 discovery, and BPv1 propagation protocols:
//!   stock Zakura (`zakura-network/src/zakura`, MIT OR Apache-2.0) via local `src/v2_link*.zig`.
//! - NU8 v7 transaction encoding & Variant 0 sighash: draft ZIP 248 / ZIP 280 (MIT) via local
//!   `src/testing/v7_admission_fixture.zig`.
//! - Clean-room TigerStyle Zig: bounded startup-only allocation via `Runner`, zero OS/sockets/
//!   wall-clock/live-randomness, deterministic isolated seed replay.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const auth = @import("../quic/root.zig").auth;
const disc_local = @import("../p2p/root.zig").discovery_local;
const disc_rec = @import("../wire/root.zig").discovery.record;
const disc_wire = @import("../wire/root.zig").discovery.wire;
const index = @import("../state/root.zig").index;
const journal = @import("../storage/root.zig").journal;
const link_bp = @import("../p2p/root.zig").v2_link_bp;
const link_disc = @import("../p2p/root.zig").v2_link_discovery;
const node = @import("../node/root.zig").host;
const quic_frame = @import("../quic/root.zig").frame;
const quic_streams = @import("../quic/root.zig").streams;
const Random = @import("../common/root.zig").seed.Random;
const service = @import("../node/root.zig").service;
const state_digest = @import("../node/root.zig").digest;
const state_invariants = @import("../node/root.zig").invariants;
const txpool = @import("../mempool/root.zig").pool;
const v2_link = @import("../p2p/root.zig").v2_link;
const v2_relay_link = @import("../p2p/root.zig").v2_relay_link;
const v7_fix = @import("../testing/root.zig").v7_admission_fixture;

/// Immutable Modern Regtest prefix height so block 1..3 coinbases are mature at h101..h103.
pub const max_cases: u32 = 65_536;
pub const prefix_height: u32 = 100;
pub const blocks_per_case: u32 = 3;

const base_wall_time: u32 = 1_900_000_000;
const start_clock_ms: u64 = 10_000;
const tick_step_ms: u64 = 10;
const max_phase_ticks: u32 = 1_200;
const max_prefix_bytes: usize = 64 * 1024;
const disk_bytes_per_side: usize = 512 * 1024;
const mux_slots: u32 = 24;
const mux_buf_bytes: u32 = 65_536;
const mux_ranges_per_stream: u32 = 64;
const mux_in_flight: u32 = 1_024;
const wire_packet_cap: usize = 1_400;
const wire_queue_cap: usize = 128;
const wire_ack_cap: usize = 128;
const max_tx_pkts_per_tick: usize = 12;
const p2pkh_sk_base: u64 = 0x5a4b_0000_0000_1337;

comptime {
    assert(prefix_height == 100);
    assert(blocks_per_case == 3);
    assert(mux_slots >= 16 and mux_buf_bytes >= 32_768);
    assert(wire_queue_cap >= 64 and wire_ack_cap >= 64);
}

/// Explicit fail-closed error set for propagation lab runs and isolated seed replays.
pub const Error = error{
    OutOfMemory,
    ZeroCases,
    TooManyCases,
    SetupFailed,
    NetworkFault,
    LinkClosed,
    HandshakeTimeout,
    DiscoveryIncomplete,
    RelayTimeout,
    PropagationTimeout,
    HeightMismatch,
    TipMismatch,
    LedgerDigestMismatch,
    TxNotConfirmed,
    MempoolNotDrained,
    ConservationMismatch,
    InvariantFailed,
};

/// Test-only deterministic fault injection modes for verifying failing-seed capture and replay.
pub const Fault = enum(u8) {
    none = 0,
    corrupt_conservation,
};

/// Aggregated delivery and protocol receipt counters across BPv1, sync, relay, and discovery.
pub const ReceiptCounts = struct {
    bp_accepted: u64 = 0,
    bp_recovered: u64 = 0,
    bp_fallbacks: u64 = 0,
    bp_headers_received: u64 = 0,
    bp_parts_received: u64 = 0,
    bp_requests_sent: u64 = 0,
    sync_accepted: u64 = 0,
    sync_drained: u64 = 0,
    txs_relayed: u64 = 0,
    discovery_hellos: u64 = 0,
    discovery_peers_learned: u64 = 0,

    fn add(self: *ReceiptCounts, other: ReceiptCounts) void {
        assert(other.bp_accepted <= 1_000_000);
        assert(other.sync_accepted <= 1_000_000);
        self.bp_accepted +|= other.bp_accepted;
        self.bp_recovered +|= other.bp_recovered;
        self.bp_fallbacks +|= other.bp_fallbacks;
        self.bp_headers_received +|= other.bp_headers_received;
        self.bp_parts_received +|= other.bp_parts_received;
        self.bp_requests_sent +|= other.bp_requests_sent;
        self.sync_accepted +|= other.sync_accepted;
        self.sync_drained +|= other.sync_drained;
        self.txs_relayed +|= other.txs_relayed;
        self.discovery_hellos +|= other.discovery_hellos;
        self.discovery_peers_learned +|= other.discovery_peers_learned;
    }
};

/// Aggregated deterministic paired-`StreamMux` network counters.
pub const NetworkCounts = struct {
    packets_sent: u64 = 0,
    packets_delivered: u64 = 0,
    packets_lost: u64 = 0,
    packets_reordered: u64 = 0,
    packets_duplicated: u64 = 0,
    frames_delivered: u64 = 0,
    bytes_delivered: u64 = 0,
    acks_delivered: u64 = 0,
    loss_notifications: u64 = 0,
    probes_sent: u64 = 0,

    fn add(self: *NetworkCounts, other: NetworkCounts) void {
        assert(other.packets_delivered <= other.packets_sent + other.packets_duplicated);
        assert(other.loss_notifications <= other.packets_lost);
        self.packets_sent +|= other.packets_sent;
        self.packets_delivered +|= other.packets_delivered;
        self.packets_lost +|= other.packets_lost;
        self.packets_reordered +|= other.packets_reordered;
        self.packets_duplicated +|= other.packets_duplicated;
        self.frames_delivered +|= other.frames_delivered;
        self.bytes_delivered +|= other.bytes_delivered;
        self.acks_delivered +|= other.acks_delivered;
        self.loss_notifications +|= other.loss_notifications;
        self.probes_sent +|= other.probes_sent;
    }
};

/// Per-case outcome returned by `Runner.replay_seed`.
pub const CaseReport = struct {
    seed: u64 = 0,
    initiator_lower_id: bool = true,
    initiator_proposes: bool = false,
    start_height: u32 = prefix_height,
    final_height: u32 = prefix_height + blocks_per_case,
    blocks: u64 = 0,
    accepted: u64 = 0,
    receipts: ReceiptCounts = .{},
    network: NetworkCounts = .{},
    ledger_digest: [32]u8 = @splat(0),
    digest: [32]u8 = @splat(0),
};

/// Aggregate report returned by `run` and `Runner.run_cases`.
pub const Report = struct {
    seed: u64 = 0,
    cases: u32 = 0,
    blocks: u64 = 0,
    accepted: u64 = 0,
    receipts: ReceiptCounts = .{},
    network: NetworkCounts = .{},
    digest: [32]u8 = @splat(0),
};

/// Failing case record captured by `Runner` for deterministic isolated replay.
pub const Failure = struct {
    seed: u64 = 0,
    case_index: u32 = 0,
    err: Error = error.SetupFailed,
};

const CaseConfig = struct {
    seed: u64,
    initiator_lower_id: bool,
    initiator_proposes: bool,
    follower_start_height: u32,
    inject_fallback_stall: bool,
    loss_pct: u8,
    dup_pct: u8,
    max_jitter_ms: u32,
    mtu_bytes: usize,
    v7_payment_sk: u64,

    fn from_seed(case_seed: u64) CaseConfig {
        var rng = Random{ .state = case_seed ^ 0x4b41_5a55_5241_0001 };
        const lane = case_seed & 0x3;
        const initiator_lower = (lane & 0x1) == 0;
        const initiator_proposes = (lane & 0x2) != 0;
        const fallback = lane == 3;
        const start_h: u32 = if (fallback) prefix_height - 2 else prefix_height;
        const loss_pct: u8 = @intCast(4 + rng.below(9));
        const dup_pct: u8 = @intCast(6 + rng.below(13));
        const jitter: u32 = @intCast(15 + rng.below(26));
        const mtu: usize = @intCast(520 + rng.below(780));
        const sk = p2pkh_sk_base ^ (rng.next() & 0xffff_ffff);
        assert(loss_pct >= 4 and loss_pct <= 12);
        assert(mtu >= 520 and mtu <= 1_300);
        return .{
            .seed = case_seed,
            .initiator_lower_id = initiator_lower,
            .initiator_proposes = initiator_proposes,
            .follower_start_height = start_h,
            .inject_fallback_stall = fallback,
            .loss_pct = loss_pct,
            .dup_pct = dup_pct,
            .max_jitter_ms = jitter,
            .mtu_bytes = mtu,
            .v7_payment_sk = if (sk == 0) p2pkh_sk_base else sk,
        };
    }
};

const Prefix = struct {
    bytes: [max_prefix_bytes]u8 = undefined,
    offsets: [prefix_height + 1]u32 = @splat(0),
    built: bool = false,

    fn block_at(self: *const Prefix, height: u32) []const u8 {
        assert(self.built and height >= 1 and height <= prefix_height);
        const start = self.offsets[height - 1];
        const end = self.offsets[height];
        assert(end > start and end <= max_prefix_bytes);
        return self.bytes[start..end];
    }
};

const MuxRig = struct {
    slots: [mux_slots]quic_streams.StreamSlot = undefined,
    recv_bytes: [mux_slots * mux_buf_bytes]u8 = undefined,
    recv_ranges: [mux_slots * mux_ranges_per_stream]quic_streams.RecvRange = undefined,
    send_bytes: [mux_slots * mux_buf_bytes]u8 = undefined,
    send_ranges: [mux_slots * mux_ranges_per_stream]quic_streams.ByteRange = undefined,
    in_flight: [mux_in_flight]quic_streams.InFlightFrame = undefined,
    mux: quic_streams.StreamMux = undefined,
    next_pn: u64 = 1,
    last_tx_ms: u64 = 0,

    fn init(self: *MuxRig, role: quic_streams.Role, now_ms: u64) Error!void {
        assert(mux_slots >= 16 and mux_buf_bytes >= 32_768);
        self.mux = quic_streams.StreamMux.init(.{
            .streams = &self.slots,
            .recv_bytes = &self.recv_bytes,
            .recv_ranges = &self.recv_ranges,
            .send_bytes = &self.send_bytes,
            .send_ranges = &self.send_ranges,
            .in_flight = &self.in_flight,
        }, .{
            .role = role,
            .recv_buf_per_stream = mux_buf_bytes,
            .recv_ranges_per_stream = mux_ranges_per_stream,
            .send_buf_per_stream = mux_buf_bytes,
            .send_ranges_per_stream = mux_ranges_per_stream,
            .local_initial_max_data = 16 * 1024 * 1024,
            .local_initial_max_stream_data_bidi_local = mux_buf_bytes,
            .local_initial_max_stream_data_bidi_remote = mux_buf_bytes,
            .local_initial_max_stream_data_uni = mux_buf_bytes,
            .local_initial_max_streams_bidi = mux_slots,
            .local_initial_max_streams_uni = mux_slots,
            .peer_initial_max_data = 16 * 1024 * 1024,
            .peer_initial_max_stream_data_bidi_local = mux_buf_bytes,
            .peer_initial_max_stream_data_bidi_remote = mux_buf_bytes,
            .peer_initial_max_stream_data_uni = mux_buf_bytes,
            .peer_initial_max_streams_bidi = mux_slots,
            .peer_initial_max_streams_uni = mux_slots,
        }) catch return error.SetupFailed;
        self.next_pn = 1;
        self.last_tx_ms = now_ms;
        assert(self.next_pn == 1);
    }
};

const WirePacket = struct {
    active: bool = false,
    lost: bool = false,
    is_dup: bool = false,
    pn: u64 = 0,
    deliver_at_ms: u64 = 0,
    len: u16 = 0,
    bytes: [wire_packet_cap]u8 = undefined,
};

const AckEvent = struct {
    active: bool = false,
    pn: u64 = 0,
    ack_at_ms: u64 = 0,
};

const WirePipe = struct {
    packets: [wire_queue_cap]WirePacket = undefined,
    packet_count: u32 = 0,
    acks: [wire_ack_cap]AckEvent = undefined,
    ack_count: u32 = 0,
    highest_delivered_pn: u64 = 0,
    stall_until_ms: u64 = 0,
    pace_metadata: bool = false,

    fn reset(self: *WirePipe) void {
        for (&self.packets) |*p| p.active = false;
        for (&self.acks) |*a| a.active = false;
        self.packet_count = 0;
        self.ack_count = 0;
        self.highest_delivered_pn = 0;
        self.stall_until_ms = 0;
        self.pace_metadata = false;
        assert(self.packet_count == 0 and self.ack_count == 0);
    }

    fn alloc_packet(self: *WirePipe) ?*WirePacket {
        assert(self.packet_count <= wire_queue_cap);
        if (self.packet_count >= wire_queue_cap) return null;
        for (&self.packets) |*slot| {
            if (!slot.active) {
                slot.active = true;
                self.packet_count += 1;
                assert(self.packet_count <= wire_queue_cap);
                return slot;
            }
        }
        unreachable;
    }

    fn push_ack(self: *WirePipe, pn: u64, ack_at_ms: u64) void {
        assert(pn > 0 and self.ack_count <= wire_ack_cap);
        if (self.ack_count >= wire_ack_cap) return;
        for (&self.acks) |*slot| {
            if (!slot.active) {
                slot.* = .{ .active = true, .pn = pn, .ack_at_ms = ack_at_ms };
                self.ack_count += 1;
                assert(self.ack_count <= wire_ack_cap);
                return;
            }
        }
        unreachable;
    }

    fn enqueue_tx(
        self: *WirePipe,
        src: *MuxRig,
        cfg: CaseConfig,
        rng: *Random,
        now_ms: u64,
        counts: *NetworkCounts,
    ) Error!void {
        assert(cfg.mtu_bytes <= wire_packet_cap);
        const cap = @min(cfg.mtu_bytes, wire_packet_cap);
        const stalled = now_ms < self.stall_until_ms;
        var sent: usize = 0;
        const burst: usize = if (self.pace_metadata) 1 else max_tx_pkts_per_tick;
        while (sent < burst and
            self.packet_count + 2 <= wire_queue_cap) : (sent += 1)
        {
            var tmp: [wire_packet_cap]u8 = undefined;
            var off: usize = 0;
            const pn = src.next_pn;
            while (off < cap) {
                const em = (src.mux.poll_frame(pn, tmp[off..cap]) catch {
                    return error.NetworkFault;
                }) orelse break;
                off += em.bytes_written;
            }
            if (off == 0) break;
            src.next_pn += 1;
            src.last_tx_ms = now_ms;
            counts.packets_sent +|= 1;

            const is_lost = stalled or (rng.below(100) < cfg.loss_pct);
            const delay: u64 = if (is_lost)
                55 + rng.below(35)
            else
                5 + rng.below(cfg.max_jitter_ms + 1);
            const slot = self.alloc_packet().?;
            slot.lost = is_lost;
            slot.is_dup = false;
            slot.pn = pn;
            slot.deliver_at_ms = now_ms + delay;
            slot.len = @intCast(off);
            @memcpy(slot.bytes[0..off], tmp[0..off]);

            if (!is_lost and rng.below(100) < cfg.dup_pct and self.packet_count < wire_queue_cap) {
                const dup = self.alloc_packet().?;
                dup.lost = false;
                dup.is_dup = true;
                dup.pn = pn;
                dup.deliver_at_ms = now_ms + delay + 10 + rng.below(30);
                dup.len = @intCast(off);
                @memcpy(dup.bytes[0..off], tmp[0..off]);
            }
        }
        assert(self.packet_count <= wire_queue_cap);
    }

    fn deliver_due(
        self: *WirePipe,
        src: *MuxRig,
        dst: *MuxRig,
        now_ms: u64,
        counts: *NetworkCounts,
    ) Error!void {
        assert(self.packet_count <= wire_queue_cap);
        for (&self.packets) |*slot| {
            if (!slot.active or slot.deliver_at_ms > now_ms) continue;
            slot.active = false;
            self.packet_count -= 1;
            // A simulated outage also drops in-flight datagrams. A duplicate
            // has no second send record on which to report a loss.
            if (now_ms < self.stall_until_ms and slot.is_dup) continue;
            if (slot.lost or now_ms < self.stall_until_ms) {
                src.mux.on_packet_lost(slot.pn);
                counts.packets_lost +|= 1;
                counts.loss_notifications +|= 1;
                continue;
            }
            var rx_off: usize = 0;
            const total: usize = slot.len;
            while (rx_off < total) {
                const dec = quic_frame.decode_frame(
                    slot.bytes[rx_off..total],
                    .application,
                ) catch return error.NetworkFault;
                dst.mux.on_frame(dec.frame) catch return error.NetworkFault;
                rx_off += dec.consumed;
                counts.frames_delivered +|= 1;
            }
            counts.packets_delivered +|= 1;
            counts.bytes_delivered +|= total;
            if (slot.is_dup) {
                counts.packets_duplicated +|= 1;
            } else if (slot.pn < self.highest_delivered_pn) {
                counts.packets_reordered +|= 1;
            } else {
                self.highest_delivered_pn = slot.pn;
            }
            self.push_ack(slot.pn, now_ms + 10);
        }
        for (&self.acks) |*ack| {
            if (!ack.active or ack.ack_at_ms > now_ms) continue;
            ack.active = false;
            self.ack_count -= 1;
            src.mux.on_packet_acked(ack.pn);
            counts.acks_delivered +|= 1;
        }
        if (now_ms >= self.stall_until_ms and
            self.packet_count == 0 and
            self.ack_count == 0 and
            src.mux.in_flight_count() > 0 and
            !src.mux.has_pending_frames() and
            now_ms >= src.last_tx_ms + 80)
        {
            src.mux.probe();
            src.last_tx_ms = now_ms;
            counts.probes_sent +|= 1;
        }
        assert(self.packet_count <= wire_queue_cap and self.ack_count <= wire_ack_cap);
    }
};

const PeerRig = struct {
    node_mem: node.Trial.Memory = undefined,
    svc_mem: service.Memory = undefined,
    disk_a: [disk_bytes_per_side]u8 = undefined,
    disk_b: [disk_bytes_per_side]u8 = undefined,
    disk: journal.FaultStore = undefined,
    host: node.Trial = undefined,
    owner: service.Trial = undefined,
    link: v2_link.Link(node.Trial) = undefined,
    relay: v2_relay_link.Trial = undefined,
    book: link_disc.Book = undefined,
    disc: link_disc.Session = undefined,
    bp: link_bp.Storage = undefined,
    mux: MuxRig = undefined,
    digest_ws: [node.small.index.cells]u32 = undefined,

    fn open_at_height(
        self: *PeerRig,
        prefix: *const Prefix,
        height: u32,
        jid_tag: u8,
        salt: u64,
    ) Error!void {
        assert(height <= prefix_height and jid_tag != 0);
        const host = &self.host;
        const owner = &self.owner;
        self.disk = journal.FaultStore.init(&self.disk_a, &self.disk_b);
        host.open_profile(
            &self.node_mem,
            &self.disk,
            .regtest,
            @splat(jid_tag),
            base_wall_time,
            true,
        ) catch return error.SetupFailed;
        owner.init(host, &self.svc_mem, salt) catch return error.SetupFailed;
        var h: u32 = 1;
        while (h <= height) : (h += 1) {
            owner.accept(prefix.block_at(h), base_wall_time) catch return error.SetupFailed;
        }
        assert(host.catalog.height == height);
    }

    fn attach_stack(
        self: *PeerRig,
        local_id: [32]u8,
        remote_id: [32]u8,
        local_record: []const u8,
        role: v2_link.Role,
        mode: v2_link.Mode,
        nonce_byte: u8,
        now_ms: u64,
    ) Error!void {
        assert(!std.mem.eql(u8, &local_id, &remote_id));
        assert(local_record.len > 0);
        const bp = &self.bp;
        const owner = &self.owner;
        const host = &self.host;
        const link = &self.link;
        const book = &self.book;
        const disc = &self.disc;
        const mux = &self.mux;

        bp.init(local_id);
        owner.template_source = bp.mesh.publisher.template_source();

        book.init(.{
            .local_node_id = local_id,
            .disclosure_key = @splat(nonce_byte ^ 0x5a),
            .scope = .loopback_only,
        });
        const ctx = disc_local.context_for(.regtest, base_wall_time);
        _ = book.ingest_local(local_record, ctx) catch return error.SetupFailed;

        link.init(host, .{
            .role = role,
            .mode = mode,
            .local_node_id = local_id,
            .remote_node_id = remote_id,
            .local_nonce = @splat(nonce_byte),
        }, now_ms) catch return error.SetupFailed;
        link.enable_relay(owner, &self.relay);
        link.enable_discovery(book, disc);
        link.enable_propagation(bp, 0);

        const mux_role: quic_streams.Role = if (role == .initiator) .client else .server;
        try mux.init(mux_role, now_ms);
        assert(link.relay_enabled() and link.propagation.storage == bp);
    }

    fn ledger_digest(self: *PeerRig) Error![32]u8 {
        const host = &self.host;
        const inv = state_invariants.check(host) catch return error.InvariantFailed;
        if (inv.height != host.catalog.height) return error.InvariantFailed;
        const d = state_digest.compute(host, &self.digest_ws) catch {
            return error.InvariantFailed;
        };
        assert(d.len == 32);
        return d;
    }
};

/// Reusable startup-allocated propagation lab runner holding the immutable h100 prefix,
/// deterministic identities, and fixed-capacity peer + network simulation rigs.
pub const Runner = struct {
    prefix: Prefix = .{},
    ids: [2]auth.ZakuraIdentity = undefined,
    low_idx: u1 = 0,
    low_record: [disc_wire.record_max_bytes]u8 = undefined,
    low_record_len: usize = 0,
    high_record: [disc_wire.record_max_bytes]u8 = undefined,
    high_record_len: usize = 0,
    tx_scratch: [16_384]u8 = undefined,
    init_peer: *PeerRig = undefined,
    resp_peer: *PeerRig = undefined,
    pipe_i2r: WirePipe = .{},
    pipe_r2i: WirePipe = .{},
    last_failure: ?Failure = null,
    fault: Fault = .none,

    /// Allocates and initializes one bounded `Runner`, precomputing the immutable h100 Modern
    /// Regtest chain prefix and two ordered `ZakuraIdentity` credentials + discovery records.
    pub fn create(allocator: std.mem.Allocator) Error!*Runner {
        const self = allocator.create(Runner) catch return error.OutOfMemory;
        errdefer allocator.destroy(self);
        self.init_peer = allocator.create(PeerRig) catch return error.OutOfMemory;
        errdefer allocator.destroy(self.init_peer);
        self.resp_peer = allocator.create(PeerRig) catch return error.OutOfMemory;
        errdefer allocator.destroy(self.resp_peer);
        self.prefix.built = false;
        self.last_failure = null;
        self.fault = .none;
        try self.init_identities();
        try self.build_prefix();
        assert(self.prefix.built);
        assert(std.mem.order(
            u8,
            &self.low_identity().node_id,
            &self.high_identity().node_id,
        ) == .lt);
        return self;
    }

    /// Releases all startup memory and wipes identity key material.
    pub fn destroy(self: *Runner, allocator: std.mem.Allocator) void {
        assert(self.prefix.built);
        self.ids[0].wipe();
        self.ids[1].wipe();
        allocator.destroy(self.resp_peer);
        allocator.destroy(self.init_peer);
        allocator.destroy(self);
    }

    fn low_identity(self: *const Runner) *const auth.ZakuraIdentity {
        assert(self.low_idx <= 1);
        const out = &self.ids[self.low_idx];
        assert(&self.ids[self.low_idx ^ 1] != out);
        return out;
    }

    fn high_identity(self: *const Runner) *const auth.ZakuraIdentity {
        assert(self.low_idx <= 1);
        const out = &self.ids[self.low_idx ^ 1];
        assert(&self.ids[self.low_idx] != out);
        return out;
    }

    /// Derives a self-contained deterministic per-case seed covering all 4 role/ID lanes.
    pub fn derive_case_seed(base_seed: u64, case_index: u32) u64 {
        // A failing case is replayed by using its exact seed and count 1.
        const out = base_seed +% @as(u64, case_index);
        assert(out -% base_seed == case_index);
        assert(case_index != 0 or out == base_seed);
        return out;
    }

    /// Returns the isolated failing case seed captured by the most recent failed run, if any.
    pub fn failing_seed(self: *const Runner) ?u64 {
        assert(self.prefix.built);
        const fail = self.last_failure orelse return null;
        assert(fail.err != error.OutOfMemory);
        return fail.seed;
    }

    /// Executes `cases` deterministic seeded scenarios and aggregates their reports and digest.
    pub fn run_cases(self: *Runner, seed: u64, cases: u32) Error!Report {
        assert(self.prefix.built);
        self.last_failure = null;
        if (cases == 0) return error.ZeroCases;
        if (cases > max_cases) return error.TooManyCases;

        var report = Report{ .seed = seed, .cases = cases };
        var hasher = c.hash_init("ZakuraPropLab_v1".*);
        hash_u64(&hasher, seed);
        hash_u32(&hasher, cases);

        var idx: u32 = 0;
        while (idx < cases) : (idx += 1) {
            const case_seed = derive_case_seed(seed, idx);
            const case_rep = self.replay_seed(case_seed) catch |err| {
                self.last_failure = .{ .seed = case_seed, .case_index = idx, .err = err };
                return err;
            };
            report.blocks +|= case_rep.blocks;
            report.accepted +|= case_rep.accepted;
            report.receipts.add(case_rep.receipts);
            report.network.add(case_rep.network);
            hasher.update(&case_rep.digest);
        }
        assert(idx == cases and self.last_failure == null);
        hasher.final(&report.digest);
        return report;
    }

    /// Executes one isolated deterministic case identified solely by `case_seed`.
    pub fn replay_seed(self: *Runner, case_seed: u64) Error!CaseReport {
        assert(self.prefix.built);
        const cfg = CaseConfig.from_seed(case_seed);
        var rng = Random{ .state = case_seed ^ 0x6a09_e667_f3bc_c908 };
        var net = NetworkCounts{};
        var now_ms: u64 = start_clock_ms;

        try self.setup_case(cfg, now_ms);
        const proposer: *PeerRig = if (cfg.initiator_proposes)
            self.init_peer
        else
            self.resp_peer;
        const follower: *PeerRig = if (cfg.initiator_proposes)
            self.resp_peer
        else
            self.init_peer;

        try self.pump_until_ready(cfg, &rng, &now_ms, &net);
        const tx101 = try self.step_block_101(proposer, follower, cfg, &rng, &now_ms, &net);
        const tx102 = try self.step_block_102(proposer, follower, cfg, tx101, &rng, &now_ms, &net);
        try self.step_block_103(proposer, follower, cfg, &rng, &now_ms, &net);

        const report = try self.verify_and_summarize(
            proposer,
            follower,
            cfg,
            tx101.txid,
            tx102.txid,
            net,
        );
        assert(report.final_height == prefix_height + blocks_per_case);
        return report;
    }

    fn init_identities(self: *Runner) Error!void {
        self.ids[0].init_in_place([_]u8{0x21} ** 32) catch return error.SetupFailed;
        self.ids[1].init_in_place([_]u8{0x73} ** 32) catch return error.SetupFailed;
        self.low_idx = if (std.mem.order(
            u8,
            &self.ids[0].node_id,
            &self.ids[1].node_id,
        ) == .lt) 0 else 1;
        assert(std.mem.order(
            u8,
            &self.low_identity().node_id,
            &self.high_identity().node_id,
        ) == .lt);

        const ctx = disc_local.context_for(.regtest, base_wall_time);
        const svcs = [_][]const u8{
            disc_wire.service_id_discovery,
            disc_wire.service_id_header_sync,
            disc_wire.service_id_block_sync,
        };
        const low_addr = [_]std.net.Address{
            disc_local.loopback_addr(18_233) catch return error.SetupFailed,
        };
        const high_addr = [_]std.net.Address{
            disc_local.loopback_addr(18_234) catch return error.SetupFailed,
        };
        const low_wire = disc_rec.sign(
            &self.low_record,
            self.low_identity(),
            ctx,
            base_wall_time,
            base_wall_time + 3_600,
            &low_addr,
            &svcs,
            [_]u8{0x31} ** 32,
        ) catch return error.SetupFailed;
        const high_wire = disc_rec.sign(
            &self.high_record,
            self.high_identity(),
            ctx,
            base_wall_time,
            base_wall_time + 3_600,
            &high_addr,
            &svcs,
            [_]u8{0x42} ** 32,
        ) catch return error.SetupFailed;
        self.low_record_len = low_wire.len;
        self.high_record_len = high_wire.len;
        assert(self.low_record_len > 0 and self.high_record_len > 0);
    }

    fn build_prefix(self: *Runner) Error!void {
        const scratch = self.init_peer;
        try scratch.open_at_height(&self.prefix, 0, 0x11, 0x1001);
        const host = &scratch.host;
        const owner = &scratch.owner;
        _ = owner.generate(prefix_height, base_wall_time) catch return error.SetupFailed;
        assert(host.catalog.height == prefix_height);

        var pos: u32 = 0;
        self.prefix.offsets[0] = 0;
        var h: u32 = 1;
        while (h <= prefix_height) : (h += 1) {
            const raw = host.catalog.at(h) catch return error.SetupFailed;
            if (@as(usize, pos) + raw.len > max_prefix_bytes) return error.SetupFailed;
            @memcpy(self.prefix.bytes[pos .. pos + raw.len], raw);
            pos += @intCast(raw.len);
            self.prefix.offsets[h] = pos;
        }
        self.prefix.built = true;
        assert(self.prefix.offsets[prefix_height] == pos and pos > 0);
    }

    fn setup_case(self: *Runner, cfg: CaseConfig, now_ms: u64) Error!void {
        assert(cfg.follower_start_height <= prefix_height);
        self.pipe_i2r.reset();
        self.pipe_r2i.reset();

        const init_h: u32 = if (cfg.initiator_proposes)
            prefix_height
        else
            cfg.follower_start_height;
        const resp_h: u32 = if (cfg.initiator_proposes)
            cfg.follower_start_height
        else
            prefix_height;
        try self.init_peer.open_at_height(&self.prefix, init_h, 0x31, cfg.seed ^ 0x1111);
        try self.resp_peer.open_at_height(&self.prefix, resp_h, 0x32, cfg.seed ^ 0x2222);

        const low_node = self.low_identity().node_id;
        const high_node = self.high_identity().node_id;
        const init_id = if (cfg.initiator_lower_id) low_node else high_node;
        const resp_id = if (cfg.initiator_lower_id) high_node else low_node;
        const init_rec = if (cfg.initiator_lower_id)
            self.low_record[0..self.low_record_len]
        else
            self.high_record[0..self.high_record_len];
        const resp_rec = if (cfg.initiator_lower_id)
            self.high_record[0..self.high_record_len]
        else
            self.low_record[0..self.low_record_len];

        const init_mode: v2_link.Mode = if (cfg.initiator_proposes) .serve else .{ .follow = null };
        const resp_mode: v2_link.Mode = if (cfg.initiator_proposes) .{ .follow = null } else .serve;
        try self.init_peer.attach_stack(
            init_id,
            resp_id,
            init_rec,
            .initiator,
            init_mode,
            0xa1,
            now_ms,
        );
        try self.resp_peer.attach_stack(
            resp_id,
            init_id,
            resp_rec,
            .responder,
            resp_mode,
            0xb2,
            now_ms,
        );
        const init_host = &self.init_peer.host;
        assert(init_host.catalog.height == init_h);
    }

    fn tick_network(
        self: *Runner,
        cfg: CaseConfig,
        rng: *Random,
        now_ms: *u64,
        net: *NetworkCounts,
    ) Error!void {
        assert(now_ms.* >= start_clock_ms);
        const wall_s: u64 = base_wall_time + (now_ms.* - start_clock_ms) / 1_000;
        const ip = self.init_peer;
        const rp = self.resp_peer;
        const il = &ip.link;
        const rl = &rp.link;
        il.pump(&ip.host, &ip.mux.mux, now_ms.*, wall_s) catch return error.LinkClosed;
        try self.pipe_i2r.enqueue_tx(&ip.mux, cfg, rng, now_ms.*, net);
        try self.pipe_i2r.deliver_due(&ip.mux, &rp.mux, now_ms.*, net);

        rl.pump(&rp.host, &rp.mux.mux, now_ms.*, wall_s) catch return error.LinkClosed;
        try self.pipe_r2i.enqueue_tx(&rp.mux, cfg, rng, now_ms.*, net);
        try self.pipe_r2i.deliver_due(&rp.mux, &ip.mux, now_ms.*, net);

        now_ms.* += tick_step_ms;
        assert(!il.is_closed() and !rl.is_closed());
    }

    fn pump_until_ready(
        self: *Runner,
        cfg: CaseConfig,
        rng: *Random,
        now_ms: *u64,
        net: *NetworkCounts,
    ) Error!void {
        assert(now_ms.* == start_clock_ms);
        const ip = self.init_peer;
        const rp = self.resp_peer;
        const init_l = &ip.link;
        const resp_l = &rp.link;
        const init_d = &ip.disc;
        const resp_d = &rp.disc;
        const init_h = &ip.host;
        const resp_h = &rp.host;
        const init_b = &ip.book;
        const resp_b = &rp.book;
        var ticks: u32 = 0;
        while (ticks < max_phase_ticks) : (ticks += 1) {
            try self.tick_network(cfg, rng, now_ms, net);
            if (!init_l.is_established() or !resp_l.is_established()) continue;
            if (!init_l.relay_active() or !resp_l.relay_active()) continue;
            const ibp = init_l.propagation.stats() orelse continue;
            const rbp = resp_l.propagation.stats() orelse continue;
            if (!ibp.active or !rbp.active) continue;
            if (init_d.stats().hellos_received < 1 or
                resp_d.stats().hellos_received < 1) continue;
            if (init_h.catalog.height == prefix_height and
                resp_h.catalog.height == prefix_height)
            {
                assert(init_b.count() >= 1 and resp_b.count() >= 1);
                return;
            }
        }
        if (!init_l.is_established() or !resp_l.is_established()) return error.HandshakeTimeout;
        if (init_d.stats().hellos_received < 1 or resp_d.stats().hellos_received < 1) {
            return error.DiscoveryIncomplete;
        }
        return error.PropagationTimeout;
    }

    fn pump_until_tx(
        self: *Runner,
        dst: *PeerRig,
        ids: txpool.Ids,
        cfg: CaseConfig,
        rng: *Random,
        now_ms: *u64,
        net: *NetworkCounts,
    ) Error!void {
        const il = &self.init_peer.link;
        const rl = &self.resp_peer.link;
        const dst_owner = &dst.owner;
        assert(il.relay_active() and rl.relay_active());
        var ticks: u32 = 0;
        while (ticks < max_phase_ticks) : (ticks += 1) {
            try self.tick_network(cfg, rng, now_ms, net);
            if (dst_owner.pending.pool.contains_wtxid(ids)) {
                assert(dst_owner.pending.pool.count >= 1);
                return;
            }
        }
        return error.RelayTimeout;
    }

    fn pump_until_height(
        self: *Runner,
        follower: *PeerRig,
        target: u32,
        cfg: CaseConfig,
        rng: *Random,
        now_ms: *u64,
        net: *NetworkCounts,
    ) Error!void {
        const f_host = &follower.host;
        assert(target >= f_host.catalog.height);
        if (f_host.catalog.height >= target) return;
        var ticks: u32 = 0;
        while (ticks < max_phase_ticks) : (ticks += 1) {
            try self.tick_network(cfg, rng, now_ms, net);
            if (f_host.catalog.height >= target) {
                assert(f_host.catalog.height == target);
                return;
            }
        }
        return error.PropagationTimeout;
    }

    fn step_block_101(
        self: *Runner,
        proposer: *PeerRig,
        follower: *PeerRig,
        cfg: CaseConfig,
        rng: *Random,
        now_ms: *u64,
        net: *NetworkCounts,
    ) Error!txpool.Ids {
        const p_host = &proposer.host;
        const p_owner = &proposer.owner;
        const f_host = &follower.host;
        const f_link = &follower.link;
        assert(p_host.catalog.height == prefix_height);
        // Submit genuine multi-part v7 tx on follower paying block 1 coinbase to P2PKH,
        // relay over v2_relay to proposer, then mine & propagate block 101.
        const spk = v7_fix.p2pkh_script(cfg.v7_payment_sk);
        const ids = try submit_multipart_coinbase_v7(
            follower,
            1,
            &spk,
            1_000_000,
            &self.tx_scratch,
        );
        if (!f_link.announce_tx(ids)) return error.RelayTimeout;
        try self.pump_until_tx(proposer, ids, cfg, rng, now_ms, net);

        const wall_s: u32 = @intCast(base_wall_time + (now_ms.* - start_clock_ms) / 1_000);
        const raw = p_owner.candidate() catch return error.SetupFailed;
        p_owner.accept(raw, wall_s) catch return error.SetupFailed;
        assert(p_host.catalog.height == prefix_height + 1);

        if (cfg.inject_fallback_stall) {
            try self.drive_fallback_stall(proposer, follower, cfg, rng, now_ms, net);
        }
        try self.pump_until_height(follower, prefix_height + 1, cfg, rng, now_ms, net);
        assert(f_host.catalog.height == prefix_height + 1);
        return ids;
    }

    fn drive_fallback_stall(
        self: *Runner,
        proposer: *PeerRig,
        follower: *PeerRig,
        cfg: CaseConfig,
        rng: *Random,
        now_ms: *u64,
        net: *NetworkCounts,
    ) Error!void {
        assert(cfg.inject_fallback_stall);
        const p_host = &proposer.host;
        const f_host = &follower.host;
        const f_bp = &follower.bp;
        const f_mesh = &f_bp.mesh;
        const p2f_pipe: *WirePipe = if (cfg.initiator_proposes) &self.pipe_i2r else &self.pipe_r2i;
        // Pace the first batch. An unconstrained burst often delivers all
        // parts before the simulated outage can observe the pending claim.
        p2f_pipe.pace_metadata = true;
        var wait: u32 = 0;
        while (wait < 120 and f_mesh.claim == null and
            f_host.catalog.height < p_host.catalog.height) : (wait += 1)
        {
            try self.tick_network(cfg, rng, now_ms, net);
        }
        p2f_pipe.pace_metadata = false;
        if (f_mesh.claim) |claim| {
            p2f_pipe.stall_until_ms = claim.deadline_ms + 100;
            while (now_ms.* < p2f_pipe.stall_until_ms) {
                try self.tick_network(cfg, rng, now_ms, net);
            }
            assert(f_mesh.claim == null);
        }
        assert(p2f_pipe.stall_until_ms <= now_ms.*);
    }

    fn step_block_102(
        self: *Runner,
        proposer: *PeerRig,
        follower: *PeerRig,
        cfg: CaseConfig,
        tx101: txpool.Ids,
        rng: *Random,
        now_ms: *u64,
        net: *NetworkCounts,
    ) Error!txpool.Ids {
        const p_host = &proposer.host;
        const p_owner = &proposer.owner;
        const p_link = &proposer.link;
        const f_host = &follower.host;
        assert(p_host.catalog.height == prefix_height + 1);
        const coin = p_host.index.lookup(index.outpoint(tx101.txid, 0), false) catch {
            return error.SetupFailed;
        };
        const dst_spk = v7_fix.p2pkh_script(cfg.v7_payment_sk ^ 0x55aa);
        var buf: [2_048]u8 = undefined;
        const raw_tx = v7_fix.sign_v7_p2pkh(&buf, .{
            .prev_hash = tx101.txid,
            .prev_index = 0,
            .spent_value = @intCast(coin.amount),
            .sk_u64 = cfg.v7_payment_sk,
            .leg_out = &.{.{ .value = @intCast(coin.amount - 500_000), .script = &dst_spk }},
            .fee = 500_000,
            .expiry = 200,
        }) catch return error.SetupFailed;

        const wall_s: u32 = @intCast(base_wall_time + (now_ms.* - start_clock_ms) / 1_000);
        const receipt = p_owner.submit(raw_tx, wall_s) catch return error.SetupFailed;
        if (!p_link.announce_tx(receipt.ids)) return error.RelayTimeout;
        try self.pump_until_tx(follower, receipt.ids, cfg, rng, now_ms, net);

        const raw_blk = p_owner.candidate() catch return error.SetupFailed;
        p_owner.accept(raw_blk, wall_s) catch return error.SetupFailed;
        try self.pump_until_height(follower, prefix_height + 2, cfg, rng, now_ms, net);
        assert(f_host.catalog.height == prefix_height + 2);
        return receipt.ids;
    }

    fn step_block_103(
        self: *Runner,
        proposer: *PeerRig,
        follower: *PeerRig,
        cfg: CaseConfig,
        rng: *Random,
        now_ms: *u64,
        net: *NetworkCounts,
    ) Error!void {
        const p_host = &proposer.host;
        const p_owner = &proposer.owner;
        const f_host = &follower.host;
        assert(p_host.catalog.height == prefix_height + 2);
        const spk = v7_fix.p2pkh_script(cfg.v7_payment_sk ^ 0x99cc);
        _ = try submit_multipart_coinbase_v7(proposer, 2, &spk, 750_000, &self.tx_scratch);
        const wall_s: u32 = @intCast(base_wall_time + (now_ms.* - start_clock_ms) / 1_000);
        const raw_blk = p_owner.candidate() catch return error.SetupFailed;
        p_owner.accept(raw_blk, wall_s) catch return error.SetupFailed;
        try self.pump_until_height(follower, prefix_height + 3, cfg, rng, now_ms, net);
        assert(f_host.catalog.height == prefix_height + 3);
    }

    fn verify_and_summarize(
        self: *Runner,
        proposer: *PeerRig,
        follower: *PeerRig,
        cfg: CaseConfig,
        tx101_id: c.Hash,
        tx102_id: c.Hash,
        net: NetworkCounts,
    ) Error!CaseReport {
        const p_host = &proposer.host;
        const f_host = &follower.host;
        const p_owner = &proposer.owner;
        const f_owner = &follower.owner;
        assert(proposer != follower);

        const expected_final = prefix_height + blocks_per_case;
        if (p_host.catalog.height != expected_final or f_host.catalog.height != expected_final) {
            return error.HeightMismatch;
        }
        const prop_tip = p_host.catalog.tip();
        const foll_tip = f_host.catalog.tip();
        if (!std.mem.eql(u8, &prop_tip, &foll_tip)) return error.TipMismatch;

        const prop_digest = try proposer.ledger_digest();
        const foll_digest = try follower.ledger_digest();
        if (!std.mem.eql(u8, &prop_digest, &foll_digest)) return error.LedgerDigestMismatch;

        if (p_owner.pending.pool.count != 0 or f_owner.pending.pool.count != 0) {
            return error.MempoolNotDrained;
        }
        try check_confirmed_tx(proposer, prefix_height + 1, tx101_id);
        try check_confirmed_tx(follower, prefix_height + 1, tx101_id);
        try check_confirmed_tx(proposer, prefix_height + 2, tx102_id);
        try check_confirmed_tx(follower, prefix_height + 2, tx102_id);

        const receipts = try collect_receipts(proposer, follower);
        const expected_blocks: u64 = expected_final - cfg.follower_start_height;
        const total_accepted = receipts.bp_accepted + receipts.sync_accepted;
        if (self.fault == .corrupt_conservation or total_accepted != expected_blocks) {
            return error.ConservationMismatch;
        }
        assert(receipts.txs_relayed >= 2 and receipts.discovery_hellos >= 2);
        assert(std.mem.eql(u8, &prop_digest, &foll_digest));
        return build_case_report(
            cfg,
            expected_final,
            expected_blocks,
            total_accepted,
            receipts,
            net,
            prop_digest,
        );
    }
};

fn collect_receipts(proposer: *const PeerRig, follower: *const PeerRig) Error!ReceiptCounts {
    const p_link = &proposer.link;
    const f_link = &follower.link;
    const p_disc = &proposer.disc;
    const f_disc = &follower.disc;
    const p_book = &proposer.book;
    const f_book = &follower.book;
    assert(proposer != follower);

    const f_bp = f_link.propagation.stats() orelse return error.LinkClosed;
    const f_sync = f_link.stats();
    const p_relay = p_link.relay_stats() orelse return error.LinkClosed;
    const f_relay = f_link.relay_stats() orelse return error.LinkClosed;
    const out = ReceiptCounts{
        .bp_accepted = f_bp.accepted,
        .bp_recovered = f_bp.recovered,
        .bp_fallbacks = f_bp.fallbacks,
        .bp_headers_received = f_bp.headers_received,
        .bp_parts_received = f_bp.parts_received,
        .bp_requests_sent = f_bp.requests_sent,
        .sync_accepted = f_sync.blocks_accepted,
        .sync_drained = f_sync.blocks_drained,
        .txs_relayed = @as(u64, p_relay.txs_admitted) + @as(u64, f_relay.txs_admitted),
        .discovery_hellos = @as(u64, p_disc.stats().hellos_received) +
            @as(u64, f_disc.stats().hellos_received),
        .discovery_peers_learned = @as(u64, p_book.count()) + @as(u64, f_book.count()),
    };
    assert(out.bp_recovered <= out.bp_accepted);
    assert(out.discovery_peers_learned >= 2);
    return out;
}

/// Runs `cases` deterministic seeded propagation simulations with bounded startup allocation.
pub fn run(allocator: std.mem.Allocator, seed: u64, cases: u32) Error!Report {
    if (cases == 0) return error.ZeroCases;
    if (cases > max_cases) return error.TooManyCases;
    const runner = try Runner.create(allocator);
    defer runner.destroy(allocator);
    const rep = try runner.run_cases(seed, cases);
    assert(rep.seed == seed and rep.cases == cases);
    return rep;
}

fn submit_multipart_coinbase_v7(
    peer: *PeerRig,
    cb_height: u32,
    out_script: []const u8,
    fee: u64,
    scratch: *[16_384]u8,
) Error!txpool.Ids {
    assert(cb_height >= 1 and cb_height <= 10 and fee > 0);
    const owner = &peer.owner;
    const host = &peer.host;
    const entry = owner.lookup.block_entry(cb_height, 0) orelse return error.SetupFailed;
    const coin = host.index.lookup(index.outpoint(entry.txid, 0), false) catch {
        return error.SetupFailed;
    };
    assert(coin.coinbase and @as(u64, @intCast(coin.amount)) > fee);
    // Push-and-drop script expands body across 3 W2 source shards (k=3, n=4).
    const one = [_]u8{ 0x4d, 0x00, 0x02 } ++ ([_]u8{0x42} ** 512) ++ [_]u8{0x75};
    const script = one ** 18;
    const tx = v7_fix.build_v7_tx(scratch, .{
        .leg_in = &.{.{ .hash = entry.txid, .index = 0, .script_sig = &script }},
        .leg_out = &.{.{
            .value = @as(u64, @intCast(coin.amount)) - fee,
            .script = out_script,
        }},
        .delta_t = @intCast(fee),
        .delta_fee = -@as(i64, @intCast(fee)),
    }) catch return error.SetupFailed;
    const receipt = owner.submit(tx, base_wall_time) catch return error.SetupFailed;
    assert(owner.pending.pool.contains_wtxid(receipt.ids));
    return receipt.ids;
}

fn check_confirmed_tx(peer: *const PeerRig, height: u32, expected: c.Hash) Error!void {
    assert(height > prefix_height);
    const owner = &peer.owner;
    const entry = owner.lookup.block_entry(height, 1) orelse return error.TxNotConfirmed;
    if (!std.mem.eql(u8, &entry.txid, &expected)) return error.TxNotConfirmed;
    assert(std.mem.eql(u8, &entry.txid, &expected));
}

fn build_case_report(
    cfg: CaseConfig,
    final_height: u32,
    blocks: u64,
    accepted: u64,
    receipts: ReceiptCounts,
    net: NetworkCounts,
    ledger_digest: [32]u8,
) CaseReport {
    assert(accepted == blocks and final_height == prefix_height + blocks_per_case);
    var hasher = c.hash_init("ZakuraPropCase01".*);
    hash_u64(&hasher, cfg.seed);
    hash_u32(&hasher, cfg.follower_start_height);
    hash_u32(&hasher, final_height);
    hash_u64(&hasher, blocks);
    hash_u64(&hasher, accepted);
    hash_u64(&hasher, receipts.bp_accepted);
    hash_u64(&hasher, receipts.bp_fallbacks);
    hash_u64(&hasher, receipts.sync_accepted);
    hash_u64(&hasher, receipts.sync_drained);
    hash_u64(&hasher, receipts.txs_relayed);
    hash_u64(&hasher, receipts.discovery_hellos);
    hash_u64(&hasher, net.packets_sent);
    hash_u64(&hasher, net.packets_lost);
    hash_u64(&hasher, net.packets_reordered);
    hash_u64(&hasher, net.packets_duplicated);
    hasher.update(&ledger_digest);
    var case_digest: [32]u8 = undefined;
    hasher.final(&case_digest);
    assert(case_digest.len == 32);
    return .{
        .seed = cfg.seed,
        .initiator_lower_id = cfg.initiator_lower_id,
        .initiator_proposes = cfg.initiator_proposes,
        .start_height = cfg.follower_start_height,
        .final_height = final_height,
        .blocks = blocks,
        .accepted = accepted,
        .receipts = receipts,
        .network = net,
        .ledger_digest = ledger_digest,
        .digest = case_digest,
    };
}

fn hash_u32(hasher: *std.crypto.hash.blake2.Blake2b256, v: u32) void {
    var le: [4]u8 = undefined;
    std.mem.writeInt(u32, &le, v, .little);
    assert(std.mem.readInt(u32, &le, .little) == v);
    hasher.update(&le);
    assert(le.len == 4);
}

fn hash_u64(hasher: *std.crypto.hash.blake2.Blake2b256, v: u64) void {
    var le: [8]u8 = undefined;
    std.mem.writeInt(u64, &le, v, .little);
    assert(std.mem.readInt(u64, &le, .little) == v);
    hasher.update(&le);
    assert(le.len == 8);
}

test {
    _ = @import("propagation_test.zig");
}
