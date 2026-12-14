//! Deterministic multi-client QUIC fault simulator sharing one real `udp_hub.Core(node.Trial)`
//! over a bounded virtual-time multi-port simulated network with zero OS sockets.
//!
//! Drives independent concurrent mutual-authenticated hybrid QUIC clients (`quic.Client` +
//! `v2_link.Link(node.Trial)`) against a single `udp_hub.Core(node.Trial)` listener hub:
//! - Interleaved fair round-robin request progress across concurrent honest peers.
//! - Live monotonic forward block mining on the served source host mid-sync.
//! - Per-port bounded packet loss, burst drops, jitter reordering, duplicates, corruption,
//!   and stale-packet replay with zero OS networking or wall-clock reads.
//! - Planned mid-sync ungraceful disconnect + durable `FaultStore` crash-restart + fresh-port
//!   reconnect and prefix resume, plus bounded `quic_reconnect.Budget` timeout recovery.
//! - Concurrent faulty peer isolation (malformed `p2p-v2/5` control frames, bad stream framing,
//!   non-zero `CONNECTION_CLOSE`, and junk ingress) verifying honest peers never stall.
//! - Stalled peer expiry exercising `udp_hub`'s real handshake (10 s) and idle (15 s) timeouts.
//! - Final durable `FaultStore` crash-restart and full differential ledger/journal equality.
//!
//! Disruptor control path vs. honest peer fault path:
//! - Both honest peers traverse 100% of `SwarmNet`'s seeded packet loss, burst drops, jitter
//!   reordering, duplication, byte corruption, and stale-packet replay.
//! - ONLY the malicious/stalled `disruptor` fixture uses an explicit reliable, isolated in-memory
//!   control hop directly between `disruptor.client` and `udp_hub` (bypassing `SwarmNet` drops,
//!   corruption, and archive replay). It still executes the full real mutual-authenticated hybrid
//!   QUIC handshake, 1-RTT encryption, stream framing, hub slot admission, `peer_errors`
//!   isolation, and `handshake_timeout_us` expiry concurrently on the shared hub, while ensuring
//!   every case deterministically delivers a confirmed malformed payload and exercises real
//!   stalled-peer expiry without ever crediting unrelated honest-peer failures.
//!
//! Startup-only allocation: `Swarm.init(allocator)` allocates one `udp_hub.Core(node.Trial)`,
//! three `quic.Memory` pools (2 honest clients + 1 shared disruptor), and one stable `SwarmArena`
//! once at startup and reuses them across every case with zero runtime heap allocation.
//!
//! Provenance & licenses:
//! - Multi-peer hub admission, port discrimination, round-robin `next()`, and expiry semantics
//!   exercise local `src/daemon/udp/hub.zig` (`Core(node.Trial)`, zakura-zig).
//! - Host initialization, regtest mining, journal restart, and differential checks follow
//!   `src/sim/network.zig` and `src/sim/quic/root.zig`; bounded retries use
//!   `src/quic/reconnect.zig`.
//! - QUIC v1 transport, loss recovery, PTO, and connection close follow IETF RFC 9000 / RFC 9002
//!   (May 2021, IETF Trust Legal Provisions / Simplified BSD License).
//! - Zakura `p2p-v2/5` control handshake & close codes follow `zakura-network` (MIT / Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const digest = @import("../../chain/root.zig").digest;
const node = @import("../../node/root.zig").host;
const journal = @import("../../storage/root.zig").journal;
const regtest = @import("../../node/root.zig").regtest;
const quic = @import("../../quic/root.zig").connection;
const listener = @import("../../quic/root.zig").listener;
const tls = @import("../../quic/root.zig").tls;
const v2 = @import("../../p2p/root.zig").v2_link;
const v2_control = @import("../../p2p/root.zig").v2_exchange_control;
const hub_mod = @import("../../daemon/root.zig").udp_hub;
const Budget = @import("../../quic/root.zig").reconnect.Budget;
const Random = @import("../../common/root.zig").seed.Random;
const net_mod = @import("net.zig");

pub const Host = node.Trial;
pub const TrialHub = hub_mod.Core(Host);
pub const Link = v2.Link(Host);
pub const Profile = net_mod.Profile;
pub const Dir = net_mod.Dir;

pub const max_cases: u32 = 65_536;
pub const honest_peers: u32 = 2;
const client_pool_count: u32 = honest_peers + 1;
const max_height: u32 = 10;
const disk_size: u32 = 64 * 1024;
const wall_now: u32 = 1_800_000_000;
const max_steps_per_case: u32 = 60_000;
const max_sim_us: u64 = 180 * std.time.us_per_s;
const max_burst_send: u32 = 16;
const client_hs_timeout_us: u64 = 12 * std.time.us_per_s;
const queue_cap: u32 = 256;
const archive_cap: u32 = 32;
const max_datagram: u32 = net_mod.max_datagram;

comptime {
    assert(TrialHub.max_peers == 4);
    assert(honest_peers == 2);
    assert(client_pool_count == 3);
    assert(client_hs_timeout_us > hub_mod.handshake_timeout_us);
    assert(queue_cap >= 128 and archive_cap >= 16);
}

/// Explicit fail-closed error set for multi-client `udp_hub` deterministic fault simulation.
pub const Error = quic.Error || listener.Error || Link.Error || node.Error || regtest.Error ||
    hub_mod.Error || std.mem.Allocator.Error || error{
    InvalidCaseCount,
    HandshakeTimeout,
    SyncTimeout,
    IdleTimeout,
    FailedConvergence,
    IdentityMismatch,
    ProtocolMismatch,
    LostPrefix,
    ModelMismatch,
    PeerClosed,
    FaultNotIsolated,
    StalledNotExpired,
};

/// Deterministic aggregate report returned by `swarm()` / `Swarm.run()`.
pub const SwarmReport = struct {
    seed: u64 = 0,
    cases: u32 = 0,
    peers_synced: u64 = 0,
    blocks: u64 = 0,
    live_blocks_mined: u64 = 0,
    interleaved_turns: u64 = 0,
    reconnects: u64 = 0,
    resumed_blocks: u64 = 0,
    restarts: u64 = 0,
    faulty_isolated: u64 = 0,
    stalled_expired: u64 = 0,
    hub_accepted: u64 = 0,
    hub_clean_closes: u64 = 0,
    late_closes: u64 = 0,
    hub_peer_errors: u64 = 0,
    hub_expired: u64 = 0,
    hub_rejected_full: u64 = 0,
    hub_dropped_ingress: u64 = 0,
    hub_blocks_served: u64 = 0,
    hub_headers_served: u64 = 0,
    packets: u64 = 0,
    delivered: u64 = 0,
    dropped: u64 = 0,
    duplicated: u64 = 0,
    corrupted: u64 = 0,
    reordered: u64 = 0,
    old_injected: u64 = 0,
    digest: [32]u8 = c.zero,
};

/// Diagnostic snapshot recorded when a swarm case fails so callers can reproduce exact defects.
pub const SwarmFailure = struct {
    case_seed: u64 = 0,
    case_index: u32 = 0,
    profile: Profile = .loss_light,
    now_us: u64 = 0,
    target_height: u32 = 0,
    source_height: u32 = 0,
    peer_heights: [honest_peers]u32 = .{ 0, 0 },
    peer_done: [honest_peers]bool = .{ false, false },
    peer_reconnects: [honest_peers]u8 = .{ 0, 0 },
    peer_phases: [honest_peers]v2.Phase = .{ .uninitialized, .uninitialized },
    disruptor_stage: DisruptorStage = .idle,
    disruptor_fault_mode: u8 = 0,
    faulty_isolated: bool = false,
    stalled_admitted: bool = false,
    stalled_expired: bool = false,
    live_mined: bool = false,
    hub_active: u32 = 0,
    hub_stats: hub_mod.Stats = .{},
    net_stats: net_mod.Counters = .{},
};

const Machine = struct {
    host: Host,
    memory: Host.Memory,
    staged: [disk_size]u8,
    durable: [disk_size]u8,
    disk: journal.FaultStore,

    fn init(self: *Machine) Error!void {
        const h = &self.host;
        const cat = &h.catalog;
        self.disk = journal.FaultStore.init(&self.staged, &self.durable);
        try h.open(&self.memory, &self.disk, .regtest, @splat(1), wall_now);
        assert(cat.height == 0);
        assert(h.log.record_count() == 1);
    }

    fn restart(self: *Machine) Error!void {
        const h = &self.host;
        const cat = &h.catalog;
        const old = cat.tip();
        const count = h.log.record_count();
        self.disk.crash_drop_unflushed();
        self.disk.clear_faults();
        try h.open(&self.memory, &self.disk, .regtest, @splat(1), wall_now);
        if (!std.mem.eql(u8, &old, &cat.tip())) return error.LostPrefix;
        assert(!h.stopped);
        assert(h.log.record_count() == count);
    }

    fn height(self: *const Machine) u32 {
        const h = &self.host;
        const cat = &h.catalog;
        assert(cat.height < cat.entries.len);
        assert(!h.stopped);
        return cat.height;
    }
};

const HonestPeer = struct {
    machine: Machine,
    client: quic.Client,
    link: Link,
    id: tls.ZakuraIdentity,
    port: u16 = 0,
    active: bool = false,
    link_ready: bool = false,
    done: bool = false,
    did_planned_reconnect: bool = false,
    conn_start_us: u64 = 0,
    last_rx_us: u64 = 0,
    expired_before: ?u64 = null,
    budget: Budget = .{},
    mid_height: u32 = 0,

    fn reset_link(self: *HonestPeer) void {
        const lnk = &self.link;
        lnk.phase = .uninitialized;
        lnk.discards = .{};
        lnk.progress = .{};
        lnk.close_info = null;
        self.link_ready = false;
        assert(lnk.phase == .uninitialized);
        assert(!self.link_ready);
    }
};

pub const DisruptorStage = enum(u8) {
    idle = 0,
    faulty_handshake = 1,
    faulty_sent = 2,
    stalled_waiting = 3,
    finished = 4,
};

const Disruptor = struct {
    client: quic.Client,
    id: tls.ZakuraIdentity,
    port: u16 = 0,
    stage: DisruptorStage = .idle,
    fault_mode: u8 = 0,
    admitted: bool = false,
    started_us: u64 = 0,
    expired_before: u64 = 0,
    active: bool = false,
};

const PortDatagram = struct {
    active: bool = false,
    dir: Dir = .client_to_server,
    port: u16 = 0,
    deliver_at_us: u64 = 0,
    seq: u64 = 0,
    len: u16 = 0,
    corrupted: bool = false,
    old_packet: bool = false,
    bytes: [max_datagram]u8 = undefined,

    fn slice(self: *PortDatagram) []u8 {
        assert(self.active);
        assert(self.len <= max_datagram);
        return self.bytes[0..self.len];
    }
};

const PortArchive = struct {
    entries: [archive_cap]Entry = [_]Entry{.{}} ** archive_cap,
    head: u32 = 0,
    count: u32 = 0,

    const Entry = struct {
        dir: Dir = .client_to_server,
        port: u16 = 0,
        len: u16 = 0,
        bytes: [max_datagram]u8 = undefined,
    };

    fn reset(self: *PortArchive) void {
        self.head = 0;
        self.count = 0;
        assert(self.head == 0);
        assert(self.count == 0);
    }

    fn record(self: *PortArchive, dir: Dir, port: u16, data: []const u8) void {
        assert(data.len > 0 and data.len <= max_datagram);
        assert(self.head < archive_cap and self.count <= archive_cap);
        var slot = &self.entries[self.head];
        slot.dir = dir;
        slot.port = port;
        slot.len = @intCast(data.len);
        @memcpy(slot.bytes[0..data.len], data);
        self.head = (self.head + 1) % archive_cap;
        if (self.count < archive_cap) self.count += 1;
        assert(self.count > 0 and self.count <= archive_cap);
    }

    fn pick(self: *const PortArchive, rng: *Random) ?*const Entry {
        assert(self.count <= archive_cap);
        if (self.count == 0) return null;
        const idx = rng.below(self.count);
        assert(idx < self.count);
        return &self.entries[idx];
    }
};

/// Bounded deterministic multi-port UDP datagram fault medium (zero OS networking).
pub const SwarmNet = struct {
    slots: [queue_cap]PortDatagram = [_]PortDatagram{.{}} ** queue_cap,
    active_count: u32 = 0,
    next_seq: u64 = 1,
    last_deliver_us: [8]u64 = .{0} ** 8,
    burst_drop_left: [8]u32 = .{0} ** 8,
    profile: Profile = .loss_light,
    stats: net_mod.Counters = .{},

    pub fn reset(self: *SwarmNet, profile: Profile) void {
        for (&self.slots) |*s| s.active = false;
        self.active_count = 0;
        self.next_seq = 1;
        self.last_deliver_us = .{0} ** 8;
        self.burst_drop_left = .{0} ** 8;
        self.profile = profile;
        self.stats = .{};
        assert(self.active_count == 0);
        assert(self.next_seq == 1);
    }

    pub fn send(
        self: *SwarmNet,
        dir: Dir,
        port: u16,
        data: []const u8,
        now_us: u64,
        in_hs: bool,
        rng: *Random,
        archive: *PortArchive,
        trace: *c.Blake,
    ) void {
        assert(data.len > 0 and data.len <= max_datagram);
        assert(port != 0 and self.active_count <= queue_cap);
        self.stats.packets +|= 1;
        if (archive.count < archive_cap or rng.below(6) == 0) {
            archive.record(dir, port, data);
        }
        const p = self.profile.params(in_hs);
        const bucket = port_bucket(dir, port);
        if (self.should_drop(bucket, p, rng)) {
            self.stats.dropped +|= 1;
            trace_net(trace, 1, dir, port, now_us, @intCast(data.len));
            return;
        }
        const deliver_us = self.pick_delivery_time(bucket, now_us, p, rng);
        if (p.corrupt_pct > 0 and rng.below(100) < p.corrupt_pct) {
            const replace = rng.below(2) == 0;
            if (self.enqueue(dir, port, data, deliver_us, true, false)) |slot| {
                corrupt_bytes(slot, rng);
                self.stats.corrupted +|= 1;
                trace_net(trace, 2, dir, port, deliver_us, slot.len);
            } else {
                self.stats.dropped +|= 1;
            }
            if (replace) return;
        }
        const orig_us = self.pick_delivery_time(bucket, now_us, p, rng);
        if (self.enqueue(dir, port, data, orig_us, false, false) != null) {
            trace_net(trace, 3, dir, port, orig_us, @intCast(data.len));
        } else {
            self.stats.dropped +|= 1;
            return;
        }
        if (p.dup_pct > 0 and rng.below(100) < p.dup_pct) {
            const dup_us = now_us + p.min_delay_us +
                (if (p.jitter_us > 0) rng.below(@intCast(p.jitter_us + 1)) else 0) + 1_000;
            if (self.enqueue(dir, port, data, dup_us, false, false) != null) {
                self.stats.duplicated +|= 1;
                trace_net(trace, 4, dir, port, dup_us, @intCast(data.len));
            }
        }
    }

    pub fn maybe_inject_old(
        self: *SwarmNet,
        now_us: u64,
        in_hs: bool,
        rng: *Random,
        archive: *const PortArchive,
        trace: *c.Blake,
    ) void {
        assert(self.active_count <= queue_cap);
        const p = self.profile.params(in_hs);
        if (p.old_pct == 0 or archive.count == 0) return;
        if (rng.below(100) >= p.old_pct) return;
        const old = archive.pick(rng) orelse return;
        const deliver_us = now_us + 1_000 + rng.below(10_000);
        const old_slice = old.bytes[0..old.len];
        if (self.enqueue(old.dir, old.port, old_slice, deliver_us, false, true) != null) {
            self.stats.old_injected +|= 1;
            trace_net(trace, 5, old.dir, old.port, deliver_us, old.len);
        }
        assert(self.active_count <= queue_cap);
    }

    pub fn earliest_delivery(self: *const SwarmNet) ?u64 {
        assert(self.active_count <= queue_cap);
        if (self.active_count == 0) return null;
        var best: ?u64 = null;
        for (&self.slots) |*s| {
            if (!s.active) continue;
            best = if (best) |b| @min(b, s.deliver_at_us) else s.deliver_at_us;
        }
        assert(best != null);
        return best;
    }

    pub fn pop_due(self: *SwarmNet, now_us: u64, out: *PortDatagram) bool {
        assert(self.active_count <= queue_cap);
        if (self.active_count == 0) return false;
        var best_idx: ?u32 = null;
        for (&self.slots, 0..) |*s, idx| {
            if (!s.active or s.deliver_at_us > now_us) continue;
            if (best_idx) |bi| {
                const b = &self.slots[bi];
                if (s.deliver_at_us < b.deliver_at_us or
                    (s.deliver_at_us == b.deliver_at_us and s.seq < b.seq))
                {
                    best_idx = @intCast(idx);
                }
            } else {
                best_idx = @intCast(idx);
            }
        }
        const bi = best_idx orelse return false;
        const chosen = &self.slots[bi];
        out.* = chosen.*;
        chosen.active = false;
        self.active_count -= 1;
        self.stats.delivered +|= 1;
        assert(out.active and out.len <= max_datagram);
        return true;
    }

    fn should_drop(self: *SwarmNet, bucket: usize, p: net_mod.FaultParams, rng: *Random) bool {
        assert(bucket < 8);
        assert(p.drop_pct <= 50);
        if (self.burst_drop_left[bucket] > 0) {
            self.burst_drop_left[bucket] -= 1;
            return true;
        }
        if (p.burst_pct > 0 and rng.below(100) < p.burst_pct) {
            self.burst_drop_left[bucket] = 1 + rng.below(2);
            return true;
        }
        return p.drop_pct > 0 and rng.below(100) < p.drop_pct;
    }

    fn pick_delivery_time(
        self: *SwarmNet,
        bucket: usize,
        now_us: u64,
        p: net_mod.FaultParams,
        rng: *Random,
    ) u64 {
        assert(bucket < 8);
        const jitter: u64 = if (p.jitter_us > 0) rng.below(@intCast(p.jitter_us + 1)) else 0;
        const deliver = now_us + p.min_delay_us + jitter;
        if (deliver < self.last_deliver_us[bucket]) {
            self.stats.reordered +|= 1;
        } else {
            self.last_deliver_us[bucket] = deliver;
        }
        assert(deliver >= now_us);
        return deliver;
    }

    fn enqueue(
        self: *SwarmNet,
        dir: Dir,
        port: u16,
        data: []const u8,
        deliver_at_us: u64,
        corrupted: bool,
        old_packet: bool,
    ) ?*PortDatagram {
        assert(data.len > 0 and data.len <= max_datagram);
        assert(self.active_count <= queue_cap);
        if (self.active_count == queue_cap) return null;
        for (&self.slots) |*s| {
            if (s.active) continue;
            s.active = true;
            s.dir = dir;
            s.port = port;
            s.deliver_at_us = deliver_at_us;
            s.seq = self.next_seq;
            s.len = @intCast(data.len);
            s.corrupted = corrupted;
            s.old_packet = old_packet;
            @memcpy(s.bytes[0..data.len], data);
            self.next_seq += 1;
            self.active_count += 1;
            return s;
        }
        unreachable;
    }
};

const SwarmArena = struct {
    source: Machine,
    server_id: tls.ZakuraIdentity,
    peers: [honest_peers]HonestPeer,
    disruptor: Disruptor,
    net: SwarmNet,
    archive: PortArchive,
    outbox: [quic.mtu]u8,
    delivery: PortDatagram,
};

const CaseCtx = struct {
    case_seed: u64,
    case_index: u32,
    profile: Profile,
    initial_height: u32,
    target_height: u32,
    live_mined: bool = false,
    now_us: u64 = 1_000,
    next_port: u16 = 20_000,
    last_honest_port: u16 = 0,
    interleaved_turns: u64 = 0,
    reconnects: u64 = 0,
    resumed_blocks: u64 = 0,
    restarts: u64 = 0,
    faulty_isolated: bool = false,
    stalled_admitted: bool = false,
    stalled_expired: bool = false,
    late_closes: u32 = 0,
    rng: Random,
    prng: std.Random.DefaultPrng,

    fn alloc_port(self: *CaseCtx) u16 {
        assert(self.next_port >= 10_000);
        const p = self.next_port;
        self.next_port = if (p >= 60_000) 20_000 else p + 1;
        assert(p != 0);
        return p;
    }
};

/// One-shot CLI entrypoint executing `cases` concurrent multi-client `udp_hub` fault trials.
pub fn swarm(allocator: std.mem.Allocator, seed: u64, cases: u32) Error!SwarmReport {
    if (cases == 0 or cases > max_cases) return error.InvalidCaseCount;
    var runner = try Swarm.init(allocator);
    defer runner.deinit();
    const report = try runner.run(seed, cases);
    assert(report.cases == cases);
    assert(report.seed == seed);
    return report;
}

/// Reusable multi-client `udp_hub.Core(node.Trial)` deterministic fault simulator.
pub const Swarm = struct {
    allocator: std.mem.Allocator,
    hub: *TrialHub,
    client_memories: [client_pool_count]*quic.Memory,
    arena: *SwarmArena,
    last_failure: ?SwarmFailure = null,

    /// Allocates one `TrialHub`, three `quic.Memory` pools, and one `SwarmArena` once at startup.
    pub fn init(allocator: std.mem.Allocator) std.mem.Allocator.Error!Swarm {
        const hub = try allocator.create(TrialHub);
        errdefer allocator.destroy(hub);
        var mems: [client_pool_count]*quic.Memory = undefined;
        var built: u32 = 0;
        errdefer for (0..built) |j| allocator.destroy(mems[j]);
        while (built < client_pool_count) : (built += 1) {
            mems[built] = try allocator.create(quic.Memory);
        }
        const arena = try allocator.create(SwarmArena);
        errdefer allocator.destroy(arena);
        arena.archive.reset();
        arena.net.reset(.loss_light);
        for (&arena.peers) |*p| {
            p.active = false;
            p.reset_link();
        }
        const d = &arena.disruptor;
        d.active = false;
        d.stage = .idle;
        assert(built == client_pool_count);
        assert(@intFromPtr(hub) != @intFromPtr(arena));
        return .{
            .allocator = allocator,
            .hub = hub,
            .client_memories = mems,
            .arena = arena,
        };
    }

    /// Releases all startup-allocated memory.
    pub fn deinit(self: *Swarm) void {
        assert(@intFromPtr(self.hub) != 0);
        assert(@intFromPtr(self.arena) != 0);
        self.allocator.destroy(self.arena);
        for (self.client_memories) |m| self.allocator.destroy(m);
        self.allocator.destroy(self.hub);
    }

    /// Runs `cases` deterministic multi-client `udp_hub` fault cases starting at `seed`.
    pub fn run(self: *Swarm, seed: u64, cases: u32) Error!SwarmReport {
        if (cases == 0 or cases > max_cases) return error.InvalidCaseCount;
        self.last_failure = null;
        var report: SwarmReport = .{ .seed = seed };
        var trace = c.hash_init("ZigQuicSwarm0001".*);

        var i: u32 = 0;
        while (i < cases) : (i += 1) {
            const case_seed = seed +% i;
            try self.execute_case(case_seed, i, &report, &trace);
            report.cases += 1;
        }
        const log = digest.finish(&trace);
        report.digest = c.digest("ZigQuicSwarm0002", .{&log});
        assert(report.cases == cases);
        assert(report.peers_synced == @as(u64, cases) * honest_peers);
        return report;
    }

    fn execute_case(
        self: *Swarm,
        case_seed: u64,
        case_index: u32,
        report: *SwarmReport,
        trace: *c.Blake,
    ) Error!void {
        const a = self.arena;
        const src = &a.source;
        try src.init();
        var rng = Random{ .state = case_seed ^ 0x4855_4253_5741_524d };
        const initial_h = 4 + rng.below(max_height - 4);
        try generate_blocks(src, initial_h, &rng);

        var ctx = CaseCtx{
            .case_seed = case_seed,
            .case_index = case_index,
            .profile = swarm_profile(case_seed),
            .initial_height = initial_h,
            .target_height = initial_h + 1,
            .next_port = @intCast(20_000 + (case_seed % 20_000)),
            .rng = rng,
            .prng = std.Random.DefaultPrng.init(case_seed ^ 0x5357_4152_4d30_3031),
        };
        try self.setup_case_peers(&ctx);
        defer self.teardown_case_peers();

        a.archive.reset();
        a.net.reset(ctx.profile);
        self.inject_junk_ingress(&ctx, trace);

        errdefer self.record_failure(&ctx);
        try self.drive_case(&ctx, trace);
        try self.expire_remaining_slots(&ctx, trace);
        try self.verify_and_tally(&ctx, report, trace);
        assert(self.hub.count() == 0);
        assert(src.height() == ctx.target_height);
    }

    fn setup_case_peers(self: *Swarm, ctx: *CaseCtx) Error!void {
        const a = self.arena;
        const src = &a.source;
        const rand = ctx.prng.random();
        var s_seed: [32]u8 = undefined;
        rand.bytes(&s_seed);
        try a.server_id.init_in_place(s_seed);
        std.crypto.secureZero(u8, &s_seed);
        self.hub.init(&src.host, &a.server_id);

        var i: u32 = 0;
        while (i < honest_peers) : (i += 1) {
            const p = &a.peers[i];
            const pm = &p.machine;
            try pm.init();
            var p_seed: [32]u8 = undefined;
            rand.bytes(&p_seed);
            try p.id.init_in_place(p_seed);
            std.crypto.secureZero(u8, &p_seed);
            p.done = false;
            p.did_planned_reconnect = (i == 0);
            p.mid_height = ctx.initial_height / 2;
            p.budget = .{};
            try self.open_honest_connection(i, ctx);
        }
        const d = &a.disruptor;
        var d_seed: [32]u8 = undefined;
        rand.bytes(&d_seed);
        try d.id.init_in_place(d_seed);
        std.crypto.secureZero(u8, &d_seed);
        d.fault_mode = @intCast(ctx.case_seed % 3);
        d.admitted = false;
        d.active = false;
        d.stage = .idle;
        try self.start_faulty_peer(ctx);
        const p0 = &a.peers[0];
        const p1 = &a.peers[1];
        assert(p0.active and p1.active);
        assert(d.active);
    }

    fn teardown_case_peers(self: *Swarm) void {
        const a = self.arena;
        for (&a.peers) |*p| {
            const cli = &p.client;
            if (p.active) cli.clear();
            p.active = false;
            p.reset_link();
            p.id.wipe();
        }
        const d = &a.disruptor;
        const dc = &d.client;
        if (d.active) dc.clear();
        d.active = false;
        d.admitted = false;
        d.stage = .idle;
        d.id.wipe();
        self.hub.clear();
        a.server_id.wipe();
        const p0 = &a.peers[0];
        assert(self.hub.count() == 0);
        assert(!p0.active);
    }

    fn open_honest_connection(self: *Swarm, idx: u32, ctx: *CaseCtx) Error!void {
        assert(idx < honest_peers);
        const a = self.arena;
        const p = &a.peers[idx];
        const cli = &p.client;
        if (p.active) cli.clear();
        p.reset_link();
        var ce: quic.Entropy = undefined;
        ce.fill(ctx.prng.random());
        defer ce.clear();
        try cli.init(self.client_memories[idx], &p.id, a.server_id.node_id, &ce);
        p.port = ctx.alloc_port();
        p.expired_before = null;
        p.active = true;
        p.conn_start_us = ctx.now_us;
        p.last_rx_us = ctx.now_us;
        assert(p.port != 0 and p.active);
    }

    fn start_faulty_peer(self: *Swarm, ctx: *CaseCtx) Error!void {
        const a = self.arena;
        const d = &a.disruptor;
        const dc = &d.client;
        if (d.active) dc.clear();
        var ce: quic.Entropy = undefined;
        ce.fill(ctx.prng.random());
        defer ce.clear();
        try dc.init(self.client_memories[honest_peers], &d.id, a.server_id.node_id, &ce);
        d.port = ctx.alloc_port();
        d.stage = .faulty_handshake;
        d.admitted = false;
        d.started_us = ctx.now_us;
        d.active = true;
        assert(d.port != 0);
        assert(d.stage == .faulty_handshake and !d.admitted);
    }

    fn start_stalled_peer(self: *Swarm, ctx: *CaseCtx, trace: *c.Blake) Error!void {
        const a = self.arena;
        const src = &a.source;
        const d = &a.disruptor;
        const dc = &d.client;
        const dt = &dc.transport;
        assert(!ctx.stalled_admitted);
        if (self.hub.count() >= TrialHub.max_peers) {
            assert(self.hub.count() == TrialHub.max_peers);
            return;
        }
        if (d.active) dc.clear();
        var ce: quic.Entropy = undefined;
        ce.fill(ctx.prng.random());
        defer ce.clear();
        try dc.init(self.client_memories[honest_peers], &d.id, a.server_id.node_id, &ce);
        d.port = ctx.alloc_port();
        d.active = true;
        d.admitted = false;
        d.started_us = ctx.now_us;
        d.expired_before = self.hub.stats().expired;
        // Reliable isolated disruptor control hop: admit stalled peer directly, then go silent.
        const before_acc = self.hub.stats().accepted;
        const init_bytes = (try dt.send(&a.outbox, ctx.now_us)) orelse
            return error.StalledNotExpired;
        try self.hub.receive(&src.host, d.port, init_bytes, ctx.now_us, ctx.prng.random());
        if (self.hub.stats().accepted <= before_acc or !self.hub_has_port(d.port)) {
            return error.StalledNotExpired;
        }
        d.stage = .stalled_waiting;
        d.admitted = true;
        ctx.stalled_admitted = true;
        trace_net(trace, 6, .client_to_server, d.port, ctx.now_us, @intCast(init_bytes.len));
        assert(self.hub.count() <= TrialHub.max_peers);
    }

    fn inject_junk_ingress(self: *Swarm, ctx: *CaseCtx, trace: *c.Blake) void {
        const a = self.arena;
        const sh = &a.source.host;
        const rand = ctx.prng.random();
        const junk_port = ctx.alloc_port();
        const short_junk = [_]u8{ 0x40, 0x11, 0x22, 0x33, 0x44 };
        const bad_init = [_]u8{0xc0} ++ ([_]u8{0xaa} ** 63);
        const before = self.hub.stats().dropped_ingress;
        self.hub.receive(sh, junk_port, &short_junk, ctx.now_us, rand) catch {};
        self.hub.receive(sh, junk_port, &bad_init, ctx.now_us, rand) catch {};
        trace_net(trace, 7, .client_to_server, junk_port, ctx.now_us, short_junk.len);
        assert(self.hub.stats().dropped_ingress >= before + 2);
        assert(junk_port != 0);
    }

    fn drive_case(self: *Swarm, ctx: *CaseCtx, trace: *c.Blake) Error!void {
        const a = self.arena;
        const p0 = &a.peers[0];
        const p1 = &a.peers[1];
        assert(ctx.target_height > ctx.initial_height);
        var step: u32 = 0;
        while (step < max_steps_per_case and ctx.now_us <= max_sim_us) : (step += 1) {
            self.observe_expiry(ctx.now_us);
            try self.step_honest_peers(ctx, trace);
            try self.maybe_mine_live_block(ctx, trace);
            try self.step_disruptor(ctx, trace);
            if (p0.done and p1.done and ctx.faulty_isolated and ctx.stalled_admitted) return;
            const in_hs = self.any_handshaking();
            const sent = try self.drain_outbound(ctx, in_hs, trace);
            if (sent > 0 or (step & 15) == 0) {
                a.net.maybe_inject_old(ctx.now_us, in_hs, &ctx.rng, &a.archive, trace);
            }
            try self.deliver_due(ctx);

            const next_us = self.next_wakeup_us(ctx.now_us);
            assert(next_us > ctx.now_us);
            ctx.now_us = next_us;
            try self.tick_clients(ctx.now_us);
        }
        if (!p0.link_ready or !p1.link_ready) return error.HandshakeTimeout;
        if (!ctx.faulty_isolated) return error.FaultNotIsolated;
        if (!ctx.stalled_admitted) return error.StalledNotExpired;
        return error.SyncTimeout;
    }

    // A final packet can outlive its sender's connection. Before any hub operation
    // this turn, record which specific serving ports have crossed the idle deadline.
    fn observe_expiry(self: *Swarm, now: u64) void {
        const a = self.arena;
        const hub = self.hub;
        assert(hub.count() <= TrialHub.max_peers);
        for (&hub.slots) |*slot| {
            if (slot.stage != .serving) continue;
            const server = &slot.server;
            const t = &server.transport;
            if (now <= t.idle_deadline(slot.last_received_us)) continue;
            for (&a.peers) |*p| {
                if (!p.active or p.port != slot.port) continue;
                assert(p.expired_before == null);
                p.expired_before = hub.stats().expired;
            }
        }
        assert(a.peers.len == honest_peers);
    }

    fn step_honest_peers(self: *Swarm, ctx: *CaseCtx, trace: *c.Blake) Error!void {
        const a = self.arena;
        var i: u32 = 0;
        while (i < honest_peers) : (i += 1) {
            const p = &a.peers[i];
            if (p.done) continue;
            self.pump_one_honest(i, ctx, trace) catch |err| {
                try self.reconnect_honest(i, ctx, err, trace);
            };
        }
        const p0m = &a.peers[0].machine;
        const p1m = &a.peers[1].machine;
        assert(p0m.height() <= ctx.target_height);
        assert(p1m.height() <= ctx.target_height);
    }

    fn pump_one_honest(self: *Swarm, idx: u32, ctx: *CaseCtx, trace: *c.Blake) Error!void {
        const a = self.arena;
        const p = &a.peers[idx];
        const m = &p.machine;
        const cli = &p.client;
        const t = &cli.transport;
        const lnk = &p.link;
        assert(p.active and !p.done);
        if (t.close_code != null) return error.ConnectionClosed;
        const now_ms = ctx.now_us / std.time.us_per_ms;
        const now_sec: u64 = wall_now + ctx.now_us / std.time.us_per_s;
        if (!t.confirmed) {
            if (ctx.now_us -| p.conn_start_us > client_hs_timeout_us) return error.HandshakeTimeout;
            return;
        }
        if (ctx.now_us > t.idle_deadline(p.last_rx_us)) return error.IdleTimeout;
        if (!p.link_ready) {
            try init_honest_link(p, &a.server_id.node_id, ctx.target_height, &ctx.rng, now_ms);
        }
        try lnk.pump(&m.host, &t.mux, now_ms, now_sec);
        if (lnk.is_closed()) return error.PeerClosed;

        if (lnk.complete()) {
            try self.finish_honest_peer(idx, ctx, trace);
            assert(p.done and m.height() == ctx.target_height);
            return;
        }
        // Trigger planned mid-sync ungraceful disconnect + durable restart + fresh-port resume.
        // Only disconnect strictly below target_height so a completed peer never reconnects.
        if (!p.did_planned_reconnect and m.height() >= p.mid_height and
            m.height() < ctx.target_height)
        {
            try self.planned_reconnect(idx, ctx, trace);
            return;
        }
        assert(!p.done);
    }

    fn planned_reconnect(self: *Swarm, idx: u32, ctx: *CaseCtx, trace: *c.Blake) Error!void {
        const a = self.arena;
        const src = &a.source;
        const p = &a.peers[idx];
        const m = &p.machine;
        const cli = &p.client;
        assert(!p.did_planned_reconnect);
        assert(m.height() < ctx.target_height);
        try check_prefix(&src.host, &m.host);
        // Drop connection ungracefully (hub expires old port on idle), restart from durable disk.
        cli.clear();
        p.active = false;
        p.reset_link();
        try m.restart();
        p.did_planned_reconnect = true;
        ctx.reconnects += 1;
        ctx.restarts += 1;
        ctx.resumed_blocks += m.height();
        trace.update("planned_reconnect");
        try self.open_honest_connection(idx, ctx);
        assert(p.active and p.did_planned_reconnect);
    }

    fn reconnect_honest(
        self: *Swarm,
        idx: u32,
        ctx: *CaseCtx,
        err: Error,
        trace: *c.Blake,
    ) Error!void {
        const a = self.arena;
        const src = &a.source;
        const p = &a.peers[idx];
        const m = &p.machine;
        const ph = &m.host;
        const cli = &p.client;
        const retryable = err == error.PeerClosed or err == error.ConnectionClosed;
        const allowed = if (retryable)
            p.budget.reconnect(error.IdleTimeout)
        else
            p.budget.reconnect(err);
        if (!allowed) return err;
        if (ph.stopped) return err;
        try check_prefix(&src.host, ph);
        const t = &cli.transport;
        if (t.confirmed and t.close_code == null) {
            if (t.close(&a.outbox, v2_control.close_neutral) catch null) |pkt| {
                a.net.send(
                    .client_to_server,
                    p.port,
                    pkt,
                    ctx.now_us,
                    false,
                    &ctx.rng,
                    &a.archive,
                    trace,
                );
            }
        }
        cli.clear();
        p.active = false;
        p.reset_link();
        try m.restart();
        ctx.reconnects += 1;
        ctx.restarts += 1;
        ctx.resumed_blocks += m.height();
        trace.update("timeout_reconnect");
        try self.open_honest_connection(idx, ctx);
        assert(p.active);
        assert(p.budget.used >= 1);
    }

    fn finish_honest_peer(self: *Swarm, idx: u32, ctx: *CaseCtx, trace: *c.Blake) Error!void {
        const a = self.arena;
        const src = &a.source;
        const p = &a.peers[idx];
        const cli = &p.client;
        const t = &cli.transport;
        const lnk = &p.link;
        assert(lnk.complete());
        assert(t.confirmed and t.close_code == null);
        const hub = self.hub;
        const before = hub.stats().clean_closes;
        const close_pkt = try t.close(&a.outbox, 0);
        try hub.receive(&src.host, p.port, close_pkt, ctx.now_us, ctx.prng.random());
        if (self.hub_has_port(p.port)) return error.FailedConvergence;
        if (p.expired_before) |expired| {
            if (hub.stats().expired <= expired) return error.FailedConvergence;
            if (hub.stats().clean_closes != before) return error.FailedConvergence;
            ctx.late_closes += 1;
            trace.update("close_after_expiry");
        } else if (hub.stats().clean_closes != before + 1) {
            return error.FailedConvergence;
        }
        cli.clear();
        p.active = false;
        p.reset_link();
        p.done = true;
        trace.update(&p.id.node_id);
        assert(p.done and !p.active);
    }

    fn maybe_mine_live_block(self: *Swarm, ctx: *CaseCtx, trace: *c.Blake) Error!void {
        const a = self.arena;
        const src = &a.source;
        const p0m = &a.peers[0].machine;
        const p1m = &a.peers[1].machine;
        assert(src.height() <= ctx.target_height);
        if (ctx.live_mined) return;
        if (p0m.height() < 2 and p1m.height() < 2) return;
        try generate_blocks(src, 1, &ctx.rng);
        ctx.live_mined = true;
        const sh = &src.host;
        const cat = &sh.catalog;
        trace.update(&cat.tip());
        assert(src.height() == ctx.target_height);
    }

    fn step_disruptor(self: *Swarm, ctx: *CaseCtx, trace: *c.Blake) Error!void {
        const a = self.arena;
        const d = &a.disruptor;
        const dc = &d.client;
        const dt = &dc.transport;
        assert(self.hub.count() <= TrialHub.max_peers);
        if (d.stage == .faulty_handshake) {
            if (!d.active) return error.FaultNotIsolated;
            if (d.admitted) {
                if (!self.hub_has_port(d.port)) return error.FaultNotIsolated;
                if (dt.confirmed and self.hub_port_serving(d.port)) {
                    try self.send_faulty_payload(ctx, trace);
                    return;
                }
                if (ctx.now_us -| d.started_us > client_hs_timeout_us) {
                    return error.FaultNotIsolated;
                }
            }
            return;
        }
        if (d.stage == .faulty_sent) {
            if (!self.hub_has_port(d.port)) return error.FaultNotIsolated;
            if (ctx.now_us -| d.started_us > client_hs_timeout_us) return error.FaultNotIsolated;
            return;
        }
        if (ctx.faulty_isolated and !ctx.stalled_admitted) {
            try self.start_stalled_peer(ctx, trace);
        } else if (d.stage == .stalled_waiting) {
            if (self.hub_has_port(d.port)) {
                d.expired_before = self.hub.stats().expired;
            } else if (self.stalled_slot_expired(
                d.port,
                d.started_us,
                d.expired_before,
                ctx.now_us,
            )) {
                ctx.stalled_expired = true;
                if (d.active) dc.clear();
                d.active = false;
                d.admitted = false;
                d.stage = .finished;
                trace.update("stalled_expired");
            } else {
                return error.StalledNotExpired;
            }
        }
        assert(self.hub.count() <= TrialHub.max_peers);
    }

    fn send_faulty_payload(self: *Swarm, ctx: *CaseCtx, trace: *c.Blake) Error!void {
        const a = self.arena;
        const src = &a.source;
        const d = &a.disruptor;
        const dc = &d.client;
        const t = &dc.transport;
        const mux = &t.mux;
        assert(d.active and t.confirmed and self.hub_port_serving(d.port));
        d.stage = .faulty_sent;
        d.started_us = ctx.now_us;
        switch (d.fault_mode) {
            0 => {
                // Oversize p2p-v2/5 control frame length prefix on stream 0.
                const sid = try mux.open_stream(.bidi);
                const bad = [_]u8{ 0xff, 0xff, 0xff, 0x7f, 0xde, 0xad, 0xbe, 0xef };
                _ = try mux.write_stream(sid, &bad);
                try mux.finish_stream(sid);
            },
            1 => {
                // Valid length prefix with malformed ControlHello body on stream 0.
                const sid = try mux.open_stream(.bidi);
                const bad = [_]u8{ 8, 0, 0, 0, 0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8 };
                _ = try mux.write_stream(sid, &bad);
                try mux.finish_stream(sid);
            },
            else => {
                // Non-zero QUIC application close code (close_bad_prelude = 2) -> peer error.
                // Delivered directly on the isolated disruptor control path for exact attribution.
                const errs_before = self.hub.stats().peer_errors;
                const pkt = try t.close(&a.outbox, v2_control.close_bad_prelude);
                try self.hub.receive(&src.host, d.port, pkt, ctx.now_us, ctx.prng.random());
                trace_net(trace, 8, .client_to_server, d.port, ctx.now_us, @intCast(pkt.len));
                if (self.hub_has_port(d.port) or self.hub.stats().peer_errors <= errs_before) {
                    return error.FaultNotIsolated;
                }
                self.confirm_fault_isolated(ctx, trace);
            },
        }
        assert(d.fault_mode < 3);
    }

    fn confirm_fault_isolated(self: *Swarm, ctx: *CaseCtx, trace: *c.Blake) void {
        const a = self.arena;
        const d = &a.disruptor;
        const dc = &d.client;
        assert(d.active and d.stage == .faulty_sent);
        assert(!self.hub_has_port(d.port));
        ctx.faulty_isolated = true;
        dc.clear();
        d.active = false;
        d.admitted = false;
        d.stage = .idle;
        trace.update("fault_isolated");
    }

    fn deliver_disruptor_response(
        self: *Swarm,
        bytes: []const u8,
        ctx: *CaseCtx,
        trace: *c.Blake,
    ) void {
        const a = self.arena;
        const d = &a.disruptor;
        const dc = &d.client;
        const dt = &dc.transport;
        assert(d.active and bytes.len > 0 and bytes.len <= quic.mtu);
        assert(@intFromPtr(bytes.ptr) == @intFromPtr(&a.outbox));
        if (d.stage == .stalled_waiting) return;
        if (dt.close_code != null) return;
        dc.receive(a.outbox[0..bytes.len], ctx.now_us) catch {
            dc.clear();
            d.active = false;
            d.admitted = false;
            return;
        };
        trace_net(trace, 9, .server_to_client, d.port, ctx.now_us, @intCast(bytes.len));
    }

    fn drain_outbound(self: *Swarm, ctx: *CaseCtx, in_hs: bool, trace: *c.Blake) Error!u32 {
        const a = self.arena;
        const sh = &a.source.host;
        const d = &a.disruptor;
        assert(ctx.now_us > 0);
        var sent: u32 = 0;
        var i: u32 = 0;
        while (i < honest_peers) : (i += 1) {
            const p = &a.peers[i];
            if (!p.active or p.done) continue;
            const t = &p.client.transport;
            if (t.close_code != null) continue;
            var n: u32 = 0;
            while (n < max_burst_send) : (n += 1) {
                const bytes = t.send(&a.outbox, ctx.now_us) catch break orelse break;
                a.net.send(
                    .client_to_server,
                    p.port,
                    bytes,
                    ctx.now_us,
                    in_hs,
                    &ctx.rng,
                    &a.archive,
                    trace,
                );
                sent += 1;
            }
        }
        sent += try self.drain_disruptor_outbound(ctx, trace);
        var h_n: u32 = 0;
        while (h_n < max_burst_send * 2) : (h_n += 1) {
            const d_port = d.port;
            const d_was_active = d.active;
            const had_faulty = d_was_active and d.stage == .faulty_sent and
                self.hub_port_serving(d_port);
            const errs_before = self.hub.stats().peer_errors;
            const maybe_dg = try self.hub.next(sh, &a.outbox, ctx.now_us);
            if (had_faulty and !self.hub_has_port(d_port) and
                self.hub.stats().peer_errors > errs_before)
            {
                self.confirm_fault_isolated(ctx, trace);
            }
            const dg = maybe_dg orelse break;
            if (d_was_active and dg.port == d_port) {
                if (d.active) self.deliver_disruptor_response(dg.bytes, ctx, trace);
                sent += 1;
                continue;
            }
            self.observe_interleaving(ctx, dg.port);
            a.net.send(
                .server_to_client,
                dg.port,
                dg.bytes,
                ctx.now_us,
                in_hs,
                &ctx.rng,
                &a.archive,
                trace,
            );
            sent += 1;
        }
        assert(h_n <= max_burst_send * 2);
        return sent;
    }

    fn drain_disruptor_outbound(self: *Swarm, ctx: *CaseCtx, trace: *c.Blake) Error!u32 {
        const a = self.arena;
        const sh = &a.source.host;
        const d = &a.disruptor;
        assert(ctx.now_us > 0);
        if (!d.active or (d.stage != .faulty_handshake and d.stage != .faulty_sent)) return 0;
        if (!d.admitted and self.hub.count() >= TrialHub.max_peers) {
            d.started_us = ctx.now_us;
            return 0;
        }
        const dt = &d.client.transport;
        var sent: u32 = 0;
        var n: u32 = 0;
        while (n < max_burst_send) : (n += 1) {
            if (d.admitted and !self.hub_has_port(d.port)) break;
            if (dt.close_code != null) break;
            const bytes = dt.send(&a.outbox, ctx.now_us) catch break orelse break;
            const had_faulty = d.stage == .faulty_sent and self.hub_has_port(d.port);
            const errs_before = self.hub.stats().peer_errors;
            const exp_before = self.hub.stats().expired;
            // Reliable isolated disruptor control hop: feed real encrypted QUIC bytes directly.
            try self.hub.receive(sh, d.port, bytes, ctx.now_us, ctx.prng.random());
            trace_net(trace, 8, .client_to_server, d.port, ctx.now_us, @intCast(bytes.len));
            if (!d.admitted and self.hub_has_port(d.port)) {
                d.admitted = true;
                d.started_us = ctx.now_us;
            }
            if (had_faulty and !self.hub_has_port(d.port) and
                self.hub.stats().peer_errors > errs_before and
                self.hub.stats().expired == exp_before)
            {
                self.confirm_fault_isolated(ctx, trace);
                break;
            }
            sent += 1;
        }
        assert(sent <= max_burst_send);
        return sent;
    }

    fn observe_interleaving(self: *Swarm, ctx: *CaseCtx, port: u16) void {
        const a = self.arena;
        const p0 = &a.peers[0];
        const p1 = &a.peers[1];
        assert(port != 0);
        const is_honest = (p0.active and p0.port == port) or (p1.active and p1.port == port);
        if (!is_honest) return;
        if (ctx.last_honest_port != 0 and ctx.last_honest_port != port) {
            ctx.interleaved_turns += 1;
        }
        ctx.last_honest_port = port;
        assert(ctx.last_honest_port == port);
    }

    fn deliver_due(self: *Swarm, ctx: *CaseCtx) Error!void {
        const a = self.arena;
        const sh = &a.source.host;
        assert(ctx.now_us > 0);
        var count: u32 = 0;
        while (a.net.pop_due(ctx.now_us, &a.delivery)) {
            count += 1;
            const buf = a.delivery.slice();
            const port = a.delivery.port;
            if (a.delivery.dir == .client_to_server) {
                if (a.delivery.old_packet and !self.is_known_port(port)) continue;
                try self.hub.receive(sh, port, buf, ctx.now_us, ctx.prng.random());
            } else {
                self.deliver_to_client(port, buf, ctx.now_us);
            }
        }
        assert(count <= queue_cap);
    }

    fn deliver_to_client(self: *Swarm, port: u16, buf: []u8, now_us: u64) void {
        const a = self.arena;
        const d = &a.disruptor;
        assert(port != 0 and buf.len > 0);
        assert(!d.active or port != d.port);
        for (&a.peers) |*p| {
            if (!p.active or p.port != port) continue;
            const cli = &p.client;
            const t = &cli.transport;
            if (t.close_code != null) return;
            const before = t.stats.packets;
            cli.receive(buf, now_us) catch return;
            if (t.stats.packets != before) p.last_rx_us = now_us;
            return;
        }
        assert(self.hub.count() <= TrialHub.max_peers);
    }

    fn hub_has_port(self: *const Swarm, port: u16) bool {
        assert(port != 0);
        assert(self.hub.count() <= TrialHub.max_peers);
        for (&self.hub.slots) |*s| {
            if (s.stage != .empty and s.port == port) return true;
        }
        return false;
    }

    fn hub_port_serving(self: *const Swarm, port: u16) bool {
        assert(port != 0);
        assert(self.hub.count() <= TrialHub.max_peers);
        for (&self.hub.slots) |*s| {
            if (s.stage == .serving and s.port == port) return true;
        }
        return false;
    }

    fn stalled_slot_expired(
        self: *const Swarm,
        port: u16,
        started: u64,
        before: u64,
        now: u64,
    ) bool {
        assert(port != 0);
        assert(started <= now);
        if (now - started <= hub_mod.handshake_timeout_us) return false;
        if (self.hub.stats().expired <= before) return false;
        return !self.hub_has_port(port);
    }

    fn expire_remaining_slots(self: *Swarm, ctx: *CaseCtx, trace: *c.Blake) Error!void {
        const a = self.arena;
        const src = &a.source;
        const p0 = &a.peers[0];
        const p1 = &a.peers[1];
        const d = &a.disruptor;
        assert(p0.done and p1.done);
        if (!ctx.stalled_expired) {
            if (!ctx.stalled_admitted or !self.hub_has_port(d.port)) {
                return error.StalledNotExpired;
            }
            d.expired_before = self.hub.stats().expired;
        }
        // No more ingress. A stream can have many pending probe deadlines.
        // Jump directly beyond the longest idle timeout so the hub expires all slots on this turn.
        if (self.hub.count() > 0) {
            var latest = ctx.now_us + hub_mod.idle_timeout_us;
            for (&self.hub.slots) |*slot| {
                if (slot.stage != .serving) continue;
                const srv = &slot.server;
                const t = &srv.transport;
                latest = @max(latest, t.idle_deadline(slot.last_received_us));
            }
            ctx.now_us = latest +| 2_000;
            _ = try self.hub.next(&src.host, &a.outbox, ctx.now_us);
        }
        if (!ctx.stalled_expired and
            self.stalled_slot_expired(d.port, d.started_us, d.expired_before, ctx.now_us))
        {
            ctx.stalled_expired = true;
            trace.update("hub_drained");
        }
        if (!ctx.faulty_isolated) return error.FaultNotIsolated;
        if (!ctx.stalled_expired or self.hub.count() != 0) return error.StalledNotExpired;
        assert(self.hub.count() == 0);
    }

    fn verify_and_tally(
        self: *Swarm,
        ctx: *CaseCtx,
        report: *SwarmReport,
        trace: *c.Blake,
    ) Error!void {
        const a = self.arena;
        const src = &a.source;
        if (!ctx.live_mined) return error.FailedConvergence;
        for (&a.peers) |*p| {
            const pm = &p.machine;
            const cat = &pm.host.catalog;
            try pm.restart();
            ctx.restarts += 1;
            try compare_machines(src, pm);
            trace.update(&cat.tip());
            report.peers_synced += 1;
            report.blocks += ctx.target_height;
        }
        const hub = self.hub;
        const net = &a.net;
        const hs = hub.stats();
        const ns = net.stats;
        report.live_blocks_mined += 1;
        report.interleaved_turns += ctx.interleaved_turns;
        report.reconnects += ctx.reconnects;
        report.resumed_blocks += ctx.resumed_blocks;
        report.restarts += ctx.restarts;
        report.faulty_isolated += 1;
        report.stalled_expired += 1;
        report.hub_accepted += hs.accepted;
        report.hub_clean_closes += hs.clean_closes;
        report.late_closes += ctx.late_closes;
        report.hub_peer_errors += hs.peer_errors;
        report.hub_expired += hs.expired;
        report.hub_rejected_full += hs.rejected_full;
        report.hub_dropped_ingress += hs.dropped_ingress;
        report.hub_blocks_served += hs.blocks_served;
        report.hub_headers_served += hs.headers_served;
        report.packets += ns.packets;
        report.delivered += ns.delivered;
        report.dropped += ns.dropped;
        report.duplicated += ns.duplicated;
        report.corrupted += ns.corrupted;
        report.reordered += ns.reordered;
        report.old_injected += ns.old_injected;
        assert(hs.peer_errors >= 1 and hs.expired >= 1);
        assert(hs.clean_closes + ctx.late_closes >= honest_peers);
        assert(hs.expired >= 1 + ctx.late_closes);
    }

    fn is_known_port(self: *const Swarm, port: u16) bool {
        const a = self.arena;
        assert(port != 0);
        for (&a.peers) |*p| {
            if (p.active and p.port == port) return true;
        }
        assert(self.hub.count() <= TrialHub.max_peers);
        return false;
    }

    fn any_handshaking(self: *const Swarm) bool {
        const a = self.arena;
        assert(self.hub.count() <= TrialHub.max_peers);
        for (&a.peers) |*p| {
            if (p.active and !p.link_ready) return true;
        }
        assert(a.peers.len == honest_peers);
        return false;
    }

    fn next_wakeup_us(self: *const Swarm, now_us: u64) u64 {
        const a = self.arena;
        assert(now_us > 0);
        var best: u64 = now_us + 20_000;
        if (a.net.earliest_delivery()) |t| best = @min(best, t);
        if (self.hub.next_deadline_us()) |t| best = @min(best, t);
        for (&a.peers) |*p| {
            if (!p.active) continue;
            const tr = &p.client.transport;
            if (tr.recovery.next_timer()) |t| best = @min(best, t.deadline_us);
        }
        const d = &a.disruptor;
        if (d.active and d.stage != .stalled_waiting) {
            const dt = &d.client.transport;
            if (dt.recovery.next_timer()) |t| best = @min(best, t.deadline_us);
        }
        const next = @max(now_us + 1_000, best);
        assert(next > now_us);
        return next;
    }

    fn tick_clients(self: *Swarm, now_us: u64) Error!void {
        const a = self.arena;
        assert(now_us > 0);
        for (&a.peers) |*p| {
            if (!p.active) continue;
            const t = &p.client.transport;
            if (t.close_code != null) continue;
            try t.tick(now_us);
        }
        const d = &a.disruptor;
        if (d.active and (d.stage == .faulty_handshake or d.stage == .faulty_sent)) {
            const dc = &d.client;
            const dt = &dc.transport;
            if (dt.close_code == null) {
                dt.tick(now_us) catch {
                    dc.clear();
                    d.active = false;
                    d.admitted = false;
                };
            }
        }
        assert(self.hub.count() <= TrialHub.max_peers);
    }

    fn record_failure(self: *Swarm, ctx: *const CaseCtx) void {
        const a = self.arena;
        const hub = self.hub;
        const net = &a.net;
        const src = &a.source;
        const p0 = &a.peers[0];
        const p1 = &a.peers[1];
        const p0m = &p0.machine;
        const p1m = &p1.machine;
        const p0l = &p0.link;
        const p1l = &p1.link;
        const p0b = &p0.budget;
        const p1b = &p1.budget;
        const d = &a.disruptor;
        assert(ctx.target_height >= 4);
        self.last_failure = .{
            .case_seed = ctx.case_seed,
            .case_index = ctx.case_index,
            .profile = ctx.profile,
            .now_us = ctx.now_us,
            .target_height = ctx.target_height,
            .source_height = src.height(),
            .peer_heights = .{ p0m.height(), p1m.height() },
            .peer_done = .{ p0.done, p1.done },
            .peer_reconnects = .{ p0b.used, p1b.used },
            .peer_phases = .{ p0l.phase, p1l.phase },
            .disruptor_stage = d.stage,
            .disruptor_fault_mode = d.fault_mode,
            .faulty_isolated = ctx.faulty_isolated,
            .stalled_admitted = ctx.stalled_admitted,
            .stalled_expired = ctx.stalled_expired,
            .live_mined = ctx.live_mined,
            .hub_active = hub.count(),
            .hub_stats = hub.stats(),
            .net_stats = net.stats,
        };
        assert(self.last_failure != null);
    }
};

fn swarm_profile(case_seed: u64) Profile {
    comptime assert(Profile.count == 7);
    const idx: u8 = @intCast(1 + (case_seed % (Profile.count - 1)));
    assert(idx >= 1 and idx < Profile.count);
    return @enumFromInt(idx);
}

fn port_bucket(dir: Dir, port: u16) usize {
    assert(port != 0);
    const idx: usize = ((@as(usize, port) & 3) << 1) | @intFromEnum(dir);
    assert(idx < 8);
    return idx;
}

fn corrupt_bytes(d: *PortDatagram, rng: *Random) void {
    assert(d.active and d.len > 0 and d.len <= max_datagram);
    switch (rng.below(4)) {
        0 => {
            const pos = rng.below(d.len);
            d.bytes[pos] ^= @as(u8, 1) << @intCast(rng.below(8));
        },
        1 => d.bytes[0] ^= @as(u8, 1) << @intCast(rng.below(8)),
        2 => {
            if (d.len > 1) {
                d.len = @intCast(1 + rng.below(d.len - 1));
            } else {
                d.bytes[0] ^= 0x55;
            }
        },
        else => {
            const tail: u32 = @min(@as(u32, d.len), 16);
            const pos = d.len - 1 - rng.below(tail);
            d.bytes[pos] ^= 0xff;
        },
    }
    assert(d.len > 0 and d.len <= max_datagram);
}

fn trace_net(trace: *c.Blake, tag: u8, dir: Dir, port: u16, when_us: u64, len: u16) void {
    assert(len <= max_datagram);
    var buf: [14]u8 = undefined;
    buf[0] = tag;
    buf[1] = @intFromEnum(dir);
    std.mem.writeInt(u16, buf[2..4], port, .little);
    std.mem.writeInt(u64, buf[4..12], when_us, .little);
    std.mem.writeInt(u16, buf[12..14], len, .little);
    trace.update(&buf);
    assert(buf[0] == tag);
}

fn init_honest_link(
    p: *HonestPeer,
    server_node_id: *const [32]u8,
    target_height: u32,
    rng: *Random,
    now_ms: u64,
) Error!void {
    const cli = &p.client;
    const t = &cli.transport;
    const sess = &cli.session;
    const lnk = &p.link;
    const m = &p.machine;
    assert(t.confirmed and !p.link_ready);
    const peer = sess.peer_node_id() orelse return error.IdentityMismatch;
    if (!std.mem.eql(u8, &peer, server_node_id)) return error.IdentityMismatch;
    const alpn = sess.negotiated_alpn() orelse return error.ProtocolMismatch;
    if (!std.mem.eql(u8, alpn, tls.default_alpn)) return error.ProtocolMismatch;
    var nonce: [32]u8 = undefined;
    var i: u32 = 0;
    while (i < 4) : (i += 1) {
        std.mem.writeInt(u64, nonce[i * 8 ..][0..8], rng.next(), .little);
    }
    try lnk.init(&m.host, .{
        .role = .initiator,
        .mode = .{ .follow = target_height },
        .local_node_id = p.id.node_id,
        .remote_node_id = peer,
        .local_nonce = nonce,
        .alpn = alpn,
    }, now_ms);
    p.link_ready = true;
    assert(p.link_ready);
}

fn generate_blocks(source: *Machine, count: u32, rng: *Random) Error!void {
    const h = &source.host;
    const target = source.height() + count;
    assert(count >= 1 and target <= max_height);
    var bytes: [512]u8 = undefined;
    var i: u32 = 0;
    while (i < count) : (i += 1) {
        const params = regtest.Params{ .tag = rng.next(), .nonce = rng.next() };
        const raw = try regtest.candidate(&h.head, params, &bytes);
        _ = try h.accept(raw, wall_now);
    }
    assert(source.height() == target);
}

fn check_prefix(source: *const Host, follower: *const Host) Error!void {
    if (follower.catalog.height > source.catalog.height) return error.ModelMismatch;
    var h: u32 = 0;
    while (h <= follower.catalog.height) : (h += 1) {
        const left = try source.catalog.at(h);
        const right = try follower.catalog.at(h);
        if (!std.mem.eql(u8, left, right)) return error.ModelMismatch;
    }
    assert(follower.catalog.height <= source.catalog.height);
    assert(follower.index.live == follower.catalog.height + 3);
}

fn compare_machines(source: *const Machine, follower: *const Machine) Error!void {
    const a = &source.host;
    const b = &follower.host;
    const ac = &a.catalog;
    const bc = &b.catalog;
    const ah = &a.head;
    const bh = &b.head;
    const an = &ah.notes;
    const bn = &bh.notes;
    const at = &ah.tree;
    const bt = &bh.tree;
    const ai = &a.index;
    const bi = &b.index;
    const al = &a.log;
    const bl = &b.log;
    if (ac.height != bc.height) return error.FailedConvergence;
    if (!std.meta.eql(ah.balances, bh.balances)) return error.ModelMismatch;
    if (!std.meta.eql(an.roots, bn.roots)) return error.ModelMismatch;
    if (!std.meta.eql(at.root(), bt.root())) return error.ModelMismatch;
    if (ai.live != bi.live) return error.ModelMismatch;
    try check_prefix(a, b);
    if (!std.mem.eql(u8, source.disk.durable_bytes(), follower.disk.durable_bytes())) {
        return error.ModelMismatch;
    }
    assert(ai.live == ac.height + 3);
    assert(al.record_count() == bl.record_count());
}

const testing = std.testing;

test "swarm: deterministic replay, distinct seeds, error bounds, and all fault counters" {
    try testing.expectError(error.InvalidCaseCount, swarm(testing.allocator, 0, 0));
    try testing.expectError(error.InvalidCaseCount, swarm(testing.allocator, 0, max_cases + 1));

    var runner = try Swarm.init(testing.allocator);
    defer runner.deinit();

    const r1 = try runner.run(0, 1);
    const r1_replay = try runner.run(0, 1);
    try testing.expectEqualDeep(r1, r1_replay);
    try testing.expectEqual(@as(u64, 0), r1.seed);
    try testing.expectEqual(@as(u32, 1), r1.cases);
    try testing.expectEqual(@as(u64, 2), r1.peers_synced);
    try testing.expectEqual(@as(u64, 1), r1.live_blocks_mined);
    try testing.expect(r1.blocks >= 10);
    try testing.expect(r1.interleaved_turns > 0);
    try testing.expect(r1.reconnects >= 1);
    try testing.expect(r1.resumed_blocks >= 2);
    try testing.expect(r1.restarts >= 3);
    try testing.expectEqual(@as(u64, 1), r1.faulty_isolated);
    try testing.expectEqual(@as(u64, 1), r1.stalled_expired);
    try testing.expect(r1.hub_peer_errors >= 1);
    try testing.expect(r1.hub_expired >= 1);
    try testing.expect(r1.hub_clean_closes >= 2);
    try testing.expect(r1.hub_dropped_ingress >= 2);
    try testing.expect(r1.dropped > 0);
    try testing.expect(r1.packets > 0);

    const late = try runner.run(586, 1);
    try testing.expectEqual(1, late.stalled_expired);
    try testing.expectEqual(2, late.peers_synced);
    const r2 = try runner.run(5, 1);
    try testing.expect(!std.mem.eql(u8, &r1.digest, &r2.digest));
}

test "swarm: multi-case run exercises all faulty peer modes, reconnects, and expiry" {
    const r = try swarm(testing.allocator, 2, 3);
    try testing.expectEqual(@as(u64, 2), r.seed);
    try testing.expectEqual(@as(u32, 3), r.cases);
    try testing.expectEqual(@as(u64, 6), r.peers_synced);
    try testing.expectEqual(@as(u64, 3), r.live_blocks_mined);
    try testing.expectEqual(@as(u64, 3), r.faulty_isolated);
    try testing.expectEqual(@as(u64, 3), r.stalled_expired);
    try testing.expect(r.reconnects >= 3);
    try testing.expect(r.restarts >= 9);
    try testing.expect(r.interleaved_turns > 0);
    try testing.expect(r.hub_peer_errors >= 3);
    try testing.expect(r.hub_expired >= 3);
    try testing.expect(r.hub_clean_closes >= 6);
    try testing.expect(r.hub_dropped_ingress >= 6);
    try testing.expect(r.dropped > 0 and r.corrupted > 0 and r.reordered > 0);
}

test "swarm: fragmented handshake under loss recovers after a planned restart" {
    var runner = try Swarm.init(testing.allocator);
    defer runner.deinit();
    const first = try runner.run(48220, 1);
    try testing.expectEqual(@as(u64, 2), first.peers_synced);
    try testing.expectEqual(@as(u64, 12), first.blocks);
    try testing.expectEqual(@as(u64, 1), first.faulty_isolated);
    try testing.expectEqual(@as(u64, 1), first.stalled_expired);
    try testing.expect(first.dropped > 0 and first.corrupted > 0);
    try testing.expectEqualDeep(first, try runner.run(48220, 1));
}

test "swarm: both honest clients finish after fragmented Initial and delayed ACK loss" {
    var runner = try Swarm.init(testing.allocator);
    defer runner.deinit();
    const seeds = [_]u64{
        6790,  14463, 19672, 22492, 24826, 25648, 26854, 28480,
        35776, 43528, 45082, 58120, 61840, 80698, 87418, 100036,
    };
    for (seeds) |seed| {
        const r = try runner.run(seed, 1);
        try testing.expectEqual(2, r.peers_synced);
        try testing.expectEqual(1, r.faulty_isolated);
        try testing.expectEqual(1, r.stalled_expired);
        try testing.expect(r.dropped > 0);
        try testing.expect(r.hub_clean_closes + r.late_closes >= 2);
        try testing.expect(r.hub_expired >= r.late_closes + 1);
        try testing.expect(runner.last_failure == null);
    }
}

test "swarm: regression seeds 1018 and 586 isolate malformed peer under loss_heavy" {
    var runner = try Swarm.init(testing.allocator);
    defer runner.deinit();

    // Seed 1018 (loss_heavy, fault_mode 1) previously hit FaultNotIsolated at 36 s because the
    // faulty peer's handshake ran through lossy SwarmNet; honest peers remain on full loss_heavy.
    const r1018 = try runner.run(1018, 1);
    const r1018_replay = try runner.run(1018, 1);
    try testing.expectEqualDeep(r1018, r1018_replay);
    try testing.expect(runner.last_failure == null);
    try testing.expectEqual(@as(u64, 2), r1018.peers_synced);
    try testing.expectEqual(@as(u64, 1), r1018.faulty_isolated);
    try testing.expectEqual(@as(u64, 1), r1018.stalled_expired);
    try testing.expect(r1018.hub_peer_errors >= 1);
    try testing.expect(r1018.hub_expired >= 1);
    try testing.expect(r1018.hub_clean_closes >= 2);
    try testing.expect(r1018.dropped > 0 and r1018.corrupted > 0);

    // Seed 586 (loss_heavy) exercises late stalled-slot expiry and exact slot tracking.
    const r586 = try runner.run(586, 1);
    const r586_replay = try runner.run(586, 1);
    try testing.expectEqualDeep(r586, r586_replay);
    try testing.expect(runner.last_failure == null);
    try testing.expectEqual(@as(u64, 2), r586.peers_synced);
    try testing.expectEqual(@as(u64, 1), r586.faulty_isolated);
    try testing.expectEqual(@as(u64, 1), r586.stalled_expired);
    try testing.expect(r586.hub_peer_errors >= 1);
    try testing.expect(r586.hub_expired >= 1);
    try testing.expect(r586.dropped > 0);
    try testing.expect(!std.mem.eql(u8, &r1018.digest, &r586.digest));

    // Seed 35572 (loss_heavy) previously triggered planned_reconnect after Peer 1 already
    // reached target_height 7 (complete == true), forcing a spurious post-completion reconnect.
    const r35572 = try runner.run(35572, 1);
    const r35572_replay = try runner.run(35572, 1);
    try testing.expectEqualDeep(r35572, r35572_replay);
    try testing.expect(runner.last_failure == null);
    try testing.expectEqual(@as(u64, 2), r35572.peers_synced);
    try testing.expectEqual(@as(u64, 14), r35572.blocks);
    try testing.expectEqual(@as(u64, 1), r35572.faulty_isolated);
    try testing.expectEqual(@as(u64, 1), r35572.stalled_expired);
    try testing.expect(r35572.hub_peer_errors >= 1);
    try testing.expect(r35572.hub_expired >= 1);
    try testing.expect(r35572.hub_clean_closes >= 2);
    try testing.expect(r35572.dropped > 0 and r35572.corrupted > 0);
    try testing.expect(!std.mem.eql(u8, &r35572.digest, &r1018.digest));
}

const TxCorpus = struct {
    const max_txs: u32 = 4;
    const max_buf: usize = 24 * 1024;
    framed: [max_buf]u8 = undefined,
    framed_len: usize = 0,
    ids: [max_txs]digest.Ids = undefined,
    count: u32 = 0,
};

fn collect_nu7_txs(zref_bytes: []const u8) !TxCorpus {
    const reference = @import("../../audit/root.zig").reference;
    const transaction = @import("../../chain/root.zig").transaction;

    var reader = try reference.Reader.init(zref_bytes);
    var out: TxCorpus = .{};
    var blk_i: u32 = 0;
    while (blk_i < reference.count and out.count < TxCorpus.max_txs) : (blk_i += 1) {
        const rec = try reader.next();
        if (rec.height <= reference.activation) continue;
        var r = try c.Reader.init(rec.bytes);
        _ = try r.take(140);
        const sol = try r.vector(1);
        if (sol.len != 1344) return error.FailedConvergence;
        const tx_count = try r.count(10);
        if (tx_count < 2) continue;
        var ti: u32 = 0;
        while (ti < tx_count and out.count < TxCorpus.max_txs) : (ti += 1) {
            const tx = try transaction.Tx.read(&r);
            if (tx.raw.len > 4 * 1024) continue;
            if (out.framed_len + 4 + tx.raw.len > TxCorpus.max_buf) break;
            std.mem.writeInt(
                u32,
                out.framed[out.framed_len..][0..4],
                @intCast(tx.raw.len),
                .little,
            );
            @memcpy(out.framed[out.framed_len + 4 ..][0..tx.raw.len], tx.raw);
            out.framed_len += 4 + tx.raw.len;
            out.ids[out.count] = digest.ids(&tx);
            out.count += 1;
        }
    }
    assert(out.count == TxCorpus.max_txs);
    assert(out.framed_len > 0 and out.framed_len <= TxCorpus.max_buf);
    return out;
}

const TxEndpoint = struct {
    client: quic.Client,
    server: listener.Server,
    c_id: tls.ZakuraIdentity,
    s_id: tls.ZakuraIdentity,
    s_ent: listener.Entropy,
    port: u16,
    srv_started: bool = false,
    sid: ?u64 = null,
    tx_pos: usize = 0,
    fin_sent: bool = false,
    rx_pos: usize = 0,
    rx_done: bool = false,
};

fn pump_tx_endpoint(
    e: *TxEndpoint,
    payload: []const u8,
    rx_dst: []u8,
    now_us: u64,
    outbox: *[quic.mtu]u8,
    net: *SwarmNet,
    archive: *PortArchive,
    rng: *Random,
    trace: *c.Blake,
) !void {
    const ct = &e.client.transport;
    const st = &e.server.transport;
    assert(payload.len > 0 and rx_dst.len >= payload.len);
    const ready = ct.confirmed and e.srv_started and st.confirmed;
    if (ready) {
        if (e.sid == null) e.sid = try ct.mux.open_stream(.bidi);
        const sid = e.sid.?;
        if (e.tx_pos < payload.len) {
            e.tx_pos += try ct.mux.write_stream(sid, payload[e.tx_pos..]);
        } else if (!e.fin_sent) {
            try ct.mux.finish_stream(sid);
            e.fin_sent = true;
        }
        if (st.mux.read_stream(sid, rx_dst[e.rx_pos..])) |res| {
            e.rx_pos += res.bytes;
            if (res.fin) e.rx_done = true;
        } else |err| if (err != error.StreamNotFound) return err;
    }
    for (0..8) |_| {
        const dg = try ct.send(outbox, now_us) orelse break;
        net.send(.client_to_server, e.port, dg, now_us, !ready, rng, archive, trace);
    }
    if (e.srv_started) {
        for (0..8) |_| {
            const dg = try e.server.send(outbox, now_us) orelse break;
            net.send(.server_to_client, e.port, dg, now_us, !ready, rng, archive, trace);
        }
    }
    assert(e.rx_pos <= payload.len);
}

fn deliver_tx_pairs(
    eps: *[2]TxEndpoint,
    s_mems: [2]*quic.Memory,
    now_us: u64,
    net: *SwarmNet,
    delivery: *PortDatagram,
) !void {
    assert(now_us > 0);
    var popped: u32 = 0;
    while (net.pop_due(now_us, delivery)) {
        popped += 1;
        const buf = delivery.slice();
        for (eps, 0..) |*e, k| {
            if (e.port != delivery.port) continue;
            if (delivery.dir == .client_to_server) {
                if (!e.srv_started) {
                    const is_init = buf.len >= quic.mtu and (buf[0] & 0xf0) == 0xc0;
                    if (!delivery.old_packet and is_init) {
                        e.server.init(s_mems[k], &e.s_id, &e.s_ent, buf, now_us) catch continue;
                        e.srv_started = true;
                    }
                } else {
                    try e.server.receive(buf, now_us);
                }
            } else {
                try e.client.receive(buf, now_us);
            }
        }
    }
    assert(popped <= queue_cap);
}

fn pump_concurrent_tx_pairs(
    eps: *[2]TxEndpoint,
    s_mems: [2]*quic.Memory,
    payload: []const u8,
    rx_out: *[2][TxCorpus.max_buf]u8,
    net: *SwarmNet,
    archive: *PortArchive,
) !void {
    assert(payload.len > 0 and payload.len <= TxCorpus.max_buf);
    var rng = Random{ .state = 0x4e55_3753_5741_524d };
    var trace = c.hash_init("ZigSwarmTx000001".*);
    var outbox: [quic.mtu]u8 = undefined;
    var delivery: PortDatagram = undefined;
    var now_us: u64 = 1_000;
    var step: u32 = 0;
    while (step < 20_000 and now_us <= max_sim_us) : (step += 1) {
        const e0 = &eps[0];
        const e1 = &eps[1];
        if (e0.rx_done and e1.rx_done) return;
        for (eps, 0..) |*e, k| {
            try pump_tx_endpoint(
                e,
                payload,
                &rx_out[k],
                now_us,
                &outbox,
                net,
                archive,
                &rng,
                &trace,
            );
        }
        if ((step & 15) == 0) net.maybe_inject_old(now_us, false, &rng, archive, &trace);
        try deliver_tx_pairs(eps, s_mems, now_us, net, &delivery);
        now_us += 5_000;
        for (eps) |*e| {
            const ct = &e.client.transport;
            const st = &e.server.transport;
            try ct.tick(now_us);
            if (e.srv_started) try st.tick(now_us);
        }
    }
    const e0 = &eps[0];
    const e1 = &eps[1];
    assert(e0.rx_done and e1.rx_done);
    return error.SyncTimeout;
}

test "swarm: runtime fixtures/nu7.zref real Mainnet txs cross concurrent lossy SwarmNet" {
    const reference = @import("../../audit/root.zig").reference;
    const transaction = @import("../../chain/root.zig").transaction;

    const zref = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(zref);
    const corpus = try collect_nu7_txs(zref);

    var mems: [4]*quic.Memory = undefined;
    for (&mems) |*m| m.* = try testing.allocator.create(quic.Memory);
    defer for (mems) |m| testing.allocator.destroy(m);
    const eps = try testing.allocator.create([2]TxEndpoint);
    defer testing.allocator.destroy(eps);
    const rx_out = try testing.allocator.create([2][TxCorpus.max_buf]u8);
    defer testing.allocator.destroy(rx_out);
    const net = try testing.allocator.create(SwarmNet);
    defer testing.allocator.destroy(net);
    const archive = try testing.allocator.create(PortArchive);
    defer testing.allocator.destroy(archive);
    net.reset(.corrupt_and_old);
    archive.reset();

    var prng = std.Random.DefaultPrng.init(0x5357_5458_0001);
    for (eps, 0..) |*e, k| {
        var cs: [32]u8 = undefined;
        var ss: [32]u8 = undefined;
        prng.random().bytes(&cs);
        prng.random().bytes(&ss);
        try e.c_id.init_in_place(cs);
        try e.s_id.init_in_place(ss);
        var ce: quic.Entropy = undefined;
        ce.fill(prng.random());
        defer ce.clear();
        e.s_ent.fill(prng.random());
        e.port = @intCast(31_000 + k);
        e.srv_started = false;
        e.sid = null;
        e.tx_pos = 0;
        e.fin_sent = false;
        e.rx_pos = 0;
        e.rx_done = false;
        try e.client.init(mems[k], &e.c_id, e.s_id.node_id, &ce);
    }
    defer for (eps) |*e| {
        e.client.clear();
        if (e.srv_started) e.server.clear();
        e.c_id.wipe();
        e.s_id.wipe();
        e.s_ent.clear();
    };

    try pump_concurrent_tx_pairs(
        eps,
        .{ mems[2], mems[3] },
        corpus.framed[0..corpus.framed_len],
        rx_out,
        net,
        archive,
    );
    try testing.expect(net.stats.dropped > 0 or net.stats.corrupted > 0);
    for (eps, 0..) |*e, k| {
        try testing.expectEqual(corpus.framed_len, e.rx_pos);
        var pos: usize = 0;
        var i: u32 = 0;
        while (i < corpus.count) : (i += 1) {
            const len = std.mem.readInt(u32, rx_out[k][pos..][0..4], .little);
            const raw = rx_out[k][pos + 4 ..][0..len];
            const decoded = try transaction.Tx.decode(raw);
            const got = digest.ids(&decoded);
            try testing.expectEqualSlices(u8, &corpus.ids[i].txid, &got.txid);
            try testing.expectEqualSlices(u8, &corpus.ids[i].auth, &got.auth);
            try testing.expectError(error.Truncated, transaction.Tx.decode(raw[0 .. raw.len - 1]));
            pos += 4 + len;
        }
        try testing.expectEqual(corpus.framed_len, pos);
    }
}
