//! End-to-end deterministic QUIC fault simulator driving real mutual-authenticated
//! hybrid QUIC (`src/quic/connection.zig` Client + `src/quic/listener.zig` Server) and real
//! `v2_link.Link(node.Trial)` block sync over a seeded bounded datagram fault network.
//!
//! Zero OS sockets, zero wall-clock reads, zero runtime heap allocation during trials:
//! both 48 MiB `quic.Memory` pools and the stable simulation arena (`Host.Memory`,
//! `FaultStore`, `quic.Client`, `quic_listener.Server`, both `v2_link.Link` instances,
//! and the bounded `quic_lab_net.Net` scheduler) are allocated once at startup via an
//! explicit allocator in `Lab.init` and reused deterministically across all cases.
//!
//! Provenance & licenses:
//! - Host initialization, regtest block generation, journal restart, and full ledger/
//!   journal convergence comparison follow `src/sim/network.zig` (ziggura).
//! - Live QUIC handshake, anti-amplification allowance, and `p2p-v2/5` link pumping
//!   mirror `src/daemon/udp/client.zig` and `src/daemon/udp/serve.zig` without OS sockets.
//! - QUIC v1 packet drop, retransmission, PTO, and handshake confirmation semantics
//!   follow IETF RFC 9000 / RFC 9002 (IETF Trust Legal Provisions / Simplified BSD).

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const digest = @import("../../chain/root.zig").digest;
const node = @import("../../node/root.zig").host;
const journal = @import("../../storage/root.zig").journal;
const regtest = @import("../../node/root.zig").regtest;
const quic = @import("../../quic/root.zig").connection;
const listener = @import("../../quic/root.zig").listener;
const quic_transport = @import("../../quic/root.zig").transport;
const tls = @import("../../quic/root.zig").tls;
const v2 = @import("../../p2p/root.zig").v2_link;
const Random = @import("../../common/root.zig").seed.Random;
const Budget = @import("../../quic/root.zig").reconnect.Budget;
const net_mod = @import("net.zig");
const swarm_mod = @import("swarm.zig");

pub const Profile = net_mod.Profile;
pub const Host = node.Trial;
pub const Link = v2.Link(Host);
pub const Swarm = swarm_mod.Swarm;
pub const SwarmReport = swarm_mod.SwarmReport;
pub const SwarmFailure = swarm_mod.SwarmFailure;
pub const swarm = swarm_mod.swarm;

pub const max_cases: u32 = 65_536;
const max_height: u32 = 12;
const disk_size: u32 = 64 * 1024;
const wall_now: u32 = 1_800_000_000;
const max_steps_per_case: u32 = 40_000;
const max_sim_us: u64 = 120 * std.time.us_per_s;
const max_burst_send: u32 = 32;

comptime {
    assert(max_cases == 65_536);
    assert(max_height >= 4 and max_height <= 32);
    assert(disk_size == 64 * 1024);
}

/// Explicit fail-closed error set for end-to-end QUIC simulation and verification.
pub const Error = quic.Error || listener.Error || Link.Error || node.Error || regtest.Error ||
    error{
        InvalidCaseCount,
        HandshakeTimeout,
        SyncTimeout,
        FailedConvergence,
        IdentityMismatch,
        ProtocolMismatch,
        LostPrefix,
        ModelMismatch,
        PeerClosed,
    };

/// Deterministic aggregate report returned by `Lab.run` / `Lab.run_case`.
pub const Report = struct {
    seed: u64 = 0,
    cases: u32 = 0,
    blocks: u64 = 0,
    dropped: u64 = 0,
    duplicated: u64 = 0,
    corrupted: u64 = 0,
    packets: u64 = 0,
    digest: [32]u8 = c.zero,
    delivered: u64 = 0,
    reordered: u64 = 0,
    old_injected: u64 = 0,
    handshakes: u64 = 0,
    restarts: u64 = 0,
    reconnects: u64 = 0,
    resumed_blocks: u64 = 0,
    retried_cases: u64 = 0,
    client_bytes_out: u64 = 0,
    server_bytes_out: u64 = 0,
    client_drops: u64 = 0,
    server_drops: u64 = 0,
    client_probes: u64 = 0,
    server_probes: u64 = 0,
};

/// Diagnostic snapshot recorded when a case fails so callers can reproduce exact defects.
pub const FailureInfo = struct {
    case_seed: u64 = 0,
    case_index: u32 = 0,
    profile: Profile = .clean,
    now_us: u64 = 0,
    target_height: u32 = 0,
    follower_height: u32 = 0,
    client_pto: u64 = 0,
    server_pto: u64 = 0,
    client_online: bool = false,
    client_confirmed: bool = false,
    server_started: bool = false,
    server_online: bool = false,
    server_confirmed: bool = false,
    client_link_phase: v2.Phase = .uninitialized,
    server_link_phase: v2.Phase = .uninitialized,
    client_stats: quic_transport.Stats = .{},
    server_stats: quic_transport.Stats = .{},
    net_stats: net_mod.Counters = .{},
};

const Machine = struct {
    host: Host,
    memory: Host.Memory,
    staged: [disk_size]u8,
    durable: [disk_size]u8,
    disk: journal.FaultStore,

    fn init(self: *Machine) Error!void {
        self.disk = journal.FaultStore.init(&self.staged, &self.durable);
        try self.host.open(&self.memory, &self.disk, .regtest, @splat(1), wall_now);
        assert(self.host.catalog.height == 0);
        assert(self.host.log.record_count() == 1);
    }

    fn restart(self: *Machine) Error!void {
        const old = self.host.catalog.tip();
        const count = self.host.log.record_count();
        self.disk.crash_drop_unflushed();
        self.disk.clear_faults();
        try self.host.open(&self.memory, &self.disk, .regtest, @splat(1), wall_now);
        if (!std.mem.eql(u8, &old, &self.host.catalog.tip())) return error.LostPrefix;
        assert(!self.host.stopped);
        assert(self.host.log.record_count() == count);
    }
};

/// Stable heap-allocated workspace holding all non-movable trial and transport objects.
const Arena = struct {
    source: Machine,
    follower: Machine,
    client: quic.Client,
    server: listener.Server,
    client_link: Link,
    server_link: Link,
    client_id: tls.ZakuraIdentity,
    server_id: tls.ZakuraIdentity,
    net: net_mod.Net,
    archive: net_mod.OldArchive,
    outbox: [quic.mtu]u8,
    delivery: net_mod.Datagram,
};

const CaseState = struct {
    case_seed: u64,
    case_index: u32,
    profile: Profile,
    target_height: u32,
    now_us: u64 = 1_000,
    server_started: bool = false,
    client_link_ready: bool = false,
    server_link_ready: bool = false,
    rng: Random,
    server_entropy: listener.Entropy,
};

/// End-to-end deterministic QUIC fault simulator with startup-only memory allocation.
pub const Lab = struct {
    allocator: std.mem.Allocator,
    client_memory: *quic.Memory,
    server_memory: *quic.Memory,
    arena: *Arena,
    last_failure: ?FailureInfo = null,
    strict: bool = false,

    /// Allocates both `quic.Memory` pools and the stable `Arena` once at startup.
    pub fn init(allocator: std.mem.Allocator) std.mem.Allocator.Error!Lab {
        const client_memory = try allocator.create(quic.Memory);
        errdefer allocator.destroy(client_memory);
        const server_memory = try allocator.create(quic.Memory);
        errdefer allocator.destroy(server_memory);
        const arena = try allocator.create(Arena);
        errdefer allocator.destroy(arena);
        arena.archive.reset();
        arena.net.reset(.clean);
        reset_links(arena);
        assert(@intFromPtr(client_memory) != @intFromPtr(server_memory));
        assert(@intFromPtr(arena) != @intFromPtr(client_memory));
        return .{
            .allocator = allocator,
            .client_memory = client_memory,
            .server_memory = server_memory,
            .arena = arena,
        };
    }

    /// Releases all startup-allocated memory.
    pub fn deinit(self: *Lab) void {
        assert(@intFromPtr(self.client_memory) != @intFromPtr(self.server_memory));
        assert(@intFromPtr(self.arena) != 0);
        self.allocator.destroy(self.arena);
        self.allocator.destroy(self.server_memory);
        self.allocator.destroy(self.client_memory);
    }

    /// Runs `cases` sequential deterministic QUIC block-sync fault trials starting at `seed`.
    pub fn run(self: *Lab, seed: u64, cases: u32) Error!Report {
        if (cases == 0 or cases > max_cases) return error.InvalidCaseCount;
        self.last_failure = null;
        self.arena.archive.reset();
        var report: Report = .{ .seed = seed };
        var trace = c.hash_init("ZigQuicLabSim001".*);

        var i: u32 = 0;
        while (i < cases) : (i += 1) {
            const case_seed = seed +% i;
            const profile = Profile.from_seed(case_seed);
            try self.execute_case(case_seed, i, profile, &report, &trace);
            report.cases += 1;
        }
        const log = digest.finish(&trace);
        report.digest = c.digest("ZigQuicLabSim002", .{&log});
        assert(report.cases == cases);
        assert(report.handshakes == cases);
        return report;
    }

    /// Runs a single deterministic trial for an explicit `(case_seed, profile)` pair.
    pub fn run_case(self: *Lab, case_seed: u64, profile: Profile) Error!Report {
        self.last_failure = null;
        self.arena.archive.reset();
        var report: Report = .{ .seed = case_seed };
        var trace = c.hash_init("ZigQuicLabSim001".*);
        try self.execute_case(case_seed, 0, profile, &report, &trace);
        report.cases = 1;
        const log = digest.finish(&trace);
        report.digest = c.digest("ZigQuicLabSim002", .{&log});
        assert(report.cases == 1);
        assert(report.handshakes == 1);
        return report;
    }

    fn execute_case(
        self: *Lab,
        case_seed: u64,
        case_index: u32,
        profile: Profile,
        report: *Report,
        trace: *c.Blake,
    ) Error!void {
        const a = self.arena;
        const follower = &a.follower.host;
        try a.source.init();
        try a.follower.init();

        var rng = Random{ .state = case_seed };
        const height = 3 + rng.below(max_height - 2);
        try generate_blocks(&a.source, height, &rng);

        var prng = std.Random.DefaultPrng.init(case_seed ^ 0x5155_4943_4c41_4231);
        var c_seed: [32]u8 = undefined;
        var s_seed: [32]u8 = undefined;
        prng.random().bytes(&c_seed);
        prng.random().bytes(&s_seed);
        try a.client_id.init_in_place(c_seed);
        defer a.client_id.wipe();
        try a.server_id.init_in_place(s_seed);
        defer a.server_id.wipe();
        std.crypto.secureZero(u8, &c_seed);
        std.crypto.secureZero(u8, &s_seed);

        // A seed always denotes the same schedule, even in a longer run.
        // Retain original packets across reconnects to test old-key rejection.
        a.archive.reset();
        var budget = Budget{};
        for (0..@import("../../quic/root.zig").reconnect.max_reconnects + 1) |_| {
            var st = CaseState{
                .case_seed = case_seed,
                .case_index = case_index,
                .profile = profile,
                .target_height = height,
                .rng = rng,
                .server_entropy = undefined,
            };
            self.attempt(&st, prng.random(), report, trace) catch |err| {
                if (self.strict or !budget.reconnect(err)) return err;
                if (follower.stopped or follower.catalog.height >= height) return err;
                try check_prefix(&a.source.host, follower);
                try a.follower.restart();
                if (budget.used == 1) report.retried_cases += 1;
                report.reconnects += 1;
                report.resumed_blocks += follower.catalog.height;
                report.restarts += 1;
                trace.update("reconnect");
                rng = st.rng;
                self.last_failure = null;
                continue;
            };
            assert(follower.catalog.height == height);
            assert(st.client_link_ready and st.server_link_ready);
            return;
        }
        unreachable;
    }

    fn attempt(
        self: *Lab,
        st: *CaseState,
        random: std.Random,
        report: *Report,
        trace: *c.Blake,
    ) Error!void {
        const a = self.arena;
        var client_entropy: quic.Entropy = undefined;
        client_entropy.fill(random);
        defer client_entropy.clear();
        st.server_entropy.fill(random);
        defer st.server_entropy.clear();
        try a.client.init(self.client_memory, &a.client_id, a.server_id.node_id, &client_entropy);
        defer a.client.clear();
        defer if (st.server_started) a.server.clear();
        reset_links(a);
        a.net.reset(st.profile);
        defer self.count_packets(report, st.server_started);
        self.drive_case(st, trace) catch |err| {
            self.record_failure(st);
            return err;
        };
        try self.finish_and_verify(st, report, trace);
        assert(st.server_started);
        assert(self.last_failure == null);
    }

    fn drive_case(self: *Lab, st: *CaseState, trace: *c.Blake) Error!void {
        const a = self.arena;
        assert(st.target_height >= 3);
        var step: u32 = 0;
        while (step < max_steps_per_case and st.now_us <= max_sim_us) : (step += 1) {
            try self.maybe_start_links(st);
            try self.pump_links(st);
            if (st.client_link_ready and a.client_link.complete()) return;

            const in_hs = !(st.client_link_ready and st.server_link_ready);
            const sent = try self.drain_outbound(st, in_hs, trace);
            if (sent > 0 or (step & 15) == 0) {
                a.net.maybe_inject_old(st.now_us, in_hs, &st.rng, &a.archive, trace);
            }
            try self.deliver_due(st);

            const next_us = next_wakeup_us(
                st.now_us,
                &a.net,
                &a.client.transport,
                if (st.server_started) &a.server.transport else null,
            );
            assert(next_us > st.now_us);
            st.now_us = next_us;
            try a.client.transport.tick(st.now_us);
            if (st.server_started) try a.server.transport.tick(st.now_us);
        }
        if (!(st.client_link_ready and st.server_link_ready)) return error.HandshakeTimeout;
        return error.SyncTimeout;
    }

    fn maybe_start_links(self: *Lab, st: *CaseState) Error!void {
        const a = self.arena;
        const client = &a.client.transport;
        const server = &a.server.transport;
        const now_ms = st.now_us / 1_000;
        if (st.server_started and server.confirmed and !st.server_link_ready) {
            const peer = a.server.session.peer_node_id() orelse return error.IdentityMismatch;
            if (!std.mem.eql(u8, &peer, &a.client_id.node_id)) return error.IdentityMismatch;
            const alpn = a.server.session.negotiated_alpn() orelse return error.ProtocolMismatch;
            if (!std.mem.eql(u8, alpn, tls.default_alpn)) return error.ProtocolMismatch;
            var nonce: [32]u8 = undefined;
            fill_nonce(&st.rng, &nonce);
            try a.server_link.init(&a.source.host, .{
                .role = .responder,
                .mode = .serve,
                .local_node_id = a.server_id.node_id,
                .remote_node_id = peer,
                .local_nonce = nonce,
                .alpn = alpn,
            }, now_ms);
            st.server_link_ready = true;
        }
        if (client.confirmed and !st.client_link_ready) {
            const peer = a.client.session.peer_node_id() orelse return error.IdentityMismatch;
            if (!std.mem.eql(u8, &peer, &a.server_id.node_id)) return error.IdentityMismatch;
            const alpn = a.client.session.negotiated_alpn() orelse return error.ProtocolMismatch;
            if (!std.mem.eql(u8, alpn, tls.default_alpn)) return error.ProtocolMismatch;
            var nonce: [32]u8 = undefined;
            fill_nonce(&st.rng, &nonce);
            try a.client_link.init(&a.follower.host, .{
                .role = .initiator,
                .mode = .{ .follow = st.target_height },
                .local_node_id = a.client_id.node_id,
                .remote_node_id = peer,
                .local_nonce = nonce,
                .alpn = alpn,
            }, now_ms);
            st.client_link_ready = true;
        }
        assert(!st.client_link_ready or client.online);
        assert(!st.server_link_ready or server.online);
    }

    fn pump_links(self: *Lab, st: *CaseState) Error!void {
        const a = self.arena;
        const now_ms = st.now_us / 1_000;
        const now_sec: u64 = wall_now + st.now_us / 1_000_000;
        if (st.client_link_ready) {
            try a.client_link.pump(&a.follower.host, &a.client.transport.mux, now_ms, now_sec);
            if (a.client_link.is_closed()) return error.PeerClosed;
        }
        if (st.server_link_ready) {
            try a.server_link.pump(&a.source.host, &a.server.transport.mux, now_ms, now_sec);
            if (a.server_link.is_closed()) return error.PeerClosed;
        }
        assert(!st.client_link_ready or !a.client_link.is_closed());
        assert(!st.server_link_ready or !a.server_link.is_closed());
    }

    fn drain_outbound(self: *Lab, st: *CaseState, in_hs: bool, trace: *c.Blake) Error!u32 {
        const a = self.arena;
        assert(st.now_us > 0);
        var sent: u32 = 0;
        var c_n: u32 = 0;
        while (c_n < max_burst_send) : (c_n += 1) {
            const bytes = try a.client.transport.send(&a.outbox, st.now_us) orelse break;
            assert(bytes.len > 0 and bytes.len <= quic.mtu);
            a.net.send(.client_to_server, bytes, st.now_us, in_hs, &st.rng, &a.archive, trace);
            sent += 1;
        }
        if (!st.server_started) return sent;
        var s_n: u32 = 0;
        while (s_n < max_burst_send) : (s_n += 1) {
            const bytes = try a.server.send(&a.outbox, st.now_us) orelse break;
            assert(bytes.len > 0 and bytes.len <= quic.mtu);
            a.net.send(.server_to_client, bytes, st.now_us, in_hs, &st.rng, &a.archive, trace);
            sent += 1;
        }
        return sent;
    }

    fn deliver_due(self: *Lab, st: *CaseState) Error!void {
        const a = self.arena;
        assert(st.now_us > 0);
        var count: u32 = 0;
        while (a.net.pop_due(st.now_us, &a.delivery)) {
            count += 1;
            const buf = a.delivery.slice();
            if (a.delivery.dir == .client_to_server) {
                if (!st.server_started) {
                    try self.try_accept_server(st, buf);
                } else {
                    try a.server.receive(buf, st.now_us);
                }
            } else {
                try a.client.receive(buf, st.now_us);
            }
        }
        assert(count <= net_mod.queue_cap);
    }

    fn try_accept_server(self: *Lab, st: *CaseState, buf: []u8) Error!void {
        const a = self.arena;
        const server = &a.server.transport;
        assert(!st.server_started);
        // Never let a stale prior-case Initial hijack accept before this case's client starts.
        if (a.delivery.old_packet) return;
        if (buf.len < quic.mtu or (buf[0] & 0xf0) != 0xc0) return;
        a.server.init(
            self.server_memory,
            &a.server_id,
            &st.server_entropy,
            buf,
            st.now_us,
        ) catch |err| {
            // Corrupted pre-accept datagrams are ignored just like `daemon/udp/serve.zig`.
            if (a.delivery.corrupted) return;
            return err;
        };
        st.server_started = true;
        assert(server.stats.packets > 0);
    }

    fn finish_and_verify(
        self: *Lab,
        st: *CaseState,
        report: *Report,
        trace: *c.Blake,
    ) Error!void {
        const a = self.arena;
        const client = &a.client.transport;
        const server = &a.server.transport;
        const follower = &a.follower.host;
        // Exercise authenticated QUIC application close cleanly on completion.
        const close_pkt = try client.close(&a.outbox, 0);
        if (a.server.receive(a.outbox[0..close_pkt.len], st.now_us + 1_000)) {
            return error.FailedConvergence;
        } else |err| {
            if (err != error.ConnectionClosed or server.close_code != 0) return err;
        }

        try a.follower.restart();
        try compare_machines(&a.source, &a.follower);

        report.blocks += st.target_height;
        report.handshakes += 1;
        report.restarts += 1;
        trace.update(&a.client_id.node_id);
        trace.update(&a.server_id.node_id);
        trace.update(&follower.catalog.tip());
        assert(follower.catalog.height == st.target_height);
        assert(server.close_code == 0);
    }

    fn count_packets(self: *Lab, report: *Report, started: bool) void {
        const a = self.arena;
        const client = &a.client.transport;
        const server = &a.server.transport;
        const network = &a.net;
        const ns = &network.stats;
        const cs = &client.stats;
        const empty = quic_transport.Stats{};
        const ss = if (started) &server.stats else &empty;
        report.packets += ns.packets;
        report.delivered += ns.delivered;
        report.dropped += ns.dropped;
        report.duplicated += ns.duplicated;
        report.corrupted += ns.corrupted;
        report.reordered += ns.reordered;
        report.old_injected += ns.old_injected;
        report.client_bytes_out += cs.stream_bytes_out;
        report.server_bytes_out += ss.stream_bytes_out;
        report.client_drops += cs.dropped;
        report.server_drops += ss.dropped;
        report.client_probes += cs.probes;
        report.server_probes += ss.probes;

        assert(report.dropped <= report.packets);
        assert(report.handshakes <= report.restarts);
    }

    fn record_failure(self: *Lab, st: *const CaseState) void {
        const a = self.arena;
        const client = &a.client.transport;
        const server = &a.server.transport;
        const outgoing = &a.client_link;
        const incoming = &a.server_link;
        const follower = &a.follower.host;
        const network = &a.net;
        assert(st.target_height >= 3);
        self.last_failure = .{
            .case_seed = st.case_seed,
            .case_index = st.case_index,
            .profile = st.profile,
            .now_us = st.now_us,
            .target_height = st.target_height,
            .follower_height = follower.catalog.height,
            .client_pto = client.recovery.pto_duration_us(.application),
            .server_pto = if (st.server_started)
                server.recovery.pto_duration_us(.application)
            else
                0,
            .client_online = client.online,
            .client_confirmed = client.confirmed,
            .server_started = st.server_started,
            .server_online = if (st.server_started) server.online else false,
            .server_confirmed = if (st.server_started) server.confirmed else false,
            .client_link_phase = outgoing.phase,
            .server_link_phase = incoming.phase,
            .client_stats = client.stats,
            .server_stats = if (st.server_started) server.stats else .{},
            .net_stats = network.stats,
        };
        assert(self.last_failure != null);
    }
};

fn reset_links(a: *Arena) void {
    const client = &a.client_link;
    const server = &a.server_link;
    client.phase = .uninitialized;
    client.discards = .{};
    client.progress = .{};
    client.close_info = null;
    server.phase = .uninitialized;
    server.discards = .{};
    server.progress = .{};
    server.close_info = null;
    assert(client.phase == .uninitialized);
    assert(server.phase == .uninitialized);
}

fn generate_blocks(source: *Machine, count: u32, rng: *Random) Error!void {
    const target = source.host.catalog.height + count;
    assert(count >= 3 and target <= max_height);
    var bytes: [512]u8 = undefined;
    var i: u32 = 0;
    while (i < count) : (i += 1) {
        const params = regtest.Params{ .tag = rng.next(), .nonce = rng.next() };
        const raw = try regtest.candidate(&source.host.head, params, &bytes);
        _ = try source.host.accept(raw, wall_now);
    }
    assert(source.host.catalog.height == target);
}

fn check_prefix(source: *const Host, follower: *const Host) Error!void {
    assert(!source.stopped);
    assert(!follower.stopped);
    if (follower.catalog.height > source.catalog.height) return error.LostPrefix;
    const hash = source.catalog.entries[follower.catalog.height].hash;
    if (!std.mem.eql(u8, &hash, &follower.catalog.tip())) return error.LostPrefix;
}

fn compare_machines(source: *const Machine, follower: *const Machine) Error!void {
    const a = &source.host;
    const b = &follower.host;
    if (a.catalog.height != b.catalog.height) return error.FailedConvergence;
    if (!std.meta.eql(a.head.balances, b.head.balances)) return error.ModelMismatch;
    if (!std.meta.eql(a.head.notes.roots, b.head.notes.roots)) return error.ModelMismatch;
    if (!std.meta.eql(a.head.tree.root(), b.head.tree.root())) return error.ModelMismatch;
    if (a.index.live != b.index.live) return error.ModelMismatch;
    var h: u32 = 0;
    while (h <= a.catalog.height) : (h += 1) {
        const left = try a.catalog.at(h);
        const right = try b.catalog.at(h);
        if (!std.mem.eql(u8, left, right)) return error.ModelMismatch;
    }
    if (!std.mem.eql(u8, source.disk.durable_bytes(), follower.disk.durable_bytes())) {
        return error.ModelMismatch;
    }
    assert(a.index.live == a.catalog.height + 3);
    assert(a.log.record_count() == b.log.record_count());
}

fn fill_nonce(rng: *Random, out: *[32]u8) void {
    comptime assert(out.len == 32);
    var i: u32 = 0;
    while (i < 4) : (i += 1) {
        std.mem.writeInt(u64, out[i * 8 ..][0..8], rng.next(), .little);
    }
    assert(i == 4);
}

fn next_wakeup_us(
    now_us: u64,
    net: *const net_mod.Net,
    cli: *const quic_transport.Transport,
    srv: ?*const quic_transport.Transport,
) u64 {
    assert(now_us > 0);
    var best: u64 = now_us + 20_000;
    if (net.earliest_delivery()) |t| best = @min(best, t);
    if (cli.recovery.next_timer()) |t| best = @min(best, t.deadline_us);
    if (srv) |s| {
        if (s.recovery.next_timer()) |t| best = @min(best, t.deadline_us);
    }
    const next = @max(now_us + 1_000, best);
    assert(next > now_us);
    return next;
}

const testing = std.testing;

test "deterministic QUIC fault lab: identical replay, distinct seeds, and error bounds" {
    var lab = try Lab.init(testing.allocator);
    defer lab.deinit();

    try testing.expectError(error.InvalidCaseCount, lab.run(0, 0));
    try testing.expectError(error.InvalidCaseCount, lab.run(0, max_cases + 1));

    const r1 = try lab.run(0, 2);
    const r1_replay = try lab.run(0, 2);
    try testing.expectEqualDeep(r1, r1_replay);
    try testing.expectEqual(@as(u64, 0), r1.seed);
    try testing.expectEqual(@as(u32, 2), r1.cases);
    try testing.expectEqual(@as(u64, 2), r1.handshakes);
    try testing.expectEqual(@as(u64, 2), r1.restarts);
    try testing.expect(r1.blocks >= 6);
    try testing.expect(r1.packets > 0);

    const r2 = try lab.run(7, 2);
    try testing.expect(!std.mem.eql(u8, &r1.digest, &r2.digest));
}

test "multi-case fault regime exercises drop, dup, reorder, corrupt, and old packets" {
    var lab = try Lab.init(testing.allocator);
    defer lab.deinit();

    const r = try lab.run(1, 3);
    try testing.expectEqual(@as(u64, 1), r.seed);
    try testing.expectEqual(@as(u32, 3), r.cases);
    try testing.expectEqual(@as(u64, 3), r.handshakes);
    try testing.expectEqual(@as(u64, 3), r.restarts);
    try testing.expect(r.blocks >= 9);
    try testing.expect(r.dropped > 0);
    try testing.expect(r.duplicated > 0);
    try testing.expect(r.corrupted > 0);
    try testing.expect(r.reordered > 0);
    try testing.expect(r.old_injected > 0);
    try testing.expect(r.client_drops + r.server_drops > 0);
    try testing.expect(r.client_bytes_out > 0 and r.server_bytes_out > 0);
}

const TxCorpus = struct {
    const max_txs: u32 = 4;
    const max_buf: usize = 32 * 1024;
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
    var blocks_seen: u32 = 0;
    while (blocks_seen < reference.count and out.count < TxCorpus.max_txs) : (blocks_seen += 1) {
        const rec = try reader.next();
        if (rec.height <= reference.activation) continue;
        var r = try c.Reader.init(rec.bytes);
        _ = try r.take(140);
        const sol = try r.vector(1);
        if (sol.len != 1344) return error.FailedConvergence;
        const tx_count = try r.count(10);
        if (tx_count < 2) continue;
        var tx_i: u32 = 0;
        while (tx_i < tx_count and out.count < TxCorpus.max_txs) : (tx_i += 1) {
            const tx = try transaction.Tx.read(&r);
            if (tx.raw.len > 6 * 1024) continue;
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

fn stream_tx_corpus_over_quic(lab: *Lab, payload: []const u8, rx_out: []u8) !usize {
    assert(payload.len > 0 and rx_out.len >= payload.len);
    const a = lab.arena;
    var prng = std.Random.DefaultPrng.init(0x4e55_3751_5549_4301);
    var c_seed: [32]u8 = undefined;
    var s_seed: [32]u8 = undefined;
    prng.random().bytes(&c_seed);
    prng.random().bytes(&s_seed);
    try a.client_id.init_in_place(c_seed);
    defer a.client_id.wipe();
    try a.server_id.init_in_place(s_seed);
    defer a.server_id.wipe();
    var ce: quic.Entropy = undefined;
    ce.fill(prng.random());
    defer ce.clear();
    var st: CaseState = .{
        .case_seed = 42,
        .case_index = 0,
        .profile = .corrupt_and_old,
        .target_height = 3,
        .rng = .{ .state = 42 },
        .server_entropy = undefined,
    };
    st.server_entropy.fill(prng.random());
    defer st.server_entropy.clear();
    try a.client.init(lab.client_memory, &a.client_id, a.server_id.node_id, &ce);
    defer a.client.clear();
    defer if (st.server_started) a.server.clear();
    a.archive.reset();
    a.net.reset(.corrupt_and_old);

    const rx_pos = try pump_tx_stream(lab, &st, payload, rx_out);
    assert(rx_pos == payload.len);
    return rx_pos;
}

fn pump_tx_stream(lab: *Lab, st: *CaseState, payload: []const u8, rx_out: []u8) !usize {
    assert(payload.len > 0 and rx_out.len >= payload.len);
    const a = lab.arena;
    const client = &a.client.transport;
    const server = &a.server.transport;
    var trace = c.hash_init("ZigQuicLabTx0001".*);
    var stream_id: ?u64 = null;
    var tx_pos: usize = 0;
    var fin_sent = false;
    var rx_pos: usize = 0;
    var rx_done = false;
    var step: u32 = 0;
    while (step < max_steps_per_case and st.now_us <= max_sim_us and !rx_done) : (step += 1) {
        const ready = client.confirmed and
            st.server_started and server.confirmed;
        if (ready) {
            if (stream_id == null) stream_id = try client.mux.open_stream(.bidi);
            const sid = stream_id.?;
            if (tx_pos < payload.len) {
                tx_pos += try client.mux.write_stream(sid, payload[tx_pos..]);
            } else if (!fin_sent) {
                try client.mux.finish_stream(sid);
                fin_sent = true;
            }
            if (server.mux.read_stream(sid, rx_out[rx_pos..])) |res| {
                rx_pos += res.bytes;
                if (res.fin) rx_done = true;
            } else |err| if (err != error.StreamNotFound) return err;
        }
        const sent = try lab.drain_outbound(st, !ready, &trace);
        if (sent > 0 or (step & 15) == 0) {
            a.net.maybe_inject_old(st.now_us, !ready, &st.rng, &a.archive, &trace);
        }
        try lab.deliver_due(st);
        st.now_us = next_wakeup_us(
            st.now_us,
            &a.net,
            client,
            if (st.server_started) server else null,
        );
        try client.tick(st.now_us);
        if (st.server_started) try server.tick(st.now_us);
    }
    if (!rx_done) return error.SyncTimeout;
    assert(rx_pos == payload.len);
    return rx_pos;
}

test "runtime fixtures/nu7.zref mainnet transactions cross lossy mutual-auth QUIC" {
    const reference = @import("../../audit/root.zig").reference;
    const transaction = @import("../../chain/root.zig").transaction;

    const zref = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(zref);

    const corpus = try collect_nu7_txs(zref);
    var lab = try Lab.init(testing.allocator);
    defer lab.deinit();

    var rx_buf: [TxCorpus.max_buf]u8 = undefined;
    const rx_len = try stream_tx_corpus_over_quic(
        &lab,
        corpus.framed[0..corpus.framed_len],
        &rx_buf,
    );
    try testing.expectEqual(corpus.framed_len, rx_len);
    try testing.expect(lab.arena.net.stats.dropped > 0 or lab.arena.net.stats.corrupted > 0);

    var pos: usize = 0;
    var i: u32 = 0;
    while (i < corpus.count) : (i += 1) {
        const len = std.mem.readInt(u32, rx_buf[pos..][0..4], .little);
        const raw = rx_buf[pos + 4 ..][0..len];
        const decoded = try transaction.Tx.decode(raw);
        const got = digest.ids(&decoded);
        try testing.expectEqualSlices(u8, &corpus.ids[i].txid, &got.txid);
        try testing.expectEqualSlices(u8, &corpus.ids[i].auth, &got.auth);
        try testing.expectError(error.Truncated, transaction.Tx.decode(raw[0 .. raw.len - 1]));
        pos += 4 + len;
    }
    try testing.expectEqual(rx_len, pos);
}

test "anti-amplification and lost STREAM data make progress within one connection" {
    var lab = try Lab.init(testing.allocator);
    defer lab.deinit();
    lab.strict = true;
    const cases = [_]u64{ 5, 18, 19, 29, 33, 43, 50, 71, 103, 116, 334, 348, 360 };
    for (cases) |seed| {
        const r = try lab.run(seed, 1);
        try testing.expectEqual(0, r.reconnects);
        try testing.expectEqual(1, r.handshakes);
        try testing.expect(r.blocks >= 3);
    }
}

test "a long silence reconnects with fresh keys against the same source" {
    var lab = try Lab.init(testing.allocator);
    defer lab.deinit();
    const first = try lab.run(179, 1);
    const repeated = try lab.run(179, 1);
    try testing.expectEqualDeep(first, repeated);
    try testing.expectEqual(1, repeated.cases);
    try testing.expectEqual(3, repeated.blocks);
    try testing.expectEqual(1 + repeated.reconnects, repeated.restarts);
    try testing.expectEqual(1, repeated.reconnects);
    lab.strict = true;
    try testing.expectError(error.ControlTimeout, lab.run(179, 1));
    try testing.expectEqual(179, lab.last_failure.?.case_seed);
}
