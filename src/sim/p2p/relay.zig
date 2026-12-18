//! Deterministic TigerStyle DST property-testing suite for Zakura P2P Specs 06, 07, 08, 09:
//! - Spec 06: Tx Relay v1 (`wire/v2/tx_relay.zig`, `p2p/v2/relay/{root,streams,state,link}.zig`)
//! - Spec 07: Block Propagation v1 / BPv1 (`wire/propagation/{wire,commitment,profile,body}.zig`,
//!   `p2p/propagation/{channels,wants,seeds,route,peer,block,mesh,session}.zig`)
//! - Spec 08: Miner Mesh Overlay (unimplemented in Ziggura; audited in `[SPEC-GAP]`)
//! - Spec 09: Node Integration & Dual Stack (implemented subset: `NODE_P2P_V2` service bit,
//!   13-byte `PreludeSniffer` stream isolation, legacy+v2 `service.Trial` bridge, BPv1 tip-claim
//!   deferral & 250 ms metadata grace)
//!
//! Zero heap allocations after the single startup `allocator.create(Runner)`, zero ambient time
//! or OS RNG, zero recursion, bounded loops, and deterministic Blake2b256 transcript digests.

const std = @import("std");
const assert = std.debug.assert;

const c = @import("../../common/root.zig").codec;
const Random = @import("../../common/root.zig").seed.Random;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const rules = @import("../../chain/root.zig").rules;
const block = @import("../../consensus/root.zig").block;
const journal = @import("../../storage/root.zig").journal;
const index = @import("../../state/root.zig").index;
const txpool = @import("../../mempool/root.zig").pool;
const quic_frame = @import("../../quic/root.zig").frame;
const quic_streams = @import("../../quic/root.zig").streams;
const wire_v2 = @import("../../wire/root.zig").v2;
const wire_tx = @import("../../wire/root.zig").tx_relay;
const bp_profile = @import("../../wire/root.zig").propagation.profile;
const bp_wire = @import("../../wire/root.zig").propagation.wire;
const bp_commit = @import("../../wire/root.zig").propagation.commitment;
const bp_body = @import("../../wire/root.zig").propagation.body;
const node = @import("../../node/root.zig").host;
const service = @import("../../node/root.zig").service;
const p2p = @import("../../p2p/root.zig");
const v7_fix = @import("../fixtures/v7.zig");

const v2_relay = p2p.v2_relay_link.relay_mod;
const BpMesh = p2p.bp_mesh.Mesh;
const BpStorage = p2p.v2_link_bp.Storage;
const BpSession = @typeInfo(@FieldType(BpStorage, "slots")).array.child;
const BpChannels = @FieldType(BpSession, "pipe");
const BpViews = @FieldType(BpSession, "views");
const BpView = @typeInfo(@FieldType(BpViews, "records")).array.child;
const BpWantsClient = @FieldType(BpSession, "client");
const BpWantsServer = @FieldType(BpSession, "server");
const BpEarlyControlBuffer = @FieldType(BpSession, "early_control");
const BpRoute = @FieldType(BpMesh, "route");
const BpSeedPlan = @FieldType(BpMesh, "plan");
const BpPublisher = @FieldType(BpMesh, "publisher");
const BpBlock = @typeInfo(@FieldType(BpMesh, "blocks")).array.child;
const TrialLink = p2p.v2_link.Link(node.Trial);
const PreludeSniffer = @FieldType(@FieldType(TrialLink, "relay_ctl"), "sniffer");
const TrialRelayAdapter = p2p.v2_relay_link.Adapter(node.Trial);
const Hasher = std.crypto.hash.blake2.Blake2b256;

pub const max_cases: u32 = 65_536;
pub const Error = std.mem.Allocator.Error || error{ InvalidCaseCount, PropertyFailed };

pub const Suite = enum(u8) {
    tx_relay_wire = 0,
    tx_relay_dst = 1,
    bpv1_wire_commit = 2,
    bpv1_channels_wants = 3,
    bpv1_mesh_route = 4,
    dual_stack_integration = 5,
};

pub const FailureClass = enum(u8) {
    none = 0,
    tx_wire_mismatch,
    tx_bucket_violation,
    tx_setup_violation,
    tx_session_invariant,
    tx_fault_not_closed,
    tx_timeout_or_park_violation,
    bp_wire_mismatch,
    bp_commitment_violation,
    bp_channel_violation,
    bp_want_invariant,
    bp_seed_plan_violation,
    bp_mesh_route_violation,
    dual_stack_violation,
};

pub const Fault = enum(u8) {
    none = 0,
    corrupt_tx_wire,
    corrupt_tx_bucket,
    corrupt_tx_session,
    corrupt_tx_fault_close,
    corrupt_bp_wire,
    corrupt_bp_commitment,
    corrupt_bp_channel,
    corrupt_bp_want,
    corrupt_bp_seed_plan,
    corrupt_bp_mesh_route,
    corrupt_dual_stack,
};

pub const Report = struct {
    seed: u64,
    cases: u32,
    steps: u64,
    digest: [32]u8,
};

pub const Failure = struct {
    seed: u64 = 0,
    steps: u32 = 0,
    suite: Suite = .tx_relay_wire,
    class: FailureClass = .none,
    case_index: u32 = 0,
    detail: ?[]const u8 = null,
    detail_len: u16 = 0,
    storage: [256]u8 = @splat(0),

    pub fn text(self: *const Failure) []const u8 {
        assert(self.detail_len <= self.storage.len);
        assert((self.class == .none) == (self.detail_len == 0));
        return self.storage[0..self.detail_len];
    }

    fn set_detail(self: *Failure, summary: []const u8) void {
        assert(self.class != .none);
        const written = std.fmt.bufPrint(
            &self.storage,
            "{s}: {s}",
            .{ @tagName(self.class), summary },
        ) catch self.storage[0..0];
        self.detail_len = @intCast(written.len);
        self.detail = self.storage[0..self.detail_len];
        assert(self.detail_len <= self.storage.len);
    }
};

pub const Telemetry = struct {
    suite_counts: [6]u32 = @splat(0),
    tx_frames_checked: u64 = 0,
    tx_relays_completed: u64 = 0,
    tx_faults_verified: u64 = 0,
    bp_frames_checked: u64 = 0,
    bp_commitments_checked: u64 = 0,
    bp_wants_completed: u64 = 0,
    bp_blocks_recovered: u64 = 0,
    dual_stack_checks: u64 = 0,
};

const SmallPoolMem = txpool.Memory(.{
    .max_txs = 32,
    .max_bytes = 256 * 1024,
    .max_tx_bytes = 64 * 1024,
    .max_conflicts = 128,
    .max_edges = 64,
    .txid_buckets = 64,
    .conflict_buckets = 256,
});

const mux_slots: u32 = 8;
const mux_buf_bytes: u32 = 16_384;
const mux_ranges: u32 = 32;
const mux_in_flight: u32 = 256;
const base_now_s: u32 = 1_900_000_000;
const prefix_height: u32 = 100;
const max_prefix_bytes: usize = 64 * 1024;
const disk_bytes: usize = 512 * 1024;
const frame_scratch_cap: usize = @max(v2_relay.data_frame_cap, bp_wire.data_frame_cap);

const MuxRig = struct {
    slots: [mux_slots]quic_streams.StreamSlot = undefined,
    recv_bytes: [mux_slots * mux_buf_bytes]u8 = undefined,
    recv_ranges: [mux_slots * mux_ranges]quic_streams.RecvRange = undefined,
    send_bytes: [mux_slots * mux_buf_bytes]u8 = undefined,
    send_ranges: [mux_slots * mux_ranges]quic_streams.ByteRange = undefined,
    in_flight: [mux_in_flight]quic_streams.InFlightFrame = undefined,
    mux: quic_streams.StreamMux = undefined,
    pn: u64 = 1,

    fn init(self: *MuxRig, role: quic_streams.Role, win: u64) bool {
        assert(win >= 1_024);
        self.pn = 1;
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
            .recv_ranges_per_stream = mux_ranges,
            .send_buf_per_stream = mux_buf_bytes,
            .send_ranges_per_stream = mux_ranges,
            .local_initial_max_data = win * 8,
            .local_initial_max_stream_data_bidi_local = win,
            .local_initial_max_stream_data_bidi_remote = win,
            .local_initial_max_stream_data_uni = win,
            .local_initial_max_streams_bidi = mux_slots,
            .local_initial_max_streams_uni = 2,
            .peer_initial_max_data = win * 8,
            .peer_initial_max_stream_data_bidi_local = win,
            .peer_initial_max_stream_data_bidi_remote = win,
            .peer_initial_max_stream_data_uni = win,
            .peer_initial_max_streams_bidi = mux_slots,
            .peer_initial_max_streams_uni = 2,
        }) catch return false;
        assert(self.pn == 1);
        return true;
    }
};

const TrialNodeBox = struct {
    mem: node.Trial.Memory = undefined,
    svc_mem: service.Memory = undefined,
    disk_a: [disk_bytes]u8 = undefined,
    disk_b: [disk_bytes]u8 = undefined,
    disk: journal.FaultStore = undefined,
    host: node.Trial = undefined,
    owner: service.Trial = undefined,

    fn open_modern(self: *TrialNodeBox, tag: u8, salt: u64) bool {
        assert(tag != 0);
        self.disk = journal.FaultStore.init(&self.disk_a, &self.disk_b);
        self.host.open_profile(
            &self.mem,
            &self.disk,
            .regtest,
            @splat(tag),
            base_now_s,
            true,
        ) catch return false;
        self.owner.init(&self.host, &self.svc_mem, salt) catch return false;
        const head = &self.host.head;
        assert(head.modern);
        return true;
    }
};

const Prefix = struct {
    built: bool = false,
    bytes: [max_prefix_bytes]u8 = undefined,
    offsets: [prefix_height + 1]u32 = @splat(0),

    fn block_at(self: *const Prefix, height: u32) []const u8 {
        assert(self.built and height >= 1 and height <= prefix_height);
        const start = self.offsets[height - 1];
        const end = self.offsets[height];
        assert(end > start and end <= max_prefix_bytes);
        return self.bytes[start..end];
    }
};

const Runner = struct {
    fault: Fault = .none,
    telemetry: Telemetry = .{},
    initialized: bool = false,

    // Spec 06 Tx Relay buffers & state machines.
    alice_relay: v2_relay.Relay = undefined,
    bob_relay: v2_relay.Relay = undefined,
    alice_pool_mem: SmallPoolMem = undefined,
    bob_pool_mem: SmallPoolMem = undefined,
    alice_pool: txpool.Pool = undefined,
    bob_pool: txpool.Pool = undefined,
    alice_data_rx: [v2_relay.data_frame_cap]u8 = undefined,
    alice_state_rx: [v2_relay.state_frame_cap]u8 = undefined,
    bob_data_rx: [v2_relay.data_frame_cap]u8 = undefined,
    bob_state_rx: [v2_relay.state_frame_cap]u8 = undefined,
    have_entries: [wire_tx.max_have_entries]wire_tx.HaveEntry = undefined,
    have_out: [wire_tx.max_have_entries]wire_tx.HaveEntry = undefined,

    // Spec 07 BPv1 channels, wants, seeds, route, views, mesh & publisher.
    ch_a: BpChannels = undefined,
    ch_b: BpChannels = undefined,
    mux_a: MuxRig = .{},
    mux_b: MuxRig = .{},
    wants_cli: BpWantsClient = .{},
    wants_srv: BpWantsServer = .{},
    seed_plan_a: BpSeedPlan = .{},
    seed_plan_b: BpSeedPlan = .{},
    bp_route: BpRoute = undefined,
    bp_views: BpViews = undefined,
    bp_proof: bp_body.Proof = undefined,
    path_ws: bp_commit.PathWorkspace = .{},
    proposer_pub: BpPublisher = undefined,
    follower_mesh: BpMesh = undefined,
    bp_session: BpSession = undefined,

    // Spec 07/09 Modern Regtest nodes, legacy driver, v2 relay adapter & sniffer.
    prefix: Prefix = .{},
    node_a: TrialNodeBox = .{},
    node_b: TrialNodeBox = .{},
    legacy_drv: p2p.relay_driver.Trial = undefined,
    legacy_buf: p2p.driver.Buffer = undefined,
    relay_adapter: TrialRelayAdapter = undefined,
    sniffer: PreludeSniffer = .{},

    // Shared wire/tx scratch (kept off Debug stack).
    frame_buf: [frame_scratch_cap]u8 = undefined,
    frame_buf2: [bp_wire.have_payload_max_bytes + 16]u8 = undefined,
    v7_tx_buf: [16_384]u8 = undefined,
    cb_buf: [1_024]u8 = undefined,
    tx_scratch: [32][32]u8 = undefined,

    fn init(self: *Runner, fault: Fault) void {
        const prefix = &self.prefix;
        self.fault = fault;
        self.telemetry = .{};
        prefix.built = false;
        self.initialized = true;
        assert(self.initialized);
        assert(!prefix.built);
    }

    fn ensure_prefix(self: *Runner) bool {
        const prefix = &self.prefix;
        if (prefix.built) {
            assert(prefix.offsets[prefix_height] > 0);
            return true;
        }
        const box = &self.node_a;
        const catalog = &box.host.catalog;
        if (!box.open_modern(0x11, 0x9001)) return false;
        _ = box.owner.generate(prefix_height, base_now_s) catch return false;
        var pos: u32 = 0;
        prefix.offsets[0] = 0;
        var h: u32 = 1;
        while (h <= prefix_height) : (h += 1) {
            const raw = catalog.at(h) catch return false;
            if (@as(usize, pos) + raw.len > max_prefix_bytes) return false;
            @memcpy(prefix.bytes[pos .. pos + raw.len], raw);
            pos += @intCast(raw.len);
            prefix.offsets[h] = pos;
        }
        prefix.built = true;
        assert(pos > 0 and prefix.offsets[prefix_height] == pos);
        return true;
    }

    fn load_prefix(self: *Runner, box: *TrialNodeBox, tag: u8, salt: u64) bool {
        const prefix = &self.prefix;
        assert(prefix.built);
        if (!box.open_modern(tag, salt)) return false;
        var h: u32 = 1;
        while (h <= prefix_height) : (h += 1) {
            box.owner.accept(prefix.block_at(h), base_now_s) catch return false;
        }
        const catalog = &box.host.catalog;
        assert(catalog.height == prefix_height);
        return true;
    }
};

const CaseResult = struct {
    ok: bool = true,
    steps: u32 = 0,
    digest: [32]u8 = c.zero,
};

const CaseCtx = struct {
    failure: *Failure,
    seed: u64,
    index: u32,
    suite: Suite,

    fn fail(self: CaseCtx, class: FailureClass, steps: u32, summary: []const u8) CaseResult {
        assert(class != .none);
        assert(steps >= 1);
        self.failure.* = .{
            .seed = self.seed,
            .steps = steps,
            .suite = self.suite,
            .class = class,
            .case_index = self.index,
        };
        self.failure.set_detail(summary);
        return .{ .ok = false, .steps = steps };
    }
};

comptime {
    assert(max_cases == 65_536);
    assert(std.meta.fields(Suite).len == 6);
    assert(wire_tx.data_frame_cap == 2_004_096);
    assert(bp_wire.control_frame_cap == 59);
    assert(bp_wire.data_frame_cap == 2_006_286);
    assert(p2p.peer_discovery.service_p2p_v2 == (@as(u64, 1) << 24));
}

pub fn suite_for_seed(case_seed: u64) Suite {
    comptime assert(std.meta.fields(Suite).len == 6);
    const s: Suite = @enumFromInt(case_seed % 6);
    assert(@intFromEnum(s) < 6);
    return s;
}

pub fn run(allocator: std.mem.Allocator, seed: u64, cases: u32, failure: *Failure) Error!Report {
    var telemetry: Telemetry = .{};
    const report = try run_detailed(allocator, seed, cases, failure, .none, &telemetry);
    assert(report.seed == seed);
    assert(report.cases == cases);
    return report;
}

pub fn run_with_fault(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
    fault: Fault,
) Error!Report {
    var telemetry: Telemetry = .{};
    const report = try run_detailed(allocator, seed, cases, failure, fault, &telemetry);
    assert(report.seed == seed);
    assert(report.cases == cases);
    return report;
}

pub fn run_detailed(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
    fault: Fault,
    telemetry: *Telemetry,
) Error!Report {
    if (cases == 0 or cases > max_cases) return error.InvalidCaseCount;
    failure.* = .{};
    telemetry.* = .{};

    const runner = try allocator.create(Runner);
    defer allocator.destroy(runner);
    runner.init(fault);

    var hasher = c.hash_init("ZakuraP2pRel0001".*);
    var total_steps: u64 = 0;
    var i: u32 = 0;
    while (i < cases) : (i += 1) {
        const case_seed = seed +% i;
        const suite = suite_for_seed(case_seed);
        runner.telemetry.suite_counts[@intFromEnum(suite)] +|= 1;
        const ctx = CaseCtx{ .failure = failure, .seed = case_seed, .index = i, .suite = suite };
        const res = run_suite(runner, ctx);
        if (!res.ok) {
            telemetry.* = runner.telemetry;
            return error.PropertyFailed;
        }
        total_steps += res.steps;
        mix_u64(&hasher, case_seed);
        mix_u32(&hasher, res.steps);
        hasher.update(&res.digest);
    }

    assert(i == cases and total_steps >= cases);
    telemetry.* = runner.telemetry;
    var out_digest: [32]u8 = undefined;
    hasher.final(&out_digest);
    assert(out_digest.len == 32);
    return .{ .seed = seed, .cases = cases, .steps = total_steps, .digest = out_digest };
}

fn run_suite(runner: *Runner, ctx: CaseCtx) CaseResult {
    assert(runner.initialized);
    assert(@intFromEnum(ctx.suite) < 6);
    return switch (ctx.suite) {
        .tx_relay_wire => eval_tx_relay_wire(runner, ctx),
        .tx_relay_dst => eval_tx_relay_dst(runner, ctx),
        .bpv1_wire_commit => eval_bpv1_wire_commit(runner, ctx),
        .bpv1_channels_wants => eval_bpv1_channels_wants(runner, ctx),
        .bpv1_mesh_route => eval_bpv1_mesh_route(runner, ctx),
        .dual_stack_integration => eval_dual_stack_integration(runner, ctx),
    };
}

fn mix_u32(hasher: *Hasher, val: u32) void {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, val, .little);
    assert(buf.len == 4);
    assert(std.mem.readInt(u32, &buf, .little) == val);
    hasher.update(&buf);
}

fn mix_u64(hasher: *Hasher, val: u64) void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, val, .little);
    assert(buf.len == 8);
    assert(std.mem.readInt(u64, &buf, .little) == val);
    hasher.update(&buf);
}

fn finish_case(hasher: *Hasher, steps: u32) CaseResult {
    assert(steps >= 1);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    assert(out.len == 32);
    return .{ .ok = true, .steps = steps, .digest = out };
}

fn random_tx_id(rng: *Random) wire_tx.TxId {
    assert(@sizeOf(wire_tx.TxId) == 64);
    var id: wire_tx.TxId = undefined;
    rng.fill(&id.txid);
    if (rng.below(4) == 0) {
        id.auth = wire_tx.legacy_auth_digest;
    } else {
        rng.fill(&id.auth);
    }
    assert(id.txid.len == 32 and id.auth.len == 32);
    return id;
}

fn build_v4_tx(prev: c.Hash, n: u32, amount: u64, expiry: u32, out: []u8) ?[]const u8 {
    assert(out.len >= 128);
    var w = c.Writer{ .bytes = out };
    w.int(u32, 0x8000_0004) catch return null;
    w.int(u32, tx.groups[4]) catch return null;
    w.compact(1) catch return null;
    w.put(&prev) catch return null;
    w.int(u32, n) catch return null;
    w.compact(0) catch return null;
    w.int(u32, 0xffff_ffff) catch return null;
    w.compact(1) catch return null;
    w.int(u64, amount) catch return null;
    w.put(&.{ 1, 0x51 }) catch return null;
    w.int(u32, 0) catch return null;
    w.int(u32, expiry) catch return null;
    w.int(i64, 0) catch return null;
    w.put(&.{ 0, 0, 0 }) catch return null;
    const raw = w.written();
    assert(raw.len > 40);
    return raw;
}

// =============================================================================
// Suite 0: Spec 06 Tx Relay Wire, Session Prelude, ByteBucket & Setup/Framing
// =============================================================================

fn eval_tx_relay_wire(runner: *Runner, ctx: CaseCtx) CaseResult {
    assert(ctx.suite == .tx_relay_wire);
    var rng = Random{ .state = ctx.seed ^ 0x0600_0001 };
    var hasher = c.hash_init("P2pRelS0TxWire01".*);
    var steps: u32 = 0;

    if (!check_tx_preludes(runner, &rng, &hasher, &steps)) {
        return ctx.fail(.tx_wire_mismatch, @max(steps, 1), "tx prelude or cap mismatch");
    }
    if (!check_tx_codecs(runner, &rng, &hasher, &steps)) {
        return ctx.fail(.tx_wire_mismatch, @max(steps, 1), "tx frame codec mismatch");
    }
    if (!check_tx_buckets(runner, &rng, &hasher, &steps)) {
        return ctx.fail(.tx_bucket_violation, @max(steps, 1), "HAVE_RATE bucket invariant failed");
    }
    if (!check_tx_setup_reader(runner, &rng, &hasher, &steps)) {
        return ctx.fail(
            .tx_setup_violation,
            @max(steps, 1),
            "setup tracker or frame reader failed",
        );
    }
    assert(steps >= 4);
    return finish_case(&hasher, steps);
}

fn check_tx_preludes(runner: *Runner, rng: *Random, hasher: *Hasher, steps: *u32) bool {
    assert(runner.initialized);
    const buf = &runner.frame_buf;
    const wid = 1 + rng.next();
    const kinds = [2]struct { k: u16, v: u16, cap: u32 }{
        .{ .k = wire_tx.data_stream_kind, .v = 1, .cap = wire_tx.data_frame_cap },
        .{ .k = wire_tx.state_stream_kind, .v = 1, .cap = wire_tx.state_frame_cap },
    };
    for (kinds) |item| {
        steps.* += 1;
        const cap = wire_tx.stream_frame_cap(item.k) catch return false;
        if (cap != item.cap) return false;
        const pre = wire_tx.SessionPrelude{
            .stream_kind = item.k,
            .stream_version = item.v,
            .max_frame_bytes = item.cap,
            .wire_id = if (wid == 0) 1 else wid,
        };
        const enc = wire_tx.encode_session_prelude(buf, pre) catch return false;
        if (enc.len != wire_tx.session_prelude_bytes) return false;
        const dec = wire_tx.decode_session_prelude(enc) catch return false;
        if (dec.stream_kind != pre.stream_kind or dec.wire_id != pre.wire_id) return false;
        if (wire_tx.decode_session_prelude(enc[0 .. enc.len - 1])) |_| return false else |_| {}
        buf[enc.len] = 0xAA;
        if (wire_tx.decode_session_prelude(buf[0 .. enc.len + 1])) |_| return false else |_| {}
        hasher.update(enc);
    }
    if (!wire_tx.alpn_supports_tx_relay(wire_v2.alpn_current)) return false;
    if (!wire_tx.capabilities_include_tx_relay(wire_tx.cap_tx_relay)) return false;
    if (wire_tx.capabilities_include_tx_relay(wire_tx.cap_tx_relay >> 1)) return false;
    if (wire_tx.encode_session_prelude(buf, .{
        .stream_kind = 9,
        .stream_version = 1,
        .max_frame_bytes = 2_004_096,
        .wire_id = 0,
    })) |_| return false else |_| {}
    if (wire_tx.encode_session_prelude(buf, .{
        .stream_kind = 9,
        .stream_version = 2,
        .max_frame_bytes = 2_004_096,
        .wire_id = 1,
    })) |_| return false else |_| {}
    if (wire_tx.encode_session_prelude(buf, .{
        .stream_kind = 11,
        .stream_version = 1,
        .max_frame_bytes = 2_004_096,
        .wire_id = 1,
    })) |_| return false else |_| {}
    assert(steps.* >= 2);
    return true;
}

fn check_tx_codecs(runner: *Runner, rng: *Random, hasher: *Hasher, steps: *u32) bool {
    assert(runner.initialized);
    const buf = &runner.frame_buf;
    // Spec 06 §4.1 KAT: serves=16, max_tx_bytes=2,000,000.
    const kat_hello = [14]u8{
        0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00,
        0x10, 0x00, 0x80, 0x84, 0x1e, 0x00,
    };
    const h_enc = wire_tx.encode_hello_frame(
        buf,
        .{ .serves = 16, .max_tx_bytes = wire_tx.max_tx_bytes },
        wire_tx.state_frame_cap,
    ) catch return false;
    if (!std.mem.eql(u8, h_enc, &kat_hello) or runner.fault == .corrupt_tx_wire) return false;
    const h_dec = wire_tx.decode_state_frame(
        wire_v2.decode_frame_exact(h_enc, wire_tx.state_frame_cap) catch return false,
    ) catch return false;
    if (h_dec.hello.serves != 16 or h_dec.hello.max_tx_bytes != wire_tx.max_tx_bytes) return false;
    // Cross-stream check: Hello rejected on Data stream.
    const h_frame = wire_v2.decode_frame_exact(h_enc, wire_tx.state_frame_cap) catch return false;
    if (wire_tx.decode_data_frame(h_frame)) |_| return false else |_| {}
    // Nonzero flags rejected.
    buf[2] = 1;
    if (wire_v2.decode_frame_exact(buf[0..14], wire_tx.state_frame_cap)) |bad_f| {
        if (wire_tx.decode_state_frame(bad_f)) |_| return false else |_| {}
    } else |_| {}
    steps.* += 1;
    runner.telemetry.tx_frames_checked += 1;

    // Boundary Have counts: 1, 252, 253, 1024 (1-byte & 3-byte CompactSize) + random.
    const counts = [5]u32{ 1, 252, 253, wire_tx.max_have_entries, 1 + rng.below(64) };
    for (counts) |cnt| {
        if (!check_one_have_roundtrip(runner, rng, cnt, hasher)) return false;
        steps.* += 1;
        runner.telemetry.tx_frames_checked += 1;
    }
    assert(steps.* >= 6);
    return check_tx_get_nf_body_codecs(runner, rng, hasher, steps);
}

fn check_one_have_roundtrip(
    runner: *Runner,
    rng: *Random,
    count: u32,
    hasher: *Hasher,
) bool {
    assert(count >= 1 and count <= wire_tx.max_have_entries);
    const entries = (&runner.have_entries)[0..count];
    for (entries) |*e| {
        e.* = .{ .id = random_tx_id(rng), .size = rng.below(wire_tx.max_tx_bytes + 1) };
    }
    const enc = wire_tx.encode_have_frame(
        &runner.frame_buf,
        entries,
        wire_tx.data_frame_cap,
    ) catch return false;
    const frame = wire_v2.decode_frame_exact(enc, wire_tx.data_frame_cap) catch return false;
    if (wire_tx.decode_state_frame(frame)) |_| return false else |_| {}
    const msg = wire_tx.decode_data_frame(frame) catch return false;
    if (msg.have.count != count) return false;
    const out = wire_tx.decode_have_into(msg.have.payload, &runner.have_out) catch return false;
    if (out.len != count) return false;
    for (entries, out) |a, b| {
        if (!a.id.eql(b.id) or a.size != b.size) return false;
    }
    mix_u32(hasher, count);
    mix_u32(hasher, @intCast(enc.len));
    assert(out.len == count);
    return true;
}

fn check_tx_get_nf_body_codecs(
    runner: *Runner,
    rng: *Random,
    hasher: *Hasher,
    steps: *u32,
) bool {
    assert(runner.initialized);
    const buf = &runner.frame_buf;
    const id = random_tx_id(rng);
    const g_enc = wire_tx.encode_get_txs_frame(buf, id, wire_tx.state_frame_cap) catch return false;
    const g_f = wire_v2.decode_frame_exact(g_enc, wire_tx.state_frame_cap) catch return false;
    if (wire_tx.decode_data_frame(g_f)) |_| return false else |_| {}
    const g_m = wire_tx.decode_state_frame(g_f) catch return false;
    if (!g_m.get_txs.eql(id)) return false;

    const nf_enc = wire_tx.encode_not_found_frame(
        buf,
        id,
        wire_tx.state_frame_cap,
    ) catch return false;
    const nf_f = wire_v2.decode_frame_exact(nf_enc, wire_tx.state_frame_cap) catch return false;
    const nf_m = wire_tx.decode_state_frame(nf_f) catch return false;
    if (!nf_m.not_found.eql(id)) return false;

    const body_len: usize = 1 + rng.below(512);
    const body_slice = (&runner.v7_tx_buf)[0..body_len];
    rng.fill(body_slice);
    const tx_enc = wire_tx.encode_tx_frame(
        buf,
        id,
        body_slice,
        wire_tx.data_frame_cap,
    ) catch return false;
    const tx_f = wire_v2.decode_frame_exact(tx_enc, wire_tx.data_frame_cap) catch return false;
    if (wire_tx.decode_state_frame(tx_f)) |_| return false else |_| {}
    const tx_m = wire_tx.decode_data_frame(tx_f) catch return false;
    if (!tx_m.tx.id.eql(id) or !std.mem.eql(u8, tx_m.tx.body, body_slice)) return false;
    if (wire_tx.encode_tx_frame(buf, id, &.{}, wire_tx.data_frame_cap)) |_| return false else |_| {}
    // Reject empty Have list and non-canonical CompactSize.
    if (wire_tx.encode_have_frame(buf, (&runner.have_entries)[0..0], wire_tx.data_frame_cap)) |_| {
        return false;
    } else |_| {}
    var noncanon: [71]u8 = @splat(0);
    noncanon[0] = 0xfd;
    noncanon[1] = 1;
    if (wire_tx.decode_data_frame(.{
        .message_type = wire_tx.msg_have,
        .flags = 0,
        .payload = &noncanon,
        .consumed = 79,
    })) |_| return false else |_| {}

    steps.* += 3;
    runner.telemetry.tx_frames_checked += 3;
    hasher.update(&id.txid);
    assert(body_len >= 1);
    return check_tx_short_id(rng, id, hasher, steps);
}

fn check_tx_short_id(rng: *Random, id: wire_tx.TxId, hasher: *Hasher, steps: *u32) bool {
    const Blake2b64 = std.crypto.hash.blake2.Blake2b(64);
    assert(wire_tx.short_id_personalization.len == 16);
    if (!std.mem.eql(u8, &wire_tx.short_id_personalization, "Zakura_TxShortId")) return false;
    const key = rng.next();
    var key_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &key_bytes, key, .little);
    var pers = Blake2b64.init(.{ .key = &key_bytes, .context = "Zakura_TxShortId".* });
    pers.update(&id.txid);
    pers.update(&id.auth);
    var pers_out: [8]u8 = undefined;
    pers.final(&pers_out);
    const expected = std.mem.readInt(u64, &pers_out, .little);

    var plain = Blake2b64.init(.{ .key = &key_bytes });
    plain.update(&id.txid);
    plain.update(&id.auth);
    var plain_out: [8]u8 = undefined;
    plain.final(&plain_out);
    const unpersonalized = std.mem.readInt(u64, &plain_out, .little);

    const got = id.short_id(key);
    if (got != expected or got == unpersonalized) return false;
    mix_u64(hasher, got);
    steps.* += 1;
    assert(got == expected);
    return true;
}

fn check_tx_buckets(runner: *Runner, rng: *Random, hasher: *Hasher, steps: *u32) bool {
    assert(runner.initialized);
    var now_ms: u64 = 1_000 + rng.below(10_000);
    var sender = wire_tx.ByteBucket.init_have_sender(now_ms);
    var receiver = wire_tx.ByteBucket.init_have_receiver(
        wire_tx.default_stream_receive_window_bytes,
        now_ms,
        now_ms,
    );
    if (sender.tokens != wire_tx.have_opening_allowance_bytes) return false;
    if (receiver.bytes_per_second != 288_000) return false;

    for (0..16) |_| {
        const cost: u64 = 69 + rng.below(wire_tx.have_payload_max_bytes - 68);
        const ready = sender.ready_at_ms(cost, now_ms) orelse return false;
        if (ready < now_ms) return false;
        if (ready > now_ms) {
            const early_ok = sender.try_pay(cost, ready - 1);
            if (early_ok or runner.fault == .corrupt_tx_bucket) return false;
        }
        now_ms = ready;
        if (!sender.try_pay(cost, now_ms)) return false;
        if (runner.fault == .corrupt_tx_bucket) return false;
        if (!receiver.try_pay(cost, now_ms)) return false;
        if (sender.tokens > sender.depth or receiver.tokens > receiver.depth) return false;
        mix_u64(hasher, sender.tokens ^ receiver.tokens);
        steps.* += 1;
    }
    if (sender.ready_at_ms(sender.depth + 1, now_ms) != null) return false;
    assert(sender.tokens <= sender.depth);
    return true;
}

fn check_tx_setup_reader(runner: *Runner, rng: *Random, hasher: *Hasher, steps: *u32) bool {
    assert(runner.initialized);
    var tracker = v2_relay.streams.SetupTracker.init(3_000);
    const data_pre = wire_tx.SessionPrelude{
        .stream_kind = wire_tx.data_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = wire_tx.data_frame_cap,
        .wire_id = 77,
    };
    const state_pre = wire_tx.SessionPrelude{
        .stream_kind = wire_tx.state_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = wire_tx.state_frame_cap,
        .wire_id = 77,
    };
    const swap = rng.below(2) == 0;
    const first_pre = if (swap) data_pre else state_pre;
    const second_pre = if (swap) state_pre else data_pre;
    const r1 = tracker.arrive(4, first_pre, 1_000) catch return false;
    if (r1 != .waiting) return false;
    const r2 = tracker.arrive(8, second_pre, 1_500) catch return false;
    if (r2 != .complete or r2.complete.wire_id != 77) return false;
    // Conflict resets both and defers for setup_timeout_ms.
    _ = tracker.arrive(12, data_pre, 2_000) catch return false;
    var bad_pre = state_pre;
    bad_pre.wire_id = 78;
    const conf = tracker.arrive(16, bad_pre, 2_100) catch return false;
    if (conf != .conflict or conf.conflict.retry_after_ms != 5_100) return false;
    if (tracker.arrive(20, data_pre, 4_999)) |_| return false else |_| {}

    // Fragmented FrameReader reassembly + truncated FIN detection.
    var reader = v2_relay.streams.FrameReader.init(&runner.alice_state_rx);
    const enc = wire_tx.encode_hello_frame(
        &runner.frame_buf,
        .{ .serves = 12, .max_tx_bytes = 500_000 },
        wire_tx.state_frame_cap,
    ) catch return false;
    var off: usize = 0;
    while (off < enc.len) {
        const chunk: usize = @min(1 + rng.below(5), enc.len - off);
        reader.feed(enc[off .. off + chunk], false) catch return false;
        off += chunk;
        const maybe_f = reader.next_frame(wire_tx.state_frame_cap) catch return false;
        if (off < enc.len and maybe_f != null) return false;
        if (off == enc.len and maybe_f == null) return false;
    }
    reader.feed(enc[0..6], true) catch return false;
    if (reader.next_frame(wire_tx.state_frame_cap)) |_| return false else |_| {}
    mix_u64(hasher, r2.complete.data_stream_id ^ r2.complete.state_stream_id);
    steps.* += 3;
    assert(off == enc.len);
    return true;
}

// =============================================================================
// Suite 1: Spec 06 Tx Relay Dual-Stream Session DST (Claims, AIMD, Faults, Park)
// =============================================================================

fn eval_tx_relay_dst(runner: *Runner, ctx: CaseCtx) CaseResult {
    assert(ctx.suite == .tx_relay_dst);
    var rng = Random{ .state = ctx.seed ^ 0x0601_0002 };
    var hasher = c.hash_init("P2pRelS1TxDst001".*);
    var steps: u32 = 0;

    const serves: u16 = @intCast(5 + rng.below(12));
    if (!tx_dst_handshake(runner, serves, 1_000, &steps)) {
        return ctx.fail(.tx_session_invariant, @max(steps, 1), "handshake or window init failed");
    }
    if (!tx_dst_exchange_aimd(runner, &rng, serves, &hasher, &steps)) {
        return ctx.fail(.tx_session_invariant, @max(steps, 1), "exchange or AIMD invariant failed");
    }
    if (!tx_dst_timeout_park(runner, &rng, &hasher, &steps)) {
        return ctx.fail(
            .tx_timeout_or_park_violation,
            @max(steps, 1),
            "deadline, park, or reset hygiene failed",
        );
    }
    if (!tx_dst_adversarial(runner, &rng, &hasher, &steps)) {
        return ctx.fail(.tx_fault_not_closed, @max(steps, 1), "adversarial tx fault not closed");
    }
    if (!tx_dst_r1_r4_compliance(runner, &rng, &hasher, &steps)) {
        return ctx.fail(.tx_session_invariant, @max(steps, 1), "Spec 06 R1-R4 compliance failed");
    }
    assert(steps >= 10);
    return finish_case(&hasher, steps);
}

fn tx_dst_init_pair(runner: *Runner, serves: u16, now_ms: u64) bool {
    assert(serves >= 1 and serves <= wire_tx.max_serves);
    const a_r = &runner.alice_relay;
    const b_r = &runner.bob_relay;
    runner.alice_pool = runner.alice_pool_mem.init();
    runner.bob_pool = runner.bob_pool_mem.init();
    a_r.init(.{
        .role = .initiator,
        .wire_id = 101,
        .local_serves = serves,
    }, .{
        .data_rx = &runner.alice_data_rx,
        .state_rx = &runner.alice_state_rx,
    }) catch return false;
    b_r.init(.{
        .role = .responder,
        .local_serves = serves,
    }, .{
        .data_rx = &runner.bob_data_rx,
        .state_rx = &runner.bob_state_rx,
    }) catch return false;
    a_r.start(now_ms) catch return false;
    b_r.start(now_ms) catch return false;
    assert(a_r.phase == .opening);
    return true;
}

fn tx_dst_handshake(runner: *Runner, serves: u16, now_ms: u64, steps: *u32) bool {
    assert(runner.initialized and serves > 0);
    if (!tx_dst_init_pair(runner, serves, now_ms)) return false;
    const a_r = &runner.alice_relay;
    const b_r = &runner.bob_relay;
    const a_ctx = v2_relay.HostContext{ .pool = &runner.alice_pool };
    const b_ctx = v2_relay.HostContext{ .pool = &runner.bob_pool };
    var sid: u64 = 12;
    for (0..2) |_| {
        const act = (a_r.poll_action(a_ctx, &runner.frame_buf, now_ms) catch {
            return false;
        }) orelse return false;
        const op = act.open_stream;
        a_r.bind_local_stream(op.role, sid, now_ms) catch return false;
        const pre = wire_tx.decode_session_prelude(op.bytes) catch return false;
        _ = b_r.on_remote_stream(sid, pre, now_ms) catch return false;
        sid += 4;
    }
    if (!a_r.is_active() or !b_r.is_active()) return false;
    const ah = (a_r.poll_action(a_ctx, &runner.frame_buf, now_ms) catch return false) orelse {
        return false;
    };
    b_r.on_stream_bytes(ah.send_bytes.stream_id, ah.send_bytes.bytes, false, now_ms) catch {
        return false;
    };
    const bh = (b_r.poll_action(b_ctx, &runner.frame_buf, now_ms) catch return false) orelse {
        return false;
    };
    a_r.on_stream_bytes(bh.send_bytes.stream_id, bh.send_bytes.bytes, false, now_ms) catch {
        return false;
    };
    const ev_b = (b_r.poll_event(b_ctx, now_ms) catch return false) orelse return false;
    const ev_a = (a_r.poll_event(a_ctx, now_ms) catch return false) orelse return false;
    if (ev_b != .peer_hello or ev_a != .peer_hello) return false;
    const expected_win = @min(v2_relay.state.initial_window, serves);
    if (a_r.window != expected_win or b_r.window != expected_win) return false;
    steps.* += 2;
    assert(a_r.peer_hello != null and b_r.peer_hello != null);
    return true;
}

fn tx_dst_pump_action(
    runner: *Runner,
    from_alice: bool,
    now_ms: u64,
    chunk: usize,
) ?v2_relay.Action {
    assert(chunk >= 1);
    const src = if (from_alice) &runner.alice_relay else &runner.bob_relay;
    const dst = if (from_alice) &runner.bob_relay else &runner.alice_relay;
    const s_ctx = v2_relay.HostContext{
        .pool = if (from_alice) &runner.alice_pool else &runner.bob_pool,
    };
    const act = (src.poll_action(s_ctx, &runner.frame_buf, now_ms) catch return null) orelse {
        return null;
    };
    if (act == .send_bytes) {
        const sb = act.send_bytes;
        var off: usize = 0;
        while (off < sb.bytes.len) {
            const take = @min(chunk, sb.bytes.len - off);
            dst.on_stream_bytes(sb.stream_id, sb.bytes[off .. off + take], false, now_ms) catch {
                return null;
            };
            off += take;
        }
        if (sb.is_have) src.on_have_flushed();
    }
    assert(src.stats().in_flight_requests <= wire_tx.max_serves);
    return act;
}

fn tx_dst_exchange_aimd(
    runner: *Runner,
    rng: *Random,
    serves: u16,
    hasher: *Hasher,
    steps: *u32,
) bool {
    assert(runner.alice_relay.is_active() and runner.bob_relay.is_active());
    const tx_count: u32 = 6;
    for (0..tx_count) |i| {
        var prev: c.Hash = undefined;
        rng.fill(&prev);
        const cb_slice = (&runner.cb_buf)[0..256];
        const raw = build_v4_tx(prev, @intCast(i), 50_000 + i * 100, 0, cb_slice) orelse {
            return false;
        };
        _ = runner.alice_pool.insert_bytes(raw, .{}, 1) catch return false;
    }
    const a_ctx = v2_relay.HostContext{ .pool = &runner.alice_pool };
    const b_ctx = v2_relay.HostContext{ .pool = &runner.bob_pool };
    const rep = runner.alice_relay.sync_pool(a_ctx, &runner.tx_scratch) catch return false;
    if (rep.queued != tx_count) return false;
    const chunk: usize = 13 + rng.below(48);
    if (tx_dst_pump_action(runner, true, 1_100, chunk) == null) return false;
    const hv = (runner.bob_relay.poll_event(b_ctx, 1_100) catch return false) orelse return false;
    if (hv != .have_received or hv.have_received.queued != tx_count) return false;

    const now_ms: u64 = 1_200;
    for (0..5) |_| {
        if (tx_dst_pump_action(runner, false, now_ms, chunk) == null) return false;
        const g = (runner.alice_relay.poll_event(a_ctx, now_ms) catch return false) orelse {
            return false;
        };
        if (g != .get_txs_received or !g.get_txs_received.servable) return false;
        steps.* += 1;
    }
    if (runner.bob_relay.stats().in_flight_requests != 5) return false;
    if (runner.alice_relay.stats().serving_count != 5) return false;
    if (!tx_dst_drain_aimd(runner, rng, serves, now_ms, chunk, hasher, steps)) return false;
    assert(runner.bob_relay.stats().in_flight_submissions == 0);
    return true;
}

fn tx_dst_drain_aimd(
    runner: *Runner,
    rng: *Random,
    serves: u16,
    start_ms: u64,
    chunk: usize,
    hasher: *Hasher,
    steps: *u32,
) bool {
    assert(serves >= 1 and chunk >= 1);
    const a_r = &runner.alice_relay;
    const b_r = &runner.bob_relay;
    const a_ctx = v2_relay.HostContext{ .pool = &runner.alice_pool };
    const b_ctx = v2_relay.HostContext{ .pool = &runner.bob_pool };
    var now_ms = start_ms;

    if (tx_dst_pump_action(runner, true, now_ms + 50, chunk) == null) return false;
    const c0 = (b_r.poll_event(b_ctx, now_ms + 50) catch return false) orelse return false;
    if (c0 != .candidate_tx) return false;
    _ = runner.bob_pool.insert_bytes(c0.candidate_tx.raw, .{}, 1) catch return false;
    b_r.on_verdict(c0.candidate_tx.waiter, .admitted, now_ms + 50) catch return false;
    const want_win: u16 = @min(@as(u16, 6), serves);
    const got_win: u16 = if (runner.fault == .corrupt_tx_session) want_win + 9 else b_r.window;
    if (got_win != want_win) return false;

    for (0..4) |k| {
        now_ms += 60;
        if (tx_dst_pump_action(runner, true, now_ms, chunk) == null) return false;
        const ev = (b_r.poll_event(b_ctx, now_ms) catch return false) orelse return false;
        if (ev != .candidate_tx) return false;
        const v: v2_relay.Verdict = if (k == 0) .rejected_cached else .admitted;
        if (v == .admitted) {
            _ = runner.bob_pool.insert_bytes(ev.candidate_tx.raw, .{}, 1) catch return false;
        }
        b_r.on_verdict(ev.candidate_tx.waiter, v, now_ms) catch return false;
        runner.telemetry.tx_relays_completed += 1;
        steps.* += 1;
    }
    b_r.on_tip_change();
    if (b_r.rejected.len != 0) return false;
    const unann = random_tx_id(rng);
    const nf_req = wire_tx.encode_get_txs_frame(
        &runner.frame_buf,
        unann,
        wire_tx.state_frame_cap,
    ) catch return false;
    a_r.on_stream_bytes(a_r.state_stream_id.?, nf_req, false, now_ms) catch return false;
    const g_un = (a_r.poll_event(a_ctx, now_ms) catch return false) orelse return false;
    if (g_un != .get_txs_received or g_un.get_txs_received.servable) return false;
    if (a_r.stats().serving_count != 0) return false;
    mix_u32(hasher, b_r.window);
    assert(b_r.rejected.len == 0);
    return true;
}

fn tx_dst_timeout_park(runner: *Runner, rng: *Random, hasher: *Hasher, steps: *u32) bool {
    const a_r = &runner.alice_relay;
    const b_r = &runner.bob_relay;
    assert(b_r.is_active());
    const b_ctx = v2_relay.HostContext{ .pool = &runner.bob_pool };
    const t_send: u64 = 3_000;
    if (tx_dst_pump_action(runner, false, t_send, 32) == null) return false;
    const dl = b_r.next_wake_ms(t_send) orelse return false;
    const win_before = b_r.window;
    b_r.tick(dl) catch return false;
    const to_ev = (b_r.poll_event(b_ctx, dl) catch return false) orelse return false;
    if (to_ev != .request_timed_out) return false;
    if (b_r.window != @max(win_before / 2, 1)) return false;

    const give_up = b_r.next_wake_ms(dl) orelse return false;
    b_r.tick(give_up) catch return false;
    const pk_ev = (b_r.poll_event(b_ctx, give_up) catch return false) orelse return false;
    if (pk_ev != .session_parked) return false;
    if (pk_ev.session_parked.cooldown_until_ms != give_up + v2_relay.state.park_cooldown_ms) {
        return false;
    }
    if (b_r.is_closed()) return false;
    if (b_r.reopen(0, give_up + 1_000)) |_| return false else |_| {}
    const after = pk_ev.session_parked.cooldown_until_ms;
    b_r.reopen(0, after) catch return false;
    if (!b_r.readmitted) return false;
    const d_pre = wire_tx.SessionPrelude{
        .stream_kind = wire_tx.data_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = wire_tx.data_frame_cap,
        .wire_id = 202,
    };
    const s_pre = wire_tx.SessionPrelude{
        .stream_kind = wire_tx.state_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = wire_tx.state_frame_cap,
        .wire_id = 202,
    };
    _ = b_r.on_remote_stream(28, d_pre, after) catch return false;
    _ = b_r.on_remote_stream(32, s_pre, after) catch return false;
    b_r.on_writer_stalled(after + 10) catch return false;
    if (!b_r.is_closed()) return false;

    const sid = a_r.data_stream_id.?;
    a_r.on_stream_reset(sid, 0, after + 20) catch return false;
    const st = a_r.stats();
    if (st.in_flight_requests != 0 or st.serving_count != 0 or st.pending_count != 0 or
        st.announced_count != 0 or st.in_flight_submissions != 0)
    {
        return false;
    }
    mix_u64(hasher, give_up ^ rng.next());
    steps.* += 4;
    assert(st.phase == .ended);
    return true;
}

fn tx_dst_adversarial(runner: *Runner, rng: *Random, hasher: *Hasher, steps: *u32) bool {
    assert(runner.initialized);
    const kind = rng.below(7);
    const now_ms: u64 = 5_000;
    if (!tx_dst_handshake(runner, 8, now_ms, steps)) return false;
    const expected_row = tx_dst_inject_fault(runner, rng, kind, now_ms) orelse return false;
    const b_ctx = v2_relay.HostContext{ .pool = &runner.bob_pool };
    const ev = (runner.bob_relay.poll_event(b_ctx, now_ms) catch return false) orelse return false;
    const got_row = if (runner.fault == .corrupt_tx_fault_close)
        v2_relay.CloseRow.none
    else if (ev == .close_connection)
        ev.close_connection.close_row
    else
        v2_relay.CloseRow.none;
    if (got_row != expected_row or !runner.bob_relay.is_closed()) return false;
    runner.telemetry.tx_faults_verified += 1;
    mix_u32(hasher, @intFromEnum(got_row));
    steps.* += 2;
    assert(runner.bob_relay.close_action() != null);
    return true;
}

fn tx_dst_inject_fault(
    runner: *Runner,
    rng: *Random,
    kind: u32,
    now_ms: u64,
) ?v2_relay.CloseRow {
    assert(runner.initialized);
    assert(kind < 7 and runner.bob_relay.is_active());
    const b_r = &runner.bob_relay;
    const state_sid = b_r.state_stream_id.?;
    const data_sid = b_r.data_stream_id.?;
    switch (kind) {
        0 => {
            const f = wire_tx.encode_hello_frame(
                &runner.frame_buf,
                .{ .serves = 8, .max_tx_bytes = 1_000_000 },
                wire_tx.state_frame_cap,
            ) catch return null;
            b_r.on_stream_bytes(state_sid, f, false, now_ms) catch return null;
            return .relay_close_4;
        },
        1 => {
            if (!tx_dst_init_pair(runner, 8, now_ms)) return null;
            if (!tx_dst_pair_streams_only(runner, now_ms)) return null;
            const f = wire_tx.encode_hello_frame(
                &runner.frame_buf,
                .{ .serves = 0, .max_tx_bytes = 1_000_000 },
                wire_tx.state_frame_cap,
            ) catch return null;
            b_r.on_stream_bytes(b_r.state_stream_id.?, f, false, now_ms) catch return null;
            return .relay_close_5;
        },
        2 => {
            if (!tx_dst_init_pair(runner, 8, now_ms)) return null;
            if (!tx_dst_pair_streams_only(runner, now_ms)) return null;
            const f = wire_tx.encode_get_txs_frame(
                &runner.frame_buf,
                random_tx_id(rng),
                wire_tx.state_frame_cap,
            ) catch return null;
            b_r.on_stream_bytes(b_r.state_stream_id.?, f, false, now_ms) catch return null;
            return .relay_close_6;
        },
        3 => {
            const f = wire_tx.encode_not_found_frame(
                &runner.frame_buf,
                random_tx_id(rng),
                wire_tx.state_frame_cap,
            ) catch return null;
            b_r.on_stream_bytes(state_sid, f, false, now_ms) catch return null;
            return .relay_close_9;
        },
        4 => {
            const f = wire_tx.encode_tx_frame(
                &runner.frame_buf,
                random_tx_id(rng),
                &[_]u8{ 1, 2, 3, 4 },
                wire_tx.data_frame_cap,
            ) catch return null;
            b_r.on_stream_bytes(data_sid, f, false, now_ms) catch return null;
            return .relay_close_9;
        },
        5 => return if (tx_dst_inject_bad_tx(runner, rng, now_ms, true)) .relay_close_10 else null,
        else => return if (tx_dst_inject_bad_tx(runner, rng, now_ms, false))
            .relay_close_11
        else
            null,
    }
}

fn tx_dst_pair_streams_only(runner: *Runner, now_ms: u64) bool {
    assert(runner.initialized);
    const a_ctx = v2_relay.HostContext{ .pool = &runner.alice_pool };
    var sid: u64 = 12;
    for (0..2) |_| {
        const act = (runner.alice_relay.poll_action(a_ctx, &runner.frame_buf, now_ms) catch {
            return false;
        }) orelse return false;
        runner.alice_relay.bind_local_stream(act.open_stream.role, sid, now_ms) catch return false;
        const pre = wire_tx.decode_session_prelude(act.open_stream.bytes) catch return false;
        _ = runner.bob_relay.on_remote_stream(sid, pre, now_ms) catch return false;
        sid += 4;
    }
    assert(runner.alice_relay.is_active() and runner.bob_relay.is_active());
    return true;
}

fn tx_dst_inject_bad_tx(
    runner: *Runner,
    rng: *Random,
    now_ms: u64,
    wrong_size: bool,
) bool {
    assert(runner.bob_relay.is_active());
    const b_ctx = v2_relay.HostContext{ .pool = &runner.bob_pool };
    var prev: c.Hash = undefined;
    rng.fill(&prev);
    const raw = build_v4_tx(prev, 0, 10_000, 0, (&runner.cb_buf)[0..256]) orelse return false;
    const fake_id = random_tx_id(rng);
    const announced_size: u32 = if (wrong_size) @intCast(raw.len + 7) else @intCast(raw.len);
    const ent = [1]wire_tx.HaveEntry{.{ .id = fake_id, .size = announced_size }};
    const b_r = &runner.bob_relay;
    const have_f = wire_tx.encode_have_frame(
        &runner.frame_buf,
        &ent,
        wire_tx.data_frame_cap,
    ) catch return false;
    b_r.on_stream_bytes(b_r.data_stream_id.?, have_f, false, now_ms) catch return false;
    _ = b_r.poll_event(b_ctx, now_ms) catch return false;
    // Bob sends GetTxs for fake_id, creating an open request.
    _ = b_r.poll_action(b_ctx, &runner.frame_buf, now_ms) catch return false;
    const bad_tx = wire_tx.encode_tx_frame(
        &runner.frame_buf,
        fake_id,
        raw,
        wire_tx.data_frame_cap,
    ) catch return false;
    b_r.on_stream_bytes(b_r.data_stream_id.?, bad_tx, false, now_ms) catch return false;
    assert(runner.bob_relay.stats().in_flight_requests == 1);
    return true;
}

fn tx_dst_r1_r4_compliance(
    runner: *Runner,
    rng: *Random,
    hasher: *Hasher,
    steps: *u32,
) bool {
    assert(runner.initialized);
    if (!tx_dst_check_r1_resource_close(runner, rng, steps)) return false;
    if (!tx_dst_check_r2_r4_requeue_window(runner, rng, steps)) return false;
    if (!tx_dst_check_r3_r4_readmit_zero_size(runner, rng, steps)) return false;
    mix_u64(hasher, rng.next());
    assert(steps.* >= 3);
    return true;
}

fn tx_dst_check_r1_resource_close(runner: *Runner, rng: *Random, steps: *u32) bool {
    assert(runner.initialized);
    if (!tx_dst_handshake(runner, 2, 6_000, steps)) return false;
    const a_r = &runner.alice_relay;
    const a_ctx = v2_relay.HostContext{ .pool = &runner.alice_pool };
    var ids: [3]wire_tx.TxId = undefined;
    for (&ids, 0..) |*slot, i| {
        var prev: c.Hash = undefined;
        rng.fill(&prev);
        const raw = build_v4_tx(prev, @intCast(i), 50_000, 0, (&runner.cb_buf)[0..256]) orelse {
            return false;
        };
        const ins = runner.alice_pool.insert_bytes(raw, .{}, 1) catch return false;
        slot.* = wire_tx.TxId.from_digest_ids(ins);
        if (!a_r.announce_tx(slot.*)) return false;
    }
    if (tx_dst_pump_action(runner, true, 6_100, 128) == null) return false;
    // R1: TooManyRequests (3rd GetTxs with local_serves=2) -> close_resource (1).
    for (ids) |tid| {
        const g = wire_tx.encode_get_txs_frame(
            &runner.frame_buf,
            tid,
            wire_tx.state_frame_cap,
        ) catch return false;
        a_r.on_stream_bytes(a_r.state_stream_id.?, g, false, 6_200) catch return false;
    }
    for (0..2) |_| {
        const ev = (a_r.poll_event(a_ctx, 6_200) catch return false) orelse return false;
        if (ev != .get_txs_received) return false;
    }
    const ev_many = (a_r.poll_event(a_ctx, 6_200) catch return false) orelse return false;
    if (ev_many != .close_connection) return false;
    if (ev_many.close_connection.reason != .too_many_requests or
        ev_many.close_connection.error_code != v2_relay.close_resource) return false;

    // R1: RequestedTwice -> close_resource (1).
    if (!tx_dst_handshake(runner, 4, 6_500, steps)) return false;
    var prev2: c.Hash = undefined;
    rng.fill(&prev2);
    const raw2 = build_v4_tx(prev2, 0, 50_000, 0, (&runner.cb_buf)[0..256]) orelse return false;
    const tid2 = wire_tx.TxId.from_digest_ids(
        runner.alice_pool.insert_bytes(raw2, .{}, 1) catch return false,
    );
    if (!a_r.announce_tx(tid2)) return false;
    if (tx_dst_pump_action(runner, true, 6_600, 128) == null) return false;
    const g2 = wire_tx.encode_get_txs_frame(
        &runner.frame_buf,
        tid2,
        wire_tx.state_frame_cap,
    ) catch return false;
    a_r.on_stream_bytes(a_r.state_stream_id.?, g2, false, 6_700) catch return false;
    a_r.on_stream_bytes(a_r.state_stream_id.?, g2, false, 6_700) catch return false;
    const g_ev = (a_r.poll_event(a_ctx, 6_700) catch return false) orelse return false;
    if (g_ev != .get_txs_received) return false;
    const ev_dup = (a_r.poll_event(a_ctx, 6_700) catch return false) orelse return false;
    if (ev_dup != .close_connection) return false;
    if (ev_dup.close_connection.reason != .requested_twice or
        ev_dup.close_connection.error_code != v2_relay.close_resource) return false;
    steps.* += 2;
    assert(a_r.is_closed());
    return true;
}

fn tx_dst_check_r2_r4_requeue_window(runner: *Runner, rng: *Random, steps: *u32) bool {
    assert(runner.initialized);
    if (!tx_dst_handshake(runner, 8, 7_000, steps)) return false;
    const b_r = &runner.bob_relay;
    const b_ctx = v2_relay.HostContext{ .pool = &runner.bob_pool };
    const id = random_tx_id(rng);
    // R2: Have(100) -> GetTxs -> crossed Have(222) -> NotFound re-queues (id, 222), not tried.
    const h1 = wire_tx.encode_have_frame(
        &runner.frame_buf,
        &.{.{ .id = id, .size = 100 }},
        wire_tx.data_frame_cap,
    ) catch return false;
    b_r.on_stream_bytes(b_r.data_stream_id.?, h1, false, 7_100) catch return false;
    _ = b_r.poll_event(b_ctx, 7_100) catch return false;
    _ = b_r.poll_action(b_ctx, &runner.frame_buf, 7_100) catch return false;

    const h2 = wire_tx.encode_have_frame(
        &runner.frame_buf,
        &.{.{ .id = id, .size = 222 }},
        wire_tx.data_frame_cap,
    ) catch return false;
    b_r.on_stream_bytes(b_r.data_stream_id.?, h2, false, 7_150) catch return false;
    _ = b_r.poll_event(b_ctx, 7_150) catch return false;
    const nf = wire_tx.encode_not_found_frame(
        &runner.frame_buf,
        id,
        wire_tx.state_frame_cap,
    ) catch return false;
    b_r.on_stream_bytes(b_r.state_stream_id.?, nf, false, 7_200) catch return false;
    const nf_ev = (b_r.poll_event(b_ctx, 7_200) catch return false) orelse return false;
    if (nf_ev != .not_found_received or b_r.tried.contains(id) or !b_r.pending.contains(id)) {
        return false;
    }
    _ = b_r.poll_action(b_ctx, &runner.frame_buf, 7_250) catch return false;
    const req = b_r.requests.find_const(id) orelse return false;
    if (req.size != 222) return false;

    // R4: window > 5 decrements on .already_present; floor stays at 5.
    b_r.window = 7;
    b_r.submissions.insert(701, random_tx_id(rng));
    b_r.on_verdict(701, .already_present, 7_260) catch return false;
    if (b_r.window != 6) return false;
    b_r.window = v2_relay.state.initial_window;
    b_r.submissions.insert(702, random_tx_id(rng));
    b_r.on_verdict(702, .already_present, 7_270) catch return false;
    if (b_r.window != v2_relay.state.initial_window) return false;
    steps.* += 2;
    assert(b_r.window == v2_relay.state.initial_window);
    return true;
}

fn tx_dst_check_r3_r4_readmit_zero_size(runner: *Runner, rng: *Random, steps: *u32) bool {
    assert(runner.initialized);
    if (!tx_dst_handshake(runner, 8, 8_000, steps)) return false;
    const b_r = &runner.bob_relay;
    const b_ctx = v2_relay.HostContext{ .pool = &runner.bob_pool };
    // R3: One-shot readmission clears on clean session end so next stall parks again.
    b_r.on_writer_stalled(8_100) catch return false;
    if (b_r.phase != .parked) return false;
    const after = 8_100 + v2_relay.state.park_cooldown_ms;
    b_r.reopen(0, after) catch return false;
    if (!b_r.readmitted or b_r.parked_until_ms != 0) return false;
    const d_pre = wire_tx.SessionPrelude{
        .stream_kind = wire_tx.data_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = wire_tx.data_frame_cap,
        .wire_id = 301,
    };
    const s_pre = wire_tx.SessionPrelude{
        .stream_kind = wire_tx.state_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = wire_tx.state_frame_cap,
        .wire_id = 301,
    };
    _ = b_r.on_remote_stream(40, d_pre, after) catch return false;
    _ = b_r.on_remote_stream(44, s_pre, after) catch return false;
    b_r.on_stream_reset(40, v2_relay.close_neutral, after + 10) catch return false;
    if (b_r.readmitted or b_r.parked_until_ms != 0) return false;
    b_r.reopen(0, after + 20) catch return false;
    if (b_r.readmitted) return false;
    var d_pre2 = d_pre;
    var s_pre2 = s_pre;
    d_pre2.wire_id = 302;
    s_pre2.wire_id = 302;
    _ = b_r.on_remote_stream(48, d_pre2, after + 20) catch return false;
    _ = b_r.on_remote_stream(52, s_pre2, after + 20) catch return false;
    b_r.on_writer_stalled(after + 30) catch return false;
    if (b_r.phase != .parked or b_r.is_closed()) return false;

    // R4: Have(size=0) is fetched and closes with RELAY_CLOSE_10 on Tx arrival.
    if (!tx_dst_handshake(runner, 8, 9_000, steps)) return false;
    const z_id = random_tx_id(rng);
    const hz = wire_tx.encode_have_frame(
        &runner.frame_buf,
        &.{.{ .id = z_id, .size = 0 }},
        wire_tx.data_frame_cap,
    ) catch return false;
    b_r.on_stream_bytes(b_r.data_stream_id.?, hz, false, 9_100) catch return false;
    const hv = (b_r.poll_event(b_ctx, 9_100) catch return false) orelse return false;
    if (hv != .have_received or hv.have_received.queued != 1) return false;
    _ = b_r.poll_action(b_ctx, &runner.frame_buf, 9_100) catch return false;
    const tz = wire_tx.encode_tx_frame(
        &runner.frame_buf,
        z_id,
        &.{0x01},
        wire_tx.data_frame_cap,
    ) catch return false;
    b_r.on_stream_bytes(b_r.data_stream_id.?, tz, false, 9_200) catch return false;
    const ev10 = (b_r.poll_event(b_ctx, 9_200) catch return false) orelse return false;
    if (ev10 != .close_connection or ev10.close_connection.close_row != .relay_close_10) {
        return false;
    }
    steps.* += 2;
    assert(b_r.is_closed());
    return true;
}

// =============================================================================
// Suite 2: Spec 07 BPv1 Wire Frames, WantBitmap, HaveForm & Coinbase Commitment
// =============================================================================

fn eval_bpv1_wire_commit(runner: *Runner, ctx: CaseCtx) CaseResult {
    assert(ctx.suite == .bpv1_wire_commit);
    var rng = Random{ .state = ctx.seed ^ 0x0700_0003 };
    var hasher = c.hash_init("P2pRelS2BpWire01".*);
    var steps: u32 = 0;

    if (!check_bp_wire_all(runner, &rng, &hasher, &steps)) {
        return ctx.fail(.bp_wire_mismatch, @max(steps, 1), "BPv1 wire frame or bitmap mismatch");
    }
    if (!check_bp_commitment_all(runner, &rng, &hasher, &steps)) {
        return ctx.fail(.bp_commitment_violation, @max(steps, 1), "BPv1 commitment check failed");
    }
    assert(steps >= 6);
    return finish_case(&hasher, steps);
}

fn check_bp_wire_all(runner: *Runner, rng: *Random, hasher: *Hasher, steps: *u32) bool {
    assert(runner.initialized);
    const buf = &runner.frame_buf;
    if (!bp_wire.capabilities_include_bpv1(bp_wire.capability)) return false;
    if (bp_wire.capabilities_include_bpv1(@as(u64, 1) << 12)) return false;

    // 21-byte BPv1 SessionPrelude checks (kind 11 control cap 59, kind 12 data cap 2_006_286).
    const pre_c = bp_wire.SessionPrelude{
        .stream_kind = bp_wire.control_stream_kind,
        .max_frame_bytes = bp_wire.control_frame_cap,
        .wire_id = 1 + rng.below(10_000),
    };
    const enc_c = bp_wire.encode_session_prelude(buf, pre_c) catch return false;
    const dec_c = bp_wire.decode_session_prelude(enc_c) catch return false;
    if (dec_c.wire_id != pre_c.wire_id or dec_c.stream_version != 2) return false;
    if (bp_wire.encode_session_prelude(buf, .{
        .stream_kind = bp_wire.control_stream_kind,
        .max_frame_bytes = bp_wire.control_frame_cap + 1,
        .wire_id = 1,
    })) |_| return false else |_| {}

    // Want + WantBitmap + StripeDone + BlockDone + WantEnd + Part + Have + HeaderMeta.
    var bid: [32]u8 = undefined;
    rng.fill(&bid);
    var bm = bp_wire.WantBitmap.empty;
    const n_bits: u32 = 1 + rng.below(12);
    for (0..n_bits) |_| _ = bm.set(rng.below(bp_profile.w2_max_n));
    const want = bp_wire.Want{
        .want_id = 1 + rng.below(999),
        .block_id = bid,
        .stripe = 0,
        .requested = bm,
    };
    const wf = bp_wire.encode_want_frame(buf, want, bp_wire.control_frame_cap) catch return false;
    const wd = bp_wire.decode_control_frame_exact(wf, bp_wire.control_frame_cap) catch return false;
    if (wd.message.want.want_id != want.want_id or runner.fault == .corrupt_bp_wire) return false;
    if (bp_wire.decode_data_frame_exact(wf, bp_wire.data_frame_cap)) |_| return false else |_| {}
    // High bits 86/87 & empty bitmap must fail closed.
    var bad_bm = bm.bytes;
    bad_bm[10] |= 0x40;
    if (bp_wire.WantBitmap.from_bytes(bad_bm)) |_| return false else |_| {}
    if (bp_wire.WantBitmap.from_bytes(@splat(0))) |_| return false else |_| {}

    const sdf = bp_wire.encode_stripe_done_frame(buf, .{ .block_id = bid, .stripe = 0 }, 59) catch {
        return false;
    };
    const sdd = bp_wire.decode_control_frame_exact(sdf, 59) catch return false;
    if (!std.mem.eql(u8, &sdd.message.stripe_done.block_id, &bid)) return false;

    const bdf = bp_wire.encode_block_done_frame(buf, .{ .block_id = bid }, 59) catch return false;
    const bdd = bp_wire.decode_control_frame_exact(bdf, 59) catch return false;
    if (!std.mem.eql(u8, &bdd.message.block_done.block_id, &bid)) return false;

    const we_kat = [15]u8{ 0x0b, 0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1 };
    const we_msg = bp_wire.WantEnd{ .want_id = 1, .sent = 0, .reason = .unknown_block };
    const wef = bp_wire.encode_want_end_frame(buf, we_msg, bp_wire.data_frame_cap) catch {
        return false;
    };
    if (!std.mem.eql(u8, wef, &we_kat)) return false;
    if (bp_wire.WantEndReason.from_u8(3)) |_| return false else |_| {}
    steps.* += 4;
    runner.telemetry.bp_frames_checked += 5;
    hasher.update(wef);
    assert(steps.* >= 4);
    return check_bp_have_and_part_wire(runner, rng, bid, hasher, steps);
}

fn check_bp_have_and_part_wire(
    runner: *Runner,
    rng: *Random,
    bid: [32]u8,
    hasher: *Hasher,
    steps: *u32,
) bool {
    assert(runner.initialized);
    var idxs: [86]u32 = undefined;
    var n_idx: usize = 0;
    for (0..86) |i| {
        if (rng.below(3) == 0) {
            idxs[n_idx] = @intCast(i);
            n_idx += 1;
        }
    }
    if (n_idx == 0) {
        idxs[0] = 0;
        n_idx = 1;
    }
    const form = bp_wire.HaveForm.smaller(86, n_idx);
    const flags: bp_wire.HaveFlags = switch (rng.below(3)) {
        0 => .plain,
        1 => .push,
        else => .relay,
    };
    const hf = bp_wire.encode_have_frame(&runner.frame_buf, .{
        .block_id = bid,
        .flags = flags,
        .form = form,
        .indices = idxs[0..n_idx],
    }, bp_wire.data_frame_cap) catch return false;
    const hd = bp_wire.decode_data_frame_exact(hf, bp_wire.data_frame_cap) catch return false;
    if (hd.message.have.count != n_idx or hd.message.have.flags != flags) return false;
    var cur = hd.message.have.cursor();
    for (idxs[0..n_idx]) |want_i| {
        const got_i = cur.next() orelse return false;
        if (got_i != want_i or !hd.message.have.contains(want_i)) return false;
    }
    if (cur.next() != null) return false;
    // Relay-without-push flag (0x02) must fail closed.
    if (bp_wire.HaveFlags.from_bits(bp_wire.have_flag_relay) != null) return false;
    // Unassigned message types (2, 3, 7, 10, 12) must fail closed.
    for ([_]u16{ 2, 3, 7, 10, 12 }) |bad_t| {
        var hdr: [16]u8 = @splat(0);
        std.mem.writeInt(u16, hdr[0..2], bad_t, .little);
        std.mem.writeInt(u32, hdr[4..8], 8, .little);
        if (bp_wire.decode_frame_exact(&hdr, bp_wire.data_frame_cap)) |_| return false else |_| {}
    }
    mix_u32(hasher, @intCast(n_idx));
    steps.* += 1;
    runner.telemetry.bp_frames_checked += 1;
    assert(n_idx >= 1);
    return check_bp_part_wire(runner, rng, bid, steps);
}

fn check_bp_part_wire(runner: *Runner, rng: *Random, bid: [32]u8, steps: *u32) bool {
    assert(runner.initialized);
    const pay_len: usize = 64 + rng.below(256);
    rng.fill((&runner.v7_tx_buf)[0..pay_len]);
    var sibs: [3][32]u8 = undefined;
    for (&sibs) |*s| rng.fill(s);
    const pv = bp_wire.PartView{
        .block_id = bid,
        .index = 5,
        .siblings = bp_wire.HashListView.from_hashes(&sibs),
        .payload = (&runner.v7_tx_buf)[0..pay_len],
    };
    const pf = bp_wire.encode_part_frame(&runner.frame_buf, &pv, bp_wire.data_frame_cap) catch {
        return false;
    };
    const pd = bp_wire.decode_data_frame_exact(pf, bp_wire.data_frame_cap) catch return false;
    if (pd.message.part.index != 5 or pd.message.part.siblings.count() != 3) return false;
    const pfx = bp_wire.read_part_prefix(pf[8..]) catch return false;
    if (pfx.index != 5 or !std.mem.eql(u8, &pfx.block_id, &bid)) return false;
    steps.* += 1;
    runner.telemetry.bp_frames_checked += 1;
    assert(pd.message.part.payload.len == pay_len);
    return true;
}

const CbOut = struct { val: u64, script: []const u8 };

fn build_v6_coinbase(
    height: u32,
    outputs: []const CbOut,
    out: []u8,
) ?[]const u8 {
    assert(outputs.len >= 1 and out.len >= 256);
    var w = c.Writer{ .bytes = out };
    w.int(u32, 0x8000_0006) catch return null;
    w.int(u32, tx.groups[6]) catch return null;
    w.int(u32, rules.Epoch.nu7.branch()) catch return null;
    w.int(u32, 0) catch return null;
    w.int(u32, height) catch return null;
    var hbuf: [6]u8 = undefined;
    const hbytes = rules.height_script(height, &hbuf);
    const pad: usize = if (hbytes.len < 2) 2 - hbytes.len else 0;
    w.compact(1) catch return null;
    w.put(&c.zero) catch return null;
    w.int(u32, 0xffff_ffff) catch return null;
    w.compact(hbytes.len + pad) catch return null;
    w.put(hbytes) catch return null;
    for (0..pad) |_| w.int(u8, 0) catch return null;
    w.int(u32, 0xffff_ffff) catch return null;
    w.compact(outputs.len) catch return null;
    for (outputs) |o| {
        w.int(u64, o.val) catch return null;
        w.compact(o.script.len) catch return null;
        w.put(o.script) catch return null;
    }
    w.put(&.{ 0, 0, 0, 0 }) catch return null;
    const res = w.written();
    assert(res.len >= 60);
    return res;
}

fn check_bp_commitment_all(runner: *Runner, rng: *Random, hasher: *Hasher, steps: *u32) bool {
    assert(runner.initialized);
    const body_len: u64 = 100 + rng.below(50_000);
    const extra_txs: u32 = 1 + rng.below(10);
    const coding = bp_profile.derive(body_len, 1 + extra_txs) catch return false;
    var part_root: c.Hash = undefined;
    var proposer: c.Hash = undefined;
    var lcr: c.Hash = undefined;
    rng.fill(&part_root);
    rng.fill(&proposer);
    rng.fill(&lcr);
    const fields = bp_commit.CommitmentFields{
        .chain_id = bp_commit.chain_id(.regtest),
        .coding = coding,
        .part_root = part_root,
        .proposer_node = proposer,
    };
    const commit = bp_commit.commit_hash(fields);
    const script = bp_commit.commitment_script(commit);
    if (script.len != 37 or script[0] != 0x6a or script[1] != 0x23) return false;

    const good_outs = [_]CbOut{
        .{ .val = 100_000, .script = &.{0x51} },
        .{ .val = 0, .script = &script },
    };
    const cb = build_v6_coinbase(200, &good_outs, &runner.cb_buf) orelse return false;
    var after_ids: [10]digest.Ids = undefined;
    for (0..extra_txs) |i| {
        rng.fill(&after_ids[i].txid);
        rng.fill(&after_ids[i].auth);
    }
    const tpaths = bp_commit.template_paths(after_ids[0..extra_txs], &runner.path_ws) catch {
        return false;
    };
    const dec_cb = bp_commit.decode_coinbase(cb) catch return false;
    // Recompute header merkle_root & commitment from index-0 paths.
    var mroot = dec_cb.txid;
    for (tpaths.txid_siblings) |s| mroot = c.sha256d(&(mroot ++ s));
    var aroot = dec_cb.auth_digest;
    for (tpaths.auth_siblings) |s| aroot = c.digest("ZcashAuthDatHash", .{ &aroot, &s });
    const hcomm = c.digest("ZcashBlockCommit", .{ &lcr, &aroot, &c.zero });
    const hdr = block.Header{
        .raw = (&runner.frame_buf)[0..140],
        .hash = c.zero,
        .parent = c.zero,
        .merkle_root = mroot,
        .commitment = hcomm,
        .time = base_now_s,
        .bits = 0x200f_0f0f,
        .solution = &.{},
    };
    const binding = bp_commit.CoinbaseBinding{
        .coinbase = cb,
        .txid_siblings = tpaths.txid_siblings,
        .auth_siblings = tpaths.auth_siblings,
        .light_client_root = lcr,
    };
    const ok_cb = bp_commit.verify_commitment_active(.nu7, &hdr, &binding, fields) catch {
        return false;
    };
    if ((ok_cb.coinbase_height() catch return false) != 200) return false;
    if (runner.fault == .corrupt_bp_commitment) return false;
    if (!check_bp_commitment_negatives(runner, &hdr, &binding, fields, &script)) return false;
    hasher.update(&commit);
    steps.* += 3;
    runner.telemetry.bp_commitments_checked += 1;
    assert(tpaths.txid_siblings.len == bp_commit.expected_tx_path_depth(1 + extra_txs));
    return true;
}

fn check_bp_commitment_negatives(
    runner: *Runner,
    hdr: *const block.Header,
    binding: *const bp_commit.CoinbaseBinding,
    fields: bp_commit.CommitmentFields,
    script: *const [37]u8,
) bool {
    assert(script.len == 37);
    // 1. Pre-NU7 epoch rejected.
    if (bp_commit.verify_commitment_active(.nu6, hdr, binding, fields)) |_| return false else |_| {}
    // 2. Flipped proposer_node -> CommitmentHashMismatch.
    var bad_f = fields;
    bad_f.proposer_node[0] ^= 0x01;
    if (bp_commit.verify_commitment_active(.nu7, hdr, binding, bad_f)) |_| return false else |_| {}
    // 3. Flipped light_client_root -> BlockCommitmentMismatch.
    var bad_b = binding.*;
    bad_b.light_client_root[0] ^= 0x80;
    if (bp_commit.verify_commitment_active(.nu7, hdr, &bad_b, fields)) |_| return false else |_| {}
    // 4. Duplicate commitment outputs -> MultipleCommitmentOutputs.
    const dup_outs = [_]CbOut{
        .{ .val = 0, .script = script },
        .{ .val = 0, .script = script },
    };
    const dup_cb = build_v6_coinbase(200, &dup_outs, (&runner.frame_buf2)[0..512]) orelse {
        return false;
    };
    const dec_dup = bp_commit.decode_coinbase(dup_cb) catch return false;
    if (bp_commit.extract_single_commitment(&dec_dup)) |_| return false else |_| {}
    // 5. Non-zero value output ignored -> MissingCommitmentOutput.
    const nz_outs = [_]CbOut{.{ .val = 1, .script = script }};
    const nz_cb = build_v6_coinbase(200, &nz_outs, (&runner.frame_buf2)[0..512]) orelse {
        return false;
    };
    const dec_nz = bp_commit.decode_coinbase(nz_cb) catch return false;
    if (bp_commit.extract_single_commitment(&dec_nz)) |_| return false else |_| {}
    // 6. Trailing coinbase bytes rejected.
    const trail_len = binding.coinbase.len;
    @memcpy((&runner.frame_buf2)[0..trail_len], binding.coinbase);
    runner.frame_buf2[trail_len] = 0x00;
    if (bp_commit.decode_coinbase((&runner.frame_buf2)[0 .. trail_len + 1])) |_| {
        return false;
    } else |_| {}
    assert(fields.coding.tx_count >= 2);
    return true;
}

// =============================================================================
// Suite 3: Spec 07 BPv1 Paired Channels & Want Accounting DST
// =============================================================================

fn eval_bpv1_channels_wants(runner: *Runner, ctx: CaseCtx) CaseResult {
    assert(ctx.suite == .bpv1_channels_wants);
    var rng = Random{ .state = ctx.seed ^ 0x0701_0004 };
    var hasher = c.hash_init("P2pRelS3BpChWt01".*);
    var steps: u32 = 0;

    if (!check_bp_channels_dst(runner, &rng, &hasher, &steps)) {
        return ctx.fail(
            .bp_channel_violation,
            @max(steps, 1),
            "BPv1 channels DST invariant failed",
        );
    }
    if (!check_bp_wants_dst(runner, &rng, &hasher, &steps)) {
        return ctx.fail(.bp_want_invariant, @max(steps, 1), "BPv1 wants DST invariant failed");
    }
    assert(steps >= 8);
    return finish_case(&hasher, steps);
}

fn transfer_mux(src: *MuxRig, dst: *MuxRig, max_pkt: usize) bool {
    assert(max_pkt >= 64 and max_pkt <= 1_200);
    var pkt: [1_200]u8 = undefined;
    var count: u32 = 0;
    while (count < 128) : (count += 1) {
        const pn = src.pn;
        const em = (src.mux.poll_frame(pn, pkt[0..max_pkt]) catch return false) orelse break;
        src.pn += 1;
        const dec = quic_frame.decode_frame(pkt[0..em.bytes_written], .application) catch {
            return false;
        };
        dst.mux.on_frame(dec.frame) catch return false;
        src.mux.on_packet_acked(pn);
    }
    assert(count <= 128);
    return true;
}

fn sniff_bp_streams(ch: *BpChannels, mux: *quic_streams.StreamMux, now_ms: u64) bool {
    const base: u64 = if (ch.role == .client) 1 else 0;
    var seq: u64 = 0;
    while (seq < mux_slots) : (seq += 1) {
        const sid = base + seq * 4;
        if (ch.owns_stream(sid)) continue;
        const info = mux.stream_info(sid) catch continue;
        if (info.readable_bytes < 13) continue;
        const peek = mux.peek_stream(sid) catch continue;
        if (peek.len < 13 or !std.mem.eql(u8, peek[0..4], "ZKST")) continue;
        const pre = wire_v2.decode_stream_prelude(peek[0..13]) catch continue;
        if (pre.stream_kind != bp_wire.control_stream_kind and
            pre.stream_kind != bp_wire.data_stream_kind) continue;
        var prefix: [13]u8 = undefined;
        const rd = mux.read_stream(sid, &prefix) catch return false;
        if (rd.bytes != 13) return false;
        ch.accept(sid, &prefix, now_ms) catch return false;
    }
    assert(seq == mux_slots);
    assert(ch.phase != .uninitialized);
    return true;
}

fn pump_bp_pair(runner: *Runner, now_ms: u64, mtu: usize, rounds: usize) bool {
    assert(rounds >= 1 and rounds <= 16);
    for (0..rounds) |_| {
        runner.ch_a.pump(&runner.mux_a.mux, now_ms) catch return false;
        if (!transfer_mux(&runner.mux_a, &runner.mux_b, mtu)) return false;
        if (!sniff_bp_streams(&runner.ch_b, &runner.mux_b.mux, now_ms)) return false;
        runner.ch_b.pump(&runner.mux_b.mux, now_ms) catch return false;
        if (!transfer_mux(&runner.mux_b, &runner.mux_a, mtu)) return false;
        if (!sniff_bp_streams(&runner.ch_a, &runner.mux_a.mux, now_ms)) return false;
    }
    assert(mtu >= 64);
    return true;
}

fn check_bp_channels_dst(runner: *Runner, rng: *Random, hasher: *Hasher, steps: *u32) bool {
    assert(runner.initialized);
    const ch_a = &runner.ch_a;
    const ch_b = &runner.ch_b;
    const mux_a = &runner.mux_a;
    const mux_b = &runner.mux_b;
    const id_lo: [32]u8 = @splat(0x11);
    const id_hi: [32]u8 = @splat(0x22);
    const client_wins = rng.below(2) == 0;
    const cli_id = if (client_wins) id_lo else id_hi;
    const srv_id = if (client_wins) id_hi else id_lo;
    if (!mux_a.init(.client, 16_384) or !mux_b.init(.server, 16_384)) return false;
    ch_a.init(.{
        .role = .client,
        .local_node_id = cli_id,
        .remote_node_id = srv_id,
    }, 100) catch return false;
    ch_b.init(.{
        .role = .server,
        .local_node_id = srv_id,
        .remote_node_id = cli_id,
    }, 100) catch return false;

    const mtu: usize = 128 + rng.below(512);
    if (!pump_bp_pair(runner, 100, mtu, 4)) return false;
    if (!ch_a.is_active() or !ch_b.is_active()) return false;
    if (ch_a.stats().collision_winner != client_wins) return false;
    if (ch_b.stats().collision_winner == client_wins) return false;
    if (runner.fault == .corrupt_bp_channel) return false;

    var bid: [32]u8 = undefined;
    rng.fill(&bid);
    var bm = bp_wire.WantBitmap.empty;
    _ = bm.set(0);
    _ = bm.set(2);
    ch_a.send_want(.{ .want_id = 7, .block_id = bid, .stripe = 0, .requested = bm }) catch {
        return false;
    };
    ch_b.send_want_end(.{ .want_id = 7, .sent = 0, .reason = .served }) catch return false;
    if (!pump_bp_pair(runner, 120, mtu, 3)) return false;
    const got_w = ch_b.next_control() orelse return false;
    if (got_w != .want or got_w.want.want_id != 7) return false;
    ch_b.consume_control();
    const got_we = ch_a.next_data() orelse return false;
    if (got_we != .want_end or got_we.want_end.want_id != 7) return false;
    ch_a.consume_data();

    const gen_before = ch_a.generation;
    const c_sid = ch_a.control_stream_id.?;
    mux_a.mux.reset_stream(c_sid, 0) catch return false;
    if (!pump_bp_pair(runner, 150, mtu, 3)) return false;
    if (ch_a.is_active() or ch_b.is_active()) return false;
    if (!pump_bp_pair(runner, 450, mtu, 4)) return false;
    if (!ch_a.is_active() or !ch_b.is_active()) return false;
    if (ch_a.generation != gen_before + 1) return false;

    ch_a.close_local();
    ch_b.close_local();
    if (!ch_a.is_closed() or !ch_b.is_closed()) return false;
    mix_u64(hasher, ch_a.generation);
    steps.* += 4;
    assert(ch_a.is_closed());
    return true;
}

fn check_bp_wants_dst(runner: *Runner, rng: *Random, hasher: *Hasher, steps: *u32) bool {
    assert(runner.initialized);
    const cli = &runner.wants_cli;
    const srv = &runner.wants_srv;
    cli.init();
    srv.init();
    const coding = bp_profile.derive(100_000, 12) catch return false;
    var bid: [32]u8 = undefined;
    rng.fill(&bid);
    var now_ms: u64 = 10_000;

    // Issue 6 disjoint Wants across slots, verify push-before-Want attribution & WantEnd bounds.
    var issued: [6]bp_wire.Want = undefined;
    var n_issued: usize = 0;
    var next_slot: u32 = 0;
    while (n_issued < 6 and next_slot + 2 <= coding.n) : (n_issued += 1) {
        var bm = bp_wire.WantBitmap.empty;
        _ = bm.set(next_slot);
        _ = bm.set(next_slot + 1);
        next_slot += 2;
        const w = cli.reserve(bid, coding, 0, bm, now_ms) catch return false;
        srv.admit(w, coding, false) catch return false;
        issued[n_issued] = w;
        if (cli.pending() != n_issued + 1 or srv.pending() != n_issued + 1) return false;
        now_ms += 10;
        steps.* += 1;
    }
    // Overlapping Want and duplicate WantId must fail closed on both Client & Server.
    if (cli.reserve(bid, coding, 0, issued[0].requested, now_ms)) |_| return false else |_| {}
    if (srv.admit(issued[0], coding, false)) |_| return false else |_| {}
    // Push-before-Want attribution: pushed=true MUST NOT consume the live Want slot!
    cli.attribute(bid, 0, true) catch return false;
    // Now non-pushed part 0 succeeds once, and second non-pushed part 0 fails with DuplicatePart.
    cli.attribute(bid, 0, false) catch return false;
    if (cli.attribute(bid, 0, false)) |_| return false else |_| {}
    // Unrequested slot fails with UnwantedPart.
    if (cli.attribute(bid, coding.n - 1, false)) |_| return false else |_| {}
    // WantEnd with sent < attributed (0 < 1) must fail closed.
    if (cli.finish(.{ .want_id = issued[0].want_id, .sent = 0, .reason = .served })) |_| {
        return false;
    } else |_| {}
    if (runner.fault == .corrupt_bp_want) return false;
    if (!check_bp_wants_drain(runner, rng, bid, n_issued, steps)) return false;
    if (!check_bp_pull_window_r7(runner, rng, steps)) return false;
    mix_u32(hasher, @intCast(n_issued));
    assert(cli.pending() == 0 and srv.pending() == 0);
    return true;
}

fn check_bp_pull_window_r7(runner: *Runner, rng: *Random, steps: *u32) bool {
    assert(runner.initialized);
    const cli = &runner.wants_cli;
    cli.init();
    const coding = bp_profile.derive(1_200_000, 12) catch return false;
    var bid: [32]u8 = undefined;
    rng.fill(&bid);
    var bm65 = bp_wire.WantBitmap.empty;
    for (0..65) |s| _ = bm65.set(@intCast(s));
    if (cli.reserve(bid, coding, 0, bm65, 20_000)) |_| return false else |_| {}

    var bm40 = bp_wire.WantBitmap.empty;
    for (0..40) |s| _ = bm40.set(@intCast(s));
    var bm24 = bp_wire.WantBitmap.empty;
    for (40..64) |s| _ = bm24.set(@intCast(s));
    const w1 = cli.reserve(bid, coding, 0, bm40, 20_000) catch return false;
    const w2 = cli.reserve(bid, coding, 0, bm24, 20_010) catch return false;
    if (cli.outstanding_parts() != 64 or cli.stall_duration_ms() < 32_000) return false;

    var bm1 = bp_wire.WantBitmap.empty;
    _ = bm1.set(64);
    if (cli.reserve(bid, coding, 0, bm1, 20_020)) |_| return false else |_| {}
    cli.attribute(bid, 0, false) catch return false;
    if (cli.outstanding_parts() != 63) return false;
    const w3 = cli.reserve(bid, coding, 0, bm1, 20_030) catch return false;
    if (cli.outstanding_parts() != 64) return false;

    cli.finish(.{ .want_id = w1.want_id, .sent = 1, .reason = .served }) catch return false;
    cli.finish(.{ .want_id = w2.want_id, .sent = 0, .reason = .served }) catch return false;
    cli.finish(.{ .want_id = w3.want_id, .sent = 0, .reason = .served }) catch return false;
    steps.* += 2;
    assert(cli.pending() == 0 and cli.outstanding_parts() == 0);
    return true;
}

fn check_bp_wants_drain(
    runner: *Runner,
    rng: *Random,
    bid: [32]u8,
    n_issued: usize,
    steps: *u32,
) bool {
    assert(n_issued >= 1);
    const cli = &runner.wants_cli;
    const srv = &runner.wants_srv;
    for (0..n_issued) |i| {
        const req = srv.front() orelse return false;
        var sent_cnt: u16 = 0;
        while (req.next()) |slot| {
            if (i == 0 and slot == 0) {
                req.sent_one();
                sent_cnt += 1;
            } else if (rng.below(2) == 0) {
                cli.attribute(bid, slot, false) catch return false;
                req.sent_one();
                sent_cnt += 1;
            }
        }
        const we = req.end();
        if (we.sent != sent_cnt) return false;
        cli.finish(we) catch return false;
        srv.pop();
        runner.telemetry.bp_wants_completed += 1;
        steps.* += 1;
    }
    var bm_one = bp_wire.WantBitmap.empty;
    _ = bm_one.set(0);
    const w_unk = bp_wire.Want{
        .want_id = 900,
        .block_id = c.zero,
        .stripe = 0,
        .requested = bm_one,
    };
    srv.admit(w_unk, null, false) catch return false;
    const u_req = srv.front() orelse return false;
    if (u_req.end().reason != .unknown_block or u_req.end().sent != 0) return false;
    srv.pop();
    const w_ret = bp_wire.Want{
        .want_id = 901,
        .block_id = c.zero,
        .stripe = 0,
        .requested = bm_one,
    };
    srv.admit(w_ret, null, true) catch return false;
    const r_req = srv.front() orelse return false;
    if (r_req.end().reason != .retired or r_req.end().sent != 0) return false;
    srv.pop();
    assert(cli.pending() == 0 and srv.pending() == 0);
    return cli.pending() == 0 and srv.pending() == 0;
}

// =============================================================================
// Suite 4: Spec 07 BPv1 Seeds, Route, Peer Views & Real Mesh Recovery/Fallback
// =============================================================================

fn eval_bpv1_mesh_route(runner: *Runner, ctx: CaseCtx) CaseResult {
    assert(ctx.suite == .bpv1_mesh_route);
    var rng = Random{ .state = ctx.seed ^ 0x0702_0005 };
    var hasher = c.hash_init("P2pRelS4BpMesh01".*);
    var steps: u32 = 0;

    if (!check_bp_seeds_dst(runner, &rng, &hasher, &steps)) {
        return ctx.fail(.bp_seed_plan_violation, @max(steps, 1), "BPv1 seed plan invariant failed");
    }
    if (!check_bp_route_views_dst(runner, &rng, &hasher, &steps)) {
        return ctx.fail(
            .bp_mesh_route_violation,
            @max(steps, 1),
            "route or peer view check failed",
        );
    }
    if (!check_bp_mesh_real_block(runner, &rng, &hasher, &steps)) {
        return ctx.fail(
            .bp_mesh_route_violation,
            @max(steps, 1),
            "real Mesh block lifecycle failed",
        );
    }
    if (!check_bp_session_r5_r6_r8_r9(runner, &rng, &hasher, &steps)) {
        return ctx.fail(
            .bp_mesh_route_violation,
            @max(steps, 1),
            "BPv1 R5/R6/R8/R9 session compliance failed",
        );
    }
    assert(steps >= 8);
    return finish_case(&hasher, steps);
}

fn check_bp_seeds_dst(runner: *Runner, rng: *Random, hasher: *Hasher, steps: *u32) bool {
    assert(runner.initialized);
    const n_peers: usize = 2 + rng.below(15);
    var peers: [16][32]u8 = undefined;
    var perm: [16][32]u8 = undefined;
    for (0..n_peers) |i| {
        rng.fill(&peers[i]);
        peers[i][0] = @intCast(i + 1);
        perm[n_peers - 1 - i] = peers[i];
    }
    var bid: [32]u8 = undefined;
    rng.fill(&bid);
    const body_len: u64 = 10_000 + rng.below(500_000);
    const coding = bp_profile.derive(body_len, 16) catch return false;
    runner.seed_plan_a.init(coding, bid, peers[0..n_peers]) catch return false;
    runner.seed_plan_b.init(coding, bid, perm[0..n_peers]) catch return false;

    // 1. Permutation invariance: reversed peer slice gets identical per-NodeId actions!
    for (0..n_peers) |i| {
        const rev = n_peers - 1 - i;
        for (0..coding.n) |p| {
            const act_a = runner.seed_plan_a.action(@intCast(i), @intCast(p));
            const act_b = runner.seed_plan_b.action(@intCast(rev), @intCast(p));
            if (act_a != act_b or runner.fault == .corrupt_bp_seed_plan) return false;
        }
        const ps = runner.seed_plan_a.peer_stats(@intCast(i));
        if (ps.relay > coding.n - coding.k) return false;
    }
    // 2. Deal-2 single-neighbor-loss cover: losing ANY peer leaves >= k distinct seed parts.
    for (0..n_peers) |lost| {
        var covered: u128 = 0;
        for (0..n_peers) |p| {
            if (p == lost) continue;
            for (0..coding.n) |part| {
                const a = runner.seed_plan_a.action(@intCast(p), @intCast(part));
                if (a == .relay or a == .cover) covered |= (@as(u128, 1) << @intCast(part));
            }
        }
        if (@popCount(covered) < coding.k) return false;
    }
    // 3. Reject duplicate peers.
    peers[1] = peers[0];
    if (runner.seed_plan_b.init(coding, bid, peers[0..2])) |_| return false else |_| {}
    mix_u32(hasher, @intCast(n_peers));
    mix_u32(hasher, coding.n);
    steps.* += 3;
    assert(runner.seed_plan_a.relay_cap <= coding.n - coding.k);
    return true;
}

fn check_bp_route_views_dst(runner: *Runner, rng: *Random, hasher: *Hasher, steps: *u32) bool {
    assert(runner.initialized);
    const route = &runner.bp_route;
    const views = &runner.bp_views;
    route.init(4_096, 1_000);
    views.clear();

    // Multi-peer Route DST: disjoint pulls, push credit sharing, stall round, disconnect release.
    const k: u32 = 4;
    const n: u32 = 6;
    const all_n = p2p.bp_mesh.all(n);
    route.expect_push(0, p2p.bp_mesh.mask(0), 1_000);
    const p1 = route.select(1, k, 0, all_n);
    if (@popCount(p1) != 2 or (p1 & p2p.bp_mesh.mask(0)) != 0) return false;
    route.reserve(1, 10, p1, 1_000);
    const p2 = route.select(2, k, 0, all_n);
    if (@popCount(p2) != 1 or (p2 & (p1 | p2p.bp_mesh.mask(0))) != 0) return false;
    route.reserve(2, 11, p2, 1_000);
    // All k=4 parts now committed across peers 0,1,2 -> peer 3 gets 0!
    if (route.select(3, k, 0, all_n) != 0) return false;
    if (runner.fault == .corrupt_bp_mesh_route) return false;
    // Disconnect peer 1 -> its 2 pull slots immediately become available to peer 3!
    route.release(1);
    const p3 = route.select(3, k, 0, all_n);
    if (@popCount(p3) != 2) return false;
    // Advance past stall interval -> repair round increments monotonically.
    const wake = route.next_wake();
    route.advance(wake);
    if (route.round == 0) return false;

    if (!check_bp_views_r9(views, rng)) return false;
    mix_u32(hasher, route.round);
    steps.* += 4;
    assert(views.count >= 2);
    return true;
}

fn check_bp_views_r9(views: *BpViews, rng: *Random) bool {
    assert(views.count == 0);
    // R9: Shared 344-unit dropped-metadata allowance (+86/height) and top <= height+32 retired.
    var bid: c.Hash = undefined;
    rng.fill(&bid);
    var bid2: c.Hash = undefined;
    rng.fill(&bid2);
    if (views.dropped_parts_allowance != 344 or views.dropped_indices_allowance != 344) {
        return false;
    }
    if (views.charge_dropped(bid, 1, 0)) |_| return false else |_| {}
    views.mark_dropped(bid);
    views.mark_dropped(bid2);
    views.charge_dropped(bid, 200, 180) catch return false;
    views.charge_dropped(bid2, 144, 164) catch return false;
    if (views.charge_dropped(bid, 1, 0)) |_| return false else |_| {}
    if (views.charge_dropped(bid2, 0, 1)) |_| return false else |_| {}
    views.advance_top(10);
    if (views.dropped_parts_allowance != 344 or views.dropped_indices_allowance != 344) {
        return false;
    }
    views.charge_dropped(bid, 300, 300) catch return false;
    views.advance_top(11);
    if (views.dropped_parts_allowance != 130 or views.dropped_indices_allowance != 130) {
        return false;
    }
    const v_ret = views.ensure(bid);
    v_ret.header_received = true;
    v_ret.announces = p2p.bp_mesh.mask(0) | p2p.bp_mesh.mask(1);
    v_ret.received = p2p.bp_mesh.mask(0);
    views.retire(bid, 11, 10);
    if (!(views.charge_retired(bid, 8, 9) catch return false)) return false;
    if (views.charge_retired(bid, 1, 0)) |_| return false else |_| {}
    views.advance_top(43);
    if (views.find_retired(bid) == null) return false;
    views.advance_top(44);
    if (views.find_retired(bid) != null or !views.is_dropped(bid)) return false;

    const v2 = views.ensure(bid2);
    v2.header_sent = true;
    v2.done(0, null) catch return false;
    if (v2.done(0, null)) |_| return false else |_| {}
    if (v2.may_send() != 0) return false;
    v2.done(null, null) catch return false;
    if (v2.done(null, null)) |_| return false else |_| {}
    assert(views.count >= 2);
    return true;
}

fn check_bp_mesh_real_block(runner: *Runner, rng: *Random, hasher: *Hasher, steps: *u32) bool {
    assert(runner.initialized);
    const node_a = &runner.node_a;
    const node_b = &runner.node_b;
    const pub_a = &runner.proposer_pub;
    const mesh_b = &runner.follower_mesh;
    if (!runner.ensure_prefix()) return false;
    if (!runner.load_prefix(node_a, 0x21, 0xA001)) return false;
    if (!runner.load_prefix(node_b, 0x22, 0xB002)) return false;

    const prop_id: c.Hash = @splat(0x21);
    const foll_id: c.Hash = @splat(0x22);
    pub_a.init(prop_id);
    node_a.owner.template_source = pub_a.template_source();
    mesh_b.init(foll_id);
    mesh_b.attach(0, prop_id) catch return false;
    if (mesh_b.attach(1, prop_id)) |_| return false else |_| {}

    if (!submit_multipart_v7(runner, node_a)) return false;
    _ = node_a.owner.generate(1, base_now_s + 10) catch return false;
    const slot = pub_a.current(&node_a.host.head) orelse return false;
    const parts = &slot.parts;
    if (parts.coding.k < 3 or parts.coding.n < 4) return false;

    var meta = slot.metadata() catch return false;
    const m_enc = bp_wire.encode_header_meta_frame(
        &runner.frame_buf,
        &meta,
        bp_wire.data_frame_cap,
    ) catch return false;
    const m_dec = bp_wire.decode_data_frame_exact(m_enc, bp_wire.data_frame_cap) catch return false;
    var st = p2p.bp_mesh.Stats{};
    const adm = mesh_b.admit(
        &node_b.owner,
        &m_dec.message.header_meta,
        10_000,
        base_now_s + 10,
        true,
        &st,
    ) catch return false;
    if (adm != .admitted) return false;
    // R5: malformed coding for already-admitted (.known) block MUST fail closed!
    var bad_known = m_dec.message.header_meta;
    bad_known.coding.codec_id = 99;
    if (mesh_b.admit(&node_b.owner, &bad_known, 10_005, base_now_s + 10, true, &st)) |_| {
        return false;
    } else |_| {}
    if (!check_bp_mesh_recover_and_empty(runner, slot, &st)) return false;
    runner.telemetry.bp_blocks_recovered += 1;
    const chain_b = &node_b.host.head.chain;
    const cat_b = &node_b.host.catalog;
    hasher.update(&chain_b.tip);
    mix_u64(hasher, rng.next());
    steps.* += 4;
    assert(cat_b.height == prefix_height + 2);
    return true;
}

fn check_bp_mesh_recover_and_empty(
    runner: *Runner,
    slot: *const BpBlock,
    st: *p2p.bp_mesh.Stats,
) bool {
    const node_a = &runner.node_a;
    const node_b = &runner.node_b;
    const pub_a = &runner.proposer_pub;
    const mesh_b = &runner.follower_mesh;
    assert(mesh_b.pending() != null);
    const deliv = [_]u32{ 0, 1, 3 };
    for (deliv, 0..) |idx, k| {
        const part = slot.part(idx, &runner.bp_proof) catch return false;
        const res = mesh_b.receive(
            &node_b.owner,
            &part,
            10_020 + k * 10,
            base_now_s + 10,
            st,
        ) catch return false;
        if (k < 2 and res != .admitted) return false;
        if (k == 2 and res != .accepted) return false;
    }
    if (st.accepted != 1 or st.recovered != 1) return false;
    const chain_a = &node_a.host.head.chain;
    const chain_b = &node_b.host.head.chain;
    if (!std.mem.eql(u8, &chain_a.tip, &chain_b.tip)) return false;
    _ = node_a.owner.generate(1, base_now_s + 20) catch return false;
    const slot2 = pub_a.current(&node_a.host.head) orelse return false;
    var meta2 = slot2.metadata() catch return false;
    const adm2 = mesh_b.admit(
        &node_b.owner,
        &meta2,
        11_000,
        base_now_s + 20,
        true,
        st,
    ) catch return false;
    if (adm2 != .accepted or mesh_b.pending() != null) return false;
    mesh_b.detach(0);
    assert(mesh_b.peers[0] == null);
    return mesh_b.peers[0] == null;
}

fn submit_multipart_v7(runner: *Runner, box: *TrialNodeBox) bool {
    const id = box.owner.lookup.block_entry(1, 0).?.txid;
    const coin = box.host.index.lookup(index.outpoint(id, 0), false) catch return false;
    assert(coin.coinbase and coin.amount > 1_000_000);
    const one = [_]u8{ 0x4d, 0x00, 0x02 } ++ ([_]u8{0x42} ** 512) ++ [_]u8{0x75};
    const script = one ** 18;
    const raw = v7_fix.build_v7_tx(&runner.v7_tx_buf, .{
        .leg_in = &.{.{ .hash = id, .index = 0, .script_sig = &script }},
        .leg_out = &.{.{ .value = @intCast(coin.amount - 1_000_000), .script = &.{0x51} }},
        .delta_t = 1_000_000,
        .delta_fee = -1_000_000,
    }) catch return false;
    _ = box.owner.submit(raw, base_now_s) catch return false;
    assert(box.owner.pending.pool.count == 1);
    return true;
}

fn check_bp_session_r5_r6_r8_r9(
    runner: *Runner,
    rng: *Random,
    hasher: *Hasher,
    steps: *u32,
) bool {
    assert(runner.initialized);
    if (!check_bp_early_control_r6(rng, steps)) return false;
    if (!check_bp_session_dup_meta_and_stall(runner, rng, steps)) return false;
    mix_u64(hasher, rng.next());
    assert(steps.* >= 2);
    return true;
}

fn check_bp_early_control_r6(rng: *Random, steps: *u32) bool {
    var buf: BpEarlyControlBuffer = .{};
    buf.clear();
    assert(buf.len == 0);
    // Push 64 early StripeDones, then 65th evicts oldest StripeDone.
    var first_id: c.Hash = undefined;
    rng.fill(&first_id);
    buf.push_stripe_done(first_id, 0);
    var second_id: c.Hash = undefined;
    rng.fill(&second_id);
    buf.push_stripe_done(second_id, 0);
    for (2..64) |_| {
        var id: c.Hash = undefined;
        rng.fill(&id);
        buf.push_stripe_done(id, 0);
    }
    var extra_id: c.Hash = undefined;
    rng.fill(&extra_id);
    buf.push_stripe_done(extra_id, 0);
    if (buf.len != 64 or buf.take_next(first_id) != null) return false;
    // BlockDone replaces its block's held StripeDones.
    buf.push_block_done(second_id);
    const bd = buf.take_next(second_id) orelse return false;
    if (bd.stripe != null or buf.take_next(second_id) != null) return false;
    // When full of 64 BlockDones, new StripeDone drops and new BlockDone replaces oldest.
    buf.clear();
    var old_bd: c.Hash = undefined;
    rng.fill(&old_bd);
    buf.push_block_done(old_bd);
    for (1..64) |_| {
        var id: c.Hash = undefined;
        rng.fill(&id);
        buf.push_block_done(id);
    }
    var drop_sd: c.Hash = undefined;
    rng.fill(&drop_sd);
    buf.push_stripe_done(drop_sd, 0);
    if (buf.len != 64 or buf.take_next(drop_sd) != null) return false;
    var new_bd: c.Hash = undefined;
    rng.fill(&new_bd);
    buf.push_block_done(new_bd);
    if (buf.len != 64 or buf.take_next(old_bd) != null or buf.take_next(new_bd) == null) {
        return false;
    }
    steps.* += 2;
    assert(buf.len == 63);
    return true;
}

fn check_bp_session_dup_meta_and_stall(runner: *Runner, rng: *Random, steps: *u32) bool {
    const node_a = &runner.node_a;
    const node_b = &runner.node_b;
    const pub_a = &runner.proposer_pub;
    const mesh_b = &runner.follower_mesh;
    const sess = &runner.bp_session;
    const ch_b = &runner.ch_b;
    const mux_a = &runner.mux_a;
    const mux_b = &runner.mux_b;
    const local_id: c.Hash = @splat(0x41);
    const remote_id: c.Hash = @splat(0x42);
    if (!runner.ensure_prefix()) return false;
    if (!runner.load_prefix(node_a, 0x42, 0xD001)) return false;
    if (!runner.load_prefix(node_b, 0x41, 0xD002)) return false;
    pub_a.init(remote_id);
    node_a.owner.template_source = pub_a.template_source();
    mesh_b.init(local_id);
    sess.init(mesh_b, 0, .{
        .role = .client,
        .local_node_id = local_id,
        .remote_node_id = remote_id,
    }, 3_000) catch return false;
    if (!mux_a.init(.client, 16_384) or !mux_b.init(.server, 16_384)) return false;
    ch_b.init(.{
        .role = .server,
        .local_node_id = remote_id,
        .remote_node_id = local_id,
    }, 3_000) catch return false;
    if (!pump_session_pair(sess, &node_b.owner, ch_b, mux_a, mux_b, 3_000)) return false;

    // R6+R5 live on Session: early StripeDone(0) before HeaderMeta replays; 2nd HeaderMeta rejects!
    if (!submit_multipart_v7(runner, node_a)) return false;
    _ = node_a.owner.generate(1, base_now_s + 30) catch return false;
    const slot = pub_a.current(&node_a.host.head) orelse return false;
    var meta = slot.metadata() catch return false;
    ch_b.send_stripe_done(.{ .block_id = slot.id, .stripe = 0 }) catch return false;
    if (!pump_session_pair(sess, &node_b.owner, ch_b, mux_a, mux_b, 3_050)) return false;
    if (sess.early_control.len != 1) return false;
    ch_b.send_header_meta(&meta) catch return false;
    if (!pump_session_pair(sess, &node_b.owner, ch_b, mux_a, mux_b, 3_100)) return false;
    const v = sess.views.find(slot.id) orelse return false;
    if (!v.header_received or !v.stripe_done or sess.early_control.len != 0) return false;

    // R5: duplicate HeaderMeta on the same session fails with DuplicateHeaderMeta!
    ch_b.send_header_meta(&meta) catch return false;
    ch_b.pump(&mux_b.mux, 3_300) catch return false;
    if (!transfer_mux(mux_b, mux_a, 512)) return false;
    var got_dup = false;
    for (0..4) |_| {
        sess.pump(&node_b.owner, &mux_a.mux, 3_300, base_now_s + 30, true) catch |err| {
            if (err != error.DuplicateHeaderMeta) return false;
            got_dup = true;
            break;
        };
    }
    if (!got_dup) return false;
    if (!check_bp_session_two_strike_r8(sess, slot)) return false;

    sess.close();
    ch_b.close_local();
    _ = rng.next();
    steps.* += 4;
    assert(mesh_b.peers[0] == null);
    return true;
}

fn check_bp_session_two_strike_r8(sess: *BpSession, slot: *const BpBlock) bool {
    const parts = &slot.parts;
    assert(sess.stall_strikes == 0);
    // R8: two-strike stall policy (strike 1 pauses pulls 30 s; strike 2 closes).
    sess.client.init();
    var bm = bp_wire.WantBitmap.empty;
    _ = bm.set(0);
    _ = sess.client.reserve(slot.id, parts.coding, 0, bm, 10_000) catch return false;
    sess.stall_since_ms = 10_000;
    const dl1 = sess.stall_deadline_ms() orelse return false;
    if (dl1 < 42_000 or sess.check_stall(dl1 - 1)) return false;
    if (sess.check_stall(dl1)) return false;
    if (sess.stall_strikes != 1 or sess.pull_paused_until_ms != dl1 + 30_000) return false;
    if (sess.check_stall(dl1 + 1)) return false;
    const dl2 = sess.stall_deadline_ms() orelse return false;
    if (!sess.check_stall(dl2) or sess.stall_strikes != 2) return false;
    assert(sess.stall_strikes == 2);
    return true;
}

fn pump_session_pair(
    sess: *BpSession,
    owner: *service.Trial,
    ch_b: *BpChannels,
    mux_a: *MuxRig,
    mux_b: *MuxRig,
    now_ms: u64,
) bool {
    assert(now_ms > 0);
    const pipe = &sess.pipe;
    for (0..4) |_| {
        sess.pump(owner, &mux_a.mux, now_ms, base_now_s + 30, true) catch return false;
        if (!transfer_mux(mux_a, mux_b, 512)) return false;
        if (!sniff_bp_streams(ch_b, &mux_b.mux, now_ms)) return false;
        ch_b.pump(&mux_b.mux, now_ms) catch return false;
        if (!transfer_mux(mux_b, mux_a, 512)) return false;
        if (!sniff_bp_streams(pipe, &mux_a.mux, now_ms)) return false;
    }
    assert(pipe.is_active() and ch_b.is_active());
    return pipe.is_active() and ch_b.is_active();
}

// =============================================================================
// Suite 5: Spec 09 Implemented Dual-Stack & Node Integration Invariants
// =============================================================================

fn eval_dual_stack_integration(runner: *Runner, ctx: CaseCtx) CaseResult {
    assert(ctx.suite == .dual_stack_integration);
    var rng = Random{ .state = ctx.seed ^ 0x0900_0006 };
    var hasher = c.hash_init("P2pRelS5Dual0001".*);
    var steps: u32 = 0;

    if (!check_sniffer_and_stream_isolation(runner, &rng, &hasher, &steps)) {
        return ctx.fail(.dual_stack_violation, @max(steps, 1), "PreludeSniffer isolation failed");
    }
    if (!check_legacy_v2_owner_and_bp_grace(runner, &rng, &hasher, &steps)) {
        return ctx.fail(.dual_stack_violation, @max(steps, 1), "dual-stack owner or grace failed");
    }
    assert(steps >= 5);
    return finish_case(&hasher, steps);
}

fn check_stream_kind_classes() bool {
    const cls = p2p.v2_relay_link.classify_stream_kind;
    assert(p2p.peer_discovery.service_p2p_v2 == (@as(u64, 1) << 24));
    const ok = cls(0) == .control and cls(5) == .sync and cls(6) == .sync and
        cls(9) == .tx_relay and cls(10) == .tx_relay and cls(11) == .other and cls(12) == .other;
    assert(cls(9) == .tx_relay);
    return ok;
}

fn check_sniffer_and_stream_isolation(
    runner: *Runner,
    rng: *Random,
    hasher: *Hasher,
    steps: *u32,
) bool {
    assert(runner.initialized);
    if (!check_stream_kind_classes()) return false;

    if (!runner.mux_b.init(.server, 16_384)) return false;
    runner.sniffer.clear();
    const wid: u64 = 1 + rng.next();
    var pre_tx: [21]u8 = undefined;
    _ = wire_tx.encode_session_prelude(&pre_tx, .{
        .stream_kind = wire_tx.data_stream_kind,
        .stream_version = 1,
        .max_frame_bytes = wire_tx.data_frame_cap,
        .wire_id = if (wid == 0) 1 else wid,
    }) catch return false;
    var pre_bp: [21]u8 = undefined;
    _ = bp_wire.encode_session_prelude(&pre_bp, .{
        .stream_kind = bp_wire.control_stream_kind,
        .max_frame_bytes = bp_wire.control_frame_cap,
        .wire_id = if (wid == 0) 1 else wid,
    }) catch return false;

    // Feed both kind 9 (tx-relay) and kind 11 (BPv1) into one StreamMux; verify 13-byte sniffer!
    runner.mux_b.mux.on_frame(.{ .stream = .{
        .stream_id = 4,
        .offset = 0,
        .fin = false,
        .data = &pre_tx,
    } }) catch return false;
    runner.mux_b.mux.on_frame(.{ .stream = .{
        .stream_id = 8,
        .offset = 0,
        .fin = false,
        .data = &pre_bp,
    } }) catch return false;
    if (!runner.sniffer.add(4, 1_000) or !runner.sniffer.add(8, 1_000)) return false;
    var bytes_read: u64 = 0;
    const o1 = runner.sniffer.poll_one(&runner.mux_b.mux, 1_010, 3_000, &bytes_read) catch {
        return false;
    };
    if (o1 != .relay_handoff or o1.relay_handoff.stream_id != 4) return false;
    const o2 = runner.sniffer.poll_one(&runner.mux_b.mux, 1_010, 3_000, &bytes_read) catch {
        return false;
    };
    if (o2 != .exchange_stream or o2.exchange_stream.stream_id != 8) return false;
    // Trailing 8-byte wire_id on BOTH streams MUST remain untouched in StreamMux!
    var tail1: [8]u8 = undefined;
    var tail2: [8]u8 = undefined;
    const rd1 = runner.mux_b.mux.read_stream(4, &tail1) catch return false;
    const rd2 = runner.mux_b.mux.read_stream(8, &tail2) catch return false;
    if (rd1.bytes != 8 or rd2.bytes != 8) return false;
    if (!std.mem.eql(u8, &tail1, pre_tx[13..21]) or !std.mem.eql(u8, &tail2, pre_bp[13..21])) {
        return false;
    }
    if (runner.fault == .corrupt_dual_stack) return false;
    mix_u64(hasher, bytes_read);
    steps.* += 3;
    runner.telemetry.dual_stack_checks += 1;
    assert(runner.sniffer.active_count == 0);
    return true;
}

fn check_legacy_v2_owner_and_bp_grace(
    runner: *Runner,
    rng: *Random,
    hasher: *Hasher,
    steps: *u32,
) bool {
    assert(runner.initialized);
    const box = &runner.node_a;
    const mesh_b = &runner.follower_mesh;
    const sess = &runner.bp_session;
    const pipe = &sess.pipe;
    const ch_b = &runner.ch_b;
    const mux_a = &runner.mux_a;
    const mux_b = &runner.mux_b;
    if (!runner.ensure_prefix()) return false;
    if (!runner.load_prefix(box, 0x31, 0xC003)) return false;

    runner.legacy_drv.init(&box.owner, .serve, 12345, 8233);
    const clk = p2p.driver.Clock{ .ms = 1_000, .seconds = base_now_s };
    const v_msg = runner.legacy_drv.start(clk, &runner.legacy_buf) catch return false;
    if (!std.mem.eql(u8, v_msg.command, "version")) return false;
    runner.relay_adapter.init(.{ .role = .initiator, .wire_id = 55 }, 1_000) catch return false;
    if (!runner.relay_adapter.is_enabled() or runner.relay_adapter.is_closed()) return false;
    runner.relay_adapter.close_local();
    if (!runner.relay_adapter.is_closed()) return false;

    const local_id: c.Hash = @splat(0x31);
    const remote_id: c.Hash = @splat(0x32);
    mesh_b.init(local_id);
    box.owner.template_source = mesh_b.publisher.template_source();
    _ = box.owner.generate(1, base_now_s + 15) catch return false;
    sess.init(mesh_b, 0, .{
        .role = .client,
        .local_node_id = local_id,
        .remote_node_id = remote_id,
    }, 2_000) catch return false;
    if (!mux_a.init(.client, 16_384) or !mux_b.init(.server, 16_384)) return false;
    ch_b.init(.{
        .role = .server,
        .local_node_id = remote_id,
        .remote_node_id = local_id,
    }, 2_000) catch return false;
    for (0..4) |_| {
        pipe.pump(&mux_a.mux, 2_000) catch return false;
        if (!transfer_mux(mux_a, mux_b, 512)) return false;
        if (!sniff_bp_streams(ch_b, &mux_b.mux, 2_000)) return false;
        ch_b.pump(&mux_b.mux, 2_000) catch return false;
        if (!transfer_mux(mux_b, mux_a, 512)) return false;
        if (!sniff_bp_streams(pipe, &mux_a.mux, 2_000)) return false;
    }
    const sess_stats = &sess.stats;
    sess_stats.active = pipe.is_active();
    if (!sess_stats.active) return false;
    if (!sess.defer_tip(&box.host.head, 2_000)) return false;
    if (!sess.defer_tip(&box.host.head, 2_249)) return false;
    if (sess.defer_tip(&box.host.head, 2_250)) return false;

    sess.close();
    ch_b.close_local();
    if (mesh_b.peers[0] != null) return false;
    mix_u64(hasher, rng.next());
    steps.* += 3;
    runner.telemetry.dual_stack_checks += 1;
    assert(!pipe.is_active());
    return true;
}

test {
    _ = @import("relay_test.zig");
}
