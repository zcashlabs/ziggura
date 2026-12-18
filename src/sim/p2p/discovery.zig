//! Deterministic TigerStyle property-testing and simulation harness for Spec 03 (Discovery).
//!
//! Exercises Ziggura's real production discovery stack through `<layer>/root.zig` boundaries:
//! - Dual-signed (`Ed25519` + FIPS 204 `ML-DSA-65`) node record codec & verifier
//!   (`wire.discovery.record`)
//! - Stream 4 Version 2 discovery wire framing and live service summaries (`wire.discovery.wire`)
//! - Bounded discovery book (`p2p.discovery_session.Book`): confirmation, sequence/expiry,
//!   per-relay quota, address scope, eviction, and epoch-keyed disclosure windows
//! - Stateful two-peer `discovery.Session` DST over real in-memory `quic.streams.StreamMux`:
//!   conformant rounds, refresh, summary expiry/renewal/clearing, backpressure, reopen/retire,
//!   and adversarial protocol violations (unsolicited replies, atomic batch vetting, bad authors)
//! - Pure local sequence lifecycle (`p2p.discovery_local`) and outbound `PeerBook` + `endpoint`
//!   (`p2p.peer_book`, `p2p.endpoint`).
//!
//! Zero heap allocations after one startup `allocator.create(Runner)` per `run`, zero ambient
//! clocks or OS RNG, zero recursion, strictly bounded loops, and small Debug stack frames.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const Random = @import("../../common/root.zig").seed.Random;
const Hasher = std.crypto.hash.blake2.Blake2b256;
const rules = @import("../../chain/root.zig").rules;
const auth = @import("../../quic/root.zig").auth;
const qframe = @import("../../quic/root.zig").frame;
const qstreams = @import("../../quic/root.zig").streams;
const v2_codec = @import("../../wire/root.zig").v2.codec;
const drec = @import("../../wire/root.zig").discovery.record;
const dwire = @import("../../wire/root.zig").discovery.wire;
const dlocal = @import("../../p2p/root.zig").discovery_local;
const dsess = @import("../../p2p/root.zig").discovery_session;
const dlink = @import("../../p2p/root.zig").v2_link_discovery;
const pbook = @import("../../p2p/root.zig").peer_book;
const ep_mod = @import("../../p2p/root.zig").endpoint;

pub const max_cases: u32 = 65_536;
pub const Error = std.mem.Allocator.Error || error{ InvalidCaseCount, PropertyFailed };

pub const Suite = enum(u8) {
    record_codec = 0,
    wire_codec = 1,
    book_state = 2,
    session_conformant = 3,
    session_adversarial = 4,
    local_and_peers = 5,
};

pub const FailureClass = enum(u8) {
    none = 0,
    record_roundtrip_failed,
    record_mutation_accepted,
    wire_roundtrip_failed,
    wire_mutation_accepted,
    book_invariant_violated,
    book_disclosure_violated,
    session_round_failed,
    session_summary_violated,
    session_lifecycle_violated,
    adversarial_accepted,
    atomic_batch_violated,
    local_seq_violated,
    peer_book_violated,
};

pub const Fault = enum(u8) {
    none = 0,
    accept_tampered_record,
    accept_malformed_wire,
    leak_unconfirmed_in_select,
    break_epoch_disclosure_cap,
    drop_session_summary_clear,
    accept_unsolicited_peers,
    leak_partial_bad_batch,
    corrupt_peer_book_lease,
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
    suite: Suite = .record_codec,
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

const identity_pool: usize = 10;
const base_now_s: u64 = 1_750_000_000;
const base_now_ms: u64 = base_now_s * 1_000;
const test_chain_id: [32]u8 = [_]u8{0x5a} ** 32;
const mux_slots: usize = 4;
const mux_ranges: usize = 64;
const mux_in_flight: usize = 512;
const mux_buf_per_stream: u32 = 24_576;

const MuxRig = struct {
    mux: qstreams.StreamMux = undefined,
    stream_slots: [mux_slots]qstreams.StreamSlot = undefined,
    recv_bufs: [mux_slots * mux_buf_per_stream]u8 = undefined,
    recv_ranges: [mux_slots * mux_ranges]qstreams.RecvRange = undefined,
    send_bufs: [mux_slots * mux_buf_per_stream]u8 = undefined,
    send_ranges: [mux_slots * mux_ranges]qstreams.ByteRange = undefined,
    flight: [mux_in_flight]qstreams.InFlightFrame = undefined,
    pn: u64 = 1,

    fn init(self: *MuxRig, role: qstreams.Role, init_window: u64) void {
        assert(init_window >= 2_048);
        self.pn = 1;
        self.mux = qstreams.StreamMux.init(.{
            .streams = &self.stream_slots,
            .recv_bytes = &self.recv_bufs,
            .recv_ranges = &self.recv_ranges,
            .send_bytes = &self.send_bufs,
            .send_ranges = &self.send_ranges,
            .in_flight = &self.flight,
        }, .{
            .role = role,
            .recv_buf_per_stream = mux_buf_per_stream,
            .recv_ranges_per_stream = mux_ranges,
            .send_buf_per_stream = mux_buf_per_stream,
            .send_ranges_per_stream = mux_ranges,
            .local_initial_max_data = init_window * 4,
            .local_initial_max_stream_data_bidi_local = init_window,
            .local_initial_max_stream_data_bidi_remote = init_window,
            .local_initial_max_stream_data_uni = init_window,
            .local_initial_max_streams_bidi = 4,
            .local_initial_max_streams_uni = 2,
            .peer_initial_max_data = init_window * 4,
            .peer_initial_max_stream_data_bidi_local = init_window,
            .peer_initial_max_stream_data_bidi_remote = init_window,
            .peer_initial_max_stream_data_uni = init_window,
            .peer_initial_max_streams_bidi = 4,
            .peer_initial_max_streams_uni = 2,
        }) catch unreachable;
        const mux = &self.mux;
        assert(mux.config.role == role);
    }
};

const Runner = struct {
    identities: [identity_pool]auth.ZakuraIdentity = undefined,
    loop_recs: [identity_pool][drec.max_record_bytes]u8 = undefined,
    loop_lens: [identity_pool]u32 = @splat(0),
    pub_recs: [identity_pool][drec.max_record_bytes]u8 = undefined,
    pub_lens: [identity_pool]u32 = @splat(0),

    book_a: dsess.Book = undefined,
    book_b: dsess.Book = undefined,
    sess_cli: dsess.Session = undefined,
    sess_srv: dsess.Session = undefined,
    mux_cli: MuxRig = undefined,
    mux_srv: MuxRig = undefined,
    peer_book: pbook.PeerBook = undefined,

    decode_storage: dwire.DecodeStorage = undefined,
    frame_buf: [dwire.max_frame_bytes + 8]u8 = undefined,
    frame_buf2: [dwire.max_frame_bytes + 8]u8 = undefined,
    rec_buf_a: [drec.max_record_bytes + 8]u8 = undefined,
    rec_buf_b: [drec.max_record_bytes + 8]u8 = undefined,
    snap_buf: [pbook.PeerBook.snapshot_max_bytes + 8]u8 = undefined,
    pkt_buf: [1_200]u8 = undefined,
    fault: Fault = .none,
    initialized: bool = false,

    fn init(self: *Runner, fault: Fault) void {
        self.fault = fault;
        const ctx = base_ctx(base_now_s);
        const ids = &self.identities;
        const lrecs = &self.loop_recs;
        const precs = &self.pub_recs;
        const svcs_a = [_][]const u8{ dwire.service_id_discovery, dwire.service_id_header_sync };
        const svcs_b = [_][]const u8{
            dwire.service_id_discovery,
            dwire.service_id_block_sync,
        };
        for (0..identity_pool) |i| {
            var seed_bytes = [_]u8{@intCast(0x21 + i)} ** 32;
            seed_bytes[0] ^= 0x5c;
            seed_bytes[31] = @intCast(i + 1);
            const id = &ids[i];
            id.init_in_place(seed_bytes) catch unreachable;
            const svcs: []const []const u8 = if ((i & 1) == 0) &svcs_a else &svcs_b;
            const l_addr = [_]std.net.Address{
                std.net.Address.initIp4(.{ 127, 0, 0, 1 }, @intCast(18_200 + i)),
            };
            const p_addr = [_]std.net.Address{
                std.net.Address.initIp4(.{ 198, 50, 10, @intCast(10 + i) }, @intCast(8_233 + i)),
            };
            const rnd = [_]u8{@intCast(0xa0 + i)} ** 32;
            const lr = drec.sign(
                &lrecs[i],
                id,
                ctx,
                10,
                base_now_s + 3_600,
                &l_addr,
                svcs,
                rnd,
            ) catch unreachable;
            self.loop_lens[i] = @intCast(lr.len);
            const pr = drec.sign(
                &precs[i],
                id,
                ctx,
                10,
                base_now_s + 3_600,
                &p_addr,
                svcs,
                rnd,
            ) catch unreachable;
            self.pub_lens[i] = @intCast(pr.len);
        }
        self.initialized = true;
        assert(self.initialized);
        assert(self.loop_lens[0] >= drec.min_record_bytes);
    }

    fn identity(self: *const Runner, idx: usize) *const auth.ZakuraIdentity {
        assert(self.initialized and idx < identity_pool);
        const ids = &self.identities;
        assert(ids.len == identity_pool);
        return &ids[idx];
    }

    fn node_id(self: *const Runner, idx: usize) [32]u8 {
        assert(self.initialized and idx < identity_pool);
        const id = self.identity(idx);
        assert(id.node_id.len == 32);
        return id.node_id;
    }

    fn loop_rec(self: *const Runner, idx: usize) []const u8 {
        assert(self.initialized and idx < identity_pool);
        assert(self.loop_lens[idx] >= drec.min_record_bytes);
        const recs = &self.loop_recs;
        return recs[idx][0..self.loop_lens[idx]];
    }

    fn pub_rec(self: *const Runner, idx: usize) []const u8 {
        assert(self.initialized and idx < identity_pool);
        assert(self.pub_lens[idx] >= drec.min_record_bytes);
        const recs = &self.pub_recs;
        return recs[idx][0..self.pub_lens[idx]];
    }

    fn loop_addr(idx: usize) std.net.Address {
        assert(idx < identity_pool);
        const addr = std.net.Address.initIp4(.{ 127, 0, 0, 1 }, @intCast(18_200 + idx));
        assert(addr.getPort() >= 18_200);
        return addr;
    }

    fn pub_addr(idx: usize) std.net.Address {
        assert(idx < identity_pool);
        const addr = std.net.Address.initIp4(
            .{ 198, 50, 10, @intCast(10 + idx) },
            @intCast(8_233 + idx),
        );
        assert(addr.getPort() >= 8_233);
        return addr;
    }
};

const CaseResult = struct {
    ok: bool,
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
    assert(dlink.capability == dwire.capability);
    assert(@sizeOf(Runner) <= 8 * 1024 * 1024);
}

pub fn suite_for_seed(case_seed: u64) Suite {
    const n = std.meta.fields(Suite).len;
    const out: Suite = @enumFromInt(case_seed % n);
    assert(@intFromEnum(out) < n);
    assert(n == 6);
    return out;
}

pub fn run(allocator: std.mem.Allocator, seed: u64, cases: u32, failure: *Failure) Error!Report {
    assert(@sizeOf(Report) >= 48);
    assert(@sizeOf(Failure) >= 256);
    return run_with_fault(allocator, seed, cases, failure, .none);
}

pub fn run_with_fault(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
    fault: Fault,
) Error!Report {
    if (cases == 0 or cases > max_cases) return error.InvalidCaseCount;
    failure.* = .{};
    const runner = try allocator.create(Runner);
    defer allocator.destroy(runner);
    runner.init(fault);

    var hasher = c.hash_init("ZakuraDiscDst001".*);
    var total_steps: u64 = 0;
    var i: u32 = 0;
    while (i < cases) : (i += 1) {
        const case_seed = seed +% i;
        const suite = suite_for_seed(case_seed);
        const outcome = run_suite(runner, case_seed, i, suite, failure);
        if (!outcome.ok) return error.PropertyFailed;
        total_steps += outcome.steps;
        mix_u64(&hasher, case_seed);
        mix_u64(&hasher, outcome.steps);
        hasher.update(&outcome.digest);
    }
    assert(i == cases and total_steps >= cases);
    var out_digest: [32]u8 = undefined;
    hasher.final(&out_digest);
    assert(out_digest.len == 32);
    return .{ .seed = seed, .cases = cases, .steps = total_steps, .digest = out_digest };
}

fn run_suite(
    r: *Runner,
    case_seed: u64,
    case_index: u32,
    suite: Suite,
    failure: *Failure,
) CaseResult {
    assert(r.initialized and case_index < max_cases);
    assert(@intFromEnum(suite) < std.meta.fields(Suite).len);
    const ctx = CaseCtx{
        .failure = failure,
        .seed = case_seed,
        .index = case_index,
        .suite = suite,
    };
    return switch (suite) {
        .record_codec => eval_record_codec(r, ctx),
        .wire_codec => eval_wire_codec(r, ctx),
        .book_state => eval_book_state(r, ctx),
        .session_conformant => eval_session_conformant(r, ctx),
        .session_adversarial => eval_session_adversarial(r, ctx),
        .local_and_peers => eval_local_and_peers(r, ctx),
    };
}

fn base_ctx(now_s: u64) drec.Context {
    assert(now_s >= 1_000_000);
    const ctx = drec.Context{
        .network_id = drec.network_regtest,
        .chain_id = test_chain_id,
        .now = now_s,
        .protocol_min = 5,
        .protocol_max = 5,
    };
    assert(ctx.protocol_min <= ctx.protocol_max);
    return ctx;
}

fn mix_u64(hasher: *Hasher, value: u64) void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, value, .little);
    assert(buf.len == 8);
    assert(std.mem.readInt(u64, &buf, .little) == value);
    hasher.update(&buf);
}

fn finish_case(hasher: *Hasher, steps: u32) CaseResult {
    assert(steps >= 1);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    assert(out.len == 32);
    return .{ .ok = true, .steps = steps, .digest = out };
}

// =============================================================================
// Suite 0: Dual-Signed Node Record Codec, Verification & Adversarial Mutations
// =============================================================================

fn eval_record_codec(r: *Runner, ctx: CaseCtx) CaseResult {
    assert(r.initialized and ctx.suite == .record_codec);
    var rng = Random{ .state = ctx.seed ^ 0x1101 };
    var hasher = c.hash_init("DiscSuite0Record".*);
    const id_idx: usize = rng.below(identity_pool);
    const id = r.identity(id_idx);
    const now_s = base_now_s + rng.below(10_000);
    const net_id: u8 = @intCast(1 + rng.below(4));
    const seq: u64 = 1 + rng.next() % 1_000_000;
    const ttl: u64 = 600 + rng.below(drec.default_max_record_ttl - 600);
    const rec_ctx = drec.Context{
        .network_id = net_id,
        .chain_id = test_chain_id,
        .now = now_s,
        .protocol_min = 5,
        .protocol_max = 6,
    };

    const raw = sign_random_record(r, &rng, id, rec_ctx, seq, now_s + ttl) orelse {
        return ctx.fail(.record_roundtrip_failed, 1, "sign_with_extensions failed");
    };
    var parsed: drec.Record = undefined;
    drec.parse_into(raw, &parsed) catch {
        return ctx.fail(.record_roundtrip_failed, 2, "parse_into failed");
    };
    drec.verify_parsed(&parsed, rec_ctx) catch {
        return ctx.fail(.record_roundtrip_failed, 3, "verify_parsed failed");
    };
    if (!std.mem.eql(u8, &parsed.node_id, &id.node_id) or parsed.sequence != seq or
        parsed.expires != now_s + ttl or parsed.network_id != net_id)
    {
        return ctx.fail(.record_roundtrip_failed, 4, "decoded fields mismatch");
    }
    const ext = drec.parse_signature_extensions(parsed.extensions) catch {
        return ctx.fail(.record_roundtrip_failed, 5, "extension TLV parse failed");
    };
    if (!std.mem.eql(u8, ext.ml_dsa_key, &id.mldsa_keypair.public_key)) {
        return ctx.fail(.record_roundtrip_failed, 6, "ml-dsa key mismatch");
    }
    hasher.update(&parsed.node_id);
    mix_u64(&hasher, raw.len);

    const mut_res = check_record_mutations(r, &rng, raw, rec_ctx, ctx, &hasher);
    if (!mut_res.ok) return mut_res;
    const bound_res = check_record_policy_bounds(raw, rec_ctx, now_s + ttl, ctx, &hasher);
    if (!bound_res.ok) return bound_res;
    assert(raw.len >= drec.min_record_bytes);
    return finish_case(&hasher, 20);
}

fn sign_random_record(
    r: *Runner,
    rng: *Random,
    id: *const auth.ZakuraIdentity,
    rec_ctx: drec.Context,
    seq: u64,
    expires: u64,
) ?[]const u8 {
    assert(r.initialized);
    var addrs: [drec.max_addrs]std.net.Address = undefined;
    const addr_n: usize = rng.below(4);
    for (0..addr_n) |i| {
        const port: u16 = @intCast(1024 + rng.below(50_000));
        if ((rng.next() & 1) == 0) {
            addrs[i] = std.net.Address.initIp4(.{ 198, 50, 1, @intCast(1 + i) }, port);
        } else {
            var v6: [16]u8 = @splat(0);
            v6[0] = 0x26;
            v6[1] = 0x06;
            v6[15] = @intCast(1 + i);
            addrs[i] = std.net.Address.initIp6(v6, port, @intCast(i), 0);
        }
    }
    const svc_pool = [_][]const u8{
        drec.service_discovery,
        drec.service_header_sync,
        drec.service_block_sync,
        drec.service_service_discovery,
    };
    const svc_n: usize = rng.below(svc_pool.len + 1);
    var extra_tlv: [12]u8 = undefined;
    const has_extra = (rng.next() & 1) == 0;
    var extra: []const u8 = &.{};
    if (has_extra) {
        std.mem.writeInt(u16, extra_tlv[0..2], 0x00ff, .little);
        std.mem.writeInt(u16, extra_tlv[2..4], 8, .little);
        rng.fill(extra_tlv[4..12]);
        extra = &extra_tlv;
    }
    var rand_bytes: [32]u8 = undefined;
    rng.fill(&rand_bytes);
    assert(addr_n <= drec.max_addrs);
    return drec.sign_with_extensions(
        &r.rec_buf_a,
        id,
        rec_ctx,
        seq,
        expires,
        addrs[0..addr_n],
        svc_pool[0..svc_n],
        extra,
        rand_bytes,
    ) catch null;
}

fn check_record_mutations(
    r: *Runner,
    rng: *Random,
    raw: []const u8,
    rec_ctx: drec.Context,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    assert(raw.len >= drec.min_record_bytes and raw.len <= drec.max_record_bytes);
    const buf = &r.rec_buf_b;
    const targets = [_]usize{
        4,
        10,
        raw.len - auth.ed25519_sig_bytes - 1,
        raw.len - auth.ed25519_sig_bytes - drec.ml_dsa_65_sig_tlv_bytes - 5,
        raw.len - 1,
        @as(usize, @intCast(rng.below(@intCast(raw.len)))),
    };
    for (targets, 0..) |pos, idx| {
        @memcpy(buf[0..raw.len], raw);
        buf[pos] ^= @as(u8, 1) << @intCast(rng.below(8));
        var accepted = if (drec.verify(buf[0..raw.len], rec_ctx)) |_| true else |_| false;
        if (r.fault == .accept_tampered_record and idx == 0) accepted = true;
        if (accepted) return ctx.fail(.record_mutation_accepted, @intCast(7 + idx), "bitflip");
        mix_u64(hasher, pos);
    }
    // Truncated and trailing-byte records must fail closed.
    if (drec.parse(raw[0 .. raw.len - 1])) |_| {
        return ctx.fail(.record_mutation_accepted, 13, "truncated accepted");
    } else |_| {}
    @memcpy(buf[0..raw.len], raw);
    buf[raw.len] = 0x77;
    if (drec.parse(buf[0 .. raw.len + 1])) |_| {
        return ctx.fail(.record_mutation_accepted, 14, "trailing byte accepted");
    } else |_| {}
    assert(buf.len > raw.len);
    return .{ .ok = true, .steps = 8 };
}

fn check_record_policy_bounds(
    raw: []const u8,
    rec_ctx: drec.Context,
    expires: u64,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    assert(raw.len >= drec.min_record_bytes);
    // Wrong network, wrong chain, incompatible protocol, expired, far-future expiry.
    var bad_net = rec_ctx;
    bad_net.network_id = if (rec_ctx.network_id == 1) 2 else 1;
    if (drec.verify(raw, bad_net)) |_| {
        return ctx.fail(.record_mutation_accepted, 15, "wrong network accepted");
    } else |_| {}

    var bad_chain = rec_ctx;
    bad_chain.chain_id[0] ^= 0xff;
    if (drec.verify(raw, bad_chain)) |_| {
        return ctx.fail(.record_mutation_accepted, 16, "wrong chain accepted");
    } else |_| {}

    var bad_proto = rec_ctx;
    bad_proto.protocol_min = 7;
    bad_proto.protocol_max = 9;
    if (drec.verify(raw, bad_proto)) |_| {
        return ctx.fail(.record_mutation_accepted, 17, "incompatible proto accepted");
    } else |_| {}

    // Exact clock-skew boundaries (+300s accepted, +301s expired).
    var skew_ok = rec_ctx;
    skew_ok.now = expires + drec.default_clock_skew_tolerance;
    _ = drec.verify(raw, skew_ok) catch {
        return ctx.fail(.record_roundtrip_failed, 18, "skew boundary rejected");
    };
    var skew_exp = rec_ctx;
    skew_exp.now = expires + drec.default_clock_skew_tolerance + 1;
    if (drec.verify(raw, skew_exp)) |_| {
        return ctx.fail(.record_mutation_accepted, 19, "expired past skew accepted");
    } else |_| {}

    var far_fut = rec_ctx;
    far_fut.now = expires -| (drec.default_max_record_ttl + drec.default_clock_skew_tolerance + 1);
    if (far_fut.now + drec.default_max_record_ttl + drec.default_clock_skew_tolerance < expires) {
        if (drec.verify(raw, far_fut)) |_| {
            return ctx.fail(.record_mutation_accepted, 20, "far-future accepted");
        } else |_| {}
    }
    mix_u64(hasher, expires);
    assert(skew_exp.now > skew_ok.now);
    return .{ .ok = true, .steps = 6 };
}

// =============================================================================
// Suite 1: Stream 4 v2 Wire Framing, Summaries & Boundary Mutations
// =============================================================================

fn eval_wire_codec(r: *Runner, ctx: CaseCtx) CaseResult {
    assert(r.initialized and ctx.suite == .wire_codec);
    var rng = Random{ .state = ctx.seed ^ 0x2202 };
    var hasher = c.hash_init("DiscSuite1Wire01".*);

    const p_res = check_wire_prelude_and_caps(r, &rng, ctx, &hasher);
    if (!p_res.ok) return p_res;
    const m_res = check_wire_messages_roundtrip(r, &rng, ctx, &hasher);
    if (!m_res.ok) return m_res;
    const s_res = check_wire_summaries(r, &rng, ctx, &hasher);
    if (!s_res.ok) return s_res;
    const a_res = check_wire_adversarial(r, &rng, ctx, &hasher);
    if (!a_res.ok) return a_res;

    assert(dwire.max_frame_bytes == 307_242);
    return finish_case(&hasher, 24);
}

fn check_wire_prelude_and_caps(
    r: *Runner,
    rng: *Random,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    assert(r.initialized);
    var buf: [32]u8 = undefined;
    const cap: u32 = 16 + rng.below(dwire.max_frame_bytes - 16);
    const enc = dwire.encode_stream_prelude(&buf, null, cap) catch {
        return ctx.fail(.wire_roundtrip_failed, 1, "prelude encode failed");
    };
    const dec = dwire.decode_stream_prelude(enc) catch {
        return ctx.fail(.wire_roundtrip_failed, 2, "prelude decode failed");
    };
    if (dec.stream_kind != 4 or dec.stream_version != 2 or dec.max_frame_bytes != cap or
        dec.request_id != null)
    {
        return ctx.fail(.wire_roundtrip_failed, 3, "prelude mismatch");
    }
    const lim: u16 = @intCast(1 + rng.below(dwire.max_records_per_response));
    const pcap = dwire.peers_cap_bytes(lim) catch {
        return ctx.fail(.wire_roundtrip_failed, 4, "peers_cap_bytes failed");
    };
    const scap = dwire.served_peers_cap_bytes(lim) catch {
        return ctx.fail(.wire_roundtrip_failed, 5, "served_peers_cap_bytes failed");
    };
    if (pcap != 2 + @as(u32, lim) * dwire.record_max_bytes or
        scap != @min(pcap, dwire.served_peers_max_bytes))
    {
        return ctx.fail(.wire_roundtrip_failed, 6, "cap arithmetic mismatch");
    }
    const svcap0 = dwire.services_cap_bytes(0);
    const svcap3 = dwire.services_cap_bytes(3);
    if (svcap0 != dwire.services_max_bytes or svcap3 != 42 + 3 * 294) {
        return ctx.fail(.wire_roundtrip_failed, 7, "services_cap_bytes mismatch");
    }
    mix_u64(hasher, cap);
    mix_u64(hasher, scap);
    assert(scap <= dwire.served_peers_max_bytes);
    return .{ .ok = true, .steps = 7 };
}

fn check_wire_messages_roundtrip(
    r: *Runner,
    rng: *Random,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    assert(r.initialized);
    // 1. Hello round-trip + canonical re-encode.
    const raw_hello = r.loop_rec(rng.below(identity_pool));
    const m_hello = dwire.Message{ .hello = raw_hello };
    const f_hello = dwire.encode_frame(&r.frame_buf, &m_hello, dwire.max_frame_bytes) catch {
        return ctx.fail(.wire_roundtrip_failed, 8, "hello encode failed");
    };
    const d_hello = dwire.decode_frame_exact(
        f_hello,
        dwire.max_frame_bytes,
        &r.decode_storage,
    ) catch {
        return ctx.fail(.wire_roundtrip_failed, 9, "hello decode failed");
    };
    if (!std.mem.eql(u8, d_hello.message.hello, raw_hello)) {
        return ctx.fail(.wire_roundtrip_failed, 10, "hello bytes mismatch");
    }

    // 2. GetPeers with sorted unique excludes & unique wanted services.
    var excl: [6][32]u8 = undefined;
    const excl_n: usize = rng.below(7);
    for (0..excl_n) |i| {
        excl[i] = @splat(@intCast(0x10 + i * 7));
    }
    const wanted = [_][]const u8{ dwire.service_id_discovery, dwire.service_id_block_sync };
    const wn: usize = rng.below(3);
    const gp_msg = dwire.Message{ .get_peers = .{
        .limit = @intCast(1 + rng.below(dwire.max_records_per_response)),
        .wanted_services = wanted[0..wn],
        .exclude_node_ids = excl[0..excl_n],
    } };
    const f_gp = dwire.encode_frame(&r.frame_buf, &gp_msg, dwire.max_frame_bytes) catch {
        return ctx.fail(.wire_roundtrip_failed, 11, "get_peers encode failed");
    };
    const d_gp = dwire.decode_frame_exact(f_gp, dwire.max_frame_bytes, &r.decode_storage) catch {
        return ctx.fail(.wire_roundtrip_failed, 12, "get_peers decode failed");
    };
    const re_gp = dwire.encode_frame(&r.frame_buf2, &d_gp.message, dwire.max_frame_bytes) catch {
        return ctx.fail(.wire_roundtrip_failed, 13, "get_peers re-encode failed");
    };
    if (!std.mem.eql(u8, f_gp, re_gp)) {
        return ctx.fail(.wire_roundtrip_failed, 14, "get_peers non-canonical");
    }

    // 3. Peers with distinct authors + records_within_cap check.
    var recs: [5][]const u8 = undefined;
    const rn: usize = rng.below(6);
    for (0..rn) |i| recs[i] = r.pub_rec(i);
    const trimmed = dwire.records_within_cap(recs[0..rn], dwire.served_peers_max_bytes);
    const p_msg = dwire.Message{ .peers = trimmed };
    const f_p = dwire.encode_frame(&r.frame_buf, &p_msg, dwire.max_frame_bytes) catch {
        return ctx.fail(.wire_roundtrip_failed, 15, "peers encode failed");
    };
    const d_p = dwire.decode_frame_exact(f_p, dwire.max_frame_bytes, &r.decode_storage) catch {
        return ctx.fail(.wire_roundtrip_failed, 16, "peers decode failed");
    };
    if (d_p.message.peers.len != trimmed.len) {
        return ctx.fail(.wire_roundtrip_failed, 17, "peers count mismatch");
    }
    mix_u64(hasher, f_gp.len);
    mix_u64(hasher, f_p.len);
    assert(d_p.consumed == f_p.len);
    return .{ .ok = true, .steps = 10 };
}

fn check_wire_summaries(
    r: *Runner,
    rng: *Random,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    assert(r.initialized);
    var hs_buf: [64]u8 = undefined;
    var ds_buf: [16]u8 = undefined;
    var bs_buf: [64]u8 = undefined;
    const hs_env = dwire.make_header_sync_envelope(&hs_buf, .{
        .best_height = rng.below(10_000_000),
        .best_hash = [_]u8{0xaa} ** 32,
        .finalized_height = if ((rng.next() & 1) == 0) rng.below(5_000_000) else null,
        .serving_headers = (rng.next() & 1) == 0,
        .inbound_slots_free = 2,
        .inbound_slots_max = 16,
        .outbound_slots_free = 3,
        .outbound_slots_max = 8,
    }) catch return ctx.fail(.wire_roundtrip_failed, 18, "hs env failed");
    const ds_env = dwire.make_discovery_envelope(&ds_buf, .{
        .peer_exchange_slots_free = 4,
        .max_records_per_response = 32,
        .expected_disconnect_after_exchange = (rng.next() & 1) == 0,
    }) catch return ctx.fail(.wire_roundtrip_failed, 19, "ds env failed");
    const lo = rng.below(1_000);
    const bs_env = dwire.make_block_sync_envelope(&bs_buf, .{
        .servable_low = lo,
        .servable_high = lo + rng.below(5_000),
        .tip_hash = [_]u8{0xbb} ** 32,
        .free_slots = 2,
        .max_blocks_per_response = 1 + rng.below(128),
        .max_response_bytes = 1 + rng.below(dwire.max_block_sync_response_bytes),
    }) catch return ctx.fail(.wire_roundtrip_failed, 20, "bs env failed");
    const opaque_payload = [_]u8{ 0xde, 0xad, 0xbe, 0xef };
    const opaque_env = dwire.SummaryEnvelope{
        .service_id = "custom.opaque.v1",
        .summary_tag = 99,
        .summary_bytes = &opaque_payload,
    };
    const envs = [_]dwire.SummaryEnvelope{ hs_env, ds_env, bs_env, opaque_env };
    const smsg = dwire.Message{ .services = .{
        .node_id = r.node_id(0),
        .expires_at_unix_secs = base_now_s + 30,
        .summaries = &envs,
    } };
    const f_s = dwire.encode_frame(&r.frame_buf, &smsg, dwire.max_frame_bytes) catch {
        return ctx.fail(.wire_roundtrip_failed, 21, "services encode failed");
    };
    const d_s = dwire.decode_frame_exact(f_s, dwire.max_frame_bytes, &r.decode_storage) catch {
        return ctx.fail(.wire_roundtrip_failed, 22, "services decode failed");
    };
    const re_s = dwire.encode_frame(&r.frame_buf2, &d_s.message, dwire.max_frame_bytes) catch {
        return ctx.fail(.wire_roundtrip_failed, 23, "services re-encode failed");
    };
    if (!std.mem.eql(u8, f_s, re_s)) {
        return ctx.fail(.wire_roundtrip_failed, 24, "services non-canonical");
    }
    mix_u64(hasher, f_s.len);
    assert(d_s.message.services.summaries.len == 4);
    return .{ .ok = true, .steps = 4 };
}

fn check_wire_adversarial(
    r: *Runner,
    rng: *Random,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    assert(r.initialized);
    // Unsorted / duplicate exclude_node_ids must fail.
    const dup_ids = [_][32]u8{ @splat(0x22), @splat(0x22) };
    const bad_gp = dwire.Message{ .get_peers = .{ .limit = 1, .exclude_node_ids = &dup_ids } };
    var accepted = if (dwire.encode_frame(&r.frame_buf, &bad_gp, dwire.max_frame_bytes)) |_|
        true
    else |_|
        false;
    if (r.fault == .accept_malformed_wire) accepted = true;
    if (accepted) return ctx.fail(.wire_mutation_accepted, 22, "dup exclude accepted");

    // Duplicate author in Peers must fail.
    const dup_recs = [_][]const u8{ r.loop_rec(0), r.loop_rec(0) };
    if (dwire.encode_frame(&r.frame_buf, &.{ .peers = &dup_recs }, dwire.max_frame_bytes)) |_| {
        return ctx.fail(.wire_mutation_accepted, 23, "dup author in peers accepted");
    } else |_| {}

    // Non-zero flags, unknown message type, and trailing byte must fail.
    const fbuf2 = &r.frame_buf2;
    const valid = dwire.encode_frame(
        &r.frame_buf,
        &.{ .get_services = .{} },
        dwire.max_frame_bytes,
    ) catch unreachable;
    @memcpy(fbuf2[0..valid.len], valid);
    fbuf2[2] = 1; // reserved flags != 0
    if (dwire.decode_frame_exact(
        fbuf2[0..valid.len],
        dwire.max_frame_bytes,
        &r.decode_storage,
    )) |_| {
        return ctx.fail(.wire_mutation_accepted, 24, "nonzero flags accepted");
    } else |_| {}

    @memcpy(fbuf2[0..valid.len], valid);
    fbuf2[valid.len] = @truncate(rng.next());
    if (dwire.decode_frame_exact(
        fbuf2[0 .. valid.len + 1],
        dwire.max_frame_bytes,
        &r.decode_storage,
    )) |_| {
        return ctx.fail(.wire_mutation_accepted, 24, "trailing wire byte accepted");
    } else |_| {}

    // Tag/service mismatch in summary envelope must fail.
    const bad_env = dwire.SummaryEnvelope{
        .service_id = dwire.service_id_block_sync,
        .summary_tag = dwire.summary_tag_discovery_v1,
        .summary_bytes = &.{ 1, 0, 32, 0, 1 },
    };
    if (dwire.validate_summary_envelope(bad_env)) |_| {
        return ctx.fail(.wire_mutation_accepted, 24, "tag/service mismatch accepted");
    } else |_| {}
    mix_u64(hasher, valid.len);
    assert(valid.len == 10);
    return .{ .ok = true, .steps = 3 };
}

// =============================================================================
// Suite 2: Stateful Discovery Book DST (Confirmation, Sequence, Quota, Window)
// =============================================================================

fn eval_book_state(r: *Runner, ctx: CaseCtx) CaseResult {
    assert(r.initialized and ctx.suite == .book_state);
    var rng = Random{ .state = ctx.seed ^ 0x3303 };
    var hasher = c.hash_init("DiscSuite2Book01".*);
    const book = &r.book_a;
    var disc_key: [32]u8 = undefined;
    rng.fill(&disc_key);

    const win_sz: u16 = 4;
    const id0 = r.node_id(0);
    book.init(.{
        .local_node_id = id0,
        .disclosure_key = disc_key,
        .scope = .public_only,
        .max_records_per_relay = 3,
        .window_size = win_sz,
    });
    const ctx0 = base_ctx(base_now_s);
    if ((book.ingest_local(r.pub_rec(0), ctx0) catch null) != .added) {
        return ctx.fail(.book_invariant_violated, 1, "ingest_local failed");
    }
    // Self-record via hello/relayed must fail closed.
    if (book.ingest_hello(r.pub_rec(0), id0, Runner.pub_addr(0), ctx0)) |_| {
        return ctx.fail(.book_invariant_violated, 2, "self hello accepted");
    } else |_| {}
    if (book.ingest_relayed(r.pub_rec(0), r.node_id(1), ctx0)) |_| {
        return ctx.fail(.book_invariant_violated, 3, "self relayed accepted");
    } else |_| {}
    // Loopback record rejected under public_only.
    if (book.ingest_hello(r.loop_rec(2), r.node_id(2), Runner.loop_addr(2), ctx0)) |_| {
        return ctx.fail(.book_invariant_violated, 4, "loopback accepted in public_only");
    } else |_| {}

    const r1 = check_book_confirmation_and_quota(r, book, ctx0, ctx, &hasher);
    if (!r1.ok) return r1;
    const r2 = check_book_sequence_and_expiry(r, &rng, book, ctx0, ctx, &hasher);
    if (!r2.ok) return r2;
    const r3 = check_book_disclosure_window(r, &rng, book, win_sz, ctx, &hasher);
    if (!r3.ok) return r3;
    const r4 = check_book_address_scopes(book, ctx, &hasher);
    if (!r4.ok) return r4;
    const r4b = check_book_transition_scopes(book, ctx, &hasher);
    if (!r4b.ok) return r4b;
    const r5 = check_book_d1_d2(r, &rng, book, ctx, &hasher);
    if (!r5.ok) return r5;
    const r6 = check_book_d3_confirm_intersect(r, &rng, book, ctx, &hasher);
    if (!r6.ok) return r6;
    assert(book.count() <= dsess.Book.max_capacity);
    return finish_case(&hasher, 36);
}

fn check_book_confirmation_and_quota(
    r: *Runner,
    book: *dsess.Book,
    ctx0: drec.Context,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    assert(r.initialized and book.config.max_records_per_relay == 3);
    const relay = r.node_id(1);
    // Ingest 3 relayed records from same relay -> unconfirmed, hits quota of 3.
    for (2..5) |i| {
        const out = book.ingest_relayed(r.pub_rec(i), relay, ctx0) catch {
            return ctx.fail(.book_invariant_violated, 5, "relayed ingest failed");
        };
        if (out != .added) return ctx.fail(.book_invariant_violated, 6, "expected added");
        const e = book.get(r.node_id(i)) orelse {
            return ctx.fail(.book_invariant_violated, 7, "missing relayed entry");
        };
        if (e.confirmed) return ctx.fail(.book_invariant_violated, 8, "relayed confirmed");
    }
    // 4th distinct relayed record from same relay MUST fail RelayQuotaExceeded.
    if (book.ingest_relayed(r.pub_rec(5), relay, ctx0)) |_| {
        return ctx.fail(.book_invariant_violated, 9, "relay quota exceeded accepted");
    } else |err| {
        if (err != error.RelayQuotaExceeded) {
            return ctx.fail(.book_invariant_violated, 10, "wrong relay quota error");
        }
    }
    // Confirmed-only select MUST return 0 while all 3 entries are unconfirmed.
    var out_recs: [8][]const u8 = undefined;
    const sel0 = book.select(.{
        .requester = relay,
        .now = base_now_s,
        .confirmed_only = true,
    }, &out_recs) catch return ctx.fail(.book_invariant_violated, 11, "select failed");
    const leaked = sel0.count != 0 or r.fault == .leak_unconfirmed_in_select;
    if (leaked) return ctx.fail(.book_invariant_violated, 12, "unconfirmed leaked in select");

    // Confirm entries 2..5 via explicit confirm and ingest 5..10 via Hello.
    for (2..5) |i| {
        if (!book.confirm(r.node_id(i), base_now_s + 1)) {
            return ctx.fail(.book_invariant_violated, 13, "confirm failed");
        }
    }
    for (5..identity_pool) |i| {
        const out = book.ingest_hello(r.pub_rec(i), r.node_id(i), Runner.pub_addr(i), ctx0) catch {
            return ctx.fail(.book_invariant_violated, 14, "hello ingest failed");
        };
        if (out != .added) return ctx.fail(.book_invariant_violated, 15, "hello not added");
    }
    mix_u64(hasher, book.count());
    assert(book.count() == identity_pool - 2);
    return .{ .ok = true, .steps = 10 };
}

fn check_book_sequence_and_expiry(
    r: *Runner,
    rng: *Random,
    book: *dsess.Book,
    ctx0: drec.Context,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    assert(r.initialized and book.count() >= 1);
    const id2 = r.identity(2);
    const p_addr = [_]std.net.Address{std.net.Address.initIp4(.{ 198, 50, 10, 12 }, 8_235)};
    const svcs = [_][]const u8{ dwire.service_id_discovery, dwire.service_id_header_sync };
    var rnd: [32]u8 = undefined;
    rng.fill(&rnd);

    // Same sequence identical bytes -> unchanged; equivocation -> kept_conflict (D3).
    const dup_out = book.ingest_hello(r.pub_rec(2), id2.node_id, p_addr[0], ctx0) catch {
        return ctx.fail(.book_invariant_violated, 16, "unchanged hello failed");
    };
    if (dup_out != .unchanged) return ctx.fail(.book_invariant_violated, 17, "expected unchanged");
    const eq_raw = drec.sign(
        &r.rec_buf_a,
        id2,
        ctx0,
        10,
        base_now_s + 3_601,
        &p_addr,
        &svcs,
        rnd,
    ) catch return ctx.fail(.book_invariant_violated, 17, "sign equivocation failed");
    if ((book.ingest_hello(eq_raw, id2.node_id, p_addr[0], ctx0) catch null) != .kept_conflict) {
        return ctx.fail(.book_invariant_violated, 17, "expected kept_conflict");
    }

    // Lower sequence (seq=9 < 10) -> ignored_older.
    const old_raw = drec.sign(
        &r.rec_buf_a,
        id2,
        ctx0,
        9,
        base_now_s + 3_600,
        &p_addr,
        &svcs,
        rnd,
    ) catch return ctx.fail(.book_invariant_violated, 18, "sign seq 9 failed");
    if ((book.ingest_hello(old_raw, id2.node_id, p_addr[0], ctx0) catch null) != .ignored_older) {
        return ctx.fail(.book_invariant_violated, 20, "expected ignored_older");
    }

    // Higher sequence (seq=11 > 10) -> updated and retains confirmation.
    const new_raw = drec.sign(
        &r.rec_buf_a,
        id2,
        ctx0,
        11,
        base_now_s + 7_200,
        &p_addr,
        &svcs,
        rnd,
    ) catch return ctx.fail(.book_invariant_violated, 21, "sign seq 11 failed");
    const upd_out = book.ingest_hello(new_raw, id2.node_id, p_addr[0], ctx0) catch {
        return ctx.fail(.book_invariant_violated, 22, "higher seq failed");
    };
    if (upd_out != .updated or book.get(id2.node_id).?.sequence != 11) {
        return ctx.fail(.book_invariant_violated, 23, "sequence not updated");
    }
    mix_u64(hasher, book.generation);
    assert(book.get(id2.node_id).?.confirmed);
    return .{ .ok = true, .steps = 6 };
}

fn check_book_disclosure_window(
    r: *Runner,
    rng: *Random,
    book: *dsess.Book,
    win_sz: u16,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    assert(r.initialized and win_sz == 4);
    const req = r.node_id(1);
    const local_id = r.node_id(0);
    var seen_ids: [identity_pool][32]u8 = undefined;
    var seen_n: usize = 0;
    var out_recs: [8][]const u8 = undefined;

    // Query 6 times within same 600s epoch with varying excludes; distinct peers MUST <= win_sz.
    for (0..6) |step| {
        var excl: [2][32]u8 = undefined;
        var excl_n: usize = 0;
        if (step > 0 and seen_n > 0) {
            excl[0] = seen_ids[rng.below(@intCast(seen_n))];
            excl_n = 1;
        }
        const sel = book.select(.{
            .requester = req,
            .now = base_now_s + @as(u64, @intCast(step * 30)),
            .limit = 8,
            .exclude_node_ids = excl[0..excl_n],
            .confirmed_only = true,
        }, &out_recs) catch return ctx.fail(.book_disclosure_violated, 24, "select err");
        if (sel.payload_bytes > dwire.served_peers_max_bytes) {
            return ctx.fail(.book_disclosure_violated, 24, "payload cap exceeded");
        }
        for (out_recs[0..sel.count]) |raw| {
            const p = drec.parse(raw) catch {
                return ctx.fail(.book_disclosure_violated, 24, "selected unparseable");
            };
            if (std.mem.eql(u8, &p.node_id, &req) or std.mem.eql(u8, &p.node_id, &local_id)) {
                return ctx.fail(.book_disclosure_violated, 24, "local or requester leaked");
            }
            if (excl_n == 1 and std.mem.eql(u8, &p.node_id, &excl[0])) {
                return ctx.fail(.book_disclosure_violated, 24, "excluded peer returned");
            }
            if (!has_id(seen_ids[0..seen_n], p.node_id)) {
                seen_ids[seen_n] = p.node_id;
                seen_n += 1;
            }
        }
    }
    const eff_seen = if (r.fault == .break_epoch_disclosure_cap) win_sz + 1 else seen_n;
    if (eff_seen > win_sz) {
        return ctx.fail(.book_disclosure_violated, 24, "epoch disclosure cap exceeded");
    }
    // Prune after expiry removes expired entries cleanly.
    const pruned = book.prune_expired(base_now_s + 10_000);
    if (pruned == 0 or book.count() != 0) {
        return ctx.fail(.book_invariant_violated, 24, "prune_expired incomplete");
    }
    mix_u64(hasher, seen_n);
    assert(book.count() == 0);
    return .{ .ok = true, .steps = 8 };
}

fn check_book_address_scopes(
    book: *const dsess.Book,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    const Scope = @TypeOf(book.config.scope);
    const pub_s: Scope = .public_only;
    const loc_s: Scope = .local_allowed;
    const loop_s: Scope = .loopback_only;
    assert(pub_s != loc_s and loc_s != loop_s);

    const a_pub = std.net.Address.initIp4(.{ 198, 50, 1, 1 }, 8233);
    const a_priv = std.net.Address.initIp4(.{ 10, 0, 0, 1 }, 8233);
    const a_cgnat = std.net.Address.initIp4(.{ 100, 64, 0, 1 }, 8233);
    const a_loop = std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 8233);
    const a_zero_port = std.net.Address.initIp4(.{ 198, 50, 1, 1 }, 0);
    const a_v6_pub = std.net.Address.initIp6(
        .{ 0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        8233,
        0,
        0,
    );
    const a_v6_ula = std.net.Address.initIp6(
        .{ 0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        8233,
        0,
        0,
    );
    const a_v6_doc = std.net.Address.initIp6(
        .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        8233,
        0,
        0,
    );
    const ok = pub_s.allows(a_pub) and pub_s.allows(a_v6_pub) and
        !pub_s.allows(a_priv) and !pub_s.allows(a_cgnat) and !pub_s.allows(a_loop) and
        !pub_s.allows(a_zero_port) and !pub_s.allows(a_v6_ula) and !pub_s.allows(a_v6_doc) and
        loc_s.allows(a_pub) and loc_s.allows(a_priv) and loc_s.allows(a_loop) and
        loc_s.allows(a_v6_ula) and !loc_s.allows(a_zero_port) and
        loop_s.allows(a_loop) and !loop_s.allows(a_priv) and !loop_s.allows(a_pub);
    if (!ok) return ctx.fail(.book_invariant_violated, 25, "address scope rules failed");
    mix_u64(hasher, 0x5c09e);
    assert(ok);
    return .{ .ok = true, .steps = 4 };
}

fn check_book_transition_scopes(
    book: *const dsess.Book,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    const Scope = @TypeOf(book.config.scope);
    const pub_s: Scope = .public_only;
    const loc_s: Scope = .local_allowed;
    assert(pub_s != loc_s);
    const n10: u8 = ~@as(u8, 10);
    const n0: u8 = ~@as(u8, 0);
    const n1: u8 = ~@as(u8, 1);
    const nat64_pub = std.net.Address.initIp6(
        .{ 0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1 },
        8233,
        0,
        0,
    );
    const nat64_priv = std.net.Address.initIp6(
        .{ 0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 1 },
        8233,
        0,
        0,
    );
    const sixto4_priv = std.net.Address.initIp6(
        .{ 0x20, 0x02, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        8233,
        0,
        0,
    );
    const teredo_priv = std.net.Address.initIp6(
        .{ 0x20, 0x01, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, n10, n0, n0, n1 },
        8233,
        0,
        0,
    );
    const v4compat_priv = std.net.Address.initIp6(
        .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 168, 1, 1 },
        8233,
        0,
        0,
    );
    const ok = pub_s.allows(nat64_pub) and loc_s.allows(nat64_pub) and
        !pub_s.allows(nat64_priv) and !pub_s.allows(sixto4_priv) and
        !pub_s.allows(teredo_priv) and !pub_s.allows(v4compat_priv) and
        !loc_s.allows(nat64_priv) and !loc_s.allows(sixto4_priv);
    if (!ok) return ctx.fail(.book_invariant_violated, 26, "D7 transition fold failed");
    mix_u64(hasher, 0x0d7);
    assert(ok);
    return .{ .ok = true, .steps = 2 };
}

fn check_book_d1_d2(
    r: *Runner,
    rng: *Random,
    book: *dsess.Book,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    assert(r.initialized and book.count() == 0);
    // D1: real book.zig BLAKE2b-64 disclosure hash matches Spec 03 §6.5 vector.
    const kat_req = [_]u8{
        0x3b, 0x6a, 0x27, 0xbc, 0xce, 0xb6, 0xa4, 0x2d,
        0x62, 0xa3, 0xa8, 0xd0, 0x2a, 0x6f, 0x0d, 0x73,
        0x65, 0x32, 0x15, 0x77, 0x1d, 0xe2, 0x43, 0xa6,
        0x3a, 0xc0, 0x48, 0xa1, 0x8b, 0x59, 0xda, 0x29,
    };
    const h = dsess.disclosure_window_hash([_]u8{0x07} ** 32, kat_req, 123);
    if (h != 6_598_621_294_292_466_246) {
        return ctx.fail(.book_disclosure_violated, 27, "D1 disclosure hash KAT mismatch");
    }

    // D2: +300s skew accepted; D3: mismatched connection IP confirms nothing.
    const id4 = r.identity(4);
    const ctx_now = base_ctx(base_now_s);
    const addrs_ab = [_]std.net.Address{
        std.net.Address.initIp4(.{ 198, 50, 2, 1 }, 8233),
        std.net.Address.initIp4(.{ 198, 50, 2, 2 }, 8234),
    };
    const ip_c = std.net.Address.initIp4(.{ 198, 50, 2, 3 }, 8235);
    const svcs = [_][]const u8{dwire.service_id_discovery};
    var rnd: [32]u8 = undefined;
    rng.fill(&rnd);
    const skew_hi = base_now_s + drec.default_max_record_ttl + dsess.clock_skew_tolerance_secs;
    const raw_hi = drec.sign(&r.rec_buf_a, id4, ctx_now, 1, skew_hi, &addrs_ab, &svcs, rnd) catch {
        return ctx.fail(.book_invariant_violated, 28, "sign skew_hi failed");
    };
    if ((book.ingest_hello(raw_hi, id4.node_id, ip_c, ctx_now) catch null) != .added) {
        return ctx.fail(.book_invariant_violated, 29, "D2 +300s skew rejected");
    }
    if (book.get(id4.node_id).?.confirmed) {
        return ctx.fail(.book_invariant_violated, 30, "D3 mismatched IP confirmed");
    }
    mix_u64(hasher, h);
    assert(book.count() == 1);
    return .{ .ok = true, .steps = 3 };
}

fn check_book_d3_confirm_intersect(
    r: *Runner,
    rng: *Random,
    book: *dsess.Book,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    assert(r.initialized and book.count() >= 1);
    const id3 = r.identity(3);
    const ctx_now = base_ctx(base_now_s);
    const ip_a = std.net.Address.initIp4(.{ 198, 50, 2, 1 }, 8233);
    const ip_b = std.net.Address.initIp4(.{ 198, 50, 2, 2 }, 8234);
    const ip_c = std.net.Address.initIp4(.{ 198, 50, 2, 3 }, 8235);
    const addrs_ab = [_]std.net.Address{ ip_a, ip_b };
    const addrs_ca = [_]std.net.Address{ ip_c, ip_a };
    const svcs = [_][]const u8{dwire.service_id_discovery};
    var rnd: [32]u8 = undefined;
    rng.fill(&rnd);

    // D3: ip_a on different port confirms ONLY ip_a; expired higher-seq intersects it.
    const raw_ab = drec.sign(
        &r.rec_buf_a,
        id3,
        ctx_now,
        20,
        base_now_s + 50,
        &addrs_ab,
        &svcs,
        rnd,
    ) catch return ctx.fail(.book_invariant_violated, 31, "sign ab failed");
    const alt_a = std.net.Address.initIp4(.{ 198, 50, 2, 1 }, 55555);
    _ = book.ingest_hello(raw_ab, id3.node_id, alt_a, ctx_now) catch {
        return ctx.fail(.book_invariant_violated, 32, "ingest ab failed");
    };
    const e_ab = book.get(id3.node_id).?;
    if (!e_ab.is_addr_confirmed(0) or e_ab.is_addr_confirmed(1)) {
        return ctx.fail(.book_invariant_violated, 33, "D3 ip-only mask wrong");
    }
    const ctx_exp = base_ctx(base_now_s + 100);
    const raw_ca = drec.sign(
        &r.rec_buf_a,
        id3,
        ctx_exp,
        21,
        base_now_s + 500,
        &addrs_ca,
        &svcs,
        rnd,
    ) catch return ctx.fail(.book_invariant_violated, 34, "sign ca failed");
    _ = book.ingest_relayed(raw_ca, r.node_id(1), ctx_exp) catch {
        return ctx.fail(.book_invariant_violated, 35, "ingest ca failed");
    };
    const e_ca = book.get(id3.node_id).?;
    if (e_ca.is_addr_confirmed(0) or !e_ca.is_addr_confirmed(1)) {
        return ctx.fail(.book_invariant_violated, 36, "D3 expired higher-seq intersect wrong");
    }
    mix_u64(hasher, e_ca.confirmed_mask);
    assert(e_ca.confirmed);
    return .{ .ok = true, .steps = 3 };
}

fn has_id(list: []const [32]u8, id: [32]u8) bool {
    assert(id.len == 32);
    for (list) |item| {
        if (std.mem.eql(u8, &item, &id)) return true;
    }
    assert(list.len <= identity_pool);
    return false;
}

// =============================================================================
// Suite 3: Conformant Two-Peer Discovery Session DST over StreamMux
// =============================================================================

fn eval_session_conformant(r: *Runner, ctx: CaseCtx) CaseResult {
    assert(r.initialized and ctx.suite == .session_conformant);
    var rng = Random{ .state = ctx.seed ^ 0x4404 };
    var hasher = c.hash_init("DiscSuite3Sess01".*);
    const win: u64 = if ((rng.next() & 1) == 0) 6_144 else 65_536;
    init_session_pair(r, &rng, win);

    const book_a = &r.book_a;
    const book_b = &r.book_b;
    const cli = &r.sess_cli;
    const srv = &r.sess_srv;
    const id2 = r.node_id(2);
    const ctx0 = base_ctx(base_now_s);
    _ = book_b.ingest_hello(r.loop_rec(2), id2, Runner.loop_addr(2), ctx0) catch {
        return ctx.fail(.session_round_failed, 1, "seed srv book failed");
    };
    srv.set_local_summaries(make_summaries(100 + rng.below(500), true));
    cli.set_local_summaries(make_summaries(200 + rng.below(500), false));

    // Round 1: initial symmetric discovery exchange (Hello, GetPeers/Peers, GetServices/Services).
    var now_ms = base_now_ms;
    var now_s = base_now_s;
    pump_pair(r, now_ms, now_s, 12) catch {
        return ctx.fail(.session_round_failed, 2, "round 1 pump failed");
    };
    const cs1 = cli.stats();
    const ss1 = srv.stats();
    const got2 = book_a.get(id2);
    if (!cs1.exchange_complete or !ss1.exchange_complete or cs1.hellos_accepted != 1 or
        ss1.hellos_accepted != 1 or got2 == null)
    {
        return ctx.fail(.session_round_failed, 3, "round 1 incomplete");
    }
    if (got2.?.confirmed) {
        return ctx.fail(.session_round_failed, 4, "relayed peer auto-confirmed");
    }
    mix_u64(&hasher, cs1.bytes_read + ss1.bytes_read);

    const sum_res = check_session_ttl_and_refresh(r, &now_ms, &now_s, ctx, &hasher);
    if (!sum_res.ok) return sum_res;
    const clr_res = check_session_resign_and_clear(r, &rng, &now_ms, &now_s, ctx, &hasher);
    if (!clr_res.ok) return clr_res;
    const d6_res = check_session_services_grace_and_opaque(r, &now_ms, &now_s, ctx, &hasher);
    if (!d6_res.ok) return d6_res;
    const life_res = check_session_reopen_and_retire(r, &now_ms, &now_s, ctx, &hasher);
    if (!life_res.ok) return life_res;

    assert(cli.stats().phase == .retired or cli.stats().phase == .closed);
    return finish_case(&hasher, 30);
}

fn check_session_ttl_and_refresh(
    r: *Runner,
    now_ms: *u64,
    now_s: *u64,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    const cli = &r.sess_cli;
    assert(r.initialized and cli.phase == .active);
    const s0 = cli.peer_summaries(now_s.*) orelse {
        return ctx.fail(.session_summary_violated, 5, "missing initial summaries");
    };
    if (s0.header_sync == null or s0.block_sync == null) {
        return ctx.fail(.session_summary_violated, 6, "expected hs+bs summaries");
    }
    if (cli.peer_summaries(now_s.* + dsess.summary_ttl_secs) != null) {
        return ctx.fail(.session_summary_violated, 7, "summaries did not expire at +30s");
    }
    const h_before = cli.stats().hellos_sent;
    now_s.* += 15;
    now_ms.* += dsess.send_interval_ms;
    pump_pair(r, now_ms.*, now_s.*, 10) catch {
        return ctx.fail(.session_round_failed, 8, "refresh pump failed");
    };
    if (cli.stats().hellos_sent != h_before) {
        return ctx.fail(.session_lifecycle_violated, 9, "unchanged hello re-sent");
    }
    const s1 = cli.peer_summaries(now_s.*) orelse {
        return ctx.fail(.session_summary_violated, 10, "summaries not renewed");
    };
    if (s1.expires_at_unix_secs <= s0.expires_at_unix_secs) {
        return ctx.fail(.session_summary_violated, 11, "summary expiry did not advance");
    }
    mix_u64(hasher, s1.expires_at_unix_secs);
    assert(cli.stats().services_received >= 2);
    return .{ .ok = true, .steps = 6 };
}

fn check_session_resign_and_clear(
    r: *Runner,
    rng: *Random,
    now_ms: *u64,
    now_s: *u64,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    const cli = &r.sess_cli;
    const srv = &r.sess_srv;
    const book_a = &r.book_a;
    assert(r.initialized and cli.phase == .active);
    const h_before = cli.stats().hellos_sent;
    var rnd: [32]u8 = undefined;
    rng.fill(&rnd);
    const addr0 = [_]std.net.Address{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 18_200)};
    const svcs = [_][]const u8{ dwire.service_id_discovery, dwire.service_id_header_sync };
    const next_raw = drec.sign(
        &r.rec_buf_a,
        r.identity(0),
        base_ctx(now_s.*),
        20,
        now_s.* + 3_600,
        &addr0,
        &svcs,
        rnd,
    ) catch return ctx.fail(.session_round_failed, 12, "resign failed");
    _ = book_a.ingest_local(next_raw, base_ctx(now_s.*)) catch {
        return ctx.fail(.session_round_failed, 13, "ingest updated local failed");
    };

    srv.set_local_summaries(.{ .header_sync = null, .block_sync = null });
    now_s.* += 15;
    now_ms.* += dsess.send_interval_ms;
    pump_pair(r, now_ms.*, now_s.*, 10) catch {
        return ctx.fail(.session_round_failed, 14, "clear refresh pump failed");
    };
    if (cli.stats().hellos_sent != h_before + 1) {
        return ctx.fail(.session_lifecycle_violated, 15, "changed hello not re-sent");
    }
    const s2 = cli.peer_summaries(now_s.*) orelse {
        return ctx.fail(.session_summary_violated, 16, "cleared summary envelope missing");
    };
    const still_has = s2.header_sync != null or s2.block_sync != null or
        r.fault == .drop_session_summary_clear;
    if (still_has) {
        return ctx.fail(.session_summary_violated, 17, "stale summaries not cleared");
    }
    mix_u64(hasher, s2.expires_at_unix_secs);
    assert(cli.stats().services_received >= 3);
    return .{ .ok = true, .steps = 6 };
}

fn check_session_services_grace_and_opaque(
    r: *Runner,
    now_ms: *u64,
    now_s: *u64,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    const cli = &r.sess_cli;
    const cli_rig = &r.mux_cli;
    const srv_rig = &r.mux_srv;
    assert(r.initialized and cli.phase == .active);
    const sid = cli.stream_id orelse return ctx.fail(.session_summary_violated, 18, "no sid");

    now_s.* += 15;
    now_ms.* += dsess.send_interval_ms;
    cli.pump(&cli_rig.mux, now_ms.*, now_s.*) catch {
        return ctx.fail(.session_summary_violated, 18, "d6 get_services pump failed");
    };
    _ = transfer_mux(cli_rig, srv_rig, &r.pkt_buf) catch {};

    var hs_buf: [64]u8 = undefined;
    const hs_raw = dwire.encode_header_sync_summary(
        &hs_buf,
        make_summaries(500, false).header_sync.?,
    ) catch unreachable;
    const envs = [_]dwire.SummaryEnvelope{
        .{
            .service_id = dwire.service_id_header_sync_retired,
            .summary_tag = dwire.summary_tag_header_sync_retired,
            .summary_bytes = hs_raw,
        },
        .{ .service_id = "custom.dst.v1", .summary_tag = 77, .summary_bytes = "opaque77" },
    };
    const grace_f = dwire.encode_frame(&r.frame_buf, &.{ .services = .{
        .node_id = r.node_id(1),
        .expires_at_unix_secs = now_s.* - 299,
        .summaries = &envs,
    } }, dwire.max_frame_bytes) catch unreachable;
    _ = srv_rig.mux.write_stream(sid, grace_f) catch unreachable;
    _ = transfer_mux(srv_rig, cli_rig, &r.pkt_buf) catch unreachable;
    cli.pump(&cli_rig.mux, now_ms.*, now_s.*) catch unreachable;
    const ps = cli.peer_summaries(now_s.*) orelse {
        return ctx.fail(.session_summary_violated, 20, "D6 skew-grace summary missing");
    };
    if (ps.expires_at_unix_secs != now_s.* + dsess.summary_ttl_secs or ps.summary_count != 2 or
        ps.header_sync_retired == null or ps.find_summary("custom.dst.v1", 77) == null)
    {
        return ctx.fail(.session_summary_violated, 21, "D6 opaque/tag1 summary wrong");
    }

    now_s.* += 15;
    now_ms.* += dsess.send_interval_ms;
    cli.pump(&cli_rig.mux, now_ms.*, now_s.*) catch unreachable;
    _ = transfer_mux(cli_rig, srv_rig, &r.pkt_buf) catch {};
    const stale_f = dwire.encode_frame(&r.frame_buf, &.{ .services = .{
        .node_id = r.node_id(1),
        .expires_at_unix_secs = now_s.* - dsess.clock_skew_tolerance_secs,
        .summaries = &envs,
    } }, dwire.max_frame_bytes) catch unreachable;
    _ = srv_rig.mux.write_stream(sid, stale_f) catch unreachable;
    _ = transfer_mux(srv_rig, cli_rig, &r.pkt_buf) catch unreachable;
    cli.pump(&cli_rig.mux, now_ms.*, now_s.*) catch unreachable;
    if (cli.peer_summaries(now_s.*) != null) {
        return ctx.fail(.session_summary_violated, 22, "D6 stale Services did not clear");
    }
    mix_u64(hasher, ps.summary_count);
    assert(cli.cached_peer_summaries.summary_count == 0);
    return .{ .ok = true, .steps = 6 };
}

fn check_session_reopen_and_retire(
    r: *Runner,
    now_ms: *u64,
    now_s: *u64,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    const cli = &r.sess_cli;
    const cli_rig = &r.mux_cli;
    const srv_rig = &r.mux_srv;
    const cli_mux = &cli_rig.mux;
    const srv_mux = &srv_rig.mux;
    assert(r.initialized and cli.stream_id != null);
    const sid0 = cli.stream_id.?;
    srv_mux.reset_stream(sid0, dsess.close_neutral) catch {
        return ctx.fail(.session_lifecycle_violated, 18, "reset stream 0 failed");
    };
    _ = transfer_mux(srv_rig, cli_rig, &r.pkt_buf) catch {
        return ctx.fail(.session_lifecycle_violated, 19, "transfer reset failed");
    };
    cli.pump(cli_mux, now_ms.*, now_s.*) catch {
        return ctx.fail(.session_lifecycle_violated, 20, "cli pump after reset failed");
    };
    if (cli.phase != .awaiting_stream or cli.failed_generations != 0) {
        return ctx.fail(.session_lifecycle_violated, 21, "completed gen counted as failed");
    }
    for (0..2) |attempt| {
        const wake = cli.next_wake_ms(now_ms.*) orelse {
            return ctx.fail(.session_lifecycle_violated, 22, "missing reopen wake");
        };
        now_ms.* = wake;
        cli.pump(cli_mux, now_ms.*, now_s.*) catch {
            return ctx.fail(.session_lifecycle_violated, 22, "reopen pump failed");
        };
        const sid = cli.stream_id orelse {
            return ctx.fail(.session_lifecycle_violated, 23, "client did not reopen");
        };
        _ = transfer_mux(cli_rig, srv_rig, &r.pkt_buf) catch {};
        srv_mux.reset_stream(sid, dsess.close_neutral) catch {};
        _ = transfer_mux(srv_rig, cli_rig, &r.pkt_buf) catch {};
        cli.pump(cli_mux, now_ms.*, now_s.*) catch {};
        mix_u64(hasher, attempt + 1);
    }
    if (cli.phase != .retired or cli.next_wake_ms(now_ms.*) != null) {
        return ctx.fail(.session_lifecycle_violated, 24, "did not retire after 2 failures");
    }
    assert(cli.failed_generations == dsess.max_session_failures);
    return .{ .ok = true, .steps = 7 };
}

// =============================================================================
// Suite 4: Adversarial Session DST (Unsolicited, Atomic Batch, Drops vs Closes)
// =============================================================================

fn eval_session_adversarial(r: *Runner, ctx: CaseCtx) CaseResult {
    assert(r.initialized and ctx.suite == .session_adversarial);
    var rng = Random{ .state = ctx.seed ^ 0x5505 };
    var hasher = c.hash_init("DiscSuite4Adv001".*);

    const r1 = check_adv_unsolicited_and_roles(r, &rng, ctx, &hasher);
    if (!r1.ok) return r1;
    const r2 = check_adv_atomic_batch_reject(r, &rng, ctx, &hasher);
    if (!r2.ok) return r2;
    const r3 = check_adv_hello_drop_vs_close(r, &rng, ctx, &hasher);
    if (!r3.ok) return r3;
    const r4 = check_adv_services_node_id_mismatch(r, &rng, ctx, &hasher);
    if (!r4.ok) return r4;
    const r5 = check_adv_open_cap_and_hello_order(r, &rng, ctx, &hasher);
    if (!r5.ok) return r5;

    const cli = &r.sess_cli;
    const srv = &r.sess_srv;
    assert(cli.phase == .closed or srv.phase == .closed);
    return finish_case(&hasher, 28);
}

fn check_adv_unsolicited_and_roles(
    r: *Runner,
    rng: *Random,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    const cli = &r.sess_cli;
    const srv = &r.sess_srv;
    const cli_rig = &r.mux_cli;
    const srv_rig = &r.mux_srv;
    assert(r.initialized);
    init_session_pair(r, rng, 65_536);
    if (cli.accept(0, base_now_ms)) |_| {
        return ctx.fail(.adversarial_accepted, 1, "client accept allowed");
    } else |_| {}
    srv.pump(&srv_rig.mux, base_now_ms, base_now_s) catch {
        return ctx.fail(.adversarial_accepted, 2, "server idle pump errored");
    };
    if (srv.stream_id != null) {
        return ctx.fail(.adversarial_accepted, 3, "server opened discovery stream");
    }

    pump_pair(r, base_now_ms, base_now_s, 10) catch {
        return ctx.fail(.session_round_failed, 4, "adv setup round failed");
    };
    const sid = srv.stream_id orelse {
        return ctx.fail(.session_round_failed, 5, "missing active sid");
    };
    const unsol = dwire.encode_frame(
        &r.frame_buf,
        &.{ .peers = &.{} },
        dwire.max_frame_bytes,
    ) catch unreachable;
    _ = srv_rig.mux.write_stream(sid, unsol) catch unreachable;
    _ = transfer_mux(srv_rig, cli_rig, &r.pkt_buf) catch unreachable;
    const err_res = cli.pump(&cli_rig.mux, base_now_ms + 100, base_now_s);
    const accepted = !std.meta.isError(err_res) or r.fault == .accept_unsolicited_peers;
    if (accepted or cli.phase != .closed) {
        return ctx.fail(.adversarial_accepted, 6, "unsolicited Peers accepted");
    }
    mix_u64(hasher, unsol.len);
    assert(cli.stats().protocol_errors >= 1);
    return .{ .ok = true, .steps = 6 };
}

fn check_adv_atomic_batch_reject(
    r: *Runner,
    rng: *Random,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    const cli = &r.sess_cli;
    const book_a = &r.book_a;
    const cli_rig = &r.mux_cli;
    const srv_rig = &r.mux_srv;
    const rbuf = &r.rec_buf_a;
    assert(r.initialized);
    init_session_pair(r, rng, 65_536);
    cli.pump(&cli_rig.mux, base_now_ms, base_now_s) catch {
        return ctx.fail(.session_round_failed, 7, "cli pump failed");
    };
    _ = transfer_mux(cli_rig, srv_rig, &r.pkt_buf) catch unreachable;
    const sid = cli.stream_id orelse {
        return ctx.fail(.session_round_failed, 8, "missing cli sid");
    };
    const valid2 = r.loop_rec(2);
    const orig3 = r.loop_rec(3);
    @memcpy(rbuf[0..orig3.len], orig3);
    rbuf[orig3.len - 1] ^= 0xff;
    const recs = [_][]const u8{ valid2, rbuf[0..orig3.len] };
    const bad_peers = dwire.encode_frame(
        &r.frame_buf,
        &.{ .peers = &recs },
        dwire.max_frame_bytes,
    ) catch unreachable;
    _ = srv_rig.mux.write_stream(sid, bad_peers) catch unreachable;
    _ = transfer_mux(srv_rig, cli_rig, &r.pkt_buf) catch unreachable;

    const pump_res = cli.pump(&cli_rig.mux, base_now_ms + 50, base_now_s);
    if (!std.meta.isError(pump_res) or cli.phase != .closed) {
        return ctx.fail(.atomic_batch_violated, 9, "tampered Peers batch accepted");
    }
    const leaked = book_a.get(r.node_id(2)) != null or r.fault == .leak_partial_bad_batch;
    if (leaked) {
        return ctx.fail(.atomic_batch_violated, 10, "valid record imported from bad batch");
    }
    mix_u64(hasher, bad_peers.len);
    assert(book_a.get(r.node_id(3)) == null);
    return .{ .ok = true, .steps = 6 };
}

fn check_adv_hello_drop_vs_close(
    r: *Runner,
    rng: *Random,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    const cli = &r.sess_cli;
    const srv = &r.sess_srv;
    const cli_rig = &r.mux_cli;
    const srv_rig = &r.mux_srv;
    assert(r.initialized);
    init_session_pair(r, rng, 65_536);
    cli.pump(&cli_rig.mux, base_now_ms, base_now_s) catch unreachable;
    _ = transfer_mux(cli_rig, srv_rig, &r.pkt_buf) catch unreachable;
    _ = sniff_accept(r, base_now_ms) catch unreachable;
    const sid = srv.stream_id.?;

    const pub_hello = dwire.encode_frame(
        &r.frame_buf,
        &.{ .hello = r.pub_rec(0) },
        dwire.max_frame_bytes,
    ) catch unreachable;
    _ = cli_rig.mux.write_stream(sid, pub_hello) catch unreachable;
    _ = transfer_mux(cli_rig, srv_rig, &r.pkt_buf) catch unreachable;
    srv.pump(&srv_rig.mux, base_now_ms + 10, base_now_s) catch {
        return ctx.fail(.session_lifecycle_violated, 13, "out-of-scope hello closed session");
    };
    if (srv.phase != .active or srv.stats().hellos_dropped == 0) {
        return ctx.fail(.session_lifecycle_violated, 14, "out-of-scope hello not dropped");
    }

    const wrong_hello = dwire.encode_frame(
        &r.frame_buf,
        &.{ .hello = r.loop_rec(2) },
        dwire.max_frame_bytes,
    ) catch unreachable;
    _ = cli_rig.mux.write_stream(sid, wrong_hello) catch unreachable;
    _ = transfer_mux(cli_rig, srv_rig, &r.pkt_buf) catch unreachable;
    const res = srv.pump(&srv_rig.mux, base_now_ms + 20, base_now_s);
    if (!std.meta.isError(res) or srv.phase != .closed) {
        return ctx.fail(.adversarial_accepted, 15, "wrong-author hello not closed");
    }
    mix_u64(hasher, wrong_hello.len);
    assert(srv.stats().protocol_errors >= 1);
    return .{ .ok = true, .steps = 6 };
}

fn check_adv_services_node_id_mismatch(
    r: *Runner,
    rng: *Random,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    const cli = &r.sess_cli;
    const cli_rig = &r.mux_cli;
    const srv_rig = &r.mux_srv;
    assert(r.initialized);
    init_session_pair(r, rng, 65_536);
    cli.pump(&cli_rig.mux, base_now_ms, base_now_s) catch unreachable;
    _ = transfer_mux(cli_rig, srv_rig, &r.pkt_buf) catch unreachable;
    const sid = cli.stream_id.?;

    const bad_svcs = dwire.encode_frame(&r.frame_buf, &.{ .services = .{
        .node_id = r.node_id(4),
        .expires_at_unix_secs = base_now_s + 30,
        .summaries = &.{},
    } }, dwire.max_frame_bytes) catch unreachable;
    _ = srv_rig.mux.write_stream(sid, bad_svcs) catch unreachable;
    _ = transfer_mux(srv_rig, cli_rig, &r.pkt_buf) catch unreachable;
    const res = cli.pump(&cli_rig.mux, base_now_ms + 30, base_now_s);
    if (!std.meta.isError(res) or cli.phase != .closed) {
        return ctx.fail(.adversarial_accepted, 18, "mismatched Services node_id accepted");
    }
    mix_u64(hasher, bad_svcs.len);
    assert(cli.stats().protocol_errors >= 1);
    return .{ .ok = true, .steps = 4 };
}

fn check_adv_open_cap_and_hello_order(
    r: *Runner,
    rng: *Random,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    const cli = &r.sess_cli;
    const srv = &r.sess_srv;
    const cli_rig = &r.mux_cli;
    const srv_rig = &r.mux_srv;
    assert(r.initialized);

    // D4: exchange_complete stays false until peer Hello is handled.
    init_session_pair(r, rng, 65_536);
    cli.pump(&cli_rig.mux, base_now_ms, base_now_s) catch unreachable;
    _ = transfer_mux(cli_rig, srv_rig, &r.pkt_buf) catch unreachable;
    const csid = cli.stream_id.?;
    const ep = dwire.encode_frame(&r.frame_buf, &.{ .peers = &.{} }, dwire.max_frame_bytes) catch
        unreachable;
    const es = dwire.encode_frame(&r.frame_buf2, &.{ .services = .{
        .node_id = r.node_id(1),
        .expires_at_unix_secs = base_now_s + 30,
        .summaries = &.{},
    } }, dwire.max_frame_bytes) catch unreachable;
    _ = srv_rig.mux.write_stream(csid, ep) catch unreachable;
    _ = srv_rig.mux.write_stream(csid, es) catch unreachable;
    _ = transfer_mux(srv_rig, cli_rig, &r.pkt_buf) catch unreachable;
    cli.pump(&cli_rig.mux, base_now_ms, base_now_s) catch unreachable;
    if (cli.stats().exchange_complete) {
        return ctx.fail(.session_lifecycle_violated, 19, "D4 completed without peer Hello");
    }

    // D5: 2 open GetServices succeed; 3rd open before flush closes REG_CLOSE_5.
    init_session_pair(r, rng, 65_536);
    const sid = cli_rig.mux.open_stream(.bidi) catch unreachable;
    var pbuf: [32]u8 = undefined;
    const pre = dwire.encode_stream_prelude(&pbuf, null, 65_536) catch unreachable;
    const gs = dwire.encode_frame(
        &r.frame_buf,
        &.{ .get_services = .{} },
        dwire.max_frame_bytes,
    ) catch unreachable;
    _ = cli_rig.mux.write_stream(sid, pre) catch unreachable;
    _ = cli_rig.mux.write_stream(sid, gs) catch unreachable;
    _ = cli_rig.mux.write_stream(sid, gs) catch unreachable;
    _ = transfer_mux(cli_rig, srv_rig, &r.pkt_buf) catch unreachable;
    _ = sniff_accept(r, base_now_ms) catch unreachable;
    srv.pump(&srv_rig.mux, base_now_ms, base_now_s) catch {
        return ctx.fail(.session_lifecycle_violated, 20, "D5 2 open GetServices rejected");
    };
    if (srv.phase != .active or srv.stats().get_services_served != 2) {
        return ctx.fail(.session_lifecycle_violated, 21, "D5 2 open GetServices not served");
    }

    init_session_pair(r, rng, 65_536);
    const sid2 = cli_rig.mux.open_stream(.bidi) catch unreachable;
    _ = cli_rig.mux.write_stream(sid2, pre) catch unreachable;
    for (0..3) |_| _ = cli_rig.mux.write_stream(sid2, gs) catch unreachable;
    _ = transfer_mux(cli_rig, srv_rig, &r.pkt_buf) catch unreachable;
    _ = sniff_accept(r, base_now_ms) catch unreachable;
    const over_res = srv.pump(&srv_rig.mux, base_now_ms, base_now_s);
    if (!std.meta.isError(over_res) or srv.phase != .closed) {
        return ctx.fail(.adversarial_accepted, 22, "D5 3 open GetServices accepted");
    }
    mix_u64(hasher, gs.len);
    assert(srv.phase == .closed);
    return .{ .ok = true, .steps = 6 };
}

// =============================================================================
// Suite 5: Local Sequence Pure Logic & PeerBook / Endpoint Stateful DST
// =============================================================================

fn eval_local_and_peers(r: *Runner, ctx: CaseCtx) CaseResult {
    assert(r.initialized and ctx.suite == .local_and_peers);
    var rng = Random{ .state = ctx.seed ^ 0x6606 };
    var hasher = c.hash_init("DiscSuite5Peer01".*);

    const l_res = check_discovery_local_pure(r, &rng, ctx, &hasher);
    if (!l_res.ok) return l_res;
    const p_res = check_peer_book_leases_and_quarantine(r, ctx, &hasher);
    if (!p_res.ok) return p_res;
    const s_res = check_peer_book_snapshot(r, &rng, ctx, &hasher);
    if (!s_res.ok) return s_res;
    const e_res = check_endpoint_invariants(&rng, ctx, &hasher);
    if (!e_res.ok) return e_res;

    const pb = &r.peer_book;
    assert(pb.count() <= pbook.PeerBook.max_peers);
    return finish_case(&hasher, 24);
}

fn check_discovery_local_pure(
    r: *Runner,
    rng: *Random,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    assert(r.initialized);
    const id = r.node_id(0);
    const net: rules.Network = switch (rng.below(3)) {
        0 => .mainnet,
        1 => .testnet,
        else => .regtest,
    };
    const now_s = base_now_s + rng.below(100_000);
    const seq1 = dlocal.next_sequence(null, now_s) catch {
        return ctx.fail(.local_seq_violated, 1, "initial next_sequence failed");
    };
    // Clock rollback must still strictly advance sequence.
    const seq2 = dlocal.next_sequence(seq1, now_s -| 500) catch {
        return ctx.fail(.local_seq_violated, 2, "rollback next_sequence failed");
    };
    if (seq2 <= seq1) return ctx.fail(.local_seq_violated, 3, "sequence not monotonic");

    const exp = dlocal.compute_expiry(now_s, dlocal.default_record_ttl_secs) catch {
        return ctx.fail(.local_seq_violated, 4, "compute_expiry failed");
    };
    const lead = dlocal.default_refresh_lead_secs;
    if (!dlocal.is_record_fresh(exp, exp - lead - 1, lead) or
        dlocal.is_record_fresh(exp, exp - lead, lead))
    {
        return ctx.fail(.local_seq_violated, 5, "freshness lead boundary wrong");
    }
    var raw = dlocal.encode_sequence_file(net, id, seq2);
    const dec = dlocal.decode_sequence_file(&raw, net, id) catch {
        return ctx.fail(.local_seq_violated, 6, "seq file decode failed");
    };
    if (dec != seq2) return ctx.fail(.local_seq_violated, 7, "seq file value mismatch");

    // Flip random byte in sealed sequence record -> must fail closed.
    raw[rng.below(dlocal.seq_file_bytes)] ^= 0x01;
    if (dlocal.decode_sequence_file(&raw, net, id)) |_| {
        return ctx.fail(.local_seq_violated, 8, "tampered seq file accepted");
    } else |_| {}
    // D8: advertised_services includes zakura.service_discovery.v1 and is strictly sorted.
    var has_sd = false;
    for (dlocal.advertised_services, 0..) |svc, idx| {
        if (std.mem.eql(u8, svc, drec.service_service_discovery)) has_sd = true;
        if (idx > 0 and
            std.mem.order(u8, dlocal.advertised_services[idx - 1], svc) != .lt)
        {
            return ctx.fail(.local_seq_violated, 8, "D8 advertised_services unsorted");
        }
    }
    if (!has_sd) return ctx.fail(.local_seq_violated, 8, "D8 missing service_discovery.v1");
    mix_u64(hasher, seq2);
    assert(dlocal.context_for(net, now_s).network_id == dlocal.network_id_for(net));
    return .{ .ok = true, .steps = 8 };
}

fn check_peer_book_leases_and_quarantine(
    r: *Runner,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    assert(r.initialized);
    const pb = &r.peer_book;
    pb.init(.{
        .network = .regtest,
        .scope = .loopback_only,
        .self_node_id = r.node_id(0),
        .seed = ctx.seed ^ 0x9999,
        .max_active_leases = 2,
    }) catch return ctx.fail(.peer_book_violated, 9, "pb init failed");

    const now_ms: u64 = 10_000;
    for (1..5) |i| {
        const ep = pbook.Endpoint.loopback_v4(@intCast(19_000 + i));
        const pid = r.node_id(i);
        if (i <= 2) {
            pb.add_seed(pid, ep, now_ms) catch {
                return ctx.fail(.peer_book_violated, 10, "add_seed failed");
            };
        } else {
            _ = pb.learn_peer(pid, ep, now_ms) catch {
                return ctx.fail(.peer_book_violated, 11, "learn_peer failed");
            };
        }
    }
    const l1 = (pb.select_next_dial(now_ms) catch null) orelse {
        return ctx.fail(.peer_book_violated, 12, "missing lease 1");
    };
    const l2 = (pb.select_next_dial(now_ms) catch null) orelse {
        return ctx.fail(.peer_book_violated, 13, "missing lease 2");
    };
    if (l2.lease_id <= l1.lease_id or (pb.select_next_dial(now_ms) catch null) != null) {
        return ctx.fail(.peer_book_violated, 14, "lease cap or monotonicity broken");
    }
    pb.on_connected(l1.lease_id, l1.node_id, now_ms + 50) catch {
        return ctx.fail(.peer_book_violated, 15, "on_connected l1 failed");
    };
    pb.on_success(l1.lease_id, now_ms + 100) catch {
        return ctx.fail(.peer_book_violated, 16, "on_success l1 failed");
    };
    pb.on_disconnected(l1.lease_id, .clean, now_ms + 200) catch {
        return ctx.fail(.peer_book_violated, 17, "on_disconnected l1 failed");
    };
    const stale_res = pb.on_disconnected(l1.lease_id, .clean, now_ms + 250);
    if (!std.meta.isError(stale_res) or r.fault == .corrupt_peer_book_lease) {
        return ctx.fail(.peer_book_violated, 18, "stale lease accepted");
    }
    if (pb.on_connected(l2.lease_id, r.node_id(9), now_ms + 300)) |_| {
        return ctx.fail(.peer_book_violated, 19, "key mismatch accepted");
    } else |_| {}
    if (pb.active_count() != 0 or !pb.lookup_by_node_id(l2.node_id).?.quarantined) {
        return ctx.fail(.peer_book_violated, 20, "mismatch quarantine failed");
    }
    mix_u64(hasher, l2.lease_id);
    assert(pb.active_count() == 0);
    return .{ .ok = true, .steps = 8 };
}

fn check_peer_book_snapshot(
    r: *Runner,
    rng: *Random,
    ctx: CaseCtx,
    hasher: *Hasher,
) CaseResult {
    const pb = &r.peer_book;
    const sbuf = &r.snap_buf;
    assert(r.initialized and pb.count() == 4);
    const now_ms: u64 = 10_500;
    const snap = pb.encode_snapshot(sbuf, now_ms) catch {
        return ctx.fail(.peer_book_violated, 21, "snapshot encode failed");
    };
    const restored = pb.restore_snapshot(snap, now_ms + 1_000) catch {
        return ctx.fail(.peer_book_violated, 22, "snapshot restore failed");
    };
    if (restored != 4) return ctx.fail(.peer_book_violated, 22, "restored count mismatch");
    if (pb.restore_snapshot(snap[0 .. snap.len - 1], now_ms + 1_000)) |_| {
        return ctx.fail(.peer_book_violated, 22, "truncated snapshot accepted");
    } else |_| {}
    sbuf[rng.below(@intCast(snap.len))] ^= 0x80;
    if (pb.restore_snapshot(sbuf[0..snap.len], now_ms + 1_000)) |_| {
        return ctx.fail(.peer_book_violated, 23, "tampered snapshot accepted");
    } else |_| {}
    mix_u64(hasher, snap.len);
    assert(pb.active_count() == 0);
    return .{ .ok = true, .steps = 4 };
}

fn check_endpoint_invariants(rng: *Random, ctx: CaseCtx, hasher: *Hasher) CaseResult {
    assert(ctx.suite == .local_and_peers);
    const port: u16 = @intCast(1024 + rng.below(60_000));
    var fmt_buf: [ep_mod.max_formatted_len]u8 = undefined;
    const a4 = std.net.Address.initIp4(.{ 127, 0, 0, 1 }, port);
    const txt = ep_mod.format(a4, &fmt_buf) catch {
        return ctx.fail(.peer_book_violated, 24, "endpoint format failed");
    };
    const back = ep_mod.parse(txt) catch {
        return ctx.fail(.peer_book_violated, 24, "endpoint parse failed");
    };
    const peer = ep_mod.to_peer(back) catch {
        return ctx.fail(.peer_book_violated, 24, "endpoint to_peer failed");
    };
    const round = ep_mod.from_peer(peer) catch {
        return ctx.fail(.peer_book_violated, 24, "endpoint from_peer failed");
    };
    if (round.getPort() != port) return ctx.fail(.peer_book_violated, 24, "port mismatch");
    if (ep_mod.parse("0.0.0.0:8233")) |_| {
        return ctx.fail(.peer_book_violated, 24, "unspecified v4 accepted");
    } else |_| {}
    if (ep_mod.parse("[::ffff:127.0.0.1]:8233")) |_| {
        return ctx.fail(.peer_book_violated, 24, "v4-mapped v6 accepted");
    } else |_| {}
    mix_u64(hasher, port);
    assert(txt.len >= 9);
    return .{ .ok = true, .steps = 4 };
}

// =============================================================================
// Shared Session / StreamMux Helpers
// =============================================================================

fn init_session_pair(r: *Runner, rng: *Random, init_window: u64) void {
    assert(r.initialized and init_window >= 2_048);
    var dk_a: [32]u8 = undefined;
    var dk_b: [32]u8 = undefined;
    rng.fill(&dk_a);
    rng.fill(&dk_b);
    const ctx0 = base_ctx(base_now_s);
    const id0 = r.node_id(0);
    const id1 = r.node_id(1);
    const book_a = &r.book_a;
    const book_b = &r.book_b;
    const cli = &r.sess_cli;
    const srv = &r.sess_srv;
    const cli_rig = &r.mux_cli;
    const srv_rig = &r.mux_srv;
    book_a.init(.{
        .local_node_id = id0,
        .disclosure_key = dk_a,
        .scope = .loopback_only,
    });
    book_b.init(.{
        .local_node_id = id1,
        .disclosure_key = dk_b,
        .scope = .loopback_only,
    });
    _ = book_a.ingest_local(r.loop_rec(0), ctx0) catch unreachable;
    _ = book_b.ingest_local(r.loop_rec(1), ctx0) catch unreachable;
    cli_rig.init(.client, init_window);
    srv_rig.init(.server, init_window);
    cli.init(book_a, id1, .client, base_now_ms, base_now_s) catch unreachable;
    srv.init(book_b, id0, .server, base_now_ms, base_now_s) catch unreachable;
    cli.set_peer_addr(Runner.loop_addr(1));
    srv.set_peer_addr(Runner.loop_addr(0));
    assert(cli.phase == .awaiting_stream and srv.phase == .awaiting_stream);
}

fn transfer_mux(src: *MuxRig, dst: *MuxRig, pkt: *[1_200]u8) !u32 {
    const smux = &src.mux;
    const dmux = &dst.mux;
    assert(smux.config.role != dmux.config.role);
    var count: u32 = 0;
    while (count < 256) : (count += 1) {
        const pn = src.pn;
        const emitted = (try smux.poll_frame(pn, pkt)) orelse break;
        src.pn += 1;
        const decoded = try qframe.decode_frame(pkt[0..emitted.bytes_written], .application);
        try dmux.on_frame(decoded.frame);
        smux.on_packet_acked(pn);
    }
    assert(count <= 256);
    return count;
}

fn sniff_accept(r: *Runner, now_ms: u64) !bool {
    const srv = &r.sess_srv;
    const srv_rig = &r.mux_srv;
    const srv_mux = &srv_rig.mux;
    assert(r.initialized);
    if (srv.stream_id != null) return false;
    var sid: u64 = 0;
    while (sid <= 16) : (sid += 4) {
        const info = srv_mux.stream_info(sid) catch continue;
        if (info.readable_bytes < v2_codec.stream_prelude_min_bytes) continue;
        const peek = srv_mux.peek_stream(sid) catch continue;
        if (peek.len < 13 or !std.mem.eql(u8, peek[0..4], "ZKST")) continue;
        var prelude_bytes: [13]u8 = undefined;
        const res = try srv_mux.read_stream(sid, &prelude_bytes);
        assert(res.bytes == 13);
        const pre = try dwire.decode_stream_prelude(&prelude_bytes);
        try srv.set_outbound_frame_cap(pre.max_frame_bytes);
        try srv.accept(sid, now_ms);
        return true;
    }
    assert(srv.stream_id == null);
    return false;
}

fn pump_pair(r: *Runner, now_ms: u64, now_s: u64, rounds: usize) !void {
    const cli = &r.sess_cli;
    const srv = &r.sess_srv;
    const cli_rig = &r.mux_cli;
    const srv_rig = &r.mux_srv;
    assert(r.initialized and rounds >= 1 and rounds <= 64);
    for (0..rounds) |_| {
        try cli.pump(&cli_rig.mux, now_ms, now_s);
        _ = try transfer_mux(cli_rig, srv_rig, &r.pkt_buf);
        _ = try sniff_accept(r, now_ms);
        try srv.pump(&srv_rig.mux, now_ms, now_s);
        _ = try transfer_mux(srv_rig, cli_rig, &r.pkt_buf);
    }
    assert(cli.phase == .active);
}

fn make_summaries(height: u32, with_finalized: bool) dsess.LocalSummaries {
    assert(height <= v2_codec.height_max);
    assert(height > 0);
    return .{
        .header_sync = .{
            .best_height = height,
            .best_hash = [_]u8{0xab} ** 32,
            .finalized_height = if (with_finalized) height -| 10 else null,
            .serving_headers = true,
            .inbound_slots_free = 4,
            .inbound_slots_max = 16,
            .outbound_slots_free = 2,
            .outbound_slots_max = 8,
        },
        .block_sync = .{
            .servable_low = 0,
            .servable_high = height,
            .tip_hash = [_]u8{0xcd} ** 32,
            .free_slots = 4,
            .max_blocks_per_response = 64,
            .max_response_bytes = 8 * 1024 * 1024,
        },
    };
}

test {
    _ = @import("discovery_test.zig");
}
