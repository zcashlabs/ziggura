//! Deterministic simulation and seeded property-testing harness for Zakura P2P v2
//! Specs 00, 01, and 02:
//! - Spec 00: Architecture, ALPN `p2p-v2/5`, protocol version 5, capability & stream registries.
//! - Spec 01: QUIC v1 transport, 3x anti-amplification, Retry, hybrid `X25519MLKEM1024`,
//!   strict ID-6 Ed25519, ML-DSA-65 `ZakuraIdentity`, `NodeKeyList`, `NodeCredential` SPKI,
//!   composite `0xFE65` signatures, prefix/earlier `NodeId` proofs, and lossy/reordered delivery.
//! - Spec 02: Wire primitives (`CompactSize`, `BoundedReader`, 8-byte framing, stream preludes),
//!   control handshake (`ControlHello`/`ControlAck`, extension tail, clamping, self-connect),
//!   stream opener/collision tiebreak, `Exchange` prelude/frame fragmentation & timeouts,
//!   `StreamMux` + `PendingTx` backpressure, `DiscardSet` hygiene, and `ByteBucket` regulation.
//!
//! Discipline: zero recursion, bounded loops, zero ambient time or OS RNG, one startup
//! `Runner` allocation per `run`, zero hot-path allocations, and deterministic Blake2b256 digest.

const std = @import("std");
const assert = std.debug.assert;
const common = @import("../../common/root.zig");
const quic = @import("../../quic/root.zig");
const wire = @import("../../wire/root.zig");
const p2p = @import("../../p2p/root.zig");

const c = common.codec;
const seed_mod = common.seed;
const v2 = wire.v2;
const tx_relay = wire.tx_relay;
const disc_wire = wire.discovery.wire;
const bp_wire = wire.propagation.wire;
const qauth = quic.auth;
const qhybrid = quic.tls.hybrid;
const qconn = quic.connection;
const qlisten = quic.listener;
const qstreams = quic.streams;
const ex_mod = p2p.v2_exchange;
const ctrl_mod = p2p.v2_exchange_control;
const link_mux = p2p.v2_link_mux;

pub const max_cases: u32 = 65_536;

pub const Error = std.mem.Allocator.Error || error{
    InvalidCaseCount,
    PropertyFailed,
};

pub const Suite = enum(u8) {
    registry_wire = 0,
    pq_identity_tls = 1,
    quic_transport_dst = 2,
    control_handshake = 3,
    prelude_framing_dst = 4,
    mux_session_hygiene = 5,
};

pub const FailureClass = enum(u8) {
    none = 0,
    registry_wire_mismatch,
    pq_identity_mismatch,
    quic_transport_mismatch,
    control_handshake_mismatch,
    prelude_framing_mismatch,
    mux_session_mismatch,
};

pub const Fault = enum(u8) {
    none = 0,
    corrupt_wire_cap,
    corrupt_pq_verify,
    corrupt_quic_amplification,
    corrupt_control_clamp,
    corrupt_prelude_policy,
    corrupt_mux_hygiene,
};

pub const Report = struct {
    seed: u64,
    cases: u32,
    steps: u64,
    digest: [32]u8,
};

/// Reproducible counterexample populated when `run` returns `error.PropertyFailed`.
/// `detail` points into `storage` while `Failure` stays pinned; `text()` is always safe.
pub const Failure = struct {
    seed: u64 = 0,
    steps: u32 = 0,
    suite: Suite = .registry_wire,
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

const suite_count: u64 = std.meta.fields(Suite).len;
const mini_slots: usize = 4;
const mini_buf: usize = 64;
const mini_ranges: usize = 8;
const mini_flight: usize = 16;

comptime {
    assert(suite_count == 6);
    assert(max_cases == 65_536);
    assert(@intFromEnum(FailureClass.none) == 0);
    assert(@intFromEnum(Fault.none) == 0);
}

const MiniMuxBufs = struct {
    streams: [mini_slots]qstreams.StreamSlot,
    recv_bytes: [mini_slots * mini_buf]u8,
    recv_ranges: [mini_slots * mini_ranges]qstreams.RecvRange,
    send_bytes: [mini_slots * mini_buf]u8,
    send_ranges: [mini_slots * mini_ranges]qstreams.ByteRange,
    in_flight: [mini_flight]qstreams.InFlightFrame,

    fn storage(self: *MiniMuxBufs) qstreams.Storage {
        assert(self.streams.len == mini_slots);
        assert(self.recv_bytes.len == mini_slots * mini_buf);
        return .{
            .streams = &self.streams,
            .recv_bytes = &self.recv_bytes,
            .recv_ranges = &self.recv_ranges,
            .send_bytes = &self.send_bytes,
            .send_ranges = &self.send_ranges,
            .in_flight = &self.in_flight,
        };
    }
};

const NetSlot = struct {
    used: bool = false,
    deliver_at: u64 = 0,
    len: u16 = 0,
    bytes: [qconn.mtu]u8 = undefined,
};

const NetQueue = struct {
    const cap: usize = 24;
    slots: [cap]NetSlot = [_]NetSlot{.{}} ** cap,

    fn clear(self: *NetQueue) void {
        assert(self.slots.len == cap);
        for (&self.slots) |*s| s.used = false;
        assert(!self.slots[0].used);
    }

    fn push(self: *NetQueue, data: []const u8, deliver_at: u64) bool {
        assert(data.len <= qconn.mtu);
        for (&self.slots) |*s| {
            if (!s.used) {
                s.used = true;
                s.deliver_at = deliver_at;
                s.len = @intCast(data.len);
                @memcpy(s.bytes[0..data.len], data);
                assert(s.len == data.len);
                return true;
            }
        }
        assert(self.slots[cap - 1].used);
        return false;
    }

    fn pop_ready(self: *NetQueue, now: u64, out: *[qconn.mtu]u8) ?[]u8 {
        var best: ?usize = null;
        for (&self.slots, 0..) |*s, idx| {
            if (!s.used or s.deliver_at > now) continue;
            if (best == null or s.deliver_at < self.slots[best.?].deliver_at) {
                best = idx;
            }
        }
        const pick = best orelse {
            assert(self.slots.len == cap);
            return null;
        };
        const len: usize = self.slots[pick].len;
        @memcpy(out[0..len], self.slots[pick].bytes[0..len]);
        self.slots[pick].used = false;
        assert(len <= qconn.mtu);
        assert(!self.slots[pick].used);
        return out[0..len];
    }
};

const Runner = struct {
    fault: Fault,
    client_mem: qconn.Memory,
    server_mem: qconn.Memory,
    client: qconn.Client,
    server: qlisten.Server,
    id_a: qauth.ZakuraIdentity,
    id_b: qauth.ZakuraIdentity,
    hybrid_kx: qhybrid.HybridKeyExchange,
    hybrid_enc: qhybrid.HybridEncapsulation,
    earlier_ids: [qauth.max_earlier_node_ids][32]u8,
    comp_sig: [qauth.composite_sig_bytes]u8,
    cred_buf: [qauth.max_credential_bytes]u8,
    spki_buf: [qauth.max_credential_spki_bytes]u8,
    net_c2s: NetQueue,
    net_s2c: NetQueue,
    dgram_a: [qconn.mtu]u8,
    dgram_b: [qconn.mtu]u8,
    ctrl_rx_a: [2048]u8,
    ctrl_rx_b: [2048]u8,
    hdr_rx_a: [4096]u8,
    hdr_rx_b: [4096]u8,
    blk_rx_a: [4096]u8,
    blk_rx_b: [4096]u8,
    ex_a: ex_mod.Exchange,
    ex_b: ex_mod.Exchange,
    ctrl_a: ctrl_mod.ControlState,
    ctrl_b: ctrl_mod.ControlState,
    out_a: [4096]u8,
    out_b: [4096]u8,
    wire_buf: [4096]u8,
    scratch: [512]u8,
    mux_bufs_a: MiniMuxBufs,
    mux_bufs_b: MiniMuxBufs,
    mux_a: qstreams.StreamMux,
    mux_b: qstreams.StreamMux,
};

const CaseResult = struct {
    ok: bool,
    steps: u32 = 0,
    digest: c.Hash = c.zero,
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

/// Maps any case seed deterministically to one of the 6 transport/handshake suites.
/// Re-running `run_with_fault(alloc, failure.seed, 1, &f, fault)` always replays the same suite.
pub fn suite_for_seed(case_seed: u64) Suite {
    comptime assert(suite_count == 6);
    const out: Suite = @enumFromInt(case_seed % suite_count);
    assert(@intFromEnum(out) < suite_count);
    return out;
}

/// Runs `cases` deterministic Specs 00/01/02 property cases starting at `seed`.
/// Allocates one `Runner` at startup and performs zero heap allocations during cases.
pub fn run(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
) Error!Report {
    assert(@sizeOf(Report) >= 48);
    assert(@sizeOf(Failure) >= 256);
    return run_with_fault(allocator, seed, cases, failure, .none);
}

/// Runs `cases` deterministic cases with an optional fault injection hook to verify
/// failure detection, failure class reporting, and single-seed replay.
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
    runner.fault = fault;

    var hasher = c.hash_init("ZakuraP2pTr00001".*);
    var total_steps: u64 = 0;
    var i: u32 = 0;
    while (i < cases) : (i += 1) {
        const case_seed = seed +% i;
        const suite = suite_for_seed(case_seed);
        const outcome = run_suite(runner, case_seed, i, suite, failure);
        if (!outcome.ok) return error.PropertyFailed;
        total_steps += outcome.steps;
        mix_u64(&hasher, case_seed);
        hasher.update(&outcome.digest);
    }
    assert(i == cases);
    assert(total_steps >= cases);
    var digest_out: [32]u8 = undefined;
    hasher.final(&digest_out);
    return .{ .seed = seed, .cases = cases, .steps = total_steps, .digest = digest_out };
}

fn run_suite(
    runner: *Runner,
    case_seed: u64,
    case_index: u32,
    suite: Suite,
    failure: *Failure,
) CaseResult {
    assert(case_index < max_cases);
    assert(@intFromEnum(suite) < suite_count);
    const ctx = CaseCtx{
        .failure = failure,
        .seed = case_seed,
        .index = case_index,
        .suite = suite,
    };
    return switch (suite) {
        .registry_wire => eval_registry_wire(runner, ctx),
        .pq_identity_tls => eval_pq_identity_tls(runner, ctx),
        .quic_transport_dst => eval_quic_transport_dst(runner, ctx),
        .control_handshake => eval_control_handshake(runner, ctx),
        .prelude_framing_dst => eval_prelude_framing_dst(runner, ctx),
        .mux_session_hygiene => eval_mux_session_hygiene(runner, ctx),
    };
}

fn mix_u64(hasher: *std.crypto.hash.blake2.Blake2b256, value: u64) void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, value, .little);
    assert(buf.len == 8);
    assert(std.mem.readInt(u64, &buf, .little) == value);
    hasher.update(&buf);
}

fn finish_case(hasher: *std.crypto.hash.blake2.Blake2b256, steps: u32) CaseResult {
    assert(steps >= 1);
    var out: c.Hash = undefined;
    hasher.final(&out);
    assert(out.len == 32);
    return .{ .ok = true, .steps = steps, .digest = out };
}

fn expect_err(comptime T: type, result: anyerror!T, expected: anyerror) bool {
    comptime assert(@sizeOf(T) >= 0);
    if (result) |_| {
        return false;
    } else |err| {
        assert(err != error.OutOfMemory);
        return err == expected;
    }
}

// =============================================================================
// Suite 0: Spec 00 Registry + Spec 02 Wire Primitives, Frames & Preludes
// =============================================================================

fn eval_registry_wire(runner: *Runner, ctx: CaseCtx) CaseResult {
    assert(ctx.suite == .registry_wire);
    var rng = seed_mod.Random{ .state = ctx.seed ^ 0x1001_0001 };
    var hasher = c.hash_init("TrSuite00RegWire".*);

    if (!check_spec00_registry(&hasher)) {
        return ctx.fail(.registry_wire_mismatch, 1, "spec00-registry");
    }
    if (!check_compact_size_and_reader(runner, &rng, &hasher)) {
        return ctx.fail(.registry_wire_mismatch, 2, "wire-primitives");
    }
    if (!check_frame_and_preludes(runner, &rng, &hasher)) {
        return ctx.fail(.registry_wire_mismatch, 3, "frames-preludes");
    }
    assert(runner.fault != .corrupt_wire_cap);
    return finish_case(&hasher, 3);
}

fn check_spec00_registry(hasher: *std.crypto.hash.blake2.Blake2b256) bool {
    assert(v2.protocol_version_current == 5);
    if (v2.protocol_for_alpn(v2.alpn_current) != 5) return false;
    const bad_alpns = [_][]const u8{
        "",         "p2p-v2/",   "p2p-v2/0",  "p2p-v2/1", "p2p-v2/4",
        "p2p-v2/6", "p2p-v2/05", "p2p-v2/5 ", "p2p-v2/a", "p2p-v3/5",
    };
    for (bad_alpns) |bad| {
        if (v2.protocol_for_alpn(bad) != null) return false;
    }

    // Spec 00 §4.2: shipped capability bits (8, 9, 10, 11, 13) disjoint; retired bits unused.
    const caps = [_]u64{
        v2.handshake.cap_block_sync_regulated,
        v2.handshake.cap_discovery,
        v2.handshake.cap_header_sync,
        tx_relay.cap_tx_relay,
        bp_wire.capability,
    };
    const retired_mask: u64 = 0x00ff | (@as(u64, 1) << 12);
    var seen_caps: u64 = 0;
    for (caps) |bit| {
        if (@popCount(bit) != 1 or (seen_caps & bit) != 0) return false;
        if ((bit & retired_mask) != 0) return false;
        seen_caps |= bit;
    }
    if (disc_wire.capability != v2.handshake.cap_discovery) return false;

    // Spec 00 §4.3: 7 persistent stream kinds & versions mutually distinct.
    const kinds = [_][2]u16{
        .{ disc_wire.stream_kind, disc_wire.stream_version },
        .{ v2.header_sync.stream_kind, v2.header_sync.stream_version },
        .{ v2.block_sync.stream_kind, v2.block_sync.stream_version },
        .{ tx_relay.data_stream_kind, tx_relay.data_stream_version },
        .{ tx_relay.state_stream_kind, tx_relay.state_stream_version },
        .{ bp_wire.control_stream_kind, bp_wire.stream_version },
        .{ bp_wire.data_stream_kind, bp_wire.stream_version },
    };
    for (kinds, 0..) |a, i| {
        for (kinds[i + 1 ..]) |b| {
            if (a[0] == b[0]) return false;
        }
    }
    assert(@popCount(seen_caps) == 5);
    mix_u64(hasher, seen_caps);
    return true;
}

fn check_compact_size_and_reader(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    assert(runner.wire_buf.len >= 64);
    const bounds = [_]u64{
        0,                  1,                     0xfc,        0xfd,
        0xffff,             0x1_0000,              0xffff_ffff, 0x1_0000_0000,
        rng.next() & 0xfff, rng.next() & 0xffffff, rng.next(),
    };
    for (bounds) |val| {
        const n = v2.codec.write_compact_size(&runner.wire_buf, val) catch return false;
        var r = v2.BoundedReader.init(runner.wire_buf[0..n]);
        const got = r.read_compact_size() catch return false;
        if (got != val or r.remaining() != 0) return false;
        mix_u64(hasher, got ^ n);
    }

    // Non-canonical CompactSize encodings MUST fail closed.
    const non_canon = [_][]const u8{
        &.{ 0xfd, 0x00, 0x00 },
        &.{ 0xfd, 0xfc, 0x00 },
        &.{ 0xfe, 0xff, 0xff, 0x00, 0x00 },
        &.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00 },
    };
    for (non_canon) |raw| {
        var r = v2.BoundedReader.init(raw);
        if (!expect_err(u64, r.read_compact_size(), error.NonCanonicalCompactSize)) return false;
    }

    // Bool strictness (0/1 valid, 2..255 rejected) and height <= 2^31-1.
    const bad_bool = [_]u8{@intCast(2 + rng.below(254))};
    var rb = v2.BoundedReader.init(&bad_bool);
    if (!expect_err(bool, rb.read_bool(), error.InvalidBool)) return false;

    var hbuf: [4]u8 = undefined;
    std.mem.writeInt(u32, &hbuf, v2.codec.height_max, .little);
    var rh_ok = v2.BoundedReader.init(&hbuf);
    if ((rh_ok.read_height() catch return false) != v2.codec.height_max) return false;
    std.mem.writeInt(u32, &hbuf, v2.codec.height_max + 1, .little);
    var rh_bad = v2.BoundedReader.init(&hbuf);
    if (!expect_err(u32, rh_bad.read_height(), error.HeightOutOfRange)) return false;

    // Trailing bytes rejected by finish().
    var rt = v2.BoundedReader.init(&.{ 1, 2 });
    if ((rt.read_bool() catch return false) != true) return false;
    if (!expect_err(void, rt.finish(), error.TrailingBytes)) return false;
    assert(v2.codec.height_max == 0x7fff_ffff);
    return true;
}

fn check_frame_and_preludes(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    assert(runner.wire_buf.len >= 512);
    assert(v2.frame_header_bytes == 8);
    if (!check_frame_bounds(runner, rng, hasher)) return false;
    return check_stream_preludes(runner, rng, hasher);
}

fn check_frame_bounds(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    assert(runner.wire_buf.len >= 512);
    const rules = [_]v2.MessageRule{
        .{ .message_type = 1, .payload = v2.PayloadLen.between(4, 64) },
    };
    const plen: usize = 4 + @as(usize, @intCast(rng.below(61)));
    rng.fill(runner.scratch[0..plen]);
    const cap: u32 = v2.frame_header_bytes + @as(u32, @intCast(plen));
    const framed = v2.encode_frame(
        &runner.wire_buf,
        1,
        0,
        runner.scratch[0..plen],
        cap,
    ) catch return false;
    var dec = v2.decode_frame_exact(framed, cap) catch return false;
    if (runner.fault == .corrupt_wire_cap) dec.flags = 1;
    if (v2.check_frame_rules(dec, &rules)) |_| {} else |_| return false;

    if (!expect_err(v2.Frame, v2.decode_frame_exact(framed, cap - 1), error.OversizedPayload)) {
        return false;
    }
    runner.wire_buf[framed.len] = 0xaa;
    const tail = runner.wire_buf[0 .. framed.len + 1];
    if (!expect_err(v2.Frame, v2.decode_frame_exact(tail, cap + 1), error.TrailingBytes)) {
        return false;
    }
    var bad_f = dec;
    bad_f.flags = 1;
    if (!expect_err(v2.MessageRule, v2.check_frame_rules(bad_f, &rules), error.ReservedFlags)) {
        return false;
    }
    bad_f = dec;
    bad_f.message_type = 99;
    const unk_res = v2.check_frame_rules(bad_f, &rules);
    if (!expect_err(v2.MessageRule, unk_res, error.UnknownMessageType)) return false;
    assert(cap > v2.frame_header_bytes);
    mix_u64(hasher, plen ^ cap);
    return true;
}

fn check_stream_preludes(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    assert(runner.wire_buf.len >= 64);
    const p13 = v2.StreamPrelude{
        .stream_kind = 6,
        .stream_version = 3,
        .request_id = null,
        .max_frame_bytes = 1024,
    };
    const b13 = v2.encode_stream_prelude(&runner.wire_buf, &p13) catch return false;
    if (b13.len != 13) return false;
    const d13 = v2.decode_stream_prelude(b13) catch return false;
    if (d13.request_id != null or d13.max_frame_bytes != 1024) return false;
    runner.wire_buf[8] = 2;
    const bad_p = v2.decode_stream_prelude(runner.wire_buf[0..13]);
    if (!expect_err(v2.StreamPrelude, bad_p, error.InvalidFlag)) return false;

    const sp = tx_relay.SessionPrelude{
        .stream_kind = tx_relay.data_stream_kind,
        .stream_version = tx_relay.data_stream_version,
        .max_frame_bytes = tx_relay.data_frame_cap,
        .wire_id = 1 + rng.next() % 1_000_000,
    };
    const sp_b = tx_relay.encode_session_prelude(&runner.wire_buf, sp) catch return false;
    if (sp_b.len != 21) return false;
    const sp_d = tx_relay.decode_session_prelude(sp_b) catch return false;
    if (sp_d.wire_id != sp.wire_id) return false;

    var bad_sp = sp;
    bad_sp.wire_id = 0;
    const zero_res = tx_relay.encode_session_prelude(&runner.wire_buf, bad_sp);
    if (!expect_err([]const u8, zero_res, error.ZeroWireId)) return false;
    bad_sp = sp;
    bad_sp.max_frame_bytes = 8;
    const cap_res = tx_relay.encode_session_prelude(&runner.wire_buf, bad_sp);
    if (!expect_err([]const u8, cap_res, error.UndersizedFrameCap)) return false;
    assert(v2.frame_cap_carries_payload(9) and !v2.frame_cap_carries_payload(8));
    mix_u64(hasher, sp.wire_id);
    return true;
}

// =============================================================================
// Suite 1: Spec 01 PQ Identity, Strict ID-6, SPKI, Prefix Proofs & Hybrid KEM
// =============================================================================

fn eval_pq_identity_tls(runner: *Runner, ctx: CaseCtx) CaseResult {
    assert(ctx.suite == .pq_identity_tls);
    var rng = seed_mod.Random{ .state = ctx.seed ^ 0x2002_0002 };
    var hasher = c.hash_init("TrSuite01PqIdent".*);

    if (!check_identity_kat_and_strict_ed25519(runner, &rng, &hasher)) {
        return ctx.fail(.pq_identity_mismatch, 1, "id6-kat");
    }
    if (!check_credential_spki_and_prefixes(runner, &rng, &hasher)) {
        return ctx.fail(.pq_identity_mismatch, 2, "spki-prefixes");
    }
    if (!check_hybrid_kem_and_composite_sig(runner, &rng, &hasher)) {
        return ctx.fail(.pq_identity_mismatch, 3, "hybrid-composite");
    }
    assert(runner.fault != .corrupt_pq_verify);
    return finish_case(&hasher, 3);
}

fn check_identity_kat_and_strict_ed25519(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    assert(qauth.default_credential_spki_bytes == 2_026);
    // Spec 01 §4.9 KAT: seed = [0x01; 32] -> canonical NodeId.
    runner.id_a.init_in_place(@splat(1)) catch return false;
    defer runner.id_a.wipe();
    const kat_hex = "bee4ed7d2e07dd73d681bdc52e8efb8aa4860cfbe832ef5b1479d7b313a9b72f";
    const got_hex = std.fmt.bytesToHex(runner.id_a.node_id, .lower);
    if (!std.mem.eql(u8, kat_hex, &got_hex)) return false;

    // Seeded random identity + strict ID-6 Ed25519 torsion & mutation rejection.
    var seed_b: [32]u8 = undefined;
    rng.fill(&seed_b);
    runner.id_b.init_in_place(seed_b) catch return false;
    defer runner.id_b.wipe();

    var msg: [48]u8 = undefined;
    rng.fill(&msg);
    const sig = qauth.sign_ed25519_deterministic(seed_b, &msg) catch return false;
    qauth.verify_ed25519_strict(runner.id_b.ed25519_public_key, &msg, &sig) catch return false;

    var flipped = sig;
    flipped[@intCast(rng.below(64))] ^= 0x01;
    if (!expect_err(
        void,
        qauth.verify_ed25519_strict(runner.id_b.ed25519_public_key, &msg, &flipped),
        error.InvalidSignature,
    )) return false;

    const identity_pt = [_]u8{1} ++ ([_]u8{0} ** 31);
    const order8_pt = [32]u8{
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f,
        0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
        0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6,
        0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
    };
    if (!expect_err(void, qauth.validate_ed25519_key(identity_pt), error.InvalidEd25519Key)) {
        return false;
    }
    if (!expect_err(void, qauth.validate_ed25519_key(order8_pt), error.InvalidEd25519Key)) {
        return false;
    }
    const Edwards = std.crypto.ecc.Edwards25519;
    const tor = Edwards.fromBytes(order8_pt) catch return false;
    const mixed = (Edwards.fromBytes(runner.id_b.ed25519_public_key) catch return false)
        .add(tor).toBytes();
    if (!expect_err(
        void,
        qauth.verify_ed25519_strict(mixed, &msg, &sig),
        error.InvalidSignature,
    )) return false;

    assert(runner.id_b.spki().len == qauth.default_credential_spki_bytes);
    hasher.update(&runner.id_b.node_id);
    return true;
}

fn encode_three_entry_cred(runner: *Runner, extra_fpr: *const [32]u8) usize {
    assert(runner.cred_buf.len >= qauth.default_credential_bytes + 36);
    var off: usize = 1;
    runner.cred_buf[0] = 3;
    std.mem.writeInt(u16, runner.cred_buf[off..][0..2], qauth.ed25519_key_tag, .little);
    std.mem.writeInt(u16, runner.cred_buf[off + 2 ..][0..2], 32, .little);
    off += 4;
    @memcpy(runner.cred_buf[off .. off + 32], &runner.id_a.ed25519_public_key);
    off += 32;
    std.mem.writeInt(u16, runner.cred_buf[off..][0..2], qauth.ml_dsa_65_key_tag, .little);
    std.mem.writeInt(u16, runner.cred_buf[off + 2 ..][0..2], qauth.ml_dsa_65_key_bytes, .little);
    off += 4;
    const ml_pk = &runner.id_a.mldsa_keypair.public_key;
    @memcpy(runner.cred_buf[off .. off + qauth.ml_dsa_65_key_bytes], ml_pk);
    off += qauth.ml_dsa_65_key_bytes;
    std.mem.writeInt(u16, runner.cred_buf[off..][0..2], 7, .little);
    const fpr_len: u16 = qauth.fingerprint_only_flag | 32;
    std.mem.writeInt(u16, runner.cred_buf[off + 2 ..][0..2], fpr_len, .little);
    off += 4;
    @memcpy(runner.cred_buf[off .. off + 32], extra_fpr);
    off += 32;
    assert(off == qauth.default_credential_bytes + 36);
    return off;
}

fn check_credential_spki_and_prefixes(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    var seed_a: [32]u8 = undefined;
    rng.fill(&seed_a);
    runner.id_a.init_in_place(seed_a) catch return false;
    defer runner.id_a.wipe();

    const parsed_def = qauth.decode_zakura_credential_spki(runner.id_a.spki()) catch return false;
    if (!std.mem.eql(u8, &parsed_def.key_list.id, &runner.id_a.node_id)) return false;
    const spki_len = runner.id_a.spki().len;
    @memcpy(runner.spki_buf[0..spki_len], runner.id_a.spki());
    runner.spki_buf[spki_len] = 0x00;
    if (!expect_err(
        qauth.ParsedCredential,
        qauth.decode_zakura_credential_spki(runner.spki_buf[0 .. spki_len + 1]),
        error.TrailingBytes,
    )) return false;

    var extra_fpr: [32]u8 = undefined;
    rng.fill(&extra_fpr);
    const off = encode_three_entry_cred(runner, &extra_fpr);
    const spki3 = qauth.encode_zakura_credential_spki(
        runner.cred_buf[0..off],
        &runner.spki_buf,
    ) catch return false;
    const cred3 = qauth.decode_zakura_credential_spki(spki3) catch return false;
    const tags = &qauth.composite_key_tags;
    if (!cred3.proves_dialed_id(cred3.key_list.id, tags)) return false;
    if (!cred3.proves_dialed_id(runner.id_a.node_id, tags)) return false;
    const earlier_n = cred3.earlier_node_ids(tags, &runner.earlier_ids);
    if (earlier_n != 1 or !std.mem.eql(u8, &runner.earlier_ids[0], &runner.id_a.node_id)) {
        return false;
    }
    const one_entry = [_]qauth.KeyListEntry{.{ .tag = 1, .value = runner.id_a.ed25519_public_key }};
    if (cred3.proves_dialed_id(qauth.compute_node_id(&one_entry), tags)) return false;

    std.mem.writeInt(u16, runner.cred_buf[3..5], qauth.fingerprint_only_flag | 32, .little);
    if (!expect_err(
        qauth.ParsedCredential,
        qauth.decode_zakura_credential(runner.cred_buf[0..off]),
        error.InvalidFingerprintEntry,
    )) return false;

    if (!check_max_earlier_node_ids(runner, rng, hasher)) return false;

    assert(earlier_n <= qauth.max_earlier_node_ids);
    assert(cred3.key_list.count == 3);
    hasher.update(&cred3.key_list.id);
    return true;
}

fn check_max_earlier_node_ids(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    // Spec 01 §4.7, §9.1 (T1): MAX_EARLIER_NODE_IDS == 30 (32 keys with s >= 2 signing tags).
    if (qauth.max_earlier_node_ids != 30) return false;
    var entries33: [qauth.max_node_keys + 1]qauth.KeyListEntry = undefined;
    entries33[0] = .{ .tag = qauth.ed25519_key_tag, .value = runner.id_a.ed25519_public_key };
    entries33[1] = .{
        .tag = qauth.ml_dsa_65_key_tag,
        .value = qauth.key_fingerprint(
            qauth.ml_dsa_65_key_tag,
            &runner.id_a.mldsa_keypair.public_key,
        ),
    };
    for (2..entries33.len) |i| {
        entries33[i].tag = @intCast(qauth.ml_dsa_65_key_tag + i - 1);
        rng.fill(&entries33[i].value);
    }
    const list32 = qauth.NodeKeyList.from_entries(
        entries33[0..qauth.max_node_keys],
    ) catch return false;
    const tags = &qauth.composite_key_tags;
    const n30 = list32.earlier_ids(tags, &runner.earlier_ids);
    if (n30 != 30) return false;
    if (!std.mem.eql(u8, &runner.earlier_ids[0], &runner.id_a.node_id)) return false;
    const exp_last = qauth.compute_node_id(list32.entries[0..31]);
    if (!std.mem.eql(u8, &runner.earlier_ids[29], &exp_last)) return false;
    if (!list32.proves_dialed_id(list32.id, tags)) return false;
    if (!list32.proves_dialed_id(runner.earlier_ids[29], tags)) return false;
    // 33-entry list (31 earlier IDs) and s < 2 queries MUST fail closed.
    if (!expect_err(
        qauth.NodeKeyList,
        qauth.NodeKeyList.from_entries(&entries33),
        error.InvalidEntryCount,
    )) return false;
    if (list32.earlier_ids(&.{qauth.ed25519_key_tag}, &runner.earlier_ids) != 0) return false;
    assert(n30 == qauth.max_earlier_node_ids);
    assert(list32.count == qauth.max_node_keys);
    hasher.update(&runner.earlier_ids[29]);
    return true;
}

fn check_hybrid_kem_and_composite_sig(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    assert(qhybrid.key_share_bytes == 1_600);
    assert(qauth.composite_sig_bytes == 3_373);
    if (!check_hybrid_kem(runner, rng, hasher)) return false;
    return check_composite_signature(runner, rng, hasher);
}

fn check_hybrid_kem(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    var ml_seed: [qhybrid.mlkem_seed_bytes]u8 = undefined;
    var cx_seed: [32]u8 = undefined;
    var ml_ent: [qhybrid.mlkem_entropy_bytes]u8 = undefined;
    var sx_seed: [32]u8 = undefined;
    rng.fill(&ml_seed);
    rng.fill(&cx_seed);
    rng.fill(&ml_ent);
    rng.fill(&sx_seed);

    runner.hybrid_kx.init_in_place(ml_seed, cx_seed) catch return false;
    qhybrid.encapsulate_in_place(
        &runner.hybrid_enc,
        &runner.hybrid_kx.client_share,
        ml_ent,
        sx_seed,
    ) catch {
        runner.hybrid_kx.wipe();
        return false;
    };
    const client_ss = runner.hybrid_kx.complete(&runner.hybrid_enc.server_share) catch return false;
    if (!std.mem.eql(u8, &client_ss, &runner.hybrid_enc.shared_secret)) return false;

    runner.hybrid_kx.init_in_place(ml_seed, cx_seed) catch return false;
    var bad_share = runner.hybrid_enc.server_share;
    bad_share[@intCast(rng.below(1568))] ^= 0x80;
    const implicit_ss = runner.hybrid_kx.complete(&bad_share) catch return false;
    if (std.mem.eql(u8, &implicit_ss, &client_ss)) return false;

    @memset(bad_share[1568..1600], 0);
    runner.hybrid_kx.init_in_place(ml_seed, cx_seed) catch return false;
    if (!expect_err(
        [qhybrid.shared_secret_bytes]u8,
        runner.hybrid_kx.complete(&bad_share),
        error.InvalidKeyShare,
    )) return false;

    assert(runner.hybrid_enc.server_share.len == 1_600);
    assert(client_ss.len == 64);
    hasher.update(&client_ss);
    return true;
}

fn check_composite_signature(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    var id_seed: [32]u8 = undefined;
    var ml_rand: [32]u8 = undefined;
    var msg: [64]u8 = undefined;
    rng.fill(&id_seed);
    rng.fill(&ml_rand);
    rng.fill(&msg);
    runner.id_a.init_in_place(id_seed) catch return false;
    defer runner.id_a.wipe();

    runner.comp_sig = qauth.sign_composite(&runner.id_a, &msg, ml_rand) catch return false;
    if (runner.fault == .corrupt_pq_verify) runner.comp_sig[70] ^= 0x01;
    qauth.verify_composite(
        runner.id_a.ed25519_public_key,
        &runner.id_a.mldsa_keypair.public_key,
        &msg,
        &runner.comp_sig,
    ) catch return false;

    const flip_idx: usize = if (rng.below(2) == 0)
        @intCast(rng.below(qauth.ed25519_sig_bytes))
    else
        qauth.ed25519_sig_bytes + @as(usize, @intCast(rng.below(qauth.ml_dsa_65_sig_bytes)));
    runner.comp_sig[flip_idx] ^= 0x04;
    if (!expect_err(
        void,
        qauth.verify_composite(
            runner.id_a.ed25519_public_key,
            &runner.id_a.mldsa_keypair.public_key,
            &msg,
            &runner.comp_sig,
        ),
        error.InvalidSignature,
    )) return false;

    assert(flip_idx < qauth.composite_sig_bytes);
    assert(runner.comp_sig.len == qauth.composite_sig_bytes);
    mix_u64(hasher, flip_idx);
    return true;
}

// =============================================================================
// Suite 2: Spec 01 QUIC v1 Hybrid mTLS Transport DST (Loss / Reorder / Dup / Retry)
// =============================================================================

fn fill_client_entropy(rng: *seed_mod.Random, out: *qconn.Entropy) void {
    assert(@sizeOf(qconn.Entropy) > 64);
    rng.fill(&out.sender);
    rng.fill(&out.recipient);
    rng.fill(&out.handshake.client_random);
    rng.fill(&out.handshake.ephemeral_x25519_seed);
    rng.fill(&out.handshake.ephemeral_mlkem_seed);
    rng.fill(&out.handshake.ml_dsa_sign_randomness);
    assert(out.handshake.ephemeral_mlkem_seed.len == 64);
}

fn fill_server_entropy(rng: *seed_mod.Random, out: *qlisten.Entropy) void {
    assert(@sizeOf(qlisten.Entropy) > 64);
    rng.fill(&out.sender);
    rng.fill(&out.handshake.server_random);
    rng.fill(&out.handshake.ephemeral_x25519_seed);
    rng.fill(&out.handshake.ephemeral_mlkem_entropy);
    rng.fill(&out.handshake.ml_dsa_sign_randomness);
    assert(out.handshake.ephemeral_mlkem_entropy.len == 32);
}

fn eval_quic_transport_dst(runner: *Runner, ctx: CaseCtx) CaseResult {
    assert(ctx.suite == .quic_transport_dst);
    var rng = seed_mod.Random{ .state = ctx.seed ^ 0x3003_0003 };
    var hasher = c.hash_init("TrSuite02QuicDst".*);

    var seed_c: [32]u8 = undefined;
    var seed_s: [32]u8 = undefined;
    rng.fill(&seed_c);
    rng.fill(&seed_s);
    runner.id_a.init_in_place(seed_c) catch return ctx.fail(.quic_transport_mismatch, 1, "id-c");
    defer runner.id_a.wipe();
    runner.id_b.init_in_place(seed_s) catch return ctx.fail(.quic_transport_mismatch, 1, "id-s");
    defer runner.id_b.wipe();

    const steps = run_lossy_quic_session(runner, &rng, &hasher) orelse {
        return ctx.fail(.quic_transport_mismatch, 2, "lossy-session");
    };
    if (!check_wrong_pin_rejected(runner, &rng, &hasher)) {
        return ctx.fail(.quic_transport_mismatch, steps + 1, "wrong-pin");
    }
    assert(runner.fault != .corrupt_quic_amplification);
    return finish_case(&hasher, steps + 1);
}

fn enqueue_with_impairment(
    queue: *NetQueue,
    data: []const u8,
    now: u64,
    rng: *seed_mod.Random,
    allow_drop: bool,
) void {
    assert(data.len <= qconn.mtu);
    assert(now >= 1);
    const roll = rng.below(100);
    if (allow_drop and roll < 12) return; // 12% packet loss
    const delay: u64 = 10_000 + @as(u64, rng.below(90_000));
    _ = queue.push(data, now + delay);
    if (roll >= 88) {
        // 12% duplication with jittered arrival (causes reordering)
        _ = queue.push(data, now + 5_000 + @as(u64, rng.below(120_000)));
    } else if (roll >= 80 and data.len > 32) {
        // 8% corrupted decoy packet MUST be silently dropped by QUIC AEAD/HP
        var copy: [qconn.mtu]u8 = undefined;
        @memcpy(copy[0..data.len], data);
        copy[data.len - 1] ^= 0xff;
        _ = queue.push(copy[0..data.len], now + 2_000);
    }
}

fn pump_quic_tick(
    runner: *Runner,
    rng: *seed_mod.Random,
    now: u64,
    allow_drop: bool,
    client_rx_bytes: *u64,
    server_tx_bytes: *u64,
) bool {
    assert(now >= 100_000);
    const cli = &runner.client;
    const srv = &runner.server;
    const ct = &cli.transport;
    const st = &srv.transport;
    ct.tick(now) catch return false;
    st.tick(now) catch return false;

    if (ct.send(&runner.dgram_a, now) catch return false) |pkt| {
        enqueue_with_impairment(&runner.net_c2s, pkt, now, rng, allow_drop);
    }
    if (srv.send(&runner.dgram_b, now) catch return false) |pkt| {
        server_tx_bytes.* += pkt.len;
        const check_tx = if (runner.fault == .corrupt_quic_amplification)
            server_tx_bytes.* + 4 * qconn.mtu
        else
            server_tx_bytes.*;
        if (!srv.validated and check_tx > 3 * client_rx_bytes.*) return false;
        enqueue_with_impairment(&runner.net_s2c, pkt, now, rng, allow_drop);
    }
    for (0..4) |_| {
        if (runner.net_c2s.pop_ready(now, &runner.dgram_a)) |pkt| {
            const before_pkts = st.stats.packets;
            srv.receive(pkt, now) catch return false;
            if (st.stats.packets > before_pkts) {
                client_rx_bytes.* += pkt.len;
            }
        } else break;
    }
    for (0..4) |_| {
        if (runner.net_s2c.pop_ready(now, &runner.dgram_b)) |pkt| {
            cli.receive(pkt, now) catch return false;
        } else break;
    }
    assert(client_rx_bytes.* >= qconn.mtu);
    return true;
}

fn run_lossy_quic_session(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) ?u32 {
    var ce: qconn.Entropy = undefined;
    var se: qlisten.Entropy = undefined;
    fill_client_entropy(rng, &ce);
    fill_server_entropy(rng, &se);
    defer ce.clear();
    defer se.clear();

    const cli = &runner.client;
    const srv = &runner.server;
    const ct = &cli.transport;
    const st = &srv.transport;
    cli.init(&runner.client_mem, &runner.id_a, runner.id_b.node_id, &ce) catch return null;
    defer cli.clear();
    const first_opt = ct.send(&runner.dgram_a, 1) catch return null;
    const first = first_opt orelse return null;
    srv.init(&runner.server_mem, &runner.id_b, &se, runner.dgram_a[0..first.len], 2) catch {
        return null;
    };
    defer srv.clear();

    runner.net_c2s.clear();
    runner.net_s2c.clear();
    var client_rx_bytes: u64 = first.len;
    var server_tx_bytes: u64 = 0;
    var steps: u32 = 1;
    var now: u64 = 100_000;
    for (0..400) |tick_i| {
        steps += 1;
        now = 100_000 * (@as(u64, @intCast(tick_i)) + 1);
        if (!pump_quic_tick(runner, rng, now, tick_i > 2, &client_rx_bytes, &server_tx_bytes)) {
            return null;
        }
        if (ct.confirmed and st.confirmed) break;
    }
    if (!ct.confirmed or !st.confirmed) return null;
    if (!verify_quic_post_handshake(runner, rng, now, hasher)) return null;
    assert(steps >= 2);
    assert(srv.validated);
    return steps;
}

fn verify_quic_post_handshake(
    runner: *Runner,
    rng: *seed_mod.Random,
    now_in: u64,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    const cli = &runner.client;
    const srv = &runner.server;
    const ct = &cli.transport;
    const st = &srv.transport;
    const c_peer = cli.session.peer_node_id() orelse return false;
    const s_peer = srv.session.peer_node_id() orelse return false;
    if (!std.mem.eql(u8, &c_peer, &runner.id_b.node_id)) return false;
    if (!std.mem.eql(u8, &s_peer, &runner.id_a.node_id)) return false;
    const alpn = cli.session.negotiated_alpn() orelse return false;
    if (!std.mem.eql(u8, alpn, v2.alpn_current)) return false;

    const sid = ct.mux.open_stream(.bidi) catch return false;
    const msg_len: usize = 16 + @as(usize, @intCast(rng.below(64)));
    rng.fill(runner.scratch[0..msg_len]);
    const written = ct.mux.write_stream(sid, runner.scratch[0..msg_len]) catch return false;
    if (written != msg_len) return false;

    var now = now_in + 50_000;
    var delivered = false;
    for (0..24) |_| {
        now += 50_000;
        if (ct.send(&runner.dgram_a, now) catch return false) |pkt| {
            srv.receive(runner.dgram_a[0..pkt.len], now) catch return false;
        }
        const peek = st.mux.peek_stream(sid) catch &.{};
        if (peek.len >= msg_len) {
            if (!std.mem.eql(u8, peek[0..msg_len], runner.scratch[0..msg_len])) return false;
            delivered = true;
            break;
        }
    }
    if (!delivered) return false;

    const close_pkt = ct.close(&runner.dgram_a, 0) catch return false;
    if (!expect_err(
        void,
        srv.receive(runner.dgram_a[0..close_pkt.len], now + 10_000),
        error.ConnectionClosed,
    )) return false;
    if (st.close_code != 0) return false;
    assert(ct.close_code == 0);
    assert(sid == 0);
    mix_u64(hasher, msg_len ^ st.stats.packets);
    return true;
}

fn check_wrong_pin_rejected(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    var ce: qconn.Entropy = undefined;
    var se: qlisten.Entropy = undefined;
    fill_client_entropy(rng, &ce);
    fill_server_entropy(rng, &se);
    defer ce.clear();
    defer se.clear();

    const cli = &runner.client;
    const srv = &runner.server;
    const ct = &cli.transport;
    const st = &srv.transport;
    var wrong_pin = runner.id_b.node_id;
    wrong_pin[0] ^= 0x01;
    cli.init(&runner.client_mem, &runner.id_a, wrong_pin, &ce) catch return false;
    defer cli.clear();
    const first_opt = ct.send(&runner.dgram_a, 1) catch return false;
    const first = first_opt orelse return false;
    srv.init(&runner.server_mem, &runner.id_b, &se, runner.dgram_a[0..first.len], 2) catch {
        return false;
    };
    defer srv.clear();

    var rejected = false;
    for (1..60) |i| {
        const now: u64 = 100_000 * i;
        if (ct.send(&runner.dgram_a, now) catch break) |pkt| {
            srv.receive(runner.dgram_a[0..pkt.len], now) catch break;
        }
        if (srv.send(&runner.dgram_b, now) catch break) |pkt| {
            cli.receive(runner.dgram_b[0..pkt.len], now) catch |err| {
                rejected = (err == error.PeerIdMismatch);
                break;
            };
        }
    }
    assert(!ct.confirmed);
    assert(!st.confirmed);
    mix_u64(hasher, @intFromBool(rejected));
    return rejected;
}

// =============================================================================
// Suite 3: Spec 02 Control Handshake (Wire, Validation, Chunked DST, Timeouts)
// =============================================================================

fn eval_control_handshake(runner: *Runner, ctx: CaseCtx) CaseResult {
    assert(ctx.suite == .control_handshake);
    var rng = seed_mod.Random{ .state = ctx.seed ^ 0x4004_0004 };
    var hasher = c.hash_init("TrSuite03CtrlHsk".*);

    if (!check_control_wire_and_validation(runner, &rng, &hasher)) {
        return ctx.fail(.control_handshake_mismatch, 1, "control-wire");
    }
    if (!check_control_chunked_dst(runner, &rng, &hasher)) {
        return ctx.fail(.control_handshake_mismatch, 2, "control-dst");
    }
    if (!check_control_negatives(runner, &rng, &hasher)) {
        return ctx.fail(.control_handshake_mismatch, 3, "control-negatives");
    }
    assert(runner.fault != .corrupt_control_clamp);
    return finish_case(&hasher, 3);
}

fn check_control_wire_and_validation(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    assert(runner.wire_buf.len >= 512);
    const nets = [_]v2.NetworkId{ .mainnet, .testnet, .regtest, .configured };
    for (nets) |net| {
        var local = if (net == .configured)
            v2.HandshakeConfig.for_dev_cohort(v2.handshake.genesis_hash_regtest, "cohort-test")
        else
            v2.HandshakeConfig.for_network(net);
        local.supported_capabilities = ctrl_mod.default_capabilities | tx_relay.cap_tx_relay;

        var nid: [32]u8 = undefined;
        var nonce: [32]u8 = undefined;
        rng.fill(&nid);
        rng.fill(&nonce);
        const hello = v2.ControlHello{
            .handshake_path = .native,
            .role = .initiator,
            .network_id = local.network_id,
            .chain_id = local.chain_id,
            .node_id = &nid,
            .peer_nonce = nonce,
            .capabilities = local.supported_capabilities,
            .required_channels = 0,
        };
        const enc = v2.encode_control_hello(&runner.wire_buf, &hello) catch return false;
        // Spec 02 §5.1: append-only extension tail MUST be ignored by decoder.
        const ext_len: usize = 1 + @as(usize, @intCast(rng.below(16)));
        rng.fill(runner.wire_buf[enc.len .. enc.len + ext_len]);
        const raw_ext = runner.wire_buf[0 .. enc.len + ext_len];
        const dec = v2.decode_control_hello(raw_ext) catch return false;
        const val = v2.ControlValidation{
            .local = &local,
            .authenticated_remote_id = &nid,
            .selected_zakura_protocol = v2.protocol_version_current,
            .handshake_path = .native,
            .remote_role = .initiator,
        };
        v2.validate_control_hello(&dec, &val) catch return false;

        // Mutated chain_id MUST fail with WrongChain; mutated node_id -> IdentityMismatch.
        var bad = dec;
        bad.chain_id[0] ^= 0x40;
        if (!expect_err(void, v2.validate_control_hello(&bad, &val), error.WrongChain)) {
            return false;
        }
        var wrong_id = nid;
        wrong_id[31] ^= 0x01;
        bad = dec;
        bad.node_id = &wrong_id;
        if (!expect_err(void, v2.validate_control_hello(&bad, &val), error.IdentityMismatch)) {
            return false;
        }
        mix_u64(hasher, @intFromEnum(net) ^ enc.len);
    }
    assert(v2.handshake.control_hello_fixed_bytes == 212);
    return true;
}

fn feed_control_chunked(
    state: *ctrl_mod.ControlState,
    bytes: []const u8,
    now_ms: u64,
    rng: *seed_mod.Random,
) ctrl_mod.Error!?ctrl_mod.Negotiated {
    assert(bytes.len > 0);
    var off: usize = 0;
    var done: ?ctrl_mod.Negotiated = null;
    for (0..512) |_| {
        if (off >= bytes.len) break;
        const step = @min(bytes.len - off, 1 + @as(usize, @intCast(rng.below(19))));
        const res = try state.feed(0, bytes[off .. off + step], false, now_ms);
        off += res.consumed;
        if (res.completed) |neg| done = neg;
        if (res.consumed == 0) break;
    }
    assert(off == bytes.len);
    return done;
}

fn check_control_chunked_dst(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    var id_init: [32]u8 = undefined;
    var id_resp: [32]u8 = undefined;
    rng.fill(&id_init);
    rng.fill(&id_resp);
    if (std.mem.eql(u8, &id_init, &id_resp)) id_resp[0] ^= 0xff;

    var cfg_i = ctrl_mod.Config.for_network(.initiator, .regtest, id_init, id_resp);
    var cfg_r = ctrl_mod.Config.for_network(.responder, .regtest, id_resp, id_init);
    cfg_i.limits.max_open_streams = @intCast(16 + rng.below(48));
    cfg_r.limits.max_open_streams = @intCast(16 + rng.below(48));
    cfg_i.limits.idle_timeout_millis = 30_000 + rng.below(60_000);
    cfg_r.limits.idle_timeout_millis = 30_000 + rng.below(60_000);

    runner.ctrl_a = ctrl_mod.ControlState.init(cfg_i, &runner.ctrl_rx_a) catch return false;
    runner.ctrl_b = ctrl_mod.ControlState.init(cfg_r, &runner.ctrl_rx_b) catch return false;
    var n_i: [32]u8 = undefined;
    var n_r: [32]u8 = undefined;
    rng.fill(&n_i);
    rng.fill(&n_r);
    runner.ctrl_a.start(1_000, n_i) catch return false;
    runner.ctrl_b.start(1_000, n_r) catch return false;
    runner.ctrl_b.accept_control_stream(0, 1_010) catch return false;

    const hw_opt = runner.ctrl_a.poll_outbound(&runner.out_a) catch return false;
    const hello_wire = hw_opt orelse return false;
    const nr_opt = feed_control_chunked(&runner.ctrl_b, hello_wire, 1_020, rng) catch return false;
    const neg_r = nr_opt orelse return false;
    const aw_opt = runner.ctrl_b.poll_outbound(&runner.out_b) catch return false;
    const ack_wire = aw_opt orelse return false;
    const ni_opt = feed_control_chunked(&runner.ctrl_a, ack_wire, 1_030, rng) catch return false;
    const neg_i = ni_opt orelse return false;

    var exp_limits = ctrl_mod.clamp_limits(cfg_i.limits, cfg_r.limits);
    if (runner.fault == .corrupt_control_clamp) exp_limits.max_open_streams +%= 1;
    if (!std.meta.eql(neg_i.limits, exp_limits)) return false;
    if (!std.meta.eql(neg_r.limits, exp_limits)) return false;
    if (neg_i.collision_winner == neg_r.collision_winner) return false;
    if (!std.mem.eql(u8, &neg_i.local_nonce, &neg_r.remote_nonce)) return false;
    if (!std.mem.eql(u8, &neg_i.remote_nonce, &neg_r.local_nonce)) return false;

    assert(runner.ctrl_a.phase == .established);
    assert(runner.ctrl_b.phase == .established);
    mix_u64(hasher, neg_i.limits.max_open_streams ^ neg_i.limits.idle_timeout_millis);
    return true;
}

fn check_control_negatives(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    var id_a: [32]u8 = undefined;
    var id_b: [32]u8 = undefined;
    rng.fill(&id_a);
    rng.fill(&id_b);
    if (std.mem.eql(u8, &id_a, &id_b)) id_b[0] ^= 1;

    // Self-connect MUST fail closed at init.
    const self_cfg = ctrl_mod.Config.for_network(.initiator, .mainnet, id_a, id_a);
    if (!expect_err(
        ctrl_mod.ControlState,
        ctrl_mod.ControlState.init(self_cfg, &runner.ctrl_rx_a),
        error.InvalidConfig,
    )) return false;

    // ControlTimeout at exact deadline_ms.
    const cfg_r = ctrl_mod.Config.for_network(.responder, .mainnet, id_b, id_a);
    runner.ctrl_b = ctrl_mod.ControlState.init(cfg_r, &runner.ctrl_rx_b) catch return false;
    runner.ctrl_b.start(5_000, id_b) catch return false;
    if (!expect_err(
        void,
        runner.ctrl_b.tick(5_000 + ctrl_mod.default_control_timeout_ms),
        error.ControlTimeout,
    )) return false;

    // Zero-length & >16384 control frame prefixes fail closed with close_neutral (0) (T4).
    var len_hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_hdr, 0, .little);
    if (!expect_err(u32, ctrl_mod.read_control_length(&len_hdr, 16_384), error.OversizedPayload)) {
        return false;
    }
    std.mem.writeInt(u32, &len_hdr, 16_385, .little);
    if (!expect_err(u32, ctrl_mod.read_control_length(&len_hdr, 16_384), error.OversizedPayload)) {
        return false;
    }
    if (!check_control_len_neutral_close(runner, cfg_r, id_b)) return false;

    // Truncated control stream with FIN -> UnexpectedFin.
    runner.ctrl_b = ctrl_mod.ControlState.init(cfg_r, &runner.ctrl_rx_b) catch return false;
    runner.ctrl_b.start(5_000, id_b) catch return false;
    runner.ctrl_b.accept_control_stream(0, 5_001) catch return false;
    std.mem.writeInt(u32, &len_hdr, 240, .little);
    if (runner.ctrl_b.feed(0, &len_hdr, true, 5_002)) |_| {
        return false;
    } else |err| {
        if (err != error.UnexpectedFin) return false;
    }

    assert(runner.ctrl_b.phase == .closed);
    assert(ctrl_mod.may_open_ordered_stream(.initiator_only, true));
    mix_u64(hasher, 0xc7a1);
    return true;
}

fn check_control_len_neutral_close(
    runner: *Runner,
    cfg_r: ctrl_mod.Config,
    nonce: [32]u8,
) bool {
    // Spec 02 §4.1 rule 1 (T4): len == 0 or len > 16384 closes with close_neutral (0).
    var len_hdr: [4]u8 = undefined;
    for ([_]u32{ 0, v2.handshake.max_control_payload_bytes + 1 }) |bad_len| {
        runner.ctrl_b = ctrl_mod.ControlState.init(cfg_r, &runner.ctrl_rx_b) catch return false;
        runner.ctrl_b.start(5_000, nonce) catch return false;
        runner.ctrl_b.accept_control_stream(0, 5_001) catch return false;
        std.mem.writeInt(u32, &len_hdr, bad_len, .little);
        if (runner.ctrl_b.feed(0, &len_hdr, false, 5_002)) |_| {
            return false;
        } else |err| {
            if (err != error.OversizedPayload) return false;
        }
        const ca = runner.ctrl_b.close_action orelse return false;
        if (runner.ctrl_b.phase != .closed or ca.error_code != ctrl_mod.close_neutral) {
            return false;
        }
    }
    assert(runner.ctrl_b.phase == .closed);
    assert(runner.ctrl_b.close_action.?.error_code == ctrl_mod.close_neutral);
    return true;
}

// =============================================================================
// Suite 4: Spec 02 Exchange Stream Preludes, Fragmentation & Frame Rules DST
// =============================================================================

fn init_exchange_pair(
    runner: *Runner,
    rng: *seed_mod.Random,
    caps_i: u64,
    caps_r: u64,
    now_ms: u64,
) bool {
    var id_i: [32]u8 = undefined;
    var id_r: [32]u8 = undefined;
    rng.fill(&id_i);
    rng.fill(&id_r);
    if (std.mem.eql(u8, &id_i, &id_r)) id_r[0] ^= 0x55;

    var cfg_i = ex_mod.Config.for_network(.initiator, .regtest, id_i, id_r);
    var cfg_r = ex_mod.Config.for_network(.responder, .regtest, id_r, id_i);
    cfg_i.handshake.supported_capabilities = caps_i;
    cfg_r.handshake.supported_capabilities = caps_r;

    runner.ex_a = ex_mod.Exchange.init(cfg_i, .{
        .control_rx = &runner.ctrl_rx_a,
        .header_rx = &runner.hdr_rx_a,
        .block_rx = &runner.blk_rx_a,
    }) catch return false;
    runner.ex_b = ex_mod.Exchange.init(cfg_r, .{
        .control_rx = &runner.ctrl_rx_b,
        .header_rx = &runner.hdr_rx_b,
        .block_rx = &runner.blk_rx_b,
    }) catch return false;

    var ni: [32]u8 = undefined;
    var nr: [32]u8 = undefined;
    rng.fill(&ni);
    rng.fill(&nr);
    runner.ex_a.start(now_ms, ni) catch return false;
    runner.ex_b.start(now_ms, nr) catch return false;

    // Drive control handshake to established.
    const act1_opt = runner.ex_a.poll_action(null, &runner.out_a) catch return false;
    const act1 = act1_opt orelse return false;
    if (act1 != .open_stream or act1.open_stream.stream_id != 0) return false;
    runner.ex_b.on_stream_opened(0, now_ms + 5) catch return false;
    _ = runner.ex_b.feed_stream_data(
        0,
        act1.open_stream.bytes,
        false,
        now_ms + 6,
        null,
    ) catch return false;
    const act2_opt = runner.ex_b.poll_action(null, &runner.out_b) catch return false;
    const act2 = act2_opt orelse return false;
    if (act2 != .send_bytes) return false;
    _ = runner.ex_a.feed_stream_data(
        0,
        act2.send_bytes.bytes,
        false,
        now_ms + 7,
        null,
    ) catch return false;
    assert(runner.ex_a.is_established());
    assert(runner.ex_b.is_established());
    return true;
}

fn feed_stream_chunked(
    ex: *ex_mod.Exchange,
    sid: u64,
    bytes: []const u8,
    now_ms: u64,
    rng: *seed_mod.Random,
) ex_mod.Error!ex_mod.Event {
    assert(bytes.len > 0);
    var off: usize = 0;
    var last: ex_mod.Event = .none;
    for (0..512) |_| {
        if (off >= bytes.len) break;
        const step = @min(bytes.len - off, 1 + @as(usize, @intCast(rng.below(13))));
        const res = try ex.feed_stream_data(sid, bytes[off .. off + step], false, now_ms, null);
        off += res.consumed;
        if (res.event != .none) last = res.event;
        if (res.consumed == 0) break;
    }
    assert(off == bytes.len);
    return last;
}

fn eval_prelude_framing_dst(runner: *Runner, ctx: CaseCtx) CaseResult {
    assert(ctx.suite == .prelude_framing_dst);
    var rng = seed_mod.Random{ .state = ctx.seed ^ 0x5005_0005 };
    var hasher = c.hash_init("TrSuite04PreFram".*);

    if (!check_prelude_admission_and_nonfatal(runner, &rng, &hasher)) {
        return ctx.fail(.prelude_framing_mismatch, 1, "prelude-admission");
    }
    if (!check_prelude_fatal_and_timeout(runner, &rng, &hasher)) {
        return ctx.fail(.prelude_framing_mismatch, 2, "prelude-fatal");
    }
    if (!check_fragmented_frames_and_idle(runner, &rng, &hasher)) {
        return ctx.fail(.prelude_framing_mismatch, 3, "frames-idle");
    }
    if (!check_frame_header_order(runner, &rng, &hasher)) {
        return ctx.fail(.prelude_framing_mismatch, 4, "frame-header-order");
    }
    assert(runner.fault != .corrupt_prelude_policy);
    return finish_case(&hasher, 4);
}

fn expect_reset_then_neutral_close(
    ex: *ex_mod.Exchange,
    out_buf: []u8,
    sid: u64,
    reset_code: u32,
) bool {
    assert(out_buf.len >= 64);
    assert(reset_code <= ctrl_mod.close_unknown_stream);
    if (!ex.is_closed()) return false;
    const a1 = (ex.poll_action(null, out_buf) catch return false) orelse return false;
    if (a1 != .reset_stream) return false;
    if (a1.reset_stream.stream_id != sid or a1.reset_stream.error_code != reset_code) return false;
    const a2 = (ex.poll_action(null, out_buf) catch return false) orelse return false;
    if (a2 != .close_connection) return false;
    if (a2.close_connection.error_code != ctrl_mod.close_neutral) return false;
    if ((ex.poll_action(null, out_buf) catch return false) != null) return false;
    return true;
}

fn check_prelude_admission_and_nonfatal(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    const caps_only_blk = v2.handshake.cap_block_sync_regulated;
    if (!init_exchange_pair(runner, rng, caps_only_blk, caps_only_blk, 1_000)) return false;

    // 1. Unknown stream kind -> non-fatal stream_rejected (code 5); connection stays alive.
    const unknown_sid: u64 = 100;
    runner.ex_b.on_stream_opened(unknown_sid, 1_020) catch return false;
    const unk_pre = v2.StreamPrelude{
        .stream_kind = 99,
        .stream_version = 1,
        .request_id = null,
        .max_frame_bytes = 1024,
    };
    const unk_b = v2.encode_stream_prelude(&runner.wire_buf, &unk_pre) catch return false;
    const ev1 = feed_stream_chunked(&runner.ex_b, unknown_sid, unk_b, 1_025, rng) catch {
        return false;
    };
    const code_unk = ctrl_mod.close_unknown_stream;
    if (ev1 != .stream_rejected or ev1.stream_rejected.error_code != code_unk) return false;
    const rst1_opt = runner.ex_b.poll_action(null, &runner.out_b) catch return false;
    const rst1 = rst1_opt orelse return false;
    if (rst1 != .reset_stream or rst1.reset_stream.error_code != code_unk) return false;

    // 2. Unnegotiated capability (Stream 5 when only Stream 6 negotiated) -> non-fatal code 5.
    const unneg_sid: u64 = 104;
    runner.ex_b.on_stream_opened(unneg_sid, 1_030) catch return false;
    const unneg_pre = v2.StreamPrelude{
        .stream_kind = v2.header_sync.stream_kind,
        .stream_version = v2.header_sync.stream_version,
        .request_id = null,
        .max_frame_bytes = v2.header_sync.frame_cap,
    };
    const unneg_b = v2.encode_stream_prelude(&runner.wire_buf, &unneg_pre) catch return false;
    const ev2 = feed_stream_chunked(&runner.ex_b, unneg_sid, unneg_b, 1_035, rng) catch {
        return false;
    };
    var got_code: u32 = if (ev2 == .stream_rejected) ev2.stream_rejected.error_code else 0;
    if (runner.fault == .corrupt_prelude_policy) got_code = 0;
    if (got_code != code_unk) return false;
    if (!runner.ex_b.is_established()) return false;

    assert(!runner.ex_b.is_closed());
    assert(runner.ex_b.header_stream == null);
    mix_u64(hasher, got_code ^ unneg_sid);
    return true;
}

fn check_prelude_fatal_and_timeout(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    assert(ctrl_mod.default_prelude_timeout_ms > 0);
    assert(v2.frame_header_bytes == 8);
    if (!check_prelude_timeout_and_opener(runner, rng, hasher)) return false;
    return check_prelude_bad_fields(runner, rng, hasher);
}

fn check_prelude_timeout_and_opener(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    const caps = ctrl_mod.default_capabilities;
    if (!init_exchange_pair(runner, rng, caps, caps, 2_000)) return false;

    const slow_sid: u64 = 200;
    runner.ex_b.on_stream_opened(slow_sid, 2_010) catch return false;
    if (!expect_err(
        void,
        runner.ex_b.tick(2_010 + ctrl_mod.default_prelude_timeout_ms),
        error.PreludeTimeout,
    )) return false;
    const rst_opt = runner.ex_b.poll_action(null, &runner.out_b) catch return false;
    const rst = rst_opt orelse return false;
    if (rst != .reset_stream or rst.reset_stream.stream_id != slow_sid) return false;
    if (!runner.ex_b.is_established()) return false;

    // Responder opening initiator_only Stream 5 resets stream (2) and closes neutral (0) (T5).
    runner.ex_a.on_stream_opened(101, 2_020) catch return false;
    const bad_s5 = v2.StreamPrelude{
        .stream_kind = v2.header_sync.stream_kind,
        .stream_version = v2.header_sync.stream_version,
        .request_id = null,
        .max_frame_bytes = v2.header_sync.frame_cap,
    };
    const b_s5 = v2.encode_stream_prelude(&runner.wire_buf, &bad_s5) catch return false;
    if (!expect_err(
        ex_mod.FeedResult,
        runner.ex_a.feed_stream_data(101, b_s5, false, 2_021, null),
        error.IneligibleOpener,
    )) return false;
    if (!expect_reset_then_neutral_close(
        &runner.ex_a,
        &runner.out_a,
        101,
        ctrl_mod.close_bad_prelude,
    )) return false;
    assert(runner.ex_a.is_closed());
    assert(runner.ex_b.is_established());
    mix_u64(hasher, slow_sid ^ 2_021);
    return true;
}

fn check_prelude_bad_fields(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    const caps = ctrl_mod.default_capabilities;
    if (!init_exchange_pair(runner, rng, caps, caps, 3_000)) return false;
    runner.ex_b.on_stream_opened(204, 3_010) catch return false;
    const req_pre = v2.StreamPrelude{
        .stream_kind = v2.block_sync.stream_kind,
        .stream_version = v2.block_sync.stream_version,
        .request_id = 77,
        .max_frame_bytes = 4096,
    };
    const b_req = v2.encode_stream_prelude(&runner.wire_buf, &req_pre) catch return false;
    if (!expect_err(
        ex_mod.FeedResult,
        runner.ex_b.feed_stream_data(204, b_req, false, 3_011, null),
        error.UnexpectedRequestId,
    )) return false;
    if (!expect_reset_then_neutral_close(
        &runner.ex_b,
        &runner.out_b,
        204,
        ctrl_mod.close_bad_prelude,
    )) return false;

    if (!init_exchange_pair(runner, rng, caps, caps, 4_000)) return false;
    runner.ex_b.on_stream_opened(208, 4_010) catch return false;
    const tiny_pre = v2.StreamPrelude{
        .stream_kind = v2.block_sync.stream_kind,
        .stream_version = v2.block_sync.stream_version,
        .request_id = null,
        .max_frame_bytes = 8,
    };
    const b_tiny = v2.encode_stream_prelude(&runner.wire_buf, &tiny_pre) catch return false;
    if (!expect_err(
        ex_mod.FeedResult,
        runner.ex_b.feed_stream_data(208, b_tiny, false, 4_011, null),
        error.UndersizedFrameCap,
    )) return false;
    if (!expect_reset_then_neutral_close(
        &runner.ex_b,
        &runner.out_b,
        208,
        ctrl_mod.close_bad_prelude,
    )) return false;

    assert(runner.ex_b.is_closed());
    assert(runner.ex_a.is_established());
    mix_u64(hasher, 4_011);
    return true;
}

fn check_fragmented_frames_and_idle(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    const caps = ctrl_mod.default_capabilities;
    if (!init_exchange_pair(runner, rng, caps, caps, 5_000)) return false;

    // Open Stream 6 on ex_b from peer (sid=4), feed chunked Status frame, verify event.
    runner.ex_b.on_stream_opened(4, 5_010) catch return false;
    const pre6 = v2.StreamPrelude{
        .stream_kind = v2.block_sync.stream_kind,
        .stream_version = v2.block_sync.stream_version,
        .request_id = null,
        .max_frame_bytes = 2048,
    };
    const pre6_b = v2.encode_stream_prelude(&runner.wire_buf, &pre6) catch return false;
    const ev_open = feed_stream_chunked(&runner.ex_b, 4, pre6_b, 5_015, rng) catch return false;
    if (ev_open != .stream_opened or ev_open.stream_opened.role != .block_sync) return false;

    const st = v2.block_sync.Status{
        .servable_low = 0,
        .servable_high = 10 + rng.below(500),
        .tip_hash = @splat(0x42),
        .max_blocks_per_response = 64,
        .max_inflight_requests = 8,
        .max_response_bytes = 1_000_000,
    };
    const st_msg = v2.block_sync.Message{ .status = st };
    const st_f = v2.block_sync.encode_frame(&runner.wire_buf, &st_msg, 2048) catch return false;
    const ev_st = feed_stream_chunked(&runner.ex_b, 4, st_f, 5_020, rng) catch return false;
    if (ev_st != .block_status or ev_st.block_status.servable_high != st.servable_high) {
        return false;
    }

    // Mid-frame FIN MUST reset stream (2) and close neutral (0) with UnexpectedFin.
    if (!expect_err(
        ex_mod.FeedResult,
        runner.ex_b.feed_stream_data(4, st_f[0..10], true, 5_025, null),
        error.UnexpectedFin,
    )) return false;
    if (!expect_reset_then_neutral_close(
        &runner.ex_b,
        &runner.out_b,
        4,
        ctrl_mod.close_bad_prelude,
    )) return false;

    // Idle timeout on ex_a at last_activity + idle_timeout_millis.
    const idle_ms = runner.ex_a.negotiated().?.limits.idle_timeout_millis;
    if (!expect_err(
        void,
        runner.ex_a.tick(runner.ex_a.last_activity_ms + idle_ms),
        error.IdleTimeout,
    )) return false;

    assert(runner.ex_a.is_closed());
    assert(runner.ex_b.is_closed());
    mix_u64(hasher, st.servable_high ^ idle_ms);
    return true;
}

fn check_frame_header_order(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    // Spec 02 §8.3 & §10.1 (T6): message_type -> flags -> min_len -> reservation -> cap,
    // each resetting offending stream with code 2 and closing connection with code 0.
    const Case = struct { msg_type: u16, flags: u16, plen: u32, err: ex_mod.Error };
    const cases = [_]Case{
        .{ .msg_type = 99, .flags = 1, .plen = 1_000_000, .err = error.UnknownMessageType },
        .{ .msg_type = 1, .flags = 1, .plen = 1_000_000, .err = error.ReservedFlags },
        .{ .msg_type = 1, .flags = 0, .plen = 4, .err = error.PayloadLength },
        .{ .msg_type = 3, .flags = 0, .plen = 1_000_000, .err = error.UnsolicitedBlock },
        .{ .msg_type = 1, .flags = 0, .plen = 1_000_000, .err = error.OversizedPayload },
    };
    const caps = ctrl_mod.default_capabilities;
    const pre6 = v2.StreamPrelude{
        .stream_kind = v2.block_sync.stream_kind,
        .stream_version = v2.block_sync.stream_version,
        .request_id = null,
        .max_frame_bytes = 2048,
    };
    for (cases, 0..) |tc, idx| {
        if (!init_exchange_pair(runner, rng, caps, caps, 6_000 + idx * 100)) return false;
        runner.ex_b.on_stream_opened(4, 6_010 + idx * 100) catch return false;
        const pre6_b = v2.encode_stream_prelude(&runner.wire_buf, &pre6) catch return false;
        const ev = runner.ex_b.feed_stream_data(
            4,
            pre6_b,
            false,
            6_015 + idx * 100,
            null,
        ) catch return false;
        if (ev.event != .stream_opened) return false;

        var hdr: [v2.frame_header_bytes]u8 = undefined;
        std.mem.writeInt(u16, hdr[0..2], tc.msg_type, .little);
        std.mem.writeInt(u16, hdr[2..4], tc.flags, .little);
        std.mem.writeInt(u32, hdr[4..8], tc.plen, .little);
        if (!expect_err(
            ex_mod.FeedResult,
            runner.ex_b.feed_stream_data(4, &hdr, false, 6_020 + idx * 100, null),
            tc.err,
        )) return false;
        if (!expect_reset_then_neutral_close(
            &runner.ex_b,
            &runner.out_b,
            4,
            ctrl_mod.close_bad_prelude,
        )) return false;
        mix_u64(hasher, tc.msg_type ^ tc.plen ^ idx);
    }
    assert(cases.len == 5);
    assert(runner.ex_b.is_closed());
    return true;
}

// =============================================================================
// Suite 5: Spec 02 Collision Resolution, Reset Hygiene, PendingTx, Discard & Rate
// =============================================================================

fn eval_mux_session_hygiene(runner: *Runner, ctx: CaseCtx) CaseResult {
    assert(ctx.suite == .mux_session_hygiene);
    var rng = seed_mod.Random{ .state = ctx.seed ^ 0x6006_0006 };
    var hasher = c.hash_init("TrSuite05MuxHyg0".*);

    if (!check_stream6_collision_and_reset(runner, &rng, &hasher)) {
        return ctx.fail(.mux_session_mismatch, 1, "collision-reset");
    }
    if (!check_pending_tx_and_discard(runner, &rng, &hasher)) {
        return ctx.fail(.mux_session_mismatch, 2, "pending-tx-discard");
    }
    if (!check_byte_bucket_regulation(&rng, &hasher)) {
        return ctx.fail(.mux_session_mismatch, 3, "byte-bucket");
    }
    if (!check_s6_neutral_hash_mismatch(runner, &rng, &hasher)) {
        return ctx.fail(.mux_session_mismatch, 4, "s6-neutral-hash-mismatch");
    }
    assert(runner.fault != .corrupt_mux_hygiene);
    return finish_case(&hasher, 4);
}

fn check_stream6_collision_and_reset(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    const caps = ctrl_mod.default_capabilities;
    if (!init_exchange_pair(runner, rng, caps, caps, 1_000)) return false;

    // Drain proactive open actions on winner; force a simultaneous Stream 6 open from both sides.
    const init_wins = runner.ex_a.negotiated().?.collision_winner;
    const winner = if (init_wins) &runner.ex_a else &runner.ex_b;
    const loser = if (init_wins) &runner.ex_b else &runner.ex_a;
    const w_out = if (init_wins) &runner.out_a else &runner.out_b;
    const l_out = if (init_wins) &runner.out_b else &runner.out_a;

    // Drain proactive Stream 5 & Stream 6 opens from winner.
    var w_blk_sid: ?u64 = null;
    for (0..4) |_| {
        const act = (winner.poll_action(null, w_out) catch return false) orelse break;
        if (act == .open_stream and act.open_stream.role == .block_sync) {
            w_blk_sid = act.open_stream.stream_id;
        }
    }
    const win_sid = w_blk_sid orelse return false;

    // Peer (loser) simultaneously sends Stream 6 prelude to winner -> reset code 1 (T7).
    const peer_sid: u64 = if (init_wins) 1 else 4;
    winner.on_stream_opened(peer_sid, 1_020) catch return false;
    const pre6 = v2.StreamPrelude{
        .stream_kind = v2.block_sync.stream_kind,
        .stream_version = v2.block_sync.stream_version,
        .request_id = null,
        .max_frame_bytes = 4096,
    };
    const pre6_b = v2.encode_stream_prelude(&runner.wire_buf, &pre6) catch return false;
    const ev = winner.feed_stream_data(peer_sid, pre6_b, false, 1_025, null) catch return false;
    if (ev.event != .stream_rejected) return false;
    if (ev.event.stream_rejected.error_code != ctrl_mod.close_resource) return false;
    const rst = (winner.poll_action(null, w_out) catch return false) orelse return false;
    if (rst != .reset_stream or rst.reset_stream.stream_id != peer_sid) return false;
    if (rst.reset_stream.error_code != ctrl_mod.close_resource) return false;
    if (winner.block_stream.?.stream_id != win_sid) return false;

    // Loser accepts winner's Stream 6, then rejects duplicate inbound Stream 6 with code 1 (T7).
    loser.on_stream_opened(win_sid, 1_030) catch return false;
    const ev_l = loser.feed_stream_data(win_sid, pre6_b, false, 1_035, null) catch return false;
    if (ev_l.event != .stream_opened or loser.block_stream.?.stream_id != win_sid) return false;
    const dup_sid = win_sid + 4;
    loser.on_stream_opened(dup_sid, 1_036) catch return false;
    const ev_dup = loser.feed_stream_data(dup_sid, pre6_b, false, 1_037, null) catch return false;
    if (ev_dup.event != .stream_rejected) return false;
    if (ev_dup.event.stream_rejected.error_code != ctrl_mod.close_resource) return false;
    const dup_rst = (loser.poll_action(null, l_out) catch return false) orelse return false;
    if (dup_rst != .reset_stream or dup_rst.reset_stream.stream_id != dup_sid) return false;
    if (dup_rst.reset_stream.error_code != ctrl_mod.close_resource) return false;

    // Resetting Stream 6 on loser clears block_stream without closing connection.
    loser.on_stream_reset(win_sid, 0, 1_040) catch return false;
    var still_live = loser.is_established() and loser.block_stream == null;
    if (runner.fault == .corrupt_mux_hygiene) still_live = false;
    if (!still_live) return false;

    assert(winner.is_established());
    assert(loser.is_established());
    mix_u64(hasher, win_sid ^ peer_sid);
    return true;
}

fn mini_mux_config(role: qstreams.Role) qstreams.Config {
    assert(mini_buf == 64);
    assert(mini_slots == 4);
    return .{
        .role = role,
        .recv_buf_per_stream = mini_buf,
        .recv_ranges_per_stream = mini_ranges,
        .send_buf_per_stream = mini_buf,
        .send_ranges_per_stream = mini_ranges,
        .local_initial_max_data = 256,
        .local_initial_max_stream_data_bidi_local = mini_buf,
        .local_initial_max_stream_data_bidi_remote = mini_buf,
        .local_initial_max_stream_data_uni = mini_buf,
        .local_initial_max_streams_bidi = 4,
        .local_initial_max_streams_uni = 4,
        .peer_initial_max_data = 256,
        .peer_initial_max_stream_data_bidi_local = mini_buf,
        .peer_initial_max_stream_data_bidi_remote = mini_buf,
        .peer_initial_max_stream_data_uni = mini_buf,
        .peer_initial_max_streams_bidi = 4,
        .peer_initial_max_streams_uni = 4,
    };
}

fn check_pending_tx_and_discard(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    runner.mux_a = qstreams.StreamMux.init(
        runner.mux_bufs_a.storage(),
        mini_mux_config(.client),
    ) catch return false;
    runner.mux_b = qstreams.StreamMux.init(
        runner.mux_bufs_b.storage(),
        mini_mux_config(.server),
    ) catch return false;

    // PendingTx backpressure: send 160 B through a 64 B stream buffer via StreamMux frames.
    const msg_len: usize = 128 + @as(usize, @intCast(rng.below(64)));
    rng.fill(runner.out_a[0..msg_len]);
    var ptx = link_mux.PendingTx{};
    ptx.arm(.block_sync, 0, msg_len, false, true);

    var written_total: u64 = 0;
    var recvd_len: usize = 0;
    var saw_bp = false;
    var pn: u64 = 1;
    for (0..64) |_| {
        const out = ptx.flush(
            runner.out_a[0..msg_len],
            &runner.mux_a,
            &written_total,
        ) catch return false;
        if (out == .backpressured) saw_bp = true;
        // Pump frames client -> server and server -> client (MAX_STREAM_DATA).
        if (!pump_mini_mux(&runner.mux_a, &runner.mux_b, &runner.wire_buf, &pn)) return false;
        if (runner.mux_b.stream_info(0)) |_| {
            const rd = runner.mux_b.read_stream(0, runner.out_b[recvd_len..]) catch return false;
            recvd_len += rd.bytes;
        } else |_| {}
        if (!pump_mini_mux(&runner.mux_b, &runner.mux_a, &runner.wire_buf, &pn)) return false;
        if (!ptx.active and recvd_len == msg_len) break;
    }
    if (!saw_bp or ptx.active or written_total != msg_len or recvd_len != msg_len) return false;
    if (!std.mem.eql(u8, runner.out_a[0..msg_len], runner.out_b[0..msg_len])) return false;

    // Reset hygiene: resetting stream mid-flush returns .stream_reset and clears PendingTx.
    const sid4 = runner.mux_a.open_stream(.bidi) catch return false;
    runner.mux_a.reset_stream(sid4, ctrl_mod.close_neutral) catch return false;
    ptx.arm(.header_sync, sid4, 16, false, false);
    const rst_out = ptx.flush(
        runner.out_a[0..16],
        &runner.mux_a,
        &written_total,
    ) catch return false;
    if (rst_out != .stream_reset or ptx.active) return false;
    if (!check_discard_set(runner)) return false;

    assert(written_total == msg_len);
    assert(recvd_len == msg_len);
    mix_u64(hasher, written_total ^ pn);
    return true;
}

fn check_discard_set(runner: *Runner) bool {
    assert(runner.scratch.len > 0);
    var discards = link_mux.DiscardSet{};
    for (0..link_mux.max_discard_streams + 6) |k| {
        discards.add(@intCast(k * 4 + 1));
    }
    if (discards.len != link_mux.max_discard_streams) return false;
    if (discards.contains(1)) return false;
    const last_id: u64 = (link_mux.max_discard_streams + 5) * 4 + 1;
    if (!discards.contains(last_id)) return false;
    discards.remove(last_id);
    if (discards.contains(last_id)) return false;

    discards.add(0);
    link_mux.drain_ignored_streams(&runner.mux_b, &discards, &runner.scratch);
    assert(discards.len <= link_mux.max_discard_streams);
    return true;
}

fn pump_mini_mux(
    src: *qstreams.StreamMux,
    dst: *qstreams.StreamMux,
    buf: []u8,
    pn: *u64,
) bool {
    assert(buf.len >= 256);
    var sent: usize = 0;
    for (0..8) |_| {
        const em = (src.poll_frame(pn.*, buf[0..256]) catch return false) orelse break;
        const dec = quic.frame.decode_frame(
            buf[0..em.bytes_written],
            .application,
        ) catch return false;
        dst.on_frame(dec.frame) catch return false;
        src.on_packet_acked(pn.*);
        pn.* += 1;
        sent += 1;
    }
    assert(sent <= 8);
    return true;
}

fn check_byte_bucket_regulation(
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    var now_ms: u64 = 10_000;
    var sender = tx_relay.ByteBucket.init_have_sender(now_ms);
    var receiver = tx_relay.ByteBucket.init_have_receiver(
        tx_relay.default_stream_receive_window_bytes,
        now_ms,
        now_ms,
    );

    // Every payment allowed by conformant sender MUST be accepted by 1.125x receiver.
    for (0..40) |_| {
        const chunk: u64 = 68 * (1 + rng.below(200));
        if (sender.try_pay(chunk, now_ms)) {
            if (!receiver.try_pay(chunk, now_ms)) return false;
        } else {
            const ready = sender.ready_at_ms(chunk, now_ms) orelse return false;
            if (ready <= now_ms) return false;
            if (sender.try_pay(chunk, ready - 1)) return false;
            now_ms = ready;
            if (!sender.try_pay(chunk, now_ms)) return false;
            if (!receiver.try_pay(chunk, now_ms)) return false;
        }
        if (sender.tokens > sender.depth or receiver.tokens > receiver.depth) return false;
        now_ms += rng.below(40);
    }
    assert(sender.tokens <= sender.depth);
    assert(receiver.tokens <= receiver.depth);
    mix_u64(hasher, sender.tokens ^ receiver.tokens ^ now_ms);
    return true;
}

fn check_s6_neutral_hash_mismatch(
    runner: *Runner,
    rng: *seed_mod.Random,
    hasher: *std.crypto.hash.blake2.Blake2b256,
) bool {
    // Spec 05 §4.3 rule 3 & §9 inv. 3 (S6): UnexpectedBlockHash retires Stream 6 neutrally
    // (reset 0) without fault-closing the connection.
    const caps = ctrl_mod.default_capabilities;
    if (!init_exchange_pair(runner, rng, caps, caps, 7_000)) return false;
    const init_wins = runner.ex_a.negotiated().?.collision_winner;
    const ex = if (init_wins) &runner.ex_a else &runner.ex_b;
    const out = if (init_wins) &runner.out_a else &runner.out_b;

    var s6_opt: ?u64 = null;
    for (0..4) |_| {
        const act = (ex.poll_action(null, out) catch return false) orelse break;
        if (act == .open_stream and act.open_stream.role == .block_sync) {
            s6_opt = act.open_stream.stream_id;
        }
    }
    const s6_sid = s6_opt orelse return false;

    // Synthesize a valid 177-byte regtest block header and attach a mismatched expected hash.
    rng.fill(runner.scratch[0..177]);
    std.mem.writeInt(i32, runner.scratch[0..4], 4, .little);
    runner.scratch[140] = 36;
    var wrong_hash = c.sha256d(runner.scratch[0..177]);
    wrong_hash[0] ^= 0xff;
    const ring = [_][32]u8{ wrong_hash, wrong_hash };
    ex.set_expected_hashes(.{ .hashes = &ring, .mask = 1, .min_height = 1, .max_height = 1 });

    const st_msg = v2.block_sync.Message{ .status = .{
        .servable_low = 0,
        .servable_high = 2,
        .tip_hash = @splat(0x55),
        .max_blocks_per_response = 4,
        .max_inflight_requests = 4,
        .max_response_bytes = 65_536,
    } };
    const st_f = v2.block_sync.encode_frame(&runner.wire_buf, &st_msg, 2048) catch return false;
    _ = ex.feed_stream_data(s6_sid, st_f, false, 7_010, null) catch return false;
    ex.request_blocks(1, 1) catch return false;
    _ = (ex.poll_action(null, out) catch return false) orelse return false;

    const blk_f = v2.block_sync.encode_frame(
        &runner.wire_buf,
        &.{ .block = runner.scratch[0..177] },
        2048,
    ) catch return false;
    if (!expect_err(
        ex_mod.FeedResult,
        ex.feed_stream_data(s6_sid, blk_f, false, 7_020, null),
        error.UnexpectedBlockHash,
    )) return false;
    if (!ex.is_established() or ex.is_closed() or ex.close_action != null) return false;
    if (ex.block_stream != null or ex.blocks != null) return false;
    const rst = (ex.poll_action(null, out) catch return false) orelse return false;
    if (rst != .reset_stream or rst.reset_stream.stream_id != s6_sid) return false;
    if (rst.reset_stream.error_code != ctrl_mod.close_neutral) return false;
    if ((ex.poll_action(null, out) catch return false) != null) return false;
    assert(ex.is_established());
    assert(ex.block_stream == null);
    hasher.update(&wrong_hash);
    return true;
}

test {
    _ = @import("transport_test.zig");
}
