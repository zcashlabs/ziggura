//! Deterministic property model for authenticated Zakura BPv1 W2 block-body propagation
//! through `src/bp_body.zig` against an independent raw payload oracle.
//!
//! Exercises packet loss (systematic, parity, tail, and mixed drops), arbitrary reordering,
//! valid duplication, payload/proof/index corruption, mid-collection state resets, empty
//! coinbase-only bodies, 64-part widths, and 2,000,000-byte maximum blocks.
//!
//! Provenance & Licenses:
//! - BPv1 W2 single-stripe geometry and part authentication rules derived from stock Zakura
//!   (`zakura-network/src/zakura/bpv1/{profile.rs,tree.rs,codec.rs}`, `MIT OR Apache-2.0`)
//!   and local `src/bp_profile.zig`, `src/bp_tree.zig`, `src/bp_rs.zig`, `src/bp_body.zig`.
//! - PRNG: `seed.Random` (SplitMix64, Steele et al. 2014, public domain / CC0).
//! - Standalone CLI `run` / `Report` / `Failure` harness conventions match `src/header_model.zig`
//!   and `src/fork_model.zig`.
//! - Clean-room TigerStyle Zig: zero wall-clock reads, zero recursion, one startup `Runner`
//!   allocation per `run`, zero hot-path allocations, no memory aliasing across `encode`/`accept`.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const body_mod = @import("bp_body.zig");
const profile = @import("bp_profile.zig");
const tree = @import("bp_tree.zig");
const Random = @import("seed.zig").Random;
const Hasher = std.crypto.hash.blake2.Blake2b256;

pub const max_cases: u32 = 65_536;
pub const max_body_bytes: u32 = c.max_block;
pub const Error = std.mem.Allocator.Error || error{ InvalidCaseCount, PropertyFailed };

pub const FailureClass = enum(u8) {
    none = 0,
    encode_error,
    encode_coding_mismatch,
    encode_raw_mismatch,
    begin_error,
    empty_root_mismatch,
    empty_root_accepted,
    empty_raw_mismatch,
    part_extract_error,
    premature_complete,
    count_mismatch,
    raw_before_complete,
    duplicate_wrong_outcome,
    corruption_accepted,
    corruption_mutated_count,
    missing_completion,
    accept_valid_error,
    raw_mismatch,
    codeword_mismatch,
    proof_mismatch,
    reset_state_leak,
};

/// Simulated bug classifier modes proving every failure class fires and replays deterministically.
pub const Fault = enum(u8) {
    none = 0,
    premature_complete,
    corrupt_accept,
    count_drift_on_corrupt,
    duplicate_as_accepted,
    raw_byte_mismatch,
    regenerated_part_mismatch,
    reset_leak,
};

pub const DeliveryMode = enum(u8) {
    parity_heavy = 0,
    systematic_only = 1,
    mixed_exact_k = 2,
    tail_dropped = 3,
    excess_stop_at_k = 4,
};

pub const Report = struct {
    seed: u64,
    cases: u32,
    steps: u64,
    digest: [32]u8,
};

/// Reproducible counterexample populated when `run` returns `error.PropertyFailed`.
pub const Failure = struct {
    seed: u64 = 0,
    steps: u32 = 0,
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

/// Coverage counters populated by `run_detailed` for diagnostics and property-coverage tests.
pub const Telemetry = struct {
    empty_cases: u32 = 0,
    small_cases: u32 = 0,
    medium_cases: u32 = 0,
    wide64_cases: u32 = 0,
    max2mb_cases: u32 = 0,
    parity_reconstructions: u64 = 0,
    systematic_completions: u64 = 0,
    duplicates_checked: u64 = 0,
    corruptions_rejected: u64 = 0,
    resets_replayed: u64 = 0,
    parts_verified: u64 = 0,
};

/// Startup-allocated bounded runner holding disjoint sender, receiver, oracle, and wire scratch.
pub const Runner = struct {
    sender: body_mod.Body,
    receiver: body_mod.Body,
    raw_buf: [max_body_bytes]u8,
    wire_buf: [body_mod.max_part_bytes + 1]u8,
    sib_buf: body_mod.Proof,
    s_proof: body_mod.Proof,
    r_proof: body_mod.Proof,
    fault: Fault,
    telemetry: Telemetry,
    initialized: bool,

    pub fn init(self: *Runner, fault: Fault) void {
        const sender = &self.sender;
        const receiver = &self.receiver;
        sender.init();
        receiver.init();
        self.fault = fault;
        self.telemetry = .{};
        self.initialized = true;
        assert(self.initialized);
        assert(sender.count == 0 and receiver.count == 0);
    }
};

const Bucket = enum(u8) { empty, small, medium, wide64, max2mb };
const CaseShape = struct {
    body_len: u32,
    tx_count: u32,
    mode: DeliveryMode,
    do_reset: bool,
    bucket: Bucket,
};

const CaseOutcome = struct {
    class: FailureClass = .none,
    steps: u32 = 0,
    digest: [32]u8 = c.zero,
    detail_len: u16 = 0,
    detail: [192]u8 = @splat(0),

    fn fail(class: FailureClass, steps: u32, comptime fmt: []const u8, args: anytype) CaseOutcome {
        assert(class != .none);
        var out = CaseOutcome{ .class = class, .steps = steps };
        const text = std.fmt.bufPrint(&out.detail, fmt, args) catch out.detail[0..0];
        out.detail_len = @intCast(text.len);
        assert(out.detail_len <= out.detail.len);
        return out;
    }
};

const Session = struct {
    runner: *Runner,
    rng: *Random,
    coding: profile.Coding,
    steps: u32,
    hasher: Hasher,
};

const CopiedPart = struct { payload: []const u8, siblings: []const [32]u8 };
const CorruptedPart = struct { index: u32, payload: []const u8, siblings: []const [32]u8 };

comptime {
    assert(max_cases == 65_536);
    assert(max_body_bytes == 2_000_000);
    assert(profile.w2_max_n == 86);
    assert(@sizeOf(Runner) <= 9 * 1024 * 1024);
}

/// Runs `cases` independent deterministic BPv1 W2 part-delivery cases from `seed`.
/// Each case uses `case_seed = seed +% i`, so `run(alloc, failure.seed, 1, &f)` replays it.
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

    var hasher = c.hash_init("ZakuraBpMdl00001".*);
    var total_steps: u64 = 0;
    var i: u32 = 0;
    while (i < cases) : (i += 1) {
        const case_seed = seed +% i;
        const outcome = run_seeded_case(runner, case_seed);
        if (outcome.class != .none) {
            failure.* = .{
                .seed = case_seed,
                .steps = outcome.steps,
                .class = outcome.class,
                .case_index = i,
            };
            failure.set_detail(outcome.detail[0..outcome.detail_len]);
            telemetry.* = runner.telemetry;
            return error.PropertyFailed;
        }
        total_steps += outcome.steps;
        mix_u64(&hasher, case_seed);
        mix_u32(&hasher, outcome.steps);
        hasher.update(&outcome.digest);
    }

    assert(i == cases and total_steps >= cases);
    telemetry.* = runner.telemetry;
    var out_digest: [32]u8 = undefined;
    hasher.final(&out_digest);
    assert(out_digest.len == 32);
    return .{ .seed = seed, .cases = cases, .steps = total_steps, .digest = out_digest };
}

/// Evaluates an explicit caller-supplied raw body (disjoint from `runner`) under `mode`.
pub fn eval_explicit_body(
    runner: *Runner,
    case_seed: u64,
    bytes: []const u8,
    tx_count: u32,
    mode: DeliveryMode,
    do_reset: bool,
) CaseOutcome {
    assert(runner.initialized);
    assert(bytes.len <= max_body_bytes);
    const raw_buf = &runner.raw_buf;
    @memcpy(raw_buf[0..bytes.len], bytes);
    var rng = Random{ .state = case_seed ^ 0x517c_c1b7_2722_0a95 };
    return eval_loaded_body(runner, &rng, @intCast(bytes.len), tx_count, mode, do_reset);
}

fn run_seeded_case(runner: *Runner, case_seed: u64) CaseOutcome {
    assert(runner.initialized);
    var rng = Random{ .state = case_seed };
    const s = pick_case_shape(&rng);
    record_bucket(&runner.telemetry, s.bucket);
    const raw_buf = &runner.raw_buf;
    if (s.body_len > 0) fill_pattern(&rng, raw_buf[0..s.body_len]);
    const out = eval_loaded_body(runner, &rng, s.body_len, s.tx_count, s.mode, s.do_reset);
    assert(s.body_len <= max_body_bytes);
    return out;
}

fn pick_case_shape(rng: *Random) CaseShape {
    const s_min = profile.w2_s_min;
    const roll = rng.below(2048);
    const mode: DeliveryMode = @enumFromInt(@as(u8, @intCast(rng.below(5))));
    const do_reset = rng.below(4) == 0;
    var body_len: u32 = 0;
    var tx_count: u32 = 1;
    var bucket: Bucket = .empty;
    if (roll == 0) {
        body_len = if (rng.below(2) == 0) max_body_bytes else 1_990_000 + rng.below(10_001);
        tx_count = 2 + rng.below(500);
        bucket = .max2mb;
    } else if (roll <= 4) {
        body_len = 63 * s_min + 1 + rng.below(s_min);
        tx_count = 2 + rng.below(128);
        bucket = .wide64;
    } else if (roll <= 36) {
        bucket = .empty;
    } else if (roll <= 100) {
        body_len = (4 + rng.below(20)) * s_min + 1 + rng.below(s_min);
        tx_count = 2 + rng.below(64);
        bucket = .medium;
    } else {
        const edge = [_]u32{ 1, 64, s_min, s_min + 1, 2 * s_min, 3 * s_min - 1 };
        const pick = rng.below(8);
        body_len = if (pick < edge.len) edge[pick] else 1 + rng.below(4 * s_min);
        tx_count = 2 + rng.below(16);
        bucket = .small;
    }
    assert(body_len <= max_body_bytes);
    assert((body_len == 0) == (tx_count == 1));
    return .{
        .body_len = body_len,
        .tx_count = tx_count,
        .mode = mode,
        .do_reset = do_reset,
        .bucket = bucket,
    };
}

fn record_bucket(tel: *Telemetry, bucket: Bucket) void {
    const before = tel.empty_cases + tel.small_cases + tel.medium_cases +
        tel.wide64_cases + tel.max2mb_cases;
    switch (bucket) {
        .empty => tel.empty_cases += 1,
        .small => tel.small_cases += 1,
        .medium => tel.medium_cases += 1,
        .wide64 => tel.wide64_cases += 1,
        .max2mb => tel.max2mb_cases += 1,
    }
    const after = tel.empty_cases + tel.small_cases + tel.medium_cases +
        tel.wide64_cases + tel.max2mb_cases;
    assert(after == before + 1);
    assert(after >= 1);
}

fn fill_pattern(rng: *Random, dst: []u8) void {
    assert(dst.len > 0 and dst.len <= max_body_bytes);
    var word = rng.next();
    var pos: usize = 0;
    while (pos + 8 <= dst.len) : (pos += 8) {
        std.mem.writeInt(u64, dst[pos..][0..8], word, .little);
        word = (word +% 0x9e37_79b9_7f4a_7c15) ^ (word >> 29);
    }
    while (pos < dst.len) : (pos += 1) {
        dst[pos] = @truncate(word);
        word >>= 8;
    }
    assert(pos == dst.len);
}

fn eval_loaded_body(
    runner: *Runner,
    rng: *Random,
    body_len: u32,
    tx_count: u32,
    mode: DeliveryMode,
    do_reset: bool,
) CaseOutcome {
    assert(runner.initialized);
    assert(body_len <= max_body_bytes);
    const sender = &runner.sender;
    const raw_buf = &runner.raw_buf;
    const oracle_raw = raw_buf[0..body_len];

    const expected = profile.derive(body_len, tx_count) catch {
        return CaseOutcome.fail(.encode_coding_mismatch, 1, "oracle derive failed", .{});
    };
    sender.encode(oracle_raw, tx_count) catch |err| {
        return CaseOutcome.fail(.encode_error, 1, "encode err={s}", .{@errorName(err)});
    };
    if (!sender.coding.eql(expected)) {
        return CaseOutcome.fail(.encode_coding_mismatch, 1, "coding mismatch", .{});
    }
    const enc_raw = sender.raw() orelse {
        return CaseOutcome.fail(.encode_raw_mismatch, 1, "sender raw null", .{});
    };
    if (!std.mem.eql(u8, enc_raw, oracle_raw)) {
        return CaseOutcome.fail(.encode_raw_mismatch, 1, "sender raw bytes differ", .{});
    }
    if (expected.k == 0) return eval_empty_body(runner, expected, sender.root);
    return eval_nonempty_body(runner, rng, expected, sender.root, oracle_raw, mode, do_reset);
}

fn eval_empty_body(runner: *Runner, coding: profile.Coding, root: [32]u8) CaseOutcome {
    assert(coding.k == 0 and coding.n == 0 and coding.body_bytes == 0);
    const expected_root = tree.pad_hash(tree.encoding_id(coding), 0);
    if (!std.mem.eql(u8, &root, &expected_root)) {
        return CaseOutcome.fail(.empty_root_mismatch, 1, "empty pad root mismatch", .{});
    }
    const receiver = &runner.receiver;
    var hasher = c.hash_init("BpEmptyCase00001".*);
    const encoded = coding.to_bytes();
    hasher.update(&encoded);
    hasher.update(&root);

    var bad_root = root;
    bad_root[0] ^= 0x01;
    if (receiver.begin(coding, bad_root)) |_| {
        return CaseOutcome.fail(.empty_root_accepted, 1, "wrong empty root accepted", .{});
    } else |_| {}
    receiver.begin(coding, root) catch |err| {
        return CaseOutcome.fail(.begin_error, 2, "empty begin err={s}", .{@errorName(err)});
    };
    if (receiver.count != 0) {
        return CaseOutcome.fail(.count_mismatch, 2, "count={d}", .{receiver.count});
    }
    const got = receiver.raw() orelse {
        return CaseOutcome.fail(.empty_raw_mismatch, 2, "raw null", .{});
    };
    if (got.len != 0) return CaseOutcome.fail(.empty_raw_mismatch, 2, "len={d}", .{got.len});
    if (receiver.part(0, &runner.r_proof)) |_| {
        return CaseOutcome.fail(.part_extract_error, 3, "empty part 0 succeeded", .{});
    } else |_| {}
    assert(receiver.count == 0);
    var out = CaseOutcome{ .steps = 3 };
    hasher.final(&out.digest);
    return out;
}

fn eval_nonempty_body(
    runner: *Runner,
    rng: *Random,
    coding: profile.Coding,
    root: [32]u8,
    oracle_raw: []const u8,
    mode: DeliveryMode,
    do_reset: bool,
) CaseOutcome {
    assert(coding.k >= 1 and coding.k <= profile.w2_stripe_k);
    assert(coding.n > coding.k and coding.n <= profile.w2_max_n);

    var sess = Session{
        .runner = runner,
        .rng = rng,
        .coding = coding,
        .steps = 1,
        .hasher = c.hash_init("BpBodyCase000001".*),
    };
    const coding_bytes = coding.to_bytes();
    sess.hasher.update(&coding_bytes);
    sess.hasher.update(&root);
    mix_u32(&sess.hasher, @intFromEnum(mode));

    var schedule: [profile.w2_max_n]u32 = undefined;
    const sched_len = build_schedule(rng, coding.k, coding.n, mode, &schedule);
    assert(sched_len >= coding.k and sched_len <= coding.n);

    const receiver = &runner.receiver;
    receiver.begin(coding, root) catch |err| {
        return CaseOutcome.fail(.begin_error, sess.steps, "begin err={s}", .{@errorName(err)});
    };
    if (receiver.count != 0 or receiver.raw() != null) {
        return CaseOutcome.fail(.reset_state_leak, sess.steps, "post-begin state dirty", .{});
    }
    if (do_reset and coding.k >= 2) {
        const pre = run_partial_then_reset(&sess, root, schedule[0..coding.k]);
        if (pre.class != .none) return pre;
        mix_u32(&sess.hasher, 0x5245_5354);
    }

    const deliv = deliver_until_complete(&sess, schedule[0..sched_len]);
    if (deliv.class != .none) return deliv;
    const verify = verify_completed_body(&sess, oracle_raw);
    if (verify.class != .none) return verify;

    var out = CaseOutcome{ .steps = sess.steps };
    sess.hasher.final(&out.digest);
    return out;
}

fn build_schedule(
    rng: *Random,
    k: u32,
    n: u32,
    mode: DeliveryMode,
    out: *[profile.w2_max_n]u32,
) u32 {
    assert(k >= 1 and k < n and n <= profile.w2_max_n);
    var len: u32 = 0;
    switch (mode) {
        .parity_heavy => {
            var idx: u32 = @min(k, n - k);
            while (idx < n) : (idx += 1) {
                out[len] = idx;
                len += 1;
            }
        },
        .systematic_only => {
            for (0..k) |i| out[i] = @intCast(i);
            len = k;
        },
        .tail_dropped => {
            var pool: [profile.w2_max_n]u32 = undefined;
            var plen: u32 = 0;
            for (0..n) |i| {
                const idx: u32 = @intCast(i);
                if (idx == k - 1) continue;
                pool[plen] = idx;
                plen += 1;
            }
            shuffle_u32(rng, pool[0..plen]);
            @memcpy(out[0..k], pool[0..k]);
            len = k;
        },
        .mixed_exact_k, .excess_stop_at_k => {
            for (0..n) |i| out[i] = @intCast(i);
            shuffle_u32(rng, out[0..n]);
            len = if (mode == .mixed_exact_k) k else n;
        },
    }
    shuffle_u32(rng, out[0..len]);
    assert(len >= k and len <= n);
    return len;
}

fn shuffle_u32(rng: *Random, items: []u32) void {
    assert(items.len <= profile.w2_max_n);
    if (items.len <= 1) {
        assert(items.len <= 1);
        return;
    }
    var i: usize = items.len - 1;
    while (i > 0) : (i -= 1) {
        const j: usize = rng.below(@intCast(i + 1));
        const saved = items[i];
        items[i] = items[j];
        items[j] = saved;
    }
    assert(i == 0);
}

fn run_partial_then_reset(s: *Session, root: [32]u8, first_k: []const u32) CaseOutcome {
    assert(s.coding.k >= 2 and first_k.len == s.coding.k);
    const receiver = &s.runner.receiver;
    const partial: u32 = 1 + s.rng.below(s.coding.k - 1);
    var p: u32 = 0;
    while (p < partial) : (p += 1) {
        s.steps += 1;
        const idx = first_k[p];
        const cp = copy_sender_part(s.runner, idx) catch |err| {
            return CaseOutcome.fail(.part_extract_error, s.steps, "err={s}", .{@errorName(err)});
        };
        const out = receiver.accept(idx, cp.payload, cp.siblings) catch |err| {
            return CaseOutcome.fail(.accept_valid_error, s.steps, "err={s}", .{@errorName(err)});
        };
        if (out != .accepted or receiver.count != p + 1 or receiver.raw() != null) {
            return CaseOutcome.fail(.premature_complete, s.steps, "out={s}", .{@tagName(out)});
        }
    }

    s.steps += 1;
    receiver.begin(s.coding, root) catch |err| {
        return CaseOutcome.fail(.begin_error, s.steps, "reset err={s}", .{@errorName(err)});
    };
    const after_cnt = if (s.runner.fault == .reset_leak) partial else receiver.count;
    if (after_cnt != 0 or receiver.raw() != null) {
        return CaseOutcome.fail(.reset_state_leak, s.steps, "count={d}", .{after_cnt});
    }
    if (receiver.part(first_k[0], &s.runner.r_proof)) |_| {
        return CaseOutcome.fail(.reset_state_leak, s.steps, "stale part readable", .{});
    } else |_| {}
    s.runner.telemetry.resets_replayed += 1;
    assert(receiver.count == 0);
    return .{};
}

fn copy_sender_part(runner: *Runner, index: u32) body_mod.Error!CopiedPart {
    const sender = &runner.sender;
    const wire_buf = &runner.wire_buf;
    const sib_buf = &runner.sib_buf;
    const src = try sender.part(index, &runner.s_proof);
    assert(src.payload.len <= body_mod.max_part_bytes);
    assert(src.siblings.len <= sib_buf.len);
    @memcpy(wire_buf[0..src.payload.len], src.payload);
    @memcpy(sib_buf[0..src.siblings.len], src.siblings);
    return .{ .payload = wire_buf[0..src.payload.len], .siblings = sib_buf[0..src.siblings.len] };
}

fn deliver_until_complete(s: *Session, schedule: []const u32) CaseOutcome {
    assert(schedule.len >= s.coding.k and schedule.len <= s.coding.n);
    var seen: [profile.w2_max_n]bool = @splat(false);
    var seen_list: [profile.w2_max_n]u32 = undefined;
    var seen_count: u32 = 0;
    var used_parity = false;

    for (schedule) |idx| {
        assert(idx < s.coding.n and !seen[idx]);
        if (seen_count == 0 or s.rng.below(2) == 0) {
            const tgt = if (seen_count > 0 and s.rng.below(3) == 0)
                seen_list[s.rng.below(seen_count)]
            else
                idx;
            const c_res = inject_corruption(s, tgt, seen_count);
            if (c_res.class != .none) return c_res;
        }
        if (seen_count > 0 and s.rng.below(2) == 0) {
            const dup_idx = seen_list[s.rng.below(seen_count)];
            const d_res = inject_duplicate(s, dup_idx, seen_count);
            if (d_res.class != .none) return d_res;
        }

        seen[idx] = true;
        seen_list[seen_count] = idx;
        seen_count += 1;
        if (idx >= s.coding.k) used_parity = true;
        const v_res = accept_valid_part(s, idx, seen_count, used_parity);
        if (v_res.class != .none) return v_res;
        if (seen_count == s.coding.k) {
            const receiver = &s.runner.receiver;
            assert(receiver.count == s.coding.k);
            return .{};
        }
    }
    return CaseOutcome.fail(.missing_completion, s.steps, "schedule exhausted before k", .{});
}

fn accept_valid_part(s: *Session, idx: u32, seen_count: u32, used_parity: bool) CaseOutcome {
    assert(idx < s.coding.n and seen_count >= 1 and seen_count <= s.coding.k);
    const receiver = &s.runner.receiver;
    s.steps += 1;
    const cp = copy_sender_part(s.runner, idx) catch |err| {
        return CaseOutcome.fail(.part_extract_error, s.steps, "err={s}", .{@errorName(err)});
    };
    var out = receiver.accept(idx, cp.payload, cp.siblings) catch |err| {
        return CaseOutcome.fail(.accept_valid_error, s.steps, "idx={d} err={s}", .{
            idx, @errorName(err),
        });
    };
    if (s.runner.fault == .premature_complete and seen_count < s.coding.k) out = .complete;
    mix_u32(&s.hasher, (idx << 8) | @intFromEnum(out));

    if (seen_count < s.coding.k) {
        if (out != .accepted) {
            return CaseOutcome.fail(.premature_complete, s.steps, "at {d}/{d} got {s}", .{
                seen_count, s.coding.k, @tagName(out),
            });
        }
        if (receiver.count != seen_count) {
            return CaseOutcome.fail(.count_mismatch, s.steps, "got {d} want {d}", .{
                receiver.count, seen_count,
            });
        }
        if (receiver.raw() != null) {
            return CaseOutcome.fail(.raw_before_complete, s.steps, "raw at {d}/{d}", .{
                seen_count, s.coding.k,
            });
        }
        return check_part_equal(s.runner, idx, s.steps);
    }

    if (out != .complete) {
        return CaseOutcome.fail(.missing_completion, s.steps, "at k={d} got {s}", .{
            s.coding.k, @tagName(out),
        });
    }
    if (receiver.count != s.coding.k) {
        return CaseOutcome.fail(.count_mismatch, s.steps, "complete count={d} k={d}", .{
            receiver.count, s.coding.k,
        });
    }
    if (used_parity) {
        s.runner.telemetry.parity_reconstructions += 1;
    } else {
        s.runner.telemetry.systematic_completions += 1;
    }
    assert(seen_count == s.coding.k);
    return .{};
}

fn inject_duplicate(s: *Session, dup_idx: u32, seen_count: u32) CaseOutcome {
    assert(seen_count > 0);
    const receiver = &s.runner.receiver;
    s.steps += 1;
    const cp = copy_sender_part(s.runner, dup_idx) catch |err| {
        return CaseOutcome.fail(.part_extract_error, s.steps, "dup err={s}", .{@errorName(err)});
    };
    var out = receiver.accept(dup_idx, cp.payload, cp.siblings) catch |err| {
        return CaseOutcome.fail(.duplicate_wrong_outcome, s.steps, "err={s}", .{@errorName(err)});
    };
    if (s.runner.fault == .duplicate_as_accepted) out = .accepted;
    if (out != .duplicate) {
        return CaseOutcome.fail(.duplicate_wrong_outcome, s.steps, "idx={d} got {s}", .{
            dup_idx, @tagName(out),
        });
    }
    if (receiver.count != seen_count) {
        return CaseOutcome.fail(.count_mismatch, s.steps, "dup count={d} want {d}", .{
            receiver.count, seen_count,
        });
    }
    if (receiver.raw() != null) {
        return CaseOutcome.fail(.raw_before_complete, s.steps, "dup revealed raw", .{});
    }
    s.runner.telemetry.duplicates_checked += 1;
    mix_u32(&s.hasher, 0xD000_0000 | dup_idx);
    assert(receiver.count == seen_count);
    return .{};
}

fn build_corrupted_part(s: *Session, target_idx: u32, kind: u32) body_mod.Error!CorruptedPart {
    assert(target_idx < s.coding.n and kind < 6);
    const wire_buf = &s.runner.wire_buf;
    const sib_buf = &s.runner.sib_buf;
    const src_idx: u32 = if (kind == 5 and s.coding.n >= 2)
        (target_idx + 1) % s.coding.n
    else
        target_idx;
    const cp = try copy_sender_part(s.runner, src_idx);
    var out = CorruptedPart{ .index = target_idx, .payload = cp.payload, .siblings = cp.siblings };
    switch (kind) {
        0 => {
            const pos: usize = s.rng.below(@intCast(cp.payload.len));
            wire_buf[pos] ^= @as(u8, 1) << @intCast(s.rng.below(8));
        },
        1 => {
            if (cp.payload.len > 1 and s.rng.below(2) == 0) {
                out.payload = wire_buf[0 .. cp.payload.len - 1];
            } else {
                wire_buf[cp.payload.len] = 0x5A;
                out.payload = wire_buf[0 .. cp.payload.len + 1];
            }
        },
        2 => {
            if (cp.siblings.len > 0) {
                const lvl: usize = s.rng.below(@intCast(cp.siblings.len));
                sib_buf[lvl][s.rng.below(32)] ^= @as(u8, 1) << @intCast(s.rng.below(8));
            } else {
                wire_buf[0] ^= 0x01;
            }
        },
        3 => {
            if (cp.siblings.len > 0 and s.rng.below(2) == 0) {
                out.siblings = sib_buf[0 .. cp.siblings.len - 1];
            } else if (cp.siblings.len < sib_buf.len) {
                sib_buf[cp.siblings.len] = c.zero;
                out.siblings = sib_buf[0 .. cp.siblings.len + 1];
            } else {
                out.siblings = sib_buf[0 .. cp.siblings.len - 1];
            }
        },
        4 => out.index = s.coding.n + s.rng.below(4),
        else => if (s.coding.n < 2) {
            wire_buf[0] ^= 0x80;
        },
    }
    assert(out.payload.len <= wire_buf.len);
    return out;
}

fn inject_corruption(s: *Session, target_idx: u32, seen_count: u32) CaseOutcome {
    assert(target_idx < s.coding.n);
    const receiver = &s.runner.receiver;
    s.steps += 1;
    const kind = s.rng.below(6);
    const bad = build_corrupted_part(s, target_idx, kind) catch |err| {
        return CaseOutcome.fail(.part_extract_error, s.steps, "err={s}", .{@errorName(err)});
    };
    const accepted = if (receiver.accept(bad.index, bad.payload, bad.siblings)) |_|
        true
    else |_|
        false;
    if (accepted or s.runner.fault == .corrupt_accept) {
        return CaseOutcome.fail(.corruption_accepted, s.steps, "kind={d} idx={d}", .{
            kind, bad.index,
        });
    }
    const obs_cnt = if (s.runner.fault == .count_drift_on_corrupt)
        seen_count + 1
    else
        receiver.count;
    if (obs_cnt != seen_count) {
        return CaseOutcome.fail(.corruption_mutated_count, s.steps, "count {d}->{d}", .{
            seen_count, obs_cnt,
        });
    }
    if (receiver.raw() != null) {
        return CaseOutcome.fail(.raw_before_complete, s.steps, "corrupt revealed raw", .{});
    }
    s.runner.telemetry.corruptions_rejected += 1;
    mix_u32(&s.hasher, 0xC000_0000 | (kind << 16) | (bad.index & 0xFFFF));
    assert(receiver.count == seen_count);
    return .{};
}

fn verify_completed_body(s: *Session, oracle_raw: []const u8) CaseOutcome {
    assert(s.coding.k >= 1 and s.coding.n > s.coding.k);
    const receiver = &s.runner.receiver;
    s.steps += 1;
    const got_raw = receiver.raw() orelse {
        return CaseOutcome.fail(.raw_mismatch, s.steps, "raw null after complete", .{});
    };
    const raw_same = std.mem.eql(u8, got_raw, oracle_raw) and s.runner.fault != .raw_byte_mismatch;
    if (!raw_same) {
        return CaseOutcome.fail(.raw_mismatch, s.steps, "raw len={d} want={d}", .{
            got_raw.len, oracle_raw.len,
        });
    }
    var idx: u32 = 0;
    while (idx < s.coding.n) : (idx += 1) {
        const res = check_part_equal(s.runner, idx, s.steps);
        if (res.class != .none) return res;
        s.runner.telemetry.parts_verified += 1;
    }
    var raw_hash: [32]u8 = undefined;
    var rh = c.hash_init("BpRawOracle00001".*);
    rh.update(got_raw);
    rh.final(&raw_hash);
    s.hasher.update(&raw_hash);
    assert(idx == s.coding.n);
    return .{};
}

fn check_part_equal(runner: *Runner, index: u32, step: u32) CaseOutcome {
    const sender = &runner.sender;
    const receiver = &runner.receiver;
    assert(index < sender.coding.n);
    const sp = sender.part(index, &runner.s_proof) catch |err| {
        return CaseOutcome.fail(.part_extract_error, step, "sender {s}", .{@errorName(err)});
    };
    const rp = receiver.part(index, &runner.r_proof) catch |err| {
        return CaseOutcome.fail(.codeword_mismatch, step, "recv {d} {s}", .{
            index, @errorName(err),
        });
    };
    const bad_part = runner.fault == .regenerated_part_mismatch and
        receiver.raw() != null and index == sender.coding.n - 1;
    if (!std.mem.eql(u8, sp.payload, rp.payload) or bad_part) {
        return CaseOutcome.fail(.codeword_mismatch, step, "payload idx={d}", .{index});
    }
    if (sp.siblings.len != rp.siblings.len) {
        return CaseOutcome.fail(.proof_mismatch, step, "depth idx={d}", .{index});
    }
    for (sp.siblings, rp.siblings) |a, b| {
        if (!std.mem.eql(u8, &a, &b)) {
            return CaseOutcome.fail(.proof_mismatch, step, "sibling idx={d}", .{index});
        }
    }
    assert(sp.payload.len == rp.payload.len);
    return .{};
}

fn mix_u32(hasher: *Hasher, value: u32) void {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, value, .little);
    assert(buf.len == 4);
    assert(std.mem.readInt(u32, &buf, .little) == value);
    hasher.update(&buf);
}

fn mix_u64(hasher: *Hasher, value: u64) void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, value, .little);
    assert(buf.len == 8);
    assert(std.mem.readInt(u64, &buf, .little) == value);
    hasher.update(&buf);
}

test {
    _ = @import("bp_model_test.zig");
}
