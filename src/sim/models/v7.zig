//! Native deterministic model-based property testing for draft NU8 v7 transactions:
//!   1. `v7_admission`: stateful legacy + PQ mempool admission, DAG chaining, coinbase
//!      maturity/shielding across Regtest (`.modern = true`) and Testnet, bounded negatives,
//!      changed-dependency rejections, and strict `index.Index` / `txpool.Pool` non-mutation.
//!   2. `v7_sighash`: clean-room independent BLAKE2b-256 ZIP 248 Variant 0 + ZIP 273 S.4b
//!      SigHash oracle cross-checked against `v7_digest` and `v7_bridge.PreparedV7Sighash`,
//!      plus spent-coin sensitivity and non-malleability checks.
//!   3. `v7_fee_accounting`: independent ZIP 317 Rev 3 fee/action/relay/unpaid oracle,
//!      transparent delta conservation, and ZIP 235 NSM fee contribution verification.
//!   4. `v7_truncation`: deterministic wire-level chunk truncations, trailing bytes, header
//!      and bundle-map corruptions against a live populated `index.Index` and `txpool.Pool`.
//!
//! Public runner conventions match `src/sim/property/root.zig`:
//!   `pub fn run(allocator, seed, cases, failure) Error!Report`
//! Re-running `run(allocator, failure.seed, 1, &replay)` deterministically replays the exact
//! failing seed, suite, and shrunk counterexample.
//!
//! Provenance and licenses:
//! - PRNG: `seed.Random` (SplitMix64, Steele et al. 2014, CC0 / public domain).
//! - Delta-debugging counterexample shrinking preserving exact `FailureClass`
//!   (Zeller & Hildebrandt 2002; aligned with local `src/sim/property/shrink.zig`).
//! - Protocol constants and domain tags: Draft ZIP 248, ZIP 280, ZIP 273, ZIP 274, ZIP 235,
//!   ZIP 317 Rev 3, ZIP 401, and ZIP 2002 (MIT License).
//!
//! Core guarantees: single startup workspace allocation per `run` call, zero hot-path heap
//! allocations, zero recursion, zero wall-clock reads, zero hidden I/O, bounded loops.
const std = @import("std");
const assert = std.debug.assert;
const Blake2b256 = std.crypto.hash.blake2.Blake2b256;

const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const rules = @import("../../chain/root.zig").rules;
const sighash = @import("../../consensus/root.zig").sighash;
const idx = @import("../../state/root.zig").index;
const policy = @import("../../mempool/root.zig").policy;
const txpool = @import("../../mempool/root.zig").pool;
const headers = @import("../../consensus/root.zig").headers;
const main_ledger = @import("../../state/root.zig").ledger;
const bonsai = @import("../../crypto/root.zig").bonsai;
const seed_mod = @import("../../common/root.zig").seed;
const v7 = @import("../../chain/root.zig").v7;
const bridge = @import("../../state/root.zig").v7_bridge;
const v7_ledger = @import("../../state/root.zig").v7_ledger;
const adm = @import("../../mempool/root.zig").v7_admission;
const fix = @import("../../testing/root.zig").v7_admission_fixture;

pub const max_cases: u32 = 65_536;
pub const default_shrink_budget: u32 = 128;
pub const max_ops: u32 = 20;

const max_model_coins: u32 = 96;
const max_model_txs: u32 = 48;
const key_slots: u8 = 4;
const secret_keys = [key_slots]u64{ 0x10a1, 0x20b2, 0x30c3, 0x40d4 };
const pq_preimages = [key_slots][]const u8{
    "v7-model-pq-key-0",
    "v7-model-pq-key-1",
    "v7-model-pq-key-2",
    "v7-model-pq-key-3",
};

comptime {
    assert(v7.tx_version == 7);
    assert(txpool.pq_utxo_namespace == 9);
    assert(max_ops <= 32);
    assert(max_model_coins >= max_ops * 3);
}

pub const Error = std.mem.Allocator.Error || error{
    InvalidCaseCount,
    PropertyFailed,
};

pub const Suite = enum(u8) {
    v7_admission = 0,
    v7_sighash = 1,
    v7_fee_accounting = 2,
    v7_truncation = 3,
};

pub const FailureClass = enum(u8) {
    none = 0,
    admission_unexpected_accept,
    admission_unexpected_reject,
    admission_error_mismatch,
    index_mutated,
    pool_mutated,
    pool_model_mismatch,
    sighash_oracle_mismatch,
    sighash_bridge_mismatch,
    sighash_sensitivity_miss,
    fee_oracle_mismatch,
    accounting_mismatch,
    truncation_accepted,
    dependency_change_accepted,
    injected_bug_a,
    injected_bug_b,
};

pub const Fault = enum(u8) {
    none = 0,
    inject_admission_bug,
    inject_sighash_bug,
};

pub const Report = struct {
    seed: u64,
    cases: u32,
    steps: u64,
    digest: [32]u8,
};

/// Reproducible minimized counterexample populated when `run` returns `error.PropertyFailed`.
/// Matches `src/sim/property/root.zig` `Failure` layout; `text()` is always safe after copy by
/// value.
pub const Failure = struct {
    seed: u64 = 0,
    steps: u32 = 0,
    minimized: u32 = 0,
    suite: Suite = .v7_admission,
    class: FailureClass = .none,
    case_index: u32 = 0,
    shrink_rounds: u32 = 0,
    detail: ?[]const u8 = null,
    detail_len: u16 = 0,
    storage: [256]u8 = @splat(0),

    pub fn text(self: *const Failure) []const u8 {
        assert(self.detail_len <= self.storage.len);
        assert(self.minimized <= self.steps);
        return self.storage[0..self.detail_len];
    }

    fn set_detail(self: *Failure, summary: []const u8) void {
        assert(self.class != .none);
        const written = std.fmt.bufPrint(
            &self.storage,
            "{s} {s}",
            .{ @tagName(self.class), summary },
        ) catch self.storage[0..0];
        self.detail_len = @intCast(written.len);
        self.detail = self.storage[0..self.detail_len];
        assert(self.detail_len <= self.storage.len);
    }
};

/// Maps a case ID (`seed +% i`) deterministically to its v7 property suite.
/// Re-running `run(alloc, failure.seed, 1, &f)` always replays the exact same suite and trace.
pub fn suite_for_seed(case_seed: u64) Suite {
    comptime assert(std.meta.fields(Suite).len == 4);
    const out: Suite = @enumFromInt(case_seed % 4);
    assert(@intFromEnum(out) < 4);
    return out;
}

/// Runs `cases` independent deterministic v7 property cases starting at `seed`.
/// Allocates one reusable `Workspace` up front and performs zero hot-path heap allocations.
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

/// Runs `cases` cases restricted to a single `suite` (useful for targeted runs).
pub fn run_suite(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    suite: Suite,
    failure: *Failure,
) Error!Report {
    assert(@intFromEnum(suite) < 4);
    if (cases == 0 or cases > max_cases) return error.InvalidCaseCount;
    failure.* = .{};
    const ws = try allocator.create(Workspace);
    defer allocator.destroy(ws);
    ws.init(.none);
    return run_loop(ws, seed, cases, suite, failure);
}

/// Runs `cases` cases with an optional fault injection for self-testing shrinking & replay.
pub fn run_with_fault(
    allocator: std.mem.Allocator,
    seed: u64,
    cases: u32,
    failure: *Failure,
    fault: Fault,
) Error!Report {
    assert(@intFromEnum(fault) <= 2);
    if (cases == 0 or cases > max_cases) return error.InvalidCaseCount;
    failure.* = .{};
    const ws = try allocator.create(Workspace);
    defer allocator.destroy(ws);
    ws.init(fault);
    return run_loop(ws, seed, cases, null, failure);
}

fn run_loop(
    ws: *Workspace,
    seed: u64,
    cases: u32,
    fixed_suite: ?Suite,
    failure: *Failure,
) Error!Report {
    assert(cases >= 1 and cases <= max_cases);
    var hasher = c.hash_init("ZakuraV7Model001".*);
    var total_steps: u64 = 0;
    var i: u32 = 0;
    while (i < cases) : (i += 1) {
        const case_seed = seed +% i;
        const suite = fixed_suite orelse suite_for_seed(case_seed);
        const outcome = run_single_case(ws, case_seed, i, suite, failure);
        if (!outcome.ok) return error.PropertyFailed;
        total_steps += outcome.steps;
        var seed_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &seed_le, case_seed, .little);
        hasher.update(&seed_le);
        hasher.update(&outcome.digest);
    }
    assert(i == cases);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return .{ .seed = seed, .cases = cases, .steps = total_steps, .digest = out };
}

const CaseOutcome = struct {
    ok: bool,
    steps: u32 = 0,
    digest: c.Hash = c.zero,
};

fn run_single_case(
    ws: *Workspace,
    case_seed: u64,
    case_index: u32,
    suite: Suite,
    failure: *Failure,
) CaseOutcome {
    assert(@intFromEnum(suite) < 4);
    assert(case_index < max_cases);
    return switch (suite) {
        .v7_admission => run_admission_case(ws, case_seed, case_index, failure),
        .v7_sighash => run_sighash_case(ws, case_seed, case_index, failure),
        .v7_fee_accounting => run_fee_case(ws, case_seed, case_index, failure),
        .v7_truncation => run_truncation_case(ws, case_seed, case_index, failure),
    };
}

// -----------------------------------------------------------------------------
// Independent Clean-Room ZIP 248 + ZIP 273 SigHash Oracle
// -----------------------------------------------------------------------------

pub const OracleSighash = struct {
    txid: c.Hash,
    amounts_digest: c.Hash,
    scripts_digest: c.Hash,
    pq_spent_digest: c.Hash,
    legacy_digests: [4]c.Hash = @splat(c.zero),
    pq_digests: [4]c.Hash = @splat(c.zero),
    legacy_count: u32 = 0,
    pq_count: u32 = 0,
};

fn blake_personal(tag: *const [16]u8) Blake2b256 {
    comptime assert(Blake2b256.digest_length == 32);
    var h = Blake2b256.init(.{});
    var param: [16]u8 = tag.*;
    const w0 = std.mem.readInt(u64, param[0..8], .little);
    const w1 = std.mem.readInt(u64, param[8..16], .little);
    h.h[6] ^= w0;
    h.h[7] ^= w1;
    assert(h.t == 0);
    return h;
}

fn blake_branch(prefix: *const [12]u8, branch: u32) Blake2b256 {
    assert(branch != 0);
    var tag: [16]u8 = undefined;
    @memcpy(tag[0..12], prefix);
    std.mem.writeInt(u32, tag[12..16], branch, .little);
    assert(std.mem.readInt(u32, tag[12..16], .little) == branch);
    return blake_personal(&tag);
}

fn blake_finish(h: *Blake2b256) c.Hash {
    assert(h.buf_len <= Blake2b256.block_length);
    var out: c.Hash = undefined;
    h.final(&out);
    assert(out.len == 32);
    return out;
}

fn blake_compact(h: *Blake2b256, val: u64) void {
    var buf: [9]u8 = undefined;
    var w = c.Writer{ .bytes = &buf };
    w.compact(val) catch unreachable;
    assert(w.pos >= 1 and w.pos <= 9);
    h.update(w.written());
}

fn blake_u64(h: *Blake2b256, val: u64) void {
    var raw: [8]u8 = undefined;
    std.mem.writeInt(u64, &raw, val, .little);
    assert(std.mem.readInt(u64, &raw, .little) == val);
    h.update(&raw);
}

fn blake_u16(h: *Blake2b256, val: u16) void {
    var raw: [2]u8 = undefined;
    std.mem.writeInt(u16, &raw, val, .little);
    assert(std.mem.readInt(u16, &raw, .little) == val);
    h.update(&raw);
}

/// Independent clean-room ZIP 248 Variant 0 + ZIP 273 S.4b SigHash oracle for a transparent
/// (legacy + PQ) v7 transaction, computing every commitment from raw wire slices.
pub fn independent_sighash(
    view: *const v7.View,
    legacy_spent: []const v7.LegacySpent,
    pq_spent: []const v7.PqSpent,
) OracleSighash {
    const tr = &view.transparent;
    assert(tr.present);
    assert(legacy_spent.len == tr.input_count and tr.input_count <= 4);
    assert(pq_spent.len == tr.pq_input_count and tr.pq_input_count <= 4);

    // 1) Independent txid from raw envelope header, deltas, and transparent effects.
    var h_hdr = blake_personal("ZTxIdHeadersH_v7");
    h_hdr.update(view.header);
    const d_hdr = blake_finish(&h_hdr);

    var h_del = blake_personal("ZTxIdVPDeltaHash");
    h_del.update(view.envelope.deltas_raw);
    const d_del = blake_finish(&h_del);

    const d_tr = oracle_transparent_effects_digest(tr);
    var h_eff = blake_personal("ZTxIdEffBnd_Hash");
    h_eff.update(&[_]u8{ 0, 0 });
    h_eff.update(&d_tr);
    const d_eff = blake_finish(&h_eff);

    var h_tx = blake_branch("ZcashTxHash_", view.branch);
    h_tx.update(&d_hdr);
    h_tx.update(&d_del);
    h_tx.update(&d_eff);
    const txid = blake_finish(&h_tx);

    // 2) Independent S.3 (legacy amounts), S.4 (legacy scripts), S.4b (PQ spent outputs).
    var h_amt = blake_personal("ZTxTrAmountsHash");
    for (legacy_spent) |lc| blake_u64(&h_amt, lc.amount);
    const d_amt = blake_finish(&h_amt);

    var h_spk = blake_personal("ZTxTrScriptsHash");
    for (legacy_spent) |lc| {
        blake_compact(&h_spk, lc.script_pubkey.len);
        h_spk.update(lc.script_pubkey);
    }
    const d_spk = blake_finish(&h_spk);

    var h_pqs = blake_personal("ZTxPqSpentOutHsh");
    for (pq_spent) |pc| {
        blake_u64(&h_pqs, pc.value);
        h_pqs.update(&[_]u8{ pc.format, pc.scheme });
        h_pqs.update(&pc.commitment);
    }
    const d_pqs = blake_finish(&h_pqs);

    // 3) Shared Variant 0 prefix + per-input S.5 (legacy) and S.7 (PQ) digests.
    var prefix = blake_personal("ZcashSigHash_v7_");
    prefix.update(&[_]u8{v7.sighash_variant_0});
    prefix.update(&txid);
    prefix.update(&d_amt);
    prefix.update(&d_spk);
    prefix.update(&d_pqs);

    var res: OracleSighash = .{
        .txid = txid,
        .amounts_digest = d_amt,
        .scripts_digest = d_spk,
        .pq_spent_digest = d_pqs,
        .legacy_count = tr.input_count,
        .pq_count = tr.pq_input_count,
    };
    fill_oracle_input_digests(&prefix, tr, legacy_spent, pq_spent, &res);
    return res;
}

fn oracle_transparent_effects_digest(tr: *const v7.Transparent) c.Hash {
    assert(tr.inputs.len == tr.input_count * 40);
    var h_prev = blake_personal("ZTxIdPrevoutHash");
    var h_seq = blake_personal("ZTxIdSequencHash");
    for (0..tr.input_count) |i| {
        const raw = tr.inputs[i * 40 ..][0..40];
        h_prev.update(raw[0..36]);
        h_seq.update(raw[36..40]);
    }
    const d_prev = blake_finish(&h_prev);
    const d_seq = blake_finish(&h_seq);
    var h_out = blake_personal("ZTxIdOutputsHash");
    h_out.update(tr.outputs);
    const d_out = blake_finish(&h_out);
    var h_pq = blake_personal("ZTxIdPqTrnspHash");
    h_pq.update(tr.pq_effects_raw);
    const d_pq = blake_finish(&h_pq);

    var h_tr = blake_personal("ZTxIdTranspaH_v7");
    h_tr.update(&d_prev);
    h_tr.update(&d_seq);
    h_tr.update(&d_out);
    h_tr.update(&d_pq);
    if (tr.has_lock_time) {
        var lb: [4]u8 = undefined;
        std.mem.writeInt(u32, &lb, tr.lock_time, .little);
        h_tr.update(&lb);
    }
    assert(h_tr.t + h_tr.buf_len >= 128);
    return blake_finish(&h_tr);
}

fn fill_oracle_input_digests(
    prefix: *const Blake2b256,
    tr: *const v7.Transparent,
    legacy_spent: []const v7.LegacySpent,
    pq_spent: []const v7.PqSpent,
    res: *OracleSighash,
) void {
    assert(res.legacy_count == legacy_spent.len);
    assert(res.pq_count == pq_spent.len);
    for (0..tr.input_count) |i| {
        const inp = tr.legacy_input(@intCast(i));
        var st = prefix.*;
        st.update(&[_]u8{ 0, 0 });
        st.update(inp.raw[0..36]);
        blake_u64(&st, legacy_spent[i].amount);
        blake_compact(&st, legacy_spent[i].script_pubkey.len);
        st.update(legacy_spent[i].script_pubkey);
        st.update(inp.raw[36..40]);
        blake_u16(&st, @intCast(i));
        res.legacy_digests[i] = blake_finish(&st);
    }
    for (0..tr.pq_input_count) |j| {
        const inp = tr.pq_input(@intCast(j));
        var st = prefix.*;
        st.update(&[_]u8{ 0, 0 });
        st.update("ZTxPqSigContext_");
        st.update(inp.raw[0..36]);
        blake_u64(&st, pq_spent[j].value);
        st.update(&[_]u8{ pq_spent[j].format, pq_spent[j].scheme });
        st.update(&pq_spent[j].commitment);
        st.update(inp.raw[36..40]);
        blake_u16(&st, @intCast(j));
        res.pq_digests[j] = blake_finish(&st);
    }
}

// -----------------------------------------------------------------------------
// Independent ZIP 317 Rev 3 Fee & Accounting Oracle
// -----------------------------------------------------------------------------

pub const OraclePolicy = struct {
    t_in_actions: u32,
    t_out_actions: u32,
    logical_actions: u32,
    billable_actions: u32,
    conventional_fee: u64,
    unpaid_actions: u32,
    min_relay_fee: u64,
    cost: u64,
    eviction_weight: u64,
    mempool_admissible: bool,
    nsm_fee_burn: u64,
};

fn div_ceil(num: u64, den: u64) u32 {
    assert(den > 0);
    if (num == 0) return 0;
    const q: u64 = (num - 1) / den + 1;
    assert(q * den >= num);
    return @intCast(q);
}

/// Independent ZIP 317 Revision 3 + ZIP 401 + ZIP 235 fee/accounting oracle.
pub fn independent_policy(
    tx_size: u32,
    legacy_in_bytes: u32,
    pq_in_bytes: u32,
    legacy_out_bytes: u32,
    pq_out_count: u32,
    paid_fee: u64,
) OraclePolicy {
    assert(tx_size > 0 and tx_size <= c.max_block);
    const t_in = div_ceil(5 * @as(u64, legacy_in_bytes) + @as(u64, pq_in_bytes), 800);
    const out_bytes = @as(u64, legacy_out_bytes) + 42 * @as(u64, pq_out_count);
    const t_out = div_ceil(out_bytes, 34);
    const logical = @max(t_in, t_out);
    const billable = @max(@as(u32, 2), logical);
    const conv: u64 = 1_000 * @as(u64, billable);
    const paid_actions = paid_fee / 1_000;
    const unpaid: u32 = if (paid_actions >= billable)
        0
    else
        billable - @as(u32, @intCast(paid_actions));
    const raw_relay = (@as(u64, tx_size) * 100) / 1_000;
    const min_relay = @min(@as(u64, 1_000), @max(@as(u64, 100), raw_relay));
    const cost = @max(@as(u64, tx_size), 10_000);
    const evict = if (paid_fee >= conv) cost else cost + 40_000;
    const admissible = unpaid <= 50 and paid_fee >= min_relay;
    const nsm_burn = (paid_fee * 6) / 10;
    assert(billable >= 2 and evict >= cost);
    return .{
        .t_in_actions = t_in,
        .t_out_actions = t_out,
        .logical_actions = logical,
        .billable_actions = billable,
        .conventional_fee = conv,
        .unpaid_actions = unpaid,
        .min_relay_fee = min_relay,
        .cost = cost,
        .eviction_weight = evict,
        .mempool_admissible = admissible,
        .nsm_fee_burn = nsm_burn,
    };
}

// -----------------------------------------------------------------------------
// Bounded Reference Model & Program Representation for Suite 1 (`v7_admission`)
// -----------------------------------------------------------------------------

const OpKind = enum(u8) {
    spend_legacy,
    spend_pq,
    spend_mixed,
    spend_mature_cb,
    neg_immature_cb,
    neg_cross_kind,
    neg_double_spend,
    neg_zero_fee,
    neg_bad_auth,
    neg_bad_bonsai,
    neg_expired,
    neg_locked,
    neg_overspend,
    neg_invalid_parent_out,
    evict_and_spend_orphan,
    validate_then_submit,
    neg_stale_tip,
    neg_different_auth,
};

const Op = struct {
    kind: OpKind = .spend_legacy,
    pick_a: u16 = 0,
    pick_b: u16 = 0,
    out_flags: u8 = 0,
    fee_extra: u16 = 0,
    key_idx: u8 = 0,
};

const AdmissionProgram = struct {
    setup_seed: u64 = 0,
    ops: [max_ops]Op = @splat(.{}),
    len: u32 = 0,

    fn remove_range(self: *const AdmissionProgram, start: u32, count: u32) AdmissionProgram {
        assert(start <= self.len and count <= self.len - start);
        var out: AdmissionProgram = .{ .setup_seed = self.setup_seed, .len = self.len - count };
        for (0..start) |i| out.ops[i] = self.ops[i];
        for (start + count..self.len) |i| out.ops[i - count] = self.ops[i];
        assert(out.len + count == self.len);
        return out;
    }

    fn simplify_op(self: *const AdmissionProgram, index: u32, step: u32) ?AdmissionProgram {
        assert(index < self.len);
        var cand = self.*;
        const op = &cand.ops[index];
        switch (step) {
            0 => if (op.fee_extra > 0) {
                op.fee_extra = 0;
                return cand;
            },
            1 => if (op.pick_a > 0) {
                op.pick_a = 0;
                return cand;
            },
            2 => if (op.pick_b > 0) {
                op.pick_b = 0;
                return cand;
            },
            else => {},
        }
        assert(cand.len == self.len);
        return null;
    }

    fn format_summary(self: *const AdmissionProgram, out: []u8) []const u8 {
        assert(out.len >= 32);
        var w = c.Writer{ .bytes = out };
        const hdr = std.fmt.bufPrint(out, "ops={d}:", .{self.len}) catch return out[0..0];
        w.pos = @intCast(hdr.len);
        const show = @min(self.len, 6);
        for (0..show) |i| {
            const name = @tagName(self.ops[i].kind);
            if (w.pos + name.len + 2 > out.len) break;
            w.put(" ") catch break;
            w.put(name) catch break;
        }
        assert(w.pos <= out.len);
        return w.written();
    }
};

const ModelCoin = struct {
    live: bool = false,
    confirmed: bool = false,
    spent_in_pool: bool = false,
    is_pq: bool = false,
    coinbase: bool = false,
    bonsai_only: bool = false,
    hash: c.Hash = c.zero,
    index: u32 = 0,
    amount: u64 = 0,
    origin_height: u32 = 0,
    key_idx: u8 = 0,
    owner_tx: u16 = 0xffff,
};

const ModelTx = struct {
    active: bool = false,
    txid: c.Hash = c.zero,
    auth: c.Hash = c.zero,
    fee: u64 = 0,
    raw_len: u32 = 0,
    raw: [2048]u8 = @splat(0),
    spent_coins: [2]u16 = .{ 0xffff, 0xffff },
    spent_count: u8 = 0,
    parent_txs: [2]u16 = .{ 0xffff, 0xffff },
    parent_count: u8 = 0,
};

const RefModel = struct {
    network: rules.Network = .regtest,
    height: u32 = 120,
    coins: [max_model_coins]ModelCoin = @splat(.{}),
    coin_len: u32 = 0,
    txs: [max_model_txs]ModelTx = @splat(.{}),
    tx_len: u32 = 0,
    active_txs: u32 = 0,

    fn reset(self: *RefModel, network: rules.Network, height: u32) void {
        self.network = network;
        self.height = height;
        self.coin_len = 0;
        self.tx_len = 0;
        self.active_txs = 0;
        assert(self.active_txs == 0);
        assert(self.coin_len == 0);
    }

    fn add_coin(self: *RefModel, coin: ModelCoin) ?u16 {
        if (self.coin_len >= max_model_coins) return null;
        const coins = &self.coins;
        const slot: u16 = @intCast(self.coin_len);
        coins[slot] = coin;
        self.coin_len += 1;
        assert(self.coin_len <= max_model_coins);
        assert(coins[slot].live);
        return slot;
    }

    fn find_spendable(
        self: *const RefModel,
        is_pq: bool,
        want_coinbase: bool,
        want_mature: bool,
        want_bonsai: bool,
        want_unconfirmed: bool,
        pick: u16,
    ) ?u16 {
        const coins = &self.coins;
        var matches: [max_model_coins]u16 = undefined;
        var n: u32 = 0;
        const next_h = self.height + 1;
        for (0..self.coin_len) |i| {
            const cn = &coins[i];
            if (!cn.live or cn.spent_in_pool or cn.is_pq != is_pq) continue;
            if (cn.bonsai_only != want_bonsai) continue;
            if (cn.coinbase != want_coinbase) continue;
            if (want_unconfirmed and cn.confirmed) continue;
            if (cn.amount < 100_000) continue;
            if (want_coinbase) {
                const mature = next_h >= cn.origin_height + 100;
                if (mature != want_mature) continue;
            }
            matches[n] = @intCast(i);
            n += 1;
        }
        assert(n <= max_model_coins);
        assert(n <= self.coin_len);
        if (n == 0) return null;
        return matches[pick % n];
    }

    fn find_spent_coin(self: *const RefModel, pick: u16) ?u16 {
        const coins = &self.coins;
        var matches: [max_model_coins]u16 = undefined;
        var n: u32 = 0;
        for (0..self.coin_len) |i| {
            const cn = &coins[i];
            if (cn.live and cn.spent_in_pool and !cn.bonsai_only and !cn.coinbase) {
                matches[n] = @intCast(i);
                n += 1;
            }
        }
        assert(n <= self.coin_len);
        assert(n <= max_model_coins);
        if (n == 0) return null;
        return matches[pick % n];
    }

    fn find_active_tx(self: *const RefModel, pick: u16) ?u16 {
        const txs = &self.txs;
        var matches: [max_model_txs]u16 = undefined;
        var n: u32 = 0;
        for (0..self.tx_len) |i| {
            if (txs[i].active) {
                matches[n] = @intCast(i);
                n += 1;
            }
        }
        assert(n == self.active_txs);
        assert(n <= max_model_txs);
        if (n == 0) return null;
        return matches[pick % n];
    }

    fn record_admitted(
        self: *RefModel,
        ids: txpool.Ids,
        fee: u64,
        raw: []const u8,
        spent_slots: []const u16,
        leg_vals: []const u64,
        leg_keys: []const u8,
        pq_vals: []const u64,
        pq_keys: []const u8,
    ) ?u16 {
        if (self.tx_len >= max_model_txs or raw.len > 2048) return null;
        const coins = &self.coins;
        const tx_slot: u16 = @intCast(self.tx_len);
        const entry = &(&self.txs)[tx_slot];
        entry.active = true;
        entry.txid = ids.txid;
        entry.auth = ids.auth;
        entry.fee = fee;
        entry.raw_len = @intCast(raw.len);
        entry.spent_coins = .{ 0xffff, 0xffff };
        entry.spent_count = @intCast(spent_slots.len);
        entry.parent_txs = .{ 0xffff, 0xffff };
        entry.parent_count = 0;
        @memcpy(entry.raw[0..raw.len], raw);
        for (spent_slots, 0..) |cs, k| {
            entry.spent_coins[k] = cs;
            assert(coins[cs].live and !coins[cs].spent_in_pool);
            coins[cs].spent_in_pool = true;
            const owner = coins[cs].owner_tx;
            if (owner != 0xffff) {
                var dup = false;
                for (entry.parent_txs[0..entry.parent_count]) |ptx| dup = dup or (ptx == owner);
                if (!dup) {
                    entry.parent_txs[entry.parent_count] = owner;
                    entry.parent_count += 1;
                }
            }
        }
        self.tx_len += 1;
        self.active_txs += 1;
        for (leg_vals, leg_keys, 0..) |val, kidx, out_i| {
            _ = self.add_coin(.{
                .live = true,
                .hash = ids.txid,
                .index = @intCast(out_i),
                .amount = val,
                .origin_height = self.height + 1,
                .key_idx = kidx,
                .owner_tx = tx_slot,
            });
        }
        for (pq_vals, pq_keys, 0..) |val, kidx, pq_i| {
            _ = self.add_coin(.{
                .live = true,
                .is_pq = true,
                .hash = ids.txid,
                .index = @intCast(leg_vals.len + pq_i),
                .amount = val,
                .origin_height = self.height + 1,
                .key_idx = kidx,
                .owner_tx = tx_slot,
            });
        }
        assert(self.active_txs <= self.tx_len);
        return tx_slot;
    }

    fn remove_tx_cascade(self: *RefModel, root_slot: u16) u32 {
        const txs = &self.txs;
        const coins = &self.coins;
        assert(root_slot < self.tx_len and txs[root_slot].active);
        var mark: [max_model_txs]bool = @splat(false);
        mark[root_slot] = true;
        // Fixed-point transitive descendant closure (bounded by `tx_len`).
        for (0..self.tx_len) |_| {
            var changed = false;
            for (0..self.tx_len) |i| {
                if (!txs[i].active or mark[i]) continue;
                for (0..txs[i].parent_count) |p| {
                    if (mark[txs[i].parent_txs[p]]) {
                        mark[i] = true;
                        changed = true;
                    }
                }
            }
            if (!changed) break;
        }
        var removed: u32 = 0;
        for (0..self.tx_len) |i| {
            if (!mark[i]) continue;
            txs[i].active = false;
            for (0..txs[i].spent_count) |k| {
                const cs = txs[i].spent_coins[k];
                coins[cs].spent_in_pool = false;
            }
            removed += 1;
        }
        for (0..self.coin_len) |ci| {
            const owner = coins[ci].owner_tx;
            if (owner != 0xffff and mark[owner]) {
                coins[ci].live = false;
                coins[ci].spent_in_pool = false;
            }
        }
        assert(removed >= 1 and removed <= self.active_txs);
        self.active_txs -= removed;
        return removed;
    }
};

// -----------------------------------------------------------------------------
// Single Startup-Allocated Workspace Shared Across All 4 Sub-Suites
// -----------------------------------------------------------------------------

const ModelIndexMem = idx.Memory(.{
    .cells = 512,
    .changes = 128,
    .scripts = 8192,
    .added_scripts = 2048,
});

const ModelPoolLimits: txpool.Limits = .{
    .max_txs = 64,
    .max_bytes = 256 * 1024,
    .max_tx_bytes = 128 * 1024,
    .max_conflicts = 256,
    .max_edges = 128,
    .txid_buckets = 128,
    .conflict_buckets = 512,
};

const Workspace = struct {
    fault: Fault = .none,
    adm_ws: adm.Workspace = undefined,
    ledger_ws: v7_ledger.Workspace = undefined,
    idx_mem: ModelIndexMem = undefined,
    pool_mem: txpool.Memory(ModelPoolLimits) = undefined,
    confirmed: idx.Index = undefined,
    pool: txpool.Pool = undefined,
    state: main_ledger.State = undefined,
    model: RefModel = .{},
    last_digest: c.Hash = c.zero,
    pq_bodies: [key_slots][35]u8 = undefined,
    pq_commits: [key_slots]c.Hash = undefined,
    pq_ssig_bufs: [key_slots][128]u8 = undefined,
    pq_ssig_lens: [key_slots]u8 = undefined,
    bonsai_body: [42]u8 = undefined,
    bonsai_commit: c.Hash = c.zero,
    tx_buf: [16 * 1024]u8 = undefined,
    alt_buf: [16 * 1024]u8 = undefined,
    keys_ready: bool = false,

    fn init(self: *Workspace, fault: Fault) void {
        self.fault = fault;
        self.keys_ready = false;
        self.last_digest = c.zero;
        self.ensure_keys();
        assert(self.keys_ready);
        assert(self.fault == fault);
    }

    fn ensure_keys(self: *Workspace) void {
        if (self.keys_ready) return;
        for (0..key_slots) |i| {
            self.pq_bodies[i] = fix.hashlock_pq_body(pq_preimages[i]);
            self.pq_commits[i] = bonsai.body_commitment(&self.pq_bodies[i]) catch unreachable;
            const s = fix.hashlock_pq_input_script(
                &self.pq_ssig_bufs[i],
                pq_preimages[i],
                &self.pq_bodies[i],
            ) catch unreachable;
            self.pq_ssig_lens[i] = @intCast(s.len);
        }
        self.bonsai_body = fix.single_key_bonsai_body(fix.first_bonsai_kat_pk());
        self.bonsai_commit = bonsai.body_commitment(&self.bonsai_body) catch unreachable;
        self.keys_ready = true;
        assert(self.pq_ssig_lens[0] > 35);
        assert(self.bonsai_body[41] == bonsai.op_checkpqsig);
    }

    fn pq_ssig(self: *const Workspace, k: u8) []const u8 {
        assert(k < key_slots);
        assert(self.keys_ready);
        return self.pq_ssig_bufs[k][0..self.pq_ssig_lens[k]];
    }

    fn open_case(self: *Workspace, setup_seed: u64) void {
        self.ensure_keys();
        const ledger_ws = &self.ledger_ws;
        const pool_mem = &self.pool_mem;
        const idx_mem = &self.idx_mem;
        const confirmed = &self.confirmed;
        const state = &self.state;
        const model = &self.model;
        ledger_ws.init();
        self.pool = pool_mem.init();
        var rng = seed_mod.Random{ .state = setup_seed };
        const use_testnet = (rng.next() & 1) == 1;
        const network: rules.Network = if (use_testnet) .testnet else .regtest;
        const modern = !use_testnet;
        const base_h: u32 = if (use_testnet) 4_726_120 else 120;
        const height = base_h + rng.below(40);

        const chain = headers.Chain.init(network) catch unreachable;
        confirmed.* = idx_mem.init(chain.tip);
        state.* = main_ledger.State.init_profile(network, confirmed, modern) catch unreachable;
        const state_chain = &state.chain;
        state_chain.height = height;
        state.balances[0] = 500_000_000;
        model.reset(network, height);
        self.seed_initial_coins(&rng);
        assert(confirmed.state == .published);
        assert(model.coin_len == 7);
    }

    fn seed_initial_coins(self: *Workspace, rng: *seed_mod.Random) void {
        const chain = &self.state.chain;
        const confirmed = &self.confirmed;
        const model = &self.model;
        var src: c.Hash = undefined;
        rng.fill(&src);
        const h = chain.height;
        const mature_h = h - 105;
        const immature_h = h - 40;
        const tip = chain.tip;

        // 0, 1: regular legacy; 2: mature coinbase; 3: immature coinbase.
        for (0..4) |i| {
            const k: u8 = @intCast(i % key_slots);
            const spk = fix.p2pkh_script(secret_keys[k]);
            const is_cb = i >= 2;
            const oh: u32 = if (i == 3) immature_h else mature_h;
            const amt: u64 = 20_000_000 + @as(u64, @intCast(i)) * 5_000_000;
            fix.seed_legacy_utxo(
                confirmed,
                tip,
                src,
                @intCast(i),
                @intCast(amt),
                oh,
                is_cb,
                &spk,
            ) catch unreachable;
            _ = model.add_coin(.{
                .live = true,
                .confirmed = true,
                .coinbase = is_cb,
                .hash = src,
                .index = @intCast(i),
                .amount = amt,
                .origin_height = oh,
                .key_idx = k,
            });
        }
        self.seed_initial_pq_coins(src, mature_h, tip);
        assert(confirmed.live >= 7);
    }

    fn seed_initial_pq_coins(self: *Workspace, src: c.Hash, mature_h: u32, tip: c.Hash) void {
        const confirmed = &self.confirmed;
        const model = &self.model;
        for (0..2) |j| {
            const k: u8 = @intCast(j % key_slots);
            const idx_n: u32 = @intCast(4 + j);
            fix.seed_pq_utxo_ns9(
                confirmed,
                tip,
                src,
                idx_n,
                25_000_000,
                mature_h,
                false,
                self.pq_commits[k],
            ) catch unreachable;
            _ = model.add_coin(.{
                .live = true,
                .confirmed = true,
                .is_pq = true,
                .hash = src,
                .index = idx_n,
                .amount = 25_000_000,
                .origin_height = mature_h,
                .key_idx = k,
            });
        }
        fix.seed_pq_utxo_ns9(
            confirmed,
            tip,
            src,
            6,
            20_000_000,
            mature_h,
            false,
            self.bonsai_commit,
        ) catch unreachable;
        _ = model.add_coin(.{
            .live = true,
            .confirmed = true,
            .is_pq = true,
            .bonsai_only = true,
            .hash = src,
            .index = 6,
            .amount = 20_000_000,
            .origin_height = mature_h,
        });
        assert(model.coin_len == 7);
        assert(confirmed.state == .published);
    }

    fn eval(self: *Workspace, prog: *const AdmissionProgram) FailureClass {
        const pool = &self.pool;
        const confirmed = &self.confirmed;
        self.open_case(prog.setup_seed);
        var hasher = c.hash_init("V7AdmTraceDigest".*);
        for (0..prog.len) |step_i| {
            if (self.fault == .inject_admission_bug and
                prog.ops[step_i].kind == .neg_cross_kind)
            {
                return .injected_bug_a;
            }
            const fc = self.exec_op(prog.ops[step_i]);
            if (fc != .none) return fc;
            const mc = self.verify_pool_matches_model();
            if (mc != .none) return mc;
            const tag_b = [_]u8{ @intFromEnum(prog.ops[step_i].kind), @truncate(pool.count) };
            hasher.update(&tag_b);
        }
        hasher.final(&self.last_digest);
        assert(confirmed.state != .preparing);
        return .none;
    }

    fn verify_pool_matches_model(self: *const Workspace) FailureClass {
        const pool = &self.pool;
        const model = &self.model;
        pool.check_invariants();
        if (pool.count != model.active_txs) return .pool_model_mismatch;
        // Eviction retires a model slot. Re-admitting the same signed bytes uses a new
        // slot with the same wtxid. Only active slots contribute to pool membership.
        var live: u32 = 0;
        const txs = &model.txs;
        for (txs[0..model.tx_len], 0..) |*mt, i| {
            if (!mt.active) continue;
            for (txs[0..i]) |*prior| {
                if (prior.active and std.mem.eql(u8, &prior.txid, &mt.txid)) {
                    return .pool_model_mismatch;
                }
            }
            live += 1;
            const present = pool.contains_wtxid(.{ .txid = mt.txid, .auth = mt.auth });
            if (!present) return .pool_model_mismatch;
            const view = pool.get(mt.txid) orelse return .pool_model_mismatch;
            if (view.fee != mt.fee or view.parent_count != mt.parent_count) {
                return .pool_model_mismatch;
            }
        }
        if (live != pool.count) return .pool_model_mismatch;
        const coins = &model.coins;
        for (coins[0..model.coin_len]) |*cn| {
            if (!cn.live or cn.confirmed) continue;
            const pt: tx.OutPoint = .{ .hash = cn.hash, .index = cn.index };
            const unspent = if (cn.is_pq)
                pool.has_unspent_pq_output(pt)
            else
                pool.has_unspent_output(pt);
            if (unspent != !cn.spent_in_pool) return .pool_model_mismatch;
        }
        assert(pool.count == model.active_txs);
        return .none;
    }

    fn exec_op(self: *Workspace, op: Op) FailureClass {
        const confirmed = &self.confirmed;
        assert(@intFromEnum(op.kind) <= @intFromEnum(OpKind.neg_different_auth));
        assert(confirmed.state != .preparing);
        return switch (op.kind) {
            .spend_legacy => self.op_spend_legacy(op, false),
            .validate_then_submit => self.op_spend_legacy(op, true),
            .spend_pq => self.op_spend_pq(op),
            .spend_mixed => self.op_spend_mixed(op),
            .spend_mature_cb => self.op_spend_mature_cb(op),
            .neg_immature_cb => self.op_neg_immature_cb(op),
            .neg_cross_kind => self.op_neg_cross_kind(op),
            .neg_double_spend => self.op_neg_double_spend(op),
            .neg_zero_fee => self.op_neg_zero_fee(op),
            .neg_bad_auth => self.op_neg_bad_auth(op),
            .neg_bad_bonsai => self.op_neg_bad_bonsai(op),
            .neg_expired => self.op_neg_expired(op),
            .neg_locked => self.op_neg_locked(op),
            .neg_overspend => self.op_neg_overspend(op),
            .neg_invalid_parent_out => self.op_neg_invalid_parent_out(op),
            .evict_and_spend_orphan => self.op_evict_and_spend_orphan(op),
            .neg_stale_tip => self.op_neg_stale_tip(op),
            .neg_different_auth => self.op_neg_different_auth(op),
        };
    }

    fn check_submit_expect_err(
        self: *Workspace,
        raw: []const u8,
        expected: adm.Error,
    ) FailureClass {
        const confirmed = &self.confirmed;
        const pool = &self.pool;
        const adm_ws = &self.adm_ws;
        const idx_snap = fix.IndexSnapshot.capture(confirmed);
        const pool_snap = fix.PoolSnapshot.capture(pool);
        const res = adm_ws.submit(
            pool,
            confirmed,
            &self.state,
            &self.ledger_ws,
            raw,
            1_750_000_000,
        );
        if (!confirmed.stamp.same(idx_snap.stamp) or
            confirmed.live != idx_snap.live or
            confirmed.used != idx_snap.used or
            confirmed.state == .preparing)
        {
            return .index_mutated;
        }
        const after_pool = pool.stats();
        if (!std.meta.eql(pool_snap.stats, after_pool) or
            pool.body_tail != pool_snap.body_tail or
            pool.next_sequence != pool_snap.next_sequence)
        {
            return .pool_mutated;
        }
        if (res) |_| {
            return .admission_unexpected_accept;
        } else |err| {
            if (err != expected) return .admission_error_mismatch;
            assert(pool.count == pool_snap.stats.tx_count);
            return .none;
        }
    }

    fn op_spend_legacy(self: *Workspace, op: Op, pre_validate: bool) FailureClass {
        const model = &self.model;
        const pool = &self.pool;
        const confirmed = &self.confirmed;
        const adm_ws = &self.adm_ws;
        const cs = model.find_spendable(false, false, false, false, false, op.pick_a) orelse
            return .none;
        const coin = (&model.coins)[cs];
        const fee: u64 = 3_000 + @as(u64, op.fee_extra % 10_000);
        const rem = coin.amount - fee;
        const k0: u8 = op.key_idx % key_slots;
        const k1: u8 = (k0 + 1) % key_slots;
        const spk0 = fix.p2pkh_script(secret_keys[k0]);
        const make_both = (op.out_flags & 1) == 1 and rem >= 400_000;
        const leg_val: u64 = if (make_both) rem / 2 else rem;
        const pq_val: u64 = rem - rem / 2;
        const leg_out = [_]fix.LegacyOutSpec{.{ .value = leg_val, .script = &spk0 }};
        const pq_out = [_]fix.PqOutSpec{.{ .value = pq_val, .commitment = self.pq_commits[k1] }};
        const raw = fix.sign_v7_p2pkh(&self.tx_buf, .{
            .prev_hash = coin.hash,
            .prev_index = coin.index,
            .spent_value = coin.amount,
            .sk_u64 = secret_keys[coin.key_idx],
            .leg_out = &leg_out,
            .pq_out = if (make_both) &pq_out else &.{},
            .fee = fee,
            .expiry = (&self.state.chain).height + 50,
        }) catch return .admission_unexpected_reject;
        const idx_snap = fix.IndexSnapshot.capture(confirmed);
        if (pre_validate) {
            const ps = fix.PoolSnapshot.capture(pool);
            _ = adm_ws.validate_only(
                pool,
                confirmed,
                &self.state,
                &self.ledger_ws,
                raw,
                1_750_000_000,
                .{},
            ) catch return .admission_unexpected_reject;
            if (!std.meta.eql(ps.stats, pool.stats())) return .pool_mutated;
        }
        const rec = adm_ws.submit(
            pool,
            confirmed,
            &self.state,
            &self.ledger_ws,
            raw,
            1_750_000_000,
        ) catch return .admission_unexpected_reject;
        if (!confirmed.stamp.same(idx_snap.stamp) or confirmed.live != idx_snap.live) {
            return .index_mutated;
        }
        if (rec.pricing.paid_fee != fee or rec.stats.fees != fee) return .accounting_mismatch;
        const leg_vals = [1]u64{leg_val};
        const pq_vals = [1]u64{pq_val};
        _ = model.record_admitted(
            rec.ids,
            fee,
            raw,
            &.{cs},
            &leg_vals,
            &.{k0},
            if (make_both) &pq_vals else &.{},
            if (make_both) &.{k1} else &.{},
        );
        assert(pool.contains_wtxid(rec.ids));
        return .none;
    }

    fn op_spend_pq(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const pool = &self.pool;
        const confirmed = &self.confirmed;
        const adm_ws = &self.adm_ws;
        const cs = model.find_spendable(true, false, false, false, false, op.pick_a) orelse
            return .none;
        const coin = (&model.coins)[cs];
        const fee: u64 = 4_000 + @as(u64, op.fee_extra % 10_000);
        const rem = coin.amount - fee;
        const k0: u8 = op.key_idx % key_slots;
        const spk0 = fix.p2pkh_script(secret_keys[k0]);
        const to_pq = (op.out_flags & 1) == 1;
        const leg_arr = [_]fix.LegacyOutSpec{.{ .value = rem, .script = &spk0 }};
        const pq_arr = [_]fix.PqOutSpec{.{ .value = rem, .commitment = self.pq_commits[k0] }};
        const raw = fix.build_v7_pq_hashlock(&self.tx_buf, .{
            .prev_hash = coin.hash,
            .prev_index = coin.index,
            .pq_script_sig = self.pq_ssig(coin.key_idx),
            .leg_out = if (to_pq) &.{} else &leg_arr,
            .pq_out = if (to_pq) &pq_arr else &.{},
            .fee = fee,
            .expiry = (&self.state.chain).height + 50,
        }) catch return .admission_unexpected_reject;

        const idx_snap = fix.IndexSnapshot.capture(confirmed);
        const rec = adm_ws.submit(
            pool,
            confirmed,
            &self.state,
            &self.ledger_ws,
            raw,
            1_750_000_000,
        ) catch return .admission_unexpected_reject;
        if (!confirmed.stamp.same(idx_snap.stamp) or confirmed.live != idx_snap.live) {
            return .index_mutated;
        }
        if (rec.stats.pq_spent != 1 or rec.pricing.paid_fee != fee) return .accounting_mismatch;
        _ = model.record_admitted(
            rec.ids,
            fee,
            raw,
            &.{cs},
            if (to_pq) &.{} else &.{rem},
            if (to_pq) &.{} else &.{k0},
            if (to_pq) &.{rem} else &.{},
            if (to_pq) &.{k0} else &.{},
        );
        assert(pool.contains_wtxid(rec.ids));
        return .none;
    }

    fn op_spend_mixed(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const coins = &model.coins;
        const pool = &self.pool;
        const confirmed = &self.confirmed;
        const adm_ws = &self.adm_ws;
        const ls = model.find_spendable(false, false, false, false, false, op.pick_a) orelse
            return .none;
        const ps = model.find_spendable(true, false, false, false, false, op.pick_b) orelse
            return .none;
        const lc = coins[ls];
        const pc = coins[ps];
        const fee: u64 = 6_000 + @as(u64, op.fee_extra % 10_000);
        const total = lc.amount + pc.amount - fee;
        const k0: u8 = op.key_idx % key_slots;
        const spk0 = fix.p2pkh_script(secret_keys[k0]);
        const leg_val = total / 2;
        const pq_val = total - leg_val;
        const raw = fix.sign_v7_mixed_legacy_and_pq(&self.tx_buf, .{
            .leg_prev_hash = lc.hash,
            .leg_prev_index = lc.index,
            .leg_spent_value = lc.amount,
            .leg_sk_u64 = secret_keys[lc.key_idx],
            .pq_prev_hash = pc.hash,
            .pq_prev_index = pc.index,
            .pq_spent_value = pc.amount,
            .pq_commitment = self.pq_commits[pc.key_idx],
            .pq_script_sig = self.pq_ssig(pc.key_idx),
            .leg_out = &.{.{ .value = leg_val, .script = &spk0 }},
            .pq_out = &.{.{ .value = pq_val, .commitment = self.pq_commits[k0] }},
            .fee = fee,
            .expiry = (&self.state.chain).height + 50,
        }) catch return .admission_unexpected_reject;

        const idx_snap = fix.IndexSnapshot.capture(confirmed);
        const rec = adm_ws.submit(
            pool,
            confirmed,
            &self.state,
            &self.ledger_ws,
            raw,
            1_750_000_000,
        ) catch return .admission_unexpected_reject;
        if (!confirmed.stamp.same(idx_snap.stamp) or confirmed.live != idx_snap.live) {
            return .index_mutated;
        }
        if (rec.stats.legacy_spent != 1 or rec.stats.pq_spent != 1) return .accounting_mismatch;
        _ = model.record_admitted(
            rec.ids,
            fee,
            raw,
            &.{ ls, ps },
            &.{leg_val},
            &.{k0},
            &.{pq_val},
            &.{k0},
        );
        assert(pool.contains_wtxid(rec.ids));
        return .none;
    }

    fn op_spend_mature_cb(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const chain = &self.state.chain;
        const pool = &self.pool;
        const confirmed = &self.confirmed;
        const adm_ws = &self.adm_ws;
        const cs = model.find_spendable(false, true, true, false, false, op.pick_a) orelse
            return .none;
        const coin = (&model.coins)[cs];
        const fee: u64 = 5_000;
        const rem = coin.amount - fee;
        const k0: u8 = op.key_idx % key_slots;
        const spk0 = fix.p2pkh_script(secret_keys[k0]);
        const raw = fix.sign_v7_p2pkh(&self.tx_buf, .{
            .prev_hash = coin.hash,
            .prev_index = coin.index,
            .spent_value = coin.amount,
            .sk_u64 = secret_keys[coin.key_idx],
            .leg_out = &.{.{ .value = rem, .script = &spk0 }},
            .fee = fee,
            .expiry = chain.height + 50,
        }) catch return .admission_unexpected_reject;

        if (chain.network != .regtest) {
            return self.check_submit_expect_err(raw, error.CoinbaseMustShield);
        }
        const idx_snap = fix.IndexSnapshot.capture(confirmed);
        const rec = adm_ws.submit(
            pool,
            confirmed,
            &self.state,
            &self.ledger_ws,
            raw,
            1_750_000_000,
        ) catch return .admission_unexpected_reject;
        if (!confirmed.stamp.same(idx_snap.stamp) or confirmed.live != idx_snap.live) {
            return .index_mutated;
        }
        _ = model.record_admitted(rec.ids, fee, raw, &.{cs}, &.{rem}, &.{k0}, &.{}, &.{});
        assert(pool.contains_wtxid(rec.ids));
        return .none;
    }

    fn op_neg_immature_cb(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const cs = model.find_spendable(false, true, false, false, false, op.pick_a) orelse
            return .none;
        const coin = (&model.coins)[cs];
        const spk0 = fix.p2pkh_script(secret_keys[0]);
        const raw = fix.sign_v7_p2pkh(&self.tx_buf, .{
            .prev_hash = coin.hash,
            .prev_index = coin.index,
            .spent_value = coin.amount,
            .sk_u64 = secret_keys[coin.key_idx],
            .leg_out = &.{.{ .value = coin.amount - 5_000, .script = &spk0 }},
            .fee = 5_000,
        }) catch return .admission_unexpected_reject;
        assert(coin.coinbase);
        return self.check_submit_expect_err(raw, error.ImmatureCoinbase);
    }

    fn op_neg_cross_kind(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const coins = &model.coins;
        const leg_to_pq = (op.out_flags & 1) == 0;
        const spk0 = fix.p2pkh_script(secret_keys[0]);
        if (leg_to_pq) {
            const cs = model.find_spendable(true, false, false, false, false, op.pick_a) orelse
                return .none;
            const coin = coins[cs];
            const raw = fix.sign_v7_p2pkh(&self.tx_buf, .{
                .prev_hash = coin.hash,
                .prev_index = coin.index,
                .spent_value = coin.amount,
                .sk_u64 = secret_keys[0],
                .leg_out = &.{.{ .value = coin.amount - 5_000, .script = &spk0 }},
                .fee = 5_000,
            }) catch return .admission_unexpected_reject;
            assert(coin.is_pq);
            return self.check_submit_expect_err(raw, error.SpendKindMismatch);
        }
        const cs = model.find_spendable(false, false, false, false, false, op.pick_a) orelse
            return .none;
        const coin = coins[cs];
        const raw = fix.build_v7_pq_hashlock(&self.tx_buf, .{
            .prev_hash = coin.hash,
            .prev_index = coin.index,
            .pq_script_sig = self.pq_ssig(0),
            .leg_out = &.{.{ .value = coin.amount - 5_000, .script = &spk0 }},
            .fee = 5_000,
        }) catch return .admission_unexpected_reject;
        assert(!coin.is_pq);
        return self.check_submit_expect_err(raw, error.SpendKindMismatch);
    }

    fn op_neg_double_spend(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const cs = model.find_spent_coin(op.pick_a) orelse return .none;
        const coin = (&model.coins)[cs];
        const spk0 = fix.p2pkh_script(secret_keys[0]);
        const raw = if (!coin.is_pq)
            fix.sign_v7_p2pkh(&self.tx_buf, .{
                .prev_hash = coin.hash,
                .prev_index = coin.index,
                .spent_value = coin.amount,
                .sk_u64 = secret_keys[coin.key_idx],
                .leg_out = &.{.{ .value = coin.amount - 7_777, .script = &spk0 }},
                .fee = 7_777,
            }) catch return .admission_unexpected_reject
        else
            fix.build_v7_pq_hashlock(&self.tx_buf, .{
                .prev_hash = coin.hash,
                .prev_index = coin.index,
                .pq_script_sig = self.pq_ssig(coin.key_idx),
                .leg_out = &.{.{ .value = coin.amount - 7_777, .script = &spk0 }},
                .fee = 7_777,
            }) catch return .admission_unexpected_reject;
        assert(coin.spent_in_pool);
        return self.check_submit_expect_err(raw, error.InputConflict);
    }

    fn op_neg_zero_fee(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const cs = model.find_spendable(false, false, false, false, false, op.pick_a) orelse
            return .none;
        const coin = (&model.coins)[cs];
        const spk0 = fix.p2pkh_script(secret_keys[0]);
        const raw = fix.sign_v7_p2pkh(&self.tx_buf, .{
            .prev_hash = coin.hash,
            .prev_index = coin.index,
            .spent_value = coin.amount,
            .sk_u64 = secret_keys[coin.key_idx],
            .leg_out = &.{.{ .value = coin.amount, .script = &spk0 }},
            .fee = 0,
        }) catch return .admission_unexpected_reject;
        assert(raw.len >= v7.header_len);
        return self.check_submit_expect_err(raw, error.InsufficientRelayFee);
    }

    fn op_neg_bad_auth(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const coins = &model.coins;
        const spk0 = fix.p2pkh_script(secret_keys[0]);
        if ((op.out_flags & 1) == 0) {
            const cs = model.find_spendable(
                false,
                false,
                false,
                false,
                false,
                op.pick_a,
            ) orelse return .none;
            const coin = coins[cs];
            const raw = fix.sign_v7_p2pkh(&self.tx_buf, .{
                .prev_hash = coin.hash,
                .prev_index = coin.index,
                .spent_value = coin.amount,
                .sk_u64 = secret_keys[coin.key_idx],
                .leg_out = &.{.{ .value = coin.amount - 5_000, .script = &spk0 }},
                .fee = 5_000,
            }) catch return .admission_unexpected_reject;
            const dec = bridge.V7Tx.decode(raw) catch return .admission_unexpected_reject;
            const off = @intFromPtr(dec.view.transparent.legacy_auth_raw.ptr) -
                @intFromPtr(raw.ptr) + 12;
            self.tx_buf[off] ^= 0x01;
            assert(off < raw.len);
            return self.check_submit_expect_err(raw, error.EvalFalse);
        }
        const cs = model.find_spendable(true, false, false, false, false, op.pick_a) orelse
            return .none;
        const coin = coins[cs];
        const wrong_k: u8 = (coin.key_idx + 1) % key_slots;
        const raw = fix.build_v7_pq_hashlock(&self.tx_buf, .{
            .prev_hash = coin.hash,
            .prev_index = coin.index,
            .pq_script_sig = self.pq_ssig(wrong_k),
            .leg_out = &.{.{ .value = coin.amount - 5_000, .script = &spk0 }},
            .fee = 5_000,
        }) catch return .admission_unexpected_reject;
        assert(wrong_k != coin.key_idx);
        return self.check_submit_expect_err(raw, error.PqCommitmentMismatch);
    }

    fn op_neg_bad_bonsai(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const cs = model.find_spendable(true, false, false, true, false, op.pick_a) orelse
            return .none;
        const coin = (&model.coins)[cs];
        const spk0 = fix.p2pkh_script(secret_keys[0]);
        var bad_sig: [bonsai.signature_bytes]u8 = @splat(@as(u8, @truncate(op.pick_b | 1)));
        var bw = c.Writer{ .bytes = &self.alt_buf };
        fix.push_minimal(&bw, &bad_sig) catch unreachable;
        fix.push_minimal(&bw, &self.bonsai_body) catch unreachable;
        const raw = fix.build_v7_pq_hashlock(&self.tx_buf, .{
            .prev_hash = coin.hash,
            .prev_index = coin.index,
            .pq_script_sig = bw.written(),
            .leg_out = &.{.{ .value = coin.amount - 15_000, .script = &spk0 }},
            .fee = 15_000,
        }) catch return .admission_unexpected_reject;
        assert(coin.bonsai_only);
        return self.check_submit_expect_err(raw, error.PqNullFail);
    }

    fn op_neg_expired(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const chain = &self.state.chain;
        const cs = model.find_spendable(false, false, false, false, false, op.pick_a) orelse
            return .none;
        const coin = (&model.coins)[cs];
        const spk0 = fix.p2pkh_script(secret_keys[0]);
        const raw = fix.sign_v7_p2pkh(&self.tx_buf, .{
            .prev_hash = coin.hash,
            .prev_index = coin.index,
            .spent_value = coin.amount,
            .sk_u64 = secret_keys[coin.key_idx],
            .leg_out = &.{.{ .value = coin.amount - 5_000, .script = &spk0 }},
            .fee = 5_000,
            .expiry = chain.height,
        }) catch return .admission_unexpected_reject;
        assert(raw.len >= v7.header_len);
        return self.check_submit_expect_err(raw, error.Expiry);
    }

    fn op_neg_locked(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const chain = &self.state.chain;
        const cs = model.find_spendable(false, false, false, false, false, op.pick_a) orelse
            return .none;
        const coin = (&model.coins)[cs];
        const spk0 = fix.p2pkh_script(secret_keys[0]);
        const raw = fix.sign_v7_p2pkh(&self.tx_buf, .{
            .prev_hash = coin.hash,
            .prev_index = coin.index,
            .spent_value = coin.amount,
            .sk_u64 = secret_keys[coin.key_idx],
            .leg_out = &.{.{ .value = coin.amount - 5_000, .script = &spk0 }},
            .fee = 5_000,
            .lock_time = chain.height + 50,
            .sequence = 0,
        }) catch return .admission_unexpected_reject;
        assert(raw.len >= v7.header_len);
        return self.check_submit_expect_err(raw, error.Locked);
    }

    fn op_neg_overspend(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const cs = model.find_spendable(false, false, false, false, false, op.pick_a) orelse
            return .none;
        const coin = (&model.coins)[cs];
        const spk0 = fix.p2pkh_script(secret_keys[0]);
        // Claim 10,000 more input value than the UTXO actually holds!
        const raw = fix.sign_v7_p2pkh(&self.tx_buf, .{
            .prev_hash = coin.hash,
            .prev_index = coin.index,
            .spent_value = coin.amount + 10_000,
            .sk_u64 = secret_keys[coin.key_idx],
            .leg_out = &.{.{ .value = coin.amount + 5_000, .script = &spk0 }},
            .fee = 5_000,
        }) catch return .admission_unexpected_reject;
        assert(raw.len >= v7.header_len);
        return self.check_submit_expect_err(raw, error.TransparentValueMismatch);
    }

    fn op_neg_invalid_parent_out(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const tslot = model.find_active_tx(op.pick_a) orelse return .none;
        const pt = &(&model.txs)[tslot];
        const spk0 = fix.p2pkh_script(secret_keys[0]);
        const raw = fix.sign_v7_p2pkh(&self.tx_buf, .{
            .prev_hash = pt.txid,
            .prev_index = 99,
            .spent_value = 10_000_000,
            .sk_u64 = secret_keys[0],
            .leg_out = &.{.{ .value = 9_995_000, .script = &spk0 }},
            .fee = 5_000,
        }) catch return .admission_unexpected_reject;
        assert(pt.active);
        return self.check_submit_expect_err(raw, error.InvalidParentOutput);
    }

    fn op_evict_and_spend_orphan(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const pool = &self.pool;
        const cs = model.find_spendable(false, false, false, false, true, op.pick_a) orelse
            return .none;
        const coin = &(&model.coins)[cs];
        const parent_slot = coin.owner_tx;
        assert(parent_slot < model.tx_len);
        const parent = &(&model.txs)[parent_slot];
        assert(parent.active);
        const parent_txid = parent.txid;

        // Pre-sign valid child BEFORE removing parent dependency from the mempool!
        const spk0 = fix.p2pkh_script(secret_keys[0]);
        const child_raw = fix.sign_v7_p2pkh(&self.tx_buf, .{
            .prev_hash = coin.hash,
            .prev_index = coin.index,
            .spent_value = coin.amount,
            .sk_u64 = secret_keys[coin.key_idx],
            .leg_out = &.{.{ .value = coin.amount - 5_000, .script = &spk0 }},
            .fee = 5_000,
        }) catch return .admission_unexpected_reject;

        // Remove parent from BOTH real pool and reference model, then submit child => MissingCoin!
        const pool_rem = pool.remove(parent_txid) catch return .pool_model_mismatch;
        const model_rem = model.remove_tx_cascade(parent_slot);
        if (pool_rem.removed != model_rem) return .pool_model_mismatch;

        const fc = self.check_submit_expect_err(child_raw, error.MissingCoin);
        if (fc == .admission_unexpected_accept) return .dependency_change_accepted;
        return fc;
    }

    fn op_neg_stale_tip(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const chain = &self.state.chain;
        const confirmed = &self.confirmed;
        const cs = model.find_spendable(false, false, false, false, false, op.pick_a) orelse
            return .none;
        const coin = (&model.coins)[cs];
        const spk0 = fix.p2pkh_script(secret_keys[0]);
        const raw = fix.sign_v7_p2pkh(&self.tx_buf, .{
            .prev_hash = coin.hash,
            .prev_index = coin.index,
            .spent_value = coin.amount,
            .sk_u64 = secret_keys[coin.key_idx],
            .leg_out = &.{.{ .value = coin.amount - 5_000, .script = &spk0 }},
            .fee = 5_000,
        }) catch return .admission_unexpected_reject;
        chain.tip[0] ^= 0xff;
        defer chain.tip[0] ^= 0xff;
        const fc = self.check_submit_expect_err(raw, error.StaleParent);
        assert(confirmed.state != .preparing);
        return if (fc == .admission_unexpected_accept) .dependency_change_accepted else fc;
    }

    fn op_neg_different_auth(self: *Workspace, op: Op) FailureClass {
        const model = &self.model;
        const tslot = model.find_active_tx(op.pick_a) orelse return .none;
        const mt = &(&model.txs)[tslot];
        const raw = self.alt_buf[0..mt.raw_len];
        @memcpy(raw, mt.raw[0..mt.raw_len]);
        const dec = bridge.V7Tx.decode(raw) catch return .admission_unexpected_reject;
        const auth_slice = if (dec.view.transparent.legacy_auth_raw.len > 14)
            dec.view.transparent.legacy_auth_raw
        else if (dec.view.transparent.pq_auth_raw.len > 6)
            dec.view.transparent.pq_auth_raw
        else
            return .none;
        const off = @intFromPtr(auth_slice.ptr) - @intFromPtr(raw.ptr) + auth_slice.len - 2;
        self.alt_buf[off] ^= 0x01;
        assert(off < raw.len);
        return self.check_submit_expect_err(raw, error.DifferentAuth);
    }
};

// -----------------------------------------------------------------------------
// Suite 1 Driver & Bounded Failure-Class-Preserving Shrinker
// -----------------------------------------------------------------------------

fn generate_admission_program(case_seed: u64) AdmissionProgram {
    var rng = seed_mod.Random{ .state = case_seed };
    var prog: AdmissionProgram = .{
        .setup_seed = rng.next(),
        .len = 10 + rng.below(max_ops - 10 + 1),
    };
    const kind_count: u32 = @intCast(std.meta.fields(OpKind).len);
    for (0..prog.len) |i| {
        // Bias early steps toward valid spends so unconfirmed DAG parents exist for later ops.
        const kind: OpKind = if (i < 3)
            switch (rng.below(3)) {
                0 => .spend_legacy,
                1 => .spend_pq,
                else => .spend_mixed,
            }
        else
            @enumFromInt(rng.below(kind_count));
        prog.ops[i] = .{
            .kind = kind,
            .pick_a = @intCast(rng.below(1024)),
            .pick_b = @intCast(rng.below(1024)),
            .out_flags = @intCast(rng.below(256)),
            .fee_extra = @intCast(rng.below(10_000)),
            .key_idx = @intCast(rng.below(key_slots)),
        };
    }
    assert(prog.len >= 10 and prog.len <= max_ops);
    assert(prog.setup_seed != 0 or prog.len > 0);
    return prog;
}

const ShrinkStats = struct {
    original: u32,
    minimized: u32,
    evals: u32,
};

fn shrink_admission_program(
    ws: *Workspace,
    prog: *AdmissionProgram,
    target: FailureClass,
    budget: u32,
) ShrinkStats {
    assert(target != .none and prog.len > 0);
    const original = prog.len;
    var evals: u32 = 0;

    // Phase 1: Binary chunk range removal preserving exact `FailureClass`.
    var chunk: u32 = @max(@as(u32, 1), prog.len / 2);
    for (0..6) |_| {
        if (evals >= budget or prog.len <= 1) break;
        var pos: u32 = 0;
        while (pos < prog.len and evals < budget and prog.len > 1) {
            const take = @min(chunk, prog.len - pos);
            if (take == prog.len) break;
            const cand = prog.remove_range(pos, take);
            evals += 1;
            if (ws.eval(&cand) == target) {
                prog.* = cand;
            } else {
                pos += take;
            }
        }
        if (chunk == 1) break;
        chunk /= 2;
    }

    // Phase 2: Per-op argument simplification toward canonical minimal values.
    var idx_op: u32 = 0;
    while (idx_op < prog.len and evals < budget) : (idx_op += 1) {
        for (0..3) |step| {
            if (evals >= budget) break;
            if (prog.simplify_op(idx_op, @intCast(step))) |cand| {
                evals += 1;
                if (ws.eval(&cand) == target) prog.* = cand;
            }
        }
    }
    assert(ws.eval(prog) == target);
    return .{ .original = original, .minimized = prog.len, .evals = evals };
}

fn run_admission_case(
    ws: *Workspace,
    case_seed: u64,
    case_index: u32,
    failure: *Failure,
) CaseOutcome {
    var prog = generate_admission_program(case_seed);
    const fc = ws.eval(&prog);
    if (fc == .none) {
        return .{ .ok = true, .steps = prog.len, .digest = ws.last_digest };
    }
    const shrunk = shrink_admission_program(ws, &prog, fc, default_shrink_budget);
    var summary_buf: [200]u8 = undefined;
    const summary = prog.format_summary(&summary_buf);
    record_failure(failure, case_seed, case_index, .v7_admission, fc, shrunk, summary);
    assert(failure.class == fc);
    return .{ .ok = false };
}

// -----------------------------------------------------------------------------
// Suite 2: Independent SigHash Equivalence & Sensitivity (`v7_sighash`)
// -----------------------------------------------------------------------------

fn run_sighash_case(
    ws: *Workspace,
    case_seed: u64,
    case_index: u32,
    failure: *Failure,
) CaseOutcome {
    var rng = seed_mod.Random{ .state = case_seed };
    var hasher = c.hash_init("V7SigHashProp001".*);
    const steps: u32 = 6;
    for (0..steps) |s| {
        const fc = check_one_sighash(ws, &rng, &hasher, @intCast(s));
        if (fc != .none) {
            record_failure(
                failure,
                case_seed,
                case_index,
                .v7_sighash,
                fc,
                .{ .original = steps, .minimized = 1, .evals = 1 },
                "sighash_step",
            );
            return .{ .ok = false };
        }
    }
    var dig: c.Hash = undefined;
    hasher.final(&dig);
    assert(steps == 6);
    return .{ .ok = true, .steps = steps, .digest = dig };
}

const SigHashCase = struct {
    n_leg: u32,
    n_pq: u32,
    leg_in: [3]fix.InputSpec,
    pq_in: [3]fix.InputSpec,
    leg_spent: [3]v7.LegacySpent,
    leg_coins: [3]sighash.Coin,
    pq_spent: [3]v7.PqSpent,
    spks: [3][25]u8,
    total_in: u64,
    fee: u64,
};

fn build_sighash_case(rng: *seed_mod.Random) SigHashCase {
    var sc: SigHashCase = undefined;
    sc.n_leg = 1 + rng.below(3);
    sc.n_pq = 1 + rng.below(3);
    sc.total_in = 0;
    for (0..sc.n_leg) |i| {
        var h: c.Hash = undefined;
        rng.fill(&h);
        const amt: u64 = 100_000 + rng.below(5_000_000);
        sc.spks[i] = fix.p2pkh_script(secret_keys[i % key_slots]);
        sc.leg_in[i] = .{
            .hash = h,
            .index = rng.below(4),
            .sequence = rng.below(0xffff_ffff),
            .script_sig = "\x51\x52",
        };
        sc.leg_spent[i] = .{ .amount = amt, .script_pubkey = &sc.spks[i] };
        sc.leg_coins[i] = .{ .value = @intCast(amt), .script = &sc.spks[i] };
        sc.total_in += amt;
    }
    for (0..sc.n_pq) |j| {
        var h: c.Hash = undefined;
        var commit: c.Hash = undefined;
        rng.fill(&h);
        rng.fill(&commit);
        const amt: u64 = 100_000 + rng.below(5_000_000);
        sc.pq_in[j] = .{
            .hash = h,
            .index = 4 + rng.below(4),
            .sequence = 0xffff_ffff,
            .script_sig = "\x01\x02\x51",
        };
        sc.pq_spent[j] = .{
            .value = amt,
            .format = bonsai.pq_format_0,
            .scheme = bonsai.pq_scheme_bonsai,
            .commitment = commit,
        };
        sc.total_in += amt;
    }
    sc.fee = 5_000 + rng.below(10_000);
    assert(sc.n_leg >= 1 and sc.n_pq >= 1);
    assert(sc.total_in > sc.fee);
    return sc;
}

fn check_one_sighash(
    ws: *Workspace,
    rng: *seed_mod.Random,
    hasher: *c.Blake,
    step_idx: u32,
) FailureClass {
    if (ws.fault == .inject_sighash_bug and step_idx == 2) return .injected_bug_b;
    var sc = build_sighash_case(rng);
    for (0..sc.n_leg) |i| {
        sc.leg_spent[i].script_pubkey = &sc.spks[i];
        sc.leg_coins[i].script = &sc.spks[i];
    }
    const leg_s = sc.leg_spent[0..sc.n_leg];
    const leg_c = sc.leg_coins[0..sc.n_leg];
    const pq_s = sc.pq_spent[0..sc.n_pq];
    const raw = fix.build_v7_tx(&ws.tx_buf, .{
        .expiry = 500 + rng.below(1000),
        .lock_time = rng.below(500),
        .leg_in = sc.leg_in[0..sc.n_leg],
        .pq_in = sc.pq_in[0..sc.n_pq],
        .leg_out = &.{.{ .value = sc.total_in - sc.fee, .script = &sc.spks[0] }},
        .delta_t = @intCast(sc.fee),
        .delta_fee = -@as(i64, @intCast(sc.fee)),
    }) catch return .sighash_oracle_mismatch;

    const bridged = bridge.V7Tx.decode(raw) catch return .sighash_oracle_mismatch;
    const oracle = independent_sighash(&bridged.view, leg_s, pq_s);
    if (!std.mem.eql(u8, &oracle.txid, &bridged.tx_ids.txid)) return .sighash_oracle_mismatch;

    const p_v7 = v7.sighash_prefix(&bridged.view, leg_s, pq_s) catch
        return .sighash_oracle_mismatch;
    const p_b1 = bridge.PreparedV7Sighash.init_legacy_spent(&bridged, leg_s, pq_s) catch
        return .sighash_bridge_mismatch;
    const p_b2 = bridge.PreparedV7Sighash.init_coins(&bridged, leg_c, pq_s) catch
        return .sighash_bridge_mismatch;

    const eq_fc = verify_sighash_triples(&bridged, &oracle, &p_v7, &p_b1, &p_b2, leg_s, pq_s);
    if (eq_fc != .none) return eq_fc;
    const sens_fc = verify_sighash_sensitivity(
        ws,
        &bridged,
        &oracle,
        sc.leg_in[0..sc.n_leg],
        sc.pq_in[0..sc.n_pq],
        leg_s,
        pq_s,
        sc.total_in,
        sc.fee,
        &sc.spks[0],
    );
    if (sens_fc != .none) return sens_fc;

    hasher.update(&oracle.legacy_digests[0]);
    hasher.update(&oracle.pq_digests[0]);
    assert(sc.n_leg >= 1 and sc.n_pq >= 1);
    return .none;
}

fn verify_sighash_triples(
    bridged: *const bridge.V7Tx,
    oracle: *const OracleSighash,
    p_v7: *const v7.SighashPrefix,
    p_b1: *const bridge.PreparedV7Sighash,
    p_b2: *const bridge.PreparedV7Sighash,
    leg_spent: []const v7.LegacySpent,
    pq_spent: []const v7.PqSpent,
) FailureClass {
    assert(leg_spent.len == oracle.legacy_count and pq_spent.len == oracle.pq_count);
    for (0..leg_spent.len) |i| {
        const d1 = v7.sighash_legacy(p_v7, &bridged.view, @intCast(i), 0x01, leg_spent[i]) catch
            return .sighash_oracle_mismatch;
        const d2 = p_b1.legacy_digest(bridged, @intCast(i), 0x01, leg_spent[i]) catch
            return .sighash_bridge_mismatch;
        const d3 = p_b2.legacy_digest(bridged, @intCast(i), 0x01, leg_spent[i]) catch
            return .sighash_bridge_mismatch;
        if (!std.mem.eql(u8, &oracle.legacy_digests[i], &d1)) return .sighash_oracle_mismatch;
        if (!std.mem.eql(u8, &d1, &d2) or !std.mem.eql(u8, &d1, &d3)) {
            return .sighash_bridge_mismatch;
        }
        // Non-SIGHASH_ALL hash types MUST fail closed!
        if (v7.sighash_legacy(p_v7, &bridged.view, @intCast(i), 0x02, leg_spent[i])) |_| {
            return .sighash_sensitivity_miss;
        } else |err| if (err != error.UnsupportedHashType) return .sighash_sensitivity_miss;
    }
    for (0..pq_spent.len) |j| {
        const q1 = v7.sighash_pq(p_v7, &bridged.view, @intCast(j), pq_spent[j]) catch
            return .sighash_oracle_mismatch;
        const q2 = p_b1.pq_digest(bridged, @intCast(j), pq_spent[j]) catch
            return .sighash_bridge_mismatch;
        const q3 = p_b2.pq_digest(bridged, @intCast(j), pq_spent[j]) catch
            return .sighash_bridge_mismatch;
        if (!std.mem.eql(u8, &oracle.pq_digests[j], &q1)) return .sighash_oracle_mismatch;
        if (!std.mem.eql(u8, &q1, &q2) or !std.mem.eql(u8, &q1, &q3)) {
            return .sighash_bridge_mismatch;
        }
    }
    return .none;
}

fn verify_sighash_sensitivity(
    ws: *Workspace,
    bridged: *const bridge.V7Tx,
    oracle: *const OracleSighash,
    leg_in: []const fix.InputSpec,
    pq_in: []const fix.InputSpec,
    leg_spent: []const v7.LegacySpent,
    pq_spent: []const v7.PqSpent,
    total_in: u64,
    fee: u64,
    out_spk: []const u8,
) FailureClass {
    assert(leg_spent.len >= 1 and pq_spent.len >= 1);
    // 1) Mutate spent legacy amount by 1 => BOTH legacy & PQ sighashes MUST change!
    var ls_mut: [3]v7.LegacySpent = undefined;
    @memcpy(ls_mut[0..leg_spent.len], leg_spent);
    ls_mut[0].amount += 1;
    const o_amt = independent_sighash(&bridged.view, ls_mut[0..leg_spent.len], pq_spent);
    if (std.mem.eql(u8, &o_amt.legacy_digests[0], &oracle.legacy_digests[0]) or
        std.mem.eql(u8, &o_amt.pq_digests[0], &oracle.pq_digests[0]))
    {
        return .sighash_sensitivity_miss;
    }

    // 2) Mutate spent PQ commitment by 1 bit => BOTH legacy & PQ sighashes MUST change (S.4b)!
    var ps_mut: [3]v7.PqSpent = undefined;
    @memcpy(ps_mut[0..pq_spent.len], pq_spent);
    ps_mut[0].commitment[0] ^= 0x80;
    const o_pqc = independent_sighash(&bridged.view, leg_spent, ps_mut[0..pq_spent.len]);
    if (std.mem.eql(u8, &o_pqc.legacy_digests[0], &oracle.legacy_digests[0]) or
        std.mem.eql(u8, &o_pqc.pq_digests[0], &oracle.pq_digests[0]))
    {
        return .sighash_sensitivity_miss;
    }

    // 3) Mutate legacy script_sig (auth-only): txid & sighashes MUST stay identical, auth changes!
    var li_alt: [3]fix.InputSpec = undefined;
    @memcpy(li_alt[0..leg_in.len], leg_in);
    li_alt[0].script_sig = "\x51\x53\x54";
    const alt_raw = fix.build_v7_tx(&ws.alt_buf, .{
        .expiry = bridged.view.expiry,
        .lock_time = bridged.view.lock_time,
        .leg_in = li_alt[0..leg_in.len],
        .pq_in = pq_in,
        .leg_out = &.{.{ .value = total_in - fee, .script = out_spk }},
        .delta_t = @intCast(fee),
        .delta_fee = -@as(i64, @intCast(fee)),
    }) catch return .sighash_sensitivity_miss;
    const alt = bridge.V7Tx.decode(alt_raw) catch return .sighash_sensitivity_miss;
    if (!std.mem.eql(u8, &alt.tx_ids.txid, &bridged.tx_ids.txid)) return .sighash_sensitivity_miss;
    if (std.mem.eql(u8, &alt.tx_ids.auth, &bridged.tx_ids.auth)) return .sighash_sensitivity_miss;
    const o_alt = independent_sighash(&alt.view, leg_spent, pq_spent);
    if (!std.mem.eql(u8, &o_alt.legacy_digests[0], &oracle.legacy_digests[0]) or
        !std.mem.eql(u8, &o_alt.pq_digests[0], &oracle.pq_digests[0]))
    {
        return .sighash_sensitivity_miss;
    }
    return .none;
}

// -----------------------------------------------------------------------------
// Suite 3: Independent ZIP 317 Rev 3 Fee & Accounting Oracle (`v7_fee_accounting`)
// -----------------------------------------------------------------------------

fn run_fee_case(
    ws: *Workspace,
    case_seed: u64,
    case_index: u32,
    failure: *Failure,
) CaseOutcome {
    var rng = seed_mod.Random{ .state = case_seed };
    var hasher = c.hash_init("V7FeeProp0000001".*);
    const steps: u32 = 12;
    for (0..steps) |_| {
        const fc = check_one_fee_case(ws, &rng, &hasher);
        if (fc != .none) {
            record_failure(
                failure,
                case_seed,
                case_index,
                .v7_fee_accounting,
                fc,
                .{ .original = steps, .minimized = 1, .evals = 1 },
                "fee_step",
            );
            return .{ .ok = false };
        }
    }
    var dig: c.Hash = undefined;
    hasher.final(&dig);
    assert(steps == 12);
    return .{ .ok = true, .steps = steps, .digest = dig };
}

fn check_one_fee_case(ws: *Workspace, rng: *seed_mod.Random, hasher: *c.Blake) FailureClass {
    const leg_script_len: usize = 80 + rng.below(260);
    const pq_script_len: usize = 40 + rng.below(2400);
    var leg_sig_buf: [400]u8 = @splat(0x51);
    var pq_sig_buf: [2600]u8 = @splat(0x00);
    const n_leg_out: u32 = 1 + rng.below(4);
    const n_pq_out: u32 = rng.below(4);
    var leg_outs: [4]fix.LegacyOutSpec = undefined;
    var pq_outs: [4]fix.PqOutSpec = undefined;
    const spk = fix.p2pkh_script(secret_keys[0]);
    var out_sum: u64 = 0;
    for (0..n_leg_out) |i| {
        leg_outs[i] = .{ .value = 500_000, .script = &spk };
        out_sum += 500_000;
    }
    for (0..n_pq_out) |j| {
        pq_outs[j] = .{ .value = 600_000, .commitment = @splat(@intCast(j + 1)) };
        out_sum += 600_000;
    }
    const fee_choices = [_]u64{ 0, 99, 100, 999, 1_000, 2_000, 5_000, 15_000, 80_000 };
    const fee = fee_choices[rng.below(fee_choices.len)];
    const leg_s_slice = leg_sig_buf[0..leg_script_len];
    const pq_s_slice = pq_sig_buf[0..pq_script_len];
    const raw = fix.build_v7_tx(&ws.tx_buf, .{
        .leg_in = &.{.{ .hash = @splat(1), .index = 0, .script_sig = leg_s_slice }},
        .pq_in = &.{.{ .hash = @splat(2), .index = 1, .script_sig = pq_s_slice }},
        .leg_out = leg_outs[0..n_leg_out],
        .pq_out = pq_outs[0..n_pq_out],
        .delta_t = @intCast(fee),
        .delta_fee = -@as(i64, @intCast(fee)),
    }) catch return .fee_oracle_mismatch;

    const t = bridge.V7Tx.decode(raw) catch return .fee_oracle_mismatch;
    const leg_in_b: u32 = @intCast(40 + 2 + c.compact_len(leg_script_len) + leg_script_len);
    const pq_in_b: u32 = @intCast(40 + 2 + c.compact_len(pq_script_len) + pq_script_len);
    const oracle = independent_policy(
        @intCast(raw.len),
        leg_in_b,
        pq_in_b,
        n_leg_out * 34,
        n_pq_out,
        fee,
    );
    const got = adm.assess_policy(&t, fee, .nu8, null) catch return .fee_oracle_mismatch;
    if (!policy_matches(&got, &oracle)) return .fee_oracle_mismatch;
    const exp_fee = adm.explicit_fee(&t) catch return .accounting_mismatch;
    const resolved = t.resolve_fee(out_sum + fee, 0) catch return .accounting_mismatch;
    if (exp_fee != fee or resolved != fee or v7.nsm_fee_contribution(fee) != oracle.nsm_fee_burn) {
        return .accounting_mismatch;
    }
    var fb: [8]u8 = undefined;
    std.mem.writeInt(u64, &fb, got.conventional_fee ^ got.eviction_weight, .little);
    hasher.update(&fb);
    assert(got.tx_size == raw.len);
    return .none;
}

fn policy_matches(got: *const policy.Report, oracle: *const OraclePolicy) bool {
    assert(oracle.billable_actions >= 2);
    assert(got.tx_size > 0);
    return got.revision == .rev3 and
        got.actions.transparent_in == oracle.t_in_actions and
        got.actions.transparent_out == oracle.t_out_actions and
        got.actions.logical == oracle.logical_actions and
        got.actions.billable == oracle.billable_actions and
        got.conventional_fee == oracle.conventional_fee and
        got.unpaid_actions == oracle.unpaid_actions and
        got.min_relay_fee == oracle.min_relay_fee and
        got.cost == oracle.cost and
        got.eviction_weight == oracle.eviction_weight and
        got.mempool_admissible == oracle.mempool_admissible;
}

// -----------------------------------------------------------------------------
// Suite 4: Chunk Truncations, Trailing Bytes, & Wire Corruptions (`v7_truncation`)
// -----------------------------------------------------------------------------

fn prepare_truncation_target(ws: *Workspace) []const u8 {
    const model = &ws.model;
    const coins = &model.coins;
    const pool = &ws.pool;
    const adm_ws = &ws.adm_ws;
    const c0 = coins[0];
    const c1 = coins[1];
    const c4 = coins[4];
    const spk0 = fix.p2pkh_script(secret_keys[0]);

    const seed_tx = fix.sign_v7_p2pkh(&ws.alt_buf, .{
        .prev_hash = c1.hash,
        .prev_index = c1.index,
        .spent_value = c1.amount,
        .sk_u64 = secret_keys[c1.key_idx],
        .leg_out = &.{.{ .value = c1.amount - 5_000, .script = &spk0 }},
        .fee = 5_000,
    }) catch unreachable;
    _ = adm_ws.submit(
        pool,
        &ws.confirmed,
        &ws.state,
        &ws.ledger_ws,
        seed_tx,
        1_750_000_000,
    ) catch unreachable;

    const good_raw = fix.sign_v7_mixed_legacy_and_pq(&ws.tx_buf, .{
        .leg_prev_hash = c0.hash,
        .leg_prev_index = c0.index,
        .leg_spent_value = c0.amount,
        .leg_sk_u64 = secret_keys[c0.key_idx],
        .pq_prev_hash = c4.hash,
        .pq_prev_index = c4.index,
        .pq_spent_value = c4.amount,
        .pq_commitment = ws.pq_commits[c4.key_idx],
        .pq_script_sig = ws.pq_ssig(c4.key_idx),
        .leg_out = &.{.{ .value = c0.amount + c4.amount - 10_000, .script = &spk0 }},
        .fee = 10_000,
    }) catch unreachable;
    assert(pool.count == 1);
    assert(good_raw.len >= v7.header_len + 20);
    return good_raw;
}

fn run_truncation_case(
    ws: *Workspace,
    case_seed: u64,
    case_index: u32,
    failure: *Failure,
) CaseOutcome {
    const pool = &ws.pool;
    ws.open_case(case_seed);
    var rng = seed_mod.Random{ .state = case_seed ^ 0x9e37_79b9_7f4a_7c15 };
    const good_raw = prepare_truncation_target(ws);
    var hasher = c.hash_init("V7TruncProp00001".*);
    const idx_snap = fix.IndexSnapshot.capture(&ws.confirmed);
    const pool_snap = fix.PoolSnapshot.capture(pool);
    const steps: u32 = 16;

    for (0..steps) |s| {
        const fc = check_one_truncation(ws, good_raw, &rng, @intCast(s), idx_snap, pool_snap);
        if (fc != .none) {
            record_failure(
                failure,
                case_seed,
                case_index,
                .v7_truncation,
                fc,
                .{ .original = steps, .minimized = 1, .evals = 1 },
                "truncation_step",
            );
            return .{ .ok = false };
        }
        hasher.update(&[_]u8{@intCast(s)});
    }
    var dig: c.Hash = undefined;
    hasher.final(&dig);
    assert(pool.count == 1);
    return .{ .ok = true, .steps = steps, .digest = dig };
}

fn build_corrupted_sample(
    mut: *[8192]u8,
    good_raw: []const u8,
    rng: *seed_mod.Random,
    step: u32,
) []const u8 {
    assert(good_raw.len >= v7.header_len + 20 and good_raw.len + 16 <= mut.len);
    return switch (step % 4) {
        0 => blk: {
            const cut: usize = if (step == 0)
                0
            else if (step == 4)
                v7.header_len - 1
            else if (step == 8)
                good_raw.len - 1
            else
                1 + rng.below(@intCast(good_raw.len - 1));
            break :blk good_raw[0..cut];
        },
        1 => blk: {
            const extra: usize = 1 + rng.below(16);
            @memcpy(mut[0..good_raw.len], good_raw);
            rng.fill(mut[good_raw.len..][0..extra]);
            break :blk mut[0 .. good_raw.len + extra];
        },
        2 => blk: {
            @memcpy(mut[0..good_raw.len], good_raw);
            const bit: u3 = @intCast(rng.below(8));
            mut[rng.below(12)] ^= @as(u8, 1) << bit;
            break :blk mut[0..good_raw.len];
        },
        else => blk: {
            @memcpy(mut[0..good_raw.len], good_raw);
            const pos = v7.header_len + rng.below(@intCast(good_raw.len - v7.header_len));
            mut[pos] ^= 0xff;
            break :blk mut[0..good_raw.len];
        },
    };
}

fn check_one_truncation(
    ws: *Workspace,
    good_raw: []const u8,
    rng: *seed_mod.Random,
    step: u32,
    idx_snap: fix.IndexSnapshot,
    pool_snap: fix.PoolSnapshot,
) FailureClass {
    const adm_ws = &ws.adm_ws;
    const confirmed = &ws.confirmed;
    const pool = &ws.pool;
    const sample = build_corrupted_sample(ws.alt_buf[0..8192], good_raw, rng, step);
    const sub = adm_ws.submit(
        pool,
        confirmed,
        &ws.state,
        &ws.ledger_ws,
        sample,
        1_750_000_000,
    );
    if (sub) |_| return .truncation_accepted else |_| {}
    if (!confirmed.stamp.same(idx_snap.stamp) or
        confirmed.live != idx_snap.live or
        confirmed.used != idx_snap.used or
        confirmed.state == .preparing)
    {
        return .index_mutated;
    }
    if (!std.meta.eql(pool_snap.stats, pool.stats()) or
        pool.body_tail != pool_snap.body_tail or
        pool.next_sequence != pool_snap.next_sequence)
    {
        return .pool_mutated;
    }
    assert(pool.count == pool_snap.stats.tx_count);
    assert(confirmed.state != .preparing);
    return .none;
}

fn record_failure(
    failure: *Failure,
    case_seed: u64,
    case_index: u32,
    suite: Suite,
    class: FailureClass,
    shrunk: ShrinkStats,
    summary: []const u8,
) void {
    assert(class != .none);
    assert(shrunk.minimized >= 1 and shrunk.minimized <= shrunk.original);
    failure.* = .{
        .seed = case_seed,
        .steps = shrunk.original,
        .minimized = shrunk.minimized,
        .suite = suite,
        .class = class,
        .case_index = case_index,
        .shrink_rounds = shrunk.evals,
    };
    failure.set_detail(summary);
}

test {
    _ = @import("v7_test.zig");
}
