//! End-to-end native v7 (draft NU8) transaction ledger execution and coinbase validation.
//!
//! Applies a validated `v7_bridge.V7Tx` in isolation against a live `*index.Index` overlay
//! (`index.state == .preparing`), `*pools.Trees`, `*pools.Delta`, and `*sigops.Budget`,
//! using strictly bounded caller-owned `Workspace` memory (zero heap allocation, zero
//! recursion, zero hidden I/O, no circular import of `ledger.zig` or `block.zig`).
//!
//! End-to-end checks performed by `apply`:
//! 1. Epoch, branch, coinbase position, expiry height, and locktime finality (`check_context`).
//! 2. Shielded per-block budget (`rules.Budget`) when supplied in `Context`.
//! 3. Legacy transparent sigops, P2SH sigops, and ZIP 273 PQ sigops against `sigops.Budget`.
//! 4. Legacy (namespace 0) and PQ (namespace 9) UTXO resolution, double-spend rejection,
//!    cross-kind `SpendKindMismatch` enforcement (ZIP 273), origin-height sanity, and 100-block
//!    coinbase maturity + coinbase shielding (zero legacy AND zero PQ outputs).
//! 5. Transparent value pool delta reconciliation and explicit fee verification (ZIP 248 / 2002).
//! 6. Shielded anchor membership, nullifier uniqueness, and note commitment tree updates
//!    (`pools.Trees.add`) — fail-fast before expensive cryptographic verification.
//! 7. Full cryptographic authorization:
//!    - Legacy transparent scripts under ZIP 248 Variant 0 (`SIGHASH_ALL` only, S.4b commitment).
//!    - PQ transparent scripts & native Bonsai ZPQ-B2SB-160 signatures (ZIP 273 / ZIP 274).
//!    - Sapling per-signature Variant 0 RedJubjub + Groth16 Spend/Output proofs.
//!    - Orchard & Ironwood per-signature Variant 0 RedPallas + post-NU6.3 Halo 2 proofs.
//!    - NU8 coinbase Ironwood V3 (ZIP 2005) zero-OVK note recovery.
//! 8. Value pool delta accumulation (`pools.Delta`) and legacy (ns 0) / PQ (ns 9) UTXO insertion
//!    under ZIP 248 / ZIP 273 shared outpoint numbering.
//!
//! Protocol specifications and provenance:
//! - Zcash Protocol Specification §3.4, §4.4–§4.17, §7.1–§7.5 (MIT license).
//! - Draft ZIP 248 (v7 format, Variant 0 sighash, coinbase bundle), ZIP 280 (NU8), ZIP 273 (PQ
//!   transparent outputs/VM/coin kinds/sigops), ZIP 274 (Bonsai), ZIP 219, ZIP 233, ZIP 235,
//!   ZIP 2002, and ZIP 2005.
//! - Cross-checked against `zakura-consensus` (`../zakura/crates/zakura-consensus/src/
//!   {block/check.rs,transaction/check.rs}`, MIT OR Apache-2.0) and `zakura-state`
//!   (`../zakura/crates/zakura-state/src/service/check/utxo.rs`, MIT OR Apache-2.0).
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const tx = @import("transaction.zig");
const rules = @import("rules.zig");
const sighash = @import("sighash.zig");
const script = @import("script.zig");
const sigops = @import("sigops.zig");
const idx = @import("index.zig");
const pools = @import("pools.zig");
const funding = @import("funding.zig");
const bonsai = @import("bonsai.zig");
const v7 = @import("v7.zig");
const bridge = @import("v7_bridge.zig");
pub const pq = @import("v7_ledger_pq.zig");
pub const auth = @import("v7_ledger_auth.zig");

// Re-export PQ namespace-9 UTXO representation and bounded overlay helpers.
pub const pq_utxo_namespace = pq.pq_utxo_namespace;
pub const pq_lock_bytes = pq.pq_lock_bytes;
pub const PqLock = pq.PqLock;
pub const PqCoin = pq.PqCoin;
pub const PqStorage = pq.PqStorage;
pub const PqTable = pq.PqTable;
pub const PqTableLimits = pq.PqTableLimits;
pub const PqTableStorage = pq.PqTableStorage;
pub const ScriptWorkspace = pq.ScriptWorkspace;
pub const pq_outpoint = pq.pq_outpoint;
pub const encode_pq_lock = pq.encode_pq_lock;
pub const decode_pq_lock = pq.decode_pq_lock;

/// Maximum transparent inputs (legacy or PQ) possible inside one `max_block`-bounded v7 tx.
pub const max_tx_inputs: u32 = c.max_block / 40;

comptime {
    assert(pq_utxo_namespace == 9);
    assert(pq_lock_bytes == 34);
    assert(max_tx_inputs == 50_000);
    assert(max_tx_inputs <= v7.max_input_count);
}

/// Explicit fail-closed error set for end-to-end v7 ledger execution and coinbase checks.
pub const Error = idx.Error || pools.Error || sigops.Error || funding.Error ||
    bridge.Error || pq.Error || auth.Error || error{
    TooManyInputs,
    WrongOrigin,
    SpendKindMismatch,
    CoinbaseSubsidyMismatch,
    CoinbaseLockboxMismatch,
    CoinbaseFeesMismatch,
    CoinbaseDeltaMismatch,
    UnsupportedLockboxDisbursement,
};

/// Block-contextual parameters for applying one v7 transaction in isolation.
pub const Context = struct {
    active: rules.Epoch = .nu8,
    height: u32,
    block_time: u32,
    first: bool,
    shielded_budget: ?*rules.Budget = null,
    pq_storage: PqStorage = .disabled,
};

/// Per-transaction ledger execution statistics returned by `apply`.
pub const TxStats = struct {
    txid: c.Hash,
    auth_digest: c.Hash,
    fees: u64,
    nsm_removed: u64,
    spent: u32,
    created: u32,
    legacy_spent: u32,
    pq_spent: u32,
    legacy_created: u32,
    pq_created: u32,
    sigops_used: u32,
};

/// Reusable caller-owned workspace for v7 transaction execution (zero heap allocation).
pub const Workspace = struct {
    legacy_script: script.Workspace,
    pq_script: pq.ScriptWorkspace,
    shielded: auth.ShieldedWorkspace,
    legacy_coins: [max_tx_inputs]sighash.Coin,
    pq_coins: [max_tx_inputs]v7.PqSpent,

    pub fn init(self: *Workspace) void {
        comptime assert(max_tx_inputs == c.max_block / 40);
        comptime assert(@sizeOf(sighash.Coin) <= 32);
        self.shielded.init();
    }
};

/// Validated v7 coinbase economic and lockbox report.
pub const V7CoinbaseReport = struct {
    split: funding.Split,
    fees: funding.FeeSplit,
    reserve: funding.ReserveTransition,
    fdldf_deposit: u64,
    legacy_output_value: u64,
    pq_output_value: u64,
    shielded_output_value: u64,
    coinbase_nsm_removed: u64,
    total_claimed_value: u64,
    total_available_value: u64,
};

const ResolvedInputs = struct {
    legacy_total: u64 = 0,
    pq_total: u64 = 0,
    legacy_spent: u32 = 0,
    pq_spent: u32 = 0,
    sigops_charged: u32 = 0,
};

const CreatedOutputs = struct {
    legacy_created: u32 = 0,
    pq_created: u32 = 0,
};

/// Applies a validated `V7Tx` end-to-end against `index` (overlay already active), `notes`,
/// `delta`, and `sig_budget` using bounded `work`, returning per-transaction stats.
///
/// Fails closed on any unsupported state (including PQ inputs/outputs when `pq_storage` is
/// `.disabled`), cross-kind spends, maturity/shielding violations, anchor/nullifier failures,
/// invalid legacy/PQ/shielded proofs or signatures, or unbalanced deltas.
pub fn apply(
    index: *idx.Index,
    notes: *pools.Trees,
    delta: *pools.Delta,
    sig_budget: *sigops.Budget,
    context: Context,
    t: *const bridge.V7Tx,
    work: *Workspace,
) Error!TxStats {
    assert(index.state == .preparing);
    assert(t.view.version == v7.tx_version);
    try preflight_checks(context, t);

    if (context.shielded_budget) |sb| try sb.charge(&t.standard, context.active);
    const legacy_ops = try t.legacy_sigops();
    try sig_budget.charge(legacy_ops);

    const resolved = if (t.is_coinbase())
        ResolvedInputs{}
    else
        try resolve_all_inputs(index, sig_budget, context, t, work);
    const fees: u64 = if (t.is_coinbase())
        0
    else
        try t.resolve_fee(resolved.legacy_total, resolved.pq_total);

    // Check shielded anchors, mark nullifiers, and update note trees before heavy crypto.
    try notes.add(index, context.height, &t.standard);
    try verify_all_authorization(t, work, resolved.legacy_spent, resolved.pq_spent);
    try t.account_pools(delta, resolved.legacy_total, resolved.pq_total);

    const created = try insert_all_outputs(index, context, t);
    const sigops_used = try sigops.checked_add(legacy_ops, resolved.sigops_charged);
    assert(resolved.legacy_spent == t.view.transparent.input_count);
    assert(resolved.pq_spent == t.view.transparent.pq_input_count);
    assert(created.legacy_created == t.view.transparent.output_count);
    assert(created.pq_created == t.view.transparent.pq_output_count);
    return .{
        .txid = t.tx_ids.txid,
        .auth_digest = t.tx_ids.auth,
        .fees = fees,
        .nsm_removed = t.nsm_removed(),
        .spent = resolved.legacy_spent + resolved.pq_spent,
        .created = created.legacy_created + created.pq_created,
        .legacy_spent = resolved.legacy_spent,
        .pq_spent = resolved.pq_spent,
        .legacy_created = created.legacy_created,
        .pq_created = created.pq_created,
        .sigops_used = sigops_used,
    };
}

fn preflight_checks(context: Context, t: *const bridge.V7Tx) Error!void {
    assert(t.view.version == v7.tx_version);
    if (context.height == 0) return error.WrongOrigin;
    try t.check_context(context.active, context.height, context.block_time, context.first);
    const tr = &t.view.transparent;
    const uses_pq = tr.pq_input_count > 0 or tr.pq_output_count > 0;
    if (uses_pq and !context.pq_storage.is_enabled()) return error.UnsupportedPqStorage;
    if (context.pq_storage == .table) {
        assert(context.pq_storage.table.state == .preparing);
    }
    if (tr.input_count > max_tx_inputs or tr.pq_input_count > max_tx_inputs) {
        return error.TooManyInputs;
    }
    assert(context.height > 0);
}

fn resolve_all_inputs(
    index: *idx.Index,
    sig_budget: *sigops.Budget,
    context: Context,
    t: *const bridge.V7Tx,
    work: *Workspace,
) Error!ResolvedInputs {
    assert(!t.is_coinbase());
    assert(index.state == .preparing);
    var out: ResolvedInputs = .{};
    try resolve_legacy_inputs(index, sig_budget, context, t, work, &out);
    try resolve_pq_inputs(index, sig_budget, context, t, work, &out);
    assert(out.legacy_spent == t.view.transparent.input_count);
    assert(out.pq_spent == t.view.transparent.pq_input_count);
    return out;
}

fn resolve_legacy_inputs(
    index: *idx.Index,
    sig_budget: *sigops.Budget,
    context: Context,
    t: *const bridge.V7Tx,
    work: *Workspace,
    out: *ResolvedInputs,
) Error!void {
    const count = t.view.transparent.input_count;
    assert(count <= work.legacy_coins.len);
    const money_max: u64 = @intCast(c.max_money);
    var iter = try t.legacy_input_iter();
    var pos: u32 = 0;
    while (try iter.next()) |inp| : (pos += 1) {
        const coin = try spend_legacy_checked(
            index,
            context.pq_storage,
            inp.prev.hash,
            inp.prev.index,
        );
        try check_coin_origin_and_maturity(t, coin.coinbase, coin.height, context.height);
        if (coin.amount < 0 or coin.amount > c.max_money) return error.InvalidCoinValue;
        const p2sh_ops = try sig_budget.charge_p2sh(inp.script_sig, coin.script);
        out.sigops_charged = try sigops.checked_add(out.sigops_charged, p2sh_ops);
        work.legacy_coins[pos] = .{ .value = coin.amount, .script = coin.script };
        const val: u64 = @intCast(coin.amount);
        if (val > money_max - out.legacy_total) return error.Money;
        out.legacy_total += val;
    }
    assert(pos == count);
    out.legacy_spent = pos;
}

fn resolve_pq_inputs(
    index: *idx.Index,
    sig_budget: *sigops.Budget,
    context: Context,
    t: *const bridge.V7Tx,
    work: *Workspace,
    out: *ResolvedInputs,
) Error!void {
    const tr = &t.view.transparent;
    const count = tr.pq_input_count;
    assert(count <= work.pq_coins.len);
    if (count == 0) return;
    const money_max: u64 = @intCast(c.max_money);
    var auth_reader = try c.Reader.init(tr.pq_auth_raw);
    var pos: u32 = 0;
    while (pos < count) : (pos += 1) {
        const eff = tr.pq_input(pos);
        const inp_auth = try v7.read_input_auth(&auth_reader);
        if (!inp_auth.sighash.is_v0) return error.SighashInfo;
        const coin = try spend_pq_checked(
            index,
            context.pq_storage,
            eff.prev.hash,
            eff.prev.index,
        );
        try check_coin_origin_and_maturity(t, coin.coinbase, coin.height, context.height);
        const spent = try coin.to_pq_spent();
        const scanned = try pq.scan_input_script(inp_auth.script_sig);
        try pq.verify_commitment(scanned.body, spent);
        const pq_ops = pq.input_sigops(scanned.body, scanned.input_len);
        try sig_budget.charge(pq_ops);
        out.sigops_charged = try sigops.checked_add(out.sigops_charged, pq_ops);
        work.pq_coins[pos] = spent;
        if (spent.value > money_max - out.pq_total) return error.Money;
        out.pq_total += spent.value;
    }
    if (auth_reader.left() != 0) return error.PayloadLength;
    assert(pos == count);
    out.pq_spent = pos;
}

fn spend_legacy_checked(
    index: *idx.Index,
    pq_storage: PqStorage,
    hash: c.Hash,
    out_idx: u32,
) Error!idx.Coin {
    assert(index.state == .preparing);
    const key = idx.outpoint(hash, out_idx);
    assert(key[0] == 0);
    return index.spend(key) catch |err| switch (err) {
        error.MissingCoin => {
            if (try pq_storage.has_coin(index, hash, out_idx)) {
                return error.SpendKindMismatch;
            }
            return error.MissingCoin;
        },
        else => return err,
    };
}

fn spend_pq_checked(
    index: *idx.Index,
    pq_storage: PqStorage,
    hash: c.Hash,
    out_idx: u32,
) Error!PqCoin {
    assert(index.state == .preparing);
    assert(pq_storage.is_enabled());
    return pq_storage.spend_coin(index, hash, out_idx) catch |err| switch (err) {
        error.MissingCoin => {
            const legacy_key = idx.outpoint(hash, out_idx);
            const has_legacy = blk: {
                _ = index.lookup(legacy_key, true) catch |lerr| switch (lerr) {
                    error.MissingCoin => break :blk false,
                    else => return lerr,
                };
                break :blk true;
            };
            if (has_legacy) return error.SpendKindMismatch;
            return error.MissingCoin;
        },
        else => return err,
    };
}

fn check_coin_origin_and_maturity(
    t: *const bridge.V7Tx,
    spent_is_coinbase: bool,
    spent_height: u32,
    block_height: u32,
) Error!void {
    assert(block_height > 0);
    if (spent_height == 0 or spent_height > block_height) return error.WrongOrigin;
    try t.check_coinbase_spend(spent_is_coinbase, spent_height, block_height);
    assert(spent_height <= block_height);
}

fn verify_all_authorization(
    t: *const bridge.V7Tx,
    work: *Workspace,
    legacy_count: u32,
    pq_count: u32,
) Error!void {
    assert(legacy_count == t.view.transparent.input_count);
    assert(pq_count == t.view.transparent.pq_input_count);
    const has_shielded = t.requirements.has_any_shielded();
    if (legacy_count == 0 and pq_count == 0 and !has_shielded) return;

    const legacy_coins = work.legacy_coins[0..legacy_count];
    const pq_coins = work.pq_coins[0..pq_count];
    const prepared = try bridge.PreparedV7Sighash.init_coins(t, legacy_coins, pq_coins);

    if (legacy_count > 0) {
        var iter = try t.legacy_input_iter();
        var pos: u32 = 0;
        while (try iter.next()) |inp| : (pos += 1) {
            try bridge.verify_v7_legacy_input(
                &work.legacy_script,
                t,
                &prepared,
                inp,
                legacy_coins[pos],
            );
        }
        assert(pos == legacy_count);
    }
    if (pq_count > 0) {
        var pq_iter = try t.prepare_pq_spends(&prepared, pq_coins);
        var pos: u32 = 0;
        while (try pq_iter.next()) |req| : (pos += 1) {
            try pq.verify_pq_spend(&work.pq_script, t, req);
        }
        assert(pos == pq_count);
    }
    if (has_shielded) {
        try auth.verify_all_shielded(&work.shielded, t, &prepared);
    }
}

fn insert_all_outputs(
    index: *idx.Index,
    context: Context,
    t: *const bridge.V7Tx,
) Error!CreatedOutputs {
    assert(index.state == .preparing);
    assert(context.height > 0);
    const txid = t.tx_ids.txid;
    const is_cb = t.is_coinbase();
    var created: CreatedOutputs = .{};
    var iter = try t.output_iter();
    while (try iter.next()) |out| {
        if (out.value > @as(u64, @intCast(c.max_money))) return error.Money;
        switch (out.kind) {
            .legacy => {
                try index.insert(idx.outpoint(txid, out.outpoint_index), .{
                    .amount = @intCast(out.value),
                    .height = context.height,
                    .coinbase = is_cb,
                    .script = out.script_pubkey,
                });
                created.legacy_created += 1;
            },
            .pq => {
                if (!bonsai.is_supported_output(out.pq_format, out.pq_scheme)) {
                    return error.UnsupportedPqScheme;
                }
                const lock_buf = encode_pq_lock(.{
                    .format = out.pq_format,
                    .scheme = out.pq_scheme,
                    .commitment = out.pq_commitment,
                });
                try context.pq_storage.insert_coin(index, txid, out.outpoint_index, .{
                    .amount = @intCast(out.value),
                    .height = context.height,
                    .coinbase = is_cb,
                    .script = &lock_buf,
                });
                created.pq_created += 1;
            },
        }
    }
    assert(created.legacy_created == t.view.transparent.output_count);
    assert(created.pq_created == t.view.transparent.pq_output_count);
    return created;
}

// -----------------------------------------------------------------------------
// V7 Coinbase Subsidy, Lockbox, Funding Streams, and Block Balance Accounting
// -----------------------------------------------------------------------------

const LockboxTotals = struct {
    deferred: u64 = 0,
    fdldf: u64 = 0,
};

fn decode_coinbase_lockboxes(cb: *const v7.Coinbase) Error!LockboxTotals {
    assert(cb.present);
    var reader = try c.Reader.init(cb.lockbox_raw);
    var totals: LockboxTotals = .{};
    var prev_id: u32 = 0;
    for (0..cb.lockbox_count) |i| {
        const id_raw = try reader.compact();
        if (id_raw > v7.max_bundle_id) return error.IdRange;
        const id: u32 = @intCast(id_raw);
        const value = try reader.int(u64);
        if (i > 0 and id <= prev_id) return error.CoinbaseLockboxMismatch;
        prev_id = id;
        if (value == 0) return error.CoinbaseLockboxMismatch;
        if (id == v7.lockbox_deferred) {
            totals.deferred = value;
        } else if (id == v7.lockbox_fdldf) {
            totals.fdldf = value;
        } else {
            return error.CoinbaseLockboxMismatch;
        }
    }
    if (reader.left() != 0) return error.CoinbaseLockboxMismatch;
    assert(totals.deferred + totals.fdldf == cb.lockbox_total);
    return totals;
}

fn check_required_funding_outputs(
    t: *const bridge.V7Tx,
    required: *const funding.RequiredPayments,
) Error!void {
    assert(t.is_coinbase());
    const req_slice = required.slice();
    if (req_slice.len == 0) return;
    var matched: [funding.max_required_payments]u8 = @splat(0);
    var reader = try c.Reader.init(t.view.transparent.outputs);
    for (0..t.view.transparent.output_count) |_| {
        const out = try tx.Output.read(&reader);
        const val: u64 = @intCast(out.value);
        for (req_slice, 0..) |payment, slot| {
            if (matched[slot] < payment.count and
                val == payment.amount and
                payment.script.eql(out.script))
            {
                matched[slot] += 1;
                break;
            }
        }
    }
    if (reader.left() != 0) return error.MalformedOutputs;
    for (req_slice, 0..) |payment, slot| {
        if (matched[slot] < payment.count) {
            return switch (payment.receiver) {
                .founders_reward => error.FoundersRewardNotFound,
                .lockbox_disbursement => error.LockboxDisbursementNotFound,
                .ecc, .zcash_foundation, .major_grants => error.FundingStreamNotFound,
            };
        }
        assert(matched[slot] == payment.count);
    }
}

/// Validates a v7 coinbase transaction's chain-contextual issuance, ZIP 235 fee split,
/// lockbox deposits (`lockbox_deferred` and `lockbox_fdldf`), required funding streams,
/// and exact NU6+ full-claim accounting.
///
/// Note: `subsidy.zig` does not yet encode NU8 / ZIP 1018 FDLDF parameters, so callers pass
/// the expected `fdldf_deposit` explicitly (0 when inactive). ZIP 271 one-time lockbox
/// disbursements are rejected (`UnsupportedLockboxDisbursement`) per ZIP 248 / zakura.
pub fn validate_v7_coinbase(
    network: funding.Network,
    height: u32,
    t: *const bridge.V7Tx,
    block_fees: u64,
    parent_reserve: ?funding.ReserveState,
    fdldf_deposit: u64,
) Error!V7CoinbaseReport {
    if (height == 0 or height > funding.subsidy.max_height) return error.HeightOutOfRange;
    if (!t.is_coinbase() or !t.view.coinbase.present) return error.NotCoinbase;
    const cb = &t.view.coinbase;
    if (cb.block_height != height) return error.InvalidCoinbaseHeight;

    const reward = try funding.compute_split(network, height, parent_reserve);
    if (reward.deferred_disbursement != 0) return error.UnsupportedLockboxDisbursement;
    const fees = try funding.fee_split(network, height, block_fees);
    const reserve = try funding.advance_reserve(network, height, block_fees, parent_reserve);
    const required = try funding.required_payments(network, height, parent_reserve);

    if (cb.block_subsidy != reward.total_subsidy) return error.CoinbaseSubsidyMismatch;
    const lockboxes = try decode_coinbase_lockboxes(cb);
    if (lockboxes.deferred != reward.deferred_deposit or lockboxes.fdldf != fdldf_deposit) {
        return error.CoinbaseLockboxMismatch;
    }
    if (block_fees > @as(u64, @intCast(c.max_money))) return error.Money;
    if (t.view.deltas.fee != @as(i64, @intCast(block_fees))) return error.CoinbaseFeesMismatch;

    const expected_cb_delta: i128 = @as(i128, reward.total_subsidy) -
        @as(i128, reward.deferred_deposit) -
        @as(i128, fdldf_deposit) -
        @as(i128, fees.nsm_removed);
    if (@as(i128, t.view.deltas.coinbase) != expected_cb_delta) {
        return error.CoinbaseDeltaMismatch;
    }
    try check_required_funding_outputs(t, &required);
    return finalize_coinbase_report(t, reward, fees, reserve, fdldf_deposit);
}

fn finalize_coinbase_report(
    t: *const bridge.V7Tx,
    reward: funding.Split,
    fees: funding.FeeSplit,
    reserve: funding.ReserveTransition,
    fdldf_deposit: u64,
) Error!V7CoinbaseReport {
    const legacy_out = t.view.transparent.output_value;
    const pq_out = t.view.transparent.pq_output_value;
    if (t.view.deltas.ironwood > 0 or t.view.deltas.ironwood < -c.max_money) {
        return error.InvalidShieldedBalance;
    }
    const shielded_out: u64 = @intCast(-t.view.deltas.ironwood);
    const cb_nsm = t.nsm_removed();
    const claimed_u128: u128 = @as(u128, legacy_out) + @as(u128, pq_out) +
        @as(u128, shielded_out) + @as(u128, reward.deferred_deposit) +
        @as(u128, fdldf_deposit) + @as(u128, cb_nsm);
    const avail_u128: u128 = @as(u128, reward.total_subsidy) + @as(u128, fees.miner);
    if (avail_u128 > funding.subsidy.max_money) return error.Overflow;
    if (claimed_u128 > avail_u128) return error.CoinbaseOverclaims;
    if (claimed_u128 < avail_u128) return error.CoinbaseUnderclaims;
    assert(claimed_u128 == avail_u128);
    assert(claimed_u128 <= funding.subsidy.max_money);
    return .{
        .split = reward,
        .fees = fees,
        .reserve = reserve,
        .fdldf_deposit = fdldf_deposit,
        .legacy_output_value = legacy_out,
        .pq_output_value = pq_out,
        .shielded_output_value = shielded_out,
        .coinbase_nsm_removed = cb_nsm,
        .total_claimed_value = @intCast(claimed_u128),
        .total_available_value = @intCast(avail_u128),
    };
}

/// Applies accumulated block pool deltas for a v7 block (including ZIP 233 voluntary NSM
/// burns across all block transactions and optional ZIP 1018 FDLDF lockbox deposits).
pub fn apply_block_balances(
    delta: *pools.Delta,
    parent: pools.Balances,
    coinbase: *const V7CoinbaseReport,
    block_tx_nsm_removed: u64,
) Error!pools.Balances {
    if (block_tx_nsm_removed > @as(u64, @intCast(c.max_money))) return error.Money;
    delta.amounts[5] = coinbase.split.deferred_delta;
    var next: pools.Balances = undefined;
    var sum: i128 = 0;
    var total: i128 = 0;
    for (parent, delta.amounts, &next) |value, change, *result| {
        const amount = value + change;
        if (amount < 0 or amount > c.max_money) return error.BadPoolBalance;
        result.* = @intCast(amount);
        total += amount;
        sum += change;
    }
    const expected_sum: i128 = @as(i128, coinbase.split.total_subsidy) -
        @as(i128, coinbase.fdldf_deposit) -
        @as(i128, coinbase.fees.nsm_removed) -
        @as(i128, block_tx_nsm_removed);
    if (sum != expected_sum) return error.SupplyMismatch;
    if (total > c.max_money) return error.BadPoolBalance;
    assert(total >= 0);
    assert(delta.amounts[5] == coinbase.split.deferred_delta);
    return next;
}

test {
    _ = @import("v7_ledger_test.zig");
}
