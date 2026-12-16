//! Native bridge from ZIP 248 / ZIP 280 / ZIP 273 v7 transactions to version-neutral
//! read-only ledger views, zero-copy `transaction.Tx` projections, and unambiguous
//! ephemeral transparent signature verification callbacks (legacy and PQ handoff).
//!
//! Design invariants:
//! - Reuses `transaction.Tx` zero-copy for layout-identical fields (legacy outputs, Sapling
//!   spends/outputs/anchor/balance, Orchard & Ironwood actions/flags/anchor/proof/balance)
//!   with zero wire conversions.
//! - Keeps v7-divergent encodings strictly separate: `V7Tx.standard.inputs` and shielded
//!   `auth` slices stay empty so v1..v6 parsers (`tx.Input.read`, `sigops.legacy`,
//!   `sapling_auth.verify`, `orchard_auth.verify`) cannot misread v7 bytes as v5/v6.
//! - Ephemeral v7 legacy transparent verification enforces ZIP 248 Variant 0 (`SIGHASH_ALL`
//!   only, hashing `spent.script_pubkey` rather than P2SH `script_code`, committing to S.3,
//!   S.4, and S.4b) with sticky error capture so `OP_NOT` cannot negate a forbidden check.
//! - Never executes PQ script/signature verification (delegated to a separate worker);
//!   produces explicit `PqSpendRequest` handoff records and fails closed (`UnsupportedPqSpend`)
//!   whenever complete transparent verification is requested on PQ inputs.
//! - Strictly bounded stack/borrowed memory; zero heap allocation, zero recursion, no private
//!   keys or networking in core. Runtime loading of `fixtures/nu7.zref` occurs in tests only.
//!
//! Protocol specifications and provenance:
//! - Zcash Protocol Specification §3.4, §4.10, §7.1, §7.1.2 (MIT license).
//! - ZIP 248 (v7 Transaction Format & Variant 0 Sighash), ZIP 280 (NU8), ZIP 273 (PQ
//!   Transparent Outputs & S.4b), ZIP 244 (v5 TxId/Auth/Sighash), ZIP 229 (v6/Ironwood),
//!   ZIP 219 (Close Sapling Deposits), ZIP 233 (NSM Removal), ZIP 235 (60% Fee Removal),
//!   and ZIP 2002 (Explicit Transaction Fees).
//! - Reference v7 digest/sighash vectors and PQ test transactions cross-checked against
//!   `zcash_primitives` (`../common/crates/zcash_primitives/src/transaction/{v7,sighash_v7.rs}`,
//!   dual-licensed MIT OR Apache-2.0).
//! - Historical mainnet differential fixture `fixtures/nu7.zref` via `src/audit/reference.zig`
//!   (test-only, Zcash mainnet heights 3,543,291..3,543,691 across NU7 activation).
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const rules = @import("../../chain/root.zig").rules;
const script = @import("../../consensus/root.zig").script;
const sighash = @import("../../consensus/root.zig").sighash;
const sigops = @import("../../consensus/root.zig").sigops;
const secp = @import("../../crypto/root.zig").secp256k1;
const pools = @import("../pools.zig");
const idx = @import("../index/root.zig");
const v7 = @import("../../chain/root.zig").v7;
const secp_fixture = @import("../../testing/root.zig").secp_fixture;
pub const block_tx = @import("../../consensus/root.zig").block_transaction;

const coinbase_maturity: u32 = 100;
const sapling_proof_len: u32 = 192;
const shielded_v0_sig_stride: u32 = 66;
const v0_sighash_tag = [2]u8{ 0x01, v7.sighash_variant_0 };

pub const Error = block_tx.Error || sighash.Error ||
    script.Error || pools.Error || error{
    UnsupportedPqSpend,
    UnsupportedJoinSplit,
    TransparentValueMismatch,
    CoinbaseMustShield,
    ImmatureCoinbase,
    InvalidCoinValue,
    InsufficientValue,
};

pub const InputKind = enum(u8) { legacy, pq };
pub const OutputKind = enum(u8) { legacy, pq };

/// Version-neutral parsed transparent input view (v1..v6 legacy, v7 legacy, or v7 PQ).
pub const TransparentInput = struct {
    kind: InputKind,
    index: u32,
    prev: tx.OutPoint,
    sequence: u32,
    script_sig: []const u8,
    sighash_body: []const u8,
    sighash_variant: u8,
    sighash_is_v0: bool,
};

/// Version-neutral parsed transparent output view with shared outpoint numbering (ZIP 273).
pub const TransparentOutput = struct {
    kind: OutputKind,
    outpoint_index: u32,
    value: u64,
    script_pubkey: []const u8,
    pq_format: u8,
    pq_scheme: u8,
    pq_commitment: c.Hash,
};

/// Extracted v7 shielded signature paired with its per-signature Variant 0 sighash digest.
pub const ShieldedSignature = struct {
    pool: v7.ShieldedPool,
    signer: v7.ShieldedSigner,
    sighash_variant: u8,
    sighash_is_v0: bool,
    sig: [64]u8,
    digest: c.Hash,
};

/// Read-only authorization handoff record for one v7 PQ input (ZIP 273).
/// Produced without invoking any PQ script or signature verification.
pub const PqSpendRequest = struct {
    pq_index: u32,
    prev: tx.OutPoint,
    sequence: u32,
    sighash_variant: u8,
    input_script: []const u8,
    spent_coin: v7.PqSpent,
    sighash: c.Hash,
};

/// Bounded summary of all authorization requirements for one decoded transaction.
pub const AuthRequirements = struct {
    version: u32,
    branch: u32,
    is_coinbase: bool,
    legacy_script_checks: u32,
    legacy_sighash_all_only: bool,
    pq_script_checks: u32,
    requires_external_pq: bool,
    creates_pq_outputs: bool,
    sapling_spend_checks: u32,
    sapling_output_proofs: u32,
    sapling_binding_sig: bool,
    orchard_action_checks: u32,
    orchard_binding_sig: bool,
    ironwood_action_checks: u32,
    ironwood_binding_sig: bool,
    per_signature_shielded_sighash: bool,
    has_joinsplits: bool,
    coinbase_shielded_recovery: bool,

    pub fn has_any_shielded(self: *const AuthRequirements) bool {
        assert(self.version >= 1);
        assert(self.version <= v7.tx_version);
        const s = self.sapling_spend_checks + self.sapling_output_proofs;
        return s > 0 or self.orchard_action_checks > 0 or self.ironwood_action_checks > 0;
    }

    pub fn requires_spent_coins(self: *const AuthRequirements) bool {
        assert(self.version >= 1);
        assert(self.version <= v7.tx_version);
        return self.legacy_script_checks > 0 or self.pq_script_checks > 0;
    }
};

/// Outcome of verifying transparent inputs across legacy or v7 transactions.
pub const TransparentCheckOutcome = struct {
    legacy_verified: u32,
    pq_pending: u32,
};

/// Outcome of verifying v7 legacy transparent scripts, retaining the shared S.1..S.4b prefix.
pub const LegacyScriptReport = struct {
    legacy_verified: u32,
    pq_pending: u32,
    sighash_prefix: v7.SighashPrefix,
};

/// Bounded zero-copy cursor yielding transparent inputs for v1..v6 or v7 transactions.
pub const InputIter = struct {
    mode: enum(u8) { legacy_tx, v7_legacy_only, v7_all },
    legacy_reader: c.Reader = .{ .bytes = &.{} },
    legacy_auth_reader: c.Reader = .{ .bytes = &.{} },
    pq_auth_reader: c.Reader = .{ .bytes = &.{} },
    v7_legacy_inputs: []const u8 = &.{},
    v7_pq_inputs: []const u8 = &.{},
    legacy_total: u32 = 0,
    pq_total: u32 = 0,
    legacy_pos: u32 = 0,
    pq_pos: u32 = 0,

    pub fn next(self: *InputIter) Error!?TransparentInput {
        assert(self.legacy_pos <= self.legacy_total);
        assert(self.pq_pos <= self.pq_total);
        return switch (self.mode) {
            .legacy_tx => self.next_legacy_tx(),
            .v7_legacy_only => self.next_v7_legacy(),
            .v7_all => blk: {
                if (self.legacy_pos < self.legacy_total) break :blk self.next_v7_legacy();
                break :blk self.next_v7_pq();
            },
        };
    }

    fn next_legacy_tx(self: *InputIter) Error!?TransparentInput {
        assert(self.mode == .legacy_tx);
        if (self.legacy_pos == self.legacy_total) {
            if (self.legacy_reader.left() != 0) return error.TrailingData;
            return null;
        }
        const index = self.legacy_pos;
        const item = try tx.Input.read(&self.legacy_reader);
        self.legacy_pos += 1;
        assert(self.legacy_pos <= self.legacy_total);
        return .{
            .kind = .legacy,
            .index = index,
            .prev = item.prev,
            .sequence = item.sequence,
            .script_sig = item.script,
            .sighash_body = &.{},
            .sighash_variant = 0,
            .sighash_is_v0 = false,
        };
    }

    fn next_v7_legacy(self: *InputIter) Error!?TransparentInput {
        assert(self.mode != .legacy_tx);
        if (self.legacy_pos == self.legacy_total) {
            if (self.legacy_auth_reader.left() != 0) return error.PayloadLength;
            return null;
        }
        const index = self.legacy_pos;
        const eff = self.v7_legacy_inputs[index * 40 ..][0..40];
        const auth = try v7.read_input_auth(&self.legacy_auth_reader);
        self.legacy_pos += 1;
        assert(self.legacy_pos <= self.legacy_total);
        return build_v7_input(.legacy, index, eff, auth);
    }

    fn next_v7_pq(self: *InputIter) Error!?TransparentInput {
        assert(self.mode == .v7_all);
        if (self.legacy_auth_reader.left() != 0) return error.PayloadLength;
        if (self.pq_pos == self.pq_total) {
            if (self.pq_auth_reader.left() != 0) return error.PayloadLength;
            return null;
        }
        const index = self.pq_pos;
        const eff = self.v7_pq_inputs[index * 40 ..][0..40];
        const auth = try v7.read_input_auth(&self.pq_auth_reader);
        self.pq_pos += 1;
        assert(self.pq_pos <= self.pq_total);
        return build_v7_input(.pq, index, eff, auth);
    }
};

/// Bounded zero-copy cursor yielding legacy and PQ transparent outputs in shared outpoint order.
pub const OutputIter = struct {
    legacy_reader: c.Reader = .{ .bytes = &.{} },
    pq_outputs: []const u8 = &.{},
    legacy_total: u32 = 0,
    pq_total: u32 = 0,
    legacy_pos: u32 = 0,
    pq_pos: u32 = 0,

    pub fn next(self: *OutputIter) Error!?TransparentOutput {
        assert(self.legacy_pos <= self.legacy_total);
        assert(self.pq_pos <= self.pq_total);
        if (self.legacy_pos < self.legacy_total) {
            const out_idx = self.legacy_pos;
            const out = try tx.Output.read(&self.legacy_reader);
            self.legacy_pos += 1;
            assert(out.value >= 0);
            return .{
                .kind = .legacy,
                .outpoint_index = out_idx,
                .value = @intCast(out.value),
                .script_pubkey = out.script,
                .pq_format = 0,
                .pq_scheme = 0,
                .pq_commitment = c.zero,
            };
        }
        if (self.legacy_reader.left() != 0) return error.TrailingData;
        if (self.pq_pos == self.pq_total) return null;
        const j = self.pq_pos;
        const raw = self.pq_outputs[j * 42 ..][0..42];
        const out_idx = try v7.pq_output_index(self.legacy_total, j);
        self.pq_pos += 1;
        assert(out_idx >= self.legacy_total);
        return .{
            .kind = .pq,
            .outpoint_index = out_idx,
            .value = std.mem.readInt(u64, raw[0..8], .little),
            .script_pubkey = &.{},
            .pq_format = raw[8],
            .pq_scheme = raw[9],
            .pq_commitment = raw[10..42].*,
        };
    }
};

/// Bounded zero-copy cursor producing PQ spend authorization handoff records without PQ execution.
pub const PqSpendIter = struct {
    tx_v7: *const V7Tx,
    prepared: *const PreparedV7Sighash,
    pq_spent: []const v7.PqSpent,
    auth_reader: c.Reader,
    pos: u32 = 0,

    pub fn next(self: *PqSpendIter) Error!?PqSpendRequest {
        const total = self.tx_v7.view.transparent.pq_input_count;
        assert(self.pos <= total);
        assert(self.pq_spent.len == total);
        if (self.pos == total) {
            if (self.auth_reader.left() != 0) return error.PayloadLength;
            return null;
        }
        const index = self.pos;
        const eff = self.tx_v7.view.transparent.pq_input(index);
        const auth = try v7.read_input_auth(&self.auth_reader);
        if (!auth.sighash.is_v0) return error.SighashInfo;
        if (auth.script_sig.len > v7.max_pq_input_script) return error.PqInputScriptSize;
        const coin = self.pq_spent[index];
        const hash = try self.prepared.pq_digest(self.tx_v7, index, coin);
        self.pos += 1;
        assert(self.pos <= total);
        return .{
            .pq_index = index,
            .prev = .{ .hash = eff.prev.hash, .index = eff.prev.index },
            .sequence = eff.sequence,
            .sighash_variant = auth.sighash.variant,
            .input_script = auth.script_sig,
            .spent_coin = coin,
            .sighash = hash,
        };
    }
};

/// Prepared ZIP 248 Variant 0 + ZIP 273 S.4b signing prefix reusable across all inputs & bundles.
pub const PreparedV7Sighash = struct {
    prefix: v7.SighashPrefix,
    txid: c.Hash,
    legacy_count: u32,
    pq_count: u32,

    pub fn init_legacy_spent(
        tx_v7: *const V7Tx,
        legacy_spent: []const v7.LegacySpent,
        pq_spent: []const v7.PqSpent,
    ) Error!PreparedV7Sighash {
        assert(tx_v7.view.version == v7.tx_version);
        const prefix = try v7.sighash_prefix(&tx_v7.view, legacy_spent, pq_spent);
        assert(std.mem.eql(u8, &prefix.txid, &tx_v7.tx_ids.txid));
        return .{
            .prefix = prefix,
            .txid = tx_v7.tx_ids.txid,
            .legacy_count = tx_v7.view.transparent.input_count,
            .pq_count = tx_v7.view.transparent.pq_input_count,
        };
    }

    /// Streams `sighash.Coin` directly into S.3/S.4 without copying into a conversion buffer.
    pub fn init_coins(
        tx_v7: *const V7Tx,
        legacy_coins: []const sighash.Coin,
        pq_spent: []const v7.PqSpent,
    ) Error!PreparedV7Sighash {
        assert(tx_v7.view.version == v7.tx_version);
        if (legacy_coins.len != tx_v7.view.transparent.input_count) {
            return error.SpentOutputMismatch;
        }
        if (pq_spent.len != tx_v7.view.transparent.pq_input_count) {
            return error.SpentOutputMismatch;
        }
        const amounts_digest = try hash_coin_amounts(legacy_coins);
        const scripts_digest = hash_coin_scripts(legacy_coins);
        const pq_digest_hash = try v7.pq_spent_outputs_digest(pq_spent);
        var state = c.hash_init("ZcashSigHash_v7_".*);
        state.update(&[_]u8{v7.sighash_variant_0});
        state.update(&tx_v7.tx_ids.txid);
        state.update(&amounts_digest);
        state.update(&scripts_digest);
        state.update(&pq_digest_hash);
        assert(state.t + state.buf_len == 129);
        return .{
            .prefix = .{
                .state = state,
                .txid = tx_v7.tx_ids.txid,
                .amounts_digest = amounts_digest,
                .scripts_digest = scripts_digest,
                .pq_spent_digest = pq_digest_hash,
            },
            .txid = tx_v7.tx_ids.txid,
            .legacy_count = tx_v7.view.transparent.input_count,
            .pq_count = tx_v7.view.transparent.pq_input_count,
        };
    }

    pub fn legacy_digest(
        self: *const PreparedV7Sighash,
        tx_v7: *const V7Tx,
        index: u32,
        hash_type: u8,
        spent: v7.LegacySpent,
    ) Error!c.Hash {
        assert(self.prefix.txid.len == 32);
        try self.assert_matches_tx(tx_v7);
        const out = try v7.sighash_legacy(&self.prefix, &tx_v7.view, index, hash_type, spent);
        assert(out.len == 32);
        return out;
    }

    pub fn pq_digest(
        self: *const PreparedV7Sighash,
        tx_v7: *const V7Tx,
        index: u32,
        spent: v7.PqSpent,
    ) Error!c.Hash {
        assert(self.prefix.txid.len == 32);
        try self.assert_matches_tx(tx_v7);
        const out = try v7.sighash_pq(&self.prefix, &tx_v7.view, index, spent);
        assert(out.len == 32);
        return out;
    }

    pub fn shielded_digest(
        self: *const PreparedV7Sighash,
        tx_v7: *const V7Tx,
        pool: v7.ShieldedPool,
        signer: v7.ShieldedSigner,
    ) Error!c.Hash {
        assert(self.prefix.txid.len == 32);
        try self.assert_matches_tx(tx_v7);
        const out = try v7.sighash_shielded(&self.prefix, &tx_v7.view, pool, signer);
        assert(out.len == 32);
        return out;
    }

    fn assert_matches_tx(self: *const PreparedV7Sighash, tx_v7: *const V7Tx) Error!void {
        assert(tx_v7.view.version == v7.tx_version);
        if (!std.mem.eql(u8, &self.txid, &tx_v7.tx_ids.txid)) return error.SpentOutputMismatch;
        if (self.legacy_count != tx_v7.view.transparent.input_count) {
            return error.SpentOutputMismatch;
        }
        if (self.pq_count != tx_v7.view.transparent.pq_input_count) {
            return error.SpentOutputMismatch;
        }
        assert(std.mem.eql(u8, &self.prefix.txid, &self.txid));
    }
};

/// Ephemeral per-input transparent signature callback for v7 Variant 0 (`script.Checker`).
///
/// Key differences from v1..v6 `authorization.Request`:
/// 1. Variant 0 hashes `spent.script_pubkey` (NOT `script_code` / P2SH `redeemScript`), so the
///    digest for a given input is invariant across all `OP_CHECKSIG`/`OP_CHECKMULTISIG` calls
///    and cached after first computation.
/// 2. Enforces `SIGHASH_ALL` (`0x01`) inside the callback via sticky `failure` (in addition to
///    `script.Options.sighash_all_only = true`), so `OP_NOT` cannot negate a forbidden hash type.
/// 3. Strictly refuses non-v0 `sighashInfo`, coinbase transactions, and PQ inputs.
pub const V7LegacyChecker = struct {
    tx_v7: *const V7Tx,
    prepared: *const PreparedV7Sighash,
    spent: v7.LegacySpent,
    input_index: u32,
    sighash_is_v0: bool,
    cached_digest: c.Hash = c.zero,
    has_cached_digest: bool = false,
    checks_run: u32 = 0,
    failure: ?Error = null,

    pub fn init(
        tx_v7: *const V7Tx,
        prepared: *const PreparedV7Sighash,
        input_index: u32,
        spent: v7.LegacySpent,
        sighash_is_v0: bool,
    ) Error!V7LegacyChecker {
        assert(tx_v7.view.version == v7.tx_version);
        if (tx_v7.is_coinbase()) return error.CoinbaseRule;
        try prepared.assert_matches_tx(tx_v7);
        if (input_index >= tx_v7.view.transparent.input_count) return error.IndexOutOfRange;
        if (spent.amount > @as(u64, @intCast(c.max_money))) return error.Money;
        assert(input_index < prepared.legacy_count);
        return .{
            .tx_v7 = tx_v7,
            .prepared = prepared,
            .spent = spent,
            .input_index = input_index,
            .sighash_is_v0 = sighash_is_v0,
        };
    }

    pub fn init_coin(
        tx_v7: *const V7Tx,
        prepared: *const PreparedV7Sighash,
        input_index: u32,
        coin: sighash.Coin,
        sighash_is_v0: bool,
    ) Error!V7LegacyChecker {
        const spent = try coin_to_legacy_spent(coin);
        assert(spent.amount <= @as(u64, @intCast(c.max_money)));
        assert(spent.script_pubkey.len == coin.script.len);
        return init(tx_v7, prepared, input_index, spent, sighash_is_v0);
    }

    pub fn checker(self: *V7LegacyChecker) script.Checker {
        assert(self.input_index < self.tx_v7.view.transparent.input_count);
        assert(self.tx_v7.view.version == v7.tx_version);
        return .{ .ctx = self, .verify = check_callback };
    }

    pub fn check_failure(self: *const V7LegacyChecker) Error!void {
        assert(self.tx_v7.view.version == v7.tx_version);
        assert(self.input_index < self.tx_v7.view.transparent.input_count);
        if (self.failure) |err| return err;
    }

    pub fn check_callback(
        ctx: *const anyopaque,
        sig: []const u8,
        pk: []const u8,
        code: []const u8,
    ) bool {
        const self: *V7LegacyChecker = @ptrCast(@alignCast(@constCast(ctx)));
        assert(sig.len <= script.max_element_size);
        assert(pk.len <= script.max_element_size);
        assert(code.len <= script.max_script_size);
        self.checks_run +|= 1;
        if (self.failure != null) return false;
        if (!self.sighash_is_v0) {
            self.failure = error.SighashInfo;
            return false;
        }
        if (sig.len == 0) return false;
        const hash_type = sig[sig.len - 1];
        if (hash_type != v7.sighash_all) {
            self.failure = error.UnsupportedHashType;
            return false;
        }
        if (sig.len <= 1) return false;
        const digest_bytes = self.resolve_digest() catch |err| {
            self.failure = err;
            return false;
        };
        // Variant 0 binds `spent.script_pubkey`, never `code` (P2SH redeemScript).
        return secp.verify_digest(digest_bytes, sig[0 .. sig.len - 1], pk);
    }

    fn resolve_digest(self: *V7LegacyChecker) Error!c.Hash {
        assert(self.sighash_is_v0);
        if (!self.has_cached_digest) {
            self.cached_digest = try self.prepared.legacy_digest(
                self.tx_v7,
                self.input_index,
                v7.sighash_all,
                self.spent,
            );
            self.has_cached_digest = true;
        }
        assert(self.has_cached_digest);
        return self.cached_digest;
    }
};

/// Bounded read-only bridge struct for one NU8-validated v7 transaction.
pub const V7Tx = struct {
    view: v7.View,
    /// Zero-copy projection onto `transaction.Tx` for layout-compatible fields ONLY:
    /// legacy transparent outputs, Sapling spends/outputs/anchor/balance, Orchard & Ironwood
    /// actions/flags/anchor/proof/balance. `inputs` and shielded `.auth` remain empty because
    /// v7 encodes input scripts and per-signature `sighashInfo` separately.
    standard: tx.Tx,
    tx_ids: digest.Ids,
    requirements: AuthRequirements,

    /// Validates `view` under draft NU8 rules, computes identifiers, and builds the zero-copy
    /// `transaction.Tx` projection. Fails closed on opaque bundles, non-v0 sighash, or invalid NU8.
    pub fn from_view(view: v7.View) Error!V7Tx {
        if (view.version != v7.tx_version) return error.Version;
        if (view.header.len != v7.header_len) return error.Truncated;
        try v7.check_registered(&view);
        const computed = try v7.ids(&view);
        const standard = project_v7_to_tx(&view);
        const req = build_v7_requirements(&view);
        assert(standard.version == v7.tx_version);
        assert(standard.input_count == 0);
        assert(standard.inputs.len == 0);
        return .{
            .view = view,
            .standard = standard,
            .tx_ids = .{ .txid = computed.txid, .auth = computed.auth },
            .requirements = req,
        };
    }

    /// Zero-copy conversion from a cycle-free `v7_block_tx.V7BlockTx`.
    pub fn from_block_tx(btx: block_tx.V7BlockTx) V7Tx {
        assert(btx.view.version == v7.tx_version);
        assert(btx.standard.input_count == 0);
        return .{
            .view = btx.view,
            .standard = btx.standard,
            .tx_ids = btx.tx_ids,
            .requirements = build_v7_requirements(&btx.view),
        };
    }

    /// Zero-copy projection to a cycle-free `v7_block_tx.V7BlockTx`.
    pub fn to_block_tx(self: *const V7Tx) block_tx.V7BlockTx {
        assert(self.view.version == v7.tx_version);
        assert(self.standard.input_count == 0);
        return .{
            .view = self.view,
            .standard = self.standard,
            .tx_ids = self.tx_ids,
        };
    }

    /// Bridges an already-decoded `v7.Envelope` to a validated typed `V7Tx` (fails closed on
    /// unregistered/opaque bundles or invalid NU8 semantics).
    pub fn from_envelope(envelope: v7.Envelope) Error!V7Tx {
        if (envelope.version != v7.tx_version) return error.Version;
        if (envelope.raw.len < v7.header_len or envelope.raw.len > c.max_block) {
            return error.Truncated;
        }
        const bridged = try decode(envelope.raw);
        assert(bridged.view.raw.len == envelope.raw.len);
        assert(bridged.view.branch == envelope.branch);
        return bridged;
    }

    pub fn read(r: *c.Reader) Error!V7Tx {
        const start = r.pos;
        errdefer r.pos = start;
        const view = try v7.read(r);
        const bridged = try from_view(view);
        assert(r.pos - start == bridged.view.raw.len);
        assert(bridged.view.version == v7.tx_version);
        return bridged;
    }

    pub fn decode(bytes: []const u8) Error!V7Tx {
        if (bytes.len > c.max_block) return error.Limit;
        var reader = try c.Reader.init(bytes);
        const bridged = try read(&reader);
        if (reader.left() != 0) return error.TrailingData;
        assert(bridged.view.raw.len == bytes.len);
        assert(bridged.standard.raw.len == bytes.len);
        return bridged;
    }

    pub fn raw_bytes(self: *const V7Tx) []const u8 {
        assert(self.view.raw.len == self.standard.raw.len);
        assert(self.view.raw.len >= v7.header_len);
        return self.view.raw;
    }

    pub fn is_coinbase(self: *const V7Tx) bool {
        assert(self.view.version == v7.tx_version);
        assert(self.requirements.is_coinbase == self.view.is_coinbase());
        return self.view.is_coinbase();
    }

    pub fn ids(self: *const V7Tx) digest.Ids {
        assert(self.view.version == v7.tx_version);
        assert(self.view.branch == v7.nu8_branch_id or self.view.branch == v7.nu9_branch_id);
        return self.tx_ids;
    }

    pub fn components(self: *const V7Tx) Error!v7.Components {
        assert(self.view.version == v7.tx_version);
        const comp = try v7.components(&self.view);
        assert(std.mem.eql(u8, &comp.txid, &self.tx_ids.txid));
        return comp;
    }

    pub fn total_input_count(self: *const V7Tx) u32 {
        const leg = self.view.transparent.input_count;
        const pq = self.view.transparent.pq_input_count;
        const sum = leg + pq;
        assert(sum >= leg);
        assert(sum <= v7.max_input_count * 2);
        return sum;
    }

    pub fn total_output_count(self: *const V7Tx) u32 {
        const leg = self.view.transparent.output_count;
        const pq = self.view.transparent.pq_output_count;
        const sum = leg + pq;
        assert(sum >= leg);
        assert(sum <= c.max_block / 9);
        return sum;
    }

    pub fn total_output_value(self: *const V7Tx) u64 {
        const leg = self.view.transparent.output_value;
        const pq = self.view.transparent.pq_output_value;
        const sum = leg + pq;
        assert(sum >= leg);
        assert(sum <= @as(u64, @intCast(c.max_money)));
        return sum;
    }

    pub fn nsm_removed(self: *const V7Tx) u64 {
        assert(self.view.deltas.nsm <= 0);
        const removed: u64 = @intCast(-self.view.deltas.nsm);
        assert(removed <= @as(u64, @intCast(c.max_money)));
        return removed;
    }

    pub fn input_iter(self: *const V7Tx) Error!InputIter {
        assert(self.view.version == v7.tx_version);
        const t = &self.view.transparent;
        assert(t.inputs.len == t.input_count * 40);
        assert(t.pq_inputs.len == t.pq_input_count * 40);
        return .{
            .mode = .v7_all,
            .legacy_auth_reader = try c.Reader.init(t.legacy_auth_raw),
            .pq_auth_reader = try c.Reader.init(t.pq_auth_raw),
            .v7_legacy_inputs = t.inputs,
            .v7_pq_inputs = t.pq_inputs,
            .legacy_total = t.input_count,
            .pq_total = t.pq_input_count,
        };
    }

    pub fn legacy_input_iter(self: *const V7Tx) Error!InputIter {
        assert(self.view.version == v7.tx_version);
        const t = &self.view.transparent;
        assert(t.inputs.len == t.input_count * 40);
        return .{
            .mode = .v7_legacy_only,
            .legacy_auth_reader = try c.Reader.init(t.legacy_auth_raw),
            .v7_legacy_inputs = t.inputs,
            .legacy_total = t.input_count,
        };
    }

    pub fn output_iter(self: *const V7Tx) Error!OutputIter {
        assert(self.view.version == v7.tx_version);
        const t = &self.view.transparent;
        assert(t.pq_outputs.len == t.pq_output_count * 42);
        return .{
            .legacy_reader = try c.Reader.init(t.outputs),
            .pq_outputs = t.pq_outputs,
            .legacy_total = t.output_count,
            .pq_total = t.pq_output_count,
        };
    }

    pub fn prepare_pq_spends(
        self: *const V7Tx,
        prepared: *const PreparedV7Sighash,
        pq_spent: []const v7.PqSpent,
    ) Error!PqSpendIter {
        assert(self.view.version == v7.tx_version);
        try prepared.assert_matches_tx(self);
        if (pq_spent.len != self.view.transparent.pq_input_count) {
            return error.SpentOutputMismatch;
        }
        assert(self.view.transparent.pq_inputs.len == pq_spent.len * 40);
        return .{
            .tx_v7 = self,
            .prepared = prepared,
            .pq_spent = pq_spent,
            .auth_reader = try c.Reader.init(self.view.transparent.pq_auth_raw),
        };
    }

    pub fn sapling_spend_auth(
        self: *const V7Tx,
        prepared: *const PreparedV7Sighash,
        index: u32,
    ) Error!ShieldedSignature {
        const s = &self.view.sapling;
        if (!s.present or index >= s.spend_count) return error.IndexOutOfRange;
        const entry = try slice_v0_shielded_sig(s.spend_auth_sigs, index, s.spend_count);
        const hash = try prepared.shielded_digest(self, .sapling, .{ .spend_auth = index });
        assert(entry.len == 64);
        assert(hash.len == 32);
        return .{
            .pool = .sapling,
            .signer = .{ .spend_auth = index },
            .sighash_variant = v7.sighash_variant_0,
            .sighash_is_v0 = true,
            .sig = entry.*,
            .digest = hash,
        };
    }

    pub fn sapling_binding_auth(
        self: *const V7Tx,
        prepared: *const PreparedV7Sighash,
    ) Error!ShieldedSignature {
        const s = &self.view.sapling;
        if (!s.present) return error.IndexOutOfRange;
        const entry = try slice_v0_shielded_sig(s.binding_sig, 0, 1);
        const hash = try prepared.shielded_digest(self, .sapling, .binding);
        assert(entry.len == 64);
        assert(hash.len == 32);
        return .{
            .pool = .sapling,
            .signer = .binding,
            .sighash_variant = v7.sighash_variant_0,
            .sighash_is_v0 = true,
            .sig = entry.*,
            .digest = hash,
        };
    }

    pub fn action_spend_auth(
        self: *const V7Tx,
        prepared: *const PreparedV7Sighash,
        pool: v7.ShieldedPool,
        index: u32,
    ) Error!ShieldedSignature {
        const bundle = try action_bundle_for_pool(&self.view, pool);
        if (index >= bundle.count) return error.IndexOutOfRange;
        const entry = try slice_v0_shielded_sig(bundle.sigs_raw, index, bundle.count + 1);
        const hash = try prepared.shielded_digest(self, pool, .{ .spend_auth = index });
        assert(entry.len == 64);
        assert(hash.len == 32);
        return .{
            .pool = pool,
            .signer = .{ .spend_auth = index },
            .sighash_variant = v7.sighash_variant_0,
            .sighash_is_v0 = true,
            .sig = entry.*,
            .digest = hash,
        };
    }

    pub fn action_binding_auth(
        self: *const V7Tx,
        prepared: *const PreparedV7Sighash,
        pool: v7.ShieldedPool,
    ) Error!ShieldedSignature {
        const bundle = try action_bundle_for_pool(&self.view, pool);
        const entry = try slice_v0_shielded_sig(bundle.sigs_raw, bundle.count, bundle.count + 1);
        const hash = try prepared.shielded_digest(self, pool, .binding);
        assert(entry.len == 64);
        assert(hash.len == 32);
        return .{
            .pool = pool,
            .signer = .binding,
            .sighash_variant = v7.sighash_variant_0,
            .sighash_is_v0 = true,
            .sig = entry.*,
            .digest = hash,
        };
    }

    pub fn sapling_spend_proof(self: *const V7Tx, index: u32) Error!*const [sapling_proof_len]u8 {
        const s = &self.view.sapling;
        if (!s.present or index >= s.spend_count) return error.IndexOutOfRange;
        assert(s.spend_proofs.len == @as(usize, s.spend_count) * sapling_proof_len);
        const start: usize = @as(usize, index) * sapling_proof_len;
        const proof = s.spend_proofs[start..][0..sapling_proof_len];
        assert(proof.len == sapling_proof_len);
        return proof;
    }

    pub fn sapling_output_proof(self: *const V7Tx, index: u32) Error!*const [sapling_proof_len]u8 {
        const s = &self.view.sapling;
        if (!s.present or index >= s.output_count) return error.IndexOutOfRange;
        assert(s.output_proofs.len == @as(usize, s.output_count) * sapling_proof_len);
        const start: usize = @as(usize, index) * sapling_proof_len;
        const proof = s.output_proofs[start..][0..sapling_proof_len];
        assert(proof.len == sapling_proof_len);
        return proof;
    }

    pub fn check_context(
        self: *const V7Tx,
        active: rules.Epoch,
        height: u32,
        block_time: u32,
        first: bool,
    ) Error!void {
        assert(self.view.version == v7.tx_version);
        if (!active.permits(v7.tx_version)) return error.Version;
        if (self.view.branch != active.branch()) return error.Branch;
        try v7.check_block_context(&self.view, height, block_time, first);
        assert(first == self.is_coinbase());
    }

    /// Counts legacy transparent sigops over v7 legacy `scriptSig`s and legacy `scriptPubKey`s.
    /// PQ input scripts are not Bitcoin Script and are excluded from legacy sigops.
    pub fn legacy_sigops(self: *const V7Tx) Error!u32 {
        assert(self.view.version == v7.tx_version);
        var total: u32 = 0;
        var in_iter = try self.legacy_input_iter();
        while (try in_iter.next()) |inp| {
            const n = try sigops.count_script(inp.script_sig, false);
            total = try sigops.checked_add(total, n);
        }
        var out_reader = try c.Reader.init(self.view.transparent.outputs);
        for (0..self.view.transparent.output_count) |_| {
            const out = try tx.Output.read(&out_reader);
            const n = try sigops.count_script(out.script, false);
            total = try sigops.checked_add(total, n);
        }
        if (out_reader.left() != 0) return error.TrailingData;
        assert(out_reader.left() == 0);
        return total;
    }

    pub fn pq_sigops(self: *const V7Tx) Error!u32 {
        assert(self.view.version == v7.tx_version);
        const count = try block_tx.v7_pq_sigops(&self.view);
        assert(count <= self.view.transparent.pq_input_count * 20);
        return count;
    }

    pub fn p2sh_sigops(self: *const V7Tx, spent_legacy_locks: []const []const u8) Error!u32 {
        assert(self.view.version == v7.tx_version);
        if (self.is_coinbase()) {
            if (spent_legacy_locks.len != 0) return error.SpentScriptCountMismatch;
            return 0;
        }
        if (spent_legacy_locks.len != self.view.transparent.input_count) {
            return error.SpentScriptCountMismatch;
        }
        var total: u32 = 0;
        var in_iter = try self.legacy_input_iter();
        var i: u32 = 0;
        while (try in_iter.next()) |inp| : (i += 1) {
            const n = try sigops.p2sh(inp.script_sig, spent_legacy_locks[i]);
            total = try sigops.checked_add(total, n);
        }
        assert(i == spent_legacy_locks.len);
        return total;
    }

    /// Verifies ZIP 248 transparent value pool delta reconciliation (`spent - created == delta`)
    /// and returns the explicit non-coinbase fee paid (`-deltas.fee`).
    pub fn resolve_fee(
        self: *const V7Tx,
        spent_legacy_total: u64,
        spent_pq_total: u64,
    ) Error!u64 {
        assert(self.view.version == v7.tx_version);
        if (self.is_coinbase()) return error.CoinbaseRule;
        try self.check_transparent_delta(spent_legacy_total, spent_pq_total);
        if (self.view.deltas.fee > 0) return error.BadBalance;
        const paid: u64 = @intCast(-self.view.deltas.fee);
        if (paid > @as(u64, @intCast(c.max_money))) return error.Money;
        assert(paid <= @as(u64, @intCast(c.max_money)));
        return paid;
    }

    /// Reconciles transparent spent vs created totals and accumulates v7 pool deltas into `delta`.
    /// Callers enforcing NU8 supply conservation must also account for `self.nsm_removed()`.
    pub fn account_pools(
        self: *const V7Tx,
        delta: *pools.Delta,
        spent_legacy_total: u64,
        spent_pq_total: u64,
    ) Error!void {
        assert(self.view.version == v7.tx_version);
        try self.check_transparent_delta(spent_legacy_total, spent_pq_total);
        const t_change: i128 = -@as(i128, self.view.deltas.transparent);
        delta.amounts[0] += t_change;
        delta.amounts[2] -= self.view.deltas.sapling;
        delta.amounts[3] -= self.view.deltas.orchard;
        delta.amounts[4] -= self.view.deltas.ironwood;
        assert(t_change == @as(i128, self.total_output_value()) -
            @as(i128, spent_legacy_total + spent_pq_total));
    }

    /// Enforces ZIP 248 §7.1.2 maturity (100 blocks) and coinbase shielding rules:
    /// spending a coinbase coin (legacy or PQ) requires BOTH `tx_out_count == 0` AND
    /// `pq_out_count == 0`.
    pub fn check_coinbase_spend(
        self: *const V7Tx,
        spent_is_coinbase: bool,
        spent_height: u32,
        block_height: u32,
    ) Error!void {
        assert(self.view.version == v7.tx_version);
        if (!spent_is_coinbase) return;
        if (spent_height == 0 or block_height < spent_height) return error.ImmatureCoinbase;
        if (block_height - spent_height < coinbase_maturity) return error.ImmatureCoinbase;
        if (self.view.transparent.output_count != 0 or self.view.transparent.pq_output_count != 0) {
            return error.CoinbaseMustShield;
        }
        assert(self.total_output_count() == 0);
    }

    pub fn script_options(self: *const V7Tx, sequence: u32) script.Options {
        assert(self.view.version == v7.tx_version);
        assert(!self.is_coinbase());
        return .{
            .tx_lock_time = self.view.lock_time,
            .input_sequence = sequence,
            .verify_p2sh = true,
            .verify_checklocktimeverify = true,
            .verify_dersig = true,
            .sighash_all_only = true,
            .policy = .{},
        };
    }

    fn check_transparent_delta(
        self: *const V7Tx,
        spent_legacy_total: u64,
        spent_pq_total: u64,
    ) Error!void {
        const money_max: u64 = @intCast(c.max_money);
        if (spent_legacy_total > money_max or spent_pq_total > money_max) return error.Money;
        if (self.view.transparent.input_count == 0 and spent_legacy_total != 0) {
            return error.TransparentValueMismatch;
        }
        if (self.view.transparent.pq_input_count == 0 and spent_pq_total != 0) {
            return error.TransparentValueMismatch;
        }
        const total_spent = @addWithOverflow(spent_legacy_total, spent_pq_total);
        if (total_spent[1] != 0 or total_spent[0] > money_max) return error.Money;
        const total_created = self.total_output_value();
        const actual_delta: i128 = @as(i128, total_spent[0]) - @as(i128, total_created);
        if (actual_delta != @as(i128, self.view.deltas.transparent)) {
            return error.TransparentValueMismatch;
        }
        assert(total_spent[0] <= money_max);
        assert(total_created <= money_max);
    }
};

/// Version-neutral read-only transaction view usable by the ledger across v1..v6 and v7.
pub const LedgerTx = union(enum) {
    legacy: tx.Tx,
    v7: V7Tx,

    pub fn from_legacy(t: tx.Tx) Error!LedgerTx {
        if (t.version == 0 or t.version > 6) return error.Version;
        if (t.raw.len < 10 or t.raw.len > c.max_block) return error.Truncated;
        if (t.output_value < 0 or t.output_value > c.max_money) return error.Money;
        assert(t.version >= 1);
        assert(t.version <= 6);
        return .{ .legacy = t };
    }

    pub fn from_v7(t: V7Tx) LedgerTx {
        assert(t.view.version == v7.tx_version);
        assert(t.standard.version == v7.tx_version);
        return .{ .v7 = t };
    }

    pub fn from_v7_view(view: v7.View) Error!LedgerTx {
        const bridged = try V7Tx.from_view(view);
        assert(bridged.view.version == v7.tx_version);
        assert(bridged.standard.input_count == 0);
        return .{ .v7 = bridged };
    }

    pub fn from_v7_envelope(envelope: v7.Envelope) Error!LedgerTx {
        const bridged = try V7Tx.from_envelope(envelope);
        assert(bridged.view.version == v7.tx_version);
        assert(bridged.view.raw.len == envelope.raw.len);
        return .{ .v7 = bridged };
    }

    pub fn from_block_tx(btx: block_tx.BlockTx) LedgerTx {
        return switch (btx) {
            .legacy => |l| blk: {
                assert(l.version >= 1 and l.version <= 6);
                break :blk .{ .legacy = l };
            },
            .v7 => |v| blk: {
                assert(v.view.version == v7.tx_version);
                break :blk .{ .v7 = V7Tx.from_block_tx(v) };
            },
        };
    }

    pub fn to_block_tx(self: *const LedgerTx) block_tx.BlockTx {
        return switch (self.*) {
            .legacy => |l| blk: {
                assert(l.version >= 1 and l.version <= 6);
                break :blk .{ .legacy = l };
            },
            .v7 => |*v| blk: {
                assert(v.view.version == v7.tx_version);
                break :blk .{ .v7 = v.to_block_tx() };
            },
        };
    }

    /// Reads one transaction of any supported version (v1..v6 or NU8 v7) without mutating
    /// `r.pos` on failure.
    pub fn read(r: *c.Reader) Error!LedgerTx {
        const start = r.pos;
        errdefer r.pos = start;
        if (v7.is_v7_prefix(r)) {
            const bridged = try V7Tx.read(r);
            assert(r.pos - start == bridged.raw_bytes().len);
            return .{ .v7 = bridged };
        }
        const legacy = try tx.Tx.read(r);
        assert(r.pos - start == legacy.raw.len);
        return .{ .legacy = legacy };
    }

    pub fn decode(bytes: []const u8) Error!LedgerTx {
        if (bytes.len > c.max_block) return error.Limit;
        var reader = try c.Reader.init(bytes);
        const item = try read(&reader);
        if (reader.left() != 0) return error.TrailingData;
        assert(item.raw_bytes().len == bytes.len);
        assert(item.version() >= 1);
        return item;
    }

    pub fn raw_bytes(self: *const LedgerTx) []const u8 {
        const out = switch (self.*) {
            .legacy => |*l| l.raw,
            .v7 => |*v| v.raw_bytes(),
        };
        assert(out.len >= 10);
        assert(out.len <= c.max_block);
        return out;
    }

    pub fn version(self: *const LedgerTx) u32 {
        const ver = switch (self.*) {
            .legacy => |*l| l.version,
            .v7 => |*v| v.view.version,
        };
        assert(ver >= 1);
        assert(ver <= v7.tx_version);
        return ver;
    }

    pub fn branch(self: *const LedgerTx) u32 {
        assert(self.version() >= 1);
        const out = switch (self.*) {
            .legacy => |*l| l.branch,
            .v7 => |*v| v.view.branch,
        };
        assert(self.version() < 5 or out != 0);
        return out;
    }

    pub fn lock_time(self: *const LedgerTx) u32 {
        assert(self.version() >= 1);
        assert(self.version() <= v7.tx_version);
        return switch (self.*) {
            .legacy => |*l| l.lock_time,
            .v7 => |*v| v.view.lock_time,
        };
    }

    pub fn has_lock_time(self: *const LedgerTx) bool {
        assert(self.version() >= 1);
        assert(self.version() <= v7.tx_version);
        return switch (self.*) {
            .legacy => true,
            .v7 => |*v| v.view.has_lock_time,
        };
    }

    pub fn expiry(self: *const LedgerTx) u32 {
        assert(self.version() >= 1);
        assert(self.version() <= v7.tx_version);
        return switch (self.*) {
            .legacy => |*l| l.expiry,
            .v7 => |*v| v.view.expiry,
        };
    }

    pub fn is_coinbase(self: *const LedgerTx) bool {
        assert(self.version() >= 1);
        assert(self.version() <= v7.tx_version);
        return switch (self.*) {
            .legacy => |*l| l.is_coinbase(),
            .v7 => |*v| v.is_coinbase(),
        };
    }

    /// Returns the zero-copy `transaction.Tx` view usable directly by `pools.Trees.add`,
    /// `rules.Budget.charge`, and `orchard_auth.statement`.
    pub fn standard_tx(self: *const LedgerTx) *const tx.Tx {
        const out = switch (self.*) {
            .legacy => |*l| l,
            .v7 => |*v| &v.standard,
        };
        assert(out.version == self.version());
        assert(out.raw.len == self.raw_bytes().len);
        return out;
    }

    pub fn ids(self: *const LedgerTx) digest.Ids {
        const out = switch (self.*) {
            .legacy => |*l| digest.ids(l),
            .v7 => |*v| v.ids(),
        };
        assert(out.txid.len == 32);
        assert(out.auth.len == 32);
        return out;
    }

    pub fn requirements(self: *const LedgerTx) AuthRequirements {
        const req = switch (self.*) {
            .legacy => |*l| build_legacy_requirements(l),
            .v7 => |*v| v.requirements,
        };
        assert(req.version == self.version());
        assert(req.is_coinbase == self.is_coinbase());
        return req;
    }

    pub fn explicit_fee(self: *const LedgerTx) ?i64 {
        assert(self.version() >= 1);
        assert(self.version() <= v7.tx_version);
        return switch (self.*) {
            .legacy => null,
            .v7 => |*v| v.view.fee,
        };
    }

    pub fn nsm_removed(self: *const LedgerTx) u64 {
        assert(self.version() >= 1);
        const removed: u64 = switch (self.*) {
            .legacy => 0,
            .v7 => |*v| v.nsm_removed(),
        };
        assert(removed <= @as(u64, @intCast(c.max_money)));
        return removed;
    }

    pub fn sapling_balance(self: *const LedgerTx) i64 {
        const bal = self.standard_tx().sapling.balance;
        assert(bal >= -c.max_money);
        assert(bal <= c.max_money);
        return bal;
    }

    pub fn orchard_balance(self: *const LedgerTx) i64 {
        const bal = self.standard_tx().orchard.balance;
        assert(bal >= -c.max_money);
        assert(bal <= c.max_money);
        return bal;
    }

    pub fn ironwood_balance(self: *const LedgerTx) i64 {
        const bal = self.standard_tx().ironwood.balance;
        assert(bal >= -c.max_money);
        assert(bal <= c.max_money);
        return bal;
    }

    pub fn legacy_input_count(self: *const LedgerTx) u32 {
        assert(self.version() >= 1);
        assert(self.version() <= v7.tx_version);
        return switch (self.*) {
            .legacy => |*l| l.input_count,
            .v7 => |*v| v.view.transparent.input_count,
        };
    }

    pub fn pq_input_count(self: *const LedgerTx) u32 {
        assert(self.version() >= 1);
        assert(self.version() <= v7.tx_version);
        return switch (self.*) {
            .legacy => 0,
            .v7 => |*v| v.view.transparent.pq_input_count,
        };
    }

    pub fn total_input_count(self: *const LedgerTx) u32 {
        const total = switch (self.*) {
            .legacy => |*l| l.input_count,
            .v7 => |*v| v.total_input_count(),
        };
        assert(total >= self.legacy_input_count());
        assert(total >= self.pq_input_count());
        return total;
    }

    pub fn legacy_output_count(self: *const LedgerTx) u32 {
        assert(self.version() >= 1);
        assert(self.version() <= v7.tx_version);
        return self.standard_tx().output_count;
    }

    pub fn pq_output_count(self: *const LedgerTx) u32 {
        assert(self.version() >= 1);
        assert(self.version() <= v7.tx_version);
        return switch (self.*) {
            .legacy => 0,
            .v7 => |*v| v.view.transparent.pq_output_count,
        };
    }

    pub fn total_output_count(self: *const LedgerTx) u32 {
        const total = switch (self.*) {
            .legacy => |*l| l.output_count,
            .v7 => |*v| v.total_output_count(),
        };
        assert(total >= self.legacy_output_count());
        assert(total >= self.pq_output_count());
        return total;
    }

    pub fn legacy_output_value(self: *const LedgerTx) u64 {
        assert(self.version() >= 1);
        const value = switch (self.*) {
            .legacy => |*l| @as(u64, @intCast(l.output_value)),
            .v7 => |*v| v.view.transparent.output_value,
        };
        assert(value <= @as(u64, @intCast(c.max_money)));
        return value;
    }

    pub fn pq_output_value(self: *const LedgerTx) u64 {
        assert(self.version() >= 1);
        const value = switch (self.*) {
            .legacy => 0,
            .v7 => |*v| v.view.transparent.pq_output_value,
        };
        assert(value <= @as(u64, @intCast(c.max_money)));
        return value;
    }

    pub fn total_output_value(self: *const LedgerTx) u64 {
        const total = switch (self.*) {
            .legacy => |*l| @as(u64, @intCast(l.output_value)),
            .v7 => |*v| v.total_output_value(),
        };
        assert(total <= @as(u64, @intCast(c.max_money)));
        assert(total >= self.legacy_output_value());
        return total;
    }

    pub fn input_iter(self: *const LedgerTx) Error!InputIter {
        assert(self.version() >= 1);
        const iter: InputIter = switch (self.*) {
            .legacy => |*l| .{
                .mode = .legacy_tx,
                .legacy_reader = try c.Reader.init(l.inputs),
                .legacy_total = l.input_count,
            },
            .v7 => |*v| try v.input_iter(),
        };
        assert(iter.legacy_total == self.legacy_input_count());
        return iter;
    }

    pub fn output_iter(self: *const LedgerTx) Error!OutputIter {
        assert(self.version() >= 1);
        const iter: OutputIter = switch (self.*) {
            .legacy => |*l| .{
                .legacy_reader = try c.Reader.init(l.outputs),
                .legacy_total = l.output_count,
            },
            .v7 => |*v| try v.output_iter(),
        };
        assert(iter.legacy_total == self.legacy_output_count());
        return iter;
    }

    pub fn check_context(
        self: *const LedgerTx,
        active: rules.Epoch,
        height: u32,
        block_time: u32,
        first: bool,
    ) Error!void {
        assert(self.version() >= 1);
        switch (self.*) {
            .legacy => |*l| try rules.transaction_rules(l, active, height, block_time, first),
            .v7 => |*v| try v.check_context(active, height, block_time, first),
        }
        assert(first == self.is_coinbase());
    }

    pub fn charge_shielded_budget(
        self: *const LedgerTx,
        budget: *rules.Budget,
        active: rules.Epoch,
    ) Error!void {
        assert(self.version() >= 1);
        const before = budget.sapling + budget.orchard + budget.ironwood;
        try budget.charge(self.standard_tx(), active);
        assert(budget.sapling + budget.orchard + budget.ironwood >= before);
    }

    pub fn add_notes(
        self: *const LedgerTx,
        trees: *pools.Trees,
        index: *idx.Index,
        height: u32,
    ) Error!void {
        assert(index.state == .preparing);
        assert(self.version() >= 1);
        try trees.add(index, height, self.standard_tx());
    }

    pub fn legacy_sigops(self: *const LedgerTx) Error!u32 {
        assert(self.version() >= 1);
        assert(self.version() <= v7.tx_version);
        return switch (self.*) {
            .legacy => |*l| try sigops.legacy(l),
            .v7 => |*v| try v.legacy_sigops(),
        };
    }

    pub fn charge_legacy_sigops(self: *const LedgerTx, budget: *sigops.Budget) Error!u32 {
        assert(budget.used <= sigops.max_block);
        const count = try self.legacy_sigops();
        try budget.charge(count);
        assert(budget.used >= count);
        return count;
    }

    pub fn p2sh_sigops(self: *const LedgerTx, spent_legacy_locks: []const []const u8) Error!u32 {
        assert(self.version() >= 1);
        assert(self.version() <= v7.tx_version);
        return switch (self.*) {
            .legacy => |*l| try sigops.tx_p2sh(l, spent_legacy_locks),
            .v7 => |*v| try v.p2sh_sigops(spent_legacy_locks),
        };
    }

    pub fn charge_p2sh_sigops(
        self: *const LedgerTx,
        budget: *sigops.Budget,
        spent_legacy_locks: []const []const u8,
    ) Error!u32 {
        assert(budget.used <= sigops.max_block);
        const count = try self.p2sh_sigops(spent_legacy_locks);
        try budget.charge(count);
        assert(budget.used >= count);
        return count;
    }

    pub fn resolve_fee(
        self: *const LedgerTx,
        spent_legacy_total: u64,
        spent_pq_total: u64,
    ) Error!u64 {
        assert(self.version() >= 1);
        const fee = switch (self.*) {
            .legacy => |*l| try resolve_legacy_fee(l, spent_legacy_total, spent_pq_total),
            .v7 => |*v| try v.resolve_fee(spent_legacy_total, spent_pq_total),
        };
        assert(fee <= @as(u64, @intCast(c.max_money)));
        return fee;
    }

    pub fn account_pools(
        self: *const LedgerTx,
        delta: *pools.Delta,
        spent_legacy_total: u64,
        spent_pq_total: u64,
    ) Error!void {
        assert(self.version() >= 1);
        assert(self.version() <= v7.tx_version);
        switch (self.*) {
            .legacy => |*l| {
                if (spent_pq_total != 0) return error.UnsupportedPqSpend;
                if (spent_legacy_total > @as(u64, @intCast(c.max_money))) return error.Money;
                delta.account(l, @intCast(spent_legacy_total));
            },
            .v7 => |*v| try v.account_pools(delta, spent_legacy_total, spent_pq_total),
        }
    }

    pub fn check_coinbase_spend(
        self: *const LedgerTx,
        spent_is_coinbase: bool,
        spent_height: u32,
        block_height: u32,
    ) Error!void {
        assert(self.version() >= 1);
        assert(self.version() <= v7.tx_version);
        switch (self.*) {
            .legacy => |*l| {
                if (!spent_is_coinbase) return;
                if (spent_height == 0 or block_height < spent_height) {
                    return error.ImmatureCoinbase;
                }
                if (block_height - spent_height < coinbase_maturity) {
                    return error.ImmatureCoinbase;
                }
                if (l.output_count != 0) return error.CoinbaseMustShield;
            },
            .v7 => |*v| try v.check_coinbase_spend(spent_is_coinbase, spent_height, block_height),
        }
    }
};

/// Verifies a single parsed legacy transparent input of a v7 transaction.
/// Explicitly rejects PQ inputs (`UnsupportedPqSpend`) and non-v0 sighash (`SighashInfo`).
pub fn verify_v7_legacy_input(
    machine: *script.Workspace,
    tx_v7: *const V7Tx,
    prepared: *const PreparedV7Sighash,
    input: TransparentInput,
    coin: sighash.Coin,
) Error!void {
    assert(tx_v7.view.version == v7.tx_version);
    if (input.kind == .pq) return error.UnsupportedPqSpend;
    if (!input.sighash_is_v0) return error.SighashInfo;
    var chk = try V7LegacyChecker.init_coin(
        tx_v7,
        prepared,
        input.index,
        coin,
        input.sighash_is_v0,
    );
    const passed = script.verify(
        machine,
        input.script_sig,
        coin.script,
        chk.checker(),
        tx_v7.script_options(input.sequence),
    );
    try chk.check_failure();
    try passed;
    assert(chk.failure == null);
}

/// Verifies all legacy transparent inputs of a v7 transaction using ZIP 248 Variant 0
/// (including full S.4b commitment to `pq_spent`). Does NOT execute PQ verification; returns
/// `pq_pending` and the shared `sighash_prefix` for handoff to the PQ worker.
pub fn verify_v7_legacy_scripts(
    machine: *script.Workspace,
    tx_v7: *const V7Tx,
    legacy_coins: []const sighash.Coin,
    pq_spent: []const v7.PqSpent,
) Error!LegacyScriptReport {
    assert(tx_v7.view.version == v7.tx_version);
    if (tx_v7.is_coinbase()) {
        if (legacy_coins.len != 0 or pq_spent.len != 0) return error.SpentOutputMismatch;
    }
    const prepared = try PreparedV7Sighash.init_coins(tx_v7, legacy_coins, pq_spent);
    var iter = try tx_v7.legacy_input_iter();
    var verified: u32 = 0;
    while (try iter.next()) |inp| : (verified += 1) {
        try verify_v7_legacy_input(machine, tx_v7, &prepared, inp, legacy_coins[inp.index]);
    }
    assert(verified == legacy_coins.len);
    assert(verified == tx_v7.view.transparent.input_count);
    return .{
        .legacy_verified = verified,
        .pq_pending = tx_v7.view.transparent.pq_input_count,
        .sighash_prefix = prepared.prefix,
    };
}

/// Complete transparent script verification for v7 when no external PQ verifier is attached.
/// Fails closed with `UnsupportedPqSpend` if the transaction spends any PQ inputs.
pub fn verify_v7_transparent_complete(
    machine: *script.Workspace,
    tx_v7: *const V7Tx,
    legacy_coins: []const sighash.Coin,
    pq_spent: []const v7.PqSpent,
) Error!void {
    assert(tx_v7.view.version == v7.tx_version);
    if (legacy_coins.len != tx_v7.view.transparent.input_count) {
        return error.SpentOutputMismatch;
    }
    if (pq_spent.len != tx_v7.view.transparent.pq_input_count) {
        return error.SpentOutputMismatch;
    }
    if (tx_v7.view.transparent.pq_input_count > 0) return error.UnsupportedPqSpend;
    const report = try verify_v7_legacy_scripts(machine, tx_v7, legacy_coins, pq_spent);
    assert(report.pq_pending == 0);
    assert(report.legacy_verified == legacy_coins.len);
}

/// Version-neutral transparent input verification across v1..v6 and v7.
/// Rejects PQ coins on v1..v6; for v7 verifies legacy scripts with S.4b binding and reports
/// any remaining `pq_pending` inputs for external PQ verification.
pub fn verify_transparent(
    machine: *script.Workspace,
    item: *const LedgerTx,
    active: rules.Epoch,
    legacy_coins: []const sighash.Coin,
    pq_spent: []const v7.PqSpent,
) Error!TransparentCheckOutcome {
    assert(item.version() >= 1);
    if (!active.permits(item.version())) return error.Version;
    switch (item.*) {
        .legacy => |*l| {
            if (pq_spent.len != 0) return error.UnsupportedPqSpend;
            const count = try verify_legacy_tx_scripts(machine, l, active, legacy_coins);
            assert(count == legacy_coins.len);
            return .{ .legacy_verified = count, .pq_pending = 0 };
        },
        .v7 => |*v| {
            if (v.view.branch != active.branch()) return error.Branch;
            const report = try verify_v7_legacy_scripts(machine, v, legacy_coins, pq_spent);
            assert(report.legacy_verified == legacy_coins.len);
            return .{
                .legacy_verified = report.legacy_verified,
                .pq_pending = report.pq_pending,
            };
        },
    }
}

/// Strict version-neutral transparent script verification that fails closed (`UnsupportedPqSpend`)
/// if any PQ inputs require external verification.
pub fn verify_transparent_strict(
    machine: *script.Workspace,
    item: *const LedgerTx,
    active: rules.Epoch,
    legacy_coins: []const sighash.Coin,
    pq_spent: []const v7.PqSpent,
) Error!u32 {
    assert(item.version() >= 1);
    const outcome = try verify_transparent(machine, item, active, legacy_coins, pq_spent);
    if (outcome.pq_pending > 0) return error.UnsupportedPqSpend;
    assert(outcome.pq_pending == 0);
    return outcome.legacy_verified;
}

const LegacyV1To6Checker = struct {
    transaction: *const tx.Tx,
    prepared: *const sighash.Prepared,
    coins: []const sighash.Coin,
    position: u32 = 0,
    cursor: sighash.Cursor = .{},
    failure: ?sighash.Error = null,

    fn check(ctx: *const anyopaque, sig: []const u8, pk: []const u8, code: []const u8) bool {
        const self: *LegacyV1To6Checker = @ptrCast(@alignCast(@constCast(ctx)));
        assert(sig.len <= script.max_element_size);
        assert(pk.len <= script.max_element_size);
        if (sig.len <= 1 or self.failure != null) return false;
        const input = sighash.Input{
            .index = self.position,
            .hash_type = sig[sig.len - 1],
            .script_code = code,
        };
        const hash = self.prepared.compute_with_cursor(
            &self.cursor,
            self.transaction,
            self.coins,
            input,
        ) catch |err| {
            self.failure = err;
            return false;
        };
        assert(self.position < self.coins.len);
        return secp.verify_digest(hash, sig[0 .. sig.len - 1], pk);
    }
};

fn verify_legacy_tx_scripts(
    machine: *script.Workspace,
    t: *const tx.Tx,
    active: rules.Epoch,
    coins: []const sighash.Coin,
) Error!u32 {
    assert(t.version >= 1);
    assert(t.version <= 6);
    if (t.is_coinbase()) {
        if (coins.len != 0) return error.CoinCountMismatch;
        return 0;
    }
    const prepared = try sighash.Prepared.init(t, active.branch(), coins);
    var req = LegacyV1To6Checker{ .transaction = t, .prepared = &prepared, .coins = coins };
    var inputs = try c.Reader.init(t.inputs);
    for (coins, 0..) |coin, n| {
        req.position = @intCast(n);
        const input = try tx.Input.read(&inputs);
        const passed = script.verify(machine, input.script, coin.script, .{
            .ctx = &req,
            .verify = LegacyV1To6Checker.check,
        }, .{ .tx_lock_time = t.lock_time, .input_sequence = input.sequence });
        if (req.failure) |err| return err;
        try passed;
    }
    if (inputs.left() != 0) return error.TrailingData;
    assert(inputs.left() == 0);
    return @intCast(coins.len);
}

fn project_v7_to_tx(view: *const v7.View) tx.Tx {
    assert(view.version == v7.tx_version);
    const out = block_tx.project_v7_to_tx(view);
    assert(out.joinsplits.len == 0);
    return out;
}

fn build_v7_requirements(view: *const v7.View) AuthRequirements {
    assert(view.version == v7.tx_version);
    const cb = view.is_coinbase();
    const s = &view.sapling;
    const o = &view.orchard;
    const iw = &view.ironwood;
    const req = AuthRequirements{
        .version = view.version,
        .branch = view.branch,
        .is_coinbase = cb,
        .legacy_script_checks = if (cb) 0 else view.transparent.input_count,
        .legacy_sighash_all_only = !cb and view.transparent.input_count > 0,
        .pq_script_checks = if (cb) 0 else view.transparent.pq_input_count,
        .requires_external_pq = !cb and view.transparent.pq_input_count > 0,
        .creates_pq_outputs = view.transparent.pq_output_count > 0,
        .sapling_spend_checks = s.spend_count,
        .sapling_output_proofs = s.output_count,
        .sapling_binding_sig = s.present,
        .orchard_action_checks = o.count,
        .orchard_binding_sig = o.present,
        .ironwood_action_checks = iw.count,
        .ironwood_binding_sig = iw.present,
        .per_signature_shielded_sighash = s.present or o.present or iw.present,
        .has_joinsplits = false,
        .coinbase_shielded_recovery = cb and (s.output_count > 0 or o.present or iw.present),
    };
    assert(!req.is_coinbase or (req.legacy_script_checks == 0 and req.pq_script_checks == 0));
    return req;
}

fn build_legacy_requirements(t: *const tx.Tx) AuthRequirements {
    assert(t.version >= 1);
    assert(t.version <= 6);
    const cb = t.is_coinbase();
    const s_any = t.sapling.spend_count + t.sapling.output_count > 0;
    const req = AuthRequirements{
        .version = t.version,
        .branch = t.branch,
        .is_coinbase = cb,
        .legacy_script_checks = if (cb) 0 else t.input_count,
        .legacy_sighash_all_only = false,
        .pq_script_checks = 0,
        .requires_external_pq = false,
        .creates_pq_outputs = false,
        .sapling_spend_checks = t.sapling.spend_count,
        .sapling_output_proofs = t.sapling.output_count,
        .sapling_binding_sig = s_any,
        .orchard_action_checks = t.orchard.count,
        .orchard_binding_sig = t.orchard.count > 0,
        .ironwood_action_checks = t.ironwood.count,
        .ironwood_binding_sig = t.ironwood.count > 0,
        .per_signature_shielded_sighash = false,
        .has_joinsplits = t.joinsplits.len > 0,
        .coinbase_shielded_recovery = cb and
            (t.sapling.output_count > 0 or t.orchard.count > 0 or t.ironwood.count > 0),
    };
    assert(!req.requires_external_pq);
    return req;
}

fn build_v7_input(
    kind: InputKind,
    index: u32,
    eff: *const [40]u8,
    auth: v7.InputAuth,
) TransparentInput {
    assert(eff.len == 40);
    assert(auth.sighash.body.len >= 1);
    return .{
        .kind = kind,
        .index = index,
        .prev = .{
            .hash = eff[0..32].*,
            .index = std.mem.readInt(u32, eff[32..36], .little),
        },
        .sequence = std.mem.readInt(u32, eff[36..40], .little),
        .script_sig = auth.script_sig,
        .sighash_body = auth.sighash.body,
        .sighash_variant = auth.sighash.variant,
        .sighash_is_v0 = auth.sighash.is_v0,
    };
}

fn resolve_legacy_fee(t: *const tx.Tx, spent_legacy: u64, spent_pq: u64) Error!u64 {
    if (spent_pq != 0) return error.UnsupportedPqSpend;
    if (t.is_coinbase()) return error.CoinbaseRule;
    if (t.joinsplits.len != 0) return error.UnsupportedJoinSplit;
    if (spent_legacy > @as(u64, @intCast(c.max_money))) return error.Money;
    var have: i64 = @intCast(spent_legacy);
    var need: i64 = t.output_value;
    for ([_]i64{ t.sapling.balance, t.orchard.balance, t.ironwood.balance }) |bal| {
        if (bal >= 0) have += bal else need -= bal;
        if (have > c.max_money or need > c.max_money) return error.Money;
    }
    if (have < need) return error.InsufficientValue;
    const paid: u64 = @intCast(have - need);
    assert(paid <= @as(u64, @intCast(c.max_money)));
    assert(have >= need);
    return paid;
}

fn coin_to_legacy_spent(coin: sighash.Coin) Error!v7.LegacySpent {
    if (coin.value < 0 or coin.value > c.max_money) return error.InvalidCoinValue;
    const amount: u64 = @intCast(coin.value);
    assert(amount <= @as(u64, @intCast(c.max_money)));
    assert(coin.value >= 0);
    return .{ .amount = amount, .script_pubkey = coin.script };
}

fn hash_coin_amounts(coins: []const sighash.Coin) Error!c.Hash {
    var hasher = c.hash_init("ZTxTrAmountsHash".*);
    for (coins) |coin| {
        if (coin.value < 0 or coin.value > c.max_money) return error.InvalidCoinValue;
        var raw: [8]u8 = undefined;
        std.mem.writeInt(i64, &raw, coin.value, .little);
        hasher.update(&raw);
    }
    assert(hasher.t + hasher.buf_len == coins.len * 8);
    var out: c.Hash = undefined;
    hasher.final(&out);
    assert(out.len == 32);
    return out;
}

fn hash_coin_scripts(coins: []const sighash.Coin) c.Hash {
    var hasher = c.hash_init("ZTxTrScriptsHash".*);
    for (coins) |coin| {
        var buf: [9]u8 = undefined;
        var writer: c.Writer = .{ .bytes = &buf };
        writer.compact(coin.script.len) catch unreachable;
        hasher.update(writer.written());
        hasher.update(coin.script);
    }
    assert(hasher.buf_len <= c.Blake.block_length);
    var out: c.Hash = undefined;
    hasher.final(&out);
    assert(out.len == 32);
    return out;
}

fn action_bundle_for_pool(view: *const v7.View, pool: v7.ShieldedPool) Error!*const v7.Actions {
    assert(view.version == v7.tx_version);
    const bundle: *const v7.Actions = switch (pool) {
        .orchard => &view.orchard,
        .ironwood => &view.ironwood,
        .sapling => return error.IndexOutOfRange,
    };
    if (!bundle.present) return error.IndexOutOfRange;
    assert(bundle.count > 0);
    return bundle;
}

fn slice_v0_shielded_sig(raw: []const u8, index: u32, count: u32) Error!*const [64]u8 {
    if (index >= count) return error.IndexOutOfRange;
    const expected: usize = @as(usize, count) * shielded_v0_sig_stride;
    if (raw.len != expected) return error.SighashInfo;
    const base: usize = @as(usize, index) * shielded_v0_sig_stride;
    if (!std.mem.eql(u8, raw[base..][0..2], &v0_sighash_tag)) return error.SighashInfo;
    const sig = raw[base + 2 ..][0..64];
    assert(sig.len == 64);
    assert(base + shielded_v0_sig_stride <= raw.len);
    return sig;
}

comptime {
    assert(@sizeOf(V7Tx) <= 2048);
    assert(@sizeOf(LedgerTx) <= 2048);
    assert(@sizeOf(PreparedV7Sighash) <= 512);
    assert(@sizeOf(V7LegacyChecker) <= 256);
    assert(@sizeOf(AuthRequirements) <= 96);
    assert(coinbase_maturity == 100);
    assert(sapling_proof_len == 192);
    assert(shielded_v0_sig_stride == 2 + 64);
    assert(v0_sighash_tag[0] == 0x01);
    assert(v0_sighash_tag[1] == v7.sighash_variant_0);
}

// ---------------------------------------------------------------------------
// Tests (including real `fixtures/nu7.zref` mainnet replay and official v7 vectors)
// ---------------------------------------------------------------------------

const testing = std.testing;
const Secp256k1 = std.crypto.ecc.Secp256k1;

fn test_raw_hash(hex: *const [64]u8) c.Hash {
    var out: c.Hash = undefined;
    const res = std.fmt.hexToBytes(&out, hex) catch unreachable;
    assert(res.len == 32);
    assert(hex.len == 64);
    return out;
}

fn test_hex_bytes(buf: []u8, hex: []const u8) []const u8 {
    assert(hex.len % 2 == 0);
    assert(buf.len >= hex.len / 2);
    return std.fmt.hexToBytes(buf[0 .. hex.len / 2], hex) catch unreachable;
}

/// Deterministic test-only secp256k1 ECDSA signing over a 32-byte digest with DER encoding.
/// Core code never owns private keys; used exclusively to test real script.verify callbacks.
fn test_sign_der(
    out: *[73]u8,
    digest_bytes: [32]u8,
    sk_u64: u64,
    nonce_u64: u64,
    hash_type: u8,
) []const u8 {
    assert(sk_u64 > 0);
    assert(nonce_u64 > 0);
    var sk_le: [32]u8 = @splat(0);
    var k_le: [32]u8 = @splat(0);
    std.mem.writeInt(u64, sk_le[0..8], sk_u64, .little);
    std.mem.writeInt(u64, k_le[0..8], nonce_u64, .little);
    const sk = Secp256k1.scalar.Scalar.fromBytes(sk_le, .little) catch unreachable;
    const k = Secp256k1.scalar.Scalar.fromBytes(k_le, .little) catch unreachable;
    const z_int = std.mem.readInt(u256, &digest_bytes, .big);
    const z_mod = if (z_int >= Secp256k1.scalar.field_order)
        z_int - Secp256k1.scalar.field_order
    else
        z_int;
    var z_be: [32]u8 = undefined;
    std.mem.writeInt(u256, &z_be, z_mod, .big);
    const z = Secp256k1.scalar.Scalar.fromBytes(z_be, .big) catch unreachable;

    const r_point = secp_fixture.point(k.toBytes(.little), .little);
    const r_x = r_point.affineCoordinates().x.toBytes(.big);
    const r_int = std.mem.readInt(u256, &r_x, .big);
    const r_mod = if (r_int >= Secp256k1.scalar.field_order)
        r_int - Secp256k1.scalar.field_order
    else
        r_int;
    var r_be: [32]u8 = undefined;
    std.mem.writeInt(u256, &r_be, r_mod, .big);
    const r = Secp256k1.scalar.Scalar.fromBytes(r_be, .big) catch unreachable;
    const s = k.invert().mul(z.add(r.mul(sk)));
    assert(!r.isZero());
    assert(!s.isZero());

    const der_len = test_encode_der(out, r.toBytes(.big), s.toBytes(.big));
    out[der_len] = hash_type;
    assert(der_len + 1 <= out.len);
    return out[0 .. der_len + 1];
}

fn test_encode_der(out: *[73]u8, r_be: [32]u8, s_be: [32]u8) usize {
    var r_buf: [33]u8 = undefined;
    var s_buf: [33]u8 = undefined;
    const r_slice = test_der_int(&r_buf, r_be);
    const s_slice = test_der_int(&s_buf, s_be);
    const body_len = 2 + r_slice.len + 2 + s_slice.len;
    assert(body_len <= 70);
    out[0] = 0x30;
    out[1] = @intCast(body_len);
    out[2] = 0x02;
    out[3] = @intCast(r_slice.len);
    @memcpy(out[4..][0..r_slice.len], r_slice);
    const sp = 4 + r_slice.len;
    out[sp] = 0x02;
    out[sp + 1] = @intCast(s_slice.len);
    @memcpy(out[sp + 2 ..][0..s_slice.len], s_slice);
    assert(sp + 2 + s_slice.len == 2 + body_len);
    return 2 + body_len;
}

fn test_der_int(dst: *[33]u8, raw: [32]u8) []const u8 {
    var first: usize = 0;
    while (first < 31 and raw[first] == 0) : (first += 1) {}
    const slice = raw[first..];
    assert(slice.len >= 1);
    if ((slice[0] & 0x80) != 0) {
        dst[0] = 0x00;
        @memcpy(dst[1 .. 1 + slice.len], slice);
        return dst[0 .. 1 + slice.len];
    }
    @memcpy(dst[0..slice.len], slice);
    return dst[0..slice.len];
}

fn test_pubkey_compressed(sk_u64: u64) [33]u8 {
    assert(sk_u64 > 0);
    var sk_le: [32]u8 = @splat(0);
    std.mem.writeInt(u64, sk_le[0..8], sk_u64, .little);
    const pt = secp_fixture.point(sk_le, .little);
    const comp = pt.toCompressedSec1();
    assert(comp[0] == 0x02 or comp[0] == 0x03);
    return comp;
}

fn test_p2pkh_lock(pubkey: *const [33]u8) [25]u8 {
    const h = secp.hash160(pubkey);
    var out: [25]u8 = undefined;
    out[0] = script.Op.dup;
    out[1] = script.Op.hash160;
    out[2] = 20;
    @memcpy(out[3..23], &h);
    out[23] = script.Op.equalverify;
    out[24] = script.Op.checksig;
    assert(out[2] == 20);
    assert(out[24] == script.Op.checksig);
    return out;
}

fn test_p2sh_lock(redeem: []const u8) [23]u8 {
    const h = secp.hash160(redeem);
    var out: [23]u8 = undefined;
    out[0] = script.Op.hash160;
    out[1] = 20;
    @memcpy(out[2..22], &h);
    out[22] = script.Op.equal;
    assert(script.is_p2sh(&out));
    assert(out[22] == script.Op.equal);
    return out;
}

fn test_push_bytes(w: *c.Writer, data: []const u8) void {
    assert(data.len <= 255);
    if (data.len <= 75) {
        w.int(u8, @intCast(data.len)) catch unreachable;
    } else {
        w.int(u8, script.Op.pushdata1) catch unreachable;
        w.int(u8, @intCast(data.len)) catch unreachable;
    }
    w.put(data) catch unreachable;
    assert(w.pos <= w.bytes.len);
}

const TestV7Spec = struct {
    expiry: u32 = 5_000_000,
    lock_time: u32 = 0,
    t_delta: i64 = 10_000,
    fee: i64 = -10_000,
    legacy_seqs: []const u32,
    legacy_sigs: []const []const u8,
    legacy_sighash_tag: []const u8 = &v0_sighash_tag,
    out_value: i64 = 90_000,
    out_script: []const u8 = "\x51",
    pq_input_count: u32 = 0,
    pq_out_value: u64 = 0,
};

fn test_build_v7_effects(buf: []u8, spec: TestV7Spec) []const u8 {
    assert(spec.legacy_seqs.len == spec.legacy_sigs.len);
    var ew: c.Writer = .{ .bytes = buf };
    ew.compact(spec.legacy_seqs.len) catch unreachable;
    for (spec.legacy_seqs, 0..) |seq, i| {
        var prev_h: c.Hash = @splat(@intCast(0x20 + i));
        prev_h[0] = 0xa1;
        ew.put(&prev_h) catch unreachable;
        ew.int(u32, @intCast(i)) catch unreachable;
        ew.int(u32, seq) catch unreachable;
    }
    const has_out = spec.out_value > 0;
    ew.compact(if (has_out) 1 else 0) catch unreachable;
    if (has_out) {
        ew.int(i64, spec.out_value) catch unreachable;
        ew.compact(spec.out_script.len) catch unreachable;
        ew.put(spec.out_script) catch unreachable;
    }
    ew.compact(spec.pq_input_count) catch unreachable;
    for (0..spec.pq_input_count) |j| {
        var pq_h: c.Hash = @splat(@intCast(0x60 + j));
        pq_h[0] = 0xb2;
        ew.put(&pq_h) catch unreachable;
        ew.int(u32, @intCast(j + 10)) catch unreachable;
        ew.int(u32, 0xffff_ffff) catch unreachable;
    }
    const has_pq_out = spec.pq_out_value > 0;
    ew.compact(if (has_pq_out) 1 else 0) catch unreachable;
    if (has_pq_out) {
        ew.int(u64, spec.pq_out_value) catch unreachable;
        ew.int(u8, v7.pq_format_0) catch unreachable;
        ew.int(u8, v7.pq_scheme_bonsai) catch unreachable;
        const comm: c.Hash = @splat(0x77);
        ew.put(&comm) catch unreachable;
    }
    if (spec.legacy_seqs.len + spec.pq_input_count > 0) {
        ew.int(u32, spec.lock_time) catch unreachable;
    }
    assert(ew.written().len >= 4);
    return ew.written();
}

fn test_build_v7_auth(buf: []u8, spec: TestV7Spec) []const u8 {
    assert(spec.legacy_seqs.len == spec.legacy_sigs.len);
    var aw: c.Writer = .{ .bytes = buf };
    for (spec.legacy_sigs) |sig_script| {
        aw.put(spec.legacy_sighash_tag) catch unreachable;
        aw.compact(sig_script.len) catch unreachable;
        aw.put(sig_script) catch unreachable;
    }
    for (0..spec.pq_input_count) |_| {
        aw.put(&v0_sighash_tag) catch unreachable;
        aw.compact(2) catch unreachable;
        aw.put("\x01\x51") catch unreachable;
    }
    assert(aw.written().len <= buf.len);
    return aw.written();
}

fn test_build_v7_tx(buf: []u8, spec: TestV7Spec) []const u8 {
    assert(spec.legacy_seqs.len == spec.legacy_sigs.len);
    var eff_buf: [1024]u8 = undefined;
    const eff = test_build_v7_effects(&eff_buf, spec);
    var auth_buf: [1024]u8 = undefined;
    const auth = test_build_v7_auth(&auth_buf, spec);

    var w: c.Writer = .{ .bytes = buf };
    w.int(u32, v7.header_word) catch unreachable;
    w.int(u32, v7.version_group_id) catch unreachable;
    w.int(u32, v7.nu8_branch_id) catch unreachable;
    w.int(u32, spec.expiry) catch unreachable;
    const d_count: u64 = @as(u64, @intFromBool(spec.t_delta != 0)) +
        @as(u64, @intFromBool(spec.fee != 0));
    w.compact(d_count) catch unreachable;
    if (spec.t_delta != 0) {
        w.put(&[_]u8{ 0, 0 }) catch unreachable;
        w.int(i64, spec.t_delta) catch unreachable;
    }
    if (spec.fee != 0) {
        w.put(&[_]u8{ 5, 0 }) catch unreachable;
        w.int(i64, spec.fee) catch unreachable;
    }
    w.compact(1) catch unreachable;
    w.put(&[_]u8{ 0, 0 }) catch unreachable;
    w.compact(eff.len) catch unreachable;
    w.put(eff) catch unreachable;
    const has_auth = spec.legacy_seqs.len + spec.pq_input_count > 0;
    w.compact(if (has_auth) 1 else 0) catch unreachable;
    if (has_auth) {
        w.put(&[_]u8{ 0, 0 }) catch unreachable;
        w.compact(auth.len) catch unreachable;
        w.put(auth) catch unreachable;
    }
    assert(w.written().len >= v7.header_len);
    return w.written();
}

test "official typed v7 vectors bridge zero-copy to LedgerTx, AuthRequirements, and sighashes" {
    const Case = struct {
        bytes: []const u8,
        txid: *const [64]u8,
        auth: *const [64]u8,
        coinbase: bool,
        leg_in: u32,
        leg_out: u32,
        sap_spends: u32,
        sap_outs: u32,
        orch: u32,
        iron: u32,
    };
    const cases = [_]Case{
        .{
            .bytes = @embedFile("../../testdata/v7/v7-vec-0.bin"),
            .txid = "25ee0e74580b4ed2137976abceec4499b05f603d17c3669894f40f477565cc05",
            .auth = "68c31a4d61fdbbbb23acef12ac3c6eb95fd49de9ff628d4333084bda73fe7e30",
            .coinbase = false,
            .leg_in = 2,
            .leg_out = 2,
            .sap_spends = 2,
            .sap_outs = 2,
            .orch = 2,
            .iron = 2,
        },
        .{
            .bytes = @embedFile("../../testdata/v7/v7-vec-1.bin"),
            .txid = "637ddaf4b7d5ad788187cf0c057d8bf8f41ee629c925941c97deb35f266d4892",
            .auth = "0f968d61ff4c9d5931e9cfdac5e841aafbd17f5350e38c21f83939ed44440c4d",
            .coinbase = false,
            .leg_in = 3,
            .leg_out = 0,
            .sap_spends = 0,
            .sap_outs = 0,
            .orch = 0,
            .iron = 2,
        },
        .{
            .bytes = @embedFile("../../testdata/v7/v7-vec-2.bin"),
            .txid = "584e00ab0ab7c747674f0b6f0c0dfdd403b2da2481ea94bd1f7cfa7af033c51a",
            .auth = "2a5ae1e9d88ae7ba0d105bc14731b5818e451f08a901ddbeef756ab6026a332c",
            .coinbase = false,
            .leg_in = 0,
            .leg_out = 2,
            .sap_spends = 2,
            .sap_outs = 0,
            .orch = 0,
            .iron = 0,
        },
        .{
            .bytes = @embedFile("../../testdata/v7/v7-vec-3.bin"),
            .txid = "d59fa86d8027c9cf0fdef94efba13d0143a544aa9cb42bc31e4635317d1641b5",
            .auth = "1cf86bc7b5abbf6c44c9cc77d5f7f280938ddec0668805f415bb07e3f184b536",
            .coinbase = true,
            .leg_in = 0,
            .leg_out = 2,
            .sap_spends = 0,
            .sap_outs = 0,
            .orch = 0,
            .iron = 2,
        },
        .{
            .bytes = @embedFile("../../testdata/v7/v7-vec-4.bin"),
            .txid = "3e3161920559d92d85435638e7b8e86bbe256022678f0dc63c6021fcdf385d08",
            .auth = "a5891b683e8e0a1d1ace1b32fda78f7e99d343d5fe9f26cb8489fbe18a0e2291",
            .coinbase = true,
            .leg_in = 0,
            .leg_out = 1,
            .sap_spends = 0,
            .sap_outs = 0,
            .orch = 0,
            .iron = 0,
        },
        .{
            .bytes = @embedFile("../../testdata/v7/v7-vec-5.bin"),
            .txid = "a091ed255c2a01b03fa467e4e9fe9cb87bf4668721a810beddeeea1e98e53406",
            .auth = "43be9eac16d13fdc1fe60eb0128a95a46329c0226357df14bbff93dd6849b4b1",
            .coinbase = false,
            .leg_in = 2,
            .leg_out = 1,
            .sap_spends = 0,
            .sap_outs = 0,
            .orch = 0,
            .iron = 0,
        },
    };

    for (cases) |tc| {
        const ltx = try LedgerTx.decode(tc.bytes);
        try testing.expectEqual(v7.tx_version, ltx.version());
        try testing.expectEqual(tc.coinbase, ltx.is_coinbase());
        try testing.expectEqual(test_raw_hash(tc.txid), ltx.ids().txid);
        try testing.expectEqual(test_raw_hash(tc.auth), ltx.ids().auth);
        try testing.expectEqual(tc.leg_in, ltx.legacy_input_count());
        try testing.expectEqual(tc.leg_out, ltx.legacy_output_count());
        // Zero-copy `tx.Tx` projection check: same raw pointer, inputs/auth intentionally empty.
        const std_tx = ltx.standard_tx();
        try testing.expectEqual(tc.bytes.ptr, std_tx.raw.ptr);
        try testing.expectEqual(@as(u32, 0), std_tx.input_count);
        try testing.expectEqual(@as(usize, 0), std_tx.inputs.len);
        try testing.expectEqual(@as(usize, 0), std_tx.sapling.auth.len);
        try testing.expectEqual(@as(usize, 0), std_tx.orchard.auth.len);
        try testing.expectEqual(@as(usize, 0), std_tx.ironwood.auth.len);
        try testing.expectEqual(tc.sap_spends, std_tx.sapling.spend_count);
        try testing.expectEqual(tc.sap_outs, std_tx.sapling.output_count);
        try testing.expectEqual(tc.orch, std_tx.orchard.count);
        try testing.expectEqual(tc.iron, std_tx.ironwood.count);
        if (tc.sap_spends > 0) {
            try testing.expectEqual(ltx.v7.view.sapling.spends.ptr, std_tx.sapling.spends.ptr);
        }
        if (tc.orch > 0) {
            try testing.expectEqual(ltx.v7.view.orchard.items.ptr, std_tx.orchard.items.ptr);
            try testing.expectEqual(ltx.v7.view.orchard.proof.ptr, std_tx.orchard.proof.ptr);
        }
        if (tc.iron > 0) {
            try testing.expectEqual(ltx.v7.view.ironwood.items.ptr, std_tx.ironwood.items.ptr);
        }

        const req = ltx.requirements();
        try testing.expectEqual(tc.leg_in, req.legacy_script_checks);
        try testing.expectEqual(tc.leg_in > 0, req.legacy_sighash_all_only);
        try testing.expect(!req.requires_external_pq);
        try testing.expectEqual(
            tc.sap_spends + tc.sap_outs + tc.orch + tc.iron > 0,
            req.per_signature_shielded_sighash,
        );

        // Input and output iterators must match exact counts.
        var in_iter = try ltx.input_iter();
        var in_seen: u32 = 0;
        while (try in_iter.next()) |inp| : (in_seen += 1) {
            try testing.expectEqual(InputKind.legacy, inp.kind);
            try testing.expectEqual(in_seen, inp.index);
            try testing.expect(inp.sighash_is_v0);
        }
        try testing.expectEqual(tc.leg_in, in_seen);

        var out_iter = try ltx.output_iter();
        var out_seen: u32 = 0;
        var out_sum: u64 = 0;
        while (try out_iter.next()) |out| : (out_seen += 1) {
            try testing.expectEqual(OutputKind.legacy, out.kind);
            try testing.expectEqual(out_seen, out.outpoint_index);
            out_sum += out.value;
        }
        try testing.expectEqual(tc.leg_out, out_seen);
        try testing.expectEqual(ltx.total_output_value(), out_sum);

        // Envelope round-trip bridge produces identical ids.
        const env = try v7.decode_envelope(tc.bytes);
        const from_env = try LedgerTx.from_v7_envelope(env);
        try testing.expectEqual(ltx.ids(), from_env.ids());
    }
}

test "v7-vec-0 shielded per-signature extraction and init_coins vs init_legacy_spent parity" {
    const raw = @embedFile("../../testdata/v7/v7-vec-0.bin");
    const v7_tx = try V7Tx.decode(raw);
    var sb0: [32]u8 = undefined;
    var sb1: [32]u8 = undefined;
    const s0 = test_hex_bytes(&sb0, "76a9141c1d1e1f202122232425262728292a2b2c2d2e2f88ac");
    const s1 = test_hex_bytes(&sb1, "a9143b3c3d3e3f404142434445464748494a4b4c4d4e87");
    const spent = [_]v7.LegacySpent{
        .{ .amount = 2_000_000, .script_pubkey = s0 },
        .{ .amount = 500_000, .script_pubkey = s1 },
    };
    const coins = [_]sighash.Coin{
        .{ .value = 2_000_000, .script = s0 },
        .{ .value = 500_000, .script = s1 },
    };
    const p_spent = try PreparedV7Sighash.init_legacy_spent(&v7_tx, &spent, &.{});
    const p_coins = try PreparedV7Sighash.init_coins(&v7_tx, &coins, &.{});
    try testing.expectEqual(p_spent.prefix.amounts_digest, p_coins.prefix.amounts_digest);
    try testing.expectEqual(p_spent.prefix.scripts_digest, p_coins.prefix.scripts_digest);
    try testing.expectEqual(p_spent.prefix.pq_spent_digest, p_coins.prefix.pq_spent_digest);

    // Verify extracted shielded signatures carry pinned ZIP 248 Variant 0 digests.
    const sap0 = try v7_tx.sapling_spend_auth(&p_coins, 0);
    try testing.expect(sap0.sighash_is_v0);
    try testing.expectEqual(
        test_raw_hash("10be8451ee99b189e21886c5a12a5a2b1c0c4dc78e806bae7f60a7ed2402a5fd"),
        sap0.digest,
    );
    const sap_bind = try v7_tx.sapling_binding_auth(&p_coins);
    try testing.expectEqual(
        test_raw_hash("956ff44357841a40d18b076e76e98456a8a0ba5406c519bf0b007b19c73fa164"),
        sap_bind.digest,
    );
    const orc1 = try v7_tx.action_spend_auth(&p_coins, .orchard, 1);
    try testing.expectEqual(
        test_raw_hash("1e35b61f71ac333402a2701add1534cc1113783f57a262eb58a67e5c3e56207b"),
        orc1.digest,
    );
    const iw_bind = try v7_tx.action_binding_auth(&p_coins, .ironwood);
    try testing.expectEqual(
        test_raw_hash("a443e083c22133ebf774aca0b5f6bb3eac2e1fdbc262ed2cb7edc736b6adf6ab"),
        iw_bind.digest,
    );
    const sp0 = try v7_tx.sapling_spend_proof(0);
    const op1 = try v7_tx.sapling_output_proof(1);
    try testing.expectEqual(@as(usize, 192), sp0.len);
    try testing.expectEqual(@as(usize, 192), op1.len);
    try testing.expectError(error.IndexOutOfRange, v7_tx.sapling_spend_proof(2));
    try testing.expectError(error.IndexOutOfRange, v7_tx.action_spend_auth(&p_coins, .sapling, 0));

    // Verify `rules.Budget.charge` works zero-copy via `LedgerTx.charge_shielded_budget`.
    const ltx = LedgerTx.from_v7(v7_tx);
    var budget = rules.Budget{};
    try ltx.charge_shielded_budget(&budget, .nu8);
    try testing.expectEqual(@as(u32, 4), budget.sapling);
    try testing.expectEqual(@as(u32, 2), budget.orchard);
    try testing.expectEqual(@as(u32, 2), budget.ironwood);

    // Fee reconciliation and pool accounting against spent coin total (2_500_000).
    const fee = try ltx.resolve_fee(2_500_000, 0);
    try testing.expectEqual(@as(u64, @intCast(-v7_tx.view.fee)), fee);
    try testing.expectError(error.TransparentValueMismatch, ltx.resolve_fee(2_500_001, 0));
    var delta = pools.Delta{};
    try ltx.account_pools(&delta, 2_500_000, 0);
    try testing.expectEqual(-@as(i128, v7_tx.view.deltas.transparent), delta.amounts[0]);
    try testing.expectEqual(-@as(i128, v7_tx.view.deltas.sapling), delta.amounts[2]);
    try testing.expectEqual(-@as(i128, v7_tx.view.deltas.orchard), delta.amounts[3]);
    try testing.expectEqual(-@as(i128, v7_tx.view.deltas.ironwood), delta.amounts[4]);
}

test "official envelope failure vectors are rejected fail-closed by V7Tx and LedgerTx" {
    const EnvCase = struct { bytes: []const u8, err: Error };
    const cases = [_]EnvCase{
        .{ .bytes = @embedFile("../../testdata/v7/v7-env-0.bin"), .err = error.MissingAuth },
        .{ .bytes = @embedFile("../../testdata/v7/v7-env-1.bin"), .err = error.MissingAuth },
        .{ .bytes = @embedFile("../../testdata/v7/v7-env-2.bin"), .err = error.SighashInfo },
        .{ .bytes = @embedFile("../../testdata/v7/v7-env-3.bin"), .err = error.SighashInfo },
        .{ .bytes = @embedFile("../../testdata/v7/v7-env-4.bin"), .err = error.SighashInfo },
        .{ .bytes = @embedFile("../../testdata/v7/v7-env-5.bin"), .err = error.Branch },
    };
    for (cases) |tc| {
        try testing.expectError(tc.err, V7Tx.decode(tc.bytes));
        try testing.expectError(tc.err, LedgerTx.decode(tc.bytes));
        const env = try v7.decode_envelope(tc.bytes);
        try testing.expectError(tc.err, V7Tx.from_envelope(env));
    }

    // Unknown/opaque bundle type 253 must fail closed with UnregisteredBundle.
    var opaque_buf: [128]u8 = undefined;
    const opaque_hex =
        "0700008020a387879230e1420000000001fdfd0000010000000000000001fdfd000003aabbcc00";
    const opaque_bytes = test_hex_bytes(&opaque_buf, opaque_hex);
    try testing.expectError(error.UnregisteredBundle, LedgerTx.decode(opaque_bytes));
}

test "official PQ mixed vector: shared outpoints, PQ handoff digests, and fail-closed rejection" {
    // Official zcash_primitives (MIT OR Apache-2.0) ZIP 273 mixed legacy+PQ v7 test vector.
    const pq_mixed_hex =
        "0700008020a387879230e14264000000020000e803000000000000050018fcffffffffffff010000" ++
        "e801010101010101010101010101010101010101010101010101010101010101010100000000ffff" ++
        "ffff022c010000000000000152c80000000000000001530202020202020202020202020202020202" ++
        "0202020202020202020202020202020205000000feffffff03030303030303030303030303030303" ++
        "03030303030303030303030303030303010000000000000002900100000000000000011111111111" ++
        "11111111111111111111111111111111111111111111111111111158020000000000000001222222" ++
        "2222222222222222222222222222222222222222222222222222222222b6c62d0001000011010001" ++
        "5101000502aabb01510100020151";
    var raw_buf: [512]u8 = undefined;
    const raw = test_hex_bytes(&raw_buf, pq_mixed_hex);
    const ltx = try LedgerTx.decode(raw);
    const v7_tx = &ltx.v7;

    try testing.expectEqual(@as(u32, 1), ltx.legacy_input_count());
    try testing.expectEqual(@as(u32, 2), ltx.pq_input_count());
    try testing.expectEqual(@as(u32, 3), ltx.total_input_count());
    try testing.expectEqual(@as(u32, 2), ltx.legacy_output_count());
    try testing.expectEqual(@as(u32, 2), ltx.pq_output_count());
    try testing.expectEqual(@as(u32, 4), ltx.total_output_count());
    try testing.expect(ltx.requirements().requires_external_pq);
    try testing.expect(ltx.requirements().creates_pq_outputs);
    try testing.expectEqual(@as(u32, 2), ltx.requirements().pq_script_checks);

    // Shared outpoint index ordering: legacy outputs 0, 1; PQ outputs 2, 3.
    var out_iter = try ltx.output_iter();
    const o0 = (try out_iter.next()).?;
    const o1 = (try out_iter.next()).?;
    const o2 = (try out_iter.next()).?;
    const o3 = (try out_iter.next()).?;
    try testing.expectEqual(@as(?TransparentOutput, null), try out_iter.next());
    try testing.expectEqual(OutputKind.legacy, o0.kind);
    try testing.expectEqual(@as(u32, 0), o0.outpoint_index);
    try testing.expectEqual(OutputKind.legacy, o1.kind);
    try testing.expectEqual(@as(u32, 1), o1.outpoint_index);
    try testing.expectEqual(OutputKind.pq, o2.kind);
    try testing.expectEqual(@as(u32, 2), o2.outpoint_index);
    try testing.expectEqual(@as(u64, 400), o2.value);
    try testing.expectEqual(OutputKind.pq, o3.kind);
    try testing.expectEqual(@as(u32, 3), o3.outpoint_index);
    try testing.expectEqual(@as(u64, 600), o3.value);

    // Input iterator yields 1 legacy then 2 PQ inputs with accurate scripts.
    var in_iter = try ltx.input_iter();
    const in0 = (try in_iter.next()).?;
    const in1 = (try in_iter.next()).?;
    const in2 = (try in_iter.next()).?;
    try testing.expectEqual(@as(?TransparentInput, null), try in_iter.next());
    try testing.expectEqual(InputKind.legacy, in0.kind);
    try testing.expectEqual(InputKind.pq, in1.kind);
    try testing.expectEqual(InputKind.pq, in2.kind);

    const leg_coins = [_]sighash.Coin{.{ .value = 1_000, .script = "\x51" }};
    const pq_spent = [_]v7.PqSpent{
        .{ .value = 700, .format = 0, .scheme = 1, .commitment = @splat(0x33) },
        .{ .value = 800, .format = 0, .scheme = 1, .commitment = @splat(0x44) },
    };
    // Fee & transparent delta reconciliation across legacy (1000) + PQ (1500) = 2500 spent;
    // outputs legacy (500) + PQ (1000) = 1500 -> transparent delta = +1000, fee = 1000.
    try testing.expectEqual(@as(u64, 1_000), try ltx.resolve_fee(1_000, 1_500));
    try testing.expectError(error.TransparentValueMismatch, ltx.resolve_fee(1_000, 1_499));

    const machine = try testing.allocator.create(script.Workspace);
    defer testing.allocator.destroy(machine);
    // Legacy script (`\x51` / OP_1) succeeds with S.4b commitment and reports 2 pending PQ inputs.
    const report = try verify_v7_legacy_scripts(machine, v7_tx, &leg_coins, &pq_spent);
    try testing.expectEqual(@as(u32, 1), report.legacy_verified);
    try testing.expectEqual(@as(u32, 2), report.pq_pending);

    // Complete / strict verification MUST fail closed on PQ inputs!
    try testing.expectError(
        error.UnsupportedPqSpend,
        verify_v7_transparent_complete(machine, v7_tx, &leg_coins, &pq_spent),
    );
    try testing.expectError(
        error.UnsupportedPqSpend,
        verify_transparent_strict(machine, &ltx, .nu8, &leg_coins, &pq_spent),
    );

    // PQ input passed to legacy verifier MUST fail closed!
    const prepared = try PreparedV7Sighash.init_coins(v7_tx, &leg_coins, &pq_spent);
    try testing.expectError(
        error.UnsupportedPqSpend,
        verify_v7_legacy_input(machine, v7_tx, &prepared, in1, leg_coins[0]),
    );

    // PQ spend handoff iterator computes exact pinned ZIP 248 / ZIP 273 PQ sighashes.
    var pq_iter = try v7_tx.prepare_pq_spends(&prepared, &pq_spent);
    const req0 = (try pq_iter.next()).?;
    const req1 = (try pq_iter.next()).?;
    try testing.expectEqual(@as(?PqSpendRequest, null), try pq_iter.next());
    try testing.expectEqual(@as(u32, 0), req0.pq_index);
    try testing.expectEqual(@as(u32, 1), req1.pq_index);
    try testing.expectEqual(
        test_raw_hash("dfdd516ebb5ba20974386d83d6b84e5603fa23bfe210b35f7be8f6c60f8199f5"),
        req0.sighash,
    );
    try testing.expectEqual(
        test_raw_hash("ab64982c494267017f4cc453fae6f16875156e2ad0c5e9c5bc952f9dce8f5bb1"),
        req1.sighash,
    );
    // Coinbase spend shielding rule forbids PQ outputs as well as legacy outputs.
    try testing.expectError(
        error.CoinbaseMustShield,
        ltx.check_coinbase_spend(true, 100, 250),
    );
    try testing.expectError(
        error.ImmatureCoinbase,
        ltx.check_coinbase_spend(true, 100, 199),
    );
}

test "ephemeral v7 legacy callback: real ECDSA P2PKH, P2SH 2-of-2, S.4b binding, and OP_NOT trap" {
    const machine = try testing.allocator.create(script.Workspace);
    defer testing.allocator.destroy(machine);

    const pk1 = test_pubkey_compressed(0x1111_2222_3333_4444);
    const pk2 = test_pubkey_compressed(0x5555_6666_7777_8888);
    const p2pkh_spk = test_p2pkh_lock(&pk1);

    // Build P2SH 2-of-2 multisig redeem script: OP_2 <pk1> <pk2> OP_2 OP_CHECKMULTISIG.
    var redeem_buf: [128]u8 = undefined;
    var rw: c.Writer = .{ .bytes = &redeem_buf };
    rw.int(u8, script.Op.one + 1) catch unreachable;
    test_push_bytes(&rw, &pk1);
    test_push_bytes(&rw, &pk2);
    rw.int(u8, script.Op.one + 1) catch unreachable;
    rw.int(u8, script.Op.checkmultisig) catch unreachable;
    const redeem = rw.written();
    const p2sh_spk = test_p2sh_lock(redeem);

    // Draft v7 tx with 2 legacy inputs (P2PKH + P2SH) and 1 PQ input to prove S.4b binding.
    const leg_coins = [_]sighash.Coin{
        .{ .value = 60_000, .script = &p2pkh_spk },
        .{ .value = 40_000, .script = &p2sh_spk },
    };
    const pq_spent = [_]v7.PqSpent{
        .{ .value = 50_000, .format = 0, .scheme = 1, .commitment = @splat(0xaa) },
    };
    const seqs = [_]u32{ 0xffff_fffe, 0xffff_fffe };
    const placeholder_sigs = [_][]const u8{ "\x00", "\x00" };
    var draft_buf: [2048]u8 = undefined;
    const draft_bytes = test_build_v7_tx(&draft_buf, .{
        .lock_time = 4_800_000,
        .t_delta = 10_000,
        .fee = -10_000,
        .legacy_seqs = &seqs,
        .legacy_sigs = &placeholder_sigs,
        .out_value = 90_000,
        .pq_input_count = 1,
        .pq_out_value = 50_000,
    });
    const draft_tx = try V7Tx.decode(draft_bytes);
    const draft_prep = try PreparedV7Sighash.init_coins(&draft_tx, &leg_coins, &pq_spent);
    const d0 = try draft_prep.legacy_digest(
        &draft_tx,
        0,
        v7.sighash_all,
        .{ .amount = 60_000, .script_pubkey = &p2pkh_spk },
    );
    const d1 = try draft_prep.legacy_digest(
        &draft_tx,
        1,
        v7.sighash_all,
        .{ .amount = 40_000, .script_pubkey = &p2sh_spk },
    );

    // Sign exact Variant 0 digests with real secp256k1 ECDSA and SIGHASH_ALL (0x01).
    var s0_buf: [73]u8 = undefined;
    var s1a_buf: [73]u8 = undefined;
    var s1b_buf: [73]u8 = undefined;
    const sig0 = test_sign_der(&s0_buf, d0, 0x1111_2222_3333_4444, 0x9901, v7.sighash_all);
    const sig1a = test_sign_der(&s1a_buf, d1, 0x1111_2222_3333_4444, 0x9902, v7.sighash_all);
    const sig1b = test_sign_der(&s1b_buf, d1, 0x5555_6666_7777_8888, 0x9903, v7.sighash_all);

    var unlock0_buf: [256]u8 = undefined;
    var unlock0_w: c.Writer = .{ .bytes = &unlock0_buf };
    test_push_bytes(&unlock0_w, sig0);
    test_push_bytes(&unlock0_w, &pk1);
    var unlock1_buf: [512]u8 = undefined;
    var unlock1_w: c.Writer = .{ .bytes = &unlock1_buf };
    unlock1_w.int(u8, script.Op.zero) catch unreachable;
    test_push_bytes(&unlock1_w, sig1a);
    test_push_bytes(&unlock1_w, sig1b);
    test_push_bytes(&unlock1_w, redeem);

    const signed_sigs = [_][]const u8{ unlock0_w.written(), unlock1_w.written() };
    var signed_buf: [2048]u8 = undefined;
    const signed_bytes = test_build_v7_tx(&signed_buf, .{
        .lock_time = 4_800_000,
        .t_delta = 10_000,
        .fee = -10_000,
        .legacy_seqs = &seqs,
        .legacy_sigs = &signed_sigs,
        .out_value = 90_000,
        .pq_input_count = 1,
        .pq_out_value = 50_000,
    });
    const signed_tx = try V7Tx.decode(signed_bytes);
    // Changing scriptSig must preserve txid and mutate auth digest.
    try testing.expectEqual(draft_tx.ids().txid, signed_tx.ids().txid);
    try testing.expect(!std.mem.eql(u8, &draft_tx.ids().auth, &signed_tx.ids().auth));

    // Both legacy inputs (P2PKH + P2SH 2-of-2 multisig) pass real secp256k1 verification!
    const report = try verify_v7_legacy_scripts(machine, &signed_tx, &leg_coins, &pq_spent);
    try testing.expectEqual(@as(u32, 2), report.legacy_verified);
    try testing.expectEqual(@as(u32, 1), report.pq_pending);

    // Verify P2SH 2-of-2 ran 2 signature checks against a SINGLE cached Variant 0 digest.
    const prep = try PreparedV7Sighash.init_coins(&signed_tx, &leg_coins, &pq_spent);
    var p2sh_chk = try V7LegacyChecker.init_coin(&signed_tx, &prep, 1, leg_coins[1], true);
    try script.verify(
        machine,
        unlock1_w.written(),
        &p2sh_spk,
        p2sh_chk.checker(),
        signed_tx.script_options(seqs[1]),
    );
    try p2sh_chk.check_failure();
    try testing.expectEqual(@as(u32, 2), p2sh_chk.checks_run);
    try testing.expect(p2sh_chk.has_cached_digest);
    // P2SH sigops counts accurate 2-of-2 multisig = 2!
    const locks = [_][]const u8{ &p2pkh_spk, &p2sh_spk };
    try testing.expectEqual(@as(u32, 2), try signed_tx.p2sh_sigops(&locks));

    // Mutating the PQ spent coin (S.4b) MUST break legacy ECDSA verification!
    var bad_pq = pq_spent;
    bad_pq[0].value = 50_001;
    try testing.expectError(
        error.EvalFalse,
        verify_v7_legacy_scripts(machine, &signed_tx, &leg_coins, &bad_pq),
    );

    // OP_NOT trap test: forbidden SIGHASH_NONE (0x02) MUST NOT be negated into success,
    // both with `sighash_all_only = true` (SigHashNotAll) AND with callback-only defense!
    var not_lock_buf: [64]u8 = undefined;
    var nlw: c.Writer = .{ .bytes = &not_lock_buf };
    test_push_bytes(&nlw, &pk1);
    nlw.int(u8, script.Op.checksig) catch unreachable;
    nlw.int(u8, script.Op.not) catch unreachable;
    var bad_sig_buf: [73]u8 = undefined;
    const bad_ht_sig = test_sign_der(&bad_sig_buf, d0, 0x1111_2222_3333_4444, 0x9901, 0x02);
    var bad_u_buf: [128]u8 = undefined;
    var buw: c.Writer = .{ .bytes = &bad_u_buf };
    test_push_bytes(&buw, bad_ht_sig);

    var chk_strict = try V7LegacyChecker.init_coin(&signed_tx, &prep, 0, leg_coins[0], true);
    try testing.expectError(
        error.SigHashNotAll,
        script.verify(
            machine,
            buw.written(),
            nlw.written(),
            chk_strict.checker(),
            signed_tx.script_options(seqs[0]),
        ),
    );
    var chk_fallback = try V7LegacyChecker.init_coin(&signed_tx, &prep, 0, leg_coins[0], true);
    var relaxed = signed_tx.script_options(seqs[0]);
    relaxed.sighash_all_only = false;
    // Even if `script.verify` finishes with OP_NOT turning false into true, sticky failure fires!
    try script.verify(machine, buw.written(), nlw.written(), chk_fallback.checker(), relaxed);
    try testing.expectError(error.UnsupportedHashType, chk_fallback.check_failure());

    // Non-v0 sighash_is_v0 = false MUST trigger sticky SighashInfo failure even behind OP_NOT.
    var chk_non_v0 = try V7LegacyChecker.init_coin(&signed_tx, &prep, 0, leg_coins[0], false);
    var good_u_buf: [128]u8 = undefined;
    var guw: c.Writer = .{ .bytes = &good_u_buf };
    test_push_bytes(&guw, sig0);
    try script.verify(machine, guw.written(), nlw.written(), chk_non_v0.checker(), relaxed);
    try testing.expectError(error.SighashInfo, chk_non_v0.check_failure());
}

test "real mainnet fixtures/nu7.zref differential replay through version-neutral LedgerTx" {
    const reference = @import("../../testing/root.zig").reference;
    const block = @import("../../consensus/root.zig").block;
    const funding = @import("../../consensus/root.zig").funding;
    const Store = idx.Memory(.{
        .cells = 32768,
        .changes = 8192,
        .scripts = 4 * 1024 * 1024,
        .added_scripts = c.max_block,
    });

    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    var reader = try reference.Reader.init(data);
    const backing = try testing.allocator.create(Store);
    defer testing.allocator.destroy(backing);
    const machine = try testing.allocator.create(script.Workspace);
    defer testing.allocator.destroy(machine);
    const coin_scratch = try testing.allocator.alloc(sighash.Coin, 1024);
    defer testing.allocator.free(coin_scratch);
    const lock_scratch = try testing.allocator.alloc([]const u8, 1024);
    defer testing.allocator.free(lock_scratch);

    var index = backing.init(c.zero);
    try index.begin(index.stamp);
    var seed_coins = try c.Reader.init(reader.coins);
    for (0..286) |_| {
        const coin = try reference.Coin.read(&seed_coins);
        try index.insert(idx.outpoint(coin.id, coin.index), .{
            .amount = coin.amount,
            .height = coin.height,
            .coinbase = coin.coinbase,
            .script = coin.script,
        });
    }
    var seed_anchors = try c.Reader.init(reader.anchors);
    for (0..6) |_| {
        const pool = try seed_anchors.int(u8);
        const h = try seed_anchors.int(u32);
        const root = try seed_anchors.fixed(32);
        try index.mark(idx.anchor(@enumFromInt(pool), root.*), h);
    }

    // Walk pre-NU7 + activation blocks (3,543,291..3,543,405): check LedgerTx parity & seed state.
    var pre_txs: u32 = 0;
    var last_seed: reference.Record = undefined;
    for (reference.first..reference.activation + 1) |_| {
        last_seed = try reader.next();
        const parsed = try block.Parsed.parse(last_seed.bytes, .mainnet);
        const active = rules.epoch(.mainnet, last_seed.height);
        for (last_seed.roots, 0..) |root, pool| {
            try index.mark(idx.anchor(@enumFromInt(pool), root), last_seed.height);
        }
        var r = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |ti| {
            try testing.expect(!v7.is_v7_prefix(&r));
            const ltx = try LedgerTx.read(&r);
            try ltx.check_context(active, last_seed.height, parsed.header.time, ti == 0);
            try testing.expectEqual(digest.ids(ltx.standard_tx()), ltx.ids());
            try testing.expectEqual(@as(?i64, null), ltx.explicit_fee());
            try seed_tx_nullifiers(&index, ltx.standard_tx(), last_seed.height);
            pre_txs += 1;
        }
        try testing.expectEqual(@as(u32, 0), r.left());
    }
    var trees = try pools.Trees.from_legacy(reader.trees);
    try testing.expectEqual(last_seed.roots, trees.roots);
    var balances = last_seed.balances;
    var reserve: ?funding.ReserveState = .{ .balance = try test_seed_reserve(&last_seed) };
    index.publish(last_seed.hash);

    // Replay post-NU7 mainnet blocks (3,543,406..3,543,691) through LedgerTx + real ECDSA checks!
    const orchard_auth = @import("../../consensus/root.zig").orchard_auth;
    var post_txs: u32 = 0;
    var verified_inputs: u32 = 0;
    var total_fees: u64 = 0;
    var statements_checked: u32 = 0;
    for (reference.activation + 1..reference.last + 1) |_| {
        const rec = try reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        const active = rules.epoch(.mainnet, rec.height);
        try index.begin(index.stamp);
        var delta = pools.Delta{};
        var sig_budget = sigops.Budget{};
        var sh_budget = rules.Budget{};
        var block_fees: u64 = 0;
        var coinbase_tx: tx.Tx = undefined;
        var r = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |ti| {
            const ltx = try LedgerTx.read(&r);
            try ltx.check_context(active, rec.height, parsed.header.time, ti == 0);
            try ltx.charge_shielded_budget(&sh_budget, active);
            _ = try ltx.charge_legacy_sigops(&sig_budget);
            const id = ltx.ids().txid;
            var spent_total: u64 = 0;
            if (ti == 0) {
                coinbase_tx = ltx.standard_tx().*;
                try testing.expectEqual(
                    @as(u32, 0),
                    try verify_transparent_strict(machine, &ltx, active, &.{}, &.{}),
                );
            } else {
                const n = ltx.legacy_input_count();
                var in_iter = try ltx.input_iter();
                var k: u32 = 0;
                while (try in_iter.next()) |inp| : (k += 1) {
                    const spent = try index.spend(idx.outpoint(inp.prev.hash, inp.prev.index));
                    try ltx.check_coinbase_spend(spent.coinbase, spent.height, rec.height);
                    coin_scratch[k] = .{ .value = spent.amount, .script = spent.script };
                    lock_scratch[k] = spent.script;
                    spent_total += @intCast(spent.amount);
                }
                try testing.expectEqual(n, k);
                _ = try ltx.charge_p2sh_sigops(&sig_budget, lock_scratch[0..n]);
                verified_inputs += try verify_transparent_strict(
                    machine,
                    &ltx,
                    active,
                    coin_scratch[0..n],
                    &.{},
                );
                block_fees += try ltx.resolve_fee(spent_total, 0);
            }
            const std_tx = ltx.standard_tx();
            for (0..std_tx.orchard.count) |ai| {
                _ = try orchard_auth.statement(&std_tx.orchard, @intCast(ai), .orchard, true);
                statements_checked += 1;
            }
            for (0..std_tx.ironwood.count) |ai| {
                _ = try orchard_auth.statement(&std_tx.ironwood, @intCast(ai), .ironwood, true);
                statements_checked += 1;
            }
            try ltx.add_notes(&trees, &index, rec.height);
            try ltx.account_pools(&delta, spent_total, 0);
            var out_iter = try ltx.output_iter();
            while (try out_iter.next()) |out| {
                try testing.expectEqual(OutputKind.legacy, out.kind);
                try index.insert(idx.outpoint(id, out.outpoint_index), .{
                    .amount = @intCast(out.value),
                    .script = out.script_pubkey,
                    .coinbase = ltx.is_coinbase(),
                    .height = rec.height,
                });
            }
            post_txs += 1;
        }
        try testing.expectEqual(@as(u32, 0), r.left());
        try trees.finish(&index, rec.height);
        const payout = try funding.validate_coinbase(
            .mainnet,
            rec.height,
            &coinbase_tx,
            block_fees,
            reserve,
        );
        balances = try delta.apply(balances, &payout);
        reserve = payout.reserve.next;
        total_fees += block_fees;
        try testing.expectEqual(rec.roots, trees.roots);
        try testing.expectEqual(rec.balances, balances);
        index.publish(rec.hash);
    }
    try testing.expect(pre_txs >= 115);
    try testing.expectEqual(@as(u32, 687), post_txs);
    try testing.expectEqual(@as(u32, 536), verified_inputs);
    try testing.expectEqual(@as(u64, 9_796_945), total_fees);
    try testing.expect(statements_checked > 0);
}

fn seed_tx_nullifiers(index: *idx.Index, t: *const tx.Tx, height: u32) !void {
    assert(index.state == .preparing);
    assert(height > 0);
    const stride: u32 = if (t.version >= 5) 96 else 384;
    const nf_off: u32 = if (t.version >= 5) 32 else 64;
    for (0..t.sapling.spend_count) |i| {
        const nf = t.sapling.spends[i * stride + nf_off ..][0..32].*;
        try index.mark(idx.nullifier(.sapling, nf), height);
    }
    for (0..t.orchard.count) |i| {
        const nf = t.orchard.items[i * 820 + 32 ..][0..32].*;
        try index.mark(idx.nullifier(.orchard, nf), height);
    }
    for (0..t.ironwood.count) |i| {
        const nf = t.ironwood.items[i * 820 + 32 ..][0..32].*;
        try index.mark(idx.nullifier(.ironwood, nf), height);
    }
}

fn test_seed_reserve(record: *const @import("../../testing/root.zig").reference.Record) !u64 {
    const funding = @import("../../consensus/root.zig").funding;
    const issued = try funding.subsidy.scheduled_issuance(.mainnet, record.height);
    var sum: u128 = 0;
    for (record.balances) |balance| {
        assert(balance >= 0);
        sum += @intCast(balance);
    }
    assert(issued >= sum);
    assert(issued - sum <= @as(u128, @intCast(c.max_money)));
    return @intCast(issued - sum);
}

test "seeded property test: mixed v7 bridge invariants, cursor restore, and error boundaries" {
    var prng = std.Random.DefaultPrng.init(0x7A6B_7637_4252_4944);
    const random = prng.random();
    const machine = try testing.allocator.create(script.Workspace);
    defer testing.allocator.destroy(machine);

    var tx_buf: [2048]u8 = undefined;
    var seq_buf: [4]u32 = undefined;
    var sig_slices: [4][]const u8 = undefined;
    var coin_buf: [4]sighash.Coin = undefined;
    var pq_buf: [3]v7.PqSpent = undefined;

    for (0..48) |_| {
        const n_leg: u32 = 1 + random.uintLessThan(u32, 4);
        const n_pq: u32 = random.uintLessThan(u32, 3);
        var leg_spent_total: u64 = 0;
        for (0..n_leg) |i| {
            seq_buf[i] = 0xffff_ffff;
            sig_slices[i] = "\x51";
            const amt: u64 = 10_000 + random.uintLessThan(u64, 50_000);
            leg_spent_total += amt;
            coin_buf[i] = .{ .value = @intCast(amt), .script = "\x51" };
        }
        var pq_spent_total: u64 = 0;
        for (0..n_pq) |j| {
            const amt: u64 = 10_000 + random.uintLessThan(u64, 50_000);
            pq_spent_total += amt;
            var comm: c.Hash = undefined;
            random.bytes(&comm);
            pq_buf[j] = .{ .value = amt, .format = 0, .scheme = 1, .commitment = comm };
        }
        const fee: u64 = 1_000 + random.uintLessThan(u64, 5_000);
        const total_spent = leg_spent_total + pq_spent_total;
        const pq_out: u64 = if (random.boolean()) 5_000 else 0;
        const leg_out: u64 = total_spent - fee - pq_out;

        const raw = test_build_v7_tx(&tx_buf, .{
            .lock_time = 0,
            .t_delta = @intCast(fee),
            .fee = -@as(i64, @intCast(fee)),
            .legacy_seqs = seq_buf[0..n_leg],
            .legacy_sigs = sig_slices[0..n_leg],
            .out_value = @intCast(leg_out),
            .pq_input_count = n_pq,
            .pq_out_value = pq_out,
        });
        const ltx = try LedgerTx.decode(raw);
        try testing.expectEqual(n_leg, ltx.legacy_input_count());
        try testing.expectEqual(n_pq, ltx.pq_input_count());
        try testing.expectEqual(fee, try ltx.resolve_fee(leg_spent_total, pq_spent_total));
        try testing.expectError(
            error.Version,
            ltx.check_context(.nu7, 4_000_000, 1_700_000_000, false),
        );
        try ltx.check_context(.nu8, 4_800_000, 1_700_000_000, false);

        // Truncated prefix must restore Reader.pos to exact starting offset.
        const cut = random.uintLessThan(usize, raw.len);
        var tr = try c.Reader.init(raw[0..cut]);
        try testing.expectError(error.Truncated, LedgerTx.read(&tr));
        try testing.expectEqual(@as(u32, 0), tr.pos);

        const out = try verify_transparent(
            machine,
            &ltx,
            .nu8,
            coin_buf[0..n_leg],
            pq_buf[0..n_pq],
        );
        try testing.expectEqual(n_leg, out.legacy_verified);
        try testing.expectEqual(n_pq, out.pq_pending);
        if (n_pq > 0) {
            try testing.expectError(
                error.UnsupportedPqSpend,
                verify_transparent_strict(machine, &ltx, .nu8, coin_buf[0..n_leg], pq_buf[0..n_pq]),
            );
        } else {
            try testing.expectEqual(
                n_leg,
                try verify_transparent_strict(machine, &ltx, .nu8, coin_buf[0..n_leg], &.{}),
            );
        }
    }
}

test "v7 CLTV plumbing, zero-copy pools.Trees.add, and fail-closed semantic boundaries" {
    const machine = try testing.allocator.create(script.Workspace);
    defer testing.allocator.destroy(machine);

    // 1. BIP-65 OP_CHECKLOCKTIMEVERIFY through v7 transparent bundle lock_time + sequence.
    // Script: <locktime=500> OP_CLTV OP_DROP OP_1.
    const cltv_ok_lock = [_]u8{
        0x02, 0xf4, 0x01, script.Op.checklocktimeverify, script.Op.drop, 0x51,
    };
    const cltv_hi_lock = [_]u8{
        0x02, 0xf5, 0x01, script.Op.checklocktimeverify, script.Op.drop, 0x51,
    };
    var tx_buf: [512]u8 = undefined;
    const nonfinal = [_]u32{0xffff_fffe};
    const final_seq = [_]u32{0xffff_ffff};
    const empty_sig = [_][]const u8{""};
    const cltv_tx = try V7Tx.decode(test_build_v7_tx(&tx_buf, .{
        .lock_time = 500,
        .t_delta = 10_000,
        .fee = -10_000,
        .legacy_seqs = &nonfinal,
        .legacy_sigs = &empty_sig,
        .out_value = 90_000,
    }));
    const ok_coins = [_]sighash.Coin{.{ .value = 100_000, .script = &cltv_ok_lock }};
    const hi_coins = [_]sighash.Coin{.{ .value = 100_000, .script = &cltv_hi_lock }};
    try verify_v7_transparent_complete(machine, &cltv_tx, &ok_coins, &.{});
    try testing.expectError(
        error.UnsatisfiedLockTime,
        verify_v7_transparent_complete(machine, &cltv_tx, &hi_coins, &.{}),
    );
    var tx_final_buf: [512]u8 = undefined;
    const final_tx = try V7Tx.decode(test_build_v7_tx(&tx_final_buf, .{
        .lock_time = 500,
        .t_delta = 10_000,
        .fee = -10_000,
        .legacy_seqs = &final_seq,
        .legacy_sigs = &empty_sig,
        .out_value = 90_000,
    }));
    try testing.expectError(
        error.UnsatisfiedLockTime,
        verify_v7_transparent_complete(machine, &final_tx, &ok_coins, &.{}),
    );

    // 2. Zero-copy `pools.Trees.add` on bridged v7 Sapling spend tx (v7-vec-2.bin).
    const Store = idx.Memory(.{
        .cells = 128,
        .changes = 32,
        .scripts = 1024,
        .added_scripts = 256,
    });
    const store = try testing.allocator.create(Store);
    defer testing.allocator.destroy(store);
    var index = store.init(c.zero);
    var trees = pools.Trees.init();
    const vec2 = try LedgerTx.decode(@embedFile("../../testdata/v7/v7-vec-2.bin"));
    try index.begin(index.stamp);
    // Missing Sapling anchor fails closed before marking nullifiers.
    try testing.expectError(error.UnknownAnchor, vec2.add_notes(&trees, &index, 4_800_000));
    const sap_anchor = vec2.standard_tx().sapling.anchor[0..32].*;
    try index.mark(idx.anchor(.sapling, sap_anchor), 4_799_999);
    // Newly marked anchors only become eligible after block publication.
    try testing.expectError(error.UnknownAnchor, vec2.add_notes(&trees, &index, 4_800_000));
    index.publish(@splat(0x42));
    try index.begin(index.stamp);
    try vec2.add_notes(&trees, &index, 4_800_000);
    // Re-adding the same v7 transaction MUST fail closed on duplicate Sapling nullifier!
    try testing.expectError(error.AlreadyPresent, vec2.add_notes(&trees, &index, 4_800_000));
    index.discard();

    // 3. Coinbase spend maturity & shielding on v7-vec-1.bin (0 legacy outputs, 0 PQ outputs).
    const vec1 = try LedgerTx.decode(@embedFile("../../testdata/v7/v7-vec-1.bin"));
    try vec1.check_coinbase_spend(true, 100, 200);
    try testing.expectError(error.ImmatureCoinbase, vec1.check_coinbase_spend(true, 100, 199));

    // 4. Negative semantic guards: coin bounds, version/epoch checks, legacy PQ & coinbase fee.
    const vec4_cb = try LedgerTx.decode(@embedFile("../../testdata/v7/v7-vec-4.bin"));
    try testing.expectError(error.CoinbaseRule, vec4_cb.resolve_fee(0, 0));
    var cb_delta = pools.Delta{};
    try vec4_cb.account_pools(&cb_delta, 0, 0);
    try testing.expectEqual(@as(i128, vec4_cb.legacy_output_value()), cb_delta.amounts[0]);

    const bad_neg_coin = [_]sighash.Coin{.{ .value = -1, .script = "\x51" }};
    try testing.expectError(
        error.InvalidCoinValue,
        PreparedV7Sighash.init_coins(&cltv_tx, &bad_neg_coin, &.{}),
    );
    const bad_hi_coin = [_]sighash.Coin{.{ .value = c.max_money + 1, .script = "\x51" }};
    try testing.expectError(
        error.InvalidCoinValue,
        PreparedV7Sighash.init_coins(&cltv_tx, &bad_hi_coin, &.{}),
    );
    // Mismatched PreparedV7Sighash txid must be rejected.
    const prep_cltv = try PreparedV7Sighash.init_coins(&cltv_tx, &ok_coins, &.{});
    const spent_dummy = v7.LegacySpent{ .amount = 100_000, .script_pubkey = "\x51" };
    try testing.expectError(
        error.SpentOutputMismatch,
        prep_cltv.legacy_digest(&final_tx, 0, v7.sighash_all, spent_dummy),
    );
    // Legacy v1 transaction must reject PQ spent coins and bad versions.
    const legacy_raw = @embedFile("../../testdata/mainnet/main-1.bin")[1488..];
    const legacy_tx = try LedgerTx.decode(legacy_raw);
    const dummy_pq = [_]v7.PqSpent{.{ .value = 1, .format = 0, .scheme = 1, .commitment = c.zero }};
    try testing.expectError(
        error.UnsupportedPqSpend,
        verify_transparent(machine, &legacy_tx, .sprout, &.{}, &dummy_pq),
    );
    try testing.expectError(
        error.Version,
        LedgerTx.from_legacy(.{ .version = 7, .raw = legacy_raw }),
    );
    try testing.expectError(error.Version, V7Tx.from_view(.{ .version = 6 }));
    // Non-canonical PQ parameters fail closed on prepare_pq_spends.
    var pq_tx_buf: [512]u8 = undefined;
    const pq_tx = try V7Tx.decode(test_build_v7_tx(&pq_tx_buf, .{
        .lock_time = 0,
        .t_delta = 10_000,
        .fee = -10_000,
        .legacy_seqs = &.{},
        .legacy_sigs = &.{},
        .out_value = 0,
        .pq_input_count = 1,
        .pq_out_value = 40_000,
    }));
    const bad_pq = [_]v7.PqSpent{
        .{ .value = 50_000, .format = 1, .scheme = 1, .commitment = c.zero },
    };
    try testing.expectError(
        error.PqParameters,
        PreparedV7Sighash.init_coins(&pq_tx, &.{}, &bad_pq),
    );
}
