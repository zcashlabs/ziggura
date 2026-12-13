//! Native v7 (NU8) shielded cryptographic verification:
//! - Sapling per-signature Variant 0 RedJubjub SpendAuthSig & BindingSig, ZIP 216 canonical
//!   non-small-order point encodings, ZIP 219 balance direction, and Groth16 Spend/Output proofs.
//! - Orchard and Ironwood per-signature Variant 0 RedPallas SpendAuthSig & BindingSig,
//!   canonical Pallas encodings with non-identity `rk`/`epk`, and post-NU6.3 Halo 2 proofs
//!   built zero-copy from `V7Tx.standard` via `orchard_auth.statement` and `halo.verify`.
//! - NU8 coinbase Ironwood V3 (ZIP 2005) zero-OVK note recovery via `orchard_recovery.verify`.
//!
//! Protocol specifications and provenance:
//! - Zcash Protocol Specification §4.4–§4.7, §4.13–§4.14, §4.17, §5.4.6–§5.4.9, §7.1–§7.5
//!   (MIT license).
//! - ZIP 216 (Canonical Jubjub encodings), ZIP 219 (Close Sapling deposits), ZIP 224 (Orchard),
//!   ZIP 229 (Ironwood / post-NU6.3 Action circuit), ZIP 248 (v7 per-signature Variant 0
//!   shielded sighash), ZIP 280 (NU8), and ZIP 2005 (Ironwood V3 quantum-recoverable notes).
//! - Reuses pinned verifying keys and curve/circuit implementations from `groth16.zig`,
//!   `halo.zig`, `halo_keys.zig`, `jubjub.zig`, `pallas.zig`, `sapling_auth.zig`,
//!   `orchard_auth.zig`, and `orchard_recovery.zig` with zero wire conversions or heap usage.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const tx = @import("transaction.zig");
const jubjub = @import("jubjub.zig");
const pallas = @import("pallas.zig");
const sapling_auth = @import("sapling_auth.zig");
const orchard_auth = @import("orchard_auth.zig");
const orchard_recovery = @import("orchard_recovery.zig");
const groth16 = @import("groth16.zig");
const halo = @import("halo.zig");
const halo_keys = @import("halo_keys.zig");
const halo_queries = @import("halo_queries.zig");
const v7 = @import("v7.zig");
const bridge = @import("v7_bridge.zig");

pub const max_actions: u32 = halo_queries.max_actions;

const sapling_spend_len: u32 = 96;
const sapling_output_len: u32 = 756;
const action_len: u32 = 820;

comptime {
    assert(max_actions == 330);
    assert(sapling_spend_len == 32 * 3);
    assert(sapling_output_len == 32 * 3 + 580 + 80);
    assert(action_len == 32 * 5 + 580 + 80);
}

pub const Error = bridge.Error || sapling_auth.Error || orchard_auth.Error ||
    orchard_recovery.Error || groth16.Error || halo_keys.Error || halo.Error;

/// Reusable caller-owned shielded cryptographic verification state (~3 MiB, zero heap).
pub const ShieldedWorkspace = struct {
    groth_keys: groth16.Keys,
    halo_keys: halo.Keys,
    halo_loaded: bool,
    prover_inputs: [max_actions]halo.Statement,
    halo_scratch: halo.Workspace,

    pub fn init(self: *ShieldedWorkspace) void {
        comptime assert(@sizeOf(halo.Statement) == 320);
        comptime assert(max_actions == 330);
        self.groth_keys.initialized = false;
        self.halo_loaded = false;
    }

    pub fn ensure_groth_keys(self: *ShieldedWorkspace) Error!void {
        if (!self.groth_keys.initialized) {
            try self.groth_keys.init();
        }
        assert(self.groth_keys.initialized);
        assert(!self.groth_keys.sapling_spend.neg_gamma_g2.infinity);
    }

    pub fn ensure_halo_keys(self: *ShieldedWorkspace) Error!void {
        if (!self.halo_loaded) {
            try self.halo_keys.init(.post_nu6_3);
            self.halo_loaded = true;
        }
        assert(self.halo_loaded);
        assert(self.halo_keys.version == .post_nu6_3);
    }
};

// -----------------------------------------------------------------------------
// Sapling Verification (RedJubjub Variant 0 + Groth16)
// -----------------------------------------------------------------------------

fn decode_jubjub_non_small(
    bytes: [32]u8,
    invalid_err: Error,
    small_order_err: Error,
) Error!jubjub.Point {
    assert(invalid_err != small_order_err);
    const point = jubjub.Point.from_bytes_not_small_order(bytes) catch |err| switch (err) {
        error.SmallOrderPoint => return small_order_err,
        error.NonCanonicalEncoding, error.InvalidPoint, error.NotInSubgroup => return invalid_err,
    };
    assert(point.is_on_curve());
    assert(!point.is_small_order());
    return point;
}

fn sapling_value_balance_commit(balance: i64) jubjub.Point {
    assert(balance >= -c.max_money);
    assert(balance <= c.max_money);
    const base = sapling_auth.value_commit_value_base();
    const magnitude: u64 = @intCast(if (balance >= 0) balance else -balance);
    const scaled = base.mul_u64(magnitude);
    const out = if (balance < 0) scaled.neg() else scaled;
    assert(out.is_on_curve());
    assert((balance == 0) == out.is_identity());
    return out;
}

fn verify_sapling_spends_sigs(
    t: *const bridge.V7Tx,
    prepared: *const bridge.PreparedV7Sighash,
) Error!jubjub.Point {
    const s = &t.standard.sapling;
    assert(s.spends.len == @as(usize, s.spend_count) * sapling_spend_len);
    var cv_sum = jubjub.Point.identity;
    if (s.spend_count == 0) {
        assert(s.anchor.len == 0);
        return cv_sum;
    }
    if (s.anchor.len != 32) return error.InvalidAnchor;
    _ = jubjub.Fq.from_bytes(s.anchor[0..32].*) catch return error.InvalidAnchor;

    var i: u32 = 0;
    while (i < s.spend_count) : (i += 1) {
        const off: usize = @as(usize, i) * sapling_spend_len;
        const spend = s.spends[off..][0..sapling_spend_len];
        const cv = try decode_jubjub_non_small(
            spend[0..32].*,
            error.InvalidValueCommitment,
            error.SmallOrderValueCommitment,
        );
        const rk_bytes: [32]u8 = spend[64..96].*;
        const auth = try t.sapling_spend_auth(prepared, i);
        jubjub.verify(.spend, rk_bytes, auth.sig, &auth.digest) catch |err| switch (err) {
            error.InvalidKeyEncoding => return error.InvalidSpendKey,
            error.SmallOrderKey => return error.SmallOrderSpendKey,
            error.InvalidSignatureEncoding => return error.InvalidSpendSignatureEncoding,
            error.InvalidSignatureScalar => return error.InvalidSpendSignatureScalar,
            error.InvalidSignature => return error.InvalidSpendSignature,
        };
        cv_sum = cv_sum.add(cv);
    }
    assert(cv_sum.is_on_curve());
    return cv_sum;
}

fn verify_sapling_outputs_encoding(s: *const tx.Sapling) Error!jubjub.Point {
    assert(s.outputs.len == @as(usize, s.output_count) * sapling_output_len);
    var cv_sum = jubjub.Point.identity;
    var i: u32 = 0;
    while (i < s.output_count) : (i += 1) {
        const off: usize = @as(usize, i) * sapling_output_len;
        const out = s.outputs[off..][0..sapling_output_len];
        const cv = try decode_jubjub_non_small(
            out[0..32].*,
            error.InvalidValueCommitment,
            error.SmallOrderValueCommitment,
        );
        _ = jubjub.Fq.from_bytes(out[32..64].*) catch return error.InvalidNoteCommitment;
        _ = try decode_jubjub_non_small(
            out[64..96].*,
            error.InvalidEphemeralKey,
            error.SmallOrderEphemeralKey,
        );
        cv_sum = cv_sum.add(cv);
    }
    assert(cv_sum.is_on_curve());
    return cv_sum;
}

/// Verifies v7 Sapling canonical encodings, per-spend Variant 0 RedJubjub SpendAuthSigs,
/// and the Variant 0 RedJubjub BindingSig (without Groth16 proofs).
pub fn verify_sapling_sigs(
    t: *const bridge.V7Tx,
    prepared: *const bridge.PreparedV7Sighash,
) Error!void {
    assert(t.view.version == v7.tx_version);
    if (!t.view.sapling.present) {
        assert(t.standard.sapling.spend_count == 0 and t.standard.sapling.output_count == 0);
        return;
    }
    const s = &t.standard.sapling;
    if (s.balance < 0 or s.balance > c.max_money) return error.BalanceOutOfRange;
    const cv_spends = try verify_sapling_spends_sigs(t, prepared);
    const cv_outputs = try verify_sapling_outputs_encoding(s);
    const balance_commit = sapling_value_balance_commit(s.balance);
    const bvk = cv_spends.sub(cv_outputs).sub(balance_commit);
    assert(bvk.is_on_curve());

    const bind_auth = try t.sapling_binding_auth(prepared);
    jubjub.verify(.binding, bvk.to_bytes(), bind_auth.sig, &bind_auth.digest) catch |err| {
        return switch (err) {
            error.InvalidSignatureEncoding => error.InvalidBindingSignatureEncoding,
            error.InvalidSignatureScalar => error.InvalidBindingSignatureScalar,
            error.InvalidSignature => error.InvalidBindingSignature,
            error.InvalidKeyEncoding, error.SmallOrderKey => unreachable,
        };
    };
}

/// Verifies all v7 Sapling Spend and Output Groth16 proofs via `groth16.zig`.
pub fn verify_sapling_proofs(work: *ShieldedWorkspace, t: *const bridge.V7Tx) Error!void {
    assert(t.view.version == v7.tx_version);
    if (!t.view.sapling.present) {
        assert(t.standard.sapling.spend_count == 0 and t.standard.sapling.output_count == 0);
        return;
    }
    try work.ensure_groth_keys();
    const s = &t.standard.sapling;
    if (s.spend_count > 0) {
        if (s.anchor.len != 32) return error.InvalidAnchor;
        const anchor: *const [32]u8 = s.anchor[0..32];
        var i: u32 = 0;
        while (i < s.spend_count) : (i += 1) {
            const off: usize = @as(usize, i) * sapling_spend_len;
            const spend = s.spends[off..][0..sapling_spend_len];
            const proof = try t.sapling_spend_proof(i);
            try groth16.verify_sapling_spend(
                &work.groth_keys.sapling_spend,
                spend[0..32],
                anchor,
                spend[32..64],
                spend[64..96],
                proof,
            );
        }
    }
    var j: u32 = 0;
    while (j < s.output_count) : (j += 1) {
        const off: usize = @as(usize, j) * sapling_output_len;
        const out = s.outputs[off..][0..sapling_output_len];
        const proof = try t.sapling_output_proof(j);
        try groth16.verify_sapling_output(
            &work.groth_keys.sapling_output,
            out[0..32],
            out[32..64],
            out[64..96],
            proof,
        );
    }
    assert(j == s.output_count);
}

/// Full v7 Sapling cryptographic verification: RedJubjub Variant 0 signatures + Groth16 proofs.
pub fn verify_sapling(
    work: *ShieldedWorkspace,
    t: *const bridge.V7Tx,
    prepared: *const bridge.PreparedV7Sighash,
) Error!void {
    assert(t.view.version == v7.tx_version);
    assert(t.standard.version == v7.tx_version);
    if (!t.view.sapling.present) return;
    try verify_sapling_sigs(t, prepared);
    try verify_sapling_proofs(work, t);
}

// -----------------------------------------------------------------------------
// Orchard & Ironwood Verification (RedPallas Variant 0 + Post-NU6.3 Halo 2)
// -----------------------------------------------------------------------------

fn pallas_bvk(cv_sum: pallas.Point, balance: i64) pallas.Point {
    assert(balance >= -c.max_money);
    assert(balance <= c.max_money);
    if (balance == 0) return cv_sum;
    const magnitude: u64 = if (balance > 0) @intCast(balance) else @intCast(-balance);
    const term = pallas.Point.value_commit_v_base.mul(pallas.Fq.from_u64(magnitude));
    return if (balance > 0) cv_sum.sub(term) else cv_sum.add(term);
}

fn action_bundle_view(t: *const bridge.V7Tx, pool: v7.ShieldedPool) Error!*const tx.Actions {
    assert(t.view.version == v7.tx_version);
    const out = switch (pool) {
        .orchard => &t.standard.orchard,
        .ironwood => &t.standard.ironwood,
        .sapling => return error.InvalidPoolVersion,
    };
    assert(out.items.len == @as(usize, out.count) * action_len);
    return out;
}

fn decode_action_cv_and_rk(raw: *const [action_len]u8) Error!struct {
    cv: pallas.Affine,
    rk_bytes: [32]u8,
} {
    assert(raw.len == action_len);
    const cv = pallas.Affine.from_bytes(raw[0..32].*) catch return error.InvalidValueCommitment;
    _ = pallas.Fp.from_bytes(raw[32..64].*) catch return error.InvalidNullifier;
    const rk_bytes: [32]u8 = raw[64..96].*;
    const rk = pallas.Affine.from_bytes(rk_bytes) catch return error.InvalidVerificationKey;
    if (rk.is_identity()) return error.IdentityVerificationKey;
    _ = pallas.Fp.from_bytes(raw[96..128].*) catch return error.InvalidNoteCommitment;
    _ = pallas.Affine.from_bytes_non_identity(raw[128..160].*) catch {
        return error.InvalidEphemeralKey;
    };
    assert(!rk.is_identity());
    return .{ .cv = cv, .rk_bytes = rk_bytes };
}

/// Verifies v7 Orchard or Ironwood canonical Action encodings, per-action Variant 0
/// RedPallas SpendAuthSigs, and the Variant 0 RedPallas BindingSig (without Halo 2 proof).
pub fn verify_action_sigs(
    t: *const bridge.V7Tx,
    prepared: *const bridge.PreparedV7Sighash,
    pool: v7.ShieldedPool,
) Error!void {
    const bundle = try action_bundle_view(t, pool);
    if (bundle.count == 0) return;
    if (bundle.count > max_actions) return error.InvalidActionCount;
    if (bundle.balance < -c.max_money or bundle.balance > c.max_money) return error.InvalidBalance;
    if (pool == .orchard and bundle.balance < 0) return error.InvalidBalance;
    if (bundle.anchor.len != 32) return error.InvalidAnchor;
    _ = pallas.Fp.from_bytes(bundle.anchor[0..32].*) catch return error.InvalidAnchor;

    var cv_sum = pallas.Point.identity;
    var i: u32 = 0;
    while (i < bundle.count) : (i += 1) {
        const off: usize = @as(usize, i) * action_len;
        const decoded = try decode_action_cv_and_rk(bundle.items[off..][0..action_len]);
        cv_sum = cv_sum.add_affine(decoded.cv);
        const auth = try t.action_spend_auth(prepared, pool, i);
        pallas.verify(.spend, decoded.rk_bytes, auth.sig, &auth.digest) catch {
            return error.InvalidSpendSignature;
        };
    }
    const bvk = pallas_bvk(cv_sum, bundle.balance);
    const bind_auth = try t.action_binding_auth(prepared, pool);
    pallas.verify(.binding, bvk.to_bytes(), bind_auth.sig, &bind_auth.digest) catch {
        return error.InvalidBindingSignature;
    };
    assert(i == bundle.count);
}

/// Verifies the post-NU6.3 Halo 2 Action proof for a v7 Orchard or Ironwood bundle
/// directly from `V7Tx.standard` via `orchard_auth.statement` and `halo.verify`.
pub fn verify_action_proof(
    work: *ShieldedWorkspace,
    t: *const bridge.V7Tx,
    pool: v7.ShieldedPool,
) Error!void {
    const bundle = try action_bundle_view(t, pool);
    if (bundle.count == 0) return;
    if (bundle.count > max_actions) return error.InvalidActionCount;
    const auth_pool: orchard_auth.Pool = switch (pool) {
        .orchard => .orchard,
        .ironwood => .ironwood,
        .sapling => return error.InvalidPoolVersion,
    };
    try work.ensure_halo_keys();
    const statements = work.prover_inputs[0..bundle.count];
    for (statements, 0..) |*slot, pos| {
        slot.* = try orchard_auth.statement(bundle, @intCast(pos), auth_pool, true);
    }
    assert(statements.len == bundle.count);
    assert(work.halo_keys.version == .post_nu6_3);
    try halo.verify(&work.halo_scratch, &work.halo_keys, .post_nu6_3, statements, bundle.proof);
}

/// Full v7 Orchard or Ironwood verification: RedPallas Variant 0 signatures + Halo 2 proof.
pub fn verify_actions(
    work: *ShieldedWorkspace,
    t: *const bridge.V7Tx,
    prepared: *const bridge.PreparedV7Sighash,
    pool: v7.ShieldedPool,
) Error!void {
    assert(pool == .orchard or pool == .ironwood);
    assert(t.view.version == v7.tx_version);
    const bundle = try action_bundle_view(t, pool);
    if (bundle.count == 0) return;
    try verify_action_sigs(t, prepared, pool);
    try verify_action_proof(work, t, pool);
}

/// Verifies NU8 coinbase shielded recovery: rejects Sapling/Orchard in coinbase and runs
/// Ironwood V3 (ZIP 2005) zero-OVK recovery when Ironwood actions are present.
pub fn verify_coinbase_recovery(t: *const bridge.V7Tx) Error!u64 {
    assert(t.view.version == v7.tx_version);
    if (!t.is_coinbase()) return 0;
    if (t.view.sapling.present or t.view.orchard.present) return error.CoinbaseRule;
    if (!t.view.ironwood.present) return 0;
    const recovered = try orchard_recovery.verify(&t.standard.ironwood, .ironwood);
    assert(recovered <= @as(u64, @intCast(c.max_money)));
    return recovered;
}

/// Verifies all shielded bundles present in `t` (Sapling, Orchard, Ironwood) plus NU8
/// coinbase Ironwood V3 zero-OVK recovery when `t.is_coinbase()`.
pub fn verify_all_shielded(
    work: *ShieldedWorkspace,
    t: *const bridge.V7Tx,
    prepared: *const bridge.PreparedV7Sighash,
) Error!void {
    assert(t.view.version == v7.tx_version);
    assert(std.mem.eql(u8, &prepared.txid, &t.tx_ids.txid));
    if (!t.requirements.has_any_shielded()) return;
    try verify_sapling(work, t, prepared);
    try verify_actions(work, t, prepared, .orchard);
    try verify_actions(work, t, prepared, .ironwood);
    if (t.is_coinbase()) {
        _ = try verify_coinbase_recovery(t);
    }
}
