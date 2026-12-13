//! Native Zcash Sprout consensus validation: commitment tree, JoinSplit decoding,
//! `hSig`, `vpub` / value-pool rules, interstitial & final anchors, nullifier uniqueness,
//! JoinSplit signature hashing, and Ed25519 `joinSplitSig` verification.
//!
//! Protocol and provenance:
//! - Zcash Protocol Specification §4.11 (JoinSplit Transfers and Descriptions),
//!   §4.14 (Note Commitment Trees), §5.3 (Constants), §5.4.1.1 / §5.4.1.3 (SHA256Compress /
//!   MerkleCRH^Sprout), §5.4.1.4 (hSigCRH), §5.4.5 (Ed25519), §7.1 (Transaction Consensus
//!   Rules), §7.2 (JoinSplit Description Encoding and Consensus), MIT license.
//! - ZIP 143 (Overwinter v3 sighash, MIT), ZIP 211 (Canopy `vpub_old == 0`, MIT),
//!   ZIP 215 (Canopy Ed25519 cofactored rules, BSD-2-Clause), ZIP 243 (Sapling v4 sighash,
//!   MIT), and Zebra RFC 0012 (Sprout value balance sign convention, MIT OR Apache-2.0).
//! - `hSig` known-answer test vectors: `zcashd` (`src/gtest/test_joinsplit.cpp#L252`, MIT)
//!   and `zakura-consensus` (`primitives/groth16/vectors.rs`, MIT OR Apache-2.0).
//! - Groth16 primary input serialization order: `librustzcash` (`zcash_proofs/src/sprout.rs`)
//!   and `zakura-consensus` (`primitives/groth16.rs`, MIT OR Apache-2.0).
//!
//! Design boundaries and limits:
//! - Zero-knowledge proof math (BCTV14 in v2/v3, Groth16 in v4) is intentionally handled
//!   elsewhere; this module exposes decoded proof slices, `compute_h_sig`, and
//!   `groth16_primary_input_bytes` for integration with proof verifiers.
//! - Zero heap allocation and zero IO in core; callers provide fixed-capacity `Workspace`
//!   backing via `Memory(limits)` (full 2 MB consensus ceiling: `1,177` interstitial trees,
//!   `2,354` block nullifiers, ~1.2 MiB startup-only storage).
//! - Prior-block final Sprout treestates (`anchor -> Tree`) and spent Sprout nullifiers are
//!   queried through the caller-supplied `StateView` callbacks; `BlockState.apply_tx` is atomic
//!   and leaves `BlockState` and `Workspace` unchanged if any transaction check fails.
//! - `joinsplit_sighash` covers V2 (legacy Sprout double-SHA256), V3 (ZIP 143), and V4
//!   (ZIP 243) without requiring transparent UTXO `Coin` slices (v2..v4 JoinSplit digests
//!   are independent of spent coin values and scripts).

const std = @import("std");
const assert = std.debug.assert;
const codec = @import("codec.zig");
const digest = @import("digest.zig");
const rules = @import("rules.zig");
const tx = @import("transaction.zig");

pub const tree = @import("sprout_tree.zig");
pub const ed25519 = @import("sprout_ed25519.zig");

pub const Tree = tree.Tree;
pub const Ed25519Rule = ed25519.Rule;

const Sha256 = std.crypto.hash.sha2.Sha256;

/// Sprout note commitment Merkle tree depth (29).
pub const merkle_depth: u8 = tree.depth;
/// Maximum leaves in a Sprout note commitment tree (2^29).
pub const max_leaves: u64 = tree.max_leaves;

/// JoinSplit wire sizes and consensus ceilings (Zcash Protocol Spec §7.2).
pub const bctv14_proof_len: u32 = 296;
pub const groth16_proof_len: u32 = 192;
pub const ciphertext_len: u32 = 601;
pub const joinsplit_v2_len: u32 = 1802;
pub const joinsplit_v4_len: u32 = 1698;
pub const groth16_primary_input_len: u32 = 272;
pub const max_joinsplits_per_block: u32 = codec.max_block / joinsplit_v4_len;
pub const max_nullifiers_per_block: u32 = max_joinsplits_per_block * 2;

/// BLAKE2b-256 personalization for `hSigCRH` (Zcash Protocol Spec §5.4.1.4).
pub const h_sig_personalization: [16]u8 = "ZcashComputehSig".*;

// Wire offsets inside a single JoinSplit description (Zcash Protocol Spec §7.2).
const off_vpub_old: u32 = 0;
const off_vpub_new: u32 = 8;
const off_anchor: u32 = 16;
const off_nf0: u32 = 48;
const off_nf1: u32 = 80;
const off_cm0: u32 = 112;
const off_cm1: u32 = 144;
const off_epk: u32 = 176;
const off_random_seed: u32 = 208;
const off_vmac0: u32 = 240;
const off_vmac1: u32 = 272;
const off_proof: u32 = 304;

const overwinter_flag: u32 = 0x8000_0000;
const sighash_all: u32 = 0x01;
const sapling_spend_v4_stride: u32 = 384;
const sapling_spend_v4_prefix: u32 = 320;
const sapling_output_v4_stride: u32 = 948;

comptime {
    assert(off_proof == 304);
    assert(off_proof + bctv14_proof_len + 2 * ciphertext_len == joinsplit_v2_len);
    assert(off_proof + groth16_proof_len + 2 * ciphertext_len == joinsplit_v4_len);
    assert(groth16_primary_input_len == 8 * 32 + 2 * 8);
    assert(max_joinsplits_per_block == 1177);
    assert(max_nullifiers_per_block == 2354);
    assert(h_sig_personalization.len == 16);
}

/// Explicit fail-closed error set for Sprout JoinSplit validation.
pub const Error = tree.Error || ed25519.Error || error{
    UnsupportedVersion,
    UnsupportedByEpoch,
    MalformedBundle,
    MalformedTransaction,
    InvalidBranch,
    CoinbaseHasJoinSplits,
    JoinSplitIndexOutOfRange,
    ValueOutOfRange,
    BothVPubsNonZero,
    SproutPoolAddDisabled,
    BalanceOverflow,
    UnknownAnchor,
    DuplicateNullifier,
    NullifierAlreadySpent,
    WorkspaceCapacity,
};

/// Zero-knowledge proof format carried in a JoinSplit description.
pub const ProofKind = enum(u8) {
    /// BCTV14 (PHGR13) 296-byte proof in v2 (Sprout) and v3 (Overwinter) transactions.
    bctv14,
    /// Groth16 192-byte proof in v4 (Sapling through NU6.3) transactions.
    groth16,
};

/// Decoded zero-copy view of one JoinSplit description (§7.2).
pub const JoinSplit = struct {
    vpub_old: i64,
    vpub_new: i64,
    anchor: codec.Hash,
    nullifiers: [2]codec.Hash,
    commitments: [2]codec.Hash,
    ephemeral_key: [32]u8,
    random_seed: [32]u8,
    vmacs: [2][32]u8,
    proof_kind: ProofKind,
    proof: []const u8,
    ciphertexts: [2][]const u8,

    /// Change to the transparent transaction value pool: `vpub_new - vpub_old`.
    /// Positive withdraws from Sprout; negative shields into Sprout (matches Sapling/Orchard).
    pub fn value_balance(self: *const JoinSplit) i64 {
        assert(self.vpub_old >= 0 and self.vpub_old <= codec.max_money);
        assert(self.vpub_new >= 0 and self.vpub_new <= codec.max_money);
        assert(self.vpub_old == 0 or self.vpub_new == 0);
        const bal = self.vpub_new - self.vpub_old;
        assert(bal >= -codec.max_money and bal <= codec.max_money);
        return bal;
    }

    /// Change to the Sprout chain value pool: `vpub_old - vpub_new` (`-value_balance()`).
    pub fn pool_delta(self: *const JoinSplit) i64 {
        const bal = self.value_balance();
        const delta = -bal;
        assert(delta == self.vpub_old - self.vpub_new);
        assert(delta >= -codec.max_money and delta <= codec.max_money);
        return delta;
    }
};

/// Checked Sprout JoinSplit value summary for one transaction.
pub const Summary = struct {
    count: u32 = 0,
    vpub_old_total: i64 = 0,
    vpub_new_total: i64 = 0,
    /// Transaction value pool delta: `vpub_new_total - vpub_old_total`.
    value_balance: i64 = 0,
    /// Sprout chain value pool delta: `vpub_old_total - vpub_new_total`.
    pool_delta: i64 = 0,
};

/// Validated zero-copy Sprout JoinSplit bundle extracted from a v2..v4 `transaction.Tx`.
pub const Bundle = struct {
    version: u32,
    proof_kind: ProofKind,
    count: u32,
    stride: u32,
    raw: []const u8,
    pub_key: [32]u8,
    signature: [64]u8,

    /// Extracts and structurally validates the JoinSplit bundle of `t`.
    /// Returns `null` when `t` has no JoinSplits (and all Sprout fields are empty).
    pub fn from_tx(t: *const tx.Tx) Error!?Bundle {
        if (t.version == 0 or t.version >= tx.groups.len) return error.UnsupportedVersion;
        if (t.version == 1 or t.version >= 5) {
            if (t.joinsplits.len != 0 or t.join_key.len != 0 or t.join_signature.len != 0) {
                return error.MalformedBundle;
            }
            return null;
        }
        assert(t.version >= 2 and t.version <= 4);
        if (t.joinsplits.len > codec.max_block) return error.MalformedBundle;

        const proof_kind: ProofKind = if (t.version == 4) .groth16 else .bctv14;
        const stride: u32 = if (t.version == 4) joinsplit_v4_len else joinsplit_v2_len;
        if (t.joinsplits.len == 0) {
            if (t.join_key.len != 0 or t.join_signature.len != 0) return error.MalformedBundle;
            return null;
        }
        if (t.joinsplits.len % stride != 0) return error.MalformedBundle;
        if (t.join_key.len != 32 or t.join_signature.len != 64) return error.MalformedBundle;

        const count: u32 = @intCast(@divExact(t.joinsplits.len, stride));
        if (count == 0 or count > max_joinsplits_per_block) return error.MalformedBundle;
        if (try is_coinbase_safe(t)) return error.CoinbaseHasJoinSplits;

        assert(t.joinsplits.len == @as(u64, count) * stride);
        return .{
            .version = t.version,
            .proof_kind = proof_kind,
            .count = count,
            .stride = stride,
            .raw = t.joinsplits,
            .pub_key = t.join_key[0..32].*,
            .signature = t.join_signature[0..64].*,
        };
    }

    /// Decodes the JoinSplit description at `index` and checks its `vpub` consensus rules.
    pub fn get(self: *const Bundle, index: u32) Error!JoinSplit {
        if (index >= self.count) return error.JoinSplitIndexOutOfRange;
        assert(self.stride == joinsplit_v2_len or self.stride == joinsplit_v4_len);
        assert(self.raw.len == @as(u64, self.count) * self.stride);

        const base: u32 = index * self.stride;
        const item = self.raw[base..][0..self.stride];
        const vpub_old_raw = std.mem.readInt(u64, item[off_vpub_old..][0..8], .little);
        const vpub_new_raw = std.mem.readInt(u64, item[off_vpub_new..][0..8], .little);
        const max_u64: u64 = @intCast(codec.max_money);
        if (vpub_old_raw > max_u64 or vpub_new_raw > max_u64) return error.ValueOutOfRange;

        const vpub_old: i64 = @intCast(vpub_old_raw);
        const vpub_new: i64 = @intCast(vpub_new_raw);
        if (vpub_old != 0 and vpub_new != 0) return error.BothVPubsNonZero;

        const proof_len: u32 = switch (self.proof_kind) {
            .bctv14 => bctv14_proof_len,
            .groth16 => groth16_proof_len,
        };
        const ct0_off: u32 = off_proof + proof_len;
        const ct1_off: u32 = ct0_off + ciphertext_len;
        assert(ct1_off + ciphertext_len == self.stride);

        return .{
            .vpub_old = vpub_old,
            .vpub_new = vpub_new,
            .anchor = item[off_anchor..][0..32].*,
            .nullifiers = .{ item[off_nf0..][0..32].*, item[off_nf1..][0..32].* },
            .commitments = .{ item[off_cm0..][0..32].*, item[off_cm1..][0..32].* },
            .ephemeral_key = item[off_epk..][0..32].*,
            .random_seed = item[off_random_seed..][0..32].*,
            .vmacs = .{ item[off_vmac0..][0..32].*, item[off_vmac1..][0..32].* },
            .proof_kind = self.proof_kind,
            .proof = item[off_proof..ct0_off],
            .ciphertexts = .{ item[ct0_off..ct1_off], item[ct1_off .. ct1_off + ciphertext_len] },
        };
    }

    /// Computes `hSig` for JoinSplit `js` using this bundle's `joinSplitPubKey`.
    pub fn h_sig(self: *const Bundle, js: *const JoinSplit) [32]u8 {
        assert(self.count > 0);
        const out = compute_h_sig(js.random_seed, js.nullifiers, self.pub_key);
        assert(out.len == 32);
        return out;
    }

    /// Validates epoch, `vpub` bounds, ZIP 211 (Canopy `vpub_old == 0`), and running totals.
    pub fn summarize(self: *const Bundle, active: rules.Epoch) Error!Summary {
        if (!active.permits(self.version)) return error.UnsupportedByEpoch;
        assert(self.count > 0 and self.count <= max_joinsplits_per_block);

        const forbid_add = active.at_least(.canopy);
        var old_total: u64 = 0;
        var new_total: u64 = 0;
        const max_u64: u64 = @intCast(codec.max_money);

        var idx: u32 = 0;
        while (idx < self.count) : (idx += 1) {
            const js = try self.get(idx);
            if (forbid_add and js.vpub_old != 0) return error.SproutPoolAddDisabled;
            old_total += @as(u64, @intCast(js.vpub_old));
            new_total += @as(u64, @intCast(js.vpub_new));
            if (old_total > max_u64 or new_total > max_u64) return error.BalanceOverflow;
        }
        assert(idx == self.count);
        const old_i64: i64 = @intCast(old_total);
        const new_i64: i64 = @intCast(new_total);
        return .{
            .count = self.count,
            .vpub_old_total = old_i64,
            .vpub_new_total = new_i64,
            .value_balance = new_i64 - old_i64,
            .pool_delta = old_i64 - new_i64,
        };
    }
};

/// Evaluates `hSigCRH(randomSeed, nf_0, nf_1, joinSplitPubKey)` (Zcash Spec §5.4.1.4).
pub fn compute_h_sig(
    random_seed: [32]u8,
    nullifiers: [2]codec.Hash,
    join_split_pub_key: [32]u8,
) [32]u8 {
    comptime assert(h_sig_personalization.len == 16);
    const out = codec.digest(&h_sig_personalization, .{
        &random_seed,
        &nullifiers[0],
        &nullifiers[1],
        &join_split_pub_key,
    });
    assert(out.len == 32);
    return out;
}

/// Serializes the 272-byte primary input pre-multipacking buffer for a Sprout Groth16
/// JoinSplit proof (`anchor || hSig || nf0 || vmac0 || nf1 || vmac1 || cm0 || cm1 ||
/// vpub_old_le || vpub_new_le`), matching Zcash Protocol Spec §4.11 and `librustzcash`.
pub fn groth16_primary_input_bytes(
    js: *const JoinSplit,
    join_split_pub_key: [32]u8,
) [groth16_primary_input_len]u8 {
    assert(js.vpub_old >= 0 and js.vpub_old <= codec.max_money);
    assert(js.vpub_new >= 0 and js.vpub_new <= codec.max_money);

    const h_sig_val = compute_h_sig(js.random_seed, js.nullifiers, join_split_pub_key);
    var out: [groth16_primary_input_len]u8 = undefined;
    @memcpy(out[0..32], &js.anchor);
    @memcpy(out[32..64], &h_sig_val);
    @memcpy(out[64..96], &js.nullifiers[0]);
    @memcpy(out[96..128], &js.vmacs[0]);
    @memcpy(out[128..160], &js.nullifiers[1]);
    @memcpy(out[160..192], &js.vmacs[1]);
    @memcpy(out[192..224], &js.commitments[0]);
    @memcpy(out[224..256], &js.commitments[1]);
    std.mem.writeInt(u64, out[256..264], @intCast(js.vpub_old), .little);
    std.mem.writeInt(u64, out[264..272], @intCast(js.vpub_new), .little);
    return out;
}

// -----------------------------------------------------------------------------
// V2 / V3 / V4 JoinSplit Signature Hash & Ed25519 Verification
// -----------------------------------------------------------------------------

/// Computes the shielded JoinSplit signing digest (`SIGHASH_ALL`, `input = null`) for a
/// V2 (legacy double-SHA256), V3 (ZIP 143), or V4 (ZIP 243) transaction without requiring
/// spent transparent `Coin` metadata.
pub fn joinsplit_sighash(t: *const tx.Tx, branch_id: u32) Error!codec.Hash {
    if (t.version < 2 or t.version > 4) return error.UnsupportedVersion;
    try validate_tx_for_sighash(t, branch_id);
    const out = if (t.version == 2)
        try legacy_v2_sighash(t)
    else blk: {
        assert(t.version == 3 or t.version == 4);
        break :blk try overwinter_v3_v4_sighash(t, branch_id);
    };
    assert(out.len == 32);
    return out;
}

/// Verifies `t`'s Ed25519 `joinSplitSig` against a caller-supplied `digest_hash` under `rule`.
/// Succeeds immediately for transactions with zero JoinSplits after structural bundle checks.
pub fn verify_signature_with_digest(
    t: *const tx.Tx,
    digest_hash: codec.Hash,
    rule: Ed25519Rule,
) Error!void {
    const bundle = (try Bundle.from_tx(t)) orelse return;
    assert(bundle.count > 0);
    assert(digest_hash.len == 32);
    try ed25519.verify(rule, bundle.pub_key, bundle.signature, &digest_hash);
}

/// Verifies `t`'s Ed25519 `joinSplitSig` using explicit `branch_id` and `rule`.
pub fn verify_signature_with_rule(
    t: *const tx.Tx,
    branch_id: u32,
    rule: Ed25519Rule,
) Error!void {
    const bundle = (try Bundle.from_tx(t)) orelse return;
    assert(bundle.count > 0);
    const sighash_digest = try joinsplit_sighash(t, branch_id);
    assert(sighash_digest.len == 32);
    try ed25519.verify(rule, bundle.pub_key, bundle.signature, &sighash_digest);
}

/// Verifies `t`'s Ed25519 `joinSplitSig` under `active` epoch rules (`.pre_zip215` before
/// Canopy, `.zip215` from Canopy onward) and `active.branch()`.
pub fn verify_signature(t: *const tx.Tx, active: rules.Epoch) Error!void {
    if (!active.permits(t.version)) return error.UnsupportedByEpoch;
    const bundle = (try Bundle.from_tx(t)) orelse return;
    assert(bundle.count > 0);
    const sighash_digest = try joinsplit_sighash(t, active.branch());
    const rule = ed25519.rule_for_epoch(active);
    assert((rule == .zip215) == active.at_least(.canopy));
    try ed25519.verify(rule, bundle.pub_key, bundle.signature, &sighash_digest);
}

fn is_coinbase_safe(t: *const tx.Tx) Error!bool {
    if (t.input_count != 1) return false;
    if (t.inputs.len < 41) return error.MalformedTransaction;
    const prev_index = std.mem.readInt(u32, t.inputs[32..36], .little);
    const prev = tx.OutPoint{ .hash = t.inputs[0..32].*, .index = prev_index };
    assert(t.inputs.len >= 41);
    assert(t.input_count == 1);
    return prev.is_null();
}

fn validate_tx_for_sighash(t: *const tx.Tx, branch_id: u32) Error!void {
    assert(t.version >= 2 and t.version <= 4);
    if (t.raw.len > codec.max_block) return error.MalformedTransaction;
    if (t.inputs.len > codec.max_block or t.outputs.len > codec.max_block) {
        return error.MalformedTransaction;
    }

    const expected_hdr_len: u32 = if (t.version == 2) 4 else 8;
    if (t.header.len != expected_hdr_len) return error.MalformedTransaction;
    const expected_ver: u32 = if (t.version >= 3) overwinter_flag | t.version else t.version;
    if (std.mem.readInt(u32, t.header[0..4], .little) != expected_ver) {
        return error.MalformedTransaction;
    }
    if (t.version == 2) {
        if (t.branch != 0 or t.expiry != 0) return error.MalformedTransaction;
    } else {
        if (std.mem.readInt(u32, t.header[4..8], .little) != tx.groups[t.version]) {
            return error.MalformedTransaction;
        }
        if (t.branch != 0) return error.MalformedTransaction;
        if (branch_id == 0) return error.InvalidBranch;
    }

    var out_reader = codec.Reader.init(t.outputs) catch return error.MalformedTransaction;
    var out_i: u32 = 0;
    while (out_i < t.output_count) : (out_i += 1) {
        _ = tx.Output.read(&out_reader) catch return error.MalformedTransaction;
    }
    if (out_reader.left() != 0) return error.MalformedTransaction;

    if (t.version == 4) {
        try validate_v4_sapling_slices(&t.sapling);
    } else if (!is_empty_sapling(&t.sapling)) {
        return error.MalformedTransaction;
    }
    if (!is_empty_actions(&t.orchard) or !is_empty_actions(&t.ironwood)) {
        return error.MalformedTransaction;
    }
    _ = try Bundle.from_tx(t);
    assert(out_reader.pos == t.outputs.len);
}

fn is_empty_sapling(s: *const tx.Sapling) bool {
    const empty = s.spend_count == 0 and s.output_count == 0 and s.balance == 0 and
        s.spends.len == 0 and s.outputs.len == 0 and s.anchor.len == 0 and s.auth.len == 0;
    if (empty) assert(s.spends.len == 0 and s.outputs.len == 0);
    return empty;
}

fn is_empty_actions(a: *const tx.Actions) bool {
    const empty = a.count == 0 and a.items.len == 0 and a.flags == 0 and a.balance == 0 and
        a.anchor.len == 0 and a.proof.len == 0 and a.auth.len == 0;
    if (empty) assert(a.items.len == 0 and a.auth.len == 0);
    return empty;
}

fn validate_v4_sapling_slices(s: *const tx.Sapling) Error!void {
    if (s.balance < -codec.max_money or s.balance > codec.max_money) {
        return error.MalformedTransaction;
    }
    if (s.anchor.len != 0) return error.MalformedTransaction;
    if (s.spends.len != @as(u64, s.spend_count) * sapling_spend_v4_stride) {
        return error.MalformedTransaction;
    }
    if (s.outputs.len != @as(u64, s.output_count) * sapling_output_v4_stride) {
        return error.MalformedTransaction;
    }
    const expected_auth: u32 = if (s.spend_count + s.output_count > 0) 64 else 0;
    if (s.auth.len != expected_auth) return error.MalformedTransaction;
    assert(s.spends.len <= codec.max_block);
    assert(s.outputs.len <= codec.max_block);
}

fn legacy_v2_sighash(t: *const tx.Tx) Error!codec.Hash {
    assert(t.version == 2 and t.header.len == 4);
    var hasher = Sha256.init(.{});
    hasher.update(t.header);

    update_sha_compact(&hasher, t.input_count);
    var reader = codec.Reader.init(t.inputs) catch return error.MalformedTransaction;
    var i: u32 = 0;
    while (i < t.input_count) : (i += 1) {
        const tx_in = tx.Input.read(&reader) catch return error.MalformedTransaction;
        hasher.update(tx_in.raw[0..36]);
        hasher.update(&[_]u8{0});
        hasher.update(tx_in.raw[tx_in.raw.len - 4 ..]);
    }
    if (reader.left() != 0) return error.MalformedTransaction;

    update_sha_compact(&hasher, t.output_count);
    hasher.update(t.outputs);
    update_sha_u32(&hasher, t.lock_time);

    const js_count: u32 = @intCast(@divExact(t.joinsplits.len, joinsplit_v2_len));
    update_sha_compact(&hasher, js_count);
    if (js_count > 0) {
        assert(t.join_key.len == 32);
        // zcashd CTransactionSignatureSerializer serializes 64 zero bytes for joinSplitSig.
        const zero_sig: [64]u8 = @splat(0);
        hasher.update(t.joinsplits);
        hasher.update(t.join_key);
        hasher.update(&zero_sig);
    }
    update_sha_u32(&hasher, sighash_all);

    var first: codec.Hash = undefined;
    var second: codec.Hash = undefined;
    hasher.final(&first);
    Sha256.hash(&first, &second, .{});
    assert(reader.pos == t.inputs.len);
    return second;
}

fn overwinter_v3_v4_sighash(t: *const tx.Tx, branch_id: u32) Error!codec.Hash {
    assert((t.version == 3 or t.version == 4) and t.header.len == 8);
    assert(branch_id != 0);

    var prevouts = codec.hash_init("ZcashPrevoutHash".*);
    var sequences = codec.hash_init("ZcashSequencHash".*);
    var reader = codec.Reader.init(t.inputs) catch return error.MalformedTransaction;
    var i: u32 = 0;
    while (i < t.input_count) : (i += 1) {
        const tx_in = tx.Input.read(&reader) catch return error.MalformedTransaction;
        prevouts.update(tx_in.raw[0..36]);
        sequences.update(tx_in.raw[tx_in.raw.len - 4 ..]);
    }
    if (reader.left() != 0) return error.MalformedTransaction;

    const hash_prevouts = digest.finish(&prevouts);
    const hash_sequences = digest.finish(&sequences);
    const hash_outputs = codec.digest("ZcashOutputsHash", .{t.outputs});
    const hash_joinsplits = if (t.joinsplits.len > 0)
        codec.digest("ZcashJSplitsHash", .{ t.joinsplits, t.join_key })
    else
        codec.zero;

    var h = codec.hash_init(digest.personal("ZcashSigHash", branch_id));
    h.update(t.header);
    h.update(&hash_prevouts);
    h.update(&hash_sequences);
    h.update(&hash_outputs);
    h.update(&hash_joinsplits);
    if (t.version == 4) {
        const spends_h = hash_sapling_v4_spends(&t.sapling);
        const outputs_h = if (t.sapling.output_count > 0)
            codec.digest("ZcashSOutputHash", .{t.sapling.outputs})
        else
            codec.zero;
        h.update(&spends_h);
        h.update(&outputs_h);
    }
    update_blake_u32(&h, t.lock_time);
    update_blake_u32(&h, t.expiry);
    if (t.version == 4) update_blake_i64(&h, t.sapling.balance);
    update_blake_u32(&h, sighash_all);
    assert(reader.pos == t.inputs.len);
    return digest.finish(&h);
}

fn hash_sapling_v4_spends(s: *const tx.Sapling) codec.Hash {
    assert(s.spends.len == @as(u64, s.spend_count) * sapling_spend_v4_stride);
    if (s.spend_count == 0) return codec.zero;
    var hasher = codec.hash_init("ZcashSSpendsHash".*);
    var i: u32 = 0;
    while (i < s.spend_count) : (i += 1) {
        const off: u32 = i * sapling_spend_v4_stride;
        hasher.update(s.spends[off .. off + sapling_spend_v4_prefix]);
    }
    assert(i == s.spend_count);
    return digest.finish(&hasher);
}

fn update_sha_u32(h: *Sha256, value: u32) void {
    comptime assert(@sizeOf(u32) == 4);
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, value, .little);
    assert(std.mem.readInt(u32, &buf, .little) == value);
    h.update(&buf);
}

fn update_sha_compact(h: *Sha256, value: u64) void {
    var buf: [9]u8 = undefined;
    var writer = codec.Writer{ .bytes = &buf };
    writer.compact(value) catch unreachable;
    assert(writer.pos >= 1 and writer.pos <= 9);
    assert(writer.written().len == writer.pos);
    h.update(writer.written());
}

fn update_blake_u32(h: *codec.Blake, value: u32) void {
    comptime assert(@sizeOf(u32) == 4);
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, value, .little);
    assert(std.mem.readInt(u32, &buf, .little) == value);
    h.update(&buf);
}

fn update_blake_i64(h: *codec.Blake, value: i64) void {
    comptime assert(@sizeOf(i64) == 8);
    var buf: [8]u8 = undefined;
    std.mem.writeInt(i64, &buf, value, .little);
    assert(std.mem.readInt(i64, &buf, .little) == value);
    h.update(&buf);
}

// -----------------------------------------------------------------------------
// Anchor (Final + Interstitial) & Nullifier Rules with Explicit Bounded Memory
// -----------------------------------------------------------------------------

/// Read-only view into prior-block Sprout consensus state (zero heap, caller-owned).
pub const StateView = struct {
    ctx: *const anyopaque,
    /// Returns the Sprout note commitment tree whose final root equals `anchor_root`,
    /// or `null` if `anchor_root` is not an earlier block's final Sprout root.
    find_final_tree: *const fn (ctx: *const anyopaque, anchor_root: codec.Hash) ?Tree,
    /// Returns true if `nf` is already present in the prior chain Sprout nullifier set.
    has_nullifier: *const fn (ctx: *const anyopaque, nf: codec.Hash) bool,
};

/// One transaction-local interstitial output treestate entry (`root -> Tree`).
pub const InterstitialEntry = struct {
    root: codec.Hash,
    tree: Tree,
};

/// Compile-time capacity bounds for `Memory(limits)`.
pub const Limits = struct {
    /// Maximum interstitial output treestates tracked per transaction.
    max_interstitial: u32 = max_joinsplits_per_block,
    /// Maximum Sprout nullifiers tracked within a single candidate block.
    max_block_nullifiers: u32 = max_nullifiers_per_block,
};

/// Startup-only / caller-owned fixed storage backing a Sprout `Workspace`.
pub fn Memory(comptime limits: Limits) type {
    comptime {
        assert(limits.max_interstitial <= max_joinsplits_per_block);
        assert(limits.max_block_nullifiers <= max_nullifiers_per_block);
    }
    return struct {
        interstitial: [limits.max_interstitial]InterstitialEntry,
        block_nullifiers: [limits.max_block_nullifiers]codec.Hash,

        pub fn init(self: *@This()) Workspace {
            const ws = Workspace{
                .interstitial = &self.interstitial,
                .block_nullifiers = &self.block_nullifiers,
            };
            assert(ws.interstitial_len == 0);
            assert(ws.block_nullifier_len == 0);
            return ws;
        }
    };
}

/// Reusable zero-heap workspace tracking per-transaction interstitial treestates
/// and per-block spent Sprout nullifiers.
pub const Workspace = struct {
    interstitial: []InterstitialEntry,
    block_nullifiers: []codec.Hash,
    interstitial_len: u32 = 0,
    block_nullifier_len: u32 = 0,

    pub fn reset_tx(self: *Workspace) void {
        assert(self.interstitial_len <= self.interstitial.len);
        self.interstitial_len = 0;
        assert(self.interstitial_len == 0);
    }

    pub fn reset_block(self: *Workspace) void {
        assert(self.block_nullifier_len <= self.block_nullifiers.len);
        self.interstitial_len = 0;
        self.block_nullifier_len = 0;
        assert(self.interstitial_len == 0 and self.block_nullifier_len == 0);
    }

    pub fn block_nullifiers_slice(self: *const Workspace) []const codec.Hash {
        assert(self.block_nullifier_len <= self.block_nullifiers.len);
        const slice = self.block_nullifiers[0..self.block_nullifier_len];
        assert(slice.len == self.block_nullifier_len);
        return slice;
    }

    fn find_interstitial(self: *const Workspace, anchor_root: codec.Hash) ?Tree {
        assert(self.interstitial_len <= self.interstitial.len);
        var i: u32 = 0;
        while (i < self.interstitial_len) : (i += 1) {
            if (std.mem.eql(u8, &self.interstitial[i].root, &anchor_root)) {
                return self.interstitial[i].tree;
            }
        }
        assert(i == self.interstitial_len);
        return null;
    }

    fn record_interstitial(self: *Workspace, entry: InterstitialEntry) Error!void {
        assert(self.interstitial_len <= self.interstitial.len);
        if (self.find_interstitial(entry.root) != null) return;
        if (self.interstitial_len >= self.interstitial.len) return error.WorkspaceCapacity;
        self.interstitial[self.interstitial_len] = entry;
        self.interstitial_len += 1;
        assert(self.interstitial_len <= self.interstitial.len);
    }

    fn has_block_nullifier(self: *const Workspace, nf: codec.Hash) bool {
        assert(self.block_nullifier_len <= self.block_nullifiers.len);
        var i: u32 = 0;
        while (i < self.block_nullifier_len) : (i += 1) {
            if (std.mem.eql(u8, &self.block_nullifiers[i], &nf)) return true;
        }
        assert(i == self.block_nullifier_len);
        return false;
    }

    fn record_nullifier(self: *Workspace, nf: codec.Hash, view: StateView) Error!void {
        assert(self.block_nullifier_len <= self.block_nullifiers.len);
        if (self.has_block_nullifier(nf)) return error.DuplicateNullifier;
        if (view.has_nullifier(view.ctx, nf)) return error.NullifierAlreadySpent;
        if (self.block_nullifier_len >= self.block_nullifiers.len) return error.WorkspaceCapacity;
        self.block_nullifiers[self.block_nullifier_len] = nf;
        self.block_nullifier_len += 1;
        assert(self.block_nullifier_len <= self.block_nullifiers.len);
    }
};

/// Candidate block Sprout state advancing from the parent block's final Sprout tree.
pub const BlockState = struct {
    tree: Tree,
    joinsplit_count: u32 = 0,
    /// Aggregate Sprout chain value pool delta across applied txs (`sum(vpub_old - vpub_new)`).
    pool_delta: i128 = 0,
    /// Aggregate Sprout tx value balance across applied txs (`sum(vpub_new - vpub_old)`).
    value_balance: i128 = 0,

    pub fn init(parent_tree: Tree) BlockState {
        assert(parent_tree.size() <= max_leaves);
        const state = BlockState{ .tree = parent_tree };
        assert(state.joinsplit_count == 0);
        return state;
    }

    /// Returns the candidate block's final Sprout note commitment tree root.
    pub fn final_root(self: *const BlockState) codec.Hash {
        assert(self.tree.size() <= max_leaves);
        const root_hash = self.tree.root();
        assert(root_hash.len == 32);
        return root_hash;
    }

    /// Atomically validates and applies one transaction's Sprout JoinSplits (if any):
    /// - Enforces version/epoch rules, coinbase prohibition, `vpub` bounds, and ZIP 211.
    /// - Enforces final & intra-transaction interstitial anchor rules (§4.11).
    /// - Enforces intra-JoinSplit, intra-tx, intra-block, and chain nullifier uniqueness.
    /// - Enforces depth-29 tree capacity on both interstitial trees and the block tree.
    /// - Verifies transaction Ed25519 `joinSplitSig` under `sig_rule` (or epoch default).
    /// On any error, `self` and `ws` remain unmodified; interstitial anchors never leak across txs.
    pub fn apply_tx(
        self: *BlockState,
        ws: *Workspace,
        view: StateView,
        t: *const tx.Tx,
        active: rules.Epoch,
        sig_rule: ?Ed25519Rule,
    ) Error!Summary {
        if (!active.permits(t.version)) return error.UnsupportedByEpoch;
        const bundle = (try Bundle.from_tx(t)) orelse return .{};
        assert(bundle.count > 0);

        const summary = try bundle.summarize(active);
        const saved_nf_len = ws.block_nullifier_len;
        ws.reset_tx();
        defer ws.reset_tx();
        errdefer ws.block_nullifier_len = saved_nf_len;

        var candidate_tree = self.tree;
        try apply_bundle_state(ws, view, &bundle, &candidate_tree);

        const rule = sig_rule orelse ed25519.rule_for_epoch(active);
        const sighash_digest = try joinsplit_sighash(t, active.branch());
        try ed25519.verify(rule, bundle.pub_key, bundle.signature, &sighash_digest);

        self.tree = candidate_tree;
        self.joinsplit_count += bundle.count;
        self.pool_delta += summary.pool_delta;
        self.value_balance += summary.value_balance;
        assert(ws.block_nullifier_len == saved_nf_len + bundle.count * 2);
        assert(self.pool_delta == -self.value_balance);
        return summary;
    }
};

fn apply_bundle_state(
    ws: *Workspace,
    view: StateView,
    bundle: *const Bundle,
    candidate_tree: *Tree,
) Error!void {
    assert(ws.interstitial_len == 0);
    assert(bundle.count > 0 and bundle.count <= max_joinsplits_per_block);

    var idx: u32 = 0;
    while (idx < bundle.count) : (idx += 1) {
        const js = try bundle.get(idx);
        if (std.mem.eql(u8, &js.nullifiers[0], &js.nullifiers[1])) {
            return error.DuplicateNullifier;
        }
        try ws.record_nullifier(js.nullifiers[0], view);
        try ws.record_nullifier(js.nullifiers[1], view);

        var input_tree = try resolve_anchor(ws, view, idx, js.anchor);
        if (idx + 1 < bundle.count) {
            try input_tree.append_pair(js.commitments[0], js.commitments[1]);
            try ws.record_interstitial(.{ .root = input_tree.root(), .tree = input_tree });
        }
        try candidate_tree.append_pair(js.commitments[0], js.commitments[1]);
    }
    assert(idx == bundle.count);
}

fn resolve_anchor(
    ws: *const Workspace,
    view: StateView,
    joinsplit_index: u32,
    anchor_root: codec.Hash,
) Error!Tree {
    // Consensus (§4.11): the first JoinSplit MUST cite a previous block's final Sprout treestate.
    if (joinsplit_index == 0) {
        assert(ws.interstitial_len == 0);
    } else if (ws.find_interstitial(anchor_root)) |interstitial_tree| {
        return interstitial_tree;
    }
    const final_tree = view.find_final_tree(view.ctx, anchor_root) orelse {
        return error.UnknownAnchor;
    };
    assert(std.mem.eql(u8, &final_tree.root(), &anchor_root));
    return final_tree;
}

/// Validates a single standalone transaction (e.g., mempool check) against `parent_tree`
/// and `view` using `ws`, without modifying `parent_tree`.
pub fn validate_tx(
    ws: *Workspace,
    view: StateView,
    parent_tree: Tree,
    t: *const tx.Tx,
    active: rules.Epoch,
    sig_rule: ?Ed25519Rule,
) Error!Summary {
    ws.reset_block();
    defer ws.reset_block();
    var state = BlockState.init(parent_tree);
    const summary = try state.apply_tx(ws, view, t, active, sig_rule);
    assert(ws.interstitial_len == 0);
    assert(state.joinsplit_count == summary.count);
    return summary;
}

// -----------------------------------------------------------------------------
// Unit, Known-Answer, Real-Transaction (Mainnet / Testnet / nu7.zref), and Property Tests
// -----------------------------------------------------------------------------

const sighash = @import("sighash.zig");
const block = @import("block.zig");
const reference = @import("reference.zig");
const vectors = @import("sprout_vectors.zig");

test {
    _ = tree;
    _ = ed25519;
}

fn hex_to_hash(comptime hex_str: *const [64]u8) [32]u8 {
    @setEvalBranchQuota(20_000);
    comptime assert(hex_str.len == 64);
    var out: [32]u8 = undefined;
    const written = std.fmt.hexToBytes(&out, hex_str) catch unreachable;
    assert(written.len == 32);
    return out;
}

fn display_hex_to_hash(comptime hex_str: *const [64]u8) [32]u8 {
    comptime assert(hex_str.len == 64);
    var out = hex_to_hash(hex_str);
    std.mem.reverse(u8, &out);
    assert(out.len == 32);
    return out;
}

const TestStore = struct {
    final_trees: [8]InterstitialEntry = undefined,
    final_len: u32 = 0,
    spent_nfs: [16]codec.Hash = undefined,
    spent_len: u32 = 0,

    fn add_final(self: *TestStore, t: Tree) void {
        assert(self.final_len < self.final_trees.len);
        self.final_trees[self.final_len] = .{ .root = t.root(), .tree = t };
        self.final_len += 1;
        assert(self.final_len <= self.final_trees.len);
    }

    fn add_spent(self: *TestStore, nf: codec.Hash) void {
        assert(self.spent_len < self.spent_nfs.len);
        self.spent_nfs[self.spent_len] = nf;
        self.spent_len += 1;
        assert(self.spent_len <= self.spent_nfs.len);
    }

    fn find_final_cb(ctx: *const anyopaque, anchor_root: codec.Hash) ?Tree {
        const self: *const TestStore = @ptrCast(@alignCast(ctx));
        assert(self.final_len <= self.final_trees.len);
        var i: u32 = 0;
        while (i < self.final_len) : (i += 1) {
            if (std.mem.eql(u8, &self.final_trees[i].root, &anchor_root)) {
                return self.final_trees[i].tree;
            }
        }
        assert(i == self.final_len);
        return null;
    }

    fn has_nf_cb(ctx: *const anyopaque, nf: codec.Hash) bool {
        const self: *const TestStore = @ptrCast(@alignCast(ctx));
        assert(self.spent_len <= self.spent_nfs.len);
        var i: u32 = 0;
        while (i < self.spent_len) : (i += 1) {
            if (std.mem.eql(u8, &self.spent_nfs[i], &nf)) return true;
        }
        assert(i == self.spent_len);
        return false;
    }

    fn view(self: *const TestStore) StateView {
        assert(self.final_len <= self.final_trees.len);
        assert(self.spent_len <= self.spent_nfs.len);
        return .{
            .ctx = self,
            .find_final_tree = find_final_cb,
            .has_nullifier = has_nf_cb,
        };
    }
};

const SynthJs = struct {
    vpub_old: u64 = 0,
    vpub_new: u64 = 0,
    anchor: codec.Hash,
    nf0: codec.Hash,
    nf1: codec.Hash,
    cm0: codec.Hash,
    cm1: codec.Hash,
};

fn build_signed_joinsplit_tx(
    out: []u8,
    version: u32,
    branch_id: u32,
    items: []const SynthJs,
    seed: [32]u8,
    coinbase: bool,
) !tx.Tx {
    assert(version >= 2 and version <= 4);
    assert(items.len >= 1 and items.len <= 8);
    const StdEd25519 = std.crypto.sign.Ed25519;
    const kp = try StdEd25519.KeyPair.generateDeterministic(seed);
    const pk_bytes = kp.public_key.toBytes();

    var w = codec.Writer{ .bytes = out };
    const ver_wire: u32 = if (version >= 3) overwinter_flag | version else version;
    try w.int(u32, ver_wire);
    if (version >= 3) try w.int(u32, tx.groups[version]);

    if (coinbase) {
        try w.compact(1);
        try w.put(&codec.zero);
        try w.int(u32, 0xffff_ffff);
        try w.compact(2);
        try w.put(&.{ 0x01, 0x01 });
        try w.int(u32, 0xffff_ffff);
    } else {
        try w.compact(0);
    }
    try w.compact(0); // outputs
    try w.int(u32, 0); // lock_time
    if (version >= 3) try w.int(u32, 0); // expiry
    if (version == 4) {
        try w.int(i64, 0); // valueBalanceSapling
        try w.compact(0); // spends
        try w.compact(0); // outputs
    }
    try w.compact(items.len);
    const stride: u32 = if (version == 4) joinsplit_v4_len else joinsplit_v2_len;
    for (items) |it| {
        var js_buf: [joinsplit_v2_len]u8 = @splat(0);
        std.mem.writeInt(u64, js_buf[off_vpub_old..][0..8], it.vpub_old, .little);
        std.mem.writeInt(u64, js_buf[off_vpub_new..][0..8], it.vpub_new, .little);
        @memcpy(js_buf[off_anchor..][0..32], &it.anchor);
        @memcpy(js_buf[off_nf0..][0..32], &it.nf0);
        @memcpy(js_buf[off_nf1..][0..32], &it.nf1);
        @memcpy(js_buf[off_cm0..][0..32], &it.cm0);
        @memcpy(js_buf[off_cm1..][0..32], &it.cm1);
        try w.put(js_buf[0..stride]);
    }
    try w.put(&pk_bytes);
    const sig_pos = w.pos;
    var zero_sig: [64]u8 = @splat(0);
    try w.put(&zero_sig);

    const unsigned_tx = try tx.Tx.decode(w.written());
    if (coinbase) return unsigned_tx;
    const sh = try joinsplit_sighash(&unsigned_tx, branch_id);
    const sig = try kp.sign(&sh, null);
    @memcpy(out[sig_pos..][0..64], &sig.toBytes());
    return try tx.Tx.decode(w.written());
}

test "known-answer hSig vectors (zcashd test_joinsplit.cpp)" {
    // From zcashd src/gtest/test_joinsplit.cpp#L252 (MIT) via zakura-consensus groth16/vectors.rs.
    // Original vectors use uint256S() display order, reversed here to wire byte order.
    const Vec = struct {
        seed: *const [64]u8,
        nf0: *const [64]u8,
        nf1: *const [64]u8,
        pk: *const [64]u8,
        expected: *const [64]u8,
    };
    const cases = [_]Vec{
        .{
            .seed = "6161616161616161616161616161616161616161616161616161616161616161",
            .nf0 = "6262626262626262626262626262626262626262626262626262626262626262",
            .nf1 = "6363636363636363636363636363636363636363636363636363636363636363",
            .pk = "6464646464646464646464646464646464646464646464646464646464646464",
            .expected = "a8cba69f1fa329c055756b4af900f8a00b61e44f4cb8a1824ceb58b90a5b8113",
        },
        .{
            .seed = "0000000000000000000000000000000000000000000000000000000000000000",
            .nf0 = "0000000000000000000000000000000000000000000000000000000000000000",
            .nf1 = "0000000000000000000000000000000000000000000000000000000000000000",
            .pk = "0000000000000000000000000000000000000000000000000000000000000000",
            .expected = "697322276b5dd93b12fb1fcbd2144b2960f24c73aac6c6a0811447be1e7f1e19",
        },
        .{
            .seed = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            .nf0 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            .nf1 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            .pk = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            .expected = "4961048919f0ca79d49c9378c36a91a8767060001f4212fe6f7d426f3ccf9f32",
        },
        .{
            .seed = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
            .nf0 = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
            .nf1 = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
            .pk = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
            .expected = "b61110ec162693bc3d9ca7fb0eec3afd2e278e2f41394b3ff11d7cb761ad4b27",
        },
    };
    inline for (cases) |tc| {
        const got = compute_h_sig(
            display_hex_to_hash(tc.seed),
            .{ display_hex_to_hash(tc.nf0), display_hex_to_hash(tc.nf1) },
            display_hex_to_hash(tc.pk),
        );
        const want = display_hex_to_hash(tc.expected);
        try std.testing.expectEqualSlices(u8, &want, &got);
    }
}

test "real Mainnet V2 block 396 JoinSplit: decode, sighash, Ed25519, tree, and state" {
    var raw: [vectors.mainnet_block_396_tx1_len]u8 = undefined;
    vectors.decode_hex(vectors.mainnet_block_396_tx1_len, vectors.mainnet_block_396_tx1_hex, &raw);
    const parsed = try tx.Tx.decode(&raw);
    try std.testing.expectEqual(@as(u32, 2), parsed.version);

    const bundle = (try Bundle.from_tx(&parsed)).?;
    try std.testing.expectEqual(@as(u32, 1), bundle.count);
    try std.testing.expectEqual(ProofKind.bctv14, bundle.proof_kind);

    const js = try bundle.get(0);
    try std.testing.expectEqual(@as(i64, 14_250_000), js.vpub_old);
    try std.testing.expectEqual(@as(i64, 0), js.vpub_new);
    try std.testing.expectEqual(@as(i64, -14_250_000), js.value_balance());
    try std.testing.expectEqual(@as(i64, 14_250_000), js.pool_delta());
    try std.testing.expectEqualSlices(u8, &tree.empty_roots[merkle_depth], &js.anchor);

    // Verify exact legacy V2 Sprout JoinSplit sighash (incl. 64-zero joinSplitSig placeholder).
    const sh_want = hex_to_hash(
        "367012fae94d18740ba0e018e38b709f82d803d53c31b704cc349915a0605b70",
    );
    const sh_got = try joinsplit_sighash(&parsed, 0);
    try std.testing.expectEqualSlices(u8, &sh_want, &sh_got);

    // Verify real Mainnet Ed25519 signature under both historical pre-ZIP-215 and ZIP 215.
    try verify_signature(&parsed, .sprout);
    try verify_signature_with_rule(&parsed, 0, .zip215);

    // Apply full block state from empty Genesis Sprout tree and check block 396 final root!
    var store = TestStore{};
    const empty_tree = Tree.init();
    store.add_final(empty_tree);
    var mem: Memory(.{ .max_interstitial = 4, .max_block_nullifiers = 8 }) = undefined;
    var ws = mem.init();
    var bstate = BlockState.init(empty_tree);
    const summary = try bstate.apply_tx(&ws, store.view(), &parsed, .sprout, null);
    try std.testing.expectEqual(@as(i64, 14_250_000), summary.pool_delta);
    const expected_root = display_hex_to_hash(
        "6a5710d1ca7d079baf1ce6ed1ea1b0756e219e9f3ebb9c0ec5b8ca1ff81c8f06",
    );
    try std.testing.expectEqualSlices(u8, &expected_root, &bstate.final_root());
}

test "real Mainnet V3 Overwinter block 347501 and ZIP 143 2-JoinSplit transactions" {
    var raw: [vectors.mainnet_block_347501_tx2_len]u8 = undefined;
    vectors.decode_hex(
        vectors.mainnet_block_347501_tx2_len,
        vectors.mainnet_block_347501_tx2_hex,
        &raw,
    );
    const parsed = try tx.Tx.decode(&raw);
    try std.testing.expectEqual(@as(u32, 3), parsed.version);

    const bundle = (try Bundle.from_tx(&parsed)).?;
    try std.testing.expectEqual(@as(u32, 1), bundle.count);
    const js = try bundle.get(0);
    try std.testing.expectEqual(@as(i64, 0), js.vpub_old);
    try std.testing.expectEqual(@as(i64, 10_000), js.vpub_new);
    try std.testing.expectEqual(@as(i64, 10_000), js.value_balance());
    try std.testing.expectEqual(@as(i64, -10_000), js.pool_delta());

    const sh_ref = try sighash.compute(&parsed, rules.Epoch.overwinter.branch(), &.{}, null);
    const sh_got = try joinsplit_sighash(&parsed, rules.Epoch.overwinter.branch());
    try std.testing.expectEqualSlices(u8, &sh_ref, &sh_got);
    try verify_signature(&parsed, .overwinter);
    try verify_signature_with_rule(&parsed, rules.Epoch.overwinter.branch(), .zip215);
    // Wrong consensus branch must fail Ed25519 verification!
    try std.testing.expectError(
        error.InvalidSignature,
        verify_signature_with_rule(&parsed, rules.Epoch.sapling.branch(), .zip215),
    );

    // Cross-check src/testdata/sighash-zip143-joinsplit.bin (2 JoinSplits in v3).
    const zip143_tx = try tx.Tx.decode(@embedFile("testdata/sighash-zip143-joinsplit.bin"));
    const zip143_bundle = (try Bundle.from_tx(&zip143_tx)).?;
    try std.testing.expectEqual(@as(u32, 2), zip143_bundle.count);
    const z143_coins = [_]sighash.Coin{
        .{ .value = 0, .script = &.{} },
        .{ .value = 0, .script = &.{} },
    };
    const ow_branch = rules.Epoch.overwinter.branch();
    const z143_ref = try sighash.compute(&zip143_tx, ow_branch, &z143_coins, null);
    const z143_got = try joinsplit_sighash(&zip143_tx, ow_branch);
    try std.testing.expectEqualSlices(u8, &z143_ref, &z143_got);
}

test "real Testnet V4 Sapling block 280003 Groth16 JoinSplit and Canopy ZIP 211 rejection" {
    const parsed = try tx.Tx.decode(&vectors.testnet_block_280003_tx_bytes);
    try std.testing.expectEqual(@as(u32, 4), parsed.version);

    const bundle = (try Bundle.from_tx(&parsed)).?;
    try std.testing.expectEqual(@as(u32, 1), bundle.count);
    try std.testing.expectEqual(ProofKind.groth16, bundle.proof_kind);

    const js = try bundle.get(0);
    try std.testing.expectEqual(@as(i64, 1_000_000_000), js.vpub_old);
    try std.testing.expectEqual(@as(i64, 0), js.vpub_new);
    try std.testing.expectEqual(@as(usize, groth16_proof_len), js.proof.len);

    // Primary input bytes match exact field placement (272 bytes).
    const primary = groth16_primary_input_bytes(&js, bundle.pub_key);
    const expected_hsig = bundle.h_sig(&js);
    try std.testing.expectEqualSlices(u8, &js.anchor, primary[0..32]);
    try std.testing.expectEqualSlices(u8, &expected_hsig, primary[32..64]);
    try std.testing.expectEqual(
        @as(u64, 1_000_000_000),
        std.mem.readInt(u64, primary[256..264], .little),
    );
    try std.testing.expectEqual(@as(u64, 0), std.mem.readInt(u64, primary[264..272], .little));

    // Cross-check V4 ZIP 243 sighash & real Ed25519 signature under Sapling branch.
    const coins = [_]sighash.Coin{.{ .value = 0, .script = &.{} }};
    const sh_ref = try sighash.compute(&parsed, rules.Epoch.sapling.branch(), &coins, null);
    const sh_got = try joinsplit_sighash(&parsed, rules.Epoch.sapling.branch());
    try std.testing.expectEqualSlices(u8, &sh_ref, &sh_got);
    try verify_signature(&parsed, .sapling);
    try verify_signature_with_rule(&parsed, rules.Epoch.sapling.branch(), .zip215);

    // Under Sapling summary succeeds; under Canopy ZIP 211 rejects vpub_old > 0; NU7 rejects v4.
    const sap_sum = try bundle.summarize(.sapling);
    try std.testing.expectEqual(@as(i64, -1_000_000_000), sap_sum.value_balance);
    try std.testing.expectError(error.SproutPoolAddDisabled, bundle.summarize(.canopy));
    try std.testing.expectError(error.UnsupportedByEpoch, bundle.summarize(.nu7));
}

fn synth_item(
    anchor: codec.Hash,
    vpub_old: u64,
    vpub_new: u64,
    nf0_b: u8,
    nf1_b: u8,
    cm0_b: u8,
    cm1_b: u8,
) SynthJs {
    assert(anchor.len == 32);
    const out = SynthJs{
        .vpub_old = vpub_old,
        .vpub_new = vpub_new,
        .anchor = anchor,
        .nf0 = @splat(nf0_b),
        .nf1 = @splat(nf1_b),
        .cm0 = @splat(cm0_b),
        .cm1 = @splat(cm1_b),
    };
    assert(out.nf0[0] == nf0_b and out.cm1[0] == cm1_b);
    return out;
}

test "interstitial anchor chaining, old-anchor base, DAG branching, and cross-tx isolation" {
    var t_old = Tree.init();
    try t_old.append_pair(@splat(0x01), @splat(0x02));
    var t_tip = t_old;
    try t_tip.append_pair(@splat(0x03), @splat(0x04));
    var store = TestStore{};
    store.add_final(t_old);
    store.add_final(t_tip);

    // JS0 cites t_old -> R1 = t_old + (10,11); JS1 cites R1 -> R2; JS2 branches back to R1.
    var t_int1 = t_old;
    try t_int1.append_pair(@splat(0x10), @splat(0x11));
    var t_int2 = t_int1;
    try t_int2.append_pair(@splat(0x12), @splat(0x13));
    const items = [_]SynthJs{
        synth_item(t_old.root(), 0, 500, 0xa0, 0xa1, 0x10, 0x11),
        synth_item(t_int1.root(), 0, 300, 0xa2, 0xa3, 0x12, 0x13),
        synth_item(t_int1.root(), 0, 200, 0xa4, 0xa5, 0x14, 0x15),
    };
    const br = rules.Epoch.canopy.branch();
    var tx_buf: [8192]u8 = undefined;
    const t1 = try build_signed_joinsplit_tx(&tx_buf, 4, br, &items, @splat(0x42), false);

    var mem: Memory(.{ .max_interstitial = 8, .max_block_nullifiers = 16 }) = undefined;
    var ws = mem.init();
    var bstate = BlockState.init(t_tip);
    const sum = try bstate.apply_tx(&ws, store.view(), &t1, .canopy, null);
    try std.testing.expectEqual(@as(u32, 3), sum.count);
    try std.testing.expectEqual(@as(i64, 1000), sum.value_balance);
    try std.testing.expectEqual(@as(i64, -1000), sum.pool_delta);
    try std.testing.expectEqual(@as(usize, 6), ws.block_nullifiers_slice().len);

    // Block tree advances from t_tip (NOT t_old) by all 6 commitments in wire order.
    var expected_block_tree = t_tip;
    try expected_block_tree.append_pair(@splat(0x10), @splat(0x11));
    try expected_block_tree.append_pair(@splat(0x12), @splat(0x13));
    try expected_block_tree.append_pair(@splat(0x14), @splat(0x15));
    try std.testing.expectEqualSlices(u8, &expected_block_tree.root(), &bstate.final_root());

    // Cross-tx isolation: TX2 citing TX1's interstitial R1/R2 or updated block root fails.
    var tx2_buf: [4096]u8 = undefined;
    for ([_]codec.Hash{ t_int1.root(), t_int2.root(), bstate.final_root() }) |bad_anchor| {
        const it2 = [_]SynthJs{synth_item(bad_anchor, 0, 10, 0xb0, 0xb1, 0x20, 0x21)};
        const t2 = try build_signed_joinsplit_tx(&tx2_buf, 4, br, &it2, @splat(0x43), false);
        try std.testing.expectError(
            error.UnknownAnchor,
            bstate.apply_tx(&ws, store.view(), &t2, .canopy, null),
        );
    }
    try std.testing.expectEqual(@as(u32, 3), bstate.joinsplit_count);
    try std.testing.expectEqual(@as(usize, 6), ws.block_nullifiers_slice().len);
}

fn expect_apply_err(
    bstate: *BlockState,
    ws: *Workspace,
    store: *const TestStore,
    buf: []u8,
    active: rules.Epoch,
    items: []const SynthJs,
    seed_byte: u8,
    expected: Error,
) !void {
    assert(items.len >= 1 and items.len <= 8);
    const before_js = bstate.joinsplit_count;
    const built = try build_signed_joinsplit_tx(
        buf,
        4,
        active.branch(),
        items,
        @splat(seed_byte),
        false,
    );
    try std.testing.expectError(
        expected,
        bstate.apply_tx(ws, store.view(), &built, active, null),
    );
    assert(bstate.joinsplit_count == before_js);
}

test "negative nullifier, vpub, and balance overflow checks are atomic" {
    const base = Tree.init();
    const r = base.root();
    var store = TestStore{};
    store.add_final(base);
    store.add_spent(@splat(0xee));

    var mem: Memory(.{ .max_interstitial = 2, .max_block_nullifiers = 4 }) = undefined;
    var ws = mem.init();
    var bstate = BlockState.init(base);
    var buf: [8192]u8 = undefined;
    const max_u64: u64 = @intCast(codec.max_money);

    try expect_apply_err(
        &bstate,
        &ws,
        &store,
        &buf,
        .canopy,
        &.{synth_item(r, 0, 0, 0x11, 0x11, 1, 2)},
        1,
        error.DuplicateNullifier,
    );
    try expect_apply_err(
        &bstate,
        &ws,
        &store,
        &buf,
        .canopy,
        &.{synth_item(r, 0, 0, 0x12, 0xee, 1, 2)},
        2,
        error.NullifierAlreadySpent,
    );
    try expect_apply_err(
        &bstate,
        &ws,
        &store,
        &buf,
        .sapling,
        &.{synth_item(r, 1, 1, 0x13, 0x14, 1, 2)},
        3,
        error.BothVPubsNonZero,
    );
    try expect_apply_err(
        &bstate,
        &ws,
        &store,
        &buf,
        .canopy,
        &.{synth_item(r, 0, max_u64 + 1, 0x15, 0x16, 1, 2)},
        4,
        error.ValueOutOfRange,
    );
    try expect_apply_err(&bstate, &ws, &store, &buf, .canopy, &.{
        synth_item(r, 0, max_u64, 0x17, 0x18, 1, 2),
        synth_item(r, 0, 1, 0x19, 0x1a, 3, 4),
    }, 5, error.BalanceOverflow);
    try std.testing.expectEqual(@as(u32, 0), bstate.joinsplit_count);
    try std.testing.expectEqual(@as(usize, 0), ws.block_nullifiers_slice().len);
}

test "negative coinbase JoinSplit, workspace capacity, intra-tx duplicate nf, and TreeFull" {
    const base = Tree.init();
    const r = base.root();
    var store = TestStore{};
    store.add_final(base);
    var mem: Memory(.{ .max_interstitial = 2, .max_block_nullifiers = 4 }) = undefined;
    var ws = mem.init();
    var bstate = BlockState.init(base);
    var buf: [8192]u8 = undefined;
    const br = rules.Epoch.canopy.branch();

    const t_cb = try build_signed_joinsplit_tx(
        &buf,
        4,
        br,
        &.{synth_item(r, 0, 0, 0x1b, 0x1c, 1, 2)},
        @splat(6),
        true,
    );
    try std.testing.expectError(
        error.CoinbaseHasJoinSplits,
        bstate.apply_tx(&ws, store.view(), &t_cb, .canopy, null),
    );

    const t_3js = try build_signed_joinsplit_tx(&buf, 4, br, &.{
        synth_item(r, 0, 0, 0x20, 0x21, 1, 2),
        synth_item(r, 0, 0, 0x22, 0x23, 3, 4),
        synth_item(r, 0, 0, 0x24, 0x25, 5, 6),
    }, @splat(7), false);
    try std.testing.expectError(
        error.WorkspaceCapacity,
        bstate.apply_tx(&ws, store.view(), &t_3js, .canopy, null),
    );

    const t_dup_tx = try build_signed_joinsplit_tx(&buf, 4, br, &.{
        synth_item(r, 0, 0, 0x71, 0x72, 1, 2),
        synth_item(r, 0, 0, 0x73, 0x71, 3, 4),
    }, @splat(12), false);
    try std.testing.expectError(
        error.DuplicateNullifier,
        bstate.apply_tx(&ws, store.view(), &t_dup_tx, .canopy, null),
    );
    try std.testing.expectEqual(@as(u32, 0), bstate.joinsplit_count);
    try std.testing.expectEqual(@as(usize, 0), ws.block_nullifiers_slice().len);

    // Tree at capacity (2^29 - 1 leaves) rejects a 2-commitment JoinSplit atomically.
    var near_full = Tree.init();
    near_full.left = @splat(0x01);
    near_full.has_left = true;
    near_full.parent_mask = (@as(u32, 1) << (merkle_depth - 1)) - 1;
    near_full.parents = @splat(@splat(0x02));
    try std.testing.expectEqual(max_leaves - 1, near_full.size());
    store.add_final(near_full);
    const t_full = try build_signed_joinsplit_tx(
        &buf,
        4,
        br,
        &.{synth_item(near_full.root(), 0, 0, 0x81, 0x82, 5, 6)},
        @splat(13),
        false,
    );
    var full_state = BlockState.init(near_full);
    try std.testing.expectError(
        error.TreeFull,
        full_state.apply_tx(&ws, store.view(), &t_full, .canopy, null),
    );
    try std.testing.expectEqual(max_leaves - 1, full_state.tree.size());
}

test "ZIP 215 small-order JoinSplit signature passes Canopy and fails pre-Canopy Heartwood" {
    const base_tree = Tree.init();
    var store = TestStore{};
    store.add_final(base_tree);
    var mem: Memory(.{ .max_interstitial = 2, .max_block_nullifiers = 4 }) = undefined;
    var ws = mem.init();

    // Build a V4 JoinSplit transaction and overwrite joinSplitPubKey / joinSplitSig with
    // small-order A = (0, 1) unreduced, R = (0, -1) sign=1, S = 0.
    var raw_buf: [4096]u8 = undefined;
    const t_base = try build_signed_joinsplit_tx(
        &raw_buf,
        4,
        rules.Epoch.canopy.branch(),
        &.{.{
            .vpub_new = 42,
            .anchor = base_tree.root(),
            .nf0 = @splat(0x31),
            .nf1 = @splat(0x32),
            .cm0 = @splat(0x41),
            .cm1 = @splat(0x42),
        }},
        @splat(9),
        false,
    );
    const len = t_base.raw.len;
    const key_off = @intFromPtr(t_base.join_key.ptr) - @intFromPtr(&raw_buf);
    const sig_off = @intFromPtr(t_base.join_signature.ptr) - @intFromPtr(&raw_buf);
    const pk_id_unred = hex_to_hash(
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );
    const r_ord2_sign1 = hex_to_hash(
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );
    @memcpy(raw_buf[key_off..][0..32], &pk_id_unred);
    @memcpy(raw_buf[sig_off..][0..32], &r_ord2_sign1);
    @memset(raw_buf[sig_off + 32 ..][0..32], 0);
    const t_zip215 = try tx.Tx.decode(raw_buf[0..len]);

    // Canopy (.zip215) accepts; Heartwood (.pre_zip215) rejects torsion mismatch;
    // explicit .zip215 override accepts even under Heartwood (checkpointed mode §5.4.5).
    const sum = try validate_tx(&ws, store.view(), base_tree, &t_zip215, .canopy, null);
    try std.testing.expectEqual(@as(i64, 42), sum.value_balance);
    try std.testing.expectError(
        error.InvalidSignature,
        validate_tx(&ws, store.view(), base_tree, &t_zip215, .heartwood, null),
    );
    _ = try validate_tx(&ws, store.view(), base_tree, &t_zip215, .heartwood, .zip215);
}

test "real Mainnet recording fixtures/nu7.zref validates all 401 blocks cleanly" {
    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    var reader = try reference.Reader.init(data);
    var store = TestStore{};
    const empty_tree = Tree.init();
    store.add_final(empty_tree);
    var mem: Memory(.{ .max_interstitial = 8, .max_block_nullifiers = 16 }) = undefined;
    var ws = mem.init();

    var total_txs: u32 = 0;
    var v4_txs: u32 = 0;
    var joinsplit_txs: u32 = 0;
    var idx: u32 = 0;
    while (idx < reference.count) : (idx += 1) {
        const record = try reader.next();
        const parsed = try block.Parsed.parse(record.bytes, .mainnet);
        const active = rules.epoch(.mainnet, record.height);
        var bstate = BlockState.init(empty_tree);
        ws.reset_block();

        var tx_reader = try codec.Reader.init(parsed.transactions);
        var tx_i: u32 = 0;
        while (tx_i < parsed.count) : (tx_i += 1) {
            const parsed_tx = try tx.Tx.read(&tx_reader);
            const summary = try bstate.apply_tx(&ws, store.view(), &parsed_tx, active, null);
            total_txs += 1;
            if (parsed_tx.version == 4) {
                try std.testing.expect(!active.at_least(.nu7));
                v4_txs += 1;
            }
            if (summary.count > 0) joinsplit_txs += 1;
        }
        try std.testing.expectEqual(@as(u32, 0), tx_reader.left());
    }
    try std.testing.expect(total_txs > 401);
    try std.testing.expect(v4_txs <= total_txs);
    try std.testing.expectEqual(@as(u32, 0), joinsplit_txs);
}

test "malformed Tx structs, bad signatures, and out-of-range index fail closed" {
    const base_tree = Tree.init();
    var store = TestStore{};
    store.add_final(base_tree);
    var mem: Memory(.{ .max_interstitial = 4, .max_block_nullifiers = 8 }) = undefined;
    var ws = mem.init();
    const br = rules.Epoch.canopy.branch();

    const t_bad_ver = tx.Tx{ .version = 0 };
    try std.testing.expectError(error.UnsupportedVersion, Bundle.from_tx(&t_bad_ver));
    const t_v7_ok = tx.Tx{ .version = 7 };
    try std.testing.expectEqual(@as(?Bundle, null), try Bundle.from_tx(&t_v7_ok));
    const t_v5_bad = tx.Tx{ .version = 5, .join_key = &codec.zero };
    try std.testing.expectError(error.MalformedBundle, Bundle.from_tx(&t_v5_bad));

    var odd_buf: [100]u8 = @splat(0);
    const t_odd = tx.Tx{ .version = 4, .joinsplits = &odd_buf };
    try std.testing.expectError(error.MalformedBundle, Bundle.from_tx(&t_odd));
    var js_raw: [joinsplit_v4_len]u8 = @splat(0);
    const t_nokey = tx.Tx{ .version = 4, .joinsplits = &js_raw };
    try std.testing.expectError(error.MalformedBundle, Bundle.from_tx(&t_nokey));

    var raw_buf: [4096]u8 = undefined;
    const t_ok = try build_signed_joinsplit_tx(
        &raw_buf,
        4,
        br,
        &.{synth_item(base_tree.root(), 0, 77, 0x51, 0x52, 0x61, 0x62)},
        @splat(11),
        false,
    );
    const b_ok = (try Bundle.from_tx(&t_ok)).?;
    try std.testing.expectError(error.JoinSplitIndexOutOfRange, b_ok.get(1));
    try std.testing.expectError(error.InvalidBranch, joinsplit_sighash(&t_ok, 0));

    // Flip 1 bit in signature scalar S -> InvalidSignature; S >= l -> InvalidSignatureScalar.
    const sig_off = @intFromPtr(t_ok.join_signature.ptr) - @intFromPtr(&raw_buf);
    raw_buf[sig_off + 32] ^= 0x01;
    const t_bad_sig = try tx.Tx.decode(raw_buf[0..t_ok.raw.len]);
    try std.testing.expectError(
        error.InvalidSignature,
        validate_tx(&ws, store.view(), base_tree, &t_bad_sig, .canopy, null),
    );
    @memset(raw_buf[sig_off + 32 ..][0..32], 0xff);
    const t_noncanon_s = try tx.Tx.decode(raw_buf[0..t_ok.raw.len]);
    try std.testing.expectError(
        error.InvalidSignatureScalar,
        validate_tx(&ws, store.view(), base_tree, &t_noncanon_s, .canopy, null),
    );
}

fn random_synth_js(rand: std.Random, anchor: codec.Hash, active: rules.Epoch) SynthJs {
    assert(anchor.len == 32);
    var item = SynthJs{
        .anchor = anchor,
        .nf0 = undefined,
        .nf1 = undefined,
        .cm0 = undefined,
        .cm1 = undefined,
    };
    rand.bytes(&item.nf0);
    rand.bytes(&item.nf1);
    rand.bytes(&item.cm0);
    rand.bytes(&item.cm1);
    const amt: u64 = rand.intRangeAtMost(u64, 0, 100_000);
    if (!active.at_least(.canopy) and rand.boolean()) {
        item.vpub_old = amt;
    } else {
        item.vpub_new = amt;
    }
    assert(item.vpub_old == 0 or item.vpub_new == 0);
    return item;
}

fn run_property_trial(
    rand: std.Random,
    ws: *Workspace,
    tx_buf: []u8,
    trial: u32,
    active: rules.Epoch,
    ver: u32,
) !void {
    var t_older = Tree.init();
    try t_older.append_pair(@splat(@intCast(trial + 1)), @splat(@intCast(trial + 2)));
    var t_parent = t_older;
    try t_parent.append_pair(@splat(@intCast(trial + 3)), @splat(@intCast(trial + 4)));

    var store = TestStore{};
    store.add_final(t_older);
    store.add_final(t_parent);
    var block_tree = t_parent;
    var bstate = BlockState.init(t_parent);
    ws.reset_block();
    var expected_delta: i128 = 0;
    var expected_js: u32 = 0;

    const tx_count: u32 = rand.intRangeAtMost(u32, 1, 3);
    var ti: u32 = 0;
    while (ti < tx_count) : (ti += 1) {
        const js_count: u32 = rand.intRangeAtMost(u32, 1, 4);
        var synth: [4]SynthJs = undefined;
        var interstitials: [4]Tree = undefined;
        var ji: u32 = 0;
        while (ji < js_count) : (ji += 1) {
            const use_int = (ji > 0) and rand.boolean();
            const anchor_tree = if (use_int)
                interstitials[rand.intRangeLessThan(u32, 0, ji)]
            else if (rand.boolean()) t_older else t_parent;
            const item = random_synth_js(rand, anchor_tree.root(), active);
            synth[ji] = item;
            interstitials[ji] = anchor_tree;
            try interstitials[ji].append_pair(item.cm0, item.cm1);
            try block_tree.append_pair(item.cm0, item.cm1);
            expected_delta += @as(i128, @intCast(item.vpub_old)) -
                @as(i128, @intCast(item.vpub_new));
        }
        var seed: [32]u8 = undefined;
        rand.bytes(&seed);
        const signed = try build_signed_joinsplit_tx(
            tx_buf,
            ver,
            active.branch(),
            synth[0..js_count],
            seed,
            false,
        );
        const sum = try bstate.apply_tx(ws, store.view(), &signed, active, null);
        try std.testing.expectEqual(js_count, sum.count);
        expected_js += js_count;
        try std.testing.expectError(
            error.DuplicateNullifier,
            bstate.apply_tx(ws, store.view(), &signed, active, null),
        );
    }
    try std.testing.expectEqual(expected_js, bstate.joinsplit_count);
    try std.testing.expectEqual(expected_delta, bstate.pool_delta);
    try std.testing.expectEqualSlices(u8, &block_tree.root(), &bstate.final_root());
}

test "seeded deterministic property test across V2..V4 multi-JoinSplit blocks" {
    var prng = std.Random.DefaultPrng.init(0x5350_524f_5554_5052);
    var mem: Memory(.{ .max_interstitial = 16, .max_block_nullifiers = 64 }) = undefined;
    var ws = mem.init();
    var tx_buf: [16384]u8 = undefined;
    const epochs = [_]rules.Epoch{ .sprout, .overwinter, .sapling, .canopy };
    const versions = [_]u32{ 2, 3, 4, 4 };
    var trial: u32 = 0;
    while (trial < 12) : (trial += 1) {
        try run_property_trial(
            prng.random(),
            &ws,
            &tx_buf,
            trial,
            epochs[trial % epochs.len],
            versions[trial % versions.len],
        );
    }
}
