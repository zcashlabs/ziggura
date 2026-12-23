//! Native Zig Orchard (V2 / ZIP 212) and Ironwood (V3 / ZIP 2005) zero-OVK coinbase output
//! decryption and full note recovery.
//!
//! Protocol specification references:
//! - Zcash Protocol Specification §4.7.3 (`orchardsend`), §4.20.3 (`DecryptUsingOVK`),
//!   §5.4.1.6 (`DiversifyHash^Orchard`), §5.4.1.9 (`SinsemillaHashToPoint`), §5.4.2
//!   (`PRF^ock_Orchard`, `PRF^expand`), §5.4.3 (`Sym`), §5.4.5.5–§5.4.5.6 (`KA^Orchard`,
//!   `KDF_Orchard`), §5.4.8.4 (`NoteCommit^Orchard`), §5.4.9.6–§5.4.9.8 (Pallas encoding,
//!   `Extract_P`, `GroupHash_P`), §7.1.2 (transaction consensus rules), and §7.5 (Action
//!   encoding).
//! - ZIP 212 (ephemeral key / note plaintext derivation), ZIP 213 (shielded coinbase),
//!   ZIP 224 (Orchard), ZIP 225 (v5), ZIP 229 (v6 / Ironwood), and ZIP 2005 (quantum-recoverable
//!   Ironwood V3 `rcm` derivation with domain separator `0x0B`).
//!
//! Provenance and licenses for fixed protocol constants:
//! - Sinsemilla note commitment generators `note_commit_q = Q("z.cash:Orchard-NoteCommit-M")`
//!   and `note_commit_r = GroupHash_P("z.cash:Orchard-NoteCommit-r", "")` are normatively defined
//!   in Zcash Protocol Specification §5.4.8.4; coordinate literals cross-checked with
//!   `zcash/orchard` (`crates/orchard/src/backend/halo2/constants/{sinsemilla.rs,
//!   fixed_bases/note_commit_r.rs}`, dual-licensed MIT OR Apache-2.0) and independently verified
//!   in tests against `sinsemilla.Domain.init` and `pallas.hash_to_curve`.
//!
//! Extra caller context required outside `verify(bundle, pool)` for full consensus enforcement:
//! - Transaction position / coinbase status (`tx_index == 0` / `Tx.is_coinbase()` in v5/v6, or
//!   `v7_bundles.View.coinbase.present` in v7).
//! - Network, block height, and active epoch: Orchard bundles are invalid before NU5 and during
//!   the pre-NU6.2 freeze window; from NU6.3 onward (§7.1.2) coinbase transactions MUST NOT
//!   contain any Orchard actions (`orchard.count == 0`), only Ironwood V3 actions.
//! - v7 transactions carry pool deltas outside `v7_bundles.Actions` (`View.deltas.ironwood`);
//!   v7 callers can call `verify_raw_actions(a.items, a.count, a.flags, pool)` and compare the
//!   returned sum against `-view.deltas.ironwood`.
//! - Halo 2 Action proofs, RedPallas spend-auth/binding signatures (`orchard_auth.zig`), anchor
//!   history membership, nullifier uniqueness, commitment tree appends (`trees/orchard.zig`),
//!   shielded block budgets (`rules.Budget`), and subsidy/funding reconciliation (`funding.zig`).
//!
//! Core verification uses zero heap allocation, zero recursion, zero I/O, bounded loops, explicit
//! error sets, and fails closed on any non-canonical encoding, domain violation, or mismatch.
const std = @import("std");
const assert = std.debug.assert;
const codec = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const pallas = @import("../../crypto/root.zig").pallas;
const sinsemilla = @import("../../crypto/root.zig").sinsemilla;

const Blake2b256 = std.crypto.hash.blake2.Blake2b256;
const Blake2b512 = std.crypto.hash.blake2.Blake2b512;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

/// Shielded Action pool selector controlling flag rules, lead byte, and `rcm` derivation.
pub const Pool = enum {
    orchard,
    ironwood,
};

/// Explicit fail-closed error set for Orchard and Ironwood coinbase note recovery.
pub const Error = error{
    MalformedBundle,
    InvalidFlags,
    SpendsEnabled,
    OutputsDisabled,
    InvalidBalance,
    BalanceMismatch,
    AmountOverflow,
    InvalidValueCommitment,
    InvalidNullifier,
    InvalidRk,
    InvalidNoteCommitment,
    InvalidEphemeralKey,
    OutCiphertextAuthFailed,
    InvalidTransmissionKey,
    InvalidEphemeralSecret,
    EncCiphertextAuthFailed,
    InvalidLeadByte,
    EphemeralSecretMismatch,
    NoteCommitmentBottom,
    NoteCommitmentMismatch,
    EphemeralKeyMismatch,
};

/// Fully recovered and commitment-verified Orchard or Ironwood output note.
pub const RecoveredNote = struct {
    lead_byte: u8,
    diversifier: [11]u8,
    g_d: [32]u8,
    pk_d: [32]u8,
    value: u64,
    rho: [32]u8,
    rseed: [32]u8,
    psi: [32]u8,
    rcm: [32]u8,
    cmx: [32]u8,
    memo: [512]u8,
};

pub const action_size: u32 = 820;
pub const max_actions: u32 = 65_535;
pub const enc_plaintext_bytes: u32 = 564;
pub const enc_ciphertext_bytes: u32 = 580;
pub const out_plaintext_bytes: u32 = 64;
pub const out_ciphertext_bytes: u32 = 80;
pub const max_money: u64 = @intCast(codec.max_money);

pub const zero_ovk: [32]u8 = @splat(0);
pub const orchard_lead_byte: u8 = 0x02;
pub const ironwood_lead_byte: u8 = 0x03;

const zero_nonce: [12]u8 = @splat(0);

// Wire offsets inside one 820-byte ActionDescription (Zcash Spec §7.5).
const cv_offset: u32 = 0;
const nf_offset: u32 = 32;
const rk_offset: u32 = 64;
const cmx_offset: u32 = 96;
const epk_offset: u32 = 128;
const enc_ct_offset: u32 = 160;
const out_ct_offset: u32 = 740;

// Bundle flag bitmasks (Zcash Spec §7.1.2, ZIP 225, ZIP 229).
const flag_spends_enabled: u8 = 0x01;
const flag_outputs_enabled: u8 = 0x02;
const flag_cross_address_enabled: u8 = 0x04;
const orchard_flag_mask: u8 = flag_spends_enabled | flag_outputs_enabled;
const ironwood_flag_mask: u8 = orchard_flag_mask | flag_cross_address_enabled;

// Personalization strings and PRF^expand domain separators (§4.7.3, §5.4.1.6, §5.4.2, ZIP 2005).
const prf_ock_personalization: [16]u8 = "Zcash_Orchardock".*;
const kdf_orchard_personalization: [16]u8 = "Zcash_OrchardKDF".*;
const prf_expand_personalization: [16]u8 = "Zcash_ExpandSeed".*;
const diversify_personalization = "z.cash:Orchard-gd";
const note_commit_m_domain = "z.cash:Orchard-NoteCommit-M";
const note_commit_r_domain = "z.cash:Orchard-NoteCommit-r";

const prf_expand_orchard_esk: u8 = 0x04;
const prf_expand_orchard_rcm_v2: u8 = 0x05;
const prf_expand_orchard_psi: u8 = 0x09;
const prf_expand_ironwood_rcm_v3: u8 = 0x0b;

// NoteCommit^Orchard bit layout (§5.4.8.4): 256 + 256 + 64 + 255 + 255 = 1086 bits -> 136 bytes.
const note_commit_bits: u32 = 256 + 256 + 64 + 255 + 255;
const note_commit_bytes: u32 = (note_commit_bits + 7) / 8;

fn u256_from_le_bytes(comptime bytes: [32]u8) u256 {
    var acc: u256 = 0;
    var i: u32 = 32;
    while (i > 0) {
        i -= 1;
        acc = (acc << 8) | bytes[i];
    }
    assert(@as(u8, @truncate(acc)) == bytes[0]);
    assert(@as(u8, @truncate(acc >> 248)) == bytes[31]);
    return acc;
}

fn affine_from_le_comptime(comptime x_le: [32]u8, comptime y_le: [32]u8) pallas.Affine {
    @setEvalBranchQuota(50_000);
    const x = pallas.Fp.from_u256_comptime(u256_from_le_bytes(x_le));
    const y = pallas.Fp.from_u256_comptime(u256_from_le_bytes(y_le));
    const point = pallas.Affine.from_xy(x, y) catch unreachable;
    assert(!point.is_identity());
    assert(!point.is_small_order());
    return point;
}

// Zcash Protocol Spec §5.4.8.4: Q("z.cash:Orchard-NoteCommit-M").
// Coordinates cross-checked with zcash/orchard (MIT / Apache-2.0).
const note_commit_q: pallas.Affine = affine_from_le_comptime(
    .{
        93, 116, 168, 64,  9,   186, 14,  50,  42, 221, 70,  253, 90,  15, 150, 197,
        93, 237, 176, 121, 180, 242, 159, 247, 13, 205, 251, 86,  160, 7,  128, 23,
    },
    .{
        99, 172, 73,  115, 90,  10,  39,  135, 158, 94,  219, 129, 136, 18, 34,  136,
        44, 201, 244, 110, 217, 194, 190, 78,  131, 112, 198, 138, 147, 88, 160, 50,
    },
);

// Zcash Protocol Spec §5.4.8.4: GroupHash_P("z.cash:Orchard-NoteCommit-r", "").
// Coordinates cross-checked with zcash/orchard (MIT / Apache-2.0).
const note_commit_r: pallas.Affine = affine_from_le_comptime(
    .{
        19,  110, 252, 15,  72,  44,  2,  44,  124, 164, 20,  252, 92,  197, 158, 35,
        242, 61,  111, 147, 171, 159, 35, 205, 51,  69,  169, 40,  195, 6,   178, 38,
    },
    .{
        227, 55,  207, 34, 198, 83, 65, 195, 246, 220, 224, 35,  120, 192, 199, 121,
        198, 225, 102, 35, 47,  26, 84, 169, 76,  192, 109, 104, 75,  86,  222, 60,
    },
);

comptime {
    assert(action_size == 32 * 5 + enc_ciphertext_bytes + out_ciphertext_bytes);
    assert(out_ct_offset + out_ciphertext_bytes == action_size);
    assert(enc_ct_offset + enc_ciphertext_bytes == out_ct_offset);
    assert(enc_ciphertext_bytes == enc_plaintext_bytes + ChaCha20Poly1305.tag_length);
    assert(out_ciphertext_bytes == out_plaintext_bytes + ChaCha20Poly1305.tag_length);
    assert(ChaCha20Poly1305.key_length == 32);
    assert(ChaCha20Poly1305.nonce_length == 12);
    assert(ChaCha20Poly1305.tag_length == 16);
    assert(note_commit_bits == 1086);
    assert(note_commit_bytes == 136);
    assert(note_commit_bits <= sinsemilla.max_bits);
    assert(diversify_personalization.len == 17);
    assert(orchard_flag_mask == 0x03);
    assert(ironwood_flag_mask == 0x07);
    assert(!note_commit_q.is_identity());
    assert(!note_commit_r.is_identity());
}

const ActionHeader = struct {
    cv_bytes: [32]u8,
    rho_bytes: [32]u8,
    cmx: pallas.Fp,
    cmx_bytes: [32]u8,
    epk: pallas.Point,
    epk_bytes: [32]u8,
};

/// Verifies all coinbase outputs of an Orchard or Ironwood `transaction.Actions` bundle under the
/// all-zero outgoing viewing key (`[0u8; 32]`), enforcing pool flag domain rules, canonical action
/// encodings, AEAD authentication, pool-specific lead byte and `rcm` derivation, Sinsemilla note
/// commitment reconstruction, ephemeral key consistency, and `-bundle.balance == sum`.
///
/// Returns the exact sum of recovered output note values in zatoshi (`<= max_money`).
pub fn verify(bundle: *const tx.Actions, pool: Pool) Error!u64 {
    if (bundle.count == 0) {
        if (bundle.items.len != 0) return error.MalformedBundle;
        if (bundle.flags != 0) return error.InvalidFlags;
        if (bundle.balance != 0) return error.InvalidBalance;
        return 0;
    }
    if (bundle.balance > 0 or bundle.balance < -codec.max_money) {
        return error.InvalidBalance;
    }
    const total = try verify_raw_actions(bundle.items, bundle.count, bundle.flags, pool);
    const expected: u64 = @intCast(-bundle.balance);
    if (total != expected) return error.BalanceMismatch;
    assert(total <= max_money);
    assert(bundle.balance == -@as(i64, @intCast(total)));
    return total;
}

/// Verifies a slice of packed 820-byte coinbase Actions with explicit `count`, `flags`, and `pool`
/// under `zero_ovk`, returning the checked sum of recovered output note values (`<= max_money`).
/// Suitable for v7 bundles where pool value deltas live outside the Actions struct.
pub fn verify_raw_actions(
    items: []const u8,
    count: u32,
    flags: u8,
    pool: Pool,
) Error!u64 {
    if (count == 0) {
        if (items.len != 0) return error.MalformedBundle;
        if (flags != 0) return error.InvalidFlags;
        return 0;
    }
    if (count > max_actions) return error.MalformedBundle;
    const expected_bytes: usize = @as(usize, count) * action_size;
    if (items.len != expected_bytes) return error.MalformedBundle;
    try validate_coinbase_flags(flags, pool);

    var total: u64 = 0;
    var idx: u32 = 0;
    while (idx < count) : (idx += 1) {
        const offset: usize = @as(usize, idx) * action_size;
        assert(offset + action_size <= items.len);
        const raw_action: *const [action_size]u8 = items[offset..][0..action_size];
        const note = try recover_coinbase_action(raw_action, pool);
        if (note.value > max_money - total) return error.AmountOverflow;
        total += note.value;
    }
    assert(idx == count);
    assert(total <= max_money);
    return total;
}

fn validate_coinbase_flags(flags: u8, pool: Pool) Error!void {
    const allowed: u8 = switch (pool) {
        .orchard => orchard_flag_mask,
        .ironwood => ironwood_flag_mask,
    };
    if ((flags & ~allowed) != 0) return error.InvalidFlags;
    if ((flags & flag_spends_enabled) != 0) return error.SpendsEnabled;
    if ((flags & flag_outputs_enabled) == 0) return error.OutputsDisabled;
    assert((flags & flag_spends_enabled) == 0);
    assert((flags & flag_outputs_enabled) != 0);
}

/// Executes §4.20.3 `DecryptUsingOVK` for a single 820-byte coinbase Action under `zero_ovk`.
pub fn recover_coinbase_action(
    raw_action: *const [action_size]u8,
    pool: Pool,
) Error!RecoveredNote {
    assert(raw_action.len == action_size);
    const note = try recover_action_with_ovk(raw_action, zero_ovk, pool);
    assert(note.lead_byte == expected_lead_byte(pool));
    return note;
}

/// Executes §4.20.3 `DecryptUsingOVK` for a single 820-byte Orchard or Ironwood Action with `ovk`.
/// Validates all five 32-byte header encodings, decrypts `out_ciphertext` and `enc_ciphertext`,
/// enforces pool lead-byte and `rcm` rules, and verifies both `cmx` and `epk = [esk] g_d`.
pub fn recover_action_with_ovk(
    raw_action: *const [action_size]u8,
    ovk: [32]u8,
    pool: Pool,
) Error!RecoveredNote {
    const header = try parse_action_header(raw_action);
    const enc_ct: *const [enc_ciphertext_bytes]u8 =
        raw_action[enc_ct_offset..][0..enc_ciphertext_bytes];
    const out_ct: *const [out_ciphertext_bytes]u8 =
        raw_action[out_ct_offset..][0..out_ciphertext_bytes];

    const ock = derive_ock(ovk, header.cv_bytes, header.cmx_bytes, header.epk_bytes);
    const out_pt = try decrypt_out_ciphertext(out_ct, ock);
    const pk_d_bytes: [32]u8 = out_pt[0..32].*;
    const esk_bytes: [32]u8 = out_pt[32..64].*;

    // §4.20.3 / §5.4.5.5: pk_d in P* (non-identity), esk in F*_{r_P} (non-zero canonical).
    const pk_d = pallas.Point.from_bytes_non_identity(pk_d_bytes) catch {
        return error.InvalidTransmissionKey;
    };
    const esk = pallas.Fq.from_bytes(esk_bytes) catch return error.InvalidEphemeralSecret;
    if (esk.is_zero()) return error.InvalidEphemeralSecret;

    const shared = pk_d.mul(esk);
    assert(!pk_d.is_identity());
    assert(!shared.is_identity());
    const k_enc = derive_k_enc(shared.to_bytes(), header.epk_bytes);
    const note_pt = try decrypt_enc_ciphertext(enc_ct, k_enc);

    return recover_plaintext_note(&note_pt, &header, pk_d_bytes, esk, pool);
}

fn parse_action_header(raw_action: *const [action_size]u8) Error!ActionHeader {
    const cv_bytes: [32]u8 = raw_action[cv_offset..][0..32].*;
    const rho_bytes: [32]u8 = raw_action[nf_offset..][0..32].*;
    const rk_bytes: [32]u8 = raw_action[rk_offset..][0..32].*;
    const cmx_bytes: [32]u8 = raw_action[cmx_offset..][0..32].*;
    const epk_bytes: [32]u8 = raw_action[epk_offset..][0..32].*;

    // §7.5: cv_net is a canonical Pallas point (identity permitted); rk and epk are non-identity.
    _ = pallas.Point.from_bytes(cv_bytes) catch return error.InvalidValueCommitment;
    const rho = pallas.Fp.from_bytes(rho_bytes) catch return error.InvalidNullifier;
    const rk = pallas.Point.from_bytes_non_identity(rk_bytes) catch return error.InvalidRk;
    const cmx = pallas.Fp.from_bytes(cmx_bytes) catch return error.InvalidNoteCommitment;
    const epk = pallas.Point.from_bytes_non_identity(epk_bytes) catch {
        return error.InvalidEphemeralKey;
    };
    assert((rho.to_bytes()[31] & 0x80) == 0);
    assert(!rk.is_identity() and !epk.is_identity());
    return .{
        .cv_bytes = cv_bytes,
        .rho_bytes = rho_bytes,
        .cmx = cmx,
        .cmx_bytes = cmx_bytes,
        .epk = epk,
        .epk_bytes = epk_bytes,
    };
}

fn recover_plaintext_note(
    note_pt: *const [enc_plaintext_bytes]u8,
    header: *const ActionHeader,
    pk_d_bytes: [32]u8,
    esk: pallas.Fq,
    pool: Pool,
) Error!RecoveredNote {
    const lead = note_pt[0];
    if (lead != expected_lead_byte(pool)) return error.InvalidLeadByte;

    const diversifier: [11]u8 = note_pt[1..12].*;
    const value = std.mem.readInt(u64, note_pt[12..20], .little);
    const rseed: [32]u8 = note_pt[20..52].*;
    const memo: [512]u8 = note_pt[52..564].*;

    const esk_derived = derive_esk(rseed, header.rho_bytes);
    if (esk_derived.is_zero() or !esk_derived.eql(esk)) return error.EphemeralSecretMismatch;

    const g_d = diversify_hash(diversifier);
    const g_d_bytes = g_d.to_bytes();
    const psi = derive_psi(rseed, header.rho_bytes);
    const psi_bytes = psi.to_bytes();
    const rcm = switch (pool) {
        .orchard => derive_rcm_v2(rseed, header.rho_bytes),
        .ironwood => derive_rcm_v3(
            rseed,
            g_d_bytes,
            pk_d_bytes,
            value,
            header.rho_bytes,
            psi_bytes,
        ),
    };

    const cmx_derived = note_commit_x(
        g_d_bytes,
        pk_d_bytes,
        value,
        header.rho_bytes,
        psi_bytes,
        rcm,
    ) orelse return error.NoteCommitmentBottom;
    if (!cmx_derived.eql(header.cmx)) return error.NoteCommitmentMismatch;

    const epk_derived = g_d.mul(esk);
    if (!epk_derived.eql(header.epk)) return error.EphemeralKeyMismatch;
    assert(!g_d.is_identity());
    assert(std.mem.eql(u8, &epk_derived.to_bytes(), &header.epk_bytes));

    return .{
        .lead_byte = lead,
        .diversifier = diversifier,
        .g_d = g_d_bytes,
        .pk_d = pk_d_bytes,
        .value = value,
        .rho = header.rho_bytes,
        .rseed = rseed,
        .psi = psi_bytes,
        .rcm = rcm.to_bytes(),
        .cmx = header.cmx_bytes,
        .memo = memo,
    };
}

fn expected_lead_byte(pool: Pool) u8 {
    const lead: u8 = switch (pool) {
        .orchard => orchard_lead_byte,
        .ironwood => ironwood_lead_byte,
    };
    assert(lead == 0x02 or lead == 0x03);
    assert((pool == .orchard) == (lead == 0x02));
    return lead;
}

/// Computes `PRF^ock_Orchard(ovk, cv_net, cmx, epk)` (§5.4.2; shared by Orchard and Ironwood).
pub fn derive_ock(
    ovk: [32]u8,
    cv_bytes: [32]u8,
    cmx_bytes: [32]u8,
    epk_bytes: [32]u8,
) [32]u8 {
    comptime assert(Blake2b256.digest_length == 32);
    var hasher = Blake2b256.init(.{ .context = prf_ock_personalization });
    hasher.update(&ovk);
    hasher.update(&cv_bytes);
    hasher.update(&cmx_bytes);
    hasher.update(&epk_bytes);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    assert(out.len == 32);
    return out;
}

/// Computes `KDF_Orchard(shared_secret, epk)` (§5.4.5.6; shared by Orchard and Ironwood).
pub fn derive_k_enc(shared_secret_bytes: [32]u8, epk_bytes: [32]u8) [32]u8 {
    comptime assert(Blake2b256.digest_length == 32);
    var hasher = Blake2b256.init(.{ .context = kdf_orchard_personalization });
    hasher.update(&shared_secret_bytes);
    hasher.update(&epk_bytes);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    assert(out.len == 32);
    return out;
}

/// Computes `DiversifyHash^Orchard(d)` (§5.4.1.6), substituting the empty-message fallback if
/// `GroupHash_P("z.cash:Orchard-gd", d)` ever evaluates to the Pallas identity point.
pub fn diversify_hash(diversifier: [11]u8) pallas.Point {
    const point = pallas.hash_to_curve(diversify_personalization, &diversifier) catch unreachable;
    if (!point.is_identity()) {
        assert(!point.is_small_order());
        assert(point.eql(point));
        return point;
    }
    const fallback = pallas.hash_to_curve(diversify_personalization, &.{}) catch unreachable;
    assert(!fallback.is_identity());
    assert(!fallback.is_small_order());
    return fallback;
}

/// Computes 64-byte `PRF^expand_rseed([domain_sep] || rho)` (§5.4.2).
pub fn prf_expand_rho(rseed: [32]u8, domain_sep: u8, rho_bytes: [32]u8) [64]u8 {
    comptime assert(Blake2b512.digest_length == 64);
    var hasher = Blake2b512.init(.{ .context = prf_expand_personalization });
    hasher.update(&rseed);
    hasher.update(&[_]u8{domain_sep});
    hasher.update(&rho_bytes);
    var out: [64]u8 = undefined;
    hasher.final(&out);
    assert(out.len == 64);
    return out;
}

/// Derives `esk = ToScalar^Orchard(PRF^expand_rseed([0x04] || rho))` (§4.7.3).
pub fn derive_esk(rseed: [32]u8, rho_bytes: [32]u8) pallas.Fq {
    const wide = prf_expand_rho(rseed, prf_expand_orchard_esk, rho_bytes);
    const scalar = pallas.Fq.from_bytes_wide(wide);
    assert((scalar.to_bytes()[31] & 0x80) == 0);
    assert(scalar.eql(scalar));
    return scalar;
}

/// Derives `psi = ToBase^Orchard(PRF^expand_rseed([0x09] || rho))` (§4.7.3).
pub fn derive_psi(rseed: [32]u8, rho_bytes: [32]u8) pallas.Fp {
    const wide = prf_expand_rho(rseed, prf_expand_orchard_psi, rho_bytes);
    const elem = pallas.Fp.from_bytes_wide(wide);
    assert((elem.to_bytes()[31] & 0x80) == 0);
    assert(elem.eql(elem));
    return elem;
}

/// Derives Orchard V2 trapdoor `rcm = ToScalar^Orchard(PRF^expand_rseed([0x05] || rho))` (§4.7.3).
pub fn derive_rcm_v2(rseed: [32]u8, rho_bytes: [32]u8) pallas.Fq {
    const wide = prf_expand_rho(rseed, prf_expand_orchard_rcm_v2, rho_bytes);
    const scalar = pallas.Fq.from_bytes_wide(wide);
    assert((scalar.to_bytes()[31] & 0x80) == 0);
    assert(scalar.eql(scalar));
    return scalar;
}

/// Derives Ironwood V3 quantum-recoverable `rcm` per ZIP 2005:
/// `ToScalar^Orchard(PRF^expand_rseed([0x0B] || g_d || pk_d || le64(v) || rho || psi))`.
pub fn derive_rcm_v3(
    rseed: [32]u8,
    g_d_bytes: [32]u8,
    pk_d_bytes: [32]u8,
    value: u64,
    rho_bytes: [32]u8,
    psi_bytes: [32]u8,
) pallas.Fq {
    comptime assert(Blake2b512.digest_length == 64);
    assert((rho_bytes[31] & 0x80) == 0);
    assert((psi_bytes[31] & 0x80) == 0);
    var value_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &value_le, value, .little);

    var hasher = Blake2b512.init(.{ .context = prf_expand_personalization });
    hasher.update(&rseed);
    hasher.update(&[_]u8{prf_expand_ironwood_rcm_v3});
    hasher.update(&g_d_bytes);
    hasher.update(&pk_d_bytes);
    hasher.update(&value_le);
    hasher.update(&rho_bytes);
    hasher.update(&psi_bytes);

    var wide: [64]u8 = undefined;
    hasher.final(&wide);
    const scalar = pallas.Fq.from_bytes_wide(wide);
    assert((scalar.to_bytes()[31] & 0x80) == 0);
    return scalar;
}

/// Packs the exact 1086-bit `NoteCommit^Orchard` message into 136 little-endian bytes (§5.4.8.4):
/// `g_d*(256) || pk_d*(256) || le64(v)(64) || rho(255) || psi(255)`.
fn pack_note_commit_bits(
    g_d_bytes: [32]u8,
    pk_d_bytes: [32]u8,
    value: u64,
    rho_bytes: [32]u8,
    psi_bytes: [32]u8,
) [note_commit_bytes]u8 {
    assert((rho_bytes[31] & 0x80) == 0);
    assert((psi_bytes[31] & 0x80) == 0);

    var buf: [note_commit_bytes]u8 = @splat(0);
    @memcpy(buf[0..32], &g_d_bytes);
    @memcpy(buf[32..64], &pk_d_bytes);
    std.mem.writeInt(u64, buf[64..72], value, .little);
    @memcpy(buf[72..104], &rho_bytes);

    // rho occupies bits [576..831), leaving bit 7 of byte 103 clear for psi bit 0.
    assert((buf[103] & 0x80) == 0);
    var i: u32 = 0;
    while (i < 32) : (i += 1) {
        buf[103 + i] |= (psi_bytes[i] & 1) << 7;
        buf[104 + i] = psi_bytes[i] >> 1;
    }
    assert((buf[135] & 0xc0) == 0);
    return buf;
}

/// Computes extracted note commitment `cmx = Extract_P(NoteCommit^Orchard_rcm(...))` (§5.4.8.4).
/// Returns null if the internal Sinsemilla hash hits an incomplete-addition exception (⊥).
pub fn note_commit_x(
    g_d_bytes: [32]u8,
    pk_d_bytes: [32]u8,
    value: u64,
    rho_bytes: [32]u8,
    psi_bytes: [32]u8,
    rcm: pallas.Fq,
) ?pallas.Fp {
    const packed_bits = pack_note_commit_bits(g_d_bytes, pk_d_bytes, value, rho_bytes, psi_bytes);
    const domain = sinsemilla.Domain.from_q(note_commit_q.to_point());
    const hash_opt = domain.hash_bits_to_point(&packed_bits, note_commit_bits) catch unreachable;
    const msg_point = hash_opt orelse return null;
    const blind = note_commit_r.to_point().mul(rcm);
    const cm = msg_point.add(blind);
    const cmx = cm.to_x();
    assert(!msg_point.is_identity());
    assert((cmx.to_bytes()[31] & 0x80) == 0);
    return cmx;
}

fn decrypt_out_ciphertext(
    ciphertext: *const [out_ciphertext_bytes]u8,
    ock: [32]u8,
) Error![out_plaintext_bytes]u8 {
    var plaintext: [out_plaintext_bytes]u8 = undefined;
    const tag: [ChaCha20Poly1305.tag_length]u8 = ciphertext[out_plaintext_bytes..].*;
    ChaCha20Poly1305.decrypt(
        &plaintext,
        ciphertext[0..out_plaintext_bytes],
        tag,
        &.{},
        zero_nonce,
        ock,
    ) catch return error.OutCiphertextAuthFailed;
    assert(plaintext.len == out_plaintext_bytes);
    assert(tag.len == 16);
    return plaintext;
}

fn decrypt_enc_ciphertext(
    ciphertext: *const [enc_ciphertext_bytes]u8,
    k_enc: [32]u8,
) Error![enc_plaintext_bytes]u8 {
    var plaintext: [enc_plaintext_bytes]u8 = undefined;
    const tag: [ChaCha20Poly1305.tag_length]u8 = ciphertext[enc_plaintext_bytes..].*;
    ChaCha20Poly1305.decrypt(
        &plaintext,
        ciphertext[0..enc_plaintext_bytes],
        tag,
        &.{},
        zero_nonce,
        k_enc,
    ) catch return error.EncCiphertextAuthFailed;
    assert(plaintext.len == enc_plaintext_bytes);
    assert(tag.len == 16);
    return plaintext;
}

// ============================================================================
// Tests (generators, bit packing, upstream vectors, real mainnet blocks, mutations, property)
// ============================================================================

const TestEncryptParams = struct {
    ovk: [32]u8 = zero_ovk,
    cv_bytes: [32]u8,
    rho_bytes: [32]u8,
    rk_bytes: [32]u8,
    diversifier: [11]u8,
    pk_d_bytes: [32]u8,
    value: u64,
    rseed: [32]u8,
    memo: [512]u8 = @splat(0xf6),
    pool: Pool,
    lead_override: ?u8 = null,
    esk_override: ?pallas.Fq = null,
    rcm_override: ?pallas.Fq = null,
    cmx_override: ?[32]u8 = null,
    epk_override: ?[32]u8 = null,
    out_pk_d_override: ?[32]u8 = null,
    out_esk_override: ?[32]u8 = null,
};

fn build_test_action(params: TestEncryptParams) [action_size]u8 {
    const g_d = diversify_hash(params.diversifier);
    const g_d_bytes = g_d.to_bytes();
    const pk_d = pallas.Point.from_bytes_non_identity(params.pk_d_bytes) catch unreachable;
    const esk = params.esk_override orelse derive_esk(params.rseed, params.rho_bytes);
    const psi_bytes = derive_psi(params.rseed, params.rho_bytes).to_bytes();
    const rcm = params.rcm_override orelse switch (params.pool) {
        .orchard => derive_rcm_v2(params.rseed, params.rho_bytes),
        .ironwood => derive_rcm_v3(
            params.rseed,
            g_d_bytes,
            params.pk_d_bytes,
            params.value,
            params.rho_bytes,
            psi_bytes,
        ),
    };
    const cmx_bytes = params.cmx_override orelse
        note_commit_x(
            g_d_bytes,
            params.pk_d_bytes,
            params.value,
            params.rho_bytes,
            psi_bytes,
            rcm,
        ).?.to_bytes();
    const epk_bytes = params.epk_override orelse g_d.mul(esk).to_bytes();

    var note_pt: [enc_plaintext_bytes]u8 = undefined;
    note_pt[0] = params.lead_override orelse expected_lead_byte(params.pool);
    @memcpy(note_pt[1..12], &params.diversifier);
    std.mem.writeInt(u64, note_pt[12..20], params.value, .little);
    @memcpy(note_pt[20..52], &params.rseed);
    @memcpy(note_pt[52..564], &params.memo);

    const k_enc = derive_k_enc(pk_d.mul(esk).to_bytes(), epk_bytes);
    const ock = derive_ock(params.ovk, params.cv_bytes, cmx_bytes, epk_bytes);

    var out_pt: [out_plaintext_bytes]u8 = undefined;
    @memcpy(out_pt[0..32], &(params.out_pk_d_override orelse params.pk_d_bytes));
    @memcpy(out_pt[32..64], &(params.out_esk_override orelse esk.to_bytes()));

    assert(!g_d.is_identity());
    assert(!pk_d.is_identity());
    return seal_test_action(
        params.cv_bytes,
        params.rho_bytes,
        params.rk_bytes,
        cmx_bytes,
        epk_bytes,
        &note_pt,
        &out_pt,
        k_enc,
        ock,
    );
}

fn seal_test_action(
    cv_bytes: [32]u8,
    rho_bytes: [32]u8,
    rk_bytes: [32]u8,
    cmx_bytes: [32]u8,
    epk_bytes: [32]u8,
    note_pt: *const [enc_plaintext_bytes]u8,
    out_pt: *const [out_plaintext_bytes]u8,
    k_enc: [32]u8,
    ock: [32]u8,
) [action_size]u8 {
    var raw: [action_size]u8 = undefined;
    @memcpy(raw[cv_offset..][0..32], &cv_bytes);
    @memcpy(raw[nf_offset..][0..32], &rho_bytes);
    @memcpy(raw[rk_offset..][0..32], &rk_bytes);
    @memcpy(raw[cmx_offset..][0..32], &cmx_bytes);
    @memcpy(raw[epk_offset..][0..32], &epk_bytes);

    var enc_tag: [16]u8 = undefined;
    ChaCha20Poly1305.encrypt(
        raw[enc_ct_offset..][0..enc_plaintext_bytes],
        &enc_tag,
        note_pt,
        &.{},
        zero_nonce,
        k_enc,
    );
    @memcpy(raw[enc_ct_offset + enc_plaintext_bytes ..][0..16], &enc_tag);

    var out_tag: [16]u8 = undefined;
    ChaCha20Poly1305.encrypt(
        raw[out_ct_offset..][0..out_plaintext_bytes],
        &out_tag,
        out_pt,
        &.{},
        zero_nonce,
        ock,
    );
    @memcpy(raw[out_ct_offset + out_plaintext_bytes ..][0..16], &out_tag);
    assert(raw.len == action_size);
    assert(std.mem.eql(u8, raw[cv_offset..][0..32], &cv_bytes));
    return raw;
}

fn pack_note_commit_bits_reference(
    g_d_bytes: [32]u8,
    pk_d_bytes: [32]u8,
    value: u64,
    rho_bytes: [32]u8,
    psi_bytes: [32]u8,
) [note_commit_bytes]u8 {
    var out: [note_commit_bytes]u8 = @splat(0);
    var value_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &value_le, value, .little);

    var pos: u32 = 0;
    const chunks = [_]struct { bytes: []const u8, bits: u32 }{
        .{ .bytes = &g_d_bytes, .bits = 256 },
        .{ .bytes = &pk_d_bytes, .bits = 256 },
        .{ .bytes = &value_le, .bits = 64 },
        .{ .bytes = &rho_bytes, .bits = 255 },
        .{ .bytes = &psi_bytes, .bits = 255 },
    };
    for (chunks) |chunk| {
        for (0..chunk.bits) |b| {
            const bit: u8 = (chunk.bytes[b >> 3] >> @intCast(b & 7)) & 1;
            out[pos >> 3] |= bit << @intCast(pos & 7);
            pos += 1;
        }
    }
    assert(pos == note_commit_bits);
    assert((out[note_commit_bytes - 1] & 0xc0) == 0);
    return out;
}

test "comptime NoteCommit generators match GroupHash_P and Sinsemilla Domain.init" {
    const domain = try sinsemilla.Domain.init(note_commit_m_domain);
    try std.testing.expect(domain.q.to_affine().eql(note_commit_q));

    const r_point = try pallas.hash_to_curve(note_commit_r_domain, "");
    try std.testing.expect(r_point.to_affine().eql(note_commit_r));

    const fallback = try pallas.hash_to_curve(diversify_personalization, &.{});
    try std.testing.expect(!fallback.is_identity());
    const d0: [11]u8 = @splat(0);
    const g0 = diversify_hash(d0);
    try std.testing.expect(g0.eql(try pallas.hash_to_curve(diversify_personalization, &d0)));
}

test "pack_note_commit_bits matches bit-by-bit reference across edge patterns" {
    const max_fp = pallas.Fp.zero.sub(pallas.Fp.one).to_bytes();
    const alt_a = pallas.Fp.from_bytes_wide([_]u8{0x55} ** 64).to_bytes();
    const alt_b = pallas.Fp.from_bytes_wide([_]u8{0xaa} ** 64).to_bytes();
    const zero_fp = pallas.Fp.zero.to_bytes();

    const cases = [_]struct {
        gd: [32]u8,
        pkd: [32]u8,
        val: u64,
        rho: [32]u8,
        psi: [32]u8,
    }{
        .{ .gd = @splat(0), .pkd = @splat(0), .val = 0, .rho = zero_fp, .psi = zero_fp },
        .{
            .gd = @splat(0xff),
            .pkd = @splat(0x55),
            .val = std.math.maxInt(u64),
            .rho = max_fp,
            .psi = max_fp,
        },
        .{ .gd = alt_a, .pkd = alt_b, .val = 0x0123_4567_89ab_cdef, .rho = alt_a, .psi = alt_b },
        .{ .gd = alt_b, .pkd = alt_a, .val = 1, .rho = alt_b, .psi = max_fp },
    };
    for (cases) |tc| {
        const fast = pack_note_commit_bits(tc.gd, tc.pkd, tc.val, tc.rho, tc.psi);
        const ref = pack_note_commit_bits_reference(tc.gd, tc.pkd, tc.val, tc.rho, tc.psi);
        try std.testing.expectEqualSlices(u8, &ref, &fast);
    }
}

test "published zcash-test-vectors key_components V2 Orchard and V3 Ironwood ZIP-2005" {
    const vectors = @import("../../testing/root.zig").orchard_recovery_vectors;
    const kv = vectors.key_components_v0;

    const g_d_bytes = diversify_hash(kv.default_d).to_bytes();
    const psi_bytes = derive_psi(kv.note_rseed, kv.note_rho).to_bytes();

    // Orchard V2 commitment.
    const rcm_v2 = derive_rcm_v2(kv.note_rseed, kv.note_rho);
    const cmx_v2 = note_commit_x(
        g_d_bytes,
        kv.default_pk_d,
        kv.note_v,
        kv.note_rho,
        psi_bytes,
        rcm_v2,
    ).?;
    try std.testing.expectEqualSlices(u8, &kv.note_cmx, &cmx_v2.to_bytes());

    // Ironwood V3 (ZIP 2005) quantum-recoverable rcm and commitment.
    const rcm_v3 = derive_rcm_v3(
        kv.note_rseed,
        g_d_bytes,
        kv.default_pk_d,
        kv.note_v,
        kv.note_rho,
        psi_bytes,
    );
    try std.testing.expectEqualSlices(u8, &kv.note_qr_rcm, &rcm_v3.to_bytes());
    const cmx_v3 = note_commit_x(
        g_d_bytes,
        kv.default_pk_d,
        kv.note_v,
        kv.note_rho,
        psi_bytes,
        rcm_v3,
    ).?;
    try std.testing.expectEqualSlices(u8, &kv.note_qr_cmx, &cmx_v3.to_bytes());
}

test "published zcash-test-vectors non-zero and zero-OVK note encryption vectors" {
    const vectors = @import("../../testing/root.zig").orchard_recovery_vectors;
    const rk_bytes = pallas.Point.spend_auth_base.to_bytes();

    // 1. Non-zero OVK vector from orchard_note_encryption.py.
    const v0 = vectors.note_encryption_v0;
    try std.testing.expectEqual(v0.ock, derive_ock(v0.ovk, v0.cv_net, v0.cmx, v0.ephemeral_key));
    try std.testing.expectEqual(v0.k_enc, derive_k_enc(v0.shared_secret, v0.ephemeral_key));
    try std.testing.expectEqual(v0.esk, derive_esk(v0.rseed, v0.rho).to_bytes());

    var raw_nz: [action_size]u8 = undefined;
    @memcpy(raw_nz[cv_offset..][0..32], &v0.cv_net);
    @memcpy(raw_nz[nf_offset..][0..32], &v0.rho);
    @memcpy(raw_nz[rk_offset..][0..32], &rk_bytes);
    @memcpy(raw_nz[cmx_offset..][0..32], &v0.cmx);
    @memcpy(raw_nz[epk_offset..][0..32], &v0.ephemeral_key);
    @memcpy(raw_nz[enc_ct_offset..][0..enc_ciphertext_bytes], &v0.c_enc);
    @memcpy(raw_nz[out_ct_offset..][0..out_ciphertext_bytes], &v0.c_out);

    const rec_nz = try recover_action_with_ovk(&raw_nz, v0.ovk, .orchard);
    try std.testing.expectEqual(orchard_lead_byte, rec_nz.lead_byte);
    try std.testing.expectEqual(v0.v, rec_nz.value);
    try std.testing.expectEqual(v0.default_d, rec_nz.diversifier);
    try std.testing.expectEqual(v0.default_pk_d, rec_nz.pk_d);
    try std.testing.expectEqual(v0.rseed, rec_nz.rseed);
    try std.testing.expectEqualSlices(u8, &v0.memo, &rec_nz.memo);
    try std.testing.expectError(
        error.OutCiphertextAuthFailed,
        recover_coinbase_action(&raw_nz, .orchard),
    );

    // 2. Zero-OVK vector from Zebra / zakura-test ORCHARD_NOTE_ENCRYPTION_ZERO_VECTOR[0].
    const zv = vectors.note_encryption_zero_v0;
    try std.testing.expectEqual(zv.ock, derive_ock(zero_ovk, zv.cv_net, zv.cmx, zv.ephemeral_key));
    try std.testing.expectEqual(zv.k_enc, derive_k_enc(zv.shared_secret, zv.ephemeral_key));

    var raw_z: [action_size]u8 = undefined;
    @memcpy(raw_z[cv_offset..][0..32], &zv.cv_net);
    @memcpy(raw_z[nf_offset..][0..32], &zv.rho);
    @memcpy(raw_z[rk_offset..][0..32], &rk_bytes);
    @memcpy(raw_z[cmx_offset..][0..32], &zv.cmx);
    @memcpy(raw_z[epk_offset..][0..32], &zv.ephemeral_key);
    @memcpy(raw_z[enc_ct_offset..][0..enc_ciphertext_bytes], &zv.c_enc);
    @memcpy(raw_z[out_ct_offset..][0..out_ciphertext_bytes], &zv.c_out);

    const rec_z = try recover_coinbase_action(&raw_z, .orchard);
    try std.testing.expectEqual(zv.v, rec_z.value);
    try std.testing.expectEqual(zv.default_d, rec_z.diversifier);
    try std.testing.expectEqual(zv.default_pk_d, rec_z.pk_d);
    try std.testing.expectEqualSlices(u8, &zv.memo, &rec_z.memo);
    try std.testing.expectError(error.InvalidLeadByte, recover_coinbase_action(&raw_z, .ironwood));

    // Re-encrypt the exact same zero-OVK note fields in Ironwood V3 domain and verify separation.
    const raw_v3 = build_test_action(.{
        .cv_bytes = zv.cv_net,
        .rho_bytes = zv.rho,
        .rk_bytes = rk_bytes,
        .diversifier = zv.default_d,
        .pk_d_bytes = zv.default_pk_d,
        .value = zv.v,
        .rseed = zv.rseed,
        .memo = zv.memo,
        .pool = .ironwood,
    });
    const rec_v3 = try recover_coinbase_action(&raw_v3, .ironwood);
    try std.testing.expectEqual(ironwood_lead_byte, rec_v3.lead_byte);
    try std.testing.expectEqual(zv.v, rec_v3.value);
    try std.testing.expectError(error.InvalidLeadByte, recover_coinbase_action(&raw_v3, .orchard));
}

test "all 401 recorded Mainnet blocks in fixtures/nu7.zref (runtime test load only)" {
    const reference = @import("../../testing/root.zig").reference;
    const block = @import("../block.zig");

    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    var ref_reader = try reference.Reader.init(data);
    var coinbases_checked: u32 = 0;
    var ironwood_cb_bundles: u32 = 0;
    var ironwood_cb_actions: u32 = 0;
    var ironwood_cb_value_total: u64 = 0;
    var non_cb_orchard_rejected: u32 = 0;
    var non_cb_ironwood_rejected: u32 = 0;
    var non_cb_ironwood_zero_ovk: u32 = 0;
    var mutated_real_cb: bool = false;

    for (0..reference.count) |_| {
        const rec = try ref_reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tx_reader = try codec.Reader.init(parsed.transactions);

        for (0..parsed.count) |tx_idx| {
            const t = try tx.Tx.read(&tx_reader);
            if (tx_idx == 0) {
                coinbases_checked += 1;
                try std.testing.expectEqual(@as(u64, 0), try verify(&t.orchard, .orchard));
                const iw_sum = try verify(&t.ironwood, .ironwood);
                try std.testing.expectEqual(@as(u64, @intCast(-t.ironwood.balance)), iw_sum);
                if (t.ironwood.count > 0) {
                    ironwood_cb_bundles += 1;
                    ironwood_cb_actions += t.ironwood.count;
                    ironwood_cb_value_total += iw_sum;
                    // Cross-pool rejection: Ironwood coinbase must fail under Orchard domain.
                    try std.testing.expectError(
                        error.InvalidFlags,
                        verify(&t.ironwood, .orchard),
                    );
                    var cleared_flags = t.ironwood;
                    cleared_flags.flags &= orchard_flag_mask;
                    try std.testing.expectError(
                        error.InvalidLeadByte,
                        verify(&cleared_flags, .orchard),
                    );
                    if (!mutated_real_cb) {
                        try check_real_mainnet_cb_mutations(t.ironwood.items[0..action_size]);
                        mutated_real_cb = true;
                    }
                }
            } else {
                if (t.orchard.count > 0) {
                    const raw0: *const [action_size]u8 = t.orchard.items[0..action_size];
                    try std.testing.expectError(
                        error.OutCiphertextAuthFailed,
                        recover_coinbase_action(raw0, .orchard),
                    );
                    try std.testing.expect(std.meta.isError(verify(&t.orchard, .orchard)));
                    non_cb_orchard_rejected += 1;
                }
                if (t.ironwood.count > 0) {
                    const raw0: *const [action_size]u8 = t.ironwood.items[0..action_size];
                    if (recover_coinbase_action(raw0, .ironwood)) |note| {
                        // Public zero-OVK shielding tx on mainnet: must still enforce V3 domain.
                        try std.testing.expectEqual(ironwood_lead_byte, note.lead_byte);
                        try std.testing.expect(note.value <= max_money);
                        try std.testing.expectError(
                            error.InvalidLeadByte,
                            recover_coinbase_action(raw0, .orchard),
                        );
                        non_cb_ironwood_zero_ovk += 1;
                    } else |err| {
                        try std.testing.expectEqual(error.OutCiphertextAuthFailed, err);
                        non_cb_ironwood_rejected += 1;
                    }
                    if ((t.ironwood.flags & flag_spends_enabled) != 0) {
                        try std.testing.expect(std.meta.isError(verify(&t.ironwood, .ironwood)));
                    }
                }
            }
        }
    }

    try std.testing.expectEqual(reference.count, coinbases_checked);
    try std.testing.expectEqual(@as(u32, 18), ironwood_cb_bundles);
    try std.testing.expect(ironwood_cb_actions >= 18);
    try std.testing.expect(ironwood_cb_value_total > 0);
    try std.testing.expect(mutated_real_cb);
    try std.testing.expect(non_cb_orchard_rejected > 0);
    try std.testing.expect(non_cb_ironwood_rejected > 0);
    try std.testing.expect(non_cb_ironwood_zero_ovk > 0);
}

fn check_real_mainnet_cb_mutations(raw_cb: *const [action_size]u8) !void {
    assert(raw_cb.len == action_size);
    const note = try recover_coinbase_action(raw_cb, .ironwood);
    assert(note.lead_byte == ironwood_lead_byte);

    var bad = raw_cb.*;
    bad[out_ct_offset + out_ciphertext_bytes - 1] ^= 0x01;
    try std.testing.expectError(
        error.OutCiphertextAuthFailed,
        recover_coinbase_action(&bad, .ironwood),
    );

    bad = raw_cb.*;
    bad[enc_ct_offset + enc_ciphertext_bytes - 1] ^= 0x01;
    try std.testing.expectError(
        error.EncCiphertextAuthFailed,
        recover_coinbase_action(&bad, .ironwood),
    );

    bad = raw_cb.*;
    @memset(bad[rk_offset..][0..32], 0);
    try std.testing.expectError(error.InvalidRk, recover_coinbase_action(&bad, .ironwood));

    bad = raw_cb.*;
    @memset(bad[epk_offset..][0..32], 0);
    try std.testing.expectError(
        error.InvalidEphemeralKey,
        recover_coinbase_action(&bad, .ironwood),
    );

    bad = raw_cb.*;
    @memset(bad[cmx_offset..][0..32], 0xff);
    try std.testing.expectError(
        error.InvalidNoteCommitment,
        recover_coinbase_action(&bad, .ironwood),
    );
}

test "real historical NU5 and NU6.3/NU7 mainnet blocks across Orchard and Ironwood pools" {
    const block = @import("../block.zig");
    const fixtures = [_][]const u8{
        @embedFile("../../testdata/mainnet/main-1687106.bin"),
        @embedFile("../../testdata/mainnet/main-1687108.bin"),
        @embedFile("../../testdata/mainnet/main-1687121.bin"),
        @embedFile("../../testdata/mainnet/main-3543338.bin"),
        @embedFile("../../testdata/mainnet/main-3543405.bin"),
        @embedFile("../../testdata/mainnet/main-3543691.bin"),
    };

    var orchard_actions_rejected: u32 = 0;
    var ironwood_actions_rejected: u32 = 0;
    var ironwood_zero_ovk_recovered: u32 = 0;
    for (fixtures) |raw_block| {
        const parsed = try block.Parsed.parse(raw_block, .mainnet);
        var tx_reader = try codec.Reader.init(parsed.transactions);
        for (0..parsed.count) |tx_idx| {
            const t = try tx.Tx.read(&tx_reader);
            if (tx_idx == 0) {
                _ = try verify(&t.orchard, .orchard);
                _ = try verify(&t.ironwood, .ironwood);
                continue;
            }
            if (t.orchard.count > 0) {
                const raw0: *const [action_size]u8 = t.orchard.items[0..action_size];
                try std.testing.expectError(
                    error.OutCiphertextAuthFailed,
                    recover_coinbase_action(raw0, .orchard),
                );
                orchard_actions_rejected += 1;
            }
            if (t.ironwood.count > 0) {
                const raw0: *const [action_size]u8 = t.ironwood.items[0..action_size];
                if (recover_coinbase_action(raw0, .ironwood)) |note| {
                    try std.testing.expectEqual(ironwood_lead_byte, note.lead_byte);
                    try std.testing.expectError(
                        error.InvalidLeadByte,
                        recover_coinbase_action(raw0, .orchard),
                    );
                    ironwood_zero_ovk_recovered += 1;
                } else |err| {
                    try std.testing.expectEqual(error.OutCiphertextAuthFailed, err);
                    ironwood_actions_rejected += 1;
                }
            }
        }
    }
    try std.testing.expect(orchard_actions_rejected > 0);
    try std.testing.expect(ironwood_actions_rejected > 0);
    try std.testing.expect(ironwood_zero_ovk_recovered > 0);
}

fn check_action_mutations_for_pool(pool: Pool) !void {
    const vectors = @import("../../testing/root.zig").orchard_recovery_vectors;
    const zv = vectors.note_encryption_zero_v0;
    const rk_bytes = pallas.Point.spend_auth_base.to_bytes();
    const base_params = TestEncryptParams{
        .cv_bytes = zv.cv_net,
        .rho_bytes = zv.rho,
        .rk_bytes = rk_bytes,
        .diversifier = zv.default_d,
        .pk_d_bytes = zv.default_pk_d,
        .value = 12_345_678,
        .rseed = zv.rseed,
        .pool = pool,
    };
    const valid = build_test_action(base_params);
    const recovered = try recover_coinbase_action(&valid, pool);
    assert(recovered.lead_byte == expected_lead_byte(pool));
    try std.testing.expectEqual(@as(u64, 12_345_678), recovered.value);

    // Canonical identity cv_net ([0; 32]) is valid when encrypted with it; non-canonical fails.
    var id_cv = base_params;
    id_cv.cv_bytes = @splat(0);
    const valid_id_cv = build_test_action(id_cv);
    try std.testing.expectEqual(
        @as(u64, 12_345_678),
        (try recover_coinbase_action(&valid_id_cv, pool)).value,
    );

    var bad = valid;
    @memset(bad[cv_offset..][0..32], 0xff);
    try std.testing.expectError(error.InvalidValueCommitment, recover_coinbase_action(&bad, pool));

    bad = valid;
    @memset(bad[nf_offset..][0..32], 0xff);
    try std.testing.expectError(error.InvalidNullifier, recover_coinbase_action(&bad, pool));

    bad = valid;
    @memset(bad[rk_offset..][0..32], 0); // Identity rk forbidden.
    try std.testing.expectError(error.InvalidRk, recover_coinbase_action(&bad, pool));

    bad = valid;
    @memset(bad[cmx_offset..][0..32], 0xff);
    try std.testing.expectError(error.InvalidNoteCommitment, recover_coinbase_action(&bad, pool));

    bad = valid;
    @memset(bad[epk_offset..][0..32], 0); // Identity epk forbidden.
    try std.testing.expectError(error.InvalidEphemeralKey, recover_coinbase_action(&bad, pool));

    bad = valid;
    bad[out_ct_offset + out_ciphertext_bytes - 1] ^= 1;
    try std.testing.expectError(error.OutCiphertextAuthFailed, recover_coinbase_action(&bad, pool));

    bad = valid;
    bad[enc_ct_offset + enc_ciphertext_bytes - 1] ^= 1;
    try std.testing.expectError(error.EncCiphertextAuthFailed, recover_coinbase_action(&bad, pool));
    assert(bad.len == action_size);
}

fn test_base_params(pool: Pool) TestEncryptParams {
    const vectors = @import("../../testing/root.zig").orchard_recovery_vectors;
    const zv = vectors.note_encryption_zero_v0;
    const params = TestEncryptParams{
        .cv_bytes = zv.cv_net,
        .rho_bytes = zv.rho,
        .rk_bytes = pallas.Point.spend_auth_base.to_bytes(),
        .diversifier = zv.default_d,
        .pk_d_bytes = zv.default_pk_d,
        .value = 500_000,
        .rseed = zv.rseed,
        .pool = pool,
    };
    assert(params.value <= max_money);
    assert(params.pool == pool);
    return params;
}

fn check_forged_out_plaintext_mutations(pool: Pool) !void {
    const base_params = test_base_params(pool);
    assert(base_params.pool == pool);

    // Identity pk_d inside out_plaintext.
    var p = base_params;
    p.out_pk_d_override = @splat(0);
    const bad_pkd = build_test_action(p);
    try std.testing.expectError(
        error.InvalidTransmissionKey,
        recover_coinbase_action(&bad_pkd, pool),
    );

    // Zero esk and non-canonical esk inside out_plaintext.
    p = base_params;
    p.out_esk_override = @splat(0);
    const zero_esk_act = build_test_action(p);
    try std.testing.expectError(
        error.InvalidEphemeralSecret,
        recover_coinbase_action(&zero_esk_act, pool),
    );
    p.out_esk_override = @splat(0xff);
    const noncanon_esk_act = build_test_action(p);
    try std.testing.expectError(
        error.InvalidEphemeralSecret,
        recover_coinbase_action(&noncanon_esk_act, pool),
    );

    // Wrong esk != PRF^expand(rseed, 0x04, rho).
    p = base_params;
    p.esk_override = pallas.Fq.from_u64(42);
    const bad_esk = build_test_action(p);
    try std.testing.expectError(
        error.EphemeralSecretMismatch,
        recover_coinbase_action(&bad_esk, pool),
    );
    assert(bad_esk.len == action_size);
}

fn check_forged_note_plaintext_mutations(pool: Pool) !void {
    const base_params = test_base_params(pool);
    assert(base_params.pool == pool);

    // Wrong lead bytes (0x00, 0x01, 0x04, and opposite pool lead byte).
    const other_lead: u8 = if (pool == .orchard) ironwood_lead_byte else orchard_lead_byte;
    for ([_]u8{ 0x00, 0x01, 0x04, other_lead }) |lead| {
        var p = base_params;
        p.lead_override = lead;
        const bad_lead = build_test_action(p);
        try std.testing.expectError(
            error.InvalidLeadByte,
            recover_coinbase_action(&bad_lead, pool),
        );
    }

    // Wrong cmx (re-encrypted under ock with wrong cmx) -> NoteCommitmentMismatch.
    var p = base_params;
    p.cmx_override = pallas.Fp.from_u64(999).to_bytes();
    const bad_cmx = build_test_action(p);
    try std.testing.expectError(
        error.NoteCommitmentMismatch,
        recover_coinbase_action(&bad_cmx, pool),
    );

    // Wrong rcm formula (cross-pool rcm with matching lead byte) -> NoteCommitmentMismatch.
    p = base_params;
    const g_d_bytes = diversify_hash(base_params.diversifier).to_bytes();
    const psi_bytes = derive_psi(base_params.rseed, base_params.rho_bytes).to_bytes();
    p.rcm_override = switch (pool) {
        .orchard => derive_rcm_v3(
            base_params.rseed,
            g_d_bytes,
            base_params.pk_d_bytes,
            base_params.value,
            base_params.rho_bytes,
            psi_bytes,
        ),
        .ironwood => derive_rcm_v2(base_params.rseed, base_params.rho_bytes),
    };
    const cross_rcm = build_test_action(p);
    try std.testing.expectError(
        error.NoteCommitmentMismatch,
        recover_coinbase_action(&cross_rcm, pool),
    );

    // Wrong epk (valid non-identity point, re-encrypted under ock + k_enc) -> EphemeralKeyMismatch.
    p = base_params;
    p.epk_override = pallas.Point.generator.to_bytes();
    const bad_epk = build_test_action(p);
    try std.testing.expectError(
        error.EphemeralKeyMismatch,
        recover_coinbase_action(&bad_epk, pool),
    );
    assert(bad_epk.len == action_size);
}

test "exhaustive action header and forged-plaintext mutations for Orchard and Ironwood" {
    for ([_]Pool{ .orchard, .ironwood }) |pool| {
        try check_action_mutations_for_pool(pool);
        try check_forged_out_plaintext_mutations(pool);
        try check_forged_note_plaintext_mutations(pool);
    }
}

test "bundle-level domain, flag, balance, and overflow restrictions" {
    const vectors = @import("../../testing/root.zig").orchard_recovery_vectors;
    const zv = vectors.note_encryption_zero_v0;
    const rk_bytes = pallas.Point.spend_auth_base.to_bytes();

    // Empty bundle checks.
    const empty: tx.Actions = .{};
    try std.testing.expectEqual(@as(u64, 0), try verify(&empty, .orchard));
    try std.testing.expectEqual(@as(u64, 0), try verify(&empty, .ironwood));
    try std.testing.expectError(
        error.InvalidFlags,
        verify(&tx.Actions{ .flags = 0x02 }, .orchard),
    );
    try std.testing.expectError(
        error.InvalidBalance,
        verify(&tx.Actions{ .balance = -1 }, .ironwood),
    );
    try std.testing.expectError(
        error.MalformedBundle,
        verify(&tx.Actions{ .items = &[_]u8{0} }, .orchard),
    );

    const a_orchard = build_test_action(.{
        .cv_bytes = zv.cv_net,
        .rho_bytes = zv.rho,
        .rk_bytes = rk_bytes,
        .diversifier = zv.default_d,
        .pk_d_bytes = zv.default_pk_d,
        .value = 100_000,
        .rseed = zv.rseed,
        .pool = .orchard,
    });
    const a_ironwood = build_test_action(.{
        .cv_bytes = zv.cv_net,
        .rho_bytes = zv.rho,
        .rk_bytes = rk_bytes,
        .diversifier = zv.default_d,
        .pk_d_bytes = zv.default_pk_d,
        .value = 250_000,
        .rseed = zv.rseed,
        .pool = .ironwood,
    });

    // Valid flags: Orchard accepts 0x02 only; Ironwood accepts 0x02 and 0x06.
    const b_orch = tx.Actions{
        .items = &a_orchard,
        .count = 1,
        .flags = 0x02,
        .balance = -100_000,
    };
    try std.testing.expectEqual(@as(u64, 100_000), try verify(&b_orch, .orchard));

    var b_iw = tx.Actions{
        .items = &a_ironwood,
        .count = 1,
        .flags = 0x06,
        .balance = -250_000,
    };
    try std.testing.expectEqual(@as(u64, 250_000), try verify(&b_iw, .ironwood));
    b_iw.flags = 0x02;
    try std.testing.expectEqual(@as(u64, 250_000), try verify(&b_iw, .ironwood));

    // Flag rejections: Orchard bit 2, reserved bits, spends enabled, outputs disabled.
    var bad = b_orch;
    bad.flags = 0x06;
    try std.testing.expectError(error.InvalidFlags, verify(&bad, .orchard));
    bad.flags = 0x0a;
    try std.testing.expectError(error.InvalidFlags, verify(&bad, .orchard));
    b_iw.flags = 0x08;
    try std.testing.expectError(error.InvalidFlags, verify(&b_iw, .ironwood));
    bad.flags = 0x03;
    try std.testing.expectError(error.SpendsEnabled, verify(&bad, .orchard));
    bad.flags = 0x00;
    try std.testing.expectError(error.OutputsDisabled, verify(&bad, .orchard));
    b_iw.flags = 0x04;
    try std.testing.expectError(error.OutputsDisabled, verify(&b_iw, .ironwood));

    // Malformed length / count bounds.
    bad = b_orch;
    bad.items = a_orchard[0 .. action_size - 1];
    try std.testing.expectError(error.MalformedBundle, verify(&bad, .orchard));
    bad = b_orch;
    bad.count = max_actions + 1;
    try std.testing.expectError(error.MalformedBundle, verify(&bad, .orchard));

    // Balance bounds and mismatch.
    bad = b_orch;
    bad.balance = 1;
    try std.testing.expectError(error.InvalidBalance, verify(&bad, .orchard));
    bad.balance = -codec.max_money - 1;
    try std.testing.expectError(error.InvalidBalance, verify(&bad, .orchard));
    bad.balance = -99_999;
    try std.testing.expectError(error.BalanceMismatch, verify(&bad, .orchard));

    // Multi-action sum exceeding max_money -> AmountOverflow.
    const half_plus = max_money / 2 + 1;
    const big = build_test_action(.{
        .cv_bytes = zv.cv_net,
        .rho_bytes = zv.rho,
        .rk_bytes = rk_bytes,
        .diversifier = zv.default_d,
        .pk_d_bytes = zv.default_pk_d,
        .value = half_plus,
        .rseed = zv.rseed,
        .pool = .ironwood,
    });
    var two_big: [action_size * 2]u8 = undefined;
    @memcpy(two_big[0..action_size], &big);
    @memcpy(two_big[action_size..], &big);
    try std.testing.expectError(
        error.AmountOverflow,
        verify_raw_actions(&two_big, 2, 0x06, .ironwood),
    );
}

test "seeded property roundtrip and single-byte mutation fail-closed across both pools" {
    var prng = std.Random.DefaultPrng.init(0x0cc4_a2d1_5e3d_2005);
    const rand = prng.random();

    for ([_]Pool{ .orchard, .ironwood }) |pool| {
        const flags: u8 = if (pool == .orchard) 0x02 else 0x06;
        const other_pool: Pool = if (pool == .orchard) .ironwood else .orchard;

        for (0..8) |case_idx| {
            const n_actions: u32 = @intCast((case_idx % 3) + 1);
            var buf: [action_size * 3]u8 = undefined;
            var expected_sum: u64 = 0;

            for (0..n_actions) |a_idx| {
                var d: [11]u8 = undefined;
                rand.bytes(&d);
                var rseed: [32]u8 = undefined;
                rand.bytes(&rseed);
                var wide: [64]u8 = undefined;
                rand.bytes(&wide);
                const rho_bytes = pallas.Fp.from_bytes_wide(wide).to_bytes();
                rand.bytes(&wide);
                const ivk = pallas.Fq.from_bytes_wide(wide);
                const pk_d_bytes = diversify_hash(d).mul(
                    if (ivk.is_zero()) pallas.Fq.one else ivk,
                ).to_bytes();
                const cv_bytes = if (a_idx == 0 and (case_idx & 1) == 0)
                    [_]u8{0} ** 32
                else blk: {
                    const scalar = pallas.Fq.from_u64(case_idx + 1);
                    break :blk pallas.Point.value_commit_v_base.mul(scalar).to_bytes();
                };
                const value: u64 = if (a_idx == 2) 0 else rand.intRangeAtMost(u64, 1, 50_000_000);
                expected_sum += value;

                const act = build_test_action(.{
                    .cv_bytes = cv_bytes,
                    .rho_bytes = rho_bytes,
                    .rk_bytes = pallas.Point.spend_auth_base.to_bytes(),
                    .diversifier = d,
                    .pk_d_bytes = pk_d_bytes,
                    .value = value,
                    .rseed = rseed,
                    .pool = pool,
                });
                @memcpy(buf[a_idx * action_size ..][0..action_size], &act);
            }

            const slice = buf[0 .. n_actions * action_size];
            const bundle = tx.Actions{
                .items = slice,
                .count = n_actions,
                .flags = flags,
                .balance = -@as(i64, @intCast(expected_sum)),
            };
            try std.testing.expectEqual(expected_sum, try verify(&bundle, pool));

            // Cross-pool rejection.
            const raw0: *const [action_size]u8 = slice[0..action_size];
            try std.testing.expectError(
                error.InvalidLeadByte,
                recover_coinbase_action(raw0, other_pool),
            );

            // Random single-byte flips across all regions of an 820-byte action must fail closed.
            for (0..6) |_| {
                var mutated: [action_size]u8 = raw0.*;
                const pos = rand.uintLessThan(u32, action_size);
                // Skipping rk interior valid-point collisions: rk is verified non-identity only.
                if (pos >= rk_offset and pos < cmx_offset) continue;
                mutated[pos] ^= @as(u8, 1) << rand.int(u3);
                try std.testing.expect(std.meta.isError(recover_coinbase_action(&mutated, pool)));
            }
        }
    }
}
