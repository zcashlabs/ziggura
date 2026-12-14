//! Native Zig Orchard and Ironwood RedPallas authorization verification and
//! Halo 2 public-input statement construction for Zcash v5 and v6 bundles.
//!
//! Protocol and provenance:
//!   - Zcash Protocol Specification §4.6 (Action Descriptions), §4.14 (Value
//!     Balance and Binding Signature), §4.17.4 (Action Statement), §5.4.7
//!     (RedPallas), §5.4.9.6 (Pallas encoding), and §7.1 (v5/v6 flags & layout).
//!   - ZIP 224 (Orchard), ZIP 225 (v5 format), ZIP 229 (v6 / Ironwood), and
//!     the identity-`rk` / identity-`epk` consensus hardening from `orchard`
//!     (`crates/orchard/src/{action.rs,bundle.rs,circuit.rs,value.rs}`,
//!     MIT OR Apache-2.0, https://github.com/zcash/orchard and
//!     https://github.com/zakura-core/common).

const std = @import("std");
const assert = std.debug.assert;
const codec = @import("../../common/root.zig").codec;
const pallas = @import("../../crypto/root.zig").pallas;
const transaction = @import("../../chain/root.zig").transaction;

/// Shielded Action value pool selector for v5/v6 flag and statement rules.
pub const Pool = enum {
    orchard,
    ironwood,
};

/// Explicit fail-closed error set for Action bundle verification and statement encoding.
pub const Error = error{
    MalformedBundle,
    InvalidActionIndex,
    InvalidFlags,
    InvalidPoolVersion,
    InvalidBalance,
    InvalidAnchor,
    InvalidValueCommitment,
    InvalidNullifier,
    InvalidVerificationKey,
    IdentityVerificationKey,
    InvalidNoteCommitment,
    InvalidEphemeralKey,
    InvalidSpendSignature,
    InvalidBindingSignature,
};

const action_len: u32 = 820;
const signature_len: u32 = 64;
const max_actions: u32 = codec.max_message / action_len;

// Wire offsets inside one 820-byte Orchard / Ironwood Action (Zcash Spec §7.1).
const cv_offset: u32 = 0;
const nf_offset: u32 = 32;
const rk_offset: u32 = 64;
const cmx_offset: u32 = 96;
const epk_offset: u32 = 128;

// Bundle flag bitmasks (Zcash Spec §7.1, ZIP 225, ZIP 229).
const flag_spends_enabled: u8 = 0x01;
const flag_outputs_enabled: u8 = 0x02;
const flag_cross_address_enabled: u8 = 0x04;
const flags_reserved_mask: u8 = 0xf8;

// Halo 2 Action circuit public-input slot indices (10 elements).
const slot_anchor: u32 = 0;
const slot_cv_net_x: u32 = 1;
const slot_cv_net_y: u32 = 2;
const slot_nf_old: u32 = 3;
const slot_rk_x: u32 = 4;
const slot_rk_y: u32 = 5;
const slot_cmx: u32 = 6;
const slot_enable_spend: u32 = 7;
const slot_enable_output: u32 = 8;
const slot_disable_cross_address: u32 = 9;

comptime {
    @setEvalBranchQuota(10_000);
    assert(action_len == 32 * 5 + 580 + 80);
    assert(signature_len == 64);
    assert(max_actions >= 330);
    assert((flag_spends_enabled | flag_outputs_enabled | flag_cross_address_enabled) == 0x07);
    assert((flags_reserved_mask & 0x07) == 0);
    assert((flags_reserved_mask | 0x07) == 0xff);
    assert(!pallas.Point.spend_auth_base.is_identity());
    assert(!pallas.Point.binding_base.is_identity());
    assert(!pallas.Point.value_commit_v_base.is_identity());
    assert(slot_disable_cross_address + 1 == 10);
}

const DecodedAction = struct {
    cv_net: pallas.Affine,
    nf: pallas.Fp,
    rk: pallas.Affine,
    cmx: pallas.Fp,
};

const DecodedFlags = struct {
    enable_spend: bool,
    enable_output: bool,
    disable_cross_address: bool,
};

fn decode_anchor(anchor: []const u8) Error!pallas.Fp {
    if (anchor.len != 32) {
        return error.InvalidAnchor;
    }
    assert(anchor.len == 32);
    const value = pallas.Fp.from_bytes(anchor[0..32].*) catch return error.InvalidAnchor;
    assert(std.mem.eql(u8, &value.to_bytes(), anchor));
    return value;
}

fn decode_action(raw: *const [action_len]u8) Error!DecodedAction {
    assert(raw.len == action_len);
    const cv_net = pallas.Affine.from_bytes(raw[cv_offset..][0..32].*) catch {
        return error.InvalidValueCommitment;
    };
    const nf = pallas.Fp.from_bytes(raw[nf_offset..][0..32].*) catch {
        return error.InvalidNullifier;
    };
    const rk_bytes: [32]u8 = raw[rk_offset..][0..32].*;
    const rk = pallas.Affine.from_bytes(rk_bytes) catch {
        return error.InvalidVerificationKey;
    };
    if (rk.is_identity()) {
        return error.IdentityVerificationKey;
    }
    const cmx = pallas.Fp.from_bytes(raw[cmx_offset..][0..32].*) catch {
        return error.InvalidNoteCommitment;
    };
    const epk = pallas.Affine.from_bytes_non_identity(raw[epk_offset..][0..32].*) catch {
        return error.InvalidEphemeralKey;
    };
    assert(!rk.is_identity());
    assert(!epk.is_identity());
    return .{
        .cv_net = cv_net,
        .nf = nf,
        .rk = rk,
        .cmx = cmx,
    };
}

fn decode_flags(flags: u8, pool: Pool, post_nu6_3: bool) Error!DecodedFlags {
    if ((flags & flags_reserved_mask) != 0) {
        return error.InvalidFlags;
    }
    if (pool == .ironwood and !post_nu6_3) {
        return error.InvalidPoolVersion;
    }
    const bit2 = (flags & flag_cross_address_enabled) != 0;
    if (bit2 and pool == .orchard) {
        return error.InvalidFlags;
    }
    // Pre-NU6.3 circuits leave slot 9 unconstrained and always allow cross-address transfers.
    // Post-NU6.3 Orchard requires bit 2 == 0 and enforces disableCrossAddress = 1.
    // Post-NU6.3 Ironwood encodes enableCrossAddress in bit 2, so disableCrossAddress = !bit2.
    const disable_cross_address = if (post_nu6_3) !bit2 else false;
    assert(post_nu6_3 or !disable_cross_address);
    assert(pool != .orchard or !bit2);
    return .{
        .enable_spend = (flags & flag_spends_enabled) != 0,
        .enable_output = (flags & flag_outputs_enabled) != 0,
        .disable_cross_address = disable_cross_address,
    };
}

fn validate_empty_bundle(bundle: *const transaction.Actions) Error!void {
    assert(bundle.count == 0);
    if (bundle.items.len != 0 or
        bundle.anchor.len != 0 or
        bundle.proof.len != 0 or
        bundle.auth.len != 0 or
        bundle.flags != 0 or
        bundle.balance != 0)
    {
        return error.MalformedBundle;
    }
    assert(bundle.items.len == 0);
}

fn validate_bundle_shape(bundle: *const transaction.Actions, require_auth: bool) Error!void {
    assert(bundle.count > 0);
    if (bundle.count > max_actions) {
        return error.MalformedBundle;
    }
    const expected_items: u32 = bundle.count * action_len;
    if (bundle.items.len != expected_items) {
        return error.MalformedBundle;
    }
    if (require_auth) {
        if (bundle.auth.len < bundle.proof.len) {
            return error.MalformedBundle;
        }
        const sigs_len: usize = bundle.auth.len - bundle.proof.len;
        const expected_sigs: usize = (@as(usize, bundle.count) + 1) * signature_len;
        if (sigs_len != expected_sigs) {
            return error.MalformedBundle;
        }
    }
    assert(bundle.items.len == @as(usize, bundle.count) * action_len);
}

fn binding_validating_key(cv_sum: pallas.Point, balance: i64) pallas.Point {
    assert(balance >= -codec.max_money);
    assert(balance <= codec.max_money);
    if (balance == 0) {
        return cv_sum;
    }
    const magnitude: u64 = if (balance > 0)
        @intCast(balance)
    else
        @intCast(-balance);
    const value_term = pallas.Point.value_commit_v_base.mul(pallas.Fq.from_u64(magnitude));
    return if (balance > 0) cv_sum.sub(value_term) else cv_sum.add(value_term);
}

/// Verifies all canonical Action encodings, group membership/non-identity
/// invariants, per-Action RedPallas spend authorization signatures, and the
/// bundle RedPallas binding signature against `sighash` (Zcash Spec §4.6,
/// §4.14, §5.4.7).
pub fn verify(bundle: *const transaction.Actions, sighash: [32]u8) Error!void {
    comptime assert(signature_len == 64);
    comptime assert(action_len == 820);
    return verify_bundle(bundle, sighash, null);
}

const Inputs = struct {
    flags: DecodedFlags,
    out: [][10]pallas.Fp,
};

/// Produce one Halo statement per verified spend. The caller must discard
/// the entire output on failure, including a failed binding signature.
pub fn verify_and_prepare(
    bundle: *const transaction.Actions,
    sighash: [32]u8,
    pool: Pool,
    post_nu6_3: bool,
    out: [][10]pallas.Fp,
) Error!void {
    if (out.len != bundle.count) return error.InvalidActionIndex;
    const flags = try decode_flags(bundle.flags, pool, post_nu6_3);
    assert(out.len == bundle.count);
    assert(pool == .orchard or post_nu6_3);
    return verify_bundle(bundle, sighash, .{ .flags = flags, .out = out });
}

fn finish_predecoded_action(
    raw: *const [action_len]u8,
    sig_bytes: [signature_len]u8,
    pts: [4]pallas.Affine,
    sighash: [32]u8,
) Error!DecodedAction {
    assert(raw.len == action_len);
    assert(sig_bytes.len == signature_len);
    const nf = pallas.Fp.from_bytes(raw[nf_offset..][0..32].*) catch {
        return error.InvalidNullifier;
    };
    if (pts[1].is_identity()) return error.IdentityVerificationKey;
    const cmx = pallas.Fp.from_bytes(raw[cmx_offset..][0..32].*) catch {
        return error.InvalidNoteCommitment;
    };
    if (pts[2].is_identity()) return error.InvalidEphemeralKey;
    const s = pallas.Fq.from_bytes(sig_bytes[32..64].*) catch {
        return error.InvalidSpendSignature;
    };
    const rk_bytes: [32]u8 = raw[rk_offset..][0..32].*;
    const r_bytes: [32]u8 = sig_bytes[0..32].*;
    pallas.verify_predecoded(.spend, pts[1], rk_bytes, pts[3], r_bytes, s, &sighash) catch {
        return error.InvalidSpendSignature;
    };
    return .{
        .cv_net = pts[0],
        .nf = nf,
        .rk = pts[1],
        .cmx = cmx,
    };
}

fn verify_action_fast(
    raw: *const [action_len]u8,
    sig_bytes: [signature_len]u8,
    sighash: [32]u8,
) Error!DecodedAction {
    assert(raw.len == action_len);
    assert(sig_bytes.len == signature_len);
    const pts = pallas.decode_batch4(.{
        raw[cv_offset..][0..32].*,
        raw[rk_offset..][0..32].*,
        raw[epk_offset..][0..32].*,
        sig_bytes[0..32].*,
    }) orelse {
        const decoded = try decode_action(raw);
        pallas.verify_affine(.spend, decoded.rk, sig_bytes, &sighash) catch {
            return error.InvalidSpendSignature;
        };
        return decoded;
    };
    return finish_predecoded_action(raw, sig_bytes, pts, sighash);
}

fn verify_action_pair(
    raw0: *const [action_len]u8,
    sig0: [signature_len]u8,
    raw1: *const [action_len]u8,
    sig1: [signature_len]u8,
    sighash: [32]u8,
) Error![2]DecodedAction {
    assert(raw0.len == action_len and raw1.len == action_len);
    assert(sig0.len == signature_len and sig1.len == signature_len);
    const pts = pallas.decode_batch8(.{
        raw0[cv_offset..][0..32].*,
        raw0[rk_offset..][0..32].*,
        raw0[epk_offset..][0..32].*,
        sig0[0..32].*,
        raw1[cv_offset..][0..32].*,
        raw1[rk_offset..][0..32].*,
        raw1[epk_offset..][0..32].*,
        sig1[0..32].*,
    }) orelse {
        const d0 = try verify_action_fast(raw0, sig0, sighash);
        const d1 = try verify_action_fast(raw1, sig1, sighash);
        return .{ d0, d1 };
    };
    const d0 = try finish_predecoded_action(raw0, sig0, pts[0..4].*, sighash);
    const d1 = try finish_predecoded_action(raw1, sig1, pts[4..8].*, sighash);
    return .{ d0, d1 };
}

fn verify_bundle(
    bundle: *const transaction.Actions,
    sighash: [32]u8,
    inputs: ?Inputs,
) Error!void {
    if (bundle.count == 0) {
        return validate_empty_bundle(bundle);
    }
    try validate_bundle_shape(bundle, true);
    if ((bundle.flags & flags_reserved_mask) != 0) {
        return error.InvalidFlags;
    }
    if (bundle.balance < -codec.max_money or bundle.balance > codec.max_money) {
        return error.InvalidBalance;
    }
    const anchor = try decode_anchor(bundle.anchor);

    const sigs_base: usize = bundle.proof.len;
    var cv_sum = pallas.Point.identity;
    var i: u32 = 0;
    while (i + 2 <= bundle.count) : (i += 2) {
        const off0: usize = @as(usize, i) * action_len;
        const off1: usize = off0 + action_len;
        const s_off0: usize = sigs_base + @as(usize, i) * signature_len;
        const s_off1: usize = s_off0 + signature_len;
        const pair = try verify_action_pair(
            bundle.items[off0..][0..action_len],
            bundle.auth[s_off0..][0..signature_len].*,
            bundle.items[off1..][0..action_len],
            bundle.auth[s_off1..][0..signature_len].*,
            sighash,
        );
        cv_sum = cv_sum.add_affine(pair[0].cv_net);
        cv_sum = cv_sum.add_affine(pair[1].cv_net);
        if (inputs) |dst| {
            dst.out[i] = build_statement(&pair[0], dst.flags, anchor);
            dst.out[i + 1] = build_statement(&pair[1], dst.flags, anchor);
        }
    }
    while (i < bundle.count) : (i += 1) {
        const action_offset: usize = @as(usize, i) * action_len;
        const sig_offset: usize = sigs_base + @as(usize, i) * signature_len;
        const sig_bytes: [signature_len]u8 = bundle.auth[sig_offset..][0..signature_len].*;
        const decoded = try verify_action_fast(
            bundle.items[action_offset..][0..action_len],
            sig_bytes,
            sighash,
        );
        cv_sum = cv_sum.add_affine(decoded.cv_net);
        if (inputs) |dst| dst.out[i] = build_statement(&decoded, dst.flags, anchor);
    }

    const bvk = binding_validating_key(cv_sum, bundle.balance);
    const bind_offset: usize = sigs_base + @as(usize, bundle.count) * signature_len;
    assert(bind_offset + signature_len == bundle.auth.len);
    const bind_sig: [signature_len]u8 = bundle.auth[bind_offset..][0..signature_len].*;
    pallas.verify_affine(.binding, bvk.to_affine(), bind_sig, &sighash) catch {
        return error.InvalidBindingSignature;
    };
    assert(i == bundle.count);
}

/// Constructs the 10-element Halo 2 Action circuit public input statement for
/// Action `index` in `bundle`, enforcing canonical field/point encodings and
/// pool/epoch flag rules for v5 and v6 transactions.
///
/// Slot order: `[anchor, cv_x, cv_y, nf_old, rk_x, rk_y, cmx, enable_spend,
/// enable_output, disable_cross_address]`. An identity `cv_net` encodes as
/// `(0, 0)`; historical (`!post_nu6_3`) statements always set slot 9 to `0`.
pub fn statement(
    bundle: *const transaction.Actions,
    index: u32,
    pool: Pool,
    post_nu6_3: bool,
) Error![10]pallas.Fp {
    if (bundle.count == 0 or index >= bundle.count) {
        return error.InvalidActionIndex;
    }
    try validate_bundle_shape(bundle, false);
    const flags = try decode_flags(bundle.flags, pool, post_nu6_3);
    const anchor = try decode_anchor(bundle.anchor);

    const action_offset: usize = @as(usize, index) * action_len;
    const decoded = try decode_action(bundle.items[action_offset..][0..action_len]);
    return build_statement(&decoded, flags, anchor);
}

fn build_statement(
    decoded: *const DecodedAction,
    flags: DecodedFlags,
    anchor: pallas.Fp,
) [10]pallas.Fp {
    assert(!decoded.cv_net.is_identity() or
        (decoded.cv_net.x.is_zero() and decoded.cv_net.y.is_zero()));
    assert(!decoded.rk.is_identity());

    var out: [10]pallas.Fp = undefined;
    out[slot_anchor] = anchor;
    out[slot_cv_net_x] = decoded.cv_net.x;
    out[slot_cv_net_y] = decoded.cv_net.y;
    out[slot_nf_old] = decoded.nf;
    out[slot_rk_x] = decoded.rk.x;
    out[slot_rk_y] = decoded.rk.y;
    out[slot_cmx] = decoded.cmx;
    out[slot_enable_spend] = if (flags.enable_spend) pallas.Fp.one else pallas.Fp.zero;
    out[slot_enable_output] = if (flags.enable_output) pallas.Fp.one else pallas.Fp.zero;
    out[slot_disable_cross_address] = if (flags.disable_cross_address)
        pallas.Fp.one
    else
        pallas.Fp.zero;
    return out;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn test_redpallas_sign(
    kind: pallas.Kind,
    sk: pallas.Fq,
    nonce: pallas.Fq,
    message: []const u8,
) [signature_len]u8 {
    assert(message.len == 32);
    const base = pallas.basepoint(kind);
    const vk_bytes = base.mul(sk).to_bytes();
    const r_bytes = base.mul(nonce).to_bytes();
    const c = pallas.hash_to_scalar(r_bytes, vk_bytes, message) catch unreachable;
    const s = nonce.add(c.mul(sk));
    var sig: [signature_len]u8 = undefined;
    @memcpy(sig[0..32], &r_bytes);
    @memcpy(sig[32..64], &s.to_bytes());
    assert(sig.len == 64);
    return sig;
}

fn test_write_action(
    dst: *[action_len]u8,
    cv_net: pallas.Point,
    nf: pallas.Fp,
    rk: pallas.Point,
    cmx: pallas.Fp,
    epk: pallas.Point,
) void {
    assert(!rk.is_identity());
    assert(!epk.is_identity());
    @memset(dst, 0x5a);
    @memcpy(dst[cv_offset..][0..32], &cv_net.to_bytes());
    @memcpy(dst[nf_offset..][0..32], &nf.to_bytes());
    @memcpy(dst[rk_offset..][0..32], &rk.to_bytes());
    @memcpy(dst[cmx_offset..][0..32], &cmx.to_bytes());
    @memcpy(dst[epk_offset..][0..32], &epk.to_bytes());
}

const SyntheticBundle = struct {
    items: [action_len * 3]u8 = undefined,
    anchor: [32]u8 = undefined,
    auth: [16 + signature_len * 4]u8 = undefined,
    bundle: transaction.Actions = .{},
    sighash: [32]u8 = undefined,
};

fn test_build_synthetic_bundle(
    count: u32,
    values: []const i64,
    rcvs: []const pallas.Fq,
) SyntheticBundle {
    assert(count >= 1 and count <= 3);
    assert(values.len == count and rcvs.len == count);
    var out = SyntheticBundle{};
    out.anchor = pallas.Fp.from_u64(0x1234_5678_9abc_def0).to_bytes();
    out.sighash = [_]u8{0x42} ** 32;
    @memset(out.auth[0..16], 0xaa);

    var total_balance: i64 = 0;
    var bsk = pallas.Fq.zero;
    var i: u32 = 0;
    while (i < count) : (i += 1) {
        total_balance += values[i];
        bsk = bsk.add(rcvs[i]);

        const v_term = if (values[i] >= 0)
            pallas.Point.value_commit_v_base.mul(pallas.Fq.from_u64(@intCast(values[i])))
        else
            pallas.Point.value_commit_v_base.mul(pallas.Fq.from_u64(@intCast(-values[i]))).neg();
        const cv_net = v_term.add(pallas.Point.binding_base.mul(rcvs[i]));
        const ask = pallas.Fq.from_u64(100 + i);
        const rk = pallas.Point.spend_auth_base.mul(ask);
        const epk = pallas.Point.generator.mul(pallas.Fq.from_u64(200 + i));
        const nf = pallas.Fp.from_u64(300 + i);
        const cmx = pallas.Fp.from_u64(400 + i);

        test_write_action(
            out.items[i * action_len ..][0..action_len],
            cv_net,
            nf,
            rk,
            cmx,
            epk,
        );
        const spend_sig = test_redpallas_sign(
            .spend,
            ask,
            pallas.Fq.from_u64(500 + i),
            &out.sighash,
        );
        @memcpy(out.auth[16 + i * signature_len ..][0..signature_len], &spend_sig);
    }

    const bind_sig = test_redpallas_sign(
        .binding,
        bsk,
        pallas.Fq.from_u64(999),
        &out.sighash,
    );
    @memcpy(out.auth[16 + count * signature_len ..][0..signature_len], &bind_sig);
    return out;
}

fn test_wire_synthetic(
    s: *const SyntheticBundle,
    count: u32,
    balance: i64,
    flags: u8,
) transaction.Actions {
    assert(count >= 1 and count <= 3);
    assert(balance >= -codec.max_money and balance <= codec.max_money);
    return .{
        .items = s.items[0 .. count * action_len],
        .count = count,
        .flags = flags,
        .balance = balance,
        .anchor = &s.anchor,
        .proof = s.auth[0..16],
        .auth = s.auth[0 .. 16 + (count + 1) * signature_len],
    };
}

test "synthetic bundles verify positive, negative, zero balance, identity cv and bvk" {
    // Case 1: 3 actions with positive net balance (+700) and nonzero trapdoors.
    const vals1 = [_]i64{ 1000, -500, 200 };
    const rcvs1 = [_]pallas.Fq{
        pallas.Fq.from_u64(17),
        pallas.Fq.from_u64(29),
        pallas.Fq.from_u64(43),
    };
    const syn1 = test_build_synthetic_bundle(3, &vals1, &rcvs1);
    const b1 = test_wire_synthetic(&syn1, 3, 700, 0x03);
    try verify(&b1, syn1.sighash);

    // Case 2: negative net balance (-123456) and Ironwood cross-address flag (0x07).
    const vals2 = [_]i64{ -200_000, 76_544 };
    const rcvs2 = [_]pallas.Fq{ pallas.Fq.from_u64(11), pallas.Fq.from_u64(22) };
    const syn2 = test_build_synthetic_bundle(2, &vals2, &rcvs2);
    const b2 = test_wire_synthetic(&syn2, 2, -123_456, 0x07);
    try verify(&b2, syn2.sighash);

    // Case 3: identity cv_net (value=0, rcv=0) and identity bvk (bsk=0).
    const vals3 = [_]i64{0};
    const rcvs3 = [_]pallas.Fq{pallas.Fq.zero};
    const syn3 = test_build_synthetic_bundle(1, &vals3, &rcvs3);
    const b3 = test_wire_synthetic(&syn3, 1, 0, 0x01);
    try verify(&b3, syn3.sighash);

    const st3 = try statement(&b3, 0, .orchard, false);
    try std.testing.expect(st3[slot_cv_net_x].is_zero());
    try std.testing.expect(st3[slot_cv_net_y].is_zero());
    try std.testing.expect(st3[slot_enable_spend].eql(pallas.Fp.one));
    try std.testing.expect(st3[slot_enable_output].is_zero());
    try std.testing.expect(st3[slot_disable_cross_address].is_zero());

    // Case 4: empty bundle verifies cleanly; statement rejects index 0.
    const empty = transaction.Actions{};
    try verify(&empty, syn1.sighash);
    try std.testing.expectError(
        error.InvalidActionIndex,
        statement(&empty, 0, .orchard, false),
    );
}

test "statement encodes all 10 slots and pool/epoch flag semantics accurately" {
    const vals = [_]i64{500};
    const rcvs = [_]pallas.Fq{pallas.Fq.from_u64(77)};
    const syn = test_build_synthetic_bundle(1, &vals, &rcvs);
    const b_orch = test_wire_synthetic(&syn, 1, 500, 0x03);

    const st_pre = try statement(&b_orch, 0, .orchard, false);
    const st_post = try statement(&b_orch, 0, .orchard, true);

    // Check exact anchor, cv_net, nf, rk, cmx coordinates.
    const exp_cv = pallas.Point.value_commit_v_base
        .mul(pallas.Fq.from_u64(500))
        .add(pallas.Point.binding_base.mul(pallas.Fq.from_u64(77)))
        .to_affine();
    const exp_rk = pallas.Point.spend_auth_base.mul(pallas.Fq.from_u64(100)).to_affine();
    try std.testing.expect(st_pre[slot_anchor].eql(pallas.Fp.from_u64(0x1234_5678_9abc_def0)));
    try std.testing.expect(st_pre[slot_cv_net_x].eql(exp_cv.x));
    try std.testing.expect(st_pre[slot_cv_net_y].eql(exp_cv.y));
    try std.testing.expect(st_pre[slot_nf_old].eql(pallas.Fp.from_u64(300)));
    try std.testing.expect(st_pre[slot_rk_x].eql(exp_rk.x));
    try std.testing.expect(st_pre[slot_rk_y].eql(exp_rk.y));
    try std.testing.expect(st_pre[slot_cmx].eql(pallas.Fp.from_u64(400)));
    try std.testing.expect(st_pre[slot_enable_spend].eql(pallas.Fp.one));
    try std.testing.expect(st_pre[slot_enable_output].eql(pallas.Fp.one));
    try std.testing.expect(st_pre[slot_disable_cross_address].is_zero());

    // Post-NU6.3 Orchard forces disable_cross_address = 1 even with flag byte 0x03.
    try std.testing.expect(st_post[slot_disable_cross_address].eql(pallas.Fp.one));

    // Ironwood post-NU6.3: bit 2 = 0 -> disable_cross_address = 1; bit 2 = 1 -> 0.
    const st_iw_restricted = try statement(&b_orch, 0, .ironwood, true);
    try std.testing.expect(st_iw_restricted[slot_disable_cross_address].eql(pallas.Fp.one));

    const b_iw_open = test_wire_synthetic(&syn, 1, 500, 0x06);
    const st_iw_open = try statement(&b_iw_open, 0, .ironwood, true);
    try std.testing.expect(st_iw_open[slot_enable_spend].is_zero());
    try std.testing.expect(st_iw_open[slot_enable_output].eql(pallas.Fp.one));
    try std.testing.expect(st_iw_open[slot_disable_cross_address].is_zero());

    // Rejected combinations: Ironwood pre-NU6.3, Orchard with bit 2, reserved bits.
    try std.testing.expectError(
        error.InvalidPoolVersion,
        statement(&b_orch, 0, .ironwood, false),
    );
    try std.testing.expectError(
        error.InvalidFlags,
        statement(&b_iw_open, 0, .orchard, false),
    );
    try std.testing.expectError(
        error.InvalidFlags,
        statement(&b_iw_open, 0, .orchard, true),
    );
    const b_reserved = test_wire_synthetic(&syn, 1, 500, 0x08);
    try std.testing.expectError(
        error.InvalidFlags,
        statement(&b_reserved, 0, .ironwood, true),
    );
    try std.testing.expectError(error.InvalidFlags, verify(&b_reserved, syn.sighash));
}

test "canonical encoding, group checks, identity rk/epk, and signature mutations fail closed" {
    const vals = [_]i64{100};
    const rcvs = [_]pallas.Fq{pallas.Fq.from_u64(55)};
    const syn = test_build_synthetic_bundle(1, &vals, &rcvs);
    const base = test_wire_synthetic(&syn, 1, 100, 0x03);
    try verify(&base, syn.sighash);

    // 1. Sighash mutation breaks spend auth verification.
    var bad_sighash = syn.sighash;
    bad_sighash[0] ^= 0x01;
    try std.testing.expectError(error.InvalidSpendSignature, verify(&base, bad_sighash));

    // 2. Balance mutation breaks binding signature.
    var b = base;
    b.balance = 101;
    try std.testing.expectError(error.InvalidBindingSignature, verify(&b, syn.sighash));
    b.balance = codec.max_money + 1;
    try std.testing.expectError(error.InvalidBalance, verify(&b, syn.sighash));
    b.balance = -codec.max_money - 1;
    try std.testing.expectError(error.InvalidBalance, verify(&b, syn.sighash));

    // 3. Non-canonical anchor (>= p).
    var bad_anchor: [32]u8 = undefined;
    std.mem.writeInt(u256, &bad_anchor, pallas.fp_modulus, .little);
    b = base;
    b.anchor = &bad_anchor;
    try std.testing.expectError(error.InvalidAnchor, verify(&b, syn.sighash));
    try std.testing.expectError(error.InvalidAnchor, statement(&b, 0, .orchard, true));

    // 4. Non-canonical cv_net (identity with sign bit 1).
    var mut = syn;
    @memset(mut.items[cv_offset..][0..32], 0);
    mut.items[cv_offset + 31] = 0x80;
    var bm = test_wire_synthetic(&mut, 1, 100, 0x03);
    try std.testing.expectError(error.InvalidValueCommitment, verify(&bm, mut.sighash));
    try std.testing.expectError(
        error.InvalidValueCommitment,
        statement(&bm, 0, .orchard, true),
    );

    // 5. Non-canonical nullifier (>= p).
    mut = syn;
    @memcpy(mut.items[nf_offset..][0..32], &bad_anchor);
    bm = test_wire_synthetic(&mut, 1, 100, 0x03);
    try std.testing.expectError(error.InvalidNullifier, verify(&bm, mut.sighash));
    try std.testing.expectError(error.InvalidNullifier, statement(&bm, 0, .orchard, true));

    // 6. Identity rk MUST be rejected even with a valid RedDSA signature under sk = 0.
    mut = syn;
    @memset(mut.items[rk_offset..][0..32], 0);
    const id_sig = test_redpallas_sign(.spend, pallas.Fq.zero, pallas.Fq.from_u64(7), &mut.sighash);
    @memcpy(mut.auth[16..][0..signature_len], &id_sig);
    bm = test_wire_synthetic(&mut, 1, 100, 0x03);
    try std.testing.expectError(error.IdentityVerificationKey, verify(&bm, mut.sighash));
    try std.testing.expectError(
        error.IdentityVerificationKey,
        statement(&bm, 0, .orchard, true),
    );

    // 7. Non-canonical cmx (>= p).
    mut = syn;
    @memcpy(mut.items[cmx_offset..][0..32], &bad_anchor);
    bm = test_wire_synthetic(&mut, 1, 100, 0x03);
    try std.testing.expectError(error.InvalidNoteCommitment, verify(&bm, mut.sighash));
    try std.testing.expectError(error.InvalidNoteCommitment, statement(&bm, 0, .orchard, true));

    // 8. Identity epk MUST be rejected.
    mut = syn;
    @memset(mut.items[epk_offset..][0..32], 0);
    bm = test_wire_synthetic(&mut, 1, 100, 0x03);
    try std.testing.expectError(error.InvalidEphemeralKey, verify(&bm, mut.sighash));
    try std.testing.expectError(error.InvalidEphemeralKey, statement(&bm, 0, .orchard, true));

    // 9. Spend signature and binding signature bit flips.
    mut = syn;
    mut.auth[16 + 10] ^= 0x80;
    bm = test_wire_synthetic(&mut, 1, 100, 0x03);
    try std.testing.expectError(error.InvalidSpendSignature, verify(&bm, mut.sighash));

    mut = syn;
    mut.auth[16 + signature_len + 40] ^= 0x01;
    bm = test_wire_synthetic(&mut, 1, 100, 0x03);
    try std.testing.expectError(error.InvalidBindingSignature, verify(&bm, mut.sighash));

    // 10. Non-canonical s = q in binding signature.
    mut = syn;
    std.mem.writeInt(u256, mut.auth[16 + signature_len + 32 ..][0..32], pallas.fq_modulus, .little);
    bm = test_wire_synthetic(&mut, 1, 100, 0x03);
    try std.testing.expectError(error.InvalidBindingSignature, verify(&bm, mut.sighash));

    // 11. Malformed bundle shape (truncated auth, inconsistent empty bundle).
    b = base;
    b.auth = base.auth[0 .. base.auth.len - 1];
    try std.testing.expectError(error.MalformedBundle, verify(&b, syn.sighash));

    const bad_empty = transaction.Actions{ .balance = 1 };
    try std.testing.expectError(error.MalformedBundle, verify(&bad_empty, syn.sighash));
}

// ---------------------------------------------------------------------------
// Real Mainnet transaction verification tests (ZIP 244 / ZIP 229)
// ---------------------------------------------------------------------------

const digest = @import("../../chain/root.zig").digest;
const block = @import("../block.zig");
const rules = @import("../../chain/root.zig").rules;
const reference = @import("../../testing/root.zig").reference;

const TestCoin = struct {
    amount: i64,
    script: []const u8,
};

const OutPointKey = [36]u8;

fn test_outpoint_key(txid: codec.Hash, index: u32) OutPointKey {
    var key: OutPointKey = undefined;
    @memcpy(key[0..32], &txid);
    std.mem.writeInt(u32, key[32..36], index, .little);
    assert(std.mem.eql(u8, key[0..32], &txid));
    assert(std.mem.readInt(u32, key[32..36], .little) == index);
    return key;
}

fn test_write_compact_size(h: *codec.Blake, value: usize) void {
    assert(value <= codec.max_message);
    const before = h.t + h.buf_len;
    if (value < 253) {
        h.update(&[_]u8{@intCast(value)});
    } else if (value <= 0xffff) {
        var buf: [3]u8 = undefined;
        buf[0] = 253;
        std.mem.writeInt(u16, buf[1..3], @intCast(value), .little);
        h.update(&buf);
    } else {
        var buf: [5]u8 = undefined;
        buf[0] = 254;
        std.mem.writeInt(u32, buf[1..5], @intCast(value), .little);
        h.update(&buf);
    }
    assert(h.t + h.buf_len > before);
}

/// Computes the exact ZIP 244 (v5) / ZIP 229 (v6) shielded signature digest
/// (`SignableInput::Shielded`, `SIGHASH_ALL = 0x01`) for tests.
fn test_shielded_sighash(
    t: *const transaction.Tx,
    utxos: *const std.AutoHashMap(OutPointKey, TestCoin),
) !codec.Hash {
    assert(t.version == 5 or t.version == 6);
    const comps = digest.components(t);
    if (t.is_coinbase() or t.input_count == 0) {
        return comps.txid(t);
    }
    var amounts = codec.hash_init("ZTxTrAmountsHash".*);
    var scripts = codec.hash_init("ZTxTrScriptsHash".*);
    var reader = try codec.Reader.init(t.inputs);
    var i: u32 = 0;
    while (i < t.input_count) : (i += 1) {
        const input = try transaction.Input.read(&reader);
        const key = test_outpoint_key(input.prev.hash, input.prev.index);
        const coin = utxos.get(key) orelse return error.MissingTestCoin;
        var amt_bytes: [8]u8 = undefined;
        std.mem.writeInt(i64, &amt_bytes, coin.amount, .little);
        amounts.update(&amt_bytes);
        test_write_compact_size(&scripts, coin.script.len);
        scripts.update(coin.script);
    }
    assert(reader.left() == 0);
    const amounts_hash = digest.finish(&amounts);
    const scripts_hash = digest.finish(&scripts);
    const txin_empty = codec.digest("Zcash___TxInHash", .{});
    const transparent_sig = codec.digest("ZTxIdTranspaHash", .{
        &[_]u8{0x01},
        &comps.prevouts,
        &amounts_hash,
        &scripts_hash,
        &comps.sequences,
        &comps.outputs,
        &txin_empty,
    });
    return comps.with_transparent(t, transparent_sig);
}

fn test_check_real_bundle(
    bundle: *const transaction.Actions,
    sighash: codec.Hash,
    pool: Pool,
    post_nu6_3: bool,
) !u32 {
    assert(bundle.count > 0);
    assert(bundle.items.len == @as(usize, bundle.count) * action_len);
    try verify(bundle, sighash);
    var i: u32 = 0;
    while (i < bundle.count) : (i += 1) {
        const st = try statement(bundle, i, pool, post_nu6_3);
        try std.testing.expect(!st[slot_rk_x].is_zero() or !st[slot_rk_y].is_zero());
        if (!post_nu6_3) {
            try std.testing.expect(st[slot_disable_cross_address].is_zero());
        } else if (pool == .orchard) {
            try std.testing.expect(st[slot_disable_cross_address].eql(pallas.Fp.one));
        }
    }
    return bundle.count;
}

test "real Mainnet Orchard and Ironwood bundles across 401 NU6.3-to-NU7 blocks" {
    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    var ref_reader = try reference.Reader.init(data);
    var utxos = std.AutoHashMap(OutPointKey, TestCoin).init(std.testing.allocator);
    defer utxos.deinit();

    // Seed UTXO table with the 286 recording coins.
    var coin_reader = try codec.Reader.init(ref_reader.coins);
    while (coin_reader.left() > 0) {
        const coin = try reference.Coin.read(&coin_reader);
        try utxos.put(
            test_outpoint_key(coin.id, coin.index),
            .{ .amount = coin.amount, .script = coin.script },
        );
    }

    var orchard_bundles: u32 = 0;
    var ironwood_bundles: u32 = 0;
    var orchard_actions: u32 = 0;
    var ironwood_actions: u32 = 0;
    var mutated_orchard = false;
    var mutated_ironwood = false;

    var b_idx: u32 = 0;
    while (b_idx < reference.count) : (b_idx += 1) {
        const rec = try ref_reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        const active = rules.epoch(.mainnet, rec.height);
        const post_nu6_3 = active.at_least(.nu6_3);

        var tx_reader = try codec.Reader.init(parsed.transactions);
        var tx_idx: u32 = 0;
        while (tx_idx < parsed.count) : (tx_idx += 1) {
            const t = try transaction.Tx.read(&tx_reader);
            const txid = digest.ids(&t).txid;

            if (t.version >= 5 and (t.orchard.count > 0 or t.ironwood.count > 0)) {
                const sighash_opt: ?codec.Hash = test_shielded_sighash(&t, &utxos) catch |e| blk: {
                    // The recording seeds external coins for blocks after activation (3,543,406..).
                    try std.testing.expect(rec.height <= reference.activation);
                    try std.testing.expectEqual(error.MissingTestCoin, e);
                    if (t.orchard.count > 0) {
                        var k: u32 = 0;
                        while (k < t.orchard.count) : (k += 1) {
                            _ = try statement(&t.orchard, k, .orchard, post_nu6_3);
                        }
                    }
                    if (t.ironwood.count > 0) {
                        var k: u32 = 0;
                        while (k < t.ironwood.count) : (k += 1) {
                            _ = try statement(&t.ironwood, k, .ironwood, post_nu6_3);
                        }
                    }
                    break :blk null;
                };
                if (sighash_opt) |sighash| {
                    if (t.orchard.count > 0) {
                        orchard_actions += try test_check_real_bundle(
                            &t.orchard,
                            sighash,
                            .orchard,
                            post_nu6_3,
                        );
                        orchard_bundles += 1;
                        if (!mutated_orchard) {
                            var bad = sighash;
                            bad[31] ^= 0x01;
                            try std.testing.expectError(
                                error.InvalidSpendSignature,
                                verify(&t.orchard, bad),
                            );
                            mutated_orchard = true;
                        }
                    }
                    if (t.ironwood.count > 0) {
                        ironwood_actions += try test_check_real_bundle(
                            &t.ironwood,
                            sighash,
                            .ironwood,
                            post_nu6_3,
                        );
                        ironwood_bundles += 1;
                        if (!mutated_ironwood) {
                            var bad_bal = t.ironwood;
                            bad_bal.balance += 1;
                            try std.testing.expectError(
                                error.InvalidBindingSignature,
                                verify(&bad_bal, sighash),
                            );
                            mutated_ironwood = true;
                        }
                    }
                }
            }

            // Record newly created transparent outputs for subsequent spends.
            var out_reader = try codec.Reader.init(t.outputs);
            var out_idx: u32 = 0;
            while (out_idx < t.output_count) : (out_idx += 1) {
                const out = try transaction.Output.read(&out_reader);
                try utxos.put(
                    test_outpoint_key(txid, out_idx),
                    .{ .amount = out.value, .script = out.script },
                );
            }
        }
        try std.testing.expectEqual(@as(u32, 0), tx_reader.left());
    }

    try std.testing.expect(orchard_bundles > 0);
    try std.testing.expect(ironwood_bundles > 0);
    try std.testing.expect(orchard_actions >= orchard_bundles);
    try std.testing.expect(ironwood_actions >= ironwood_bundles);
    try std.testing.expect(mutated_orchard);
    try std.testing.expect(mutated_ironwood);
}

test "embedded historical NU5 Mainnet Orchard bundles verify pre-NU6.3" {
    const heights = [_]u32{ 1687106, 1687108, 1687121 };
    var verified_bundles: u32 = 0;
    inline for (heights) |height| {
        const bytes = @embedFile(
            std.fmt.comptimePrint("../../testdata/mainnet/main-{d}.bin", .{height}),
        );
        const parsed = try block.Parsed.parse(bytes, .mainnet);
        var tx_reader = try codec.Reader.init(parsed.transactions);
        var tx_idx: u32 = 0;
        while (tx_idx < parsed.count) : (tx_idx += 1) {
            const t = try transaction.Tx.read(&tx_reader);
            const no_t_in = t.is_coinbase() or t.input_count == 0;
            if (t.version == 5 and t.orchard.count > 0 and no_t_in) {
                const sighash = digest.ids(&t).txid;
                _ = try test_check_real_bundle(&t.orchard, sighash, .orchard, false);
                verified_bundles += 1;
            }
        }
    }
    try std.testing.expect(verified_bundles > 0);
}

fn test_prng_u64(state: *u64) u64 {
    assert(state.* != 0);
    var x = state.*;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    state.* = x;
    assert(state.* != 0);
    return x *% 0x2545_f491_4f6c_dd1d;
}

test "seeded property test verifies randomized multi-action bundles and rejects mutations" {
    var seed: u64 = 0x9e37_79b9_7f4a_7c15;
    var trial: u32 = 0;
    while (trial < 8) : (trial += 1) {
        const count: u32 = @intCast((test_prng_u64(&seed) % 3) + 1);
        var vals: [3]i64 = undefined;
        var rcvs: [3]pallas.Fq = undefined;
        var sum_bal: i64 = 0;
        var j: u32 = 0;
        while (j < count) : (j += 1) {
            const mag: i64 = @intCast(test_prng_u64(&seed) % 1_000_000);
            vals[j] = if ((test_prng_u64(&seed) & 1) == 0) mag else -mag;
            sum_bal += vals[j];
            rcvs[j] = pallas.Fq.from_u64(test_prng_u64(&seed) | 1);
        }
        const flags: u8 = if ((trial & 1) == 0) 0x03 else 0x07;
        const pool: Pool = if (flags == 0x07) .ironwood else .orchard;
        const syn = test_build_synthetic_bundle(count, vals[0..count], rcvs[0..count]);
        const b = test_wire_synthetic(&syn, count, sum_bal, flags);
        try verify(&b, syn.sighash);

        j = 0;
        while (j < count) : (j += 1) {
            const st = try statement(&b, j, pool, true);
            const exp_dis = if (flags == 0x07) pallas.Fp.zero else pallas.Fp.one;
            try std.testing.expect(st[slot_disable_cross_address].eql(exp_dis));
        }

        // Flipping one bit in the last action's spend signature fails verification.
        var mut = syn;
        const flip_idx: usize = 16 + @as(usize, count - 1) * signature_len + (trial % 64);
        mut.auth[flip_idx] ^= 0x01;
        const b_mut = test_wire_synthetic(&mut, count, sum_bal, flags);
        try std.testing.expectError(error.InvalidSpendSignature, verify(&b_mut, mut.sighash));
    }
}

test "one-pass Orchard and Ironwood input preparation matches independent statements" {
    const testing = std.testing;
    const values = [_]i64{ 1000, -500, 200 };
    const blinds = [_]pallas.Fq{
        pallas.Fq.from_u64(17),
        pallas.Fq.from_u64(29),
        pallas.Fq.from_u64(43),
    };
    const syn = test_build_synthetic_bundle(3, &values, &blinds);
    var bundle = test_wire_synthetic(&syn, 3, 700, 0x03);
    var output: [3][10]pallas.Fp = undefined;
    for ([_]Pool{ .orchard, .orchard, .ironwood, .ironwood }, 0..) |pool, i| {
        const post = i != 0;
        bundle.flags = if (i == 3) 0x07 else 0x03;
        try verify_and_prepare(&bundle, syn.sighash, pool, post, &output);
        for (&output, 0..) |*got, k| {
            const expected = try statement(&bundle, @intCast(k), pool, post);
            try testing.expectEqual(expected, got.*);
        }
    }
    try testing.expectError(
        error.InvalidFlags,
        verify_and_prepare(&bundle, syn.sighash, .orchard, true, &output),
    );
    try testing.expectError(
        error.InvalidPoolVersion,
        verify_and_prepare(&bundle, syn.sighash, .ironwood, false, &output),
    );
    try testing.expectError(
        error.InvalidActionIndex,
        verify_and_prepare(&bundle, syn.sighash, .ironwood, true, output[0..2]),
    );
    var wrong = syn.sighash;
    wrong[31] ^= 0x80;
    try testing.expectError(
        error.InvalidSpendSignature,
        verify_and_prepare(&bundle, wrong, .ironwood, true, &output),
    );
    bundle.balance -= 1;
    try testing.expectError(
        error.InvalidBindingSignature,
        verify_and_prepare(&bundle, syn.sighash, .ironwood, true, &output),
    );
}
