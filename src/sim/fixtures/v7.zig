//! Reusable deterministic NU8 v7 transaction, PQ script, and mempool-admission test fixtures.
//!
//! Designed for import by `v7_admission_test.zig`, `service.zig` tests, RPC tests, and other
//! local integration test suites without introducing circular dependencies on `ledger.zig`,
//! `service.zig`, or `v7_admission.zig`.
//!
//! Capabilities (zero heap allocation, zero hidden I/O, zero recursion, bounded caller buffers):
//! - Deterministic secp256k1 key derivation, HASH160 P2PKH / P2SH-2of2 script builders, and
//!   BIP-66 DER ECDSA signing under ZIP 248 Variant 0 (`SIGHASH_ALL` + ZIP 273 S.4b).
//! - Authentic ZIP 273 PQ body / commitment / minimal push-only input script builders
//!   (SHA-256 hashlock bodies and single-key Bonsai ZPQ-B2SB-160 bodies).
//! - Composable v7 transaction encoder (`build_v7_tx`), signed P2PKH v7 builder
//!   (`sign_v7_p2pkh`), signed mixed legacy+PQ v7 builder (`sign_v7_mixed_legacy_and_pq`),
//!   PQ hashlock v7 builder (`build_v7_pq_hashlock`), legacy v6 parent builder
//!   (`build_v6_p2pkh_tx`), Sapling/Orchard v7 wrappers, and regtest NU8 block builder.
//! - Direct `index.Index` legacy (ns 0) / PQ (ns 9) UTXO seeders and `IndexSnapshot` /
//!   `PoolSnapshot` non-mutation guards for verifying zero state mutation on admission failure.
//!
//! Protocol specifications and provenance:
//! - Draft ZIP 248 (v7 Transaction Format & Variant 0 Sighash), ZIP 280 (NU8), ZIP 273 (PQ
//!   Transparent Outputs, S.4b, Push-Only Minimal Input Scripts), ZIP 274 (Bonsai) (MIT License).
//! - BIP-66 strict DER ECDSA signature encoding and Bitcoin P2PKH / P2SH templates (MIT License).
//! - Local repository test vectors `src/testdata/pq/bonsai-kat.bin` and
//!   `src/testdata/v7-vec-*.bin`.
const std = @import("std");
const assert = std.debug.assert;
const Secp256k1 = std.crypto.ecc.Secp256k1;
const Sha256 = std.crypto.hash.sha2.Sha256;

const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const rules = @import("../../chain/root.zig").rules;
const block = @import("../../consensus/root.zig").block;
const script = @import("../../consensus/root.zig").script;
const secp = @import("../../crypto/root.zig").secp256k1;
const idx = @import("../../state/root.zig").index;
const funding = @import("../../consensus/root.zig").funding;
const txpool = @import("../../mempool/root.zig").pool;
const bonsai = @import("../../crypto/root.zig").bonsai;
const pallas = @import("../../crypto/root.zig").pallas;
const v7 = @import("../../chain/root.zig").v7;
const bridge = @import("../../state/root.zig").v7_bridge;
const v7_ledger = @import("../../state/root.zig").v7_ledger;

const Op = script.Op;
const kat_blob = @embedFile("../../testdata/pq/bonsai-kat.bin");

comptime {
    assert(v7.tx_version == 7);
    assert(bonsai.public_key_bytes == 40);
    assert(bonsai.signature_bytes == 7_812);
    assert(txpool.pq_utxo_namespace == v7_ledger.pq_utxo_namespace);
}

pub const InputSpec = struct {
    hash: c.Hash,
    index: u32,
    sequence: u32 = 0xffff_ffff,
    script_sig: []const u8 = &.{},
};

pub const LegacyOutSpec = struct {
    value: u64,
    script: []const u8,
};

pub const PqOutSpec = struct {
    value: u64,
    commitment: c.Hash,
};

pub const V7Spec = struct {
    branch: u32 = v7.nu8_branch_id,
    expiry: u32 = 0,
    lock_time: u32 = 0,
    leg_in: []const InputSpec = &.{},
    leg_out: []const LegacyOutSpec = &.{},
    pq_in: []const InputSpec = &.{},
    pq_out: []const PqOutSpec = &.{},
    cb_eff: ?[]const u8 = null,
    sap_eff: ?[]const u8 = null,
    sap_auth: ?[]const u8 = null,
    orc_eff: ?[]const u8 = null,
    orc_auth: ?[]const u8 = null,
    irw_eff: ?[]const u8 = null,
    irw_auth: ?[]const u8 = null,
    irw_variant: u32 = 0,
    irw_auth_variant: ?u32 = null,
    delta_t: i64 = 0,
    delta_cb: i64 = 0,
    delta_sap: i64 = 0,
    delta_orc: i64 = 0,
    delta_irw: i64 = 0,
    delta_fee: i64 = 0,
};

pub const IronwoodDeliveryParams = struct {
    branch: u32 = v7.nu9_branch_id,
    expiry: u32 = 0,
    count: u32 = 2,
    flags: u8 = 0x03,
    balance: i64 = 10_000,
    nf_seed: u64 = 1000,
    anchor: c.Hash,
    delivery_len: u32 = 1120,
    delivery_bytes: []const u8 = &.{},
    with_delivery: bool = true,
    irw_variant: u32 = 2,
    irw_auth_variant: ?u32 = null,
    sign_sigs: bool = true,
    is_coinbase: bool = false,
    cb_height: u32 = 256,
    cb_subsidy: u64 = 100_000,
};

pub const P2pkhSpendParams = struct {
    branch: u32 = v7.nu8_branch_id,
    prev_hash: c.Hash,
    prev_index: u32,
    spent_value: u64,
    sk_u64: u64,
    leg_out: []const LegacyOutSpec = &.{},
    pq_out: []const PqOutSpec = &.{},
    fee: u64,
    expiry: u32 = 0,
    lock_time: u32 = 0,
    sequence: u32 = 0xffff_ffff,
};

pub const MixedSpendParams = struct {
    branch: u32 = v7.nu8_branch_id,
    leg_prev_hash: c.Hash,
    leg_prev_index: u32,
    leg_spent_value: u64,
    leg_sk_u64: u64,
    pq_prev_hash: c.Hash,
    pq_prev_index: u32,
    pq_spent_value: u64,
    pq_commitment: c.Hash,
    pq_script_sig: []const u8,
    leg_out: []const LegacyOutSpec = &.{},
    pq_out: []const PqOutSpec = &.{},
    fee: u64,
    expiry: u32 = 0,
};

pub const PqHashlockSpendParams = struct {
    branch: u32 = v7.nu8_branch_id,
    prev_hash: c.Hash,
    prev_index: u32,
    pq_script_sig: []const u8,
    leg_out: []const LegacyOutSpec = &.{},
    pq_out: []const PqOutSpec = &.{},
    fee: u64,
    expiry: u32 = 0,
    lock_time: u32 = 0,
    sequence: u32 = 0xffff_ffff,
};

/// Immutable snapshot of an `index.Index` for strict non-mutation assertions.
pub const IndexSnapshot = struct {
    stamp: idx.Stamp,
    live: u32,
    used: u32,

    pub fn capture(confirmed: *const idx.Index) IndexSnapshot {
        assert(confirmed.state != .preparing);
        assert(confirmed.live <= confirmed.table.len);
        return .{
            .stamp = confirmed.stamp,
            .live = confirmed.live,
            .used = confirmed.used,
        };
    }

    pub fn assert_unchanged(self: IndexSnapshot, confirmed: *const idx.Index) void {
        assert(confirmed.state != .preparing);
        assert(confirmed.stamp.same(self.stamp));
        assert(confirmed.live == self.live);
        assert(confirmed.used == self.used);
    }
};

/// Immutable snapshot of a `txpool.Pool` for strict non-mutation assertions on failure.
pub const PoolSnapshot = struct {
    stats: txpool.Stats,
    body_tail: u32,
    next_sequence: u64,

    pub fn capture(pool: *const txpool.Pool) PoolSnapshot {
        pool.check_invariants();
        const st = pool.stats();
        assert(st.tx_count == pool.count);
        assert(st.live_bytes == pool.live_bytes);
        return .{
            .stats = st,
            .body_tail = pool.body_tail,
            .next_sequence = pool.next_sequence,
        };
    }

    pub fn assert_unchanged(self: PoolSnapshot, pool: *const txpool.Pool) void {
        pool.check_invariants();
        const after = pool.stats();
        assert(std.meta.eql(self.stats, after));
        assert(pool.body_tail == self.body_tail);
        assert(pool.next_sequence == self.next_sequence);
    }
};

/// Immutable snapshot of a `v7_ledger.PqTable` for strict non-mutation assertions.
pub const PqTableSnapshot = struct {
    stamp: idx.Stamp,
    live: u32,

    pub fn capture(tbl: *const v7_ledger.PqTable) PqTableSnapshot {
        assert(tbl.state != .preparing);
        assert(tbl.live <= tbl.table.len);
        return .{ .stamp = tbl.stamp, .live = tbl.live };
    }

    pub fn assert_unchanged(self: PqTableSnapshot, tbl: *const v7_ledger.PqTable) void {
        assert(tbl.state != .preparing);
        assert(tbl.stamp.same(self.stamp));
        assert(tbl.live == self.live);
    }
};

// -----------------------------------------------------------------------------
// Deterministic Keys, Scripts, and Signatures
// -----------------------------------------------------------------------------

pub fn secp_pubkey(sk_u64: u64) [33]u8 {
    assert(sk_u64 != 0);
    var sk: [32]u8 = @splat(0);
    std.mem.writeInt(u64, sk[24..32], sk_u64, .big);
    const pt = @import("secp.zig").point(sk, .big);
    const out = pt.toCompressedSec1();
    assert(out[0] == 2 or out[0] == 3);
    return out;
}

pub fn p2pkh_script(sk_u64: u64) [25]u8 {
    const pk = secp_pubkey(sk_u64);
    const spk = funding.Script.from_p2pkh(secp.hash160(&pk)).bytes;
    assert(spk[0] == Op.dup and spk[24] == Op.checksig);
    return spk;
}

pub fn p2sh_2of2_redeem(out: *[71]u8, sk1: u64, sk2: u64) []const u8 {
    const pk1 = secp_pubkey(sk1);
    const pk2 = secp_pubkey(sk2);
    var w = c.Writer{ .bytes = out };
    w.int(u8, Op.one + 1) catch unreachable;
    w.int(u8, 33) catch unreachable;
    w.put(&pk1) catch unreachable;
    w.int(u8, 33) catch unreachable;
    w.put(&pk2) catch unreachable;
    w.int(u8, Op.one + 1) catch unreachable;
    w.int(u8, Op.checkmultisig) catch unreachable;
    assert(w.pos == 71);
    assert(out[70] == Op.checkmultisig);
    return w.written();
}

pub fn p2sh_script(redeem: []const u8) [23]u8 {
    assert(redeem.len > 0 and redeem.len <= script.max_element_size);
    const spk = funding.Script.from_p2sh(secp.hash160(redeem)).bytes;
    assert(spk[0] == Op.hash160 and spk[22] == Op.equal);
    return spk;
}

fn der_encode_int(out: *[33]u8, big: [32]u8) []const u8 {
    assert(big.len == 32);
    var first: usize = 0;
    while (first < 31 and big[first] == 0) : (first += 1) {}
    if (big[first] & 0x80 != 0) {
        out[0] = 0;
        const n = 32 - first;
        @memcpy(out[1..][0..n], big[first..]);
        assert(n + 1 <= 33);
        return out[0 .. n + 1];
    }
    const n = 32 - first;
    @memcpy(out[0..n], big[first..]);
    assert(n >= 1 and n <= 32);
    return out[0..n];
}

pub fn secp_sign_der(sk_u64: u64, digest_hash: c.Hash, out: *[73]u8) []const u8 {
    assert(sk_u64 != 0);
    var sk_be: [32]u8 = @splat(0);
    std.mem.writeInt(u64, sk_be[24..32], sk_u64, .big);
    var nonce_be: [32]u8 = @splat(0);
    var h = Sha256.init(.{});
    h.update(&sk_be);
    h.update(&digest_hash);
    h.final(&nonce_be);
    const k_int = (std.mem.readInt(u256, &nonce_be, .big) % (Secp256k1.scalar.field_order - 1)) + 1;
    std.mem.writeInt(u256, &nonce_be, k_int, .big);
    const sk = Secp256k1.scalar.Scalar.fromBytes(sk_be, .big) catch unreachable;
    const k = Secp256k1.scalar.Scalar.fromBytes(nonce_be, .big) catch unreachable;
    const z_int = std.mem.readInt(u256, &digest_hash, .big) % Secp256k1.scalar.field_order;
    var z_be: [32]u8 = undefined;
    std.mem.writeInt(u256, &z_be, z_int, .big);
    const z = Secp256k1.scalar.Scalar.fromBytes(z_be, .big) catch unreachable;
    const r_pt = @import("secp.zig").point(k.toBytes(.big), .big);
    const r_int = std.mem.readInt(u256, &r_pt.affineCoordinates().x.toBytes(.big), .big) %
        Secp256k1.scalar.field_order;
    var r_be: [32]u8 = undefined;
    std.mem.writeInt(u256, &r_be, r_int, .big);
    const r = Secp256k1.scalar.Scalar.fromBytes(r_be, .big) catch unreachable;
    const s = k.invert().mul(z.add(r.mul(sk)));
    var rb: [33]u8 = undefined;
    var sb: [33]u8 = undefined;
    const rl = der_encode_int(&rb, r.toBytes(.big));
    const sl = der_encode_int(&sb, s.toBytes(.big));
    out[0] = 0x30;
    out[1] = @intCast(4 + rl.len + sl.len);
    out[2] = 0x02;
    out[3] = @intCast(rl.len);
    @memcpy(out[4..][0..rl.len], rl);
    const p = 4 + rl.len;
    out[p] = 0x02;
    out[p + 1] = @intCast(sl.len);
    @memcpy(out[p + 2 ..][0..sl.len], sl);
    const total = p + 2 + sl.len;
    out[total] = 0x01;
    assert(total >= 68 and total <= 72);
    return out[0 .. total + 1];
}

pub fn push_minimal(w: *c.Writer, payload: []const u8) c.Error!void {
    assert(payload.len <= v7_ledger.pq.max_input_script_bytes);
    if (payload.len == 0) {
        try w.int(u8, Op.zero);
        return;
    }
    if (payload.len == 1) {
        const b = payload[0];
        if (b == 0x81) {
            try w.int(u8, Op.one_negate);
            return;
        }
        if (b >= 1 and b <= 16) {
            try w.int(u8, Op.one + b - 1);
            return;
        }
    }
    if (payload.len <= 0x4b) {
        try w.int(u8, @intCast(payload.len));
    } else if (payload.len <= 0xff) {
        try w.int(u8, Op.pushdata1);
        try w.int(u8, @intCast(payload.len));
    } else {
        try w.int(u8, Op.pushdata2);
        try w.int(u16, @intCast(payload.len));
    }
    try w.put(payload);
    assert(w.pos >= payload.len);
}

pub fn hashlock_pq_body(preimage: []const u8) [35]u8 {
    assert(preimage.len > 0 and preimage.len <= 520);
    var h: [32]u8 = undefined;
    Sha256.hash(preimage, &h, .{});
    var body: [35]u8 = undefined;
    body[0] = Op.sha256;
    body[1] = 32;
    @memcpy(body[2..34], &h);
    body[34] = Op.equal;
    assert(body[34] == Op.equal);
    return body;
}

pub fn hashlock_pq_commitment(preimage: []const u8) bonsai.Error!c.Hash {
    const body = hashlock_pq_body(preimage);
    const commit = try bonsai.body_commitment(&body);
    assert(commit.len == 32);
    assert(body[0] == Op.sha256);
    return commit;
}

pub fn hashlock_pq_input_script(
    out: *[128]u8,
    preimage: []const u8,
    body: []const u8,
) c.Error![]const u8 {
    assert(preimage.len <= 64 and body.len <= 64);
    var w = c.Writer{ .bytes = out };
    try push_minimal(&w, preimage);
    try push_minimal(&w, body);
    assert(w.pos > body.len);
    return w.written();
}

pub fn first_bonsai_kat_pk() [bonsai.public_key_bytes]u8 {
    assert(kat_blob.len >= 64 and std.mem.eql(u8, kat_blob[0..4], "ZKBN"));
    const name_len: u32 = kat_blob[10];
    const pk_len: u32 = std.mem.readInt(u16, kat_blob[12..14], .little);
    assert(pk_len == bonsai.public_key_bytes);
    return kat_blob[20 + name_len ..][0..bonsai.public_key_bytes].*;
}

pub fn single_key_bonsai_body(pk: [bonsai.public_key_bytes]u8) [42]u8 {
    var body: [42]u8 = undefined;
    body[0] = bonsai.public_key_bytes;
    @memcpy(body[1..41], &pk);
    body[41] = bonsai.op_checkpqsig;
    assert(body[0] == 40);
    assert(body[41] == bonsai.op_checkpqsig);
    return body;
}

// -----------------------------------------------------------------------------
// V7, V6, Shielded Wrapper, and Synthetic NU8 Block Encoders
// -----------------------------------------------------------------------------

fn build_transparent_effects(out: []u8, spec: V7Spec) c.Error![]const u8 {
    var w = c.Writer{ .bytes = out };
    try w.compact(spec.leg_in.len);
    for (spec.leg_in) |inp| {
        try w.put(&inp.hash);
        try w.int(u32, inp.index);
        try w.int(u32, inp.sequence);
    }
    try w.compact(spec.leg_out.len);
    for (spec.leg_out) |o| {
        try w.int(u64, o.value);
        try w.compact(o.script.len);
        try w.put(o.script);
    }
    try w.compact(spec.pq_in.len);
    for (spec.pq_in) |inp| {
        try w.put(&inp.hash);
        try w.int(u32, inp.index);
        try w.int(u32, inp.sequence);
    }
    try w.compact(spec.pq_out.len);
    for (spec.pq_out) |po| {
        try w.int(u64, po.value);
        try w.int(u8, bonsai.pq_format_0);
        try w.int(u8, bonsai.pq_scheme_bonsai);
        try w.put(&po.commitment);
    }
    if (spec.leg_in.len + spec.pq_in.len > 0) try w.int(u32, spec.lock_time);
    assert(w.pos >= 4);
    assert(w.pos <= out.len);
    return w.written();
}

fn build_transparent_auth(out: []u8, spec: V7Spec) c.Error![]const u8 {
    var w = c.Writer{ .bytes = out };
    for (spec.leg_in) |inp| {
        try w.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
        try w.compact(inp.script_sig.len);
        try w.put(inp.script_sig);
    }
    for (spec.pq_in) |inp| {
        try w.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
        try w.compact(inp.script_sig.len);
        try w.put(inp.script_sig);
    }
    assert(w.pos <= out.len);
    assert((w.pos > 0) == (spec.leg_in.len + spec.pq_in.len > 0));
    return w.written();
}

fn write_bundle_entry(w: *c.Writer, btype: u32, variant: u32, payload: []const u8) c.Error!void {
    try w.compact(btype);
    try w.compact(variant);
    try w.compact(payload.len);
    try w.put(payload);
    assert(w.pos >= payload.len);
    assert(btype <= v7.bundle_nsm);
}

fn write_delta_entry(w: *c.Writer, btype: u32, variant: u32, val: i64) c.Error!void {
    try w.compact(btype);
    try w.compact(variant);
    try w.int(i64, val);
    assert(w.pos >= 10);
    assert(btype <= v7.bundle_nsm);
}

fn write_v7_deltas(w: *c.Writer, spec: V7Spec) c.Error!void {
    var d_cnt: u32 = 0;
    if (spec.delta_t != 0) d_cnt += 1;
    if (spec.delta_cb != 0) d_cnt += 1;
    if (spec.delta_sap != 0) d_cnt += 1;
    if (spec.delta_orc != 0) d_cnt += 1;
    if (spec.delta_irw != 0) d_cnt += 1;
    if (spec.delta_fee != 0) d_cnt += 1;
    try w.compact(d_cnt);
    if (spec.delta_t != 0) try write_delta_entry(w, v7.bundle_transparent, 0, spec.delta_t);
    if (spec.delta_cb != 0) try write_delta_entry(w, v7.bundle_coinbase, 0, spec.delta_cb);
    if (spec.delta_sap != 0) try write_delta_entry(w, v7.bundle_sapling, 0, spec.delta_sap);
    if (spec.delta_orc != 0) try write_delta_entry(w, v7.bundle_orchard, 0, spec.delta_orc);
    if (spec.delta_irw != 0) {
        try write_delta_entry(w, v7.bundle_ironwood, spec.irw_variant, spec.delta_irw);
    }
    if (spec.delta_fee != 0) try write_delta_entry(w, v7.bundle_fee, 0, spec.delta_fee);
    assert(d_cnt <= 6);
    assert(w.pos >= v7.header_len + 1);
}

fn write_v7_effects(w: *c.Writer, spec: V7Spec, has_t: bool, te: []const u8) c.Error!void {
    var e_cnt: u32 = 0;
    if (has_t) e_cnt += 1;
    if (spec.cb_eff != null) e_cnt += 1;
    if (spec.sap_eff != null) e_cnt += 1;
    if (spec.orc_eff != null) e_cnt += 1;
    if (spec.irw_eff != null) e_cnt += 1;
    try w.compact(e_cnt);
    if (has_t) try write_bundle_entry(w, v7.bundle_transparent, 0, te);
    if (spec.cb_eff) |cb| try write_bundle_entry(w, v7.bundle_coinbase, 0, cb);
    if (spec.sap_eff) |s| try write_bundle_entry(w, v7.bundle_sapling, 0, s);
    if (spec.orc_eff) |o| try write_bundle_entry(w, v7.bundle_orchard, 0, o);
    if (spec.irw_eff) |iw| try write_bundle_entry(w, v7.bundle_ironwood, spec.irw_variant, iw);
    assert(e_cnt <= 5);
    assert(w.pos >= v7.header_len + 2);
}

fn write_v7_auths(w: *c.Writer, spec: V7Spec, ta: []const u8) c.Error!void {
    var a_cnt: u32 = 0;
    if (ta.len > 0) a_cnt += 1;
    if (spec.sap_auth != null) a_cnt += 1;
    if (spec.orc_auth != null) a_cnt += 1;
    if (spec.irw_auth != null) a_cnt += 1;
    try w.compact(a_cnt);
    if (ta.len > 0) try write_bundle_entry(w, v7.bundle_transparent, 0, ta);
    if (spec.sap_auth) |s| try write_bundle_entry(w, v7.bundle_sapling, 0, s);
    if (spec.orc_auth) |o| try write_bundle_entry(w, v7.bundle_orchard, 0, o);
    if (spec.irw_auth) |iw| {
        const av = spec.irw_auth_variant orelse spec.irw_variant;
        try write_bundle_entry(w, v7.bundle_ironwood, av, iw);
    }
    assert(a_cnt <= 4);
    assert(w.pos >= v7.header_len + 3);
}

pub fn build_v7_tx(out: []u8, spec: V7Spec) c.Error![]const u8 {
    var te_buf: [16 * 1024]u8 = undefined;
    var ta_buf: [32 * 1024]u8 = undefined;
    const has_t = spec.leg_in.len + spec.leg_out.len + spec.pq_in.len + spec.pq_out.len > 0;
    const te = if (has_t) try build_transparent_effects(&te_buf, spec) else &.{};
    const ta = if (spec.leg_in.len + spec.pq_in.len > 0)
        try build_transparent_auth(&ta_buf, spec)
    else
        &.{};

    var w = c.Writer{ .bytes = out };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, spec.branch);
    try w.int(u32, spec.expiry);
    try write_v7_deltas(&w, spec);
    try write_v7_effects(&w, spec, has_t, te);
    try write_v7_auths(&w, spec, ta);
    assert(w.pos >= v7.header_len);
    assert(w.pos <= out.len);
    return w.written();
}

fn format_p2pkh_script_sig(out: *[120]u8, sk_u64: u64, sh: c.Hash) c.Error![]const u8 {
    var der_buf: [73]u8 = undefined;
    const sig_der = secp_sign_der(sk_u64, sh, &der_buf);
    const pk = secp_pubkey(sk_u64);
    var sw = c.Writer{ .bytes = out };
    try sw.int(u8, @intCast(sig_der.len));
    try sw.put(sig_der);
    try sw.int(u8, 33);
    try sw.put(&pk);
    assert(sw.pos == 1 + sig_der.len + 1 + 33);
    assert(sw.pos <= out.len);
    return sw.written();
}

/// Builds and signs a real NU8 v7 P2PKH transaction (1 legacy input -> legacy + PQ outputs).
pub fn sign_v7_p2pkh(out: []u8, params: P2pkhSpendParams) bridge.Error![]const u8 {
    assert(params.spent_value >= params.fee);
    const spk = p2pkh_script(params.sk_u64);
    var total_out: u64 = 0;
    for (params.leg_out) |o| total_out += o.value;
    for (params.pq_out) |p| total_out += p.value;
    assert(params.spent_value >= total_out);

    var tmp: [8192]u8 = undefined;
    var spec: V7Spec = .{
        .branch = params.branch,
        .expiry = params.expiry,
        .lock_time = params.lock_time,
        .leg_in = &.{.{
            .hash = params.prev_hash,
            .index = params.prev_index,
            .sequence = params.sequence,
        }},
        .leg_out = params.leg_out,
        .pq_out = params.pq_out,
        .delta_t = @as(i64, @intCast(params.spent_value)) - @as(i64, @intCast(total_out)),
        .delta_fee = -@as(i64, @intCast(params.fee)),
    };
    const draft = try build_v7_tx(&tmp, spec);
    const draft_v7 = try bridge.V7Tx.decode(draft);
    const spent = v7.LegacySpent{ .amount = params.spent_value, .script_pubkey = &spk };
    const prep = try bridge.PreparedV7Sighash.init_legacy_spent(&draft_v7, &.{spent}, &.{});
    const sh = try prep.legacy_digest(&draft_v7, 0, 0x01, spent);

    var ssig_buf: [120]u8 = undefined;
    const ssig = try format_p2pkh_script_sig(&ssig_buf, params.sk_u64, sh);
    spec.leg_in = &.{.{
        .hash = params.prev_hash,
        .index = params.prev_index,
        .sequence = params.sequence,
        .script_sig = ssig,
    }};
    return try build_v7_tx(out, spec);
}

/// Builds and signs a v7 tx spending BOTH a legacy P2PKH coin AND a PQ coin simultaneously.
pub fn sign_v7_mixed_legacy_and_pq(out: []u8, params: MixedSpendParams) bridge.Error![]const u8 {
    const spk = p2pkh_script(params.leg_sk_u64);
    const total_in = params.leg_spent_value + params.pq_spent_value;
    var total_out: u64 = 0;
    for (params.leg_out) |o| total_out += o.value;
    for (params.pq_out) |p| total_out += p.value;
    assert(total_in >= total_out);
    assert(total_in - total_out == params.fee);

    var tmp: [8192]u8 = undefined;
    var spec: V7Spec = .{
        .branch = params.branch,
        .expiry = params.expiry,
        .leg_in = &.{.{ .hash = params.leg_prev_hash, .index = params.leg_prev_index }},
        .pq_in = &.{.{
            .hash = params.pq_prev_hash,
            .index = params.pq_prev_index,
            .script_sig = params.pq_script_sig,
        }},
        .leg_out = params.leg_out,
        .pq_out = params.pq_out,
        .delta_t = @intCast(params.fee),
        .delta_fee = -@as(i64, @intCast(params.fee)),
    };
    const draft = try build_v7_tx(&tmp, spec);
    const draft_v7 = try bridge.V7Tx.decode(draft);
    const lspent = v7.LegacySpent{ .amount = params.leg_spent_value, .script_pubkey = &spk };
    const pspent = v7.PqSpent{
        .value = params.pq_spent_value,
        .format = bonsai.pq_format_0,
        .scheme = bonsai.pq_scheme_bonsai,
        .commitment = params.pq_commitment,
    };
    const prep = try bridge.PreparedV7Sighash.init_legacy_spent(&draft_v7, &.{lspent}, &.{pspent});
    const sh = try prep.legacy_digest(&draft_v7, 0, 0x01, lspent);

    var ssig_buf: [120]u8 = undefined;
    const ssig = try format_p2pkh_script_sig(&ssig_buf, params.leg_sk_u64, sh);
    spec.leg_in = &.{.{
        .hash = params.leg_prev_hash,
        .index = params.leg_prev_index,
        .script_sig = ssig,
    }};
    return try build_v7_tx(out, spec);
}

/// Builds a v7 transaction spending one ZIP 273 PQ hashlock UTXO into legacy and/or PQ outputs.
pub fn build_v7_pq_hashlock(out: []u8, params: PqHashlockSpendParams) c.Error![]const u8 {
    assert(params.pq_script_sig.len > 0);
    assert(params.leg_out.len + params.pq_out.len > 0);
    return try build_v7_tx(out, .{
        .branch = params.branch,
        .expiry = params.expiry,
        .lock_time = params.lock_time,
        .pq_in = &.{.{
            .hash = params.prev_hash,
            .index = params.prev_index,
            .sequence = params.sequence,
            .script_sig = params.pq_script_sig,
        }},
        .leg_out = params.leg_out,
        .pq_out = params.pq_out,
        .delta_t = @intCast(params.fee),
        .delta_fee = -@as(i64, @intCast(params.fee)),
    });
}

/// Builds a legacy v6 transaction creating a single transparent output (for v6->v7 chain tests).
pub fn build_v6_p2pkh_tx(
    out: []u8,
    prev_hash: c.Hash,
    prev_idx: u32,
    out_val: u64,
    out_spk: []const u8,
    expiry: u32,
) c.Error![]const u8 {
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0006);
    try w.int(u32, tx.groups[6]);
    try w.int(u32, rules.Epoch.nu7.branch());
    try w.int(u32, 0);
    try w.int(u32, expiry);
    try w.compact(1);
    try w.put(&prev_hash);
    try w.int(u32, prev_idx);
    try w.compact(0);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(u64, out_val);
    try w.compact(out_spk.len);
    try w.put(out_spk);
    try w.put(&.{ 0, 0, 0, 0 });
    assert(w.pos > 60 and w.pos <= out.len);
    return w.written();
}

/// Wraps a real Sapling bundle (e.g. from `fixtures/nu7.zref`) into a v7 transaction envelope.
pub fn wrap_sapling_to_v7(out: []u8, src: *const tx.Sapling) c.Error![]const u8 {
    assert(src.spend_count > 0 and src.balance >= 0);
    var eff_buf: [64 * 1024]u8 = undefined;
    var ew = c.Writer{ .bytes = &eff_buf };
    try ew.compact(src.spend_count);
    try ew.put(src.spends);
    try ew.compact(src.output_count);
    try ew.put(src.outputs);

    const sp_p: usize = @as(usize, src.spend_count) * 192;
    const sp_s: usize = @as(usize, src.spend_count) * 64;
    const out_p: usize = @as(usize, src.output_count) * 192;
    var auth_buf: [64 * 1024]u8 = undefined;
    var aw = c.Writer{ .bytes = &auth_buf };
    try aw.put(src.anchor);
    try aw.put(src.auth[0..sp_p]);
    for (0..src.spend_count) |i| {
        try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
        try aw.put(src.auth[sp_p + i * 64 ..][0..64]);
    }
    try aw.put(src.auth[sp_p + sp_s ..][0..out_p]);
    try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
    try aw.put(src.auth[src.auth.len - 64 ..][0..64]);
    assert(ew.pos > 0 and aw.pos > 64);
    return try build_v7_tx(out, .{
        .sap_eff = ew.written(),
        .sap_auth = aw.written(),
        .delta_sap = src.balance,
        .delta_fee = -src.balance,
    });
}

/// Wraps a real Orchard bundle (e.g. from `fixtures/nu7.zref`) into a v7 transaction envelope.
pub fn wrap_orchard_to_v7(out: []u8, src: *const tx.Actions) c.Error![]const u8 {
    assert(src.count > 0 and src.balance >= 0);
    var eff_buf: [64 * 1024]u8 = undefined;
    var ew = c.Writer{ .bytes = &eff_buf };
    try ew.compact(src.count);
    try ew.put(src.items);
    try ew.int(u8, src.flags);

    var auth_buf: [64 * 1024]u8 = undefined;
    var aw = c.Writer{ .bytes = &auth_buf };
    try aw.put(src.anchor);
    try aw.compact(src.proof.len);
    try aw.put(src.proof);
    for (0..src.count + 1) |i| {
        try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
        try aw.put(src.auth[src.proof.len + i * 64 ..][0..64]);
    }
    assert(ew.pos > 0 and aw.pos > src.proof.len);
    return try build_v7_tx(out, .{
        .orc_eff = ew.written(),
        .orc_auth = aw.written(),
        .delta_orc = src.balance,
        .delta_fee = -src.balance,
    });
}

pub fn sign_redpallas(kind: pallas.Kind, sk: pallas.Fq, nonce: pallas.Fq, msg: [32]u8) [64]u8 {
    const base = pallas.basepoint(kind);
    const vk = base.mul(sk).to_bytes();
    const r_bytes = base.mul(nonce).to_bytes();
    const ch = pallas.hash_to_scalar(r_bytes, vk, &msg) catch unreachable;
    const s_bytes = nonce.add(ch.mul(sk)).to_bytes();
    var sig: [64]u8 = undefined;
    @memcpy(sig[0..32], &r_bytes);
    @memcpy(sig[32..64], &s_bytes);
    assert(sig.len == 64);
    assert(msg.len == 32);
    return sig;
}

pub fn build_coinbase_effects(out: *[64]u8, height: u32, subsidy: u64) c.Error![]const u8 {
    assert(height > 0);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, height);
    try w.int(u64, subsidy);
    try w.compact(0);
    try w.compact(0);
    try w.compact(0);
    assert(w.pos == 15);
    return w.written();
}

pub fn build_ironwood_effects(
    out: []u8,
    count: u32,
    balance: i64,
    flags: u8,
    nf_seed: u64,
    with_delivery: bool,
    delivery_len: u32,
    delivery_bytes: []const u8,
) c.Error![]const u8 {
    assert(count >= 1 and count <= 4);
    assert(balance >= -c.max_money and balance <= c.max_money);
    const v_base = pallas.Point.value_commit_v_base;
    const r_base = pallas.Point.binding_base;
    const epk = pallas.Point.spend_auth_base.mul(pallas.Fq.from_u64(5)).to_bytes();
    const mag: u64 = if (balance >= 0) @intCast(balance) else @intCast(-balance);
    const v_term = v_base.mul(pallas.Fq.from_u64(mag));
    const signed_v = if (balance >= 0) v_term else v_term.neg();

    var ew = c.Writer{ .bytes = out };
    try ew.compact(count);
    for (0..count) |i| {
        const sk = pallas.Fq.from_u64(17 + @as(u64, @intCast(i)) * 14);
        const rcv = pallas.Fq.from_u64(9 + @as(u64, @intCast(i)) * 14);
        const cv_pt = if (i == 0) signed_v.add(r_base.mul(rcv)) else r_base.mul(rcv);
        const cv = cv_pt.to_bytes();
        const nf = pallas.Fp.from_u64(nf_seed + @as(u64, @intCast(i)) + 1).to_bytes();
        const rk = pallas.Point.spend_auth_base.mul(sk).to_bytes();
        const cmx = pallas.Fp.from_u64(nf_seed + 10_000 + @as(u64, @intCast(i)) + 1).to_bytes();
        try ew.put(&cv);
        try ew.put(&nf);
        try ew.put(&rk);
        try ew.put(&cmx);
        try ew.put(&epk);
        try ew.put(&([_]u8{0x55} ** 580));
        try ew.put(&([_]u8{0x66} ** 80));
    }
    try ew.int(u8, flags);
    if (with_delivery) {
        try ew.compact(delivery_len);
        try ew.put(delivery_bytes);
    }
    assert(ew.pos <= out.len);
    return ew.written();
}

pub fn build_ironwood_auth(
    out: []u8,
    anchor: c.Hash,
    count: u32,
    sigs: []const [64]u8,
) c.Error![]const u8 {
    assert(count >= 1 and count <= 4);
    assert(sigs.len == count + 1);
    const proof_len: u32 = v7.halo2_proof_base + v7.halo2_proof_per_action * count;
    var aw = c.Writer{ .bytes = out };
    try aw.put(&anchor);
    try aw.compact(proof_len);
    if (aw.pos + proof_len > out.len) return error.NoSpace;
    @memset(out[aw.pos..][0..proof_len], 0);
    aw.pos += proof_len;
    for (sigs) |sig| {
        try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
        try aw.put(&sig);
    }
    assert(aw.pos <= out.len);
    return aw.written();
}

/// Builds an NU9 v7 Ironwood (Variant 0 or Variant 2 delivery) transaction using caller buffers.
/// When `params.sign_sigs` is true, signs authentic RedPallas Variant 0/2 spend & binding sigs.
pub fn build_v7_ironwood_delivery(
    out: []u8,
    eff_buf: []u8,
    auth_buf: []u8,
    params: IronwoodDeliveryParams,
) bridge.Error![]const u8 {
    assert(params.count >= 1 and params.count <= 4);
    var cb_buf: [64]u8 = undefined;
    const eff = try build_ironwood_effects(
        eff_buf,
        params.count,
        params.balance,
        params.flags,
        params.nf_seed,
        params.with_delivery,
        params.delivery_len,
        params.delivery_bytes,
    );
    var sigs: [5][64]u8 = @splat(@splat(0));
    const placeholder = try build_ironwood_auth(
        auth_buf,
        params.anchor,
        params.count,
        sigs[0 .. params.count + 1],
    );
    var spec: V7Spec = .{
        .branch = params.branch,
        .expiry = if (params.is_coinbase) params.cb_height else params.expiry,
        .irw_eff = eff,
        .irw_auth = placeholder,
        .irw_variant = params.irw_variant,
        .irw_auth_variant = params.irw_auth_variant,
        .delta_irw = params.balance,
        .delta_fee = if (params.is_coinbase) 0 else -params.balance,
    };
    if (params.is_coinbase) {
        spec.cb_eff = try build_coinbase_effects(&cb_buf, params.cb_height, params.cb_subsidy);
        spec.delta_cb = @intCast(params.cb_subsidy);
    }
    const raw = try build_v7_tx(out, spec);
    if (!params.sign_sigs) return raw;

    const draft = try bridge.V7Tx.decode(raw);
    const prep = try bridge.PreparedV7Sighash.init_coins(&draft, &.{}, &.{});
    var bsk = pallas.Fq.zero;
    for (0..params.count) |i| {
        const sk = pallas.Fq.from_u64(17 + @as(u64, @intCast(i)) * 14);
        const rcv = pallas.Fq.from_u64(9 + @as(u64, @intCast(i)) * 14);
        bsk = bsk.add(rcv);
        const d = try prep.shielded_digest(&draft, .ironwood, .{ .spend_auth = @intCast(i) });
        sigs[i] = sign_redpallas(.spend, sk, pallas.Fq.from_u64(201 + @as(u64, @intCast(i))), d);
    }
    const db = try prep.shielded_digest(&draft, .ironwood, .binding);
    sigs[params.count] = sign_redpallas(.binding, bsk, pallas.Fq.from_u64(299), db);
    spec.irw_auth = try build_ironwood_auth(
        auth_buf,
        params.anchor,
        params.count,
        sigs[0 .. params.count + 1],
    );
    const signed = try build_v7_tx(out, spec);
    assert(signed.len >= v7.header_len);
    return signed;
}

/// Wraps a real Ironwood `tx.Actions` bundle (with real Halo 2 proof) into a Variant 2 v7 tx.
pub fn wrap_ironwood_delivery_to_v7(
    out: []u8,
    eff_buf: []u8,
    auth_buf: []u8,
    src: *const tx.Actions,
    branch: u32,
    delivery_len: u32,
    delivery_bytes: []const u8,
) c.Error![]const u8 {
    assert(src.count > 0);
    var ew = c.Writer{ .bytes = eff_buf };
    try ew.compact(src.count);
    try ew.put(src.items);
    try ew.int(u8, src.flags);
    try ew.compact(delivery_len);
    try ew.put(delivery_bytes);

    var aw = c.Writer{ .bytes = auth_buf };
    try aw.put(src.anchor);
    try aw.compact(src.proof.len);
    try aw.put(src.proof);
    for (0..src.count + 1) |i| {
        try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
        try aw.put(src.auth[src.proof.len + i * 64 ..][0..64]);
    }
    assert(ew.pos > src.items.len and aw.pos > src.proof.len);
    const shield_in = (src.flags & 1) == 0 or src.balance < 0;
    const dummy_in = [_]InputSpec{.{ .hash = @splat(0x42), .index = 0, .script_sig = "\x51" }};
    return try build_v7_tx(out, .{
        .branch = branch,
        .leg_in = if (shield_in) &dummy_in else &.{},
        .irw_eff = ew.written(),
        .irw_auth = aw.written(),
        .irw_variant = v7.BundleId.delivery.variant,
        .delta_t = if (shield_in) -src.balance + 10_000 else 0,
        .delta_irw = src.balance,
        .delta_fee = if (shield_in) -10_000 else -src.balance,
    });
}

/// Constructs a regtest-valid parsed NU8 block containing `txs` (e.g. v7 coinbase + v7 txs).
pub fn build_synthetic_nu8_block(
    out: []u8,
    parent_tip: c.Hash,
    txs: []const []const u8,
) block.Error!block.Parsed {
    assert(txs.len >= 1 and txs.len <= 16);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 4);
    try w.put(&parent_tip);
    try w.put(&c.zero);
    try w.put(&c.zero);
    try w.int(u32, 1_750_000_000);
    try w.int(u32, 0x2007_ffff);
    try w.put(&@as([32]u8, @splat(0)));
    try w.compact(36);
    try w.put(&@as([36]u8, @splat(0)));
    try w.compact(txs.len);
    for (txs) |raw_tx| try w.put(raw_tx);
    assert(w.pos <= out.len);
    return try block.Parsed.parse(w.written(), .regtest);
}

// -----------------------------------------------------------------------------
// Direct `index.Index` / `PqTable` UTXO Seeders
// -----------------------------------------------------------------------------

pub fn seed_legacy_utxo(
    confirmed: *idx.Index,
    tip: c.Hash,
    hash: c.Hash,
    index: u32,
    amount: i64,
    height: u32,
    coinbase: bool,
    spk: []const u8,
) idx.Error!void {
    try confirmed.begin(confirmed.stamp);
    errdefer confirmed.discard();
    try confirmed.insert(idx.outpoint(hash, index), .{
        .amount = amount,
        .height = height,
        .coinbase = coinbase,
        .script = spk,
    });
    confirmed.publish(tip);
    assert(confirmed.state == .published);
    assert(std.mem.eql(u8, &confirmed.stamp.tip, &tip));
}

pub fn seed_pq_utxo_ns9(
    confirmed: *idx.Index,
    tip: c.Hash,
    hash: c.Hash,
    index: u32,
    amount: i64,
    height: u32,
    coinbase: bool,
    commitment: c.Hash,
) idx.Error!void {
    const lock = v7_ledger.encode_pq_lock(.{
        .format = bonsai.pq_format_0,
        .scheme = bonsai.pq_scheme_bonsai,
        .commitment = commitment,
    });
    try confirmed.begin(confirmed.stamp);
    errdefer confirmed.discard();
    try confirmed.insert(txpool.pq_outpoint(hash, index), .{
        .amount = amount,
        .height = height,
        .coinbase = coinbase,
        .script = &lock,
    });
    confirmed.publish(tip);
    assert(confirmed.state == .published);
    assert(std.mem.eql(u8, &confirmed.stamp.tip, &tip));
}

pub fn seed_pq_utxo_table(
    tbl: *v7_ledger.PqTable,
    tip: c.Hash,
    hash: c.Hash,
    index: u32,
    amount: i64,
    height: u32,
    coinbase: bool,
    commitment: c.Hash,
) v7_ledger.Error!void {
    const lock = v7_ledger.encode_pq_lock(.{
        .format = bonsai.pq_format_0,
        .scheme = bonsai.pq_scheme_bonsai,
        .commitment = commitment,
    });
    try tbl.begin(tbl.stamp);
    errdefer tbl.discard();
    try tbl.insert(txpool.pq_outpoint(hash, index), .{
        .amount = amount,
        .height = height,
        .coinbase = coinbase,
        .script = &lock,
    });
    tbl.publish(tip);
    assert(tbl.state == .published);
    assert(std.mem.eql(u8, &tbl.stamp.tip, &tip));
}

pub fn seed_ironwood_anchor(
    confirmed: *idx.Index,
    tip: c.Hash,
    anchor: c.Hash,
    height: u32,
) idx.Error!void {
    try confirmed.begin(confirmed.stamp);
    errdefer confirmed.discard();
    try confirmed.mark(idx.anchor(.ironwood, anchor), height);
    confirmed.publish(tip);
    assert(confirmed.state == .published);
    assert(std.mem.eql(u8, &confirmed.stamp.tip, &tip));
}

test "v7_admission_fixture smoke: deterministic P2PKH, PQ hashlock, and Bonsai helpers" {
    const testing = std.testing;
    const spk = p2pkh_script(0x1234);
    try testing.expectEqual(@as(usize, 25), spk.len);
    const body = hashlock_pq_body("fixture-smoke");
    const commit = try hashlock_pq_commitment("fixture-smoke");
    var ssig_buf: [128]u8 = undefined;
    const ssig = try hashlock_pq_input_script(&ssig_buf, "fixture-smoke", &body);
    try testing.expect(ssig.len > body.len);
    var out: [2048]u8 = undefined;
    const raw = try sign_v7_p2pkh(&out, .{
        .prev_hash = @splat(0xab),
        .prev_index = 0,
        .spent_value = 10_000_000,
        .sk_u64 = 0x1234,
        .leg_out = &.{.{ .value = 5_000_000, .script = &spk }},
        .pq_out = &.{.{ .value = 4_990_000, .commitment = commit }},
        .fee = 10_000,
    });
    const decoded = try bridge.V7Tx.decode(raw);
    try testing.expectEqual(@as(u32, 1), decoded.view.transparent.input_count);
    try testing.expectEqual(@as(u32, 1), decoded.view.transparent.output_count);
    try testing.expectEqual(@as(u32, 1), decoded.view.transparent.pq_output_count);
    const kat_pk = first_bonsai_kat_pk();
    const bbody = single_key_bonsai_body(kat_pk);
    try testing.expectEqual(bonsai.op_checkpqsig, bbody[41]);
}
