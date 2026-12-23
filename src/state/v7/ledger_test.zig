//! Comprehensive verification tests for `state/v7/ledger.zig`, `state/v7/post_quantum.zig`, and
//! `state/v7/authorization.zig`.
//!
//! Covers:
//! - ZIP 273 PQ script VM rules (minimal pushes, forbidden opcodes in unexecuted branches,
//!   MINIMALIF, 520-byte operand limits, clean stack, 201 ops, CLTV, PQ sigops, check budget).
//! - Real Bonsai ZPQ-B2SB-160 cryptographic KATs (`src/testdata/pq/bonsai-kat.bin`) executed
//!   inside the ZIP 273 PQ VM (`OP_CHECKPQSIG`, `OP_CHECKPQSIGVERIFY`, `OP_CHECKPQSIGADD`).
//! - Per-signature Variant 0 RedJubjub (Sapling) and RedPallas (Orchard & Ironwood) checks.
//! - Real Mainnet `fixtures/nu7.zref` (loaded at runtime in tests only via `reference.zig`)
//!   Sapling Groth16 proofs, Orchard & Ironwood post-NU6.3 Halo 2 proofs, and Ironwood V3
//!   coinbase zero-OVK recovery wrapped into v7 transactions.
//! - End-to-end `v7_ledger.apply` multi-tx block execution against real `index.Index`,
//!   `pools.Trees`, `pools.Delta`, `sigops.Budget`, `rules.Budget`, and `PqTable`.
//! - `validate_v7_coinbase` and `apply_block_balances` (negative coinbase delta, lockboxes,
//!   ZIP 233 NSM burns, funding streams, ZIP 271 disbursement rejection, over/underclaim).
//! - Deterministic seeded PRNG property tests over PQ scripts and `PqTable` overlay lifecycles.
const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const Secp256k1 = std.crypto.ecc.Secp256k1;
const Sha256 = std.crypto.hash.sha2.Sha256;

const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const block = @import("../../consensus/root.zig").block;
const reference = @import("../../testing/root.zig").reference;
const rules = @import("../../chain/root.zig").rules;
const script = @import("../../consensus/root.zig").script;
const sigops = @import("../../consensus/root.zig").sigops;
const secp = @import("../../crypto/root.zig").secp256k1;
const idx = @import("../index/root.zig");
const pools = @import("../pools.zig");
const funding = @import("../../consensus/root.zig").funding;
const jubjub = @import("../../crypto/root.zig").jubjub;
const pallas = @import("../../crypto/root.zig").pallas;
const sapling_auth = @import("../../consensus/root.zig").sapling_auth;
const bonsai = @import("../../crypto/root.zig").bonsai;
const v7 = @import("../../chain/root.zig").v7;
const bridge = @import("bridge.zig");
const ledger = @import("ledger.zig");
const pq = @import("post_quantum.zig");
const auth = @import("authorization.zig");

const Op = script.Op;
const kat_blob = @embedFile("../../testdata/pq/bonsai-kat.bin");

// -----------------------------------------------------------------------------
// Deterministic Test Helpers (Crypto Signers, Script Push Encoders, V7 Builder)
// -----------------------------------------------------------------------------

const KatCase = struct {
    valid: bool,
    pk: []const u8,
    msg: []const u8,
    ctx: []const u8,
    sig: []const u8,
};

fn parse_kat_cases() [15]KatCase {
    assert(kat_blob.len >= 8);
    assert(std.mem.eql(u8, kat_blob[0..4], "ZKBN"));
    var cases: [15]KatCase = undefined;
    var pos: u32 = 8;
    for (&cases) |*slot| {
        const hdr = kat_blob[pos..][0..12];
        pos += 12;
        const name_len: u32 = hdr[2];
        const pk_len: u32 = std.mem.readInt(u16, hdr[4..6], .little);
        const msg_len: u32 = std.mem.readInt(u16, hdr[6..8], .little);
        const ctx_len: u32 = std.mem.readInt(u16, hdr[8..10], .little);
        const sig_len: u32 = std.mem.readInt(u16, hdr[10..12], .little);
        pos += name_len;
        const pk = kat_blob[pos..][0..pk_len];
        pos += pk_len;
        const msg = kat_blob[pos..][0..msg_len];
        pos += msg_len;
        const ctx = kat_blob[pos..][0..ctx_len];
        pos += ctx_len;
        const sig = kat_blob[pos..][0..sig_len];
        pos += sig_len;
        slot.* = .{ .valid = hdr[0] == 1, .pk = pk, .msg = msg, .ctx = ctx, .sig = sig };
    }
    return cases;
}

fn push_minimal(w: *c.Writer, payload: []const u8) !void {
    assert(payload.len <= pq.max_input_script_bytes);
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
    } else if (payload.len <= 0xffff) {
        try w.int(u8, Op.pushdata2);
        try w.int(u16, @intCast(payload.len));
    } else {
        try w.int(u8, Op.pushdata4);
        try w.int(u32, @intCast(payload.len));
    }
    try w.put(payload);
    assert(w.pos >= payload.len);
}

fn secp_pubkey_compressed(sk_u64: u64) [33]u8 {
    assert(sk_u64 > 0);
    var sk_le: [32]u8 = @splat(0);
    std.mem.writeInt(u64, sk_le[0..8], sk_u64, .little);
    const pt = @import("../../testing/root.zig").secp_fixture.point(sk_le, .little);
    const out = pt.toCompressedSec1();
    assert(out[0] == 0x02 or out[0] == 0x03);
    return out;
}

fn hash160_bytes(data: []const u8) [20]u8 {
    assert(data.len > 0);
    const out = secp.hash160(data);
    assert(out.len == 20);
    return out;
}

fn sign_secp_der(out: *[73]u8, digest_bytes: [32]u8, sk_u64: u64, nonce_u64: u64) []const u8 {
    assert(sk_u64 > 0 and nonce_u64 > 0);
    var sk_le: [32]u8 = @splat(0);
    var k_le: [32]u8 = @splat(0);
    std.mem.writeInt(u64, sk_le[0..8], sk_u64, .little);
    std.mem.writeInt(u64, k_le[0..8], nonce_u64, .little);
    const sk = Secp256k1.scalar.Scalar.fromBytes(sk_le, .little) catch unreachable;
    const k = Secp256k1.scalar.Scalar.fromBytes(k_le, .little) catch unreachable;
    const z_int = std.mem.readInt(u256, &digest_bytes, .big) % Secp256k1.scalar.field_order;
    var z_be: [32]u8 = undefined;
    std.mem.writeInt(u256, &z_be, z_int, .big);
    const z = Secp256k1.scalar.Scalar.fromBytes(z_be, .big) catch unreachable;
    const r_pt = @import("../../testing/root.zig").secp_fixture.point(k.toBytes(.little), .little);
    const r_int = std.mem.readInt(u256, &r_pt.affineCoordinates().x.toBytes(.big), .big) %
        Secp256k1.scalar.field_order;
    var r_be: [32]u8 = undefined;
    std.mem.writeInt(u256, &r_be, r_int, .big);
    const r = Secp256k1.scalar.Scalar.fromBytes(r_be, .big) catch unreachable;
    const s = k.invert().mul(z.add(r.mul(sk)));
    const r_s = r.toBytes(.big);
    const s_s = s.toBytes(.big);
    var rb: [33]u8 = undefined;
    var sb: [33]u8 = undefined;
    const rl = der_int(&rb, r_s);
    const sl = der_int(&sb, s_s);
    out[0] = 0x30;
    out[1] = @intCast(4 + rl.len + sl.len);
    out[2] = 0x02;
    out[3] = @intCast(rl.len);
    @memcpy(out[4..][0..rl.len], rl);
    const p = 4 + rl.len;
    out[p] = 0x02;
    out[p + 1] = @intCast(sl.len);
    @memcpy(out[p + 2 ..][0..sl.len], sl);
    out[p + 2 + sl.len] = v7.sighash_all;
    assert(p + 3 + sl.len <= out.len);
    return out[0 .. p + 3 + sl.len];
}

fn der_int(buf: *[33]u8, raw: [32]u8) []const u8 {
    var start: usize = 0;
    while (start < 31 and raw[start] == 0) start += 1;
    if ((raw[start] & 0x80) != 0) {
        buf[0] = 0x00;
        const n = 32 - start;
        @memcpy(buf[1..][0..n], raw[start..32]);
        assert(n + 1 <= 33);
        return buf[0 .. n + 1];
    }
    const n = 32 - start;
    @memcpy(buf[0..n], raw[start..32]);
    assert(n >= 1 and n <= 32);
    return buf[0..n];
}

fn sign_redjubjub(kind: jubjub.Kind, sk: jubjub.Fr, nonce: jubjub.Fr, msg: [32]u8) [64]u8 {
    const base = jubjub.base_point(kind);
    const vk = base.mul(sk).to_bytes();
    const r_bytes = base.mul(nonce).to_bytes();
    const ch = jubjub.hash_to_scalar(r_bytes, vk, &msg);
    const s_bytes = nonce.add(ch.mul(sk)).to_bytes();
    var sig: [64]u8 = undefined;
    @memcpy(sig[0..32], &r_bytes);
    @memcpy(sig[32..64], &s_bytes);
    assert(sig.len == 64);
    assert(msg.len == 32);
    return sig;
}

fn sign_redpallas(kind: pallas.Kind, sk: pallas.Fq, nonce: pallas.Fq, msg: [32]u8) [64]u8 {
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

const TestLegacyIn = struct {
    prev: tx.OutPoint,
    sequence: u32 = 0xffff_ffff,
    script_sig: []const u8 = &.{},
};

const TestLegacyOut = struct {
    value: u64,
    script: []const u8,
};

const TestPqOut = struct {
    value: u64,
    commitment: c.Hash,
};

const TestLockbox = struct {
    id: u32,
    value: u64,
};

const TestV7Spec = struct {
    expiry: u32 = 0,
    lock_time: u32 = 0,
    legacy_in: []const TestLegacyIn = &.{},
    legacy_out: []const TestLegacyOut = &.{},
    pq_in: []const TestLegacyIn = &.{},
    pq_out: []const TestPqOut = &.{},
    delta_transparent: i64 = 0,
    is_coinbase: bool = false,
    cb_height: u32 = 0,
    cb_subsidy: u64 = 0,
    cb_lockboxes: []const TestLockbox = &.{},
    delta_coinbase: i64 = 0,
    delta_fee: i64 = 0,
    delta_nsm: i64 = 0,
    sapling_eff: []const u8 = &.{},
    sapling_auth: []const u8 = &.{},
    delta_sapling: i64 = 0,
    orchard_eff: []const u8 = &.{},
    orchard_auth: []const u8 = &.{},
    delta_orchard: i64 = 0,
    ironwood_eff: []const u8 = &.{},
    ironwood_auth: []const u8 = &.{},
    delta_ironwood: i64 = 0,
};

fn build_transparent_effects(buf: []u8, spec: TestV7Spec) ![]const u8 {
    var w = c.Writer{ .bytes = buf };
    try w.compact(spec.legacy_in.len);
    for (spec.legacy_in) |inp| {
        try w.put(&inp.prev.hash);
        try w.int(u32, inp.prev.index);
        try w.int(u32, inp.sequence);
    }
    try w.compact(spec.legacy_out.len);
    for (spec.legacy_out) |out| {
        try w.int(i64, @intCast(out.value));
        try w.compact(out.script.len);
        try w.put(out.script);
    }
    try w.compact(spec.pq_in.len);
    for (spec.pq_in) |inp| {
        try w.put(&inp.prev.hash);
        try w.int(u32, inp.prev.index);
        try w.int(u32, inp.sequence);
    }
    try w.compact(spec.pq_out.len);
    for (spec.pq_out) |out| {
        try w.int(u64, out.value);
        try w.int(u8, v7.pq_format_0);
        try w.int(u8, v7.pq_scheme_bonsai);
        try w.put(&out.commitment);
    }
    if (spec.legacy_in.len + spec.pq_in.len > 0) try w.int(u32, spec.lock_time);
    assert(w.pos <= buf.len);
    assert(w.pos >= 4);
    return w.written();
}

fn build_transparent_auth(buf: []u8, spec: TestV7Spec) ![]const u8 {
    var w = c.Writer{ .bytes = buf };
    for (spec.legacy_in) |inp| {
        try w.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
        try w.compact(inp.script_sig.len);
        try w.put(inp.script_sig);
    }
    for (spec.pq_in) |inp| {
        try w.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
        try w.compact(inp.script_sig.len);
        try w.put(inp.script_sig);
    }
    assert(w.pos <= buf.len);
    assert(w.pos > 0);
    return w.written();
}

fn build_coinbase_effects(buf: []u8, spec: TestV7Spec) ![]const u8 {
    assert(spec.is_coinbase);
    var w = c.Writer{ .bytes = buf };
    try w.int(u32, spec.cb_height);
    try w.int(u64, spec.cb_subsidy);
    try w.compact(spec.cb_lockboxes.len);
    for (spec.cb_lockboxes) |lb| {
        try w.compact(lb.id);
        try w.int(u64, lb.value);
    }
    try w.compact(0); // empty coinbase data
    try w.compact(0); // zero signals
    assert(w.pos <= buf.len);
    return w.written();
}

fn write_bundle_entry(w: *c.Writer, id: u32, variant: u32, payload: []const u8) !void {
    assert(id <= v7.max_bundle_id);
    try w.compact(id);
    try w.compact(variant);
    try w.compact(payload.len);
    try w.put(payload);
    assert(w.pos >= payload.len);
}

fn write_v7_deltas(w: *c.Writer, spec: TestV7Spec) !void {
    const entries = [_]struct { id: u32, val: i64 }{
        .{ .id = v7.bundle_transparent, .val = spec.delta_transparent },
        .{ .id = v7.bundle_coinbase, .val = spec.delta_coinbase },
        .{ .id = v7.bundle_sapling, .val = spec.delta_sapling },
        .{ .id = v7.bundle_orchard, .val = spec.delta_orchard },
        .{ .id = v7.bundle_ironwood, .val = spec.delta_ironwood },
        .{ .id = v7.bundle_fee, .val = spec.delta_fee },
        .{ .id = v7.bundle_nsm, .val = spec.delta_nsm },
    };
    var count: u32 = 0;
    for (entries) |e| {
        if (e.val != 0) count += 1;
    }
    try w.compact(count);
    for (entries) |e| {
        if (e.val != 0) {
            try w.compact(e.id);
            try w.compact(0);
            try w.int(i64, e.val);
        }
    }
    assert(count <= entries.len);
    assert(w.pos >= v7.header_len + 1);
}

fn build_v7_bytes(out: []u8, spec: TestV7Spec) ![]const u8 {
    var tr_eff_buf: [32 * 1024]u8 = undefined;
    var tr_auth_buf: [64 * 1024]u8 = undefined;
    var cb_eff_buf: [256]u8 = undefined;
    const has_tr = spec.legacy_in.len + spec.legacy_out.len +
        spec.pq_in.len + spec.pq_out.len > 0;
    const has_tr_auth = spec.legacy_in.len + spec.pq_in.len > 0;
    const tr_eff = if (has_tr) try build_transparent_effects(&tr_eff_buf, spec) else &.{};
    const tr_auth = if (has_tr_auth) try build_transparent_auth(&tr_auth_buf, spec) else &.{};
    const cb_eff = if (spec.is_coinbase) try build_coinbase_effects(&cb_eff_buf, spec) else &.{};

    var w = c.Writer{ .bytes = out };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, v7.nu8_branch_id);
    try w.int(u32, spec.expiry);
    try write_v7_deltas(&w, spec);

    const eff_count: u32 = @as(u32, @intFromBool(has_tr)) +
        @as(u32, @intFromBool(spec.is_coinbase)) +
        @as(u32, @intFromBool(spec.sapling_eff.len > 0)) +
        @as(u32, @intFromBool(spec.orchard_eff.len > 0)) +
        @as(u32, @intFromBool(spec.ironwood_eff.len > 0));
    try w.compact(eff_count);
    if (has_tr) try write_bundle_entry(&w, v7.bundle_transparent, 0, tr_eff);
    if (spec.is_coinbase) try write_bundle_entry(&w, v7.bundle_coinbase, 0, cb_eff);
    if (spec.sapling_eff.len > 0) {
        try write_bundle_entry(&w, v7.bundle_sapling, 0, spec.sapling_eff);
    }
    if (spec.orchard_eff.len > 0) {
        try write_bundle_entry(&w, v7.bundle_orchard, 0, spec.orchard_eff);
    }
    if (spec.ironwood_eff.len > 0) {
        try write_bundle_entry(&w, v7.bundle_ironwood, 0, spec.ironwood_eff);
    }

    const auth_count: u32 = @as(u32, @intFromBool(has_tr_auth)) +
        @as(u32, @intFromBool(spec.sapling_auth.len > 0)) +
        @as(u32, @intFromBool(spec.orchard_auth.len > 0)) +
        @as(u32, @intFromBool(spec.ironwood_auth.len > 0));
    try w.compact(auth_count);
    if (has_tr_auth) try write_bundle_entry(&w, v7.bundle_transparent, 0, tr_auth);
    if (spec.sapling_auth.len > 0) {
        try write_bundle_entry(&w, v7.bundle_sapling, 0, spec.sapling_auth);
    }
    if (spec.orchard_auth.len > 0) {
        try write_bundle_entry(&w, v7.bundle_orchard, 0, spec.orchard_auth);
    }
    if (spec.ironwood_auth.len > 0) {
        try write_bundle_entry(&w, v7.bundle_ironwood, 0, spec.ironwood_auth);
    }
    assert(w.pos >= v7.header_len);
    assert(w.pos <= out.len);
    return w.written();
}

const MockPqCtx = struct {
    accept_byte: u8 = 0xaa,
    calls: u32 = 0,
};

fn mock_pq_cb(ctx: *const anyopaque, sig: []const u8, pk: []const u8) pq.Error!bool {
    const self: *MockPqCtx = @ptrCast(@alignCast(@constCast(ctx)));
    assert(self.accept_byte != 0);
    self.calls += 1;
    if (pk.len != bonsai.public_key_bytes) return error.PqPubKeySize;
    if (sig.len == 0) return false;
    if (sig.len != bonsai.signature_bytes) return error.PqSignatureSize;
    assert(sig.len == bonsai.signature_bytes);
    return sig[0] == self.accept_byte;
}

const KatBonsaiCtx = struct {
    msg: []const u8,
    ctx: []const u8,
};

fn kat_bonsai_cb(ctx: *const anyopaque, sig: []const u8, pk: []const u8) pq.Error!bool {
    const self: *const KatBonsaiCtx = @ptrCast(@alignCast(ctx));
    assert(self.ctx.len <= bonsai.max_context_bytes);
    if (pk.len != bonsai.public_key_bytes) return error.PqPubKeySize;
    if (sig.len == 0) return false;
    if (sig.len != bonsai.signature_bytes) return error.PqSignatureSize;
    bonsai.verify_slices(pk, self.msg, self.ctx, sig) catch return false;
    assert(pk.len == bonsai.public_key_bytes);
    return true;
}

// -----------------------------------------------------------------------------
// 1. ZIP 273 PQ Script VM & Input Scanner Tests
// -----------------------------------------------------------------------------

test "v7_ledger pq: ZIP 273 input scan, forbidden opcodes, MINIMALIF, 520B limits, CLTV, sigops" {
    const ws = try testing.allocator.create(pq.ScriptWorkspace);
    defer testing.allocator.destroy(ws);

    // Input scanning rules: empty, OP_RESERVED, non-minimal push, body commitment.
    try testing.expectError(error.PqMissingBody, pq.scan_input_script(&.{}));
    try testing.expectError(error.PqNotPushOnly, pq.scan_input_script(&.{Op.reserved}));
    try testing.expectError(error.PqPushEncoding, pq.scan_input_script(&.{ 0x01, 0x01 }));
    try testing.expectError(error.PqPushEncoding, pq.scan_input_script(&.{ 0x01, 0x81 }));
    try testing.expectError(
        error.PqPushEncoding,
        pq.scan_input_script(&.{ Op.pushdata1, 1, 0x20 }),
    );

    var mock = MockPqCtx{};
    const checker = pq.PqChecker{
        .ctx = &mock,
        .check_sig = mock_pq_cb,
        .tx_lock_time = 500,
        .input_sequence = 0xffff_fffe,
    };

    // Forbidden opcodes rejected EVEN inside an unexecuted `OP_0 OP_IF ... OP_ENDIF` branch.
    const refused = [_]struct { op: u8, err: pq.Error }{
        .{ .op = Op.checksig, .err = error.PqLegacyCheckSig },
        .{ .op = Op.checksigverify, .err = error.PqLegacyCheckSig },
        .{ .op = Op.checkmultisig, .err = error.PqMultisig },
        .{ .op = Op.checkmultisigverify, .err = error.PqMultisig },
        .{ .op = Op.ripemd160, .err = error.Pq160BitHash },
        .{ .op = Op.sha1, .err = error.Pq160BitHash },
        .{ .op = Op.hash160, .err = error.Pq160BitHash },
        .{ .op = Op.two_dup, .err = error.PqCopyOpcode },
        .{ .op = Op.three_dup, .err = error.PqCopyOpcode },
        .{ .op = Op.over, .err = error.PqCopyOpcode },
        .{ .op = Op.two_over, .err = error.PqCopyOpcode },
        .{ .op = Op.pick, .err = error.PqCopyOpcode },
        .{ .op = Op.tuck, .err = error.PqCopyOpcode },
        .{ .op = Op.cat, .err = error.DisabledOpcode },
        .{ .op = Op.codeseparator, .err = error.DisabledOpcode },
    };
    for (refused) |item| {
        const body = [_]u8{ Op.zero, Op.@"if", item.op, Op.endif, Op.one };
        try testing.expectError(item.err, pq.check_body(&body));
        try testing.expectError(item.err, pq.eval_pq_body(ws, &.{}, &body, 0, checker));
    }

    // MINIMALIF: "" and [0x01] pass; [0x02], [0x00], [0x80] fail.
    const if_body = [_]u8{ Op.@"if", Op.one, Op.@"else", Op.one, Op.endif };
    try pq.eval_pq_body(ws, &.{Op.zero}, &if_body, 0, checker);
    try pq.eval_pq_body(ws, &.{Op.one}, &if_body, 0, checker);
    try testing.expectError(error.PqMinimalIf, pq.eval_pq_body(ws, &.{0x52}, &if_body, 0, checker));
    try testing.expectError(
        error.PqMinimalIf,
        pq.eval_pq_body(ws, &.{ 0x01, 0x00 }, &if_body, 0, checker),
    );
    try testing.expectError(
        error.PqMinimalIf,
        pq.eval_pq_body(ws, &.{ 0x01, 0x80 }, &if_body, 0, checker),
    );

    // Clean stack: 2 items or 0 items fail CleanStack.
    try testing.expectError(
        error.CleanStack,
        pq.eval_pq_body(ws, &.{ Op.one, Op.one }, &.{Op.nop}, 0, checker),
    );
    try testing.expectError(
        error.CleanStack,
        pq.eval_pq_body(ws, &.{}, &.{Op.nop}, 0, checker),
    );

    // 520-byte operand limits vs unbounded SIZE / DROP / TOALTSTACK / final result.
    var big_zero: [521]u8 = @splat(0);
    var big_one: [521]u8 = @splat(0);
    big_one[0] = 1;
    var arg_buf: [600]u8 = undefined;
    var w = c.Writer{ .bytes = &arg_buf };
    try push_minimal(&w, &big_zero);
    const arg_zero = w.written();
    // IFDUP rejects 521-byte item EVEN WHEN FALSE!
    try testing.expectError(
        error.PqDupSize,
        pq.eval_pq_body(ws, arg_zero, &.{ Op.ifdup, Op.drop, Op.one }, 0, checker),
    );
    try testing.expectError(
        error.PqDupSize,
        pq.eval_pq_body(ws, arg_zero, &.{ Op.dup, Op.two_drop, Op.one }, 0, checker),
    );
    try testing.expectError(
        error.PqOperandSize,
        pq.eval_pq_body(ws, arg_zero, &.{ Op.sha256, Op.drop, Op.one }, 0, checker),
    );
    try testing.expectError(
        error.PqOperandSize,
        pq.eval_pq_body(ws, arg_zero, &.{ Op.verify_op, Op.one }, 0, checker),
    );
    // 0 ROLL moves nothing so passes; 1 ROLL moves the 521-byte item so fails PqOperandSize!
    try pq.eval_pq_body(ws, arg_zero, &.{ Op.zero, Op.roll, Op.drop, Op.one }, 0, checker);
    const roll1_body = [_]u8{ Op.one, Op.one, Op.roll, Op.two_drop, Op.one };
    try testing.expectError(
        error.PqOperandSize,
        pq.eval_pq_body(ws, arg_zero, &roll1_body, 0, checker),
    );
    // SIZE, TOALTSTACK/FROMALTSTACK, and final truth check all accept >520 bytes.
    w = .{ .bytes = &arg_buf };
    try push_minimal(&w, &big_one);
    try pq.eval_pq_body(
        ws,
        w.written(),
        &.{ Op.size, Op.drop, Op.toaltstack, Op.fromaltstack },
        0,
        checker,
    );

    // CLTV checks: satisfied (500 >= 400), unsatisfied (500 < 600), sequence final.
    const cltv_body = [_]u8{ 0x02, 0x90, 0x01, Op.checklocktimeverify, Op.drop, Op.one };
    try pq.eval_pq_body(ws, &.{}, &cltv_body, 0, checker);
    var bad_cltv = checker;
    bad_cltv.tx_lock_time = 399;
    try testing.expectError(
        error.UnsatisfiedLockTime,
        pq.eval_pq_body(ws, &.{}, &cltv_body, 0, bad_cltv),
    );
    var final_cltv = checker;
    final_cltv.input_sequence = script.sequence_final;
    try testing.expectError(
        error.UnsatisfiedLockTime,
        pq.eval_pq_body(ws, &.{}, &cltv_body, 0, final_cltv),
    );

    // PQ sigops: min(body PQ checks, floor(L / 7812)).
    const multi_body = [_]u8{
        pq.op_checkpqsig,
        pq.op_checkpqsigverify,
        pq.op_checkpqsigadd,
        0x01,
        pq.op_checkpqsig, // inside pushed data: must NOT be counted!
    };
    try testing.expectEqual(@as(u32, 3), pq.count_pq_check_opcodes(&multi_body));
    try testing.expectEqual(@as(u32, 2), pq.input_sigops(&multi_body, 7812 * 2 + 10));
    try testing.expectEqual(@as(u32, 3), pq.input_sigops(&multi_body, 7812 * 5));
}

// -----------------------------------------------------------------------------
// 2. Real Bonsai ZPQ-B2SB-160 KATs Executed Inside ZIP 273 PQ VM
// -----------------------------------------------------------------------------

test "v7_ledger pq: real Bonsai ZPQ-B2SB-160 KATs via CHECKPQSIG, VERIFY, and 2-of-3 ADD" {
    const ws = try testing.allocator.create(pq.ScriptWorkspace);
    defer testing.allocator.destroy(ws);
    const cases = parse_kat_cases();

    // Find first valid Bonsai KAT with exact 40B pk and 7,812B sig.
    var valid_idx: ?usize = null;
    for (cases, 0..) |item, i| {
        if (item.valid and item.pk.len == bonsai.public_key_bytes and
            item.sig.len == bonsai.signature_bytes)
        {
            valid_idx = i;
            break;
        }
    }
    const kat = cases[valid_idx.?];
    const bctx = KatBonsaiCtx{ .msg = kat.msg, .ctx = kat.ctx };
    const checker = pq.PqChecker{
        .ctx = &bctx,
        .check_sig = kat_bonsai_cb,
        .tx_lock_time = 0,
        .input_sequence = 0xffff_ffff,
    };

    // Single-key body (`<40B pk> OP_CHECKPQSIG`) verified via `bonsai.single_key_body`.
    const pk_arr: [40]u8 = kat.pk[0..40].*;
    const single_body = bonsai.single_key_body(pk_arr);
    const expected_commit = bonsai.single_key_commitment(pk_arr);
    try pq.verify_commitment(&single_body, .{
        .value = 1000,
        .format = v7.pq_format_0,
        .scheme = v7.pq_scheme_bonsai,
        .commitment = expected_commit,
    });

    const input_buf = try testing.allocator.alloc(u8, 24 * 1024);
    defer testing.allocator.free(input_buf);
    var w = c.Writer{ .bytes = input_buf };
    try push_minimal(&w, kat.sig);
    try push_minimal(&w, &single_body);
    const scanned = try pq.scan_input_script(w.written());
    try pq.verify_commitment(scanned.body, .{
        .value = 1000,
        .format = 0,
        .scheme = 1,
        .commitment = expected_commit,
    });
    const budget = bonsai.check_budget(scanned.input_len);
    try testing.expectEqual(@as(u32, 1), budget);
    try pq.eval_pq_body(ws, scanned.arguments_raw, scanned.body, budget, checker);

    // Flip 1 bit of the Bonsai signature -> MUST abort with PqNullFail (never push false!).
    var bad_sig: [bonsai.signature_bytes]u8 = kat.sig[0..bonsai.signature_bytes].*;
    bad_sig[100] ^= 0x01;
    w = .{ .bytes = input_buf };
    try push_minimal(&w, &bad_sig);
    const bad_args = w.written();
    try testing.expectError(
        error.PqNullFail,
        pq.eval_pq_body(ws, bad_args, &single_body, 1, checker),
    );

    // 2-of-3 threshold via OP_CHECKPQSIGADD: empty declined sig + 2 real Bonsai KAT sigs.
    var thresh_buf: [200]u8 = undefined;
    var tw = c.Writer{ .bytes = &thresh_buf };
    try push_minimal(&tw, kat.pk);
    try tw.int(u8, pq.op_checkpqsig);
    try push_minimal(&tw, kat.pk);
    try tw.int(u8, pq.op_checkpqsigadd);
    try push_minimal(&tw, kat.pk);
    try tw.int(u8, pq.op_checkpqsigadd);
    try tw.int(u8, Op.one + 1); // OP_2
    try tw.int(u8, Op.numequal);
    const thresh_body = tw.written();
    try testing.expectEqual(@as(u32, 3), pq.count_pq_check_opcodes(thresh_body));

    w = .{ .bytes = input_buf };
    try push_minimal(&w, kat.sig); // 3rd check (bottom)
    try push_minimal(&w, &.{}); // 2nd check: declined (free!)
    try push_minimal(&w, kat.sig); // 1st check (top)
    const thresh_args = w.written();
    try pq.eval_pq_body(ws, thresh_args, thresh_body, 2, checker);
    // Budget = 1 with 2 non-empty signatures -> fails PqCheckBudget before 2nd verify!
    try testing.expectError(
        error.PqCheckBudget,
        pq.eval_pq_body(ws, thresh_args, thresh_body, 1, checker),
    );

    // Empty sig with malformed 39-byte pubkey STILL fails PqPubKeySize.
    var bad_pk_body: [41]u8 = undefined;
    bad_pk_body[0] = 39;
    @memcpy(bad_pk_body[1..40], kat.pk[0..39]);
    bad_pk_body[40] = pq.op_checkpqsig;
    try testing.expectError(
        error.PqPubKeySize,
        pq.eval_pq_body(ws, &.{Op.zero}, &bad_pk_body, 0, checker),
    );
}

// -----------------------------------------------------------------------------
// 3. Shielded Per-Signature Variant 0 RedJubjub (Sapling) & RedPallas (Orchard/Ironwood)
// -----------------------------------------------------------------------------

fn encode_sapling_auth(
    buf: []u8,
    anchor: [32]u8,
    sig0: [64]u8,
    sig1: [64]u8,
    bind: [64]u8,
) ![]const u8 {
    assert(buf.len >= 32 + 192 * 3 + 66 * 3);
    var aw = c.Writer{ .bytes = buf };
    try aw.put(&anchor);
    try aw.put(&([_]u8{0} ** (192 * 2)));
    try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
    try aw.put(&sig0);
    try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
    try aw.put(&sig1);
    try aw.put(&([_]u8{0} ** 192));
    try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
    try aw.put(&bind);
    assert(aw.pos == 32 + 192 * 3 + 66 * 3);
    return aw.written();
}

fn build_signed_v7_sapling(buf: []u8, value: i64) ![]const u8 {
    assert(value >= 0 and value <= c.max_money);
    const sk0 = jubjub.Fr.from_u64(11);
    const sk1 = jubjub.Fr.from_u64(29);
    const rcv0 = jubjub.Fr.from_u64(7);
    const rcv1 = jubjub.Fr.from_u64(13);
    const rcv_out = jubjub.Fr.from_u64(5);
    const bsk = rcv0.add(rcv1).sub(rcv_out);

    const v_base = sapling_auth.value_commit_value_base();
    const r_base = jubjub.binding_base();
    const cv0 = v_base.mul_u64(@intCast(value + 50)).add(r_base.mul(rcv0)).to_bytes();
    const cv1 = v_base.mul_u64(50).add(r_base.mul(rcv1)).to_bytes();
    const cv_out = v_base.mul_u64(100).add(r_base.mul(rcv_out)).to_bytes();
    const rk0 = jubjub.spend_auth_base().mul(sk0).to_bytes();
    const rk1 = jubjub.spend_auth_base().mul(sk1).to_bytes();
    const anchor = jubjub.Fq.from_u64(42).to_bytes();
    const cmu = jubjub.Fq.from_u64(99).to_bytes();
    const epk = jubjub.spend_auth_base().mul(jubjub.Fr.from_u64(3)).to_bytes();

    var eff_buf: [1024]u8 = undefined;
    var ew = c.Writer{ .bytes = &eff_buf };
    try ew.compact(2);
    try ew.put(&cv0);
    try ew.put(&([_]u8{0x11} ** 32));
    try ew.put(&rk0);
    try ew.put(&cv1);
    try ew.put(&([_]u8{0x22} ** 32));
    try ew.put(&rk1);
    try ew.compact(1);
    try ew.put(&cv_out);
    try ew.put(&cmu);
    try ew.put(&epk);
    try ew.put(&([_]u8{0x33} ** 580));
    try ew.put(&([_]u8{0x44} ** 80));

    var auth_buf: [1024]u8 = undefined;
    const zsig: [64]u8 = @splat(0);
    const spec = TestV7Spec{
        .sapling_eff = ew.written(),
        .sapling_auth = try encode_sapling_auth(&auth_buf, anchor, zsig, zsig, zsig),
        .delta_sapling = value,
        .delta_fee = -value,
    };
    const draft = try bridge.V7Tx.decode(try build_v7_bytes(buf, spec));
    const prep = try bridge.PreparedV7Sighash.init_coins(&draft, &.{}, &.{});
    const d0 = try prep.shielded_digest(&draft, .sapling, .{ .spend_auth = 0 });
    const d1 = try prep.shielded_digest(&draft, .sapling, .{ .spend_auth = 1 });
    const db = try prep.shielded_digest(&draft, .sapling, .binding);
    assert(!std.mem.eql(u8, &d0, &d1));

    var final_spec = spec;
    final_spec.sapling_auth = try encode_sapling_auth(
        &auth_buf,
        anchor,
        sign_redjubjub(.spend, sk0, jubjub.Fr.from_u64(101), d0),
        sign_redjubjub(.spend, sk1, jubjub.Fr.from_u64(102), d1),
        sign_redjubjub(.binding, bsk, jubjub.Fr.from_u64(103), db),
    );
    return try build_v7_bytes(buf, final_spec);
}

test "v7_ledger auth: Sapling Variant 0 per-signature RedJubjub verification & tamper rejection" {
    var tx_buf: [4096]u8 = undefined;
    const raw = try build_signed_v7_sapling(&tx_buf, 10_000);
    const t = try bridge.V7Tx.decode(raw);
    const prep = try bridge.PreparedV7Sighash.init_coins(&t, &.{}, &.{});
    try auth.verify_sapling_sigs(&t, &prep);

    // Swap spend-0 and spend-1 signatures: MUST fail because Variant 0 binds each spend index!
    var swapped: [4096]u8 = undefined;
    @memcpy(swapped[0..raw.len], raw);
    const s_base = @intFromPtr(t.view.sapling.spend_auth_sigs.ptr) - @intFromPtr(raw.ptr);
    var tmp: [64]u8 = undefined;
    @memcpy(&tmp, swapped[s_base + 2 ..][0..64]);
    @memcpy(swapped[s_base + 2 ..][0..64], swapped[s_base + 68 ..][0..64]);
    @memcpy(swapped[s_base + 68 ..][0..64], &tmp);
    const t_swap = try bridge.V7Tx.decode(swapped[0..raw.len]);
    const prep_swap = try bridge.PreparedV7Sighash.init_coins(&t_swap, &.{}, &.{});
    try testing.expectError(
        error.InvalidSpendSignature,
        auth.verify_sapling_sigs(&t_swap, &prep_swap),
    );

    // Flip 1 bit of binding signature -> InvalidBindingSignature.
    var bad_bind: [4096]u8 = undefined;
    @memcpy(bad_bind[0..raw.len], raw);
    const b_off = @intFromPtr(t.view.sapling.binding_sig.ptr) - @intFromPtr(raw.ptr);
    bad_bind[b_off + 20] ^= 0x01;
    const t_bind = try bridge.V7Tx.decode(bad_bind[0..raw.len]);
    const prep_bind = try bridge.PreparedV7Sighash.init_coins(&t_bind, &.{}, &.{});
    try testing.expectError(
        error.InvalidBindingSignature,
        auth.verify_sapling_sigs(&t_bind, &prep_bind),
    );
}

fn encode_actions_auth(
    buf: []u8,
    anchor: [32]u8,
    sig0: [64]u8,
    sig1: [64]u8,
    bind: [64]u8,
) ![]const u8 {
    const proof_len: u32 = v7.halo2_proof_base + v7.halo2_proof_per_action * 2;
    assert(buf.len >= 32 + 3 + proof_len + 66 * 3);
    var aw = c.Writer{ .bytes = buf };
    try aw.put(&anchor);
    try aw.compact(proof_len);
    try aw.put(&([_]u8{0} ** proof_len));
    try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
    try aw.put(&sig0);
    try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
    try aw.put(&sig1);
    try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
    try aw.put(&bind);
    assert(aw.pos > proof_len);
    return aw.written();
}

fn encode_actions_effects(
    buf: []u8,
    balance: i64,
    sk0: pallas.Fq,
    sk1: pallas.Fq,
    rcv0: pallas.Fq,
    rcv1: pallas.Fq,
) ![]const u8 {
    assert(balance >= 0 and balance <= c.max_money);
    const v_base = pallas.Point.value_commit_v_base;
    const r_base = pallas.Point.binding_base;
    const cvs = [2][32]u8{
        v_base.mul(pallas.Fq.from_u64(@intCast(balance))).add(r_base.mul(rcv0)).to_bytes(),
        r_base.mul(rcv1).to_bytes(),
    };
    const rks = [2][32]u8{
        pallas.Point.spend_auth_base.mul(sk0).to_bytes(),
        pallas.Point.spend_auth_base.mul(sk1).to_bytes(),
    };
    const nfs = [2][32]u8{
        pallas.Fp.from_u64(1001).to_bytes(),
        pallas.Fp.from_u64(1002).to_bytes(),
    };
    const cmxs = [2][32]u8{
        pallas.Fp.from_u64(2001).to_bytes(),
        pallas.Fp.from_u64(2002).to_bytes(),
    };
    const epk = pallas.Point.spend_auth_base.mul(pallas.Fq.from_u64(5)).to_bytes();

    var ew = c.Writer{ .bytes = buf };
    try ew.compact(2);
    for (0..2) |i| {
        try ew.put(&cvs[i]);
        try ew.put(&nfs[i]);
        try ew.put(&rks[i]);
        try ew.put(&cmxs[i]);
        try ew.put(&epk);
        try ew.put(&([_]u8{0x55} ** 580));
        try ew.put(&([_]u8{0x66} ** 80));
    }
    try ew.int(u8, 0x03);
    assert(ew.pos == 1 + 2 * 820 + 1);
    return ew.written();
}

fn build_signed_v7_actions(buf: []u8, pool: v7.ShieldedPool, balance: i64) ![]const u8 {
    assert(pool == .orchard or pool == .ironwood);
    assert(balance >= 0 and balance <= c.max_money);
    const sk0 = pallas.Fq.from_u64(17);
    const sk1 = pallas.Fq.from_u64(31);
    const rcv0 = pallas.Fq.from_u64(9);
    const rcv1 = pallas.Fq.from_u64(23);
    const bsk = rcv0.add(rcv1);
    const anchor = pallas.Fp.from_u64(77).to_bytes();

    var eff_buf: [2048]u8 = undefined;
    const eff = try encode_actions_effects(&eff_buf, balance, sk0, sk1, rcv0, rcv1);
    var auth_buf: [10_000]u8 = undefined;
    const zsig: [64]u8 = @splat(0);
    const placeholder = try encode_actions_auth(&auth_buf, anchor, zsig, zsig, zsig);
    var spec = TestV7Spec{ .delta_fee = -balance };
    if (pool == .orchard) {
        spec.orchard_eff = eff;
        spec.orchard_auth = placeholder;
        spec.delta_orchard = balance;
    } else {
        spec.ironwood_eff = eff;
        spec.ironwood_auth = placeholder;
        spec.delta_ironwood = balance;
    }
    const draft = try bridge.V7Tx.decode(try build_v7_bytes(buf, spec));
    const prep = try bridge.PreparedV7Sighash.init_coins(&draft, &.{}, &.{});
    const d0 = try prep.shielded_digest(&draft, pool, .{ .spend_auth = 0 });
    const d1 = try prep.shielded_digest(&draft, pool, .{ .spend_auth = 1 });
    const db = try prep.shielded_digest(&draft, pool, .binding);
    const signed_auth = try encode_actions_auth(
        &auth_buf,
        anchor,
        sign_redpallas(.spend, sk0, pallas.Fq.from_u64(201), d0),
        sign_redpallas(.spend, sk1, pallas.Fq.from_u64(202), d1),
        sign_redpallas(.binding, bsk, pallas.Fq.from_u64(203), db),
    );
    if (pool == .orchard) spec.orchard_auth = signed_auth else spec.ironwood_auth = signed_auth;
    return try build_v7_bytes(buf, spec);
}

test "v7_ledger auth: Orchard & Ironwood Variant 0 per-signature RedPallas verification" {
    const buf = try testing.allocator.alloc(u8, 16_384);
    defer testing.allocator.free(buf);
    for ([_]v7.ShieldedPool{ .orchard, .ironwood }) |pool| {
        const raw = try build_signed_v7_actions(buf, pool, 5_000);
        const t = try bridge.V7Tx.decode(raw);
        const prep = try bridge.PreparedV7Sighash.init_coins(&t, &.{}, &.{});
        try auth.verify_action_sigs(&t, &prep, pool);

        // Swap action-0 and action-1 sigs -> MUST fail!
        const copy = try testing.allocator.dupe(u8, raw);
        defer testing.allocator.free(copy);
        const sigs_raw = if (pool == .orchard)
            t.view.orchard.sigs_raw
        else
            t.view.ironwood.sigs_raw;
        const base = @intFromPtr(sigs_raw.ptr) - @intFromPtr(raw.ptr);
        var tmp: [64]u8 = undefined;
        @memcpy(&tmp, copy[base + 2 ..][0..64]);
        @memcpy(copy[base + 2 ..][0..64], copy[base + 68 ..][0..64]);
        @memcpy(copy[base + 68 ..][0..64], &tmp);
        const t_swap = try bridge.V7Tx.decode(copy);
        const prep_swap = try bridge.PreparedV7Sighash.init_coins(&t_swap, &.{}, &.{});
        try testing.expectError(
            error.InvalidSpendSignature,
            auth.verify_action_sigs(&t_swap, &prep_swap, pool),
        );
    }
}

// -----------------------------------------------------------------------------
// 4. Real Mainnet `fixtures/nu7.zref` Groth16, Halo 2, & Ironwood V3 Recovery
// -----------------------------------------------------------------------------

fn wrap_real_sapling_into_v7(out: []u8, src: *const tx.Sapling) ![]const u8 {
    assert(src.balance >= 0);
    assert(src.spend_count > 0 or src.output_count > 0);
    var eff_buf: [64 * 1024]u8 = undefined;
    var ew = c.Writer{ .bytes = &eff_buf };
    try ew.compact(src.spend_count);
    try ew.put(src.spends);
    try ew.compact(src.output_count);
    try ew.put(src.outputs);

    const sp_proof_bytes: usize = @as(usize, src.spend_count) * 192;
    const sp_sig_bytes: usize = @as(usize, src.spend_count) * 64;
    const out_proof_bytes: usize = @as(usize, src.output_count) * 192;
    var auth_buf: [64 * 1024]u8 = undefined;
    var aw = c.Writer{ .bytes = &auth_buf };
    if (src.spend_count > 0) try aw.put(src.anchor);
    try aw.put(src.auth[0..sp_proof_bytes]);
    for (0..src.spend_count) |i| {
        try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
        try aw.put(src.auth[sp_proof_bytes + i * 64 ..][0..64]);
    }
    try aw.put(src.auth[sp_proof_bytes + sp_sig_bytes ..][0..out_proof_bytes]);
    try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
    try aw.put(src.auth[src.auth.len - 64 ..][0..64]);

    const fee_out: u64 = @intCast(src.balance);
    return try build_v7_bytes(out, .{
        .sapling_eff = ew.written(),
        .sapling_auth = aw.written(),
        .delta_sapling = src.balance,
        .delta_fee = if (fee_out > 0) -src.balance else 0,
    });
}

fn wrap_real_actions_into_v7(
    out: []u8,
    src: *const tx.Actions,
    pool: v7.ShieldedPool,
    as_coinbase: bool,
) ![]const u8 {
    assert(src.count > 0);
    assert(pool == .orchard or pool == .ironwood);
    var eff_buf: [128 * 1024]u8 = undefined;
    var ew = c.Writer{ .bytes = &eff_buf };
    try ew.compact(src.count);
    try ew.put(src.items);
    try ew.int(u8, src.flags);

    var auth_buf: [128 * 1024]u8 = undefined;
    var aw = c.Writer{ .bytes = &auth_buf };
    try aw.put(src.anchor);
    try aw.compact(src.proof.len);
    try aw.put(src.proof);
    const sig_base = src.proof.len;
    for (0..src.count + 1) |i| {
        try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
        try aw.put(src.auth[sig_base + i * 64 ..][0..64]);
    }
    var spec = TestV7Spec{};
    if (as_coinbase) {
        const sub: u64 = @intCast(-src.balance);
        spec.is_coinbase = true;
        spec.expiry = 4_726_000;
        spec.cb_height = 4_726_000;
        spec.cb_subsidy = sub;
        spec.delta_coinbase = @intCast(sub);
        spec.ironwood_eff = ew.written();
        spec.ironwood_auth = aw.written();
        spec.delta_ironwood = src.balance;
    } else {
        spec.delta_fee = -src.balance;
        if (pool == .orchard) {
            spec.orchard_eff = ew.written();
            spec.orchard_auth = aw.written();
            spec.delta_orchard = src.balance;
        } else {
            spec.ironwood_eff = ew.written();
            spec.ironwood_auth = aw.written();
            spec.delta_ironwood = src.balance;
        }
    }
    return try build_v7_bytes(out, spec);
}

test "v7_ledger auth: real mainnet fixtures/nu7.zref Groth16, Halo2, & Ironwood V3 recovery" {
    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    const work = try testing.allocator.create(auth.ShieldedWorkspace);
    defer testing.allocator.destroy(work);
    work.init();

    const tx_buf = try testing.allocator.alloc(u8, 256 * 1024);
    defer testing.allocator.free(tx_buf);

    var ref = try reference.Reader.init(data);
    var checked_sapling = false;
    var checked_orchard = false;
    var checked_iw_cb = false;

    for (0..reference.count) |_| {
        const rec = try ref.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tx_r = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |tx_i| {
            const t = try tx.Tx.read(&tx_r);
            if (!checked_iw_cb and tx_i == 0 and t.version >= 6 and t.ironwood.count > 0) {
                const raw = try wrap_real_actions_into_v7(tx_buf, &t.ironwood, .ironwood, true);
                const v7_cb = try bridge.V7Tx.decode(raw);
                try auth.verify_action_proof(work, &v7_cb, .ironwood);
                const recovered = try auth.verify_coinbase_recovery(&v7_cb);
                try testing.expectEqual(@as(u64, @intCast(-t.ironwood.balance)), recovered);
                // Copied v6 RedPallas sigs MUST fail under v7 Variant 0!
                const prep = try bridge.PreparedV7Sighash.init_coins(&v7_cb, &.{}, &.{});
                try testing.expectError(
                    error.InvalidSpendSignature,
                    auth.verify_action_sigs(&v7_cb, &prep, .ironwood),
                );
                // Mutating 1 byte of the Halo 2 proof fails InvalidProof.
                const p_off = @intFromPtr(v7_cb.view.ironwood.proof.ptr) - @intFromPtr(raw.ptr);
                tx_buf[p_off + 10] ^= 0x01;
                const bad_cb = try bridge.V7Tx.decode(tx_buf[0..raw.len]);
                try testing.expectError(
                    error.InvalidProof,
                    auth.verify_action_proof(work, &bad_cb, .ironwood),
                );
                checked_iw_cb = true;
            }
            if (!checked_sapling and tx_i > 0 and t.version >= 5 and
                t.sapling.spend_count > 0 and t.sapling.output_count > 0 and t.sapling.balance >= 0)
            {
                const raw = try wrap_real_sapling_into_v7(tx_buf, &t.sapling);
                const v7_sap = try bridge.V7Tx.decode(raw);
                try auth.verify_sapling_proofs(work, &v7_sap);
                // Copied v5/v6 RedJubjub sigs MUST fail under v7 Variant 0!
                const prep = try bridge.PreparedV7Sighash.init_coins(&v7_sap, &.{}, &.{});
                try testing.expectError(
                    error.InvalidSpendSignature,
                    auth.verify_sapling_sigs(&v7_sap, &prep),
                );
                checked_sapling = true;
            }
            const expected_orc_len = v7.halo2_proof_base +
                v7.halo2_proof_per_action * t.orchard.count;
            if (!checked_orchard and tx_i > 0 and t.version >= 5 and
                t.orchard.count > 0 and t.orchard.balance >= 0 and
                t.orchard.proof.len == expected_orc_len)
            {
                const raw = try wrap_real_actions_into_v7(tx_buf, &t.orchard, .orchard, false);
                const v7_orc = try bridge.V7Tx.decode(raw);
                try auth.verify_action_proof(work, &v7_orc, .orchard);
                checked_orchard = true;
            }
        }
        if (checked_sapling and checked_orchard and checked_iw_cb) break;
    }
    try testing.expect(checked_sapling);
    try testing.expect(checked_orchard);
    try testing.expect(checked_iw_cb);
}

// -----------------------------------------------------------------------------
// 5. End-to-End `v7_ledger.apply` Multi-Tx Block, Chaining, & Cross-Kind Tests
// -----------------------------------------------------------------------------

const TestMemory = idx.Memory(.{
    .cells = 256,
    .changes = 64,
    .scripts = 8192,
    .added_scripts = 2048,
});
const TestPqMemory = ledger.PqTableStorage(.{ .cells = 128, .changes = 64 });

fn make_p2pkh_script(sk_u64: u64) [25]u8 {
    const pk = secp_pubkey_compressed(sk_u64);
    const out = funding.Script.from_p2pkh(hash160_bytes(&pk)).bytes;
    assert(out[0] == Op.dup and out[24] == Op.checksig);
    return out;
}

fn make_p2sh_2of2_redeem(out: *[71]u8, sk1: u64, sk2: u64) []const u8 {
    const pk1 = secp_pubkey_compressed(sk1);
    const pk2 = secp_pubkey_compressed(sk2);
    var w = c.Writer{ .bytes = out };
    w.int(u8, Op.one + 1) catch unreachable; // OP_2
    w.int(u8, 33) catch unreachable;
    w.put(&pk1) catch unreachable;
    w.int(u8, 33) catch unreachable;
    w.put(&pk2) catch unreachable;
    w.int(u8, Op.one + 1) catch unreachable; // OP_2
    w.int(u8, Op.checkmultisig) catch unreachable;
    assert(w.pos == 71);
    return w.written();
}

test "v7_ledger apply: official vector, ECDSA + PQ VM, chaining, SpendKindMismatch, maturity" {
    const mem = try testing.allocator.create(TestMemory);
    defer testing.allocator.destroy(mem);
    const pq_mem = try testing.allocator.create(TestPqMemory);
    defer testing.allocator.destroy(pq_mem);
    const work = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(work);
    work.init();

    var index = mem.init(c.zero);
    var pq_table = pq_mem.init(c.zero);
    var notes = pools.Trees.init();
    var delta = pools.Delta{};
    var sig_budget = sigops.Budget{};
    var sh_budget = rules.Budget{};

    // Smoke-apply official v7-vec-4.bin coinbase into active overlay, then discard.
    const vec4 = try bridge.V7Tx.decode(@embedFile("../../testdata/v7/v7-vec-4.bin"));
    try index.begin(index.stamp);
    const vec4_stats = try ledger.apply(&index, &notes, &delta, &sig_budget, .{
        .height = vec4.view.coinbase.block_height,
        .block_time = 1_750_000_000,
        .first = true,
        .shielded_budget = &sh_budget,
    }, &vec4, work);
    try testing.expectEqual(@as(u64, 0), vec4_stats.fees);
    try testing.expectEqual(@as(u32, 0), vec4_stats.spent);
    try testing.expectEqual(@as(u32, 1), vec4_stats.created);
    index.discard();

    // Seed Block 1 (height = 4_726_000): v7 coinbase paying legacy P2PKH (idx 0) + PQ (idx 1).
    const h1: u32 = v7.nu8_testnet_activation;
    const sk_a: u64 = 0x1011;
    const sk_b: u64 = 0x2022;
    const p2pkh_a = make_p2pkh_script(sk_a);
    const preimage = "pq-secret-preimage";
    var preimage_hash: [32]u8 = undefined;
    Sha256.hash(preimage, &preimage_hash, .{});
    // PQ body: OP_SHA256 <32B hash> OP_EQUAL (authentic ZIP 273 hash-locked body).
    var pq_body: [35]u8 = undefined;
    pq_body[0] = Op.sha256;
    pq_body[1] = 32;
    @memcpy(pq_body[2..34], &preimage_hash);
    pq_body[34] = Op.equal;
    const pq_commit = try bonsai.body_commitment(&pq_body);

    const parent_res = funding.ReserveState.seed(.testnet);
    const split1 = try funding.compute_split(.testnet, h1, parent_res);
    const cb_avail = split1.total_subsidy - split1.deferred_deposit;
    const cb_leg_val = cb_avail / 2;
    const cb_pq_val = cb_avail - cb_leg_val;

    var buf: [32 * 1024]u8 = undefined;
    const cb_lbs = [_]TestLockbox{.{ .id = v7.lockbox_deferred, .value = split1.deferred_deposit }};
    const cb1_raw = try build_v7_bytes(&buf, .{
        .is_coinbase = true,
        .expiry = h1,
        .cb_height = h1,
        .cb_subsidy = split1.total_subsidy,
        .cb_lockboxes = if (split1.deferred_deposit > 0) &cb_lbs else &.{},
        .legacy_out = &.{.{ .value = cb_leg_val, .script = &p2pkh_a }},
        .pq_out = &.{.{ .value = cb_pq_val, .commitment = pq_commit }},
        .delta_transparent = -@as(i64, @intCast(cb_avail)),
        .delta_coinbase = @intCast(cb_avail),
    });
    const cb1 = try bridge.V7Tx.decode(cb1_raw);

    // PqStorage.disabled MUST fail closed when tx creates PQ outputs.
    try index.begin(index.stamp);
    notes = pools.Trees.init();
    delta = .{};
    sig_budget = .{};
    try testing.expectError(
        error.UnsupportedPqStorage,
        ledger.apply(&index, &notes, &delta, &sig_budget, .{
            .height = h1,
            .block_time = 1_750_000_000,
            .first = true,
            .pq_storage = .disabled,
        }, &cb1, work),
    );
    index.discard();

    // Apply Block 1 with active PqTable overlay and seed two mature non-coinbase coins (P2SH + PQ).
    try index.begin(index.stamp);
    try pq_table.begin(pq_table.stamp);
    notes = pools.Trees.init();
    delta = .{};
    sig_budget = .{};
    const cb1_stats = try ledger.apply(&index, &notes, &delta, &sig_budget, .{
        .height = h1,
        .block_time = 1_750_000_000,
        .first = true,
        .pq_storage = .{ .table = &pq_table },
    }, &cb1, work);
    try testing.expectEqual(@as(u32, 2), cb1_stats.created);
    try testing.expectEqual(@as(u32, 1), cb1_stats.legacy_created);
    try testing.expectEqual(@as(u32, 1), cb1_stats.pq_created);

    const cb1_report = try ledger.validate_v7_coinbase(.testnet, h1, &cb1, 0, parent_res, 0);
    _ = try ledger.apply_block_balances(&delta, @splat(0), &cb1_report, 0);

    var redeem_buf: [71]u8 = undefined;
    const redeem_2of2 = make_p2sh_2of2_redeem(&redeem_buf, sk_a, sk_b);
    const p2sh_script = funding.Script.from_p2sh(hash160_bytes(redeem_2of2));
    const p2sh_lock = p2sh_script.slice();
    const seed_txid = c.sha256d("seed-mature-tx");
    try index.insert(idx.outpoint(seed_txid, 0), .{
        .amount = 50_000,
        .height = h1,
        .coinbase = false,
        .script = p2sh_lock,
    });
    const seed_pq_lock = ledger.encode_pq_lock(.{
        .format = v7.pq_format_0,
        .scheme = v7.pq_scheme_bonsai,
        .commitment = pq_commit,
    });
    try pq_table.insert(ledger.pq_outpoint(seed_txid, 1), .{
        .amount = 40_000,
        .height = h1,
        .coinbase = false,
        .script = &seed_pq_lock,
    });
    try notes.finish(&index, h1);
    const block1_hash = c.sha256d("block-1");
    index.publish(block1_hash);
    pq_table.publish(block1_hash);

    // Block 2 (height = h1 + 1): spend P2SH 2-of-2 (legacy) + PQ hashlock, then chain intra-block!
    const h2 = h1 + 1;
    try index.begin(index.stamp);
    try pq_table.begin(pq_table.stamp);
    sig_budget = .{};
    delta = .{};

    // Build Tx A spending P2SH (50k) + PQ (40k) -> P2PKH (30k) + PQ (50k) + 8k fee + 2k NSM.
    var pq_in_script_buf: [128]u8 = undefined;
    var pqw = c.Writer{ .bytes = &pq_in_script_buf };
    try push_minimal(&pqw, preimage);
    try push_minimal(&pqw, &pq_body);
    const pq_in_script = pqw.written();

    var txa_draft_buf: [8192]u8 = undefined;
    const txa_base = TestV7Spec{
        .legacy_in = &.{.{ .prev = .{ .hash = seed_txid, .index = 0 } }},
        .pq_in = &.{.{ .prev = .{ .hash = seed_txid, .index = 1 }, .script_sig = pq_in_script }},
        .legacy_out = &.{.{ .value = 30_000, .script = &p2pkh_a }},
        .pq_out = &.{.{ .value = 50_000, .commitment = pq_commit }},
        .delta_transparent = 10_000,
        .delta_fee = -8_000,
        .delta_nsm = -2_000,
    };
    const txa_draft = try bridge.V7Tx.decode(try build_v7_bytes(&txa_draft_buf, txa_base));
    const txa_prep = try bridge.PreparedV7Sighash.init_coins(
        &txa_draft,
        &.{.{ .value = 50_000, .script = p2sh_lock }},
        &.{.{ .value = 40_000, .format = 0, .scheme = 1, .commitment = pq_commit }},
    );
    const txa_dig = try txa_prep.legacy_digest(
        &txa_draft,
        0,
        v7.sighash_all,
        .{ .amount = 50_000, .script_pubkey = p2sh_lock },
    );
    var sig1_b: [73]u8 = undefined;
    var sig2_b: [73]u8 = undefined;
    const sig1 = sign_secp_der(&sig1_b, txa_dig, sk_a, 777);
    const sig2 = sign_secp_der(&sig2_b, txa_dig, sk_b, 888);
    var p2sh_unlock_buf: [256]u8 = undefined;
    var uw = c.Writer{ .bytes = &p2sh_unlock_buf };
    try uw.int(u8, Op.zero); // CHECKMULTISIG dummy
    try push_minimal(&uw, sig1);
    try push_minimal(&uw, sig2);
    try push_minimal(&uw, redeem_2of2);

    var txa_spec = txa_base;
    txa_spec.legacy_in = &.{.{
        .prev = .{ .hash = seed_txid, .index = 0 },
        .script_sig = uw.written(),
    }};
    var txa_buf: [8192]u8 = undefined;
    const txa = try bridge.V7Tx.decode(try build_v7_bytes(&txa_buf, txa_spec));
    const txa_stats = try ledger.apply(&index, &notes, &delta, &sig_budget, .{
        .height = h2,
        .block_time = 1_750_000_025,
        .first = false,
        .pq_storage = .{ .table = &pq_table },
    }, &txa, work);
    try testing.expectEqual(@as(u64, 8_000), txa_stats.fees);
    try testing.expectEqual(@as(u64, 2_000), txa_stats.nsm_removed);
    try testing.expectEqual(@as(u32, 2), txa_stats.spent);
    try testing.expectEqual(@as(u32, 2), txa_stats.created);
    try testing.expectEqual(@as(u32, 1), txa_stats.legacy_spent);
    try testing.expectEqual(@as(u32, 1), txa_stats.pq_spent);
    try testing.expectEqual(@as(u32, 3), txa_stats.sigops_used); // 1 P2PKH out + 2 P2SH redeem

    // Cross-kind SpendKindMismatch in BOTH directions against Tx A's fresh intra-block outputs!
    var bad_kind_buf: [4096]u8 = undefined;
    // Direction 1: legacy input targeting Tx A's PQ output (index 1).
    const leg_hits_pq = try bridge.V7Tx.decode(try build_v7_bytes(&bad_kind_buf, .{
        .legacy_in = &.{.{ .prev = .{ .hash = txa.tx_ids.txid, .index = 1 } }},
        .delta_transparent = 50_000,
        .delta_fee = -49_000,
        .delta_nsm = -1_000,
    }));
    try testing.expectError(
        error.SpendKindMismatch,
        ledger.apply(&index, &notes, &delta, &sig_budget, .{
            .height = h2,
            .block_time = 1_750_000_025,
            .first = false,
            .pq_storage = .{ .table = &pq_table },
        }, &leg_hits_pq, work),
    );
    // Direction 2: PQ input targeting Tx A's legacy output (index 0).
    const pq_hits_leg = try bridge.V7Tx.decode(try build_v7_bytes(&bad_kind_buf, .{
        .pq_in = &.{.{
            .prev = .{ .hash = txa.tx_ids.txid, .index = 0 },
            .script_sig = pq_in_script,
        }},
        .delta_transparent = 30_000,
        .delta_fee = -29_000,
        .delta_nsm = -1_000,
    }));
    try testing.expectError(
        error.SpendKindMismatch,
        ledger.apply(&index, &notes, &delta, &sig_budget, .{
            .height = h2,
            .block_time = 1_750_000_025,
            .first = false,
            .pq_storage = .{ .table = &pq_table },
        }, &pq_hits_leg, work),
    );

    // Intra-block chaining: Tx B spends Tx A's fresh legacy output (idx 0) AND PQ output (idx 1)!
    var txb_draft_buf: [8192]u8 = undefined;
    const txb_base = TestV7Spec{
        .legacy_in = &.{.{ .prev = .{ .hash = txa.tx_ids.txid, .index = 0 } }},
        .pq_in = &.{.{
            .prev = .{ .hash = txa.tx_ids.txid, .index = 1 },
            .script_sig = pq_in_script,
        }},
        .pq_out = &.{.{ .value = 75_000, .commitment = pq_commit }},
        .delta_transparent = 5_000,
        .delta_fee = -5_000,
    };
    const txb_draft = try bridge.V7Tx.decode(try build_v7_bytes(&txb_draft_buf, txb_base));
    const txb_prep = try bridge.PreparedV7Sighash.init_coins(
        &txb_draft,
        &.{.{ .value = 30_000, .script = &p2pkh_a }},
        &.{.{ .value = 50_000, .format = 0, .scheme = 1, .commitment = pq_commit }},
    );
    const txb_dig = try txb_prep.legacy_digest(
        &txb_draft,
        0,
        v7.sighash_all,
        .{ .amount = 30_000, .script_pubkey = &p2pkh_a },
    );
    var txb_sig_b: [73]u8 = undefined;
    const txb_sig = sign_secp_der(&txb_sig_b, txb_dig, sk_a, 999);
    const pk_a = secp_pubkey_compressed(sk_a);
    var p2pkh_unlock_buf: [128]u8 = undefined;
    uw = .{ .bytes = &p2pkh_unlock_buf };
    try push_minimal(&uw, txb_sig);
    try push_minimal(&uw, &pk_a);
    var txb_spec = txb_base;
    txb_spec.legacy_in = &.{.{
        .prev = .{ .hash = txa.tx_ids.txid, .index = 0 },
        .script_sig = uw.written(),
    }};
    var txb_buf: [8192]u8 = undefined;
    const txb = try bridge.V7Tx.decode(try build_v7_bytes(&txb_buf, txb_spec));
    const txb_stats = try ledger.apply(&index, &notes, &delta, &sig_budget, .{
        .height = h2,
        .block_time = 1_750_000_025,
        .first = false,
        .pq_storage = .{ .table = &pq_table },
    }, &txb, work);
    try testing.expectEqual(@as(u64, 5_000), txb_stats.fees);
    try testing.expectEqual(@as(u32, 2), txb_stats.spent);
    try testing.expectEqual(@as(u32, 1), txb_stats.pq_created);

    // Double-spend of Tx A's PQ output fails MissingCoin.
    try testing.expectError(
        error.MissingCoin,
        ledger.apply(&index, &notes, &delta, &sig_budget, .{
            .height = h2,
            .block_time = 1_750_000_025,
            .first = false,
            .pq_storage = .{ .table = &pq_table },
        }, &txb, work),
    );

    // Immature PQ coinbase spend at h1 + 1 fails ImmatureCoinbase (0 transparent outputs via NSM).
    var imm_pq_buf: [4096]u8 = undefined;
    const imm_pq = try bridge.V7Tx.decode(try build_v7_bytes(&imm_pq_buf, .{
        .pq_in = &.{.{
            .prev = .{ .hash = cb1.tx_ids.txid, .index = 1 },
            .script_sig = pq_in_script,
        }},
        .delta_transparent = @intCast(cb_pq_val),
        .delta_fee = -@as(i64, @intCast(cb_pq_val - 1_000)),
        .delta_nsm = -1_000,
    }));
    try testing.expectError(
        error.ImmatureCoinbase,
        ledger.apply(&index, &notes, &delta, &sig_budget, .{
            .height = h2,
            .block_time = 1_750_000_025,
            .first = false,
            .pq_storage = .{ .table = &pq_table },
        }, &imm_pq, work),
    );

    // Publish Block 2, then test undo_last restores Block 1 state!
    const b2_hash = c.sha256d("block-2");
    index.publish(b2_hash);
    pq_table.publish(b2_hash);
    const b2_stamp = index.stamp;
    try index.undo_last(b2_stamp);
    try pq_table.undo_last(b2_stamp);
    try testing.expect(std.mem.eql(u8, &index.stamp.tip, &block1_hash));

    // At h1 + 100 (mature!), PQ coinbase spend with a PQ output MUST fail CoinbaseMustShield,
    // while spending with 0 transparent outputs (all fee) PASSES!
    try index.begin(index.stamp);
    try pq_table.begin(pq_table.stamp);
    const cb_must_shield = try bridge.V7Tx.decode(try build_v7_bytes(&bad_kind_buf, .{
        .pq_in = &.{.{
            .prev = .{ .hash = cb1.tx_ids.txid, .index = 1 },
            .script_sig = pq_in_script,
        }},
        .pq_out = &.{.{ .value = cb_pq_val - 1000, .commitment = pq_commit }},
        .delta_transparent = 1000,
        .delta_fee = -1000,
    }));
    try testing.expectError(
        error.CoinbaseMustShield,
        ledger.apply(&index, &notes, &delta, &sig_budget, .{
            .height = h1 + 100,
            .block_time = 1_750_005_000,
            .first = false,
            .pq_storage = .{ .table = &pq_table },
        }, &cb_must_shield, work),
    );
    index.discard();
    pq_table.discard();

    try index.begin(index.stamp);
    try pq_table.begin(pq_table.stamp);
    const cb_spend_ok = try ledger.apply(&index, &notes, &delta, &sig_budget, .{
        .height = h1 + 100,
        .block_time = 1_750_005_000,
        .first = false,
        .pq_storage = .{ .table = &pq_table },
    }, &imm_pq, work);
    try testing.expectEqual(cb_pq_val - 1_000, cb_spend_ok.fees);
    try testing.expectEqual(@as(u64, 1_000), cb_spend_ok.nsm_removed);
    try testing.expectEqual(@as(u32, 1), cb_spend_ok.pq_spent);
    index.discard();
    pq_table.discard();
}

test "v7_ledger apply: Bonsai transparent callback, anchors, budgets, and fail-closed guards" {
    const mem = try testing.allocator.create(TestMemory);
    defer testing.allocator.destroy(mem);
    const pq_mem = try testing.allocator.create(TestPqMemory);
    defer testing.allocator.destroy(pq_mem);
    const work = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(work);
    work.init();

    var index = mem.init(c.zero);
    var pq_table = pq_mem.init(c.zero);
    var notes = pools.Trees.init();
    var delta = pools.Delta{};
    var sig_budget = sigops.Budget{};
    var sh_budget = rules.Budget{};

    const h: u32 = v7.nu8_testnet_activation;
    const pk40 = [_]u8{0x42} ** bonsai.public_key_bytes;
    // Body: <40B pk> OP_CHECKPQSIG OP_NOT (empty sig passes; non-empty runs real Bonsai).
    var pq_decl_body: [43]u8 = undefined;
    @memcpy(pq_decl_body[0..42], &bonsai.single_key_body(pk40));
    pq_decl_body[42] = Op.not;
    const commit_decl = try bonsai.body_commitment(&pq_decl_body);
    const lock_decl = ledger.encode_pq_lock(.{
        .format = 0,
        .scheme = 1,
        .commitment = commit_decl,
    });

    // Body with malformed 39-byte pubkey to test PqPubKeySize via v7_ledger.apply.
    var bad_pk_body: [41]u8 = undefined;
    bad_pk_body[0] = 39;
    @memcpy(bad_pk_body[1..40], pk40[0..39]);
    bad_pk_body[40] = pq.op_checkpqsig;
    const commit_badpk = try bonsai.body_commitment(&bad_pk_body);
    const lock_badpk = ledger.encode_pq_lock(.{
        .format = 0,
        .scheme = 1,
        .commitment = commit_badpk,
    });

    const seed = c.sha256d("bonsai-cb-seed");
    try index.begin(index.stamp);
    try pq_table.begin(pq_table.stamp);
    try pq_table.insert(ledger.pq_outpoint(seed, 0), .{
        .amount = 20_000,
        .height = h - 1,
        .coinbase = false,
        .script = &lock_decl,
    });
    try pq_table.insert(ledger.pq_outpoint(seed, 1), .{
        .amount = 20_000,
        .height = h - 1,
        .coinbase = false,
        .script = &lock_badpk,
    });
    try notes.finish(&index, h - 1);
    const tip1 = c.sha256d("bonsai-tip-1");
    index.publish(tip1);
    pq_table.publish(tip1);

    const tx_buf = try testing.allocator.alloc(u8, 16_384);
    defer testing.allocator.free(tx_buf);
    const in_buf = try testing.allocator.alloc(u8, 10_000);
    defer testing.allocator.free(in_buf);

    // 1. Declined empty sig + valid 40B pk -> OP_CHECKPQSIG pushes false -> OP_NOT true -> PASSES!
    var iw = c.Writer{ .bytes = in_buf };
    try push_minimal(&iw, &.{});
    try push_minimal(&iw, &pq_decl_body);
    const tx_decl = try bridge.V7Tx.decode(try build_v7_bytes(tx_buf, .{
        .pq_in = &.{.{ .prev = .{ .hash = seed, .index = 0 }, .script_sig = iw.written() }},
        .delta_transparent = 20_000,
        .delta_fee = -19_000,
        .delta_nsm = -1_000,
    }));
    // Pre-NU8 epoch fails closed with error.Version.
    try index.begin(index.stamp);
    try pq_table.begin(pq_table.stamp);
    try testing.expectError(
        error.Version,
        ledger.apply(&index, &notes, &delta, &sig_budget, .{
            .active = .nu7,
            .height = h,
            .block_time = 1_750_000_000,
            .first = false,
            .pq_storage = .{ .table = &pq_table },
        }, &tx_decl, work),
    );
    const decl_stats = try ledger.apply(&index, &notes, &delta, &sig_budget, .{
        .height = h,
        .block_time = 1_750_000_000,
        .first = false,
        .pq_storage = .{ .table = &pq_table },
    }, &tx_decl, work);
    try testing.expectEqual(@as(u32, 1), decl_stats.pq_spent);
    index.discard();
    pq_table.discard();

    // 2. Non-empty 7,812B invalid sig -> invokes real bonsai.verify_transparent -> PqNullFail!
    const fake_sig = [_]u8{0x5a} ** bonsai.signature_bytes;
    iw = .{ .bytes = in_buf };
    try push_minimal(&iw, &fake_sig);
    try push_minimal(&iw, &pq_decl_body);
    const tx_fake = try bridge.V7Tx.decode(try build_v7_bytes(tx_buf, .{
        .pq_in = &.{.{ .prev = .{ .hash = seed, .index = 0 }, .script_sig = iw.written() }},
        .delta_transparent = 20_000,
        .delta_fee = -19_000,
        .delta_nsm = -1_000,
    }));
    try index.begin(index.stamp);
    try pq_table.begin(pq_table.stamp);
    sig_budget = .{};
    try testing.expectError(
        error.PqNullFail,
        ledger.apply(&index, &notes, &delta, &sig_budget, .{
            .height = h,
            .block_time = 1_750_000_000,
            .first = false,
            .pq_storage = .{ .table = &pq_table },
        }, &tx_fake, work),
    );
    // With sigops budget at max_block (20_000), fails BlockSigopsExceeded BEFORE crypto!
    index.discard();
    pq_table.discard();
    try index.begin(index.stamp);
    try pq_table.begin(pq_table.stamp);
    sig_budget = .{ .used = sigops.max_block };
    try testing.expectError(
        error.BlockSigopsExceeded,
        ledger.apply(&index, &notes, &delta, &sig_budget, .{
            .height = h,
            .block_time = 1_750_000_000,
            .first = false,
            .pq_storage = .{ .table = &pq_table },
        }, &tx_fake, work),
    );
    index.discard();
    pq_table.discard();

    // 3. Declined empty sig + 39B malformed pk -> PqPubKeySize.
    iw = .{ .bytes = in_buf };
    try push_minimal(&iw, &.{});
    try push_minimal(&iw, &bad_pk_body);
    const tx_badpk = try bridge.V7Tx.decode(try build_v7_bytes(tx_buf, .{
        .pq_in = &.{.{ .prev = .{ .hash = seed, .index = 1 }, .script_sig = iw.written() }},
        .delta_transparent = 20_000,
        .delta_fee = -19_000,
        .delta_nsm = -1_000,
    }));
    try index.begin(index.stamp);
    try pq_table.begin(pq_table.stamp);
    sig_budget = .{};
    try testing.expectError(
        error.PqPubKeySize,
        ledger.apply(&index, &notes, &delta, &sig_budget, .{
            .height = h,
            .block_time = 1_750_000_000,
            .first = false,
            .pq_storage = .{ .table = &pq_table },
        }, &tx_badpk, work),
    );
    index.discard();
    pq_table.discard();

    // 4. Unknown shielded anchor fails fast with error.UnknownAnchor before proof checks;
    //    exhausted rules.Budget fails ShieldedBudget.
    const sap_raw = try build_signed_v7_sapling(tx_buf, 1_000);
    const sap_tx = try bridge.V7Tx.decode(sap_raw);
    try index.begin(index.stamp);
    sig_budget = .{};
    sh_budget = .{ .sapling = 299 };
    try testing.expectError(
        error.ShieldedBudget,
        ledger.apply(&index, &notes, &delta, &sig_budget, .{
            .height = h,
            .block_time = 1_750_000_000,
            .first = false,
            .shielded_budget = &sh_budget,
        }, &sap_tx, work),
    );
    sh_budget = .{};
    try testing.expectError(
        error.UnknownAnchor,
        ledger.apply(&index, &notes, &delta, &sig_budget, .{
            .height = h,
            .block_time = 1_750_000_000,
            .first = false,
            .shielded_budget = &sh_budget,
        }, &sap_tx, work),
    );
    index.discard();
}

// -----------------------------------------------------------------------------
// 6. V7 Coinbase Validation & Block Balance Conservation Tests
// -----------------------------------------------------------------------------

test "v7_ledger coinbase: negative delta, FDLDF lockbox, NSM burns, and every error path" {
    const h: u32 = v7.nu8_testnet_activation;
    const res = funding.ReserveState.seed(.testnet);
    const split = try funding.compute_split(.testnet, h, res);
    const p2pkh = make_p2pkh_script(0x4242);

    // Case A: High block fees (ZIP 235) making `deltas.coinbase` NEGATIVE, plus FDLDF & NSM burn!
    const high_fees: u64 = 5_000_000_000; // 50 ZEC -> 30 ZEC removed, 20 ZEC miner
    const fee_split = try funding.fee_split(.testnet, h, high_fees);
    const fdldf: u64 = 100_000;
    const cb_burn: u64 = 50_000;
    const cb_delta: i64 = @as(i64, @intCast(split.total_subsidy)) -
        @as(i64, @intCast(split.deferred_deposit)) -
        @as(i64, @intCast(fdldf)) -
        @as(i64, @intCast(fee_split.nsm_removed));
    try testing.expect(cb_delta < 0);
    const miner_out: u64 = split.total_subsidy + fee_split.miner -
        split.deferred_deposit - fdldf - cb_burn;

    var lbs: [2]TestLockbox = undefined;
    var lb_len: usize = 0;
    if (split.deferred_deposit > 0) {
        lbs[lb_len] = .{ .id = v7.lockbox_deferred, .value = split.deferred_deposit };
        lb_len += 1;
    }
    lbs[lb_len] = .{ .id = v7.lockbox_fdldf, .value = fdldf };
    lb_len += 1;

    var buf: [4096]u8 = undefined;
    const raw = try build_v7_bytes(&buf, .{
        .is_coinbase = true,
        .expiry = h,
        .cb_height = h,
        .cb_subsidy = split.total_subsidy,
        .cb_lockboxes = lbs[0..lb_len],
        .legacy_out = &.{.{ .value = miner_out, .script = &p2pkh }},
        .delta_transparent = -@as(i64, @intCast(miner_out)),
        .delta_coinbase = cb_delta,
        .delta_fee = @intCast(high_fees),
        .delta_nsm = -@as(i64, @intCast(cb_burn)),
    });
    const cb = try bridge.V7Tx.decode(raw);
    const report = try ledger.validate_v7_coinbase(.testnet, h, &cb, high_fees, res, fdldf);
    try testing.expectEqual(fdldf, report.fdldf_deposit);
    try testing.expectEqual(cb_burn, report.coinbase_nsm_removed);
    try testing.expectEqual(report.total_claimed_value, report.total_available_value);

    // Block supply identity: simulate coinbase + non-coinbase tx paying `high_fees` + 10k NSM burn.
    const tx_burn: u64 = 10_000;
    var delta = pools.Delta{};
    try cb.account_pools(&delta, 0, 0);
    delta.amounts[0] -= @as(i128, high_fees) + @as(i128, tx_burn);
    const parent_bal: pools.Balances = .{ 10_000_000_000, 0, 0, 0, 0, 0 };
    const next_bal = try ledger.apply_block_balances(
        &delta,
        parent_bal,
        &report,
        cb_burn + tx_burn,
    );
    try testing.expectEqual(
        parent_bal[0] + @as(i64, @intCast(miner_out)) - @as(i64, @intCast(high_fees + tx_burn)),
        next_bal[0],
    );
    // SupplyMismatch if block NSM burn is omitted!
    var bad_delta = delta;
    try testing.expectError(
        error.SupplyMismatch,
        ledger.apply_block_balances(&bad_delta, parent_bal, &report, 0),
    );

    // Negative cases: wrong block_fees, wrong fdldf_deposit, wrong height, wrong subsidy, ZIP 271.
    try testing.expectError(
        error.CoinbaseFeesMismatch,
        ledger.validate_v7_coinbase(.testnet, h, &cb, high_fees - 1, res, fdldf),
    );
    try testing.expectError(
        error.CoinbaseLockboxMismatch,
        ledger.validate_v7_coinbase(.testnet, h, &cb, high_fees, res, fdldf + 1),
    );
    try testing.expectError(
        error.InvalidCoinbaseHeight,
        ledger.validate_v7_coinbase(.testnet, h + 1, &cb, high_fees, res, fdldf),
    );
    // ZIP 271 disbursement height (mainnet NU6.1 = 3_146_400) -> UnsupportedLockboxDisbursement!
    const nu6_1_h: u32 = 3_146_400;
    const nu6_1_raw = try build_v7_bytes(&buf, .{
        .is_coinbase = true,
        .expiry = nu6_1_h,
        .cb_height = nu6_1_h,
        .cb_subsidy = 1000,
        .legacy_out = &.{.{ .value = 1000, .script = &p2pkh }},
        .delta_transparent = -1000,
        .delta_coinbase = 1000,
    });
    const nu6_1_cb = try bridge.V7Tx.decode(nu6_1_raw);
    try testing.expectError(
        error.UnsupportedLockboxDisbursement,
        ledger.validate_v7_coinbase(.mainnet, nu6_1_h, &nu6_1_cb, 0, null, 0),
    );
}

// -----------------------------------------------------------------------------
// 7. Seeded Deterministic Property Tests (PQ Scripts + PqTable Overlay Model)
// -----------------------------------------------------------------------------

test "v7_ledger property: seeded PQ script scanner & PqTable overlay lifecycle equivalence" {
    var prng = std.Random.DefaultPrng.init(0x273_0008_cafe);
    const rng = prng.random();

    // Property 1: random bytes through PQ scanner & body checker never panic and stay bounded.
    var raw_buf: [256]u8 = undefined;
    for (0..200) |_| {
        const len = rng.intRangeAtMost(usize, 0, raw_buf.len);
        rng.bytes(raw_buf[0..len]);
        const slice = raw_buf[0..len];
        if (pq.scan_input_script(slice)) |scanned| {
            try testing.expect(scanned.push_count >= 1);
            try testing.expect(scanned.body.len <= pq.max_body_bytes);
            const ops = pq.input_sigops(scanned.body, scanned.input_len);
            try testing.expect(ops <= pq.max_input_checks);
        } else |_| {}
        _ = pq.check_body(slice) catch {};
    }

    // Property 2: PqTable insert/lookup/spend/discard/publish/undo matches reference model.
    const pq_mem = try testing.allocator.create(TestPqMemory);
    defer testing.allocator.destroy(pq_mem);
    var tbl = pq_mem.init(c.zero);
    var model_live: [16]bool = @splat(false);
    var keys: [16]idx.Key = undefined;
    for (0..16) |i| {
        var h: c.Hash = @splat(0);
        h[0] = @intCast(i + 1);
        keys[i] = ledger.pq_outpoint(h, @intCast(i));
    }
    const lock = ledger.encode_pq_lock(.{
        .format = 0,
        .scheme = 1,
        .commitment = c.sha256d("prop"),
    });

    for (0..30) |round| {
        try tbl.begin(tbl.stamp);
        var pending = model_live;
        for (0..12) |_| {
            const slot = rng.uintLessThan(usize, 16);
            if (!pending[slot]) {
                try tbl.insert(keys[slot], .{
                    .amount = @intCast((slot + 1) * 100),
                    .height = @intCast(round + 1),
                    .coinbase = false,
                    .script = &lock,
                });
                pending[slot] = true;
            } else {
                const spent = try tbl.spend(keys[slot]);
                try testing.expectEqual(@as(i64, @intCast((slot + 1) * 100)), spent.amount);
                pending[slot] = false;
            }
        }
        if (round % 3 == 0) {
            tbl.discard();
        } else {
            const child_hash = c.sha256d(&[_]u8{@intCast(round)});
            tbl.publish(child_hash);
            if (round % 5 == 0) {
                try tbl.undo_last(tbl.stamp);
            } else {
                model_live = pending;
            }
        }
        var expected_live: u32 = 0;
        for (0..16) |i| {
            if (model_live[i]) {
                expected_live += 1;
                const coin = try tbl.lookup(keys[i], false);
                try testing.expectEqual(@as(i64, @intCast((i + 1) * 100)), coin.amount);
            } else {
                try testing.expectError(error.MissingCoin, tbl.lookup(keys[i], false));
            }
        }
        try testing.expectEqual(expected_live, tbl.live);
    }
}
