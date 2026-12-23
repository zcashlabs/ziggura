//! Deterministic NU8 v7 transaction builders shared by the mempool, reorg and relay tests.
//! Signatures use a hash of the key and message as the nonce. Never use them outside tests.
const std = @import("std");
const assert = std.debug.assert;
const Secp256k1 = std.crypto.ecc.Secp256k1;
const Sha256 = std.crypto.hash.sha2.Sha256;
const c = @import("../common/root.zig").codec;
const v7 = @import("../chain/root.zig").v7;
const funding = @import("../consensus/root.zig").funding;
const Op = @import("../consensus/root.zig").script.Op;
const secp = @import("../crypto/root.zig").secp256k1;
const bonsai = @import("../crypto/root.zig").bonsai;
const bridge = @import("../state/root.zig").v7_bridge;
const secp_fixture = @import("../sim/root.zig").secp_fixture;

pub fn make_hash(seed: u64) c.Hash {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, seed, .little);
    const h = c.sha256d(&buf);
    assert(h.len == 32);
    assert(!std.mem.eql(u8, &h, &c.zero));
    return h;
}

pub fn secp_pubkey(sk_u64: u64) [33]u8 {
    assert(sk_u64 != 0);
    var sk: [32]u8 = @splat(0);
    std.mem.writeInt(u64, sk[24..32], sk_u64, .big);
    const pt = secp_fixture.point(sk, .big);
    const out = pt.toCompressedSec1();
    assert(out[0] == 2 or out[0] == 3);
    return out;
}

pub fn der_encode_int(out: *[33]u8, big: [32]u8) []const u8 {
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

pub fn secp_sign_der(sk_u64: u64, digest: c.Hash, out: *[73]u8) []const u8 {
    assert(sk_u64 != 0);
    var sk_bytes: [32]u8 = @splat(0);
    std.mem.writeInt(u64, sk_bytes[24..32], sk_u64, .big);
    const sk = Secp256k1.scalar.Scalar.fromBytes(sk_bytes, .big) catch unreachable;
    const z = Secp256k1.scalar.Scalar.fromBytes(digest, .big) catch unreachable;
    var k_seed: [64]u8 = undefined;
    @memcpy(k_seed[0..32], &sk_bytes);
    @memcpy(k_seed[32..64], &digest);
    const k_hash = c.sha256d(&k_seed);
    const k = Secp256k1.scalar.Scalar.fromBytes(k_hash, .big) catch unreachable;
    const r_pt = secp_fixture.point(k.toBytes(.big), .big);
    const r = Secp256k1.scalar.Scalar.fromBytes(
        r_pt.affineCoordinates().x.toBytes(.big),
        .big,
    ) catch unreachable;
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

pub fn p2pkh_script(sk_u64: u64) [25]u8 {
    const pk = secp_pubkey(sk_u64);
    const spk = funding.Script.from_p2pkh(secp.hash160(&pk)).bytes;
    assert(spk[0] == Op.dup and spk[24] == Op.checksig);
    return spk;
}

pub fn make_hashlock_pq_body(preimage: []const u8) [35]u8 {
    assert(preimage.len > 0 and preimage.len <= 128);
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

pub fn make_hashlock_pq_script(out: *[128]u8, preimage: []const u8, body: []const u8) ![]const u8 {
    assert(preimage.len > 0 and preimage.len <= 0x4b);
    assert(body.len > 0 and body.len <= 0x4b);
    var w = c.Writer{ .bytes = out };
    try w.int(u8, @intCast(preimage.len));
    try w.put(preimage);
    try w.int(u8, @intCast(body.len));
    try w.put(body);
    return w.written();
}

pub const LegInSpec = struct {
    hash: c.Hash,
    index: u32,
    sequence: u32 = 0xffff_ffff,
    script_sig: []const u8 = &.{},
};

pub const LegOutSpec = struct {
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
    leg_in: []const LegInSpec = &.{},
    leg_out: []const LegOutSpec = &.{},
    pq_in: []const LegInSpec = &.{},
    pq_out: []const PqOutSpec = &.{},
    sapling_nfs: []const c.Hash = &.{},
    orchard_nfs: []const c.Hash = &.{},
    ironwood_nfs: []const c.Hash = &.{},
    delta_t: i64 = 0,
    delta_fee: i64 = 0,
    tag: u8 = 0,
};

pub fn build_v7_t_effects(out: []u8, spec: V7Spec) ![]const u8 {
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

pub fn build_v7_t_auth(out: []u8, spec: V7Spec) ![]const u8 {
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

pub fn build_v7_sapling(eff_out: []u8, auth_out: []u8, nfs: []const c.Hash, tag: u8) !struct {
    eff: []const u8,
    auth: []const u8,
} {
    assert(nfs.len > 0);
    var ew = c.Writer{ .bytes = eff_out };
    try ew.compact(nfs.len);
    for (nfs) |nf| {
        try ew.put(&c.zero);
        try ew.put(&nf);
        try ew.put(&c.zero);
    }
    try ew.compact(0);

    var aw = c.Writer{ .bytes = auth_out };
    try aw.put(&c.zero);
    for (0..nfs.len * 192) |_| try aw.int(u8, tag);
    for (0..nfs.len + 1) |_| {
        try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
        for (0..64) |_| try aw.int(u8, tag);
    }
    assert(ew.pos > 0);
    assert(aw.pos > 0);
    return .{ .eff = ew.written(), .auth = aw.written() };
}

pub fn build_v7_actions(eff_out: []u8, auth_out: []u8, nfs: []const c.Hash, tag: u8) !struct {
    eff: []const u8,
    auth: []const u8,
} {
    assert(nfs.len > 0);
    var ew = c.Writer{ .bytes = eff_out };
    try ew.compact(nfs.len);
    var tail: [820 - 64]u8 = @splat(tag);
    for (nfs) |nf| {
        try ew.put(&c.zero);
        try ew.put(&nf);
        try ew.put(&tail);
    }
    try ew.int(u8, 0x03);

    var aw = c.Writer{ .bytes = auth_out };
    try aw.put(&c.zero);
    const proof_len: usize = v7.halo2_proof_base + v7.halo2_proof_per_action * nfs.len;
    try aw.compact(proof_len);
    for (0..proof_len) |_| try aw.int(u8, tag);
    for (0..nfs.len + 1) |_| {
        try aw.put(&[_]u8{ 0x01, v7.sighash_variant_0 });
        for (0..64) |_| try aw.int(u8, tag);
    }
    assert(ew.pos > 0);
    assert(aw.pos > 0);
    return .{ .eff = ew.written(), .auth = aw.written() };
}

pub fn write_b_entry(w: *c.Writer, btype: u32, payload: []const u8) !void {
    try w.compact(btype);
    try w.compact(0);
    try w.compact(payload.len);
    try w.put(payload);
    assert(w.pos >= payload.len);
    assert(btype <= v7.bundle_nsm);
}

pub fn write_d_entry(w: *c.Writer, btype: u32, val: i64) !void {
    try w.compact(btype);
    try w.compact(0);
    try w.int(i64, val);
    assert(w.pos >= 10);
    assert(btype <= v7.bundle_nsm);
}

pub fn build_v7_tx(out: []u8, spec: V7Spec) ![]const u8 {
    var te_buf: [8 * 1024]u8 = undefined;
    var ta_buf: [8 * 1024]u8 = undefined;
    var se_buf: [2048]u8 = undefined;
    var sa_buf: [2048]u8 = undefined;
    var oe_buf: [4096]u8 = undefined;
    var oa_buf: [8192]u8 = undefined;
    var ie_buf: [4096]u8 = undefined;
    var ia_buf: [8192]u8 = undefined;

    const has_t = spec.leg_in.len + spec.leg_out.len + spec.pq_in.len + spec.pq_out.len > 0;
    const te = if (has_t) try build_v7_t_effects(&te_buf, spec) else &.{};
    const ta = if (spec.leg_in.len + spec.pq_in.len > 0)
        try build_v7_t_auth(&ta_buf, spec)
    else
        &.{};
    const sap = if (spec.sapling_nfs.len > 0)
        try build_v7_sapling(&se_buf, &sa_buf, spec.sapling_nfs, spec.tag)
    else
        null;
    const orc = if (spec.orchard_nfs.len > 0)
        try build_v7_actions(&oe_buf, &oa_buf, spec.orchard_nfs, spec.tag)
    else
        null;
    const irw = if (spec.ironwood_nfs.len > 0)
        try build_v7_actions(&ie_buf, &ia_buf, spec.ironwood_nfs, spec.tag)
    else
        null;

    var w = c.Writer{ .bytes = out };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, spec.branch);
    try w.int(u32, spec.expiry);

    const d_cnt: u32 = @as(u32, @intFromBool(spec.delta_t != 0)) +
        @as(u32, @intFromBool(spec.delta_fee != 0));
    try w.compact(d_cnt);
    if (spec.delta_t != 0) try write_d_entry(&w, v7.bundle_transparent, spec.delta_t);
    if (spec.delta_fee != 0) try write_d_entry(&w, v7.bundle_fee, spec.delta_fee);

    const e_cnt: u32 = @as(u32, @intFromBool(has_t)) + @as(u32, @intFromBool(sap != null)) +
        @as(u32, @intFromBool(orc != null)) + @as(u32, @intFromBool(irw != null));
    try w.compact(e_cnt);
    if (has_t) try write_b_entry(&w, v7.bundle_transparent, te);
    if (sap) |s| try write_b_entry(&w, v7.bundle_sapling, s.eff);
    if (orc) |o| try write_b_entry(&w, v7.bundle_orchard, o.eff);
    if (irw) |i| try write_b_entry(&w, v7.bundle_ironwood, i.eff);

    const a_cnt: u32 = @as(u32, @intFromBool(ta.len > 0)) + @as(u32, @intFromBool(sap != null)) +
        @as(u32, @intFromBool(orc != null)) + @as(u32, @intFromBool(irw != null));
    try w.compact(a_cnt);
    if (ta.len > 0) try write_b_entry(&w, v7.bundle_transparent, ta);
    if (sap) |s| try write_b_entry(&w, v7.bundle_sapling, s.auth);
    if (orc) |o| try write_b_entry(&w, v7.bundle_orchard, o.auth);
    if (irw) |i| try write_b_entry(&w, v7.bundle_ironwood, i.auth);
    assert(w.pos >= v7.header_len);
    assert(w.pos <= out.len);
    return w.written();
}

pub fn sign_v7_p2pkh(
    out: []u8,
    prev_hash: c.Hash,
    prev_idx: u32,
    spent_val: u64,
    sk_u64: u64,
    leg_out: []const LegOutSpec,
    pq_out: []const PqOutSpec,
    pq_in: []const LegInSpec,
    pq_spent: []const v7.PqSpent,
    fee: u64,
    expiry: u32,
) ![]const u8 {
    assert(pq_in.len == pq_spent.len);
    const spk = p2pkh_script(sk_u64);
    const pk = secp_pubkey(sk_u64);
    var total_in: u64 = spent_val;
    for (pq_spent) |p| total_in += p.value;
    var total_out: u64 = 0;
    for (leg_out) |o| total_out += o.value;
    for (pq_out) |p| total_out += p.value;
    assert(total_in >= total_out);

    var tmp: [8192]u8 = undefined;
    var spec: V7Spec = .{
        .expiry = expiry,
        .leg_in = &.{.{ .hash = prev_hash, .index = prev_idx }},
        .leg_out = leg_out,
        .pq_in = pq_in,
        .pq_out = pq_out,
        .delta_t = @as(i64, @intCast(total_in)) - @as(i64, @intCast(total_out)),
        .delta_fee = -@as(i64, @intCast(fee)),
    };
    const draft = try build_v7_tx(&tmp, spec);
    const draft_v7 = try bridge.V7Tx.decode(draft);
    const spent_coin = v7.LegacySpent{ .amount = spent_val, .script_pubkey = &spk };
    const prep = try bridge.PreparedV7Sighash.init_legacy_spent(
        &draft_v7,
        &.{spent_coin},
        pq_spent,
    );
    const sh = try prep.legacy_digest(&draft_v7, 0, 0x01, spent_coin);

    var der_buf: [73]u8 = undefined;
    const sig_der = secp_sign_der(sk_u64, sh, &der_buf);
    var ssig_buf: [120]u8 = undefined;
    var sw = c.Writer{ .bytes = &ssig_buf };
    try sw.int(u8, @intCast(sig_der.len));
    try sw.put(sig_der);
    try sw.int(u8, 33);
    try sw.put(&pk);
    spec.leg_in = &.{.{ .hash = prev_hash, .index = prev_idx, .script_sig = sw.written() }};
    return build_v7_tx(out, spec);
}
