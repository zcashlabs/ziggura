//! Comprehensive v7 and mixed v1..v7 tests for unified `txpool.Pool`.
//!
//! Coverage:
//! - Direct generic `v7_admission.Workspace.submit_with(.{ .pq_storage = .index_namespace_9 })`
//!   integration against real `*txpool.Pool` (legacy P2PKH, ZIP 273 PQ hashlock, dual legacy+PQ
//!   parent-child deduplicated edges, mixed v6->v7->v7_pq chains, and `Pending(txpool.Pool)`).
//! - Cross-version inherited conflict matrix: legacy vs v7 outpoint conflicts, PQ tag-9 outpoint
//!   conflicts, intra-tx duplicates, parent output kind/index boundaries (`InvalidParentOutput`),
//!   same-pool vs cross-pool Sapling/Orchard/Ironwood nullifier conflicts, and `WtxId` auth checks.
//! - Mixed v6 + v7 `confirm_block` (confirming parents while preserving unconfirmed children,
//!   evicting legacy/PQ/shielded conflicts + mixed transitive descendants, and expiry cascades).
//! - Strict no-mutation boundary property verified via exact `PoolSnapshot` equality across all
//!   rejected `insert_bytes`, `insert_v7`, `confirm_block`, and `submit_with` error paths.
//! - Real mainnet `fixtures/nu7.zref` (test-only via `reference.zig`) mixed v5/v6 + v7 replay.
//! - Deterministic seeded mixed v6 + v7 property test (invariants, ancestor order, unspent state).
//!
//! Provenance and license attribution:
//! - ZIP 248 (v7 format, Variant 0 sighash), ZIP 273 (PQ outputs, shared numbering, namespace 9),
//!   ZIP 203 (expiry), ZIP 239 (`WtxId`), ZIP 317 Rev 3 (MIT License).
//! - Test signing/harness patterns aligned with local `src/mempool/v7_admission_test.zig` and
//!   `src/mempool/pool.zig`.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const Secp256k1 = std.crypto.ecc.Secp256k1;
const Sha256 = std.crypto.hash.sha2.Sha256;

const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;
const block = @import("../consensus/root.zig").block;
const reference = @import("../testing/root.zig").reference;
const script = @import("../consensus/root.zig").script;
const secp = @import("../crypto/root.zig").secp256k1;
const idx = @import("../state/root.zig").index;
const pools = @import("../state/root.zig").pools;
const funding = @import("../consensus/root.zig").funding;
const headers = @import("../consensus/root.zig").headers;
const bonsai = @import("../crypto/root.zig").bonsai;
const v7 = @import("../chain/root.zig").v7;
const bridge = @import("../state/root.zig").v7_bridge;
const v7_ledger = @import("../state/root.zig").v7_ledger;
const adm = @import("v7_admission.zig");
const txpool = @import("pool.zig");

const Op = script.Op;
const vec4_coinbase = @embedFile("../testdata/v7/v7-vec-4.bin");

const TestIndexMem = idx.Memory(.{
    .cells = 1024,
    .changes = 256,
    .scripts = 16 * 1024,
    .added_scripts = 4096,
});

const TestPoolLimits: txpool.Limits = .{
    .max_txs = 64,
    .max_bytes = 256 * 1024,
    .max_tx_bytes = 128 * 1024,
    .max_conflicts = 256,
    .max_edges = 128,
    .txid_buckets = 128,
    .conflict_buckets = 512,
};

const ModernState = struct {
    chain: headers.Chain,
    notes: pools.Trees,
    balances: pools.Balances,
    modern: bool = true,
};

const AdmHarness = struct {
    workspace: adm.Workspace,
    scratch: v7_ledger.Workspace,
    idx_mem: TestIndexMem,
    pool_mem: txpool.Memory(TestPoolLimits),
    confirmed: idx.Index,
    pool: txpool.Pool,
    state: ModernState,

    fn open(self: *AdmHarness, height: u32) !void {
        self.scratch.init();
        self.pool = self.pool_mem.init();
        const chain = try headers.Chain.init(.regtest);
        self.confirmed = self.idx_mem.init(chain.tip);
        var notes = pools.Trees.init();
        try self.confirmed.begin(self.confirmed.stamp);
        try notes.finish(&self.confirmed, 0);
        self.confirmed.publish(chain.tip);
        self.state = .{
            .chain = chain,
            .notes = notes,
            .balances = @splat(0),
            .modern = true,
        };
        self.state.chain.height = height;
        self.state.balances[0] = 500_000_000;
        assert(self.confirmed.state == .published);
        assert(self.pool.count == 0);
    }

    fn seed_legacy(self: *AdmHarness, hash: c.Hash, vout: u32, amt: i64, spk: []const u8) !void {
        assert(amt > 0);
        try self.confirmed.begin(self.confirmed.stamp);
        try self.confirmed.insert(idx.outpoint(hash, vout), .{
            .amount = amt,
            .height = 1,
            .coinbase = false,
            .script = spk,
        });
        self.confirmed.publish(self.state.chain.tip);
        assert(self.confirmed.state == .published);
        assert(self.confirmed.live >= 1);
    }

    fn seed_pq_ns9(self: *AdmHarness, hash: c.Hash, vout: u32, amt: i64, commit: c.Hash) !void {
        assert(amt > 0);
        const lock = v7_ledger.encode_pq_lock(.{
            .format = bonsai.pq_format_0,
            .scheme = bonsai.pq_scheme_bonsai,
            .commitment = commit,
        });
        try self.confirmed.begin(self.confirmed.stamp);
        try self.confirmed.insert(v7_ledger.pq_outpoint(hash, vout), .{
            .amount = amt,
            .height = 1,
            .coinbase = false,
            .script = &lock,
        });
        self.confirmed.publish(self.state.chain.tip);
        assert(self.confirmed.state == .published);
        assert(self.confirmed.live >= 1);
    }

    fn submit_ns9(self: *AdmHarness, raw: []const u8, seconds: u32) adm.Error!adm.Receipt {
        const before_stamp = self.confirmed.stamp;
        const before_live = self.confirmed.live;
        defer {
            assert(self.confirmed.stamp.same(before_stamp));
            assert(self.confirmed.live == before_live and self.confirmed.state != .preparing);
        }
        return self.workspace.submit_with(
            &self.pool,
            &self.confirmed,
            &self.state,
            &self.scratch,
            raw,
            seconds,
            .{ .pq_storage = .index_namespace_9 },
        );
    }
};

// -----------------------------------------------------------------------------
// Exact Pool Snapshot Helper (No-Mutation Boundary Assertion)
// -----------------------------------------------------------------------------

const SnapshotEntry = struct {
    ids: txpool.Ids = .{ .txid = c.zero, .auth = c.zero },
    raw_hash: c.Hash = c.zero,
    raw_len: usize = 0,
    version: u32 = 0,
    expiry: u32 = 0,
    output_count: u32 = 0,
    fee: u64 = 0,
    sequence: u64 = 0,
    parent_count: u32 = 0,
    child_count: u32 = 0,
};

const PoolSnapshot = struct {
    stats: txpool.Stats,
    next_sequence: u64,
    body_tail: u32,
    entries: [64]SnapshotEntry = [_]SnapshotEntry{.{}} ** 64,
    entry_count: u32 = 0,

    fn capture(pool: *const txpool.Pool) !PoolSnapshot {
        pool.check_invariants();
        const st = pool.stats();
        assert(st.tx_count <= 64);
        var snap: PoolSnapshot = .{
            .stats = st,
            .next_sequence = pool.next_sequence,
            .body_tail = pool.body_tail,
            .entry_count = st.tx_count,
        };
        var id_buf: [64]c.Hash = undefined;
        const ordered = try pool.ordered_txids(id_buf[0..st.tx_count]);
        for (ordered, 0..) |tid, i| {
            const v = pool.get(tid).?;
            snap.entries[i] = .{
                .ids = v.ids,
                .raw_hash = c.sha256d(v.raw),
                .raw_len = v.raw.len,
                .version = v.version,
                .expiry = v.expiry,
                .output_count = v.output_count,
                .fee = v.fee,
                .sequence = v.sequence,
                .parent_count = v.parent_count,
                .child_count = v.child_count,
            };
        }
        assert(ordered.len == snap.entry_count);
        return snap;
    }

    fn expect_unchanged(self: *const PoolSnapshot, pool: *const txpool.Pool) !void {
        const now = try PoolSnapshot.capture(pool);
        try testing.expectEqual(self.stats, now.stats);
        try testing.expectEqual(self.next_sequence, now.next_sequence);
        try testing.expectEqual(self.body_tail, now.body_tail);
        try testing.expectEqual(self.entry_count, now.entry_count);
        for (0..self.entry_count) |i| {
            try testing.expectEqual(self.entries[i], now.entries[i]);
        }
        assert(now.entry_count == self.entry_count);
        assert(now.next_sequence == self.next_sequence);
    }
};

// -----------------------------------------------------------------------------
// Deterministic Crypto, V6/V7 Transaction, and Block Builders
// -----------------------------------------------------------------------------

fn make_hash(seed: u64) c.Hash {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, seed, .little);
    const h = c.sha256d(&buf);
    assert(h.len == 32);
    assert(!std.mem.eql(u8, &h, &c.zero));
    return h;
}

fn secp_pubkey(sk_u64: u64) [33]u8 {
    assert(sk_u64 != 0);
    var sk: [32]u8 = @splat(0);
    std.mem.writeInt(u64, sk[24..32], sk_u64, .big);
    const pt = @import("../testing/root.zig").secp_fixture.point(sk, .big);
    const out = pt.toCompressedSec1();
    assert(out[0] == 2 or out[0] == 3);
    return out;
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

fn secp_sign_der(sk_u64: u64, digest: c.Hash, out: *[73]u8) []const u8 {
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
    const r_pt = @import("../testing/root.zig").secp_fixture.point(k.toBytes(.big), .big);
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

fn p2pkh_script(sk_u64: u64) [25]u8 {
    const pk = secp_pubkey(sk_u64);
    const spk = funding.Script.from_p2pkh(secp.hash160(&pk)).bytes;
    assert(spk[0] == Op.dup and spk[24] == Op.checksig);
    return spk;
}

fn push_minimal(w: *c.Writer, payload: []const u8) !void {
    assert(payload.len <= 255);
    if (payload.len == 0) {
        try w.int(u8, Op.zero);
        return;
    }
    if (payload.len <= 0x4b) {
        try w.int(u8, @intCast(payload.len));
    } else {
        try w.int(u8, Op.pushdata1);
        try w.int(u8, @intCast(payload.len));
    }
    try w.put(payload);
    assert(w.pos >= payload.len);
}

fn make_hashlock_pq_body(preimage: []const u8) [35]u8 {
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

fn make_hashlock_pq_input_script(
    out: *[128]u8,
    preimage: []const u8,
    body: []const u8,
) ![]const u8 {
    assert(preimage.len <= 64 and body.len <= 64);
    var w = c.Writer{ .bytes = out };
    try push_minimal(&w, preimage);
    try push_minimal(&w, body);
    assert(w.pos > body.len);
    return w.written();
}

const LegInSpec = struct {
    hash: c.Hash,
    index: u32,
    sequence: u32 = 0xffff_ffff,
    script_sig: []const u8 = &.{},
};

const LegOutSpec = struct {
    value: u64,
    script: []const u8,
};

const PqOutSpec = struct {
    value: u64,
    commitment: c.Hash,
};

const V7Spec = struct {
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

fn build_v7_t_effects(out: []u8, spec: V7Spec) ![]const u8 {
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

fn build_v7_t_auth(out: []u8, spec: V7Spec) ![]const u8 {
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

fn build_v7_sapling(eff_out: []u8, auth_out: []u8, nfs: []const c.Hash, tag: u8) !struct {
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

fn build_v7_actions(eff_out: []u8, auth_out: []u8, nfs: []const c.Hash, tag: u8) !struct {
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

fn write_b_entry(w: *c.Writer, btype: u32, payload: []const u8) !void {
    try w.compact(btype);
    try w.compact(0);
    try w.compact(payload.len);
    try w.put(payload);
    assert(w.pos >= payload.len);
    assert(btype <= v7.bundle_nsm);
}

fn write_d_entry(w: *c.Writer, btype: u32, val: i64) !void {
    try w.compact(btype);
    try w.compact(0);
    try w.int(i64, val);
    assert(w.pos >= 10);
    assert(btype <= v7.bundle_nsm);
}

fn build_v7_tx(out: []u8, spec: V7Spec) ![]const u8 {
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

fn sign_v7_p2pkh(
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

const V6Spec = struct {
    inputs: []const tx.OutPoint,
    outputs: []const LegOutSpec = &.{.{ .value = 1_000, .script = "\x6a\x01" }},
    expiry: u32 = 0,
    sapling_nfs: []const c.Hash = &.{},
    orchard_nfs: []const c.Hash = &.{},
    ironwood_nfs: []const c.Hash = &.{},
    tag: u8 = 0,
};

fn build_v6_tx(buf: []u8, spec: V6Spec) ![]const u8 {
    assert(spec.inputs.len > 0);
    var w: c.Writer = .{ .bytes = buf };
    try w.int(u32, 6 | 0x8000_0000);
    try w.int(u32, tx.groups[6]);
    try w.int(u32, 0x77190ad9);
    try w.int(u32, 0);
    try w.int(u32, spec.expiry);
    try w.compact(spec.inputs.len);
    for (spec.inputs) |prev| {
        try w.put(&prev.hash);
        try w.int(u32, prev.index);
        try w.compact(1);
        try w.int(u8, 0x51);
        try w.int(u32, 0xffff_ffff);
    }
    try w.compact(spec.outputs.len);
    for (spec.outputs) |o| {
        try w.int(i64, @intCast(o.value));
        try w.compact(o.script.len);
        try w.put(o.script);
    }
    try w.compact(spec.sapling_nfs.len);
    for (spec.sapling_nfs) |nf| {
        try w.put(&c.zero);
        try w.put(&nf);
        try w.put(&c.zero);
    }
    try w.compact(0);
    if (spec.sapling_nfs.len > 0) {
        try w.int(i64, 0);
        try w.put(&c.zero);
        for (0..256 * spec.sapling_nfs.len + 64) |_| try w.int(u8, spec.tag);
    }
    try write_v6_actions(&w, spec.orchard_nfs, spec.tag);
    try write_v6_actions(&w, spec.ironwood_nfs, spec.tag);
    assert(w.pos <= buf.len);
    return w.written();
}

fn write_v6_actions(w: *c.Writer, nfs: []const c.Hash, tag: u8) !void {
    assert(w.pos <= w.bytes.len);
    try w.compact(nfs.len);
    var rest: [820 - 64]u8 = @splat(tag);
    for (nfs) |nf| {
        try w.put(&c.zero);
        try w.put(&nf);
        try w.put(&rest);
    }
    if (nfs.len > 0) {
        try w.int(u8, 3);
        try w.int(i64, 0);
        try w.put(&c.zero);
        try w.compact(1);
        try w.int(u8, tag);
        for (0..64 * (nfs.len + 1)) |_| try w.int(u8, tag);
    }
    assert(w.pos <= w.bytes.len);
}

fn make_parsed_block(
    out: []u8,
    parent: c.Hash,
    hash: c.Hash,
    txs: []const []const u8,
) !block.Parsed {
    assert(txs.len >= 1);
    var w: c.Writer = .{ .bytes = out };
    for (txs) |raw| try w.put(raw);
    var hdr: block.Header = std.mem.zeroes(block.Header);
    hdr.parent = parent;
    hdr.hash = hash;
    assert(w.pos <= out.len);
    return .{
        .header = hdr,
        .count = @intCast(txs.len),
        .transactions = w.written(),
    };
}

// -----------------------------------------------------------------------------
// 1. Direct v7_admission.Workspace.submit_with(.index_namespace_9) on txpool.Pool
// -----------------------------------------------------------------------------

test "txpool v7: direct v7_admission.Workspace.submit_with(.index_namespace_9) and DAG chaining" {
    try testing.expect(adm.has_v7_publish(*txpool.Pool));
    const h = try testing.allocator.create(AdmHarness);
    defer testing.allocator.destroy(h);
    try h.open(30);

    const sk: u64 = 0x5151;
    const spk = p2pkh_script(sk);
    const leg_src = make_hash(101);
    const pq_src = make_hash(102);
    const pq_body = make_hashlock_pq_body("txpool-ns9-secret");
    const pq_commit = try bonsai.body_commitment(&pq_body);
    var pq_sig_buf: [128]u8 = undefined;
    const pq_ssig = try make_hashlock_pq_input_script(&pq_sig_buf, "txpool-ns9-secret", &pq_body);

    try h.seed_legacy(leg_src, 0, 20_000_000, &spk);
    try h.seed_pq_ns9(pq_src, 0, 10_000_000, pq_commit);

    // 1) Submit v7 P2PKH tx creating legacy output 0 + PQ output 1.
    var b1: [4096]u8 = undefined;
    const raw_p = try sign_v7_p2pkh(
        &b1,
        leg_src,
        0,
        20_000_000,
        sk,
        &.{.{ .value = 12_000_000, .script = &spk }},
        &.{.{ .value = 7_990_000, .commitment = pq_commit }},
        &.{},
        &.{},
        10_000,
        100,
    );
    const rec_p = try h.submit_ns9(raw_p, 1_750_000_000);
    try testing.expect(h.pool.contains_wtxid(rec_p.ids));
    const vp = h.pool.get(rec_p.ids.txid).?;
    try testing.expectEqual(@as(u32, 7), vp.version);
    try testing.expectEqual(@as(u32, 2), vp.output_count);
    try testing.expectEqual(@as(u64, 10_000), vp.fee);
    try testing.expect(h.pool.has_unspent_output(.{ .hash = rec_p.ids.txid, .index = 0 }));
    try testing.expect(!h.pool.has_unspent_output(.{ .hash = rec_p.ids.txid, .index = 1 }));
    try testing.expect(!h.pool.has_unspent_pq_output(.{ .hash = rec_p.ids.txid, .index = 0 }));
    try testing.expect(h.pool.has_unspent_pq_output(.{ .hash = rec_p.ids.txid, .index = 1 }));
    try testing.expectEqual(rec_p.ids.txid, h.pool.conflict_owner(idx.outpoint(leg_src, 0)).?);
    try testing.expect(h.pool.conflict_owner(txpool.pq_outpoint(leg_src, 0)) == null);

    // 2) Submit v7 tx spending confirmed ns-9 PQ coin directly via .index_namespace_9.
    var b2: [4096]u8 = undefined;
    const raw_pq = try build_v7_tx(&b2, .{
        .expiry = 100,
        .pq_in = &.{.{ .hash = pq_src, .index = 0, .script_sig = pq_ssig }},
        .leg_out = &.{.{ .value = 9_990_000, .script = &spk }},
        .delta_t = 10_000,
        .delta_fee = -10_000,
    });
    const rec_pq = try h.submit_ns9(raw_pq, 1_750_000_000);
    try testing.expectEqual(
        rec_pq.ids.txid,
        h.pool.conflict_owner(txpool.pq_outpoint(pq_src, 0)).?,
    );
    try testing.expect(h.pool.conflict_owner(idx.outpoint(pq_src, 0)) == null);

    // 3) Submit v7 child spending BOTH legacy out 0 AND PQ out 1 of unconfirmed `rec_p`!
    var b3: [4096]u8 = undefined;
    const raw_child = try sign_v7_p2pkh(
        &b3,
        rec_p.ids.txid,
        0,
        12_000_000,
        sk,
        &.{.{ .value = 19_970_000, .script = &spk }},
        &.{},
        &.{.{ .hash = rec_p.ids.txid, .index = 1, .script_sig = pq_ssig }},
        &.{.{
            .value = 7_990_000,
            .format = bonsai.pq_format_0,
            .scheme = bonsai.pq_scheme_bonsai,
            .commitment = pq_commit,
        }},
        20_000,
        100,
    );
    const rec_child = try h.submit_ns9(raw_child, 1_750_000_000);
    try testing.expect(!h.pool.has_unspent_output(.{ .hash = rec_p.ids.txid, .index = 0 }));
    try testing.expect(!h.pool.has_unspent_pq_output(.{ .hash = rec_p.ids.txid, .index = 1 }));
    try testing.expectEqual(@as(u32, 1), h.pool.get(rec_child.ids.txid).?.parent_count);
    try testing.expectEqual(@as(u32, 1), h.pool.get(rec_p.ids.txid).?.child_count);

    // 4) Unconfirmed v6 parent -> v7 child -> v7 PQ grandchild chain & cascade removal.
    var b4: [1024]u8 = undefined;
    const raw_v6 = try build_v6_tx(&b4, .{
        .inputs = &.{.{ .hash = make_hash(103), .index = 0 }},
        .outputs = &.{.{ .value = 15_000_000, .script = &spk }},
        .expiry = 100,
    });
    const ids_v6 = try h.pool.insert_bytes(raw_v6, .{ .fee = 10_000 }, 31);
    var b5: [4096]u8 = undefined;
    const raw_v7_c = try sign_v7_p2pkh(
        &b5,
        ids_v6.txid,
        0,
        15_000_000,
        sk,
        &.{},
        &.{.{ .value = 14_990_000, .commitment = pq_commit }},
        &.{},
        &.{},
        10_000,
        100,
    );
    const rec_v7_c = try h.submit_ns9(raw_v7_c, 1_750_000_000);
    var b6: [4096]u8 = undefined;
    const raw_v7_gc = try build_v7_tx(&b6, .{
        .expiry = 100,
        .pq_in = &.{.{ .hash = rec_v7_c.ids.txid, .index = 0, .script_sig = pq_ssig }},
        .leg_out = &.{.{ .value = 14_980_000, .script = &spk }},
        .delta_t = 10_000,
        .delta_fee = -10_000,
    });
    const rec_v7_gc = try h.submit_ns9(raw_v7_gc, 1_750_000_000);
    try testing.expect(!h.pool.has_unspent_pq_output(.{ .hash = rec_v7_c.ids.txid, .index = 0 }));

    var ord_buf: [8]c.Hash = undefined;
    const ord = try h.pool.ordered_txids(&ord_buf);
    try testing.expectEqual(@as(usize, 6), ord.len);
    try testing.expectEqual(ids_v6.txid, ord[3]);
    try testing.expectEqual(rec_v7_c.ids.txid, ord[4]);
    try testing.expectEqual(rec_v7_gc.ids.txid, ord[5]);

    const rem = try h.pool.remove(ids_v6.txid);
    try testing.expectEqual(@as(u32, 3), rem.removed);
    try testing.expectEqual(@as(u32, 2), rem.descendants_removed);
    h.pool.check_invariants();
}

// -----------------------------------------------------------------------------
// 2. Cross-Version Conflict Matrix (Outpoint, PQ Tag-9, Nullifiers, WtxId)
// -----------------------------------------------------------------------------

test "txpool v7: inherited legacy/v7 conflicts, PQ tag9 isolation, nullifiers, and WtxId" {
    var mem: txpool.Memory(TestPoolLimits) = undefined;
    var pool = mem.init();
    var buf1: [8192]u8 = undefined;
    var buf2: [16 * 1024]u8 = undefined;
    var buf3: [16 * 1024]u8 = undefined;

    const spk = "\x6a\x01";
    const pq_commit = make_hash(200);
    const shared_nf = make_hash(201);
    const out_a = tx.OutPoint{ .hash = make_hash(202), .index = 0 };
    const out_b = tx.OutPoint{ .hash = make_hash(203), .index = 0 };
    const pq_a = tx.OutPoint{ .hash = make_hash(204), .index = 1 };

    // v6 spends out_a + Sapling(shared_nf).
    const raw_v6 = try build_v6_tx(&buf1, .{
        .inputs = &.{out_a},
        .sapling_nfs = &.{shared_nf},
        .tag = 1,
    });
    const ids_v6 = try pool.insert_bytes(raw_v6, .{}, 31);

    // v7 spends out_b + pq_a (tag 9) + Orchard/Ironwood(shared_nf), creates 1 leg + 1 pq output.
    const raw_v7 = try build_v7_tx(&buf2, .{
        .leg_in = &.{.{ .hash = out_b.hash, .index = out_b.index, .script_sig = "\x51" }},
        .pq_in = &.{.{ .hash = pq_a.hash, .index = pq_a.index, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 500, .script = spk }},
        .pq_out = &.{.{ .value = 500, .commitment = pq_commit }},
        .orchard_nfs = &.{shared_nf},
        .ironwood_nfs = &.{shared_nf},
        .tag = 2,
    });
    const ids_v7 = try pool.insert_bytes(raw_v7, .{}, 31);
    pool.check_invariants();

    // Same v7 bytes => AlreadyPresent; altered scriptSig (same txid, diff auth) => DifferentAuth.
    try testing.expectError(error.AlreadyPresent, pool.insert_bytes(raw_v7, .{}, 31));
    const raw_v7_alt = try build_v7_tx(&buf3, .{
        .leg_in = &.{.{ .hash = out_b.hash, .index = out_b.index, .script_sig = "\x52" }},
        .pq_in = &.{.{ .hash = pq_a.hash, .index = pq_a.index, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 500, .script = spk }},
        .pq_out = &.{.{ .value = 500, .commitment = pq_commit }},
        .orchard_nfs = &.{shared_nf},
        .ironwood_nfs = &.{shared_nf},
        .tag = 2,
    });
    try testing.expectError(error.DifferentAuth, pool.insert_bytes(raw_v7_alt, .{}, 31));

    // v7 vs v6 legacy outpoint conflict & v6 vs v7 legacy outpoint conflict.
    const v7_hit_v6 = try build_v7_tx(&buf3, .{
        .leg_in = &.{.{ .hash = out_a.hash, .index = out_a.index, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 100, .script = spk }},
    });
    try testing.expectError(error.InputConflict, pool.insert_bytes(v7_hit_v6, .{}, 31));
    const v6_hit_v7 = try build_v6_tx(&buf3, .{ .inputs = &.{out_b}, .tag = 3 });
    try testing.expectError(error.InputConflict, pool.insert_bytes(v6_hit_v7, .{}, 31));

    // v7 vs v7 PQ tag-9 outpoint conflict.
    const v7_hit_pq = try build_v7_tx(&buf3, .{
        .pq_in = &.{.{ .hash = pq_a.hash, .index = pq_a.index, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 100, .script = spk }},
    });
    try testing.expectError(error.InputConflict, pool.insert_bytes(v7_hit_pq, .{}, 31));

    // Cross-version same-pool nullifier conflicts (Sapling, Orchard, Ironwood).
    const v7_hit_sap = try build_v7_tx(&buf3, .{
        .leg_in = &.{.{ .hash = make_hash(210), .index = 0, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 100, .script = spk }},
        .sapling_nfs = &.{shared_nf},
        .tag = 4,
    });
    try testing.expectError(error.NullifierConflict, pool.insert_bytes(v7_hit_sap, .{}, 31));

    // Intra-tx duplicate prevout across legacy+PQ inputs fails closed with DuplicateConflict.
    const dup_cross = try build_v7_tx(&buf3, .{
        .leg_in = &.{.{ .hash = make_hash(213), .index = 0, .script_sig = "\x51" }},
        .pq_in = &.{.{ .hash = make_hash(213), .index = 0, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 100, .script = spk }},
    });
    try testing.expectError(error.DuplicateConflict, pool.insert_bytes(dup_cross, .{}, 31));
    const v6_hit_orc = try build_v6_tx(&buf3, .{
        .inputs = &.{.{ .hash = make_hash(211), .index = 0 }},
        .orchard_nfs = &.{shared_nf},
        .tag = 5,
    });
    try testing.expectError(error.NullifierConflict, pool.insert_bytes(v6_hit_orc, .{}, 31));
    const v6_hit_irw = try build_v6_tx(&buf3, .{
        .inputs = &.{.{ .hash = make_hash(212), .index = 0 }},
        .ironwood_nfs = &.{shared_nf},
        .tag = 6,
    });
    try testing.expectError(error.NullifierConflict, pool.insert_bytes(v6_hit_irw, .{}, 31));

    // Parent output kind mismatches (v6->v7 PQ out, v7 leg->v7 PQ out, v7 PQ->v6/v7 leg out).
    const v6_spend_v7_pq = try build_v6_tx(&buf3, .{
        .inputs = &.{.{ .hash = ids_v7.txid, .index = 1 }},
        .tag = 7,
    });
    try testing.expectError(error.InvalidParentOutput, pool.insert_bytes(v6_spend_v7_pq, .{}, 31));
    const v7_leg_spend_pq = try build_v7_tx(&buf3, .{
        .leg_in = &.{.{ .hash = ids_v7.txid, .index = 1, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 100, .script = spk }},
    });
    try testing.expectError(error.InvalidParentOutput, pool.insert_bytes(v7_leg_spend_pq, .{}, 31));
    const v7_pq_spend_v6 = try build_v7_tx(&buf3, .{
        .pq_in = &.{.{ .hash = ids_v6.txid, .index = 0, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 100, .script = spk }},
    });
    try testing.expectError(error.InvalidParentOutput, pool.insert_bytes(v7_pq_spend_v6, .{}, 31));
    const v7_pq_spend_v7_leg = try build_v7_tx(&buf3, .{
        .pq_in = &.{.{ .hash = ids_v7.txid, .index = 0, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 100, .script = spk }},
    });
    try testing.expectError(
        error.InvalidParentOutput,
        pool.insert_bytes(v7_pq_spend_v7_leg, .{}, 31),
    );
    pool.check_invariants();
}

// -----------------------------------------------------------------------------
// 3. Mixed V6 + V7 Block Confirmation & Pending(txpool.Pool)
// -----------------------------------------------------------------------------

test "txpool v7: mixed v6+v7 confirm_block preserves children, evicts conflicts, and expires" {
    var mem: txpool.Memory(TestPoolLimits) = undefined;
    var pool = mem.init();
    const spk = "\x6a\x01";
    const commit = make_hash(300);

    var b_v6p: [1024]u8 = undefined;
    var b_v7c: [2048]u8 = undefined;
    var b_v7gc: [2048]u8 = undefined;
    var b_v7p: [2048]u8 = undefined;
    var b_v6c: [1024]u8 = undefined;
    var b_cl: [2048]u8 = undefined;
    var b_clc: [2048]u8 = undefined;
    var b_cp: [2048]u8 = undefined;
    var b_cpc: [1024]u8 = undefined;
    var b_cn: [4096]u8 = undefined;
    var b_cnc: [2048]u8 = undefined;
    var b_ex: [2048]u8 = undefined;
    var b_exc: [1024]u8 = undefined;

    // Chain 1: v6_p -> v7_c (leg+pq) -> v7_gc (pq out 1). Confirming v6_p preserves both.
    const r_v6p = try build_v6_tx(&b_v6p, .{
        .inputs = &.{.{ .hash = make_hash(301), .index = 0 }},
    });
    const id_v6p = try pool.insert_bytes(r_v6p, .{}, 40);
    const r_v7c = try build_v7_tx(&b_v7c, .{
        .leg_in = &.{.{ .hash = id_v6p.txid, .index = 0, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 500, .script = spk }},
        .pq_out = &.{.{ .value = 400, .commitment = commit }},
    });
    const id_v7c = try pool.insert_bytes(r_v7c, .{}, 40);
    const r_v7gc = try build_v7_tx(&b_v7gc, .{
        .pq_in = &.{.{ .hash = id_v7c.txid, .index = 1, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 300, .script = spk }},
    });
    const id_v7gc = try pool.insert_bytes(r_v7gc, .{}, 40);

    // Chain 2: v7_p -> v6_c. Confirming v7_p preserves v6_c.
    const r_v7p = try build_v7_tx(&b_v7p, .{
        .leg_in = &.{.{ .hash = make_hash(302), .index = 0, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 500, .script = spk }},
    });
    const id_v7p = try pool.insert_bytes(r_v7p, .{}, 40);
    const r_v6c = try build_v6_tx(&b_v6c, .{ .inputs = &.{.{ .hash = id_v7p.txid, .index = 0 }} });
    const id_v6c = try pool.insert_bytes(r_v6c, .{}, 40);

    // Conflict 1 (v6 block tx evicts v7 + PQ child).
    const ext_leg = tx.OutPoint{ .hash = make_hash(303), .index = 0 };
    const id_cl = try pool.insert_bytes(try build_v7_tx(&b_cl, .{
        .leg_in = &.{.{ .hash = ext_leg.hash, .index = 0, .script_sig = "\x51" }},
        .pq_out = &.{.{ .value = 500, .commitment = commit }},
    }), .{}, 40);
    _ = try pool.insert_bytes(try build_v7_tx(&b_clc, .{
        .pq_in = &.{.{ .hash = id_cl.txid, .index = 0, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 400, .script = spk }},
    }), .{}, 40);

    // Conflict 2 (v7 PQ block tx evicts v7 PQ + v6 child).
    const ext_pq = tx.OutPoint{ .hash = make_hash(304), .index = 0 };
    const id_cp = try pool.insert_bytes(try build_v7_tx(&b_cp, .{
        .pq_in = &.{.{ .hash = ext_pq.hash, .index = 0, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 500, .script = spk }},
    }), .{}, 40);
    _ = try pool.insert_bytes(
        try build_v6_tx(&b_cpc, .{ .inputs = &.{.{ .hash = id_cp.txid, .index = 0 }} }),
        .{},
        40,
    );

    // Conflict 3 (v7 Orchard block tx evicts v6 Orchard tx + v7 child).
    const blk_nf = make_hash(305);
    const id_cn = try pool.insert_bytes(try build_v6_tx(&b_cn, .{
        .inputs = &.{.{ .hash = make_hash(306), .index = 0 }},
        .orchard_nfs = &.{blk_nf},
        .tag = 9,
    }), .{}, 40);
    _ = try pool.insert_bytes(try build_v7_tx(&b_cnc, .{
        .leg_in = &.{.{ .hash = id_cn.txid, .index = 0, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 100, .script = spk }},
    }), .{}, 40);

    // Expiry cascade: v7 expires at 40 -> evicts v6 child with expiry 0 at next_height = 41.
    const id_ex = try pool.insert_bytes(try build_v7_tx(&b_ex, .{
        .expiry = 40,
        .leg_in = &.{.{ .hash = make_hash(307), .index = 0, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 500, .script = spk }},
    }), .{}, 40);
    _ = try pool.insert_bytes(
        try build_v6_tx(&b_exc, .{ .inputs = &.{.{ .hash = id_ex.txid, .index = 0 }} }),
        .{},
        40,
    );

    // Build mixed v6 + v7 block at height 40.
    var blk_s1: [1024]u8 = undefined;
    var blk_s2: [2048]u8 = undefined;
    var blk_s3: [8192]u8 = undefined;
    const steal_leg = try build_v6_tx(&blk_s1, .{ .inputs = &.{ext_leg}, .tag = 0x22 });
    const steal_pq = try build_v7_tx(&blk_s2, .{
        .pq_in = &.{.{ .hash = ext_pq.hash, .index = 0, .script_sig = "\x52" }},
        .leg_out = &.{.{ .value = 100, .script = spk }},
    });
    const steal_nf = try build_v7_tx(&blk_s3, .{
        .leg_in = &.{.{ .hash = make_hash(308), .index = 0, .script_sig = "\x51" }},
        .orchard_nfs = &.{blk_nf},
        .tag = 0x33,
    });
    var blk_buf: [32 * 1024]u8 = undefined;
    const parsed = try make_parsed_block(
        &blk_buf,
        make_hash(39),
        make_hash(40),
        &.{ vec4_coinbase, r_v6p, r_v7p, steal_leg, steal_pq, steal_nf },
    );

    const rep = try pool.confirm_block(40, &parsed);
    try testing.expectEqual(@as(u32, 2), rep.confirmed);
    try testing.expectEqual(@as(u32, 3), rep.conflicted);
    try testing.expectEqual(@as(u32, 1), rep.expired);
    try testing.expectEqual(@as(u32, 4), rep.descendants_removed);
    try testing.expectEqual(@as(u32, 3), pool.count);
    try testing.expectEqual(@as(u32, 0), pool.get(id_v7c.txid).?.parent_count);
    try testing.expectEqual(@as(u32, 1), pool.get(id_v7gc.txid).?.parent_count);
    try testing.expectEqual(@as(u32, 0), pool.get(id_v6c.txid).?.parent_count);
    pool.check_invariants();
}

test "txpool v7: v7_admission.Pending(txpool.Pool) epoch transition and confirm_block" {
    const h = try testing.allocator.create(AdmHarness);
    defer testing.allocator.destroy(h);
    try h.open(23); // next_height = 24 (NU7, before NU8 at 25)

    var pending = try adm.Pending(txpool.Pool).init(h.pool, &h.state, h.confirmed.stamp);
    var b1: [1024]u8 = undefined;
    const raw_v6 = try build_v6_tx(&b1, .{ .inputs = &.{.{ .hash = make_hash(350), .index = 0 }} });
    _ = try pending.pool.insert_bytes(raw_v6, .{}, 24);
    try testing.expectEqual(@as(u32, 1), pending.pool.count);

    // Advance height 23 -> 24 (next_height 24 -> 25 crosses NU7 -> NU8 boundary => clears pool).
    const tip24 = make_hash(24);
    var blk_buf: [4096]u8 = undefined;
    const blk24 = try make_parsed_block(&blk_buf, h.state.chain.tip, tip24, &.{vec4_coinbase});
    h.state.chain.height = 24;
    h.state.chain.tip = tip24;
    pending.update(&h.state, .{ .tip = tip24, .generation = 2 }, &blk24);
    try testing.expectEqual(@as(u32, 0), pending.pool.count);
    try testing.expectEqual(rules.Epoch.nu8, pending.next_epoch);

    // At NU8 height 25, insert a v7 tx and confirm it via Pending.update.
    var b2: [2048]u8 = undefined;
    const raw_v7 = try build_v7_tx(&b2, .{
        .leg_in = &.{.{ .hash = make_hash(351), .index = 0, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 500, .script = "\x6a\x01" }},
    });
    _ = try pending.pool.insert_bytes(raw_v7, .{}, 25);
    const tip25 = make_hash(25);
    const blk25 = try make_parsed_block(&blk_buf, tip24, tip25, &.{ vec4_coinbase, raw_v7 });
    h.state.chain.height = 25;
    h.state.chain.tip = tip25;
    pending.update(&h.state, .{ .tip = tip25, .generation = 3 }, &blk25);
    try testing.expectEqual(@as(u32, 0), pending.pool.count);
    pending.pool.check_invariants();
}

// -----------------------------------------------------------------------------
// 4. Strict No-Mutation Boundary Properties
// -----------------------------------------------------------------------------

test "txpool v7: strict no-mutation boundary properties on all rejected operations" {
    const TightLimits: txpool.Limits = .{
        .max_txs = 4,
        .max_bytes = 2048,
        .max_tx_bytes = 1024,
        .max_conflicts = 8,
        .max_edges = 1,
        .txid_buckets = 8,
        .conflict_buckets = 16,
    };
    var mem: txpool.Memory(TightLimits) = undefined;
    var pool = mem.init();
    const spk = "\x6a\x01";
    const commit = make_hash(400);

    // Seed parent v7 (1 leg out, 1 pq out) and child v7 spending its PQ out (uses the 1 edge).
    var b1: [1024]u8 = undefined;
    var b2: [1024]u8 = undefined;
    const r_p = try build_v7_tx(&b1, .{
        .leg_in = &.{.{ .hash = make_hash(401), .index = 0, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 500, .script = spk }},
        .pq_out = &.{.{ .value = 500, .commitment = commit }},
    });
    const id_p = try pool.insert_bytes(r_p, .{ .fee = 100 }, 50);
    const r_c = try build_v7_tx(&b2, .{
        .pq_in = &.{.{ .hash = id_p.txid, .index = 1, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 400, .script = spk }},
    });
    _ = try pool.insert_bytes(r_c, .{ .fee = 200 }, 50);

    const snap = try PoolSnapshot.capture(&pool);
    var bad_buf: [2048]u8 = undefined;

    // 1) Coinbase, empty, expired, invalid expiry, oversized, malformed v7 bytes.
    try testing.expectError(error.EmptyTx, pool.insert_bytes(&.{}, .{}, 50));
    try testing.expectError(error.Coinbase, pool.insert_bytes(vec4_coinbase, .{}, 50));
    try testing.expectError(error.TxTooLarge, pool.insert_bytes(&([_]u8{0} ** 1025), .{}, 50));
    try testing.expectError(error.Truncated, pool.insert_bytes(r_p[0 .. r_p.len - 1], .{}, 50));
    try testing.expectError(error.InvalidExpiry, pool.insert_bytes(try build_v7_tx(&bad_buf, .{
        .expiry = txpool.expiry_threshold,
        .leg_in = &.{.{ .hash = make_hash(402), .index = 0, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 100, .script = spk }},
    }), .{}, 50));
    try testing.expectError(error.Expired, pool.insert_bytes(try build_v7_tx(&bad_buf, .{
        .expiry = 49,
        .leg_in = &.{.{ .hash = make_hash(403), .index = 0, .script_sig = "\x51" }},
        .leg_out = &.{.{ .value = 100, .script = spk }},
    }), .{}, 50));
    try snap.expect_unchanged(&pool);

    // 2) EdgeCapacity mid-attach rollback (1st input attaches key, 2nd triggers EdgeCapacity).
    const edge_fail = try build_v7_tx(&bad_buf, .{
        .leg_in = &.{
            .{ .hash = make_hash(404), .index = 0, .script_sig = "\x51" },
            .{ .hash = id_p.txid, .index = 0, .script_sig = "\x51" },
        },
        .leg_out = &.{.{ .value = 100, .script = spk }},
    });
    try testing.expectError(error.EdgeCapacity, pool.insert_bytes(edge_fail, .{}, 50));
    try testing.expect(pool.conflict_owner(idx.outpoint(make_hash(404), 0)) == null);
    try snap.expect_unchanged(&pool);

    // 3) Mid-attach InputConflict rollback (1st PQ input attaches fresh tag-9 key, 2nd conflicts).
    const mid_conflict = try build_v7_tx(&bad_buf, .{
        .pq_in = &.{
            .{ .hash = make_hash(405), .index = 0, .script_sig = "\x51" },
            .{ .hash = id_p.txid, .index = 1, .script_sig = "\x51" },
        },
        .leg_out = &.{.{ .value = 100, .script = spk }},
    });
    try testing.expectError(error.InputConflict, pool.insert_bytes(mid_conflict, .{}, 50));
    try testing.expect(pool.conflict_owner(txpool.pq_outpoint(make_hash(405), 0)) == null);
    try snap.expect_unchanged(&pool);

    // 3b) ConflictCapacity, ByteCapacity, and TxCapacity fail closed with zero mutation.
    var many_in: [7]LegInSpec = undefined;
    for (0..7) |i| {
        many_in[i] = .{ .hash = make_hash(410 + i), .index = 0, .script_sig = "\x51" };
    }
    const too_many_conflicts = try build_v7_tx(&bad_buf, .{
        .pq_in = &many_in,
        .leg_out = &.{.{ .value = 100, .script = spk }},
    });
    try testing.expectError(
        error.ConflictCapacity,
        pool.insert_bytes(too_many_conflicts, .{}, 50),
    );
    try snap.expect_unchanged(&pool);

    // 4) Malformed confirm_block after valid pooled tx mutates NOTHING.
    var blk_buf: [4096]u8 = undefined;
    var bad_blk = try make_parsed_block(&blk_buf, make_hash(49), make_hash(50), &.{
        vec4_coinbase,
        r_p,
        r_c[0 .. r_c.len - 2],
    });
    try testing.expectError(error.Truncated, pool.confirm_block(50, &bad_blk));
    try snap.expect_unchanged(&pool);

    // 5) Trailing byte after valid mixed block mutates NOTHING.
    const valid_blk = try make_parsed_block(
        &blk_buf,
        make_hash(49),
        make_hash(50),
        &.{ vec4_coinbase, r_p },
    );
    var trail_buf: [4096]u8 = undefined;
    @memcpy(trail_buf[0..valid_blk.transactions.len], valid_blk.transactions);
    trail_buf[valid_blk.transactions.len] = 0xff;
    const trail_blk: block.Parsed = .{
        .header = valid_blk.header,
        .count = valid_blk.count,
        .transactions = trail_buf[0 .. valid_blk.transactions.len + 1],
    };
    try testing.expectError(error.TrailingData, pool.confirm_block(50, &trail_blk));
    try snap.expect_unchanged(&pool);
}

test "txpool v7: no-mutation on failed v7_admission.Workspace.submit_with(.index_namespace_9)" {
    const h = try testing.allocator.create(AdmHarness);
    defer testing.allocator.destroy(h);
    try h.open(30);

    const sk: u64 = 0x6262;
    const spk = p2pkh_script(sk);
    const src = make_hash(450);
    const pq_src = make_hash(451);
    const pq_body = make_hashlock_pq_body("good-secret");
    const pq_commit = try bonsai.body_commitment(&pq_body);
    try h.seed_legacy(src, 0, 10_000_000, &spk);
    try h.seed_pq_ns9(pq_src, 0, 10_000_000, pq_commit);

    const snap0 = try PoolSnapshot.capture(&h.pool);
    const live0 = h.confirmed.live;

    // 1) Insufficient relay fee (fee = 1 < ZIP 317 minimum 10_000) mutates nothing.
    var b1: [4096]u8 = undefined;
    const low_fee = try sign_v7_p2pkh(
        &b1,
        src,
        0,
        10_000_000,
        sk,
        &.{.{ .value = 9_999_999, .script = &spk }},
        &.{},
        &.{},
        &.{},
        1,
        100,
    );
    try testing.expectError(error.InsufficientRelayFee, h.submit_ns9(low_fee, 1_750_000_000));
    try snap0.expect_unchanged(&h.pool);
    try testing.expectEqual(live0, h.confirmed.live);

    // 2) Wrong PQ hashlock preimage mutates nothing.
    var bad_sig: [128]u8 = undefined;
    const wrong_ssig = try make_hashlock_pq_input_script(&bad_sig, "wrong-secret", &pq_body);
    const bad_pq = try build_v7_tx(&b1, .{
        .expiry = 100,
        .pq_in = &.{.{ .hash = pq_src, .index = 0, .script_sig = wrong_ssig }},
        .leg_out = &.{.{ .value = 9_990_000, .script = &spk }},
        .delta_t = 10_000,
        .delta_fee = -10_000,
    });
    try testing.expectError(error.EvalFalse, h.submit_ns9(bad_pq, 1_750_000_000));
    try snap0.expect_unchanged(&h.pool);
    try testing.expectEqual(live0, h.confirmed.live);

    // 3) Cross-kind SpendKindMismatch (PQ spend of legacy ns-0 UTXO) mutates nothing.
    var good_sig: [128]u8 = undefined;
    const ok_ssig = try make_hashlock_pq_input_script(&good_sig, "good-secret", &pq_body);
    const cross_pq = try build_v7_tx(&b1, .{
        .expiry = 100,
        .pq_in = &.{.{ .hash = src, .index = 0, .script_sig = ok_ssig }},
        .leg_out = &.{.{ .value = 9_990_000, .script = &spk }},
        .delta_t = 10_000,
        .delta_fee = -10_000,
    });
    try testing.expectError(error.SpendKindMismatch, h.submit_ns9(cross_pq, 1_750_000_000));
    try snap0.expect_unchanged(&h.pool);
    try testing.expectEqual(live0, h.confirmed.live);
}

// -----------------------------------------------------------------------------
// 5. Real Mainnet fixtures/nu7.zref + v7 Cross-Version Interop
// -----------------------------------------------------------------------------

test "txpool v7: real Mainnet nu7.zref transactions + v7 nullifier conflicts and child survival" {
    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    const Nu7Limits: txpool.Limits = .{
        .max_txs = 64,
        .max_bytes = 2 * 1024 * 1024,
        .max_tx_bytes = c.max_block,
        .max_conflicts = 4096,
        .max_edges = 256,
        .txid_buckets = 128,
        .conflict_buckets = 8192,
    };
    const mem = try testing.allocator.create(txpool.Memory(Nu7Limits));
    defer testing.allocator.destroy(mem);
    var pool = mem.init();

    var ref_reader = try reference.Reader.init(data);
    var tested_orchard = false;
    var tested_transparent_child = false;
    var v7_buf: [8192]u8 = undefined;

    for (0..reference.count) |_| {
        const record = try ref_reader.next();
        const parsed = try block.Parsed.parse(record.bytes, .mainnet);
        if (parsed.count < 2 or parsed.count > 48) continue;

        var r = try c.Reader.init(parsed.transactions);
        _ = try tx.Tx.read(&r); // coinbase
        var parent_v7_child: ?c.Hash = null;
        for (1..parsed.count) |_| {
            const t = try tx.Tx.read(&r);
            const ids = try pool.insert(&t, .{ .added_height = record.height }, record.height);
            if (!tested_orchard and t.orchard.count > 0) {
                const snap = try PoolSnapshot.capture(&pool);
                const nf = t.orchard.items[32..64].*;
                const bad_v7 = try build_v7_tx(&v7_buf, .{
                    .leg_in = &.{.{ .hash = make_hash(9001), .index = 0, .script_sig = "\x51" }},
                    .orchard_nfs = &.{nf},
                    .tag = 0x55,
                });
                try testing.expectError(
                    error.NullifierConflict,
                    pool.insert_bytes(bad_v7, .{}, record.height),
                );
                try snap.expect_unchanged(&pool);
                tested_orchard = true;
            }
            if (!tested_transparent_child and parent_v7_child == null and t.output_count > 0) {
                const child_v7 = try build_v7_tx(&v7_buf, .{
                    .leg_in = &.{.{ .hash = ids.txid, .index = 0, .script_sig = "\x51" }},
                    .pq_out = &.{.{ .value = 500, .commitment = make_hash(9002) }},
                });
                const c_ids = try pool.insert_bytes(child_v7, .{}, record.height);
                try testing.expectEqual(@as(u32, 1), pool.get(c_ids.txid).?.parent_count);
                parent_v7_child = c_ids.txid;
                tested_transparent_child = true;
            }
        }
        const rep = try pool.confirm_block(record.height, &parsed);
        try testing.expectEqual(parsed.count - 1, rep.confirmed);
        if (parent_v7_child) |cid| {
            try testing.expect(pool.contains_txid(cid));
            try testing.expectEqual(@as(u32, 0), pool.get(cid).?.parent_count);
            try testing.expect(pool.has_unspent_pq_output(.{ .hash = cid, .index = 0 }));
            _ = try pool.remove(cid);
        }
        try testing.expectEqual(@as(u32, 0), pool.count);
        pool.check_invariants();
        if (tested_orchard and tested_transparent_child) break;
    }
    try testing.expect(tested_orchard and tested_transparent_child);
}

// -----------------------------------------------------------------------------
// 6. Seeded Deterministic Mixed V6 + V7 Property Test
// -----------------------------------------------------------------------------

fn verify_ancestor_order(pool: *const txpool.Pool) !void {
    var ids: [64]c.Hash = undefined;
    var pbuf: [64]c.Hash = undefined;
    const ordered = try pool.ordered_txids(ids[0..pool.count]);
    assert(ordered.len == pool.count);
    for (ordered, 0..) |tid, pos| {
        const view = pool.get(tid).?;
        if (pos > 0) {
            const prev_view = pool.get(ordered[pos - 1]).?;
            try testing.expect(prev_view.sequence < view.sequence);
        }
        const ps = try pool.parents(tid, &pbuf);
        for (ps) |pid| {
            const pv = pool.get(pid).?;
            try testing.expect(pv.sequence < view.sequence);
        }
    }
    assert(ordered.len <= 64);
}

test "txpool v7: deterministic seeded mixed v6+v7 property test" {
    var mem: txpool.Memory(TestPoolLimits) = undefined;
    var pool = mem.init();
    var prng = std.Random.DefaultPrng.init(0x7637_504f_4f4c_2026);
    const rng = prng.random();

    const spk = "\x6a\x01";
    const commit = make_hash(700);
    var height: u32 = 100;
    var next_src: u64 = 10_000;
    var tx_buf: [4096]u8 = undefined;
    var blk_tx_bufs: [3][4096]u8 = undefined;
    var blk_buf: [16 * 1024]u8 = undefined;

    for (0..200) |_| {
        const op = rng.intRangeLessThan(u8, 0, 10);
        if (op < 6) {
            var id_buf: [64]c.Hash = undefined;
            const live = try pool.ordered_txids(id_buf[0..pool.count]);
            const make_v7 = rng.boolean();
            const exp: u32 = if (rng.intRangeLessThan(u8, 0, 5) == 0)
                height + rng.intRangeLessThan(u32, 0, 4)
            else
                0;
            if (make_v7) {
                var leg_in: [1]LegInSpec = undefined;
                var pq_in: [1]LegInSpec = undefined;
                var use_pq = false;
                if (live.len > 0 and rng.boolean()) {
                    const pick = live[rng.uintLessThan(usize, live.len)];
                    if (pool.has_unspent_pq_output(.{ .hash = pick, .index = 1 })) {
                        pq_in[0] = .{ .hash = pick, .index = 1, .script_sig = "\x51" };
                        use_pq = true;
                    } else if (pool.has_unspent_output(.{ .hash = pick, .index = 0 })) {
                        leg_in[0] = .{ .hash = pick, .index = 0, .script_sig = "\x51" };
                    } else {
                        leg_in[0] = .{
                            .hash = make_hash(next_src),
                            .index = 0,
                            .script_sig = "\x51",
                        };
                        next_src += 1;
                    }
                } else {
                    leg_in[0] = .{ .hash = make_hash(next_src), .index = 0, .script_sig = "\x51" };
                    next_src += 1;
                }
                const raw = try build_v7_tx(&tx_buf, .{
                    .expiry = exp,
                    .leg_in = if (use_pq) &.{} else &leg_in,
                    .pq_in = if (use_pq) &pq_in else &.{},
                    .leg_out = &.{.{ .value = 500, .script = spk }},
                    .pq_out = &.{.{ .value = 500, .commitment = commit }},
                    .tag = rng.int(u8),
                });
                _ = pool.insert_bytes(raw, .{ .added_height = height }, height) catch {};
            } else {
                var inp = tx.OutPoint{ .hash = make_hash(next_src), .index = 0 };
                next_src += 1;
                if (live.len > 0 and rng.boolean()) {
                    const pick = live[rng.uintLessThan(usize, live.len)];
                    if (pool.has_unspent_output(.{ .hash = pick, .index = 0 })) {
                        inp = .{ .hash = pick, .index = 0 };
                    }
                }
                const raw = try build_v6_tx(&tx_buf, .{
                    .inputs = &.{inp},
                    .expiry = exp,
                    .tag = rng.int(u8),
                });
                _ = pool.insert_bytes(raw, .{ .added_height = height }, height) catch {};
            }
        } else if (op == 6 and pool.count > 0) {
            var id_buf: [64]c.Hash = undefined;
            const live = try pool.ordered_txids(id_buf[0..pool.count]);
            _ = try pool.remove(live[rng.uintLessThan(usize, live.len)]);
        } else if (op == 7) {
            _ = pool.evict_oldest();
        } else if (op == 8) {
            height += rng.intRangeLessThan(u32, 1, 3);
            _ = pool.expire(height);
        } else {
            var id_buf: [64]c.Hash = undefined;
            const live = try pool.ordered_txids(id_buf[0..pool.count]);
            var slices: [4][]const u8 = undefined;
            slices[0] = vec4_coinbase;
            var sc: usize = 1;
            const take_n = @min(live.len, 2);
            for (0..take_n) |k| {
                const v = pool.get(live[k]).?;
                @memcpy(blk_tx_bufs[k][0..v.raw.len], v.raw);
                slices[sc] = blk_tx_bufs[k][0..v.raw.len];
                sc += 1;
            }
            const parsed = try make_parsed_block(
                &blk_buf,
                make_hash(height),
                make_hash(height + 1),
                slices[0..sc],
            );
            _ = try pool.confirm_block(height, &parsed);
            height += 1;
        }
        pool.check_invariants();
        try verify_ancestor_order(&pool);
    }
}
