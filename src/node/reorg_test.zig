//! Deterministic end-to-end, negative, capacity, v7 modern-regtest, and `fixtures/nu7.zref`
//! tests for `txpool_reorg.zig` against real `node.Trial` and `service.Trial`.
//!
//! Coverage:
//! - Ordinary regtest reorg via `select_fork_and_replay`: cross-block parent->child replay,
//!   replacement conflict (`MissingCoin`), already-confirmed tx (`AlreadyConfirmed`), expiry on
//!   deeper winning branch (`Expired`), coinbase skipping, and mining replayed txs.
//! - Modern regtest NU8 v7 reorg via `Snapshot.capture` + `replay_snapshot`: signed v7 P2PKH,
//!   ZIP 273 PQ hashlock (ns 9), dual legacy+PQ child, PQ conflict on winning branch, v7 expiry.
//! - Equal-work branch (`InsufficientWork` / `NoForkSelected`), stale snapshot after inactive-bank
//!   reuse (`StaleSnapshot`), and one-shot consumption (`SnapshotConsumed`).
//! - Caller-owned `Buffer(limits)`: `capture_from_host` surviving a subsequent `open_fork`,
//!   `capture_raw_blocks` with fail-closed malformed block rejection.
//! - Real `Service.submit()` mempool capacity (`TxCapacity`) and explicit `Limits` budget caps
//!   (`max_blocks`, `max_txs`, `max_bytes`).
//! - Runtime-loaded real mainnet `fixtures/nu7.zref` blocks verifying coinbase skipping,
//!   non-coinbase extraction, and deterministic budget truncation.
//!
//! Provenance and licensing:
//! - ZIP 203, ZIP 239, ZIP 248, ZIP 273, ZIP 280, ZIP 317 Rev 3 (MIT License).
//! - Real mainnet blocks loaded in tests only from `fixtures/nu7.zref` via
//!   `src/audit/reference.zig`.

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
const funding = @import("../consensus/root.zig").funding;
const ledger = @import("../state/root.zig").ledger;
const txpool = @import("../mempool/root.zig").pool;
const node = @import("host.zig");
const journal = @import("../storage/root.zig").journal;
const regtest = @import("regtest/root.zig");
const service = @import("service.zig");
const bonsai = @import("../crypto/root.zig").bonsai;
const v7 = @import("../chain/root.zig").v7;
const bridge = @import("../state/root.zig").v7_bridge;
const v7_ledger = @import("../state/root.zig").v7_ledger;
const reorg = @import("reorg.zig");

const Op = script.Op;
const now_sec: u32 = 1_750_000_000;
const disk_bytes: u32 = 256 * 1024;

// -----------------------------------------------------------------------------
// Deterministic Crypto, V4/V7 Transaction Builders, and Trial Node Harness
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

fn secp_sign_der(sk_u64: u64, msg_digest: c.Hash, out: *[73]u8) []const u8 {
    assert(sk_u64 != 0);
    var sk_bytes: [32]u8 = @splat(0);
    std.mem.writeInt(u64, sk_bytes[24..32], sk_u64, .big);
    const sk = Secp256k1.scalar.Scalar.fromBytes(sk_bytes, .big) catch unreachable;
    const z = Secp256k1.scalar.Scalar.fromBytes(msg_digest, .big) catch unreachable;
    var k_seed: [64]u8 = undefined;
    @memcpy(k_seed[0..32], &sk_bytes);
    @memcpy(k_seed[32..64], &msg_digest);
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

fn make_hashlock_pq_body(preimage: []const u8) [35]u8 {
    assert(preimage.len > 0 and preimage.len <= 64);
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

fn make_hashlock_pq_script(out: *[128]u8, preimage: []const u8, body: []const u8) ![]const u8 {
    assert(preimage.len > 0 and preimage.len <= 0x4b);
    assert(body.len > 0 and body.len <= 0x4b);
    var w = c.Writer{ .bytes = out };
    try w.int(u8, @intCast(preimage.len));
    try w.put(preimage);
    try w.int(u8, @intCast(body.len));
    try w.put(body);
    return w.written();
}

fn build_v4_tx(
    out: []u8,
    prev_hash: c.Hash,
    prev_idx: u32,
    amount: i64,
    expiry: u32,
    salt: u8,
) ![]const u8 {
    assert(out.len >= 128);
    assert(amount > 0);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&prev_hash);
    try w.int(u32, prev_idx);
    try w.compact(0);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(i64, amount);
    try w.compact(2);
    try w.int(u8, Op.one);
    try w.int(u8, if (salt == 0) Op.nop else Op.nop);
    try w.int(u32, 0);
    try w.int(u32, expiry);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 0 });
    return w.written();
}

fn build_v4_tx_distinct(
    out: []u8,
    prev_hash: c.Hash,
    prev_idx: u32,
    amount: i64,
    expiry: u32,
    lock_time: u32,
) ![]const u8 {
    assert(out.len >= 128);
    assert(amount > 0);
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1);
    try w.put(&prev_hash);
    try w.int(u32, prev_idx);
    try w.compact(0);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(i64, amount);
    try w.compact(1);
    try w.int(u8, Op.one);
    try w.int(u32, lock_time);
    try w.int(u32, expiry);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 0 });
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
    expiry: u32 = 0,
    lock_time: u32 = 0,
    leg_in: []const LegInSpec = &.{},
    leg_out: []const LegOutSpec = &.{},
    pq_in: []const LegInSpec = &.{},
    pq_out: []const PqOutSpec = &.{},
    delta_t: i64 = 0,
    delta_fee: i64 = 0,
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

fn build_v7_tx(out: []u8, spec: V7Spec) ![]const u8 {
    var te_buf: [4096]u8 = undefined;
    var ta_buf: [4096]u8 = undefined;
    const te = try build_v7_t_effects(&te_buf, spec);
    const ta = try build_v7_t_auth(&ta_buf, spec);

    var w = c.Writer{ .bytes = out };
    try w.int(u32, v7.header_word);
    try w.int(u32, v7.version_group_id);
    try w.int(u32, v7.nu8_branch_id);
    try w.int(u32, spec.expiry);

    const d_cnt: u32 = @as(u32, @intFromBool(spec.delta_t != 0)) +
        @as(u32, @intFromBool(spec.delta_fee != 0));
    try w.compact(d_cnt);
    if (spec.delta_t != 0) {
        try w.compact(v7.bundle_transparent);
        try w.compact(0);
        try w.int(i64, spec.delta_t);
    }
    if (spec.delta_fee != 0) {
        try w.compact(v7.bundle_fee);
        try w.compact(0);
        try w.int(i64, spec.delta_fee);
    }
    try w.compact(1);
    try w.compact(v7.bundle_transparent);
    try w.compact(0);
    try w.compact(te.len);
    try w.put(te);

    try w.compact(@intFromBool(ta.len > 0));
    if (ta.len > 0) {
        try w.compact(v7.bundle_transparent);
        try w.compact(0);
        try w.compact(ta.len);
        try w.put(ta);
    }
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

    var tmp: [4096]u8 = undefined;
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

const AuxPoolLimits: txpool.Limits = .{
    .max_txs = 32,
    .max_bytes = 128 * 1024,
    .max_tx_bytes = 64 * 1024,
    .max_conflicts = 128,
    .max_edges = 64,
    .txid_buckets = 64,
    .conflict_buckets = 256,
};

const Harness = struct {
    host: node.Trial,
    host_mem: node.Trial.Memory,
    svc: service.Trial,
    svc_mem: service.Memory,
    aux_mem: txpool.Memory(AuxPoolLimits),
    aux_asm: regtest.Workspace,
    fork_raw: [c.max_block]u8,
    staged: [disk_bytes]u8,
    durable: [disk_bytes]u8,
    disk: journal.FaultStore,
    tag_seq: u64 = 100,

    fn open(self: *Harness, seed: u64, modern: bool) !void {
        self.disk = journal.FaultStore.init(&self.staged, &self.durable);
        try self.host.open_profile(
            &self.host_mem,
            &self.disk,
            .regtest,
            @splat(1),
            now_sec,
            modern,
        );
        try self.svc.init(&self.host, &self.svc_mem, seed);
        self.tag_seq = 100;
        assert(self.host.modern == modern);
        assert(self.svc.pending.pool.count == 0);
    }

    fn seed_legacy(self: *Harness, hash: c.Hash, vout: u32, amt: i64, spk: []const u8) !void {
        assert(amt > 0);
        try self.host.index.begin(self.host.index.stamp);
        try self.host.index.insert(idx.outpoint(hash, vout), .{
            .amount = amt,
            .height = 1,
            .coinbase = false,
            .script = spk,
        });
        self.host.head.balances[0] += amt;
        self.host.index.publish(self.host.head.chain.tip);
        self.svc.pending.stamp = self.host.index.stamp;
        assert(self.host.index.state == .published);
    }

    fn seed_pq_ns9(self: *Harness, hash: c.Hash, vout: u32, amt: i64, commit: c.Hash) !void {
        assert(amt > 0);
        const lock = v7_ledger.encode_pq_lock(.{
            .format = bonsai.pq_format_0,
            .scheme = bonsai.pq_scheme_bonsai,
            .commitment = commit,
        });
        try self.host.index.begin(self.host.index.stamp);
        try self.host.index.insert(v7_ledger.pq_outpoint(hash, vout), .{
            .amount = amt,
            .height = 1,
            .coinbase = false,
            .script = &lock,
        });
        self.host.head.balances[0] += amt;
        self.host.index.publish(self.host.head.chain.tip);
        self.svc.pending.stamp = self.host.index.stamp;
        assert(self.host.index.state == .published);
    }

    const ForkTx = struct {
        raw: []const u8,
        fee: u64 = 20_000,
    };

    fn mine_on_fork(
        self: *Harness,
        lease: @import("branch.zig").Lease,
        txs: []const ForkTx,
    ) !void {
        const cand = try self.host.candidate(lease);
        var aux_pool = self.aux_mem.init();
        const next_h = cand.head.chain.height + 1;
        for (txs) |item| {
            _ = try aux_pool.insert_bytes(item.raw, .{ .fee = item.fee }, next_h);
        }
        self.tag_seq += 1;
        const params: regtest.Params = .{
            .tag = self.tag_seq,
            .nonce = self.tag_seq ^ 0x55aa_1234_9876_fedc,
        };
        const tmpl = if (self.host.modern) &regtest.modern_template else &regtest.template;
        const blk = try tmpl(&cand.head, params, &aux_pool, &self.aux_asm, &self.fork_raw);
        try self.host.extend_fork(lease, blk, now_sec);
        assert(cand.head.chain.height == next_h);
        assert(blk.len <= self.fork_raw.len);
    }
};

// -----------------------------------------------------------------------------
// 1. Ordinary Regtest Reorg: Parent/Child, Conflict, Shared, Expiry, Mining
// -----------------------------------------------------------------------------

test "txpool_reorg: ordinary regtest parent-child, conflict, already-confirmed, and expiry" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    try h.open(0x1010, false);
    _ = try h.svc.generate(1, now_sec); // height 1 (common ancestor)

    const u_parent = make_hash(101);
    const u_conflict = make_hash(102);
    const u_shared = make_hash(103);
    const u_expiring = make_hash(104);
    try h.seed_legacy(u_parent, 0, 10_000_000, &.{Op.one});
    try h.seed_legacy(u_conflict, 0, 10_000_000, &.{Op.one});
    try h.seed_legacy(u_shared, 0, 10_000_000, &.{Op.one});
    try h.seed_legacy(u_expiring, 0, 10_000_000, &.{Op.one});

    // Losing branch A block 2: parent, conflict_a, shared, expiring (expiry=4).
    var b_p: [256]u8 = undefined;
    var b_ca: [256]u8 = undefined;
    var b_sh: [256]u8 = undefined;
    var b_ex: [256]u8 = undefined;
    const raw_p = try build_v4_tx_distinct(&b_p, u_parent, 0, 9_980_000, 0, 0);
    const raw_ca = try build_v4_tx_distinct(&b_ca, u_conflict, 0, 9_980_000, 0, 1);
    const raw_sh = try build_v4_tx_distinct(&b_sh, u_shared, 0, 9_980_000, 0, 0);
    const raw_ex = try build_v4_tx_distinct(&b_ex, u_expiring, 0, 9_980_000, 4, 0);

    const rec_p = try h.svc.submit(raw_p, now_sec);
    _ = try h.svc.submit(raw_ca, now_sec);
    _ = try h.svc.submit(raw_sh, now_sec);
    _ = try h.svc.submit(raw_ex, now_sec);
    _ = try h.svc.generate(1, now_sec); // height 2 (mines all 4)
    try testing.expectEqual(@as(u32, 0), h.svc.pending.pool.count);

    // Losing branch A block 3: child spending parent:0 across blocks!
    var b_c: [256]u8 = undefined;
    const raw_c = try build_v4_tx_distinct(&b_c, rec_p.ids.txid, 0, 9_960_000, 0, 0);
    const rec_c = try h.svc.submit(raw_c, now_sec);
    _ = try h.svc.generate(1, now_sec); // height 3 (mines child)
    try testing.expectEqual(@as(u32, 3), h.host.catalog.height);

    // Build strictly heavier winning branch B (heights 2', 3', 4' = 3 blocks > 2 blocks).
    const lease = try h.host.open_fork(1, now_sec);
    var b_cb: [256]u8 = undefined;
    const raw_cb = try build_v4_tx_distinct(&b_cb, u_conflict, 0, 9_970_000, 0, 2);
    try h.mine_on_fork(lease, &.{
        .{ .raw = raw_sh, .fee = 20_000 },
        .{ .raw = raw_cb, .fee = 30_000 },
    }); // 2': confirms shared + conflicts conflict_a
    try h.mine_on_fork(lease, &.{}); // 3'
    try h.mine_on_fork(lease, &.{}); // 4' (next_height = 5 > expiry 4!)

    const report = try reorg.select_fork_and_replay(&h.svc, lease, now_sec, .{});
    report.assert_consistent();
    try testing.expectEqual(@as(u32, 1), report.base_height);
    try testing.expectEqual(@as(u32, 3), report.old_height);
    try testing.expectEqual(@as(u32, 4), report.new_height);
    try testing.expectEqual(@as(u32, 2), report.blocks_removed);
    try testing.expectEqual(@as(u32, 2), report.blocks_scanned);
    try testing.expectEqual(@as(u32, 2), report.coinbases_skipped);
    try testing.expectEqual(@as(u32, 5), report.examined);
    try testing.expectEqual(@as(u32, 2), report.admitted);
    try testing.expectEqual(@as(u32, 0), report.admitted_v7);
    try testing.expectEqual(@as(u32, 1), report.already_confirmed);
    try testing.expectEqual(@as(u32, 1), report.conflicted);
    try testing.expectEqual(@as(u32, 1), report.expired);
    try testing.expectEqual(@as(u32, 0), report.capacity_dropped);
    try testing.expectEqual(@as(u32, 0), report.rejected);
    try testing.expect(!report.truncated);

    // Verify parent and child are in mempool with intact dependency edge & announcements.
    try testing.expectEqual(@as(u32, 2), h.svc.pending.pool.count);
    try testing.expect(h.svc.pending.pool.contains_txid(rec_p.ids.txid));
    try testing.expect(h.svc.pending.pool.contains_txid(rec_c.ids.txid));
    try testing.expectEqual(@as(u32, 1), h.svc.pending.pool.get(rec_c.ids.txid).?.parent_count);
    try testing.expectEqual(@as(usize, 2), h.svc.drain_announcements().len);

    // Mining 1 block on top of winning branch B confirms BOTH replayed parent & child!
    _ = try h.svc.generate(1, now_sec);
    try testing.expectEqual(@as(u32, 0), h.svc.pending.pool.count);
    try testing.expect(h.svc.lookup.lookup(rec_p.ids.txid) != null);
    try testing.expect(h.svc.lookup.lookup(rec_c.ids.txid) != null);
}

// -----------------------------------------------------------------------------
// 2. Modern Regtest NU8 V7 Reorg: Signed P2PKH, PQ ns-9, Dual Child, Conflict, Expiry
// -----------------------------------------------------------------------------

test "txpool_reorg: modern regtest NU8 v7 P2PKH + PQ parent-child, conflict, and expiry" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    try h.open(0x2020, true);
    _ = try h.svc.generate(25, now_sec); // height 25 (NU8 active at 25 -> next_height 26)

    const sk: u64 = 0x9191;
    const spk = p2pkh_script(sk);
    const pq_body = make_hashlock_pq_body("reorg-v7-pq");
    const pq_commit = try bonsai.body_commitment(&pq_body);
    var pq_sig_buf: [128]u8 = undefined;
    const pq_ssig = try make_hashlock_pq_script(&pq_sig_buf, "reorg-v7-pq", &pq_body);

    const u_p2pkh = make_hash(201);
    const u_pq_conf = make_hash(202);
    const u_shared = make_hash(203);
    const u_exp = make_hash(204);
    try h.seed_legacy(u_p2pkh, 0, 25_000_000, &spk);
    try h.seed_pq_ns9(u_pq_conf, 0, 10_000_000, pq_commit);
    try h.seed_legacy(u_shared, 0, 10_000_000, &.{Op.one});
    try h.seed_legacy(u_exp, 0, 10_000_000, &.{Op.one});

    // Losing branch A block 26: signed v7 P2PKH parent (leg+pq out), PQ spend, shared, expiring.
    var b_vp: [4096]u8 = undefined;
    var b_pqa: [4096]u8 = undefined;
    var b_vsh: [4096]u8 = undefined;
    var b_vex: [4096]u8 = undefined;
    const raw_vp = try sign_v7_p2pkh(
        &b_vp,
        u_p2pkh,
        0,
        25_000_000,
        sk,
        &.{.{ .value = 15_000_000, .script = &spk }},
        &.{.{ .value = 9_990_000, .commitment = pq_commit }},
        &.{},
        &.{},
        10_000,
        100,
    );
    const raw_pqa = try build_v7_tx(&b_pqa, .{
        .expiry = 100,
        .pq_in = &.{.{ .hash = u_pq_conf, .index = 0, .script_sig = pq_ssig }},
        .leg_out = &.{.{ .value = 9_980_000, .script = &spk }},
        .delta_t = 20_000,
        .delta_fee = -20_000,
    });
    const raw_vsh = try build_v7_tx(&b_vsh, .{
        .expiry = 100,
        .leg_in = &.{.{ .hash = u_shared, .index = 0, .script_sig = &.{} }},
        .leg_out = &.{.{ .value = 9_990_000, .script = &spk }},
        .delta_t = 10_000,
        .delta_fee = -10_000,
    });
    const raw_vex = try build_v7_tx(&b_vex, .{
        .expiry = 28,
        .leg_in = &.{.{ .hash = u_exp, .index = 0, .script_sig = &.{} }},
        .leg_out = &.{.{ .value = 9_990_000, .script = &spk }},
        .delta_t = 10_000,
        .delta_fee = -10_000,
    });
    const rec_vp = try h.svc.submit(raw_vp, now_sec);
    _ = try h.svc.submit(raw_pqa, now_sec);
    _ = try h.svc.submit(raw_vsh, now_sec);
    _ = try h.svc.submit(raw_vex, now_sec);
    _ = try h.svc.generate(1, now_sec); // height 26

    // Losing branch A block 27: signed v7 child spending BOTH legacy out 0 + PQ out 1 of parent!
    var b_vc: [4096]u8 = undefined;
    const raw_vc = try sign_v7_p2pkh(
        &b_vc,
        rec_vp.ids.txid,
        0,
        15_000_000,
        sk,
        &.{.{ .value = 24_970_000, .script = &spk }},
        &.{},
        &.{.{ .hash = rec_vp.ids.txid, .index = 1, .script_sig = pq_ssig }},
        &.{.{
            .value = 9_990_000,
            .format = bonsai.pq_format_0,
            .scheme = bonsai.pq_scheme_bonsai,
            .commitment = pq_commit,
        }},
        20_000,
        100,
    );
    const rec_vc = try h.svc.submit(raw_vc, now_sec);
    _ = try h.svc.generate(1, now_sec); // height 27

    // Winning branch B from base 25 (heights 26', 27', 28' = 3 blocks > 2 blocks).
    const lease = try h.host.open_fork(25, now_sec);
    var b_pqb: [4096]u8 = undefined;
    const raw_pqb = try build_v7_tx(&b_pqb, .{
        .expiry = 100,
        .pq_in = &.{.{ .hash = u_pq_conf, .index = 0, .script_sig = pq_ssig }},
        .leg_out = &.{.{ .value = 9_970_000, .script = &spk }},
        .delta_t = 30_000,
        .delta_fee = -30_000,
    });
    try h.mine_on_fork(lease, &.{
        .{ .raw = raw_vsh, .fee = 10_000 },
        .{ .raw = raw_pqb, .fee = 30_000 },
    }); // 26'
    try h.mine_on_fork(lease, &.{}); // 27'
    try h.mine_on_fork(lease, &.{}); // 28' (next_height = 29 > expiry 28!)

    // Split zero-copy path: Snapshot.capture -> select_fork -> replay_snapshot!
    var snap = try reorg.Snapshot.capture(&h.host, lease);
    const removed = try h.host.select_fork(lease);
    try testing.expectEqual(@as(u32, 2), removed);
    const report = try reorg.replay_snapshot(&snap, &h.svc, now_sec, .{});
    report.assert_consistent();

    try testing.expectEqual(@as(u32, 2), report.admitted);
    try testing.expectEqual(@as(u32, 2), report.admitted_v7);
    try testing.expectEqual(@as(u32, 1), report.already_confirmed);
    try testing.expectEqual(@as(u32, 1), report.conflicted);
    try testing.expectEqual(@as(u32, 1), report.expired);
    try testing.expectEqual(@as(u32, 2), report.coinbases_skipped);
    try testing.expect(h.svc.pending.pool.contains_wtxid(rec_vp.ids));
    try testing.expect(h.svc.pending.pool.contains_wtxid(rec_vc.ids));
    try testing.expectEqual(@as(u32, 1), h.svc.pending.pool.get(rec_vc.ids.txid).?.parent_count);
    try testing.expect(!h.svc.pending.pool.has_unspent_pq_output(.{
        .hash = rec_vp.ids.txid,
        .index = 1,
    }));

    // Consumed snapshot cannot be replayed a second time.
    try testing.expectError(
        error.SnapshotConsumed,
        reorg.replay_snapshot(&snap, &h.svc, now_sec, .{}),
    );
}

// -----------------------------------------------------------------------------
// 3. Equal-Work No-Replay, Stale Bank Binding, and Inactive-Bank Reuse Guard
// -----------------------------------------------------------------------------

test "txpool_reorg: no replay on equal branch and fail-closed stale bank binding" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    try h.open(0x3030, false);
    _ = try h.svc.generate(1, now_sec);

    const utxo1 = make_hash(301);
    try h.seed_legacy(utxo1, 0, 10_000_000, &.{Op.one});
    var b1: [256]u8 = undefined;
    const r1 = try build_v4_tx(&b1, utxo1, 0, 9_980_000, 0, 0);
    _ = try h.svc.submit(r1, now_sec);
    _ = try h.svc.generate(1, now_sec); // height 2 (1 block above base 1)

    // Equal-work branch (1 block above base 1) MUST NOT switch and MUST NOT replay!
    const lease = try h.host.open_fork(1, now_sec);
    try h.mine_on_fork(lease, &.{}); // height 2' (equal work)
    const tip_before = h.host.catalog.tip();
    const stamp_before = h.host.index.stamp;

    var snap = try reorg.Snapshot.capture(&h.host, lease);
    try testing.expectError(
        error.InsufficientWork,
        reorg.select_fork_and_replay(&h.svc, lease, now_sec, .{}),
    );
    try testing.expect(h.host.index.stamp.same(stamp_before));
    try testing.expectEqual(tip_before, h.host.catalog.tip());
    try testing.expectEqual(@as(u32, 0), h.svc.pending.pool.count);

    // Calling replay_snapshot before any fork switch fails closed with NoForkSelected!
    try testing.expectError(
        error.NoForkSelected,
        reorg.replay_snapshot(&snap, &h.svc, now_sec, .{}),
    );

    // Now make branch heavier (height 3'), select fork, then immediately open a NEW fork
    // which overwrites the inactive bank -> zero-copy Snapshot MUST fail with StaleSnapshot!
    try h.mine_on_fork(lease, &.{}); // height 3'
    _ = try h.host.select_fork(lease);
    _ = try h.host.open_fork(1, now_sec); // reuses inactive bank!
    try testing.expectError(
        error.StaleSnapshot,
        reorg.replay_snapshot(&snap, &h.svc, now_sec, .{}),
    );
    try testing.expectEqual(@as(u32, 0), h.svc.pending.pool.count);
}

// -----------------------------------------------------------------------------
// 4. Caller-Owned Buffer(limits): Survives open_fork & Raw Removed Blocks API
// -----------------------------------------------------------------------------

test "txpool_reorg: Buffer capture_from_host survives open_fork and raw blocks fail closed" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    try h.open(0x4040, false);
    _ = try h.svc.generate(1, now_sec);

    const utxo1 = make_hash(401);
    const utxo2 = make_hash(402);
    try h.seed_legacy(utxo1, 0, 10_000_000, &.{Op.one});
    try h.seed_legacy(utxo2, 0, 10_000_000, &.{Op.one});

    var b1: [256]u8 = undefined;
    var b2: [256]u8 = undefined;
    const raw1 = try build_v4_tx_distinct(&b1, utxo1, 0, 9_980_000, 0, 0);
    const raw2 = try build_v4_tx_distinct(&b2, utxo2, 0, 9_980_000, 0, 0);
    const id1 = (try h.svc.submit(raw1, now_sec)).ids;
    const id2 = (try h.svc.submit(raw2, now_sec)).ids;
    _ = try h.svc.generate(1, now_sec); // height 2

    const lease = try h.host.open_fork(1, now_sec);
    try h.mine_on_fork(lease, &.{}); // 2'
    try h.mine_on_fork(lease, &.{}); // 3'

    const SmallBuf = reorg.Buffer(.{ .max_blocks = 8, .max_txs = 16, .max_bytes = 8 * 1024 });
    var buf: SmallBuf = .{};
    const collected = try buf.capture_from_host(&h.host, lease);
    try testing.expectEqual(@as(u32, 1), collected.blocks_scanned);
    try testing.expectEqual(@as(u32, 1), collected.coinbases_skipped);
    try testing.expectEqual(@as(u32, 2), collected.txs_captured);

    // Save raw losing block & binding for capture_raw_blocks check below.
    var saved_blk: [4096]u8 = undefined;
    const raw_losing = try h.host.catalog.at(2);
    @memcpy(saved_blk[0..raw_losing.len], raw_losing);
    const saved_binding = buf.binding;

    _ = try h.host.select_fork(lease);
    // Open another fork reusing the inactive bank — Buffer still replays safely!
    _ = try h.host.open_fork(1, now_sec);
    const rep = try buf.replay(&h.svc, now_sec);
    rep.assert_consistent();
    try testing.expectEqual(@as(u32, 2), rep.admitted);
    try testing.expect(h.svc.pending.pool.contains_txid(id1.txid));
    try testing.expect(h.svc.pending.pool.contains_txid(id2.txid));

    // Malformed raw block in capture_raw_blocks fails closed without partial buffer mutation!
    var raw_buf: SmallBuf = .{};
    try testing.expectError(
        error.MalformedBlock,
        raw_buf.capture_raw_blocks(.regtest, &.{saved_blk[0 .. raw_losing.len - 5]}, saved_binding),
    );
    try testing.expect(!raw_buf.has_binding);
    try testing.expectEqual(@as(u32, 0), raw_buf.count);

    // Valid raw block captures cleanly and replays (both txs are now AlreadyPresent in pool).
    const c2 = try raw_buf.capture_raw_blocks(
        .regtest,
        &.{saved_blk[0..raw_losing.len]},
        saved_binding,
    );
    try testing.expectEqual(@as(u32, 2), c2.txs_captured);
    const rep2 = try raw_buf.replay(&h.svc, now_sec);
    rep2.assert_consistent();
    try testing.expectEqual(@as(u32, 2), rep2.already_present);
    try testing.expectEqual(@as(u32, 0), rep2.admitted);
}

// -----------------------------------------------------------------------------
// 5. Real Service.submit() Mempool Capacity & Explicit Replay Limits
// -----------------------------------------------------------------------------

test "txpool_reorg: real Service.submit() mempool TxCapacity and explicit Limits bounds" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    try h.open(0x5050, false);
    _ = try h.svc.generate(1, now_sec);

    // Seed all 5 UTXOs at common ancestor height 1, then mine 5 txs across blocks 2 and 3.
    for (0..5) |i| {
        try h.seed_legacy(make_hash(500 + i), 0, 10_000_000, &.{Op.one});
    }
    var buf: [256]u8 = undefined;
    for (0..5) |i| {
        const raw = try build_v4_tx_distinct(&buf, make_hash(500 + i), 0, 9_980_000, 0, 0);
        _ = try h.svc.submit(raw, now_sec);
        if (i == 2 or i == 4) _ = try h.svc.generate(1, now_sec);
    }
    try testing.expectEqual(@as(u32, 3), h.host.catalog.height);

    const lease = try h.host.open_fork(1, now_sec);
    try h.mine_on_fork(lease, &.{}); // 2'
    try h.mine_on_fork(lease, &.{}); // 3'
    try h.mine_on_fork(lease, &.{}); // 4'

    var snap_cap = try reorg.Snapshot.capture(&h.host, lease);
    var snap_blk = snap_cap;
    var snap_txs = snap_cap;
    var snap_bytes = snap_cap;
    _ = try h.host.select_fork(lease);

    // A) Tight mempool capacity (max_txs = 2) -> Service.submit admits 2, drops 3 via TxCapacity!
    const TightPool = txpool.Memory(.{
        .max_txs = 2,
        .max_bytes = 4096,
        .max_tx_bytes = 2048,
        .max_conflicts = 16,
        .max_edges = 8,
        .txid_buckets = 4,
        .conflict_buckets = 32,
    });
    var tight_mem: TightPool = undefined;
    h.svc.pending.pool = tight_mem.init();
    const rep_cap = try reorg.replay_snapshot(&snap_cap, &h.svc, now_sec, .{});
    rep_cap.assert_consistent();
    try testing.expectEqual(@as(u32, 5), rep_cap.examined);
    try testing.expectEqual(@as(u32, 2), rep_cap.admitted);
    try testing.expectEqual(@as(u32, 3), rep_cap.capacity_dropped);
    try testing.expectEqual(@as(u32, 2), h.svc.pending.pool.count);

    // Restore full pool for explicit Limits truncation tests.
    h.svc.pending.pool = h.svc_mem.storage.init();
    h.svc.event_count = 0;

    // B) max_blocks = 1 scans only block 2 (3 txs) and skips block 3.
    const rep_blk = try reorg.replay_snapshot(&snap_blk, &h.svc, now_sec, .{ .max_blocks = 1 });
    rep_blk.assert_consistent();
    try testing.expectEqual(@as(u32, 1), rep_blk.blocks_scanned);
    try testing.expectEqual(@as(u32, 1), rep_blk.skipped_budget_blocks);
    try testing.expectEqual(@as(u32, 3), rep_blk.admitted);
    try testing.expect(rep_blk.truncated);

    // C) max_txs = 2 replays only 2 txs and skips 3.
    h.svc.pending.pool.clear();
    h.svc.event_count = 0;
    const rep_txs = try reorg.replay_snapshot(&snap_txs, &h.svc, now_sec, .{ .max_txs = 2 });
    rep_txs.assert_consistent();
    try testing.expectEqual(@as(u32, 2), rep_txs.admitted);
    try testing.expectEqual(@as(u32, 3), rep_txs.skipped_budget_txs);
    try testing.expect(rep_txs.truncated);

    // D) max_bytes = 220 caps replay strictly within 220 cumulative bytes.
    h.svc.pending.pool.clear();
    h.svc.event_count = 0;
    const rep_bytes = try reorg.replay_snapshot(
        &snap_bytes,
        &h.svc,
        now_sec,
        .{ .max_bytes = 220 },
    );
    rep_bytes.assert_consistent();
    try testing.expect(rep_bytes.examined_bytes <= 220);
    try testing.expect(rep_bytes.skipped_budget_txs >= 1);
    try testing.expect(rep_bytes.truncated);
}

// -----------------------------------------------------------------------------
// 6. Real Mainnet fixtures/nu7.zref Non-Coinbase Extraction & Budget Bounds
// -----------------------------------------------------------------------------

test "txpool_reorg: real mainnet fixtures/nu7.zref extraction, coinbase skipping, and truncation" {
    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    var ref_reader = try reference.Reader.init(data);
    var blocks: [3][]const u8 = undefined;
    var expected_non_cb: u32 = 0;
    var picked: usize = 0;
    for (0..reference.count) |_| {
        const rec = try ref_reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        if (parsed.count < 3) continue;
        blocks[picked] = rec.bytes;
        expected_non_cb += parsed.count - 1;
        picked += 1;
        if (picked == blocks.len) break;
    }
    try testing.expectEqual(@as(usize, 3), picked);

    const dummy_binding: reorg.Binding = .{
        .session = @splat(1),
        .lease_sequence = 1,
        .old_side = 0,
        .old_stamp = .{ .tip = make_hash(1), .generation = 1 },
        .base_height = 100,
        .old_height = 103,
        .ancestor_hash = make_hash(2),
        .losing_tip = make_hash(3),
    };

    const FullBuf = reorg.Buffer(.{
        .max_blocks = 8,
        .max_txs = 512,
        .max_bytes = 2 * 1024 * 1024,
    });
    const full = try testing.allocator.create(FullBuf);
    defer testing.allocator.destroy(full);
    full.* = .{};
    const c_full = try full.capture_raw_blocks(.mainnet, &blocks, dummy_binding);
    try testing.expectEqual(@as(u32, 3), c_full.blocks_scanned);
    try testing.expectEqual(@as(u32, 3), c_full.coinbases_skipped);
    try testing.expectEqual(expected_non_cb, c_full.txs_captured);
    try testing.expect(!c_full.truncated);

    // Verify every captured mainnet tx decodes cleanly and is NOT a coinbase.
    for (full.entries[0..full.count]) |e| {
        const raw = full.bytes[e.offset..][0..e.len];
        const decoded = try bridge.LedgerTx.decode(raw);
        try testing.expect(!decoded.is_coinbase());
    }

    // Tight budget buffer truncates deterministically without erroring.
    const TightBuf = reorg.Buffer(.{ .max_blocks = 8, .max_txs = 4, .max_bytes = 64 * 1024 });
    const tight = try testing.allocator.create(TightBuf);
    defer testing.allocator.destroy(tight);
    tight.* = .{};
    const c_tight = try tight.capture_raw_blocks(.mainnet, &blocks, dummy_binding);
    try testing.expectEqual(@as(u32, 4), c_tight.txs_captured);
    try testing.expectEqual(expected_non_cb - 4, c_tight.skipped_budget_txs);
    try testing.expect(c_tight.truncated);
}

test "one queue step per turn, disconnected parent precedes a still pending child" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    try h.open(821, false);
    _ = try h.svc.generate(1, now_sec);
    const original = make_hash(720);
    try h.seed_legacy(original, 0, 10_000_000, &.{Op.one});
    var a: [256]u8 = undefined;
    var b: [256]u8 = undefined;
    const parent = try build_v4_tx_distinct(&a, original, 0, 9_980_000, 0, 0);
    const pid = (try h.svc.submit(parent, now_sec)).ids.txid;
    _ = try h.svc.generate(1, now_sec);
    const child = try build_v4_tx_distinct(&b, pid, 0, 9_960_000, 0, 0);
    const cid = (try h.svc.submit(child, now_sec)).ids.txid;
    try testing.expectEqual(1, h.svc.pending.pool.count);

    const queue = &h.svc_mem.replay;
    const lease = try h.host.open_fork(1, now_sec);
    try h.mine_on_fork(lease, &.{});
    try testing.expectError(error.InsufficientWork, h.svc.select_fork(lease));
    try testing.expect(!queue.active());
    try testing.expect(h.svc.pending.pool.contains_txid(cid));
    try h.mine_on_fork(lease, &.{});
    try testing.expectEqual(1, try h.svc.select_fork(lease));
    try h.svc.refresh();
    try testing.expectEqual(0, h.svc.pending.pool.count);
    try testing.expectEqual(1, queue.previous_pool);

    try h.svc.requeue_pending(now_sec);
    try testing.expect(queue.active());
    try testing.expect(h.svc.pending.pool.contains_txid(pid));
    try testing.expect(!h.svc.pending.pool.contains_txid(cid));
    try h.svc.requeue_pending(now_sec);
    try testing.expect(!queue.active());
    try testing.expectEqual(2, queue.report.admitted);
    try testing.expectEqual(1, h.svc.pending.pool.get(cid).?.parent_count);
    try testing.expectEqual(2, h.svc.drain_announcements().len);
    try h.svc.requeue_pending(now_sec);
    try testing.expectEqual(0, h.svc.drain_announcements().len);
    try testing.expectEqual(0, h.svc.replay_failures);
}

// Independently serialized Modern Regtest payments. The signer is not part of the node.
// See tools/interop/pq_test.py for fixture provenance, sighashes and stock interoperability checks.
const PqPayment = struct {
    raw: []const u8,
    ids: txpool.Ids,

    fn chain() ![3]PqPayment {
        const bytes = @embedFile("../testdata/pq/bonsai-v7.bin");
        const names = [_][]const u8{
            "fa56d3e1dd53817c8cc5252c74b252fc22fb341984fe65e347fba0388c123f13",
            "50c84149ce9116e70bc1c3da2e476046eb49c8c5434972d93d036d234ea0008e",
            "ab6c15e922e73e7e14a9e9a8d3129bb40b1bae698f75d7d7fa1132b482fafc69",
        };
        var result: [3]PqPayment = undefined;
        var reader = try c.Reader.init(bytes);
        for (&result, names) |*item, name| {
            const size = try reader.int(u16);
            const raw = try reader.take(size);
            const parsed = try bridge.V7Tx.decode(raw);
            item.* = .{ .raw = raw, .ids = parsed.ids() };
            try testing.expectEqual(try c.parse_hash(name), item.ids.txid);
        }
        try testing.expectEqual(0, reader.left());
        assert(result[1].raw.len > bonsai.signature_bytes);
        assert(result[2].raw.len > result[1].raw.len);
        return result;
    }

    fn submit(self: PqPayment, h: *Harness) !void {
        const before = h.svc.pending.pool.count;
        const receipt = try h.svc.submit(self.raw, now_sec);
        try testing.expectEqual(self.ids, receipt.ids);
        try testing.expectEqual(before + 1, h.svc.pending.pool.count);
        assert(h.svc.pending.pool.contains_txid(self.ids.txid));
        assert(h.svc.pending.stamp.same(h.host.index.stamp));
    }

    fn bad_signature(self: PqPayment, h: *Harness, offset: u32, expected: anyerror) !void {
        assert(self.raw.len <= 8192);
        assert(offset < self.raw.len);
        var raw: [8192]u8 = undefined;
        const copy = raw[0..self.raw.len];
        @memcpy(copy, self.raw);
        copy[offset] ^= 1;
        const altered = (try bridge.V7Tx.decode(copy)).ids();
        try testing.expectEqual(self.ids.txid, altered.txid);
        try testing.expect(!std.mem.eql(u8, &self.ids.auth, &altered.auth));
        const count = h.svc.pending.pool.count;
        const stamp = h.host.index.stamp;
        try testing.expectError(expected, h.svc.submit(copy, now_sec));
        try testing.expectEqual(count, h.svc.pending.pool.count);
        try testing.expect(!h.svc.pending.pool.contains_txid(self.ids.txid));
        try testing.expect(stamp.same(h.host.index.stamp));
    }
};

fn fund_pq_payment(h: *Harness, fund: PqPayment) !void {
    const source = try c.parse_hash(
        "535072a874a96d20dd71b46c049250b9b9ea48087faae1549485d58c3a806e1e",
    );
    try h.open(19, true);
    var random = @import("../common/root.zig").seed.Random{ .state = 19 };
    const params = regtest.Params{ .tag = random.next(), .nonce = random.next() };
    const first = try regtest.modern_candidate(&h.host.head, params, &h.aux_asm, &h.fork_raw);
    try h.svc.accept(first, now_sec);
    try testing.expectEqual(source, h.svc.lookup.block_entry(1, 0).?.txid);
    _ = try h.svc.generate(98, now_sec);
    try testing.expectError(error.ImmatureCoinbase, h.svc.submit(fund.raw, now_sec));
    _ = try h.svc.generate(1, now_sec);
    try fund.submit(h);
    _ = try h.svc.generate(1, now_sec);
    const index = &h.host.index;
    const legacy = try index.lookup(idx.outpoint(fund.ids.txid, 0), false);
    const pq = try index.lookup(v7_ledger.pq_outpoint(fund.ids.txid, 1), false);
    try testing.expectEqual(1_000_000, legacy.amount);
    try testing.expectEqual(207_233_333, pq.amount);
    try testing.expect(!try index.contains(v7_ledger.pq_outpoint(fund.ids.txid, 0)));
    try testing.expect(!try index.contains(idx.outpoint(fund.ids.txid, 1)));
    assert(h.host.catalog.height == 101);
    assert(h.svc.pending.pool.count == 0);
}

test "Bonsai payment: one post-quantum input followed by a mixed legacy and PQ child" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    const chain = try PqPayment.chain();
    try fund_pq_payment(h, chain[0]);
    try chain[1].bad_signature(h, 512, error.PqNullFail);
    try chain[1].submit(h);
    try chain[2].bad_signature(h, 512, error.PqNullFail);
    // Offset 208 lies in the DER signature, before the hash type and compressed SEC1 key.
    try chain[2].bad_signature(h, 208, error.EvalFalse);
    try chain[2].submit(h);
    const last = h.svc.raw_transaction(chain[2].ids.txid).?;
    try testing.expectEqual(1, last.parent_count);
    _ = try h.svc.generate(1, now_sec);
    try testing.expectEqual(0, h.svc.pending.pool.count);
    const final = try h.host.index.lookup(idx.outpoint(chain[2].ids.txid, 0), false);
    try testing.expectEqual(206_233_333, final.amount);
    try testing.expectEqual(102, final.height);
    try testing.expectEqual(0, (try @import("diagnostics/invariants.zig").check(&h.host)).pq_coins);
}

test "Bonsai payment: replay three disconnected spends in order and reopen the new branch" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    const chain = try PqPayment.chain();
    try fund_pq_payment(h, chain[0]);
    for (chain[1..]) |item| try item.submit(h);
    _ = try h.svc.generate(1, now_sec);
    const lease = try h.host.open_fork(100, now_sec);
    for (0..3) |_| try h.mine_on_fork(lease, &.{});
    try testing.expectEqual(2, try h.svc.select_fork(lease));
    try h.svc.refresh();
    for (chain, 0..) |item, i| {
        try h.svc.requeue_pending(now_sec);
        try testing.expectEqual(i + 1, h.svc.pending.pool.count);
        const entry = h.svc.raw_transaction(item.ids.txid).?;
        try testing.expectEqualSlices(u8, item.raw, entry.raw);
        try testing.expectEqual(@intFromBool(i != 0), entry.parent_count);
    }
    const queue = &h.svc_mem.replay;
    try testing.expectEqual(3, queue.report.admitted);
    try testing.expect(!queue.active());
    _ = try h.svc.generate(1, now_sec);
    try testing.expectEqual(0, h.svc.pending.pool.count);
    try testing.expectEqual(104, h.host.catalog.height);
    const digest = @import("diagnostics/digest.zig");
    var slots: [node.small.index.cells]u32 = undefined;
    const expected = try digest.compute(&h.host, &slots);
    h.disk.crash_drop_unflushed();
    try h.host.open_profile(&h.host_mem, &h.disk, .regtest, @splat(2), now_sec, true);
    try testing.expectEqual(expected, try digest.compute(&h.host, &slots));
    try testing.expectEqual(0, (try @import("diagnostics/invariants.zig").check(&h.host)).pq_coins);
    try h.svc.init(&h.host, &h.svc_mem, 311);
    for (chain, 1..) |item, i| {
        try testing.expectEqual(item.ids.txid, h.svc.lookup.block_entry(104, @intCast(i)).?.txid);
        try testing.expectError(error.AlreadyConfirmed, h.svc.submit(item.raw, now_sec));
    }
}
