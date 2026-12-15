//! Deterministic end-to-end tests for `v7_admission.zig` against the real unified
//! `txpool.Pool` (`src/mempool/pool.zig` + `src/mempool/pool_v7.zig`), real `ledger.State`, and
//! real
//! single-index namespace-9 `index.Index`.
//!
//! Coverage:
//! - ZIP 317 Revision 3 (NU8 + PQ) exact byte counts, 5x PQ discount, and unpaid limits.
//! - Modern regtest `.modern = true` (NU8 at 25), ordinary regtest `.modern = false`,
//!   testnet NU8 activation boundary (4,725,999 vs 4,726,000), mainnet rejection, and
//!   fail-closed `InvalidModernProfile`.
//! - POSITIVE end-to-end `Workspace.submit`, `Workspace.submit_with`, and
//!   `Workspace.validate_only` directly on `*txpool.Pool` for signed v7 P2PKH, PQ hashlock,
//!   mixed legacy+PQ spends, multi-generation v7->v7 chains, and mixed v6->v7 chains.
//! - Exhaustive negative matrix with paired `IndexSnapshot` + `PoolSnapshot` non-mutation
//!   checks verifying zero mutation of `confirmed` and `txpool.Pool` on every failure.
//! - Runtime-loaded mainnet `fixtures/nu7.zref` (test-only via `reference.zig`) cross-version
//!   `NullifierConflict`, `UnknownAnchor`, Groth16/Halo 2 proof verification, Variant 0
//!   replay rejection, and disposable-overlay nullifier rollback.
//! - `Pending(txpool.Pool)` modern epoch transition (24 -> 25) and NU8 v7 `confirm_block`.
//! - 64-round deterministic seeded PRNG property test on real `*txpool.Pool` + single-index ns-9.
const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;
const block = @import("../consensus/root.zig").block;
const reference = @import("../testing/root.zig").reference;
const idx = @import("../state/root.zig").index;
const pools = @import("../state/root.zig").pools;
const policy = @import("policy.zig");
const txpool = @import("pool.zig");
const headers = @import("../consensus/root.zig").headers;
const main_ledger = @import("../state/root.zig").ledger;
const bonsai = @import("../crypto/root.zig").bonsai;
const v7 = @import("../chain/root.zig").v7;
const bridge = @import("../state/root.zig").v7_bridge;
const v7_ledger = @import("../state/root.zig").v7_ledger;
const adm = @import("v7_admission.zig");
const fix = @import("../testing/root.zig").v7_admission_fixture;

const vec3_bytes = @embedFile("../testdata/v7/v7-vec-3.bin");
const vec4_bytes = @embedFile("../testdata/v7/v7-vec-4.bin");
const vec5_bytes = @embedFile("../testdata/v7/v7-vec-5.bin");

const TestIndexMem = idx.Memory(.{
    .cells = 1024,
    .changes = 256,
    .scripts = 16 * 1024,
    .added_scripts = 4096,
});

const TestPqMem = v7_ledger.PqTableStorage(.{ .cells = 256, .changes = 128 });

const TestPoolLimits: txpool.Limits = .{
    .max_txs = 128,
    .max_bytes = 512 * 1024,
    .max_tx_bytes = 256 * 1024,
    .max_conflicts = 512,
    .max_edges = 256,
    .txid_buckets = 256,
    .conflict_buckets = 1024,
};

const FakeStateNoModern = struct {
    chain: headers.Chain,
    notes: pools.Trees,
    balances: pools.Balances,
};

/// Real unified `txpool.Pool` + `index.Index` (ns 0 & ns 9) + `ledger.State` harness.
const Harness = struct {
    workspace: adm.Workspace,
    scratch: v7_ledger.Workspace,
    idx_mem: TestIndexMem,
    pq_mem: TestPqMem,
    pool_mem: txpool.Memory(TestPoolLimits),
    confirmed: idx.Index,
    pq_table: v7_ledger.PqTable,
    pool: txpool.Pool,
    state: main_ledger.State,

    fn open(self: *Harness, network: rules.Network, modern: bool, height: u32) !void {
        self.scratch.init();
        self.pool = self.pool_mem.init();
        const chain = try headers.Chain.init(network);
        self.confirmed = self.idx_mem.init(chain.tip);
        self.pq_table = self.pq_mem.init(chain.tip);
        self.state = try main_ledger.State.init_profile(network, &self.confirmed, modern);
        self.state.chain.height = height;
        self.state.balances[0] = 500_000_000;
        assert(self.confirmed.state == .published);
        assert(self.pool.count == 0);
    }

    fn seed_legacy(
        self: *Harness,
        hash: c.Hash,
        index: u32,
        amount: i64,
        height: u32,
        coinbase: bool,
        spk: []const u8,
    ) !void {
        try fix.seed_legacy_utxo(
            &self.confirmed,
            self.state.chain.tip,
            hash,
            index,
            amount,
            height,
            coinbase,
            spk,
        );
        assert(self.confirmed.state == .published);
        assert(self.confirmed.live > 0);
    }

    fn seed_pq_ns9(
        self: *Harness,
        hash: c.Hash,
        index: u32,
        amount: i64,
        height: u32,
        coinbase: bool,
        commitment: c.Hash,
    ) !void {
        try fix.seed_pq_utxo_ns9(
            &self.confirmed,
            self.state.chain.tip,
            hash,
            index,
            amount,
            height,
            coinbase,
            commitment,
        );
        assert(self.confirmed.state == .published);
        assert(self.confirmed.live > 0);
    }

    /// Calls default `Workspace.submit` directly on `*txpool.Pool` (single-index ns-9),
    /// asserting confirmed index invariance always and pool invariance on any error.
    fn submit_checked(self: *Harness, raw: []const u8, seconds: u32) adm.Error!adm.Receipt {
        const idx_snap = fix.IndexSnapshot.capture(&self.confirmed);
        const pool_snap = fix.PoolSnapshot.capture(&self.pool);
        defer idx_snap.assert_unchanged(&self.confirmed);
        const res = self.workspace.submit(
            &self.pool,
            &self.confirmed,
            &self.state,
            &self.scratch,
            raw,
            seconds,
        ) catch |err| {
            pool_snap.assert_unchanged(&self.pool);
            return err;
        };
        assert(self.pool.count == pool_snap.stats.tx_count + 1);
        assert(self.pool.contains_wtxid(res.ids));
        self.pool.check_invariants();
        return res;
    }

    /// Calls `Workspace.validate_only` on `*const txpool.Pool`, asserting ZERO mutation
    /// of BOTH `confirmed` AND `txpool.Pool` on success and failure alike.
    fn validate_checked(
        self: *Harness,
        raw: []const u8,
        seconds: u32,
        options: adm.Options,
    ) adm.Error!adm.Receipt {
        const idx_snap = fix.IndexSnapshot.capture(&self.confirmed);
        const pool_snap = fix.PoolSnapshot.capture(&self.pool);
        defer idx_snap.assert_unchanged(&self.confirmed);
        defer pool_snap.assert_unchanged(&self.pool);
        return self.workspace.validate_only(
            &self.pool,
            &self.confirmed,
            &self.state,
            &self.scratch,
            raw,
            seconds,
            options,
        );
    }
};

// -----------------------------------------------------------------------------
// 1. ZIP 317 Revision 3 Policy Known-Answer Tests
// -----------------------------------------------------------------------------

test "v7_admission policy: ZIP 317 Rev 3 exact byte counts, PQ 5x discount, and bounds" {
    const vec5 = try bridge.V7Tx.decode(vec5_bytes);
    const counts5 = adm.policy_counts(&vec5);
    const tr5 = &vec5.view.transparent;
    try testing.expectEqual(@as(u32, @intCast(vec5_bytes.len)), counts5.tx_size);
    try testing.expectEqual(
        @as(u32, @intCast(tr5.inputs.len + tr5.legacy_auth_raw.len)),
        counts5.transparent_in_bytes,
    );
    try testing.expectEqual(@as(u32, @intCast(tr5.outputs.len)), counts5.transparent_out_bytes);
    try testing.expectEqual(@as(u32, 0), counts5.pq_in_bytes);
    const rep5 = try adm.assess_policy(&vec5, try adm.explicit_fee(&vec5), .nu8, null);
    try testing.expectEqual(policy.Revision.rev3, rep5.revision);
    try testing.expectError(
        error.UnsupportedVersion,
        adm.assess_policy(&vec5, 2_000, .nu7, null),
    );

    // ZIP 317 Rev 3 worked example (zip-0317.rst:208-210):
    // 179 legacy bytes + 1,505 PQ bytes => ceil((5*179 + 1505)/800) = 3; +1 PQ byte => 4.
    var buf: [4096]u8 = undefined;
    var leg_sig: [136]u8 = @splat(0x51); // 40 + 2 + 1 + 136 = 179 bytes
    var pq_sig1: [1460]u8 = @splat(0x00); // 40 + 2 + 3 + 1460 = 1505 bytes
    const raw1 = try fix.build_v7_tx(&buf, .{
        .leg_in = &.{.{ .hash = @splat(1), .index = 0, .script_sig = &leg_sig }},
        .pq_in = &.{.{ .hash = @splat(2), .index = 1, .script_sig = &pq_sig1 }},
        .leg_out = &.{.{ .value = 10_000, .script = &.{0x51} }},
        .pq_out = &.{.{ .value = 20_000, .commitment = @splat(3) }},
        .delta_t = 3_000,
        .delta_fee = -3_000,
    });
    const t1 = try bridge.V7Tx.decode(raw1);
    const c1 = adm.policy_counts(&t1);
    try testing.expectEqual(@as(u32, 179), c1.transparent_in_bytes);
    try testing.expectEqual(@as(u32, 1505), c1.pq_in_bytes);
    try testing.expectEqual(@as(u32, 1), c1.pq_out_count);
    const r1 = try adm.assess_policy(&t1, 3_000, .nu8, null);
    try testing.expectEqual(@as(u32, 3), r1.actions.transparent_in);
    try testing.expectEqual(@as(u32, 2), r1.actions.transparent_out);
    try testing.expectEqual(@as(u64, 3_000), r1.conventional_fee);
    try testing.expect(r1.pays_conventional_fee and r1.mempool_admissible);

    var pq_sig2: [1461]u8 = @splat(0x00); // 1506 bytes => 4 actions
    const raw2 = try fix.build_v7_tx(&buf, .{
        .leg_in = &.{.{ .hash = @splat(1), .index = 0, .script_sig = &leg_sig }},
        .pq_in = &.{.{ .hash = @splat(2), .index = 1, .script_sig = &pq_sig2 }},
        .leg_out = &.{.{ .value = 10_000, .script = &.{0x51} }},
        .delta_t = 4_000,
        .delta_fee = -4_000,
    });
    const t2 = try bridge.V7Tx.decode(raw2);
    const r2 = try adm.assess_policy(&t2, 4_000, .nu8, null);
    try testing.expectEqual(@as(u32, 1506), adm.policy_counts(&t2).pq_in_bytes);
    try testing.expectEqual(@as(u32, 4), r2.actions.transparent_in);
    try testing.expectEqual(@as(u64, 4_000), r2.conventional_fee);
}

// -----------------------------------------------------------------------------
// 2. Modern Regtest `.modern`, Public Networks, and `StateView` Tests
// -----------------------------------------------------------------------------

test "v7_admission epoch resolution: modern regtest, ordinary regtest, testnet, mainnet" {
    try testing.expect(adm.has_v7_publish(*txpool.Pool));
    try testing.expectEqual(rules.Epoch.canopy, try adm.resolve_epoch(.regtest, false, 25));
    try testing.expectEqual(rules.Epoch.nu7, try adm.resolve_epoch(.regtest, true, 24));
    try testing.expectEqual(rules.Epoch.nu8, try adm.resolve_epoch(.regtest, true, 25));
    try testing.expectEqual(rules.Epoch.nu7, try adm.resolve_epoch(.testnet, false, 4_725_999));
    try testing.expectEqual(rules.Epoch.nu8, try adm.resolve_epoch(.testnet, false, 4_726_000));
    try testing.expectEqual(rules.Epoch.nu7, try adm.resolve_epoch(.mainnet, false, 3_684_999));
    try testing.expectEqual(rules.Epoch.nu8, try adm.resolve_epoch(.mainnet, false, 3_685_000));
    try testing.expectError(error.InvalidModernProfile, adm.resolve_epoch(.mainnet, true, 25));
    try testing.expectError(error.InvalidModernProfile, adm.resolve_epoch(.testnet, true, 25));

    // Verify `StateView.from` works for structs without `.modern` AND real `ledger.State`.
    const chain = try headers.Chain.init(.regtest);
    const notes = pools.Trees.init();
    const s_no_mod: FakeStateNoModern = .{ .chain = chain, .notes = notes, .balances = @splat(0) };
    try testing.expect(!adm.StateView.from(&s_no_mod).modern);
}

test "v7_admission positive submit on *txpool.Pool across modern regtest and testnet NU8 gates" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    try h.open(.regtest, true, 23); // next_height = 24 (< NU8 activation 25)

    const sk: u64 = 0x1111;
    const spk = fix.p2pkh_script(sk);
    const src: c.Hash = @splat(0xaa);
    try h.seed_legacy(src, 0, 10_000_000, 1, false, &spk);

    var tx_buf: [2048]u8 = undefined;
    const raw = try fix.sign_v7_p2pkh(&tx_buf, .{
        .prev_hash = src,
        .prev_index = 0,
        .spent_value = 10_000_000,
        .sk_u64 = sk,
        .leg_out = &.{.{ .value = 9_990_000, .script = &spk }},
        .fee = 10_000,
    });
    // Height 24 rejects v7 (no mutation).
    try testing.expectError(error.Version, h.submit_checked(raw, 1_750_000_000));
    // Ordinary regtest (.modern = false) at height 25 rejects v7 (no mutation).
    h.state.chain.height = 24;
    h.state.modern = false;
    try testing.expectError(error.Version, h.submit_checked(raw, 1_750_000_000));
    // Modern regtest (.modern = true) at height 25: validate_only + submit on *txpool.Pool.
    h.state.modern = true;
    const val = try h.validate_checked(raw, 1_750_000_000, .{});
    try testing.expectEqual(rules.Epoch.nu8, val.active);
    try testing.expectEqual(@as(u32, 0), h.pool.count);

    const rec = try h.submit_checked(raw, 1_750_000_000);
    try testing.expectEqual(val.ids, rec.ids);
    try testing.expectEqual(policy.Revision.rev3, rec.pricing.revision);
    try testing.expectEqual(@as(u64, 10_000), rec.pricing.paid_fee);
    try testing.expectEqual(@as(u32, 1), h.pool.count);
    const entry = h.pool.get(rec.ids.txid).?;
    try testing.expectEqual(@as(u32, 7), entry.version);
    try testing.expectEqual(@as(u64, 10_000), entry.fee);
    try testing.expectEqual(rec.ids.txid, h.pool.conflict_owner(idx.outpoint(src, 0)).?);

    // Public testnet gate: next_height = 4,725,999 fails, 4,726,000 succeeds on *txpool.Pool.
    try h.open(.testnet, false, 4_725_998);
    try h.seed_legacy(src, 0, 10_000_000, 1, false, &spk);
    try testing.expectError(error.Version, h.submit_checked(raw, 1_750_000_000));
    h.state.chain.height = 4_725_999;
    const rt = try h.submit_checked(raw, 1_750_000_000);
    try testing.expectEqual(rules.Epoch.nu8, rt.active);
    try testing.expectEqual(@as(u32, 1), h.pool.count);
}

// -----------------------------------------------------------------------------
// 3. Exhaustive Negative Matrix + Non-Mutation on Real `*txpool.Pool`
// -----------------------------------------------------------------------------

test "v7_admission negative matrix: zero mutation of confirmed and *txpool.Pool on every failure" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    try h.open(.regtest, true, 120); // next_height = 121 (NU8 active)

    const sk1: u64 = 0x2222;
    const sk2: u64 = 0x3333;
    const spk1 = fix.p2pkh_script(sk1);
    const src: c.Hash = @splat(0x11);
    const pq_body = fix.hashlock_pq_body("adm-secret");
    const pq_commit = try bonsai.body_commitment(&pq_body);

    // Seed single index (ns 0 + ns 9):
    // 0 = regular legacy, 1 = immature coinbase, 2 = mature coinbase (unshielded OK on regtest),
    // 3 = PQ hashlock (ns 9), 4 = PQ single-key Bonsai (ns 9).
    try h.seed_legacy(src, 0, 20_000_000, 10, false, &spk1);
    try h.seed_legacy(src, 1, 20_000_000, 50, true, &spk1);
    try h.seed_legacy(src, 2, 20_000_000, 10, true, &spk1);
    try h.seed_pq_ns9(src, 3, 20_000_000, 10, false, pq_commit);
    const bonsai_body = fix.single_key_bonsai_body(fix.first_bonsai_kat_pk());
    const bonsai_commit = try bonsai.body_commitment(&bonsai_body);
    try h.seed_pq_ns9(src, 4, 20_000_000, 10, false, bonsai_commit);

    var buf: [16 * 1024]u8 = undefined;
    const good = try fix.sign_v7_p2pkh(&buf, .{
        .prev_hash = src,
        .prev_index = 0,
        .spent_value = 20_000_000,
        .sk_u64 = sk1,
        .leg_out = &.{.{ .value = 19_990_000, .script = &spk1 }},
        .fee = 10_000,
        .expiry = 200,
    });

    // Framing, version, coinbase, staleness, concurrency, overflow checks.
    try testing.expectError(error.EmptyTx, h.submit_checked(&.{}, 1_750_000_000));
    try testing.expectError(error.Coinbase, h.submit_checked(vec4_bytes, 1_750_000_000));
    try testing.expectError(error.Coinbase, h.submit_checked(vec3_bytes, 1_750_000_000));

    var v6_buf: [256]u8 = undefined;
    const v6_raw = try fix.build_v6_p2pkh_tx(&v6_buf, src, 0, 19_990_000, &spk1, 200);
    try testing.expectError(error.Version, h.submit_checked(v6_raw, 1_750_000_000));

    h.state.chain.tip[0] ^= 0xff;
    try testing.expectError(error.StaleParent, h.submit_checked(good, 1_750_000_000));
    h.state.chain.tip[0] ^= 0xff;

    try h.confirmed.begin(h.confirmed.stamp);
    const pool_snap = fix.PoolSnapshot.capture(&h.pool);
    try testing.expectError(
        error.ConcurrentMutation,
        h.workspace.submit(&h.pool, &h.confirmed, &h.state, &h.scratch, good, 1_750_000_000),
    );
    pool_snap.assert_unchanged(&h.pool);
    h.confirmed.discard();

    h.state.chain.height = std.math.maxInt(u32);
    try testing.expectError(error.NextHeightOverflow, h.submit_checked(good, 1_750_000_000));
    h.state.chain.height = 120;

    // Expiry, locktime, missing coin, immature coinbase, coinbase must shield, zero fee.
    var b2: [2048]u8 = undefined;
    try testing.expectError(error.Expiry, h.submit_checked(try fix.sign_v7_p2pkh(&b2, .{
        .prev_hash = src,
        .prev_index = 0,
        .spent_value = 20_000_000,
        .sk_u64 = sk1,
        .leg_out = &.{.{ .value = 19_990_000, .script = &spk1 }},
        .fee = 10_000,
        .expiry = 120,
    }), 1_750_000_000));
    try testing.expectError(error.Locked, h.submit_checked(try fix.sign_v7_p2pkh(&b2, .{
        .prev_hash = src,
        .prev_index = 0,
        .spent_value = 20_000_000,
        .sk_u64 = sk1,
        .leg_out = &.{.{ .value = 19_990_000, .script = &spk1 }},
        .fee = 10_000,
        .expiry = 200,
        .lock_time = 500,
        .sequence = 0,
    }), 1_750_000_000));
    try testing.expectError(error.MissingCoin, h.submit_checked(try fix.sign_v7_p2pkh(&b2, .{
        .prev_hash = src,
        .prev_index = 99,
        .spent_value = 20_000_000,
        .sk_u64 = sk1,
        .leg_out = &.{.{ .value = 19_990_000, .script = &spk1 }},
        .fee = 10_000,
        .expiry = 200,
    }), 1_750_000_000));
    try testing.expectError(error.ImmatureCoinbase, h.submit_checked(try fix.sign_v7_p2pkh(&b2, .{
        .prev_hash = src,
        .prev_index = 1,
        .spent_value = 20_000_000,
        .sk_u64 = sk1,
        .leg_out = &.{.{ .value = 19_990_000, .script = &spk1 }},
        .fee = 10_000,
        .expiry = 200,
    }), 1_750_000_000));
    // Regtest permits unshielded mature coinbase spend after 100-block maturity.
    const cb_ok = try h.validate_checked(try fix.sign_v7_p2pkh(&b2, .{
        .prev_hash = src,
        .prev_index = 2,
        .spent_value = 20_000_000,
        .sk_u64 = sk1,
        .leg_out = &.{.{ .value = 19_990_000, .script = &spk1 }},
        .fee = 10_000,
        .expiry = 200,
    }), 1_750_000_000, .{});
    try testing.expectEqual(@as(u64, 10_000), cb_ok.pricing.paid_fee);
    try testing.expectError(
        error.InsufficientRelayFee,
        h.submit_checked(try fix.sign_v7_p2pkh(&b2, .{
            .prev_hash = src,
            .prev_index = 0,
            .spent_value = 20_000_000,
            .sk_u64 = sk1,
            .leg_out = &.{.{ .value = 20_000_000, .script = &spk1 }},
            .fee = 0,
            .expiry = 200,
        }), 1_750_000_000),
    );
    // Wrong pubkey hash => VerifyFailed; corrupted ECDSA sig with matching pubkey => EvalFalse.
    try testing.expectError(error.VerifyFailed, h.submit_checked(try fix.sign_v7_p2pkh(&b2, .{
        .prev_hash = src,
        .prev_index = 0,
        .spent_value = 20_000_000,
        .sk_u64 = sk2,
        .leg_out = &.{.{ .value = 19_990_000, .script = &spk1 }},
        .fee = 10_000,
        .expiry = 200,
    }), 1_750_000_000));
    var bad_sig_buf: [2048]u8 = undefined;
    @memcpy(bad_sig_buf[0..good.len], good);
    const dec_good = try bridge.V7Tx.decode(good);
    const sig_off = @intFromPtr(dec_good.view.transparent.legacy_auth_raw.ptr) -
        @intFromPtr(good.ptr) + 12;
    bad_sig_buf[sig_off] ^= 0x01;
    try testing.expectError(
        error.EvalFalse,
        h.submit_checked(bad_sig_buf[0..good.len], 1_750_000_000),
    );

    // Cross-kind confirmed spends on single index (ns 0 vs ns 9).
    try testing.expectError(error.SpendKindMismatch, h.submit_checked(try fix.sign_v7_p2pkh(&b2, .{
        .prev_hash = src,
        .prev_index = 3,
        .spent_value = 20_000_000,
        .sk_u64 = sk1,
        .leg_out = &.{.{ .value = 19_990_000, .script = &spk1 }},
        .fee = 10_000,
        .expiry = 200,
    }), 1_750_000_000));
    var pq_in_buf: [128]u8 = undefined;
    const pq_ssig = try fix.hashlock_pq_input_script(&pq_in_buf, "adm-secret", &pq_body);
    try testing.expectError(
        error.SpendKindMismatch,
        h.submit_checked(try fix.build_v7_pq_hashlock(&b2, .{
            .prev_hash = src,
            .prev_index = 0,
            .pq_script_sig = pq_ssig,
            .leg_out = &.{.{ .value = 19_990_000, .script = &spk1 }},
            .fee = 10_000,
            .expiry = 200,
        }), 1_750_000_000),
    );

    // Real Bonsai ZPQ-B2SB-160 check invoked during admission: bad 7,812B sig => PqNullFail.
    var bad_bonsai_sig: [bonsai.signature_bytes]u8 = @splat(0x42);
    var bonsai_ssig_buf: [8192]u8 = undefined;
    var bw = c.Writer{ .bytes = &bonsai_ssig_buf };
    try fix.push_minimal(&bw, &bad_bonsai_sig);
    try fix.push_minimal(&bw, &bonsai_body);
    const bad_bonsai_tx = try fix.build_v7_pq_hashlock(&buf, .{
        .prev_hash = src,
        .prev_index = 4,
        .pq_script_sig = bw.written(),
        .leg_out = &.{.{ .value = 19_980_000, .script = &spk1 }},
        .fee = 20_000,
        .expiry = 200,
    });
    try testing.expectError(error.PqNullFail, h.submit_checked(bad_bonsai_tx, 1_750_000_000));

    // PqStorage.disabled fails closed on PQ tx without mutating confirmed or pool.
    try testing.expectError(
        error.UnsupportedPqStorage,
        h.validate_checked(bad_bonsai_tx, 1_750_000_000, .{ .pq_storage = .disabled }),
    );
    try testing.expectEqual(@as(u32, 0), h.pool.count);
    h.pool.check_invariants();
}

test "v7_admission coinbase shielding: regtest allows mature unshielded, testnet rejects" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);

    const sk: u64 = 0x2468;
    const spk = fix.p2pkh_script(sk);
    const pq_body = fix.hashlock_pq_body("cb-shield-pq");
    const pq_commit = try bonsai.body_commitment(&pq_body);
    const src: c.Hash = @splat(0x3c);
    var b1: [2048]u8 = undefined;
    var b2: [2048]u8 = undefined;

    // 1) Modern regtest: immature coinbase fails; mature unshielded coinbase (legacy & PQ out)
    //    succeeds on real `*txpool.Pool`!
    try h.open(.regtest, true, 120); // next_height = 121
    try h.seed_legacy(src, 0, 20_000_000, 10, true, &spk); // age 111 >= 100 (mature)
    try h.seed_legacy(src, 1, 20_000_000, 22, true, &spk); // age 99 < 100 (immature)
    try h.seed_legacy(src, 2, 20_000_000, 10, true, &spk); // mature -> PQ output

    try testing.expectError(error.ImmatureCoinbase, h.submit_checked(try fix.sign_v7_p2pkh(&b1, .{
        .prev_hash = src,
        .prev_index = 1,
        .spent_value = 20_000_000,
        .sk_u64 = sk,
        .leg_out = &.{.{ .value = 19_990_000, .script = &spk }},
        .fee = 10_000,
    }), 1_750_000_000));
    const reg_leg = try h.submit_checked(try fix.sign_v7_p2pkh(&b1, .{
        .prev_hash = src,
        .prev_index = 0,
        .spent_value = 20_000_000,
        .sk_u64 = sk,
        .leg_out = &.{.{ .value = 19_990_000, .script = &spk }},
        .fee = 10_000,
    }), 1_750_000_000);
    const reg_pq = try h.submit_checked(try fix.sign_v7_p2pkh(&b2, .{
        .prev_hash = src,
        .prev_index = 2,
        .spent_value = 20_000_000,
        .sk_u64 = sk,
        .pq_out = &.{.{ .value = 19_990_000, .commitment = pq_commit }},
        .fee = 10_000,
    }), 1_750_000_000);
    try testing.expectEqual(@as(u32, 2), h.pool.count);
    try testing.expect(h.pool.contains_wtxid(reg_leg.ids));
    try testing.expect(h.pool.contains_wtxid(reg_pq.ids));

    // 2) Public Testnet NU8: mature unshielded coinbase (legacy OR PQ output) MUST fail closed
    //    with `CoinbaseMustShield` without mutating confirmed index or `*txpool.Pool`.
    try h.open(.testnet, false, 4_726_120); // next_height = 4_726_121
    try h.seed_legacy(src, 0, 20_000_000, 4_726_000, true, &spk); // age 121 >= 100
    try h.seed_legacy(src, 1, 20_000_000, 4_726_050, true, &spk); // age 71 < 100
    try h.seed_legacy(src, 2, 20_000_000, 4_726_000, true, &spk);

    try testing.expectError(error.ImmatureCoinbase, h.submit_checked(try fix.sign_v7_p2pkh(&b1, .{
        .prev_hash = src,
        .prev_index = 1,
        .spent_value = 20_000_000,
        .sk_u64 = sk,
        .leg_out = &.{.{ .value = 19_990_000, .script = &spk }},
        .fee = 10_000,
    }), 1_750_000_000));
    try testing.expectError(error.CoinbaseMustShield, h.submit_checked(try fix.sign_v7_p2pkh(&b1, .{
        .prev_hash = src,
        .prev_index = 0,
        .spent_value = 20_000_000,
        .sk_u64 = sk,
        .leg_out = &.{.{ .value = 19_990_000, .script = &spk }},
        .fee = 10_000,
    }), 1_750_000_000));
    try testing.expectError(error.CoinbaseMustShield, h.submit_checked(try fix.sign_v7_p2pkh(&b2, .{
        .prev_hash = src,
        .prev_index = 2,
        .spent_value = 20_000_000,
        .sk_u64 = sk,
        .pq_out = &.{.{ .value = 19_990_000, .commitment = pq_commit }},
        .fee = 10_000,
    }), 1_750_000_000));
    try testing.expectEqual(@as(u32, 0), h.pool.count);
    h.pool.check_invariants();
}

// -----------------------------------------------------------------------------
// 4. Positive Multi-Generation Legacy + PQ Chaining & Mixed v6 -> v7 on `*txpool.Pool`
// -----------------------------------------------------------------------------

test "v7_admission positive chains on *txpool.Pool: v7 legacy+PQ -> mixed child -> grandchild" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    try h.open(.regtest, true, 30);

    const sk1: u64 = 0x4444;
    const sk2: u64 = 0x5555;
    const spk1 = fix.p2pkh_script(sk1);
    const spk2 = fix.p2pkh_script(sk2);
    const src: c.Hash = @splat(0x22);
    const pq_body = fix.hashlock_pq_body("chain-pq-preimage");
    const pq_commit = try bonsai.body_commitment(&pq_body);
    var pq_in_buf: [128]u8 = undefined;
    const pq_ssig = try fix.hashlock_pq_input_script(&pq_in_buf, "chain-pq-preimage", &pq_body);
    try h.seed_legacy(src, 0, 50_000_000, 1, false, &spk1);

    // Tx1 (parent): signed v7 spending confirmed legacy -> legacy out 0 + PQ out 1.
    var buf1: [4096]u8 = undefined;
    const raw1 = try fix.sign_v7_p2pkh(&buf1, .{
        .prev_hash = src,
        .prev_index = 0,
        .spent_value = 50_000_000,
        .sk_u64 = sk1,
        .leg_out = &.{.{ .value = 20_000_000, .script = &spk2 }},
        .pq_out = &.{.{ .value = 29_980_000, .commitment = pq_commit }},
        .fee = 20_000,
        .expiry = 100,
    });
    const r1 = try h.submit_checked(raw1, 1_750_000_000);
    try testing.expectEqual(@as(u32, 1), r1.stats.legacy_created);
    try testing.expectEqual(@as(u32, 1), r1.stats.pq_created);
    try testing.expect(h.pool.has_unspent_output(.{ .hash = r1.ids.txid, .index = 0 }));
    try testing.expect(!h.pool.has_unspent_output(.{ .hash = r1.ids.txid, .index = 1 }));
    try testing.expect(!h.pool.has_unspent_pq_output(.{ .hash = r1.ids.txid, .index = 0 }));
    try testing.expect(h.pool.has_unspent_pq_output(.{ .hash = r1.ids.txid, .index = 1 }));
    try testing.expectError(error.AlreadyPresent, h.submit_checked(raw1, 1_750_000_000));

    // Cross-kind unconfirmed spend rejections on *txpool.Pool (zero mutation).
    var bad_buf: [4096]u8 = undefined;
    try testing.expectError(error.SpendKindMismatch, h.submit_checked(try fix.sign_v7_p2pkh(
        &bad_buf,
        .{
            .prev_hash = r1.ids.txid,
            .prev_index = 1,
            .spent_value = 29_980_000,
            .sk_u64 = sk2,
            .leg_out = &.{.{ .value = 29_970_000, .script = &spk1 }},
            .fee = 10_000,
            .expiry = 100,
        },
    ), 1_750_000_000));
    try testing.expectError(error.SpendKindMismatch, h.submit_checked(try fix.build_v7_pq_hashlock(
        &bad_buf,
        .{
            .prev_hash = r1.ids.txid,
            .prev_index = 0,
            .pq_script_sig = pq_ssig,
            .leg_out = &.{.{ .value = 19_990_000, .script = &spk1 }},
            .fee = 10_000,
            .expiry = 100,
        },
    ), 1_750_000_000));
    try testing.expectError(
        error.InvalidParentOutput,
        h.submit_checked(try fix.build_v7_pq_hashlock(&bad_buf, .{
            .prev_hash = r1.ids.txid,
            .prev_index = 2,
            .pq_script_sig = pq_ssig,
            .leg_out = &.{.{ .value = 19_990_000, .script = &spk1 }},
            .fee = 10_000,
            .expiry = 100,
        }), 1_750_000_000),
    );

    // Tx2 (child): spends BOTH parent legacy out 0 AND parent PQ out 1, creates new PQ out 0!
    var buf2: [4096]u8 = undefined;
    const out2_val: u64 = 49_960_000;
    const raw2 = try fix.sign_v7_mixed_legacy_and_pq(&buf2, .{
        .leg_prev_hash = r1.ids.txid,
        .leg_prev_index = 0,
        .leg_spent_value = 20_000_000,
        .leg_sk_u64 = sk2,
        .pq_prev_hash = r1.ids.txid,
        .pq_prev_index = 1,
        .pq_spent_value = 29_980_000,
        .pq_commitment = pq_commit,
        .pq_script_sig = pq_ssig,
        .pq_out = &.{.{ .value = out2_val, .commitment = pq_commit }},
        .fee = 20_000,
        .expiry = 100,
    });
    const r2 = try h.submit_checked(raw2, 1_750_000_000);
    try testing.expectEqual(@as(u32, 1), r2.stats.legacy_spent);
    try testing.expectEqual(@as(u32, 1), r2.stats.pq_spent);
    try testing.expectEqual(@as(u32, 1), h.pool.get(r2.ids.txid).?.parent_count);
    try testing.expect(!h.pool.has_unspent_output(.{ .hash = r1.ids.txid, .index = 0 }));
    try testing.expect(!h.pool.has_unspent_pq_output(.{ .hash = r1.ids.txid, .index = 1 }));

    // Double-spending unconfirmed PQ output (r1, 1) hits InputConflict without mutation.
    try testing.expectError(error.InputConflict, h.submit_checked(try fix.build_v7_pq_hashlock(
        &bad_buf,
        .{
            .prev_hash = r1.ids.txid,
            .prev_index = 1,
            .pq_script_sig = pq_ssig,
            .leg_out = &.{.{ .value = 29_960_000, .script = &spk1 }},
            .fee = 20_000,
            .expiry = 100,
        },
    ), 1_750_000_000));

    // Tx3 (grandchild): spends Tx2's unconfirmed PQ out 0!
    var buf3: [4096]u8 = undefined;
    const raw3 = try fix.build_v7_pq_hashlock(&buf3, .{
        .prev_hash = r2.ids.txid,
        .prev_index = 0,
        .pq_script_sig = pq_ssig,
        .leg_out = &.{.{ .value = out2_val - 15_000, .script = &spk1 }},
        .fee = 15_000,
        .expiry = 100,
    });
    const r3 = try h.submit_checked(raw3, 1_750_000_000);
    try testing.expectEqual(@as(u32, 3), h.pool.count);
    try testing.expectEqual(@as(u32, 1), h.pool.get(r3.ids.txid).?.parent_count);

    var ordered: [4]c.Hash = undefined;
    const seq = try h.pool.ordered_txids(&ordered);
    try testing.expectEqual(@as(usize, 3), seq.len);
    try testing.expectEqual(r1.ids.txid, seq[0]);
    try testing.expectEqual(r2.ids.txid, seq[1]);
    try testing.expectEqual(r3.ids.txid, seq[2]);

    const rem = try h.pool.remove(r1.ids.txid);
    try testing.expectEqual(@as(u32, 3), rem.removed);
    try testing.expectEqual(@as(u32, 2), rem.descendants_removed);
    h.pool.check_invariants();
}

test "v7_admission mixed v6 parent -> signed v7 child positive submit on unified *txpool.Pool" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    try h.open(.regtest, true, 30);

    const sk: u64 = 0x6666;
    const spk = fix.p2pkh_script(sk);
    const src: c.Hash = @splat(0x33);

    // Insert legacy v6 parent directly into unified `txpool.Pool`.
    var v6_buf: [256]u8 = undefined;
    const v6_raw = try fix.build_v6_p2pkh_tx(&v6_buf, src, 0, 15_000_000, &spk, 100);
    const v6_tx = try tx.Tx.decode(v6_raw);
    const v6_ids = try h.pool.insert(&v6_tx, .{ .fee = 10_000 }, 31);

    // Cross-kind PQ spend against unconfirmed v6 parent => SpendKindMismatch (zero mutation).
    const pq_body = fix.hashlock_pq_body("v6-pq-cross");
    var pq_in_buf: [128]u8 = undefined;
    const pq_ssig = try fix.hashlock_pq_input_script(&pq_in_buf, "v6-pq-cross", &pq_body);
    var v7_buf: [2048]u8 = undefined;
    try testing.expectError(error.SpendKindMismatch, h.submit_checked(try fix.build_v7_pq_hashlock(
        &v7_buf,
        .{
            .prev_hash = v6_ids.txid,
            .prev_index = 0,
            .pq_script_sig = pq_ssig,
            .leg_out = &.{.{ .value = 14_990_000, .script = &spk }},
            .fee = 10_000,
            .expiry = 100,
        },
    ), 1_750_000_000));

    // Signed v7 child spending unconfirmed v6 parent: validate_only + positive submit!
    const v7_raw = try fix.sign_v7_p2pkh(&v7_buf, .{
        .prev_hash = v6_ids.txid,
        .prev_index = 0,
        .spent_value = 15_000_000,
        .sk_u64 = sk,
        .leg_out = &.{.{ .value = 14_990_000, .script = &spk }},
        .fee = 10_000,
        .expiry = 100,
    });
    const val = try h.validate_checked(v7_raw, 1_750_000_000, .{});
    try testing.expectEqual(@as(u64, 10_000), val.pricing.paid_fee);
    try testing.expectEqual(@as(u32, 1), h.pool.count);

    const rec = try h.submit_checked(v7_raw, 1_750_000_000);
    try testing.expectEqual(val.ids, rec.ids);
    try testing.expectEqual(@as(u32, 2), h.pool.count);
    try testing.expectEqual(@as(u32, 1), h.pool.get(rec.ids.txid).?.parent_count);
    try testing.expectEqual(@as(u32, 1), h.pool.get(v6_ids.txid).?.child_count);
    try testing.expect(!h.pool.has_unspent_output(.{ .hash = v6_ids.txid, .index = 0 }));
    h.pool.check_invariants();
}

test "v7_admission submit_with separate PqTable overlay preserves table and pool invariants" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    try h.open(.regtest, true, 30);

    const spk = fix.p2pkh_script(0x9191);
    const pq_body = fix.hashlock_pq_body("pq-table-mode");
    const pq_commit = try bonsai.body_commitment(&pq_body);
    var pq_in_buf: [128]u8 = undefined;
    const pq_ssig = try fix.hashlock_pq_input_script(&pq_in_buf, "pq-table-mode", &pq_body);
    const src: c.Hash = @splat(0x89);
    try fix.seed_pq_utxo_table(
        &h.pq_table,
        h.state.chain.tip,
        src,
        0,
        25_000_000,
        1,
        false,
        pq_commit,
    );

    const idx_snap = fix.IndexSnapshot.capture(&h.confirmed);
    const tbl_snap = fix.PqTableSnapshot.capture(&h.pq_table);
    var b1: [2048]u8 = undefined;
    const raw1 = try fix.build_v7_pq_hashlock(&b1, .{
        .prev_hash = src,
        .prev_index = 0,
        .pq_script_sig = pq_ssig,
        .leg_out = &.{.{ .value = 24_980_000, .script = &spk }},
        .fee = 20_000,
        .expiry = 100,
    });
    const rec = try h.workspace.submit_with(
        &h.pool,
        &h.confirmed,
        &h.state,
        &h.scratch,
        raw1,
        1_750_000_000,
        .{ .pq_storage = .{ .table = &h.pq_table } },
    );
    idx_snap.assert_unchanged(&h.confirmed);
    tbl_snap.assert_unchanged(&h.pq_table);
    try testing.expectEqual(@as(u32, 1), h.pool.count);
    try testing.expectEqual(@as(u32, 1), rec.stats.pq_spent);
    h.pool.check_invariants();
}

// -----------------------------------------------------------------------------
// 5. Real Mainnet `fixtures/nu7.zref` Shielded Groth16 / Halo 2 Admission Tests
// -----------------------------------------------------------------------------

test "v7_admission real fixtures/nu7.zref: NullifierConflict, UnknownAnchor, Groth16/Halo2" {
    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    try h.open(.regtest, true, 40);
    h.state.balances[2] = 500_000_000;
    h.state.balances[3] = 500_000_000;

    const tx_buf = try testing.allocator.alloc(u8, 256 * 1024);
    defer testing.allocator.free(tx_buf);

    var ref = try reference.Reader.init(data);
    var checked_sap = false;
    var checked_orc = false;
    for (0..reference.count) |_| {
        const rec = try ref.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tr = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |tx_i| {
            const t = try tx.Tx.read(&tr);
            if (!checked_sap and tx_i > 0 and t.version >= 5 and
                t.sapling.spend_count > 0 and t.sapling.output_count > 0 and t.sapling.balance >= 0)
            {
                const raw = try fix.wrap_sapling_to_v7(tx_buf, &t.sapling);
                // 1) Cross-version nullifier conflict against real `txpool.Pool` holding v5 tx!
                _ = try h.pool.insert(&t, .{ .fee = 10_000 }, 0);
                try testing.expectError(
                    error.NullifierConflict,
                    h.submit_checked(raw, 1_750_000_000),
                );
                h.pool.clear();
                // 2) Missing anchor fails fast with UnknownAnchor.
                try testing.expectError(error.UnknownAnchor, h.submit_checked(raw, 1_750_000_000));
                // 3) Seed real anchor => verifies Groth16, rejects v5 sig under Variant 0,
                //    and rolls back disposable-overlay nullifiers cleanly!
                try h.confirmed.begin(h.confirmed.stamp);
                try h.confirmed.mark(idx.anchor(.sapling, t.sapling.anchor[0..32].*), 1);
                h.confirmed.publish(h.state.chain.tip);
                try testing.expectError(
                    error.InvalidSpendSignature,
                    h.submit_checked(raw, 1_750_000_000),
                );
                try testing.expectError(
                    error.InvalidSpendSignature,
                    h.submit_checked(raw, 1_750_000_000),
                );
                checked_sap = true;
            }
            const exp_len = v7.halo2_proof_base + v7.halo2_proof_per_action * t.orchard.count;
            if (!checked_orc and tx_i > 0 and t.version >= 5 and
                t.orchard.count > 0 and t.orchard.balance >= 0 and t.orchard.proof.len == exp_len)
            {
                const raw = try fix.wrap_orchard_to_v7(tx_buf, &t.orchard);
                _ = try h.pool.insert(&t, .{ .fee = 10_000 }, 0);
                try testing.expectError(
                    error.NullifierConflict,
                    h.submit_checked(raw, 1_750_000_000),
                );
                h.pool.clear();
                try testing.expectError(error.UnknownAnchor, h.submit_checked(raw, 1_750_000_000));
                try h.confirmed.begin(h.confirmed.stamp);
                try h.confirmed.mark(idx.anchor(.orchard, t.orchard.anchor[0..32].*), 1);
                h.confirmed.publish(h.state.chain.tip);
                try testing.expectError(
                    error.InvalidSpendSignature,
                    h.submit_checked(raw, 1_750_000_000),
                );
                checked_orc = true;
            }
        }
        if (checked_sap and checked_orc) break;
    }
    try testing.expect(checked_sap and checked_orc);
}

// -----------------------------------------------------------------------------
// 6. `Pending(txpool.Pool)` Epoch Transition, `confirm_block`, & Capacity Tests
// -----------------------------------------------------------------------------

test "v7_admission Pending(txpool.Pool): modern regtest epoch transition & NU8 v7 confirm_block" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    try h.open(.regtest, true, 24); // next_height = 25 (.nu8)

    const sk: u64 = 0x7777;
    const spk = fix.p2pkh_script(sk);
    const src: c.Hash = @splat(0x44);
    try h.seed_legacy(src, 0, 40_000_000, 1, false, &spk);
    try h.seed_legacy(src, 1, 40_000_000, 1, false, &spk);

    var pending = try adm.Pending(txpool.Pool).init(h.pool, &h.state, h.confirmed.stamp);
    try testing.expectEqual(rules.Epoch.nu8, pending.next_epoch);

    var b1: [2048]u8 = undefined;
    var b2: [2048]u8 = undefined;
    var b3: [2048]u8 = undefined;
    const raw1 = try fix.sign_v7_p2pkh(&b1, .{
        .prev_hash = src,
        .prev_index = 0,
        .spent_value = 40_000_000,
        .sk_u64 = sk,
        .leg_out = &.{.{ .value = 39_990_000, .script = &spk }},
        .fee = 10_000,
        .expiry = 100,
    });
    const r1 = try h.workspace.submit(
        &pending.pool,
        &h.confirmed,
        &h.state,
        &h.scratch,
        raw1,
        1_750_000_000,
    );
    const raw2 = try fix.sign_v7_p2pkh(&b2, .{
        .prev_hash = r1.ids.txid,
        .prev_index = 0,
        .spent_value = 39_990_000,
        .sk_u64 = sk,
        .leg_out = &.{.{ .value = 39_980_000, .script = &spk }},
        .fee = 10_000,
        .expiry = 100,
    });
    const r2 = try h.workspace.submit(
        &pending.pool,
        &h.confirmed,
        &h.state,
        &h.scratch,
        raw2,
        1_750_000_000,
    );
    const raw_exp = try fix.sign_v7_p2pkh(&b3, .{
        .prev_hash = src,
        .prev_index = 1,
        .spent_value = 40_000_000,
        .sk_u64 = sk,
        .leg_out = &.{.{ .value = 39_990_000, .script = &spk }},
        .fee = 10_000,
        .expiry = 25,
    });
    _ = try h.workspace.submit(
        &pending.pool,
        &h.confirmed,
        &h.state,
        &h.scratch,
        raw_exp,
        1_750_000_000,
    );
    try testing.expectEqual(@as(u32, 3), pending.pool.count);

    // Confirm block 25 (v7 coinbase + raw1): confirms r1, preserves child r2, expires raw_exp.
    var blk_buf: [16 * 1024]u8 = undefined;
    const parsed = try fix.build_synthetic_nu8_block(
        &blk_buf,
        h.state.chain.tip,
        &.{ vec4_bytes, raw1 },
    );
    h.state.chain.height = 25;
    h.state.chain.tip = parsed.header.hash;
    pending.update(&h.state, .{ .generation = 2, .tip = parsed.header.hash }, &parsed);
    try testing.expectEqual(@as(u32, 1), pending.pool.count);
    try testing.expect(pending.pool.contains_txid(r2.ids.txid));
    try testing.expect(!pending.pool.contains_txid(r1.ids.txid));
    pending.pool.check_invariants();

    // Epoch-change clearing: modern regtest crossing height 24 (.nu7) -> 25 (.nu8) clears pool.
    try h.open(.regtest, true, 23);
    var pre_nu8 = try adm.Pending(txpool.Pool).init(h.pool, &h.state, h.confirmed.stamp);
    try testing.expectEqual(rules.Epoch.nu7, pre_nu8.next_epoch);
    var v6_buf: [256]u8 = undefined;
    const v6_raw = try fix.build_v6_p2pkh_tx(&v6_buf, src, 0, 10_000_000, &spk, 100);
    const v6_tx = try tx.Tx.decode(v6_raw);
    _ = try pre_nu8.pool.insert(&v6_tx, .{ .fee = 10_000 }, 24);
    try testing.expectEqual(@as(u32, 1), pre_nu8.pool.count);
    const parsed24 = try fix.build_synthetic_nu8_block(&blk_buf, h.state.chain.tip, &.{vec4_bytes});
    h.state.chain.height = 24;
    h.state.chain.tip = parsed24.header.hash;
    pre_nu8.update(&h.state, .{ .generation = 2, .tip = parsed24.header.hash }, &parsed24);
    try testing.expectEqual(rules.Epoch.nu8, pre_nu8.next_epoch);
    try testing.expectEqual(@as(u32, 0), pre_nu8.pool.count);
    pre_nu8.pool.check_invariants();
}

test "v7_admission unpaid_actions>50, DifferentAuth, TxCapacity, and EdgeCapacity non-mutation" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    try h.open(.regtest, true, 30);

    const sk: u64 = 0xaaaa;
    const spk = fix.p2pkh_script(sk);
    const src: c.Hash = @splat(0x66);
    try h.seed_legacy(src, 0, 100_000_000, 1, false, &spk);
    try h.seed_legacy(src, 1, 100_000_000, 1, false, &spk);

    // 1) Unpaid actions > 50 fails with InsufficientRelayFee without mutating pool or index.
    var outs_55: [55]fix.LegacyOutSpec = undefined;
    for (&outs_55) |*o| o.* = .{ .value = 1_000_000, .script = &spk };
    outs_55[54].value = 45_999_000;
    var big_buf: [8192]u8 = undefined;
    const unpaid_raw = try fix.sign_v7_p2pkh(&big_buf, .{
        .prev_hash = src,
        .prev_index = 0,
        .spent_value = 100_000_000,
        .sk_u64 = sk,
        .leg_out = &outs_55,
        .fee = 1_000,
        .expiry = 100,
    });
    try testing.expectError(
        error.InsufficientRelayFee,
        h.submit_checked(unpaid_raw, 1_750_000_000),
    );

    // 2) DifferentAuth: same txid with malleated auth rejected without mutating pool.
    var b1: [2048]u8 = undefined;
    const raw1 = try fix.sign_v7_p2pkh(&b1, .{
        .prev_hash = src,
        .prev_index = 0,
        .spent_value = 100_000_000,
        .sk_u64 = sk,
        .leg_out = &.{.{ .value = 99_990_000, .script = &spk }},
        .fee = 10_000,
        .expiry = 100,
    });
    const r1 = try h.submit_checked(raw1, 1_750_000_000);
    var b1_alt: [2048]u8 = undefined;
    @memcpy(b1_alt[0..raw1.len], raw1);
    const dec1 = try bridge.V7Tx.decode(raw1);
    const sig_off = @intFromPtr(dec1.view.transparent.legacy_auth_raw.ptr) -
        @intFromPtr(raw1.ptr) + 12;
    b1_alt[sig_off] ^= 0x01;
    try testing.expectError(
        error.DifferentAuth,
        h.submit_checked(b1_alt[0..raw1.len], 1_750_000_000),
    );

    // 3) Tight unified `txpool.Pool` limits: TxCapacity and EdgeCapacity leave state untouched.
    const tight_limits: txpool.Limits = .{
        .max_txs = 3,
        .max_bytes = 4096,
        .max_tx_bytes = 2048,
        .max_conflicts = 8,
        .max_edges = 1,
        .txid_buckets = 8,
        .conflict_buckets = 16,
    };
    const tight_mem = try testing.allocator.create(txpool.Memory(tight_limits));
    defer testing.allocator.destroy(tight_mem);
    var tight = tight_mem.init();
    _ = try h.workspace.submit(&tight, &h.confirmed, &h.state, &h.scratch, raw1, 1_750_000_000);

    var b_child: [2048]u8 = undefined;
    const raw_child = try fix.sign_v7_p2pkh(&b_child, .{
        .prev_hash = r1.ids.txid,
        .prev_index = 0,
        .spent_value = 99_990_000,
        .sk_u64 = sk,
        .leg_out = &.{.{ .value = 99_980_000, .script = &spk }},
        .fee = 10_000,
        .expiry = 100,
    });
    const r_child = try h.workspace.submit(
        &tight,
        &h.confirmed,
        &h.state,
        &h.scratch,
        raw_child,
        1_750_000_000,
    );
    // Edge table is now full (1/1): grandchild fails fast with EdgeCapacity in BOTH
    // `validate_only` AND `submit` with zero pool or index mutation!
    var b_gc: [2048]u8 = undefined;
    const raw_gc = try fix.sign_v7_p2pkh(&b_gc, .{
        .prev_hash = r_child.ids.txid,
        .prev_index = 0,
        .spent_value = 99_980_000,
        .sk_u64 = sk,
        .leg_out = &.{.{ .value = 99_970_000, .script = &spk }},
        .fee = 10_000,
        .expiry = 100,
    });
    const tight_snap = fix.PoolSnapshot.capture(&tight);
    const idx_snap = fix.IndexSnapshot.capture(&h.confirmed);
    try testing.expectError(
        error.EdgeCapacity,
        h.workspace.validate_only(
            &tight,
            &h.confirmed,
            &h.state,
            &h.scratch,
            raw_gc,
            1_750_000_000,
            .{},
        ),
    );
    try testing.expectError(
        error.EdgeCapacity,
        h.workspace.submit(&tight, &h.confirmed, &h.state, &h.scratch, raw_gc, 1_750_000_000),
    );
    tight_snap.assert_unchanged(&tight);
    idx_snap.assert_unchanged(&h.confirmed);

    // Fill 3rd slot with independent tx, then 4th fails with TxCapacity (zero mutation).
    var b2: [2048]u8 = undefined;
    const raw2 = try fix.sign_v7_p2pkh(&b2, .{
        .prev_hash = src,
        .prev_index = 1,
        .spent_value = 100_000_000,
        .sk_u64 = sk,
        .leg_out = &.{.{ .value = 99_990_000, .script = &spk }},
        .fee = 10_000,
        .expiry = 100,
    });
    _ = try h.workspace.submit(&tight, &h.confirmed, &h.state, &h.scratch, raw2, 1_750_000_000);
    const full_snap = fix.PoolSnapshot.capture(&tight);
    try testing.expectError(
        error.TxCapacity,
        h.workspace.submit(&tight, &h.confirmed, &h.state, &h.scratch, raw_gc, 1_750_000_000),
    );
    full_snap.assert_unchanged(&tight);
    idx_snap.assert_unchanged(&h.confirmed);
}

// -----------------------------------------------------------------------------
// 7. Deterministic Seeded PRNG Property Test on Real `*txpool.Pool` + Single-Index NS-9
// -----------------------------------------------------------------------------

test "v7_admission property: seeded mixed legacy+PQ chains on *txpool.Pool leave index intact" {
    const h = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(h);
    try h.open(.regtest, true, 50);

    const sk: u64 = 0x8888;
    const spk = fix.p2pkh_script(sk);
    const pq_body = fix.hashlock_pq_body("prop-pq-key");
    const pq_commit = try bonsai.body_commitment(&pq_body);
    var pq_in_buf: [128]u8 = undefined;
    const pq_ssig = try fix.hashlock_pq_input_script(&pq_in_buf, "prop-pq-key", &pq_body);

    const src: c.Hash = @splat(0x77);
    const init_val: u64 = 100_000_000;
    try h.seed_legacy(src, 0, @intCast(init_val), 1, false, &spk);

    var rng = std.Random.DefaultPrng.init(0x5637_add1);
    var prev_hash = src;
    var prev_is_pq = false;
    var amount: u64 = init_val;
    var ids: [64]c.Hash = undefined;
    var tx_buf: [4096]u8 = undefined;
    var bad_buf: [4096]u8 = undefined;

    for (&ids, 0..) |*slot, round| {
        const fee = rng.random().intRangeAtMost(u64, 2_000, 15_000);
        const next_is_pq = (round % 2) == 0;
        amount -= fee;
        const raw = if (!prev_is_pq)
            try fix.sign_v7_p2pkh(&tx_buf, .{
                .prev_hash = prev_hash,
                .prev_index = 0,
                .spent_value = amount + fee,
                .sk_u64 = sk,
                .leg_out = if (next_is_pq) &.{} else &.{.{ .value = amount, .script = &spk }},
                .pq_out = if (next_is_pq)
                    &.{.{ .value = amount, .commitment = pq_commit }}
                else
                    &.{},
                .fee = fee,
                .expiry = 500,
            })
        else
            try fix.build_v7_pq_hashlock(&tx_buf, .{
                .prev_hash = prev_hash,
                .prev_index = 0,
                .pq_script_sig = pq_ssig,
                .leg_out = if (next_is_pq) &.{} else &.{.{ .value = amount, .script = &spk }},
                .pq_out = if (next_is_pq)
                    &.{.{ .value = amount, .commitment = pq_commit }}
                else
                    &.{},
                .fee = fee,
                .expiry = 500,
            });

        const added = try h.submit_checked(raw, 1_750_000_000);
        slot.* = added.ids.txid;
        try testing.expectEqual(fee, added.pricing.paid_fee);
        try testing.expectEqual(@as(u32, @intCast(round + 1)), h.pool.count);

        // Adversarial double-spend against `prev_hash` MUST fail with InputConflict & no mutation.
        const conflict_raw = if (!prev_is_pq)
            try fix.sign_v7_p2pkh(&bad_buf, .{
                .prev_hash = prev_hash,
                .prev_index = 0,
                .spent_value = amount + fee,
                .sk_u64 = sk,
                .leg_out = &.{.{ .value = amount - 1, .script = &spk }},
                .fee = fee + 1,
                .expiry = 500,
            })
        else
            try fix.build_v7_pq_hashlock(&bad_buf, .{
                .prev_hash = prev_hash,
                .prev_index = 0,
                .pq_script_sig = pq_ssig,
                .leg_out = &.{.{ .value = amount - 1, .script = &spk }},
                .fee = fee + 1,
                .expiry = 500,
            });
        try testing.expectError(error.InputConflict, h.submit_checked(conflict_raw, 1_750_000_000));
        prev_hash = added.ids.txid;
        prev_is_pq = next_is_pq;
    }

    const cut = rng.random().uintLessThan(usize, ids.len);
    const removed = (try h.pool.remove(ids[cut])).removed;
    try testing.expectEqual(@as(u32, @intCast(ids.len - cut)), removed);
    try testing.expectEqual(@as(u32, @intCast(cut)), h.pool.count);
    h.pool.check_invariants();
    try testing.expectEqual(
        @as(i64, @intCast(init_val)),
        (try h.confirmed.lookup(idx.outpoint(src, 0), false)).amount,
    );
}
