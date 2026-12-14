//! Verification, known-answer, fault-injection/replay, truncation-sweep, and real
//! `fixtures/nu7.zref` tests for `src/sim/models/v7.zig`.
const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const block = @import("../../consensus/root.zig").block;
const reference = @import("../../audit/root.zig").reference;
const idx = @import("../../state/root.zig").index;
const policy = @import("../../mempool/root.zig").policy;
const txpool = @import("../../mempool/root.zig").pool;
const headers = @import("../../consensus/root.zig").headers;
const main_ledger = @import("../../state/root.zig").ledger;
const bonsai = @import("../../crypto/root.zig").bonsai;
const v7 = @import("../../chain/root.zig").v7;
const bridge = @import("../../state/root.zig").v7_bridge;
const v7_ledger = @import("../../state/root.zig").v7_ledger;
const adm = @import("../../mempool/root.zig").v7_admission;
const fix = @import("../../testing/root.zig").v7_admission_fixture;
const model = @import("v7.zig");

const vec5_bytes = @embedFile("../../testdata/v7/v7-vec-5.bin");

/// Tracks heap allocation calls to verify `v7_model.run` allocates once at startup only.
const CountingAllocator = struct {
    child: std.mem.Allocator,
    alloc_calls: u32 = 0,

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        assert(self.alloc_calls <= 16);
        assert(@sizeOf(CountingAllocator) > 0);
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc_cb,
                .resize = resize_cb,
                .remap = remap_cb,
                .free = free_cb,
            },
        };
    }

    fn alloc_cb(
        ctx: *anyopaque,
        len: usize,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(len > 0);
        self.alloc_calls += 1;
        assert(self.alloc_calls <= 16);
        return self.child.rawAlloc(len, alignment, ret_addr);
    }

    fn resize_cb(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0 and new_len > 0);
        return self.child.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remap_cb(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0 and new_len > 0);
        return self.child.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn free_cb(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        ret_addr: usize,
    ) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        assert(memory.len > 0);
        assert(self.alloc_calls > 0);
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

test "v7_model run: single startup allocation, determinism, and bounds across all 4 suites" {
    var fail: model.Failure = .{};
    try testing.expectError(error.InvalidCaseCount, model.run(testing.allocator, 0, 0, &fail));
    try testing.expectError(
        error.InvalidCaseCount,
        model.run(testing.allocator, 0, model.max_cases + 1, &fail),
    );

    var counting: CountingAllocator = .{ .child = testing.allocator };
    const r1 = try model.run(counting.allocator(), 0x5637_0001, 48, &fail);
    try testing.expectEqual(@as(u32, 1), counting.alloc_calls);
    try testing.expectEqual(@as(u32, 48), r1.cases);
    try testing.expect(r1.steps >= 48 * 6);

    // Exact deterministic repeatability on the same seed.
    const r2 = try model.run(testing.allocator, 0x5637_0001, 48, &fail);
    try testing.expectEqual(r1.steps, r2.steps);
    try testing.expectEqualSlices(u8, &r1.digest, &r2.digest);
}

test "v7_model seed 1024 permits the same signed transaction after eviction" {
    var failure = model.Failure{};
    const report = try model.run(testing.allocator, 1024, 1, &failure);
    try testing.expectEqual(@as(u64, 20), report.steps);
    try testing.expectEqual(model.FailureClass.none, failure.class);
}

test "v7_model run_suite: each individual suite passes across 16 seeded cases" {
    const suites = [_]model.Suite{
        .v7_admission,
        .v7_sighash,
        .v7_fee_accounting,
        .v7_truncation,
    };
    var fail: model.Failure = .{};
    for (suites, 0..) |s, i| {
        const rep = try model.run_suite(testing.allocator, 0x7000 + i * 100, 16, s, &fail);
        try testing.expectEqual(@as(u32, 16), rep.cases);
        try testing.expect(rep.steps >= 16 * 6);
    }
}

test "v7_model shrinking and single failing seed replay preserve exact FailureClass" {
    // 1) Injected admission bug shrinks to minimal 1-op counterexample & replays on failure.seed!
    var fail_a: model.Failure = .{};
    try testing.expectError(
        error.PropertyFailed,
        model.run_with_fault(testing.allocator, 100, 64, &fail_a, .inject_admission_bug),
    );
    try testing.expectEqual(model.Suite.v7_admission, fail_a.suite);
    try testing.expectEqual(model.FailureClass.injected_bug_a, fail_a.class);
    try testing.expectEqual(@as(u32, 1), fail_a.minimized);
    try testing.expect(fail_a.steps >= fail_a.minimized);
    try testing.expect(std.mem.startsWith(u8, fail_a.text(), "injected_bug_a "));

    var replay_a: model.Failure = .{};
    try testing.expectError(
        error.PropertyFailed,
        model.run_with_fault(testing.allocator, fail_a.seed, 1, &replay_a, .inject_admission_bug),
    );
    try testing.expectEqual(fail_a.seed, replay_a.seed);
    try testing.expectEqual(fail_a.suite, replay_a.suite);
    try testing.expectEqual(fail_a.class, replay_a.class);
    try testing.expectEqual(fail_a.steps, replay_a.steps);
    try testing.expectEqual(fail_a.minimized, replay_a.minimized);
    try testing.expectEqualStrings(fail_a.text(), replay_a.text());

    // 2) Injected sighash bug replays identically on its single failing seed!
    var fail_b: model.Failure = .{};
    try testing.expectError(
        error.PropertyFailed,
        model.run_with_fault(testing.allocator, 200, 32, &fail_b, .inject_sighash_bug),
    );
    try testing.expectEqual(model.Suite.v7_sighash, fail_b.suite);
    try testing.expectEqual(model.FailureClass.injected_bug_b, fail_b.class);

    var replay_b: model.Failure = .{};
    try testing.expectError(
        error.PropertyFailed,
        model.run_with_fault(testing.allocator, fail_b.seed, 1, &replay_b, .inject_sighash_bug),
    );
    try testing.expectEqual(fail_b.seed, replay_b.seed);
    try testing.expectEqual(fail_b.class, replay_b.class);
    try testing.expectEqualStrings(fail_b.text(), replay_b.text());
}

test "v7_model known answers: independent SigHash & ZIP 317 Rev 3 oracles on v7-vec-5" {
    const vec5 = try bridge.V7Tx.decode(vec5_bytes);
    const spk = fix.p2pkh_script(0x5555);
    const n_in = vec5.view.transparent.input_count;
    try testing.expect(n_in >= 1 and n_in <= 4);
    var spent_buf: [4]v7.LegacySpent = undefined;
    for (0..n_in) |i| {
        const amt: u64 = 50_000_000 + @as(u64, @intCast(i)) * 1000;
        spent_buf[i] = .{ .amount = amt, .script_pubkey = &spk };
    }
    const spent = spent_buf[0..n_in];
    const oracle_sh = model.independent_sighash(&vec5.view, spent, &.{});
    try testing.expectEqualSlices(u8, &vec5.tx_ids.txid, &oracle_sh.txid);

    const p_v7 = try v7.sighash_prefix(&vec5.view, spent, &.{});
    for (0..n_in) |i| {
        const d_v7 = try v7.sighash_legacy(&p_v7, &vec5.view, @intCast(i), 0x01, spent[i]);
        try testing.expectEqualSlices(u8, &oracle_sh.legacy_digests[i], &d_v7);
    }

    // ZIP 317 Rev 3 exact worked boundary from zip-0317.rst:208-210.
    const o3 = model.independent_policy(2000, 179, 1505, 34, 1, 3_000);
    try testing.expectEqual(@as(u32, 3), o3.t_in_actions);
    try testing.expectEqual(@as(u32, 3), o3.billable_actions);
    try testing.expectEqual(@as(u64, 3_000), o3.conventional_fee);
    try testing.expect(o3.mempool_admissible);

    const o4 = model.independent_policy(2001, 179, 1506, 34, 1, 3_000);
    try testing.expectEqual(@as(u32, 4), o4.t_in_actions);
    try testing.expectEqual(@as(u32, 1), o4.unpaid_actions);
    try testing.expectEqual(@as(u64, 4_000), o4.conventional_fee);
    try testing.expectEqual(@as(u64, 1_800), o4.nsm_fee_burn);
    try testing.expectEqual(v7.nsm_fee_contribution(3_000), o4.nsm_fee_burn);

    // Exact match on official v7-vec-5.bin.
    const tr = &vec5.view.transparent;
    const fee5 = try adm.explicit_fee(&vec5);
    const o5 = model.independent_policy(
        @intCast(vec5_bytes.len),
        @intCast(tr.inputs.len + tr.legacy_auth_raw.len),
        0,
        @intCast(tr.outputs.len),
        0,
        fee5,
    );
    const rep5 = try adm.assess_policy(&vec5, fee5, .nu8, null);
    try testing.expectEqual(o5.billable_actions, rep5.actions.billable);
    try testing.expectEqual(o5.conventional_fee, rep5.conventional_fee);
    try testing.expectEqual(o5.min_relay_fee, rep5.min_relay_fee);
    try testing.expectEqual(o5.mempool_admissible, rep5.mempool_admissible);
}

const SweepEnv = struct {
    adm_ws: adm.Workspace,
    ledger_ws: v7_ledger.Workspace,
    idx_mem: idx.Memory(.{
        .cells = 256,
        .changes = 64,
        .scripts = 4096,
        .added_scripts = 1024,
    }),
    pool_mem: txpool.Memory(.{
        .max_txs = 16,
        .max_bytes = 64 * 1024,
        .max_tx_bytes = 32 * 1024,
        .max_conflicts = 64,
        .max_edges = 32,
        .txid_buckets = 32,
        .conflict_buckets = 128,
    }),
    confirmed: idx.Index,
    pool: txpool.Pool,
    state: main_ledger.State,

    fn open(self: *SweepEnv) !void {
        self.ledger_ws.init();
        self.pool = self.pool_mem.init();
        const chain = try headers.Chain.init(.regtest);
        self.confirmed = self.idx_mem.init(chain.tip);
        self.state = try main_ledger.State.init_profile(.regtest, &self.confirmed, true);
        self.state.chain.height = 120;
        self.state.balances[0] = 500_000_000;
        assert(self.confirmed.state == .published);
        assert(self.pool.count == 0);
    }
};

test "v7_model exhaustive every-byte truncation sweep leaves populated index/pool untouched" {
    const env = try testing.allocator.create(SweepEnv);
    defer testing.allocator.destroy(env);
    try env.open();

    const sk: u64 = 0x3141;
    const spk = fix.p2pkh_script(sk);
    const pq_body = fix.hashlock_pq_body("sweep-pq");
    const pq_commit = try bonsai.body_commitment(&pq_body);
    var pq_in_buf: [128]u8 = undefined;
    const pq_ssig = try fix.hashlock_pq_input_script(&pq_in_buf, "sweep-pq", &pq_body);
    const src: c.Hash = @splat(0x5a);
    const tip = env.state.chain.tip;
    try fix.seed_legacy_utxo(&env.confirmed, tip, src, 0, 20_000_000, 1, false, &spk);
    try fix.seed_legacy_utxo(&env.confirmed, tip, src, 1, 20_000_000, 1, false, &spk);
    try fix.seed_pq_utxo_ns9(&env.confirmed, tip, src, 2, 20_000_000, 1, false, pq_commit);

    // Admit one valid tx first so the pool is non-empty throughout the sweep.
    var b0: [2048]u8 = undefined;
    const seed_tx = try fix.sign_v7_p2pkh(&b0, .{
        .prev_hash = src,
        .prev_index = 1,
        .spent_value = 20_000_000,
        .sk_u64 = sk,
        .leg_out = &.{.{ .value = 19_990_000, .script = &spk }},
        .fee = 10_000,
    });
    _ = try env.adm_ws.submit(
        &env.pool,
        &env.confirmed,
        &env.state,
        &env.ledger_ws,
        seed_tx,
        1_750_000_000,
    );

    var b1: [4096]u8 = undefined;
    const mixed = try fix.sign_v7_mixed_legacy_and_pq(&b1, .{
        .leg_prev_hash = src,
        .leg_prev_index = 0,
        .leg_spent_value = 20_000_000,
        .leg_sk_u64 = sk,
        .pq_prev_hash = src,
        .pq_prev_index = 2,
        .pq_spent_value = 20_000_000,
        .pq_commitment = pq_commit,
        .pq_script_sig = pq_ssig,
        .leg_out = &.{.{ .value = 39_990_000, .script = &spk }},
        .fee = 10_000,
    });
    const idx_snap = fix.IndexSnapshot.capture(&env.confirmed);
    const pool_snap = fix.PoolSnapshot.capture(&env.pool);

    // Both layers reject every truncated prefix without changing the pool or index.
    for (0..mixed.len) |cut| {
        try testing.expect(if (bridge.V7Tx.decode(mixed[0..cut])) |_| false else |_| true);
        const res = env.adm_ws.submit(
            &env.pool,
            &env.confirmed,
            &env.state,
            &env.ledger_ws,
            mixed[0..cut],
            1_750_000_000,
        );
        try testing.expect(if (res) |_| false else |_| true);
        idx_snap.assert_unchanged(&env.confirmed);
        pool_snap.assert_unchanged(&env.pool);
    }
    for (0..vec5_bytes.len) |cut| {
        try testing.expect(if (bridge.V7Tx.decode(vec5_bytes[0..cut])) |_| false else |_| true);
        const res = env.adm_ws.submit(
            &env.pool,
            &env.confirmed,
            &env.state,
            &env.ledger_ws,
            vec5_bytes[0..cut],
            1_750_000_000,
        );
        try testing.expect(if (res) |_| false else |_| true);
        idx_snap.assert_unchanged(&env.confirmed);
        pool_snap.assert_unchanged(&env.pool);
    }
    // Full intact `mixed` still submits cleanly right after all 500+ rejected truncations!
    _ = try env.adm_ws.submit(
        &env.pool,
        &env.confirmed,
        &env.state,
        &env.ledger_ws,
        mixed,
        1_750_000_000,
    );
    try testing.expectEqual(@as(u32, 2), env.pool.count);
    env.pool.check_invariants();
}

test "v7_model real fixtures/nu7.zref: shielded Variant 0 sighash & truncation non-mutation" {
    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    const env = try testing.allocator.create(SweepEnv);
    defer testing.allocator.destroy(env);
    try env.open();
    env.state.balances[2] = 500_000_000;
    env.state.balances[3] = 500_000_000;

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
                const dec = try bridge.V7Tx.decode(raw);
                const p_v7 = try v7.sighash_prefix(&dec.view, &.{}, &.{});
                const p_br = try bridge.PreparedV7Sighash.init_coins(&dec, &.{}, &.{});
                const sp0_a = try v7.sighash_shielded(
                    &p_v7,
                    &dec.view,
                    .sapling,
                    .{ .spend_auth = 0 },
                );
                const sp0_b = try p_br.shielded_digest(&dec, .sapling, .{ .spend_auth = 0 });
                const bind_a = try v7.sighash_shielded(&p_v7, &dec.view, .sapling, .binding);
                try testing.expectEqualSlices(u8, &sp0_a, &sp0_b);
                try testing.expect(!std.mem.eql(u8, &sp0_a, &bind_a));

                // Truncations + unanchored submission MUST reject with zero mutation!
                const idx_snap = fix.IndexSnapshot.capture(&env.confirmed);
                const pool_snap = fix.PoolSnapshot.capture(&env.pool);
                const cuts = [_]usize{ 0, 15, 16, raw.len / 2, raw.len - 1 };
                for (cuts) |cut| {
                    const r = env.adm_ws.submit(
                        &env.pool,
                        &env.confirmed,
                        &env.state,
                        &env.ledger_ws,
                        raw[0..cut],
                        1_750_000_000,
                    );
                    try testing.expect(if (r) |_| false else |_| true);
                }
                try testing.expectError(
                    error.UnknownAnchor,
                    env.adm_ws.submit(
                        &env.pool,
                        &env.confirmed,
                        &env.state,
                        &env.ledger_ws,
                        raw,
                        1_750_000_000,
                    ),
                );
                idx_snap.assert_unchanged(&env.confirmed);
                pool_snap.assert_unchanged(&env.pool);
                checked_sap = true;
            }
            const exp_len = v7.halo2_proof_base + v7.halo2_proof_per_action * t.orchard.count;
            if (!checked_orc and tx_i > 0 and t.version >= 5 and
                t.orchard.count > 0 and t.orchard.balance >= 0 and t.orchard.proof.len == exp_len)
            {
                const raw = try fix.wrap_orchard_to_v7(tx_buf, &t.orchard);
                const dec = try bridge.V7Tx.decode(raw);
                const p_v7 = try v7.sighash_prefix(&dec.view, &.{}, &.{});
                const p_br = try bridge.PreparedV7Sighash.init_coins(&dec, &.{}, &.{});
                const sp0_a = try v7.sighash_shielded(
                    &p_v7,
                    &dec.view,
                    .orchard,
                    .{ .spend_auth = 0 },
                );
                const sp0_b = try p_br.shielded_digest(&dec, .orchard, .{ .spend_auth = 0 });
                const bind_a = try v7.sighash_shielded(&p_v7, &dec.view, .orchard, .binding);
                try testing.expectEqualSlices(u8, &sp0_a, &sp0_b);
                try testing.expect(!std.mem.eql(u8, &sp0_a, &bind_a));

                // Cross-version NullifierConflict against real `txpool.Pool` holding v5 tx!
                _ = try env.pool.insert(&t, .{ .fee = 10_000 }, 0);
                const idx_snap = fix.IndexSnapshot.capture(&env.confirmed);
                const pool_snap = fix.PoolSnapshot.capture(&env.pool);
                try testing.expectError(
                    error.NullifierConflict,
                    env.adm_ws.submit(
                        &env.pool,
                        &env.confirmed,
                        &env.state,
                        &env.ledger_ws,
                        raw,
                        1_750_000_000,
                    ),
                );
                idx_snap.assert_unchanged(&env.confirmed);
                pool_snap.assert_unchanged(&env.pool);
                env.pool.clear();
                checked_orc = true;
            }
        }
        if (checked_sap and checked_orc) break;
    }
    try testing.expect(checked_sap and checked_orc);
}
