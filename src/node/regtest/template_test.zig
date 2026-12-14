//! Tests for `regtest.zig` (`template`, `Workspace`, `modern_candidate`) covering:
//! - Deterministic topological mempool templates with `ledger.Workspace.prepare` and `node.Trial`
//! - ZIP 317 fee priority, unpaid-action cap, size/sigop/expiry/locktime/version/branch filtering
//! - Real `fixtures/nu7.zref` transactions loaded at runtime (tests only)
//! - Connected modern Regtest private chain across heights 1..30 (NU6.3/NU7 v6 -> NU8 v7),
//!   verifying Merkle root, auth commitment (`ZcashBlockCommit`), ZIP 221 history MMR, `.balances`,
//!   and `.reserve` (both `null` and seeded genesis), plus height 287/859 halving migration probes.

const std = @import("std");
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const rules = @import("../../chain/root.zig").rules;
const digest = @import("../../chain/root.zig").digest;
const block = @import("../../consensus/root.zig").block;
const headers = @import("../../consensus/root.zig").headers;
const history = @import("../../consensus/root.zig").history;
const idx = @import("../../state/root.zig").index;
const ledger = @import("../../state/root.zig").ledger;
const pools = @import("../../state/root.zig").pools;
const funding = @import("../../consensus/root.zig").funding;
const node = @import("../host.zig");
const journal = @import("../../storage/root.zig").journal;
const txpool = @import("../../mempool/root.zig").pool;
const v7 = @import("../../chain/root.zig").v7;
const modern_regtest = @import("../../state/root.zig").modern_regtest;
const regtest = @import("root.zig");

const SmallPoolMem = txpool.Memory(.{
    .max_txs = 64,
    .max_bytes = 256 * 1024,
    .max_tx_bytes = 128 * 1024,
    .max_conflicts = 256,
    .max_edges = 256,
    .txid_buckets = 128,
    .conflict_buckets = 512,
});

const SmallIdxMem = idx.Memory(.{
    .cells = 256,
    .changes = 64,
    .scripts = 8192,
    .added_scripts = 2048,
});

fn build_v4_spend(
    buf: []u8,
    prev_hash: c.Hash,
    prev_index: u32,
    sequence: u32,
    out_value: u64,
    out_script: []const u8,
    lock_time: u32,
    expiry: u32,
) ![]const u8 {
    var w: c.Writer = .{ .bytes = buf };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(1); // 1 input
    try w.put(&prev_hash);
    try w.int(u32, prev_index);
    try w.compact(0); // empty scriptSig satisfies OP_TRUE
    try w.int(u32, sequence);
    try w.compact(1); // 1 output
    try w.int(u64, out_value);
    try w.compact(out_script.len);
    try w.put(out_script);
    try w.int(u32, lock_time);
    try w.int(u32, expiry);
    try w.int(i64, 0); // sapling balance
    try w.put(&.{ 0, 0, 0 }); // spends, outputs, joinsplits
    return w.written();
}

fn build_v5_spend(buf: []u8, prev_hash: c.Hash, out_value: u64) ![]const u8 {
    var w: c.Writer = .{ .bytes = buf };
    try w.int(u32, 0x8000_0005);
    try w.int(u32, tx.groups[5]);
    try w.int(u32, rules.Epoch.nu5.branch());
    try w.int(u32, 0); // lock_time
    try w.int(u32, 0); // expiry
    try w.compact(1);
    try w.put(&prev_hash);
    try w.int(u32, 0);
    try w.compact(0);
    try w.int(u32, 0xffff_ffff);
    try w.compact(1);
    try w.int(u64, out_value);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.put(&.{ 0, 0, 0 }); // sapling spends, outputs, orchard actions
    return w.written();
}

test "template with empty pool matches candidate and passes node.Trial.accept" {
    const testing = std.testing;
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const work = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(work);

    var a: [32768]u8 = undefined;
    var b: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&a, &b);
    var host: node.Trial = undefined;
    const now = std.math.maxInt(u32);
    try host.open(mem, &disk, .regtest, @splat(3), now);

    const pool = pool_mem.init();
    var cand_buf: [512]u8 = undefined;
    var tmpl_buf: [512]u8 = undefined;
    for (1..6) |h| {
        const params: regtest.Params = .{ .nonce = h, .tag = h * 7 };
        const cand = try regtest.candidate(&host.head, params, &cand_buf);
        const tmpl = try regtest.template(&host.head, params, &pool, work, &tmpl_buf);
        try testing.expectEqualSlices(u8, cand, tmpl);
        const stats = try host.accept(tmpl, now);
        try testing.expectEqual(@as(u32, 1), stats.transactions);
        try testing.expectEqual(@as(u64, 0), stats.fees);
    }
    const tip = host.head.chain.tip;
    try host.open(mem, &disk, .regtest, @splat(0), now);
    try testing.expectEqual(tip, host.head.chain.tip);
}

test "template topological parent-child chain, filtering, fee claim, and real ledger validation" {
    const testing = std.testing;
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const lwork = try testing.allocator.create(ledger.Workspace);
    defer testing.allocator.destroy(lwork);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    lwork.init();

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    var parent = try ledger.State.init(.regtest, &index);
    const now = std.math.maxInt(u32);

    // Mine block 1 via candidate so height = 1 and parent.tree has 1 leaf.
    var b1_buf: [512]u8 = undefined;
    const b1_raw = try regtest.candidate(&parent, .{ .nonce = 0, .tag = 1 }, &b1_buf);
    const b1 = try block.Parsed.parse(b1_raw, .regtest);
    try lwork.prepare(&index, &parent, &b1, now);
    index.publish(b1.header.hash);
    parent = lwork.next;

    // Seed a mature non-coinbase OP_TRUE UTXO into index and parent balance for height 2.
    const seed_txid: c.Hash = @splat(0xaa);
    try index.begin(index.stamp);
    try index.insert(idx.outpoint(seed_txid, 0), .{
        .amount = 100_000,
        .height = 1,
        .coinbase = false,
        .script = &.{0x51},
    });
    index.publish(parent.chain.tip);
    parent.balances[0] += 100_000;

    // Build 3-deep parent-child-grandchild chain: A (fee 15k) -> B (fee 10k) -> C (fee 15k).
    var pool = pool_mem.init();
    var buf: [256]u8 = undefined;
    const raw_a = try build_v4_spend(&buf, seed_txid, 0, 0xffff_ffff, 85_000, &.{0x51}, 0, 0);
    const id_a = try pool.insert_bytes(raw_a, .{ .fee = 15_000 }, 2);
    const raw_b = try build_v4_spend(&buf, id_a.txid, 0, 0xffff_ffff, 75_000, &.{0x51}, 0, 5);
    const id_b = try pool.insert_bytes(raw_b, .{ .fee = 10_000 }, 2);
    const raw_c = try build_v4_spend(&buf, id_b.txid, 0, 0xffff_ffff, 60_000, &.{0x51}, 0, 2);
    const id_c = try pool.insert_bytes(raw_c, .{ .fee = 15_000 }, 2);

    // Add pool txs that MUST be skipped: expired at height 2 + its child, locked, v5, zero-fee.
    const exp_seed: c.Hash = @splat(0xbb);
    const raw_exp = try build_v4_spend(&buf, exp_seed, 0, 0xffff_ffff, 50_000, &.{0x51}, 0, 1);
    const id_exp = try pool.insert_bytes(raw_exp, .{ .fee = 10_000 }, 1);
    const raw_exp_child = try build_v4_spend(
        &buf,
        id_exp.txid,
        0,
        0xffff_ffff,
        40_000,
        &.{0x51},
        0,
        0,
    );
    _ = try pool.insert_bytes(raw_exp_child, .{ .fee = 10_000 }, 1);
    const raw_locked = try build_v4_spend(&buf, @splat(0xcc), 0, 0, 50_000, &.{0x51}, 99, 0);
    _ = try pool.insert_bytes(raw_locked, .{ .fee = 10_000 }, 2);
    const raw_v5 = try build_v5_spend(&buf, @splat(0xdd), 50_000);
    _ = try pool.insert_bytes(raw_v5, .{ .fee = 10_000 }, 2);
    const raw_zero = try build_v4_spend(&buf, @splat(0xee), 0, 0xffff_ffff, 50_000, &.{0x51}, 0, 0);
    _ = try pool.insert_bytes(raw_zero, .{ .fee = 0 }, 2);

    // Build block 2 template and validate with REAL ledger.Workspace.prepare (no bypass!).
    var blk_buf: [8192]u8 = undefined;
    const b2_raw = try regtest.template(
        &parent,
        .{ .nonce = 2, .tag = 2 },
        &pool,
        rwork,
        &blk_buf,
    );
    const b2 = try block.Parsed.parse(b2_raw, .regtest);
    try testing.expectEqual(@as(u32, 4), b2.count);

    // Verify exact wire order: coinbase, A, B, C.
    var r = try c.Reader.init(b2.transactions);
    const cb = try tx.Tx.read(&r);
    try testing.expect(cb.is_coinbase());
    try testing.expectEqual(@as(i64, 625_000_000 + 40_000), cb.output_value);
    try testing.expectEqual(id_a.txid, digest.ids(&try tx.Tx.read(&r)).txid);
    try testing.expectEqual(id_b.txid, digest.ids(&try tx.Tx.read(&r)).txid);
    try testing.expectEqual(id_c.txid, digest.ids(&try tx.Tx.read(&r)).txid);
    try testing.expectEqual(@as(u32, 0), r.left());

    try lwork.prepare(&index, &parent, &b2, now);
    try testing.expectEqual(@as(u32, 4), lwork.stats.transactions);
    try testing.expectEqual(@as(u64, 40_000), lwork.stats.fees);
    index.publish(b2.header.hash);
    const confirm = try pool.confirm_block(2, &b2);
    try testing.expectEqual(@as(u32, 3), confirm.confirmed);
}

test "template ZIP 317 fee priority, unpaid action cap, size cap, and error boundaries" {
    const testing = std.testing;
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);

    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    const parent = try ledger.State.init(.regtest, &index);
    var pool = pool_mem.init();
    var buf: [256]u8 = undefined;

    // Insert underpaying tx first (fee 100 -> 2 unpaid actions), then conventional tx (fee 10_000).
    const raw_low = try build_v4_spend(&buf, @splat(0x11), 0, 0xffff_ffff, 10_000, &.{0x51}, 0, 0);
    const id_low = try pool.insert_bytes(raw_low, .{ .fee = 100 }, 1);
    const raw_high = try build_v4_spend(&buf, @splat(0x22), 0, 0xffff_ffff, 10_000, &.{0x51}, 0, 0);
    const id_high = try pool.insert_bytes(raw_high, .{ .fee = 10_000 }, 1);
    // Child of underpaying tx pays conventional fee; must still appear AFTER its parent.
    const raw_child = try build_v4_spend(&buf, id_low.txid, 0, 0xffff_ffff, 5_000, &.{0x51}, 0, 0);
    const id_child = try pool.insert_bytes(raw_child, .{ .fee = 10_000 }, 1);

    var blk_buf: [4096]u8 = undefined;
    const raw = try regtest.template(&parent, .{ .nonce = 0, .tag = 1 }, &pool, rwork, &blk_buf);
    const parsed = try block.Parsed.parse(raw, .regtest);
    try testing.expectEqual(@as(u32, 4), parsed.count);
    var r = try c.Reader.init(parsed.transactions);
    _ = try tx.Tx.read(&r); // coinbase
    try testing.expectEqual(id_high.txid, digest.ids(&try tx.Tx.read(&r)).txid);
    try testing.expectEqual(id_low.txid, digest.ids(&try tx.Tx.read(&r)).txid);
    try testing.expectEqual(id_child.txid, digest.ids(&try tx.Tx.read(&r)).txid);

    // Block unpaid action cap = 50: 25 underpaying 2-action txs fit (= 50), 26th (= 52) skipped.
    pool.clear();
    for (0..26) |k| {
        var prev: c.Hash = @splat(0x40);
        prev[0] = @intCast(k);
        const item = try build_v4_spend(&buf, prev, 0, 0xffff_ffff, 1_000, &.{0x51}, 0, 0);
        _ = try pool.insert_bytes(item, .{ .fee = 100 }, 1);
    }
    var cap_buf: [16_384]u8 = undefined;
    const cap_raw = try regtest.template(
        &parent,
        .{ .nonce = 0, .tag = 2 },
        &pool,
        rwork,
        &cap_buf,
    );
    const cap_parsed = try block.Parsed.parse(cap_raw, .regtest);
    try testing.expectEqual(@as(u32, 26), cap_parsed.count); // 1 coinbase + 25 txs

    // Tight dst buffer caps tx count cleanly; undersized dst fails with NoSpace.
    var tight_buf: [600]u8 = undefined;
    const tight_raw = try regtest.template(
        &parent,
        .{ .nonce = 0, .tag = 3 },
        &pool,
        rwork,
        &tight_buf,
    );
    const tight_parsed = try block.Parsed.parse(tight_raw, .regtest);
    try testing.expect(tight_parsed.count < cap_parsed.count);
    try testing.expect(tight_parsed.count >= 2);

    var tiny: [100]u8 = undefined;
    try testing.expectError(
        error.NoSpace,
        regtest.template(&parent, .{ .nonce = 0, .tag = 4 }, &pool, rwork, &tiny),
    );
    const empty_payout: regtest.Params = .{ .nonce = 0, .tag = 5, .payout = &.{} };
    try testing.expectError(
        error.InvalidPayout,
        regtest.template(&parent, empty_payout, &pool, rwork, &blk_buf),
    );

    var main_parent = parent;
    main_parent.chain.network = .mainnet;
    try testing.expectError(
        error.PrivateNetworkOnly,
        regtest.template(&main_parent, .{ .nonce = 0, .tag = 6 }, &pool, rwork, &blk_buf),
    );
}

test "template filters real fixtures/nu7.zref transactions and passes node.Trial.accept" {
    const reference = @import("../../testing/root.zig").reference;
    const testing = std.testing;

    const data = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(data);

    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    const pool_mem = try testing.allocator.create(SmallPoolMem);
    defer testing.allocator.destroy(pool_mem);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);

    var a: [32768]u8 = undefined;
    var b: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&a, &b);
    var host: node.Trial = undefined;
    const now = std.math.maxInt(u32);
    try host.open(mem, &disk, .regtest, @splat(5), now);

    var pool_v56 = pool_mem.init();
    var ref_reader = try reference.Reader.init(data);
    var loaded_v56: u32 = 0;
    var saw_v4 = false;
    for (0..reference.count) |_| {
        const rec = try ref_reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tx_r = try c.Reader.init(parsed.transactions);
        for (0..parsed.count) |i| {
            const t = try tx.Tx.read(&tx_r);
            if (i == 0) continue;
            if (t.version == 4 and !saw_v4) {
                saw_v4 = true;
            }
            if (t.version >= 5 and loaded_v56 < 12) {
                _ = pool_v56.insert(&t, .{ .fee = 20_000 }, 1) catch continue;
                loaded_v56 += 1;
            }
        }
        if (loaded_v56 >= 12 and saw_v4) break;
    }
    try testing.expect(loaded_v56 > 0);
    try testing.expect(saw_v4);

    // Under ordinary .regtest (Canopy), Mainnet v5/v6 txs are skipped; block is accepted cleanly.
    var blk_buf: [4096]u8 = undefined;
    const raw = try regtest.template(
        &host.head,
        .{ .nonce = 1, .tag = 1 },
        &pool_v56,
        rwork,
        &blk_buf,
    );
    const stats = try host.accept(raw, now);
    try testing.expectEqual(@as(u32, 1), stats.transactions);
    try testing.expectEqual(@as(u64, 0), stats.fees);
}

fn verify_modern_coinbase(
    profile: *const modern_regtest.Profile,
    active: rules.Epoch,
    height: u32,
    parsed: *const block.Parsed,
    parent_reserve: funding.ReserveState,
    blk_report: *block.Report,
) !modern_regtest.CoinbaseReport {
    const testing = std.testing;
    var r = try c.Reader.init(parsed.transactions);
    if (active.at_least(.nu8)) {
        try testing.expect(v7.is_v7_prefix(&r));
        const view = try v7.read(&r);
        try testing.expectEqual(@as(u32, 0), r.left());
        const ids = try v7.ids(&view);
        try testing.expectEqual(parsed.header.merkle_root, ids.txid);
        blk_report.auth_root = ids.auth;
        return modern_regtest.validate_v7_coinbase(
            profile,
            height,
            parsed.header.time,
            &view,
            0,
            0,
            parent_reserve,
        );
    }
    try testing.expect(!v7.is_v7_prefix(&r));
    const cb = try tx.Tx.read(&r);
    try testing.expectEqual(@as(u32, 0), r.left());
    try testing.expectEqual(@as(u32, 6), cb.version);
    try rules.transaction_rules(&cb, active, height, parsed.header.time, true);
    const ids = digest.ids(&cb);
    try testing.expectEqual(parsed.header.merkle_root, ids.txid);
    blk_report.inputs = cb.input_count;
    blk_report.outputs = cb.output_count;
    blk_report.auth_root = ids.auth;
    return modern_regtest.validate_legacy_coinbase(profile, height, &cb, 0, 0, parent_reserve);
}

fn verify_and_advance_modern(
    profile: *const modern_regtest.Profile,
    state: *ledger.State,
    raw: []const u8,
    now: u64,
) !void {
    const testing = std.testing;
    const height = state.chain.height + 1;
    const active = try modern_regtest.epoch(profile, height);
    const parsed = try block.Parsed.parse(raw, .regtest);
    try testing.expectEqual(@as(u32, 1), parsed.count);

    const parent_reserve = state.reserve orelse try profile.seed_reserve();
    const expected_history = state.tree.root() orelse c.zero;
    var blk_report: block.Report = .{};
    const cb_report = try verify_modern_coinbase(
        profile,
        active,
        height,
        &parsed,
        parent_reserve,
        &blk_report,
    );

    const commit = c.digest("ZcashBlockCommit", .{
        &expected_history,
        &blk_report.auth_root,
        &c.zero,
    });
    try testing.expectEqual(commit, parsed.header.commitment);

    try state.chain.advance(&parsed.header, now);
    try pools.append_history(
        &state.tree,
        active,
        height,
        &parsed.header,
        &blk_report,
        state.notes.roots,
    );

    const parent_pools: modern_regtest.Pools = .{
        state.balances[0], state.balances[1], state.balances[2],
        state.balances[3], state.balances[4], state.balances[5],
        0,
    };
    const deltas: modern_regtest.PoolDeltas = .{
        cb_report.transparent_output_value, 0, 0, 0, 0, 0, 0,
    };
    const step = try modern_regtest.apply_monetary_step(
        profile,
        height,
        parent_pools,
        deltas,
        &cb_report,
    );
    state.balances = step.pools[0..6].*;
    state.reserve = step.reserve;
}

test "connected modern_candidate private chain 0..30 across NU7 (v6) -> NU8 (v7) with tree checks" {
    const testing = std.testing;
    const idx_mem = try testing.allocator.create(SmallIdxMem);
    defer testing.allocator.destroy(idx_mem);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);

    const profile = modern_regtest.Profile.phase7_default();
    const now = std.math.maxInt(u32);
    var buf: [1024]u8 = undefined;

    // Test both genesis reserve = null (auto-seeded from profile) and pre-seeded reserve.
    for ([_]bool{ false, true }) |pre_seed| {
        const chain = try headers.Chain.init(.regtest);
        var index = idx_mem.init(chain.tip);
        var state = try ledger.State.init(.regtest, &index);
        if (pre_seed) state.reserve = try profile.seed_reserve();

        for (1..31) |h_usize| {
            const h: u32 = @intCast(h_usize);
            const raw = try regtest.modern_candidate(
                &state,
                .{ .nonce = h, .tag = h },
                rwork,
                &buf,
            );
            try verify_and_advance_modern(&profile, &state, raw, now);
            try testing.expectEqual(h, state.chain.height);
            try testing.expectEqual(@as(u64, 1_000_000_000), state.reserve.?.balance);
            const expected_issued = try modern_regtest.scheduled_issuance(&profile, h);
            try testing.expectEqual(expected_issued, @as(u128, @intCast(state.balances[0])));
            if (h < 25) {
                try testing.expectEqual(rules.Epoch.nu7.branch(), state.tree.branch_id);
                try testing.expectEqual(h, state.tree.leaf_count);
            } else {
                try testing.expectEqual(rules.Epoch.nu8.branch(), state.tree.branch_id);
                try testing.expectEqual(h - 24, state.tree.leaf_count);
            }
        }
    }

    // Halving migration probes at heights 287 (still 208_333_333) and 859 (104_166_666).
    const chain = try headers.Chain.init(.regtest);
    var index = idx_mem.init(chain.tip);
    var probe = try ledger.State.init(.regtest, &index);
    probe.reserve = try profile.seed_reserve();
    probe.tree = history.Tree.init(.v3, rules.Epoch.nu8.branch());
    // Supply 11 ancestor samples required by median_time_past for heights >= 11.
    probe.chain.count = 11;
    for (0..11) |i| {
        probe.chain.samples[i] = .{
            .time = 1_700_000_000 - @as(u32, @intCast(i * 25)),
            .bits = @import("../../consensus/root.zig").difficulty.pow_limit_bits_regtest,
        };
    }

    for ([_]struct { parent_h: u32, expected_sub: u64 }{
        .{ .parent_h = 286, .expected_sub = 208_333_333 },
        .{ .parent_h = 858, .expected_sub = 104_166_666 },
    }) |tc| {
        probe.chain.height = tc.parent_h;
        const raw = try regtest.modern_candidate(
            &probe,
            .{ .nonce = 0, .tag = tc.parent_h + 1 },
            rwork,
            &buf,
        );
        const parsed = try block.Parsed.parse(raw, .regtest);
        var r = try c.Reader.init(parsed.transactions);
        const view = try v7.read(&r);
        const rep = try modern_regtest.validate_v7_coinbase(
            &profile,
            tc.parent_h + 1,
            parsed.header.time,
            &view,
            0,
            0,
            probe.reserve,
        );
        try testing.expectEqual(tc.expected_sub, rep.split.total_subsidy);
    }

    // Negative checks on modern_candidate.
    var bad_net = probe;
    bad_net.chain.network = .mainnet;
    try testing.expectError(
        error.PrivateNetworkOnly,
        regtest.modern_candidate(&bad_net, .{ .nonce = 0, .tag = 1 }, rwork, &buf),
    );
    try testing.expectError(
        error.InvalidPayout,
        regtest.modern_candidate(&probe, .{ .nonce = 0, .tag = 1, .payout = &.{} }, rwork, &buf),
    );
    var tiny: [64]u8 = undefined;
    try testing.expectError(
        error.NoSpace,
        regtest.modern_candidate(&probe, .{ .nonce = 0, .tag = 1 }, rwork, &tiny),
    );
}
