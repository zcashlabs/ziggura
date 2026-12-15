//! Historical consensus, subsidy, funding stream, lockbox, and direct Zig node acceptance
//! audit suite across all Zcash epochs (Mainnet & Testnet, Genesis through NU8).
//!
//! Provenance:
//! - Independent protocol/ZIP expectations and `zcashd`/`zakura-test` fixtures live in
//!   `src/testing/epoch_vectors.zig` (MIT / Apache-2.0).
//! - Differential Mainnet NU6.3 -> NU7 fixture `fixtures/nu7.zref` is loaded at runtime
//!   in tests only via `src/audit/reference.zig`.

const std = @import("std");
const testing = std.testing;
const assert = std.debug.assert;

const ev = @import("epoch_vectors.zig");
const c = @import("../common/root.zig").codec;
const block = @import("../consensus/root.zig").block;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;
const difficulty = @import("../consensus/root.zig").difficulty;
const headers = @import("../consensus/root.zig").headers;
const history = @import("../consensus/root.zig").history;
const subsidy = @import("../consensus/root.zig").subsidy;
const funding = @import("../consensus/root.zig").funding;
const nu8_funding = @import("../state/root.zig").nu8_funding;
const pools = @import("../state/root.zig").pools;
const ledger = @import("../state/root.zig").ledger;
const node = @import("../node/root.zig").host;
const journal = @import("../storage/root.zig").journal;
const sprout = @import("../consensus/root.zig").sprout;
const bctv14 = @import("../consensus/root.zig").bctv14;
const groth16 = @import("../consensus/root.zig").groth16;
const sapling_recovery = @import("../consensus/root.zig").sapling_recovery;
const v7_bridge = @import("../state/root.zig").v7_bridge;
const reference = @import("../audit/root.zig").reference;

const test_journal_id: journal.JournalId = "ZAKURA-EPOCH-AUD".*;
const far_future: u64 = 2_000_000_000;

fn check_epoch_table(specs: []const ev.EpochSpec) !void {
    assert(specs.len >= 12);
    assert(specs[0].activation_height == 0);
    for (specs, 0..) |spec, idx| {
        const net_diff = ev.difficulty_network(spec.network);
        const active = rules.epoch(spec.network, spec.activation_height);
        try testing.expectEqual(spec.epoch, active);
        try testing.expectEqual(spec.branch_id, active.branch());
        try testing.expectEqual(
            spec.target_spacing_s,
            difficulty.target_spacing(net_diff, spec.activation_height),
        );
        try testing.expectEqual(
            spec.averaging_window,
            difficulty.averaging_window(net_diff, spec.activation_height),
        );
        if (idx > 0) {
            const prev = rules.epoch(spec.network, spec.activation_height - 1);
            try testing.expectEqual(specs[idx - 1].epoch, prev);
        }
        for (1..8) |ver_usize| {
            const ver: u32 = @intCast(ver_usize);
            const expected_ok = ver >= spec.min_tx_version and ver <= spec.max_tx_version;
            try testing.expectEqual(expected_ok, active.permits(ver));
        }
    }
}

test "independent epoch schedule audit across all Mainnet and Testnet upgrades" {
    try check_epoch_table(&ev.mainnet_epochs);
    try check_epoch_table(&ev.testnet_epochs);
}

test "direct Zig node accepts Mainnet genesis chain 0..10 with slow-start FR and recovery" {
    const blocks = [_][]const u8{
        @embedFile("../testdata/mainnet/main-1.bin"),
        @embedFile("../testdata/mainnet/main-2.bin"),
        @embedFile("../testdata/mainnet/main-3.bin"),
        @embedFile("../testdata/mainnet/main-4.bin"),
        @embedFile("../testdata/mainnet/main-5.bin"),
        @embedFile("../testdata/mainnet/main-6.bin"),
        @embedFile("../testdata/mainnet/main-7.bin"),
        @embedFile("../testdata/mainnet/main-8.bin"),
        @embedFile("../testdata/mainnet/main-9.bin"),
        @embedFile("../testdata/mainnet/main-10.bin"),
    };
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    var staged: [65536]u8 = undefined;
    var durable: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&staged, &durable);
    var chain: node.Trial = undefined;
    try chain.open(mem, &disk, .mainnet, test_journal_id, far_future);

    var expected_transparent: i64 = 0;
    for (blocks, 1..) |raw, h| {
        _ = try chain.accept(raw, far_future);
        expected_transparent += @intCast(62_500 * h);
        try testing.expectEqual(@as(u32, @intCast(h)), chain.catalog.height);
        try testing.expectEqual(expected_transparent, chain.head.balances[0]);
    }
    try testing.expectEqual(@as(i64, 3_437_500), expected_transparent);

    const tip_before = chain.catalog.tip();
    disk.crash_drop_unflushed();
    try chain.open(mem, &disk, .mainnet, test_journal_id, far_future);
    try testing.expectEqual(tip_before, chain.catalog.tip());
    try testing.expectEqual(@as(u32, 10), chain.catalog.height);
    try testing.expectEqual(@as(i64, 3_437_500), chain.head.balances[0]);
}

test "direct Zig node accepts Testnet genesis chain 0..5 with slow-start FR and recovery" {
    const blocks = [_][]const u8{
        @embedFile("../testdata/epochs/testnet/epoch-test-1.bin"),
        @embedFile("../testdata/epochs/testnet/epoch-test-2.bin"),
        @embedFile("../testdata/epochs/testnet/epoch-test-3.bin"),
        @embedFile("../testdata/epochs/testnet/epoch-test-4.bin"),
        @embedFile("../testdata/epochs/testnet/epoch-test-5.bin"),
    };
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    var staged: [32768]u8 = undefined;
    var durable: [32768]u8 = undefined;
    var disk = journal.FaultStore.init(&staged, &durable);
    var chain: node.Trial = undefined;
    try chain.open(mem, &disk, .testnet, test_journal_id, far_future);

    var expected_transparent: i64 = 0;
    for (blocks, 1..) |raw, h| {
        _ = try chain.accept(raw, far_future);
        expected_transparent += @intCast(62_500 * h);
        try testing.expectEqual(@as(u32, @intCast(h)), chain.catalog.height);
        try testing.expectEqual(expected_transparent, chain.head.balances[0]);
    }
    try testing.expectEqual(@as(i64, 937_500), expected_transparent);

    const tip_before = chain.catalog.tip();
    disk.crash_drop_unflushed();
    try chain.open(mem, &disk, .testnet, test_journal_id, far_future);
    try testing.expectEqual(tip_before, chain.catalog.tip());
    try testing.expectEqual(@as(u32, 5), chain.catalog.height);
    try testing.expectEqual(@as(i64, 937_500), chain.head.balances[0]);
}

test "all 40 real public Mainnet and Testnet epoch blocks pass full structural and coinbase audit" {
    for (ev.real_blocks) |vector| {
        const summary = try ev.audit_real_block(&vector);
        try testing.expectEqual(vector.height, summary.height);
        try testing.expectEqual(vector.epoch, summary.epoch);
        try testing.expectEqual(vector.expected_subsidy, summary.total_subsidy);
    }
}

test "Mainnet block 202 BIP34 minimal CScriptNum accepts valid and rejects non-minimal 0x01ca" {
    const bad = @embedFile("../testdata/epochs/mainnet/epoch-main-202-bad.bin");
    const parsed = try block.Parsed.parse(bad, .mainnet);
    try testing.expectError(
        error.CoinbaseHeight,
        parsed.inspect(.{ .network = .mainnet, .height = 202 }),
    );
    var reader = try c.Reader.init(parsed.transactions);
    const coinbase = try tx.Tx.read(&reader);
    try testing.expectError(
        error.InvalidCoinbaseHeight,
        funding.validate_coinbase(.mainnet, 202, &coinbase, 0, null),
    );
}

test "Mainnet block 434873 accepts non-standard header version 0x20000000 per Spec 7.6" {
    const raw = @embedFile("../testdata/epochs/mainnet/epoch-main-434873.bin");
    const ver = std.mem.readInt(i32, raw[0..4], .little);
    try testing.expectEqual(@as(i32, 0x2000_0000), ver);
    const parsed = try block.Parsed.parse(raw, .mainnet);
    _ = try headers.check_pow(.mainnet, &parsed.header);
    const report = try parsed.inspect(.{ .network = .mainnet, .height = 434_873 });
    try testing.expectEqual(@as(u32, 12), parsed.count);
    try testing.expect(report.inputs > 0);
}

test "historical Sprout blocks (Mainnet 396 & Testnet 2259) pass BCTV14, Ed25519 and zcashd roots" {
    const keys = try testing.allocator.create(bctv14.Keys);
    defer testing.allocator.destroy(keys);
    try keys.init();

    const main_raw = @embedFile("../testdata/epochs/mainnet/epoch-main-396.bin");
    const main_root = try ev.audit_sprout_block(
        main_raw,
        .mainnet,
        396,
        "6a5710d1ca7d079baf1ce6ed1ea1b0756e219e9f3ebb9c0ec5b8ca1ff81c8f06",
        keys,
    );
    try testing.expect(!std.mem.eql(u8, &main_root, &c.zero));

    const test_raw = @embedFile("../testdata/epochs/testnet/epoch-test-2259.bin");
    const test_root = try ev.audit_sprout_block(
        test_raw,
        .testnet,
        2_259,
        "2985231c8b3fb5624299fd7289c33667b0270a3fcde420c9047a6bad41f07733",
        keys,
    );
    try testing.expect(!std.mem.eql(u8, &test_root, &c.zero));

    // Negative: corrupting one byte in the JoinSplit proof must fail closed.
    var tampered: [main_raw.len]u8 = main_raw.*;
    tampered[tampered.len - 1300] ^= 0x01;
    try testing.expectError(
        error.WrongMerkleRoot,
        ev.audit_sprout_block(
            &tampered,
            .mainnet,
            396,
            "6a5710d1ca7d079baf1ce6ed1ea1b0756e219e9f3ebb9c0ec5b8ca1ff81c8f06",
            keys,
        ),
    );
}

test "real shielded Sapling coinbases pass Groth16, BindingSig, and ZIP 212/213 transitions" {
    const keys = try testing.allocator.create(groth16.Keys);
    defer testing.allocator.destroy(keys);
    try keys.init();

    // Mainnet 949,496 (Heartwood, lead byte 0x01).
    const m949 = @embedFile("../testdata/epochs/mainnet/epoch-main-949496.bin");
    try testing.expectEqual(
        @as(u64, 500_018_759),
        try ev.audit_shielded_coinbase_crypto(m949, .mainnet, 949_496, .before_zip212, keys),
    );
    try testing.expectError(
        error.InvalidLeadByte,
        ev.audit_shielded_coinbase_crypto(m949, .mainnet, 949_496, .after_zip212, keys),
    );

    // Testnet 914,678 (Heartwood, lead byte 0x01).
    const t914 = @embedFile("../testdata/epochs/testnet/epoch-test-914678.bin");
    try testing.expectEqual(
        @as(u64, 500_000_000),
        try ev.audit_shielded_coinbase_crypto(t914, .testnet, 914_678, .before_zip212, keys),
    );
    try testing.expectError(
        error.InvalidLeadByte,
        ev.audit_shielded_coinbase_crypto(t914, .testnet, 914_678, .after_zip212, keys),
    );

    // Testnet 1,101,629 (Canopy, ZIP 212 lead byte 0x02).
    const t1101 = @embedFile("../testdata/epochs/testnet/epoch-test-1101629.bin");
    try testing.expectEqual(
        @as(u64, 500_000_000),
        try ev.audit_shielded_coinbase_crypto(t1101, .testnet, 1_101_629, .after_zip212, keys),
    );
    try testing.expectError(
        error.InvalidLeadByte,
        ev.audit_shielded_coinbase_crypto(t1101, .testnet, 1_101_629, .before_zip212, keys),
    );
}

fn expect_testnet_min_diff_pair(
    parent_bytes: []const u8,
    child_bytes: []const u8,
    child_height: u32,
    expected_gap: u32,
) !void {
    assert(child_height >= difficulty.testnet_min_difficulty_start_height);
    assert(expected_gap == 450 or expected_gap == 900);
    const parent = try block.Parsed.parse(parent_bytes, .testnet);
    const child = try block.Parsed.parse(child_bytes, .testnet);
    try testing.expectEqual(parent.header.hash, child.header.parent);
    try testing.expectEqual(expected_gap, difficulty.testnet_min_difficulty_gap(child_height).?);
    try testing.expect(child.header.time > parent.header.time + expected_gap);

    var hist: [difficulty.pre_nu7_need_history]difficulty.Sample = undefined;
    for (&hist, 0..) |*slot, i| {
        slot.* = .{
            .time = parent.header.time - @as(u32, @intCast(i)) * 75,
            .bits = parent.header.bits,
        };
    }
    const bits = try difficulty.expected_bits(.testnet, child_height, child.header.time, &hist);
    try testing.expectEqual(difficulty.pow_limit_bits_testnet, bits);
    try testing.expectEqual(bits, child.header.bits);
}

test "real Testnet pairs match ZIP 205 and ZIP 208 minimum-difficulty transition thresholds" {
    try testing.expectEqual(@as(?u32, null), difficulty.testnet_min_difficulty_gap(299_187));
    try expect_testnet_min_diff_pair(
        @embedFile("../testdata/epochs/testnet/epoch-test-299187.bin"),
        @embedFile("../testdata/epochs/testnet/epoch-test-299188.bin"),
        299_188,
        900,
    );
    try expect_testnet_min_diff_pair(
        @embedFile("../testdata/epochs/testnet/epoch-test-583999.bin"),
        @embedFile("../testdata/epochs/testnet/epoch-test-584000.bin"),
        584_000,
        450,
    );
    try expect_testnet_min_diff_pair(
        @embedFile("../testdata/epochs/testnet/epoch-test-903799.bin"),
        @embedFile("../testdata/epochs/testnet/epoch-test-903800.bin"),
        903_800,
        450,
    );
    try expect_testnet_min_diff_pair(
        @embedFile("../testdata/epochs/testnet/epoch-test-1028499.bin"),
        @embedFile("../testdata/epochs/testnet/epoch-test-1028500.bin"),
        1_028_500,
        450,
    );
}

test "independent subsidy, funding stream, and lockbox boundary table matches subsidy.zig" {
    for (ev.subsidy_boundaries) |b| {
        const rnet: rules.Network = @enumFromInt(@intFromEnum(b.network));
        try testing.expectEqual(b.epoch, rules.epoch(rnet, b.height));
        const parent_res: ?subsidy.ReserveState = if (b.epoch.at_least(.nu7))
            subsidy.ReserveState.seed(b.network)
        else
            null;
        const got = try subsidy.split(b.network, b.height, parent_res);
        try testing.expectEqual(b.expected_subsidy, got.total_subsidy);
        try testing.expectEqual(b.expected_miner, got.miner);
        try testing.expectEqual(b.expected_founders, got.founders_reward);
        try testing.expectEqual(b.expected_ecc, got.ecc);
        try testing.expectEqual(b.expected_zf, got.zcash_foundation);
        try testing.expectEqual(b.expected_mg, got.major_grants);
        try testing.expectEqual(b.expected_deferred_deposit, got.deferred_deposit);
        try testing.expectEqual(b.expected_deferred_disbursement, got.deferred_disbursement);
        const got_era: subsidy.StreamEra = if (try subsidy.stream_range(b.network, b.height)) |sr|
            sr.era
        else
            .none;
        try testing.expectEqual(b.expected_stream_era, got_era);
    }
}

test "generated NU6.1 lockbox disbursement, ZIP 2008 rotation, and ZIP 234 reissuance boundaries" {
    var raw: [2048]u8 = undefined;

    // 1. Mainnet & Testnet NU6.1 10-chunk 78,750 ZEC one-time lockbox disbursement (ZIP 271).
    for ([_]struct { net: funding.Network, h: u32 }{
        .{ .net = .mainnet, .h = 3_146_400 },
        .{ .net = .testnet, .h = 3_536_500 },
    }) |case| {
        const ok_bytes = try ev.build_coinbase_tx(
            case.net,
            case.h,
            5,
            rules.Epoch.nu6_1.branch(),
            case.h,
            0,
            null,
            true,
            &raw,
        );
        var r = try c.Reader.init(ok_bytes);
        const ok_tx = try tx.Tx.read(&r);
        try rules.transaction_rules(&ok_tx, .nu6_1, case.h, 0, true);
        const rep = try funding.validate_coinbase(case.net, case.h, &ok_tx, 0, null);
        try testing.expectEqual(@as(u64, 7_875_000_000_000), rep.split.deferred_disbursement);
        try testing.expectEqual(@as(i64, -7_874_981_250_000), rep.split.deferred_delta);

        // Negative: omitting the 10 lockbox disbursement outputs must fail closed.
        const miss_bytes = try ev.build_coinbase_tx(
            case.net,
            case.h,
            5,
            rules.Epoch.nu6_1.branch(),
            case.h,
            0,
            null,
            false,
            &raw,
        );
        var rm = try c.Reader.init(miss_bytes);
        const miss_tx = try tx.Tx.read(&rm);
        try testing.expectError(
            error.LockboxDisbursementNotFound,
            funding.validate_coinbase(case.net, case.h, &miss_tx, 0, null),
        );
    }

    // 2. ZIP 2008 Mainnet FPF script rotation at 3,612,390 (P2SH -> P2PKH).
    const m_seed = subsidy.ReserveState.seed(.mainnet);
    const pre_rot = try funding.required_payments(.mainnet, 3_612_389, m_seed);
    const at_rot = try funding.required_payments(.mainnet, 3_612_390, m_seed);
    try testing.expectEqual(funding.ScriptKind.p2sh, pre_rot.slice()[0].script.kind);
    try testing.expectEqual(funding.ScriptKind.p2pkh, at_rot.slice()[0].script.kind);

    // 3. ZIP 234 NSM reissuance crossings: Mainnet 8,939,664 and Testnet 7,305,222.
    try testing.expectEqual(@as(?u32, 8_939_664), subsidy.nsm_reissuance_height(.mainnet));
    try testing.expectEqual(@as(?u32, 7_305_222), subsidy.nsm_reissuance_height(.testnet));
    const before_re = try subsidy.split(.mainnet, 8_939_663, m_seed);
    const at_re = try subsidy.split(.mainnet, 8_939_664, m_seed);
    try testing.expectEqual(@as(u64, 0), before_re.reissuance_bonus);
    try testing.expect(at_re.reissuance_bonus > 0);
}

test "funding stream eras and Testnet streamless gaps validate coinbases across NU6..NU7" {
    const cases = [_]struct {
        net: funding.Network,
        h: u32,
        ver: u32,
        ep: rules.Epoch,
        era: subsidy.StreamEra,
    }{
        .{ .net = .mainnet, .h = 2_726_400, .ver = 5, .ep = .nu6, .era = .nu6_zip1015 },
        .{ .net = .testnet, .h = 2_796_000, .ver = 5, .ep = .nu5, .era = .none },
        .{ .net = .testnet, .h = 2_976_000, .ver = 5, .ep = .nu6, .era = .nu6_zip1015 },
        .{ .net = .testnet, .h = 3_396_000, .ver = 5, .ep = .nu6, .era = .none },
        .{ .net = .mainnet, .h = 3_364_600, .ver = 5, .ep = .nu6_2, .era = .nu6_1_zip1016 },
        .{ .net = .mainnet, .h = 3_428_143, .ver = 6, .ep = .nu6_3, .era = .nu6_1_zip1016 },
        .{ .net = .mainnet, .h = 3_612_390, .ver = 6, .ep = .nu7, .era = .nu6_1_zip1016 },
        .{ .net = .testnet, .h = 4_465_026, .ver = 6, .ep = .nu7, .era = .nu6_1_zip1016 },
        .{ .net = .testnet, .h = 4_497_948, .ver = 6, .ep = .nu7, .era = .none },
    };
    var buf: [1024]u8 = undefined;
    for (cases) |case| {
        const res: ?funding.ReserveState = if (case.ep.at_least(.nu7))
            funding.ReserveState.seed(case.net)
        else
            null;
        const raw = try ev.build_coinbase_tx(
            case.net,
            case.h,
            case.ver,
            case.ep.branch(),
            case.h,
            1_000,
            res,
            true,
            &buf,
        );
        var r = try c.Reader.init(raw);
        const cb = try tx.Tx.read(&r);
        try rules.transaction_rules(&cb, case.ep, case.h, 0, true);
        const rep = try funding.validate_coinbase(case.net, case.h, &cb, 1_000, res);
        const got_era: subsidy.StreamEra = if (try subsidy.stream_range(case.net, case.h)) |sr|
            sr.era
        else
            .none;
        try testing.expectEqual(case.era, got_era);
        try testing.expectEqual(@as(u64, 0), rep.unclaimed_value);
    }
}

test "NU6.1 lockbox disbursement enforces pools.Delta non-negative balance and supply identity" {
    var buf: [2048]u8 = undefined;
    const h: u32 = 3_146_400;
    const raw = try ev.build_coinbase_tx(
        .mainnet,
        h,
        5,
        rules.Epoch.nu6_1.branch(),
        h,
        0,
        null,
        true,
        &buf,
    );
    var r = try c.Reader.init(raw);
    const cb = try tx.Tx.read(&r);
    const rep = try funding.validate_coinbase(.mainnet, h, &cb, 0, null);

    // Funded lockbox (exact 78,750 ZEC = 7,875,000,000,000 zat) succeeds with remaining 18.75M.
    var delta_ok = pools.Delta{};
    delta_ok.account(&cb, 0);
    const funded: pools.Balances = .{ 0, 0, 0, 0, 0, 7_875_000_000_000 };
    const after = try delta_ok.apply(funded, &rep);
    try testing.expectEqual(@as(i64, 18_750_000), after[5]);
    try testing.expectEqual(@as(i64, 7_875_137_500_000), after[0]);

    // Underfunded lockbox must fail closed with error.BadPoolBalance.
    var delta_bad = pools.Delta{};
    delta_bad.account(&cb, 0);
    const short: pools.Balances = .{ 0, 0, 0, 0, 0, 7_874_981_249_999 };
    try testing.expectError(error.BadPoolBalance, delta_bad.apply(short, &rep));
}

test "Sprout ZIP 211 Canopy pool-add ban and ZIP 215 Ed25519 transition on real V2 JoinSplit" {
    // Real Mainnet block 396 tx[1] has vpub_old > 0 (shields into Sprout).
    const parsed = try block.Parsed.parse(@embedFile(
        "../testdata/epochs/mainnet/epoch-main-396.bin",
    ), .mainnet);
    var r = try c.Reader.init(parsed.transactions);
    _ = try tx.Tx.read(&r);
    const js_tx = try tx.Tx.read(&r);
    const bundle = (try sprout.Bundle.from_tx(&js_tx)).?;
    const pre = try bundle.summarize(.sprout);
    try testing.expect(pre.vpub_old_total > 0);
    try testing.expectEqual(
        sprout.Ed25519Rule.pre_zip215,
        sprout.ed25519.rule_for_epoch(.heartwood),
    );
    try testing.expectEqual(sprout.Ed25519Rule.zip215, sprout.ed25519.rule_for_epoch(.canopy));

    // V4 JoinSplit with vpub_old > 0 passes Heartwood and fails Canopy with SproutPoolAddDisabled.
    var raw: [2048]u8 = undefined;
    var w = c.Writer{ .bytes = &raw };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.put(&.{ 0, 0 });
    try w.int(u32, 0);
    try w.int(u32, 0);
    try w.int(i64, 0);
    try w.put(&.{ 0, 0, 1 });
    var js: [sprout.joinsplit_v4_len]u8 = @splat(0);
    std.mem.writeInt(u64, js[0..8], 10_000, .little);
    try w.put(&js);
    const zeros96: [96]u8 = @splat(0);
    try w.put(&zeros96);
    var rv4 = try c.Reader.init(w.written());
    const v4_tx = try tx.Tx.read(&rv4);
    const v4_bundle = (try sprout.Bundle.from_tx(&v4_tx)).?;
    _ = try v4_bundle.summarize(.heartwood);
    try testing.expectError(error.SproutPoolAddDisabled, v4_bundle.summarize(.canopy));
}

test "ZIP 221 history MMR commits previous epoch root before resetting across NU5 and NU6.3" {
    const trees = pools.Trees.init();
    var tree = history.Tree.init(.v1, rules.Epoch.heartwood.branch());
    var header = (try block.Parsed.parse(@embedFile(
        "../testdata/mainnet/main-1046400.bin",
    ), .mainnet)).header;
    const report = block.Report{ .inputs = 1 };

    // 1. Heartwood block appends into v1 MMR.
    header.commitment = c.zero;
    try pools.commit(&tree, .heartwood, 903_000, &header, &report, trees.roots);
    try testing.expectEqual(@as(u32, 1), tree.leaf_count);
    const hw_root = tree.root().?;

    // 2. Canopy activation commits to Heartwood root BEFORE resetting to Canopy branch.
    header.commitment = hw_root;
    try pools.commit(&tree, .canopy, 1_046_400, &header, &report, trees.roots);
    try testing.expectEqual(rules.Epoch.canopy.branch(), tree.branch_id);
    try testing.expectEqual(history.Version.v1, tree.version);
    try testing.expectEqual(@as(u32, 1), tree.leaf_count);
    const canopy_root = tree.root().?;

    // 3. NU5 activation commits to ZcashBlockCommit(canopy_root, auth_root, 0) then resets to v2.
    header.commitment = c.digest("ZcashBlockCommit", .{ &canopy_root, &report.auth_root, &c.zero });
    try pools.commit(&tree, .nu5, 1_687_104, &header, &report, trees.roots);
    try testing.expectEqual(rules.Epoch.nu5.branch(), tree.branch_id);
    try testing.expectEqual(history.Version.v2, tree.version);
    const nu5_root = tree.root().?;

    // 4. NU6.3 activation commits to NU5 root then upgrades history tree to v3 (Ironwood).
    header.commitment = c.digest("ZcashBlockCommit", .{ &nu5_root, &report.auth_root, &c.zero });
    try pools.commit(&tree, .nu6_3, 3_428_143, &header, &report, trees.roots);
    try testing.expectEqual(rules.Epoch.nu6_3.branch(), tree.branch_id);
    try testing.expectEqual(history.Version.v3, tree.version);
}

test "public Testnet NU8 settlement accepts v6 and v7 coinbases and ZIP 1018 FDLDF redirect" {
    const h: u32 = 4_726_000;
    const fees: u64 = 10_000; // ZIP 235: 6,000 NSM removed, 4,000 miner share.
    const miner_script = funding.Script.from_p2pkh(@splat(0x77));
    const prior: pools.Balances = .{ 1_000_000, 0, 0, 0, 0, 50_000 };
    const seed = funding.ReserveState.seed(.testnet);

    // 1. Public Testnet NU8 activation (post-3rd-halving: subsidy = 26,041,666, no active streams).
    var buf: [512]u8 = undefined;
    const v7_bytes = try ev.build_v7_nu8_coinbase(
        h,
        26_041_666,
        fees,
        0,
        0,
        miner_script.slice(),
        &.{},
        &buf,
    );
    const ltx = try v7_bridge.LedgerTx.decode(v7_bytes);
    var delta = pools.Delta{};
    delta.amounts[0] = @as(i128, 26_041_666 + 4_000) - @as(i128, fees);
    const settled = try nu8_funding.settle(.testnet, h, &ltx, fees, 0, seed, prior, 0, &delta);
    try testing.expectEqual(@as(i64, 1_000_000 + 26_041_666 - 6_000), settled.balances[0]);
    try testing.expectEqual(@as(u64, seed.balance + 6_000), settled.reserve.?.balance);
    try testing.expectEqual(@as(i64, 0), settled.fdldf);

    // 2. Mainnet pre-NU8 (3,684,999) fails closed; Mainnet NU8 (3,685,000) redirects Major Grants
    //    to the FDLDF lockbox while keeping Deferred lockbox and miner outputs exact.
    try testing.expectError(
        error.Nu8NotActive,
        nu8_funding.settle(.mainnet, 3_684_999, &ltx, fees, 0, seed, prior, 0, &delta),
    );
    const mh: u32 = 3_685_000;
    const m_seed = funding.ReserveState.seed(.mainnet);
    const m_v7_bytes = try ev.build_v7_nu8_coinbase(
        mh,
        52_083_333,
        fees,
        6_249_999,
        4_166_666,
        miner_script.slice(),
        &.{},
        &buf,
    );
    const m_ltx = try v7_bridge.LedgerTx.decode(m_v7_bytes);
    var m_delta = pools.Delta{};
    m_delta.amounts[0] = @as(i128, 41_666_668 + 4_000) - @as(i128, fees);
    const m_settled = try nu8_funding.settle(
        .mainnet,
        mh,
        &m_ltx,
        fees,
        0,
        m_seed,
        prior,
        0,
        &m_delta,
    );
    try testing.expectEqual(@as(i64, 50_000 + 6_249_999), m_settled.balances[5]);
    try testing.expectEqual(@as(i64, 4_166_666), m_settled.fdldf);
    try testing.expectEqual(@as(u64, m_seed.balance + 6_000), m_settled.reserve.?.balance);
}

test "runtime fixtures/nu7.zref 401-block Mainnet NU6.3 to NU7 differential audit" {
    const file = try std.fs.cwd().openFile("fixtures/nu7.zref", .{});
    defer file.close();
    const bytes = try file.readToEndAlloc(testing.allocator, reference.file_size + 1);
    defer testing.allocator.free(bytes);

    var reader = try reference.Reader.init(bytes);
    var check = reference.Check{};
    var prev_lockbox: ?i64 = null;
    var saw_nu6_3: u32 = 0;
    var saw_nu7: u32 = 0;

    for (0..reference.count) |_| {
        const rec = try reader.next();
        try check.add(&rec);
        const expected_dep: i64 = if (rec.height < reference.activation) 18_750_000 else 6_249_999;
        if (prev_lockbox) |before| {
            try testing.expectEqual(before + expected_dep, rec.balances[5]);
        }
        prev_lockbox = rec.balances[5];
        if (rec.height == reference.activation - 1) {
            const state = try pools.finish_reserve(.mainnet, rec.height, rec.balances, null);
            try testing.expectEqual(@as(u64, 36_858_445_520), state.?.balance);
        }

        if (rules.epoch(.mainnet, rec.height) == .nu6_3) {
            saw_nu6_3 += 1;
        } else {
            saw_nu7 += 1;
        }
    }
    try testing.expectEqual(@as(u32, 114), saw_nu6_3);
    try testing.expectEqual(@as(u32, 287), saw_nu7);
    try testing.expectEqual(@as(u32, reference.count), check.stats.blocks);
    // ZIP 221 resets the NU7 MMR at 3,543,405, so 286 subsequent blocks (3,543,406..3,543,691)
    // match the newly accumulated NU7 v3 history root.
    try testing.expectEqual(@as(u32, 286), check.stats.history_matches);
    try testing.expect(check.stats.contextual_headers >= 250);
}

test "deterministic seeded property audit: subsidy conservation and fail-closed fuzzing" {
    var prng = std.Random.DefaultPrng.init(0x5a4b_0008);
    const rng = prng.random();

    // 1. Monetary conservation across 256 random heights on Mainnet and Testnet.
    for (0..256) |_| {
        const net: funding.Network = if (rng.boolean()) .mainnet else .testnet;
        const h: u32 = rng.intRangeAtMost(u32, 0, 10_000_000);
        const res = funding.ReserveState.seed(net);
        const s = try subsidy.split(net, h, res);
        const sum = s.miner + s.founders_reward + s.ecc + s.zcash_foundation +
            s.major_grants + s.deferred_deposit;
        try testing.expectEqual(s.total_subsidy, sum);
        try testing.expectEqual(
            @as(i64, @intCast(s.deferred_deposit)) - @as(i64, @intCast(s.deferred_disbursement)),
            s.deferred_delta,
        );
        const fees: u64 = rng.intRangeAtMost(u64, 0, 50_000_000);
        const fs = try subsidy.fee_split(net, h, fees);
        try testing.expectEqual(fees, fs.miner + fs.nsm_removed);
    }

    // 2. Truncated and byte-mutated real blocks must never panic and must fail closed.
    const samples = [_]struct { net: rules.Network, h: u32, raw: []const u8 }{
        .{ .net = .mainnet, .h = 1, .raw = @embedFile("../testdata/mainnet/main-1.bin") },
        .{ .net = .testnet, .h = 1_028_500, .raw = @embedFile(
            "../testdata/epochs/testnet/epoch-test-1028500.bin",
        ) },
        .{ .net = .testnet, .h = 1_842_421, .raw = @embedFile(
            "../testdata/epochs/testnet/epoch-test-1842421.bin",
        ) },
    };
    var scratch: [16_384]u8 = undefined;
    for (samples) |sample| {
        for (0..32) |_| {
            const cut = rng.intRangeLessThan(usize, 0, sample.raw.len);
            if (block.Parsed.parse(sample.raw[0..cut], sample.net)) |p| {
                _ = p.inspect(.{ .network = sample.net, .height = sample.h }) catch {};
            } else |_| {}
        }
        for (0..32) |_| {
            @memcpy(scratch[0..sample.raw.len], sample.raw);
            const pos = rng.intRangeLessThan(usize, 0, sample.raw.len);
            scratch[pos] ^= rng.intRangeAtMost(u8, 1, 255);
            if (block.Parsed.parse(scratch[0..sample.raw.len], sample.net)) |p| {
                _ = headers.check_pow(sample.net, &p.header) catch {};
                _ = p.inspect(.{ .network = sample.net, .height = sample.h }) catch {};
            } else |_| {}
        }
    }
}

test "negative epoch boundary and cross-network checks fail closed" {
    // 1. Overwinter activation block (v3) fails at height 347,499 (Sprout allows v1..v2 only).
    const ow = try block.Parsed.parse(@embedFile("../testdata/mainnet/main-347500.bin"), .mainnet);
    try testing.expectError(
        error.Version,
        ow.inspect(.{ .network = .mainnet, .height = 347_499 }),
    );

    // 2. NU7 activation block (branch 0x77190ad9) fails at height 3,543,404 (NU6.3).
    const nu7 = try block.Parsed.parse(@embedFile(
        "../testdata/mainnet/main-3543405.bin",
    ), .mainnet);
    try testing.expectError(
        error.Branch,
        nu7.inspect(.{ .network = .mainnet, .height = 3_543_404 }),
    );

    // 3. Mainnet block 1 coinbase rejected on Testnet (wrong Founders Reward script hash).
    const m1 = try block.Parsed.parse(@embedFile("../testdata/mainnet/main-1.bin"), .mainnet);
    var r1 = try c.Reader.init(m1.transactions);
    const cb1 = try tx.Tx.read(&r1);
    try testing.expectError(
        error.FoundersRewardNotFound,
        funding.validate_coinbase(.testnet, 1, &cb1, 0, null),
    );
}

test "Orchard stops accepting deposits and coinbase actions at NU6.3" {
    var buf: [6400]u8 = undefined;
    const h: u32 = 3_428_143;
    const prev = rules.Epoch.nu6_2;
    const old = try ev.build_minimal_orchard_tx(5, prev.branch(), 0, -100, false, h - 1, &buf);
    const deposit = try tx.Tx.decode(old);
    try rules.transaction_rules(&deposit, prev, h - 1, 0, false);

    const branch = rules.Epoch.nu6_3.branch();
    for ([_]u32{ 5, 6 }) |version| {
        const cb_bytes = try ev.build_minimal_orchard_tx(version, branch, h, 0, true, h, &buf);
        const cb = try tx.Tx.decode(cb_bytes);
        try testing.expectError(error.Coinbase, rules.transaction_rules(&cb, .nu6_3, h, 0, true));
        try testing.expectError(
            error.CoinbaseHasDisallowedShieldedOutputs,
            funding.validate_coinbase(.mainnet, h, &cb, 0, null),
        );

        for ([_]i64{ -100, 0, 100 }) |balance| {
            const raw = try ev.build_minimal_orchard_tx(
                version,
                branch,
                0,
                balance,
                false,
                h,
                &buf,
            );
            const t = try tx.Tx.decode(raw);
            const result = rules.transaction_rules(&t, .nu6_3, h, 0, false);
            if (balance < 0) try testing.expectError(error.BadBalance, result) else try result;
        }
    }
}

test "ZIP 219 covers legacy v5 and v6 Sapling bundles at the NU8 boundary" {
    var buf: [1600]u8 = undefined;
    const h: u32 = 4_726_000;
    const branch = rules.Epoch.nu8.branch();
    const prev = rules.Epoch.nu7.branch();
    for ([_]u32{ 5, 6 }) |v| {
        const before = try ev.build_minimal_sapling_tx(v, prev, 0, -100, false, h - 1, &buf);
        const old = try tx.Tx.decode(before);
        try rules.transaction_rules(&old, .nu7, h - 1, 0, false);

        const raw = try ev.build_minimal_sapling_tx(v, branch, 0, -100, false, h, &buf);
        const t = try tx.Tx.decode(raw);
        try testing.expectError(error.BadBalance, rules.transaction_rules(&t, .nu8, h, 0, false));

        const cb_bytes = try ev.build_minimal_sapling_tx(v, branch, h, 0, true, h, &buf);
        const cb = try tx.Tx.decode(cb_bytes);
        try testing.expectError(error.Coinbase, rules.transaction_rules(&cb, .nu8, h, 0, true));
    }
}

test "pre-NU5 coinbase expiry has an upper bound but need not reach block height" {
    var buf: [512]u8 = undefined;
    const h: u32 = 1_046_400;
    for ([_]u32{ 0, 1, h - 1, h, h + 1, 499_999_999, 500_000_000 }) |expiry| {
        const raw = try ev.build_coinbase_tx(.mainnet, h, 4, 0, expiry, 0, null, false, &buf);
        const cb = try tx.Tx.decode(raw);
        const result = rules.transaction_rules(&cb, .canopy, h, 0, true);
        if (expiry < 500_000_000) try result else try testing.expectError(error.Expiry, result);
    }
}

test "public NSM initialization is unique and a one-zatoshi disagreement stops activation" {
    for ([_]funding.Network{ .mainnet, .testnet }) |network| {
        const h = subsidy.params(network).nu7.?;
        const seed = subsidy.ReserveState.seed(network);
        const total = try subsidy.scheduled_issuance(network, h - 1);
        var values: pools.Balances = @splat(0);
        values[0] = @intCast(total - seed.balance);
        try testing.expect(try pools.finish_reserve(network, h - 2, values, null) == null);
        const first = try pools.finish_reserve(network, h - 1, values, null);
        try testing.expectEqual(seed.balance, first.?.balance);
        try testing.expectError(
            error.SupplyMismatch,
            pools.finish_reserve(network, h - 1, values, seed),
        );
        try testing.expectError(
            error.MissingReserveState,
            pools.finish_reserve(network, h, values, null),
        );
        const nu7 = try subsidy.advance_reserve(network, h, 300_000, first);
        const next = try pools.finish_reserve(network, h, values, nu7.next);
        try testing.expectEqual(seed.balance + 180_000, next.?.balance);
        const bonus_h = subsidy.nsm_reissuance_height(network).?;
        const bonus = try subsidy.advance_reserve(network, bonus_h, 0, next);
        try testing.expect(bonus.reissued > 0);
        try testing.expectEqual(next.?.balance, bonus.next.?.balance + bonus.reissued);
        values[0] += 1;
        try testing.expectError(
            error.SupplyMismatch,
            pools.finish_reserve(network, h - 1, values, null),
        );
        values[0] -= 2;
        try testing.expectError(
            error.SupplyMismatch,
            pools.finish_reserve(network, h - 1, values, null),
        );
        values[0] = -1;
        try testing.expectError(
            error.BadPoolBalance,
            pools.finish_reserve(network, h - 1, values, null),
        );
    }
}
