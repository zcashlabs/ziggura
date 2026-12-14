//! Tests for `src/node/diagnostics/invariants.zig`: private regtest chains, reorgs, crash-restarts,
//! modern NU7->NU8 activation heights, deliberate independent mutations for every `Error`,
//! and real Mainnet transactions loaded at runtime from `fixtures/nu7.zref`.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const block = @import("../../consensus/root.zig").block;
const book = @import("../../storage/root.zig").catalog;
const history = @import("../../consensus/root.zig").history;
const idx = @import("../../state/root.zig").index;
const journal = @import("../../storage/root.zig").journal;
const ledger = @import("../../state/root.zig").ledger;
const node = @import("../host.zig");
const branch = @import("../branch.zig");
const regtest = @import("../regtest/root.zig");
const reference = @import("../../testing/root.zig").reference;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const sprout = @import("../../consensus/root.zig").sprout;
const sprout_tree = @import("../../consensus/root.zig").sprout_tree;
const v7_pq = @import("../../state/root.zig").v7_pq;
const inv = @import("invariants.zig");

const reg1 = @embedFile("../../testdata/regtest/regtest-1.bin");
const reg2 = @embedFile("../../testdata/regtest/regtest-2.bin");
const reg3 = @embedFile("../../testdata/regtest/regtest-3.bin");
const reg4 = @embedFile("../../testdata/regtest/regtest-4.bin");
const reg5 = @embedFile("../../testdata/regtest/regtest-5.bin");
const reg6 = @embedFile("../../testdata/regtest/regtest-6.bin");
const reg_blocks = [_][]const u8{ reg1, reg2, reg3, reg4, reg5, reg6 };

const never: u64 = std.math.maxInt(u32);
const test_id: journal.JournalId = @splat(0x71);

fn extend_fork_block(host: *node.Trial, lease: branch.Lease, tag: u64) !void {
    const fork = try host.candidate(lease);
    const before = fork.catalog.height;
    var buf: [512]u8 = undefined;
    const raw = try regtest.candidate(&fork.head, .{ .tag = tag, .nonce = 44 }, &buf);
    try host.extend_fork(lease, raw, never);
    assert(fork.catalog.height == before + 1);
    assert(raw.len > 0);
}

test "state_invariants: Trial regtest chain, reorg, rollback, and crash-restart" {
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    var vol: [65536]u8 = undefined;
    var stab: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stab);
    var host: node.Trial = undefined;
    try host.open(mem, &disk, .regtest, test_id, never);

    const r0 = try inv.check(&host);
    try testing.expectEqual(@as(u32, 0), r0.height);
    try testing.expectEqual(@as(u32, 1), r0.catalog_blocks);
    try testing.expectEqual(@as(u32, 0), r0.coins);
    try testing.expectEqual(@as(u32, 3), r0.anchors);
    try testing.expectEqual(@as(i64, 0), r0.transparent_coin_sum);
    try testing.expectEqual(@as(u32, 0), r0.history_leaves);

    for (reg_blocks, 1..) |raw, h| {
        _ = try host.accept(raw, never);
        const rep = try inv.check(&host);
        try testing.expectEqual(@as(u32, @intCast(h)), rep.height);
        try testing.expectEqual(@as(u32, @intCast(h + 1)), rep.catalog_blocks);
        try testing.expectEqual(host.head.balances[0], rep.transparent_coin_sum);
        try testing.expectEqual(@as(u32, @intCast(h)), rep.history_leaves);
    }

    // Competing fork from height 2 -> select_fork to height 7 (leaves `.idle` index state).
    const lease = try host.open_fork(2, never);
    for (0..5) |i| try extend_fork_block(&host, lease, 300 + i);
    _ = try host.select_fork(lease);
    const r_fork = try inv.check(&host);
    try testing.expectEqual(@as(u32, 7), r_fork.height);
    try testing.expectEqual(host.head.balances[0], r_fork.transparent_coin_sum);

    // Rollback to height 3, crash-drop unflushed, reopen, and verify invariants hold.
    try host.rollback(3, never);
    const r_rb = try inv.check(&host);
    try testing.expectEqual(@as(u32, 3), r_rb.height);
    disk.crash_drop_unflushed();
    try host.open(mem, &disk, .regtest, test_id, never);
    const r_reopen = try inv.check(&host);
    try testing.expectEqual(r_rb.tip, r_reopen.tip);
    try testing.expectEqual(r_rb.transparent_coin_sum, r_reopen.transparent_coin_sum);
}

test "state_invariants: modern NU7->NU8 activation heights, Sprout, and repeated anchors" {
    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    const rwork = try testing.allocator.create(regtest.Workspace);
    defer testing.allocator.destroy(rwork);
    rwork.init();

    var vol: [131072]u8 = undefined;
    var stab: [131072]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stab);
    var host: node.Trial = undefined;
    try host.open_profile(mem, &disk, .regtest, test_id, never, true);

    var buf: [2048]u8 = undefined;
    // Advance 26 modern Regtest blocks: heights 1..24 = NU7 (v6), heights 25..26 = NU8 (v7).
    var h: u32 = 1;
    while (h <= 26) : (h += 1) {
        const raw = try regtest.modern_candidate(
            &host.head,
            .{ .tag = h, .nonce = 9 },
            rwork,
            &buf,
        );
        _ = try host.accept(raw, never);
        if (h == 1 or h == 24 or h == 25 or h == 26) {
            const rep = try inv.check(&host);
            try testing.expectEqual(h, rep.height);
            try testing.expectEqual(host.head.balances[0], rep.transparent_coin_sum);
            if (h == 25) try testing.expectEqual(@as(u32, 1), rep.history_leaves);
            if (h == 26) try testing.expectEqual(@as(u32, 2), rep.history_leaves);
        }
    }

    // Legal PQ tag-9 coin at height 25 (NU8) + repeated Orchard anchor at height 1 (NU7) + Sprout.
    const pq_lock = v7_pq.encode_pq_lock(.{ .format = 0, .scheme = 1, .commitment = @splat(0x55) });
    var frontier_buf: [sprout_tree.legacy_max_bytes]u8 = undefined;
    var st = sprout.Tree.init();
    try st.append(@splat(0x11));
    const frontier = try st.to_legacy(&frontier_buf);

    try host.index.begin(host.index.stamp);
    try host.index.insert(v7_pq.pq_outpoint(@splat(0xaa), 0), .{
        .amount = 1000,
        .height = 25,
        .coinbase = false,
        .script = &pq_lock,
    });
    try host.index.mark(idx.anchor(.orchard, @splat(0xbb)), 1);
    try host.index.mark(idx.sprout_nullifier(@splat(0xcc)), 2);
    try host.index.insert_sprout_anchor(st.root(), 2, frontier);
    host.index.publish(host.head.chain.tip);
    host.head.balances[0] += 1000;
    host.head.sprout_tree = st;

    const ok_rep = try inv.check(&host);
    try testing.expectEqual(@as(u32, 1), ok_rep.pq_coins);
    try testing.expectEqual(@as(u32, 1), ok_rep.sprout_nullifiers);
    try testing.expectEqual(@as(u32, 1), ok_rep.sprout_anchors);

    // Premature PQ tag-9 coin at height 24 (still NU7, before NU8 activation at 25) fails closed.
    for (host.index.table) |*cell| {
        if (cell.tag == .present and cell.key[0] == 9) {
            cell.value.height = 24;
            try testing.expectError(error.IllegalHeight, inv.check(&host));
            cell.value.height = 25;
            break;
        }
    }

    // Sprout anchor at height 0 fails closed (genesis Sprout tree is never stored in index).
    for (host.index.table) |*cell| {
        if (cell.tag == .present and cell.key[0] == 8) {
            cell.value.height = 0;
            try testing.expectError(error.IllegalHeight, inv.check(&host));
            cell.value.height = 2;
            break;
        }
    }
}

test "state_invariants: deliberate mutations detect every error class and Production compiles" {
    if (false) {
        const prod: *const node.Production = undefined;
        _ = try inv.check(prod);
    }

    const mem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem);
    var vol: [65536]u8 = undefined;
    var stab: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stab);
    var host: node.Trial = undefined;
    try host.open(mem, &disk, .regtest, test_id, never);
    _ = try host.accept(reg1, never);
    _ = try host.accept(reg2, never);
    _ = try inv.check(&host);

    // 1. HostStopped, NetworkMismatch, JournalTipMismatch
    host.stopped = true;
    try testing.expectError(error.HostStopped, inv.check(&host));
    host.stopped = false;

    host.head.modern = true;
    try testing.expectError(error.NetworkMismatch, inv.check(&host));
    host.head.modern = false;

    host.catalog.network = .mainnet;
    try testing.expectError(error.NetworkMismatch, inv.check(&host));
    host.catalog.network = .regtest;

    host.head.chain.height = 1;
    try testing.expectError(error.JournalTipMismatch, inv.check(&host));
    host.head.chain.height = 2;

    // 2. IndexNotQuiescent (.preparing, non-zero mapping, .idle with changed != 0)
    try host.index.begin(host.index.stamp);
    try testing.expectError(error.IndexNotQuiescent, inv.check(&host));
    host.index.discard();

    host.index.mapping[0] = 1;
    try testing.expectError(error.IndexNotQuiescent, inv.check(&host));
    host.index.mapping[0] = 0;

    host.index.changed = 1;
    try testing.expectError(error.IndexNotQuiescent, inv.check(&host));
    host.index.changed = 0;

    // 3. TipMismatch & ChainSamplesInvalid
    host.index.stamp.tip[0] ^= 1;
    try testing.expectError(error.TipMismatch, inv.check(&host));
    host.index.stamp.tip[0] ^= 1;

    host.head.chain.samples[0].time += 1;
    try testing.expectError(error.ChainSamplesInvalid, inv.check(&host));
    host.head.chain.samples[0].time -= 1;

    host.head.chain.count = 1;
    try testing.expectError(error.ChainSamplesInvalid, inv.check(&host));
    host.head.chain.count = 3;

    // 4. CatalogCorrupt (AVL root, entry len, broken parent hash in header body)
    const saved_root = host.catalog.root;
    host.catalog.root = 99;
    try testing.expectError(error.CatalogCorrupt, inv.check(&host));
    host.catalog.root = saved_root;

    const blk2_start: usize = @intCast(host.catalog.entries[2].start);
    mem.banks[host.side].bytes[blk2_start + 4] ^= 0x80;
    try testing.expectError(error.CatalogCorrupt, inv.check(&host));
    mem.banks[host.side].bytes[blk2_start + 4] ^= 0x80;

    // 5. HistoryTreeCorrupt & NoteTreeMismatch
    host.head.tree.branch_id ^= 1;
    try testing.expectError(error.HistoryTreeCorrupt, inv.check(&host));
    host.head.tree.branch_id ^= 1;

    host.head.notes.dirty[0] = true;
    try testing.expectError(error.NoteTreeMismatch, inv.check(&host));
    host.head.notes.dirty[0] = false;

    host.head.notes.roots[1][0] ^= 1;
    try testing.expectError(error.NoteTreeMismatch, inv.check(&host));
    host.head.notes.roots[1][0] ^= 1;

    // 6. BalanceInvalid & TransparentBalanceMismatch
    host.head.balances[2] = 10;
    try testing.expectError(error.BalanceInvalid, inv.check(&host));
    host.head.balances[2] = 0;

    host.head.balances[0] += 1;
    try testing.expectError(error.TransparentBalanceMismatch, inv.check(&host));
    host.head.balances[0] -= 1;

    // 7. IndexCorrupt (live mismatch, broken probe chain), IllegalHeight, UnknownKeyTag
    host.index.live += 1;
    try testing.expectError(error.IndexCorrupt, inv.check(&host));
    host.index.live -= 1;

    _ = @import("../../state/root.zig").index_compact.due(&host.index);
    const valid = host.index.usage.?;
    _ = try inv.check(&host);
    inline for (.{ "erased", "live_bytes", "long_probes" }) |field| {
        @field(host.index.usage.?, field) ^= 1;
        try testing.expectError(error.IndexCorrupt, inv.check(&host));
        host.index.usage = valid;
    }

    for (host.index.table) |*cell| {
        if (cell.tag == .present and cell.key[0] == 0) {
            cell.value.height = 0;
            try testing.expectError(error.IllegalHeight, inv.check(&host));
            cell.value.height = 3;
            try testing.expectError(error.IllegalHeight, inv.check(&host));
            cell.value.height = 1;
            const ordinal = cell.ordinal;
            cell.ordinal = 255;
            try testing.expectError(error.IndexCorrupt, inv.check(&host));
            cell.ordinal = ordinal;
            const saved_tag = cell.key[0];
            cell.key[0] = 10;
            try testing.expectError(error.IndexCorrupt, inv.check(&host));
            cell.key[0] = saved_tag;
            break;
        }
    }

    // Direct tag-10 insertion at its Wyhash slot triggers UnknownKeyTag.
    const bad_key: idx.Key = .{10} ++ (.{0x44} ** 36);
    const bad_slot: u32 = @as(u32, @truncate(std.hash.Wyhash.hash(0, &bad_key))) &
        @as(u32, @intCast(host.index.table.len - 1));
    if (host.index.table[bad_slot].tag == .empty) {
        host.index.table[bad_slot] = .{ .key = bad_key, .tag = .present };
        host.index.live += 1;
        try testing.expectError(error.UnknownKeyTag, inv.check(&host));
        host.index.table[bad_slot] = .{};
        host.index.live -= 1;
    }

    // 8. Premature Orchard anchor at height 1 in Canopy regtest fails closed.
    try host.index.begin(host.index.stamp);
    try host.index.mark(idx.anchor(.orchard, @splat(0x77)), 1);
    host.index.publish(host.head.chain.tip);
    try testing.expectError(error.IllegalHeight, inv.check(&host));
    try host.index.undo_last(host.index.stamp);

    // 9. JournalPoisoned via sync failure on next accept.
    disk.fail_sync_countdown = 0;
    try testing.expectError(error.IoError, host.accept(reg3, never));
    host.stopped = false;
    try testing.expectError(error.JournalPoisoned, inv.check(&host));
}

fn apply_mainnet_txs(
    index: *idx.Index,
    parsed: *const block.Parsed,
    height: u32,
    coin_delta: *i128,
) !void {
    assert(index.state == .preparing);
    assert(parsed.count > 0);
    var reader = try c.Reader.init(parsed.transactions);
    var ti: u32 = 0;
    while (ti < parsed.count) : (ti += 1) {
        const parsed_tx = try tx.Tx.read(&reader);
        const txid = digest.ids(&parsed_tx).txid;
        var out_r = try c.Reader.init(parsed_tx.outputs);
        var oi: u32 = 0;
        while (oi < parsed_tx.output_count) : (oi += 1) {
            const out = try tx.Output.read(&out_r);
            index.insert(idx.outpoint(txid, oi), .{
                .amount = out.value,
                .height = height,
                .coinbase = ti == 0,
                .script = out.script,
            }) catch |err| switch (err) {
                error.AlreadyPresent => continue,
                else => return err,
            };
            coin_delta.* += out.value;
        }
        var in_r = try c.Reader.init(parsed_tx.inputs);
        var ii: u32 = 0;
        while (ii < parsed_tx.input_count) : (ii += 1) {
            const inp = try tx.Input.read(&in_r);
            if (ti > 0) {
                const k = idx.outpoint(inp.prev.hash, inp.prev.index);
                const spent = index.spend(k) catch |err| switch (err) {
                    error.MissingCoin => continue,
                    else => return err,
                };
                coin_delta.* -= spent.amount;
            }
        }
    }
}

test "state_invariants: real Mainnet transactions from fixtures/nu7.zref loaded at runtime" {
    const zref_bytes = std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size + 1,
    ) catch return error.SkipZigTest;
    defer testing.allocator.free(zref_bytes);

    var zref = try reference.Reader.init(zref_bytes);
    const rmem = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(rmem);
    var vol: [65536]u8 = undefined;
    var stab: [65536]u8 = undefined;
    var disk = journal.FaultStore.init(&vol, &stab);
    var rhost: node.Trial = undefined;
    try rhost.open(rmem, &disk, .regtest, test_id, never);
    _ = try rhost.accept(reg1, never);
    _ = try rhost.accept(reg2, never);

    // Seed real pre-existing coins from fixtures/nu7.zref, then apply real Mainnet block txs.
    var coin_delta: i128 = 0;
    try rhost.index.begin(rhost.index.stamp);
    var coin_r = try c.Reader.init(zref.coins);
    var seeded: u32 = 0;
    while (coin_r.left() > 0 and seeded < 32) : (seeded += 1) {
        const coin = try reference.Coin.read(&coin_r);
        try rhost.index.insert(idx.outpoint(coin.id, coin.index), .{
            .amount = coin.amount,
            .height = 1,
            .coinbase = false,
            .script = coin.script,
        });
        coin_delta += coin.amount;
    }
    rhost.index.publish(rhost.head.chain.tip);

    const rec = try zref.next();
    const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
    try rhost.index.begin(rhost.index.stamp);
    try apply_mainnet_txs(&rhost.index, &parsed, 2, &coin_delta);
    rhost.index.publish(rhost.head.chain.tip);
    rhost.head.balances[0] += @intCast(coin_delta);

    const rep = try inv.check(&rhost);
    try testing.expect(rep.coins >= 32);
    try testing.expectEqual(rhost.head.balances[0], rep.transparent_coin_sum);

    // Mutate one real nu7.zref coin balance -> TransparentBalanceMismatch.
    rhost.head.balances[0] -= 1;
    try testing.expectError(error.TransparentBalanceMismatch, inv.check(&rhost));
}
