//! Tests for `src/node/diagnostics/compare.zig`: `node.Trial` differential chains, unreachable
//! reorg
//! material, tombstones, different capacities/insertion orders/salts, section-level diffs,
//! real Mainnet transactions from `fixtures/nu7.zref`, fail-closed errors, and seeded oracle.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const block = @import("../../consensus/root.zig").block;
const book = @import("../../storage/root.zig").catalog;
const history = @import("../../consensus/root.zig").history;
const idx = @import("../../state/root.zig").index;
const ledger = @import("../../state/root.zig").ledger;
const node = @import("../host.zig");
const journal = @import("../../storage/root.zig").journal;
const branch = @import("../branch.zig");
const regtest = @import("../regtest/root.zig");
const reference = @import("../../testing/root.zig").reference;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const sprout = @import("../../consensus/root.zig").sprout;
const sprout_tree = @import("../../consensus/root.zig").sprout_tree;
const v7_pq = @import("../../state/root.zig").v7_pq;
const state_compare = @import("compare.zig");

const reg1 = @embedFile("../../testdata/regtest/regtest-1.bin");
const reg2 = @embedFile("../../testdata/regtest/regtest-2.bin");
const reg3 = @embedFile("../../testdata/regtest/regtest-3.bin");
const reg4 = @embedFile("../../testdata/regtest/regtest-4.bin");
const reg5 = @embedFile("../../testdata/regtest/regtest-5.bin");

const never: u64 = std.math.maxInt(u32);
const id_left: journal.JournalId = @splat(0x31);
const id_right: journal.JournalId = @splat(0x42);

fn SyntheticHost(comptime limits: idx.Limits) type {
    return struct {
        const Self = @This();
        memory: idx.Memory(limits),
        entries: [32]book.Entry,
        bytes: [64 * 1024]u8,
        network: rules.Network,
        catalog: book.Catalog,
        index: idx.Index,
        head: ledger.State,
        stopped: bool = false,

        fn init(self: *Self, network: rules.Network) !void {
            self.network = network;
            self.stopped = false;
            self.catalog = try book.Catalog.init(network, &self.entries, &self.bytes);
            self.index = self.memory.init(self.catalog.tip());
            self.head = try ledger.State.init(network, &self.index);
            assert(self.catalog.height == 0);
            assert(self.index.live == 3);
        }
    };
}

fn extend_fork_block(host: *node.Trial, lease: branch.Lease, tag: u64) !void {
    const fork = try host.candidate(lease);
    const before = fork.catalog.height;
    var buf: [512]u8 = undefined;
    const raw = try regtest.candidate(&fork.head, .{ .tag = tag, .nonce = 91 }, &buf);
    try host.extend_fork(lease, raw, never);
    assert(fork.catalog.height == before + 1);
    assert(raw.len > 0);
}

fn populate_all_tags(host: anytype, reverse: bool, add_tombstones: bool) !void {
    const tip = host.head.chain.tip;
    var frontier_buf: [sprout_tree.legacy_max_bytes]u8 = undefined;
    var st = sprout.Tree.init();
    try st.append(@splat(0x21));
    try st.append(@splat(0x22));
    const frontier = try st.to_legacy(&frontier_buf);
    host.head.sprout_tree = st;

    if (add_tombstones) {
        try host.index.begin(host.index.stamp);
        try host.index.insert(idx.outpoint(@splat(0xfe), 0), .{
            .amount = 77,
            .height = 1,
            .coinbase = false,
            .script = "tombstone-offset-shifter-0123456789",
        });
        host.index.publish(tip);
        try host.index.begin(host.index.stamp);
        _ = try host.index.spend(idx.outpoint(@splat(0xfe), 0));
        host.index.publish(tip);
    }

    const pq_lock = v7_pq.encode_pq_lock(.{ .format = 0, .scheme = 1, .commitment = @splat(0x88) });
    const k_c0 = idx.outpoint(@splat(0x10), 0);
    const k_c1 = idx.outpoint(@splat(0x20), 1);
    const k_pq = v7_pq.pq_outpoint(@splat(0x90), 2);
    const c0: idx.Coin = .{
        .amount = 500,
        .height = 1,
        .coinbase = true,
        .script = &.{ 0x51, 0x52 },
    };
    const c1: idx.Coin = .{ .amount = 900, .height = 2, .coinbase = false, .script = &.{} };
    const cpq: idx.Coin = .{ .amount = 1234, .height = 3, .coinbase = false, .script = &pq_lock };
    const nf_o = idx.nullifier(.orchard, @splat(0x30));
    const an_s = idx.anchor(.sapling, @splat(0x40));
    const nf_sp = idx.sprout_nullifier(@splat(0x50));

    try host.index.begin(host.index.stamp);
    if (!reverse) {
        try host.index.insert(k_c0, c0);
        try host.index.insert(k_c1, c1);
        try host.index.mark(nf_o, 2);
        try host.index.mark(an_s, 2);
        try host.index.mark(nf_sp, 3);
        try host.index.insert_sprout_anchor(st.root(), 3, frontier);
        try host.index.insert(k_pq, cpq);
    } else {
        try host.index.insert(k_pq, cpq);
        try host.index.insert_sprout_anchor(st.root(), 3, frontier);
        try host.index.mark(nf_sp, 3);
        try host.index.mark(an_s, 2);
        try host.index.mark(nf_o, 2);
        try host.index.insert(k_c1, c1);
        try host.index.insert(k_c0, c0);
    }
    host.index.publish(tip);
    assert(host.index.live == 10);
    assert(host.head.sprout_tree.size() == 2);
}

fn salt_relocate_index(index: *idx.Index, stride: u32, offset: u32) void {
    assert(std.math.isPowerOfTwo(index.table.len));
    assert((stride & 1) == 1);
    const len: u32 = @intCast(index.table.len);
    const mask = len - 1;
    var tmp: [256]@TypeOf(index.table[0]) = undefined;
    assert(len <= tmp.len);
    for (0..len) |i| tmp[i] = .{};

    var placed: u32 = 0;
    for (0..len) |i| {
        if (index.table[i].tag == .present) {
            const target = ((@as(u32, @intCast(i)) *% stride) +% offset) & mask;
            tmp[target] = index.table[i];
            placed += 1;
        }
    }
    // Sprinkle `.erased` tombstones into unoccupied slots to verify complete tombstone invariance.
    for (0..len) |i| {
        if (tmp[i].tag == .empty and (i & 3) == 0) {
            tmp[i].tag = .erased;
        }
    }
    @memcpy(index.table, tmp[0..len]);
    assert(placed == index.live);
}

test "state_compare: Trial equal chains ignore unreachable reorg, rollback, and fork state" {
    const mem_l = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_l);
    const mem_r = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_r);

    var vol_l: [65536]u8 = undefined;
    var stab_l: [65536]u8 = undefined;
    var disk_l = journal.FaultStore.init(&vol_l, &stab_l);
    var left: node.Trial = undefined;
    try left.open(mem_l, &disk_l, .regtest, id_left, never);

    var vol_r: [65536]u8 = undefined;
    var stab_r: [65536]u8 = undefined;
    var disk_r = journal.FaultStore.init(&vol_r, &stab_r);
    var right: node.Trial = undefined;
    try right.open(mem_r, &disk_r, .regtest, id_right, never);

    // Left runs a full fork + select_fork + rollback + crash-restart + re-accept + open candidate.
    _ = try left.accept(reg1, never);
    _ = try left.accept(reg2, never);
    _ = try left.accept(reg3, never);
    const lease1 = try left.open_fork(1, never);
    try extend_fork_block(&left, lease1, 101);
    try extend_fork_block(&left, lease1, 102);
    try extend_fork_block(&left, lease1, 103);
    _ = try left.select_fork(lease1);
    try left.rollback(1, never);
    disk_l.crash_drop_unflushed();
    try left.open(mem_l, &disk_l, .regtest, id_left, never);
    _ = try left.accept(reg2, never);
    _ = try left.accept(reg3, never);
    const unselected = try left.open_fork(1, never);
    try extend_fork_block(&left, unselected, 201);

    // Right cleanly accepts reg1..reg3 with zero reorg history.
    _ = try right.accept(reg1, never);
    _ = try right.accept(reg2, never);
    _ = try right.accept(reg3, never);

    var w1: [node.small.index.cells]u32 = undefined;
    var w2: [node.small.index.cells]u32 = undefined;
    try testing.expectEqual(
        @as(usize, node.small.index.cells),
        state_compare.required_workspace(&left),
    );
    const rep = try state_compare.compare(&left, &right, &w1, &w2);

    try testing.expect(rep.equal);
    try testing.expectEqual(rep.left_digest, rep.right_digest);
    try testing.expectEqual(@as(u32, 3), rep.left_height);
    try testing.expectEqual(@as(u32, 3), rep.right_height);
    try testing.expectEqual(@as(?u32, 3), rep.common_prefix_height);
    try testing.expectEqual(@as(?state_compare.BlockDivergence, null), rep.first_block_divergence);
    try testing.expect(!rep.meta_differs);
    try testing.expect(!rep.chain_differs);
    try testing.expect(!rep.history_differs);
    try testing.expectEqual(@as(u8, 0), rep.note_trees_diff_mask);
    try testing.expect(!rep.balances.any());
    try testing.expectEqual(@as(u64, 0), rep.total_missing_keys());
    try testing.expectEqual(@as(u64, 0), rep.total_changed_entries());
    try testing.expect(!rep.has_index_diff());
}

test "state_compare: Trial prefix divergence, fork divergence, and genesis mismatch" {
    const mem_l = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_l);
    const mem_r = try testing.allocator.create(node.Trial.Memory);
    defer testing.allocator.destroy(mem_r);

    var vol_l: [65536]u8 = undefined;
    var stab_l: [65536]u8 = undefined;
    var disk_l = journal.FaultStore.init(&vol_l, &stab_l);
    var left: node.Trial = undefined;
    try left.open(mem_l, &disk_l, .regtest, id_left, never);

    var vol_r: [65536]u8 = undefined;
    var stab_r: [65536]u8 = undefined;
    var disk_r = journal.FaultStore.init(&vol_r, &stab_r);
    var right: node.Trial = undefined;
    try right.open(mem_r, &disk_r, .regtest, id_right, never);

    _ = try left.accept(reg1, never);
    _ = try left.accept(reg2, never);
    _ = try right.accept(reg1, never);
    _ = try right.accept(reg2, never);
    _ = try right.accept(reg3, never);
    _ = try right.accept(reg4, never);

    var w1: [node.small.index.cells]u32 = undefined;
    var w2: [node.small.index.cells]u32 = undefined;

    // 1. Strict prefix divergence: left height 2 vs right height 4.
    const prefix_rep = try state_compare.compare(&left, &right, &w1, &w2);
    try testing.expect(!prefix_rep.equal);
    try testing.expectEqual(@as(?u32, 2), prefix_rep.common_prefix_height);
    const pdiv = prefix_rep.first_block_divergence.?;
    try testing.expectEqual(@as(u32, 3), pdiv.height);
    try testing.expectEqual(@as(?c.Hash, null), pdiv.left_hash);
    try testing.expectEqual(right.catalog.entries[3].hash, pdiv.right_hash.?);
    try testing.expectEqual(@as(u32, 0), prefix_rep.missing_in_right);
    try testing.expect(prefix_rep.missing_in_left > 0);
    try testing.expect(prefix_rep.balances.pool_differs(0));
    try testing.expectEqual(state_compare.KeyDiffKind.only_right, prefix_rep.first_key_diff.?.kind);

    // Reversing left and right mirrors the report symmetrically.
    const rev_rep = try state_compare.compare(&right, &left, &w2, &w1);
    try testing.expectEqual(pdiv.height, rev_rep.first_block_divergence.?.height);
    try testing.expectEqual(pdiv.right_hash, rev_rep.first_block_divergence.?.left_hash);
    try testing.expectEqual(@as(?c.Hash, null), rev_rep.first_block_divergence.?.right_hash);
    try testing.expectEqual(prefix_rep.missing_in_left, rev_rep.missing_in_right);
    try testing.expectEqual(state_compare.KeyDiffKind.only_left, rev_rep.first_key_diff.?.kind);

    // 2. Competing fork at height 1 -> both at height 4, earliest divergence at height 2.
    _ = try left.accept(reg3, never);
    const lease = try left.open_fork(1, never);
    try extend_fork_block(&left, lease, 701);
    try extend_fork_block(&left, lease, 702);
    try extend_fork_block(&left, lease, 703);
    _ = try left.select_fork(lease);

    const fork_rep = try state_compare.compare(&left, &right, &w1, &w2);
    try testing.expect(!fork_rep.equal);
    try testing.expectEqual(@as(?u32, 1), fork_rep.common_prefix_height);
    const fdiv = fork_rep.first_block_divergence.?;
    try testing.expectEqual(@as(u32, 2), fdiv.height);
    try testing.expectEqual(left.catalog.entries[2].hash, fdiv.left_hash.?);
    try testing.expectEqual(right.catalog.entries[2].hash, fdiv.right_hash.?);
    try testing.expect(!std.mem.eql(u8, &fdiv.left_hash.?, &fdiv.right_hash.?));
    try testing.expect(fork_rep.missing_in_left > 0);
    try testing.expect(fork_rep.missing_in_right > 0);
    try testing.expect(fork_rep.has_index_diff());

    // 3. Different networks (regtest vs mainnet): divergence at height 0, no common prefix.
    var vol_m: [65536]u8 = undefined;
    var stab_m: [65536]u8 = undefined;
    var disk_m = journal.FaultStore.init(&vol_m, &stab_m);
    try right.open(mem_r, &disk_m, .mainnet, id_right, never);
    const net_rep = try state_compare.compare(&left, &right, &w1, &w2);
    try testing.expect(!net_rep.equal);
    try testing.expect(net_rep.meta_differs);
    try testing.expectEqual(@as(?u32, null), net_rep.common_prefix_height);
    try testing.expectEqual(@as(u32, 0), net_rep.first_block_divergence.?.height);
}

test "state_compare: equal state across capacities, orders, tombstones, and salted slots" {
    const SmallHost = SyntheticHost(.{
        .cells = 64,
        .changes = 32,
        .scripts = 2048,
        .added_scripts = 512,
    });
    const BigHost = SyntheticHost(.{
        .cells = 256,
        .changes = 64,
        .scripts = 4096,
        .added_scripts = 1024,
    });
    const left = try testing.allocator.create(SmallHost);
    defer testing.allocator.destroy(left);
    const right = try testing.allocator.create(BigHost);
    defer testing.allocator.destroy(right);

    try left.init(.regtest);
    try right.init(.regtest);
    try populate_all_tags(left, false, true);
    try populate_all_tags(right, true, false);
    salt_relocate_index(&right.index, 7, 13);

    var w1: [64]u32 = undefined;
    var w2: [256]u32 = undefined;
    const eq_rep = try state_compare.compare(left, right, &w1, &w2);
    try testing.expect(eq_rep.equal);
    try testing.expectEqual(@as(u32, 10), eq_rep.left_live_keys);
    try testing.expectEqual(@as(u32, 10), eq_rep.right_live_keys);
    try testing.expectEqual(@as(u64, 0), eq_rep.total_missing_keys());
    try testing.expectEqual(@as(u64, 0), eq_rep.total_changed_entries());
    try testing.expect(!eq_rep.has_index_diff());

    // Mutate 1 coin script, 1 Sprout anchor frontier, 1 Orchard nullifier height on right,
    // and insert 1 unique key on each side; verify exact counts & lexicographically first key.
    for (right.index.table) |*cell| {
        if (cell.tag != .present) continue;
        if (cell.key[0] == 0 and cell.value.size > 0) {
            right.index.scripts[cell.value.start] ^= 0x01;
        } else if (cell.key[0] == 2) {
            cell.value.height += 5;
        } else if (cell.key[0] == 8) {
            right.index.scripts[cell.value.start] ^= 0x01;
        }
    }
    const smallest_key = idx.outpoint(@splat(0x01), 0);
    try left.index.begin(left.index.stamp);
    try left.index.insert(smallest_key, .{
        .amount = 1,
        .height = 1,
        .coinbase = false,
        .script = &.{0x51},
    });
    left.index.publish(left.head.chain.tip);

    // Place extra key directly on right (since right's slots were salted above).
    const extra_right = v7_pq.pq_outpoint(@splat(0xff), 9);
    const lock = v7_pq.encode_pq_lock(.{ .format = 0, .scheme = 1, .commitment = @splat(0xaa) });
    const start = right.index.used;
    @memcpy(right.index.scripts[start..][0..lock.len], &lock);
    right.index.used += @intCast(lock.len);
    for (right.index.table) |*cell| {
        if (cell.tag != .present) {
            cell.* = .{
                .key = extra_right,
                .tag = .present,
                .value = .{
                    .amount = 50,
                    .height = 4,
                    .start = start,
                    .size = @intCast(lock.len),
                },
            };
            right.index.live += 1;
            break;
        }
    }

    const diff_rep = try state_compare.compare(left, right, &w1, &w2);
    try testing.expect(!diff_rep.equal);
    try testing.expectEqual(
        @as(?state_compare.BlockDivergence, null),
        diff_rep.first_block_divergence,
    );
    try testing.expectEqual(@as(u32, 1), diff_rep.missing_in_right);
    try testing.expectEqual(@as(u32, 1), diff_rep.missing_in_left);
    try testing.expectEqual(@as(u32, 1), diff_rep.changed_coins);
    try testing.expectEqual(@as(u32, 1), diff_rep.changed_anchors);
    try testing.expectEqual(@as(u32, 1), diff_rep.changed_nullifiers);
    try testing.expectEqual(smallest_key, diff_rep.first_key_diff.?.key);
    try testing.expectEqual(@as(u8, 0), diff_rep.first_key_diff.?.tag);
    try testing.expectEqual(state_compare.KeyDiffKind.only_left, diff_rep.first_key_diff.?.kind);
}

test "state_compare: balances, fdldf, reserve, modern, chain, history, and note tree diffs" {
    const Host = SyntheticHost(.{
        .cells = 32,
        .changes = 16,
        .scripts = 512,
        .added_scripts = 256,
    });
    const left = try testing.allocator.create(Host);
    defer testing.allocator.destroy(left);
    const right = try testing.allocator.create(Host);
    defer testing.allocator.destroy(right);
    var w1: [32]u32 = undefined;
    var w2: [32]u32 = undefined;

    // 1. Every balance bit 0..5, fdldf bit 6, reserve bit 7.
    try left.init(.regtest);
    try right.init(.regtest);
    right.head.balances[2] = 55;
    right.head.balances[5] = 99;
    right.head.fdldf = -12;
    right.head.reserve = .{ .balance = 1000 };
    const brep = try state_compare.compare(left, right, &w1, &w2);
    try testing.expect(!brep.equal);
    try testing.expect(brep.balances.any());
    try testing.expect(!brep.balances.pool_differs(0));
    try testing.expect(brep.balances.pool_differs(2));
    try testing.expect(brep.balances.pool_differs(5));
    try testing.expect(brep.balances.fdldf_differs());
    try testing.expect(brep.balances.reserve_differs());
    try testing.expectEqual(@as(u8, (1 << 2) | (1 << 5) | (1 << 6) | (1 << 7)), brep.balances.mask);
    try testing.expect(!brep.has_index_diff());

    // 2. `.modern` profile and chain work/samples diffs.
    try right.init(.regtest);
    right.head.modern = true;
    const mrep = try state_compare.compare(left, right, &w1, &w2);
    try testing.expect(!mrep.equal);
    try testing.expect(mrep.meta_differs);
    try testing.expect(!mrep.chain_differs);

    right.head.modern = false;
    right.head.chain.work += 1;
    const crep = try state_compare.compare(left, right, &w1, &w2);
    try testing.expect(!crep.equal);
    try testing.expect(crep.chain_differs);

    // 3. History tree active vs inactive peak slot.
    try right.init(.regtest);
    right.head.tree.peaks[4].earliest_timestamp = 0x1234_5678;
    const inactive_rep = try state_compare.compare(left, right, &w1, &w2);
    try testing.expect(inactive_rep.equal);
    try testing.expect(!inactive_rep.history_differs);

    right.head.tree = history.Tree.init(.v2, history.BranchId.nu5);
    const hrep = try state_compare.compare(left, right, &w1, &w2);
    try testing.expect(!hrep.equal);
    try testing.expect(hrep.history_differs);

    // 4. All 4 note commitment trees individually (bits 0..3).
    try right.init(.regtest);
    var cm: [32]u8 = @splat(0);
    cm[0] = 9;
    try right.head.sprout_tree.append(cm);
    try right.head.notes.s.append(cm);
    right.head.notes.roots[0] = right.head.notes.s.root();
    try right.head.notes.o.append(cm);
    right.head.notes.roots[1] = right.head.notes.o.root();
    try right.head.notes.i.append(cm);
    right.head.notes.roots[2] = right.head.notes.i.root();
    const nrep = try state_compare.compare(left, right, &w1, &w2);
    try testing.expect(!nrep.equal);
    try testing.expectEqual(@as(u8, 0x0f), nrep.note_trees_diff_mask);
}

fn apply_zref_block_to_host(host: anytype, rec: *const reference.Record, height: u32) !void {
    const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
    assert(parsed.count > 0);
    try host.index.begin(host.index.stamp);
    var reader = try c.Reader.init(parsed.transactions);
    var t_idx: u32 = 0;
    while (t_idx < parsed.count) : (t_idx += 1) {
        const parsed_tx = try tx.Tx.read(&reader);
        const txid = digest.ids(&parsed_tx).txid;
        var out_r = try c.Reader.init(parsed_tx.outputs);
        var oi: u32 = 0;
        while (oi < parsed_tx.output_count) : (oi += 1) {
            const out = try tx.Output.read(&out_r);
            host.index.insert(idx.outpoint(txid, oi), .{
                .amount = out.value,
                .height = rec.height,
                .coinbase = t_idx == 0,
                .script = out.script,
            }) catch |err| switch (err) {
                error.AlreadyPresent => {},
                else => return err,
            };
        }
        var in_r = try c.Reader.init(parsed_tx.inputs);
        var ii: u32 = 0;
        while (ii < parsed_tx.input_count) : (ii += 1) {
            const inp = try tx.Input.read(&in_r);
            if (t_idx > 0) {
                const k = idx.outpoint(inp.prev.hash, inp.prev.index);
                _ = host.index.spend(k) catch |err| switch (err) {
                    error.MissingCoin => {},
                    else => return err,
                };
            }
        }
        var act: u32 = 0;
        while (act < parsed_tx.orchard.count) : (act += 1) {
            const nf = parsed_tx.orchard.items[act * 820 + 32 ..][0..32].*;
            try host.index.mark(idx.nullifier(.orchard, nf), rec.height);
        }
    }
    for (rec.roots, 0..) |root, p| {
        try host.index.mark(idx.anchor(@enumFromInt(p), root), rec.height);
    }
    host.index.publish(rec.hash);
    host.head.chain.height = height;
    host.head.chain.tip = rec.hash;
    host.head.balances = rec.balances;
    host.catalog.height = height;
    host.catalog.entries[height].hash = rec.hash;
    assert(host.catalog.height == host.head.chain.height);
}

test "state_compare: real Mainnet transactions from fixtures/nu7.zref loaded at runtime" {
    const zref_bytes = std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size + 1,
    ) catch return error.SkipZigTest;
    defer testing.allocator.free(zref_bytes);

    var zref = try reference.Reader.init(zref_bytes);
    const ZHostA = SyntheticHost(.{
        .cells = 4096,
        .changes = 512,
        .scripts = 256 * 1024,
        .added_scripts = 65536,
    });
    const ZHostB = SyntheticHost(.{
        .cells = 8192,
        .changes = 512,
        .scripts = 256 * 1024,
        .added_scripts = 65536,
    });
    const left = try testing.allocator.create(ZHostA);
    defer testing.allocator.destroy(left);
    const right = try testing.allocator.create(ZHostB);
    defer testing.allocator.destroy(right);
    try left.init(.mainnet);
    try right.init(.mainnet);

    // Seed identical real pre-existing coins from nu7.zref (plus decoy tombstone on left only).
    try left.index.begin(left.index.stamp);
    try left.index.insert(idx.outpoint(@splat(0xaa), 0), .{
        .amount = 1,
        .height = 1,
        .coinbase = false,
        .script = "decoy-zref",
    });
    left.index.publish(left.head.chain.tip);
    try left.index.begin(left.index.stamp);
    _ = try left.index.spend(idx.outpoint(@splat(0xaa), 0));
    left.index.publish(left.head.chain.tip);

    var coin_r = try c.Reader.init(zref.coins);
    try left.index.begin(left.index.stamp);
    try right.index.begin(right.index.stamp);
    while (coin_r.left() > 0) {
        const coin = try reference.Coin.read(&coin_r);
        const k = idx.outpoint(coin.id, coin.index);
        const v: idx.Coin = .{
            .amount = coin.amount,
            .height = coin.height,
            .coinbase = coin.coinbase,
            .script = coin.script,
        };
        try left.index.insert(k, v);
        try right.index.insert(k, v);
    }
    left.index.publish(left.head.chain.tip);
    right.index.publish(right.head.chain.tip);

    const w1 = try testing.allocator.alloc(u32, 4096);
    defer testing.allocator.free(w1);
    const w2 = try testing.allocator.alloc(u32, 8192);
    defer testing.allocator.free(w2);

    var step: u32 = 1;
    while (step <= 8) : (step += 1) {
        const rec = try zref.next();
        try apply_zref_block_to_host(left, &rec, step);
        try apply_zref_block_to_host(right, &rec, step);
    }
    const eq_rep = try state_compare.compare(left, right, w1, w2);
    try testing.expect(eq_rep.equal);
    try testing.expectEqual(@as(?u32, 8), eq_rep.common_prefix_height);
    try testing.expect(!eq_rep.has_index_diff());

    // Advance left by 2 more real Mainnet blocks; verify exact earliest divergence at step 9.
    const rec9 = try zref.next();
    try apply_zref_block_to_host(left, &rec9, 9);
    const rec10 = try zref.next();
    try apply_zref_block_to_host(left, &rec10, 10);

    const div_rep = try state_compare.compare(left, right, w1, w2);
    try testing.expect(!div_rep.equal);
    try testing.expectEqual(@as(?u32, 8), div_rep.common_prefix_height);
    try testing.expectEqual(@as(u32, 9), div_rep.first_block_divergence.?.height);
    try testing.expectEqual(rec9.hash, div_rep.first_block_divergence.?.left_hash.?);
    try testing.expectEqual(@as(?c.Hash, null), div_rep.first_block_divergence.?.right_hash);
    try testing.expect(div_rep.total_missing_keys() > 0);
}

test "state_compare: fail-closed errors and Production comptime instantiation" {
    if (false) {
        const prod: *const node.Production = undefined;
        const trial: *const node.Trial = undefined;
        _ = state_compare.required_workspace(prod);
        _ = try state_compare.compare(prod, trial, &.{}, &.{});
    }

    const Host = SyntheticHost(.{
        .cells = 32,
        .changes = 16,
        .scripts = 512,
        .added_scripts = 256,
    });
    const left = try testing.allocator.create(Host);
    defer testing.allocator.destroy(left);
    const right = try testing.allocator.create(Host);
    defer testing.allocator.destroy(right);
    try left.init(.regtest);
    try right.init(.regtest);

    var w1: [32]u32 = undefined;
    var w2: [32]u32 = undefined;

    try testing.expectError(
        error.StorageTooSmall,
        state_compare.compare(left, right, w1[0..31], &w2),
    );
    try testing.expectError(
        error.StorageTooSmall,
        state_compare.compare(left, right, &w1, w2[0..31]),
    );

    left.stopped = true;
    try testing.expectError(error.HostStopped, state_compare.compare(left, right, &w1, &w2));
    left.stopped = false;

    try right.index.begin(right.index.stamp);
    try testing.expectError(error.IndexPreparing, state_compare.compare(left, right, &w1, &w2));
    right.index.discard();

    // Corrupt catalog height / tip / network fails closed with CatalogCorrupt.
    left.catalog.height = 1;
    try testing.expectError(error.CatalogCorrupt, state_compare.compare(left, right, &w1, &w2));
    left.catalog.height = 0;

    right.catalog.entries[0].hash[0] ^= 1;
    try testing.expectError(error.CatalogCorrupt, state_compare.compare(left, right, &w1, &w2));
    right.catalog.entries[0].hash[0] ^= 1;

    right.catalog.network = .mainnet;
    try testing.expectError(error.CatalogCorrupt, state_compare.compare(left, right, &w1, &w2));
    right.catalog.network = .regtest;
}

const SeedItem = struct {
    kind: u8,
    hash: c.Hash,
    out_idx: u32,
    amount: i64,
    height: u32,
    coinbase: bool,
    payload_len: u8,
    payload: [34]u8,
    state: u8, // 0=same, 1=only_left, 2=only_right, 3=changed_value
};

fn build_seed_key(item: *const SeedItem) idx.Key {
    assert(item.kind <= 9);
    const key = switch (item.kind) {
        0 => idx.outpoint(item.hash, item.out_idx),
        1 => idx.nullifier(.sapling, item.hash),
        2 => idx.nullifier(.orchard, item.hash),
        3 => idx.nullifier(.ironwood, item.hash),
        4 => idx.anchor(.sapling, item.hash),
        5 => idx.anchor(.orchard, item.hash),
        6 => idx.anchor(.ironwood, item.hash),
        7 => idx.sprout_nullifier(item.hash),
        8 => idx.sprout_anchor(item.hash),
        9 => v7_pq.pq_outpoint(item.hash, item.out_idx),
        else => unreachable,
    };
    assert(key[0] == item.kind);
    return key;
}

fn insert_seed_item(index: *idx.Index, item: *const SeedItem, mutate_value: bool) !void {
    assert(index.state == .preparing);
    assert(item.kind <= 9);
    const key = build_seed_key(item);
    const h = if (mutate_value) item.height + 1 else item.height;
    const bytes = item.payload[0..item.payload_len];
    switch (item.kind) {
        0, 9 => try index.insert(key, .{
            .amount = item.amount,
            .height = h,
            .coinbase = item.coinbase,
            .script = bytes,
        }),
        1...7 => try index.mark(key, h),
        8 => try index.insert_sprout_anchor(item.hash, h, bytes),
        else => unreachable,
    }
}

test "state_compare: deterministic seeded property oracle across tags 0..=9" {
    const SmallHost = SyntheticHost(.{
        .cells = 64,
        .changes = 32,
        .scripts = 2048,
        .added_scripts = 1024,
    });
    const BigHost = SyntheticHost(.{
        .cells = 256,
        .changes = 64,
        .scripts = 4096,
        .added_scripts = 1024,
    });
    const left = try testing.allocator.create(SmallHost);
    defer testing.allocator.destroy(left);
    const right = try testing.allocator.create(BigHost);
    defer testing.allocator.destroy(right);

    var prng = std.Random.DefaultPrng.init(0x434f_4d50_4152_4531);
    const rng = prng.random();
    var w1: [64]u32 = undefined;
    var w2: [256]u32 = undefined;

    for (0..25) |trial| {
        try left.init(.regtest);
        try right.init(.regtest);
        const count: usize = 16;
        var items: [count]SeedItem = undefined;
        var order_l: [count]usize = undefined;
        var order_r: [count]usize = undefined;

        var exp_miss_r: u32 = 0;
        var exp_miss_l: u32 = 0;
        var exp_coins: u32 = 0;
        var exp_anchors: u32 = 0;
        var exp_nfs: u32 = 0;
        var exp_first: ?state_compare.KeyDiff = null;

        for (0..count) |i| {
            var h: c.Hash = undefined;
            rng.bytes(&h);
            h[0] = @intCast(i + 1);
            const kind: u8 = @intCast((i + trial) % 10);
            var payload: [34]u8 = @splat(0);
            rng.bytes(&payload);
            const plen: u8 = switch (kind) {
                0 => rng.uintLessThan(u8, 20),
                8 => rng.uintLessThan(u8, 20) + 3,
                9 => 34,
                else => 0,
            };
            const st = rng.uintLessThan(u8, 4);
            items[i] = .{
                .kind = kind,
                .hash = h,
                .out_idx = rng.int(u32),
                .amount = @intCast(rng.uintLessThan(u64, 1_000_000)),
                .height = rng.uintLessThan(u32, 50_000) + 1,
                .coinbase = rng.boolean(),
                .payload_len = plen,
                .payload = payload,
                .state = st,
            };
            order_l[i] = i;
            order_r[i] = i;

            if (st != 0) {
                const k = build_seed_key(&items[i]);
                const dkind: state_compare.KeyDiffKind = switch (st) {
                    1 => blk: {
                        exp_miss_r += 1;
                        break :blk .only_left;
                    },
                    2 => blk: {
                        exp_miss_l += 1;
                        break :blk .only_right;
                    },
                    3 => blk: {
                        switch (kind) {
                            0, 9 => exp_coins += 1,
                            1, 2, 3, 7 => exp_nfs += 1,
                            4, 5, 6, 8 => exp_anchors += 1,
                            else => unreachable,
                        }
                        break :blk .value_mismatch;
                    },
                    else => unreachable,
                };
                if (exp_first == null or std.mem.lessThan(u8, &k, &exp_first.?.key)) {
                    exp_first = .{ .key = k, .tag = kind, .kind = dkind };
                }
            }
        }
        rng.shuffle(usize, &order_l);
        rng.shuffle(usize, &order_r);

        try left.index.begin(left.index.stamp);
        for (order_l) |pos| {
            if (items[pos].state != 2) try insert_seed_item(&left.index, &items[pos], false);
        }
        left.index.publish(left.head.chain.tip);

        try right.index.begin(right.index.stamp);
        for (order_r) |pos| {
            if (items[pos].state != 1) {
                try insert_seed_item(&right.index, &items[pos], items[pos].state == 3);
            }
        }
        right.index.publish(right.head.chain.tip);

        const rep = try state_compare.compare(left, right, &w1, &w2);
        try testing.expectEqual(exp_first == null, rep.equal);
        try testing.expectEqual(exp_miss_r, rep.missing_in_right);
        try testing.expectEqual(exp_miss_l, rep.missing_in_left);
        try testing.expectEqual(exp_coins, rep.changed_coins);
        try testing.expectEqual(exp_anchors, rep.changed_anchors);
        try testing.expectEqual(exp_nfs, rep.changed_nullifiers);
        try testing.expectEqual(exp_first, rep.first_key_diff);
    }
}
