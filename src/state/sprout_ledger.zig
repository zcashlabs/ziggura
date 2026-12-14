//! Bridges native Sprout consensus validation (`sprout.zig`) with the ledger's
//! parent-snapshot index (`index.zig`, tags 7 & 8) and zero-copy block workspace.
//!
//! Design and consensus provenance:
//! - Zcash Protocol Specification §4.11 (JoinSplit Transfers and Interstitial Anchors),
//!   §4.14 (Sprout Note Commitment Tree), §7.1–§7.2, ZIP 211 (Canopy `vpub_old == 0`),
//!   and ZIP 215 (Canopy Ed25519 verification), MIT / BSD-2-Clause.
//! - Key tag 7 (`index.sprout_nullifier`) stores spent Sprout nullifiers; key tag 8
//!   (`index.sprout_anchor`) stores canonical Zcash legacy Sprout tree frontiers.
//! - The empty genesis Sprout tree is always recognized by value (zero genesis index
//!   entries, unchanged `index.live` for blocks without JoinSplits).
//! - `WorkspaceMemory` (~1.25 MiB) is owned by `ledger.Workspace` and bound lazily in-place
//!   on the first JoinSplit transaction in a block; it is never copied by value.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const idx = @import("index/root.zig");
const rules = @import("../chain/root.zig").rules;
const sprout = @import("../consensus/root.zig").sprout;
const tx = @import("../chain/root.zig").transaction;

pub const Error = idx.Error || sprout.Error || error{
    UnsupportedJoinSplit,
};

/// Startup-allocated backing storage for per-block Sprout validation (~1.25 MiB).
/// Always passed by pointer and bound lazily via `mem.init()`; never copy by value.
pub const WorkspaceMemory = sprout.Memory(.{});

/// Checked unsigned totals of `vpub_old` and `vpub_new` across a transaction's JoinSplits.
pub const VpubTotals = struct {
    vpub_old_total: i64 = 0,
    vpub_new_total: i64 = 0,
};

/// Computes checked `vpub_old` and `vpub_new` totals across all JoinSplits in `t`
/// without requiring an active epoch (enforces `MAX_MONEY` and mutual exclusion).
pub fn vpub_totals(t: *const tx.Tx) Error!VpubTotals {
    if (t.joinsplits.len == 0 and t.join_key.len == 0 and t.join_signature.len == 0) {
        return .{};
    }
    const bundle = (try sprout.Bundle.from_tx(t)) orelse return error.MalformedBundle;
    assert(bundle.count > 0);
    const max_u64: u64 = @intCast(c.max_money);
    var old_sum: u64 = 0;
    var new_sum: u64 = 0;
    var i: u32 = 0;
    while (i < bundle.count) : (i += 1) {
        const js = try bundle.get(i);
        old_sum += @as(u64, @intCast(js.vpub_old));
        new_sum += @as(u64, @intCast(js.vpub_new));
        if (old_sum > max_u64 or new_sum > max_u64) return error.BalanceOverflow;
    }
    assert(i == bundle.count);
    return .{
        .vpub_old_total = @intCast(old_sum),
        .vpub_new_total = @intCast(new_sum),
    };
}

/// Parent-snapshot read adapter translating `sprout.StateView` queries to `index.Index`
/// (empty Sprout root by value, historical final trees at tag 8, nullifiers at tag 7).
const IndexView = struct {
    index: *const idx.Index,
    failure: ?Error = null,

    fn view(self: *IndexView) sprout.StateView {
        assert(self.index.state == .preparing);
        assert(self.failure == null);
        return .{
            .ctx = self,
            .find_final_tree = find_final_cb,
            .has_nullifier = has_nf_cb,
        };
    }

    fn find_final_cb(ctx: *const anyopaque, anchor_root: c.Hash) ?sprout.Tree {
        const self: *IndexView = @ptrCast(@alignCast(@constCast(ctx)));
        assert(self.index.state == .preparing);
        if (self.failure != null) return null;
        const empty_root = &sprout.tree.empty_roots[sprout.merkle_depth];
        if (std.mem.eql(u8, &anchor_root, empty_root)) {
            return sprout.Tree.init();
        }
        const encoded = self.index.lookup_sprout_anchor(anchor_root, false) catch |err| {
            self.failure = err;
            return null;
        } orelse return null;
        const decoded = sprout.Tree.from_legacy(encoded) catch |err| {
            self.failure = err;
            return null;
        };
        if (!std.mem.eql(u8, &decoded.root(), &anchor_root)) {
            self.failure = error.InvalidFrontier;
            return null;
        }
        assert(decoded.size() <= sprout.max_leaves);
        return decoded;
    }

    fn has_nf_cb(ctx: *const anyopaque, nf: c.Hash) bool {
        const self: *IndexView = @ptrCast(@alignCast(@constCast(ctx)));
        assert(self.index.state == .preparing);
        if (self.failure != null) return true;
        const key = idx.sprout_nullifier(nf);
        assert(key[0] == 7);
        return self.index.contains(key) catch |err| {
            self.failure = err;
            return true;
        };
    }
};

/// Per-block speculative Sprout transition state. Never mutates parent state on error.
pub const Session = struct {
    state: sprout.BlockState,
    ws: ?sprout.Workspace = null,

    pub fn init(parent_tree: sprout.Tree) Session {
        assert(parent_tree.size() <= sprout.max_leaves);
        const session = Session{ .state = sprout.BlockState.init(parent_tree) };
        assert(session.ws == null);
        return session;
    }

    /// Validates and applies one transaction's Sprout JoinSplits (V2-V4) exactly once.
    /// Returns zero `Summary` without touching `mem` when `t` has no JoinSplits.
    pub fn apply_tx(
        self: *Session,
        index: *idx.Index,
        mem: *WorkspaceMemory,
        t: *const tx.Tx,
        active: rules.Epoch,
        height: u32,
    ) Error!sprout.Summary {
        assert(index.state == .preparing);
        assert(height > 0);
        return self.apply_tx_checked(index, mem, t, active, height, true);
    }

    /// Validates and applies one transaction's Sprout JoinSplits, optionally
    /// skipping the Ed25519 signature check for checkpoint-authenticated blocks.
    pub fn apply_tx_checked(
        self: *Session,
        index: *idx.Index,
        mem: *WorkspaceMemory,
        t: *const tx.Tx,
        active: rules.Epoch,
        height: u32,
        verify_sig: bool,
    ) Error!sprout.Summary {
        assert(index.state == .preparing);
        assert(height > 0);
        if (t.joinsplits.len == 0) {
            if ((try sprout.Bundle.from_tx(t)) != null) return error.MalformedBundle;
            return .{};
        }
        if (t.version < 2 or t.version > 4) return error.MalformedBundle;

        if (self.ws == null) self.ws = mem.init();
        const ws = &self.ws.?;
        const nf_before = ws.block_nullifier_len;
        var view_ctx = IndexView{ .index = index };
        const summary = self.state.apply_tx_checked(
            ws,
            view_ctx.view(),
            t,
            active,
            null,
            verify_sig,
        ) catch |err| {
            if (view_ctx.failure) |f| return f;
            return err;
        };
        if (view_ctx.failure) |f| return f;
        assert(ws.block_nullifier_len == nf_before + summary.count * 2);

        for (ws.block_nullifiers[nf_before..ws.block_nullifier_len]) |nf| {
            try index.mark(idx.sprout_nullifier(nf), height);
        }
        return summary;
    }

    /// Persists the updated Sprout tree frontier at tag 8 if this block added JoinSplits.
    /// Blocks without JoinSplits leave `index` and `out_tree` untouched.
    pub fn finish(
        self: *const Session,
        index: *idx.Index,
        height: u32,
        out_tree: *sprout.Tree,
    ) Error!void {
        assert(index.state == .preparing);
        assert(height > 0);
        if (self.state.joinsplit_count == 0) return;
        var encoded_buf: [sprout.tree.legacy_max_bytes]u8 = undefined;
        const encoded = try self.state.tree.to_legacy(&encoded_buf);
        const root = self.state.final_root();
        try index.insert_sprout_anchor(root, height, encoded);
        out_tree.* = self.state.tree;
        assert(std.mem.eql(u8, &out_tree.root(), &root));
    }
};

// -----------------------------------------------------------------------------
// Unit & Integration Tests
// -----------------------------------------------------------------------------

const SynthItem = struct {
    vpub_old: u64 = 0,
    vpub_new: u64 = 0,
    anchor: c.Hash,
    nf0: c.Hash,
    nf1: c.Hash,
    cm0: c.Hash,
    cm1: c.Hash,
};

fn build_v4_joinsplit_tx(
    out: []u8,
    branch_id: u32,
    items: []const SynthItem,
    seed: [32]u8,
) !tx.Tx {
    assert(items.len >= 1 and items.len <= 4);
    assert(branch_id != 0);
    const Ed = std.crypto.sign.Ed25519;
    const kp = try Ed.KeyPair.generateDeterministic(seed);
    const pk = kp.public_key.toBytes();

    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(0);
    try w.compact(0);
    try w.int(u32, 0);
    try w.int(u32, 0);
    try w.int(i64, 0);
    try w.compact(0);
    try w.compact(0);
    try w.compact(items.len);
    for (items) |it| {
        var buf: [sprout.joinsplit_v4_len]u8 = @splat(0);
        std.mem.writeInt(u64, buf[0..8], it.vpub_old, .little);
        std.mem.writeInt(u64, buf[8..16], it.vpub_new, .little);
        @memcpy(buf[16..48], &it.anchor);
        @memcpy(buf[48..80], &it.nf0);
        @memcpy(buf[80..112], &it.nf1);
        @memcpy(buf[112..144], &it.cm0);
        @memcpy(buf[144..176], &it.cm1);
        try w.put(&buf);
    }
    try w.put(&pk);
    const sig_pos = w.pos;
    const zero_sig: [64]u8 = @splat(0);
    try w.put(&zero_sig);

    const unsigned = try tx.Tx.decode(w.written());
    const sh = try sprout.joinsplit_sighash(&unsigned, branch_id);
    const sig = try kp.sign(&sh, null);
    @memcpy(out[sig_pos..][0..64], &sig.toBytes());
    return try tx.Tx.decode(w.written());
}

test "multi-block Sprout anchors at tag 8, nullifiers at tag 7, empty by value, and undo" {
    const Small = idx.Memory(.{
        .cells = 64,
        .changes = 32,
        .scripts = 8192,
        .added_scripts = 2048,
    });
    const mem = try std.testing.allocator.create(WorkspaceMemory);
    defer std.testing.allocator.destroy(mem);
    var backing: Small = undefined;
    var index = backing.init(c.zero);
    var parent_tree = sprout.Tree.init();

    // Block 1 without JoinSplits writes zero tag-8 entries and does not touch `mem`.
    try index.begin(index.stamp);
    var s0 = Session.init(parent_tree);
    const empty_tx = tx.Tx{ .version = 4 };
    const sum0 = try s0.apply_tx(&index, mem, &empty_tx, .sapling, 1);
    try std.testing.expectEqual(@as(u32, 0), sum0.count);
    try std.testing.expect(s0.ws == null);
    try s0.finish(&index, 1, &parent_tree);
    index.publish(@splat(1));
    try std.testing.expectEqual(@as(u32, 0), index.live);

    // Block 2: 2-JoinSplit tx citing empty tree by value + interstitial anchor -> tag 7 & tag 8.
    var expected_t1 = sprout.Tree.init();
    try expected_t1.append_pair(@splat(0x11), @splat(0x12));
    var tx_buf: [8192]u8 = undefined;
    const t_b2 = try build_v4_joinsplit_tx(&tx_buf, rules.Epoch.sapling.branch(), &.{
        .{
            .vpub_old = 5000,
            .anchor = sprout.Tree.init().root(),
            .nf0 = @splat(0xa1),
            .nf1 = @splat(0xa2),
            .cm0 = @splat(0x11),
            .cm1 = @splat(0x12),
        },
        .{
            .vpub_old = 2000,
            .anchor = expected_t1.root(),
            .nf0 = @splat(0xa3),
            .nf1 = @splat(0xa4),
            .cm0 = @splat(0x13),
            .cm1 = @splat(0x14),
        },
    }, @splat(1));
    try index.begin(index.stamp);
    var s1 = Session.init(parent_tree);
    const sum1 = try s1.apply_tx(&index, mem, &t_b2, .sapling, 2);
    try std.testing.expectEqual(@as(i64, 7000), sum1.pool_delta);
    try s1.finish(&index, 2, &parent_tree);
    const root_b2 = parent_tree.root();
    try std.testing.expect((try index.lookup_sprout_anchor(root_b2, false)) == null);
    index.publish(@splat(2));
    try std.testing.expectEqual(@as(u32, 5), index.live); // 4 tag-7 nfs + 1 tag-8 anchor

    // Block 3 (Canopy): cites Block 2's historical tag-8 anchor with vpub_new withdrawal.
    const t_b3 = try build_v4_joinsplit_tx(&tx_buf, rules.Epoch.canopy.branch(), &.{.{
        .vpub_new = 3000,
        .anchor = root_b2,
        .nf0 = @splat(0xb1),
        .nf1 = @splat(0xb2),
        .cm0 = @splat(0x21),
        .cm1 = @splat(0x22),
    }}, @splat(2));
    try index.begin(index.stamp);
    var s2 = Session.init(parent_tree);
    const sum2 = try s2.apply_tx(&index, mem, &t_b3, .canopy, 3);
    try std.testing.expectEqual(@as(i64, -3000), sum2.pool_delta);
    try s2.finish(&index, 3, &parent_tree);
    const root_b3 = parent_tree.root();
    index.publish(@splat(3));
    try std.testing.expect((try index.lookup_sprout_anchor(root_b3, false)) != null);

    // Undo Block 3 -> Block 3 anchor & nullifiers disappear, Block 2 anchor stays intact.
    try index.undo_last(index.stamp);
    try std.testing.expect((try index.lookup_sprout_anchor(root_b3, false)) == null);
    try std.testing.expect((try index.lookup_sprout_anchor(root_b2, false)) != null);
    try std.testing.expect(!try index.contains(idx.sprout_nullifier(@splat(0xb1))));
    try std.testing.expect(try index.contains(idx.sprout_nullifier(@splat(0xa1))));
}

test "sprout_ledger applies real Mainnet V2 block 396, rejects spent nfs & ZIP 211" {
    const Small = idx.Memory(.{
        .cells = 64,
        .changes = 32,
        .scripts = 8192,
        .added_scripts = 2048,
    });
    const mem = try std.testing.allocator.create(WorkspaceMemory);
    defer std.testing.allocator.destroy(mem);
    var backing: Small = undefined;
    var index = backing.init(c.zero);
    var parent_tree = sprout.Tree.init();

    // Real Mainnet V2 block 396 tx[1]: empty tree by value -> exact Mainnet block 396 root.
    const t_v2 = try tx.Tx.decode(@embedFile("../testdata/crypto/bctv14-main-396-tx1.bin"));
    try index.begin(index.stamp);
    var s_v2 = Session.init(parent_tree);
    const sum_v2 = try s_v2.apply_tx(&index, mem, &t_v2, .sprout, 396);
    try std.testing.expectEqual(@as(i64, 14_250_000), sum_v2.pool_delta);
    try s_v2.finish(&index, 396, &parent_tree);
    index.publish(@splat(1));
    var expected_root: c.Hash = undefined;
    _ = try std.fmt.hexToBytes(
        &expected_root,
        "6a5710d1ca7d079baf1ce6ed1ea1b0756e219e9f3ebb9c0ec5b8ca1ff81c8f06",
    );
    std.mem.reverse(u8, &expected_root);
    try std.testing.expectEqualSlices(u8, &expected_root, &parent_tree.root());
    try std.testing.expect((try index.lookup_sprout_anchor(expected_root, false)) != null);

    // Replaying block 396 tx[1] fails closed with NullifierAlreadySpent (tag 7).
    try index.begin(index.stamp);
    var sess = Session.init(parent_tree);
    try std.testing.expectError(
        error.NullifierAlreadySpent,
        sess.apply_tx(&index, mem, &t_v2, .sprout, 397),
    );

    // Wrong epoch for V2 (Overwinter) fails closed with UnsupportedByEpoch.
    try std.testing.expectError(
        error.UnsupportedByEpoch,
        sess.apply_tx(&index, mem, &t_v2, .overwinter, 397),
    );

    // ZIP 211: vpub_old > 0 in Canopy fails closed.
    var tx_buf: [4096]u8 = undefined;
    const t_zip211 = try build_v4_joinsplit_tx(&tx_buf, rules.Epoch.canopy.branch(), &.{.{
        .vpub_old = 10,
        .anchor = expected_root,
        .nf0 = @splat(0xd1),
        .nf1 = @splat(0xd2),
        .cm0 = @splat(1),
        .cm1 = @splat(2),
    }}, @splat(6));
    try std.testing.expectError(
        error.SproutPoolAddDisabled,
        sess.apply_tx(&index, mem, &t_zip211, .canopy, 397),
    );
    index.discard();
    try std.testing.expectEqual(@as(u32, 3), index.live); // 2 tag-7 nfs + 1 tag-8 anchor
}
