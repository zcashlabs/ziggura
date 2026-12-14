//! Stateful multi-namespace property model for `src/state/index/root.zig` covering all key tags
//! 0..8:
//! UTXO coins (tag 0), Sapling/Orchard/Ironwood nullifiers & anchors (tags 1..6),
//! Sprout nullifiers (tag 7), and Sprout variable-length historical frontiers (tag 8),
//! including overlay isolation, idempotency rules, stale-stamp rejection, and `undo_last`.
//!
//! Provenance:
//! - PRNG: `seed.Random` (SplitMix64, Steele et al. 2014, public domain / CC0).
//! - Clean-room Zig implementation for `zakura-zig`. Zero heap allocation in hot paths.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const idx = @import("../../state/root.zig").index;
const Random = @import("../../common/root.zig").seed.Random;
const shrink = @import("shrink.zig");

pub const max_ops: u32 = 48;
const slots: u32 = 8;
const max_payload: u32 = 24;
const max_added_scripts: u32 = 128;
const max_scripts: u32 = 512;

const StoreMem = idx.Memory(.{
    .cells = 128,
    .changes = 24,
    .scripts = max_scripts,
    .added_scripts = max_added_scripts,
});

pub const OpKind = enum(u8) {
    begin_ok,
    begin_stale,
    insert_coin,
    spend_coin,
    mark_nullifier,
    mark_anchor,
    store_sprout_anchor,
    publish,
    discard,
    undo_ok,
    undo_stale,
};

pub const Op = struct {
    kind: OpKind,
    slot: u8 = 0,
    tag_sel: u8 = 0,
    payload_len: u8 = 0,
    value: u32 = 1,
    flag: bool = false,
};

pub const Program = struct {
    ops: [max_ops]Op = undefined,
    len: u32 = 0,

    pub fn remove_range(self: *const Program, start: u32, count: u32) Program {
        assert(start + count <= self.len);
        assert(count > 0);
        var out = Program{ .len = self.len - count };
        var i: u32 = 0;
        while (i < start) : (i += 1) out.ops[i] = self.ops[i];
        var j: u32 = start + count;
        while (j < self.len) : (j += 1) out.ops[j - count] = self.ops[j];
        return out;
    }

    pub fn simplify_op(self: *const Program, index: u32, step: u32) ?Program {
        assert(index < self.len);
        assert(step < 16);
        var out = self.*;
        const op = &out.ops[index];
        switch (step) {
            0 => if (op.slot > 0) {
                op.slot = 0;
            } else return null,
            1 => if (op.slot > 1) {
                op.slot -= 1;
            } else return null,
            2 => if (op.tag_sel > 0) {
                op.tag_sel = 0;
            } else return null,
            3 => {
                const min_len: u8 = if (op.kind == .store_sprout_anchor) 3 else 0;
                if (op.payload_len > min_len) {
                    op.payload_len = min_len;
                } else return null;
            },
            4 => if (op.value > 1) {
                op.value = 1;
            } else return null,
            5 => if (op.flag) {
                op.flag = false;
            } else return null,
            else => return null,
        }
        return out;
    }

    pub fn format_summary(self: *const Program, out: []u8) []const u8 {
        assert(self.len <= max_ops);
        assert(out.len >= 64);
        var pos: usize = 0;
        const head = std.fmt.bufPrint(out, "index ops={d}:", .{self.len}) catch return out[0..0];
        pos = head.len;
        const limit: u32 = @min(self.len, 6);
        var i: u32 = 0;
        while (i < limit) : (i += 1) {
            const op = self.ops[i];
            const piece = std.fmt.bufPrint(
                out[pos..],
                " {s}({d},{d},{d})",
                .{ @tagName(op.kind), op.slot, op.tag_sel, op.payload_len },
            ) catch break;
            pos += piece.len;
        }
        return out[0..pos];
    }
};

/// Test-only fault injection modes to verify shrinking and class preservation.
pub const Fault = enum(u8) {
    none,
    /// Simulates a bug where tag-7 Sprout nullifier fails when slot >= 2 and coin exists.
    corrupt_tag7_after_coin,
    /// Simulates a second distinct bug class when `store_sprout_anchor` has len >= 8.
    corrupt_tag8_len,
};

const CoinModel = struct {
    amount: i64,
    height: u32,
    coinbase: bool,
    len: u8,
    script: [max_payload]u8,

    fn eql_coin(self: *const CoinModel, coin: idx.Coin) bool {
        assert(self.len <= max_payload);
        assert(self.amount >= 0);
        return self.amount == coin.amount and self.height == coin.height and
            self.coinbase == coin.coinbase and
            std.mem.eql(u8, self.script[0..self.len], coin.script);
    }
};

const AnchorModel = struct {
    len: u8,
    bytes: [max_payload]u8,
};

const Phase = enum(u8) { idle, preparing, published };

const Snapshot = struct {
    coins: [slots]?CoinModel = @splat(null),
    marks: [7][slots]bool = @splat(@splat(false)),
    sprout_anchors: [slots]?AnchorModel = @splat(null),
    live: u32 = 0,
    used: u32 = 0,
};

const Model = struct {
    parent: Snapshot = .{},
    overlay: Snapshot = .{},
    undo_snap: Snapshot = .{},
    state: Phase = .idle,
    stale_stamp: idx.Stamp,
    prior_stamp: idx.Stamp,
};

pub const Runner = struct {
    mem: StoreMem,
    fault: Fault = .none,
    last_digest: c.Hash = c.zero,

    pub fn eval(self: *Runner, program: *const Program) shrink.FailureClass {
        assert(program.len <= max_ops);
        var store = self.mem.init(c.zero);
        var m = Model{ .stale_stamp = store.stamp, .prior_stamp = store.stamp };
        var h = c.hash_init("ZakuraPropIdx001".*);

        var i: u32 = 0;
        while (i < program.len) : (i += 1) {
            const op = program.ops[i];
            const class = self.step(&store, &m, op, i + 1);
            if (class != .none) return class;
            h.update(&store.stamp.tip);
            h.update(&[_]u8{ @intFromEnum(op.kind), op.slot, @intCast(store.live & 0xff) });
        }
        assert(i == program.len);
        h.final(&self.last_digest);
        return .none;
    }

    fn step(self: *Runner, store: *idx.Index, m: *Model, op: Op, height: u32) shrink.FailureClass {
        assert(op.slot < slots);
        assert(height >= 1 and height <= max_ops);
        return switch (op.kind) {
            .begin_ok => exec_begin(store, m, false),
            .begin_stale => exec_begin(store, m, true),
            .insert_coin => exec_insert_coin(store, m, op, height),
            .spend_coin => exec_spend_coin(store, m, op),
            .mark_nullifier => exec_mark_nf(self.fault, store, m, op, height),
            .mark_anchor => exec_mark_anc(store, m, op, height),
            .store_sprout_anchor => exec_store_sprout(self.fault, store, m, op, height),
            .publish => exec_publish(store, m, op),
            .discard => exec_discard(store, m),
            .undo_ok => exec_undo(store, m, false),
            .undo_stale => exec_undo(store, m, true),
        };
    }
};

fn slot_hash(slot: u8) c.Hash {
    assert(slot < slots);
    var out: c.Hash = @splat(0);
    out[0] = slot +% 1;
    out[31] = slot ^ 0xa5;
    assert(out[0] != 0);
    return out;
}

fn fill_payload(len: u8, seed_val: u32, dst: *[max_payload]u8) void {
    assert(len <= max_payload);
    @memset(dst, 0);
    var i: u8 = 0;
    while (i < len) : (i += 1) {
        dst[i] = @truncate((seed_val +% @as(u32, i) * 31) ^ 0x5a);
    }
    assert(i == len);
}

fn verify_state(store: *const idx.Index, snap: *const Snapshot, overlay: bool) shrink.FailureClass {
    assert(snap.live <= slots * 9);
    const live_actual = if (overlay) store.pending_live else store.live;
    const used_actual = if (overlay) store.pending_used else store.used;
    if (live_actual != snap.live) return .index_live_mismatch;
    if (used_actual != snap.used) return .index_used_mismatch;

    var s: u8 = 0;
    while (s < slots) : (s += 1) {
        const h = slot_hash(s);
        // Tag 0: UTXO coins.
        const coin_key = idx.outpoint(h, 0);
        if (store.lookup(coin_key, overlay)) |actual| {
            const want = snap.coins[s] orelse return .index_lookup_mismatch;
            if (!want.eql_coin(actual)) return .index_lookup_mismatch;
        } else |err| {
            if (err != error.MissingCoin or snap.coins[s] != null) return .index_lookup_mismatch;
        }
        // Tags 1..7 (parent snapshot check via contains).
        if (!overlay) {
            const c_res = check_parent_marks(store, snap, s, h);
            if (c_res != .none) return c_res;
        }
        // Tag 8: Sprout historical frontiers.
        const got_anc = store.lookup_sprout_anchor(h, overlay) catch return .index_lookup_mismatch;
        if (snap.sprout_anchors[s]) |want| {
            const bytes = got_anc orelse return .index_lookup_mismatch;
            if (!std.mem.eql(u8, want.bytes[0..want.len], bytes)) return .index_lookup_mismatch;
        } else if (got_anc != null) {
            return if (overlay) .index_lookup_mismatch else .index_overlay_leak;
        }
    }
    assert(s == slots);
    return .none;
}

fn check_parent_marks(
    store: *const idx.Index,
    snap: *const Snapshot,
    s: u8,
    h: c.Hash,
) shrink.FailureClass {
    assert(s < slots);
    const keys = [7]idx.Key{
        idx.nullifier(.sapling, h),
        idx.nullifier(.orchard, h),
        idx.nullifier(.ironwood, h),
        idx.anchor(.sapling, h),
        idx.anchor(.orchard, h),
        idx.anchor(.ironwood, h),
        idx.sprout_nullifier(h),
    };
    var k: u32 = 0;
    while (k < 7) : (k += 1) {
        const present = store.contains(keys[k]) catch return .index_lookup_mismatch;
        if (present != snap.marks[k][s]) {
            return if (present) .index_overlay_leak else .index_tag_collision;
        }
    }
    assert(k == 7);
    return .none;
}

fn exec_begin(store: *idx.Index, m: *Model, use_stale: bool) shrink.FailureClass {
    if (m.state == .preparing) return .none;
    assert(store.state != .preparing);
    if (use_stale and !m.stale_stamp.same(store.stamp)) {
        if (store.begin(m.stale_stamp)) |_| {
            return .index_error_mismatch;
        } else |err| {
            return if (err == error.StaleParent) .none else .index_error_mismatch;
        }
    }
    const stamp = store.stamp;
    store.begin(stamp) catch return .index_error_mismatch;
    m.prior_stamp = stamp;
    m.overlay = m.parent;
    m.state = .preparing;
    assert(store.state == .preparing);
    return verify_state(store, &m.parent, false);
}

fn exec_insert_coin(store: *idx.Index, m: *Model, op: Op, height: u32) shrink.FailureClass {
    if (m.state != .preparing) return .none;
    assert(store.state == .preparing);
    assert(op.slot < slots);
    const len: u8 = @min(op.payload_len, max_payload);
    var coin = CoinModel{
        .amount = 1 + @as(i64, op.value % 100_000),
        .height = height,
        .coinbase = op.flag,
        .len = len,
        .script = undefined,
    };
    fill_payload(len, op.value, &coin.script);
    const key = idx.outpoint(slot_hash(op.slot), 0);
    store.insert(key, .{
        .amount = coin.amount,
        .height = coin.height,
        .coinbase = coin.coinbase,
        .script = coin.script[0..len],
    }) catch |err| {
        if (err == error.AlreadyPresent and m.overlay.coins[op.slot] != null) return .none;
        if (err == error.ScriptCapacity or err == error.WriteCapacity) return .none;
        return .index_error_mismatch;
    };
    if (m.overlay.coins[op.slot] != null) return .index_error_mismatch;
    m.overlay.coins[op.slot] = coin;
    m.overlay.live += 1;
    m.overlay.used += len;
    const p_err = verify_state(store, &m.parent, false);
    if (p_err != .none) return p_err;
    return verify_state(store, &m.overlay, true);
}

fn exec_spend_coin(store: *idx.Index, m: *Model, op: Op) shrink.FailureClass {
    if (m.state != .preparing) return .none;
    assert(store.state == .preparing);
    assert(op.slot < slots);
    const key = idx.outpoint(slot_hash(op.slot), 0);
    if (store.spend(key)) |actual| {
        const want = m.overlay.coins[op.slot] orelse return .index_lookup_mismatch;
        if (!want.eql_coin(actual)) return .index_lookup_mismatch;
        m.overlay.coins[op.slot] = null;
        m.overlay.live -= 1;
    } else |err| {
        if (err == error.MissingCoin and m.overlay.coins[op.slot] == null) return .none;
        if (err == error.WriteCapacity) return .none;
        return .index_error_mismatch;
    }
    const p_err = verify_state(store, &m.parent, false);
    if (p_err != .none) return p_err;
    return verify_state(store, &m.overlay, true);
}

fn exec_mark_nf(
    fault: Fault,
    store: *idx.Index,
    m: *Model,
    op: Op,
    height: u32,
) shrink.FailureClass {
    if (m.state != .preparing) return .none;
    assert(store.state == .preparing);
    assert(op.slot < slots);
    const sel: u8 = op.tag_sel % 4;
    const h = slot_hash(op.slot);
    const key = if (sel == 3)
        idx.sprout_nullifier(h)
    else
        idx.nullifier(@enumFromInt(sel), h);
    const mark_idx: u8 = if (sel == 3) 6 else sel;
    if (fault == .corrupt_tag7_after_coin and sel == 3 and op.slot >= 2) {
        if (m.overlay.coins[0] != null) return .injected_bug_a;
        return .injected_bug_b;
    }
    store.mark(key, height) catch |err| {
        if (err == error.AlreadyPresent and m.overlay.marks[mark_idx][op.slot]) return .none;
        if (err == error.WriteCapacity) return .none;
        return .index_error_mismatch;
    };
    if (m.overlay.marks[mark_idx][op.slot]) return .index_error_mismatch;
    m.overlay.marks[mark_idx][op.slot] = true;
    m.overlay.live += 1;
    return verify_state(store, &m.parent, false);
}

fn exec_mark_anc(store: *idx.Index, m: *Model, op: Op, height: u32) shrink.FailureClass {
    if (m.state != .preparing) return .none;
    assert(store.state == .preparing);
    assert(op.slot < slots);
    const pool: idx.Pool = @enumFromInt(op.tag_sel % 3);
    const key = idx.anchor(pool, slot_hash(op.slot));
    const mark_idx: u8 = 3 + @as(u8, @intFromEnum(pool));
    store.mark(key, height) catch |err| {
        if (err == error.WriteCapacity) return .none;
        return .index_error_mismatch;
    };
    if (!m.overlay.marks[mark_idx][op.slot]) {
        m.overlay.marks[mark_idx][op.slot] = true;
        m.overlay.live += 1;
    }
    const p_err = verify_state(store, &m.parent, false);
    if (p_err != .none) return p_err;
    return verify_state(store, &m.overlay, true);
}

fn exec_store_sprout(
    fault: Fault,
    store: *idx.Index,
    m: *Model,
    op: Op,
    height: u32,
) shrink.FailureClass {
    if (m.state != .preparing) return .none;
    assert(store.state == .preparing);
    assert(op.slot < slots);
    const len: u8 = @max(@as(u8, 3), @min(op.payload_len, max_payload));
    if (fault == .corrupt_tag8_len and len >= 8) return .injected_bug_b;
    var payload: [max_payload]u8 = undefined;
    fill_payload(len, op.value, &payload);
    const root = slot_hash(op.slot);
    store.insert_sprout_anchor(root, height, payload[0..len]) catch |err| {
        if (err == error.ScriptCapacity or err == error.WriteCapacity) return .none;
        return .index_error_mismatch;
    };
    if (m.overlay.sprout_anchors[op.slot] == null) {
        m.overlay.sprout_anchors[op.slot] = .{ .len = len, .bytes = payload };
        m.overlay.live += 1;
        m.overlay.used += len;
    }
    const p_err = verify_state(store, &m.parent, false);
    if (p_err != .none) return p_err;
    return verify_state(store, &m.overlay, true);
}

fn exec_publish(store: *idx.Index, m: *Model, op: Op) shrink.FailureClass {
    if (m.state != .preparing) return .none;
    assert(store.state == .preparing);
    const tip: c.Hash = @splat(@truncate(op.value ^ 0x33));
    store.publish(tip);
    assert(store.state == .published);
    if (store.stamp.generation != m.prior_stamp.generation + 1) return .index_stamp_mismatch;
    if (!std.mem.eql(u8, &store.stamp.tip, &tip)) return .index_stamp_mismatch;
    m.stale_stamp = m.prior_stamp;
    m.undo_snap = m.parent;
    m.parent = m.overlay;
    m.state = .published;
    return verify_state(store, &m.parent, false);
}

fn exec_discard(store: *idx.Index, m: *Model) shrink.FailureClass {
    if (m.state != .preparing) return .none;
    assert(store.state == .preparing);
    store.discard();
    assert(store.state == .idle);
    if (!store.stamp.same(m.prior_stamp)) return .index_stamp_mismatch;
    m.state = .idle;
    return verify_state(store, &m.parent, false);
}

fn exec_undo(store: *idx.Index, m: *Model, use_stale: bool) shrink.FailureClass {
    if (m.state == .preparing) return .none;
    assert(store.state != .preparing);
    assert(store.state == .idle or store.state == .published);
    if (m.state != .published) {
        if (store.undo_last(store.stamp)) |_| {
            return .index_error_mismatch;
        } else |err| {
            return if (err == error.NoUndo) .none else .index_error_mismatch;
        }
    }
    if (use_stale and !m.stale_stamp.same(store.stamp)) {
        if (store.undo_last(m.stale_stamp)) |_| {
            return .index_error_mismatch;
        } else |err| {
            return if (err == error.WrongChild) .none else .index_error_mismatch;
        }
    }
    const published_stamp = store.stamp;
    store.undo_last(published_stamp) catch return .index_error_mismatch;
    if (store.stamp.generation != published_stamp.generation + 1) return .index_stamp_mismatch;
    if (!std.mem.eql(u8, &store.stamp.tip, &m.prior_stamp.tip)) return .index_stamp_mismatch;
    m.stale_stamp = published_stamp;
    m.parent = m.undo_snap;
    m.state = .idle;
    return verify_state(store, &m.parent, false);
}

pub fn generate(case_seed: u64) Program {
    var rng = Random{ .state = case_seed };
    var prog = Program{ .len = 16 + rng.below(max_ops - 16 + 1) };
    assert(prog.len >= 16 and prog.len <= max_ops);
    // Start with a valid begin so the schedule exercises overlay writes immediately.
    prog.ops[0] = .{ .kind = .begin_ok };
    var i: u32 = 1;
    while (i < prog.len) : (i += 1) {
        const roll = rng.below(100);
        const kind: OpKind = if (roll < 12)
            .begin_ok
        else if (roll < 16)
            .begin_stale
        else if (roll < 30)
            .insert_coin
        else if (roll < 42)
            .spend_coin
        else if (roll < 56)
            .mark_nullifier
        else if (roll < 66)
            .mark_anchor
        else if (roll < 78)
            .store_sprout_anchor
        else if (roll < 86)
            .publish
        else if (roll < 92)
            .discard
        else if (roll < 97)
            .undo_ok
        else
            .undo_stale;
        prog.ops[i] = .{
            .kind = kind,
            .slot = @intCast(rng.below(slots)),
            .tag_sel = @intCast(rng.below(4)),
            .payload_len = @intCast(rng.below(max_payload + 1)),
            .value = 1 + rng.below(50_000),
            .flag = rng.below(4) == 0,
        };
    }
    assert(i == prog.len);
    return prog;
}

test "multi-namespace index property model passes across seeded schedules" {
    var runner: Runner = .{ .mem = undefined };
    var s: u64 = 0;
    while (s < 32) : (s += 1) {
        const prog = generate(0x1000 + s);
        try std.testing.expectEqual(shrink.FailureClass.none, runner.eval(&prog));
    }
}

test "index property shrinker minimizes injected tag-7 bug without sliding classes" {
    var runner: Runner = .{ .mem = undefined, .fault = .corrupt_tag7_after_coin };
    var prog = generate(0x1234_5678);
    // Append a guaranteed trigger sequence at the end of a long noisy trace.
    const base: u32 = @min(prog.len, max_ops - 4);
    prog.len = base + 4;
    prog.ops[base + 0] = .{ .kind = .begin_ok };
    prog.ops[base + 1] = .{ .kind = .insert_coin, .slot = 0, .payload_len = 12, .value = 777 };
    prog.ops[base + 2] = .{ .kind = .mark_nullifier, .slot = 5, .tag_sel = 3, .value = 999 };
    prog.ops[base + 3] = .{ .kind = .publish, .value = 42 };
    try std.testing.expectEqual(shrink.FailureClass.injected_bug_a, runner.eval(&prog));

    const res = shrink.shrink(Program, Runner, &runner, &prog, .injected_bug_a, 256);
    try std.testing.expectEqual(shrink.FailureClass.injected_bug_a, res.class);
    // Must collapse 28 ops to exact 3 ops: begin_ok -> insert_coin(0, len=0) -> mark_nf(2, tag=3)!
    try std.testing.expectEqual(@as(u32, 3), res.minimized_steps);
    try std.testing.expectEqual(OpKind.begin_ok, prog.ops[0].kind);
    try std.testing.expectEqual(OpKind.insert_coin, prog.ops[1].kind);
    try std.testing.expectEqual(@as(u8, 0), prog.ops[1].slot);
    try std.testing.expectEqual(@as(u8, 0), prog.ops[1].payload_len);
    try std.testing.expectEqual(OpKind.mark_nullifier, prog.ops[2].kind);
    try std.testing.expectEqual(@as(u8, 2), prog.ops[2].slot);
    try std.testing.expectEqual(@as(u8, 3), prog.ops[2].tag_sel);
}
