//! Minimal cycle-free block-boundary adapter bridging v1..v6 `transaction.Tx` and NU8
//! v7 `v7.View` transactions for `block.zig` structural inspection and
//! `storage/transactions/lookup.zig`.
//!
//! Kept isolated from `pools.zig`, `index.zig`, `block.zig`, and `ledger.zig` to avoid
//! circular module/error-set dependencies (`pools.zig -> block.zig`), while sharing the
//! exact zero-copy `transaction.Tx` projection, NU8 rules, and ZIP 273 PQ structural
//! sigop counting with `state/v7/bridge.zig`.
//!
//! Protocol specifications and provenance:
//! - Zcash Protocol Specification §7.1, §7.1.2 (MIT license).
//! - Draft ZIP 248 (v7 Transaction Format & Block Auth Commitment), ZIP 280 (NU8),
//!   ZIP 273 (PQ Transparent Input Script Structure & Sigop Count), ZIP 244 (Auth Tree).
//! - PQ input script scanning and opcode counting cross-checked against `zcash_script`
//!   (`../common/crates/zcash_script/src/pq.rs`, MIT OR Apache-2.0).
//!
//! Guarantees: zero heap allocation, zero recursion, zero hidden I/O, explicit error sets,
//! fail-closed validation on non-NU8 or malformed PQ input scripts.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const digest = @import("../chain/root.zig").digest;
const rules = @import("../chain/root.zig").rules;
const script = @import("transparent/script.zig");
const sigops = @import("transparent/sigops.zig");
const bonsai = @import("../crypto/root.zig").bonsai;
const v7 = @import("../chain/root.zig").v7;

const Op = script.Op;

pub const Error = v7.Error || tx.Error || rules.Error || sigops.Error || error{
    PqInputScriptInvalid,
};

comptime {
    assert(v7.tx_version == 7);
    assert(bonsai.max_input_script_bytes == v7.max_pq_input_script);
    assert(bonsai.max_argument_bytes == 7_812);
    assert(bonsai.max_body_bytes == 10_000);
    assert(bonsai.max_input_checks == 20);
    assert(script.max_stack_depth == 1_000);
    assert(script.max_element_size == 520);
}

/// Projects layout-identical v7 bundle slices zero-copy onto `transaction.Tx` for
/// `rules.Budget`, `pools.Trees.add`, and `orchard_auth.statement`. Leaves `inputs` and
/// shielded `.auth` empty so v1..v6 code cannot misread v7 encodings.
pub fn project_v7_to_tx(view: *const v7.View) tx.Tx {
    assert(view.version == v7.tx_version);
    assert(view.transparent.output_value <= @as(u64, @intCast(c.max_money)));
    var out: tx.Tx = .{
        .raw = view.raw,
        .header = view.header,
        .version = view.version,
        .branch = view.branch,
        .lock_time = view.lock_time,
        .expiry = view.expiry,
        .input_count = 0,
        .inputs = &.{},
        .output_count = view.transparent.output_count,
        .outputs = view.transparent.outputs,
        .output_value = @intCast(view.transparent.output_value),
    };
    if (view.sapling.present) {
        out.sapling = .{
            .spends = view.sapling.spends,
            .outputs = view.sapling.outputs,
            .spend_count = view.sapling.spend_count,
            .output_count = view.sapling.output_count,
            .balance = view.deltas.sapling,
            .anchor = view.sapling.anchor,
            .auth = &.{},
        };
    }
    if (view.orchard.present) {
        out.orchard = project_v7_actions(&view.orchard, view.deltas.orchard);
    }
    if (view.ironwood.present) {
        out.ironwood = project_v7_actions(&view.ironwood, view.deltas.ironwood);
    }
    assert(out.joinsplits.len == 0);
    assert(out.sapling.auth.len == 0);
    return out;
}

fn project_v7_actions(a: *const v7.Actions, balance: i64) tx.Actions {
    assert(a.present);
    assert(a.count > 0);
    return .{
        .items = a.items,
        .count = a.count,
        .flags = a.flags,
        .balance = balance,
        .anchor = a.anchor,
        .proof = a.proof,
        .auth = &.{},
    };
}

/// Counts legacy transparent sigops over a v7 transaction's legacy `scriptSig`s and
/// legacy `scriptPubKey`s. PQ inputs and outputs are excluded per ZIP 273.
pub fn v7_legacy_sigops(view: *const v7.View) Error!u32 {
    assert(view.version == v7.tx_version);
    var total: u32 = 0;
    var in_auth = try c.Reader.init(view.transparent.legacy_auth_raw);
    for (0..view.transparent.input_count) |_| {
        const auth = try v7.read_input_auth(&in_auth);
        const n = try sigops.count_script(auth.script_sig, false);
        total = try sigops.checked_add(total, n);
    }
    if (in_auth.left() != 0) return error.PayloadLength;

    var out_reader = try c.Reader.init(view.transparent.outputs);
    for (0..view.transparent.output_count) |_| {
        const out = try tx.Output.read(&out_reader);
        const n = try sigops.count_script(out.script, false);
        total = try sigops.checked_add(total, n);
    }
    if (out_reader.left() != 0) return error.TrailingData;
    assert(out_reader.left() == 0);
    return total;
}

/// Validates structural ZIP 273 push-only minimal encoding on every PQ input script of
/// `view` and returns the sum of their ZIP 273 PQ sigops (`min(body_checks, check_budget)`).
pub fn v7_pq_sigops(view: *const v7.View) Error!u32 {
    assert(view.version == v7.tx_version);
    if (view.transparent.pq_input_count == 0) {
        assert(view.transparent.pq_auth_raw.len == 0);
        return 0;
    }
    var total: u32 = 0;
    var pq_auth = try c.Reader.init(view.transparent.pq_auth_raw);
    for (0..view.transparent.pq_input_count) |_| {
        const auth = try v7.read_input_auth(&pq_auth);
        if (!auth.sighash.is_v0) return error.SighashInfo;
        const n = try pq_input_sigops(auth.script_sig);
        total = try sigops.checked_add(total, n);
    }
    if (pq_auth.left() != 0) return error.PayloadLength;
    assert(pq_auth.left() == 0);
    return total;
}

/// Validates ZIP 273 structural push-only minimal encoding for one PQ `input_script`
/// and returns its ZIP 273 sigop count `min(count_pq_checks(body), check_budget(L))`.
pub fn pq_input_sigops(input_script: []const u8) Error!u32 {
    if (input_script.len > bonsai.max_input_script_bytes) return error.PqInputScriptSize;
    const body = try scan_pq_body(input_script);
    const body_checks = count_pq_body_checks(body);
    const budget = bonsai.check_budget(@intCast(input_script.len));
    const count = @min(body_checks, budget);
    assert(count <= bonsai.max_input_checks);
    assert(count <= body_checks);
    return count;
}

fn scan_pq_body(input_script: []const u8) Error![]const u8 {
    assert(input_script.len <= bonsai.max_input_script_bytes);
    var rest = input_script;
    var pushes: u32 = 0;
    var last_payload: ?[]const u8 = null;
    while (rest.len > 0) {
        if (pushes == script.max_stack_depth) return error.PqInputScriptInvalid;
        const item = try read_minimal_pq_push(rest);
        if (item.rest.len > 0 and item.len > bonsai.max_argument_bytes) {
            return error.PqInputScriptInvalid;
        }
        last_payload = item.payload;
        rest = item.rest;
        pushes += 1;
    }
    const body = last_payload orelse return error.PqInputScriptInvalid;
    if (body.len > bonsai.max_body_bytes) return error.PqInputScriptInvalid;
    assert(pushes >= 1 and pushes <= script.max_stack_depth);
    return body;
}

const PqPush = struct {
    payload: []const u8,
    len: u32,
    rest: []const u8,
};

const small_push_table = [17]u8{
    0x81, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
};

fn read_minimal_pq_push(bytes: []const u8) Error!PqPush {
    assert(bytes.len > 0);
    const op = bytes[0];
    var rest = bytes[1..];
    if (op == Op.zero) return .{ .payload = &.{}, .len = 0, .rest = rest };
    if (op == Op.one_negate) {
        return .{ .payload = small_push_table[0..1], .len = 1, .rest = rest };
    }
    if (op >= Op.one and op <= Op.sixteen) {
        const slot: usize = op - Op.one + 1;
        return .{ .payload = small_push_table[slot .. slot + 1], .len = 1, .rest = rest };
    }
    if (op < 0x01 or op > Op.pushdata4) return error.PqInputScriptInvalid;
    const len = try read_push_len(op, &rest);
    if (len > bonsai.max_input_script_bytes or rest.len < len) return error.PqInputScriptInvalid;
    const payload = rest[0..len];
    if (!is_minimal_pq_push(op, payload)) return error.PqInputScriptInvalid;
    assert(payload.len == len);
    return .{ .payload = payload, .len = len, .rest = rest[len..] };
}

fn read_push_len(op: u8, rest: *[]const u8) Error!u32 {
    assert(op >= 0x01 and op <= Op.pushdata4);
    if (op <= 0x4b) {
        assert(op >= 1);
        return op;
    }
    if (op == Op.pushdata1) {
        if (rest.len < 1) return error.PqInputScriptInvalid;
        const n: u32 = rest.*[0];
        rest.* = rest.*[1..];
        return n;
    }
    if (op == Op.pushdata2) {
        if (rest.len < 2) return error.PqInputScriptInvalid;
        const n: u32 = std.mem.readInt(u16, rest.*[0..2], .little);
        rest.* = rest.*[2..];
        return n;
    }
    assert(op == Op.pushdata4);
    if (rest.len < 4) return error.PqInputScriptInvalid;
    const n = std.mem.readInt(u32, rest.*[0..4], .little);
    rest.* = rest.*[4..];
    return n;
}

fn is_minimal_pq_push(op: u8, payload: []const u8) bool {
    assert(op >= 0x01 and op <= Op.pushdata4);
    assert(payload.len <= bonsai.max_input_script_bytes);
    return switch (op) {
        Op.pushdata1 => payload.len >= 0x4c,
        Op.pushdata2 => payload.len >= 0x100,
        Op.pushdata4 => payload.len >= 0x10000,
        else => blk: {
            if (payload.len == 1) {
                const b = payload[0];
                if (b == 0x81 or (b >= 1 and b <= 16)) break :blk false;
            }
            break :blk true;
        },
    };
}

fn count_pq_body_checks(body: []const u8) u32 {
    assert(body.len <= bonsai.max_body_bytes);
    const limit: u32 = @intCast(body.len);
    var pc: u32 = 0;
    var count: u32 = 0;
    while (pc < limit) {
        const op = body[pc];
        var cursor: u32 = pc + 1;
        var push_len: u32 = 0;
        if (op >= 0x01 and op <= 0x4b) {
            push_len = op;
        } else if (op == Op.pushdata1) {
            if (limit - cursor < 1) break;
            push_len = body[cursor];
            cursor += 1;
        } else if (op == Op.pushdata2) {
            if (limit - cursor < 2) break;
            push_len = std.mem.readInt(u16, body[cursor..][0..2], .little);
            cursor += 2;
        } else if (op == Op.pushdata4) {
            if (limit - cursor < 4) break;
            push_len = std.mem.readInt(u32, body[cursor..][0..4], .little);
            cursor += 4;
        }
        if (push_len > script.max_element_size or push_len > limit - cursor) break;
        if (op == bonsai.op_checkpqsig or
            op == bonsai.op_checkpqsigverify or
            op == bonsai.op_checkpqsigadd)
        {
            count += 1;
        }
        pc = cursor + push_len;
    }
    assert(pc <= limit);
    return count;
}

/// Validated NU8 v7 transaction view at the block-parsing / lookup boundary (cycle-free).
pub const V7BlockTx = struct {
    view: v7.View,
    standard: tx.Tx,
    tx_ids: digest.Ids,

    pub fn from_view(view: v7.View) Error!V7BlockTx {
        if (view.version != v7.tx_version) return error.Version;
        if (view.header.len != v7.header_len) return error.Truncated;
        try v7.check_nu8(&view);
        const computed = try v7.ids(&view);
        const standard = project_v7_to_tx(&view);
        assert(standard.version == v7.tx_version);
        assert(standard.input_count == 0);
        return .{
            .view = view,
            .standard = standard,
            .tx_ids = .{ .txid = computed.txid, .auth = computed.auth },
        };
    }

    pub fn read(r: *c.Reader) Error!V7BlockTx {
        const start = r.pos;
        errdefer r.pos = start;
        const view = try v7.read(r);
        const out = try from_view(view);
        assert(r.pos - start == out.view.raw.len);
        assert(out.view.version == v7.tx_version);
        return out;
    }

    pub fn decode(bytes: []const u8) Error!V7BlockTx {
        if (bytes.len > c.max_block) return error.Limit;
        var r = try c.Reader.init(bytes);
        const out = try read(&r);
        if (r.left() != 0) return error.TrailingData;
        assert(out.view.raw.len == bytes.len);
        assert(out.standard.raw.len == bytes.len);
        return out;
    }

    pub fn check_context(
        self: *const V7BlockTx,
        active: rules.Epoch,
        height: u32,
        block_time: u32,
        first: bool,
    ) Error!void {
        assert(self.view.version == v7.tx_version);
        if (!active.permits(v7.tx_version)) return error.Version;
        if (self.view.branch != active.branch()) return error.Branch;
        try v7.check_block_context(&self.view, height, block_time, first);
        assert(first == self.view.is_coinbase());
    }

    pub fn structural_sigops(self: *const V7BlockTx) Error!u32 {
        assert(self.view.version == v7.tx_version);
        const legacy = try v7_legacy_sigops(&self.view);
        const pq = try v7_pq_sigops(&self.view);
        const sum = try sigops.checked_add(legacy, pq);
        assert(sum >= legacy);
        return sum;
    }
};

/// Version-neutral transaction union (`v1..v6` legacy or NU8 `v7`) for `block.zig` and
/// `storage/transactions/lookup.zig`, convertible zero-copy to/from `v7_bridge.LedgerTx`.
pub const BlockTx = union(enum) {
    legacy: tx.Tx,
    v7: V7BlockTx,

    pub fn read(r: *c.Reader) Error!BlockTx {
        const start = r.pos;
        errdefer r.pos = start;
        if (v7.is_v7_prefix(r)) {
            const item = try V7BlockTx.read(r);
            assert(r.pos - start == item.view.raw.len);
            return .{ .v7 = item };
        }
        const item = try tx.Tx.read(r);
        assert(r.pos - start == item.raw.len);
        return .{ .legacy = item };
    }

    /// Reads one transaction under `active` epoch rules: rejects v7 prefix immediately
    /// with `error.Version` when `!active.permits(7)`.
    pub fn read_for_epoch(r: *c.Reader, active: rules.Epoch) Error!BlockTx {
        const start = r.pos;
        errdefer r.pos = start;
        if (v7.is_v7_prefix(r)) {
            if (!active.permits(v7.tx_version)) return error.Version;
            const item = try V7BlockTx.read(r);
            assert(r.pos - start == item.view.raw.len);
            return .{ .v7 = item };
        }
        const item = try tx.Tx.read(r);
        assert(r.pos - start == item.raw.len);
        return .{ .legacy = item };
    }

    pub fn raw_bytes(self: *const BlockTx) []const u8 {
        const bytes = switch (self.*) {
            .legacy => |*l| l.raw,
            .v7 => |*v| v.view.raw,
        };
        assert(bytes.len >= 10);
        assert(bytes.len <= c.max_block);
        return bytes;
    }

    pub fn is_v7(self: *const BlockTx) bool {
        const flag = self.* == .v7;
        assert(flag == (self.standard_tx().version == v7.tx_version));
        return flag;
    }

    pub fn standard_tx(self: *const BlockTx) *const tx.Tx {
        const out = switch (self.*) {
            .legacy => |*l| l,
            .v7 => |*v| &v.standard,
        };
        assert(out.version >= 1 and out.version <= v7.tx_version);
        assert(out.raw.len == self.raw_bytes().len);
        return out;
    }

    pub fn ids(self: *const BlockTx) digest.Ids {
        const out = switch (self.*) {
            .legacy => |*l| digest.ids(l),
            .v7 => |*v| v.tx_ids,
        };
        assert(out.txid.len == 32);
        assert(out.auth.len == 32);
        return out;
    }

    pub fn check_context(
        self: *const BlockTx,
        active: rules.Epoch,
        height: u32,
        block_time: u32,
        first: bool,
    ) Error!void {
        assert(self.standard_tx().version >= 1);
        switch (self.*) {
            .legacy => |*l| try rules.transaction_rules(l, active, height, block_time, first),
            .v7 => |*v| try v.check_context(active, height, block_time, first),
        }
        assert(self.raw_bytes().len <= c.max_block);
    }

    pub fn charge_shielded_budget(
        self: *const BlockTx,
        budget: *rules.Budget,
        active: rules.Epoch,
    ) Error!void {
        const before = budget.sapling + budget.orchard + budget.ironwood;
        try budget.charge(self.standard_tx(), active);
        assert(budget.sapling + budget.orchard + budget.ironwood >= before);
    }

    pub fn charge_structural_sigops(self: *const BlockTx, budget: *sigops.Budget) Error!u32 {
        assert(budget.used <= sigops.max_block);
        const count = switch (self.*) {
            .legacy => |*l| try sigops.legacy(l),
            .v7 => |*v| try v.structural_sigops(),
        };
        try budget.charge(count);
        assert(budget.used >= count);
        return count;
    }

    pub fn total_input_count(self: *const BlockTx) u32 {
        const n = switch (self.*) {
            .legacy => |*l| l.input_count,
            .v7 => |*v| v.view.transparent.input_count + v.view.transparent.pq_input_count,
        };
        assert(n >= self.pq_input_count());
        assert(n <= v7.max_input_count * 2);
        return n;
    }

    pub fn total_output_count(self: *const BlockTx) u32 {
        const n = switch (self.*) {
            .legacy => |*l| l.output_count,
            .v7 => |*v| v.view.transparent.output_count + v.view.transparent.pq_output_count,
        };
        assert(n >= self.pq_output_count());
        assert(n <= c.max_block / 9);
        return n;
    }

    pub fn pq_input_count(self: *const BlockTx) u32 {
        const n: u32 = switch (self.*) {
            .legacy => 0,
            .v7 => |*v| v.view.transparent.pq_input_count,
        };
        assert(n <= v7.max_input_count);
        assert(self.is_v7() or n == 0);
        return n;
    }

    pub fn pq_output_count(self: *const BlockTx) u32 {
        const n: u32 = switch (self.*) {
            .legacy => 0,
            .v7 => |*v| v.view.transparent.pq_output_count,
        };
        assert(n <= c.max_block / 42);
        assert(self.is_v7() or n == 0);
        return n;
    }

    pub fn has_sapling(self: *const BlockTx) bool {
        const s = &self.standard_tx().sapling;
        const flag = s.spend_count + s.output_count > 0;
        assert(!flag or (s.spends.len + s.outputs.len > 0));
        return flag;
    }

    pub fn has_orchard(self: *const BlockTx) bool {
        const o = &self.standard_tx().orchard;
        const flag = o.count != 0;
        assert(!flag or o.items.len > 0);
        return flag;
    }

    pub fn has_ironwood(self: *const BlockTx) bool {
        const iw = &self.standard_tx().ironwood;
        const flag = iw.count != 0;
        assert(!flag or iw.items.len > 0);
        return flag;
    }
};
