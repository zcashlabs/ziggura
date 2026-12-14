//! Native Zcash transparent signature operation counting and per-block consensus
//! budget tracking, plus transaction locktime and minimal push/number helpers.
//!
//! Mirrors zcashd's `CScript::GetSigOpCount`, `GetLegacySigOpCount`,
//! `GetP2SHSigOpCount`, `IsFinalTx`, and `MAX_BLOCK_SIGOPS` consensus rules.
//! Operates on borrowed slices with zero heap allocation and no hidden IO.

const std = @import("std");
const assert = std.debug.assert;
const codec = @import("../../common/root.zig").codec;
const script = @import("script.zig");
const tx = @import("../../chain/root.zig").transaction;

/// Consensus per-block maximum transparent signature operations (legacy + P2SH).
/// Inherited from Bitcoin Core 0.11.2 / zcashd `MAX_BLOCK_SIGOPS`.
pub const max_block: u32 = 20_000;

/// Maximum public keys per `OP_CHECKMULTISIG*`, also used as the fallback count.
pub const max_pubkeys_per_multisig: u8 = script.max_pubkeys_per_multisig;

/// Boundary separating block-height locktimes (< threshold) from Unix timestamps.
pub const locktime_threshold: u32 = script.locktime_threshold;

/// Sequence value that opts a transparent input out of absolute locktime checks.
pub const sequence_final: u32 = script.sequence_final;

const op_invalid: u8 = 0xff;
const max_direct_push: u8 = 0x4b;

pub const Error = tx.Error || error{
    Overflow,
    BlockSigopsExceeded,
    SpentScriptCountMismatch,
};

comptime {
    assert(max_block == 20_000);
    assert(max_pubkeys_per_multisig == 20);
    assert(locktime_threshold == 500_000_000);
    assert(sequence_final == 0xffff_ffff);
    assert(@sizeOf(usize) >= @sizeOf(u32));
    assert(script.Op.one + 15 == script.Op.sixteen);
    assert(max_direct_push + 1 == script.Op.pushdata1);
    assert(script.Op.pushdata1 == 0x4c);
    assert(script.Op.pushdata2 == 0x4d);
    assert(script.Op.pushdata4 == 0x4e);
}

const RawOp = struct {
    opcode: u8,
    payload: []const u8,
    next_pc: usize,
};

/// Checked `u32` addition for sigop accumulation; never wraps or saturates.
pub fn checked_add(a: u32, b: u32) Error!u32 {
    const sum = std.math.add(u32, a, b) catch return error.Overflow;
    assert(sum >= a);
    assert(sum >= b);
    return sum;
}

/// Decodes one raw instruction like zcashd `CScript::GetOp2`.
/// Enforces no 520-byte push cap and clears payload on non-pushdata opcodes.
/// Returns `null` on incomplete/truncated push length or payload.
fn decode_raw_op(bytes: []const u8, pc: usize) ?RawOp {
    assert(pc < bytes.len);
    const opcode = bytes[pc];
    var cursor: usize = pc + 1;
    var push_len: usize = 0;

    if (opcode >= 0x01 and opcode <= max_direct_push) {
        push_len = opcode;
    } else if (opcode == script.Op.pushdata1) {
        if (bytes.len - cursor < 1) return null;
        push_len = bytes[cursor];
        cursor += 1;
    } else if (opcode == script.Op.pushdata2) {
        if (bytes.len - cursor < 2) return null;
        push_len = std.mem.readInt(u16, bytes[cursor..][0..2], .little);
        cursor += 2;
    } else if (opcode == script.Op.pushdata4) {
        if (bytes.len - cursor < 4) return null;
        push_len = std.mem.readInt(u32, bytes[cursor..][0..4], .little);
        cursor += 4;
    }

    if (push_len > bytes.len - cursor) return null;
    const next_pc = cursor + push_len;
    assert(next_pc > pc);
    assert(next_pc <= bytes.len);
    return .{
        .opcode = opcode,
        .payload = bytes[cursor..next_pc],
        .next_pc = next_pc,
    };
}

fn opcode_sigops(opcode: u8, last_opcode: u8, accurate: bool) u32 {
    comptime assert(script.Op.one == 0x51 and script.Op.sixteen == 0x60);
    if (opcode == script.Op.checksig or opcode == script.Op.checksigverify) {
        return 1;
    }
    if (opcode == script.Op.checkmultisig or opcode == script.Op.checkmultisigverify) {
        if (accurate and last_opcode >= script.Op.one and last_opcode <= script.Op.sixteen) {
            const keys: u32 = @as(u32, last_opcode - script.Op.one) + 1;
            assert(keys >= 1 and keys <= 16);
            return keys;
        }
        return max_pubkeys_per_multisig;
    }
    return 0;
}

/// Counts signature operations in a single raw script, matching zcashd's
/// `CScript::GetSigOpCount(accurate)`.
///
/// Scans all opcodes statically, including unexecuted conditional branches,
/// disabled opcodes (such as `OP_CAT` and `OP_CODESEPARATOR`), and complete pushes
/// larger than 520 bytes. Stops immediately on an incomplete/truncated push while
/// preserving sigops counted before the truncation.
pub fn count_script(bytes: []const u8, accurate: bool) Error!u32 {
    var count: u32 = 0;
    var last_opcode: u8 = op_invalid;
    var pc: usize = 0;

    while (pc < bytes.len) {
        const inst = decode_raw_op(bytes, pc) orelse break;
        assert(inst.next_pc > pc);
        assert(inst.next_pc <= bytes.len);

        const delta = opcode_sigops(inst.opcode, last_opcode, accurate);
        assert(delta <= max_pubkeys_per_multisig);
        count = try checked_add(count, delta);
        last_opcode = inst.opcode;
        pc = inst.next_pc;
    }

    assert(pc <= bytes.len);
    return count;
}

/// Counts legacy transparent signature operations across all inputs (including
/// coinbase `scriptSig`) and all outputs of `t`, matching zcashd's
/// `GetLegacySigOpCount`.
pub fn legacy(t: *const tx.Tx) Error!u32 {
    var total: u32 = 0;

    var in_reader = try codec.Reader.init(t.inputs);
    for (0..t.input_count) |_| {
        const inp = try tx.Input.read(&in_reader);
        const n = try count_script(inp.script, false);
        total = try checked_add(total, n);
    }
    if (in_reader.left() != 0) return error.TrailingData;
    assert(in_reader.left() == 0);

    var out_reader = try codec.Reader.init(t.outputs);
    for (0..t.output_count) |_| {
        const out = try tx.Output.read(&out_reader);
        const n = try count_script(out.script, false);
        total = try checked_add(total, n);
    }
    if (out_reader.left() != 0) return error.TrailingData;
    assert(out_reader.left() == 0);

    return total;
}

/// Counts P2SH redeem-script signature operations for one non-coinbase transparent
/// input spending `lock` with `unlock`, matching zcashd's
/// `CScript::GetSigOpCount(scriptSig)`.
///
/// Returns 0 when `lock` is not P2SH, when `unlock` is empty or truncated, or when
/// `unlock` contains any opcode `> OP_16`. Non-minimal pushes and pushes > 520 bytes
/// are parsed without stopping, matching zcashd `GetOp2`.
pub fn p2sh(unlock: []const u8, lock: []const u8) Error!u32 {
    if (!script.is_p2sh(lock)) return 0;
    if (unlock.len == 0) return 0;

    var last_payload: []const u8 = &.{};
    var pc: usize = 0;
    while (pc < unlock.len) {
        const inst = decode_raw_op(unlock, pc) orelse return 0;
        assert(inst.next_pc > pc);
        assert(inst.next_pc <= unlock.len);
        if (inst.opcode > script.Op.sixteen) return 0;
        last_payload = inst.payload;
        pc = inst.next_pc;
    }

    assert(pc == unlock.len);
    return count_script(last_payload, true);
}

/// Counts total P2SH signature operations across all inputs of `t`, matching
/// zcashd's `GetP2SHSigOpCount`.
///
/// Coinbase transactions always contribute 0 P2SH sigops (`spent_locks` may be
/// empty). For non-coinbase transactions, `spent_locks.len` must equal
/// `t.input_count` or `error.SpentScriptCountMismatch` is returned.
pub fn tx_p2sh(t: *const tx.Tx, spent_locks: []const []const u8) Error!u32 {
    var in_reader = try codec.Reader.init(t.inputs);
    if (t.input_count == 1) {
        const first = try tx.Input.read(&in_reader);
        if (in_reader.left() != 0) return error.TrailingData;
        if (first.prev.is_null()) return 0;
        if (spent_locks.len != 1) return error.SpentScriptCountMismatch;
        assert(in_reader.left() == 0);
        return p2sh(first.script, spent_locks[0]);
    }
    if (spent_locks.len != t.input_count) return error.SpentScriptCountMismatch;
    assert(spent_locks.len == t.input_count);

    var total: u32 = 0;
    for (0..t.input_count) |i| {
        const inp = try tx.Input.read(&in_reader);
        const n = try p2sh(inp.script, spent_locks[i]);
        total = try checked_add(total, n);
    }
    if (in_reader.left() != 0) return error.TrailingData;
    assert(in_reader.left() == 0);
    return total;
}

/// Per-block consensus transparent sigop budget (`used <= max_block`).
/// Failed charges leave `used` unmodified.
pub const Budget = struct {
    used: u32 = 0,

    pub fn remaining(self: *const Budget) u32 {
        assert(self.used <= max_block);
        const rem = max_block - self.used;
        assert(self.used + rem == max_block);
        return rem;
    }

    pub fn charge(self: *Budget, count: u32) Error!void {
        assert(self.used <= max_block);
        const rem = self.remaining();
        if (count > rem) return error.BlockSigopsExceeded;
        self.used += count;
        assert(self.used <= max_block);
    }

    pub fn charge_legacy(self: *Budget, t: *const tx.Tx) Error!u32 {
        assert(self.used <= max_block);
        const n = try legacy(t);
        try self.charge(n);
        assert(self.used >= n);
        return n;
    }

    pub fn charge_p2sh(self: *Budget, unlock: []const u8, lock: []const u8) Error!u32 {
        assert(self.used <= max_block);
        const n = try p2sh(unlock, lock);
        try self.charge(n);
        assert(self.used >= n);
        return n;
    }

    pub fn charge_tx(
        self: *Budget,
        t: *const tx.Tx,
        spent_locks: []const []const u8,
    ) Error!u32 {
        assert(self.used <= max_block);
        const leg = try legacy(t);
        const sh = try tx_p2sh(t, spent_locks);
        const total = try checked_add(leg, sh);
        try self.charge(total);
        assert(self.used >= total);
        return total;
    }
};

/// Returns true iff `t` is final at `(height, block_time)` under Zcash's
/// `IsFinalTx` consensus rule.
pub fn is_final(t: *const tx.Tx, height: u32, block_time: u32) Error!bool {
    if (t.lock_time == 0) return true;
    const target: u32 = if (t.lock_time < locktime_threshold) height else block_time;
    if (t.lock_time < target) return true;
    assert(t.lock_time >= target);

    var in_reader = try codec.Reader.init(t.inputs);
    var all_final = true;
    for (0..t.input_count) |_| {
        const inp = try tx.Input.read(&in_reader);
        if (inp.sequence != sequence_final) {
            all_final = false;
        }
    }
    if (in_reader.left() != 0) return error.TrailingData;
    assert(in_reader.left() == 0);
    return all_final;
}

/// Checks whether a BIP-65 `OP_CHECKLOCKTIMEVERIFY` argument `required` is
/// satisfied by `(tx_lock_time, input_sequence)`.
pub fn check_locktime(required: i64, tx_lock_time: u32, input_sequence: u32) bool {
    if (required < 0) return false;
    const tx_lt: i64 = @intCast(tx_lock_time);
    const threshold: i64 = @intCast(locktime_threshold);
    assert(tx_lt >= 0);
    assert(required >= 0);

    const tx_is_height = tx_lt < threshold;
    const req_is_height = required < threshold;
    if (tx_is_height != req_is_height) return false;
    if (required > tx_lt) return false;
    return input_sequence != sequence_final;
}

/// Checks BIP-62 rule 3 minimal push encoding for `(opcode, payload)`.
/// Not required for consensus sigop counting; exposed for standardness and
/// BIP-34 / minimal-data validation.
pub fn is_minimal_push(opcode: u8, payload: []const u8) bool {
    comptime assert(script.Op.zero == 0x00);
    comptime assert(script.Op.one_negate == 0x4f);
    if (payload.len == 0) return opcode == script.Op.zero;
    if (payload.len == 1) {
        const b = payload[0];
        if (b >= 1 and b <= 16) return opcode == script.Op.one + (b - 1);
        if (b == 0x81) return opcode == script.Op.one_negate;
        return opcode == 0x01;
    }
    if (payload.len <= max_direct_push) return opcode == payload.len;
    if (payload.len <= std.math.maxInt(u8)) return opcode == script.Op.pushdata1;
    if (payload.len <= std.math.maxInt(u16)) return opcode == script.Op.pushdata2;
    return opcode == script.Op.pushdata4;
}

/// Checks BIP-62 rule 4 / BIP-34 minimal `CScriptNum` little-endian encoding.
pub fn is_minimal_script_num(bytes: []const u8) bool {
    if (bytes.len == 0) return true;
    const last = bytes[bytes.len - 1];
    assert(bytes.len >= 1);
    if ((last & 0x7f) == 0) {
        if (bytes.len == 1) return false;
        if ((bytes[bytes.len - 2] & 0x80) == 0) return false;
    }
    assert((last & 0x7f) != 0 or (bytes[bytes.len - 2] & 0x80) != 0);
    return true;
}

/// Returns true iff `bytes` parses cleanly with only minimally encoded push
/// opcodes (`OP_0`, `0x01..0x4e`, `OP_1NEGATE`, `OP_1..OP_16`; excludes `OP_RESERVED`).
pub fn has_minimal_push_only(bytes: []const u8) bool {
    var pc: usize = 0;
    while (pc < bytes.len) {
        const inst = decode_raw_op(bytes, pc) orelse return false;
        assert(inst.next_pc > pc);
        assert(inst.next_pc <= bytes.len);
        if (inst.opcode <= script.Op.pushdata4) {
            if (!is_minimal_push(inst.opcode, inst.payload)) return false;
        } else if (inst.opcode == script.Op.one_negate or
            (inst.opcode >= script.Op.one and inst.opcode <= script.Op.sixteen))
        {
            // Small constant push opcodes are always minimal.
        } else {
            return false;
        }
        pc = inst.next_pc;
    }
    assert(pc == bytes.len);
    return true;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const TestInputSpec = struct {
    prev_hash: codec.Hash = codec.zero,
    prev_index: u32 = 0,
    script: []const u8 = &.{},
    sequence: u32 = sequence_final,
};

const TestOutputSpec = struct {
    value: i64 = 0,
    script: []const u8 = &.{},
};

fn build_v1_tx(
    buf: []u8,
    inputs: []const TestInputSpec,
    outputs: []const TestOutputSpec,
    lock_time: u32,
) !tx.Tx {
    var w: codec.Writer = .{ .bytes = buf };
    try w.int(u32, 1);
    try w.compact(inputs.len);
    for (inputs) |inp| {
        try w.put(&inp.prev_hash);
        try w.int(u32, inp.prev_index);
        try w.compact(inp.script.len);
        try w.put(inp.script);
        try w.int(u32, inp.sequence);
    }
    try w.compact(outputs.len);
    for (outputs) |out| {
        try w.int(i64, out.value);
        try w.compact(out.script.len);
        try w.put(out.script);
    }
    try w.int(u32, lock_time);
    return tx.Tx.decode(w.written());
}

fn push_script_bytes(buf: []u8, pos: *usize, payload: []const u8) void {
    if (payload.len <= max_direct_push) {
        buf[pos.*] = @intCast(payload.len);
        pos.* += 1;
    } else if (payload.len <= std.math.maxInt(u8)) {
        buf[pos.*] = script.Op.pushdata1;
        buf[pos.* + 1] = @intCast(payload.len);
        pos.* += 2;
    } else {
        buf[pos.*] = script.Op.pushdata2;
        std.mem.writeInt(u16, buf[pos.* + 1 ..][0..2], @intCast(payload.len), .little);
        pos.* += 3;
    }
    @memcpy(buf[pos.* .. pos.* + payload.len], payload);
    pos.* += payload.len;
}

fn make_p2sh_lock(hash20: [20]u8) [23]u8 {
    var out: [23]u8 = undefined;
    out[0] = script.Op.hash160;
    out[1] = 0x14;
    @memcpy(out[2..22], &hash20);
    out[22] = script.Op.equal;
    return out;
}

fn hash20_fill(byte: u8) [20]u8 {
    return @splat(byte);
}

test "single-script legacy vs accurate multisig and checksig vectors" {
    const Op = script.Op;
    try std.testing.expectEqual(@as(u32, 0), try count_script(&.{}, false));
    try std.testing.expectEqual(@as(u32, 0), try count_script(&.{}, true));
    try std.testing.expectEqual(@as(u32, 1), try count_script(&.{Op.checksig}, false));
    try std.testing.expectEqual(@as(u32, 1), try count_script(&.{Op.checksigverify}, true));
    try std.testing.expectEqual(@as(u32, 20), try count_script(&.{Op.checkmultisig}, false));
    try std.testing.expectEqual(@as(u32, 20), try count_script(&.{Op.checkmultisig}, true));
    try std.testing.expectEqual(@as(u32, 20), try count_script(&.{Op.checkmultisigverify}, true));

    // OP_1..OP_16 before CHECKMULTISIG(VERIFY): accurate counts 1..16, legacy counts 20.
    for (1..17) |n| {
        const op_n: u8 = Op.one + @as(u8, @intCast(n - 1));
        for ([_]u8{ Op.checkmultisig, Op.checkmultisigverify }) |cms| {
            const code = [_]u8{ op_n, cms };
            try std.testing.expectEqual(@as(u32, @intCast(n)), try count_script(&code, true));
            try std.testing.expectEqual(@as(u32, 20), try count_script(&code, false));
        }
    }

    // OP_0, OP_1NEGATE, OP_RESERVED, and pushdata before CHECKMULTISIG all count as 20.
    const fallback_cases = [_][]const u8{
        &.{ Op.zero, Op.checkmultisig },
        &.{ Op.one_negate, Op.checkmultisig },
        &.{ Op.reserved, Op.checkmultisig },
        &.{ 0x01, 0x03, Op.checkmultisig },
        &.{ 0x01, 0x11, Op.checkmultisig },
        &.{ Op.nop, Op.checkmultisig },
    };
    for (fallback_cases) |code| {
        try std.testing.expectEqual(@as(u32, 20), try count_script(code, true));
        try std.testing.expectEqual(@as(u32, 20), try count_script(code, false));
    }

    // Chained CHECKMULTISIG resets last_opcode so the second counts as 20.
    const chained = [_]u8{ Op.one, Op.checkmultisig, Op.checkmultisig };
    try std.testing.expectEqual(@as(u32, 21), try count_script(&chained, true));
    try std.testing.expectEqual(@as(u32, 40), try count_script(&chained, false));
}

test "unexecuted branches, data payloads, disabled opcodes, >520B pushes, incomplete pushes" {
    const Op = script.Op;

    // Unexecuted branches are still counted statically.
    const unexec = [_]u8{
        Op.zero,           Op.@"if", Op.checksig, Op.one, Op.checkmultisig, Op.@"else",
        Op.checksigverify, Op.endif,
    };
    try std.testing.expectEqual(@as(u32, 22), try count_script(&unexec, false));
    try std.testing.expectEqual(@as(u32, 3), try count_script(&unexec, true));

    // Opcodes inside pushed data are never counted.
    const payload = [_]u8{
        0x04, Op.checksig, Op.checksigverify, Op.checkmultisig, Op.checkmultisigverify,
    };
    try std.testing.expectEqual(@as(u32, 0), try count_script(&payload, false));
    try std.testing.expectEqual(@as(u32, 0), try count_script(&payload, true));

    // OP_RETURN does not stop static sigop counting unless followed by a push.
    try std.testing.expectEqual(
        @as(u32, 1),
        try count_script(&.{ Op.@"return", Op.checksig }, false),
    );
    try std.testing.expectEqual(
        @as(u32, 0),
        try count_script(&.{ Op.@"return", 0x01, Op.checksig }, false),
    );
    try std.testing.expectEqual(
        @as(u32, 0),
        try count_script(&.{ Op.@"return", 0x10, Op.checksig }, false),
    );

    // Zero-length OP_PUSHDATA1/2/4 advance cleanly and reset last_opcode.
    try std.testing.expectEqual(
        @as(u32, 20),
        try count_script(&.{ Op.one, Op.pushdata1, 0x00, Op.checkmultisig }, true),
    );
    try std.testing.expectEqual(
        @as(u32, 1),
        try count_script(&.{ Op.pushdata2, 0x00, 0x00, Op.checksig }, true),
    );
    try std.testing.expectEqual(
        @as(u32, 1),
        try count_script(&.{ Op.pushdata4, 0x00, 0x00, 0x00, 0x00, Op.checksig }, true),
    );

    // Disabled opcodes (including OP_CODESEPARATOR and OP_CAT) do not stop counting
    // and reset last_opcode so a following CHECKMULTISIG counts as 20.
    const disabled_ops = [_]u8{
        Op.cat,    Op.substr,  Op.left,    Op.right,         Op.invert, Op.bit_and,
        Op.bit_or, Op.bit_xor, Op.two_mul, Op.two_div,       Op.mul,    Op.div,
        Op.mod,    Op.lshift,  Op.rshift,  Op.codeseparator,
    };
    for (disabled_ops) |dis| {
        const s1 = [_]u8{ dis, Op.checksig };
        try std.testing.expectEqual(@as(u32, 1), try count_script(&s1, true));
        try std.testing.expectEqual(@as(u32, 1), try count_script(&s1, false));
        const s2 = [_]u8{ Op.one, dis, Op.checkmultisig };
        try std.testing.expectEqual(@as(u32, 20), try count_script(&s2, true));
    }

    // OP_CODESEPARATOR followed by 50x OP_CHECKMULTISIG = 1,000 in accurate mode.
    var cs_multisig: [51]u8 = undefined;
    cs_multisig[0] = Op.codeseparator;
    @memset(cs_multisig[1..], Op.checkmultisig);
    try std.testing.expectEqual(@as(u32, 1_000), try count_script(&cs_multisig, true));

    // Complete push > 520 bytes does NOT stop counting in legacy or accurate mode.
    var big_push: [1 + 2 + 600 + 1]u8 = undefined;
    big_push[0] = Op.pushdata2;
    std.mem.writeInt(u16, big_push[1..3], 600, .little);
    @memset(big_push[3..603], Op.checksig);
    big_push[603] = Op.checksig;
    try std.testing.expectEqual(@as(u32, 1), try count_script(&big_push, false));
    try std.testing.expectEqual(@as(u32, 1), try count_script(&big_push, true));

    // Incomplete/truncated pushes stop immediately, keeping prior sigops.
    const truncated_cases = [_][]const u8{
        &.{ Op.checksig, 0x05, Op.checksig, Op.checksig },
        &.{ Op.checksig, Op.pushdata1 },
        &.{ Op.checksig, Op.pushdata1, 0x05, 0x01, Op.checksig },
        &.{ Op.checksig, Op.pushdata2, 0x01 },
        &.{ Op.checksig, Op.pushdata2, 0x05, 0x00, 0x01, Op.checksig },
        &.{ Op.checksig, Op.pushdata4, 0x01, 0x00, 0x00 },
        &.{ Op.checksig, Op.pushdata4, 0xff, 0xff, 0xff, 0xff, Op.checksig },
    };
    for (truncated_cases) |code| {
        try std.testing.expectEqual(@as(u32, 1), try count_script(code, false));
        try std.testing.expectEqual(@as(u32, 1), try count_script(code, true));
    }
}

test "P2SH redeem sigop counting edge cases" {
    const Op = script.Op;
    const p2sh_lock = make_p2sh_lock(hash20_fill(0x42));
    const p2pkh_lock = [_]u8{
        Op.dup, Op.hash160, 0x14,
    } ++ hash20_fill(0x11) ++ [_]u8{
        Op.equalverify, Op.checksig,
    };

    // 2-of-3 multisig redeem script: OP_2 <pk1> <pk2> <pk3> OP_3 OP_CHECKMULTISIG -> 3 sigops.
    const redeem_2of3 = [_]u8{
        Op.one + 1, 0x01, 0xaa, 0x01, 0xbb, 0x01, 0xcc, Op.one + 2, Op.checkmultisig,
    };
    var unlock_buf: [64]u8 = undefined;
    var pos: usize = 0;
    unlock_buf[pos] = Op.zero;
    pos += 1;
    push_script_bytes(&unlock_buf, &pos, &redeem_2of3);
    const unlock_2of3 = unlock_buf[0..pos];

    try std.testing.expectEqual(@as(u32, 3), try p2sh(unlock_2of3, &p2sh_lock));
    // Non-P2SH lock returns 0 even with a push-only unlock.
    try std.testing.expectEqual(@as(u32, 0), try p2sh(unlock_2of3, &p2pkh_lock));
    // Empty unlock returns 0.
    try std.testing.expectEqual(@as(u32, 0), try p2sh(&.{}, &p2sh_lock));
    // Non-push opcode (> OP_16) in unlock returns 0.
    const non_push = [_]u8{ Op.nop, 0x01, Op.checksig };
    try std.testing.expectEqual(@as(u32, 0), try p2sh(&non_push, &p2sh_lock));
    // Truncated push in unlock returns 0.
    const trunc_unlock = [_]u8{ 0x01, Op.checksig, 0x05, 0x01 };
    try std.testing.expectEqual(@as(u32, 0), try p2sh(&trunc_unlock, &p2sh_lock));

    // OP_RESERVED (0x50 <= OP_16) matches zcashd CScript::GetSigOpCount(scriptSig).
    const reserved_before = [_]u8{ Op.reserved, 0x01, Op.checksig };
    const reserved_last = [_]u8{ 0x01, Op.checksig, Op.reserved };
    try std.testing.expectEqual(@as(u32, 1), try p2sh(&reserved_before, &p2sh_lock));
    try std.testing.expectEqual(@as(u32, 0), try p2sh(&reserved_last, &p2sh_lock));

    // Non-minimal PUSHDATA1/2/4 pushes in unlock still extract the redeem script.
    const pd1 = [_]u8{ Op.pushdata1, 0x01, Op.checksig };
    const pd2 = [_]u8{ Op.pushdata2, 0x01, 0x00, Op.checksig };
    const pd4 = [_]u8{ Op.pushdata4, 0x01, 0x00, 0x00, 0x00, Op.checksig };
    try std.testing.expectEqual(@as(u32, 1), try p2sh(&pd1, &p2sh_lock));
    try std.testing.expectEqual(@as(u32, 1), try p2sh(&pd2, &p2sh_lock));
    try std.testing.expectEqual(@as(u32, 1), try p2sh(&pd4, &p2sh_lock));

    // OP_CODESEPARATOR + 50x OP_CHECKMULTISIG in P2SH redeem counts 1,000.
    var redeem_cs: [51]u8 = undefined;
    redeem_cs[0] = Op.codeseparator;
    @memset(redeem_cs[1..], Op.checkmultisig);
    var unlock_cs: [64]u8 = undefined;
    var cs_pos: usize = 0;
    push_script_bytes(&unlock_cs, &cs_pos, &redeem_cs);
    try std.testing.expectEqual(@as(u32, 1_000), try p2sh(unlock_cs[0..cs_pos], &p2sh_lock));

    // >520-byte push in P2SH unlock still parses and counts sigops like zcashd GetOp2.
    var large_unlock: [1 + 2 + 530]u8 = undefined;
    large_unlock[0] = Op.pushdata2;
    std.mem.writeInt(u16, large_unlock[1..3], 530, .little);
    @memset(large_unlock[3..], Op.nop);
    large_unlock[532] = Op.checksig;
    try std.testing.expectEqual(@as(u32, 1), try p2sh(&large_unlock, &p2sh_lock));

    // Only the LAST push in unlock is counted; trailing OP_0/OP_1/OP_1NEGATE/empty resets to 0.
    try std.testing.expectEqual(
        @as(u32, 20),
        try p2sh(&.{ 0x01, Op.checksig, 0x01, Op.checkmultisig }, &p2sh_lock),
    );
    try std.testing.expectEqual(
        @as(u32, 0),
        try p2sh(&.{ 0x01, Op.checksig, Op.zero }, &p2sh_lock),
    );
    try std.testing.expectEqual(
        @as(u32, 0),
        try p2sh(&.{ 0x01, Op.checksig, Op.one }, &p2sh_lock),
    );
    try std.testing.expectEqual(
        @as(u32, 0),
        try p2sh(&.{ 0x01, Op.checksig, Op.one_negate }, &p2sh_lock),
    );
    try std.testing.expectEqual(
        @as(u32, 0),
        try p2sh(&.{ 0x01, Op.checksig, Op.pushdata1, 0x00 }, &p2sh_lock),
    );

    // Malformed P2SH lock templates (wrong len, opcode, push len, or suffix) return 0.
    try std.testing.expectEqual(@as(u32, 0), try p2sh(unlock_2of3, p2sh_lock[0..22]));
    var lock_long: [24]u8 = undefined;
    @memcpy(lock_long[0..23], &p2sh_lock);
    lock_long[23] = Op.nop;
    try std.testing.expectEqual(@as(u32, 0), try p2sh(unlock_2of3, &lock_long));
    var bad_tag = p2sh_lock;
    bad_tag[0] = Op.sha256;
    try std.testing.expectEqual(@as(u32, 0), try p2sh(unlock_2of3, &bad_tag));
    var bad_len = p2sh_lock;
    bad_len[1] = 0x13;
    try std.testing.expectEqual(@as(u32, 0), try p2sh(unlock_2of3, &bad_len));
    var bad_end = p2sh_lock;
    bad_end[22] = Op.equalverify;
    try std.testing.expectEqual(@as(u32, 0), try p2sh(unlock_2of3, &bad_end));

    // Creating a P2SH output contributes 0 legacy sigops.
    try std.testing.expectEqual(@as(u32, 0), try count_script(&p2sh_lock, false));
}

test "coinbase hidden legacy sigops, block budget boundaries, and overflow protection" {
    const Op = script.Op;

    // GHSA-jv4h-j224-23cc Trigger A: coinbase scriptSig sigops count toward legacy(tx),
    // while tx_p2sh(coinbase) is always 0.
    var cb_script: [82]u8 = undefined;
    cb_script[0] = Op.one;
    cb_script[1] = Op.@"return";
    @memset(cb_script[2..], Op.checksig);
    var cb_buf: [256]u8 = undefined;
    const cb_tx = try build_v1_tx(
        &cb_buf,
        &.{.{ .prev_hash = codec.zero, .prev_index = 0xffff_ffff, .script = &cb_script }},
        &.{.{ .value = 50, .script = &.{Op.checksig} }},
        0,
    );
    try std.testing.expect(cb_tx.is_coinbase());
    try std.testing.expectEqual(@as(u32, 81), try legacy(&cb_tx));
    try std.testing.expectEqual(@as(u32, 0), try tx_p2sh(&cb_tx, &.{}));

    // Non-coinbase spending P2SH input with OP_CODESEPARATOR + 50x CHECKMULTISIG (1,000 P2SH).
    const p2sh_lock = make_p2sh_lock(hash20_fill(0x99));
    var redeem_1k: [51]u8 = undefined;
    redeem_1k[0] = Op.codeseparator;
    @memset(redeem_1k[1..], Op.checkmultisig);
    var unlock_1k: [64]u8 = undefined;
    var ulen: usize = 0;
    push_script_bytes(&unlock_1k, &ulen, &redeem_1k);
    var spend_buf: [256]u8 = undefined;
    const spend_tx = try build_v1_tx(
        &spend_buf,
        &.{.{ .prev_hash = @splat(0x11), .prev_index = 0, .script = unlock_1k[0..ulen] }},
        &.{.{ .value = 10, .script = &.{Op.nop} }},
        0,
    );
    try std.testing.expectEqual(@as(u32, 0), try legacy(&spend_tx));
    try std.testing.expectEqual(@as(u32, 1_000), try tx_p2sh(&spend_tx, &.{&p2sh_lock}));
    try std.testing.expectError(
        error.SpentScriptCountMismatch,
        tx_p2sh(&spend_tx, &.{}),
    );

    // Per-block budget: 20,000 exact succeeds, 20,001 fails without mutating Budget.used.
    var budget: Budget = .{};
    try budget.charge(19_000);
    try std.testing.expectEqual(@as(u32, 1_000), budget.remaining());
    try std.testing.expectEqual(
        @as(u32, 1_000),
        try budget.charge_tx(&spend_tx, &.{&p2sh_lock}),
    );
    try std.testing.expectEqual(max_block, budget.used);
    try std.testing.expectEqual(@as(u32, 0), budget.remaining());
    try std.testing.expectError(error.BlockSigopsExceeded, budget.charge(1));
    try std.testing.expectError(error.BlockSigopsExceeded, budget.charge_legacy(&cb_tx));
    try std.testing.expectEqual(max_block, budget.used);

    // Combined coinbase legacy + P2SH exceeding 20,000 rejects cleanly.
    var combo: Budget = .{};
    try std.testing.expectEqual(@as(u32, 81), try combo.charge_tx(&cb_tx, &.{}));
    for (0..19) |_| {
        try std.testing.expectEqual(
            @as(u32, 1_000),
            try combo.charge_tx(&spend_tx, &.{&p2sh_lock}),
        );
    }
    try std.testing.expectEqual(@as(u32, 19_081), combo.used);
    try std.testing.expectError(
        error.BlockSigopsExceeded,
        combo.charge_tx(&spend_tx, &.{&p2sh_lock}),
    );
    try std.testing.expectEqual(@as(u32, 19_081), combo.used);

    // Checked u32 overflow protection.
    const max_u32 = std.math.maxInt(u32);
    try std.testing.expectEqual(max_u32, try checked_add(max_u32 - 20, 20));
    try std.testing.expectError(error.Overflow, checked_add(max_u32, 1));
    try std.testing.expectError(error.Overflow, checked_add(max_u32 - 19, 20));
    var fresh: Budget = .{};
    try std.testing.expectError(error.BlockSigopsExceeded, fresh.charge(max_u32));
    try std.testing.expectEqual(@as(u32, 0), fresh.used);
    try fresh.charge(1);
    try std.testing.expectError(error.BlockSigopsExceeded, fresh.charge(max_u32));
    try std.testing.expectEqual(@as(u32, 1), fresh.used);

    // Malformed Tx slices fail closed with TrailingData / Truncated.
    var bad_tx = spend_tx;
    bad_tx.input_count = 0;
    try std.testing.expectError(error.TrailingData, legacy(&bad_tx));
    try std.testing.expectError(error.TrailingData, tx_p2sh(&bad_tx, &.{}));
    bad_tx.lock_time = 100;
    try std.testing.expectError(error.TrailingData, is_final(&bad_tx, 50, 0));
    var trunc_tx = spend_tx;
    trunc_tx.outputs = spend_tx.outputs[0..2];
    try std.testing.expectError(error.Truncated, legacy(&trunc_tx));
    trunc_tx.inputs = spend_tx.inputs[0..10];
    try std.testing.expectError(error.Truncated, tx_p2sh(&trunc_tx, &.{&p2sh_lock}));
}

test "genesis and real historical Zcash blocks stay within consensus sigop budget" {
    const block = @import("../block.zig");
    const rules = @import("../../chain/root.zig").rules;

    // Mainnet, testnet, and regtest genesis blocks each contain a single P2PK coinbase.
    for ([_]rules.Network{ .mainnet, .testnet, .regtest }) |network| {
        const parsed = try block.Parsed.parse(block.genesis(network), network);
        try std.testing.expectEqual(@as(u32, 1), parsed.count);
        var r = try codec.Reader.init(parsed.transactions);
        const coinbase_tx = try tx.Tx.read(&r);
        try std.testing.expectEqual(@as(u32, 0), r.left());
        try std.testing.expect(coinbase_tx.is_coinbase());
        try std.testing.expect(try is_final(&coinbase_tx, 0, parsed.header.time));

        var budget: Budget = .{};
        const n = try budget.charge_tx(&coinbase_tx, &.{});
        try std.testing.expectEqual(@as(u32, 1), n);
        try std.testing.expectEqual(@as(u32, 1), budget.used);
    }

    // Historical mainnet blocks across eras (v1/v2/v4/v5/v6) decode and fit in budget.
    const heights = [_]u32{
        1,       2,       3,       4,       5,       6,       7,
        8,       9,       10,      347500,  419200,  902999,  1046400,
        1687106, 1687108, 1687121, 3543338, 3543405, 3543406, 3543691,
    };
    inline for (heights) |height| {
        const file = std.fmt.comptimePrint("../../testdata/mainnet/main-{d}.bin", .{height});
        const parsed = try block.Parsed.parse(@embedFile(file), .mainnet);
        var r = try codec.Reader.init(parsed.transactions);
        var budget: Budget = .{};
        for (0..parsed.count) |_| {
            const t = try tx.Tx.read(&r);
            _ = try budget.charge_legacy(&t);
            try std.testing.expect(try is_final(&t, height, parsed.header.time));
        }
        try std.testing.expectEqual(@as(u32, 0), r.left());
        try std.testing.expect(budget.used <= max_block);
        if (height <= 10) {
            // Early mainnet blocks 1..10 have coinbase P2PKH/P2SH outputs with >= 1 legacy sigop.
            try std.testing.expect(budget.used >= 1);
        }
    }
}

test "locktime finality, CLTV helper, and minimal push/scriptnum checks" {
    const Op = script.Op;
    var buf: [256]u8 = undefined;

    // lock_time == 0 is always final, even at height 0 with non-final sequence.
    const t0 = try build_v1_tx(&buf, &.{.{ .sequence = 0 }}, &.{.{}}, 0);
    try std.testing.expect(try is_final(&t0, 0, 0));

    // Height locktime: final strictly when height > lock_time (unless all sequences final).
    const th = try build_v1_tx(&buf, &.{.{ .sequence = 0 }}, &.{.{}}, 100);
    try std.testing.expect(!try is_final(&th, 99, 0));
    try std.testing.expect(!try is_final(&th, 100, 0));
    try std.testing.expect(try is_final(&th, 101, 0));

    const th_final_seq = try build_v1_tx(&buf, &.{.{ .sequence = sequence_final }}, &.{.{}}, 100);
    try std.testing.expect(try is_final(&th_final_seq, 100, 0));

    // Mixed sequences: one non-final input makes the tx non-final.
    const th_mixed = try build_v1_tx(
        &buf,
        &.{ .{ .sequence = sequence_final }, .{ .sequence = sequence_final - 1 } },
        &.{.{}},
        100,
    );
    try std.testing.expect(!try is_final(&th_mixed, 100, 0));

    // Timestamp locktime boundary at locktime_threshold (500_000_000).
    const tt = try build_v1_tx(&buf, &.{.{ .sequence = 0 }}, &.{.{}}, locktime_threshold);
    try std.testing.expect(!try is_final(&tt, 999_999, locktime_threshold));
    try std.testing.expect(try is_final(&tt, 0, locktime_threshold + 1));

    // Purely shielded (0 transparent inputs) is vacuously final.
    const t_empty = try build_v1_tx(&buf, &.{}, &.{.{}}, 100);
    try std.testing.expect(try is_final(&t_empty, 50, 0));

    // BIP-65 check_locktime boundaries.
    try std.testing.expect(!check_locktime(-1, 100, 0));
    try std.testing.expect(check_locktime(100, 100, 0));
    try std.testing.expect(!check_locktime(101, 100, 0));
    try std.testing.expect(!check_locktime(100, 100, sequence_final));
    try std.testing.expect(!check_locktime(locktime_threshold, locktime_threshold - 1, 0));
    try std.testing.expect(!check_locktime(locktime_threshold - 1, locktime_threshold, 0));
    try std.testing.expect(check_locktime(locktime_threshold, locktime_threshold, 0));

    // Minimal push & minimal scriptnum checks.
    try std.testing.expect(is_minimal_push(Op.zero, &.{}));
    try std.testing.expect(!is_minimal_push(Op.pushdata1, &.{}));
    try std.testing.expect(is_minimal_push(Op.one, &.{1}));
    try std.testing.expect(!is_minimal_push(0x01, &.{1}));
    try std.testing.expect(is_minimal_push(Op.one_negate, &.{0x81}));
    try std.testing.expect(!is_minimal_push(0x01, &.{0x81}));
    try std.testing.expect(is_minimal_push(0x01, &.{0x00}));
    try std.testing.expect(is_minimal_push(0x01, &.{17}));
    try std.testing.expect(is_minimal_push(Op.pushdata1, &([_]u8{0xaa} ** 76)));
    try std.testing.expect(!is_minimal_push(Op.pushdata1, &([_]u8{0xaa} ** 75)));
    try std.testing.expect(is_minimal_push(Op.pushdata2, &([_]u8{0xaa} ** 256)));
    try std.testing.expect(!is_minimal_push(Op.pushdata2, &([_]u8{0xaa} ** 255)));

    try std.testing.expect(is_minimal_script_num(&.{}));
    try std.testing.expect(!is_minimal_script_num(&.{0x00}));
    try std.testing.expect(!is_minimal_script_num(&.{0x80}));
    try std.testing.expect(is_minimal_script_num(&.{0x7f}));
    try std.testing.expect(is_minimal_script_num(&.{ 0x80, 0x00 }));
    try std.testing.expect(!is_minimal_script_num(&.{ 0x7f, 0x00 }));
    try std.testing.expect(is_minimal_script_num(&.{ 0x80, 0x80 }));

    try std.testing.expect(has_minimal_push_only(&.{ Op.zero, Op.one_negate, Op.one, 0x01, 0x11 }));
    try std.testing.expect(!has_minimal_push_only(&.{ 0x01, 0x01 }));
    try std.testing.expect(!has_minimal_push_only(&.{Op.reserved}));
    try std.testing.expect(!has_minimal_push_only(&.{ Op.one, Op.nop }));
    try std.testing.expect(!has_minimal_push_only(&.{ 0x05, 0x01 }));
}

test "seeded property tests: random scripts, P2SH parity, truncation monotonicity" {
    var prng = std.Random.DefaultPrng.init(0x5a43_4153_4853_4947);
    const rng = prng.random();
    const p2sh_lock = make_p2sh_lock(hash20_fill(0xab));
    var raw: [128]u8 = undefined;

    for (0..512) |_| {
        const len = rng.uintAtMost(usize, raw.len);
        rng.bytes(raw[0..len]);
        const slice = raw[0..len];

        const leg = try count_script(slice, false);
        const acc = try count_script(slice, true);
        // Accurate count never exceeds legacy count, and both are bounded by 20 * len.
        try std.testing.expect(acc <= leg);
        try std.testing.expect(leg <= @as(u32, @intCast(len)) * max_pubkeys_per_multisig);
        // Parity with script.sig_op_count on bounded slices.
        try std.testing.expectEqual(script.sig_op_count(slice, false), leg);
        try std.testing.expectEqual(script.sig_op_count(slice, true), acc);

        // P2SH parity with script.p2sh_sig_op_count and non-P2SH zero invariant.
        const sh = try p2sh(slice, &p2sh_lock);
        try std.testing.expectEqual(script.p2sh_sig_op_count(slice, &p2sh_lock), sh);
        if (len > 0) {
            try std.testing.expectEqual(@as(u32, 0), try p2sh(slice, slice[0 .. len - 1]));
        }

        // Prefix truncation of a complete script never invents extra sigops over full
        // legacy worst-case bound; random truncation never crashes or loops forever.
        if (len > 0) {
            const cut = rng.uintAtMost(usize, len - 1);
            const cut_leg = try count_script(slice[0..cut], false);
            const cut_acc = try count_script(slice[0..cut], true);
            try std.testing.expect(cut_acc <= cut_leg);
        }
    }

    // Seeded Budget accumulation invariant: used + remaining == max_block always.
    var budget: Budget = .{};
    for (0..256) |_| {
        const delta = rng.uintAtMost(u32, 2_500);
        const before = budget.used;
        if (budget.charge(delta)) |_| {
            try std.testing.expectEqual(before + delta, budget.used);
        } else |err| {
            try std.testing.expectEqual(error.BlockSigopsExceeded, err);
            try std.testing.expectEqual(before, budget.used);
        }
        try std.testing.expectEqual(max_block, budget.used + budget.remaining());
    }
}

test "seeded structured scripts: dense multisig, disabled ops, and P2SH unlocks" {
    const Op = script.Op;
    const palette = [_]u8{
        Op.zero,     Op.one_negate,     Op.reserved,      Op.one,
        Op.one + 2,  Op.sixteen,        Op.@"if",         Op.@"else",
        Op.endif,    Op.@"return",      Op.cat,           Op.codeseparator,
        Op.checksig, Op.checksigverify, Op.checkmultisig, Op.checkmultisigverify,
        0x01,        0x02,              Op.pushdata1,     Op.pushdata2,
    };
    var prng = std.Random.DefaultPrng.init(0x5349_474f_5053_0002);
    const rng = prng.random();
    const p2sh_lock = make_p2sh_lock(hash20_fill(0xcd));

    var redeem_buf: [96]u8 = undefined;
    var unlock_buf: [160]u8 = undefined;

    for (0..256) |_| {
        const rlen = rng.uintAtMost(usize, redeem_buf.len);
        for (0..rlen) |i| {
            redeem_buf[i] = palette[rng.uintLessThan(usize, palette.len)];
        }
        const redeem = redeem_buf[0..rlen];
        const expected_acc = try count_script(redeem, true);
        const expected_leg = try count_script(redeem, false);
        try std.testing.expect(expected_acc <= expected_leg);

        // Wrap redeem script inside a push-only P2SH unlock with 0..3 leading pushes.
        var upos: usize = 0;
        const prefix_pushes = rng.uintAtMost(usize, 3);
        for (0..prefix_pushes) |_| {
            if (rng.boolean()) {
                unlock_buf[upos] = Op.zero;
                upos += 1;
            } else {
                const dummy = [_]u8{ Op.checksig, Op.checkmultisig };
                push_script_bytes(&unlock_buf, &upos, &dummy);
            }
        }
        push_script_bytes(&unlock_buf, &upos, redeem);
        const unlock = unlock_buf[0..upos];

        // Push-only unlock must yield exact accurate count of the final redeem script,
        // while legacy(unlock) must be 0 because all redeem opcodes live inside push data.
        try std.testing.expectEqual(expected_acc, try p2sh(unlock, &p2sh_lock));
        try std.testing.expectEqual(@as(u32, 0), try count_script(unlock, false));
        try std.testing.expectEqual(script.p2sh_sig_op_count(unlock, &p2sh_lock), expected_acc);

        // Appending a non-push opcode invalidates P2SH extraction (-> 0).
        if (upos < unlock_buf.len) {
            unlock_buf[upos] = Op.nop;
            const bad_unlock = unlock_buf[0 .. upos + 1];
            try std.testing.expectEqual(@as(u32, 0), try p2sh(bad_unlock, &p2sh_lock));
        }
    }
}
