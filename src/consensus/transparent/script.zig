//! Native Zcash transparent Script VM.
//!
//! Evaluates classic transparent scripts (unlock, lock, and P2SH redeem scripts)
//! with fixed caller-provided memory, explicit consensus bounds, and an external
//! signature verification callback for transaction sighash binding.

const std = @import("std");
const assert = std.debug.assert;
const transparent_crypto = @import("../../crypto/root.zig").secp256k1;

const Sha1 = std.crypto.hash.Sha1;
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Consensus script limits inherited from Bitcoin Core 0.11.2 / Zcash.
pub const max_script_size: u32 = 10_000;
pub const max_element_size: u32 = 520;
pub const max_stack_depth: u32 = 1_000;
pub const max_ops_per_script: u32 = 201;
pub const max_pubkeys_per_multisig: u8 = 20;
pub const locktime_threshold: u32 = 500_000_000;
pub const sequence_final: u32 = std.math.maxInt(u32);

const max_num_size_default: u8 = 4;
const max_num_size_locktime: u8 = 5;
const pool_capacity: u16 = @intCast(max_stack_depth * 2);
const sighash_all: u8 = 0x01;
const secp256k1_order: u256 =
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
const secp256k1_half_order: u256 =
    0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

/// Script opcode byte constants.
pub const Op = struct {
    pub const zero: u8 = 0x00;
    pub const pushdata1: u8 = 0x4c;
    pub const pushdata2: u8 = 0x4d;
    pub const pushdata4: u8 = 0x4e;
    pub const one_negate: u8 = 0x4f;
    pub const reserved: u8 = 0x50;
    pub const one: u8 = 0x51;
    pub const sixteen: u8 = 0x60;

    pub const nop: u8 = 0x61;
    pub const ver: u8 = 0x62;
    pub const @"if": u8 = 0x63;
    pub const notif: u8 = 0x64;
    pub const verif: u8 = 0x65;
    pub const vernotif: u8 = 0x66;
    pub const @"else": u8 = 0x67;
    pub const endif: u8 = 0x68;
    pub const verify_op: u8 = 0x69;
    pub const @"return": u8 = 0x6a;

    pub const toaltstack: u8 = 0x6b;
    pub const fromaltstack: u8 = 0x6c;
    pub const two_drop: u8 = 0x6d;
    pub const two_dup: u8 = 0x6e;
    pub const three_dup: u8 = 0x6f;
    pub const two_over: u8 = 0x70;
    pub const two_rot: u8 = 0x71;
    pub const two_swap: u8 = 0x72;
    pub const ifdup: u8 = 0x73;
    pub const depth: u8 = 0x74;
    pub const drop: u8 = 0x75;
    pub const dup: u8 = 0x76;
    pub const nip: u8 = 0x77;
    pub const over: u8 = 0x78;
    pub const pick: u8 = 0x79;
    pub const roll: u8 = 0x7a;
    pub const rot: u8 = 0x7b;
    pub const swap: u8 = 0x7c;
    pub const tuck: u8 = 0x7d;

    pub const cat: u8 = 0x7e;
    pub const substr: u8 = 0x7f;
    pub const left: u8 = 0x80;
    pub const right: u8 = 0x81;
    pub const size: u8 = 0x82;

    pub const invert: u8 = 0x83;
    pub const bit_and: u8 = 0x84;
    pub const bit_or: u8 = 0x85;
    pub const bit_xor: u8 = 0x86;
    pub const equal: u8 = 0x87;
    pub const equalverify: u8 = 0x88;
    pub const reserved1: u8 = 0x89;
    pub const reserved2: u8 = 0x8a;

    pub const one_add: u8 = 0x8b;
    pub const one_sub: u8 = 0x8c;
    pub const two_mul: u8 = 0x8d;
    pub const two_div: u8 = 0x8e;
    pub const negate: u8 = 0x8f;
    pub const abs: u8 = 0x90;
    pub const not: u8 = 0x91;
    pub const zero_not_equal: u8 = 0x92;
    pub const add: u8 = 0x93;
    pub const sub: u8 = 0x94;
    pub const mul: u8 = 0x95;
    pub const div: u8 = 0x96;
    pub const mod: u8 = 0x97;
    pub const lshift: u8 = 0x98;
    pub const rshift: u8 = 0x99;
    pub const booland: u8 = 0x9a;
    pub const boolor: u8 = 0x9b;
    pub const numequal: u8 = 0x9c;
    pub const numequalverify: u8 = 0x9d;
    pub const numnotequal: u8 = 0x9e;
    pub const lessthan: u8 = 0x9f;
    pub const greaterthan: u8 = 0xa0;
    pub const lessthanorequal: u8 = 0xa1;
    pub const greaterthanorequal: u8 = 0xa2;
    pub const min: u8 = 0xa3;
    pub const max: u8 = 0xa4;
    pub const within: u8 = 0xa5;

    pub const ripemd160: u8 = 0xa6;
    pub const sha1: u8 = 0xa7;
    pub const sha256: u8 = 0xa8;
    pub const hash160: u8 = 0xa9;
    pub const hash256: u8 = 0xaa;
    pub const codeseparator: u8 = 0xab;
    pub const checksig: u8 = 0xac;
    pub const checksigverify: u8 = 0xad;
    pub const checkmultisig: u8 = 0xae;
    pub const checkmultisigverify: u8 = 0xaf;

    pub const nop1: u8 = 0xb0;
    pub const checklocktimeverify: u8 = 0xb1;
    pub const nop3: u8 = 0xb2;
    pub const nop10: u8 = 0xb9;
};

pub const Error = error{
    EvalFalse,
    ScriptSizeExceeded,
    PushSizeExceeded,
    OpCountExceeded,
    StackSizeExceeded,
    SigPushOnly,
    DisabledOpcode,
    BadOpcode,
    UnbalancedConditional,
    InvalidStackOperation,
    VerifyFailed,
    OpReturn,
    ScriptNumOverflow,
    MinimalData,
    NegativeLockTime,
    UnsatisfiedLockTime,
    PubKeyCount,
    SigCount,
    SigNullDummy,
    SigDer,
    SigHighS,
    SigHashType,
    SigHashNotAll,
    PubKeyType,
    DiscourageUpgradableNops,
    CleanStack,
};

/// External transaction signature verification callback.
/// Receives the full signature bytes including the final sighash type byte,
/// the raw public key bytes, and the active script_code (lock or P2SH redeem script).
pub const Checker = struct {
    ctx: *const anyopaque,
    verify: *const fn (
        ctx: *const anyopaque,
        signature: []const u8,
        pubkey: []const u8,
        script_code: []const u8,
    ) bool,
};

/// Non-consensus standardness / mempool policy flags. All default to false.
pub const Policy = struct {
    strict_encoding: bool = false,
    low_s: bool = false,
    null_dummy: bool = false,
    sig_push_only: bool = false,
    minimal_data: bool = false,
    discourage_upgradable_nops: bool = false,
    clean_stack: bool = false,
};

/// Verification options with safe Zcash consensus defaults (BIP-16, BIP-65, BIP-66 active).
/// Policy rules are kept distinct under `policy`.
pub const Options = struct {
    tx_lock_time: u32 = 0,
    input_sequence: u32 = sequence_final,
    verify_p2sh: bool = true,
    verify_checklocktimeverify: bool = true,
    verify_dersig: bool = true,
    /// ZIP-248 v7 sighash variant 0 rule: every nonempty signature must end with SIGHASH_ALL.
    sighash_all_only: bool = false,
    policy: Policy = .{},
};

const StackItem = struct {
    len: u16,
    data: [max_element_size]u8,
};

const DecodedInstruction = struct {
    opcode: u8,
    payload: []const u8,
    next_pc: u32,
};

/// Reusable fixed-size VM scratch space (<= 2 MiB) allocated once by the caller.
pub const Workspace = struct {
    pool: [pool_capacity]StackItem,
    stack: [max_stack_depth]u16,
    alt_stack: [max_stack_depth]u16,
    p2sh_stack: [max_stack_depth]u16,
    free_slots: [pool_capacity]u16,
    redeem_buf: [max_element_size]u8,
    cond_stack: [max_ops_per_script]bool,
    stack_len: u16,
    alt_len: u16,
    p2sh_len: u16,
    free_len: u16,
    cond_len: u16,
    cond_false_count: u16,
    op_count: u16,

    /// Initializes or resets workspace state in-place for a fresh verification.
    pub fn reset(self: *Workspace) void {
        self.stack_len = 0;
        self.alt_len = 0;
        self.p2sh_len = 0;
        self.free_len = pool_capacity;
        self.cond_len = 0;
        self.cond_false_count = 0;
        self.op_count = 0;
        var slot: u16 = 0;
        while (slot < pool_capacity) : (slot += 1) {
            self.free_slots[slot] = slot;
        }
        self.assert_invariants();
        assert(self.free_len == pool_capacity);
    }

    fn assert_invariants(self: *const Workspace) void {
        const live_active: u32 = @as(u32, self.stack_len) + @as(u32, self.alt_len);
        const total_slots: u32 = live_active + @as(u32, self.p2sh_len) + @as(u32, self.free_len);
        assert(live_active <= max_stack_depth);
        assert(self.p2sh_len <= max_stack_depth);
        assert(total_slots == pool_capacity);
        assert(self.cond_false_count <= self.cond_len);
        assert(self.cond_len <= max_ops_per_script);
        assert(self.op_count <= max_ops_per_script);
    }

    fn alloc_slot(self: *Workspace, bytes: []const u8) u16 {
        assert(bytes.len <= max_element_size);
        assert(self.free_len > 0);
        self.free_len -= 1;
        const slot_idx = self.free_slots[self.free_len];
        assert(slot_idx < pool_capacity);
        self.pool[slot_idx].len = @intCast(bytes.len);
        if (bytes.len > 0) {
            @memcpy(self.pool[slot_idx].data[0..bytes.len], bytes);
        }
        return slot_idx;
    }

    fn free_slot(self: *Workspace, slot_idx: u16) void {
        assert(slot_idx < pool_capacity);
        assert(self.free_len < pool_capacity);
        self.pool[slot_idx].len = 0;
        self.free_slots[self.free_len] = slot_idx;
        self.free_len += 1;
    }

    fn slot_bytes(self: *const Workspace, slot_idx: u16) []const u8 {
        assert(slot_idx < pool_capacity);
        const item = &self.pool[slot_idx];
        assert(item.len <= max_element_size);
        return item.data[0..item.len];
    }

    fn check_push_capacity(self: *const Workspace, add_count: u16) Error!void {
        self.assert_invariants();
        assert(add_count > 0);
        const active: u32 = @as(u32, self.stack_len) + @as(u32, self.alt_len);
        if (active + @as(u32, add_count) > max_stack_depth) {
            return error.StackSizeExceeded;
        }
        assert(self.free_len >= add_count);
    }

    fn push_bytes(self: *Workspace, bytes: []const u8) Error!void {
        assert(bytes.len <= max_element_size);
        try self.check_push_capacity(1);
        const before = self.stack_len;
        const slot_idx = self.alloc_slot(bytes);
        self.stack[self.stack_len] = slot_idx;
        self.stack_len += 1;
        assert(self.stack_len == before + 1);
        self.assert_invariants();
    }

    fn push_bool(self: *Workspace, value: bool) Error!void {
        assert(self.stack_len <= max_stack_depth);
        const encoded: []const u8 = if (value) &[_]u8{1} else &[_]u8{};
        try self.push_bytes(encoded);
        assert(self.stack_len >= 1);
    }

    fn push_num(self: *Workspace, value: i64) Error!void {
        assert(value != std.math.minInt(i64));
        var buf: [9]u8 = undefined;
        const len = serialize_script_num(value, &buf);
        assert(len <= buf.len);
        try self.push_bytes(buf[0..len]);
    }

    fn replace_top_bytes(self: *Workspace, bytes: []const u8) void {
        assert(self.stack_len >= 1);
        assert(bytes.len <= max_element_size);
        const slot_idx = self.stack[self.stack_len - 1];
        assert(slot_idx < pool_capacity);
        self.pool[slot_idx].len = @intCast(bytes.len);
        if (bytes.len > 0) {
            @memcpy(self.pool[slot_idx].data[0..bytes.len], bytes);
        }
        self.assert_invariants();
    }

    fn drop_top(self: *Workspace) Error!void {
        if (self.stack_len == 0) return error.InvalidStackOperation;
        const before = self.stack_len;
        self.stack_len -= 1;
        self.free_slot(self.stack[self.stack_len]);
        assert(self.stack_len + 1 == before);
        self.assert_invariants();
    }

    fn peek_depth(self: *const Workspace, depth: u16) Error![]const u8 {
        self.assert_invariants();
        if (depth >= self.stack_len) return error.InvalidStackOperation;
        const idx = self.stack_len - 1 - depth;
        const slice = self.slot_bytes(self.stack[idx]);
        assert(slice.len <= max_element_size);
        return slice;
    }

    fn dup_depth(self: *Workspace, depth: u16) Error!void {
        if (depth >= self.stack_len) return error.InvalidStackOperation;
        try self.check_push_capacity(1);
        const idx = self.stack_len - 1 - depth;
        const src_slot = self.stack[idx];
        const src_bytes = self.slot_bytes(src_slot);
        const dst_slot = self.alloc_slot(src_bytes);
        self.stack[self.stack_len] = dst_slot;
        self.stack_len += 1;
        assert(self.stack_len <= max_stack_depth);
        self.assert_invariants();
    }

    fn clear_alt_stack(self: *Workspace) void {
        const before_free = self.free_len;
        const cleared = self.alt_len;
        while (self.alt_len > 0) {
            self.alt_len -= 1;
            self.free_slot(self.alt_stack[self.alt_len]);
        }
        assert(self.alt_len == 0);
        assert(self.free_len == before_free + cleared);
        self.assert_invariants();
    }

    fn clear_main_stack(self: *Workspace) void {
        const before_free = self.free_len;
        const cleared = self.stack_len;
        while (self.stack_len > 0) {
            self.stack_len -= 1;
            self.free_slot(self.stack[self.stack_len]);
        }
        assert(self.stack_len == 0);
        assert(self.free_len == before_free + cleared);
        self.assert_invariants();
    }

    fn snapshot_main_to_p2sh(self: *Workspace) void {
        assert(self.p2sh_len == 0);
        assert(self.alt_len == 0);
        assert(self.stack_len <= max_stack_depth);
        var idx: u16 = 0;
        while (idx < self.stack_len) : (idx += 1) {
            const bytes = self.slot_bytes(self.stack[idx]);
            self.p2sh_stack[idx] = self.alloc_slot(bytes);
        }
        self.p2sh_len = self.stack_len;
        assert(self.p2sh_len == self.stack_len);
        self.assert_invariants();
    }

    fn restore_p2sh_to_main(self: *Workspace) void {
        assert(self.alt_len == 0);
        self.clear_main_stack();
        const count = self.p2sh_len;
        if (count > 0) {
            @memcpy(self.stack[0..count], self.p2sh_stack[0..count]);
        }
        self.stack_len = count;
        self.p2sh_len = 0;
        assert(self.stack_len == count);
        assert(self.p2sh_len == 0);
        self.assert_invariants();
    }

    fn should_exec(self: *const Workspace) bool {
        assert(self.cond_false_count <= self.cond_len);
        assert(self.cond_len <= max_ops_per_script);
        return self.cond_false_count == 0;
    }

    fn push_cond(self: *Workspace, value: bool) void {
        assert(self.cond_len < max_ops_per_script);
        self.cond_stack[self.cond_len] = value;
        self.cond_len += 1;
        if (!value) self.cond_false_count += 1;
        assert(self.cond_false_count <= self.cond_len);
    }

    fn flip_cond(self: *Workspace) Error!void {
        if (self.cond_len == 0) return error.UnbalancedConditional;
        const top_idx = self.cond_len - 1;
        const prev = self.cond_stack[top_idx];
        self.cond_stack[top_idx] = !prev;
        if (prev) {
            self.cond_false_count += 1;
        } else {
            assert(self.cond_false_count > 0);
            self.cond_false_count -= 1;
        }
        assert(self.cond_false_count <= self.cond_len);
    }

    fn pop_cond(self: *Workspace) Error!void {
        if (self.cond_len == 0) return error.UnbalancedConditional;
        self.cond_len -= 1;
        if (!self.cond_stack[self.cond_len]) {
            assert(self.cond_false_count > 0);
            self.cond_false_count -= 1;
        }
        assert(self.cond_false_count <= self.cond_len);
    }

    fn bump_op_count(self: *Workspace, delta: u16) Error!void {
        assert(delta <= max_pubkeys_per_multisig);
        const next: u32 = @as(u32, self.op_count) + @as(u32, delta);
        if (next > max_ops_per_script) return error.OpCountExceeded;
        self.op_count = @intCast(next);
        assert(self.op_count <= max_ops_per_script);
    }
};

comptime {
    assert(@sizeOf(Workspace) <= 2 * 1024 * 1024);
    assert(pool_capacity == max_stack_depth * 2);
    assert(max_script_size == 10_000);
    assert(max_element_size == 520);
    assert(max_stack_depth == 1_000);
    assert(max_ops_per_script == 201);
    assert(max_pubkeys_per_multisig == 20);
    assert(locktime_threshold == 500_000_000);
    assert(secp256k1_half_order * 2 + 1 == secp256k1_order);
    assert(Sha1.digest_length == 20);
    assert(Sha256.digest_length == 32);
}

/// Verifies a transparent unlock/lock script pair under Zcash consensus rules.
pub fn verify(
    workspace: *Workspace,
    unlock: []const u8,
    lock: []const u8,
    checker: Checker,
    options: Options,
) Error!void {
    workspace.reset();
    if (options.policy.sig_push_only) {
        if (!is_push_only(unlock)) return error.SigPushOnly;
    }

    try eval_component(workspace, unlock, checker, options);
    workspace.clear_alt_stack();

    const run_p2sh = options.verify_p2sh and is_p2sh(lock);
    if (run_p2sh) {
        workspace.snapshot_main_to_p2sh();
    }

    try eval_component(workspace, lock, checker, options);
    workspace.clear_alt_stack();
    if (!top_is_true(workspace)) return error.EvalFalse;

    if (run_p2sh) {
        if (!is_push_only(unlock)) return error.SigPushOnly;
        workspace.restore_p2sh_to_main();
        // P2SH lock (`OP_HASH160 <20> OP_EQUAL`) succeeded, so unlock left >= 1 item.
        assert(workspace.stack_len >= 1);
        const top_redeem = try workspace.peek_depth(0);
        const redeem_len: u16 = @intCast(top_redeem.len);
        assert(redeem_len <= max_element_size);
        if (redeem_len > 0) {
            @memcpy(workspace.redeem_buf[0..redeem_len], top_redeem);
        }
        try workspace.drop_top();

        const redeem_script = workspace.redeem_buf[0..redeem_len];
        try eval_component(workspace, redeem_script, checker, options);
        workspace.clear_alt_stack();
        if (!top_is_true(workspace)) return error.EvalFalse;
    }

    if (options.policy.clean_stack) {
        if (workspace.stack_len != 1) return error.CleanStack;
    }
    workspace.assert_invariants();
}

fn top_is_true(workspace: *const Workspace) bool {
    workspace.assert_invariants();
    if (workspace.stack_len == 0) return false;
    const top = workspace.slot_bytes(workspace.stack[workspace.stack_len - 1]);
    assert(top.len <= max_element_size);
    return cast_to_bool(top);
}

/// Returns true iff `script` matches the exact BIP-16 P2SH template:
/// `OP_HASH160 <20-byte-hash> OP_EQUAL`.
pub fn is_p2sh(script: []const u8) bool {
    const p2sh_len: usize = 23;
    const hash_push_len: u8 = 0x14;
    comptime assert(p2sh_len == 1 + 1 + hash_push_len + 1);
    if (script.len != p2sh_len) return false;
    const matched = script[0] == Op.hash160 and
        script[1] == hash_push_len and
        script[22] == Op.equal;
    if (matched) assert(script.len == p2sh_len);
    return matched;
}

/// Returns true iff `script` parses cleanly and contains only push opcodes (`<= OP_16`).
/// Matches zcashd `CScript::IsPushOnly`, which accepts >520B pushes and `OP_RESERVED`
/// (both rejected later during evaluation).
pub fn is_push_only(script: []const u8) bool {
    if (script.len > std.math.maxInt(u32)) return false;
    const limit: u32 = @intCast(script.len);
    var pc: u32 = 0;
    while (pc < limit) {
        const inst = decode_raw_instruction(script, pc) orelse return false;
        assert(inst.next_pc > pc);
        assert(inst.next_pc <= limit);
        if (inst.opcode > Op.sixteen) return false;
        pc = inst.next_pc;
    }
    assert(pc == limit);
    return true;
}

/// Counts signature operations in `script`, matching zcashd `CScript::GetSigOpCount`.
/// Does not stop on disabled opcodes or >520-byte pushes; stops only on truncated pushes.
pub fn sig_op_count(script: []const u8, accurate: bool) u32 {
    if (script.len > std.math.maxInt(u32)) return 0;
    const limit: u32 = @intCast(script.len);
    var count: u32 = 0;
    var last_opcode: u8 = 0xff;
    var pc: u32 = 0;
    while (pc < limit) {
        const inst = decode_raw_instruction(script, pc) orelse break;
        assert(inst.next_pc > pc);
        assert(inst.next_pc <= limit);
        if (inst.opcode == Op.checksig or inst.opcode == Op.checksigverify) {
            count +|= 1;
        } else if (inst.opcode == Op.checkmultisig or inst.opcode == Op.checkmultisigverify) {
            if (accurate and last_opcode >= Op.one and last_opcode <= Op.sixteen) {
                count +|= @as(u32, last_opcode - Op.one + 1);
            } else {
                count +|= max_pubkeys_per_multisig;
            }
        }
        last_opcode = inst.opcode;
        pc = inst.next_pc;
    }
    assert(pc <= limit);
    return count;
}

/// Counts P2SH redeem-script sigops for an input spending `lock` with `unlock`.
/// Mirrors zcashd `CScript::GetSigOpCount(scriptSig)`.
pub fn p2sh_sig_op_count(unlock: []const u8, lock: []const u8) u32 {
    if (!is_p2sh(lock)) return 0;
    if (unlock.len == 0 or unlock.len > std.math.maxInt(u32)) return 0;
    const limit: u32 = @intCast(unlock.len);
    var last_payload: []const u8 = &[_]u8{};
    var pc: u32 = 0;
    while (pc < limit) {
        const inst = decode_raw_instruction(unlock, pc) orelse return 0;
        assert(inst.next_pc > pc);
        assert(inst.next_pc <= limit);
        if (inst.opcode > Op.sixteen) return 0;
        last_payload = inst.payload;
        pc = inst.next_pc;
    }
    assert(pc == limit);
    return sig_op_count(last_payload, true);
}

fn decode_raw_instruction(script: []const u8, pc: u32) ?DecodedInstruction {
    assert(script.len <= std.math.maxInt(u32));
    assert(pc < script.len);
    const limit: u32 = @intCast(script.len);
    const opcode = script[pc];
    var cursor: u32 = pc + 1;
    var push_len: u32 = 0;

    if (opcode >= 0x01 and opcode < Op.pushdata1) {
        push_len = opcode;
    } else if (opcode == Op.pushdata1) {
        if (limit - cursor < 1) return null;
        push_len = script[cursor];
        cursor += 1;
    } else if (opcode == Op.pushdata2) {
        if (limit - cursor < 2) return null;
        push_len = std.mem.readInt(u16, script[cursor..][0..2], .little);
        cursor += 2;
    } else if (opcode == Op.pushdata4) {
        if (limit - cursor < 4) return null;
        push_len = std.mem.readInt(u32, script[cursor..][0..4], .little);
        cursor += 4;
    }

    if (push_len > limit - cursor) return null;
    const next_pc = cursor + push_len;
    assert(next_pc > pc);
    assert(next_pc <= limit);
    return .{
        .opcode = opcode,
        .payload = script[cursor..next_pc],
        .next_pc = next_pc,
    };
}

fn is_disabled_opcode(opcode: u8) bool {
    const disabled = switch (opcode) {
        Op.cat,
        Op.substr,
        Op.left,
        Op.right,
        Op.invert,
        Op.bit_and,
        Op.bit_or,
        Op.bit_xor,
        Op.two_mul,
        Op.two_div,
        Op.mul,
        Op.div,
        Op.mod,
        Op.lshift,
        Op.rshift,
        Op.codeseparator,
        => true,
        else => false,
    };
    if (disabled) assert(opcode > Op.sixteen);
    if (disabled) assert(opcode <= Op.codeseparator);
    return disabled;
}

fn is_minimal_push(opcode: u8, payload: []const u8) bool {
    assert(opcode <= Op.pushdata4);
    assert(payload.len <= max_element_size);
    if (payload.len == 0) {
        return opcode == Op.zero;
    }
    if (payload.len == 1) {
        const byte = payload[0];
        if ((byte >= 1 and byte <= 16) or byte == 0x81) {
            return false;
        }
        return opcode == 0x01;
    }
    if (payload.len <= 75) {
        return opcode == payload.len;
    }
    if (payload.len <= 255) {
        return opcode == Op.pushdata1;
    }
    return opcode == Op.pushdata2;
}

fn cast_to_bool(bytes: []const u8) bool {
    assert(bytes.len <= max_element_size);
    for (bytes, 0..) |byte, idx| {
        if (byte != 0) {
            // Negative zero: zero bytes followed by MSB 0x80.
            if (idx == bytes.len - 1 and byte == 0x80) return false;
            return true;
        }
    }
    assert(bytes.len == 0 or bytes[bytes.len - 1] == 0);
    return false;
}

fn parse_script_num(bytes: []const u8, require_minimal: bool, max_size: u8) Error!i64 {
    assert(max_size >= 1);
    assert(max_size <= 8);
    if (bytes.len == 0) return 0;
    if (bytes.len > max_size) return error.ScriptNumOverflow;

    const last = bytes[bytes.len - 1];
    if (require_minimal) {
        if ((last & 0x7f) == 0) {
            if (bytes.len <= 1 or (bytes[bytes.len - 2] & 0x80) == 0) {
                return error.MinimalData;
            }
        }
    }

    var magnitude: u64 = 0;
    for (bytes, 0..) |byte, idx| {
        const shift: u6 = @intCast(idx * 8);
        magnitude |= @as(u64, byte) << shift;
    }
    if ((last & 0x80) != 0) {
        const sign_shift: u6 = @intCast((bytes.len - 1) * 8);
        const abs_val: u64 = magnitude & ~(@as(u64, 0x80) << sign_shift);
        assert(abs_val <= @as(u64, std.math.maxInt(i64)));
        return -@as(i64, @intCast(abs_val));
    }
    assert(magnitude <= @as(u64, std.math.maxInt(i64)));
    return @intCast(magnitude);
}

fn serialize_script_num(value: i64, out: *[9]u8) u8 {
    assert(value != std.math.minInt(i64));
    if (value == 0) return 0;

    const negative = value < 0;
    var abs_val: u64 = if (negative) @intCast(-value) else @intCast(value);
    var len: u8 = 0;
    while (abs_val > 0) : (abs_val >>= 8) {
        assert(len < 8);
        out[len] = @truncate(abs_val);
        len += 1;
    }
    assert(len >= 1);

    if ((out[len - 1] & 0x80) != 0) {
        out[len] = if (negative) 0x80 else 0x00;
        len += 1;
    } else if (negative) {
        out[len - 1] |= 0x80;
    }
    assert(len <= 9);
    return len;
}

fn eval_component(
    ws: *Workspace,
    script: []const u8,
    checker: Checker,
    options: Options,
) Error!void {
    if (script.len > max_script_size) return error.ScriptSizeExceeded;
    ws.cond_len = 0;
    ws.cond_false_count = 0;
    ws.op_count = 0;
    ws.assert_invariants();

    const limit: u32 = @intCast(script.len);
    var pc: u32 = 0;
    while (pc < limit) {
        const inst = decode_raw_instruction(script, pc) orelse return error.BadOpcode;
        assert(inst.next_pc > pc);
        assert(inst.next_pc <= limit);
        pc = inst.next_pc;

        if (inst.payload.len > max_element_size) return error.PushSizeExceeded;
        if (inst.opcode > Op.sixteen) try ws.bump_op_count(1);
        if (is_disabled_opcode(inst.opcode)) return error.DisabledOpcode;

        const exec = ws.should_exec();
        if (inst.opcode <= Op.pushdata4) {
            if (exec) {
                if (options.policy.minimal_data) {
                    if (!is_minimal_push(inst.opcode, inst.payload)) return error.MinimalData;
                }
                try ws.push_bytes(inst.payload);
            }
        } else if (inst.opcode >= Op.@"if" and inst.opcode <= Op.endif) {
            try exec_control_op(ws, inst.opcode);
        } else if (exec) {
            try exec_active_op(ws, inst.opcode, script, checker, options);
        }
        ws.assert_invariants();
    }

    assert(pc == limit);
    if (ws.cond_len != 0) return error.UnbalancedConditional;
}

fn exec_control_op(ws: *Workspace, opcode: u8) Error!void {
    assert(opcode >= Op.@"if" and opcode <= Op.endif);
    ws.assert_invariants();
    switch (opcode) {
        Op.@"if", Op.notif => {
            var branch_exec = false;
            if (ws.should_exec()) {
                if (ws.stack_len == 0) return error.UnbalancedConditional;
                const top = try ws.peek_depth(0);
                branch_exec = cast_to_bool(top);
                if (opcode == Op.notif) branch_exec = !branch_exec;
                try ws.drop_top();
            }
            ws.push_cond(branch_exec);
        },
        Op.verif, Op.vernotif => return error.BadOpcode,
        Op.@"else" => try ws.flip_cond(),
        Op.endif => try ws.pop_cond(),
        else => unreachable,
    }
    ws.assert_invariants();
}

fn exec_active_op(
    ws: *Workspace,
    opcode: u8,
    script_code: []const u8,
    checker: Checker,
    options: Options,
) Error!void {
    assert(ws.should_exec());
    assert(opcode > Op.pushdata4);
    const req_min = options.policy.minimal_data;

    if (opcode == Op.one_negate) {
        return ws.push_bytes(&[_]u8{0x81});
    }
    if (opcode >= Op.one and opcode <= Op.sixteen) {
        const val = [_]u8{opcode - Op.one + 1};
        return ws.push_bytes(&val);
    }
    if (opcode == Op.nop) return;
    if (opcode == Op.verify_op) return exec_verify_op(ws);
    if (opcode == Op.@"return") return error.OpReturn;
    if ((opcode >= Op.toaltstack and opcode <= Op.tuck) or opcode == Op.size) {
        return exec_stack_op(ws, opcode, req_min);
    }
    if (opcode == Op.equal or opcode == Op.equalverify) {
        return exec_equal_op(ws, opcode == Op.equalverify);
    }
    if (opcode >= Op.one_add and opcode <= Op.zero_not_equal) {
        return exec_unary_num_op(ws, opcode, req_min);
    }
    if (opcode >= Op.add and opcode <= Op.max) {
        return exec_binary_num_op(ws, opcode, req_min);
    }
    if (opcode == Op.within) return exec_within_op(ws, req_min);
    if (opcode >= Op.ripemd160 and opcode <= Op.hash256) {
        return exec_hash_op(ws, opcode);
    }
    if (opcode == Op.checksig or opcode == Op.checksigverify) {
        return exec_checksig_op(ws, opcode == Op.checksigverify, script_code, checker, options);
    }
    if (opcode == Op.checkmultisig or opcode == Op.checkmultisigverify) {
        return exec_checkmultisig_op(
            ws,
            opcode == Op.checkmultisigverify,
            script_code,
            checker,
            options,
        );
    }
    if (opcode == Op.checklocktimeverify) {
        return exec_checklocktimeverify(ws, options);
    }
    if (opcode == Op.nop1 or (opcode >= Op.nop3 and opcode <= Op.nop10)) {
        if (options.policy.discourage_upgradable_nops) return error.DiscourageUpgradableNops;
        return;
    }
    return error.BadOpcode;
}

fn exec_verify_op(ws: *Workspace) Error!void {
    ws.assert_invariants();
    if (ws.stack_len == 0) return error.InvalidStackOperation;
    const ok = cast_to_bool(try ws.peek_depth(0));
    try ws.drop_top();
    if (!ok) return error.VerifyFailed;
    ws.assert_invariants();
}

fn exec_stack_op(ws: *Workspace, opcode: u8, require_minimal: bool) Error!void {
    ws.assert_invariants();
    switch (opcode) {
        Op.toaltstack => {
            if (ws.stack_len < 1) return error.InvalidStackOperation;
            ws.stack_len -= 1;
            ws.alt_stack[ws.alt_len] = ws.stack[ws.stack_len];
            ws.alt_len += 1;
        },
        Op.fromaltstack => {
            if (ws.alt_len < 1) return error.InvalidStackOperation;
            ws.alt_len -= 1;
            ws.stack[ws.stack_len] = ws.alt_stack[ws.alt_len];
            ws.stack_len += 1;
        },
        Op.two_drop => {
            if (ws.stack_len < 2) return error.InvalidStackOperation;
            try ws.drop_top();
            try ws.drop_top();
        },
        Op.two_dup => {
            if (ws.stack_len < 2) return error.InvalidStackOperation;
            try ws.check_push_capacity(2);
            try ws.dup_depth(1);
            try ws.dup_depth(1);
        },
        Op.three_dup => {
            if (ws.stack_len < 3) return error.InvalidStackOperation;
            try ws.check_push_capacity(3);
            try ws.dup_depth(2);
            try ws.dup_depth(2);
            try ws.dup_depth(2);
        },
        Op.two_over => {
            if (ws.stack_len < 4) return error.InvalidStackOperation;
            try ws.check_push_capacity(2);
            try ws.dup_depth(3);
            try ws.dup_depth(3);
        },
        Op.two_rot => try exec_two_rot(ws),
        Op.two_swap => try exec_two_swap(ws),
        Op.ifdup => {
            if (ws.stack_len < 1) return error.InvalidStackOperation;
            if (cast_to_bool(try ws.peek_depth(0))) try ws.dup_depth(0);
        },
        Op.depth => try ws.push_num(@intCast(ws.stack_len)),
        Op.drop => try ws.drop_top(),
        Op.dup => try ws.dup_depth(0),
        Op.nip => try exec_nip(ws),
        Op.over => try ws.dup_depth(1),
        Op.pick => try exec_pick_or_roll(ws, false, require_minimal),
        Op.roll => try exec_pick_or_roll(ws, true, require_minimal),
        Op.rot => try exec_rot(ws),
        Op.swap => try exec_swap(ws),
        Op.tuck => try exec_tuck(ws),
        Op.size => {
            if (ws.stack_len < 1) return error.InvalidStackOperation;
            const len = (try ws.peek_depth(0)).len;
            try ws.push_num(@intCast(len));
        },
        else => unreachable,
    }
    ws.assert_invariants();
}

fn exec_two_rot(ws: *Workspace) Error!void {
    ws.assert_invariants();
    if (ws.stack_len < 6) return error.InvalidStackOperation;
    const base = ws.stack_len - 6;
    const x1 = ws.stack[base];
    const x2 = ws.stack[base + 1];
    ws.stack[base] = ws.stack[base + 2];
    ws.stack[base + 1] = ws.stack[base + 3];
    ws.stack[base + 2] = ws.stack[base + 4];
    ws.stack[base + 3] = ws.stack[base + 5];
    ws.stack[base + 4] = x1;
    ws.stack[base + 5] = x2;
    assert(ws.stack[ws.stack_len - 1] == x2);
}

fn exec_two_swap(ws: *Workspace) Error!void {
    ws.assert_invariants();
    if (ws.stack_len < 4) return error.InvalidStackOperation;
    const base = ws.stack_len - 4;
    std.mem.swap(u16, &ws.stack[base], &ws.stack[base + 2]);
    std.mem.swap(u16, &ws.stack[base + 1], &ws.stack[base + 3]);
    assert(ws.stack_len >= 4);
}

fn exec_nip(ws: *Workspace) Error!void {
    ws.assert_invariants();
    if (ws.stack_len < 2) return error.InvalidStackOperation;
    const top_slot = ws.stack[ws.stack_len - 1];
    const dropped_slot = ws.stack[ws.stack_len - 2];
    ws.free_slot(dropped_slot);
    ws.stack[ws.stack_len - 2] = top_slot;
    ws.stack_len -= 1;
    assert(ws.stack[ws.stack_len - 1] == top_slot);
}

fn exec_rot(ws: *Workspace) Error!void {
    ws.assert_invariants();
    if (ws.stack_len < 3) return error.InvalidStackOperation;
    const base = ws.stack_len - 3;
    const x1 = ws.stack[base];
    ws.stack[base] = ws.stack[base + 1];
    ws.stack[base + 1] = ws.stack[base + 2];
    ws.stack[base + 2] = x1;
    assert(ws.stack[ws.stack_len - 1] == x1);
}

fn exec_swap(ws: *Workspace) Error!void {
    ws.assert_invariants();
    if (ws.stack_len < 2) return error.InvalidStackOperation;
    std.mem.swap(u16, &ws.stack[ws.stack_len - 2], &ws.stack[ws.stack_len - 1]);
    assert(ws.stack_len >= 2);
}

fn exec_tuck(ws: *Workspace) Error!void {
    ws.assert_invariants();
    if (ws.stack_len < 2) return error.InvalidStackOperation;
    try ws.check_push_capacity(1);
    const x1 = ws.stack[ws.stack_len - 2];
    const x2 = ws.stack[ws.stack_len - 1];
    const x2_copy = ws.alloc_slot(ws.slot_bytes(x2));
    ws.stack[ws.stack_len] = x2;
    ws.stack[ws.stack_len - 1] = x1;
    ws.stack[ws.stack_len - 2] = x2_copy;
    ws.stack_len += 1;
    assert(ws.stack[ws.stack_len - 1] == x2);
}

fn exec_pick_or_roll(ws: *Workspace, is_roll: bool, require_minimal: bool) Error!void {
    ws.assert_invariants();
    if (ws.stack_len < 2) return error.InvalidStackOperation;
    const index_num = try parse_script_num(
        try ws.peek_depth(0),
        require_minimal,
        max_num_size_default,
    );
    try ws.drop_top();
    if (index_num < 0 or index_num >= ws.stack_len) {
        return error.InvalidStackOperation;
    }
    const depth: u16 = @intCast(index_num);
    if (!is_roll) {
        return ws.dup_depth(depth);
    }

    const src_idx = ws.stack_len - 1 - depth;
    const moved_slot = ws.stack[src_idx];
    var i: u16 = src_idx;
    while (i + 1 < ws.stack_len) : (i += 1) {
        ws.stack[i] = ws.stack[i + 1];
    }
    ws.stack[ws.stack_len - 1] = moved_slot;
    assert(ws.stack[ws.stack_len - 1] == moved_slot);
}

fn exec_equal_op(ws: *Workspace, verify_flag: bool) Error!void {
    ws.assert_invariants();
    if (ws.stack_len < 2) return error.InvalidStackOperation;
    const x1 = try ws.peek_depth(1);
    const x2 = try ws.peek_depth(0);
    const is_eq = std.mem.eql(u8, x1, x2);
    try ws.drop_top();
    try ws.drop_top();
    if (verify_flag) {
        if (!is_eq) return error.VerifyFailed;
    } else {
        try ws.push_bool(is_eq);
    }
    ws.assert_invariants();
}

fn exec_unary_num_op(ws: *Workspace, opcode: u8, require_minimal: bool) Error!void {
    ws.assert_invariants();
    if (ws.stack_len < 1) return error.InvalidStackOperation;
    const num = try parse_script_num(
        try ws.peek_depth(0),
        require_minimal,
        max_num_size_default,
    );
    const result: i64 = switch (opcode) {
        Op.one_add => num + 1,
        Op.one_sub => num - 1,
        Op.negate => -num,
        Op.abs => if (num < 0) -num else num,
        Op.not => if (num == 0) 1 else 0,
        Op.zero_not_equal => if (num != 0) 1 else 0,
        else => unreachable,
    };
    var buf: [9]u8 = undefined;
    const out_len = serialize_script_num(result, &buf);
    assert(out_len <= 5);
    ws.replace_top_bytes(buf[0..out_len]);
}

fn exec_binary_num_op(ws: *Workspace, opcode: u8, require_minimal: bool) Error!void {
    ws.assert_invariants();
    if (ws.stack_len < 2) return error.InvalidStackOperation;
    const a = try parse_script_num(try ws.peek_depth(1), require_minimal, max_num_size_default);
    const b = try parse_script_num(try ws.peek_depth(0), require_minimal, max_num_size_default);
    try ws.drop_top();
    try ws.drop_top();

    if (opcode == Op.numequalverify) {
        if (a != b) return error.VerifyFailed;
        return;
    }

    const result: i64 = switch (opcode) {
        Op.add => a + b,
        Op.sub => a - b,
        Op.booland => if (a != 0 and b != 0) 1 else 0,
        Op.boolor => if (a != 0 or b != 0) 1 else 0,
        Op.numequal => if (a == b) 1 else 0,
        Op.numnotequal => if (a != b) 1 else 0,
        Op.lessthan => if (a < b) 1 else 0,
        Op.greaterthan => if (a > b) 1 else 0,
        Op.lessthanorequal => if (a <= b) 1 else 0,
        Op.greaterthanorequal => if (a >= b) 1 else 0,
        Op.min => @min(a, b),
        Op.max => @max(a, b),
        else => unreachable,
    };
    assert(result != std.math.minInt(i64));
    try ws.push_num(result);
}

fn exec_within_op(ws: *Workspace, require_minimal: bool) Error!void {
    ws.assert_invariants();
    if (ws.stack_len < 3) return error.InvalidStackOperation;
    const x = try parse_script_num(try ws.peek_depth(2), require_minimal, max_num_size_default);
    const min_v = try parse_script_num(
        try ws.peek_depth(1),
        require_minimal,
        max_num_size_default,
    );
    const max_v = try parse_script_num(
        try ws.peek_depth(0),
        require_minimal,
        max_num_size_default,
    );
    try ws.drop_top();
    try ws.drop_top();
    try ws.drop_top();
    try ws.push_bool(min_v <= x and x < max_v);
    ws.assert_invariants();
}

fn exec_hash_op(ws: *Workspace, opcode: u8) Error!void {
    ws.assert_invariants();
    if (ws.stack_len < 1) return error.InvalidStackOperation;
    const input = try ws.peek_depth(0);

    switch (opcode) {
        Op.ripemd160 => {
            const digest = transparent_crypto.ripemd160(input);
            ws.replace_top_bytes(&digest);
        },
        Op.sha1 => {
            var digest: [Sha1.digest_length]u8 = undefined;
            Sha1.hash(input, &digest, .{});
            ws.replace_top_bytes(&digest);
        },
        Op.sha256 => {
            var digest: [Sha256.digest_length]u8 = undefined;
            Sha256.hash(input, &digest, .{});
            ws.replace_top_bytes(&digest);
        },
        Op.hash160 => {
            const digest = transparent_crypto.hash160(input);
            ws.replace_top_bytes(&digest);
        },
        Op.hash256 => {
            var first: [Sha256.digest_length]u8 = undefined;
            var second: [Sha256.digest_length]u8 = undefined;
            Sha256.hash(input, &first, .{});
            Sha256.hash(&first, &second, .{});
            ws.replace_top_bytes(&second);
        },
        else => unreachable,
    }
    assert(ws.stack_len >= 1);
}

fn is_valid_der_int(bytes: []const u8) bool {
    if (bytes.len == 0) return false;
    if ((bytes[0] & 0x80) != 0) return false;
    if (bytes.len > 1 and bytes[0] == 0x00) {
        if ((bytes[1] & 0x80) == 0) return false;
    }
    assert(bytes.len >= 1);
    assert((bytes[0] & 0x80) == 0);
    return true;
}

/// Validates BIP-66 strict DER signature encoding including trailing 1-byte sighash type.
fn is_valid_der_signature(sig: []const u8) bool {
    if (sig.len < 9 or sig.len > 73) return false;
    if (sig[0] != 0x30) return false;
    if (sig[1] != sig.len - 3) return false;
    if (sig[2] != 0x02) return false;

    const r_len: usize = sig[3];
    if (r_len == 0 or r_len + 7 > sig.len) return false;
    const r_bytes = sig[4 .. 4 + r_len];
    if (!is_valid_der_int(r_bytes)) return false;

    const s_pos: usize = 4 + r_len;
    if (sig[s_pos] != 0x02) return false;
    const s_len: usize = sig[s_pos + 1];
    if (s_len == 0) return false;
    if (s_pos + 2 + s_len + 1 != sig.len) return false;
    const s_bytes = sig[s_pos + 2 .. s_pos + 2 + s_len];
    if (!is_valid_der_int(s_bytes)) return false;

    assert(sig[1] <= 70);
    assert(r_len + s_len + 7 == sig.len);
    return true;
}

fn is_low_s_der_signature(sig: []const u8) bool {
    assert(is_valid_der_signature(sig));
    const r_len: usize = sig[3];
    const s_pos: usize = 4 + r_len;
    const s_len: usize = sig[s_pos + 1];
    var s_bytes = sig[s_pos + 2 .. s_pos + 2 + s_len];
    if (s_bytes.len > 1 and s_bytes[0] == 0x00) {
        s_bytes = s_bytes[1..];
    }
    if (s_bytes.len > 32) return false;

    var padded: [32]u8 = @splat(0);
    @memcpy(padded[32 - s_bytes.len ..], s_bytes);
    const s_val = std.mem.readInt(u256, &padded, .big);
    assert(padded.len == 32);
    return s_val <= secp256k1_half_order;
}

fn is_defined_hashtype(hash_type: u8) bool {
    const base = hash_type & ~@as(u8, 0x80);
    const defined = base >= 0x01 and base <= 0x03;
    if (defined) assert(base >= 0x01);
    if (defined) assert(base <= 0x03);
    return defined;
}

fn is_valid_pubkey_encoding(pubkey: []const u8) bool {
    const compressed_len: usize = 33;
    const uncompressed_len: usize = 65;
    comptime assert(compressed_len < uncompressed_len);
    if (pubkey.len == compressed_len) {
        return pubkey[0] == 0x02 or pubkey[0] == 0x03;
    }
    if (pubkey.len == uncompressed_len) {
        return pubkey[0] == 0x04;
    }
    assert(pubkey.len != compressed_len and pubkey.len != uncompressed_len);
    return false;
}

fn check_sighash_all_only(sig: []const u8, options: Options) Error!void {
    assert(sig.len <= max_element_size);
    if (!options.sighash_all_only or sig.len == 0) return;
    if (sig[sig.len - 1] != sighash_all) return error.SigHashNotAll;
    assert(sig[sig.len - 1] == sighash_all);
}

fn check_sig_and_pubkey_encoding(
    sig: []const u8,
    pubkey: []const u8,
    options: Options,
) Error!void {
    assert(sig.len <= max_element_size);
    assert(pubkey.len <= max_element_size);
    if (sig.len > 0) {
        const require_der = options.verify_dersig or
            options.policy.low_s or
            options.policy.strict_encoding;
        if (require_der) {
            if (!is_valid_der_signature(sig)) return error.SigDer;
        }
        if (options.policy.low_s) {
            if (!is_low_s_der_signature(sig)) return error.SigHighS;
        }
        if (options.policy.strict_encoding) {
            if (!is_defined_hashtype(sig[sig.len - 1])) return error.SigHashType;
        }
    }
    if (options.policy.strict_encoding) {
        if (!is_valid_pubkey_encoding(pubkey)) return error.PubKeyType;
    }
}

fn exec_checksig_op(
    ws: *Workspace,
    verify_flag: bool,
    script_code: []const u8,
    checker: Checker,
    options: Options,
) Error!void {
    ws.assert_invariants();
    if (ws.stack_len < 2) return error.InvalidStackOperation;

    const pubkey = try ws.peek_depth(0);
    const sig = try ws.peek_depth(1);
    try check_sighash_all_only(sig, options);
    try check_sig_and_pubkey_encoding(sig, pubkey, options);

    const ok = if (sig.len == 0)
        false
    else
        checker.verify(checker.ctx, sig, pubkey, script_code);

    try ws.drop_top();
    try ws.drop_top();

    if (verify_flag) {
        if (!ok) return error.VerifyFailed;
    } else {
        try ws.push_bool(ok);
    }
    ws.assert_invariants();
}

fn exec_checkmultisig_op(
    ws: *Workspace,
    verify_flag: bool,
    script_code: []const u8,
    checker: Checker,
    options: Options,
) Error!void {
    ws.assert_invariants();
    if (ws.stack_len < 1) return error.InvalidStackOperation;
    const req_min = options.policy.minimal_data;

    const n_i64 = try parse_script_num(try ws.peek_depth(0), req_min, max_num_size_default);
    if (n_i64 < 0 or n_i64 > max_pubkeys_per_multisig) return error.PubKeyCount;
    const keys_total: u8 = @intCast(n_i64);
    try ws.bump_op_count(keys_total);

    const m_depth: u16 = @as(u16, keys_total) + 1;
    if (m_depth >= ws.stack_len) return error.InvalidStackOperation;
    const m_i64 = try parse_script_num(try ws.peek_depth(m_depth), req_min, max_num_size_default);
    if (m_i64 < 0 or m_i64 > keys_total) return error.SigCount;
    const sigs_total: u8 = @intCast(m_i64);

    // Need: n + keys_total + m + sigs_total + dummy = keys_total + sigs_total + 3 items.
    const total_items: u16 = @as(u16, keys_total) + @as(u16, sigs_total) + 3;
    if (ws.stack_len < total_items) return error.InvalidStackOperation;

    const first_sig_depth: u16 = @as(u16, keys_total) + 2;
    var check_idx: u16 = 0;
    while (check_idx < sigs_total) : (check_idx += 1) {
        try check_sighash_all_only(try ws.peek_depth(first_sig_depth + check_idx), options);
    }

    const success = try verify_multisig_loop(
        ws,
        keys_total,
        sigs_total,
        script_code,
        checker,
        options,
    );

    const dummy_depth: u16 = total_items - 1;
    if (options.policy.null_dummy) {
        if ((try ws.peek_depth(dummy_depth)).len != 0) return error.SigNullDummy;
    }

    var drop_idx: u16 = 0;
    while (drop_idx < total_items) : (drop_idx += 1) {
        try ws.drop_top();
    }

    if (verify_flag) {
        if (!success) return error.VerifyFailed;
    } else {
        try ws.push_bool(success);
    }
    ws.assert_invariants();
}

fn verify_multisig_loop(
    ws: *const Workspace,
    keys_total: u8,
    sigs_total: u8,
    script_code: []const u8,
    checker: Checker,
    options: Options,
) Error!bool {
    assert(keys_total <= max_pubkeys_per_multisig);
    assert(sigs_total <= keys_total);

    var keys_left: u8 = keys_total;
    var sigs_left: u8 = sigs_total;
    var ikey: u16 = 1;
    var isig: u16 = @as(u16, keys_total) + 2;
    var success = true;

    while (success and sigs_left > 0) {
        assert(keys_left >= sigs_left);
        const sig = try ws.peek_depth(isig);
        const pubkey = try ws.peek_depth(ikey);
        try check_sig_and_pubkey_encoding(sig, pubkey, options);

        const ok = if (sig.len == 0)
            false
        else
            checker.verify(checker.ctx, sig, pubkey, script_code);

        if (ok) {
            isig += 1;
            sigs_left -= 1;
        }
        ikey += 1;
        keys_left -= 1;

        if (sigs_left > keys_left) {
            success = false;
        }
    }
    return success;
}

fn exec_checklocktimeverify(ws: *Workspace, options: Options) Error!void {
    ws.assert_invariants();
    if (!options.verify_checklocktimeverify) {
        if (options.policy.discourage_upgradable_nops) return error.DiscourageUpgradableNops;
        return;
    }

    if (ws.stack_len < 1) return error.InvalidStackOperation;
    const top = try ws.peek_depth(0);
    const lock_time = try parse_script_num(
        top,
        options.policy.minimal_data,
        max_num_size_locktime,
    );
    if (lock_time < 0) return error.NegativeLockTime;

    const tx_lt: i64 = @intCast(options.tx_lock_time);
    const threshold: i64 = @intCast(locktime_threshold);
    const tx_is_height = tx_lt < threshold;
    const req_is_height = lock_time < threshold;
    if (tx_is_height != req_is_height) return error.UnsatisfiedLockTime;
    if (lock_time > tx_lt) return error.UnsatisfiedLockTime;
    if (options.input_sequence == sequence_final) return error.UnsatisfiedLockTime;

    // CLTV leaves the locktime argument on the stack.
    assert(ws.stack_len >= 1);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const TestContext = struct {
    ws: Workspace = undefined,
};

var test_ctx: TestContext = .{};

const MockCheckerState = struct {
    expected_sig: ?[]const u8 = null,
    expected_pubkey: ?[]const u8 = null,
    expected_script_code: ?[]const u8 = null,
    accept: bool = false,
    call_count: u32 = 0,
    last_sig_len: usize = 0,
    last_sig_type: u8 = 0,
    last_script_code_len: usize = 0,
};

fn mock_verify(
    ctx: *const anyopaque,
    signature: []const u8,
    pubkey: []const u8,
    script_code: []const u8,
) bool {
    const state: *MockCheckerState = @ptrCast(@alignCast(@constCast(ctx)));
    assert(signature.len <= max_element_size);
    assert(pubkey.len <= max_element_size);
    state.call_count += 1;
    state.last_sig_len = signature.len;
    state.last_sig_type = if (signature.len > 0) signature[signature.len - 1] else 0;
    state.last_script_code_len = script_code.len;
    if (state.expected_sig) |exp_sig| {
        if (!std.mem.eql(u8, signature, exp_sig)) return false;
    }
    if (state.expected_pubkey) |exp_pk| {
        if (!std.mem.eql(u8, pubkey, exp_pk)) return false;
    }
    if (state.expected_script_code) |exp_code| {
        if (!std.mem.eql(u8, script_code, exp_code)) return false;
    }
    return state.accept;
}

fn null_checker() Checker {
    const dummy: u8 = 0;
    const result: Checker = .{
        .ctx = @ptrCast(&dummy),
        .verify = struct {
            fn f(_: *const anyopaque, _: []const u8, _: []const u8, _: []const u8) bool {
                return false;
            }
        }.f,
    };
    assert(@intFromPtr(result.verify) != 0);
    assert(@intFromPtr(result.ctx) != 0);
    return result;
}

// Valid canonical low-S DER signature (70 bytes DER + 0x01 SIGHASH_ALL = 71 bytes).
const sample_low_s_sig = [_]u8{
    0x30, 0x44, 0x02, 0x20,
    0x0f, 0x39, 0x4e, 0x24,
    0x39, 0x52, 0x05, 0x11,
    0xa6, 0xbc, 0x9c, 0x9a,
    0xbd, 0xfc, 0x22, 0x38,
    0xe8, 0x45, 0xbd, 0x8b,
    0x6d, 0x57, 0xa5, 0x55,
    0xa3, 0x19, 0xfb, 0xac,
    0x50, 0x2d, 0x51, 0xde,
    0x02, 0x20, 0x25, 0xba,
    0x59, 0x4e, 0xc4, 0xbf,
    0x19, 0xaa, 0xd4, 0x39,
    0x1a, 0x95, 0xec, 0xff,
    0xd6, 0xf0, 0x8f, 0x7c,
    0xff, 0xbc, 0x72, 0x16,
    0x37, 0xba, 0xe3, 0xc3,
    0x7f, 0x9b, 0x16, 0x86,
    0x2b, 0x2f, 0x01,
};

// Valid canonical high-S DER signature (71 bytes DER + 0x01 SIGHASH_ALL = 72 bytes).
const sample_high_s_sig = [_]u8{
    0x30, 0x45, 0x02, 0x20,
    0x0f, 0x39, 0x4e, 0x24,
    0x39, 0x52, 0x05, 0x11,
    0xa6, 0xbc, 0x9c, 0x9a,
    0xbd, 0xfc, 0x22, 0x38,
    0xe8, 0x45, 0xbd, 0x8b,
    0x6d, 0x57, 0xa5, 0x55,
    0xa3, 0x19, 0xfb, 0xac,
    0x50, 0x2d, 0x51, 0xde,
    0x02, 0x21, 0x00, 0xda,
    0x45, 0xa6, 0xb1, 0x3b,
    0x40, 0xe6, 0x55, 0x2b,
    0xc6, 0xe5, 0x6a, 0x13,
    0x00, 0x29, 0x0e, 0x2b,
    0x31, 0xdd, 0x2a, 0x3d,
    0x32, 0x68, 0x80, 0xdc,
    0x0e, 0xde, 0xf1, 0xb9,
    0xb0, 0x16, 0x12, 0x01,
};

const sample_compressed_pubkey = [_]u8{
    0x03, 0x4f, 0x35, 0x5b, 0xdc, 0xb7, 0xcc, 0x0a,
    0xf7, 0x28, 0xef, 0x3c, 0xce, 0xb9, 0x61, 0x5d,
    0x90, 0x68, 0x4b, 0xb5, 0xb2, 0xca, 0x5f, 0x85,
    0x9a, 0xb0, 0xf0, 0xb7, 0x04, 0x07, 0x58, 0x71,
    0xaa,
};

test "OP_0, OP_1..OP_16, OP_1NEGATE, truthiness, and pushdata forms" {
    const t = std.testing;
    // Empty unlock + OP_0 fails as false.
    try t.expectError(
        Error.EvalFalse,
        verify(&test_ctx.ws, &.{}, &.{Op.zero}, null_checker(), .{}),
    );
    // Empty unlock + empty lock fails.
    try t.expectError(Error.EvalFalse, verify(&test_ctx.ws, &.{}, &.{}, null_checker(), .{}));
    // OP_1 succeeds; OP_1NEGATE succeeds.
    try verify(&test_ctx.ws, &.{Op.one}, &.{}, null_checker(), .{});
    try verify(&test_ctx.ws, &.{Op.one_negate}, &.{}, null_checker(), .{});
    // Negative zero [0x80] and [0x00, 0x80] evaluate to false.
    try t.expectError(
        Error.EvalFalse,
        verify(&test_ctx.ws, &.{ 0x01, 0x80 }, &.{}, null_checker(), .{}),
    );
    try t.expectError(
        Error.EvalFalse,
        verify(&test_ctx.ws, &.{ 0x02, 0x00, 0x80 }, &.{}, null_checker(), .{}),
    );
    // [0x80, 0x00] is +128 (truthy), and 9-byte nonzero is truthy.
    try verify(&test_ctx.ws, &.{ 0x02, 0x80, 0x00 }, &.{}, null_checker(), .{});
    try verify(
        &test_ctx.ws,
        &.{ 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 },
        &.{},
        null_checker(),
        .{},
    );
    // OP_PUSHDATA1/2/4 non-minimal encodings pass consensus, fail under policy.minimal_data.
    const pd1 = [_]u8{ Op.pushdata1, 0x01, 0x07 };
    const pd2 = [_]u8{ Op.pushdata2, 0x01, 0x00, 0x08 };
    const pd4 = [_]u8{ Op.pushdata4, 0x01, 0x00, 0x00, 0x00, 0x09 };
    try verify(&test_ctx.ws, &pd1, &.{ 0x57, Op.equal }, null_checker(), .{});
    try verify(&test_ctx.ws, &pd2, &.{ 0x58, Op.equal }, null_checker(), .{});
    try verify(&test_ctx.ws, &pd4, &.{ 0x59, Op.equal }, null_checker(), .{});
    const min_opts: Options = .{ .policy = .{ .minimal_data = true } };
    try t.expectError(
        Error.MinimalData,
        verify(&test_ctx.ws, &pd1, &.{}, null_checker(), min_opts),
    );
    try t.expectError(
        Error.MinimalData,
        verify(&test_ctx.ws, &pd2, &.{}, null_checker(), min_opts),
    );
    try t.expectError(
        Error.MinimalData,
        verify(&test_ctx.ws, &pd4, &.{}, null_checker(), min_opts),
    );
    // Direct push of 0x01..0x10 or 0x81 rejected under minimal_data; [0x00] and [0x11] allowed.
    try t.expectError(
        Error.MinimalData,
        verify(&test_ctx.ws, &.{ 0x01, 0x01 }, &.{}, null_checker(), min_opts),
    );
    try t.expectError(
        Error.MinimalData,
        verify(&test_ctx.ws, &.{ 0x01, 0x81 }, &.{}, null_checker(), min_opts),
    );
    try verify(&test_ctx.ws, &.{ 0x01, 0x11 }, &.{}, null_checker(), min_opts);
    // OP_1 + OP_15 == OP_16.
    try verify(
        &test_ctx.ws,
        &.{Op.one},
        &.{ 0x5f, Op.add, Op.sixteen, Op.equal },
        null_checker(),
        .{},
    );
}

test "conditionals, nested control flow, unbalanced branches, and OP_VERIF" {
    const t = std.testing;
    // Basic IF / NOTIF / ELSE / ENDIF.
    try verify(
        &test_ctx.ws,
        &.{Op.one},
        &.{ Op.@"if", Op.one, Op.@"else", Op.zero, Op.endif },
        null_checker(),
        .{},
    );
    try verify(
        &test_ctx.ws,
        &.{Op.zero},
        &.{ Op.@"if", Op.zero, Op.@"else", Op.one, Op.endif },
        null_checker(),
        .{},
    );
    try verify(
        &test_ctx.ws,
        &.{Op.zero},
        &.{ Op.notif, Op.one, Op.@"else", Op.zero, Op.endif },
        null_checker(),
        .{},
    );
    // Multiple ELSE toggles execution (classic Bitcoin/Zcash consensus behavior).
    try verify(
        &test_ctx.ws,
        &.{Op.one},
        &.{ Op.@"if", Op.zero, Op.@"else", Op.zero, Op.@"else", Op.drop, Op.one, Op.endif },
        null_checker(),
        .{},
    );
    // Nested IF inside untaken IF does not pop stack and ignores inner ELSE.
    const nested_untaken = [_]u8{
        Op.@"if", Op.@"if", Op.@"return", Op.@"else", Op.@"return", Op.endif, Op.endif, Op.one,
    };
    try verify(&test_ctx.ws, &.{Op.zero}, &nested_untaken, null_checker(), .{});
    // OP_RESERVED / OP_VER / OP_RESERVED1 / OP_RESERVED2 / unknown ok in untaken branch.
    try verify(
        &test_ctx.ws,
        &.{Op.zero},
        &.{
            Op.@"if",
            Op.reserved,
            Op.ver,
            Op.reserved1,
            Op.reserved2,
            0xff,
            Op.@"return",
            Op.endif,
            Op.one,
        },
        null_checker(),
        .{},
    );
    // Executed reserved/unknown opcodes fail closed with BadOpcode.
    for ([_]u8{ Op.reserved, Op.ver, Op.reserved1, Op.reserved2, 0xba, 0xff }) |bad_op| {
        try t.expectError(
            Error.BadOpcode,
            verify(&test_ctx.ws, &.{}, &.{bad_op}, null_checker(), .{}),
        );
    }
    // OP_VERIF and OP_VERNOTIF ALWAYS fail even in untaken branch.
    for ([_]u8{ Op.verif, Op.vernotif }) |ver_op| {
        const lock = [_]u8{ Op.@"if", ver_op, Op.endif, Op.one };
        try t.expectError(
            Error.BadOpcode,
            verify(&test_ctx.ws, &.{Op.zero}, &lock, null_checker(), .{}),
        );
    }
    // Unbalanced conditionals.
    try t.expectError(
        Error.UnbalancedConditional,
        verify(&test_ctx.ws, &.{}, &.{Op.@"if"}, null_checker(), .{}),
    );
    try t.expectError(
        Error.UnbalancedConditional,
        verify(&test_ctx.ws, &.{Op.one}, &.{ Op.@"if", Op.one }, null_checker(), .{}),
    );
    try t.expectError(
        Error.UnbalancedConditional,
        verify(&test_ctx.ws, &.{}, &.{Op.@"else"}, null_checker(), .{}),
    );
    try t.expectError(
        Error.UnbalancedConditional,
        verify(&test_ctx.ws, &.{}, &.{Op.endif}, null_checker(), .{}),
    );
    // OP_RETURN executed fails with OpReturn.
    try t.expectError(
        Error.OpReturn,
        verify(&test_ctx.ws, &.{Op.one}, &.{Op.@"return"}, null_checker(), .{}),
    );
}

test "all 16 Zcash disabled opcodes fail even in unexecuted branches" {
    const t = std.testing;
    const disabled = [_]u8{
        Op.cat,     Op.substr,  Op.left,   Op.right,
        Op.invert,  Op.bit_and, Op.bit_or, Op.bit_xor,
        Op.two_mul, Op.two_div, Op.mul,    Op.div,
        Op.mod,     Op.lshift,  Op.rshift, Op.codeseparator,
    };
    for (disabled) |op| {
        const lock = [_]u8{ Op.@"if", op, Op.endif, Op.one };
        try t.expectError(
            Error.DisabledOpcode,
            verify(&test_ctx.ws, &.{Op.zero}, &lock, null_checker(), .{}),
        );
    }
    // Sigop counting does not short-circuit on disabled opcodes (matching zcashd).
    try t.expectEqual(@as(u32, 1), sig_op_count(&.{ Op.codeseparator, Op.checksig }, true));
    try t.expectEqual(@as(u32, 1), sig_op_count(&.{ Op.cat, Op.checksig }, true));
}

test "arithmetic, scriptnum boundaries, comparisons, and stack ops" {
    const t = std.testing;
    // ScriptNum round-trip on boundaries.
    const nums = [_]i64{
        0,          1,           -1,          127,        -127,
        128,        -128,        255,         -255,       32767,
        -32768,     2147483647,  -2147483647, 2147483648, -2147483648,
        4294967295, -4294967295,
    };
    for (nums) |v| {
        var buf: [9]u8 = undefined;
        const len = serialize_script_num(v, &buf);
        const decoded = try parse_script_num(buf[0..len], true, 8);
        try t.expectEqual(v, decoded);
    }
    // Non-minimal ScriptNums rejected under minimal_data, accepted under consensus.
    const min_opts: Options = .{ .policy = .{ .minimal_data = true } };
    const add_zero = [_]u8{ Op.zero, Op.add, Op.drop, Op.one };
    for ([_][]const u8{ &.{ 0x01, 0x00 }, &.{ 0x01, 0x80 }, &.{ 0x02, 0x01, 0x00 } }) |non_min| {
        try verify(&test_ctx.ws, non_min, &add_zero, null_checker(), .{});
        try t.expectError(
            Error.MinimalData,
            verify(&test_ctx.ws, non_min, &.{ Op.zero, Op.add }, null_checker(), min_opts),
        );
    }
    // Minimal 2-byte boundary numbers (+128, -255) pass minimal_data.
    try verify(
        &test_ctx.ws,
        &.{ 0x02, 0x80, 0x00 },
        &.{ Op.zero, Op.add },
        null_checker(),
        min_opts,
    );
    try verify(
        &test_ctx.ws,
        &.{ 0x02, 0xff, 0x80 },
        &.{ Op.zero, Op.add },
        null_checker(),
        min_opts,
    );

    // 4-byte max + 1 produces 5-byte result validly, but feeding it back into arithmetic overflows.
    const max4 = [_]u8{ 0x04, 0xff, 0xff, 0xff, 0x7f };
    const expected_5 = [_]u8{ 0x05, 0x00, 0x00, 0x00, 0x80, 0x00 };
    try verify(
        &test_ctx.ws,
        &max4,
        &([_]u8{Op.one_add} ++ expected_5 ++ [_]u8{Op.equal}),
        null_checker(),
        .{},
    );
    try t.expectError(
        Error.ScriptNumOverflow,
        verify(&test_ctx.ws, &max4, &.{ Op.one_add, Op.one_sub }, null_checker(), .{}),
    );
    // Arithmetic & comparisons: (5 + 3 - 2) = 6; abs(-6) == 6; within(6, 5, 7) == true.
    const arith_lock = [_]u8{
        0x55, 0x53, Op.add, 0x52, Op.sub, Op.negate, Op.abs, // 6
        0x56, Op.numequalverify, // == 6
        0x56, 0x55, 0x57, Op.within, Op.verify_op, // 5 <= 6 < 7
        0x57, 0x55, 0x57, Op.within, Op.not, Op.verify_op, // !(5 <= 7 < 7)
        0x52, 0x55, Op.min, 0x52, Op.numequalverify, // min(2, 5) == 2
        0x52, 0x55, Op.max, 0x55, Op.numequalverify, // max(2, 5) == 5
        0x52, 0x53, Op.lessthan, Op.verify_op, // 2 < 3
        0x53, 0x52, Op.greaterthan, Op.verify_op, // 3 > 2
        0x52, 0x52, Op.lessthanorequal, Op.verify_op, // 2 <= 2
        0x52, 0x52, Op.greaterthanorequal, Op.verify_op, // 2 >= 2
        0x51, 0x52, Op.numnotequal, Op.verify_op, // 1 != 2
        0x51, 0x52, Op.booland, Op.verify_op, // 1 && 2
        0x00, 0x51, Op.boolor, Op.verify_op, // 0 || 1
        0x55, Op.zero_not_equal, // 5 != 0
    };
    try verify(&test_ctx.ws, &.{}, &arith_lock, null_checker(), .{});

    // Stack manipulation: TOALT/FROMALT, 2DUP, 3DUP, 2OVER, 2ROT, 2SWAP, ROT, SWAP, TUCK, NIP,
    // IFDUP, DEPTH, SIZE, PICK, ROLL.
    const stack_lock = [_]u8{
        0x51, 0x52, Op.toaltstack, Op.fromaltstack, // 1 2
        Op.swap, // 2 1
        Op.tuck, // 1 2 1
        Op.nip, // 1 1
        Op.two_dup, // 1 1 1 1
        Op.two_drop, // 1 1
        0x53, // 1 1 3
        Op.rot, // 1 3 1
        Op.three_dup, // 1 3 1 1 3 1
        Op.two_rot, // 1 1 3 1 1 3
        Op.two_swap, // 1 1 1 3 3 1
        Op.two_over, // 1 1 1 3 3 1 1 3
        0x52, Op.pick, // copies depth 2 (1) -> top is 1
        Op.ifdup, // duplicates 1
        Op.size, // pushes 1
        Op.depth, // pushes 11
        0x5b, Op.numequalverify, // 11 == 11
        0x03, Op.roll, // roll depth 3 (3) to top
        0x53, Op.numequal,
    };
    try verify(&test_ctx.ws, &.{}, &stack_lock, null_checker(), .{});
}

test "CLTV timelock consensus rules and boundary transitions" {
    const t = std.testing;
    // Height lock: <500> OP_CLTV OP_DROP OP_1
    const lock_h500 = [_]u8{ 0x02, 0xf4, 0x01, Op.checklocktimeverify, Op.drop, Op.one };
    // Satisfied when tx_lock_time >= 500 and sequence != 0xffffffff.
    try verify(&test_ctx.ws, &.{}, &lock_h500, null_checker(), .{
        .tx_lock_time = 500,
        .input_sequence = sequence_final - 1,
    });
    try verify(&test_ctx.ws, &.{}, &lock_h500, null_checker(), .{
        .tx_lock_time = 499_999_999,
        .input_sequence = 0,
    });
    // Fails if sequence is final.
    try t.expectError(
        Error.UnsatisfiedLockTime,
        verify(&test_ctx.ws, &.{}, &lock_h500, null_checker(), .{
            .tx_lock_time = 500,
            .input_sequence = sequence_final,
        }),
    );
    // Fails if tx_lock_time < required.
    try t.expectError(
        Error.UnsatisfiedLockTime,
        verify(&test_ctx.ws, &.{}, &lock_h500, null_checker(), .{
            .tx_lock_time = 499,
            .input_sequence = 0,
        }),
    );
    // Fails on height vs timestamp threshold mismatch (500_000_000).
    try t.expectError(
        Error.UnsatisfiedLockTime,
        verify(&test_ctx.ws, &.{}, &lock_h500, null_checker(), .{
            .tx_lock_time = locktime_threshold,
            .input_sequence = 0,
        }),
    );
    // Timestamp lock at 5-byte u32 max (0xffffffff = [0xff, 0xff, 0xff, 0xff, 0x00]).
    const lock_u32_max = [_]u8{
        0x05, 0xff, 0xff, 0xff, 0xff, 0x00, Op.checklocktimeverify, Op.drop, Op.one,
    };
    try verify(&test_ctx.ws, &.{}, &lock_u32_max, null_checker(), .{
        .tx_lock_time = std.math.maxInt(u32),
        .input_sequence = 0,
    });
    // 5-byte value > u32 max (2^32) cannot be satisfied by any u32 tx_lock_time.
    const lock_u32_over = [_]u8{
        0x05, 0x00, 0x00, 0x00, 0x00, 0x01, Op.checklocktimeverify, Op.drop, Op.one,
    };
    try t.expectError(
        Error.UnsatisfiedLockTime,
        verify(&test_ctx.ws, &.{}, &lock_u32_over, null_checker(), .{
            .tx_lock_time = std.math.maxInt(u32),
            .input_sequence = 0,
        }),
    );
    // Negative locktime rejected.
    try t.expectError(
        Error.NegativeLockTime,
        verify(&test_ctx.ws, &.{Op.one_negate}, &.{Op.checklocktimeverify}, null_checker(), .{
            .tx_lock_time = 0,
            .input_sequence = 0,
        }),
    );
    // 6-byte locktime overflows 5-byte ScriptNum bound.
    try t.expectError(
        Error.ScriptNumOverflow,
        verify(
            &test_ctx.ws,
            &.{ 0x06, 1, 0, 0, 0, 0, 0 },
            &.{Op.checklocktimeverify},
            null_checker(),
            .{ .tx_lock_time = 100, .input_sequence = 0 },
        ),
    );
    // OP_NOP3 (0xb2, CSV in Bitcoin) is a NOP in Zcash consensus, discouraged only by policy.
    try verify(&test_ctx.ws, &.{Op.one}, &.{Op.nop3}, null_checker(), .{});
    try t.expectError(
        Error.DiscourageUpgradableNops,
        verify(&test_ctx.ws, &.{Op.one}, &.{Op.nop3}, null_checker(), .{
            .policy = .{ .discourage_upgradable_nops = true },
        }),
    );
}

test "consensus bounds: script size, push size, op count, stack depth, multisig limits" {
    const t = std.testing;
    // Script size: 10000 allowed, 10001 rejected.
    var big_script: [max_script_size + 1]u8 = @splat(Op.zero);
    big_script[max_script_size - 1] = Op.one;
    try t.expectError(
        Error.ScriptSizeExceeded,
        verify(&test_ctx.ws, &.{}, &big_script, null_checker(), .{}),
    );

    // Push size: 520 allowed, 521 rejected even in unexecuted branch.
    var push_520: [3 + max_element_size]u8 = undefined;
    push_520[0] = Op.pushdata2;
    std.mem.writeInt(u16, push_520[1..3], max_element_size, .little);
    @memset(push_520[3..], 0xaa);
    try verify(
        &test_ctx.ws,
        &push_520,
        &.{ Op.size, 0x02, 0x08, 0x02, Op.numequal },
        null_checker(),
        .{},
    );

    var push_521: [1 + 3 + max_element_size + 1 + 2]u8 = undefined;
    push_521[0] = Op.@"if";
    push_521[1] = Op.pushdata2;
    std.mem.writeInt(u16, push_521[2..4], max_element_size + 1, .little);
    @memset(push_521[4 .. 4 + max_element_size + 1], 0xbb);
    push_521[4 + max_element_size + 1] = Op.endif;
    push_521[4 + max_element_size + 2] = Op.one;
    try t.expectError(
        Error.PushSizeExceeded,
        verify(&test_ctx.ws, &.{Op.zero}, &push_521, null_checker(), .{}),
    );

    // Op count: 201 NOPs allowed, 202 NOPs rejected (even in unexecuted branch).
    var ops_201: [max_ops_per_script + 1]u8 = @splat(Op.nop);
    ops_201[max_ops_per_script] = Op.one;
    try verify(&test_ctx.ws, &.{}, &ops_201, null_checker(), .{});

    var ops_202: [max_ops_per_script + 2]u8 = @splat(Op.nop);
    ops_202[max_ops_per_script + 1] = Op.one;
    try t.expectError(
        Error.OpCountExceeded,
        verify(&test_ctx.ws, &.{}, &ops_202, null_checker(), .{}),
    );

    // Stack depth: 1000 allowed, 1001 rejected; combined stack + altstack bounded at 1000.
    var push_1000: [max_stack_depth]u8 = @splat(Op.one);
    try verify(&test_ctx.ws, &push_1000, &.{}, null_checker(), .{});
    try t.expectError(
        Error.StackSizeExceeded,
        verify(&test_ctx.ws, &push_1000, &.{Op.one}, null_checker(), .{}),
    );
    // Moving 1 item to altstack keeps combined depth 1000, so another push still exceeds 1000.
    try t.expectError(
        Error.StackSizeExceeded,
        verify(&test_ctx.ws, &push_1000, &.{ Op.toaltstack, Op.one }, null_checker(), .{}),
    );
    // OP_PICK at depth 1000 succeeds (pops index first, then pushes copy -> stays 1000).
    push_1000[max_stack_depth - 1] = Op.zero;
    try verify(&test_ctx.ws, &push_1000, &.{Op.pick}, null_checker(), .{});

    // Multisig >20 pubkeys rejected; 20 pubkeys + 180 prior ops (total 201) ok, 181 fails (202).
    try t.expectError(
        Error.PubKeyCount,
        verify(&test_ctx.ws, &.{ 0x01, 21 }, &.{Op.checkmultisig}, null_checker(), .{}),
    );
    var ms_unlock: [24]u8 = undefined;
    ms_unlock[0] = Op.zero; // dummy
    ms_unlock[1] = Op.zero; // m = 0
    @memset(ms_unlock[2..22], Op.one); // 20 pubkeys
    ms_unlock[22] = 0x01;
    ms_unlock[23] = 20; // n = 20
    var ms_ok_lock: [181]u8 = @splat(Op.nop);
    ms_ok_lock[180] = Op.checkmultisig; // 180 + 1 + 20 = 201
    try verify(&test_ctx.ws, &ms_unlock, &ms_ok_lock, null_checker(), .{});
    var ms_bad_lock: [182]u8 = @splat(Op.nop);
    ms_bad_lock[181] = Op.checkmultisig; // 181 + 1 + 20 = 202
    try t.expectError(
        Error.OpCountExceeded,
        verify(&test_ctx.ws, &ms_unlock, &ms_bad_lock, null_checker(), .{}),
    );
}

test "P2PKH, P2PK, multisig, P2SH redeem, DER/LowS/StrictEnc, and ZIP-248 SigHashAllOnly" {
    const t = std.testing;
    // 1. P2PKH known-answer hash160 vector & callback verification.
    const pk_hash = transparent_crypto.hash160(&sample_compressed_pubkey);
    const p2pkh_lock = [_]u8{ Op.dup, Op.hash160, 0x14 } ++ pk_hash ++ [_]u8{
        Op.equalverify, Op.checksig,
    };
    const p2pkh_unlock = [_]u8{@intCast(sample_low_s_sig.len)} ++ sample_low_s_sig ++
        [_]u8{@intCast(sample_compressed_pubkey.len)} ++ sample_compressed_pubkey;

    var mock: MockCheckerState = .{
        .expected_sig = &sample_low_s_sig,
        .expected_pubkey = &sample_compressed_pubkey,
        .expected_script_code = &p2pkh_lock,
        .accept = true,
    };
    const checker: Checker = .{ .ctx = @ptrCast(&mock), .verify = mock_verify };
    try verify(&test_ctx.ws, &p2pkh_unlock, &p2pkh_lock, checker, .{});
    try t.expectEqual(@as(u32, 1), mock.call_count);
    try t.expectEqual(@as(u8, 0x01), mock.last_sig_type);

    // Invalid signature authorization returns EvalFalse (not silent pass).
    mock.accept = false;
    try t.expectError(
        Error.EvalFalse,
        verify(&test_ctx.ws, &p2pkh_unlock, &p2pkh_lock, checker, .{}),
    );

    // High-S passes Zcash consensus, fails under policy.low_s.
    const high_s_unlock = [_]u8{@intCast(sample_high_s_sig.len)} ++ sample_high_s_sig ++
        [_]u8{@intCast(sample_compressed_pubkey.len)} ++ sample_compressed_pubkey;
    mock.expected_sig = &sample_high_s_sig;
    mock.accept = true;
    try verify(&test_ctx.ws, &high_s_unlock, &p2pkh_lock, checker, .{});
    try t.expectError(
        Error.SigHighS,
        verify(&test_ctx.ws, &high_s_unlock, &p2pkh_lock, checker, .{
            .policy = .{ .low_s = true },
        }),
    );

    // Malformed DER aborts even before OP_NOT (BIP-66 consensus).
    var bad_der = sample_low_s_sig;
    bad_der[0] = 0x31;
    const bad_der_unlock = [_]u8{@intCast(bad_der.len)} ++ bad_der;
    try t.expectError(
        Error.SigDer,
        verify(
            &test_ctx.ws,
            &bad_der_unlock,
            &.{ 0x01, 0x00, Op.checksig, Op.not },
            null_checker(),
            .{},
        ),
    );
    // Empty signature is NOT a DER abort: OP_CHECKSIG pushes false -> OP_NOT -> true.
    try verify(
        &test_ctx.ws,
        &.{Op.zero},
        &.{ 0x01, 0x00, Op.checksig, Op.not },
        null_checker(),
        .{},
    );

    // ZIP-248 SigHashAllOnly rejects non-0x01 hash type even if signature is unchecked/negated.
    var anyonecanpay_sig = sample_low_s_sig;
    anyonecanpay_sig[anyonecanpay_sig.len - 1] = 0x81;
    const acp_unlock = [_]u8{@intCast(anyonecanpay_sig.len)} ++ anyonecanpay_sig;
    try verify(
        &test_ctx.ws,
        &acp_unlock,
        &.{ 0x01, 0x00, Op.checksig, Op.not },
        null_checker(),
        .{},
    );
    try t.expectError(
        Error.SigHashNotAll,
        verify(
            &test_ctx.ws,
            &acp_unlock,
            &.{ 0x01, 0x00, Op.checksig, Op.not },
            null_checker(),
            .{ .sighash_all_only = true },
        ),
    );

    // 2. P2SH 2-of-3 multisig: verifies script_code == redeem_script, push-only, NULLDUMMY,
    //    CLEANSTACK, and accurate P2SH sigop counting.
    const pk2 = [_]u8{0x02} ++ [_]u8{0x22} ** 32;
    const pk3 = [_]u8{0x03} ++ [_]u8{0x33} ** 32;
    const redeem = [_]u8{0x52} ++
        [_]u8{33} ++ sample_compressed_pubkey ++
        [_]u8{33} ++ pk2 ++
        [_]u8{33} ++ pk3 ++
        [_]u8{ 0x53, Op.checkmultisig };
    const redeem_hash = transparent_crypto.hash160(&redeem);
    const p2sh_lock = [_]u8{ Op.hash160, 0x14 } ++ redeem_hash ++ [_]u8{Op.equal};
    try t.expect(is_p2sh(&p2sh_lock));

    var p2sh_unlock_buf: [512]u8 = undefined;
    var ulen: usize = 0;
    p2sh_unlock_buf[ulen] = Op.zero; // dummy
    ulen += 1;
    p2sh_unlock_buf[ulen] = @intCast(sample_low_s_sig.len);
    ulen += 1;
    @memcpy(p2sh_unlock_buf[ulen .. ulen + sample_low_s_sig.len], &sample_low_s_sig);
    ulen += sample_low_s_sig.len;
    p2sh_unlock_buf[ulen] = @intCast(sample_high_s_sig.len);
    ulen += 1;
    @memcpy(p2sh_unlock_buf[ulen .. ulen + sample_high_s_sig.len], &sample_high_s_sig);
    ulen += sample_high_s_sig.len;
    p2sh_unlock_buf[ulen] = Op.pushdata1;
    p2sh_unlock_buf[ulen + 1] = @intCast(redeem.len);
    ulen += 2;
    @memcpy(p2sh_unlock_buf[ulen .. ulen + redeem.len], &redeem);
    ulen += redeem.len;
    const p2sh_unlock = p2sh_unlock_buf[0..ulen];

    try t.expectEqual(@as(u32, 3), p2sh_sig_op_count(p2sh_unlock, &p2sh_lock));
    try t.expectEqual(@as(u32, 20), sig_op_count(&redeem, false));
    try t.expectEqual(@as(u32, 3), sig_op_count(&redeem, true));

    var p2sh_mock: MockCheckerState = .{
        .expected_script_code = &redeem,
        .accept = true,
    };
    const p2sh_checker: Checker = .{ .ctx = @ptrCast(&p2sh_mock), .verify = mock_verify };
    try verify(&test_ctx.ws, p2sh_unlock, &p2sh_lock, p2sh_checker, .{
        .policy = .{ .null_dummy = true, .clean_stack = true },
    });
    try t.expectEqual(@as(u32, 2), p2sh_mock.call_count);

    // Non-empty dummy allowed by consensus, rejected by policy.null_dummy.
    var bad_dummy = p2sh_unlock_buf;
    bad_dummy[0] = Op.one;
    try verify(&test_ctx.ws, bad_dummy[0..ulen], &p2sh_lock, p2sh_checker, .{});
    try t.expectError(
        Error.SigNullDummy,
        verify(&test_ctx.ws, bad_dummy[0..ulen], &p2sh_lock, p2sh_checker, .{
            .policy = .{ .null_dummy = true },
        }),
    );

    // Non-push-only unlock spending P2SH must fail with SigPushOnly.
    const non_push_redeem = [_]u8{Op.one};
    const non_push_hash = transparent_crypto.hash160(&non_push_redeem);
    const non_push_lock = [_]u8{ Op.hash160, 0x14 } ++ non_push_hash ++ [_]u8{Op.equal};
    const non_push_unlock = [_]u8{ Op.nop, 0x01, Op.one };
    try t.expectError(
        Error.SigPushOnly,
        verify(&test_ctx.ws, &non_push_unlock, &non_push_lock, null_checker(), .{}),
    );

    // P2SH empty redeem script: [OP_1, OP_0] pops empty redeem leaving OP_1 (clean);
    // [OP_1, OP_1, OP_0] leaves 2 items -> passes consensus, fails policy.clean_stack.
    const empty_hash = transparent_crypto.hash160(&.{});
    const empty_p2sh_lock = [_]u8{ Op.hash160, 0x14 } ++ empty_hash ++ [_]u8{Op.equal};
    try verify(&test_ctx.ws, &.{ Op.one, Op.zero }, &empty_p2sh_lock, null_checker(), .{
        .policy = .{ .clean_stack = true },
    });
    try verify(&test_ctx.ws, &.{ Op.one, Op.one, Op.zero }, &empty_p2sh_lock, null_checker(), .{});
    try t.expectError(
        Error.CleanStack,
        verify(&test_ctx.ws, &.{ Op.one, Op.one, Op.zero }, &empty_p2sh_lock, null_checker(), .{
            .policy = .{ .clean_stack = true },
        }),
    );

    // Policy STRICTENC rejects bad pubkeys and undefined hashtypes, accepts defined ones.
    const strict_opts: Options = .{ .policy = .{ .strict_encoding = true } };
    var bad_ht_sig = sample_low_s_sig;
    bad_ht_sig[bad_ht_sig.len - 1] = 0x84;
    const bad_ht_unlock = [_]u8{@intCast(bad_ht_sig.len)} ++ bad_ht_sig ++
        [_]u8{@intCast(sample_compressed_pubkey.len)} ++ sample_compressed_pubkey;
    try t.expectError(
        Error.SigHashType,
        verify(&test_ctx.ws, &bad_ht_unlock, &.{Op.checksig}, null_checker(), strict_opts),
    );
    const bad_pk_unlock = [_]u8{@intCast(sample_low_s_sig.len)} ++ sample_low_s_sig ++
        [_]u8{ 0x02, 0x05, 0x01 };
    try t.expectError(
        Error.PubKeyType,
        verify(&test_ctx.ws, &bad_pk_unlock, &.{Op.checksig}, null_checker(), strict_opts),
    );

    // Multisig edge cases: 0-of-0 succeeds; out-of-order 2-of-2 fails; SigHashAllOnly
    // rejects non-ALL 2nd signature even when 1st check already failed.
    try verify(
        &test_ctx.ws,
        &.{ Op.zero, Op.zero, Op.zero },
        &.{Op.checkmultisig},
        null_checker(),
        .{},
    );
    const ms2_lock = [_]u8{ 0x52, 1, 0x00, 1, 0x00, 0x52, Op.checkmultisig, Op.not };
    const ms2_unlock = [_]u8{Op.zero} ++
        [_]u8{@intCast(sample_low_s_sig.len)} ++ sample_low_s_sig ++
        [_]u8{@intCast(anyonecanpay_sig.len)} ++ anyonecanpay_sig;
    try verify(&test_ctx.ws, &ms2_unlock, &ms2_lock, null_checker(), .{});
    try t.expectError(
        Error.SigHashNotAll,
        verify(&test_ctx.ws, &ms2_unlock, &ms2_lock, null_checker(), .{
            .sighash_all_only = true,
        }),
    );
}

test "hash opcodes match independent NIST / Zcash known-answer vectors" {
    const t = std.testing;
    // SHA-1("abc") = a9993e364706816aba3e25717850c26c9cd0d89d
    const sha1_abc = [_]u8{
        0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
        0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
    };
    // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    const sha256_abc = [_]u8{
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde,
        0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    // RIPEMD-160("abc") = 8eb208f7e05d987a9b044a8e98c6b087f15a0bfc
    const ripemd_abc = [_]u8{
        0x8e, 0xb2, 0x08, 0xf7, 0xe0, 0x5d, 0x98, 0x7a, 0x9b, 0x04,
        0x4a, 0x8e, 0x98, 0xc6, 0xb0, 0x87, 0xf1, 0x5a, 0x0b, 0xfc,
    };
    // HASH160("abc") = bb1be98c142444d7a56aa3981c3942a978e4dc33
    const hash160_abc = [_]u8{
        0xbb, 0x1b, 0xe9, 0x8c, 0x14, 0x24, 0x44, 0xd7, 0xa5, 0x6a,
        0xa3, 0x98, 0x1c, 0x39, 0x42, 0xa9, 0x78, 0xe4, 0xdc, 0x33,
    };
    // HASH256("abc") = 4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358
    const hash256_abc = [_]u8{
        0x4f, 0x8b, 0x42, 0xc2, 0x2d, 0xd3, 0x72, 0x9b, 0x51, 0x9b, 0xa6, 0xf6,
        0x8d, 0x2d, 0xa7, 0xcc, 0x5b, 0x2d, 0x60, 0x6d, 0x05, 0xda, 0xed, 0x5a,
        0xd5, 0x12, 0x8c, 0xc0, 0x3e, 0x6c, 0x63, 0x58,
    };
    const push_abc = [_]u8{ 0x03, 'a', 'b', 'c' };
    try verify(
        &test_ctx.ws,
        &push_abc,
        &([_]u8{ Op.sha1, 20 } ++ sha1_abc ++ [_]u8{Op.equal}),
        null_checker(),
        .{},
    );
    try verify(
        &test_ctx.ws,
        &push_abc,
        &([_]u8{ Op.sha256, 32 } ++ sha256_abc ++ [_]u8{Op.equal}),
        null_checker(),
        .{},
    );
    try verify(
        &test_ctx.ws,
        &push_abc,
        &([_]u8{ Op.ripemd160, 20 } ++ ripemd_abc ++ [_]u8{Op.equal}),
        null_checker(),
        .{},
    );
    // Prefix with OP_NOP so it tests raw OP_HASH160 rather than triggering P2SH redeem.
    try verify(
        &test_ctx.ws,
        &push_abc,
        &([_]u8{ Op.nop, Op.hash160, 20 } ++ hash160_abc ++ [_]u8{Op.equal}),
        null_checker(),
        .{},
    );
    // Without OP_NOP, exact `OP_HASH160 <20> OP_EQUAL` triggers P2SH redeem of "abc"
    // (0x61=OP_NOP, 0x62=OP_VER -> BadOpcode).
    try t.expectError(
        Error.BadOpcode,
        verify(
            &test_ctx.ws,
            &push_abc,
            &([_]u8{ Op.hash160, 20 } ++ hash160_abc ++ [_]u8{Op.equal}),
            null_checker(),
            .{},
        ),
    );
    try verify(
        &test_ctx.ws,
        &push_abc,
        &([_]u8{ Op.hash256, 32 } ++ hash256_abc ++ [_]u8{Op.equal}),
        null_checker(),
        .{},
    );

    // Real mainnet blocks 0..9 coinbase output scripts: block 0 has P2PK (1 sigop);
    // blocks 1..9 have P2PK miner output (1 sigop) and P2SH Founders' Reward output (0 sigops).
    const block0 = @embedFile("../../testdata/mainnet/main-0.bin");
    const genesis_p2pk = block0[block0.len - 4 - 67 .. block0.len - 4];
    try t.expect(!is_p2sh(genesis_p2pk));
    try t.expectEqual(@as(u32, 1), sig_op_count(genesis_p2pk, false));

    const blocks_1_to_9 = [_][]const u8{
        @embedFile("../../testdata/mainnet/main-1.bin"),
        @embedFile("../../testdata/mainnet/main-2.bin"),
        @embedFile("../../testdata/mainnet/main-3.bin"),
        @embedFile("../../testdata/mainnet/main-4.bin"),
        @embedFile("../../testdata/mainnet/main-5.bin"),
        @embedFile("../../testdata/mainnet/main-6.bin"),
        @embedFile("../../testdata/mainnet/main-7.bin"),
        @embedFile("../../testdata/mainnet/main-8.bin"),
        @embedFile("../../testdata/mainnet/main-9.bin"),
    };
    for (blocks_1_to_9) |blk| {
        const fr_script = blk[blk.len - 4 - 23 .. blk.len - 4];
        try t.expect(is_p2sh(fr_script));
        try t.expectEqual(@as(u32, 0), sig_op_count(fr_script, false));
    }
}

test "seeded property tests: malformed/truncated scripts, DER mutations, and slot invariants" {
    const t = std.testing;
    var prng = std.Random.DefaultPrng.init(0x5a63_6173_685f_5363);
    const rng = prng.random();

    // 1. Random & truncated bytecode never violates VM invariants or panics.
    var unlock_buf: [256]u8 = undefined;
    var lock_buf: [256]u8 = undefined;
    var iter: u32 = 0;
    while (iter < 1_000) : (iter += 1) {
        const ulen = rng.uintAtMost(usize, unlock_buf.len);
        const llen = rng.uintAtMost(usize, lock_buf.len);
        rng.bytes(unlock_buf[0..ulen]);
        rng.bytes(lock_buf[0..llen]);
        const unlock = unlock_buf[0..ulen];
        const lock = lock_buf[0..llen];
        const opts: Options = .{
            .tx_lock_time = rng.int(u32),
            .input_sequence = rng.int(u32),
            .sighash_all_only = rng.boolean(),
            .policy = .{
                .strict_encoding = rng.boolean(),
                .low_s = rng.boolean(),
                .null_dummy = rng.boolean(),
                .sig_push_only = rng.boolean(),
                .minimal_data = rng.boolean(),
                .discourage_upgradable_nops = rng.boolean(),
                .clean_stack = rng.boolean(),
            },
        };
        _ = verify(&test_ctx.ws, unlock, lock, null_checker(), opts) catch {};
        _ = sig_op_count(lock, false);
        _ = sig_op_count(lock, true);
        _ = p2sh_sig_op_count(unlock, lock);
    }

    // 2. Every truncation prefix of a pushdata instruction fails decoding/verification.
    const truncated_pushes = [_][]const u8{
        &.{ 0x05, 0xaa, 0xbb },
        &.{Op.pushdata1},
        &.{ Op.pushdata1, 0x04, 0x01, 0x02 },
        &.{ Op.pushdata2, 0x01 },
        &.{ Op.pushdata2, 0x04, 0x00, 0x01 },
        &.{ Op.pushdata4, 0x01, 0x00, 0x00 },
        &.{ Op.pushdata4, 0xff, 0xff, 0xff, 0xff, 0x00 },
    };
    for (truncated_pushes) |bad| {
        try t.expect(!is_push_only(bad));
        try t.expectError(Error.BadOpcode, verify(&test_ctx.ws, &.{}, bad, null_checker(), .{}));
    }

    // 3. Every strict truncation of a valid DER signature fails BIP-66 validation.
    var len: usize = 1;
    while (len < sample_low_s_sig.len) : (len += 1) {
        try t.expect(!is_valid_der_signature(sample_low_s_sig[0..len]));
    }
    try t.expect(is_valid_der_signature(&sample_low_s_sig));
    try t.expect(is_low_s_der_signature(&sample_low_s_sig));
    try t.expect(is_valid_der_signature(&sample_high_s_sig));
    try t.expect(!is_low_s_der_signature(&sample_high_s_sig));

    // 4. Seeded ScriptNum arithmetic invariants: ADD/SUB cancellation and round-trip.
    var k: u32 = 0;
    while (k < 200) : (k += 1) {
        const a: i64 = rng.intRangeAtMost(i64, -1_000_000_000, 1_000_000_000);
        const b: i64 = rng.intRangeAtMost(i64, -1_000_000_000, 1_000_000_000);
        var ab: [9]u8 = undefined;
        var bb: [9]u8 = undefined;
        var sb: [9]u8 = undefined;
        const al = serialize_script_num(a, &ab);
        const bl = serialize_script_num(b, &bb);
        const sl = serialize_script_num(a + b, &sb);
        var script_buf: [64]u8 = undefined;
        var pos: usize = 0;
        if (al == 0) {
            script_buf[pos] = Op.zero;
            pos += 1;
        } else {
            script_buf[pos] = al;
            pos += 1;
            @memcpy(script_buf[pos .. pos + al], ab[0..al]);
            pos += al;
        }
        if (bl == 0) {
            script_buf[pos] = Op.zero;
            pos += 1;
        } else {
            script_buf[pos] = bl;
            pos += 1;
            @memcpy(script_buf[pos .. pos + bl], bb[0..bl]);
            pos += bl;
        }
        script_buf[pos] = Op.add;
        pos += 1;
        if (sl == 0) {
            script_buf[pos] = Op.zero;
            pos += 1;
        } else {
            script_buf[pos] = sl;
            pos += 1;
            @memcpy(script_buf[pos .. pos + sl], sb[0..sl]);
            pos += sl;
        }
        script_buf[pos] = Op.numequal;
        pos += 1;
        try verify(&test_ctx.ws, &.{}, script_buf[0..pos], null_checker(), .{});
    }
}

test "multisig key-order semantics, BIP-66 DER malformed corpus, and workspace reuse" {
    const t = std.testing;
    // Key-bound checker: accepts (sample_low_s_sig, pk1) and (sample_high_s_sig, pk3) only.
    const pk1 = sample_compressed_pubkey;
    const pk2 = [_]u8{0x02} ++ [_]u8{0x22} ** 32;
    const pk3 = [_]u8{0x03} ++ [_]u8{0x33} ** 32;
    const PairChecker = struct {
        k1: []const u8,
        k3: []const u8,
        fn verify_fn(ctx: *const anyopaque, sig: []const u8, pk: []const u8, _: []const u8) bool {
            const self: *const @This() = @ptrCast(@alignCast(ctx));
            assert(sig.len > 0);
            assert(pk.len <= max_element_size);
            if (std.mem.eql(u8, sig, &sample_low_s_sig) and std.mem.eql(u8, pk, self.k1)) {
                return true;
            }
            if (std.mem.eql(u8, sig, &sample_high_s_sig) and std.mem.eql(u8, pk, self.k3)) {
                return true;
            }
            return false;
        }
    };
    const pair_ctx: PairChecker = .{ .k1 = &pk1, .k3 = &pk3 };
    const checker: Checker = .{ .ctx = @ptrCast(&pair_ctx), .verify = PairChecker.verify_fn };

    const lock_2of3 = [_]u8{0x52} ++
        [_]u8{33} ++ pk1 ++
        [_]u8{33} ++ pk2 ++
        [_]u8{33} ++ pk3 ++
        [_]u8{ 0x53, Op.checkmultisigverify, Op.one };

    // In-order (sig1 for pk1, sig3 for pk3) succeeds.
    const unlock_ok = [_]u8{Op.zero} ++
        [_]u8{@intCast(sample_low_s_sig.len)} ++ sample_low_s_sig ++
        [_]u8{@intCast(sample_high_s_sig.len)} ++ sample_high_s_sig;
    try verify(&test_ctx.ws, &unlock_ok, &lock_2of3, checker, .{});

    // Reversed order (sig3, sig1) fails OP_CHECKMULTISIGVERIFY.
    const unlock_swapped = [_]u8{Op.zero} ++
        [_]u8{@intCast(sample_high_s_sig.len)} ++ sample_high_s_sig ++
        [_]u8{@intCast(sample_low_s_sig.len)} ++ sample_low_s_sig;
    try t.expectError(
        Error.VerifyFailed,
        verify(&test_ctx.ws, &unlock_swapped, &lock_2of3, checker, .{}),
    );

    // Missing dummy item fails InvalidStackOperation; m > n fails SigCount.
    const unlock_no_dummy = [_]u8{@intCast(sample_low_s_sig.len)} ++ sample_low_s_sig ++
        [_]u8{@intCast(sample_high_s_sig.len)} ++ sample_high_s_sig;
    try t.expectError(
        Error.InvalidStackOperation,
        verify(&test_ctx.ws, &unlock_no_dummy, &lock_2of3, checker, .{}),
    );
    try t.expectError(
        Error.SigCount,
        verify(
            &test_ctx.ws,
            &.{ Op.zero, Op.zero, Op.zero, 0x52, 0x01, 0x00, Op.one },
            &.{Op.checkmultisig},
            null_checker(),
            .{},
        ),
    );

    // BIP-66 malformed DER corpus (including hashtype byte): all must fail.
    const malformed_ders = [_][]const u8{
        &.{0x01}, // hashtype only
        &.{ 0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01, 0x01 }, // zero-len R
        &.{ 0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x00, 0x01 }, // zero-len S
        &.{ 0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01, 0x01 }, // negative R
        &.{ 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x80, 0x01 }, // negative S
        &.{ 0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01, 0x01 }, // redundant 0 R
        &.{ 0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x01, 0x01 }, // redundant 0 S
        &.{ 0x30, 0x06, 0x03, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01 }, // bad R tag
        &.{ 0x30, 0x06, 0x02, 0x01, 0x01, 0x03, 0x01, 0x01, 0x01 }, // bad S tag
        &.{ 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00, 0x01 }, // trailing byte
    };
    for (malformed_ders) |bad| {
        try t.expect(!is_valid_der_signature(bad));
    }
    // Minimal valid DER with necessary leading 0x00 for high-bit positive integer.
    const valid_min_der = [_]u8{ 0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01, 0x01 };
    try t.expect(is_valid_der_signature(&valid_min_der));

    // Repeated Workspace reuse across pass/fail transitions keeps invariants intact.
    try verify(&test_ctx.ws, &unlock_ok, &lock_2of3, checker, .{});
    try t.expectError(
        Error.VerifyFailed,
        verify(&test_ctx.ws, &unlock_swapped, &lock_2of3, checker, .{}),
    );
    try verify(&test_ctx.ws, &unlock_ok, &lock_2of3, checker, .{});
}
