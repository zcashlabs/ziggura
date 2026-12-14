//! ZIP 273 Post-Quantum (PQ) transparent UTXO representation (namespace 9), bounded
//! namespace-9 overlay table, PQ input scanning, PQ sigop accounting, and bounded
//! stack-only ZIP 273 PQ Script VM backed by native Bonsai (`bonsai.zig`).
//!
//! Protocol specifications and provenance:
//! - Draft ZIP 273 ("Post-Quantum Transparent Protocol", MIT license,
//!   `../zips/zips/zip-0273.md`): PQ outputs (`format = 0`, `scheme = 1`), shared outpoint
//!   numbering, coin-kind isolation, input script push-only minimal encoding, body commitment
//!   `BLAKE2b-256("ZcashIP273Script", body)`, PQ checking opcodes (`0xba`..`0xbc`), check
//!   budget, 520-byte operand limits, `MINIMALIF`, clean stack, and PQ sigop counting.
//! - Draft ZIP 274 ("Bonsai: Post-Quantum Hash-Based Signatures", MIT license): ZPQ-B2SB-160
//!   40-byte public keys, 7,812-byte signatures, and `"ZcashT"` signing context.
//! - Draft ZIP 248 ("Version 7 Transactions", MIT license): transparent bundle encoding and
//!   Variant 0 PQ signature digest (`S.4b` + `S.7`).
//! - Semantic edge cases cross-checked against `zcash_script` (`../common/crates/zcash_script/
//!   src/pq.rs`, MIT OR Apache-2.0) and `zakura-state` (`../zakura/crates/zakura-state/src/
//!   service/check/utxo.rs`, MIT OR Apache-2.0).
//!
//! Core guarantees: zero heap allocation, zero recursion, zero hidden I/O, fixed caller-owned
//! workspace memory, explicit error sets, and fail-closed validation on unknown parameters.
const std = @import("std");
const assert = std.debug.assert;
const Sha256 = std.crypto.hash.sha2.Sha256;
const c = @import("../../common/root.zig").codec;
const idx = @import("../index/root.zig");
const script = @import("../../consensus/root.zig").script;
const sigops = @import("../../consensus/root.zig").sigops;
const bonsai = @import("../../crypto/root.zig").bonsai;
const v7 = @import("../../chain/root.zig").v7;
const bridge = @import("bridge.zig");

const Op = script.Op;

/// Reserved `index.Key[0]` namespace for PQ transparent UTXOs (distinct from legacy ns 0).
pub const pq_utxo_namespace: u8 = 9;
/// Canonical encoded PQ lock payload stored inside `idx.Coin.script`:
/// `format[1] || scheme[1] || commitment[32]`.
pub const pq_lock_bytes: u32 = 34;

pub const max_input_script_bytes: u32 = bonsai.max_input_script_bytes;
pub const max_argument_bytes: u32 = bonsai.max_argument_bytes;
pub const max_body_bytes: u32 = bonsai.max_body_bytes;
pub const max_stack_bytes: u32 = bonsai.max_stack_bytes;
pub const max_stack_depth: u32 = script.max_stack_depth;
pub const max_ops_per_script: u32 = script.max_ops_per_script;
pub const max_operand_bytes: u32 = script.max_element_size;
pub const max_input_checks: u32 = bonsai.max_input_checks;
pub const op_checkpqsig: u8 = bonsai.op_checkpqsig;
pub const op_checkpqsigverify: u8 = bonsai.op_checkpqsigverify;
pub const op_checkpqsigadd: u8 = bonsai.op_checkpqsigadd;

const pool_capacity: u16 = @intCast(max_stack_depth + 4);
const max_num_size_default: u8 = 4;
const max_num_size_locktime: u8 = 5;
const max_probes = idx.max_probes;

// Static read-only 1-byte payloads for OP_1NEGATE (index 0) and OP_1..OP_16 (indices 1..16).
const small_int_bytes = [17]u8{
    0x81, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
};

comptime {
    assert(pq_utxo_namespace == 9);
    assert(pq_lock_bytes == 1 + 1 + bonsai.commitment_bytes);
    assert(max_input_script_bytes == 174_080);
    assert(max_argument_bytes == 7_812);
    assert(max_body_bytes == 10_000);
    assert(max_stack_bytes == 1_048_576);
    assert(max_stack_depth == 1_000);
    assert(max_ops_per_script == 201);
    assert(max_operand_bytes == 520);
    assert(max_input_checks == 20);
    assert(op_checkpqsig == 0xba);
    assert(op_checkpqsigverify == 0xbb);
    assert(op_checkpqsigadd == 0xbc);
    assert(small_int_bytes[0] == 0x81);
    assert(small_int_bytes[16] == 16);
}

pub const Error = idx.Error || sigops.Error || error{
    UnsupportedPqStorage,
    InvalidPqLockEncoding,
    UnsupportedPqScheme,
    PqInputSizeExceeded,
    PqPushSizeExceeded,
    PqPushEncoding,
    PqTruncatedPush,
    PqNotPushOnly,
    PqMissingBody,
    PqCommitmentMismatch,
    PqLegacyCheckSig,
    PqMultisig,
    Pq160BitHash,
    PqCopyOpcode,
    PqDupSize,
    PqOperandSize,
    PqMinimalIf,
    PqCheckBudget,
    PqPubKeySize,
    PqSignatureSize,
    PqNullFail,
    ScriptSizeExceeded,
    PushSizeExceeded,
    OpCountExceeded,
    StackSizeExceeded,
    StackBytesExceeded,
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
    CleanStack,
    EvalFalse,
};

/// Decoded PQ output lock fields stored inside a namespace-9 `idx.Coin`.
pub const PqLock = struct {
    format: u8,
    scheme: u8,
    commitment: c.Hash,
};

/// Value-owned PQ UTXO record returned by namespace-9 lookup/spend without dangling lock slices.
pub const PqCoin = struct {
    amount: i64,
    height: u32,
    coinbase: bool,
    lock: PqLock,

    pub fn to_pq_spent(self: PqCoin) Error!v7.PqSpent {
        if (self.amount < 0 or self.amount > c.max_money) return error.InvalidPqLockEncoding;
        if (!bonsai.is_supported_output(self.lock.format, self.lock.scheme)) {
            return error.UnsupportedPqScheme;
        }
        assert(self.amount >= 0);
        assert(self.lock.format == bonsai.pq_format_0);
        return .{
            .value = @intCast(self.amount),
            .format = self.lock.format,
            .scheme = self.lock.scheme,
            .commitment = self.lock.commitment,
        };
    }
};

/// Builds a namespace-9 `idx.Key` for a PQ transparent outpoint `(hash, index)`.
pub fn pq_outpoint(hash: c.Hash, index: u32) idx.Key {
    var key: idx.Key = undefined;
    key[0] = pq_utxo_namespace;
    @memcpy(key[1..33], &hash);
    std.mem.writeInt(u32, key[33..37], index, .little);
    assert(key[0] == pq_utxo_namespace);
    assert(std.mem.readInt(u32, key[33..37], .little) == index);
    return key;
}

/// Serializes `(format, scheme, commitment)` into the canonical 34-byte namespace-9 lock payload.
pub fn encode_pq_lock(lock: PqLock) [pq_lock_bytes]u8 {
    comptime assert(pq_lock_bytes == 34);
    var out: [pq_lock_bytes]u8 = undefined;
    out[0] = lock.format;
    out[1] = lock.scheme;
    @memcpy(out[2..34], &lock.commitment);
    assert(out[0] == lock.format);
    assert(out[1] == lock.scheme);
    return out;
}

/// Decodes a 34-byte namespace-9 PQ lock payload back into `PqLock`.
pub fn decode_pq_lock(bytes: []const u8) Error!PqLock {
    if (bytes.len != pq_lock_bytes) return error.InvalidPqLockEncoding;
    const out: PqLock = .{
        .format = bytes[0],
        .scheme = bytes[1],
        .commitment = bytes[2..34].*,
    };
    assert(out.commitment.len == 32);
    assert(bytes.len == pq_lock_bytes);
    return out;
}

/// Converts a stored namespace-9 `idx.Coin` into a `v7.PqSpent` digest record.
pub fn coin_to_pq_spent(coin: idx.Coin) Error!v7.PqSpent {
    if (coin.amount < 0 or coin.amount > c.max_money) return error.InvalidPqLockEncoding;
    const lock = try decode_pq_lock(coin.script);
    if (!bonsai.is_supported_output(lock.format, lock.scheme)) return error.UnsupportedPqScheme;
    assert(coin.amount >= 0);
    assert(lock.format == bonsai.pq_format_0);
    return .{
        .value = @intCast(coin.amount),
        .format = lock.format,
        .scheme = lock.scheme,
        .commitment = lock.commitment,
    };
}

// -----------------------------------------------------------------------------
// Bounded Namespace-9 PQ UTXO Overlay Table (mirrors `index.zig` for ns 9)
// -----------------------------------------------------------------------------

const PqTag = enum(u8) { empty, present, erased };

const PqEntry = struct {
    amount: i64 = 0,
    height: u32 = 0,
    coinbase: bool = false,
    lock: [pq_lock_bytes]u8 = @splat(0),
};

const PqCell = struct {
    key: idx.Key = @splat(0),
    tag: PqTag = .empty,
    value: PqEntry = .{},
};

const PqWrite = struct {
    slot: u32,
    cell: PqCell,
};

const PqSearch = struct {
    slot: u32,
    found: bool,
};

pub const PqTableLimits = struct {
    cells: u32 = 1 << 14,
    changes: u32 = 1 << 12,
};

/// Compile-time bounded backing storage for a namespace-9 PQ UTXO table.
pub fn PqTableStorage(comptime limits: PqTableLimits) type {
    comptime {
        assert(limits.cells >= 4 and std.math.isPowerOfTwo(limits.cells));
        assert(limits.changes >= 1 and limits.changes <= limits.cells);
    }
    return struct {
        table: [limits.cells]PqCell,
        mapping: [limits.cells]u32,
        writes: [limits.changes]PqWrite,

        pub fn init(self: *@This(), tip: c.Hash) PqTable {
            @memset(&self.table, .{});
            @memset(&self.mapping, 0);
            const out: PqTable = .{
                .stamp = .{ .generation = 0, .tip = tip },
                .table = &self.table,
                .mapping = &self.mapping,
                .writes = &self.writes,
            };
            assert(out.live == 0);
            assert(out.state == .idle);
            return out;
        }
    };
}

/// Bounded namespace-9 PQ UTXO overlay mirroring `idx.Index` prepare/publish/discard/undo.
/// Used when `idx.Index` restricts `insert`/`lookup` to namespace 0; drop-in replaceable by
/// `PqStorage.index_namespace_9` once `index.zig` permits `key[0] == 9`.
pub const PqTable = struct {
    stamp: idx.Stamp,
    table: []PqCell,
    mapping: []u32,
    writes: []PqWrite,
    live: u32 = 0,
    state: enum { idle, preparing, published } = .idle,
    changed: u32 = 0,
    pending_live: u32 = 0,
    prior: idx.Stamp = .{ .generation = 0, .tip = c.zero },
    prior_live: u32 = 0,

    pub fn begin(self: *PqTable, parent: idx.Stamp) idx.Error!void {
        assert(self.state != .preparing);
        if (!self.stamp.same(parent)) return error.StaleParent;
        if (parent.generation == std.math.maxInt(u64)) return error.GenerationExhausted;
        self.changed = 0;
        self.pending_live = self.live;
        self.prior = parent;
        self.prior_live = self.live;
        self.state = .preparing;
        assert(self.stamp.same(self.prior));
    }

    fn at(self: *const PqTable, slot: u32, overlay: bool) *const PqCell {
        assert(slot < self.table.len);
        if (!overlay or self.mapping[slot] == 0) return &self.table[slot];
        const change = self.mapping[slot] - 1;
        assert(change < self.changed);
        assert(self.writes[change].slot == slot);
        return &self.writes[change].cell;
    }

    fn locate(self: *const PqTable, key: *const idx.Key, overlay: bool) idx.Error!PqSearch {
        assert(!overlay or self.state == .preparing);
        assert(std.math.isPowerOfTwo(self.table.len));
        const mask: u32 = @intCast(self.table.len - 1);
        const hash: u32 = @truncate(std.hash.Wyhash.hash(0, key));
        var empty: ?u32 = null;
        for (0..@min(self.table.len, max_probes)) |i| {
            const slot = idx.probe_slot(hash, mask, i);
            const cell = self.at(slot, overlay);
            switch (cell.tag) {
                .empty => return .{ .slot = empty orelse slot, .found = false },
                .erased => if (empty == null) {
                    empty = slot;
                },
                .present => if (std.mem.eql(u8, &cell.key, key)) {
                    return .{ .slot = slot, .found = true };
                },
            }
        }
        if (empty) |slot| return .{ .slot = slot, .found = false };
        return error.IndexCapacity;
    }

    fn put(self: *PqTable, slot: u32, cell: PqCell) idx.Error!void {
        assert(self.state == .preparing);
        assert(slot < self.table.len);
        if (self.mapping[slot] == 0) {
            if (self.changed == self.writes.len) return error.WriteCapacity;
            self.changed += 1;
            self.mapping[slot] = self.changed;
        }
        self.writes[self.mapping[slot] - 1] = .{ .slot = slot, .cell = cell };
        assert(self.at(slot, true).tag == cell.tag);
    }

    pub fn insert(self: *PqTable, key: idx.Key, coin: idx.Coin) Error!void {
        assert(key[0] == pq_utxo_namespace);
        assert(coin.amount >= 0 and coin.amount <= c.max_money);
        if (coin.script.len != pq_lock_bytes) return error.InvalidPqLockEncoding;
        const result = try self.locate(&key, true);
        if (result.found) return error.AlreadyPresent;
        try self.put(result.slot, .{
            .key = key,
            .tag = .present,
            .value = .{
                .amount = coin.amount,
                .height = coin.height,
                .coinbase = coin.coinbase,
                .lock = coin.script[0..pq_lock_bytes].*,
            },
        });
        self.pending_live += 1;
        assert(self.pending_live <= self.table.len);
    }

    pub fn lookup(self: *const PqTable, key: idx.Key, overlay: bool) idx.Error!idx.Coin {
        assert(key[0] == pq_utxo_namespace);
        const result = try self.locate(&key, overlay);
        if (!result.found) return error.MissingCoin;
        const val = &self.at(result.slot, overlay).value;
        assert(val.amount >= 0 and val.amount <= c.max_money);
        return .{
            .amount = val.amount,
            .height = val.height,
            .coinbase = val.coinbase,
            .script = &val.lock,
        };
    }

    pub fn spend(self: *PqTable, key: idx.Key) Error!PqCoin {
        assert(self.state == .preparing);
        assert(key[0] == pq_utxo_namespace);
        const result = try self.locate(&key, true);
        if (!result.found) return error.MissingCoin;
        // Copy value before erasing the overlay slot so no slice into `writes` dangles.
        const val = self.at(result.slot, true).value;
        const lock = try decode_pq_lock(&val.lock);
        try self.put(result.slot, .{ .tag = .erased });
        self.pending_live -= 1;
        return .{
            .amount = val.amount,
            .height = val.height,
            .coinbase = val.coinbase,
            .lock = lock,
        };
    }

    pub fn discard(self: *PqTable) void {
        assert(self.state == .preparing);
        for (self.writes[0..self.changed]) |write| self.mapping[write.slot] = 0;
        self.changed = 0;
        self.state = .idle;
        assert(self.live == self.prior_live);
    }

    pub fn publish(self: *PqTable, child: c.Hash) void {
        assert(self.state == .preparing);
        assert(self.stamp.same(self.prior));
        for (self.writes[0..self.changed]) |*write| {
            std.mem.swap(PqCell, &self.table[write.slot], &write.cell);
            self.mapping[write.slot] = 0;
        }
        self.live = self.pending_live;
        self.stamp = .{ .generation = self.prior.generation + 1, .tip = child };
        self.state = .published;
        assert(self.stamp.generation == self.prior.generation + 1);
    }

    pub fn undo_last(self: *PqTable, child: idx.Stamp) idx.Error!void {
        if (self.state != .published) return error.NoUndo;
        if (!self.stamp.same(child)) return error.WrongChild;
        for (self.writes[0..self.changed]) |*write| {
            std.mem.swap(PqCell, &self.table[write.slot], &write.cell);
        }
        self.live = self.prior_live;
        self.stamp = self.prior;
        self.changed = 0;
        self.state = .idle;
        assert(self.stamp.same(self.prior));
        assert(self.live == self.prior_live);
    }
};

/// Selects how namespace-9 PQ UTXOs are stored during `v7_ledger.apply`.
pub const PqStorage = union(enum) {
    /// Fail closed with `error.UnsupportedPqStorage` on any PQ input or output.
    disabled,
    /// Use `idx.Index` directly with namespace-9 keys (needs `index.zig` to allow `key[0] == 9`).
    index_namespace_9,
    /// Use a caller-owned bounded `PqTable` overlay synchronized with `idx.Index`.
    table: *PqTable,

    pub fn is_enabled(self: PqStorage) bool {
        comptime assert(@intFromEnum(std.meta.Tag(PqStorage).disabled) == 0);
        const enabled = self != .disabled;
        assert(enabled == (self == .index_namespace_9 or self == .table));
        return enabled;
    }

    pub fn has_coin(
        self: PqStorage,
        index: *const idx.Index,
        hash: c.Hash,
        out_idx: u32,
    ) Error!bool {
        assert(index.state == .preparing);
        const key = pq_outpoint(hash, out_idx);
        assert(key[0] == pq_utxo_namespace);
        return switch (self) {
            .disabled => false,
            .index_namespace_9 => blk: {
                _ = index.lookup(key, true) catch |err| switch (err) {
                    error.MissingCoin => break :blk false,
                    else => return err,
                };
                break :blk true;
            },
            .table => |tbl| blk: {
                _ = tbl.lookup(key, true) catch |err| switch (err) {
                    error.MissingCoin => break :blk false,
                    else => return err,
                };
                break :blk true;
            },
        };
    }

    pub fn insert_coin(
        self: PqStorage,
        index: *idx.Index,
        hash: c.Hash,
        out_idx: u32,
        coin: idx.Coin,
    ) Error!void {
        assert(index.state == .preparing);
        const key = pq_outpoint(hash, out_idx);
        assert(key[0] == pq_utxo_namespace);
        switch (self) {
            .disabled => return error.UnsupportedPqStorage,
            .index_namespace_9 => try index.insert(key, coin),
            .table => |tbl| try tbl.insert(key, coin),
        }
    }

    pub fn spend_coin(
        self: PqStorage,
        index: *idx.Index,
        hash: c.Hash,
        out_idx: u32,
    ) Error!PqCoin {
        assert(index.state == .preparing);
        const key = pq_outpoint(hash, out_idx);
        assert(key[0] == pq_utxo_namespace);
        return switch (self) {
            .disabled => error.UnsupportedPqStorage,
            .index_namespace_9 => blk: {
                const raw = try index.spend(key);
                const lock = try decode_pq_lock(raw.script);
                break :blk .{
                    .amount = raw.amount,
                    .height = raw.height,
                    .coinbase = raw.coinbase,
                    .lock = lock,
                };
            },
            .table => |tbl| try tbl.spend(key),
        };
    }
};

// -----------------------------------------------------------------------------
// ZIP 273 PQ Input Scanning, Commitment Check, and Sigop Counting
// -----------------------------------------------------------------------------

const PushedValue = struct {
    bytes: []const u8,
    rest: []const u8,
};

/// Result of scanning a push-only ZIP 273 PQ input script without executing it.
pub const ScannedPqInput = struct {
    arguments_raw: []const u8,
    body: []const u8,
    input_len: u32,
    push_count: u16,
};

fn is_minimal_pq_push(opcode: u8, payload: []const u8) bool {
    assert(opcode >= 0x01 and opcode <= Op.pushdata4);
    assert(payload.len <= max_input_script_bytes);
    return switch (opcode) {
        Op.pushdata1 => payload.len >= 0x4c,
        Op.pushdata2 => payload.len >= 0x100,
        Op.pushdata4 => payload.len >= 0x10000,
        else => blk: {
            if (payload.len == 1) {
                const byte = payload[0];
                if (byte == 0x81 or (byte >= 1 and byte <= 16)) break :blk false;
            }
            break :blk true;
        },
    };
}

fn read_pq_push(bytes: []const u8, max_len: u32) Error!PushedValue {
    assert(max_len <= max_input_script_bytes);
    if (bytes.len == 0) return error.PqTruncatedPush;
    const opcode = bytes[0];
    var rest = bytes[1..];
    if (opcode == Op.zero) {
        return .{ .bytes = &.{}, .rest = rest };
    }
    if (opcode == Op.one_negate) {
        return .{ .bytes = small_int_bytes[0..1], .rest = rest };
    }
    if (opcode >= Op.one and opcode <= Op.sixteen) {
        const idx_small: usize = opcode - Op.one + 1;
        return .{ .bytes = small_int_bytes[idx_small .. idx_small + 1], .rest = rest };
    }
    if (opcode < 0x01 or opcode > Op.pushdata4) {
        return error.PqNotPushOnly;
    }
    const len: u32 = try decode_push_len(opcode, &rest);
    if (len > max_len) return error.PqPushSizeExceeded;
    if (rest.len < len) return error.PqTruncatedPush;
    const payload = rest[0..len];
    if (!is_minimal_pq_push(opcode, payload)) return error.PqPushEncoding;
    assert(payload.len <= max_len);
    return .{ .bytes = payload, .rest = rest[len..] };
}

fn decode_push_len(opcode: u8, rest: *[]const u8) Error!u32 {
    assert(opcode >= 0x01 and opcode <= Op.pushdata4);
    if (opcode <= 0x4b) {
        assert(opcode >= 1);
        return opcode;
    }
    if (opcode == Op.pushdata1) {
        if (rest.len < 1) return error.PqTruncatedPush;
        const n: u32 = rest.*[0];
        rest.* = rest.*[1..];
        return n;
    }
    if (opcode == Op.pushdata2) {
        if (rest.len < 2) return error.PqTruncatedPush;
        const n: u32 = std.mem.readInt(u16, rest.*[0..2], .little);
        rest.* = rest.*[2..];
        return n;
    }
    assert(opcode == Op.pushdata4);
    if (rest.len < 4) return error.PqTruncatedPush;
    const n = std.mem.readInt(u32, rest.*[0..4], .little);
    rest.* = rest.*[4..];
    return n;
}

/// Scans a ZIP 273 PQ `input_script` without allocating, locating the final pushed `body`
/// and raw `arguments` slice while checking input size, minimal pushes, push depth <= 1,000,
/// and `body.len <= 10,000`.
pub fn scan_input_script(input_script: []const u8) Error!ScannedPqInput {
    if (input_script.len > max_input_script_bytes) return error.PqInputSizeExceeded;
    var remaining = input_script;
    var args_end: usize = 0;
    var last_body: ?[]const u8 = null;
    var pushes: u16 = 0;
    while (remaining.len > 0) {
        if (pushes == max_stack_depth) return error.StackSizeExceeded;
        args_end = input_script.len - remaining.len;
        const pushed = try read_pq_push(remaining, max_input_script_bytes);
        remaining = pushed.rest;
        last_body = pushed.bytes;
        pushes += 1;
    }
    const body = last_body orelse return error.PqMissingBody;
    if (body.len > max_body_bytes) return error.ScriptSizeExceeded;
    assert(pushes >= 1 and pushes <= max_stack_depth);
    assert(args_end <= input_script.len);
    return .{
        .arguments_raw = input_script[0..args_end],
        .body = body,
        .input_len = @intCast(input_script.len),
        .push_count = pushes,
    };
}

/// Checks `format == 0`, `scheme == 1`, and `BLAKE2b-256("ZcashIP273Script", body) == commitment`.
pub fn verify_commitment(body: []const u8, spent: v7.PqSpent) Error!void {
    if (body.len > max_body_bytes) return error.ScriptSizeExceeded;
    if (!bonsai.is_supported_output(spent.format, spent.scheme)) {
        return error.UnsupportedPqScheme;
    }
    const computed = bonsai.body_commitment(body) catch return error.ScriptSizeExceeded;
    assert(computed.len == 32);
    assert(spent.commitment.len == 32);
    if (!std.mem.eql(u8, &computed, &spent.commitment)) {
        return error.PqCommitmentMismatch;
    }
}

const BodyInst = struct {
    opcode: u8,
    payload: []const u8,
    next_pc: u32,
};

fn decode_body_inst(body: []const u8, pc: u32) Error!BodyInst {
    assert(body.len <= max_body_bytes);
    assert(pc < body.len);
    const limit: u32 = @intCast(body.len);
    const opcode = body[pc];
    var cursor: u32 = pc + 1;
    var push_len: u32 = 0;
    if (opcode >= 0x01 and opcode <= 0x4b) {
        push_len = opcode;
    } else if (opcode == Op.pushdata1) {
        if (limit - cursor < 1) return error.BadOpcode;
        push_len = body[cursor];
        cursor += 1;
    } else if (opcode == Op.pushdata2) {
        if (limit - cursor < 2) return error.BadOpcode;
        push_len = std.mem.readInt(u16, body[cursor..][0..2], .little);
        cursor += 2;
    } else if (opcode == Op.pushdata4) {
        if (limit - cursor < 4) return error.BadOpcode;
        push_len = std.mem.readInt(u32, body[cursor..][0..4], .little);
        cursor += 4;
    }
    if (push_len > max_operand_bytes) return error.PushSizeExceeded;
    if (push_len > limit - cursor) return error.BadOpcode;
    const next_pc = cursor + push_len;
    assert(next_pc > pc and next_pc <= limit);
    return .{ .opcode = opcode, .payload = body[cursor..next_pc], .next_pc = next_pc };
}

fn is_pq_check_opcode(opcode: u8) bool {
    comptime assert(op_checkpqsig == 0xba and op_checkpqsigadd == 0xbc);
    const is_check = opcode == op_checkpqsig or
        opcode == op_checkpqsigverify or
        opcode == op_checkpqsigadd;
    assert(!is_check or (opcode >= op_checkpqsig and opcode <= op_checkpqsigadd));
    return is_check;
}

/// Counts PQ checking opcodes (`0xba`, `0xbb`, `0xbc`) across every branch of `body`,
/// matching `zcash_script::pq::signature_check_count` (stops on truncated or >520B push).
pub fn count_pq_check_opcodes(body: []const u8) u32 {
    if (body.len > max_body_bytes) return 0;
    const limit: u32 = @intCast(body.len);
    var pc: u32 = 0;
    var count: u32 = 0;
    while (pc < limit) {
        const inst = decode_body_inst(body, pc) catch break;
        if (is_pq_check_opcode(inst.opcode)) count += 1;
        pc = inst.next_pc;
    }
    assert(pc <= limit);
    assert(count <= limit);
    return count;
}

/// ZIP 273 PQ input signature operation contribution: `min(body_checks, check_budget(L))`.
pub fn input_sigops(body: []const u8, input_script_len: u32) u32 {
    const budget = bonsai.check_budget(input_script_len);
    const body_checks = count_pq_check_opcodes(body);
    const out = @min(body_checks, budget);
    assert(out <= max_input_checks);
    assert(out <= body_checks);
    return out;
}

fn check_refused_body_opcode(opcode: u8) Error!void {
    if (is_disabled_opcode(opcode)) return error.DisabledOpcode;
    switch (opcode) {
        Op.checksig, Op.checksigverify => return error.PqLegacyCheckSig,
        Op.checkmultisig, Op.checkmultisigverify => return error.PqMultisig,
        Op.ripemd160, Op.sha1, Op.hash160 => return error.Pq160BitHash,
        Op.two_dup, Op.three_dup, Op.over, Op.two_over, Op.pick, Op.tuck => {
            return error.PqCopyOpcode;
        },
        else => {},
    }
    assert(!is_disabled_opcode(opcode));
    assert(opcode != Op.checksig and opcode != Op.hash160);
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
    assert(!disabled or opcode > Op.sixteen);
    assert(!disabled or opcode <= Op.codeseparator);
    return disabled;
}

/// Static ZIP 273 body pre-check: size <= 10,000, valid pushes <= 520B, no disabled or
/// refused opcodes anywhere (executed or not).
pub fn check_body(body: []const u8) Error!void {
    if (body.len > max_body_bytes) return error.ScriptSizeExceeded;
    const limit: u32 = @intCast(body.len);
    var pc: u32 = 0;
    while (pc < limit) {
        const inst = try decode_body_inst(body, pc);
        try check_refused_body_opcode(inst.opcode);
        pc = inst.next_pc;
    }
    assert(pc == limit);
    assert(limit <= max_body_bytes);
}

// -----------------------------------------------------------------------------
// Bounded Zero-Heap ZIP 273 PQ Script VM
// -----------------------------------------------------------------------------

const PoolSlot = struct {
    len: u16,
    data: [max_operand_bytes]u8,
};

/// Each stack entry is either a zero-copy borrowed slice (input argument up to 7,812B, body
/// literal, or static small-int byte) or an owned <=520B slot in `ScriptWorkspace.pool`.
const StackEntry = union(enum) {
    borrowed: []const u8,
    slot: u16,
};

/// Callback interface for PQ signature verification and BIP-65 locktime checks inside the VM.
pub const PqChecker = struct {
    ctx: *const anyopaque,
    check_sig: *const fn (ctx: *const anyopaque, sig: []const u8, pk: []const u8) Error!bool,
    tx_lock_time: u32,
    input_sequence: u32,
};

/// Fixed caller-owned scratch (~540 KiB) for evaluating ZIP 273 PQ scripts with zero heap.
pub const ScriptWorkspace = struct {
    pool: [pool_capacity]PoolSlot,
    stack: [max_stack_depth]StackEntry,
    alt_stack: [max_stack_depth]StackEntry,
    free_slots: [pool_capacity]u16,
    cond_stack: [max_ops_per_script]bool,
    stack_len: u16,
    alt_len: u16,
    free_len: u16,
    cond_len: u16,
    cond_false_count: u16,
    op_count: u16,
    total_bytes: u32,
    checks_left: u32,

    pub fn reset(self: *ScriptWorkspace, check_budget: u32) void {
        self.stack_len = 0;
        self.alt_len = 0;
        self.free_len = pool_capacity;
        self.cond_len = 0;
        self.cond_false_count = 0;
        self.op_count = 0;
        self.total_bytes = 0;
        self.checks_left = check_budget;
        var slot: u16 = 0;
        while (slot < pool_capacity) : (slot += 1) {
            self.free_slots[slot] = slot;
        }
        self.assert_invariants();
        assert(self.free_len == pool_capacity);
    }

    fn assert_invariants(self: *const ScriptWorkspace) void {
        const active: u32 = @as(u32, self.stack_len) + @as(u32, self.alt_len);
        assert(active <= max_stack_depth);
        assert(self.free_len <= pool_capacity);
        assert(self.cond_false_count <= self.cond_len);
        assert(self.cond_len <= max_ops_per_script);
        assert(self.op_count <= max_ops_per_script);
    }

    fn should_exec(self: *const ScriptWorkspace) bool {
        self.assert_invariants();
        return self.cond_false_count == 0;
    }

    fn entry_bytes(self: *const ScriptWorkspace, entry: StackEntry) []const u8 {
        return switch (entry) {
            .borrowed => |s| s,
            .slot => |id| blk: {
                assert(id < pool_capacity);
                const item = &self.pool[id];
                assert(item.len <= max_operand_bytes);
                break :blk item.data[0..item.len];
            },
        };
    }

    fn alloc_slot(self: *ScriptWorkspace, bytes: []const u8) u16 {
        assert(bytes.len <= max_operand_bytes);
        assert(self.free_len > 0);
        self.free_len -= 1;
        const id = self.free_slots[self.free_len];
        assert(id < pool_capacity);
        self.pool[id].len = @intCast(bytes.len);
        if (bytes.len > 0) @memcpy(self.pool[id].data[0..bytes.len], bytes);
        return id;
    }

    fn release_entry(self: *ScriptWorkspace, entry: StackEntry) void {
        switch (entry) {
            .borrowed => {},
            .slot => |id| {
                assert(id < pool_capacity);
                assert(self.free_len < pool_capacity);
                self.pool[id].len = 0;
                self.free_slots[self.free_len] = id;
                self.free_len += 1;
            },
        }
    }

    fn check_limits(self: *const ScriptWorkspace) Error!void {
        const active: u32 = @as(u32, self.stack_len) + @as(u32, self.alt_len);
        if (active > max_stack_depth) return error.StackSizeExceeded;
        if (self.total_bytes > max_stack_bytes) return error.StackBytesExceeded;
        assert(active <= max_stack_depth);
        assert(self.total_bytes <= max_stack_bytes);
    }

    fn push_borrowed(self: *ScriptWorkspace, bytes: []const u8) Error!void {
        const active: u32 = @as(u32, self.stack_len) + @as(u32, self.alt_len);
        if (active >= max_stack_depth) return error.StackSizeExceeded;
        const added = @addWithOverflow(self.total_bytes, @as(u32, @intCast(bytes.len)));
        if (added[1] != 0 or added[0] > max_stack_bytes) return error.StackBytesExceeded;
        self.stack[self.stack_len] = .{ .borrowed = bytes };
        self.stack_len += 1;
        self.total_bytes = added[0];
        self.assert_invariants();
    }

    fn push_owned(self: *ScriptWorkspace, bytes: []const u8) Error!void {
        assert(bytes.len <= max_operand_bytes);
        const active: u32 = @as(u32, self.stack_len) + @as(u32, self.alt_len);
        if (active >= max_stack_depth) return error.StackSizeExceeded;
        const added = @addWithOverflow(self.total_bytes, @as(u32, @intCast(bytes.len)));
        if (added[1] != 0 or added[0] > max_stack_bytes) return error.StackBytesExceeded;
        const id = self.alloc_slot(bytes);
        self.stack[self.stack_len] = .{ .slot = id };
        self.stack_len += 1;
        self.total_bytes = added[0];
        self.assert_invariants();
    }

    fn push_bool(self: *ScriptWorkspace, val: bool) Error!void {
        assert(self.stack_len <= max_stack_depth);
        const bytes: []const u8 = if (val) small_int_bytes[1..2] else &.{};
        try self.push_borrowed(bytes);
        assert(self.stack_len >= 1);
    }

    fn push_num(self: *ScriptWorkspace, value: i64) Error!void {
        var buf: [9]u8 = undefined;
        const n = encode_script_num(value, &buf);
        assert(n <= 9);
        try self.push_owned(buf[0..n]);
        assert(self.stack_len >= 1);
    }

    fn peek(self: *const ScriptWorkspace, depth: u16) Error![]const u8 {
        self.assert_invariants();
        if (depth >= self.stack_len) return error.InvalidStackOperation;
        return self.entry_bytes(self.stack[self.stack_len - 1 - depth]);
    }

    fn drop_top(self: *ScriptWorkspace) Error!void {
        self.assert_invariants();
        if (self.stack_len == 0) return error.InvalidStackOperation;
        self.stack_len -= 1;
        const entry = self.stack[self.stack_len];
        const len: u32 = @intCast(self.entry_bytes(entry).len);
        assert(self.total_bytes >= len);
        self.total_bytes -= len;
        self.release_entry(entry);
    }

    fn bump_op_count(self: *ScriptWorkspace) Error!void {
        self.assert_invariants();
        if (self.op_count >= max_ops_per_script) return error.OpCountExceeded;
        self.op_count += 1;
        assert(self.op_count <= max_ops_per_script);
    }

    fn push_cond(self: *ScriptWorkspace, value: bool) void {
        assert(self.cond_len < max_ops_per_script);
        self.cond_stack[self.cond_len] = value;
        self.cond_len += 1;
        if (!value) self.cond_false_count += 1;
        self.assert_invariants();
    }

    fn flip_cond(self: *ScriptWorkspace) Error!void {
        self.assert_invariants();
        if (self.cond_len == 0) return error.UnbalancedConditional;
        const top = &self.cond_stack[self.cond_len - 1];
        if (top.*) {
            top.* = false;
            self.cond_false_count += 1;
        } else {
            top.* = true;
            assert(self.cond_false_count > 0);
            self.cond_false_count -= 1;
        }
    }

    fn pop_cond(self: *ScriptWorkspace) Error!void {
        self.assert_invariants();
        if (self.cond_len == 0) return error.UnbalancedConditional;
        self.cond_len -= 1;
        if (!self.cond_stack[self.cond_len]) {
            assert(self.cond_false_count > 0);
            self.cond_false_count -= 1;
        }
    }
};

fn cast_to_bool(bytes: []const u8) bool {
    assert(bytes.len <= max_argument_bytes);
    for (bytes, 0..) |byte, i| {
        if (byte != 0) {
            if (i == bytes.len - 1 and byte == 0x80) return false;
            return true;
        }
    }
    assert(bytes.len == 0 or bytes[bytes.len - 1] == 0);
    return false;
}

fn parse_script_num(bytes: []const u8, max_size: u8) Error!i64 {
    assert(max_size >= 1 and max_size <= 8);
    if (bytes.len == 0) return 0;
    if (bytes.len > max_size) return error.ScriptNumOverflow;
    // ZIP 273 always enforces MINIMALDATA for numeric operands.
    const last = bytes[bytes.len - 1];
    if ((last & 0x7f) == 0) {
        if (bytes.len <= 1 or (bytes[bytes.len - 2] & 0x80) == 0) {
            return error.MinimalData;
        }
    }
    var result: u64 = 0;
    for (bytes, 0..) |byte, i| {
        result |= @as(u64, byte) << @intCast(8 * i);
    }
    const shift: u6 = @intCast(8 * (bytes.len - 1));
    if ((last & 0x80) != 0) {
        const mag = result & ~(@as(u64, 0x80) << shift);
        assert(mag <= @as(u64, std.math.maxInt(i64)));
        return -@as(i64, @intCast(mag));
    }
    assert(result <= @as(u64, std.math.maxInt(i64)));
    return @intCast(result);
}

fn encode_script_num(value: i64, out: *[9]u8) u8 {
    assert(value != std.math.minInt(i64));
    if (value == 0) return 0;
    const negative = value < 0;
    var abs_val: u64 = if (negative) @intCast(-value) else @intCast(value);
    var len: u8 = 0;
    while (abs_val > 0) : (abs_val >>= 8) {
        out[len] = @truncate(abs_val & 0xff);
        len += 1;
    }
    if ((out[len - 1] & 0x80) != 0) {
        out[len] = if (negative) 0x80 else 0x00;
        len += 1;
    } else if (negative) {
        out[len - 1] |= 0x80;
    }
    assert(len >= 1 and len <= 9);
    return len;
}

fn load_input_arguments(ws: *ScriptWorkspace, arguments_raw: []const u8) Error!void {
    if (arguments_raw.len > max_input_script_bytes) return error.PqInputSizeExceeded;
    var remaining = arguments_raw;
    while (remaining.len > 0) {
        const pushed = try read_pq_push(remaining, max_argument_bytes);
        remaining = pushed.rest;
        try ws.push_borrowed(pushed.bytes);
    }
    try ws.check_limits();
    assert(remaining.len == 0);
}

/// Evaluates an authenticated ZIP 273 PQ `body` against raw push-only `arguments_raw`.
pub fn eval_pq_body(
    ws: *ScriptWorkspace,
    arguments_raw: []const u8,
    body: []const u8,
    check_budget: u32,
    checker: PqChecker,
) Error!void {
    if (arguments_raw.len > max_input_script_bytes) return error.PqInputSizeExceeded;
    if (body.len > max_body_bytes) return error.ScriptSizeExceeded;
    ws.reset(check_budget);
    try load_input_arguments(ws, arguments_raw);

    const limit: u32 = @intCast(body.len);
    var pc: u32 = 0;
    while (pc < limit) {
        const inst = try decode_body_inst(body, pc);
        pc = inst.next_pc;
        try check_refused_body_opcode(inst.opcode);
        if (inst.opcode > Op.sixteen) try ws.bump_op_count();
        try step_body_inst(ws, inst, checker);
        try ws.check_limits();
    }
    assert(pc == limit);
    if (ws.cond_len != 0) return error.UnbalancedConditional;
    if (ws.stack_len != 1) return error.CleanStack;
    if (!cast_to_bool(try ws.peek(0))) return error.EvalFalse;
}

fn step_body_inst(ws: *ScriptWorkspace, inst: BodyInst, checker: PqChecker) Error!void {
    const exec = ws.should_exec();
    if (inst.opcode <= Op.pushdata4) {
        if (exec) {
            if (inst.opcode != Op.zero and !is_minimal_pq_push(inst.opcode, inst.payload)) {
                return error.MinimalData;
            }
            try ws.push_borrowed(inst.payload);
        }
        return;
    }
    if (inst.opcode >= Op.@"if" and inst.opcode <= Op.endif) {
        return exec_control_op(ws, inst.opcode);
    }
    if (!exec) return;
    if (is_pq_check_opcode(inst.opcode)) {
        return exec_pq_check_op(ws, inst.opcode, checker);
    }
    return exec_active_op(ws, inst.opcode, checker);
}

fn exec_control_op(ws: *ScriptWorkspace, opcode: u8) Error!void {
    assert(opcode >= Op.@"if" and opcode <= Op.endif);
    switch (opcode) {
        Op.@"if", Op.notif => {
            var branch_exec = false;
            if (ws.should_exec()) {
                if (ws.stack_len == 0) return error.UnbalancedConditional;
                const top = try ws.peek(0);
                // ZIP 273 MINIMALIF: executed IF/NOTIF accepts ONLY "" or [0x01].
                if (top.len > 1 or (top.len == 1 and top[0] != 1)) {
                    return error.PqMinimalIf;
                }
                branch_exec = top.len == 1;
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

fn exec_pq_check_op(ws: *ScriptWorkspace, opcode: u8, checker: PqChecker) Error!void {
    assert(ws.should_exec());
    assert(is_pq_check_opcode(opcode));
    if (opcode == op_checkpqsigadd) {
        if (ws.stack_len < 3) return error.InvalidStackOperation;
        const pk = try ws.peek(0);
        const count = try parse_script_num(try ws.peek(1), max_num_size_default);
        const sig = try ws.peek(2);
        const signed = try charge_and_check_pq(ws, sig, pk, checker);
        try ws.drop_top();
        try ws.drop_top();
        try ws.drop_top();
        try ws.push_num(count + @as(i64, @intFromBool(signed)));
        return;
    }
    if (ws.stack_len < 2) return error.InvalidStackOperation;
    const pk = try ws.peek(0);
    const sig = try ws.peek(1);
    const signed = try charge_and_check_pq(ws, sig, pk, checker);
    try ws.drop_top();
    try ws.drop_top();
    if (opcode == op_checkpqsig) {
        try ws.push_bool(signed);
    } else if (!signed) {
        return error.VerifyFailed;
    }
}

fn charge_and_check_pq(
    ws: *ScriptWorkspace,
    sig: []const u8,
    pk: []const u8,
    checker: PqChecker,
) Error!bool {
    assert(ws.should_exec());
    if (sig.len == 0) {
        // Declined signature is free, but a malformed public key STILL aborts!
        _ = try checker.check_sig(checker.ctx, sig, pk);
        return false;
    }
    if (ws.checks_left == 0) return error.PqCheckBudget;
    ws.checks_left -= 1;
    const valid = try checker.check_sig(checker.ctx, sig, pk);
    if (!valid) return error.PqNullFail;
    assert(valid);
    return true;
}

fn exec_active_op(ws: *ScriptWorkspace, opcode: u8, checker: PqChecker) Error!void {
    assert(ws.should_exec());
    assert(opcode > Op.pushdata4);
    if (opcode == Op.one_negate) return ws.push_borrowed(small_int_bytes[0..1]);
    if (opcode >= Op.one and opcode <= Op.sixteen) {
        const i: usize = opcode - Op.one + 1;
        return ws.push_borrowed(small_int_bytes[i .. i + 1]);
    }
    if (opcode == Op.nop or opcode == Op.nop1 or (opcode >= Op.nop3 and opcode <= Op.nop10)) {
        return;
    }
    if (opcode == Op.verify_op) return exec_verify_op(ws);
    if (opcode == Op.@"return") return error.OpReturn;
    if ((opcode >= Op.toaltstack and opcode <= Op.tuck) or opcode == Op.size) {
        return exec_stack_op(ws, opcode);
    }
    if (opcode == Op.equal or opcode == Op.equalverify) {
        return exec_equal_op(ws, opcode == Op.equalverify);
    }
    if (opcode >= Op.one_add and opcode <= Op.zero_not_equal) {
        return exec_unary_num_op(ws, opcode);
    }
    if (opcode >= Op.add and opcode <= Op.max) {
        return exec_binary_num_op(ws, opcode);
    }
    if (opcode == Op.within) return exec_within_op(ws);
    if (opcode == Op.sha256 or opcode == Op.hash256) return exec_hash_op(ws, opcode);
    if (opcode == Op.checklocktimeverify) return exec_cltv(ws, checker);
    return error.BadOpcode;
}

fn require_bounded_top(ws: *const ScriptWorkspace, count: u16, dup_err: bool) Error!void {
    assert(count >= 1 and count <= 6);
    if (ws.stack_len < count) return error.InvalidStackOperation;
    var i: u16 = 0;
    while (i < count) : (i += 1) {
        if ((try ws.peek(i)).len > max_operand_bytes) {
            return if (dup_err) error.PqDupSize else error.PqOperandSize;
        }
    }
    assert(i == count);
}

fn exec_verify_op(ws: *ScriptWorkspace) Error!void {
    try require_bounded_top(ws, 1, false);
    const ok = cast_to_bool(try ws.peek(0));
    try ws.drop_top();
    if (!ok) return error.VerifyFailed;
    ws.assert_invariants();
}

fn exec_stack_op(ws: *ScriptWorkspace, opcode: u8) Error!void {
    ws.assert_invariants();
    switch (opcode) {
        Op.toaltstack => {
            if (ws.stack_len == 0) return error.InvalidStackOperation;
            ws.stack_len -= 1;
            ws.alt_stack[ws.alt_len] = ws.stack[ws.stack_len];
            ws.alt_len += 1;
        },
        Op.fromaltstack => {
            if (ws.alt_len == 0) return error.InvalidStackOperation;
            ws.alt_len -= 1;
            ws.stack[ws.stack_len] = ws.alt_stack[ws.alt_len];
            ws.stack_len += 1;
        },
        Op.depth => try ws.push_num(@intCast(ws.stack_len)),
        Op.drop => try ws.drop_top(),
        Op.two_drop => {
            if (ws.stack_len < 2) return error.InvalidStackOperation;
            try ws.drop_top();
            try ws.drop_top();
        },
        Op.nip => {
            if (ws.stack_len < 2) return error.InvalidStackOperation;
            const victim = ws.stack[ws.stack_len - 2];
            const vlen: u32 = @intCast(ws.entry_bytes(victim).len);
            assert(ws.total_bytes >= vlen);
            ws.total_bytes -= vlen;
            ws.release_entry(victim);
            ws.stack[ws.stack_len - 2] = ws.stack[ws.stack_len - 1];
            ws.stack_len -= 1;
        },
        Op.size => {
            if (ws.stack_len == 0) return error.InvalidStackOperation;
            try ws.push_num(@intCast((try ws.peek(0)).len));
        },
        Op.dup, Op.ifdup => try exec_dup_op(ws, opcode == Op.ifdup),
        Op.swap, Op.rot, Op.two_swap, Op.two_rot, Op.roll => try exec_reorder_op(ws, opcode),
        else => unreachable,
    }
    ws.assert_invariants();
}

fn exec_dup_op(ws: *ScriptWorkspace, conditional: bool) Error!void {
    // ZIP 273: IFDUP rejects >520B items whether or not they are true.
    try require_bounded_top(ws, 1, true);
    const top = try ws.peek(0);
    assert(top.len <= max_operand_bytes);
    if (!conditional or cast_to_bool(top)) {
        var copy: [max_operand_bytes]u8 = undefined;
        if (top.len > 0) @memcpy(copy[0..top.len], top);
        try ws.push_owned(copy[0..top.len]);
    }
    ws.assert_invariants();
}

fn exec_reorder_op(ws: *ScriptWorkspace, opcode: u8) Error!void {
    const stack = &ws.stack;
    ws.assert_invariants();
    switch (opcode) {
        Op.swap => {
            try require_bounded_top(ws, 2, false);
            const n = ws.stack_len;
            std.mem.swap(StackEntry, &stack[n - 1], &stack[n - 2]);
        },
        Op.rot => {
            try require_bounded_top(ws, 3, false);
            const n = ws.stack_len;
            const saved = stack[n - 3];
            stack[n - 3] = stack[n - 2];
            stack[n - 2] = stack[n - 1];
            stack[n - 1] = saved;
        },
        Op.two_swap => {
            try require_bounded_top(ws, 4, false);
            const n = ws.stack_len;
            std.mem.swap(StackEntry, &stack[n - 4], &stack[n - 2]);
            std.mem.swap(StackEntry, &stack[n - 3], &stack[n - 1]);
        },
        Op.two_rot => {
            try require_bounded_top(ws, 6, false);
            const n = ws.stack_len;
            const a = stack[n - 6];
            const b = stack[n - 5];
            stack[n - 6] = stack[n - 4];
            stack[n - 5] = stack[n - 3];
            stack[n - 4] = stack[n - 2];
            stack[n - 3] = stack[n - 1];
            stack[n - 2] = a;
            stack[n - 1] = b;
        },
        Op.roll => try exec_roll_op(ws),
        else => unreachable,
    }
    ws.assert_invariants();
}

fn exec_roll_op(ws: *ScriptWorkspace) Error!void {
    if (ws.stack_len == 0) return error.InvalidStackOperation;
    const depth_signed = try parse_script_num(try ws.peek(0), max_num_size_default);
    if (depth_signed < 0) return error.InvalidStackOperation;
    const depth: u32 = @intCast(depth_signed);
    if (depth + 1 >= ws.stack_len) return error.InvalidStackOperation;
    // ZIP 273: `0 ROLL` moves nothing so checks nothing; `n > 0` bounds all `n + 1` moved items.
    if (depth > 0) {
        var i: u16 = 1;
        while (i <= depth + 1) : (i += 1) {
            if ((try ws.peek(i)).len > max_operand_bytes) return error.PqOperandSize;
        }
    }
    try ws.drop_top();
    if (depth == 0) return;
    const target_idx: usize = ws.stack_len - 1 - @as(usize, depth);
    const lifted = ws.stack[target_idx];
    var pos: usize = target_idx;
    while (pos + 1 < ws.stack_len) : (pos += 1) {
        ws.stack[pos] = ws.stack[pos + 1];
    }
    ws.stack[ws.stack_len - 1] = lifted;
    ws.assert_invariants();
}

fn exec_equal_op(ws: *ScriptWorkspace, verify_flag: bool) Error!void {
    try require_bounded_top(ws, 2, false);
    const equal = std.mem.eql(u8, try ws.peek(1), try ws.peek(0));
    try ws.drop_top();
    try ws.drop_top();
    if (verify_flag) {
        if (!equal) return error.VerifyFailed;
    } else {
        try ws.push_bool(equal);
    }
    ws.assert_invariants();
}

fn exec_unary_num_op(ws: *ScriptWorkspace, opcode: u8) Error!void {
    if (ws.stack_len == 0) return error.InvalidStackOperation;
    const x = try parse_script_num(try ws.peek(0), max_num_size_default);
    try ws.drop_top();
    const res: i64 = switch (opcode) {
        Op.one_add => x + 1,
        Op.one_sub => x - 1,
        Op.negate => -x,
        Op.abs => if (x < 0) -x else x,
        Op.not => if (x == 0) 1 else 0,
        Op.zero_not_equal => if (x != 0) 1 else 0,
        else => unreachable,
    };
    try ws.push_num(res);
    assert(ws.stack_len >= 1);
}

fn exec_binary_num_op(ws: *ScriptWorkspace, opcode: u8) Error!void {
    if (ws.stack_len < 2) return error.InvalidStackOperation;
    const b = try parse_script_num(try ws.peek(0), max_num_size_default);
    const a = try parse_script_num(try ws.peek(1), max_num_size_default);
    try ws.drop_top();
    try ws.drop_top();
    if (opcode == Op.numequalverify) {
        if (a != b) return error.VerifyFailed;
        return;
    }
    const res: i64 = switch (opcode) {
        Op.add => a + b,
        Op.sub => a - b,
        Op.booland => @intFromBool(a != 0 and b != 0),
        Op.boolor => @intFromBool(a != 0 or b != 0),
        Op.numequal => @intFromBool(a == b),
        Op.numnotequal => @intFromBool(a != b),
        Op.lessthan => @intFromBool(a < b),
        Op.greaterthan => @intFromBool(a > b),
        Op.lessthanorequal => @intFromBool(a <= b),
        Op.greaterthanorequal => @intFromBool(a >= b),
        Op.min => @min(a, b),
        Op.max => @max(a, b),
        else => unreachable,
    };
    try ws.push_num(res);
    assert(ws.stack_len >= 1);
}

fn exec_within_op(ws: *ScriptWorkspace) Error!void {
    if (ws.stack_len < 3) return error.InvalidStackOperation;
    const hi = try parse_script_num(try ws.peek(0), max_num_size_default);
    const lo = try parse_script_num(try ws.peek(1), max_num_size_default);
    const x = try parse_script_num(try ws.peek(2), max_num_size_default);
    try ws.drop_top();
    try ws.drop_top();
    try ws.drop_top();
    try ws.push_bool(x >= lo and x < hi);
    assert(ws.stack_len >= 1);
}

fn exec_hash_op(ws: *ScriptWorkspace, opcode: u8) Error!void {
    assert(opcode == Op.sha256 or opcode == Op.hash256);
    try require_bounded_top(ws, 1, false);
    const data = try ws.peek(0);
    var first: [32]u8 = undefined;
    Sha256.hash(data, &first, .{});
    try ws.drop_top();
    if (opcode == Op.sha256) {
        try ws.push_owned(&first);
        return;
    }
    var second: [32]u8 = undefined;
    Sha256.hash(&first, &second, .{});
    try ws.push_owned(&second);
    assert(ws.stack_len >= 1);
}

fn exec_cltv(ws: *ScriptWorkspace, checker: PqChecker) Error!void {
    if (ws.stack_len == 0) return error.InvalidStackOperation;
    const lock_time = try parse_script_num(try ws.peek(0), max_num_size_locktime);
    if (lock_time < 0) return error.NegativeLockTime;
    const tx_lt: i64 = @intCast(checker.tx_lock_time);
    const threshold: i64 = @intCast(script.locktime_threshold);
    const same_kind = (tx_lt < threshold and lock_time < threshold) or
        (tx_lt >= threshold and lock_time >= threshold);
    if (!same_kind) return error.UnsatisfiedLockTime;
    if (lock_time > tx_lt) return error.UnsatisfiedLockTime;
    if (checker.input_sequence == script.sequence_final) return error.UnsatisfiedLockTime;
    ws.assert_invariants();
}

// -----------------------------------------------------------------------------
// Bonsai-Backed PQ Spend Verification Entrypoint
// -----------------------------------------------------------------------------

const BonsaiCtx = struct {
    sighash: c.Hash,
};

fn verify_bonsai_callback(ctx: *const anyopaque, sig: []const u8, pk: []const u8) Error!bool {
    const self: *const BonsaiCtx = @ptrCast(@alignCast(ctx));
    assert(self.sighash.len == 32);
    if (pk.len != bonsai.public_key_bytes) return error.PqPubKeySize;
    if (sig.len == 0) return false;
    if (sig.len != bonsai.signature_bytes) return error.PqSignatureSize;
    bonsai.verify_transparent(pk, self.sighash, sig) catch |err| switch (err) {
        error.InvalidPublicKeyLength => return error.PqPubKeySize,
        error.InvalidSignatureLength => return error.PqSignatureSize,
        error.InvalidWotsDigits, error.RootMismatch => return false,
        error.ContextTooLong, error.MessageTooLong, error.BodyTooLong => unreachable,
    };
    assert(sig.len == bonsai.signature_bytes);
    return true;
}

/// Verifies a single v7 PQ transparent spend end-to-end under ZIP 273 and ZIP 274 (Bonsai):
/// scans input script, checks format/scheme and body commitment, then evaluates the body
/// against the Variant 0 PQ signature digest (`"ZcashT"` context).
pub fn verify_pq_spend(
    ws: *ScriptWorkspace,
    tx_v7: *const bridge.V7Tx,
    req: bridge.PqSpendRequest,
) Error!void {
    assert(tx_v7.view.version == v7.tx_version);
    assert(req.pq_index < tx_v7.view.transparent.pq_input_count);
    const scanned = try scan_input_script(req.input_script);
    try verify_commitment(scanned.body, req.spent_coin);
    const budget = bonsai.check_budget(scanned.input_len);
    const ctx = BonsaiCtx{ .sighash = req.sighash };
    try eval_pq_body(ws, scanned.arguments_raw, scanned.body, budget, .{
        .ctx = &ctx,
        .check_sig = verify_bonsai_callback,
        .tx_lock_time = tx_v7.view.lock_time,
        .input_sequence = req.sequence,
    });
}
