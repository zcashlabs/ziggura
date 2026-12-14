//! Native Zcash signing digest (SIGHASH) computation for transaction versions 1..6.
//!
//! Covers legacy Bitcoin/Sprout double-SHA256 (v1..v2), Overwinter (ZIP 143, v3), Sapling
//! (ZIP 243, v4), NU5 (ZIP 244, v5), and NU6.3/Ironwood (ZIP 229, v6) for transparent and
//! shielded signatures. Zero heap allocation; reusable `Prepared` state plus `Cursor` avoids
//! quadratic hashing and scanning on large transactions.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;

const Hash = c.Hash;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const all: u8 = 0x01;
pub const none: u8 = 0x02;
pub const single: u8 = 0x03;
pub const anyone_can_pay: u8 = 0x80;
pub const all_anyone_can_pay: u8 = all | anyone_can_pay;
pub const none_anyone_can_pay: u8 = none | anyone_can_pay;
pub const single_anyone_can_pay: u8 = single | anyone_can_pay;
pub const mode_mask: u8 = 0x1f;

/// Consensus fallback returned for legacy v1/v2 SIGHASH_SINGLE when input index >= output count.
pub const legacy_single_fallback: Hash = .{1} ++ .{0} ** 31;

const overwinter_flag: u32 = 0x8000_0000;
const op_codeseparator: u8 = 0xab;
const joinsplit_v2_stride: u32 = 1802;
const joinsplit_v4_stride: u32 = 1698;
const sapling_spend_v4_stride: u32 = 384;
const sapling_spend_v4_prefix: u32 = 320;
const sapling_output_v4_stride: u32 = 948;
const sapling_spend_v5_stride: u32 = 96;
const sapling_output_v5_stride: u32 = 756;
const action_stride: u32 = 820;
const max_inputs: u32 = c.max_block / 41;
const max_outputs: u32 = c.max_block / 9;
const blank_legacy_output = [_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00 };

comptime {
    assert(all == 1);
    assert(none == 2);
    assert(single == 3);
    assert(anyone_can_pay == 0x80);
    assert(mode_mask == 0x1f);
    assert(legacy_single_fallback[0] == 1);
    assert(legacy_single_fallback[31] == 0);
    assert(@sizeOf(Hash) == 32);
    assert(Sha256.digest_length == 32);
    assert(@sizeOf(Cursor) <= 64);
    assert(@sizeOf(Prepared) <= 512);
}

pub const Error = error{
    UnsupportedVersion,
    InvalidBranch,
    BranchMismatch,
    CoinbaseInput,
    CoinCountMismatch,
    InvalidCoin,
    InputIndexOutOfRange,
    InvalidHashType,
    MissingSingleOutput,
    InvalidScriptCode,
    MalformedTransaction,
};

pub const Coin = struct {
    value: i64,
    script: []const u8,
};

pub const Input = struct {
    index: u32,
    script_code: []const u8,
    hash_type: u8,
};

/// Reusable scan cursor over raw input and output slices.
/// Keeps sequential and repeated same-index lookups O(1) without heap allocation.
pub const Cursor = struct {
    inputs_ptr: ?[*]const u8 = null,
    inputs_len: u32 = 0,
    input_index: u32 = 0,
    input_pos: u32 = 0,
    outputs_ptr: ?[*]const u8 = null,
    outputs_len: u32 = 0,
    output_index: u32 = 0,
    output_pos: u32 = 0,

    pub fn reset(self: *Cursor) void {
        self.* = .{};
        assert(self.input_index == 0);
        assert(self.output_index == 0);
    }
};

const Overwinter = struct {
    prevouts: Hash,
    sequences: Hash,
    outputs: Hash,
    joinsplits: Hash,
    sapling_spends: Hash,
    sapling_outputs: Hash,
};

const Modern = struct {
    comps: digest.Components,
    amounts: Hash,
    scripts: Hash,
};

const Precomputed = union(enum) {
    legacy: void,
    overwinter: Overwinter,
    modern: Modern,
};

/// Precomputed transaction-wide hashes reused across transparent and shielded signatures.
/// Fixed-size stack value; avoids O(n^2) hashing on multi-input transactions.
pub const Prepared = struct {
    version: u32,
    branch: u32,
    lock_time: u32,
    expiry: u32,
    input_count: u32,
    output_count: u32,
    inputs_len: u32,
    outputs_len: u32,
    header_bytes: [20]u8,
    header_len: u8,
    is_coinbase: bool,
    data: Precomputed,

    pub fn init(t: *const tx.Tx, branch: u32, coins: []const Coin) Error!Prepared {
        try validate_tx(t, branch);
        const coinbase = is_coinbase_slice(t);
        try validate_coins(t, coins, coinbase);
        const data: Precomputed = switch (t.version) {
            1, 2 => .{ .legacy = {} },
            3, 4 => .{ .overwinter = try precompute_overwinter(t) },
            5, 6 => .{ .modern = try precompute_modern(t, coins, coinbase, null) },
            else => unreachable,
        };
        const prepared = build_prepared(t, branch, coinbase, data);
        assert(prepared.version == t.version);
        assert(prepared.input_count == t.input_count);
        return prepared;
    }

    /// Reuses already computed v5/v6 `digest.Components` to avoid hashing the transaction twice.
    pub fn init_from_components(
        t: *const tx.Tx,
        branch: u32,
        coins: []const Coin,
        comps: *const digest.Components,
    ) Error!Prepared {
        if (t.version < 5 or t.version > 6) return error.UnsupportedVersion;
        try validate_tx(t, branch);
        const coinbase = is_coinbase_slice(t);
        try validate_coins(t, coins, coinbase);
        const modern = try precompute_modern(t, coins, coinbase, comps);
        const prepared = build_prepared(t, branch, coinbase, .{ .modern = modern });
        assert(prepared.version >= 5);
        assert(prepared.version <= 6);
        return prepared;
    }

    pub fn components(self: *const Prepared) ?*const digest.Components {
        assert(self.version >= 1);
        assert(self.version <= 6);
        return switch (self.data) {
            .modern => |*m| &m.comps,
            .legacy, .overwinter => null,
        };
    }

    pub fn compute(
        self: *const Prepared,
        t: *const tx.Tx,
        coins: []const Coin,
        input: ?Input,
    ) Error!Hash {
        assert(self.version >= 1);
        assert(self.version <= 6);
        return self.compute_impl(null, t, coins, input);
    }

    pub fn compute_with_cursor(
        self: *const Prepared,
        cursor: *Cursor,
        t: *const tx.Tx,
        coins: []const Coin,
        input: ?Input,
    ) Error!Hash {
        assert(self.version >= 1);
        assert(self.version <= 6);
        return self.compute_impl(cursor, t, coins, input);
    }

    fn compute_impl(
        self: *const Prepared,
        cursor: ?*Cursor,
        t: *const tx.Tx,
        coins: []const Coin,
        input: ?Input,
    ) Error!Hash {
        assert(self.version >= 1);
        assert(self.version <= 6);
        try validate_prepared_match(self, t, coins);
        if (input) |inp| try validate_input(t, coins, self.is_coinbase, inp);
        return switch (self.data) {
            .legacy => compute_legacy(self, cursor, t, input),
            .overwinter => |*ov| compute_overwinter(self, ov, cursor, t, coins, input),
            .modern => |*m| compute_modern(self, m, cursor, t, coins, input),
        };
    }
};

pub fn compute(t: *const tx.Tx, branch: u32, coins: []const Coin, input: ?Input) Error!Hash {
    const prepared = try Prepared.init(t, branch, coins);
    assert(prepared.version == t.version);
    assert(prepared.input_count == t.input_count);
    return prepared.compute(t, coins, input);
}

/// JoinSplit signatures do not need UTXO data. The V2 hash serializes the same
/// zero signature as a transparent input. V3 and V4 omit the input-specific part.
pub fn joinsplit(t: *const tx.Tx, branch: u32) Error!Hash {
    if (t.version < 2 or t.version > 4) return error.UnsupportedVersion;
    try validate_tx(t, branch);
    const data: Precomputed = if (t.version == 2)
        .{ .legacy = {} }
    else
        .{ .overwinter = try precompute_overwinter(t) };
    const prepared = build_prepared(t, branch, is_coinbase_slice(t), data);
    assert(prepared.version == t.version);
    assert(prepared.input_count == t.input_count);
    return switch (prepared.data) {
        .legacy => compute_legacy(&prepared, null, t, null),
        .overwinter => |*ov| compute_overwinter(&prepared, ov, null, t, &.{}, null),
        .modern => unreachable,
    };
}

pub fn is_canonical_hash_type(hash_type: u8) bool {
    const base = hash_type & ~anyone_can_pay;
    const valid = base == all or base == none or base == single;
    if (valid) assert((hash_type & mode_mask) >= all);
    if (valid) assert((hash_type & mode_mask) <= single);
    return valid;
}

fn build_prepared(
    t: *const tx.Tx,
    branch: u32,
    coinbase: bool,
    data: Precomputed,
) Prepared {
    assert(t.version >= 1);
    assert(t.version <= 6);
    assert(t.header.len <= 20);
    var header_bytes: [20]u8 = @splat(0);
    @memcpy(header_bytes[0..t.header.len], t.header);
    return .{
        .version = t.version,
        .branch = if (t.version <= 2) 0 else branch,
        .lock_time = t.lock_time,
        .expiry = t.expiry,
        .input_count = t.input_count,
        .output_count = t.output_count,
        .inputs_len = @intCast(t.inputs.len),
        .outputs_len = @intCast(t.outputs.len),
        .header_bytes = header_bytes,
        .header_len = @intCast(t.header.len),
        .is_coinbase = coinbase,
        .data = data,
    };
}

// --- Structural and consensus boundary validation (fail closed on untrusted inputs) ---

fn validate_tx(t: *const tx.Tx, branch: u32) Error!void {
    if (t.version == 0 or t.version > 6) return error.UnsupportedVersion;
    if (t.raw.len > c.max_block) return error.MalformedTransaction;
    try validate_header(t, branch);
    try validate_inputs_slice(t);
    try validate_outputs_slice(t);
    try validate_bundles(t);
    assert(t.version >= 1);
    assert(t.version <= 6);
}

fn validate_header(t: *const tx.Tx, branch: u32) Error!void {
    assert(t.version >= 1);
    assert(t.version <= 6);
    const expected_len: u32 = if (t.version <= 2) 4 else if (t.version <= 4) 8 else 20;
    if (t.header.len != expected_len) return error.MalformedTransaction;
    const expected_ver: u32 = if (t.version >= 3) overwinter_flag | t.version else t.version;
    if (std.mem.readInt(u32, t.header[0..4], .little) != expected_ver) {
        return error.MalformedTransaction;
    }
    if (t.version <= 2) {
        if (t.branch != 0 or t.expiry != 0) return error.MalformedTransaction;
        return;
    }
    if (std.mem.readInt(u32, t.header[4..8], .little) != tx.groups[t.version]) {
        return error.MalformedTransaction;
    }
    if (branch == 0) return error.InvalidBranch;
    if (t.version <= 4) {
        if (t.branch != 0) return error.MalformedTransaction;
        return;
    }
    if (std.mem.readInt(u32, t.header[8..12], .little) != t.branch) {
        return error.MalformedTransaction;
    }
    if (std.mem.readInt(u32, t.header[12..16], .little) != t.lock_time) {
        return error.MalformedTransaction;
    }
    if (std.mem.readInt(u32, t.header[16..20], .little) != t.expiry) {
        return error.MalformedTransaction;
    }
    if (branch != t.branch) return error.BranchMismatch;
}

fn validate_inputs_slice(t: *const tx.Tx) Error!void {
    if (t.inputs.len > c.max_block) return error.MalformedTransaction;
    if (t.input_count > max_inputs) return error.MalformedTransaction;
    var reader = c.Reader.init(t.inputs) catch return error.MalformedTransaction;
    for (0..t.input_count) |_| {
        _ = tx.Input.read(&reader) catch return error.MalformedTransaction;
    }
    if (reader.left() != 0) return error.MalformedTransaction;
    assert(reader.pos == t.inputs.len);
    assert(t.inputs.len >= @as(u64, t.input_count) * 41);
}

fn validate_outputs_slice(t: *const tx.Tx) Error!void {
    if (t.outputs.len > c.max_block) return error.MalformedTransaction;
    if (t.output_count > max_outputs) return error.MalformedTransaction;
    var reader = c.Reader.init(t.outputs) catch return error.MalformedTransaction;
    var total_value: i64 = 0;
    for (0..t.output_count) |_| {
        const out = tx.Output.read(&reader) catch return error.MalformedTransaction;
        total_value += out.value;
        if (total_value > c.max_money) return error.MalformedTransaction;
    }
    if (reader.left() != 0) return error.MalformedTransaction;
    assert(reader.pos == t.outputs.len);
    assert(total_value >= 0);
}

fn validate_bundles(t: *const tx.Tx) Error!void {
    assert(t.version >= 1);
    assert(t.version <= 6);
    try validate_joinsplits(t);
    if (t.version <= 3) {
        if (!is_empty_sapling(&t.sapling)) return error.MalformedTransaction;
        if (!is_empty_actions(&t.orchard)) return error.MalformedTransaction;
        if (!is_empty_actions(&t.ironwood)) return error.MalformedTransaction;
        return;
    }
    if (t.version == 4) {
        try validate_sapling_v4(&t.sapling);
        if (!is_empty_actions(&t.orchard)) return error.MalformedTransaction;
        if (!is_empty_actions(&t.ironwood)) return error.MalformedTransaction;
        return;
    }
    try validate_sapling_modern(&t.sapling);
    try validate_actions(&t.orchard, 3);
    if (t.version == 5) {
        if (!is_empty_actions(&t.ironwood)) return error.MalformedTransaction;
    } else {
        try validate_actions(&t.ironwood, 7);
    }
}

fn validate_joinsplits(t: *const tx.Tx) Error!void {
    assert(t.version >= 1);
    assert(t.version <= 6);
    if (t.version == 1 or t.version >= 5) {
        if (t.joinsplits.len != 0 or t.join_key.len != 0 or t.join_signature.len != 0) {
            return error.MalformedTransaction;
        }
        return;
    }
    const stride: u32 = if (t.version == 4) joinsplit_v4_stride else joinsplit_v2_stride;
    if (t.joinsplits.len > c.max_block) return error.MalformedTransaction;
    if (t.joinsplits.len % stride != 0) return error.MalformedTransaction;
    if (t.joinsplits.len == 0) {
        if (t.join_key.len != 0 or t.join_signature.len != 0) return error.MalformedTransaction;
    } else {
        if (t.join_key.len != 32 or t.join_signature.len != 64) return error.MalformedTransaction;
    }
}

fn validate_sapling_v4(s: *const tx.Sapling) Error!void {
    if (s.balance < -c.max_money or s.balance > c.max_money) return error.MalformedTransaction;
    if (s.anchor.len != 0) return error.MalformedTransaction;
    if (s.spend_count > c.max_block / sapling_spend_v4_stride) return error.MalformedTransaction;
    if (s.output_count > c.max_block / sapling_output_v4_stride) return error.MalformedTransaction;
    if (s.spends.len != @as(u64, s.spend_count) * sapling_spend_v4_stride) {
        return error.MalformedTransaction;
    }
    if (s.outputs.len != @as(u64, s.output_count) * sapling_output_v4_stride) {
        return error.MalformedTransaction;
    }
    const expected_auth: u32 = if (s.spend_count > 0 or s.output_count > 0) 64 else 0;
    if (s.auth.len != expected_auth) return error.MalformedTransaction;
    assert(s.spends.len <= c.max_block);
    assert(s.outputs.len <= c.max_block);
}

fn validate_sapling_modern(s: *const tx.Sapling) Error!void {
    if (s.spend_count == 0 and s.output_count == 0) {
        if (!is_empty_sapling(s)) return error.MalformedTransaction;
        return;
    }
    if (s.balance < -c.max_money or s.balance > c.max_money) return error.MalformedTransaction;
    if (s.spend_count > c.max_block / sapling_spend_v5_stride) return error.MalformedTransaction;
    if (s.output_count > c.max_block / sapling_output_v5_stride) return error.MalformedTransaction;
    if (s.spends.len != @as(u64, s.spend_count) * sapling_spend_v5_stride) {
        return error.MalformedTransaction;
    }
    if (s.outputs.len != @as(u64, s.output_count) * sapling_output_v5_stride) {
        return error.MalformedTransaction;
    }
    const expected_anchor: u32 = if (s.spend_count > 0) 32 else 0;
    if (s.anchor.len != expected_anchor) return error.MalformedTransaction;
    const expected_auth: u64 =
        @as(u64, 256) * s.spend_count + @as(u64, 192) * s.output_count + 64;
    if (s.auth.len > c.max_block or s.auth.len != expected_auth) {
        return error.MalformedTransaction;
    }
    assert(s.anchor.len == 0 or s.anchor.len == 32);
    assert(s.auth.len <= c.max_block);
}

fn validate_actions(a: *const tx.Actions, allowed_flags: u8) Error!void {
    assert(allowed_flags == 3 or allowed_flags == 7);
    if (a.count == 0) {
        if (!is_empty_actions(a)) return error.MalformedTransaction;
        return;
    }
    if (a.count > c.max_block / action_stride) return error.MalformedTransaction;
    if (a.items.len != @as(u64, a.count) * action_stride) return error.MalformedTransaction;
    if (a.flags & ~allowed_flags != 0) return error.MalformedTransaction;
    if (a.balance < -c.max_money or a.balance > c.max_money) return error.MalformedTransaction;
    if (a.anchor.len != 32) return error.MalformedTransaction;
    if (a.auth.len > c.max_block) return error.MalformedTransaction;
    const sig_bytes: u64 = @as(u64, 64) * (@as(u64, a.count) + 1);
    if (a.auth.len < a.proof.len or a.auth.len - a.proof.len != sig_bytes) {
        return error.MalformedTransaction;
    }
    assert(a.items.len == @as(u64, a.count) * action_stride);
}

fn is_empty_sapling(s: *const tx.Sapling) bool {
    const counts_zero = s.spend_count == 0 and s.output_count == 0;
    const slices_zero =
        s.spends.len == 0 and s.outputs.len == 0 and s.anchor.len == 0 and s.auth.len == 0;
    const empty = counts_zero and slices_zero and s.balance == 0;
    if (empty) assert(s.spends.len == 0);
    if (empty) assert(s.outputs.len == 0);
    return empty;
}

fn is_empty_actions(a: *const tx.Actions) bool {
    const empty =
        a.count == 0 and a.items.len == 0 and a.flags == 0 and a.balance == 0 and
        a.anchor.len == 0 and a.proof.len == 0 and a.auth.len == 0;
    if (empty) assert(a.items.len == 0);
    if (empty) assert(a.auth.len == 0);
    return empty;
}

fn is_coinbase_slice(t: *const tx.Tx) bool {
    if (t.input_count != 1) return false;
    if (t.inputs.len < 41) return false;
    const prev_index = std.mem.readInt(u32, t.inputs[32..36], .little);
    const prev: tx.OutPoint = .{ .hash = t.inputs[0..32].*, .index = prev_index };
    assert(t.inputs.len >= 41);
    assert(t.input_count == 1);
    return prev.is_null();
}

fn validate_coin(coin: *const Coin) Error!void {
    if (coin.value < 0 or coin.value > c.max_money) return error.InvalidCoin;
    if (coin.script.len > c.max_message) return error.InvalidCoin;
    assert(coin.value >= 0);
    assert(coin.value <= c.max_money);
}

fn validate_coins(t: *const tx.Tx, coins: []const Coin, coinbase: bool) Error!void {
    const expected: u32 = if (coinbase) 0 else t.input_count;
    if (coins.len != expected) return error.CoinCountMismatch;
    for (coins) |*coin| try validate_coin(coin);
    assert(coins.len == expected);
    if (coinbase) assert(coins.len == 0);
}

fn validate_prepared_match(self: *const Prepared, t: *const tx.Tx, coins: []const Coin) Error!void {
    assert(self.version >= 1);
    assert(self.version <= 6);
    if (t.version != self.version) return error.MalformedTransaction;
    if (t.version >= 5 and t.branch != self.branch) return error.BranchMismatch;
    if (t.version <= 4 and t.branch != 0) return error.MalformedTransaction;
    if (t.lock_time != self.lock_time or t.expiry != self.expiry) {
        return error.MalformedTransaction;
    }
    if (t.input_count != self.input_count or t.output_count != self.output_count) {
        return error.MalformedTransaction;
    }
    if (t.inputs.len != self.inputs_len or t.outputs.len != self.outputs_len) {
        return error.MalformedTransaction;
    }
    if (t.header.len != self.header_len or
        !std.mem.eql(u8, t.header, self.header_bytes[0..self.header_len]))
    {
        return error.MalformedTransaction;
    }
    if (is_coinbase_slice(t) != self.is_coinbase) return error.MalformedTransaction;
    try validate_joinsplits(t);
    const expected_coins: u32 = if (self.is_coinbase) 0 else self.input_count;
    if (coins.len != expected_coins) return error.CoinCountMismatch;
}

fn validate_input(
    t: *const tx.Tx,
    coins: []const Coin,
    coinbase: bool,
    input: Input,
) Error!void {
    if (coinbase) return error.CoinbaseInput;
    if (input.index >= t.input_count) return error.InputIndexOutOfRange;
    if (input.script_code.len > c.max_message) return error.InvalidScriptCode;
    assert(coins.len == t.input_count);
    try validate_coin(&coins[input.index]);
    assert(input.index < t.input_count);
}

// --- Zero-heap bounded slice lookup with optional O(1) sequential cursor ---

fn find_input(t: *const tx.Tx, target: u32, cursor: ?*Cursor) Error!tx.Input {
    assert(target < t.input_count);
    assert(t.inputs.len <= c.max_block);
    const inputs_len: u32 = @intCast(t.inputs.len);
    var start_index: u32 = 0;
    var start_pos: u32 = 0;
    if (cursor) |cur| {
        const same_slice = cur.inputs_ptr == t.inputs.ptr and cur.inputs_len == inputs_len;
        if (same_slice and cur.input_index <= target and cur.input_pos <= inputs_len) {
            start_index = cur.input_index;
            start_pos = cur.input_pos;
        }
    }
    var reader = c.Reader.init(t.inputs) catch return error.MalformedTransaction;
    reader.pos = start_pos;
    var result: tx.Input = undefined;
    var item_pos: u32 = start_pos;
    for (start_index..target + 1) |i| {
        item_pos = reader.pos;
        result = tx.Input.read(&reader) catch return error.MalformedTransaction;
        if (i == target) break;
    }
    if (cursor) |cur| {
        cur.inputs_ptr = t.inputs.ptr;
        cur.inputs_len = inputs_len;
        cur.input_index = target;
        cur.input_pos = item_pos;
    }
    assert(result.raw.len >= 41);
    return result;
}

fn find_output(t: *const tx.Tx, target: u32, cursor: ?*Cursor) Error!tx.Output {
    assert(target < t.output_count);
    assert(t.outputs.len <= c.max_block);
    const outputs_len: u32 = @intCast(t.outputs.len);
    var start_index: u32 = 0;
    var start_pos: u32 = 0;
    if (cursor) |cur| {
        const same_slice = cur.outputs_ptr == t.outputs.ptr and cur.outputs_len == outputs_len;
        if (same_slice and cur.output_index <= target and cur.output_pos <= outputs_len) {
            start_index = cur.output_index;
            start_pos = cur.output_pos;
        }
    }
    var reader = c.Reader.init(t.outputs) catch return error.MalformedTransaction;
    reader.pos = start_pos;
    var result: tx.Output = undefined;
    var item_pos: u32 = start_pos;
    for (start_index..target + 1) |i| {
        item_pos = reader.pos;
        result = tx.Output.read(&reader) catch return error.MalformedTransaction;
        if (i == target) break;
    }
    if (cursor) |cur| {
        cur.outputs_ptr = t.outputs.ptr;
        cur.outputs_len = outputs_len;
        cur.output_index = target;
        cur.output_pos = item_pos;
    }
    assert(result.raw.len >= 9);
    return result;
}

// --- Version 5 (ZIP 244) and Version 6 (ZIP 229) signing digests ---

fn precompute_modern(
    t: *const tx.Tx,
    coins: []const Coin,
    coinbase: bool,
    provided: ?*const digest.Components,
) Error!Modern {
    assert(t.version >= 5);
    assert(t.version <= 6);
    assert(t.header.len == 20);
    const comps: digest.Components = if (provided) |p| blk: {
        try validate_provided_components(t, p);
        break :blk p.*;
    } else digest.components(t);

    if (coinbase or t.input_count == 0) {
        assert(coins.len == 0);
        return .{ .comps = comps, .amounts = c.zero, .scripts = c.zero };
    }
    assert(coins.len == t.input_count);
    return .{
        .comps = comps,
        .amounts = hash_amounts(coins),
        .scripts = hash_scripts(coins),
    };
}

fn validate_provided_components(t: *const tx.Tx, p: *const digest.Components) Error!void {
    assert(t.version >= 5);
    assert(t.version <= 6);
    assert(t.header.len == 20);
    const v6 = t.version == 6;
    const exp_hdr = c.digest("ZTxIdHeadersHash", .{t.header});
    if (!std.mem.eql(u8, &p.header, &exp_hdr)) return error.MalformedTransaction;
    try validate_provided_transparent(t, p);
    if (t.sapling.spend_count == 0 and t.sapling.output_count == 0) {
        const empty_sap = c.digest("ZTxIdSaplingHash", .{});
        if (!std.mem.eql(u8, &p.sapling, &empty_sap)) return error.MalformedTransaction;
    }
    if (t.orchard.count == 0) {
        const tag = if (v6) "ZTxIdOrchardH_v6" else "ZTxIdOrchardHash";
        const empty_orc = c.digest(tag, .{});
        if (!std.mem.eql(u8, &p.orchard, &empty_orc)) return error.MalformedTransaction;
    }
    if (!v6) {
        if (!std.mem.eql(u8, &p.ironwood, &c.zero)) return error.MalformedTransaction;
    } else if (t.ironwood.count == 0) {
        const empty_irn = c.digest("ZTxIdIronwd_H_v6", .{});
        if (!std.mem.eql(u8, &p.ironwood, &empty_irn)) return error.MalformedTransaction;
    }
}

fn validate_provided_transparent(t: *const tx.Tx, p: *const digest.Components) Error!void {
    assert(t.version >= 5);
    assert(t.version <= 6);
    if (t.input_count == 0) {
        const empty_prev = c.digest("ZTxIdPrevoutHash", .{});
        const empty_seq = c.digest("ZTxIdSequencHash", .{});
        if (!std.mem.eql(u8, &p.prevouts, &empty_prev)) return error.MalformedTransaction;
        if (!std.mem.eql(u8, &p.sequences, &empty_seq)) return error.MalformedTransaction;
    } else if (t.input_count == 1) {
        assert(t.inputs.len >= 41);
        const one_prev = c.digest("ZTxIdPrevoutHash", .{t.inputs[0..36]});
        const one_seq = c.digest("ZTxIdSequencHash", .{t.inputs[t.inputs.len - 4 ..]});
        if (!std.mem.eql(u8, &p.prevouts, &one_prev)) return error.MalformedTransaction;
        if (!std.mem.eql(u8, &p.sequences, &one_seq)) return error.MalformedTransaction;
    }
    if (t.output_count == 0) {
        const empty_out = c.digest("ZTxIdOutputsHash", .{});
        if (!std.mem.eql(u8, &p.outputs, &empty_out)) return error.MalformedTransaction;
    }
    const exp_trans = if (t.input_count > 0 or t.output_count > 0)
        c.digest("ZTxIdTranspaHash", .{ &p.prevouts, &p.sequences, &p.outputs })
    else
        c.digest("ZTxIdTranspaHash", .{});
    if (!std.mem.eql(u8, &p.transparent, &exp_trans)) return error.MalformedTransaction;
}

fn hash_amounts(coins: []const Coin) Hash {
    assert(coins.len <= max_inputs);
    var hasher = c.hash_init("ZTxTrAmountsHash".*);
    for (coins) |coin| {
        assert(coin.value >= 0);
        assert(coin.value <= c.max_money);
        update_blake_i64(&hasher, coin.value);
    }
    return digest.finish(&hasher);
}

fn hash_scripts(coins: []const Coin) Hash {
    assert(coins.len <= max_inputs);
    var hasher = c.hash_init("ZTxTrScriptsHash".*);
    for (coins) |coin| {
        assert(coin.script.len <= c.max_message);
        update_blake_compact(&hasher, coin.script.len);
        hasher.update(coin.script);
    }
    return digest.finish(&hasher);
}

fn hash_modern_txin(tx_in: *const tx.Input, coin: *const Coin) Hash {
    assert(tx_in.raw.len >= 41);
    assert(coin.value >= 0);
    assert(coin.value <= c.max_money);
    assert(coin.script.len <= c.max_message);
    var hasher = c.hash_init("Zcash___TxInHash".*);
    hasher.update(tx_in.raw[0..36]);
    update_blake_i64(&hasher, coin.value);
    update_blake_compact(&hasher, coin.script.len);
    hasher.update(coin.script);
    hasher.update(tx_in.raw[tx_in.raw.len - 4 ..]);
    return digest.finish(&hasher);
}

fn compute_modern(
    self: *const Prepared,
    modern: *const Modern,
    cursor: ?*Cursor,
    t: *const tx.Tx,
    coins: []const Coin,
    input: ?Input,
) Error!Hash {
    assert(self.version >= 5);
    assert(self.version <= 6);
    if (self.is_coinbase or self.input_count == 0) {
        assert(input == null);
        return modern.comps.txid(t);
    }
    const hash_type: u8 = if (input) |inp| blk: {
        if (!is_canonical_hash_type(inp.hash_type)) return error.InvalidHashType;
        break :blk inp.hash_type;
    } else all;
    const mode: u8 = hash_type & mode_mask;
    const acp: bool = (hash_type & anyone_can_pay) != 0;
    if (input) |inp| {
        if (mode == single and inp.index >= self.output_count) {
            return error.MissingSingleOutput;
        }
    }
    const prevouts = if (acp) c.digest("ZTxIdPrevoutHash", .{}) else modern.comps.prevouts;
    const amounts = if (acp) c.digest("ZTxTrAmountsHash", .{}) else modern.amounts;
    const scripts = if (acp) c.digest("ZTxTrScriptsHash", .{}) else modern.scripts;
    const sequences = if (acp) c.digest("ZTxIdSequencHash", .{}) else modern.comps.sequences;
    const outputs: Hash = if (input) |inp| blk: {
        if (mode == single) {
            const out = try find_output(t, inp.index, cursor);
            break :blk c.digest("ZTxIdOutputsHash", .{out.raw});
        }
        if (mode == none) break :blk c.digest("ZTxIdOutputsHash", .{});
        break :blk modern.comps.outputs;
    } else modern.comps.outputs;
    const txin: Hash = if (input) |inp| blk: {
        const tx_in = try find_input(t, inp.index, cursor);
        break :blk hash_modern_txin(&tx_in, &coins[inp.index]);
    } else c.digest("Zcash___TxInHash", .{});
    const transparent = c.digest("ZTxIdTranspaHash", .{
        &[_]u8{hash_type},
        &prevouts,
        &amounts,
        &scripts,
        &sequences,
        &outputs,
        &txin,
    });
    return modern.comps.with_transparent(t, transparent);
}

// --- Version 3 (ZIP 143) and Version 4 (ZIP 243) signing digests ---

fn precompute_overwinter(t: *const tx.Tx) Error!Overwinter {
    assert(t.version >= 3);
    assert(t.version <= 4);
    assert(t.header.len == 8);
    var prevouts = c.hash_init("ZcashPrevoutHash".*);
    var sequences = c.hash_init("ZcashSequencHash".*);
    var reader = c.Reader.init(t.inputs) catch return error.MalformedTransaction;
    for (0..t.input_count) |_| {
        const tx_in = tx.Input.read(&reader) catch return error.MalformedTransaction;
        prevouts.update(tx_in.raw[0..36]);
        sequences.update(tx_in.raw[tx_in.raw.len - 4 ..]);
    }
    assert(reader.left() == 0);
    const joinsplits = if (t.joinsplits.len > 0)
        c.digest("ZcashJSplitsHash", .{ t.joinsplits, t.join_key })
    else
        c.zero;
    const sapling_spends = if (t.version == 4 and t.sapling.spend_count > 0)
        hash_sapling_v4_spends(&t.sapling)
    else
        c.zero;
    const sapling_outputs = if (t.version == 4 and t.sapling.output_count > 0)
        c.digest("ZcashSOutputHash", .{t.sapling.outputs})
    else
        c.zero;
    return .{
        .prevouts = digest.finish(&prevouts),
        .sequences = digest.finish(&sequences),
        .outputs = c.digest("ZcashOutputsHash", .{t.outputs}),
        .joinsplits = joinsplits,
        .sapling_spends = sapling_spends,
        .sapling_outputs = sapling_outputs,
    };
}

fn hash_sapling_v4_spends(s: *const tx.Sapling) Hash {
    assert(s.spend_count > 0);
    assert(s.spends.len == @as(u64, s.spend_count) * sapling_spend_v4_stride);
    var hasher = c.hash_init("ZcashSSpendsHash".*);
    var offset: u32 = 0;
    for (0..s.spend_count) |_| {
        // Omit the trailing 64-byte spendAuthSig per ZIP 243.
        hasher.update(s.spends[offset .. offset + sapling_spend_v4_prefix]);
        offset += sapling_spend_v4_stride;
    }
    assert(offset == s.spends.len);
    return digest.finish(&hasher);
}

fn compute_overwinter(
    self: *const Prepared,
    ov: *const Overwinter,
    cursor: ?*Cursor,
    t: *const tx.Tx,
    coins: []const Coin,
    input: ?Input,
) Error!Hash {
    assert(self.version >= 3);
    assert(self.version <= 4);
    assert(self.branch != 0);
    const hash_type: u8 = if (input) |inp| inp.hash_type else all;
    const mode: u8 = hash_type & mode_mask;
    const acp: bool = (hash_type & anyone_can_pay) != 0;

    var hasher = c.hash_init(digest.personal("ZcashSigHash", self.branch));
    hasher.update(t.header);
    hasher.update(if (!acp) &ov.prevouts else &c.zero);
    hasher.update(if (!acp and mode != single and mode != none) &ov.sequences else &c.zero);
    if (mode != single and mode != none) {
        hasher.update(&ov.outputs);
    } else if (mode == single) {
        if (input) |inp| {
            if (inp.index < self.output_count) {
                const out = try find_output(t, inp.index, cursor);
                const single_hash = c.digest("ZcashOutputsHash", .{out.raw});
                hasher.update(&single_hash);
            } else {
                hasher.update(&c.zero);
            }
        } else {
            hasher.update(&c.zero);
        }
    } else {
        hasher.update(&c.zero);
    }
    hasher.update(&ov.joinsplits);
    if (self.version == 4) {
        hasher.update(&ov.sapling_spends);
        hasher.update(&ov.sapling_outputs);
    }
    update_blake_u32(&hasher, t.lock_time);
    update_blake_u32(&hasher, t.expiry);
    if (self.version == 4) update_blake_i64(&hasher, t.sapling.balance);
    update_blake_u32(&hasher, hash_type);
    if (input) |inp| {
        const tx_in = try find_input(t, inp.index, cursor);
        hasher.update(tx_in.raw[0..36]);
        update_blake_compact(&hasher, inp.script_code.len);
        hasher.update(inp.script_code);
        update_blake_i64(&hasher, coins[inp.index].value);
        hasher.update(tx_in.raw[tx_in.raw.len - 4 ..]);
    }
    return digest.finish(&hasher);
}

// --- Version 1 and Version 2 (legacy Bitcoin / Sprout) signing digests ---

fn compute_legacy(
    self: *const Prepared,
    cursor: ?*Cursor,
    t: *const tx.Tx,
    input: ?Input,
) Error!Hash {
    assert(self.version >= 1);
    assert(self.version <= 2);
    assert(t.header.len == 4);
    const hash_type: u8 = if (input) |inp| inp.hash_type else all;
    const mode: u8 = hash_type & mode_mask;
    const acp: bool = (hash_type & anyone_can_pay) != 0;
    if (input) |inp| {
        if (mode == single and inp.index >= self.output_count) {
            return legacy_single_fallback;
        }
    }
    var hasher = Sha256.init(.{});
    hasher.update(t.header);
    try hash_legacy_inputs(&hasher, cursor, t, input, mode, acp);
    try hash_legacy_outputs(&hasher, cursor, t, input, mode);
    update_sha_u32(&hasher, t.lock_time);
    if (self.version == 2) {
        const js_count: u32 = @intCast(@divExact(t.joinsplits.len, joinsplit_v2_stride));
        update_sha_compact(&hasher, js_count);
        if (js_count > 0) {
            assert(t.join_key.len == 32);
            hasher.update(t.joinsplits);
            hasher.update(t.join_key);
            // Legacy signatures commit to a 64-byte zero placeholder (Mainnet 396).
            hasher.update(&([_]u8{0} ** 64));
        }
    }
    update_sha_u32(&hasher, hash_type);
    var first: Hash = undefined;
    var second: Hash = undefined;
    hasher.final(&first);
    Sha256.hash(&first, &second, .{});
    return second;
}

fn hash_legacy_inputs(
    hasher: *Sha256,
    cursor: ?*Cursor,
    t: *const tx.Tx,
    input: ?Input,
    mode: u8,
    acp: bool,
) Error!void {
    assert(t.version >= 1);
    assert(t.version <= 2);
    if (input) |inp| {
        if (acp) {
            update_sha_compact(hasher, 1);
            const tx_in = try find_input(t, inp.index, cursor);
            hasher.update(tx_in.raw[0..36]);
            hash_legacy_script(hasher, inp.script_code);
            hasher.update(tx_in.raw[tx_in.raw.len - 4 ..]);
            return;
        }
    }
    update_sha_compact(hasher, t.input_count);
    var reader = c.Reader.init(t.inputs) catch return error.MalformedTransaction;
    for (0..t.input_count) |i| {
        const tx_in = tx.Input.read(&reader) catch return error.MalformedTransaction;
        hasher.update(tx_in.raw[0..36]);
        const is_signed = if (input) |inp| i == inp.index else false;
        if (is_signed) {
            hash_legacy_script(hasher, input.?.script_code);
            hasher.update(tx_in.raw[tx_in.raw.len - 4 ..]);
        } else {
            hasher.update(&[_]u8{0});
            const zero_seq = input != null and (mode == none or mode == single);
            if (zero_seq) {
                hasher.update(&[_]u8{ 0, 0, 0, 0 });
            } else {
                hasher.update(tx_in.raw[tx_in.raw.len - 4 ..]);
            }
        }
    }
    if (reader.left() != 0) return error.MalformedTransaction;
    assert(reader.pos == t.inputs.len);
}

fn hash_legacy_outputs(
    hasher: *Sha256,
    cursor: ?*Cursor,
    t: *const tx.Tx,
    input: ?Input,
    mode: u8,
) Error!void {
    assert(t.version >= 1);
    assert(t.version <= 2);
    if (input) |inp| {
        if (mode == none) {
            update_sha_compact(hasher, 0);
            return;
        }
        if (mode == single) {
            assert(inp.index < t.output_count);
            update_sha_compact(hasher, @as(u64, inp.index) + 1);
            for (0..inp.index) |_| hasher.update(&blank_legacy_output);
            const out = try find_output(t, inp.index, cursor);
            hasher.update(out.raw);
            return;
        }
    }
    assert(t.outputs.len <= c.max_block);
    update_sha_compact(hasher, t.output_count);
    hasher.update(t.outputs);
}

fn hash_legacy_script(hasher: *Sha256, script: []const u8) void {
    assert(script.len <= c.max_message);
    const total: u32 = @intCast(script.len);
    var removed: u32 = 0;
    var pos: u32 = 0;
    for (0..script.len) |_| {
        if (pos >= total) break;
        const op = script[pos];
        const next = next_script_op(script, pos) orelse break;
        assert(next > pos);
        if (op == op_codeseparator) removed += 1;
        pos = next;
    }
    assert(removed <= total);
    update_sha_compact(hasher, total - removed);
    if (removed == 0) {
        hasher.update(script);
        return;
    }
    var seg_start: u32 = 0;
    var emitted: u32 = 0;
    pos = 0;
    for (0..script.len) |_| {
        if (pos >= total) break;
        const op = script[pos];
        const next = next_script_op(script, pos) orelse break;
        if (op == op_codeseparator) {
            hasher.update(script[seg_start..pos]);
            emitted += pos - seg_start;
            seg_start = next;
        }
        pos = next;
    }
    hasher.update(script[seg_start..total]);
    emitted += total - seg_start;
    assert(emitted == total - removed);
}

fn next_script_op(script: []const u8, pos: u32) ?u32 {
    assert(script.len <= c.max_message);
    assert(pos < script.len);
    const total: u32 = @intCast(script.len);
    const op = script[pos];
    if (op >= 0x01 and op <= 0x4b) {
        const len: u32 = op;
        if (total - pos - 1 < len) return null;
        return pos + 1 + len;
    }
    if (op == 0x4c) {
        if (total - pos < 2) return null;
        const len: u32 = script[pos + 1];
        if (total - pos - 2 < len) return null;
        return pos + 2 + len;
    }
    if (op == 0x4d) {
        if (total - pos < 3) return null;
        const len: u32 = std.mem.readInt(u16, script[pos + 1 ..][0..2], .little);
        if (total - pos - 3 < len) return null;
        return pos + 3 + len;
    }
    if (op == 0x4e) {
        if (total - pos < 5) return null;
        const len: u32 = std.mem.readInt(u32, script[pos + 1 ..][0..4], .little);
        if (total - pos - 5 < len) return null;
        return pos + 5 + len;
    }
    return pos + 1;
}

// --- Zero-heap little-endian and CompactSize hash writers ---

fn update_blake_u32(hasher: *c.Blake, value: u32) void {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, value, .little);
    assert(std.mem.readInt(u32, &buf, .little) == value);
    assert(buf.len == 4);
    hasher.update(&buf);
}

fn update_blake_i64(hasher: *c.Blake, value: i64) void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(i64, &buf, value, .little);
    assert(std.mem.readInt(i64, &buf, .little) == value);
    assert(buf.len == 8);
    hasher.update(&buf);
}

fn update_blake_compact(hasher: *c.Blake, value: u64) void {
    var buf: [9]u8 = undefined;
    var writer: c.Writer = .{ .bytes = &buf };
    writer.compact(value) catch unreachable;
    assert(writer.pos == c.compact_len(value));
    assert(writer.pos <= 9);
    hasher.update(writer.written());
}

fn update_sha_u32(hasher: *Sha256, value: u32) void {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, value, .little);
    assert(std.mem.readInt(u32, &buf, .little) == value);
    assert(buf.len == 4);
    hasher.update(&buf);
}

fn update_sha_compact(hasher: *Sha256, value: u64) void {
    var buf: [9]u8 = undefined;
    var writer: c.Writer = .{ .bytes = &buf };
    writer.compact(value) catch unreachable;
    assert(writer.pos == c.compact_len(value));
    assert(writer.pos <= 9);
    hasher.update(writer.written());
}

// ============================================================================
// Tests: official KATs, ZIP 229 v6 reference checks, mainnet blocks, negative
// consensus rules, seeded property tests, and zero-heap linear scalability.
// ============================================================================

const branch_overwinter: u32 = 0x5ba8_1b19;
const branch_sapling: u32 = 0x76b8_09bb;
const branch_nu5: u32 = 0xc2d6_d0b4;
const branch_nu6_3: u32 = 0x37a5_165b;

fn parse_raw_hash(hex: *const [64]u8) Hash {
    var out: Hash = undefined;
    const raw = std.fmt.hexToBytes(&out, hex) catch unreachable;
    assert(raw.len == 32);
    return out;
}

fn expect_prepared_equivalence(
    t: *const tx.Tx,
    branch: u32,
    coins: []const Coin,
    input: ?Input,
    expected: Hash,
) !void {
    const oneshot = try compute(t, branch, coins, input);
    try std.testing.expectEqual(expected, oneshot);
    const prepared = try Prepared.init(t, branch, coins);
    try std.testing.expectEqual(expected, try prepared.compute(t, coins, input));
    var cursor: Cursor = .{};
    const first_cur = try prepared.compute_with_cursor(&cursor, t, coins, input);
    const second_cur = try prepared.compute_with_cursor(&cursor, t, coins, input);
    try std.testing.expectEqual(expected, first_cur);
    try std.testing.expectEqual(expected, second_cur);
    if (t.version >= 5) {
        const comps = digest.components(t);
        const from_comps = try Prepared.init_from_components(t, branch, coins, &comps);
        try std.testing.expectEqual(expected, try from_comps.compute(t, coins, input));
        try std.testing.expectEqual(comps, prepared.components().?.*);
    } else {
        try std.testing.expect(prepared.components() == null);
    }
}

test "official ZIP 143 known-answer vectors (v3)" {
    const raw0 = [_]u8{
        0x03, 0x00, 0x00, 0x80, 0x70, 0x82, 0xc4, 0x03, 0x00, 0x02, 0xe7, 0x71,
        0x98, 0x11, 0x89, 0x3e, 0x00, 0x00, 0x09, 0x52, 0x00, 0xac, 0x65, 0x51,
        0xac, 0x63, 0x65, 0x65, 0xb2, 0x83, 0x5a, 0x08, 0x05, 0x75, 0x02, 0x00,
        0x02, 0x51, 0x51, 0x48, 0x1c, 0xdd, 0x86, 0xb3, 0xcc, 0x43, 0x18, 0x00,
    };
    const t0 = try tx.Tx.decode(&raw0);
    const exp0 = parse_raw_hash(
        "a1f1a4e5cd9bd522322d661edd2af1bf2a7019cfab94ece18f4ba935b0a19073",
    );
    try expect_prepared_equivalence(&t0, branch_overwinter, &.{}, null, exp0);

    const t1 = try tx.Tx.decode(@embedFile("../../testdata/sighash/sighash-zip143-joinsplit.bin"));
    const coins1 = [_]Coin{
        .{ .value = 0, .script = &.{} },
        .{ .value = 365_293_780_364_847, .script = &.{0x53} },
    };
    const exp1_all = parse_raw_hash(
        "eba3e003e925f9344b7eecdbf64944a3909b5f38296775f2a096a351dd06e83d",
    );
    const exp1_single = parse_raw_hash(
        "23652e76cb13b85a0e3363bb5fca061fa791c40c533eccee899364e6e60bb4f7",
    );
    try expect_prepared_equivalence(
        &t1,
        branch_overwinter,
        &coins1,
        .{ .index = 1, .script_code = &.{0x53}, .hash_type = all },
        exp1_all,
    );
    try expect_prepared_equivalence(
        &t1,
        branch_overwinter,
        &coins1,
        .{ .index = 1, .script_code = &.{0x53}, .hash_type = single },
        exp1_single,
    );

    // Vector 5: 2 inputs, 1 output, SIGHASH_SINGLE on missing output index 1.
    const raw5 = [_]u8{
        0x03, 0x00, 0x00, 0x80, 0x70, 0x82, 0xc4, 0x03, 0x02, 0x7c, 0x82, 0x97, 0x7c, 0x0f,
        0xf7, 0x97, 0x09, 0x3e, 0x2c, 0x1f, 0x3a, 0xe8, 0x55, 0xf6, 0x5a, 0xea, 0x91, 0xe1,
        0x31, 0x2f, 0xc6, 0xb8, 0xa4, 0x35, 0x1a, 0x2e, 0xc0, 0x3e, 0x02, 0xe5, 0xd0, 0x2f,
        0x53, 0x35, 0x4b, 0x05, 0x6a, 0x53, 0x52, 0x63, 0x6a, 0x82, 0xcd, 0x1f, 0x55, 0xeb,
        0xca, 0x57, 0xb6, 0x33, 0x7c, 0x85, 0x93, 0x8a, 0x79, 0x81, 0x3d, 0x20, 0x21, 0xd6,
        0x09, 0x4c, 0x68, 0xb3, 0x75, 0xe9, 0x84, 0xf6, 0x83, 0x93, 0x30, 0x08, 0x71, 0xe3,
        0x48, 0xfc, 0x52, 0x36, 0xcc, 0xa6, 0x33, 0x05, 0xac, 0x63, 0x65, 0x51, 0x63, 0x41,
        0x87, 0x01, 0xff, 0x01, 0x86, 0xd2, 0x6f, 0xee, 0x28, 0xca, 0x06, 0x00, 0x01, 0xac,
        0x5a, 0xa7, 0x27, 0xab, 0x79, 0x85, 0xda, 0x0e, 0x00,
    };
    const t5 = try tx.Tx.decode(&raw5);
    const coins5 = [_]Coin{
        .{ .value = 0, .script = &.{} },
        .{ .value = 449_567_650_863_240, .script = &.{ 0x65, 0x53, 0x51 } },
    };
    const exp5 = parse_raw_hash(
        "26a1aa5a180ad7fc2c5254e7639db1a5a94c9da727b1a4f6631dc482e1e45aac",
    );
    try expect_prepared_equivalence(
        &t5,
        branch_overwinter,
        &coins5,
        .{ .index = 1, .script_code = &.{ 0x65, 0x53, 0x51 }, .hash_type = single },
        exp5,
    );
}

test "official ZIP 243 known-answer vectors (v4)" {
    const t0 = try tx.Tx.decode(@embedFile("../../testdata/sighash/sighash-zip243-sapling.bin"));
    const exp0 = parse_raw_hash(
        "63d18534de5f2d1c9e169b73f9c783718adbef5c8a7d55b5e7a37affa1dd3ff3",
    );
    try expect_prepared_equivalence(&t0, branch_sapling, &.{}, null, exp0);

    const t9 = try tx.Tx.decode(@embedFile(
        "../../testdata/sighash/sighash-zip243-single-no-out.bin",
    ));
    const coins9 = [_]Coin{
        .{ .value = 391_892_287_957_268, .script = &.{ 0xac, 0x65 } },
        .{ .value = 0, .script = &.{} },
    };
    const exp9 = parse_raw_hash(
        "6a3b2bcc155789a27439aa275ca99ec648ddd588e82efae4ac46ba3fd0e3bba0",
    );
    try expect_prepared_equivalence(
        &t9,
        branch_sapling,
        &coins9,
        .{ .index = 0, .script_code = &.{ 0xac, 0x65 }, .hash_type = single },
        exp9,
    );
}

test "official ZIP 243 vector 3 and non-canonical raw hash types on v4" {
    const raw3 = [_]u8{
        0x04, 0x00, 0x00, 0x80, 0x85, 0x20, 0x2f, 0x89, 0x01, 0xa8, 0xc6, 0x85, 0x47, 0x82,
        0x65, 0xf4, 0xc1, 0x4d, 0xad, 0xa6, 0x51, 0x96, 0x9c, 0x45, 0xa6, 0x5e, 0x1a, 0xeb,
        0x8c, 0xd6, 0x79, 0x1f, 0x2f, 0x5b, 0xb6, 0xa1, 0xd9, 0x95, 0x21, 0x04, 0xd9, 0x01,
        0x00, 0x00, 0x00, 0x6b, 0x48, 0x30, 0x45, 0x02, 0x21, 0x00, 0xa6, 0x1e, 0x5d, 0x55,
        0x75, 0x68, 0xc2, 0xdd, 0xc1, 0xd9, 0xb0, 0x3a, 0x71, 0x73, 0xc6, 0xce, 0x7c, 0x99,
        0x6c, 0x4d, 0xae, 0xca, 0xb0, 0x07, 0xac, 0x8f, 0x34, 0xbe, 0xe0, 0x1e, 0x6b, 0x97,
        0x02, 0x20, 0x4d, 0x38, 0xfd, 0xc0, 0xbc, 0xf2, 0x72, 0x8a, 0x69, 0xfd, 0xe7, 0x84,
        0x62, 0xa1, 0x0f, 0xb4, 0x5a, 0x9b, 0xaa, 0x27, 0x87, 0x3e, 0x6a, 0x5f, 0xc4, 0x5f,
        0xb5, 0xc7, 0x67, 0x64, 0x20, 0x2a, 0x01, 0x21, 0x03, 0x65, 0xff, 0xea, 0x3e, 0xfa,
        0x39, 0x08, 0x91, 0x8a, 0x8b, 0x86, 0x27, 0x72, 0x4a, 0xf8, 0x52, 0xfc, 0x9b, 0x86,
        0xd7, 0x37, 0x5b, 0x10, 0x3a, 0xb0, 0x54, 0x3c, 0xf4, 0x18, 0xbc, 0xaa, 0x7f, 0xfe,
        0xff, 0xff, 0xff, 0x02, 0x00, 0x5a, 0x62, 0x02, 0x00, 0x00, 0x00, 0x00, 0x19, 0x76,
        0xa9, 0x14, 0x81, 0x32, 0x71, 0x2c, 0x3f, 0xf1, 0x9f, 0x3a, 0x15, 0x12, 0x34, 0x61,
        0x67, 0x77, 0x42, 0x0a, 0x6d, 0x7e, 0xf2, 0x26, 0x88, 0xac, 0x8b, 0x95, 0x98, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x19, 0x76, 0xa9, 0x14, 0x54, 0x53, 0xe4, 0x69, 0x8f, 0x02,
        0xa3, 0x8a, 0xbd, 0xaa, 0x52, 0x1c, 0xd1, 0xff, 0x2d, 0xee, 0x6f, 0xac, 0x18, 0x71,
        0x88, 0xac, 0x29, 0xb0, 0x04, 0x00, 0x48, 0xb0, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    const script = [_]u8{
        0x76, 0xa9, 0x14, 0x50, 0x71, 0x73, 0x52, 0x7b, 0x4c, 0x33, 0x18, 0xa2, 0xae,
        0xcd, 0x79, 0x3b, 0xf1, 0xcf, 0xed, 0x70, 0x59, 0x50, 0xcf, 0x88, 0xac,
    };
    const t = try tx.Tx.decode(&raw3);
    const coins = [_]Coin{.{ .value = 50_000_000, .script = &script }};
    const exp = parse_raw_hash(
        "f3148f80dfab5e573d5edfe7a850f5fd39234f80b5429d3a57edcc11e34c585b",
    );
    try expect_prepared_equivalence(
        &t,
        branch_sapling,
        &coins,
        .{ .index = 0, .script_code = &script, .hash_type = all },
        exp,
    );
    // Pre-v5 accepts every raw hash_type byte and commits to the unmasked byte.
    const prepared = try Prepared.init(&t, branch_sapling, &coins);
    const raw_0x41 = try prepared.compute(
        &t,
        &coins,
        .{ .index = 0, .script_code = &script, .hash_type = 0x41 },
    );
    const raw_0x00 = try prepared.compute(
        &t,
        &coins,
        .{ .index = 0, .script_code = &script, .hash_type = 0x00 },
    );
    try std.testing.expect(!std.mem.eql(u8, &exp, &raw_0x41));
    try std.testing.expect(!std.mem.eql(u8, &exp, &raw_0x00));
    try std.testing.expect(!std.mem.eql(u8, &raw_0x41, &raw_0x00));
}

fn check_zip244_all_modes(
    t: *const tx.Tx,
    coins: []const Coin,
    index: u32,
    expected: [7]?*const [64]u8,
) !void {
    try expect_prepared_equivalence(t, t.branch, coins, null, parse_raw_hash(expected[0].?));
    const modes = [_]u8{
        all,                none,                single,
        all_anyone_can_pay, none_anyone_can_pay, single_anyone_can_pay,
    };
    for (modes, 0..) |ht, i| {
        const inp: Input = .{ .index = index, .script_code = &.{ 0x51, 0xab }, .hash_type = ht };
        if (expected[i + 1]) |hex| {
            try expect_prepared_equivalence(t, t.branch, coins, inp, parse_raw_hash(hex));
            // ZIP 244 ignores script_code and commits to coins[index].script instead.
            const alt: Input = .{ .index = index, .script_code = &.{}, .hash_type = ht };
            try std.testing.expectEqual(
                parse_raw_hash(hex),
                try compute(t, t.branch, coins, alt),
            );
        } else {
            try std.testing.expectError(
                error.MissingSingleOutput,
                compute(t, t.branch, coins, inp),
            );
        }
    }
}

test "official ZIP 244 Sapling+Orchard and coinbase vectors (v5)" {
    const t0 = try tx.Tx.decode(@embedFile("../../testdata/sighash/sighash-zip244-no-out.bin"));
    const coins0 = [_]Coin{.{ .value = 1_800_841_178_198_868, .script = &.{ 0x65, 0x00, 0x51 } }};
    try std.testing.expectEqual(
        parse_raw_hash("552c96bd33834ba1a8a3ecd80a2c9cb41187553a3dcfe7928316bb70704b85d0"),
        digest.ids(&t0).txid,
    );
    try check_zip244_all_modes(&t0, &coins0, 0, .{
        "88da64b95b56d8296ab1f721eb5be66d0fd478f2b96b93d5dcee8f7a1000b0ff",
        "2d4ebf4d424238ad0bc2469970347eaf767ff906958e35107fd22c1dc536e459",
        "683ecaa564002ca5a80bea04370c78855b8d9c9c382309c70b29bdd98d75b066",
        null,
        "9c9e75ee15f4eda15d777939529fa3a4f64b935c7d21835f79393e7aa23e2879",
        "a7dff00a96fd2b41c5808d35e4a6a2aa7b40eeebb6dcf3b9f281eb6c17e43af4",
        null,
    });

    // Vector 2: coinbase with 0 outputs; shielded digest equals txid.
    const raw2 = [_]u8{
        0x05, 0x00, 0x00, 0x80, 0x0a, 0x27, 0xa7, 0x26, 0xb4, 0xd0, 0xd6, 0xc2, 0xc2, 0xeb,
        0x51, 0x8f, 0x68, 0x98, 0x4d, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
        0xff, 0x06, 0x04, 0x68, 0x98, 0x4d, 0x02, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
        0x00, 0x00,
    };
    const t2 = try tx.Tx.decode(&raw2);
    const exp2 = parse_raw_hash(
        "28d16c3cd78a6b7a50b11a1b8417764c4e63c6e3d8aa289f7e87e39845872764",
    );
    try expect_prepared_equivalence(&t2, branch_nu5, &.{}, null, exp2);
    try std.testing.expectError(
        error.CoinbaseInput,
        compute(&t2, branch_nu5, &.{}, .{ .index = 0, .script_code = &.{}, .hash_type = all }),
    );

    // Vector 3: coinbase with 1 output near MAX_MONEY.
    const raw3 = [_]u8{
        0x05, 0x00, 0x00, 0x80, 0x0a, 0x27, 0xa7, 0x26, 0xb4, 0xd0, 0xd6, 0xc2, 0x5e, 0x3d,
        0xba, 0xf7, 0xae, 0x12, 0x67, 0x0d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
        0xff, 0x06, 0x04, 0xae, 0x12, 0x67, 0x0d, 0x00, 0xff, 0xff, 0xff, 0xff, 0x01, 0x51,
        0x6c, 0xf4, 0xad, 0xec, 0x75, 0x07, 0x00, 0x03, 0x65, 0x65, 0x00, 0x00, 0x00, 0x00,
    };
    const t3 = try tx.Tx.decode(&raw3);
    const exp3 = parse_raw_hash(
        "6bf4efe77af69b7219475f60a0f792db0263e4e12fa1d9ee1a1b9a68540590da",
    );
    try expect_prepared_equivalence(&t3, branch_nu5, &.{}, null, exp3);
}

test "official ZIP 244 multi-input transparent vectors (v5)" {
    const raw4 = [_]u8{
        0x05, 0x00, 0x00, 0x80, 0x0a, 0x27, 0xa7, 0x26, 0xb4, 0xd0, 0xd6, 0xc2, 0xff, 0x6a,
        0xcc, 0x0f, 0xfc, 0x2e, 0x49, 0x0d, 0x03, 0x14, 0x6b, 0x9d, 0x49, 0xdd, 0x8c, 0x78,
        0x35, 0xf4, 0x3a, 0x37, 0xdc, 0xa0, 0x78, 0x7e, 0x3e, 0xc9, 0xf6, 0x60, 0x52, 0x23,
        0xd5, 0xba, 0x7a, 0xe0, 0xab, 0x90, 0x25, 0xb7, 0x3b, 0xc0, 0x3f, 0x7f, 0xac, 0x36,
        0xc0, 0x09, 0x63, 0x63, 0x63, 0x63, 0x51, 0x00, 0x63, 0x53, 0x65, 0xbc, 0xa7, 0xe5,
        0x4c, 0xc1, 0xa1, 0x2d, 0x12, 0x7b, 0x57, 0xc8, 0x13, 0x89, 0x76, 0xe7, 0x91, 0x01,
        0x3b, 0x01, 0x5f, 0x06, 0xa6, 0x24, 0xf5, 0x21, 0xb6, 0xee, 0x04, 0xec, 0x98, 0x08,
        0x93, 0xc7, 0xe5, 0xe0, 0x1a, 0x33, 0x62, 0x03, 0x59, 0x04, 0xac, 0x00, 0x00, 0x53,
        0xd7, 0x44, 0x5f, 0xe2, 0xd0, 0x91, 0x30, 0xf6, 0x35, 0x11, 0xda, 0x54, 0x83, 0x2d,
        0xe9, 0x13, 0x6b, 0x39, 0xf4, 0x59, 0x9f, 0x5a, 0xa5, 0xdf, 0xbb, 0x45, 0xda, 0x60,
        0xcd, 0xce, 0xab, 0x7e, 0xef, 0xde, 0x89, 0xbe, 0x63, 0xf3, 0xf7, 0xc0, 0x04, 0x52,
        0x00, 0x6a, 0xac, 0xe1, 0x40, 0x5d, 0xef, 0x02, 0x44, 0xfd, 0x7f, 0x99, 0xb6, 0x7d,
        0x04, 0x00, 0x04, 0x63, 0x00, 0x63, 0xac, 0x12, 0xf6, 0x46, 0x50, 0x73, 0xe1, 0x02,
        0x00, 0x09, 0x63, 0x6a, 0x53, 0x51, 0x52, 0x00, 0x65, 0xac, 0x65, 0x00, 0x00, 0x00,
    };
    const t4 = try tx.Tx.decode(&raw4);
    const coins4 = [_]Coin{
        .{ .value = 1_848_924_248_978_091, .script = &.{ 0xac, 0x00, 0x00 } },
        .{ .value = 447_389_782_351_145, .script = &.{ 0x65, 0x65 } },
        .{ .value = 620_151_782_842_275, .script = &.{} },
    };
    try check_zip244_all_modes(&t4, &coins4, 0, .{
        "a960f4baa5f4331f4dadc374566bc047e7c07153b0385a587a2be86a518ab5d3",
        "8f607656c52d9ad2231120c24faa7b6855ae571bee46e61d76a25cffb2bb4fcb",
        "fdcf8a04690dc2769d934337fe8b47242a6ed7c9d86d3e01332484d38d71e785",
        "b3a28ebd7cf37a443a40909f513f081fbe0fd78c67f7c4f01b5fb1159789861a",
        "62eada92bbc5af09ab7b95834ae6ba413b17cdf196a6f99c541b710ddacfa545",
        "dff0eb1e03b9c2fe301db9b0183583618893c8474ef565921d5f2832ede3bf49",
        "1de607f188a40b5c152226d94e44411b6902947d42fbb25fb86c9a4e77a4f35b",
    });
}

test "official ZIP 244 3-input 0-output vector at index 2 (v5)" {
    const raw8 = [_]u8{
        0x05, 0x00, 0x00, 0x80, 0x0a, 0x27, 0xa7, 0x26, 0xb4, 0xd0, 0xd6, 0xc2, 0x81, 0x83,
        0x6c, 0x3b, 0xe9, 0x9a, 0x08, 0x17, 0x03, 0xa4, 0x60, 0xe9, 0x68, 0xaa, 0x71, 0x09,
        0x87, 0x0b, 0xbe, 0xd1, 0x7d, 0xf5, 0xf8, 0x88, 0xc8, 0xca, 0x14, 0x67, 0xae, 0x17,
        0xdb, 0xbc, 0xde, 0x31, 0xc1, 0x10, 0x5c, 0xb5, 0xbd, 0xa8, 0x8a, 0xc6, 0xc6, 0x27,
        0x00, 0x04, 0x52, 0xac, 0x52, 0xac, 0x0f, 0xfe, 0x81, 0xec, 0x58, 0xbf, 0x1e, 0x6d,
        0x1b, 0xb7, 0xaa, 0xad, 0xa4, 0x1f, 0xba, 0x0b, 0xb5, 0x88, 0x77, 0x8a, 0x7f, 0x65,
        0x20, 0x2a, 0xd8, 0x11, 0xea, 0x73, 0xd2, 0x6c, 0x74, 0x55, 0x03, 0x95, 0xaf, 0xf7,
        0x53, 0x25, 0x10, 0x7c, 0x09, 0x6a, 0x52, 0x51, 0xac, 0xac, 0x00, 0x65, 0x00, 0x51,
        0xa2, 0xe7, 0x42, 0x47, 0x19, 0xa3, 0xd1, 0x85, 0xb7, 0xe0, 0xa4, 0x3a, 0x47, 0x2e,
        0x29, 0x8a, 0xc0, 0xaf, 0xdc, 0x52, 0x87, 0xd7, 0xad, 0x12, 0x4c, 0xd9, 0x40, 0x5a,
        0x62, 0xcd, 0x1c, 0xa0, 0x8b, 0x28, 0x2e, 0xfe, 0xf7, 0xf9, 0x28, 0xdf, 0x08, 0x52,
        0x52, 0x52, 0x51, 0xac, 0x53, 0x53, 0xac, 0xea, 0xa5, 0xff, 0x12, 0x00, 0x00, 0x00,
        0x00,
    };
    const t8 = try tx.Tx.decode(&raw8);
    const coins8 = [_]Coin{
        .{
            .value = 1_076_763_594_431_866,
            .script = &.{ 0x00, 0x65, 0x51, 0xac, 0x65, 0x63, 0x00, 0x53 },
        },
        .{ .value = 316_847_576_141_144, .script = &.{ 0x63, 0x52, 0x00, 0x53 } },
        .{
            .value = 1_780_844_721_475_339,
            .script = &.{ 0xac, 0xac, 0x00, 0x65, 0x6a, 0x63, 0x51 },
        },
    };
    try check_zip244_all_modes(&t8, &coins8, 2, .{
        "b5a18ff657839c6979c2f2afaeeaf2f5c1cf43df92f4a65755fa42ae2b7706ab",
        "9d802c8ace5bc5f5b03c7dac8a29ef33424def82cbc4fc8400c0bb9d5e084147",
        "ae2db14c57781fb55c2f6658f6141883f7ebe0d39f439cf566dc550fb9da7168",
        null,
        "e711834b5a4eb84aa2986a53c2b2ba2fd6374e666f0311bfca8cbceefdde1e38",
        "5c3a0839fdc73417ae7d5f15dceed6c1a4cbe80c6c25ce0386fef7c058a8b943",
        null,
    });
}

fn reference_zip229_v6_sighash(
    t: *const tx.Tx,
    coins: []const Coin,
    input: ?Input,
) !Hash {
    assert(t.version == 6);
    const comps = digest.components(t);
    if (t.is_coinbase() or t.input_count == 0) return comps.txid(t);
    const ht: u8 = if (input) |inp| inp.hash_type else all;
    const mode = ht & mode_mask;
    const acp = (ht & anyone_can_pay) != 0;
    const prev = if (acp) c.digest("ZTxIdPrevoutHash", .{}) else comps.prevouts;
    const seq = if (acp) c.digest("ZTxIdSequencHash", .{}) else comps.sequences;
    const amts = if (acp) c.digest("ZTxTrAmountsHash", .{}) else hash_amounts(coins);
    const scrs = if (acp) c.digest("ZTxTrScriptsHash", .{}) else hash_scripts(coins);
    const outs = if (input) |inp| blk: {
        if (mode == single) break :blk c.digest(
            "ZTxIdOutputsHash",
            .{(try find_output(t, inp.index, null)).raw},
        );
        if (mode == none) break :blk c.digest("ZTxIdOutputsHash", .{});
        break :blk comps.outputs;
    } else comps.outputs;
    const txin = if (input) |inp|
        hash_modern_txin(&(try find_input(t, inp.index, null)), &coins[inp.index])
    else
        c.digest("Zcash___TxInHash", .{});
    const tr = c.digest(
        "ZTxIdTranspaHash",
        .{ &[_]u8{ht}, &prev, &amts, &scrs, &seq, &outs, &txin },
    );
    var root = c.hash_init(digest.personal("ZcashTxHash_", t.branch));
    root.update(&comps.header);
    root.update(&tr);
    root.update(&comps.sapling);
    root.update(&comps.orchard);
    root.update(&comps.ironwood);
    return digest.finish(&root);
}

test "ZIP 229 v6 (Ironwood): all 7 modes, anchor invariance, and commitment sensitivity" {
    const base_bytes = @embedFile("../../testdata/sighash/sighash-zip229-v6.bin");
    const t = try tx.Tx.decode(base_bytes);
    try std.testing.expectEqual(@as(u32, 6), t.version);
    try std.testing.expectEqual(branch_nu6_3, t.branch);
    try std.testing.expect(t.ironwood.count > 0);
    const coins = [_]Coin{
        .{
            .value = 1_351_022_490_927_066,
            .script = &.{ 0x52, 0x6a, 0x6a, 0xac, 0x00, 0x65, 0xac, 0x63 },
        },
        .{ .value = 1_042_676_503_704_485, .script = &.{ 0x52, 0x53 } },
    };
    const shielded = try reference_zip229_v6_sighash(&t, &coins, null);
    try expect_prepared_equivalence(&t, branch_nu6_3, &coins, null, shielded);
    const modes = [_]u8{
        all,                none,                single,
        all_anyone_can_pay, none_anyone_can_pay, single_anyone_can_pay,
    };
    var digests: [7]Hash = undefined;
    digests[0] = shielded;
    for (modes, 0..) |ht, i| {
        const inp: Input = .{ .index = 0, .script_code = &.{0x51}, .hash_type = ht };
        const ref = try reference_zip229_v6_sighash(&t, &coins, inp);
        try expect_prepared_equivalence(&t, branch_nu6_3, &coins, inp, ref);
        // Script code is ignored on v6 (ZIP 229 inherits ZIP 244 transparent signing).
        const empty_inp: Input = .{ .index = 0, .script_code = &.{}, .hash_type = ht };
        try std.testing.expectEqual(ref, try compute(&t, branch_nu6_3, &coins, empty_inp));
        digests[i + 1] = ref;
    }
    // All 7 modes produce distinct digests.
    for (0..digests.len) |i| {
        for (i + 1..digests.len) |j| {
            try std.testing.expect(!std.mem.eql(u8, &digests[i], &digests[j]));
        }
    }
    // Mutating the v6 Ironwood anchor moves into auth digest only; sighashes stay identical.
    var mutated_anchor = base_bytes.*;
    const anchor_off = @intFromPtr(t.ironwood.anchor.ptr) - @intFromPtr(base_bytes.ptr);
    mutated_anchor[anchor_off] ^= 0xff;
    const t_anchor = try tx.Tx.decode(&mutated_anchor);
    try std.testing.expect(!std.mem.eql(u8, &digest.ids(&t).auth, &digest.ids(&t_anchor).auth));
    try std.testing.expectEqual(shielded, try compute(&t_anchor, branch_nu6_3, &coins, null));
    const all_inp: Input = .{ .index = 0, .script_code = &.{}, .hash_type = all };
    try std.testing.expectEqual(digests[1], try compute(&t_anchor, branch_nu6_3, &coins, all_inp));
    // Mutating an Ironwood action commitment changes every v6 sighash.
    var mutated_act = base_bytes.*;
    const act_off = @intFromPtr(t.ironwood.items.ptr) - @intFromPtr(base_bytes.ptr);
    mutated_act[act_off] ^= 0x01;
    const t_act = try tx.Tx.decode(&mutated_act);
    try std.testing.expect(
        !std.mem.eql(u8, &shielded, &try compute(&t_act, branch_nu6_3, &coins, null)),
    );
}

test "real mainnet blocks across v1, v3, v4, v5, and v6" {
    const blocks = [_]struct { bytes: []const u8, branch: u32 }{
        .{ .bytes = @embedFile("../../testdata/mainnet/main-0.bin"), .branch = 0 },
        .{ .bytes = @embedFile("../../testdata/mainnet/main-1.bin"), .branch = 0 },
        .{ .bytes = @embedFile(
            "../../testdata/mainnet/main-347500.bin",
        ), .branch = branch_overwinter },
        .{ .bytes = @embedFile(
            "../../testdata/mainnet/main-419200.bin",
        ), .branch = branch_sapling },
        .{ .bytes = @embedFile("../../testdata/mainnet/main-1687106.bin"), .branch = 0xc2d6_d0b4 },
        .{ .bytes = @embedFile("../../testdata/mainnet/main-3543406.bin"), .branch = 0x7719_0ad9 },
        .{ .bytes = @embedFile("../../testdata/mainnet/main-3543338.bin"), .branch = branch_nu6_3 },
    };
    var coin_buf: [64]Coin = undefined;
    for (blocks) |blk| {
        var r = try c.Reader.init(blk.bytes[1487..]);
        const tx_count = try r.compact();
        for (0..tx_count) |idx| {
            const t = try tx.Tx.read(&r);
            const eff_branch = if (t.version >= 5) t.branch else blk.branch;
            if (idx == 0) {
                try std.testing.expect(t.is_coinbase());
                const h = try compute(&t, eff_branch, &.{}, null);
                if (t.version >= 5) {
                    try std.testing.expectEqual(digest.ids(&t).txid, h);
                }
                continue;
            }
            if (t.input_count > coin_buf.len) continue;
            for (0..t.input_count) |k| {
                const val: i64 = 10_000 + @as(i64, @intCast(k));
                coin_buf[k] = .{ .value = val, .script = &.{ 0x76, 0xa9 } };
            }
            const coins = coin_buf[0..t.input_count];
            const prepared = try Prepared.init(&t, eff_branch, coins);
            var cursor: Cursor = .{};
            const sh = try prepared.compute_with_cursor(&cursor, &t, coins, null);
            try std.testing.expectEqual(sh, try compute(&t, eff_branch, coins, null));
            if (t.input_count > 0) {
                const inp: Input = .{ .index = 0, .script_code = &.{0x51}, .hash_type = all };
                const h = try prepared.compute_with_cursor(&cursor, &t, coins, inp);
                try std.testing.expectEqual(h, try compute(&t, eff_branch, coins, inp));
            }
        }
    }
}

const SynthSpec = struct {
    version: u32,
    branch: u32,
    in_count: u32,
    out_count: u32,
    coinbase: bool = false,
    with_joinsplit: bool = false,
    lock_time: u32 = 100,
    expiry: u32 = 200,
    seq_xor: u32 = 0,
    prev_xor: u8 = 0,
    out_val_delta: i64 = 0,
    out_val_target: u32 = 0,
};

fn build_synthetic_tx(buf: []u8, spec: SynthSpec) !tx.Tx {
    var w: c.Writer = .{ .bytes = buf };
    const enc: u32 = if (spec.version >= 3) overwinter_flag | spec.version else spec.version;
    try w.int(u32, enc);
    if (spec.version >= 3) try w.int(u32, tx.groups[spec.version]);
    if (spec.version >= 5) {
        try w.int(u32, spec.branch);
        try w.int(u32, spec.lock_time);
        try w.int(u32, spec.expiry);
    }
    const actual_in: u32 = if (spec.coinbase) 1 else spec.in_count;
    try w.compact(actual_in);
    for (0..actual_in) |i| {
        if (spec.coinbase) {
            try w.put(&c.zero);
            try w.int(u32, 0xffff_ffff);
            try w.compact(2);
            try w.put(&[_]u8{ 0x01, 0x01 });
            try w.int(u32, 0xffff_ffff);
        } else {
            var h: Hash = @splat(@intCast((i + 1) & 0xff));
            h[0] = @intCast((i * 7 + spec.version) & 0xff);
            if (i == 1) h[1] ^= spec.prev_xor;
            try w.put(&h);
            try w.int(u32, @intCast(i));
            try w.compact(2);
            try w.put(&[_]u8{ 0x51, @intCast(i & 0xff) });
            const mask: u32 = if (i == 1) spec.seq_xor else 0;
            try w.int(u32, (0xffff_fffe - @as(u32, @intCast(i))) ^ mask);
        }
    }
    try w.compact(spec.out_count);
    for (0..spec.out_count) |i| {
        const delta: i64 = if (i == spec.out_val_target) spec.out_val_delta else 0;
        try w.int(i64, @as(i64, @intCast(1_000 * (i + 1))) + delta);
        try w.compact(3);
        try w.put(&[_]u8{ 0x76, 0xa9, @intCast(i & 0xff) });
    }
    try write_synthetic_tail(&w, spec);
    return tx.Tx.decode(w.written());
}

fn write_synthetic_tail(w: *c.Writer, spec: SynthSpec) !void {
    if (spec.version <= 4) {
        try w.int(u32, spec.lock_time);
        if (spec.version >= 3) try w.int(u32, spec.expiry);
        if (spec.version == 4) {
            try w.int(i64, 0);
            try w.compact(0);
            try w.compact(0);
        }
        if (spec.version >= 2) {
            if (spec.with_joinsplit) {
                const stride: u32 = if (spec.version == 4)
                    joinsplit_v4_stride
                else
                    joinsplit_v2_stride;
                try w.compact(1);
                var js: [joinsplit_v2_stride]u8 = @splat(0x42);
                js[0] = 0x11;
                try w.put(js[0..stride]);
                try w.put(&@as([32]u8, @splat(0x77)));
                try w.put(&@as([64]u8, @splat(0x99)));
            } else {
                try w.compact(0);
            }
        }
    } else {
        try w.compact(0);
        try w.compact(0);
        try w.compact(0);
        if (spec.version == 6) try w.compact(0);
    }
}

fn reference_legacy_sighash(t: *const tx.Tx, input: ?Input) !Hash {
    const ht: u8 = if (input) |inp| inp.hash_type else all;
    const mode = ht & mode_mask;
    const acp = (ht & anyone_can_pay) != 0;
    if (input) |inp| {
        if (mode == single and inp.index >= t.output_count) return legacy_single_fallback;
    }
    var buf: [4096]u8 = undefined;
    var w: c.Writer = .{ .bytes = &buf };
    try w.put(t.header);
    if (input != null and acp) {
        const inp = input.?;
        const tx_in = try find_input(t, inp.index, null);
        try w.compact(1);
        try w.put(tx_in.raw[0..36]);
        try w.compact(inp.script_code.len);
        try w.put(inp.script_code);
        try w.put(tx_in.raw[tx_in.raw.len - 4 ..]);
    } else {
        try w.compact(t.input_count);
        var r = try c.Reader.init(t.inputs);
        for (0..t.input_count) |i| {
            const tx_in = try tx.Input.read(&r);
            try w.put(tx_in.raw[0..36]);
            if (input != null and i == input.?.index) {
                try w.compact(input.?.script_code.len);
                try w.put(input.?.script_code);
                try w.put(tx_in.raw[tx_in.raw.len - 4 ..]);
            } else {
                try w.compact(0);
                if (input != null and (mode == none or mode == single)) {
                    try w.int(u32, 0);
                } else {
                    try w.put(tx_in.raw[tx_in.raw.len - 4 ..]);
                }
            }
        }
    }
    if (input != null and mode == none) {
        try w.compact(0);
    } else if (input != null and mode == single) {
        const idx = input.?.index;
        try w.compact(@as(u64, idx) + 1);
        for (0..idx) |_| try w.put(&blank_legacy_output);
        try w.put((try find_output(t, idx, null)).raw);
    } else {
        try w.compact(t.output_count);
        try w.put(t.outputs);
    }
    try w.int(u32, t.lock_time);
    if (t.version == 2) {
        const js_count: u32 = @intCast(@divExact(t.joinsplits.len, joinsplit_v2_stride));
        try w.compact(js_count);
        if (js_count > 0) {
            try w.put(t.joinsplits);
            try w.put(t.join_key);
            try w.put(&([_]u8{0} ** 64));
        }
    }
    try w.int(u32, ht);
    return c.sha256d(w.written());
}

test "legacy v1/v2 independent double-SHA256 reference across all modes" {
    var buf: [2400]u8 = undefined;
    const coins = [_]Coin{
        .{ .value = 5000, .script = &.{0x51} },
        .{ .value = 6000, .script = &.{0x52} },
    };
    const types = [_]u8{
        all,                none,                single,
        all_anyone_can_pay, none_anyone_can_pay, single_anyone_can_pay,
        0x41,               0x00,
    };
    for ([_]SynthSpec{
        .{ .version = 1, .branch = 0, .in_count = 2, .out_count = 2 },
        .{ .version = 2, .branch = 0, .in_count = 2, .out_count = 2, .with_joinsplit = true },
    }) |spec| {
        const t = try build_synthetic_tx(&buf, spec);
        const ref_null = try reference_legacy_sighash(&t, null);
        try expect_prepared_equivalence(&t, 0, &coins, null, ref_null);
        for (types) |ht| {
            const sc = &[_]u8{ 0x76, 0xa9, 0xac };
            const inp: Input = .{ .index = 1, .script_code = sc, .hash_type = ht };
            const ref = try reference_legacy_sighash(&t, inp);
            try expect_prepared_equivalence(&t, 0, &coins, inp, ref);
        }
    }
}

test "legacy v1/v2 OP_CODESEPARATOR stripping, pushdata protection, and v2 JoinSplit" {
    var buf1: [512]u8 = undefined;
    const t1 = try build_synthetic_tx(&buf1, .{
        .version = 1,
        .branch = 0,
        .in_count = 2,
        .out_count = 2,
    });
    const coins = [_]Coin{
        .{ .value = 5000, .script = &.{0x51} },
        .{ .value = 6000, .script = &.{0x52} },
    };
    // Standalone OP_CODESEPARATOR (0xab) is stripped; 0xab inside pushdata is preserved.
    const with_sep = [_]u8{ 0x76, 0xab, 0x02, 0xab, 0xcd, 0x4c, 0x01, 0xab, 0xab, 0xac };
    const stripped = [_]u8{ 0x76, 0x02, 0xab, 0xcd, 0x4c, 0x01, 0xab, 0xac };
    try std.testing.expectEqual(
        try compute(&t1, 0, &coins, .{ .index = 0, .script_code = &stripped, .hash_type = all }),
        try compute(&t1, 0, &coins, .{ .index = 0, .script_code = &with_sep, .hash_type = all }),
    );
    // Truncated pushdata stops scanning without stripping trailing 0xab bytes or panicking.
    const trunc_push = [_]u8{ 0xab, 0x05, 0xab, 0xab };
    const trunc_exp = [_]u8{ 0x05, 0xab, 0xab };
    try std.testing.expectEqual(
        try compute(&t1, 0, &coins, .{ .index = 0, .script_code = &trunc_exp, .hash_type = all }),
        try compute(&t1, 0, &coins, .{ .index = 0, .script_code = &trunc_push, .hash_type = all }),
    );
    // v2 JoinSplit: mutating join_signature preserves digest; mutating join_key changes it.
    var buf2: [2400]u8 = undefined;
    const t2 = try build_synthetic_tx(&buf2, .{
        .version = 2,
        .branch = 0,
        .in_count = 1,
        .out_count = 1,
        .with_joinsplit = true,
    });
    const c2 = [_]Coin{.{ .value = 5000, .script = &.{0x51} }};
    const h_orig = try compute(&t2, 0, &c2, null);
    var buf2_sig = buf2;
    const sig_off = @intFromPtr(t2.join_signature.ptr) - @intFromPtr(&buf2);
    buf2_sig[sig_off] ^= 0xff;
    const t2_sig = try tx.Tx.decode(buf2_sig[0..t2.raw.len]);
    try std.testing.expectEqual(h_orig, try compute(&t2_sig, 0, &c2, null));
    var buf2_key = buf2;
    const key_off = @intFromPtr(t2.join_key.ptr) - @intFromPtr(&buf2);
    buf2_key[key_off] ^= 0x01;
    const t2_key = try tx.Tx.decode(buf2_key[0..t2.raw.len]);
    try std.testing.expect(!std.mem.eql(u8, &h_orig, &try compute(&t2_key, 0, &c2, null)));
}

fn expect_hash_relation(expect_equal: bool, a: Hash, b: Hash) !void {
    if (expect_equal) {
        try std.testing.expectEqual(a, b);
    } else {
        try std.testing.expect(!std.mem.eql(u8, &a, &b));
    }
}

fn check_sensitivity_version(ver: u32, br: u32) !void {
    var b_base: [512]u8 = undefined;
    var b_alt: [512]u8 = undefined;
    const c_base = [_]Coin{
        .{ .value = 5_000, .script = &.{ 0x76, 0xa9 } },
        .{ .value = 9_000, .script = &.{ 0x51, 0x52 } },
    };
    const c_val0 = [_]Coin{ .{ .value = 5_001, .script = &.{ 0x76, 0xa9 } }, c_base[1] };
    const c_scr1 = [_]Coin{ c_base[0], .{ .value = 9_000, .script = &.{ 0x51, 0x53 } } };
    const base: SynthSpec = .{ .version = ver, .branch = br, .in_count = 2, .out_count = 2 };
    const t = try build_synthetic_tx(&b_base, base);
    const i_all: Input = .{ .index = 0, .script_code = &.{0x51}, .hash_type = all };
    const i_none: Input = .{ .index = 0, .script_code = &.{0x51}, .hash_type = none };
    const i_sng: Input = .{ .index = 0, .script_code = &.{0x51}, .hash_type = single };
    const i_acp: Input = .{ .index = 0, .script_code = &.{0x51}, .hash_type = all_anyone_can_pay };
    const h_all = try compute(&t, br, &c_base, i_all);
    const h_none = try compute(&t, br, &c_base, i_none);
    const h_sng = try compute(&t, br, &c_base, i_sng);
    const h_acp = try compute(&t, br, &c_base, i_acp);

    // Mutating input 1 prevout changes ALL but never ALL|ACP.
    var s_prev = base;
    s_prev.prev_xor = 0x80;
    const t_prev = try build_synthetic_tx(&b_alt, s_prev);
    try expect_hash_relation(false, h_all, try compute(&t_prev, br, &c_base, i_all));
    try expect_hash_relation(true, h_acp, try compute(&t_prev, br, &c_base, i_acp));

    // Mutating input 1 sequence: v1/v4 NONE ignores it; v5/v6 NONE still commits to sequences.
    var s_seq = base;
    s_seq.seq_xor = 1;
    const t_seq = try build_synthetic_tx(&b_alt, s_seq);
    try expect_hash_relation(ver <= 4, h_none, try compute(&t_seq, br, &c_base, i_none));

    // Mutating output 1 changes ALL, never changes NONE or SINGLE(index 0).
    var s_out1 = base;
    s_out1.out_val_target = 1;
    s_out1.out_val_delta = 1;
    const t_out1 = try build_synthetic_tx(&b_alt, s_out1);
    try expect_hash_relation(false, h_all, try compute(&t_out1, br, &c_base, i_all));
    try expect_hash_relation(true, h_none, try compute(&t_out1, br, &c_base, i_none));
    try expect_hash_relation(true, h_sng, try compute(&t_out1, br, &c_base, i_sng));

    // Coin value, coin[1] script, and input.script_code commitments across protocol eras.
    try expect_hash_relation(ver <= 2, h_all, try compute(&t, br, &c_val0, i_all));
    try expect_hash_relation(ver <= 4, h_all, try compute(&t, br, &c_scr1, i_all));
    try expect_hash_relation(true, h_acp, try compute(&t, br, &c_scr1, i_acp));
    const i_alt_sc: Input = .{ .index = 0, .script_code = &.{0x52}, .hash_type = all };
    try expect_hash_relation(ver >= 5, h_all, try compute(&t, br, &c_base, i_alt_sc));
}

test "SIGHASH mode sensitivity and invariance matrix across v1, v4, v5, and v6" {
    try check_sensitivity_version(1, 0);
    try check_sensitivity_version(4, branch_sapling);
    try check_sensitivity_version(5, branch_nu5);
    try check_sensitivity_version(6, branch_nu6_3);
}

test "era boundary transitions: SIGHASH_SINGLE, hash types, and branch IDs" {
    const coins = [_]Coin{
        .{ .value = 1000, .script = &.{0x51} },
        .{ .value = 2000, .script = &.{0x52} },
    };
    var buf: [512]u8 = undefined;
    for ([_]u32{ 1, 2, 3, 4, 5, 6 }) |ver| {
        const br: u32 = switch (ver) {
            1, 2 => 0,
            3 => branch_overwinter,
            4 => branch_sapling,
            5 => branch_nu5,
            else => branch_nu6_3,
        };
        const spec: SynthSpec = .{ .version = ver, .branch = br, .in_count = 2, .out_count = 1 };
        const t = try build_synthetic_tx(&buf, spec);
        const inp_s: Input = .{ .index = 1, .script_code = &.{0x51}, .hash_type = single };
        const inp_sa: Input = .{
            .index = 1,
            .script_code = &.{0x51},
            .hash_type = single_anyone_can_pay,
        };
        if (ver <= 2) {
            const h_s = try compute(&t, br, &coins, inp_s);
            const h_sa = try compute(&t, br, &coins, inp_sa);
            try std.testing.expectEqual(legacy_single_fallback, h_s);
            try std.testing.expectEqual(legacy_single_fallback, h_sa);
            const h_br0 = try compute(&t, 0, &coins, null);
            try std.testing.expectEqual(h_br0, try compute(&t, 0x1234_5678, &coins, null));
        } else if (ver <= 4) {
            _ = try compute(&t, br, &coins, inp_s);
            _ = try compute(&t, br, &coins, inp_sa);
            try std.testing.expectError(error.InvalidBranch, compute(&t, 0, &coins, null));
            const h_a = try compute(&t, br, &coins, null);
            const h_b = try compute(&t, br ^ 1, &coins, null);
            try std.testing.expect(!std.mem.eql(u8, &h_a, &h_b));
        } else {
            try std.testing.expectError(error.MissingSingleOutput, compute(&t, br, &coins, inp_s));
            try std.testing.expectError(error.MissingSingleOutput, compute(&t, br, &coins, inp_sa));
            try std.testing.expectError(error.InvalidBranch, compute(&t, 0, &coins, null));
            try std.testing.expectError(error.BranchMismatch, compute(&t, br ^ 1, &coins, null));
        }
    }
}

test "v5 and v6 exhaustive 0..255 hash_type canonical check" {
    var buf: [512]u8 = undefined;
    // Exhaustively test all 256 hash_type bytes on v5 and v6: only the 6 canonical bytes pass.
    const c1 = [_]Coin{.{ .value = 1000, .script = &.{0x51} }};
    for ([_]struct { ver: u32, br: u32 }{
        .{ .ver = 5, .br = branch_nu5 },
        .{ .ver = 6, .br = branch_nu6_3 },
    }) |cfg| {
        const spec: SynthSpec = .{
            .version = cfg.ver,
            .branch = cfg.br,
            .in_count = 1,
            .out_count = 1,
        };
        const tm = try build_synthetic_tx(&buf, spec);
        const prep = try Prepared.init(&tm, cfg.br, &c1);
        var canonical_count: u32 = 0;
        for (0..256) |ht_raw| {
            const ht: u8 = @intCast(ht_raw);
            const inp: Input = .{ .index = 0, .script_code = &.{}, .hash_type = ht };
            if (is_canonical_hash_type(ht)) {
                canonical_count += 1;
                _ = try prep.compute(&tm, &c1, inp);
            } else {
                try std.testing.expectError(error.InvalidHashType, prep.compute(&tm, &c1, inp));
            }
        }
        try std.testing.expectEqual(@as(u32, 6), canonical_count);
    }
}

test "negative errors: versions, coins, indices, and scripts" {
    var buf: [512]u8 = undefined;
    const t5 = try build_synthetic_tx(&buf, .{
        .version = 5,
        .branch = branch_nu5,
        .in_count = 1,
        .out_count = 1,
    });
    const c1 = [_]Coin{.{ .value = 100, .script = &.{0x51} }};

    // Unsupported versions (0 and 7) and pre-v5 init_from_components.
    var bad_ver = t5;
    bad_ver.version = 0;
    try std.testing.expectError(error.UnsupportedVersion, compute(&bad_ver, branch_nu5, &c1, null));
    bad_ver.version = 7;
    try std.testing.expectError(error.UnsupportedVersion, compute(&bad_ver, branch_nu5, &c1, null));
    var buf4: [512]u8 = undefined;
    const t4 = try build_synthetic_tx(&buf4, .{
        .version = 4,
        .branch = branch_sapling,
        .in_count = 1,
        .out_count = 1,
    });
    const comps5 = digest.components(&t5);
    const pre_v5 = Prepared.init_from_components(&t4, branch_sapling, &c1, &comps5);
    try std.testing.expectError(error.UnsupportedVersion, pre_v5);

    // Coin count, value bounds, and coinbase restrictions.
    try std.testing.expectError(error.CoinCountMismatch, compute(&t5, branch_nu5, &.{}, null));
    const neg_coin = [_]Coin{.{ .value = -1, .script = &.{} }};
    const huge_coin = [_]Coin{.{ .value = c.max_money + 1, .script = &.{} }};
    try std.testing.expectError(error.InvalidCoin, compute(&t5, branch_nu5, &neg_coin, null));
    try std.testing.expectError(error.InvalidCoin, compute(&t5, branch_nu5, &huge_coin, null));
    var cb_buf: [512]u8 = undefined;
    const t_cb = try build_synthetic_tx(&cb_buf, .{
        .version = 5,
        .branch = branch_nu5,
        .in_count = 1,
        .out_count = 1,
        .coinbase = true,
    });
    try std.testing.expectError(error.CoinCountMismatch, compute(&t_cb, branch_nu5, &c1, null));
    const inp0: Input = .{ .index = 0, .script_code = &.{}, .hash_type = all };
    try std.testing.expectError(error.CoinbaseInput, compute(&t_cb, branch_nu5, &.{}, inp0));

    // Input index out of range and oversized script_code / coin script.
    const inp1: Input = .{ .index = 1, .script_code = &.{}, .hash_type = all };
    try std.testing.expectError(error.InputIndexOutOfRange, compute(&t5, branch_nu5, &c1, inp1));
    const giant = @as([*]const u8, @ptrFromInt(0x1000))[0 .. c.max_message + 1];
    const inp_giant: Input = .{ .index = 0, .script_code = giant, .hash_type = all };
    try std.testing.expectError(error.InvalidScriptCode, compute(&t5, branch_nu5, &c1, inp_giant));
    const giant_coin = [_]Coin{.{ .value = 1, .script = giant }};
    try std.testing.expectError(error.InvalidCoin, compute(&t5, branch_nu5, &giant_coin, null));
}

test "negative errors: malformed Tx structs" {
    var b5: [512]u8 = undefined;
    var b4: [512]u8 = undefined;
    var b6: [512]u8 = undefined;
    const t5 = try build_synthetic_tx(&b5, .{
        .version = 5,
        .branch = branch_nu5,
        .in_count = 1,
        .out_count = 1,
    });
    const t4 = try build_synthetic_tx(&b4, .{
        .version = 4,
        .branch = branch_sapling,
        .in_count = 1,
        .out_count = 1,
    });
    const t6 = try build_synthetic_tx(&b6, .{
        .version = 6,
        .branch = branch_nu6_3,
        .in_count = 1,
        .out_count = 1,
    });
    const c1 = [_]Coin{.{ .value = 100, .script = &.{0x51} }};

    // Header, transparent slices, Sapling v4/v5, Orchard, Ironwood, and JoinSplit corruptions.
    var bad = t5;
    bad.header = t5.header[0..19];
    try std.testing.expectError(error.MalformedTransaction, compute(&bad, branch_nu5, &c1, null));
    bad = t5;
    bad.inputs = t5.inputs[0 .. t5.inputs.len - 1];
    try std.testing.expectError(error.MalformedTransaction, compute(&bad, branch_nu5, &c1, null));
    bad = t5;
    bad.outputs = t5.outputs[0 .. t5.outputs.len - 1];
    try std.testing.expectError(error.MalformedTransaction, compute(&bad, branch_nu5, &c1, null));
    bad = t5;
    bad.sapling.spend_count = 1;
    try std.testing.expectError(error.MalformedTransaction, compute(&bad, branch_nu5, &c1, null));
    bad = t5;
    bad.orchard.count = 1;
    try std.testing.expectError(error.MalformedTransaction, compute(&bad, branch_nu5, &c1, null));
    bad = t5;
    bad.ironwood.flags = 1;
    try std.testing.expectError(error.MalformedTransaction, compute(&bad, branch_nu5, &c1, null));
    var bad4 = t4;
    bad4.sapling.balance = c.max_money + 1;
    try std.testing.expectError(
        error.MalformedTransaction,
        compute(&bad4, branch_sapling, &c1, null),
    );
    bad4 = t4;
    bad4.joinsplits = t4.raw[0..10];
    try std.testing.expectError(
        error.MalformedTransaction,
        compute(&bad4, branch_sapling, &c1, null),
    );
    var bad6 = t6;
    bad6.ironwood.count = 1;
    bad6.ironwood.flags = 8;
    try std.testing.expectError(
        error.MalformedTransaction,
        compute(&bad6, branch_nu6_3, &c1, null),
    );
}

test "negative errors: mismatched Prepared and Components" {
    var b5: [512]u8 = undefined;
    var b_cb: [512]u8 = undefined;
    var b_alt: [512]u8 = undefined;
    const t5 = try build_synthetic_tx(&b5, .{
        .version = 5,
        .branch = branch_nu5,
        .in_count = 1,
        .out_count = 1,
    });
    const t_cb = try build_synthetic_tx(&b_cb, .{
        .version = 5,
        .branch = branch_nu5,
        .in_count = 1,
        .out_count = 1,
        .coinbase = true,
    });
    const t5_alt = try build_synthetic_tx(&b_alt, .{
        .version = 5,
        .branch = branch_nu5,
        .in_count = 1,
        .out_count = 1,
        .lock_time = 999,
    });
    const c1 = [_]Coin{.{ .value = 100, .script = &.{0x51} }};
    const prep = try Prepared.init(&t5, branch_nu5, &c1);
    try std.testing.expectError(error.MalformedTransaction, prep.compute(&t5_alt, &c1, null));
    const c_alt = digest.components(&t5_alt);
    const c_cb = digest.components(&t_cb);
    try std.testing.expectError(
        error.MalformedTransaction,
        Prepared.init_from_components(&t5, branch_nu5, &c1, &c_alt),
    );
    try std.testing.expectError(
        error.MalformedTransaction,
        Prepared.init_from_components(&t5, branch_nu5, &c1, &c_cb),
    );
    var bad_comps = digest.components(&t5);
    bad_comps.ironwood[0] = 1;
    try std.testing.expectError(
        error.MalformedTransaction,
        Prepared.init_from_components(&t5, branch_nu5, &c1, &bad_comps),
    );
    var bad_trans = digest.components(&t5);
    bad_trans.transparent[0] ^= 0xff;
    try std.testing.expectError(
        error.MalformedTransaction,
        Prepared.init_from_components(&t5, branch_nu5, &c1, &bad_trans),
    );
}

fn check_property_tx(
    rand: std.Random,
    t: *const tx.Tx,
    br: u32,
    coins: []const Coin,
    coinbase: bool,
    cursor: *Cursor,
) !void {
    const prep = try Prepared.init(t, br, coins);
    const sh_one = try compute(t, br, coins, null);
    try std.testing.expectEqual(sh_one, try prep.compute(t, coins, null));
    try std.testing.expectEqual(sh_one, try prep.compute_with_cursor(cursor, t, coins, null));
    if (t.version >= 5 and (coinbase or t.input_count == 0)) {
        try std.testing.expectEqual(digest.ids(t).txid, sh_one);
    }
    const canonical = [_]u8{
        all,                none,                single,
        all_anyone_can_pay, none_anyone_can_pay, single_anyone_can_pay,
    };
    if (coinbase or t.input_count == 0) return;
    for (0..t.input_count) |idx_usize| {
        const idx: u32 = @intCast(idx_usize);
        const ht = canonical[rand.intRangeLessThan(usize, 0, canonical.len)];
        const inp: Input = .{ .index = idx, .script_code = &.{ 0x76, 0xa9 }, .hash_type = ht };
        if (t.version >= 5 and (ht & mode_mask) == single and idx >= t.output_count) {
            try std.testing.expectError(
                error.MissingSingleOutput,
                prep.compute_with_cursor(cursor, t, coins, inp),
            );
            continue;
        }
        const expected = try compute(t, br, coins, inp);
        try std.testing.expectEqual(expected, try prep.compute_with_cursor(cursor, t, coins, inp));
        try std.testing.expectEqual(expected, try prep.compute_with_cursor(cursor, t, coins, inp));
    }
    const back: Input = .{ .index = 0, .script_code = &.{0x51}, .hash_type = all };
    try std.testing.expectEqual(
        try compute(t, br, coins, back),
        try prep.compute_with_cursor(cursor, t, coins, back),
    );
}

test "seeded deterministic property tests across v1..v6 and truncated prefixes" {
    var prng = std.Random.DefaultPrng.init(0x5a43_4153_485f_5348);
    const rand = prng.random();
    var buf: [2400]u8 = undefined;
    var coins_buf: [6]Coin = undefined;
    var script_bufs: [6][16]u8 = undefined;
    var cursor: Cursor = .{};

    for (0..48) |iter| {
        const ver: u32 = @intCast((iter % 6) + 1);
        const br: u32 = if (ver <= 2) 0 else (rand.int(u32) | 1);
        const coinbase = (iter % 11 == 0);
        const in_count: u32 = if (coinbase) 1 else rand.intRangeAtMost(u32, 0, 5);
        const out_count: u32 = rand.intRangeAtMost(u32, 0, 5);
        const with_js = !coinbase and (ver >= 2 and ver <= 4) and (iter % 7 == 0);
        const t = try build_synthetic_tx(&buf, .{
            .version = ver,
            .branch = br,
            .in_count = in_count,
            .out_count = out_count,
            .coinbase = coinbase,
            .with_joinsplit = with_js,
        });
        const coin_len: u32 = if (coinbase) 0 else in_count;
        for (0..coin_len) |i| {
            const slen = rand.intRangeAtMost(usize, 0, 16);
            rand.bytes(script_bufs[i][0..slen]);
            coins_buf[i] = .{
                .value = rand.intRangeAtMost(i64, 0, 1_000_000_000),
                .script = script_bufs[i][0..slen],
            };
        }
        try check_property_tx(rand, &t, br, coins_buf[0..coin_len], coinbase, &cursor);
        if (iter < 6) {
            const cut = rand.intRangeLessThan(usize, 0, t.raw.len);
            try std.testing.expectError(error.Truncated, tx.Tx.decode(t.raw[0..cut]));
        }
    }
}

test "zero-heap memory footprint and linear 1000-input scalability on v4, v5, and v6" {
    try std.testing.expect(@sizeOf(Cursor) <= 64);
    try std.testing.expect(@sizeOf(Prepared) <= 512);

    const n: u32 = 1000;
    const Static = struct {
        var tx_buf: [128 * 1024]u8 = undefined;
        var coins: [n]Coin = undefined;
        var script: [25]u8 = .{
            0x76, 0xa9, 0x14, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
            0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x88, 0xac,
        };
    };
    for (0..n) |i| {
        Static.coins[i] = .{ .value = @intCast(50_000 + i), .script = &Static.script };
    }
    for ([_]struct { ver: u32, br: u32 }{
        .{ .ver = 4, .br = branch_sapling },
        .{ .ver = 5, .br = branch_nu5 },
        .{ .ver = 6, .br = branch_nu6_3 },
    }) |cfg| {
        const t = try build_synthetic_tx(&Static.tx_buf, .{
            .version = cfg.ver,
            .branch = cfg.br,
            .in_count = n,
            .out_count = n,
        });
        const prepared = try Prepared.init(&t, cfg.br, &Static.coins);
        var cursor: Cursor = .{};
        var prev_hash: Hash = c.zero;
        for (0..n) |i_usize| {
            const i: u32 = @intCast(i_usize);
            const ht: u8 = if (i % 3 == 0) single else all;
            const inp: Input = .{ .index = i, .script_code = &Static.script, .hash_type = ht };
            const h = try prepared.compute_with_cursor(&cursor, &t, &Static.coins, inp);
            try std.testing.expect(!std.mem.eql(u8, &prev_hash, &h));
            prev_hash = h;
            if (i == 0 or i == n / 2 or i == n - 1) {
                try std.testing.expectEqual(try compute(&t, cfg.br, &Static.coins, inp), h);
            }
        }
        try std.testing.expectEqual(n - 1, cursor.input_index);
        try std.testing.expectEqual(n - 1, cursor.output_index);
    }
}
