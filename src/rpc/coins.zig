//! Pure, zero-heap Zcash `gettxout` JSON response producer over live `service.Service(Host)`.
//!
//! Resolves unspent legacy transparent outputs (`v1..v6` and NU8 `v7` legacy transparent outputs)
//! from `owner.pending.pool` (when `include_mempool == true`) and the production UTXO index
//! `owner.host.index` (namespace 0 via `index.outpoint`), resolving exact confirmed transaction
//! version via O(1) window lookup or single-block `tx_lookup.scan_block_for_tx` at `coin.height`
//! with zero chain scans.
//!
//! Stock semantics and explicit v7 boundary:
//! - Mempool pending spends hide confirmed or unconfirmed outputs when `include_mempool == true`.
//! - Unconfirmed mempool outputs return `confirmations = 0`, `coinbase = false`, and `bestblock`
//!   set to the synchronized tip hash; they return `null` when `include_mempool == false`.
//! - Confirmed outputs (including immature coinbases) return `confirmations = tip - height + 1`,
//!   exact `version` from the creating transaction (never inferred from tip epoch), and `coinbase`.
//! - NU8 `v7` legacy transparent outputs (`0 <= n < legacy_output_count`) are returned with
//!   `version = 7` and standard `scriptPubKey`; ZIP 273 PQ outputs live in namespace 9 without a
//!   `scriptPubKey` and return `null` under stock `gettxout` (matching Zakura `tx.outputs()`).
//! - `scriptPubKey` populates `asm`, `hex`, `type`, plus `reqSigs = 1` and canonical Base58Check
//!   `addresses` for P2PKH (`t1`/`tm`) and P2SH (`t3`/`t2`), matching Zakura `OutputObject`.
//!
//! Provenance and licensing:
//! - `gettxout` schema (`bestblock`, `confirmations`, `value`, `scriptPubKey`, `version`,
//!   `coinbase`) and `OutputObject::from_output`: Zakura (`zakura-rpc/src/methods.rs`,
//!   `methods/types/transaction.rs`, MIT OR Apache-2.0) and Bitcoin Core / `zcashd`
//!   (`src/rpc/blockchain.cpp`, `src/rpc/rawtransaction.cpp`, MIT License).
//! - Standard script classification (`pubkeyhash`, `scripthash`, `multisig`, `nulldata`,
//!   `pubkey`, `nonstandard`) and `asm` formatting: `zcash_script` (`solver.rs`, `push_value.rs`,
//!   MIT OR Apache-2.0).
//! - Zcash transparent Base58Check address prefixes (`0x1cb8`, `0x1cbd`, `0x1d25`, `0x1cba`):
//!   Zcash Protocol Specification §5.6.1.1 (CC-BY-SA-4.0 / MIT) and local
//!   `src/consensus/rewards/funding.zig`.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const rules = @import("../chain/root.zig").rules;
const idx = @import("../state/root.zig").index;
const catalog = @import("../storage/root.zig").catalog;
const script_vm = @import("../consensus/root.zig").script;
const tx_lookup = @import("../storage/root.zig").tx_lookup;
const block_tx = @import("../consensus/root.zig").block_transaction;
const v7 = @import("../chain/root.zig").v7;
const rpc = @import("wire/root.zig");
const json = @import("wire/json.zig");

const Op = script_vm.Op;

const mainnet_p2pkh_prefix = [2]u8{ 0x1c, 0xb8 };
const mainnet_p2sh_prefix = [2]u8{ 0x1c, 0xbd };
const testnet_p2pkh_prefix = [2]u8{ 0x1d, 0x25 };
const testnet_p2sh_prefix = [2]u8{ 0x1c, 0xba };

const b58_alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const max_base58_addr_bytes: u32 = 40;
const hex_lower = "0123456789abcdef";

comptime {
    assert(b58_alphabet.len == 58);
    assert(v7.tx_version == 7);
    assert(script_vm.max_script_size == 10_000);
    assert(script_vm.max_element_size == 520);
}

pub const Error = error{
    NodeStopped,
    IndexOutOfSync,
    CorruptIndex,
    CorruptBlock,
    CorruptTransaction,
    NoSpace,
    InvalidJsonOutput,
};

const ScriptType = enum(u8) {
    pubkeyhash,
    scripthash,
    multisig,
    nulldata,
    pubkey,
    nonstandard,

    fn as_str(self: ScriptType) []const u8 {
        assert(@intFromEnum(self) <= @intFromEnum(ScriptType.nonstandard));
        return switch (self) {
            .pubkeyhash => "pubkeyhash",
            .scripthash => "scripthash",
            .multisig => "multisig",
            .nulldata => "nulldata",
            .pubkey => "pubkey",
            .nonstandard => "nonstandard",
        };
    }
};

const ScriptInfo = struct {
    kind: ScriptType,
    hash160: ?[20]u8 = null,
};

const ResolvedOut = struct {
    best_block: c.Hash,
    confirmations: u32,
    value: i64,
    script: []const u8,
    version: u32,
    coinbase: bool,
    network: rules.Network,
};

/// Maps a `gettxout` producer `Error` to a canonical Zcash / JSON-RPC `rpc.RpcError`.
pub fn to_rpc_error(err: Error) rpc.RpcError {
    comptime assert(@intFromEnum(rpc.ErrorCode.database) == -20);
    comptime assert(@intFromEnum(rpc.ErrorCode.deserialization) == -22);
    const make = rpc.RpcError.from_code;
    return switch (err) {
        error.NodeStopped => make(.internal_error, "Node is stopped or preparing state update"),
        error.IndexOutOfSync => make(.database, "Coin or mempool state out of sync with tip"),
        error.CorruptIndex, error.CorruptBlock => make(.database, "Corrupt chain or coin index"),
        error.CorruptTransaction => make(.deserialization, "Failed to decode transaction"),
        error.NoSpace => make(.response_too_large, "Encoded gettxout payload exceeds buffer"),
        error.InvalidJsonOutput => make(.internal_error, "Failed to encode canonical JSON"),
    };
}

/// Resolves and encodes a stock Zcash `gettxout` JSON object into `dst`, or returns `null` if
/// the legacy transparent output `(txid, n)` is absent, spent, or a non-legacy PQ output.
pub fn encode(
    owner: anytype,
    txid: c.Hash,
    n: u32,
    include_mempool: bool,
    dst: []u8,
) Error!?[]const u8 {
    try check_owner_synced(owner);
    const host = owner.host;
    const cat = &host.catalog;
    const uindex = &host.index;
    const pool = &owner.pending.pool;
    const best_block = cat.tip();
    const tip_height = cat.height;
    const network = host.head.chain.network;
    const key = idx.outpoint(txid, n);

    if (include_mempool) {
        if (pool.conflict_owner(key) != null) return null;
        if (pool.get(txid)) |entry| {
            const btx = try decode_block_tx(entry.raw);
            if (is_block_tx_coinbase(&btx)) return error.CorruptTransaction;
            const out = (try legacy_output_at(&btx, n)) orelse return null;
            return try write_txout_json(dst, .{
                .best_block = best_block,
                .confirmations = 0,
                .value = out.value,
                .script = out.script,
                .version = btx.standard_tx().version,
                .coinbase = false,
                .network = network,
            });
        }
    }

    const coin = uindex.lookup(key, false) catch |err| switch (err) {
        error.MissingCoin => return null,
        else => return error.CorruptIndex,
    };
    if (coin.height > tip_height) return error.CorruptIndex;
    if (coin.amount < 0 or coin.amount > c.max_money) return error.CorruptIndex;
    const confirmations = std.math.add(u32, tip_height - coin.height, 1) catch
        return error.CorruptIndex;
    const raw_tx = try resolve_confirmed_tx_bytes(owner, cat, coin.height, txid);
    const btx = try decode_block_tx(raw_tx);
    if (is_block_tx_coinbase(&btx) != coin.coinbase) return error.CorruptIndex;
    const tx_out = (try legacy_output_at(&btx, n)) orelse return error.CorruptIndex;
    if (tx_out.value != coin.amount or !std.mem.eql(u8, tx_out.script, coin.script)) {
        return error.CorruptIndex;
    }

    const encoded = try write_txout_json(dst, .{
        .best_block = best_block,
        .confirmations = confirmations,
        .value = coin.amount,
        .script = coin.script,
        .version = btx.standard_tx().version,
        .coinbase = coin.coinbase,
        .network = network,
    });
    assert(encoded.len >= 2 and encoded[0] == '{' and encoded[encoded.len - 1] == '}');
    return encoded;
}

fn check_owner_synced(owner: anytype) Error!void {
    const host = owner.host;
    const uindex = &host.index;
    const head = &host.head;
    const cat = &host.catalog;
    if (host.stopped or uindex.state == .preparing) return error.NodeStopped;
    if (!owner.pending.stamp.same(uindex.stamp)) return error.IndexOutOfSync;
    if (cat.height >= cat.entries.len or head.chain.height != cat.height) {
        return error.IndexOutOfSync;
    }
    const tip = cat.tip();
    if (!std.mem.eql(u8, &uindex.stamp.tip, &head.chain.tip)) return error.IndexOutOfSync;
    if (!std.mem.eql(u8, &uindex.stamp.tip, &tip)) return error.IndexOutOfSync;
    assert(head.chain.height == cat.height);
    assert(uindex.state != .preparing);
}

fn resolve_confirmed_tx_bytes(
    owner: anytype,
    cat: *const catalog.Catalog,
    height: u32,
    txid: c.Hash,
) Error![]const u8 {
    assert(height <= cat.height);
    if (owner.indexed) {
        const fast = owner.lookup.lookup_raw(cat, txid) catch |err| return switch (err) {
            error.CatalogMismatch, error.MalformedBlock => error.CorruptBlock,
            else => error.CorruptIndex,
        };
        if (fast) |hit| {
            if (hit.location.height == height) {
                assert(hit.bytes.len == hit.location.len);
                return hit.bytes;
            }
        }
    }
    const hit = tx_lookup.scan_block_for_tx(cat, height, txid) catch |err| return switch (err) {
        error.CatalogMismatch, error.MalformedBlock => error.CorruptBlock,
        else => error.CorruptIndex,
    };
    const found = hit orelse return error.CorruptIndex;
    assert(found.location.height == height);
    return found.bytes;
}

fn decode_block_tx(raw: []const u8) Error!block_tx.BlockTx {
    if (raw.len == 0 or raw.len > c.max_block) return error.CorruptTransaction;
    var r = c.Reader.init(raw) catch return error.CorruptTransaction;
    const btx = block_tx.BlockTx.read(&r) catch return error.CorruptTransaction;
    if (r.left() != 0) return error.CorruptTransaction;
    assert(btx.raw_bytes().len == raw.len);
    assert(btx.standard_tx().version >= 1 and btx.standard_tx().version <= v7.tx_version);
    return btx;
}

fn is_block_tx_coinbase(btx: *const block_tx.BlockTx) bool {
    const version = btx.standard_tx().version;
    assert(version >= 1 and version <= v7.tx_version);
    return switch (btx.*) {
        .legacy => |*l| l.is_coinbase(),
        .v7 => |*v| v.view.is_coinbase(),
    };
}

fn legacy_output_at(btx: *const block_tx.BlockTx, n: u32) Error!?tx.Output {
    const std_tx = btx.standard_tx();
    if (n >= std_tx.output_count) return null;
    var r = c.Reader.init(std_tx.outputs) catch return error.CorruptTransaction;
    var i: u32 = 0;
    while (i <= n) : (i += 1) {
        const out = tx.Output.read(&r) catch return error.CorruptTransaction;
        if (i == n) {
            if (out.value < 0 or out.value > c.max_money) return error.CorruptTransaction;
            assert(out.value >= 0);
            return out;
        }
    }
    unreachable;
}

fn write_txout_json(dst: []u8, out: ResolvedOut) Error![]const u8 {
    assert(out.version >= 1 and out.version <= v7.tx_version);
    assert(out.value >= 0 and out.value <= c.max_money);
    var w: json.Writer = .{ .bytes = dst };
    write_txout_fields(&w, out) catch |err| return map_json_error(err);
    const written = w.written();
    assert(written.len >= 2 and written[0] == '{' and written[written.len - 1] == '}');
    return written;
}

fn write_txout_fields(w: *json.Writer, out: ResolvedOut) json.Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("bestblock", true);
    try w.put_hash_display(out.best_block);
    try w.put_key("confirmations", false);
    try w.put_int(u32, out.confirmations);
    try w.put_key("value", false);
    try w.put_zat_as_zec(out.value);
    try w.put_key("scriptPubKey", false);
    try write_script_pub_key(w, out.script, out.network);
    try w.put_key("version", false);
    try w.put_int(u32, out.version);
    try w.put_key("coinbase", false);
    try w.put_bool(out.coinbase);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_script_pub_key(
    w: *json.Writer,
    script: []const u8,
    network: rules.Network,
) json.Error!void {
    const info = classify_script(script);
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("asm", true);
    try write_script_asm_string(w, script);
    try w.put_key("hex", false);
    try w.put_hex_string(script);
    if (info.hash160) |hash| {
        try w.put_key("reqSigs", false);
        try w.put_int(u32, 1);
        try w.put_key("type", false);
        try w.put_string(info.kind.as_str());
        var addr_buf: [max_base58_addr_bytes]u8 = undefined;
        const addr = encode_transparent_address(network, info.kind, hash, &addr_buf);
        try w.put_key("addresses", false);
        try w.put_byte('[');
        try w.put_string(addr);
        try w.put_byte(']');
    } else {
        try w.put_key("type", false);
        try w.put_string(info.kind.as_str());
    }
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

// =============================================================================
// Standard Script Classification & Base58Check Transparent Address Encoding
// =============================================================================

fn classify_script(script: []const u8) ScriptInfo {
    assert(script.len <= c.max_block);
    if (script.len == 25 and
        script[0] == Op.dup and
        script[1] == Op.hash160 and
        script[2] == 0x14 and
        script[23] == Op.equalverify and
        script[24] == Op.checksig)
    {
        return .{ .kind = .pubkeyhash, .hash160 = script[3..23].* };
    }
    if (script.len == 23 and
        script[0] == Op.hash160 and
        script[1] == 0x14 and
        script[22] == Op.equal)
    {
        return .{ .kind = .scripthash, .hash160 = script[2..22].* };
    }
    if (is_p2pk(script)) return .{ .kind = .pubkey };
    if (is_nulldata(script)) return .{ .kind = .nulldata };
    if (is_multisig(script)) return .{ .kind = .multisig };
    assert(script.len != 23 or script[0] != Op.hash160 or script[1] != 0x14 or
        script[22] != Op.equal);
    return .{ .kind = .nonstandard };
}

fn is_p2pk(script: []const u8) bool {
    const compressed = script.len == 35 and script[0] == 33 and script[34] == Op.checksig;
    const uncompressed = script.len == 67 and script[0] == 65 and script[66] == Op.checksig;
    assert(!(compressed and uncompressed));
    assert(Op.checksig == 0xac);
    return compressed or uncompressed;
}

fn is_nulldata(script: []const u8) bool {
    if (script.len == 0 or script[0] != Op.@"return") return false;
    var pc: usize = 1;
    while (pc < script.len) {
        const op = script[pc];
        pc += 1;
        if (op == Op.zero or op == Op.one_negate or (op >= Op.one and op <= Op.sixteen)) {
            continue;
        }
        const push_len = read_push_len(op, script, &pc) orelse return false;
        if (push_len > script_vm.max_element_size or push_len > script.len - pc) return false;
        pc += push_len;
    }
    assert(pc == script.len);
    assert(script[0] == Op.@"return");
    return true;
}

fn is_multisig(script: []const u8) bool {
    if (script.len < 4) return false;
    if (script[script.len - 1] != Op.checkmultisig) return false;
    const req = small_int_value(script[0]) orelse return false;
    const total = small_int_value(script[script.len - 2]) orelse return false;
    if (req == 0 or total == 0 or req > total) return false;

    const end = script.len - 2;
    var pc: usize = 1;
    var count: u8 = 0;
    while (pc < end) {
        const op = script[pc];
        pc += 1;
        const push_len = read_push_len(op, script[0..end], &pc) orelse return false;
        if (push_len > end - pc) return false;
        if (!is_valid_multisig_pubkey(script[pc..][0..push_len])) return false;
        pc += push_len;
        count += 1;
        if (count > total) return false;
    }
    assert(pc == end);
    assert(total <= 16);
    return count == total;
}

fn small_int_value(op: u8) ?u8 {
    comptime assert(Op.one == 0x51 and Op.sixteen == 0x60);
    if (op >= Op.one and op <= Op.sixteen) {
        const val: u8 = op - Op.one + 1;
        assert(val >= 1 and val <= 16);
        return val;
    }
    return null;
}

fn is_valid_multisig_pubkey(bytes: []const u8) bool {
    if (bytes.len == 0) return false;
    const first = bytes[0];
    assert(bytes.len >= 1);
    return switch (first) {
        0x02, 0x03 => bytes.len == 33,
        0x04, 0x06, 0x07 => bytes.len == 65,
        else => false,
    };
}

fn read_push_len(op: u8, bytes: []const u8, pc: *usize) ?usize {
    assert(pc.* <= bytes.len);
    if (op >= 0x01 and op <= 0x4b) return op;
    if (op == Op.pushdata1) {
        if (bytes.len - pc.* < 1) return null;
        const n: usize = bytes[pc.*];
        pc.* += 1;
        return n;
    }
    if (op == Op.pushdata2) {
        if (bytes.len - pc.* < 2) return null;
        const n: usize = std.mem.readInt(u16, bytes[pc.*..][0..2], .little);
        pc.* += 2;
        return n;
    }
    if (op == Op.pushdata4) {
        if (bytes.len - pc.* < 4) return null;
        const n: usize = std.mem.readInt(u32, bytes[pc.*..][0..4], .little);
        pc.* += 4;
        return n;
    }
    assert(op > Op.pushdata4 or op == 0);
    return null;
}

/// Encodes a canonical Zcash transparent Base58Check address (`t1`/`t3`/`tm`/`t2`).
pub fn encode_transparent_address(
    network: rules.Network,
    kind: ScriptType,
    hash160: [20]u8,
    out: *[max_base58_addr_bytes]u8,
) []const u8 {
    assert(kind == .pubkeyhash or kind == .scripthash);
    const prefix = if (kind == .pubkeyhash)
        (if (network == .mainnet) mainnet_p2pkh_prefix else testnet_p2pkh_prefix)
    else
        (if (network == .mainnet) mainnet_p2sh_prefix else testnet_p2sh_prefix);

    var payload: [26]u8 = undefined;
    payload[0] = prefix[0];
    payload[1] = prefix[1];
    @memcpy(payload[2..22], &hash160);
    const checksum = c.sha256d(payload[0..22]);
    @memcpy(payload[22..26], checksum[0..4]);

    var digits: [max_base58_addr_bytes]u8 = @splat(0);
    var digits_len: usize = 0;
    for (payload) |byte| {
        var carry: u32 = byte;
        var j: usize = 0;
        while (j < digits_len or carry != 0) : (j += 1) {
            assert(j < digits.len);
            const acc: u32 = @as(u32, digits[j]) * 256 + carry;
            digits[j] = @intCast(acc % 58);
            carry = acc / 58;
        }
        if (j > digits_len) digits_len = j;
    }

    var written: usize = 0;
    for (payload) |byte| {
        if (byte != 0) break;
        out[written] = '1';
        written += 1;
    }
    var k = digits_len;
    while (k > 0) {
        k -= 1;
        out[written] = b58_alphabet[digits[k]];
        written += 1;
    }
    assert(written >= 34 and written <= 36);
    return out[0..written];
}

// =============================================================================
// Bounded Zero-Alloc Script ASM Disassembler (matching `zcash_script` / `zcashd`)
// =============================================================================

fn write_script_asm_string(w: *json.Writer, script: []const u8) json.Error!void {
    const before = w.pos;
    try w.put_byte('"');
    var pc: usize = 0;
    var first = true;
    while (pc < script.len) {
        if (!first) try w.put_byte(' ');
        first = false;
        const op = script[pc];
        pc += 1;
        if (op == Op.zero) {
            try w.put_byte('0');
        } else if (op == Op.one_negate) {
            try w.put_raw("-1");
        } else if (op >= Op.one and op <= Op.sixteen) {
            try w.put_int(u8, op - Op.one + 1);
        } else if (op >= 0x01 and op <= Op.pushdata4) {
            const push_len = read_push_len(op, script, &pc) orelse {
                try w.put_raw("[error]");
                break;
            };
            if (push_len > script.len - pc) {
                try w.put_raw("[error]");
                break;
            }
            const data = script[pc..][0..push_len];
            pc += push_len;
            try write_asm_push_data(w, data);
        } else {
            try w.put_raw(opcode_name(op));
        }
    }
    try w.put_byte('"');
    assert(w.pos >= before + 2);
    assert(w.bytes[before] == '"');
}

fn write_asm_push_data(w: *json.Writer, data: []const u8) json.Error!void {
    if (data.len <= 4) {
        const val = decode_script_num_4(data);
        try w.put_int(i64, val);
        assert(val >= -0x7fff_ffff and val <= 0x7fff_ffff);
        return;
    }
    const needed: u64 = @as(u64, data.len) * 2;
    if (needed > w.bytes.len - w.pos) return error.NoSpace;
    for (data) |b| {
        w.bytes[w.pos] = hex_lower[b >> 4];
        w.bytes[w.pos + 1] = hex_lower[b & 0x0f];
        w.pos += 2;
    }
    assert(w.pos <= w.bytes.len);
}

fn decode_script_num_4(data: []const u8) i64 {
    assert(data.len <= 4);
    if (data.len == 0) return 0;
    var mag: u64 = 0;
    for (data, 0..) |b, i| {
        mag |= @as(u64, b) << @intCast(i * 8);
    }
    const sign_bit: u64 = @as(u64, 0x80) << @intCast((data.len - 1) * 8);
    if ((mag & sign_bit) != 0) {
        const cleared = mag & ~sign_bit;
        const out = -@as(i64, @intCast(cleared));
        assert(out <= 0);
        return out;
    }
    const out: i64 = @intCast(mag);
    assert(out >= 0);
    return out;
}

const op_table_61_to_b9 = [_][]const u8{
    "OP_NOP",                 "OP_VER",             "OP_IF",
    "OP_NOTIF",               "OP_VERIF",           "OP_VERNOTIF",
    "OP_ELSE",                "OP_ENDIF",           "OP_VERIFY",
    "OP_RETURN",              "OP_TOALTSTACK",      "OP_FROMALTSTACK",
    "OP_2DROP",               "OP_2DUP",            "OP_3DUP",
    "OP_2OVER",               "OP_2ROT",            "OP_2SWAP",
    "OP_IFDUP",               "OP_DEPTH",           "OP_DROP",
    "OP_DUP",                 "OP_NIP",             "OP_OVER",
    "OP_PICK",                "OP_ROLL",            "OP_ROT",
    "OP_SWAP",                "OP_TUCK",            "OP_CAT",
    "OP_SUBSTR",              "OP_LEFT",            "OP_RIGHT",
    "OP_SIZE",                "OP_INVERT",          "OP_AND",
    "OP_OR",                  "OP_XOR",             "OP_EQUAL",
    "OP_EQUALVERIFY",         "OP_RESERVED1",       "OP_RESERVED2",
    "OP_1ADD",                "OP_1SUB",            "OP_2MUL",
    "OP_2DIV",                "OP_NEGATE",          "OP_ABS",
    "OP_NOT",                 "OP_0NOTEQUAL",       "OP_ADD",
    "OP_SUB",                 "OP_MUL",             "OP_DIV",
    "OP_MOD",                 "OP_LSHIFT",          "OP_RSHIFT",
    "OP_BOOLAND",             "OP_BOOLOR",          "OP_NUMEQUAL",
    "OP_NUMEQUALVERIFY",      "OP_NUMNOTEQUAL",     "OP_LESSTHAN",
    "OP_GREATERTHAN",         "OP_LESSTHANOREQUAL", "OP_GREATERTHANOREQUAL",
    "OP_MIN",                 "OP_MAX",             "OP_WITHIN",
    "OP_RIPEMD160",           "OP_SHA1",            "OP_SHA256",
    "OP_HASH160",             "OP_HASH256",         "OP_CODESEPARATOR",
    "OP_CHECKSIG",            "OP_CHECKSIGVERIFY",  "OP_CHECKMULTISIG",
    "OP_CHECKMULTISIGVERIFY", "OP_NOP1",            "OP_CHECKLOCKTIMEVERIFY",
    "OP_NOP3",                "OP_NOP4",            "OP_NOP5",
    "OP_NOP6",                "OP_NOP7",            "OP_NOP8",
    "OP_NOP9",                "OP_NOP10",
};

comptime {
    assert(op_table_61_to_b9.len == 0xb9 - 0x61 + 1);
    assert(std.mem.eql(u8, op_table_61_to_b9[Op.dup - 0x61], "OP_DUP"));
    assert(std.mem.eql(u8, op_table_61_to_b9[Op.hash160 - 0x61], "OP_HASH160"));
    assert(std.mem.eql(u8, op_table_61_to_b9[Op.equal - 0x61], "OP_EQUAL"));
    assert(std.mem.eql(u8, op_table_61_to_b9[Op.equalverify - 0x61], "OP_EQUALVERIFY"));
    assert(std.mem.eql(u8, op_table_61_to_b9[Op.checksig - 0x61], "OP_CHECKSIG"));
    assert(std.mem.eql(u8, op_table_61_to_b9[Op.checkmultisig - 0x61], "OP_CHECKMULTISIG"));
    assert(std.mem.eql(u8, op_table_61_to_b9[0xb1 - 0x61], "OP_CHECKLOCKTIMEVERIFY"));
}

fn opcode_name(op: u8) []const u8 {
    assert(op != Op.zero and op != Op.one_negate);
    if (op == Op.reserved) return "OP_RESERVED";
    if (op >= 0x61 and op <= 0xb9) {
        assert(op - 0x61 < op_table_61_to_b9.len);
        return op_table_61_to_b9[op - 0x61];
    }
    return "OP_UNKNOWN";
}

fn map_json_error(err: json.Error) Error {
    comptime assert(json.max_depth == 8);
    comptime assert(json.max_json_bytes >= 2 * c.max_block);
    return switch (err) {
        error.NoSpace => error.NoSpace,
        else => error.InvalidJsonOutput,
    };
}

test {
    _ = @import("coins_test.zig");
}
