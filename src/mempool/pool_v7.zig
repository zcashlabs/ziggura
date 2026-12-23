//! Cycle-free NU8 v7 transaction helpers for `pool.zig`.
//!
//! Isolates v7 prefix detection, ZIP 273 namespace-9 PQ outpoint key construction, v7 conflict
//! counting, v7/legacy block transaction validation, and error translation from `v7_admission.zig`
//! and `state/v7/ledger.zig` so `pool.zig` stays free of circular module dependencies.
//!
//! Protocol specifications and provenance:
//! - Draft ZIP 248 (v7 Transaction Format & Block Auth Commitment), ZIP 280 (NU8), and ZIP 273
//!   (shared legacy+PQ transparent outpoint numbering and namespace-9 PQ UTXO isolation)
//!   (MIT License).
//! - Key layout (`index.Key` tag 9) and `BlockTx` / `V7Tx` integration aligned with local
//!   `src/state/index/root.zig`, `src/chain/v7/root.zig`, `src/consensus/block_transaction.zig`,
//!   and `src/state/v7/bridge.zig`.
//!
//! Core guarantees: zero heap allocation, zero recursion, zero hidden I/O, bounded stack usage,
//! explicit error sets, and fail-closed validation.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const idx = @import("../state/root.zig").index;
const v7 = @import("../chain/root.zig").v7;
const block_tx = @import("../consensus/root.zig").block_transaction;
const bridge = @import("../state/root.zig").v7_bridge;

/// Reserved `index.Key[0]` namespace for ZIP 273 PQ transparent UTXOs (distinct from legacy ns 0).
pub const pq_utxo_namespace: u8 = 9;

comptime {
    assert(v7.tx_version == 7);
    assert(pq_utxo_namespace == 9);
    assert(@sizeOf(idx.Key) == 37);
    assert(@sizeOf(c.Hash) == 32);
}

/// Builds the 37-byte namespace-9 conflict key for a ZIP 273 PQ transparent outpoint.
pub fn pq_outpoint(hash: c.Hash, index: u32) idx.Key {
    var key = idx.outpoint(hash, index);
    key[0] = pq_utxo_namespace;
    assert(key[0] == pq_utxo_namespace);
    assert(std.mem.readInt(u32, key[33..37], .little) == index);
    return key;
}

/// Returns true iff `raw` begins with the 4-byte v7 overwintered header word (`0x8000_0007`).
pub fn is_v7_bytes(raw: []const u8) bool {
    const reader: c.Reader = .{ .bytes = raw };
    const matched = v7.is_v7_prefix(&reader);
    assert(reader.pos == 0);
    assert(!matched or raw.len >= 4);
    return matched;
}

/// Returns total transparent outputs (`legacy + pq`), or null on u32 overflow.
pub fn total_output_count(t: *const bridge.V7Tx) ?u32 {
    assert(t.view.version == v7.tx_version);
    const tr = &t.view.transparent;
    const res = @addWithOverflow(tr.output_count, tr.pq_output_count);
    if (res[1] != 0) return null;
    assert(res[0] >= tr.output_count);
    return res[0];
}

/// Total conflict-table entries needed by `t` (legacy inputs, PQ inputs, and shielded nullifiers).
pub fn count_v7_conflicts(t: *const bridge.V7Tx) u32 {
    assert(t.view.version == v7.tx_version);
    const tr = &t.view.transparent;
    const sum: u64 = @as(u64, tr.input_count) +
        @as(u64, tr.pq_input_count) +
        @as(u64, t.view.sapling.spend_count) +
        @as(u64, t.view.orchard.count) +
        @as(u64, t.view.ironwood.count);
    assert(sum <= c.max_block / 40);
    return @intCast(sum);
}

/// Returns true iff a parsed block transaction (`v1..v6` legacy or NU8 `v7`) is a coinbase.
pub fn is_block_tx_coinbase(btx: *const block_tx.BlockTx) bool {
    const flag = switch (btx.*) {
        .legacy => |*l| l.is_coinbase(),
        .v7 => |*v| v.view.is_coinbase(),
    };
    assert(btx.raw_bytes().len <= c.max_block);
    assert(btx.standard_tx().version >= 1);
    return flag;
}

/// Decodes a raw NU8 v7 transaction via `v7_bridge.V7Tx.decode`.
pub fn decode_v7_tx(bytes: []const u8) bridge.Error!bridge.V7Tx {
    assert(bytes.len > 0);
    const decoded = try bridge.V7Tx.decode(bytes);
    assert(decoded.view.raw.len == bytes.len);
    return decoded;
}

/// Validates every transaction in a serialized block transaction section without mutating state.
pub fn validate_block_txs(transactions: []const u8, count: u32) block_tx.Error!void {
    assert(transactions.len <= c.max_block);
    var reader = try c.Reader.init(transactions);
    for (0..count) |_| {
        _ = try block_tx.BlockTx.read(&reader);
    }
    if (reader.left() != 0) return error.TrailingData;
    assert(reader.left() == 0);
}
