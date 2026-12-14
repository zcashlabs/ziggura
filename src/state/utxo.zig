//! The full scan and incremental UTXO index share one definition of a live coin,
//! its serialized commitment and its size. The scan owns no RPC or cache state.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const ledger = @import("ledger.zig");
const idx = @import("index/root.zig");
const v7_pq = @import("v7/post_quantum.zig");

pub const max_utxo_scan_cells: u32 = 1 << 20;
pub const max_utxo_distinct_txids: u32 = 32_768;
pub const utxo_txid_buckets: u32 = 2 * max_utxo_distinct_txids;
const utxo_txid_mask: u32 = utxo_txid_buckets - 1;
const utxo_entry_personal = "ZcashUtxoEntry01";
pub const bogo_utxo_overhead: u64 = 50;

const Error = error{
    InvalidProfile,
    MissingChainState,
    NodeStopped,
    IndexOutOfSync,
    ScanLimitExceeded,
    SupplyOverflow,
    CorruptIndex,
};

comptime {
    assert(std.math.isPowerOfTwo(utxo_txid_buckets));
    assert(utxo_entry_personal.len == 16);
    assert(v7_pq.pq_utxo_namespace == 9);
    assert(v7_pq.pq_lock_bytes == 34);
}

/// Verified active UTXO set aggregate (`gettxoutsetinfo`).
pub const TxOutSetInfo = struct {
    height: u32,
    best_block: c.Hash,
    transactions: u32,
    txouts: u32,
    legacy_txouts: u32,
    pq_txouts: u32,
    bogosize: u64,
    script_bytes: u64,
    total_amount_zat: i64,
    utxo_commitment: c.Hash,
};

pub fn is_utxo_cell(cell: anytype) bool {
    comptime assert(v7_pq.pq_utxo_namespace == 9);
    assert(@sizeOf(@TypeOf(cell.key)) == 37);
    if (cell.tag != .present) return false;
    const ns = cell.key[0];
    return ns == 0 or ns == v7_pq.pq_utxo_namespace;
}

pub fn validate_utxo_script(
    index: *const idx.Index,
    cell: anytype,
    script_limit: u32,
) error{CorruptIndex}![]const u8 {
    assert(is_utxo_cell(cell));
    assert(script_limit <= index.scripts.len);
    const val = cell.value;
    if (val.amount < 0 or val.amount > c.max_money) return error.CorruptIndex;
    if (val.start > script_limit or val.size > script_limit - val.start) {
        return error.CorruptIndex;
    }
    if (cell.key[0] == v7_pq.pq_utxo_namespace and val.size != v7_pq.pq_lock_bytes) {
        return error.CorruptIndex;
    }
    return index.scripts[val.start..][0..val.size];
}

pub fn entry_hash_u256(cell: anytype, script: []const u8) u256 {
    assert(is_utxo_cell(cell));
    const val = cell.value;
    const h = hash_utxo_entry(&cell.key, val.height, val.coinbase, val.amount, script);
    assert(h.len == 32);
    return std.mem.readInt(u256, &h, .little);
}

pub fn hash_utxo_entry(
    key: *const idx.Key,
    height: u32,
    coinbase: bool,
    amount: i64,
    script: []const u8,
) c.Hash {
    var meta: [13]u8 = undefined;
    std.mem.writeInt(u32, meta[0..4], height, .little);
    meta[4] = @intFromBool(coinbase);
    std.mem.writeInt(i64, meta[5..13], amount, .little);
    const h = c.digest(utxo_entry_personal, .{ key, &meta, script });
    assert(h.len == 32);
    assert(key[0] == 0 or key[0] == v7_pq.pq_utxo_namespace);
    return h;
}

/// Aggregates only active (`.present`) legacy namespace-0 and ZIP 273 PQ namespace-9 UTXOs
/// from `index`, strictly skipping `.empty` slots, `.erased` tombstones, nullifiers, and anchors.
pub fn scan(
    slots: *[utxo_txid_buckets]u32,
    head: *const ledger.State,
    index: *const idx.Index,
) Error!TxOutSetInfo {
    try head.check_context();
    if (index.state == .preparing) return error.NodeStopped;
    if (!std.mem.eql(u8, &index.stamp.tip, &head.chain.tip)) return error.IndexOutOfSync;
    if (index.used > index.scripts.len) return error.CorruptIndex;
    if (index.table.len > max_utxo_scan_cells) return error.ScanLimitExceeded;

    @memset(slots, 0);
    var info: TxOutSetInfo = .{
        .height = head.chain.height,
        .best_block = head.chain.tip,
        .transactions = 0,
        .txouts = 0,
        .legacy_txouts = 0,
        .pq_txouts = 0,
        .bogosize = 0,
        .script_bytes = 0,
        .total_amount_zat = 0,
        .utxo_commitment = c.zero,
    };
    var seen_present: u32 = 0;
    var total_amount: i128 = 0;
    var commit_acc: u256 = 0;

    for (index.table, 0..) |*cell, slot_usize| {
        if (cell.tag != .present) continue;
        seen_present += 1;
        if (!is_utxo_cell(cell)) continue;

        try accumulate_active_utxo(
            slots,
            index,
            @intCast(slot_usize),
            cell,
            &info,
            &total_amount,
            &commit_acc,
        );
    }
    if (seen_present != index.live) return error.CorruptIndex;
    if (total_amount < 0 or total_amount > c.max_money) return error.SupplyOverflow;

    info.total_amount_zat = @intCast(total_amount);
    std.mem.writeInt(u256, &info.utxo_commitment, commit_acc, .little);
    assert(info.txouts == info.legacy_txouts + info.pq_txouts);
    assert(info.transactions <= info.txouts);
    return info;
}

fn accumulate_active_utxo(
    slots: *[utxo_txid_buckets]u32,
    index: *const idx.Index,
    slot: u32,
    cell: anytype,
    info: *TxOutSetInfo,
    total_amount: *i128,
    commit_acc: *u256,
) Error!void {
    const val = cell.value;
    const script = try validate_utxo_script(index, cell, index.used);
    if (try record_utxo_txid(slots, index, slot, info.transactions)) {
        info.transactions += 1;
    }
    info.txouts += 1;
    if (cell.key[0] == 0) info.legacy_txouts += 1 else info.pq_txouts += 1;
    info.script_bytes += val.size;
    info.bogosize += bogo_utxo_overhead + val.size;
    total_amount.* += val.amount;
    if (total_amount.* > c.max_money) return error.SupplyOverflow;

    commit_acc.* +%= entry_hash_u256(cell, script);
    assert(info.txouts >= info.transactions);
    assert(info.bogosize >= info.script_bytes);
}

fn record_utxo_txid(
    slots: *[utxo_txid_buckets]u32,
    index: *const idx.Index,
    slot: u32,
    current_distinct: u32,
) Error!bool {
    assert(slot < index.table.len);
    const txid = index.table[slot].key[1..33];
    var bucket = hash_txid_32(txid) & utxo_txid_mask;
    for (0..utxo_txid_buckets) |_| {
        const cur = slots[bucket];
        if (cur == 0) {
            if (current_distinct >= max_utxo_distinct_txids) return error.ScanLimitExceeded;
            slots[bucket] = slot + 1;
            return true;
        }
        const prev_slot = cur - 1;
        assert(prev_slot < index.table.len);
        if (std.mem.eql(u8, index.table[prev_slot].key[1..33], txid)) return false;
        bucket = (bucket + 1) & utxo_txid_mask;
    }
    return error.ScanLimitExceeded;
}

fn hash_txid_32(txid: []const u8) u32 {
    assert(txid.len == 32);
    const a = std.mem.readInt(u32, txid[0..4], .little);
    const b = std.mem.readInt(u32, txid[16..20], .little);
    const mixed = (a ^ b) *% 0x9e37_79b1;
    assert(utxo_txid_mask == utxo_txid_buckets - 1);
    return mixed;
}
