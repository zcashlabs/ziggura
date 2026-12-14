//! Bounded in-memory consistency audit for a quiescent Zakura Zig node (`Trial` / `Production`).
//!
//! Verifies cross-component internal invariants without cryptographic revalidation, heap
//! allocation, or large stack frames:
//! - Host quiescent/liveness state, network/profile/journal tip alignment, and no pending
//!   index overlay changes (`mapping == 0`, not `.preparing`, `.idle => changed == 0`).
//! - Active catalog bounds (`0..=height`), monotonic storage offsets, header parent-hash
//!   continuity from genesis to tip, `chain.samples[0..count]` header time/bits parity,
//!   and bounded O(log N) catalog AVL hash-to-height lookup parity.
//! - History tree activation epoch, version, branch ID, tip-height alignment, and active peaks.
//! - Value pool bounds (`balances[0..6]`, `fdldf`, `reserve`), note tree counts/anchors
//!   (including Sprout tag-8 frontier presence when non-empty), and exact equality between
//!   transparent UTXO sum (tag `0` + PQ tag `9`, accounting for unspendable genesis) and
//!   `head.balances[0]`.
//! - Single-pass index audit over `table`: Wyhash probe reachability (catches duplicates and
//!   broken probe chains), exact `live` count, payload bounds, legal creation/activation
//!   heights (allowing repeated anchor heights `0..=tip`), and structural Sprout tag-8 decoding.
//!
//! Provenance and specifications:
//! - Original Zakura Zig runtime audit derived from `src/node/host.zig`, `src/storage/catalog.zig`,
//!   `src/state/index/root.zig`, `src/state/ledger.zig`, `src/chain/rules.zig`,
//!   `src/consensus/history.zig`, `src/consensus/trees/sprout.zig`,
//!   and draft ZIP 273 namespace-9 PQ UTXO rules (`src/state/v7/post_quantum.zig`).
//! - Fails closed with explicit errors without asserting on externally supplied or corrupt data.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const block = @import("../../consensus/root.zig").block;
const book = @import("../../storage/root.zig").catalog;
const difficulty = @import("../../consensus/root.zig").difficulty;
const headers = @import("../../consensus/root.zig").headers;
const history = @import("../../consensus/root.zig").history;
const idx = @import("../../state/root.zig").index;
const journal = @import("../../storage/root.zig").journal;
const ledger = @import("../../state/root.zig").ledger;
const subsidy = @import("../../consensus/root.zig").subsidy;
const sapling_tree = @import("../../consensus/root.zig").sapling_tree;
const orchard_tree = @import("../../consensus/root.zig").orchard_tree;
const sprout_tree = @import("../../consensus/root.zig").sprout_tree;

const none: u32 = std.math.maxInt(u32);
const max_avl_depth: u32 = 40;
const max_probes = idx.max_probes;

comptime {
    assert(max_avl_depth == 40);
    assert(max_probes == 128);
    assert(difficulty.need_history == 113);
    assert(@sizeOf(idx.Key) == 37);
}

/// Explicit fail-closed error set for quiescent node invariant audits.
pub const Error = error{
    HostStopped,
    JournalPoisoned,
    NetworkMismatch,
    JournalTipMismatch,
    IndexNotQuiescent,
    TipMismatch,
    ChainSamplesInvalid,
    CatalogCorrupt,
    HistoryTreeCorrupt,
    NoteTreeMismatch,
    BalanceInvalid,
    TransparentBalanceMismatch,
    IndexCorrupt,
    IllegalHeight,
    UnknownKeyTag,
};

/// Compact summary returned by `check` when all in-memory invariants hold.
pub const Report = struct {
    height: u32,
    tip: c.Hash,
    catalog_blocks: u32,
    live_entries: u32,
    tombstones: u32,
    coins: u32,
    pq_coins: u32,
    nullifiers: u32,
    anchors: u32,
    sprout_nullifiers: u32,
    sprout_anchors: u32,
    transparent_coin_sum: i64,
    note_counts: [4]u64,
    history_leaves: u32,
};

pub const IndexStats = struct {
    live: u32 = 0,
    tombstones: u32 = 0,
    coins: u32 = 0,
    pq_coins: u32 = 0,
    nullifiers: u32 = 0,
    anchors: u32 = 0,
    sprout_nullifiers: u32 = 0,
    sprout_anchors: u32 = 0,
    coin_sum: i128 = 0,
};

/// Audits a quiescent node host in bounded O(N log N) time with zero heap allocation,
/// zero crypto revalidation, and pointer-only access to large state structures.
pub fn check(host: anytype) Error!Report {
    comptime validate_host_shape(@TypeOf(host));

    try check_quiescent_and_links(host);
    try check_catalog_and_samples(&host.catalog, &host.head.chain);
    const stats = try reconcile(&host.head, &host.index);
    host.memory.subtrees.check(host.head.notes.sizes(), host.head.chain.height) catch
        return error.NoteTreeMismatch;

    const report: Report = .{
        .height = host.head.chain.height,
        .tip = host.head.chain.tip,
        .catalog_blocks = host.catalog.height + 1,
        .live_entries = stats.live,
        .tombstones = stats.tombstones,
        .coins = stats.coins,
        .pq_coins = stats.pq_coins,
        .nullifiers = stats.nullifiers,
        .anchors = stats.anchors,
        .sprout_nullifiers = stats.sprout_nullifiers,
        .sprout_anchors = stats.sprout_anchors,
        .transparent_coin_sum = @intCast(stats.coin_sum),
        .note_counts = .{
            host.head.sprout_tree.size(),
            host.head.notes.s.size(),
            host.head.notes.o.size(),
            host.head.notes.i.size(),
        },
        .history_leaves = host.head.tree.leaf_count,
    };
    assert(report.live_entries == host.index.live);
    assert(report.transparent_coin_sum == host.head.balances[0]);
    return report;
}

fn validate_host_shape(comptime HostType: type) void {
    const Base = switch (@typeInfo(HostType)) {
        .pointer => |ptr| blk: {
            assert(ptr.size == .one);
            break :blk ptr.child;
        },
        .@"struct" => HostType,
        else => @compileError("state_invariants.check expects a Node or pointer to Node"),
    };
    comptime {
        assert(@hasField(Base, "network"));
        assert(@hasField(Base, "modern"));
        assert(@hasField(Base, "stopped"));
        assert(@hasField(Base, "log"));
        assert(@hasField(Base, "catalog"));
        assert(@hasField(Base, "index"));
        assert(@hasField(Base, "head"));
        assert(@FieldType(Base, "network") == rules.Network);
        assert(@FieldType(Base, "modern") == bool);
        assert(@FieldType(Base, "stopped") == bool);
        assert(@FieldType(Base, "catalog") == book.Catalog);
        assert(@FieldType(Base, "index") == idx.Index);
        assert(@FieldType(Base, "head") == ledger.State);
    }
}

fn expected_journal_network(network: rules.Network, modern: bool) journal.Network {
    assert(!modern or network == .regtest);
    const out: journal.Network = switch (network) {
        .mainnet => .mainnet,
        .testnet => .testnet,
        .regtest => if (modern) .modern else .regtest,
    };
    assert((out == .modern) == modern);
    return out;
}

fn check_quiescent_and_links(host: anytype) Error!void {
    if (host.stopped) return error.HostStopped;
    if (host.log.is_poisoned()) return error.JournalPoisoned;
    if (host.modern != host.head.modern) return error.NetworkMismatch;
    if (host.modern and host.network != .regtest) return error.NetworkMismatch;
    if (host.network != host.head.chain.network or host.network != host.catalog.network) {
        return error.NetworkMismatch;
    }
    if (host.log.network() != expected_journal_network(host.network, host.modern)) {
        return error.NetworkMismatch;
    }

    const log_tip = host.log.tip();
    if (!log_tip.has_genesis or
        log_tip.height != host.head.chain.height or
        !std.mem.eql(u8, &log_tip.hash, &host.head.chain.tip))
    {
        return error.JournalTipMismatch;
    }

    try check_idle(&host.head, &host.index);
    if (host.catalog.height != host.head.chain.height) return error.TipMismatch;
    assert(!host.stopped);
    assert(host.index.state != .preparing);
}

/// Validate the same ledger and index invariants for an offline archive
/// without requiring a persistent journal, catalog, or subtree index.
pub fn check_ledger(head: *const ledger.State, index: *const idx.Index) Error!IndexStats {
    try check_idle(head, index);
    assert(index.state != .preparing);
    assert(std.mem.eql(u8, &head.chain.tip, &index.stamp.tip));
    return reconcile(head, index);
}

fn reconcile(head: *const ledger.State, index: *const idx.Index) Error!IndexStats {
    try check_history(head);
    try check_note_trees(head, index);
    try check_balances(head);
    const stats = try check_index(index, head);
    assert(stats.live == index.live);
    assert(stats.coin_sum == head.balances[0]);
    return stats;
}

fn check_idle(head: *const ledger.State, index: *const idx.Index) Error!void {
    if (index.state == .preparing) return error.IndexNotQuiescent;
    if (index.state == .idle and index.changed != 0) return error.IndexNotQuiescent;
    if (index.state == .published) {
        if (index.changed > index.writes.len or
            index.pending_live != index.live or
            index.pending_used != index.used)
        {
            return error.IndexNotQuiescent;
        }
    }
    for (index.mapping) |entry| {
        if (entry != 0) return error.IndexNotQuiescent;
    }
    if (!std.mem.eql(u8, &index.stamp.tip, &head.chain.tip)) return error.TipMismatch;
    assert(index.state != .preparing);
    assert(index.state == .published or index.changed == 0);
}

fn safe_catalog_height_of(cat: *const book.Catalog, hash: c.Hash) ?u32 {
    assert(cat.height < cat.entries.len);
    var cur = cat.root;
    var steps: u32 = 0;
    while (cur != none and steps < max_avl_depth) : (steps += 1) {
        if (cur > cat.height) return null;
        const entry = &cat.entries[cur];
        switch (std.mem.order(u8, &hash, &entry.hash)) {
            .eq => return cur,
            .lt => cur = entry.avl_left,
            .gt => cur = entry.avl_right,
        }
    }
    assert(steps <= max_avl_depth);
    return null;
}

fn safe_catalog_header(cat: *const book.Catalog, h: u32) Error![]const u8 {
    assert(h <= cat.height and cat.height < cat.entries.len);
    const entry = &cat.entries[h];
    if (entry.header_len != 177 and entry.header_len != 1487) return error.CatalogCorrupt;
    if (entry.len <= entry.header_len or entry.len > c.max_block) return error.CatalogCorrupt;
    const end = std.math.add(u64, entry.start, entry.len) catch return error.CatalogCorrupt;
    if (end > cat.used or end > cat.bodies.len) return error.CatalogCorrupt;
    const body = cat.storage.slice_entry(h, entry.start, entry.len);
    if (body.len < entry.header_len) return error.CatalogCorrupt;
    assert(body.len == entry.len);
    return body[0..entry.header_len];
}

fn check_catalog_and_samples(
    cat: *const book.Catalog,
    chain: *const headers.Chain,
) Error!void {
    if (cat.entries.len == 0 or cat.height >= cat.entries.len) return error.CatalogCorrupt;
    if (cat.is_staged() or cat.used > cat.bodies.len) return error.CatalogCorrupt;
    if (cat.root > cat.height) return error.CatalogCorrupt;

    const expected_samples = @min(chain.height + 1, difficulty.need_history);
    if (chain.count == 0 or chain.count > difficulty.need_history or
        chain.count != expected_samples or chain.work == 0)
    {
        return error.ChainSamplesInvalid;
    }
    const tail = &cat.entries[cat.height];
    const tail_end = std.math.add(u64, tail.start, tail.len) catch return error.CatalogCorrupt;
    if (cat.used != tail_end) return error.CatalogCorrupt;
    if (!std.mem.eql(u8, &tail.hash, &chain.tip)) return error.TipMismatch;

    const gen_parsed = block.Parsed.parse(block.genesis(chain.network), chain.network) catch {
        return error.CatalogCorrupt;
    };
    var prev_end: u64 = 0;
    var h: u32 = 0;
    while (h <= cat.height) : (h += 1) {
        const entry = &cat.entries[h];
        if (entry.avl_height == 0 or entry.avl_height > book.max_avl_height) {
            return error.CatalogCorrupt;
        }
        if ((entry.avl_left != none and (entry.avl_left > cat.height or entry.avl_left == h)) or
            (entry.avl_right != none and (entry.avl_right > cat.height or entry.avl_right == h)))
        {
            return error.CatalogCorrupt;
        }
        if (h > 0 and entry.start < prev_end) return error.CatalogCorrupt;
        const hdr = try safe_catalog_header(cat, h);
        const parent = hdr[4..36];
        const expected_parent: *const [32]u8 = if (h == 0) &c.zero else &cat.entries[h - 1].hash;
        if (!std.mem.eql(u8, parent, expected_parent)) return error.CatalogCorrupt;
        if (h == 0 and !std.mem.eql(u8, &entry.hash, &gen_parsed.header.hash)) {
            return error.CatalogCorrupt;
        }
        if (safe_catalog_height_of(cat, entry.hash) != h) return error.CatalogCorrupt;

        const dist = cat.height - h;
        if (dist < chain.count) {
            const sample = chain.samples[dist];
            const hdr_time = std.mem.readInt(u32, hdr[100..104], .little);
            const hdr_bits = std.mem.readInt(u32, hdr[104..108], .little);
            if (sample.time != hdr_time or sample.bits != hdr_bits) {
                return error.ChainSamplesInvalid;
            }
        }
        prev_end = entry.start + @as(u64, entry.len);
    }
    assert(h == cat.height + 1);
    assert(prev_end == cat.used);
}

fn check_history(head: *const ledger.State) Error!void {
    const height = head.chain.height;
    const active = head.epoch(height);
    const tree = &head.tree;
    if (height == 0 or !active.at_least(.heartwood)) {
        if (tree.leaf_count != 0 or tree.start_height != 0 or
            tree.sapling_tx_total != 0 or tree.orchard_tx_total != 0 or
            tree.ironwood_tx_total != 0)
        {
            return error.HistoryTreeCorrupt;
        }
        assert(tree.leaf_count == 0);
        return;
    }

    const want_ver: history.Version = if (active.at_least(.nu6_3))
        .v3
    else if (active.at_least(.nu5)) .v2 else .v1;
    if (tree.version != want_ver or tree.branch_id != active.branch() or tree.leaf_count == 0) {
        return error.HistoryTreeCorrupt;
    }
    const last_h = @as(u64, tree.start_height) + @as(u64, tree.leaf_count) - 1;
    if (last_h != height) return error.HistoryTreeCorrupt;

    var peaks: [history.peaks_max]history.Node = undefined;
    var count: u32 = 0;
    var step: u32 = 0;
    while (step < history.peaks_max) : (step += 1) {
        const alt: u5 = @intCast(history.peaks_max - 1 - step);
        if ((tree.leaf_count & (@as(u32, 1) << alt)) != 0) {
            peaks[count] = tree.peaks[alt];
            count += 1;
        }
    }
    const clean = history.Tree.init_from_peaks(
        tree.version,
        tree.branch_id,
        peaks[0..count],
    ) catch return error.HistoryTreeCorrupt;
    if (clean.leaf_count != tree.leaf_count or
        clean.start_height != tree.start_height or
        clean.sapling_tx_total != tree.sapling_tx_total or
        clean.orchard_tx_total != tree.orchard_tx_total or
        clean.ironwood_tx_total != tree.ironwood_tx_total)
    {
        return error.HistoryTreeCorrupt;
    }
    assert(count == @popCount(tree.leaf_count));
    assert(clean.leaf_count == tree.leaf_count);
}

fn safe_index_locate(index: *const idx.Index, key: *const idx.Key) ?u32 {
    if (index.table.len < 4 or !std.math.isPowerOfTwo(index.table.len)) return null;
    if (index.table.len > std.math.maxInt(u32)) return null;
    const mask: u32 = @intCast(index.table.len - 1);
    const hash: u32 = @truncate(std.hash.Wyhash.hash(0, key));
    const bound = @min(index.table.len, max_probes);
    var i: usize = 0;
    while (i < bound) : (i += 1) {
        const slot = idx.probe_slot(hash, mask, i);
        const cell = &index.table[slot];
        switch (cell.tag) {
            .empty => return null,
            .erased => {},
            .present => if (std.mem.eql(u8, &cell.key, key)) {
                if (cell.ordinal != i) return null;
                return slot;
            },
        }
    }
    assert(i == bound);
    return null;
}

fn check_note_trees(head: *const ledger.State, index: *const idx.Index) Error!void {
    if (head.notes.dirty[0] or head.notes.dirty[1] or head.notes.dirty[2]) {
        return error.NoteTreeMismatch;
    }
    const active = head.epoch(head.chain.height);
    const s_size = head.notes.s.size();
    const o_size = head.notes.o.size();
    const i_size = head.notes.i.size();
    const sp_size = head.sprout_tree.size();
    if (s_size > sapling_tree.max_leaves or o_size > orchard_tree.max_leaves or
        i_size > orchard_tree.max_leaves or sp_size > sprout_tree.max_leaves)
    {
        return error.NoteTreeMismatch;
    }
    if (s_size > 0 and !active.at_least(.sapling)) return error.NoteTreeMismatch;
    if (o_size > 0 and !active.at_least(.nu5)) return error.NoteTreeMismatch;
    if (i_size > 0 and !active.at_least(.nu6_3)) return error.NoteTreeMismatch;

    const empty_s = sapling_tree.empty_root(sapling_tree.depth);
    const empty_o = orchard_tree.empty_roots[orchard_tree.depth].to_bytes();
    if (s_size == 0 and !std.mem.eql(u8, &head.notes.roots[0], &empty_s)) {
        return error.NoteTreeMismatch;
    }
    if (o_size == 0 and !std.mem.eql(u8, &head.notes.roots[1], &empty_o)) {
        return error.NoteTreeMismatch;
    }
    if (i_size == 0 and !std.mem.eql(u8, &head.notes.roots[2], &empty_o)) {
        return error.NoteTreeMismatch;
    }
    for (head.notes.roots, 0..) |root, p| {
        const key = idx.anchor(@enumFromInt(p), root);
        if (safe_index_locate(index, &key) == null) return error.NoteTreeMismatch;
    }
    if (sp_size > 0) {
        const sp_key = idx.sprout_anchor(head.sprout_tree.root());
        if (safe_index_locate(index, &sp_key) == null) return error.NoteTreeMismatch;
    }
    assert(!head.notes.dirty[0] and !head.notes.dirty[1] and !head.notes.dirty[2]);
    assert(sp_size <= sprout_tree.max_leaves);
}

fn check_balances(head: *const ledger.State) Error!void {
    var total: i128 = 0;
    for (head.balances) |val| {
        if (val < 0 or val > c.max_money) return error.BalanceInvalid;
        total += val;
    }
    if (head.fdldf < 0 or head.fdldf > c.max_money) return error.BalanceInvalid;
    total += head.fdldf;
    if (total > c.max_money) return error.BalanceInvalid;
    if (head.reserve) |res| {
        if (res.balance > @as(u64, @intCast(c.max_money))) return error.BalanceInvalid;
    }
    if (head.chain.network != .regtest) {
        try check_public_supply(
            head.chain.network,
            head.chain.height,
            head.reserve,
            @intCast(total),
        );
    }
    if (head.balances[1] > 0 and head.sprout_tree.size() == 0) return error.BalanceInvalid;
    if (head.balances[2] > 0 and head.notes.s.size() == 0) return error.BalanceInvalid;
    if (head.balances[3] > 0 and head.notes.o.size() == 0) return error.BalanceInvalid;
    if (head.balances[4] > 0 and head.notes.i.size() == 0) return error.BalanceInvalid;
    assert(total >= 0);
    assert(total <= c.max_money);
}

// At NU7-1 the independently measured gap becomes a tracked balance. Removal and
// reissuance move value between this reserve and the seven pools including FDLDF.
fn check_public_supply(
    network: rules.Network,
    h: u32,
    reserve: ?subsidy.ReserveState,
    total: u128,
) Error!void {
    assert(network != .regtest);
    assert(total <= c.max_money);
    const net: subsidy.Network = if (network == .mainnet) .mainnet else .testnet;
    const seed_height = subsidy.params(net).nu7.? - 1;
    if (h < seed_height) {
        if (reserve != null) return error.BalanceInvalid;
        return;
    }
    const balance = (reserve orelse return error.BalanceInvalid).balance;
    if (h == seed_height and balance != subsidy.ReserveState.seed(net).balance) {
        return error.BalanceInvalid;
    }
    const scheduled = subsidy.scheduled_issuance(net, h) catch return error.BalanceInvalid;
    if (total + balance != scheduled) return error.BalanceInvalid;
}

fn check_payload(index: *const idx.Index, start: u32, size: u32) Error![]const u8 {
    assert(index.used <= index.scripts.len);
    const end = @as(u64, start) + @as(u64, size);
    if (end > @as(u64, index.used)) return error.IndexCorrupt;
    const out = index.scripts[@as(usize, start)..@intCast(end)];
    assert(out.len == size);
    return out;
}

fn check_cell(
    index: *const idx.Index,
    head: *const ledger.State,
    slot: u32,
    stats: *IndexStats,
) Error!void {
    const cell = &index.table[slot];
    const tip_h = head.chain.height;
    const h = cell.value.height;
    if (safe_index_locate(index, &cell.key) != slot) return error.IndexCorrupt;

    switch (cell.key[0]) {
        0, 9 => {
            if (h == 0 or h > tip_h) return error.IllegalHeight;
            if (cell.key[0] == 9 and !head.epoch(h).at_least(.nu8)) return error.IllegalHeight;
            if (cell.value.amount < 0 or cell.value.amount > c.max_money) return error.IndexCorrupt;
            if (cell.key[0] == 9 and cell.value.size == 0) return error.IndexCorrupt;
            _ = try check_payload(index, cell.value.start, cell.value.size);
            stats.coin_sum += cell.value.amount;
            if (cell.key[0] == 0) stats.coins += 1 else stats.pq_coins += 1;
        },
        1, 2, 3, 7 => {
            if (h == 0 or h > tip_h) return error.IllegalHeight;
            const ok_epoch = switch (cell.key[0]) {
                1 => head.epoch(h).at_least(.sapling),
                2 => head.epoch(h).at_least(.nu5),
                3 => head.epoch(h).at_least(.nu6_3),
                7 => true,
                else => unreachable,
            };
            if (!ok_epoch) return error.IllegalHeight;
            if (cell.value.amount != 0 or cell.value.coinbase or cell.value.size != 0) {
                return error.IndexCorrupt;
            }
            if (cell.key[0] == 7) stats.sprout_nullifiers += 1 else stats.nullifiers += 1;
        },
        4, 5, 6 => {
            if (h > tip_h) return error.IllegalHeight;
            if (h > 0) {
                const ok_epoch = switch (cell.key[0]) {
                    4 => head.epoch(h).at_least(.sapling),
                    5 => head.epoch(h).at_least(.nu5),
                    6 => head.epoch(h).at_least(.nu6_3),
                    else => unreachable,
                };
                if (!ok_epoch) return error.IllegalHeight;
            }
            if (cell.value.amount != 0 or cell.value.coinbase or cell.value.size != 0) {
                return error.IndexCorrupt;
            }
            stats.anchors += 1;
        },
        8 => {
            if (h == 0 or h > tip_h) return error.IllegalHeight;
            if (cell.value.amount != 0 or cell.value.coinbase or cell.value.size == 0) {
                return error.IndexCorrupt;
            }
            const bytes = try check_payload(index, cell.value.start, cell.value.size);
            _ = sprout_tree.Tree.from_legacy(bytes) catch return error.IndexCorrupt;
            stats.sprout_anchors += 1;
        },
        else => return error.UnknownKeyTag,
    }
    assert(stats.coin_sum >= 0);
    assert(cell.tag == .present);
}

fn check_index(index: *const idx.Index, head: *const ledger.State) Error!IndexStats {
    if (index.table.len < 4 or !std.math.isPowerOfTwo(index.table.len)) return error.IndexCorrupt;
    if (index.table.len > std.math.maxInt(u32)) return error.IndexCorrupt;
    if (index.used > index.scripts.len or index.live > index.table.len) return error.IndexCorrupt;

    var stats: IndexStats = .{};
    var live_bytes: u64 = 0;
    var long_probes: u32 = 0;
    const len: u32 = @intCast(index.table.len);
    var slot: u32 = 0;
    while (slot < len) : (slot += 1) {
        switch (index.table[slot].tag) {
            .empty => {},
            .erased => stats.tombstones += 1,
            .present => {
                try check_cell(index, head, slot, &stats);
                const cell = &index.table[slot];
                live_bytes += cell.value.size;
                long_probes += @intFromBool(cell.ordinal + 1 >= idx.Usage.long_probe);
                stats.live += 1;
            },
        }
    }
    if (stats.live != index.live or stats.anchors < 3) return error.IndexCorrupt;
    if (live_bytes > index.used) return error.IndexCorrupt;
    if (index.usage) |cached| {
        if (cached.erased != stats.tombstones or cached.live_bytes != live_bytes or
            cached.long_probes != long_probes) return error.IndexCorrupt;
    }
    if (stats.coin_sum != @as(i128, head.balances[0])) return error.TransparentBalanceMismatch;
    assert(slot == len);
    assert(stats.live == index.live);
    return stats;
}

test "verified state reconciles public pools and the NU7 reserve across activation" {
    const expect_error = std.testing.expectError;
    const seed = subsidy.ReserveState.seed(.mainnet);
    const total = 1_702_620_172_804_480;
    const issued = 1_702_620_224_707_813;
    const removed = subsidy.ReserveState{ .balance = seed.balance + 180_000 };
    try check_public_supply(.mainnet, 3_543_403, null, total);
    try expect_error(error.BalanceInvalid, check_public_supply(.mainnet, 3_543_403, seed, total));
    try check_public_supply(.mainnet, 3_543_404, seed, total);
    try expect_error(error.BalanceInvalid, check_public_supply(.mainnet, 3_543_404, null, total));
    try check_public_supply(.mainnet, 3_543_405, removed, issued);
    try expect_error(error.BalanceInvalid, check_public_supply(.mainnet, 3_543_405, seed, issued));
    try expect_error(
        error.BalanceInvalid,
        check_public_supply(.mainnet, 3_543_405, removed, issued + 1),
    );
}
