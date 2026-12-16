//! Immutable height-bounded transparent history segments with split legacy (21 B) and
//! NU8 PQ (35 B) sorted dictionaries, dense 16-byte postings, optional 16-byte spent
//! outpoint records, BLAKE2b-256 authentication, and deterministic adjacent-range k-way merge.
//!
//! Zero heap allocation, zero recursion (iterative heapsort), bounded loops, explicit
//! little-endian framing. All untrusted disk bytes return explicit `Error`.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const rules = @import("../../chain/root.zig").rules;
const addr = @import("../../chain/root.zig").address;
const journal = @import("../journal.zig");
const t = @import("types.zig");

pub const magic = [8]u8{ 'Z', 'I', 'G', 'T', 'S', 'E', 'G', '1' };
pub const format_version: u32 = 1;
pub const header_bytes: u32 = 160;
pub const digest_bytes: u32 = 32;
const personal: [16]u8 = "ZigguraTrSeg0001".*;

pub const Header = struct {
    version: u32,
    network: rules.Network,
    level: u8,
    journal_id: journal.JournalId,
    start_height: u32,
    end_height: u32,
    start_tx_ord: u32,
    end_tx_ord: u32,
    first_parent_hash: c.Hash,
    last_block_hash: c.Hash,
    legacy_dict_count: u32,
    pq_dict_count: u32,
    posting_count: u32,
    spent_count: u32,
};

pub const View = struct {
    header: Header,
    legacy_dict: []const t.LegacyDictEntry,
    pq_dict: []const t.PqDictEntry,
    postings: []const t.Posting,
    spents: []const t.SpentRecord,
    digest: c.Hash,
};

pub const DictHit = struct {
    first_posting: u32,
    count: u32,
    received_zat: u64,
    net_delta_zat: i64,
};

comptime {
    assert(magic.len == 8);
    assert(header_bytes == 160);
    assert(digest_bytes == 32);
    assert(header_bytes % 8 == 0);
}

pub fn segment_filename(id: u64, level: u8, dst: *[32]u8) []const u8 {
    assert(level < t.max_compaction_levels);
    const out = std.fmt.bufPrint(dst, "seg-L{d}-{x:0>16}.bin", .{ level, id }) catch unreachable;
    assert(out.len == 27);
    return out;
}

pub fn network_code(net: rules.Network) u8 {
    const code: u8 = switch (net) {
        .mainnet => 0,
        .testnet => 1,
        .regtest => 2,
    };
    assert(code <= 2);
    assert((code == 0) == (net == .mainnet));
    return code;
}

pub fn decode_network(code: u8) t.Error!rules.Network {
    const out: rules.Network = switch (code) {
        0 => .mainnet,
        1 => .testnet,
        2 => .regtest,
        else => return error.CorruptIndex,
    };
    assert(network_code(out) == code);
    assert(code <= 2);
    return out;
}

/// Computes exact serialized byte length of a segment given section counts.
pub fn encoded_len(legacy_n: u32, pq_n: u32, post_n: u32, spent_n: u32) t.Error!usize {
    const l_bytes = @as(u64, legacy_n) * @sizeOf(t.LegacyDictEntry);
    const p_bytes = @as(u64, pq_n) * @sizeOf(t.PqDictEntry);
    const e_bytes = @as(u64, post_n) * @sizeOf(t.Posting);
    const s_bytes = @as(u64, spent_n) * @sizeOf(t.SpentRecord);
    const total = @as(u64, header_bytes) + l_bytes + p_bytes + e_bytes + s_bytes + digest_bytes;
    if (total > std.math.maxInt(usize)) return error.CapacityExceeded;
    assert(total >= header_bytes + digest_bytes);
    assert(total % 8 == 0);
    return @intCast(total);
}

/// Builds an immutable sorted segment directly into `dst` from unsorted `events` and `spents`.
/// Sorts `events` and `spents` in place via non-recursive iterative heapsort.
pub fn build(
    meta: Header,
    events: []t.MemEvent,
    spents: []t.SpentRecord,
    dst: []u8,
) t.Error!struct { bytes: []const u8, digest: c.Hash } {
    assert(meta.end_height >= meta.start_height);
    assert(meta.end_tx_ord >= meta.start_tx_ord);
    heapsort_events(events);
    heapsort_spents(spents);

    const counts = count_distinct_dicts(events);
    const total = try encoded_len(
        counts.legacy,
        counts.pq,
        @intCast(events.len),
        @intCast(spents.len),
    );
    if (total > dst.len) return error.BufferTooSmall;
    if (@intFromPtr(dst.ptr) % 8 != 0) return error.InvalidConfig;

    var hdr = meta;
    hdr.version = format_version;
    hdr.legacy_dict_count = counts.legacy;
    hdr.pq_dict_count = counts.pq;
    hdr.posting_count = @intCast(events.len);
    hdr.spent_count = @intCast(spents.len);
    encode_header(&hdr, dst[0..header_bytes]);

    var pos: usize = header_bytes;
    const legacy_len = @as(usize, counts.legacy) * @sizeOf(t.LegacyDictEntry);
    const pq_len = @as(usize, counts.pq) * @sizeOf(t.PqDictEntry);
    const post_len = events.len * @sizeOf(t.Posting);
    const spent_len = spents.len * @sizeOf(t.SpentRecord);

    const legacy_out = slice_mut(t.LegacyDictEntry, dst[pos..][0..legacy_len]);
    pos += legacy_len;
    const pq_out = slice_mut(t.PqDictEntry, dst[pos..][0..pq_len]);
    pos += pq_len;
    const post_out = slice_mut(t.Posting, dst[pos..][0..post_len]);
    pos += post_len;
    const spent_out = slice_mut(t.SpentRecord, dst[pos..][0..spent_len]);
    pos += spent_len;

    try populate_sections(events, legacy_out, pq_out, post_out);
    if (spents.len > 0) @memcpy(spent_out, spents);

    const digest = compute_digest(dst[0..pos]);
    @memcpy(dst[pos..][0..digest_bytes], &digest);
    assert(pos + digest_bytes == total);
    return .{ .bytes = dst[0..total], .digest = digest };
}

/// Parses and authenticates a serialized segment buffer (zero-copy view over aligned `bytes`).
pub fn open(
    bytes: []const u8,
    expected_net: rules.Network,
    expected_journal: journal.JournalId,
    expected_digest: ?c.Hash,
) t.Error!View {
    const view = try open_slices(bytes, expected_net, expected_journal);
    const body_end = bytes.len - digest_bytes;
    const actual_digest = compute_digest(bytes[0..body_end]);
    if (!std.mem.eql(u8, &view.digest, &actual_digest)) return error.CorruptIndex;
    if (expected_digest) |want| {
        if (!std.mem.eql(u8, &view.digest, &want)) return error.CorruptIndex;
    }
    assert(view.legacy_dict.len == view.header.legacy_dict_count);
    assert(view.postings.len == view.header.posting_count);
    return view;
}

/// Zero-copy view over an immutable read-only mapping whose BLAKE2b-256 digest was already
/// verified against `expected_digest` when mapped.
pub fn open_verified(
    bytes: []const u8,
    expected_net: rules.Network,
    expected_journal: journal.JournalId,
    expected_digest: c.Hash,
) t.Error!View {
    const view = try open_slices(bytes, expected_net, expected_journal);
    if (!std.mem.eql(u8, &view.digest, &expected_digest)) return error.CorruptIndex;
    assert(view.legacy_dict.len == view.header.legacy_dict_count);
    assert(view.postings.len == view.header.posting_count);
    return view;
}

fn open_slices(
    bytes: []const u8,
    expected_net: rules.Network,
    expected_journal: journal.JournalId,
) t.Error!View {
    if (bytes.len < header_bytes + digest_bytes) return error.CorruptIndex;
    if (@intFromPtr(bytes.ptr) % 8 != 0) return error.InvalidConfig;
    const hdr = try decode_header(bytes[0..header_bytes]);
    if (hdr.network != expected_net) return error.CorruptIndex;
    if (!std.mem.eql(u8, &hdr.journal_id, &expected_journal)) return error.CorruptIndex;

    const want_len = try encoded_len(
        hdr.legacy_dict_count,
        hdr.pq_dict_count,
        hdr.posting_count,
        hdr.spent_count,
    );
    if (bytes.len != want_len) return error.CorruptIndex;

    const body_end = bytes.len - digest_bytes;
    const stored_digest: c.Hash = bytes[body_end..][0..digest_bytes].*;
    var pos: usize = header_bytes;
    const l_len = @as(usize, hdr.legacy_dict_count) * @sizeOf(t.LegacyDictEntry);
    const p_len = @as(usize, hdr.pq_dict_count) * @sizeOf(t.PqDictEntry);
    const e_len = @as(usize, hdr.posting_count) * @sizeOf(t.Posting);
    const s_len = @as(usize, hdr.spent_count) * @sizeOf(t.SpentRecord);

    const legacy_dict = slice_const(t.LegacyDictEntry, bytes[pos..][0..l_len]);
    pos += l_len;
    const pq_dict = slice_const(t.PqDictEntry, bytes[pos..][0..p_len]);
    pos += p_len;
    const postings = slice_const(t.Posting, bytes[pos..][0..e_len]);
    pos += e_len;
    const spents = slice_const(t.SpentRecord, bytes[pos..][0..s_len]);
    pos += s_len;
    assert(pos == body_end);
    assert(legacy_dict.len == hdr.legacy_dict_count);
    return .{
        .header = hdr,
        .legacy_dict = legacy_dict,
        .pq_dict = pq_dict,
        .postings = postings,
        .spents = spents,
        .digest = stored_digest,
    };
}

/// Binary-searches `view` for `key` (legacy 21 B or PQ 35 B dictionary).
pub fn lookup_dict(view: *const View, key: addr.AddrKey) ?DictHit {
    assert(key.is_valid());
    if (key.is_pq()) {
        const want = key.to_pq();
        var lo: usize = 0;
        var hi: usize = view.pq_dict.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const entry = view.pq_dict[mid];
            switch (entry.key.order(want)) {
                .lt => lo = mid + 1,
                .gt => hi = mid,
                .eq => return .{
                    .first_posting = entry.first_posting,
                    .count = entry.count,
                    .received_zat = entry.received_zat,
                    .net_delta_zat = entry.net_delta_zat,
                },
            }
        }
        assert(lo == hi);
        return null;
    }
    const want = key.to_legacy();
    var lo: usize = 0;
    var hi: usize = view.legacy_dict.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const entry = view.legacy_dict[mid];
        switch (entry.key.order(want)) {
            .lt => lo = mid + 1,
            .gt => hi = mid,
            .eq => return .{
                .first_posting = entry.first_posting,
                .count = entry.count,
                .received_zat = entry.received_zat,
                .net_delta_zat = entry.net_delta_zat,
            },
        }
    }
    assert(lo == hi);
    return null;
}

/// Binary-searches `view.spents` for exact `(create_tx_ord, vout)`.
pub fn lookup_spent(view: *const View, create_tx_ord: u32, vout: u32) ?t.SpentRecord {
    assert(view.spents.len == view.header.spent_count);
    var lo: usize = 0;
    var hi: usize = view.spents.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const rec = view.spents[mid];
        const ord: std.math.Order = if (rec.create_tx_ord != create_tx_ord)
            std.math.order(rec.create_tx_ord, create_tx_ord)
        else
            std.math.order(rec.vout, vout);
        switch (ord) {
            .lt => lo = mid + 1,
            .gt => hi = mid,
            .eq => return rec,
        }
    }
    assert(lo == hi);
    return null;
}

/// Returns the subslice of `postings` for `hit` falling within `[start_tx_ord, end_tx_ord)`.
pub fn posting_range(
    view: *const View,
    hit: DictHit,
    start_tx_ord: u32,
    end_tx_ord: u32,
) t.Error![]const t.Posting {
    if (hit.first_posting > view.postings.len or
        hit.count > view.postings.len - hit.first_posting)
    {
        return error.CorruptIndex;
    }
    const slice = view.postings[hit.first_posting..][0..hit.count];
    if (start_tx_ord >= end_tx_ord) return slice[0..0];
    const lo = lower_bound_tx_ord(slice, start_tx_ord);
    const hi = lower_bound_tx_ord(slice, end_tx_ord);
    assert(lo <= hi and hi <= slice.len);
    return slice[lo..hi];
}

fn lower_bound_tx_ord(slice: []const t.Posting, target: u32) usize {
    var lo: usize = 0;
    var hi: usize = slice.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (slice[mid].tx_ord < target) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    assert(lo == hi and lo <= slice.len);
    return lo;
}

/// Deterministic adjacent-range k-way merge compaction (`inputs[0..k]` must be strictly
/// contiguous in height and `tx_ord`). Concatenates postings per address in chain order
/// with checked monetary arithmetic.
pub fn merge_adjacent(
    inputs: []const View,
    out_level: u8,
    dst: []u8,
) t.Error!struct { bytes: []const u8, digest: c.Hash } {
    assert(inputs.len >= 2 and inputs.len <= t.compaction_fan_in);
    assert(out_level < t.max_compaction_levels);
    if (@intFromPtr(dst.ptr) % 8 != 0) return error.InvalidConfig;
    try verify_adjacent_inputs(inputs);

    const totals = try count_merged_sections(inputs);
    const total_bytes = try encoded_len(
        totals.legacy,
        totals.pq,
        totals.postings,
        totals.spents,
    );
    if (total_bytes > dst.len) return error.BufferTooSmall;

    const first = inputs[0].header;
    const last = inputs[inputs.len - 1].header;
    const hdr = Header{
        .version = format_version,
        .network = first.network,
        .level = out_level,
        .journal_id = first.journal_id,
        .start_height = first.start_height,
        .end_height = last.end_height,
        .start_tx_ord = first.start_tx_ord,
        .end_tx_ord = last.end_tx_ord,
        .first_parent_hash = first.first_parent_hash,
        .last_block_hash = last.last_block_hash,
        .legacy_dict_count = totals.legacy,
        .pq_dict_count = totals.pq,
        .posting_count = totals.postings,
        .spent_count = totals.spents,
    };
    encode_header(&hdr, dst[0..header_bytes]);

    var pos: usize = header_bytes;
    const l_len = @as(usize, totals.legacy) * @sizeOf(t.LegacyDictEntry);
    const p_len = @as(usize, totals.pq) * @sizeOf(t.PqDictEntry);
    const e_len = @as(usize, totals.postings) * @sizeOf(t.Posting);
    const s_len = @as(usize, totals.spents) * @sizeOf(t.SpentRecord);

    const legacy_out = slice_mut(t.LegacyDictEntry, dst[pos..][0..l_len]);
    pos += l_len;
    const pq_out = slice_mut(t.PqDictEntry, dst[pos..][0..p_len]);
    pos += p_len;
    const post_out = slice_mut(t.Posting, dst[pos..][0..e_len]);
    pos += e_len;
    const spent_out = slice_mut(t.SpentRecord, dst[pos..][0..s_len]);
    pos += s_len;

    var post_cursor: u32 = 0;
    try merge_legacy_dicts(inputs, legacy_out, post_out, &post_cursor);
    try merge_pq_dicts(inputs, pq_out, post_out, &post_cursor);
    assert(post_cursor == totals.postings);
    merge_spents(inputs, spent_out);

    const digest = compute_digest(dst[0..pos]);
    @memcpy(dst[pos..][0..digest_bytes], &digest);
    assert(pos + digest_bytes == total_bytes);
    return .{ .bytes = dst[0..total_bytes], .digest = digest };
}

fn verify_adjacent_inputs(inputs: []const View) t.Error!void {
    assert(inputs.len >= 2);
    const net = inputs[0].header.network;
    const jid = inputs[0].header.journal_id;
    for (inputs[1..], 1..) |seg, i| {
        const prev = inputs[i - 1].header;
        if (seg.header.network != net) return error.CorruptIndex;
        if (!std.mem.eql(u8, &seg.header.journal_id, &jid)) return error.CorruptIndex;
        if (seg.header.start_height != prev.end_height + 1) return error.CorruptIndex;
        if (seg.header.start_tx_ord != prev.end_tx_ord) return error.CorruptIndex;
        if (!std.mem.eql(u8, &seg.header.first_parent_hash, &prev.last_block_hash)) {
            return error.CorruptIndex;
        }
    }
    assert(inputs[inputs.len - 1].header.end_height >= inputs[0].header.start_height);
}

const MergedCounts = struct { legacy: u32, pq: u32, postings: u32, spents: u32 };

fn count_merged_sections(inputs: []const View) t.Error!MergedCounts {
    assert(inputs.len >= 2 and inputs.len <= t.compaction_fan_in);
    var postings: u32 = 0;
    var spents: u32 = 0;
    for (inputs) |seg| {
        postings = std.math.add(u32, postings, seg.header.posting_count) catch
            return error.CapacityExceeded;
        spents = std.math.add(u32, spents, seg.header.spent_count) catch
            return error.CapacityExceeded;
    }
    const legacy = count_unique_legacy(inputs);
    const pq = count_unique_pq(inputs);
    assert(legacy <= postings and pq <= postings);
    return .{ .legacy = legacy, .pq = pq, .postings = postings, .spents = spents };
}

fn count_unique_legacy(inputs: []const View) u32 {
    assert(inputs.len <= t.compaction_fan_in);
    var cursors: [t.compaction_fan_in]usize = @splat(0);
    var unique: u32 = 0;
    var steps: usize = 0;
    var max_steps: usize = 0;
    for (inputs) |seg| max_steps += seg.legacy_dict.len;
    while (steps <= max_steps) : (steps += 1) {
        const min_key = find_min_legacy_key(inputs, &cursors) orelse break;
        unique += 1;
        for (inputs, 0..) |seg, i| {
            if (cursors[i] < seg.legacy_dict.len and seg.legacy_dict[cursors[i]].key.eql(min_key)) {
                cursors[i] += 1;
            }
        }
    }
    assert(unique <= max_steps);
    return unique;
}

fn count_unique_pq(inputs: []const View) u32 {
    assert(inputs.len <= t.compaction_fan_in);
    var cursors: [t.compaction_fan_in]usize = @splat(0);
    var unique: u32 = 0;
    var steps: usize = 0;
    var max_steps: usize = 0;
    for (inputs) |seg| max_steps += seg.pq_dict.len;
    while (steps <= max_steps) : (steps += 1) {
        const min_key = find_min_pq_key(inputs, &cursors) orelse break;
        unique += 1;
        for (inputs, 0..) |seg, i| {
            if (cursors[i] < seg.pq_dict.len and seg.pq_dict[cursors[i]].key.eql(min_key)) {
                cursors[i] += 1;
            }
        }
    }
    assert(unique <= max_steps);
    return unique;
}

fn find_min_legacy_key(
    inputs: []const View,
    cursors: *const [t.compaction_fan_in]usize,
) ?addr.LegacyKey {
    assert(inputs.len <= t.compaction_fan_in);
    var best: ?addr.LegacyKey = null;
    for (inputs, 0..) |seg, i| {
        if (cursors[i] >= seg.legacy_dict.len) continue;
        const cand = seg.legacy_dict[cursors[i]].key;
        if (best == null or cand.order(best.?) == .lt) best = cand;
    }
    assert(inputs.len >= 2);
    return best;
}

fn find_min_pq_key(inputs: []const View, cursors: *const [t.compaction_fan_in]usize) ?addr.PqKey {
    assert(inputs.len <= t.compaction_fan_in);
    var best: ?addr.PqKey = null;
    for (inputs, 0..) |seg, i| {
        if (cursors[i] >= seg.pq_dict.len) continue;
        const cand = seg.pq_dict[cursors[i]].key;
        if (best == null or cand.order(best.?) == .lt) best = cand;
    }
    assert(inputs.len >= 2);
    return best;
}

fn merge_legacy_dicts(
    inputs: []const View,
    dict_out: []t.LegacyDictEntry,
    post_out: []t.Posting,
    post_cursor: *u32,
) t.Error!void {
    assert(inputs.len <= t.compaction_fan_in);
    var cursors: [t.compaction_fan_in]usize = @splat(0);
    for (dict_out) |*dst_entry| {
        const min_key = find_min_legacy_key(inputs, &cursors) orelse return error.CorruptIndex;
        const start_post = post_cursor.*;
        var count: u32 = 0;
        var received: u64 = 0;
        var net_delta: i64 = 0;
        for (inputs, 0..) |seg, i| {
            if (cursors[i] >= seg.legacy_dict.len) continue;
            const entry = seg.legacy_dict[cursors[i]];
            if (!entry.key.eql(min_key)) continue;
            const src_posts = seg.postings[entry.first_posting..][0..entry.count];
            @memcpy(post_out[post_cursor.*..][0..entry.count], src_posts);
            post_cursor.* += entry.count;
            count += entry.count;
            received = std.math.add(u64, received, entry.received_zat) catch
                return error.CorruptIndex;
            net_delta = std.math.add(i64, net_delta, entry.net_delta_zat) catch
                return error.CorruptIndex;
            cursors[i] += 1;
        }
        dst_entry.* = .{
            .key = min_key,
            .first_posting = start_post,
            .count = count,
            .received_zat = received,
            .net_delta_zat = net_delta,
        };
    }
    assert(post_cursor.* <= post_out.len);
}

fn merge_pq_dicts(
    inputs: []const View,
    dict_out: []t.PqDictEntry,
    post_out: []t.Posting,
    post_cursor: *u32,
) t.Error!void {
    assert(inputs.len <= t.compaction_fan_in);
    var cursors: [t.compaction_fan_in]usize = @splat(0);
    for (dict_out) |*dst_entry| {
        const min_key = find_min_pq_key(inputs, &cursors) orelse return error.CorruptIndex;
        const start_post = post_cursor.*;
        var count: u32 = 0;
        var received: u64 = 0;
        var net_delta: i64 = 0;
        for (inputs, 0..) |seg, i| {
            if (cursors[i] >= seg.pq_dict.len) continue;
            const entry = seg.pq_dict[cursors[i]];
            if (!entry.key.eql(min_key)) continue;
            const src_posts = seg.postings[entry.first_posting..][0..entry.count];
            @memcpy(post_out[post_cursor.*..][0..entry.count], src_posts);
            post_cursor.* += entry.count;
            count += entry.count;
            received = std.math.add(u64, received, entry.received_zat) catch
                return error.CorruptIndex;
            net_delta = std.math.add(i64, net_delta, entry.net_delta_zat) catch
                return error.CorruptIndex;
            cursors[i] += 1;
        }
        dst_entry.* = .{
            .key = min_key,
            .first_posting = start_post,
            .count = count,
            .received_zat = received,
            .net_delta_zat = net_delta,
        };
    }
    assert(post_cursor.* <= post_out.len);
}

fn merge_spents(inputs: []const View, out: []t.SpentRecord) void {
    assert(inputs.len <= t.compaction_fan_in);
    var cursors: [t.compaction_fan_in]usize = @splat(0);
    for (out) |*slot| {
        var best_i: usize = 0;
        var found = false;
        for (inputs, 0..) |seg, i| {
            if (cursors[i] >= seg.spents.len) continue;
            const cand = seg.spents[cursors[i]];
            if (!found or cand.order(inputs[best_i].spents[cursors[best_i]]) == .lt) {
                best_i = i;
                found = true;
            }
        }
        assert(found);
        slot.* = inputs[best_i].spents[cursors[best_i]];
        cursors[best_i] += 1;
    }
    assert(inputs.len >= 2);
}

// =============================================================================
// Encoding / Decoding Helpers & Non-Recursive Iterative Heapsort
// =============================================================================

fn compute_digest(body: []const u8) c.Hash {
    assert(body.len >= header_bytes);
    comptime assert(c.Blake.digest_length == digest_bytes);
    var hasher = c.Blake.init(.{ .context = personal });
    hasher.update(body);
    var out: c.Hash = undefined;
    hasher.final(&out);
    return out;
}

fn encode_header(h: *const Header, dst: *[header_bytes]u8) void {
    assert(h.version == format_version);
    assert(h.end_height >= h.start_height);
    @memset(dst, 0);
    @memcpy(dst[0..8], &magic);
    std.mem.writeInt(u32, dst[8..12], h.version, .little);
    dst[12] = network_code(h.network);
    dst[13] = h.level;
    @memcpy(dst[16..32], &h.journal_id);
    std.mem.writeInt(u32, dst[32..36], h.start_height, .little);
    std.mem.writeInt(u32, dst[36..40], h.end_height, .little);
    std.mem.writeInt(u32, dst[40..44], h.start_tx_ord, .little);
    std.mem.writeInt(u32, dst[44..48], h.end_tx_ord, .little);
    @memcpy(dst[48..80], &h.first_parent_hash);
    @memcpy(dst[80..112], &h.last_block_hash);
    std.mem.writeInt(u32, dst[112..116], h.legacy_dict_count, .little);
    std.mem.writeInt(u32, dst[116..120], h.pq_dict_count, .little);
    std.mem.writeInt(u32, dst[120..124], h.posting_count, .little);
    std.mem.writeInt(u32, dst[124..128], h.spent_count, .little);
}

fn decode_header(src: *const [header_bytes]u8) t.Error!Header {
    if (!std.mem.eql(u8, src[0..8], &magic)) return error.CorruptIndex;
    const version = std.mem.readInt(u32, src[8..12], .little);
    if (version != format_version) return error.CorruptIndex;
    const net = try decode_network(src[12]);
    const level = src[13];
    if (level >= t.max_compaction_levels) return error.CorruptIndex;
    const start_h = std.mem.readInt(u32, src[32..36], .little);
    const end_h = std.mem.readInt(u32, src[36..40], .little);
    const start_tx = std.mem.readInt(u32, src[40..44], .little);
    const end_tx = std.mem.readInt(u32, src[44..48], .little);
    if (end_h < start_h or end_tx < start_tx) return error.CorruptIndex;
    assert(version == format_version);
    assert(level < t.max_compaction_levels);
    return .{
        .version = version,
        .network = net,
        .level = level,
        .journal_id = src[16..32].*,
        .start_height = start_h,
        .end_height = end_h,
        .start_tx_ord = start_tx,
        .end_tx_ord = end_tx,
        .first_parent_hash = src[48..80].*,
        .last_block_hash = src[80..112].*,
        .legacy_dict_count = std.mem.readInt(u32, src[112..116], .little),
        .pq_dict_count = std.mem.readInt(u32, src[116..120], .little),
        .posting_count = std.mem.readInt(u32, src[120..124], .little),
        .spent_count = std.mem.readInt(u32, src[124..128], .little),
    };
}

fn count_distinct_dicts(events: []const t.MemEvent) struct { legacy: u32, pq: u32 } {
    var legacy: u32 = 0;
    var pq: u32 = 0;
    var i: usize = 0;
    while (i < events.len) {
        const key = events[i].key;
        if (key.is_pq()) pq += 1 else legacy += 1;
        i += 1;
        while (i < events.len and events[i].key.eql(key)) : (i += 1) {}
    }
    assert(legacy + pq <= events.len);
    assert(i == events.len);
    return .{ .legacy = legacy, .pq = pq };
}

fn populate_sections(
    events: []const t.MemEvent,
    legacy_out: []t.LegacyDictEntry,
    pq_out: []t.PqDictEntry,
    post_out: []t.Posting,
) t.Error!void {
    assert(events.len == post_out.len);
    var li: usize = 0;
    var pi: usize = 0;
    var i: usize = 0;
    while (i < events.len) {
        const key = events[i].key;
        const start: u32 = @intCast(i);
        var received: u64 = 0;
        var net_delta: i64 = 0;
        while (i < events.len and events[i].key.eql(key)) : (i += 1) {
            const p = events[i].to_posting();
            post_out[i] = p;
            if (!p.is_debit()) {
                received = std.math.add(u64, received, p.value_zat) catch
                    return error.CorruptIndex;
            }
            net_delta = std.math.add(i64, net_delta, p.signed_delta()) catch
                return error.CorruptIndex;
        }
        const count: u32 = @intCast(i - start);
        if (key.is_pq()) {
            pq_out[pi] = .{
                .key = key.to_pq(),
                .first_posting = start,
                .count = count,
                .received_zat = received,
                .net_delta_zat = net_delta,
            };
            pi += 1;
        } else {
            legacy_out[li] = .{
                .key = key.to_legacy(),
                .first_posting = start,
                .count = count,
                .received_zat = received,
                .net_delta_zat = net_delta,
            };
            li += 1;
        }
    }
    assert(li == legacy_out.len and pi == pq_out.len);
}

fn slice_mut(comptime T: type, raw: []u8) []T {
    assert(raw.len % @sizeOf(T) == 0);
    if (raw.len == 0) return &.{};
    assert(@intFromPtr(raw.ptr) % @alignOf(T) == 0);
    return @as([*]T, @ptrCast(@alignCast(raw.ptr)))[0 .. raw.len / @sizeOf(T)];
}

fn slice_const(comptime T: type, raw: []const u8) []const T {
    assert(raw.len % @sizeOf(T) == 0);
    if (raw.len == 0) return &.{};
    assert(@intFromPtr(raw.ptr) % @alignOf(T) == 0);
    return @as([*]const T, @ptrCast(@alignCast(raw.ptr)))[0 .. raw.len / @sizeOf(T)];
}

fn heapsort_events(items: []t.MemEvent) void {
    const n = items.len;
    assert(n <= t.max_mem_events);
    if (n < 2) return;
    var i: usize = n / 2;
    while (i > 0) {
        i -= 1;
        sift_down_events(items, i, n);
    }
    var end: usize = n;
    while (end > 1) {
        end -= 1;
        std.mem.swap(t.MemEvent, &items[0], &items[end]);
        sift_down_events(items, 0, end);
    }
    assert(items[0].order_for_segment(items[n - 1]) != .gt);
}

fn sift_down_events(items: []t.MemEvent, start: usize, end: usize) void {
    assert(start < end and end <= items.len);
    var root = start;
    var steps: usize = 0;
    while (steps < 64) : (steps += 1) {
        const left = 2 * root + 1;
        if (left >= end) break;
        var swap_idx = root;
        if (items[swap_idx].order_for_segment(items[left]) == .lt) swap_idx = left;
        const right = left + 1;
        if (right < end and items[swap_idx].order_for_segment(items[right]) == .lt) {
            swap_idx = right;
        }
        if (swap_idx == root) break;
        std.mem.swap(t.MemEvent, &items[root], &items[swap_idx]);
        root = swap_idx;
    }
    assert(root < end);
}

fn heapsort_spents(items: []t.SpentRecord) void {
    const n = items.len;
    assert(n <= t.max_mem_events);
    if (n < 2) return;
    var i: usize = n / 2;
    while (i > 0) {
        i -= 1;
        sift_down_spents(items, i, n);
    }
    var end: usize = n;
    while (end > 1) {
        end -= 1;
        std.mem.swap(t.SpentRecord, &items[0], &items[end]);
        sift_down_spents(items, 0, end);
    }
    assert(items[0].order(items[n - 1]) != .gt);
}

fn sift_down_spents(items: []t.SpentRecord, start: usize, end: usize) void {
    assert(start < end and end <= items.len);
    var root = start;
    var steps: usize = 0;
    while (steps < 64) : (steps += 1) {
        const left = 2 * root + 1;
        if (left >= end) break;
        var swap_idx = root;
        if (items[swap_idx].order(items[left]) == .lt) swap_idx = left;
        const right = left + 1;
        if (right < end and items[swap_idx].order(items[right]) == .lt) swap_idx = right;
        if (swap_idx == root) break;
        std.mem.swap(t.SpentRecord, &items[root], &items[swap_idx]);
        root = swap_idx;
    }
    assert(root < end);
}
