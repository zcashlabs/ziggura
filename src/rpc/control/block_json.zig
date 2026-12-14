//! Encode the requested fields and omit fee data when prevouts are unavailable.
const std = @import("std");
const types = @import("types.zig");
const assert = std.debug.assert;
const json = @import("../wire/json.zig");
const Error = types.Error;
const StatField = types.StatField;
const BlockStats = types.BlockStats;
const put_key_track = types.put_key_track;
const map_json_error = types.map_json_error;

pub fn encode(
    stats: *const BlockStats,
    filter_mask: u64,
    dst: []u8,
) Error![]const u8 {
    if (filter_mask != 0 and !stats.fees_available) {
        const fee_mask: u64 = StatField.totalfee.bit() |
            StatField.avgfee.bit() |
            StatField.minfee.bit() |
            StatField.maxfee.bit() |
            StatField.avgfeerate.bit() |
            StatField.minfeerate.bit() |
            StatField.maxfeerate.bit() |
            StatField.feerate_percentiles.bit();
        if ((filter_mask & fee_mask) != 0) return error.FeeDataUnavailable;
    }
    var w: json.Writer = .{ .bytes = dst };
    write_block_stats_json(&w, stats, filter_mask) catch |err| return map_json_error(err);
    const out = w.written();
    assert(out.len >= 2);
    assert(out[0] == '{');
    return out;
}

fn want_stat(mask: u64, field: StatField, fees_available: bool) bool {
    if (field.is_fee_field() and !fees_available) return false;
    assert(@intFromEnum(field) < 32);
    return mask == 0 or (mask & field.bit()) != 0;
}

fn write_block_stats_json(w: *json.Writer, s: *const BlockStats, mask: u64) json.Error!void {
    const before = w.pos;
    var first: bool = true;
    try w.put_byte('{');
    try write_block_stats_core(w, s, mask, &first);
    try write_block_stats_shielded(w, s, mask, &first);
    try write_block_stats_fees(w, s, mask, &first);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_block_stats_core(
    w: *json.Writer,
    s: *const BlockStats,
    mask: u64,
    first: *bool,
) json.Error!void {
    const before = w.pos;
    if (want_stat(mask, .blockhash, s.fees_available)) {
        try put_key_track(w, "blockhash", first);
        try w.put_hash_display(s.blockhash);
    }
    if (want_stat(mask, .height, s.fees_available)) {
        try put_key_track(w, "height", first);
        try w.put_int(u32, s.height);
    }
    if (want_stat(mask, .time, s.fees_available)) {
        try put_key_track(w, "time", first);
        try w.put_int(u32, s.time);
    }
    if (want_stat(mask, .mediantime, s.fees_available)) {
        try put_key_track(w, "mediantime", first);
        try w.put_int(u32, s.mediantime);
    }
    if (want_stat(mask, .block_size, s.fees_available)) {
        try put_key_track(w, "block_size", first);
        try w.put_int(u32, s.block_size);
    }
    if (want_stat(mask, .txs, s.fees_available)) {
        try put_key_track(w, "txs", first);
        try w.put_int(u32, s.txs);
    }
    if (want_stat(mask, .ins, s.fees_available)) {
        try put_key_track(w, "ins", first);
        try w.put_int(u32, s.ins);
    }
    if (want_stat(mask, .outs, s.fees_available)) {
        try put_key_track(w, "outs", first);
        try w.put_int(u32, s.outs);
    }
    if (want_stat(mask, .total_size, s.fees_available)) {
        try put_key_track(w, "total_size", first);
        try w.put_int(u64, s.total_size);
    }
    if (want_stat(mask, .total_out, s.fees_available)) {
        try put_key_track(w, "total_out", first);
        try w.put_int(u64, s.total_out);
    }
    if (want_stat(mask, .avgtxsize, s.fees_available)) {
        try put_key_track(w, "avgtxsize", first);
        try w.put_int(u64, s.avgtxsize);
    }
    if (want_stat(mask, .mintxsize, s.fees_available)) {
        try put_key_track(w, "mintxsize", first);
        try w.put_int(u32, s.mintxsize);
    }
    if (want_stat(mask, .maxtxsize, s.fees_available)) {
        try put_key_track(w, "maxtxsize", first);
        try w.put_int(u32, s.maxtxsize);
    }
    if (want_stat(mask, .utxo_increase, s.fees_available)) {
        try put_key_track(w, "utxo_increase", first);
        try w.put_int(i64, s.utxo_increase);
    }
    if (want_stat(mask, .subsidy, s.fees_available)) {
        try put_key_track(w, "subsidy", first);
        try w.put_int(u64, s.subsidy);
    }
    assert(w.pos >= before);
    assert(w.pos <= w.bytes.len);
}

fn write_block_stats_shielded(
    w: *json.Writer,
    s: *const BlockStats,
    mask: u64,
    first: *bool,
) json.Error!void {
    const before = w.pos;
    if (want_stat(mask, .sigops, s.fees_available)) {
        try put_key_track(w, "sigops", first);
        try w.put_int(u32, s.sigops);
    }
    if (want_stat(mask, .sapling_spends, s.fees_available)) {
        try put_key_track(w, "sapling_spends", first);
        try w.put_int(u32, s.sapling_spends);
    }
    if (want_stat(mask, .sapling_outputs, s.fees_available)) {
        try put_key_track(w, "sapling_outputs", first);
        try w.put_int(u32, s.sapling_outputs);
    }
    if (want_stat(mask, .orchard_actions, s.fees_available)) {
        try put_key_track(w, "orchard_actions", first);
        try w.put_int(u32, s.orchard_actions);
    }
    if (want_stat(mask, .ironwood_actions, s.fees_available)) {
        try put_key_track(w, "ironwood_actions", first);
        try w.put_int(u32, s.ironwood_actions);
    }
    if (want_stat(mask, .v7_txs, s.fees_available)) {
        try put_key_track(w, "v7_txs", first);
        try w.put_int(u32, s.v7_txs);
    }
    if (want_stat(mask, .pq_ins, s.fees_available)) {
        try put_key_track(w, "pq_ins", first);
        try w.put_int(u32, s.pq_ins);
    }
    if (want_stat(mask, .pq_outs, s.fees_available)) {
        try put_key_track(w, "pq_outs", first);
        try w.put_int(u32, s.pq_outs);
    }
    if (want_stat(mask, .fees_available, s.fees_available)) {
        try put_key_track(w, "fees_available", first);
        try w.put_bool(s.fees_available);
    }
    assert(w.pos >= before);
    assert(w.pos <= w.bytes.len);
}

fn write_block_stats_fees(
    w: *json.Writer,
    s: *const BlockStats,
    mask: u64,
    first: *bool,
) json.Error!void {
    const before = w.pos;
    if (want_stat(mask, .totalfee, s.fees_available)) {
        try put_key_track(w, "totalfee", first);
        try w.put_int(u64, s.totalfee);
    }
    if (want_stat(mask, .avgfee, s.fees_available)) {
        try put_key_track(w, "avgfee", first);
        try w.put_int(u64, s.avgfee);
    }
    if (want_stat(mask, .minfee, s.fees_available)) {
        try put_key_track(w, "minfee", first);
        try w.put_int(u64, s.minfee);
    }
    if (want_stat(mask, .maxfee, s.fees_available)) {
        try put_key_track(w, "maxfee", first);
        try w.put_int(u64, s.maxfee);
    }
    if (want_stat(mask, .avgfeerate, s.fees_available)) {
        try put_key_track(w, "avgfeerate", first);
        try w.put_int(u64, s.avgfeerate);
    }
    if (want_stat(mask, .minfeerate, s.fees_available)) {
        try put_key_track(w, "minfeerate", first);
        try w.put_int(u64, s.minfeerate);
    }
    if (want_stat(mask, .maxfeerate, s.fees_available)) {
        try put_key_track(w, "maxfeerate", first);
        try w.put_int(u64, s.maxfeerate);
    }
    if (want_stat(mask, .feerate_percentiles, s.fees_available)) {
        try put_key_track(w, "feerate_percentiles", first);
        try w.put_byte('[');
        for (s.feerate_percentiles, 0..) |p, idx_p| {
            if (idx_p > 0) try w.put_byte(',');
            try w.put_int(u64, p);
        }
        try w.put_byte(']');
    }
    assert(w.pos >= before);
    assert(w.pos <= w.bytes.len);
}
