//! Canonical, zero-heap JSON encoders for decoded Zcash transactions (`v1..v6` legacy and
//! draft NU8 `v7` transparent, PQ, shielded, and typed coinbase bundles).
//!
//! Streams decoded transaction views directly into `rpc_wire_json.Writer` so both
//! `getrawtransaction(verbose=true)` and `getblock(verbosity=2)` share one canonical encoder
//! with zero intermediate buffers and zero recursion.
//!
//! Provenance and licensing:
//! - Zcash legacy transaction JSON schema (`vin`, `vout`, `vShieldedSpend`, `vShieldedOutput`,
//!   `orchard`, `ironwood`, `consensusbranchid`): Bitcoin Core / `zcashd`
//!   (`src/rpc/rawtransaction.cpp`, MIT License) and Zebra / Zakura (MIT OR Apache-2.0).
//! - Draft ZIP 248 (v7 envelope, value balance deltas, typed coinbase bundle, lockboxes,
//!   signals, Variant 0 sighash) and ZIP 273 (PQ transparent inputs/outputs, shared outpoint
//!   numbering, Bonsai scheme): Zcash ZIPs (MIT License) and local `src/v7*.zig`.

const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
const digest = @import("../../chain/root.zig").digest;
const v7 = @import("../../chain/root.zig").v7;
const block_tx = @import("../../consensus/root.zig").block_transaction;
const v7_bridge = @import("../../state/root.zig").v7_bridge;
const json = @import("../wire/json.zig");

pub const Error = json.Error || block_tx.Error || v7_bridge.Error;

/// Optional confirmation context attached to a verbose transaction object.
pub const TxContext = struct {
    block_hash: ?c.Hash = null,
    confirmations: ?i64 = null,
    time: ?i64 = null,
    block_time: ?i64 = null,
};

comptime {
    assert(v7.tx_version == 7);
    assert(v7.version_group_id == 0x8787_a320);
    assert(v7.lockbox_deferred == 0);
    assert(v7.lockbox_fdldf == 1);
}

/// Encodes any decoded `v7_block_tx.BlockTx` (`v1..v6` legacy or NU8 `v7`) as a canonical JSON
/// object suitable for `getrawtransaction(..., true)` or `getblock(..., 2)`.
pub fn write_block_tx(w: *json.Writer, btx: *const block_tx.BlockTx, ctx: TxContext) Error!void {
    const before = w.pos;
    switch (btx.*) {
        .legacy => |*l| try write_legacy_tx(w, l, ctx),
        .v7 => |*v| try write_v7_tx(w, v, ctx),
    }
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

/// Encodes a decoded `v1..v6` `transaction.Tx` as a canonical Zcash RPC JSON object.
pub fn write_legacy_tx(w: *json.Writer, t: *const tx.Tx, ctx: TxContext) Error!void {
    assert(t.version >= 1);
    assert(t.version <= 6);
    const ids = digest.ids(t);
    const before = w.pos;
    try w.put_byte('{');
    try write_common_header(w, t.raw, ids, t.version, t.branch, t.lock_time, t.expiry);
    try w.put_key("vin", false);
    try write_legacy_inputs(w, t);
    try w.put_key("vout", false);
    try write_legacy_outputs(w, t);
    try write_legacy_shielded(w, t);
    try write_tx_context(w, ctx);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

/// Encodes a validated NU8 `v7_block_tx.V7BlockTx` with real decoded transparent (legacy + PQ),
/// shielded (Sapling, Orchard, Ironwood), typed coinbase, and value-balance delta bundles.
pub fn write_v7_tx(w: *json.Writer, btx: *const block_tx.V7BlockTx, ctx: TxContext) Error!void {
    const view = &btx.view;
    assert(view.version == v7.tx_version);
    const before = w.pos;
    try w.put_byte('{');
    try write_common_header(
        w,
        view.raw,
        btx.tx_ids,
        view.version,
        view.branch,
        view.lock_time,
        view.expiry,
    );
    try write_v7_fee_and_nsm(w, view);
    if (view.coinbase.present) {
        try w.put_key("coinbase", false);
        try write_v7_coinbase(w, &view.coinbase);
    }
    const bridged = v7_bridge.V7Tx.from_block_tx(btx.*);
    try w.put_key("vin", false);
    try write_v7_inputs(w, &bridged);
    try w.put_key("vout", false);
    try write_v7_outputs(w, &bridged);
    try write_v7_shielded(w, view);
    try write_v7_envelope_meta(w, view);
    try write_tx_context(w, ctx);
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_common_header(
    w: *json.Writer,
    raw: []const u8,
    ids: digest.Ids,
    version: u32,
    branch: u32,
    lock_time: u32,
    expiry: u32,
) Error!void {
    assert(version >= 1);
    assert(version <= v7.tx_version);
    try w.put_key("hex", true);
    try w.put_hex_string(raw);
    try w.put_key("txid", false);
    try w.put_hash_display(ids.txid);
    if (version >= 5) {
        try w.put_key("authdigest", false);
        try w.put_hash_display(ids.auth);
    }
    try w.put_key("overwintered", false);
    try w.put_bool(version >= 3);
    try w.put_key("version", false);
    try w.put_int(u32, version);
    if (version >= 3) {
        try w.put_key("versiongroupid", false);
        try w.put_u32_be_hex(tx.groups[version]);
    }
    if (version >= 5 and branch != 0) {
        try w.put_key("consensusbranchid", false);
        try w.put_u32_be_hex(branch);
    }
    try w.put_key("locktime", false);
    try w.put_int(u32, lock_time);
    if (version >= 3) {
        try w.put_key("expiryheight", false);
        try w.put_int(u32, expiry);
    }
    try w.put_key("size", false);
    try w.put_int(u32, @intCast(raw.len));
}

fn write_tx_context(w: *json.Writer, ctx: TxContext) Error!void {
    const before = w.pos;
    if (ctx.block_hash) |bh| {
        try w.put_key("blockhash", false);
        try w.put_hash_display(bh);
    }
    if (ctx.confirmations) |conf| {
        try w.put_key("confirmations", false);
        try w.put_int(i64, conf);
    }
    if (ctx.time) |tm| {
        try w.put_key("time", false);
        try w.put_int(i64, tm);
    }
    if (ctx.block_time) |bt| {
        try w.put_key("blocktime", false);
        try w.put_int(i64, bt);
    }
    assert(w.pos >= before);
    assert(w.pos <= w.bytes.len);
}

fn write_legacy_inputs(w: *json.Writer, t: *const tx.Tx) Error!void {
    var r = try c.Reader.init(t.inputs);
    const is_cb = t.is_coinbase();
    try w.put_byte('[');
    for (0..t.input_count) |i| {
        if (i > 0) try w.put_byte(',');
        const inp = try tx.Input.read(&r);
        try w.put_byte('{');
        if (is_cb) {
            try w.put_key("coinbase", true);
            try w.put_hex_string(inp.script);
            try w.put_key("sequence", false);
            try w.put_int(u32, inp.sequence);
        } else {
            try w.put_key("txid", true);
            try w.put_hash_display(inp.prev.hash);
            try w.put_key("vout", false);
            try w.put_int(u32, inp.prev.index);
            try w.put_key("scriptSig", false);
            try w.put_raw("{\"hex\":");
            try w.put_hex_string(inp.script);
            try w.put_byte('}');
            try w.put_key("sequence", false);
            try w.put_int(u32, inp.sequence);
        }
        try w.put_byte('}');
    }
    if (r.left() != 0) return error.TrailingData;
    try w.put_byte(']');
    assert(r.left() == 0);
    assert(w.pos <= w.bytes.len);
}

fn write_legacy_outputs(w: *json.Writer, t: *const tx.Tx) Error!void {
    var r = try c.Reader.init(t.outputs);
    try w.put_byte('[');
    for (0..t.output_count) |i| {
        if (i > 0) try w.put_byte(',');
        const out = try tx.Output.read(&r);
        try write_legacy_output_obj(w, out.value, @intCast(i), out.script);
    }
    if (r.left() != 0) return error.TrailingData;
    try w.put_byte(']');
    assert(r.left() == 0);
    assert(w.pos <= w.bytes.len);
}

fn write_legacy_output_obj(w: *json.Writer, value: i64, index: u32, script: []const u8) Error!void {
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("value", true);
    try w.put_zat_as_zec(value);
    try w.put_key("valueZat", false);
    try w.put_int(i64, value);
    try w.put_key("n", false);
    try w.put_int(u32, index);
    try w.put_key("scriptPubKey", false);
    try w.put_raw("{\"hex\":");
    try w.put_hex_string(script);
    try w.put_byte('}');
    try w.put_byte('}');
    assert(w.pos > before);
    assert(w.bytes[before] == '{');
}

fn write_legacy_shielded(w: *json.Writer, t: *const tx.Tx) Error!void {
    const before = w.pos;
    if (t.version >= 4 and (t.sapling.spend_count > 0 or t.sapling.output_count > 0)) {
        try write_sapling_fields(
            w,
            t.sapling.balance,
            t.version >= 5,
            t.sapling.spend_count,
            t.sapling.spends,
            t.sapling.anchor,
            t.sapling.output_count,
            t.sapling.outputs,
        );
    }
    if (t.orchard.count > 0) {
        try w.put_key("orchard", false);
        try write_actions_bundle(
            w,
            t.orchard.count,
            t.orchard.items,
            t.orchard.balance,
            t.orchard.flags,
            t.orchard.anchor,
            null,
        );
    }
    if (t.ironwood.count > 0) {
        try w.put_key("ironwood", false);
        try write_actions_bundle(
            w,
            t.ironwood.count,
            t.ironwood.items,
            t.ironwood.balance,
            t.ironwood.flags,
            t.ironwood.anchor,
            null,
        );
    }
    assert(w.pos >= before);
    assert(w.pos <= w.bytes.len);
}

fn write_v7_fee_and_nsm(w: *json.Writer, view: *const v7.View) Error!void {
    const before = w.pos;
    const fee_bit: u8 = @as(u8, 1) << @intCast(v7.bundle_fee);
    if ((view.deltas.present_mask & fee_bit) != 0) {
        try w.put_key("fee", false);
        try w.put_zat_as_zec(view.deltas.fee);
        try w.put_key("feeZat", false);
        try w.put_int(i64, view.deltas.fee);
    }
    const nsm_bit: u8 = @as(u8, 1) << @intCast(v7.bundle_nsm);
    if ((view.deltas.present_mask & nsm_bit) != 0) {
        try w.put_key("nsmDelta", false);
        try w.put_zat_as_zec(view.deltas.nsm);
        try w.put_key("nsmDeltaZat", false);
        try w.put_int(i64, view.deltas.nsm);
    }
    assert(w.pos >= before);
    assert(w.pos <= w.bytes.len);
}

fn write_v7_coinbase(w: *json.Writer, cb: *const v7.Coinbase) Error!void {
    assert(cb.present);
    const money_max: u64 = @intCast(c.max_money);
    if (cb.block_subsidy > money_max) return error.Money;
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("height", true);
    try w.put_int(u32, cb.block_height);
    try w.put_key("subsidy", false);
    try w.put_zat_as_zec(@intCast(cb.block_subsidy));
    try w.put_key("subsidyZat", false);
    try w.put_int(u64, cb.block_subsidy);
    try w.put_key("data", false);
    try w.put_hex_string(cb.data);
    try w.put_key("lockboxes", false);
    try write_v7_lockboxes(w, cb.lockbox_raw, cb.lockbox_count);
    try w.put_key("signals", false);
    try write_v7_signals(w, cb.signals, cb.signal_count);
    if (cb.has_poll_digest) {
        try w.put_key("polldigest", false);
        try w.put_hex_string(&cb.poll_digest);
    }
    try w.put_byte('}');
    assert(w.pos > before);
}

fn write_v7_lockboxes(w: *json.Writer, raw: []const u8, count: u32) Error!void {
    var r = try c.Reader.init(raw);
    const money_max: u64 = @intCast(c.max_money);
    try w.put_byte('[');
    for (0..count) |i| {
        if (i > 0) try w.put_byte(',');
        const id_raw = try r.compact();
        if (id_raw > v7.max_bundle_id) return error.IdRange;
        const id: u32 = @intCast(id_raw);
        const value = try r.int(u64);
        if (value > money_max) return error.Money;
        const lb_name: []const u8 = switch (id) {
            v7.lockbox_deferred => "deferred",
            v7.lockbox_fdldf => "fdldf",
            else => "unknown",
        };
        try w.put_byte('{');
        try w.put_key("id", true);
        try w.put_int(u32, id);
        try w.put_key("name", false);
        try w.put_string(lb_name);
        try w.put_key("value", false);
        try w.put_zat_as_zec(@intCast(value));
        try w.put_key("valueZat", false);
        try w.put_int(u64, value);
        try w.put_byte('}');
    }
    if (r.left() != 0) return error.PayloadLength;
    try w.put_byte(']');
    assert(r.left() == 0);
    assert(w.pos <= w.bytes.len);
}

fn write_v7_signals(w: *json.Writer, raw: []const u8, count: u32) Error!void {
    assert(raw.len == count * 2);
    const before = w.pos;
    try w.put_byte('[');
    for (0..count) |i| {
        if (i > 0) try w.put_byte(',');
        try w.put_byte('{');
        try w.put_key("code", true);
        try w.put_int(u8, raw[i * 2]);
        try w.put_key("value", false);
        try w.put_int(u8, raw[i * 2 + 1]);
        try w.put_byte('}');
    }
    try w.put_byte(']');
    assert(w.pos >= before + 2);
}

fn write_v7_inputs(w: *json.Writer, bridged: *const v7_bridge.V7Tx) Error!void {
    var iter = try bridged.input_iter();
    const total = bridged.total_input_count();
    try w.put_byte('[');
    var count: u32 = 0;
    while (try iter.next()) |inp| : (count += 1) {
        if (count > 0) try w.put_byte(',');
        try w.put_byte('{');
        try w.put_key("txid", true);
        try w.put_hash_display(inp.prev.hash);
        try w.put_key("vout", false);
        try w.put_int(u32, inp.prev.index);
        if (inp.kind == .pq) {
            try w.put_key("kind", false);
            try w.put_string("pq");
        }
        try w.put_key("scriptSig", false);
        try w.put_raw("{\"hex\":");
        try w.put_hex_string(inp.script_sig);
        try w.put_byte('}');
        try w.put_key("sequence", false);
        try w.put_int(u32, inp.sequence);
        try w.put_key("sighashVariant", false);
        try w.put_int(u8, inp.sighash_variant);
        try w.put_byte('}');
    }
    try w.put_byte(']');
    assert(count == total);
    assert(w.pos <= w.bytes.len);
}

fn write_v7_outputs(w: *json.Writer, bridged: *const v7_bridge.V7Tx) Error!void {
    var iter = try bridged.output_iter();
    const total = bridged.total_output_count();
    try w.put_byte('[');
    var count: u32 = 0;
    while (try iter.next()) |out| : (count += 1) {
        if (count > 0) try w.put_byte(',');
        if (out.kind == .legacy) {
            try write_legacy_output_obj(
                w,
                @intCast(out.value),
                out.outpoint_index,
                out.script_pubkey,
            );
        } else {
            try write_pq_output_obj(w, &out);
        }
    }
    try w.put_byte(']');
    assert(count == total);
    assert(w.pos <= w.bytes.len);
}

fn write_pq_output_obj(w: *json.Writer, out: *const v7_bridge.TransparentOutput) Error!void {
    assert(out.kind == .pq);
    const money_max: u64 = @intCast(c.max_money);
    if (out.value > money_max) return error.Money;
    const before = w.pos;
    try w.put_byte('{');
    try w.put_key("value", true);
    try w.put_zat_as_zec(@intCast(out.value));
    try w.put_key("valueZat", false);
    try w.put_int(u64, out.value);
    try w.put_key("n", false);
    try w.put_int(u32, out.outpoint_index);
    try w.put_key("kind", false);
    try w.put_string("pq");
    try w.put_key("pqFormat", false);
    try w.put_int(u8, out.pq_format);
    try w.put_key("pqScheme", false);
    try w.put_int(u8, out.pq_scheme);
    try w.put_key("pqCommitment", false);
    try w.put_hex_string(&out.pq_commitment);
    try w.put_byte('}');
    assert(w.pos > before);
}

fn write_v7_shielded(w: *json.Writer, view: *const v7.View) Error!void {
    const before = w.pos;
    if (view.sapling.present) {
        try write_sapling_fields(
            w,
            view.deltas.sapling,
            true,
            view.sapling.spend_count,
            view.sapling.spends,
            view.sapling.anchor,
            view.sapling.output_count,
            view.sapling.outputs,
        );
    }
    if (view.orchard.present) {
        try w.put_key("orchard", false);
        try write_actions_bundle(
            w,
            view.orchard.count,
            view.orchard.items,
            view.deltas.orchard,
            view.orchard.flags,
            view.orchard.anchor,
            null,
        );
    }
    if (view.ironwood.present) {
        try w.put_key("ironwood", false);
        try write_actions_bundle(
            w,
            view.ironwood.count,
            view.ironwood.items,
            view.deltas.ironwood,
            view.ironwood.flags,
            view.ironwood.anchor,
            view.ironwood.delivery,
        );
    }
    assert(w.pos >= before);
    assert(w.pos <= w.bytes.len);
}

fn write_v7_envelope_meta(w: *json.Writer, view: *const v7.View) Error!void {
    const before = w.pos;
    try w.put_key("deltas", false);
    try w.put_byte('[');
    var iter = view.envelope.delta_iter();
    var idx: u32 = 0;
    while (iter.next()) |entry| : (idx += 1) {
        if (idx > 0) try w.put_byte(',');
        try w.put_byte('{');
        try w.put_key("bundleType", true);
        try w.put_int(u32, entry.bundle.bundle_type);
        try w.put_key("variant", false);
        try w.put_int(u32, entry.bundle.variant);
        try w.put_key("name", false);
        try w.put_string(bundle_type_name(entry.bundle));
        try w.put_key("valueZat", false);
        try w.put_int(i64, entry.value);
        try w.put_byte('}');
    }
    try w.put_byte(']');
    try w.put_key("bundles", false);
    try w.put_byte('{');
    try w.put_key("deltas", true);
    try w.put_int(u32, view.envelope.delta_count);
    try w.put_key("effects", false);
    try w.put_int(u32, view.envelope.effect_count);
    try w.put_key("auths", false);
    try w.put_int(u32, view.envelope.auth_count);
    try w.put_byte('}');
    assert(idx == view.envelope.delta_count);
    assert(w.pos > before);
}

fn bundle_type_name(id: v7.BundleId) []const u8 {
    assert(id.bundle_type <= v7.max_bundle_id);
    if (!id.is_registered()) return "unknown";
    const name: []const u8 = switch (id.bundle_type) {
        v7.bundle_transparent => "transparent",
        v7.bundle_coinbase => "coinbase",
        v7.bundle_sapling => "sapling",
        v7.bundle_orchard => "orchard",
        v7.bundle_ironwood => "ironwood",
        v7.bundle_fee => "fee",
        v7.bundle_nsm => "nsm",
        else => "unknown",
    };
    assert(name.len >= 3);
    return name;
}

fn write_sapling_fields(
    w: *json.Writer,
    balance: i64,
    modern: bool,
    spend_count: u32,
    spends: []const u8,
    shared_anchor: []const u8,
    output_count: u32,
    outputs: []const u8,
) Error!void {
    const before = w.pos;
    try w.put_key("valueBalance", false);
    try w.put_zat_as_zec(balance);
    try w.put_key("valueBalanceZat", false);
    try w.put_int(i64, balance);
    if (spend_count > 0) {
        try w.put_key("vShieldedSpend", false);
        try write_sapling_spends(w, modern, spend_count, spends, shared_anchor);
    }
    if (output_count > 0) {
        try w.put_key("vShieldedOutput", false);
        try write_sapling_outputs(w, modern, output_count, outputs);
    }
    assert(w.pos > before);
    assert(w.pos <= w.bytes.len);
}

fn write_sapling_spends(
    w: *json.Writer,
    modern: bool,
    count: u32,
    spends: []const u8,
    shared_anchor: []const u8,
) Error!void {
    const stride: u32 = if (modern) 96 else 384;
    assert(spends.len == stride * count);
    assert(!modern or shared_anchor.len == 32);
    try w.put_byte('[');
    for (0..count) |i| {
        if (i > 0) try w.put_byte(',');
        const s = spends[i * stride ..][0..stride];
        const anchor: c.Hash = if (modern) shared_anchor[0..32].* else s[32..64].*;
        const nf = if (modern) s[32..64] else s[64..96];
        const rk = if (modern) s[64..96] else s[96..128];
        try w.put_byte('{');
        try w.put_key("cv", true);
        try w.put_hex_string(s[0..32]);
        try w.put_key("anchor", false);
        try w.put_hash_display(anchor);
        try w.put_key("nullifier", false);
        try w.put_hex_string(nf);
        try w.put_key("rk", false);
        try w.put_hex_string(rk);
        try w.put_byte('}');
    }
    try w.put_byte(']');
}

fn write_sapling_outputs(
    w: *json.Writer,
    modern: bool,
    count: u32,
    outputs: []const u8,
) Error!void {
    const stride: u32 = if (modern) 756 else 948;
    assert(outputs.len == stride * count);
    const before = w.pos;
    try w.put_byte('[');
    for (0..count) |i| {
        if (i > 0) try w.put_byte(',');
        const o = outputs[i * stride ..][0..stride];
        try w.put_byte('{');
        try w.put_key("cv", true);
        try w.put_hex_string(o[0..32]);
        try w.put_key("cmu", false);
        try w.put_hex_string(o[32..64]);
        try w.put_key("ephemeralKey", false);
        try w.put_hex_string(o[64..96]);
        try w.put_key("encCiphertext", false);
        try w.put_hex_string(o[96..676]);
        try w.put_key("outCiphertext", false);
        try w.put_hex_string(o[676..756]);
        try w.put_byte('}');
    }
    try w.put_byte(']');
    assert(w.pos > before);
}

fn write_delivery(w: *json.Writer, d: v7.Delivery, count: u32) Error!void {
    assert(count > 0);
    assert(d.bytes.len == d.len * count);
    try w.put_key("bundleVariant", false);
    try w.put_int(u32, v7.BundleId.delivery.variant);
    try w.put_key("deliveryLen", false);
    try w.put_int(u32, d.len);
    try w.put_key("vDelivery", false);
    try w.put_byte('[');
    for (0..count) |i| {
        if (i > 0) try w.put_byte(',');
        try w.put_hex_string(d.entry(i));
    }
    try w.put_byte(']');
    try w.put_key("ironwood_delivery_digest", false);
    try w.put_hex_string(&v7.ironwood_delivery_digest(d));
}

fn write_actions_bundle(
    w: *json.Writer,
    count: u32,
    items: []const u8,
    balance: i64,
    flags: u8,
    anchor: []const u8,
    delivery: ?v7.Delivery,
) Error!void {
    assert(count > 0);
    assert(items.len == count * 820);
    assert(anchor.len == 32);
    try w.put_byte('{');
    try w.put_key("actions", true);
    try w.put_byte('[');
    for (0..count) |i| {
        if (i > 0) try w.put_byte(',');
        const a = items[i * 820 ..][0..820];
        try w.put_byte('{');
        try w.put_key("cv", true);
        try w.put_hex_string(a[0..32]);
        try w.put_key("nullifier", false);
        try w.put_hex_string(a[32..64]);
        try w.put_key("rk", false);
        try w.put_hex_string(a[64..96]);
        try w.put_key("cmx", false);
        try w.put_hex_string(a[96..128]);
        try w.put_key("ephemeralKey", false);
        try w.put_hex_string(a[128..160]);
        try w.put_key("encCiphertext", false);
        try w.put_hex_string(a[160..740]);
        try w.put_key("outCiphertext", false);
        try w.put_hex_string(a[740..820]);
        try w.put_byte('}');
    }
    try w.put_byte(']');
    try w.put_key("valueBalance", false);
    try w.put_zat_as_zec(balance);
    try w.put_key("valueBalanceZat", false);
    try w.put_int(i64, balance);
    try w.put_key("flags", false);
    try w.put_int(u8, flags);
    try w.put_key("anchor", false);
    try w.put_hash_display(anchor[0..32].*);
    if (delivery) |d| try write_delivery(w, d, count);
    try w.put_byte('}');
}

// =============================================================================
// Tests
// =============================================================================

const testing = std.testing;

test "all official v7-vec-0..5 transactions encode valid canonical JSON with real fields" {
    const vectors = [_][]const u8{
        @embedFile("../../testdata/v7/v7-vec-0.bin"),
        @embedFile("../../testdata/v7/v7-vec-1.bin"),
        @embedFile("../../testdata/v7/v7-vec-2.bin"),
        @embedFile("../../testdata/v7/v7-vec-3.bin"),
        @embedFile("../../testdata/v7/v7-vec-4.bin"),
        @embedFile("../../testdata/v7/v7-vec-5.bin"),
    };
    const buf = try testing.allocator.alloc(u8, 256 * 1024);
    defer testing.allocator.free(buf);

    for (vectors, 0..) |raw, idx| {
        const btx = try block_tx.V7BlockTx.decode(raw);
        var w: json.Writer = .{ .bytes = buf };
        try write_v7_tx(&w, &btx, .{ .confirmations = 3 });
        const out = w.written();

        var sc = try json.Scanner.init(out);
        _ = try sc.scan_value_bounded(json.max_scan_items);
        try sc.expect_eof();

        const txid_hex = c.display(btx.tx_ids.txid);
        const auth_hex = c.display(btx.tx_ids.auth);
        try testing.expect(std.mem.indexOf(u8, out, &txid_hex) != null);
        try testing.expect(std.mem.indexOf(u8, out, &auth_hex) != null);
        try testing.expect(std.mem.indexOf(u8, out, "\"version\":7") != null);
        try testing.expect(std.mem.indexOf(u8, out, "\"versiongroupid\":\"8787a320\"") != null);
        try testing.expect(std.mem.indexOf(u8, out, "\"consensusbranchid\":\"42e13092\"") != null);
        if (idx == 0) {
            try testing.expect(std.mem.indexOf(u8, out, "\"vShieldedSpend\"") != null);
            try testing.expect(std.mem.indexOf(u8, out, "\"orchard\"") != null);
            try testing.expect(std.mem.indexOf(u8, out, "\"ironwood\"") != null);
        }
        if (idx == 4) {
            try testing.expect(std.mem.indexOf(u8, out, "\"coinbase\"") != null);
        }
    }
}
