//! ZIP 248 / ZIP 273 v7 transaction identifiers, authorizing commitments, and variant 0 sighashes.
//! Absent bundles are omitted from the digest maps rather than hashed empty (distinct from v5/v6).
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const env = @import("envelope.zig");
const bun = @import("bundles.zig");

const Error = env.Error;
const Ids = env.Ids;
const BundleId = env.BundleId;
const Envelope = env.Envelope;
const View = bun.View;

pub const sighash_all: u8 = 0x01;

pub const OpaqueDigest = struct {
    bundle: BundleId,
    hash: c.Hash,
};

pub const Components = struct {
    header: c.Hash,
    deltas: c.Hash,
    effects: c.Hash,
    auth_bundles: c.Hash,
    prevouts: ?c.Hash = null,
    sequences: ?c.Hash = null,
    outputs: ?c.Hash = null,
    pq_effects: ?c.Hash = null,
    pq_auth: ?c.Hash = null,
    transparent_effects: ?c.Hash = null,
    transparent_auth: ?c.Hash = null,
    coinbase_effects: ?c.Hash = null,
    sapling_effects: ?c.Hash = null,
    sapling_auth: ?c.Hash = null,
    orchard_effects: ?c.Hash = null,
    orchard_auth: ?c.Hash = null,
    ironwood_effects: ?c.Hash = null,
    ironwood_auth: ?c.Hash = null,
    txid: c.Hash,
    auth: c.Hash,
};

pub const LegacySpent = struct {
    amount: u64,
    script_pubkey: []const u8,
};

pub const PqSpent = struct {
    value: u64,
    format: u8,
    scheme: u8,
    commitment: c.Hash,
};

pub const ShieldedPool = enum(u32) {
    sapling = env.bundle_sapling,
    orchard = env.bundle_orchard,
    ironwood = env.bundle_ironwood,
};

pub const ShieldedSigner = union(enum) {
    spend_auth: u32,
    binding,
};

pub const SighashPrefix = struct {
    state: c.Blake,
    txid: c.Hash,
    amounts_digest: c.Hash,
    scripts_digest: c.Hash,
    pq_spent_digest: c.Hash,
};

pub fn ids(view: *const View) Error!Ids {
    assert(view.version == env.tx_version);
    assert(view.header.len == env.header_len);
    return ids_with_opaque(view, &.{}, &.{});
}

pub fn ids_with_opaque(
    view: *const View,
    effect_digests: []const OpaqueDigest,
    auth_digests: []const OpaqueDigest,
) Error!Ids {
    assert(view.version == env.tx_version);
    assert(view.branch != 0);
    const comp = try components_with_opaque(view, effect_digests, auth_digests);
    return .{ .txid = comp.txid, .auth = comp.auth };
}

pub fn components(view: *const View) Error!Components {
    assert(view.version == env.tx_version);
    assert(view.header.len == env.header_len);
    return components_with_opaque(view, &.{}, &.{});
}

pub fn components_with_opaque(
    view: *const View,
    effect_digests: []const OpaqueDigest,
    auth_digests: []const OpaqueDigest,
) Error!Components {
    assert(view.version == env.tx_version);
    assert(view.branch != 0);
    var out: Components = .{
        .header = c.digest("ZTxIdHeadersH_v7", .{view.header}),
        .deltas = c.digest("ZTxIdVPDeltaHash", .{view.envelope.deltas_raw}),
        .effects = c.zero,
        .auth_bundles = c.zero,
        .txid = c.zero,
        .auth = c.zero,
    };
    out.effects = try hash_view_effects(view, &out, effect_digests);
    out.auth_bundles = try hash_view_auths(view, &out, auth_digests);
    out.txid = root_txid(view.branch, out.header, out.deltas, out.effects);
    out.auth = root_auth(view.branch, out.auth_bundles);
    return out;
}

// Pure bundle-agnostic envelope commitment using caller-supplied digests for every entry.
pub fn envelope_ids(
    envelope: *const Envelope,
    effect_digests: []const OpaqueDigest,
    auth_digests: []const OpaqueDigest,
) Error!Ids {
    assert(envelope.version == env.tx_version);
    assert(envelope.branch != 0);
    const header = c.digest("ZTxIdHeadersH_v7", .{envelope.header});
    const deltas = c.digest("ZTxIdVPDeltaHash", .{envelope.deltas_raw});
    const effects = try hash_opaque_map(
        "ZTxIdEffBnd_Hash",
        envelope.effect_iter(),
        envelope.effect_count,
        effect_digests,
    );
    const auths = try hash_opaque_map(
        "ZTxAuthBnd__Hash",
        envelope.auth_iter(),
        envelope.auth_count,
        auth_digests,
    );
    return .{
        .txid = root_txid(envelope.branch, header, deltas, effects),
        .auth = root_auth(envelope.branch, auths),
    };
}

pub fn pq_spent_outputs_digest(pq_spent: []const PqSpent) Error!c.Hash {
    var hasher = c.hash_init("ZTxPqSpentOutHsh".*);
    const money_max: u64 = @intCast(c.max_money);
    for (pq_spent) |coin| {
        if (coin.value > money_max) return error.Money;
        if (coin.format != env.pq_format_0 or coin.scheme != env.pq_scheme_bonsai) {
            return error.PqParameters;
        }
        update_pq_coin(&hasher, coin);
    }
    assert(hasher.buf_len <= c.Blake.block_length);
    return finish(&hasher);
}

pub fn sighash_prefix(
    view: *const View,
    legacy_spent: []const LegacySpent,
    pq_spent: []const PqSpent,
) Error!SighashPrefix {
    assert(view.version == env.tx_version);
    if (legacy_spent.len != view.transparent.input_count) return error.SpentOutputMismatch;
    if (pq_spent.len != view.transparent.pq_input_count) return error.SpentOutputMismatch;
    const tx_ids = try ids(view);
    const amounts_digest = try hash_spent_amounts(legacy_spent);
    const scripts_digest = hash_spent_scripts(legacy_spent);
    const pq_digest = try pq_spent_outputs_digest(pq_spent);
    var state = c.hash_init("ZcashSigHash_v7_".*);
    state.update(&[_]u8{env.sighash_variant_0});
    state.update(&tx_ids.txid);
    state.update(&amounts_digest);
    state.update(&scripts_digest);
    state.update(&pq_digest);
    assert(state.t + state.buf_len == 129);
    return .{
        .state = state,
        .txid = tx_ids.txid,
        .amounts_digest = amounts_digest,
        .scripts_digest = scripts_digest,
        .pq_spent_digest = pq_digest,
    };
}

// `spent` must match `legacy_spent[index]` previously supplied to `sighash_prefix`.
pub fn sighash_legacy(
    prefix: *const SighashPrefix,
    view: *const View,
    index: u32,
    hash_type: u8,
    spent: LegacySpent,
) Error!c.Hash {
    assert(view.version == env.tx_version);
    if (hash_type != sighash_all) return error.UnsupportedHashType;
    if (index >= view.transparent.input_count or index > std.math.maxInt(u16)) {
        return error.IndexOutOfRange;
    }
    if (spent.amount > @as(u64, @intCast(c.max_money))) return error.Money;
    const input = view.transparent.legacy_input(index);
    var state = prefix.state;
    update_bundle_id(&state, BundleId.transparent);
    state.update(input.raw[0..36]);
    update_u64_le(&state, spent.amount);
    update_compact(&state, spent.script_pubkey.len);
    state.update(spent.script_pubkey);
    state.update(input.raw[36..40]);
    update_u16_le(&state, @intCast(index));
    assert(state.t + state.buf_len > 129);
    return finish(&state);
}

// `spent` must match `pq_spent[index]` previously supplied to `sighash_prefix`.
pub fn sighash_pq(
    prefix: *const SighashPrefix,
    view: *const View,
    index: u32,
    spent: PqSpent,
) Error!c.Hash {
    assert(view.version == env.tx_version);
    if (index >= view.transparent.pq_input_count or index > std.math.maxInt(u16)) {
        return error.IndexOutOfRange;
    }
    if (spent.value > @as(u64, @intCast(c.max_money))) return error.Money;
    if (spent.format != env.pq_format_0 or spent.scheme != env.pq_scheme_bonsai) {
        return error.PqParameters;
    }
    const input = view.transparent.pq_input(index);
    var state = prefix.state;
    update_bundle_id(&state, BundleId.transparent);
    state.update("ZTxPqSigContext_");
    state.update(input.raw[0..36]);
    update_pq_coin(&state, spent);
    state.update(input.raw[36..40]);
    update_u16_le(&state, @intCast(index));
    // Prefix (129B) + bundle_id (2B) + PQ context (100B) = 231B.
    assert(state.t + state.buf_len == 231);
    return finish(&state);
}

pub fn sighash_shielded(
    prefix: *const SighashPrefix,
    view: *const View,
    pool: ShieldedPool,
    signer: ShieldedSigner,
) Error!c.Hash {
    assert(view.version == env.tx_version);
    const count = switch (pool) {
        .sapling => blk: {
            if (!view.sapling.present) return error.IndexOutOfRange;
            break :blk view.sapling.spend_count;
        },
        .orchard => blk: {
            if (!view.orchard.present) return error.IndexOutOfRange;
            break :blk view.orchard.count;
        },
        .ironwood => blk: {
            if (!view.ironwood.present) return error.IndexOutOfRange;
            break :blk view.ironwood.count;
        },
    };
    var state = prefix.state;
    const variant = if (pool == .ironwood and view.ironwood.delivery != null)
        BundleId.delivery.variant
    else
        0;
    update_bundle_id(&state, .{ .bundle_type = @intFromEnum(pool), .variant = variant });
    switch (signer) {
        .binding => {},
        .spend_auth => |index| {
            if (index >= count or index > std.math.maxInt(u16)) return error.IndexOutOfRange;
            update_u16_le(&state, @intCast(index));
        },
    }
    assert(state.t + state.buf_len == 131 or state.t + state.buf_len == 133);
    return finish(&state);
}

fn hash_view_effects(
    view: *const View,
    out: *Components,
    supplied: []const OpaqueDigest,
) Error!c.Hash {
    var hasher = c.hash_init("ZTxIdEffBnd_Hash".*);
    var iter = view.envelope.effect_iter();
    for (0..view.envelope.effect_count) |_| {
        const entry = iter.next().?;
        const bundle_hash = try effect_bundle_digest(view, out, entry.bundle, supplied);
        update_bundle_id(&hasher, entry.bundle);
        hasher.update(&bundle_hash);
    }
    assert(iter.remaining == 0);
    assert(hasher.buf_len <= c.Blake.block_length);
    return finish(&hasher);
}

fn effect_bundle_digest(
    view: *const View,
    out: *Components,
    bundle: BundleId,
    supplied: []const OpaqueDigest,
) Error!c.Hash {
    assert(bundle.bundle_type <= env.max_bundle_id);
    if (bundle.eql(BundleId.transparent)) {
        assert(view.transparent.present);
        const h = transparent_effects_digest(&view.transparent, out);
        out.transparent_effects = h;
        return h;
    }
    if (bundle.eql(BundleId.coinbase)) {
        assert(view.coinbase.present);
        const h = c.digest("ZTxIdCoinbasHash", .{view.coinbase.raw});
        out.coinbase_effects = h;
        return h;
    }
    if (bundle.eql(BundleId.sapling)) {
        assert(view.sapling.present);
        const h = sapling_effects_digest(&view.sapling);
        out.sapling_effects = h;
        return h;
    }
    if (bundle.eql(BundleId.orchard)) {
        assert(view.orchard.present);
        const h = actions_effects_digest(&view.orchard, false);
        out.orchard_effects = h;
        return h;
    }
    if (bundle.eql(.ironwood) or bundle.eql(.delivery)) {
        assert(view.ironwood.present);
        const h = actions_effects_digest(&view.ironwood, true);
        out.ironwood_effects = h;
        return h;
    }
    return lookup_opaque(supplied, bundle);
}

fn hash_view_auths(
    view: *const View,
    out: *Components,
    supplied: []const OpaqueDigest,
) Error!c.Hash {
    var hasher = c.hash_init("ZTxAuthBnd__Hash".*);
    var iter = view.envelope.auth_iter();
    for (0..view.envelope.auth_count) |_| {
        const entry = iter.next().?;
        const bundle_hash = try auth_bundle_digest(view, out, entry.bundle, supplied);
        update_bundle_id(&hasher, entry.bundle);
        hasher.update(&bundle_hash);
    }
    assert(iter.remaining == 0);
    assert(hasher.buf_len <= c.Blake.block_length);
    return finish(&hasher);
}

fn auth_bundle_digest(
    view: *const View,
    out: *Components,
    bundle: BundleId,
    supplied: []const OpaqueDigest,
) Error!c.Hash {
    assert(bundle.bundle_type <= env.max_bundle_id);
    if (bundle.eql(BundleId.transparent)) {
        assert(view.transparent.auth_present);
        const pq_h = c.digest("ZTxAuthPqTrnHash", .{view.transparent.pq_auth_raw});
        const h = c.digest("ZTxAuthTransH_v7", .{ view.transparent.legacy_auth_raw, &pq_h });
        out.pq_auth = pq_h;
        out.transparent_auth = h;
        return h;
    }
    if (bundle.eql(BundleId.sapling)) {
        assert(view.sapling.auth_present);
        const h = c.digest("ZTxAuthSapliH_v7", .{view.sapling.auth_raw});
        out.sapling_auth = h;
        return h;
    }
    if (bundle.eql(BundleId.orchard)) {
        assert(view.orchard.auth_present);
        const h = actions_auth_digest(&view.orchard, false);
        out.orchard_auth = h;
        return h;
    }
    if (bundle.eql(.ironwood) or bundle.eql(.delivery)) {
        assert(view.ironwood.auth_present);
        const h = actions_auth_digest(&view.ironwood, true);
        out.ironwood_auth = h;
        return h;
    }
    return lookup_opaque(supplied, bundle);
}

fn transparent_effects_digest(t: *const bun.Transparent, out: *Components) c.Hash {
    assert(t.present);
    assert(t.inputs.len == t.input_count * 40);
    var prev_h = c.hash_init("ZTxIdPrevoutHash".*);
    var seq_h = c.hash_init("ZTxIdSequencHash".*);
    for (0..t.input_count) |index| {
        const entry = t.inputs[index * 40 ..][0..40];
        prev_h.update(entry[0..36]);
        seq_h.update(entry[36..40]);
    }
    const prevouts = finish(&prev_h);
    const sequences = finish(&seq_h);
    const outputs = c.digest("ZTxIdOutputsHash", .{t.outputs});
    const pq_effects = c.digest("ZTxIdPqTrnspHash", .{t.pq_effects_raw});
    out.prevouts = prevouts;
    out.sequences = sequences;
    out.outputs = outputs;
    out.pq_effects = pq_effects;

    var hasher = c.hash_init("ZTxIdTranspaH_v7".*);
    hasher.update(&prevouts);
    hasher.update(&sequences);
    hasher.update(&outputs);
    hasher.update(&pq_effects);
    if (t.has_lock_time) {
        var lock_bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &lock_bytes, t.lock_time, .little);
        hasher.update(&lock_bytes);
    }
    assert(hasher.t + hasher.buf_len == (if (t.has_lock_time) @as(u128, 132) else 128));
    return finish(&hasher);
}

fn sapling_effects_digest(s: *const bun.Sapling) c.Hash {
    assert(s.present);
    assert(s.spend_count + s.output_count > 0);
    var spends = c.hash_init("ZTxIdSSpendsHash".*);
    if (s.spend_count > 0) {
        var compact = c.hash_init("ZTxIdSSpendCHash".*);
        var rest = c.hash_init("ZTxIdSSpendNH_v6".*);
        for (0..s.spend_count) |index| {
            const spend = s.spends[index * 96 ..][0..96];
            compact.update(spend[32..64]);
            rest.update(spend[0..32]);
            rest.update(spend[64..96]);
        }
        spends.update(&finish(&compact));
        spends.update(&finish(&rest));
    }
    var outputs = c.hash_init("ZTxIdSOutputHash".*);
    if (s.output_count > 0) {
        var compact = c.hash_init("ZTxIdSOutC__Hash".*);
        var memo = c.hash_init("ZTxIdSOutM__Hash".*);
        var rest = c.hash_init("ZTxIdSOutN__Hash".*);
        for (0..s.output_count) |index| {
            const output = s.outputs[index * 756 ..][0..756];
            compact.update(output[32..148]);
            memo.update(output[148..660]);
            rest.update(output[0..32]);
            rest.update(output[660..756]);
        }
        outputs.update(&finish(&compact));
        outputs.update(&finish(&memo));
        outputs.update(&finish(&rest));
    }
    return c.digest("ZTxIdSaplingH_v7", .{ &finish(&spends), &finish(&outputs) });
}

pub fn delivery_entry_digest(entry: []const u8) c.Hash {
    assert(entry.len > 0);
    assert(entry.len <= env.max_delivery_len);
    return c.digest("ZTxIdIrnDlvEHash", .{entry});
}

pub fn ironwood_delivery_digest(delivery: bun.Delivery) c.Hash {
    assert(delivery.len > 0 and delivery.len <= env.max_delivery_len);
    assert(delivery.bytes.len >= delivery.len);
    const count = @divExact(delivery.bytes.len, delivery.len);
    var hash = c.hash_init("ZTxIdIrnDlvrHash".*);
    update_compact(&hash, delivery.len);
    for (0..count) |i| hash.update(&delivery_entry_digest(delivery.entry(i)));
    return finish(&hash);
}

fn actions_effects_digest(a: *const bun.Actions, ironwood: bool) c.Hash {
    assert(a.present);
    assert(a.count > 0);
    assert(a.items.len == a.count * 820);
    const root_name: *const [16]u8 = if (ironwood) "ZTxIdIronwd_Hash" else "ZTxIdOrchardH_v7";
    var compact = c.hash_init(if (ironwood) "ZTxIdIrnActCH_v6".* else "ZTxIdOrcActCHash".*);
    var memo = c.hash_init(if (ironwood) "ZTxIdIrnActMH_v6".* else "ZTxIdOrcActMHash".*);
    var rest = c.hash_init(if (ironwood) "ZTxIdIrnActNH_v6".* else "ZTxIdOrcActNHash".*);
    for (0..a.count) |index| {
        const action = a.items[index * 820 ..][0..820];
        compact.update(action[32..64]);
        compact.update(action[96..212]);
        memo.update(action[212..724]);
        rest.update(action[0..32]);
        rest.update(action[64..96]);
        rest.update(action[724..820]);
    }
    var root = c.hash_init(root_name.*);
    root.update(&finish(&compact));
    root.update(&finish(&memo));
    root.update(&finish(&rest));
    root.update(&.{a.flags});
    if (a.delivery) |delivery| {
        assert(ironwood);
        root.update(&ironwood_delivery_digest(delivery));
    }
    return finish(&root);
}

fn actions_auth_digest(a: *const bun.Actions, ironwood: bool) c.Hash {
    assert(a.auth_present);
    assert(a.anchor.len == 32);
    const name: *const [16]u8 = if (ironwood) "ZTxAuthIrnwdHash" else "ZTxAuthOrchaH_v7";
    return c.digest(name, .{ a.anchor, a.proof, a.sigs_raw });
}

fn hash_opaque_map(
    personal_tag: *const [16]u8,
    iter_init: env.BundleIter,
    count: u32,
    supplied: []const OpaqueDigest,
) Error!c.Hash {
    var iter = iter_init;
    var hasher = c.hash_init(personal_tag.*);
    for (0..count) |_| {
        const entry = iter.next().?;
        const h = try lookup_opaque(supplied, entry.bundle);
        update_bundle_id(&hasher, entry.bundle);
        hasher.update(&h);
    }
    assert(iter.remaining == 0);
    assert(hasher.buf_len <= c.Blake.block_length);
    return finish(&hasher);
}

fn lookup_opaque(supplied: []const OpaqueDigest, bundle: BundleId) Error!c.Hash {
    assert(bundle.bundle_type <= env.max_bundle_id);
    assert(bundle.variant <= env.max_bundle_id);
    for (supplied) |item| {
        if (item.bundle.eql(bundle)) return item.hash;
    }
    return error.MissingDigest;
}

fn root_txid(branch: u32, header: c.Hash, deltas: c.Hash, effects: c.Hash) c.Hash {
    assert(branch != 0);
    var hasher = c.hash_init(personal_branch("ZcashTxHash_", branch));
    hasher.update(&header);
    hasher.update(&deltas);
    hasher.update(&effects);
    assert(hasher.t + hasher.buf_len == 96);
    return finish(&hasher);
}

fn root_auth(branch: u32, auth_bundles: c.Hash) c.Hash {
    assert(branch != 0);
    var hasher = c.hash_init(personal_branch("ZTxAuthHash_", branch));
    hasher.update(&auth_bundles);
    assert(hasher.t + hasher.buf_len == 32);
    return finish(&hasher);
}

fn personal_branch(prefix: *const [12]u8, branch: u32) [16]u8 {
    assert(branch != 0);
    var bytes: [16]u8 = undefined;
    @memcpy(bytes[0..12], prefix);
    std.mem.writeInt(u32, bytes[12..16], branch, .little);
    assert(std.mem.readInt(u32, bytes[12..16], .little) == branch);
    return bytes;
}

fn hash_spent_amounts(legacy_spent: []const LegacySpent) Error!c.Hash {
    var hasher = c.hash_init("ZTxTrAmountsHash".*);
    const money_max: u64 = @intCast(c.max_money);
    for (legacy_spent) |coin| {
        if (coin.amount > money_max) return error.Money;
        update_u64_le(&hasher, coin.amount);
    }
    assert(hasher.t + hasher.buf_len == legacy_spent.len * 8);
    return finish(&hasher);
}

fn hash_spent_scripts(legacy_spent: []const LegacySpent) c.Hash {
    var hasher = c.hash_init("ZTxTrScriptsHash".*);
    for (legacy_spent) |coin| {
        update_compact(&hasher, coin.script_pubkey.len);
        hasher.update(coin.script_pubkey);
    }
    assert(hasher.buf_len <= c.Blake.block_length);
    return finish(&hasher);
}

fn update_pq_coin(hasher: *c.Blake, coin: PqSpent) void {
    assert(coin.format == env.pq_format_0);
    assert(coin.scheme == env.pq_scheme_bonsai);
    update_u64_le(hasher, coin.value);
    hasher.update(&[_]u8{ coin.format, coin.scheme });
    hasher.update(&coin.commitment);
}

fn update_bundle_id(hasher: *c.Blake, bundle: BundleId) void {
    assert(bundle.bundle_type <= env.max_bundle_id);
    assert(bundle.variant <= env.max_bundle_id);
    update_compact(hasher, bundle.bundle_type);
    update_compact(hasher, bundle.variant);
}

fn update_compact(hasher: *c.Blake, value: u64) void {
    var buffer: [9]u8 = undefined;
    var writer: c.Writer = .{ .bytes = &buffer };
    writer.compact(value) catch unreachable;
    assert(writer.pos >= 1);
    assert(writer.pos <= 9);
    hasher.update(writer.written());
}

fn update_u16_le(hasher: *c.Blake, value: u16) void {
    comptime assert(@sizeOf(u16) == 2);
    var raw: [2]u8 = undefined;
    std.mem.writeInt(u16, &raw, value, .little);
    assert(std.mem.readInt(u16, &raw, .little) == value);
    hasher.update(&raw);
}

fn update_u64_le(hasher: *c.Blake, value: u64) void {
    comptime assert(@sizeOf(u64) == 8);
    var raw: [8]u8 = undefined;
    std.mem.writeInt(u64, &raw, value, .little);
    assert(std.mem.readInt(u64, &raw, .little) == value);
    hasher.update(&raw);
}

fn finish(hasher: *c.Blake) c.Hash {
    comptime assert(c.Blake.digest_length == @sizeOf(c.Hash));
    assert(hasher.buf_len <= c.Blake.block_length);
    var hash: c.Hash = undefined;
    hasher.final(&hash);
    return hash;
}
