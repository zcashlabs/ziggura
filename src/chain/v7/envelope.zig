//! ZIP 248 / ZIP 280 v7 transaction envelope decoder and registry metadata.
//! Purely structural and bundle-agnostic: parses header and ordered maps without heap allocation.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;

pub const tx_version: u32 = 7;
pub const header_word: u32 = 0x8000_0007;
pub const version_group_id: u32 = 0x8787_a320;
pub const nu8_branch_id: u32 = 0x42e1_3092;
// Draft values restricted to the modern regtest schedule.
pub const nu9_branch_id: u32 = 0x3d9f_4c21;
pub const max_delivery_len: u32 = 2048;
pub const nu8_mainnet_activation: u32 = 3_685_000;
pub const nu8_testnet_activation: u32 = 4_726_000;
pub const header_len: u32 = 16;

pub const max_bundle_id: u32 = 0x0200_0000;
pub const max_input_count: u32 = 65_536;
pub const max_expiry_height: u32 = 499_999_999;
pub const max_coinbase_data: u32 = 94;
pub const max_pq_input_script: u32 = 170 * 1024;
pub const max_block_inputs: u32 = c.max_block / 40;

pub const pq_format_0: u8 = 0;
pub const pq_scheme_bonsai: u8 = 1;
pub const sighash_variant_0: u8 = 0;
pub const orchard_flag_mask: u8 = 0x03;
pub const ironwood_flag_mask: u8 = 0x07;
pub const halo2_proof_base: u32 = 2720;
pub const halo2_proof_per_action: u32 = 2272;

pub const bundle_transparent: u32 = 0;
pub const bundle_coinbase: u32 = 1;
pub const bundle_sapling: u32 = 2;
pub const bundle_orchard: u32 = 3;
pub const bundle_ironwood: u32 = 4;
pub const bundle_fee: u32 = 5;
pub const bundle_nsm: u32 = 6;

pub const lockbox_deferred: u32 = 0;
pub const lockbox_fdldf: u32 = 1;

comptime {
    assert(header_word == (0x8000_0000 | tx_version));
    assert(version_group_id != 0xd884_b698);
    assert(nu8_branch_id != 0);
    assert(header_len == 16);
    assert(max_input_count == (1 << 16));
    assert(max_block_inputs <= std.math.maxInt(u16));
    assert(max_pq_input_script == 174_080);
    assert(orchard_flag_mask == 3);
    assert(ironwood_flag_mask == 7);
}

pub const Error = c.Error || error{
    Version,
    Group,
    Branch,
    Money,
    Flags,
    TrailingData,
    ZeroDelta,
    IdRange,
    UnorderedMap,
    InconsistentVariant,
    AuthWithoutEffect,
    EmptyBundle,
    InputLimit,
    PqParameters,
    SighashInfo,
    MissingAuth,
    UnexpectedAuth,
    UnexpectedBundleMap,
    PayloadLength,
    DeliveryLength,
    CoinbaseField,
    UnregisteredBundle,
    MissingDigest,
    DeltaWithoutBundle,
    CoinbaseRule,
    Expiry,
    Locked,
    NullPrevout,
    DuplicatePrevout,
    BadBalance,
    NoInputs,
    NoOutputs,
    Unbalanced,
    ProofLength,
    PqInputScriptSize,
    IndexOutOfRange,
    SpentOutputMismatch,
    UnsupportedHashType,
};

pub const Ids = struct {
    txid: c.Hash,
    auth: c.Hash,
};

pub const BundleId = struct {
    bundle_type: u32,
    variant: u32,

    pub const transparent: BundleId = .{ .bundle_type = bundle_transparent, .variant = 0 };
    pub const coinbase: BundleId = .{ .bundle_type = bundle_coinbase, .variant = 0 };
    pub const sapling: BundleId = .{ .bundle_type = bundle_sapling, .variant = 0 };
    pub const orchard: BundleId = .{ .bundle_type = bundle_orchard, .variant = 0 };
    pub const ironwood: BundleId = .{ .bundle_type = bundle_ironwood, .variant = 0 };
    pub const delivery: BundleId = .{ .bundle_type = bundle_ironwood, .variant = 2 };
    pub const fee: BundleId = .{ .bundle_type = bundle_fee, .variant = 0 };
    pub const nsm: BundleId = .{ .bundle_type = bundle_nsm, .variant = 0 };

    pub fn eql(self: BundleId, other: BundleId) bool {
        assert(self.bundle_type <= max_bundle_id);
        assert(other.bundle_type <= max_bundle_id);
        return self.bundle_type == other.bundle_type and self.variant == other.variant;
    }

    pub fn is_registered(self: BundleId) bool {
        assert(self.bundle_type <= max_bundle_id);
        assert(self.variant <= max_bundle_id);
        return self.eql(delivery) or (self.variant == 0 and self.bundle_type <= bundle_nsm);
    }

    pub fn permits_delta(self: BundleId) bool {
        assert(self.bundle_type <= max_bundle_id);
        assert(self.variant <= max_bundle_id);
        return self.is_registered();
    }

    pub fn permits_effect(self: BundleId) bool {
        assert(self.bundle_type <= max_bundle_id);
        assert(self.variant <= max_bundle_id);
        return self.is_registered() and self.bundle_type <= bundle_ironwood;
    }

    pub fn permits_auth(self: BundleId) bool {
        assert(self.bundle_type <= max_bundle_id);
        assert(self.variant <= max_bundle_id);
        if (!self.is_registered()) return false;
        return switch (self.bundle_type) {
            bundle_transparent, bundle_sapling, bundle_orchard, bundle_ironwood => true,
            else => false,
        };
    }
};

pub const DeltaEntry = struct {
    bundle: BundleId,
    value: i64,
    raw: []const u8,
};

pub const BundleEntry = struct {
    bundle: BundleId,
    data: []const u8,
    raw: []const u8,
};

pub const DeltaIter = struct {
    reader: c.Reader,
    remaining: u32,

    pub fn init(raw: []const u8, count: u32) DeltaIter {
        assert(raw.len <= c.max_block);
        assert(count <= c.max_block / 10);
        return .{
            .reader = c.Reader.init(raw) catch unreachable,
            .remaining = count,
        };
    }

    pub fn next(self: *DeltaIter) ?DeltaEntry {
        if (self.remaining == 0) {
            assert(self.reader.left() == 0);
            return null;
        }
        const start = self.reader.pos;
        const bundle = read_bundle_id(&self.reader) catch unreachable;
        const value = self.reader.int(i64) catch unreachable;
        assert(value != 0);
        self.remaining -= 1;
        return .{
            .bundle = bundle,
            .value = value,
            .raw = self.reader.span(start),
        };
    }
};

pub const BundleIter = struct {
    reader: c.Reader,
    remaining: u32,

    pub fn init(raw: []const u8, count: u32) BundleIter {
        assert(raw.len <= c.max_block);
        assert(count <= c.max_block / 3);
        return .{
            .reader = c.Reader.init(raw) catch unreachable,
            .remaining = count,
        };
    }

    pub fn next(self: *BundleIter) ?BundleEntry {
        if (self.remaining == 0) {
            assert(self.reader.left() == 0);
            return null;
        }
        const start = self.reader.pos;
        const bundle = read_bundle_id(&self.reader) catch unreachable;
        const data = self.reader.vector(1) catch unreachable;
        assert(self.reader.pos > start);
        self.remaining -= 1;
        return .{
            .bundle = bundle,
            .data = data,
            .raw = self.reader.span(start),
        };
    }
};

pub const Envelope = struct {
    raw: []const u8 = &.{},
    header: []const u8 = &.{},
    version: u32 = tx_version,
    branch: u32 = 0,
    expiry: u32 = 0,
    deltas_raw: []const u8 = &.{},
    delta_count: u32 = 0,
    effects_raw: []const u8 = &.{},
    effect_count: u32 = 0,
    auths_raw: []const u8 = &.{},
    auth_count: u32 = 0,
    has_coinbase_type: bool = false,

    pub fn is_coinbase(self: *const Envelope) bool {
        assert(self.header.len == header_len);
        assert(self.version == tx_version);
        return self.has_coinbase_type;
    }

    pub fn delta_iter(self: *const Envelope) DeltaIter {
        assert(self.header.len == header_len);
        assert(self.deltas_raw.len <= self.raw.len);
        return DeltaIter.init(self.deltas_raw, self.delta_count);
    }

    pub fn effect_iter(self: *const Envelope) BundleIter {
        assert(self.header.len == header_len);
        assert(self.effects_raw.len <= self.raw.len);
        return BundleIter.init(self.effects_raw, self.effect_count);
    }

    pub fn auth_iter(self: *const Envelope) BundleIter {
        assert(self.header.len == header_len);
        assert(self.auths_raw.len <= self.raw.len);
        return BundleIter.init(self.auths_raw, self.auth_count);
    }

    pub fn find_delta(self: *const Envelope, bundle_type: u32) ?DeltaEntry {
        assert(bundle_type <= max_bundle_id);
        var iter = self.delta_iter();
        for (0..self.delta_count) |_| {
            const entry = iter.next().?;
            if (entry.bundle.bundle_type == bundle_type) return entry;
            if (entry.bundle.bundle_type > bundle_type) return null;
        }
        assert(iter.remaining == 0);
        return null;
    }

    pub fn find_effect(self: *const Envelope, bundle_type: u32) ?BundleEntry {
        assert(bundle_type <= max_bundle_id);
        var iter = self.effect_iter();
        for (0..self.effect_count) |_| {
            const entry = iter.next().?;
            if (entry.bundle.bundle_type == bundle_type) return entry;
            if (entry.bundle.bundle_type > bundle_type) return null;
        }
        assert(iter.remaining == 0);
        return null;
    }

    pub fn find_auth(self: *const Envelope, bundle_type: u32) ?BundleEntry {
        assert(bundle_type <= max_bundle_id);
        var iter = self.auth_iter();
        for (0..self.auth_count) |_| {
            const entry = iter.next().?;
            if (entry.bundle.bundle_type == bundle_type) return entry;
            if (entry.bundle.bundle_type > bundle_type) return null;
        }
        assert(iter.remaining == 0);
        return null;
    }
};

pub fn read_bundle_id(r: *c.Reader) Error!BundleId {
    const start = r.pos;
    errdefer r.pos = start;
    const bundle_type = try r.compact();
    if (bundle_type > max_bundle_id) return error.IdRange;
    const variant = try r.compact();
    if (variant > max_bundle_id) return error.IdRange;
    assert(r.pos >= start + 2);
    assert(bundle_type <= max_bundle_id);
    assert(variant <= max_bundle_id);
    return .{
        .bundle_type = @intCast(bundle_type),
        .variant = @intCast(variant),
    };
}

pub fn decode_envelope(bytes: []const u8) Error!Envelope {
    if (bytes.len > c.max_block) return error.Limit;
    var reader = try c.Reader.init(bytes);
    const envelope = try read_envelope(&reader);
    if (reader.left() != 0) return error.TrailingData;
    assert(envelope.raw.len == bytes.len);
    assert(envelope.version == tx_version);
    return envelope;
}

pub fn read_envelope(r: *c.Reader) Error!Envelope {
    const start = r.pos;
    errdefer r.pos = start;
    const encoded = try r.int(u32);
    if (encoded != header_word) return error.Version;
    const group = try r.int(u32);
    if (group != version_group_id) return error.Group;
    const branch = try r.int(u32);
    if (branch == 0) return error.Branch;
    const expiry = try r.int(u32);
    const header = r.span(start);
    assert(header.len == header_len);

    const deltas = try scan_deltas_map(r);
    const effects = try scan_bundle_map(r, true);
    const auths = try scan_bundle_map(r, false);
    const raw = r.span(start);
    if (raw.len > c.max_block) return error.Limit;
    try check_map_alignment(deltas, effects, auths);

    assert(raw.len >= header_len + 3);
    assert(branch != 0);
    return .{
        .raw = raw,
        .header = header,
        .version = tx_version,
        .branch = branch,
        .expiry = expiry,
        .deltas_raw = deltas.raw,
        .delta_count = deltas.count,
        .effects_raw = effects.raw,
        .effect_count = effects.count,
        .auths_raw = auths.raw,
        .auth_count = auths.count,
        .has_coinbase_type = effects.has_coinbase,
    };
}

const MapSpan = struct {
    raw: []const u8,
    count: u32,
    has_coinbase: bool = false,
};

fn scan_deltas_map(r: *c.Reader) Error!MapSpan {
    const count = try r.count(10);
    const entries_start = r.pos;
    var prev_type: u32 = 0;
    for (0..count) |index| {
        const bundle = try read_bundle_id(r);
        if (index > 0 and bundle.bundle_type <= prev_type) return error.UnorderedMap;
        prev_type = bundle.bundle_type;
        const value = try r.int(i64);
        if (value == 0) return error.ZeroDelta;
    }
    const raw = r.span(entries_start);
    assert(raw.len >= count * 10);
    assert((count == 0) == (raw.len == 0));
    return .{ .raw = raw, .count = count };
}

fn scan_bundle_map(r: *c.Reader, track_coinbase: bool) Error!MapSpan {
    const count = try r.count(3);
    const entries_start = r.pos;
    var prev_type: u32 = 0;
    var has_coinbase = false;
    for (0..count) |index| {
        const bundle = try read_bundle_id(r);
        if (index > 0 and bundle.bundle_type <= prev_type) return error.UnorderedMap;
        prev_type = bundle.bundle_type;
        if (track_coinbase and bundle.bundle_type == bundle_coinbase) has_coinbase = true;
        _ = try r.vector(1);
    }
    const raw = r.span(entries_start);
    assert(raw.len >= count * 3);
    assert((count == 0) == (raw.len == 0));
    return .{ .raw = raw, .count = count, .has_coinbase = has_coinbase };
}

// Merge-walk the three strictly ascending maps in O(D + E + A) time and O(1) space.
fn check_map_alignment(deltas: MapSpan, effects: MapSpan, auths: MapSpan) Error!void {
    var d_iter = DeltaIter.init(deltas.raw, deltas.count);
    var e_iter = BundleIter.init(effects.raw, effects.count);
    var a_iter = BundleIter.init(auths.raw, auths.count);
    var d_cur = d_iter.next();
    var e_cur = e_iter.next();
    var a_cur = a_iter.next();
    const bound = deltas.count + effects.count + auths.count;
    for (0..bound) |_| {
        const min_type = next_bundle_type(d_cur, e_cur, a_cur) orelse break;
        try check_type_consistency(min_type, d_cur, e_cur, a_cur);
        if (d_cur) |d| {
            if (d.bundle.bundle_type == min_type) d_cur = d_iter.next();
        }
        if (e_cur) |e| {
            if (e.bundle.bundle_type == min_type) e_cur = e_iter.next();
        }
        if (a_cur) |a| {
            if (a.bundle.bundle_type == min_type) a_cur = a_iter.next();
        }
    }
    assert(d_cur == null);
    assert(e_cur == null);
    assert(a_cur == null);
    assert(d_iter.remaining == 0);
    assert(e_iter.remaining == 0);
    assert(a_iter.remaining == 0);
}

fn next_bundle_type(d: ?DeltaEntry, e: ?BundleEntry, a: ?BundleEntry) ?u32 {
    var result: ?u32 = null;
    if (d) |entry| result = entry.bundle.bundle_type;
    if (e) |entry| {
        const btype = entry.bundle.bundle_type;
        result = if (result) |cur| @min(cur, btype) else btype;
    }
    if (a) |entry| {
        const btype = entry.bundle.bundle_type;
        result = if (result) |cur| @min(cur, btype) else btype;
    }
    if (result) |value| assert(value <= max_bundle_id);
    if (result == null) {
        assert(d == null);
        assert(e == null);
        assert(a == null);
    }
    return result;
}

// Check variant consistency across all maps carrying `min_type` before AuthWithoutEffect.
fn check_type_consistency(
    min_type: u32,
    d_cur: ?DeltaEntry,
    e_cur: ?BundleEntry,
    a_cur: ?BundleEntry,
) Error!void {
    assert(min_type <= max_bundle_id);
    var expected_variant: ?u32 = null;
    var has_effect = false;
    var has_auth = false;
    if (d_cur) |d| {
        if (d.bundle.bundle_type == min_type) expected_variant = d.bundle.variant;
    }
    if (e_cur) |e| {
        if (e.bundle.bundle_type == min_type) {
            has_effect = true;
            if (expected_variant) |v| {
                if (e.bundle.variant != v) return error.InconsistentVariant;
            } else {
                expected_variant = e.bundle.variant;
            }
        }
    }
    if (a_cur) |a| {
        if (a.bundle.bundle_type == min_type) {
            has_auth = true;
            if (expected_variant) |v| {
                if (a.bundle.variant != v) return error.InconsistentVariant;
            }
        }
    }
    assert(expected_variant != null or has_auth);
    if (has_auth and !has_effect) return error.AuthWithoutEffect;
}
