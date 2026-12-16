//! ZIP 248 / ZIP 273 registered v7 bundle decoders and zero-copy transaction View.
//! Registered payloads are decoded into typed descriptors; unknown bundles stay opaque.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const env = @import("envelope.zig");

const Error = env.Error;
const BundleId = env.BundleId;
const Envelope = env.Envelope;

pub const OutPoint = struct {
    hash: c.Hash,
    index: u32,

    pub fn is_null(self: *const OutPoint) bool {
        comptime assert(@sizeOf(c.Hash) == 32);
        comptime assert(@sizeOf(u32) == 4);
        return self.index == 0xffff_ffff and std.mem.eql(u8, &self.hash, &c.zero);
    }
};

pub const LegacyInput = struct {
    prev: OutPoint,
    sequence: u32,
    raw: []const u8,
};

pub const LegacyOutput = struct {
    value: i64,
    script: []const u8,
    raw: []const u8,
};

pub const PqOutput = struct {
    value: u64,
    format: u8,
    scheme: u8,
    commitment: c.Hash,
    raw: []const u8,
};

pub const SighashSlice = struct {
    raw: []const u8,
    body: []const u8,
    variant: u8,
    is_v0: bool,
};

pub const InputAuth = struct {
    sighash: SighashSlice,
    script_sig: []const u8,
    raw: []const u8,
};

pub const Deltas = struct {
    transparent: i64 = 0,
    coinbase: i64 = 0,
    sapling: i64 = 0,
    orchard: i64 = 0,
    ironwood: i64 = 0,
    fee: i64 = 0,
    nsm: i64 = 0,
    present_mask: u8 = 0,
    opaque_count: u32 = 0,
    has_out_of_range: bool = false,

    pub fn sum(self: *const Deltas) i128 {
        assert(self.present_mask <= 0x7f);
        comptime assert(@bitSizeOf(i128) == 128);
        return @as(i128, self.transparent) +
            @as(i128, self.coinbase) +
            @as(i128, self.sapling) +
            @as(i128, self.orchard) +
            @as(i128, self.ironwood) +
            @as(i128, self.fee) +
            @as(i128, self.nsm);
    }
};

pub const Transparent = struct {
    present: bool = false,
    auth_present: bool = false,
    input_count: u32 = 0,
    inputs: []const u8 = &.{},
    output_count: u32 = 0,
    outputs: []const u8 = &.{},
    output_value: u64 = 0,
    output_value_overflow: bool = false,
    pq_input_count: u32 = 0,
    pq_inputs: []const u8 = &.{},
    pq_output_count: u32 = 0,
    pq_outputs: []const u8 = &.{},
    pq_output_value: u64 = 0,
    pq_output_overflow: bool = false,
    pq_effects_raw: []const u8 = &.{},
    has_lock_time: bool = false,
    lock_time: u32 = 0,
    effects_raw: []const u8 = &.{},
    auth_raw: []const u8 = &.{},
    legacy_auth_raw: []const u8 = &.{},
    pq_auth_raw: []const u8 = &.{},
    max_pq_script_len: u32 = 0,
    has_non_v0_sighash: bool = false,

    pub fn has_inputs(self: *const Transparent) bool {
        assert(self.inputs.len == self.input_count * 40);
        assert(self.pq_inputs.len == self.pq_input_count * 40);
        return self.input_count > 0 or self.pq_input_count > 0;
    }

    pub fn legacy_input(self: *const Transparent, index: u32) LegacyInput {
        assert(index < self.input_count);
        assert(self.inputs.len == self.input_count * 40);
        const raw = self.inputs[index * 40 ..][0..40];
        return .{
            .prev = .{
                .hash = raw[0..32].*,
                .index = std.mem.readInt(u32, raw[32..36], .little),
            },
            .sequence = std.mem.readInt(u32, raw[36..40], .little),
            .raw = raw,
        };
    }

    pub fn pq_input(self: *const Transparent, index: u32) LegacyInput {
        assert(index < self.pq_input_count);
        assert(self.pq_inputs.len == self.pq_input_count * 40);
        const raw = self.pq_inputs[index * 40 ..][0..40];
        return .{
            .prev = .{
                .hash = raw[0..32].*,
                .index = std.mem.readInt(u32, raw[32..36], .little),
            },
            .sequence = std.mem.readInt(u32, raw[36..40], .little),
            .raw = raw,
        };
    }

    pub fn pq_output(self: *const Transparent, index: u32) PqOutput {
        assert(index < self.pq_output_count);
        assert(self.pq_outputs.len == self.pq_output_count * 42);
        const raw = self.pq_outputs[index * 42 ..][0..42];
        return .{
            .value = std.mem.readInt(u64, raw[0..8], .little),
            .format = raw[8],
            .scheme = raw[9],
            .commitment = raw[10..42].*,
            .raw = raw,
        };
    }
};

pub const Coinbase = struct {
    present: bool = false,
    raw: []const u8 = &.{},
    block_height: u32 = 0,
    block_subsidy: u64 = 0,
    lockbox_count: u32 = 0,
    lockbox_raw: []const u8 = &.{},
    lockbox_total: u64 = 0,
    data: []const u8 = &.{},
    signal_count: u32 = 0,
    signals: []const u8 = &.{},
    has_poll_digest: bool = false,
    poll_digest: [16]u8 = @splat(0),
    fields_valid: bool = true,
    has_unassigned_lockbox: bool = false,
};

pub const Sapling = struct {
    present: bool = false,
    auth_present: bool = false,
    spend_count: u32 = 0,
    spends: []const u8 = &.{},
    output_count: u32 = 0,
    outputs: []const u8 = &.{},
    anchor: []const u8 = &.{},
    spend_proofs: []const u8 = &.{},
    spend_auth_sigs: []const u8 = &.{},
    output_proofs: []const u8 = &.{},
    binding_sig: []const u8 = &.{},
    auth_raw: []const u8 = &.{},
    has_non_v0_sighash: bool = false,
};

pub const Delivery = struct {
    len: u32,
    bytes: []const u8,

    pub fn entry(self: Delivery, index: usize) []const u8 {
        assert(self.len > 0 and self.len <= env.max_delivery_len);
        assert(index < self.bytes.len / self.len);
        return self.bytes[index * self.len ..][0..self.len];
    }
};

pub const Actions = struct {
    delivery: ?Delivery = null,
    present: bool = false,
    auth_present: bool = false,
    count: u32 = 0,
    items: []const u8 = &.{},
    flags: u8 = 0,
    anchor: []const u8 = &.{},
    proof: []const u8 = &.{},
    sigs_raw: []const u8 = &.{},
    auth_raw: []const u8 = &.{},
    has_non_v0_sighash: bool = false,
};

pub const View = struct {
    raw: []const u8 = &.{},
    header: []const u8 = &.{},
    version: u32 = env.tx_version,
    branch: u32 = 0,
    lock_time: u32 = 0,
    has_lock_time: bool = false,
    expiry: u32 = 0,
    fee: i64 = 0,
    deltas: Deltas = .{},
    envelope: Envelope = .{},
    transparent: Transparent = .{},
    coinbase: Coinbase = .{},
    sapling: Sapling = .{},
    orchard: Actions = .{},
    ironwood: Actions = .{},
    opaque_effect_count: u32 = 0,
    opaque_auth_count: u32 = 0,
    unexpected_map_count: u32 = 0,

    pub fn is_coinbase(self: *const View) bool {
        assert(self.version == env.tx_version);
        assert(self.header.len == env.header_len);
        return self.envelope.is_coinbase();
    }

    pub fn has_opaque_bundles(self: *const View) bool {
        assert(self.version == env.tx_version);
        assert(self.header.len == env.header_len);
        return self.deltas.opaque_count > 0 or
            self.opaque_effect_count > 0 or
            self.opaque_auth_count > 0;
    }

    pub fn has_non_v0_sighash(self: *const View) bool {
        assert(self.version == env.tx_version);
        assert(self.header.len == env.header_len);
        return self.transparent.has_non_v0_sighash or
            self.sapling.has_non_v0_sighash or
            self.orchard.has_non_v0_sighash or
            self.ironwood.has_non_v0_sighash;
    }
};

pub fn decode(bytes: []const u8) Error!View {
    if (bytes.len > c.max_block) return error.Limit;
    var reader = try c.Reader.init(bytes);
    const view = try read(&reader);
    if (reader.left() != 0) return error.TrailingData;
    assert(view.raw.len == bytes.len);
    assert(view.version == env.tx_version);
    return view;
}

pub fn read(r: *c.Reader) Error!View {
    const start = r.pos;
    errdefer r.pos = start;
    const envelope = try env.read_envelope(r);
    var view: View = .{
        .raw = envelope.raw,
        .header = envelope.header,
        .version = envelope.version,
        .branch = envelope.branch,
        .expiry = envelope.expiry,
        .envelope = envelope,
    };
    populate_deltas(&view);
    try populate_effects(&view);
    try populate_auths(&view);
    assert(view.raw.len <= c.max_block);
    assert(view.fee == view.deltas.fee);
    return view;
}

pub fn read_sighash_info(r: *c.Reader) Error!SighashSlice {
    const start = r.pos;
    errdefer r.pos = start;
    const body = try r.vector(1);
    if (body.len == 0) return error.SighashInfo;
    const raw = r.span(start);
    const variant = body[0];
    const is_v0 = body.len == 1 and variant == env.sighash_variant_0;
    assert(raw.len >= 2);
    assert(raw.len == c.compact_len(body.len) + body.len);
    return .{
        .raw = raw,
        .body = body,
        .variant = variant,
        .is_v0 = is_v0,
    };
}

pub fn read_legacy_output(r: *c.Reader) Error!LegacyOutput {
    const start = r.pos;
    errdefer r.pos = start;
    const value = try r.int(i64);
    if (value < 0 or value > c.max_money) return error.Money;
    const script = try r.vector(1);
    const raw = r.span(start);
    assert(raw.len >= 9);
    assert(raw.len == 8 + c.compact_len(script.len) + script.len);
    return .{ .value = value, .script = script, .raw = raw };
}

pub fn read_input_auth(r: *c.Reader) Error!InputAuth {
    const start = r.pos;
    errdefer r.pos = start;
    const sighash = try read_sighash_info(r);
    const script_sig = try r.vector(1);
    const raw = r.span(start);
    assert(raw.len >= 3);
    assert(raw.len == sighash.raw.len + c.compact_len(script_sig.len) + script_sig.len);
    return .{ .sighash = sighash, .script_sig = script_sig, .raw = raw };
}

fn populate_deltas(view: *View) void {
    var iter = view.envelope.delta_iter();
    for (0..view.envelope.delta_count) |_| {
        const entry = iter.next().?;
        if (!entry.bundle.is_registered()) {
            view.deltas.opaque_count += 1;
            continue;
        }
        if (entry.value < -c.max_money or entry.value > c.max_money) {
            view.deltas.has_out_of_range = true;
        }
        const shift: u3 = @intCast(entry.bundle.bundle_type);
        view.deltas.present_mask |= (@as(u8, 1) << shift);
        switch (entry.bundle.bundle_type) {
            env.bundle_transparent => view.deltas.transparent = entry.value,
            env.bundle_coinbase => view.deltas.coinbase = entry.value,
            env.bundle_sapling => view.deltas.sapling = entry.value,
            env.bundle_orchard => view.deltas.orchard = entry.value,
            env.bundle_ironwood => view.deltas.ironwood = entry.value,
            env.bundle_fee => view.deltas.fee = entry.value,
            env.bundle_nsm => view.deltas.nsm = entry.value,
            else => unreachable,
        }
    }
    view.fee = view.deltas.fee;
    assert(iter.remaining == 0);
    assert(view.deltas.present_mask <= 0x7f);
}

fn populate_effects(view: *View) Error!void {
    var iter = view.envelope.effect_iter();
    for (0..view.envelope.effect_count) |_| {
        const entry = iter.next().?;
        if (entry.bundle.eql(BundleId.transparent)) {
            view.transparent = try read_transparent_effects(entry.data);
            view.has_lock_time = view.transparent.has_lock_time;
            view.lock_time = view.transparent.lock_time;
        } else if (entry.bundle.eql(BundleId.coinbase)) {
            view.coinbase = try read_coinbase_effects(entry.data);
        } else if (entry.bundle.eql(BundleId.sapling)) {
            view.sapling = try read_sapling_effects(entry.data);
        } else if (entry.bundle.eql(BundleId.orchard)) {
            view.orchard = try read_actions_effects(entry.data, false);
        } else if (entry.bundle.eql(.ironwood) or entry.bundle.eql(.delivery)) {
            view.ironwood = try read_actions_effects(entry.data, entry.bundle.eql(.delivery));
        } else {
            view.opaque_effect_count += 1;
            if (entry.bundle.is_registered()) view.unexpected_map_count += 1;
        }
    }
    assert(iter.remaining == 0);
    assert(view.opaque_effect_count <= view.envelope.effect_count);
}

fn populate_auths(view: *View) Error!void {
    var iter = view.envelope.auth_iter();
    for (0..view.envelope.auth_count) |_| {
        const entry = iter.next().?;
        if (entry.bundle.eql(BundleId.transparent)) {
            assert(view.transparent.present);
            try read_transparent_auth(&view.transparent, entry.data);
        } else if (entry.bundle.eql(BundleId.sapling)) {
            assert(view.sapling.present);
            try read_sapling_auth(&view.sapling, entry.data);
        } else if (entry.bundle.eql(BundleId.orchard)) {
            assert(view.orchard.present);
            try read_actions_auth(&view.orchard, entry.data);
        } else if (entry.bundle.eql(.ironwood) or entry.bundle.eql(.delivery)) {
            assert(view.ironwood.present);
            try read_actions_auth(&view.ironwood, entry.data);
        } else {
            view.opaque_auth_count += 1;
            if (entry.bundle.is_registered()) view.unexpected_map_count += 1;
        }
    }
    assert(iter.remaining == 0);
    assert(view.opaque_auth_count <= view.envelope.auth_count);
}

fn read_input_list(r: *c.Reader) Error!struct { count: u32, raw: []const u8 } {
    const start = r.pos;
    errdefer r.pos = start;
    const count_raw = try r.compact();
    if (count_raw > env.max_input_count) return error.InputLimit;
    if (count_raw > r.left() / 40) return error.Truncated;
    const count: u32 = @intCast(count_raw);
    const raw = try r.take(count * 40);
    assert(count <= env.max_input_count);
    assert(raw.len == count * 40);
    return .{ .count = count, .raw = raw };
}

fn read_transparent_effects(payload: []const u8) Error!Transparent {
    var sub = try c.Reader.init(payload);
    var out: Transparent = .{ .present = true, .effects_raw = payload };
    const legacy_in = try read_input_list(&sub);
    out.input_count = legacy_in.count;
    out.inputs = legacy_in.raw;
    out.output_count = try sub.count(9);
    const outs_start = sub.pos;
    for (0..out.output_count) |_| {
        const item = try read_legacy_output(&sub);
        const added = @addWithOverflow(out.output_value, @as(u64, @intCast(item.value)));
        out.output_value = added[0];
        if (added[1] != 0) out.output_value_overflow = true;
    }
    out.outputs = sub.span(outs_start);
    try read_pq_effects(&sub, &out);
    const total = out.input_count + out.output_count + out.pq_input_count + out.pq_output_count;
    if (total == 0) return error.EmptyBundle;
    if (out.input_count + out.pq_input_count > 0) {
        out.has_lock_time = true;
        out.lock_time = try sub.int(u32);
    }
    if (sub.left() != 0) return error.PayloadLength;
    assert(out.pq_effects_raw.len >= 2);
    assert(out.has_lock_time == out.has_inputs());
    return out;
}

fn read_pq_effects(sub: *c.Reader, out: *Transparent) Error!void {
    const pq_start = sub.pos;
    const pq_in = try read_input_list(sub);
    out.pq_input_count = pq_in.count;
    out.pq_inputs = pq_in.raw;
    out.pq_output_count = try sub.count(42);
    const pq_outs_start = sub.pos;
    const money_max: u64 = @intCast(c.max_money);
    for (0..out.pq_output_count) |_| {
        const value = try sub.int(u64);
        if (value > money_max) return error.Money;
        const format = try sub.int(u8);
        const scheme = try sub.int(u8);
        if (format != env.pq_format_0 or scheme != env.pq_scheme_bonsai) {
            return error.PqParameters;
        }
        _ = try sub.fixed(32);
        const added = @addWithOverflow(out.pq_output_value, value);
        out.pq_output_value = added[0];
        if (added[1] != 0) out.pq_output_overflow = true;
    }
    out.pq_outputs = sub.span(pq_outs_start);
    out.pq_effects_raw = sub.span(pq_start);
    assert(out.pq_outputs.len == out.pq_output_count * 42);
    assert(out.pq_effects_raw.len >= 2);
}

fn read_transparent_auth(out: *Transparent, payload: []const u8) Error!void {
    assert(out.present);
    var sub = try c.Reader.init(payload);
    const legacy_start = sub.pos;
    for (0..out.input_count) |_| {
        const item = try read_input_auth(&sub);
        if (!item.sighash.is_v0) out.has_non_v0_sighash = true;
    }
    out.legacy_auth_raw = sub.span(legacy_start);
    const pq_start = sub.pos;
    for (0..out.pq_input_count) |_| {
        const item = try read_input_auth(&sub);
        if (!item.sighash.is_v0) out.has_non_v0_sighash = true;
        const script_len: u32 = @intCast(item.script_sig.len);
        if (script_len > out.max_pq_script_len) out.max_pq_script_len = script_len;
    }
    out.pq_auth_raw = sub.span(pq_start);
    if (sub.left() != 0) return error.PayloadLength;
    out.auth_present = true;
    out.auth_raw = payload;
    assert(out.legacy_auth_raw.len + out.pq_auth_raw.len == payload.len);
}

fn read_coinbase_effects(payload: []const u8) Error!Coinbase {
    var sub = try c.Reader.init(payload);
    var cb: Coinbase = .{ .present = true, .raw = payload };
    cb.block_height = try sub.int(u32);
    cb.block_subsidy = try sub.int(u64);
    const money_max: u64 = @intCast(c.max_money);
    if (cb.block_height == 0 or cb.block_subsidy > money_max) cb.fields_valid = false;
    try read_coinbase_lockboxes(&sub, &cb, money_max);
    cb.data = try sub.vector(1);
    if (cb.data.len > env.max_coinbase_data) cb.fields_valid = false;
    cb.signal_count = try sub.count(2);
    cb.signals = try sub.take(cb.signal_count * 2);
    check_coinbase_signals(&cb);
    if (cb.signal_count > 0) {
        cb.has_poll_digest = true;
        cb.poll_digest = (try sub.fixed(16)).*;
    }
    if (sub.left() != 0) return error.PayloadLength;
    assert(cb.signals.len == cb.signal_count * 2);
    assert(cb.has_poll_digest == (cb.signal_count > 0));
    return cb;
}

fn read_coinbase_lockboxes(sub: *c.Reader, cb: *Coinbase, money_max: u64) Error!void {
    cb.lockbox_count = try sub.count(9);
    const start = sub.pos;
    var prev_id: u32 = 0;
    for (0..cb.lockbox_count) |index| {
        const id_raw = try sub.compact();
        if (id_raw > env.max_bundle_id) return error.IdRange;
        const id: u32 = @intCast(id_raw);
        const value = try sub.int(u64);
        if (index > 0 and id <= prev_id) cb.fields_valid = false;
        prev_id = id;
        if (id > env.lockbox_fdldf) cb.has_unassigned_lockbox = true;
        if (value == 0 or value > money_max) cb.fields_valid = false;
        const added = @addWithOverflow(cb.lockbox_total, value);
        cb.lockbox_total = added[0];
        if (added[1] != 0 or cb.lockbox_total > cb.block_subsidy) cb.fields_valid = false;
    }
    cb.lockbox_raw = sub.span(start);
    assert(cb.lockbox_raw.len >= cb.lockbox_count * 9);
    assert((cb.lockbox_count == 0) == (cb.lockbox_raw.len == 0));
}

fn check_coinbase_signals(cb: *Coinbase) void {
    assert(cb.signals.len == cb.signal_count * 2);
    var prev_code: u8 = 0;
    for (0..cb.signal_count) |index| {
        const code = cb.signals[index * 2];
        if (index > 0 and code <= prev_code) cb.fields_valid = false;
        prev_code = code;
    }
    assert(cb.present);
}

fn read_sapling_effects(payload: []const u8) Error!Sapling {
    var sub = try c.Reader.init(payload);
    const spends = try sub.vector(96);
    const outputs = try sub.vector(756);
    const spend_count: u32 = @intCast(@divExact(spends.len, 96));
    const output_count: u32 = @intCast(@divExact(outputs.len, 756));
    if (spend_count + output_count == 0) return error.EmptyBundle;
    if (sub.left() != 0) return error.PayloadLength;
    assert(spends.len == spend_count * 96);
    assert(outputs.len == output_count * 756);
    return .{
        .present = true,
        .spend_count = spend_count,
        .spends = spends,
        .output_count = output_count,
        .outputs = outputs,
    };
}

fn read_sapling_auth(out: *Sapling, payload: []const u8) Error!void {
    assert(out.present);
    var sub = try c.Reader.init(payload);
    if (out.spend_count > 0) out.anchor = try sub.take(32);
    out.spend_proofs = try sub.take(out.spend_count * 192);
    const sigs_start = sub.pos;
    for (0..out.spend_count) |_| {
        const si = try read_sighash_info(&sub);
        if (!si.is_v0) out.has_non_v0_sighash = true;
        _ = try sub.fixed(64);
    }
    out.spend_auth_sigs = sub.span(sigs_start);
    out.output_proofs = try sub.take(out.output_count * 192);
    const bind_start = sub.pos;
    const bind_si = try read_sighash_info(&sub);
    if (!bind_si.is_v0) out.has_non_v0_sighash = true;
    _ = try sub.fixed(64);
    out.binding_sig = sub.span(bind_start);
    if (sub.left() != 0) return error.PayloadLength;
    out.auth_present = true;
    out.auth_raw = payload;
    assert(out.anchor.len == (if (out.spend_count > 0) @as(usize, 32) else 0));
    assert(out.binding_sig.len >= 66);
}

fn read_actions_effects(payload: []const u8, has_delivery: bool) Error!Actions {
    var sub = try c.Reader.init(payload);
    const items = try sub.vector(820);
    const count: u32 = @intCast(@divExact(items.len, 820));
    if (count == 0) return error.EmptyBundle;
    const flags = try sub.int(u8);
    var delivery: ?Delivery = null;
    if (has_delivery) {
        const size = try sub.compact();
        if (size == 0 or size > env.max_delivery_len) return error.DeliveryLength;
        const len: u32 = @intCast(size);
        const total = std.math.mul(u32, count, len) catch return error.PayloadLength;
        delivery = .{ .len = len, .bytes = try sub.take(total) };
    }
    if (sub.left() != 0) return error.PayloadLength;
    assert(count > 0);
    assert(items.len == count * 820);
    return .{
        .present = true,
        .count = count,
        .items = items,
        .delivery = delivery,
        .flags = flags,
    };
}

fn read_actions_auth(out: *Actions, payload: []const u8) Error!void {
    assert(out.present);
    assert(out.count > 0);
    var sub = try c.Reader.init(payload);
    out.anchor = try sub.take(32);
    out.proof = try sub.vector(1);
    const sigs_start = sub.pos;
    for (0..out.count + 1) |_| {
        const si = try read_sighash_info(&sub);
        if (!si.is_v0 and si.variant == 0 and out.delivery != null) return error.SighashInfo;
        if (!si.is_v0) out.has_non_v0_sighash = true;
        _ = try sub.fixed(64);
    }
    out.sigs_raw = sub.span(sigs_start);
    if (sub.left() != 0) return error.PayloadLength;
    out.auth_present = true;
    out.auth_raw = payload;
    assert(out.anchor.len == 32);
    assert(out.sigs_raw.len >= (out.count + 1) * 66);
}
