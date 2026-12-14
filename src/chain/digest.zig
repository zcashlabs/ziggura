//! ZIP 244 and ZIP 229. Keep the effecting and authorizing bytes separate.
//! The very same component hashes are inputs to the signature hash.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("transaction.zig");
const Hash = c.Hash;
const digest = c.digest;

pub const Ids = struct {
    txid: Hash,
    auth: Hash,
};

pub const Components = struct {
    header: Hash,
    prevouts: Hash,
    sequences: Hash,
    outputs: Hash,
    transparent: Hash,
    sapling: Hash,
    orchard: Hash,
    ironwood: Hash,
    auth: Hash,

    pub fn txid(self: *const Components, t: *const tx.Tx) Hash {
        assert(t.version == 5 or t.version == 6);
        assert(t.header.len == 20);
        return self.with_transparent(t, self.transparent);
    }

    pub fn with_transparent(self: *const Components, t: *const tx.Tx, transparent: Hash) Hash {
        assert(t.version == 5 or t.version == 6);
        var h = c.hash_init(personal("ZcashTxHash_", t.branch));
        h.update(&self.header);
        h.update(&transparent);
        h.update(&self.sapling);
        h.update(&self.orchard);
        if (t.version == 6) h.update(&self.ironwood);
        const expected: u128 = if (t.version == 6) 160 else 128;
        assert(h.t + h.buf_len == expected);
        return finish(&h);
    }
};

pub fn personal(prefix: *const [12]u8, branch: u32) [16]u8 {
    var bytes: [16]u8 = undefined;
    @memcpy(bytes[0..12], prefix);
    std.mem.writeInt(u32, bytes[12..16], branch, .little);
    assert(std.mem.eql(u8, bytes[0..12], prefix));
    assert(std.mem.readInt(u32, bytes[12..16], .little) == branch);
    return bytes;
}

pub fn finish(h: *c.Blake) Hash {
    var hash: Hash = undefined;
    comptime assert(c.Blake.digest_length == @sizeOf(Hash));
    assert(h.buf_len <= c.Blake.block_length);
    h.final(&hash);
    return hash;
}

pub fn ids(t: *const tx.Tx) Ids {
    assert(t.version >= 1);
    assert(t.version <= 6);
    if (t.version <= 4) return .{ .txid = c.sha256d(t.raw), .auth = @splat(0xff) };
    const hashes = components(t);
    return .{ .txid = hashes.txid(t), .auth = hashes.auth };
}

pub fn components(t: *const tx.Tx) Components {
    const v6 = t.version == 6;
    assert(t.version == 5 or v6);
    assert(t.header.len == 20);
    var prevouts = c.hash_init("ZTxIdPrevoutHash".*);
    var sequences = c.hash_init("ZTxIdSequencHash".*);
    var scripts = c.hash_init("ZTxAuthTransHash".*);
    var reader = c.Reader.init(t.inputs) catch unreachable;
    for (0..t.input_count) |_| {
        // Views come from the checked transaction and never outlive it.
        const input = tx.Input.read(&reader) catch unreachable;
        prevouts.update(input.raw[0..36]);
        sequences.update(input.raw[input.raw.len - 4 ..]);
        scripts.update(input.raw[36 .. input.raw.len - 4]);
    }
    assert(reader.left() == 0);
    const prev = finish(&prevouts);
    const seq = finish(&sequences);
    const outputs = digest("ZTxIdOutputsHash", .{t.outputs});
    const transparent = if (t.input_count + t.output_count > 0)
        digest("ZTxIdTranspaHash", .{ &prev, &seq, &outputs })
    else
        digest("ZTxIdTranspaHash", .{});
    const sapling = sapling_hash(&t.sapling, v6);
    const orchard = action_hash(&t.orchard, v6, false);
    const ironwood = if (v6) action_hash(&t.ironwood, true, true) else c.zero;
    var auth = c.hash_init(personal("ZTxAuthHash_", t.branch));
    auth.update(&finish(&scripts));
    auth.update(&authorization(if (v6) "ZTxAuthSapliH_v6" else "ZTxAuthSapliHash", t.sapling, v6));
    auth.update(&authorization(if (v6) "ZTxAuthOrchaH_v6" else "ZTxAuthOrchaHash", t.orchard, v6));
    if (v6) auth.update(&authorization("ZTxAuthIrnwdH_v6", t.ironwood, true));
    return .{
        .header = digest("ZTxIdHeadersHash", .{t.header}),
        .prevouts = prev,
        .sequences = seq,
        .outputs = outputs,
        .transparent = transparent,
        .sapling = sapling,
        .orchard = orchard,
        .ironwood = ironwood,
        .auth = finish(&auth),
    };
}

fn authorization(name: *const [16]u8, bundle: anytype, v6: bool) Hash {
    assert(bundle.anchor.len == 0 or bundle.anchor.len == 32);
    assert(bundle.auth.len <= c.max_block);
    return digest(name, .{ bundle.auth, if (v6) bundle.anchor else "" });
}

fn balance_bytes(value: i64) [8]u8 {
    assert(value <= c.max_money);
    assert(value >= -c.max_money);
    var result: [8]u8 = undefined;
    std.mem.writeInt(i64, &result, value, .little);
    return result;
}

fn sapling_hash(s: *const tx.Sapling, v6: bool) Hash {
    assert(s.spends.len == 96 * s.spend_count);
    assert(s.outputs.len == 756 * s.output_count);
    if (s.spend_count + s.output_count == 0) return digest("ZTxIdSaplingHash", .{});
    var spends = c.hash_init("ZTxIdSSpendsHash".*);
    if (s.spend_count > 0) {
        var compact = c.hash_init("ZTxIdSSpendCHash".*);
        var rest = c.hash_init(if (v6) "ZTxIdSSpendNH_v6".* else "ZTxIdSSpendNHash".*);
        for (0..s.spend_count) |i| {
            const spend = s.spends[i * 96 ..][0..96];
            compact.update(spend[32..64]);
            rest.update(spend[0..32]);
            if (!v6) rest.update(s.anchor);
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
        for (0..s.output_count) |i| {
            const output = s.outputs[i * 756 ..][0..756];
            compact.update(output[32..148]);
            memo.update(output[148..660]);
            rest.update(output[0..32]);
            rest.update(output[660..]);
        }
        outputs.update(&finish(&compact));
        outputs.update(&finish(&memo));
        outputs.update(&finish(&rest));
    }
    return digest("ZTxIdSaplingHash", .{
        &finish(&spends), &finish(&outputs), &balance_bytes(s.balance),
    });
}

fn action_hash(a: *const tx.Actions, v6: bool, ironwood: bool) Hash {
    assert(!ironwood or v6);
    assert(a.items.len == a.count * 820);
    const name = if (ironwood)
        "ZTxIdIronwd_H_v6"
    else if (v6)
        "ZTxIdOrchardH_v6"
    else
        "ZTxIdOrchardHash";
    if (a.count == 0) return digest(name, .{});
    var compact = c.hash_init(if (ironwood) "ZTxIdIrnActCH_v6".* else "ZTxIdOrcActCHash".*);
    var memo = c.hash_init(if (ironwood) "ZTxIdIrnActMH_v6".* else "ZTxIdOrcActMHash".*);
    var rest = c.hash_init(if (ironwood) "ZTxIdIrnActNH_v6".* else "ZTxIdOrcActNHash".*);
    for (0..a.count) |i| {
        const action = a.items[i * 820 ..][0..820];
        compact.update(action[32..64]);
        compact.update(action[96..212]);
        memo.update(action[212..724]);
        rest.update(action[0..32]);
        rest.update(action[64..96]);
        rest.update(action[724..]);
    }
    return digest(name, .{
        &finish(&compact), &finish(&memo),            &finish(&rest),
        &[_]u8{a.flags},   &balance_bytes(a.balance), if (v6) "" else a.anchor,
    });
}

test "mainnet coinbases bind transaction and authorization separately" {
    const block = @embedFile("../testdata/mainnet/main-3543406.bin");
    try std.testing.expectEqual(1, block[1487]);
    var bytes = block[1488..].*;
    const t = try tx.Tx.decode(&bytes);
    const before = ids(&t);
    try std.testing.expectEqual(block[36..68].*, before.txid);
    const auth = "bf27901ee9464985cd07c7207ac93089eb731f4ac8e7958560840d698d1d6a15";
    try std.testing.expectEqual(try c.parse_hash(auth), before.auth);
    const offset = @intFromPtr(t.inputs.ptr) - @intFromPtr(&bytes) + 37;
    bytes[offset] ^= 1;
    const after = ids(&try tx.Tx.decode(&bytes));
    try std.testing.expectEqual(before.txid, after.txid);
    try std.testing.expect(!std.mem.eql(u8, &before.auth, &after.auth));
}
