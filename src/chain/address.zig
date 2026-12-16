//! Canonical Zcash transparent address identities, shared script classification,
//! Base58Check encoding/decoding (`t1`/`t3`/`tm`/`t2`), and ZIP 316 Revision 2
//! post-quantum (`tu`/`tutest`/`turegtest`) Bech32m + F4Jumble lookup codecs.
//!
//! Single source of truth imported by `rpc/coins.zig`, `storage/transparent`,
//! and `rpc/addresses.zig` so `gettxout` and transparent indexing never disagree.
//!
//! Provenance and licensing:
//! - Zcash transparent Base58Check prefixes (`0x1cb8`, `0x1cbd`, `0x1d25`, `0x1cba`):
//!   Zcash Protocol Specification §5.6.1.1 (CC-BY-SA-4.0 / MIT).
//! - ZIP 316 Revision 2 `tu` PQ lookup strings (Bech32m BIP 350, F4Jumble, typecode 0x04,
//!   16-byte HRP padding, metadata rules): ZIP 316 and `zcash_address` (`pq_lookup.rs`,
//!   `f4jumble.rs`, MIT OR Apache-2.0).
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const rules = @import("rules.zig");

const Blake2b512 = std.crypto.hash.blake2.Blake2b512;

pub const Error = error{
    InvalidAddress,
    InvalidEncoding,
    WrongNetwork,
    MixedCase,
    InvalidPadding,
    TooLong,
    NotPqPrefix,
    NotSinglePqReceiver,
    BufferTooSmall,
};

pub const AddrKind = enum(u8) {
    p2pkh = 1,
    p2sh = 2,
    pq = 3,
};

/// Compact 21-byte legacy transparent key (`kind` = `.p2pkh` or `.p2sh` + 20-byte hash).
pub const LegacyKey = extern struct {
    kind: u8,
    hash: [20]u8,

    pub fn eql(self: LegacyKey, other: LegacyKey) bool {
        assert(self.kind == @intFromEnum(AddrKind.p2pkh) or
            self.kind == @intFromEnum(AddrKind.p2sh));
        assert(other.kind == @intFromEnum(AddrKind.p2pkh) or
            other.kind == @intFromEnum(AddrKind.p2sh));
        return self.kind == other.kind and std.mem.eql(u8, &self.hash, &other.hash);
    }

    pub fn order(self: LegacyKey, other: LegacyKey) std.math.Order {
        assert(self.kind <= @intFromEnum(AddrKind.p2sh));
        assert(other.kind <= @intFromEnum(AddrKind.p2sh));
        if (self.kind != other.kind) return std.math.order(self.kind, other.kind);
        return std.mem.order(u8, &self.hash, &other.hash);
    }
};

/// Canonical 35-byte NU8 ZIP 273 post-quantum transparent key (`kind` = `.pq` + 34-byte lock).
pub const PqKey = extern struct {
    kind: u8,
    format: u8,
    scheme: u8,
    commitment: [32]u8,

    pub fn eql(self: PqKey, other: PqKey) bool {
        assert(self.kind == @intFromEnum(AddrKind.pq));
        assert(other.kind == @intFromEnum(AddrKind.pq));
        return self.format == other.format and
            self.scheme == other.scheme and
            std.mem.eql(u8, &self.commitment, &other.commitment);
    }

    pub fn order(self: PqKey, other: PqKey) std.math.Order {
        assert(self.kind == @intFromEnum(AddrKind.pq));
        assert(other.kind == @intFromEnum(AddrKind.pq));
        if (self.format != other.format) return std.math.order(self.format, other.format);
        if (self.scheme != other.scheme) return std.math.order(self.scheme, other.scheme);
        return std.mem.order(u8, &self.commitment, &other.commitment);
    }
};

/// Unified fixed-width 35-byte canonical address key for legacy P2PKH/P2SH and ZIP 273 PQ.
/// Legacy keys zero-pad `payload[20..34]`; PQ keys store `format || scheme || commitment[32]`.
pub const AddrKey = extern struct {
    kind: u8,
    payload: [34]u8,

    pub fn from_p2pkh(hash160: [20]u8) AddrKey {
        var out: AddrKey = .{ .kind = @intFromEnum(AddrKind.p2pkh), .payload = @splat(0) };
        @memcpy(out.payload[0..20], &hash160);
        assert(out.kind == @intFromEnum(AddrKind.p2pkh));
        assert(out.payload[33] == 0);
        return out;
    }

    pub fn from_p2sh(hash160: [20]u8) AddrKey {
        var out: AddrKey = .{ .kind = @intFromEnum(AddrKind.p2sh), .payload = @splat(0) };
        @memcpy(out.payload[0..20], &hash160);
        assert(out.kind == @intFromEnum(AddrKind.p2sh));
        assert(out.payload[33] == 0);
        return out;
    }

    pub fn from_legacy(key: LegacyKey) AddrKey {
        assert(key.kind == @intFromEnum(AddrKind.p2pkh) or
            key.kind == @intFromEnum(AddrKind.p2sh));
        var out: AddrKey = .{ .kind = key.kind, .payload = @splat(0) };
        @memcpy(out.payload[0..20], &key.hash);
        assert(out.kind == key.kind);
        return out;
    }

    pub fn from_pq(format: u8, scheme: u8, commitment: [32]u8) AddrKey {
        var out: AddrKey = .{ .kind = @intFromEnum(AddrKind.pq), .payload = undefined };
        out.payload[0] = format;
        out.payload[1] = scheme;
        @memcpy(out.payload[2..34], &commitment);
        assert(out.kind == @intFromEnum(AddrKind.pq));
        assert(out.payload[0] == format);
        return out;
    }

    pub fn from_pq_lock(lock: [34]u8) AddrKey {
        const out: AddrKey = .{ .kind = @intFromEnum(AddrKind.pq), .payload = lock };
        assert(out.kind == @intFromEnum(AddrKind.pq));
        assert(out.payload[0] == lock[0]);
        return out;
    }

    pub fn is_pq(self: AddrKey) bool {
        assert(self.is_valid());
        const pq = self.kind == @intFromEnum(AddrKind.pq);
        assert(pq == (self.kind == 3));
        return pq;
    }

    pub fn is_valid(self: AddrKey) bool {
        const k = self.kind;
        if (k == @intFromEnum(AddrKind.pq)) {
            assert(self.payload.len == 34);
            return true;
        }
        if (k != @intFromEnum(AddrKind.p2pkh) and k != @intFromEnum(AddrKind.p2sh)) return false;
        assert(self.payload.len == 34);
        return std.mem.allEqual(u8, self.payload[20..34], 0);
    }

    pub fn to_legacy(self: AddrKey) LegacyKey {
        assert(self.kind == @intFromEnum(AddrKind.p2pkh) or
            self.kind == @intFromEnum(AddrKind.p2sh));
        assert(std.mem.allEqual(u8, self.payload[20..34], 0));
        return .{ .kind = self.kind, .hash = self.payload[0..20].* };
    }

    pub fn to_pq(self: AddrKey) PqKey {
        assert(self.kind == @intFromEnum(AddrKind.pq));
        assert(self.payload.len == 34);
        return .{
            .kind = self.kind,
            .format = self.payload[0],
            .scheme = self.payload[1],
            .commitment = self.payload[2..34].*,
        };
    }

    pub fn eql(self: AddrKey, other: AddrKey) bool {
        assert(self.is_valid());
        assert(other.is_valid());
        return self.kind == other.kind and std.mem.eql(u8, &self.payload, &other.payload);
    }

    pub fn order(self: AddrKey, other: AddrKey) std.math.Order {
        assert(self.is_valid());
        assert(other.is_valid());
        if (self.kind != other.kind) return std.math.order(self.kind, other.kind);
        return std.mem.order(u8, &self.payload, &other.payload);
    }

    pub fn hash(self: *const AddrKey, salt: u64) u64 {
        assert(self.is_valid());
        comptime assert(@sizeOf(AddrKey) == 35);
        return std.hash.Wyhash.hash(salt ^ addr_hash_domain, std.mem.asBytes(self));
    }
};

pub const max_base58_addr_bytes: u32 = 40;
pub const max_pq_lookup_bytes: u32 = 256;
pub const max_formatted_addr_bytes: u32 = 128;

const addr_hash_domain: u64 = 0x7a69_6761_6464_7231; // "zigaddr1"
const mainnet_p2pkh_prefix = [2]u8{ 0x1c, 0xb8 };
const mainnet_p2sh_prefix = [2]u8{ 0x1c, 0xbd };
const testnet_p2pkh_prefix = [2]u8{ 0x1d, 0x25 };
const testnet_p2sh_prefix = [2]u8{ 0x1c, 0xba };

const b58_alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const bech32_charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const bech32m_const: u32 = 0x2bc8_30a3;
const f4_padding_len: usize = 16;
const f4_min_len: usize = 38;
const f4_max_decoded: usize = 160;
const pq_format_0_typecode: u32 = 0x04;
const pq_receiver_bytes: usize = 33;
const meta_typecode_min: u32 = 0xc0;
const meta_must_understand_min: u32 = 0xe0;
const meta_expiry_height: u32 = 0xe0;
const meta_expiry_time: u32 = 0xe1;
const meta_typecode_max: u32 = 0xfc;
const max_compact_typecode: u32 = 0x0200_0000;

const op_dup: u8 = 0x76;
const op_hash160: u8 = 0xa9;
const op_equal: u8 = 0x87;
const op_equalverify: u8 = 0x88;
const op_checksig: u8 = 0xac;

comptime {
    assert(@sizeOf(LegacyKey) == 21 and @alignOf(LegacyKey) == 1);
    assert(@sizeOf(PqKey) == 35 and @alignOf(PqKey) == 1);
    assert(@sizeOf(AddrKey) == 35 and @alignOf(AddrKey) == 1);
    assert(b58_alphabet.len == 58);
    assert(bech32_charset.len == 32);
    assert(max_pq_lookup_bytes == 256);
    assert(max_formatted_addr_bytes >= 98);
    assert(f4_padding_len == 16 and f4_min_len == 38);
}

/// Classifies a legacy transparent `scriptPubKey` into its canonical `AddrKey` if and only
/// if it is exact standard P2PKH (25 B) or P2SH (23 B). All other scripts return `null`.
pub fn classify_legacy_script(script: []const u8) ?AddrKey {
    assert(script.len <= c.max_block);
    if (script.len == 25 and
        script[0] == op_dup and
        script[1] == op_hash160 and
        script[2] == 0x14 and
        script[23] == op_equalverify and
        script[24] == op_checksig)
    {
        const key = AddrKey.from_p2pkh(script[3..23].*);
        assert(key.kind == @intFromEnum(AddrKind.p2pkh));
        return key;
    }
    if (script.len == 23 and
        script[0] == op_hash160 and
        script[1] == 0x14 and
        script[22] == op_equal)
    {
        const key = AddrKey.from_p2sh(script[2..22].*);
        assert(key.kind == @intFromEnum(AddrKind.p2sh));
        return key;
    }
    assert(script.len != 23 or script[0] != op_hash160 or script[1] != 0x14 or
        script[22] != op_equal);
    return null;
}

/// Returns true iff `script` begins with `OP_RETURN` (provably unspendable).
pub fn is_provably_unspendable(script: []const u8) bool {
    assert(script.len <= c.max_block);
    const result = script.len > 0 and script[0] == 0x6a;
    assert(!result or script.len >= 1);
    return result;
}

/// Parses a Zcash transparent address (legacy Base58Check `t1`/`t3`/`tm`/`t2` or ZIP 316 R2
/// `tu`/`tutest`/`turegtest` PQ lookup string) strictly validated for `network`.
pub fn parse_address(text: []const u8, network: rules.Network) Error!AddrKey {
    if (text.len == 0) return error.InvalidAddress;
    if (has_pq_prefix(text)) {
        const key = try decode_pq(text, network);
        assert(key.is_pq());
        return key;
    }
    const key = try decode_base58(text, network);
    assert(key.is_valid() and !key.is_pq());
    return key;
}

/// Formats any canonical `AddrKey` (legacy Base58Check or ZIP 316 R2 `tu` PQ) into `dst`.
pub fn format_address(key: AddrKey, network: rules.Network, dst: []u8) Error![]const u8 {
    assert(key.is_valid());
    if (key.is_pq()) {
        const pq = key.to_pq();
        if (pq.format != 0) return error.InvalidEncoding;
        const out = try encode_pq(network, pq.scheme, pq.commitment, dst);
        assert(out.len >= 90 and out.len <= dst.len);
        return out;
    }
    if (dst.len < max_base58_addr_bytes) return error.BufferTooSmall;
    var tmp: [max_base58_addr_bytes]u8 = undefined;
    const legacy = key.to_legacy();
    const kind: AddrKind = if (legacy.kind == @intFromEnum(AddrKind.p2pkh)) .p2pkh else .p2sh;
    const encoded = encode_base58(network, kind, legacy.hash, &tmp);
    @memcpy(dst[0..encoded.len], encoded);
    assert(encoded.len >= 34 and encoded.len <= 36);
    return dst[0..encoded.len];
}

// =============================================================================
// Zcash Transparent Base58Check (`t1`/`t3`/`tm`/`t2`)
// =============================================================================

pub fn encode_base58(
    network: rules.Network,
    kind: AddrKind,
    hash160: [20]u8,
    out: *[max_base58_addr_bytes]u8,
) []const u8 {
    assert(kind == .p2pkh or kind == .p2sh);
    const prefix = if (kind == .p2pkh)
        (if (network == .mainnet) mainnet_p2pkh_prefix else testnet_p2pkh_prefix)
    else
        (if (network == .mainnet) mainnet_p2sh_prefix else testnet_p2sh_prefix);

    var payload: [26]u8 = undefined;
    payload[0] = prefix[0];
    payload[1] = prefix[1];
    @memcpy(payload[2..22], &hash160);
    const checksum = c.sha256d(payload[0..22]);
    @memcpy(payload[22..26], checksum[0..4]);

    var digits: [max_base58_addr_bytes]u8 = @splat(0);
    var digits_len: usize = 0;
    for (payload) |byte| {
        var carry: u32 = byte;
        var j: usize = 0;
        while (j < digits_len or carry != 0) : (j += 1) {
            assert(j < digits.len);
            const acc: u32 = @as(u32, digits[j]) * 256 + carry;
            digits[j] = @intCast(acc % 58);
            carry = acc / 58;
        }
        if (j > digits_len) digits_len = j;
    }

    var written: usize = 0;
    for (payload) |byte| {
        if (byte != 0) break;
        out[written] = '1';
        written += 1;
    }
    var k = digits_len;
    while (k > 0) {
        k -= 1;
        out[written] = b58_alphabet[digits[k]];
        written += 1;
    }
    assert(written >= 34 and written <= 36);
    return out[0..written];
}

pub fn decode_base58(text: []const u8, network: rules.Network) Error!AddrKey {
    if (text.len < 34 or text.len > 36) return error.InvalidAddress;
    var raw: [26]u8 = @splat(0);
    for (text) |ch| {
        const val = base58_value(ch) orelse return error.InvalidAddress;
        var carry: u32 = val;
        var j: usize = raw.len;
        while (j > 0) {
            j -= 1;
            const acc: u32 = @as(u32, raw[j]) * 58 + carry;
            raw[j] = @intCast(acc & 0xff);
            carry = acc >> 8;
        }
        if (carry != 0) return error.InvalidAddress;
    }
    // Verify leading '1' count matches leading zero bytes (Zcash prefixes are non-zero).
    var leading_ones: usize = 0;
    for (text) |ch| {
        if (ch != '1') break;
        leading_ones += 1;
    }
    if (leading_ones != 0 or raw[0] == 0) return error.InvalidAddress;

    const checksum = c.sha256d(raw[0..22]);
    if (!std.mem.eql(u8, raw[22..26], checksum[0..4])) return error.InvalidEncoding;
    const prefix = raw[0..2].*;
    const key = try classify_base58_prefix(prefix, raw[2..22].*, network);
    assert(key.is_valid());
    assert(!key.is_pq());
    return key;
}

fn classify_base58_prefix(
    prefix: [2]u8,
    hash160: [20]u8,
    network: rules.Network,
) Error!AddrKey {
    const is_main = network == .mainnet;
    if (std.mem.eql(u8, &prefix, &mainnet_p2pkh_prefix)) {
        if (!is_main) return error.WrongNetwork;
        const out = AddrKey.from_p2pkh(hash160);
        assert(out.kind == @intFromEnum(AddrKind.p2pkh));
        return out;
    }
    if (std.mem.eql(u8, &prefix, &mainnet_p2sh_prefix)) {
        if (!is_main) return error.WrongNetwork;
        const out = AddrKey.from_p2sh(hash160);
        assert(out.kind == @intFromEnum(AddrKind.p2sh));
        return out;
    }
    if (std.mem.eql(u8, &prefix, &testnet_p2pkh_prefix)) {
        if (is_main) return error.WrongNetwork;
        const out = AddrKey.from_p2pkh(hash160);
        assert(out.kind == @intFromEnum(AddrKind.p2pkh));
        return out;
    }
    if (std.mem.eql(u8, &prefix, &testnet_p2sh_prefix)) {
        if (is_main) return error.WrongNetwork;
        const out = AddrKey.from_p2sh(hash160);
        assert(out.kind == @intFromEnum(AddrKind.p2sh));
        return out;
    }
    assert(prefix[0] != 0 or prefix[1] != 0);
    return error.InvalidAddress;
}

fn base58_value(ch: u8) ?u8 {
    comptime assert(b58_alphabet.len == 58);
    if (ch < '1' or ch > 'z') return null;
    for (b58_alphabet, 0..) |c_item, i| {
        if (c_item == ch) {
            assert(i < 58);
            return @intCast(i);
        }
    }
    return null;
}

// =============================================================================
// ZIP 316 Revision 2 `tu` Post-Quantum Address Codec (Bech32m + F4Jumble + TLV)
// =============================================================================

pub fn has_pq_prefix(text: []const u8) bool {
    const sep = std.mem.lastIndexOfScalar(u8, text, '1') orelse return false;
    const hrp = text[0..sep];
    assert(sep < text.len);
    assert(hrp.len == sep);
    return ascii_eql_ignore_case(hrp, "tu") or
        ascii_eql_ignore_case(hrp, "tutest") or
        ascii_eql_ignore_case(hrp, "turegtest");
}

fn pq_hrp_for(network: rules.Network) []const u8 {
    const hrp: []const u8 = switch (network) {
        .mainnet => "tu",
        .testnet => "tutest",
        .regtest => "turegtest",
    };
    assert(hrp.len >= 2 and hrp.len <= f4_padding_len);
    assert(hrp[0] == 't' and hrp[1] == 'u');
    return hrp;
}

fn network_from_pq_hrp(hrp: []const u8) ?rules.Network {
    assert(hrp.len <= f4_padding_len);
    assert(hrp.len > 0);
    if (std.mem.eql(u8, hrp, "tu")) return .mainnet;
    if (std.mem.eql(u8, hrp, "tutest")) return .testnet;
    if (std.mem.eql(u8, hrp, "turegtest")) return .regtest;
    return null;
}

/// Encodes a canonical lowercase ZIP 316 R2 `tu` PQ lookup string (format 0) into `dst`.
pub fn encode_pq(
    network: rules.Network,
    scheme: u8,
    commitment: [32]u8,
    dst: []u8,
) Error![]const u8 {
    const hrp = pq_hrp_for(network);
    // Raw TLV: 0x04 | 0x21 (33) | scheme | commitment[32] (35 bytes) + 16-byte HRP padding = 51 B.
    var raw: [2 + pq_receiver_bytes + f4_padding_len]u8 = @splat(0);
    raw[0] = @intCast(pq_format_0_typecode);
    raw[1] = @intCast(pq_receiver_bytes);
    raw[2] = scheme;
    @memcpy(raw[3..35], &commitment);
    @memcpy(raw[35..][0..hrp.len], hrp);
    f4jumble_forward(&raw);

    var data5: [128]u8 = undefined;
    const data5_len = convert_8_to_5(&raw, &data5);
    const out = try bech32m_encode(hrp, data5[0..data5_len], dst);
    assert(out.len >= 91 and out.len <= 98);
    assert(out[hrp.len] == '1');
    return out;
}

/// Decodes and validates a ZIP 316 R2 `tu` PQ lookup string strictly for `network`.
pub fn decode_pq(text: []const u8, network: rules.Network) Error!AddrKey {
    if (text.len > max_pq_lookup_bytes) return error.TooLong;
    if (!has_pq_prefix(text)) return error.NotPqPrefix;

    var hrp_buf: [f4_padding_len]u8 = undefined;
    var data5_buf: [max_pq_lookup_bytes]u8 = undefined;
    const decoded_b32 = try bech32m_decode(text, &hrp_buf, &data5_buf);
    const found_net = network_from_pq_hrp(decoded_b32.hrp) orelse return error.NotPqPrefix;
    if (found_net != network) return error.WrongNetwork;

    var raw_buf: [f4_max_decoded]u8 = undefined;
    const raw_len = try convert_5_to_8(decoded_b32.data5, &raw_buf);
    if (raw_len < f4_min_len) return error.InvalidEncoding;

    const raw = raw_buf[0..raw_len];
    f4jumble_inverse(raw);
    const body_len = raw_len - f4_padding_len;
    const pad = raw[body_len..raw_len];
    if (!verify_hrp_padding(decoded_b32.hrp, pad)) return error.InvalidEncoding;

    const key = try parse_pq_lookup_tlv(raw[0..body_len]);
    assert(key.is_pq());
    assert(key.payload[0] == 0);
    return key;
}

fn verify_hrp_padding(hrp: []const u8, pad: []const u8) bool {
    assert(hrp.len <= f4_padding_len);
    assert(pad.len == f4_padding_len);
    if (!std.mem.eql(u8, pad[0..hrp.len], hrp)) return false;
    return std.mem.allEqual(u8, pad[hrp.len..], 0);
}

fn parse_pq_lookup_tlv(body: []const u8) Error!AddrKey {
    var r = c.Reader.init(body) catch return error.InvalidEncoding;
    var prev_tc: ?u32 = null;
    var data_count: u32 = 0;
    var pq_receiver: ?[pq_receiver_bytes]u8 = null;

    var items: u32 = 0;
    while (r.left() > 0) : (items += 1) {
        if (items >= 64) return error.InvalidEncoding;
        const tc_u64 = r.compact() catch return error.InvalidEncoding;
        if (tc_u64 > max_compact_typecode) return error.InvalidEncoding;
        const tc: u32 = @intCast(tc_u64);
        if (prev_tc) |p| {
            if (tc <= p) return error.InvalidEncoding;
        }
        prev_tc = tc;
        const len_u64 = r.compact() catch return error.InvalidEncoding;
        if (len_u64 > r.left()) return error.InvalidEncoding;
        const payload = r.take(@intCast(len_u64)) catch return error.InvalidEncoding;

        if (tc >= meta_typecode_min and tc <= meta_typecode_max) {
            try validate_metadata_item(tc, payload);
        } else {
            data_count += 1;
            if (tc == pq_format_0_typecode) {
                if (payload.len != pq_receiver_bytes) return error.InvalidEncoding;
                pq_receiver = payload[0..pq_receiver_bytes].*;
            }
        }
    }
    if (data_count != 1) return error.NotSinglePqReceiver;
    const recv = pq_receiver orelse return error.NotSinglePqReceiver;
    const key = AddrKey.from_pq(0, recv[0], recv[1..33].*);
    assert(key.is_pq());
    assert(r.left() == 0);
    return key;
}

fn validate_metadata_item(tc: u32, payload: []const u8) Error!void {
    assert(tc >= meta_typecode_min and tc <= meta_typecode_max);
    assert(payload.len <= f4_max_decoded);
    if (tc == meta_expiry_height) {
        if (payload.len != 4) return error.InvalidEncoding;
        return;
    }
    if (tc == meta_expiry_time) {
        if (payload.len != 8) return error.InvalidEncoding;
        return;
    }
    if (tc >= meta_must_understand_min) return error.InvalidEncoding;
}

// =============================================================================
// F4Jumble (ZIP 316 §4.2, in-place, zero heap)
// =============================================================================

fn f4jumble_forward(msg: []u8) void {
    assert(msg.len >= f4_min_len and msg.len <= f4_max_decoded);
    const left_len = @min(@as(usize, 64), msg.len / 2);
    assert(left_len >= 19 and left_len <= 64);
    const left = msg[0..left_len];
    const right = msg[left_len..];
    f4_g_round(0, left, right);
    f4_h_round(0, left, right);
    f4_g_round(1, left, right);
    f4_h_round(1, left, right);
}

fn f4jumble_inverse(msg: []u8) void {
    assert(msg.len >= f4_min_len and msg.len <= f4_max_decoded);
    const left_len = @min(@as(usize, 64), msg.len / 2);
    assert(left_len >= 19 and left_len <= 64);
    const left = msg[0..left_len];
    const right = msg[left_len..];
    f4_h_round(1, left, right);
    f4_g_round(1, left, right);
    f4_h_round(0, left, right);
    f4_g_round(0, left, right);
}

fn f4_h_round(round: u8, left: []u8, right: []const u8) void {
    assert(round <= 1);
    assert(left.len >= 19 and left.len <= 64);
    var personal: [16]u8 = "UA_F4Jumble_H\x00\x00\x00".*;
    personal[13] = round;
    var hasher = Blake2b512.init(.{
        .context = personal,
        .expected_out_bits = left.len * 8,
    });
    hasher.update(right);
    var digest: [64]u8 = undefined;
    hasher.final(&digest);
    for (left, digest[0..left.len]) |*dst, src| dst.* ^= src;
}

fn f4_g_round(round: u8, left: []const u8, right: []u8) void {
    assert(round <= 1);
    assert(right.len > 0 and right.len <= f4_max_decoded);
    var offset: usize = 0;
    var block_idx: u16 = 0;
    while (offset < right.len) : (block_idx += 1) {
        var personal: [16]u8 = "UA_F4Jumble_G\x00\x00\x00".*;
        personal[13] = round;
        std.mem.writeInt(u16, personal[14..16], block_idx, .little);
        var hasher = Blake2b512.init(.{ .context = personal });
        hasher.update(left);
        var digest: [64]u8 = undefined;
        hasher.final(&digest);
        const take = @min(@as(usize, 64), right.len - offset);
        for (right[offset..][0..take], digest[0..take]) |*dst, src| dst.* ^= src;
        offset += take;
    }
}

// =============================================================================
// Bech32m (BIP 350, bounded, zero heap)
// =============================================================================

const DecodedBech32 = struct {
    hrp: []const u8,
    data5: []const u8,
};

fn bech32m_polymod_step(chk: u32, v: u8) u32 {
    comptime assert(bech32m_const == 0x2bc8_30a3);
    assert(v < 32);
    const b = chk >> 25;
    var out = ((chk & 0x01ff_ffff) << 5) ^ v;
    if ((b & 1) != 0) out ^= 0x3b6a_57b2;
    if ((b & 2) != 0) out ^= 0x2650_8e6d;
    if ((b & 4) != 0) out ^= 0x1ea1_19fa;
    if ((b & 8) != 0) out ^= 0x3d42_33dd;
    if ((b & 16) != 0) out ^= 0x2a14_62b3;
    return out;
}

fn bech32m_hrp_expand(hrp: []const u8) u32 {
    assert(hrp.len > 0 and hrp.len <= f4_padding_len);
    var chk: u32 = 1;
    for (hrp) |ch| chk = bech32m_polymod_step(chk, ch >> 5);
    chk = bech32m_polymod_step(chk, 0);
    for (hrp) |ch| chk = bech32m_polymod_step(chk, ch & 31);
    assert(chk != 0 or hrp.len > 0);
    return chk;
}

fn bech32m_encode(hrp: []const u8, data5: []const u8, dst: []u8) Error![]const u8 {
    assert(hrp.len > 0 and hrp.len <= f4_padding_len);
    const total = hrp.len + 1 + data5.len + 6;
    if (total > dst.len) return error.BufferTooSmall;
    var chk = bech32m_hrp_expand(hrp);
    @memcpy(dst[0..hrp.len], hrp);
    dst[hrp.len] = '1';
    var pos: usize = hrp.len + 1;
    for (data5) |v| {
        assert(v < 32);
        chk = bech32m_polymod_step(chk, v);
        dst[pos] = bech32_charset[v];
        pos += 1;
    }
    for (0..6) |_| chk = bech32m_polymod_step(chk, 0);
    chk ^= bech32m_const;
    for (0..6) |i| {
        const shift: u5 = @intCast(5 * (5 - i));
        dst[pos] = bech32_charset[(chk >> shift) & 31];
        pos += 1;
    }
    assert(pos == total);
    return dst[0..pos];
}

fn bech32m_decode(
    text: []const u8,
    hrp_buf: *[f4_padding_len]u8,
    data5_buf: *[max_pq_lookup_bytes]u8,
) Error!DecodedBech32 {
    if (text.len < 8 or text.len > max_pq_lookup_bytes) return error.InvalidEncoding;
    var has_lower = false;
    var has_upper = false;
    for (text) |ch| {
        if (ch < 33 or ch > 126) return error.InvalidEncoding;
        if (ch >= 'a' and ch <= 'z') has_lower = true;
        if (ch >= 'A' and ch <= 'Z') has_upper = true;
    }
    if (has_lower and has_upper) return error.MixedCase;

    const sep = std.mem.lastIndexOfScalar(u8, text, '1') orelse return error.InvalidEncoding;
    if (sep == 0 or sep > f4_padding_len or text.len - sep - 1 < 6) return error.InvalidEncoding;
    for (text[0..sep], 0..) |ch, i| hrp_buf[i] = std.ascii.toLower(ch);
    const hrp = hrp_buf[0..sep];

    var chk = bech32m_hrp_expand(hrp);
    const payload = text[sep + 1 ..];
    for (payload, 0..) |ch, i| {
        const v = bech32_value(std.ascii.toLower(ch)) orelse return error.InvalidEncoding;
        chk = bech32m_polymod_step(chk, v);
        data5_buf[i] = v;
    }
    if (chk != bech32m_const) return error.InvalidEncoding;
    const data_len = payload.len - 6;
    assert(hrp.len == sep);
    assert(data_len <= max_pq_lookup_bytes);
    return .{ .hrp = hrp, .data5 = data5_buf[0..data_len] };
}

fn bech32_value(ch: u8) ?u8 {
    comptime assert(bech32_charset.len == 32);
    for (bech32_charset, 0..) |c_item, i| {
        if (c_item == ch) {
            assert(i < 32);
            return @intCast(i);
        }
    }
    return null;
}

fn convert_8_to_5(src: []const u8, dst: []u8) usize {
    assert(src.len * 8 <= dst.len * 5);
    var acc: u32 = 0;
    var bits: u5 = 0;
    var pos: usize = 0;
    for (src) |b| {
        acc = (acc << 8) | b;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            dst[pos] = @intCast((acc >> bits) & 31);
            pos += 1;
        }
    }
    if (bits > 0) {
        dst[pos] = @intCast((acc << (@as(u5, 5) - bits)) & 31);
        pos += 1;
    }
    assert(pos <= dst.len);
    return pos;
}

fn convert_5_to_8(src: []const u8, dst: []u8) Error!usize {
    var acc: u32 = 0;
    var bits: u5 = 0;
    var pos: usize = 0;
    for (src) |v| {
        if (v >= 32) return error.InvalidEncoding;
        acc = (acc << 5) | v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (pos >= dst.len) return error.TooLong;
            dst[pos] = @intCast((acc >> bits) & 0xff);
            pos += 1;
        }
    }
    if (bits >= 5) return error.InvalidPadding;
    const mask: u32 = (@as(u32, 1) << bits) - 1;
    if ((acc & mask) != 0) return error.InvalidPadding;
    assert(pos <= dst.len);
    assert(bits < 5);
    return pos;
}

fn ascii_eql_ignore_case(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    assert(a.len == b.len);
    for (a, b) |ca, cb| {
        if (std.ascii.toLower(ca) != std.ascii.toLower(cb)) return false;
    }
    assert(a.len == b.len);
    return true;
}
