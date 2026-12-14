//! Native Zakura `p2p-v2/5` stream-4 discovery `NodeRecord` codec, verifier, and signer.
//!
//! Implements the self-signed discovery node record wire format (`format_version = 3`),
//! canonical `NodeKeyList` parsing and `NodeId` derivation, IPv4/IPv6 endpoint translation,
//! bounded ASCII service identifiers, strict Ed25519 + FIPS 204 ML-DSA-65 dual-signature
//! verification with extension TLV key-fingerprint binding, and network/chain/protocol/clock
//! policy validation. Zero heap allocation, zero I/O, no recursion, strictly bounded loops.
//!
//! Provenance and license attribution:
//! - Wire format, signature pre-image domain (`"zakura-node-record-v1"`, version `3`),
//!   ML-DSA-65 extension TLVs (types `1` and `2`), FIPS 204 context
//!   (`"Zakura node record ML-DSA-65 v1"`), bounds (`max_record_bytes = 9_601`), and
//!   validation ordering derived from Zakura (`zakura-network` discovery `protocol.rs`,
//!   `record_signature.rs`, and `wire.rs`; MIT OR Apache-2.0).
//! - Independent cross-implementation known-answer vector verified in
//!   `src/wire/discovery/record_test.zig` from Zakura's `record_kat.json` (MIT OR Apache-2.0;
//!   generated with Python `cryptography` 41.0.7, `hashlib`, and RustCrypto `ml-dsa` 0.1.2).

const std = @import("std");
const assert = std.debug.assert;
const Blake2b256 = std.crypto.hash.blake2.Blake2b256;
const timing_safe = std.crypto.timing_safe;
const auth = @import("../../quic/root.zig").auth;
const codec = @import("../v2/codec.zig");
const mldsa = @import("../../crypto/root.zig").mldsa;

/// Domain separator prefixed to every node record signature pre-image.
pub const record_sig_domain = "zakura-node-record-v1";
/// Record format version bound as `u16` little-endian immediately after `record_sig_domain`.
pub const record_format_version: u16 = 3;
/// FIPS 204 ML-DSA-65 context string dedicated to discovery node records (distinct from TLS).
pub const ml_dsa_record_context = "Zakura node record ML-DSA-65 v1";
/// Byte length of `record_sig_domain || u16le(record_format_version)`.
pub const preimage_prefix_bytes: u32 = record_sig_domain.len + 2;

/// Reserved extension TLV kinds for the trailing ML-DSA-65 public key and signature.
pub const ext_ml_dsa_65_key: u16 = 1;
pub const ext_ml_dsa_65_signature: u16 = 2;
pub const tlv_header_bytes: u32 = 4;
pub const ml_dsa_65_key_tlv_bytes: u32 = tlv_header_bytes + auth.ml_dsa_65_key_bytes;
pub const ml_dsa_65_sig_tlv_bytes: u32 = tlv_header_bytes + auth.ml_dsa_65_sig_bytes;
pub const ml_dsa_65_ext_bytes: u32 = ml_dsa_65_key_tlv_bytes + ml_dsa_65_sig_tlv_bytes;

/// Hard bounds on discovery node record lists and wire sizes.
pub const max_addrs: u8 = 8;
pub const max_services: u8 = 8;
pub const max_service_bytes: u16 = 32;
pub const min_service_entry_bytes: u32 = 3;

pub const socket_addr_v4_family: u8 = 4;
pub const socket_addr_v6_family: u8 = 6;
pub const socket_addr_v4_bytes: u32 = 1 + 4 + 2;
pub const socket_addr_v6_bytes: u32 = 1 + 16 + 2 + 4 + 4;

pub const record_body_fixed_fields_bytes: u32 = 2 + 2 + 2 + 2 + 4 + 32 + 8 + 8;
pub const min_key_list_bytes: u32 = 1 + auth.node_key_entry_bytes;
pub const max_key_list_bytes: u32 =
    1 + @as(u32, auth.max_node_keys) * auth.node_key_entry_bytes;
pub const max_fields_bytes: u32 = max_key_list_bytes +
    record_body_fixed_fields_bytes +
    @as(u32, max_addrs) * socket_addr_v6_bytes +
    @as(u32, max_services) * (2 + @as(u32, max_service_bytes));
pub const max_signature_extension_room: u32 = 7_896;

pub const min_body_bytes: u32 = min_key_list_bytes + record_body_fixed_fields_bytes;
pub const max_body_bytes: u32 = max_fields_bytes + max_signature_extension_room;
pub const min_record_bytes: u32 = 4 + min_body_bytes + auth.ed25519_sig_bytes;
pub const max_record_bytes: u32 = 4 + max_body_bytes + auth.ed25519_sig_bytes;
const max_preimage_bytes: u32 = preimage_prefix_bytes + max_body_bytes;
const max_tlv_count: u32 = max_body_bytes / tlv_header_bytes;

/// Default record expiry bounds (seconds): 24h max TTL and 5m clock-skew tolerance.
pub const default_max_record_ttl: u64 = 24 * 60 * 60;
pub const default_clock_skew_tolerance: u64 = 5 * 60;

/// Pinned Zakura network identifier wire values (`1..=4`).
pub const network_mainnet: u8 = 1;
pub const network_testnet: u8 = 2;
pub const network_regtest: u8 = 3;
pub const network_configured: u8 = 4;

/// Standard Zakura native service identifiers.
pub const service_discovery = "zakura.discovery.v1";
pub const service_header_sync = "zakura.header_sync.v2";
pub const service_block_sync = "zakura.block_sync.v1";
pub const service_service_discovery = "zakura.service_discovery.v1";

comptime {
    assert(preimage_prefix_bytes == 23);
    assert(ml_dsa_record_context.len == 31);
    assert(ml_dsa_65_key_tlv_bytes == 1_956);
    assert(ml_dsa_65_sig_tlv_bytes == 3_313);
    assert(ml_dsa_65_ext_bytes == 5_269);
    assert(max_signature_extension_room - ml_dsa_65_ext_bytes == 2_627);
    assert(socket_addr_v4_bytes == 7);
    assert(socket_addr_v6_bytes == 27);
    assert(record_body_fixed_fields_bytes == 60);
    assert(min_body_bytes == 95);
    assert(max_fields_bytes == 1_637);
    assert(max_body_bytes == 9_533);
    assert(min_record_bytes == 163);
    assert(max_record_bytes == 9_601);
}

/// Explicit fail-closed error set for node record parsing, verification, and signing.
pub const Error = error{
    BufferTooSmall,
    DuplicateExtension,
    Expired,
    FarFutureExpiry,
    IncompatibleProtocol,
    InvalidAddress,
    InvalidBodyLength,
    InvalidExtensionLength,
    InvalidKeyList,
    InvalidNetworkId,
    InvalidProtocolRange,
    InvalidService,
    InvalidSignature,
    KeyBindingMismatch,
    MalformedExtension,
    MisplacedExtension,
    MissingMlDsaKey,
    MissingMlDsaSignature,
    NoSupportedKey,
    OversizedRecord,
    SigningFailed,
    TooManyAddrs,
    TooManyServices,
    TrailingBytes,
    Truncated,
    WrongChain,
    WrongNetwork,
};

/// Zero-copy parsed Zakura discovery node record borrowing slices from `raw`.
pub const Record = struct {
    node_id: [32]u8,
    raw: []const u8,
    addrs: [max_addrs]std.net.Address,
    addr_count: u8,
    services: [max_services][]const u8,
    service_count: u8,
    sequence: u64,
    expires: u64,
    protocol_min: u16,
    protocol_max: u16,
    network_id: u8,
    chain_id: [32]u8,
    key_count: u8,
    ed25519_key: ?[auth.key_bytes]u8,
    ml_dsa_fingerprint: ?[auth.key_bytes]u8,
    extensions: []const u8,
    signature: [auth.ed25519_sig_bytes]u8,

    /// Returns the parsed direct addresses slice.
    pub fn addr_slice(self: *const Record) []const std.net.Address {
        assert(self.addr_count <= max_addrs);
        assert(self.raw.len >= min_record_bytes);
        return self.addrs[0..self.addr_count];
    }

    /// Returns the parsed service identifier slice.
    pub fn service_slice(self: *const Record) []const []const u8 {
        assert(self.service_count <= max_services);
        assert(self.raw.len >= min_record_bytes);
        return self.services[0..self.service_count];
    }

    /// Returns the exact signed body slice inside `self.raw` (excluding 4B length and 64B sig).
    pub fn body_bytes(self: *const Record) []const u8 {
        assert(self.raw.len >= min_record_bytes);
        assert(self.raw.len <= max_record_bytes);
        return self.raw[4 .. self.raw.len - auth.ed25519_sig_bytes];
    }

    /// Returns true if this record advertises the exact service identifier `id`.
    pub fn has_service(self: *const Record, id: []const u8) bool {
        assert(self.service_count <= max_services);
        assert(self.raw.len >= min_record_bytes);
        var idx: u8 = 0;
        while (idx < self.service_count) : (idx += 1) {
            if (std.mem.eql(u8, self.services[idx], id)) return true;
        }
        return false;
    }
};

/// Local network, chain, protocol, and clock context for signing and verification.
pub const Context = struct {
    network_id: u8,
    chain_id: [32]u8,
    now: u64,
    protocol_min: u16 = 5,
    protocol_max: u16 = 5,
    max_record_ttl: u64 = default_max_record_ttl,
    clock_skew_tolerance: u64 = default_clock_skew_tolerance,
};

/// Borrowed view of the canonical ML-DSA-65 extension TLVs at the end of `Record.extensions`.
pub const SignatureExtensions = struct {
    other: []const u8,
    ml_dsa_key: *const [auth.ml_dsa_65_key_bytes]u8,
    ml_dsa_sig: *const [auth.ml_dsa_65_sig_bytes]u8,
};

const TlvHeader = struct {
    kind: u16,
    len: u16,
};

const ExtensionScan = struct {
    keys: u32,
    signatures: u32,
    prev: ?TlvHeader,
    last: ?TlvHeader,
};

/// Returns true iff `id` is a valid bounded ASCII Zakura service identifier (`1..=32` ASCII bytes).
pub fn valid_service(id: []const u8) bool {
    if (id.len == 0 or id.len > max_service_bytes) return false;
    assert(id.len >= 1);
    assert(id.len <= max_service_bytes);
    for (id) |byte| {
        if (byte > 0x7f) return false;
    }
    return true;
}

/// Validates a wire `u32` Zakura network identifier (`1..=4`) and narrows it to `u8`.
pub fn valid_network_id(value: u32) Error!u8 {
    const narrowed: u8 = switch (value) {
        network_mainnet, network_testnet, network_regtest, network_configured => @intCast(value),
        else => return error.InvalidNetworkId,
    };
    assert(narrowed >= network_mainnet);
    assert(narrowed <= network_configured);
    return narrowed;
}

/// Parses one exact full wire node record (`u32le body_len || body || ed25519_sig[64]`).
///
/// Checks framing, bounds, key list canonicality, endpoint syntax, services, protocol range,
/// and network code without performing signature verification.
pub fn parse(raw: []const u8) Error!Record {
    var record: Record = undefined;
    try parse_into(raw, &record);
    assert(record.raw.len == raw.len);
    assert(record.key_count >= 1);
    return record;
}

/// In-place variant of `parse` avoiding an extra `Record` copy on caller stacks.
pub fn parse_into(raw: []const u8, out: *Record) Error!void {
    if (raw.len < 4) return error.Truncated;
    const body_len = std.mem.readInt(u32, raw[0..4], .little);
    if (body_len > max_body_bytes) return error.OversizedRecord;
    if (body_len < min_body_bytes) return error.InvalidBodyLength;

    const expected_len: usize = 4 + @as(usize, body_len) + auth.ed25519_sig_bytes;
    assert(expected_len >= min_record_bytes);
    assert(expected_len <= max_record_bytes);
    if (raw.len < expected_len) return error.Truncated;
    if (raw.len > expected_len) return error.TrailingBytes;

    try parse_body(raw[4 .. 4 + body_len], out);
    out.raw = raw;
    out.signature = raw[4 + body_len ..][0..auth.ed25519_sig_bytes].*;
}

/// Parses and cryptographically verifies a wire node record against `context`.
///
/// Authenticity checks (required keys, strict Ed25519, ML-DSA-65 TLV key binding and signature)
/// run before network/chain/protocol/expiry checks so tampered expired records fail closed on
/// authenticity rather than expiry.
pub fn verify(raw: []const u8, context: Context) Error!Record {
    var record: Record = undefined;
    try parse_into(raw, &record);
    try verify_parsed(&record, context);
    assert(record.ed25519_key != null);
    assert(record.ml_dsa_fingerprint != null);
    return record;
}

/// Verifies an already-parsed `Record` in place without re-parsing or copying `Record`.
pub fn verify_parsed(record: *const Record, context: Context) Error!void {
    assert(record.raw.len >= min_record_bytes);
    assert(record.raw.len <= max_record_bytes);
    const ed_key = record.ed25519_key orelse return error.NoSupportedKey;
    const ml_fpr = record.ml_dsa_fingerprint orelse return error.NoSupportedKey;

    try verify_signatures(record, ed_key, ml_fpr);
    try validate_context(record, context);
    try validate_expiry(record, context);
}

/// Parses and validates the canonical trailing ML-DSA-65 key and signature extension TLVs.
pub fn parse_signature_extensions(area: []const u8) Error!SignatureExtensions {
    if (area.len > max_body_bytes) return error.OversizedRecord;
    const scan = try scan_extensions(area);
    if (scan.keys == 0) return error.MissingMlDsaKey;
    if (scan.signatures == 0) return error.MissingMlDsaSignature;
    if (scan.keys > 1 or scan.signatures > 1) return error.DuplicateExtension;

    const prev = scan.prev orelse return error.MisplacedExtension;
    const last = scan.last orelse return error.MisplacedExtension;
    if (prev.kind != ext_ml_dsa_65_key or last.kind != ext_ml_dsa_65_signature) {
        return error.MisplacedExtension;
    }
    if (prev.len != auth.ml_dsa_65_key_bytes or last.len != auth.ml_dsa_65_sig_bytes) {
        return error.InvalidExtensionLength;
    }

    assert(area.len >= ml_dsa_65_ext_bytes);
    const other_len = area.len - ml_dsa_65_ext_bytes;
    const key_off = other_len + tlv_header_bytes;
    const sig_off = other_len + ml_dsa_65_key_tlv_bytes + tlv_header_bytes;
    assert(sig_off + auth.ml_dsa_65_sig_bytes == area.len);
    return .{
        .other = area[0..other_len],
        .ml_dsa_key = area[key_off..][0..auth.ml_dsa_65_key_bytes],
        .ml_dsa_sig = area[sig_off..][0..auth.ml_dsa_65_sig_bytes],
    };
}

/// Encodes and dual-signs (ML-DSA-65 + Ed25519) a discovery node record into `out`.
///
/// Leaves `out` unmodified on any validation or capacity error.
pub fn sign(
    out: []u8,
    identity: *const auth.ZakuraIdentity,
    context: Context,
    sequence: u64,
    expires: u64,
    addrs: []const std.net.Address,
    services: []const []const u8,
    randomness: [32]u8,
) Error![]const u8 {
    const written = try sign_with_extensions(
        out,
        identity,
        context,
        sequence,
        expires,
        addrs,
        services,
        &.{},
        randomness,
    );
    assert(written.len >= min_record_bytes);
    assert(written.len <= max_record_bytes);
    return written;
}

/// Encodes and dual-signs a discovery node record with caller-supplied unknown extension TLVs.
///
/// `extra_extensions` must consist of whole TLVs and must not contain reserved kinds `1` or `2`.
/// Leaves `out` unmodified on any validation or capacity error.
pub fn sign_with_extensions(
    out: []u8,
    identity: *const auth.ZakuraIdentity,
    context: Context,
    sequence: u64,
    expires: u64,
    addrs: []const std.net.Address,
    services: []const []const u8,
    extra_extensions: []const u8,
    randomness: [32]u8,
) Error![]const u8 {
    try validate_sign_inputs(context, addrs, services, extra_extensions);

    var preimage: [max_preimage_bytes]u8 = undefined;
    const prefix_end = try write_unsigned_preimage(
        &preimage,
        identity,
        context,
        sequence,
        expires,
        addrs,
        services,
        extra_extensions,
    );
    const body_len: u32 = (prefix_end - preimage_prefix_bytes) + ml_dsa_65_sig_tlv_bytes;
    assert(body_len >= min_body_bytes);
    if (body_len > max_body_bytes) return error.OversizedRecord;

    const total_len: usize = 4 + @as(usize, body_len) + auth.ed25519_sig_bytes;
    if (out.len < total_len) return error.BufferTooSmall;

    const full_end = try append_ml_dsa_signature(&preimage, prefix_end, identity, randomness);
    assert(full_end == preimage_prefix_bytes + body_len);

    const ed_sig = auth.sign_ed25519_deterministic(
        identity.ed25519_seed,
        preimage[0..full_end],
    ) catch return error.SigningFailed;

    std.mem.writeInt(u32, out[0..4], body_len, .little);
    @memcpy(out[4 .. 4 + body_len], preimage[preimage_prefix_bytes..full_end]);
    @memcpy(out[4 + body_len .. total_len], &ed_sig);
    return out[0..total_len];
}

fn parse_body(body: []const u8, out: *Record) Error!void {
    assert(body.len >= min_body_bytes);
    assert(body.len <= max_body_bytes);
    var reader = codec.BoundedReader.init(body);
    try parse_key_list(&reader, out);
    try parse_addrs(&reader, out);
    try parse_services(&reader, out);

    out.protocol_min = reader.read_u16() catch return error.Truncated;
    out.protocol_max = reader.read_u16() catch return error.Truncated;
    if (out.protocol_min > out.protocol_max) return error.InvalidProtocolRange;

    const net_code = reader.read_u32() catch return error.Truncated;
    out.network_id = try valid_network_id(net_code);
    out.chain_id = reader.read_array(32) catch return error.Truncated;
    out.sequence = reader.read_u64() catch return error.Truncated;
    out.expires = reader.read_u64() catch return error.Truncated;
    out.extensions = reader.take_remaining();
}

fn parse_key_list(reader: *codec.BoundedReader, out: *Record) Error!void {
    const count = reader.read_u8() catch return error.Truncated;
    if (count == 0 or count > auth.max_node_keys) return error.InvalidKeyList;
    const needed: usize = @as(usize, count) * auth.node_key_entry_bytes;
    if (reader.remaining() < needed) return error.Truncated;

    var hasher = Blake2b256.init(.{ .context = auth.node_id_personalization });
    hasher.update(&[_]u8{count});

    out.ed25519_key = null;
    out.ml_dsa_fingerprint = null;

    var prev_tag: u16 = 0;
    var idx: u8 = 0;
    while (idx < count) : (idx += 1) {
        const tag_bytes = reader.read_array(2) catch return error.Truncated;
        const tag = std.mem.readInt(u16, &tag_bytes, .little);
        const value = reader.read_array(auth.key_bytes) catch return error.Truncated;
        if (tag <= prev_tag) return error.InvalidKeyList;
        if (tag == auth.ed25519_key_tag) {
            auth.validate_ed25519_key(value) catch return error.InvalidKeyList;
            out.ed25519_key = value;
        } else if (tag == auth.ml_dsa_65_key_tag) {
            out.ml_dsa_fingerprint = value;
        }
        hasher.update(&tag_bytes);
        hasher.update(&value);
        prev_tag = tag;
    }

    hasher.final(&out.node_id);
    out.key_count = count;
    assert(out.key_count >= 1);
    assert(out.key_count <= auth.max_node_keys);
}

fn parse_addrs(reader: *codec.BoundedReader, out: *Record) Error!void {
    const count = reader.read_u16() catch return error.Truncated;
    if (count > max_addrs) return error.TooManyAddrs;
    if (reader.remaining() < @as(usize, count) * socket_addr_v4_bytes) return error.Truncated;

    var idx: u8 = 0;
    while (idx < count) : (idx += 1) {
        const family = reader.read_u8() catch return error.Truncated;
        if (family == socket_addr_v4_family) {
            const ip = reader.read_array(4) catch return error.Truncated;
            const port = reader.read_u16() catch return error.Truncated;
            out.addrs[idx] = std.net.Address.initIp4(ip, port);
        } else if (family == socket_addr_v6_family) {
            const ip = reader.read_array(16) catch return error.Truncated;
            const port = reader.read_u16() catch return error.Truncated;
            const flowinfo = reader.read_u32() catch return error.Truncated;
            const scope_id = reader.read_u32() catch return error.Truncated;
            out.addrs[idx] = std.net.Address.initIp6(ip, port, flowinfo, scope_id);
        } else {
            return error.InvalidAddress;
        }
    }

    const zero_addr = std.net.Address.initIp4(.{ 0, 0, 0, 0 }, 0);
    while (idx < max_addrs) : (idx += 1) {
        out.addrs[idx] = zero_addr;
    }
    out.addr_count = @intCast(count);
    assert(out.addr_count <= max_addrs);
    assert(idx == max_addrs);
}

fn parse_services(reader: *codec.BoundedReader, out: *Record) Error!void {
    const count = reader.read_u16() catch return error.Truncated;
    if (count > max_services) return error.TooManyServices;
    if (reader.remaining() < @as(usize, count) * min_service_entry_bytes) return error.Truncated;

    var idx: u8 = 0;
    while (idx < count) : (idx += 1) {
        const len = reader.read_u16() catch return error.Truncated;
        if (len == 0 or len > max_service_bytes) return error.InvalidService;
        const service = reader.read_bytes(len) catch return error.Truncated;
        if (!valid_service(service)) return error.InvalidService;
        out.services[idx] = service;
    }

    while (idx < max_services) : (idx += 1) {
        out.services[idx] = &.{};
    }
    out.service_count = @intCast(count);
    assert(out.service_count <= max_services);
    assert(idx == max_services);
}

fn scan_extensions(area: []const u8) Error!ExtensionScan {
    assert(area.len <= max_body_bytes);
    var scan = ExtensionScan{ .keys = 0, .signatures = 0, .prev = null, .last = null };
    var off: usize = 0;
    var steps: u32 = 0;
    while (off < area.len) : (steps += 1) {
        assert(steps < max_tlv_count);
        if (area.len - off < tlv_header_bytes) return error.MalformedExtension;
        const hdr = TlvHeader{
            .kind = std.mem.readInt(u16, area[off..][0..2], .little),
            .len = std.mem.readInt(u16, area[off + 2 ..][0..2], .little),
        };
        off += tlv_header_bytes;
        if (area.len - off < hdr.len) return error.MalformedExtension;
        off += hdr.len;

        if (hdr.kind == ext_ml_dsa_65_key) {
            scan.keys += 1;
        } else if (hdr.kind == ext_ml_dsa_65_signature) {
            scan.signatures += 1;
        }
        scan.prev = scan.last;
        scan.last = hdr;
    }
    assert(off == area.len);
    return scan;
}

fn verify_signatures(
    record: *const Record,
    ed_key: [auth.key_bytes]u8,
    ml_fpr: [auth.key_bytes]u8,
) Error!void {
    const body = record.body_bytes();
    assert(body.len >= min_body_bytes);
    assert(body.len <= max_body_bytes);

    var preimage: [max_preimage_bytes]u8 = undefined;
    write_preimage_prefix(&preimage);
    const full_len: usize = preimage_prefix_bytes + body.len;
    @memcpy(preimage[preimage_prefix_bytes..full_len], body);

    auth.verify_ed25519_strict(ed_key, preimage[0..full_len], &record.signature) catch {
        return error.InvalidSignature;
    };

    const ext = try parse_signature_extensions(record.extensions);
    const computed_fpr = auth.key_fingerprint(auth.ml_dsa_65_key_tag, ext.ml_dsa_key);
    if (!timing_safe.eql([auth.key_bytes]u8, computed_fpr, ml_fpr)) {
        return error.KeyBindingMismatch;
    }

    assert(full_len > ml_dsa_65_sig_tlv_bytes);
    const ml_preimage = preimage[0 .. full_len - ml_dsa_65_sig_tlv_bytes];
    mldsa.verify(ext.ml_dsa_key, ext.ml_dsa_sig, ml_preimage, ml_dsa_record_context) catch {
        return error.InvalidSignature;
    };
}

fn validate_context(record: *const Record, context: Context) Error!void {
    assert(record.protocol_min <= record.protocol_max);
    assert(record.network_id >= network_mainnet and record.network_id <= network_configured);
    if (record.network_id != context.network_id) return error.WrongNetwork;
    if (!std.mem.eql(u8, &record.chain_id, &context.chain_id)) return error.WrongChain;
    if (context.protocol_min > context.protocol_max or
        record.protocol_max < context.protocol_min or
        context.protocol_max < record.protocol_min)
    {
        return error.IncompatibleProtocol;
    }
}

fn validate_expiry(record: *const Record, context: Context) Error!void {
    assert(record.raw.len >= min_record_bytes);
    assert(record.raw.len <= max_record_bytes);
    const skew = context.clock_skew_tolerance;
    if (record.expires +| skew < context.now) return error.Expired;
    const max_future = context.now +| context.max_record_ttl +| skew;
    if (record.expires > max_future) return error.FarFutureExpiry;
}

fn validate_sign_inputs(
    context: Context,
    addrs: []const std.net.Address,
    services: []const []const u8,
    extra_extensions: []const u8,
) Error!void {
    _ = try valid_network_id(context.network_id);
    if (context.protocol_min > context.protocol_max) return error.InvalidProtocolRange;
    if (addrs.len > max_addrs) return error.TooManyAddrs;
    if (services.len > max_services) return error.TooManyServices;

    for (addrs) |addr| {
        if (addr.any.family != std.posix.AF.INET and addr.any.family != std.posix.AF.INET6) {
            return error.InvalidAddress;
        }
    }
    for (services) |svc| {
        if (!valid_service(svc)) return error.InvalidService;
    }
    if (extra_extensions.len > max_body_bytes) return error.OversizedRecord;
    const scan = try scan_extensions(extra_extensions);
    if (scan.keys != 0 or scan.signatures != 0) return error.DuplicateExtension;
    assert(addrs.len <= max_addrs);
    assert(services.len <= max_services);
}

fn write_preimage_prefix(dst: *[max_preimage_bytes]u8) void {
    @memcpy(dst[0..record_sig_domain.len], record_sig_domain);
    std.mem.writeInt(
        u16,
        dst[record_sig_domain.len..preimage_prefix_bytes],
        record_format_version,
        .little,
    );
    assert(dst[0] == 'z');
    assert(dst[preimage_prefix_bytes - 2] == record_format_version);
}

fn write_unsigned_preimage(
    preimage: *[max_preimage_bytes]u8,
    identity: *const auth.ZakuraIdentity,
    context: Context,
    sequence: u64,
    expires: u64,
    addrs: []const std.net.Address,
    services: []const []const u8,
    extra_extensions: []const u8,
) Error!u32 {
    write_preimage_prefix(preimage);
    var off: u32 = preimage_prefix_bytes;

    // 2-entry canonical key list: Ed25519 (tag 1) + ML-DSA-65 fingerprint (tag 3).
    const ml_fpr = auth.key_fingerprint(auth.ml_dsa_65_key_tag, &identity.mldsa_keypair.public_key);
    const key_entries = [_]auth.KeyListEntry{
        .{ .tag = auth.ed25519_key_tag, .value = identity.ed25519_public_key },
        .{ .tag = auth.ml_dsa_65_key_tag, .value = ml_fpr },
    };
    const expected_id = auth.compute_node_id(&key_entries);
    assert(std.mem.eql(u8, &expected_id, &identity.node_id));

    preimage[off] = 2;
    off += 1;
    for (key_entries) |entry| {
        std.mem.writeInt(u16, preimage[off..][0..2], entry.tag, .little);
        @memcpy(preimage[off + 2 .. off + auth.node_key_entry_bytes], &entry.value);
        off += auth.node_key_entry_bytes;
    }

    off = write_addrs_and_services(preimage, off, addrs, services);

    std.mem.writeInt(u16, preimage[off..][0..2], context.protocol_min, .little);
    std.mem.writeInt(u16, preimage[off + 2 ..][0..2], context.protocol_max, .little);
    std.mem.writeInt(u32, preimage[off + 4 ..][0..4], context.network_id, .little);
    @memcpy(preimage[off + 8 .. off + 40], &context.chain_id);
    std.mem.writeInt(u64, preimage[off + 40 ..][0..8], sequence, .little);
    std.mem.writeInt(u64, preimage[off + 48 ..][0..8], expires, .little);
    off += 56;

    const max_prefix_end: usize = max_preimage_bytes - ml_dsa_65_sig_tlv_bytes;
    const ext_total: usize = extra_extensions.len + ml_dsa_65_key_tlv_bytes;
    if (@as(usize, off) + ext_total > max_prefix_end) return error.OversizedRecord;

    @memcpy(preimage[off .. off + extra_extensions.len], extra_extensions);
    off += @intCast(extra_extensions.len);

    std.mem.writeInt(u16, preimage[off..][0..2], ext_ml_dsa_65_key, .little);
    std.mem.writeInt(u16, preimage[off + 2 ..][0..2], auth.ml_dsa_65_key_bytes, .little);
    off += tlv_header_bytes;
    @memcpy(preimage[off .. off + auth.ml_dsa_65_key_bytes], &identity.mldsa_keypair.public_key);
    off += auth.ml_dsa_65_key_bytes;

    assert(off <= max_prefix_end);
    return off;
}

fn write_addrs_and_services(
    preimage: *[max_preimage_bytes]u8,
    start_off: u32,
    addrs: []const std.net.Address,
    services: []const []const u8,
) u32 {
    assert(addrs.len <= max_addrs);
    assert(services.len <= max_services);
    var off = start_off;

    std.mem.writeInt(u16, preimage[off..][0..2], @intCast(addrs.len), .little);
    off += 2;
    for (addrs) |addr| {
        if (addr.any.family == std.posix.AF.INET) {
            const octets: *const [4]u8 = @ptrCast(&addr.in.sa.addr);
            preimage[off] = socket_addr_v4_family;
            @memcpy(preimage[off + 1 .. off + 5], octets);
            std.mem.writeInt(u16, preimage[off + 5 ..][0..2], addr.in.getPort(), .little);
            off += socket_addr_v4_bytes;
        } else {
            assert(addr.any.family == std.posix.AF.INET6);
            preimage[off] = socket_addr_v6_family;
            @memcpy(preimage[off + 1 .. off + 17], &addr.in6.sa.addr);
            std.mem.writeInt(u16, preimage[off + 17 ..][0..2], addr.in6.getPort(), .little);
            std.mem.writeInt(u32, preimage[off + 19 ..][0..4], addr.in6.sa.flowinfo, .little);
            std.mem.writeInt(u32, preimage[off + 23 ..][0..4], addr.in6.sa.scope_id, .little);
            off += socket_addr_v6_bytes;
        }
    }

    std.mem.writeInt(u16, preimage[off..][0..2], @intCast(services.len), .little);
    off += 2;
    for (services) |svc| {
        assert(valid_service(svc));
        std.mem.writeInt(u16, preimage[off..][0..2], @intCast(svc.len), .little);
        off += 2;
        @memcpy(preimage[off .. off + svc.len], svc);
        off += @intCast(svc.len);
    }
    return off;
}

fn append_ml_dsa_signature(
    preimage: *[max_preimage_bytes]u8,
    prefix_end: u32,
    identity: *const auth.ZakuraIdentity,
    randomness: [32]u8,
) Error!u32 {
    assert(prefix_end >= preimage_prefix_bytes + min_body_bytes);
    assert(prefix_end + ml_dsa_65_sig_tlv_bytes <= max_preimage_bytes);
    var rand_copy = randomness;
    defer std.crypto.secureZero(u8, &rand_copy);

    const ml_sig = mldsa.sign(
        &identity.mldsa_keypair.secret_key,
        preimage[0..prefix_end],
        ml_dsa_record_context,
        rand_copy,
    ) catch return error.SigningFailed;

    std.mem.writeInt(u16, preimage[prefix_end..][0..2], ext_ml_dsa_65_signature, .little);
    std.mem.writeInt(u16, preimage[prefix_end + 2 ..][0..2], auth.ml_dsa_65_sig_bytes, .little);
    const sig_start = prefix_end + tlv_header_bytes;
    @memcpy(preimage[sig_start .. sig_start + auth.ml_dsa_65_sig_bytes], &ml_sig);
    return prefix_end + ml_dsa_65_sig_tlv_bytes;
}

test {
    _ = @import("record_test.zig");
}
