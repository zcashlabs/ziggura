//! Native Zcash legacy TCP peer-to-peer wire framing and core payload codecs.
//!
//! All functions operate on caller-provided buffers with zero heap allocation and no network I/O.
//! External byte inputs are validated defensively and return explicit errors; assertions enforce
//! internal invariants and programmer contracts.

const std = @import("std");
const assert = std.debug.assert;
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Size of the legacy Zcash TCP frame header in bytes (magic + command + length + checksum).
pub const header_bytes: u32 = 24;
pub const magic_bytes: u32 = 4;
pub const command_bytes: u32 = 12;
pub const length_bytes: u32 = 4;
pub const checksum_bytes: u32 = 4;
pub const net_addr_bytes: u32 = 26;
pub const hash_bytes: u32 = 32;
pub const wtx_id_bytes: u32 = 64;
pub const inv_type_bytes: u32 = 4;
pub const inv_hash_entry_bytes: u32 = inv_type_bytes + hash_bytes;
pub const inv_wtx_entry_bytes: u32 = inv_type_bytes + wtx_id_bytes;

/// Network start-string magic values for Zcash networks.
pub const magic_mainnet = [magic_bytes]u8{ 0x24, 0xe9, 0x27, 0x64 };
pub const magic_testnet = [magic_bytes]u8{ 0xfa, 0x1a, 0xf9, 0xbf };
pub const magic_regtest = [magic_bytes]u8{ 0xaa, 0xe8, 0x3f, 0x5f };

/// Hard protocol ceilings matching the legacy Zcash / Zakura stack (2 MiB even after ZIP 239).
pub const payload_bytes_max: u32 = 2 * 1024 * 1024;
pub const payload_bytes_pre_wtx_max: u32 = payload_bytes_max;
pub const frame_bytes_max: u32 = header_bytes + payload_bytes_max;
pub const user_agent_bytes_max: u32 = 256;
pub const inventory_items_max: u32 = 50_000;
pub const locator_hashes_max: u32 = 101;
pub const headers_count_max: u32 = 160;

/// Zcash peer-to-peer protocol version milestones (ZIP 201, 204, 239, 252, 253, 259, 280).
pub const protocol_version_min: u32 = 170_002;
pub const protocol_version_wtx: u32 = 170_014;
pub const protocol_version_nu5_testnet: u32 = 170_050;
pub const protocol_version_nu5_mainnet: u32 = 170_100;
pub const protocol_version_nu6_testnet: u32 = 170_110;
pub const protocol_version_nu6_mainnet: u32 = 170_120;
pub const protocol_version_nu7_testnet: u32 = 170_180;
pub const protocol_version_nu7_mainnet: u32 = 170_190;
pub const protocol_version_nu8_testnet: u32 = 170_200;
pub const protocol_version_nu8_mainnet: u32 = 170_210;
pub const protocol_version_max: u32 = std.math.maxInt(i32);

/// Standard peer service flags advertised in `version` and `NetAddr`.
pub const service_none: u64 = 0;
pub const service_network: u64 = 1 << 0;
pub const service_bloom: u64 = 1 << 2;
pub const service_network_limited: u64 = 1 << 10;

const version_fixed_prefix_bytes: u32 = 4 + 8 + 8 + net_addr_bytes + net_addr_bytes + 8;

comptime {
    assert(header_bytes == magic_bytes + command_bytes + length_bytes + checksum_bytes);
    assert(payload_bytes_max == 2 * 1024 * 1024);
    assert(payload_bytes_pre_wtx_max == payload_bytes_max);
    assert(frame_bytes_max == header_bytes + payload_bytes_max);
    assert(frame_bytes_max < std.math.maxInt(u32));
    assert(net_addr_bytes == 8 + 16 + 2);
    assert(version_fixed_prefix_bytes == 80);
    assert(inv_hash_entry_bytes == 36);
    assert(inv_wtx_entry_bytes == 68);
    assert(3 + inventory_items_max * inv_hash_entry_bytes <= payload_bytes_max);
    assert(3 + 30_840 * inv_wtx_entry_bytes <= payload_bytes_max);
    assert(3 + 30_841 * inv_wtx_entry_bytes > payload_bytes_max);
    assert(locator_hashes_max <= 252);
    assert(4 + 1 + locator_hashes_max * hash_bytes + hash_bytes <= payload_bytes_max);
    assert(@alignOf([hash_bytes]u8) == 1);
    assert(protocol_version_min < protocol_version_wtx);
    assert(protocol_version_wtx < protocol_version_nu5_testnet);
    assert(protocol_version_nu7_testnet < protocol_version_nu7_mainnet);
    assert(protocol_version_nu7_mainnet < protocol_version_nu8_testnet);
    assert(protocol_version_nu8_testnet < protocol_version_nu8_mainnet);
}

/// Explicit operating error set for wire framing and payload parsing/serialization.
pub const Error = error{
    BufferTooSmall,
    InvalidBool,
    InvalidChecksum,
    InvalidCommand,
    InvalidHeight,
    InvalidInventoryType,
    InvalidMagic,
    InvalidProtocolVersion,
    InvalidTimestamp,
    InventoryTooLarge,
    LocatorTooLarge,
    MalformedPadding,
    NonCanonicalCompactSize,
    PayloadTooLarge,
    TrailingBytes,
    Truncated,
    UnsupportedInventoryType,
    UnsupportedProtocolVersion,
    UserAgentTooLong,
};

/// Decoded wire frame whose `command` and `payload` slices borrow directly from input `bytes`.
pub const Frame = struct {
    command: []const u8,
    payload: []const u8,
    consumed: u32,
};

/// Negotiated per-connection protocol maximums and feature gates.
pub const Limits = struct {
    protocol_version: u32 = protocol_version_nu7_mainnet,
    min_protocol_version: u32 = protocol_version_min,
    payload_bytes_max: u32 = payload_bytes_max,
    user_agent_bytes_max: u32 = user_agent_bytes_max,
    inventory_items_max: u32 = inventory_items_max,
    locator_hashes_max: u32 = locator_hashes_max,
    allow_wtx: bool = true,

    /// Asserts that a `Limits` value satisfies all protocol ceiling invariants.
    pub fn assert_valid(self: Limits) void {
        assert(self.min_protocol_version >= protocol_version_min);
        assert(self.min_protocol_version <= protocol_version_max);
        assert(self.protocol_version >= self.min_protocol_version);
        assert(self.protocol_version <= protocol_version_max);
        assert(self.payload_bytes_max <= payload_bytes_max);
        assert(self.user_agent_bytes_max <= user_agent_bytes_max);
        assert(self.inventory_items_max <= inventory_items_max);
        assert(self.locator_hashes_max <= locator_hashes_max);
        if (self.allow_wtx) assert(self.protocol_version >= protocol_version_wtx);
    }
};

/// Decoded CompactSize value and number of bytes consumed from input.
pub const CompactSizeResult = struct {
    value: u64,
    consumed: u32,
};

/// Peer network address as embedded in `version` payloads (26 bytes, big-endian port).
pub const NetAddr = struct {
    services: u64,
    ip: [16]u8,
    port: u16,

    /// Constructs an IPv4-mapped IPv6 `NetAddr`.
    pub fn ipv4(services: u64, octets: [4]u8, port: u16) NetAddr {
        const result = NetAddr{
            .services = services,
            .ip = .{
                0, 0, 0,    0,    0,         0,         0,         0,
                0, 0, 0xff, 0xff, octets[0], octets[1], octets[2], octets[3],
            },
            .port = port,
        };
        assert(result.ip[10] == 0xff);
        assert(result.ip[11] == 0xff);
        return result;
    }
};

/// Decoded Zcash `version` payload. `user_agent` borrows directly from the payload buffer.
pub const Version = struct {
    version: u32,
    services: u64,
    timestamp: i64,
    addr_recv: NetAddr,
    addr_from: NetAddr,
    nonce: u64,
    user_agent: []const u8,
    start_height: u32,
    relay: bool,
};

/// Recognized Zcash inventory item types per Bitcoin P2P and ZIP 239.
pub const InventoryType = enum(u32) {
    tx = 1,
    block = 2,
    filtered_block = 3,
    wtx = 5,
};

/// 64-byte ZIP 239 witnessed transaction identifier (`txid || auth_digest`).
pub const WtxId = struct {
    txid: [hash_bytes]u8,
    auth_digest: [hash_bytes]u8,
};

/// Typed inventory vector entry for `inv`, `getdata`, and `notfound` payloads.
pub const InventoryItem = union(InventoryType) {
    tx: [hash_bytes]u8,
    block: [hash_bytes]u8,
    filtered_block: [hash_bytes]u8,
    wtx: WtxId,
};

/// Decoded `getblocks` / `getheaders` locator payload. `hashes` borrows directly from input bytes.
pub const BlockLocator = struct {
    version: u32,
    hashes: []const [hash_bytes]u8,
    stop_hash: [hash_bytes]u8,
};

/// Derives negotiated connection maximums from local and peer advertised protocol versions.
pub fn negotiate_limits(
    local_version: u32,
    peer_version: u32,
    min_protocol_version: u32,
) Error!Limits {
    assert(min_protocol_version >= protocol_version_min);
    assert(min_protocol_version <= protocol_version_max);
    assert(local_version >= min_protocol_version);
    assert(local_version <= protocol_version_max);

    try validate_protocol_version(peer_version, min_protocol_version);

    const negotiated_version = @min(local_version, peer_version);
    const allow_wtx = negotiated_version >= protocol_version_wtx;

    const limits = Limits{
        .protocol_version = negotiated_version,
        .min_protocol_version = min_protocol_version,
        .payload_bytes_max = payload_bytes_max,
        .user_agent_bytes_max = user_agent_bytes_max,
        .inventory_items_max = inventory_items_max,
        .locator_hashes_max = locator_hashes_max,
        .allow_wtx = allow_wtx,
    };
    limits.assert_valid();
    assert(limits.protocol_version <= local_version);
    assert(limits.protocol_version <= peer_version);
    return limits;
}

/// Computes the 4-byte double-SHA-256 checksum for a wire payload.
pub fn payload_checksum(payload: []const u8) [checksum_bytes]u8 {
    var first_digest: [Sha256.digest_length]u8 = undefined;
    var second_digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(payload, &first_digest, .{});
    Sha256.hash(&first_digest, &second_digest, .{});
    const checksum = second_digest[0..checksum_bytes].*;
    assert(checksum.len == checksum_bytes);
    assert(std.mem.eql(u8, &checksum, second_digest[0..checksum_bytes]));
    return checksum;
}

/// Returns the total framed length (24-byte header + payload length) using default protocol limits.
pub fn frame_size(header: []const u8, magic: [magic_bytes]u8) Error!u32 {
    const limits = Limits{};
    const total = try frame_size_with_limits(header, magic, limits);
    assert(total >= header_bytes);
    assert(total <= frame_bytes_max);
    return total;
}

/// Returns the total framed length (24-byte header + payload length) under negotiated `limits`.
pub fn frame_size_with_limits(
    header: []const u8,
    magic: [magic_bytes]u8,
    limits: Limits,
) Error!u32 {
    limits.assert_valid();
    if (header.len < header_bytes) return error.Truncated;

    const parsed = try parse_header(header[0..header_bytes], magic, limits.payload_bytes_max);
    const total = header_bytes + parsed.payload_len;
    assert(total >= header_bytes);
    assert(total <= header_bytes + limits.payload_bytes_max);
    return total;
}

/// Encodes a complete wire frame into `buffer` using default protocol limits.
pub fn encode(
    buffer: []u8,
    magic: [magic_bytes]u8,
    command: []const u8,
    payload: []const u8,
) Error![]const u8 {
    const limits = Limits{};
    const encoded = try encode_with_limits(buffer, magic, command, payload, limits);
    assert(encoded.len == header_bytes + payload.len);
    assert(encoded.len <= frame_bytes_max);
    return encoded;
}

/// Encodes a complete wire frame into `buffer` under negotiated `limits`.
pub fn encode_with_limits(
    buffer: []u8,
    magic: [magic_bytes]u8,
    command: []const u8,
    payload: []const u8,
    limits: Limits,
) Error![]const u8 {
    limits.assert_valid();
    try validate_command_slice(command);
    if (payload.len > limits.payload_bytes_max) return error.PayloadTooLarge;

    const payload_len: u32 = @intCast(payload.len);
    const total_bytes: u32 = header_bytes + payload_len;
    if (buffer.len < total_bytes) return error.BufferTooSmall;

    const target = buffer[0..total_bytes];
    assert(!slices_overlap(target, command));
    assert(!slices_overlap(target, payload));

    @memcpy(target[0..magic_bytes], &magic);
    @memcpy(target[magic_bytes .. magic_bytes + command.len], command);
    // Explicitly zero padding bytes so stale buffer contents never leak into wire headers.
    @memset(target[magic_bytes + command.len .. magic_bytes + command_bytes], 0);
    std.mem.writeInt(u32, target[16..20], payload_len, .little);
    const checksum = payload_checksum(payload);
    @memcpy(target[20..header_bytes], &checksum);
    if (payload.len > 0) {
        @memcpy(target[header_bytes..total_bytes], payload);
    }

    assert(std.mem.eql(u8, target[0..magic_bytes], &magic));
    if (command.len < command_bytes) {
        assert(target[magic_bytes + command.len] == 0);
        assert(target[magic_bytes + command_bytes - 1] == 0);
    }
    assert(target.len == total_bytes);
    return target;
}

/// Decodes one complete wire frame from `bytes` using default protocol limits.
pub fn decode(bytes: []const u8, magic: [magic_bytes]u8) Error!Frame {
    const limits = Limits{};
    const frame = try decode_with_limits(bytes, magic, limits);
    assert(frame.consumed >= header_bytes);
    assert(frame.consumed == header_bytes + frame.payload.len);
    return frame;
}

/// Decodes one complete wire frame from `bytes` under negotiated `limits`.
pub fn decode_with_limits(
    bytes: []const u8,
    magic: [magic_bytes]u8,
    limits: Limits,
) Error!Frame {
    limits.assert_valid();
    if (bytes.len < header_bytes) return error.Truncated;

    const parsed = try parse_header(bytes[0..header_bytes], magic, limits.payload_bytes_max);
    const total_bytes: u32 = header_bytes + parsed.payload_len;
    if (bytes.len < total_bytes) return error.Truncated;

    const payload = bytes[header_bytes..total_bytes];
    const expected_checksum = payload_checksum(payload);
    if (!std.mem.eql(u8, bytes[20..header_bytes], &expected_checksum)) {
        return error.InvalidChecksum;
    }

    const command = bytes[magic_bytes .. magic_bytes + parsed.command_len];
    assert(command.len >= 1);
    assert(command.len <= command_bytes);
    assert(payload.len == parsed.payload_len);
    assert(total_bytes <= bytes.len);

    return Frame{
        .command = command,
        .payload = payload,
        .consumed = total_bytes,
    };
}

/// Returns the canonical CompactSize encoded length in bytes for `value`.
pub fn compact_size_len(value: u64) u32 {
    const result: u32 = if (value < 0xfd)
        1
    else if (value <= std.math.maxInt(u16))
        3
    else if (value <= std.math.maxInt(u32))
        5
    else
        9;
    assert(result == 1 or result == 3 or result == 5 or result == 9);
    assert(result <= 9);
    return result;
}

/// Reads a canonical CompactSize integer from the start of `bytes`.
pub fn read_compact_size(bytes: []const u8) Error!CompactSizeResult {
    if (bytes.len < 1) return error.Truncated;

    const prefix = bytes[0];
    if (prefix < 0xfd) {
        assert(compact_size_len(prefix) == 1);
        return CompactSizeResult{ .value = prefix, .consumed = 1 };
    }
    if (prefix == 0xfd) {
        if (bytes.len < 3) return error.Truncated;
        const value = std.mem.readInt(u16, bytes[1..3], .little);
        if (value < 0xfd) return error.NonCanonicalCompactSize;
        assert(compact_size_len(value) == 3);
        return CompactSizeResult{ .value = value, .consumed = 3 };
    }
    if (prefix == 0xfe) {
        if (bytes.len < 5) return error.Truncated;
        const value = std.mem.readInt(u32, bytes[1..5], .little);
        if (value <= std.math.maxInt(u16)) return error.NonCanonicalCompactSize;
        assert(compact_size_len(value) == 5);
        return CompactSizeResult{ .value = value, .consumed = 5 };
    }

    assert(prefix == 0xff);
    if (bytes.len < 9) return error.Truncated;
    const value = std.mem.readInt(u64, bytes[1..9], .little);
    if (value <= std.math.maxInt(u32)) return error.NonCanonicalCompactSize;
    assert(compact_size_len(value) == 9);
    return CompactSizeResult{ .value = value, .consumed = 9 };
}

/// Writes `value` in canonical CompactSize encoding into `buffer` and returns bytes written.
pub fn write_compact_size(buffer: []u8, value: u64) Error!u32 {
    const needed = compact_size_len(value);
    if (buffer.len < needed) return error.BufferTooSmall;

    if (value < 0xfd) {
        buffer[0] = @intCast(value);
    } else if (value <= std.math.maxInt(u16)) {
        buffer[0] = 0xfd;
        std.mem.writeInt(u16, buffer[1..3], @intCast(value), .little);
    } else if (value <= std.math.maxInt(u32)) {
        buffer[0] = 0xfe;
        std.mem.writeInt(u32, buffer[1..5], @intCast(value), .little);
    } else {
        buffer[0] = 0xff;
        std.mem.writeInt(u64, buffer[1..9], value, .little);
    }

    assert(needed >= 1);
    assert(needed <= buffer.len);
    return needed;
}

/// Reads and validates a Zcash `version` message payload under negotiated `limits`.
pub fn read_version(payload: []const u8, limits: Limits) Error!Version {
    limits.assert_valid();
    if (payload.len > limits.payload_bytes_max) return error.PayloadTooLarge;
    if (payload.len < version_fixed_prefix_bytes) return error.Truncated;

    const version = std.mem.readInt(u32, payload[0..4], .little);
    try validate_protocol_version(version, limits.min_protocol_version);

    const services = std.mem.readInt(u64, payload[4..12], .little);
    const timestamp = std.mem.readInt(i64, payload[12..20], .little);
    if (timestamp < 0) return error.InvalidTimestamp;

    const addr_recv = read_net_addr(payload[20..46]);
    const addr_from = read_net_addr(payload[46..72]);
    const nonce = std.mem.readInt(u64, payload[72..80], .little);

    const ua_len_res = try read_compact_size(payload[version_fixed_prefix_bytes..]);
    if (ua_len_res.value > limits.user_agent_bytes_max) return error.UserAgentTooLong;

    const ua_len: u32 = @intCast(ua_len_res.value);
    const ua_start: u32 = version_fixed_prefix_bytes + ua_len_res.consumed;
    const ua_end: u32 = ua_start + ua_len;
    if (payload.len < ua_end + 4) return error.Truncated;

    const user_agent = payload[ua_start..ua_end];
    const start_height = std.mem.readInt(u32, payload[ua_end .. ua_end + 4][0..4], .little);
    if (start_height > std.math.maxInt(i32)) return error.InvalidHeight;

    const relay_offset: u32 = ua_end + 4;
    const relay = try parse_optional_relay(payload[relay_offset..]);

    assert(user_agent.len <= limits.user_agent_bytes_max);
    assert(relay_offset <= payload.len);
    return Version{
        .version = version,
        .services = services,
        .timestamp = timestamp,
        .addr_recv = addr_recv,
        .addr_from = addr_from,
        .nonce = nonce,
        .user_agent = user_agent,
        .start_height = start_height,
        .relay = relay,
    };
}

/// Writes a checked Zcash `version` message payload into `buffer` under negotiated `limits`.
pub fn write_version(
    buffer: []u8,
    message: *const Version,
    limits: Limits,
) Error![]const u8 {
    limits.assert_valid();
    try validate_protocol_version(message.version, limits.min_protocol_version);
    if (message.timestamp < 0) return error.InvalidTimestamp;
    if (message.user_agent.len > limits.user_agent_bytes_max) return error.UserAgentTooLong;
    if (message.start_height > std.math.maxInt(i32)) return error.InvalidHeight;

    const ua_len: u32 = @intCast(message.user_agent.len);
    const ua_prefix_len = compact_size_len(ua_len);
    const total_bytes: u32 = version_fixed_prefix_bytes + ua_prefix_len + ua_len + 4 + 1;
    if (total_bytes > limits.payload_bytes_max) return error.PayloadTooLarge;
    if (buffer.len < total_bytes) return error.BufferTooSmall;

    const target = buffer[0..total_bytes];
    assert(!slices_overlap(target, message.user_agent));

    std.mem.writeInt(u32, target[0..4], message.version, .little);
    std.mem.writeInt(u64, target[4..12], message.services, .little);
    std.mem.writeInt(i64, target[12..20], message.timestamp, .little);
    write_net_addr(target[20..46], &message.addr_recv);
    write_net_addr(target[46..72], &message.addr_from);
    std.mem.writeInt(u64, target[72..80], message.nonce, .little);

    const written_prefix = try write_compact_size(target[version_fixed_prefix_bytes..], ua_len);
    assert(written_prefix == ua_prefix_len);

    const ua_start: u32 = version_fixed_prefix_bytes + written_prefix;
    const ua_end: u32 = ua_start + ua_len;
    if (ua_len > 0) {
        @memcpy(target[ua_start..ua_end], message.user_agent);
    }
    std.mem.writeInt(u32, target[ua_end .. ua_end + 4][0..4], message.start_height, .little);
    target[ua_end + 4] = if (message.relay) 1 else 0;

    assert(ua_end + 5 == total_bytes);
    return target;
}

/// Validates an `inv` / `getdata` / `notfound` payload in O(1) space and returns its item count.
pub fn validate_inventory(payload: []const u8, limits: Limits) Error!u32 {
    limits.assert_valid();
    if (payload.len > limits.payload_bytes_max) return error.PayloadTooLarge;

    const count_res = try read_compact_size(payload);
    if (count_res.value > limits.inventory_items_max) return error.InventoryTooLarge;

    const count: u32 = @intCast(count_res.value);
    var offset: u32 = count_res.consumed;
    assert(offset <= payload.len);
    const min_entries_bytes: u64 = @as(u64, count) * inv_hash_entry_bytes;
    if (payload.len - offset < min_entries_bytes) return error.Truncated;

    for (0..count) |_| {
        const parsed = try read_inventory_item(payload[offset..], limits.allow_wtx);
        offset += parsed.consumed;
    }

    if (offset != payload.len) return error.TrailingBytes;
    assert(count <= limits.inventory_items_max);
    assert(offset == payload.len);
    return count;
}

/// Reads an `inv` / `getdata` / `notfound` payload into caller-owned `out` under `limits`.
pub fn read_inventory(
    payload: []const u8,
    out: []InventoryItem,
    limits: Limits,
) Error![]InventoryItem {
    limits.assert_valid();
    if (payload.len > limits.payload_bytes_max) return error.PayloadTooLarge;

    const count_res = try read_compact_size(payload);
    if (count_res.value > limits.inventory_items_max) return error.InventoryTooLarge;

    const count: u32 = @intCast(count_res.value);
    var offset: u32 = count_res.consumed;
    assert(offset <= payload.len);
    const min_entries_bytes: u64 = @as(u64, count) * inv_hash_entry_bytes;
    if (payload.len - offset < min_entries_bytes) return error.Truncated;
    if (out.len < count) return error.BufferTooSmall;

    for (0..count) |index| {
        const parsed = try read_inventory_item(payload[offset..], limits.allow_wtx);
        out[index] = parsed.item;
        offset += parsed.consumed;
    }

    if (offset != payload.len) return error.TrailingBytes;
    assert(offset == payload.len);
    assert(count <= out.len);
    return out[0..count];
}

/// Writes an `inv` / `getdata` / `notfound` payload into `buffer` under negotiated `limits`.
pub fn write_inventory(
    buffer: []u8,
    items: []const InventoryItem,
    limits: Limits,
) Error![]const u8 {
    limits.assert_valid();
    if (items.len > limits.inventory_items_max) return error.InventoryTooLarge;

    const total_bytes = try inventory_encoded_bytes(items, limits);
    if (total_bytes > limits.payload_bytes_max) return error.PayloadTooLarge;
    if (buffer.len < total_bytes) return error.BufferTooSmall;

    var offset = try write_compact_size(buffer, items.len);
    for (items) |item| {
        offset += write_inventory_item(buffer[offset..], item);
    }

    assert(offset == total_bytes);
    assert(offset <= limits.payload_bytes_max);
    return buffer[0..offset];
}

/// Reads and validates a `getblocks` or `getheaders` locator payload under negotiated `limits`.
pub fn read_locator(payload: []const u8, limits: Limits) Error!BlockLocator {
    limits.assert_valid();
    if (payload.len > limits.payload_bytes_max) return error.PayloadTooLarge;
    if (payload.len < 4) return error.Truncated;

    const version = std.mem.readInt(u32, payload[0..4], .little);
    try validate_protocol_version(version, limits.min_protocol_version);

    const count_res = try read_compact_size(payload[4..]);
    if (count_res.value > limits.locator_hashes_max) return error.LocatorTooLarge;

    const hash_count: u32 = @intCast(count_res.value);
    const hashes_start: u32 = 4 + count_res.consumed;
    const hashes_bytes: u32 = hash_count * hash_bytes;
    const hashes_end: u32 = hashes_start + hashes_bytes;
    const total_bytes: u32 = hashes_end + hash_bytes;

    if (payload.len < total_bytes) return error.Truncated;
    if (payload.len > total_bytes) return error.TrailingBytes;

    const hashes = std.mem.bytesAsSlice([hash_bytes]u8, payload[hashes_start..hashes_end]);
    const stop_hash = payload[hashes_end..total_bytes][0..hash_bytes].*;

    assert(hashes.len == hash_count);
    assert(total_bytes == payload.len);
    return BlockLocator{
        .version = version,
        .hashes = hashes,
        .stop_hash = stop_hash,
    };
}

/// Writes a `getblocks` or `getheaders` locator payload into `buffer` under negotiated `limits`.
pub fn write_locator(
    buffer: []u8,
    locator: *const BlockLocator,
    limits: Limits,
) Error![]const u8 {
    limits.assert_valid();
    try validate_protocol_version(locator.version, limits.min_protocol_version);
    if (locator.hashes.len > limits.locator_hashes_max) return error.LocatorTooLarge;

    const hash_count: u32 = @intCast(locator.hashes.len);
    const count_bytes = compact_size_len(hash_count);
    const hashes_bytes: u32 = hash_count * hash_bytes;
    const total_bytes: u32 = 4 + count_bytes + hashes_bytes + hash_bytes;

    if (total_bytes > limits.payload_bytes_max) return error.PayloadTooLarge;
    if (buffer.len < total_bytes) return error.BufferTooSmall;

    const target = buffer[0..total_bytes];
    const hashes_source = std.mem.sliceAsBytes(locator.hashes);
    assert(!slices_overlap(target, hashes_source));

    std.mem.writeInt(u32, target[0..4], locator.version, .little);
    const written_count = try write_compact_size(target[4..], hash_count);
    assert(written_count == count_bytes);

    const hashes_start: u32 = 4 + written_count;
    const hashes_end: u32 = hashes_start + hashes_bytes;
    if (hashes_bytes > 0) {
        @memcpy(target[hashes_start..hashes_end], hashes_source);
    }
    @memcpy(target[hashes_end..total_bytes], &locator.stop_hash);

    assert(total_bytes == hashes_end + hash_bytes);
    return target;
}

const ParsedHeader = struct {
    command_len: u32,
    payload_len: u32,
};

fn parse_header(
    header: *const [header_bytes]u8,
    magic: [magic_bytes]u8,
    max_payload_bytes: u32,
) Error!ParsedHeader {
    assert(max_payload_bytes <= payload_bytes_max);
    if (!std.mem.eql(u8, header[0..magic_bytes], &magic)) {
        return error.InvalidMagic;
    }

    const command_field = header[magic_bytes .. magic_bytes + command_bytes];
    const command_len = try validate_command_field(command_field);
    const payload_len = std.mem.readInt(u32, header[16..20], .little);
    if (payload_len > max_payload_bytes) {
        return error.PayloadTooLarge;
    }

    assert(command_len >= 1);
    assert(command_len <= command_bytes);
    return ParsedHeader{
        .command_len = command_len,
        .payload_len = payload_len,
    };
}

fn validate_command_field(field: *const [command_bytes]u8) Error!u32 {
    var command_len: u32 = 0;
    var found_nul = false;

    for (field, 0..) |byte, index| {
        if (found_nul) {
            if (byte != 0) return error.MalformedPadding;
        } else if (byte == 0) {
            if (index == 0) return error.InvalidCommand;
            found_nul = true;
        } else if (is_valid_command_byte(byte)) {
            command_len += 1;
        } else {
            return error.InvalidCommand;
        }
    }

    assert(command_len >= 1);
    assert(command_len <= command_bytes);
    return command_len;
}

fn validate_command_slice(command: []const u8) Error!void {
    if (command.len == 0) return error.InvalidCommand;
    if (command.len > command_bytes) return error.InvalidCommand;

    for (command) |byte| {
        if (!is_valid_command_byte(byte)) return error.InvalidCommand;
    }

    assert(command.len >= 1);
    assert(command.len <= command_bytes);
}

fn is_valid_command_byte(byte: u8) bool {
    // Reject NUL, control characters, space padding (0x20), DEL (0x7f), and non-ASCII bytes.
    const valid = byte >= 0x21 and byte <= 0x7e;
    if (valid) assert(byte != 0);
    if (valid) assert(byte != ' ');
    return valid;
}

fn validate_protocol_version(version: u32, min_protocol_version: u32) Error!void {
    assert(min_protocol_version >= protocol_version_min);
    assert(min_protocol_version <= protocol_version_max);

    if (version == 0) return error.InvalidProtocolVersion;
    if (version > protocol_version_max) return error.InvalidProtocolVersion;
    if (version < min_protocol_version) return error.UnsupportedProtocolVersion;
}

fn read_net_addr(bytes: *const [net_addr_bytes]u8) NetAddr {
    const services = std.mem.readInt(u64, bytes[0..8], .little);
    const ip = bytes[8..24].*;
    // Port is encoded in network byte order (big-endian) per the Bitcoin/Zcash wire protocol.
    const port = std.mem.readInt(u16, bytes[24..26], .big);
    assert(bytes.len == net_addr_bytes);
    assert(ip.len == 16);
    return NetAddr{
        .services = services,
        .ip = ip,
        .port = port,
    };
}

fn write_net_addr(target: *[net_addr_bytes]u8, addr: *const NetAddr) void {
    assert(target.len == net_addr_bytes);
    std.mem.writeInt(u64, target[0..8], addr.services, .little);
    @memcpy(target[8..24], &addr.ip);
    std.mem.writeInt(u16, target[24..26], addr.port, .big);
    assert(std.mem.readInt(u16, target[24..26], .big) == addr.port);
}

fn parse_optional_relay(trailing: []const u8) Error!bool {
    if (trailing.len == 0) {
        return true;
    }
    if (trailing.len > 1) {
        return error.TrailingBytes;
    }

    assert(trailing.len == 1);
    const value = trailing[0];
    if (value == 0) {
        assert(trailing[0] == 0);
        return false;
    }
    if (value == 1) {
        assert(trailing[0] == 1);
        return true;
    }
    return error.InvalidBool;
}

const ParsedInventoryItem = struct {
    item: InventoryItem,
    consumed: u32,
};

fn read_inventory_item(bytes: []const u8, allow_wtx: bool) Error!ParsedInventoryItem {
    if (bytes.len < inv_type_bytes) return error.Truncated;

    const raw_type = std.mem.readInt(u32, bytes[0..inv_type_bytes], .little);
    const item_type: InventoryType = switch (raw_type) {
        @intFromEnum(InventoryType.tx) => .tx,
        @intFromEnum(InventoryType.block) => .block,
        @intFromEnum(InventoryType.filtered_block) => .filtered_block,
        @intFromEnum(InventoryType.wtx) => .wtx,
        else => return error.InvalidInventoryType,
    };

    if (item_type == .wtx) {
        if (!allow_wtx) return error.UnsupportedInventoryType;
        if (bytes.len < inv_wtx_entry_bytes) return error.Truncated;
        const wtx = WtxId{
            .txid = bytes[4..36].*,
            .auth_digest = bytes[36..68].*,
        };
        assert(inv_wtx_entry_bytes == 68);
        assert(bytes.len >= inv_wtx_entry_bytes);
        return ParsedInventoryItem{
            .item = .{ .wtx = wtx },
            .consumed = inv_wtx_entry_bytes,
        };
    }

    if (bytes.len < inv_hash_entry_bytes) return error.Truncated;
    const hash = bytes[4..36].*;
    assert(inv_hash_entry_bytes == 36);
    assert(bytes.len >= inv_hash_entry_bytes);

    const item: InventoryItem = switch (item_type) {
        .tx => .{ .tx = hash },
        .block => .{ .block = hash },
        .filtered_block => .{ .filtered_block = hash },
        .wtx => unreachable,
    };
    return ParsedInventoryItem{ .item = item, .consumed = inv_hash_entry_bytes };
}

fn inventory_encoded_bytes(items: []const InventoryItem, limits: Limits) Error!u32 {
    limits.assert_valid();
    assert(items.len <= limits.inventory_items_max);

    var total: u32 = compact_size_len(items.len);
    for (items) |item| {
        if (item == .wtx) {
            if (!limits.allow_wtx) return error.UnsupportedInventoryType;
            total += inv_wtx_entry_bytes;
        } else {
            total += inv_hash_entry_bytes;
        }
    }

    assert(total >= 1);
    return total;
}

fn write_inventory_item(target: []u8, item: InventoryItem) u32 {
    const tag: u32 = @intFromEnum(item);
    switch (item) {
        .tx, .block, .filtered_block => |hash| {
            assert(target.len >= inv_hash_entry_bytes);
            std.mem.writeInt(u32, target[0..4], tag, .little);
            @memcpy(target[4..36], &hash);
            assert(std.mem.readInt(u32, target[0..4], .little) == tag);
            return inv_hash_entry_bytes;
        },
        .wtx => |wtx| {
            assert(target.len >= inv_wtx_entry_bytes);
            std.mem.writeInt(u32, target[0..4], tag, .little);
            @memcpy(target[4..36], &wtx.txid);
            @memcpy(target[36..68], &wtx.auth_digest);
            assert(std.mem.readInt(u32, target[0..4], .little) == tag);
            return inv_wtx_entry_bytes;
        },
    }
}

fn slices_overlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const a_end = a_start + a.len;
    const b_start = @intFromPtr(b.ptr);
    const b_end = b_start + b.len;
    assert(a_end > a_start);
    assert(b_end > b_start);
    return a_start < b_end and b_start < a_end;
}

// ============================================================================
// Tests: known-answer vectors, boundary checks, real blocks, and property fuzzing.
// ============================================================================

const testing = std.testing;

test "known-answer empty verack frames across networks and zeroed padding" {
    // SHA256(SHA256(""))[0..4] == 5d f6 e0 e2.
    const empty_checksum = [4]u8{ 0x5d, 0xf6, 0xe0, 0xe2 };
    try testing.expectEqualSlices(u8, &empty_checksum, &payload_checksum(""));

    const expected_mainnet = [_]u8{
        0x24, 0xe9, 0x27, 0x64,
        'v',  'e',  'r',  'a',
        'c',  'k',  0,    0,
        0,    0,    0,    0,
        0x00, 0x00, 0x00, 0x00,
        0x5d, 0xf6, 0xe0, 0xe2,
    };
    // Pre-fill buffer with 0xff to prove encode zeroes all command padding bytes.
    var buffer = [_]u8{0xff} ** 64;
    const encoded = try encode(&buffer, magic_mainnet, "verack", "");
    try testing.expectEqualSlices(u8, &expected_mainnet, encoded);
    const small_err = encode(buffer[0..23], magic_mainnet, "verack", "");
    try testing.expectError(error.BufferTooSmall, small_err);

    try testing.expectEqual(@as(u32, 24), try frame_size(encoded, magic_mainnet));
    const decoded = try decode(encoded, magic_mainnet);
    try testing.expectEqualStrings("verack", decoded.command);
    try testing.expectEqual(@as(usize, 0), decoded.payload.len);
    try testing.expectEqual(@as(u32, 24), decoded.consumed);

    // Same payload on testnet and regtest must reject mismatched magic.
    const encoded_testnet = try encode(&buffer, magic_testnet, "getaddr", "");
    try testing.expectError(error.InvalidMagic, frame_size(encoded_testnet, magic_mainnet));
    try testing.expectError(error.InvalidMagic, decode(encoded_testnet, magic_regtest));
    const decoded_testnet = try decode(encoded_testnet, magic_testnet);
    try testing.expectEqualStrings("getaddr", decoded_testnet.command);
}

test "unknown valid commands accepted and malformed padding rejected" {
    var buffer: [64]u8 = undefined;
    const valid_commands = [_][]const u8{
        "a",
        "addrv2",
        "sendaddrv2",
        "x-custom_01!",
    };
    for (valid_commands) |cmd| {
        const frame_bytes = try encode(&buffer, magic_mainnet, cmd, "ok");
        const frame = try decode(frame_bytes, magic_mainnet);
        try testing.expectEqualStrings(cmd, frame.command);
        try testing.expectEqualStrings("ok", frame.payload);
    }

    // Encode rejects empty, oversized, space-containing, control, and non-ASCII commands.
    const bad_cmds = [_][]const u8{
        "",
        "1234567890123",
        "ping ",
        "ping\x00",
        "ping\x7f",
        "ping\x80",
    };
    for (bad_cmds) |bad| {
        try testing.expectError(error.InvalidCommand, encode(&buffer, magic_mainnet, bad, ""));
    }

    // Decode and frame_size reject non-zero bytes after NUL and all-NUL commands.
    var raw = (try encode(&buffer, magic_mainnet, "ping", ""))[0..header_bytes].*;
    raw[10] = 'x';
    try testing.expectError(error.MalformedPadding, frame_size(&raw, magic_mainnet));
    try testing.expectError(error.MalformedPadding, decode(&raw, magic_mainnet));

    raw[10] = 0;
    raw[15] = 1;
    try testing.expectError(error.MalformedPadding, decode(&raw, magic_mainnet));

    var space_padded = (try encode(&buffer, magic_mainnet, "ping", ""))[0..header_bytes].*;
    @memset(space_padded[8..16], ' ');
    try testing.expectError(error.InvalidCommand, decode(&space_padded, magic_mainnet));

    var empty_cmd = (try encode(&buffer, magic_mainnet, "ping", ""))[0..header_bytes].*;
    @memset(empty_cmd[4..16], 0);
    try testing.expectError(error.InvalidCommand, decode(&empty_cmd, magic_mainnet));
}

test "frame truncation, streaming multi-frame decode, checksum, and payload caps" {
    var buffer: [256]u8 = undefined;
    const first = try encode(buffer[0..128], magic_mainnet, "ping", "12345678");
    const first_len: u32 = @intCast(first.len);
    const second = try encode(buffer[first_len..], magic_mainnet, "pong", "abcdefgh");
    const stream = buffer[0 .. first_len + second.len];

    // Every strict prefix of the first frame must return error.Truncated on decode.
    for (0..first_len) |cut| {
        if (cut < header_bytes) {
            try testing.expectError(error.Truncated, frame_size(stream[0..cut], magic_mainnet));
        } else {
            const sized = try frame_size(stream[0..cut], magic_mainnet);
            try testing.expectEqual(first_len, sized);
        }
        try testing.expectError(error.Truncated, decode(stream[0..cut], magic_mainnet));
    }

    // Sequential streaming decode consumes exact frame boundaries.
    const f1 = try decode(stream, magic_mainnet);
    try testing.expectEqualStrings("ping", f1.command);
    try testing.expectEqualStrings("12345678", f1.payload);
    try testing.expectEqual(first_len, f1.consumed);

    const f2 = try decode(stream[f1.consumed..], magic_mainnet);
    try testing.expectEqualStrings("pong", f2.command);
    try testing.expectEqualStrings("abcdefgh", f2.payload);
    try testing.expectEqual(stream.len, f1.consumed + f2.consumed);

    // Corrupted payload byte fails closed with InvalidChecksum.
    var corrupted = stream[0..32].*;
    corrupted[24] ^= 0x01;
    try testing.expectError(error.InvalidChecksum, decode(&corrupted, magic_mainnet));

    // Oversized length in header fails immediately at frame_size without u32 overflow.
    var huge_hdr = stream[0..header_bytes].*;
    std.mem.writeInt(u32, huge_hdr[16..20], payload_bytes_max + 1, .little);
    try testing.expectError(error.PayloadTooLarge, frame_size(&huge_hdr, magic_mainnet));
    std.mem.writeInt(u32, huge_hdr[16..20], std.math.maxInt(u32), .little);
    try testing.expectError(error.PayloadTooLarge, frame_size(&huge_hdr, magic_mainnet));

    // Both pre-WTX and post-WTX negotiated limits enforce the 2 MiB message ceiling.
    const pre_wtx = try negotiate_limits(
        protocol_version_nu7_mainnet,
        protocol_version_wtx - 1,
        protocol_version_min,
    );
    try testing.expectEqual(payload_bytes_max, pre_wtx.payload_bytes_max);
    std.mem.writeInt(u32, huge_hdr[16..20], payload_bytes_max, .little);
    try testing.expectEqual(
        frame_bytes_max,
        try frame_size_with_limits(&huge_hdr, magic_mainnet, pre_wtx),
    );
    std.mem.writeInt(u32, huge_hdr[16..20], payload_bytes_max + 1, .little);
    const over_err = frame_size_with_limits(&huge_hdr, magic_mainnet, pre_wtx);
    try testing.expectError(error.PayloadTooLarge, over_err);
}

test "real mainnet blocks 0 through 9 frame round-trip" {
    const blocks = [_][]const u8{
        @embedFile("../testdata/mainnet/main-0.bin"),
        @embedFile("../testdata/mainnet/main-1.bin"),
        @embedFile("../testdata/mainnet/main-2.bin"),
        @embedFile("../testdata/mainnet/main-3.bin"),
        @embedFile("../testdata/mainnet/main-4.bin"),
        @embedFile("../testdata/mainnet/main-5.bin"),
        @embedFile("../testdata/mainnet/main-6.bin"),
        @embedFile("../testdata/mainnet/main-7.bin"),
        @embedFile("../testdata/mainnet/main-8.bin"),
        @embedFile("../testdata/mainnet/main-9.bin"),
    };

    var buffer: [4096]u8 = undefined;
    for (blocks) |block_bytes| {
        const framed = try encode(&buffer, magic_mainnet, "block", block_bytes);
        const expected_len: u32 = @intCast(framed.len);
        try testing.expectEqual(expected_len, try frame_size(framed, magic_mainnet));
        const decoded = try decode(framed, magic_mainnet);
        try testing.expectEqualStrings("block", decoded.command);
        try testing.expectEqualSlices(u8, block_bytes, decoded.payload);
        try testing.expectEqual(expected_len, decoded.consumed);
    }
}

test "maximum 2 MiB frame and inventory protocol ceilings" {
    const Static = struct {
        var payload_buf: [payload_bytes_max + 1]u8 = undefined;
        var frame_buf: [frame_bytes_max]u8 = undefined;
    };
    const limits = Limits{};

    // Exact 2 MiB (2,097,152-byte) payload round-trips; 2 MiB + 1 byte is rejected.
    @memset(Static.payload_buf[0..payload_bytes_max], 0xa5);
    const max_slice = Static.payload_buf[0..payload_bytes_max];
    const framed = try encode(&Static.frame_buf, magic_mainnet, "block", max_slice);
    try testing.expectEqual(@as(usize, frame_bytes_max), framed.len);
    const decoded = try decode(framed, magic_mainnet);
    try testing.expectEqual(@as(u32, frame_bytes_max), decoded.consumed);
    try testing.expectEqual(@as(usize, payload_bytes_max), decoded.payload.len);

    const over_err = encode(&Static.frame_buf, magic_mainnet, "block", &Static.payload_buf);
    try testing.expectError(error.PayloadTooLarge, over_err);

    // Exact 50,000 36-byte entries fit in 2 MiB and validate; 50,001 is rejected.
    const tx_prefix = try write_compact_size(&Static.payload_buf, inventory_items_max);
    var offset: u32 = tx_prefix;
    for (0..inventory_items_max) |_| {
        std.mem.writeInt(u32, Static.payload_buf[offset .. offset + 4][0..4], 1, .little);
        @memset(Static.payload_buf[offset + 4 .. offset + inv_hash_entry_bytes], 0x3c);
        offset += inv_hash_entry_bytes;
    }
    try testing.expectEqual(
        inventory_items_max,
        try validate_inventory(Static.payload_buf[0..offset], limits),
    );
    _ = try write_compact_size(&Static.payload_buf, inventory_items_max + 1);
    const over_inv = validate_inventory(Static.payload_buf[0..offset], limits);
    try testing.expectError(error.InventoryTooLarge, over_inv);

    // Exact 30,840 MSG_WTX entries fit in 2 MiB; 30,841 exceeds payload_bytes_max.
    const max_wtx_items: u32 = 30_840;
    const wtx_prefix = try write_compact_size(&Static.payload_buf, max_wtx_items);
    offset = wtx_prefix;
    for (0..max_wtx_items) |_| {
        std.mem.writeInt(u32, Static.payload_buf[offset .. offset + 4][0..4], 5, .little);
        @memset(Static.payload_buf[offset + 4 .. offset + inv_wtx_entry_bytes], 0x5c);
        offset += inv_wtx_entry_bytes;
    }
    try testing.expectEqual(
        max_wtx_items,
        try validate_inventory(Static.payload_buf[0..offset], limits),
    );
    try testing.expectError(
        error.PayloadTooLarge,
        validate_inventory(&Static.payload_buf, limits),
    );
}

test "compact size canonical boundaries and non-canonical rejections" {
    const cases = [_]struct { value: u64, encoded: []const u8 }{
        .{ .value = 0, .encoded = &.{0x00} },
        .{ .value = 252, .encoded = &.{0xfc} },
        .{ .value = 253, .encoded = &.{ 0xfd, 0xfd, 0x00 } },
        .{ .value = 65_535, .encoded = &.{ 0xfd, 0xff, 0xff } },
        .{ .value = 65_536, .encoded = &.{ 0xfe, 0x00, 0x00, 0x01, 0x00 } },
        .{ .value = 0xffff_ffff, .encoded = &.{ 0xfe, 0xff, 0xff, 0xff, 0xff } },
        .{
            .value = 0x1_0000_0000,
            .encoded = &.{ 0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00 },
        },
        .{
            .value = std.math.maxInt(u64),
            .encoded = &.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
        },
    };

    var buf: [16]u8 = undefined;
    for (cases) |c| {
        const written = try write_compact_size(&buf, c.value);
        try testing.expectEqual(@as(u32, @intCast(c.encoded.len)), written);
        try testing.expectEqualSlices(u8, c.encoded, buf[0..written]);
        const read = try read_compact_size(buf[0..written]);
        try testing.expectEqual(c.value, read.value);
        try testing.expectEqual(written, read.consumed);
        for (0..c.encoded.len) |cut| {
            try testing.expectError(error.Truncated, read_compact_size(c.encoded[0..cut]));
            try testing.expectError(error.BufferTooSmall, write_compact_size(buf[0..cut], c.value));
        }
    }

    const non_canonical = [_][]const u8{
        &.{ 0xfd, 0x00, 0x00 },
        &.{ 0xfd, 0xfc, 0x00 },
        &.{ 0xfe, 0xff, 0xff, 0x00, 0x00 },
        &.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00 },
    };
    for (non_canonical) |bad| {
        try testing.expectError(error.NonCanonicalCompactSize, read_compact_size(bad));
    }
}

test "known-answer version payload encoding, optional relay, and boundary errors" {
    const limits = Limits{};
    const msg = Version{
        .version = protocol_version_nu7_mainnet,
        .services = service_network | service_bloom,
        .timestamp = 1_700_000_000,
        .addr_recv = NetAddr.ipv4(service_network, .{ 127, 0, 0, 1 }, 8233),
        .addr_from = NetAddr.ipv4(service_none, .{ 10, 0, 0, 2 }, 18233),
        .nonce = 0x0102_0304_0506_0708,
        .user_agent = "/Zakura:0.1.0/",
        .start_height = 3_543_405,
        .relay = false,
    };

    var buffer: [512]u8 = undefined;
    const encoded = try write_version(&buffer, &msg, limits);
    // 80 fixed prefix + 1 compact size + 14 user_agent + 4 height + 1 relay = 100 bytes.
    try testing.expectEqual(@as(usize, 100), encoded.len);
    // Verify big-endian port encoding: 8233 == 0x2029, 18233 == 0x4739.
    try testing.expectEqual(@as(u8, 0x20), encoded[44]);
    try testing.expectEqual(@as(u8, 0x29), encoded[45]);
    try testing.expectEqual(@as(u8, 0x47), encoded[70]);
    try testing.expectEqual(@as(u8, 0x39), encoded[71]);
    try testing.expectEqual(@as(u8, 0x00), encoded[99]);

    const decoded = try read_version(encoded, limits);
    try testing.expectEqualDeep(msg, decoded);

    // Every prefix shorter than 99 bytes truncates; 99 bytes omits relay (defaults to true).
    for (0..99) |cut| {
        try testing.expectError(error.Truncated, read_version(encoded[0..cut], limits));
    }
    const omitted_relay = try read_version(encoded[0..99], limits);
    try testing.expectEqual(true, omitted_relay.relay);

    // Non-boolean relay value and trailing bytes must fail closed.
    var bad_relay: [101]u8 = undefined;
    @memcpy(bad_relay[0..100], encoded);
    bad_relay[99] = 2;
    try testing.expectError(error.InvalidBool, read_version(bad_relay[0..100], limits));
    bad_relay[99] = 1;
    bad_relay[100] = 0;
    try testing.expectError(error.TrailingBytes, read_version(&bad_relay, limits));
}

test "version field range rejections and negotiated minimum protocol versions" {
    const limits = Limits{};
    const base = Version{
        .version = protocol_version_nu7_mainnet,
        .services = service_network,
        .timestamp = 1_700_000_000,
        .addr_recv = NetAddr.ipv4(service_network, .{ 127, 0, 0, 1 }, 8233),
        .addr_from = NetAddr.ipv4(service_none, .{ 127, 0, 0, 1 }, 8233),
        .nonce = 42,
        .user_agent = "",
        .start_height = 0,
        .relay = true,
    };
    var buffer: [512]u8 = undefined;

    // User agent boundaries: 252, 253 (3-byte CompactSize), 256 valid; 257 rejected.
    const ua_257 = [_]u8{'z'} ** (user_agent_bytes_max + 1);
    for ([_]usize{ 0, 252, 253, user_agent_bytes_max }) |ua_len| {
        var m = base;
        m.user_agent = ua_257[0..ua_len];
        const out = try write_version(&buffer, &m, limits);
        const back = try read_version(out, limits);
        try testing.expectEqualSlices(u8, m.user_agent, back.user_agent);
    }
    var over_ua = base;
    over_ua.user_agent = &ua_257;
    try testing.expectError(error.UserAgentTooLong, write_version(&buffer, &over_ua, limits));

    // Invalid protocol version, timestamp, height, and unsupported upgrade version fail closed.
    var bad = base;
    bad.version = 0;
    try testing.expectError(error.InvalidProtocolVersion, write_version(&buffer, &bad, limits));
    bad.version = 0x8000_0000;
    try testing.expectError(error.InvalidProtocolVersion, write_version(&buffer, &bad, limits));
    bad.version = protocol_version_min - 1;
    try testing.expectError(error.UnsupportedProtocolVersion, write_version(&buffer, &bad, limits));

    bad = base;
    bad.timestamp = -1;
    try testing.expectError(error.InvalidTimestamp, write_version(&buffer, &bad, limits));
    bad = base;
    bad.start_height = 0x8000_0000;
    try testing.expectError(error.InvalidHeight, write_version(&buffer, &bad, limits));

    // NU7 node rejects pre-NU7 peer during negotiation and strict read_version.
    const nu7_only = Limits{ .min_protocol_version = protocol_version_nu7_mainnet };
    const neg_err = negotiate_limits(
        protocol_version_nu7_mainnet,
        protocol_version_nu6_mainnet,
        protocol_version_nu7_mainnet,
    );
    try testing.expectError(error.UnsupportedProtocolVersion, neg_err);

    const encoded_nu6 = try write_version(&buffer, &Version{
        .version = protocol_version_nu6_mainnet,
        .services = base.services,
        .timestamp = base.timestamp,
        .addr_recv = base.addr_recv,
        .addr_from = base.addr_from,
        .nonce = base.nonce,
        .user_agent = base.user_agent,
        .start_height = base.start_height,
        .relay = base.relay,
    }, limits);
    try testing.expectError(error.UnsupportedProtocolVersion, read_version(encoded_nu6, nu7_only));
}

test "inventory mixed types, ZIP 239 WTX negotiation, and invalid type rejection" {
    const items = [_]InventoryItem{
        .{ .tx = [_]u8{0x11} ** hash_bytes },
        .{ .block = [_]u8{0x22} ** hash_bytes },
        .{ .filtered_block = [_]u8{0x33} ** hash_bytes },
        .{ .wtx = .{
            .txid = [_]u8{0x44} ** hash_bytes,
            .auth_digest = [_]u8{0x55} ** hash_bytes,
        } },
    };

    const wtx_limits = try negotiate_limits(
        protocol_version_nu7_mainnet,
        protocol_version_wtx,
        protocol_version_min,
    );
    try testing.expect(wtx_limits.allow_wtx);

    var buf: [512]u8 = undefined;
    const encoded = try write_inventory(&buf, &items, wtx_limits);
    // 1 count + 3 * 36 + 68 = 177 bytes.
    try testing.expectEqual(@as(usize, 177), encoded.len);
    try testing.expectEqual(@as(u32, 4), try validate_inventory(encoded, wtx_limits));

    var decoded_buf: [8]InventoryItem = undefined;
    const decoded = try read_inventory(encoded, &decoded_buf, wtx_limits);
    try testing.expectEqualSlices(InventoryItem, &items, decoded);

    // Every strict prefix truncates; one trailing byte is rejected.
    for (0..encoded.len) |cut| {
        try testing.expectError(error.Truncated, validate_inventory(encoded[0..cut], wtx_limits));
    }
    var trailing: [178]u8 = undefined;
    @memcpy(trailing[0..177], encoded);
    trailing[177] = 0;
    try testing.expectError(error.TrailingBytes, validate_inventory(&trailing, wtx_limits));

    // Pre-ZIP-239 negotiated peer must reject MSG_WTX on both read and write.
    const pre_wtx = try negotiate_limits(
        protocol_version_nu7_mainnet,
        protocol_version_wtx - 1,
        protocol_version_min,
    );
    try testing.expect(!pre_wtx.allow_wtx);
    try testing.expectError(error.UnsupportedInventoryType, write_inventory(&buf, &items, pre_wtx));
    try testing.expectError(error.UnsupportedInventoryType, validate_inventory(encoded, pre_wtx));
    const read_err = read_inventory(encoded, &decoded_buf, pre_wtx);
    try testing.expectError(error.UnsupportedInventoryType, read_err);

    // Unrecognized inventory types (0 and 4) and undersized output buffers fail cleanly.
    var bad_type = [_]u8{0} ** 37;
    bad_type[0] = 1;
    try testing.expectError(error.InvalidInventoryType, validate_inventory(&bad_type, wtx_limits));
    std.mem.writeInt(u32, bad_type[1..5], 4, .little);
    try testing.expectError(error.InvalidInventoryType, validate_inventory(&bad_type, wtx_limits));

    var small_out: [3]InventoryItem = undefined;
    try testing.expectError(error.BufferTooSmall, read_inventory(encoded, &small_out, wtx_limits));
}

test "locator getblocks and getheaders read/write and ceiling checks" {
    const limits = Limits{};
    const hashes = [_][hash_bytes]u8{
        [_]u8{0xaa} ** hash_bytes,
        [_]u8{0xbb} ** hash_bytes,
    };
    const stop_hash = [_]u8{0xcc} ** hash_bytes;
    const locator = BlockLocator{
        .version = protocol_version_nu7_mainnet,
        .hashes = &hashes,
        .stop_hash = stop_hash,
    };

    var buf: [4096]u8 = undefined;
    const encoded = try write_locator(&buf, &locator, limits);
    // 4 version + 1 count + 2 * 32 hashes + 32 stop = 101 bytes.
    try testing.expectEqual(@as(usize, 101), encoded.len);

    const decoded = try read_locator(encoded, limits);
    try testing.expectEqual(locator.version, decoded.version);
    try testing.expectEqualSlices([hash_bytes]u8, locator.hashes, decoded.hashes);
    try testing.expectEqualSlices(u8, &stop_hash, &decoded.stop_hash);

    // Every strict prefix truncates; one extra byte triggers TrailingBytes.
    for (0..encoded.len) |cut| {
        try testing.expectError(error.Truncated, read_locator(encoded[0..cut], limits));
    }
    var trailing: [102]u8 = undefined;
    @memcpy(trailing[0..101], encoded);
    trailing[101] = 0;
    try testing.expectError(error.TrailingBytes, read_locator(&trailing, limits));

    // Exact maximum (101 hashes) succeeds; 102 hashes fails; custom negotiated cap enforced.
    const max_hashes = [_][hash_bytes]u8{[_]u8{0x5a} ** hash_bytes} ** locator_hashes_max;
    const over_hashes = [_][hash_bytes]u8{[_]u8{0x5a} ** hash_bytes} ** (locator_hashes_max + 1);
    const max_loc = BlockLocator{
        .version = protocol_version_min,
        .hashes = &max_hashes,
        .stop_hash = [_]u8{0} ** hash_bytes,
    };
    const max_encoded = try write_locator(&buf, &max_loc, limits);
    const max_decoded = try read_locator(max_encoded, limits);
    try testing.expectEqual(@as(usize, locator_hashes_max), max_decoded.hashes.len);

    const small_limits = Limits{ .locator_hashes_max = 1 };
    try testing.expectError(error.LocatorTooLarge, read_locator(encoded, small_limits));
    const over_loc = BlockLocator{
        .version = protocol_version_min,
        .hashes = &over_hashes,
        .stop_hash = [_]u8{0} ** hash_bytes,
    };
    try testing.expectError(error.LocatorTooLarge, write_locator(&buf, &over_loc, limits));
}

test "seeded property test for frames, bit-flips, and arbitrary byte fuzzing" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_0001);
    const rand = prng.random();

    var cmd_buf: [command_bytes]u8 = undefined;
    var payload_buf: [512]u8 = undefined;
    var frame_buf: [header_bytes + 512]u8 = undefined;
    var mut_buf: [header_bytes + 512]u8 = undefined;

    for (0..250) |_| {
        var magic: [magic_bytes]u8 = undefined;
        rand.bytes(&magic);
        const cmd_len = rand.intRangeAtMost(usize, 1, command_bytes);
        for (0..cmd_len) |i| {
            cmd_buf[i] = rand.intRangeAtMost(u8, 0x21, 0x7e);
        }
        const payload_len = rand.intRangeAtMost(usize, 0, payload_buf.len);
        rand.bytes(payload_buf[0..payload_len]);

        const cmd = cmd_buf[0..cmd_len];
        const payload = payload_buf[0..payload_len];
        const framed = try encode(&frame_buf, magic, cmd, payload);
        const expected_size = try frame_size(framed[0..header_bytes], magic);
        try testing.expectEqual(@as(u32, @intCast(framed.len)), expected_size);

        const decoded = try decode(framed, magic);
        try testing.expectEqualStrings(cmd, decoded.command);
        try testing.expectEqualSlices(u8, payload, decoded.payload);
        try testing.expectEqual(expected_size, decoded.consumed);

        // Single-bit flip in magic, length, checksum, or payload must fail decode.
        const flip_idx = rand.intRangeLessThan(usize, 0, framed.len);
        @memcpy(mut_buf[0..framed.len], framed);
        mut_buf[flip_idx] ^= @as(u8, 1) << rand.intRangeAtMost(u3, 0, 7);
        if (flip_idx < 4 or flip_idx >= 16) {
            try testing.expect(std.meta.isError(decode(mut_buf[0..framed.len], magic)));
        }
    }

    // Arbitrary random bytes must never panic or violate assertions in any decoder.
    var fuzz_buf: [256]u8 = undefined;
    var inv_out: [64]InventoryItem = undefined;
    const limits = Limits{};
    for (0..500) |_| {
        const len = rand.intRangeAtMost(usize, 0, fuzz_buf.len);
        rand.bytes(fuzz_buf[0..len]);
        const sample = fuzz_buf[0..len];
        _ = frame_size(sample, magic_mainnet) catch {};
        _ = decode(sample, magic_mainnet) catch {};
        _ = read_version(sample, limits) catch {};
        _ = validate_inventory(sample, limits) catch {};
        _ = read_inventory(sample, &inv_out, limits) catch {};
        _ = read_locator(sample, limits) catch {};
    }
}

test "seeded property test for version payload round-trips" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_0002);
    const rand = prng.random();

    var wire_buf: [512]u8 = undefined;
    var ua_buf: [user_agent_bytes_max]u8 = undefined;

    for (0..200) |_| {
        const peer_ver = rand.intRangeAtMost(
            u32,
            protocol_version_min,
            protocol_version_nu7_mainnet,
        );
        const limits = try negotiate_limits(
            protocol_version_nu7_mainnet,
            peer_ver,
            protocol_version_min,
        );

        const ua_len = rand.intRangeAtMost(usize, 0, user_agent_bytes_max);
        rand.bytes(ua_buf[0..ua_len]);
        var ip_recv: [16]u8 = undefined;
        var ip_from: [16]u8 = undefined;
        rand.bytes(&ip_recv);
        rand.bytes(&ip_from);
        const msg = Version{
            .version = limits.protocol_version,
            .services = rand.int(u64),
            .timestamp = rand.intRangeAtMost(i64, 0, 4_000_000_000),
            .addr_recv = .{ .services = rand.int(u64), .ip = ip_recv, .port = rand.int(u16) },
            .addr_from = .{ .services = rand.int(u64), .ip = ip_from, .port = rand.int(u16) },
            .nonce = rand.int(u64),
            .user_agent = ua_buf[0..ua_len],
            .start_height = rand.intRangeAtMost(u32, 0, std.math.maxInt(i32)),
            .relay = rand.boolean(),
        };

        const encoded = try write_version(&wire_buf, &msg, limits);
        const decoded = try read_version(encoded, limits);
        try testing.expectEqualDeep(msg, decoded);

        const cut = rand.intRangeLessThan(usize, 0, encoded.len - 1);
        try testing.expectError(error.Truncated, read_version(encoded[0..cut], limits));
    }
}

test "seeded property test for inventory and locator round-trips" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_0003);
    const rand = prng.random();

    var wire_buf: [4096]u8 = undefined;
    var inv_in: [32]InventoryItem = undefined;
    var inv_out: [32]InventoryItem = undefined;
    var loc_hashes: [32][hash_bytes]u8 = undefined;

    for (0..200) |_| {
        const peer_ver = rand.intRangeAtMost(
            u32,
            protocol_version_min,
            protocol_version_nu7_mainnet,
        );
        const limits = try negotiate_limits(
            protocol_version_nu7_mainnet,
            peer_ver,
            protocol_version_min,
        );

        const inv_count = rand.intRangeAtMost(usize, 0, inv_in.len);
        const type_max: u8 = if (limits.allow_wtx) 3 else 2;
        for (0..inv_count) |i| {
            var h: [hash_bytes]u8 = undefined;
            rand.bytes(&h);
            inv_in[i] = switch (rand.intRangeAtMost(u8, 0, type_max)) {
                0 => .{ .tx = h },
                1 => .{ .block = h },
                2 => .{ .filtered_block = h },
                3 => blk: {
                    var auth: [hash_bytes]u8 = undefined;
                    rand.bytes(&auth);
                    break :blk .{ .wtx = .{ .txid = h, .auth_digest = auth } };
                },
                else => unreachable,
            };
        }
        const inv_bytes = try write_inventory(&wire_buf, inv_in[0..inv_count], limits);
        const inv_validated = try validate_inventory(inv_bytes, limits);
        try testing.expectEqual(@as(u32, @intCast(inv_count)), inv_validated);
        const inv_read = try read_inventory(inv_bytes, &inv_out, limits);
        try testing.expectEqualSlices(InventoryItem, inv_in[0..inv_count], inv_read);

        const loc_count = rand.intRangeAtMost(usize, 0, loc_hashes.len);
        for (0..loc_count) |i| {
            rand.bytes(&loc_hashes[i]);
        }
        var stop: [hash_bytes]u8 = undefined;
        rand.bytes(&stop);
        const locator = BlockLocator{
            .version = limits.protocol_version,
            .hashes = loc_hashes[0..loc_count],
            .stop_hash = stop,
        };
        const loc_bytes = try write_locator(&wire_buf, &locator, limits);
        const loc_read = try read_locator(loc_bytes, limits);
        try testing.expectEqual(locator.version, loc_read.version);
        try testing.expectEqualSlices([hash_bytes]u8, locator.hashes, loc_read.hashes);
        try testing.expectEqualSlices(u8, &locator.stop_hash, &loc_read.stop_hash);
    }
}
