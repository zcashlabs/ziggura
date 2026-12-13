//! Native QUIC version 1 (RFC 9000 / RFC 9001) packet codecs, packet protection, and
//! bounded frame codecs for local Zakura v2 QUIC interoperability.
//!
//! Provenance:
//! - Wire formats, packet-number reconstruction, initial salts, Retry AEAD key/nonce, and
//!   Appendix A known-answer vectors follow IETF RFC 9000 and RFC 9001 (May 2021), published
//!   under the IETF Trust Legal Provisions / Simplified BSD License.
//! - Zero sockets, zero network I/O, zero TLS state machine, and zero heap allocation in core.

const std = @import("std");
const assert = std.debug.assert;

pub const varint = @import("quic_wire_varint.zig");
pub const crypto = @import("quic_wire_crypto.zig");
pub const frame = @import("quic_wire_frame.zig");

pub const PacketKeys = crypto.PacketKeys;
pub const InitialSecrets = crypto.InitialSecrets;
pub const PacketSpace = frame.PacketSpace;
pub const Frame = frame.Frame;

/// QUIC protocol version constants (RFC 9000 Section 15).
pub const version_negotiation: u32 = 0x0000_0000;
pub const version_1: u32 = 0x0000_0001;
pub const max_cid_bytes: u8 = 20;
pub const min_initial_datagram_bytes: u32 = 1_200;
pub const min_protected_pn_plus_ciphertext: usize = 4 + crypto.hp_sample_bytes;

comptime {
    assert(version_1 == 1);
    assert(version_negotiation == 0);
    assert(max_cid_bytes == crypto.max_cid_bytes);
    assert(min_protected_pn_plus_ciphertext == 20);
}

/// Unified explicit error set for QUIC v1 packet parsing, protection, and framing.
pub const Error = varint.VarIntError || crypto.CryptoError || frame.FrameError || error{
    EmptyRetryToken,
    InvalidFixedBit,
    InvalidHeaderForm,
    InvalidPacketType,
    InvalidVersionNegotiation,
    UnsupportedVersion,
};

/// Top-level QUIC packet classification from the unprotected header prefix.
pub const PacketKind = enum(u8) {
    initial = 0,
    zero_rtt = 1,
    handshake = 2,
    retry = 3,
    version_negotiation = 4,
    short = 5,
};

/// QUIC v1 Long Header packet type bits (`(first_byte >> 4) & 0x03`, RFC 9000 Section 17.2).
pub const LongPacketType = enum(u2) {
    initial = 0,
    zero_rtt = 1,
    handshake = 2,
    retry = 3,

    pub fn space(self: LongPacketType) ?PacketSpace {
        return switch (self) {
            .initial => .initial,
            .handshake => .handshake,
            .zero_rtt => .application,
            .retry => null,
        };
    }
};

/// Parsed unprotected prefix of an Initial, 0-RTT, or Handshake Long Header packet.
pub const LongHeader = struct {
    packet_type: LongPacketType,
    version: u32,
    dcid: []const u8,
    scid: []const u8,
    token: []const u8,
    pn_offset: u32,
    payload_len: u32,
    total_len: u32,
};

/// Parsed unprotected prefix of a 1-RTT Short Header packet (RFC 9000 Section 17.3).
pub const ShortHeader = struct {
    spin_bit: bool,
    dcid: []const u8,
    pn_offset: u32,
};

/// Parsed Version Negotiation packet (RFC 9000 Section 17.2.1).
pub const VersionNegotiationPacket = struct {
    dcid: []const u8,
    scid: []const u8,
    versions_bytes: []const u8,

    pub fn version_count(self: VersionNegotiationPacket) u32 {
        assert(self.versions_bytes.len % 4 == 0);
        return @intCast(@divExact(self.versions_bytes.len, 4));
    }

    pub fn version_at(self: VersionNegotiationPacket, index: u32) u32 {
        assert(index < self.version_count());
        const off = index * 4;
        assert(off + 4 <= self.versions_bytes.len);
        return std.mem.readInt(u32, self.versions_bytes[off .. off + 4][0..4], .big);
    }
};

/// Validated Retry packet whose Retry Integrity Tag has passed RFC 9001 Section 5.8 checks.
pub const RetryPacket = struct {
    unused_bits: u4,
    dcid: []const u8,
    scid: []const u8,
    token: []const u8,
    integrity_tag: [crypto.aead_tag_bytes]u8,
};

/// Parameters for protecting an Initial, 0-RTT, or Handshake Long Header packet.
pub const LongPacketParams = struct {
    packet_type: LongPacketType,
    dcid: []const u8,
    scid: []const u8,
    token: []const u8 = "",
    packet_number: u64,
    pn_len: u8,
    min_total_bytes: u32 = 0,
};

/// Parameters for protecting a 1-RTT Short Header packet.
pub const ShortPacketParams = struct {
    dcid: []const u8,
    packet_number: u64,
    pn_len: u8,
    spin_bit: bool = false,
    key_phase: bool = false,
};

/// Decrypted Long Header packet view (borrows slices from input and `plaintext_out`).
pub const UnprotectedLongPacket = struct {
    packet_type: LongPacketType,
    dcid: []const u8,
    scid: []const u8,
    token: []const u8,
    packet_number: u64,
    pn_len: u8,
    plaintext: []const u8,
    consumed: u32,
};

/// Decrypted 1-RTT Short Header packet view (borrows slices from input and `plaintext_out`).
pub const UnprotectedShortPacket = struct {
    spin_bit: bool,
    key_phase: bool,
    dcid: []const u8,
    packet_number: u64,
    pn_len: u8,
    plaintext: []const u8,
};

/// Classifies the first packet in a UDP datagram without modifying or decrypting it.
pub fn peek_packet_kind(bytes: []const u8) Error!PacketKind {
    if (bytes.len == 0) return error.Truncated;
    const first = bytes[0];
    if ((first & 0x80) == 0) {
        if ((first & 0x40) == 0) return error.InvalidFixedBit;
        assert((first & 0xc0) == 0x40);
        return .short;
    }
    if (bytes.len < 5) return error.Truncated;
    const ver = std.mem.readInt(u32, bytes[1..5], .big);
    if (ver == version_negotiation) return .version_negotiation;
    if ((first & 0x40) == 0) return error.InvalidFixedBit;
    if (ver != version_1) return error.UnsupportedVersion;

    const ptype: LongPacketType = @enumFromInt(@as(u2, @truncate(first >> 4)));
    assert(ver == version_1);
    return switch (ptype) {
        .initial => .initial,
        .zero_rtt => .zero_rtt,
        .handshake => .handshake,
        .retry => .retry,
    };
}

/// Parses an unprotected Long Header (Initial, 0-RTT, or Handshake) for QUIC v1.
pub fn parse_long_header(bytes: []const u8) Error!LongHeader {
    if (bytes.len < 7) return error.Truncated;
    const first = bytes[0];
    if ((first & 0x80) == 0) return error.InvalidHeaderForm;
    if ((first & 0x40) == 0) return error.InvalidFixedBit;

    const ver = std.mem.readInt(u32, bytes[1..5], .big);
    if (ver != version_1) return error.UnsupportedVersion;
    const ptype: LongPacketType = @enumFromInt(@as(u2, @truncate(first >> 4)));
    if (ptype == .retry) return error.InvalidPacketType;

    var off: usize = 5;
    const dcid = try read_cid(bytes, &off);
    const scid = try read_cid(bytes, &off);

    var token: []const u8 = "";
    if (ptype == .initial) {
        const tok_len = try varint.decode(bytes[off..]);
        off += tok_len.consumed;
        if (tok_len.value > bytes.len - off) return error.Truncated;
        const tok_size: usize = @intCast(tok_len.value);
        token = bytes[off .. off + tok_size];
        off += tok_size;
    }

    const len_res = try varint.decode(bytes[off..]);
    off += len_res.consumed;
    if (len_res.value > bytes.len - off) return error.Truncated;
    const payload_len: u32 = @intCast(len_res.value);
    const pn_offset: u32 = @intCast(off);
    const total_len: u32 = pn_offset + payload_len;

    assert(total_len <= bytes.len);
    assert(dcid.len <= max_cid_bytes and scid.len <= max_cid_bytes);
    return LongHeader{
        .packet_type = ptype,
        .version = ver,
        .dcid = dcid,
        .scid = scid,
        .token = token,
        .pn_offset = pn_offset,
        .payload_len = payload_len,
        .total_len = total_len,
    };
}

/// Parses an unprotected 1-RTT Short Header prefix given the local known `dcid_len`.
pub fn parse_short_header(bytes: []const u8, dcid_len: u8) Error!ShortHeader {
    if (dcid_len > max_cid_bytes) return error.InvalidConnectionIdLength;
    const pn_offset: u32 = 1 + @as(u32, dcid_len);
    if (bytes.len < pn_offset) return error.Truncated;
    const first = bytes[0];
    if ((first & 0x80) != 0) return error.InvalidHeaderForm;
    if ((first & 0x40) == 0) return error.InvalidFixedBit;

    assert((first & 0xc0) == 0x40);
    assert(pn_offset <= bytes.len);
    return ShortHeader{
        .spin_bit = (first & 0x20) != 0,
        .dcid = bytes[1..pn_offset],
        .pn_offset = pn_offset,
    };
}

/// Parses a Version Negotiation packet (RFC 9000 Section 17.2.1; fixed bit may be 0 or 1).
pub fn parse_version_negotiation(bytes: []const u8) Error!VersionNegotiationPacket {
    if (bytes.len < 7) return error.Truncated;
    if ((bytes[0] & 0x80) == 0) return error.InvalidHeaderForm;
    if (std.mem.readInt(u32, bytes[1..5], .big) != version_negotiation) {
        return error.InvalidVersionNegotiation;
    }

    var off: usize = 5;
    const dcid = try read_cid_unbounded(bytes, &off);
    const scid = try read_cid_unbounded(bytes, &off);
    const rem = bytes.len - off;
    if (rem == 0 or (rem % 4) != 0) return error.InvalidVersionNegotiation;

    assert(rem >= 4 and rem % 4 == 0);
    assert(off < bytes.len);
    return VersionNegotiationPacket{
        .dcid = dcid,
        .scid = scid,
        .versions_bytes = bytes[off..],
    };
}

/// Encodes a QUIC v1 Retry packet with its computed RFC 9001 Section 5.8 Integrity Tag.
pub fn encode_retry_packet(
    buffer: []u8,
    odcid: []const u8,
    dcid: []const u8,
    scid: []const u8,
    token: []const u8,
    unused_bits: u4,
) Error![]const u8 {
    if (odcid.len > max_cid_bytes or dcid.len > max_cid_bytes or scid.len > max_cid_bytes) {
        return error.InvalidConnectionIdLength;
    }
    if (token.len == 0) return error.EmptyRetryToken;

    const body_len = 5 + 1 + dcid.len + 1 + scid.len + token.len;
    const total_len = body_len + crypto.aead_tag_bytes;
    if (buffer.len < total_len) return error.BufferTooSmall;

    buffer[0] = 0xf0 | @as(u8, unused_bits);
    std.mem.writeInt(u32, buffer[1..5], version_1, .big);
    var off: usize = 5;
    write_cid(buffer, &off, dcid);
    write_cid(buffer, &off, scid);
    @memcpy(buffer[off .. off + token.len], token);
    off += token.len;
    assert(off == body_len);

    const tag = try crypto.compute_retry_integrity_tag(odcid, buffer[0..body_len]);
    @memcpy(buffer[body_len..total_len], &tag);
    assert(total_len == body_len + crypto.aead_tag_bytes);
    return buffer[0..total_len];
}

/// Decodes and cryptographically validates a QUIC v1 Retry packet against `odcid`.
pub fn decode_retry_packet(bytes: []const u8, odcid: []const u8) Error!RetryPacket {
    if (bytes.len < 7 + crypto.aead_tag_bytes) return error.Truncated;
    const first = bytes[0];
    if ((first & 0x80) == 0) return error.InvalidHeaderForm;
    if ((first & 0x40) == 0) return error.InvalidFixedBit;
    if (std.mem.readInt(u32, bytes[1..5], .big) != version_1) return error.UnsupportedVersion;
    if (((first >> 4) & 0x03) != @intFromEnum(LongPacketType.retry)) {
        return error.InvalidPacketType;
    }

    var off: usize = 5;
    const dcid = try read_cid(bytes, &off);
    const scid = try read_cid(bytes, &off);
    if (bytes.len <= off + crypto.aead_tag_bytes) return error.EmptyRetryToken;

    try crypto.verify_retry_integrity_tag(odcid, bytes);
    const tag_start = bytes.len - crypto.aead_tag_bytes;
    assert(tag_start > off);
    assert(tag_start + crypto.aead_tag_bytes == bytes.len);
    return RetryPacket{
        .unused_bits = @truncate(first & 0x0f),
        .dcid = dcid,
        .scid = scid,
        .token = bytes[off..tag_start],
        .integrity_tag = bytes[tag_start..][0..crypto.aead_tag_bytes].*,
    };
}

/// Protects a QUIC v1 Long Header packet (Initial, 0-RTT, or Handshake) with AES-128-GCM + HP.
pub fn protect_long_packet(
    buffer: []u8,
    params: *const LongPacketParams,
    plaintext: []const u8,
    keys: *const PacketKeys,
) Error![]const u8 {
    if (params.packet_type == .retry) return error.InvalidPacketType;
    if (params.packet_type != .initial and params.token.len != 0) return error.InvalidPacketType;
    if (params.dcid.len > max_cid_bytes or params.scid.len > max_cid_bytes) {
        return error.InvalidConnectionIdLength;
    }
    if (params.pn_len < 1 or params.pn_len > 4) return error.InvalidPacketNumberLength;
    if (params.packet_number > varint.packet_number_max) return error.InvalidPacketNumber;
    if (plaintext.len == 0) return error.PayloadEmpty;

    const pn_len: usize = params.pn_len;
    const prefix_before_len = long_prefix_len(params);
    const min_plain = compute_min_long_plain(params, prefix_before_len, plaintext.len);
    const padded_plain_len = @max(plaintext.len, min_plain);
    const length_field: u64 = pn_len + padded_plain_len + crypto.aead_tag_bytes;
    const length_vi_len = try varint.encoded_len(length_field);
    const pn_offset = prefix_before_len + length_vi_len;
    const total_len = pn_offset + @as(usize, @intCast(length_field));
    if (buffer.len < total_len) return error.BufferTooSmall;

    const first_byte: u8 = 0xc0 | (@as(u8, @intFromEnum(params.packet_type)) << 4) |
        (params.pn_len - 1);
    write_long_prefix(buffer, first_byte, params, length_field);

    const pn_nbits: u6 = @as(u6, @intCast(params.pn_len)) * 8;
    const pn_mask: u64 = (@as(u64, 1) << pn_nbits) - 1;
    _ = try varint.write_truncated_pn(
        buffer[pn_offset..],
        @intCast(params.packet_number & pn_mask),
        params.pn_len,
    );

    const payload_start = pn_offset + pn_len;
    @memcpy(buffer[payload_start .. payload_start + plaintext.len], plaintext);
    if (padded_plain_len > plaintext.len) {
        @memset(buffer[payload_start + plaintext.len .. payload_start + padded_plain_len], 0);
    }

    // Encrypt in place using unprotected header (0..payload_start) as AAD.
    var tag: [crypto.aead_tag_bytes]u8 = undefined;
    const nonce = crypto.packet_nonce(keys.iv, params.packet_number);
    std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(
        buffer[payload_start .. payload_start + padded_plain_len],
        &tag,
        buffer[payload_start .. payload_start + padded_plain_len],
        buffer[0..payload_start],
        nonce,
        keys.key,
    );
    @memcpy(buffer[payload_start + padded_plain_len .. total_len], &tag);
    try crypto.apply_header_protection(buffer[0..total_len], pn_offset, params.pn_len, keys.hp);

    assert(total_len >= params.min_total_bytes);
    assert(pn_offset + min_protected_pn_plus_ciphertext <= total_len);
    return buffer[0..total_len];
}

/// Unprotects one QUIC v1 Long Header packet in-place (supports coalesced datagrams).
pub fn unprotect_long_packet(
    packet_mut: []u8,
    plaintext_out: []u8,
    largest_pn: ?u64,
    keys: *const PacketKeys,
) Error!UnprotectedLongPacket {
    const hdr = try parse_long_header(packet_mut);
    const slice = packet_mut[0..hdr.total_len];
    const hp = try crypto.remove_header_protection(slice, hdr.pn_offset, keys.hp);

    const full_pn = try varint.decode_packet_number(largest_pn, hp.truncated_pn, hp.pn_len);
    const payload_start = @as(usize, hdr.pn_offset) + hp.pn_len;
    if (payload_start + crypto.aead_tag_bytes > hdr.total_len) return error.Truncated;

    const aad = slice[0..payload_start];
    const ciphertext = slice[payload_start..hdr.total_len];
    const plain = try crypto.decrypt_payload(plaintext_out, ciphertext, aad, full_pn, keys);

    assert(hdr.total_len <= packet_mut.len);
    assert(plain.len + crypto.aead_tag_bytes == ciphertext.len);
    return UnprotectedLongPacket{
        .packet_type = hdr.packet_type,
        .dcid = hdr.dcid,
        .scid = hdr.scid,
        .token = hdr.token,
        .packet_number = full_pn,
        .pn_len = hp.pn_len,
        .plaintext = plain,
        .consumed = hdr.total_len,
    };
}

/// Protects a QUIC v1 1-RTT Short Header packet with AES-128-GCM + header protection.
pub fn protect_short_packet(
    buffer: []u8,
    params: *const ShortPacketParams,
    plaintext: []const u8,
    keys: *const PacketKeys,
) Error![]const u8 {
    if (params.dcid.len > max_cid_bytes) return error.InvalidConnectionIdLength;
    if (params.pn_len < 1 or params.pn_len > 4) return error.InvalidPacketNumberLength;
    if (params.packet_number > varint.packet_number_max) return error.InvalidPacketNumber;
    if (plaintext.len == 0) return error.PayloadEmpty;

    const pn_offset: usize = 1 + params.dcid.len;
    const pn_len: usize = params.pn_len;
    const min_plain: usize = if (pn_len + crypto.aead_tag_bytes < min_protected_pn_plus_ciphertext)
        min_protected_pn_plus_ciphertext - pn_len - crypto.aead_tag_bytes
    else
        0;
    const padded_plain = @max(plaintext.len, min_plain);
    const payload_start = pn_offset + pn_len;
    const total_len = payload_start + padded_plain + crypto.aead_tag_bytes;
    if (buffer.len < total_len) return error.BufferTooSmall;

    var first: u8 = 0x40 | (params.pn_len - 1);
    if (params.spin_bit) first |= 0x20;
    if (params.key_phase) first |= 0x04;
    buffer[0] = first;
    if (params.dcid.len > 0) @memcpy(buffer[1..pn_offset], params.dcid);

    const pn_nbits: u6 = @as(u6, @intCast(params.pn_len)) * 8;
    const pn_mask: u64 = (@as(u64, 1) << pn_nbits) - 1;
    _ = try varint.write_truncated_pn(
        buffer[pn_offset..],
        @intCast(params.packet_number & pn_mask),
        params.pn_len,
    );

    @memcpy(buffer[payload_start .. payload_start + plaintext.len], plaintext);
    if (padded_plain > plaintext.len) {
        @memset(buffer[payload_start + plaintext.len .. payload_start + padded_plain], 0);
    }

    var tag: [crypto.aead_tag_bytes]u8 = undefined;
    const nonce = crypto.packet_nonce(keys.iv, params.packet_number);
    std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(
        buffer[payload_start .. payload_start + padded_plain],
        &tag,
        buffer[payload_start .. payload_start + padded_plain],
        buffer[0..payload_start],
        nonce,
        keys.key,
    );
    @memcpy(buffer[payload_start + padded_plain .. total_len], &tag);
    try crypto.apply_header_protection(buffer[0..total_len], pn_offset, params.pn_len, keys.hp);

    assert(pn_offset + min_protected_pn_plus_ciphertext <= total_len);
    assert(total_len <= buffer.len);
    return buffer[0..total_len];
}

/// Unprotects a QUIC v1 1-RTT Short Header packet in-place.
pub fn unprotect_short_packet(
    packet_mut: []u8,
    plaintext_out: []u8,
    dcid_len: u8,
    largest_pn: ?u64,
    keys: *const PacketKeys,
) Error!UnprotectedShortPacket {
    const hdr = try parse_short_header(packet_mut, dcid_len);
    const hp = try crypto.remove_header_protection(packet_mut, hdr.pn_offset, keys.hp);
    const full_pn = try varint.decode_packet_number(largest_pn, hp.truncated_pn, hp.pn_len);

    const payload_start = @as(usize, hdr.pn_offset) + hp.pn_len;
    if (payload_start + crypto.aead_tag_bytes > packet_mut.len) return error.Truncated;

    const aad = packet_mut[0..payload_start];
    const ciphertext = packet_mut[payload_start..];
    const plain = try crypto.decrypt_payload(plaintext_out, ciphertext, aad, full_pn, keys);

    assert(hdr.dcid.len == dcid_len);
    assert(plain.len + crypto.aead_tag_bytes == ciphertext.len);
    return UnprotectedShortPacket{
        .spin_bit = hdr.spin_bit,
        .key_phase = hp.key_phase,
        .dcid = hdr.dcid,
        .packet_number = full_pn,
        .pn_len = hp.pn_len,
        .plaintext = plain,
    };
}

fn read_cid(bytes: []const u8, off: *usize) Error![]const u8 {
    if (off.* >= bytes.len) return error.Truncated;
    const len = bytes[off.*];
    off.* += 1;
    if (len > max_cid_bytes) return error.InvalidConnectionIdLength;
    if (len > bytes.len - off.*) return error.Truncated;
    const slice = bytes[off.* .. off.* + len];
    off.* += len;
    assert(slice.len == len);
    assert(len <= max_cid_bytes);
    return slice;
}

fn read_cid_unbounded(bytes: []const u8, off: *usize) Error![]const u8 {
    if (off.* >= bytes.len) return error.Truncated;
    const len = bytes[off.*];
    off.* += 1;
    if (len > bytes.len - off.*) return error.Truncated;
    const slice = bytes[off.* .. off.* + len];
    off.* += len;
    assert(slice.len == len);
    assert(off.* <= bytes.len);
    return slice;
}

fn write_cid(buffer: []u8, off: *usize, cid: []const u8) void {
    assert(cid.len <= max_cid_bytes);
    assert(off.* + 1 + cid.len <= buffer.len);
    buffer[off.*] = @intCast(cid.len);
    off.* += 1;
    if (cid.len > 0) @memcpy(buffer[off.* .. off.* + cid.len], cid);
    off.* += cid.len;
}

fn long_prefix_len(params: *const LongPacketParams) usize {
    var len: usize = 5 + 1 + params.dcid.len + 1 + params.scid.len;
    if (params.packet_type == .initial) {
        const tok_vi = varint.encoded_len(params.token.len) catch unreachable;
        len += tok_vi + params.token.len;
    }
    assert(len >= 7);
    assert(params.dcid.len <= max_cid_bytes);
    return len;
}

fn compute_min_long_plain(
    params: *const LongPacketParams,
    prefix_before_len: usize,
    raw_plain_len: usize,
) usize {
    const overhead: usize = @as(usize, params.pn_len) + crypto.aead_tag_bytes;
    const sample_min: usize = if (overhead < min_protected_pn_plus_ciphertext)
        min_protected_pn_plus_ciphertext - overhead
    else
        0;
    var best = @max(raw_plain_len, sample_min);
    const target: usize = params.min_total_bytes;

    const base_len: u64 = overhead + best;
    const base_vi = varint.encoded_len(base_len) catch unreachable;
    if (prefix_before_len + base_vi + @as(usize, @intCast(base_len)) >= target) {
        assert(best >= raw_plain_len);
        assert(overhead + best >= min_protected_pn_plus_ciphertext);
        return best;
    }

    for ([_]usize{ 1, 2, 4, 8 }) |vi_len| {
        if (target <= prefix_before_len + vi_len + overhead) continue;
        const needed_len_field: u64 = target - prefix_before_len - vi_len;
        const actual_vi = varint.encoded_len(needed_len_field) catch continue;
        if (actual_vi == vi_len) {
            best = @max(best, @as(usize, @intCast(needed_len_field)) - overhead);
            break;
        }
        if (actual_vi < vi_len) {
            const min_for_width: u64 = switch (vi_len) {
                2 => varint.varint_1_max + 1,
                4 => varint.varint_2_max + 1,
                8 => varint.varint_4_max + 1,
                else => unreachable,
            };
            if (min_for_width > overhead) {
                best = @max(best, @as(usize, @intCast(min_for_width)) - overhead);
            }
            break;
        }
    }
    assert(best >= raw_plain_len);
    assert(overhead + best >= min_protected_pn_plus_ciphertext);
    return best;
}

fn write_long_prefix(
    buffer: []u8,
    first_byte: u8,
    params: *const LongPacketParams,
    length_field: u64,
) void {
    buffer[0] = first_byte;
    std.mem.writeInt(u32, buffer[1..5], version_1, .big);
    var off: usize = 5;
    write_cid(buffer, &off, params.dcid);
    write_cid(buffer, &off, params.scid);
    if (params.packet_type == .initial) {
        const tok_vi = varint.encode(buffer[off..], params.token.len) catch unreachable;
        off += tok_vi;
        if (params.token.len > 0) @memcpy(buffer[off .. off + params.token.len], params.token);
        off += params.token.len;
    }
    const len_vi = varint.encode(buffer[off..], length_field) catch unreachable;
    off += len_vi;
    assert(len_vi >= 1);
    assert(off == long_prefix_len(params) + len_vi);
}

const testing = std.testing;

test {
    testing.refAllDecls(varint);
    testing.refAllDecls(crypto);
    testing.refAllDecls(frame);
}

test "RFC 9001 Appendix A.2 header protection mask and 1200-byte Client Initial round-trip" {
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const secrets = try crypto.derive_initial_secrets(&dcid);

    // Exact RFC 9001 Appendix A.2 AES-128-ECB header protection mask verification:
    // sample -> mask = 43 7b 9a ec 36, protecting 0xc3 -> 0xc0 and PN 00000002 -> 7b9aec34.
    const rfc_sample = [_]u8{
        0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8,
        0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23, 0xdc, 0x9b,
    };
    const rfc_mask = [_]u8{ 0x43, 0x7b, 0x9a, 0xec, 0x36 };
    try testing.expectEqualSlices(
        u8,
        &rfc_mask,
        &crypto.header_protection_mask(secrets.client.hp, &rfc_sample),
    );

    // Full 1200-byte Client Initial protect -> unprotect -> CRYPTO + PADDING frame decode.
    const crypto_data = "simulated-tls-client-hello-payload";
    var frame_buf: [128]u8 = undefined;
    const crypto_wire = try frame.encode_frame(
        &frame_buf,
        &Frame{ .crypto = .{ .offset = 0, .data = crypto_data } },
        .initial,
    );
    var pkt_buf: [min_initial_datagram_bytes]u8 = undefined;
    const protected = try protect_long_packet(&pkt_buf, &LongPacketParams{
        .packet_type = .initial,
        .dcid = &dcid,
        .scid = "",
        .packet_number = 2,
        .pn_len = 4,
        .min_total_bytes = min_initial_datagram_bytes,
    }, crypto_wire, &secrets.client);
    try testing.expectEqual(@as(usize, min_initial_datagram_bytes), protected.len);
    try testing.expectEqual(PacketKind.initial, try peek_packet_kind(protected));

    var plain_buf: [min_initial_datagram_bytes]u8 = undefined;
    const dec = try unprotect_long_packet(
        pkt_buf[0..protected.len],
        &plain_buf,
        null,
        &secrets.client,
    );
    try testing.expectEqual(@as(u64, 2), dec.packet_number);
    try testing.expectEqual(@as(u8, 4), dec.pn_len);
    const f1 = try frame.decode_frame(dec.plaintext, .initial);
    try testing.expectEqualSlices(u8, crypto_data, f1.frame.crypto.data);
    try testing.expectEqual(@as(u32, 2), try frame.validate_payload(dec.plaintext, .initial));
}

test "Retry encode/decode, Version Negotiation, coalesced packets, and key update" {
    const odcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const scid = [_]u8{ 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5 };
    var retry_buf: [64]u8 = undefined;
    const retry_wire = try encode_retry_packet(&retry_buf, &odcid, "", &scid, "token", 0x0f);
    const retry_dec = try decode_retry_packet(retry_wire, &odcid);
    try testing.expectEqualSlices(u8, "token", retry_dec.token);
    try testing.expectEqual(@as(u8, 0x04), retry_dec.integrity_tag[0]);

    // Version Negotiation accepts fixed_bit=0 and lists versions.
    const vn_wire = [_]u8{
        0x80, 0x00, 0x00, 0x00, 0x00, 0x02, 0xaa, 0xbb, 0x01, 0xcc, 0x00, 0x00, 0x00, 0x01,
    };
    try testing.expectEqual(PacketKind.version_negotiation, try peek_packet_kind(&vn_wire));
    const vn = try parse_version_negotiation(&vn_wire);
    try testing.expectEqual(@as(u32, 1), vn.version_count());
    try testing.expectEqual(version_1, vn.version_at(0));

    // Coalesced Initial + Handshake + 1-RTT Key Update in one datagram buffer.
    const init_sec = try crypto.derive_initial_secrets(&odcid);
    const hs_keys = crypto.derive_packet_keys(init_sec.server_secret);
    const app_sec_0 = crypto.derive_next_secret(init_sec.client_secret);
    const app_sec_1 = crypto.derive_next_secret(app_sec_0);
    const app_keys_1 = crypto.derive_packet_keys(app_sec_1);

    var dgram: [2048]u8 = undefined;
    const p1 = try protect_long_packet(dgram[0..512], &LongPacketParams{
        .packet_type = .initial,
        .dcid = &odcid,
        .scid = &scid,
        .packet_number = 0,
        .pn_len = 1,
    }, &.{0x01}, &init_sec.server);
    const p2 = try protect_long_packet(dgram[p1.len .. p1.len + 512], &LongPacketParams{
        .packet_type = .handshake,
        .dcid = &odcid,
        .scid = &scid,
        .packet_number = 1,
        .pn_len = 2,
    }, &.{0x01}, &hs_keys);
    const p3 = try protect_short_packet(dgram[p1.len + p2.len ..], &ShortPacketParams{
        .dcid = &scid,
        .packet_number = 7,
        .pn_len = 1,
        .spin_bit = true,
        .key_phase = true,
    }, &.{0x1e}, &app_keys_1);
    const total = p1.len + p2.len + p3.len;

    var out: [512]u8 = undefined;
    const rx1 = try unprotect_long_packet(dgram[0..total], &out, null, &init_sec.server);
    try testing.expectEqual(LongPacketType.initial, rx1.packet_type);
    const rx2 = try unprotect_long_packet(dgram[rx1.consumed..total], &out, null, &hs_keys);
    try testing.expectEqual(LongPacketType.handshake, rx2.packet_type);
    const rx3 = try unprotect_short_packet(
        dgram[rx1.consumed + rx2.consumed .. total],
        &out,
        8,
        null,
        &app_keys_1,
    );
    try testing.expect(rx3.spin_bit);
    try testing.expect(rx3.key_phase);
    try testing.expectEqual(@as(u64, 7), rx3.packet_number);
}

test "QUIC packet negative checks: fixed bit, reserved bits, auth tamper, bad version" {
    const dcid = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const secrets = try crypto.derive_initial_secrets(&dcid);
    var pkt: [128]u8 = undefined;
    var out: [128]u8 = undefined;

    const plain_24 = [_]u8{0x01} ++ ([_]u8{0x00} ** 23);
    const valid = try protect_short_packet(&pkt, &ShortPacketParams{
        .dcid = &dcid,
        .packet_number = 5,
        .pn_len = 1,
    }, &plain_24, &secrets.client);

    // Fixed bit cleared fails InvalidFixedBit.
    var bad_fixed = pkt;
    bad_fixed[0] &= ~@as(u8, 0x40);
    try testing.expectError(error.InvalidFixedBit, peek_packet_kind(bad_fixed[0..valid.len]));
    try testing.expectError(
        error.InvalidFixedBit,
        unprotect_short_packet(bad_fixed[0..valid.len], &out, 8, null, &secrets.client),
    );

    // Tampered ciphertext byte fails AuthenticationFailed.
    var tampered = pkt;
    tampered[valid.len - 1] ^= 0x01;
    try testing.expectError(
        error.AuthenticationFailed,
        unprotect_short_packet(tampered[0..valid.len], &out, 8, null, &secrets.client),
    );

    // Nonzero reserved bits (0x18 on short header) fail NonZeroReservedBits after HP removal.
    var bad_res = pkt;
    bad_res[0] ^= 0x10;
    try testing.expectError(
        error.NonZeroReservedBits,
        unprotect_short_packet(bad_res[0..valid.len], &out, 8, null, &secrets.client),
    );

    // Unsupported version on Long Header fails UnsupportedVersion.
    const bad_ver = [_]u8{ 0xc0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00 };
    try testing.expectError(error.UnsupportedVersion, peek_packet_kind(&bad_ver));
    try testing.expectError(error.UnsupportedVersion, parse_long_header(&bad_ver));
}

test "real NU7 Mainnet blocks from fixtures/nu7.zref streamed over 1-RTT QUIC packets" {
    // Runtime fixture read in tests only; core production code performs zero I/O and zero alloc.
    const reference = @import("reference.zig");
    const file = std.fs.cwd().openFile("fixtures/nu7.zref", .{}) catch return;
    defer file.close();
    const raw_ref = try file.readToEndAlloc(testing.allocator, reference.file_size + 1);
    defer testing.allocator.free(raw_ref);

    var ref_reader = try reference.Reader.init(raw_ref);
    const dcid = [_]u8{ 0x5a, 0x4b, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36 };
    const secrets = try crypto.derive_initial_secrets(&dcid);
    const app_keys = crypto.derive_packet_keys(crypto.derive_next_secret(secrets.client_secret));

    var stream_frame_buf: [1200]u8 = undefined;
    var pkt_buf: [1280]u8 = undefined;
    var plain_buf: [1280]u8 = undefined;
    var reassembled: [32 * 1024]u8 = undefined;
    var pn: u64 = 0;
    var largest_rx_pn: ?u64 = null;

    // Stream the first 3 real Mainnet blocks (including real v4/v5/v6 transactions) over 1-RTT.
    for (0..3) |block_idx| {
        const rec = try ref_reader.next();
        const block_len = @min(rec.bytes.len, reassembled.len);
        const source = rec.bytes[0..block_len];
        var stream_off: usize = 0;

        while (stream_off < source.len) {
            const chunk_len = @min(source.len - stream_off, 1_100);
            const is_fin = (stream_off + chunk_len) == source.len;
            const sf = Frame{ .stream = .{
                .stream_id = @as(u64, block_idx) * 4,
                .offset = stream_off,
                .fin = is_fin,
                .has_length = true,
                .data = source[stream_off .. stream_off + chunk_len],
            } };
            const f_bytes = try frame.encode_frame(&stream_frame_buf, &sf, .application);
            const pn_enc = try varint.encode_packet_number(pn, largest_rx_pn);
            const wire = try protect_short_packet(&pkt_buf, &ShortPacketParams{
                .dcid = &dcid,
                .packet_number = pn,
                .pn_len = pn_enc.len,
            }, f_bytes, &app_keys);

            const unp = try unprotect_short_packet(
                pkt_buf[0..wire.len],
                &plain_buf,
                8,
                largest_rx_pn,
                &app_keys,
            );
            try testing.expectEqual(pn, unp.packet_number);
            const dec_f = try frame.decode_frame(unp.plaintext, .application);
            const st = dec_f.frame.stream;
            try testing.expectEqual(is_fin, st.fin);
            @memcpy(reassembled[st.offset .. st.offset + st.data.len], st.data);

            largest_rx_pn = unp.packet_number;
            pn += 1;
            stream_off += chunk_len;
        }
        try testing.expectEqualSlices(u8, source, reassembled[0..source.len]);
    }
}

test "seeded fuzz test across all QUIC packet and frame decoders never panics" {
    var prng = std.Random.DefaultPrng.init(0x5155_4943_7631_0001);
    const rand = prng.random();
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const secrets = try crypto.derive_initial_secrets(&dcid);

    var fuzz_buf: [256]u8 = undefined;
    var mut_buf: [256]u8 = undefined;
    var plain_buf: [256]u8 = undefined;

    for (0..500) |_| {
        const len = rand.intRangeAtMost(usize, 0, fuzz_buf.len);
        rand.bytes(fuzz_buf[0..len]);
        const sample = fuzz_buf[0..len];

        _ = peek_packet_kind(sample) catch {};
        _ = parse_long_header(sample) catch {};
        _ = parse_short_header(sample, 8) catch {};
        _ = parse_version_negotiation(sample) catch {};
        _ = decode_retry_packet(sample, &dcid) catch {};
        _ = frame.decode_frame(sample, .initial) catch {};
        _ = frame.decode_frame(sample, .application) catch {};
        _ = frame.validate_payload(sample, .application) catch {};

        @memcpy(mut_buf[0..len], sample);
        _ = unprotect_long_packet(mut_buf[0..len], &plain_buf, null, &secrets.client) catch {};
        @memcpy(mut_buf[0..len], sample);
        _ = unprotect_short_packet(mut_buf[0..len], &plain_buf, 8, null, &secrets.client) catch {};
    }
}
