//! QUIC version 1 packet protection, header protection, HKDF key schedule, and Retry
//! integrity tag verification (RFC 9001 Sections 5 and 6).
//!
//! Provenance:
//! - Constants (initial salt, Retry AEAD key and nonce, HKDF labels) and Appendix A test
//!   vectors are from IETF RFC 9001 (May 2021), published under the IETF Trust Legal
//!   Provisions / Simplified BSD License.
//! - Uses Zig stdlib AES-128-GCM, AES-128, HKDF-SHA256, and constant-time equality.
//! - Zero heap allocation, zero I/O, no TLS handshake state machine.

const std = @import("std");
const assert = std.debug.assert;
const Aes128 = std.crypto.core.aes.Aes128;
const Aes128Gcm = std.crypto.aead.aes_gcm.Aes128Gcm;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const timing_safe = std.crypto.timing_safe;
const varint = @import("quic_wire_varint.zig");

/// Cryptographic byte sizes for QUIC v1 AES-128-GCM / SHA-256 protection.
pub const secret_bytes: u32 = 32;
pub const aead_key_bytes: u32 = 16;
pub const aead_iv_bytes: u32 = 12;
pub const aead_tag_bytes: u32 = 16;
pub const hp_key_bytes: u32 = 16;
pub const hp_sample_bytes: u32 = 16;
pub const hp_mask_bytes: u32 = 5;
pub const max_cid_bytes: u8 = 20;
pub const max_retry_packet_bytes: u32 = 4096;

/// QUIC version 1 Initial salt (RFC 9001 Section 5.2).
pub const initial_salt_v1 = [20]u8{
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
};

/// QUIC version 1 Retry Integrity Tag AES-128-GCM key (RFC 9001 Section 5.8).
pub const retry_key_v1 = [aead_key_bytes]u8{
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
    0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
};

/// QUIC version 1 Retry Integrity Tag AES-128-GCM nonce (RFC 9001 Section 5.8).
pub const retry_nonce_v1 = [aead_iv_bytes]u8{
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2,
    0x23, 0x98, 0x25, 0xbb,
};

comptime {
    assert(Aes128Gcm.key_length == aead_key_bytes);
    assert(Aes128Gcm.nonce_length == aead_iv_bytes);
    assert(Aes128Gcm.tag_length == aead_tag_bytes);
    assert(HkdfSha256.prk_length == secret_bytes);
    assert(initial_salt_v1.len == 20);
}

/// Explicit error set for QUIC v1 packet protection and Retry integrity checks.
pub const CryptoError = error{
    AuthenticationFailed,
    BufferTooSmall,
    InvalidConnectionIdLength,
    InvalidPacketNumberLength,
    InvalidRetryTag,
    NonZeroReservedBits,
    PacketTooLarge,
    SampleOutOfBounds,
    Truncated,
};

/// Derived AEAD and header-protection keys for one direction and encryption level.
pub const PacketKeys = struct {
    key: [aead_key_bytes]u8,
    iv: [aead_iv_bytes]u8,
    hp: [hp_key_bytes]u8,
};

/// Full Initial secret hierarchy derived from the client's Destination Connection ID.
pub const InitialSecrets = struct {
    initial_secret: [secret_bytes]u8,
    client_secret: [secret_bytes]u8,
    server_secret: [secret_bytes]u8,
    client: PacketKeys,
    server: PacketKeys,
};

/// Header fields recovered after removing RFC 9001 Section 5.4 header protection.
pub const UnprotectedHeaderInfo = struct {
    pn_len: u8,
    truncated_pn: u32,
    key_phase: bool,
};

/// TLS 1.3 HKDF-Expand-Label (RFC 8446 Section 7.1, RFC 9001 Section 5.1).
pub fn hkdf_expand_label(
    out: []u8,
    secret: [secret_bytes]u8,
    label: []const u8,
    context: []const u8,
) void {
    assert(out.len > 0);
    assert(out.len <= 255);
    assert(label.len <= 32);
    assert(context.len <= 32);

    const prefix = "tls13 ";
    const full_label_len: u8 = @intCast(prefix.len + label.len);
    var info_buf: [2 + 1 + 6 + 32 + 1 + 32]u8 = undefined;

    std.mem.writeInt(u16, info_buf[0..2], @intCast(out.len), .big);
    info_buf[2] = full_label_len;
    @memcpy(info_buf[3 .. 3 + prefix.len], prefix);
    @memcpy(info_buf[3 + prefix.len .. 3 + full_label_len], label);
    const ctx_len_pos: usize = 3 + full_label_len;
    info_buf[ctx_len_pos] = @intCast(context.len);
    if (context.len > 0) {
        @memcpy(info_buf[ctx_len_pos + 1 .. ctx_len_pos + 1 + context.len], context);
    }

    const total_info = ctx_len_pos + 1 + context.len;
    HkdfSha256.expand(out, info_buf[0..total_info], secret);
}

/// Derives AES-128-GCM key, 12-byte IV, and AES-128 header-protection key from `secret`.
pub fn derive_packet_keys(secret: [secret_bytes]u8) PacketKeys {
    var keys: PacketKeys = undefined;
    hkdf_expand_label(&keys.key, secret, "quic key", "");
    hkdf_expand_label(&keys.iv, secret, "quic iv", "");
    hkdf_expand_label(&keys.hp, secret, "quic hp", "");
    assert(keys.key.len == aead_key_bytes);
    assert(keys.iv.len == aead_iv_bytes);
    return keys;
}

/// Derives RFC 9001 Section 5.2 Initial secrets and client/server keys from `client_dcid`.
pub fn derive_initial_secrets(client_dcid: []const u8) CryptoError!InitialSecrets {
    if (client_dcid.len > max_cid_bytes) return error.InvalidConnectionIdLength;

    const initial_secret = HkdfSha256.extract(&initial_salt_v1, client_dcid);
    var client_secret: [secret_bytes]u8 = undefined;
    var server_secret: [secret_bytes]u8 = undefined;
    hkdf_expand_label(&client_secret, initial_secret, "client in", "");
    hkdf_expand_label(&server_secret, initial_secret, "server in", "");

    assert(!std.mem.eql(u8, &client_secret, &server_secret));
    assert(client_dcid.len <= max_cid_bytes);
    return InitialSecrets{
        .initial_secret = initial_secret,
        .client_secret = client_secret,
        .server_secret = server_secret,
        .client = derive_packet_keys(client_secret),
        .server = derive_packet_keys(server_secret),
    };
}

/// Derives the next 1-RTT traffic secret for a QUIC key update (RFC 9001 Section 6.1).
pub fn derive_next_secret(current_secret: [secret_bytes]u8) [secret_bytes]u8 {
    var next_secret: [secret_bytes]u8 = undefined;
    hkdf_expand_label(&next_secret, current_secret, "quic ku", "");
    assert(!std.mem.eql(u8, &next_secret, &current_secret));
    assert(next_secret.len == secret_bytes);
    return next_secret;
}

/// Computes the 12-byte AEAD nonce `iv XOR pad_left_12(packet_number_be64)` (RFC 9001 Section 5.3).
pub fn packet_nonce(iv: [aead_iv_bytes]u8, packet_number: u64) [aead_iv_bytes]u8 {
    assert(packet_number <= varint.packet_number_max);
    var nonce = iv;
    var pn_be: [8]u8 = undefined;
    std.mem.writeInt(u64, &pn_be, packet_number, .big);
    for (0..8) |i| {
        nonce[4 + i] ^= pn_be[i];
    }
    assert(nonce.len == aead_iv_bytes);
    return nonce;
}

/// Computes the 5-byte AES-128-ECB header-protection mask from a 16-byte ciphertext sample.
pub fn header_protection_mask(
    hp_key: [hp_key_bytes]u8,
    sample: *const [hp_sample_bytes]u8,
) [hp_mask_bytes]u8 {
    const aes = Aes128.initEnc(hp_key);
    var block: [16]u8 = undefined;
    aes.encrypt(&block, sample);
    const mask = block[0..hp_mask_bytes].*;
    assert(mask.len == hp_mask_bytes);
    assert(std.mem.eql(u8, &mask, block[0..hp_mask_bytes]));
    return mask;
}

/// Applies RFC 9001 Section 5.4 header protection in-place to `packet`.
pub fn apply_header_protection(
    packet: []u8,
    pn_offset: usize,
    pn_len: u8,
    hp_key: [hp_key_bytes]u8,
) CryptoError!void {
    if (pn_len < 1 or pn_len > 4) return error.InvalidPacketNumberLength;
    if (pn_offset == 0) return error.SampleOutOfBounds;
    const sample_end = std.math.add(usize, pn_offset, 4 + hp_sample_bytes) catch {
        return error.SampleOutOfBounds;
    };
    if (sample_end > packet.len) return error.SampleOutOfBounds;

    const sample = packet[pn_offset + 4 .. sample_end][0..hp_sample_bytes];
    const mask = header_protection_mask(hp_key, sample);

    const is_long = (packet[0] & 0x80) != 0;
    const first_mask: u8 = if (is_long) 0x0f else 0x1f;
    packet[0] ^= mask[0] & first_mask;
    for (0..pn_len) |i| {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    assert(pn_offset + pn_len <= packet.len);
    assert(sample_end <= packet.len);
}

/// Removes RFC 9001 Section 5.4 header protection in-place and validates zero reserved bits.
pub fn remove_header_protection(
    packet: []u8,
    pn_offset: usize,
    hp_key: [hp_key_bytes]u8,
) CryptoError!UnprotectedHeaderInfo {
    if (pn_offset == 0) return error.SampleOutOfBounds;
    const sample_end = std.math.add(usize, pn_offset, 4 + hp_sample_bytes) catch {
        return error.SampleOutOfBounds;
    };
    if (sample_end > packet.len) return error.SampleOutOfBounds;

    const sample = packet[pn_offset + 4 .. sample_end][0..hp_sample_bytes];
    const mask = header_protection_mask(hp_key, sample);

    const is_long = (packet[0] & 0x80) != 0;
    const first_mask: u8 = if (is_long) 0x0f else 0x1f;
    packet[0] ^= mask[0] & first_mask;

    const reserved_mask: u8 = if (is_long) 0x0c else 0x18;
    if ((packet[0] & reserved_mask) != 0) return error.NonZeroReservedBits;

    const pn_len: u8 = (packet[0] & 0x03) + 1;
    for (0..pn_len) |i| {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    const pn_slice = packet[pn_offset .. pn_offset + pn_len];
    const truncated_pn = varint.read_truncated_pn(pn_slice, pn_len) catch unreachable;
    const key_phase = !is_long and ((packet[0] & 0x04) != 0);

    assert(pn_len >= 1 and pn_len <= 4);
    assert((packet[0] & reserved_mask) == 0);
    return UnprotectedHeaderInfo{
        .pn_len = pn_len,
        .truncated_pn = truncated_pn,
        .key_phase = key_phase,
    };
}

/// Encrypts `plaintext` with AES-128-GCM into `out` (`plaintext.len + 16` bytes).
pub fn encrypt_payload(
    out: []u8,
    plaintext: []const u8,
    aad: []const u8,
    packet_number: u64,
    keys: *const PacketKeys,
) CryptoError![]const u8 {
    assert(packet_number <= varint.packet_number_max);
    const total = std.math.add(usize, plaintext.len, aead_tag_bytes) catch {
        return error.PacketTooLarge;
    };
    if (out.len < total) return error.BufferTooSmall;

    const nonce = packet_nonce(keys.iv, packet_number);
    var tag: [aead_tag_bytes]u8 = undefined;
    Aes128Gcm.encrypt(out[0..plaintext.len], &tag, plaintext, aad, nonce, keys.key);
    @memcpy(out[plaintext.len..total], &tag);

    assert(total == plaintext.len + aead_tag_bytes);
    return out[0..total];
}

/// Decrypts AES-128-GCM `ciphertext_and_tag` into `plaintext_out`.
pub fn decrypt_payload(
    plaintext_out: []u8,
    ciphertext_and_tag: []const u8,
    aad: []const u8,
    packet_number: u64,
    keys: *const PacketKeys,
) CryptoError![]const u8 {
    assert(packet_number <= varint.packet_number_max);
    if (ciphertext_and_tag.len < aead_tag_bytes) return error.Truncated;

    const plain_len = ciphertext_and_tag.len - aead_tag_bytes;
    if (plaintext_out.len < plain_len) return error.BufferTooSmall;

    const ciphertext = ciphertext_and_tag[0..plain_len];
    const tag = ciphertext_and_tag[plain_len..][0..aead_tag_bytes].*;
    const nonce = packet_nonce(keys.iv, packet_number);

    Aes128Gcm.decrypt(plaintext_out[0..plain_len], ciphertext, tag, aad, nonce, keys.key) catch {
        return error.AuthenticationFailed;
    };

    assert(plain_len + aead_tag_bytes == ciphertext_and_tag.len);
    return plaintext_out[0..plain_len];
}

/// Computes the 16-byte QUIC v1 Retry Integrity Tag (RFC 9001 Section 5.8).
pub fn compute_retry_integrity_tag(
    odcid: []const u8,
    retry_without_tag: []const u8,
) CryptoError![aead_tag_bytes]u8 {
    if (odcid.len > max_cid_bytes) return error.InvalidConnectionIdLength;
    if (retry_without_tag.len == 0) return error.Truncated;
    if (retry_without_tag.len > max_retry_packet_bytes) return error.PacketTooLarge;

    var pseudo_buf: [1 + max_cid_bytes + max_retry_packet_bytes]u8 = undefined;
    pseudo_buf[0] = @intCast(odcid.len);
    if (odcid.len > 0) {
        @memcpy(pseudo_buf[1 .. 1 + odcid.len], odcid);
    }
    const body_start: usize = 1 + odcid.len;
    const total = body_start + retry_without_tag.len;
    @memcpy(pseudo_buf[body_start..total], retry_without_tag);

    var empty_ct: [0]u8 = .{};
    var tag: [aead_tag_bytes]u8 = undefined;
    Aes128Gcm.encrypt(&empty_ct, &tag, &.{}, pseudo_buf[0..total], retry_nonce_v1, retry_key_v1);
    assert(tag.len == aead_tag_bytes);
    assert(total == 1 + odcid.len + retry_without_tag.len);
    return tag;
}

/// Verifies a full Retry packet's 16-byte Integrity Tag in constant time (RFC 9001 Section 5.8).
pub fn verify_retry_integrity_tag(
    odcid: []const u8,
    retry_packet: []const u8,
) CryptoError!void {
    if (retry_packet.len <= aead_tag_bytes) return error.Truncated;
    const body_len = retry_packet.len - aead_tag_bytes;
    const expected_tag = try compute_retry_integrity_tag(odcid, retry_packet[0..body_len]);
    const wire_tag = retry_packet[body_len..][0..aead_tag_bytes].*;
    if (!timing_safe.eql([aead_tag_bytes]u8, expected_tag, wire_tag)) {
        return error.InvalidRetryTag;
    }
    assert(body_len + aead_tag_bytes == retry_packet.len);
    assert(std.mem.eql(u8, &expected_tag, &wire_tag));
}

const testing = std.testing;

test "RFC 9001 Appendix A.1 exact Initial secrets and AES-128-GCM key derivation" {
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const s = try derive_initial_secrets(&dcid);

    const exp_initial = [_]u8{
        0x7d, 0xb5, 0xdf, 0x06, 0xe7, 0xa6, 0x9e, 0x43, 0x24, 0x96, 0xad, 0xed, 0xb0, 0x08, 0x51,
        0x92, 0x35, 0x95, 0x22, 0x15, 0x96, 0xae, 0x2a, 0xe9, 0xfb, 0x81, 0x15, 0xc1, 0xe9, 0xed,
        0x0a, 0x44,
    };
    const exp_client_secret = [_]u8{
        0xc0, 0x0c, 0xf1, 0x51, 0xca, 0x5b, 0xe0, 0x75, 0xed, 0x0e, 0xbf, 0xb5, 0xc8, 0x03, 0x23,
        0xc4, 0x2d, 0x6b, 0x7d, 0xb6, 0x78, 0x81, 0x28, 0x9a, 0xf4, 0x00, 0x8f, 0x1f, 0x6c, 0x35,
        0x7a, 0xea,
    };
    const exp_client_key = [_]u8{
        0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2,
        0x2d,
    };
    const exp_client_iv = [_]u8{
        0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c,
    };
    const exp_client_hp = [_]u8{
        0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed,
        0xd2,
    };
    const exp_server_secret = [_]u8{
        0x3c, 0x19, 0x98, 0x28, 0xfd, 0x13, 0x9e, 0xfd, 0x21, 0x6c, 0x15, 0x5a, 0xd8, 0x44, 0xcc,
        0x81, 0xfb, 0x82, 0xfa, 0x8d, 0x74, 0x46, 0xfa, 0x7d, 0x78, 0xbe, 0x80, 0x3a, 0xcd, 0xda,
        0x95, 0x1b,
    };
    const exp_server_key = [_]u8{
        0xcf, 0x3a, 0x53, 0x31, 0x65, 0x3c, 0x36, 0x4c, 0x88, 0xf0, 0xf3, 0x79, 0xb6, 0x06, 0x7e,
        0x37,
    };
    const exp_server_iv = [_]u8{
        0x0a, 0xc1, 0x49, 0x3c, 0xa1, 0x90, 0x58, 0x53, 0xb0, 0xbb, 0xa0, 0x3e,
    };
    const exp_server_hp = [_]u8{
        0xc2, 0x06, 0xb8, 0xd9, 0xb9, 0xf0, 0xf3, 0x76, 0x44, 0x43, 0x0b, 0x49, 0x0e, 0xea, 0xa3,
        0x14,
    };

    try testing.expectEqualSlices(u8, &exp_initial, &s.initial_secret);
    try testing.expectEqualSlices(u8, &exp_client_secret, &s.client_secret);
    try testing.expectEqualSlices(u8, &exp_client_key, &s.client.key);
    try testing.expectEqualSlices(u8, &exp_client_iv, &s.client.iv);
    try testing.expectEqualSlices(u8, &exp_client_hp, &s.client.hp);
    try testing.expectEqualSlices(u8, &exp_server_secret, &s.server_secret);
    try testing.expectEqualSlices(u8, &exp_server_key, &s.server.key);
    try testing.expectEqualSlices(u8, &exp_server_iv, &s.server.iv);
    try testing.expectEqualSlices(u8, &exp_server_hp, &s.server.hp);
}

test "RFC 9001 Appendix A.4 exact Retry Integrity Tag and tamper rejection" {
    const odcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const retry_packet = [_]u8{
        0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5,
        0x74, 0x6f, 0x6b, 0x65, 0x6e,
        // Expected 16-byte Retry Integrity Tag from RFC 9001 Appendix A.4.
        0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58,
        0xfb, 0x3f, 0x0f, 0x24, 0x96, 0xba,
    };
    const tag = try compute_retry_integrity_tag(&odcid, retry_packet[0..20]);
    try testing.expectEqualSlices(u8, retry_packet[20..36], &tag);
    try verify_retry_integrity_tag(&odcid, &retry_packet);

    // Flipping any bit in odcid, header, token, or tag fails verification.
    var tampered = retry_packet;
    tampered[35] ^= 0x01;
    try testing.expectError(error.InvalidRetryTag, verify_retry_integrity_tag(&odcid, &tampered));
    var bad_odcid = odcid;
    bad_odcid[0] ^= 0x80;
    try testing.expectError(
        error.InvalidRetryTag,
        verify_retry_integrity_tag(&bad_odcid, &retry_packet),
    );
}
