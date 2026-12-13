//! TLS 1.3 over QUIC handshake message codecs and QUIC transport parameter codecs.
//!
//! Operates strictly on TLS 1.3 handshake messages (`msg_type || uint24_len || body`) carried
//! in QUIC `CRYPTO` frames (RFC 9001 Section 4) with zero TCP TLS record framing, zero heap
//! allocation, and fail-closed bounds/extension validation.
//!
//! Provenance & licenses:
//! - TLS 1.3 handshake framing, downgrade sentinels, HelloRetryRequest sentinel, and extension
//!   wire formats follow IETF RFC 8446 (August 2018), published under the IETF Trust Legal
//!   Provisions / Simplified BSD License.
//! - RFC 7250 raw public key certificate-type extensions (`0x0013`, `0x0014`) follow IETF
//!   RFC 7250 (June 2014).
//! - QUIC transport parameters extension (`0x0039`), parameter IDs, and RFC 9001 constraints
//!   follow IETF RFC 9000 and RFC 9001 (May 2021).
//! - Zakura transport defaults (`max_idle_timeout_ms`, stream windows, `min_ack_delay`, zero
//!   uni streams, no datagrams, no SNI) follow `zakura-quic` v3.0.0 (MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const auth = @import("quic_tls_auth.zig");
const ks = @import("quic_tls_keyschedule.zig");

/// Byte bounds for TLS 1.3 over QUIC handshake framing and extensions.
pub const handshake_header_bytes: u32 = 4;
pub const max_handshake_message_bytes: u32 = 16 * 1024;
pub const max_handshake_body_bytes: u32 = max_handshake_message_bytes - handshake_header_bytes;
pub const max_alpn_count: u8 = 4;
pub const max_alpn_bytes: u32 = 64;
pub const max_transport_params_bytes: u32 = 1_024;
pub const max_cert_request_context_bytes: u32 = 64;
pub const max_cid_bytes: u8 = 20;
pub const max_extensions_per_message: u8 = 16;
pub const max_transport_params_count: u8 = 64;

/// Key-exchange share and shared-secret sizes for `X25519` and `X25519MLKEM1024` (`TLS-9`).
pub const x25519_share_bytes: u32 = 32;
pub const mlkem1024_ek_bytes: u32 = 1_568;
pub const mlkem1024_ct_bytes: u32 = 1_568;
pub const hybrid_key_share_bytes: u32 = mlkem1024_ek_bytes + x25519_share_bytes;
pub const hybrid_shared_secret_bytes: u32 = 64;

/// QUIC variable-length integer and stream limits (RFC 9000 Section 16 & 18.2).
pub const max_quic_varint: u64 = (@as(u64, 1) << 62) - 1;
pub const max_streams_limit: u64 = @as(u64, 1) << 60;
pub const min_udp_payload_size: u64 = 1_200;
pub const max_ack_delay_exponent: u64 = 20;
pub const max_ack_delay_limit_ms: u64 = 16_383;
pub const min_active_cid_limit: u64 = 2;

/// TLS 1.3 protocol version, cipher suite, group, and certificate-type wire constants.
pub const protocol_version_legacy: u16 = 0x0303;
pub const protocol_version_tls13: u16 = 0x0304;
pub const cipher_suite_aes_128_gcm_sha256: u16 = ks.cipher_suite_aes_128_gcm_sha256;
pub const named_group_x25519: u16 = 0x001d;
pub const named_group_x25519_mlkem1024: u16 = 0xfe24;
pub const cert_type_x509: u8 = 0;
pub const cert_type_raw_public_key: u8 = 2;

/// TLS extension type identifiers (RFC 8446, RFC 7301, RFC 7250, RFC 9001 Section 8.2).
pub const ext_server_name: u16 = 0x0000;
pub const ext_supported_groups: u16 = 0x000a;
pub const ext_signature_algorithms: u16 = 0x000d;
pub const ext_alpn: u16 = 0x0010;
pub const ext_client_cert_type: u16 = 0x0013;
pub const ext_server_cert_type: u16 = 0x0014;
pub const ext_supported_versions: u16 = 0x002b;
pub const ext_certificate_authorities: u16 = 0x002f;
pub const ext_oid_filters: u16 = 0x0030;
pub const ext_signature_algorithms_cert: u16 = 0x0032;
pub const ext_key_share: u16 = 0x0033;
pub const ext_quic_transport_parameters: u16 = 0x0039;

/// QUIC transport parameter IDs (RFC 9000 Section 18.2 & draft-ietf-quic-ack-frequency).
pub const tp_original_destination_cid: u64 = 0x00;
pub const tp_max_idle_timeout: u64 = 0x01;
pub const tp_stateless_reset_token: u64 = 0x02;
pub const tp_max_udp_payload_size: u64 = 0x03;
pub const tp_initial_max_data: u64 = 0x04;
pub const tp_initial_max_stream_data_bidi_local: u64 = 0x05;
pub const tp_initial_max_stream_data_bidi_remote: u64 = 0x06;
pub const tp_initial_max_stream_data_uni: u64 = 0x07;
pub const tp_initial_max_streams_bidi: u64 = 0x08;
pub const tp_initial_max_streams_uni: u64 = 0x09;
pub const tp_ack_delay_exponent: u64 = 0x0a;
pub const tp_max_ack_delay: u64 = 0x0b;
pub const tp_disable_active_migration: u64 = 0x0c;
pub const tp_preferred_address: u64 = 0x0d;
pub const tp_active_connection_id_limit: u64 = 0x0e;
pub const tp_initial_source_cid: u64 = 0x0f;
pub const tp_retry_source_cid: u64 = 0x10;
pub const tp_min_ack_delay: u64 = 0xff04_de1b;

/// SHA-256("HelloRetryRequest") magic random sentinel (RFC 8446 Section 4.1.3).
pub const hello_retry_request_random = [32]u8{
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
    0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
    0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
};

/// TLS 1.2 and TLS 1.1 downgrade protection sentinels in `ServerHello.random[24..32]`.
pub const downgrade_tls12_sentinel = [8]u8{ 0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01 };
pub const downgrade_tls11_sentinel = [8]u8{ 0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00 };

comptime {
    assert(handshake_header_bytes == 4);
    assert(max_handshake_message_bytes == 16_384);
    assert(max_transport_params_bytes == 1_024);
    assert(hybrid_key_share_bytes == 1_600);
    assert(hybrid_shared_secret_bytes == 64);
    assert(max_quic_varint == 0x3fff_ffff_ffff_ffff);
    assert(max_streams_limit == 0x1000_0000_0000_0000);
}

/// TLS 1.3 handshake wire profile selector (`zakura_v3` for stock `p2p-v2/5`, or classical RPK).
pub const HandshakeProfile = enum(u8) {
    zakura_v3 = 0,
    ed25519_rpk = 1,

    /// Returns the TLS NamedGroup code point mandated by this profile.
    pub fn named_group(self: HandshakeProfile) u16 {
        const group: u16 = switch (self) {
            .zakura_v3 => named_group_x25519_mlkem1024,
            .ed25519_rpk => named_group_x25519,
        };
        assert(group == named_group_x25519_mlkem1024 or group == named_group_x25519);
        assert(group != 0);
        return group;
    }

    /// Returns the TLS SignatureScheme code point mandated by this profile.
    pub fn signature_scheme(self: HandshakeProfile) u16 {
        const scheme: u16 = switch (self) {
            .zakura_v3 => auth.sig_scheme_zakura_composite,
            .ed25519_rpk => auth.sig_scheme_ed25519,
        };
        assert(scheme == auth.sig_scheme_zakura_composite or scheme == auth.sig_scheme_ed25519);
        assert(scheme != 0);
        return scheme;
    }

    /// Returns the exact key-share payload length in bytes for this profile.
    pub fn key_share_bytes(self: HandshakeProfile) u32 {
        const len: u32 = switch (self) {
            .zakura_v3 => hybrid_key_share_bytes,
            .ed25519_rpk => x25519_share_bytes,
        };
        assert(len == 1_600 or len == 32);
        assert(len <= max_handshake_body_bytes);
        return len;
    }

    /// Returns the exact shared-secret byte length fed into TLS 1.3 HKDF-Extract.
    pub fn shared_secret_bytes(self: HandshakeProfile) u32 {
        const len: u32 = switch (self) {
            .zakura_v3 => hybrid_shared_secret_bytes,
            .ed25519_rpk => x25519_share_bytes,
        };
        assert(len == 64 or len == 32);
        assert(len <= ks.max_shared_secret_bytes);
        return len;
    }
};

/// TLS 1.3 handshake message types relevant to QUIC (RFC 8446 Section 4, RFC 9001).
pub const HandshakeType = enum(u8) {
    client_hello = 1,
    server_hello = 2,
    new_session_ticket = 4,
    encrypted_extensions = 8,
    certificate = 11,
    certificate_request = 13,
    certificate_verify = 15,
    finished = 20,
    key_update = 24,

    pub fn from_u8(raw: u8) WireError!HandshakeType {
        return switch (raw) {
            1 => .client_hello,
            2 => .server_hello,
            4 => .new_session_ticket,
            8 => .encrypted_extensions,
            11 => .certificate,
            13 => .certificate_request,
            15 => .certificate_verify,
            20 => .finished,
            24 => .key_update,
            else => error.UnknownHandshakeType,
        };
    }
};

/// Explicit error set for TLS 1.3 over QUIC wire encoding and decoding.
pub const WireError = error{
    BufferTooSmall,
    DowngradeDetected,
    DuplicateExtension,
    DuplicateTransportParameter,
    EmptyAlpnList,
    EmptyCertificateList,
    HelloRetryRequestUnsupported,
    InvalidAlpn,
    InvalidCertificateContext,
    InvalidCertificateEntry,
    InvalidCipherSuite,
    InvalidCompressionMethod,
    InvalidExtensionLength,
    InvalidFinishedLength,
    InvalidKeyShare,
    InvalidLegacySessionId,
    InvalidLegacyVersion,
    InvalidProtocolVersion,
    InvalidSignatureScheme,
    InvalidTransportParameter,
    MissingExtension,
    MultipleCertificatesUnsupported,
    OversizedContext,
    OversizedHandshakeMessage,
    OversizedTransportParams,
    ServerOnlyTransportParameter,
    TooManyExtensions,
    TooManyTransportParameters,
    TrailingBytes,
    Truncated,
    UnexpectedExtension,
    UnknownHandshakeType,
    UnsupportedCertificateType,
    VarIntOverflow,
};

/// Parsed 4-byte TLS 1.3 handshake header (`msg_type || uint24_len`).
pub const HandshakeHeader = struct {
    msg_type: HandshakeType,
    body_len: u32,
};

/// Bounded QUIC Connection ID buffer (0..=20 bytes).
pub const CidBuf = struct {
    len: u8 = 0,
    bytes: [max_cid_bytes]u8 = [_]u8{0} ** max_cid_bytes,

    pub fn from_slice(src: []const u8) WireError!CidBuf {
        if (src.len > max_cid_bytes) return error.InvalidTransportParameter;
        var out = CidBuf{ .len = @intCast(src.len) };
        if (src.len > 0) @memcpy(out.bytes[0..src.len], src);
        assert(out.len <= max_cid_bytes);
        assert(out.len == src.len);
        return out;
    }

    pub fn slice(self: *const CidBuf) []const u8 {
        assert(self.len <= max_cid_bytes);
        assert(self.bytes.len == max_cid_bytes);
        return self.bytes[0..self.len];
    }
};

/// Decoded QUIC v1 transport parameters carried in TLS extension `0x0039` (RFC 9000 §18.2).
pub const TransportParams = struct {
    original_destination_cid: ?CidBuf = null,
    max_idle_timeout_ms: u64 = 0,
    stateless_reset_token: ?[16]u8 = null,
    max_udp_payload_size: u64 = 65_527,
    initial_max_data: u64 = 0,
    initial_max_stream_data_bidi_local: u64 = 0,
    initial_max_stream_data_bidi_remote: u64 = 0,
    initial_max_stream_data_uni: u64 = 0,
    initial_max_streams_bidi: u64 = 0,
    initial_max_streams_uni: u64 = 0,
    ack_delay_exponent: u64 = 3,
    max_ack_delay_ms: u64 = 25,
    disable_active_migration: bool = false,
    active_connection_id_limit: u64 = 2,
    initial_source_cid: ?CidBuf = null,
    retry_source_cid: ?CidBuf = null,
    min_ack_delay_us: ?u64 = null,

    /// Returns Zakura's default client QUIC transport parameters (`zakura-quic` SPEC §5 & §9).
    pub fn zakura_client_default(initial_scid: []const u8) WireError!TransportParams {
        const scid = try CidBuf.from_slice(initial_scid);
        const params = TransportParams{
            .max_idle_timeout_ms = 150_000,
            .max_udp_payload_size = 1_472,
            .initial_max_data = 32 * 1024 * 1024,
            .initial_max_stream_data_bidi_local = 16 * 1024 * 1024,
            .initial_max_stream_data_bidi_remote = 16 * 1024 * 1024,
            .initial_max_stream_data_uni = 0,
            .initial_max_streams_bidi = 1_024,
            .initial_max_streams_uni = 0,
            .ack_delay_exponent = 3,
            .max_ack_delay_ms = 25,
            .disable_active_migration = false,
            .active_connection_id_limit = 2,
            .initial_source_cid = scid,
            .min_ack_delay_us = 1_000,
        };
        assert(params.initial_max_streams_uni == 0);
        assert(params.max_udp_payload_size >= min_udp_payload_size);
        return params;
    }
};

/// Parameters for deterministic TLS 1.3 over QUIC `ClientHello` encoding.
pub const ClientHelloParams = struct {
    profile: HandshakeProfile = .zakura_v3,
    random: [32]u8,
    key_share: []const u8,
    alpn_protocols: []const []const u8,
    transport_params: []const u8,
    offer_client_rpk: bool = true,
};

/// Parsed and validated TLS 1.3 `ServerHello` fields (RFC 8446 Section 4.1.3).
pub const ParsedServerHello = struct {
    server_random: [32]u8,
    cipher_suite: u16,
    named_group: u16,
    server_key_share: []const u8,
};

/// Parsed TLS 1.3 `EncryptedExtensions` fields for RFC 7250 QUIC (zero-copy slices).
pub const ParsedEncryptedExtensions = struct {
    alpn: ?[]const u8,
    server_cert_type: ?u8,
    client_cert_type: ?u8,
    transport_params: ?[]const u8,
};

/// Parsed TLS 1.3 `CertificateRequest` fields (RFC 8446 Section 4.3.2).
pub const ParsedCertificateRequest = struct {
    context: []const u8,
    supports_required_scheme: bool,
};

/// Parsed TLS 1.3 `CertificateVerify` fields (RFC 8446 Section 4.4.3).
pub const ParsedCertificateVerify = struct {
    scheme: u16,
    signature: []const u8,
};

/// Parsed TLS 1.3 `NewSessionTicket` fields (RFC 8446 Section 4.6.1).
pub const ParsedNewSessionTicket = struct {
    ticket_lifetime: u32,
    ticket_age_add: u32,
    nonce: []const u8,
    ticket: []const u8,
};

/// Decodes a 4-byte TLS 1.3 handshake header and checks bounded message length.
pub fn decode_handshake_header(bytes: []const u8) WireError!HandshakeHeader {
    if (bytes.len < handshake_header_bytes) return error.Truncated;
    const msg_type = try HandshakeType.from_u8(bytes[0]);
    const body_len = read_u24_be(bytes[1..4]);
    if (body_len > max_handshake_body_bytes) return error.OversizedHandshakeMessage;
    assert(body_len + handshake_header_bytes <= max_handshake_message_bytes);
    assert(bytes.len >= handshake_header_bytes);
    return HandshakeHeader{ .msg_type = msg_type, .body_len = body_len };
}

/// Encodes `params` into RFC 9000 Section 18 QUIC transport parameter wire bytes.
pub fn encode_transport_params(params: *const TransportParams, out: []u8) WireError![]const u8 {
    try validate_transport_params(params);
    var pos: u32 = 0;
    if (params.original_destination_cid) |*cid| {
        try write_tp_bytes(out, &pos, tp_original_destination_cid, cid.slice());
    }
    try write_tp_u64(out, &pos, tp_max_idle_timeout, params.max_idle_timeout_ms);
    if (params.stateless_reset_token) |*tok| {
        try write_tp_bytes(out, &pos, tp_stateless_reset_token, tok);
    }
    try write_tp_u64(out, &pos, tp_max_udp_payload_size, params.max_udp_payload_size);
    try write_tp_u64(out, &pos, tp_initial_max_data, params.initial_max_data);
    try write_tp_u64(
        out,
        &pos,
        tp_initial_max_stream_data_bidi_local,
        params.initial_max_stream_data_bidi_local,
    );
    try write_tp_u64(
        out,
        &pos,
        tp_initial_max_stream_data_bidi_remote,
        params.initial_max_stream_data_bidi_remote,
    );
    try write_tp_u64(out, &pos, tp_initial_max_stream_data_uni, params.initial_max_stream_data_uni);
    try write_tp_u64(out, &pos, tp_initial_max_streams_bidi, params.initial_max_streams_bidi);
    try write_tp_u64(out, &pos, tp_initial_max_streams_uni, params.initial_max_streams_uni);
    try write_tp_u64(out, &pos, tp_ack_delay_exponent, params.ack_delay_exponent);
    try write_tp_u64(out, &pos, tp_max_ack_delay, params.max_ack_delay_ms);
    if (params.disable_active_migration) {
        try write_tp_bytes(out, &pos, tp_disable_active_migration, "");
    }
    try write_tp_u64(out, &pos, tp_active_connection_id_limit, params.active_connection_id_limit);
    if (params.initial_source_cid) |*cid| {
        try write_tp_bytes(out, &pos, tp_initial_source_cid, cid.slice());
    }
    if (params.retry_source_cid) |*cid| {
        try write_tp_bytes(out, &pos, tp_retry_source_cid, cid.slice());
    }
    if (params.min_ack_delay_us) |min_us| {
        try write_tp_u64(out, &pos, tp_min_ack_delay, min_us);
    }
    if (pos > max_transport_params_bytes) return error.OversizedTransportParams;
    assert(pos <= out.len);
    assert(pos > 0);
    return out[0..pos];
}

/// Decodes and validates QUIC transport parameters per RFC 9000 Section 18.2.
pub fn decode_transport_params(
    bytes: []const u8,
    is_server_params: bool,
) WireError!TransportParams {
    if (bytes.len > max_transport_params_bytes) return error.OversizedTransportParams;
    var params = TransportParams{};
    var seen_ids: [max_transport_params_count]u64 = [_]u64{0} ** max_transport_params_count;
    var seen_count: u8 = 0;
    var pos: u32 = 0;

    while (pos < bytes.len) {
        const id = try decode_varint(bytes, &pos);
        const val_len_u64 = try decode_varint(bytes, &pos);
        if (val_len_u64 > bytes.len - pos) return error.Truncated;
        const val_len: u32 = @intCast(val_len_u64);
        const val = bytes[pos .. pos + val_len];
        pos += val_len;

        try record_unique_tp_id(&seen_ids, &seen_count, id);
        try apply_transport_param(&params, id, val, is_server_params);
    }
    try validate_transport_params(&params);
    assert(pos == bytes.len);
    assert(seen_count <= max_transport_params_count);
    return params;
}

/// Encodes a deterministic TLS 1.3 over QUIC `ClientHello` (no SNI, RFC 7250 RPK, `0x0039`).
pub fn encode_client_hello(out: []u8, params: *const ClientHelloParams) WireError![]const u8 {
    try validate_client_hello_params(params);
    if (out.len < handshake_header_bytes) return error.BufferTooSmall;
    var pos: u32 = handshake_header_bytes;
    try write_u16_be(out, &pos, protocol_version_legacy);
    try write_bytes(out, &pos, &params.random);
    // RFC 9001 Section 8.4: QUIC MUST NOT use middlebox compatibility mode (empty session ID).
    try write_u8(out, &pos, 0);
    try write_u16_be(out, &pos, 2);
    try write_u16_be(out, &pos, cipher_suite_aes_128_gcm_sha256);
    try write_u8(out, &pos, 1);
    try write_u8(out, &pos, 0);

    const ext_len_pos = pos;
    try write_u16_be(out, &pos, 0);
    const ext_start = pos;
    try write_ch_extensions(out, &pos, params);
    const ext_len: u32 = pos - ext_start;
    if (ext_len > std.math.maxInt(u16)) return error.OversizedHandshakeMessage;
    std.mem.writeInt(u16, out[ext_len_pos..][0..2], @intCast(ext_len), .big);

    const body_len: u32 = pos - handshake_header_bytes;
    if (body_len > max_handshake_body_bytes) return error.OversizedHandshakeMessage;
    write_handshake_header_unchecked(out, .client_hello, body_len);
    assert(pos == handshake_header_bytes + body_len);
    assert(pos <= max_handshake_message_bytes);
    return out[0..pos];
}

/// Encodes a TLS 1.3 RFC 7250 raw-public-key `Certificate` handshake message.
pub fn encode_certificate_rpk(
    out: []u8,
    context: []const u8,
    spki: []const u8,
) WireError![]const u8 {
    if (context.len > max_cert_request_context_bytes) return error.OversizedContext;
    if (spki.len == 0) return error.InvalidCertificateEntry;
    if (spki.len > max_handshake_body_bytes - 16) return error.OversizedHandshakeMessage;
    const entry_len: u32 = 3 + @as(u32, @intCast(spki.len)) + 2;
    const body_len: u32 = 1 + @as(u32, @intCast(context.len)) + 3 + entry_len;
    if (body_len > max_handshake_body_bytes) return error.OversizedHandshakeMessage;
    if (out.len < handshake_header_bytes + body_len) return error.BufferTooSmall;

    var pos: u32 = handshake_header_bytes;
    try write_u8(out, &pos, @intCast(context.len));
    try write_bytes(out, &pos, context);
    try write_u24_be(out, &pos, entry_len);
    try write_u24_be(out, &pos, @intCast(spki.len));
    try write_bytes(out, &pos, spki);
    try write_u16_be(out, &pos, 0);

    write_handshake_header_unchecked(out, .certificate, body_len);
    assert(pos == handshake_header_bytes + body_len);
    assert(out[0] == @intFromEnum(HandshakeType.certificate));
    return out[0..pos];
}

/// Encodes a TLS 1.3 `CertificateVerify` handshake message (RFC 8446 Section 4.4.3).
pub fn encode_certificate_verify(
    out: []u8,
    scheme: u16,
    signature: []const u8,
) WireError![]const u8 {
    if (signature.len == 0) return error.InvalidSignatureScheme;
    if (signature.len > max_handshake_body_bytes - 4) return error.OversizedHandshakeMessage;
    const body_len: u32 = 4 + @as(u32, @intCast(signature.len));
    if (out.len < handshake_header_bytes + body_len) return error.BufferTooSmall;

    var pos: u32 = handshake_header_bytes;
    try write_u16_be(out, &pos, scheme);
    try write_u16_be(out, &pos, @intCast(signature.len));
    try write_bytes(out, &pos, signature);
    write_handshake_header_unchecked(out, .certificate_verify, body_len);
    assert(pos == handshake_header_bytes + body_len);
    assert(out[0] == @intFromEnum(HandshakeType.certificate_verify));
    return out[0..pos];
}

/// Encodes a TLS 1.3 `Finished` handshake message (RFC 8446 Section 4.4.4).
pub fn encode_finished(out: []u8, verify_data: [ks.secret_bytes]u8) WireError![]const u8 {
    const total: u32 = handshake_header_bytes + ks.secret_bytes;
    if (out.len < total) return error.BufferTooSmall;
    write_handshake_header_unchecked(out, .finished, ks.secret_bytes);
    @memcpy(out[handshake_header_bytes..total], &verify_data);
    assert(out[0] == @intFromEnum(HandshakeType.finished));
    assert(total == 36);
    return out[0..total];
}

/// Decodes and validates a TLS 1.3 `ServerHello` body for `expected_group` and `0x1301`.
pub fn decode_server_hello(
    body: []const u8,
    expected_group: u16,
) WireError!ParsedServerHello {
    if (body.len > max_handshake_body_bytes) return error.OversizedHandshakeMessage;
    var pos: u32 = 0;
    const legacy_ver = try read_u16_be(body, &pos);
    if (legacy_ver != protocol_version_legacy) return error.InvalidLegacyVersion;
    const random_slice = try read_slice(body, &pos, 32);
    const server_random: [32]u8 = random_slice[0..32].*;
    if (std.mem.eql(u8, &server_random, &hello_retry_request_random)) {
        return error.HelloRetryRequestUnsupported;
    }
    if (std.mem.eql(u8, server_random[24..32], &downgrade_tls12_sentinel)) {
        return error.DowngradeDetected;
    }
    if (std.mem.eql(u8, server_random[24..32], &downgrade_tls11_sentinel)) {
        return error.DowngradeDetected;
    }

    const sid_len = try read_u8(body, &pos);
    if (sid_len != 0) return error.InvalidLegacySessionId;
    const suite = try read_u16_be(body, &pos);
    if (suite != cipher_suite_aes_128_gcm_sha256) return error.InvalidCipherSuite;
    const comp = try read_u8(body, &pos);
    if (comp != 0) return error.InvalidCompressionMethod;

    const ext_len = try read_u16_be(body, &pos);
    const ext_bytes = try read_slice(body, &pos, ext_len);
    if (pos != body.len) return error.TrailingBytes;

    const exts = try parse_server_hello_extensions(ext_bytes, expected_group);
    assert(suite == cipher_suite_aes_128_gcm_sha256);
    assert(exts.named_group == expected_group);
    return ParsedServerHello{
        .server_random = server_random,
        .cipher_suite = suite,
        .named_group = exts.named_group,
        .server_key_share = exts.key_share,
    };
}

/// Decodes and validates a TLS 1.3 `EncryptedExtensions` body (RFC 8446, RFC 7250, RFC 9001).
pub fn decode_encrypted_extensions(
    body: []const u8,
    offered_client_rpk: bool,
) WireError!ParsedEncryptedExtensions {
    if (body.len > max_handshake_body_bytes) return error.OversizedHandshakeMessage;
    var pos: u32 = 0;
    const ext_len = try read_u16_be(body, &pos);
    const ext_bytes = try read_slice(body, &pos, ext_len);
    if (pos != body.len) return error.TrailingBytes;

    var seen: [max_extensions_per_message]u16 = [_]u16{0} ** max_extensions_per_message;
    var seen_count: u8 = 0;
    var parsed = ParsedEncryptedExtensions{
        .alpn = null,
        .server_cert_type = null,
        .client_cert_type = null,
        .transport_params = null,
    };

    var epos: u32 = 0;
    while (epos < ext_bytes.len) {
        const ext_type = try read_u16_be(ext_bytes, &epos);
        const data_len = try read_u16_be(ext_bytes, &epos);
        const data = try read_slice(ext_bytes, &epos, data_len);
        try record_unique_ext(&seen, &seen_count, ext_type);
        try apply_ee_extension(&parsed, ext_type, data, offered_client_rpk);
    }
    assert(epos == ext_bytes.len);
    assert(seen_count <= max_extensions_per_message);
    return parsed;
}

/// Decodes a TLS 1.3 `CertificateRequest` body and checks for `required_scheme` (RFC 8446 §4.3.2).
pub fn decode_certificate_request(
    body: []const u8,
    required_scheme: u16,
) WireError!ParsedCertificateRequest {
    if (body.len > max_handshake_body_bytes) return error.OversizedHandshakeMessage;
    var pos: u32 = 0;
    const ctx_len = try read_u8(body, &pos);
    if (ctx_len > max_cert_request_context_bytes) return error.OversizedContext;
    const context = try read_slice(body, &pos, ctx_len);
    const ext_len = try read_u16_be(body, &pos);
    const ext_bytes = try read_slice(body, &pos, ext_len);
    if (pos != body.len) return error.TrailingBytes;

    var seen: [max_extensions_per_message]u16 = [_]u16{0} ** max_extensions_per_message;
    var seen_count: u8 = 0;
    var saw_sig_algs = false;
    var supports_required = false;
    var epos: u32 = 0;
    while (epos < ext_bytes.len) {
        const ext_type = try read_u16_be(ext_bytes, &epos);
        const data_len = try read_u16_be(ext_bytes, &epos);
        const data = try read_slice(ext_bytes, &epos, data_len);
        try record_unique_ext(&seen, &seen_count, ext_type);
        switch (ext_type) {
            ext_signature_algorithms => {
                saw_sig_algs = true;
                supports_required = try parse_sig_algs_contains(data, required_scheme);
            },
            ext_signature_algorithms_cert => {
                _ = try parse_sig_algs_contains(data, required_scheme);
            },
            ext_certificate_authorities, ext_oid_filters => {},
            else => return error.UnexpectedExtension,
        }
    }
    if (!saw_sig_algs) return error.MissingExtension;
    assert(epos == ext_bytes.len);
    assert(context.len <= max_cert_request_context_bytes);
    return ParsedCertificateRequest{
        .context = context,
        .supports_required_scheme = supports_required,
    };
}

/// Decodes a server TLS 1.3 RFC 7250 raw-public-key `Certificate` body (single entry, no chain).
pub fn decode_certificate_rpk(body: []const u8) WireError![]const u8 {
    if (body.len > max_handshake_body_bytes) return error.OversizedHandshakeMessage;
    var pos: u32 = 0;
    const ctx_len = try read_u8(body, &pos);
    // RFC 8446 Section 4.4.2: server Certificate request context MUST be empty.
    if (ctx_len != 0) return error.InvalidCertificateContext;
    const list_len = try read_u24_be_checked(body, &pos);
    if (list_len == 0) return error.EmptyCertificateList;
    const list_bytes = try read_slice(body, &pos, list_len);
    if (pos != body.len) return error.TrailingBytes;

    var lpos: u32 = 0;
    const spki_len = try read_u24_be_checked(list_bytes, &lpos);
    if (spki_len == 0) return error.InvalidCertificateEntry;
    const spki = try read_slice(list_bytes, &lpos, spki_len);
    const entry_ext_len = try read_u16_be(list_bytes, &lpos);
    // No certificate-level extensions (OCSP/SCT) were offered in ClientHello.
    if (entry_ext_len != 0) return error.UnexpectedExtension;
    if (lpos != list_bytes.len) return error.MultipleCertificatesUnsupported;
    assert(spki.len == spki_len);
    assert(pos == body.len);
    return spki;
}

/// Decodes a TLS 1.3 `CertificateVerify` body (RFC 8446 Section 4.4.3).
pub fn decode_certificate_verify(body: []const u8) WireError!ParsedCertificateVerify {
    if (body.len > max_handshake_body_bytes) return error.OversizedHandshakeMessage;
    var pos: u32 = 0;
    const scheme = try read_u16_be(body, &pos);
    const sig_len = try read_u16_be(body, &pos);
    if (sig_len == 0) return error.InvalidSignatureScheme;
    const sig = try read_slice(body, &pos, sig_len);
    if (pos != body.len) return error.TrailingBytes;
    assert(sig.len == sig_len);
    assert(pos == body.len);
    return ParsedCertificateVerify{ .scheme = scheme, .signature = sig };
}

/// Decodes a TLS 1.3 `Finished` body (exact 32-byte SHA-256 verify_data, RFC 8446 §4.4.4).
pub fn decode_finished(body: []const u8) WireError![ks.secret_bytes]u8 {
    if (body.len != ks.secret_bytes) return error.InvalidFinishedLength;
    const verify_data: [ks.secret_bytes]u8 = body[0..ks.secret_bytes].*;
    assert(verify_data.len == ks.secret_bytes);
    assert(body.len == 32);
    return verify_data;
}

/// Structurally validates a post-handshake TLS 1.3 `NewSessionTicket` body (RFC 8446 §4.6.1).
pub fn decode_new_session_ticket(body: []const u8) WireError!ParsedNewSessionTicket {
    if (body.len > max_handshake_body_bytes) return error.OversizedHandshakeMessage;
    var pos: u32 = 0;
    const lifetime = try read_u32_be(body, &pos);
    const age_add = try read_u32_be(body, &pos);
    const nonce_len = try read_u8(body, &pos);
    const nonce = try read_slice(body, &pos, nonce_len);
    const ticket_len = try read_u16_be(body, &pos);
    if (ticket_len == 0) return error.InvalidExtensionLength;
    const ticket = try read_slice(body, &pos, ticket_len);
    const ext_len = try read_u16_be(body, &pos);
    const ext_bytes = try read_slice(body, &pos, ext_len);
    if (pos != body.len) return error.TrailingBytes;

    // Validate extension framing inside NewSessionTicket without storing tickets (TLS-10).
    var seen: [max_extensions_per_message]u16 = [_]u16{0} ** max_extensions_per_message;
    var seen_count: u8 = 0;
    var epos: u32 = 0;
    while (epos < ext_bytes.len) {
        const ext_type = try read_u16_be(ext_bytes, &epos);
        const data_len = try read_u16_be(ext_bytes, &epos);
        _ = try read_slice(ext_bytes, &epos, data_len);
        try record_unique_ext(&seen, &seen_count, ext_type);
    }
    assert(epos == ext_bytes.len);
    assert(ticket.len > 0);
    return ParsedNewSessionTicket{
        .ticket_lifetime = lifetime,
        .ticket_age_add = age_add,
        .nonce = nonce,
        .ticket = ticket,
    };
}

const ServerHelloExts = struct {
    named_group: u16,
    key_share: []const u8,
};

fn expected_key_share_len(group: u16) WireError!u32 {
    if (group == named_group_x25519_mlkem1024) {
        assert(hybrid_key_share_bytes == 1_600);
        return hybrid_key_share_bytes;
    }
    if (group == named_group_x25519) {
        assert(x25519_share_bytes == 32);
        return x25519_share_bytes;
    }
    return error.InvalidKeyShare;
}

fn parse_server_hello_extensions(
    ext_bytes: []const u8,
    expected_group: u16,
) WireError!ServerHelloExts {
    const share_len = try expected_key_share_len(expected_group);
    var seen: [max_extensions_per_message]u16 = [_]u16{0} ** max_extensions_per_message;
    var seen_count: u8 = 0;
    var saw_version = false;
    var saw_key_share = false;
    var group: u16 = 0;
    var key_share: []const u8 = "";
    var pos: u32 = 0;

    while (pos < ext_bytes.len) {
        const ext_type = try read_u16_be(ext_bytes, &pos);
        const data_len = try read_u16_be(ext_bytes, &pos);
        const data = try read_slice(ext_bytes, &pos, data_len);
        try record_unique_ext(&seen, &seen_count, ext_type);
        if (ext_type == ext_supported_versions) {
            if (data.len != 2) return error.InvalidExtensionLength;
            if (std.mem.readInt(u16, data[0..2], .big) != protocol_version_tls13) {
                return error.InvalidProtocolVersion;
            }
            saw_version = true;
        } else if (ext_type == ext_key_share) {
            if (data.len != 4 + share_len) return error.InvalidKeyShare;
            group = std.mem.readInt(u16, data[0..2], .big);
            if (group != expected_group) return error.InvalidKeyShare;
            if (std.mem.readInt(u16, data[2..4], .big) != share_len) {
                return error.InvalidKeyShare;
            }
            key_share = data[4 .. 4 + share_len];
            saw_key_share = true;
        } else {
            return error.UnexpectedExtension;
        }
    }
    if (!saw_version) return error.MissingExtension;
    if (!saw_key_share) return error.MissingExtension;
    assert(pos == ext_bytes.len);
    assert(key_share.len == share_len);
    return ServerHelloExts{ .named_group = group, .key_share = key_share };
}

fn apply_ee_extension(
    parsed: *ParsedEncryptedExtensions,
    ext_type: u16,
    data: []const u8,
    offered_client_rpk: bool,
) WireError!void {
    assert(data.len <= max_handshake_body_bytes);
    switch (ext_type) {
        ext_alpn => {
            var pos: u32 = 0;
            const list_len = try read_u16_be(data, &pos);
            if (list_len == 0) return error.InvalidAlpn;
            if (pos + list_len != data.len) return error.InvalidAlpn;
            const proto_len = try read_u8(data, &pos);
            if (proto_len == 0) return error.InvalidAlpn;
            if (proto_len > max_alpn_bytes) return error.InvalidAlpn;
            const proto = try read_slice(data, &pos, proto_len);
            // Server MUST select exactly one ALPN protocol (RFC 7301 Section 3.1).
            if (pos != data.len) return error.InvalidAlpn;
            parsed.alpn = proto;
            assert(parsed.alpn.?.len >= 1);
        },
        ext_server_cert_type => {
            if (data.len != 1) return error.InvalidExtensionLength;
            parsed.server_cert_type = data[0];
            assert(parsed.server_cert_type != null);
        },
        ext_client_cert_type => {
            if (!offered_client_rpk) return error.UnexpectedExtension;
            if (data.len != 1) return error.InvalidExtensionLength;
            parsed.client_cert_type = data[0];
            assert(parsed.client_cert_type != null);
        },
        ext_quic_transport_parameters => {
            if (data.len > max_transport_params_bytes) return error.OversizedTransportParams;
            parsed.transport_params = data;
            assert(parsed.transport_params.?.len <= max_transport_params_bytes);
        },
        else => return error.UnexpectedExtension,
    }
}

fn parse_sig_algs_contains(data: []const u8, required_scheme: u16) WireError!bool {
    var pos: u32 = 0;
    const list_len = try read_u16_be(data, &pos);
    if (list_len == 0) return error.InvalidExtensionLength;
    if ((list_len & 1) != 0) return error.InvalidExtensionLength;
    if (pos + list_len != data.len) return error.InvalidExtensionLength;

    var found = false;
    while (pos < data.len) {
        const scheme = try read_u16_be(data, &pos);
        if (scheme == required_scheme) found = true;
    }
    assert(pos == data.len);
    assert(list_len >= 2);
    return found;
}

fn validate_client_hello_params(params: *const ClientHelloParams) WireError!void {
    if (params.key_share.len != params.profile.key_share_bytes()) return error.InvalidKeyShare;
    if (params.profile == .zakura_v3 and !params.offer_client_rpk) {
        return error.UnsupportedCertificateType;
    }
    if (params.alpn_protocols.len == 0) return error.EmptyAlpnList;
    if (params.alpn_protocols.len > max_alpn_count) return error.InvalidAlpn;
    if (params.transport_params.len == 0) return error.InvalidTransportParameter;
    if (params.transport_params.len > max_transport_params_bytes) {
        return error.OversizedTransportParams;
    }
    for (params.alpn_protocols) |proto| {
        if (proto.len == 0) return error.InvalidAlpn;
        if (proto.len > max_alpn_bytes) return error.InvalidAlpn;
    }
    assert(params.alpn_protocols.len <= max_alpn_count);
    assert(params.transport_params.len <= max_transport_params_bytes);
}

fn write_ch_extensions(
    out: []u8,
    pos: *u32,
    params: *const ClientHelloParams,
) WireError!void {
    const group = params.profile.named_group();
    const scheme = params.profile.signature_scheme();
    const share_len_u16: u16 = @intCast(params.key_share.len);
    const share_entry_len: u16 = 4 + share_len_u16;

    // 1. supported_versions = [TLS 1.3 (0x0304)].
    try write_ext_header(out, pos, ext_supported_versions, 3);
    try write_u8(out, pos, 2);
    try write_u16_be(out, pos, protocol_version_tls13);

    // 2. supported_groups = [X25519MLKEM1024 (0xFE24)] or [X25519 (0x001D)].
    try write_ext_header(out, pos, ext_supported_groups, 4);
    try write_u16_be(out, pos, 2);
    try write_u16_be(out, pos, group);

    // 3. signature_algorithms = [Ed25519+ML-DSA-65 (0xFE65)] or [ed25519 (0x0807)].
    try write_ext_header(out, pos, ext_signature_algorithms, 4);
    try write_u16_be(out, pos, 2);
    try write_u16_be(out, pos, scheme);

    // 4. key_share = [group, key_share].
    try write_ext_header(out, pos, ext_key_share, 2 + share_entry_len);
    try write_u16_be(out, pos, share_entry_len);
    try write_u16_be(out, pos, group);
    try write_u16_be(out, pos, share_len_u16);
    try write_bytes(out, pos, params.key_share);

    // 5. ALPN (RFC 7301).
    var alpn_list_len: u32 = 0;
    for (params.alpn_protocols) |proto| {
        alpn_list_len += 1 + @as(u32, @intCast(proto.len));
    }
    try write_ext_header(out, pos, ext_alpn, @intCast(2 + alpn_list_len));
    try write_u16_be(out, pos, @intCast(alpn_list_len));
    for (params.alpn_protocols) |proto| {
        try write_u8(out, pos, @intCast(proto.len));
        try write_bytes(out, pos, proto);
    }

    // 6. RFC 7250 server_certificate_type = [RawPublicKey (2)] and optional/mandatory client RPK.
    try write_ext_header(out, pos, ext_server_cert_type, 2);
    try write_u8(out, pos, 1);
    try write_u8(out, pos, cert_type_raw_public_key);
    if (params.offer_client_rpk) {
        try write_ext_header(out, pos, ext_client_cert_type, 2);
        try write_u8(out, pos, 1);
        try write_u8(out, pos, cert_type_raw_public_key);
    }

    // 7. QUIC transport parameters (RFC 9001 Section 8.2, no SNI per Zakura TLS-6).
    try write_ext_header(
        out,
        pos,
        ext_quic_transport_parameters,
        @intCast(params.transport_params.len),
    );
    try write_bytes(out, pos, params.transport_params);
    assert(pos.* <= out.len);
    assert(alpn_list_len >= 2);
}

fn validate_transport_params(params: *const TransportParams) WireError!void {
    if (params.max_udp_payload_size < min_udp_payload_size) {
        return error.InvalidTransportParameter;
    }
    if (params.ack_delay_exponent > max_ack_delay_exponent) {
        return error.InvalidTransportParameter;
    }
    if (params.max_ack_delay_ms > max_ack_delay_limit_ms) {
        return error.InvalidTransportParameter;
    }
    if (params.active_connection_id_limit < min_active_cid_limit) {
        return error.InvalidTransportParameter;
    }
    if (params.initial_max_streams_bidi > max_streams_limit) {
        return error.InvalidTransportParameter;
    }
    if (params.initial_max_streams_uni > max_streams_limit) {
        return error.InvalidTransportParameter;
    }
    assert(params.max_udp_payload_size >= min_udp_payload_size);
    assert(params.active_connection_id_limit >= min_active_cid_limit);
}

fn apply_transport_param(
    params: *TransportParams,
    id: u64,
    val: []const u8,
    is_server_params: bool,
) WireError!void {
    assert(val.len <= max_transport_params_bytes);
    switch (id) {
        tp_original_destination_cid => {
            if (!is_server_params) return error.ServerOnlyTransportParameter;
            params.original_destination_cid = try CidBuf.from_slice(val);
        },
        tp_max_idle_timeout => params.max_idle_timeout_ms = try decode_exact_varint(val),
        tp_stateless_reset_token => {
            if (!is_server_params) return error.ServerOnlyTransportParameter;
            if (val.len != 16) return error.InvalidTransportParameter;
            params.stateless_reset_token = val[0..16].*;
        },
        tp_max_udp_payload_size => params.max_udp_payload_size = try decode_exact_varint(val),
        tp_initial_max_data => params.initial_max_data = try decode_exact_varint(val),
        tp_initial_max_stream_data_bidi_local => {
            params.initial_max_stream_data_bidi_local = try decode_exact_varint(val);
        },
        tp_initial_max_stream_data_bidi_remote => {
            params.initial_max_stream_data_bidi_remote = try decode_exact_varint(val);
        },
        tp_initial_max_stream_data_uni => {
            params.initial_max_stream_data_uni = try decode_exact_varint(val);
        },
        tp_initial_max_streams_bidi => {
            params.initial_max_streams_bidi = try decode_exact_varint(val);
        },
        tp_initial_max_streams_uni => {
            params.initial_max_streams_uni = try decode_exact_varint(val);
        },
        tp_ack_delay_exponent => params.ack_delay_exponent = try decode_exact_varint(val),
        tp_max_ack_delay => params.max_ack_delay_ms = try decode_exact_varint(val),
        tp_disable_active_migration => {
            if (val.len != 0) return error.InvalidTransportParameter;
            params.disable_active_migration = true;
        },
        tp_preferred_address => {
            if (!is_server_params) return error.ServerOnlyTransportParameter;
            if (val.len < 4 + 2 + 16 + 2 + 1 + 16) return error.InvalidTransportParameter;
        },
        tp_active_connection_id_limit => {
            params.active_connection_id_limit = try decode_exact_varint(val);
        },
        tp_initial_source_cid => params.initial_source_cid = try CidBuf.from_slice(val),
        tp_retry_source_cid => {
            if (!is_server_params) return error.ServerOnlyTransportParameter;
            params.retry_source_cid = try CidBuf.from_slice(val);
        },
        tp_min_ack_delay => params.min_ack_delay_us = try decode_exact_varint(val),
        else => {},
    }
    assert(id <= max_quic_varint);
}

fn record_unique_ext(
    seen: *[max_extensions_per_message]u16,
    count: *u8,
    ext_type: u16,
) WireError!void {
    assert(count.* <= max_extensions_per_message);
    var idx: u8 = 0;
    while (idx < count.*) : (idx += 1) {
        if (seen[idx] == ext_type) return error.DuplicateExtension;
    }
    if (count.* >= max_extensions_per_message) return error.TooManyExtensions;
    seen[count.*] = ext_type;
    count.* += 1;
    assert(count.* <= max_extensions_per_message);
}

fn record_unique_tp_id(
    seen: *[max_transport_params_count]u64,
    count: *u8,
    id: u64,
) WireError!void {
    assert(count.* <= max_transport_params_count);
    var idx: u8 = 0;
    while (idx < count.*) : (idx += 1) {
        if (seen[idx] == id) return error.DuplicateTransportParameter;
    }
    if (count.* >= max_transport_params_count) return error.TooManyTransportParameters;
    seen[count.*] = id;
    count.* += 1;
    assert(count.* <= max_transport_params_count);
}

fn write_handshake_header_unchecked(out: []u8, msg_type: HandshakeType, body_len: u32) void {
    assert(out.len >= handshake_header_bytes);
    assert(body_len <= max_handshake_body_bytes);
    out[0] = @intFromEnum(msg_type);
    out[1] = @truncate(body_len >> 16);
    out[2] = @truncate(body_len >> 8);
    out[3] = @truncate(body_len);
}

fn write_ext_header(out: []u8, pos: *u32, ext_type: u16, len: u16) WireError!void {
    try write_u16_be(out, pos, ext_type);
    try write_u16_be(out, pos, len);
    assert(pos.* <= out.len);
    assert(pos.* >= 4);
}

fn write_u8(out: []u8, pos: *u32, val: u8) WireError!void {
    if (pos.* > out.len or out.len - pos.* < 1) return error.BufferTooSmall;
    out[pos.*] = val;
    pos.* += 1;
    assert(pos.* <= out.len);
    assert(out[pos.* - 1] == val);
}

fn write_u16_be(out: []u8, pos: *u32, val: u16) WireError!void {
    if (pos.* > out.len or out.len - pos.* < 2) return error.BufferTooSmall;
    std.mem.writeInt(u16, out[pos.*..][0..2], val, .big);
    pos.* += 2;
    assert(pos.* <= out.len);
    assert(pos.* >= 2);
}

fn write_u24_be(out: []u8, pos: *u32, val: u32) WireError!void {
    assert(val <= 0x00ff_ffff);
    if (pos.* > out.len or out.len - pos.* < 3) return error.BufferTooSmall;
    out[pos.*] = @truncate(val >> 16);
    out[pos.* + 1] = @truncate(val >> 8);
    out[pos.* + 2] = @truncate(val);
    pos.* += 3;
    assert(pos.* <= out.len);
}

fn write_bytes(out: []u8, pos: *u32, src: []const u8) WireError!void {
    if (src.len > max_handshake_message_bytes) return error.OversizedHandshakeMessage;
    if (pos.* > out.len or out.len - pos.* < src.len) return error.BufferTooSmall;
    const len_u32: u32 = @intCast(src.len);
    if (len_u32 > 0) @memcpy(out[pos.* .. pos.* + len_u32], src);
    pos.* += len_u32;
    assert(pos.* <= out.len);
    assert(src.len == len_u32);
}

fn read_u8(bytes: []const u8, pos: *u32) WireError!u8 {
    if (pos.* > bytes.len or bytes.len - pos.* < 1) return error.Truncated;
    const val = bytes[pos.*];
    pos.* += 1;
    assert(pos.* <= bytes.len);
    assert(bytes[pos.* - 1] == val);
    return val;
}

fn read_u16_be(bytes: []const u8, pos: *u32) WireError!u16 {
    if (pos.* > bytes.len or bytes.len - pos.* < 2) return error.Truncated;
    const val = std.mem.readInt(u16, bytes[pos.*..][0..2], .big);
    pos.* += 2;
    assert(pos.* <= bytes.len);
    assert(pos.* >= 2);
    return val;
}

fn read_u24_be(bytes: *const [3]u8) u32 {
    const val: u32 = (@as(u32, bytes[0]) << 16) | (@as(u32, bytes[1]) << 8) | @as(u32, bytes[2]);
    assert(val <= 0x00ff_ffff);
    assert((val >> 24) == 0);
    return val;
}

fn read_u24_be_checked(bytes: []const u8, pos: *u32) WireError!u32 {
    if (pos.* > bytes.len or bytes.len - pos.* < 3) return error.Truncated;
    const val = read_u24_be(bytes[pos.*..][0..3]);
    pos.* += 3;
    assert(pos.* <= bytes.len);
    assert(val <= 0x00ff_ffff);
    return val;
}

fn read_u32_be(bytes: []const u8, pos: *u32) WireError!u32 {
    if (pos.* > bytes.len or bytes.len - pos.* < 4) return error.Truncated;
    const val = std.mem.readInt(u32, bytes[pos.*..][0..4], .big);
    pos.* += 4;
    assert(pos.* <= bytes.len);
    assert(pos.* >= 4);
    return val;
}

fn read_slice(bytes: []const u8, pos: *u32, len: u32) WireError![]const u8 {
    if (pos.* > bytes.len or bytes.len - pos.* < len) return error.Truncated;
    const slice = bytes[pos.* .. pos.* + len];
    pos.* += len;
    assert(slice.len == len);
    assert(pos.* <= bytes.len);
    return slice;
}

fn write_tp_u64(out: []u8, pos: *u32, id: u64, value: u64) WireError!void {
    var val_buf: [8]u8 = undefined;
    var val_pos: u32 = 0;
    try encode_varint(&val_buf, &val_pos, value);
    try write_tp_bytes(out, pos, id, val_buf[0..val_pos]);
    assert(val_pos >= 1);
    assert(val_pos <= 8);
}

fn write_tp_bytes(out: []u8, pos: *u32, id: u64, val: []const u8) WireError!void {
    if (val.len > max_transport_params_bytes) return error.OversizedTransportParams;
    try encode_varint(out, pos, id);
    try encode_varint(out, pos, val.len);
    try write_bytes(out, pos, val);
    assert(pos.* <= out.len);
    assert(id <= max_quic_varint);
}

fn encode_varint(out: []u8, pos: *u32, value: u64) WireError!void {
    if (value > max_quic_varint) return error.VarIntOverflow;
    if (value < 64) {
        try write_u8(out, pos, @intCast(value));
    } else if (value < 16_384) {
        try write_u16_be(out, pos, @as(u16, @intCast(value)) | 0x4000);
    } else if (value < 1_073_741_824) {
        if (pos.* > out.len or out.len - pos.* < 4) return error.BufferTooSmall;
        std.mem.writeInt(u32, out[pos.*..][0..4], @as(u32, @intCast(value)) | 0x8000_0000, .big);
        pos.* += 4;
    } else {
        if (pos.* > out.len or out.len - pos.* < 8) return error.BufferTooSmall;
        std.mem.writeInt(u64, out[pos.*..][0..8], value | 0xc000_0000_0000_0000, .big);
        pos.* += 8;
    }
    assert(pos.* <= out.len);
    assert(value <= max_quic_varint);
}

fn decode_varint(bytes: []const u8, pos: *u32) WireError!u64 {
    if (pos.* > bytes.len or bytes.len - pos.* < 1) return error.Truncated;
    const prefix = bytes[pos.*] >> 6;
    const width: u32 = @as(u32, 1) << @as(u3, @intCast(prefix));
    if (bytes.len - pos.* < width) return error.Truncated;
    const val: u64 = switch (width) {
        1 => bytes[pos.*] & 0x3f,
        2 => std.mem.readInt(u16, bytes[pos.*..][0..2], .big) & 0x3fff,
        4 => std.mem.readInt(u32, bytes[pos.*..][0..4], .big) & 0x3fff_ffff,
        8 => std.mem.readInt(u64, bytes[pos.*..][0..8], .big) & max_quic_varint,
        else => unreachable,
    };
    pos.* += width;
    assert(val <= max_quic_varint);
    assert(pos.* <= bytes.len);
    return val;
}

fn decode_exact_varint(val: []const u8) WireError!u64 {
    var pos: u32 = 0;
    const decoded = try decode_varint(val, &pos);
    if (pos != val.len) return error.InvalidTransportParameter;
    assert(pos == val.len);
    assert(decoded <= max_quic_varint);
    return decoded;
}

const testing = std.testing;

test "QUIC transport parameter round-trip and negative validation" {
    const scid = [_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    const local = try TransportParams.zakura_client_default(&scid);
    var tp_buf: [max_transport_params_bytes]u8 = undefined;
    const encoded = try encode_transport_params(&local, &tp_buf);
    const decoded = try decode_transport_params(encoded, false);

    try testing.expectEqual(@as(u64, 150_000), decoded.max_idle_timeout_ms);
    try testing.expectEqual(@as(u64, 1_472), decoded.max_udp_payload_size);
    try testing.expectEqual(@as(u64, 1_024), decoded.initial_max_streams_bidi);
    try testing.expectEqual(@as(u64, 0), decoded.initial_max_streams_uni);
    try testing.expectEqual(@as(?u64, 1_000), decoded.min_ack_delay_us);
    try testing.expectEqualSlices(u8, &scid, decoded.initial_source_cid.?.slice());

    // Server-only parameter rejected in client parameters.
    const bad_client_tp = [_]u8{ 0x00, 0x02, 0xaa, 0xbb };
    try testing.expectError(
        error.ServerOnlyTransportParameter,
        decode_transport_params(&bad_client_tp, false),
    );
    const ok_server_tp = try decode_transport_params(&bad_client_tp, true);
    const odcid = ok_server_tp.original_destination_cid.?.slice();
    try testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb }, odcid);

    // Duplicate parameter rejected; UDP payload below 1200 rejected.
    const dup_tp = [_]u8{ 0x01, 0x01, 0x05, 0x01, 0x01, 0x05 };
    try testing.expectError(
        error.DuplicateTransportParameter,
        decode_transport_params(&dup_tp, true),
    );
    const small_mtu = [_]u8{ 0x03, 0x02, 0x44, 0xaf }; // 1199 < 1200
    try testing.expectError(
        error.InvalidTransportParameter,
        decode_transport_params(&small_mtu, true),
    );
}

test "ClientHello determinism, ServerHello downgrade/HRR guards, and RPK codecs" {
    const scid = [_]u8{ 1, 2, 3, 4 };
    const tp = try TransportParams.zakura_client_default(&scid);
    var tp_buf: [max_transport_params_bytes]u8 = undefined;
    const tp_wire = try encode_transport_params(&tp, &tp_buf);

    const hybrid_share = [_]u8{0x99} ** hybrid_key_share_bytes;
    const ch_params = ClientHelloParams{
        .profile = .zakura_v3,
        .random = [_]u8{0x42} ** 32,
        .key_share = &hybrid_share,
        .alpn_protocols = &.{"p2p-v2/5"},
        .transport_params = tp_wire,
        .offer_client_rpk = true,
    };
    var ch1: [3_072]u8 = undefined;
    var ch2: [3_072]u8 = undefined;
    const wire1 = try encode_client_hello(&ch1, &ch_params);
    const wire2 = try encode_client_hello(&ch2, &ch_params);
    try testing.expectEqualSlices(u8, wire1, wire2);
    const hdr = try decode_handshake_header(wire1);
    try testing.expectEqual(HandshakeType.client_hello, hdr.msg_type);
    try testing.expectEqual(@as(u32, @intCast(wire1.len - 4)), hdr.body_len);
    // Tiny output buffers return BufferTooSmall rather than underflowing.
    var tiny: [3]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, encode_client_hello(&tiny, &ch_params));

    // ServerHello with HelloRetryRequest magic random or downgrade sentinel fails closed.
    var sh_hrr = [_]u8{ 0x03, 0x03 } ++ hello_retry_request_random ++ [_]u8{
        0x00, 0x13, 0x01, 0x00, 0x00, 0x00,
    };
    try testing.expectError(
        error.HelloRetryRequestUnsupported,
        decode_server_hello(&sh_hrr, named_group_x25519_mlkem1024),
    );

    var sh_down = [_]u8{ 0x03, 0x03 } ++ ([_]u8{0x11} ** 24) ++ downgrade_tls12_sentinel ++
        [_]u8{ 0x00, 0x13, 0x01, 0x00, 0x00, 0x00 };
    try testing.expectError(
        error.DowngradeDetected,
        decode_server_hello(&sh_down, named_group_x25519_mlkem1024),
    );

    // Certificate RPK round-trip.
    const spki = auth.encode_ed25519_spki([_]u8{0xab} ** 32);
    var cert_buf: [128]u8 = undefined;
    const cert_msg = try encode_certificate_rpk(&cert_buf, "", &spki);
    const cert_hdr = try decode_handshake_header(cert_msg);
    try testing.expectEqual(HandshakeType.certificate, cert_hdr.msg_type);
    const extracted = try decode_certificate_rpk(cert_msg[4..]);
    try testing.expectEqualSlices(u8, &spki, extracted);
}

test "strict TLS 1.3 message negative checks: extensions, chains, suites, and Finished len" {
    // ServerHello: non-empty session_id, wrong cipher suite, and TLS 1.1 downgrade sentinel.
    const bad_sid = [_]u8{ 0x03, 0x03 } ++ ([_]u8{0x22} ** 32) ++ [_]u8{
        0x01, 0xaa, 0x13, 0x01, 0x00, 0x00, 0x00,
    };
    try testing.expectError(
        error.InvalidLegacySessionId,
        decode_server_hello(&bad_sid, named_group_x25519_mlkem1024),
    );

    const bad_suite = [_]u8{ 0x03, 0x03 } ++ ([_]u8{0x22} ** 32) ++ [_]u8{
        0x00, 0x13, 0x02, 0x00, 0x00, 0x00,
    };
    try testing.expectError(
        error.InvalidCipherSuite,
        decode_server_hello(&bad_suite, named_group_x25519_mlkem1024),
    );

    const tls11_down = [_]u8{ 0x03, 0x03 } ++ ([_]u8{0x11} ** 24) ++ downgrade_tls11_sentinel ++
        [_]u8{ 0x00, 0x13, 0x01, 0x00, 0x00, 0x00 };
    try testing.expectError(
        error.DowngradeDetected,
        decode_server_hello(&tls11_down, named_group_x25519_mlkem1024),
    );

    // EncryptedExtensions: unoffered client_cert_type, duplicate extension, multi-ALPN.
    const ee_unoffered_cct = [_]u8{ 0x00, 0x05, 0x00, 0x13, 0x00, 0x01, 0x02 };
    try testing.expectError(
        error.UnexpectedExtension,
        decode_encrypted_extensions(&ee_unoffered_cct, false),
    );
    const ee_dup_sct = [_]u8{
        0x00, 0x0a, 0x00, 0x14, 0x00, 0x01, 0x02, 0x00, 0x14, 0x00, 0x01, 0x02,
    };
    try testing.expectError(
        error.DuplicateExtension,
        decode_encrypted_extensions(&ee_dup_sct, true),
    );
    const ee_two_alpn = [_]u8{
        0x00, 0x0a, 0x00, 0x10, 0x00, 0x06, 0x00, 0x04, 0x01, 'a', 0x01, 'b',
    };
    try testing.expectError(
        error.InvalidAlpn,
        decode_encrypted_extensions(&ee_two_alpn, false),
    );

    // Certificate: non-empty context, empty list, and 2-entry chain all fail closed.
    try testing.expectError(
        error.InvalidCertificateContext,
        decode_certificate_rpk(&.{ 0x01, 0xaa, 0x00, 0x00, 0x00 }),
    );
    try testing.expectError(
        error.EmptyCertificateList,
        decode_certificate_rpk(&.{ 0x00, 0x00, 0x00, 0x00 }),
    );
    const two_certs = [_]u8{
        0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x01, 0xaa, 0x00, 0x00,
        0x00, 0x00, 0x01, 0xbb, 0x00, 0x00,
    };
    try testing.expectError(
        error.MultipleCertificatesUnsupported,
        decode_certificate_rpk(&two_certs),
    );

    // CertificateRequest missing signature_algorithms and Finished wrong length fail closed.
    try testing.expectError(
        error.MissingExtension,
        decode_certificate_request(&.{ 0x00, 0x00, 0x00 }, auth.sig_scheme_zakura_composite),
    );
    try testing.expectError(error.InvalidFinishedLength, decode_finished(&([_]u8{0} ** 31)));
    try testing.expectError(error.InvalidFinishedLength, decode_finished(&([_]u8{0} ** 33)));

    // CertificateRequest offering only Ed25519 (0x0807) reports false for composite (0xFE65).
    const cr_ed_only = [_]u8{
        0x00, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07,
    };
    const cr_for_v3 = try decode_certificate_request(&cr_ed_only, auth.sig_scheme_zakura_composite);
    try testing.expect(!cr_for_v3.supports_required_scheme);
    const cr_for_ed = try decode_certificate_request(&cr_ed_only, auth.sig_scheme_ed25519);
    try testing.expect(cr_for_ed.supports_required_scheme);
}

test "seeded malformed byte fuzzing of all TLS wire and transport-param decoders never panics" {
    var prng = std.Random.DefaultPrng.init(0x7a6b_7769_7265_0001);
    const rand = prng.random();
    var buf: [256]u8 = undefined;
    for (0..256) |_| {
        const len = rand.intRangeAtMost(usize, 0, buf.len);
        rand.bytes(buf[0..len]);
        _ = decode_handshake_header(buf[0..len]) catch {};
        _ = decode_server_hello(buf[0..len], named_group_x25519_mlkem1024) catch {};
        _ = decode_server_hello(buf[0..len], named_group_x25519) catch {};
        _ = decode_encrypted_extensions(buf[0..len], true) catch {};
        _ = decode_certificate_request(buf[0..len], auth.sig_scheme_zakura_composite) catch {};
        _ = decode_certificate_rpk(buf[0..len]) catch {};
        _ = decode_certificate_verify(buf[0..len]) catch {};
        _ = decode_finished(buf[0..len]) catch {};
        _ = decode_new_session_ticket(buf[0..len]) catch {};
        _ = decode_transport_params(buf[0..len], true) catch {};
        _ = decode_transport_params(buf[0..len], false) catch {};
    }
}
