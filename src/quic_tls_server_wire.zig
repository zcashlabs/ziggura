//! Server-side TLS 1.3 over QUIC handshake message codecs for Zakura `p2p-v2/5`.
//!
//! Complements `quic_tls_wire.zig` without modifying existing modules, providing zero-heap,
//! fail-closed decoders for `ClientHello` and client RFC 7250 `Certificate` messages, and
//! encoders for `ServerHello`, `EncryptedExtensions`, and `CertificateRequest`.
//!
//! Interoperability details:
//! - Accepts stock `zakura-quic` v3.0.0 (`rustls 0.23.45`) and native `quic_tls.Client`
//!   `ClientHello` messages, including multiple cipher suites (selecting `0x1301`),
//!   randomized extension order, multiple key-share entries, and unrecognized optional
//!   client extensions ignored per RFC 8446 Section 4.2 (while rejecting duplicate
//!   extensions, non-empty `legacy_session_id` per RFC 9001 Section 8.4, and missing
//!   mandatory QUIC/RPK/hybrid extensions).
//! - Selects ALPN in server preference order matching `rustls` and `zakura-quic` `WIRE-2`.
//!
//! Provenance & licenses:
//! - TLS 1.3 handshake framing, `ClientHello`/`ServerHello`/`EncryptedExtensions`/
//!   `CertificateRequest` formats, and downgrade/HRR sentinel rules follow IETF RFC 8446
//!   (August 2018), published under IETF Trust Legal Provisions / Simplified BSD License.
//! - RFC 7250 raw public key certificate-type extensions (`0x0013`, `0x0014`) follow IETF
//!   RFC 7250 (June 2014); QUIC-TLS rules follow IETF RFC 9001 (May 2021).
//! - Zakura `p2p-v2/5` profile (`0xFE24`, `0xFE65`, `WIRE-2`, `TLS-1..TLS-10`) follows
//!   `zakura-quic` v3.0.0 (MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const auth = @import("quic_tls_auth.zig");
const wire = @import("quic_tls_wire.zig");

pub const max_client_hello_extensions: u8 = 32;
pub const max_client_alpn_count: u8 = 16;
pub const max_client_key_shares: u8 = 8;

comptime {
    assert(wire.handshake_header_bytes == 4);
    assert(wire.max_handshake_message_bytes == 16 * 1024);
    assert(wire.hybrid_key_share_bytes == 1_600);
    assert(wire.max_transport_params_bytes == 1_024);
}

/// Explicit fail-closed error set for server-side TLS 1.3 over QUIC wire codecs.
pub const ServerWireError = wire.WireError || error{
    DuplicateKeyShareGroup,
    InvalidServerRandom,
    MissingKeyShare,
    UnsupportedCipherSuite,
    UnsupportedGroup,
    UnsupportedSignatureScheme,
};

/// Zero-copy parsed and validated `ClientHello` view for QUIC TLS 1.3 responders.
pub const ParsedClientHello = struct {
    client_random: [32]u8,
    key_share: []const u8,
    transport_params: []const u8,
    alpn_count: u8,
    alpns: [max_client_alpn_count][]const u8,
    offers_server_rpk: bool,
    offers_client_rpk: bool,

    /// Returns the offered client ALPN protocol slices in wire order.
    pub fn alpn_slice(self: *const ParsedClientHello) []const []const u8 {
        assert(self.alpn_count >= 1);
        assert(self.alpn_count <= max_client_alpn_count);
        return self.alpns[0..self.alpn_count];
    }
};

/// Checks that `server_random` is not the RFC 8446 HRR sentinel or a downgrade sentinel.
pub fn validate_server_random(server_random: [32]u8) ServerWireError!void {
    if (std.mem.eql(u8, &server_random, &wire.hello_retry_request_random)) {
        return error.InvalidServerRandom;
    }
    if (std.mem.eql(u8, server_random[24..32], &wire.downgrade_tls12_sentinel)) {
        return error.InvalidServerRandom;
    }
    if (std.mem.eql(u8, server_random[24..32], &wire.downgrade_tls11_sentinel)) {
        return error.InvalidServerRandom;
    }
    assert(server_random.len == 32);
    assert(!std.mem.eql(u8, &server_random, &wire.hello_retry_request_random));
}

/// Selects the first ALPN in `server_alpns` that is also offered in `client_alpns` (`WIRE-2`).
pub fn select_alpn(
    server_alpns: []const []const u8,
    client_alpns: []const []const u8,
) ?[]const u8 {
    assert(server_alpns.len <= wire.max_alpn_count);
    assert(client_alpns.len <= max_client_alpn_count);
    for (server_alpns) |ours| {
        for (client_alpns) |theirs| {
            if (std.mem.eql(u8, ours, theirs)) return ours;
        }
    }
    return null;
}

/// Decodes and validates a TLS 1.3 over QUIC `ClientHello` body for `profile`.
pub fn decode_client_hello(
    body: []const u8,
    profile: wire.HandshakeProfile,
) ServerWireError!ParsedClientHello {
    if (body.len > wire.max_handshake_body_bytes) return error.OversizedHandshakeMessage;
    var pos: u32 = 0;
    const legacy_ver = try read_u16_be(body, &pos);
    if (legacy_ver != wire.protocol_version_legacy) return error.InvalidLegacyVersion;
    const rand_bytes = try read_slice(body, &pos, 32);
    const client_random: [32]u8 = rand_bytes[0..32].*;

    // RFC 9001 Section 8.4: QUIC forbids middlebox compatibility mode (empty session ID).
    const sid_len = try read_u8(body, &pos);
    if (sid_len != 0) return error.InvalidLegacySessionId;

    const suites_len = try read_u16_be(body, &pos);
    if (suites_len == 0 or (suites_len & 1) != 0) return error.InvalidCipherSuite;
    const suites_bytes = try read_slice(body, &pos, suites_len);
    if (!list_contains_u16(suites_bytes, wire.cipher_suite_aes_128_gcm_sha256)) {
        return error.UnsupportedCipherSuite;
    }

    const comp_len = try read_u8(body, &pos);
    if (comp_len != 1) return error.InvalidCompressionMethod;
    const comp = try read_u8(body, &pos);
    if (comp != 0) return error.InvalidCompressionMethod;

    const ext_len = try read_u16_be(body, &pos);
    const ext_bytes = try read_slice(body, &pos, ext_len);
    if (pos != body.len) return error.TrailingBytes;

    const parsed = try parse_client_hello_extensions(client_random, ext_bytes, profile);
    assert(parsed.key_share.len == profile.key_share_bytes());
    assert(parsed.alpn_count >= 1);
    return parsed;
}

/// Encodes a TLS 1.3 over QUIC `ServerHello` handshake message (`0x1301`, TLS 1.3, `key_share`).
pub fn encode_server_hello(
    out: []u8,
    server_random: [32]u8,
    group: u16,
    key_share: []const u8,
) ServerWireError![]const u8 {
    try validate_server_random(server_random);
    const expected_len = try expected_group_share_len(group);
    if (key_share.len != expected_len) return error.InvalidKeyShare;
    if (out.len < wire.handshake_header_bytes) return error.BufferTooSmall;

    const ks_ext_data_len: u16 = @intCast(4 + key_share.len);
    const exts_len: u16 = (4 + 2) + (4 + ks_ext_data_len);
    var pos: u32 = wire.handshake_header_bytes;
    try write_u16_be(out, &pos, wire.protocol_version_legacy);
    try write_bytes(out, &pos, &server_random);
    try write_u8(out, &pos, 0);
    try write_u16_be(out, &pos, wire.cipher_suite_aes_128_gcm_sha256);
    try write_u8(out, &pos, 0);
    try write_u16_be(out, &pos, exts_len);

    // 1. supported_versions = TLS 1.3 (0x0304).
    try write_ext_header(out, &pos, wire.ext_supported_versions, 2);
    try write_u16_be(out, &pos, wire.protocol_version_tls13);

    // 2. key_share = [group, key_share].
    try write_ext_header(out, &pos, wire.ext_key_share, ks_ext_data_len);
    try write_u16_be(out, &pos, group);
    try write_u16_be(out, &pos, @intCast(key_share.len));
    try write_bytes(out, &pos, key_share);

    const body_len: u32 = pos - wire.handshake_header_bytes;
    if (body_len > wire.max_handshake_body_bytes) return error.OversizedHandshakeMessage;
    write_handshake_header_unchecked(out, .server_hello, body_len);
    assert(pos == wire.handshake_header_bytes + body_len);
    assert(out[0] == @intFromEnum(wire.HandshakeType.server_hello));
    return out[0..pos];
}

/// Encodes a TLS 1.3 `EncryptedExtensions` message (ALPN, RFC 7250 RPK, QUIC transport params).
pub fn encode_encrypted_extensions(
    out: []u8,
    alpn: []const u8,
    confirm_client_rpk: bool,
    transport_params: []const u8,
) ServerWireError![]const u8 {
    if (alpn.len == 0 or alpn.len > wire.max_alpn_bytes) return error.InvalidAlpn;
    if (transport_params.len == 0) return error.InvalidTransportParameter;
    if (transport_params.len > wire.max_transport_params_bytes) {
        return error.OversizedTransportParams;
    }
    if (out.len < wire.handshake_header_bytes + 2) return error.BufferTooSmall;

    var pos: u32 = wire.handshake_header_bytes + 2;
    const alpn_list_len: u16 = @intCast(1 + alpn.len);
    try write_ext_header(out, &pos, wire.ext_alpn, 2 + alpn_list_len);
    try write_u16_be(out, &pos, alpn_list_len);
    try write_u8(out, &pos, @intCast(alpn.len));
    try write_bytes(out, &pos, alpn);

    try write_ext_header(out, &pos, wire.ext_server_cert_type, 1);
    try write_u8(out, &pos, wire.cert_type_raw_public_key);

    if (confirm_client_rpk) {
        try write_ext_header(out, &pos, wire.ext_client_cert_type, 1);
        try write_u8(out, &pos, wire.cert_type_raw_public_key);
    }

    try write_ext_header(
        out,
        &pos,
        wire.ext_quic_transport_parameters,
        @intCast(transport_params.len),
    );
    try write_bytes(out, &pos, transport_params);

    const ext_len: u32 = pos - (wire.handshake_header_bytes + 2);
    const body_len: u32 = pos - wire.handshake_header_bytes;
    if (body_len > wire.max_handshake_body_bytes) return error.OversizedHandshakeMessage;
    std.mem.writeInt(u16, out[wire.handshake_header_bytes..][0..2], @intCast(ext_len), .big);
    write_handshake_header_unchecked(out, .encrypted_extensions, body_len);
    assert(pos == wire.handshake_header_bytes + body_len);
    assert(out[0] == @intFromEnum(wire.HandshakeType.encrypted_extensions));
    return out[0..pos];
}

/// Encodes a TLS 1.3 `CertificateRequest` handshake message advertising `scheme` (RFC 8446 §4.3.2).
pub fn encode_certificate_request(
    out: []u8,
    context: []const u8,
    scheme: u16,
) ServerWireError![]const u8 {
    if (context.len > wire.max_cert_request_context_bytes) return error.OversizedContext;
    if (scheme != auth.sig_scheme_zakura_composite and scheme != auth.sig_scheme_ed25519) {
        return error.UnsupportedSignatureScheme;
    }
    if (out.len < wire.handshake_header_bytes) return error.BufferTooSmall;

    var pos: u32 = wire.handshake_header_bytes;
    try write_u8(out, &pos, @intCast(context.len));
    try write_bytes(out, &pos, context);
    try write_u16_be(out, &pos, 8);
    try write_ext_header(out, &pos, wire.ext_signature_algorithms, 4);
    try write_u16_be(out, &pos, 2);
    try write_u16_be(out, &pos, scheme);

    const body_len: u32 = pos - wire.handshake_header_bytes;
    write_handshake_header_unchecked(out, .certificate_request, body_len);
    assert(pos == wire.handshake_header_bytes + body_len);
    assert(out[0] == @intFromEnum(wire.HandshakeType.certificate_request));
    return out[0..pos];
}

/// Decodes a client TLS 1.3 RFC 7250 RPK `Certificate` body, enforcing exact `expected_ctx`.
pub fn decode_client_certificate_rpk(
    body: []const u8,
    expected_ctx: []const u8,
) ServerWireError![]const u8 {
    if (body.len > wire.max_handshake_body_bytes) return error.OversizedHandshakeMessage;
    if (expected_ctx.len > wire.max_cert_request_context_bytes) return error.OversizedContext;
    var pos: u32 = 0;
    const ctx_len = try read_u8(body, &pos);
    const ctx = try read_slice(body, &pos, ctx_len);
    if (!std.mem.eql(u8, ctx, expected_ctx)) return error.InvalidCertificateContext;

    const list_len = try read_u24_be_checked(body, &pos);
    if (list_len == 0) return error.EmptyCertificateList;
    const list_bytes = try read_slice(body, &pos, list_len);
    if (pos != body.len) return error.TrailingBytes;

    var lpos: u32 = 0;
    const spki_len = try read_u24_be_checked(list_bytes, &lpos);
    if (spki_len == 0) return error.InvalidCertificateEntry;
    const spki = try read_slice(list_bytes, &lpos, spki_len);
    const entry_ext_len = try read_u16_be(list_bytes, &lpos);
    if (entry_ext_len != 0) return error.UnexpectedExtension;
    if (lpos != list_bytes.len) return error.MultipleCertificatesUnsupported;
    assert(spki.len == spki_len);
    assert(pos == body.len);
    return spki;
}

const ClientHelloExtState = struct {
    saw_tls13: bool = false,
    saw_group: bool = false,
    saw_sig_alg: bool = false,
    saw_key_share: bool = false,
    saw_transport_params: bool = false,
    parsed: ParsedClientHello,
};

fn parse_client_hello_extensions(
    client_random: [32]u8,
    ext_bytes: []const u8,
    profile: wire.HandshakeProfile,
) ServerWireError!ParsedClientHello {
    var seen: [max_client_hello_extensions]u16 = [_]u16{0} ** max_client_hello_extensions;
    var seen_count: u8 = 0;
    var st = ClientHelloExtState{
        .parsed = .{
            .client_random = client_random,
            .key_share = "",
            .transport_params = "",
            .alpn_count = 0,
            .alpns = undefined,
            .offers_server_rpk = false,
            .offers_client_rpk = false,
        },
    };

    var pos: u32 = 0;
    while (pos < ext_bytes.len) {
        const ext_type = try read_u16_be(ext_bytes, &pos);
        const data_len = try read_u16_be(ext_bytes, &pos);
        const data = try read_slice(ext_bytes, &pos, data_len);
        try record_unique_ch_ext(&seen, &seen_count, ext_type);
        try apply_ch_extension(&st, ext_type, data, profile);
    }

    if (!st.saw_tls13) return error.InvalidProtocolVersion;
    if (!st.saw_group) return error.UnsupportedGroup;
    if (!st.saw_sig_alg) return error.UnsupportedSignatureScheme;
    if (!st.saw_key_share) return error.MissingKeyShare;
    if (st.parsed.alpn_count == 0) return error.MissingExtension;
    if (!st.parsed.offers_server_rpk) return error.UnsupportedCertificateType;
    if (!st.saw_transport_params) return error.MissingExtension;
    assert(pos == ext_bytes.len);
    assert(seen_count <= max_client_hello_extensions);
    return st.parsed;
}

fn apply_ch_extension(
    st: *ClientHelloExtState,
    ext_type: u16,
    data: []const u8,
    profile: wire.HandshakeProfile,
) ServerWireError!void {
    assert(data.len <= wire.max_handshake_body_bytes);
    switch (ext_type) {
        wire.ext_supported_versions => st.saw_tls13 = try parse_ch_supported_versions(data),
        wire.ext_supported_groups => {
            st.saw_group = try parse_u16_list_contains(data, profile.named_group());
        },
        wire.ext_signature_algorithms => {
            st.saw_sig_alg = try parse_u16_list_contains(data, profile.signature_scheme());
        },
        wire.ext_key_share => {
            const ks_opt = try parse_ch_key_share(
                data,
                profile.named_group(),
                profile.key_share_bytes(),
            );
            if (ks_opt) |ks| {
                st.parsed.key_share = ks;
                st.saw_key_share = true;
            }
        },
        wire.ext_alpn => try parse_ch_alpn(data, &st.parsed),
        wire.ext_server_cert_type => st.parsed.offers_server_rpk = try parse_ch_cert_types(data),
        wire.ext_client_cert_type => st.parsed.offers_client_rpk = try parse_ch_cert_types(data),
        wire.ext_quic_transport_parameters => {
            if (data.len == 0) return error.InvalidTransportParameter;
            if (data.len > wire.max_transport_params_bytes) return error.OversizedTransportParams;
            st.parsed.transport_params = data;
            st.saw_transport_params = true;
        },
        else => {},
    }
    assert(st.parsed.alpn_count <= max_client_alpn_count);
}

fn parse_ch_supported_versions(data: []const u8) ServerWireError!bool {
    var pos: u32 = 0;
    const list_len = try read_u8(data, &pos);
    if (list_len == 0 or (list_len & 1) != 0) return error.InvalidExtensionLength;
    const list = try read_slice(data, &pos, list_len);
    if (pos != data.len) return error.InvalidExtensionLength;
    assert(list.len == list_len);
    assert((list.len & 1) == 0);
    return list_contains_u16(list, wire.protocol_version_tls13);
}

fn parse_u16_list_contains(data: []const u8, target: u16) ServerWireError!bool {
    var pos: u32 = 0;
    const list_len = try read_u16_be(data, &pos);
    if (list_len == 0 or (list_len & 1) != 0) return error.InvalidExtensionLength;
    const list = try read_slice(data, &pos, list_len);
    if (pos != data.len) return error.InvalidExtensionLength;
    assert(list.len == list_len);
    assert((list.len & 1) == 0);
    return list_contains_u16(list, target);
}

fn list_contains_u16(bytes: []const u8, target: u16) bool {
    assert((bytes.len & 1) == 0);
    var pos: u32 = 0;
    while (pos < bytes.len) : (pos += 2) {
        if (std.mem.readInt(u16, bytes[pos..][0..2], .big) == target) return true;
    }
    assert(pos == bytes.len);
    return false;
}

fn parse_ch_key_share(
    data: []const u8,
    expected_group: u16,
    expected_len: u32,
) ServerWireError!?[]const u8 {
    var pos: u32 = 0;
    const list_len = try read_u16_be(data, &pos);
    const list = try read_slice(data, &pos, list_len);
    if (pos != data.len) return error.InvalidKeyShare;

    var seen: [max_client_key_shares]u16 = [_]u16{0} ** max_client_key_shares;
    var seen_count: u8 = 0;
    var matched: ?[]const u8 = null;
    var lpos: u32 = 0;
    while (lpos < list.len) {
        const grp = try read_u16_be(list, &lpos);
        const share_len = try read_u16_be(list, &lpos);
        if (share_len == 0) return error.InvalidKeyShare;
        const share = try read_slice(list, &lpos, share_len);
        var idx: u8 = 0;
        while (idx < seen_count) : (idx += 1) {
            if (seen[idx] == grp) return error.DuplicateKeyShareGroup;
        }
        if (seen_count >= max_client_key_shares) return error.TooManyExtensions;
        seen[seen_count] = grp;
        seen_count += 1;
        if (grp == expected_group) {
            if (share.len != expected_len) return error.InvalidKeyShare;
            matched = share;
        }
    }
    assert(lpos == list.len);
    assert(seen_count <= max_client_key_shares);
    return matched;
}

fn parse_ch_alpn(data: []const u8, parsed: *ParsedClientHello) ServerWireError!void {
    var pos: u32 = 0;
    const list_len = try read_u16_be(data, &pos);
    if (list_len == 0) return error.InvalidAlpn;
    const list = try read_slice(data, &pos, list_len);
    if (pos != data.len) return error.InvalidAlpn;

    var count: u8 = 0;
    var lpos: u32 = 0;
    while (lpos < list.len) {
        const proto_len = try read_u8(list, &lpos);
        if (proto_len == 0 or proto_len > wire.max_alpn_bytes) return error.InvalidAlpn;
        const proto = try read_slice(list, &lpos, proto_len);
        if (count >= max_client_alpn_count) return error.InvalidAlpn;
        parsed.alpns[count] = proto;
        count += 1;
    }
    if (count == 0) return error.EmptyAlpnList;
    parsed.alpn_count = count;
    assert(lpos == list.len);
    assert(parsed.alpn_count >= 1);
}

fn parse_ch_cert_types(data: []const u8) ServerWireError!bool {
    var pos: u32 = 0;
    const list_len = try read_u8(data, &pos);
    if (list_len == 0) return error.InvalidExtensionLength;
    const list = try read_slice(data, &pos, list_len);
    if (pos != data.len) return error.InvalidExtensionLength;

    var found_rpk = false;
    for (list) |ct| {
        if (ct == wire.cert_type_raw_public_key) found_rpk = true;
    }
    assert(list.len == list_len);
    assert(pos == data.len);
    return found_rpk;
}

fn record_unique_ch_ext(
    seen: *[max_client_hello_extensions]u16,
    count: *u8,
    ext_type: u16,
) ServerWireError!void {
    assert(count.* <= max_client_hello_extensions);
    var idx: u8 = 0;
    while (idx < count.*) : (idx += 1) {
        if (seen[idx] == ext_type) return error.DuplicateExtension;
    }
    if (count.* >= max_client_hello_extensions) return error.TooManyExtensions;
    seen[count.*] = ext_type;
    count.* += 1;
    assert(count.* <= max_client_hello_extensions);
}

fn expected_group_share_len(group: u16) ServerWireError!u32 {
    if (group == wire.named_group_x25519_mlkem1024) {
        assert(wire.hybrid_key_share_bytes == 1_600);
        return wire.hybrid_key_share_bytes;
    }
    if (group == wire.named_group_x25519) {
        assert(wire.x25519_share_bytes == 32);
        return wire.x25519_share_bytes;
    }
    return error.InvalidKeyShare;
}

fn write_handshake_header_unchecked(out: []u8, msg_type: wire.HandshakeType, body_len: u32) void {
    assert(out.len >= wire.handshake_header_bytes);
    assert(body_len <= wire.max_handshake_body_bytes);
    out[0] = @intFromEnum(msg_type);
    out[1] = @truncate(body_len >> 16);
    out[2] = @truncate(body_len >> 8);
    out[3] = @truncate(body_len);
}

fn write_ext_header(out: []u8, pos: *u32, ext_type: u16, len: u16) ServerWireError!void {
    try write_u16_be(out, pos, ext_type);
    try write_u16_be(out, pos, len);
    assert(pos.* <= out.len);
    assert(pos.* >= 4);
}

fn write_u8(out: []u8, pos: *u32, val: u8) ServerWireError!void {
    if (pos.* > out.len or out.len - pos.* < 1) return error.BufferTooSmall;
    out[pos.*] = val;
    pos.* += 1;
    assert(pos.* <= out.len);
    assert(out[pos.* - 1] == val);
}

fn write_u16_be(out: []u8, pos: *u32, val: u16) ServerWireError!void {
    if (pos.* > out.len or out.len - pos.* < 2) return error.BufferTooSmall;
    std.mem.writeInt(u16, out[pos.*..][0..2], val, .big);
    pos.* += 2;
    assert(pos.* <= out.len);
    assert(pos.* >= 2);
}

fn write_bytes(out: []u8, pos: *u32, src: []const u8) ServerWireError!void {
    if (src.len > wire.max_handshake_message_bytes) return error.OversizedHandshakeMessage;
    if (pos.* > out.len or out.len - pos.* < src.len) return error.BufferTooSmall;
    const len_u32: u32 = @intCast(src.len);
    if (len_u32 > 0) @memcpy(out[pos.* .. pos.* + len_u32], src);
    pos.* += len_u32;
    assert(pos.* <= out.len);
    assert(src.len == len_u32);
}

fn read_u8(bytes: []const u8, pos: *u32) ServerWireError!u8 {
    if (pos.* > bytes.len or bytes.len - pos.* < 1) return error.Truncated;
    const val = bytes[pos.*];
    pos.* += 1;
    assert(pos.* <= bytes.len);
    assert(bytes[pos.* - 1] == val);
    return val;
}

fn read_u16_be(bytes: []const u8, pos: *u32) ServerWireError!u16 {
    if (pos.* > bytes.len or bytes.len - pos.* < 2) return error.Truncated;
    const val = std.mem.readInt(u16, bytes[pos.*..][0..2], .big);
    pos.* += 2;
    assert(pos.* <= bytes.len);
    assert(pos.* >= 2);
    return val;
}

fn read_u24_be_checked(bytes: []const u8, pos: *u32) ServerWireError!u32 {
    if (pos.* > bytes.len or bytes.len - pos.* < 3) return error.Truncated;
    const val: u32 = (@as(u32, bytes[pos.*]) << 16) |
        (@as(u32, bytes[pos.* + 1]) << 8) | bytes[pos.* + 2];
    pos.* += 3;
    assert(pos.* <= bytes.len);
    assert(val <= 0x00ff_ffff);
    return val;
}

fn read_slice(bytes: []const u8, pos: *u32, len: u32) ServerWireError![]const u8 {
    if (pos.* > bytes.len or bytes.len - pos.* < len) return error.Truncated;
    const slice = bytes[pos.* .. pos.* + len];
    pos.* += len;
    assert(slice.len == len);
    assert(pos.* <= bytes.len);
    return slice;
}

const testing = std.testing;

test "ClientHello round-trip, ServerHello/EE/CR encoders, and client Certificate RPK codec" {
    const tp = try wire.TransportParams.zakura_client_default(&.{ 1, 2, 3, 4 });
    var tp_buf: [wire.max_transport_params_bytes]u8 = undefined;
    const tp_wire = try wire.encode_transport_params(&tp, &tp_buf);

    const share = [_]u8{0xab} ** wire.hybrid_key_share_bytes;
    var ch_buf: [3_072]u8 = undefined;
    const ch_msg = try wire.encode_client_hello(&ch_buf, &wire.ClientHelloParams{
        .profile = .zakura_v3,
        .random = [_]u8{0x11} ** 32,
        .key_share = &share,
        .alpn_protocols = &.{ "p2p-v2/6", "p2p-v2/5" },
        .transport_params = tp_wire,
        .offer_client_rpk = true,
    });
    const parsed = try decode_client_hello(ch_msg[4..], .zakura_v3);
    try testing.expectEqualSlices(u8, &([_]u8{0x11} ** 32), &parsed.client_random);
    try testing.expectEqualSlices(u8, &share, parsed.key_share);
    try testing.expectEqualSlices(u8, tp_wire, parsed.transport_params);
    try testing.expect(parsed.offers_server_rpk);
    try testing.expect(parsed.offers_client_rpk);
    try testing.expectEqualSlices(
        u8,
        "p2p-v2/5",
        select_alpn(&.{ "p2p-v2/5", "p2p-v2/4" }, parsed.alpn_slice()).?,
    );

    // ServerHello, EncryptedExtensions, and CertificateRequest round-trip via client decoders.
    var sh_buf: [2_048]u8 = undefined;
    const sh_msg = try encode_server_hello(
        &sh_buf,
        [_]u8{0x22} ** 32,
        wire.named_group_x25519_mlkem1024,
        &share,
    );
    const sh = try wire.decode_server_hello(sh_msg[4..], wire.named_group_x25519_mlkem1024);
    try testing.expectEqualSlices(u8, &share, sh.server_key_share);

    var ee_buf: [1_536]u8 = undefined;
    const ee_msg = try encode_encrypted_extensions(&ee_buf, "p2p-v2/5", true, tp_wire);
    const ee = try wire.decode_encrypted_extensions(ee_msg[4..], true);
    try testing.expectEqualSlices(u8, "p2p-v2/5", ee.alpn.?);
    try testing.expectEqual(@as(?u8, wire.cert_type_raw_public_key), ee.server_cert_type);
    try testing.expectEqual(@as(?u8, wire.cert_type_raw_public_key), ee.client_cert_type);

    var cr_buf: [128]u8 = undefined;
    const scheme = auth.sig_scheme_zakura_composite;
    const cr_msg = try encode_certificate_request(&cr_buf, "ctx-1", scheme);
    const cr = try wire.decode_certificate_request(cr_msg[4..], scheme);
    try testing.expect(cr.supports_required_scheme);
    try testing.expectEqualSlices(u8, "ctx-1", cr.context);

    // Client Certificate RPK echoes exact context and rejects wrong context.
    const spki = auth.encode_ed25519_spki([_]u8{0xcd} ** 32);
    var cert_buf: [128]u8 = undefined;
    const cert_msg = try wire.encode_certificate_rpk(&cert_buf, "ctx-1", &spki);
    const got_spki = try decode_client_certificate_rpk(cert_msg[4..], "ctx-1");
    try testing.expectEqualSlices(u8, &spki, got_spki);
    try testing.expectError(
        error.InvalidCertificateContext,
        decode_client_certificate_rpk(cert_msg[4..], "ctx-2"),
    );
}

test "server wire negative guards: HRR/downgrade server_random, tiny buffers, and fuzzing" {
    var sh_buf: [2_048]u8 = undefined;
    const share = [_]u8{0x55} ** wire.hybrid_key_share_bytes;
    try testing.expectError(
        error.InvalidServerRandom,
        encode_server_hello(
            &sh_buf,
            wire.hello_retry_request_random,
            wire.named_group_x25519_mlkem1024,
            &share,
        ),
    );
    const down12 = ([_]u8{0xaa} ** 24) ++ wire.downgrade_tls12_sentinel;
    try testing.expectError(
        error.InvalidServerRandom,
        encode_server_hello(&sh_buf, down12, wire.named_group_x25519_mlkem1024, &share),
    );
    var tiny: [3]u8 = undefined;
    try testing.expectError(
        error.BufferTooSmall,
        encode_server_hello(
            &tiny,
            [_]u8{0x33} ** 32,
            wire.named_group_x25519_mlkem1024,
            &share,
        ),
    );
    try testing.expectError(
        error.BufferTooSmall,
        encode_encrypted_extensions(&tiny, "p2p-v2/5", true, &.{ 0x01, 0x01, 0x05 }),
    );
    try testing.expectError(
        error.BufferTooSmall,
        encode_certificate_request(&tiny, "", auth.sig_scheme_zakura_composite),
    );

    // Seeded malformed byte fuzzing of decode_client_hello and decode_client_certificate_rpk.
    var prng = std.Random.DefaultPrng.init(0x7a6b_7377_6972_0001);
    const rand = prng.random();
    var buf: [256]u8 = undefined;
    for (0..256) |_| {
        const len = rand.intRangeAtMost(usize, 0, buf.len);
        rand.bytes(buf[0..len]);
        _ = decode_client_hello(buf[0..len], .zakura_v3) catch {};
        _ = decode_client_hello(buf[0..len], .ed25519_rpk) catch {};
        _ = decode_client_certificate_rpk(buf[0..len], "") catch {};
        _ = decode_client_certificate_rpk(buf[0..len], "ctx") catch {};
    }
}
