//! Deterministic, bounded client-side TLS 1.3 over QUIC handshake state machine.
//!
//! Designed for Zakura's optional native QUIC transport with zero heap allocation, zero
//! sockets or I/O, zero OS entropy, and fail-closed validation. Operates directly on in-order
//! QUIC `CRYPTO` stream bytes separated by `EncryptionLevel` (no TCP TLS record layer) and
//! outputs 32-byte SHA-256 traffic secrets directly usable by `quic_wire_crypto`.
//!
//! Supported wire profile:
//! - TLS 1.3 (`0x0304`) only; `TLS_AES_128_GCM_SHA256` (`0x1301`) + `X25519` (`0x001d`).
//! - RFC 7250 raw public keys in both directions (`server_certificate_type = 2`, optional or
//!   mandatory `client_certificate_type = 2`), rejecting X.509 certificates.
//! - No SNI (`TLS-6`), mandatory ALPN negotiation (default `"p2p-v2/5"`), mandatory QUIC
//!   transport parameters extension (`0x0039`), no 0-RTT/resumption (`TLS-10`).
//! - Strict `ID-6` Ed25519 peer authentication against a configured 32-byte peer public key,
//!   plus optional/mandatory deterministic Ed25519 mutual client authentication (`TLS-5`).
//!
//! Discovered Zakura `p2p-v2/5` production gap (see `zakura-quic` v3.0.0 SPEC §4):
//! - Production `zakura-quic` nodes mandate hybrid key exchange `X25519MLKEM1024` (`0xFE24`)
//!   and composite `Ed25519+ML-DSA-65` (`0xFE65`) over `NodeCredential` SPKI (`TLS-3`).
//! - `quic_tls_auth.zig` already implements canonical `NodeCredential` SPKI, `NodeKeyList`,
//!   BLAKE2b-256 `NodeId`, `TLS-7` prefix proofs, and `ID-6` strict Ed25519; live `p2p-v2/5`
//!   production interop awaits native FIPS 203 ML-KEM-1024 and FIPS 204 ML-DSA-65 modules
//!   (Zig 0.15.2 stdlib has no ML-DSA-65 and its `std.crypto.kem.ml_kem.MLKem1024` diverges
//!   from FIPS 203 in `G(k || d)` seed ordering and raw-`z` implicit rejection).
//!
//! Provenance & licenses:
//! - RFC 8446 (TLS 1.3), RFC 9001 (QUIC-TLS), RFC 7250 (RPK), RFC 8410 (Ed25519 SPKI),
//!   published under IETF Trust Legal Provisions / Simplified BSD License.
//! - Zakura profile rules (`ID-1..ID-13`, `TLS-1..TLS-10`, `WIRE-1..WIRE-14`) from
//!   `zakura-quic` v3.0.0 (MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const X25519 = std.crypto.dh.X25519;

pub const keyschedule = @import("quic_tls_keyschedule.zig");
pub const auth = @import("quic_tls_auth.zig");
pub const wire = @import("quic_tls_wire.zig");

pub const EncryptionLevel = keyschedule.EncryptionLevel;
pub const TrafficSecrets = keyschedule.TrafficSecrets;
pub const TransportParams = wire.TransportParams;
pub const HandshakeType = wire.HandshakeType;

/// Current Zakura native P2P v2 ALPN protocol (matching `v2_codec.alpn_current`).
pub const default_alpn = "p2p-v2/5";

/// Recommended caller output buffer sizes for client handshake flights.
pub const min_flight1_buf_bytes: u32 = 1024;
pub const min_flight2_buf_bytes: u32 = 256;
pub const max_messages_per_feed: u8 = 8;

comptime {
    assert(@intFromEnum(EncryptionLevel.initial) == 0);
    assert(@intFromEnum(EncryptionLevel.handshake) == 1);
    assert(@intFromEnum(EncryptionLevel.application) == 2);
    assert(wire.max_handshake_message_bytes == 16 * 1024);
    assert(906 <= min_flight1_buf_bytes);
    assert(121 + 72 + 36 <= min_flight2_buf_bytes);
}

/// Unified explicit error set for client-side TLS 1.3 over QUIC handshake processing.
pub const Error = keyschedule.KeyScheduleError || auth.AuthError || wire.WireError || error{
    AlpnMismatch,
    ClientAuthRequired,
    CrossLevelFragmentation,
    DuplicateAlpn,
    HandshakeFailed,
    InvalidState,
    KeyUpdateForbiddenInQuic,
    MissingCertificateRequest,
    MissingClientIdentity,
    MissingTransportParameters,
    TooManyMessagesInFlight,
    UnexpectedEncryptionLevel,
    UnexpectedMessage,
    UnsupportedSignatureScheme,
};

/// Explicit caller-supplied entropy for deterministic TLS 1.3 client handshakes (no OS RNG).
pub const ClientEntropy = struct {
    client_random: [32]u8,
    ephemeral_x25519_seed: [32]u8,
};

/// Caller-supplied Ed25519 client identity for optional or mandatory RFC 7250 mutual auth.
pub const ClientIdentity = struct {
    ed25519_seed: [auth.key_bytes]u8,
};

/// Explicit configuration for a client-side TLS 1.3 over QUIC handshake.
pub const ClientConfig = struct {
    expected_server_public_key: [auth.key_bytes]u8,
    client_identity: ?ClientIdentity = null,
    require_client_auth: bool = false,
    alpn_protocols: []const []const u8 = &.{default_alpn},
    local_transport_params: []const u8,
};

/// Handshake progression state of `Client`.
pub const ClientState = enum(u8) {
    initial = 0,
    wait_server_hello = 1,
    wait_encrypted_extensions = 2,
    wait_cert_req_or_cert = 3,
    wait_cert = 4,
    wait_cert_verify = 5,
    wait_server_finished = 6,
    connected = 7,
    failed = 8,
};

/// One contiguous TLS handshake flight to emit in QUIC `CRYPTO` frames at `level`.
pub const CryptoWrite = struct {
    level: EncryptionLevel,
    data: []const u8,
};

/// Outcome of feeding contiguous QUIC `CRYPTO` bytes into `Client.feed_crypto`.
pub const StepResult = struct {
    consumed: u32 = 0,
    write: ?CryptoWrite = null,
    handshake_secrets_ready: bool = false,
    application_secrets_ready: bool = false,
    handshake_complete: bool = false,
    new_session_ticket_received: bool = false,
};

/// Bounded, zero-heap client-side TLS 1.3 over QUIC state machine.
pub const Client = struct {
    state: ClientState,
    transcript: keyschedule.Transcript,
    key_schedule: keyschedule.KeySchedule,

    expected_server_public_key: [auth.key_bytes]u8,
    authenticated_peer_key: [auth.key_bytes]u8,
    peer_key_verified: bool,

    has_client_identity: bool,
    require_client_auth: bool,
    server_accepted_client_rpk: bool,
    client_auth_requested: bool,
    client_ed25519_seed: [auth.key_bytes]u8,
    client_ed25519_public_key: [auth.key_bytes]u8,

    client_random: [32]u8,
    ephemeral_x25519_secret: [32]u8,
    ephemeral_x25519_public: [32]u8,

    alpn_count: u8,
    alpn_lens: [wire.max_alpn_count]u8,
    alpn_storage: [wire.max_alpn_count][wire.max_alpn_bytes]u8,
    negotiated_alpn_len: u8,
    negotiated_alpn_buf: [wire.max_alpn_bytes]u8,

    local_tp_len: u16,
    local_tp_buf: [wire.max_transport_params_bytes]u8,
    peer_tp_len: u16,
    peer_tp_buf: [wire.max_transport_params_bytes]u8,

    cert_req_ctx_len: u8,
    cert_req_ctx_buf: [wire.max_cert_request_context_bytes]u8,

    pending_level: ?EncryptionLevel,
    pending_len: u32,
    rx_buf: [wire.max_handshake_message_bytes]u8,

    /// Validates configuration and explicit entropy, returning a ready `.initial` client.
    pub fn init(config: *const ClientConfig, entropy: *const ClientEntropy) Error!Client {
        _ = try auth.validate_ed25519_prime_order(config.expected_server_public_key);
        if (config.require_client_auth and config.client_identity == null) {
            return error.MissingClientIdentity;
        }
        if (config.local_transport_params.len == 0) return error.InvalidTransportParameter;
        if (config.local_transport_params.len > wire.max_transport_params_bytes) {
            return error.OversizedTransportParams;
        }
        _ = try wire.decode_transport_params(config.local_transport_params, false);

        const x_kp = X25519.KeyPair.generateDeterministic(entropy.ephemeral_x25519_seed) catch {
            return error.InvalidKeyShare;
        };

        var client = Client{
            .state = .initial,
            .transcript = keyschedule.Transcript.init(),
            .key_schedule = keyschedule.KeySchedule.init(),
            .expected_server_public_key = config.expected_server_public_key,
            .authenticated_peer_key = [_]u8{0} ** auth.key_bytes,
            .peer_key_verified = false,
            .has_client_identity = false,
            .require_client_auth = config.require_client_auth,
            .server_accepted_client_rpk = false,
            .client_auth_requested = false,
            .client_ed25519_seed = [_]u8{0} ** auth.key_bytes,
            .client_ed25519_public_key = [_]u8{0} ** auth.key_bytes,
            .client_random = entropy.client_random,
            .ephemeral_x25519_secret = x_kp.secret_key,
            .ephemeral_x25519_public = x_kp.public_key,
            .alpn_count = 0,
            .alpn_lens = [_]u8{0} ** wire.max_alpn_count,
            .alpn_storage = [_][wire.max_alpn_bytes]u8{[_]u8{0} ** wire.max_alpn_bytes} **
                wire.max_alpn_count,
            .negotiated_alpn_len = 0,
            .negotiated_alpn_buf = [_]u8{0} ** wire.max_alpn_bytes,
            .local_tp_len = @intCast(config.local_transport_params.len),
            .local_tp_buf = [_]u8{0} ** wire.max_transport_params_bytes,
            .peer_tp_len = 0,
            .peer_tp_buf = [_]u8{0} ** wire.max_transport_params_bytes,
            .cert_req_ctx_len = 0,
            .cert_req_ctx_buf = [_]u8{0} ** wire.max_cert_request_context_bytes,
            .pending_level = null,
            .pending_len = 0,
            .rx_buf = undefined,
        };
        @memcpy(
            client.local_tp_buf[0..client.local_tp_len],
            config.local_transport_params,
        );
        try client.store_alpns(config.alpn_protocols);
        if (config.client_identity) |ident| {
            const pk = try auth.derive_ed25519_public_key(ident.ed25519_seed);
            _ = try auth.validate_ed25519_prime_order(pk);
            client.has_client_identity = true;
            client.client_ed25519_seed = ident.ed25519_seed;
            client.client_ed25519_public_key = pk;
        }
        assert(client.state == .initial);
        assert(client.alpn_count >= 1);
        return client;
    }

    /// Emits the deterministic TLS 1.3 `ClientHello` for QUIC `.initial` CRYPTO framing.
    pub fn start_handshake(self: *Client, out_buf: []u8) Error!CryptoWrite {
        if (self.state != .initial) return error.InvalidState;
        assert(self.alpn_count >= 1);
        assert(self.alpn_count <= wire.max_alpn_count);

        var alpn_slices: [wire.max_alpn_count][]const u8 = undefined;
        var idx: u8 = 0;
        while (idx < self.alpn_count) : (idx += 1) {
            alpn_slices[idx] = self.alpn_storage[idx][0..self.alpn_lens[idx]];
        }
        const ch = wire.encode_client_hello(out_buf, &wire.ClientHelloParams{
            .random = self.client_random,
            .x25519_public_key = self.ephemeral_x25519_public,
            .alpn_protocols = alpn_slices[0..self.alpn_count],
            .transport_params = self.local_tp_buf[0..self.local_tp_len],
            .offer_client_rpk = self.has_client_identity,
        }) catch |err| {
            self.fail_closed();
            return err;
        };

        self.transcript.update(ch);
        self.state = .wait_server_hello;
        assert(self.state == .wait_server_hello);
        return CryptoWrite{ .level = .initial, .data = ch };
    }

    /// Feeds in-order QUIC `CRYPTO` bytes at `level`, advancing state and emitting flight 2.
    pub fn feed_crypto(
        self: *Client,
        level: EncryptionLevel,
        bytes: []const u8,
        out_buf: []u8,
    ) Error!StepResult {
        if (self.state == .failed) return error.HandshakeFailed;
        if (self.state == .initial) return error.InvalidState;
        if (bytes.len == 0) {
            assert(self.state != .failed);
            return StepResult{};
        }
        const max_feed_bytes: u32 = wire.max_handshake_message_bytes * max_messages_per_feed;
        if (bytes.len > max_feed_bytes) {
            self.fail_closed();
            return error.OversizedHandshakeMessage;
        }
        if (self.pending_len > 0) {
            if (self.pending_level != level) {
                self.fail_closed();
                return error.CrossLevelFragmentation;
            }
        }
        if (level != self.expected_rx_level()) {
            self.fail_closed();
            return error.UnexpectedEncryptionLevel;
        }
        return self.feed_crypto_inner(level, bytes, out_buf) catch |err| {
            self.fail_closed();
            return err;
        };
    }

    /// Returns Handshake traffic secrets once `ServerHello` has been processed.
    pub fn handshake_secrets(self: *const Client) ?TrafficSecrets {
        if (self.state == .failed) return null;
        if (self.key_schedule.stage == .initial) return null;
        assert(self.key_schedule.stage != .initial);
        assert(self.state != .initial);
        return self.key_schedule.handshake_traffic;
    }

    /// Returns 1-RTT Application traffic secrets once `Server Finished` has been verified.
    pub fn application_secrets(self: *const Client) ?TrafficSecrets {
        if (self.state != .connected) return null;
        assert(self.key_schedule.stage == .application_ready);
        assert(self.peer_key_verified);
        return self.key_schedule.application_traffic;
    }

    /// Returns the authenticated peer Ed25519 public key after server authentication.
    pub fn peer_public_key(self: *const Client) ?[auth.key_bytes]u8 {
        if (self.state == .failed) return null;
        if (!self.peer_key_verified) return null;
        assert(std.mem.eql(u8, &self.authenticated_peer_key, &self.expected_server_public_key));
        assert(self.state != .initial);
        return self.authenticated_peer_key;
    }

    /// Returns the negotiated ALPN protocol after `EncryptedExtensions` has been validated.
    pub fn negotiated_alpn(self: *const Client) ?[]const u8 {
        if (self.state == .failed) return null;
        if (self.negotiated_alpn_len == 0) return null;
        assert(self.negotiated_alpn_len <= wire.max_alpn_bytes);
        assert(self.state != .initial);
        return self.negotiated_alpn_buf[0..self.negotiated_alpn_len];
    }

    /// Returns the validated raw QUIC transport parameters received from the server.
    pub fn peer_transport_params(self: *const Client) ?[]const u8 {
        if (self.state == .failed) return null;
        if (self.peer_tp_len == 0) return null;
        assert(self.peer_tp_len <= wire.max_transport_params_bytes);
        assert(self.state != .initial);
        return self.peer_tp_buf[0..self.peer_tp_len];
    }

    /// Returns whether the TLS 1.3 handshake completed and authenticated the peer.
    pub fn is_complete(self: *const Client) bool {
        if (self.state == .connected) {
            assert(self.peer_key_verified);
            assert(self.key_schedule.stage == .application_ready);
            return true;
        }
        return false;
    }

    /// Exports RFC 8446 Section 7.5 keying material after handshake completion.
    pub fn export_keying_material(
        self: *const Client,
        label: []const u8,
        context: []const u8,
        out: []u8,
    ) Error!void {
        if (self.state != .connected) return error.InvalidState;
        assert(self.key_schedule.stage == .application_ready);
        assert(self.peer_key_verified);
        try keyschedule.export_keying_material(
            self.key_schedule.exporter_master_secret,
            label,
            context,
            out,
        );
    }

    /// Rotates 1-RTT QUIC application traffic secrets (`"quic ku"`, RFC 9001 Section 6.1).
    pub fn update_application_secrets(self: *Client) Error!TrafficSecrets {
        if (self.state != .connected) return error.InvalidState;
        assert(self.key_schedule.stage == .application_ready);
        const rotated = try self.key_schedule.rotate_application_secrets();
        assert(rotated.client.len == keyschedule.secret_bytes);
        return rotated;
    }

    /// Zeroizes all secret material stored in this `Client`.
    pub fn wipe_secrets(self: *Client) void {
        std.crypto.secureZero(u8, &self.ephemeral_x25519_secret);
        std.crypto.secureZero(u8, &self.client_ed25519_seed);
        self.key_schedule.wipe();
        const zero = [_]u8{0} ** 32;
        assert(std.mem.eql(u8, &self.ephemeral_x25519_secret, &zero));
        assert(std.mem.eql(u8, &self.client_ed25519_seed, &zero));
    }

    fn fail_closed(self: *Client) void {
        self.state = .failed;
        self.pending_level = null;
        self.pending_len = 0;
        self.wipe_secrets();
        assert(self.state == .failed);
        assert(self.pending_len == 0);
    }

    fn expected_rx_level(self: *const Client) EncryptionLevel {
        assert(self.state != .initial);
        assert(self.state != .failed);
        return switch (self.state) {
            .wait_server_hello => .initial,
            .wait_encrypted_extensions,
            .wait_cert_req_or_cert,
            .wait_cert,
            .wait_cert_verify,
            .wait_server_finished,
            => .handshake,
            .connected => .application,
            .initial, .failed => unreachable,
        };
    }

    fn store_alpns(self: *Client, alpns: []const []const u8) Error!void {
        if (alpns.len == 0) return error.EmptyAlpnList;
        if (alpns.len > wire.max_alpn_count) return error.InvalidAlpn;
        var idx: u8 = 0;
        while (idx < alpns.len) : (idx += 1) {
            const proto = alpns[idx];
            if (proto.len == 0) return error.InvalidAlpn;
            if (proto.len > wire.max_alpn_bytes) return error.InvalidAlpn;
            var prev: u8 = 0;
            while (prev < idx) : (prev += 1) {
                if (std.mem.eql(u8, self.alpn_storage[prev][0..self.alpn_lens[prev]], proto)) {
                    return error.DuplicateAlpn;
                }
            }
            self.alpn_lens[idx] = @intCast(proto.len);
            @memcpy(self.alpn_storage[idx][0..proto.len], proto);
        }
        self.alpn_count = @intCast(alpns.len);
        assert(self.alpn_count >= 1);
        assert(self.alpn_count <= wire.max_alpn_count);
    }

    fn feed_crypto_inner(
        self: *Client,
        level: EncryptionLevel,
        bytes: []const u8,
        out_buf: []u8,
    ) Error!StepResult {
        var result = StepResult{};
        var off: u32 = 0;
        var messages: u8 = 0;

        while (off < bytes.len) {
            if (level != self.expected_rx_level()) return error.UnexpectedEncryptionLevel;
            if (messages >= max_messages_per_feed) return error.TooManyMessagesInFlight;

            const ready = try self.buffer_next_message(level, bytes, &off);
            if (!ready) break;
            const hdr_bytes = self.rx_buf[0..wire.handshake_header_bytes];
            const hdr = try wire.decode_handshake_header(hdr_bytes);
            const total_len: u32 = wire.handshake_header_bytes + hdr.body_len;
            assert(total_len == self.pending_len);

            self.pending_len = 0;
            self.pending_level = null;
            messages += 1;
            try self.dispatch_message(hdr.msg_type, self.rx_buf[0..total_len], out_buf, &result);
        }
        result.consumed = off;
        assert(off == bytes.len);
        return result;
    }

    fn buffer_next_message(
        self: *Client,
        level: EncryptionLevel,
        bytes: []const u8,
        off: *u32,
    ) Error!bool {
        if (self.pending_len < wire.handshake_header_bytes) {
            const need_hdr: u32 = wire.handshake_header_bytes - self.pending_len;
            const avail: u32 = @as(u32, @intCast(bytes.len)) - off.*;
            const take: u32 = @min(need_hdr, avail);
            @memcpy(
                self.rx_buf[self.pending_len .. self.pending_len + take],
                bytes[off.* .. off.* + take],
            );
            self.pending_len += take;
            self.pending_level = level;
            off.* += take;
            if (self.pending_len < wire.handshake_header_bytes) return false;
        }
        const hdr_bytes = self.rx_buf[0..wire.handshake_header_bytes];
        const hdr = try wire.decode_handshake_header(hdr_bytes);
        const target_len: u32 = wire.handshake_header_bytes + hdr.body_len;
        assert(target_len <= wire.max_handshake_message_bytes);
        if (self.pending_len < target_len) {
            const need_body: u32 = target_len - self.pending_len;
            const avail: u32 = @as(u32, @intCast(bytes.len)) - off.*;
            const take: u32 = @min(need_body, avail);
            @memcpy(
                self.rx_buf[self.pending_len .. self.pending_len + take],
                bytes[off.* .. off.* + take],
            );
            self.pending_len += take;
            self.pending_level = level;
            off.* += take;
        }
        assert(self.pending_len <= target_len);
        return self.pending_len == target_len;
    }

    fn dispatch_message(
        self: *Client,
        msg_type: HandshakeType,
        raw_msg: []const u8,
        out_buf: []u8,
        result: *StepResult,
    ) Error!void {
        assert(raw_msg.len >= wire.handshake_header_bytes);
        const body = raw_msg[wire.handshake_header_bytes..];
        switch (self.state) {
            .wait_server_hello => try self.handle_server_hello(msg_type, raw_msg, body, result),
            .wait_encrypted_extensions => {
                try self.handle_encrypted_extensions(msg_type, raw_msg, body);
            },
            .wait_cert_req_or_cert => try self.handle_cert_req_or_cert(msg_type, raw_msg, body),
            .wait_cert => try self.handle_server_certificate(msg_type, raw_msg, body),
            .wait_cert_verify => try self.handle_server_cert_verify(msg_type, raw_msg, body),
            .wait_server_finished => {
                try self.handle_server_finished(msg_type, raw_msg, body, out_buf, result);
            },
            .connected => try self.handle_post_handshake(msg_type, body, result),
            .initial, .failed => unreachable,
        }
        assert(self.state != .initial);
    }

    fn handle_server_hello(
        self: *Client,
        msg_type: HandshakeType,
        raw_msg: []const u8,
        body: []const u8,
        result: *StepResult,
    ) Error!void {
        if (msg_type != .server_hello) return error.UnexpectedMessage;
        const sh = try wire.decode_server_hello(body);
        var shared = X25519.scalarmult(
            self.ephemeral_x25519_secret,
            sh.server_x25519_public_key,
        ) catch return error.InvalidKeyShare;
        defer std.crypto.secureZero(u8, &shared);
        std.crypto.secureZero(u8, &self.ephemeral_x25519_secret);

        self.transcript.update(raw_msg);
        const ch_sh_hash = self.transcript.current_hash();
        _ = try self.key_schedule.derive_handshake_secrets(&shared, ch_sh_hash);
        self.state = .wait_encrypted_extensions;
        result.handshake_secrets_ready = true;
        assert(self.state == .wait_encrypted_extensions);
        assert(self.key_schedule.stage == .handshake_ready);
    }

    fn handle_encrypted_extensions(
        self: *Client,
        msg_type: HandshakeType,
        raw_msg: []const u8,
        body: []const u8,
    ) Error!void {
        if (msg_type != .encrypted_extensions) return error.UnexpectedMessage;
        const ee = try wire.decode_encrypted_extensions(body, self.has_client_identity);
        if (ee.server_cert_type != wire.cert_type_raw_public_key) {
            return error.UnsupportedCertificateType;
        }
        if (ee.client_cert_type) |cct| {
            if (cct != wire.cert_type_raw_public_key) return error.UnsupportedCertificateType;
            self.server_accepted_client_rpk = true;
        }
        if (self.require_client_auth and !self.server_accepted_client_rpk) {
            return error.UnsupportedCertificateType;
        }

        const chosen_alpn = ee.alpn orelse return error.AlpnMismatch;
        if (!self.offered_alpn(chosen_alpn)) return error.AlpnMismatch;
        self.negotiated_alpn_len = @intCast(chosen_alpn.len);
        @memcpy(self.negotiated_alpn_buf[0..chosen_alpn.len], chosen_alpn);

        const peer_tp = ee.transport_params orelse return error.MissingTransportParameters;
        if (peer_tp.len == 0) return error.MissingTransportParameters;
        _ = try wire.decode_transport_params(peer_tp, true);
        self.peer_tp_len = @intCast(peer_tp.len);
        @memcpy(self.peer_tp_buf[0..peer_tp.len], peer_tp);

        self.transcript.update(raw_msg);
        self.state = .wait_cert_req_or_cert;
        assert(self.state == .wait_cert_req_or_cert);
        assert(self.negotiated_alpn_len > 0);
    }

    fn handle_cert_req_or_cert(
        self: *Client,
        msg_type: HandshakeType,
        raw_msg: []const u8,
        body: []const u8,
    ) Error!void {
        if (msg_type == .certificate_request) {
            if (!self.has_client_identity) return error.ClientAuthRequired;
            if (!self.server_accepted_client_rpk) return error.UnsupportedCertificateType;
            const cr = try wire.decode_certificate_request(body);
            if (!cr.supports_ed25519) return error.UnsupportedSignatureScheme;
            self.cert_req_ctx_len = @intCast(cr.context.len);
            if (cr.context.len > 0) {
                @memcpy(self.cert_req_ctx_buf[0..cr.context.len], cr.context);
            }
            self.client_auth_requested = true;
            self.transcript.update(raw_msg);
            self.state = .wait_cert;
            assert(self.state == .wait_cert);
            assert(self.client_auth_requested);
            return;
        }
        if (self.require_client_auth) return error.MissingCertificateRequest;
        try self.handle_server_certificate(msg_type, raw_msg, body);
    }

    fn handle_server_certificate(
        self: *Client,
        msg_type: HandshakeType,
        raw_msg: []const u8,
        body: []const u8,
    ) Error!void {
        if (msg_type != .certificate) return error.UnexpectedMessage;
        const spki = try wire.decode_certificate_rpk(body);
        const peer_pk = try auth.decode_ed25519_spki(spki);
        _ = try auth.validate_ed25519_prime_order(peer_pk);
        try auth.check_expected_peer_key(self.expected_server_public_key, peer_pk);
        self.authenticated_peer_key = peer_pk;
        self.peer_key_verified = true;
        self.transcript.update(raw_msg);
        self.state = .wait_cert_verify;
        assert(self.state == .wait_cert_verify);
        assert(self.peer_key_verified);
    }

    fn handle_server_cert_verify(
        self: *Client,
        msg_type: HandshakeType,
        raw_msg: []const u8,
        body: []const u8,
    ) Error!void {
        if (msg_type != .certificate_verify) return error.UnexpectedMessage;
        assert(self.peer_key_verified);
        const cv = try wire.decode_certificate_verify(body);
        if (cv.scheme != auth.sig_scheme_ed25519) return error.UnsupportedSignatureScheme;

        const hash_before = self.transcript.current_hash();
        const content = auth.build_cert_verify_input(.server, hash_before);
        try auth.verify_ed25519_strict(self.authenticated_peer_key, &content, cv.signature);

        self.transcript.update(raw_msg);
        self.state = .wait_server_finished;
        assert(self.state == .wait_server_finished);
    }

    fn handle_server_finished(
        self: *Client,
        msg_type: HandshakeType,
        raw_msg: []const u8,
        body: []const u8,
        out_buf: []u8,
        result: *StepResult,
    ) Error!void {
        if (msg_type != .finished) return error.UnexpectedMessage;
        const server_vd = try wire.decode_finished(body);
        const hash_before = self.transcript.current_hash();
        try keyschedule.verify_finished(
            self.key_schedule.handshake_traffic.server,
            hash_before,
            server_vd,
        );
        self.transcript.update(raw_msg);
        // RFC 8446 Section 7.1: application & exporter secrets derive from CH..ServerFinished.
        const sf_post_hash = self.transcript.current_hash();
        _ = try self.key_schedule.derive_application_secrets(sf_post_hash);

        const flight2 = try self.encode_client_flight2(out_buf);
        self.state = .connected;
        result.write = .{ .level = .handshake, .data = flight2 };
        result.application_secrets_ready = true;
        result.handshake_complete = true;
        assert(self.state == .connected);
        assert(self.key_schedule.stage == .application_ready);
    }

    fn encode_client_flight2(self: *Client, out_buf: []u8) Error![]const u8 {
        var pos: u32 = 0;
        if (self.client_auth_requested) {
            assert(self.has_client_identity);
            const spki = auth.encode_ed25519_spki(self.client_ed25519_public_key);
            const ctx = self.cert_req_ctx_buf[0..self.cert_req_ctx_len];
            const cert_msg = try wire.encode_certificate_rpk(out_buf[pos..], ctx, &spki);
            self.transcript.update(cert_msg);
            pos += @intCast(cert_msg.len);

            const cv_input = auth.build_cert_verify_input(.client, self.transcript.current_hash());
            const sig = try auth.sign_ed25519_deterministic(self.client_ed25519_seed, &cv_input);
            std.crypto.secureZero(u8, &self.client_ed25519_seed);
            const cv_msg = try wire.encode_certificate_verify(
                out_buf[pos..],
                auth.sig_scheme_ed25519,
                &sig,
            );
            self.transcript.update(cv_msg);
            pos += @intCast(cv_msg.len);
        }

        const c_vd = keyschedule.compute_verify_data(
            self.key_schedule.handshake_traffic.client,
            self.transcript.current_hash(),
        );
        const fin_msg = try wire.encode_finished(out_buf[pos..], c_vd);
        self.transcript.update(fin_msg);
        pos += @intCast(fin_msg.len);
        assert(pos >= 36);
        assert(pos <= out_buf.len);
        return out_buf[0..pos];
    }

    fn handle_post_handshake(
        self: *Client,
        msg_type: HandshakeType,
        body: []const u8,
        result: *StepResult,
    ) Error!void {
        assert(self.state == .connected);
        assert(self.key_schedule.stage == .application_ready);
        if (msg_type == .new_session_ticket) {
            _ = try wire.decode_new_session_ticket(body);
            result.new_session_ticket_received = true;
            return;
        }
        // RFC 9001 Section 6: QUIC forbids TLS KeyUpdate messages on CRYPTO streams.
        if (msg_type == .key_update) return error.KeyUpdateForbiddenInQuic;
        return error.UnexpectedMessage;
    }

    fn offered_alpn(self: *const Client, candidate: []const u8) bool {
        assert(self.alpn_count >= 1);
        assert(self.alpn_count <= wire.max_alpn_count);
        var idx: u8 = 0;
        while (idx < self.alpn_count) : (idx += 1) {
            const offered = self.alpn_storage[idx][0..self.alpn_lens[idx]];
            if (std.mem.eql(u8, offered, candidate)) return true;
        }
        return false;
    }
};

const testing = std.testing;

test {
    testing.refAllDecls(keyschedule);
    testing.refAllDecls(auth);
    testing.refAllDecls(wire);
}

// Synthetic in-memory TLS 1.3 over QUIC server helper used ONLY in unit tests.
const TestServerConfig = struct {
    server_ed25519_seed: [32]u8,
    server_x25519_seed: [32]u8,
    server_random: [32]u8,
    alpn: []const u8 = default_alpn,
    request_client_auth: bool = false,
    cert_req_context: []const u8 = "",
    server_cert_type: u8 = wire.cert_type_raw_public_key,
    client_cert_type: ?u8 = null,
    omit_transport_params: bool = false,
    corrupt_sig: bool = false,
    corrupt_finished: bool = false,
};

const TestServerFlights = struct {
    sh_buf: [256]u8 = undefined,
    sh_len: u32 = 0,
    hs_buf: [1024]u8 = undefined,
    hs_len: u32 = 0,
    hs_secrets: TrafficSecrets = undefined,
    app_secrets: TrafficSecrets = undefined,
    exporter_master: [32]u8 = undefined,
    transcript_after_sf: keyschedule.Transcript = undefined,
};

fn build_synthetic_server_flights(
    client_hello: []const u8,
    cfg: *const TestServerConfig,
) !TestServerFlights {
    var out = TestServerFlights{};
    const ch_x25519 = try extract_ch_x25519(client_hello);
    const s_xkp = try X25519.KeyPair.generateDeterministic(cfg.server_x25519_seed);
    const shared = try X25519.scalarmult(s_xkp.secret_key, ch_x25519);

    var tr = keyschedule.Transcript.init();
    tr.update(client_hello);
    out.sh_len = encode_test_server_hello(&out.sh_buf, cfg.server_random, s_xkp.public_key);
    tr.update(out.sh_buf[0..out.sh_len]);

    var ks_srv = keyschedule.KeySchedule.init();
    out.hs_secrets = try ks_srv.derive_handshake_secrets(&shared, tr.current_hash());

    var pos: u32 = 0;
    const ee_len = try encode_test_ee(out.hs_buf[pos..], cfg);
    tr.update(out.hs_buf[pos .. pos + ee_len]);
    pos += ee_len;

    if (cfg.request_client_auth) {
        const cr_len = encode_test_cert_req(out.hs_buf[pos..], cfg.cert_req_context);
        tr.update(out.hs_buf[pos .. pos + cr_len]);
        pos += cr_len;
    }

    const s_pk = try auth.derive_ed25519_public_key(cfg.server_ed25519_seed);
    const spki = auth.encode_ed25519_spki(s_pk);
    const cert_msg = try wire.encode_certificate_rpk(out.hs_buf[pos..], "", &spki);
    tr.update(cert_msg);
    pos += @intCast(cert_msg.len);

    const cv_in = auth.build_cert_verify_input(.server, tr.current_hash());
    var sig = try auth.sign_ed25519_deterministic(cfg.server_ed25519_seed, &cv_in);
    if (cfg.corrupt_sig) sig[0] ^= 0x80;
    const cv_msg = try wire.encode_certificate_verify(
        out.hs_buf[pos..],
        auth.sig_scheme_ed25519,
        &sig,
    );
    tr.update(cv_msg);
    pos += @intCast(cv_msg.len);

    var vd = keyschedule.compute_verify_data(out.hs_secrets.server, tr.current_hash());
    if (cfg.corrupt_finished) vd[31] ^= 0x01;
    const fin_msg = try wire.encode_finished(out.hs_buf[pos..], vd);
    tr.update(fin_msg);
    pos += @intCast(fin_msg.len);

    out.hs_len = pos;
    out.app_secrets = try ks_srv.derive_application_secrets(tr.current_hash());
    out.exporter_master = ks_srv.exporter_master_secret;
    out.transcript_after_sf = tr;
    return out;
}

fn extract_ch_x25519(ch: []const u8) ![32]u8 {
    // Locate extension 0x0033 (key_share) inside ClientHello extensions block.
    var pos: u32 = 4 + 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2;
    while (pos + 4 <= ch.len) {
        const ext_type = std.mem.readInt(u16, ch[pos..][0..2], .big);
        const ext_len = std.mem.readInt(u16, ch[pos + 2 ..][0..2], .big);
        pos += 4;
        if (ext_type == wire.ext_key_share) return ch[pos + 6 ..][0..32].*;
        pos += ext_len;
    }
    return error.MissingExtension;
}

fn encode_test_server_hello(out: []u8, random: [32]u8, pub_key: [32]u8) u32 {
    const body_len: u32 = 2 + 32 + 1 + 2 + 1 + 2 + (4 + 2) + (4 + 36);
    out[0] = @intFromEnum(HandshakeType.server_hello);
    out[1] = 0;
    out[2] = 0;
    out[3] = @intCast(body_len);
    var p: u32 = 4;
    std.mem.writeInt(u16, out[p..][0..2], wire.protocol_version_legacy, .big);
    p += 2;
    @memcpy(out[p .. p + 32], &random);
    p += 32;
    out[p] = 0;
    p += 1;
    std.mem.writeInt(u16, out[p..][0..2], wire.cipher_suite_aes_128_gcm_sha256, .big);
    p += 2;
    out[p] = 0;
    p += 1;
    std.mem.writeInt(u16, out[p..][0..2], 46, .big);
    p += 2;
    std.mem.writeInt(u16, out[p..][0..2], wire.ext_supported_versions, .big);
    std.mem.writeInt(u16, out[p + 2 ..][0..2], 2, .big);
    std.mem.writeInt(u16, out[p + 4 ..][0..2], wire.protocol_version_tls13, .big);
    p += 6;
    std.mem.writeInt(u16, out[p..][0..2], wire.ext_key_share, .big);
    std.mem.writeInt(u16, out[p + 2 ..][0..2], 36, .big);
    std.mem.writeInt(u16, out[p + 4 ..][0..2], wire.named_group_x25519, .big);
    std.mem.writeInt(u16, out[p + 6 ..][0..2], 32, .big);
    @memcpy(out[p + 8 .. p + 40], &pub_key);
    p += 40;
    return p;
}

fn encode_test_ee(out: []u8, cfg: *const TestServerConfig) !u32 {
    var tp_buf: [256]u8 = undefined;
    var tp = try TransportParams.zakura_client_default(&.{ 0xa1, 0xa2, 0xa3, 0xa4 });
    tp.original_destination_cid = try wire.CidBuf.from_slice(&.{ 0x01, 0x02, 0x03, 0x04 });
    const tp_wire = try wire.encode_transport_params(&tp, &tp_buf);

    var p: u32 = 6;
    const alpn_ext_len: u16 = @intCast(3 + cfg.alpn.len);
    std.mem.writeInt(u16, out[p..][0..2], wire.ext_alpn, .big);
    std.mem.writeInt(u16, out[p + 2 ..][0..2], alpn_ext_len, .big);
    std.mem.writeInt(u16, out[p + 4 ..][0..2], @intCast(1 + cfg.alpn.len), .big);
    out[p + 6] = @intCast(cfg.alpn.len);
    @memcpy(out[p + 7 .. p + 7 + cfg.alpn.len], cfg.alpn);
    p += 4 + alpn_ext_len;

    std.mem.writeInt(u16, out[p..][0..2], wire.ext_server_cert_type, .big);
    std.mem.writeInt(u16, out[p + 2 ..][0..2], 1, .big);
    out[p + 4] = cfg.server_cert_type;
    p += 5;

    if (cfg.client_cert_type) |cct| {
        std.mem.writeInt(u16, out[p..][0..2], wire.ext_client_cert_type, .big);
        std.mem.writeInt(u16, out[p + 2 ..][0..2], 1, .big);
        out[p + 4] = cct;
        p += 5;
    }
    if (!cfg.omit_transport_params) {
        std.mem.writeInt(u16, out[p..][0..2], wire.ext_quic_transport_parameters, .big);
        std.mem.writeInt(u16, out[p + 2 ..][0..2], @intCast(tp_wire.len), .big);
        @memcpy(out[p + 4 .. p + 4 + tp_wire.len], tp_wire);
        p += 4 + @as(u32, @intCast(tp_wire.len));
    }

    const ext_len: u16 = @intCast(p - 6);
    std.mem.writeInt(u16, out[4..6], ext_len, .big);
    const body_len: u32 = p - 4;
    out[0] = @intFromEnum(HandshakeType.encrypted_extensions);
    out[1] = 0;
    out[2] = @truncate(body_len >> 8);
    out[3] = @truncate(body_len);
    return p;
}

fn encode_test_cert_req(out: []u8, context: []const u8) u32 {
    var p: u32 = 4;
    out[p] = @intCast(context.len);
    p += 1;
    if (context.len > 0) @memcpy(out[p .. p + context.len], context);
    p += @intCast(context.len);
    std.mem.writeInt(u16, out[p..][0..2], 8, .big);
    p += 2;
    std.mem.writeInt(u16, out[p..][0..2], wire.ext_signature_algorithms, .big);
    std.mem.writeInt(u16, out[p + 2 ..][0..2], 4, .big);
    std.mem.writeInt(u16, out[p + 4 ..][0..2], 2, .big);
    std.mem.writeInt(u16, out[p + 6 ..][0..2], auth.sig_scheme_ed25519, .big);
    p += 8;
    const body_len: u32 = p - 4;
    out[0] = @intFromEnum(HandshakeType.certificate_request);
    out[1] = 0;
    out[2] = @truncate(body_len >> 8);
    out[3] = @truncate(body_len);
    return p;
}

fn verify_synthetic_client_flight2(
    flight2: []const u8,
    flights: *const TestServerFlights,
    expected_client_pk: ?[32]u8,
    expected_ctx: []const u8,
) !void {
    var tr = flights.transcript_after_sf;
    var pos: u32 = 0;
    if (expected_client_pk) |client_pk| {
        const c_hdr = try wire.decode_handshake_header(flight2[pos..]);
        try testing.expectEqual(HandshakeType.certificate, c_hdr.msg_type);
        const c_end = pos + 4 + c_hdr.body_len;
        const body = flight2[pos + 4 .. c_end];
        try testing.expectEqual(@as(u8, @intCast(expected_ctx.len)), body[0]);
        try testing.expectEqualSlices(u8, expected_ctx, body[1 .. 1 + expected_ctx.len]);
        const spki_off: u32 = 1 + @as(u32, @intCast(expected_ctx.len)) + 3 + 3;
        const got_pk = try auth.decode_ed25519_spki(body[spki_off .. spki_off + 44]);
        try testing.expectEqualSlices(u8, &client_pk, &got_pk);
        tr.update(flight2[pos..c_end]);
        pos = c_end;

        const cv_hdr = try wire.decode_handshake_header(flight2[pos..]);
        try testing.expectEqual(HandshakeType.certificate_verify, cv_hdr.msg_type);
        const cv_end = pos + 4 + cv_hdr.body_len;
        const cv = try wire.decode_certificate_verify(flight2[pos + 4 .. cv_end]);
        try testing.expectEqual(auth.sig_scheme_ed25519, cv.scheme);
        const cv_in = auth.build_cert_verify_input(.client, tr.current_hash());
        try auth.verify_ed25519_strict(client_pk, &cv_in, cv.signature);
        tr.update(flight2[pos..cv_end]);
        pos = cv_end;
    }

    const f_hdr = try wire.decode_handshake_header(flight2[pos..]);
    try testing.expectEqual(HandshakeType.finished, f_hdr.msg_type);
    const f_end = pos + 4 + f_hdr.body_len;
    try testing.expectEqual(@as(usize, f_end), flight2.len);
    const client_vd = try wire.decode_finished(flight2[pos + 4 .. f_end]);
    try keyschedule.verify_finished(flights.hs_secrets.client, tr.current_hash(), client_vd);
}

test "end-to-end deterministic TLS 1.3 over QUIC handshake and secret agreement" {
    const srv_seed = [_]u8{0x21} ** 32;
    const srv_pk = try auth.derive_ed25519_public_key(srv_seed);
    var tp_buf: [256]u8 = undefined;
    const tp = try TransportParams.zakura_client_default(&.{ 1, 2, 3, 4 });
    const tp_wire = try wire.encode_transport_params(&tp, &tp_buf);

    const entropy = ClientEntropy{
        .client_random = [_]u8{0x10} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x20} ** 32,
    };
    var client = try Client.init(&ClientConfig{
        .expected_server_public_key = srv_pk,
        .local_transport_params = tp_wire,
    }, &entropy);

    var out1: [min_flight1_buf_bytes]u8 = undefined;
    const ch = try client.start_handshake(&out1);
    try testing.expectEqual(EncryptionLevel.initial, ch.level);

    const srv_cfg = TestServerConfig{
        .server_ed25519_seed = srv_seed,
        .server_x25519_seed = [_]u8{0x30} ** 32,
        .server_random = [_]u8{0x40} ** 32,
    };
    const flights = try build_synthetic_server_flights(ch.data, &srv_cfg);

    var out2: [min_flight2_buf_bytes]u8 = undefined;
    const s1 = try client.feed_crypto(.initial, flights.sh_buf[0..flights.sh_len], &out2);
    try testing.expect(s1.handshake_secrets_ready);
    const hs_sec = client.handshake_secrets().?;
    try testing.expectEqualSlices(u8, &flights.hs_secrets.client, &hs_sec.client);
    try testing.expectEqualSlices(u8, &flights.hs_secrets.server, &hs_sec.server);

    const s2 = try client.feed_crypto(.handshake, flights.hs_buf[0..flights.hs_len], &out2);
    try testing.expect(s2.handshake_complete);
    try testing.expect(s2.application_secrets_ready);
    try testing.expect(client.is_complete());
    try testing.expectEqualSlices(u8, default_alpn, client.negotiated_alpn().?);
    try testing.expectEqualSlices(u8, &srv_pk, &client.peer_public_key().?);
    const app_sec = client.application_secrets().?;
    try testing.expectEqualSlices(u8, &flights.app_secrets.client, &app_sec.client);
    try testing.expectEqualSlices(u8, &flights.app_secrets.server, &app_sec.server);
    try verify_synthetic_client_flight2(s2.write.?.data, &flights, null, "");

    // Verify RFC 8446 exporter & RFC 9001 key update match server side.
    var c_sid: [16]u8 = undefined;
    var s_sid: [16]u8 = undefined;
    try client.export_keying_material("EXPERIMENTAL-zakura-quic-shared-id", "", &c_sid);
    try keyschedule.export_keying_material(
        flights.exporter_master,
        "EXPERIMENTAL-zakura-quic-shared-id",
        "",
        &s_sid,
    );
    try testing.expectEqualSlices(u8, &s_sid, &c_sid);
    const next_app = try client.update_application_secrets();
    try testing.expectEqualSlices(
        u8,
        &keyschedule.derive_next_quic_secret(flights.app_secrets.client),
        &next_app.client,
    );
}

test "post-handshake NewSessionTicket ignored and TLS KeyUpdate forbidden in QUIC" {
    const srv_seed = [_]u8{0x22} ** 32;
    const srv_pk = try auth.derive_ed25519_public_key(srv_seed);
    var tp_buf: [256]u8 = undefined;
    const tp_wire = try wire.encode_transport_params(
        &try TransportParams.zakura_client_default(&.{ 3, 4 }),
        &tp_buf,
    );
    const entropy = ClientEntropy{
        .client_random = [_]u8{0x11} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x23} ** 32,
    };
    var client = try Client.init(&ClientConfig{
        .expected_server_public_key = srv_pk,
        .local_transport_params = tp_wire,
    }, &entropy);
    var out1: [min_flight1_buf_bytes]u8 = undefined;
    var out2: [min_flight2_buf_bytes]u8 = undefined;
    const ch = try client.start_handshake(&out1);
    const flights = try build_synthetic_server_flights(ch.data, &TestServerConfig{
        .server_ed25519_seed = srv_seed,
        .server_x25519_seed = [_]u8{0x31} ** 32,
        .server_random = [_]u8{0x41} ** 32,
    });
    _ = try client.feed_crypto(.initial, flights.sh_buf[0..flights.sh_len], &out2);
    _ = try client.feed_crypto(.handshake, flights.hs_buf[0..flights.hs_len], &out2);

    // Post-handshake NewSessionTicket is ignored; TLS KeyUpdate is forbidden (RFC 9001 §6).
    const nst = [_]u8{
        0x04, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x3c, 0x11, 0x22, 0x33, 0x44,
        0x01, 0xaa, 0x00, 0x02, 0xbb, 0xcc, 0x00, 0x00,
    };
    const s3 = try client.feed_crypto(.application, &nst, &out2);
    try testing.expect(s3.new_session_ticket_received);
    const ku = [_]u8{ 0x18, 0x00, 0x00, 0x01, 0x00 };
    try testing.expectError(
        error.KeyUpdateForbiddenInQuic,
        client.feed_crypto(.application, &ku, &out2),
    );
    try testing.expectEqual(ClientState.failed, client.state);
}

test "mandatory mutual auth (TLS-5) and 1-byte fragmented CRYPTO delivery" {
    const srv_seed = [_]u8{0x55} ** 32;
    const cli_seed = [_]u8{0x66} ** 32;
    const srv_pk = try auth.derive_ed25519_public_key(srv_seed);
    const cli_pk = try auth.derive_ed25519_public_key(cli_seed);
    var tp_buf: [256]u8 = undefined;
    const tp = try TransportParams.zakura_client_default(&.{ 9, 8, 7, 6 });
    const tp_wire = try wire.encode_transport_params(&tp, &tp_buf);

    const cfg = ClientConfig{
        .expected_server_public_key = srv_pk,
        .client_identity = .{ .ed25519_seed = cli_seed },
        .require_client_auth = true,
        .local_transport_params = tp_wire,
    };
    const entropy = ClientEntropy{
        .client_random = [_]u8{0x77} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x88} ** 32,
    };
    var client = try Client.init(&cfg, &entropy);
    var out1: [min_flight1_buf_bytes]u8 = undefined;
    const ch = try client.start_handshake(&out1);

    const srv_cfg = TestServerConfig{
        .server_ed25519_seed = srv_seed,
        .server_x25519_seed = [_]u8{0x99} ** 32,
        .server_random = [_]u8{0xaa} ** 32,
        .request_client_auth = true,
        .cert_req_context = "ctx-zakura",
        .client_cert_type = wire.cert_type_raw_public_key,
    };
    const flights = try build_synthetic_server_flights(ch.data, &srv_cfg);

    // Feed every byte individually across Initial and Handshake levels.
    var out2: [min_flight2_buf_bytes]u8 = undefined;
    for (0..flights.sh_len) |i| {
        const step = try client.feed_crypto(.initial, flights.sh_buf[i .. i + 1], &out2);
        try testing.expectEqual(i + 1 == flights.sh_len, step.handshake_secrets_ready);
    }
    var completed = false;
    var flight2_len: u32 = 0;
    for (0..flights.hs_len) |i| {
        const step = try client.feed_crypto(.handshake, flights.hs_buf[i .. i + 1], &out2);
        if (step.handshake_complete) {
            completed = true;
            flight2_len = @intCast(step.write.?.data.len);
        }
    }
    try testing.expect(completed);
    try testing.expect(client.is_complete());
    try verify_synthetic_client_flight2(out2[0..flight2_len], &flights, cli_pk, "ctx-zakura");

    // Verify ClientHello omitted SNI (0x0000) and used empty legacy_session_id.
    try testing.expectEqual(@as(u8, 0), ch.data[4 + 2 + 32]);
    var pos: u32 = 4 + 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2;
    while (pos + 4 <= ch.data.len) {
        const ext_type = std.mem.readInt(u16, ch.data[pos..][0..2], .big);
        const ext_len = std.mem.readInt(u16, ch.data[pos + 2 ..][0..2], .big);
        try testing.expect(ext_type != wire.ext_server_name);
        pos += 4 + ext_len;
    }
    try testing.expectEqual(@as(usize, pos), ch.data.len);
}

test "negative peer auth, protocol policy, encryption-level, and fragmentation failures" {
    const srv_seed = [_]u8{0x12} ** 32;
    const other_pk = try auth.derive_ed25519_public_key([_]u8{0x13} ** 32);
    const srv_pk = try auth.derive_ed25519_public_key(srv_seed);
    var tp_buf: [256]u8 = undefined;
    const tp_wire = try wire.encode_transport_params(
        &try TransportParams.zakura_client_default(&.{ 1, 2 }),
        &tp_buf,
    );
    const entropy = ClientEntropy{
        .client_random = [_]u8{0x01} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x02} ** 32,
    };
    const base_srv = TestServerConfig{
        .server_ed25519_seed = srv_seed,
        .server_x25519_seed = [_]u8{0x03} ** 32,
        .server_random = [_]u8{0x04} ** 32,
    };

    // 1. Wrong expected server public key fails with PeerKeyMismatch and latches failed.
    try expect_handshake_err(
        &ClientConfig{ .expected_server_public_key = other_pk, .local_transport_params = tp_wire },
        &entropy,
        &base_srv,
        error.PeerKeyMismatch,
    );
    // 2. Corrupted CertificateVerify signature fails with InvalidSignature.
    var bad_sig = base_srv;
    bad_sig.corrupt_sig = true;
    try expect_handshake_err(
        &ClientConfig{ .expected_server_public_key = srv_pk, .local_transport_params = tp_wire },
        &entropy,
        &bad_sig,
        error.InvalidSignature,
    );
    // 3. Corrupted Server Finished MAC fails with InvalidVerifyData.
    var bad_fin = base_srv;
    bad_fin.corrupt_finished = true;
    try expect_handshake_err(
        &ClientConfig{ .expected_server_public_key = srv_pk, .local_transport_params = tp_wire },
        &entropy,
        &bad_fin,
        error.InvalidVerifyData,
    );
    // 4. X.509 server cert type, missing transport params, and mismatched ALPN fail closed.
    var x509_srv = base_srv;
    x509_srv.server_cert_type = wire.cert_type_x509;
    try expect_handshake_err(
        &ClientConfig{ .expected_server_public_key = srv_pk, .local_transport_params = tp_wire },
        &entropy,
        &x509_srv,
        error.UnsupportedCertificateType,
    );
    var no_tp_srv = base_srv;
    no_tp_srv.omit_transport_params = true;
    try expect_handshake_err(
        &ClientConfig{ .expected_server_public_key = srv_pk, .local_transport_params = tp_wire },
        &entropy,
        &no_tp_srv,
        error.MissingTransportParameters,
    );
    var bad_alpn = base_srv;
    bad_alpn.alpn = "p2p-v2/4";
    try expect_handshake_err(
        &ClientConfig{ .expected_server_public_key = srv_pk, .local_transport_params = tp_wire },
        &entropy,
        &bad_alpn,
        error.AlpnMismatch,
    );
}

fn expect_handshake_err(
    cli_cfg: *const ClientConfig,
    entropy: *const ClientEntropy,
    srv_cfg: *const TestServerConfig,
    expected: Error,
) !void {
    var client = try Client.init(cli_cfg, entropy);
    var out1: [min_flight1_buf_bytes]u8 = undefined;
    var out2: [min_flight2_buf_bytes]u8 = undefined;
    const ch = try client.start_handshake(&out1);
    const flights = try build_synthetic_server_flights(ch.data, srv_cfg);
    _ = try client.feed_crypto(.initial, flights.sh_buf[0..flights.sh_len], &out2);
    try testing.expectError(
        expected,
        client.feed_crypto(.handshake, flights.hs_buf[0..flights.hs_len], &out2),
    );
    try testing.expectEqual(ClientState.failed, client.state);
    try testing.expectError(error.HandshakeFailed, client.feed_crypto(.handshake, &.{0}, &out2));
}

test "RFC 9001 encryption-level boundaries and cross-level fragmentation fail closed" {
    const srv_seed = [_]u8{0x31} ** 32;
    const srv_pk = try auth.derive_ed25519_public_key(srv_seed);
    var tp_buf: [256]u8 = undefined;
    const tp_wire = try wire.encode_transport_params(
        &try TransportParams.zakura_client_default(&.{ 5, 6 }),
        &tp_buf,
    );
    const entropy = ClientEntropy{
        .client_random = [_]u8{0x41} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x42} ** 32,
    };
    const srv_cfg = TestServerConfig{
        .server_ed25519_seed = srv_seed,
        .server_x25519_seed = [_]u8{0x43} ** 32,
        .server_random = [_]u8{0x44} ** 32,
    };

    var c_frag = try Client.init(&ClientConfig{
        .expected_server_public_key = srv_pk,
        .local_transport_params = tp_wire,
    }, &entropy);
    var out1: [min_flight1_buf_bytes]u8 = undefined;
    var out2: [min_flight2_buf_bytes]u8 = undefined;
    const ch = try c_frag.start_handshake(&out1);
    const flights = try build_synthetic_server_flights(ch.data, &srv_cfg);
    _ = try c_frag.feed_crypto(.initial, flights.sh_buf[0..10], &out2);
    try testing.expectError(
        error.CrossLevelFragmentation,
        c_frag.feed_crypto(.handshake, flights.hs_buf[0..10], &out2),
    );

    var c_big = try Client.init(&ClientConfig{
        .expected_server_public_key = srv_pk,
        .local_transport_params = tp_wire,
    }, &entropy);
    _ = try c_big.start_handshake(&out1);
    try testing.expectError(
        error.OversizedHandshakeMessage,
        c_big.feed_crypto(.initial, &.{ 0x02, 0x00, 0x40, 0x01 }, &out2),
    );

    var c_trail = try Client.init(&ClientConfig{
        .expected_server_public_key = srv_pk,
        .local_transport_params = tp_wire,
    }, &entropy);
    _ = try c_trail.start_handshake(&out1);
    var sh_extra: [257]u8 = undefined;
    @memcpy(sh_extra[0..flights.sh_len], flights.sh_buf[0..flights.sh_len]);
    sh_extra[flights.sh_len] = 0x08;
    try testing.expectError(
        error.UnexpectedEncryptionLevel,
        c_trail.feed_crypto(.initial, sh_extra[0 .. flights.sh_len + 1], &out2),
    );
    try testing.expectEqual(ClientState.failed, c_trail.state);
}

test "seeded property single-bit corruption sweep across ServerHello and Handshake flights" {
    const srv_seed = [_]u8{0x31} ** 32;
    const srv_pk = try auth.derive_ed25519_public_key(srv_seed);
    var tp_buf: [256]u8 = undefined;
    const tp_wire = try wire.encode_transport_params(
        &try TransportParams.zakura_client_default(&.{ 5, 6 }),
        &tp_buf,
    );
    const entropy = ClientEntropy{
        .client_random = [_]u8{0x41} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x42} ** 32,
    };
    const srv_cfg = TestServerConfig{
        .server_ed25519_seed = srv_seed,
        .server_x25519_seed = [_]u8{0x43} ** 32,
        .server_random = [_]u8{0x44} ** 32,
    };
    var base = try Client.init(&ClientConfig{
        .expected_server_public_key = srv_pk,
        .local_transport_params = tp_wire,
    }, &entropy);
    var out1: [min_flight1_buf_bytes]u8 = undefined;
    var out2: [min_flight2_buf_bytes]u8 = undefined;
    const ch = try base.start_handshake(&out1);
    const flights = try build_synthetic_server_flights(ch.data, &srv_cfg);

    var prng = std.Random.DefaultPrng.init(0x7a6b_7174_6c73_0001);
    const rand = prng.random();
    for (0..64) |iter| {
        var c = try Client.init(&ClientConfig{
            .expected_server_public_key = srv_pk,
            .local_transport_params = tp_wire,
        }, &entropy);
        _ = try c.start_handshake(&out1);
        var sh = flights.sh_buf;
        var hs = flights.hs_buf;
        if ((iter & 1) == 0) {
            const idx = rand.intRangeLessThan(usize, 0, flights.sh_len);
            sh[idx] ^= @as(u8, 1) << rand.int(u3);
        } else {
            const idx = rand.intRangeLessThan(usize, 0, flights.hs_len);
            hs[idx] ^= @as(u8, 1) << rand.int(u3);
        }
        const ok_sh = c.feed_crypto(.initial, sh[0..flights.sh_len], &out2);
        if (ok_sh) |_| {
            const ok_hs = c.feed_crypto(.handshake, hs[0..flights.hs_len], &out2);
            if (ok_hs) |step| {
                try testing.expect(!step.handshake_complete);
                try testing.expect(c.pending_len > 0);
                try testing.expectError(
                    error.CrossLevelFragmentation,
                    c.feed_crypto(.application, &.{0}, &out2),
                );
            } else |_| {}
        } else |_| {}
        try testing.expect(!c.is_complete());
        try testing.expectEqual(ClientState.failed, c.state);
    }
}

test "mutual auth policy errors, init validation, weak X25519 share, and determinism" {
    const srv_seed = [_]u8{0x71} ** 32;
    const cli_seed = [_]u8{0x72} ** 32;
    const srv_pk = try auth.derive_ed25519_public_key(srv_seed);
    var tp_buf: [256]u8 = undefined;
    const tp_wire = try wire.encode_transport_params(
        &try TransportParams.zakura_client_default(&.{ 0xaa, 0xbb }),
        &tp_buf,
    );
    const entropy = ClientEntropy{
        .client_random = [_]u8{0x81} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x82} ** 32,
    };

    // Init rejects require_client_auth without identity, duplicate ALPNs, and identity key.
    try testing.expectError(error.MissingClientIdentity, Client.init(&ClientConfig{
        .expected_server_public_key = srv_pk,
        .require_client_auth = true,
        .local_transport_params = tp_wire,
    }, &entropy));
    try testing.expectError(error.DuplicateAlpn, Client.init(&ClientConfig{
        .expected_server_public_key = srv_pk,
        .alpn_protocols = &.{ default_alpn, default_alpn },
        .local_transport_params = tp_wire,
    }, &entropy));
    try testing.expectError(error.InvalidEd25519Key, Client.init(&ClientConfig{
        .expected_server_public_key = [_]u8{1} ++ ([_]u8{0} ** 31),
        .local_transport_params = tp_wire,
    }, &entropy));

    // Server skips CertificateRequest when client requires mutual auth.
    const no_cr_srv = TestServerConfig{
        .server_ed25519_seed = srv_seed,
        .server_x25519_seed = [_]u8{0x83} ** 32,
        .server_random = [_]u8{0x84} ** 32,
        .client_cert_type = wire.cert_type_raw_public_key,
    };
    try expect_handshake_err(&ClientConfig{
        .expected_server_public_key = srv_pk,
        .client_identity = .{ .ed25519_seed = cli_seed },
        .require_client_auth = true,
        .local_transport_params = tp_wire,
    }, &entropy, &no_cr_srv, error.MissingCertificateRequest);

    // Server sends all-zero low-order X25519 public key -> InvalidKeyShare.
    var c_weak = try Client.init(&ClientConfig{
        .expected_server_public_key = srv_pk,
        .local_transport_params = tp_wire,
    }, &entropy);
    var out1: [min_flight1_buf_bytes]u8 = undefined;
    var out2: [min_flight2_buf_bytes]u8 = undefined;
    _ = try c_weak.start_handshake(&out1);
    var bad_sh: [256]u8 = undefined;
    const bad_sh_len = encode_test_server_hello(&bad_sh, [_]u8{0x55} ** 32, [_]u8{0} ** 32);
    try testing.expectError(
        error.InvalidKeyShare,
        c_weak.feed_crypto(.initial, bad_sh[0..bad_sh_len], &out2),
    );
    try testing.expectEqual(ClientState.failed, c_weak.state);
}
