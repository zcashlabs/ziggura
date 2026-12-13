//! Deterministic, bounded client-side TLS 1.3 over QUIC handshake state machine.
//!
//! Designed for Zakura's native QUIC transport (`zakura-quic` v3.0.0 / `p2p-v2/5`) with zero
//! heap allocation, zero sockets or I/O, zero OS entropy, explicit secret scrubbing, and
//! fail-closed validation. Operates directly on in-order QUIC `CRYPTO` stream bytes separated
//! by `EncryptionLevel` (no TCP TLS record layer) and outputs 32-byte SHA-256 traffic secrets
//! directly usable by `quic_wire_crypto`.
//!
//! Supported wire profiles:
//! - `.zakura_v3` (default, stock `zakura-quic` v3.0.0 `p2p-v2/5`):
//!   - TLS 1.3 (`0x0304`) only; `TLS_AES_128_GCM_SHA256` (`0x1301`).
//!   - Hybrid key exchange `X25519MLKEM1024` (`0xFE24`, 1,600-byte shares, 64-byte secret,
//!     `TLS-9`), composing native FIPS 203 `mlkem.zig` + `std.crypto.dh.X25519`.
//!   - RFC 7250 raw public keys in both directions (`server_certificate_type = 2`,
//!     `client_certificate_type = 2`, mandatory mutual auth `TLS-5`) carrying canonical Zakura
//!     `NodeCredential` DER SPKI (`TLS-3`, OID `2.25.141156145174207769675414719167485054362`).
//!   - Composite `Ed25519+ML-DSA-65` (`0xFE65`, 3,373-byte signatures, `TLS-4`), combining
//!     strict `ID-6` Ed25519 + native FIPS 204 `mldsa.zig` under context
//!     `"Zakura TLS 1.3 Ed25519+ML-DSA-65 v1"`.
//!   - `TLS-7` dialed `NodeId` prefix-proof verification and `TLS-8` peer `NodeId` + earlier
//!     prefix IDs (`peer_earlier_node_ids()`, shortest first) reporting.
//!   - No SNI (`TLS-6`), mandatory ALPN (`"p2p-v2/5"`), mandatory QUIC transport parameters
//!     (`0x0039`, up to 1,024 bytes), no 0-RTT/resumption (`TLS-10`).
//! - `.ed25519_rpk` (classical RFC 7250 RPK mode): `X25519` (`0x001D`) + strict `ID-6`
//!   Ed25519 (`0x0807`) over canonical 44-byte RFC 8410 Ed25519 SPKI.
//!
//! Provenance & licenses:
//! - RFC 8446 (TLS 1.3), RFC 9001 (QUIC-TLS), RFC 7250 (RPK), RFC 8410 (Ed25519 SPKI),
//!   published under IETF Trust Legal Provisions / Simplified BSD License.
//! - Zakura profile rules (`ID-1..ID-13`, `TLS-1..TLS-11`, `WIRE-1..WIRE-14`, `DIAL-8`) from
//!   `zakura-quic` v3.0.0 (MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const X25519 = std.crypto.dh.X25519;

pub const keyschedule = @import("quic_tls_keyschedule.zig");
pub const auth = @import("quic_tls_auth.zig");
pub const wire = @import("quic_tls_wire.zig");
pub const hybrid = @import("quic_tls_hybrid.zig");

pub const EncryptionLevel = keyschedule.EncryptionLevel;
pub const TrafficSecrets = keyschedule.TrafficSecrets;
pub const TransportParams = wire.TransportParams;
pub const HandshakeType = wire.HandshakeType;
pub const HandshakeProfile = wire.HandshakeProfile;
pub const ZakuraIdentity = auth.ZakuraIdentity;
pub const NodeKeyList = auth.NodeKeyList;

/// Current Zakura native P2P v2 ALPN protocol (matching `v2_codec.alpn_current`).
pub const default_alpn = "p2p-v2/5";

/// Recommended caller output buffer sizes for client handshake flights (`zakura_v3` worst case).
pub const min_flight1_buf_bytes: u32 = 3_072;
pub const min_flight2_buf_bytes: u32 = 6_144;
pub const max_messages_per_feed: u8 = 8;

comptime {
    assert(@intFromEnum(EncryptionLevel.initial) == 0);
    assert(@intFromEnum(EncryptionLevel.handshake) == 1);
    assert(@intFromEnum(EncryptionLevel.application) == 2);
    assert(wire.max_handshake_message_bytes == 16 * 1024);
    // Max zakura_v3 ClientHello: 47 fixed + 7+8+8+1610+266+6+6+1028 extensions = 2,986 bytes.
    assert(2_986 <= min_flight1_buf_bytes);
    // Max zakura_v3 Flight 2: 2,103 Cert (2,026 SPKI + 64 ctx) + 3,381 CV + 36 Finished = 5,520 B.
    assert(2_103 + 3_381 + 36 <= min_flight2_buf_bytes);
}

/// Unified explicit error set for client-side TLS 1.3 over QUIC handshake processing.
pub const Error = keyschedule.KeyScheduleError ||
    auth.AuthError ||
    wire.WireError ||
    hybrid.HybridError ||
    error{
        AlpnMismatch,
        ClientAuthRequired,
        CrossLevelFragmentation,
        DuplicateAlpn,
        HandshakeFailed,
        InvalidProfileConfig,
        InvalidState,
        KeyUpdateForbiddenInQuic,
        MissingCertificateRequest,
        MissingClientIdentity,
        MissingTransportParameters,
        PeerIdMismatch,
        TooManyMessagesInFlight,
        UnexpectedEncryptionLevel,
        UnexpectedMessage,
        UnsupportedSignatureScheme,
        UnverifiableCredential,
    };

/// Target server identity policy checked during certificate verification.
pub const PeerAuth = union(enum) {
    /// Stock `zakura-quic` v3.0.0 (`p2p-v2/5`): 32-byte dialed `NodeId` (`TLS-7`).
    zakura_node_id: [auth.key_bytes]u8,
    /// Classical RFC 8410 Ed25519 RPK: exact 32-byte Ed25519 public key.
    ed25519_public_key: [auth.key_bytes]u8,
};

/// Client-side identity credentials presented on `CertificateRequest` (`TLS-5`).
pub const ClientAuth = union(enum) {
    /// No client identity (permitted only for `.ed25519_rpk` when `require_client_auth = false`).
    none,
    /// Pre-derived endpoint Zakura identity (`ZakuraIdentity.init_in_place` once at startup).
    zakura_identity: *const ZakuraIdentity,
    /// Classical Ed25519 seed (permitted only for `.ed25519_rpk`).
    ed25519_seed: [auth.key_bytes]u8,
};

/// Explicit caller-supplied entropy for deterministic TLS 1.3 client handshakes (no OS RNG).
pub const ClientEntropy = struct {
    client_random: [32]u8,
    ephemeral_x25519_seed: [32]u8,
    ephemeral_mlkem_seed: [hybrid.mlkem_seed_bytes]u8 = [_]u8{0} ** hybrid.mlkem_seed_bytes,
    ml_dsa_sign_randomness: [32]u8 = [_]u8{0} ** 32,
};

/// Explicit configuration for a client-side TLS 1.3 over QUIC handshake.
pub const ClientConfig = struct {
    profile: HandshakeProfile = .zakura_v3,
    peer_auth: PeerAuth,
    client_auth: ClientAuth = .none,
    require_client_auth: bool = true,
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
    profile: HandshakeProfile = .zakura_v3,
    state: ClientState = .failed,
    transcript: keyschedule.Transcript = undefined,
    key_schedule: keyschedule.KeySchedule = undefined,

    expected_peer_target: [auth.key_bytes]u8 = [_]u8{0} ** auth.key_bytes,
    authenticated_peer_key: [auth.key_bytes]u8 = [_]u8{0} ** auth.key_bytes,
    server_ml_dsa_key: [auth.ml_dsa_65_key_bytes]u8 = [_]u8{0} ** auth.ml_dsa_65_key_bytes,
    peer_key_list_val: NodeKeyList = undefined,
    has_peer_key_list: bool = false,
    peer_earlier_id_count: u8 = 0,
    peer_earlier_ids_buf: [auth.max_earlier_node_ids][auth.key_bytes]u8 = undefined,
    peer_cert_parsed: bool = false,
    peer_key_verified: bool = false,

    has_client_identity: bool = false,
    require_client_auth: bool = true,
    server_accepted_client_rpk: bool = false,
    client_auth_requested: bool = false,
    client_zakura_identity: ?*const ZakuraIdentity = null,
    client_ed25519_seed: [auth.key_bytes]u8 = [_]u8{0} ** auth.key_bytes,
    client_ed25519_public_key: [auth.key_bytes]u8 = [_]u8{0} ** auth.key_bytes,
    ml_dsa_sign_randomness: [32]u8 = [_]u8{0} ** 32,

    client_random: [32]u8 = [_]u8{0} ** 32,
    hybrid_kx: hybrid.HybridKeyExchange = undefined,
    ephemeral_x25519_secret: [32]u8 = [_]u8{0} ** 32,
    ephemeral_x25519_public: [32]u8 = [_]u8{0} ** 32,

    alpn_count: u8 = 0,
    alpn_lens: [wire.max_alpn_count]u8 = [_]u8{0} ** wire.max_alpn_count,
    alpn_storage: [wire.max_alpn_count][wire.max_alpn_bytes]u8 = undefined,
    negotiated_alpn_len: u8 = 0,
    negotiated_alpn_buf: [wire.max_alpn_bytes]u8 = [_]u8{0} ** wire.max_alpn_bytes,

    local_tp_len: u16 = 0,
    local_tp_buf: [wire.max_transport_params_bytes]u8 = [_]u8{0} ** wire.max_transport_params_bytes,
    peer_tp_len: u16 = 0,
    peer_tp_buf: [wire.max_transport_params_bytes]u8 = [_]u8{0} ** wire.max_transport_params_bytes,

    cert_req_ctx_len: u8 = 0,
    cert_req_ctx_buf: [wire.max_cert_request_context_bytes]u8 =
        [_]u8{0} ** wire.max_cert_request_context_bytes,

    pending_level: ?EncryptionLevel = null,
    pending_len: u32 = 0,
    rx_buf: [wire.max_handshake_message_bytes]u8 = undefined,

    /// Validates configuration and explicit entropy, initializing `self` in place (zero copy).
    pub fn init_in_place(
        self: *Client,
        config: *const ClientConfig,
        entropy: *const ClientEntropy,
    ) Error!void {
        try validate_client_config(config);
        self.reset_fields(config, entropy);
        try self.store_alpns(config.alpn_protocols);
        try self.init_identity_and_kx(config, entropy);
        self.state = .initial;
        assert(self.state == .initial);
        assert(self.alpn_count >= 1);
    }

    /// Convenience value-returning wrapper around `init_in_place`.
    pub fn init(config: *const ClientConfig, entropy: *const ClientEntropy) Error!Client {
        var client: Client = undefined;
        try client.init_in_place(config, entropy);
        assert(client.state == .initial);
        assert(client.local_tp_len > 0);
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
        const key_share: []const u8 = switch (self.profile) {
            .zakura_v3 => &self.hybrid_kx.client_share,
            .ed25519_rpk => &self.ephemeral_x25519_public,
        };
        const ch = wire.encode_client_hello(out_buf, &wire.ClientHelloParams{
            .profile = self.profile,
            .random = self.client_random,
            .key_share = key_share,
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

    /// Returns the authenticated peer Ed25519 public key after `CertificateVerify` succeeds.
    pub fn peer_public_key(self: *const Client) ?[auth.key_bytes]u8 {
        if (self.state == .failed) return null;
        if (!self.peer_key_verified) return null;
        assert(self.peer_cert_parsed);
        assert(self.state != .initial);
        return self.authenticated_peer_key;
    }

    /// Returns the authenticated peer's full `NodeId` (`TLS-8`, `.zakura_v3` mode only).
    pub fn peer_node_id(self: *const Client) ?[auth.key_bytes]u8 {
        if (self.state == .failed) return null;
        if (!self.peer_key_verified) return null;
        if (!self.has_peer_key_list) return null;
        assert(self.profile == .zakura_v3);
        assert(self.peer_key_list_val.count >= 2);
        return self.peer_key_list_val.id;
    }

    /// Returns proper earlier `NodeId`s the peer also proved, shortest first (`TLS-8`).
    pub fn peer_earlier_node_ids(self: *const Client) []const [auth.key_bytes]u8 {
        if (self.state == .failed or !self.peer_key_verified or !self.has_peer_key_list) {
            return &.{};
        }
        assert(self.peer_earlier_id_count <= auth.max_earlier_node_ids);
        assert(self.profile == .zakura_v3);
        return self.peer_earlier_ids_buf[0..self.peer_earlier_id_count];
    }

    /// Returns the authenticated peer's full `NodeKeyList` (`TLS-8`, `.zakura_v3` mode only).
    pub fn peer_key_list(self: *const Client) ?*const NodeKeyList {
        if (self.state == .failed) return null;
        if (!self.peer_key_verified) return null;
        if (!self.has_peer_key_list) return null;
        assert(self.profile == .zakura_v3);
        assert(self.peer_key_list_val.count >= 2);
        return &self.peer_key_list_val;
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

    /// Zeroizes all ephemeral secret material stored inside this `Client`.
    pub fn wipe_secrets(self: *Client) void {
        self.hybrid_kx.wipe();
        std.crypto.secureZero(u8, &self.ephemeral_x25519_secret);
        std.crypto.secureZero(u8, &self.client_ed25519_seed);
        std.crypto.secureZero(u8, &self.ml_dsa_sign_randomness);
        self.key_schedule.wipe();
        const zero = [_]u8{0} ** 32;
        assert(std.mem.eql(u8, &self.ephemeral_x25519_secret, &zero));
        assert(std.mem.eql(u8, &self.ml_dsa_sign_randomness, &zero));
    }

    fn reset_fields(
        self: *Client,
        config: *const ClientConfig,
        entropy: *const ClientEntropy,
    ) void {
        self.profile = config.profile;
        self.state = .failed;
        self.transcript = keyschedule.Transcript.init();
        self.key_schedule = keyschedule.KeySchedule.init();
        self.expected_peer_target = switch (config.peer_auth) {
            .zakura_node_id => |id| id,
            .ed25519_public_key => |pk| pk,
        };
        @memset(&self.authenticated_peer_key, 0);
        @memset(&self.server_ml_dsa_key, 0);
        self.has_peer_key_list = false;
        self.peer_earlier_id_count = 0;
        self.peer_cert_parsed = false;
        self.peer_key_verified = false;
        self.has_client_identity = false;
        self.require_client_auth = config.require_client_auth;
        self.server_accepted_client_rpk = false;
        self.client_auth_requested = false;
        self.client_zakura_identity = null;
        @memset(&self.client_ed25519_seed, 0);
        @memset(&self.client_ed25519_public_key, 0);
        self.ml_dsa_sign_randomness = entropy.ml_dsa_sign_randomness;
        self.client_random = entropy.client_random;
        @memset(&self.hybrid_kx.mlkem_secret_key, 0);
        @memset(&self.hybrid_kx.x25519_secret_key, 0);
        @memset(&self.ephemeral_x25519_secret, 0);
        @memset(&self.ephemeral_x25519_public, 0);
        self.alpn_count = 0;
        self.negotiated_alpn_len = 0;
        self.local_tp_len = @intCast(config.local_transport_params.len);
        @memcpy(self.local_tp_buf[0..self.local_tp_len], config.local_transport_params);
        self.peer_tp_len = 0;
        self.cert_req_ctx_len = 0;
        self.pending_level = null;
        self.pending_len = 0;
        assert(self.local_tp_len == config.local_transport_params.len);
        assert(self.pending_len == 0);
    }

    fn init_identity_and_kx(
        self: *Client,
        config: *const ClientConfig,
        entropy: *const ClientEntropy,
    ) Error!void {
        switch (config.profile) {
            .zakura_v3 => {
                try self.hybrid_kx.init_in_place(
                    entropy.ephemeral_mlkem_seed,
                    entropy.ephemeral_x25519_seed,
                );
                self.client_zakura_identity = config.client_auth.zakura_identity;
                self.has_client_identity = true;
            },
            .ed25519_rpk => {
                const x_kp = X25519.KeyPair.generateDeterministic(
                    entropy.ephemeral_x25519_seed,
                ) catch return error.InvalidKeyShare;
                self.ephemeral_x25519_secret = x_kp.secret_key;
                self.ephemeral_x25519_public = x_kp.public_key;
                if (config.client_auth == .ed25519_seed) {
                    const seed = config.client_auth.ed25519_seed;
                    const pk = try auth.derive_ed25519_public_key(seed);
                    _ = try auth.validate_ed25519_prime_order(pk);
                    self.has_client_identity = true;
                    self.client_ed25519_seed = seed;
                    self.client_ed25519_public_key = pk;
                }
            },
        }
        assert(config.profile != .zakura_v3 or self.has_client_identity);
        assert(config.profile != .zakura_v3 or self.client_zakura_identity != null);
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
        const sh = try wire.decode_server_hello(body, self.profile.named_group());

        var shared_buf: [keyschedule.max_shared_secret_bytes]u8 = undefined;
        defer std.crypto.secureZero(u8, &shared_buf);
        const shared_len = try self.complete_key_exchange(sh.server_key_share, &shared_buf);

        self.transcript.update(raw_msg);
        const ch_sh_hash = self.transcript.current_hash();
        _ = try self.key_schedule.derive_handshake_secrets(shared_buf[0..shared_len], ch_sh_hash);
        self.state = .wait_encrypted_extensions;
        result.handshake_secrets_ready = true;
        assert(self.state == .wait_encrypted_extensions);
        assert(self.key_schedule.stage == .handshake_ready);
    }

    fn complete_key_exchange(
        self: *Client,
        server_key_share: []const u8,
        out_buf: *[keyschedule.max_shared_secret_bytes]u8,
    ) Error!u32 {
        switch (self.profile) {
            .zakura_v3 => {
                var shared = try self.hybrid_kx.complete(server_key_share);
                defer std.crypto.secureZero(u8, &shared);
                @memcpy(out_buf[0..hybrid.shared_secret_bytes], &shared);
                assert(hybrid.shared_secret_bytes == 64);
                return hybrid.shared_secret_bytes;
            },
            .ed25519_rpk => {
                if (server_key_share.len != wire.x25519_share_bytes) return error.InvalidKeyShare;
                defer std.crypto.secureZero(u8, &self.ephemeral_x25519_secret);
                var shared = X25519.scalarmult(
                    self.ephemeral_x25519_secret,
                    server_key_share[0..wire.x25519_share_bytes].*,
                ) catch return error.InvalidKeyShare;
                defer std.crypto.secureZero(u8, &shared);
                @memcpy(out_buf[0..wire.x25519_share_bytes], &shared);
                assert(wire.x25519_share_bytes == 32);
                return wire.x25519_share_bytes;
            },
        }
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
            const cr = try wire.decode_certificate_request(body, self.profile.signature_scheme());
            if (!cr.supports_required_scheme) return error.UnsupportedSignatureScheme;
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
        switch (self.profile) {
            .zakura_v3 => try self.verify_server_zakura_cert(spki),
            .ed25519_rpk => try self.verify_server_ed25519_cert(spki),
        }
        self.peer_cert_parsed = true;
        self.transcript.update(raw_msg);
        self.state = .wait_cert_verify;
        assert(self.state == .wait_cert_verify);
        assert(self.peer_cert_parsed);
    }

    fn verify_server_zakura_cert(self: *Client, spki: []const u8) Error!void {
        const cred = try auth.decode_zakura_credential_spki(spki);
        const ed_pk = cred.ed25519_key orelse return error.UnverifiableCredential;
        const ml_pk = cred.ml_dsa_65_key orelse return error.UnverifiableCredential;
        if (ml_pk.len != auth.ml_dsa_65_key_bytes) return error.InvalidKeyLength;
        _ = try auth.validate_ed25519_prime_order(ed_pk);
        if (!cred.proves_dialed_id(self.expected_peer_target, &auth.composite_key_tags)) {
            return error.PeerIdMismatch;
        }
        self.authenticated_peer_key = ed_pk;
        @memcpy(&self.server_ml_dsa_key, ml_pk);
        self.peer_key_list_val = cred.key_list;
        self.has_peer_key_list = true;
        self.peer_earlier_id_count = cred.earlier_node_ids(
            &auth.composite_key_tags,
            &self.peer_earlier_ids_buf,
        );
        assert(self.has_peer_key_list);
        assert(self.peer_earlier_id_count <= auth.max_earlier_node_ids);
    }

    fn verify_server_ed25519_cert(self: *Client, spki: []const u8) Error!void {
        const peer_pk = try auth.decode_ed25519_spki(spki);
        _ = try auth.validate_ed25519_prime_order(peer_pk);
        try auth.check_expected_peer_key(self.expected_peer_target, peer_pk);
        self.authenticated_peer_key = peer_pk;
        assert(std.mem.eql(u8, &self.authenticated_peer_key, &self.expected_peer_target));
        assert(!self.has_peer_key_list);
    }

    fn handle_server_cert_verify(
        self: *Client,
        msg_type: HandshakeType,
        raw_msg: []const u8,
        body: []const u8,
    ) Error!void {
        if (msg_type != .certificate_verify) return error.UnexpectedMessage;
        assert(self.peer_cert_parsed);
        const cv = try wire.decode_certificate_verify(body);
        if (cv.scheme != self.profile.signature_scheme()) {
            return error.UnsupportedSignatureScheme;
        }

        const hash_before = self.transcript.current_hash();
        const content = auth.build_cert_verify_input(.server, hash_before);
        switch (self.profile) {
            .zakura_v3 => {
                try auth.verify_composite(
                    self.authenticated_peer_key,
                    &self.server_ml_dsa_key,
                    &content,
                    cv.signature,
                );
            },
            .ed25519_rpk => {
                try auth.verify_ed25519_strict(
                    self.authenticated_peer_key,
                    &content,
                    cv.signature,
                );
            },
        }

        self.peer_key_verified = true;
        self.transcript.update(raw_msg);
        self.state = .wait_server_finished;
        assert(self.state == .wait_server_finished);
        assert(self.peer_key_verified);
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
            pos = try self.encode_client_auth_messages(out_buf);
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

    fn encode_client_auth_messages(self: *Client, out_buf: []u8) Error!u32 {
        assert(self.has_client_identity);
        const ctx = self.cert_req_ctx_buf[0..self.cert_req_ctx_len];
        var pos: u32 = 0;
        switch (self.profile) {
            .zakura_v3 => {
                const ident = self.client_zakura_identity orelse return error.MissingClientIdentity;
                const cert_msg = try wire.encode_certificate_rpk(out_buf[pos..], ctx, ident.spki());
                self.transcript.update(cert_msg);
                pos += @intCast(cert_msg.len);

                const cv_in = auth.build_cert_verify_input(.client, self.transcript.current_hash());
                defer std.crypto.secureZero(u8, &self.ml_dsa_sign_randomness);
                const sig = try auth.sign_composite(ident, &cv_in, self.ml_dsa_sign_randomness);
                const cv_msg = try wire.encode_certificate_verify(
                    out_buf[pos..],
                    auth.sig_scheme_zakura_composite,
                    &sig,
                );
                self.transcript.update(cv_msg);
                pos += @intCast(cv_msg.len);
            },
            .ed25519_rpk => {
                const spki = auth.encode_ed25519_spki(self.client_ed25519_public_key);
                const cert_msg = try wire.encode_certificate_rpk(out_buf[pos..], ctx, &spki);
                self.transcript.update(cert_msg);
                pos += @intCast(cert_msg.len);

                const cv_in = auth.build_cert_verify_input(.client, self.transcript.current_hash());
                defer std.crypto.secureZero(u8, &self.client_ed25519_seed);
                const sig = try auth.sign_ed25519_deterministic(self.client_ed25519_seed, &cv_in);
                const cv_msg = try wire.encode_certificate_verify(
                    out_buf[pos..],
                    auth.sig_scheme_ed25519,
                    &sig,
                );
                self.transcript.update(cv_msg);
                pos += @intCast(cv_msg.len);
            },
        }
        assert(pos <= out_buf.len);
        return pos;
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

fn validate_client_config(config: *const ClientConfig) Error!void {
    if (config.local_transport_params.len == 0) return error.InvalidTransportParameter;
    if (config.local_transport_params.len > wire.max_transport_params_bytes) {
        return error.OversizedTransportParams;
    }
    _ = try wire.decode_transport_params(config.local_transport_params, false);

    switch (config.profile) {
        .zakura_v3 => {
            if (config.peer_auth != .zakura_node_id) return error.InvalidProfileConfig;
            if (!config.require_client_auth) return error.InvalidProfileConfig;
            if (config.client_auth != .zakura_identity) return error.MissingClientIdentity;
        },
        .ed25519_rpk => {
            if (config.peer_auth != .ed25519_public_key) return error.InvalidProfileConfig;
            _ = try auth.validate_ed25519_prime_order(config.peer_auth.ed25519_public_key);
            if (config.client_auth == .zakura_identity) return error.InvalidProfileConfig;
            if (config.require_client_auth and config.client_auth == .none) {
                return error.MissingClientIdentity;
            }
        },
    }
    assert(config.local_transport_params.len > 0);
    assert(config.local_transport_params.len <= wire.max_transport_params_bytes);
}

const testing = std.testing;

test {
    testing.refAllDecls(keyschedule);
    testing.refAllDecls(auth);
    testing.refAllDecls(wire);
    testing.refAllDecls(hybrid);
}

// Synthetic in-memory TLS 1.3 over QUIC server helper used ONLY in unit tests.
const TestServerConfig = struct {
    profile: HandshakeProfile = .zakura_v3,
    server_ed25519_seed: [32]u8,
    server_zakura_identity: ?*const ZakuraIdentity = null,
    custom_server_spki: ?[]const u8 = null,
    server_x25519_seed: [32]u8,
    server_mlkem_entropy: [32]u8 = [_]u8{0x51} ** 32,
    server_mldsa_randomness: [32]u8 = [_]u8{0x61} ** 32,
    server_random: [32]u8,
    alpn: []const u8 = default_alpn,
    request_client_auth: bool = true,
    cert_req_context: []const u8 = "",
    server_cert_type: u8 = wire.cert_type_raw_public_key,
    client_cert_type: ?u8 = wire.cert_type_raw_public_key,
    omit_transport_params: bool = false,
    corrupt_sig_offset: ?u32 = null,
    corrupt_finished: bool = false,
    corrupt_mlkem_ct: bool = false,
};

const TestServerFlights = struct {
    sh_buf: [2_048]u8 = undefined,
    sh_len: u32 = 0,
    hs_buf: [16_384]u8 = undefined,
    hs_len: u32 = 0,
    hs_secrets: TrafficSecrets = undefined,
    app_secrets: TrafficSecrets = undefined,
    exporter_master: [32]u8 = undefined,
    transcript_after_sf: keyschedule.Transcript = undefined,
};

fn build_synthetic_server_flights(
    client_hello: []const u8,
    cfg: *const TestServerConfig,
    out: *TestServerFlights,
) !void {
    const ch_share = try extract_ch_key_share(client_hello, cfg.profile.named_group());
    var shared_buf: [64]u8 = undefined;
    var shared_len: u32 = 0;
    var tr = keyschedule.Transcript.init();
    tr.update(client_hello);

    if (cfg.profile == .zakura_v3) {
        var encap: hybrid.HybridEncapsulation = undefined;
        try hybrid.encapsulate_in_place(
            &encap,
            ch_share,
            cfg.server_mlkem_entropy,
            cfg.server_x25519_seed,
        );
        if (cfg.corrupt_mlkem_ct) encap.server_share[0] ^= 0x01;
        out.sh_len = encode_test_server_hello(
            &out.sh_buf,
            cfg.server_random,
            wire.named_group_x25519_mlkem1024,
            &encap.server_share,
        );
        @memcpy(shared_buf[0..64], &encap.shared_secret);
        shared_len = 64;
    } else {
        const s_xkp = try X25519.KeyPair.generateDeterministic(cfg.server_x25519_seed);
        const ss = try X25519.scalarmult(s_xkp.secret_key, ch_share[0..32].*);
        out.sh_len = encode_test_server_hello(
            &out.sh_buf,
            cfg.server_random,
            wire.named_group_x25519,
            &s_xkp.public_key,
        );
        @memcpy(shared_buf[0..32], &ss);
        shared_len = 32;
    }
    tr.update(out.sh_buf[0..out.sh_len]);

    var ks_srv = keyschedule.KeySchedule.init();
    out.hs_secrets = try ks_srv.derive_handshake_secrets(
        shared_buf[0..shared_len],
        tr.current_hash(),
    );
    try finish_synthetic_server_hs_flight(cfg, out, &tr, &ks_srv);
}

fn finish_synthetic_server_hs_flight(
    cfg: *const TestServerConfig,
    out: *TestServerFlights,
    tr: *keyschedule.Transcript,
    ks_srv: *keyschedule.KeySchedule,
) !void {
    var pos: u32 = 0;
    const ee_len = try encode_test_ee(out.hs_buf[pos..], cfg);
    tr.update(out.hs_buf[pos .. pos + ee_len]);
    pos += ee_len;

    if (cfg.request_client_auth) {
        const cr_len = encode_test_cert_req(
            out.hs_buf[pos..],
            cfg.cert_req_context,
            cfg.profile.signature_scheme(),
        );
        tr.update(out.hs_buf[pos .. pos + cr_len]);
        pos += cr_len;
    }

    pos += try encode_test_server_cert_and_cv(cfg, out.hs_buf[pos..], tr);

    var vd = keyschedule.compute_verify_data(out.hs_secrets.server, tr.current_hash());
    if (cfg.corrupt_finished) vd[31] ^= 0x01;
    const fin_msg = try wire.encode_finished(out.hs_buf[pos..], vd);
    tr.update(fin_msg);
    pos += @intCast(fin_msg.len);

    out.hs_len = pos;
    out.app_secrets = try ks_srv.derive_application_secrets(tr.current_hash());
    out.exporter_master = ks_srv.exporter_master_secret;
    out.transcript_after_sf = tr.*;
}

fn encode_test_server_cert_and_cv(
    cfg: *const TestServerConfig,
    buf: []u8,
    tr: *keyschedule.Transcript,
) !u32 {
    var pos: u32 = 0;
    if (cfg.profile == .zakura_v3) {
        const ident = cfg.server_zakura_identity.?;
        const spki = cfg.custom_server_spki orelse ident.spki();
        const cert_msg = try wire.encode_certificate_rpk(buf[pos..], "", spki);
        tr.update(cert_msg);
        pos += @intCast(cert_msg.len);

        const cv_in = auth.build_cert_verify_input(.server, tr.current_hash());
        var sig = try auth.sign_composite(ident, &cv_in, cfg.server_mldsa_randomness);
        if (cfg.corrupt_sig_offset) |off| sig[off] ^= 0x80;
        const cv_msg = try wire.encode_certificate_verify(
            buf[pos..],
            auth.sig_scheme_zakura_composite,
            &sig,
        );
        tr.update(cv_msg);
        pos += @intCast(cv_msg.len);
    } else {
        const s_pk = try auth.derive_ed25519_public_key(cfg.server_ed25519_seed);
        const spki = auth.encode_ed25519_spki(s_pk);
        const cert_msg = try wire.encode_certificate_rpk(buf[pos..], "", &spki);
        tr.update(cert_msg);
        pos += @intCast(cert_msg.len);

        const cv_in = auth.build_cert_verify_input(.server, tr.current_hash());
        var sig = try auth.sign_ed25519_deterministic(cfg.server_ed25519_seed, &cv_in);
        if (cfg.corrupt_sig_offset) |off| sig[off] ^= 0x80;
        const cv_msg = try wire.encode_certificate_verify(
            buf[pos..],
            auth.sig_scheme_ed25519,
            &sig,
        );
        tr.update(cv_msg);
        pos += @intCast(cv_msg.len);
    }
    return pos;
}

fn extract_ch_key_share(ch: []const u8, expected_group: u16) ![]const u8 {
    var pos: u32 = 4 + 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2;
    while (pos + 4 <= ch.len) {
        const ext_type = std.mem.readInt(u16, ch[pos..][0..2], .big);
        const ext_len = std.mem.readInt(u16, ch[pos + 2 ..][0..2], .big);
        pos += 4;
        if (ext_type == wire.ext_key_share) {
            const grp = std.mem.readInt(u16, ch[pos + 2 ..][0..2], .big);
            try testing.expectEqual(expected_group, grp);
            const share_len = std.mem.readInt(u16, ch[pos + 4 ..][0..2], .big);
            return ch[pos + 6 .. pos + 6 + share_len];
        }
        pos += ext_len;
    }
    return error.MissingExtension;
}

fn encode_test_server_hello(
    out: []u8,
    random: [32]u8,
    group: u16,
    share: []const u8,
) u32 {
    const ks_ext_data_len: u16 = @intCast(4 + share.len);
    const exts_len: u16 = (4 + 2) + (4 + ks_ext_data_len);
    const body_len: u32 = 2 + 32 + 1 + 2 + 1 + 2 + exts_len;
    out[0] = @intFromEnum(HandshakeType.server_hello);
    out[1] = @truncate(body_len >> 16);
    out[2] = @truncate(body_len >> 8);
    out[3] = @truncate(body_len);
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
    std.mem.writeInt(u16, out[p..][0..2], exts_len, .big);
    p += 2;
    std.mem.writeInt(u16, out[p..][0..2], wire.ext_supported_versions, .big);
    std.mem.writeInt(u16, out[p + 2 ..][0..2], 2, .big);
    std.mem.writeInt(u16, out[p + 4 ..][0..2], wire.protocol_version_tls13, .big);
    p += 6;
    std.mem.writeInt(u16, out[p..][0..2], wire.ext_key_share, .big);
    std.mem.writeInt(u16, out[p + 2 ..][0..2], ks_ext_data_len, .big);
    std.mem.writeInt(u16, out[p + 4 ..][0..2], group, .big);
    std.mem.writeInt(u16, out[p + 6 ..][0..2], @intCast(share.len), .big);
    @memcpy(out[p + 8 .. p + 8 + share.len], share);
    p += 8 + @as(u32, @intCast(share.len));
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

fn encode_test_cert_req(out: []u8, context: []const u8, scheme: u16) u32 {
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
    std.mem.writeInt(u16, out[p + 6 ..][0..2], scheme, .big);
    p += 8;
    const body_len: u32 = p - 4;
    out[0] = @intFromEnum(HandshakeType.certificate_request);
    out[1] = 0;
    out[2] = @truncate(body_len >> 8);
    out[3] = @truncate(body_len);
    return p;
}

fn verify_synthetic_zakura_client_flight2(
    flight2: []const u8,
    flights: *const TestServerFlights,
    expected_client_id: [32]u8,
    expected_ctx: []const u8,
) !void {
    var tr = flights.transcript_after_sf;
    var pos: u32 = 0;

    const c_hdr = try wire.decode_handshake_header(flight2[pos..]);
    try testing.expectEqual(HandshakeType.certificate, c_hdr.msg_type);
    const c_end = pos + 4 + c_hdr.body_len;
    const body = flight2[pos + 4 .. c_end];
    try testing.expectEqual(@as(u8, @intCast(expected_ctx.len)), body[0]);
    try testing.expectEqualSlices(u8, expected_ctx, body[1 .. 1 + expected_ctx.len]);
    const list_off: u32 = 1 + @as(u32, @intCast(expected_ctx.len));
    const spki_len: u32 = (@as(u32, body[list_off + 3]) << 16) |
        (@as(u32, body[list_off + 4]) << 8) | body[list_off + 5];
    const spki = body[list_off + 6 .. list_off + 6 + spki_len];
    const cred = try auth.decode_zakura_credential_spki(spki);
    try testing.expectEqualSlices(u8, &expected_client_id, &cred.key_list.id);
    tr.update(flight2[pos..c_end]);
    pos = c_end;

    const cv_hdr = try wire.decode_handshake_header(flight2[pos..]);
    try testing.expectEqual(HandshakeType.certificate_verify, cv_hdr.msg_type);
    const cv_end = pos + 4 + cv_hdr.body_len;
    const cv = try wire.decode_certificate_verify(flight2[pos + 4 .. cv_end]);
    try testing.expectEqual(auth.sig_scheme_zakura_composite, cv.scheme);
    const cv_in = auth.build_cert_verify_input(.client, tr.current_hash());
    try auth.verify_composite(
        cred.ed25519_key.?,
        cred.ml_dsa_65_key.?[0..auth.ml_dsa_65_key_bytes],
        &cv_in,
        cv.signature,
    );
    tr.update(flight2[pos..cv_end]);
    pos = cv_end;

    const f_hdr = try wire.decode_handshake_header(flight2[pos..]);
    try testing.expectEqual(HandshakeType.finished, f_hdr.msg_type);
    const f_end = pos + 4 + f_hdr.body_len;
    try testing.expectEqual(@as(usize, f_end), flight2.len);
    const client_vd = try wire.decode_finished(flight2[pos + 4 .. f_end]);
    try keyschedule.verify_finished(flights.hs_secrets.client, tr.current_hash(), client_vd);
}

fn verify_synthetic_rpk_client_flight2(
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

fn encode_test_extended_spki(
    ident: *const ZakuraIdentity,
    extra_tag: u16,
    extra_fpr: [32]u8,
    out_spki: []u8,
) ![]const u8 {
    var cred: [auth.default_credential_bytes + 4 + 32]u8 = undefined;
    const base = try auth.encode_default_zakura_credential(
        ident.ed25519_public_key,
        &ident.mldsa_keypair.public_key,
        cred[0..auth.default_credential_bytes],
    );
    cred[0] = 3;
    var off: u32 = @intCast(base.len);
    std.mem.writeInt(u16, cred[off..][0..2], extra_tag, .little);
    std.mem.writeInt(u16, cred[off + 2 ..][0..2], auth.fingerprint_only_flag | 32, .little);
    off += 4;
    @memcpy(cred[off .. off + 32], &extra_fpr);
    off += 32;
    return try auth.encode_zakura_credential_spki(cred[0..off], out_spki);
}

test "full zakura_v3 p2p-v2/5 hybrid X25519MLKEM1024 + composite mTLS handshake" {
    var srv_id: ZakuraIdentity = undefined;
    try srv_id.init_in_place([_]u8{0x21} ** 32);
    defer srv_id.wipe();
    var cli_id: ZakuraIdentity = undefined;
    try cli_id.init_in_place([_]u8{0x22} ** 32);
    defer cli_id.wipe();

    var tp_buf: [256]u8 = undefined;
    const tp = try TransportParams.zakura_client_default(&.{ 1, 2, 3, 4 });
    const tp_wire = try wire.encode_transport_params(&tp, &tp_buf);

    const entropy = ClientEntropy{
        .client_random = [_]u8{0x10} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x20} ** 32,
        .ephemeral_mlkem_seed = [_]u8{0x30} ** 64,
        .ml_dsa_sign_randomness = [_]u8{0x40} ** 32,
    };
    var client: Client = undefined;
    try client.init_in_place(&ClientConfig{
        .profile = .zakura_v3,
        .peer_auth = .{ .zakura_node_id = srv_id.node_id },
        .client_auth = .{ .zakura_identity = &cli_id },
        .require_client_auth = true,
        .local_transport_params = tp_wire,
    }, &entropy);

    var out1: [min_flight1_buf_bytes]u8 = undefined;
    const ch = try client.start_handshake(&out1);
    try testing.expectEqual(EncryptionLevel.initial, ch.level);

    var flights: TestServerFlights = undefined;
    try build_synthetic_server_flights(ch.data, &TestServerConfig{
        .profile = .zakura_v3,
        .server_ed25519_seed = [_]u8{0x21} ** 32,
        .server_zakura_identity = &srv_id,
        .server_x25519_seed = [_]u8{0x31} ** 32,
        .server_random = [_]u8{0x41} ** 32,
    }, &flights);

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
    try testing.expectEqualSlices(u8, &srv_id.node_id, &client.peer_node_id().?);
    try testing.expectEqualSlices(u8, &srv_id.ed25519_public_key, &client.peer_public_key().?);
    try testing.expectEqual(@as(usize, 0), client.peer_earlier_node_ids().len);
    const app_sec = client.application_secrets().?;
    try testing.expectEqualSlices(u8, &flights.app_secrets.client, &app_sec.client);
    try testing.expectEqualSlices(u8, &flights.app_secrets.server, &app_sec.server);
    try verify_synthetic_zakura_client_flight2(s2.write.?.data, &flights, cli_id.node_id, "");

    // Exporter shared_id and RFC 9001 key update agree; ephemeral & sign randomness wiped.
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
    try testing.expectEqualSlices(u8, &([_]u8{0} ** 32), &client.ml_dsa_sign_randomness);
    try testing.expectEqualSlices(u8, &([_]u8{0} ** 32), client.hybrid_kx.mlkem_secret_key[0..32]);
}

test "zakura_v3 TLS-7 prefix proof, TLS-8 remote_earlier_ids, and 1-byte fragmentation" {
    var srv_id: ZakuraIdentity = undefined;
    try srv_id.init_in_place([_]u8{0x55} ** 32);
    defer srv_id.wipe();
    var cli_id: ZakuraIdentity = undefined;
    try cli_id.init_in_place([_]u8{0x66} ** 32);
    defer cli_id.wipe();

    // Server upgraded its credential with a 3rd key (tag 4); client still dials earlier 2-key ID.
    var ext_spki_buf: [auth.max_credential_spki_bytes]u8 = undefined;
    const ext_spki = try encode_test_extended_spki(&srv_id, 4, [_]u8{0xee} ** 32, &ext_spki_buf);
    const ext_parsed = try auth.decode_zakura_credential_spki(ext_spki);

    var tp_buf: [256]u8 = undefined;
    const tp_wire = try wire.encode_transport_params(
        &try TransportParams.zakura_client_default(&.{ 9, 8, 7, 6 }),
        &tp_buf,
    );
    const entropy = ClientEntropy{
        .client_random = [_]u8{0x77} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x88} ** 32,
        .ephemeral_mlkem_seed = [_]u8{0x99} ** 64,
        .ml_dsa_sign_randomness = [_]u8{0xaa} ** 32,
    };
    var client: Client = undefined;
    try client.init_in_place(&ClientConfig{
        .profile = .zakura_v3,
        .peer_auth = .{ .zakura_node_id = srv_id.node_id },
        .client_auth = .{ .zakura_identity = &cli_id },
        .require_client_auth = true,
        .local_transport_params = tp_wire,
    }, &entropy);

    var out1: [min_flight1_buf_bytes]u8 = undefined;
    const ch = try client.start_handshake(&out1);
    var flights: TestServerFlights = undefined;
    try build_synthetic_server_flights(ch.data, &TestServerConfig{
        .profile = .zakura_v3,
        .server_ed25519_seed = [_]u8{0x55} ** 32,
        .server_zakura_identity = &srv_id,
        .custom_server_spki = ext_spki,
        .server_x25519_seed = [_]u8{0xab} ** 32,
        .server_random = [_]u8{0xbc} ** 32,
        .cert_req_context = "ctx-zakura-v3",
    }, &flights);

    // Feed ServerHello and Handshake flight in chunks including 1-byte boundaries.
    var out2: [min_flight2_buf_bytes]u8 = undefined;
    const s1a = try client.feed_crypto(.initial, flights.sh_buf[0..1], &out2);
    try testing.expect(!s1a.handshake_secrets_ready);
    const s1b = try client.feed_crypto(.initial, flights.sh_buf[1..flights.sh_len], &out2);
    try testing.expect(s1b.handshake_secrets_ready);

    var completed = false;
    var flight2_len: u32 = 0;
    var off: u32 = 0;
    while (off < flights.hs_len) {
        const step_len: u32 = @min(197, flights.hs_len - off);
        const step = try client.feed_crypto(
            .handshake,
            flights.hs_buf[off .. off + step_len],
            &out2,
        );
        off += step_len;
        if (step.handshake_complete) {
            completed = true;
            flight2_len = @intCast(step.write.?.data.len);
        }
    }
    try testing.expect(completed);
    try testing.expectEqualSlices(u8, &ext_parsed.key_list.id, &client.peer_node_id().?);
    const earlier = client.peer_earlier_node_ids();
    try testing.expectEqual(@as(usize, 1), earlier.len);
    try testing.expectEqualSlices(u8, &srv_id.node_id, &earlier[0]);
    try verify_synthetic_zakura_client_flight2(
        out2[0..flight2_len],
        &flights,
        cli_id.node_id,
        "ctx-zakura-v3",
    );
}

fn expect_zakura_handshake_err(
    dialed_id: [32]u8,
    cli_id: *const ZakuraIdentity,
    srv_cfg: *const TestServerConfig,
    expected: Error,
) !void {
    var tp_buf: [256]u8 = undefined;
    const tp_wire = try wire.encode_transport_params(
        &try TransportParams.zakura_client_default(&.{ 1, 2 }),
        &tp_buf,
    );
    const entropy = ClientEntropy{
        .client_random = [_]u8{0x01} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x02} ** 32,
        .ephemeral_mlkem_seed = [_]u8{0x03} ** 64,
        .ml_dsa_sign_randomness = [_]u8{0x04} ** 32,
    };
    var client: Client = undefined;
    try client.init_in_place(&ClientConfig{
        .profile = .zakura_v3,
        .peer_auth = .{ .zakura_node_id = dialed_id },
        .client_auth = .{ .zakura_identity = cli_id },
        .require_client_auth = true,
        .local_transport_params = tp_wire,
    }, &entropy);
    var out1: [min_flight1_buf_bytes]u8 = undefined;
    var out2: [min_flight2_buf_bytes]u8 = undefined;
    const ch = try client.start_handshake(&out1);
    var flights: TestServerFlights = undefined;
    try build_synthetic_server_flights(ch.data, srv_cfg, &flights);
    _ = try client.feed_crypto(.initial, flights.sh_buf[0..flights.sh_len], &out2);
    try testing.expectError(
        expected,
        client.feed_crypto(.handshake, flights.hs_buf[0..flights.hs_len], &out2),
    );
    try testing.expectEqual(ClientState.failed, client.state);
    try testing.expect(client.peer_node_id() == null);
    try testing.expectError(error.HandshakeFailed, client.feed_crypto(.handshake, &.{0}, &out2));
}

test "zakura_v3 negative TLS-4, TLS-5, TLS-7, ML-KEM implicit reject, and profile attacks" {
    var srv_id: ZakuraIdentity = undefined;
    try srv_id.init_in_place([_]u8{0x12} ** 32);
    defer srv_id.wipe();
    var other_id: ZakuraIdentity = undefined;
    try other_id.init_in_place([_]u8{0x13} ** 32);
    defer other_id.wipe();
    var cli_id: ZakuraIdentity = undefined;
    try cli_id.init_in_place([_]u8{0x14} ** 32);
    defer cli_id.wipe();

    const base_srv = TestServerConfig{
        .profile = .zakura_v3,
        .server_ed25519_seed = [_]u8{0x12} ** 32,
        .server_zakura_identity = &srv_id,
        .server_x25519_seed = [_]u8{0x15} ** 32,
        .server_random = [_]u8{0x16} ** 32,
    };

    // 1. Dialing wrong NodeId fails TLS-7 check.
    try expect_zakura_handshake_err(other_id.node_id, &cli_id, &base_srv, error.PeerIdMismatch);
    // 2. Dialing 1-key prefix (omitting ML-DSA-65 tag 3) fails TLS-7 check.
    const ed_only_list = try NodeKeyList.from_entries(&.{
        .{ .tag = auth.ed25519_key_tag, .value = srv_id.ed25519_public_key },
    });
    try expect_zakura_handshake_err(ed_only_list.id, &cli_id, &base_srv, error.PeerIdMismatch);

    // 3. Flipped bit in Ed25519 half (byte 0) OR ML-DSA-65 half (byte 100) fails InvalidSignature.
    var bad_ed = base_srv;
    bad_ed.corrupt_sig_offset = 0;
    try expect_zakura_handshake_err(srv_id.node_id, &cli_id, &bad_ed, error.InvalidSignature);
    var bad_ml = base_srv;
    bad_ml.corrupt_sig_offset = 100;
    try expect_zakura_handshake_err(srv_id.node_id, &cli_id, &bad_ml, error.InvalidSignature);

    // 4. Tampered ML-KEM ciphertext triggers implicit reject and mismatched Finished MAC.
    var bad_ct = base_srv;
    bad_ct.corrupt_mlkem_ct = true;
    try expect_zakura_handshake_err(srv_id.node_id, &cli_id, &bad_ct, error.InvalidVerifyData);

    // 5. Bare Ed25519 SPKI -> InvalidSpki; Ed25519-only credential -> UnverifiableCredential.
    const bare_spki = auth.encode_ed25519_spki(srv_id.ed25519_public_key);
    var bare_srv = base_srv;
    bare_srv.custom_server_spki = &bare_spki;
    try expect_zakura_handshake_err(srv_id.node_id, &cli_id, &bare_srv, error.InvalidSpki);

    var one_cred: [1 + 4 + 32]u8 = undefined;
    one_cred[0] = 1;
    std.mem.writeInt(u16, one_cred[1..3], auth.ed25519_key_tag, .little);
    std.mem.writeInt(u16, one_cred[3..5], 32, .little);
    @memcpy(one_cred[5..37], &srv_id.ed25519_public_key);
    var one_spki_buf: [128]u8 = undefined;
    var one_srv = base_srv;
    one_srv.custom_server_spki = try auth.encode_zakura_credential_spki(&one_cred, &one_spki_buf);
    try expect_zakura_handshake_err(
        srv_id.node_id,
        &cli_id,
        &one_srv,
        error.UnverifiableCredential,
    );

    // 6. Server omitting CertificateRequest fails TLS-5 mandatory mutual auth.
    var no_cr = base_srv;
    no_cr.request_client_auth = false;
    try expect_zakura_handshake_err(
        srv_id.node_id,
        &cli_id,
        &no_cr,
        error.MissingCertificateRequest,
    );

    // 7. Fingerprint-only ML-DSA-65 entry and p2p-v2/4 tag-2 entry fail UnverifiableCredential.
    var fpr_cred: [1 + (4 + 32) + (4 + 32)]u8 = undefined;
    fpr_cred[0] = 2;
    std.mem.writeInt(u16, fpr_cred[1..3], auth.ed25519_key_tag, .little);
    std.mem.writeInt(u16, fpr_cred[3..5], 32, .little);
    @memcpy(fpr_cred[5..37], &srv_id.ed25519_public_key);
    std.mem.writeInt(u16, fpr_cred[37..39], auth.ml_dsa_65_key_tag, .little);
    std.mem.writeInt(u16, fpr_cred[39..41], auth.fingerprint_only_flag | 32, .little);
    @memcpy(
        fpr_cred[41..73],
        &auth.key_fingerprint(auth.ml_dsa_65_key_tag, &srv_id.mldsa_keypair.public_key),
    );
    var fpr_spki_buf: [160]u8 = undefined;
    var fpr_srv = base_srv;
    fpr_srv.custom_server_spki = try auth.encode_zakura_credential_spki(&fpr_cred, &fpr_spki_buf);
    try expect_zakura_handshake_err(
        srv_id.node_id,
        &cli_id,
        &fpr_srv,
        error.UnverifiableCredential,
    );
}

test "zakura_v3 init guards, no-SNI ClientHello, level boundaries, and wrong-group rejection" {
    var cli_id: ZakuraIdentity = undefined;
    try cli_id.init_in_place([_]u8{0x91} ** 32);
    defer cli_id.wipe();
    var tp_buf: [256]u8 = undefined;
    const tp_wire = try wire.encode_transport_params(
        &try TransportParams.zakura_client_default(&.{ 0xaa, 0xbb }),
        &tp_buf,
    );
    const entropy = ClientEntropy{
        .client_random = [_]u8{0x92} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x93} ** 32,
        .ephemeral_mlkem_seed = [_]u8{0x94} ** 64,
        .ml_dsa_sign_randomness = [_]u8{0x95} ** 32,
    };

    // Profile config guards: zakura_v3 mandates zakura_node_id, zakura_identity, and mTLS.
    var bad_c: Client = undefined;
    try testing.expectError(error.InvalidProfileConfig, bad_c.init_in_place(&ClientConfig{
        .profile = .zakura_v3,
        .peer_auth = .{ .ed25519_public_key = cli_id.ed25519_public_key },
        .client_auth = .{ .zakura_identity = &cli_id },
        .require_client_auth = true,
        .local_transport_params = tp_wire,
    }, &entropy));
    try testing.expectError(error.MissingClientIdentity, bad_c.init_in_place(&ClientConfig{
        .profile = .zakura_v3,
        .peer_auth = .{ .zakura_node_id = cli_id.node_id },
        .client_auth = .none,
        .require_client_auth = true,
        .local_transport_params = tp_wire,
    }, &entropy));
    try testing.expectError(error.InvalidProfileConfig, bad_c.init_in_place(&ClientConfig{
        .profile = .zakura_v3,
        .peer_auth = .{ .zakura_node_id = cli_id.node_id },
        .client_auth = .{ .zakura_identity = &cli_id },
        .require_client_auth = false,
        .local_transport_params = tp_wire,
    }, &entropy));

    // ClientHello has empty session_id, omits SNI (TLS-6), and rejects plain X25519 ServerHello.
    var client: Client = undefined;
    try client.init_in_place(&ClientConfig{
        .profile = .zakura_v3,
        .peer_auth = .{ .zakura_node_id = cli_id.node_id },
        .client_auth = .{ .zakura_identity = &cli_id },
        .require_client_auth = true,
        .local_transport_params = tp_wire,
    }, &entropy);
    var out1: [min_flight1_buf_bytes]u8 = undefined;
    var out2: [min_flight2_buf_bytes]u8 = undefined;
    const ch = try client.start_handshake(&out1);
    try testing.expectEqual(@as(u8, 0), ch.data[4 + 2 + 32]);
    var pos: u32 = 4 + 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2;
    while (pos + 4 <= ch.data.len) {
        const ext_type = std.mem.readInt(u16, ch.data[pos..][0..2], .big);
        const ext_len = std.mem.readInt(u16, ch.data[pos + 2 ..][0..2], .big);
        try testing.expect(ext_type != wire.ext_server_name);
        pos += 4 + ext_len;
    }
    try testing.expectEqual(@as(usize, pos), ch.data.len);

    var sh_plain: [256]u8 = undefined;
    const sh_plain_len = encode_test_server_hello(
        &sh_plain,
        [_]u8{0x55} ** 32,
        wire.named_group_x25519,
        &([_]u8{0x42} ** 32),
    );
    try testing.expectError(
        error.InvalidKeyShare,
        client.feed_crypto(.initial, sh_plain[0..sh_plain_len], &out2),
    );
    try testing.expectEqual(ClientState.failed, client.state);
}

test "classical ed25519_rpk handshake, post-handshake NST, KeyUpdate, and level guards" {
    const srv_seed = [_]u8{0x31} ** 32;
    const cli_seed = [_]u8{0x32} ** 32;
    const srv_pk = try auth.derive_ed25519_public_key(srv_seed);
    const cli_pk = try auth.derive_ed25519_public_key(cli_seed);
    var tp_buf: [256]u8 = undefined;
    const tp_wire = try wire.encode_transport_params(
        &try TransportParams.zakura_client_default(&.{ 5, 6 }),
        &tp_buf,
    );
    const entropy = ClientEntropy{
        .client_random = [_]u8{0x41} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x42} ** 32,
    };
    var client: Client = undefined;
    try client.init_in_place(&ClientConfig{
        .profile = .ed25519_rpk,
        .peer_auth = .{ .ed25519_public_key = srv_pk },
        .client_auth = .{ .ed25519_seed = cli_seed },
        .require_client_auth = true,
        .local_transport_params = tp_wire,
    }, &entropy);

    var out1: [min_flight1_buf_bytes]u8 = undefined;
    var out2: [min_flight2_buf_bytes]u8 = undefined;
    const ch = try client.start_handshake(&out1);
    var flights: TestServerFlights = undefined;
    try build_synthetic_server_flights(ch.data, &TestServerConfig{
        .profile = .ed25519_rpk,
        .server_ed25519_seed = srv_seed,
        .server_x25519_seed = [_]u8{0x43} ** 32,
        .server_random = [_]u8{0x44} ** 32,
        .request_client_auth = true,
        .cert_req_context = "rpk-ctx",
    }, &flights);
    _ = try client.feed_crypto(.initial, flights.sh_buf[0..flights.sh_len], &out2);
    const s2 = try client.feed_crypto(.handshake, flights.hs_buf[0..flights.hs_len], &out2);
    try testing.expect(s2.handshake_complete);
    try testing.expectEqualSlices(u8, &srv_pk, &client.peer_public_key().?);
    try verify_synthetic_rpk_client_flight2(s2.write.?.data, &flights, cli_pk, "rpk-ctx");

    // Post-handshake NewSessionTicket ignored; TLS KeyUpdate forbidden in QUIC (RFC 9001 §6).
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

test "seeded property single-bit corruption sweep across zakura_v3 hybrid flights (zero panics)" {
    var srv_id: ZakuraIdentity = undefined;
    try srv_id.init_in_place([_]u8{0x71} ** 32);
    defer srv_id.wipe();
    var cli_id: ZakuraIdentity = undefined;
    try cli_id.init_in_place([_]u8{0x72} ** 32);
    defer cli_id.wipe();

    var tp_buf: [256]u8 = undefined;
    const tp_wire = try wire.encode_transport_params(
        &try TransportParams.zakura_client_default(&.{ 7, 8 }),
        &tp_buf,
    );
    const entropy = ClientEntropy{
        .client_random = [_]u8{0x81} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x82} ** 32,
        .ephemeral_mlkem_seed = [_]u8{0x83} ** 64,
        .ml_dsa_sign_randomness = [_]u8{0x84} ** 32,
    };
    const cli_cfg = ClientConfig{
        .profile = .zakura_v3,
        .peer_auth = .{ .zakura_node_id = srv_id.node_id },
        .client_auth = .{ .zakura_identity = &cli_id },
        .require_client_auth = true,
        .local_transport_params = tp_wire,
    };
    var base: Client = undefined;
    try base.init_in_place(&cli_cfg, &entropy);
    var out1: [min_flight1_buf_bytes]u8 = undefined;
    var out2: [min_flight2_buf_bytes]u8 = undefined;
    const ch = try base.start_handshake(&out1);
    var flights: TestServerFlights = undefined;
    try build_synthetic_server_flights(ch.data, &TestServerConfig{
        .profile = .zakura_v3,
        .server_ed25519_seed = [_]u8{0x71} ** 32,
        .server_zakura_identity = &srv_id,
        .server_x25519_seed = [_]u8{0x85} ** 32,
        .server_random = [_]u8{0x86} ** 32,
    }, &flights);

    var prng = std.Random.DefaultPrng.init(0x7a6b_7174_6c73_0005);
    const rand = prng.random();
    for (0..48) |iter| {
        var c: Client = undefined;
        try c.init_in_place(&cli_cfg, &entropy);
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
