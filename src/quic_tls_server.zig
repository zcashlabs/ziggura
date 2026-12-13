//! Deterministic, bounded server-side TLS 1.3 over QUIC responder for Zakura `p2p-v2/5`.
//!
//! Complements `quic_tls.Client` for native QUIC transport (`zakura-quic` v3.0.0) with zero
//! heap allocation, zero sockets or I/O, zero OS entropy, explicit secret scrubbing, and
//! fail-closed validation. Operates directly on in-order QUIC `CRYPTO` stream bytes separated
//! by `EncryptionLevel` (no TCP TLS record layer) and returns explicit split writes for
//! `.initial` (`ServerHello`) and `.handshake` (`EncryptedExtensions || [CertificateRequest]
//! || Certificate || CertificateVerify || Finished`).
//!
//! Supported wire profiles:
//! - `.zakura_v3` (default, stock `zakura-quic` v3.0.0 `p2p-v2/5`):
//!   - TLS 1.3 (`0x0304`) only; selects `TLS_AES_128_GCM_SHA256` (`0x1301`).
//!   - Hybrid key exchange `X25519MLKEM1024` (`0xFE24`, 1,600-byte shares, 64-byte secret,
//!     `TLS-9`), composing native FIPS 203 `mlkem.zig` + `std.crypto.dh.X25519`.
//!   - RFC 7250 raw public keys in both directions (`server_certificate_type = 2`,
//!     `client_certificate_type = 2`, mandatory mutual auth `TLS-5`) carrying canonical Zakura
//!     `NodeCredential` DER SPKI (`TLS-3`).
//!   - Composite `Ed25519+ML-DSA-65` (`0xFE65`, 3,373-byte signatures, `TLS-4`) via `mldsa.zig`.
//!   - Authentic mutual auth: accepts any client proving ownership of a valid `NodeCredential`
//!     holding full Ed25519 + ML-DSA-65 keys, or enforces an optional explicit `PeerPin`
//!     using `TLS-7` prefix proofs, while reporting `peer_node_id()`, `peer_earlier_node_ids()`,
//!     `peer_key_list()`, and `peer_public_key()` (`TLS-8`).
//!   - Server-preferred ALPN (`WIRE-2`), mandatory QUIC transport parameters (`0x0039`, up to
//!     1,024 bytes), no 0-RTT/resumption or session tickets (`TLS-10`), no TLS `KeyUpdate`.
//! - `.ed25519_rpk` (classical RFC 7250 RPK mode): `X25519` (`0x001D`) + strict `ID-6`
//!   Ed25519 (`0x0807`), with optional or mandatory mutual auth.
//!
//! Provenance & licenses:
//! - RFC 8446 (TLS 1.3), RFC 9001 (QUIC-TLS), RFC 7250 (RPK), RFC 8410 (Ed25519 SPKI),
//!   published under IETF Trust Legal Provisions / Simplified BSD License.
//! - Zakura profile rules (`ID-1..ID-13`, `TLS-1..TLS-11`, `WIRE-1..WIRE-14`) from
//!   `zakura-quic` v3.0.0 (MIT OR Apache-2.0) and `rustls` 0.23.45 (Apache-2.0 OR ISC OR MIT).

const std = @import("std");
const assert = std.debug.assert;
const X25519 = std.crypto.dh.X25519;

pub const keyschedule = @import("quic_tls_keyschedule.zig");
pub const auth = @import("quic_tls_auth.zig");
pub const wire = @import("quic_tls_wire.zig");
pub const hybrid = @import("quic_tls_hybrid.zig");
pub const server_wire = @import("quic_tls_server_wire.zig");

pub const EncryptionLevel = keyschedule.EncryptionLevel;
pub const TrafficSecrets = keyschedule.TrafficSecrets;
pub const TransportParams = wire.TransportParams;
pub const HandshakeType = wire.HandshakeType;
pub const HandshakeProfile = wire.HandshakeProfile;
pub const ZakuraIdentity = auth.ZakuraIdentity;
pub const NodeKeyList = auth.NodeKeyList;

/// Current Zakura native P2P v2 ALPN protocol (matching `quic_tls.default_alpn`).
pub const default_alpn = "p2p-v2/5";

/// Recommended caller output buffer size for server split flights (`.initial` + `.handshake`).
pub const min_server_flight_buf_bytes: u32 = 10_240;
pub const max_messages_per_feed: u8 = 8;

comptime {
    assert(@intFromEnum(EncryptionLevel.initial) == 0);
    assert(@intFromEnum(EncryptionLevel.handshake) == 1);
    assert(@intFromEnum(EncryptionLevel.application) == 2);
    assert(wire.max_handshake_message_bytes == 16 * 1024);
    // Worst-case zakura_v3 split server flights:
    // SH (1,658) + EE (1,115) + CR (79) + Cert (2,039) + CV (3,381) + Fin (36) = 8,308 bytes.
    assert(1_658 + 1_115 + 79 + 2_039 + 3_381 + 36 <= min_server_flight_buf_bytes);
}

/// Unified explicit error set for server-side TLS 1.3 over QUIC handshake processing.
pub const Error = keyschedule.KeyScheduleError ||
    auth.AuthError ||
    server_wire.ServerWireError ||
    hybrid.HybridError ||
    error{
        AlpnMismatch,
        CrossLevelFragmentation,
        DuplicateAlpn,
        HandshakeFailed,
        InvalidProfileConfig,
        InvalidState,
        KeyUpdateForbiddenInQuic,
        PeerIdMismatch,
        TooManyMessagesInFlight,
        UnexpectedEncryptionLevel,
        UnexpectedMessage,
        UnverifiableCredential,
    };

/// Server-side identity credentials presented in `Certificate` and `CertificateVerify`.
pub const ServerAuth = union(enum) {
    /// Pre-derived endpoint Zakura identity (`ZakuraIdentity.init_in_place` once at startup).
    zakura_identity: *const ZakuraIdentity,
    /// Classical Ed25519 seed (permitted only for `.ed25519_rpk`).
    ed25519_seed: [auth.key_bytes]u8,
};

/// Optional explicit peer pin enforced during client authentication (`TLS-5`, `TLS-7`).
pub const PeerPin = union(enum) {
    /// Accept any peer that proves ownership of a valid credential (`TLS-5`, `TLS-8`).
    any,
    /// Require the client's `NodeCredential` to prove this 32-byte `NodeId` (`TLS-7`).
    zakura_node_id: [auth.key_bytes]u8,
    /// Require an exact 32-byte Ed25519 client public key (`.ed25519_rpk` only).
    ed25519_public_key: [auth.key_bytes]u8,
};

/// Explicit caller-supplied entropy for deterministic TLS 1.3 server handshakes (no OS RNG).
pub const ServerEntropy = struct {
    server_random: [32]u8,
    ephemeral_x25519_seed: [32]u8,
    ephemeral_mlkem_entropy: [hybrid.mlkem_entropy_bytes]u8 =
        [_]u8{0} ** hybrid.mlkem_entropy_bytes,
    ml_dsa_sign_randomness: [32]u8 = [_]u8{0} ** 32,
};

/// Explicit configuration for a server-side TLS 1.3 over QUIC responder.
pub const ServerConfig = struct {
    profile: HandshakeProfile = .zakura_v3,
    server_auth: ServerAuth,
    peer_pin: PeerPin = .any,
    require_client_auth: bool = true,
    alpn_protocols: []const []const u8 = &.{default_alpn},
    local_transport_params: []const u8,
    cert_request_context: []const u8 = "",
};

/// Handshake progression state of `Server`.
pub const ServerState = enum(u8) {
    wait_client_hello = 0,
    wait_client_cert = 1,
    wait_client_cert_verify = 2,
    wait_client_finished = 3,
    connected = 4,
    failed = 5,
};

/// One contiguous TLS handshake flight to emit in QUIC `CRYPTO` frames at `level`.
pub const CryptoWrite = struct {
    level: EncryptionLevel,
    data: []const u8,
};

/// Outcome of feeding contiguous QUIC `CRYPTO` bytes into `Server.feed_crypto`.
pub const StepResult = struct {
    consumed: u32 = 0,
    initial_write: ?CryptoWrite = null,
    handshake_write: ?CryptoWrite = null,
    handshake_secrets_ready: bool = false,
    application_secrets_ready: bool = false,
    handshake_complete: bool = false,
};

/// Bounded, zero-heap server-side TLS 1.3 over QUIC state machine.
pub const Server = struct {
    profile: HandshakeProfile = .zakura_v3,
    state: ServerState = .failed,
    transcript: keyschedule.Transcript = undefined,
    key_schedule: keyschedule.KeySchedule = undefined,
    server_finished_hash: [keyschedule.hash_bytes]u8 = [_]u8{0} ** keyschedule.hash_bytes,

    require_client_auth: bool = true,
    has_peer_pin: bool = false,
    expected_peer_pin: [auth.key_bytes]u8 = [_]u8{0} ** auth.key_bytes,
    authenticated_peer_key: [auth.key_bytes]u8 = [_]u8{0} ** auth.key_bytes,
    client_ml_dsa_key: [auth.ml_dsa_65_key_bytes]u8 = [_]u8{0} ** auth.ml_dsa_65_key_bytes,
    peer_key_list_val: NodeKeyList = undefined,
    has_peer_key_list: bool = false,
    peer_earlier_id_count: u8 = 0,
    peer_earlier_ids_buf: [auth.max_earlier_node_ids][auth.key_bytes]u8 = undefined,
    peer_cert_parsed: bool = false,
    peer_key_verified: bool = false,

    server_zakura_identity: ?*const ZakuraIdentity = null,
    server_ed25519_seed: [auth.key_bytes]u8 = [_]u8{0} ** auth.key_bytes,
    server_ed25519_public_key: [auth.key_bytes]u8 = [_]u8{0} ** auth.key_bytes,

    server_random: [32]u8 = [_]u8{0} ** 32,
    ephemeral_x25519_seed: [32]u8 = [_]u8{0} ** 32,
    ephemeral_mlkem_entropy: [hybrid.mlkem_entropy_bytes]u8 =
        [_]u8{0} ** hybrid.mlkem_entropy_bytes,
    ml_dsa_sign_randomness: [32]u8 = [_]u8{0} ** 32,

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
        self: *Server,
        config: *const ServerConfig,
        entropy: *const ServerEntropy,
    ) Error!void {
        try validate_server_config(config, entropy);
        self.reset_fields(config, entropy);
        try self.store_alpns(config.alpn_protocols);
        try self.init_server_identity(config);
        self.state = .wait_client_hello;
        assert(self.state == .wait_client_hello);
        assert(self.alpn_count >= 1);
    }

    /// Convenience value-returning wrapper around `init_in_place`.
    pub fn init(config: *const ServerConfig, entropy: *const ServerEntropy) Error!Server {
        var server: Server = undefined;
        try server.init_in_place(config, entropy);
        assert(server.state == .wait_client_hello);
        assert(server.local_tp_len > 0);
        return server;
    }

    /// Feeds in-order client QUIC `CRYPTO` bytes at `level`, emitting split server flights.
    pub fn feed_crypto(
        self: *Server,
        level: EncryptionLevel,
        bytes: []const u8,
        out_buf: []u8,
    ) Error!StepResult {
        if (self.state == .failed) return error.HandshakeFailed;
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

    /// Returns Handshake traffic secrets once `ClientHello` has been processed.
    pub fn handshake_secrets(self: *const Server) ?TrafficSecrets {
        if (self.state == .failed) return null;
        if (self.key_schedule.stage == .initial) return null;
        assert(self.key_schedule.stage != .initial);
        assert(self.state != .wait_client_hello);
        return self.key_schedule.handshake_traffic;
    }

    /// Returns 1-RTT Application traffic secrets once client authentication & Finished succeed.
    pub fn application_secrets(self: *const Server) ?TrafficSecrets {
        if (self.state != .connected) return null;
        assert(self.key_schedule.stage == .application_ready);
        assert(!self.require_client_auth or self.peer_key_verified);
        return self.key_schedule.application_traffic;
    }

    /// Returns the authenticated client Ed25519 public key after `CertificateVerify` succeeds.
    pub fn peer_public_key(self: *const Server) ?[auth.key_bytes]u8 {
        if (self.state == .failed) return null;
        if (!self.peer_key_verified) return null;
        assert(self.peer_cert_parsed);
        assert(self.state != .wait_client_hello);
        return self.authenticated_peer_key;
    }

    /// Returns the authenticated client's full `NodeId` (`TLS-8`, `.zakura_v3` mode only).
    pub fn peer_node_id(self: *const Server) ?[auth.key_bytes]u8 {
        if (self.state == .failed) return null;
        if (!self.peer_key_verified) return null;
        if (!self.has_peer_key_list) return null;
        assert(self.profile == .zakura_v3);
        assert(self.peer_key_list_val.count >= 2);
        return self.peer_key_list_val.id;
    }

    /// Returns proper earlier `NodeId`s the client also proved, shortest first (`TLS-8`).
    pub fn peer_earlier_node_ids(self: *const Server) []const [auth.key_bytes]u8 {
        if (self.state == .failed or !self.peer_key_verified or !self.has_peer_key_list) {
            return &.{};
        }
        assert(self.peer_earlier_id_count <= auth.max_earlier_node_ids);
        assert(self.profile == .zakura_v3);
        return self.peer_earlier_ids_buf[0..self.peer_earlier_id_count];
    }

    /// Returns the authenticated client's full `NodeKeyList` (`TLS-8`, `.zakura_v3` mode only).
    pub fn peer_key_list(self: *const Server) ?*const NodeKeyList {
        if (self.state == .failed) return null;
        if (!self.peer_key_verified) return null;
        if (!self.has_peer_key_list) return null;
        assert(self.profile == .zakura_v3);
        assert(self.peer_key_list_val.count >= 2);
        return &self.peer_key_list_val;
    }

    /// Returns the negotiated ALPN protocol after `ClientHello` has been processed.
    pub fn negotiated_alpn(self: *const Server) ?[]const u8 {
        if (self.state == .failed) return null;
        if (self.negotiated_alpn_len == 0) return null;
        assert(self.negotiated_alpn_len <= wire.max_alpn_bytes);
        assert(self.state != .wait_client_hello);
        return self.negotiated_alpn_buf[0..self.negotiated_alpn_len];
    }

    /// Returns the validated raw QUIC transport parameters received from the client.
    pub fn peer_transport_params(self: *const Server) ?[]const u8 {
        if (self.state == .failed) return null;
        if (self.peer_tp_len == 0) return null;
        assert(self.peer_tp_len <= wire.max_transport_params_bytes);
        assert(self.state != .wait_client_hello);
        return self.peer_tp_buf[0..self.peer_tp_len];
    }

    /// Returns whether the TLS 1.3 handshake completed and authenticated the peer.
    pub fn is_complete(self: *const Server) bool {
        if (self.state == .connected) {
            assert(self.key_schedule.stage == .application_ready);
            assert(!self.require_client_auth or self.peer_key_verified);
            return true;
        }
        return false;
    }

    /// Exports RFC 8446 Section 7.5 keying material after handshake completion.
    pub fn export_keying_material(
        self: *const Server,
        label: []const u8,
        context: []const u8,
        out: []u8,
    ) Error!void {
        if (self.state != .connected) return error.InvalidState;
        assert(self.key_schedule.stage == .application_ready);
        assert(!self.require_client_auth or self.peer_key_verified);
        try keyschedule.export_keying_material(
            self.key_schedule.exporter_master_secret,
            label,
            context,
            out,
        );
    }

    /// Rotates 1-RTT QUIC application traffic secrets (`"quic ku"`, RFC 9001 Section 6.1).
    pub fn update_application_secrets(self: *Server) Error!TrafficSecrets {
        if (self.state != .connected) return error.InvalidState;
        assert(self.key_schedule.stage == .application_ready);
        const rotated = try self.key_schedule.rotate_application_secrets();
        assert(rotated.client.len == keyschedule.secret_bytes);
        return rotated;
    }

    /// Zeroizes all ephemeral secret material stored inside this `Server`.
    pub fn wipe_secrets(self: *Server) void {
        std.crypto.secureZero(u8, &self.ephemeral_x25519_seed);
        std.crypto.secureZero(u8, &self.ephemeral_mlkem_entropy);
        std.crypto.secureZero(u8, &self.server_ed25519_seed);
        std.crypto.secureZero(u8, &self.ml_dsa_sign_randomness);
        std.crypto.secureZero(u8, &self.server_finished_hash);
        self.key_schedule.wipe();
        const zero = [_]u8{0} ** 32;
        assert(std.mem.eql(u8, &self.ephemeral_x25519_seed, &zero));
        assert(std.mem.eql(u8, &self.ml_dsa_sign_randomness, &zero));
    }

    fn reset_fields(
        self: *Server,
        config: *const ServerConfig,
        entropy: *const ServerEntropy,
    ) void {
        self.profile = config.profile;
        self.state = .failed;
        self.transcript = keyschedule.Transcript.init();
        self.key_schedule = keyschedule.KeySchedule.init();
        @memset(&self.server_finished_hash, 0);
        self.require_client_auth = config.require_client_auth;
        self.has_peer_pin = config.peer_pin != .any;
        self.expected_peer_pin = switch (config.peer_pin) {
            .any => [_]u8{0} ** auth.key_bytes,
            .zakura_node_id => |id| id,
            .ed25519_public_key => |pk| pk,
        };
        @memset(&self.authenticated_peer_key, 0);
        @memset(&self.client_ml_dsa_key, 0);
        self.has_peer_key_list = false;
        self.peer_earlier_id_count = 0;
        self.peer_cert_parsed = false;
        self.peer_key_verified = false;
        self.server_zakura_identity = null;
        @memset(&self.server_ed25519_seed, 0);
        @memset(&self.server_ed25519_public_key, 0);
        self.server_random = entropy.server_random;
        self.ephemeral_x25519_seed = entropy.ephemeral_x25519_seed;
        self.ephemeral_mlkem_entropy = entropy.ephemeral_mlkem_entropy;
        self.ml_dsa_sign_randomness = entropy.ml_dsa_sign_randomness;
        self.alpn_count = 0;
        self.negotiated_alpn_len = 0;
        self.local_tp_len = @intCast(config.local_transport_params.len);
        @memcpy(self.local_tp_buf[0..self.local_tp_len], config.local_transport_params);
        self.peer_tp_len = 0;
        self.cert_req_ctx_len = @intCast(config.cert_request_context.len);
        if (config.cert_request_context.len > 0) {
            @memcpy(self.cert_req_ctx_buf[0..self.cert_req_ctx_len], config.cert_request_context);
        }
        self.pending_level = null;
        self.pending_len = 0;
        assert(self.local_tp_len == config.local_transport_params.len);
        assert(self.pending_len == 0);
    }

    fn init_server_identity(self: *Server, config: *const ServerConfig) Error!void {
        switch (config.profile) {
            .zakura_v3 => {
                self.server_zakura_identity = config.server_auth.zakura_identity;
            },
            .ed25519_rpk => {
                const seed = config.server_auth.ed25519_seed;
                const pk = try auth.derive_ed25519_public_key(seed);
                _ = try auth.validate_ed25519_prime_order(pk);
                self.server_ed25519_seed = seed;
                self.server_ed25519_public_key = pk;
            },
        }
        assert(config.profile != .zakura_v3 or self.server_zakura_identity != null);
        assert(config.profile != .ed25519_rpk or self.server_zakura_identity == null);
    }

    fn fail_closed(self: *Server) void {
        self.state = .failed;
        self.pending_level = null;
        self.pending_len = 0;
        self.wipe_secrets();
        assert(self.state == .failed);
        assert(self.pending_len == 0);
    }

    fn expected_rx_level(self: *const Server) EncryptionLevel {
        assert(self.state != .failed);
        return switch (self.state) {
            .wait_client_hello => .initial,
            .wait_client_cert,
            .wait_client_cert_verify,
            .wait_client_finished,
            => .handshake,
            .connected => .application,
            .failed => unreachable,
        };
    }

    fn store_alpns(self: *Server, alpns: []const []const u8) Error!void {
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
        self: *Server,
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
        self: *Server,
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
        self: *Server,
        msg_type: HandshakeType,
        raw_msg: []const u8,
        out_buf: []u8,
        result: *StepResult,
    ) Error!void {
        assert(raw_msg.len >= wire.handshake_header_bytes);
        const body = raw_msg[wire.handshake_header_bytes..];
        switch (self.state) {
            .wait_client_hello => {
                try self.handle_client_hello(msg_type, raw_msg, body, out_buf, result);
            },
            .wait_client_cert => try self.handle_client_certificate(msg_type, raw_msg, body),
            .wait_client_cert_verify => try self.handle_client_cert_verify(msg_type, raw_msg, body),
            .wait_client_finished => {
                try self.handle_client_finished(msg_type, raw_msg, body, result);
            },
            .connected => try self.handle_post_handshake(msg_type),
            .failed => unreachable,
        }
        assert(self.state != .wait_client_hello);
    }

    fn handle_client_hello(
        self: *Server,
        msg_type: HandshakeType,
        raw_msg: []const u8,
        body: []const u8,
        out_buf: []u8,
        result: *StepResult,
    ) Error!void {
        if (msg_type != .client_hello) return error.UnexpectedMessage;
        const ch = try server_wire.decode_client_hello(body, self.profile);
        if (self.require_client_auth and !ch.offers_client_rpk) {
            return error.UnsupportedCertificateType;
        }
        _ = try wire.decode_transport_params(ch.transport_params, false);
        self.peer_tp_len = @intCast(ch.transport_params.len);
        @memcpy(self.peer_tp_buf[0..ch.transport_params.len], ch.transport_params);

        const chosen_alpn = self.choose_alpn(ch.alpn_slice()) orelse return error.AlpnMismatch;
        self.negotiated_alpn_len = @intCast(chosen_alpn.len);
        @memcpy(self.negotiated_alpn_buf[0..chosen_alpn.len], chosen_alpn);

        var server_share_buf: [wire.hybrid_key_share_bytes]u8 = undefined;
        var shared_buf: [keyschedule.max_shared_secret_bytes]u8 = undefined;
        defer std.crypto.secureZero(u8, &shared_buf);
        const kx = try self.encapsulate_for_client(ch.key_share, &server_share_buf, &shared_buf);

        self.transcript.update(raw_msg);
        const sh_msg = try server_wire.encode_server_hello(
            out_buf,
            self.server_random,
            self.profile.named_group(),
            server_share_buf[0..kx.share_len],
        );
        self.transcript.update(sh_msg);
        const ch_sh_hash = self.transcript.current_hash();
        _ = try self.key_schedule.derive_handshake_secrets(
            shared_buf[0..kx.secret_len],
            ch_sh_hash,
        );

        const sh_len: u32 = @intCast(sh_msg.len);
        const hs_msg = try self.encode_server_handshake_flight(
            out_buf[sh_len..],
            ch.offers_client_rpk,
        );
        self.server_finished_hash = self.transcript.current_hash();
        self.state = if (self.require_client_auth) .wait_client_cert else .wait_client_finished;

        result.initial_write = .{ .level = .initial, .data = sh_msg };
        result.handshake_write = .{ .level = .handshake, .data = hs_msg };
        result.handshake_secrets_ready = true;
        assert(self.key_schedule.stage == .handshake_ready);
        assert(self.negotiated_alpn_len > 0);
    }

    const EncapLens = struct {
        share_len: u32,
        secret_len: u32,
    };

    fn encapsulate_for_client(
        self: *Server,
        client_share: []const u8,
        share_out: *[wire.hybrid_key_share_bytes]u8,
        secret_out: *[keyschedule.max_shared_secret_bytes]u8,
    ) Error!EncapLens {
        defer std.crypto.secureZero(u8, &self.ephemeral_x25519_seed);
        defer std.crypto.secureZero(u8, &self.ephemeral_mlkem_entropy);

        switch (self.profile) {
            .zakura_v3 => {
                var encap: hybrid.HybridEncapsulation = undefined;
                defer std.crypto.secureZero(u8, &encap.shared_secret);
                try hybrid.encapsulate_in_place(
                    &encap,
                    client_share,
                    self.ephemeral_mlkem_entropy,
                    self.ephemeral_x25519_seed,
                );
                @memcpy(share_out[0..hybrid.key_share_bytes], &encap.server_share);
                @memcpy(secret_out[0..hybrid.shared_secret_bytes], &encap.shared_secret);
                assert(hybrid.key_share_bytes == 1_600);
                return .{
                    .share_len = hybrid.key_share_bytes,
                    .secret_len = hybrid.shared_secret_bytes,
                };
            },
            .ed25519_rpk => {
                if (client_share.len != wire.x25519_share_bytes) return error.InvalidKeyShare;
                var x_kp = X25519.KeyPair.generateDeterministic(self.ephemeral_x25519_seed) catch {
                    return error.InvalidKeyShare;
                };
                defer std.crypto.secureZero(u8, &x_kp.secret_key);
                var ss = X25519.scalarmult(
                    x_kp.secret_key,
                    client_share[0..wire.x25519_share_bytes].*,
                ) catch return error.InvalidKeyShare;
                defer std.crypto.secureZero(u8, &ss);
                @memcpy(share_out[0..wire.x25519_share_bytes], &x_kp.public_key);
                @memcpy(secret_out[0..wire.x25519_share_bytes], &ss);
                assert(wire.x25519_share_bytes == 32);
                return .{
                    .share_len = wire.x25519_share_bytes,
                    .secret_len = wire.x25519_share_bytes,
                };
            },
        }
    }

    fn encode_server_handshake_flight(
        self: *Server,
        out: []u8,
        client_offered_rpk: bool,
    ) Error![]const u8 {
        var pos: u32 = 0;
        const confirm_client_rpk = self.require_client_auth or client_offered_rpk;
        const ee = try server_wire.encode_encrypted_extensions(
            out[pos..],
            self.negotiated_alpn_buf[0..self.negotiated_alpn_len],
            confirm_client_rpk,
            self.local_tp_buf[0..self.local_tp_len],
        );
        self.transcript.update(ee);
        pos += @intCast(ee.len);

        if (self.require_client_auth) {
            const cr = try server_wire.encode_certificate_request(
                out[pos..],
                self.cert_req_ctx_buf[0..self.cert_req_ctx_len],
                self.profile.signature_scheme(),
            );
            self.transcript.update(cr);
            pos += @intCast(cr.len);
        }

        pos += try self.encode_server_cert_and_verify(out[pos..]);

        const s_vd = keyschedule.compute_verify_data(
            self.key_schedule.handshake_traffic.server,
            self.transcript.current_hash(),
        );
        const fin = try wire.encode_finished(out[pos..], s_vd);
        self.transcript.update(fin);
        pos += @intCast(fin.len);

        assert(pos >= 36);
        assert(pos <= out.len);
        return out[0..pos];
    }

    fn encode_server_cert_and_verify(self: *Server, out: []u8) Error!u32 {
        var pos: u32 = 0;
        switch (self.profile) {
            .zakura_v3 => {
                const ident = self.server_zakura_identity orelse return error.InvalidState;
                const cert = try wire.encode_certificate_rpk(out[pos..], "", ident.spki());
                self.transcript.update(cert);
                pos += @intCast(cert.len);

                const cv_in = auth.build_cert_verify_input(.server, self.transcript.current_hash());
                defer std.crypto.secureZero(u8, &self.ml_dsa_sign_randomness);
                const sig = try auth.sign_composite(ident, &cv_in, self.ml_dsa_sign_randomness);
                const cv = try wire.encode_certificate_verify(
                    out[pos..],
                    auth.sig_scheme_zakura_composite,
                    &sig,
                );
                self.transcript.update(cv);
                pos += @intCast(cv.len);
            },
            .ed25519_rpk => {
                const spki = auth.encode_ed25519_spki(self.server_ed25519_public_key);
                const cert = try wire.encode_certificate_rpk(out[pos..], "", &spki);
                self.transcript.update(cert);
                pos += @intCast(cert.len);

                const cv_in = auth.build_cert_verify_input(.server, self.transcript.current_hash());
                defer std.crypto.secureZero(u8, &self.server_ed25519_seed);
                const sig = try auth.sign_ed25519_deterministic(self.server_ed25519_seed, &cv_in);
                const cv = try wire.encode_certificate_verify(
                    out[pos..],
                    auth.sig_scheme_ed25519,
                    &sig,
                );
                self.transcript.update(cv);
                pos += @intCast(cv.len);
            },
        }
        assert(pos > 0);
        assert(pos <= out.len);
        return pos;
    }

    fn handle_client_certificate(
        self: *Server,
        msg_type: HandshakeType,
        raw_msg: []const u8,
        body: []const u8,
    ) Error!void {
        if (msg_type != .certificate) return error.UnexpectedMessage;
        const expected_ctx = self.cert_req_ctx_buf[0..self.cert_req_ctx_len];
        const spki = try server_wire.decode_client_certificate_rpk(body, expected_ctx);
        switch (self.profile) {
            .zakura_v3 => try self.verify_client_zakura_cert(spki),
            .ed25519_rpk => try self.verify_client_ed25519_cert(spki),
        }
        self.peer_cert_parsed = true;
        self.transcript.update(raw_msg);
        self.state = .wait_client_cert_verify;
        assert(self.state == .wait_client_cert_verify);
        assert(self.peer_cert_parsed);
    }

    fn verify_client_zakura_cert(self: *Server, spki: []const u8) Error!void {
        const cred = try auth.decode_zakura_credential_spki(spki);
        const ed_pk = cred.ed25519_key orelse return error.UnverifiableCredential;
        const ml_pk = cred.ml_dsa_65_key orelse return error.UnverifiableCredential;
        if (ml_pk.len != auth.ml_dsa_65_key_bytes) return error.InvalidKeyLength;
        _ = try auth.validate_ed25519_prime_order(ed_pk);
        if (self.has_peer_pin) {
            if (!cred.proves_dialed_id(self.expected_peer_pin, &auth.composite_key_tags)) {
                return error.PeerIdMismatch;
            }
        }
        self.authenticated_peer_key = ed_pk;
        @memcpy(&self.client_ml_dsa_key, ml_pk);
        self.peer_key_list_val = cred.key_list;
        self.has_peer_key_list = true;
        self.peer_earlier_id_count = cred.earlier_node_ids(
            &auth.composite_key_tags,
            &self.peer_earlier_ids_buf,
        );
        assert(self.has_peer_key_list);
        assert(self.peer_earlier_id_count <= auth.max_earlier_node_ids);
    }

    fn verify_client_ed25519_cert(self: *Server, spki: []const u8) Error!void {
        const peer_pk = try auth.decode_ed25519_spki(spki);
        _ = try auth.validate_ed25519_prime_order(peer_pk);
        if (self.has_peer_pin) {
            try auth.check_expected_peer_key(self.expected_peer_pin, peer_pk);
        }
        self.authenticated_peer_key = peer_pk;
        assert(!self.has_peer_key_list);
        assert(peer_pk.len == auth.key_bytes);
    }

    fn handle_client_cert_verify(
        self: *Server,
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
        const content = auth.build_cert_verify_input(.client, hash_before);
        switch (self.profile) {
            .zakura_v3 => {
                try auth.verify_composite(
                    self.authenticated_peer_key,
                    &self.client_ml_dsa_key,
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
        self.state = .wait_client_finished;
        assert(self.state == .wait_client_finished);
        assert(self.peer_key_verified);
    }

    fn handle_client_finished(
        self: *Server,
        msg_type: HandshakeType,
        raw_msg: []const u8,
        body: []const u8,
        result: *StepResult,
    ) Error!void {
        if (msg_type != .finished) return error.UnexpectedMessage;
        const client_vd = try wire.decode_finished(body);
        const hash_before = self.transcript.current_hash();
        try keyschedule.verify_finished(
            self.key_schedule.handshake_traffic.client,
            hash_before,
            client_vd,
        );
        self.transcript.update(raw_msg);

        // RFC 8446 §7.1: 1-RTT application & exporter secrets derive from CH..ServerFinished.
        _ = try self.key_schedule.derive_application_secrets(self.server_finished_hash);
        std.crypto.secureZero(u8, &self.server_finished_hash);
        self.state = .connected;
        result.application_secrets_ready = true;
        result.handshake_complete = true;
        assert(self.state == .connected);
        assert(self.key_schedule.stage == .application_ready);
    }

    fn handle_post_handshake(self: *Server, msg_type: HandshakeType) Error!void {
        assert(self.state == .connected);
        assert(self.key_schedule.stage == .application_ready);
        if (msg_type == .key_update) return error.KeyUpdateForbiddenInQuic;
        return error.UnexpectedMessage;
    }

    fn choose_alpn(self: *const Server, client_alpns: []const []const u8) ?[]const u8 {
        assert(self.alpn_count >= 1);
        assert(self.alpn_count <= wire.max_alpn_count);
        var server_slices: [wire.max_alpn_count][]const u8 = undefined;
        var idx: u8 = 0;
        while (idx < self.alpn_count) : (idx += 1) {
            server_slices[idx] = self.alpn_storage[idx][0..self.alpn_lens[idx]];
        }
        return server_wire.select_alpn(server_slices[0..self.alpn_count], client_alpns);
    }
};

fn validate_server_config(
    config: *const ServerConfig,
    entropy: *const ServerEntropy,
) Error!void {
    try server_wire.validate_server_random(entropy.server_random);
    if (config.cert_request_context.len > wire.max_cert_request_context_bytes) {
        return error.OversizedContext;
    }
    if (config.local_transport_params.len == 0) return error.InvalidTransportParameter;
    if (config.local_transport_params.len > wire.max_transport_params_bytes) {
        return error.OversizedTransportParams;
    }
    _ = try wire.decode_transport_params(config.local_transport_params, true);

    switch (config.profile) {
        .zakura_v3 => {
            if (config.server_auth != .zakura_identity) return error.InvalidProfileConfig;
            if (!config.require_client_auth) return error.InvalidProfileConfig;
            if (config.peer_pin == .ed25519_public_key) return error.InvalidProfileConfig;
        },
        .ed25519_rpk => {
            if (config.server_auth != .ed25519_seed) return error.InvalidProfileConfig;
            if (config.peer_pin == .zakura_node_id) return error.InvalidProfileConfig;
            if (!config.require_client_auth and config.peer_pin != .any) {
                return error.InvalidProfileConfig;
            }
            if (config.peer_pin == .ed25519_public_key) {
                _ = try auth.validate_ed25519_prime_order(config.peer_pin.ed25519_public_key);
            }
        },
    }
    assert(config.local_transport_params.len > 0);
    assert(config.local_transport_params.len <= wire.max_transport_params_bytes);
}

const testing = std.testing;
const client_mod = @import("quic_tls.zig");

test {
    testing.refAllDecls(server_wire);
}

fn make_server_tp(out: []u8) ![]const u8 {
    var tp = try TransportParams.zakura_client_default(&.{ 0xa1, 0xa2, 0xa3, 0xa4 });
    tp.original_destination_cid = try wire.CidBuf.from_slice(&.{ 0x01, 0x02, 0x03, 0x04 });
    return try wire.encode_transport_params(&tp, out);
}

fn make_client_tp(out: []u8) ![]const u8 {
    const tp = try TransportParams.zakura_client_default(&.{ 0x11, 0x22, 0x33, 0x44 });
    return try wire.encode_transport_params(&tp, out);
}

test "end-to-end deterministic Client <-> Server zakura_v3 p2p-v2/5 hybrid mTLS handshake" {
    var srv_id: ZakuraIdentity = undefined;
    try srv_id.init_in_place([_]u8{0x21} ** 32);
    defer srv_id.wipe();
    var cli_id: ZakuraIdentity = undefined;
    try cli_id.init_in_place([_]u8{0x22} ** 32);
    defer cli_id.wipe();

    var cli_tp_buf: [256]u8 = undefined;
    var srv_tp_buf: [256]u8 = undefined;
    const cli_tp = try make_client_tp(&cli_tp_buf);
    const srv_tp = try make_server_tp(&srv_tp_buf);

    var client: client_mod.Client = undefined;
    try client.init_in_place(&client_mod.ClientConfig{
        .profile = .zakura_v3,
        .peer_auth = .{ .zakura_node_id = srv_id.node_id },
        .client_auth = .{ .zakura_identity = &cli_id },
        .require_client_auth = true,
        .local_transport_params = cli_tp,
    }, &client_mod.ClientEntropy{
        .client_random = [_]u8{0x10} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x20} ** 32,
        .ephemeral_mlkem_seed = [_]u8{0x30} ** 64,
        .ml_dsa_sign_randomness = [_]u8{0x40} ** 32,
    });

    var server: Server = undefined;
    try server.init_in_place(&ServerConfig{
        .profile = .zakura_v3,
        .server_auth = .{ .zakura_identity = &srv_id },
        .peer_pin = .any,
        .require_client_auth = true,
        .local_transport_params = srv_tp,
    }, &ServerEntropy{
        .server_random = [_]u8{0x50} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x60} ** 32,
        .ephemeral_mlkem_entropy = [_]u8{0x70} ** 32,
        .ml_dsa_sign_randomness = [_]u8{0x80} ** 32,
    });

    var c_out1: [client_mod.min_flight1_buf_bytes]u8 = undefined;
    var c_out2: [client_mod.min_flight2_buf_bytes]u8 = undefined;
    var s_out: [min_server_flight_buf_bytes]u8 = undefined;

    const ch = try client.start_handshake(&c_out1);
    const s_step1 = try server.feed_crypto(ch.level, ch.data, &s_out);
    try testing.expect(s_step1.handshake_secrets_ready);
    try testing.expect(!s_step1.handshake_complete);
    try testing.expectEqual(EncryptionLevel.initial, s_step1.initial_write.?.level);
    try testing.expectEqual(EncryptionLevel.handshake, s_step1.handshake_write.?.level);
    try testing.expect(server.application_secrets() == null);
    try testing.expect(server.peer_node_id() == null);

    const c_step1 = try client.feed_crypto(.initial, s_step1.initial_write.?.data, &c_out2);
    try testing.expect(c_step1.handshake_secrets_ready);
    try testing.expectEqualSlices(
        u8,
        &server.handshake_secrets().?.client,
        &client.handshake_secrets().?.client,
    );
    try testing.expectEqualSlices(
        u8,
        &server.handshake_secrets().?.server,
        &client.handshake_secrets().?.server,
    );

    const c_step2 = try client.feed_crypto(.handshake, s_step1.handshake_write.?.data, &c_out2);
    try testing.expect(c_step2.handshake_complete);
    const s_step2 = try server.feed_crypto(.handshake, c_step2.write.?.data, &s_out);
    try testing.expect(s_step2.handshake_complete);
    try testing.expect(s_step2.application_secrets_ready);
    try testing.expect(server.is_complete());
    try testing.expect(client.is_complete());

    // Exact mutual identity, ALPN, transport params, application secrets, exporter, and key update.
    try testing.expectEqualSlices(u8, &cli_id.node_id, &server.peer_node_id().?);
    try testing.expectEqualSlices(u8, &cli_id.ed25519_public_key, &server.peer_public_key().?);
    try testing.expectEqualSlices(u8, &srv_id.node_id, &client.peer_node_id().?);
    try testing.expectEqualSlices(u8, default_alpn, server.negotiated_alpn().?);
    try testing.expectEqualSlices(u8, cli_tp, server.peer_transport_params().?);
    try testing.expectEqualSlices(u8, srv_tp, client.peer_transport_params().?);
    try testing.expectEqualSlices(
        u8,
        &client.application_secrets().?.client,
        &server.application_secrets().?.client,
    );
    try testing.expectEqualSlices(
        u8,
        &client.application_secrets().?.server,
        &server.application_secrets().?.server,
    );

    var c_sid: [16]u8 = undefined;
    var s_sid: [16]u8 = undefined;
    try client.export_keying_material("EXPERIMENTAL-zakura-quic-shared-id", "", &c_sid);
    try server.export_keying_material("EXPERIMENTAL-zakura-quic-shared-id", "", &s_sid);
    try testing.expectEqualSlices(u8, &c_sid, &s_sid);

    const c_ku = try client.update_application_secrets();
    const s_ku = try server.update_application_secrets();
    try testing.expectEqualSlices(u8, &c_ku.client, &s_ku.client);
    try testing.expectEqualSlices(u8, &c_ku.server, &s_ku.server);

    // Ephemeral entropy and signing randomness were wiped automatically.
    try testing.expectEqualSlices(u8, &([_]u8{0} ** 32), &server.ephemeral_x25519_seed);
    try testing.expectEqualSlices(u8, &([_]u8{0} ** 32), &server.ephemeral_mlkem_entropy);
    try testing.expectEqualSlices(u8, &([_]u8{0} ** 32), &server.ml_dsa_sign_randomness);
    server.wipe_secrets();
    try testing.expectEqualSlices(u8, &([_]u8{0} ** 32), &server.key_schedule.master_secret);
}

test "fragmented Client <-> Server zakura_v3 with explicit PeerPin, context, and determinism" {
    var srv_id: ZakuraIdentity = undefined;
    try srv_id.init_in_place([_]u8{0x55} ** 32);
    defer srv_id.wipe();
    var cli_id: ZakuraIdentity = undefined;
    try cli_id.init_in_place([_]u8{0x66} ** 32);
    defer cli_id.wipe();

    var cli_tp_buf: [256]u8 = undefined;
    var srv_tp_buf: [256]u8 = undefined;
    const cli_tp = try make_client_tp(&cli_tp_buf);
    const srv_tp = try make_server_tp(&srv_tp_buf);

    const cli_cfg = client_mod.ClientConfig{
        .profile = .zakura_v3,
        .peer_auth = .{ .zakura_node_id = srv_id.node_id },
        .client_auth = .{ .zakura_identity = &cli_id },
        .require_client_auth = true,
        .alpn_protocols = &.{ "p2p-v2/6", default_alpn },
        .local_transport_params = cli_tp,
    };
    const cli_ent = client_mod.ClientEntropy{
        .client_random = [_]u8{0x12} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x23} ** 32,
        .ephemeral_mlkem_seed = [_]u8{0x34} ** 64,
        .ml_dsa_sign_randomness = [_]u8{0x45} ** 32,
    };
    const srv_cfg = ServerConfig{
        .profile = .zakura_v3,
        .server_auth = .{ .zakura_identity = &srv_id },
        .peer_pin = .{ .zakura_node_id = cli_id.node_id },
        .require_client_auth = true,
        .alpn_protocols = &.{ default_alpn, "p2p-v2/4" },
        .local_transport_params = srv_tp,
        .cert_request_context = "zakura-srv-ctx",
    };
    const srv_ent = ServerEntropy{
        .server_random = [_]u8{0x56} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x67} ** 32,
        .ephemeral_mlkem_entropy = [_]u8{0x78} ** 32,
        .ml_dsa_sign_randomness = [_]u8{0x89} ** 32,
    };

    var client: client_mod.Client = undefined;
    try client.init_in_place(&cli_cfg, &cli_ent);
    var server: Server = undefined;
    try server.init_in_place(&srv_cfg, &srv_ent);

    var c_out1: [client_mod.min_flight1_buf_bytes]u8 = undefined;
    var c_out2: [client_mod.min_flight2_buf_bytes]u8 = undefined;
    var s_out: [min_server_flight_buf_bytes]u8 = undefined;
    const ch = try client.start_handshake(&c_out1);

    // Feed ClientHello fragmented (1-byte + chunks) into Server.
    var s_step1 = try server.feed_crypto(.initial, ch.data[0..1], &s_out);
    try testing.expect(!s_step1.handshake_secrets_ready);
    var off: u32 = 1;
    while (off < ch.data.len) {
        const chunk: u32 = @min(193, @as(u32, @intCast(ch.data.len)) - off);
        s_step1 = try server.feed_crypto(.initial, ch.data[off .. off + chunk], &s_out);
        off += chunk;
    }
    try testing.expect(s_step1.handshake_secrets_ready);

    // Determinism check: a second fresh Server on the exact same ClientHello produces equal bytes.
    var server_det: Server = undefined;
    try server_det.init_in_place(&srv_cfg, &srv_ent);
    var s_out_det: [min_server_flight_buf_bytes]u8 = undefined;
    const s_det1 = try server_det.feed_crypto(.initial, ch.data, &s_out_det);
    try testing.expectEqualSlices(u8, s_step1.initial_write.?.data, s_det1.initial_write.?.data);
    try testing.expectEqualSlices(
        u8,
        s_step1.handshake_write.?.data,
        s_det1.handshake_write.?.data,
    );

    _ = try client.feed_crypto(.initial, s_step1.initial_write.?.data, &c_out2);
    const c_step2 = try client.feed_crypto(.handshake, s_step1.handshake_write.?.data, &c_out2);

    // Feed Client Flight 2 fragmented (1-byte + chunks) into Server.
    var done = false;
    var c_off: u32 = 0;
    const f2 = c_step2.write.?.data;
    while (c_off < f2.len) {
        const chunk: u32 = @min(211, @as(u32, @intCast(f2.len)) - c_off);
        const st = try server.feed_crypto(.handshake, f2[c_off .. c_off + chunk], &s_out);
        c_off += chunk;
        if (st.handshake_complete) done = true;
    }
    try testing.expect(done);
    try testing.expect(server.is_complete());
    try testing.expectEqualSlices(u8, &cli_id.node_id, &server.peer_node_id().?);
    try testing.expectEqualSlices(u8, default_alpn, server.negotiated_alpn().?);
}

fn encode_test_extended_client_spki(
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

fn build_rustls_like_client_hello(
    out: []u8,
    client_share: []const u8,
    tp_wire: []const u8,
) ![]const u8 {
    // Models stock rustls 0.23.45 zakura-quic client: 3 cipher suites, extra psk_modes +
    // ec_point_formats extensions, randomized extension order, no SNI, empty session ID.
    var pos: u32 = 4;
    std.mem.writeInt(u16, out[pos..][0..2], wire.protocol_version_legacy, .big);
    pos += 2;
    @memset(out[pos .. pos + 32], 0x33);
    pos += 32;
    out[pos] = 0; // empty session_id
    pos += 1;
    std.mem.writeInt(u16, out[pos..][0..2], 6, .big); // 0x1302, 0x1301, 0x1303
    std.mem.writeInt(u16, out[pos + 2 ..][0..2], 0x1302, .big);
    std.mem.writeInt(u16, out[pos + 4 ..][0..2], 0x1301, .big);
    std.mem.writeInt(u16, out[pos + 6 ..][0..2], 0x1303, .big);
    pos += 8;
    out[pos] = 1;
    out[pos + 1] = 0;
    pos += 2;

    const ext_len_pos = pos;
    pos += 2;
    const ext_start = pos;
    // Put unrecognized psk_key_exchange_modes (0x002d) and ec_point_formats (0x000b) first.
    const extra_exts = [_]u8{
        0x00, 0x2d, 0x00, 0x02, 0x01, 0x01,
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
        0x00, 0x13, 0x00, 0x02, 0x01, 0x02, // client_cert_type = [RPK]
        0x00, 0x14, 0x00, 0x02, 0x01, 0x02, // server_cert_type = [RPK]
        0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0xfe, 0x65, // sig_algs = [0xFE65]
        0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0xfe, 0x24, // supported_groups = [0xFE24]
        0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04, // supported_versions = [TLS 1.3]
    };
    @memcpy(out[pos .. pos + extra_exts.len], &extra_exts);
    pos += extra_exts.len;

    // ALPN = ["p2p-v2/5"]
    std.mem.writeInt(u16, out[pos..][0..2], wire.ext_alpn, .big);
    std.mem.writeInt(u16, out[pos + 2 ..][0..2], 11, .big);
    std.mem.writeInt(u16, out[pos + 4 ..][0..2], 9, .big);
    out[pos + 6] = 8;
    @memcpy(out[pos + 7 .. pos + 15], default_alpn);
    pos += 15;

    // key_share = [0xFE24, 1600B]
    std.mem.writeInt(u16, out[pos..][0..2], wire.ext_key_share, .big);
    std.mem.writeInt(u16, out[pos + 2 ..][0..2], @intCast(6 + client_share.len), .big);
    std.mem.writeInt(u16, out[pos + 4 ..][0..2], @intCast(4 + client_share.len), .big);
    std.mem.writeInt(u16, out[pos + 6 ..][0..2], wire.named_group_x25519_mlkem1024, .big);
    std.mem.writeInt(u16, out[pos + 8 ..][0..2], @intCast(client_share.len), .big);
    @memcpy(out[pos + 10 .. pos + 10 + client_share.len], client_share);
    pos += 10 + @as(u32, @intCast(client_share.len));

    // quic_transport_parameters (0x0039)
    std.mem.writeInt(u16, out[pos..][0..2], wire.ext_quic_transport_parameters, .big);
    std.mem.writeInt(u16, out[pos + 2 ..][0..2], @intCast(tp_wire.len), .big);
    @memcpy(out[pos + 4 .. pos + 4 + tp_wire.len], tp_wire);
    pos += 4 + @as(u32, @intCast(tp_wire.len));

    std.mem.writeInt(u16, out[ext_len_pos..][0..2], @intCast(pos - ext_start), .big);
    const body_len: u32 = pos - 4;
    out[0] = @intFromEnum(HandshakeType.client_hello);
    out[1] = @truncate(body_len >> 16);
    out[2] = @truncate(body_len >> 8);
    out[3] = @truncate(body_len);
    return out[0..pos];
}

test "stock rustls-style ClientHello and TLS-7/TLS-8 extended 3-key client credential proof" {
    var srv_id: ZakuraIdentity = undefined;
    try srv_id.init_in_place([_]u8{0x41} ** 32);
    defer srv_id.wipe();
    var cli_id: ZakuraIdentity = undefined;
    try cli_id.init_in_place([_]u8{0x42} ** 32);
    defer cli_id.wipe();

    var cli_tp_buf: [256]u8 = undefined;
    var srv_tp_buf: [256]u8 = undefined;
    const cli_tp = try make_client_tp(&cli_tp_buf);
    const srv_tp = try make_server_tp(&srv_tp_buf);

    // Server pins client's earlier 2-key NodeId; client presents extended 3-key NodeCredential.
    var server: Server = undefined;
    try server.init_in_place(&ServerConfig{
        .profile = .zakura_v3,
        .server_auth = .{ .zakura_identity = &srv_id },
        .peer_pin = .{ .zakura_node_id = cli_id.node_id },
        .require_client_auth = true,
        .local_transport_params = srv_tp,
    }, &ServerEntropy{
        .server_random = [_]u8{0x43} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x44} ** 32,
        .ephemeral_mlkem_entropy = [_]u8{0x45} ** 32,
        .ml_dsa_sign_randomness = [_]u8{0x46} ** 32,
    });

    var kx: hybrid.HybridKeyExchange = undefined;
    try kx.init_in_place([_]u8{0x47} ** 64, [_]u8{0x48} ** 32);
    var ch_buf: [3_072]u8 = undefined;
    const ch = try build_rustls_like_client_hello(&ch_buf, &kx.client_share, cli_tp);

    var s_out: [min_server_flight_buf_bytes]u8 = undefined;
    const s1 = try server.feed_crypto(.initial, ch, &s_out);
    try testing.expect(s1.handshake_secrets_ready);

    // Reconstruct client side to send extended 3-key client credential SPKI.
    const sh = try wire.decode_server_hello(
        s1.initial_write.?.data[4..],
        wire.named_group_x25519_mlkem1024,
    );
    const ss = try kx.complete(sh.server_key_share);
    var tr = keyschedule.Transcript.init();
    tr.update(ch);
    tr.update(s1.initial_write.?.data);
    var ks_cli = keyschedule.KeySchedule.init();
    const hs_sec = try ks_cli.derive_handshake_secrets(&ss, tr.current_hash());
    tr.update(s1.handshake_write.?.data);

    var ext_spki_buf: [auth.max_credential_spki_bytes]u8 = undefined;
    const ext_spki = try encode_test_extended_client_spki(
        &cli_id,
        4,
        [_]u8{0xdd} ** 32,
        &ext_spki_buf,
    );
    const ext_parsed = try auth.decode_zakura_credential_spki(ext_spki);

    var f2_buf: [client_mod.min_flight2_buf_bytes]u8 = undefined;
    var pos: u32 = 0;
    const cert = try wire.encode_certificate_rpk(f2_buf[pos..], "", ext_spki);
    tr.update(cert);
    pos += @intCast(cert.len);
    const cv_in = auth.build_cert_verify_input(.client, tr.current_hash());
    const sig = try auth.sign_composite(&cli_id, &cv_in, [_]u8{0x49} ** 32);
    const cv = try wire.encode_certificate_verify(
        f2_buf[pos..],
        auth.sig_scheme_zakura_composite,
        &sig,
    );
    tr.update(cv);
    pos += @intCast(cv.len);
    const vd = keyschedule.compute_verify_data(hs_sec.client, tr.current_hash());
    const fin = try wire.encode_finished(f2_buf[pos..], vd);
    pos += @intCast(fin.len);

    const s2 = try server.feed_crypto(.handshake, f2_buf[0..pos], &s_out);
    try testing.expect(s2.handshake_complete);
    try testing.expectEqualSlices(u8, &ext_parsed.key_list.id, &server.peer_node_id().?);
    const earlier = server.peer_earlier_node_ids();
    try testing.expectEqual(@as(usize, 1), earlier.len);
    try testing.expectEqualSlices(u8, &cli_id.node_id, &earlier[0]);
}

test "classical ed25519_rpk Client <-> Server (mutual + server-only) and KeyUpdate rejection" {
    const srv_seed = [_]u8{0x31} ** 32;
    const cli_seed = [_]u8{0x32} ** 32;
    const srv_pk = try auth.derive_ed25519_public_key(srv_seed);
    const cli_pk = try auth.derive_ed25519_public_key(cli_seed);
    var cli_tp_buf: [256]u8 = undefined;
    var srv_tp_buf: [256]u8 = undefined;
    const cli_tp = try make_client_tp(&cli_tp_buf);
    const srv_tp = try make_server_tp(&srv_tp_buf);

    var client: client_mod.Client = undefined;
    try client.init_in_place(&client_mod.ClientConfig{
        .profile = .ed25519_rpk,
        .peer_auth = .{ .ed25519_public_key = srv_pk },
        .client_auth = .{ .ed25519_seed = cli_seed },
        .require_client_auth = true,
        .local_transport_params = cli_tp,
    }, &client_mod.ClientEntropy{
        .client_random = [_]u8{0x11} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x22} ** 32,
    });
    var server: Server = undefined;
    try server.init_in_place(&ServerConfig{
        .profile = .ed25519_rpk,
        .server_auth = .{ .ed25519_seed = srv_seed },
        .peer_pin = .{ .ed25519_public_key = cli_pk },
        .require_client_auth = true,
        .local_transport_params = srv_tp,
    }, &ServerEntropy{
        .server_random = [_]u8{0x33} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x44} ** 32,
    });

    var c_out1: [client_mod.min_flight1_buf_bytes]u8 = undefined;
    var c_out2: [client_mod.min_flight2_buf_bytes]u8 = undefined;
    var s_out: [min_server_flight_buf_bytes]u8 = undefined;
    const ch = try client.start_handshake(&c_out1);
    const s1 = try server.feed_crypto(.initial, ch.data, &s_out);
    _ = try client.feed_crypto(.initial, s1.initial_write.?.data, &c_out2);
    const c2 = try client.feed_crypto(.handshake, s1.handshake_write.?.data, &c_out2);
    const s2 = try server.feed_crypto(.handshake, c2.write.?.data, &s_out);
    try testing.expect(s2.handshake_complete);
    try testing.expectEqualSlices(u8, &cli_pk, &server.peer_public_key().?);
    try testing.expectEqualSlices(
        u8,
        &client.application_secrets().?.client,
        &server.application_secrets().?.client,
    );

    // RFC 9001 §6: TLS KeyUpdate is forbidden at .application on QUIC CRYPTO streams.
    const ku = [_]u8{ 0x18, 0x00, 0x00, 0x01, 0x00 };
    try testing.expectError(
        error.KeyUpdateForbiddenInQuic,
        server.feed_crypto(.application, &ku, &s_out),
    );
    try testing.expectEqual(ServerState.failed, server.state);
}

const Flight2Tamper = enum {
    pin_mismatch,
    flip_ed_sig,
    flip_ml_sig,
    flip_fin,
    bad_ctx,
    fpr_only_ml,
};

fn build_tampered_flight2(
    cli_id: *const ZakuraIdentity,
    raw_flight2: []const u8,
    tamper_mode: Flight2Tamper,
    f2_buf: *[client_mod.min_flight2_buf_bytes]u8,
    alt_cert_buf: *[256]u8,
) ![]const u8 {
    const f2_len: u32 = @intCast(raw_flight2.len);
    @memcpy(f2_buf[0..f2_len], raw_flight2);

    const c_hdr = try wire.decode_handshake_header(f2_buf[0..]);
    const cv_off: u32 = 4 + c_hdr.body_len;
    const cv_hdr = try wire.decode_handshake_header(f2_buf[cv_off..]);
    const fin_off: u32 = cv_off + 4 + cv_hdr.body_len;

    switch (tamper_mode) {
        .pin_mismatch => return f2_buf[0..f2_len],
        .flip_ed_sig => {
            f2_buf[cv_off + 8] ^= 0x01;
            return f2_buf[0..f2_len];
        },
        .flip_ml_sig => {
            f2_buf[cv_off + 8 + 100] ^= 0x01;
            return f2_buf[0..f2_len];
        },
        .flip_fin => {
            f2_buf[fin_off + 4] ^= 0x01;
            return f2_buf[0..f2_len];
        },
        .bad_ctx => {
            return try wire.encode_certificate_rpk(
                alt_cert_buf,
                "wrong",
                &auth.encode_ed25519_spki(cli_id.ed25519_public_key),
            );
        },
        .fpr_only_ml => {
            var fpr_cred: [1 + (4 + 32) + (4 + 32)]u8 = undefined;
            fpr_cred[0] = 2;
            std.mem.writeInt(u16, fpr_cred[1..3], auth.ed25519_key_tag, .little);
            std.mem.writeInt(u16, fpr_cred[3..5], 32, .little);
            @memcpy(fpr_cred[5..37], &cli_id.ed25519_public_key);
            std.mem.writeInt(u16, fpr_cred[37..39], auth.ml_dsa_65_key_tag, .little);
            std.mem.writeInt(u16, fpr_cred[39..41], auth.fingerprint_only_flag | 32, .little);
            @memcpy(
                fpr_cred[41..73],
                &auth.key_fingerprint(auth.ml_dsa_65_key_tag, &cli_id.mldsa_keypair.public_key),
            );
            var spki_buf: [160]u8 = undefined;
            const spki = try auth.encode_zakura_credential_spki(&fpr_cred, &spki_buf);
            return try wire.encode_certificate_rpk(alt_cert_buf, "", spki);
        },
    }
}

fn run_negative_client_flight2(
    srv_id: *const ZakuraIdentity,
    cli_id: *const ZakuraIdentity,
    pin: PeerPin,
    tamper_mode: Flight2Tamper,
    expected: Error,
) !void {
    var cli_tp_buf: [256]u8 = undefined;
    var srv_tp_buf: [256]u8 = undefined;
    const cli_tp = try make_client_tp(&cli_tp_buf);
    const srv_tp = try make_server_tp(&srv_tp_buf);

    var client: client_mod.Client = undefined;
    try client.init_in_place(&client_mod.ClientConfig{
        .profile = .zakura_v3,
        .peer_auth = .{ .zakura_node_id = srv_id.node_id },
        .client_auth = .{ .zakura_identity = cli_id },
        .require_client_auth = true,
        .local_transport_params = cli_tp,
    }, &client_mod.ClientEntropy{
        .client_random = [_]u8{0x01} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x02} ** 32,
        .ephemeral_mlkem_seed = [_]u8{0x03} ** 64,
        .ml_dsa_sign_randomness = [_]u8{0x04} ** 32,
    });
    var server: Server = undefined;
    try server.init_in_place(&ServerConfig{
        .profile = .zakura_v3,
        .server_auth = .{ .zakura_identity = srv_id },
        .peer_pin = pin,
        .require_client_auth = true,
        .local_transport_params = srv_tp,
    }, &ServerEntropy{
        .server_random = [_]u8{0x05} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x06} ** 32,
        .ephemeral_mlkem_entropy = [_]u8{0x07} ** 32,
        .ml_dsa_sign_randomness = [_]u8{0x08} ** 32,
    });

    var c_out1: [client_mod.min_flight1_buf_bytes]u8 = undefined;
    var c_out2: [client_mod.min_flight2_buf_bytes]u8 = undefined;
    var s_out: [min_server_flight_buf_bytes]u8 = undefined;
    const ch = try client.start_handshake(&c_out1);
    const s1 = try server.feed_crypto(.initial, ch.data, &s_out);
    _ = try client.feed_crypto(.initial, s1.initial_write.?.data, &c_out2);
    const c2 = try client.feed_crypto(.handshake, s1.handshake_write.?.data, &c_out2);

    var f2_buf: [client_mod.min_flight2_buf_bytes]u8 = undefined;
    var alt_cert_buf: [256]u8 = undefined;
    const feed_slice = try build_tampered_flight2(
        cli_id,
        c2.write.?.data,
        tamper_mode,
        &f2_buf,
        &alt_cert_buf,
    );

    try testing.expectError(expected, server.feed_crypto(.handshake, feed_slice, &s_out));
    try testing.expectEqual(ServerState.failed, server.state);
    try testing.expect(server.peer_node_id() == null);
    try testing.expect(server.application_secrets() == null);
}

test "server negative client auth, config guards, ClientHello rejections, and corruption sweep" {
    var srv_id: ZakuraIdentity = undefined;
    try srv_id.init_in_place([_]u8{0x71} ** 32);
    defer srv_id.wipe();
    var cli_id: ZakuraIdentity = undefined;
    try cli_id.init_in_place([_]u8{0x72} ** 32);
    defer cli_id.wipe();
    var other_id: ZakuraIdentity = undefined;
    try other_id.init_in_place([_]u8{0x73} ** 32);
    defer other_id.wipe();

    // 1. Client authentication failures fail closed and never leak secrets/identity.
    try run_negative_client_flight2(
        &srv_id,
        &cli_id,
        .{ .zakura_node_id = other_id.node_id },
        .pin_mismatch,
        error.PeerIdMismatch,
    );
    try run_negative_client_flight2(&srv_id, &cli_id, .any, .flip_ed_sig, error.InvalidSignature);
    try run_negative_client_flight2(&srv_id, &cli_id, .any, .flip_ml_sig, error.InvalidSignature);
    try run_negative_client_flight2(&srv_id, &cli_id, .any, .flip_fin, error.InvalidVerifyData);
    try run_negative_client_flight2(
        &srv_id,
        &cli_id,
        .any,
        .bad_ctx,
        error.InvalidCertificateContext,
    );
    try run_negative_client_flight2(
        &srv_id,
        &cli_id,
        .any,
        .fpr_only_ml,
        error.UnverifiableCredential,
    );

    // 2. Server init rejects HRR random, require_client_auth=false on zakura_v3, and bad ALPN.
    var srv_tp_buf: [256]u8 = undefined;
    const srv_tp = try make_server_tp(&srv_tp_buf);
    var bad_srv: Server = undefined;
    try testing.expectError(error.InvalidServerRandom, bad_srv.init_in_place(&ServerConfig{
        .profile = .zakura_v3,
        .server_auth = .{ .zakura_identity = &srv_id },
        .local_transport_params = srv_tp,
    }, &ServerEntropy{
        .server_random = wire.hello_retry_request_random,
        .ephemeral_x25519_seed = [_]u8{1} ** 32,
    }));
    try testing.expectError(error.InvalidProfileConfig, bad_srv.init_in_place(&ServerConfig{
        .profile = .zakura_v3,
        .server_auth = .{ .zakura_identity = &srv_id },
        .require_client_auth = false,
        .local_transport_params = srv_tp,
    }, &ServerEntropy{
        .server_random = [_]u8{2} ** 32,
        .ephemeral_x25519_seed = [_]u8{1} ** 32,
    }));

    // 3. Classical X25519 ClientHello rejected by zakura_v3 Server (UnsupportedGroup).
    var cli_tp_buf: [256]u8 = undefined;
    const cli_tp = try make_client_tp(&cli_tp_buf);
    var ch_buf: [1_024]u8 = undefined;
    const classical_ch = try wire.encode_client_hello(&ch_buf, &wire.ClientHelloParams{
        .profile = .ed25519_rpk,
        .random = [_]u8{0xaa} ** 32,
        .key_share = &([_]u8{0xbb} ** 32),
        .alpn_protocols = &.{default_alpn},
        .transport_params = cli_tp,
        .offer_client_rpk = true,
    });
    var v3_srv: Server = undefined;
    try v3_srv.init_in_place(&ServerConfig{
        .profile = .zakura_v3,
        .server_auth = .{ .zakura_identity = &srv_id },
        .local_transport_params = srv_tp,
    }, &ServerEntropy{
        .server_random = [_]u8{0x99} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x98} ** 32,
        .ephemeral_mlkem_entropy = [_]u8{0x97} ** 32,
        .ml_dsa_sign_randomness = [_]u8{0x96} ** 32,
    });
    var s_out: [min_server_flight_buf_bytes]u8 = undefined;
    try testing.expectError(
        error.UnsupportedGroup,
        v3_srv.feed_crypto(.initial, classical_ch, &s_out),
    );
    try testing.expectEqual(ServerState.failed, v3_srv.state);
}

test "server level boundaries, cross-level fragmentation, ALPN mismatch, and server-only RPK" {
    var srv_id: ZakuraIdentity = undefined;
    try srv_id.init_in_place([_]u8{0x91} ** 32);
    defer srv_id.wipe();
    var cli_tp_buf: [256]u8 = undefined;
    var srv_tp_buf: [256]u8 = undefined;
    const cli_tp = try make_client_tp(&cli_tp_buf);
    const srv_tp = try make_server_tp(&srv_tp_buf);

    const v3_cfg = ServerConfig{
        .profile = .zakura_v3,
        .server_auth = .{ .zakura_identity = &srv_id },
        .local_transport_params = srv_tp,
    };
    const v3_ent = ServerEntropy{
        .server_random = [_]u8{0x92} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x93} ** 32,
        .ephemeral_mlkem_entropy = [_]u8{0x94} ** 32,
        .ml_dsa_sign_randomness = [_]u8{0x95} ** 32,
    };
    var s_out: [min_server_flight_buf_bytes]u8 = undefined;

    // 1. Cross-level fragmentation and oversized handshake header fail closed.
    var s_frag: Server = undefined;
    try s_frag.init_in_place(&v3_cfg, &v3_ent);
    _ = try s_frag.feed_crypto(.initial, &.{ 0x01, 0x00, 0x01, 0x00, 0x03, 0x03 }, &s_out);
    try testing.expectError(
        error.CrossLevelFragmentation,
        s_frag.feed_crypto(.handshake, &.{ 0x00, 0x01 }, &s_out),
    );
    var s_big: Server = undefined;
    try s_big.init_in_place(&v3_cfg, &v3_ent);
    try testing.expectError(
        error.OversizedHandshakeMessage,
        s_big.feed_crypto(.initial, &.{ 0x01, 0x00, 0x40, 0x01 }, &s_out),
    );

    // 2. ALPN mismatch and server-only transport parameter in ClientHello fail closed.
    var kx: hybrid.HybridKeyExchange = undefined;
    try kx.init_in_place([_]u8{0x96} ** 64, [_]u8{0x97} ** 32);
    var ch_buf: [3_072]u8 = undefined;
    const wrong_alpn_ch = try wire.encode_client_hello(&ch_buf, &wire.ClientHelloParams{
        .profile = .zakura_v3,
        .random = [_]u8{0x98} ** 32,
        .key_share = &kx.client_share,
        .alpn_protocols = &.{"p2p-v2/4"},
        .transport_params = cli_tp,
        .offer_client_rpk = true,
    });
    var s_alpn: Server = undefined;
    try s_alpn.init_in_place(&v3_cfg, &v3_ent);
    try testing.expectError(
        error.AlpnMismatch,
        s_alpn.feed_crypto(.initial, wrong_alpn_ch, &s_out),
    );

    const srv_tp_in_ch = try wire.encode_client_hello(&ch_buf, &wire.ClientHelloParams{
        .profile = .zakura_v3,
        .random = [_]u8{0x99} ** 32,
        .key_share = &kx.client_share,
        .alpn_protocols = &.{default_alpn},
        .transport_params = srv_tp,
        .offer_client_rpk = true,
    });
    var s_tp: Server = undefined;
    try s_tp.init_in_place(&v3_cfg, &v3_ent);
    try testing.expectError(
        error.ServerOnlyTransportParameter,
        s_tp.feed_crypto(.initial, srv_tp_in_ch, &s_out),
    );

    // 3. Classical server-only .ed25519_rpk completes without CertificateRequest.
    const srv_seed = [_]u8{0x9a} ** 32;
    const srv_pk = try auth.derive_ed25519_public_key(srv_seed);
    var cli_so: client_mod.Client = undefined;
    try cli_so.init_in_place(&client_mod.ClientConfig{
        .profile = .ed25519_rpk,
        .peer_auth = .{ .ed25519_public_key = srv_pk },
        .client_auth = .none,
        .require_client_auth = false,
        .local_transport_params = cli_tp,
    }, &client_mod.ClientEntropy{
        .client_random = [_]u8{0x9b} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x9c} ** 32,
    });
    var srv_so: Server = undefined;
    try srv_so.init_in_place(&ServerConfig{
        .profile = .ed25519_rpk,
        .server_auth = .{ .ed25519_seed = srv_seed },
        .peer_pin = .any,
        .require_client_auth = false,
        .local_transport_params = srv_tp,
    }, &ServerEntropy{
        .server_random = [_]u8{0x9d} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x9e} ** 32,
    });
    var c_out1: [client_mod.min_flight1_buf_bytes]u8 = undefined;
    var c_out2: [client_mod.min_flight2_buf_bytes]u8 = undefined;
    const ch_so = try cli_so.start_handshake(&c_out1);
    const s1_so = try srv_so.feed_crypto(.initial, ch_so.data, &s_out);
    _ = try cli_so.feed_crypto(.initial, s1_so.initial_write.?.data, &c_out2);
    const c2_so = try cli_so.feed_crypto(.handshake, s1_so.handshake_write.?.data, &c_out2);
    const s2_so = try srv_so.feed_crypto(.handshake, c2_so.write.?.data, &s_out);
    try testing.expect(s2_so.handshake_complete);
    try testing.expect(srv_so.is_complete());
    try testing.expect(srv_so.peer_public_key() == null);
}

test "seeded single-bit corruption sweep across zakura_v3 ClientHello and Client Flight 2" {
    var srv_id: ZakuraIdentity = undefined;
    try srv_id.init_in_place([_]u8{0x81} ** 32);
    defer srv_id.wipe();
    var cli_id: ZakuraIdentity = undefined;
    try cli_id.init_in_place([_]u8{0x82} ** 32);
    defer cli_id.wipe();

    var cli_tp_buf: [256]u8 = undefined;
    var srv_tp_buf: [256]u8 = undefined;
    const cli_tp = try make_client_tp(&cli_tp_buf);
    const srv_tp = try make_server_tp(&srv_tp_buf);

    const cli_cfg = client_mod.ClientConfig{
        .profile = .zakura_v3,
        .peer_auth = .{ .zakura_node_id = srv_id.node_id },
        .client_auth = .{ .zakura_identity = &cli_id },
        .require_client_auth = true,
        .local_transport_params = cli_tp,
    };
    const cli_ent = client_mod.ClientEntropy{
        .client_random = [_]u8{0x11} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x12} ** 32,
        .ephemeral_mlkem_seed = [_]u8{0x13} ** 64,
        .ml_dsa_sign_randomness = [_]u8{0x14} ** 32,
    };
    const srv_cfg = ServerConfig{
        .profile = .zakura_v3,
        .server_auth = .{ .zakura_identity = &srv_id },
        .local_transport_params = srv_tp,
    };
    const srv_ent = ServerEntropy{
        .server_random = [_]u8{0x15} ** 32,
        .ephemeral_x25519_seed = [_]u8{0x16} ** 32,
        .ephemeral_mlkem_entropy = [_]u8{0x17} ** 32,
        .ml_dsa_sign_randomness = [_]u8{0x18} ** 32,
    };

    var base_cli: client_mod.Client = undefined;
    try base_cli.init_in_place(&cli_cfg, &cli_ent);
    var base_srv: Server = undefined;
    try base_srv.init_in_place(&srv_cfg, &srv_ent);
    var c_out1: [client_mod.min_flight1_buf_bytes]u8 = undefined;
    var c_out2: [client_mod.min_flight2_buf_bytes]u8 = undefined;
    var s_out: [min_server_flight_buf_bytes]u8 = undefined;

    const ch_base = try base_cli.start_handshake(&c_out1);
    const s1_base = try base_srv.feed_crypto(.initial, ch_base.data, &s_out);
    _ = try base_cli.feed_crypto(.initial, s1_base.initial_write.?.data, &c_out2);
    const c2_base = try base_cli.feed_crypto(.handshake, s1_base.handshake_write.?.data, &c_out2);

    var prng = std.Random.DefaultPrng.init(0x7a6b_7372_7672_0005);
    const rand = prng.random();
    for (0..48) |iter| {
        var srv: Server = undefined;
        try srv.init_in_place(&srv_cfg, &srv_ent);
        var ch_mut: [client_mod.min_flight1_buf_bytes]u8 = undefined;
        @memcpy(ch_mut[0..ch_base.data.len], ch_base.data);
        var f2_mut: [client_mod.min_flight2_buf_bytes]u8 = undefined;
        @memcpy(f2_mut[0..c2_base.write.?.data.len], c2_base.write.?.data);

        if ((iter & 1) == 0) {
            const idx = rand.intRangeLessThan(usize, 0, ch_base.data.len);
            ch_mut[idx] ^= @as(u8, 1) << rand.int(u3);
        } else {
            const idx = rand.intRangeLessThan(usize, 0, c2_base.write.?.data.len);
            f2_mut[idx] ^= @as(u8, 1) << rand.int(u3);
        }

        const r1 = srv.feed_crypto(.initial, ch_mut[0..ch_base.data.len], &s_out);
        if (r1) |_| {
            const r2 = srv.feed_crypto(.handshake, f2_mut[0..c2_base.write.?.data.len], &s_out);
            if (r2) |step| {
                try testing.expect(!step.handshake_complete);
                try testing.expect(srv.pending_len > 0);
                try testing.expectError(
                    error.CrossLevelFragmentation,
                    srv.feed_crypto(.application, &.{0}, &s_out),
                );
            } else |_| {}
        } else |_| {}
        try testing.expect(!srv.is_complete());
        try testing.expectEqual(ServerState.failed, srv.state);
    }
}
