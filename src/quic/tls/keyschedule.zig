//! TLS 1.3 over QUIC key schedule, SHA-256 transcript, Finished MAC, and RFC 8446 exporter.
//!
//! Targets `TLS_AES_128_GCM_SHA256` (`0x1301`) with zero heap allocation, zero I/O, and
//! explicit caller-driven state transitions. Produces 32-byte traffic secrets compatible with
//! `quic_wire_crypto.derive_packet_keys` and RFC 9001 Section 5.
//!
//! Provenance & licenses:
//! - Key schedule formulas, HKDF-Expand-Label layout, Finished MAC, and RFC 8446 Section 7.5
//!   keying-material exporter follow IETF RFC 8446 (August 2018), published under the IETF
//!   Trust Legal Provisions / Simplified BSD License.
//! - QUIC key update label `"quic ku"` follows IETF RFC 9001 Section 6.1 (May 2021).
//! - Known-answer test vectors follow IETF RFC 8448 Section 3 (November 2018) and
//!   `zakura-quic` (`EXPERIMENTAL-zakura-quic-shared-id`, MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const timing_safe = std.crypto.timing_safe;

/// Byte length of SHA-256 digests and TLS 1.3 SHA-256 traffic secrets.
pub const secret_bytes: u32 = 32;
pub const hash_bytes: u32 = 32;

/// TLS 1.3 cipher suite `TLS_AES_128_GCM_SHA256` (RFC 8446 Appendix B.4).
pub const cipher_suite_aes_128_gcm_sha256: u16 = 0x1301;

/// Maximum lengths accepted by RFC 8446 Section 7.1 `HKDF-Expand-Label` for SHA-256.
pub const max_label_bytes: u32 = 249;
pub const max_context_bytes: u32 = 255;
pub const max_expand_bytes: u32 = 255;
pub const max_shared_secret_bytes: u32 = 64;

/// SHA-256 digest of the empty byte sequence `""` (RFC 8446 Section 7.1).
pub const empty_sha256 = [hash_bytes]u8{
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
    0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
    0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
};

const zero_secret = [_]u8{0} ** secret_bytes;
const tls13_label_prefix = "tls13 ";

comptime {
    assert(Sha256.digest_length == hash_bytes);
    assert(HmacSha256.mac_length == secret_bytes);
    assert(HkdfSha256.prk_length == secret_bytes);
    assert(tls13_label_prefix.len + max_label_bytes == 255);
    assert(max_shared_secret_bytes >= 64);
}

/// QUIC encryption levels matching `quic_wire_frame.PacketSpace` discriminants.
pub const EncryptionLevel = enum(u8) {
    initial = 0,
    handshake = 1,
    application = 2,
};

/// Explicit error set for TLS 1.3 key schedule, MAC verification, and exporter operations.
pub const KeyScheduleError = error{
    ContextTooLong,
    EmptySharedSecret,
    InvalidLabelLength,
    InvalidOutputLength,
    InvalidStage,
    InvalidVerifyData,
    SharedSecretTooLong,
};

/// Paired client-write and server-write 32-byte traffic secrets for one QUIC encryption level.
pub const TrafficSecrets = struct {
    client: [secret_bytes]u8,
    server: [secret_bytes]u8,
};

/// Progression stage of the TLS 1.3 key schedule state machine.
pub const Stage = enum(u8) {
    initial = 0,
    handshake_ready = 1,
    application_ready = 2,
};

/// Streaming SHA-256 handshake transcript (RFC 8446 Section 4.4.1, no TCP record headers).
pub const Transcript = struct {
    hasher: Sha256,
    bytes_hashed: u64,

    /// Initializes an empty SHA-256 transcript.
    pub fn init() Transcript {
        const transcript = Transcript{
            .hasher = Sha256.init(.{}),
            .bytes_hashed = 0,
        };
        assert(transcript.bytes_hashed == 0);
        assert(Sha256.digest_length == hash_bytes);
        return transcript;
    }

    /// Appends raw TLS handshake message bytes (`msg_type || uint24_len || body`).
    pub fn update(self: *Transcript, data: []const u8) void {
        const before = self.bytes_hashed;
        self.hasher.update(data);
        self.bytes_hashed += @as(u64, @intCast(data.len));
        assert(self.bytes_hashed >= before);
        assert(self.bytes_hashed - before == data.len);
    }

    /// Returns the SHA-256 digest of all transcript bytes hashed so far without mutating state.
    pub fn current_hash(self: *const Transcript) [hash_bytes]u8 {
        var copy = self.hasher;
        var digest: [hash_bytes]u8 = undefined;
        copy.final(&digest);
        if (self.bytes_hashed == 0) {
            assert(std.mem.eql(u8, &digest, &empty_sha256));
        }
        assert(digest.len == hash_bytes);
        return digest;
    }
};

/// Computes `HKDF-Extract(salt, ikm)` with SHA-256 (RFC 5869 Section 2.2).
pub fn hkdf_extract(salt: []const u8, ikm: []const u8) [secret_bytes]u8 {
    assert(salt.len > 0);
    assert(ikm.len > 0);
    const prk = HkdfSha256.extract(salt, ikm);
    assert(prk.len == secret_bytes);
    return prk;
}

/// Computes `HKDF-Expand-Label(secret, label, context, out.len)` (RFC 8446 Section 7.1).
pub fn hkdf_expand_label(
    out: []u8,
    secret: [secret_bytes]u8,
    label: []const u8,
    context: []const u8,
) KeyScheduleError!void {
    if (out.len == 0) return error.InvalidOutputLength;
    if (out.len > max_expand_bytes) return error.InvalidOutputLength;
    if (label.len == 0) return error.InvalidLabelLength;
    if (label.len > max_label_bytes) return error.InvalidLabelLength;
    if (context.len > max_context_bytes) return error.ContextTooLong;

    const full_label_len: u8 = @intCast(tls13_label_prefix.len + label.len);
    const out_len_u16: u16 = @intCast(out.len);
    const ctx_len_u8: u8 = @intCast(context.len);

    var info_buf: [2 + 1 + 255 + 1 + 255]u8 = undefined;
    std.mem.writeInt(u16, info_buf[0..2], out_len_u16, .big);
    info_buf[2] = full_label_len;
    @memcpy(info_buf[3 .. 3 + tls13_label_prefix.len], tls13_label_prefix);
    const label_start: u32 = 3 + tls13_label_prefix.len;
    const ctx_len_pos: u32 = 3 + @as(u32, full_label_len);
    @memcpy(info_buf[label_start..ctx_len_pos], label);
    info_buf[ctx_len_pos] = ctx_len_u8;
    const ctx_start: u32 = ctx_len_pos + 1;
    const total_len: u32 = ctx_start + @as(u32, ctx_len_u8);
    if (context.len > 0) {
        @memcpy(info_buf[ctx_start..total_len], context);
    }

    assert(total_len <= info_buf.len);
    assert(total_len == 4 + @as(u32, full_label_len) + @as(u32, ctx_len_u8));
    HkdfSha256.expand(out, info_buf[0..total_len], secret);
}

/// Computes `Derive-Secret(secret, label, transcript_hash)` with SHA-256 (RFC 8446 Section 7.1).
pub fn derive_secret(
    secret: [secret_bytes]u8,
    label: []const u8,
    transcript_hash: [hash_bytes]u8,
) [secret_bytes]u8 {
    assert(label.len > 0);
    assert(label.len <= max_label_bytes);
    var out: [secret_bytes]u8 = undefined;
    hkdf_expand_label(&out, secret, label, &transcript_hash) catch unreachable;
    return out;
}

/// Derives `finished_key = HKDF-Expand-Label(base_secret, "finished", "", 32)` (RFC 8446 §4.4.4).
pub fn derive_finished_key(base_secret: [secret_bytes]u8) [secret_bytes]u8 {
    var finished_key: [secret_bytes]u8 = undefined;
    hkdf_expand_label(&finished_key, base_secret, "finished", "") catch unreachable;
    assert(finished_key.len == secret_bytes);
    assert(!std.mem.eql(u8, &finished_key, &base_secret));
    return finished_key;
}

/// Computes `verify_data = HMAC-SHA256(finished_key, transcript_hash)` (RFC 8446 Section 4.4.4).
pub fn compute_verify_data(
    base_secret: [secret_bytes]u8,
    transcript_hash: [hash_bytes]u8,
) [secret_bytes]u8 {
    var finished_key = derive_finished_key(base_secret);
    defer std.crypto.secureZero(u8, &finished_key);
    var verify_data: [secret_bytes]u8 = undefined;
    HmacSha256.create(&verify_data, &transcript_hash, &finished_key);
    assert(verify_data.len == secret_bytes);
    assert(!std.mem.eql(u8, &verify_data, &finished_key));
    return verify_data;
}

/// Verifies a peer `Finished` MAC in constant time (RFC 8446 Section 4.4.4).
pub fn verify_finished(
    base_secret: [secret_bytes]u8,
    transcript_hash: [hash_bytes]u8,
    received: [secret_bytes]u8,
) KeyScheduleError!void {
    const expected = compute_verify_data(base_secret, transcript_hash);
    assert(expected.len == received.len);
    if (!timing_safe.eql([secret_bytes]u8, expected, received)) {
        return error.InvalidVerifyData;
    }
    assert(std.mem.eql(u8, &expected, &received));
}

/// Derives the next 1-RTT QUIC traffic secret for key updates (`"quic ku"`, RFC 9001 §6.1).
pub fn derive_next_quic_secret(current_secret: [secret_bytes]u8) [secret_bytes]u8 {
    var next_secret: [secret_bytes]u8 = undefined;
    hkdf_expand_label(&next_secret, current_secret, "quic ku", "") catch unreachable;
    assert(next_secret.len == secret_bytes);
    assert(!std.mem.eql(u8, &next_secret, &current_secret));
    return next_secret;
}

/// Exports keying material from `exporter_master_secret` (RFC 8446 Section 7.5).
pub fn export_keying_material(
    exporter_master_secret: [secret_bytes]u8,
    label: []const u8,
    context: []const u8,
    out: []u8,
) KeyScheduleError!void {
    if (out.len == 0) return error.InvalidOutputLength;
    if (out.len > max_expand_bytes) return error.InvalidOutputLength;
    if (label.len == 0) return error.InvalidLabelLength;
    if (label.len > max_label_bytes) return error.InvalidLabelLength;

    var ctx_hash: [hash_bytes]u8 = undefined;
    Sha256.hash(context, &ctx_hash, .{});
    var derived = derive_secret(exporter_master_secret, label, empty_sha256);
    defer std.crypto.secureZero(u8, &derived);
    assert(ctx_hash.len == hash_bytes);
    assert(derived.len == secret_bytes);
    try hkdf_expand_label(out, derived, "exporter", &ctx_hash);
}

/// Stateful TLS 1.3 SHA-256 key schedule (no PSK / no 0-RTT, RFC 8446 Section 7.1).
pub const KeySchedule = struct {
    stage: Stage,
    early_secret: [secret_bytes]u8,
    handshake_secret: [secret_bytes]u8,
    master_secret: [secret_bytes]u8,
    handshake_traffic: TrafficSecrets,
    application_traffic: TrafficSecrets,
    exporter_master_secret: [secret_bytes]u8,

    /// Initializes the key schedule and computes the non-PSK Early Secret.
    pub fn init() KeySchedule {
        const early = hkdf_extract(&zero_secret, &zero_secret);
        assert(early.len == secret_bytes);
        assert(!std.mem.eql(u8, &early, &zero_secret));
        return KeySchedule{
            .stage = .initial,
            .early_secret = early,
            .handshake_secret = zero_secret,
            .master_secret = zero_secret,
            .handshake_traffic = .{ .client = zero_secret, .server = zero_secret },
            .application_traffic = .{ .client = zero_secret, .server = zero_secret },
            .exporter_master_secret = zero_secret,
        };
    }

    /// Advances from `.initial` to `.handshake_ready` using `shared_secret` and `Hash(CH || SH)`.
    pub fn derive_handshake_secrets(
        self: *KeySchedule,
        shared_secret: []const u8,
        ch_sh_hash: [hash_bytes]u8,
    ) KeyScheduleError!TrafficSecrets {
        if (self.stage != .initial) return error.InvalidStage;
        if (shared_secret.len == 0) return error.EmptySharedSecret;
        if (shared_secret.len > max_shared_secret_bytes) return error.SharedSecretTooLong;

        var derived = derive_secret(self.early_secret, "derived", empty_sha256);
        defer std.crypto.secureZero(u8, &derived);
        self.handshake_secret = hkdf_extract(&derived, shared_secret);
        self.handshake_traffic = .{
            .client = derive_secret(self.handshake_secret, "c hs traffic", ch_sh_hash),
            .server = derive_secret(self.handshake_secret, "s hs traffic", ch_sh_hash),
        };
        self.stage = .handshake_ready;
        assert(self.stage == .handshake_ready);
        assert(!std.mem.eql(u8, &self.handshake_traffic.client, &self.handshake_traffic.server));
        return self.handshake_traffic;
    }

    /// Advances from `.handshake_ready` to `.application_ready` using `Hash(CH .. ServerFinished)`.
    pub fn derive_application_secrets(
        self: *KeySchedule,
        server_finished_hash: [hash_bytes]u8,
    ) KeyScheduleError!TrafficSecrets {
        if (self.stage != .handshake_ready) return error.InvalidStage;

        var derived = derive_secret(self.handshake_secret, "derived", empty_sha256);
        defer std.crypto.secureZero(u8, &derived);
        self.master_secret = hkdf_extract(&derived, &zero_secret);
        self.application_traffic = .{
            .client = derive_secret(self.master_secret, "c ap traffic", server_finished_hash),
            .server = derive_secret(self.master_secret, "s ap traffic", server_finished_hash),
        };
        self.exporter_master_secret = derive_secret(
            self.master_secret,
            "exp master",
            server_finished_hash,
        );
        self.stage = .application_ready;
        assert(self.stage == .application_ready);
        assert(
            !std.mem.eql(u8, &self.application_traffic.client, &self.application_traffic.server),
        );
        return self.application_traffic;
    }

    /// Rotates both 1-RTT QUIC application traffic secrets using `"quic ku"` (RFC 9001 §6.1).
    pub fn rotate_application_secrets(self: *KeySchedule) KeyScheduleError!TrafficSecrets {
        if (self.stage != .application_ready) return error.InvalidStage;
        const old_client = self.application_traffic.client;
        const old_server = self.application_traffic.server;
        self.application_traffic.client = derive_next_quic_secret(old_client);
        self.application_traffic.server = derive_next_quic_secret(old_server);
        assert(!std.mem.eql(u8, &self.application_traffic.client, &old_client));
        assert(!std.mem.eql(u8, &self.application_traffic.server, &old_server));
        return self.application_traffic;
    }

    /// Zeroizes all stored secrets in place.
    pub fn wipe(self: *KeySchedule) void {
        std.crypto.secureZero(u8, &self.early_secret);
        std.crypto.secureZero(u8, &self.handshake_secret);
        std.crypto.secureZero(u8, &self.master_secret);
        std.crypto.secureZero(u8, &self.handshake_traffic.client);
        std.crypto.secureZero(u8, &self.handshake_traffic.server);
        std.crypto.secureZero(u8, &self.application_traffic.client);
        std.crypto.secureZero(u8, &self.application_traffic.server);
        std.crypto.secureZero(u8, &self.exporter_master_secret);
        assert(std.mem.eql(u8, &self.master_secret, &zero_secret));
        assert(std.mem.eql(u8, &self.handshake_secret, &zero_secret));
    }
};

const testing = std.testing;

fn hex32(comptime hex: *const [64]u8) [32]u8 {
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

test "RFC 8448 Section 3 exact TLS 1.3 SHA-256 key schedule and Finished KATs" {
    var ks = KeySchedule.init();
    const exp_early = hex32("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");
    try testing.expectEqualSlices(u8, &exp_early, &ks.early_secret);

    const shared = hex32("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
    const ch_sh = hex32("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
    const hs_traffic = try ks.derive_handshake_secrets(&shared, ch_sh);

    const exp_hs = hex32("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac");
    const exp_c_hs = hex32("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21");
    const exp_s_hs = hex32("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38");
    try testing.expectEqualSlices(u8, &exp_hs, &ks.handshake_secret);
    try testing.expectEqualSlices(u8, &exp_c_hs, &hs_traffic.client);
    try testing.expectEqualSlices(u8, &exp_s_hs, &hs_traffic.server);

    const exp_s_fk = hex32("008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8");
    const exp_c_fk = hex32("b80ad01015fb2f0bd65ff7d4da5d6bf83f84821d1f87fdc7d3c75b5a7b42d9c4");
    try testing.expectEqualSlices(u8, &exp_s_fk, &derive_finished_key(hs_traffic.server));
    try testing.expectEqualSlices(u8, &exp_c_fk, &derive_finished_key(hs_traffic.client));

    const sf_hash = hex32("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");
    const app_traffic = try ks.derive_application_secrets(sf_hash);
    const exp_ms = hex32("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919");
    const exp_c_ap = hex32("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5");
    const exp_s_ap = hex32("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643");
    const exp_em = hex32("fe22f881176eda18eb8f44529e6792c50c9a3f89452f68d8ae311b4309d3cf50");
    try testing.expectEqualSlices(u8, &exp_ms, &ks.master_secret);
    try testing.expectEqualSlices(u8, &exp_c_ap, &app_traffic.client);
    try testing.expectEqualSlices(u8, &exp_s_ap, &app_traffic.server);
    try testing.expectEqualSlices(u8, &exp_em, &ks.exporter_master_secret);

    const exp_c_vd = hex32("a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61");
    const c_vd = compute_verify_data(hs_traffic.client, sf_hash);
    try testing.expectEqualSlices(u8, &exp_c_vd, &c_vd);
    try verify_finished(hs_traffic.client, sf_hash, c_vd);

    var tampered = c_vd;
    tampered[0] ^= 0x01;
    try testing.expectError(
        error.InvalidVerifyData,
        verify_finished(hs_traffic.client, sf_hash, tampered),
    );
}

test "RFC 8446 exporter, QUIC key update, transcript, and error guards" {
    var transcript = Transcript.init();
    try testing.expectEqualSlices(u8, &empty_sha256, &transcript.current_hash());
    transcript.update("abc");
    var direct: [32]u8 = undefined;
    Sha256.hash("abc", &direct, .{});
    try testing.expectEqualSlices(u8, &direct, &transcript.current_hash());
    try testing.expectEqual(@as(u64, 3), transcript.bytes_hashed);

    var ks = KeySchedule.init();
    const shared = hex32("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
    const ch_sh = hex32("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
    const sf_hash = hex32("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");

    try testing.expectError(error.InvalidStage, ks.derive_application_secrets(sf_hash));
    try testing.expectError(error.InvalidStage, ks.rotate_application_secrets());
    try testing.expectError(error.EmptySharedSecret, ks.derive_handshake_secrets(&.{}, ch_sh));

    _ = try ks.derive_handshake_secrets(&shared, ch_sh);
    try testing.expectError(error.InvalidStage, ks.derive_handshake_secrets(&shared, ch_sh));
    _ = try ks.derive_application_secrets(sf_hash);

    // Zakura shared_id exporter KAT (RFC 8446 Section 7.5).
    var shared_id: [16]u8 = undefined;
    try export_keying_material(
        ks.exporter_master_secret,
        "EXPERIMENTAL-zakura-quic-shared-id",
        "",
        &shared_id,
    );
    var exp_id: [16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&exp_id, "840f3535faf43f569a67c17eccdbe440");
    try testing.expectEqualSlices(u8, &exp_id, &shared_id);

    // RFC 9001 Section 6.1 QUIC key update KAT.
    const next_app = try ks.rotate_application_secrets();
    const exp_c_next = hex32("e8968a8bb9af73b8ce7f6a596e090280fca2568b111277375a35fb20299e5bc4");
    try testing.expectEqualSlices(u8, &exp_c_next, &next_app.client);

    var tiny: [0]u8 = .{};
    try testing.expectError(
        error.InvalidOutputLength,
        hkdf_expand_label(&tiny, ks.master_secret, "finished", ""),
    );
    var one: [1]u8 = undefined;
    try testing.expectError(
        error.InvalidLabelLength,
        hkdf_expand_label(&one, ks.master_secret, "", ""),
    );

    // 64-byte hybrid X25519MLKEM1024 shared secret succeeds; 65-byte fails closed.
    var ks_hybrid = KeySchedule.init();
    const hybrid_ss = [_]u8{0x5a} ** max_shared_secret_bytes;
    _ = try ks_hybrid.derive_handshake_secrets(&hybrid_ss, ch_sh);
    var ks_over = KeySchedule.init();
    const oversized_ss = [_]u8{0x5a} ** (max_shared_secret_bytes + 1);
    try testing.expectError(
        error.SharedSecretTooLong,
        ks_over.derive_handshake_secrets(&oversized_ss, ch_sh),
    );

    ks.wipe();
    try testing.expectEqualSlices(u8, &zero_secret, &ks.application_traffic.client);
    try testing.expectEqualSlices(u8, &zero_secret, &ks.exporter_master_secret);
}
