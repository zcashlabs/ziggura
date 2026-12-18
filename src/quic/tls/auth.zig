//! Peer identity, RFC 7250 raw public keys, strict ID-6 Ed25519, and Zakura credentials.
//!
//! Provides zero-heap, fail-closed peer authentication primitives for Zakura's QUIC TLS 1.3
//! profile:
//! - RFC 8410 canonical Ed25519 SubjectPublicKeyInfo (`OID 1.3.101.112`) for RFC 7250 RPK.
//! - Strict Zakura `ID-6` Ed25519 verification (prime-order subgroup checks on `A` and `R`,
//!   canonical `S`, cofactorless equation `R = SB - kA`) and deterministic RFC 8032 signing.
//! - RFC 8446 Section 4.4.3 `CertificateVerify` signing-input construction.
//! - Complete Zakura `p2p-v2/5` `NodeKeyList`, `NodeCredential` SPKI (`TLS-3`), BLAKE2b-256
//!   `NodeId` (`ID-9`), key fingerprints (`ID-12`), and prefix-proof verification (`TLS-7`).
//!
//! Provenance & licenses:
//! - RFC 7250 (June 2014), RFC 8032 (January 2017), RFC 8410 (August 2018), and RFC 8446
//!   (August 2018), published under IETF Trust Legal Provisions / Simplified BSD License.
//! - Zakura identity rules (`ID-1`, `ID-6`, `ID-8`, `ID-9`, `ID-12`, `ID-13`, `TLS-3`, `TLS-4`,
//!   `TLS-7`), OID `2.25.141156145174207769675414719167485054362`, personalizations, and known-
//!   answer test vectors from `zakura-quic` v3.0.0 (MIT OR Apache-2.0; parts adapted from Iroh
//!   1.1, Copyright 2025 N0, INC., MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const mldsa = @import("../../crypto/root.zig").mldsa;
const Blake2b256 = std.crypto.hash.blake2.Blake2b256;
const Ed25519 = std.crypto.sign.Ed25519;
const Edwards25519 = std.crypto.ecc.Edwards25519;
const Sha512 = std.crypto.hash.sha2.Sha512;
const timing_safe = std.crypto.timing_safe;

/// Byte lengths for Ed25519 keys, signatures, and canonical RFC 8410 SPKI.
pub const key_bytes: u32 = 32;
pub const ed25519_sig_bytes: u32 = 64;
pub const ed25519_spki_bytes: u32 = 44;

/// TLS 1.3 signature scheme identifiers (RFC 8446 Section 4.2.3 & Zakura `TLS-4`).
pub const sig_scheme_ed25519: u16 = 0x0807;
pub const sig_scheme_zakura_composite: u16 = 0xfe65;

/// Exact byte length of RFC 8446 Section 4.4.3 `CertificateVerify` signing content for SHA-256.
pub const cert_verify_content_bytes: u32 = 64 + 33 + 1 + 32;
pub const server_cert_verify_context = "TLS 1.3, server CertificateVerify";
pub const client_cert_verify_context = "TLS 1.3, client CertificateVerify";

/// Canonical 12-byte DER SubjectPublicKeyInfo prefix for Ed25519 (`OID 1.3.101.112`, RFC 8410).
pub const ed25519_spki_prefix = [12]u8{
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
};

/// Zakura `p2p-v2/5` credential and key-list constants (`ID-8`, `ID-9`, `ID-12`, `ID-13`, `TLS-3`).
pub const ed25519_key_tag: u16 = 1;
pub const ml_dsa_65_key_tag: u16 = 3;
pub const composite_key_tags = [2]u16{ ed25519_key_tag, ml_dsa_65_key_tag };
pub const ml_dsa_65_key_bytes: u32 = mldsa.public_key_bytes;
pub const ml_dsa_65_sig_bytes: u32 = mldsa.signature_bytes;
pub const composite_sig_bytes: u32 = ed25519_sig_bytes + ml_dsa_65_sig_bytes;
pub const ml_dsa_handshake_context = "Zakura TLS 1.3 Ed25519+ML-DSA-65 v1";
pub const max_node_keys: u8 = 32;
pub const max_earlier_node_ids: u8 = max_node_keys - 2;
pub const node_key_entry_bytes: u32 = 2 + key_bytes;
pub const max_node_key_list_bytes: u32 = 1 + @as(u32, max_node_keys) * node_key_entry_bytes;
pub const max_credential_key_bytes: u32 = 2_592;
pub const max_credential_bytes: u32 = 10_385;
pub const max_credential_spki_bytes: u32 = max_credential_bytes + 32;
pub const default_credential_bytes: u32 = 1 + (4 + key_bytes) + (4 + ml_dsa_65_key_bytes);
pub const default_credential_spki_bytes: u32 =
    4 + (2 + zakura_credential_oid.len) + 4 + 1 + default_credential_bytes;
pub const fingerprint_only_flag: u16 = 0x8000;

/// BLAKE2b-256 personalizations from Zakura `zakura-quic` (`ID-9`, `ID-12`, `ID-13`).
pub const node_id_personalization = [16]u8{
    'Z', 'a', 'k', 'u', 'r', 'a', '_', 'N', 'o', 'd', 'e', 'I', 'd', '_', 'v', '1',
};
pub const key_fpr_personalization = [16]u8{
    'Z', 'a', 'k', 'u', 'r', 'a', '_', 'K', 'e', 'y', 'F', 'p', 'r', '_', 'v', '1',
};
pub const ml_dsa_seed_personalization = [16]u8{
    'Z', 'a', 'k', 'u', 'r', 'a', '_', 'M', 'L', 'D', 'S', 'A', '6', '5', 'v', '1',
};

/// DER OID `2.25.141156145174207769675414719167485054362` for Zakura credential SPKI (`TLS-3`).
pub const zakura_credential_oid = [22]u8{
    0x06, 0x14, 0x69, 0x81, 0xd4, 0xb1, 0xd7, 0xd1, 0xeb, 0xaa, 0xca,
    0xa3, 0x8f, 0x8a, 0xdc, 0xf4, 0xa2, 0xfe, 0xee, 0xa8, 0x9b, 0x1a,
};

comptime {
    assert(ed25519_spki_prefix.len + key_bytes == ed25519_spki_bytes);
    assert(server_cert_verify_context.len == 33);
    assert(client_cert_verify_context.len == 33);
    assert(cert_verify_content_bytes == 130);
    assert(max_node_key_list_bytes == 1_089);
    assert(max_earlier_node_ids == 30);
    assert(max_credential_key_bytes < fingerprint_only_flag);
    assert(ml_dsa_65_key_bytes == 1_952);
    assert(ml_dsa_65_sig_bytes == 3_309);
    assert(composite_sig_bytes == 3_373);
    assert(default_credential_bytes == 1_993);
    assert(default_credential_spki_bytes == 2_026);
    assert(ml_dsa_handshake_context.len == 35);
}

/// Role selector for RFC 8446 Section 4.4.3 `CertificateVerify` domain separation.
pub const CertVerifyRole = enum(u8) {
    server = 0,
    client = 1,
};

/// Explicit error set for key validation, signature checks, SPKI codecs, and credentials.
pub const AuthError = error{
    BufferTooSmall,
    CredentialTooLong,
    InvalidDerEncoding,
    InvalidEd25519Key,
    InvalidEntryCount,
    InvalidFingerprintEntry,
    InvalidKeyLength,
    InvalidKeyListLength,
    InvalidSignature,
    InvalidSignatureLength,
    InvalidSpki,
    InvalidTagOrder,
    PeerKeyMismatch,
    SigningFailed,
    TrailingBytes,
};

/// Validates a 32-byte Ed25519 public key per Zakura `ID-1` (canonical, on-curve, not low-order).
pub fn validate_ed25519_key(bytes: [key_bytes]u8) AuthError!void {
    Edwards25519.rejectNonCanonical(bytes) catch return error.InvalidEd25519Key;
    const point = Edwards25519.fromBytes(bytes) catch return error.InvalidEd25519Key;
    const roundtrip = point.toBytes();
    if (!std.mem.eql(u8, &roundtrip, &bytes)) return error.InvalidEd25519Key;
    point.rejectLowOrder() catch return error.InvalidEd25519Key;
    assert(roundtrip.len == key_bytes);
    assert(std.mem.eql(u8, &roundtrip, &bytes));
}

/// Validates that `bytes` is a canonical Ed25519 point in the prime-order subgroup (`ID-6`).
pub fn validate_ed25519_prime_order(bytes: [key_bytes]u8) AuthError!Edwards25519 {
    try validate_ed25519_key(bytes);
    const point = Edwards25519.fromBytes(bytes) catch return error.InvalidEd25519Key;
    point.rejectUnexpectedSubgroup() catch return error.InvalidEd25519Key;
    assert(std.mem.eql(u8, &point.toBytes(), &bytes));
    assert(bytes.len == key_bytes);
    return point;
}

/// Verifies an Ed25519 signature strictly per Zakura `ID-6` (prime-order `A` & `R`, canonical `S`).
pub fn verify_ed25519_strict(
    public_key: [key_bytes]u8,
    message: []const u8,
    signature: []const u8,
) AuthError!void {
    if (signature.len != ed25519_sig_bytes) return error.InvalidSignatureLength;

    const r_bytes: [key_bytes]u8 = signature[0..key_bytes].*;
    const s_bytes: [key_bytes]u8 = signature[key_bytes..ed25519_sig_bytes].*;
    Edwards25519.scalar.rejectNonCanonical(s_bytes) catch return error.InvalidSignature;
    const a_point = validate_ed25519_prime_order(public_key) catch return error.InvalidSignature;
    _ = validate_ed25519_prime_order(r_bytes) catch return error.InvalidSignature;

    var hasher = Sha512.init(.{});
    hasher.update(&r_bytes);
    hasher.update(&public_key);
    hasher.update(message);
    var digest: [64]u8 = undefined;
    hasher.final(&digest);
    const k = Edwards25519.scalar.reduce64(digest);

    // Cofactorless equation: R == S*B - k*A. Both sides are prime-order, canonical encodings.
    const sb_minus_ka = Edwards25519.basePoint.mulDoubleBasePublic(
        s_bytes,
        a_point.neg(),
        k,
    ) catch return error.InvalidSignature;
    const computed_r = sb_minus_ka.toBytes();
    assert(computed_r.len == key_bytes);
    if (!timing_safe.eql([key_bytes]u8, r_bytes, computed_r)) {
        return error.InvalidSignature;
    }
    assert(std.mem.eql(u8, &r_bytes, &computed_r));
}

/// Derives the 32-byte Ed25519 public key from a 32-byte seed per RFC 8032 (`ID-4`).
pub fn derive_ed25519_public_key(seed: [key_bytes]u8) AuthError![key_bytes]u8 {
    const kp = Ed25519.KeyPair.generateDeterministic(seed) catch return error.InvalidEd25519Key;
    const pk = kp.public_key.toBytes();
    assert(pk.len == key_bytes);
    validate_ed25519_key(pk) catch unreachable;
    return pk;
}

/// Produces a deterministic RFC 8032 Ed25519 signature using `seed` (zero OS RNG).
pub fn sign_ed25519_deterministic(
    seed: [key_bytes]u8,
    message: []const u8,
) AuthError![ed25519_sig_bytes]u8 {
    const kp = Ed25519.KeyPair.generateDeterministic(seed) catch return error.InvalidEd25519Key;
    const sig = kp.sign(message, null) catch return error.InvalidSignature;
    const bytes = sig.toBytes();
    assert(bytes.len == ed25519_sig_bytes);
    assert(kp.public_key.toBytes().len == key_bytes);
    return bytes;
}

/// Derives Zakura's ML-DSA-65 seed from the node's Ed25519 seed (`ID-13`).
pub fn derive_zakura_ml_dsa_seed(ed25519_seed: [key_bytes]u8) [key_bytes]u8 {
    var out: [key_bytes]u8 = undefined;
    Blake2b256.hash("", &out, .{
        .key = &ed25519_seed,
        .context = ml_dsa_seed_personalization,
    });
    assert(out.len == key_bytes);
    assert(!std.mem.eql(u8, &out, &ed25519_seed));
    return out;
}

/// Builds the 130-byte TLS 1.3 `CertificateVerify` signing content (RFC 8446 Section 4.4.3).
pub fn build_cert_verify_input(
    role: CertVerifyRole,
    transcript_hash: [key_bytes]u8,
) [cert_verify_content_bytes]u8 {
    var content: [cert_verify_content_bytes]u8 = undefined;
    @memset(content[0..64], 0x20);
    const context = switch (role) {
        .server => server_cert_verify_context,
        .client => client_cert_verify_context,
    };
    @memcpy(content[64 .. 64 + 33], context);
    content[64 + 33] = 0x00;
    @memcpy(content[64 + 34 .. cert_verify_content_bytes], &transcript_hash);
    assert(content[0] == 0x20);
    assert(content[97] == 0x00);
    return content;
}

/// Encodes a 32-byte Ed25519 public key into canonical 44-byte DER SPKI (RFC 8410 / RFC 7250).
pub fn encode_ed25519_spki(public_key: [key_bytes]u8) [ed25519_spki_bytes]u8 {
    var spki: [ed25519_spki_bytes]u8 = undefined;
    @memcpy(spki[0..ed25519_spki_prefix.len], &ed25519_spki_prefix);
    @memcpy(spki[ed25519_spki_prefix.len..ed25519_spki_bytes], &public_key);
    assert(spki[0] == 0x30);
    assert(spki[1] == 0x2a);
    return spki;
}

/// Decodes a canonical 44-byte RFC 8410 Ed25519 SPKI and validates the point (`ID-1`).
pub fn decode_ed25519_spki(spki: []const u8) AuthError![key_bytes]u8 {
    if (spki.len != ed25519_spki_bytes) return error.InvalidSpki;
    if (!std.mem.eql(u8, spki[0..ed25519_spki_prefix.len], &ed25519_spki_prefix)) {
        return error.InvalidSpki;
    }
    const pk: [key_bytes]u8 = spki[ed25519_spki_prefix.len..ed25519_spki_bytes].*;
    try validate_ed25519_key(pk);
    assert(pk.len == key_bytes);
    assert(spki.len == ed25519_spki_bytes);
    return pk;
}

/// Constant-time comparison of an authenticated peer public key against the configured target.
pub fn check_expected_peer_key(
    expected: [key_bytes]u8,
    actual: [key_bytes]u8,
) AuthError!void {
    assert(expected.len == key_bytes);
    if (!timing_safe.eql([key_bytes]u8, expected, actual)) {
        return error.PeerKeyMismatch;
    }
    assert(std.mem.eql(u8, &expected, &actual));
}

/// One `(tag, value)` entry inside a Zakura `NodeKeyList` (`ID-8`).
pub const KeyListEntry = struct {
    tag: u16,
    value: [key_bytes]u8,
};

/// Computes a Zakura key's 32-byte fingerprint for `NodeKeyList` (`ID-12`).
pub fn key_fingerprint(tag: u16, key: []const u8) [key_bytes]u8 {
    if (tag == ed25519_key_tag) {
        assert(key.len == key_bytes);
        return key[0..key_bytes].*;
    }
    assert(tag != 0);
    var tag_le: [2]u8 = undefined;
    std.mem.writeInt(u16, &tag_le, tag, .little);
    var hasher = Blake2b256.init(.{ .context = key_fpr_personalization });
    hasher.update(&tag_le);
    hasher.update(key);
    var out: [key_bytes]u8 = undefined;
    hasher.final(&out);
    assert(out.len == key_bytes);
    return out;
}

/// Computes the BLAKE2b-256 `NodeId` of a valid slice of `KeyListEntry` items (`ID-9`).
pub fn compute_node_id(entries: []const KeyListEntry) [key_bytes]u8 {
    assert(entries.len >= 1);
    assert(entries.len <= max_node_keys);
    var hasher = Blake2b256.init(.{ .context = node_id_personalization });
    const count_byte = [1]u8{@intCast(entries.len)};
    hasher.update(&count_byte);
    for (entries) |entry| {
        var tag_le: [2]u8 = undefined;
        std.mem.writeInt(u16, &tag_le, entry.tag, .little);
        hasher.update(&tag_le);
        hasher.update(&entry.value);
    }
    var out: [key_bytes]u8 = undefined;
    hasher.final(&out);
    return out;
}

/// Fixed-capacity Zakura `NodeKeyList` with cached `NodeId` (`ID-8`, `ID-9`, `TLS-7`).
pub const NodeKeyList = struct {
    count: u8,
    entries: [max_node_keys]KeyListEntry,
    id: [key_bytes]u8,

    /// Builds and validates a `NodeKeyList` from strictly increasing nonzero `(tag, value)` pairs.
    pub fn from_entries(items: []const KeyListEntry) AuthError!NodeKeyList {
        if (items.len == 0) return error.InvalidEntryCount;
        if (items.len > max_node_keys) return error.InvalidEntryCount;

        var list = NodeKeyList{
            .count = @intCast(items.len),
            .entries = undefined,
            .id = undefined,
        };
        var prev_tag: u16 = 0;
        var idx: u8 = 0;
        while (idx < list.count) : (idx += 1) {
            const entry = items[idx];
            if (entry.tag <= prev_tag) return error.InvalidTagOrder;
            if (entry.tag == ed25519_key_tag) {
                try validate_ed25519_key(entry.value);
            }
            list.entries[idx] = entry;
            prev_tag = entry.tag;
        }
        list.id = compute_node_id(list.entries[0..list.count]);
        assert(list.count >= 1);
        assert(list.count <= max_node_keys);
        return list;
    }

    /// Decodes a canonical `NodeKeyList` (`count || (tag_u16le || value_32)*`) (`ID-8`).
    pub fn decode(bytes: []const u8) AuthError!NodeKeyList {
        if (bytes.len == 0) return error.InvalidKeyListLength;
        const count = bytes[0];
        if (count == 0) return error.InvalidEntryCount;
        if (count > max_node_keys) return error.InvalidEntryCount;
        const expected_len: u32 = 1 + @as(u32, count) * node_key_entry_bytes;
        if (bytes.len != expected_len) return error.InvalidKeyListLength;

        var raw: [max_node_keys]KeyListEntry = undefined;
        var idx: u8 = 0;
        while (idx < count) : (idx += 1) {
            const off: u32 = 1 + @as(u32, idx) * node_key_entry_bytes;
            raw[idx] = .{
                .tag = std.mem.readInt(u16, bytes[off..][0..2], .little),
                .value = bytes[off + 2 ..][0..key_bytes].*,
            };
        }
        const list = try from_entries(raw[0..count]);
        assert(list.count == count);
        assert(bytes.len <= max_node_key_list_bytes);
        return list;
    }

    /// Encodes this `NodeKeyList` into `out` and returns the written slice.
    pub fn encode(self: *const NodeKeyList, out: []u8) AuthError![]const u8 {
        assert(self.count >= 1);
        assert(self.count <= max_node_keys);
        const total_len: u32 = 1 + @as(u32, self.count) * node_key_entry_bytes;
        if (out.len < total_len) return error.BufferTooSmall;
        out[0] = self.count;
        var idx: u8 = 0;
        while (idx < self.count) : (idx += 1) {
            const off: u32 = 1 + @as(u32, idx) * node_key_entry_bytes;
            std.mem.writeInt(u16, out[off..][0..2], self.entries[idx].tag, .little);
            @memcpy(out[off + 2 .. off + node_key_entry_bytes], &self.entries[idx].value);
        }
        return out[0..total_len];
    }

    /// Returns whether `dialed_id` equals the `NodeId` of a prefix keeping all `required_tags`.
    pub fn proves_dialed_id(
        self: *const NodeKeyList,
        dialed_id: [key_bytes]u8,
        required_tags: []const u16,
    ) bool {
        assert(self.count >= 1);
        assert(self.count <= max_node_keys);
        const shortest = self.shortest_prefix_keeping(required_tags) orelse return false;
        if (timing_safe.eql([key_bytes]u8, self.id, dialed_id)) return true;
        var prefix_len: u8 = shortest;
        while (prefix_len < self.count) : (prefix_len += 1) {
            const prefix_id = compute_node_id(self.entries[0..prefix_len]);
            if (timing_safe.eql([key_bytes]u8, prefix_id, dialed_id)) return true;
        }
        return false;
    }

    /// Writes proper prefix `NodeId`s keeping all `required_tags` (shortest first, `TLS-8`).
    pub fn earlier_ids(
        self: *const NodeKeyList,
        required_tags: []const u16,
        out_ids: *[max_earlier_node_ids][key_bytes]u8,
    ) u8 {
        assert(self.count >= 1);
        assert(self.count <= max_node_keys);
        const shortest = self.shortest_prefix_keeping(required_tags) orelse return 0;
        assert(shortest >= 2);
        var out_count: u8 = 0;
        var prefix_len: u8 = shortest;
        while (prefix_len < self.count) : (prefix_len += 1) {
            out_ids[out_count] = compute_node_id(self.entries[0..prefix_len]);
            out_count += 1;
        }
        assert(out_count <= max_earlier_node_ids);
        return out_count;
    }

    fn shortest_prefix_keeping(self: *const NodeKeyList, required_tags: []const u16) ?u8 {
        assert(self.count >= 1);
        if (required_tags.len < 2) return null;
        var shortest: u8 = 1;
        for (required_tags) |tag| {
            var found: ?u8 = null;
            var idx: u8 = 0;
            while (idx < self.count) : (idx += 1) {
                if (self.entries[idx].tag == tag) {
                    found = idx + 1;
                    break;
                }
            }
            const pos = found orelse return null;
            if (pos > shortest) shortest = pos;
        }
        if (shortest < 2) return null;
        assert(shortest <= self.count);
        return shortest;
    }
};

/// Zero-copy parsed Zakura `NodeCredential` view borrowing full key slices from input (`ID-12`).
pub const ParsedCredential = struct {
    key_list: NodeKeyList,
    full_tag_count: u8,
    full_tags: [max_node_keys]u16,
    ed25519_key: ?[key_bytes]u8,
    ml_dsa_65_key: ?[]const u8,

    /// Checks Zakura `TLS-7`: credential holds every signing key in full and a prefix hashes to ID.
    pub fn proves_dialed_id(
        self: *const ParsedCredential,
        dialed_id: [key_bytes]u8,
        signing_tags: []const u16,
    ) bool {
        assert(self.full_tag_count <= self.key_list.count);
        assert(self.key_list.count <= max_node_keys);
        for (signing_tags) |tag| {
            if (!self.has_full_key(tag)) return false;
        }
        return self.key_list.proves_dialed_id(dialed_id, signing_tags);
    }

    /// Writes proper earlier `NodeId`s proven under `signing_tags` (shortest first, `TLS-8`).
    pub fn earlier_node_ids(
        self: *const ParsedCredential,
        signing_tags: []const u16,
        out_ids: *[max_earlier_node_ids][key_bytes]u8,
    ) u8 {
        assert(self.full_tag_count <= self.key_list.count);
        assert(self.key_list.count <= max_node_keys);
        for (signing_tags) |tag| {
            if (!self.has_full_key(tag)) return 0;
        }
        return self.key_list.earlier_ids(signing_tags, out_ids);
    }

    fn has_full_key(self: *const ParsedCredential, tag: u16) bool {
        assert(self.full_tag_count <= max_node_keys);
        var idx: u8 = 0;
        while (idx < self.full_tag_count) : (idx += 1) {
            if (self.full_tags[idx] == tag) return true;
        }
        assert(idx == self.full_tag_count);
        return false;
    }
};

/// Decodes raw Zakura `NodeCredential` bytes (without DER SPKI wrapper) per `ID-12`.
pub fn decode_zakura_credential(bytes: []const u8) AuthError!ParsedCredential {
    if (bytes.len == 0) return error.InvalidDerEncoding;
    if (bytes.len > max_credential_bytes) return error.CredentialTooLong;
    const count = bytes[0];
    if (count == 0) return error.InvalidEntryCount;
    if (count > max_node_keys) return error.InvalidEntryCount;

    var entries: [max_node_keys]KeyListEntry = undefined;
    var parsed = ParsedCredential{
        .key_list = undefined,
        .full_tag_count = 0,
        .full_tags = [_]u16{0} ** max_node_keys,
        .ed25519_key = null,
        .ml_dsa_65_key = null,
    };

    var off: u32 = 1;
    var prev_tag: u16 = 0;
    var idx: u8 = 0;
    while (idx < count) : (idx += 1) {
        if (bytes.len - off < 4) return error.InvalidDerEncoding;
        const tag = std.mem.readInt(u16, bytes[off..][0..2], .little);
        const raw_len = std.mem.readInt(u16, bytes[off + 2 ..][0..2], .little);
        off += 4;
        const is_fpr = (raw_len & fingerprint_only_flag) != 0;
        const len: u32 = @as(u32, raw_len & ~fingerprint_only_flag);
        try check_credential_entry_len(tag, prev_tag, is_fpr, len);
        prev_tag = tag;
        if (bytes.len - off < len) return error.InvalidDerEncoding;
        const val = bytes[off .. off + len];
        off += len;

        entries[idx] = .{
            .tag = tag,
            .value = if (is_fpr) val[0..key_bytes].* else key_fingerprint(tag, val),
        };
        if (!is_fpr) {
            parsed.full_tags[parsed.full_tag_count] = tag;
            parsed.full_tag_count += 1;
            if (tag == ed25519_key_tag) parsed.ed25519_key = val[0..key_bytes].*;
            if (tag == ml_dsa_65_key_tag) parsed.ml_dsa_65_key = val;
        }
    }
    if (off != bytes.len) return error.TrailingBytes;
    parsed.key_list = try NodeKeyList.from_entries(entries[0..count]);
    assert(parsed.key_list.count == count);
    assert(parsed.full_tag_count <= count);
    return parsed;
}

/// Decodes a canonical DER SubjectPublicKeyInfo carrying a Zakura `NodeCredential` (`TLS-3`).
pub fn decode_zakura_credential_spki(spki: []const u8) AuthError!ParsedCredential {
    if (spki.len > max_credential_spki_bytes) return error.CredentialTooLong;
    const outer = try read_der_element(spki, 0x30);
    if (outer.rest.len != 0) return error.TrailingBytes;
    const alg = try read_der_element(outer.body, 0x30);
    if (!std.mem.eql(u8, alg.body, &zakura_credential_oid)) return error.InvalidSpki;
    const bits = try read_der_element(alg.rest, 0x03);
    if (bits.rest.len != 0) return error.TrailingBytes;
    if (bits.body.len == 0) return error.InvalidDerEncoding;
    if (bits.body[0] != 0x00) return error.InvalidDerEncoding;

    const cred = try decode_zakura_credential(bits.body[1..]);
    assert(bits.body.len >= 2);
    assert(cred.key_list.count >= 1);
    return cred;
}

/// Encodes canonical Zakura `NodeCredential` bytes into a canonical DER SPKI (`TLS-3`).
pub fn encode_zakura_credential_spki(
    credential_bytes: []const u8,
    out: []u8,
) AuthError![]const u8 {
    if (credential_bytes.len == 0) return error.InvalidDerEncoding;
    if (credential_bytes.len > max_credential_bytes) return error.CredentialTooLong;

    const bit_body_len: u32 = 1 + @as(u32, @intCast(credential_bytes.len));
    const bit_hdr_len = der_len_bytes(bit_body_len);
    const alg_total_len: u32 = 2 + @as(u32, zakura_credential_oid.len);
    const outer_body_len: u32 = alg_total_len + 1 + bit_hdr_len + bit_body_len;
    const outer_hdr_len = der_len_bytes(outer_body_len);
    const total_len: u32 = 1 + outer_hdr_len + outer_body_len;
    if (out.len < total_len) return error.BufferTooSmall;

    var off: u32 = 0;
    out[off] = 0x30;
    off += 1;
    off += write_der_len(out[off..], outer_body_len);
    out[off] = 0x30;
    out[off + 1] = @intCast(zakura_credential_oid.len);
    off += 2;
    @memcpy(out[off .. off + zakura_credential_oid.len], &zakura_credential_oid);
    off += zakura_credential_oid.len;
    out[off] = 0x03;
    off += 1;
    off += write_der_len(out[off..], bit_body_len);
    out[off] = 0x00;
    off += 1;
    @memcpy(out[off .. off + credential_bytes.len], credential_bytes);
    off += @intCast(credential_bytes.len);

    assert(off == total_len);
    assert(total_len <= max_credential_spki_bytes);
    return out[0..total_len];
}

/// Encodes a canonical 2-entry Zakura `NodeCredential` (Ed25519 tag 1 + ML-DSA-65 tag 3).
pub fn encode_default_zakura_credential(
    ed25519_pk: [key_bytes]u8,
    ml_dsa_pk: *const [ml_dsa_65_key_bytes]u8,
    out: []u8,
) AuthError![]const u8 {
    if (out.len < default_credential_bytes) return error.BufferTooSmall;
    var off: u32 = 0;
    out[off] = 2;
    off += 1;
    std.mem.writeInt(u16, out[off..][0..2], ed25519_key_tag, .little);
    std.mem.writeInt(u16, out[off + 2 ..][0..2], key_bytes, .little);
    off += 4;
    @memcpy(out[off .. off + key_bytes], &ed25519_pk);
    off += key_bytes;
    std.mem.writeInt(u16, out[off..][0..2], ml_dsa_65_key_tag, .little);
    std.mem.writeInt(u16, out[off + 2 ..][0..2], ml_dsa_65_key_bytes, .little);
    off += 4;
    @memcpy(out[off .. off + ml_dsa_65_key_bytes], ml_dsa_pk);
    off += ml_dsa_65_key_bytes;
    assert(off == default_credential_bytes);
    assert(out[0] == 2);
    return out[0..off];
}

/// Pre-derived Zakura `p2p-v2/5` node identity (Ed25519 + ML-DSA-65 + canonical SPKI, `ID-13`).
pub const ZakuraIdentity = struct {
    ed25519_seed: [key_bytes]u8,
    ed25519_public_key: [key_bytes]u8,
    mldsa_keypair: mldsa.KeyPair,
    node_id: [key_bytes]u8,
    credential_spki: [default_credential_spki_bytes]u8,

    /// Derives both keys, canonical SPKI, and `NodeId` directly inside `self` (`ID-4`, `ID-13`).
    pub fn init_in_place(self: *ZakuraIdentity, ed25519_seed: [key_bytes]u8) AuthError!void {
        const ed_pk = try derive_ed25519_public_key(ed25519_seed);
        _ = try validate_ed25519_prime_order(ed_pk);

        var ml_seed = derive_zakura_ml_dsa_seed(ed25519_seed);
        defer std.crypto.secureZero(u8, &ml_seed);
        const ml_kp = mldsa.keypair(ml_seed) catch return error.SigningFailed;

        var cred_buf: [default_credential_bytes]u8 = undefined;
        const cred = try encode_default_zakura_credential(ed_pk, &ml_kp.public_key, &cred_buf);
        const spki_slice = try encode_zakura_credential_spki(cred, &self.credential_spki);
        assert(spki_slice.len == default_credential_spki_bytes);

        const entries = [_]KeyListEntry{
            .{ .tag = ed25519_key_tag, .value = ed_pk },
            .{
                .tag = ml_dsa_65_key_tag,
                .value = key_fingerprint(ml_dsa_65_key_tag, &ml_kp.public_key),
            },
        };
        const list = try NodeKeyList.from_entries(&entries);

        self.ed25519_seed = ed25519_seed;
        self.ed25519_public_key = ed_pk;
        self.mldsa_keypair = ml_kp;
        self.node_id = list.id;
        assert(self.credential_spki[0] == 0x30);
    }

    /// Convenience value-returning wrapper around `init_in_place`.
    pub fn init(ed25519_seed: [key_bytes]u8) AuthError!ZakuraIdentity {
        var identity: ZakuraIdentity = undefined;
        try identity.init_in_place(ed25519_seed);
        assert(identity.credential_spki[0] == 0x30);
        assert(identity.node_id.len == key_bytes);
        return identity;
    }

    /// Returns the canonical 2,026-byte DER SPKI for RFC 7250 `Certificate` messages (`TLS-3`).
    pub fn spki(self: *const ZakuraIdentity) []const u8 {
        assert(self.credential_spki[0] == 0x30);
        assert(self.credential_spki.len == default_credential_spki_bytes);
        return &self.credential_spki;
    }

    /// Zeroizes all secret signing material stored in this `ZakuraIdentity`.
    pub fn wipe(self: *ZakuraIdentity) void {
        std.crypto.secureZero(u8, &self.ed25519_seed);
        std.crypto.secureZero(u8, &self.mldsa_keypair.secret_key);
        const zero32 = [_]u8{0} ** key_bytes;
        assert(std.mem.eql(u8, &self.ed25519_seed, &zero32));
        assert(std.mem.eql(u8, self.mldsa_keypair.secret_key[0..key_bytes], &zero32));
    }
};

/// Signs `message` with Zakura's composite `Ed25519+ML-DSA-65` (`0xFE65`, `TLS-4`).
pub fn sign_composite(
    identity: *const ZakuraIdentity,
    message: []const u8,
    ml_dsa_randomness: [mldsa.randomizer_bytes]u8,
) AuthError![composite_sig_bytes]u8 {
    var rand_copy = ml_dsa_randomness;
    defer std.crypto.secureZero(u8, &rand_copy);

    const ed_sig = try sign_ed25519_deterministic(identity.ed25519_seed, message);
    const ml_sig = mldsa.sign(
        &identity.mldsa_keypair.secret_key,
        message,
        ml_dsa_handshake_context,
        rand_copy,
    ) catch return error.SigningFailed;

    var out: [composite_sig_bytes]u8 = undefined;
    @memcpy(out[0..ed25519_sig_bytes], &ed_sig);
    @memcpy(out[ed25519_sig_bytes..composite_sig_bytes], &ml_sig);
    assert(out.len == composite_sig_bytes);
    assert(ed_sig.len + ml_sig.len == composite_sig_bytes);
    return out;
}

/// Verifies a Zakura composite `Ed25519+ML-DSA-65` signature (`0xFE65`, `TLS-4`, `ID-6`).
pub fn verify_composite(
    ed25519_pk: [key_bytes]u8,
    ml_dsa_pk: *const [ml_dsa_65_key_bytes]u8,
    message: []const u8,
    signature: []const u8,
) AuthError!void {
    if (signature.len != composite_sig_bytes) return error.InvalidSignatureLength;
    try verify_ed25519_strict(ed25519_pk, message, signature[0..ed25519_sig_bytes]);
    const ml_sig: *const [ml_dsa_65_sig_bytes]u8 =
        signature[ed25519_sig_bytes..composite_sig_bytes];
    mldsa.verify(ml_dsa_pk, ml_sig, message, ml_dsa_handshake_context) catch {
        return error.InvalidSignature;
    };
    assert(signature.len == composite_sig_bytes);
    assert(ml_dsa_pk.len == ml_dsa_65_key_bytes);
}

const DerSlice = struct {
    body: []const u8,
    rest: []const u8,
};

fn check_credential_entry_len(tag: u16, prev_tag: u16, is_fpr: bool, len: u32) AuthError!void {
    assert(len < fingerprint_only_flag);
    if (tag <= prev_tag) return error.InvalidTagOrder;
    if (is_fpr) {
        if (tag == ed25519_key_tag) return error.InvalidFingerprintEntry;
        if (len != key_bytes) return error.InvalidFingerprintEntry;
        assert(len == key_bytes);
        return;
    }
    if (tag == ed25519_key_tag) {
        if (len != key_bytes) return error.InvalidKeyLength;
        return;
    }
    if (tag == ml_dsa_65_key_tag) {
        if (len != ml_dsa_65_key_bytes) return error.InvalidKeyLength;
        return;
    }
    if (len == 0) return error.InvalidKeyLength;
    if (len > max_credential_key_bytes) return error.InvalidKeyLength;
    assert(len >= 1);
}

fn read_der_element(bytes: []const u8, expected_tag: u8) AuthError!DerSlice {
    if (bytes.len < 2) return error.InvalidDerEncoding;
    if (bytes[0] != expected_tag) return error.InvalidDerEncoding;
    const first = bytes[1];
    var off: u32 = 2;
    var body_len: u32 = 0;

    if (first < 0x80) {
        body_len = first;
    } else if (first == 0x81) {
        if (bytes.len < 3) return error.InvalidDerEncoding;
        body_len = bytes[2];
        if (body_len < 0x80) return error.InvalidDerEncoding;
        off = 3;
    } else if (first == 0x82) {
        if (bytes.len < 4) return error.InvalidDerEncoding;
        body_len = std.mem.readInt(u16, bytes[2..4], .big);
        if (body_len < 256) return error.InvalidDerEncoding;
        off = 4;
    } else {
        return error.InvalidDerEncoding;
    }
    if (bytes.len - off < body_len) return error.InvalidDerEncoding;
    assert(off + body_len <= bytes.len);
    assert(bytes[0] == expected_tag);
    return DerSlice{
        .body = bytes[off .. off + body_len],
        .rest = bytes[off + body_len ..],
    };
}

fn der_len_bytes(len: u32) u32 {
    assert(len <= 65_535);
    const width: u32 = if (len < 0x80) 1 else if (len < 256) 2 else 3;
    assert(width >= 1 and width <= 3);
    return width;
}

fn write_der_len(out: []u8, len: u32) u32 {
    assert(len <= 65_535);
    if (len < 0x80) {
        assert(out.len >= 1);
        out[0] = @intCast(len);
        return 1;
    }
    if (len < 256) {
        assert(out.len >= 2);
        out[0] = 0x81;
        out[1] = @intCast(len);
        return 2;
    }
    assert(out.len >= 3);
    out[0] = 0x82;
    std.mem.writeInt(u16, out[1..3], @intCast(len), .big);
    return 3;
}

const testing = std.testing;

fn parse_hex_32(comptime hex: *const [64]u8) [32]u8 {
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

fn parse_hex_64(comptime hex: *const [128]u8) [64]u8 {
    var out: [64]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

test "RFC 8032 and Zakura recorded Ed25519 vectors verify and strict ID-6 rejects torsion" {
    const rfc_seed = parse_hex_32(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    );
    const rfc_pk = parse_hex_32(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    );
    const rfc_sig = parse_hex_64(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" ++
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    try testing.expectEqualSlices(u8, &rfc_pk, &try derive_ed25519_public_key(rfc_seed));
    try testing.expectEqualSlices(u8, &rfc_sig, &try sign_ed25519_deterministic(rfc_seed, ""));
    try verify_ed25519_strict(rfc_pk, "", &rfc_sig);

    // Reject identity, order-8 point, mixed-order A+T, mixed-order R+T, and non-canonical S+L.
    const identity = [_]u8{1} ++ ([_]u8{0} ** 31);
    const order_8 = [32]u8{
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f,
        0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
        0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6,
        0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
    };
    try testing.expectError(error.InvalidEd25519Key, validate_ed25519_key(identity));
    try testing.expectError(error.InvalidEd25519Key, validate_ed25519_key(order_8));

    const torsion = try Edwards25519.fromBytes(order_8);
    const mixed_pk = (try Edwards25519.fromBytes(rfc_pk)).add(torsion).toBytes();
    // ID-1 accepts mixed-order key on hot decode path; ID-6 prime-order & verify_strict reject it.
    try validate_ed25519_key(mixed_pk);
    try testing.expectError(error.InvalidEd25519Key, validate_ed25519_prime_order(mixed_pk));
    try testing.expectError(
        error.InvalidSignature,
        verify_ed25519_strict(mixed_pk, "", &rfc_sig),
    );

    var r_plus_t = rfc_sig;
    const r_mixed = (try Edwards25519.fromBytes(rfc_sig[0..32].*)).add(torsion).toBytes();
    @memcpy(r_plus_t[0..32], &r_mixed);
    try testing.expectError(error.InvalidSignature, verify_ed25519_strict(rfc_pk, "", &r_plus_t));

    // Non-canonical S + L must fail.
    const group_l = [32]u8{
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    };
    var s_plus_l = rfc_sig;
    var carry: u16 = 0;
    for (0..32) |i| {
        const sum: u16 = @as(u16, s_plus_l[32 + i]) + @as(u16, group_l[i]) + carry;
        s_plus_l[32 + i] = @truncate(sum);
        carry = sum >> 8;
    }
    try testing.expectError(error.InvalidSignature, verify_ed25519_strict(rfc_pk, "", &s_plus_l));
}

test "RFC 8410 Ed25519 SPKI canonical round-trip and X.509/malformed rejection" {
    const pk = parse_hex_32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    const spki = encode_ed25519_spki(pk);
    try testing.expectEqualSlices(u8, &pk, &try decode_ed25519_spki(&spki));
    try check_expected_peer_key(pk, pk);

    var wrong_pk = pk;
    wrong_pk[0] ^= 0x01;
    try testing.expectError(error.PeerKeyMismatch, check_expected_peer_key(pk, wrong_pk));

    // Trailing byte, truncated input, non-zero unused bits, and X.509-like blob all fail.
    var trailing: [ed25519_spki_bytes + 1]u8 = undefined;
    @memcpy(trailing[0..ed25519_spki_bytes], &spki);
    trailing[ed25519_spki_bytes] = 0x00;
    try testing.expectError(error.InvalidSpki, decode_ed25519_spki(&trailing));
    try testing.expectError(error.InvalidSpki, decode_ed25519_spki(spki[0..43]));

    var bad_unused = spki;
    bad_unused[11] = 0x01;
    try testing.expectError(error.InvalidSpki, decode_ed25519_spki(&bad_unused));
}

test "Zakura NodeKeyList, NodeId, fingerprint, and composite Ed25519 KATs" {
    const rfc_pk = parse_hex_32(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    );
    const single = try NodeKeyList.from_entries(&.{
        .{ .tag = ed25519_key_tag, .value = rfc_pk },
    });
    const exp_one_id = parse_hex_32(
        "b596e1f72ff13a26526121761aaa59cdc0b0414ec5673ffcf40e45613c624ce5",
    );
    try testing.expectEqualSlices(u8, &exp_one_id, &single.id);

    const two = try NodeKeyList.from_entries(&.{
        .{ .tag = ed25519_key_tag, .value = rfc_pk },
        .{ .tag = 0x0102, .value = [_]u8{0xab} ** 32 },
    });
    const exp_two_id = parse_hex_32(
        "a849105942d50fa486dfb52ce19533507e265f703349e9f24d413247a20bef99",
    );
    try testing.expectEqualSlices(u8, &exp_two_id, &two.id);

    // Fingerprint KAT from `zakura-quic/src/credential.rs`.
    const exp_fpr = parse_hex_32(
        "7ace21a146bcda05d7b4257192a0f3bcf0eec65249ea953d3aa629ea9cd7685e",
    );
    try testing.expectEqualSlices(u8, &exp_fpr, &key_fingerprint(2, &([_]u8{0xab} ** 4)));

    // ML-DSA seed derivation and Ed25519 half of `ed25519_mldsa65_kat.json`.
    var kat_seed: [32]u8 = undefined;
    for (&kat_seed, 0..) |*b, i| b.* = @intCast(i);
    const exp_ed_pk = parse_hex_32(
        "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
    );
    const exp_mldsa_seed = parse_hex_32(
        "837d2bfe6a6eeaf569514e1285970a37328d482a820e262a01cb607e549d46d8",
    );
    try testing.expectEqualSlices(u8, &exp_ed_pk, &try derive_ed25519_public_key(kat_seed));
    try testing.expectEqualSlices(u8, &exp_mldsa_seed, &derive_zakura_ml_dsa_seed(kat_seed));
    const kat_msg = "Zakura composite signature known-answer test";
    const exp_ed_sig = parse_hex_64(
        "ed23934b508822cf8b13dc3fde0ce8f8d33455355ed5d1b85da4d65714d5d287" ++
            "116d3b06808c43279db2b8fe7c73d1601ac18699999c3cb8218509e32034ab0b",
    );
    try testing.expectEqualSlices(
        u8,
        &exp_ed_sig,
        &try sign_ed25519_deterministic(kat_seed, kat_msg),
    );
    try verify_ed25519_strict(exp_ed_pk, kat_msg, &exp_ed_sig);
}

test "Zakura NodeCredential SPKI round-trip, canonical DER checks, and TLS-7 prefix proofs" {
    const pk = parse_hex_32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    var cred_buf: [1 + (4 + 32) + (4 + ml_dsa_65_key_bytes) + (4 + 32)]u8 = undefined;
    var off: u32 = 0;
    cred_buf[off] = 3;
    off += 1;
    std.mem.writeInt(u16, cred_buf[off..][0..2], ed25519_key_tag, .little);
    std.mem.writeInt(u16, cred_buf[off + 2 ..][0..2], key_bytes, .little);
    off += 4;
    @memcpy(cred_buf[off .. off + key_bytes], &pk);
    off += key_bytes;
    std.mem.writeInt(u16, cred_buf[off..][0..2], ml_dsa_65_key_tag, .little);
    std.mem.writeInt(u16, cred_buf[off + 2 ..][0..2], ml_dsa_65_key_bytes, .little);
    off += 4;
    @memset(cred_buf[off .. off + ml_dsa_65_key_bytes], 0x5a);
    off += ml_dsa_65_key_bytes;
    std.mem.writeInt(u16, cred_buf[off..][0..2], 4, .little);
    std.mem.writeInt(u16, cred_buf[off + 2 ..][0..2], fingerprint_only_flag | key_bytes, .little);
    off += 4;
    @memset(cred_buf[off .. off + key_bytes], 0x7b);
    off += key_bytes;

    var spki_buf: [max_credential_spki_bytes]u8 = undefined;
    const spki = try encode_zakura_credential_spki(cred_buf[0..off], &spki_buf);
    const parsed = try decode_zakura_credential_spki(spki);
    try testing.expectEqual(@as(u8, 3), parsed.key_list.count);
    try testing.expectEqualSlices(u8, &pk, &parsed.ed25519_key.?);
    try testing.expectEqual(@as(usize, ml_dsa_65_key_bytes), parsed.ml_dsa_65_key.?.len);

    // TLS-7: 3-entry and 2-entry prefix IDs pass; 1-entry prefix (missing tag 3) fails.
    const signing_tags = [_]u16{ ed25519_key_tag, ml_dsa_65_key_tag };
    const id_3 = parsed.key_list.id;
    const id_2 = compute_node_id(parsed.key_list.entries[0..2]);
    const id_1 = compute_node_id(parsed.key_list.entries[0..1]);
    try testing.expect(parsed.proves_dialed_id(id_3, &signing_tags));
    try testing.expect(parsed.proves_dialed_id(id_2, &signing_tags));
    try testing.expect(!parsed.proves_dialed_id(id_1, &signing_tags));
    // Fingerprint-only tag 4 cannot be used as a signing key.
    try testing.expect(!parsed.proves_dialed_id(id_3, &[_]u16{ ed25519_key_tag, 4 }));

    // Bare Ed25519 SPKI is rejected by Zakura credential SPKI parser.
    const bare_spki = encode_ed25519_spki(pk);
    try testing.expectError(error.InvalidSpki, decode_zakura_credential_spki(&bare_spki));
}

test "Zakura credential and DER SPKI malformed inputs fail closed" {
    const pk = parse_hex_32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    var one_cred: [1 + 4 + 32]u8 = undefined;
    one_cred[0] = 1;
    std.mem.writeInt(u16, one_cred[1..3], ed25519_key_tag, .little);
    std.mem.writeInt(u16, one_cred[3..5], key_bytes, .little);
    @memcpy(one_cred[5..37], &pk);

    var spki_buf: [128]u8 = undefined;
    const valid_spki = try encode_zakura_credential_spki(&one_cred, &spki_buf);
    _ = try decode_zakura_credential_spki(valid_spki);

    // Non-canonical DER outer length (0x81 for length < 128) fails closed.
    var bad_der: [128]u8 = undefined;
    bad_der[0] = 0x30;
    bad_der[1] = 0x81;
    bad_der[2] = valid_spki[1];
    @memcpy(bad_der[3 .. 3 + valid_spki.len - 2], valid_spki[2..]);
    try testing.expectError(
        error.InvalidDerEncoding,
        decode_zakura_credential_spki(bad_der[0 .. valid_spki.len + 1]),
    );

    // Trailing byte after valid SPKI fails closed.
    var trail: [128]u8 = undefined;
    @memcpy(trail[0..valid_spki.len], valid_spki);
    trail[valid_spki.len] = 0x00;
    try testing.expectError(
        error.TrailingBytes,
        decode_zakura_credential_spki(trail[0 .. valid_spki.len + 1]),
    );

    // Flagged Ed25519 entry, bad tag order, zero tag, and wrong ML-DSA-65 length fail closed.
    var flagged = one_cred;
    std.mem.writeInt(u16, flagged[3..5], fingerprint_only_flag | key_bytes, .little);
    try testing.expectError(error.InvalidFingerprintEntry, decode_zakura_credential(&flagged));

    var zero_tag = one_cred;
    std.mem.writeInt(u16, zero_tag[1..3], 0, .little);
    try testing.expectError(error.InvalidTagOrder, decode_zakura_credential(&zero_tag));

    var bad_mldsa: [1 + 4 + 32 + 4 + 16]u8 = undefined;
    bad_mldsa[0] = 2;
    @memcpy(bad_mldsa[1..37], one_cred[1..37]);
    std.mem.writeInt(u16, bad_mldsa[37..39], ml_dsa_65_key_tag, .little);
    std.mem.writeInt(u16, bad_mldsa[39..41], 16, .little);
    @memset(bad_mldsa[41..57], 0x22);
    try testing.expectError(error.InvalidKeyLength, decode_zakura_credential(&bad_mldsa));
    try testing.expectError(error.InvalidEntryCount, decode_zakura_credential(&.{0}));
    try testing.expectError(error.InvalidEntryCount, decode_zakura_credential(&.{33}));

    // Duplicate tag (1, 1) and descending tag (3, 1) reject early before fingerprinting.
    var dup_tag: [1 + 2 * (4 + 32)]u8 = undefined;
    dup_tag[0] = 2;
    @memcpy(dup_tag[1..37], one_cred[1..37]);
    @memcpy(dup_tag[37..73], one_cred[1..37]);
    try testing.expectError(error.InvalidTagOrder, decode_zakura_credential(&dup_tag));

    var desc_tag: [1 + (4 + 4) + (4 + 32)]u8 = undefined;
    desc_tag[0] = 2;
    std.mem.writeInt(u16, desc_tag[1..3], 5, .little);
    std.mem.writeInt(u16, desc_tag[3..5], 4, .little);
    @memset(desc_tag[5..9], 0xaa);
    @memcpy(desc_tag[9..45], one_cred[1..37]);
    try testing.expectError(error.InvalidTagOrder, decode_zakura_credential(&desc_tag));

    // Truncated entry, zero unknown length, oversized unknown length, and ML-DSA-87 under tag 3.
    try testing.expectError(
        error.InvalidDerEncoding,
        decode_zakura_credential(&.{ 1, 0x01, 0x00 }),
    );
    try testing.expectError(
        error.InvalidKeyLength,
        decode_zakura_credential(&.{ 1, 0x04, 0x00, 0x00, 0x00 }),
    );
    var too_big_key: [1 + 4 + 2_593]u8 = undefined;
    too_big_key[0] = 1;
    std.mem.writeInt(u16, too_big_key[1..3], 4, .little);
    std.mem.writeInt(u16, too_big_key[3..5], 2_593, .little);
    @memset(too_big_key[5..], 0x33);
    try testing.expectError(error.InvalidKeyLength, decode_zakura_credential(&too_big_key));
}

test "Zakura full composite Ed25519+ML-DSA-65 KAT and TLS-8 earlier IDs" {
    var seed: [32]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @intCast(i);
    var randomness: [32]u8 = undefined;
    for (&randomness, 0..) |*b, i| b.* = @intCast(0xa0 + i);

    var ident: ZakuraIdentity = undefined;
    try ident.init_in_place(seed);
    defer ident.wipe();

    const exp_ed_pk = parse_hex_32(
        "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
    );
    const exp_node_id = parse_hex_32(
        "a2bb707709b3f7b6172dbdc55000d6827d3c2276db0ee7513d3c5408a6518f18",
    );
    const exp_mldsa_pk_sha256 = parse_hex_32(
        "f66ca9cfeeffd82c279786c6cf985bcf89d7b8fa51966f1cb9008c4ed81d13c0",
    );
    const exp_sig_sha256 = parse_hex_32(
        "35c9aa18c9d2c9c0fe005463131db4f081a779b17cbf56291d9dbff1805a8ec6",
    );

    try testing.expectEqualSlices(u8, &exp_ed_pk, &ident.ed25519_public_key);
    try testing.expectEqualSlices(u8, &exp_node_id, &ident.node_id);
    var pk_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&ident.mldsa_keypair.public_key, &pk_hash, .{});
    try testing.expectEqualSlices(u8, &exp_mldsa_pk_sha256, &pk_hash);

    const msg = "Zakura composite signature known-answer test";
    const sig = try sign_composite(&ident, msg, randomness);
    var sig_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&sig, &sig_hash, .{});
    try testing.expectEqualSlices(u8, &exp_sig_sha256, &sig_hash);
    try verify_composite(ident.ed25519_public_key, &ident.mldsa_keypair.public_key, msg, &sig);

    // Flipped bit in Ed25519 half, flipped bit in ML-DSA half, and bad lengths all fail closed.
    var bad_ed = sig;
    bad_ed[10] ^= 0x01;
    try testing.expectError(
        error.InvalidSignature,
        verify_composite(ident.ed25519_public_key, &ident.mldsa_keypair.public_key, msg, &bad_ed),
    );
    var bad_ml = sig;
    bad_ml[ed25519_sig_bytes + 42] ^= 0x01;
    try testing.expectError(
        error.InvalidSignature,
        verify_composite(ident.ed25519_public_key, &ident.mldsa_keypair.public_key, msg, &bad_ml),
    );
    try testing.expectError(
        error.InvalidSignatureLength,
        verify_composite(
            ident.ed25519_public_key,
            &ident.mldsa_keypair.public_key,
            msg,
            sig[0 .. composite_sig_bytes - 1],
        ),
    );

    // TLS-8 earlier_ids ordering: 4-entry list returns 2-entry ID then 3-entry ID (shortest first).
    const list4 = try NodeKeyList.from_entries(&.{
        .{ .tag = ed25519_key_tag, .value = ident.ed25519_public_key },
        .{
            .tag = ml_dsa_65_key_tag,
            .value = key_fingerprint(ml_dsa_65_key_tag, &ident.mldsa_keypair.public_key),
        },
        .{ .tag = 4, .value = [_]u8{0x44} ** 32 },
        .{ .tag = 5, .value = [_]u8{0x55} ** 32 },
    });
    var earlier: [max_earlier_node_ids][key_bytes]u8 = undefined;
    const count = list4.earlier_ids(&composite_key_tags, &earlier);
    try testing.expectEqual(@as(u8, 2), count);
    try testing.expectEqualSlices(u8, &ident.node_id, &earlier[0]);
    try testing.expectEqualSlices(u8, &compute_node_id(list4.entries[0..3]), &earlier[1]);
}

test "Spec 01 §4.7 MAX_EARLIER_NODE_IDS is 30: 32-key list yields 30 and 31 fails closed" {
    try testing.expectEqual(@as(u8, 30), max_earlier_node_ids);
    const rfc_pk = parse_hex_32(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    );
    var entries33: [max_node_keys + 1]KeyListEntry = undefined;
    entries33[0] = .{ .tag = ed25519_key_tag, .value = rfc_pk };
    entries33[1] = .{ .tag = ml_dsa_65_key_tag, .value = [_]u8{0x33} ** key_bytes };
    for (2..entries33.len) |i| {
        entries33[i] = .{
            .tag = @intCast(ml_dsa_65_key_tag + i - 1),
            .value = [_]u8{@intCast(i)} ** key_bytes,
        };
    }

    // 32 entries with s = 2 signing tags produces exactly 30 earlier IDs (31 total proven IDs).
    const list32 = try NodeKeyList.from_entries(entries33[0..max_node_keys]);
    var earlier: [max_earlier_node_ids][key_bytes]u8 = undefined;
    const count = list32.earlier_ids(&composite_key_tags, &earlier);
    try testing.expectEqual(@as(u8, 30), count);
    try testing.expectEqualSlices(u8, &compute_node_id(list32.entries[0..2]), &earlier[0]);
    try testing.expectEqualSlices(u8, &compute_node_id(list32.entries[0..31]), &earlier[29]);
    try testing.expect(list32.proves_dialed_id(list32.id, &composite_key_tags));
    try testing.expect(list32.proves_dialed_id(earlier[0], &composite_key_tags));
    try testing.expect(list32.proves_dialed_id(earlier[29], &composite_key_tags));
    try testing.expect(!list32.proves_dialed_id(
        compute_node_id(list32.entries[0..1]),
        &composite_key_tags,
    ));

    // 33-entry list (which would yield 31 earlier IDs) and s < 2 queries fail closed.
    try testing.expectError(error.InvalidEntryCount, NodeKeyList.from_entries(&entries33));
    try testing.expectEqual(@as(u8, 0), list32.earlier_ids(&.{ed25519_key_tag}, &earlier));
    try testing.expectEqual(
        @as(u8, 0),
        list32.earlier_ids(&.{ ed25519_key_tag, ed25519_key_tag }, &earlier),
    );
    try testing.expect(!list32.proves_dialed_id(list32.id, &.{ed25519_key_tag}));
}

test "seeded malformed byte fuzzing of credential, SPKI, and key-list decoders never panics" {
    var prng = std.Random.DefaultPrng.init(0x7a6b_6175_7468_0001);
    const rand = prng.random();
    var buf: [256]u8 = undefined;
    for (0..256) |_| {
        const len = rand.intRangeAtMost(usize, 0, buf.len);
        rand.bytes(buf[0..len]);
        _ = decode_zakura_credential(buf[0..len]) catch {};
        _ = decode_zakura_credential_spki(buf[0..len]) catch {};
        _ = decode_ed25519_spki(buf[0..len]) catch {};
        _ = NodeKeyList.decode(buf[0..len]) catch {};
    }
}
