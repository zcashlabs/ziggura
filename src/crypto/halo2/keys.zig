//! Verifying keys, coefficient SRS, Lagrange instance bases, and auxiliary generators
//! for the three pinned Zcash Orchard / Ironwood Halo 2 Action circuits.
//!
//! Supported circuit versions:
//! - `insecure`: Pre-NU6.2 Orchard Action circuit (9 active public-input rows).
//! - `fixed`: NU6.2..NU6.3 fixed Orchard Action circuit (9 active public-input rows).
//! - `post_nu6_3`: Post-NU6.3 Orchard/Ironwood Action circuit (10 active public-input rows,
//!   adding `disable_cross_address`).
//!
//! Provenance and licensing of public mathematical parameters:
//! - Pasta field and Vesta curve specification: Zcash Protocol Specification §5.4.9.6
//!   (Electric Coin Company, CC-BY-SA-4.0 / Zcash ZIPs MIT).
//! - Halo 2 SRS (`coefficients[0..2048]`, Lagrange bases `instances[0..10]`, blinding
//!   generator `W`, IPA auxiliary generator `U`) and verifying-key transcript
//!   representative hashing (`BLAKE2b-512` with personalization `"Halo2-Verify-Key"`):
//!   `halo2_proofs` and `orchard` (Electric Coin Company & Zcash contributors,
//!   MIT OR Apache-2.0).
//! - Canonical raw SRS bases, historical verifier commitments, auxiliary generator
//!   coordinates, and pinned circuit descriptions / transcript representatives:
//!   `zakura-core/common` (`crates/sensei`, `crates/sensei-artifacts`,
//!   `crates/sensei-shared`, `crates/orchard`, MIT OR Apache-2.0).
//! - Fixtures `src/testdata/halo-key-{srs,insecure,fixed,post-nu6-3}.bin` are generated
//!   reproducibly offline by `tools/fixtures/halo_keys.py` in canonical 32-byte compressed Vesta
//!   point and canonical little-endian `Fp` encodings, with zero heap allocation or I/O
//!   at runtime.

const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("../pasta/pallas.zig");
const vesta = @import("../pasta/vesta.zig");

/// Vesta scalar field F_p (Pallas base field).
pub const Fp = pallas.Fp;
/// Vesta base field F_q (Pallas scalar field).
pub const Fq = pallas.Fq;
/// Vesta elliptic curve point.
pub const Point = vesta.Point;

pub const domain_k: u32 = 11;
pub const domain_size: u32 = 1 << domain_k;
pub const fixed_count: u32 = 29;
pub const sigma_count: u32 = 15;
pub const vk_point_count: u32 = fixed_count + sigma_count;
pub const instance_count: u32 = 10;
pub const legacy_instance_count: u32 = 9;
pub const distinct_vk_point_count: u32 = 77;

const encoded_item_bytes: u32 = 32;
pub const srs_point_count: u32 = domain_size + instance_count + 2;
pub const srs_bytes_len: u32 = srs_point_count * encoded_item_bytes;
pub const vk_bytes_len: u32 = (vk_point_count + 1) * encoded_item_bytes;

const instances_byte_offset: u32 = domain_size * encoded_item_bytes;
const blind_byte_offset: u32 = (domain_size + instance_count) * encoded_item_bytes;
const ipa_byte_offset: u32 = (domain_size + instance_count + 1) * encoded_item_bytes;
const sigma_byte_offset: u32 = fixed_count * encoded_item_bytes;
const representative_byte_offset: u32 = vk_point_count * encoded_item_bytes;

/// Pinned Halo 2 verifying-key transcript representatives (`Fp`, `BLAKE2b-512` of the
/// pinned verifying key with personalization `"Halo2-Verify-Key"`).
pub const representative_insecure: Fp = Fp.from_u256_comptime(
    0x1530570202d7575b7d4da2e5f524da02dfcad69185bacc99cdfa1ec1706d0819,
);
pub const representative_fixed: Fp = Fp.from_u256_comptime(
    0x0bf7d48f59be0bbef33c558826dffee0032deccb9a6d2ea23daf3812d32d5271,
);
pub const representative_post_nu6_3: Fp = Fp.from_u256_comptime(
    0x0522f7b7ed9fb95b2d017363ccd287622001e220169cbabb721fbf2954fab499,
);

/// Pinned coordinates of commitment blinding generator `W` (Vesta, `y^2 = x^3 + 5`).
const blind_generator_x: Fq = Fq.from_u256_comptime(
    0x2bbc94ef7b22aebef24f9a4b0cc1831882548b605171366017d45c3e6fd92075,
);
const blind_generator_y: Fq = Fq.from_u256_comptime(
    0x082b801a6e176239943bfb759fb02138f47a5c8cc4aa7fa0af559fde4e3abd97,
);

/// Pinned coordinates of IPA auxiliary generator `U` (Vesta, `y^2 = x^3 + 5`).
const ipa_generator_x: Fq = Fq.from_u256_comptime(
    0x17a8b1830ad3ba49f240c0d0244f6911f6ac5997bba0d5c7cc61bffddcc49d37,
);
const ipa_generator_y: Fq = Fq.from_u256_comptime(
    0x2df4dd8b1be11f9db0176cf4cd0e52ff5528f693211cb7212bf6acd3327782cf,
);

const fixture_srs = @embedFile("../../params/halo2/halo-key-srs.bin");
const fixture_insecure = @embedFile("../../params/halo2/halo-key-insecure.bin");
const fixture_fixed = @embedFile("../../params/halo2/halo-key-fixed.bin");
const fixture_post_nu6_3 = @embedFile("../../params/halo2/halo-key-post-nu6-3.bin");

comptime {
    assert(domain_size == 2048);
    assert(vk_point_count == 44);
    assert(legacy_instance_count == 9);
    assert(instance_count == 10);
    assert(srs_bytes_len == 65_920);
    assert(vk_bytes_len == 1_440);
    assert(fixture_srs.len == srs_bytes_len);
    assert(fixture_insecure.len == vk_bytes_len);
    assert(fixture_fixed.len == vk_bytes_len);
    assert(fixture_post_nu6_3.len == vk_bytes_len);
    assert(!representative_insecure.is_zero());
    assert(!representative_fixed.is_zero());
    assert(!representative_post_nu6_3.is_zero());
    assert(!representative_insecure.eql(representative_fixed));
    assert(!representative_insecure.eql(representative_post_nu6_3));
    assert(!representative_fixed.eql(representative_post_nu6_3));
}

pub const Version = enum {
    insecure,
    fixed,
    post_nu6_3,

    /// Returns the active public-input row count for `self` (9 pre-NU6.3, 10 post-NU6.3).
    pub fn instance_len(self: Version) u32 {
        const len: u32 = switch (self) {
            .insecure, .fixed => legacy_instance_count,
            .post_nu6_3 => instance_count,
        };
        assert(len == legacy_instance_count or len == instance_count);
        assert(len <= instance_count);
        return len;
    }

    /// Returns the pinned verifying-key transcript representative for `self`.
    pub fn expected_representative(self: Version) Fp {
        const rep: Fp = switch (self) {
            .insecure => representative_insecure,
            .fixed => representative_fixed,
            .post_nu6_3 => representative_post_nu6_3,
        };
        assert(!rep.is_zero());
        assert(rep.eql(representative_insecure) or
            rep.eql(representative_fixed) or
            rep.eql(representative_post_nu6_3));
        return rep;
    }
};

pub const Error = error{
    InvalidLength,
    MalformedPoint,
    IdentityPoint,
    MalformedRepresentative,
    RepresentativeMismatch,
    VersionMismatch,
};

/// Decoded SRS and version-specific verifying key stored in caller-owned memory.
/// Always initialize in-place via `Keys.init` to avoid copying ~200 KiB on the stack.
pub const Keys = struct {
    version: Version,
    coefficients: [domain_size]Point,
    fixed: [fixed_count]Point,
    sigma: [sigma_count]Point,
    instances: [instance_count]Point,
    blind: Point,
    ipa: Point,
    representative: Fp,

    /// Initializes `self` in-place from the embedded canonical SRS and verifying-key
    /// fixtures for `version`, checking every point and transcript representative.
    pub fn init(self: *Keys, version: Version) Error!void {
        const vk_bytes = embedded_vk_bytes(version);
        assert(fixture_srs.len == srs_bytes_len);
        assert(vk_bytes.len == vk_bytes_len);
        try self.init_from_bytes(version, fixture_srs, vk_bytes);
        assert(self.version == version);
        assert(self.representative.eql(version.expected_representative()));
        assert(point_matches_xy(self.blind, blind_generator_x, blind_generator_y));
        assert(point_matches_xy(self.ipa, ipa_generator_x, ipa_generator_y));
    }

    /// Initializes `self` in-place from caller-supplied canonical SRS and VK byte slices,
    /// validating lengths, non-identity Vesta curve membership, and transcript binding.
    pub fn init_from_bytes(
        self: *Keys,
        version: Version,
        srs_bytes: []const u8,
        vk_bytes: []const u8,
    ) Error!void {
        if (srs_bytes.len != srs_bytes_len or vk_bytes.len != vk_bytes_len) {
            return error.InvalidLength;
        }
        assert(srs_bytes.len == srs_bytes_len);
        assert(vk_bytes.len == vk_bytes_len);

        const rep_slice = vk_bytes[representative_byte_offset..][0..encoded_item_bytes];
        const rep = Fp.from_bytes(rep_slice.*) catch return error.MalformedRepresentative;
        if (!rep.eql(version.expected_representative())) {
            return error.RepresentativeMismatch;
        }

        try decode_point_array(srs_bytes[0..instances_byte_offset], &self.coefficients);
        try decode_point_array(
            srs_bytes[instances_byte_offset..blind_byte_offset],
            &self.instances,
        );
        self.blind = try decode_non_identity_point(
            srs_bytes[blind_byte_offset..][0..encoded_item_bytes].*,
        );
        self.ipa = try decode_non_identity_point(
            srs_bytes[ipa_byte_offset..][0..encoded_item_bytes].*,
        );
        try decode_point_array(vk_bytes[0..sigma_byte_offset], &self.fixed);
        try decode_point_array(
            vk_bytes[sigma_byte_offset..representative_byte_offset],
            &self.sigma,
        );

        self.representative = rep;
        self.version = version;

        assert(!self.blind.is_identity());
        assert(!self.ipa.is_identity());
        assert(self.version == version);
        assert(self.representative.eql(version.expected_representative()));
    }

    /// Guards against mixing up key versions at call sites.
    pub fn check_version(self: *const Keys, expected: Version) Error!void {
        assert(!self.representative.is_zero());
        if (self.version != expected) {
            return error.VersionMismatch;
        }
        assert(self.version == expected);
        assert(self.representative.eql(expected.expected_representative()));
    }

    /// Returns the active prefix of Lagrange instance bases (9 historical, 10 post-NU6.3).
    pub fn active_instances(self: *const Keys) []const Point {
        const count = self.version.instance_len();
        assert(count >= legacy_instance_count);
        assert(count <= instance_count);
        return self.instances[0..count];
    }
};

fn point_matches_xy(point: Point, expected_x: Fq, expected_y: Fq) bool {
    assert(!point.is_identity());
    const coords = point.coordinates() orelse return false;
    assert(coords.len == 2);
    return coords[0].eql(expected_x) and coords[1].eql(expected_y);
}

fn embedded_vk_bytes(version: Version) *const [vk_bytes_len]u8 {
    const bytes = switch (version) {
        .insecure => fixture_insecure,
        .fixed => fixture_fixed,
        .post_nu6_3 => fixture_post_nu6_3,
    };
    assert(bytes.len == vk_bytes_len);
    assert(!std.mem.allEqual(u8, bytes, 0));
    return bytes;
}

fn decode_non_identity_point(bytes: [encoded_item_bytes]u8) Error!Point {
    const point = Point.from_bytes(bytes) catch |err| switch (err) {
        error.NonCanonicalPoint, error.PointNotOnCurve => return error.MalformedPoint,
        else => unreachable,
    };
    if (point.is_identity()) {
        return error.IdentityPoint;
    }
    assert(!point.is_identity());
    assert(std.mem.eql(u8, &point.to_bytes(), &bytes));
    return point;
}

fn decode_point_array(bytes: []const u8, out: []Point) Error!void {
    assert(bytes.len == out.len * encoded_item_bytes);
    assert(out.len > 0);
    assert(out.len <= domain_size);

    var index: u32 = 0;
    const count: u32 = @intCast(out.len);
    while (index < count) : (index += 1) {
        const offset: u32 = index * encoded_item_bytes;
        out[index] = try decode_non_identity_point(bytes[offset..][0..encoded_item_bytes].*);
    }
    assert(index == count);
    assert(!out[0].is_identity());
}

// =============================================================================
// Tests
// =============================================================================

const testing = std.testing;

const TestState = struct {
    var keys_insecure: Keys = undefined;
    var keys_fixed: Keys = undefined;
    var keys_post: Keys = undefined;
    var scratch_keys: Keys = undefined;
    var srs_copy: [srs_bytes_len]u8 = undefined;
    var vk_copy: [vk_bytes_len]u8 = undefined;
    var msm_scalars: [domain_size]Fp = undefined;
};

fn expect_sha256_hex(data: []const u8, expected_hex: *const [64]u8) !void {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    const actual_hex = std.fmt.bytesToHex(digest, .lower);
    try testing.expectEqualSlices(u8, expected_hex, &actual_hex);
}

fn fp_pow_u64(base: Fp, exp: u64) Fp {
    var result = Fp.one;
    var cur = base;
    var e = exp;
    var bit: u32 = 0;
    while (bit < 64) : (bit += 1) {
        if ((e & 1) == 1) {
            result = result.mul(cur);
        }
        cur = cur.square();
        e >>= 1;
    }
    assert(e == 0);
    return result;
}

fn domain_omega_inv() Fp {
    // 2^32 root of unity in Fp is 5^((p - 1) >> 32) mod p; raise to 2^(32 - 11) for order 2048.
    const t: u256 = (pallas.fp_modulus - 1) >> 32;
    const g = Fp.from_u64(5);
    var root32 = Fp.one;
    var cur = g;
    var exp = t;
    var bit: u32 = 0;
    while (bit < 256) : (bit += 1) {
        if ((exp & 1) == 1) {
            root32 = root32.mul(cur);
        }
        cur = cur.square();
        exp >>= 1;
    }
    assert(exp == 0);

    var omega = root32;
    var sq: u32 = 0;
    while (sq < 32 - domain_k) : (sq += 1) {
        omega = omega.square();
    }
    assert(fp_pow_u64(omega, domain_size).eql(Fp.one));
    assert(fp_pow_u64(omega, domain_size / 2).eql(Fp.one.neg()));
    return omega.invert().?;
}

test "embedded canonical fixture SHA-256 checksums match offline generator" {
    try expect_sha256_hex(
        fixture_srs,
        "292c2f696beceb806104da551669548976e9f0edcf7f53cc87387784bf67841d",
    );
    try expect_sha256_hex(
        fixture_insecure,
        "9dc50e75411326a74c4016535fb1bebe7f79e80f2083ee32712771995ebe09f8",
    );
    try expect_sha256_hex(
        fixture_fixed,
        "85c260a40ef8e943981f4399b954be7e4bda1ec867ea1e01158e058790659238",
    );
    try expect_sha256_hex(
        fixture_post_nu6_3,
        "14eda3318e143798a0fed62bed90e1bd818748b25196453b6f2203cf0f1fc89f",
    );
}

test "all three circuit versions initialize, pin generators, and guard version mixups" {
    try TestState.keys_insecure.init(.insecure);
    try TestState.keys_fixed.init(.fixed);
    try TestState.keys_post.init(.post_nu6_3);

    const entries = [_]struct { keys: *const Keys, version: Version, active: u32 }{
        .{ .keys = &TestState.keys_insecure, .version = .insecure, .active = 9 },
        .{ .keys = &TestState.keys_fixed, .version = .fixed, .active = 9 },
        .{ .keys = &TestState.keys_post, .version = .post_nu6_3, .active = 10 },
    };

    for (entries) |entry| {
        try entry.keys.check_version(entry.version);
        try testing.expectEqual(entry.version, entry.keys.version);
        const active_len: u32 = @intCast(entry.keys.active_instances().len);
        try testing.expectEqual(entry.active, active_len);
        const expected_rep = entry.version.expected_representative();
        try testing.expect(entry.keys.representative.eql(expected_rep));

        // Verify pinned coordinates of blinding generator W and IPA generator U.
        try testing.expect(
            point_matches_xy(entry.keys.blind, blind_generator_x, blind_generator_y),
        );
        try testing.expect(
            point_matches_xy(entry.keys.ipa, ipa_generator_x, ipa_generator_y),
        );

        // Cross-version checks must fail closed with VersionMismatch.
        for ([_]Version{ .insecure, .fixed, .post_nu6_3 }) |other| {
            if (other != entry.version) {
                try testing.expectError(
                    error.VersionMismatch,
                    entry.keys.check_version(other),
                );
            }
        }
    }

    // All three versions share identical SRS coefficient and Lagrange instance bases.
    for (0..domain_size) |i| {
        try testing.expectEqualSlices(
            u8,
            &TestState.keys_insecure.coefficients[i].to_bytes(),
            &TestState.keys_post.coefficients[i].to_bytes(),
        );
    }
    for (0..instance_count) |i| {
        try testing.expectEqualSlices(
            u8,
            &TestState.keys_fixed.instances[i].to_bytes(),
            &TestState.keys_post.instances[i].to_bytes(),
        );
    }
}

fn count_distinct_points(slices: []const []const Point) u32 {
    assert(slices.len > 0);
    var seen: [132][32]u8 = undefined;
    var count: u32 = 0;
    for (slices) |slice| {
        for (slice) |pt| {
            const enc = pt.to_bytes();
            var found = false;
            var i: u32 = 0;
            while (i < count) : (i += 1) {
                if (std.mem.eql(u8, &seen[i], &enc)) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                assert(count < seen.len);
                seen[count] = enc;
                count += 1;
            }
        }
    }
    assert(count <= seen.len);
    return count;
}

test "closed-world verifying-key deduplication and cross-version column mappings" {
    try TestState.keys_insecure.init(.insecure);
    try TestState.keys_fixed.init(.fixed);
    try TestState.keys_post.init(.post_nu6_3);

    const ins_f = TestState.keys_insecure.fixed[0..];
    const ins_s = TestState.keys_insecure.sigma[0..];
    const fix_f = TestState.keys_fixed.fixed[0..];
    const fix_s = TestState.keys_fixed.sigma[0..];
    const post_f = TestState.keys_post.fixed[0..];
    const post_s = TestState.keys_post.sigma[0..];

    // Exact closed-world distinct counts matching sensei_shared::records (44, 74, 47, 77).
    try testing.expectEqual(@as(u32, 44), count_distinct_points(&.{ ins_f, ins_s }));
    try testing.expectEqual(@as(u32, 44), count_distinct_points(&.{ fix_f, fix_s }));
    try testing.expectEqual(@as(u32, 44), count_distinct_points(&.{ post_f, post_s }));
    try testing.expectEqual(
        @as(u32, 74),
        count_distinct_points(&.{ post_f, post_s, fix_f, fix_s }),
    );
    try testing.expectEqual(
        @as(u32, 74),
        count_distinct_points(&.{ post_f, post_s, ins_f, ins_s }),
    );
    try testing.expectEqual(
        @as(u32, 47),
        count_distinct_points(&.{ fix_f, fix_s, ins_f, ins_s }),
    );
    try testing.expectEqual(
        distinct_vk_point_count,
        count_distinct_points(&.{ post_f, post_s, fix_f, fix_s, ins_f, ins_s }),
    );

    // Pre-NU6.2 (insecure) and NU6.2 (fixed) share all 29 fixed commitments; only sigma
    // columns {1, 2, 10} differ (anchoring variable-base scalar multiplication).
    for (0..fixed_count) |i| {
        try testing.expectEqualSlices(u8, &ins_f[i].to_bytes(), &fix_f[i].to_bytes());
    }
    var diff_sigma_mask: u32 = 0;
    for (0..sigma_count) |i| {
        const same = std.mem.eql(u8, &ins_s[i].to_bytes(), &fix_s[i].to_bytes());
        if (!same) {
            diff_sigma_mask |= @as(u32, 1) << @intCast(i);
        }
    }
    const expected_mask: u32 = (1 << 1) | (1 << 2) | (1 << 10);
    try testing.expectEqual(expected_mask, diff_sigma_mask);
}

test "all ten Lagrange instance bases satisfy 2048 * L_j == sum_i omega^(-i*j) * G_i" {
    try TestState.keys_post.init(.post_nu6_3);

    const omega_inv = domain_omega_inv();
    const n_scalar = Fp.from_u64(domain_size);

    // Direct group sum check for j = 0: 2048 * instances[0] == sum(coefficients).
    var coeff_sum = Point.identity;
    for (TestState.keys_post.coefficients) |pt| {
        coeff_sum = coeff_sum.add(pt);
    }
    const l0_scaled = TestState.keys_post.instances[0].mul(n_scalar);
    try testing.expectEqualSlices(u8, &coeff_sum.to_bytes(), &l0_scaled.to_bytes());

    // Exact inverse-DFT identity check via vesta.msm for all 10 Lagrange bases j = 0..9.
    var j: u32 = 0;
    while (j < instance_count) : (j += 1) {
        const step = fp_pow_u64(omega_inv, j);
        var cur = Fp.one;
        var i: u32 = 0;
        while (i < domain_size) : (i += 1) {
            TestState.msm_scalars[i] = cur;
            cur = cur.mul(step);
        }
        const rhs = try vesta.msm(&TestState.keys_post.coefficients, &TestState.msm_scalars);
        const lhs = TestState.keys_post.instances[j].mul(n_scalar);
        try testing.expectEqualSlices(u8, &rhs.to_bytes(), &lhs.to_bytes());
    }
}

test "malformed lengths, version swaps, and bad representatives fail closed" {
    const keys = &TestState.scratch_keys;
    try testing.expectError(
        error.InvalidLength,
        keys.init_from_bytes(.post_nu6_3, fixture_srs[0 .. srs_bytes_len - 1], fixture_post_nu6_3),
    );
    try testing.expectError(
        error.InvalidLength,
        keys.init_from_bytes(.post_nu6_3, fixture_srs, fixture_post_nu6_3[0 .. vk_bytes_len - 1]),
    );

    // Cross-version VK fixture rejected via RepresentativeMismatch.
    try testing.expectError(
        error.RepresentativeMismatch,
        keys.init_from_bytes(.post_nu6_3, fixture_srs, fixture_fixed),
    );
    try testing.expectError(
        error.RepresentativeMismatch,
        keys.init_from_bytes(.fixed, fixture_srs, fixture_insecure),
    );
    try testing.expectError(
        error.RepresentativeMismatch,
        keys.init_from_bytes(.insecure, fixture_srs, fixture_post_nu6_3),
    );

    // Non-canonical representative (>= p) rejected via MalformedRepresentative.
    @memcpy(&TestState.vk_copy, fixture_post_nu6_3);
    @memset(TestState.vk_copy[representative_byte_offset..], 0xff);
    try testing.expectError(
        error.MalformedRepresentative,
        keys.init_from_bytes(.post_nu6_3, fixture_srs, &TestState.vk_copy),
    );
}

test "identity and off-curve points in SRS and VK fail closed" {
    const keys = &TestState.scratch_keys;
    const srs_offsets = [_]u32{
        0,
        (domain_size - 1) * encoded_item_bytes,
        instances_byte_offset,
        blind_byte_offset,
        ipa_byte_offset,
    };
    for (srs_offsets) |off| {
        @memcpy(&TestState.srs_copy, fixture_srs);
        @memset(TestState.srs_copy[off..][0..encoded_item_bytes], 0);
        try testing.expectError(
            error.IdentityPoint,
            keys.init_from_bytes(.post_nu6_3, &TestState.srs_copy, fixture_post_nu6_3),
        );
        @memset(TestState.srs_copy[off..][0..encoded_item_bytes], 0xff);
        try testing.expectError(
            error.MalformedPoint,
            keys.init_from_bytes(.post_nu6_3, &TestState.srs_copy, fixture_post_nu6_3),
        );
    }

    const vk_offsets = [_]u32{ 0, sigma_byte_offset, (vk_point_count - 1) * encoded_item_bytes };
    for (vk_offsets) |off| {
        @memcpy(&TestState.vk_copy, fixture_post_nu6_3);
        @memset(TestState.vk_copy[off..][0..encoded_item_bytes], 0);
        try testing.expectError(
            error.IdentityPoint,
            keys.init_from_bytes(.post_nu6_3, fixture_srs, &TestState.vk_copy),
        );
        @memset(TestState.vk_copy[off..][0..encoded_item_bytes], 0xff);
        try testing.expectError(
            error.MalformedPoint,
            keys.init_from_bytes(.post_nu6_3, fixture_srs, &TestState.vk_copy),
        );
    }
}

test "seeded property test: random byte corruptions in VK never silently match" {
    var prng = std.Random.DefaultPrng.init(0x4841_4c4f_4b45_5953);
    const rng = prng.random();
    const keys = &TestState.scratch_keys;

    try TestState.keys_post.init(.post_nu6_3);
    for (0..64) |_| {
        @memcpy(&TestState.vk_copy, fixture_post_nu6_3);
        const byte_pos = rng.intRangeLessThan(u32, 0, vk_bytes_len);
        const flip_mask: u8 = @as(u8, 1) << rng.int(u3);
        TestState.vk_copy[byte_pos] ^= flip_mask;

        const res = keys.init_from_bytes(.post_nu6_3, fixture_srs, &TestState.vk_copy);
        if (byte_pos >= representative_byte_offset) {
            // Any bit flip in the representative must fail closed.
            const bad_rep = res == error.MalformedRepresentative or
                res == error.RepresentativeMismatch;
            try testing.expect(bad_rep);
        } else if (res) |_| {
            // If a flipped point happens to decode to another curve point, it must differ.
            const slot: u32 = byte_pos / encoded_item_bytes;
            if (slot < fixed_count) {
                try testing.expect(!std.mem.eql(
                    u8,
                    &keys.fixed[slot].to_bytes(),
                    &TestState.keys_post.fixed[slot].to_bytes(),
                ));
            } else {
                const s: u32 = slot - fixed_count;
                try testing.expect(!std.mem.eql(
                    u8,
                    &keys.sigma[s].to_bytes(),
                    &TestState.keys_post.sigma[s].to_bytes(),
                ));
            }
        } else |err| {
            try testing.expect(err == error.MalformedPoint or err == error.IdentityPoint);
        }
    }
}
