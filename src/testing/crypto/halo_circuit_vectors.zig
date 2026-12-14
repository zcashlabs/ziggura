//! Independent Orchard Halo 2 circuit proof vector decoding and conformance tests.
//!
//! Covers positive and negative verification across all three pinned circuit versions
//! (`insecure`, `fixed`, `post_nu6_3`, including cross-address-restricted `post_nu6_3`)
//! through both the default variable-base oracle (`halo.verify`) and the accelerated
//! runtime path (`halo.Verifier.check`), including version transitions and key reloads.
//!
//! Provenance & licenses:
//! - Verbatim raw upstream circuit test cases (`src/testdata/halo-circuit-*.bin`, 20,618 B):
//!   copied byte-for-byte from `zakura-core/common`
//!   `crates/orchard/src/circuit_data/circuit_proof_test_case_{insecure,fixed,post_nu6_3,
//!   post_nu6_3_restricted}.bin` (MIT OR Apache-2.0).
//! - Binary record layout matches `crates/orchard/src/circuit/compatibility.rs`
//!   (`LegacyTwoFlags`: 5x32 B fields + 2 flag bytes + 4,992 B proof = 5,154 B;
//!   `PostNu6_3ThreeFlags`: 5x32 B fields + 3 flag bytes + 4,992 B proof = 5,155 B).
//! - Multi-action mainnet/NU6.3/NU7 fixtures reused from `src/testdata/halo-proof-*.bin`
//!   and runtime transaction checks loaded from `fixtures/nu7.zref` via `src/audit/reference.zig`.
//! - Public input slot ordering & Pallas encoding: Zcash Protocol Spec §4.17.4, §5.4.9.6.

const std = @import("std");
const test_pages = @import("../pages.zig").allocator;
const assert = std.debug.assert;
const pallas = @import("../../crypto/root.zig").pallas;
const halo = @import("../../crypto/root.zig").halo2;
const halo_queries = @import("../../crypto/root.zig").queries;

pub const Fp = pallas.Fp;
pub const Version = halo.Version;
pub const Statement = halo.Statement;

pub const Error = error{
    InvalidLength,
    InvalidAnchor,
    InvalidValueCommitment,
    InvalidNullifier,
    InvalidVerificationKey,
    IdentityVerificationKey,
    InvalidNoteCommitment,
    InvalidFlag,
    InvalidProofLength,
    DigestMismatch,
};

pub const Encoding = enum {
    legacy_two_flags,
    post_nu6_3_three_flags,

    pub fn header_len(self: Encoding) u32 {
        comptime assert(single_action_proof_len == 4992);
        const len: u32 = switch (self) {
            .legacy_two_flags => 162,
            .post_nu6_3_three_flags => 163,
        };
        assert(len == 162 or len == 163);
        return len;
    }
};

pub const single_action_proof_len: u32 = halo_queries.proof_bytes(1);
pub const legacy_record_len: u32 = 162 + single_action_proof_len;
pub const post_nu6_3_record_len: u32 = 163 + single_action_proof_len;

pub const RawCase = struct {
    name: []const u8,
    version: Version,
    encoding: Encoding,
    bytes: []const u8,
    sha256_hex: *const [64]u8,
};

pub const DecodedCase = struct {
    statement: Statement,
    proof: []const u8,
};

const raw_insecure = @embedFile("../../testdata/halo2/halo-circuit-insecure.bin");
const raw_fixed = @embedFile("../../testdata/halo2/halo-circuit-fixed.bin");
const raw_post_nu6_3 = @embedFile("../../testdata/halo2/halo-circuit-post-nu6-3.bin");
const raw_post_restricted = @embedFile(
    "../../testdata/halo2/halo-circuit-post-nu6-3-restricted.bin",
);

pub const raw_cases = [_]RawCase{
    .{
        .name = "insecure",
        .version = .insecure,
        .encoding = .legacy_two_flags,
        .bytes = raw_insecure,
        .sha256_hex = "40347437e6bf604f51af059ee7d560ee893507c2ba35b61e3dd0db5ec1358662",
    },
    .{
        .name = "fixed",
        .version = .fixed,
        .encoding = .legacy_two_flags,
        .bytes = raw_fixed,
        .sha256_hex = "628b03e73f5533e3a21103d8c041414191f56b2b3a3affe468adfe92e99ae468",
    },
    .{
        .name = "post_nu6_3",
        .version = .post_nu6_3,
        .encoding = .post_nu6_3_three_flags,
        .bytes = raw_post_nu6_3,
        .sha256_hex = "3be9c159e5f238566a814b5446716b31bade2c1fd82c45ee8582ddf500df165a",
    },
    .{
        .name = "post_nu6_3_restricted",
        .version = .post_nu6_3,
        .encoding = .post_nu6_3_three_flags,
        .bytes = raw_post_restricted,
        .sha256_hex = "994492e214928e03456767c7c1ee7359d161f00a54d4ecb4ad55883968600c72",
    },
};

comptime {
    assert(single_action_proof_len == 4992);
    assert(legacy_record_len == 5154);
    assert(post_nu6_3_record_len == 5155);
    assert(raw_insecure.len == legacy_record_len);
    assert(raw_fixed.len == legacy_record_len);
    assert(raw_post_nu6_3.len == post_nu6_3_record_len);
    assert(raw_post_restricted.len == post_nu6_3_record_len);
    assert(raw_insecure.len + raw_fixed.len + raw_post_nu6_3.len + raw_post_restricted.len <=
        80 * 1024);
}

fn decode_flag_byte(byte: u8) Error!Fp {
    comptime assert(Fp.zero.is_zero());
    if (byte == 0) return Fp.zero;
    if (byte == 1) return Fp.one;
    assert(byte >= 2);
    return error.InvalidFlag;
}

/// Verifies the SHA-256 provenance digest of a raw fixture slice.
pub fn verify_digest(bytes: []const u8, expected_hex: *const [64]u8) Error!void {
    assert(expected_hex.len == 64);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    const actual_hex = std.fmt.bytesToHex(digest, .lower);
    assert(actual_hex.len == 64);
    if (!std.mem.eql(u8, &actual_hex, expected_hex)) {
        return error.DigestMismatch;
    }
}

/// Decodes an immutable Orchard compatibility test case into a canonical `halo.Statement`
/// and borrowed raw Halo 2 proof slice with zero heap allocation.
pub fn decode_raw_case(bytes: []const u8, encoding: Encoding) Error!DecodedCase {
    const hdr_len = encoding.header_len();
    if (bytes.len < hdr_len) return error.InvalidLength;
    const proof = bytes[hdr_len..];
    if (proof.len != single_action_proof_len) return error.InvalidProofLength;

    const anchor = Fp.from_bytes(bytes[0..32].*) catch return error.InvalidAnchor;
    const cv_net = pallas.Affine.from_bytes(bytes[32..64].*) catch {
        return error.InvalidValueCommitment;
    };
    const nf_old = Fp.from_bytes(bytes[64..96].*) catch return error.InvalidNullifier;
    const rk = pallas.Affine.from_bytes(bytes[96..128].*) catch {
        return error.InvalidVerificationKey;
    };
    if (rk.is_identity()) return error.IdentityVerificationKey;
    const cmx = Fp.from_bytes(bytes[128..160].*) catch return error.InvalidNoteCommitment;

    const enable_spend = try decode_flag_byte(bytes[160]);
    const enable_output = try decode_flag_byte(bytes[161]);
    const disable_cross_address: Fp = switch (encoding) {
        .legacy_two_flags => Fp.zero,
        .post_nu6_3_three_flags => try decode_flag_byte(bytes[162]),
    };

    assert(!cv_net.is_identity() or (cv_net.x.is_zero() and cv_net.y.is_zero()));
    assert(!rk.is_identity());
    return .{
        .statement = .{
            anchor,
            cv_net.x,
            cv_net.y,
            nf_old,
            rk.x,
            rk.y,
            cmx,
            enable_spend,
            enable_output,
            disable_cross_address,
        },
        .proof = proof,
    };
}

// ============================================================================
// Tests (startup heap allocation only; zero production allocation or I/O)
// ============================================================================

const testing = std.testing;
const codec = @import("../../common/root.zig").codec;
const block = @import("../../consensus/root.zig").block;
const transaction = @import("../../chain/root.zig").transaction;
const orchard_auth = @import("../../consensus/root.zig").orchard_auth;
const reference = @import("../../audit/root.zig").reference;

const page_alloc = test_pages;

const fixture_insecure_2 = @embedFile("../../testdata/halo2/halo-proof-insecure-2.bin");
const fixture_post_2 = @embedFile("../../testdata/halo2/halo-proof-post-nu6-3-2.bin");
const fixture_post_restricted_2 = @embedFile(
    "../../testdata/halo2/halo-proof-post-nu6-3-restricted-2.bin",
);
const fixture_post_4 = @embedFile("../../testdata/halo2/halo-proof-post-nu6-3-4.bin");

const TestHarness = struct {
    workspace: halo.Workspace,
    keys: halo.Keys,
    verifier: halo.Verifier,
    proof_buf: [single_action_proof_len + 1]u8,
    statements: [8]Statement,

    fn create() !*TestHarness {
        const self = try page_alloc.create(TestHarness);
        const verifier = &self.verifier;
        verifier.init();
        assert(verifier.loaded == null);
        assert(@sizeOf(halo.Statement) == 320);
        return self;
    }

    fn destroy(self: *TestHarness) void {
        assert(self.proof_buf.len == single_action_proof_len + 1);
        assert(self.statements.len == 8);
        page_alloc.destroy(self);
    }

    fn check_both_ok(
        self: *TestHarness,
        version: Version,
        stmts: []const Statement,
        proof: []const u8,
    ) !void {
        assert(stmts.len >= 1);
        const keys = &self.keys;
        try keys.init(version);
        try halo.verify(&self.workspace, keys, version, stmts, proof);
        const verifier = &self.verifier;
        try verifier.check(version, stmts, proof);
        const v_keys = &verifier.keys;
        assert(verifier.loaded == version);
        try testing.expectEqual(version, verifier.loaded.?);
        try testing.expectEqual(version, v_keys.version);
    }

    fn check_both_err(
        self: *TestHarness,
        expected: halo.Error,
        version: Version,
        stmts: []const Statement,
        proof: []const u8,
    ) !void {
        assert(stmts.len <= self.statements.len);
        const keys = &self.keys;
        try keys.init(version);
        try testing.expectError(
            expected,
            halo.verify(&self.workspace, keys, version, stmts, proof),
        );
        const verifier = &self.verifier;
        try testing.expectError(expected, verifier.check(version, stmts, proof));
        assert(keys.version == version);
    }
};

const ParsedHaloFixture = struct {
    version: Version,
    count: u32,
    proof: []const u8,
};

fn parse_halo_fixture(blob: []const u8, out: []Statement) ParsedHaloFixture {
    assert(blob.len >= 12);
    assert(std.mem.eql(u8, blob[0..8], "HALO0001"));
    const version: Version = switch (blob[8]) {
        0 => .insecure,
        1 => .fixed,
        2 => .post_nu6_3,
        else => unreachable,
    };
    const count: u32 = std.mem.readInt(u16, blob[10..12], .little);
    assert(count >= 1 and count <= out.len);
    const proof_start: u32 = 12 + count * halo_queries.instance_value_count * 32;
    assert(blob.len == proof_start + halo_queries.proof_bytes(count));
    for (0..count) |a| {
        for (0..halo_queries.instance_value_count) |slot| {
            const off: usize = 12 + (a * halo_queries.instance_value_count + slot) * 32;
            out[a][slot] = Fp.from_bytes(blob[off..][0..32].*) catch unreachable;
        }
    }
    return .{ .version = version, .count = count, .proof = blob[proof_start..] };
}

fn find_and_check_zref_bundle(
    h: *TestHarness,
    zref_bytes: []const u8,
    target_height: u32,
    pool: orchard_auth.Pool,
) !void {
    assert(target_height >= reference.first and target_height <= reference.last);
    var reader = try reference.Reader.init(zref_bytes);
    var found = false;
    while (reader.next_height <= target_height) {
        const rec = try reader.next();
        if (rec.height != target_height) continue;
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var tx_reader = try codec.Reader.init(parsed.transactions);
        for (0..parsed.count) |_| {
            const tx = try transaction.Tx.read(&tx_reader);
            const bundle = if (pool == .orchard) &tx.orchard else &tx.ironwood;
            if (bundle.count < 2 or bundle.count > h.statements.len) continue;
            for (0..bundle.count) |i| {
                h.statements[i] = try orchard_auth.statement(bundle, @intCast(i), pool, true);
            }
            const stmts = h.statements[0..bundle.count];
            try h.check_both_ok(.post_nu6_3, stmts, bundle.proof);
            // Swapping real action statements must fail on both paths.
            const saved = stmts[0];
            stmts[0] = stmts[1];
            stmts[1] = saved;
            try h.check_both_err(error.InvalidProof, .post_nu6_3, stmts, bundle.proof);
            found = true;
            break;
        }
    }
    assert(found);
    try testing.expect(found);
}

test "pinned digests and positive verification across all circuit versions and transitions" {
    const h = try TestHarness.create();
    defer h.destroy();

    for (raw_cases) |rc| {
        try verify_digest(rc.bytes, rc.sha256_hex);
        const decoded = try decode_raw_case(rc.bytes, rc.encoding);
        const stmts = [_]Statement{decoded.statement};
        try h.check_both_ok(rc.version, &stmts, decoded.proof);
    }

    // Exercise explicit version transitions on the same Verifier instance, returning to `fixed`.
    const verifier = &h.verifier;
    const v_keys = &verifier.keys;
    const order = [_]usize{ 0, 1, 2, 3, 1, 0, 2, 1 };
    for (order) |idx| {
        const rc = raw_cases[idx];
        const decoded = try decode_raw_case(rc.bytes, rc.encoding);
        const stmts = [_]Statement{decoded.statement};
        try verifier.check(rc.version, &stmts, decoded.proof);
        try testing.expectEqual(rc.version, verifier.loaded.?);
        try testing.expectEqual(rc.version, v_keys.version);
    }
}

test "full 4x3 cross-version matrix and key version mismatch fail closed on both paths" {
    const h = try TestHarness.create();
    defer h.destroy();

    const versions = [_]Version{ .insecure, .fixed, .post_nu6_3 };
    for (raw_cases) |rc| {
        const decoded = try decode_raw_case(rc.bytes, rc.encoding);
        const stmts = [_]Statement{decoded.statement};
        for (versions) |target| {
            if (target == rc.version) {
                try h.check_both_ok(target, &stmts, decoded.proof);
            } else {
                const expected: halo.Error = if (!decoded.statement[9].is_zero() and
                    target != .post_nu6_3)
                    error.InvalidStatement
                else
                    error.InvalidProof;
                try h.check_both_err(expected, target, &stmts, decoded.proof);
            }
        }
    }

    // Explicit wrong-key-path checks on halo.verify (`keys.version != version`).
    const fixed_dec = try decode_raw_case(raw_cases[1].bytes, raw_cases[1].encoding);
    const fixed_stmts = [_]Statement{fixed_dec.statement};
    try h.keys.init(.post_nu6_3);
    try testing.expectError(
        error.KeyVersionMismatch,
        halo.verify(&h.workspace, &h.keys, .fixed, &fixed_stmts, fixed_dec.proof),
    );
    try h.keys.init(.insecure);
    try testing.expectError(
        error.KeyVersionMismatch,
        halo.verify(&h.workspace, &h.keys, .fixed, &fixed_stmts, fixed_dec.proof),
    );
    try h.keys.init(.fixed);
    try testing.expectError(
        error.KeyVersionMismatch,
        halo.verify(&h.workspace, &h.keys, .post_nu6_3, &fixed_stmts, fixed_dec.proof),
    );

    // Same Verifier still accepts valid `fixed` after all negative checks.
    try h.check_both_ok(.fixed, &fixed_stmts, fixed_dec.proof);
}

test "fixed and companion vectors enforce length, trailing bytes, statement and proof mutations" {
    const h = try TestHarness.create();
    defer h.destroy();

    for (raw_cases) |rc| {
        const decoded = try decode_raw_case(rc.bytes, rc.encoding);
        var stmts = [_]Statement{decoded.statement};

        // Truncated proof must fail on both paths.
        try h.check_both_err(
            error.InvalidProofLength,
            rc.version,
            &stmts,
            decoded.proof[0 .. decoded.proof.len - 1],
        );

        // Trailing byte: accepted only for pre-NU6.2 `.insecure`, rejected for `.fixed` & NU6.3.
        @memcpy(h.proof_buf[0..single_action_proof_len], decoded.proof);
        h.proof_buf[single_action_proof_len] = 0xa5;
        if (rc.version == .insecure) {
            try h.check_both_ok(rc.version, &stmts, &h.proof_buf);
        } else {
            try h.check_both_err(error.InvalidProofLength, rc.version, &stmts, &h.proof_buf);
        }

        // Single-bit proof corruptions at front, middle, and tail fail closed on both paths.
        for ([_]usize{ 0, single_action_proof_len / 2, single_action_proof_len - 1 }) |off| {
            @memcpy(h.proof_buf[0..single_action_proof_len], decoded.proof);
            h.proof_buf[off] ^= 0x01;
            try h.check_both_err(
                error.InvalidProof,
                rc.version,
                &stmts,
                h.proof_buf[0..single_action_proof_len],
            );
        }

        // Statement mutations across field slots, flags, and slot 9 restriction rules.
        for ([_]usize{ 0, 1, 3, 4, 6, 7, 8 }) |slot| {
            const saved = stmts[0][slot];
            stmts[0][slot] = if (slot >= 7) Fp.one.sub(saved) else saved.add(Fp.one);
            try h.check_both_err(error.InvalidProof, rc.version, &stmts, decoded.proof);
            stmts[0][slot] = saved;
        }
        const saved_slot9 = stmts[0][9];
        stmts[0][9] = Fp.one.sub(saved_slot9);
        const slot9_err: halo.Error = if (rc.version == .post_nu6_3)
            error.InvalidProof
        else
            error.InvalidStatement;
        try h.check_both_err(slot9_err, rc.version, &stmts, decoded.proof);
        stmts[0][9] = saved_slot9;

        // Clean recovery on the exact same Verifier & Workspace after mutations.
        try h.check_both_ok(rc.version, &stmts, decoded.proof);
    }
}

test "multi-action reordering, version interleaving, and nu7.zref live tx conformance" {
    const h = try TestHarness.create();
    defer h.destroy();

    const fixed_dec = try decode_raw_case(raw_cases[1].bytes, raw_cases[1].encoding);
    const fixed_stmts = [_]Statement{fixed_dec.statement};

    // Reuse existing multi-action fixtures across insecure and post_nu6_3, interleaved with fixed.
    for ([_][]const u8{
        fixture_insecure_2,
        fixture_post_2,
        fixture_post_restricted_2,
        fixture_post_4,
    }) |blob| {
        const parsed = parse_halo_fixture(blob, &h.statements);
        const stmts = h.statements[0..parsed.count];
        try h.check_both_ok(parsed.version, stmts, parsed.proof);

        // Reordering Action 0 and Action 1 statements fails on both oracle and accelerated paths.
        const saved0 = stmts[0];
        stmts[0] = stmts[1];
        stmts[1] = saved0;
        try h.check_both_err(error.InvalidProof, parsed.version, stmts, parsed.proof);

        // Duplicating Action 0 across slots 0 and 1 fails closed on both paths.
        stmts[0] = saved0;
        const saved1 = stmts[1];
        stmts[1] = saved0;
        try h.check_both_err(error.InvalidProof, parsed.version, stmts, parsed.proof);
        stmts[1] = saved1;

        // Interleave back to single-action `.fixed` on the same Verifier to test reload hygiene.
        try h.check_both_ok(.fixed, &fixed_stmts, fixed_dec.proof);
    }

    // Load real mainnet/NU7 transactions from fixtures/nu7.zref at runtime (tests only).
    const zref_bytes = try std.fs.cwd().readFileAlloc(
        page_alloc,
        "fixtures/nu7.zref",
        reference.file_size + 1,
    );
    defer page_alloc.free(zref_bytes);
    try find_and_check_zref_bundle(h, zref_bytes, 3_543_368, .orchard);
    try find_and_check_zref_bundle(h, zref_bytes, 3_543_405, .ironwood);
}

test "malformed raw circuit fixtures fail closed without panicking" {
    const bad_hex = "0000000000000000000000000000000000000000000000000000000000000000";
    try testing.expectError(error.DigestMismatch, verify_digest(raw_fixed, bad_hex));

    try testing.expectError(
        error.InvalidLength,
        decode_raw_case(raw_fixed[0..161], .legacy_two_flags),
    );
    try testing.expectError(
        error.InvalidProofLength,
        decode_raw_case(raw_fixed[0 .. raw_fixed.len - 1], .legacy_two_flags),
    );

    const buf = try page_alloc.alloc(u8, post_nu6_3_record_len + 1);
    defer page_alloc.free(buf);
    @memcpy(buf[0..legacy_record_len], raw_fixed);
    buf[legacy_record_len] = 0x00;
    try testing.expectError(
        error.InvalidProofLength,
        decode_raw_case(buf[0 .. legacy_record_len + 1], .legacy_two_flags),
    );

    // Non-boolean flag byte (`2`) rejected in both legacy and post-NU6.3 encodings.
    @memcpy(buf[0..legacy_record_len], raw_fixed);
    buf[160] = 2;
    try testing.expectError(
        error.InvalidFlag,
        decode_raw_case(buf[0..legacy_record_len], .legacy_two_flags),
    );
    @memcpy(buf[0..post_nu6_3_record_len], raw_post_nu6_3);
    buf[162] = 0xff;
    try testing.expectError(
        error.InvalidFlag,
        decode_raw_case(buf[0..post_nu6_3_record_len], .post_nu6_3_three_flags),
    );

    // Identity `rk` (`[0; 32]`) and non-canonical `anchor` / `cv_net` / `cmx` fail closed.
    @memcpy(buf[0..legacy_record_len], raw_fixed);
    @memset(buf[96..128], 0x00);
    try testing.expectError(
        error.IdentityVerificationKey,
        decode_raw_case(buf[0..legacy_record_len], .legacy_two_flags),
    );
    @memcpy(buf[0..legacy_record_len], raw_fixed);
    @memset(buf[0..32], 0xff);
    try testing.expectError(
        error.InvalidAnchor,
        decode_raw_case(buf[0..legacy_record_len], .legacy_two_flags),
    );
    @memcpy(buf[0..legacy_record_len], raw_fixed);
    @memset(buf[32..64], 0xff);
    try testing.expectError(
        error.InvalidValueCommitment,
        decode_raw_case(buf[0..legacy_record_len], .legacy_two_flags),
    );
    @memcpy(buf[0..legacy_record_len], raw_fixed);
    @memset(buf[128..160], 0xff);
    try testing.expectError(
        error.InvalidNoteCommitment,
        decode_raw_case(buf[0..legacy_record_len], .legacy_two_flags),
    );
}
