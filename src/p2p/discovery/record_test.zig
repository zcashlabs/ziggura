//! Known-answer, adversarial, boundary, and seeded property tests for `discovery_record.zig`.
//!
//! Includes the independent cross-implementation KAT vector from Zakura's `record_kat.json`
//! (MIT OR Apache-2.0; produced with Python `cryptography` 41.0.7, `hashlib`, and RustCrypto
//! `ml-dsa` 0.1.2).

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;
const auth = @import("../../quic/root.zig").auth;
const mldsa = @import("../../crypto/root.zig").mldsa;
const dr = @import("record.zig");

const test_now: u64 = 1_800_000_000;
const test_chain: [32]u8 = [_]u8{7} ** 32;

fn test_context() dr.Context {
    const ctx = dr.Context{
        .network_id = dr.network_regtest,
        .chain_id = test_chain,
        .now = test_now,
        .protocol_min = 5,
        .protocol_max = 5,
    };
    assert(ctx.network_id == dr.network_regtest);
    assert(ctx.protocol_min <= ctx.protocol_max);
    return ctx;
}

fn make_identity(seed: [32]u8) !*auth.ZakuraIdentity {
    const id = try testing.allocator.create(auth.ZakuraIdentity);
    errdefer testing.allocator.destroy(id);
    try id.init_in_place(seed);
    assert(id.credential_spki[0] == 0x30);
    assert(id.node_id.len == 32);
    return id;
}

fn free_identity(id: *auth.ZakuraIdentity) void {
    assert(id.node_id.len == 32);
    id.wipe();
    assert(std.mem.eql(u8, &id.ed25519_seed, &([_]u8{0} ** 32)));
    testing.allocator.destroy(id);
}

fn hex_to_bytes(comptime hex: []const u8) [hex.len / 2]u8 {
    comptime assert(hex.len % 2 == 0);
    var out: [hex.len / 2]u8 = undefined;
    for (0..out.len) |i| {
        const hi = hex_nibble(hex[2 * i]);
        const lo = hex_nibble(hex[2 * i + 1]);
        out[i] = (@as(u8, hi) << 4) | lo;
    }
    return out;
}

fn hex_nibble(ch: u8) u4 {
    return switch (ch) {
        '0'...'9' => @intCast(ch - '0'),
        'a'...'f' => @intCast(ch - 'a' + 10),
        'A'...'F' => @intCast(ch - 'A' + 10),
        else => unreachable,
    };
}

/// Re-signs `body` with `identity`'s Ed25519 key ONLY, producing a wire record with a valid
/// outer Ed25519 signature over arbitrary/tampered `body` bytes (for testing ML-DSA checks).
fn build_ed25519_signed_record(
    out: []u8,
    identity: *const auth.ZakuraIdentity,
    body: []const u8,
) ![]const u8 {
    assert(body.len >= dr.min_body_bytes);
    assert(body.len <= dr.max_body_bytes);
    const total = 4 + body.len + auth.ed25519_sig_bytes;
    assert(out.len >= total);

    const pre = try testing.allocator.alloc(u8, dr.preimage_prefix_bytes + body.len);
    defer testing.allocator.free(pre);
    @memcpy(pre[0..dr.record_sig_domain.len], dr.record_sig_domain);
    std.mem.writeInt(
        u16,
        pre[dr.record_sig_domain.len..dr.preimage_prefix_bytes],
        dr.record_format_version,
        .little,
    );
    @memcpy(pre[dr.preimage_prefix_bytes..], body);

    const ed_sig = try auth.sign_ed25519_deterministic(identity.ed25519_seed, pre);
    std.mem.writeInt(u32, out[0..4], @intCast(body.len), .little);
    @memcpy(out[4 .. 4 + body.len], body);
    @memcpy(out[4 + body.len .. total], &ed_sig);
    return out[0..total];
}

/// Builds a wire record whose `body` keeps `fixed_body` and appends `ext_area`, signed ONLY
/// with `identity`'s outer Ed25519 signature.
fn build_with_extensions(
    out: []u8,
    identity: *const auth.ZakuraIdentity,
    fixed_body: []const u8,
    ext_area: []const u8,
) ![]const u8 {
    assert(fixed_body.len >= dr.min_body_bytes);
    assert(fixed_body.len + ext_area.len <= dr.max_body_bytes);
    const body = try testing.allocator.alloc(u8, fixed_body.len + ext_area.len);
    defer testing.allocator.free(body);
    @memcpy(body[0..fixed_body.len], fixed_body);
    @memcpy(body[fixed_body.len..], ext_area);
    return build_ed25519_signed_record(out, identity, body);
}

fn append_tlv(buf: []u8, pos: usize, kind: u16, value: []const u8) usize {
    assert(pos + 4 + value.len <= buf.len);
    assert(value.len <= std.math.maxInt(u16));
    std.mem.writeInt(u16, buf[pos..][0..2], kind, .little);
    std.mem.writeInt(u16, buf[pos + 2 ..][0..2], @intCast(value.len), .little);
    @memcpy(buf[pos + 4 .. pos + 4 + value.len], value);
    return pos + 4 + value.len;
}

test "stock independent KAT vector reproduces exact node id, body, and Ed25519/ML-DSA signatures" {
    const kat_seed = hex_to_bytes(
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
    );
    const kat_rand = hex_to_bytes(
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
    );
    const kat_ed_pk = hex_to_bytes(
        "2543b92ff1095511476adc8369db6ddc933665a11978dda1404ee1066ca9559d",
    );
    const kat_node_id = hex_to_bytes(
        "71682c8ed64c662927fd84c16b7ffb8022530388f3639e3fc350780ab0659646",
    );
    const kat_unknown_ext = hex_to_bytes("01700300aabbcc");
    const kat_header_prefix = hex_to_bytes(
        "6a1500000201002543b92ff1095511476adc8369db6ddc933665a11978dda140" ++
            "4ee1066ca9559d03004a95ed4a9e40ed60b6e6a3bdff4f153cc87b41c7e6420c" ++
            "28d25809fa870972890200042d211e0a29200626064700470000000000000000" ++
            "00001039470000000000000000020013007a616b7572612e646973636f766572" ++
            "792e763114007a616b7572612e626c6f636b5f73796e632e7631050005000300" ++
            "0000070707070707070707070707070707070707070707070707070707070707" ++
            "070708070605040302013cd2496b0000000001700300aabbcc0100a007",
    );
    const kat_ed_sig = hex_to_bytes(
        "1789ff8b6019f9900e455610491ced2622157c71f30b6153c064ea9c7f4650d2" ++
            "71a4a881b04861ee3d47285ea8b0c187d519da54d27a78feea66d635ec008804",
    );

    const id = try make_identity(kat_seed);
    defer free_identity(id);
    try testing.expectEqualSlices(u8, &kat_ed_pk, &id.ed25519_public_key);
    try testing.expectEqualSlices(u8, &kat_node_id, &id.node_id);

    const addrs = [_]std.net.Address{
        std.net.Address.initIp4(.{ 45, 33, 30, 10 }, 8233),
        std.net.Address.initIp6(
            .{ 0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 },
            18233,
            0,
            0,
        ),
    };
    const services = [_][]const u8{ dr.service_discovery, dr.service_block_sync };
    const ctx = test_context();

    const buf = try testing.allocator.alloc(u8, dr.max_record_bytes);
    defer testing.allocator.free(buf);
    const wire = try dr.sign_with_extensions(
        buf,
        id,
        ctx,
        72_623_859_790_382_856,
        1_800_000_060,
        &addrs,
        &services,
        &kat_unknown_ext,
        kat_rand,
    );

    // Exact wire length (4 + 5482 + 64 = 5550), exact prefix, and exact 64-byte Ed25519 signature
    // (which cryptographically binds every byte of the body and ML-DSA-65 key/signature TLVs).
    try testing.expectEqual(@as(usize, 5550), wire.len);
    try testing.expectEqualSlices(u8, &kat_header_prefix, wire[0..kat_header_prefix.len]);
    try testing.expectEqualSlices(u8, &kat_ed_sig, wire[wire.len - 64 ..]);

    const verified = try dr.verify(wire, ctx);
    try testing.expectEqualSlices(u8, &kat_node_id, &verified.node_id);
    try testing.expectEqual(@as(u64, 72_623_859_790_382_856), verified.sequence);
    try testing.expectEqual(@as(u64, 1_800_000_060), verified.expires);
    try testing.expectEqual(@as(u8, 2), verified.addr_count);
    try testing.expect(verified.addrs[0].eql(addrs[0]));
    try testing.expect(verified.addrs[1].eql(addrs[1]));
    try testing.expectEqual(@as(u8, 2), verified.service_count);
    try testing.expect(verified.has_service(dr.service_discovery));
    try testing.expect(verified.has_service(dr.service_block_sync));
    try testing.expect(!verified.has_service(dr.service_header_sync));
    const ext = try dr.parse_signature_extensions(verified.extensions);
    try testing.expectEqualSlices(u8, &kat_unknown_ext, ext.other);
}

test "sign, parse, and verify roundtrip with IPv6 flowinfo/scope, empty lists, and max bounds" {
    try testing.expect(@sizeOf(dr.Record) < 2048);

    const id = try make_identity([_]u8{0x11} ** 32);
    defer free_identity(id);

    const ctx = test_context();
    const buf = try testing.allocator.alloc(u8, dr.max_record_bytes);
    defer testing.allocator.free(buf);

    // Empty addrs and services, deterministic signing, different randomness differs.
    const empty_a = try dr.sign(buf, id, ctx, 1, test_now + 60, &.{}, &.{}, [_]u8{1} ** 32);
    const rec_empty = try dr.verify(empty_a, ctx);
    try testing.expectEqual(@as(u8, 0), rec_empty.addr_count);
    try testing.expectEqual(@as(u8, 0), rec_empty.service_count);
    try testing.expectEqualSlices(u8, &id.node_id, &rec_empty.node_id);

    const buf2 = try testing.allocator.alloc(u8, dr.max_record_bytes);
    defer testing.allocator.free(buf2);
    const empty_b = try dr.sign(buf2, id, ctx, 1, test_now + 60, &.{}, &.{}, [_]u8{1} ** 32);
    try testing.expectEqualSlices(u8, empty_a, empty_b);
    const empty_c = try dr.sign(buf2, id, ctx, 1, test_now + 60, &.{}, &.{}, [_]u8{2} ** 32);
    try testing.expect(!std.mem.eql(u8, empty_a, empty_c));
    _ = try dr.verify(empty_c, ctx);

    // BufferTooSmall leaves output untouched.
    var small = [_]u8{0xee} ** 128;
    try testing.expectError(
        error.BufferTooSmall,
        dr.sign(&small, id, ctx, 1, test_now + 60, &.{}, &.{}, [_]u8{3} ** 32),
    );
    try testing.expectEqualSlices(u8, &([_]u8{0xee} ** 128), &small);

    // Max 8 addresses (including IPv6 flowinfo/scope_id) + max 8 32-byte services.
    const max_addrs = [_]std.net.Address{
        std.net.Address.initIp4(.{ 1, 2, 3, 4 }, 8233),
        std.net.Address.initIp6(
            .{ 0x20, 0x01, 0x0d, 0xb8 } ++ ([_]u8{0} ** 11) ++ .{1},
            18233,
            0x12345,
            7,
        ),
        std.net.Address.initIp4(.{ 45, 33, 30, 10 }, 1),
        std.net.Address.initIp6(.{0x26} ++ ([_]u8{0} ** 14) ++ .{2}, 65535, 0xabcde, 42),
        std.net.Address.initIp4(.{ 9, 9, 9, 9 }, 443),
        std.net.Address.initIp4(.{ 8, 8, 8, 8 }, 53),
        std.net.Address.initIp4(.{ 198, 51, 100, 1 }, 9000),
        std.net.Address.initIp6(.{0x2a} ++ ([_]u8{0} ** 14) ++ .{9}, 1234, 0, 99),
    };
    const svc32 = "abcdefghijklmnopqrstuvwxyz012345";
    const max_svcs = [_][]const u8{
        svc32, svc32, svc32, svc32, svc32, svc32, svc32, svc32,
    };
    const full = try dr.sign(
        buf,
        id,
        ctx,
        99,
        test_now + 120,
        &max_addrs,
        &max_svcs,
        [_]u8{4} ** 32,
    );
    const parsed = try dr.verify(full, ctx);
    try testing.expectEqual(@as(u8, 8), parsed.addr_count);
    try testing.expectEqual(@as(u8, 8), parsed.service_count);
    for (0..8) |i| {
        try testing.expect(parsed.addrs[i].eql(max_addrs[i]));
        try testing.expectEqualSlices(u8, max_svcs[i], parsed.services[i]);
    }
    try testing.expectEqual(@as(u32, 0x12345), parsed.addrs[1].in6.sa.flowinfo);
    try testing.expectEqual(@as(u32, 7), parsed.addrs[1].in6.sa.scope_id);

    // Exact max_record_bytes (9,601) succeeds; 9,602 is rejected as OversizedRecord.
    const base_body_len = parsed.body_bytes().len - dr.ml_dsa_65_ext_bytes;
    const room = dr.max_body_bytes - base_body_len - dr.ml_dsa_65_ext_bytes;
    const big_ext = try testing.allocator.alloc(u8, room);
    defer testing.allocator.free(big_ext);
    std.mem.writeInt(u16, big_ext[0..2], 0x7001, .little);
    std.mem.writeInt(u16, big_ext[2..4], @intCast(room - 4), .little);
    @memset(big_ext[4..], 0x5a);

    const exact_max = try dr.sign_with_extensions(
        buf,
        id,
        ctx,
        100,
        test_now + 120,
        &max_addrs,
        &max_svcs,
        big_ext,
        [_]u8{5} ** 32,
    );
    try testing.expectEqual(@as(usize, dr.max_record_bytes), exact_max.len);
    _ = try dr.verify(exact_max, ctx);

    const too_big = try testing.allocator.alloc(u8, room + 1);
    defer testing.allocator.free(too_big);
    std.mem.writeInt(u16, too_big[0..2], 0x7001, .little);
    std.mem.writeInt(u16, too_big[2..4], @intCast(room - 3), .little);
    @memset(too_big[4..], 0x5a);
    try testing.expectError(
        error.OversizedRecord,
        dr.sign_with_extensions(
            buf,
            id,
            ctx,
            101,
            test_now + 120,
            &max_addrs,
            &max_svcs,
            too_big,
            [_]u8{6} ** 32,
        ),
    );
}

test "valid_service accepts 1..=32 ASCII bytes and rejects empty, oversized, and non-ASCII" {
    try testing.expect(dr.valid_service("a"));
    try testing.expect(dr.valid_service(dr.service_discovery));
    try testing.expect(dr.valid_service(dr.service_header_sync));
    try testing.expect(dr.valid_service(dr.service_block_sync));
    try testing.expect(dr.valid_service("12345678901234567890123456789012"));
    try testing.expect(dr.valid_service(&[_]u8{ 0x00, 0x7f }));

    try testing.expect(!dr.valid_service(""));
    try testing.expect(!dr.valid_service("123456789012345678901234567890123"));
    try testing.expect(!dr.valid_service(&[_]u8{0x80}));
    try testing.expect(!dr.valid_service("zakura.v1\xff"));
    try testing.expect(!dr.valid_service("zakura.é.v1"));
}

test "ML-DSA-65 extension TLV canonicality and key-fingerprint binding checks" {
    const author = try make_identity([_]u8{0x22} ** 32);
    defer free_identity(author);
    const other = try make_identity([_]u8{0x33} ** 32);
    defer free_identity(other);
    const ctx = test_context();

    const buf = try testing.allocator.alloc(u8, dr.max_record_bytes);
    defer testing.allocator.free(buf);
    const out = try testing.allocator.alloc(u8, dr.max_record_bytes);
    defer testing.allocator.free(out);
    const area = try testing.allocator.alloc(u8, dr.max_body_bytes);
    defer testing.allocator.free(area);

    const unk = [_]u8{ 0x01, 0x70, 0x03, 0x00, 0xaa, 0xbb, 0xcc };
    const signed = try dr.sign_with_extensions(
        buf,
        author,
        ctx,
        10,
        test_now + 60,
        &.{std.net.Address.initIp4(.{ 45, 33, 30, 10 }, 8233)},
        &.{dr.service_discovery},
        &unk,
        [_]u8{0x09} ** 32,
    );
    const parsed = try dr.verify(signed, ctx);
    const ext = try dr.parse_signature_extensions(parsed.extensions);
    const body = parsed.body_bytes();
    const fixed_body = body[0 .. body.len - parsed.extensions.len];

    // 1. Missing ML-DSA key TLV (empty extensions or unknown only).
    const no_ext = try build_with_extensions(out, author, fixed_body, &.{});
    try testing.expectError(error.MissingMlDsaKey, dr.verify(no_ext, ctx));
    const unk_only = try build_with_extensions(out, author, fixed_body, &unk);
    try testing.expectError(error.MissingMlDsaKey, dr.verify(unk_only, ctx));

    // 2. Key TLV without signature TLV.
    var pos = append_tlv(area, 0, dr.ext_ml_dsa_65_key, ext.ml_dsa_key);
    const no_sig = try build_with_extensions(out, author, fixed_body, area[0..pos]);
    try testing.expectError(error.MissingMlDsaSignature, dr.verify(no_sig, ctx));

    // 3. Duplicate key TLV and duplicate signature TLV.
    pos = append_tlv(area, 0, dr.ext_ml_dsa_65_key, ext.ml_dsa_key);
    pos = append_tlv(area, pos, dr.ext_ml_dsa_65_key, ext.ml_dsa_key);
    pos = append_tlv(area, pos, dr.ext_ml_dsa_65_signature, ext.ml_dsa_sig);
    const dup_key = try build_with_extensions(out, author, fixed_body, area[0..pos]);
    try testing.expectError(error.DuplicateExtension, dr.verify(dup_key, ctx));

    pos = append_tlv(area, 0, dr.ext_ml_dsa_65_signature, &([_]u8{0} ** 8));
    pos = append_tlv(area, pos, dr.ext_ml_dsa_65_key, ext.ml_dsa_key);
    pos = append_tlv(area, pos, dr.ext_ml_dsa_65_signature, ext.ml_dsa_sig);
    const dup_sig = try build_with_extensions(out, author, fixed_body, area[0..pos]);
    try testing.expectError(error.DuplicateExtension, dr.verify(dup_sig, ctx));

    // 4. Misplaced: swapped order, unknown between, unknown after.
    pos = append_tlv(area, 0, dr.ext_ml_dsa_65_signature, ext.ml_dsa_sig);
    pos = append_tlv(area, pos, dr.ext_ml_dsa_65_key, ext.ml_dsa_key);
    const swapped = try build_with_extensions(out, author, fixed_body, area[0..pos]);
    try testing.expectError(error.MisplacedExtension, dr.verify(swapped, ctx));

    pos = append_tlv(area, 0, dr.ext_ml_dsa_65_key, ext.ml_dsa_key);
    @memcpy(area[pos .. pos + unk.len], &unk);
    pos += unk.len;
    pos = append_tlv(area, pos, dr.ext_ml_dsa_65_signature, ext.ml_dsa_sig);
    const between = try build_with_extensions(out, author, fixed_body, area[0..pos]);
    try testing.expectError(error.MisplacedExtension, dr.verify(between, ctx));

    pos = append_tlv(area, 0, dr.ext_ml_dsa_65_key, ext.ml_dsa_key);
    pos = append_tlv(area, pos, dr.ext_ml_dsa_65_signature, ext.ml_dsa_sig);
    @memcpy(area[pos .. pos + unk.len], &unk);
    pos += unk.len;
    const after = try build_with_extensions(out, author, fixed_body, area[0..pos]);
    try testing.expectError(error.MisplacedExtension, dr.verify(after, ctx));

    // 5. Malformed: trailing 1..3 bytes or length running past end.
    pos = append_tlv(area, 0, dr.ext_ml_dsa_65_key, ext.ml_dsa_key);
    pos = append_tlv(area, pos, dr.ext_ml_dsa_65_signature, ext.ml_dsa_sig);
    area[pos] = 0x00;
    const stray = try build_with_extensions(out, author, fixed_body, area[0 .. pos + 1]);
    try testing.expectError(error.MalformedExtension, dr.verify(stray, ctx));

    // 6. Wrong lengths on key or signature TLV.
    pos = append_tlv(
        area,
        0,
        dr.ext_ml_dsa_65_key,
        ext.ml_dsa_key[0 .. auth.ml_dsa_65_key_bytes - 1],
    );
    pos = append_tlv(area, pos, dr.ext_ml_dsa_65_signature, ext.ml_dsa_sig);
    const short_key = try build_with_extensions(out, author, fixed_body, area[0..pos]);
    try testing.expectError(error.InvalidExtensionLength, dr.verify(short_key, ctx));

    pos = append_tlv(area, 0, dr.ext_ml_dsa_65_key, ext.ml_dsa_key);
    pos = append_tlv(
        area,
        pos,
        dr.ext_ml_dsa_65_signature,
        ext.ml_dsa_sig[0 .. auth.ml_dsa_65_sig_bytes - 1],
    );
    const short_sig = try build_with_extensions(out, author, fixed_body, area[0..pos]);
    try testing.expectError(error.InvalidExtensionLength, dr.verify(short_sig, ctx));

    // 7. Another node's valid ML-DSA-65 key + valid ML-DSA-65 signature over this record
    //    must fail on key-fingerprint binding even with author's valid outer Ed25519 signature.
    pos = 0;
    @memcpy(area[0..unk.len], &unk);
    pos += unk.len;
    pos = append_tlv(area, pos, dr.ext_ml_dsa_65_key, &other.mldsa_keypair.public_key);
    const pre = try testing.allocator.alloc(u8, dr.preimage_prefix_bytes + fixed_body.len + pos);
    defer testing.allocator.free(pre);
    @memcpy(pre[0..dr.record_sig_domain.len], dr.record_sig_domain);
    std.mem.writeInt(
        u16,
        pre[dr.record_sig_domain.len..dr.preimage_prefix_bytes],
        dr.record_format_version,
        .little,
    );
    @memcpy(pre[dr.preimage_prefix_bytes .. dr.preimage_prefix_bytes + fixed_body.len], fixed_body);
    @memcpy(pre[dr.preimage_prefix_bytes + fixed_body.len ..], area[0..pos]);
    const other_ml_sig = try mldsa.sign(
        &other.mldsa_keypair.secret_key,
        pre,
        dr.ml_dsa_record_context,
        [_]u8{0x55} ** 32,
    );
    pos = append_tlv(area, pos, dr.ext_ml_dsa_65_signature, &other_ml_sig);
    const forged_owner = try build_with_extensions(out, author, fixed_body, area[0..pos]);
    try testing.expectError(error.KeyBindingMismatch, dr.verify(forged_owner, ctx));

    // 8. Tampered ML-DSA-65 signature (with re-signed valid outer Ed25519) fails InvalidSignature.
    var bad_body = try testing.allocator.alloc(u8, body.len);
    defer testing.allocator.free(bad_body);
    @memcpy(bad_body, body);
    bad_body[bad_body.len - 1] ^= 0x01;
    const bad_ml_sig = try build_ed25519_signed_record(out, author, bad_body);
    try testing.expectError(error.InvalidSignature, dr.verify(bad_ml_sig, ctx));

    // 9. Tampered unknown TLV (with re-signed valid outer Ed25519, old ML-DSA sig) fails too.
    @memcpy(bad_body, body);
    bad_body[fixed_body.len + 4] ^= 0x01;
    const bad_unk = try build_ed25519_signed_record(out, author, bad_body);
    try testing.expectError(error.InvalidSignature, dr.verify(bad_unk, ctx));
}

test "context, protocol overlap, clock skew, TTL bounds, and authenticity-before-expiry order" {
    const id = try make_identity([_]u8{0x44} ** 32);
    defer free_identity(id);
    const buf = try testing.allocator.alloc(u8, dr.max_record_bytes);
    defer testing.allocator.free(buf);

    var ctx = test_context();
    ctx.protocol_min = 4;
    ctx.protocol_max = 6;
    const raw = try dr.sign(
        buf,
        id,
        ctx,
        5,
        test_now + 60,
        &.{std.net.Address.initIp4(.{ 127, 0, 0, 1 }, 8233)},
        &.{dr.service_discovery},
        [_]u8{0x12} ** 32,
    );

    // Overlapping protocol ranges succeed; disjoint or inverted context ranges fail.
    const base_v = dr.Context{
        .network_id = dr.network_regtest,
        .chain_id = test_chain,
        .now = test_now,
    };
    var v_ctx = base_v;
    v_ctx.protocol_min = 5;
    v_ctx.protocol_max = 5;
    _ = try dr.verify(raw, v_ctx);
    v_ctx.protocol_min = 6;
    v_ctx.protocol_max = 9;
    _ = try dr.verify(raw, v_ctx);
    v_ctx.protocol_min = 1;
    v_ctx.protocol_max = 4;
    _ = try dr.verify(raw, v_ctx);
    v_ctx.protocol_min = 7;
    v_ctx.protocol_max = 8;
    try testing.expectError(error.IncompatibleProtocol, dr.verify(raw, v_ctx));
    v_ctx.protocol_min = 6;
    v_ctx.protocol_max = 4;
    try testing.expectError(error.IncompatibleProtocol, dr.verify(raw, v_ctx));

    // Wrong network and wrong chain fail closed.
    var wrong_net = ctx;
    wrong_net.network_id = dr.network_mainnet;
    try testing.expectError(error.WrongNetwork, dr.verify(raw, wrong_net));

    var wrong_chain = ctx;
    wrong_chain.chain_id[0] ^= 0xff;
    try testing.expectError(error.WrongChain, dr.verify(raw, wrong_chain));

    // Expiry clock-skew boundary: expires = test_now + 60, skew = 300.
    var at_skew = ctx;
    at_skew.now = test_now + 60 + dr.default_clock_skew_tolerance;
    _ = try dr.verify(raw, at_skew);

    var past_skew = ctx;
    past_skew.now = test_now + 60 + dr.default_clock_skew_tolerance + 1;
    try testing.expectError(error.Expired, dr.verify(raw, past_skew));

    // Far-future TTL boundary: max_future = now + max_record_ttl + skew.
    const far_exp = test_now + dr.default_max_record_ttl + dr.default_clock_skew_tolerance;
    const raw_edge = try dr.sign(buf, id, ctx, 6, far_exp, &.{}, &.{}, [_]u8{0x13} ** 32);
    _ = try dr.verify(raw_edge, ctx);

    const raw_too_far = try dr.sign(buf, id, ctx, 7, far_exp + 1, &.{}, &.{}, [_]u8{0x14} ** 32);
    try testing.expectError(error.FarFutureExpiry, dr.verify(raw_too_far, ctx));

    // Authenticity runs BEFORE expiry: tampered expired record fails as InvalidSignature.
    var tampered = try testing.allocator.dupe(u8, raw_edge);
    defer testing.allocator.free(tampered);
    tampered[tampered.len - 1] ^= 0x80;
    var way_past = ctx;
    way_past.now = far_exp + 10_000;
    try testing.expectError(error.InvalidSignature, dr.verify(tampered, way_past));

    // Saturating clock arithmetic handles u64::MAX without overflow.
    var max_clock = ctx;
    max_clock.now = std.math.maxInt(u64);
    const raw_max_exp = try dr.sign(
        buf,
        id,
        ctx,
        8,
        std.math.maxInt(u64),
        &.{},
        &.{},
        [_]u8{0x15} ** 32,
    );
    _ = try dr.verify(raw_max_exp, max_clock);
}

test "parse syntax bounds, unsupported key lists, and sign input validation" {
    const id = try make_identity([_]u8{0x55} ** 32);
    defer free_identity(id);
    const ctx = test_context();
    const buf = try testing.allocator.alloc(u8, dr.max_record_bytes);
    defer testing.allocator.free(buf);

    const raw = try dr.sign(
        buf,
        id,
        ctx,
        1,
        test_now + 60,
        &.{std.net.Address.initIp4(.{ 45, 33, 30, 10 }, 8233)},
        &.{dr.service_discovery},
        [_]u8{0x21} ** 32,
    );

    // Truncation at selected offsets and every small length fails closed.
    for ([_]usize{ 0, 1, 2, 3, 4, 30, 95, 162, raw.len - 65, raw.len - 1 }) |cut| {
        try testing.expectError(error.Truncated, dr.parse(raw[0..cut]));
    }

    // Trailing byte fails closed.
    const with_trail = try testing.allocator.alloc(u8, raw.len + 1);
    defer testing.allocator.free(with_trail);
    @memcpy(with_trail[0..raw.len], raw);
    with_trail[raw.len] = 0;
    try testing.expectError(error.TrailingBytes, dr.parse(with_trail));

    // Invalid body lengths (below min_body_bytes or above max_body_bytes).
    var bad_len = [_]u8{0} ** dr.min_record_bytes;
    std.mem.writeInt(u32, bad_len[0..4], dr.min_body_bytes - 1, .little);
    try testing.expectError(error.InvalidBodyLength, dr.parse(&bad_len));
    std.mem.writeInt(u32, bad_len[0..4], dr.max_body_bytes + 1, .little);
    try testing.expectError(error.OversizedRecord, dr.parse(&bad_len));

    // Parse succeeds even if signature is corrupted; verify rejects it.
    var bad_sig = try testing.allocator.dupe(u8, raw);
    defer testing.allocator.free(bad_sig);
    bad_sig[bad_sig.len - 1] ^= 0x01;
    const parsed_bad = try dr.parse(bad_sig);
    try testing.expectEqualSlices(u8, &id.node_id, &parsed_bad.node_id);
    try testing.expectError(error.InvalidSignature, dr.verify(bad_sig, ctx));

    // Key list with only Ed25519 (no tag 3) parses cleanly; verify returns NoSupportedKey.
    var single_key_body = [_]u8{0} ** dr.min_body_bytes;
    single_key_body[0] = 1;
    std.mem.writeInt(u16, single_key_body[1..3], auth.ed25519_key_tag, .little);
    @memcpy(single_key_body[3..35], &id.ed25519_public_key);
    std.mem.writeInt(u16, single_key_body[39..41], 5, .little);
    std.mem.writeInt(u16, single_key_body[41..43], 5, .little);
    std.mem.writeInt(u32, single_key_body[43..47], dr.network_regtest, .little);
    @memcpy(single_key_body[47..79], &test_chain);
    const out = try testing.allocator.alloc(u8, dr.max_record_bytes);
    defer testing.allocator.free(out);
    const ed_only = try build_ed25519_signed_record(out, id, &single_key_body);
    const parsed_ed_only = try dr.parse(ed_only);
    try testing.expect(parsed_ed_only.ed25519_key != null);
    try testing.expect(parsed_ed_only.ml_dsa_fingerprint == null);
    try testing.expectError(error.NoSupportedKey, dr.verify(ed_only, ctx));

    // Invalid key tag (0) and invalid network code (0) rejected by parse.
    var zero_tag = single_key_body;
    std.mem.writeInt(u16, zero_tag[1..3], 0, .little);
    const bad_key_rec = try build_ed25519_signed_record(out, id, &zero_tag);
    try testing.expectError(error.InvalidKeyList, dr.parse(bad_key_rec));

    var bad_net = single_key_body;
    std.mem.writeInt(u32, bad_net[43..47], 9, .little);
    const bad_net_rec = try build_ed25519_signed_record(out, id, &bad_net);
    try testing.expectError(error.InvalidNetworkId, dr.parse(bad_net_rec));

    // Sign input validation rejects invalid network, protocol range, addrs, services, extensions.
    const zrand = [_]u8{0} ** 32;
    var bad_ctx = ctx;
    bad_ctx.network_id = 0;
    try testing.expectError(
        error.InvalidNetworkId,
        dr.sign(out, id, bad_ctx, 1, test_now, &.{}, &.{}, zrand),
    );
    bad_ctx = ctx;
    bad_ctx.protocol_min = 6;
    bad_ctx.protocol_max = 5;
    try testing.expectError(
        error.InvalidProtocolRange,
        dr.sign(out, id, bad_ctx, 1, test_now, &.{}, &.{}, zrand),
    );
    const nine_addrs = [_]std.net.Address{std.net.Address.initIp4(.{ 1, 1, 1, 1 }, 80)} ** 9;
    try testing.expectError(
        error.TooManyAddrs,
        dr.sign(out, id, ctx, 1, test_now, &nine_addrs, &.{}, zrand),
    );
    const nine_svcs = [_][]const u8{"a"} ** 9;
    try testing.expectError(
        error.TooManyServices,
        dr.sign(out, id, ctx, 1, test_now, &.{}, &nine_svcs, zrand),
    );
    try testing.expectError(
        error.InvalidService,
        dr.sign(out, id, ctx, 1, test_now, &.{}, &.{""}, zrand),
    );
    const unix_addr = try std.net.Address.initUnix("/tmp/zakura-test.sock");
    try testing.expectError(
        error.InvalidAddress,
        dr.sign(out, id, ctx, 1, test_now, &.{unix_addr}, &.{}, zrand),
    );
    const reserved_ext = [_]u8{ 0x01, 0x00, 0x01, 0x00, 0xaa };
    try testing.expectError(
        error.DuplicateExtension,
        dr.sign_with_extensions(out, id, ctx, 1, test_now, &.{}, &.{}, &reserved_ext, zrand),
    );
    const bad_ext = [_]u8{ 0x01, 0x70, 0x03 };
    try testing.expectError(
        error.MalformedExtension,
        dr.sign_with_extensions(out, id, ctx, 1, test_now, &.{}, &.{}, &bad_ext, zrand),
    );
}

test "parse rejects wire addr/proto/key defects and accepts extra key tags" {
    const id = try make_identity([_]u8{0x66} ** 32);
    defer free_identity(id);
    const ctx = test_context();
    const out = try testing.allocator.alloc(u8, dr.max_record_bytes);
    defer testing.allocator.free(out);

    // Base 1-key minimal body: 35B key list + 2B addrs + 2B svcs + 56B fixed fields = 95B.
    var body = [_]u8{0} ** dr.min_body_bytes;
    body[0] = 1;
    std.mem.writeInt(u16, body[1..3], auth.ed25519_key_tag, .little);
    @memcpy(body[3..35], &id.ed25519_public_key);
    std.mem.writeInt(u16, body[39..41], 6, .little); // protocol_min = 6
    std.mem.writeInt(u16, body[41..43], 5, .little); // protocol_max = 5 (invalid!)
    std.mem.writeInt(u32, body[43..47], dr.network_regtest, .little);
    const bad_proto = try build_ed25519_signed_record(out, id, &body);
    try testing.expectError(error.InvalidProtocolRange, dr.parse(bad_proto));

    // Invalid address family (5) inside wire record.
    var bad_addr_body = [_]u8{0} ** (dr.min_body_bytes + 7);
    @memcpy(bad_addr_body[0..35], body[0..35]);
    std.mem.writeInt(u16, bad_addr_body[35..37], 1, .little); // 1 addr
    bad_addr_body[37] = 5; // invalid family
    std.mem.writeInt(u16, bad_addr_body[46..48], 5, .little);
    std.mem.writeInt(u16, bad_addr_body[48..50], 5, .little);
    std.mem.writeInt(u32, bad_addr_body[50..54], dr.network_regtest, .little);
    const bad_addr = try build_ed25519_signed_record(out, id, &bad_addr_body);
    try testing.expectError(error.InvalidAddress, dr.parse(bad_addr));

    // Non-increasing key tags (tag 3 followed by tag 1) rejected as InvalidKeyList.
    var bad_order = [_]u8{0} ** (dr.min_body_bytes + 34);
    bad_order[0] = 2;
    std.mem.writeInt(u16, bad_order[1..3], auth.ml_dsa_65_key_tag, .little);
    std.mem.writeInt(u16, bad_order[35..37], auth.ed25519_key_tag, .little);
    @memcpy(bad_order[37..69], &id.ed25519_public_key);
    std.mem.writeInt(u16, bad_order[73..75], 5, .little);
    std.mem.writeInt(u16, bad_order[75..77], 5, .little);
    std.mem.writeInt(u32, bad_order[77..81], dr.network_regtest, .little);
    const bad_order_rec = try build_ed25519_signed_record(out, id, &bad_order);
    try testing.expectError(error.InvalidKeyList, dr.parse(bad_order_rec));

    // 3-entry key list (Ed25519 + ML-DSA-65 + unknown tag 0x7f00) computes exact NodeId
    // matching auth.NodeKeyList.decode and verifies when dual-signed.
    const ml_fpr = auth.key_fingerprint(auth.ml_dsa_65_key_tag, &id.mldsa_keypair.public_key);
    const entries = [_]auth.KeyListEntry{
        .{ .tag = auth.ed25519_key_tag, .value = id.ed25519_public_key },
        .{ .tag = auth.ml_dsa_65_key_tag, .value = ml_fpr },
        .{ .tag = 0x7f00, .value = [_]u8{0x44} ** 32 },
    };
    const key_list = try auth.NodeKeyList.from_entries(&entries);
    var kl_bytes: [1 + 3 * 34]u8 = undefined;
    const kl_encoded = try key_list.encode(&kl_bytes);

    const ext_body = try testing.allocator.alloc(
        u8,
        kl_encoded.len + 60 + dr.ml_dsa_65_ext_bytes,
    );
    defer testing.allocator.free(ext_body);
    @memset(ext_body, 0);
    @memcpy(ext_body[0..kl_encoded.len], kl_encoded);
    const f_off = kl_encoded.len + 4; // 0 addrs, 0 svcs
    std.mem.writeInt(u16, ext_body[f_off..][0..2], 5, .little);
    std.mem.writeInt(u16, ext_body[f_off + 2 ..][0..2], 5, .little);
    std.mem.writeInt(u32, ext_body[f_off + 4 ..][0..4], dr.network_regtest, .little);
    @memcpy(ext_body[f_off + 8 .. f_off + 40], &test_chain);
    std.mem.writeInt(u64, ext_body[f_off + 40 ..][0..8], 42, .little);
    std.mem.writeInt(u64, ext_body[f_off + 48 ..][0..8], test_now + 60, .little);
    const key_tlv_off = kl_encoded.len + 60;
    const sig_tlv_off = append_tlv(
        ext_body,
        key_tlv_off,
        dr.ext_ml_dsa_65_key,
        &id.mldsa_keypair.public_key,
    );
    const pre = try testing.allocator.alloc(u8, dr.preimage_prefix_bytes + sig_tlv_off);
    defer testing.allocator.free(pre);
    @memcpy(pre[0..dr.record_sig_domain.len], dr.record_sig_domain);
    std.mem.writeInt(
        u16,
        pre[dr.record_sig_domain.len..dr.preimage_prefix_bytes],
        dr.record_format_version,
        .little,
    );
    @memcpy(pre[dr.preimage_prefix_bytes..], ext_body[0..sig_tlv_off]);
    const ml_sig = try mldsa.sign(
        &id.mldsa_keypair.secret_key,
        pre,
        dr.ml_dsa_record_context,
        [_]u8{0x99} ** 32,
    );
    const final_len = append_tlv(ext_body, sig_tlv_off, dr.ext_ml_dsa_65_signature, &ml_sig);
    assert(final_len == ext_body.len);

    const three_key_rec = try build_ed25519_signed_record(out, id, ext_body);
    const verified = try dr.verify(three_key_rec, ctx);
    try testing.expectEqual(@as(u8, 3), verified.key_count);
    try testing.expectEqualSlices(u8, &key_list.id, &verified.node_id);
}

test "seeded property test: random records roundtrip and single-bit mutations fail closed" {
    var prng = std.Random.DefaultPrng.init(0x5a41_4b55_5241_0005);
    const rand = prng.random();

    const id = try make_identity([_]u8{0x77} ** 32);
    defer free_identity(id);

    const buf = try testing.allocator.alloc(u8, dr.max_record_bytes);
    defer testing.allocator.free(buf);
    const mut_buf = try testing.allocator.alloc(u8, dr.max_record_bytes);
    defer testing.allocator.free(mut_buf);

    for (0..6) |iter| {
        const net_id = rand.intRangeAtMost(u8, dr.network_mainnet, dr.network_configured);
        var chain_id: [32]u8 = undefined;
        rand.bytes(&chain_id);
        const p_min = rand.intRangeAtMost(u16, 1, 10);
        const p_max = p_min + rand.intRangeAtMost(u16, 0, 5);
        const ctx = dr.Context{
            .network_id = net_id,
            .chain_id = chain_id,
            .now = test_now + @as(u64, iter) * 100,
            .protocol_min = p_min,
            .protocol_max = p_max,
        };

        var addrs: [dr.max_addrs]std.net.Address = undefined;
        const addr_n = rand.intRangeAtMost(usize, 0, dr.max_addrs);
        for (0..addr_n) |i| {
            if (rand.boolean()) {
                var ip4: [4]u8 = undefined;
                rand.bytes(&ip4);
                addrs[i] = std.net.Address.initIp4(ip4, rand.int(u16));
            } else {
                var ip6: [16]u8 = undefined;
                rand.bytes(&ip6);
                addrs[i] = std.net.Address.initIp6(
                    ip6,
                    rand.int(u16),
                    rand.int(u32),
                    rand.int(u32),
                );
            }
        }

        var svc_storage: [dr.max_services][dr.max_service_bytes]u8 = undefined;
        var svcs: [dr.max_services][]const u8 = undefined;
        const svc_n = rand.intRangeAtMost(usize, 0, dr.max_services);
        for (0..svc_n) |i| {
            const slen = rand.intRangeAtMost(usize, 1, dr.max_service_bytes);
            for (0..slen) |j| {
                svc_storage[i][j] = rand.intRangeAtMost(u8, 0x21, 0x7e);
            }
            svcs[i] = svc_storage[i][0..slen];
        }

        var ext_buf: [64]u8 = undefined;
        var ext_len: usize = 0;
        if (rand.boolean()) {
            const vlen = rand.intRangeAtMost(usize, 0, 24);
            var val: [24]u8 = undefined;
            rand.bytes(val[0..vlen]);
            ext_len = append_tlv(&ext_buf, 0, rand.intRangeAtMost(u16, 3, 0xffff), val[0..vlen]);
        }

        var randomness: [32]u8 = undefined;
        rand.bytes(&randomness);
        const seq = rand.int(u64);
        const exp = ctx.now + rand.intRangeAtMost(u64, 0, dr.default_max_record_ttl);

        const raw = try dr.sign_with_extensions(
            buf,
            id,
            ctx,
            seq,
            exp,
            addrs[0..addr_n],
            svcs[0..svc_n],
            ext_buf[0..ext_len],
            randomness,
        );
        const rec = try dr.verify(raw, ctx);
        try testing.expectEqualSlices(u8, &id.node_id, &rec.node_id);
        try testing.expectEqual(seq, rec.sequence);
        try testing.expectEqual(exp, rec.expires);
        try testing.expectEqual(@as(u8, @intCast(addr_n)), rec.addr_count);
        try testing.expectEqual(@as(u8, @intCast(svc_n)), rec.service_count);
        for (0..addr_n) |i| try testing.expect(rec.addrs[i].eql(addrs[i]));
        for (0..svc_n) |i| try testing.expectEqualSlices(u8, svcs[i], rec.services[i]);

        // Random single-bit flips across the full record must all fail verify.
        for (0..8) |_| {
            @memcpy(mut_buf[0..raw.len], raw);
            const byte_idx = rand.intRangeLessThan(usize, 0, raw.len);
            mut_buf[byte_idx] ^= @as(u8, 1) << rand.int(u3);
            if (dr.verify(mut_buf[0..raw.len], ctx)) |_| {
                return error.TestUnexpectedResult;
            } else |_| {}
        }
    }
}
