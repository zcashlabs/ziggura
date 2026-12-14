//! Native historical Zcash Sprout BCTV14 JoinSplit proof verification (V2 and V3 on BN254).
//!
//! Protocol specification and provenance:
//! - Zcash Protocol Specification §4.3 (JoinSplit descriptions & value bounds), §5.4.1.4
//!   (`h_Sig` via BLAKE2b-256 `"ZcashComputehSig"`), §5.4.9.1 (BN254 curve & compressed
//!   point encodings), and §5.4.10 / §5.4.10.1 (BCTV14 proof system & `sprout-verifying.key`).
//! - JoinSplit wire layout (1,802 bytes with 296-byte BCTV14 proof) matches
//!   `src/chain/transaction.zig`
//!   and Zcash Protocol Specification §7.2.
//! - 253-bit MSB-first multipacking of the 272-byte public statement into 9 BN254 Fr scalars
//!   follows Zcash Protocol Specification §5.4.10 and `libsnark` (`multipacking`, MIT License).
//! - Embedded test fixtures `src/testdata/bctv14-main-*.bin` are public historical Zcash mainnet
//!   V2/V3 transactions extracted from `../zakura/crates/zakura-test/src/vectors/`
//!   (MIT OR Apache-2.0, public Zcash blockchain data).
//! - Historical Ed25519 `joinSplitSig`, nullifier state, and anchor tree rules are handled
//!   separately; this module verifies all V2/V3 BCTV14 statements, encodings, and proofs.
const std = @import("std");
const assert = std.debug.assert;
const bn254 = @import("../../crypto/root.zig").bn254;
const codec = @import("../../common/root.zig").codec;
const transaction = @import("../../chain/root.zig").transaction;
const vk = @import("bctv14_vk.zig");

pub const Error = vk.Error || error{
    InvalidJoinSplitValue,
    UnsupportedJoinSplitVersion,
    InvalidBundleLayout,
};

pub const sprout_bctv14_joinsplit_size: u32 = 1802;
pub const proof_size: u32 = vk.proof_size;
pub const sprout_input_count: u32 = vk.sprout_input_count;

const sprout_public_bytes_len: u32 = 272;
const bn254_fr_capacity_bits: u32 = bn254.fr.capacity_bits;
const final_chunk_bits: u32 = sprout_public_bytes_len * 8 - 8 * bn254_fr_capacity_bits;

/// Pinned, startup-initialized BCTV14 verifying key for historical V2/V3 Sprout (~118 KiB).
/// Zero heap allocation; initialize once in-place via `Keys.init`.
pub const Keys = struct {
    initialized: bool = false,
    sprout: vk.PreparedVerifyingKey = undefined,

    /// Decode, SHA-256 verify, subgroup-check, and precompute `sprout-verifying.key` in-place.
    pub fn init(self: *Keys) Error!void {
        const sprout = &self.sprout;
        self.initialized = false;
        try sprout.init_from_libsnark_vk(vk.sprout_vk_bytes, &vk.sprout_vk_sha256);
        self.initialized = true;
        assert(self.initialized);
        assert(!sprout.alpha_a_g2.infinity);
    }
};

/// Verify all historical Sprout BCTV14 JoinSplit proofs in a decoded V2 or V3 transaction.
/// Transactions without JoinSplits succeed in all versions (V1-V6). Non-empty JoinSplits in
/// V4 (Groth16) or other versions fail closed with `error.UnsupportedJoinSplitVersion`.
pub fn verify_sprout(keys: *const Keys, t: *const transaction.Tx) Error!void {
    assert(keys.initialized);
    assert(t.version >= 1 and t.version <= 6);
    if (t.joinsplits.len == 0) return;
    if (t.version != 2 and t.version != 3) return error.UnsupportedJoinSplitVersion;
    if (t.joinsplits.len > codec.max_block) return error.InvalidBundleLayout;
    if (t.joinsplits.len % sprout_bctv14_joinsplit_size != 0) return error.InvalidBundleLayout;
    if (t.join_key.len != 32) return error.InvalidBundleLayout;

    const js_count: u32 = @intCast(@divExact(t.joinsplits.len, sprout_bctv14_joinsplit_size));
    assert(js_count > 0);
    const join_key = t.join_key[0..32];
    var i: u32 = 0;
    while (i < js_count) : (i += 1) {
        const start = i * sprout_bctv14_joinsplit_size;
        const js = t.joinsplits[start..][0..sprout_bctv14_joinsplit_size];
        try verify_sprout_joinsplit(&keys.sprout, js, join_key);
    }
    assert(i == js_count);
}

/// Verify a single 1,802-byte historical Sprout BCTV14 JoinSplit description against `join_key`.
pub fn verify_sprout_joinsplit(
    sprout_vk: *const vk.PreparedVerifyingKey,
    js: *const [sprout_bctv14_joinsplit_size]u8,
    join_key: *const [32]u8,
) Error!void {
    assert(!sprout_vk.alpha_a_g2.infinity);
    const vpub_old = std.mem.readInt(u64, js[0..8], .little);
    const vpub_new = std.mem.readInt(u64, js[8..16], .little);
    const max_money_u64: u64 = @intCast(codec.max_money);
    if (vpub_old > max_money_u64 or vpub_new > max_money_u64) return error.InvalidJoinSplitValue;
    // Zcash Protocol Specification §4.3: either vpub_old or vpub_new MUST be zero.
    if (vpub_old != 0 and vpub_new != 0) return error.InvalidJoinSplitValue;

    const rt = js[16..48];
    const nf1 = js[48..80];
    const nf2 = js[80..112];
    const cm1 = js[112..144];
    const cm2 = js[144..176];
    const random_seed = js[208..240];
    const mac1 = js[240..272];
    const mac2 = js[272..304];
    const proof_bytes = js[304..600];

    const h_sig = compute_sprout_hsig(random_seed, nf1, nf2, join_key);
    var public_bytes: [sprout_public_bytes_len]u8 = undefined;
    @memcpy(public_bytes[0..32], rt);
    @memcpy(public_bytes[32..64], &h_sig);
    @memcpy(public_bytes[64..96], nf1);
    @memcpy(public_bytes[96..128], mac1);
    @memcpy(public_bytes[128..160], nf2);
    @memcpy(public_bytes[160..192], mac2);
    @memcpy(public_bytes[192..224], cm1);
    @memcpy(public_bytes[224..256], cm2);
    @memcpy(public_bytes[256..264], js[0..8]);
    @memcpy(public_bytes[264..272], js[8..16]);

    const inputs = pack_sprout_inputs(&public_bytes);
    assert(inputs.len == sprout_input_count);
    return sprout_vk.verify(proof_bytes, &inputs);
}

/// Compute Sprout h_Sig = BLAKE2b-256("ZcashComputehSig", random_seed || nf1 || nf2 || join_key).
pub fn compute_sprout_hsig(
    random_seed: *const [32]u8,
    nf1: *const [32]u8,
    nf2: *const [32]u8,
    join_key: *const [32]u8,
) [32]u8 {
    comptime assert("ZcashComputehSig".len == 16);
    const out = codec.digest("ZcashComputehSig", .{ random_seed, nf1, nf2, join_key });
    assert(out.len == 32);
    return out;
}

/// Pack 272 Sprout public-input bytes (2,176 MSB-first bits) into 9 BN254 Fr scalars
/// using 253-bit chunks (8 * 253 + 152 = 2,176 bits).
pub fn pack_sprout_inputs(raw: *const [sprout_public_bytes_len]u8) [sprout_input_count]bn254.Fr {
    comptime assert(sprout_public_bytes_len * 8 == 2176);
    comptime assert(bn254_fr_capacity_bits == 253);
    comptime assert(final_chunk_bits == 152);
    var out: [sprout_input_count]bn254.Fr = undefined;
    var chunk_idx: u32 = 0;
    while (chunk_idx < sprout_input_count) : (chunk_idx += 1) {
        const start_bit = chunk_idx * bn254_fr_capacity_bits;
        const bit_count: u32 = if (chunk_idx < 8) bn254_fr_capacity_bits else final_chunk_bits;
        var limbs = [4]u64{ 0, 0, 0, 0 };
        var k: u32 = 0;
        while (k < bit_count) : (k += 1) {
            const global_bit = start_bit + k;
            const byte_val = raw[global_bit / 8];
            const shift: u3 = @intCast(7 - (global_bit % 8));
            if (((byte_val >> shift) & 1) == 1) {
                limbs[k / 64] |= @as(u64, 1) << @intCast(k % 64);
            }
        }
        assert(limbs[3] < (@as(u64, 1) << 61));
        out[chunk_idx] = bn254.Fr.from_raw_unchecked(limbs);
    }
    assert(chunk_idx == sprout_input_count);
    return out;
}

comptime {
    assert(sprout_bctv14_joinsplit_size == 8 + 8 + 32 * 9 + 296 + 601 * 2);
    assert(proof_size == 296);
    assert(sprout_input_count == 9);
    assert(8 * bn254_fr_capacity_bits + final_chunk_bits == sprout_public_bytes_len * 8);
}

// --- Tests ---

test {
    _ = bn254;
    _ = vk;
}

test "BN254 253-bit Sprout multipacking matches naive Fr bit accumulation and boundaries" {
    // Boundary single-bit tests around chunk 0/1 transition (bits 252, 253) and last bit 2175.
    const boundary_bits = [_]u32{ 0, 7, 252, 253, 254, 2023, 2024, 2175 };
    for (boundary_bits) |gbit| {
        var raw = [_]u8{0} ** sprout_public_bytes_len;
        raw[gbit / 8] = @as(u8, 1) << @intCast(7 - (gbit % 8));
        const packed_in = pack_sprout_inputs(&raw);
        const expected_chunk = gbit / 253;
        var ci: u32 = 0;
        while (ci < sprout_input_count) : (ci += 1) {
            try std.testing.expectEqual(ci != expected_chunk, packed_in[ci].is_zero());
        }
    }

    // Seeded property test against naive Fr.double() + Fr.add() bit accumulation.
    var prng = std.Random.DefaultPrng.init(0x4243_5456_3134_706b);
    var buf: [sprout_public_bytes_len]u8 = undefined;
    prng.random().bytes(&buf);
    const fast = pack_sprout_inputs(&buf);
    var chunk_idx: u32 = 0;
    while (chunk_idx < sprout_input_count) : (chunk_idx += 1) {
        const start_bit = chunk_idx * 253;
        const bit_count: u32 = if (chunk_idx < 8) 253 else 152;
        var acc = bn254.Fr.zero;
        var coeff = bn254.Fr.one;
        var k: u32 = 0;
        while (k < bit_count) : (k += 1) {
            const gbit = start_bit + k;
            const b = (buf[gbit / 8] >> @intCast(7 - (gbit % 8))) & 1;
            if (b == 1) acc = acc.add(&coeff);
            coeff = coeff.double();
        }
        try std.testing.expect(fast[chunk_idx].eql(&acc));
    }
}

test "real historical mainnet V2 and V3 BCTV14 JoinSplit transactions verify" {
    var keys: Keys = undefined;
    try keys.init();

    // Mainnet Block #396 tx[1] (V2 Sprout BCTV14), #347,501 tx[2] (V3 Overwinter),
    // and #419,199 tx[7] (V3 final pre-Sapling block).
    const tx_v2 = try transaction.Tx.decode(@embedFile(
        "../../testdata/crypto/bctv14-main-396-tx1.bin",
    ));
    try std.testing.expectEqual(@as(u32, 2), tx_v2.version);
    try std.testing.expectEqual(
        @as(u32, sprout_bctv14_joinsplit_size),
        @as(u32, @intCast(tx_v2.joinsplits.len)),
    );
    try verify_sprout(&keys, &tx_v2);

    const tx_v3_ow = try transaction.Tx.decode(@embedFile(
        "../../testdata/crypto/bctv14-main-347501-tx2.bin",
    ));
    try std.testing.expectEqual(@as(u32, 3), tx_v3_ow.version);
    try std.testing.expectEqual(
        @as(u32, sprout_bctv14_joinsplit_size),
        @as(u32, @intCast(tx_v3_ow.joinsplits.len)),
    );
    try verify_sprout(&keys, &tx_v3_ow);

    const tx_v3_pre = try transaction.Tx.decode(@embedFile(
        "../../testdata/crypto/bctv14-main-419199-tx7.bin",
    ));
    try std.testing.expectEqual(@as(u32, 3), tx_v3_pre.version);
    try verify_sprout(&keys, &tx_v3_pre);

    // Multi-JoinSplit transaction: 2 valid JoinSplits pass, mutating the 2nd fails.
    var double_js: [2 * sprout_bctv14_joinsplit_size]u8 = undefined;
    @memcpy(double_js[0..sprout_bctv14_joinsplit_size], tx_v2.joinsplits);
    @memcpy(double_js[sprout_bctv14_joinsplit_size..], tx_v2.joinsplits);
    const tx_multi: transaction.Tx = .{
        .version = 2,
        .joinsplits = &double_js,
        .join_key = tx_v2.join_key,
    };
    try verify_sprout(&keys, &tx_multi);
    double_js[sprout_bctv14_joinsplit_size + 16] ^= 0x01;
    try std.testing.expectError(error.InvalidProof, verify_sprout(&keys, &tx_multi));
}

test "mutated real mainnet BCTV14 statements, value bounds, and versions fail closed" {
    var keys: Keys = undefined;
    try keys.init();

    const orig = try transaction.Tx.decode(@embedFile(
        "../../testdata/crypto/bctv14-main-396-tx1.bin",
    ));
    var js_buf: [sprout_bctv14_joinsplit_size]u8 = undefined;
    var key_buf: [32]u8 = undefined;
    @memcpy(&js_buf, orig.joinsplits);
    @memcpy(&key_buf, orig.join_key);

    // Mutate join_key -> InvalidProof.
    key_buf[0] ^= 0x01;
    var tx_mut: transaction.Tx = .{ .version = 2, .joinsplits = &js_buf, .join_key = &key_buf };
    try std.testing.expectError(error.InvalidProof, verify_sprout(&keys, &tx_mut));
    key_buf[0] ^= 0x01;

    // Mutate anchor (rt), nf1, cm1, random_seed, mac1 -> InvalidProof.
    const stmt_offsets = [_]u32{ 16, 48, 112, 208, 240 };
    for (stmt_offsets) |off| {
        js_buf[off] ^= 0x01;
        try std.testing.expectError(error.InvalidProof, verify_sprout(&keys, &tx_mut));
        js_buf[off] ^= 0x01;
    }

    // Both vpub_old and vpub_new non-zero -> InvalidJoinSplitValue (§4.3).
    var bad_val = js_buf;
    std.mem.writeInt(u64, bad_val[0..8], 1, .little);
    std.mem.writeInt(u64, bad_val[8..16], 1, .little);
    tx_mut.joinsplits = &bad_val;
    try std.testing.expectError(error.InvalidJoinSplitValue, verify_sprout(&keys, &tx_mut));

    // Value exceeding max_money -> InvalidJoinSplitValue.
    bad_val = js_buf;
    std.mem.writeInt(u64, bad_val[0..8], @as(u64, @intCast(codec.max_money)) + 1, .little);
    std.mem.writeInt(u64, bad_val[8..16], 0, .little);
    try std.testing.expectError(error.InvalidJoinSplitValue, verify_sprout(&keys, &tx_mut));

    // V4 (Groth16) and malformed bundle layouts fail closed.
    const tx_v4: transaction.Tx = .{ .version = 4, .joinsplits = &js_buf, .join_key = &key_buf };
    try std.testing.expectError(error.UnsupportedJoinSplitVersion, verify_sprout(&keys, &tx_v4));
    const tx_short: transaction.Tx = .{
        .version = 2,
        .joinsplits = js_buf[0 .. sprout_bctv14_joinsplit_size - 1],
        .join_key = &key_buf,
    };
    try std.testing.expectError(error.InvalidBundleLayout, verify_sprout(&keys, &tx_short));
    const tx_nokey: transaction.Tx = .{ .version = 3, .joinsplits = &js_buf, .join_key = &.{} };
    try std.testing.expectError(error.InvalidBundleLayout, verify_sprout(&keys, &tx_nokey));
}

test "all 5 BCTV14 pairing equations and G2 subgroup check fail independently on real V3 proof" {
    var keys: Keys = undefined;
    try keys.init();

    const orig = try transaction.Tx.decode(@embedFile(
        "../../testdata/crypto/bctv14-main-347501-tx2.bin",
    ));
    var js_buf: [sprout_bctv14_joinsplit_size]u8 = undefined;
    @memcpy(&js_buf, orig.joinsplits);
    const tx_mut: transaction.Tx = .{
        .version = 3,
        .joinsplits = &js_buf,
        .join_key = orig.join_key,
    };

    // Negate each proof witness point (XOR lead byte 0x02 <-> 0x03 keeps valid on-curve G1*):
    // 33=A' (Eq1), 131=B' (Eq2), 197=C' (Eq3), 263=H (Eq4), 230=K (Eq5).
    const witness_offsets = [_]u32{ 33, 131, 197, 263, 230 };
    for (witness_offsets) |poff| {
        js_buf[304 + poff] ^= 0x01;
        try std.testing.expectError(error.InvalidProof, verify_sprout(&keys, &tx_mut));
        js_buf[304 + poff] ^= 0x01;
    }

    // Invalid lead byte in proof g_A -> InvalidProofEncoding.
    var bad_enc = js_buf;
    bad_enc[304] = 0x04;
    const tx_enc: transaction.Tx = .{
        .version = 3,
        .joinsplits = &bad_enc,
        .join_key = orig.join_key,
    };
    try std.testing.expectError(error.InvalidProofEncoding, verify_sprout(&keys, &tx_enc));

    // Off-subgroup BN254 E2(Fq2) curve point in proof g_B -> InvalidProofSubgroup.
    var bad_sub = js_buf;
    _ = try std.fmt.hexToBytes(
        bad_sub[304 + 66 .. 304 + 131],
        "0b0000000000000000000000000000000000000000000000000000000000000000" ++
            "60c89ce5c263405370a08b6d0302b0bb2f02d522d0e3951a7841182db0f9fa8f",
    );
    const tx_sub: transaction.Tx = .{
        .version = 3,
        .joinsplits = &bad_sub,
        .join_key = orig.join_key,
    };
    try std.testing.expectError(error.InvalidProofSubgroup, verify_sprout(&keys, &tx_sub));
}

test "historical V1 genesis block and fixtures/nu7.zref V4-V6 blocks pass verify_sprout" {
    const reference = @import("../../testing/root.zig").reference;
    const block = @import("../block.zig");
    var keys: Keys = undefined;
    try keys.init();

    // Mainnet genesis block #0 (V1 transparent only -> empty JoinSplits no-op).
    const g_parsed = try block.Parsed.parse(@embedFile(
        "../../testdata/mainnet/main-0.bin",
    ), .mainnet);
    var gr = try codec.Reader.init(g_parsed.transactions);
    const g_tx = try transaction.Tx.read(&gr);
    try verify_sprout(&keys, &g_tx);

    // Runtime fixture read (tests only) over all 401 blocks in fixtures/nu7.zref.
    const data = try std.fs.cwd().readFileAlloc(
        std.testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer std.testing.allocator.free(data);

    var reader = try reference.Reader.init(data);
    var checked_txs: u32 = 0;
    var blk_idx: u32 = 0;
    while (blk_idx < reference.count) : (blk_idx += 1) {
        const rec = try reader.next();
        const parsed = try block.Parsed.parse(rec.bytes, .mainnet);
        var r = try codec.Reader.init(parsed.transactions);
        var ti: u32 = 0;
        while (ti < parsed.count) : (ti += 1) {
            const t = try transaction.Tx.read(&r);
            try verify_sprout(&keys, &t);
            checked_txs += 1;
        }
    }
    try std.testing.expect(checked_txs >= reference.count);
}
