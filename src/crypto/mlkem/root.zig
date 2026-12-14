//! Native NIST FIPS 203 ML-KEM-1024 key generation, encapsulation, and
//! decapsulation (August 13, 2024 final standard).
//!
//! Provenance & licenses:
//! - Algorithms 13–19 and Section 7.2 / 7.3 input validation checks follow
//!   NIST FIPS 203 (Module-Lattice-Based Key-Encapsulation Mechanism Standard,
//!   August 13, 2024; U.S. Government public domain).
//! - Explicitly implements final FIPS 203 domain separation `(rho, sigma) =
//!   G(d || k)` with `k = 4` appended (Alg. 13) and implicit rejection
//!   `K_bar = J(z || c) = SHAKE256(z || c, 32)` (Alg. 18), avoiding the two
//!   known divergences in Zig 0.15.2 `std.crypto.kem.ml_kem.MLKem1024`.
//! - Pure Zig, zero heap allocation, no recursion, explicit entropy injection,
//!   constant-time decapsulation selection, and `secureZero` secret scrubbing.

const std = @import("std");
const assert = std.debug.assert;
const sha3 = std.crypto.hash.sha3;
const poly = @import("poly.zig");
const Poly = poly.Poly;

pub const k: u32 = 4;
pub const public_key_bytes: u32 = 1568;
pub const secret_key_bytes: u32 = 3168;
pub const ciphertext_bytes: u32 = 1568;
pub const shared_secret_bytes: u32 = 32;
pub const seed_bytes: u32 = 64;
pub const entropy_bytes: u32 = 32;

const pke_sk_bytes: u32 = k * poly.poly_bytes_12; // 1536
const ek_offset: u32 = pke_sk_bytes; // 1536
const h_offset: u32 = ek_offset + public_key_bytes; // 3104
const z_offset: u32 = h_offset + 32; // 3136
const c1_bytes: u32 = k * poly.poly_bytes_11; // 1408

comptime {
    assert(pke_sk_bytes == 1536);
    assert(public_key_bytes == pke_sk_bytes + 32);
    assert(z_offset + 32 == secret_key_bytes);
    assert(c1_bytes + poly.poly_bytes_5 == ciphertext_bytes);
    assert(seed_bytes == 64);
    assert(entropy_bytes == 32);
}

/// Explicit fail-closed error set for FIPS 203 ML-KEM-1024 input validation.
pub const Error = error{
    InvalidPublicKey,
    InvalidSecretKey,
};

/// ML-KEM-1024 encapsulation (public) and decapsulation (secret) key pair.
pub const KeyPair = struct {
    public_key: [public_key_bytes]u8,
    secret_key: [secret_key_bytes]u8,
};

/// ML-KEM-1024 encapsulation output containing ciphertext and 32-byte shared secret.
pub const Encapsulation = struct {
    ciphertext: [ciphertext_bytes]u8,
    shared_secret: [shared_secret_bytes]u8,
};

fn prf2_poly(seed: *const [32]u8, nonce: u8) Poly {
    assert(nonce < 16);
    var xof = sha3.Shake256.init(.{});
    xof.update(seed);
    xof.update(&[_]u8{nonce});
    var buf: [poly.cbd2_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    xof.squeeze(&buf);
    const out = poly.sample_cbd2(&buf);
    assert(out.coeffs[0] < poly.q);
    return out;
}

fn zeroize_vec(vec: *[k]Poly) void {
    assert(vec.len == k);
    var i: u32 = 0;
    while (i < k) : (i += 1) {
        vec[i].zeroize();
    }
    assert(vec[k - 1].coeffs[0] == 0);
}

fn decode_vec_12_strict(bytes: *const [pke_sk_bytes]u8) ?[k]Poly {
    assert(bytes.len == pke_sk_bytes);
    var vec: [k]Poly = undefined;
    var ok = true;
    var i: u32 = 0;
    while (i < k) : (i += 1) {
        const chunk = bytes[i * poly.poly_bytes_12 ..][0..poly.poly_bytes_12];
        if (poly.decode_12_strict(chunk)) |p| {
            vec[i] = p;
        } else {
            ok = false;
            vec[i] = Poly{};
        }
    }
    if (!ok) {
        zeroize_vec(&vec);
        return null;
    }
    assert(vec[0].coeffs[0] < poly.q);
    return vec;
}

fn encode_vec_12(vec: *const [k]Poly, out: *[pke_sk_bytes]u8) void {
    assert(out.len == pke_sk_bytes);
    var i: u32 = 0;
    while (i < k) : (i += 1) {
        poly.encode_12(&vec[i], out[i * poly.poly_bytes_12 ..][0..poly.poly_bytes_12]);
    }
    assert(i == k);
}

/// K-PKE.KeyGen (FIPS 203 Algorithm 13) for k = 4, eta_1 = 2.
fn pke_keygen(
    d: *const [32]u8,
    ek_out: *[public_key_bytes]u8,
    dk_pke_out: *[pke_sk_bytes]u8,
) void {
    assert(d.len == 32);
    // Final FIPS 203: (rho, sigma) = SHA3-512(d || byte(k)).
    var g_out: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &g_out);
    var g = sha3.Sha3_512.init(.{});
    g.update(d);
    g.update(&[_]u8{@intCast(k)});
    g.final(&g_out);

    const rho: *const [32]u8 = g_out[0..32];
    const sigma: *const [32]u8 = g_out[32..64];

    var s_hat: [k]Poly = undefined;
    defer zeroize_vec(&s_hat);
    var e_hat: [k]Poly = undefined;
    defer zeroize_vec(&e_hat);

    var i: u32 = 0;
    while (i < k) : (i += 1) {
        s_hat[i] = prf2_poly(sigma, @intCast(i));
        poly.ntt(&s_hat[i]);
        e_hat[i] = prf2_poly(sigma, @intCast(k + i));
        poly.ntt(&e_hat[i]);
    }

    var t_hat: [k]Poly = undefined;
    defer zeroize_vec(&t_hat);
    i = 0;
    while (i < k) : (i += 1) {
        var acc = e_hat[i];
        var j: u32 = 0;
        while (j < k) : (j += 1) {
            const a_ij = poly.sample_ntt(rho, @intCast(j), @intCast(i));
            poly.mul_ntt_accumulate(&acc, &a_ij, &s_hat[j]);
        }
        t_hat[i] = acc;
    }

    encode_vec_12(&t_hat, ek_out[0..pke_sk_bytes]);
    @memcpy(ek_out[pke_sk_bytes..public_key_bytes], rho);
    encode_vec_12(&s_hat, dk_pke_out);
    assert(std.mem.eql(u8, ek_out[pke_sk_bytes..public_key_bytes], rho));
}

/// K-PKE.Encrypt (FIPS 203 Algorithm 14) with already-validated `t_hat` and `rho`.
fn pke_encrypt(
    t_hat: *const [k]Poly,
    rho: *const [32]u8,
    msg: *const [32]u8,
    coins: *const [32]u8,
    ct_out: *[ciphertext_bytes]u8,
) void {
    assert(t_hat.len == k);
    var y_hat: [k]Poly = undefined;
    defer zeroize_vec(&y_hat);
    var e1: [k]Poly = undefined;
    defer zeroize_vec(&e1);

    var i: u32 = 0;
    while (i < k) : (i += 1) {
        y_hat[i] = prf2_poly(coins, @intCast(i));
        poly.ntt(&y_hat[i]);
        e1[i] = prf2_poly(coins, @intCast(k + i));
    }
    var e2 = prf2_poly(coins, @intCast(2 * k));
    defer e2.zeroize();

    // u_i = InvNTT(sum_j A^T[i][j] o y_hat[j]) + e1[i], where A^T[i][j] = SampleNTT(rho || i || j).
    i = 0;
    while (i < k) : (i += 1) {
        var acc = Poly{};
        defer acc.zeroize();
        var j: u32 = 0;
        while (j < k) : (j += 1) {
            const a_ji = poly.sample_ntt(rho, @intCast(i), @intCast(j));
            poly.mul_ntt_accumulate(&acc, &a_ji, &y_hat[j]);
        }
        poly.inv_ntt(&acc);
        var u_i = poly.add_poly(&acc, &e1[i]);
        defer u_i.zeroize();
        poly.encode_compress_11(
            &u_i,
            ct_out[i * poly.poly_bytes_11 ..][0..poly.poly_bytes_11],
        );
    }

    // v = InvNTT(sum_j t_hat[j] o y_hat[j]) + e2 + Decompress_1(ByteDecode_1(msg)).
    var v_acc = Poly{};
    defer v_acc.zeroize();
    var j: u32 = 0;
    while (j < k) : (j += 1) {
        poly.mul_ntt_accumulate(&v_acc, &t_hat[j], &y_hat[j]);
    }
    poly.inv_ntt(&v_acc);
    var mu = poly.decode_decompress_1(msg);
    defer mu.zeroize();
    var v_tmp = poly.add_poly(&v_acc, &e2);
    defer v_tmp.zeroize();
    var v = poly.add_poly(&v_tmp, &mu);
    defer v.zeroize();
    poly.encode_compress_5(&v, ct_out[c1_bytes..ciphertext_bytes]);
    assert(j == k);
}

/// K-PKE.Decrypt (FIPS 203 Algorithm 15) with already-validated `s_hat`.
fn pke_decrypt(
    s_hat: *const [k]Poly,
    ciphertext: *const [ciphertext_bytes]u8,
    msg_out: *[32]u8,
) void {
    assert(s_hat.len == k);
    var acc = Poly{};
    defer acc.zeroize();

    var i: u32 = 0;
    while (i < k) : (i += 1) {
        var u_i = poly.decode_decompress_11(
            ciphertext[i * poly.poly_bytes_11 ..][0..poly.poly_bytes_11],
        );
        defer u_i.zeroize();
        poly.ntt(&u_i);
        poly.mul_ntt_accumulate(&acc, &s_hat[i], &u_i);
    }
    poly.inv_ntt(&acc);
    var v = poly.decode_decompress_5(ciphertext[c1_bytes..ciphertext_bytes]);
    defer v.zeroize();
    var w = poly.sub_poly(&v, &acc);
    defer w.zeroize();
    poly.encode_compress_1(&w, msg_out);
    assert(i == k);
}

/// Branchless constant-time selection: returns `a` if `ct1 == ct2`, else `b`.
fn ct_select_32(
    ct1: *const [ciphertext_bytes]u8,
    ct2: *const [ciphertext_bytes]u8,
    a: *const [32]u8,
    b: *const [32]u8,
) [32]u8 {
    assert(ct1.len == ciphertext_bytes);
    var diff: u8 = 0;
    var i: u32 = 0;
    while (i < ciphertext_bytes) : (i += 1) {
        diff |= ct1[i] ^ ct2[i];
    }
    // non_zero == 0 iff diff == 0, else 1.
    const non_zero: u8 = @intCast((@as(u16, diff) | (@as(u16, 0) -% @as(u16, diff))) >> 15);
    const mask_neq: u8 = 0 -% non_zero; // 0x00 if equal, 0xff if unequal
    const mask_eq: u8 = ~mask_neq; // 0xff if equal, 0x00 if unequal

    var out: [32]u8 = undefined;
    var j: u32 = 0;
    while (j < 32) : (j += 1) {
        out[j] = (a[j] & mask_eq) | (b[j] & mask_neq);
    }
    assert(j == 32);
    return out;
}

/// Deterministic FIPS 203 ML-KEM-1024 key generation from 64-byte `seed = d || z`
/// (Algorithms 16 & 13).
pub fn keypair(seed: [seed_bytes]u8) Error!KeyPair {
    var seed_copy = seed;
    defer std.crypto.secureZero(u8, &seed_copy);

    var kp = KeyPair{
        .public_key = undefined,
        .secret_key = undefined,
    };
    pke_keygen(
        seed_copy[0..32],
        &kp.public_key,
        kp.secret_key[0..pke_sk_bytes],
    );
    @memcpy(kp.secret_key[ek_offset..h_offset], &kp.public_key);
    sha3.Sha3_256.hash(&kp.public_key, kp.secret_key[h_offset..z_offset], .{});
    @memcpy(kp.secret_key[z_offset..secret_key_bytes], seed_copy[32..64]);

    assert(kp.public_key.len == public_key_bytes);
    assert(kp.secret_key.len == secret_key_bytes);
    return kp;
}

/// Deterministic FIPS 203 ML-KEM-1024 encapsulation using 32-byte `entropy = m`
/// (Algorithm 17 + Section 7.2 encapsulation key modulus check).
pub fn encapsulate(
    public_key: *const [public_key_bytes]u8,
    entropy: [entropy_bytes]u8,
) Error!Encapsulation {
    var m = entropy;
    defer std.crypto.secureZero(u8, &m);

    // FIPS 203 §7.2: strict canonical modulus check on all 1024 12-bit coefficients.
    var t_hat = decode_vec_12_strict(public_key[0..pke_sk_bytes]) orelse {
        return error.InvalidPublicKey;
    };
    defer zeroize_vec(&t_hat);
    const rho: *const [32]u8 = public_key[pke_sk_bytes..public_key_bytes];

    var h: [32]u8 = undefined;
    sha3.Sha3_256.hash(public_key, &h, .{});

    // (K, r) = G(m || H(ek))
    var kr: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &kr);
    var g = sha3.Sha3_512.init(.{});
    g.update(&m);
    g.update(&h);
    g.final(&kr);

    var out = Encapsulation{
        .ciphertext = undefined,
        .shared_secret = kr[0..32].*,
    };
    pke_encrypt(&t_hat, rho, &m, kr[32..64], &out.ciphertext);

    assert(out.ciphertext.len == ciphertext_bytes);
    assert(out.shared_secret.len == shared_secret_bytes);
    return out;
}

/// FIPS 203 ML-KEM-1024 decapsulation with Section 7.3 input validation and
/// constant-time implicit rejection `J(z || c) = SHAKE256(z || c, 32)` (Algorithm 18).
pub fn decapsulate(
    secret_key: *const [secret_key_bytes]u8,
    ciphertext: *const [ciphertext_bytes]u8,
) Error![shared_secret_bytes]u8 {
    const dk_pke: *const [pke_sk_bytes]u8 = secret_key[0..pke_sk_bytes];
    const ek: *const [public_key_bytes]u8 = secret_key[ek_offset..h_offset];
    const h: *const [32]u8 = secret_key[h_offset..z_offset];
    const z: *const [32]u8 = secret_key[z_offset..secret_key_bytes];

    // FIPS 203 §7.3 Hash Check: H(ek) == h.
    var h_check: [32]u8 = undefined;
    sha3.Sha3_256.hash(ek, &h_check, .{});
    if (!std.crypto.timing_safe.eql([32]u8, h_check, h.*)) {
        return error.InvalidSecretKey;
    }

    // Strict canonical modulus checks on embedded ek and dk_pke.
    var t_hat = decode_vec_12_strict(ek[0..pke_sk_bytes]) orelse {
        return error.InvalidSecretKey;
    };
    defer zeroize_vec(&t_hat);
    var s_hat = decode_vec_12_strict(dk_pke) orelse {
        return error.InvalidSecretKey;
    };
    defer zeroize_vec(&s_hat);
    const rho: *const [32]u8 = ek[pke_sk_bytes..public_key_bytes];

    // m' = K-PKE.Decrypt(dk_pke, c)
    var m_prime: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &m_prime);
    pke_decrypt(&s_hat, ciphertext, &m_prime);

    // (K', r') = G(m' || h)
    var kr_prime: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &kr_prime);
    var g = sha3.Sha3_512.init(.{});
    g.update(&m_prime);
    g.update(h);
    g.final(&kr_prime);

    // K_bar = J(z || c) = SHAKE256(z || c, 32)
    var k_bar: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &k_bar);
    var j_xof = sha3.Shake256.init(.{});
    j_xof.update(z);
    j_xof.update(ciphertext);
    j_xof.squeeze(&k_bar);

    // c' = K-PKE.Encrypt(ek, m', r')
    var ct_prime: [ciphertext_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &ct_prime);
    pke_encrypt(&t_hat, rho, &m_prime, kr_prime[32..64], &ct_prime);

    const out = ct_select_32(ciphertext, &ct_prime, kr_prime[0..32], &k_bar);
    assert(out.len == shared_secret_bytes);
    assert(std.crypto.timing_safe.eql([32]u8, h_check, h.*));
    return out;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const kat_bytes = @embedFile("../../testdata/pq/mlkem-1024-vectors.bin");

test "embedded FIPS 203 ML-KEM-1024 KAT vectors match keypair, encaps, decaps, and rejection" {
    try std.testing.expect(kat_bytes.len >= 16);
    try std.testing.expectEqualSlices(u8, "MLK1024V", kat_bytes[0..8]);
    const version = std.mem.readInt(u32, kat_bytes[8..12], .little);
    const count = std.mem.readInt(u32, kat_bytes[12..16], .little);
    try std.testing.expectEqual(@as(u32, 1), version);
    try std.testing.expectEqual(@as(u32, 4), count);

    const rec_len: usize = 64 + 32 + 1568 + 3168 + 1568 + 32 + 32;
    try std.testing.expectEqual(16 + @as(usize, count) * rec_len, kat_bytes.len);

    var idx: u32 = 0;
    while (idx < count) : (idx += 1) {
        const base = 16 + @as(usize, idx) * rec_len;
        const seed: [64]u8 = kat_bytes[base..][0..64].*;
        const entropy: [32]u8 = kat_bytes[base + 64 ..][0..32].*;
        const exp_ek = kat_bytes[base + 96 ..][0..1568];
        const exp_dk = kat_bytes[base + 1664 ..][0..3168];
        const exp_ct = kat_bytes[base + 4832 ..][0..1568];
        const exp_ss = kat_bytes[base + 6400 ..][0..32];
        const exp_rej = kat_bytes[base + 6432 ..][0..32];

        const kp = try keypair(seed);
        try std.testing.expectEqualSlices(u8, exp_ek, &kp.public_key);
        try std.testing.expectEqualSlices(u8, exp_dk, &kp.secret_key);

        const enc = try encapsulate(&kp.public_key, entropy);
        try std.testing.expectEqualSlices(u8, exp_ct, &enc.ciphertext);
        try std.testing.expectEqualSlices(u8, exp_ss, &enc.shared_secret);

        const dec_ss = try decapsulate(&kp.secret_key, &enc.ciphertext);
        try std.testing.expectEqualSlices(u8, exp_ss, &dec_ss);

        // Mutated ciphertext at deterministic offset must return exact J(z || ct_bad).
        var ct_bad = enc.ciphertext;
        ct_bad[idx * 31 + 7] ^= 0x01;
        const rej_ss = try decapsulate(&kp.secret_key, &ct_bad);
        try std.testing.expectEqualSlices(u8, exp_rej, &rej_ss);
        try std.testing.expect(!std.mem.eql(u8, &rej_ss, &enc.shared_secret));
        try std.testing.expect(!std.mem.eql(u8, &rej_ss, seed[32..64]));
    }
}

test "cross-check with Zig 0.15.2 stdlib confirms encaps interop and proves 2 FIPS 203 fixes" {
    const StdKem = std.crypto.kem.ml_kem.MLKem1024;
    var seed: [64]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @intCast((i * 19 + 3) & 0xff);
    var entropy: [32]u8 = undefined;
    for (&entropy, 0..) |*b, i| b.* = @intCast((i * 41 + 11) & 0xff);

    const kp = try keypair(seed);
    const enc = try encapsulate(&kp.public_key, entropy);

    // 1. Zig stdlib's KeyPair.generateDeterministic uses buggy G(k || d), so it MUST differ.
    const std_kp = try StdKem.KeyPair.generateDeterministic(seed);
    try std.testing.expect(!std.mem.eql(u8, &kp.public_key, &std_kp.public_key.toBytes()));

    // 2. Zig stdlib's PublicKey.encaps matches FIPS 203: exact bit-for-bit interop on ct & ss!
    const std_pk = try StdKem.PublicKey.fromBytes(&kp.public_key);
    const std_enc = std_pk.encaps(entropy);
    try std.testing.expectEqualSlices(u8, &enc.ciphertext, &std_enc.ciphertext);
    try std.testing.expectEqualSlices(u8, &enc.shared_secret, &std_enc.shared_secret);

    // 3. Valid ciphertext decaps matches bit-for-bit across both implementations.
    const std_sk = try StdKem.SecretKey.fromBytes(&kp.secret_key);
    const std_dec = try std_sk.decaps(&enc.ciphertext);
    const our_dec = try decapsulate(&kp.secret_key, &enc.ciphertext);
    try std.testing.expectEqualSlices(u8, &std_dec, &our_dec);

    // 4. Invalid ciphertext: Zig stdlib returns raw z (divergent!), whereas our FIPS 203
    //    implementation returns J(z || ct_bad) = SHAKE256(z || ct_bad, 32).
    var ct_bad = enc.ciphertext;
    ct_bad[0] ^= 0x80;
    const std_rej = try std_sk.decaps(&ct_bad);
    const our_rej = try decapsulate(&kp.secret_key, &ct_bad);
    try std.testing.expectEqualSlices(u8, seed[32..64], &std_rej); // Confirms stdlib bug.

    var expected_j: [32]u8 = undefined;
    var j = sha3.Shake256.init(.{});
    j.update(seed[32..64]);
    j.update(&ct_bad);
    j.squeeze(&expected_j);
    try std.testing.expectEqualSlices(u8, &expected_j, &our_rej);
    try std.testing.expect(!std.mem.eql(u8, &our_rej, &std_rej));
}

test "FIPS 203 section 7.2 and 7.3 validation rejects non-canonical keys and hash mismatches" {
    const seed = [_]u8{0x5a} ** 64;
    const entropy = [_]u8{0xa5} ** 32;
    const kp = try keypair(seed);
    const enc = try encapsulate(&kp.public_key, entropy);

    // 1. Non-canonical public key coefficient == 3329 (0x0d01) at start and end.
    var bad_pk = kp.public_key;
    bad_pk[0] = 0x01;
    bad_pk[1] = (bad_pk[1] & 0xf0) | 0x0d;
    try std.testing.expectError(error.InvalidPublicKey, encapsulate(&bad_pk, entropy));

    bad_pk = kp.public_key;
    bad_pk[pke_sk_bytes - 2] = 0xf0;
    bad_pk[pke_sk_bytes - 1] = 0xff; // c1 = 0xfff = 4095 >= 3329
    try std.testing.expectError(error.InvalidPublicKey, encapsulate(&bad_pk, entropy));

    // 2. Secret key with corrupted H(ek) hash -> InvalidSecretKey.
    var bad_sk = kp.secret_key;
    bad_sk[h_offset] ^= 0x01;
    try std.testing.expectError(error.InvalidSecretKey, decapsulate(&bad_sk, &enc.ciphertext));

    // 3. Secret key with mutated embedded ek (fails H(ek) == h) -> InvalidSecretKey.
    bad_sk = kp.secret_key;
    bad_sk[ek_offset + 10] ^= 0x01;
    try std.testing.expectError(error.InvalidSecretKey, decapsulate(&bad_sk, &enc.ciphertext));

    // 4. Secret key with non-canonical embedded ek AND updated H(ek) -> InvalidSecretKey.
    bad_sk = kp.secret_key;
    bad_sk[ek_offset] = 0x01;
    bad_sk[ek_offset + 1] = (bad_sk[ek_offset + 1] & 0xf0) | 0x0d;
    sha3.Sha3_256.hash(
        bad_sk[ek_offset..h_offset],
        bad_sk[h_offset..z_offset],
        .{},
    );
    try std.testing.expectError(error.InvalidSecretKey, decapsulate(&bad_sk, &enc.ciphertext));

    // 5. Secret key with non-canonical dk_pke coefficient >= 3329 -> InvalidSecretKey.
    bad_sk = kp.secret_key;
    bad_sk[0] = 0xff;
    bad_sk[1] = 0xff;
    try std.testing.expectError(error.InvalidSecretKey, decapsulate(&bad_sk, &enc.ciphertext));

    // 6. All-zero and all-0xff ciphertexts trigger deterministic implicit rejection (never error).
    const zero_ct = [_]u8{0x00} ** ciphertext_bytes;
    const ones_ct = [_]u8{0xff} ** ciphertext_bytes;
    const rej_zero = try decapsulate(&kp.secret_key, &zero_ct);
    const rej_ones = try decapsulate(&kp.secret_key, &ones_ct);
    try std.testing.expect(!std.mem.eql(u8, &rej_zero, &rej_ones));
    try std.testing.expect(!std.mem.eql(u8, &rej_zero, &enc.shared_secret));
}

test "seeded property test verifies randomized round-trips and c1/c2 implicit rejection" {
    var ctr: u32 = 0;
    while (ctr < 8) : (ctr += 1) {
        var seed: [64]u8 = undefined;
        var ent: [32]u8 = undefined;
        var ctr_bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &ctr_bytes, ctr, .little);
        sha3.Sha3_512.hash(&ctr_bytes, &seed, .{});
        sha3.Sha3_256.hash(&ctr_bytes, &ent, .{});

        const kp = try keypair(seed);
        const enc = try encapsulate(&kp.public_key, ent);
        const dec = try decapsulate(&kp.secret_key, &enc.ciphertext);
        try std.testing.expectEqualSlices(u8, &enc.shared_secret, &dec);

        // Mutate c1 (u) and c2 (v) separately; both must yield exact J(z || ct_mut).
        const offsets = [_]usize{ ctr * 173, c1_bytes + ctr * 19 };
        for (offsets) |off| {
            var bad_ct = enc.ciphertext;
            bad_ct[off] ^= 0x04;
            const rej = try decapsulate(&kp.secret_key, &bad_ct);
            var exp: [32]u8 = undefined;
            var xof = sha3.Shake256.init(.{});
            xof.update(seed[32..64]);
            xof.update(&bad_ct);
            xof.squeeze(&exp);
            try std.testing.expectEqualSlices(u8, &exp, &rej);
            try std.testing.expect(!std.mem.eql(u8, &rej, &enc.shared_secret));
        }
    }
}
