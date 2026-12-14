//! Native FIPS 204 ML-DSA-65 digital signature implementation (keygen, sign, verify).
//!
//! Pure FIPS 204 external interface with explicit caller-injected entropy (`seed` for key
//! generation, `randomizer` for hedged/deterministic signing) and domain-separated context
//! strings (`0..=255` bytes). Designed for Zakura's ephemeral local QUIC transport identity:
//! zero heap allocation, zero I/O, no recursion, explicitly bounded loops, and secret
//! zeroization on all stack key/nonce intermediates.
//!
//! Public contract:
//! - `KeyPair { public_key: [1952]u8, secret_key: [4032]u8 }`
//! - `keypair(seed: [32]u8) Error!KeyPair`
//! - `sign(secret_key: *const [4032]u8, message: []const u8, context: []const u8,
//!         randomizer: [32]u8) Error![3309]u8`
//! - `verify(public_key: *const [1952]u8, signature: *const [3309]u8, message: []const u8,
//!           context: []const u8) Error!void`
//!
//! Provenance and license attribution:
//! - Algorithms 1, 2, 3, 6, 7, 8 and ML-DSA-65 parameters from NIST FIPS 204
//!   (Module-Lattice-Based Digital Signature Standard, August 2024, U.S. Government public
//!   domain).
//! - Cross-checked against `libcrux-ml-dsa` v0.0.12 (Apache-2.0) and verified in tests
//!   against official NIST ACVP FIPS 204 vectors (public domain), Project Wycheproof v1
//!   ML-DSA-65 vectors (Apache-2.0), and offline RustCrypto `ml-dsa` 0.1.2 interop vectors
//!   from `zakura-quic` v3.0.0 (MIT OR Apache-2.0).

const std = @import("std");
const assert = std.debug.assert;
const Shake256 = std.crypto.hash.sha3.Shake256;
const timing_safe = std.crypto.timing_safe;
const ntt_mod = @import("ntt.zig");
const codec = @import("codec.zig");

const Poly = ntt_mod.Poly;
const k = ntt_mod.k;
const l = ntt_mod.l;
const n = ntt_mod.n;
const beta = ntt_mod.beta;
const gamma1 = ntt_mod.gamma1;
const gamma2 = ntt_mod.gamma2;
const omega = ntt_mod.omega;
const c_tilde_bytes = ntt_mod.c_tilde_bytes;
const max_context_bytes = ntt_mod.max_context_bytes;
const max_sign_attempts = ntt_mod.max_sign_attempts;

/// Byte sizes for FIPS 204 ML-DSA-65 keys and signatures.
pub const seed_bytes: u32 = 32;
pub const randomizer_bytes: u32 = 32;
pub const public_key_bytes: u32 = ntt_mod.pk_bytes;
pub const secret_key_bytes: u32 = ntt_mod.sk_bytes;
pub const signature_bytes: u32 = ntt_mod.sig_bytes;

/// Explicit fail-closed error set for ML-DSA-65 operations.
pub const Error = error{
    ContextTooLong,
    InvalidSecretKey,
    InvalidSignature,
    SignatureRejected,
    SigningAttemptLimit,
};

/// Encoded ML-DSA-65 verification (public) and signing (secret) key pair.
pub const KeyPair = struct {
    public_key: [public_key_bytes]u8,
    secret_key: [secret_key_bytes]u8,
};

const SignKeyExpanded = struct {
    rho: [32]u8,
    k_seed: [32]u8,
    tr: [64]u8,
    s1_hat: [l]Poly,
    s2_hat: [k]Poly,
    t0_hat: [k]Poly,
};

comptime {
    assert(public_key_bytes == 1_952);
    assert(secret_key_bytes == 4_032);
    assert(signature_bytes == 3_309);
    assert(max_context_bytes == 255);
    assert(max_sign_attempts == 814);
}

/// Generates a deterministic FIPS 204 ML-DSA-65 key pair from a 32-byte `seed`
/// (FIPS 204 Algorithms 1 and 6).
pub fn keypair(seed: [seed_bytes]u8) Error!KeyPair {
    var expanded: [128]u8 = undefined;
    defer std.crypto.secureZero(u8, &expanded);
    expand_keygen_seed(seed, &expanded);

    const rho: [32]u8 = expanded[0..32].*;
    const rho_prime: [64]u8 = expanded[32..96].*;
    const k_seed: [32]u8 = expanded[96..128].*;

    var s1: [l]Poly = undefined;
    var s2: [k]Poly = undefined;
    var s1_hat: [l]Poly = undefined;
    defer zeroize_poly_slice(&s1);
    defer zeroize_poly_slice(&s2);
    defer zeroize_poly_slice(&s1_hat);

    for (0..l) |col| {
        codec.rej_bounded_poly(rho_prime, @intCast(col), &s1[col]);
        s1_hat[col] = s1[col];
        ntt_mod.ntt(&s1_hat[col]);
    }
    for (0..k) |row| {
        codec.rej_bounded_poly(rho_prime, @intCast(l + row), &s2[row]);
    }

    var kp: KeyPair = undefined;
    @memcpy(kp.public_key[0..32], &rho);
    @memcpy(kp.secret_key[0..32], &rho);
    @memcpy(kp.secret_key[32..64], &k_seed);

    compute_and_pack_t(rho, &s1_hat, &s2, &kp);

    var tr: [64]u8 = undefined;
    Shake256.hash(&kp.public_key, &tr, .{});
    @memcpy(kp.secret_key[64..128], &tr);
    pack_secret_errors(&s1, &s2, &kp.secret_key);

    assert(std.mem.eql(u8, kp.public_key[0..32], kp.secret_key[0..32]));
    assert(std.mem.eql(u8, kp.secret_key[64..128], &tr));
    return kp;
}

/// Signs `message` under `context` (length <= 255) using FIPS 204 pure ML-DSA-65
/// (Algorithms 2 and 7). All-zero `randomizer` selects deterministic signing; fresh random
/// bytes select hedged signing.
pub fn sign(
    secret_key: *const [secret_key_bytes]u8,
    message: []const u8,
    context: []const u8,
    randomizer: [randomizer_bytes]u8,
) Error![signature_bytes]u8 {
    if (context.len > max_context_bytes) return error.ContextTooLong;

    var sk_exp: SignKeyExpanded = undefined;
    defer zeroize_sign_key(&sk_exp);
    try decode_secret_key(secret_key, &sk_exp);

    var a_hat: [k][l]Poly = undefined;
    expand_matrix(sk_exp.rho, &a_hat);

    const mu = codec.hash_mu(sk_exp.tr, message, context);
    var rho_pp: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &rho_pp);
    derive_mask_seed(sk_exp.k_seed, randomizer, mu, &rho_pp);

    var attempt: u32 = 0;
    while (attempt < max_sign_attempts) : (attempt += 1) {
        const kappa: u16 = @intCast(attempt * l);
        if (try_sign_attempt(&a_hat, &sk_exp, mu, rho_pp, kappa)) |sig| {
            assert(attempt < max_sign_attempts);
            assert(sig.len == signature_bytes);
            return sig;
        }
    }
    return error.SigningAttemptLimit;
}

/// Verifies a pure FIPS 204 ML-DSA-65 `signature` over `message` and `context` against
/// `public_key` (Algorithms 3 and 8). Fails closed on any malformed or mismatched input.
pub fn verify(
    public_key: *const [public_key_bytes]u8,
    signature: *const [signature_bytes]u8,
    message: []const u8,
    context: []const u8,
) Error!void {
    if (context.len > max_context_bytes) return error.ContextTooLong;

    const c_tilde: [c_tilde_bytes]u8 = signature[0..c_tilde_bytes].*;
    var z_hat: [l]Poly = undefined;
    for (0..l) |col| {
        const z_off: usize = c_tilde_bytes + col * codec.gamma1_poly_bytes;
        codec.unpack_gamma1(signature[z_off..][0..codec.gamma1_poly_bytes], &z_hat[col]);
        if (ntt_mod.poly_norm_exceeds(&z_hat[col], gamma1 - beta)) {
            return error.InvalidSignature;
        }
        ntt_mod.ntt(&z_hat[col]);
    }

    var hints: [k][n]u8 = undefined;
    const h_off: usize = c_tilde_bytes + l * codec.gamma1_poly_bytes;
    codec.unpack_hints(signature[h_off..][0..codec.hint_bytes], &hints) catch {
        return error.InvalidSignature;
    };

    var tr: [64]u8 = undefined;
    Shake256.hash(public_key, &tr, .{});
    const mu = codec.hash_mu(tr, message, context);

    var c_hat: Poly = undefined;
    codec.sample_in_ball(c_tilde, &c_hat);
    ntt_mod.ntt(&c_hat);

    var w1_bytes: [k * codec.w1_poly_bytes]u8 = undefined;
    reconstruct_w1(public_key, &z_hat, &c_hat, &hints, &w1_bytes);

    const c_tilde_prime = hash_commitment(mu, &w1_bytes);
    assert(c_tilde.len == c_tilde_bytes);
    assert(c_tilde_prime.len == c_tilde_bytes);
    if (!timing_safe.eql([c_tilde_bytes]u8, c_tilde, c_tilde_prime)) {
        return error.SignatureRejected;
    }
}

fn expand_keygen_seed(seed: [seed_bytes]u8, out: *[128]u8) void {
    var xof = Shake256.init(.{});
    xof.update(&seed);
    const domain = [2]u8{ @intCast(k), @intCast(l) };
    xof.update(&domain);
    xof.final(out);
    assert(domain[0] == 6 and domain[1] == 5);
    assert(out.len == 128);
}

fn compute_and_pack_t(
    rho: [32]u8,
    s1_hat: *const [l]Poly,
    s2: *const [k]Poly,
    kp: *KeyPair,
) void {
    var a_ij: Poly = undefined;
    var t_row: Poly = undefined;
    var t1_poly: Poly = undefined;
    var t0_poly: Poly = undefined;
    defer zeroize_poly(&t_row);
    defer zeroize_poly(&t0_poly);

    const t0_base: usize = 128 + (l + k) * codec.eta4_poly_bytes;
    comptime assert(t0_base == 1_536);

    for (0..k) |row| {
        @memset(&t_row, 0);
        for (0..l) |col| {
            codec.rej_ntt_poly(rho, @intCast(row), @intCast(col), &a_ij);
            ntt_mod.pointwise_mul_acc_mont(&t_row, &a_ij, &s1_hat[col]);
        }
        ntt_mod.inv_ntt_from_mont(&t_row);
        ntt_mod.poly_add(&t_row, &t_row, &s2[row]);
        ntt_mod.poly_mod_q(&t_row);

        for (0..n) |j| {
            const split = ntt_mod.power2round(t_row[j]);
            t1_poly[j] = split.r1;
            t0_poly[j] = split.r0;
        }
        const pk_off: usize = 32 + row * codec.t1_poly_bytes;
        const sk_off: usize = t0_base + row * codec.t0_poly_bytes;
        codec.pack_t1(&t1_poly, kp.public_key[pk_off..][0..codec.t1_poly_bytes]);
        codec.pack_t0(&t0_poly, kp.secret_key[sk_off..][0..codec.t0_poly_bytes]);
    }
    assert(t_row[0] >= 0 and t_row[0] < ntt_mod.q);
}

fn pack_secret_errors(
    s1: *const [l]Poly,
    s2: *const [k]Poly,
    sk: *[secret_key_bytes]u8,
) void {
    const s1_base: usize = 128;
    const s2_base: usize = s1_base + l * codec.eta4_poly_bytes;
    comptime assert(s2_base == 768);
    for (0..l) |col| {
        const off = s1_base + col * codec.eta4_poly_bytes;
        codec.pack_eta4(&s1[col], sk[off..][0..codec.eta4_poly_bytes]);
    }
    for (0..k) |row| {
        const off = s2_base + row * codec.eta4_poly_bytes;
        codec.pack_eta4(&s2[row], sk[off..][0..codec.eta4_poly_bytes]);
    }
    assert(sk.len == secret_key_bytes);
}

fn decode_secret_key(
    sk: *const [secret_key_bytes]u8,
    out: *SignKeyExpanded,
) Error!void {
    out.rho = sk[0..32].*;
    out.k_seed = sk[32..64].*;
    out.tr = sk[64..128].*;

    const s1_base: usize = 128;
    const s2_base: usize = s1_base + l * codec.eta4_poly_bytes;
    const t0_base: usize = s2_base + k * codec.eta4_poly_bytes;
    comptime assert(t0_base + k * codec.t0_poly_bytes == secret_key_bytes);

    for (0..l) |col| {
        const off = s1_base + col * codec.eta4_poly_bytes;
        codec.unpack_eta4(sk[off..][0..codec.eta4_poly_bytes], &out.s1_hat[col]) catch {
            return error.InvalidSecretKey;
        };
        ntt_mod.ntt(&out.s1_hat[col]);
    }
    for (0..k) |row| {
        const s2_off = s2_base + row * codec.eta4_poly_bytes;
        codec.unpack_eta4(sk[s2_off..][0..codec.eta4_poly_bytes], &out.s2_hat[row]) catch {
            return error.InvalidSecretKey;
        };
        ntt_mod.ntt(&out.s2_hat[row]);

        const t0_off = t0_base + row * codec.t0_poly_bytes;
        codec.unpack_t0(sk[t0_off..][0..codec.t0_poly_bytes], &out.t0_hat[row]);
        ntt_mod.ntt(&out.t0_hat[row]);
    }
    assert(std.mem.eql(u8, &out.rho, sk[0..32]));
}

fn expand_matrix(rho: [32]u8, out: *[k][l]Poly) void {
    comptime assert(k == 6 and l == 5);
    for (0..k) |row| {
        for (0..l) |col| {
            codec.rej_ntt_poly(rho, @intCast(row), @intCast(col), &out[row][col]);
        }
    }
    assert(out[0][0][0] >= 0 and out[0][0][0] < ntt_mod.q);
}

fn derive_mask_seed(
    k_seed: [32]u8,
    randomizer: [randomizer_bytes]u8,
    mu: [64]u8,
    out: *[64]u8,
) void {
    var xof = Shake256.init(.{});
    xof.update(&k_seed);
    xof.update(&randomizer);
    xof.update(&mu);
    xof.final(out);
    assert(k_seed.len == 32);
    assert(out.len == 64);
}

fn hash_commitment(mu: [64]u8, w1_bytes: *const [k * codec.w1_poly_bytes]u8) [c_tilde_bytes]u8 {
    var xof = Shake256.init(.{});
    xof.update(&mu);
    xof.update(w1_bytes);
    var out: [c_tilde_bytes]u8 = undefined;
    xof.final(&out);
    assert(w1_bytes.len == 768);
    assert(out.len == c_tilde_bytes);
    return out;
}

fn try_sign_attempt(
    a_hat: *const [k][l]Poly,
    sk: *const SignKeyExpanded,
    mu: [64]u8,
    rho_pp: [64]u8,
    kappa: u16,
) ?[signature_bytes]u8 {
    var y: [l]Poly = undefined;
    var y_hat: [l]Poly = undefined;
    var w: [k]Poly = undefined;
    defer zeroize_poly_slice(&y);
    defer zeroize_poly_slice(&y_hat);
    defer zeroize_poly_slice(&w);

    for (0..l) |col| {
        codec.expand_mask_poly(rho_pp, kappa + @as(u16, @intCast(col)), &y[col]);
        y_hat[col] = y[col];
        ntt_mod.ntt(&y_hat[col]);
    }

    var w1_bytes: [k * codec.w1_poly_bytes]u8 = undefined;
    compute_w_and_w1(a_hat, &y_hat, &w, &w1_bytes);

    const c_tilde = hash_commitment(mu, &w1_bytes);
    var c_hat: Poly = undefined;
    codec.sample_in_ball(c_tilde, &c_hat);
    ntt_mod.ntt(&c_hat);

    var z: [l]Poly = undefined;
    defer zeroize_poly_slice(&z);
    if (!compute_and_check_z(&y, &c_hat, &sk.s1_hat, &z)) return null;

    var w_minus_cs2: [k]Poly = undefined;
    defer zeroize_poly_slice(&w_minus_cs2);
    if (!compute_and_check_r0(&w, &c_hat, &sk.s2_hat, &w_minus_cs2)) return null;

    var hints: [k][n]u8 = undefined;
    if (!compute_and_check_hints(&w_minus_cs2, &c_hat, &sk.t0_hat, &hints)) return null;

    assert(!ntt_mod.poly_norm_exceeds(&z[0], gamma1 - beta));
    assert(c_tilde.len == c_tilde_bytes);
    return encode_signature(c_tilde, &z, &hints);
}

fn compute_w_and_w1(
    a_hat: *const [k][l]Poly,
    y_hat: *const [l]Poly,
    w: *[k]Poly,
    w1_bytes: *[k * codec.w1_poly_bytes]u8,
) void {
    var w1_poly: Poly = undefined;
    for (0..k) |row| {
        @memset(&w[row], 0);
        for (0..l) |col| {
            ntt_mod.pointwise_mul_acc_mont(&w[row], &a_hat[row][col], &y_hat[col]);
        }
        ntt_mod.inv_ntt_from_mont(&w[row]);
        ntt_mod.poly_mod_q(&w[row]);
        for (0..n) |j| {
            w1_poly[j] = ntt_mod.high_bits(w[row][j]);
        }
        const off = row * codec.w1_poly_bytes;
        codec.pack_w1(&w1_poly, w1_bytes[off..][0..codec.w1_poly_bytes]);
    }
    assert(w[0][0] >= 0 and w[0][0] < ntt_mod.q);
    assert(w1_poly[0] >= 0 and w1_poly[0] <= 15);
}

fn compute_and_check_z(
    y: *const [l]Poly,
    c_hat: *const Poly,
    s1_hat: *const [l]Poly,
    z: *[l]Poly,
) bool {
    var cs1: Poly = undefined;
    defer zeroize_poly(&cs1);
    for (0..l) |col| {
        ntt_mod.pointwise_mul_mont(c_hat, &s1_hat[col], &cs1);
        ntt_mod.inv_ntt_from_mont(&cs1);
        ntt_mod.poly_add(&z[col], &y[col], &cs1);
        ntt_mod.poly_center_mod_q(&z[col]);
        if (ntt_mod.poly_norm_exceeds(&z[col], gamma1 - beta)) return false;
    }
    assert(!ntt_mod.poly_norm_exceeds(&z[0], gamma1 - beta));
    assert(!ntt_mod.poly_norm_exceeds(&z[l - 1], gamma1 - beta));
    return true;
}

fn compute_and_check_r0(
    w: *const [k]Poly,
    c_hat: *const Poly,
    s2_hat: *const [k]Poly,
    w_minus_cs2: *[k]Poly,
) bool {
    var cs2: Poly = undefined;
    var r0_poly: Poly = undefined;
    defer zeroize_poly(&cs2);
    defer zeroize_poly(&r0_poly);
    for (0..k) |row| {
        ntt_mod.pointwise_mul_mont(c_hat, &s2_hat[row], &cs2);
        ntt_mod.inv_ntt_from_mont(&cs2);
        ntt_mod.poly_sub(&w_minus_cs2[row], &w[row], &cs2);
        ntt_mod.poly_mod_q(&w_minus_cs2[row]);
        for (0..n) |j| {
            r0_poly[j] = ntt_mod.low_bits(w_minus_cs2[row][j]);
        }
        if (ntt_mod.poly_norm_exceeds(&r0_poly, gamma2 - beta)) return false;
    }
    assert(w_minus_cs2[0][0] >= 0 and w_minus_cs2[0][0] < ntt_mod.q);
    assert(!ntt_mod.poly_norm_exceeds(&r0_poly, gamma2 - beta));
    return true;
}

fn compute_and_check_hints(
    w_minus_cs2: *const [k]Poly,
    c_hat: *const Poly,
    t0_hat: *const [k]Poly,
    hints: *[k][n]u8,
) bool {
    var ct0: Poly = undefined;
    defer zeroize_poly(&ct0);
    var ones: u32 = 0;
    for (0..k) |row| {
        ntt_mod.pointwise_mul_mont(c_hat, &t0_hat[row], &ct0);
        ntt_mod.inv_ntt_from_mont(&ct0);
        ntt_mod.poly_center_mod_q(&ct0);
        if (ntt_mod.poly_norm_exceeds(&ct0, gamma2)) return false;

        for (0..n) |j| {
            const r_plus_z = w_minus_cs2[row][j];
            const r = ntt_mod.mod_q(r_plus_z + ct0[j]);
            const bit: u8 = @intFromBool(ntt_mod.high_bits(r) != ntt_mod.high_bits(r_plus_z));
            hints[row][j] = bit;
            ones += bit;
        }
        if (ones > omega) return false;
    }
    assert(ones <= omega);
    assert(hints[0][0] <= 1);
    return true;
}

fn encode_signature(
    c_tilde: [c_tilde_bytes]u8,
    z: *const [l]Poly,
    hints: *const [k][n]u8,
) [signature_bytes]u8 {
    var sig: [signature_bytes]u8 = undefined;
    @memcpy(sig[0..c_tilde_bytes], &c_tilde);
    for (0..l) |col| {
        const off: usize = c_tilde_bytes + col * codec.gamma1_poly_bytes;
        codec.pack_gamma1(&z[col], sig[off..][0..codec.gamma1_poly_bytes]);
    }
    const h_off: usize = c_tilde_bytes + l * codec.gamma1_poly_bytes;
    comptime assert(h_off + codec.hint_bytes == signature_bytes);
    codec.pack_hints(hints, sig[h_off..][0..codec.hint_bytes]);
    assert(std.mem.eql(u8, sig[0..c_tilde_bytes], &c_tilde));
    return sig;
}

fn reconstruct_w1(
    public_key: *const [public_key_bytes]u8,
    z_hat: *const [l]Poly,
    c_hat: *const Poly,
    hints: *const [k][n]u8,
    w1_bytes: *[k * codec.w1_poly_bytes]u8,
) void {
    const rho: [32]u8 = public_key[0..32].*;
    var a_ij: Poly = undefined;
    var t1_hat: Poly = undefined;
    var ct1: Poly = undefined;
    var w_row: Poly = undefined;
    var w1_row: Poly = undefined;

    for (0..k) |row| {
        @memset(&w_row, 0);
        for (0..l) |col| {
            codec.rej_ntt_poly(rho, @intCast(row), @intCast(col), &a_ij);
            ntt_mod.pointwise_mul_acc_mont(&w_row, &a_ij, &z_hat[col]);
        }
        const pk_off: usize = 32 + row * codec.t1_poly_bytes;
        codec.unpack_t1(public_key[pk_off..][0..codec.t1_poly_bytes], &t1_hat);
        ntt_mod.poly_shift_left_d(&t1_hat);
        ntt_mod.ntt(&t1_hat);
        ntt_mod.pointwise_mul_mont(c_hat, &t1_hat, &ct1);

        for (0..n) |j| {
            w_row[j] = ntt_mod.reduce32(w_row[j] - ct1[j]);
        }
        ntt_mod.inv_ntt_from_mont(&w_row);
        ntt_mod.poly_mod_q(&w_row);

        for (0..n) |j| {
            w1_row[j] = ntt_mod.use_hint(hints[row][j], w_row[j]);
        }
        const out_off: usize = row * codec.w1_poly_bytes;
        codec.pack_w1(&w1_row, w1_bytes[out_off..][0..codec.w1_poly_bytes]);
    }
    assert(w_row[0] >= 0 and w_row[0] < ntt_mod.q);
    assert(w1_row[0] >= 0 and w1_row[0] <= 15);
}

fn zeroize_poly(poly: *Poly) void {
    comptime assert(@sizeOf(Poly) == n * @sizeOf(i32));
    std.crypto.secureZero(i32, poly);
    assert(poly[0] == 0);
}

fn zeroize_poly_slice(polys: []Poly) void {
    assert(polys.len > 0);
    for (polys) |*poly| {
        zeroize_poly(poly);
    }
    assert(polys[0][0] == 0);
}

fn zeroize_sign_key(sk: *SignKeyExpanded) void {
    std.crypto.secureZero(u8, &sk.k_seed);
    zeroize_poly_slice(&sk.s1_hat);
    zeroize_poly_slice(&sk.s2_hat);
    zeroize_poly_slice(&sk.t0_hat);
    assert(sk.k_seed[0] == 0);
    assert(sk.s1_hat[0][0] == 0);
}

// -----------------------------------------------------------------------------
// Unit, Known-Answer, Cross-Implementation, Negative, and Property Tests
// -----------------------------------------------------------------------------

test "self-consistency roundtrip for deterministic and hedged ML-DSA-65 signing" {
    const seed: [32]u8 = @splat(0x42);
    const kp = try keypair(seed);
    const msg = "Zakura loopback ML-DSA-65 roundtrip";
    const ctx = "Zakura TLS 1.3 Ed25519+ML-DSA-65 v1";

    const det_sig = try sign(&kp.secret_key, msg, ctx, @splat(0));
    const det_sig2 = try sign(&kp.secret_key, msg, ctx, @splat(0));
    try std.testing.expectEqualSlices(u8, &det_sig, &det_sig2);
    try verify(&kp.public_key, &det_sig, msg, ctx);

    const hedged_sig = try sign(&kp.secret_key, msg, ctx, @splat(0x99));
    try std.testing.expect(!std.mem.eql(u8, &det_sig, &hedged_sig));
    try verify(&kp.public_key, &hedged_sig, msg, ctx);

    // Wrong context, wrong message, or wrong key must fail.
    try std.testing.expectError(error.SignatureRejected, verify(&kp.public_key, &det_sig, msg, ""));
    try std.testing.expectError(
        error.SignatureRejected,
        verify(&kp.public_key, &det_sig, "x", ctx),
    );
    const other = try keypair(@splat(0x43));
    try std.testing.expectError(
        error.SignatureRejected,
        verify(&other.public_key, &det_sig, msg, ctx),
    );
}

test "NIST ACVP FIPS 204 ML-DSA-65 keyGen tcId 26" {
    // Public domain NIST ACVP ML-DSA-keyGen-FIPS204 tgId=2, tcId=26.
    const data = @embedFile("../../testdata/pq/mldsa-acvp-keygen.bin");
    try std.testing.expectEqual(@as(usize, 32 + public_key_bytes + secret_key_bytes), data.len);

    const seed: [32]u8 = data[0..32].*;
    const expected_pk = data[32..][0..public_key_bytes];
    const expected_sk = data[32 + public_key_bytes ..][0..secret_key_bytes];

    const kp = try keypair(seed);
    try std.testing.expectEqualSlices(u8, expected_pk, &kp.public_key);
    try std.testing.expectEqualSlices(u8, expected_sk, &kp.secret_key);
}

test "NIST ACVP FIPS 204 ML-DSA-65 sigGen tcId 213" {
    // Public domain NIST ACVP ML-DSA-sigGen-FIPS204 tgId=15, tcId=213 (hedged external pure).
    const data = @embedFile("../../testdata/pq/mldsa-acvp-siggen.bin");
    const pk_off: usize = 0;
    const sk_off: usize = pk_off + public_key_bytes;
    const rnd_off: usize = sk_off + secret_key_bytes;
    const sig_off: usize = rnd_off + randomizer_bytes;
    const msg_len_off: usize = sig_off + signature_bytes;

    const pk: *const [public_key_bytes]u8 = data[pk_off..][0..public_key_bytes];
    const sk: *const [secret_key_bytes]u8 = data[sk_off..][0..secret_key_bytes];
    const rnd: [randomizer_bytes]u8 = data[rnd_off..][0..randomizer_bytes].*;
    const expected_sig: *const [signature_bytes]u8 = data[sig_off..][0..signature_bytes];

    const msg_len = std.mem.readInt(u16, data[msg_len_off..][0..2], .little);
    const msg = data[msg_len_off + 2 ..][0..msg_len];
    const ctx_len_off = msg_len_off + 2 + msg_len;
    const ctx_len = std.mem.readInt(u16, data[ctx_len_off..][0..2], .little);
    const ctx = data[ctx_len_off + 2 ..][0..ctx_len];
    try std.testing.expectEqual(data.len, ctx_len_off + 2 + ctx_len);

    const sig = try sign(sk, msg, ctx, rnd);
    try std.testing.expectEqualSlices(u8, expected_sig, &sig);
    try verify(pk, &sig, msg, ctx);
    try std.testing.expectError(error.SignatureRejected, verify(pk, &sig, msg, ""));
}

test "Project Wycheproof ML-DSA-65 sign_seed vectors tcId 3, 4, 5, 59, 109" {
    // Project Wycheproof v1 (Apache-2.0): mldsa_65_sign_seed_test.json.
    const data = @embedFile("../../testdata/pq/mldsa-wycheproof-sign.bin");
    const pk_2a = data[0..public_key_bytes];
    const pk_01 = data[public_key_bytes..][0..public_key_bytes];
    const sig_3_off: usize = 2 * public_key_bytes;
    const sig_4_off: usize = sig_3_off + signature_bytes;
    const sig_59_off: usize = sig_4_off + signature_bytes;
    const rnd_109_off: usize = sig_59_off + signature_bytes;
    const sig_109_off: usize = rnd_109_off + randomizer_bytes;
    try std.testing.expectEqual(data.len, sig_109_off + signature_bytes);

    const kp_2a = try keypair(@splat(0x2a));
    try std.testing.expectEqualSlices(u8, pk_2a, &kp_2a.public_key);

    // tcId 3: deterministic with context "Context".
    const sig_3 = try sign(&kp_2a.secret_key, "Hello world", "Context", @splat(0));
    try std.testing.expectEqualSlices(u8, data[sig_3_off..][0..signature_bytes], &sig_3);
    try verify(&kp_2a.public_key, &sig_3, "Hello world", "Context");

    // tcId 4: max-length 255-byte context.
    const ctx_255: [255]u8 = @splat('A');
    const sig_4 = try sign(&kp_2a.secret_key, "Hello world", &ctx_255, @splat(0));
    try std.testing.expectEqualSlices(u8, data[sig_4_off..][0..signature_bytes], &sig_4);
    try verify(&kp_2a.public_key, &sig_4, "Hello world", &ctx_255);

    // tcId 5: 256-byte context must be rejected on both sign and verify.
    const ctx_256: [256]u8 = @splat('A');
    try std.testing.expectError(
        error.ContextTooLong,
        sign(&kp_2a.secret_key, "Hello world", &ctx_256, @splat(0)),
    );
    try std.testing.expectError(
        error.ContextTooLong,
        verify(&kp_2a.public_key, &sig_4, "Hello world", &ctx_256),
    );

    // tcId 59: ManySteps seed (0x01 || 0x00*31) requiring 150 SHAKE128 blocks in ExpandA.
    var seed_01: [32]u8 = @splat(0);
    seed_01[0] = 0x01;
    const kp_01 = try keypair(seed_01);
    try std.testing.expectEqualSlices(u8, pk_01, &kp_01.public_key);
    const sig_59 = try sign(&kp_01.secret_key, "Hello world", "", @splat(0));
    try std.testing.expectEqualSlices(u8, data[sig_59_off..][0..signature_bytes], &sig_59);
    try verify(&kp_01.public_key, &sig_59, "Hello world", "");

    // tcId 109: hedged signing with explicit randomizer.
    const rnd_109: [32]u8 = data[rnd_109_off..][0..32].*;
    const sig_109 = try sign(&kp_2a.secret_key, "Hello world", "", rnd_109);
    try std.testing.expectEqualSlices(u8, data[sig_109_off..][0..signature_bytes], &sig_109);
    try verify(&kp_2a.public_key, &sig_109, "Hello world", "");
}

test "Project Wycheproof ML-DSA-65 verify negative vectors tcId 8, 17, 84" {
    // Project Wycheproof v1 (Apache-2.0): mldsa_65_verify_test.json.
    const sign_data = @embedFile("../../testdata/pq/mldsa-wycheproof-sign.bin");
    const pk_2a: *const [public_key_bytes]u8 = sign_data[0..public_key_bytes];

    const verify_data = @embedFile("../../testdata/pq/mldsa-wycheproof-verify.bin");
    try std.testing.expectEqual(@as(usize, 3 * signature_bytes), verify_data.len);
    const sig_8: *const [signature_bytes]u8 = verify_data[0..signature_bytes];
    const sig_17: *const [signature_bytes]u8 = verify_data[signature_bytes..][0..signature_bytes];
    const sig_84: *const [signature_bytes]u8 =
        verify_data[2 * signature_bytes ..][0..signature_bytes];

    // tcId 8: modified c_tilde bit.
    try std.testing.expectError(
        error.SignatureRejected,
        verify(pk_2a, sig_8, "Hello world", ""),
    );

    // tcId 17: overflowing hint count (0xff in final hint offset byte).
    var msg_17: [32]u8 = @splat(0);
    msg_17[0] = 0x01;
    try std.testing.expectError(
        error.InvalidSignature,
        verify(pk_2a, sig_17, &msg_17, ""),
    );

    // tcId 84: z coefficient exceeds infinity-norm bound (gamma1 - beta).
    const msg_84 = "If you can read this you know how to hex decode";
    try std.testing.expectError(
        error.InvalidSignature,
        verify(pk_2a, sig_84, msg_84, ""),
    );
}

test "RustCrypto ml-dsa 0.1.2 cross-implementation interop" {
    // Offline interop fixture from zakura-quic v3.0.0 (MIT OR Apache-2.0).
    const data = @embedFile("../../testdata/pq/mldsa-rustcrypto.bin");
    const pk_off: usize = 32;
    const rnd_off: usize = pk_off + public_key_bytes;
    const sig_hedged_off: usize = rnd_off + randomizer_bytes;
    const sig_det_off: usize = sig_hedged_off + signature_bytes;
    const msg_len_off: usize = sig_det_off + signature_bytes;

    const seed: [32]u8 = data[0..32].*;
    const expected_pk = data[pk_off..][0..public_key_bytes];
    const rnd: [32]u8 = data[rnd_off..][0..32].*;
    const expected_hedged = data[sig_hedged_off..][0..signature_bytes];
    const expected_det = data[sig_det_off..][0..signature_bytes];

    const msg_len = std.mem.readInt(u16, data[msg_len_off..][0..2], .little);
    const msg = data[msg_len_off + 2 ..][0..msg_len];
    const ctx_len_off = msg_len_off + 2 + msg_len;
    const ctx_len = std.mem.readInt(u16, data[ctx_len_off..][0..2], .little);
    const ctx = data[ctx_len_off + 2 ..][0..ctx_len];
    try std.testing.expectEqual(data.len, ctx_len_off + 2 + ctx_len);

    const kp = try keypair(seed);
    try std.testing.expectEqualSlices(u8, expected_pk, &kp.public_key);

    const sig_hedged = try sign(&kp.secret_key, msg, ctx, rnd);
    try std.testing.expectEqualSlices(u8, expected_hedged, &sig_hedged);
    try verify(&kp.public_key, &sig_hedged, msg, ctx);

    const sig_det = try sign(&kp.secret_key, msg, ctx, @splat(0));
    try std.testing.expectEqualSlices(u8, expected_det, &sig_det);
    try verify(&kp.public_key, &sig_det, msg, ctx);

    // Cross-domain rejection against Zakura node record context.
    try std.testing.expectError(
        error.SignatureRejected,
        verify(&kp.public_key, &sig_hedged, msg, "Zakura node record ML-DSA-65 v1"),
    );
}

test "negative tests for malformed secret keys, hints, and bit flips" {
    const kp = try keypair(@splat(0x7e));
    const msg = "adversarial-input-check";
    const ctx = "Zakura node record ML-DSA-65 v1";
    const sig = try sign(&kp.secret_key, msg, ctx, @splat(0x11));
    try verify(&kp.public_key, &sig, msg, ctx);

    // Corrupt s1 nibble (> 8) in secret key.
    var bad_sk_s1 = kp.secret_key;
    bad_sk_s1[128] = 0x90;
    try std.testing.expectError(
        error.InvalidSecretKey,
        sign(&bad_sk_s1, msg, ctx, @splat(0)),
    );

    // Corrupt s2 nibble (> 8) in secret key.
    var bad_sk_s2 = kp.secret_key;
    bad_sk_s2[128 + l * codec.eta4_poly_bytes] = 0x0a;
    try std.testing.expectError(
        error.InvalidSecretKey,
        sign(&bad_sk_s2, msg, ctx, @splat(0)),
    );

    // Non-zero trailing byte in hint region must fail with InvalidSignature.
    var bad_hint_sig = sig;
    const h_off: usize = c_tilde_bytes + l * codec.gamma1_poly_bytes;
    const total_ones = bad_hint_sig[h_off + omega + k - 1];
    if (total_ones < omega) {
        bad_hint_sig[h_off + total_ones] = 1;
        try std.testing.expectError(
            error.InvalidSignature,
            verify(&kp.public_key, &bad_hint_sig, msg, ctx),
        );
    }

    // Flip bits across c_tilde, z, and public key.
    const flip_offsets = [_]usize{ 0, 23, 47, 48, 500, 1600, 3200 };
    for (flip_offsets) |off| {
        var flipped = sig;
        flipped[off] ^= 0x01;
        try std.testing.expectError(
            error.SignatureRejected,
            verify(&kp.public_key, &flipped, msg, ctx),
        );
    }

    const pk_offsets = [_]usize{ 0, 15, 31, 32, 900, public_key_bytes - 1 };
    for (pk_offsets) |off| {
        var bad_pk = kp.public_key;
        bad_pk[off] ^= 0x80;
        try std.testing.expectError(error.SignatureRejected, verify(&bad_pk, &sig, msg, ctx));
    }
}

test "deterministic seeded property test across messages, contexts, and corruptions" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_3635);
    const rand = prng.random();

    var msg_buf: [512]u8 = undefined;
    var ctx_buf: [255]u8 = undefined;

    for (0..8) |case_idx| {
        var seed: [32]u8 = undefined;
        var rnd: [32]u8 = undefined;
        rand.bytes(&seed);
        rand.bytes(&rnd);

        const msg_len: usize = if (case_idx == 0) 0 else rand.uintLessThan(usize, msg_buf.len);
        const ctx_len: usize = switch (case_idx) {
            0 => 0,
            1 => 255,
            else => rand.uintLessThan(usize, ctx_buf.len + 1),
        };
        rand.bytes(msg_buf[0..msg_len]);
        rand.bytes(ctx_buf[0..ctx_len]);

        const kp = try keypair(seed);
        const sig = try sign(&kp.secret_key, msg_buf[0..msg_len], ctx_buf[0..ctx_len], rnd);
        try verify(&kp.public_key, &sig, msg_buf[0..msg_len], ctx_buf[0..ctx_len]);

        // Deterministic repetition with same randomizer yields identical signature.
        const sig_repeat = try sign(&kp.secret_key, msg_buf[0..msg_len], ctx_buf[0..ctx_len], rnd);
        try std.testing.expectEqualSlices(u8, &sig, &sig_repeat);

        // Single bit flip in c_tilde always fails verification.
        var corrupted = sig;
        corrupted[case_idx % c_tilde_bytes] ^= @as(u8, 1) << @intCast(case_idx % 8);
        try std.testing.expectError(
            error.SignatureRejected,
            verify(&kp.public_key, &corrupted, msg_buf[0..msg_len], ctx_buf[0..ctx_len]),
        );

        // Mutating message byte fails verification (when non-empty).
        if (msg_len > 0) {
            msg_buf[msg_len - 1] ^= 0x01;
            try std.testing.expectError(
                error.SignatureRejected,
                verify(&kp.public_key, &sig, msg_buf[0..msg_len], ctx_buf[0..ctx_len]),
            );
        }
    }
}
