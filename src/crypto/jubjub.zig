//! Jubjub elliptic curve arithmetic and RedJubjub signature verification.
//!
//! Implements the complete twisted Edwards curve Jubjub over F_q (BLS12-381 scalar field)
//! and Zcash Sapling RedJubjub public verification for SpendAuthSig and BindingSig according
//! to the Zcash Protocol Specification (§4.4, §4.13, §5.4.6, §5.4.9.3–5.4.9.5) and ZIP 216.
//!
//! Public verification rules and boundaries:
//! - Point encodings use 32-byte little-endian canonical ZIP 216 compressed Edwards form:
//!   bits 0..254 encode v < q_J and bit 255 encodes u mod 2. Non-canonical encodings of the
//!   two u = 0 points ((0, 1) and (0, -1) with sign bit 1) are unconditionally rejected.
//! - Scalar encodings use 32-byte little-endian canonical integers strictly less than r_J.
//! - `verify(.spend, ...)` enforces the Zcash Sapling SpendDescription consensus rule (§4.4)
//!   that the randomized spend authorization key `rk` MUST NOT be of small order
//!   (`[8]rk != O_J`, rejecting identity and all 8-torsion points). Non-small-order keys
//!   with a torsion component remain accepted and cleared by the cofactor verification check.
//! - `verify(.binding, ...)` enforces Zcash Sapling BindingSig verification (§4.13, §5.4.6),
//!   which accepts canonical identity and small-order binding verification keys `bvk` (e.g.,
//!   when the synthetic blinding factor sums to 0 mod r_J).
//! - Signature `R` must be canonically encoded (ZIP 216); identity and small-order `R` with
//!   canonical encodings are accepted per §5.4.6.
//! - Verification equation: `[8](-[S]P_G + R + [c]vk) == O_J`, where
//!   `c = LEOS2IP_512(BLAKE2b-512("Zcash_RedJubjubH", R || vk || message)) mod r_J`.
//! - No signing functions, no heap allocation, no recursion, and no hidden IO.
//! - `group_hash` / `find_group_hash` bound message input to `group_hash_message_max_bytes`
//!   (1 MiB) so BLAKE2s 64-bit byte counters stay well below overflow. `verify` accepts any
//!   in-memory `message` slice (BLAKE2b tracks a 128-bit byte counter).

const std = @import("std");
const assert = std.debug.assert;
const Blake2b512 = std.crypto.hash.blake2.Blake2b512;
const Blake2s256 = std.crypto.hash.blake2.Blake2s256;

/// RedJubjub signature domain selector (Zcash Protocol Spec §5.4.6.1 and §5.4.6.2).
pub const Kind = enum {
    spend,
    binding,
};

/// Explicit error set for RedJubjub signature verification.
pub const Error = error{
    InvalidKeyEncoding,
    SmallOrderKey,
    InvalidSignatureEncoding,
    InvalidSignatureScalar,
    InvalidSignature,
};

/// Explicit error set for canonical prime-field deserialization.
pub const FieldError = error{
    NonCanonical,
};

/// Explicit error set for Jubjub point construction and decoding.
pub const PointError = error{
    NonCanonicalEncoding,
    InvalidPoint,
    SmallOrderPoint,
    NotInSubgroup,
};

/// Jubjub cofactor h_J = 8 (Zcash Protocol Spec §5.4.9.3).
pub const cofactor: u8 = 8;

/// Base field modulus q_J = r_S (BLS12-381 scalar field prime, 255 bits).
pub const fq_modulus: u256 =
    0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

/// Scalar field modulus r_J (prime-order subgroup order, 252 bits).
pub const fr_modulus: u256 =
    0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7;

/// BLAKE2b-512 personalization for RedJubjub H* (Zcash Protocol Spec §5.4.6).
pub const redjubjub_personalization: [16]u8 = "Zcash_RedJubjubH".*;

/// 64-byte ASCII URS prefix for Jubjub GroupHash (Zcash Protocol Spec §5.8).
pub const group_hash_urs: [64]u8 =
    "096b36a5804bfacef1691e173c366a47ff5ba84a44f26ddd7e8d9f79d5b42df0".*;

/// Defensive maximum message length accepted by `group_hash` / `find_group_hash`.
pub const group_hash_message_max_bytes: u32 = 1024 * 1024;

/// Canonical 32-byte encoding of SpendAuthSig base point FindGroupHash_J("Zcash_G_", "").
pub const spend_auth_base_bytes: [32]u8 = .{
    0x30, 0xb5, 0xf2, 0xaa, 0xad, 0x32, 0x56, 0x30,
    0xbc, 0xdd, 0xdb, 0xce, 0x4d, 0x67, 0x65, 0x6d,
    0x05, 0xfd, 0x1c, 0xc2, 0xd0, 0x37, 0xbb, 0x53,
    0x75, 0xb6, 0xe9, 0x6d, 0x9e, 0x01, 0xa1, 0xd7,
};

/// Canonical 32-byte encoding of BindingSig base point FindGroupHash_J("Zcash_cv", "r").
pub const binding_base_bytes: [32]u8 = .{
    0x8b, 0x6a, 0x0b, 0x38, 0xb9, 0xfa, 0xae, 0x3c,
    0x3b, 0x80, 0x3b, 0x47, 0xb0, 0xf1, 0x46, 0xad,
    0x50, 0xab, 0x22, 0x1e, 0x6e, 0x2a, 0xfb, 0xe6,
    0xdb, 0xde, 0x45, 0xcb, 0xa9, 0xd3, 0x81, 0xed,
};

/// Jubjub base field F_q (255-bit prime modulus).
pub const Fq = PrimeField(fq_modulus, true);

/// Jubjub scalar field F_r (252-bit prime modulus).
pub const Fr = PrimeField(fr_modulus, false);

/// Twisted Edwards curve parameter d = -10240 / 10241 mod q_J.
pub const edwards_d: Fq = blk: {
    @setEvalBranchQuota(500_000);
    const inv = Fq.from_u64(10241).invert().?;
    break :blk Fq.from_u64(10240).neg().mul(inv);
};

const edwards_d2: Fq = edwards_d.double();

const spend_auth_base_affine: AffinePoint = decode_base_comptime(spend_auth_base_bytes);
const binding_base_affine: AffinePoint = decode_base_comptime(binding_base_bytes);

comptime {
    @setEvalBranchQuota(50_000);
    // Verify hex moduli match the decimal primes in Zcash Protocol Spec §5.4.9.2 and §5.4.9.3.
    assert(
        fq_modulus ==
            52435875175126190479447740508185965837690552500527637822603658699938581184513,
    );
    assert(
        fr_modulus ==
            6554484396890773809930967563523245729705921265872317281365359162392183254199,
    );
    assert(cofactor == 8);
    // Verify 10241 * d + 10240 == 0 mod q_J.
    assert(edwards_d.mul(Fq.from_u64(10241)).add(Fq.from_u64(10240)).is_zero());
    // Verify pre-decoded base points satisfy curve and canonical encoding round-trips.
    assert(spend_auth_base_affine.is_on_curve());
    assert(std.mem.eql(u8, &spend_auth_base_affine.to_bytes(), &spend_auth_base_bytes));
    assert(binding_base_affine.is_on_curve());
    assert(std.mem.eql(u8, &binding_base_affine.to_bytes(), &binding_base_bytes));
    assert(!std.mem.eql(u8, &spend_auth_base_bytes, &binding_base_bytes));
}

fn decode_base_comptime(comptime bytes: [32]u8) AffinePoint {
    @setEvalBranchQuota(2_000_000);
    const point = AffinePoint.from_bytes(bytes) catch unreachable;
    assert(point.is_on_curve());
    assert(std.mem.eql(u8, &point.to_bytes(), &bytes));
    return point;
}

/// Verifies a RedJubjub Sapling spend authorization or binding signature over `message`.
///
/// Accepts raw 32-byte compressed `key` and 64-byte `(R || S)` `signature`.
/// Fails closed with a typed error on any malformed, non-canonical, or invalid input.
pub fn verify(
    kind: Kind,
    key: [32]u8,
    signature: [64]u8,
    message: []const u8,
) Error!void {
    const vk_affine = AffinePoint.from_bytes(key) catch return error.InvalidKeyEncoding;
    assert(vk_affine.is_on_curve());
    assert(std.mem.eql(u8, &vk_affine.to_bytes(), &key));

    const vk = vk_affine.to_extended();
    switch (kind) {
        .spend => {
            // Sapling SpendDescription consensus rule (§4.4): rk must not be small order.
            if (vk.is_small_order()) return error.SmallOrderKey;
        },
        .binding => {
            // Sapling BindingSig (§4.13, §5.4.6): identity and small-order bvk are allowed.
        },
    }

    const r_bytes: [32]u8 = signature[0..32].*;
    const sig_r_affine = AffinePoint.from_bytes(r_bytes) catch {
        return error.InvalidSignatureEncoding;
    };
    assert(sig_r_affine.is_on_curve());
    assert(std.mem.eql(u8, &sig_r_affine.to_bytes(), &r_bytes));

    const s_bytes: [32]u8 = signature[32..64].*;
    const sig_s = Fr.from_bytes(s_bytes) catch return error.InvalidSignatureScalar;

    const challenge = hash_to_scalar(r_bytes, key, message);
    const base = base_point(kind);

    // Cofactor verification (§5.4.6): [8](-[S]P_G + R + [c]vk) == O_J.
    const s_base = base.mul(sig_s);
    const c_vk = vk.mul(challenge);
    const residual = sig_r_affine.to_extended().add(c_vk).sub(s_base);
    if (!residual.is_small_order()) return error.InvalidSignature;
}

/// Computes RedJubjub challenge scalar H*(R || vk || message) mod r_J (§5.4.6).
pub fn hash_to_scalar(r_bytes: [32]u8, key_bytes: [32]u8, message: []const u8) Fr {
    var hasher = Blake2b512.init(.{
        .key = null,
        .salt = null,
        .context = redjubjub_personalization,
        .expected_out_bits = 512,
    });
    hasher.update(&r_bytes);
    hasher.update(&key_bytes);
    hasher.update(message);

    var digest: [64]u8 = undefined;
    hasher.final(&digest);
    const scalar = Fr.from_bytes_wide(digest);
    assert(Fr.is_canonical_limbs(scalar.limbs));
    assert(scalar.to_u256() < fr_modulus);
    return scalar;
}

/// Returns the fixed RedJubjub prime-order base point for `kind`.
pub fn base_point(kind: Kind) Point {
    const point = switch (kind) {
        .spend => spend_auth_base(),
        .binding => binding_base(),
    };
    assert(point.is_on_curve());
    assert(!point.is_identity());
    return point;
}

/// Returns the Sapling spend authorization generator FindGroupHash_J("Zcash_G_", "").
pub fn spend_auth_base() Point {
    const point = spend_auth_base_affine.to_extended();
    assert(point.is_on_curve());
    assert(!point.is_identity());
    return point;
}

/// Returns the Sapling binding signature generator FindGroupHash_J("Zcash_cv", "r").
pub fn binding_base() Point {
    const point = binding_base_affine.to_extended();
    assert(point.is_on_curve());
    assert(!point.is_identity());
    return point;
}

/// Evaluates GroupHash_J^{URS}(domain, message) into the prime-order subgroup (§5.4.9.5).
///
/// Returns `null` if `message.len > group_hash_message_max_bytes`, if the BLAKE2s-256
/// digest does not decode to a Jubjub point, or if cofactor clearing yields the identity.
pub fn group_hash(domain: [8]u8, message: []const u8) ?Point {
    if (message.len > group_hash_message_max_bytes) return null;
    const maybe_point = group_hash_parts(domain, message, &.{});
    if (maybe_point) |point| {
        assert(point.is_on_curve());
        assert(!point.is_identity());
    }
    return maybe_point;
}

/// Evaluates FindGroupHash_J(domain, message) by scanning single-byte suffixes 0..255 (§5.4.9.5).
///
/// Returns `null` if `message.len > group_hash_message_max_bytes` or no suffix succeeds.
pub fn find_group_hash(domain: [8]u8, message: []const u8) ?Point {
    if (message.len > group_hash_message_max_bytes) return null;

    var counter: u32 = 0;
    while (counter < 256) : (counter += 1) {
        const suffix = [1]u8{@as(u8, @intCast(counter))};
        if (group_hash_parts(domain, message, &suffix)) |point| {
            assert(point.is_on_curve());
            assert(!point.is_identity());
            return point;
        }
    }
    return null;
}

fn group_hash_parts(domain: [8]u8, message: []const u8, suffix: []const u8) ?Point {
    assert(message.len <= group_hash_message_max_bytes);
    assert(suffix.len <= 1);

    var hasher = Blake2s256.init(.{
        .key = null,
        .salt = null,
        .context = domain,
        .expected_out_bits = 256,
    });
    hasher.update(&group_hash_urs);
    hasher.update(message);
    hasher.update(suffix);

    var digest: [32]u8 = undefined;
    hasher.final(&digest);

    const decoded = AffinePoint.from_bytes(digest) catch return null;
    const cleared = decoded.to_extended().mul_by_cofactor();
    if (cleared.is_identity()) return null;

    assert(cleared.is_on_curve());
    assert(!cleared.is_small_order());
    return cleared;
}

/// Generates a fixed-width 256-bit Montgomery prime field type for odd primes < 2^255.
fn PrimeField(comptime modulus_val: u256, comptime enable_sqrt: bool) type {
    comptime {
        assert(modulus_val > 3);
        assert((modulus_val & 1) == 1);
        assert(modulus_val < (@as(u256, 1) << 255));
    }

    const p_limbs = u256_to_limbs(modulus_val);
    const r_val: u256 = @intCast((@as(u512, 1) << 256) % modulus_val);
    const r2_val: u256 = @intCast((@as(u512, r_val) * @as(u512, r_val)) % modulus_val);
    const r3_val: u256 = @intCast((@as(u512, r2_val) * @as(u512, r_val)) % modulus_val);
    const r_limbs = u256_to_limbs(r_val);
    const r2_limbs = u256_to_limbs(r2_val);
    const r3_limbs = u256_to_limbs(r3_val);
    const mont_inv = comptime_mont_inv(p_limbs[0]);

    comptime {
        assert(mont_inv *% p_limbs[0] == std.math.maxInt(u64));
        assert(r_val < modulus_val);
        assert(r2_val < modulus_val);
        assert(r3_val < modulus_val);
    }

    return struct {
        /// Limbs in little-endian Montgomery form: value * 2^256 mod modulus.
        limbs: [4]u64,

        const Self = @This();

        pub const modulus: u256 = modulus_val;
        pub const zero: Self = .{ .limbs = .{ 0, 0, 0, 0 } };
        pub const one: Self = .{ .limbs = r_limbs };

        // Tonelli-Shanks parameters when enabled (for Fq, q - 1 = 2^32 * t).
        const two_adicity: u32 = @ctz(modulus_val - 1);
        const odd_trace: u256 = (modulus_val - 1) >> @as(u8, @intCast(two_adicity));
        const trace_minus_one_half: u256 = (odd_trace - 1) >> 1;
        const sqrt_root_of_unity: Self = if (enable_sqrt) blk: {
            @setEvalBranchQuota(500_000);
            // 7 is a quadratic non-residue in F_q_J; 7^t has exact order 2^32.
            const root = Self.from_u64(7).pow_u256(odd_trace);
            assert(root.pow_two(two_adicity - 1).eql(Self.one.neg()));
            assert(root.pow_two(two_adicity).eql(Self.one));
            break :blk root;
        } else Self.one;

        /// Returns true iff `limbs` represents a canonical integer strictly less than `modulus`.
        pub fn is_canonical_limbs(limbs: [4]u64) bool {
            assert(p_limbs[3] < (@as(u64, 1) << 63));
            const sub_res = sub_limbs(limbs, p_limbs);
            assert((sub_res.borrow == 1) == (limbs_to_u256(limbs) < modulus_val));
            return sub_res.borrow == 1;
        }

        /// Constructs a field element from a 64-bit unsigned integer.
        pub fn from_u64(value: u64) Self {
            const out = mont_mul_unreduced(.{ value, 0, 0, 0 }, r2_limbs);
            assert(is_canonical_limbs(out));
            assert((value == 0) == (out[0] == 0 and out[1] == 0 and out[2] == 0 and out[3] == 0));
            return .{ .limbs = out };
        }

        /// Constructs a field element from a canonical 256-bit integer (< modulus).
        pub fn from_u256(value: u256) FieldError!Self {
            if (value >= modulus_val) return error.NonCanonical;
            const raw = u256_to_limbs(value);
            assert(is_canonical_limbs(raw));
            const out = mont_mul_unreduced(raw, r2_limbs);
            assert(is_canonical_limbs(out));
            return .{ .limbs = out };
        }

        /// Deserializes a canonical 32-byte little-endian field element (< modulus).
        pub fn from_bytes(bytes: [32]u8) FieldError!Self {
            const raw = bytes_to_limbs(bytes);
            if (!is_canonical_limbs(raw)) return error.NonCanonical;
            const out = mont_mul_unreduced(raw, r2_limbs);
            assert(is_canonical_limbs(out));
            const elem = Self{ .limbs = out };
            assert(std.mem.eql(u8, &elem.to_bytes(), &bytes));
            return elem;
        }

        /// Reduces a 64-byte little-endian unsigned integer modulo `modulus`.
        pub fn from_bytes_wide(bytes: [64]u8) Self {
            const lo_raw = bytes_to_limbs(bytes[0..32].*);
            const hi_raw = bytes_to_limbs(bytes[32..64].*);
            // (lo + hi * R) * R = (lo * R^2 * R^-1) + (hi * R^3 * R^-1) mod modulus.
            const lo = Self{ .limbs = mont_mul_unreduced(lo_raw, r2_limbs) };
            const hi = Self{ .limbs = mont_mul_unreduced(hi_raw, r3_limbs) };
            const out = lo.add(hi);
            assert(is_canonical_limbs(out.limbs));
            assert(is_canonical_limbs(lo.limbs));
            return out;
        }

        /// Serializes this field element to canonical 32-byte little-endian form.
        pub fn to_bytes(self: Self) [32]u8 {
            assert(is_canonical_limbs(self.limbs));
            const raw = mont_mul_unreduced(self.limbs, .{ 1, 0, 0, 0 });
            assert(is_canonical_limbs(raw));
            return limbs_to_bytes(raw);
        }

        /// Converts this field element to its canonical `u256` integer (< modulus).
        pub fn to_u256(self: Self) u256 {
            assert(is_canonical_limbs(self.limbs));
            const raw = mont_mul_unreduced(self.limbs, .{ 1, 0, 0, 0 });
            const val = limbs_to_u256(raw);
            assert(val < modulus_val);
            return val;
        }

        /// Returns true iff this element equals zero.
        pub fn is_zero(self: Self) bool {
            assert(is_canonical_limbs(self.limbs));
            const acc = self.limbs[0] | self.limbs[1] | self.limbs[2] | self.limbs[3];
            assert((acc == 0) == self.eql(Self.zero));
            return acc == 0;
        }

        /// Returns true iff the canonical integer value in [0, modulus - 1] is odd.
        pub fn is_odd(self: Self) bool {
            assert(is_canonical_limbs(self.limbs));
            const raw = mont_mul_unreduced(self.limbs, .{ 1, 0, 0, 0 });
            assert(is_canonical_limbs(raw));
            return (raw[0] & 1) == 1;
        }

        /// Constant-time equality comparison of canonical Montgomery representations.
        pub fn eql(self: Self, other: Self) bool {
            assert(is_canonical_limbs(self.limbs));
            assert(is_canonical_limbs(other.limbs));
            const diff =
                (self.limbs[0] ^ other.limbs[0]) |
                (self.limbs[1] ^ other.limbs[1]) |
                (self.limbs[2] ^ other.limbs[2]) |
                (self.limbs[3] ^ other.limbs[3]);
            return diff == 0;
        }

        /// Field addition (self + other) mod modulus.
        pub fn add(self: Self, other: Self) Self {
            assert(is_canonical_limbs(self.limbs));
            assert(is_canonical_limbs(other.limbs));
            // Since modulus < 2^255, self + other < 2^256 and never carries out of limb 3.
            const sum = add_limbs(self.limbs, other.limbs);
            assert(sum.carry == 0);
            const out = reduce_once(sum.limbs);
            assert(is_canonical_limbs(out));
            return .{ .limbs = out };
        }

        /// Field doubling (2 * self) mod modulus.
        pub fn double(self: Self) Self {
            assert(is_canonical_limbs(self.limbs));
            const out = self.add(self);
            assert(is_canonical_limbs(out.limbs));
            return out;
        }

        /// Field subtraction (self - other) mod modulus.
        pub fn sub(self: Self, other: Self) Self {
            assert(is_canonical_limbs(self.limbs));
            assert(is_canonical_limbs(other.limbs));
            const diff = sub_limbs(self.limbs, other.limbs);
            const mask: u64 = 0 -% @as(u64, diff.borrow);
            const masked_p = [4]u64{
                p_limbs[0] & mask,
                p_limbs[1] & mask,
                p_limbs[2] & mask,
                p_limbs[3] & mask,
            };
            const out = add_limbs(diff.limbs, masked_p);
            assert(is_canonical_limbs(out.limbs));
            return .{ .limbs = out.limbs };
        }

        /// Field negation (-self) mod modulus.
        pub fn neg(self: Self) Self {
            assert(is_canonical_limbs(self.limbs));
            const out = Self.zero.sub(self);
            assert(is_canonical_limbs(out.limbs));
            return out;
        }

        /// Field multiplication (self * other) mod modulus via CIOS Montgomery product.
        pub fn mul(self: Self, other: Self) Self {
            assert(is_canonical_limbs(self.limbs));
            assert(is_canonical_limbs(other.limbs));
            const out = mont_mul_unreduced(self.limbs, other.limbs);
            assert(is_canonical_limbs(out));
            return .{ .limbs = out };
        }

        /// Field squaring (self * self) mod modulus.
        pub fn square(self: Self) Self {
            assert(is_canonical_limbs(self.limbs));
            const out = mont_mul_unreduced(self.limbs, self.limbs);
            assert(is_canonical_limbs(out));
            return .{ .limbs = out };
        }

        /// Computes self^exp mod modulus with a bounded 256-bit square-and-multiply loop.
        pub fn pow_u256(self: Self, exp: u256) Self {
            assert(is_canonical_limbs(self.limbs));
            var result = Self.one;
            var bit_idx: u32 = 256;
            while (bit_idx > 0) {
                bit_idx -= 1;
                result = result.square();
                const shift: u8 = @intCast(bit_idx);
                if (((exp >> shift) & 1) == 1) {
                    result = result.mul(self);
                }
            }
            assert(is_canonical_limbs(result.limbs));
            return result;
        }

        /// Computes self^(2^count) mod modulus by repeated squaring.
        fn pow_two(self: Self, count: u32) Self {
            assert(is_canonical_limbs(self.limbs));
            assert(count <= 256);
            var acc = self;
            var step: u32 = 0;
            while (step < count) : (step += 1) {
                acc = acc.square();
            }
            assert(is_canonical_limbs(acc.limbs));
            return acc;
        }

        /// Computes the multiplicative inverse via Fermat's Little Theorem, or null for zero.
        pub fn invert(self: Self) ?Self {
            assert(is_canonical_limbs(self.limbs));
            if (self.is_zero()) return null;
            const inv = self.pow_u256(modulus_val - 2);
            assert(inv.mul(self).eql(Self.one));
            return inv;
        }

        /// Computes a square root in F_q using bounded Tonelli-Shanks, or null if non-square.
        pub fn sqrt(self: Self) ?Self {
            comptime assert(enable_sqrt);
            assert(is_canonical_limbs(self.limbs));
            if (self.is_zero()) return Self.zero;

            // w = self^((t - 1) / 2), x_val = self^((t + 1) / 2), b = self^t.
            const w = self.pow_u256(trace_minus_one_half);
            var x_val = w.mul(self);
            var b = x_val.mul(w);
            var c = sqrt_root_of_unity;
            var v: u32 = two_adicity;

            var step: u32 = 0;
            while (step <= two_adicity) : (step += 1) {
                if (b.eql(Self.one)) {
                    assert(x_val.square().eql(self));
                    return x_val;
                }
                const k = find_sq_order(b, v);
                if (k == v) return null;

                assert(k >= 1);
                assert(k < v);
                const t_pow = c.pow_two(v - k - 1);
                c = t_pow.square();
                x_val = x_val.mul(t_pow);
                b = b.mul(c);
                v = k;
            }
            return null;
        }

        fn find_sq_order(b: Self, limit: u32) u32 {
            assert(is_canonical_limbs(b.limbs));
            assert(limit <= two_adicity);
            var k: u32 = 1;
            var b2k = b.square();
            while (k < limit and !b2k.eql(Self.one)) : (k += 1) {
                b2k = b2k.square();
            }
            return k;
        }

        /// CIOS Montgomery multiplication: a * b * R^-1 mod modulus.
        /// Accepts any 256-bit `a` and canonical `b < modulus` (valid because modulus < 2^255).
        fn mont_mul_unreduced(a: [4]u64, b: [4]u64) [4]u64 {
            assert(is_canonical_limbs(b));
            var t = [5]u64{ 0, 0, 0, 0, 0 };

            var i: u32 = 0;
            while (i < 4) : (i += 1) {
                assert(t[4] == 0);
                // Multiply-accumulate t += a[i] * b.
                var carry: u64 = 0;
                var j: u32 = 0;
                while (j < 4) : (j += 1) {
                    const wide =
                        @as(u128, t[j]) +
                        @as(u128, a[i]) * @as(u128, b[j]) +
                        @as(u128, carry);
                    t[j] = @truncate(wide);
                    carry = @truncate(wide >> 64);
                }
                t[4] = carry;

                // Montgomery reduction step: add m * p and shift right by 64 bits.
                const m: u64 = t[0] *% mont_inv;
                const low = @as(u128, t[0]) + @as(u128, m) * @as(u128, p_limbs[0]);
                assert(@as(u64, @truncate(low)) == 0);
                carry = @truncate(low >> 64);

                j = 1;
                while (j < 4) : (j += 1) {
                    const wide =
                        @as(u128, t[j]) +
                        @as(u128, m) * @as(u128, p_limbs[j]) +
                        @as(u128, carry);
                    t[j - 1] = @truncate(wide);
                    carry = @truncate(wide >> 64);
                }
                const hi = @addWithOverflow(t[4], carry);
                assert(hi[1] == 0);
                t[3] = hi[0];
                t[4] = 0;
            }

            const out = reduce_once(t[0..4].*);
            assert(is_canonical_limbs(out));
            return out;
        }

        fn reduce_once(limbs: [4]u64) [4]u64 {
            assert(limbs_to_u256(limbs) < modulus_val * 2);
            const sub_res = sub_limbs(limbs, p_limbs);
            const mask: u64 = 0 -% @as(u64, sub_res.borrow);
            const out = [4]u64{
                (limbs[0] & mask) | (sub_res.limbs[0] & ~mask),
                (limbs[1] & mask) | (sub_res.limbs[1] & ~mask),
                (limbs[2] & mask) | (sub_res.limbs[2] & ~mask),
                (limbs[3] & mask) | (sub_res.limbs[3] & ~mask),
            };
            assert(is_canonical_limbs(out));
            return out;
        }
    };
}

/// Affine point (u, v) on the complete twisted Edwards Jubjub curve:
/// -u^2 + v^2 = 1 + d * u^2 * v^2 over F_q.
pub const AffinePoint = struct {
    u: Fq,
    v: Fq,

    pub const identity: AffinePoint = .{
        .u = Fq.zero,
        .v = Fq.one,
    };

    /// Constructs a validated affine point from coordinates (u, v).
    pub fn from_coords(u: Fq, v: Fq) PointError!AffinePoint {
        const candidate = AffinePoint{ .u = u, .v = v };
        if (!candidate.is_on_curve()) return error.InvalidPoint;
        assert(Fq.is_canonical_limbs(candidate.u.limbs));
        assert(Fq.is_canonical_limbs(candidate.v.limbs));
        return candidate;
    }

    /// Decodes a canonical 32-byte ZIP 216 compressed Jubjub point (§5.4.9.3, ZIP 216).
    pub fn from_bytes(bytes: [32]u8) PointError!AffinePoint {
        const sign_bit: u1 = @truncate(bytes[31] >> 7);
        var v_bytes = bytes;
        v_bytes[31] &= 0x7f;

        const v = Fq.from_bytes(v_bytes) catch return error.NonCanonicalEncoding;
        const v_sq = v.square();
        // u^2 = (v^2 - 1) / (1 + d * v^2).
        const denom = Fq.one.add(edwards_d.mul(v_sq));
        // Since -1/d is a non-square in F_q_J, denom is never zero for any v in F_q_J.
        const denom_inv = denom.invert() orelse unreachable;
        const u_sq = v_sq.sub(Fq.one).mul(denom_inv);
        const u_root = u_sq.sqrt() orelse return error.InvalidPoint;

        // ZIP 216: reject non-canonical sign bit 1 when u == 0 (for (0, 1) and (0, -1)).
        if (u_root.is_zero()) {
            if (sign_bit == 1) return error.NonCanonicalEncoding;
            const out = AffinePoint{ .u = Fq.zero, .v = v };
            assert(out.is_on_curve());
            assert(std.mem.eql(u8, &out.to_bytes(), &bytes));
            return out;
        }

        const root_sign: u1 = @intFromBool(u_root.is_odd());
        const u = if (root_sign == sign_bit) u_root else u_root.neg();
        assert(@as(u1, @intFromBool(u.is_odd())) == sign_bit);
        const out = AffinePoint{ .u = u, .v = v };
        assert(out.is_on_curve());
        assert(std.mem.eql(u8, &out.to_bytes(), &bytes));
        return out;
    }

    /// Encodes this point to canonical 32-byte little-endian compressed Edwards form.
    pub fn to_bytes(self: AffinePoint) [32]u8 {
        assert(self.is_on_curve());
        var out = self.v.to_bytes();
        assert((out[31] & 0x80) == 0);
        if (self.u.is_odd()) {
            out[31] |= 0x80;
        }
        return out;
    }

    /// Extracts the canonical 32-byte little-endian u-coordinate (Extract_J, §5.4.9.4).
    pub fn extract_u(self: AffinePoint) [32]u8 {
        assert(self.is_on_curve());
        const out = self.u.to_bytes();
        assert((out[31] & 0x80) == 0);
        return out;
    }

    /// Returns true iff (u, v) satisfies -u^2 + v^2 == 1 + d * u^2 * v^2.
    pub fn is_on_curve(self: AffinePoint) bool {
        assert(Fq.is_canonical_limbs(self.u.limbs));
        assert(Fq.is_canonical_limbs(self.v.limbs));
        const u_sq = self.u.square();
        const v_sq = self.v.square();
        const lhs = v_sq.sub(u_sq);
        const rhs = Fq.one.add(edwards_d.mul(u_sq).mul(v_sq));
        return lhs.eql(rhs);
    }

    /// Returns true iff this point equals the identity (0, 1).
    pub fn is_identity(self: AffinePoint) bool {
        assert(self.is_on_curve());
        // On Jubjub, u == 0 implies v == +1 or v == -1.
        assert(!self.u.is_zero() or self.v.eql(Fq.one) or self.v.eql(Fq.one.neg()));
        return self.u.is_zero() and self.v.eql(Fq.one);
    }

    /// Returns true iff this point is in the 8-torsion subgroup ([8]P == O_J).
    pub fn is_small_order(self: AffinePoint) bool {
        assert(self.is_on_curve());
        return self.to_extended().is_small_order();
    }

    /// Returns true iff this point lies in the prime-order subgroup J^(r) ([r]P == O_J).
    pub fn is_torsion_free(self: AffinePoint) bool {
        assert(self.is_on_curve());
        return self.to_extended().is_torsion_free();
    }

    /// Returns true iff this point has exact prime order r_J (in J^(r)*).
    pub fn is_prime_order(self: AffinePoint) bool {
        assert(self.is_on_curve());
        return self.to_extended().is_prime_order();
    }

    /// Returns true iff two affine points have equal coordinates.
    pub fn eql(self: AffinePoint, other: AffinePoint) bool {
        assert(self.is_on_curve());
        assert(other.is_on_curve());
        return self.u.eql(other.u) and self.v.eql(other.v);
    }

    /// Negates (u, v) to (-u, v).
    pub fn neg(self: AffinePoint) AffinePoint {
        assert(self.is_on_curve());
        const out = AffinePoint{ .u = self.u.neg(), .v = self.v };
        assert(out.is_on_curve());
        return out;
    }

    /// Lifts this affine point into extended coordinates (u, v, 1, u, v).
    pub fn to_extended(self: AffinePoint) Point {
        assert(self.is_on_curve());
        const out = Point{
            .u = self.u,
            .v = self.v,
            .z = Fq.one,
            .t1 = self.u,
            .t2 = self.v,
        };
        assert(out.t_invariant());
        return out;
    }
};

/// Extended twisted Edwards point (u, v, z, t1, t2) representing affine (u/z, v/z),
/// with invariants z != 0 and z * t1 * t2 == u * v.
pub const Point = struct {
    u: Fq,
    v: Fq,
    z: Fq,
    t1: Fq,
    t2: Fq,

    pub const identity: Point = .{
        .u = Fq.zero,
        .v = Fq.one,
        .z = Fq.one,
        .t1 = Fq.zero,
        .t2 = Fq.zero,
    };

    /// Lifts an affine point into extended coordinates.
    pub fn from_affine(affine: AffinePoint) Point {
        assert(affine.is_on_curve());
        const out = affine.to_extended();
        assert(out.t_invariant());
        return out;
    }

    /// Decodes a canonical 32-byte ZIP 216 compressed Jubjub point.
    pub fn from_bytes(bytes: [32]u8) PointError!Point {
        const affine = try AffinePoint.from_bytes(bytes);
        const out = affine.to_extended();
        assert(out.is_on_curve());
        assert(out.t_invariant());
        return out;
    }

    /// Decodes a canonical Jubjub point and rejects small-order points ([8]P == O_J).
    pub fn from_bytes_not_small_order(bytes: [32]u8) PointError!Point {
        const point = try Point.from_bytes(bytes);
        if (point.is_small_order()) return error.SmallOrderPoint;
        assert(point.is_on_curve());
        assert(!point.is_identity());
        return point;
    }

    /// Decodes a canonical Jubjub point and requires membership in J^(r) ([r]P == O_J).
    pub fn from_bytes_subgroup(bytes: [32]u8) PointError!Point {
        const point = try Point.from_bytes(bytes);
        if (!point.is_torsion_free()) return error.NotInSubgroup;
        assert(point.is_on_curve());
        assert(point.t_invariant());
        return point;
    }

    /// Normalizes this extended point to affine coordinates (u/z, v/z).
    pub fn to_affine(self: Point) AffinePoint {
        assert(!self.z.is_zero());
        assert(self.t_invariant());
        const z_inv = self.z.invert() orelse unreachable;
        const out = AffinePoint{
            .u = self.u.mul(z_inv),
            .v = self.v.mul(z_inv),
        };
        assert(out.is_on_curve());
        return out;
    }

    /// Encodes this point to canonical 32-byte little-endian compressed form.
    pub fn to_bytes(self: Point) [32]u8 {
        assert(!self.z.is_zero());
        assert(self.t_invariant());
        return self.to_affine().to_bytes();
    }

    /// Extracts the canonical 32-byte little-endian u-coordinate (Extract_J, §5.4.9.4).
    pub fn extract_u(self: Point) [32]u8 {
        assert(!self.z.is_zero());
        assert(self.t_invariant());
        return self.to_affine().extract_u();
    }

    /// Returns true iff this point satisfies the extended coordinate invariant z*t1*t2 == u*v.
    fn t_invariant(self: Point) bool {
        assert(Fq.is_canonical_limbs(self.u.limbs));
        assert(Fq.is_canonical_limbs(self.v.limbs));
        if (self.z.is_zero()) return false;
        return self.z.mul(self.t1.mul(self.t2)).eql(self.u.mul(self.v));
    }

    /// Returns true iff this projective point lies on (-u^2 + v^2)z^2 == z^4 + d*u^2*v^2.
    pub fn is_on_curve(self: Point) bool {
        assert(Fq.is_canonical_limbs(self.z.limbs));
        assert(Fq.is_canonical_limbs(self.t1.limbs));
        if (self.z.is_zero()) return false;
        if (!self.t_invariant()) return false;
        const u_sq = self.u.square();
        const v_sq = self.v.square();
        const z_sq = self.z.square();
        const lhs = v_sq.sub(u_sq).mul(z_sq);
        const rhs = z_sq.square().add(edwards_d.mul(u_sq).mul(v_sq));
        return lhs.eql(rhs);
    }

    /// Returns true iff this point represents the identity (0, 1).
    pub fn is_identity(self: Point) bool {
        assert(!self.z.is_zero());
        assert(self.t_invariant());
        return self.u.is_zero() and self.v.eql(self.z);
    }

    /// Returns true iff two extended points represent the same affine curve point.
    pub fn eql(self: Point, other: Point) bool {
        assert(!self.z.is_zero());
        assert(!other.z.is_zero());
        const u_eq = self.u.mul(other.z).eql(other.u.mul(self.z));
        const v_eq = self.v.mul(other.z).eql(other.v.mul(self.z));
        return u_eq and v_eq;
    }

    /// Negates (u, v, z, t1, t2) to (-u, v, z, -t1, t2).
    pub fn neg(self: Point) Point {
        assert(!self.z.is_zero());
        assert(self.t_invariant());
        const out = Point{
            .u = self.u.neg(),
            .v = self.v,
            .z = self.z,
            .t1 = self.t1.neg(),
            .t2 = self.t2,
        };
        assert(out.t_invariant());
        return out;
    }

    /// Complete point doubling (dbl-2008-bbjlp for a = -1).
    pub fn double(self: Point) Point {
        assert(!self.z.is_zero());
        assert(self.t_invariant());

        const uu = self.u.square();
        const vv = self.v.square();
        const zz2 = self.z.square().double();
        const uv2 = self.u.add(self.v).square();
        const vv_plus_uu = vv.add(uu);
        const vv_minus_uu = vv.sub(uu);
        const t1_out = uv2.sub(vv_plus_uu);
        const v_denom = zz2.sub(vv_minus_uu);

        const out = Point{
            .u = t1_out.mul(v_denom),
            .v = vv_plus_uu.mul(vv_minus_uu),
            .z = vv_minus_uu.mul(v_denom),
            .t1 = t1_out,
            .t2 = vv_plus_uu,
        };
        assert(!out.z.is_zero());
        assert(out.t_invariant());
        return out;
    }

    /// Complete unified point addition (add-2008-hwcd-3 for a = -1).
    pub fn add(self: Point, other: Point) Point {
        assert(!self.z.is_zero());
        assert(!other.z.is_zero());
        assert(self.t_invariant());
        assert(other.t_invariant());

        const a = self.v.sub(self.u).mul(other.v.sub(other.u));
        const b = self.v.add(self.u).mul(other.v.add(other.u));
        const t_self = self.t1.mul(self.t2);
        const t_other = other.t1.mul(other.t2);
        const c = edwards_d2.mul(t_self).mul(t_other);
        const d = self.z.mul(other.z).double();

        const e = b.sub(a);
        const f = d.sub(c);
        const g = d.add(c);
        const h = b.add(a);

        const out = Point{
            .u = e.mul(f),
            .v = g.mul(h),
            .z = f.mul(g),
            .t1 = e,
            .t2 = h,
        };
        assert(!out.z.is_zero());
        assert(out.t_invariant());
        return out;
    }

    /// Complete point subtraction self - other.
    pub fn sub(self: Point, other: Point) Point {
        assert(self.t_invariant());
        assert(other.t_invariant());
        return self.add(other.neg());
    }

    /// Multiplies this point by the Jubjub cofactor h_J = 8 (three doublings).
    pub fn mul_by_cofactor(self: Point) Point {
        assert(self.is_on_curve());
        const out = self.double().double().double();
        assert(out.is_on_curve());
        return out;
    }

    /// Returns true iff this point is of small order ([8]P == O_J).
    pub fn is_small_order(self: Point) bool {
        assert(self.is_on_curve());
        // The 2-torsion points are (0, 1) and (0, -1), both characterized by u == 0.
        // Thus [8]P == O_J iff ([4]P).u == 0.
        const quad = self.double().double();
        const small = quad.u.is_zero();
        assert(small == quad.double().is_identity());
        return small;
    }

    /// Returns true iff this point is torsion-free ([r_J]P == O_J, i.e. in J^(r)).
    pub fn is_torsion_free(self: Point) bool {
        assert(self.is_on_curve());
        const out = self.mul_u256(fr_modulus);
        assert(out.is_on_curve());
        return out.is_identity();
    }

    /// Returns true iff this point has exact order r_J (torsion-free and not identity).
    pub fn is_prime_order(self: Point) bool {
        assert(self.is_on_curve());
        if (self.is_identity()) return false;
        const torsion_free = self.is_torsion_free();
        if (torsion_free) assert(!self.is_small_order());
        return torsion_free;
    }

    /// Computes [scalar]self for a canonical Jubjub scalar in F_r (bounded 252-bit loop).
    pub fn mul(self: Point, scalar: Fr) Point {
        assert(self.is_on_curve());
        const val = scalar.to_u256();
        assert(val < fr_modulus);
        assert((val >> 252) == 0);

        var acc = Point.identity;
        var bit_idx: u32 = 252;
        while (bit_idx > 0) {
            bit_idx -= 1;
            acc = acc.double();
            const shift: u8 = @intCast(bit_idx);
            if (((val >> shift) & 1) == 1) {
                acc = acc.add(self);
            }
        }
        assert(acc.is_on_curve());
        return acc;
    }

    /// Computes [scalar]self for a 64-bit unsigned integer (bounded 64-bit loop).
    pub fn mul_u64(self: Point, scalar: u64) Point {
        assert(self.is_on_curve());
        var acc = Point.identity;
        var bit_idx: u32 = 64;
        while (bit_idx > 0) {
            bit_idx -= 1;
            acc = acc.double();
            const shift: u6 = @intCast(bit_idx);
            if (((scalar >> shift) & 1) == 1) {
                acc = acc.add(self);
            }
        }
        assert(acc.is_on_curve());
        return acc;
    }

    /// Computes [scalar]self for an arbitrary 256-bit little-endian integer.
    pub fn mul_bits(self: Point, scalar_le: [32]u8) Point {
        assert(self.is_on_curve());
        const val = limbs_to_u256(bytes_to_limbs(scalar_le));
        const out = self.mul_u256(val);
        assert(out.is_on_curve());
        return out;
    }

    fn mul_u256(self: Point, scalar: u256) Point {
        assert(self.is_on_curve());
        var acc = Point.identity;
        var bit_idx: u32 = 256;
        while (bit_idx > 0) {
            bit_idx -= 1;
            acc = acc.double();
            const shift: u8 = @intCast(bit_idx);
            if (((scalar >> shift) & 1) == 1) {
                acc = acc.add(self);
            }
        }
        assert(acc.is_on_curve());
        return acc;
    }
};

// -----------------------------------------------------------------------------
// Low-level 256-bit limb helpers (explicitly sized, fixed bounds).
// -----------------------------------------------------------------------------

const AddLimbsResult = struct {
    limbs: [4]u64,
    carry: u1,
};

const SubLimbsResult = struct {
    limbs: [4]u64,
    borrow: u1,
};

fn add_limbs(a: [4]u64, b: [4]u64) AddLimbsResult {
    var out: [4]u64 = undefined;
    var carry: u1 = 0;
    var i: u32 = 0;
    while (i < 4) : (i += 1) {
        const s1 = @addWithOverflow(a[i], b[i]);
        const s2 = @addWithOverflow(s1[0], @as(u64, carry));
        out[i] = s2[0];
        carry = s1[1] | s2[1];
    }
    assert(out[0] == a[0] +% b[0]);
    assert((carry == 0) == (limbs_to_u256(out) >= limbs_to_u256(a)));
    return .{ .limbs = out, .carry = carry };
}

fn sub_limbs(a: [4]u64, b: [4]u64) SubLimbsResult {
    var out: [4]u64 = undefined;
    var borrow: u1 = 0;
    var i: u32 = 0;
    while (i < 4) : (i += 1) {
        const d1 = @subWithOverflow(a[i], b[i]);
        const d2 = @subWithOverflow(d1[0], @as(u64, borrow));
        out[i] = d2[0];
        borrow = d1[1] | d2[1];
    }
    assert(out[0] == a[0] -% b[0]);
    assert((borrow == 1) == (limbs_to_u256(a) < limbs_to_u256(b)));
    return .{ .limbs = out, .borrow = borrow };
}

fn u256_to_limbs(value: u256) [4]u64 {
    const out = [4]u64{
        @truncate(value),
        @truncate(value >> 64),
        @truncate(value >> 128),
        @truncate(value >> 192),
    };
    assert(out[0] == @as(u64, @truncate(value)));
    assert(limbs_to_u256(out) == value);
    return out;
}

fn limbs_to_u256(limbs: [4]u64) u256 {
    const out: u256 =
        @as(u256, limbs[0]) |
        (@as(u256, limbs[1]) << 64) |
        (@as(u256, limbs[2]) << 128) |
        (@as(u256, limbs[3]) << 192);
    assert(@as(u64, @truncate(out)) == limbs[0]);
    assert(@as(u64, @truncate(out >> 192)) == limbs[3]);
    return out;
}

fn bytes_to_limbs(bytes: [32]u8) [4]u64 {
    const out = [4]u64{
        std.mem.readInt(u64, bytes[0..8], .little),
        std.mem.readInt(u64, bytes[8..16], .little),
        std.mem.readInt(u64, bytes[16..24], .little),
        std.mem.readInt(u64, bytes[24..32], .little),
    };
    assert((out[0] & 0xff) == bytes[0]);
    assert(@as(u8, @truncate(out[3] >> 56)) == bytes[31]);
    return out;
}

fn limbs_to_bytes(limbs: [4]u64) [32]u8 {
    var out: [32]u8 = undefined;
    std.mem.writeInt(u64, out[0..8], limbs[0], .little);
    std.mem.writeInt(u64, out[8..16], limbs[1], .little);
    std.mem.writeInt(u64, out[16..24], limbs[2], .little);
    std.mem.writeInt(u64, out[24..32], limbs[3], .little);
    assert(out[0] == @as(u8, @truncate(limbs[0])));
    assert(out[31] == @as(u8, @truncate(limbs[3] >> 56)));
    return out;
}

/// Computes -p0^-1 mod 2^64 via Newton's method (exact for any odd u64).
fn comptime_mont_inv(comptime p0: u64) u64 {
    comptime assert((p0 & 1) == 1);
    var inv: u64 = 1;
    var step: u32 = 0;
    while (step < 6) : (step += 1) {
        inv *%= 2 -% p0 *% inv;
    }
    const neg_inv: u64 = 0 -% inv;
    assert(p0 *% inv == 1);
    assert(p0 *% neg_inv == std.math.maxInt(u64));
    return neg_inv;
}

// -----------------------------------------------------------------------------
// Unit, Known-Answer, Malformed-Input, and Deterministic Property Tests
// -----------------------------------------------------------------------------

fn test_hex_to_bytes(comptime n: u32, comptime hex: *const [n * 2]u8) [n]u8 {
    @setEvalBranchQuota(10_000);
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

fn test_fq_from_limbs(limbs: [4]u64) Fq {
    return Fq.from_u256(limbs_to_u256(limbs)) catch unreachable;
}

fn test_affine_from_limbs(u_limbs: [4]u64, v_limbs: [4]u64) AffinePoint {
    return AffinePoint.from_coords(
        test_fq_from_limbs(u_limbs),
        test_fq_from_limbs(v_limbs),
    ) catch unreachable;
}

fn test_u256_be_bytes_le(val: u256) [32]u8 {
    return limbs_to_bytes(u256_to_limbs(val));
}

fn test_wide_mod(bytes: [64]u8, modulus: u256) u256 {
    const lo = limbs_to_u256(bytes_to_limbs(bytes[0..32].*));
    const hi = limbs_to_u256(bytes_to_limbs(bytes[32..64].*));
    const full: u512 = @as(u512, lo) | (@as(u512, hi) << 256);
    return @intCast(full % modulus);
}

fn test_random_fq(rng: std.Random) Fq {
    var buf: [64]u8 = undefined;
    rng.bytes(&buf);
    return Fq.from_bytes_wide(buf);
}

fn test_random_fr(rng: std.Random) Fr {
    var buf: [64]u8 = undefined;
    rng.bytes(&buf);
    return Fr.from_bytes_wide(buf);
}

fn test_random_curve_point(rng: std.Random) Point {
    var bytes: [32]u8 = undefined;
    var tries: u32 = 0;
    while (tries < 256) : (tries += 1) {
        rng.bytes(&bytes);
        if (Point.from_bytes(bytes)) |point| {
            return point;
        } else |_| {}
    }
    unreachable;
}

/// Test-only Schnorr equation constructor for algebraic property checks (never public).
fn test_make_equation_sig(
    kind: Kind,
    sk: Fr,
    nonce: Fr,
    vk_torsion: Point,
    r_torsion: Point,
    message: []const u8,
) struct { key: [32]u8, sig: [64]u8 } {
    assert(vk_torsion.is_small_order());
    assert(r_torsion.is_small_order());
    const base = base_point(kind);
    const vk_bytes = base.mul(sk).add(vk_torsion).to_bytes();
    const r_bytes = base.mul(nonce).add(r_torsion).to_bytes();
    const c = hash_to_scalar(r_bytes, vk_bytes, message);
    const s_bytes = nonce.add(c.mul(sk)).to_bytes();
    var sig: [64]u8 = undefined;
    @memcpy(sig[0..32], &r_bytes);
    @memcpy(sig[32..64], &s_bytes);
    return .{ .key = vk_bytes, .sig = sig };
}

/// Test-only Sapling PedersenHash built strictly on public Fq/Fr/Point/find_group_hash API.
fn test_pedersen_hash(bits: []const u8) !Point {
    assert(bits.len > 0);
    assert(bits.len <= 63 * 3 * 6);
    var result = Point.identity;
    var seg: u32 = 0;
    var pos: u32 = 0;
    while (pos < bits.len) : (seg += 1) {
        var acc = Fr.zero;
        var cur = Fr.one;
        var chunk: u32 = 0;
        while (chunk < 63 and pos < bits.len) : (chunk += 1) {
            const b0 = bits[pos] == '1';
            pos += 1;
            const b1 = if (pos < bits.len) blk: {
                const bit = bits[pos] == '1';
                pos += 1;
                break :blk bit;
            } else false;
            const b2 = if (pos < bits.len) blk: {
                const bit = bits[pos] == '1';
                pos += 1;
                break :blk bit;
            } else false;

            var term = cur;
            if (b0) term = term.add(cur);
            cur = cur.double();
            if (b1) term = term.add(cur);
            if (b2) term = term.neg();
            acc = acc.add(term);
            if (chunk + 1 < 63) {
                cur = cur.double().double().double();
            }
        }
        var seg_le: [4]u8 = undefined;
        std.mem.writeInt(u32, &seg_le, seg, .little);
        const gen = find_group_hash("Zcash_PH".*, &seg_le) orelse {
            return error.TestUnexpectedResult;
        };
        result = result.add(gen.mul(acc));
    }
    return result;
}

const TestVectors = struct {
    // Published FULL_GENERATOR and EIGHT_TORSION from zcash/jubjub crate.
    const full_gen_u = [4]u64{
        0xe4b3_d35d_f1a7_adfe,
        0xcaf5_5d1b_29bf_81af,
        0x8b0f_03dd_d60a_8187,
        0x62ed_cbb8_bf37_87c8,
    };
    const full_gen_v = [4]u64{ 0xb, 0x0, 0x0, 0x0 };

    const eight_torsion = [8]struct { u: [4]u64, v: [4]u64 }{
        .{
            .u = .{
                0xd92e_6a79_2720_0d43, 0x7aa4_1ac4_3dae_8582,
                0xeaaa_e086_a166_18d1, 0x71d4_df38_ba9e_7973,
            },
            .v = .{
                0xff0d_2068_eff4_96dd, 0x9106_ee90_f384_a4a1,
                0x16a1_3035_ad4d_7266, 0x4958_bdb2_1966_982e,
            },
        },
        .{
            .u = .{
                0xfffe_ffff_0000_0001, 0x67ba_a400_89fb_5bfe,
                0xa5e8_0b39_939e_d334, 0x73ed_a753_299d_7d47,
            },
            .v = .{ 0, 0, 0, 0 },
        },
        .{
            .u = .{
                0xd92e_6a79_2720_0d43, 0x7aa4_1ac4_3dae_8582,
                0xeaaa_e086_a166_18d1, 0x71d4_df38_ba9e_7973,
            },
            .v = .{
                0x00f2_df96_100b_6924, 0xc2b6_b572_0c79_b75d,
                0x1c98_a7d2_5c54_659e, 0x2a94_e9a1_1036_e51a,
            },
        },
        .{
            .u = .{ 0, 0, 0, 0 },
            .v = .{
                0xffff_ffff_0000_0000, 0x53bd_a402_fffe_5bfe,
                0x3339_d808_09a1_d805, 0x73ed_a753_299d_7d48,
            },
        },
        .{
            .u = .{
                0x26d1_9585_d8df_f2be, 0xd919_893e_c24f_d67c,
                0x488e_f781_683b_bf33, 0x0218_c81a_6eff_03d4,
            },
            .v = .{
                0x00f2_df96_100b_6924, 0xc2b6_b572_0c79_b75d,
                0x1c98_a7d2_5c54_659e, 0x2a94_e9a1_1036_e51a,
            },
        },
        .{
            .u = .{
                0x0001_0000_0000_0000, 0xec03_0002_7603_0000,
                0x8d51_ccce_7603_04d0, 0x0,
            },
            .v = .{ 0, 0, 0, 0 },
        },
        .{
            .u = .{
                0x26d1_9585_d8df_f2be, 0xd919_893e_c24f_d67c,
                0x488e_f781_683b_bf33, 0x0218_c81a_6eff_03d4,
            },
            .v = .{
                0xff0d_2068_eff4_96dd, 0x9106_ee90_f384_a4a1,
                0x16a1_3035_ad4d_7266, 0x4958_bdb2_1966_982e,
            },
        },
        .{
            .u = .{ 0, 0, 0, 0 },
            .v = .{ 1, 0, 0, 0 },
        },
    };

    // Published 16 consecutive encodings of k * [8]FULL_GENERATOR from zcash/jubjub crate.
    const serialized_multiples = [16][32]u8{
        .{
            203, 85,  12, 213, 56, 234, 12,  193, 19, 132, 128, 64,  142, 110, 170, 185,
            179, 108, 97, 63,  13, 211, 247, 120, 79, 219, 110, 234, 131, 123, 19,  215,
        },
        .{
            113, 154, 240, 230, 224, 198, 208, 170, 104, 15,  59, 126, 151, 222, 233, 195,
            203, 195, 167, 129, 89,  121, 240, 142, 51,  166, 64, 250, 184, 202, 154, 177,
        },
        .{
            197, 41, 93, 209, 203, 55,  164, 174, 88,  0,   90,  199, 1,   156, 149, 141,
            240, 29, 14, 82,  86,  225, 126, 129, 186, 157, 148, 162, 219, 51,  156, 199,
        },
        .{
            182, 117, 250, 241, 81,  196, 199, 227, 151, 74,  243, 17,  221, 97, 200, 139,
            192, 83,  231, 35,  214, 14,  95,  69,  130, 201, 4,   116, 177, 19, 179, 0,
        },
        .{
            118, 41,  29, 200, 60, 189, 119, 252, 78,  40,  230, 18, 208, 221, 38,  214,
            176, 250, 4,  10,  77, 101, 26,  216, 193, 198, 226, 84, 25,  177, 230, 185,
        },
        .{
            226, 189, 227, 208, 112, 117, 136, 98,  72,  38,  211, 167, 254, 82, 174, 113,
            112, 166, 138, 171, 166, 113, 52,  251, 129, 197, 138, 45,  195, 7,  61,  140,
        },
        .{
            38, 198, 156, 196, 146, 225, 55,  163, 138, 178, 157, 128, 115, 135, 204, 215,
            0,  33,  171, 20,  60,  32,  142, 209, 33,  233, 125, 146, 207, 12,  16,  24,
        },
        .{
            17, 187, 231, 83, 165, 36, 232, 184, 140, 205, 195, 252, 166, 85, 59,  86,
            3,  226, 211, 67, 179, 29, 238, 181, 102, 142, 58,  63,  57,  89, 174, 138,
        },
        .{
            210, 159, 80, 16,  181, 39,  221, 204, 224, 144, 145, 79,  54,  231, 8,   140,
            142, 216, 93, 190, 183, 116, 174, 63,  33,  242, 177, 118, 148, 40,  241, 203,
        },
        .{
            0,  143, 107, 102, 149, 187, 27, 124, 18,  10,  98,  28, 113, 123, 121, 185,
            29, 152, 14,  130, 149, 28,  87, 35,  135, 135, 153, 54, 112, 53,  54,  68,
        },
        .{
            178, 131, 85, 160, 214, 51,  208, 157, 196, 152, 247, 93, 202, 56,  81, 239,
            155, 122, 59, 188, 237, 253, 11,  169, 208, 236, 12,  4,  163, 211, 88, 97,
        },
        .{
            246, 194, 231, 195, 159, 101, 180, 133, 80,  21, 185, 220, 195, 115, 144, 12,
            90,  150, 44,  117, 8,   156, 168, 248, 206, 41, 60,  82,  67,  75,  57,  67,
        },
        .{
            212, 205, 171, 153, 113, 16,  194, 241, 224, 43,  177, 110, 190, 248, 22, 201,
            208, 166, 2,   83,  134, 130, 85,  129, 166, 136, 185, 191, 163, 38,  54, 10,
        },
        .{
            8,   60, 190, 39, 153, 222, 119, 23,  142, 237, 12,  110, 146, 9,   19,  219,
            143, 64, 161, 99, 199, 77,  39,  148, 70,  213, 246, 227, 150, 178, 237, 178,
        },
        .{
            11,  114, 217, 160, 101, 37, 100, 220, 56, 114, 42,  31, 138, 33,  84,  157,
            214, 167, 73,  233, 115, 81, 124, 134, 15, 31,  181, 60, 184, 130, 175, 159,
        },
        .{
            141, 238, 235, 202, 241, 32, 210, 10, 127, 230, 54,  31, 146, 80,  247, 9,
            107, 124, 0,   26,  203, 16, 237, 34, 214, 147, 133, 15, 29,  236, 37,  88,
        },
    };

    // Published ZIP 216 non-canonical encodings for (0, 1) and (0, -1) with sign bit 1.
    const zip216_non_canonical = [2][32]u8{
        .{
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
        },
        .{
            0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
            0xfe, 0x5b, 0xfe, 0xff, 0x02, 0xa4, 0xbd, 0x53,
            0x05, 0xd8, 0xa1, 0x09, 0x08, 0xd8, 0x39, 0x33,
            0x48, 0x7d, 0x9d, 0x29, 0x53, 0xa7, 0xed, 0xf3,
        },
    };

    // Published zcash-test-vectors sapling/redjubjub.py vectors 0..4.
    const RedJubjubVector = struct {
        sk: [32]u8,
        vk: [32]u8,
        alpha: [32]u8,
        rsk: [32]u8,
        rvk: [32]u8,
        msg_byte: u8,
        sig: [64]u8,
        rsig: [64]u8,
    };

    const redjubjub_vectors = [5]RedJubjubVector{
        .{
            .sk = test_hex_to_bytes(
                32,
                "18e28dea5c11817aeeb21a19981d28368ec438afc25a8db94ebe08d7a0288e09",
            ),
            .vk = test_hex_to_bytes(
                32,
                "9b0153b03d320fe23e2834d5d61dbb1f519b3f41f8f946152bf0c3f247d11807",
            ),
            .alpha = test_hex_to_bytes(
                32,
                "ffd1a1273252b187f4ed326dfc98853e2917c2b36379b175da63b9ef6dda6c08",
            ),
            .rsk = test_hex_to_bytes(
                32,
                "6087383b30559b31609085b9009645ceb6a0c6612599d72880728e61244e7d03",
            ),
            .rvk = test_hex_to_bytes(
                32,
                "c1babcb6eae2b994ee6d65c10b9dad5940dc735b07504daed1e46b0709b45136",
            ),
            .msg_byte = 0x00,
            .sig = test_hex_to_bytes(
                64,
                "dca3bb2cb8f048ccab10aed77546c1dbb10cc4fb15ab02acaef944ddab8b6722" ++
                    "545fda4c62046d69d98f922f4e8c210bc47b4fdde0a1947179804c1ace569005",
            ),
            .rsig = test_hex_to_bytes(
                64,
                "70c284504e90f0008e8ed2208f4969727a415ec3102c299e398b6c16572bd964" ++
                    "3ee1011766681e406ee6bee3d03ee8f27176e32fbabdded20b0d1786a4ee1801",
            ),
        },
        .{
            .sk = test_hex_to_bytes(
                32,
                "059654f961273dafda3b2677b35c18af6b11adfb9ee90b48935e557c8d5d9c04",
            ),
            .vk = test_hex_to_bytes(
                32,
                "faf6c3b737e8e611aafea52f03bb2786e18353ebe0d3139e3c54498780c8c199",
            ),
            .alpha = test_hex_to_bytes(
                32,
                "c30b96208da800e10af02542ce694b7ed76a28299f85998e5d610812681bf003",
            ),
            .rsk = test_hex_to_bytes(
                32,
                "c8a1ea19efcf3d90e52b4cb981c6632d437cd5243e6fa5d6f0bf5d8ef5788c08",
            ),
            .rvk = test_hex_to_bytes(
                32,
                "d524dce7734069758a91f007a869505dfc4aba1720594d4d74f007700e62ee00",
            ),
            .msg_byte = 0x01,
            .sig = test_hex_to_bytes(
                64,
                "b5a1f32d3d50fc738b5c3b4e9960729ce4316ba7721a12686604feba6bd74845" ++
                    "0070cb922406fdfc5d60dea9be3a526a16cfeb877779fb782d5d41395b455f04",
            ),
            .rsig = test_hex_to_bytes(
                64,
                "5a5a20d200efddd498dfae2a9ef8cf01281a8919018a824cc7a4983b9a0d4a06" ++
                    "ff172079e013d42a2a3a88a6520c86fce3b98e1efaa325832a6a5658d8dd7c0a",
            ),
        },
        .{
            .sk = test_hex_to_bytes(
                32,
                "ade7abb551c79d0f0e42ef7f1206b87712a84a61dea3f37b42496d7efd12520c",
            ),
            .vk = test_hex_to_bytes(
                32,
                "369ea751762f839d25701a5eeb551ec4f06c1290b3b9c3a724402dec02739221",
            ),
            .alpha = test_hex_to_bytes(
                32,
                "81922529a63ee743fc4fbbac45c4988316bc9b6e428b01a8d31fc1c2a6ca6205",
            ),
            .rsk = test_hex_to_bytes(
                32,
                "774dda0799f7ed828781e25fc4a9e8542829b2ce1ff48d1d6db9fadbb9283703",
            ),
            .rvk = test_hex_to_bytes(
                32,
                "0d92ad6d46edacd023d4d2ef703a6ca0a792cfc4b7da11c2353bc845a27a974d",
            ),
            .msg_byte = 0x02,
            .sig = test_hex_to_bytes(
                64,
                "1f3e8a94310c2071a70f9df5e79aa9e8485deccb178bdff9805fcbe6f7d551ee" ++
                    "e3c3542ca75c9d8d4adc54d72c3dbe28626d20785bb7f588c1a582b893dbb601",
            ),
            .rsig = test_hex_to_bytes(
                64,
                "d136214c5d528ea3d4cb7b631a6bb036064973a108b733a5e3a452ab52a659e5" ++
                    "67cb55d2644e74b6e8426f2a7dd2a04d2dda4935cc3820b77a9c1ab619863c05",
            ),
        },
        .{
            .sk = test_hex_to_bytes(
                32,
                "c9d2ae1f6d32a675d09eb0823f467fa921b3284acb35fabdfc994de549b8590d",
            ),
            .vk = test_hex_to_bytes(
                32,
                "2d2f316e5c369ae4dd2c825f3d86460058407184603b212cf3459f36c8697fd8",
            ),
            .alpha = test_hex_to_bytes(
                32,
                "ebbc89031107c44f47889ed4d4375a4114cf8a75dd33b962f2d759d3f4c6df06",
            ),
            .rsk = test_hex_to_bytes(
                32,
                "fd62414c1f2bd3f49416878a805d714435477fbea72e4c1a46c2735354cabb05",
            ),
            .rvk = test_hex_to_bytes(
                32,
                "f0430e953be60bf438dbdcc2303f0e32a6f7ce2fbedfb13ac518f75a3fd10eb5",
            ),
            .msg_byte = 0x03,
            .sig = test_hex_to_bytes(
                64,
                "12c78ddd20d30a61f8930c6fe0850fd112bb7be88b1238ea33d6bef881c102d1" ++
                    "04aa36544a78471c9e2842e6fd42558346cff43127032666eb116f442a28480c",
            ),
            .rsig = test_hex_to_bytes(
                64,
                "01baaa26274c149acf12e1ccf5507d56790482f067e5c92b3219ad6bf91118cc" ++
                    "3fce8d2a23198a3b290a7bf68c2ac07b5d9062b9f868662bb2524912d4856e0c",
            ),
        },
        .{
            .sk = test_hex_to_bytes(
                32,
                "33bcd2864541b8bb7fdc77a19d970f924eaeecf4103c38c8d2b0668142f27d09",
            ),
            .vk = test_hex_to_bytes(
                32,
                "741794e62cf9320c58bac594a2b90e340a6d8a68056f6ed5c7868c5ff3e4d616",
            ),
            .alpha = test_hex_to_bytes(
                32,
                "7ce725a5fef61bd4a1e9c77328e8210eb7292d954c64e99e8bedd07ab3ab0e0d",
            ),
            .rsk = test_hex_to_bytes(
                32,
                "f8760155e5293dbf9eb57748325fc9f9049de5885c65ba60b5ee03970be90e08",
            ),
            .rvk = test_hex_to_bytes(
                32,
                "6662ba09950accd2cea3c7a81290cd5978a62b5ac5bbc48d9f5819cdc9646f0a",
            ),
            .msg_byte = 0x04,
            .sig = test_hex_to_bytes(
                64,
                "774ac4673f09f3ac5789b286b5eecbedb257234e8cdfd93f02890978a6bba611" ++
                    "69ed48f9e1c9fd1319bd330d2cf5b491010d69b043f4648bff554162c6a6dc09",
            ),
            .rsig = test_hex_to_bytes(
                64,
                "7c6c498de001786109b303a4c5dcb7fd075750a0b9df5e1e2a8e7547b7ed70cc" ++
                    "0b56a5bfa9657843efd89c66a84f41d2b1b50751196b1e8c0c4498600696a404",
            ),
        },
    };

    // Real Zcash Mainnet NU5 block 1,687,106 (src/testdata/mainnet/main-1687106.bin) tx[1..3].
    const MainnetTxVector = struct {
        sighash: [32]u8,
        rk: [32]u8,
        spend_sig: [64]u8,
        cv_spend: [32]u8,
        cv_out: [32]u8,
        vbal: u64,
        binding_sig: [64]u8,
    };

    const mainnet_block_1687106 = [3]MainnetTxVector{
        .{
            .sighash = test_hex_to_bytes(
                32,
                "59ed5b8ce479fdb6a58f8fa864f6f222f10c2c2cea354a8a15efd6f78ebd6aca",
            ),
            .rk = test_hex_to_bytes(
                32,
                "7eced1a714d6e8a649160b15ec659fc001e17ec405224389505926a0b4785a34",
            ),
            .spend_sig = test_hex_to_bytes(
                64,
                "30ec5be5f7cf2b7926e86a7d4e8a613caf063119e9be48064f64356a8a36a1ca" ++
                    "6a1577b0120c536a68f70f56a32935e8868418eedc046fcf8581ed3c182e2c04",
            ),
            .cv_spend = test_hex_to_bytes(
                32,
                "a05c5685b75252c400119ebc80878f8003e900b6a6ca9febdcd74d97a129e58f",
            ),
            .cv_out = test_hex_to_bytes(
                32,
                "814cc194f3fc5eed11f6b11a3b5eee6675273537413c17a9da5411b832177e91",
            ),
            .vbal = 1000,
            .binding_sig = test_hex_to_bytes(
                64,
                "0e3b78749696f50aea162c0e52df94f6eb7b616a46131f9300dd00c251ee9b8a" ++
                    "dbf98f540c32f5c19a3c929453db7c5117eeb2fda9291cdd5314b2d6ae9f8800",
            ),
        },
        .{
            .sighash = test_hex_to_bytes(
                32,
                "6855a095ac7fe6830a10ae0f2a86202463e4e678f4cfa0617be557053923cfa4",
            ),
            .rk = test_hex_to_bytes(
                32,
                "9eab06db43d6348f0f48900a391bddea17f3e7664e7c532c6a6600ea21e34032",
            ),
            .spend_sig = test_hex_to_bytes(
                64,
                "0a3cd0dacd002152ff966a270b0b8833c1ecbc4fb8d5b8c295c020bab5abe594" ++
                    "b1ba263ba86984bab5841fa96016c01938cef0cdf87b329fd51d8b31f753090a",
            ),
            .cv_spend = test_hex_to_bytes(
                32,
                "1e547c4fb447fa288beea9f9380e98699b1e5762ae9a7dde092eb2db67df01ea",
            ),
            .cv_out = test_hex_to_bytes(
                32,
                "9531dcbebccfd818c7c4273f38f09a9b25cbb6b0b56781c0d9bd7044cdad2f4f",
            ),
            .vbal = 1000,
            .binding_sig = test_hex_to_bytes(
                64,
                "5bfb9792175ce3c82fd07890d90a3db0c591cfb11517f45133e173a2a181a3da" ++
                    "851799e7d1523512938940f9e9e608c09fcca7c959ea96bbc1478b53b326730e",
            ),
        },
        .{
            .sighash = test_hex_to_bytes(
                32,
                "e3f7389931195e4c574b270a6427364f268cc19f41664363f5f6984c58431c82",
            ),
            .rk = test_hex_to_bytes(
                32,
                "32f9afd9611ff0a7578b961f7c6015c14617e444c546f5e099164e7d78361710",
            ),
            .spend_sig = test_hex_to_bytes(
                64,
                "02679a593a1f4704d9ba3b7e019ce720877ac7b53cb01a63f17f35f2eca3cacf" ++
                    "79115465a9a71439aba805927fde2c8dbd2c43d142ad4582b3b7d8fd6eafa50d",
            ),
            .cv_spend = test_hex_to_bytes(
                32,
                "cf21ab54b733d4b33992b08c667cc5bf54e90d71d67e60d966d4b28d82935961",
            ),
            .cv_out = test_hex_to_bytes(
                32,
                "e2036e93fb22c0f06089e3ea6874a95444026e22f5216913f9d3dc708b50ff2c",
            ),
            .vbal = 1000,
            .binding_sig = test_hex_to_bytes(
                64,
                "a45c2b3eaf0acc305557051c868bed170298d196b9c436a261e5d550ec18ea4f" ++
                    "0aa87e9b526924c1f2f3d200edd65d4544a549285f94916981f2aede2adbca0b",
            ),
        },
    };
};

test "Jubjub curve completeness non-residue properties" {
    // Completeness of twisted Edwards a = -1 requires -1 square and d, -d, -1/d non-square.
    const neg_one = Fq.one.neg();
    const sqrt_neg_one = neg_one.sqrt() orelse return error.TestUnexpectedResult;
    try std.testing.expect(sqrt_neg_one.square().eql(neg_one));

    try std.testing.expect(edwards_d.sqrt() == null);
    try std.testing.expect(edwards_d.neg().sqrt() == null);
    const neg_d_inv = edwards_d.neg().invert() orelse return error.TestUnexpectedResult;
    try std.testing.expect(neg_d_inv.sqrt() == null);

    // No Jubjub point has u = 1: v^2 = 2 / (1 - d) is a non-square (Protocol Spec §5.4.9.3).
    const one_minus_d_inv = Fq.one.sub(edwards_d).invert() orelse return error.TestUnexpectedResult;
    try std.testing.expect(Fq.from_u64(2).mul(one_minus_d_inv).sqrt() == null);
}

test "published Jubjub full generator and eight-torsion subgroup" {
    const full_gen = test_affine_from_limbs(TestVectors.full_gen_u, TestVectors.full_gen_v);
    try std.testing.expect(full_gen.is_on_curve());
    try std.testing.expect(!full_gen.is_small_order());
    try std.testing.expect(!full_gen.is_torsion_free());
    try std.testing.expect(full_gen.to_extended().mul_by_cofactor().is_prime_order());

    // Smallest canonical v generating full curve order 8 * r_J matches FULL_GENERATOR.
    var trial = [_]u8{0} ** 32;
    var found: ?AffinePoint = null;
    var v_byte: u32 = 0;
    while (v_byte < 256) : (v_byte += 1) {
        trial[0] = @intCast(v_byte);
        if (AffinePoint.from_bytes(trial)) |cand| {
            const t = cand.to_extended().mul_u256(fr_modulus);
            if (!t.double().double().is_identity()) {
                try std.testing.expect(t.mul_by_cofactor().is_identity());
                found = cand;
                break;
            }
        } else |_| {}
    }
    try std.testing.expect(found != null and found.?.eql(full_gen));

    // [r_J]FULL_GENERATOR generates all 8 published EIGHT_TORSION points in exact order.
    const t_gen = full_gen.to_extended().mul_u256(fr_modulus);
    var cur = t_gen;
    for (TestVectors.eight_torsion, 0..) |expected_coords, idx| {
        const expected = test_affine_from_limbs(expected_coords.u, expected_coords.v);
        try std.testing.expect(cur.to_affine().eql(expected));
        try std.testing.expect(expected.is_small_order());
        try std.testing.expect(cur.mul_by_cofactor().is_identity());
        try std.testing.expect(!expected.is_prime_order());
        try std.testing.expectEqual(idx == 7, expected.is_identity());
        try std.testing.expectEqual(idx == 7, expected.is_torsion_free());
        cur = cur.add(t_gen);
    }
}

test "published Jubjub serialization and Fr multiplication vectors" {
    const full_gen = test_affine_from_limbs(TestVectors.full_gen_u, TestVectors.full_gen_v);
    const sub_gen = full_gen.to_extended().mul_by_cofactor();
    var p = sub_gen;
    for (TestVectors.serialized_multiples) |expected_bytes| {
        const encoded = p.to_bytes();
        try std.testing.expectEqualSlices(u8, &expected_bytes, &encoded);
        const decoded = try Point.from_bytes_subgroup(encoded);
        try std.testing.expect(decoded.eql(p));
        p = p.add(sub_gen);
    }

    // Published Fr Montgomery product and scalar-mul associativity vector from zcash/jubjub.
    const a = Fr{ .limbs = .{
        0x21e6_1211_d993_4f2e, 0xa52c_058a_693c_3e07,
        0x9ccb_77bf_b12d_6360, 0x07df_2470_ec94_398e,
    } };
    const b = Fr{ .limbs = .{
        0x0333_6d1c_be19_dbe0, 0x0153_618f_6156_a536,
        0x2604_c9e1_fc3c_6b15, 0x04ae_581c_eb02_8720,
    } };
    const c = Fr{ .limbs = .{
        0xd7ab_f5bb_2468_3f4c, 0x9d77_12cc_274b_7c03,
        0x9732_93db_9683_789f, 0x0b67_7e29_380a_97a7,
    } };
    try std.testing.expect(a.mul(b).eql(c));

    const pt = test_affine_from_limbs(
        .{
            0x81c5_71e5_d883_cfb0, 0x049f_7a68_6f14_7029,
            0xf539_c860_bc3e_a21f, 0x4284_715b_7ccc_8162,
        },
        .{
            0xbf09_6275_684b_b8ca, 0xc7ba_2458_90af_256d,
            0x5911_9f3e_8638_0eb0, 0x3793_de18_2f9f_b1d2,
        },
    ).to_extended().mul_by_cofactor();
    try std.testing.expect(pt.mul(c).eql(pt.mul(a).mul(b)));
    try std.testing.expect(pt.mul_u64(1000).mul_u64(3938).eql(pt.mul_u64(3_938_000)));
}

test "published Sapling group hash generators and defensive length bound" {
    const g_spend = find_group_hash("Zcash_G_".*, "") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, &spend_auth_base_bytes, &g_spend.to_bytes());
    try std.testing.expect(g_spend.eql(spend_auth_base()));
    try std.testing.expect(g_spend.is_prime_order());

    const g_bind = find_group_hash("Zcash_cv".*, "r") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, &binding_base_bytes, &g_bind.to_bytes());
    try std.testing.expect(g_bind.eql(binding_base()));
    try std.testing.expect(g_bind.is_prime_order());

    // Published VALUE_COMMITMENT_VALUE_GENERATOR and PEDERSEN_HASH_GENERATORS[0..1].
    const g_val = find_group_hash("Zcash_cv".*, "v") orelse return error.TestUnexpectedResult;
    const expected_val = test_affine_from_limbs(
        .{
            0x3618_3b2c_b4d7_ef51, 0x9472_c89a_c043_042d,
            0xd861_8ed1_d15f_ef4e, 0x273f_910d_9ecc_1615,
        },
        .{
            0xa77a_81f5_0667_c8d7, 0xbc33_32d0_fa1c_cd18,
            0xd322_94fd_8977_4ad6, 0x466a_7e3a_82f6_7ab1,
        },
    );
    try std.testing.expect(g_val.to_affine().eql(expected_val));

    const ph0 = find_group_hash("Zcash_PH".*, &.{ 0, 0, 0, 0 }) orelse {
        return error.TestUnexpectedResult;
    };
    const expected_ph0 = test_affine_from_limbs(
        .{
            0x194e_4292_6f66_1b51, 0x2f0c_718f_6f0f_badd,
            0xb5ea_25de_7ec0_e378, 0x73c0_16a4_2ded_9578,
        },
        .{
            0x77bf_abd4_3224_3cca, 0xf947_2e8b_c04e_4632,
            0x79c9_166b_837e_dc5e, 0x289e_87a2_d352_1b57,
        },
    );
    try std.testing.expect(ph0.to_affine().eql(expected_ph0));

    // Defensive length bound rejects messages exceeding group_hash_message_max_bytes.
    const empty_ptr: [*]const u8 = @ptrCast(&group_hash_urs);
    const oversized = empty_ptr[0 .. group_hash_message_max_bytes + 1];
    try std.testing.expect(group_hash("Zcash_PH".*, oversized) == null);
    try std.testing.expect(find_group_hash("Zcash_PH".*, oversized) == null);
}

test "published Sapling Pedersen hash vectors using public Jubjub API" {
    // Vectors from zcash-test-vectors sapling_pedersen.py (NoteCommitment & MerkleTree).
    const cases = [_]struct { bits: []const u8, u: u256, v: u256 }{
        .{
            .bits = "111111",
            .u = 0x06b1187c11ca4fb4383b2e0d0dbbde3ad3617338b5029187ec65a5eaed5e4d0b,
            .v = 0x3ce70f536652f0dea496393a1e55c4e08b9d55508e16d11e5db40d4810cbc982,
        },
        .{
            .bits = "1111110",
            .u = 0x2fc3bc454c337f71d4f04f86304262fcbfc9ecd808716b92fc42cbe6827f7f1a,
            .v = 0x46d0d25bf1a654eedc6a9b1e5af398925113959feac31b7a2c036ff9b9ec0638,
        },
        .{
            .bits = "1111111",
            .u = 0x4f8ce0e0a9e674b3ab9606a7d7aefba386e81583d81918127814cde41d209d97,
            .v = 0x312b5ab93b14c9b9af334fe1fe3c50fffb53fbd074fa40ca600febde7c97e346,
        },
        .{
            .bits = "111111100",
            .u = 0x4f8ce0e0a9e674b3ab9606a7d7aefba386e81583d81918127814cde41d209d97,
            .v = 0x312b5ab93b14c9b9af334fe1fe3c50fffb53fbd074fa40ca600febde7c97e346,
        },
        .{
            .bits = "000000",
            .u = 0x62454a957289b3930d10f3def0d512cfe0ef3de06421321221af3558de9d481d,
            .v = 0x0279f0aebfb66e53ff69fba16b6608dbf4319b944432f45c6e69a3dbd1f7b330,
        },
        .{
            .bits = "0000001",
            .u = 0x1f1086b287636a20063c9614db2de66bb7d49242e88060956a5e5845057f6f5d,
            .v = 0x6b1b395421dde74d53341caa9e01f39d7a3138efb9b57fc0381f98f4868df622,
        },
        .{
            // 190-bit NoteCommitment vector spanning 2 segments (generators 0 and 1).
            .bits = "1111111010001101000100010000" ++ "0011000001111100001110001110" ++
                "1100111110010101000010110110" ++ "0111110100010101000011000000" ++
                "0011100101100001100100100100" ++ "0000101101111101111011000110" ++
                "0111100001011111000011",
            .u = 0x601247c7e640992d193dfb51df6ed93446687a7f2bcd0e4a598e6feb1ef20c40,
            .v = 0x371931733b73e7b95c2cad55a6cebd15c83619f697c64283e54e5ef61442a743,
        },
        .{
            .bits = "0" ** 189,
            .u = 0x1116a934f26b57a2c9daa6f25ac9b1a8f9dacddba30f65433ac021bf39a6bfdd,
            .v = 0x407275be7d5a4c48204c8d83f5b211d09a2f285d4f0f87a928d4de9a6338e1d1,
        },
        .{
            .bits = "110" ** 63,
            .u = 0x414f6ba05f6b92da1f9051950769e1083d05615def32b016ae424309828a11f4,
            .v = 0x471d2109656afcb96d0609b371b132b97efcf72c6051064dd19fdc004799bfa9,
        },
    };

    for (cases) |tc| {
        const point = try test_pedersen_hash(tc.bits);
        try std.testing.expect(point.is_prime_order());
        const affine = point.to_affine();
        try std.testing.expectEqual(tc.u, affine.u.to_u256());
        try std.testing.expectEqual(tc.v, affine.v.to_u256());
        try std.testing.expectEqualSlices(u8, &test_u256_be_bytes_le(tc.u), &point.extract_u());
    }
}

test "published Sapling note encryption diversifier and Diffie-Hellman vector" {
    // Vector 0 from zcash-test-vectors sapling_note_encryption.py.
    const ivk = try Fr.from_bytes(test_hex_to_bytes(
        32,
        "b70b7cd0ed03cbdfd7ada9502ee245b13e569d54a5719d2daa0f5f1451479204",
    ));
    const esk = try Fr.from_bytes(test_hex_to_bytes(
        32,
        "81c7b2171ff4415250cac01f5982fd8f49619d61ad78f6830b3c606145962a0e",
    ));
    const default_d = test_hex_to_bytes(11, "f19d9b797e39f337445839");
    const expected_pk_d = test_hex_to_bytes(
        32,
        "db4cd2b0aac4f7eb8ca131f16567c445a9555126d3c29f14e3d776e841ae7415",
    );
    const expected_epk = test_hex_to_bytes(
        32,
        "ded68f05c658fcae5ae218646ff844406f84426784040d0bef2b09cb3848c4dc",
    );
    const expected_secret = test_hex_to_bytes(
        32,
        "67f9613404d9e9271f1674011b039b3d4381a4d70c586c8a1342283fd5fc3ade",
    );

    const g_d = group_hash("Zcash_gd".*, &default_d) orelse return error.TestUnexpectedResult;
    try std.testing.expect(g_d.is_prime_order());
    const pk_d = g_d.mul(ivk);
    const epk = g_d.mul(esk);
    try std.testing.expectEqualSlices(u8, &expected_pk_d, &pk_d.to_bytes());
    try std.testing.expectEqualSlices(u8, &expected_epk, &epk.to_bytes());

    const ss_recv = epk.mul(ivk).mul_by_cofactor();
    const ss_send = pk_d.mul(esk).mul_by_cofactor();
    try std.testing.expect(ss_recv.eql(ss_send));
    try std.testing.expectEqualSlices(u8, &expected_secret, &ss_recv.to_bytes());
}

test "published zcash-test-vectors RedJubjub spend auth and randomization" {
    for (TestVectors.redjubjub_vectors) |tv| {
        const msg = [_]u8{tv.msg_byte} ** 32;
        const sk = try Fr.from_bytes(tv.sk);
        const alpha = try Fr.from_bytes(tv.alpha);
        try std.testing.expectEqualSlices(u8, &tv.rsk, &sk.add(alpha).to_bytes());

        const vk = spend_auth_base().mul(sk);
        try std.testing.expectEqualSlices(u8, &tv.vk, &vk.to_bytes());
        const rvk = vk.add(spend_auth_base().mul(alpha));
        try std.testing.expectEqualSlices(u8, &tv.rvk, &rvk.to_bytes());

        try verify(.spend, tv.vk, tv.sig, &msg);
        try verify(.spend, tv.rvk, tv.rsig, &msg);

        try std.testing.expectError(error.InvalidSignature, verify(.spend, tv.vk, tv.rsig, &msg));
        try std.testing.expectError(error.InvalidSignature, verify(.spend, tv.rvk, tv.sig, &msg));
        try std.testing.expectError(error.InvalidSignature, verify(.binding, tv.vk, tv.sig, &msg));
    }
}

test "mainnet block 1687106 Sapling v5 spend auth and binding signatures" {
    const val_base = find_group_hash("Zcash_cv".*, "v") orelse return error.TestUnexpectedResult;

    for (TestVectors.mainnet_block_1687106) |tc| {
        try verify(.spend, tc.rk, tc.spend_sig, &tc.sighash);
        try std.testing.expectError(
            error.InvalidSignature,
            verify(.binding, tc.rk, tc.spend_sig, &tc.sighash),
        );

        const cv_in = try Point.from_bytes_not_small_order(tc.cv_spend);
        const cv_out = try Point.from_bytes_not_small_order(tc.cv_out);
        const bvk = cv_in.sub(cv_out).sub(val_base.mul_u64(tc.vbal));
        const bvk_bytes = bvk.to_bytes();
        try verify(.binding, bvk_bytes, tc.binding_sig, &tc.sighash);
        try std.testing.expectError(
            error.InvalidSignature,
            verify(.spend, bvk_bytes, tc.binding_sig, &tc.sighash),
        );

        // Single-bit corruption in message and signature S must fail closed.
        var bad_msg = tc.sighash;
        bad_msg[0] ^= 0x01;
        try std.testing.expectError(
            error.InvalidSignature,
            verify(.spend, tc.rk, tc.spend_sig, &bad_msg),
        );
        var bad_sig = tc.binding_sig;
        bad_sig[32] ^= 0x01;
        try std.testing.expectError(
            error.InvalidSignature,
            verify(.binding, bvk_bytes, bad_sig, &tc.sighash),
        );
    }
}

test "field boundary transitions for Fq and Fr" {
    inline for (.{ Fq, Fr }) |Field| {
        const p = Field.modulus;
        const max_valid = try Field.from_u256(p - 1);
        try std.testing.expect(max_valid.add(Field.one).is_zero());
        try std.testing.expect(Field.zero.sub(Field.one).eql(max_valid));
        try std.testing.expect(max_valid.square().eql(Field.one));
        try std.testing.expect(Field.zero.invert() == null);
        try std.testing.expect(Field.one.invert().?.eql(Field.one));
        try std.testing.expect(max_valid.invert().?.eql(max_valid));

        const invalid_vals = [_]u256{
            p,
            p + 1,
            (@as(u256, 1) << 255) - 1,
            @as(u256, 1) << 255,
            std.math.maxInt(u256),
        };
        for (invalid_vals) |bad| {
            try std.testing.expectError(error.NonCanonical, Field.from_u256(bad));
            try std.testing.expectError(
                error.NonCanonical,
                Field.from_bytes(test_u256_be_bytes_le(bad)),
            );
        }

        // Exact 512-bit reduction boundary tests for from_bytes_wide.
        const wide_cases = [_][64]u8{
            [_]u8{0} ** 64,
            test_u256_be_bytes_le(p - 1) ++ [_]u8{0} ** 32,
            test_u256_be_bytes_le(p) ++ [_]u8{0} ** 32,
            test_u256_be_bytes_le(p + 1) ++ [_]u8{0} ** 32,
            [_]u8{0xff} ** 32 ++ [_]u8{0} ** 32,
            [_]u8{0} ** 32 ++ test_u256_be_bytes_le(1),
            test_u256_be_bytes_le(p) ++ test_u256_be_bytes_le(p),
            [_]u8{0xff} ** 64,
        };
        for (wide_cases) |wide| {
            const actual = Field.from_bytes_wide(wide).to_u256();
            try std.testing.expectEqual(test_wide_mod(wide, p), actual);
        }
    }

    // Known answer from zcash/jubjub fr.rs: (2^256 - 1) mod r_J.
    const ff_lo = [_]u8{0xff} ** 32 ++ [_]u8{0} ** 32;
    try std.testing.expectEqual(
        @as(u256, 0x09a6fc6f479155c6932514eeeb8814f4f315d62f66b6e75025f80bb3b99607d8),
        Fr.from_bytes_wide(ff_lo).to_u256(),
    );
}

test "ZIP 216 canonical encoding and malformed point decoding" {
    for (TestVectors.zip216_non_canonical) |bad_enc| {
        try std.testing.expectError(error.NonCanonicalEncoding, AffinePoint.from_bytes(bad_enc));
        try std.testing.expectError(error.NonCanonicalEncoding, Point.from_bytes(bad_enc));

        var canonical = bad_enc;
        canonical[31] &= 0x7f;
        const decoded = try AffinePoint.from_bytes(canonical);
        try std.testing.expect(decoded.u.is_zero());
        try std.testing.expectEqualSlices(u8, &canonical, &decoded.to_bytes());
    }

    // Non-canonical v >= q_J (with sign bit 0 and 1).
    var v_eq_q = test_u256_be_bytes_le(fq_modulus);
    try std.testing.expectError(error.NonCanonicalEncoding, AffinePoint.from_bytes(v_eq_q));
    v_eq_q[31] |= 0x80;
    try std.testing.expectError(error.NonCanonicalEncoding, AffinePoint.from_bytes(v_eq_q));
    try std.testing.expectError(
        error.NonCanonicalEncoding,
        AffinePoint.from_bytes([_]u8{0xff} ** 32),
    );

    // Off-curve coordinates and off-curve compressed v values.
    try std.testing.expectError(error.InvalidPoint, AffinePoint.from_coords(Fq.one, Fq.one));
    var off_curve = [_]u8{0} ** 32;
    off_curve[0] = 2;
    try std.testing.expectError(error.InvalidPoint, AffinePoint.from_bytes(off_curve));

    // Subgroup and small-order constructors enforce exact membership boundaries.
    const full_gen = test_affine_from_limbs(TestVectors.full_gen_u, TestVectors.full_gen_v);
    try std.testing.expectError(
        error.NotInSubgroup,
        Point.from_bytes_subgroup(full_gen.to_bytes()),
    );
    _ = try Point.from_bytes_not_small_order(full_gen.to_bytes());
    _ = try Point.from_bytes_subgroup(AffinePoint.identity.to_bytes());

    for (TestVectors.eight_torsion, 0..) |coords, idx| {
        const bytes = test_affine_from_limbs(coords.u, coords.v).to_bytes();
        try std.testing.expectError(error.SmallOrderPoint, Point.from_bytes_not_small_order(bytes));
        if (idx < 7) {
            try std.testing.expectError(error.NotInSubgroup, Point.from_bytes_subgroup(bytes));
        }
    }
}

test "RedJubjub identity, small-order, and cofactor verification rules" {
    const id_bytes = AffinePoint.identity.to_bytes();
    const zero_sig: [64]u8 = id_bytes ++ [_]u8{0} ** 32;

    // All 8 torsion points: rejected as SpendAuth rk, accepted as Binding bvk when equation holds.
    for (TestVectors.eight_torsion) |coords| {
        const t_bytes = test_affine_from_limbs(coords.u, coords.v).to_bytes();
        try std.testing.expectError(error.SmallOrderKey, verify(.spend, t_bytes, zero_sig, "msg"));
        try verify(.binding, t_bytes, zero_sig, "msg");

        var bad_s_sig = zero_sig;
        bad_s_sig[32] = 1;
        try std.testing.expectError(
            error.InvalidSignature,
            verify(.binding, t_bytes, bad_s_sig, "msg"),
        );
    }

    // BindingSig with identity bvk (bsk = 0) and non-trivial R = [k]B, S = k.
    const k = Fr.from_u64(0x1234_5678_9abc_def0);
    const id_bind = test_make_equation_sig(
        .binding,
        Fr.zero,
        k,
        Point.identity,
        Point.identity,
        "",
    );
    try verify(.binding, id_bind.key, id_bind.sig, "");

    // Cofactor clearing: non-small-order key + 8-torsion and canonical torsion R both verify.
    const t0 = test_affine_from_limbs(
        TestVectors.eight_torsion[0].u,
        TestVectors.eight_torsion[0].v,
    ).to_extended();
    const t3 = test_affine_from_limbs(
        TestVectors.eight_torsion[3].u,
        TestVectors.eight_torsion[3].v,
    ).to_extended();
    const sk = Fr.from_u64(42);
    inline for (.{ Kind.spend, Kind.binding }) |kind| {
        const with_torsion = test_make_equation_sig(kind, sk, k, t0, t3, "cofactor");
        try verify(kind, with_torsion.key, with_torsion.sig, "cofactor");

        // Canonical small-order R (nonce = 0) verifies when S = c * sk mod r.
        const torsion_r = test_make_equation_sig(kind, sk, Fr.zero, Point.identity, t3, "small-R");
        try verify(kind, torsion_r.key, torsion_r.sig, "small-R");
    }
}

test "RedJubjub malformed encoding, scalar, and message length boundaries" {
    const valid_key = spend_auth_base_bytes;
    const valid_sig = test_make_equation_sig(
        .spend,
        Fr.from_u64(7),
        Fr.from_u64(11),
        Point.identity,
        Point.identity,
        "boundary",
    );

    // ZIP 216 non-canonical encodings rejected in both key and signature R.
    for (TestVectors.zip216_non_canonical) |bad_enc| {
        inline for (.{ Kind.spend, Kind.binding }) |kind| {
            try std.testing.expectError(
                error.InvalidKeyEncoding,
                verify(kind, bad_enc, valid_sig.sig, "m"),
            );
            var bad_r_sig = valid_sig.sig;
            @memcpy(bad_r_sig[0..32], &bad_enc);
            try std.testing.expectError(
                error.InvalidSignatureEncoding,
                verify(kind, valid_sig.key, bad_r_sig, "m"),
            );
        }
    }

    // Non-canonical signature scalar S >= r_J rejected; S = r_J - 1 reaches equation check.
    const bad_scalars = [_]u256{
        fr_modulus,
        fr_modulus + 1,
        @as(u256, 1) << 255,
        std.math.maxInt(u256),
    };
    for (bad_scalars) |bad_s| {
        var sig = valid_sig.sig;
        const s_bytes = test_u256_be_bytes_le(bad_s);
        @memcpy(sig[32..64], &s_bytes);
        try std.testing.expectError(
            error.InvalidSignatureScalar,
            verify(.spend, valid_key, sig, "m"),
        );
    }
    var max_s_sig = valid_sig.sig;
    const r_minus_1 = test_u256_be_bytes_le(fr_modulus - 1);
    @memcpy(max_s_sig[32..64], &r_minus_1);
    try std.testing.expectError(error.InvalidSignature, verify(.spend, valid_key, max_s_sig, "m"));

    // Message boundaries spanning empty, single-byte, and BLAKE2b 128-byte block edge.
    var msg_buf: [512]u8 = undefined;
    for (&msg_buf, 0..) |*byte, idx| byte.* = @truncate(idx * 37 +% 13);
    const lengths = [_]u32{ 0, 1, 127, 128, 129, 512 };
    for (lengths) |len| {
        const msg = msg_buf[0..len];
        const tc = test_make_equation_sig(
            .binding,
            Fr.from_u64(99),
            Fr.from_u64(12345),
            Point.identity,
            Point.identity,
            msg,
        );
        try verify(.binding, tc.key, tc.sig, msg);
    }
}

test "seeded property tests for Fq and Fr field axioms" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_4601);
    const rng = prng.random();

    var iter: u32 = 0;
    while (iter < 64) : (iter += 1) {
        inline for (.{ Fq, Fr }) |Field| {
            const a = if (Field == Fq) test_random_fq(rng) else test_random_fr(rng);
            const b = if (Field == Fq) test_random_fq(rng) else test_random_fr(rng);
            const c = if (Field == Fq) test_random_fq(rng) else test_random_fr(rng);

            try std.testing.expect(a.add(b).eql(b.add(a)));
            try std.testing.expect(a.add(b).add(c).eql(a.add(b.add(c))));
            try std.testing.expect(a.mul(b).eql(b.mul(a)));
            try std.testing.expect(a.mul(b).mul(c).eql(a.mul(b.mul(c))));
            try std.testing.expect(a.mul(b.add(c)).eql(a.mul(b).add(a.mul(c))));
            try std.testing.expect(a.add(b).sub(b).eql(a));
            try std.testing.expect(a.add(a.neg()).is_zero());
            try std.testing.expect(a.square().eql(a.mul(a)));
            try std.testing.expect((try Field.from_bytes(a.to_bytes())).eql(a));

            if (!a.is_zero()) {
                try std.testing.expect(a.mul(a.invert().?).eql(Field.one));
            }
            var wide: [64]u8 = undefined;
            rng.bytes(&wide);
            try std.testing.expectEqual(
                test_wide_mod(wide, Field.modulus),
                Field.from_bytes_wide(wide).to_u256(),
            );
        }

        const x = test_random_fq(rng);
        const sq = x.square();
        const root = sq.sqrt() orelse return error.TestUnexpectedResult;
        try std.testing.expect(root.eql(x) or root.eql(x.neg()));
    }
}

test "seeded property tests for Jubjub point group axioms" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_5002);
    const rng = prng.random();

    var iter: u32 = 0;
    while (iter < 24) : (iter += 1) {
        const p = test_random_curve_point(rng);
        const q = test_random_curve_point(rng);
        const r = test_random_curve_point(rng);

        // Full-curve twisted Edwards group axioms (including torsion components).
        try std.testing.expect(p.add(q).eql(q.add(p)));
        try std.testing.expect(p.add(q).add(r).eql(p.add(q.add(r))));
        try std.testing.expect(p.add(Point.identity).eql(p));
        try std.testing.expect(p.add(p.neg()).is_identity());
        try std.testing.expect(p.add(p).eql(p.double()));
        try std.testing.expect(p.sub(q).eql(p.add(q.neg())));
        try std.testing.expect((try Point.from_bytes(p.to_bytes())).eql(p));

        // Cofactor-cleared subgroup scalar multiplication axioms.
        const g = p.mul_by_cofactor();
        try std.testing.expect(g.is_torsion_free());
        const a = test_random_fr(rng);
        const b = test_random_fr(rng);
        try std.testing.expect(g.mul(Fr.zero).is_identity());
        try std.testing.expect(g.mul(Fr.one).eql(g));
        try std.testing.expect(g.mul(a.add(b)).eql(g.mul(a).add(g.mul(b))));
        try std.testing.expect(g.mul(a).mul(b).eql(g.mul(a.mul(b))));
        try std.testing.expect(g.mul_bits(a.to_bytes()).eql(g.mul(a)));

        const small = rng.int(u64);
        try std.testing.expect(g.mul_u64(small).eql(g.mul(Fr.from_u64(small))));
    }
}

test "seeded property tests for RedJubjub soundness and malleability" {
    var prng = std.Random.DefaultPrng.init(0x5a61_6b75_7261_5203);
    const rng = prng.random();

    var msg_buf: [64]u8 = undefined;
    var iter: u32 = 0;
    while (iter < 24) : (iter += 1) {
        const kind: Kind = if ((iter & 1) == 0) .spend else .binding;
        const msg_len: u32 = (iter % 63) + 1;
        rng.bytes(msg_buf[0..msg_len]);
        const msg = msg_buf[0..msg_len];

        var sk = test_random_fr(rng);
        if (kind == .spend and sk.is_zero()) sk = Fr.one;
        const nonce = test_random_fr(rng);
        const t_vk = test_affine_from_limbs(
            TestVectors.eight_torsion[iter % 8].u,
            TestVectors.eight_torsion[iter % 8].v,
        ).to_extended();
        const t_r = test_affine_from_limbs(
            TestVectors.eight_torsion[(iter * 3) % 8].u,
            TestVectors.eight_torsion[(iter * 3) % 8].v,
        ).to_extended();

        const tc = test_make_equation_sig(kind, sk, nonce, t_vk, t_r, msg);
        try verify(kind, tc.key, tc.sig, msg);

        // Flip a bit in message, key, R, or S -> verification must always fail.
        var bad_msg = msg_buf;
        bad_msg[iter % msg_len] ^= @as(u8, 1) << @as(u3, @truncate(iter));
        try std.testing.expectError(
            error.InvalidSignature,
            verify(kind, tc.key, tc.sig, bad_msg[0..msg_len]),
        );

        var bad_key = tc.key;
        bad_key[iter % 32] ^= 0x01;
        if (verify(kind, bad_key, tc.sig, msg)) |_| return error.TestUnexpectedResult else |_| {}

        var bad_r = tc.sig;
        bad_r[iter % 32] ^= 0x01;
        if (verify(kind, tc.key, bad_r, msg)) |_| return error.TestUnexpectedResult else |_| {}

        var bad_s = tc.sig;
        bad_s[32 + (iter % 31)] ^= 0x01;
        try std.testing.expectError(error.InvalidSignature, verify(kind, tc.key, bad_s, msg));

        // Adding r_J to S produces a non-canonical scalar and must fail closed.
        const s_val = (try Fr.from_bytes(tc.sig[32..64].*)).to_u256();
        var malleable = tc.sig;
        const lifted = test_u256_be_bytes_le(s_val + fr_modulus);
        @memcpy(malleable[32..64], &lifted);
        try std.testing.expectError(
            error.InvalidSignatureScalar,
            verify(kind, tc.key, malleable, msg),
        );
    }
}
