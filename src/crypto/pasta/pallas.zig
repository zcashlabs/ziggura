const std = @import("std");
const assert = std.debug.assert;
const blake2 = std.crypto.hash.blake2;

/// RedPallas signature domain selector (Zcash Protocol Spec §5.4.7).
pub const Kind = enum {
    spend,
    binding,
};

/// Explicit fail-closed error set for Pallas field, curve, and RedPallas operations.
pub const Error = error{
    InvalidLength,
    NonCanonicalFieldElement,
    NonCanonicalScalar,
    NonCanonicalPoint,
    PointNotOnCurve,
    IdentityPoint,
    MalformedVerificationKey,
    InvalidSignature,
    MessageTooLong,
    DomainTooLong,
};

/// Explicit safe maximum message length for RedPallas verification (2 MiB).
pub const message_len_max: u32 = 2 * 1024 * 1024;

/// BLAKE2b-512 16-byte personalization for RedPallas H* (§5.4.7).
pub const redpallas_personalization: [16]u8 = "Zcash_RedPallasH".*;

/// Pallas base field prime p = q_P (§5.4.9.6).
pub const fp_modulus: u256 =
    0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001;

/// Pallas scalar field prime q = r_P = q_V (§5.4.9.6).
pub const fq_modulus: u256 =
    0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001;

const scalar_bit_len: u32 = 255;

/// Pallas base field F_p (elements stored in canonical Montgomery form < p).
pub const Fp = PrimeField(.{
    .modulus = fp_modulus,
    .non_canonical_error = error.NonCanonicalFieldElement,
    .two_adicity = 32,
    .multiplicative_generator = 5,
});

/// Pallas scalar field F_q (elements stored in canonical Montgomery form < q).
pub const Fq = PrimeField(.{
    .modulus = fq_modulus,
    .non_canonical_error = error.NonCanonicalScalar,
    .two_adicity = 32,
    .multiplicative_generator = 5,
});

const FieldConfig = struct {
    modulus: u256,
    non_canonical_error: Error,
    two_adicity: u32,
    multiplicative_generator: u64,
};

fn limbs_from_u256(value: u256) [4]u64 {
    const limbs = [4]u64{
        @truncate(value),
        @truncate(value >> 64),
        @truncate(value >> 128),
        @truncate(value >> 192),
    };
    assert(u256_from_limbs(limbs) == value);
    return limbs;
}

fn u256_from_limbs(limbs: [4]u64) u256 {
    const lo: u256 = @as(u256, limbs[0]) | (@as(u256, limbs[1]) << 64);
    const hi: u256 = (@as(u256, limbs[2]) << 128) | (@as(u256, limbs[3]) << 192);
    const result = lo | hi;
    assert(@as(u64, @truncate(result)) == limbs[0]);
    assert(@as(u64, @truncate(result >> 192)) == limbs[3]);
    return result;
}

fn comptime_mont_inv(m0: u64) u64 {
    assert((m0 & 1) == 1);
    var inv: u64 = 1;
    var step: u32 = 0;
    while (step < 6) : (step += 1) {
        inv *%= @as(u64, 2) -% (m0 *% inv);
    }
    assert(inv *% m0 == 1);
    const neg_inv: u64 = 0 -% inv;
    assert(neg_inv *% m0 == std.math.maxInt(u64));
    return neg_inv;
}

fn comptime_mod_pow(base: u256, exp: u256, mod: u256) u256 {
    @setEvalBranchQuota(100_000);
    assert(mod > 1);
    var result: u512 = 1;
    var cur_base: u512 = base % mod;
    var cur_exp: u256 = exp;
    var step: u32 = 0;
    while (step < 256) : (step += 1) {
        if ((cur_exp & 1) == 1) {
            result = (result * cur_base) % mod;
        }
        cur_base = (cur_base * cur_base) % mod;
        cur_exp >>= 1;
    }
    assert(cur_exp == 0);
    assert(result < mod);
    return @intCast(result);
}

fn read_limbs_le(bytes: [32]u8) [4]u64 {
    var limbs: [4]u64 = undefined;
    var i: u32 = 0;
    while (i < 4) : (i += 1) {
        const offset: u32 = i * 8;
        limbs[i] = std.mem.readInt(u64, bytes[offset..][0..8], .little);
    }
    assert(limbs[0] == std.mem.readInt(u64, bytes[0..8], .little));
    assert(limbs[3] == std.mem.readInt(u64, bytes[24..32], .little));
    return limbs;
}

fn write_limbs_le(limbs: [4]u64) [32]u8 {
    var bytes: [32]u8 = undefined;
    var i: u32 = 0;
    while (i < 4) : (i += 1) {
        const offset: u32 = i * 8;
        std.mem.writeInt(u64, bytes[offset..][0..8], limbs[i], .little);
    }
    assert(std.mem.readInt(u64, bytes[0..8], .little) == limbs[0]);
    assert(std.mem.readInt(u64, bytes[24..32], .little) == limbs[3]);
    return bytes;
}

fn limb_bit(limbs: [4]u64, bit_index: u32) u1 {
    assert(bit_index < 256);
    const limb_index: u32 = bit_index >> 6;
    const shift: u6 = @intCast(bit_index & 63);
    assert(limb_index < 4);
    return @truncate(limbs[limb_index] >> shift);
}

fn PrimeField(comptime cfg: FieldConfig) type {
    comptime {
        assert(cfg.modulus > (@as(u256, 1) << 254));
        assert(cfg.modulus < (@as(u256, 1) << 255));
        assert((cfg.modulus & 1) == 1);
        assert(cfg.two_adicity > 0 and cfg.two_adicity <= 64);
        const mask = (@as(u256, 1) << cfg.two_adicity) - 1;
        assert(((cfg.modulus - 1) & mask) == 0);
        assert((((cfg.modulus - 1) >> cfg.two_adicity) & 1) == 1);
    }

    return struct {
        const Self = @This();

        pub const modulus_u256: u256 = cfg.modulus;
        pub const modulus_limbs: [4]u64 = limbs_from_u256(cfg.modulus);
        const modulus_minus_two_limbs: [4]u64 = limbs_from_u256(cfg.modulus - 2);

        const r_u256: u256 = @intCast((@as(u512, 1) << 256) % cfg.modulus);
        const r2_u256: u256 = @intCast((@as(u512, r_u256) * @as(u512, r_u256)) % cfg.modulus);
        const r3_u256: u256 = @intCast((@as(u512, r2_u256) * @as(u512, r_u256)) % cfg.modulus);

        const r_limbs: [4]u64 = limbs_from_u256(r_u256);
        const r2_limbs: [4]u64 = limbs_from_u256(r2_u256);
        const r3_limbs: [4]u64 = limbs_from_u256(r3_u256);
        const mont_inv: u64 = comptime_mont_inv(modulus_limbs[0]);

        const two_adicity: u32 = cfg.two_adicity;
        const t_u256: u256 = (cfg.modulus - 1) >> cfg.two_adicity;
        const t_minus_1_over_2_limbs: [4]u64 = limbs_from_u256((t_u256 - 1) >> 1);
        const generator_elem: Self = from_u256_comptime(cfg.multiplicative_generator);
        const root_of_unity_u256: u256 =
            comptime_mod_pow(cfg.multiplicative_generator, t_u256, cfg.modulus);
        const root_of_unity: Self = from_u256_comptime(root_of_unity_u256);
        const gen_pow_t_plus_1_over_2_u256: u256 =
            comptime_mod_pow(cfg.multiplicative_generator, (t_u256 + 1) >> 1, cfg.modulus);
        const gen_pow_t_plus_1_over_2: Self = from_u256_comptime(gen_pow_t_plus_1_over_2_u256);

        pub const zero: Self = .{ .limbs = .{ 0, 0, 0, 0 } };
        pub const one: Self = .{ .limbs = r_limbs };

        limbs: [4]u64,

        comptime {
            @setEvalBranchQuota(100_000);
            assert(@as(u512, cfg.modulus) * 2 < (@as(u512, 1) << 256));
            assert(comptime_mod_pow(
                cfg.multiplicative_generator,
                (cfg.modulus - 1) >> 1,
                cfg.modulus,
            ) == cfg.modulus - 1);
            assert(comptime_mod_pow(
                root_of_unity_u256,
                @as(u256, 1) << (cfg.two_adicity - 1),
                cfg.modulus,
            ) == cfg.modulus - 1);
            assert(comptime_mod_pow(
                root_of_unity_u256,
                @as(u256, 1) << cfg.two_adicity,
                cfg.modulus,
            ) == 1);
            assert(
                (@as(u512, gen_pow_t_plus_1_over_2_u256) *
                    @as(u512, gen_pow_t_plus_1_over_2_u256)) % cfg.modulus ==
                    (@as(u512, cfg.multiplicative_generator) *
                        @as(u512, root_of_unity_u256)) % cfg.modulus,
            );
        }

        pub fn from_u256_comptime(comptime value: u256) Self {
            assert(value < modulus_u256);
            const mont: u256 = @intCast((@as(u512, value) * @as(u512, r_u256)) % modulus_u256);
            const res = Self{ .limbs = limbs_from_u256(mont) };
            assert(res.is_canonical());
            return res;
        }

        fn is_canonical(self: Self) bool {
            return lt_modulus(self.limbs);
        }

        const math = @import("field_arith.zig").Ops(modulus_limbs, mont_inv);
        const lt_modulus = math.canonical;
        const mont_mul_limbs = math.mul;

        fn sub_limbs_checked(a: [4]u64, b: [4]u64) [4]u64 {
            assert(u256_from_limbs(a) >= u256_from_limbs(b));
            var out: [4]u64 = undefined;
            var borrow: u64 = 0;
            var i: u32 = 0;
            while (i < 4) : (i += 1) {
                const sub1 = @subWithOverflow(a[i], b[i]);
                const sub2 = @subWithOverflow(sub1[0], borrow);
                out[i] = sub2[0];
                borrow = @as(u64, sub1[1]) + @as(u64, sub2[1]);
            }
            assert(borrow == 0);
            return out;
        }

        fn reduce_u256_limbs(raw: [4]u64) [4]u64 {
            // Since modulus > 2^254, any 256-bit integer satisfies raw < 4 * modulus.
            var cur = raw;
            var step: u32 = 0;
            while (step < 3) : (step += 1) {
                if (lt_modulus(cur)) break;
                cur = sub_limbs_checked(cur, modulus_limbs);
            }
            assert(lt_modulus(cur));
            return cur;
        }

        pub fn from_u64(value: u64) Self {
            const raw = [4]u64{ value, 0, 0, 0 };
            assert(lt_modulus(raw));
            const res = Self{ .limbs = mont_mul_limbs(raw, r2_limbs) };
            assert(res.is_canonical());
            return res;
        }

        pub fn from_limbs_checked(limbs: [4]u64) Error!Self {
            if (!lt_modulus(limbs)) {
                return cfg.non_canonical_error;
            }
            const res = Self{ .limbs = mont_mul_limbs(limbs, r2_limbs) };
            assert(res.is_canonical());
            assert(lt_modulus(limbs));
            return res;
        }

        pub fn from_bytes(bytes: [32]u8) Error!Self {
            const limbs = read_limbs_le(bytes);
            const elem = try from_limbs_checked(limbs);
            assert(elem.is_canonical());
            assert((bytes[31] & 0x80) == 0);
            return elem;
        }

        pub fn from_slice(bytes: []const u8) Error!Self {
            if (bytes.len != 32) {
                return error.InvalidLength;
            }
            assert(bytes.len == 32);
            const elem = try from_bytes(bytes[0..32].*);
            assert(elem.is_canonical());
            return elem;
        }

        pub fn from_bytes_wide(bytes: [64]u8) Self {
            const lo_raw = read_limbs_le(bytes[0..32].*);
            const hi_raw = read_limbs_le(bytes[32..64].*);
            const lo = reduce_u256_limbs(lo_raw);
            const hi = reduce_u256_limbs(hi_raw);
            const term_lo = Self{ .limbs = mont_mul_limbs(lo, r2_limbs) };
            const term_hi = Self{ .limbs = mont_mul_limbs(hi, r3_limbs) };
            const result = term_lo.add(term_hi);
            assert(term_lo.is_canonical());
            assert(result.is_canonical());
            return result;
        }

        pub fn to_limbs(self: Self) [4]u64 {
            assert(self.is_canonical());
            const normal = math.from_mont(self.limbs);
            assert(lt_modulus(normal));
            return normal;
        }

        pub fn to_bytes(self: Self) [32]u8 {
            assert(self.is_canonical());
            const bytes = write_limbs_le(self.to_limbs());
            assert((bytes[31] & 0x80) == 0);
            return bytes;
        }

        pub inline fn is_zero(self: Self) bool {
            comptime {
                assert(modulus_limbs[2] == 0);
                assert(modulus_limbs[3] == (@as(u64, 1) << 62));
            }
            return (self.limbs[0] | self.limbs[1] | self.limbs[2] | self.limbs[3]) == 0;
        }

        pub fn is_odd(self: Self) bool {
            assert(self.is_canonical());
            const normal = self.to_limbs();
            assert(lt_modulus(normal));
            return (normal[0] & 1) == 1;
        }

        pub inline fn eql(self: Self, other: Self) bool {
            comptime {
                assert(modulus_limbs[2] == 0);
                assert(modulus_limbs[3] == (@as(u64, 1) << 62));
            }
            return ((self.limbs[0] ^ other.limbs[0]) |
                (self.limbs[1] ^ other.limbs[1]) |
                (self.limbs[2] ^ other.limbs[2]) |
                (self.limbs[3] ^ other.limbs[3])) == 0;
        }

        pub inline fn add(self: Self, other: Self) Self {
            comptime {
                assert(modulus_limbs[2] == 0);
                assert(modulus_limbs[3] == (@as(u64, 1) << 62));
            }
            return .{ .limbs = math.add(self.limbs, other.limbs) };
        }

        pub inline fn sub(self: Self, other: Self) Self {
            comptime {
                assert(modulus_limbs[2] == 0);
                assert(modulus_limbs[3] == (@as(u64, 1) << 62));
            }
            return .{ .limbs = math.sub(self.limbs, other.limbs) };
        }

        pub inline fn neg(self: Self) Self {
            comptime {
                assert(modulus_limbs[2] == 0);
                assert(modulus_limbs[3] == (@as(u64, 1) << 62));
            }
            if (self.is_zero()) {
                return zero;
            }
            return .{ .limbs = math.sub(modulus_limbs, self.limbs) };
        }

        pub inline fn double(self: Self) Self {
            comptime {
                assert(modulus_limbs[2] == 0);
                assert(modulus_limbs[3] == (@as(u64, 1) << 62));
            }
            return self.add(self);
        }

        pub inline fn mul(self: Self, other: Self) Self {
            @setEvalBranchQuota(20_000);
            comptime {
                assert(modulus_limbs[2] == 0);
                assert(modulus_limbs[3] == (@as(u64, 1) << 62));
            }
            return .{ .limbs = mont_mul_limbs(self.limbs, other.limbs) };
        }

        pub inline fn square(self: Self) Self {
            @setEvalBranchQuota(20_000);
            comptime {
                assert(modulus_limbs[2] == 0);
                assert(modulus_limbs[3] == (@as(u64, 1) << 62));
            }
            return .{ .limbs = math.sq(self.limbs) };
        }

        pub fn pow(self: Self, exponent_limbs: [4]u64) Self {
            assert(self.is_canonical());
            if (@inComptime()) {
                var acc = one;
                var bit_index: u32 = 256;
                while (bit_index > 0) {
                    bit_index -= 1;
                    acc = acc.square();
                    if (limb_bit(exponent_limbs, bit_index) == 1) {
                        acc = acc.mul(self);
                    }
                }
                assert(acc.is_canonical());
                return acc;
            }
            var tbl: [16]Self = undefined;
            tbl[0] = one;
            tbl[1] = self;
            for (2..16) |k| tbl[k] = tbl[k - 1].mul(self);

            var acc = one;
            var started = false;
            var limb_rev: usize = 4;
            while (limb_rev > 0) {
                limb_rev -= 1;
                const word = exponent_limbs[limb_rev];
                if (!started and word == 0) continue;
                var nib_rev: u6 = 16;
                while (nib_rev > 0) {
                    nib_rev -= 1;
                    const nib: usize = @intCast((word >> (nib_rev * 4)) & 0xf);
                    if (started) {
                        acc = acc.square().square().square().square();
                        if (nib != 0) acc = acc.mul(tbl[nib]);
                    } else if (nib != 0) {
                        acc = tbl[nib];
                        started = true;
                    }
                }
            }
            assert(acc.is_canonical());
            return acc;
        }

        pub fn invert(self: Self) ?Self {
            assert(self.is_canonical());
            const inv_limbs = math.invert(self.limbs) orelse return null;
            const inv = Self{ .limbs = inv_limbs };
            assert(inv.is_canonical());
            return inv;
        }

        fn tonelli_shanks_loop(r_init: Self, b_init: Self) ?Self {
            assert(r_init.is_canonical());
            assert(b_init.is_canonical());
            var r = r_init;
            var b = b_init;
            var c = root_of_unity;
            var m: u32 = two_adicity;

            var step: u32 = 0;
            while (!b.eql(one) and step < two_adicity) : (step += 1) {
                assert(m > 0 and m <= two_adicity);
                var i: u32 = 1;
                var b_pow = b.square();
                while (!b_pow.eql(one) and i < m) : (i += 1) {
                    b_pow = b_pow.square();
                }
                if (i >= m) {
                    return null;
                }
                assert(i >= 1 and i < m);

                var t_val = c;
                const squarings: u32 = m - i - 1;
                var sq: u32 = 0;
                while (sq < squarings) : (sq += 1) {
                    t_val = t_val.square();
                }
                c = t_val.square();
                r = r.mul(t_val);
                b = b.mul(c);
                m = i;
            }
            if (!b.eql(one)) {
                return null;
            }
            assert(r.is_canonical());
            return r;
        }

        const sqrt_engine = @import("batch_sqrt.zig").Engine(
            Self,
            root_of_unity,
            (t_u256 - 1) >> 1,
        );

        fn correct(r: Self, b: Self) ?Self {
            comptime assert(two_adicity == 32);
            assert(!r.is_zero() and !b.is_zero());
            if (@inComptime()) return tonelli_shanks_loop(r, b);
            return sqrt_engine.correct(r, b);
        }

        /// Square root after the odd-part exponentiation.
        pub fn sqrt(self: Self) ?Self {
            assert(self.is_canonical());
            if (self.is_zero()) {
                return zero;
            }
            if (!@inComptime()) return sqrt_engine.sqrt_single(self);
            const w = self.pow(t_minus_1_over_2_limbs);
            const r_init = self.mul(w);
            const b_init = r_init.mul(w);
            const root = correct(r_init, b_init) orelse return null;
            assert(root.square().eql(self));
            return root;
        }

        /// Four-way interleaved square root for batch point decompression.
        pub fn sqrt_x4(xs: [4]Self) [4]?Self {
            comptime {
                assert(two_adicity == 32);
                assert(modulus_limbs[2] == 0);
            }
            return sqrt_engine.sqrt_x4(xs);
        }

        /// Eight-wide SIMD square root for high-throughput batch point decompression.
        pub fn sqrt_x8(xs: [8]Self) [8]?Self {
            comptime {
                assert(two_adicity == 32);
                assert(modulus_limbs[2] == 0);
            }
            return sqrt_engine.sqrt_x8(xs);
        }

        /// Single-exponentiation square root: returns sqrt(self) if square,
        /// or sqrt(generator * self) if non-square.
        pub fn sqrt_or_nonsquare(self: Self) struct { root: Self, is_square: bool } {
            assert(self.is_canonical());
            if (self.is_zero()) {
                return .{ .root = zero, .is_square = true };
            }
            const w = if (@inComptime())
                self.pow(t_minus_1_over_2_limbs)
            else
                sqrt_engine.pow_t_half(self);
            const r_init = self.mul(w);
            const b_init = r_init.mul(w);
            if (correct(r_init, b_init)) |root| {
                assert(root.square().eql(self));
                return .{ .root = root, .is_square = true };
            }
            const r_ns = r_init.mul(gen_pow_t_plus_1_over_2);
            const b_ns = b_init.mul(root_of_unity);
            const root_ns = correct(r_ns, b_ns).?;
            assert(root_ns.square().eql(self.mul(generator_elem)));
            return .{ .root = root_ns, .is_square = false };
        }

        /// Montgomery batch inversion for nonzero elements using caller-provided scratch.
        pub fn batch_invert(values: []Self, scratch: []Self) void {
            assert(values.len == scratch.len);
            const count: u32 = @intCast(values.len);
            if (count == 0) return;

            var acc = one;
            var i: u32 = 0;
            while (i < count) : (i += 1) {
                assert(values[i].is_canonical());
                assert(!values[i].is_zero());
                scratch[i] = acc;
                acc = acc.mul(values[i]);
            }
            var inv_acc = acc.invert().?;
            var j: u32 = count;
            while (j > 0) {
                j -= 1;
                const val = values[j];
                values[j] = scratch[j].mul(inv_acc);
                inv_acc = inv_acc.mul(val);
            }
            assert(inv_acc.eql(one));
        }
    };
}

/// Pallas curve constant b = 5 in y^2 = x^3 + 5 (§5.4.9.6).
pub const curve_b: Fp = Fp.from_u256_comptime(5);

const spend_auth_base_bytes_expected: [32]u8 = .{
    99, 201, 117, 184, 132, 114, 26,  141, 12, 161, 112, 123, 227, 12, 127, 12,
    95, 68,  95,  62,  124, 24,  141, 59,  6,  214, 241, 40,  179, 35, 85,  183,
};

const binding_base_bytes_expected: [32]u8 = .{
    145, 90, 60,  136, 104, 198, 195, 14, 47,  128, 144, 238, 69, 215, 110, 64,
    72,  32, 141, 234, 91,  35,  102, 79, 187, 9,   164, 15,  85, 68,  244, 7,
};

/// Pallas affine curve point on y^2 = x^3 + 5, or canonical identity.
pub const Affine = struct {
    x: Fp,
    y: Fp,
    infinity: bool,

    pub const identity: Affine = .{
        .x = Fp.zero,
        .y = Fp.zero,
        .infinity = true,
    };

    /// Standard Pallas generator (-1, 2) (§5.4.9.6).
    pub const generator: Affine = .{
        .x = Fp.from_u256_comptime(fp_modulus - 1),
        .y = Fp.from_u256_comptime(2),
        .infinity = false,
    };

    /// Orchard spend authorization basepoint GroupHash_P("z.cash:Orchard", "G").
    pub const spend_auth_base: Affine = .{
        .x = Fp.from_u256_comptime(
            0x375523b328f1d6063b8d187c3e5f445f0c7f0ce37b70a10c8d1a7284b875c963,
        ),
        .y = Fp.from_u256_comptime(
            0x1ad0357fdf1a66db7b10bcfcfed624fbdfc914fec005bdd84ce33e817b0c3bc9,
        ),
        .infinity = false,
    };

    /// Orchard binding signature basepoint GroupHash_P("z.cash:Orchard-cv", "r").
    pub const binding_base: Affine = .{
        .x = Fp.from_u256_comptime(
            0x07f444550fa409bb4f66235bea8d2048406ed745ee90802f0ec3c668883c5a91,
        ),
        .y = Fp.from_u256_comptime(
            0x24136777af26628c21562cc9e46fb7c2279229f1f39281460e2f46c8a772d9ca,
        ),
        .infinity = false,
    };

    /// Orchard value commitment value basepoint GroupHash_P("z.cash:Orchard-cv", "v").
    pub const value_commit_v_base: Affine = .{
        .x = Fp.from_u256_comptime(
            0x2f70597a8e3d0f42f7a86a704f9bb232fe04a37f2b5a7c8c2aa7bd6e3af94367,
        ),
        .y = Fp.from_u256_comptime(
            0x2d0e5169311919af1e917f63136d6c421d9ea766a7ffe3dba413c47eaf5af28e,
        ),
        .infinity = false,
    };

    fn is_valid(self: Affine) bool {
        if (!self.x.is_canonical() or !self.y.is_canonical()) {
            return false;
        }
        if (self.infinity) {
            return self.x.is_zero() and self.y.is_zero();
        }
        const lhs = self.y.square();
        const rhs = self.x.square().mul(self.x).add(curve_b);
        return lhs.eql(rhs);
    }

    pub fn is_identity(self: Affine) bool {
        assert(self.is_valid());
        return self.infinity;
    }

    /// Pallas has prime order q (cofactor h = 1); identity is the only small-order point.
    pub fn is_small_order(self: Affine) bool {
        assert(self.is_valid());
        return self.infinity;
    }

    pub fn from_xy(x: Fp, y: Fp) Error!Affine {
        assert(x.is_canonical());
        assert(y.is_canonical());
        const lhs = y.square();
        const rhs = x.square().mul(x).add(curve_b);
        if (!lhs.eql(rhs)) {
            return error.PointNotOnCurve;
        }
        const point = Affine{ .x = x, .y = y, .infinity = false };
        assert(point.is_valid());
        return point;
    }

    /// Strict canonical compressed point decoding per Zcash Protocol Spec §5.4.9.6.
    pub fn from_bytes(bytes: [32]u8) Error!Affine {
        const sign_bit: u8 = bytes[31] >> 7;
        var x_bytes = bytes;
        x_bytes[31] &= 0x7f;

        var or_all: u8 = 0;
        var i: u32 = 0;
        while (i < 32) : (i += 1) {
            or_all |= x_bytes[i];
        }
        if (or_all == 0) {
            if (sign_bit != 0) {
                return error.NonCanonicalPoint;
            }
            assert(identity.is_valid());
            return identity;
        }

        const x = Fp.from_bytes(x_bytes) catch return error.NonCanonicalPoint;
        assert(!x.is_zero());

        const rhs = x.square().mul(x).add(curve_b);
        const y_root = rhs.sqrt() orelse return error.PointNotOnCurve;
        const want_odd = (sign_bit == 1);
        const y = if (y_root.is_odd() == want_odd) y_root else y_root.neg();
        if (y.is_odd() != want_odd) {
            return error.NonCanonicalPoint;
        }

        const point = Affine{ .x = x, .y = y, .infinity = false };
        assert(point.is_valid());
        assert(std.mem.eql(u8, &point.to_bytes(), &bytes));
        return point;
    }

    pub fn from_bytes_non_identity(bytes: [32]u8) Error!Affine {
        const point = try from_bytes(bytes);
        if (point.is_identity()) {
            return error.IdentityPoint;
        }
        assert(point.is_valid());
        assert(!point.is_small_order());
        return point;
    }

    pub fn from_slice(bytes: []const u8) Error!Affine {
        if (bytes.len != 32) {
            return error.InvalidLength;
        }
        assert(bytes.len == 32);
        const point = try from_bytes(bytes[0..32].*);
        assert(point.is_valid());
        return point;
    }

    pub fn from_slice_non_identity(bytes: []const u8) Error!Affine {
        if (bytes.len != 32) {
            return error.InvalidLength;
        }
        assert(bytes.len == 32);
        const point = try from_bytes_non_identity(bytes[0..32].*);
        assert(!point.is_identity());
        return point;
    }

    /// Canonical 32-byte compressed point encoding per Zcash Protocol Spec §5.4.9.6.
    pub fn to_bytes(self: Affine) [32]u8 {
        assert(self.is_valid());
        if (self.infinity) {
            return [_]u8{0} ** 32;
        }
        var out = self.x.to_bytes();
        assert((out[31] & 0x80) == 0);
        if (self.y.is_odd()) {
            out[31] |= 0x80;
        }
        return out;
    }

    pub fn to_point(self: Affine) Point {
        assert(self.is_valid());
        const point = Point.from_affine(self);
        assert(point.is_valid());
        return point;
    }

    pub fn eql(self: Affine, other: Affine) bool {
        assert(self.is_valid());
        assert(other.is_valid());
        if (self.infinity or other.infinity) {
            return self.infinity and other.infinity;
        }
        return self.x.eql(other.x) and self.y.eql(other.y);
    }

    pub fn neg(self: Affine) Affine {
        assert(self.is_valid());
        if (self.infinity) {
            return identity;
        }
        const res = Affine{ .x = self.x, .y = self.y.neg(), .infinity = false };
        assert(res.is_valid());
        return res;
    }
};

/// Pallas curve point in Jacobian projective coordinates (x/z^2, y/z^3),
/// with canonical identity (0, 1, 0).
pub const Point = struct {
    x: Fp,
    y: Fp,
    z: Fp,

    pub const identity: Point = .{
        .x = Fp.zero,
        .y = Fp.one,
        .z = Fp.zero,
    };

    pub const generator: Point = from_affine_comptime(Affine.generator);
    pub const spend_auth_base: Point = from_affine_comptime(Affine.spend_auth_base);
    pub const binding_base: Point = from_affine_comptime(Affine.binding_base);
    pub const value_commit_v_base: Point = from_affine_comptime(Affine.value_commit_v_base);

    fn from_affine_comptime(comptime affine: Affine) Point {
        assert(affine.is_valid());
        if (affine.infinity) {
            return identity;
        }
        const point = Point{ .x = affine.x, .y = affine.y, .z = Fp.one };
        assert(point.is_valid());
        return point;
    }

    fn is_valid(self: Point) bool {
        if (!self.x.is_canonical() or !self.y.is_canonical() or !self.z.is_canonical()) {
            return false;
        }
        if (self.z.is_zero()) {
            return self.x.is_zero() and self.y.eql(Fp.one);
        }
        const z2 = self.z.square();
        const z6 = z2.square().mul(z2);
        const lhs = self.y.square();
        const rhs = self.x.square().mul(self.x).add(curve_b.mul(z6));
        return lhs.eql(rhs);
    }

    pub fn is_identity(self: Point) bool {
        assert(self.is_valid());
        return self.z.is_zero();
    }

    /// Pallas has prime order q (cofactor h = 1); identity is the only small-order point.
    pub fn is_small_order(self: Point) bool {
        assert(self.is_valid());
        return self.z.is_zero();
    }

    pub fn from_affine(affine: Affine) Point {
        assert(affine.is_valid());
        if (affine.infinity) {
            return identity;
        }
        const point = Point{ .x = affine.x, .y = affine.y, .z = Fp.one };
        assert(point.is_valid());
        return point;
    }

    pub fn from_bytes(bytes: [32]u8) Error!Point {
        const affine = try Affine.from_bytes(bytes);
        const point = from_affine(affine);
        assert(point.is_valid());
        assert(point.is_identity() == affine.is_identity());
        return point;
    }

    pub fn from_bytes_non_identity(bytes: [32]u8) Error!Point {
        const affine = try Affine.from_bytes_non_identity(bytes);
        const point = from_affine(affine);
        assert(point.is_valid());
        assert(!point.is_small_order());
        return point;
    }

    pub fn from_slice(bytes: []const u8) Error!Point {
        if (bytes.len != 32) {
            return error.InvalidLength;
        }
        assert(bytes.len == 32);
        const point = try from_bytes(bytes[0..32].*);
        assert(point.is_valid());
        return point;
    }

    pub fn from_slice_non_identity(bytes: []const u8) Error!Point {
        if (bytes.len != 32) {
            return error.InvalidLength;
        }
        assert(bytes.len == 32);
        const point = try from_bytes_non_identity(bytes[0..32].*);
        assert(!point.is_identity());
        return point;
    }

    pub fn to_affine(self: Point) Affine {
        assert(self.is_valid());
        if (self.z.is_zero()) {
            return Affine.identity;
        }
        const z_inv = self.z.invert().?;
        const z_inv_sq = z_inv.square();
        const z_inv_cu = z_inv_sq.mul(z_inv);
        const affine = Affine{
            .x = self.x.mul(z_inv_sq),
            .y = self.y.mul(z_inv_cu),
            .infinity = false,
        };
        assert(affine.is_valid());
        return affine;
    }

    pub fn to_bytes(self: Point) [32]u8 {
        assert(self.is_valid());
        const affine = self.to_affine();
        assert(affine.is_valid());
        return affine.to_bytes();
    }

    pub fn eql(self: Point, other: Point) bool {
        assert(self.is_valid());
        assert(other.is_valid());
        if (self.z.is_zero() or other.z.is_zero()) {
            return self.z.is_zero() and other.z.is_zero();
        }
        const z1_sq = self.z.square();
        const z2_sq = other.z.square();
        const x1_scaled = self.x.mul(z2_sq);
        const x2_scaled = other.x.mul(z1_sq);
        const y1_scaled = self.y.mul(z2_sq.mul(other.z));
        const y2_scaled = other.y.mul(z1_sq.mul(self.z));
        return x1_scaled.eql(x2_scaled) and y1_scaled.eql(y2_scaled);
    }

    pub fn neg(self: Point) Point {
        assert(self.is_valid());
        if (self.z.is_zero()) {
            return identity;
        }
        const res = Point{ .x = self.x, .y = self.y.neg(), .z = self.z };
        assert(res.is_valid());
        return res;
    }

    /// Jacobian doubling (EFD dbl-2009-l for a = 0).
    pub fn double(self: Point) Point {
        assert(self.is_valid());
        const result = self.double_on_curve();
        assert(result.is_valid());
        return result;
    }

    fn double_on_curve(self: Point) Point {
        assert(self.z.is_canonical());
        if (self.z.is_zero() or self.y.is_zero()) {
            return identity;
        }
        const a = self.x.square();
        const b = self.y.square();
        const c = b.square();
        const x_plus_b_sq = self.x.add(b).square();
        const d = x_plus_b_sq.sub(a).sub(c).double();
        const e = a.double().add(a);
        const f = e.square();
        const x3 = f.sub(d.double());
        const eight_c = c.double().double().double();
        const y3 = e.mul(d.sub(x3)).sub(eight_c);
        const z3 = self.y.mul(self.z).double();

        const res = Point{ .x = x3, .y = y3, .z = z3 };
        assert(!res.z.is_zero());
        return res;
    }

    /// Complete Jacobian addition (EFD add-2007-bl).
    pub fn add(self: Point, other: Point) Point {
        assert(self.is_valid());
        assert(other.is_valid());
        const result = self.add_on_curve(other);
        assert(result.is_valid());
        return result;
    }

    fn add_on_curve(self: Point, other: Point) Point {
        assert(self.z.is_canonical());
        if (self.z.is_zero()) return other;
        if (other.z.is_zero()) return self;

        const z1z1 = self.z.square();
        const z2z2 = other.z.square();
        const x1_scaled = self.x.mul(z2z2);
        const x2_scaled = other.x.mul(z1z1);
        const y1_scaled = self.y.mul(other.z).mul(z2z2);
        const y2_scaled = other.y.mul(self.z).mul(z1z1);

        if (x1_scaled.eql(x2_scaled)) {
            if (y1_scaled.eql(y2_scaled)) return self.double_on_curve();
            return identity;
        }

        const h = x2_scaled.sub(x1_scaled);
        const i = h.double().square();
        const j = h.mul(i);
        const r = y2_scaled.sub(y1_scaled).double();
        const v = x1_scaled.mul(i);
        const x3 = r.square().sub(j).sub(v.double());
        const y3 = r.mul(v.sub(x3)).sub(y1_scaled.mul(j).double());
        const z3 = self.z.add(other.z).square().sub(z1z1).sub(z2z2).mul(h);

        const res = Point{ .x = x3, .y = y3, .z = z3 };
        assert(!res.z.is_zero());
        return res;
    }

    pub fn double_fast(self: Point) Point {
        assert(self.z.is_zero() or !self.x.is_zero());
        return self.double_on_curve();
    }

    pub fn add_fast(self: Point, other: Point) Point {
        assert(self.z.is_zero() or !self.x.is_zero());
        return self.add_on_curve(other);
    }

    pub fn add_affine_fast(self: Point, other: Affine) Point {
        assert(other.infinity or !other.x.is_zero());
        if (other.infinity) return self;
        if (self.z.is_zero()) return .{ .x = other.x, .y = other.y, .z = Fp.one };

        const z1z1 = self.z.square();
        const x2_scaled = other.x.mul(z1z1);
        const y2_scaled = other.y.mul(self.z).mul(z1z1);

        if (self.x.eql(x2_scaled)) {
            if (self.y.eql(y2_scaled)) return self.double_on_curve();
            return identity;
        }

        const h = x2_scaled.sub(self.x);
        const hh = h.square();
        const i = hh.double().double();
        const j = h.mul(i);
        const r = y2_scaled.sub(self.y).double();
        const v = self.x.mul(i);
        const x3 = r.square().sub(j).sub(v.double());
        const y3 = r.mul(v.sub(x3)).sub(self.y.mul(j).double());
        const z3 = self.z.add(h).square().sub(z1z1).sub(hh);

        const res = Point{ .x = x3, .y = y3, .z = z3 };
        assert(!res.z.is_zero());
        return res;
    }

    /// Complete mixed Jacobian + Affine addition (EFD madd-2007-bl).
    pub fn add_affine(self: Point, other: Affine) Point {
        assert(self.z.is_zero() or !self.x.is_zero());
        assert(other.infinity or !other.x.is_zero());
        return self.add_affine_fast(other);
    }

    pub fn sub(self: Point, other: Point) Point {
        assert(self.is_valid());
        assert(other.is_valid());
        const res = self.add(other.neg());
        assert(res.is_valid());
        return res;
    }

    /// Bounded 255-bit scalar multiplication [scalar]self.
    pub fn mul(self: Point, scalar: Fq) Point {
        assert(self.is_valid());
        assert(scalar.is_canonical());

        const limbs = scalar.to_limbs();
        assert((limbs[3] >> 63) == 0);

        var acc = identity;
        var bit_index: u32 = scalar_bit_len;
        while (bit_index > 0) {
            bit_index -= 1;
            acc = acc.double();
            if (limb_bit(limbs, bit_index) == 1) {
                acc = acc.add(self);
            }
        }
        assert(acc.is_valid());
        return acc;
    }

    const glv = @import("glv.zig");
    const Table = [glv.odd_count]Point;

    comptime {
        assert(fq_modulus == glv.order);
        const beta = Fp.from_u256_comptime(glv.beta);
        assert(beta.square().mul(beta).eql(Fp.one));
    }

    /// Keep a single odd-multiple table per base. Apply the endomorphism
    /// on demand, so the two half-scalars share all precomputation.
    fn odd_multiples(base: Point) Table {
        assert(base.is_valid());
        const twice = base.double_on_curve();
        var out: Table = undefined;
        out[0] = base;
        for (1..out.len) |i| out[i] = out[i - 1].add_on_curve(twice);
        assert(out[out.len - 1].is_valid());
        return out;
    }

    fn add_digit(self: Point, table: *const Table, digit: i8, comptime endo: bool) Point {
        if (digit == 0) return self;
        assert(@abs(digit) < 2 * table.len and @abs(digit) % 2 == 1);
        var term = table[@abs(digit) >> 1];
        if (term.z.is_zero()) return self;
        if (digit < 0) term.y = term.y.neg();
        if (endo) term.x = term.x.mul(Fp.from_u256_comptime(glv.beta));
        assert(term.z.is_canonical());
        return self.add_on_curve(term);
    }

    /// Simultaneous [s0]p0 + [s1]p1 for public verification.
    pub fn mul_double(p0: Point, s0: Fq, p1: Point, s1: Fq) Point {
        assert(p0.is_valid() and p1.is_valid());
        assert(s0.is_canonical() and s1.is_canonical());
        const a = pallas_fast.split_limbs(s0.to_limbs());
        const b = pallas_fast.split_limbs(s1.to_limbs());
        const d0 = glv.recode(a[0]);
        const d1 = glv.recode(a[1]);
        const d2 = glv.recode(b[0]);
        const d3 = glv.recode(b[1]);
        const left = odd_multiples(p0);
        const right = odd_multiples(p1);
        var acc = identity;
        var i: u32 = d0.len;
        while (i != 0) {
            i -= 1;
            acc = acc.double_on_curve();
            acc = acc.add_digit(&left, d0[i], false);
            acc = acc.add_digit(&left, d1[i], true);
            acc = acc.add_digit(&right, d2[i], false);
            acc = acc.add_digit(&right, d3[i], true);
        }
        assert(acc.z.is_zero() or !acc.x.is_zero());
        return acc;
    }

    /// Coordinate extractor Extract_P(P) (§5.4.9.7): returns affine x-coordinate, or 0 for O.
    pub fn to_x(self: Point) Fp {
        assert(self.is_valid());
        if (self.z.is_zero()) {
            return Fp.zero;
        }
        const z_inv = self.z.invert().?;
        const x = self.x.mul(z_inv.square());
        assert(x.is_canonical());
        return x;
    }

    /// Sinsemilla fused incomplete step: (self ⸭ rhs) ⸭ self (§5.4.1.9).
    /// Returns null on any incomplete-addition exceptional case (identity or equal x).
    pub fn double_and_add_incomplete(self: Point, rhs: Affine) ?Point {
        assert(self.x.is_canonical() and self.y.is_canonical() and self.z.is_canonical());
        assert(rhs.x.is_canonical() and rhs.y.is_canonical());
        if (self.z.is_zero() or rhs.infinity or self.y.is_zero()) {
            return null;
        }
        // First incomplete addition fails iff x(self) == x(rhs).
        if (self.x.eql(rhs.x.mul(self.z.square()))) {
            return null;
        }

        // Jacobian doubling (dbl-2009-l for a = 0).
        const a = self.x.square();
        const b = self.y.square();
        const c = b.square();
        const d = self.x.add(b).square().sub(a).sub(c).double();
        const e = a.double().add(a);
        const x2 = e.square().sub(d.double());
        const y2 = e.mul(d.sub(x2)).sub(c.double().double().double());
        const z2 = self.y.mul(self.z).double();

        // Mixed Jacobian-affine addition of (x2, y2, z2) + rhs (madd-2007-bl).
        const z2z2 = z2.square();
        const rhs_x_scaled = rhs.x.mul(z2z2);
        const rhs_y_scaled = rhs.y.mul(z2).mul(z2z2);
        if (x2.eql(rhs_x_scaled)) {
            if (y2.eql(rhs_y_scaled)) {
                return (Point{ .x = x2, .y = y2, .z = z2 }).double();
            }
            // 2 * self == -rhs, so (self + rhs) == -self -> second incomplete add fails.
            return null;
        }

        const h = rhs_x_scaled.sub(x2);
        const hh = h.square();
        const i = hh.double().double();
        const j = h.mul(i);
        const r = rhs_y_scaled.sub(y2).double();
        const v = x2.mul(i);
        const x3 = r.square().sub(j).sub(v.double());
        const y3 = r.mul(v.sub(x3)).sub(y2.mul(j).double());
        const z3 = z2.add(h).square().sub(z2z2).sub(hh);
        if (z3.is_zero()) {
            return null;
        }
        return Point{ .x = x3, .y = y3, .z = z3 };
    }

    /// Normalizes a slice of projective points to affine using one shared field inversion.
    pub fn batch_normalize(points: []const Point, out: []Affine, scratch: []Fp) void {
        assert(points.len == out.len and points.len == scratch.len);
        const count: u32 = @intCast(points.len);
        if (count == 0) return;

        var acc = Fp.one;
        var i: u32 = 0;
        while (i < count) : (i += 1) {
            assert(points[i].is_valid());
            scratch[i] = acc;
            if (!points[i].z.is_zero()) {
                acc = acc.mul(points[i].z);
            }
        }
        var inv_acc = acc.invert().?;
        var j: u32 = count;
        while (j > 0) {
            j -= 1;
            if (points[j].z.is_zero()) {
                out[j] = Affine.identity;
                continue;
            }
            const z_inv = scratch[j].mul(inv_acc);
            inv_acc = inv_acc.mul(points[j].z);
            const z_inv_sq = z_inv.square();
            out[j] = Affine{
                .x = points[j].x.mul(z_inv_sq),
                .y = points[j].y.mul(z_inv_sq.mul(z_inv)),
                .infinity = false,
            };
            assert(out[j].is_valid());
        }
        assert(inv_acc.eql(Fp.one));
    }
};

/// Returns the normative RedPallas basepoint for the given signature domain.
pub fn basepoint(kind: Kind) Point {
    const base = switch (kind) {
        .spend => Point.spend_auth_base,
        .binding => Point.binding_base,
    };
    assert(base.is_valid());
    assert(!base.is_identity());
    return base;
}

/// Computes RedPallas challenge scalar H*(R || vk || message) mod q (§5.4.7).
pub fn hash_to_scalar(r_bytes: [32]u8, key_bytes: [32]u8, message: []const u8) Error!Fq {
    if (message.len > message_len_max) {
        return error.MessageTooLong;
    }
    assert(message.len <= message_len_max);

    var hasher = blake2.Blake2b512.init(.{ .context = redpallas_personalization });
    hasher.update(&r_bytes);
    hasher.update(&key_bytes);
    hasher.update(message);

    var digest: [64]u8 = undefined;
    hasher.final(&digest);

    const scalar = Fq.from_bytes_wide(digest);
    assert(scalar.is_canonical());
    return scalar;
}

/// Verifies a RedPallas signature per Zcash Protocol Spec §5.4.7 (spend auth or binding).
///
/// Accepts canonical identity verification keys (`[0; 32]`) as specified by RedDSAValidate;
/// callers enforcing Orchard Action rules (§4.6) must separately reject `rk == O_P` using
/// `Point.from_bytes_non_identity` or `Point.is_identity`.
pub fn verify(kind: Kind, key: [32]u8, signature: [64]u8, message: []const u8) Error!void {
    if (message.len > message_len_max) {
        return error.MessageTooLong;
    }
    assert(message.len <= message_len_max);

    const decoded = Affine.from_bytes(key) catch return error.MalformedVerificationKey;
    assert(std.mem.eql(u8, &key, &decoded.to_bytes()));
    return verify_affine(kind, decoded, signature, message);
}

const pallas_fast = @import("pallas_fast.zig");
pub const decode_batch8 = pallas_fast.decode_batch8;
pub const decode_batch4 = pallas_fast.decode_batch4;

/// Verify an already decoded public key. Derive the hash input directly from
/// the checked affine point so the signature and the proof use the same key.
pub fn verify_affine(
    kind: Kind,
    key: Affine,
    signature: [64]u8,
    message: []const u8,
) Error!void {
    if (message.len > message_len_max) return error.MessageTooLong;
    if (!key.is_valid()) return error.MalformedVerificationKey;
    const r_bytes: [32]u8 = signature[0..32].*;
    const s_bytes: [32]u8 = signature[32..64].*;

    const r = Affine.from_bytes(r_bytes) catch return error.InvalidSignature;
    const s = Fq.from_bytes(s_bytes) catch return error.InvalidSignature;
    const key_bytes = key.to_bytes();
    return verify_predecoded(kind, key, key_bytes, r, r_bytes, s, message);
}

/// Verify a RedPallas signature using already-validated canonical `key`, `r`, and `s`.
pub fn verify_predecoded(
    kind: Kind,
    key: Affine,
    key_bytes: [32]u8,
    r: Affine,
    r_bytes: [32]u8,
    s: Fq,
    message: []const u8,
) Error!void {
    if (message.len > message_len_max) return error.MessageTooLong;
    assert(key.infinity or !key.x.is_zero());
    assert(r.infinity or !r.x.is_zero());
    const c = try hash_to_scalar(r_bytes, key_bytes, message);

    // RedDSAValidate (§5.4.7) with cofactor h = 1: [s]B - R - [c]vk == O <=> [s]B + [-c]vk == R.
    const lhs = pallas_fast.mul_fixed_and_vk(kind, s, key, c.neg());
    if (!pallas_fast.eql_affine(lhs, r)) {
        return error.InvalidSignature;
    }
}

/// Checked-length slice wrapper over `verify` for untrusted wire byte slices.
pub fn verify_slices(
    kind: Kind,
    key: []const u8,
    signature: []const u8,
    message: []const u8,
) Error!void {
    if (message.len > message_len_max) {
        return error.MessageTooLong;
    }
    if (key.len != 32) {
        return error.MalformedVerificationKey;
    }
    if (signature.len != 64) {
        return error.InvalidSignature;
    }
    assert(key.len == 32 and signature.len == 64);
    assert(message.len <= message_len_max);
    return verify(kind, key[0..32].*, signature[0..64].*, message);
}

// ============================================================================
// GroupHash_P: Simplified SWU + Degree-3 Isogeny (Zcash Protocol Spec §5.4.9.8)
// ============================================================================

const hash_to_curve_suffix = "-pallas_XMD:BLAKE2b_SSWU_RO_";

const iso_a: Fp = Fp.from_u256_comptime(
    0x18354a2eb0ea8c9c49be2d7258370742b74134581a27a59f92bb4b0b657a014b,
);
const iso_b: Fp = Fp.from_u256_comptime(1265);
const swu_z: Fp = Fp.from_u256_comptime(fp_modulus - 13);

const swu_theta_5: Fp = blk: {
    @setEvalBranchQuota(500_000);
    const inv_5 = Fp.from_u256_comptime(comptime_mod_pow(5, fp_modulus - 2, fp_modulus));
    const root = swu_z.mul(inv_5).sqrt().?;
    assert(root.square().mul(Fp.from_u256_comptime(5)).eql(swu_z));
    break :blk root;
};

const isogeny_constants: [13]Fp = .{
    Fp.from_u256_comptime(0x0e38e38e38e38e38e38e38e38e38e38e4081775473d8375b775f6034aaaaaaab),
    Fp.from_u256_comptime(0x3509afd51872d88e267c7ffa51cf412a0f93b82ee4b994958cf863b02814fb76),
    Fp.from_u256_comptime(0x17329b9ec525375398c7d7ac3d98fd13380af066cfeb6d690eb64faef37ea4f7),
    Fp.from_u256_comptime(0x1c71c71c71c71c71c71c71c71c71c71c8102eea8e7b06eb6eebec06955555580),
    Fp.from_u256_comptime(0x1d572e7ddc099cff5a607fcce0494a799c434ac1c96b6980c47f2ab668bcd71f),
    Fp.from_u256_comptime(0x325669becaecd5d11d13bf2a7f22b105b4abf9fb9a1fc81c2aa3af1eae5b6604),
    Fp.from_u256_comptime(0x1a12f684bda12f684bda12f684bda12f7642b01ad461bad25ad985b5e38e38e4),
    Fp.from_u256_comptime(0x1a84d7ea8c396c47133e3ffd28e7a09507c9dc17725cca4ac67c31d8140a7dbb),
    Fp.from_u256_comptime(0x3fb98ff0d2ddcadd303216cce1db9ff11765e924f745937802e2be87d225b234),
    Fp.from_u256_comptime(0x025ed097b425ed097b425ed097b425ed0ac03e8e134eb3e493e53ab371c71c4f),
    Fp.from_u256_comptime(0x0c02c5bcca0e6b7f0790bfb3506defb65941a3a4a97aa1b35a28279b1d1b42ae),
    Fp.from_u256_comptime(0x17033d3c60c68173573b3d7f7d681310d976bbfabbc5661d4d90ab820b12320a),
    Fp.from_u256_comptime(0x40000000000000000000000000000000224698fc094cf91b992d30ecfffffde5),
};

const IsoPoint = struct {
    x: Fp,
    y: Fp,
    z: Fp,

    const identity: IsoPoint = .{ .x = Fp.zero, .y = Fp.one, .z = Fp.zero };

    fn is_valid(self: IsoPoint) bool {
        if (!self.x.is_canonical() or !self.y.is_canonical() or !self.z.is_canonical()) {
            return false;
        }
        if (self.z.is_zero()) {
            return self.x.is_zero() and self.y.eql(Fp.one);
        }
        const z2 = self.z.square();
        const z4 = z2.square();
        const z6 = z4.mul(z2);
        const lhs = self.y.square();
        const rhs = self.x.square().add(iso_a.mul(z4)).mul(self.x).add(iso_b.mul(z6));
        return lhs.eql(rhs);
    }
};

const SwuPrepared = struct {
    zu2: Fp,
    num_x1: Fp,
    div: Fp,
    div3: Fp,
    numerator: Fp,
};

fn hash_to_field_pallas(domain: []const u8, message: []const u8) Error![2]Fp {
    if (domain.len + hash_to_curve_suffix.len > 255) {
        return error.DomainTooLong;
    }
    if (message.len > message_len_max) {
        return error.MessageTooLong;
    }
    const dst_len: [1]u8 = .{@intCast(domain.len + hash_to_curve_suffix.len)};
    assert(dst_len[0] >= hash_to_curve_suffix.len);

    const zero_block = [_]u8{0} ** 128;
    const len_tag = [_]u8{ 0, 128, 0 };

    var h0 = blake2.Blake2b512.init(.{});
    h0.update(&zero_block);
    h0.update(message);
    h0.update(&len_tag);
    h0.update(domain);
    h0.update(hash_to_curve_suffix);
    h0.update(&dst_len);
    var b0: [64]u8 = undefined;
    h0.final(&b0);

    var h1 = blake2.Blake2b512.init(.{});
    h1.update(&b0);
    h1.update(&[_]u8{1});
    h1.update(domain);
    h1.update(hash_to_curve_suffix);
    h1.update(&dst_len);
    var b1: [64]u8 = undefined;
    h1.final(&b1);

    var xor_buf: [64]u8 = undefined;
    var i: u32 = 0;
    while (i < 64) : (i += 1) {
        xor_buf[i] = b0[i] ^ b1[i];
    }
    var h2 = blake2.Blake2b512.init(.{});
    h2.update(&xor_buf);
    h2.update(&[_]u8{2});
    h2.update(domain);
    h2.update(hash_to_curve_suffix);
    h2.update(&dst_len);
    var b2: [64]u8 = undefined;
    h2.final(&b2);

    var le1: [64]u8 = undefined;
    var le2: [64]u8 = undefined;
    var k: u32 = 0;
    while (k < 64) : (k += 1) {
        le1[k] = b1[63 - k];
        le2[k] = b2[63 - k];
    }
    const res = [2]Fp{ Fp.from_bytes_wide(le1), Fp.from_bytes_wide(le2) };
    assert(res[0].is_canonical() and res[1].is_canonical());
    return res;
}

fn swu_prepare(u: Fp) SwuPrepared {
    assert(u.is_canonical());
    const zu2 = swu_z.mul(u.square());
    const ta = zu2.square().add(zu2);
    const num_x1 = iso_b.mul(ta.add(Fp.one));
    const div = iso_a.mul(if (ta.is_zero()) swu_z else ta.neg());
    const div2 = div.square();
    const div3 = div2.mul(div);
    const numerator = num_x1.square().add(iso_a.mul(div2)).mul(num_x1).add(iso_b.mul(div3));
    assert(!div3.is_zero());
    return .{
        .zu2 = zu2,
        .num_x1 = num_x1,
        .div = div,
        .div3 = div3,
        .numerator = numerator,
    };
}

fn swu_finish(u: Fp, prep: SwuPrepared, div3_inv: Fp) IsoPoint {
    assert(u.is_canonical());
    assert(div3_inv.mul(prep.div3).eql(Fp.one));

    const ratio = prep.numerator.mul(div3_inv);
    const sr = ratio.sqrt_or_nonsquare();
    const num_x = if (sr.is_square) prep.num_x1 else prep.zu2.mul(prep.num_x1);
    var y = if (sr.is_square) sr.root else swu_theta_5.mul(prep.zu2).mul(u).mul(sr.root);
    if (u.is_odd() != y.is_odd()) {
        y = y.neg();
    }
    const pt = IsoPoint{
        .x = num_x.mul(prep.div),
        .y = y.mul(prep.div3),
        .z = prep.div,
    };
    assert(pt.is_valid());
    return pt;
}

fn iso_add(p1: IsoPoint, p2: IsoPoint) IsoPoint {
    assert(p1.is_valid());
    assert(p2.is_valid());
    if (p1.z.is_zero()) return p2;
    if (p2.z.is_zero()) return p1;

    const z1s = p1.z.square();
    const z2s = p2.z.square();
    const x1_s = p1.x.mul(z2s);
    const x2_s = p2.x.mul(z1s);
    const y1_s = p1.y.mul(z2s).mul(p2.z);
    const y2_s = p2.y.mul(z1s).mul(p1.z);

    if (x1_s.eql(x2_s)) {
        if (!y1_s.eql(y2_s) or p1.y.is_zero()) return IsoPoint.identity;
        const yy = p1.y.square();
        const yyyy = yy.square();
        const d = p1.x.mul(yy).double().double();
        const e = p1.x.square().double().add(p1.x.square()).add(iso_a.mul(z1s.square()));
        const x3 = e.square().sub(d.double());
        const y3 = e.mul(d.sub(x3)).sub(yyyy.double().double().double());
        const res = IsoPoint{ .x = x3, .y = y3, .z = p1.y.mul(p1.z).double() };
        assert(res.is_valid());
        return res;
    }

    const h = x2_s.sub(x1_s);
    const r = y2_s.sub(y1_s);
    const hh = h.square();
    const hhh = hh.mul(h);
    const v = x1_s.mul(hh);
    const x3 = r.square().sub(hhh).sub(v.double());
    const y3 = r.mul(v.sub(x3)).sub(y1_s.mul(hhh));
    const res = IsoPoint{ .x = x3, .y = y3, .z = p1.z.mul(p2.z).mul(h) };
    assert(res.is_valid());
    return res;
}

fn iso_map(p: IsoPoint) Point {
    assert(p.is_valid());
    if (p.z.is_zero()) return Point.identity;

    const c = isogeny_constants;
    const z2 = p.z.square();
    const z3 = z2.mul(p.z);
    const z4 = z2.square();
    const z6 = z3.square();

    const num_x = c[0].mul(p.x).add(c[1].mul(z2)).mul(p.x).add(c[2].mul(z4)).mul(p.x).add(
        c[3].mul(z6),
    );
    const div_x = z2.mul(p.x).add(c[4].mul(z4)).mul(p.x).add(c[5].mul(z6));
    const num_y = c[6].mul(p.x).add(c[7].mul(z2)).mul(p.x).add(c[8].mul(z4)).mul(p.x).add(
        c[9].mul(z6),
    ).mul(p.y);
    const div_y = p.x.add(c[10].mul(z2)).mul(p.x).add(c[11].mul(z4)).mul(p.x).add(
        c[12].mul(z6),
    ).mul(z3);

    const zo = div_x.mul(div_y);
    if (zo.is_zero()) return Point.identity;
    const xo = num_x.mul(div_y).mul(zo);
    const yo = num_y.mul(div_x).mul(zo.square());
    const res = Point{ .x = xo, .y = yo, .z = zo };
    assert(res.is_valid());
    return res;
}

/// GroupHash_P(domain, message) per Zcash Protocol Spec §5.4.9.8 (Simplified SWU + 3-isogeny).
pub fn hash_to_curve(domain: []const u8, message: []const u8) Error!Point {
    const us = try hash_to_field_pallas(domain, message);
    const p0 = swu_prepare(us[0]);
    const p1 = swu_prepare(us[1]);
    var divs = [2]Fp{ p0.div3, p1.div3 };
    var scratch: [2]Fp = undefined;
    Fp.batch_invert(&divs, &scratch);

    const q0 = swu_finish(us[0], p0, divs[0]);
    const q1 = swu_finish(us[1], p1, divs[1]);
    const res = iso_map(iso_add(q0, q1));
    assert(res.is_valid());
    return res;
}

/// Derives GroupHash_P(domain, u32_le(j)) for j = 0..out.len into affine points
/// using chunked Montgomery batch inversion and normalization (zero heap allocation).
pub fn hash_to_curve_batch_u32(domain: []const u8, out: []Affine) Error!void {
    if (domain.len + hash_to_curve_suffix.len > 255) {
        return error.DomainTooLong;
    }
    assert(domain.len + hash_to_curve_suffix.len <= 255);
    assert(out.len <= std.math.maxInt(u32));
    const total: u32 = @intCast(out.len);
    const chunk_max: u32 = 64;

    var us: [chunk_max * 2]Fp = undefined;
    var preps: [chunk_max * 2]SwuPrepared = undefined;
    var divs: [chunk_max * 2]Fp = undefined;
    var inv_scratch: [chunk_max * 2]Fp = undefined;
    var proj: [chunk_max]Point = undefined;

    var base: u32 = 0;
    while (base < total) {
        const chunk: u32 = @min(chunk_max, total - base);
        assert(chunk > 0 and chunk <= chunk_max);

        var k: u32 = 0;
        while (k < chunk) : (k += 1) {
            var msg: [4]u8 = undefined;
            std.mem.writeInt(u32, &msg, base + k, .little);
            const pair = try hash_to_field_pallas(domain, &msg);
            us[2 * k] = pair[0];
            us[2 * k + 1] = pair[1];
            preps[2 * k] = swu_prepare(pair[0]);
            preps[2 * k + 1] = swu_prepare(pair[1]);
            divs[2 * k] = preps[2 * k].div3;
            divs[2 * k + 1] = preps[2 * k + 1].div3;
        }
        Fp.batch_invert(divs[0 .. chunk * 2], inv_scratch[0 .. chunk * 2]);

        k = 0;
        while (k < chunk) : (k += 1) {
            const q0 = swu_finish(us[2 * k], preps[2 * k], divs[2 * k]);
            const q1 = swu_finish(us[2 * k + 1], preps[2 * k + 1], divs[2 * k + 1]);
            proj[k] = iso_map(iso_add(q0, q1));
        }
        Point.batch_normalize(
            proj[0..chunk],
            out[base .. base + chunk],
            inv_scratch[0..chunk],
        );
        base += chunk;
    }
    assert(base == total);
}

comptime {
    @setEvalBranchQuota(100_000);
    // Curve invariant: -5 is not a cube in F_p, so no affine point has y = 0.
    assert((fp_modulus - 1) % 3 == 0);
    assert(comptime_mod_pow(fp_modulus - 5, (fp_modulus - 1) / 3, fp_modulus) != 1);

    // Generator and basepoint curve membership and canonical encodings.
    assert(Affine.identity.is_valid());
    assert(Affine.generator.is_valid());
    assert(Affine.spend_auth_base.is_valid());
    assert(Affine.binding_base.is_valid());
    assert(Affine.value_commit_v_base.is_valid());

    assert(std.mem.eql(u8, &Affine.spend_auth_base.to_bytes(), &spend_auth_base_bytes_expected));
    assert(std.mem.eql(u8, &Affine.binding_base.to_bytes(), &binding_base_bytes_expected));

    assert(@sizeOf(Fp) == 32);
    assert(@sizeOf(Fq) == 32);
}

// ============================================================================
// Tests (unit, boundary, published upstream vectors, mainnet, property tests)
// ============================================================================

const TestRng = struct {
    state: u64,

    fn next_u64(self: *TestRng) u64 {
        // Deterministic SplitMix64 PRNG for reproducible property tests.
        self.state +%= 0x9e3779b97f4a7c15;
        var z = self.state;
        z = (z ^ (z >> 30)) *% 0xbf58476d1ce4e5b9;
        z = (z ^ (z >> 27)) *% 0x94d049bb133111eb;
        return z ^ (z >> 31);
    }

    fn fill_bytes(self: *TestRng, out: []u8) void {
        var i: u32 = 0;
        const len: u32 = @intCast(out.len);
        while (i < len) {
            var word = self.next_u64();
            var b: u32 = 0;
            while (b < 8 and i < len) : (b += 1) {
                out[i] = @truncate(word);
                word >>= 8;
                i += 1;
            }
        }
    }

    fn next_fp(self: *TestRng) Fp {
        var wide: [64]u8 = undefined;
        self.fill_bytes(&wide);
        return Fp.from_bytes_wide(wide);
    }

    fn next_fq(self: *TestRng) Fq {
        var wide: [64]u8 = undefined;
        self.fill_bytes(&wide);
        return Fq.from_bytes_wide(wide);
    }
};

fn test_u512_from_bytes_le(bytes: [64]u8) u512 {
    var acc: u512 = 0;
    var i: u32 = 64;
    while (i > 0) {
        i -= 1;
        acc = (acc << 8) | @as(u512, bytes[i]);
    }
    return acc;
}

fn test_make_signature(
    kind: Kind,
    sk: Fq,
    nonce: Fq,
    message: []const u8,
) struct { key: [32]u8, sig: [64]u8 } {
    const base = basepoint(kind);
    const vk_bytes = base.mul(sk).to_bytes();
    const r_bytes = base.mul(nonce).to_bytes();
    const c = hash_to_scalar(r_bytes, vk_bytes, message) catch unreachable;
    const s_bytes = nonce.add(c.mul(sk)).to_bytes();

    var sig: [64]u8 = undefined;
    @memcpy(sig[0..32], &r_bytes);
    @memcpy(sig[32..64], &s_bytes);
    return .{ .key = vk_bytes, .sig = sig };
}

fn test_hex_decode(comptime len: u32, comptime hex: *const [len * 2]u8) [len]u8 {
    var out: [len]u8 = undefined;
    var i: u32 = 0;
    while (i < len) : (i += 1) {
        const hi = test_hex_nibble(hex[i * 2]);
        const lo = test_hex_nibble(hex[i * 2 + 1]);
        out[i] = (@as(u8, hi) << 4) | @as(u8, lo);
    }
    return out;
}

fn test_hex_nibble(ch: u8) u4 {
    return switch (ch) {
        '0'...'9' => @intCast(ch - '0'),
        'a'...'f' => @intCast(ch - 'a' + 10),
        'A'...'F' => @intCast(ch - 'A' + 10),
        else => unreachable,
    };
}

test "field canonical boundaries and arithmetic for Fp and Fq" {
    const testing = std.testing;

    inline for (.{ Fp, Fq }) |F| {
        const expected_err = if (F == Fp)
            error.NonCanonicalFieldElement
        else
            error.NonCanonicalScalar;

        const max_valid = write_limbs_le(limbs_from_u256(F.modulus_u256 - 1));
        const at_mod = write_limbs_le(F.modulus_limbs);
        const over_mod = write_limbs_le(limbs_from_u256(F.modulus_u256 + 1));
        const max_255 = [_]u8{0xff} ** 31 ++ [_]u8{0x7f};
        const max_256 = [_]u8{0xff} ** 32;

        try testing.expectError(expected_err, F.from_bytes(at_mod));
        try testing.expectError(expected_err, F.from_bytes(over_mod));
        try testing.expectError(expected_err, F.from_bytes(max_255));
        try testing.expectError(expected_err, F.from_bytes(max_256));

        const m_minus_1 = try F.from_bytes(max_valid);
        try testing.expectEqualSlices(u8, &max_valid, &m_minus_1.to_bytes());
        try testing.expect(m_minus_1.add(F.one).is_zero());
        try testing.expect(F.zero.sub(F.one).eql(m_minus_1));
        try testing.expect(m_minus_1.neg().eql(F.one));
        try testing.expect(m_minus_1.mul(m_minus_1).eql(F.one));
        try testing.expect(F.zero.invert() == null);
        try testing.expect(F.one.invert().?.eql(F.one));
        try testing.expect(m_minus_1.invert().?.eql(m_minus_1));
        try testing.expect(F.from_u64(5).sqrt() == null);
        try testing.expect(F.zero.sqrt().?.is_zero());
        const sqrt4 = F.from_u64(4).sqrt().?;
        try testing.expect(sqrt4.square().eql(F.from_u64(4)));
    }
}

test "wide byte reduction boundaries match exact u512 mod" {
    const testing = std.testing;

    inline for (.{ Fp, Fq }) |F| {
        const cases = [_][64]u8{
            [_]u8{0} ** 64,
            [_]u8{0xff} ** 64,
            write_limbs_le(F.modulus_limbs) ++ ([_]u8{0} ** 32),
            write_limbs_le(limbs_from_u256(F.modulus_u256 + 1)) ++ ([_]u8{0} ** 32),
            ([_]u8{0} ** 32) ++ ([_]u8{1} ++ ([_]u8{0} ** 31)),
            ([_]u8{0xff} ** 32) ++ write_limbs_le(F.modulus_limbs),
        };
        for (cases) |wide| {
            const got = u256_from_limbs(F.from_bytes_wide(wide).to_limbs());
            const expected: u256 = @intCast(test_u512_from_bytes_le(wide) % F.modulus_u256);
            try testing.expectEqual(expected, got);
        }
    }
}

test "point encoding boundaries and small-order checks" {
    const testing = std.testing;

    const zero_bytes = [_]u8{0} ** 32;
    const id_affine = try Affine.from_bytes(zero_bytes);
    try testing.expect(id_affine.is_identity());
    try testing.expect(id_affine.is_small_order());
    try testing.expectEqualSlices(u8, &zero_bytes, &id_affine.to_bytes());
    try testing.expectError(error.IdentityPoint, Affine.from_bytes_non_identity(zero_bytes));
    try testing.expectError(error.IdentityPoint, Point.from_bytes_non_identity(zero_bytes));

    // Non-canonical identity (x = 0, y_sign = 1).
    var bad_id = [_]u8{0} ** 32;
    bad_id[31] = 0x80;
    try testing.expectError(error.NonCanonicalPoint, Affine.from_bytes(bad_id));

    // Boundary x = p - 1 -> (-1, 2) and (-1, p - 2) are valid on y^2 = x^3 + 5.
    var p_minus_1_even = write_limbs_le(limbs_from_u256(fp_modulus - 1));
    const gen_dec = try Affine.from_bytes(p_minus_1_even);
    try testing.expect(gen_dec.eql(Affine.generator));
    p_minus_1_even[31] |= 0x80;
    const neg_gen_dec = try Affine.from_bytes(p_minus_1_even);
    try testing.expect(neg_gen_dec.eql(Affine.generator.neg()));

    // Non-canonical x >= p with both sign bits.
    var at_p = write_limbs_le(Fp.modulus_limbs);
    try testing.expectError(error.NonCanonicalPoint, Affine.from_bytes(at_p));
    at_p[31] |= 0x80;
    try testing.expectError(error.NonCanonicalPoint, Affine.from_bytes(at_p));
    try testing.expectError(error.NonCanonicalPoint, Affine.from_bytes([_]u8{0xff} ** 32));

    // Off-curve x values where x^3 + 5 is non-square (search deterministically from x = 1).
    var found_off_curve: u32 = 0;
    var candidate: u64 = 1;
    while (candidate <= 32) : (candidate += 1) {
        const x = Fp.from_u64(candidate);
        if (x.square().mul(x).add(curve_b).sqrt() == null) {
            var bytes = x.to_bytes();
            try testing.expectError(error.PointNotOnCurve, Affine.from_bytes(bytes));
            bytes[31] |= 0x80;
            try testing.expectError(error.PointNotOnCurve, Affine.from_bytes(bytes));
            found_off_curve += 1;
        }
    }
    try testing.expect(found_off_curve >= 5);
}

test "curve group edge cases and prime order q" {
    const testing = std.testing;

    const g = Point.generator;
    const id = Point.identity;
    try testing.expect(id.add(id).is_identity());
    try testing.expect(g.add(id).eql(g));
    try testing.expect(id.add(g).eql(g));
    try testing.expect(g.add(g).eql(g.double()));
    try testing.expect(g.add(g.neg()).is_identity());
    try testing.expect(g.add_affine(Affine.generator).eql(g.double()));
    try testing.expect(g.add_affine(Affine.generator.neg()).is_identity());
    try testing.expect(id.add_affine(Affine.generator).eql(g));
    try testing.expect(g.add_affine(Affine.identity).eql(g));

    // Prime group order: [q - 1]G == -G, so [q - 1]G + G == O.
    const q_minus_1 = Fq.zero.sub(Fq.one);
    const q_minus_2 = q_minus_1.sub(Fq.one);
    try testing.expect(g.mul(Fq.zero).is_identity());
    try testing.expect(g.mul(Fq.one).eql(g));
    try testing.expect(g.mul(Fq.from_u64(2)).eql(g.double()));
    try testing.expect(g.mul(q_minus_1).eql(g.neg()));
    try testing.expect(g.mul(q_minus_2).add(g.double()).is_identity());
    try testing.expect(
        Point.spend_auth_base.mul(q_minus_1).add(Point.spend_auth_base).is_identity(),
    );
    try testing.expect(Point.binding_base.mul(q_minus_1).add(Point.binding_base).is_identity());
}

test "Tonelli-Shanks sqrt across all 2-adic powers and non-residues" {
    const testing = std.testing;

    inline for (.{ Fp, Fq }) |F| {
        // Primitive 2^32-th root of unity is a quadratic non-residue.
        try testing.expect(F.root_of_unity.sqrt() == null);

        // Every even power root_of_unity^(2^k) for k = 1..31 is a quadratic residue.
        var elem = F.root_of_unity.square();
        var power: u32 = 1;
        while (power < 32) : (power += 1) {
            const root = elem.sqrt().?;
            try testing.expect(root.square().eql(elem));
            elem = elem.square();
        }
        try testing.expect(elem.eql(F.one));
    }
}

test "Jacobian distinct-Z equality, doubling, inverse, and Affine.from_xy" {
    const testing = std.testing;

    const p_jac = Point.spend_auth_base.mul(Fq.from_u64(3));
    const p_aff = p_jac.to_affine();
    const p_z1 = Point.from_affine(p_aff);
    try testing.expect(!p_jac.z.eql(Fp.one));
    try testing.expect(p_jac.eql(p_z1));
    try testing.expect(p_jac.add(p_z1).eql(p_jac.double()));
    try testing.expect(p_jac.add(p_z1.neg()).is_identity());
    try testing.expect(p_jac.add_affine(p_aff).eql(p_jac.double()));
    try testing.expect(p_jac.add_affine(p_aff.neg()).is_identity());

    const gen = try Affine.from_xy(Fp.zero.sub(Fp.one), Fp.from_u64(2));
    try testing.expect(gen.eql(Affine.generator));
    try testing.expectError(error.PointNotOnCurve, Affine.from_xy(Fp.zero, Fp.zero));
    try testing.expectError(error.PointNotOnCurve, Affine.from_xy(Fp.one, Fp.one));
    try testing.expectError(
        error.PointNotOnCurve,
        Affine.from_xy(Fp.zero.sub(Fp.one), Fp.from_u64(3)),
    );
}

test "upstream vector: Orchard key_components ask -> ak" {
    const testing = std.testing;

    // From zcash-test-vectors/orchard/key_components.py (vectors 0 and 1).
    const vectors = [_]struct { ask: [32]u8, ak: [32]u8 }{
        .{
            .ask = .{
                0x8e, 0xb8, 0xc4, 0x01, 0xc2, 0x87, 0xa6, 0xc1,
                0x3a, 0x2c, 0x34, 0x5a, 0xd8, 0x21, 0x72, 0xd8,
                0x6b, 0xe4, 0xa8, 0x85, 0x35, 0x25, 0xdb, 0x60,
                0x2d, 0x14, 0xf6, 0x30, 0xf4, 0xe6, 0x1c, 0x17,
            },
            .ak = .{
                0x74, 0x0b, 0xbe, 0x5d, 0x05, 0x80, 0xb2, 0xca,
                0xd4, 0x30, 0x18, 0x0d, 0x02, 0xcc, 0x12, 0x8b,
                0x9a, 0x14, 0x0d, 0x5e, 0x07, 0xc1, 0x51, 0x72,
                0x1d, 0xc1, 0x6d, 0x25, 0xd4, 0xe2, 0x0f, 0x15,
            },
        },
        .{
            .ask = .{
                0x41, 0xd4, 0x7c, 0xc9, 0x63, 0x13, 0xb4, 0x82,
                0x1d, 0xfc, 0x12, 0x96, 0x51, 0xc3, 0x13, 0x7f,
                0x44, 0xd9, 0xca, 0xd1, 0x6b, 0x3d, 0xc0, 0x81,
                0x33, 0xc3, 0xd2, 0xdf, 0x0d, 0x0c, 0x53, 0x20,
            },
            .ak = .{
                0x6d, 0xe1, 0x34, 0x98, 0x30, 0xd6, 0x6d, 0x7b,
                0x97, 0xfe, 0x23, 0x1f, 0xc7, 0xb0, 0x2a, 0xd6,
                0x43, 0x23, 0x62, 0x9c, 0xfe, 0xd1, 0xe3, 0xaa,
                0x24, 0xef, 0x05, 0x2f, 0x56, 0xe4, 0x00, 0x2a,
            },
        },
    };

    for (vectors) |v| {
        const ask = try Fq.from_bytes(v.ask);
        const derived_ak = Point.spend_auth_base.mul(ask).to_bytes();
        try testing.expectEqualSlices(u8, &v.ak, &derived_ak);
    }
}

test "upstream vector: reddsa Pallas multiscalar multiplication" {
    const testing = std.testing;

    // From reddsa/src/orchard/tests.rs::test_pallas_vartime_multiscalar_mul.
    const s0 = try Fq.from_bytes(.{
        235, 211, 155, 231, 188, 225, 161, 143, 148, 66,  177, 18,  246, 175, 177, 55,
        1,   185, 115, 175, 208, 12,  252, 5,   168, 198, 26,  166, 129, 252, 158, 8,
    });
    const s1 = try Fq.from_bytes(.{
        1,   8,   55,  59,  168, 56,  248, 199, 77,  230, 228, 96, 35, 65,  191, 56,
        137, 226, 161, 184, 105, 223, 98,  166, 248, 160, 156, 74, 18, 228, 122, 44,
    });
    const p0 = try Point.from_bytes_non_identity(.{
        81,  113, 73,  111, 90,  141, 91,  248, 252, 201, 109, 74,  99,  75, 11, 228,
        152, 144, 254, 104, 240, 69,  211, 23,  201, 128, 236, 187, 233, 89, 59, 133,
    });
    const p1 = try Point.from_bytes_non_identity(.{
        177, 3,  100, 162, 246, 15,  81,  236, 51, 73,  69,  43, 45,  202, 226, 99,
        27,  58, 133, 52,  231, 244, 125, 221, 88, 155, 192, 4,  164, 102, 34,  143,
    });
    const expected: [32]u8 = .{
        68,  54,  98, 93,  238, 28,  229, 186, 127, 154, 101, 209, 216, 214, 66, 45,
        141, 210, 70, 119, 100, 245, 164, 155, 213, 45,  126, 17,  199, 8,   84, 143,
    };

    const got_double = Point.mul_double(p0, s0, p1, s1);
    const got_sep = p0.mul(s0).add(p1.mul(s1));
    try testing.expect(got_double.eql(got_sep));
    try testing.expectEqualSlices(u8, &expected, &got_double.to_bytes());
}

test "upstream vector: Orchard note encryption ECDH shared secret" {
    const testing = std.testing;

    // From zcash-test-vectors/orchard_note_encryption.py (vector 0).
    const pk_d_bytes = [32]u8{
        0x08, 0xdd, 0x8e, 0xbd, 0x7d, 0xe9, 0x2a, 0x68,
        0xe5, 0x86, 0xa3, 0x4d, 0xb8, 0xfe, 0xa9, 0x99,
        0xef, 0xd2, 0x01, 0x6f, 0xae, 0x76, 0x75, 0x0a,
        0xfa, 0xe7, 0xee, 0x94, 0x16, 0x46, 0xbc, 0xb9,
    };
    const esk_bytes = [32]u8{
        0x4e, 0x8e, 0x30, 0xf4, 0xe9, 0x8f, 0xce, 0xfa,
        0xc2, 0x54, 0x6c, 0x30, 0x41, 0xd5, 0xed, 0xef,
        0x29, 0xfc, 0x0d, 0xc4, 0xc1, 0x02, 0x6d, 0xf7,
        0x4d, 0x6c, 0x42, 0x5f, 0x4b, 0xcc, 0x16, 0x32,
    };
    const expected_secret = [32]u8{
        0xb4, 0x7b, 0x48, 0xfa, 0x78, 0x67, 0x0e, 0x55,
        0xd2, 0xce, 0x09, 0xb6, 0x4c, 0xef, 0x7e, 0x2f,
        0xdd, 0x0e, 0x7b, 0x31, 0xa8, 0x84, 0x09, 0x35,
        0x4c, 0x0c, 0x7c, 0x48, 0x13, 0xfe, 0xff, 0xa0,
    };

    const pk_d = try Point.from_bytes_non_identity(pk_d_bytes);
    const esk = try Fq.from_bytes(esk_bytes);
    try testing.expectEqualSlices(u8, &expected_secret, &pk_d.mul(esk).to_bytes());
}

test "mainnet block 1687121 Orchard SpendAuth and Binding signatures" {
    const testing = std.testing;

    // First Zcash mainnet Orchard-to-Orchard transaction (block 1,687,121, tx index 3).
    const sighash = test_hex_decode(
        32,
        "500796ad6631a00be529783ec01bb3e3c30f0e4b20dfd5a654c79073e5c3a71f",
    );
    const cv0 = try Point.from_bytes(test_hex_decode(
        32,
        "1e47aa4eadbd33ccd480e432c39f7510c78e49e31f9d13cc09fff7428c09b600",
    ));
    const cv1 = try Point.from_bytes(test_hex_decode(
        32,
        "adbfd4f0e9d2582fbea9c4045abbe6439e48427f3f8cc5d277125c63d73cfb3a",
    ));
    const rk0 = test_hex_decode(
        32,
        "6e7a3d7099777adc909db50d11f87615df309407d3460d2b2924385d39ff338b",
    );
    const rk1 = test_hex_decode(
        32,
        "8322fdd3fea960c5183d0710c4e9a4222a17e798dc7a0f16e81997899ccbb5ae",
    );
    const sig0 = test_hex_decode(
        64,
        "6843d349ee4a421331eabfd364fdca35404c17783250b0561f64fa9bbd9b6ca2" ++
            "cbcc1657bcc81f1b5fc00f888a419aaafcb41af6386294e7e9038221136dd22a",
    );
    const sig1 = test_hex_decode(
        64,
        "e08375b16c1d5d598a8c3ed08ec162af5ba6c493cefb2861438b9e62e5b88e0e" ++
            "b2a6ef5b2613fcb401b7cef7cf4498f9290fc1539987edd34ac41c7f520ab80f",
    );
    const bsig = test_hex_decode(
        64,
        "126edc593023060958ce621e7994abbf203128b0dd9329a69ad4defffd7042a8" ++
            "1163cda85827bc88097b3f88c13d0c8617461997e7acc8d9604b40bc3305621b",
    );

    // SpendAuth verifications pass and reject cross-domain / tampered sighash.
    try verify(.spend, rk0, sig0, &sighash);
    try verify(.spend, rk1, sig1, &sighash);
    try testing.expectError(error.InvalidSignature, verify(.binding, rk0, sig0, &sighash));

    var bad_hash = sighash;
    bad_hash[0] ^= 0x01;
    try testing.expectError(error.InvalidSignature, verify(.spend, rk0, sig0, &bad_hash));

    // Binding verification key: bvk = cv0 + cv1 - [valueBalance]V (valueBalance = 1,000,000).
    const val_term = Point.value_commit_v_base.mul(Fq.from_u64(1_000_000));
    const bvk = cv0.add(cv1).sub(val_term).to_bytes();
    try verify(.binding, bvk, bsig, &sighash);
    try testing.expectError(error.InvalidSignature, verify(.spend, bvk, bsig, &sighash));
    try testing.expectError(error.InvalidSignature, verify(.binding, bvk, bsig, &bad_hash));
}

test "RedPallas identity key, malformed encodings, and message length bounds" {
    const testing = std.testing;

    const id_key = [_]u8{0} ** 32;
    const zero_sig = [_]u8{0} ** 64;

    // §5.4.7: canonical identity key with (R = O, s = 0) satisfies [0]B == O + [c]O.
    try verify(.spend, id_key, zero_sig, "msg");
    try verify(.binding, id_key, zero_sig, "msg");

    var bad_s_sig = zero_sig;
    bad_s_sig[32] = 1;
    try testing.expectError(error.InvalidSignature, verify(.spend, id_key, bad_s_sig, "msg"));
    try testing.expectError(error.InvalidSignature, verify(.binding, id_key, bad_s_sig, "msg"));

    // Non-canonical identity key [0..0, 0x80] and x >= p rejected as MalformedVerificationKey.
    var bad_id_key = [_]u8{0} ** 32;
    bad_id_key[31] = 0x80;
    try testing.expectError(
        error.MalformedVerificationKey,
        verify(.spend, bad_id_key, zero_sig, ""),
    );
    try testing.expectError(
        error.MalformedVerificationKey,
        verify(.binding, [_]u8{0xff} ** 32, zero_sig, ""),
    );

    // Non-identity key rejects (R = O, s = 0), malformed R, and s >= q.
    const valid = test_make_signature(.spend, Fq.from_u64(7), Fq.from_u64(19), "hello");
    try verify(.spend, valid.key, valid.sig, "hello");
    try testing.expectError(error.InvalidSignature, verify(.spend, valid.key, zero_sig, "hello"));

    var bad_r = valid.sig;
    bad_r[0..32].* = bad_id_key;
    try testing.expectError(error.InvalidSignature, verify(.spend, valid.key, bad_r, "hello"));

    var bad_s_q = valid.sig;
    bad_s_q[32..64].* = write_limbs_le(Fq.modulus_limbs);
    try testing.expectError(error.InvalidSignature, verify(.spend, valid.key, bad_s_q, "hello"));

    // Message length boundaries including BLAKE2b 128-byte block edges and message_len_max.
    const StaticBuf = struct {
        var oversized: [message_len_max + 1]u8 = [_]u8{0} ** (message_len_max + 1);
    };
    const lengths = [_]u32{ 0, 1, 32, 63, 64, 65, 127, 128, 129, 4096, message_len_max };
    for (lengths) |len| {
        const msg = StaticBuf.oversized[0..len];
        const pair = test_make_signature(.binding, Fq.from_u64(11), Fq.from_u64(23), msg);
        try verify(.binding, pair.key, pair.sig, msg);
    }
    try testing.expectError(
        error.MessageTooLong,
        verify(.spend, valid.key, valid.sig, StaticBuf.oversized[0 .. message_len_max + 1]),
    );
}

test "seeded property test: Fp and Fq field axioms and sqrt" {
    const testing = std.testing;
    var rng = TestRng{ .state = 0x5a63_6173_6850_616c };

    var iter: u32 = 0;
    while (iter < 64) : (iter += 1) {
        const a = rng.next_fp();
        const b = rng.next_fp();
        const c = rng.next_fp();

        try testing.expect(a.add(b).eql(b.add(a)));
        try testing.expect(a.add(b).add(c).eql(a.add(b.add(c))));
        try testing.expect(a.mul(b).eql(b.mul(a)));
        try testing.expect(a.mul(b.add(c)).eql(a.mul(b).add(a.mul(c))));
        try testing.expect(a.add(b).sub(b).eql(a));
        try testing.expect(a.add(a.neg()).is_zero());

        if (!a.is_zero()) {
            const inv = a.invert().?;
            try testing.expect(a.mul(inv).eql(Fp.one));
        }

        const sq = a.square();
        const root = sq.sqrt().?;
        try testing.expect(root.eql(a) or root.eql(a.neg()));

        const qa = rng.next_fq();
        const qb = rng.next_fq();
        const qc = rng.next_fq();
        try testing.expect(qa.mul(qb.add(qc)).eql(qa.mul(qb).add(qa.mul(qc))));
        try testing.expect(qa.add(qb).sub(qb).eql(qa));
        const q_root = qa.square().sqrt().?;
        try testing.expect(q_root.eql(qa) or q_root.eql(qa.neg()));
    }
}

test "seeded property test: curve group law and scalar linearity" {
    const testing = std.testing;
    var rng = TestRng{ .state = 0x7061_6c6c_6173_4772 };

    var iter: u32 = 0;
    while (iter < 24) : (iter += 1) {
        const s0 = rng.next_fq();
        const s1 = rng.next_fq();
        const p0 = Point.spend_auth_base.mul(s0);
        const p1 = Point.binding_base.mul(s1);

        // Commutativity, mixed addition, negation, canonical encoding round-trip.
        const sum = p0.add(p1);
        try testing.expect(sum.eql(p1.add(p0)));
        try testing.expect(sum.eql(p0.add_affine(p1.to_affine())));
        try testing.expect(sum.sub(p1).eql(p0));

        const decoded = try Point.from_bytes(sum.to_bytes());
        try testing.expect(decoded.eql(sum));

        // Scalar linearity and simultaneous double scalar multiplication.
        const k0 = rng.next_fq();
        const k1 = rng.next_fq();
        try testing.expect(p0.mul(k0.add(k1)).eql(p0.mul(k0).add(p0.mul(k1))));
        try testing.expect(p0.mul(k0).mul(k1).eql(p0.mul(k0.mul(k1))));
        try testing.expect(Point.mul_double(p0, k0, p1, k1).eql(p0.mul(k0).add(p1.mul(k1))));
    }
}

test "seeded property test: RedPallas verify and single-bit mutation rejection" {
    const testing = std.testing;
    var rng = TestRng{ .state = 0x5265_6450_616c_6c61 };
    var msg_buf: [260]u8 = undefined;

    var iter: u32 = 0;
    while (iter < 24) : (iter += 1) {
        const kind: Kind = if ((iter & 1) == 0) .spend else .binding;
        const other_kind: Kind = if (kind == .spend) .binding else .spend;
        var sk = rng.next_fq();
        if (sk.is_zero()) sk = Fq.one;
        const nonce = rng.next_fq();

        const msg_len: u32 = @intCast(rng.next_u64() % 260);
        rng.fill_bytes(msg_buf[0..msg_len]);
        const msg = msg_buf[0..msg_len];

        const pair = test_make_signature(kind, sk, nonce, msg);
        try verify(kind, pair.key, pair.sig, msg);
        try testing.expectError(
            error.InvalidSignature,
            verify(other_kind, pair.key, pair.sig, msg),
        );

        // Mutate one byte in key -> either MalformedVerificationKey or InvalidSignature.
        var bad_key = pair.key;
        bad_key[@intCast(rng.next_u64() % 32)] ^= 0x01;
        const key_err = if (Point.from_bytes(bad_key)) |_|
            error.InvalidSignature
        else |_|
            error.MalformedVerificationKey;
        try testing.expectError(key_err, verify(kind, bad_key, pair.sig, msg));

        // Mutate one byte in signature R or s -> InvalidSignature.
        var bad_sig = pair.sig;
        bad_sig[@intCast(rng.next_u64() % 64)] ^= 0x01;
        try testing.expectError(error.InvalidSignature, verify(kind, pair.key, bad_sig, msg));

        // Mutate message (flip a byte or append a byte if empty) -> InvalidSignature.
        if (msg_len > 0) {
            const flip_idx: u32 = @intCast(rng.next_u64() % msg_len);
            msg_buf[flip_idx] ^= 0x80;
            try testing.expectError(error.InvalidSignature, verify(kind, pair.key, pair.sig, msg));
        } else {
            const non_empty = [_]u8{0x01};
            try testing.expectError(
                error.InvalidSignature,
                verify(kind, pair.key, pair.sig, &non_empty),
            );
        }
    }
}

test "truncated and oversized wire slices fail closed" {
    const testing = std.testing;
    const valid = test_make_signature(.spend, Fq.from_u64(5), Fq.from_u64(13), "slice-test");
    const buf = [_]u8{0} ** 65;

    for ([_]u32{ 0, 1, 16, 31, 33, 64 }) |bad_len| {
        try testing.expectError(error.InvalidLength, Fp.from_slice(buf[0..bad_len]));
        try testing.expectError(error.InvalidLength, Fq.from_slice(buf[0..bad_len]));
        try testing.expectError(error.InvalidLength, Affine.from_slice(buf[0..bad_len]));
        try testing.expectError(error.InvalidLength, Point.from_slice(buf[0..bad_len]));
        try testing.expectError(
            error.InvalidLength,
            Point.from_slice_non_identity(buf[0..bad_len]),
        );
        try testing.expectError(
            error.MalformedVerificationKey,
            verify_slices(.spend, buf[0..bad_len], &valid.sig, "slice-test"),
        );
    }
    for ([_]u32{ 0, 1, 32, 63, 65 }) |bad_sig_len| {
        try testing.expectError(
            error.InvalidSignature,
            verify_slices(.spend, &valid.key, buf[0..bad_sig_len], "slice-test"),
        );
    }

    try verify_slices(.spend, &valid.key, &valid.sig, "slice-test");
    const pt = try Point.from_slice_non_identity(&valid.key);
    try testing.expectEqualSlices(u8, &valid.key, &pt.to_bytes());
}

test "RedPallas zero-nonce, max-scalar s = q - 1, and non-canonical s boundaries" {
    const testing = std.testing;

    // Non-identity key with zero nonce (R = O, s = c * sk) is valid per §5.4.7.
    const zero_r = test_make_signature(.spend, Fq.from_u64(42), Fq.zero, "zero-nonce");
    try testing.expectEqualSlices(u8, &([_]u8{0} ** 32), zero_r.sig[0..32]);
    try verify(.spend, zero_r.key, zero_r.sig, "zero-nonce");
    try testing.expectError(
        error.InvalidSignature,
        verify(.spend, zero_r.key, zero_r.sig, "zero-nonce!"),
    );

    // Exact maximum canonical scalar s = q - 1 verifies; s = q and s = q + 1 fail.
    const q_minus_1 = Fq.zero.sub(Fq.one);
    const max_s = test_make_signature(.binding, Fq.zero, q_minus_1, "max-scalar");
    try verify(.binding, max_s.key, max_s.sig, "max-scalar");

    var at_q = max_s.sig;
    at_q[32..64].* = write_limbs_le(Fq.modulus_limbs);
    try testing.expectError(
        error.InvalidSignature,
        verify(.binding, max_s.key, at_q, "max-scalar"),
    );

    var over_q = max_s.sig;
    over_q[32..64].* = write_limbs_le(limbs_from_u256(fq_modulus + 1));
    try testing.expectError(
        error.InvalidSignature,
        verify(.binding, max_s.key, over_q, "max-scalar"),
    );

    var msb_set = max_s.sig;
    msb_set[63] |= 0x80;
    try testing.expectError(
        error.InvalidSignature,
        verify(.binding, max_s.key, msb_set, "max-scalar"),
    );
}

test "exhaustive per-byte bit-flip rejection on mainnet SpendAuth vector" {
    const testing = std.testing;

    const sighash = test_hex_decode(
        32,
        "500796ad6631a00be529783ec01bb3e3c30f0e4b20dfd5a654c79073e5c3a71f",
    );
    const rk0 = test_hex_decode(
        32,
        "6e7a3d7099777adc909db50d11f87615df309407d3460d2b2924385d39ff338b",
    );
    const sig0 = test_hex_decode(
        64,
        "6843d349ee4a421331eabfd364fdca35404c17783250b0561f64fa9bbd9b6ca2" ++
            "cbcc1657bcc81f1b5fc00f888a419aaafcb41af6386294e7e9038221136dd22a",
    );
    try verify(.spend, rk0, sig0, &sighash);

    var i: u32 = 0;
    while (i < 32) : (i += 1) {
        var bad_key = rk0;
        bad_key[i] ^= 0x01;
        try testing.expect(std.meta.isError(verify(.spend, bad_key, sig0, &sighash)));

        var bad_msg = sighash;
        bad_msg[i] ^= 0x01;
        try testing.expectError(error.InvalidSignature, verify(.spend, rk0, sig0, &bad_msg));
    }
    var j: u32 = 0;
    while (j < 64) : (j += 1) {
        var bad_sig = sig0;
        bad_sig[j] ^= 0x01;
        try testing.expectError(error.InvalidSignature, verify(.spend, rk0, bad_sig, &sighash));
    }
}

test "GroupHash_P hash_to_curve matches normative Orchard and pasta_curves vectors" {
    const testing = std.testing;

    // Orchard fixed basepoints (§5.4.9.8 / sensei-shared/generators.rs).
    try testing.expect((try hash_to_curve("z.cash:Orchard", "G")).eql(Point.spend_auth_base));
    try testing.expect((try hash_to_curve("z.cash:Orchard-cv", "r")).eql(Point.binding_base));
    try testing.expect(
        (try hash_to_curve("z.cash:Orchard-cv", "v")).eql(Point.value_commit_v_base),
    );

    // Sinsemilla MerkleCRH Q generator and S[0] generator.
    const merkle_q = try hash_to_curve("z.cash:SinsemillaQ", "z.cash:Orchard-MerkleCRH");
    const merkle_q_expected = Affine{
        .x = Fp.from_u256_comptime(
            0x1616d29663a818b9a00f365aef890e99c9beb955c08d1070f8b9c7f97f29c6a0,
        ),
        .y = Fp.from_u256_comptime(
            0x358642a3e3af20992dc4f23e4fa35979e21c96ea0574159686e9aece25f2ea62,
        ),
        .infinity = false,
    };
    try testing.expect(merkle_q.to_affine().eql(merkle_q_expected));

    const s0 = try hash_to_curve("z.cash:SinsemillaS", &[_]u8{ 0, 0, 0, 0 });
    const s0_expected = Affine{
        .x = Fp.from_u256_comptime(
            0x0db5218be6881f0f1431d4ea7d4afc7b29a05bafbede62b55a91eb912044ea5f,
        ),
        .y = Fp.from_u256_comptime(
            0x2f0f40c2f152a01c9caf66298493d5d0944a041c2e65ba0117c24f76bf8e6483,
        ),
        .infinity = false,
    };
    try testing.expect(s0.to_affine().eql(s0_expected));

    // pasta_curves::pallas::test_hash_to_curve vector.
    const pasta_pt = try hash_to_curve("z.cash:test", "Trans rights now!");
    const pasta_expected = Point{
        .x = Fp.from_u256_comptime(
            0x36a6e3a9c50b7b6540cb002c977c82f37f8a875fb51eb35327ee1452e6ce7947,
        ),
        .y = Fp.from_u256_comptime(
            0x01da3b4403d73252f2d7e9c19bc23dc6a080f2d02f8262fca4f7e3d756ac6a7c,
        ),
        .z = Fp.from_u256_comptime(
            0x1d48103df8fcbb70d1809c1806c95651dd884a559fec0549658537ce9d94bed9,
        ),
    };
    try testing.expect(pasta_pt.eql(pasta_expected));

    // Oversized domain rejected fail-closed.
    const long_domain = [_]u8{'a'} ** 228;
    try testing.expectError(error.DomainTooLong, hash_to_curve(&long_domain, "x"));
}

test "hash_to_curve_batch_u32 matches single hash_to_curve across chunk boundary" {
    const testing = std.testing;
    var batch: [70]Affine = undefined;
    try hash_to_curve_batch_u32("z.cash:SinsemillaS", &batch);

    for ([_]u32{ 0, 1, 17, 63, 64, 65, 69 }) |idx| {
        var msg: [4]u8 = undefined;
        std.mem.writeInt(u32, &msg, idx, .little);
        const expected = (try hash_to_curve("z.cash:SinsemillaS", &msg)).to_affine();
        try testing.expect(batch[idx].eql(expected));
    }
}

test "double_and_add_incomplete matches two incomplete additions on small multiples" {
    const testing = std.testing;
    const Helper = struct {
        fn incomplete_add(a: ?Point, b: ?Point) ?Point {
            const pa = a orelse return null;
            const pb = b orelse return null;
            if (pa.is_identity() or pb.is_identity()) return null;
            if (pa.eql(pb) or pa.eql(pb.neg())) return null;
            return pa.add(pb);
        }
    };

    var pts: [24]Point = undefined;
    var affs: [24]Affine = undefined;
    var scratch: [24]Fp = undefined;
    var k: u32 = 0;
    while (k < 24) : (k += 1) {
        pts[k] = Point.generator.mul(Fq.from_u64(k));
    }
    Point.batch_normalize(&pts, &affs, &scratch);

    var pi: u32 = 0;
    while (pi < 24) : (pi += 1) {
        var qi: u32 = 0;
        while (qi < 24) : (qi += 1) {
            const expected = Helper.incomplete_add(
                Helper.incomplete_add(pts[pi], pts[qi]),
                pts[pi],
            );
            const actual = pts[pi].double_and_add_incomplete(affs[qi]);
            if (expected) |exp| {
                try testing.expect(actual != null);
                try testing.expect(actual.?.eql(exp));
                try testing.expect(actual.?.to_x().eql(exp.to_affine().x));
            } else {
                try testing.expect(actual == null);
            }
        }
    }
}

test "Pasta byte corrections agree with Tonelli-Shanks for both fields" {
    const testing = std.testing;
    var prng = std.Random.DefaultPrng.init(0xe11e_4ca7_f09a_db31);
    inline for (.{ Fp, Fq }) |F| {
        var raw: [64]u8 = undefined;
        var power = F.root_of_unity;
        // Visit all 256 projections in each position, including every odd
        // low digit (non-residue) and carries through three higher bytes.
        for (0..4) |_| {
            var b = F.one;
            for (0..256) |_| {
                const expected = F.tonelli_shanks_loop(F.one, b);
                const found = F.correct(F.one, b);
                try testing.expectEqual(expected, found);
                b = b.mul(power);
            }
            power = b;
        }
        try testing.expectEqual(F.one, power);
        for (0..128) |_| {
            prng.random().bytes(&raw);
            const x = F.from_bytes_wide(raw);
            if (x.is_zero()) continue;
            const y = x.sqrt_or_nonsquare();
            const check = if (y.is_square) x else x.mul(F.generator_elem);
            try testing.expectEqual(check, y.root.square());
            try testing.expectEqual(y.is_square, x.sqrt() != null);
        }
    }
}

test "Pallas endomorphism, identity, opposite terms and boundary scalars" {
    const glv = Point.glv;
    const beta = Fp.from_u256_comptime(glv.beta);
    const lambda = Fq.from_u256_comptime(glv.lambda);
    const bases = [_]Point{ Point.generator, Point.spend_auth_base, Point.binding_base };
    for (bases) |p| {
        const image = Point{ .x = p.x.mul(beta), .y = p.y, .z = p.z };
        try std.testing.expect(p.mul(lambda).eql(image));
        const minus = Fq.one.neg();
        try std.testing.expect(Point.mul_double(p, minus, Point.identity, lambda).eql(p.neg()));
        try std.testing.expect(Point.mul_double(Point.identity, minus, p, lambda).eql(image));
        try std.testing.expect(Point.mul_double(p, lambda, p.neg(), lambda).is_identity());
        try std.testing.expect(Point.mul_double(p, Fq.zero, p, Fq.zero).is_identity());
        try std.testing.expect(Point.mul_double(p, Fq.one, p, Fq.one).eql(p.double()));
        try std.testing.expect(Point.mul_double(p, minus, p, Fq.one).is_identity());
    }
}

test {
    _ = @import("field_arith.zig");
    _ = @import("pallas_fast.zig");
    _ = @import("simd_field.zig");
}
