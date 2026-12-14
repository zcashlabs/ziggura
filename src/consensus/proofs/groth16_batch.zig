//! Random linear combination of Groth16 equations for a single verifying key.
//! Each batch owns its proof terms and draws fresh coefficients from a private
//! worker CSPRNG. This follows the Bellman prepared verifier in
//! common/crates/bellman/src/groth16/verifier/batch.rs (MIT OR Apache-2.0).
const std = @import("std");
const assert = std.debug.assert;
const bls = @import("../../crypto/root.zig").bls12;
const vk = @import("groth16_vk.zig");
const g1 = bls.weighted;
const Fr = bls.Fr;

pub const capacity = g1.capacity;
pub const Random = std.Random.DefaultCsprng;

pub fn Statement(comptime n: u32) type {
    comptime assert(n == 5 or n == 7);
    return struct {
        inputs: [n]Fr,
        proof: *const [vk.proof_size]u8,
    };
}

const Terms = struct {
    a: [capacity]bls.G1Projective,
    b: [capacity]bls.G2Affine,
    c: [capacity]bls.G1Affine,
    weights: [capacity]u128,

    fn coefficients(self: *Terms, random: *Random, count: u32) bool {
        assert(count >= 2 and count <= capacity);
        // Only one term per independent equation may have a unit coefficient.
        self.weights[0] = 1;
        random.fill(std.mem.sliceAsBytes(self.weights[1..count]));
        for (self.weights[1..count]) |value| {
            if (value == 0) return false;
        }
        assert(self.weights[0] == 1);
        return true;
    }

    fn variables(self: *const Terms, count: u32) bls.MillerLoopResult {
        assert(count >= 2 and count <= capacity);
        var affine: [capacity]bls.G1Affine = undefined;
        var pairs: [capacity]bls.Pair = undefined;
        g1.normalize(self.a[0..count], affine[0..count]);
        for (pairs[0..count], 0..) |*pair, i| {
            assert(!affine[i].infinity and !self.b[i].infinity);
            pair.* = .{ .p = &affine[i], .q = &self.b[i] };
        }
        return bls.multi_miller_loop(pairs[0..count]);
    }
};

/// A malformed encoding, an identity point or a failed batch never authorizes
/// an item. Repeat the individual equations in wire order for a precise error.
pub fn verify(
    comptime n: u32,
    key: *const vk.PreparedKey(n + 1),
    statements: []const Statement(n),
    random: ?*Random,
) vk.Error!void {
    assert(statements.len >= 1 and statements.len <= capacity);
    assert(key.ic.len == n + 1);
    if (random) |rng| {
        if (statements.len >= 2 and combined(n, key, statements, rng)) return;
    }
    for (statements) |*item| try key.verify(item.proof, &item.inputs);
}

pub fn combined(
    comptime n: u32,
    key: *const vk.PreparedKey(n + 1),
    statements: []const Statement(n),
    random: *Random,
) bool {
    assert(statements.len >= 2 and statements.len <= capacity);
    const count: u32 = @intCast(statements.len);
    var terms: Terms = undefined;
    if (!terms.coefficients(random, count)) return false;
    var scalars: [n + 1]Fr = @splat(Fr.zero);
    for (statements, 0..) |*item, i| {
        const proof = vk.decode_non_identity_proof(item.proof) catch return false;
        const z = terms.weights[i];
        assert(z != 0);
        const scalar = Fr.from_raw_unchecked(.{ @truncate(z), @truncate(z >> 64), 0, 0 });
        scalars[0] = scalars[0].add(&scalar);
        for (scalars[1..], &item.inputs) |*sum, *x| sum.* = sum.add(&x.mul(&scalar));
        terms.a[i] = g1.scale(&proof.a, z);
        terms.b[i] = proof.b;
        terms.c[i] = proof.c;
    }
    // Π e(z_i A_i, B_i) · e(Σ z_i Ψ_i, -γ) · e(Σ z_i C_i, -δ) = e(α, β)^Σz_i.
    const delta = g1.sum(terms.c[0..count], terms.weights[0..count]).to_affine();
    const gamma = g1.public_inputs(&key.ic, &scalars).to_affine();
    const fixed = bls.multi_miller_loop_prepared(&.{
        .{ .p = &gamma, .q = &key.neg_gamma_g2 },
        .{ .p = &delta, .q = &key.neg_delta_g2 },
    });
    const check = fixed.mul(&terms.variables(count)).final_exponentiation();
    assert(!scalars[0].is_zero());
    return check.eql(&key.alpha_g1_beta_g2.pow_fr(&scalars[0]));
}
