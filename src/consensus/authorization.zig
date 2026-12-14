//! The gate between resolved transaction inputs and a publishable state.
//! Compute common sighash components once. Preserve prevout order across checks.
//! Never allow an opcode such as OP_NOT to negate an unavailable verification.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../common/root.zig").codec;
const tx = @import("../chain/root.zig").transaction;
const script = @import("transparent/script.zig");
const rules = @import("../chain/root.zig").rules;
const sighash = @import("transparent/sighash.zig");
const secp = @import("../crypto/root.zig").secp256k1;
const actions = @import("shielded/orchard_auth.zig");
const sapling = @import("shielded/sapling_auth.zig");
const decrypt = @import("shielded/sapling_recovery.zig");
const recover = @import("shielded/orchard_recovery.zig");
const groth = @import("proofs/groth16.zig");
const bctv = @import("proofs/bctv14.zig");
const sprout = @import("shielded/sprout.zig");
const keys = @import("../crypto/root.zig").keys;
const halo = @import("../crypto/root.zig").halo2;
const max_actions = @import("../crypto/root.zig").queries.max_actions;

pub const Error = script.Error || tx.Error || sighash.Error || keys.Error || halo.Error ||
    sapling.Error || actions.Error || groth.Error || bctv.Error || sprout.Error ||
    decrypt.Error || recover.Error || error{
    UnsupportedJoinSplit,
};
pub const Coin = sighash.Coin;
pub const Workspace = struct {
    machine: script.Workspace,
    coins: [c.max_block / 41]Coin,
    groth_keys: groth.Keys,
    bctv_keys: bctv.Keys,
    prover_inputs: [max_actions]halo.Statement,
    proofs: halo.Verifier,

    pub fn init(self: *Workspace) void {
        comptime assert(max_actions == 330);
        comptime assert(@sizeOf(halo.Statement) == 320);
        self.proofs.init();
        self.groth_keys.initialized = false;
        self.bctv_keys.initialized = false;
    }

    fn verify_actions(
        self: *Workspace,
        active: rules.Epoch,
        pool: actions.Pool,
        bundle: *const tx.Actions,
        hash: c.Hash,
    ) Error!void {
        if (bundle.count == 0) return;
        if (bundle.count > max_actions) return error.InvalidActionCount;
        const version: halo.Version = if (active.at_least(.nu6_3))
            .post_nu6_3
        else if (active == .nu6_2) .fixed else .insecure;
        try actions.verify(bundle, hash);
        const inputs = self.prover_inputs[0..bundle.count];
        for (inputs, 0..) |*item, position| {
            const post = version == .post_nu6_3;
            item.* = try actions.statement(bundle, @intCast(position), pool, post);
        }
        assert(inputs.len > 0);
        const proofs = &self.proofs;
        try proofs.check(version, inputs, bundle.proof);
        assert(proofs.loaded == version);
    }
};

const Request = struct {
    transaction: *const tx.Tx,
    prepared: *const sighash.Prepared,
    coins: []const Coin,
    position: u32 = 0,
    cursor: sighash.Cursor = .{},
    failure: ?sighash.Error = null,

    fn check(ctx: *const anyopaque, sig: []const u8, pk: []const u8, code: []const u8) bool {
        const self: *Request = @ptrCast(@alignCast(@constCast(ctx)));
        assert(sig.len <= 520);
        assert(pk.len <= 520);
        if (sig.len <= 1 or self.failure != null) return false;
        const input = sighash.Input{
            .index = self.position,
            .hash_type = sig[sig.len - 1],
            .script_code = code,
        };
        const hash = self.prepared.compute_with_cursor(
            &self.cursor,
            self.transaction,
            self.coins,
            input,
        ) catch |err| {
            self.failure = err;
            return false;
        };
        assert(self.position < self.coins.len);
        return secp.verify_digest(hash, sig[0 .. sig.len - 1], pk);
    }
};

pub fn verify(work: *Workspace, t: *const tx.Tx, active: rules.Epoch) Error!void {
    assert(t.input_count <= work.coins.len);
    assert(active.permits(t.version));
    const has_joinsplits = t.joinsplits.len > 0;
    if (has_joinsplits and (t.version < 2 or t.version > 4)) return error.MalformedBundle;
    const s = t.sapling.spend_count + t.sapling.output_count;
    const shielded = has_joinsplits or s + t.orchard.count + t.ironwood.count > 0;
    const coinbase = t.is_coinbase();
    if (coinbase and has_joinsplits) return error.CoinbaseHasJoinSplits;
    if (coinbase and !shielded) return;
    const coins = work.coins[0..if (coinbase) 0 else t.input_count];
    const prepared = try sighash.Prepared.init(t, active.branch(), coins);
    if (!coinbase) try scripts(work, t, &prepared, coins);
    if (!shielded) return;
    const hash = try prepared.compute(t, coins, null);
    try work.verify_actions(active, .orchard, &t.orchard, hash);
    try work.verify_actions(active, .ironwood, &t.ironwood, hash);
    if (has_joinsplits) try verify_joinsplits(work, t, active, hash);
    if (s > 0) {
        try sapling.verify(t, hash);
        const proof_keys = &work.groth_keys;
        if (!proof_keys.initialized) try proof_keys.init();
        try groth.verify_sapling(proof_keys, t);
        if (coinbase) {
            // ZIP 212 requires the new plaintext for coinbase even during its grace period.
            const rule: decrypt.Rule = if (active.at_least(.canopy))
                .after_zip212
            else
                .before_zip212;
            _ = try decrypt.verify(t, rule);
        }
    }
    if (coinbase) {
        _ = try recover.verify(&t.orchard, .orchard);
        _ = try recover.verify(&t.ironwood, .ironwood);
    }
}

fn verify_joinsplits(
    work: *Workspace,
    t: *const tx.Tx,
    active: rules.Epoch,
    hash: c.Hash,
) Error!void {
    assert(t.joinsplits.len > 0);
    assert(t.version >= 2 and t.version <= 4);
    const bundle = (try sprout.Bundle.from_tx(t)) orelse return error.MalformedBundle;
    _ = try bundle.summarize(active);
    if (t.version == 2) {
        // Legacy V2 JoinSplit sighash includes the 64-byte all-zero joinSplitSig placeholder.
        try sprout.verify_signature(t, active);
    } else {
        const rule = sprout.ed25519.rule_for_epoch(active);
        try sprout.verify_signature_with_digest(t, hash, rule);
    }
    if (t.version == 4) {
        const proof_keys = &work.groth_keys;
        if (!proof_keys.initialized) try proof_keys.init();
        try groth.verify_sprout(proof_keys, t);
    } else {
        const proof_keys = &work.bctv_keys;
        if (!proof_keys.initialized) try proof_keys.init();
        try bctv.verify_sprout(proof_keys, t);
    }
}

fn scripts(
    work: *Workspace,
    t: *const tx.Tx,
    prepared: *const sighash.Prepared,
    coins: []const Coin,
) Error!void {
    assert(t.input_count == coins.len);
    var req = Request{ .transaction = t, .prepared = prepared, .coins = coins };
    var inputs = try c.Reader.init(t.inputs);
    for (coins, 0..) |coin, n| {
        req.position = @intCast(n);
        const input = try tx.Input.read(&inputs);
        const passed = script.verify(&work.machine, input.script, coin.script, .{
            .ctx = &req,
            .verify = Request.check,
        }, .{ .tx_lock_time = t.lock_time, .input_sequence = input.sequence });
        if (req.failure) |err| return err;
        try passed;
    }
    assert(inputs.left() == 0);
}

const sprout_vectors = @import("../testing/root.zig").sprout_vectors;

fn build_test_v4_js(
    out: []u8,
    branch_id: u32,
    vpub_old: u64,
    vpub_new: u64,
    zip215_sig: bool,
) !tx.Tx {
    assert(branch_id != 0);
    assert(out.len >= 2048);
    const Ed = std.crypto.sign.Ed25519;
    const kp = try Ed.KeyPair.generateDeterministic(@splat(0x2a));
    var pk = kp.public_key.toBytes();
    var w = c.Writer{ .bytes = out };
    try w.int(u32, 0x8000_0004);
    try w.int(u32, tx.groups[4]);
    try w.compact(0);
    try w.compact(0);
    try w.int(u32, 0);
    try w.int(u32, 0);
    try w.int(i64, 0);
    try w.compact(0);
    try w.compact(0);
    try w.compact(1);
    var js: [sprout.joinsplit_v4_len]u8 = @splat(0);
    std.mem.writeInt(u64, js[0..8], vpub_old, .little);
    std.mem.writeInt(u64, js[8..16], vpub_new, .little);
    @memcpy(js[16..48], &sprout.tree.empty_roots[sprout.merkle_depth]);
    js[48] = 0x11;
    js[80] = 0x22;
    try w.put(&js);
    if (zip215_sig) {
        _ = std.fmt.hexToBytes(
            &pk,
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ) catch unreachable;
    }
    try w.put(&pk);
    const sig_pos = w.pos;
    var sig_bytes: [64]u8 = @splat(0);
    try w.put(&sig_bytes);
    if (zip215_sig) {
        _ = std.fmt.hexToBytes(
            out[sig_pos..][0..32],
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ) catch unreachable;
        return try tx.Tx.decode(w.written());
    }
    const unsigned = try tx.Tx.decode(w.written());
    const sh = try sprout.joinsplit_sighash(&unsigned, branch_id);
    const sig = try kp.sign(&sh, null);
    @memcpy(out[sig_pos..][0..64], &sig.toBytes());
    return try tx.Tx.decode(w.written());
}

test "real Testnet V4 block 280003 JoinSplit passes full ECDSA + Ed25519 + Groth16" {
    const work = try std.testing.allocator.create(Workspace);
    defer std.testing.allocator.destroy(work);
    work.init();

    const parsed = try tx.Tx.decode(&sprout_vectors.testnet_block_280003_tx_bytes);
    var p2pkh: [25]u8 = undefined;
    _ = try std.fmt.hexToBytes(&p2pkh, "76a914b526958de90480a754a2c7187cdd00b2a2a6263d88ac");
    work.coins[0] = .{ .value = 10_000_000_000, .script = &p2pkh };

    // Real transparent ECDSA + real Ed25519 joinSplitSig + real BLS12-381 Groth16 proof!
    try verify(work, &parsed, .sapling);

    // Wrong spent coin amount breaks ZIP 243 transparent ECDSA signature.
    work.coins[0].value = 9_999_999_999;
    try std.testing.expectError(error.EvalFalse, verify(work, &parsed, .sapling));
    work.coins[0].value = 10_000_000_000;

    // Canopy branch mismatch rejects earlier in transparent script verification.
    try std.testing.expectError(error.EvalFalse, verify(work, &parsed, .canopy));
}

test "real Mainnet V2 and V3 BCTV14 JoinSplits verify end to end and reject mutations" {
    const work = try std.testing.allocator.create(Workspace);
    defer std.testing.allocator.destroy(work);
    work.init();

    // Real Mainnet V3 Overwinter block 347,501 tx[2] (0 vin, real Ed25519 + real BCTV14 proof).
    const t_v3_ow = try tx.Tx.decode(@embedFile("../testdata/crypto/bctv14-main-347501-tx2.bin"));
    try verify(work, &t_v3_ow, .overwinter);

    // Real Mainnet V3 Overwinter block 419,199 tx[7] (0 vin, real Ed25519 + real BCTV14 proof).
    const t_v3_pre = try tx.Tx.decode(@embedFile("../testdata/crypto/bctv14-main-419199-tx7.bin"));
    try verify(work, &t_v3_pre, .overwinter);

    // Real Mainnet V2 Sprout block 396 tx[1] (OP_TRUE input stand-in, real Ed25519 + BCTV14).
    const t_v2 = try tx.Tx.decode(@embedFile("../testdata/crypto/bctv14-main-396-tx1.bin"));
    work.coins[0] = .{ .value = 14_260_000, .script = &.{0x51} };
    try verify(work, &t_v2, .sprout);

    // Mutated V3 BCTV14 proof fails closed (Ed25519 rejects proof byte tamper first).
    var bad_v3 = @embedFile("../testdata/crypto/bctv14-main-347501-tx2.bin").*;
    bad_v3[320] ^= 0x01;
    const t_bad_v3 = try tx.Tx.decode(&bad_v3);
    try std.testing.expectError(error.InvalidSignature, verify(work, &t_bad_v3, .overwinter));

    // V4 with valid Ed25519 but all-zero Groth16 proof fails at Groth16 verification.
    var buf: [4096]u8 = undefined;
    const t_bad_proof = try build_test_v4_js(&buf, rules.Epoch.canopy.branch(), 0, 100, false);
    try std.testing.expectError(error.InvalidProofEncoding, verify(work, &t_bad_proof, .canopy));

    // ZIP 211: vpub_old > 0 in Canopy fails closed inside JoinSplit verification.
    const t_zip211 = try build_test_v4_js(&buf, rules.Epoch.canopy.branch(), 100, 0, false);
    try std.testing.expectError(error.SproutPoolAddDisabled, verify(work, &t_zip211, .canopy));

    // ZIP 215 divergence: small-order joinSplitSig fails Ed25519 pre-Canopy (Heartwood),
    // but passes Ed25519 in Canopy and advances to Groth16 proof rejection.
    const t_zip215 = try build_test_v4_js(&buf, rules.Epoch.canopy.branch(), 0, 100, true);
    try std.testing.expectError(error.InvalidSignature, verify(work, &t_zip215, .heartwood));
    try std.testing.expectError(error.InvalidProofEncoding, verify(work, &t_zip215, .canopy));
}
