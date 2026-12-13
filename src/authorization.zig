//! The gate between resolved transaction inputs and a publishable state.
//! Compute common sighash components once. Preserve prevout order across checks.
//! Never allow an opcode such as OP_NOT to negate an unavailable verification.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("codec.zig");
const tx = @import("transaction.zig");
const script = @import("script.zig");
const rules = @import("rules.zig");
const sighash = @import("sighash.zig");
const secp = @import("transparent_crypto.zig");
const actions = @import("orchard_auth.zig");
const sapling = @import("sapling_auth.zig");
const decrypt = @import("sapling_recovery.zig");
const recover = @import("orchard_recovery.zig");
const groth = @import("groth16.zig");
const keys = @import("halo_keys.zig");
const halo = @import("halo.zig");
const max_actions = @import("halo_queries.zig").max_actions;

pub const Error = script.Error || tx.Error || sighash.Error || keys.Error || halo.Error ||
    sapling.Error || actions.Error || groth.Error || decrypt.Error || recover.Error || error{
    UnsupportedJoinSplit,
};
pub const Coin = sighash.Coin;
pub const Workspace = struct {
    machine: script.Workspace,
    coins: [c.max_block / 41]Coin,
    halo_keys: halo.Keys,
    groth_keys: groth.Keys,
    loaded: ?halo.Version,
    prover_inputs: [max_actions]halo.Statement,
    scratch: halo.Workspace,

    pub fn init(self: *Workspace) void {
        comptime assert(max_actions == 330);
        comptime assert(@sizeOf(halo.Statement) == 320);
        self.loaded = null;
        self.groth_keys.initialized = false;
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
        if (self.loaded != version) {
            self.loaded = null;
            try self.halo_keys.init(version);
            self.loaded = version;
        }
        const inputs = self.prover_inputs[0..bundle.count];
        for (inputs, 0..) |*item, position| {
            const post = version == .post_nu6_3;
            item.* = try actions.statement(bundle, @intCast(position), pool, post);
        }
        assert(inputs.len > 0);
        assert(self.halo_keys.version == version);
        try halo.verify(&self.scratch, &self.halo_keys, version, inputs, bundle.proof);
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
    if (t.joinsplits.len > 0) return error.UnsupportedJoinSplit;
    const s = t.sapling.spend_count + t.sapling.output_count;
    const shielded = s + t.orchard.count + t.ironwood.count > 0;
    const coinbase = t.is_coinbase();
    if (coinbase and !shielded) return;
    const coins = work.coins[0..if (coinbase) 0 else t.input_count];
    const prepared = try sighash.Prepared.init(t, active.branch(), coins);
    if (!coinbase) try scripts(work, t, &prepared, coins);
    if (!shielded) return;
    const hash = try prepared.compute(t, coins, null);
    try work.verify_actions(active, .orchard, &t.orchard, hash);
    try work.verify_actions(active, .ironwood, &t.ironwood, hash);
    if (s > 0) {
        try sapling.verify(t, hash);
        if (!work.groth_keys.initialized) try work.groth_keys.init();
        try groth.verify_sapling(&work.groth_keys, t);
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
