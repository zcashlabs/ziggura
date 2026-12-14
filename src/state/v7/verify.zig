//! Version 7 authorization checks shared by serial execution and the fixed worker pool.
//! The caller resolves the coins once. Scripts and transaction bytes remain immutable
//! through completion of every check. The worker never reads or writes the ledger.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const bridge = @import("bridge.zig");
const pq = @import("post_quantum.zig");
const auth = @import("authorization.zig");
const v7 = @import("../../chain/root.zig").v7;
const sighash = @import("../../consensus/root.zig").sighash;
const script = @import("../../consensus/root.zig").script;

pub const Error = bridge.Error || pq.Error || auth.Error;
pub const max_tx_inputs: u32 = c.max_block / 40;

pub const Workspace = struct {
    legacy_script: script.Workspace,
    pq_script: pq.ScriptWorkspace,
    shielded: auth.ShieldedWorkspace,
    legacy_coins: [max_tx_inputs]sighash.Coin,
    pq_coins: [max_tx_inputs]v7.PqSpent,

    pub fn init(self: *Workspace) void {
        comptime assert(max_tx_inputs == c.max_block / 40);
        comptime assert(@sizeOf(sighash.Coin) <= 32);
        self.shielded.init();
    }
};

pub fn verify(
    t: *const bridge.V7Tx,
    work: *Workspace,
    legacy_count: u32,
    pq_count: u32,
) Error!void {
    assert(legacy_count == t.view.transparent.input_count);
    assert(pq_count == t.view.transparent.pq_input_count);
    const has_shielded = t.requirements.has_any_shielded();
    if (legacy_count == 0 and pq_count == 0 and !has_shielded) return;

    const legacy_coins = work.legacy_coins[0..legacy_count];
    const pq_coins = work.pq_coins[0..pq_count];
    const prepared = try bridge.PreparedV7Sighash.init_coins(t, legacy_coins, pq_coins);

    if (legacy_count > 0) {
        var iter = try t.legacy_input_iter();
        var pos: u32 = 0;
        while (try iter.next()) |inp| : (pos += 1) {
            try bridge.verify_v7_legacy_input(
                &work.legacy_script,
                t,
                &prepared,
                inp,
                legacy_coins[pos],
            );
        }
        assert(pos == legacy_count);
    }
    if (pq_count > 0) {
        var pq_iter = try t.prepare_pq_spends(&prepared, pq_coins);
        var pos: u32 = 0;
        while (try pq_iter.next()) |req| : (pos += 1) {
            try pq.verify_pq_spend(&work.pq_script, t, req);
        }
        assert(pos == pq_count);
    }
    if (has_shielded) {
        try auth.verify_all_shielded(&work.shielded, t, &prepared);
    }
}
