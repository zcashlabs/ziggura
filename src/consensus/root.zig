//! Block and transaction checks over explicit inputs, including proof verification.

pub const authorization = @import("authorization.zig");
pub const bctv14 = @import("proofs/bctv14.zig");
pub const block = @import("block.zig");
pub const block_transaction = @import("block_transaction.zig");
pub const checkpoints = @import("checkpoints.zig");
pub const difficulty = @import("difficulty.zig");
pub const equihash_solver = @import("equihash_solver.zig");
pub const funding = @import("rewards/funding.zig");
pub const groth16 = @import("proofs/groth16.zig");
pub const headers = @import("headers.zig");
pub const history = @import("history.zig");
pub const orchard_auth = @import("shielded/orchard_auth.zig");
pub const orchard_recovery = @import("shielded/orchard_recovery.zig");
pub const orchard_tree = @import("trees/orchard.zig");
pub const pow = @import("pow.zig");
pub const sapling_auth = @import("shielded/sapling_auth.zig");
pub const sapling_recovery = @import("shielded/sapling_recovery.zig");
pub const sapling_tree = @import("trees/sapling.zig");
pub const script = @import("transparent/script.zig");
pub const sighash = @import("transparent/sighash.zig");
pub const sigops = @import("transparent/sigops.zig");
pub const sprout = @import("shielded/sprout.zig");
pub const sprout_ed25519 = @import("shielded/sprout_ed25519.zig");
pub const sprout_tree = @import("trees/sprout.zig");
pub const subsidy = @import("rewards/subsidy.zig");

test {
    _ = bctv14;
    _ = checkpoints;
    _ = @import("checkpoints_proptest_test.zig");
    _ = equihash_solver;
    _ = funding;
    _ = sprout;
    _ = sprout_ed25519;
    _ = script;
    _ = sigops;
    _ = sprout_tree;
    _ = @import("trees/summary_proptest_test.zig");
}
