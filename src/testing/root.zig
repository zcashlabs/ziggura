//! Test infrastructure and shared fixtures. The node does not depend on test suites.

comptime {
    if (!@import("builtin").is_test) @compileError("test helpers cannot enter a node build");
}

pub const reference = @import("../audit/root.zig").reference;
pub const inventory = @import("inventory.zig");
pub const orchard_recovery_vectors = @import("crypto/orchard_recovery_vectors.zig");
pub const pages = @import("pages.zig");
pub const sapling_recovery_vectors = @import("crypto/sapling_recovery_vectors.zig");
pub const secp_fixture = @import("../sim/root.zig").secp_fixture;
pub const sprout_vectors = @import("crypto/sprout_vectors.zig");
pub const subtree_vectors = @import("subtree_vectors.zig");
pub const v7_admission_fixture = @import("../sim/root.zig").v7_fixture;
pub const v7_builder = @import("v7_builder.zig");

test {
    _ = @import("crypto/halo_circuit_vectors.zig");
    _ = @import("crypto/root.zig");
    _ = @import("early_chain_test.zig");
    _ = @import("epoch_vectors.zig");
    _ = inventory;
    _ = @import("signed_vectors.zig");
}
