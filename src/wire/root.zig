//! Peer message formats and block coding. These modules own no peer or ledger state.
pub const legacy = @import("legacy.zig");
pub const v2 = @import("v2/root.zig");
pub const tx_relay = @import("v2/tx_relay.zig");
pub const discovery = @import("discovery/root.zig");
pub const propagation = @import("propagation/root.zig");

test {
    _ = legacy;
    _ = v2;
    _ = tx_relay;
    _ = discovery;
    _ = propagation;
}
