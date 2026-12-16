//! Peer sessions, discovery, chain synchronization and block and transaction relay.

pub const bp_mesh = @import("propagation/mesh.zig");
pub const discovery_local = @import("discovery/local.zig");
pub const discovery_session = @import("discovery/session.zig");
pub const driver = @import("legacy/driver.zig");
pub const endpoint = @import("peers/endpoint.zig");
pub const ibd = @import("ibd/root.zig");
pub const peer = @import("legacy/peer.zig");
pub const peer_book = @import("peers/book.zig");
pub const peer_discovery = @import("legacy/discovery.zig");
pub const relay_driver = @import("legacy/relay_driver.zig");
pub const sync = @import("legacy/sync.zig");
pub const sync_progress = @import("sync_progress.zig");
pub const tx_relay = @import("legacy/tx_relay.zig");
pub const v2_exchange = @import("v2/exchange/root.zig");
pub const v2_exchange_control = @import("v2/exchange/control.zig");
pub const v2_link = @import("v2/link/root.zig");
pub const v2_link_bp = @import("v2/link/bp.zig");
pub const v2_link_discovery = @import("v2/link/discovery.zig");
pub const v2_link_mux = @import("v2/link/mux.zig");
pub const v2_relay_link = @import("v2/relay/link.zig");

test {
    _ = @import("discovery/book.zig");
    _ = discovery_local;
    _ = discovery_session;
    _ = peer_discovery;
    _ = @import("legacy/driver_race_test.zig");
    _ = relay_driver;
    _ = sync;
    _ = tx_relay;
    _ = peer_book;
    _ = endpoint;
    _ = ibd;
    _ = @import("propagation/block.zig");
    _ = @import("propagation/channels.zig");
    _ = @import("propagation/mesh_test.zig");
    _ = @import("propagation/peer_test.zig");
    _ = @import("propagation/seeds.zig");
    _ = sync_progress;
    _ = @import("v2/exchange/root.zig");
    _ = v2_link;
    _ = @import("v2/locator.zig");
    _ = v2_relay_link;
    _ = @import("v2/relay/root.zig");
}
