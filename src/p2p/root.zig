//! Peer sessions, discovery, chain synchronization and block and transaction relay.

pub const bp_block = @import("propagation/block.zig");
pub const bp_body = @import("propagation/body.zig");
pub const bp_commitment = @import("propagation/commitment.zig");
pub const bp_mesh = @import("propagation/mesh.zig");
pub const bp_profile = @import("propagation/profile.zig");
pub const bp_rs = @import("propagation/rs.zig");
pub const bp_tree = @import("propagation/tree.zig");
pub const discovery_local = @import("discovery/local.zig");
pub const discovery_record = @import("discovery/record.zig");
pub const discovery_session = @import("discovery/session.zig");
pub const discovery_wire = @import("discovery/wire.zig");
pub const driver = @import("legacy/driver.zig");
pub const endpoint = @import("peers/endpoint.zig");
pub const peer = @import("legacy/peer.zig");
pub const peer_book = @import("peers/book.zig");
pub const peer_discovery = @import("legacy/discovery.zig");
pub const relay_driver = @import("legacy/relay_driver.zig");
pub const sync = @import("legacy/sync.zig");
pub const sync_progress = @import("sync_progress.zig");
pub const tx_relay = @import("legacy/tx_relay.zig");
pub const v2_exchange_control = @import("v2/exchange/control.zig");
pub const v2_link = @import("v2/link/root.zig");
pub const v2_link_bp = @import("v2/link/bp.zig");
pub const v2_link_discovery = @import("v2/link/discovery.zig");
pub const v2_relay_link = @import("v2/relay/link.zig");
pub const wire = @import("legacy/wire.zig");

test {
    _ = @import("discovery/book.zig");
    _ = discovery_local;
    _ = discovery_record;
    _ = discovery_session;
    _ = discovery_wire;
    _ = peer_discovery;
    _ = @import("legacy/driver_race_test.zig");
    _ = relay_driver;
    _ = sync;
    _ = tx_relay;
    _ = peer_book;
    _ = endpoint;
    _ = bp_block;
    _ = bp_body;
    _ = @import("propagation/channels.zig");
    _ = bp_commitment;
    _ = @import("propagation/mesh_test.zig");
    _ = @import("propagation/peer_test.zig");
    _ = @import("propagation/rs_test.zig");
    _ = @import("propagation/seeds.zig");
    _ = sync_progress;
    _ = @import("v2/exchange/root.zig");
    _ = v2_link;
    _ = @import("v2/locator.zig");
    _ = v2_relay_link;
    _ = @import("v2/relay/root.zig");
    _ = @import("v2/root.zig");
}
