//! Zakura node library. Each subsystem owns its root.zig interface. Import a sibling
//! through that interface. Keep internal declarations private to their subsystem.
//!
//! Follow a block from wire decoding through a p2p session to node.service. The node
//! selects a branch, asks state.ledger to prepare a transition, and commits it through
//! storage. The chain types describe the input. Consensus checks use these types and
//! the crypto primitives. Neither consensus nor state opens a socket or calls RPC.
//!
//! daemon owns the live transports and RPC endpoint. cli chooses a command and owns
//! process resources. sim drives the same components with controlled time and faults.
//! lab is its command line, built as a separate executable. audit replays recorded
//! blocks. testing contains test-only oracles and fixtures.
//!
//! Run tools/zig build style to check module boundaries. Run tools/zig build test
//! -Dtest-filter=node.service for one area, or tools/zig build check for all tests.

pub const common = @import("common/root.zig");
pub const chain = @import("chain/root.zig");
pub const crypto = @import("crypto/root.zig");
pub const consensus = @import("consensus/root.zig");
pub const storage = @import("storage/root.zig");
pub const state = @import("state/root.zig");
pub const mempool = @import("mempool/root.zig");
pub const node = @import("node/root.zig");
pub const quic = @import("quic/root.zig");
pub const wire = @import("wire/root.zig");
pub const p2p = @import("p2p/root.zig");
pub const rpc = @import("rpc/root.zig");
pub const daemon = @import("daemon/root.zig");
pub const sim = @import("sim/root.zig");
pub const audit = @import("audit/root.zig");
