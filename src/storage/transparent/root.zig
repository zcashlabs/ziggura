//! Opt-in, pull-based transparent address & spent-outpoint index subsystem.
//!
//! Zero consensus coupling, zero dynamic heap in core, zero recursion, `MAP_NORESERVE`
//! startup reservations, immutable height-bounded sorted segments past `tip - 100`,
//! cut-aligned verbatim live arena snapshots, and injectable `DirStore` persistence.
pub const types = @import("types.zig");
pub const dir_store = @import("dir_store.zig");
pub const live = @import("live.zig");
pub const segment = @import("segment.zig");
pub const manifest = @import("manifest.zig");
pub const index = @import("index.zig");

pub const Error = types.Error;
pub const Limits = types.Limits;
pub const Storage = types.Storage;
pub const Balance = types.Balance;
pub const UtxoHit = types.UtxoHit;
pub const DeltaHit = types.DeltaHit;
pub const SpentHit = types.SpentHit;
pub const FsDirStore = dir_store.FsDirStore;
pub const FaultDirStore = dir_store.FaultDirStore;
pub const TransparentIndex = index.TransparentIndex;
pub const Status = index.Status;
pub const Stats = index.Stats;
pub const SyncOutcome = index.SyncOutcome;
pub const needed_bytes = types.needed_bytes;
pub const bind = types.bind;

test {
    _ = @import("transparent_test.zig");
}
