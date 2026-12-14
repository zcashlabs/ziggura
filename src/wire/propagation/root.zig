//! BPv1 body coding, proofs, packet layouts and commitment validation.
pub const body = @import("body.zig");
pub const commitment = @import("commitment.zig");
pub const profile = @import("profile.zig");
pub const rs = @import("rs.zig");
pub const tree = @import("tree.zig");
pub const wire = @import("wire.zig");

/// Errors shared by BPv1 reconstruction and candidate assembly.
pub const BlockError = body.Error || commitment.Error || error{
    CandidateChanged,
    WrongHistoryRoot,
    WrongBlockId,
    BadPathLength,
    NoMetadata,
    WrongBlockLength,
};

test {
    _ = body;
    _ = commitment;
    _ = @import("rs_test.zig");
}
