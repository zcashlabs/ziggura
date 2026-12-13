//! Expose a finite reconnection budget to the live client and simulator.
//! Only silence can start a fresh handshake. A protocol, authentication,
//! ledger or disk error always escapes the loop.
const std = @import("std");
const assert = std.debug.assert;

pub const max_reconnects = 3;

pub const Budget = struct {
    used: u8 = 0,

    pub fn reconnect(self: *Budget, err: anyerror) bool {
        assert(self.used <= max_reconnects);
        if (self.used == max_reconnects) return false;
        switch (err) {
            error.HandshakeTimeout,
            error.PreludeTimeout,
            error.ControlTimeout,
            error.SyncTimeout,
            error.IdleTimeout,
            => self.used += 1,
            else => return false,
        }
        assert(self.used >= 1 and self.used <= max_reconnects);
        return true;
    }
};

test "only timeouts consume a finite reconnection budget" {
    var budget = Budget{};
    const expect = std.testing.expect;
    try expect(!budget.reconnect(error.PeerIdMismatch));
    try expect(!budget.reconnect(error.InsufficientWork));
    try expect(!budget.reconnect(error.RecoveryRequired));
    try expect(!budget.reconnect(error.InvalidSignature));
    try expect(budget.used == 0);
    for (0..max_reconnects) |_| try expect(budget.reconnect(error.HandshakeTimeout));
    try expect(!budget.reconnect(error.IdleTimeout));
}
