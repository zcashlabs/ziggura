//! NU8 v7 transaction decoding and ZIP 239 version-gating helpers for `tx_relay.zig`.
//!
//! Bridges inbound legacy P2P `"tx"` payloads through `v7_bridge.LedgerTx.decode` so v1..v6
//! and NU8 v7 transactions share one fail-closed structural parser and expose exact ZIP 248 /
//! ZIP 239 `(txid, auth_digest)` pairs without heap allocation or hidden I/O.
//!
//! Provenance and license attribution:
//! - ZIP 239 (`MSG_WTX`, type 5, protocol version 170,014), ZIP 248 (v7 transaction format and
//!   txid/auth digests), ZIP 273 (PQ transparent bundle), and ZIP 280 (NU8) (MIT License).
//! - Local integration with `src/chain/v7/root.zig`, `src/state/v7/bridge.zig`,
//!   `src/chain/digest.zig`, and
//!   `src/p2p/legacy/wire.zig`.

const std = @import("std");
const assert = std.debug.assert;
const digest = @import("../../chain/root.zig").digest;
const v7 = @import("../../chain/root.zig").v7;
const bridge = @import("../../state/root.zig").v7_bridge;

/// Decoded version-neutral summary of an inbound `"tx"` payload (`v1..v6` or NU8 `v7`).
pub const DecodedTx = struct {
    ids: digest.Ids,
    version: u32,
    is_coinbase: bool,
};

comptime {
    assert(v7.tx_version == 7);
    assert(v7.header_word == 0x8000_0007);
    assert(@sizeOf(digest.Ids) == 64);
}

/// Decodes a raw `v1..v6` or NU8 `v7` transaction payload via `v7_bridge.LedgerTx.decode`,
/// returning its exact `(txid, auth)` digest pair, transaction version, and coinbase flag.
pub fn decode_tx(payload: []const u8) bridge.Error!DecodedTx {
    assert(payload.len > 0);
    const ledger_tx = try bridge.LedgerTx.decode(payload);
    const ver = ledger_tx.version();
    assert(ver >= 1 and ver <= v7.tx_version);
    return .{
        .ids = ledger_tx.ids(),
        .version = ver,
        .is_coinbase = ledger_tx.is_coinbase(),
    };
}

/// Returns true iff `version` is permitted for P2P relay under the peer's active feature gates:
/// - `v1..v4`: always permitted over `MSG_TX`.
/// - `v5..v6`: requires ZIP 239 + NU5+ (`wtx_enabled`).
/// - `v7`: requires ZIP 239 + NU5+ + NU8/v7 (`wtx_enabled and v7_enabled`).
pub fn version_allowed(version: u32, wtx_enabled: bool, v7_enabled: bool) bool {
    comptime assert(v7.tx_version == 7);
    assert(!v7_enabled or wtx_enabled);
    return switch (version) {
        1...4 => true,
        5, 6 => wtx_enabled,
        v7.tx_version => wtx_enabled and v7_enabled,
        else => false,
    };
}

/// Extracts the transaction version from the 4-byte header prefix, rejecting non-overwintered
/// `0x0000_0007` headers as malformed.
pub fn read_tx_version(raw: []const u8) ?u32 {
    if (raw.len < 4) return null;
    const encoded = std.mem.readInt(u32, raw[0..4], .little);
    const version = encoded & 0x7fff_ffff;
    if (version == v7.tx_version and encoded != v7.header_word) return null;
    assert(version <= 0x7fff_ffff);
    assert(raw.len >= 4);
    return version;
}
