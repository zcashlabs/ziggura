const std = @import("std");
const assert = std.debug.assert;
const pallas = @import("../../crypto/root.zig").pallas;
const sinsemilla = @import("../../crypto/root.zig").sinsemilla;

/// Depth of the Orchard and Ironwood note commitment trees (2^32 leaves max).
///
/// Protocol identity/difference:
/// Orchard (NU5, §4.17 / §5.4.1.3) and Ironwood (NU6.3, ZIP 258 / ZIP 229) use the
/// exact same depth-32 incremental Merkle tree, uncommitted leaf (`2`), Sinsemilla
/// `MerkleCRH^Orchard` (`"z.cash:Orchard-MerkleCRH"`), and little-endian root encoding.
/// They differ only in pool isolation: callers maintain separate `Tree` instances,
/// anchors, nullifiers, and bundle commitments for Orchard and Ironwood.
pub const depth: u8 = 32;

/// Depth of a tracked Orchard / Ironwood note commitment subtree (`z_getsubtreesbyindex`).
/// Matches `zcashd` / Zebra / Zakura `TRACKED_SUBTREE_HEIGHT = 16` (MIT OR Apache-2.0).
pub const subtree_depth: u8 = 16;

/// Number of leaves in one completed depth-16 Orchard / Ironwood subtree (`2^16 = 65,536`).
pub const subtree_leaves: u64 = @as(u64, 1) << subtree_depth;

/// Maximum leaf capacity of the depth-32 note commitment tree (2^32).
pub const max_leaves: u64 = @as(u64, 1) << depth;

/// Distinguished uncommitted leaf value Uncommitted^Orchard = 2 (§5.3).
pub const uncommitted_leaf: pallas.Fp = pallas.Fp.from_u256_comptime(2);

/// Explicit fail-closed error set for incremental note commitment tree operations.
pub const Error = error{
    TreeFull,
    NonCanonicalCommitment,
    Truncated,
    NonCanonical,
    InvalidLegacyTree,
    TrailingData,
};

fn fp_from_le_comptime(comptime bytes: [32]u8) pallas.Fp {
    const acc: u256 = std.mem.readInt(u256, &bytes, .little);
    assert(acc < pallas.fp_modulus);
    const elem = pallas.Fp.from_u256_comptime(acc);
    assert(elem.eql(elem));
    return elem;
}

/// Normative empty subtree roots for levels 0 (uncommitted leaf) through 32 (empty tree root).
/// Source: zcash-test-vectors/orchard_empty_roots.py (MIT OR Apache-2.0, Zcash protocol §5.4.1.3).
/// SHA-256 of the 33 concatenated canonical 32-byte LE encodings (1,056 bytes):
/// 3d3c403bc8b2621230cd07c58dafd189f2ce1e5241e7f3a4ba8d8b8bd7cb5f57.
/// Every entry [1..=32] is independently cross-checked against live `sinsemilla.merkle_crh`
/// and this SHA-256 checksum in unit tests.
pub const empty_roots: [depth + 1]pallas.Fp = .{
    // Level 0 (Uncommitted^Orchard = 2)
    fp_from_le_comptime(.{
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    }),
    // Level 1
    fp_from_le_comptime(.{
        0xd1, 0xab, 0x25, 0x07, 0xc8, 0x09, 0xc2, 0x71,
        0x3c, 0x00, 0x0f, 0x52, 0x5e, 0x9f, 0xbd, 0xcb,
        0x06, 0xc9, 0x58, 0x38, 0x4e, 0x51, 0xb9, 0xcc,
        0x7f, 0x79, 0x2d, 0xde, 0x6c, 0x97, 0xf4, 0x11,
    }),
    // Level 2
    fp_from_le_comptime(.{
        0xc7, 0x41, 0x3f, 0x46, 0x14, 0xcd, 0x64, 0x04,
        0x3a, 0xbb, 0xab, 0x7c, 0xc1, 0x09, 0x5c, 0x9b,
        0xb1, 0x04, 0x23, 0x1c, 0xea, 0x89, 0xe2, 0xc3,
        0xe0, 0xdf, 0x83, 0x76, 0x95, 0x56, 0xd0, 0x30,
    }),
    // Level 3
    fp_from_le_comptime(.{
        0x21, 0x11, 0xfc, 0x39, 0x77, 0x53, 0xe5, 0xfd,
        0x50, 0xec, 0x74, 0x81, 0x6d, 0xf2, 0x7d, 0x6a,
        0xda, 0x7e, 0xd2, 0xa9, 0xac, 0x38, 0x16, 0xaa,
        0xb2, 0x57, 0x3c, 0x8f, 0xac, 0x79, 0x42, 0x04,
    }),
    // Level 4
    fp_from_le_comptime(.{
        0x80, 0x6a, 0xfb, 0xfe, 0xb4, 0x5c, 0x64, 0xd4,
        0xf2, 0x38, 0x4c, 0x51, 0xef, 0xf3, 0x07, 0x64,
        0xb8, 0x45, 0x99, 0xae, 0x56, 0xa7, 0xab, 0x3d,
        0x4a, 0x46, 0xd9, 0xce, 0x3a, 0xea, 0xb4, 0x31,
    }),
    // Level 5
    fp_from_le_comptime(.{
        0x87, 0x3e, 0x41, 0x57, 0xf2, 0xc0, 0xf0, 0xc6,
        0x45, 0xe8, 0x99, 0x36, 0x00, 0x69, 0xfc, 0xc9,
        0xd2, 0xed, 0x9b, 0xc1, 0x1b, 0xf5, 0x98, 0x27,
        0xaf, 0x02, 0x30, 0xed, 0x52, 0xed, 0xab, 0x18,
    }),
    // Level 6
    fp_from_le_comptime(.{
        0x27, 0xab, 0x13, 0x20, 0x95, 0x3a, 0xe1, 0xad,
        0x70, 0xc8, 0xc1, 0x5a, 0x12, 0x53, 0xa0, 0xa8,
        0x6f, 0xbc, 0x8a, 0x0a, 0xa3, 0x6a, 0x84, 0x20,
        0x72, 0x93, 0xf8, 0xa4, 0x95, 0xff, 0xc4, 0x02,
    }),
    // Level 7
    fp_from_le_comptime(.{
        0x4e, 0x14, 0x56, 0x3d, 0xf1, 0x91, 0xa2, 0xa6,
        0x5b, 0x4b, 0x37, 0x11, 0x3b, 0x52, 0x30, 0x68,
        0x05, 0x55, 0x05, 0x1b, 0x22, 0xd7, 0x4a, 0x8e,
        0x1f, 0x1d, 0x70, 0x6f, 0x90, 0xf3, 0x13, 0x3b,
    }),
    // Level 8
    fp_from_le_comptime(.{
        0xb3, 0xbb, 0xe4, 0xf9, 0x93, 0xd1, 0x8a, 0x0f,
        0x4e, 0xb7, 0xf4, 0x17, 0x4b, 0x1d, 0x85, 0x55,
        0xce, 0x33, 0x96, 0x85, 0x5d, 0x04, 0x67, 0x6f,
        0x1c, 0xe4, 0xf0, 0x6d, 0xda, 0x07, 0x37, 0x1f,
    }),
    // Level 9
    fp_from_le_comptime(.{
        0x4e, 0xf5, 0xbd, 0xe9, 0xc6, 0xf0, 0xd7, 0x6a,
        0xeb, 0x9e, 0x27, 0xe9, 0x3f, 0xba, 0x28, 0xc6,
        0x79, 0xdf, 0xcb, 0x99, 0x1c, 0xbc, 0xb8, 0x39,
        0x5a, 0x2b, 0x57, 0x92, 0x4c, 0xbd, 0x17, 0x0e,
    }),
    // Level 10
    fp_from_le_comptime(.{
        0xa3, 0xc0, 0x25, 0x68, 0xac, 0xeb, 0xf5, 0xca,
        0x1e, 0xc3, 0x0d, 0x6a, 0x7d, 0x7c, 0xd2, 0x17,
        0xa4, 0x7d, 0x6a, 0x1b, 0x83, 0x11, 0xbf, 0x94,
        0x62, 0xa5, 0xf9, 0x39, 0xc6, 0xb7, 0x43, 0x07,
    }),
    // Level 11
    fp_from_le_comptime(.{
        0x3e, 0xf9, 0xb3, 0x0b, 0xae, 0x61, 0x22, 0xda,
        0x16, 0x05, 0xba, 0xd6, 0xec, 0x5d, 0x49, 0xb4,
        0x1d, 0x4d, 0x40, 0xca, 0xa9, 0x6c, 0x1c, 0xf6,
        0x30, 0x2b, 0x66, 0xc5, 0xd2, 0xd1, 0x0d, 0x39,
    }),
    // Level 12
    fp_from_le_comptime(.{
        0x22, 0xae, 0x28, 0x00, 0xcb, 0x93, 0xab, 0xe6,
        0x3b, 0x70, 0xc1, 0x72, 0xde, 0x70, 0x36, 0x2d,
        0x98, 0x30, 0xe5, 0x38, 0x00, 0x39, 0x88, 0x84,
        0xa7, 0xa6, 0x4f, 0xf6, 0x8e, 0xd9, 0x9e, 0x0b,
    }),
    // Level 13
    fp_from_le_comptime(.{
        0x18, 0x71, 0x10, 0xd9, 0x26, 0x72, 0xc2, 0x4c,
        0xed, 0xb0, 0x97, 0x9c, 0xdf, 0xc9, 0x17, 0xa6,
        0x05, 0x3b, 0x31, 0x0d, 0x14, 0x5c, 0x03, 0x1c,
        0x72, 0x92, 0xbb, 0x1d, 0x65, 0xb7, 0x66, 0x1b,
    }),
    // Level 14
    fp_from_le_comptime(.{
        0x3f, 0x98, 0xad, 0xbe, 0x36, 0x4f, 0x14, 0x8b,
        0x0c, 0xc2, 0x04, 0x2c, 0xaf, 0xc6, 0xbe, 0x11,
        0x66, 0xfa, 0xe3, 0x90, 0x90, 0xab, 0x4b, 0x35,
        0x4b, 0xfb, 0x62, 0x17, 0xb9, 0x64, 0x45, 0x3b,
    }),
    // Level 15
    fp_from_le_comptime(.{
        0x63, 0xf8, 0xdb, 0xd1, 0x0d, 0xf9, 0x36, 0xf1,
        0x73, 0x49, 0x73, 0xe0, 0xb3, 0xbd, 0x25, 0xf4,
        0xed, 0x44, 0x05, 0x66, 0xc9, 0x23, 0x08, 0x59,
        0x03, 0xf6, 0x96, 0xbc, 0x63, 0x47, 0xec, 0x0f,
    }),
    // Level 16
    fp_from_le_comptime(.{
        0x21, 0x82, 0x16, 0x3e, 0xac, 0x40, 0x61, 0x88,
        0x5a, 0x31, 0x35, 0x68, 0x14, 0x8d, 0xfa, 0xe5,
        0x64, 0xe4, 0x78, 0x06, 0x6d, 0xcb, 0xe3, 0x89,
        0xa0, 0xdd, 0xb1, 0xec, 0xb7, 0xf5, 0xdc, 0x34,
    }),
    // Level 17
    fp_from_le_comptime(.{
        0xbd, 0x9d, 0xc0, 0x68, 0x19, 0x18, 0xa3, 0xf3,
        0xf9, 0xcd, 0x1f, 0x9e, 0x06, 0xaa, 0x1a, 0xd6,
        0x89, 0x27, 0xda, 0x63, 0xac, 0xc1, 0x3b, 0x92,
        0xa2, 0x57, 0x8b, 0x27, 0x38, 0xa6, 0xd3, 0x31,
    }),
    // Level 18
    fp_from_le_comptime(.{
        0xca, 0x2c, 0xed, 0x95, 0x3b, 0x7f, 0xb9, 0x5e,
        0x3b, 0xa9, 0x86, 0x33, 0x3d, 0xa9, 0xe6, 0x9c,
        0xd3, 0x55, 0x22, 0x3c, 0x92, 0x97, 0x31, 0x09,
        0x4b, 0x6c, 0x21, 0x74, 0xc7, 0x63, 0x8d, 0x2e,
    }),
    // Level 19
    fp_from_le_comptime(.{
        0x55, 0x35, 0x4b, 0x96, 0xb5, 0x6f, 0x9e, 0x45,
        0xaa, 0xe1, 0xe0, 0x09, 0x4d, 0x71, 0xee, 0x24,
        0x8d, 0xab, 0xf6, 0x68, 0x11, 0x77, 0x78, 0xbd,
        0xc3, 0xc1, 0x9c, 0xa5, 0x33, 0x1a, 0x4e, 0x1a,
    }),
    // Level 20
    fp_from_le_comptime(.{
        0x70, 0x97, 0xb0, 0x4c, 0x2a, 0xa0, 0x45, 0xa0,
        0xde, 0xff, 0xca, 0xca, 0x41, 0xc5, 0xac, 0x92,
        0xe6, 0x94, 0x46, 0x65, 0x78, 0xf5, 0x90, 0x9e,
        0x72, 0xbb, 0x78, 0xd3, 0x33, 0x10, 0xf7, 0x05,
    }),
    // Level 21
    fp_from_le_comptime(.{
        0xe8, 0x1d, 0x68, 0x21, 0xff, 0x81, 0x3b, 0xd4,
        0x10, 0x86, 0x7a, 0x3f, 0x22, 0xe8, 0xe5, 0xcb,
        0x7a, 0xc5, 0x59, 0x9a, 0x61, 0x0a, 0xf5, 0xc3,
        0x54, 0xeb, 0x39, 0x28, 0x77, 0x36, 0x2e, 0x01,
    }),
    // Level 22
    fp_from_le_comptime(.{
        0x15, 0x7d, 0xe8, 0x56, 0x7f, 0x7c, 0x49, 0x96,
        0xb8, 0xc4, 0xfd, 0xc9, 0x49, 0x38, 0xfd, 0x80,
        0x8c, 0x3b, 0x2a, 0x5c, 0xcb, 0x79, 0xd1, 0xa6,
        0x38, 0x58, 0xad, 0xaa, 0x9a, 0x6d, 0xd8, 0x24,
    }),
    // Level 23
    fp_from_le_comptime(.{
        0xfe, 0x1f, 0xce, 0x51, 0xcd, 0x61, 0x20, 0xc1,
        0x2c, 0x12, 0x46, 0x95, 0xc4, 0xf9, 0x8b, 0x27,
        0x59, 0x18, 0xfc, 0xea, 0xe6, 0xeb, 0x20, 0x98,
        0x73, 0xed, 0x73, 0xfe, 0x73, 0x77, 0x5d, 0x0b,
    }),
    // Level 24
    fp_from_le_comptime(.{
        0x1f, 0x91, 0x98, 0x29, 0x12, 0x01, 0x26, 0x69,
        0xf7, 0x4d, 0x0c, 0xfa, 0x10, 0x30, 0xff, 0x37,
        0xb1, 0x52, 0x32, 0x4e, 0x5b, 0x83, 0x46, 0xb3,
        0x33, 0x5a, 0x0a, 0xae, 0xb6, 0x3a, 0x0a, 0x2d,
    }),
    // Level 25
    fp_from_le_comptime(.{
        0x5d, 0xec, 0x15, 0xf5, 0x2a, 0xf1, 0x7d, 0xa3,
        0x93, 0x13, 0x96, 0x18, 0x3c, 0xbb, 0xbf, 0xbe,
        0xa7, 0xed, 0x95, 0x07, 0x14, 0x54, 0x0a, 0xec,
        0x06, 0xc6, 0x45, 0xc7, 0x54, 0x97, 0x55, 0x22,
    }),
    // Level 26
    fp_from_le_comptime(.{
        0xe8, 0xae, 0x2a, 0xd9, 0x1d, 0x46, 0x3b, 0xab,
        0x75, 0xee, 0x94, 0x1d, 0x33, 0xcc, 0x58, 0x17,
        0xb6, 0x13, 0xc6, 0x3c, 0xda, 0x94, 0x3a, 0x4c,
        0x07, 0xf6, 0x00, 0x59, 0x1b, 0x08, 0x8a, 0x25,
    }),
    // Level 27
    fp_from_le_comptime(.{
        0xd5, 0x3f, 0xde, 0xe3, 0x71, 0xce, 0xf5, 0x96,
        0x76, 0x68, 0x23, 0xf4, 0xa5, 0x18, 0xa5, 0x83,
        0xb1, 0x15, 0x82, 0x43, 0xaf, 0xe8, 0x97, 0x00,
        0xf0, 0xda, 0x76, 0xda, 0x46, 0xd0, 0x06, 0x0f,
    }),
    // Level 28
    fp_from_le_comptime(.{
        0x15, 0xd2, 0x44, 0x4c, 0xef, 0xe7, 0x91, 0x4c,
        0x9a, 0x61, 0xe8, 0x29, 0xc7, 0x30, 0xec, 0xeb,
        0x21, 0x62, 0x88, 0xfe, 0xe8, 0x25, 0xf6, 0xb3,
        0xb6, 0x29, 0x8f, 0x6f, 0x6b, 0x6b, 0xd6, 0x2e,
    }),
    // Level 29
    fp_from_le_comptime(.{
        0x4c, 0x57, 0xa6, 0x17, 0xa0, 0xaa, 0x10, 0xea,
        0x7a, 0x83, 0xaa, 0x6b, 0x6b, 0x0e, 0xd6, 0x85,
        0xb6, 0xa3, 0xd9, 0xe5, 0xb8, 0xfd, 0x14, 0xf5,
        0x6c, 0xdc, 0x18, 0x02, 0x1b, 0x12, 0x25, 0x3f,
    }),
    // Level 30
    fp_from_le_comptime(.{
        0x3f, 0xd4, 0x91, 0x5c, 0x19, 0xbd, 0x83, 0x1a,
        0x79, 0x20, 0xbe, 0x55, 0xd9, 0x69, 0xb2, 0xac,
        0x23, 0x35, 0x9e, 0x25, 0x59, 0xda, 0x77, 0xde,
        0x23, 0x73, 0xf0, 0x6c, 0xa0, 0x14, 0xba, 0x27,
    }),
    // Level 31
    fp_from_le_comptime(.{
        0x87, 0xd0, 0x63, 0xcd, 0x07, 0xee, 0x49, 0x44,
        0x22, 0x2b, 0x77, 0x62, 0x84, 0x0e, 0xb9, 0x4c,
        0x68, 0x8b, 0xec, 0x74, 0x3f, 0xa8, 0xbd, 0xf7,
        0x71, 0x5c, 0x8f, 0xe2, 0x9f, 0x10, 0x4c, 0x2a,
    }),
    // Level 32 (Empty tree anchor)
    fp_from_le_comptime(.{
        0xae, 0x29, 0x35, 0xf1, 0xdf, 0xd8, 0xa2, 0x4a,
        0xed, 0x7c, 0x70, 0xdf, 0x7d, 0xe3, 0xa6, 0x68,
        0xeb, 0x7a, 0x49, 0xb1, 0x31, 0x98, 0x80, 0xdd,
        0xe2, 0xbb, 0xd9, 0x03, 0x1a, 0xe5, 0xd8, 0x2f,
    }),
};

const legacy_max_bytes: u32 = 33 + 33 + 1 + 31 * 33;

fn read_optional_fp(bytes: []const u8, pos: *u32) Error!?pallas.Fp {
    assert(pos.* <= bytes.len);
    if (pos.* >= bytes.len) {
        return error.Truncated;
    }
    const tag = bytes[pos.*];
    pos.* += 1;
    if (tag == 0) {
        return null;
    }
    if (tag != 1) {
        return error.InvalidLegacyTree;
    }
    if (bytes.len - pos.* < 32) {
        return error.Truncated;
    }
    const raw: [32]u8 = bytes[pos.*..][0..32].*;
    pos.* += 32;
    const fp = pallas.Fp.from_bytes(raw) catch return error.NonCanonicalCommitment;
    assert(pos.* <= bytes.len);
    return fp;
}

fn read_parents_count(bytes: []const u8, pos: *u32) Error!u8 {
    assert(pos.* <= bytes.len);
    if (pos.* >= bytes.len) {
        return error.Truncated;
    }
    const tag = bytes[pos.*];
    pos.* += 1;
    if (tag < 253) {
        if (tag >= depth) {
            return error.InvalidLegacyTree;
        }
        assert(tag < depth);
        assert(pos.* <= bytes.len);
        return tag;
    }
    const extra: u32 = switch (tag) {
        253 => 2,
        254 => 4,
        255 => 8,
        else => unreachable,
    };
    if (bytes.len - pos.* < extra) {
        return error.Truncated;
    }
    const val: u64 = switch (tag) {
        253 => std.mem.readInt(u16, bytes[pos.*..][0..2], .little),
        254 => std.mem.readInt(u32, bytes[pos.*..][0..4], .little),
        255 => std.mem.readInt(u64, bytes[pos.*..][0..8], .little),
        else => unreachable,
    };
    pos.* += extra;
    const min_for_tag: u64 = switch (tag) {
        253 => 253,
        254 => 0x10000,
        255 => 0x1_0000_0000,
        else => unreachable,
    };
    if (val < min_for_tag) {
        return error.NonCanonical;
    }
    return error.InvalidLegacyTree;
}

/// Depth-32 incremental note commitment tree for Orchard and Ironwood (zero heap allocation).
/// Stores completed power-of-two subtree peaks indexed by level `0..=32`.
pub const Tree = struct {
    count: u64 = 0,
    peaks: [depth + 1]pallas.Fp = .{pallas.Fp.zero} ** (depth + 1),

    /// Initializes an empty note commitment tree.
    pub fn init() Tree {
        const tree = Tree{};
        assert(tree.is_valid());
        assert(tree.count == 0);
        return tree;
    }

    fn is_valid(self: *const Tree) bool {
        if (self.count > max_leaves) {
            return false;
        }
        var level: u8 = 0;
        while (level <= depth) : (level += 1) {
            const bit = (self.count >> @intCast(level)) & 1;
            if (bit == 0 and !self.peaks[level].is_zero()) {
                return false;
            }
        }
        return true;
    }

    /// Returns the number of note commitments appended to the tree.
    pub fn size(self: *const Tree) u64 {
        assert(self.is_valid());
        assert(self.count <= max_leaves);
        return self.count;
    }

    /// Appends a canonical 32-byte little-endian note commitment x-coordinate (`cmx`).
    pub fn append(self: *Tree, commitment: [32]u8) Error!void {
        assert(self.is_valid());
        const before = self.count;
        _ = try self.append_tracking(commitment);
        assert(self.count == before + 1);
        assert(self.is_valid());
    }

    /// Appends a canonical 32-byte little-endian note commitment x-coordinate (`cmx`),
    /// returning the canonical 32-byte little-endian depth-16 subtree root
    /// (unreversed, matching `z_getsubtreesbyindex`) iff the new size is a
    /// multiple of `subtree_leaves` (65,536).
    pub fn append_tracking(self: *Tree, commitment: [32]u8) Error!?[32]u8 {
        assert(self.is_valid());
        if (self.count >= max_leaves) {
            return error.TreeFull;
        }
        const before = self.count;
        const leaf = pallas.Fp.from_bytes(commitment) catch return error.NonCanonicalCommitment;
        const completed = try self.append_fp_tracking(leaf);
        assert(self.count == before + 1);
        assert(self.is_valid());
        if (completed) |subtree_root| {
            const out = subtree_root.to_bytes();
            assert((out[31] & 0x80) == 0);
            return out;
        }
        return null;
    }

    /// Appends a validated `pallas.Fp` leaf commitment.
    pub fn append_fp(self: *Tree, leaf: pallas.Fp) Error!void {
        assert(self.is_valid());
        const before = self.count;
        _ = try self.append_fp_tracking(leaf);
        assert(self.count == before + 1);
        assert(self.is_valid());
    }

    fn append_fp_tracking(self: *Tree, leaf: pallas.Fp) Error!?pallas.Fp {
        assert(self.is_valid());
        if (self.count >= max_leaves) {
            return error.TreeFull;
        }
        const before = self.count;
        var carry = leaf;
        var level: u8 = 0;
        var completed: ?pallas.Fp = null;
        while (level < depth and ((self.count >> @intCast(level)) & 1) == 1) : (level += 1) {
            carry = sinsemilla.merkle_crh(level, self.peaks[level], carry);
            self.peaks[level] = pallas.Fp.zero;
            if (level == subtree_depth - 1) {
                completed = carry;
            }
        }
        assert(level <= depth);
        self.peaks[level] = carry;
        self.count += 1;
        assert(self.count == before + 1);
        assert((completed != null) == ((self.count & (subtree_leaves - 1)) == 0));
        assert(self.is_valid());
        return completed;
    }

    /// Computes the current Merkle root as a `pallas.Fp` field element.
    pub fn root_fp(self: *const Tree) pallas.Fp {
        assert(self.is_valid());
        if (self.count == 0) {
            return empty_roots[depth];
        }
        if (self.count == max_leaves) {
            return self.peaks[depth];
        }
        const first: u8 = @intCast(@ctz(self.count));
        assert(first < depth);

        var acc = sinsemilla.merkle_crh(first, self.peaks[first], empty_roots[first]);
        var level: u8 = first + 1;
        while (level < depth) : (level += 1) {
            if (((self.count >> @intCast(level)) & 1) == 1) {
                acc = sinsemilla.merkle_crh(level, self.peaks[level], acc);
            } else {
                acc = sinsemilla.merkle_crh(level, acc, empty_roots[level]);
            }
        }
        assert(level == depth);
        return acc;
    }

    /// Computes the current canonical 32-byte little-endian tree anchor.
    pub fn root(self: *const Tree) [32]u8 {
        assert(self.is_valid());
        const out = self.root_fp().to_bytes();
        assert((out[31] & 0x80) == 0);
        return out;
    }

    /// Deserializes a legacy Zcash `CommitmentTree` frontier (`left`, `right`, `parents`).
    pub fn from_legacy(bytes: []const u8) Error!Tree {
        if (bytes.len > legacy_max_bytes + 8) {
            return error.InvalidLegacyTree;
        }
        var pos: u32 = 0;
        const left = try read_optional_fp(bytes, &pos);
        const right = try read_optional_fp(bytes, &pos);
        const parents_len = try read_parents_count(bytes, &pos);
        assert(parents_len < depth);

        var parents = [_]?pallas.Fp{null} ** (depth - 1);
        var i: u8 = 0;
        while (i < parents_len) : (i += 1) {
            parents[i] = try read_optional_fp(bytes, &pos);
        }
        if (pos != bytes.len) {
            return error.TrailingData;
        }
        assert(pos == bytes.len);

        if (left == null) {
            if (right != null) return error.InvalidLegacyTree;
            var p_idx: u8 = 0;
            while (p_idx < parents_len) : (p_idx += 1) {
                if (parents[p_idx] != null) return error.InvalidLegacyTree;
            }
            return init();
        }

        var tree = init();
        tree.peaks[0] = left.?;
        tree.count = 1;
        var p_idx: u8 = 0;
        while (p_idx < parents_len) : (p_idx += 1) {
            if (parents[p_idx]) |parent| {
                const level: u8 = p_idx + 1;
                tree.peaks[level] = parent;
                tree.count |= @as(u64, 1) << @intCast(level);
            }
        }
        if (right) |right_leaf| {
            try tree.append_fp(right_leaf);
        }
        assert(tree.count <= max_leaves);
        assert(tree.is_valid());
        return tree;
    }

    /// Merges a precomputed aligned-subtree summary covering `[self.count, self.count + leaves)`.
    pub fn append_summary(self: *Tree, summary: *const Summary) Error!?[32]u8 {
        assert(self.is_valid());
        assert(summary.leaves < subtree_leaves);
        if (summary.leaves == 0) return null;
        if (summary.leaves > max_leaves - self.count) return error.TreeFull;
        const before = self.count;
        var completed: ?pallas.Fp = null;
        for (0..summary.len) |i| {
            const sub = self.append_subtree_fp(summary.levels[i], summary.nodes[i]);
            if (sub) |r| {
                assert(completed == null);
                completed = r;
            }
        }
        assert(self.count == before + summary.leaves);
        assert(self.is_valid());
        if (completed) |subtree_root| {
            const out = subtree_root.to_bytes();
            assert((out[31] & 0x80) == 0);
            return out;
        }
        return null;
    }

    fn append_subtree_fp(self: *Tree, start_level: u8, node: pallas.Fp) ?pallas.Fp {
        assert(start_level < subtree_depth);
        const span: u64 = @as(u64, 1) << @intCast(start_level);
        assert((self.count & (span - 1)) == 0);
        assert(self.count <= max_leaves - span);
        var carry = node;
        var level: u8 = start_level;
        var completed: ?pallas.Fp = null;
        while (level < depth and ((self.count >> @intCast(level)) & 1) == 1) : (level += 1) {
            carry = sinsemilla.merkle_crh(level, self.peaks[level], carry);
            self.peaks[level] = pallas.Fp.zero;
            if (level == subtree_depth - 1) completed = carry;
        }
        assert(level <= depth);
        self.peaks[level] = carry;
        self.count += span;
        return completed;
    }
};

pub const max_summary_nodes: u32 = 32;

/// Precomputed maximal aligned power-of-2 subtrees for one block's leaves.
pub const Summary = struct {
    nodes: [max_summary_nodes]pallas.Fp = undefined,
    levels: [max_summary_nodes]u8 = undefined,
    len: u8 = 0,
    leaves: u32 = 0,
};

/// Streaming aligned-subtree reducer using batched Sinsemilla x-coordinate inversions.
pub const Builder = struct {
    cur: u64,
    summary: Summary = .{},
    chunk: [64]pallas.Fp = undefined,
    chunk_len: u8 = 0,

    pub fn init(start_count: u64) Builder {
        assert(start_count <= max_leaves);
        return .{ .cur = start_count };
    }

    pub fn push(self: *Builder, commitment: [32]u8) Error!void {
        if (self.cur >= max_leaves) return error.TreeFull;
        assert(self.summary.leaves < subtree_leaves - 1);
        const leaf = pallas.Fp.from_bytes(commitment) catch return error.NonCanonicalCommitment;
        if (self.chunk_len == 0 and (self.cur & 63) != 0) {
            self.push_node(self.cur, 0, leaf);
            self.cur += 1;
            self.summary.leaves += 1;
            return;
        }
        self.chunk[self.chunk_len] = leaf;
        self.chunk_len += 1;
        self.cur += 1;
        self.summary.leaves += 1;
        if (self.chunk_len == 64) {
            const node = reduce_aligned_chunk(&self.chunk, 6);
            self.push_node(self.cur - 64, 6, node);
            self.chunk_len = 0;
        }
    }

    pub fn finish(self: *Builder) Summary {
        assert(self.chunk_len < 64);
        var off: u8 = 0;
        var pos = self.cur - self.chunk_len;
        while (off < self.chunk_len) {
            const rem = self.chunk_len - off;
            const lvl = aligned_chunk_level(off, rem);
            const span: u8 = @as(u8, 1) << @intCast(lvl);
            const node = reduce_aligned_chunk(self.chunk[off .. off + span], lvl);
            self.push_node(pos, lvl, node);
            off += span;
            pos += span;
        }
        assert(pos == self.cur);
        self.chunk_len = 0;
        return self.summary;
    }

    fn push_node(self: *Builder, start_pos: u64, start_lvl: u8, start_node: pallas.Fp) void {
        assert(start_lvl < subtree_depth);
        var pos = start_pos;
        var lvl = start_lvl;
        var node = start_node;
        while (self.summary.len > 0 and
            self.summary.levels[self.summary.len - 1] == lvl and
            ((pos >> @intCast(lvl)) & 1) == 1)
        {
            const left = self.summary.nodes[self.summary.len - 1];
            self.summary.len -= 1;
            node = sinsemilla.merkle_crh(lvl, left, node);
            pos -= @as(u64, 1) << @intCast(lvl);
            lvl += 1;
            assert(lvl < subtree_depth);
        }
        assert(self.summary.len < max_summary_nodes);
        self.summary.nodes[self.summary.len] = node;
        self.summary.levels[self.summary.len] = lvl;
        self.summary.len += 1;
    }
};

fn aligned_chunk_level(off: u8, rem: u8) u8 {
    assert(rem > 0 and rem <= 64);
    const max_align: u8 = if (off == 0) 6 else @intCast(@ctz(off));
    const max_fit: u8 = 7 - @as(u8, @intCast(@clz(rem)));
    const lvl = @min(max_align, max_fit);
    assert((@as(u8, 1) << @intCast(lvl)) <= rem);
    return lvl;
}

fn reduce_aligned_chunk(buf: []pallas.Fp, target_level: u8) pallas.Fp {
    const count: usize = @as(usize, 1) << @intCast(target_level);
    assert(buf.len == count and target_level <= 6);
    var cur = count;
    var lvl: u8 = 0;
    while (lvl < target_level) : (lvl += 1) {
        const next = cur / 2;
        sinsemilla.merkle_crh_batch(lvl, buf[0..cur], buf[0..next]);
        cur = next;
    }
    assert(cur == 1);
    return buf[0];
}

comptime {
    assert(depth == 32);
    assert(subtree_depth == 16);
    assert(subtree_depth < depth);
    assert(subtree_leaves == 65_536);
    assert(max_leaves == 4_294_967_296);
    assert((max_leaves & (subtree_leaves - 1)) == 0);
    assert(@sizeOf(Tree) == 1064);
    assert(empty_roots[0].eql(uncommitted_leaf));
    assert(legacy_max_bytes == 1090);
}

// ============================================================================
// Tests (empty roots, zcashd vectors, legacy frontiers, nu7.zref replay, props)
// ============================================================================

fn test_encode_legacy_from_leaves(leaves: []const [32]u8, pad_parents: bool, out: []u8) u32 {
    var left: ?pallas.Fp = null;
    var right: ?pallas.Fp = null;
    var parents = [_]?pallas.Fp{null} ** (depth - 1);
    var max_parent_len: u8 = 0;

    for (leaves) |cm| {
        const leaf = pallas.Fp.from_bytes(cm) catch unreachable;
        if (left == null) {
            left = leaf;
        } else if (right == null) {
            right = leaf;
        } else {
            var carry = sinsemilla.merkle_crh(0, left.?, right.?);
            left = leaf;
            right = null;
            var idx: u8 = 0;
            while (idx < depth - 1) : (idx += 1) {
                if (parents[idx]) |p| {
                    carry = sinsemilla.merkle_crh(idx + 1, p, carry);
                    parents[idx] = null;
                } else {
                    parents[idx] = carry;
                    if (idx + 1 > max_parent_len) max_parent_len = idx + 1;
                    break;
                }
            }
        }
    }

    const plen: u8 = if (pad_parents) depth - 1 else max_parent_len;
    var pos: u32 = 0;
    pos = test_write_opt(out, pos, left);
    pos = test_write_opt(out, pos, right);
    out[pos] = plen;
    pos += 1;
    var idx: u8 = 0;
    while (idx < plen) : (idx += 1) {
        pos = test_write_opt(out, pos, parents[idx]);
    }
    return pos;
}

fn test_write_opt(out: []u8, pos: u32, opt: ?pallas.Fp) u32 {
    if (opt) |val| {
        out[pos] = 1;
        out[pos + 1 ..][0..32].* = val.to_bytes();
        return pos + 33;
    }
    out[pos] = 0;
    return pos + 1;
}

test "all 33 empty_roots match live Sinsemilla MerkleCRH and SHA-256 checksum" {
    const testing = std.testing;
    const Sha256 = std.crypto.hash.sha2.Sha256;

    try testing.expect(empty_roots[0].eql(uncommitted_leaf));
    var hasher = Sha256.init(.{});
    hasher.update(&empty_roots[0].to_bytes());
    var cur = uncommitted_leaf;
    var level: u8 = 0;
    while (level < depth) : (level += 1) {
        cur = sinsemilla.merkle_crh(level, cur, cur);
        try testing.expect(cur.eql(empty_roots[level + 1]));
        hasher.update(&empty_roots[level + 1].to_bytes());
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    const expected_sha256 = [32]u8{
        0x3d, 0x3c, 0x40, 0x3b, 0xc8, 0xb2, 0x62, 0x12,
        0x30, 0xcd, 0x07, 0xc5, 0x8d, 0xaf, 0xd1, 0x89,
        0xf2, 0xce, 0x1e, 0x52, 0x41, 0xe7, 0xf3, 0xa4,
        0xba, 0x8d, 0x8b, 0x8b, 0xd7, 0xcb, 0x5f, 0x57,
    };
    try testing.expectEqualSlices(u8, &expected_sha256, &digest);
    const empty_tree = Tree.init();
    try testing.expectEqualSlices(u8, &empty_roots[depth].to_bytes(), &empty_tree.root());
}

test "upstream vector: zcashd 5-commitment Orchard anchor and prefix checks" {
    const testing = std.testing;

    // From zcashd src/test/data/merkle_roots_orchard.h and orchard/src/tree.rs.
    const commitments = [_][32]u8{
        .{
            0x68, 0x13, 0x5c, 0xf4, 0x99, 0x33, 0x22, 0x90,
            0x99, 0xa4, 0x4e, 0xc9, 0x9a, 0x75, 0xe1, 0xe1,
            0xcb, 0x46, 0x40, 0xf9, 0xb5, 0xbd, 0xec, 0x6b,
            0x32, 0x23, 0x85, 0x6f, 0xea, 0x16, 0x39, 0x0a,
        },
        .{
            0x78, 0x31, 0x50, 0x08, 0xfb, 0x29, 0x98, 0xb4,
            0x30, 0xa5, 0x73, 0x1d, 0x67, 0x26, 0x20, 0x7d,
            0xc0, 0xf0, 0xec, 0x81, 0xea, 0x64, 0xaf, 0x5c,
            0xf6, 0x12, 0x95, 0x69, 0x01, 0xe7, 0x2f, 0x0e,
        },
        .{
            0xee, 0x94, 0x88, 0x05, 0x3a, 0x30, 0xc5, 0x96,
            0xb4, 0x30, 0x14, 0x10, 0x5d, 0x34, 0x77, 0xe6,
            0xf5, 0x78, 0xc8, 0x92, 0x40, 0xd1, 0xd1, 0xee,
            0x17, 0x43, 0xb7, 0x7b, 0xb6, 0xad, 0xc4, 0x0a,
        },
        .{
            0x9d, 0xdc, 0xe7, 0xf0, 0x65, 0x01, 0xf3, 0x63,
            0x76, 0x8c, 0x5b, 0xca, 0x3f, 0x26, 0x46, 0x60,
            0x83, 0x4d, 0x4d, 0xf4, 0x46, 0xd1, 0x3e, 0xfc,
            0xd7, 0xc6, 0xf1, 0x7b, 0x16, 0x7a, 0xac, 0x1a,
        },
        .{
            0xbd, 0x86, 0x16, 0x81, 0x1c, 0x6f, 0x5f, 0x76,
            0x9e, 0xa4, 0x53, 0x9b, 0xba, 0xff, 0x0f, 0x19,
            0x8a, 0x6c, 0xdf, 0x3b, 0x28, 0x0d, 0xd4, 0x99,
            0x26, 0x16, 0x3b, 0xd5, 0x3f, 0x53, 0xa1, 0x21,
        },
    };
    const expected_anchor = [32]u8{
        0xc8, 0x75, 0xbe, 0x2d, 0x60, 0x87, 0x3f, 0x8b,
        0xcd, 0xeb, 0x91, 0x28, 0x2e, 0x64, 0x2e, 0x0c,
        0xc6, 0x5f, 0xf7, 0xd0, 0x64, 0x2d, 0x13, 0x7b,
        0x28, 0xcf, 0x28, 0xcc, 0x9c, 0x52, 0x7f, 0x0e,
    };

    var tree = Tree.init();
    var legacy_buf: [legacy_max_bytes]u8 = undefined;
    for (commitments, 0..) |cm, idx| {
        try tree.append(cm);
        try testing.expectEqual(@as(u64, idx + 1), tree.size());
        const enc_len = test_encode_legacy_from_leaves(
            commitments[0 .. idx + 1],
            false,
            &legacy_buf,
        );
        const from_leg = try Tree.from_legacy(legacy_buf[0..enc_len]);
        try testing.expectEqualSlices(u8, &tree.root(), &from_leg.root());
    }
    try testing.expectEqualSlices(u8, &expected_anchor, &tree.root());
}

test "legacy frontier deserialization boundaries, capacity 2^32, and malformed inputs" {
    const testing = std.testing;

    // Empty tree (trimmed and 31-padded).
    const empty_min = [_]u8{ 0, 0, 0 };
    const t0 = try Tree.from_legacy(&empty_min);
    try testing.expectEqual(@as(u64, 0), t0.size());
    try testing.expectEqualSlices(u8, &empty_roots[depth].to_bytes(), &t0.root());

    const empty_pad = [_]u8{ 0, 0, 31 } ++ ([_]u8{0} ** 31);
    const t0_pad = try Tree.from_legacy(&empty_pad);
    try testing.expectEqual(@as(u64, 0), t0_pad.size());

    // Capacity boundary: 2^32 - 2 -> append 2 leaves reaches 2^32, 3rd returns TreeFull.
    var near_full_buf: [legacy_max_bytes]u8 = undefined;
    var p: u32 = 0;
    near_full_buf[p] = 1;
    near_full_buf[p + 1 ..][0..32].* = pallas.Fp.from_u64(10).to_bytes();
    p += 33;
    near_full_buf[p] = 0;
    p += 1;
    near_full_buf[p] = 31;
    p += 1;
    var lv: u8 = 0;
    while (lv < 31) : (lv += 1) {
        near_full_buf[p] = 1;
        near_full_buf[p + 1 ..][0..32].* = pallas.Fp.from_u64(100 + lv).to_bytes();
        p += 33;
    }
    var near_full = try Tree.from_legacy(near_full_buf[0..p]);
    try testing.expectEqual(max_leaves - 1, near_full.size());
    try near_full.append(pallas.Fp.from_u64(999).to_bytes());
    try testing.expectEqual(max_leaves, near_full.size());
    try testing.expectError(error.TreeFull, near_full.append(pallas.Fp.from_u64(1000).to_bytes()));

    // Non-canonical commitment rejected without mutating tree.
    var t_check = Tree.init();
    try testing.expectError(error.NonCanonicalCommitment, t_check.append([_]u8{0xff} ** 32));
    try testing.expectEqual(@as(u64, 0), t_check.size());

    // Malformed legacy encodings fail closed.
    try testing.expectError(error.Truncated, Tree.from_legacy(&.{}));
    try testing.expectError(error.Truncated, Tree.from_legacy(&[_]u8{ 0, 0 }));
    try testing.expectError(error.TrailingData, Tree.from_legacy(&[_]u8{ 0, 0, 0, 0 }));
    try testing.expectError(error.InvalidLegacyTree, Tree.from_legacy(&[_]u8{ 2, 0, 0 }));
    try testing.expectError(error.InvalidLegacyTree, Tree.from_legacy(&[_]u8{ 0, 0, 32 }));
    try testing.expectError(error.NonCanonical, Tree.from_legacy(&[_]u8{ 0, 0, 253, 5, 0 }));
    const left_none_right_some = [_]u8{ 0, 1 } ++ ([_]u8{0} ** 32) ++ [_]u8{0};
    try testing.expectError(error.InvalidLegacyTree, Tree.from_legacy(&left_none_right_some));
    const left_none_parent_some = [_]u8{ 0, 0, 1, 1 } ++ ([_]u8{0} ** 32);
    try testing.expectError(error.InvalidLegacyTree, Tree.from_legacy(&left_none_parent_some));
    const bad_fp_legacy = [_]u8{1} ++ ([_]u8{0xff} ** 32) ++ [_]u8{ 0, 0 };
    try testing.expectError(error.NonCanonicalCommitment, Tree.from_legacy(&bad_fp_legacy));
}

test "legacy frontier full 2^32 capacity, oversize, and exhaustive truncation" {
    const testing = std.testing;

    var full_buf: [legacy_max_bytes]u8 = undefined;
    var pos: u32 = 0;
    pos = test_write_opt(&full_buf, pos, pallas.Fp.from_u64(10));
    pos = test_write_opt(&full_buf, pos, pallas.Fp.from_u64(999));
    full_buf[pos] = depth - 1;
    pos += 1;
    var lv: u8 = 0;
    while (lv < depth - 1) : (lv += 1) {
        pos = test_write_opt(&full_buf, pos, pallas.Fp.from_u64(100 + lv));
    }
    try testing.expectEqual(legacy_max_bytes, pos);

    // Every strict prefix of a valid legacy tree fails closed with Truncated.
    var cut: u32 = 0;
    while (cut < pos) : (cut += 1) {
        try testing.expectError(error.Truncated, Tree.from_legacy(full_buf[0..cut]));
    }

    // Loading a full 2^32-leaf tree directly via from_legacy matches near-full + append.
    var full_tree = try Tree.from_legacy(full_buf[0..pos]);
    try testing.expectEqual(max_leaves, full_tree.size());
    try testing.expectError(
        error.TreeFull,
        full_tree.append(pallas.Fp.from_u64(1).to_bytes()),
    );

    var near_buf: [legacy_max_bytes]u8 = undefined;
    var np: u32 = 0;
    np = test_write_opt(&near_buf, np, pallas.Fp.from_u64(10));
    np = test_write_opt(&near_buf, np, null);
    near_buf[np] = depth - 1;
    np += 1;
    lv = 0;
    while (lv < depth - 1) : (lv += 1) {
        np = test_write_opt(&near_buf, np, pallas.Fp.from_u64(100 + lv));
    }
    var near_tree = try Tree.from_legacy(near_buf[0..np]);
    try near_tree.append(pallas.Fp.from_u64(999).to_bytes());
    try testing.expectEqualSlices(u8, &near_tree.root(), &full_tree.root());

    // Oversized input past legacy_max_bytes + 8 fails closed.
    const oversized = [_]u8{0} ** (legacy_max_bytes + 9);
    try testing.expectError(error.InvalidLegacyTree, Tree.from_legacy(&oversized));
}

test "seeded property test: incremental tree matches full-level folding and legacy roundtrip" {
    const testing = std.testing;

    var leaves: [35][32]u8 = undefined;
    var state: u64 = 0x4f72_6368_6172_6454;
    for (&leaves) |*leaf| {
        var wide: [64]u8 = undefined;
        for (&wide) |*b| {
            state +%= 0x9e3779b97f4a7c15;
            var z = state;
            z = (z ^ (z >> 30)) *% 0xbf58476d1ce4e5b9;
            b.* = @truncate(z >> 24);
        }
        leaf.* = pallas.Fp.from_bytes_wide(wide).to_bytes();
    }

    var tree = Tree.init();
    var legacy_buf: [legacy_max_bytes]u8 = undefined;
    var count: u32 = 0;
    while (count < leaves.len) : (count += 1) {
        try tree.append(leaves[count]);
        const cur_len = count + 1;

        // Check against legacy encoding (both trimmed and 31-padded) and every truncation.
        const trim_len = test_encode_legacy_from_leaves(leaves[0..cur_len], false, &legacy_buf);
        const from_trim = try Tree.from_legacy(legacy_buf[0..trim_len]);
        try testing.expectEqual(tree.size(), from_trim.size());
        try testing.expectEqualSlices(u8, &tree.root(), &from_trim.root());

        if (cur_len == 1 or cur_len == 2 or cur_len == 4 or cur_len == 16 or cur_len == 33) {
            const pad_len = test_encode_legacy_from_leaves(leaves[0..cur_len], true, &legacy_buf);
            const from_pad = try Tree.from_legacy(legacy_buf[0..pad_len]);
            try testing.expectEqualSlices(u8, &tree.root(), &from_pad.root());

            // Independent level-by-level fold up to depth 6, then empty siblings to depth 32.
            var layer: [64]pallas.Fp = .{uncommitted_leaf} ** 64;
            var k: u32 = 0;
            while (k < cur_len) : (k += 1) {
                layer[k] = try pallas.Fp.from_bytes(leaves[k]);
            }
            var width: u32 = 64;
            var lv: u8 = 0;
            while (width > 1) : (lv += 1) {
                width >>= 1;
                var idx: u32 = 0;
                while (idx < width) : (idx += 1) {
                    layer[idx] = sinsemilla.merkle_crh(lv, layer[2 * idx], layer[2 * idx + 1]);
                }
            }
            var root_cur = layer[0];
            while (lv < depth) : (lv += 1) {
                root_cur = sinsemilla.merkle_crh(lv, root_cur, empty_roots[lv]);
            }
            try testing.expectEqualSlices(u8, &root_cur.to_bytes(), &tree.root());
        }
    }
}

fn test_apply_block_actions(
    orchard: *Tree,
    ironwood: *Tree,
    block_bytes: []const u8,
) !struct { orchard: u32, ironwood: u32 } {
    const block = @import("../block.zig");
    const tx = @import("../../chain/root.zig").transaction;
    const codec = @import("../../common/root.zig").codec;
    const testing = std.testing;

    const parsed = try block.Parsed.parse(block_bytes, .mainnet);
    var tx_reader = try codec.Reader.init(parsed.transactions);
    var o_added: u32 = 0;
    var i_added: u32 = 0;

    var tx_idx: u32 = 0;
    while (tx_idx < parsed.count) : (tx_idx += 1) {
        const parsed_tx = try tx.Tx.read(&tx_reader);
        var oi: u32 = 0;
        while (oi < parsed_tx.orchard.count) : (oi += 1) {
            const offset: u32 = oi * 820 + 96;
            try orchard.append(parsed_tx.orchard.items[offset..][0..32].*);
            o_added += 1;
        }
        var ii: u32 = 0;
        while (ii < parsed_tx.ironwood.count) : (ii += 1) {
            const offset: u32 = ii * 820 + 96;
            try ironwood.append(parsed_tx.ironwood.items[offset..][0..32].*);
            i_added += 1;
        }
    }
    try testing.expectEqual(@as(u32, 0), tx_reader.left());
    return .{ .orchard = o_added, .ironwood = i_added };
}

test "mainnet fixtures/nu7.zref replay: Orchard and Ironwood trees after height 3543405" {
    const testing = std.testing;
    const reference = @import("../../testing/root.zig").reference;

    const filedata = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(filedata);

    var reader = try reference.Reader.init(filedata);
    var orchard = try Tree.from_legacy(reader.trees[1]);
    var ironwood = try Tree.from_legacy(reader.trees[2]);
    try testing.expectEqual(@as(u64, 50_480_873), orchard.size());
    try testing.expectEqual(@as(u64, 1_050_414), ironwood.size());

    var orchard_root = orchard.root();
    var ironwood_root = ironwood.root();
    var checked_blocks: u32 = 0;
    var orchard_appends: u32 = 0;
    var ironwood_appends: u32 = 0;

    var rec_idx: u32 = 0;
    while (rec_idx < reference.count) : (rec_idx += 1) {
        const record = try reader.next();
        if (record.height < reference.activation) continue;
        if (record.height == reference.activation) {
            try testing.expectEqualSlices(u8, &record.roots[1], &orchard_root);
            try testing.expectEqualSlices(u8, &record.roots[2], &ironwood_root);
            continue;
        }

        const added = try test_apply_block_actions(&orchard, &ironwood, record.bytes);
        orchard_appends += added.orchard;
        ironwood_appends += added.ironwood;
        if (added.orchard > 0 or checked_blocks == 0) orchard_root = orchard.root();
        if (added.ironwood > 0 or checked_blocks == 0) ironwood_root = ironwood.root();
        try testing.expectEqualSlices(u8, &record.roots[1], &orchard_root);
        try testing.expectEqualSlices(u8, &record.roots[2], &ironwood_root);
        checked_blocks += 1;
    }

    try testing.expectEqual(@as(u32, 286), checked_blocks);
    try testing.expectEqual(@as(u32, 112), orchard_appends);
    try testing.expectEqual(@as(u32, 804), ironwood_appends);
    try testing.expectEqual(@as(u64, 50_480_873 + 112), orchard.size());
    try testing.expectEqual(@as(u64, 1_050_414 + 804), ironwood.size());
}

const TestSubtreeSpec = struct {
    pub const Tree = @import("orchard.zig").Tree;

    pub fn combine(level: u8, left: [32]u8, right: [32]u8) [32]u8 {
        assert(level < depth);
        const l = pallas.Fp.from_bytes(left) catch unreachable;
        const r = pallas.Fp.from_bytes(right) catch unreachable;
        const out = sinsemilla.merkle_crh(level, l, r).to_bytes();
        assert((out[31] & 0x80) == 0);
        return out;
    }

    pub fn empty_root(level: u8) [32]u8 {
        assert(level <= depth);
        const out = empty_roots[level].to_bytes();
        assert((out[31] & 0x80) == 0);
        return out;
    }
};

fn test_collect_nu7_actions(
    orchard_t: *Tree,
    orchard_p: *Tree,
    ironwood_t: *Tree,
    ironwood_p: *Tree,
    block_bytes: []const u8,
    o_sample: *[32][32]u8,
    o_n: *u32,
    i_sample: *[32][32]u8,
    i_n: *u32,
) !struct { orchard: u32, ironwood: u32 } {
    const block = @import("../block.zig");
    const tx = @import("../../chain/root.zig").transaction;
    const codec = @import("../../common/root.zig").codec;
    const testing = std.testing;
    assert(o_n.* <= o_sample.len and i_n.* <= i_sample.len);

    const parsed = try block.Parsed.parse(block_bytes, .mainnet);
    var tx_reader = try codec.Reader.init(parsed.transactions);
    var o_added: u32 = 0;
    var i_added: u32 = 0;
    var tx_idx: u32 = 0;
    while (tx_idx < parsed.count) : (tx_idx += 1) {
        const parsed_tx = try tx.Tx.read(&tx_reader);
        var oi: u32 = 0;
        while (oi < parsed_tx.orchard.count) : (oi += 1) {
            const cmx: [32]u8 = parsed_tx.orchard.items[oi * 820 + 96 ..][0..32].*;
            try testing.expectEqual(@as(?[32]u8, null), try orchard_t.append_tracking(cmx));
            try orchard_p.append(cmx);
            try testing.expect(std.meta.eql(orchard_t.*, orchard_p.*));
            if (o_n.* < o_sample.len) {
                o_sample[o_n.*] = cmx;
                o_n.* += 1;
            }
            o_added += 1;
        }
        var ii: u32 = 0;
        while (ii < parsed_tx.ironwood.count) : (ii += 1) {
            const cmx: [32]u8 = parsed_tx.ironwood.items[ii * 820 + 96 ..][0..32].*;
            try testing.expectEqual(@as(?[32]u8, null), try ironwood_t.append_tracking(cmx));
            try ironwood_p.append(cmx);
            try testing.expect(std.meta.eql(ironwood_t.*, ironwood_p.*));
            if (i_n.* < i_sample.len) {
                i_sample[i_n.*] = cmx;
                i_n.* += 1;
            }
            i_added += 1;
        }
    }
    assert(tx_reader.left() == 0);
    return .{ .orchard = o_added, .ironwood = i_added };
}

test "Orchard append_tracking: empty-subtree KATs and full boundary index matrix" {
    const sv = @import("../../testing/root.zig").subtree_vectors;

    for ([_]u16{ 0, 1, 3, 16, 770, 0xffff }) |sub_idx| {
        try sv.verify_empty_subtree_kat(TestSubtreeSpec, sub_idx, sv.orchard_empty_subtree_root);
    }

    var rng = sv.Rng.init(0x4f72_6368_6172_6401);
    var tail: [sv.tail_leaves][32]u8 = undefined;
    var lower: [sv.lower_ommer_count][32]u8 = undefined;
    var upper: [sv.upper_ommer_count][32]u8 = undefined;
    var post: [3][32]u8 = undefined;
    for (sv.boundary_indices) |sub_idx| {
        for (&tail) |*n| n.* = rng.next_node();
        for (&lower) |*n| n.* = rng.next_node();
        for (&upper) |*n| n.* = rng.next_node();
        for (&post) |*n| n.* = rng.next_node();
        _ = try sv.verify_boundary_case(TestSubtreeSpec, sub_idx, &tail, &lower, &upper, &post);
    }
}

test "Orchard append_tracking: carry merge into peaks[18], two-step boundaries, and errors" {
    const testing = std.testing;
    const sv = @import("../../testing/root.zig").subtree_vectors;
    var rng = sv.Rng.init(0x4f72_6368_6172_6402);

    // Chain 4 subtrees and verify eager carry leaves peaks[18] populated and peaks[0..18] zero.
    const subs = try sv.verify_four_subtree_chain(TestSubtreeSpec, &rng);
    const m17_0 = TestSubtreeSpec.combine(16, subs[0], subs[1]);
    var parents = [_][32]u8{empty_roots[0].to_bytes()} ** (depth - 1);
    for (0..subtree_depth - 1) |d| parents[d] = empty_roots[d + 1].to_bytes();
    parents[15] = subs[2];
    parents[16] = m17_0;
    const mask3: u32 = (@as(u32, 3) << (subtree_depth - 1)) | 0x7fff;
    var legacy_buf: [legacy_max_bytes]u8 = undefined;
    const enc = sv.encode_legacy_frontier(
        empty_roots[0].to_bytes(),
        null,
        mask3,
        &parents,
        &legacy_buf,
    );
    var t_carry = try Tree.from_legacy(enc);
    const completed = (try t_carry.append_tracking(empty_roots[0].to_bytes())).?;
    try testing.expectEqualSlices(u8, &sv.orchard_empty_subtree_root, &completed);
    const expected_m18 = TestSubtreeSpec.combine(
        17,
        m17_0,
        TestSubtreeSpec.combine(16, subs[2], completed),
    );
    try testing.expectEqualSlices(u8, &expected_m18, &t_carry.peaks[18].to_bytes());
    var lv: u8 = 0;
    while (lv < 18) : (lv += 1) {
        try testing.expect(t_carry.peaks[lv].is_zero());
    }

    // Even-count (right != null) two-step boundaries including full capacity.
    for ([_]u16{ 0, 1, 7, 0x7fff, 0xffff }) |sub_idx| {
        try sv.verify_two_step_boundary(TestSubtreeSpec, sub_idx, &rng);
    }

    // Negative: non-canonical commitment at boundary does not mutate tree or emit subtree.
    const enc0 = sv.encode_legacy_frontier(
        empty_roots[0].to_bytes(),
        null,
        0x7fff,
        &parents,
        &legacy_buf,
    );
    var t_neg = try Tree.from_legacy(enc0);
    const snap = t_neg;
    try testing.expectError(error.NonCanonicalCommitment, t_neg.append_tracking([_]u8{0xff} ** 32));
    try testing.expect(std.meta.eql(snap, t_neg));
    const ok_sub = (try t_neg.append_tracking(empty_roots[0].to_bytes())).?;
    try testing.expectEqualSlices(u8, &sv.orchard_empty_subtree_root, &ok_sub);

    // Negative: full 2^32 tree returns TreeFull (preserving original precedence) without mutation.
    const enc_full = sv.encode_legacy_frontier(
        empty_roots[0].to_bytes(),
        empty_roots[0].to_bytes(),
        0x7fff_ffff,
        &parents,
        &legacy_buf,
    );
    var t_full = try Tree.from_legacy(enc_full);
    const snap_full = t_full;
    try testing.expectError(error.TreeFull, t_full.append_tracking(empty_roots[0].to_bytes()));
    try testing.expectError(error.TreeFull, t_full.append_tracking([_]u8{0xff} ** 32));
    try testing.expect(std.meta.eql(snap_full, t_full));
}

test "Orchard append_tracking: seeded sweep and fixtures/nu7.zref Orchard/Ironwood boundaries" {
    const testing = std.testing;
    const sv = @import("../../testing/root.zig").subtree_vectors;
    const reference = @import("../../testing/root.zig").reference;

    try sv.verify_seeded_property_sweep(TestSubtreeSpec, 0x4f52_4348_5355_4231, 12);

    const filedata = try std.fs.cwd().readFileAlloc(
        testing.allocator,
        "fixtures/nu7.zref",
        reference.file_size,
    );
    defer testing.allocator.free(filedata);

    var reader = try reference.Reader.init(filedata);
    var o_track = try Tree.from_legacy(reader.trees[1]);
    var o_plain = try Tree.from_legacy(reader.trees[1]);
    var i_track = try Tree.from_legacy(reader.trees[2]);
    var i_plain = try Tree.from_legacy(reader.trees[2]);
    var o_root = o_track.root();
    var i_root = i_track.root();

    const o_upper = try sv.extract_upper_frontier(reader.trees[1]);
    const i_upper = try sv.extract_upper_frontier(reader.trees[2]);
    try testing.expectEqual(@as(u16, 770), o_upper.sub_idx);
    try testing.expectEqual(@as(u16, 16), i_upper.sub_idx);

    var o_sample: [32][32]u8 = undefined;
    var i_sample: [32][32]u8 = undefined;
    var o_n: u32 = 0;
    var i_n: u32 = 0;
    var rec_idx: u32 = 0;
    while (rec_idx < reference.count) : (rec_idx += 1) {
        const record = try reader.next();
        if (record.height <= reference.activation) continue;
        const added = try test_collect_nu7_actions(
            &o_track,
            &o_plain,
            &i_track,
            &i_plain,
            record.bytes,
            &o_sample,
            &o_n,
            &i_sample,
            &i_n,
        );
        if (added.orchard > 0) o_root = o_track.root();
        if (added.ironwood > 0) i_root = i_track.root();
        try testing.expectEqualSlices(u8, &record.roots[1], &o_root);
        try testing.expectEqualSlices(u8, &record.roots[2], &i_root);
    }
    try testing.expectEqual(@as(u32, 32), o_n);
    try testing.expectEqual(@as(u32, 32), i_n);

    // Cross real next Mainnet Orchard (771 * 65_536) and Ironwood (17 * 65_536) boundaries.
    _ = try sv.verify_boundary_case(
        TestSubtreeSpec,
        o_upper.sub_idx,
        o_sample[0..sv.tail_leaves],
        o_sample[16..28],
        &o_upper.upper_ommers,
        o_sample[28..32],
    );
    _ = try sv.verify_boundary_case(
        TestSubtreeSpec,
        i_upper.sub_idx,
        i_sample[0..sv.tail_leaves],
        i_sample[16..28],
        &i_upper.upper_ommers,
        i_sample[28..32],
    );
}

test "Orchard Builder and append_summary match append_tracking across alignments and 65536" {
    const testing = std.testing;
    var rng = std.Random.DefaultPrng.init(0x0c4a_12d9_5512_cafe);
    var leaves: [200][32]u8 = undefined;
    for (&leaves, 0..) |*leaf, i| {
        rng.random().bytes(leaf);
        leaf[31] &= 0x0f;
        leaf[0] ^= @truncate(i);
    }

    // 1. Multi-batch sequence from empty tree through odd/even/64-aligned sizes.
    var seq = Tree.init();
    var bat = Tree.init();
    const sizes = [_]usize{ 0, 1, 1, 2, 3, 63, 64, 65, 130, 17, 199 };
    var idx_pos: usize = 0;
    for (sizes) |n| {
        var b = Builder.init(bat.size());
        var exp_comp: ?[32]u8 = null;
        for (0..n) |j| {
            const cm = leaves[(idx_pos + j) % leaves.len];
            if (try seq.append_tracking(cm)) |r| exp_comp = r;
            try b.push(cm);
        }
        const sum = b.finish();
        const got_comp = try bat.append_summary(&sum);
        try testing.expectEqual(exp_comp, got_comp);
        try testing.expect(std.meta.eql(seq, bat));
        try testing.expectEqualSlices(u8, &seq.root(), &bat.root());
        idx_pos += n;
    }

    // 2. Subtree completion boundary (65,536) from odd, even, middle, and exact end offsets.
    for ([_]u64{ 65_500, 65_534, 65_535 }) |start_at| {
        for ([_]usize{ 1, 2, 3, 40, 100 }) |count| {
            var s_tree = Tree.init();
            s_tree.count = start_at;
            for (0..depth) |d| {
                if (((start_at >> @intCast(d)) & 1) == 1) {
                    s_tree.peaks[d] = try pallas.Fp.from_bytes(leaves[d + 2]);
                }
            }
            var b_tree = s_tree;
            var b = Builder.init(b_tree.size());
            var exp_comp: ?[32]u8 = null;
            for (0..count) |j| {
                const cm = leaves[(j + 35) % leaves.len];
                if (try s_tree.append_tracking(cm)) |r| exp_comp = r;
                try b.push(cm);
            }
            const sum = b.finish();
            const got_comp = try b_tree.append_summary(&sum);
            try testing.expectEqual(exp_comp, got_comp);
            try testing.expect(std.meta.eql(s_tree, b_tree));
            try testing.expectEqualSlices(u8, &s_tree.root(), &b_tree.root());
        }
    }

    // 3. Non-canonical commitment fails closed.
    var bad_builder = Builder.init(0);
    try testing.expectError(error.NonCanonicalCommitment, bad_builder.push([_]u8{0xff} ** 32));
}
