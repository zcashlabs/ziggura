//! Comprehensive tests for ZIP 248 / ZIP 280 / ZIP 273 v7 decoding, digests, rules, and sighashes.
//! Uses official Rust/Python oracle vectors plus deterministic seeded property tests.
const std = @import("std");
const assert = std.debug.assert;
const c = @import("../../common/root.zig").codec;
const env = @import("envelope.zig");
const bun = @import("bundles.zig");
const dig = @import("digest.zig");
const rul = @import("rules.zig");

fn raw_hash(hex: *const [64]u8) c.Hash {
    var out: c.Hash = undefined;
    const res = std.fmt.hexToBytes(&out, hex) catch unreachable;
    assert(res.len == 32);
    assert(hex.len == 64);
    return out;
}

fn hex_bytes(buf: []u8, hex: []const u8) []const u8 {
    assert(hex.len % 2 == 0);
    assert(buf.len >= hex.len / 2);
    return std.fmt.hexToBytes(buf[0 .. hex.len / 2], hex) catch unreachable;
}

const SigExpect = struct {
    kind: enum { legacy, pq, sapling, orchard, ironwood },
    index: ?u32,
    hash: *const [64]u8,
};

const TypedVector = struct {
    bytes: []const u8,
    amounts: []const u64,
    scripts: []const []const u8,
    txid: *const [64]u8,
    auth: *const [64]u8,
    sigs: []const SigExpect,
};

const p2pkh_0 = "76a9141c1d1e1f202122232425262728292a2b2c2d2e2f88ac";
const p2sh_1 = "a9143b3c3d3e3f404142434445464748494a4b4c4d4e87";
const p2pkh_2 = "76a9145a5b5c5d5e5f606162636465666768696a6b6c6d88ac";

const typed_vectors = [_]TypedVector{
    .{
        .bytes = @embedFile("../../testdata/v7/v7-vec-0.bin"),
        .amounts = &.{ 2_000_000, 500_000 },
        .scripts = &.{ p2pkh_0, p2sh_1 },
        .txid = "25ee0e74580b4ed2137976abceec4499b05f603d17c3669894f40f477565cc05",
        .auth = "68c31a4d61fdbbbb23acef12ac3c6eb95fd49de9ff628d4333084bda73fe7e30",
        .sigs = &.{
            .{
                .kind = .legacy,
                .index = 0,
                .hash = "d3630978097e95bda25c3a1a2d07b955dc8602d6da3c8ec05266660f436ab4e2",
            },
            .{
                .kind = .legacy,
                .index = 1,
                .hash = "98f8934f31aaf4ecf237d39b80820d455060d4d7b29a4b72d2ebb3a46ced3e39",
            },
            .{
                .kind = .sapling,
                .index = 0,
                .hash = "10be8451ee99b189e21886c5a12a5a2b1c0c4dc78e806bae7f60a7ed2402a5fd",
            },
            .{
                .kind = .sapling,
                .index = 1,
                .hash = "486b90be69d26f5d6ad8a78600a47ee5ce2225c84a23ee11327cbafcef08bbb7",
            },
            .{
                .kind = .sapling,
                .index = null,
                .hash = "956ff44357841a40d18b076e76e98456a8a0ba5406c519bf0b007b19c73fa164",
            },
            .{
                .kind = .orchard,
                .index = 0,
                .hash = "35a7f699cbcd1f686e3ec025259b99a76d3659bc2d81abccc768ac969c92b024",
            },
            .{
                .kind = .orchard,
                .index = 1,
                .hash = "1e35b61f71ac333402a2701add1534cc1113783f57a262eb58a67e5c3e56207b",
            },
            .{
                .kind = .orchard,
                .index = null,
                .hash = "5b43e2a024f3dafb57d7a7a05340c38c33096d3a5a135aef95a4576f85771d72",
            },
            .{
                .kind = .ironwood,
                .index = 0,
                .hash = "149bb901368e279037333518a8500fed4fb585044333f2218d9a4e23905424d6",
            },
            .{
                .kind = .ironwood,
                .index = 1,
                .hash = "e107580e6b441179b95e7c362c9fc45ebb9978372a7fe2a7a5a5c50418afbbcb",
            },
            .{
                .kind = .ironwood,
                .index = null,
                .hash = "a443e083c22133ebf774aca0b5f6bb3eac2e1fdbc262ed2cb7edc736b6adf6ab",
            },
        },
    },
    .{
        .bytes = @embedFile("../../testdata/v7/v7-vec-1.bin"),
        .amounts = &.{ 100_000, 200_000, 300_000 },
        .scripts = &.{ p2pkh_0, p2sh_1, p2pkh_2 },
        .txid = "637ddaf4b7d5ad788187cf0c057d8bf8f41ee629c925941c97deb35f266d4892",
        .auth = "0f968d61ff4c9d5931e9cfdac5e841aafbd17f5350e38c21f83939ed44440c4d",
        .sigs = &.{
            .{
                .kind = .legacy,
                .index = 0,
                .hash = "b182f8c594659279dd5c641ea6ff2dade77f8bb84268843590f97a010b72a4cc",
            },
            .{
                .kind = .legacy,
                .index = 1,
                .hash = "5bca31913eab9aed86f03aef8ba68c364e6da748cb31e7c094597d45b0a12051",
            },
            .{
                .kind = .legacy,
                .index = 2,
                .hash = "d7908eba7d10d68d6846fc75931d656115678892c1e5c65f5e8079e4197b7c10",
            },
            .{
                .kind = .ironwood,
                .index = 0,
                .hash = "0302f5813add7f024d7bb7356011391f2925a3f1c035ad61e802543319afb549",
            },
            .{
                .kind = .ironwood,
                .index = 1,
                .hash = "326666c2df66d037653f7b14d47daae6ac01dcea6193a7cf89aebc6645baa344",
            },
            .{
                .kind = .ironwood,
                .index = null,
                .hash = "2d5a05d9e4307ec0606c78a1dc683f2fa19766b7590a4793a0a9151f83791078",
            },
        },
    },
    .{
        .bytes = @embedFile("../../testdata/v7/v7-vec-2.bin"),
        .amounts = &.{},
        .scripts = &.{},
        .txid = "584e00ab0ab7c747674f0b6f0c0dfdd403b2da2481ea94bd1f7cfa7af033c51a",
        .auth = "2a5ae1e9d88ae7ba0d105bc14731b5818e451f08a901ddbeef756ab6026a332c",
        .sigs = &.{
            .{
                .kind = .sapling,
                .index = 0,
                .hash = "cf8acbb10d9555adad06e4d9b79767b79a3f4465f439e5f4defe984ca69dda83",
            },
            .{
                .kind = .sapling,
                .index = 1,
                .hash = "f2b0018f988bd6f0f7730527aa587df85f797c4d97fb558175836f8beb907b11",
            },
            .{
                .kind = .sapling,
                .index = null,
                .hash = "2243d151b188ef32fe4fe9faa5f683da4321ce336083ed982c55a78b6792d5d5",
            },
        },
    },
    .{
        .bytes = @embedFile("../../testdata/v7/v7-vec-3.bin"),
        .amounts = &.{},
        .scripts = &.{},
        .txid = "d59fa86d8027c9cf0fdef94efba13d0143a544aa9cb42bc31e4635317d1641b5",
        .auth = "1cf86bc7b5abbf6c44c9cc77d5f7f280938ddec0668805f415bb07e3f184b536",
        .sigs = &.{
            .{
                .kind = .ironwood,
                .index = 0,
                .hash = "5bc294d8a10df89a87fbfb7f72416870e7df68710638b0f1ab42f10a85509b49",
            },
            .{
                .kind = .ironwood,
                .index = 1,
                .hash = "b1631b7ac337db4e6eed4702dadcce1a8a1a7ce85e8544a8643b38549bbc543f",
            },
            .{
                .kind = .ironwood,
                .index = null,
                .hash = "5659d10ca3fa95b83ec010d6e1332ce174cfefd9743fe018f402b696c13586c7",
            },
        },
    },
    .{
        .bytes = @embedFile("../../testdata/v7/v7-vec-4.bin"),
        .amounts = &.{},
        .scripts = &.{},
        .txid = "3e3161920559d92d85435638e7b8e86bbe256022678f0dc63c6021fcdf385d08",
        .auth = "a5891b683e8e0a1d1ace1b32fda78f7e99d343d5fe9f26cb8489fbe18a0e2291",
        .sigs = &.{},
    },
    .{
        .bytes = @embedFile("../../testdata/v7/v7-vec-5.bin"),
        .amounts = &.{ 1_500_000, 700_000 },
        .scripts = &.{ p2pkh_0, p2sh_1 },
        .txid = "a091ed255c2a01b03fa467e4e9fe9cb87bf4668721a810beddeeea1e98e53406",
        .auth = "43be9eac16d13fdc1fe60eb0128a95a46329c0226357df14bbff93dd6849b4b1",
        .sigs = &.{
            .{
                .kind = .legacy,
                .index = 0,
                .hash = "025fe8cbb89354bbdfa541eb91b3a3c21f1391fbddf0f72bf058ec46106036bc",
            },
            .{
                .kind = .legacy,
                .index = 1,
                .hash = "fe4fa2ff2f2f0276c17c735c165514bc5b9abfea51be1e38ef9984423fbcc665",
            },
        },
    },
};

test "official typed v7 vectors match txid, auth digest, NU8 rules, and all variant 0 sighashes" {
    var script_bufs: [3][64]u8 = undefined;
    var spent_buf: [3]dig.LegacySpent = undefined;
    for (typed_vectors) |tv| {
        const view = try bun.decode(tv.bytes);
        try rul.check_nu8(&view);
        const ids = try dig.ids(&view);
        try std.testing.expectEqual(raw_hash(tv.txid), ids.txid);
        try std.testing.expectEqual(raw_hash(tv.auth), ids.auth);
        for (tv.amounts, 0..) |amount, i| {
            spent_buf[i] = .{
                .amount = amount,
                .script_pubkey = hex_bytes(&script_bufs[i], tv.scripts[i]),
            };
        }
        const spent = spent_buf[0..tv.amounts.len];
        const prefix = try dig.sighash_prefix(&view, spent, &.{});
        for (tv.sigs) |sig| {
            const actual = try eval_sighash(&prefix, &view, spent, &.{}, sig);
            try std.testing.expectEqual(raw_hash(sig.hash), actual);
        }
    }
}

fn eval_sighash(
    prefix: *const dig.SighashPrefix,
    view: *const bun.View,
    legacy_spent: []const dig.LegacySpent,
    pq_spent: []const dig.PqSpent,
    sig: SigExpect,
) !c.Hash {
    assert(view.version == env.tx_version);
    assert(view.header.len == env.header_len);
    return switch (sig.kind) {
        .legacy => dig.sighash_legacy(
            prefix,
            view,
            sig.index.?,
            dig.sighash_all,
            legacy_spent[sig.index.?],
        ),
        .pq => dig.sighash_pq(prefix, view, sig.index.?, pq_spent[sig.index.?]),
        .sapling => dig.sighash_shielded(
            prefix,
            view,
            .sapling,
            if (sig.index) |idx| .{ .spend_auth = idx } else .binding,
        ),
        .orchard => dig.sighash_shielded(
            prefix,
            view,
            .orchard,
            if (sig.index) |idx| .{ .spend_auth = idx } else .binding,
        ),
        .ironwood => dig.sighash_shielded(
            prefix,
            view,
            .ironwood,
            if (sig.index) |idx| .{ .spend_auth = idx } else .binding,
        ),
    };
}

test "official typed vectors inspect rich coinbase, NSM delta, and block context" {
    const rich = try bun.decode(typed_vectors[3].bytes);
    try std.testing.expect(rich.is_coinbase());
    try std.testing.expectEqual(@as(u32, 3_000_000), rich.coinbase.block_height);
    try std.testing.expectEqual(@as(u64, 156_250_000), rich.coinbase.block_subsidy);
    try std.testing.expectEqual(@as(u32, 2), rich.coinbase.lockbox_count);
    try std.testing.expectEqual(@as(u32, 3), rich.coinbase.signal_count);
    try std.testing.expect(rich.coinbase.has_poll_digest);
    try std.testing.expectEqual(@as([16]u8, @splat(0x5a)), rich.coinbase.poll_digest);
    try rul.check_block_context(&rich, 3_000_000, 1_700_000_000, true);
    try std.testing.expectError(
        error.CoinbaseRule,
        rul.check_block_context(&rich, 3_000_000, 1_700_000_000, false),
    );
    try std.testing.expectError(
        error.CoinbaseRule,
        rul.check_block_context(&rich, 3_000_001, 1_700_000_000, true),
    );

    const nsm = try bun.decode(typed_vectors[5].bytes);
    try std.testing.expect(!nsm.is_coinbase());
    try std.testing.expectEqual(@as(i64, -20_000), nsm.fee);
    try std.testing.expectEqual(@as(i64, -1_000_000), nsm.deltas.nsm);
    try rul.check_block_context(&nsm, 3_000_040, 1_700_000_000, false);
    try std.testing.expectError(
        error.Expiry,
        rul.check_block_context(&nsm, 3_000_041, 1_700_000_000, false),
    );
}

test "official envelope vectors match digests and fail NU8 validation with exact errors" {
    const EnvCase = struct {
        bytes: []const u8,
        txid: *const [64]u8,
        auth: *const [64]u8,
        err: env.Error,
    };
    const cases = [_]EnvCase{
        .{
            .bytes = @embedFile("../../testdata/v7/v7-env-0.bin"),
            .txid = "584e00ab0ab7c747674f0b6f0c0dfdd403b2da2481ea94bd1f7cfa7af033c51a",
            .auth = "a5891b683e8e0a1d1ace1b32fda78f7e99d343d5fe9f26cb8489fbe18a0e2291",
            .err = error.MissingAuth,
        },
        .{
            .bytes = @embedFile("../../testdata/v7/v7-env-1.bin"),
            .txid = "637ddaf4b7d5ad788187cf0c057d8bf8f41ee629c925941c97deb35f266d4892",
            .auth = "a5891b683e8e0a1d1ace1b32fda78f7e99d343d5fe9f26cb8489fbe18a0e2291",
            .err = error.MissingAuth,
        },
        .{
            .bytes = @embedFile("../../testdata/v7/v7-env-2.bin"),
            .txid = "637ddaf4b7d5ad788187cf0c057d8bf8f41ee629c925941c97deb35f266d4892",
            .auth = "98fe48334d7fda91bb688c63a8c6a5e2786b92ae0284e72b35606f0d64b47831",
            .err = error.SighashInfo,
        },
        .{
            .bytes = @embedFile("../../testdata/v7/v7-env-3.bin"),
            .txid = "637ddaf4b7d5ad788187cf0c057d8bf8f41ee629c925941c97deb35f266d4892",
            .auth = "e5a93b91cd927b30a1a0c9d05aa6f7494179b30e7b4070ab964e3660e244aed3",
            .err = error.SighashInfo,
        },
        .{
            .bytes = @embedFile("../../testdata/v7/v7-env-4.bin"),
            .txid = "584e00ab0ab7c747674f0b6f0c0dfdd403b2da2481ea94bd1f7cfa7af033c51a",
            .auth = "79e9817f810a7353c2ba3c023108156c13bd97dbf8b8ff64f51082f5292281d6",
            .err = error.SighashInfo,
        },
        .{
            .bytes = @embedFile("../../testdata/v7/v7-env-5.bin"),
            .txid = "a640f200e470479a74bc223904a73a979434ee36ccc0dc34dd43e9c8d2d2b472",
            .auth = "e6216c51461fc411bdfee60ce6a7bf1dd8caa6145d048bcef56356c1c740a9e7",
            .err = error.Branch,
        },
    };
    for (cases) |tc| {
        const view = try bun.decode(tc.bytes);
        const ids = try dig.ids(&view);
        try std.testing.expectEqual(raw_hash(tc.txid), ids.txid);
        try std.testing.expectEqual(raw_hash(tc.auth), ids.auth);
        try std.testing.expectError(tc.err, rul.check_nu8(&view));
    }
}

const pq_legacy_hex =
    "0700008020a387879230e14264000000020000f40100000000000005000cfeffffffffffff010000" ++
    "4401010101010101010101010101010101010101010101010101010101010101010100000000ffff" ++
    "ffff022c010000000000000152c80000000000000001530000b6c62d000100000401000151";

const pq_mixed_hex =
    "0700008020a387879230e14264000000020000e803000000000000050018fcffffffffffff010000" ++
    "e801010101010101010101010101010101010101010101010101010101010101010100000000ffff" ++
    "ffff022c010000000000000152c80000000000000001530202020202020202020202020202020202" ++
    "0202020202020202020202020202020205000000feffffff03030303030303030303030303030303" ++
    "03030303030303030303030303030303010000000000000002900100000000000000011111111111" ++
    "11111111111111111111111111111111111111111111111111111158020000000000000001222222" ++
    "2222222222222222222222222222222222222222222222222222222222b6c62d0001000011010001" ++
    "5101000502aabb01510100020151";

const pq_only_hex =
    "0700008020a387879230e14264000000020000f40100000000000005000cfeffffffffffff010000" ++
    "ac000002020202020202020202020202020202020202020202020202020202020202020205000000" ++
    "feffffff030303030303030303030303030303030303030303030303030303030303030301000000" ++
    "00000000029001000000000000000111111111111111111111111111111111111111111111111111" ++
    "11111111111111580200000000000000012222222222222222222222222222222222222222222222" ++
    "222222222222222222b6c62d000100000d01000502aabb01510100020151";

const pq_outputs_hex =
    "0700008020a387879230e14264000000020000640000000000000005009cffffffffffffff010000" ++
    "8401010101010101010101010101010101010101010101010101010101010101010100000000ffff" ++
    "ffff0000029001000000000000000155555555555555555555555555555555555555555555555555" ++
    "55555555555555f40100000000000000016666666666666666666666666666666666666666666666" ++
    "666666666666666666b6c62d000100000401000151";

const pq_coinbase_hex =
    "0700008020a387879230e142c1c62d00020000a0eacdf7ffffffff01006015320800000000020000" ++
    "2e000000016015320800000000000177777777777777777777777777777777777777777777777777" ++
    "77777777777777010018c1c62d00902f5009000000000100301a1e0100000000000000";

const pq_legacy_spent = [_]dig.LegacySpent{.{ .amount = 1_000, .script_pubkey = "\x51" }};
const pq_spent_coins = [_]dig.PqSpent{
    .{ .value = 700, .format = 0, .scheme = 1, .commitment = @splat(0x33) },
    .{ .value = 800, .format = 0, .scheme = 1, .commitment = @splat(0x44) },
};

test "official PQ legacy-only vector and empty S.4b digest match oracle" {
    const empty_pq = try dig.pq_spent_outputs_digest(&.{});
    try std.testing.expectEqual(
        raw_hash("a75ca9c4c29a38765ce37eeae16602daa650c1b1e89c2b08373602761da37aa9"),
        empty_pq,
    );
    var buf: [512]u8 = undefined;
    const v_leg = try bun.decode(hex_bytes(&buf, pq_legacy_hex));
    try rul.check_nu8(&v_leg);
    const id_leg = try dig.ids(&v_leg);
    try std.testing.expectEqual(
        raw_hash("ae82679326a1ce37612a76e988b844714605c02204bc70bdbdd645725bfb71f9"),
        id_leg.txid,
    );
    try std.testing.expectEqual(
        raw_hash("df4276f821e13d2ffcf85740200d133d20689c8175f8df1c3d2afddfd9f21351"),
        id_leg.auth,
    );
    const p_leg = try dig.sighash_prefix(&v_leg, &pq_legacy_spent, &.{});
    try std.testing.expectEqual(
        raw_hash("590ddbd60ed9f110ce692360ac8aa3f85909329bcc2b2b0aa2d558cae3eb02e7"),
        try dig.sighash_legacy(&p_leg, &v_leg, 0, dig.sighash_all, pq_legacy_spent[0]),
    );
    try std.testing.expectError(
        error.UnsupportedHashType,
        dig.sighash_legacy(&p_leg, &v_leg, 0, 0x02, pq_legacy_spent[0]),
    );
}

test "official PQ mixed vector matches txid, auth, subdigests, sighashes, and PQ locktime" {
    var buf: [512]u8 = undefined;
    const v_mix = try bun.decode(hex_bytes(&buf, pq_mixed_hex));
    try rul.check_nu8(&v_mix);
    const c_mix = try dig.components(&v_mix);
    try std.testing.expectEqual(
        raw_hash("bf2c40320aa50fbe578818378378c6a59cdc23f5051b77bb119f3d5b08b7227c"),
        c_mix.txid,
    );
    try std.testing.expectEqual(
        raw_hash("992c2298731149d2fee3aeee28c32ea9ea6f97410e577000014ab3d6b7489ab2"),
        c_mix.auth,
    );
    try std.testing.expectEqual(
        raw_hash("77763e6e1539dfe6b7fc2aec77fdae5207a84d9cbb5d98e445a822898177dcd2"),
        c_mix.transparent_effects.?,
    );
    try std.testing.expectEqual(
        raw_hash("03acb666778d612da5fdafc5751c3baee9c9b6431ea6a44b689c66cacc74d8ce"),
        c_mix.transparent_auth.?,
    );
    try std.testing.expectEqual(
        raw_hash("16caddad59e8b78ace65951d6ba289524c5fe924ea7617f96d7a18f888be5aaf"),
        c_mix.pq_effects.?,
    );
    try std.testing.expectEqual(
        raw_hash("94fb1f8d02c45fcff643ceeb213254a9feb0d2983465849c5002e9c41bacc1ae"),
        c_mix.pq_auth.?,
    );
    const p_mix = try dig.sighash_prefix(&v_mix, &pq_legacy_spent, &pq_spent_coins);
    try std.testing.expectEqual(
        raw_hash("57e31b0309a92cb75b6e0291d2d0d1254ba54a8b0f900fe93ef6d8df0e439442"),
        try dig.sighash_legacy(&p_mix, &v_mix, 0, dig.sighash_all, pq_legacy_spent[0]),
    );
    try std.testing.expectEqual(
        raw_hash("dfdd516ebb5ba20974386d83d6b84e5603fa23bfe210b35f7be8f6c60f8199f5"),
        try dig.sighash_pq(&p_mix, &v_mix, 0, pq_spent_coins[0]),
    );
    try std.testing.expectEqual(
        raw_hash("ab64982c494267017f4cc453fae6f16875156e2ad0c5e9c5bc952f9dce8f5bb1"),
        try dig.sighash_pq(&p_mix, &v_mix, 1, pq_spent_coins[1]),
    );
    try std.testing.expectError(
        error.Locked,
        rul.check_block_context(&v_mix, 100, 1_700_000_000, false),
    );
    const leg_out = v_mix.transparent.output_count;
    try std.testing.expectEqual(@as(u32, 2), try rul.pq_output_index(leg_out, 0));
    try std.testing.expectEqual(@as(u32, 3), try rul.pq_output_index(leg_out, 1));
    try std.testing.expectError(error.IndexOutOfRange, rul.pq_output_index(0xffff_ffff, 1));
}

test "official PQ-only, PQ-outputs, and PQ-coinbase vectors match pinned digests" {
    var buf: [512]u8 = undefined;
    const v_pq = try bun.decode(hex_bytes(&buf, pq_only_hex));
    try rul.check_nu8(&v_pq);
    const id_pq = try dig.ids(&v_pq);
    try std.testing.expectEqual(
        raw_hash("d765acc70476c25586e2abb1a03674ad656112465515558bb320f6df3996093d"),
        id_pq.txid,
    );
    try std.testing.expectEqual(
        raw_hash("a31f3d6baf41ab48d649e172bf76070544f4d7b37cb3a2d2f84a62dda03d7304"),
        id_pq.auth,
    );
    const p_pq = try dig.sighash_prefix(&v_pq, &.{}, &pq_spent_coins);
    try std.testing.expectEqual(
        raw_hash("d56f9ddbaf065520e13ed8acb6b23086349264d04d10ce2622025ed7836f111e"),
        try dig.sighash_pq(&p_pq, &v_pq, 0, pq_spent_coins[0]),
    );
    try std.testing.expectEqual(
        raw_hash("b5ada3298a5566c6a7fca91927c3845ec9dc85b33507c8adbe80644b22224e83"),
        try dig.sighash_pq(&p_pq, &v_pq, 1, pq_spent_coins[1]),
    );

    const v_out = try bun.decode(hex_bytes(&buf, pq_outputs_hex));
    try rul.check_nu8(&v_out);
    const id_out = try dig.ids(&v_out);
    try std.testing.expectEqual(
        raw_hash("4feb6f42b6ce2018e3eea83103bdd1116a5e09f443074cee1f8d21292fc1449e"),
        id_out.txid,
    );
    try std.testing.expectEqual(
        raw_hash("df4276f821e13d2ffcf85740200d133d20689c8175f8df1c3d2afddfd9f21351"),
        id_out.auth,
    );
    const p_out = try dig.sighash_prefix(&v_out, &pq_legacy_spent, &.{});
    try std.testing.expectEqual(
        raw_hash("31d4b2d7ccefad418a698fffc2d690b254f77300a7fbe98c9d129decbca63e9c"),
        try dig.sighash_legacy(&p_out, &v_out, 0, dig.sighash_all, pq_legacy_spent[0]),
    );

    const v_cb = try bun.decode(hex_bytes(&buf, pq_coinbase_hex));
    try rul.check_nu8(&v_cb);
    try std.testing.expect(v_cb.is_coinbase());
    try std.testing.expect(!v_cb.has_lock_time);
    const id_cb = try dig.ids(&v_cb);
    try std.testing.expectEqual(
        raw_hash("c59326e8091f823136ca0e2032f0813a5cd8a492da134835c1e646b175476602"),
        id_cb.txid,
    );
    try std.testing.expectEqual(
        raw_hash("a5891b683e8e0a1d1ace1b32fda78f7e99d343d5fe9f26cb8489fbe18a0e2291"),
        id_cb.auth,
    );
}

test "official opaque envelope vectors including multi-byte bundle type 253 and empty envelope" {
    var buf: [128]u8 = undefined;
    const vec_hex =
        "0700008020a38787feffffff0a000000030000e80300000000000005007cfcffffffffffff" ++
        "06009cffffffffffffff01000002aabb01000001cc";
    const env_v = try env.decode_envelope(hex_bytes(&buf, vec_hex));
    try std.testing.expectError(error.Truncated, bun.decode(env_v.raw));
    const eff_v = [_]dig.OpaqueDigest{
        .{ .bundle = env.BundleId.transparent, .hash = @splat(0x11) },
    };
    const auth_v = [_]dig.OpaqueDigest{
        .{ .bundle = env.BundleId.transparent, .hash = @splat(0x22) },
    };
    const ids_v = try dig.envelope_ids(&env_v, &eff_v, &auth_v);
    try std.testing.expectEqual(
        raw_hash("eb13bbf6fa4da0d44ece87a5f6bfc4875ef77ea29e2944d603c21ef8390845f6"),
        ids_v.txid,
    );
    try std.testing.expectEqual(
        raw_hash("d200c7d8543d608840b0c6c140671b2c7f43045dfd6520afbf258e30e30ceeac"),
        ids_v.auth,
    );
    try std.testing.expectError(error.MissingDigest, dig.envelope_ids(&env_v, &.{}, &auth_v));

    const empty_hex = "0700008020a38787feffffff0a000000000000";
    const env_empty = try env.decode_envelope(hex_bytes(&buf, empty_hex));
    const ids_empty = try dig.envelope_ids(&env_empty, &.{}, &.{});
    try std.testing.expectEqual(
        raw_hash("d518b6d4022dfe8ef3dc275ccfa6229640d561de8c14a123b47671f3eeafb38e"),
        ids_empty.txid,
    );

    const multi_hex =
        "0700008020a38787feffffff0a000000020200fbfffffffffffffffdfd0001050000000000" ++
        "00000202000101fdfd00010001fdfd0001020203";
    const env_m = try env.decode_envelope(hex_bytes(&buf, multi_hex));
    const b253: env.BundleId = .{ .bundle_type = 253, .variant = 1 };
    const eff_m = [_]dig.OpaqueDigest{
        .{ .bundle = env.BundleId.sapling, .hash = @splat(0x33) },
        .{ .bundle = b253, .hash = @splat(0x44) },
    };
    const auth_m = [_]dig.OpaqueDigest{.{ .bundle = b253, .hash = @splat(0x55) }};
    const ids_m = try dig.envelope_ids(&env_m, &eff_m, &auth_m);
    try std.testing.expectEqual(
        raw_hash("04b75575c83e0e206ef527855fcae2f05c08756bf3d0d0e5cf2f6df5d7dba0de"),
        ids_m.txid,
    );
    try std.testing.expectEqual(
        raw_hash("e9f307165879540f6654b55105694dc08fee1d7ace046c358419c742908c8dc2"),
        ids_m.auth,
    );
}

test "unregistered opaque bundle and forbidden map pair fail closed without fabricating digests" {
    var raw: [128]u8 = undefined;
    var w: c.Writer = .{ .bytes = &raw };
    try write_header(&w, env.nu8_branch_id, 100);
    try w.compact(1);
    try write_id(&w, 200, 9);
    try w.int(i64, 5);
    try w.compact(1);
    try write_id(&w, 200, 9);
    try w.compact(3);
    try w.put(&[_]u8{ 1, 2, 3 });
    try w.compact(1);
    try write_id(&w, 200, 9);
    try w.compact(1);
    try w.put(&[_]u8{4});

    const view = try bun.decode(w.written());
    try std.testing.expect(view.has_opaque_bundles());
    try std.testing.expectError(error.MissingDigest, dig.ids(&view));
    try std.testing.expectError(error.UnregisteredBundle, rul.check_nu8(&view));
    const opaque_id: env.BundleId = .{ .bundle_type = 200, .variant = 9 };
    const id_view = try dig.ids_with_opaque(
        &view,
        &.{.{ .bundle = opaque_id, .hash = @splat(0x11) }},
        &.{.{ .bundle = opaque_id, .hash = @splat(0x22) }},
    );
    const id_env = try dig.envelope_ids(
        &view.envelope,
        &.{.{ .bundle = opaque_id, .hash = @splat(0x11) }},
        &.{.{ .bundle = opaque_id, .hash = @splat(0x22) }},
    );
    try std.testing.expectEqual(id_env, id_view);

    var w2: c.Writer = .{ .bytes = &raw };
    try write_header(&w2, env.nu8_branch_id, 100);
    try w2.compact(0);
    try w2.compact(1);
    try write_id(&w2, env.bundle_fee, 0);
    try w2.compact(1);
    try w2.put(&[_]u8{1});
    try w2.compact(0);
    const fee_eff = try bun.decode(w2.written());
    try std.testing.expectError(error.MissingDigest, dig.ids(&fee_eff));
    try std.testing.expectError(error.UnexpectedBundleMap, rul.check_nu8(&fee_eff));

    var w3: c.Writer = .{ .bytes = &raw };
    try write_header(&w3, env.nu8_branch_id, 100);
    try w3.compact(0);
    try w3.compact(1);
    try write_id(&w3, env.bundle_coinbase, 3);
    try w3.compact(0);
    try w3.compact(0);
    const cb_v3 = try bun.decode(w3.written());
    try std.testing.expect(cb_v3.is_coinbase());
    try std.testing.expectError(error.UnregisteredBundle, rul.check_nu8(&cb_v3));
}

test "distinct v7 vs v1/v5/v6 framing, truncation cursor restoration, and witness separation" {
    const main0_tx = @embedFile("../../testdata/mainnet/main-0.bin")[1488..];
    const main_nu5_tx = @embedFile("../../testdata/mainnet/main-3543406.bin")[1488..];
    for ([_][]const u8{ main0_tx, main_nu5_tx }) |legacy_tx| {
        var r = try c.Reader.init(legacy_tx);
        try std.testing.expectError(error.Version, bun.read(&r));
        try std.testing.expectEqual(@as(u32, 0), r.pos);
    }

    var pq_buf: [512]u8 = undefined;
    const pq_mix_bytes = hex_bytes(&pq_buf, pq_mixed_hex);
    for ([_][]const u8{
        typed_vectors[4].bytes,
        typed_vectors[5].bytes,
        typed_vectors[2].bytes,
        pq_mix_bytes,
    }) |valid| {
        for (0..valid.len) |len| {
            var r = try c.Reader.init(valid[0..len]);
            try std.testing.expectError(error.Truncated, bun.read(&r));
            try std.testing.expectEqual(@as(u32, 0), r.pos);
        }
    }

    var with_trail: [99]u8 = undefined;
    @memcpy(with_trail[0..98], typed_vectors[4].bytes);
    with_trail[98] = 0;
    try std.testing.expectError(error.TrailingData, bun.decode(&with_trail));

    var sap_mut: [938]u8 = typed_vectors[2].bytes[0..938].*;
    const sap_before = try bun.decode(&sap_mut);
    const sap_ids_before = try dig.ids(&sap_before);
    const anchor_off = @intFromPtr(sap_before.sapling.anchor.ptr) - @intFromPtr(&sap_mut);
    sap_mut[anchor_off] ^= 0x80;
    const sap_ids_after = try dig.ids(&try bun.decode(&sap_mut));
    try std.testing.expectEqual(sap_ids_before.txid, sap_ids_after.txid);
    try std.testing.expect(!std.mem.eql(u8, &sap_ids_before.auth, &sap_ids_after.auth));
}

test "envelope parsing rejects bad header, group, branch, maps, variants, and non-canonical ids" {
    var base: [98]u8 = typed_vectors[4].bytes[0..98].*;
    std.mem.writeInt(u32, base[0..4], 0x0000_0007, .little);
    try std.testing.expectError(error.Version, bun.decode(&base));
    std.mem.writeInt(u32, base[0..4], 0x8000_0006, .little);
    try std.testing.expectError(error.Version, bun.decode(&base));
    base = typed_vectors[4].bytes[0..98].*;
    std.mem.writeInt(u32, base[4..8], 0xd884_b698, .little);
    try std.testing.expectError(error.Group, bun.decode(&base));
    base = typed_vectors[4].bytes[0..98].*;
    std.mem.writeInt(u32, base[8..12], 0, .little);
    try std.testing.expectError(error.Branch, bun.decode(&base));
    base = typed_vectors[4].bytes[0..98].*;
    std.mem.writeInt(i64, base[19..27], 0, .little);
    try std.testing.expectError(error.ZeroDelta, bun.decode(&base));

    var raw: [128]u8 = undefined;
    var w: c.Writer = .{ .bytes = &raw };
    try write_header(&w, env.nu8_branch_id, 10);
    try w.compact(2);
    try write_id(&w, 5, 0);
    try w.int(i64, -1);
    try write_id(&w, 0, 0);
    try w.int(i64, 1);
    try w.compact(0);
    try w.compact(0);
    try std.testing.expectError(error.UnorderedMap, env.decode_envelope(w.written()));

    w = .{ .bytes = &raw };
    try write_header(&w, env.nu8_branch_id, 10);
    try w.compact(1);
    try write_id(&w, 9, 1);
    try w.int(i64, 1);
    try w.compact(0);
    try w.compact(1);
    try write_id(&w, 9, 2);
    try w.compact(0);
    try std.testing.expectError(error.InconsistentVariant, env.decode_envelope(w.written()));

    raw[w.pos - 2] = 1;
    try std.testing.expectError(error.AuthWithoutEffect, env.decode_envelope(w.written()));

    w = .{ .bytes = &raw };
    try write_header(&w, env.nu8_branch_id, 10);
    try w.compact(1);
    try w.compact(env.max_bundle_id + 1);
    try w.compact(0);
    try w.int(i64, 1);
    try w.compact(0);
    try w.compact(0);
    try std.testing.expectError(error.IdRange, env.decode_envelope(w.written()));

    // Non-canonical compactSize (0xfd 0x00 0x00) in bundle type.
    w = .{ .bytes = &raw };
    try write_header(&w, env.nu8_branch_id, 10);
    try w.compact(1);
    try w.put(&[_]u8{ 0xfd, 0x00, 0x00, 0x00 });
    try w.int(i64, 1);
    try w.compact(0);
    try w.compact(0);
    try std.testing.expectError(error.NonCanonical, env.decode_envelope(w.written()));
}

test "bundle boundary errors: empty bundles, PQ parameters, input limit, and sighashInfo" {
    var raw: [128]u8 = undefined;
    var w: c.Writer = .{ .bytes = &raw };
    try write_header(&w, env.nu8_branch_id, 10);
    try w.compact(0);
    try w.compact(1);
    try write_id(&w, env.bundle_transparent, 0);
    try w.compact(4);
    try w.put(&[_]u8{ 0, 0, 0, 0 });
    try w.compact(0);
    try std.testing.expectError(error.EmptyBundle, bun.decode(w.written()));

    w = .{ .bytes = &raw };
    try write_header(&w, env.nu8_branch_id, 10);
    try w.compact(0);
    try w.compact(1);
    try write_id(&w, env.bundle_transparent, 0);
    try w.compact(5);
    try w.compact(env.max_input_count + 1);
    try w.compact(0);
    try std.testing.expectError(error.InputLimit, bun.decode(w.written()));

    var pq_buf: [512]u8 = undefined;
    const pq_slice = hex_bytes(&pq_buf, pq_outputs_hex);
    const pq_view = try bun.decode(pq_slice);
    const scheme_off = @intFromPtr(pq_view.transparent.pq_outputs.ptr) - @intFromPtr(&pq_buf) + 9;
    pq_buf[scheme_off] = 2;
    try std.testing.expectError(error.PqParameters, bun.decode(pq_slice));

    const leg_slice = hex_bytes(&pq_buf, pq_legacy_hex);
    const leg_view = try bun.decode(leg_slice);
    const si_off = @intFromPtr(leg_view.transparent.legacy_auth_raw.ptr) - @intFromPtr(&pq_buf);
    pq_buf[si_off] = 0;
    try std.testing.expectError(error.SighashInfo, bun.decode(leg_slice));
}

test "NU8 duplicate prevout checks across legacy, PQ, and >128-input heapsort path" {
    var pq_buf: [512]u8 = undefined;
    const mix = hex_bytes(&pq_buf, pq_mixed_hex);
    const view = try bun.decode(mix);
    const leg_off = @intFromPtr(view.transparent.inputs.ptr) - @intFromPtr(&pq_buf);
    const pq_off = @intFromPtr(view.transparent.pq_inputs.ptr) - @intFromPtr(&pq_buf);
    @memcpy(pq_buf[pq_off + 40 ..][0..36], pq_buf[leg_off..][0..36]);
    try std.testing.expectError(error.DuplicatePrevout, rul.check_nu8(&try bun.decode(mix)));

    _ = hex_bytes(&pq_buf, pq_mixed_hex);
    @memset(pq_buf[pq_off..][0..32], 0);
    std.mem.writeInt(u32, pq_buf[pq_off + 32 ..][0..4], 0xffff_ffff, .little);
    try std.testing.expectError(error.NullPrevout, rul.check_nu8(&try bun.decode(mix)));

    var leg_in: [100 * 40]u8 = @splat(0);
    var pq_in: [100 * 40]u8 = @splat(0);
    for (0..100) |i| {
        const idx: u32 = @intCast(99 - i);
        leg_in[i * 40] = 0x11;
        std.mem.writeInt(u32, leg_in[i * 40 + 32 ..][0..4], idx, .little);
        pq_in[i * 40] = 0x22;
        std.mem.writeInt(u32, pq_in[i * 40 + 32 ..][0..4], idx, .little);
    }
    const trans: bun.Transparent = .{
        .present = true,
        .input_count = 100,
        .inputs = &leg_in,
        .pq_input_count = 100,
        .pq_inputs = &pq_in,
    };
    try rul.check_unique_prevouts(&trans);
    @memcpy(pq_in[77 * 40 ..][0..36], leg_in[42 * 40 ..][0..36]);
    try std.testing.expectError(error.DuplicatePrevout, rul.check_unique_prevouts(&trans));
}

test "NU8 PQ input script size boundary (174,080 pass vs 174,081 fail) and output total cap" {
    var big_tx: [env.max_pq_input_script + 256]u8 = undefined;
    for ([_]struct { len: u32, ok: bool }{
        .{ .len = env.max_pq_input_script, .ok = true },
        .{ .len = env.max_pq_input_script + 1, .ok = false },
    }) |tc| {
        const bytes = try build_pq_script_tx(&big_tx, tc.len);
        const view = try bun.decode(bytes);
        if (tc.ok) {
            try rul.check_nu8(&view);
        } else {
            try std.testing.expectError(error.PqInputScriptSize, rul.check_nu8(&view));
        }
    }

    var buf: [256]u8 = undefined;
    const over = try build_split_outputs_tx(&buf, @intCast(c.max_money), 1);
    try std.testing.expectError(error.Money, rul.check_nu8(&try bun.decode(over)));
    const exact = try build_split_outputs_tx(&buf, @intCast(c.max_money - 1), 1);
    try rul.check_nu8(&try bun.decode(exact));
}

test "NU8 coinbase, Orchard/Ironwood flag, proof, balance, and unexpected-auth boundaries" {
    var buf: [256]u8 = undefined;
    const bad_lb = try build_coinbase_tx(&buf, 3_000_001, 1000, 2, 100, 0, &.{});
    try std.testing.expectError(error.CoinbaseRule, rul.check_nu8(&try bun.decode(bad_lb)));
    const bad_h = try build_coinbase_tx(&buf, 0, 1000, 0, 100, 0, &.{});
    try std.testing.expectError(error.CoinbaseField, rul.check_nu8(&try bun.decode(bad_h)));
    const data95 = [_]u8{'a'} ** 95;
    const bad_d = try build_coinbase_tx(&buf, 3_000_001, 1000, 0, 100, 0, &data95);
    try std.testing.expectError(error.CoinbaseField, rul.check_nu8(&try bun.decode(bad_d)));
    const good_cb = try build_coinbase_tx(&buf, 3_000_001, 1000, 1, 100, 100, data95[0..94]);
    try rul.check_nu8(&try bun.decode(good_cb));

    // Positive NSM delta and unbalanced deltas fail check_nu8.
    var nsm_mut: [344]u8 = typed_vectors[5].bytes[0..344].*;
    std.mem.writeInt(i64, nsm_mut[39..47], 1, .little);
    try std.testing.expectError(error.BadBalance, rul.check_nu8(&try bun.decode(&nsm_mut)));
    nsm_mut = typed_vectors[5].bytes[0..344].*;
    std.mem.writeInt(i64, nsm_mut[29..37], -10_000, .little);
    try std.testing.expectError(error.Unbalanced, rul.check_nu8(&try bun.decode(&nsm_mut)));

    // Transparent outputs-only bundle carrying empty auth entry -> UnexpectedAuth.
    var w: c.Writer = .{ .bytes = &buf };
    try write_header(&w, env.nu8_branch_id, 100);
    try w.compact(0);
    try w.compact(1);
    try write_id(&w, env.bundle_transparent, 0);
    try w.compact(14);
    try w.put(&[_]u8{ 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x51, 0, 0 });
    try w.compact(1);
    try write_id(&w, env.bundle_transparent, 0);
    try w.compact(0);
    try std.testing.expectError(error.UnexpectedAuth, rul.check_nu8(&try bun.decode(w.written())));

    // Orchard cross-address flag (bit 2) and zero-action flag (0x00) rejected; Ironwood bit 3 too.
    var vec0_copy: [21_392]u8 = typed_vectors[0].bytes[0..21_392].*;
    const v0 = try bun.decode(&vec0_copy);
    const orch_off =
        @intFromPtr(v0.orchard.items.ptr) - @intFromPtr(&vec0_copy) + v0.orchard.items.len;
    vec0_copy[orch_off] |= 0x04;
    try std.testing.expectError(error.Flags, rul.check_nu8(&try bun.decode(&vec0_copy)));
    vec0_copy[orch_off] = 0x00;
    try std.testing.expectError(error.Flags, rul.check_nu8(&try bun.decode(&vec0_copy)));
    vec0_copy = typed_vectors[0].bytes[0..21_392].*;
    const iw_off =
        @intFromPtr(v0.ironwood.items.ptr) - @intFromPtr(&vec0_copy) + v0.ironwood.items.len;
    vec0_copy[iw_off] |= 0x08;
    try std.testing.expectError(error.Flags, rul.check_nu8(&try bun.decode(&vec0_copy)));
}

test "seeded property test: random valid opaque envelopes round-trip, commit, and fail truncated" {
    var prng = std.Random.DefaultPrng.init(0x2480_2800_0007_0001);
    const rand = prng.random();
    var buf: [2048]u8 = undefined;
    var eff_digs: [8]dig.OpaqueDigest = undefined;
    var auth_digs: [8]dig.OpaqueDigest = undefined;
    for (0..256) |_| {
        const res = try build_random_envelope(&buf, rand, &eff_digs, &auth_digs);
        const decoded = try env.decode_envelope(res.raw);
        try std.testing.expectEqualSlices(u8, res.raw, decoded.raw);
        try std.testing.expectEqual(res.d_cnt, decoded.delta_count);
        try std.testing.expectEqual(res.e_cnt, decoded.effect_count);
        try std.testing.expectEqual(res.a_cnt, decoded.auth_count);
        const id1 = try dig.envelope_ids(&decoded, eff_digs[0..res.e_cnt], auth_digs[0..res.a_cnt]);
        const id2 = try dig.envelope_ids(&decoded, eff_digs[0..res.e_cnt], auth_digs[0..res.a_cnt]);
        try std.testing.expectEqual(id1, id2);
        const cut: u32 = rand.intRangeLessThan(u32, 0, @intCast(res.raw.len));
        var short = try c.Reader.init(res.raw[0..cut]);
        try std.testing.expectError(error.Truncated, env.read_envelope(&short));
        try std.testing.expectEqual(@as(u32, 0), short.pos);
    }
}

test "seeded property test: random mixed transparent/PQ transactions and arbitrary fuzz bytes" {
    var prng = std.Random.DefaultPrng.init(0x2730_2480_0007_0002);
    const rand = prng.random();
    var tx_buf: [2048]u8 = undefined;

    for (0..128) |_| {
        const n_leg = rand.intRangeAtMost(u32, 1, 3);
        const n_pq = rand.intRangeAtMost(u32, 0, 3);
        const fee: u64 = rand.intRangeAtMost(u64, 0, 50_000);
        const bytes = try build_random_transparent_tx(&tx_buf, rand, n_leg, n_pq, fee);
        const view = try bun.decode(bytes);
        try rul.check_nu8(&view);
        const id_before = try dig.ids(&view);

        const script_off = @intFromPtr(view.transparent.legacy_auth_raw.ptr) -
            @intFromPtr(&tx_buf) + 3;
        tx_buf[script_off] ^= 0x01;
        const id_after = try dig.ids(&try bun.decode(bytes));
        try std.testing.expectEqual(id_before.txid, id_after.txid);
        try std.testing.expect(!std.mem.eql(u8, &id_before.auth, &id_after.auth));
    }

    var fuzz_buf: [160]u8 = undefined;
    for (0..512) |_| {
        const tail_len = rand.intRangeAtMost(u32, 0, 144);
        var w: c.Writer = .{ .bytes = &fuzz_buf };
        try write_header(&w, env.nu8_branch_id, rand.int(u32));
        rand.bytes(fuzz_buf[16 .. 16 + tail_len]);
        const sample = fuzz_buf[0 .. 16 + tail_len];
        var reader = try c.Reader.init(sample);
        if (bun.read(&reader)) |view| {
            try std.testing.expectEqual(view.raw.len, reader.pos);
            if (!view.has_opaque_bundles()) _ = try dig.ids(&view);
        } else |_| {
            try std.testing.expectEqual(@as(u32, 0), reader.pos);
        }
    }
}

fn write_header(w: *c.Writer, branch: u32, expiry: u32) !void {
    assert(branch != 0);
    const start = w.pos;
    try w.int(u32, env.header_word);
    try w.int(u32, env.version_group_id);
    try w.int(u32, branch);
    try w.int(u32, expiry);
    assert(w.pos == start + env.header_len);
}

fn write_id(w: *c.Writer, bundle_type: u32, variant: u32) !void {
    assert(bundle_type <= env.max_bundle_id);
    assert(variant <= env.max_bundle_id);
    try w.compact(bundle_type);
    try w.compact(variant);
}

const RandomEnvelope = struct {
    raw: []const u8,
    d_cnt: u32,
    e_cnt: u32,
    a_cnt: u32,
};

fn write_random_bundles(
    w: *c.Writer,
    rand: std.Random,
    types: []const u32,
    variants: []const u32,
    flags: []const bool,
    count: u32,
    max_len: u32,
    tag_offset: u8,
    digests: *[8]dig.OpaqueDigest,
) !void {
    assert(types.len == variants.len);
    assert(types.len == flags.len);
    var out_idx: u32 = 0;
    try w.compact(count);
    for (0..types.len) |i| {
        if (!flags[i]) continue;
        try write_id(w, types[i], variants[i]);
        const plen = rand.intRangeAtMost(u32, 0, max_len);
        try w.compact(plen);
        for (0..plen) |_| try w.int(u8, rand.int(u8));
        digests[out_idx] = .{
            .bundle = .{ .bundle_type = types[i], .variant = variants[i] },
            .hash = @splat(@intCast((i + tag_offset) & 0xff)),
        };
        out_idx += 1;
    }
    assert(out_idx == count);
}

fn build_random_envelope(
    buf: []u8,
    rand: std.Random,
    eff_digs: *[8]dig.OpaqueDigest,
    auth_digs: *[8]dig.OpaqueDigest,
) !RandomEnvelope {
    assert(buf.len >= 1024);
    var w: c.Writer = .{ .bytes = buf };
    try write_header(&w, rand.intRangeAtMost(u32, 1, std.math.maxInt(u32)), rand.int(u32));
    const n_types = rand.intRangeAtMost(u32, 0, 6);
    var types: [6]u32 = undefined;
    var variants: [6]u32 = undefined;
    var has_d: [6]bool = undefined;
    var has_e: [6]bool = undefined;
    var has_a: [6]bool = undefined;
    var cur: u32 = 0;
    var d_cnt: u32 = 0;
    var e_cnt: u32 = 0;
    var a_cnt: u32 = 0;
    for (0..n_types) |i| {
        const step = if (rand.boolean())
            rand.intRangeAtMost(u32, 1, 5)
        else
            rand.intRangeAtMost(u32, 253, 500);
        cur += step;
        types[i] = cur;
        variants[i] = if (rand.boolean()) 0 else rand.intRangeAtMost(u32, 1, 300);
        has_d[i] = rand.boolean();
        has_e[i] = rand.boolean();
        has_a[i] = has_e[i] and rand.boolean();
        if (has_d[i]) d_cnt += 1;
        if (has_e[i]) e_cnt += 1;
        if (has_a[i]) a_cnt += 1;
    }
    try w.compact(d_cnt);
    for (0..n_types) |i| {
        if (!has_d[i]) continue;
        try write_id(&w, types[i], variants[i]);
        const val = rand.int(i64);
        try w.int(i64, if (val == 0) 1 else val);
    }
    try write_random_bundles(
        &w,
        rand,
        types[0..n_types],
        variants[0..n_types],
        has_e[0..n_types],
        e_cnt,
        24,
        1,
        eff_digs,
    );
    try write_random_bundles(
        &w,
        rand,
        types[0..n_types],
        variants[0..n_types],
        has_a[0..n_types],
        a_cnt,
        20,
        17,
        auth_digs,
    );
    assert(w.pos >= env.header_len + 3);
    return .{ .raw = w.written(), .d_cnt = d_cnt, .e_cnt = e_cnt, .a_cnt = a_cnt };
}

fn build_pq_script_tx(buf: []u8, script_len: u32) ![]const u8 {
    assert(buf.len >= script_len + 200);
    var w: c.Writer = .{ .bytes = buf };
    try write_header(&w, env.nu8_branch_id, 100);
    try w.compact(0);
    try w.compact(1);
    try write_id(&w, env.bundle_transparent, 0);
    try w.compact(90);
    try w.compact(0);
    try w.compact(0);
    try w.compact(1);
    try w.put(&@as([32]u8, @splat(0x02)));
    try w.int(u32, 0);
    try w.int(u32, 0);
    try w.compact(1);
    try w.int(u64, 0);
    try w.int(u8, 0);
    try w.int(u8, 1);
    try w.put(&@as([32]u8, @splat(0x11)));
    try w.int(u32, 0);
    try w.compact(1);
    try write_id(&w, env.bundle_transparent, 0);
    const auth_len: u32 = 2 + c.compact_len(script_len) + script_len;
    try w.compact(auth_len);
    try w.put(&[_]u8{ 0x01, 0x00 });
    try w.compact(script_len);
    @memset(buf[w.pos .. w.pos + script_len], 0x51);
    w.pos += script_len;
    assert(w.pos > script_len);
    return w.written();
}

fn build_split_outputs_tx(buf: []u8, legacy_val: u64, pq_val: u64) ![]const u8 {
    assert(buf.len >= 200);
    var w: c.Writer = .{ .bytes = buf };
    try write_header(&w, env.nu8_branch_id, 100);
    try w.compact(0);
    try w.compact(1);
    try write_id(&w, env.bundle_transparent, 0);
    try w.compact(140);
    try w.compact(1);
    try w.put(&@as([32]u8, @splat(0x01)));
    try w.int(u32, 0);
    try w.int(u32, 0);
    try w.compact(1);
    try w.int(u64, legacy_val);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.compact(1);
    try w.put(&@as([32]u8, @splat(0x02)));
    try w.int(u32, 0);
    try w.int(u32, 0);
    try w.compact(1);
    try w.int(u64, pq_val);
    try w.int(u8, 0);
    try w.int(u8, 1);
    try w.put(&@as([32]u8, @splat(0x11)));
    try w.int(u32, 0);
    try w.compact(1);
    try write_id(&w, env.bundle_transparent, 0);
    try w.compact(8);
    try w.put(&[_]u8{ 0x01, 0x00, 0x01, 0x51, 0x01, 0x00, 0x01, 0x51 });
    assert(w.pos <= buf.len);
    return w.written();
}

fn build_coinbase_tx(
    buf: []u8,
    height: u32,
    subsidy: u64,
    lockbox_id: u32,
    lockbox_val: u64,
    fee: u64,
    data: []const u8,
) ![]const u8 {
    assert(subsidy >= lockbox_val);
    var w: c.Writer = .{ .bytes = buf };
    try write_header(&w, env.nu8_branch_id, height);
    const cb_delta: i64 = @intCast(subsidy - lockbox_val - rul.nsm_fee_contribution(fee));
    const trans_out: u64 = @intCast(cb_delta + @as(i64, @intCast(fee)));
    try w.compact(if (fee > 0) 3 else 2);
    try write_id(&w, env.bundle_transparent, 0);
    try w.int(i64, -@as(i64, @intCast(trans_out)));
    try write_id(&w, env.bundle_coinbase, 0);
    try w.int(i64, cb_delta);
    if (fee > 0) {
        try write_id(&w, env.bundle_fee, 0);
        try w.int(i64, @intCast(fee));
    }
    try w.compact(2);
    try write_id(&w, env.bundle_transparent, 0);
    try w.compact(14);
    try w.compact(0);
    try w.compact(1);
    try w.int(u64, trans_out);
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.compact(0);
    try w.compact(0);
    try write_id(&w, env.bundle_coinbase, 0);
    const cb_len: u32 = 4 + 8 + 1 + (c.compact_len(lockbox_id) + 8) +
        c.compact_len(data.len) + @as(u32, @intCast(data.len)) + 1;
    try w.compact(cb_len);
    try w.int(u32, height);
    try w.int(u64, subsidy);
    try w.compact(1);
    try w.compact(lockbox_id);
    try w.int(u64, lockbox_val);
    try w.compact(data.len);
    try w.put(data);
    try w.compact(0);
    try w.compact(0);
    assert(w.pos <= buf.len);
    return w.written();
}

fn build_random_transparent_tx(
    buf: []u8,
    rand: std.Random,
    n_leg: u32,
    n_pq: u32,
    fee: u64,
) ![]const u8 {
    assert(n_leg > 0);
    var w: c.Writer = .{ .bytes = buf };
    try write_header(&w, env.nu8_branch_id, rand.intRangeAtMost(u32, 0, env.max_expiry_height));
    if (fee > 0) {
        try w.compact(2);
        try write_id(&w, env.bundle_transparent, 0);
        try w.int(i64, @intCast(fee));
        try write_id(&w, env.bundle_fee, 0);
        try w.int(i64, -@as(i64, @intCast(fee)));
    } else {
        try w.compact(0);
    }
    const eff_len: u32 = 1 + n_leg * 40 + 1 + 10 + 1 + n_pq * 40 + 1 + 42 + 4;
    try w.compact(1);
    try write_id(&w, env.bundle_transparent, 0);
    try w.compact(eff_len);
    try w.compact(n_leg);
    for (0..n_leg) |i| {
        try w.put(&@as([32]u8, @splat(0x31)));
        try w.int(u32, @intCast(i));
        try w.int(u32, rand.int(u32));
    }
    try w.compact(1);
    try w.int(u64, rand.intRangeAtMost(u64, 1, 10_000));
    try w.compact(1);
    try w.int(u8, 0x51);
    try w.compact(n_pq);
    for (0..n_pq) |i| {
        try w.put(&@as([32]u8, @splat(0x41)));
        try w.int(u32, @intCast(i));
        try w.int(u32, rand.int(u32));
    }
    try w.compact(1);
    try w.int(u64, rand.intRangeAtMost(u64, 1, 10_000));
    try w.int(u8, 0);
    try w.int(u8, 1);
    var commit: [32]u8 = undefined;
    rand.bytes(&commit);
    try w.put(&commit);
    try w.int(u32, rand.int(u32));

    const total_in = n_leg + n_pq;
    try w.compact(1);
    try write_id(&w, env.bundle_transparent, 0);
    try w.compact(total_in * 4);
    for (0..total_in) |_| {
        try w.put(&[_]u8{ 0x01, 0x00, 0x01, rand.int(u8) });
    }
    assert(w.pos <= buf.len);
    return w.written();
}

test "NU9 Ironwood delivery digest frozen vectors in BLAKE2b byte order" {
    const expect = std.testing.expectEqual;
    try expect(
        raw_hash("b8d271ecacce6799b1253cee23fe8701771853a92df0c954bd0a9d028dac609e"),
        dig.delivery_entry_digest(&.{0xab}),
    );
    try expect(
        raw_hash("3f34e9506914b36b396c41323e00c2517383266491ee12c0277a88c615e2416d"),
        dig.ironwood_delivery_digest(.{ .len = 1, .bytes = &.{0xab} }),
    );
    try expect(
        raw_hash("bf56ab306f1f3984a3668d490a7a6471d85b29d080f2bf7fd5049dbd58bbe1d6"),
        dig.ironwood_delivery_digest(.{ .len = 3, .bytes = &.{ 0, 1, 2, 3, 4, 5 } }),
    );
    const large = [_]u8{1} ** 1088 ++ [_]u8{2} ** 1088;
    try expect(
        raw_hash("5b7ce30209d3db918e8caa262edfcf80ead3c5bc5790017663f34d6aded9c9b1"),
        dig.ironwood_delivery_digest(.{ .len = 1088, .bytes = &large }),
    );
}

// Synthetic effects and signatures exercise parsing only. The live suite supplies real proofs.
fn delivery_fixture(buf: []u8, tail: []const u8) ![]const u8 {
    assert(tail.len <= env.max_delivery_len + 4);
    var w = c.Writer{ .bytes = buf };
    try write_header(&w, env.nu9_branch_id, 200);
    try w.put(&.{ 0, 1, 4, 2 });
    try w.compact(822 + tail.len);
    try w.compact(1);
    try w.put(&([_]u8{0} ** 820));
    try w.int(u8, 3);
    try w.put(tail);
    try w.put(&.{ 1, 4, 2 });
    const proof_len = env.halo2_proof_base + env.halo2_proof_per_action;
    try w.compact(32 + 3 + proof_len + 132);
    try w.put(&c.zero);
    try w.compact(proof_len);
    try w.put(&([_]u8{0} ** proof_len));
    for (0..2) |_| {
        try w.put(&.{ 1, 0 });
        try w.put(&([_]u8{0} ** 64));
    }
    assert(w.pos <= buf.len);
    return w.written();
}

test "NU9 exact entry length, canonical encoding, branch and coinbase" {
    var buf: [9000]u8 = undefined;
    const reject = std.testing.expectError;
    try reject(error.Truncated, bun.decode(try delivery_fixture(&buf, &.{})));
    try reject(error.DeliveryLength, bun.decode(try delivery_fixture(&buf, &.{0})));
    try reject(error.DeliveryLength, bun.decode(try delivery_fixture(&buf, &.{ 253, 1, 8 })));
    try reject(error.NonCanonical, bun.decode(try delivery_fixture(&buf, &.{ 253, 1, 0, 1 })));
    try reject(error.Truncated, bun.decode(try delivery_fixture(&buf, &.{ 2, 1 })));
    try reject(error.PayloadLength, bun.decode(try delivery_fixture(&buf, &.{ 1, 1, 2 })));
    const max = [_]u8{ 253, 0, 8 } ++ [_]u8{0} ** 2048;
    var view = try bun.decode(try delivery_fixture(&buf, &max));
    try rul.check_registered(&view);
    try std.testing.expectEqual(@as(u32, 2048), view.ironwood.delivery.?.len);
    view.branch = env.nu8_branch_id;
    try reject(error.UnregisteredBundle, rul.check_nu8(&view));
    view.branch = env.nu9_branch_id;
    view.envelope.has_coinbase_type = true;
    try reject(error.CoinbaseRule, rul.check_registered(&view));
}

test "NU9 delivery mutation changes txid and shielded sighashes but not auth" {
    var buf: [9000]u8 = undefined;
    const a = try bun.decode(try delivery_fixture(&buf, &.{ 1, 2 }));
    const ids = try dig.ids(&a);
    const prefix = try dig.sighash_prefix(&a, &.{}, &.{});
    const bind = try dig.sighash_shielded(&prefix, &a, .ironwood, .binding);
    const signer: dig.ShieldedSigner = .{ .spend_auth = 0 };
    const spend = try dig.sighash_shielded(&prefix, &a, .ironwood, signer);
    var expected = prefix.state;
    expected.update(&.{ 4, 2 });
    var hash: c.Hash = undefined;
    expected.final(&hash);
    try std.testing.expectEqual(hash, bind);
    const b = try bun.decode(try delivery_fixture(&buf, &.{ 1, 3 }));
    const changed = try dig.ids(&b);
    try std.testing.expectEqual(ids.auth, changed.auth);
    try std.testing.expect(!std.mem.eql(u8, &ids.txid, &changed.txid));
    const next = try dig.sighash_prefix(&b, &.{}, &.{});
    const other_bind = try dig.sighash_shielded(&next, &b, .ironwood, .binding);
    const other_spend = try dig.sighash_shielded(&next, &b, .ironwood, signer);
    try std.testing.expect(!std.mem.eql(u8, &bind, &other_bind));
    try std.testing.expect(!std.mem.eql(u8, &spend, &other_spend));
}

test "NU9 rejects inconsistent variants, missing authorization and nonempty associated data" {
    var buf: [9000]u8 = undefined;
    const raw = try delivery_fixture(&buf, &.{ 1, 2 });
    const parsed = try bun.decode(raw);
    const auth_start = raw.len - parsed.envelope.auths_raw.len;
    const reject = std.testing.expectError;
    buf[auth_start + 1] = 0;
    try reject(error.InconsistentVariant, bun.decode(raw));
    buf[auth_start + 1] = 2;

    // Change the first sighashInfo from [00] to [00, 00]. Reject before reading the signature.
    const spend_info = raw.len - 2 * 66;
    buf[spend_info] = 2;
    try reject(error.SighashInfo, bun.decode(raw));
    buf[auth_start - 1] = 0;
    const missing = try bun.decode(raw[0..auth_start]);
    try reject(error.MissingAuth, rul.check_registered(&missing));
}
