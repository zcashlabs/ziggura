const std = @import("std");
const addr = @import("address.zig");
const rules = @import("rules.zig");

const vector_commitment: [32]u8 = blk: {
    var out: [32]u8 = undefined;
    for (&out, 0..) |*b, i| b.* = @intCast(0x20 + i);
    break :blk out;
};

const main_probe = "tu1jkjhp9mzx0r5t78qpljzgr3s20uyhzdhnthx9mq9xh872z" ++
    "k30fds4tne43ftp89ac3z5cw2yxllvq27pnv7q9kax";
const test_probe = "tutest199edqd0q0786fezs2gwwlq5f454jg9cvufydyragzvf" ++
    "ppq4qvmtz8063vezrc23g6xmv76mrj85u3pwgwcju8arl";
const reg_probe = "turegtest13eze2anze3pvcsz2ck90h5j9kglaymsea54vfq33" ++
    "6zr7zzmfdwxk64k96hz7m5u5ya3ez4yryg07k86uqgrfkxgf";
const main_canonical = "tu1yweadkt6xp0s309relwhm44njehv35xdy64edhdmt9kwez" ++
    "xzyl3ecd6xnr3tapsgwqfv8u3j4dserc6h8ctuvh58";

test "ZIP 316 R2 PQ probe addresses match upstream zcash_address vectors" {
    const zero_commit: [32]u8 = @splat(0);
    var buf: [addr.max_formatted_addr_bytes]u8 = undefined;

    const main_s = try addr.encode_pq(.mainnet, 1, zero_commit, &buf);
    try std.testing.expectEqualStrings(main_probe, main_s);
    const parsed_main = try addr.parse_address(main_s, .mainnet);
    try std.testing.expect(parsed_main.eql(addr.AddrKey.from_pq(0, 1, zero_commit)));

    const test_s = try addr.encode_pq(.testnet, 1, zero_commit, &buf);
    try std.testing.expectEqualStrings(test_probe, test_s);
    const parsed_test = try addr.parse_address(test_s, .testnet);
    try std.testing.expect(parsed_test.eql(addr.AddrKey.from_pq(0, 1, zero_commit)));

    const reg_s = try addr.encode_pq(.regtest, 1, zero_commit, &buf);
    try std.testing.expectEqualStrings(reg_probe, reg_s);
    const parsed_reg = try addr.parse_address(reg_s, .regtest);
    try std.testing.expect(parsed_reg.eql(addr.AddrKey.from_pq(0, 1, zero_commit)));
}

test "ZIP 316 R2 PQ lookup accepts metadata, uppercase, unknown scheme and canonicalizes" {
    const expected = addr.AddrKey.from_pq(0, 1, vector_commitment);
    var buf: [addr.max_formatted_addr_bytes]u8 = undefined;

    const main_inputs = [_][]const u8{
        main_canonical,
        "tu1hqlp6sxr2sqh6xv5v77f6hgn6gysr4ag9psen325xfr26fs" ++
            "7a0tcdq7gf677vnh5d6sctj5lmc25f5k5xrp6lms3dpwqm6lwdy",
        "tu1jcseny07k9g2vu7vvgj3n44r45jlv9qyg6tayrhrukz6y94k5mjf6fg" ++
            "urpp6nngfv02c7rzu63mlyg0ajqww0lrsvqzwuugqkpr8j9rzq5ns6nzupx",
        "tu1fwpng08ud8wy05v4mzxq29erqmvspg98rmcqdmyatc203mufet" ++
            "mdr6uj2ypu9gdcysaya5h3vmd3s2y6yq7p50mzpy6tv2qh",
        "TU1YWEADKT6XP0S309RELWHM44NJEHV35XDY64EDHDMT9KWEZ" ++
            "XZYL3ECD6XNR3TAPSGWQFV8U3J4DSERC6H8CTUVH58",
    };
    for (main_inputs) |input| {
        const key = try addr.parse_address(input, .mainnet);
        try std.testing.expect(key.eql(expected));
        const formatted = try addr.format_address(key, .mainnet, &buf);
        try std.testing.expectEqualStrings(main_canonical, formatted);
    }

    const unknown_scheme = "tu194wq3lphrysgmeljh7v0wjpqjefnlemv2f09382numuecg" ++
        "mvzh7s9l3lp2upq08v65p5d22sk3nr7a6fgu8sg2ru";
    const scheme7 = try addr.parse_address(unknown_scheme, .mainnet);
    try std.testing.expect(scheme7.eql(addr.AddrKey.from_pq(0, 7, vector_commitment)));
    try std.testing.expectEqualStrings(
        unknown_scheme,
        try addr.format_address(scheme7, .mainnet, &buf),
    );
}

test "ZIP 316 R2 PQ lookup rejects multi-receiver, wrong network, mixed case and overlong" {
    const pq_and_p2pkh = "tu1csqy8jwwmk0w4zeqepnxxmr5skqckenencej74qqlt4qj4rqc6rvlcsu8wdl" ++
        "mwmktuwqk7u52gtms3zlslnazd5mlp89efrnyuvdfklmvjwgxxcjmvdcznl7dtf";
    try std.testing.expectError(
        error.NotSinglePqReceiver,
        addr.parse_address(pq_and_p2pkh, .mainnet),
    );
    const pq_and_unk = "tu1lmyt6mvgyxln5c96hsg7qnt4lrvw49yfn2s3lzy9nhu8zw70njktv2jxqzyh9xdjpv" ++
        "4uv5n6nkaumjk5v6z500n7g8rl4p9ypsftjysm4h5tc049tls7kjm6udqu9ql9y989w036e7vu2y";
    try std.testing.expectError(
        error.NotSinglePqReceiver,
        addr.parse_address(pq_and_unk, .mainnet),
    );
    const orchard_pq = "tu1dzxx3k83tgyatunps4l7ws0865phznk4yjs0hvsd4m5fkuclwsen2njhd0prsrxzd" ++
        "2w8hjns4em7yg2lyxneq2xn6t3jtaagj3jc9st2qlql2f2ksmpsdfg2ycarjd2k7wccx2pyg57fhspcr7skr" ++
        "7y5as5epver";
    try std.testing.expectError(
        error.NotSinglePqReceiver,
        addr.parse_address(orchard_pq, .mainnet),
    );
    try std.testing.expectError(
        error.WrongNetwork,
        addr.parse_address(main_canonical, .testnet),
    );
    const mixed = "Tu1yweadkt6xp0s309relwhm44njehv35xdy64edhdmt9kwez" ++
        "xzyl3ecd6xnr3tapsgwqfv8u3j4dserc6h8ctuvh58";
    try std.testing.expectError(error.MixedCase, addr.parse_address(mixed, .mainnet));

    var long_str: [260]u8 = @splat('q');
    long_str[0] = 't';
    long_str[1] = 'u';
    long_str[2] = '1';
    try std.testing.expectError(error.TooLong, addr.parse_address(&long_str, .mainnet));
}

test "Base58Check round-trips and rejects wrong network or bad checksum" {
    const h1: [20]u8 = .{
        1,  2,  3,  4,  5,  6,  7,  8,  9,  10,
        11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
    };
    const cases = [_]struct { net: rules.Network, key: addr.AddrKey, pfx: []const u8 }{
        .{ .net = .mainnet, .key = addr.AddrKey.from_p2pkh(h1), .pfx = "t1" },
        .{ .net = .mainnet, .key = addr.AddrKey.from_p2sh(h1), .pfx = "t3" },
        .{ .net = .testnet, .key = addr.AddrKey.from_p2pkh(h1), .pfx = "tm" },
        .{ .net = .testnet, .key = addr.AddrKey.from_p2sh(h1), .pfx = "t2" },
        .{ .net = .regtest, .key = addr.AddrKey.from_p2pkh(h1), .pfx = "tm" },
    };
    var buf: [addr.max_formatted_addr_bytes]u8 = undefined;
    for (cases) |tc| {
        const s = try addr.format_address(tc.key, tc.net, &buf);
        try std.testing.expect(std.mem.startsWith(u8, s, tc.pfx));
        const decoded = try addr.parse_address(s, tc.net);
        try std.testing.expect(decoded.eql(tc.key));
        const other_net: rules.Network = if (tc.net == .mainnet) .testnet else .mainnet;
        try std.testing.expectError(error.WrongNetwork, addr.parse_address(s, other_net));

        var bad: [40]u8 = undefined;
        @memcpy(bad[0..s.len], s);
        bad[s.len - 1] = if (bad[s.len - 1] == 'a') 'b' else 'a';
        try std.testing.expectError(
            error.InvalidEncoding,
            addr.parse_address(bad[0..s.len], tc.net),
        );
    }
}

test "classify_legacy_script matches only exact P2PKH and P2SH" {
    const h: [20]u8 = @splat(0xab);
    var p2pkh: [25]u8 = undefined;
    p2pkh[0] = 0x76;
    p2pkh[1] = 0xa9;
    p2pkh[2] = 0x14;
    @memcpy(p2pkh[3..23], &h);
    p2pkh[23] = 0x88;
    p2pkh[24] = 0xac;
    const k1 = addr.classify_legacy_script(&p2pkh) orelse return error.TestUnexpectedResult;
    try std.testing.expect(k1.eql(addr.AddrKey.from_p2pkh(h)));

    var p2sh: [23]u8 = undefined;
    p2sh[0] = 0xa9;
    p2sh[1] = 0x14;
    @memcpy(p2sh[2..22], &h);
    p2sh[22] = 0x87;
    const k2 = addr.classify_legacy_script(&p2sh) orelse return error.TestUnexpectedResult;
    try std.testing.expect(k2.eql(addr.AddrKey.from_p2sh(h)));

    var p2pk: [35]u8 = @splat(0x02);
    p2pk[0] = 33;
    p2pk[34] = 0xac;
    try std.testing.expectEqual(@as(?addr.AddrKey, null), addr.classify_legacy_script(&p2pk));
    const op_ret = [_]u8{ 0x6a, 0x04, 1, 2, 3, 4 };
    try std.testing.expectEqual(@as(?addr.AddrKey, null), addr.classify_legacy_script(&op_ret));
    try std.testing.expect(addr.is_provably_unspendable(&op_ret));
    try std.testing.expect(!addr.is_provably_unspendable(&p2pkh));
}
