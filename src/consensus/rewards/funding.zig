//! Zcash Founders Reward, historical and NU7 funding stream scripts,
//! NU6.1 one-time lockbox disbursements, and full coinbase validation.
//!
//! All consensus recipient addresses are decoded and Base58Check-verified at
//! comptime into compact 20-byte hashes; runtime script matching and coinbase
//! validation use zero heap allocation, zero I/O, and bounded single-pass loops.
const std = @import("std");
const codec = @import("../../common/root.zig").codec;
const tx = @import("../../chain/root.zig").transaction;
pub const subsidy = @import("subsidy.zig");
const assert = std.debug.assert;

pub const Network = subsidy.Network;
pub const Params = subsidy.Params;
pub const ReserveState = subsidy.ReserveState;
pub const ReserveTransition = subsidy.ReserveTransition;
pub const FeeSplit = subsidy.FeeSplit;
pub const Split = subsidy.Split;
pub const StreamEra = subsidy.StreamEra;
pub const StreamRange = subsidy.StreamRange;

pub const Error = subsidy.Error || error{
    NotCoinbase,
    InvalidCoinbaseScriptLength,
    InvalidCoinbaseHeight,
    CoinbaseHasJoinSplits,
    CoinbaseHasShieldedSpends,
    CoinbaseHasDisallowedShieldedOutputs,
    InvalidShieldedBalance,
    FoundersRewardNotFound,
    FundingStreamNotFound,
    LockboxDisbursementNotFound,
    CoinbaseOverclaims,
    CoinbaseUnderclaims,
    MalformedOutputs,
};

pub const Receiver = enum(u8) {
    founders_reward,
    ecc,
    zcash_foundation,
    major_grants,
    lockbox_disbursement,
};

pub const ScriptKind = enum(u8) {
    p2sh,
    p2pkh,
};

pub const p2sh_script_len: u8 = 23;
pub const p2pkh_script_len: u8 = 25;
pub const min_coinbase_script_len: u32 = 2;
pub const max_coinbase_script_len: u32 = 100;
pub const max_coinbase_outputs: u32 = codec.max_block / 9;
pub const max_required_payments: u8 = 4;

const op_dup: u8 = 0x76;
const op_hash160: u8 = 0xa9;
const op_push20: u8 = 0x14;
const op_equal: u8 = 0x87;
const op_equalverify: u8 = 0x88;
const op_checksig: u8 = 0xac;

const mainnet_p2pkh_prefix = [2]u8{ 0x1c, 0xb8 };
const mainnet_p2sh_prefix = [2]u8{ 0x1c, 0xbd };
const testnet_p2pkh_prefix = [2]u8{ 0x1d, 0x25 };
const testnet_p2sh_prefix = [2]u8{ 0x1c, 0xba };

const Hash160 = [20]u8;

pub const Script = struct {
    bytes: [p2pkh_script_len]u8 = @splat(0),
    len: u8 = 0,
    kind: ScriptKind = .p2sh,

    pub fn from_p2sh(hash: Hash160) Script {
        var script: Script = .{ .len = p2sh_script_len, .kind = .p2sh };
        script.bytes[0] = op_hash160;
        script.bytes[1] = op_push20;
        @memcpy(script.bytes[2..22], &hash);
        script.bytes[22] = op_equal;
        assert(script.len == p2sh_script_len);
        assert(script.bytes[22] == op_equal);
        return script;
    }

    pub fn from_p2pkh(hash: Hash160) Script {
        var script: Script = .{ .len = p2pkh_script_len, .kind = .p2pkh };
        script.bytes[0] = op_dup;
        script.bytes[1] = op_hash160;
        script.bytes[2] = op_push20;
        @memcpy(script.bytes[3..23], &hash);
        script.bytes[23] = op_equalverify;
        script.bytes[24] = op_checksig;
        assert(script.len == p2pkh_script_len);
        assert(script.bytes[24] == op_checksig);
        return script;
    }

    pub fn slice(self: *const Script) []const u8 {
        const expected: u8 = if (self.kind == .p2sh) p2sh_script_len else p2pkh_script_len;
        assert(self.len == expected);
        assert(self.len <= p2pkh_script_len);
        return self.bytes[0..self.len];
    }

    pub fn hash160(self: *const Script) Hash160 {
        const offset: u8 = if (self.kind == .p2sh) 2 else 3;
        assert(self.len >= offset + 20);
        assert(self.bytes[offset - 1] == op_push20);
        return self.bytes[offset..][0..20].*;
    }

    pub fn eql(self: *const Script, raw_script: []const u8) bool {
        const expected = self.slice();
        assert(expected.len == p2sh_script_len or expected.len == p2pkh_script_len);
        return std.mem.eql(u8, expected, raw_script);
    }
};

pub const Payment = struct {
    receiver: Receiver,
    amount: u64,
    count: u8,
    script: Script,
};

pub const RequiredPayments = struct {
    items: [max_required_payments]Payment = undefined,
    len: u8 = 0,

    pub fn slice(self: *const RequiredPayments) []const Payment {
        assert(self.len <= max_required_payments);
        return self.items[0..self.len];
    }

    fn append(self: *RequiredPayments, payment: Payment) void {
        assert(self.len < max_required_payments);
        assert(payment.count > 0);
        self.items[self.len] = payment;
        self.len += 1;
    }
};

pub const CoinbaseReport = struct {
    split: Split,
    fees: FeeSplit,
    reserve: ReserveTransition,
    transparent_output_value: u64,
    shielded_output_value: u64,
    total_output_value: i64,
    total_input_value: u64,
    unclaimed_value: u64,
};

// Re-export core subsidy entry points for callers importing funding.zig directly.
pub const compute_subsidy = subsidy.subsidy;
pub const compute_split = subsidy.split;
pub const scheduled_subsidy = subsidy.scheduled_subsidy;
pub const fee_split = subsidy.fee_split;
pub const advance_reserve = subsidy.advance_reserve;
pub const nsm_reissuance_height = subsidy.nsm_reissuance_height;

const b58_alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const b58_decode_table: [128]i8 = blk: {
    var table: [128]i8 = @splat(-1);
    for (b58_alphabet, 0..) |ch, idx| {
        table[ch] = @intCast(idx);
    }
    break :blk table;
};

pub fn decode_base58check_script(
    address: []const u8,
    network: Network,
) error{InvalidAddress}!Script {
    if (address.len < 34 or address.len > 36) return error.InvalidAddress;

    var payload: [26]u8 = @splat(0);
    for (address) |ch| {
        if (ch >= b58_decode_table.len) return error.InvalidAddress;
        const digit = b58_decode_table[ch];
        if (digit < 0) return error.InvalidAddress;
        var carry: u32 = @intCast(digit);
        var idx: u32 = payload.len;
        while (idx > 0) {
            idx -= 1;
            const acc: u32 = @as(u32, payload[idx]) * 58 + carry;
            payload[idx] = @intCast(acc & 0xff);
            carry = acc >> 8;
        }
        if (carry != 0) return error.InvalidAddress;
    }

    const checksum = codec.sha256d(payload[0..22]);
    if (!std.mem.eql(u8, checksum[0..4], payload[22..26])) return error.InvalidAddress;

    const prefix = payload[0..2].*;
    const hash = payload[2..22].*;
    const expected_p2sh = if (network == .mainnet) mainnet_p2sh_prefix else testnet_p2sh_prefix;
    const expected_p2pkh = if (network == .mainnet) mainnet_p2pkh_prefix else testnet_p2pkh_prefix;

    if (std.mem.eql(u8, &prefix, &expected_p2sh)) {
        const script = Script.from_p2sh(hash);
        assert(script.len == p2sh_script_len);
        return script;
    }
    if (std.mem.eql(u8, &prefix, &expected_p2pkh)) {
        const script = Script.from_p2pkh(hash);
        assert(script.len == p2pkh_script_len);
        return script;
    }
    return error.InvalidAddress;
}

fn comptime_p2sh_hash(comptime address: []const u8, comptime network: Network) Hash160 {
    @setEvalBranchQuota(50_000);
    const script = decode_base58check_script(address, network) catch
        @compileError("invalid Base58Check address constant");
    assert(script.kind == .p2sh);
    assert(script.len == p2sh_script_len);
    return script.hash160();
}

fn comptime_p2pkh_hash(comptime address: []const u8, comptime network: Network) Hash160 {
    @setEvalBranchQuota(50_000);
    const script = decode_base58check_script(address, network) catch
        @compileError("invalid Base58Check address constant");
    assert(script.kind == .p2pkh);
    assert(script.len == p2pkh_script_len);
    return script.hash160();
}

fn comptime_p2sh_table(
    comptime count: u32,
    comptime addresses: [count][]const u8,
    comptime network: Network,
) [count]Hash160 {
    @setEvalBranchQuota(5_000_000);
    var table: [count]Hash160 = undefined;
    for (addresses, 0..) |addr, idx| {
        table[idx] = comptime_p2sh_hash(addr, network);
    }
    assert(table.len == count);
    return table;
}

const mainnet_founder_hashes: [48]Hash160 = comptime_p2sh_table(48, .{
    "t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9ojd", "t3cL9AucCajm3HXDhb5jBnJK2vapVoXsop3",
    "t3fqvkzrrNaMcamkQMwAyHRjfDdM2xQvDTR", "t3TgZ9ZT2CTSK44AnUPi6qeNaHa2eC7pUyF",
    "t3SpkcPQPfuRYHsP5vz3Pv86PgKo5m9KVmx", "t3Xt4oQMRPagwbpQqkgAViQgtST4VoSWR6S",
    "t3ayBkZ4w6kKXynwoHZFUSSgXRKtogTXNgb", "t3adJBQuaa21u7NxbR8YMzp3km3TbSZ4MGB",
    "t3K4aLYagSSBySdrfAGGeUd5H9z5Qvz88t2", "t3RYnsc5nhEvKiva3ZPhfRSk7eyh1CrA6Rk",
    "t3Ut4KUq2ZSMTPNE67pBU5LqYCi2q36KpXQ", "t3ZnCNAvgu6CSyHm1vWtrx3aiN98dSAGpnD",
    "t3fB9cB3eSYim64BS9xfwAHQUKLgQQroBDG", "t3cwZfKNNj2vXMAHBQeewm6pXhKFdhk18kD",
    "t3YcoujXfspWy7rbNUsGKxFEWZqNstGpeG4", "t3bLvCLigc6rbNrUTS5NwkgyVrZcZumTRa4",
    "t3VvHWa7r3oy67YtU4LZKGCWa2J6eGHvShi", "t3eF9X6X2dSo7MCvTjfZEzwWrVzquxRLNeY",
    "t3esCNwwmcyc8i9qQfyTbYhTqmYXZ9AwK3X", "t3M4jN7hYE2e27yLsuQPPjuVek81WV3VbBj",
    "t3gGWxdC67CYNoBbPjNvrrWLAWxPqZLxrVY", "t3LTWeoxeWPbmdkUD3NWBquk4WkazhFBmvU",
    "t3P5KKX97gXYFSaSjJPiruQEX84yF5z3Tjq", "t3f3T3nCWsEpzmD35VK62JgQfFig74dV8C9",
    "t3Rqonuzz7afkF7156ZA4vi4iimRSEn41hj", "t3fJZ5jYsyxDtvNrWBeoMbvJaQCj4JJgbgX",
    "t3Pnbg7XjP7FGPBUuz75H65aczphHgkpoJW", "t3WeKQDxCijL5X7rwFem1MTL9ZwVJkUFhpF",
    "t3Y9FNi26J7UtAUC4moaETLbMo8KS1Be6ME", "t3aNRLLsL2y8xcjPheZZwFy3Pcv7CsTwBec",
    "t3gQDEavk5VzAAHK8TrQu2BWDLxEiF1unBm", "t3Rbykhx1TUFrgXrmBYrAJe2STxRKFL7G9r",
    "t3aaW4aTdP7a8d1VTE1Bod2yhbeggHgMajR", "t3YEiAa6uEjXwFL2v5ztU1fn3yKgzMQqNyo",
    "t3g1yUUwt2PbmDvMDevTCPWUcbDatL2iQGP", "t3dPWnep6YqGPuY1CecgbeZrY9iUwH8Yd4z",
    "t3QRZXHDPh2hwU46iQs2776kRuuWfwFp4dV", "t3enhACRxi1ZD7e8ePomVGKn7wp7N9fFJ3r",
    "t3PkLgT71TnF112nSwBToXsD77yNbx2gJJY", "t3LQtHUDoe7ZhhvddRv4vnaoNAhCr2f4oFN",
    "t3fNcdBUbycvbCtsD2n9q3LuxG7jVPvFB8L", "t3dKojUU2EMjs28nHV84TvkVEUDu1M1FaEx",
    "t3aKH6NiWN1ofGd8c19rZiqgYpkJ3n679ME", "t3MEXDF9Wsi63KwpPuQdD6by32Mw2bNTbEa",
    "t3WDhPfik343yNmPTqtkZAoQZeqA83K7Y3f", "t3PSn5TbMMAEw7Eu36DYctFezRzpX1hzf3M",
    "t3R3Y5vnBLrEn8L6wFjPjBLnxSUQsKnmFpv", "t3Pcm737EsVkGTbhsu2NekKtJeG92mvYyoN",
}, .mainnet);

const mainnet_ecc_hashes: [48]Hash160 = comptime_p2sh_table(48, .{
    "t3LmX1cxWPPPqL4TZHx42HU3U5ghbFjRiif", "t3Toxk1vJQ6UjWQ42tUJz2rV2feUWkpbTDs",
    "t3ZBdBe4iokmsjdhMuwkxEdqMCFN16YxKe6", "t3ZuaJziLM8xZ32rjDUzVjVtyYdDSz8GLWB",
    "t3bAtYWa4bi8VrtvqySxnbr5uqcG9czQGTZ", "t3dktADfb5Rmxncpe1HS5BRS5Gcj7MZWYBi",
    "t3hgskquvKKoCtvxw86yN7q8bzwRxNgUZmc", "t3R1VrLzwcxAZzkX4mX3KGbWpNsgtYtMntj",
    "t3ff6fhemqPMVujD3AQurxRxTdvS1pPSaa2", "t3cEUQFG3KYnFG6qYhPxSNgGi3HDjUPwC3J",
    "t3WR9F5U4QvUFqqx9zFmwT6xFqduqRRXnaa", "t3PYc1LWngrdUrJJbHkYPCKvJuvJjcm85Ch",
    "t3bgkjiUeatWNkhxY3cWyLbTxKksAfk561R", "t3Z5rrR8zahxUpZ8itmCKhMSfxiKjUp5Dk5",
    "t3PU1j7YW3fJ67jUbkGhSRto8qK2qXCUiW3", "t3S3yaT7EwNLaFZCamfsxxKwamQW2aRGEkh",
    "t3eutXKJ9tEaPSxZpmowhzKhPfJvmtwTEZK", "t3gbTb7brxLdVVghSPSd3ycGxzHbUpukeDm",
    "t3UCKW2LrHFqPMQFEbZn6FpjqnhAAbfpMYR", "t3NyHsrnYbqaySoQqEQRyTWkjvM2PLkU7Uu",
    "t3QEFL6acxuZwiXtW3YvV6njDVGjJ1qeaRo", "t3PdBRr2S1XTDzrV8bnZkXF3SJcrzHWe1wj",
    "t3ZWyRPpWRo23pKxTLtWsnfEKeq9T4XPxKM", "t3he6QytKCTydhpztykFsSsb9PmBT5JBZLi",
    "t3VWxWDsLb2TURNEP6tA1ZSeQzUmPKFNxRY", "t3NmWLvZkbciNAipauzsFRMxoZGqmtJksbz",
    "t3cKr4YxVPvPBG1mCvzaoTTdBNokohsRJ8n", "t3T3smGZn6BoSFXWWXa1RaoQdcyaFjMfuYK",
    "t3gkDUe9Gm4GGpjMk86TiJZqhztBVMiUSSA", "t3eretuBeBXFHe5jAqeSpUS1cpxVh51fAeb",
    "t3dN8g9zi2UGJdixGe9txeSxeofLS9t3yFQ", "t3S799pq9sYBFwccRecoTJ3SvQXRHPrHqvx",
    "t3fhYnv1S5dXwau7GED3c1XErzt4n4vDxmf", "t3cmE3vsBc5xfDJKXXZdpydCPSdZqt6AcNi",
    "t3h5fPdjJVHaH4HwynYDM5BB3J7uQaoUwKi", "t3Ma35c68BgRX8sdLDJ6WR1PCrKiWHG4Da9",
    "t3LokMKPL1J8rkJZvVpfuH7dLu6oUWqZKQK", "t3WFFGbEbhJWnASZxVLw2iTJBZfJGGX73mM",
    "t3L8GLEsUn4QHNaRYcX3EGyXmQ8kjpT1zTa", "t3PgfByBhaBSkH8uq4nYJ9ZBX4NhGCJBVYm",
    "t3WecsqKDhWXD4JAgBVcnaCC2itzyNZhJrv", "t3ZG9cSfopnsMQupKW5v9sTotjcP5P6RTbn",
    "t3hC1Ywb5zDwUYYV8LwhvF5rZ6m49jxXSG5", "t3VgMqDL15ZcyQDeqBsBW3W6rzfftrWP2yB",
    "t3LC94Y6BwLoDtBoK2NuewaEbnko1zvR9rm", "t3cWCUZJR3GtALaTcatrrpNJ3MGbMFVLRwQ",
    "t3YYF4rPLVxDcF9hHFsXyc5Yq1TFfbojCY6", "t3XHAGxRP2FNfhAjxGjxbrQPYtQQjc3RCQD",
}, .mainnet);

const mainnet_zf_hash = comptime_p2sh_hash("t3dvVE3SQEi7kqNzwrfNePxZ1d4hUyztBA1", .mainnet);
const mainnet_mg_rev0_hash = comptime_p2sh_hash("t3XyYW8yBFRuMnfvm5KLGFbEVz25kckZXym", .mainnet);
const mainnet_fpf_p2sh_hash = comptime_p2sh_hash("t3cFfPt1Bcvgez9ZbMBFWeZsskxTkPzGCow", .mainnet);
const mainnet_fpf_nu7_p2pkh_hash = comptime_p2pkh_hash(
    "t1MkHnkxVjNpNbCrSs3AJ8J7ZSp6NTYiUcG",
    .mainnet,
);
const mainnet_lockbox_disbursement_hash = comptime_p2sh_hash(
    "t3ev37Q2uL1sfTsiJQJiWJoFzQpDhmnUwYo",
    .mainnet,
);

const testnet_founder_hashes: [48]Hash160 = comptime_p2sh_table(48, .{
    "t2UNzUUx8mWBCRYPRezvA363EYXyEpHokyi", "t2N9PH9Wk9xjqYg9iin1Ua3aekJqfAtE543",
    "t2NGQjYMQhFndDHguvUw4wZdNdsssA6K7x2", "t2ENg7hHVqqs9JwU5cgjvSbxnT2a9USNfhy",
    "t2BkYdVCHzvTJJUTx4yZB8qeegD8QsPx8bo", "t2J8q1xH1EuigJ52MfExyyjYtN3VgvshKDf",
    "t2Crq9mydTm37kZokC68HzT6yez3t2FBnFj", "t2EaMPUiQ1kthqcP5UEkF42CAFKJqXCkXC9",
    "t2F9dtQc63JDDyrhnfpzvVYTJcr57MkqA12", "t2LPirmnfYSZc481GgZBa6xUGcoovfytBnC",
    "t26xfxoSw2UV9Pe5o3C8V4YybQD4SESfxtp", "t2D3k4fNdErd66YxtvXEdft9xuLoKD7CcVo",
    "t2DWYBkxKNivdmsMiivNJzutaQGqmoRjRnL", "t2C3kFF9iQRxfc4B9zgbWo4dQLLqzqjpuGQ",
    "t2MnT5tzu9HSKcppRyUNwoTp8MUueuSGNaB", "t2AREsWdoW1F8EQYsScsjkgqobmgrkKeUkK",
    "t2Vf4wKcJ3ZFtLj4jezUUKkwYR92BLHn5UT", "t2K3fdViH6R5tRuXLphKyoYXyZhyWGghDNY",
    "t2VEn3KiKyHSGyzd3nDw6ESWtaCQHwuv9WC", "t2F8XouqdNMq6zzEvxQXHV1TjwZRHwRg8gC",
    "t2BS7Mrbaef3fA4xrmkvDisFVXVrRBnZ6Qj", "t2FuSwoLCdBVPwdZuYoHrEzxAb9qy4qjbnL",
    "t2SX3U8NtrT6gz5Db1AtQCSGjrpptr8JC6h", "t2V51gZNSoJ5kRL74bf9YTtbZuv8Fcqx2FH",
    "t2FyTsLjjdm4jeVwir4xzj7FAkUidbr1b4R", "t2EYbGLekmpqHyn8UBF6kqpahrYm7D6N1Le",
    "t2NQTrStZHtJECNFT3dUBLYA9AErxPCmkka", "t2GSWZZJzoesYxfPTWXkFn5UaxjiYxGBU2a",
    "t2RpffkzyLRevGM3w9aWdqMX6bd8uuAK3vn", "t2JzjoQqnuXtTGSN7k7yk5keURBGvYofh1d",
    "t2AEefc72ieTnsXKmgK2bZNckiwvZe3oPNL", "t2NNs3ZGZFsNj2wvmVd8BSwSfvETgiLrD8J",
    "t2ECCQPVcxUCSSQopdNquguEPE14HsVfcUn", "t2JabDUkG8TaqVKYfqDJ3rqkVdHKp6hwXvG",
    "t2FGzW5Zdc8Cy98ZKmRygsVGi6oKcmYir9n", "t2DUD8a21FtEFn42oVLp5NGbogY13uyjy9t",
    "t2UjVSd3zheHPgAkuX8WQW2CiC9xHQ8EvWp", "t2TBUAhELyHUn8i6SXYsXz5Lmy7kDzA1uT5",
    "t2Tz3uCyhP6eizUWDc3bGH7XUC9GQsEyQNc", "t2NysJSZtLwMLWEJ6MH3BsxRh6h27mNcsSy",
    "t2KXJVVyyrjVxxSeazbY9ksGyft4qsXUNm9", "t2J9YYtH31cveiLZzjaE4AcuwVho6qjTNzp",
    "t2QgvW4sP9zaGpPMH1GRzy7cpydmuRfB4AZ", "t2NDTJP9MosKpyFPHJmfjc5pGCvAU58XGa4",
    "t29pHDBWq7qN4EjwSEHg8wEqYe9pkmVrtRP", "t2Ez9KM8VJLuArcxuEkNRAkhNvidKkzXcjJ",
    "t2D5y7J5fpXajLbGrMBQkFg2mFN8fo3n8cX", "t2UV2wr1PTaUiybpkV3FdSdGxUJeZdZztyt",
}, .testnet);

const testnet_ecc_hashes: [51]Hash160 = comptime_p2sh_table(51, .{
    "t26ovBdKAJLtrvBsE2QGF4nqBkEuptuPFZz", "t26ovBdKAJLtrvBsE2QGF4nqBkEuptuPFZz",
    "t26ovBdKAJLtrvBsE2QGF4nqBkEuptuPFZz", "t26ovBdKAJLtrvBsE2QGF4nqBkEuptuPFZz",
    "t2NNHrgPpE388atmWSF4DxAb3xAoW5Yp45M", "t2VMN28itPyMeMHBEd9Z1hm6YLkQcGA1Wwe",
    "t2CHa1TtdfUV8UYhNm7oxbzRyfr8616BYh2", "t2F77xtr28U96Z2bC53ZEdTnQSUAyDuoa67",
    "t2ARrzhbgcpoVBDPivUuj6PzXzDkTBPqfcT", "t278aQ8XbvFR15mecRguiJDQQVRNnkU8kJw",
    "t2Dp1BGnZsrTXZoEWLyjHmg3EPvmwBnPDGB", "t2KzeqXgf4ju33hiSqCuKDb8iHjPCjMq9iL",
    "t2Nyxqv1BiWY1eUSiuxVw36oveawYuo18tr", "t2DKFk5JRsVoiuinK8Ti6eM4Yp7v8BbfTyH",
    "t2CUaBca4k1x36SC4q8Nc8eBoqkMpF3CaLg", "t296SiKL7L5wvFmEdMxVLz1oYgd6fTfcbZj",
    "t29fBCFbhgsjL3XYEZ1yk1TUh7eTusB6dPg", "t2FGofLJXa419A76Gpf5ncxQB4gQXiQMXjK",
    "t2ExfrnRVnRiXDvxerQ8nZbcUQvNvAJA6Qu", "t28JUffLp47eKPRHKvwSPzX27i9ow8LSXHx",
    "t2JXWPtrtyL861rFWMZVtm3yfgxAf4H7uPA", "t2QdgbJoWfYHgyvEDEZBjHmgkr9yNJff3Hi",
    "t2QW43nkco8r32ZGRN6iw6eSzyDjkMwCV3n", "t2DgYDXMJTYLwNcxighQ9RCgPxMVATRcUdC",
    "t2Bop7dg33HGZx3wunnQzi2R2ntfpjuti3M", "t2HVeEwovcLq9RstAbYkqngXNEsCe2vjJh9",
    "t2HxbP5keQSx7p592zWQ5bJ5GrMmGDsV2Xa", "t2TJzUg2matao3mztBRJoWnJY6ekUau6tPD",
    "t29pMzxmo6wod25YhswcjKv3AFRNiBZHuhj", "t2QBQMRiJKYjshJpE6RhbF7GLo51yE6d4wZ",
    "t2F5RqnqguzZeiLtYHFx4yYfy6pDnut7tw5", "t2CHvyZANE7XCtg8AhZnrcHCC7Ys1jJhK13",
    "t2BRzpMdrGWZJ2upsaNQv6fSbkbTy7EitLo", "t2BFixHGQMAWDY67LyTN514xRAB94iEjXp3",
    "t2Uvz1iVPzBEWfQBH1p7NZJsFhD74tKaG8V", "t2CmFDj5q6rJSRZeHf1SdrowinyMNcj438n",
    "t2ErNvWEReTfPDBaNizjMPVssz66aVZh1hZ", "t2GeJQ8wBUiHKDVzVM5ZtKfY5reCg7CnASs",
    "t2L2eFtkKv1G6j55kLytKXTGuir4raAy3yr", "t2EK2b87dpPazb7VvmEGc8iR6SJ289RywGL",
    "t2DJ7RKeZJxdA4nZn8hRGXE8NUyTzjujph9", "t2K1pXo4eByuWpKLkssyMLe8QKUbxnfFC3H",
    "t2TB4mbSpuAcCWkH94Leb27FnRxo16AEHDg", "t2Phx4gVL4YRnNsH3jM1M7jE4Fo329E66Na",
    "t2VQZGmeNomN8c3USefeLL9nmU6M8x8CVzC", "t2RicCvTVTY5y9JkreSRv3Xs8q2K67YxHLi",
    "t2JrSLxTGc8wtPDe9hwbaeUjCrCfc4iZnDD", "t2Uh9Au1PDDSw117sAbGivKREkmMxVC5tZo",
    "t2FDwoJKLeEBMTy3oP7RLQ1Fihhvz49a3Bv", "t2FY18mrgtb7QLeHA8ShnxLXuW8cNQ2n1v8",
    "t2L15TkDYum7dnQRBqfvWdRe8Yw3jVy9z7g",
}, .testnet);

const testnet_zf_hash = comptime_p2sh_hash("t27eWDgjFYJGVXmzrXeVjnb5J3uXDM9xH9v", .testnet);
const testnet_mg_rev0_hash = comptime_p2sh_hash("t2Gvxv2uNM7hbbACjNox4H6DjByoKZ2Fa3P", .testnet);
const testnet_fpf_hash = comptime_p2sh_hash("t2HifwjUj9uyxr9bknR8LFuQbc98c3vkXtu", .testnet);
const testnet_lockbox_disbursement_hash = comptime_p2sh_hash(
    "t2RnBRiqrN1nW4ecZs1Fj3WWjNdnSs4kiX8",
    .testnet,
);

// ZIP 2008 rotates Mainnet Major Grants to P2PKH at the first period beginning at or after NU7.
const mainnet_zip2008_rotation_index: u32 = blk: {
    const p = subsidy.params(.mainnet);
    const p_prev = subsidy.funding_stream_address_period(.mainnet, p.nu7.? - 1) catch unreachable;
    const p_start = subsidy.funding_stream_address_period(.mainnet, p.nu6_1.?) catch unreachable;
    break :blk @intCast(p_prev - p_start + 1);
};

comptime {
    assert(p2sh_script_len == 23);
    assert(p2pkh_script_len == 25);
    assert(min_coinbase_script_len < max_coinbase_script_len);
    assert(mainnet_founder_hashes.len == 48);
    assert(testnet_founder_hashes.len == 48);
    assert(mainnet_ecc_hashes.len == 48);
    assert(testnet_ecc_hashes.len == 51);
    assert(mainnet_zip2008_rotation_index == 12);
    assert(!std.mem.eql(u8, &mainnet_fpf_p2sh_hash, &mainnet_fpf_nu7_p2pkh_hash));
}

pub fn founders_reward_script(network: Network, height: u32) Error!?Script {
    const reward = try subsidy.founders_reward(network, height);
    if (reward == 0) return null;

    const p = subsidy.params(network);
    const num_addresses: u32 = 48;
    const change_interval: u32 = (p.slow_start_shift + p.pre_blossom_halving_interval +
        num_addresses - 1) / num_addresses;
    assert(change_interval > 0);

    const adjusted: u32 = if (height < p.blossom)
        height
    else
        p.blossom + (height - p.blossom) / subsidy.blossom_spacing_ratio;
    const index: u32 = adjusted / change_interval;
    assert(index < num_addresses);

    const hash = switch (network) {
        .mainnet => mainnet_founder_hashes[index],
        .testnet => testnet_founder_hashes[index],
        .regtest => unreachable,
    };
    const script = Script.from_p2sh(hash);
    assert(script.kind == .p2sh);
    return script;
}

pub fn lockbox_disbursement_script(network: Network, height: u32) Error!?Script {
    if (height > subsidy.max_height) return error.HeightOutOfRange;
    const nu6_1 = subsidy.params(network).nu6_1 orelse return null;
    if (height != nu6_1) return null;

    const hash = switch (network) {
        .mainnet => mainnet_lockbox_disbursement_hash,
        .testnet => testnet_lockbox_disbursement_hash,
        .regtest => unreachable,
    };
    const script = Script.from_p2sh(hash);
    assert(script.kind == .p2sh);
    assert(script.len == p2sh_script_len);
    return script;
}

pub fn funding_stream_script(
    network: Network,
    height: u32,
    receiver: Receiver,
) Error!?Script {
    if (receiver == .founders_reward) return founders_reward_script(network, height);
    if (receiver == .lockbox_disbursement) return lockbox_disbursement_script(network, height);

    const range = (try subsidy.stream_range(network, height)) orelse return null;
    const period = try subsidy.funding_stream_address_period(network, height);
    const start_period = try subsidy.funding_stream_address_period(network, range.start);
    assert(period >= start_period);
    const index: u32 = @intCast(period - start_period);

    const script = switch (range.era) {
        .zip214_rev0 => rev0_stream_script(network, receiver, index),
        .nu6_zip1015 => nu6_stream_script(network, receiver, index),
        .nu6_1_zip1016 => nu6_1_stream_script(network, receiver, index),
        .none => unreachable,
    };
    if (script) |s| assert(s.len == p2sh_script_len or s.len == p2pkh_script_len);
    return script;
}

fn rev0_stream_script(network: Network, receiver: Receiver, index: u32) ?Script {
    assert(network != .regtest);
    return switch (receiver) {
        .ecc => switch (network) {
            .mainnet => blk: {
                assert(index < mainnet_ecc_hashes.len);
                break :blk Script.from_p2sh(mainnet_ecc_hashes[index]);
            },
            .testnet => blk: {
                assert(index < testnet_ecc_hashes.len);
                break :blk Script.from_p2sh(testnet_ecc_hashes[index]);
            },
            .regtest => unreachable,
        },
        .zcash_foundation => Script.from_p2sh(
            if (network == .mainnet) mainnet_zf_hash else testnet_zf_hash,
        ),
        .major_grants => Script.from_p2sh(
            if (network == .mainnet) mainnet_mg_rev0_hash else testnet_mg_rev0_hash,
        ),
        .founders_reward, .lockbox_disbursement => unreachable,
    };
}

fn nu6_stream_script(network: Network, receiver: Receiver, index: u32) ?Script {
    assert(network != .regtest);
    if (receiver != .major_grants) return null;
    assert(index < if (network == .mainnet) @as(u32, 12) else @as(u32, 13));
    const hash = if (network == .mainnet) mainnet_fpf_p2sh_hash else testnet_fpf_hash;
    return Script.from_p2sh(hash);
}

fn nu6_1_stream_script(network: Network, receiver: Receiver, index: u32) ?Script {
    assert(network != .regtest);
    if (receiver != .major_grants) return null;
    if (network == .mainnet) {
        assert(index < 36);
        if (index >= mainnet_zip2008_rotation_index) {
            return Script.from_p2pkh(mainnet_fpf_nu7_p2pkh_hash);
        }
        return Script.from_p2sh(mainnet_fpf_p2sh_hash);
    }
    assert(index < 27);
    return Script.from_p2sh(testnet_fpf_hash);
}

pub fn required_payments(
    network: Network,
    height: u32,
    parent_reserve: ?ReserveState,
) Error!RequiredPayments {
    const reward = try subsidy.split(network, height, parent_reserve);
    var result: RequiredPayments = .{};
    if (reward.total_subsidy == 0) return result;

    if (reward.founders_reward > 0) {
        const script = (try founders_reward_script(network, height)).?;
        result.append(.{
            .receiver = .founders_reward,
            .amount = reward.founders_reward,
            .count = 1,
            .script = script,
        });
    }
    if (reward.ecc > 0) {
        const script = (try funding_stream_script(network, height, .ecc)).?;
        result.append(.{ .receiver = .ecc, .amount = reward.ecc, .count = 1, .script = script });
    }
    if (reward.zcash_foundation > 0) {
        const script = (try funding_stream_script(network, height, .zcash_foundation)).?;
        result.append(.{
            .receiver = .zcash_foundation,
            .amount = reward.zcash_foundation,
            .count = 1,
            .script = script,
        });
    }
    if (reward.major_grants > 0) {
        const script = (try funding_stream_script(network, height, .major_grants)).?;
        result.append(.{
            .receiver = .major_grants,
            .amount = reward.major_grants,
            .count = 1,
            .script = script,
        });
    }
    if (reward.deferred_disbursement > 0) {
        const script = (try lockbox_disbursement_script(network, height)).?;
        result.append(.{
            .receiver = .lockbox_disbursement,
            .amount = subsidy.lockbox_disbursement_chunk,
            .count = subsidy.lockbox_disbursement_chunks,
            .script = script,
        });
    }

    assert(result.len <= max_required_payments);
    assert(reward.founders_reward == 0 or result.len == 1);
    return result;
}

pub fn parse_coinbase_height(coinbase: *const tx.Tx) Error!u32 {
    const script = try read_coinbase_script(coinbase);
    assert(script.len >= min_coinbase_script_len);
    const op = script[0];
    if (op == 0x00) return 0;
    if (op >= 0x51 and op <= 0x60) return op - 0x50;
    if (op < 1 or op > 4) return error.InvalidCoinbaseHeight;
    if (script.len < 1 + @as(u32, op)) return error.InvalidCoinbaseHeight;

    const bytes = script[1..][0..op];
    const top = bytes[op - 1];
    if ((top & 0x80) != 0) return error.InvalidCoinbaseHeight;
    if (op > 1 and top == 0x00 and (bytes[op - 2] & 0x80) == 0) {
        return error.InvalidCoinbaseHeight;
    }

    var value: u32 = 0;
    for (bytes, 0..) |byte, idx| {
        value |= @as(u32, byte) << @intCast(8 * idx);
    }
    if (op == 1 and value <= 16) return error.InvalidCoinbaseHeight;
    if (value > subsidy.max_height) return error.InvalidCoinbaseHeight;
    assert(value <= subsidy.max_height);
    return value;
}

fn read_coinbase_script(coinbase: *const tx.Tx) Error![]const u8 {
    if (coinbase.version == 0 or coinbase.version > 6) return error.NotCoinbase;
    if (coinbase.input_count != 1) return error.NotCoinbase;
    var reader = codec.Reader.init(coinbase.inputs) catch return error.NotCoinbase;
    const input = tx.Input.read(&reader) catch return error.NotCoinbase;
    if (reader.left() != 0) return error.NotCoinbase;
    if (!input.prev.is_null()) return error.NotCoinbase;
    if (input.script.len < min_coinbase_script_len or
        input.script.len > max_coinbase_script_len)
    {
        return error.InvalidCoinbaseScriptLength;
    }
    assert(input.prev.is_null());
    assert(input.script.len >= min_coinbase_script_len);
    return input.script;
}

fn check_coinbase_structure(
    network: Network,
    height: u32,
    coinbase: *const tx.Tx,
) Error!u64 {
    assert(height <= subsidy.max_height);
    _ = try read_coinbase_script(coinbase);
    if (height > 0) {
        const encoded = try parse_coinbase_height(coinbase);
        if (encoded != height) return error.InvalidCoinbaseHeight;
    }

    if (coinbase.joinsplits.len != 0) return error.CoinbaseHasJoinSplits;
    if (coinbase.sapling.spend_count != 0) return error.CoinbaseHasShieldedSpends;
    if (coinbase.orchard.count > 0 and (coinbase.orchard.flags & 0x01) != 0) {
        return error.CoinbaseHasShieldedSpends;
    }
    if (coinbase.ironwood.count > 0 and (coinbase.ironwood.flags & 0x01) != 0) {
        return error.CoinbaseHasShieldedSpends;
    }

    const p = subsidy.params(network);
    if (height < p.heartwood and coinbase.sapling.output_count != 0) {
        return error.CoinbaseHasDisallowedShieldedOutputs;
    }
    if ((p.nu5 == null or height < p.nu5.?) and coinbase.orchard.count != 0) {
        return error.CoinbaseHasDisallowedShieldedOutputs;
    }
    if (p.nu6_3 != null and height >= p.nu6_3.? and coinbase.orchard.count != 0) {
        return error.CoinbaseHasDisallowedShieldedOutputs;
    }
    if ((p.nu6_3 == null or height < p.nu6_3.?) and coinbase.ironwood.count != 0) {
        return error.CoinbaseHasDisallowedShieldedOutputs;
    }

    const shielded_out = try shielded_coinbase_output_value(coinbase);
    assert(shielded_out <= subsidy.max_money);
    return shielded_out;
}

fn shielded_coinbase_output_value(coinbase: *const tx.Tx) Error!u64 {
    const balances = [_]i64{
        coinbase.sapling.balance,
        coinbase.orchard.balance,
        coinbase.ironwood.balance,
    };
    var shielded_out: u128 = 0;
    for (balances) |balance| {
        if (balance > 0 or balance < -codec.max_money) return error.InvalidShieldedBalance;
        shielded_out += @intCast(-@as(i128, balance));
    }
    if (shielded_out > subsidy.max_money) return error.InvalidShieldedBalance;
    const result: u64 = @intCast(shielded_out);
    assert(result <= subsidy.max_money);
    assert(coinbase.sapling.balance <= 0);
    return result;
}

fn scan_and_match_outputs(
    coinbase: *const tx.Tx,
    required: *const RequiredPayments,
) Error!u64 {
    if (coinbase.output_count > max_coinbase_outputs) return error.MalformedOutputs;
    var reader = codec.Reader.init(coinbase.outputs) catch return error.MalformedOutputs;
    var matched: [max_required_payments]u8 = @splat(0);
    var scanned_value: u64 = 0;
    const req_slice = required.slice();

    for (0..coinbase.output_count) |_| {
        const out = tx.Output.read(&reader) catch return error.MalformedOutputs;
        const val: u64 = @intCast(out.value);
        if (val > subsidy.max_money - scanned_value) return error.MalformedOutputs;
        scanned_value += val;

        for (req_slice, 0..) |payment, idx| {
            if (matched[idx] < payment.count and
                val == payment.amount and
                payment.script.eql(out.script))
            {
                matched[idx] += 1;
                break;
            }
        }
    }
    if (reader.left() != 0) return error.MalformedOutputs;
    if (@as(i64, @intCast(scanned_value)) != coinbase.output_value) {
        return error.MalformedOutputs;
    }

    for (req_slice, 0..) |payment, idx| {
        if (matched[idx] < payment.count) {
            return switch (payment.receiver) {
                .founders_reward => error.FoundersRewardNotFound,
                .lockbox_disbursement => error.LockboxDisbursementNotFound,
                .ecc, .zcash_foundation, .major_grants => error.FundingStreamNotFound,
            };
        }
        assert(matched[idx] == payment.count);
    }
    assert(scanned_value <= subsidy.max_money);
    return scanned_value;
}

pub fn validate_coinbase(
    network: Network,
    height: u32,
    coinbase: *const tx.Tx,
    block_fees: u64,
    parent_reserve: ?ReserveState,
) Error!CoinbaseReport {
    if (height > subsidy.max_height) return error.HeightOutOfRange;
    const shielded_out = try check_coinbase_structure(network, height, coinbase);
    const reward = try subsidy.split(network, height, parent_reserve);
    const fees = try subsidy.fee_split(network, height, block_fees);
    const reserve = try subsidy.advance_reserve(network, height, block_fees, parent_reserve);
    const required = try required_payments(network, height, parent_reserve);
    const transparent_out = try scan_and_match_outputs(coinbase, &required);

    const total_out_i128: i128 = @as(i128, transparent_out) +
        @as(i128, shielded_out) +
        @as(i128, reward.deferred_delta);
    const total_in_u128: u128 = @as(u128, reward.total_subsidy) + @as(u128, fees.miner);
    if (total_in_u128 > subsidy.max_money) return error.Overflow;
    if (total_out_i128 < 0 or total_out_i128 > subsidy.max_money) {
        return error.CoinbaseOverclaims;
    }

    const total_out: u64 = @intCast(total_out_i128);
    const total_in: u64 = @intCast(total_in_u128);
    if (total_out > total_in) return error.CoinbaseOverclaims;

    const nu6 = subsidy.params(network).nu6;
    if (nu6 != null and height >= nu6.? and total_out < total_in) {
        return error.CoinbaseUnderclaims;
    }

    const unclaimed = total_in - total_out;
    assert(unclaimed == 0 or nu6 == null or height < nu6.?);
    assert(total_out + unclaimed == total_in);
    return .{
        .split = reward,
        .fees = fees,
        .reserve = reserve,
        .transparent_output_value = transparent_out,
        .shielded_output_value = shielded_out,
        .total_output_value = @intCast(total_out),
        .total_input_value = total_in,
        .unclaimed_value = unclaimed,
    };
}

fn read_block_coinbase(block_bytes: []const u8) !tx.Tx {
    var reader = try codec.Reader.init(block_bytes);
    _ = try reader.take(140);
    _ = try reader.vector(1);
    const tx_count = try reader.count(10);
    if (tx_count == 0) return error.NotCoinbase;
    return try tx.Tx.read(&reader);
}

fn encode_bip34_height(height: u32, out: []u8) u32 {
    if (height == 0) {
        out[0] = 0x00;
        out[1] = 0x00;
        return 2;
    }
    if (height <= 16) {
        out[0] = @intCast(0x50 + height);
        out[1] = 0x00;
        return 2;
    }
    var tmp: [4]u8 = undefined;
    var len: u32 = 0;
    var v = height;
    while (v > 0) : (v >>= 8) {
        tmp[len] = @intCast(v & 0xff);
        len += 1;
    }
    if ((tmp[len - 1] & 0x80) != 0) {
        tmp[len] = 0x00;
        len += 1;
    }
    out[0] = @intCast(len);
    @memcpy(out[1..][0..len], tmp[0..len]);
    if (len == 1) {
        out[2] = 0x00;
        return 3;
    }
    return 1 + len;
}

const SyntheticOutput = struct { value: u64, script: []const u8 };

fn build_v5_coinbase(
    buffer: []u8,
    height: u32,
    branch: u32,
    outputs: []const SyntheticOutput,
) ![]const u8 {
    var w = codec.Writer{ .bytes = buffer };
    try w.int(u32, 0x8000_0005);
    try w.int(u32, tx.groups[5]);
    try w.int(u32, branch);
    try w.int(u32, 0);
    try w.int(u32, height);
    try w.compact(1);
    try w.put(&codec.zero);
    try w.int(u32, 0xffff_ffff);
    var script_buf: [8]u8 = undefined;
    const script_len = encode_bip34_height(height, &script_buf);
    try w.compact(script_len);
    try w.put(script_buf[0..script_len]);
    try w.int(u32, 0xffff_ffff);
    try w.compact(outputs.len);
    for (outputs) |out| {
        try w.int(i64, @intCast(out.value));
        try w.compact(out.script.len);
        try w.put(out.script);
    }
    try w.compact(0);
    try w.compact(0);
    try w.compact(0);
    return w.written();
}

test "actual mainnet blocks 0-10, Overwinter, Sapling, Heartwood, Canopy, NU5, NU6.3, and NU7" {
    const cases = [_]struct {
        height: u32,
        fees: u64,
        bytes: []const u8,
    }{
        .{ .height = 0, .fees = 0, .bytes = @embedFile("../../testdata/mainnet/main-0.bin") },
        .{ .height = 1, .fees = 0, .bytes = @embedFile("../../testdata/mainnet/main-1.bin") },
        .{ .height = 2, .fees = 0, .bytes = @embedFile("../../testdata/mainnet/main-2.bin") },
        .{ .height = 3, .fees = 0, .bytes = @embedFile("../../testdata/mainnet/main-3.bin") },
        .{ .height = 4, .fees = 0, .bytes = @embedFile("../../testdata/mainnet/main-4.bin") },
        .{ .height = 5, .fees = 0, .bytes = @embedFile("../../testdata/mainnet/main-5.bin") },
        .{ .height = 6, .fees = 0, .bytes = @embedFile("../../testdata/mainnet/main-6.bin") },
        .{ .height = 7, .fees = 0, .bytes = @embedFile("../../testdata/mainnet/main-7.bin") },
        .{ .height = 8, .fees = 0, .bytes = @embedFile("../../testdata/mainnet/main-8.bin") },
        .{ .height = 9, .fees = 0, .bytes = @embedFile("../../testdata/mainnet/main-9.bin") },
        .{ .height = 10, .fees = 0, .bytes = @embedFile("../../testdata/mainnet/main-10.bin") },
        .{ .height = 347_500, .fees = 0, .bytes = @embedFile(
            "../../testdata/mainnet/main-347500.bin",
        ) },
        .{ .height = 419_200, .fees = 0, .bytes = @embedFile(
            "../../testdata/mainnet/main-419200.bin",
        ) },
        .{ .height = 902_999, .fees = 0, .bytes = @embedFile(
            "../../testdata/mainnet/main-902999.bin",
        ) },
        .{ .height = 1_046_400, .fees = 0, .bytes = @embedFile(
            "../../testdata/mainnet/main-1046400.bin",
        ) },
        .{ .height = 1_687_106, .fees = 4_000, .bytes = @embedFile(
            "../../testdata/mainnet/main-1687106.bin",
        ) },
        .{ .height = 1_687_108, .fees = 21_876, .bytes = @embedFile(
            "../../testdata/mainnet/main-1687108.bin",
        ) },
        .{
            .height = 1_687_121,
            .fees = 1_007_800,
            .bytes = @embedFile("../../testdata/mainnet/main-1687121.bin"),
        },
        .{
            .height = 3_543_338,
            .fees = 761_662,
            .bytes = @embedFile("../../testdata/mainnet/main-3543338.bin"),
        },
        .{
            .height = 3_543_405,
            .fees = 300_000,
            .bytes = @embedFile("../../testdata/mainnet/main-3543405.bin"),
        },
        .{ .height = 3_543_406, .fees = 0, .bytes = @embedFile(
            "../../testdata/mainnet/main-3543406.bin",
        ) },
        .{
            .height = 3_543_691,
            .fees = 29_000,
            .bytes = @embedFile("../../testdata/mainnet/main-3543691.bin"),
        },
    };

    const seed = ReserveState.seed(.mainnet);
    for (cases) |tc| {
        const cb = try read_block_coinbase(tc.bytes);
        const reserve: ?ReserveState = if (tc.height >= 3_543_405) seed else null;
        const report = try validate_coinbase(.mainnet, tc.height, &cb, tc.fees, reserve);
        try std.testing.expectEqual(@as(u64, 0), report.unclaimed_value);
        if (tc.height == 3_543_405) {
            try std.testing.expectEqual(@as(u64, 180_000), report.fees.nsm_removed);
            try std.testing.expectEqual(@as(u64, 120_000), report.fees.miner);
            try std.testing.expectEqual(seed.balance + 180_000, report.reserve.next.?.balance);
        }
    }

    // Testnet and Regtest genesis blocks validate cleanly.
    const test0 = try read_block_coinbase(@embedFile("../../testdata/testnet/test-0.bin"));
    _ = try validate_coinbase(.testnet, 0, &test0, 0, null);
    const reg0 = try read_block_coinbase(@embedFile("../../testdata/regtest/regtest-0.bin"));
    const reg_rep = try validate_coinbase(.regtest, 0, &reg0, 0, null);
    try std.testing.expectEqual(@as(u64, 1_250_000_000), reg_rep.unclaimed_value);
}

test "actual on-chain Blossom, Heartwood shielded, and Testnet Canopy coinbase vectors" {
    const vectors = [_]struct {
        network: Network,
        height: u32,
        fees: u64,
        shielded: u64,
        bytes: []const u8,
    }{
        .{
            .network = .mainnet,
            .height = 653_600,
            .fees = 0,
            .shielded = 0,
            .bytes = @embedFile("../../testdata/funding/funding-main-653600.bin"),
        },
        .{
            .network = .mainnet,
            .height = 949_496,
            .fees = 18_759,
            .shielded = 500_018_759,
            .bytes = @embedFile("../../testdata/funding/funding-main-949496.bin"),
        },
        .{
            .network = .mainnet,
            .height = 1_046_399,
            .fees = 0,
            .shielded = 0,
            .bytes = @embedFile("../../testdata/funding/funding-main-1046399.bin"),
        },
        .{
            .network = .testnet,
            .height = 1_028_500,
            .fees = 0,
            .shielded = 0,
            .bytes = @embedFile("../../testdata/funding/funding-test-1028500.bin"),
        },
        .{
            .network = .testnet,
            .height = 1_116_000,
            .fees = 0,
            .shielded = 0,
            .bytes = @embedFile("../../testdata/funding/funding-test-1116000.bin"),
        },
    };

    for (vectors) |v| {
        const cb = try tx.Tx.decode(v.bytes);
        const rep = try validate_coinbase(v.network, v.height, &cb, v.fees, null);
        try std.testing.expectEqual(v.shielded, rep.shielded_output_value);
        try std.testing.expectEqual(@as(u64, 0), rep.unclaimed_value);
        // Reject when run on the wrong network (different recipient scripts or era!).
        const other: Network = if (v.network == .mainnet) .testnet else .mainnet;
        const other_canopy = subsidy.params(other).canopy;
        const expected_err = if (v.height < other_canopy)
            error.FoundersRewardNotFound
        else
            error.FundingStreamNotFound;
        try std.testing.expectError(
            expected_err,
            validate_coinbase(other, v.height, &cb, v.fees, null),
        );
    }
}

test "NU6.1 one-time lockbox disbursement, ZIP 2008 P2PKH rotation, and ZIP 234 reissuance" {
    var buf: [2048]u8 = undefined;
    const miner_spk = [_]u8{0x51};

    // NU6.1 activation height 3,146,400: 10 distinct 7,875 ZEC disbursement outputs + FPF + miner.
    const kho_script = (try lockbox_disbursement_script(.mainnet, 3_146_400)).?;
    const fpf_p2sh = (try funding_stream_script(.mainnet, 3_146_400, .major_grants)).?;
    var outs61: [12]SyntheticOutput = undefined;
    outs61[0] = .{ .value = 125_000_000, .script = &miner_spk };
    outs61[1] = .{ .value = 12_500_000, .script = fpf_p2sh.slice() };
    for (2..12) |idx| {
        outs61[idx] = .{
            .value = subsidy.lockbox_disbursement_chunk,
            .script = kho_script.slice(),
        };
    }
    const cb61 = try tx.Tx.decode(try build_v5_coinbase(&buf, 3_146_400, 0x4dec4df0, &outs61));
    const rep61 = try validate_coinbase(.mainnet, 3_146_400, &cb61, 0, null);
    try std.testing.expectEqual(
        subsidy.lockbox_disbursement_total,
        rep61.split.deferred_disbursement,
    );

    // Removing one of the 10 disbursement outputs must fail closed!
    outs61[11] = .{ .value = subsidy.lockbox_disbursement_chunk, .script = &miner_spk };
    const bad61 = try tx.Tx.decode(try build_v5_coinbase(&buf, 3_146_400, 0x4dec4df0, &outs61));
    try std.testing.expectError(
        error.LockboxDisbursementNotFound,
        validate_coinbase(.mainnet, 3_146_400, &bad61, 0, null),
    );

    // ZIP 2008 P2PKH rotation at 3,612,390 on Mainnet.
    const fpf_p2pkh = (try funding_stream_script(.mainnet, 3_612_390, .major_grants)).?;
    try std.testing.expectEqual(ScriptKind.p2sh, fpf_p2sh.kind);
    try std.testing.expectEqual(ScriptKind.p2pkh, fpf_p2pkh.kind);
    try std.testing.expectEqual(
        fpf_p2sh,
        (try funding_stream_script(.mainnet, 3_612_389, .major_grants)).?,
    );
    const rot_outs = [_]SyntheticOutput{
        .{ .value = 41_666_668 + 7, .script = &miner_spk },
        .{ .value = 4_166_666, .script = fpf_p2pkh.slice() },
    };
    const cb_rot = try tx.Tx.decode(try build_v5_coinbase(&buf, 3_612_390, 0x77190ad9, &rot_outs));
    const seed_main = ReserveState.seed(.mainnet);
    const rep_rot = try validate_coinbase(.mainnet, 3_612_390, &cb_rot, 17, seed_main);
    try std.testing.expectEqual(@as(u64, 10), rep_rot.fees.nsm_removed);
    try std.testing.expectEqual(@as(u64, 7), rep_rot.fees.miner);

    // Stale P2SH script at 3,612,390 must be rejected.
    const stale_outs = [_]SyntheticOutput{
        .{ .value = 41_666_668 + 7, .script = &miner_spk },
        .{ .value = 4_166_666, .script = fpf_p2sh.slice() },
    };
    const cb_stale = try tx.Tx.decode(
        try build_v5_coinbase(&buf, 3_612_390, 0x77190ad9, &stale_outs),
    );
    try std.testing.expectError(
        error.FundingStreamNotFound,
        validate_coinbase(.mainnet, 3_612_390, &cb_stale, 17, ReserveState.seed(.mainnet)),
    );

    // ZIP 234 reissuance crossing at 8,939,664 on Mainnet.
    const seed = ReserveState.seed(.mainnet);
    const reissue_outs = [_]SyntheticOutput{
        .{ .value = 26_041_666 + 5_069 + 40, .script = &miner_spk },
    };
    const cb_re = try tx.Tx.decode(
        try build_v5_coinbase(&buf, 8_939_664, 0x77190ad9, &reissue_outs),
    );
    try std.testing.expectError(
        error.MissingReserveState,
        validate_coinbase(.mainnet, 8_939_664, &cb_re, 100, null),
    );
    const rep_re = try validate_coinbase(.mainnet, 8_939_664, &cb_re, 100, seed);
    try std.testing.expectEqual(@as(u64, 5_069), rep_re.reserve.reissued);
    try std.testing.expectEqual(@as(u64, 60), rep_re.reserve.removed);
    try std.testing.expectEqual(seed.balance + 60 - 5_069, rep_re.reserve.next.?.balance);
}

test "negative cases: overclaim, NU6 underclaim, bad BIP34, tampered scripts, Base58Check" {
    // Overclaim and NU6+ exact-claim underclaim on actual NU7 block 3,543,406.
    const cb7 = try read_block_coinbase(@embedFile("../../testdata/mainnet/main-3543406.bin"));
    try std.testing.expectError(
        error.CoinbaseUnderclaims,
        validate_coinbase(.mainnet, 3_543_406, &cb7, 10, null),
    );

    // Pre-NU6 underclaim is allowed (supplying fees > 0 on a 0-fee coinbase), overclaim rejected.
    const cb1 = try read_block_coinbase(@embedFile("../../testdata/mainnet/main-1.bin"));
    const under = try validate_coinbase(.mainnet, 1, &cb1, 500, null);
    try std.testing.expectEqual(@as(u64, 500), under.unclaimed_value);

    // Corrupt Founders Reward amount by 1 zatoshi -> FoundersRewardNotFound.
    var raw1 = @embedFile("../../testdata/mainnet/main-1.bin")[1488..].*;
    const decoded1 = try tx.Tx.decode(&raw1);
    const out_offset = @intFromPtr(decoded1.outputs.ptr) - @intFromPtr(&raw1);
    // Second output starts after 8 (val) + 1 (len) + 35 (p2pk script) = 44 bytes.
    raw1[out_offset + 44] ^= 1;
    const tampered_val = try tx.Tx.decode(&raw1);
    try std.testing.expectError(
        error.FoundersRewardNotFound,
        validate_coinbase(.mainnet, 1, &tampered_val, 0, null),
    );

    // Corrupt Founders Reward script hash -> FoundersRewardNotFound.
    raw1 = @embedFile("../../testdata/mainnet/main-1.bin")[1488..].*;
    raw1[out_offset + 44 + 8 + 1 + 5] ^= 0xff;
    const tampered_spk = try tx.Tx.decode(&raw1);
    try std.testing.expectError(
        error.FoundersRewardNotFound,
        validate_coinbase(.mainnet, 1, &tampered_spk, 0, null),
    );

    // Wrong height fails BIP 34 check.
    try std.testing.expectError(
        error.InvalidCoinbaseHeight,
        validate_coinbase(.mainnet, 2, &cb1, 0, null),
    );

    // Base58Check rejects bad checksum, wrong network, invalid char, and bad length.
    try std.testing.expectError(
        error.InvalidAddress,
        decode_base58check_script("t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9ojX", .mainnet),
    );
    try std.testing.expectError(
        error.InvalidAddress,
        decode_base58check_script("t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9ojd", .testnet),
    );
    try std.testing.expectError(
        error.InvalidAddress,
        decode_base58check_script("t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9oj0", .mainnet),
    );
    try std.testing.expectError(
        error.InvalidAddress,
        decode_base58check_script("short", .mainnet),
    );
}

test "structural violations, truncated vectors, non-minimal BIP34, and Testnet NU6.1/NU7" {
    // Truncated prefixes of real on-chain vectors fail cleanly in Tx.decode.
    const shielded_raw = @embedFile("../../testdata/funding/funding-main-949496.bin");
    for (0..shielded_raw.len) |cut| {
        try std.testing.expectError(error.Truncated, tx.Tx.decode(shielded_raw[0..cut]));
    }

    // Real non-coinbase transaction from mainnet block 1,687,106 is rejected.
    var reader = try codec.Reader.init(@embedFile("../../testdata/mainnet/main-1687106.bin"));
    _ = try reader.take(140);
    _ = try reader.vector(1);
    _ = try reader.count(10);
    _ = try tx.Tx.read(&reader);
    const non_cb = try tx.Tx.read(&reader);
    try std.testing.expectError(
        error.NotCoinbase,
        validate_coinbase(.mainnet, 1_687_106, &non_cb, 0, null),
    );

    // Structural mutations on a valid coinbase fail closed with exact error codes.
    const base_cb = try read_block_coinbase(@embedFile("../../testdata/mainnet/main-3543406.bin"));
    var bad = base_cb;
    bad.joinsplits = &[_]u8{1};
    try std.testing.expectError(
        error.CoinbaseHasJoinSplits,
        validate_coinbase(.mainnet, 3_543_406, &bad, 0, null),
    );
    bad = base_cb;
    bad.sapling.spend_count = 1;
    try std.testing.expectError(
        error.CoinbaseHasShieldedSpends,
        validate_coinbase(.mainnet, 3_543_406, &bad, 0, null),
    );
    bad = base_cb;
    bad.orchard.count = 1;
    bad.orchard.flags = 0x02;
    try std.testing.expectError(
        error.CoinbaseHasDisallowedShieldedOutputs,
        validate_coinbase(.mainnet, 3_543_406, &bad, 0, null),
    );
    bad = base_cb;
    bad.ironwood.count = 1;
    bad.ironwood.flags = 0x01;
    try std.testing.expectError(
        error.CoinbaseHasShieldedSpends,
        validate_coinbase(.mainnet, 3_543_406, &bad, 0, null),
    );
    bad = base_cb;
    bad.sapling.balance = 1;
    try std.testing.expectError(
        error.InvalidShieldedBalance,
        validate_coinbase(.mainnet, 3_543_406, &bad, 0, null),
    );
    bad = base_cb;
    bad.output_value += 1;
    try std.testing.expectError(
        error.MalformedOutputs,
        validate_coinbase(.mainnet, 3_543_406, &bad, 0, null),
    );

    // Pre-Heartwood Sapling coinbase outputs are rejected.
    var pre_hw = try read_block_coinbase(@embedFile("../../testdata/mainnet/main-902999.bin"));
    pre_hw.sapling.output_count = 1;
    try std.testing.expectError(
        error.CoinbaseHasDisallowedShieldedOutputs,
        validate_coinbase(.mainnet, 902_999, &pre_hw, 0, null),
    );

    // Script length bounds (1 and 101 bytes) and non-minimal BIP34 height encodings.
    var buf: [2048]u8 = undefined;
    const bad_scripts = [_]struct { script: []const u8, err: Error }{
        .{ .script = "\x51", .err = error.InvalidCoinbaseScriptLength },
        .{ .script = &([_]u8{0x51} ** 101), .err = error.InvalidCoinbaseScriptLength },
        .{ .script = "\x01\x01", .err = error.InvalidCoinbaseHeight },
        .{ .script = "\x01\x10", .err = error.InvalidCoinbaseHeight },
        .{ .script = "\x02\x01\x00", .err = error.InvalidCoinbaseHeight },
        .{ .script = "\x02\x00\x80", .err = error.InvalidCoinbaseHeight },
    };
    for (bad_scripts) |case| {
        var w = codec.Writer{ .bytes = &buf };
        try w.int(u32, 1);
        try w.compact(1);
        try w.put(&codec.zero);
        try w.int(u32, 0xffff_ffff);
        try w.compact(case.script.len);
        try w.put(case.script);
        try w.int(u32, 0xffff_ffff);
        try w.compact(0);
        try w.int(u32, 0);
        const parsed = try tx.Tx.decode(w.written());
        try std.testing.expectError(case.err, parse_coinbase_height(&parsed));
    }

    // Testnet NU6.1 (3,536,500) 10x lockbox disbursement, NU7 (4,465,026), and stream end.
    const miner_spk = [_]u8{0x51};
    const tkho = (try lockbox_disbursement_script(.testnet, 3_536_500)).?;
    const tfpf = (try funding_stream_script(.testnet, 3_536_500, .major_grants)).?;
    var touts: [12]SyntheticOutput = undefined;
    touts[0] = .{ .value = 125_000_000, .script = &miner_spk };
    touts[1] = .{ .value = 12_500_000, .script = tfpf.slice() };
    for (2..12) |idx| {
        touts[idx] = .{ .value = subsidy.lockbox_disbursement_chunk, .script = tkho.slice() };
    }
    const tcb61 = try tx.Tx.decode(try build_v5_coinbase(&buf, 3_536_500, 0x4dec4df0, &touts));
    _ = try validate_coinbase(.testnet, 3_536_500, &tcb61, 0, null);

    // Testnet NU7 stream end transition: 4,497,947 has grants+deferred, 4,497,948 has none.
    const tnu7_outs = [_]SyntheticOutput{
        .{ .value = 41_666_668, .script = &miner_spk },
        .{ .value = 4_166_666, .script = tfpf.slice() },
    };
    const tcb_last = try tx.Tx.decode(
        try build_v5_coinbase(&buf, 4_497_947, 0x77190ad9, &tnu7_outs),
    );
    _ = try validate_coinbase(.testnet, 4_497_947, &tcb_last, 0, ReserveState.seed(.testnet));

    const tcb_end_outs = [_]SyntheticOutput{.{ .value = 26_041_666, .script = &miner_spk }};
    const tcb_end = try tx.Tx.decode(
        try build_v5_coinbase(&buf, 4_497_948, 0x77190ad9, &tcb_end_outs),
    );
    _ = try validate_coinbase(.testnet, 4_497_948, &tcb_end, 0, ReserveState.seed(.testnet));
}

test "seeded property tests for coinbase construction, validation, and single-bit mutations" {
    var prng = std.Random.DefaultPrng.init(0x6675_6e64_696e_6737);
    const random = prng.random();
    const miner_spk = Script.from_p2pkh(.{
        1,  2,  3,  4,  5,  6,  7,  8,  9,  10,
        11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
    });
    var buf: [2048]u8 = undefined;

    for ([_]Network{ .mainnet, .testnet, .regtest }) |network| {
        for (0..128) |_| {
            const height = random.intRangeAtMost(u32, 1, 12_000_000);
            const fees = random.intRangeAtMost(u64, 0, 1_000_000_000);
            const reserve = ReserveState{
                .balance = random.intRangeAtMost(u64, 0, 1_000_000 * subsidy.coin),
            };

            const reward = try subsidy.split(network, height, reserve);
            const fs = try subsidy.fee_split(network, height, fees);
            const req = try required_payments(network, height, reserve);

            var outs: [16]SyntheticOutput = undefined;
            var out_len: u32 = 0;
            outs[out_len] = .{ .value = reward.miner + fs.miner, .script = miner_spk.slice() };
            out_len += 1;
            for (req.slice()) |*p| {
                for (0..p.count) |_| {
                    outs[out_len] = .{ .value = p.amount, .script = p.script.slice() };
                    out_len += 1;
                }
            }

            const raw = try build_v5_coinbase(&buf, height, 0x77190ad9, outs[0..out_len]);
            const cb = try tx.Tx.decode(raw);
            try std.testing.expectEqual(height, try parse_coinbase_height(&cb));
            const rep = try validate_coinbase(network, height, &cb, fees, reserve);
            try std.testing.expectEqual(@as(u64, 0), rep.unclaimed_value);

            // Adding 1 zatoshi to miner output must fail with CoinbaseOverclaims.
            outs[0].value += 1;
            const over_raw = try build_v5_coinbase(&buf, height, 0x77190ad9, outs[0..out_len]);
            const over_cb = try tx.Tx.decode(over_raw);
            try std.testing.expectError(
                error.CoinbaseOverclaims,
                validate_coinbase(network, height, &over_cb, fees, reserve),
            );
        }
    }
}
